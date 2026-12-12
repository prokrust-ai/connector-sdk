use std::collections::BTreeSet;
use std::sync::Arc;

use arrow_array::{Array, RecordBatch, StringArray, UInt64Array};
use arrow_schema::{DataType as ArrowType, Field as ArrowField, Schema, SchemaRef, TimeUnit};
use bytes::Bytes;
use futures::{Stream, StreamExt};
use parquet::arrow::ArrowWriter;

use crate::wire::{DataType, Field, RowSchema, SourceInventory, SourceObject, TypeKind};
use crate::{AttemptContext, Failure, OutputWriter, Result};

pub fn row_schema(source: &Schema) -> Result<RowSchema> {
    Ok(RowSchema {
        fields: fields(source.fields())?
            .into_iter()
            .map(|(_, field)| field)
            .collect(),
        ..Default::default()
    })
}

fn fields(source: &arrow_schema::Fields) -> Result<Vec<(ArrowField, Field)>> {
    let mut names = BTreeSet::new();
    source
        .iter()
        .map(|field| {
            if field.name().is_empty() || !names.insert(field.name()) {
                return Err(Failure::invalid(
                    "SOURCE_SCHEMA_UNSUPPORTED",
                    "logical source fields require unique nonempty names",
                ));
            }
            normalized_field(field)
        })
        .collect()
}

fn normalized_field(source: &ArrowField) -> Result<(ArrowField, Field)> {
    let (arrow, wire) = normalized(source.data_type())?;
    Ok((
        ArrowField::new(source.name(), arrow, source.is_nullable()),
        Field {
            name: source.name().clone(),
            nullable: source.is_nullable(),
            r#type: wire.into(),
            ..Default::default()
        },
    ))
}

fn normalized(source: &ArrowType) -> Result<(ArrowType, DataType)> {
    let wire = |kind: TypeKind| DataType {
        kind: kind.into(),
        ..Default::default()
    };
    Ok(match source {
        ArrowType::Boolean => (ArrowType::Boolean, wire(TypeKind::Boolean)),
        ArrowType::Int8 | ArrowType::Int16 | ArrowType::Int32 | ArrowType::Int64 => {
            (ArrowType::Int64, wire(TypeKind::Int64))
        }
        ArrowType::UInt8 | ArrowType::UInt16 | ArrowType::UInt32 | ArrowType::UInt64 => {
            (ArrowType::UInt64, wire(TypeKind::Uint64))
        }
        ArrowType::Float16 | ArrowType::Float32 | ArrowType::Float64 => {
            (ArrowType::Float64, wire(TypeKind::Float64))
        }
        ArrowType::Utf8 | ArrowType::LargeUtf8 | ArrowType::Utf8View => {
            (ArrowType::Utf8, wire(TypeKind::Utf8))
        }
        ArrowType::Binary
        | ArrowType::LargeBinary
        | ArrowType::BinaryView
        | ArrowType::FixedSizeBinary(_) => (ArrowType::Binary, wire(TypeKind::Binary)),
        ArrowType::Date32 => (ArrowType::Date32, wire(TypeKind::Date32)),
        ArrowType::Decimal128(precision, scale)
            if (1..=38).contains(precision) && *scale >= 0 && *scale as u8 <= *precision =>
        {
            (
                source.clone(),
                DataType {
                    decimal_precision: Some(u32::from(*precision)),
                    decimal_scale: Some(*scale as u32),
                    ..wire(TypeKind::Decimal128)
                },
            )
        }
        ArrowType::Timestamp(TimeUnit::Nanosecond, Some(zone))
            if zone.as_ref() == "UTC" || zone.as_ref() == "+00:00" =>
        {
            (
                ArrowType::Timestamp(TimeUnit::Nanosecond, Some("UTC".into())),
                wire(TypeKind::TimestampNanosUtc),
            )
        }
        ArrowType::Timestamp(unit, Some(zone))
            if *unit != TimeUnit::Nanosecond
                && (zone.as_ref() == "UTC" || zone.as_ref() == "+00:00") =>
        {
            (
                ArrowType::Timestamp(TimeUnit::Microsecond, Some("UTC".into())),
                wire(TypeKind::TimestampMicrosUtc),
            )
        }
        ArrowType::Timestamp(
            TimeUnit::Second | TimeUnit::Millisecond | TimeUnit::Microsecond,
            None,
        ) => (
            ArrowType::Timestamp(TimeUnit::Microsecond, None),
            wire(TypeKind::LocalDatetimeMicros),
        ),
        ArrowType::List(child) | ArrowType::LargeList(child) => {
            let (field, kind) = normalized_field(child)?;
            (
                ArrowType::List(Arc::new(field)),
                DataType {
                    list_element: kind.into(),
                    ..wire(TypeKind::List)
                },
            )
        }
        ArrowType::Struct(children) => {
            let (schema, kinds): (Vec<_>, Vec<_>) = fields(children)?.into_iter().unzip();
            (
                ArrowType::Struct(schema.into()),
                DataType {
                    struct_fields: kinds,
                    ..wire(TypeKind::Struct)
                },
            )
        }
        _ => {
            return Err(Failure::invalid(
                "SOURCE_SCHEMA_UNSUPPORTED",
                "lakehouse source contains a type outside the connector logical type contract",
            ));
        }
    })
}

pub struct LogicalOutput<'a> {
    writer: &'a mut OutputWriter,
    meter: &'a AttemptContext,
    schema: SchemaRef,
    source: SourceObject,
    ordinal: u64,
}

impl<'a> LogicalOutput<'a> {
    pub fn new(
        writer: &'a mut OutputWriter,
        meter: &'a AttemptContext,
        schema: &Schema,
        source: SourceObject,
    ) -> Result<Self> {
        let schema = Arc::new(Schema::new(
            fields(schema.fields())?
                .into_iter()
                .map(|(field, _)| field)
                .collect::<Vec<_>>(),
        ));
        Ok(Self {
            writer,
            meter,
            schema,
            source,
            ordinal: 0,
        })
    }

    /// Stage a pinned logical stream with exact row accounting, including an empty stream.
    pub async fn write_stream(
        writer: &'a mut OutputWriter,
        meter: &'a AttemptContext,
        planned_schema: &RowSchema,
        source: SourceObject,
        mut batches: impl Stream<Item = Result<RecordBatch>> + Unpin,
    ) -> Result<()> {
        let Some(first) = batches.next().await.transpose()? else {
            return meter.source_rows(0);
        };
        if row_schema(&first.schema())? != *planned_schema {
            return Err(Failure::corrupted(
                "staged lakehouse schema differs from the adopted plan",
            ));
        }
        let mut output = Self::new(writer, meter, &first.schema(), source)?;
        output.write(first).await?;
        while let Some(batch) = batches.next().await {
            output.write(batch?).await?;
        }
        Ok(())
    }

    /// Writes each bounded batch and aligned lineage. Ordinals span batches,
    /// so changing the writer's batch size does not change row provenance.
    pub async fn write(&mut self, batch: RecordBatch) -> Result<()> {
        let rows = batch.num_rows() as u64;
        self.meter.source_rows(rows)?;
        if rows == 0 {
            return Ok(());
        }
        let end = self
            .ordinal
            .checked_add(rows)
            .ok_or_else(|| Failure::corrupted("lakehouse row ordinal overflow"))?;
        if batch.num_columns() != self.schema.fields().len() {
            return Err(Failure::corrupted(
                "lakehouse batch does not match the planned logical schema",
            ));
        }
        let columns = batch
            .columns()
            .iter()
            .zip(self.schema.fields())
            .zip(batch.schema().fields())
            .map(|((array, target), actual)| {
                if target.name() != actual.name()
                    || (!target.is_nullable() && array.null_count() != 0)
                {
                    return Err(Failure::corrupted(
                        "lakehouse batch field differs from its planned schema",
                    ));
                }
                if &normalized(array.data_type())?.0 != target.data_type() {
                    return Err(Failure::corrupted(
                        "lakehouse batch type differs from its planned schema",
                    ));
                }
                if array.data_type() == target.data_type() {
                    return Ok(Arc::clone(array));
                }
                let converted = arrow_cast::cast_with_options(
                    array,
                    target.data_type(),
                    &arrow_cast::CastOptions {
                        safe: false,
                        ..Default::default()
                    },
                )
                .map_err(|_| {
                    Failure::corrupted("lakehouse field cannot be losslessly normalized")
                })?;
                if converted.null_count() != array.null_count() {
                    return Err(Failure::corrupted(
                        "lakehouse normalization changed field validity",
                    ));
                }
                Ok(converted)
            })
            .collect::<Result<Vec<_>>>()?;
        let data = RecordBatch::try_new(Arc::clone(&self.schema), columns)
            .map_err(|_| Failure::corrupted("invalid lakehouse logical row batch"))?;
        let lineage_schema = Arc::new(Schema::new(vec![
            ArrowField::new("source_id", ArrowType::Utf8, false),
            ArrowField::new("source_row", ArrowType::UInt64, false),
        ]));
        let lineage = RecordBatch::try_new(
            lineage_schema,
            vec![
                Arc::new(StringArray::from_iter_values(std::iter::repeat_n(
                    self.source.source_id.as_str(),
                    rows as usize,
                ))),
                Arc::new(UInt64Array::from_iter_values(self.ordinal..end)),
            ],
        )
        .map_err(|_| Failure::corrupted("invalid lakehouse row lineage"))?;
        self.writer
            .logical(
                parquet(&data)?,
                parquet(&lineage)?,
                SourceInventory {
                    sources: vec![self.source.clone()],
                    ..Default::default()
                },
                rows,
            )
            .await?;
        self.ordinal = end;
        Ok(())
    }
}

fn parquet(batch: &RecordBatch) -> Result<Bytes> {
    let err = |_| Failure::corrupted("could not write bounded lakehouse Parquet batch");
    let mut writer = ArrowWriter::try_new(Vec::new(), batch.schema(), None).map_err(err)?;
    writer.write(batch).map_err(err)?;
    Ok(Bytes::from(writer.into_inner().map_err(err)?))
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use arrow_array::Int32Array;
    use parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;
    use tokio::time::Instant;

    use super::*;
    use crate::artifacts::{ArtifactStorage, AttemptWriter};
    use crate::protocol::decode_artifact;
    use crate::wire::{
        Budget, ManifestIndex, OutputKind, OutputManifest, OutputScope, ResourceRef,
        manifest_index, output_entry,
    };

    #[tokio::test]
    async fn staged_batches_align_values_and_stable_lineage() {
        let store = ResourceRef {
            uid: "artifact-store".into(),
            ..Default::default()
        };
        let storage = ArtifactStorage::in_memory(store.clone());
        let budget = Budget {
            max_source_rows: Some(3),
            ..Default::default()
        };
        let context = AttemptContext::new(
            budget,
            Instant::now() + Duration::from_secs(10),
            "try".into(),
        );
        let scope = OutputScope {
            store: store.into(),
            prefix: "staging/partition/".into(),
            ..Default::default()
        };
        let mut output = OutputWriter::new(
            AttemptWriter::new(storage.clone(), scope, "try", &context),
            OutputKind::LogicalRows,
            Some("schema".into()),
        );
        let schema = Arc::new(Schema::new(vec![ArrowField::new(
            "value",
            ArrowType::Int32,
            false,
        )]));
        let source = SourceObject {
            source_id: "immutable-source".into(),
            original_locator: "s3://example/data.parquet".into(),
            version: "immutable-version".into(),
            ..Default::default()
        };
        {
            let mut writer =
                LogicalOutput::new(&mut output, &context, &schema, source.clone()).unwrap();
            for values in [vec![10, 11], vec![12]] {
                writer
                    .write(
                        RecordBatch::try_new(
                            schema.clone(),
                            vec![Arc::new(Int32Array::from(values))],
                        )
                        .unwrap(),
                    )
                    .await
                    .unwrap();
            }
        }
        let (_, manifest, count, rows) = output.finish().await.unwrap();
        assert_eq!((count, rows), (2, Some(3)));
        assert_eq!(context.usage(true).source_rows.value, 3);
        let manifest: ManifestIndex = decode_artifact(
            "prokrust.connector.v1.ManifestIndex",
            &storage.test_bytes(&manifest.key).await,
        )
        .unwrap();
        let manifest_index::Contents::Leaves(leaves) = manifest.contents.unwrap() else {
            panic!("expected leaf manifest")
        };
        let outputs: OutputManifest = decode_artifact(
            "prokrust.connector.v1.OutputManifest",
            &storage.test_bytes(&leaves.shards[0].artifact.key).await,
        )
        .unwrap();
        let mut values = Vec::new();
        let mut ordinals = Vec::new();
        for entry in outputs.entries {
            let output_entry::Output::LogicalRows(logical) = entry.output.unwrap() else {
                panic!("expected logical rows")
            };
            let inventory: SourceInventory = decode_artifact(
                "prokrust.connector.v1.SourceInventory",
                &storage.test_bytes(&logical.source_inventory.key).await,
            )
            .unwrap();
            assert_eq!(inventory.sources, vec![source.clone()]);
            let data = storage.test_bytes(&logical.parquet.key).await;
            let lineage = storage.test_bytes(&logical.lineage_parquet.key).await;
            let data = ParquetRecordBatchReaderBuilder::try_new(data)
                .unwrap()
                .build()
                .unwrap()
                .next()
                .unwrap()
                .unwrap();
            let lineage = ParquetRecordBatchReaderBuilder::try_new(lineage)
                .unwrap()
                .build()
                .unwrap()
                .next()
                .unwrap()
                .unwrap();
            assert_eq!(data.num_rows() as u64, logical.row_count);
            assert_eq!(data.num_rows(), lineage.num_rows());
            let source_ids = lineage
                .column(0)
                .as_any()
                .downcast_ref::<StringArray>()
                .unwrap();
            assert!(
                source_ids
                    .iter()
                    .all(|id| id == Some(source.source_id.as_str()))
            );
            let data = data
                .column(0)
                .as_any()
                .downcast_ref::<arrow_array::Int64Array>()
                .unwrap();
            let lineage = lineage
                .column(1)
                .as_any()
                .downcast_ref::<UInt64Array>()
                .unwrap();
            values.extend(data.values().iter().copied());
            ordinals.extend(lineage.values().iter().copied());
        }
        assert_eq!(values, [10, 11, 12]);
        assert_eq!(ordinals, [0, 1, 2]);
    }
}
