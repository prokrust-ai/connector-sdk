use std::collections::HashSet;

use bytes::Bytes;
use serde::Serialize;

use crate::artifacts::{ArtifactStorage, AttemptWriter, MAX_RECORD, encode};
use crate::wire::{
    ArtifactRef, IndexList, LogicalRowFile, ManifestIndex, ManifestShardRef, OriginalFile,
    OutputEntry, OutputKind, OutputManifest, Partition, PartitionManifest, ScanPlan, ShardList,
    SourceInventory, SourceObject, manifest_index, output_entry,
};
use crate::{ByteStream, Failure, Result};

const MAX_ENTRIES: usize = 10_000;
const MAX_DESCRIPTOR: usize = 64 * 1024;
const FANOUT: usize = 64;
const MAX_DEPTH: usize = 12;

trait ManifestEntry: Serialize + Sized {
    const RECORD: &'static str;
    fn record(entries: Vec<Self>) -> impl Serialize;
}

impl ManifestEntry for Partition {
    const RECORD: &'static str = "PartitionManifest";
    fn record(partitions: Vec<Self>) -> impl Serialize {
        PartitionManifest {
            partitions,
            ..Default::default()
        }
    }
}

impl ManifestEntry for OutputEntry {
    const RECORD: &'static str = "OutputManifest";
    fn record(entries: Vec<Self>) -> impl Serialize {
        OutputManifest {
            entries,
            ..Default::default()
        }
    }
}

struct IndexBuilder<T> {
    entries: Vec<T>,
    encoded: usize,
    count: u64,
    levels: Vec<Vec<ManifestShardRef>>,
}

impl<T: ManifestEntry> IndexBuilder<T> {
    fn new() -> Self {
        Self {
            entries: Vec::new(),
            encoded: 0,
            count: 0,
            levels: vec![Vec::new()],
        }
    }

    async fn push(&mut self, writer: &mut AttemptWriter, entry: T) -> Result<()> {
        // Each individual entry contributes its JSON bytes and one comma to
        // the repeated field. Leave space for the versioned envelope.
        let size = serde_json::to_vec(&entry)
            .map_err(|_| Failure::corrupted("cannot encode manifest entry"))?
            .len()
            + 1;
        if size > MAX_RECORD - 1024 {
            return Err(Failure::invalid(
                "MANIFEST_ENTRY_TOO_LARGE",
                "entry cannot fit in a manifest shard",
            ));
        }
        if self.encoded + size > MAX_RECORD - 1024 || self.entries.len() == MAX_ENTRIES {
            self.flush(writer).await?;
        }
        self.encoded += size;
        self.entries.push(entry);
        self.count = self
            .count
            .checked_add(1)
            .ok_or_else(|| Failure::corrupted("manifest count overflow"))?;
        Ok(())
    }

    async fn flush(&mut self, writer: &mut AttemptWriter) -> Result<()> {
        if self.entries.is_empty() {
            return Ok(());
        }
        let entries = std::mem::take(&mut self.entries);
        let count = entries.len() as u64;
        self.encoded = 0;
        let artifact = writer.put_record(T::RECORD, &T::record(entries)).await?;
        self.add_ref(
            writer,
            0,
            ManifestShardRef {
                first_ordinal: self.count - count,
                count,
                artifact: artifact.into(),
                ..Default::default()
            },
        )
        .await
    }

    async fn add_ref(
        &mut self,
        writer: &mut AttemptWriter,
        mut level: usize,
        mut reference: ManifestShardRef,
    ) -> Result<()> {
        loop {
            if level == MAX_DEPTH {
                return Err(Failure::invalid(
                    "MANIFEST_TOO_LARGE",
                    "manifest exceeds bounded index depth",
                ));
            }
            if self.levels.len() == level {
                self.levels.push(Vec::new());
            }
            let refs = &mut self.levels[level];
            refs.push(reference);
            if refs.len() < FANOUT {
                return Ok(());
            }
            reference = write_index(writer, level, std::mem::take(refs)).await?;
            level += 1;
        }
    }

    async fn finish(mut self, writer: &mut AttemptWriter) -> Result<(ArtifactRef, u64)> {
        self.flush(writer).await?;
        let mut level = 0;
        while level + 1 < self.levels.len() {
            let refs = std::mem::take(&mut self.levels[level]);
            if !refs.is_empty() {
                let reference = write_index(writer, level, refs).await?;
                self.add_ref(writer, level + 1, reference).await?;
            }
            level += 1;
        }
        let root = write_index(writer, level, std::mem::take(&mut self.levels[level])).await?;
        Ok((
            root.artifact.into_option().expect("index artifact"),
            self.count,
        ))
    }
}

async fn write_index(
    writer: &mut AttemptWriter,
    level: usize,
    refs: Vec<ManifestShardRef>,
) -> Result<ManifestShardRef> {
    let first_ordinal = refs.first().map_or(0, |entry| entry.first_ordinal);
    let count = refs
        .iter()
        .try_fold(0u64, |total, entry| total.checked_add(entry.count))
        .ok_or_else(|| Failure::corrupted("manifest index count overflow"))?;
    let contents = if level == 0 {
        manifest_index::Contents::Leaves(Box::new(ShardList {
            shards: refs,
            ..Default::default()
        }))
    } else {
        manifest_index::Contents::Children(Box::new(IndexList {
            indexes: refs,
            ..Default::default()
        }))
    };
    let artifact = writer
        .put_record(
            "ManifestIndex",
            &ManifestIndex {
                contents: Some(contents),
                ..Default::default()
            },
        )
        .await?;
    Ok(ManifestShardRef {
        first_ordinal,
        count,
        artifact: artifact.into(),
        ..Default::default()
    })
}

pub struct PartitionWriter {
    writer: AttemptWriter,
    index: IndexBuilder<Partition>,
}

impl PartitionWriter {
    pub(crate) fn new(writer: AttemptWriter) -> Self {
        Self {
            writer,
            index: IndexBuilder::new(),
        }
    }

    /// Append in deterministic ordinal order. The SDK assigns dense ordinals
    /// and unique plan-local partition IDs.
    pub async fn append(
        &mut self,
        descriptor: impl Into<Bytes>,
        estimated_source_bytes: Option<u64>,
        estimated_source_rows: Option<u64>,
    ) -> Result<()> {
        let ordinal = self.index.count;
        let read_descriptor = descriptor.into();
        if read_descriptor.is_empty() || read_descriptor.len() > MAX_DESCRIPTOR {
            return Err(Failure::invalid(
                "PARTITION_DESCRIPTOR_INVALID",
                "invalid partition descriptor size",
            ));
        }
        self.index
            .push(
                &mut self.writer,
                Partition {
                    ordinal,
                    partition_id: format!("p-{ordinal:016x}"),
                    read_descriptor: read_descriptor.to_vec(),
                    estimated_source_bytes,
                    estimated_source_rows,
                    ..Default::default()
                },
            )
            .await
    }

    pub(crate) async fn finish(self) -> Result<(AttemptWriter, ArtifactRef, u64)> {
        let Self { mut writer, index } = self;
        let (reference, count) = index.finish(&mut writer).await?;
        Ok((writer, reference, count))
    }
}

pub struct OriginalInput {
    pub source: SourceObject,
    pub format: String,
    pub compression: String,
}

pub struct OutputWriter {
    writer: AttemptWriter,
    index: IndexBuilder<OutputEntry>,
    kind: OutputKind,
    rows: u64,
    schema_digest: Option<String>,
}

impl OutputWriter {
    pub(crate) fn new(
        writer: AttemptWriter,
        kind: OutputKind,
        schema_digest: Option<String>,
    ) -> Self {
        Self {
            writer,
            index: IndexBuilder::new(),
            kind,
            rows: 0,
            schema_digest,
        }
    }

    pub async fn original(
        &mut self,
        mut input: OriginalInput,
        stream: ByteStream<'_>,
    ) -> Result<()> {
        if self.kind != OutputKind::OriginalFiles
            || input.format.is_empty()
            || input.compression.is_empty()
        {
            return Err(Failure::invalid(
                "OUTPUT_KIND_MISMATCH",
                "original format is not compatible with the scan plan",
            ));
        }
        check_source(&input.source)?;
        let size = input.source.original_size_bytes.ok_or_else(|| {
            Failure::invalid(
                "SOURCE_OBJECT_INVALID",
                "whole original object requires a pinned size",
            )
        })?;
        let artifact = self.writer.put_stream(stream, size).await?;
        if input
            .source
            .content_sha256
            .as_ref()
            .is_some_and(|digest| digest != &artifact.sha256)
        {
            return Err(Failure::corrupted(
                "original object digest differs from its source identity",
            ));
        }
        input.source.content_sha256 = Some(artifact.sha256.clone());
        self.index
            .push(
                &mut self.writer,
                OutputEntry {
                    output: Some(output_entry::Output::OriginalFile(Box::new(OriginalFile {
                        source: input.source.into(),
                        bytes: artifact.into(),
                        format: input.format,
                        compression: input.compression,
                        ..Default::default()
                    }))),
                    ..Default::default()
                },
            )
            .await
    }

    /// Publish an aligned logical row and lineage pair. Providers must ensure
    /// both Parquet files match the plan schema, row count and stable lineage.
    pub async fn logical(
        &mut self,
        parquet: Bytes,
        lineage_parquet: Bytes,
        sources: SourceInventory,
        row_count: u64,
    ) -> Result<()> {
        let schema_digest = self
            .schema_digest
            .clone()
            .filter(|_| self.kind == OutputKind::LogicalRows)
            .ok_or_else(|| {
                Failure::invalid("OUTPUT_KIND_MISMATCH", "logical rows require a plan schema")
            })?;
        if sources.sources.len() > MAX_ENTRIES {
            return Err(Failure::invalid(
                "SOURCE_INVENTORY_TOO_LARGE",
                "logical source inventory exceeds entry limit",
            ));
        }
        let mut ids = HashSet::new();
        for source in &sources.sources {
            check_source(source)?;
            if !ids.insert(&source.source_id) {
                return Err(Failure::invalid(
                    "SOURCE_OBJECT_INVALID",
                    "logical source inventory repeats an identity",
                ));
            }
        }
        let source_inventory = self.writer.put_record("SourceInventory", &sources).await?;
        let parquet = self.writer.put_bytes(parquet).await?;
        let lineage_parquet = self.writer.put_bytes(lineage_parquet).await?;
        self.rows = self
            .rows
            .checked_add(row_count)
            .ok_or_else(|| Failure::corrupted("logical row count overflow"))?;
        self.index
            .push(
                &mut self.writer,
                OutputEntry {
                    output: Some(output_entry::Output::LogicalRows(Box::new(
                        LogicalRowFile {
                            parquet: parquet.into(),
                            lineage_parquet: lineage_parquet.into(),
                            source_inventory: source_inventory.into(),
                            row_count,
                            schema_digest,
                            ..Default::default()
                        },
                    ))),
                    ..Default::default()
                },
            )
            .await
    }

    pub(crate) async fn finish(self) -> Result<(AttemptWriter, ArtifactRef, u64, Option<u64>)> {
        let Self {
            mut writer,
            index,
            kind,
            rows,
            ..
        } = self;
        let (reference, count) = index.finish(&mut writer).await?;
        Ok((
            writer,
            reference,
            count,
            (kind == OutputKind::LogicalRows).then_some(rows),
        ))
    }
}

fn check_source(source: &SourceObject) -> Result<()> {
    if source.source_id.is_empty()
        || source.original_locator.is_empty()
        || source.version.is_empty()
    {
        return Err(Failure::invalid(
            "SOURCE_OBJECT_INVALID",
            "source requires identity, locator and version",
        ));
    }
    Ok(())
}

/// Follow the single authorized ordinal through the immutable index. Each
/// visited node must completely cover its parent's claimed ordinal range.
pub(crate) async fn member(
    storage: &ArtifactStorage,
    planning_root: &str,
    plan: &ScanPlan,
    requested: &Partition,
    manifest: &ArtifactRef,
) -> Result<()> {
    if requested.ordinal >= plan.partition_count
        || requested.partition_id.is_empty()
        || requested.read_descriptor.is_empty()
        || requested.read_descriptor.len() > MAX_DESCRIPTOR
    {
        return Err(Failure::denied("partition does not belong to this plan"));
    }
    let mut current = plan
        .partition_index
        .as_option()
        .cloned()
        .ok_or_else(|| Failure::corrupted("plan lacks a partition index"))?;
    let mut first = 0;
    let mut count = plan.partition_count;
    let mut visited = HashSet::new();
    for _ in 0..MAX_DEPTH {
        if !visited.insert(current.key.clone()) {
            return Err(Failure::corrupted("manifest index contains a cycle"));
        }
        let index: ManifestIndex = storage
            .read(&current, planning_root, "ManifestIndex")
            .await?;
        let (leaf, entries) = match index.contents {
            Some(manifest_index::Contents::Leaves(list)) => (true, list.shards),
            Some(manifest_index::Contents::Children(list)) => (false, list.indexes),
            None => return Err(Failure::corrupted("manifest index has no contents")),
        };
        if entries.is_empty() || entries.len() > MAX_ENTRIES {
            return Err(Failure::corrupted("invalid manifest fanout"));
        }
        let mut end = first;
        let mut selected = None;
        let mut sibling_keys = HashSet::new();
        for entry in &entries {
            let reference = entry
                .artifact
                .as_option()
                .ok_or_else(|| Failure::corrupted("missing shard artifact"))?;
            storage.reference_under(reference, planning_root)?;
            if entry.first_ordinal != end
                || entry.count == 0
                || !sibling_keys.insert(&reference.key)
            {
                return Err(Failure::corrupted("invalid or repeated manifest range"));
            }
            end = end
                .checked_add(entry.count)
                .ok_or_else(|| Failure::corrupted("manifest ordinal overflow"))?;
            if (entry.first_ordinal..end).contains(&requested.ordinal) {
                selected = Some((entry, reference));
            }
        }
        if end - first != count {
            return Err(Failure::corrupted(
                "manifest coverage differs from its parent",
            ));
        }
        let (entry, reference) =
            selected.ok_or_else(|| Failure::denied("partition ordinal not present"))?;
        first = entry.first_ordinal;
        count = entry.count;
        if !leaf {
            current = reference.clone();
            continue;
        }
        if reference != manifest {
            return Err(Failure::denied(
                "partition manifest does not match the adopted plan",
            ));
        }
        let shard: PartitionManifest = storage
            .read(reference, planning_root, "PartitionManifest")
            .await?;
        if shard.partitions.len() > MAX_ENTRIES
            || shard.partitions.len() as u64 != count
            || shard
                .partitions
                .iter()
                .enumerate()
                .any(|(index, part)| part.ordinal != first + index as u64)
        {
            return Err(Failure::corrupted(
                "partition manifest has invalid ordinals or size",
            ));
        }
        return if shard.partitions.get((requested.ordinal - first) as usize) == Some(requested) {
            Ok(())
        } else {
            Err(Failure::denied(
                "partition differs from the immutable manifest",
            ))
        };
    }
    Err(Failure::corrupted("manifest index exceeds bounded depth"))
}

pub(crate) fn schema_digest(schema: &crate::wire::RowSchema) -> Result<String> {
    Ok(crate::artifacts::sha256(&encode("RowSchema", schema)?))
}
