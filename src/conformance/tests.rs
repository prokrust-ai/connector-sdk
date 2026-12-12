use super::CONTROL_CONCURRENCY;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use async_trait::async_trait;
use bytes::Bytes;
use serde_json::json;

use crate::artifacts::sha256;
use crate::wire::*;
use crate::*;

const DATA: &[u8] = b"key,value\nalpha,3\n";
const SELECTOR_SCHEMA: &str = r#"{"type":"object","properties":{"dataset":{"const":"fixture"}},"required":["dataset"],"additionalProperties":false}"#;

#[derive(Default)]
struct SourceCounts {
    planning: AtomicUsize,
    staging: AtomicUsize,
    release_without_plan: AtomicUsize,
}

struct Source {
    counts: Arc<SourceCounts>,
    schema: Option<RowSchema>,
}

#[async_trait]
impl SourceDiscovery for Source {
    async fn probe(&self, _: &AttemptContext) -> Result<ProbeConnectionResponse> {
        Ok(ProbeConnectionResponse {
            usable: true,
            ..Default::default()
        })
    }

    async fn browse(
        &self,
        _: Option<&Selector>,
        _: u32,
        _: Bytes,
        _: &AttemptContext,
    ) -> Result<BrowseSourcesResponse> {
        Ok(BrowseSourcesResponse::default())
    }

    async fn inspect(&self, _: &Selector, _: &AttemptContext) -> Result<InspectSourceResponse> {
        Ok(InspectSourceResponse {
            metadata: SourceMetadata {
                estimated_objects: Some(1),
                basis: "fixture-metadata".into(),
                ..Default::default()
            }
            .into(),
            ..Default::default()
        })
    }
}

#[async_trait]
impl PartitionedSource for Source {
    async fn plan(
        &self,
        _: &ExecutionInput,
        partitions: &mut PartitionWriter,
        context: &AttemptContext,
    ) -> Result<PlanDefinition> {
        self.counts.planning.fetch_add(1, Ordering::SeqCst);
        context.source_request()?;
        context.source_bytes(8)?;
        partitions
            .append(
                b"fixture/version/1".as_slice(),
                Some(DATA.len() as u64),
                Some(1),
            )
            .await?;
        Ok(PlanDefinition {
            source_view: SourceView {
                consistency: Consistency::AtomicSourceSnapshot.into(),
                source_identity: "fixture://data".into(),
                snapshot_descriptor: b"v1".to_vec(),
                resolved_at: now().into(),
                ..Default::default()
            },
            output_kind: if self.schema.is_some() {
                OutputKind::LogicalRows
            } else {
                OutputKind::OriginalFiles
            },
            schema: self.schema.clone(),
            max_parallelism: 1,
            release_descriptor: Bytes::new(),
            projected_source_fields: vec!["key".into(), "value".into()],
        })
    }

    async fn stage(
        &self,
        _: &ScanPlan,
        _: &Partition,
        output: &mut OutputWriter,
        context: &AttemptContext,
    ) -> Result<()> {
        self.counts.staging.fetch_add(1, Ordering::SeqCst);
        #[cfg(feature = "lakehouse")]
        if let Some(schema) = &self.schema {
            return lakehouse::LogicalOutput::write_stream(
                output,
                context,
                schema,
                SourceObject {
                    source_id: "fixture".into(),
                    original_locator: "fixture://empty".into(),
                    version: "v1".into(),
                    ..Default::default()
                },
                futures::stream::empty(),
            )
            .await;
        }
        context.require_source_capacity(DATA.len() as u64)?;
        context.source_request()?;
        context.source_bytes(DATA.len() as u64)?;
        let input = OriginalInput {
            source: SourceObject {
                source_id: "stable-fixture-identity".into(),
                original_locator: "fixture://data/v1.csv".into(),
                version: "v1".into(),
                original_size_bytes: Some(DATA.len() as u64),
                ..Default::default()
            },
            format: "csv".into(),
            compression: "none".into(),
        };
        output
            .original(
                input,
                Box::pin(futures::stream::once(async {
                    Ok(Bytes::from_static(DATA))
                })),
            )
            .await
    }

    async fn release(&self, _: &ExecutionInput, plan: Option<&ScanPlan>) -> Result<()> {
        if plan.is_none() {
            self.counts
                .release_without_plan
                .fetch_add(1, Ordering::SeqCst);
        }
        Ok(())
    }
}

struct Fixture {
    inner: super::Fixture<Source>,
    counts: Arc<SourceCounts>,
}

impl std::ops::Deref for Fixture {
    type Target = super::Fixture<Source>;

    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

impl Fixture {
    fn new() -> Self {
        Self::with_schema(None)
    }

    fn with_schema(schema: Option<RowSchema>) -> Self {
        let counts = Arc::new(SourceCounts::default());
        let logical = schema.is_some();
        let source = Source {
            counts: Arc::clone(&counts),
            schema,
        };
        let inner = super::Fixture::new(
            source,
            SelectorSchemas::new([("v1", SELECTOR_SCHEMA)]).unwrap(),
            make_selector("v1", &json!({"dataset":"fixture"})).unwrap(),
            vec!["key".into()],
            logical,
        )
        .unwrap();
        Self { inner, counts }
    }
}

#[tokio::test]
async fn single_file_fixture_reads_committed_original_bytes() {
    let bytes = super::scan_single_file(
        Source {
            counts: Arc::new(SourceCounts::default()),
            schema: None,
        },
        SelectorSchemas::new([("v1", SELECTOR_SCHEMA)]).unwrap(),
        make_selector("v1", &json!({"dataset":"fixture"})).unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(bytes.as_ref(), DATA);
}

#[tokio::test]
async fn exhausted_planning_slots_report_limit_before_claiming_attempt() {
    let fixture = Fixture::new();
    let mut occupied = Vec::new();
    for i in 0..CONTROL_CONCURRENCY {
        let request = fixture.plan_request_for(60, &format!("busy-{i}")).await;
        occupied.push(
            fixture
                .runtime
                .prepare_plan(request, &fixture.planner)
                .await
                .unwrap(),
        );
    }
    let request = fixture.plan_request(60).await;
    let failure = fixture
        .runtime
        .prepare_plan(request.clone(), &fixture.planner)
        .await
        .err()
        .unwrap();
    assert_eq!(failure.code, connectrpc::ErrorCode::ResourceExhausted);
    assert_eq!(failure.reason(), "RUNTIME_OVERLOADED");
    assert!(failure.detail.retry_same_plan);
    let diagnostic = &failure.detail.diagnostics[0];
    assert_eq!(diagnostic.code, "PLANNING_CONCURRENCY_LIMIT");
    assert_eq!(diagnostic.field_path, "controlConcurrency");
    assert_eq!(diagnostic.message, occupied.len().to_string());
    assert!(
        fixture
            .storage
            .fixed::<AttemptMarker>(&request.output, "marker.json", "AttemptMarker")
            .await
            .unwrap()
            .is_none()
    );

    occupied.pop();
    assert!(
        fixture
            .runtime
            .prepare_plan(request, &fixture.planner)
            .await
            .is_ok()
    );
}

#[tokio::test]
async fn exact_grants_and_marker_races_preserve_usage_and_original_bytes() {
    let fixture = Fixture::new();
    let request = fixture.plan_request(30).await;
    let mut forged = request.clone();
    forged.output.as_option_mut().unwrap().prefix = "staging/run/sibling/".into();
    assert_eq!(
        fixture
            .runtime
            .prepare_plan(forged, &fixture.planner)
            .await
            .err()
            .unwrap()
            .reason(),
        "AUTHORIZATION_MISMATCH"
    );
    let mut forged = request.clone();
    forged.projected_source_fields = vec!["value".into()];
    assert_eq!(
        fixture
            .runtime
            .prepare_plan(forged, &fixture.planner)
            .await
            .err()
            .unwrap()
            .reason(),
        "AUTHORIZATION_MISMATCH"
    );
    let foreign = Peer(protocol::caller_identity(
        "inst",
        "different-workspace",
        false,
    ));
    assert!(
        fixture
            .runtime
            .prepare_plan(request.clone(), &foreign)
            .await
            .is_err()
    );
    assert_eq!(fixture.counts.planning.load(Ordering::SeqCst), 0);
    assert!(
        fixture
            .storage
            .fixed::<AttemptMarker>(&request.output, "marker.json", "AttemptMarker")
            .await
            .unwrap()
            .is_none()
    );

    let (first, second) = tokio::join!(
        fixture
            .runtime
            .prepare_plan(request.clone(), &fixture.planner),
        fixture
            .runtime
            .prepare_plan(request.clone(), &fixture.planner),
    );
    let (winner, loser) = match (first, second) {
        (Ok(winner), Err(loser)) | (Err(loser), Ok(winner)) => (winner, loser),
        _ => panic!("exactly one planner invocation may win"),
    };
    assert_eq!(loser.reason(), "ATTEMPT_STARTED");
    assert!(!loser.detail.usage.is_set());
    let plan_ref = winner.run().await.unwrap();
    let plan: ScanPlan = fixture
        .storage
        .read(&plan_ref, &request.output.prefix, "ScanPlan")
        .await
        .unwrap();
    let marker = fixture
        .storage
        .fixed::<AttemptMarker>(&request.output, "marker.json", "AttemptMarker")
        .await
        .unwrap()
        .unwrap()
        .1;
    assert_eq!(plan_ref.key, "staging/run/plan/plan.json");
    assert!(plan.planning_usage.r#final);
    assert_eq!(plan.planning_usage.invocation_id, marker.invocation_id);
    assert_eq!(plan.planning_usage.source_bytes.value, 8);
    assert_eq!(plan.planning_usage.source_requests.value, 1);

    let stage = fixture
        .stage_request(&request, &plan_ref, fixture.budget(30))
        .await;
    let mut forged = stage.clone();
    forged.partition.as_option_mut().unwrap().read_descriptor = b"forged-source-location".to_vec();
    assert!(
        fixture
            .runtime
            .prepare_stage(forged, &fixture.executor)
            .await
            .is_err()
    );
    assert!(
        fixture
            .runtime
            .prepare_stage(stage.clone(), &fixture.planner)
            .await
            .is_err()
    );
    assert_eq!(fixture.counts.staging.load(Ordering::SeqCst), 0);

    // Closing planning admission must preserve already-authorized reads.
    fixture.control.0.lock().unwrap().mode = Mode::Draining;
    assert_eq!(
        fixture
            .runtime
            .prepare_plan(request.clone(), &fixture.planner)
            .await
            .err()
            .unwrap()
            .reason(),
        "ADMISSION_CLOSED"
    );
    let (first, second) = tokio::join!(
        fixture
            .runtime
            .prepare_stage(stage.clone(), &fixture.executor),
        fixture
            .runtime
            .prepare_stage(stage.clone(), &fixture.executor),
    );
    let (winner, loser) = match (first, second) {
        (Ok(winner), Err(loser)) | (Err(loser), Ok(winner)) => (winner, loser),
        _ => panic!("exactly one partition invocation may win"),
    };
    assert_eq!(loser.reason(), "ATTEMPT_STARTED");
    assert!(!loser.detail.usage.is_set());
    let partial = winner.context.usage(false);
    assert!(!partial.r#final);
    assert_eq!(
        partial.source_bytes.certainty.as_known(),
        Some(UsageCertainty::LowerBound)
    );
    let receipt_ref = winner.run().await.unwrap();
    let receipt: PartitionReceipt = fixture
        .storage
        .read(&receipt_ref, &stage.output.prefix, "PartitionReceipt")
        .await
        .unwrap();
    assert_eq!(receipt_ref.key, "staging/run/stage/receipt.json");
    assert_eq!(receipt.usage.source_bytes.value, DATA.len() as u64);
    assert_eq!(receipt.usage.invocation_id, partial.invocation_id);
    assert!(receipt.usage.r#final && receipt.usage.staged_bytes.value > DATA.len() as u64);
    assert_eq!(receipt.object_count, 1);
    let index: ManifestIndex = fixture
        .storage
        .read(&receipt.output_index, &stage.output.prefix, "ManifestIndex")
        .await
        .unwrap();
    let Some(manifest_index::Contents::Leaves(shards)) = index.contents else {
        panic!("expected leaf index")
    };
    let manifest: OutputManifest = fixture
        .storage
        .read(
            &shards.shards[0].artifact,
            &stage.output.prefix,
            "OutputManifest",
        )
        .await
        .unwrap();
    let Some(output_entry::Output::OriginalFile(original)) = &manifest.entries[0].output else {
        panic!("expected original bytes")
    };
    assert_eq!(original.source.original_locator, "fixture://data/v1.csv");
    assert_eq!(original.source.version, "v1");
    assert_eq!(
        original.source.content_sha256.as_deref(),
        Some(sha256(DATA).as_str())
    );
    assert_eq!(
        fixture
            .storage
            .test_bytes(&original.bytes.key)
            .await
            .as_ref(),
        DATA
    );
    assert_eq!(fixture.counts.planning.load(Ordering::SeqCst), 1);
    assert_eq!(fixture.counts.staging.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn abandoned_cleanup_waits_until_the_immutable_planning_deadline() {
    let fixture = Fixture::new();
    let future = fixture.plan_request(30).await;
    let request = |input| ReleaseScanRequest {
        expected: fixture.runtime.identity().clone().into(),
        execution_input: input,
        target: Some(release_scan_request::Target::AbandonedPlanningAttempt(true)),
        ..Default::default()
    };
    let error = fixture
        .runtime
        .release(request(future.execution_input), &fixture.planner)
        .await
        .unwrap_err();
    assert_eq!(error.reason(), "ATTEMPT_NOT_QUIESCENT");

    let fixture = Fixture::new();
    let expired = fixture.plan_request(-1).await;
    assert!(
        fixture
            .runtime
            .release(request(expired.execution_input), &fixture.planner)
            .await
            .unwrap()
            .released
    );
    assert_eq!(
        fixture.counts.release_without_plan.load(Ordering::SeqCst),
        1
    );
}

#[tokio::test]
async fn terminal_budget_failure_reports_only_the_winning_invocation() {
    let fixture = Fixture::new();
    let request = fixture.plan_request(30).await;
    let plan = fixture
        .runtime
        .prepare_plan(request.clone(), &fixture.planner)
        .await
        .unwrap()
        .run()
        .await
        .unwrap();
    let mut budget = fixture.budget(30);
    budget.max_source_bytes = Some(1);
    let stage = fixture.stage_request(&request, &plan, budget).await;
    let attempt = fixture
        .runtime
        .prepare_stage(stage.clone(), &fixture.executor)
        .await
        .unwrap();
    let marker = fixture
        .storage
        .fixed::<AttemptMarker>(&stage.output, "marker.json", "AttemptMarker")
        .await
        .unwrap()
        .unwrap()
        .1;
    let failure = attempt.run().await.unwrap_err();
    assert_eq!(failure.reason(), "BUDGET_EXCEEDED");
    assert!(failure.detail.usage.r#final);
    assert_eq!(failure.detail.usage.invocation_id, marker.invocation_id);
    assert_eq!(failure.detail.usage.source_bytes.value, 0);
    assert_eq!(failure.detail.usage.source_requests.value, 0);
    assert_eq!(
        failure.detail.usage.source_requests.certainty.as_known(),
        Some(UsageCertainty::Exact)
    );
    assert!(
        fixture
            .storage
            .fixed::<PartitionReceipt>(&stage.output, "receipt.json", "PartitionReceipt")
            .await
            .unwrap()
            .is_none()
    );
    let duplicate = fixture
        .runtime
        .prepare_stage(stage, &fixture.executor)
        .await
        .err()
        .unwrap();
    assert_eq!(duplicate.reason(), "ATTEMPT_STARTED");
    assert!(!duplicate.detail.usage.is_set());
}

#[tokio::test]
async fn inspect_records_collection_without_fabricating_upstream_observation() {
    let fixture = Fixture::new();
    let response = fixture
        .runtime
        .inspect(
            InspectSourceRequest {
                expected: fixture.runtime.identity().clone().into(),
                selector: make_selector("v1", &json!({"dataset":"fixture"}))
                    .unwrap()
                    .into(),
                budget: fixture.budget(30).into(),
                ..Default::default()
            },
            &fixture.planner,
        )
        .await
        .unwrap();
    assert!(response.collected_at.is_set());
    assert_eq!(response.metadata.estimated_objects, Some(1));
    assert!(!response.metadata.observed_at.is_set());
}

#[cfg(feature = "lakehouse")]
#[tokio::test]
async fn exhausted_logical_stream_has_an_exact_zero_row_receipt() {
    let schema = lakehouse::row_schema(&arrow_schema::Schema::new(vec![arrow_schema::Field::new(
        "key",
        arrow_schema::DataType::Utf8,
        false,
    )]))
    .unwrap();
    let fixture = Fixture::with_schema(Some(schema));
    let request = fixture.plan_request(30).await;
    let plan = fixture
        .runtime
        .prepare_plan(request.clone(), &fixture.planner)
        .await
        .unwrap()
        .run()
        .await
        .unwrap();
    let mut budget = fixture.budget(30);
    budget.max_source_rows = Some(12);
    let stage = fixture.stage_request(&request, &plan, budget).await;
    let receipt_ref = fixture
        .runtime
        .prepare_stage(stage.clone(), &fixture.executor)
        .await
        .unwrap()
        .run()
        .await
        .unwrap();
    let receipt: PartitionReceipt = fixture
        .storage
        .read(&receipt_ref, &stage.output.prefix, "PartitionReceipt")
        .await
        .unwrap();
    assert_eq!(receipt.object_count, 0);
    assert_eq!(receipt.row_count, Some(0));
    assert!(receipt.usage.r#final);
    let rows = receipt
        .usage
        .source_rows
        .as_option()
        .expect("measured source rows");
    assert_eq!(rows.value, 0);
    assert_eq!(rows.certainty.as_known(), Some(UsageCertainty::Exact));
}

#[tokio::test]
async fn artifact_probe_rejects_executor_foreign_identity_and_bad_evidence_without_source_io() {
    let fixture = Fixture::new();
    let request = ProbeArtifactAccessRequest {
        expected: fixture.runtime.identity().clone().into(),
        nonce: "not-normalized".into(),
        ..Default::default()
    };
    assert!(
        fixture
            .runtime
            .probe_artifact_access(request.clone(), &fixture.executor)
            .await
            .is_err()
    );
    assert!(
        fixture
            .runtime
            .probe_artifact_access(ProbeArtifactAccessRequest::default(), &fixture.planner)
            .await
            .is_err()
    );
    assert_eq!(
        fixture
            .runtime
            .probe_artifact_access(request, &fixture.planner)
            .await
            .unwrap()
            .outcome,
        "InvalidEvidence"
    );
}
