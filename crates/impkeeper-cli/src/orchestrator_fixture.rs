use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::collections::HashMap;
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use clap::ValueEnum;
use impkeeper_context::{
    AllocationInput, AllocationRequest, COMPRESSION_CANDIDATE_ORDER, CONTEXT_PROFILE_NAMES,
    CONTEXT_SECTION_KINDS, CacheMeasurementInput, CacheReuseInput, CompressionCandidate,
    CompressionCandidateKind, CompressionEvaluationInput, CompressionOutcome,
    CompressionSensitivity, ContextProfileName, ContextSection, ContextSectionKind,
    ContextShareKind, ExternalProcessingKind, FilterCategory, InspectorSectionKind,
    MAX_FILTER_BYTES, ProfileScope, ProfileSettings, ProviderCacheReport, RotationReason,
    RotationResource, allocate_context, apply_filter, authorize_external_processing,
    builtin_profile_settings, check_cache_reuse, descriptor_for, detect_category,
    evaluate_compression, filter_registry, order_context_sections, profile_settings_for,
    run_fixture_baseline,
};
use impkeeper_context::{
    BENCHMARK_CANARY, BENCHMARK_CONFIGURATION_COUNT, BENCHMARK_CONFIGURATION_ORDER,
    BENCHMARK_FIXTURE_COUNT, BENCHMARK_ROW_COUNT, BENCHMARK_WORKLOAD_ORDER, BenchmarkConfiguration,
    BenchmarkResourceInput, BenchmarkWorkload, SavingsClaimInput, benchmark_fixture_suite,
    evaluate_savings_claim, run_five_configuration_benchmark, validate_benchmark_fixture,
    validate_benchmark_resource_input,
};
use impkeeper_core::ACTIVITY_ACHIEVEMENTS_CONTRACT_VERSION;
use impkeeper_core::CONTEXT_ENGINE_CONTRACT_VERSION;
use impkeeper_core::ETA_CONTRACT_VERSION;
use impkeeper_core::KNOWLEDGE_CONTRACT_VERSION;
use impkeeper_core::ORCHESTRATOR_CONTRACT_VERSION;
use impkeeper_core::QUOTA_FAILOVER_CONTRACT_VERSION;
use impkeeper_core::SESSION_HANDOVER_CONTRACT_VERSION;
use impkeeper_core::TELEMETRY_CONTRACT_VERSION;
use impkeeper_core::activity_achievements::{
    ApprovalDecision, InspectTargetKind, OwnerInteraction,
};
use impkeeper_core::clock::{Clock, FixedClock};
use impkeeper_core::event::{EventType, NewEvent};
use impkeeper_core::ids::DeterministicRandom;
use impkeeper_core::redaction::Redactor;
use impkeeper_core::task::{ResumePolicy, TaskStatus, WaitReason};
use impkeeper_core::telemetry::{
    MAX_TELEMETRY_PRUNE_ROWS, MAX_TELEMETRY_RETENTION_AGE_SECONDS, MAX_TELEMETRY_TRACE_LIMIT,
    TracePhase, telemetry_retention_cutoff, validate_telemetry_retention_policy,
};
use impkeeper_knowledge::{
    FixtureSemanticScorer, IndexTelemetryAction, IndexTelemetryDraft, InvalidationReason,
    KnowledgeFlag, KnowledgeLayer, KnowledgeOrigin, KnowledgeSource, MemoryKind, MetadataFilter,
    PreferenceAction, PreferenceSignal, ProjectFile, RetentionClass, RetrievalKind,
    RetrievalSemanticState, SearchRequest, SearchResponse, SearchScope, Sensitivity,
    VerificationStatus, build_project_index, derive_retrieval_telemetry_draft, detect_preference,
    evaluate_global_promotion, parse_project_snapshot, preference_target,
    validate_retrieval_telemetry_draft,
};
use impkeeper_orchestrator::conflicts::{
    ConflictPromotionAuthority, ConflictPromotionRequest, conflict_promotion_approval_scope,
};
use impkeeper_orchestrator::delegation::{
    Assignment, AssignmentId, Budget as DelegationBudget, Claim, DelegationAuthority,
    DelegationPool, DurableAssignment, DurableError, Receipt, Rejection, Remaining, Resolution,
    Usage, Worker, delegation_approval_scope,
};
use impkeeper_orchestrator::{
    ActiveHealthConfigDraft, AgentEstimate, AggregateExportRequest, ArtifactAvailability,
    AttemptMode, AuthorityStores, BoundarySettingsDraft, BreakerState, CacheObservationDraft,
    CheckpointDraft, CompressionRequestDraft, CompressionResult, ContextArtifactDraft,
    ContextEntryDraft, ContextHandoverDraft, ContextInspectorDraft, ContextProfileDraft,
    ContextSnapshotDraft, CostEvidenceDraft, DecisionExclusionDraft, EmergencyTaskRef,
    EtaBoundDraft, EtaSource, FailoverDecisionDraft, FailoverHandoverBuildFields,
    FailoverHandoverFields, FailoverResolution, FailureClass, FinishRequest,
    GlobalPromotionResolution, GoalContractDraft, HandoverDraft, HandoverKind,
    InspectorSectionDraft, KnowledgeRecordDraft, KnowledgeReviewResolution, LimitScope,
    LinkedCheckpointRequest, MissedPolicy, Orchestrator, OrchestratorError, PinChangeApproval,
    PreferenceCapture, PricingSnapshotDraft, ProbeOutcome, ProgressOutcome, ProgressReportInput,
    ProgressReportResult, ProjectPolicy, ProviderFailureDraft, ProviderFailureInput,
    ProviderRequestDraft, QuotaLabel, QuotaLineDraft, QuotaReserveDraft, QuotaResumeDraft,
    QuotaSnapshotDraft, QuotaWaitDraft, QuotaWindow, RecoveryAuthority, ReservationState,
    ResetWindow, RetentionPolicy, RetentionPolicyDraft, RouteExplanationRequest, RouteMode,
    RouteScopeKind, RouteScopeResolveDraft, SteerUpdate, StepKind, StepOutcomeInput,
    StrategyChangeRequest, TaskAuthorityRefs, TaskRevalidation, TelemetryLabel,
    TelemetryPricingRates, TelemetryPruneDraft, TelemetryTokens, ThresholdStage, TriggerControl,
    TriggerDraft, TriggerKind, pin_change_approval_scope, protected_context_floor,
    route_breaker_key,
};
use impkeeper_providers::backoff::BackoffPolicy;
use impkeeper_providers::capability::{
    CapabilityRegistry, ConsentDecision, ModelCapabilities, ModelDescriptor, ProjectConstraints,
};
use impkeeper_providers::contract::{Effort, ErrorKind, ProviderKind, RouteClass};
use impkeeper_providers::quota_failover::{
    QuotaState, RouteCandidate, RouteRequirements, evaluate_quota, evaluate_routes,
    next_window_reset, plan_quota_wait, resolve_route_mode,
};
use serde_json::{Value, json};
use std::sync::OnceLock;

use impkeeper_orchestrator::approval::{
    ExtensionApprovalBinding, McpAccessApprovalInput, McpCallApprovalInput,
    McpRegisterApprovalInput, WorkerRunApprovalInput, activation_approval_binding,
    lockfile_rollback_approval_binding, lockfile_write_approval_binding, mcp_call_approval_binding,
    mcp_health_approval_binding, mcp_register_approval_binding, project_deletion_approval_binding,
    review_approval_binding, worker_run_approval_binding,
};
use impkeeper_orchestrator::{ExtensionAuthority, extension_approval_scope};
use impkeeper_security::approvals::{
    ApprovalScope, ApprovalStatus, ApprovalStore, OwnerProof, reject_model_authority,
};
use impkeeper_security::audit::{AuditAction, AuditInput, AuditLog};
use impkeeper_security::broker::{Broker, CredentialState, Grant, TargetRule};
use impkeeper_security::policy::RiskTier;
use impkeeper_security::vault::{KdfParams, UnlockMode, Vault};
use impkeeper_storage::{
    ClaimedTask, Database, DelegationFence, DelegationJoin, DelegationSlot, DelegationState,
    DiscardConflictRequest, EffectReceiver, FinishOutcome, LeaseProof, NewEffect, ReadBack,
    ReadBackMode, ReceiverError, ReplayOutcome, RouteScopeSettingDraft, SqliteEffectReceiver,
    StorageError, Transition, WaitRequest, WriteCandidateInput, WriteConflictState,
    conflict_promotion_idem_key, context_stable_prefix_sha256, trigger_task_id,
};

const PROJECT: &str = "project-a";
const NOW: i64 = 1_767_225_600;

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Scenario {
    QueueLeases,
    RestartNoDuplicate,
    CrashWorker,
    ControlsRecovery,
    AuthorityBlocks,
    JournalRecovery,
    SteeringInvalidation,
    WaitRevalidation,
    DelegationReconciliation,
    DelegationJoin,
    DelegationAuthority,
    DelegationWorkerLimits,
    DelegationNesting,
    DelegationEvidence,
    ConflictPromotion,
    LoopDetection,
    DriftStagnation,
    TriggersScheduler,
    EmergencyStop,
    SessionHandover,
    EtaValues,
    QuotaFailover,
    QuotaFailoverIntegration,
    RouteScopePolicy,
    HealthClockGates,
    CostEvidence,
    ContextEngine,
    ContextContinuation,
    ContextProfilesCompression,
    ContextCacheInspector,
    ContextBenchmark,
    KnowledgeIndex,
    KnowledgeBranches,
    KnowledgeLifecycle,
    KnowledgeRetention,
    KnowledgeTelemetry,
    ExtensionRegistry,
    ExtensionLockfile,
    ExtensionWorker,
    ExtensionWorkflow,
    ExtensionProvenance,
    HandoverContinuity,
    ActivityAchievements,
    TraceUsage,
}

struct SharedClock(Arc<FixedClock>);
impl Clock for SharedClock {
    fn now_unix_seconds(&self) -> i64 {
        self.0.now_unix_seconds()
    }
}

struct SecurityEnvironment {
    clock: Arc<FixedClock>,
    approvals: Arc<ApprovalStore>,
    broker: Broker,
}

fn security_environment(dir: &Path) -> Result<SecurityEnvironment, Box<dyn std::error::Error>> {
    let clock = Arc::new(FixedClock::new(NOW));
    let clock_dyn: Arc<dyn Clock> = Arc::new(SharedClock(clock.clone()));
    let audit = Arc::new(AuditLog::open(
        &dir.join("audit.sqlite"),
        clock_dyn.clone(),
    )?);
    let approvals = Arc::new(ApprovalStore::new(Box::new(SharedClock(clock.clone()))));
    let mut random = DeterministicRandom::new(11);
    let kdf = KdfParams::fixture(&mut random)?;
    let mut vault = Vault::create(
        &dir.join("vault.syn"),
        b"fixture-passphrase",
        &mut random,
        clock_dyn.clone(),
        kdf,
        UnlockMode::Manual,
    )?;
    vault.put_secret(
        PROJECT,
        "cred-active",
        "api_key",
        "Fixture credential",
        b"CANARY_WP05_FIXTURE_SECRET",
    )?;
    let broker = Broker::new(
        vault,
        approvals.clone(),
        audit,
        clock_dyn,
        Redactor::empty(),
    );
    Ok(SecurityEnvironment {
        clock,
        approvals,
        broker,
    })
}

fn approve_scope(
    store: &ApprovalStore,
    task_id: &str,
    expires_at: Option<i64>,
) -> Result<String, Box<dyn std::error::Error>> {
    approve_scope_project(store, PROJECT, task_id, expires_at)
}

fn approve_scope_project(
    store: &ApprovalStore,
    project_id: &str,
    task_id: &str,
    expires_at: Option<i64>,
) -> Result<String, Box<dyn std::error::Error>> {
    let scope = ApprovalScope {
        project_id: project_id.to_string(),
        task_id: task_id.to_string(),
        tool: "fixture".to_string(),
        operation: "fixture_op".to_string(),
        target: "fixture-target".to_string(),
        parameters: json!({}),
        credential_scope: vec![],
        risk: RiskTier::R2Modify,
    };
    let id = store.submit(scope.clone(), expires_at, false)?;
    store.approve(&id, &scope, "owner", None)?;
    Ok(id)
}

fn extension_approvals() -> &'static ApprovalStore {
    static STORE: OnceLock<ApprovalStore> = OnceLock::new();
    STORE.get_or_init(|| ApprovalStore::new(Box::new(SharedClock(Arc::new(FixedClock::new(NOW))))))
}

fn approved_extension_approval(binding: &ExtensionApprovalBinding) -> String {
    let store = extension_approvals();
    let scope = extension_approval_scope(binding);
    let id = store.submit(scope.clone(), None, false).expect("submit");
    let principal = reject_model_authority("owner").expect("owner");
    let proof = OwnerProof::from_authenticated_session(&principal, "fixture-session", NOW);
    store
        .approve(&id, &scope, "owner", Some(&proof))
        .expect("approve");
    id
}

fn extension_authority() -> ExtensionAuthority<'static> {
    ExtensionAuthority::new(extension_approvals())
}

fn lockfile_write_approval(project_id: &str, text: &str) -> String {
    match impkeeper_orchestrator::parse_lockfile(text) {
        Ok(lockfile) => approved_extension_approval(&lockfile_write_approval_binding(
            project_id,
            &lockfile.revision_digest(),
        )),
        Err(_) => "approval-unparsed".to_string(),
    }
}

fn lockfile_rollback_approval(project_id: &str, to_revision: u32) -> String {
    approved_extension_approval(&lockfile_rollback_approval_binding(project_id, to_revision))
}

fn leaked(id: String) -> &'static str {
    Box::leak(id.into_boxed_str())
}

#[allow(clippy::too_many_arguments)]
fn worker_approval_id(
    orch: &Orchestrator,
    project: &str,
    key: impkeeper_orchestrator::ExtensionKey<'_>,
    inputs: &[impkeeper_orchestrator::WorkerInput],
    env_names: &[String],
    credential_names: &[String],
    config_keys: &[String],
    timeout_seconds: u32,
) -> String {
    let install = orch
        .get_extension_install(project, &key)
        .expect("worker install");
    let entry =
        impkeeper_orchestrator::worker_entry_point(&install.manifest).expect("worker entry point");
    let digest = impkeeper_orchestrator::worker_input_digest(inputs);
    approved_extension_approval(&worker_run_approval_binding(WorkerRunApprovalInput {
        project_id: project,
        extension_id: &install.extension_id,
        version: &install.version,
        install_scope: install.install_scope.as_str(),
        scope_kind: "project",
        scope_id: project,
        permission_digest: &install.permission_digest,
        entry_point_kind: entry.kind.as_str(),
        entry_point_path: &entry.path,
        input_digest: &digest,
        env_names,
        credential_names,
        config_keys,
        timeout_seconds,
    }))
}

fn mcp_register_approval_id(
    orch: &Orchestrator,
    project: &str,
    key: impkeeper_orchestrator::ExtensionKey<'_>,
    transport_kind: &str,
    transport_ref: &str,
    timeout_seconds: u32,
) -> String {
    let install = orch
        .get_extension_install(project, &key)
        .expect("mcp install");
    approved_extension_approval(&mcp_register_approval_binding(McpRegisterApprovalInput {
        project_id: project,
        extension_id: &install.extension_id,
        version: &install.version,
        install_scope: install.install_scope.as_str(),
        server_id: &install.manifest.id,
        transport_kind,
        transport_ref,
        timeout_seconds,
    }))
}

fn mcp_health_approval_id(orch: &Orchestrator, project: &str, server_id: &str) -> String {
    let server = orch
        .get_extension_mcp_server(project, server_id)
        .expect("server query")
        .expect("server row");
    approved_extension_approval(&mcp_health_approval_binding(McpAccessApprovalInput {
        project_id: project,
        extension_id: &server.extension_id,
        version: &server.version,
        install_scope: server.install_scope.as_str(),
        permission_digest: &server.permission_digest,
        server_id: &server.server_id,
        transport_kind: &server.transport_kind,
        transport_ref: &server.transport_ref,
        timeout_seconds: server.timeout_seconds,
    }))
}

fn mcp_call_approval_id(
    orch: &Orchestrator,
    project: &str,
    server_id: &str,
    tool_name: &str,
    arguments_json: &str,
) -> String {
    let server = orch
        .get_extension_mcp_server(project, server_id)
        .expect("server query")
        .expect("server row");
    let parsed: Value = serde_json::from_str(arguments_json).expect("arguments json");
    let canonical = impkeeper_orchestrator::canonical_json(&parsed);
    let arguments_digest = impkeeper_orchestrator::content_sha256(canonical.as_bytes());
    approved_extension_approval(&mcp_call_approval_binding(McpCallApprovalInput {
        project_id: project,
        extension_id: &server.extension_id,
        version: &server.version,
        install_scope: server.install_scope.as_str(),
        permission_digest: &server.permission_digest,
        server_id: &server.server_id,
        transport_kind: &server.transport_kind,
        transport_ref: &server.transport_ref,
        timeout_seconds: server.timeout_seconds,
        tool_name,
        arguments_digest: &arguments_digest,
    }))
}

fn submit_pending(
    store: &ApprovalStore,
    task_id: &str,
    expires_at: Option<i64>,
) -> Result<String, Box<dyn std::error::Error>> {
    let scope = ApprovalScope {
        project_id: PROJECT.to_string(),
        task_id: task_id.to_string(),
        tool: "fixture".to_string(),
        operation: "fixture_op".to_string(),
        target: "fixture-target".to_string(),
        parameters: json!({}),
        credential_scope: vec![],
        risk: RiskTier::R2Modify,
    };
    Ok(store.submit(scope, expires_at, false)?)
}

fn fixture_grant(
    id: &str,
    task_id: Option<&str>,
    credential_ref: &str,
    expires_at: Option<i64>,
) -> Grant {
    Grant {
        id: id.to_string(),
        credential_ref: credential_ref.to_string(),
        project_id: PROJECT.to_string(),
        agent: "fixture-agent".to_string(),
        tool: "fixture".to_string(),
        operation: "fixture_op".to_string(),
        target: TargetRule {
            allowed_hosts: vec!["api.fixture.test".to_string()],
            allowed_ports: vec![443],
            allowed_path_prefix: Some("/v1".to_string()),
            allowed_resolved_ips: vec!["203.0.113.10".to_string()],
        },
        task_id: task_id.map(str::to_string),
        workflow: None,
        expires_at,
        one_time: false,
        approval_id: None,
        created_at: NOW,
        revoked: false,
        consumed: false,
    }
}

fn approval_status_label(status: &ApprovalStatus) -> &'static str {
    match status {
        ApprovalStatus::Pending => "pending",
        ApprovalStatus::Approved { .. } => "approved",
        ApprovalStatus::Denied { .. } => "denied",
        ApprovalStatus::Invalidated { .. } => "invalidated",
        ApprovalStatus::Consumed { .. } => "consumed",
        ApprovalStatus::Expired { .. } => "expired",
    }
}

pub fn run(
    scenario: Scenario,
    db: Option<PathBuf>,
    receiver_db: Option<PathBuf>,
) -> Result<Value, Box<dyn std::error::Error>> {
    if scenario == Scenario::CrashWorker {
        let db = db.ok_or("crash-worker requires --db")?;
        let receiver = receiver_db.ok_or("crash-worker requires --receiver-db")?;
        return crash_worker(&db, &receiver);
    }
    if db.is_some() || receiver_db.is_some() {
        return Err("--db and --receiver-db are only valid for crash-worker".into());
    }
    match scenario {
        Scenario::QueueLeases => queue_leases(),
        Scenario::RestartNoDuplicate => restart_no_duplicate(),
        Scenario::CrashWorker => unreachable!("handled above"),
        Scenario::ControlsRecovery => controls_recovery(),
        Scenario::AuthorityBlocks => authority_blocks(),
        Scenario::JournalRecovery => journal_recovery(),
        Scenario::SteeringInvalidation => steering_invalidation(),
        Scenario::WaitRevalidation => wait_revalidation(),
        Scenario::DelegationReconciliation => delegation_reconciliation(),
        Scenario::DelegationJoin => delegation_join(),
        Scenario::DelegationAuthority => delegation_authority(),
        Scenario::DelegationWorkerLimits => delegation_worker_limits(),
        Scenario::DelegationNesting => delegation_nesting(),
        Scenario::DelegationEvidence => delegation_evidence(),
        Scenario::ConflictPromotion => conflict_promotion(),
        Scenario::LoopDetection => loop_detection(),
        Scenario::DriftStagnation => drift_stagnation(),
        Scenario::TriggersScheduler => triggers_scheduler(),
        Scenario::EmergencyStop => emergency_stop(),
        Scenario::SessionHandover => session_handover(),
        Scenario::EtaValues => eta_values(),
        Scenario::QuotaFailover => quota_failover(),
        Scenario::QuotaFailoverIntegration => quota_failover_integration(),
        Scenario::RouteScopePolicy => route_scope_policy(),
        Scenario::HealthClockGates => health_clock_gates(),
        Scenario::CostEvidence => cost_evidence(),
        Scenario::ContextEngine => context_engine(),
        Scenario::ContextContinuation => context_continuation(),
        Scenario::ContextProfilesCompression => context_profiles_compression(),
        Scenario::ContextCacheInspector => context_cache_inspector(),
        Scenario::ContextBenchmark => context_benchmark(),
        Scenario::KnowledgeIndex => knowledge_index(),
        Scenario::KnowledgeBranches => knowledge_branches(),
        Scenario::KnowledgeLifecycle => knowledge_lifecycle(),
        Scenario::KnowledgeRetention => knowledge_retention(),
        Scenario::KnowledgeTelemetry => knowledge_telemetry(),
        Scenario::ExtensionRegistry => extension_registry(),
        Scenario::ExtensionLockfile => extension_lockfile(),
        Scenario::ExtensionWorker => extension_worker(),
        Scenario::ExtensionWorkflow => extension_workflow(),
        Scenario::ExtensionProvenance => extension_provenance(),
        Scenario::HandoverContinuity => handover_continuity(),
        Scenario::ActivityAchievements => activity_achievements(),
        Scenario::TraceUsage => trace_usage(),
    }
}

struct TelemetryClock(AtomicI64);

impl TelemetryClock {
    fn new(now: i64) -> Self {
        Self(AtomicI64::new(now))
    }

    fn at(&self, now: i64) {
        self.0.store(now, Ordering::SeqCst);
    }
}

impl Clock for TelemetryClock {
    fn now_unix_seconds(&self) -> i64 {
        self.0.load(Ordering::SeqCst)
    }
}

struct MonotonicTick(AtomicU64);

impl MonotonicTick {
    fn advance(&self, seconds: u64) {
        self.0.fetch_add(seconds, Ordering::SeqCst);
    }

    fn source(&self) -> impl Fn() -> Instant + Sync + '_ {
        let origin = Instant::now();
        move || origin + Duration::from_secs(self.0.load(Ordering::SeqCst))
    }
}

fn new_orchestrator(
    path: &Path,
    clock: &FixedClock,
) -> Result<Orchestrator, Box<dyn std::error::Error>> {
    let mut random = DeterministicRandom::new(7);
    Ok(Orchestrator::open(path, clock, &mut random)?)
}

fn error_label<T>(result: Result<T, OrchestratorError>) -> String {
    match result {
        Ok(_) => "ok".to_string(),
        Err(error) => error.label().to_string(),
    }
}

fn queue_leases() -> Result<Value, Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let db_path = dir.path().join("orchestrator.sqlite");
    let clock = FixedClock::new(NOW);
    let redactor = Redactor::empty();
    let mut orch = new_orchestrator(&db_path, &clock)?;
    orch.database_mut()
        .create_task(PROJECT, "task-a", &clock, &redactor)?;
    orch.database_mut()
        .create_task(PROJECT, "task-b", &clock, &redactor)?;

    let first = orch
        .claim_next(PROJECT, "worker-1", 60, &clock, &redactor)?
        .ok_or("first claim missing")?;
    let second = orch
        .claim_next(PROJECT, "worker-1", 60, &clock, &redactor)?
        .ok_or("second claim missing")?;
    let third = orch.claim_next(PROJECT, "worker-1", 60, &clock, &redactor)?;

    // Active status without a lease row must fail heartbeat with lease_not_found.
    orch.database_mut()
        .create_task(PROJECT, "task-c", &clock, &redactor)?;
    orch.database_mut().transition_task(
        &Transition {
            project_id: PROJECT,
            task_id: "task-c",
            expected_version: 1,
            new_status: TaskStatus::Running,
            wait_reason: None,
            step: None,
            events: vec![NewEvent::new(
                EventType::TaskStatusChanged,
                json!({"from": "queued", "to": "running", "reason": "fixture_no_lease"}),
            )],
        },
        &clock,
        &redactor,
    )?;
    let lease_not_found = error_label(orch.heartbeat(
        PROJECT,
        "task-c",
        LeaseProof {
            owner: "worker-1",
            lease_epoch: 1,
        },
        60,
        &clock,
    ));

    clock.advance(30);
    let renewed = orch.heartbeat(
        PROJECT,
        &first.task.task_id,
        LeaseProof {
            owner: "worker-1",
            lease_epoch: first.lease.lease_epoch,
        },
        60,
        &clock,
    )?;
    let stale_owner = error_label(orch.heartbeat(
        PROJECT,
        &first.task.task_id,
        LeaseProof {
            owner: "worker-x",
            lease_epoch: first.lease.lease_epoch,
        },
        60,
        &clock,
    ));
    let wrong_epoch = error_label(orch.heartbeat(
        PROJECT,
        &first.task.task_id,
        LeaseProof {
            owner: "worker-1",
            lease_epoch: first.lease.lease_epoch + 1,
        },
        60,
        &clock,
    ));
    clock.advance(70);
    let expired = error_label(orch.heartbeat(
        PROJECT,
        &second.task.task_id,
        LeaseProof {
            owner: "worker-1",
            lease_epoch: second.lease.lease_epoch,
        },
        60,
        &clock,
    ));
    let leases = orch.database().get_lease(PROJECT, &first.task.task_id)?;

    Ok(json!({
        "claim_order": [first.task.task_id, second.task.task_id],
        "third_claim_none": third.is_none(),
        "first_epoch": first.lease.lease_epoch,
        "second_epoch": second.lease.lease_epoch,
        "heartbeat_expires_at": renewed.expires_at,
        "expected_heartbeat_expires_at": NOW + 90,
        "stale_owner": stale_owner,
        "wrong_epoch": wrong_epoch,
        "expired": expired,
        "lease_epoch_after_heartbeat": leases.map(|lease| lease.lease_epoch),
        "lease_not_found": lease_not_found,
        "contract_version": ORCHESTRATOR_CONTRACT_VERSION
    }))
}

fn crash_worker(db_path: &Path, receiver_path: &Path) -> Result<Value, Box<dyn std::error::Error>> {
    let clock = FixedClock::new(NOW);
    let redactor = Redactor::empty();
    let mut orch = new_orchestrator(db_path, &clock)?;
    orch.database_mut()
        .create_task(PROJECT, "task-1", &clock, &redactor)?;
    let claim = orch
        .claim_next(PROJECT, "worker-1", 30, &clock, &redactor)?
        .ok_or("claim missing")?;
    orch.checkpoint(
        PROJECT,
        "task-1",
        &CheckpointDraft::minimal(1, "apply fixture effect once", "confirm effect"),
        &clock,
        &redactor,
    )?;
    let payload = json!({"action": "fixture-effect"});
    orch.database_mut().prepare_effect(
        &NewEffect {
            project_id: PROJECT,
            task_id: "task-1",
            idem_key: "idem-1",
            effect_id: "effect-1",
            payload: &payload,
        },
        &clock,
        &redactor,
    )?;
    orch.database_mut()
        .mark_dispatched("idem-1", &clock, &redactor)?;
    let mut receiver = SqliteEffectReceiver::open(receiver_path, ReadBackMode::Authoritative)?;
    let payload_json = serde_json::to_string(&payload)?;
    let _receipt = receiver.dispatch("idem-1", "effect-1", &payload_json)?;
    let _ = claim;
    // Simulate a hard crash after the remote effect succeeded but before local
    // confirmation; the lease stays behind and expires.
    std::process::exit(86);
}

fn event_summary(
    orch: &Orchestrator,
    project: &str,
    task: &str,
) -> Result<(usize, Vec<String>), Box<dyn std::error::Error>> {
    let events = match orch.database().replay(project, task, None)? {
        ReplayOutcome::Events(page) => page.events,
        ReplayOutcome::ResyncRequired { .. } => return Err("unexpected resync".into()),
    };
    let labels = events
        .iter()
        .map(|event| match event.event_type {
            EventType::TaskCreated => "task_created".to_string(),
            EventType::CheckpointSaved => "checkpoint_saved".to_string(),
            EventType::TaskStatusChanged => {
                let reason = event
                    .payload
                    .get("reason")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown");
                format!("task_status_changed:{reason}")
            }
            other => other.as_str().to_string(),
        })
        .collect::<Vec<_>>();
    Ok((events.len(), labels))
}

fn restart_no_duplicate() -> Result<Value, Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let db_path = dir.path().join("orchestrator.sqlite");
    let receiver_path = dir.path().join("receiver.sqlite");
    let exe = std::env::current_exe()?;
    let status = Command::new(exe)
        .args([
            "orchestrator-fixture",
            "--scenario",
            "crash-worker",
            "--db",
            db_path.to_str().ok_or("db path")?,
            "--receiver-db",
            receiver_path.to_str().ok_or("receiver path")?,
        ])
        .status()?;
    if status.code() != Some(86) {
        return Err(format!("crash worker exited with {:?}", status.code()).into());
    }

    let clock = FixedClock::new(NOW + 31);
    let redactor = Redactor::empty();
    let mut orch = new_orchestrator(&db_path, &clock)?;
    let task_after_crash = orch.database().get_task(PROJECT, "task-1")?;
    let journal_after_crash = orch.database().get_journal("idem-1")?;

    let mut receiver = SqliteEffectReceiver::open(&receiver_path, ReadBackMode::Authoritative)?;
    let applied_after_crash = receiver.applied_count("idem-1")?;

    let mut checks = HashMap::new();
    let mut revalidation = TaskRevalidation::all_clear();
    revalidation.deadline_unix = Some(NOW + 3600);
    revalidation.budget_remaining = Some(50);
    checks.insert("task-1".to_string(), revalidation);
    let report = orch.recover(PROJECT, &mut receiver, &checks, None, &clock, &redactor)?;
    let recovery_dispatch_calls = receiver.dispatch_calls();
    let recovery_read_back_calls = receiver.read_back_calls();
    let journal_after_recovery = orch.database().get_journal("idem-1")?;

    let claim = orch
        .claim_next(PROJECT, "worker-2", 30, &clock, &redactor)?
        .ok_or("re-claim missing")?;
    let mut draft = CheckpointDraft::minimal(2, "resume after crash", "complete task");
    draft
        .progress
        .push("effect reconciled without replay".to_string());
    draft.external_effects.push("idem-1".to_string());
    orch.checkpoint(PROJECT, "task-1", &draft, &clock, &redactor)?;
    let before_finish = orch.database().get_task(PROJECT, "task-1")?;
    let completed = orch.finish(
        &FinishRequest {
            project_id: PROJECT,
            task_id: "task-1",
            expected_version: before_finish.version,
            proof: LeaseProof {
                owner: "worker-2",
                lease_epoch: claim.lease.lease_epoch,
            },
            outcome: FinishOutcome::Completed,
        },
        &clock,
        &redactor,
    )?;
    let final_applied = receiver.applied_count("idem-1")?;
    let history = orch.database().list_checkpoint_history(PROJECT, "task-1")?;
    let final_attempts = orch.database().list_attempts(PROJECT, "task-1")?;
    let final_attempt_ended = final_attempts
        .last()
        .and_then(|attempt| attempt.ended_at)
        .is_some();
    let (event_count, event_labels) = event_summary(&orch, PROJECT, "task-1")?;
    let baseline = uninterrupted_baseline()?;

    Ok(json!({
        "crash_exit_code": 86,
        "status_after_crash": task_after_crash.status.as_str(),
        "journal_after_crash": journal_after_crash.state.as_str(),
        "applied_after_crash": applied_after_crash,
        "recovery_resumed": report.resumed,
        "recovery_blocked": report.blocked,
        "recovery_terminal_skipped": report.terminal_skipped,
        "journal_after_recovery": journal_after_recovery.state.as_str(),
        "recovery_dispatch_calls": recovery_dispatch_calls,
        "recovery_read_back_calls": recovery_read_back_calls,
        "claim_owner": claim.lease.owner,
        "claim_epoch": claim.lease.lease_epoch,
        "checkpoint_versions": history.iter().map(|item| item.version).collect::<Vec<_>>(),
        "final_status": completed.status.as_str(),
        "final_attempt_ended": final_attempt_ended,
        "applied_final": final_applied,
        "event_count": event_count,
        "event_labels": event_labels,
        "baseline_applied": baseline.0,
        "baseline_final_status": baseline.1,
        "baseline_event_count": baseline.2
    }))
}

fn uninterrupted_baseline() -> Result<(u64, &'static str, usize), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let db_path = dir.path().join("baseline.sqlite");
    let receiver_path = dir.path().join("baseline-receiver.sqlite");
    let clock = FixedClock::new(NOW);
    let redactor = Redactor::empty();
    let mut orch = new_orchestrator(&db_path, &clock)?;
    orch.database_mut()
        .create_task(PROJECT, "task-1", &clock, &redactor)?;
    let claim = orch
        .claim_next(PROJECT, "worker-1", 30, &clock, &redactor)?
        .ok_or("baseline claim")?;
    orch.checkpoint(
        PROJECT,
        "task-1",
        &CheckpointDraft::minimal(1, "apply fixture effect once", "confirm effect"),
        &clock,
        &redactor,
    )?;
    let payload = json!({"action": "fixture-effect"});
    orch.database_mut().prepare_effect(
        &NewEffect {
            project_id: PROJECT,
            task_id: "task-1",
            idem_key: "idem-1",
            effect_id: "effect-1",
            payload: &payload,
        },
        &clock,
        &redactor,
    )?;
    orch.database_mut()
        .mark_dispatched("idem-1", &clock, &redactor)?;
    let mut receiver = SqliteEffectReceiver::open(&receiver_path, ReadBackMode::Authoritative)?;
    let payload_json = serde_json::to_string(&payload)?;
    let receipt = receiver.dispatch("idem-1", "effect-1", &payload_json)?;
    orch.database_mut()
        .confirm_effect("idem-1", &receipt, &clock, &redactor)?;
    let mut draft = CheckpointDraft::minimal(2, "resume after crash", "complete task");
    draft
        .progress
        .push("effect reconciled without replay".to_string());
    draft.external_effects.push("idem-1".to_string());
    orch.checkpoint(PROJECT, "task-1", &draft, &clock, &redactor)?;
    let before_finish = orch.database().get_task(PROJECT, "task-1")?;
    let completed = orch.finish(
        &FinishRequest {
            project_id: PROJECT,
            task_id: "task-1",
            expected_version: before_finish.version,
            proof: LeaseProof {
                owner: "worker-1",
                lease_epoch: claim.lease.lease_epoch,
            },
            outcome: FinishOutcome::Completed,
        },
        &clock,
        &redactor,
    )?;
    let applied = receiver.applied_count("idem-1")?;
    let (event_count, _) = event_summary(&orch, PROJECT, "task-1")?;
    Ok((applied, completed.status.as_str(), event_count))
}

fn controls_recovery() -> Result<Value, Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let db_path = dir.path().join("orchestrator.sqlite");
    let clock = FixedClock::new(NOW);
    let redactor = Redactor::empty();
    let mut orch = new_orchestrator(&db_path, &clock)?;
    // Create and lease the stale-running task first so it owns the earliest
    // FIFO position and can be claimed without contending with another queued
    // task.
    orch.database_mut()
        .create_task(PROJECT, "stale-running", &clock, &redactor)?;
    let stale_claim = orch
        .claim_next(PROJECT, "dead-worker", 10, &clock, &redactor)?
        .ok_or("stale claim missing")?;
    if stale_claim.task.task_id != "stale-running" {
        return Err("stale-running was not claimed".into());
    }
    orch.checkpoint(
        PROJECT,
        "stale-running",
        &CheckpointDraft::minimal(1, "stale lease mid task", "reclaim and resume"),
        &clock,
        &redactor,
    )?;
    orch.database_mut()
        .create_task(PROJECT, "active-lease", &clock, &redactor)?;
    let active_claim = orch
        .claim_next(PROJECT, "live-worker", 100, &clock, &redactor)?
        .ok_or("active lease claim missing")?;
    if active_claim.task.task_id != "active-lease" {
        return Err("active-lease was not claimed".into());
    }
    for task in [
        "eligible",
        "paused-task",
        "stopped-task",
        "cancelled-task",
        "blocked-task",
        "waiting-task",
        "failed-task",
        "restart-task",
    ] {
        orch.database_mut()
            .create_task(PROJECT, task, &clock, &redactor)?;
    }

    let (paused_checkpoint, paused_returned) = orch.pause(
        PROJECT,
        "paused-task",
        1,
        &CheckpointDraft::minimal(1, "paused fixture", "resume paused fixture"),
        &clock,
        &redactor,
    )?;
    orch.stop(PROJECT, "stopped-task", 1, None, &clock, &redactor)?;
    orch.cancel(PROJECT, "cancelled-task", 1, &clock, &redactor)?;
    orch.block(
        PROJECT,
        "blocked-task",
        1,
        "grant_revoked",
        &clock,
        &redactor,
    )?;
    orch.wait(
        &WaitRequest {
            project_id: PROJECT,
            task_id: "waiting-task",
            expected_version: 1,
            reason: WaitReason::Approval,
            resume_policy: ResumePolicy::Manual,
            next_eligible_at: Some(NOW + 100),
        },
        &clock,
        &redactor,
    )?;
    for (task_id, reason) in [
        ("waiting-input", WaitReason::Input),
        ("waiting-credential", WaitReason::Credential),
        ("waiting-quota", WaitReason::Quota),
        ("waiting-budget", WaitReason::Budget),
        ("waiting-dependency", WaitReason::Dependency),
        ("waiting-resource", WaitReason::Resource),
    ] {
        orch.database_mut()
            .create_task(PROJECT, task_id, &clock, &redactor)?;
        orch.wait(
            &WaitRequest {
                project_id: PROJECT,
                task_id,
                expected_version: 1,
                reason,
                resume_policy: ResumePolicy::Manual,
                next_eligible_at: Some(NOW),
            },
            &clock,
            &redactor,
        )?;
    }

    orch.checkpoint(
        PROJECT,
        "failed-task",
        &CheckpointDraft::minimal(1, "failed evidence kept", "retry from evidence"),
        &clock,
        &redactor,
    )?;
    let payload = json!({"action": "retained-effect"});
    orch.database_mut().prepare_effect(
        &NewEffect {
            project_id: PROJECT,
            task_id: "failed-task",
            idem_key: "idem-retained",
            effect_id: "effect-retained",
            payload: &payload,
        },
        &clock,
        &redactor,
    )?;
    orch.database_mut()
        .mark_dispatched("idem-retained", &clock, &redactor)?;
    let retained_receipt = json!({"effect_id": "effect-retained", "idem_key": "idem-retained"});
    orch.database_mut()
        .confirm_effect("idem-retained", &retained_receipt, &clock, &redactor)?;
    fail_via_transition(&mut orch, "failed-task", "failed evidence kept")?;

    orch.checkpoint(
        PROJECT,
        "restart-task",
        &CheckpointDraft::minimal(1, "restart evidence kept", "restart with new settings"),
        &clock,
        &redactor,
    )?;
    fail_via_transition(&mut orch, "restart-task", "restart evidence kept")?;
    orch.database_mut()
        .create_task(PROJECT, "retrying-due", &clock, &redactor)?;
    orch.retry_later(
        PROJECT,
        "retrying-due",
        1,
        Some(NOW + 10),
        &clock,
        &redactor,
    )?;
    orch.database_mut()
        .create_task(PROJECT, "retrying-not-due", &clock, &redactor)?;
    orch.retry_later(
        PROJECT,
        "retrying-not-due",
        1,
        Some(NOW + 100),
        &clock,
        &redactor,
    )?;

    clock.advance(20);
    let mut receiver = SqliteEffectReceiver::open(
        dir.path().join("receiver.sqlite"),
        ReadBackMode::Authoritative,
    )?;
    let checks = [
        "stale-running",
        "eligible",
        "active-lease",
        "paused-task",
        "stopped-task",
        "cancelled-task",
        "blocked-task",
        "waiting-task",
        "waiting-input",
        "waiting-credential",
        "waiting-quota",
        "waiting-budget",
        "waiting-dependency",
        "waiting-resource",
        "failed-task",
        "restart-task",
        "retrying-due",
        "retrying-not-due",
    ]
    .into_iter()
    .map(|task| (task.to_string(), TaskRevalidation::all_clear()))
    .collect::<HashMap<_, _>>();
    let report = orch.recover(PROJECT, &mut receiver, &checks, None, &clock, &redactor)?;

    let forbidden_draft = CheckpointDraft::minimal(1, "must not persist", "must not persist");
    let cancelled_before = orch.database().get_task(PROJECT, "cancelled-task")?;
    let cancelled_events_before = event_summary(&orch, PROJECT, "cancelled-task")?.0;
    let pause_terminal_error = error_label(orch.pause(
        PROJECT,
        "cancelled-task",
        cancelled_before.version,
        &forbidden_draft,
        &clock,
        &redactor,
    ));
    let cancelled_after = orch.database().get_task(PROJECT, "cancelled-task")?;
    let pause_terminal_checkpoint_absent = orch
        .database()
        .latest_checkpoint_version(PROJECT, "cancelled-task")?
        .is_none();
    let pause_terminal_version_unchanged = cancelled_after.version == cancelled_before.version;
    let pause_terminal_events_unchanged =
        event_summary(&orch, PROJECT, "cancelled-task")?.0 == cancelled_events_before;
    let blocked_before = orch.database().get_task(PROJECT, "blocked-task")?;
    let blocked_events_before = event_summary(&orch, PROJECT, "blocked-task")?.0;
    let stop_blocked_error = error_label(orch.stop(
        PROJECT,
        "blocked-task",
        blocked_before.version,
        Some(&forbidden_draft),
        &clock,
        &redactor,
    ));
    let blocked_after = orch.database().get_task(PROJECT, "blocked-task")?;
    let stop_blocked_checkpoint_absent = orch
        .database()
        .latest_checkpoint_version(PROJECT, "blocked-task")?
        .is_none();
    let stop_blocked_version_unchanged = blocked_after.version == blocked_before.version;
    let stop_blocked_events_unchanged =
        event_summary(&orch, PROJECT, "blocked-task")?.0 == blocked_events_before;

    let paused_task = orch.database().get_task(PROJECT, "paused-task")?;
    let resumed_paused = orch.resume(
        PROJECT,
        "paused-task",
        paused_task.version,
        &clock,
        &redactor,
    )?;

    let stopped_task = orch.database().get_task(PROJECT, "stopped-task")?;
    let stopped_resume_without_checkpoint = error_label(orch.resume(
        PROJECT,
        "stopped-task",
        stopped_task.version,
        &clock,
        &redactor,
    ));
    orch.checkpoint(
        PROJECT,
        "stopped-task",
        &CheckpointDraft::minimal(1, "stopped fixture", "resume stopped fixture"),
        &clock,
        &redactor,
    )?;
    let stopped_task = orch.database().get_task(PROJECT, "stopped-task")?;
    let resumed_stopped = orch.resume(
        PROJECT,
        "stopped-task",
        stopped_task.version,
        &clock,
        &redactor,
    )?;

    let failed_task = orch.database().get_task(PROJECT, "failed-task")?;
    let retried = orch.retry(
        PROJECT,
        "failed-task",
        failed_task.version,
        None,
        &clock,
        &redactor,
    )?;
    let failed_attempts = orch.database().list_attempts(PROJECT, "failed-task")?;
    let failed_checkpoint = orch
        .database()
        .latest_checkpoint_version(PROJECT, "failed-task")?;
    let retained_journal = orch.database().get_journal("idem-retained")?;

    let restart_task = orch.database().get_task(PROJECT, "restart-task")?;
    let restart_non_object = error_label(orch.restart(
        PROJECT,
        "restart-task",
        restart_task.version,
        &json!("not-an-object"),
        &clock,
        &redactor,
    ));
    let restart_unchanged = error_label(orch.restart(
        PROJECT,
        "restart-task",
        restart_task.version,
        &json!({}),
        &clock,
        &redactor,
    ));
    let restarted = orch.restart(
        PROJECT,
        "restart-task",
        restart_task.version,
        &json!({"model": "fixture-b"}),
        &clock,
        &redactor,
    )?;
    let restart_attempts = orch.database().list_attempts(PROJECT, "restart-task")?;
    let restart_checkpoint = orch
        .database()
        .latest_checkpoint_version(PROJECT, "restart-task")?;

    let next_claim = orch
        .claim_next(PROJECT, "worker-1", 30, &clock, &redactor)?
        .ok_or("claim after controls missing")?;

    Ok(json!({
        "recovery_resumed": report.resumed,
        "recovery_blocked": report.blocked,
        "recovery_terminal_skipped": report.terminal_skipped,
        "pause_returned_step": paused_returned.step,
        "pause_returned_version": paused_returned.version,
        "pause_checkpoint_step": paused_checkpoint.step,
        "pause_checkpoint_version": paused_checkpoint.version,
        "paused_resume_status": resumed_paused.status.as_str(),
        "stopped_resume_without_checkpoint": stopped_resume_without_checkpoint,
        "stopped_resume_status": resumed_stopped.status.as_str(),
        "retry_status": retried.status.as_str(),
        "retry_attempt": retried.attempt,
        "retry_modes": failed_attempts.iter().map(|attempt| attempt.mode.as_str()).collect::<Vec<_>>(),
        "retry_settings": retried_settings(&failed_attempts),
        "retry_checkpoint_goal": failed_checkpoint.and_then(|item| item.state.get("goal").cloned()),
        "retry_journal_state": retained_journal.state.as_str(),
        "restart_non_object": restart_non_object,
        "restart_unchanged": restart_unchanged,
        "pause_terminal_error": pause_terminal_error,
        "pause_terminal_checkpoint_absent": pause_terminal_checkpoint_absent,
        "pause_terminal_version_unchanged": pause_terminal_version_unchanged,
        "pause_terminal_events_unchanged": pause_terminal_events_unchanged,
        "stop_blocked_error": stop_blocked_error,
        "stop_blocked_checkpoint_absent": stop_blocked_checkpoint_absent,
        "stop_blocked_version_unchanged": stop_blocked_version_unchanged,
        "stop_blocked_events_unchanged": stop_blocked_events_unchanged,
        "restart_status": restarted.status.as_str(),
        "restart_attempt": restarted.attempt,
        "restart_modes": restart_attempts.iter().map(|attempt| attempt.mode.as_str()).collect::<Vec<_>>(),
        "restart_settings": restarted_settings(&restart_attempts),
        "restart_checkpoint_goal": restart_checkpoint.and_then(|item| item.state.get("goal").cloned()),
        "next_claim": next_claim.task.task_id,
        "cancelled_status": orch.database().get_task(PROJECT, "cancelled-task")?.status.as_str(),
        "blocked_status": orch.database().get_task(PROJECT, "blocked-task")?.status.as_str(),
        "waiting_status": orch.database().get_task(PROJECT, "waiting-task")?.status.as_str()
    }))
}

fn fail_via_transition(
    orch: &mut Orchestrator,
    task_id: &str,
    reason: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let clock = FixedClock::new(NOW);
    let redactor = Redactor::empty();
    let task = orch.database().get_task(PROJECT, task_id)?;
    orch.database_mut().transition_task(
        &Transition {
            project_id: PROJECT,
            task_id,
            expected_version: task.version,
            new_status: TaskStatus::Failed,
            wait_reason: None,
            step: None,
            events: vec![NewEvent::new(
                EventType::TaskStatusChanged,
                json!({"from": task.status.as_str(), "to": "failed", "reason": reason}),
            )],
        },
        &clock,
        &redactor,
    )?;
    Ok(())
}

fn retried_settings(attempts: &[impkeeper_storage::TaskAttempt]) -> Value {
    attempts
        .last()
        .map(|attempt| attempt.settings.clone())
        .unwrap_or(Value::Null)
}

fn restarted_settings(attempts: &[impkeeper_storage::TaskAttempt]) -> Value {
    retried_settings(attempts)
}

fn authority_blocks() -> Result<Value, Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let db_path = dir.path().join("orchestrator.sqlite");
    let env = security_environment(dir.path())?;
    let clock = env.clock.as_ref();
    let approvals = env.approvals;
    let broker = env.broker;
    let redactor = Redactor::empty();
    let mut orch = new_orchestrator(&db_path, clock)?;
    let cases = [
        "block-deadline",
        "block-budget",
        "block-grant",
        "block-grant-missing",
        "block-grant-denied",
        "block-grant-consumed",
        "block-grant-expired",
        "block-grant-approval",
        "block-approval",
        "block-approval-pending",
        "block-approval-pending-expired",
        "block-approval-denied",
        "block-approval-missing",
        "block-approval-scope",
        "block-credential",
        "block-provider",
        "block-dependency",
        "clear",
        "missing",
    ];
    for task in cases {
        orch.database_mut()
            .create_task(PROJECT, task, clock, &redactor)?;
    }
    let approval_valid = approve_scope(&approvals, "clear", None)?;
    let approval_expired = approve_scope(&approvals, "block-approval", Some(NOW + 10))?;
    let approval_pending = submit_pending(&approvals, "block-approval-pending", None)?;
    let approval_pending_expired =
        submit_pending(&approvals, "block-approval-pending-expired", Some(NOW + 10))?;
    let approval_denied = submit_pending(&approvals, "block-approval-denied", None)?;
    approvals.deny(&approval_denied)?;
    let approval_scope = approve_scope_project(&approvals, "other-project", "other-task", None)?;
    let approval_grant = approve_scope(&approvals, "block-grant-approval", Some(NOW + 10))?;
    broker.store_grant(fixture_grant(
        "grant-valid",
        Some("clear"),
        "cred-active",
        None,
    ))?;
    broker.store_grant(fixture_grant(
        "grant-revoked",
        Some("block-grant"),
        "cred-active",
        None,
    ))?;
    broker.revoke_grant("grant-revoked")?;
    let mut denied_grant = fixture_grant(
        "grant-denied",
        Some("block-grant-denied"),
        "cred-active",
        None,
    );
    denied_grant.project_id = "other-project".to_string();
    broker.store_grant(denied_grant)?;
    let mut consumed_grant = fixture_grant(
        "grant-consumed",
        Some("block-grant-consumed"),
        "cred-active",
        None,
    );
    consumed_grant.consumed = true;
    broker.store_grant(consumed_grant)?;
    broker.store_grant(fixture_grant(
        "grant-expired",
        Some("block-grant-expired"),
        "cred-active",
        Some(NOW + 10),
    ))?;
    let mut grant_approval = fixture_grant(
        "grant-approval",
        Some("block-grant-approval"),
        "cred-active",
        None,
    );
    grant_approval.approval_id = Some(approval_grant);
    broker.store_grant(grant_approval)?;

    let mut refs = HashMap::new();
    for task in cases {
        refs.insert(task.to_string(), TaskAuthorityRefs::default());
    }
    if let Some(entry) = refs.get_mut("clear") {
        entry.approval_ids = vec![approval_valid];
        entry.grant_ids = vec!["grant-valid".to_string()];
        entry.credential_id = Some("cred-active".to_string());
    }
    if let Some(entry) = refs.get_mut("block-grant") {
        entry.grant_ids = vec!["grant-revoked".to_string()];
        entry.credential_id = Some("missing-cred".to_string());
    }
    if let Some(entry) = refs.get_mut("block-grant-missing") {
        entry.grant_ids = vec!["missing-grant".to_string()];
    }
    if let Some(entry) = refs.get_mut("block-grant-denied") {
        entry.grant_ids = vec!["grant-denied".to_string()];
    }
    if let Some(entry) = refs.get_mut("block-grant-consumed") {
        entry.grant_ids = vec!["grant-consumed".to_string()];
    }
    if let Some(entry) = refs.get_mut("block-grant-expired") {
        entry.grant_ids = vec!["grant-expired".to_string()];
    }
    if let Some(entry) = refs.get_mut("block-grant-approval") {
        entry.grant_ids = vec!["grant-approval".to_string()];
    }
    if let Some(entry) = refs.get_mut("block-approval") {
        entry.approval_ids = vec![approval_expired];
    }
    if let Some(entry) = refs.get_mut("block-approval-pending") {
        entry.approval_ids = vec![approval_pending];
    }
    if let Some(entry) = refs.get_mut("block-approval-pending-expired") {
        entry.approval_ids = vec![approval_pending_expired];
    }
    if let Some(entry) = refs.get_mut("block-approval-denied") {
        entry.approval_ids = vec![approval_denied];
    }
    if let Some(entry) = refs.get_mut("block-approval-missing") {
        entry.approval_ids = vec!["missing-approval".to_string()];
    }
    if let Some(entry) = refs.get_mut("block-approval-scope") {
        entry.approval_ids = vec![approval_scope];
    }
    if let Some(entry) = refs.get_mut("block-credential") {
        entry.credential_id = Some("missing-cred".to_string());
    }

    let mut checks = HashMap::new();
    for task in cases.iter().filter(|task| **task != "missing") {
        checks.insert(task.to_string(), TaskRevalidation::all_clear());
    }
    let deadline = checks.get_mut("block-deadline").ok_or("check missing")?;
    deadline.deadline_unix = Some(NOW + 10);
    deadline.provider_available = false;
    let budget = checks.get_mut("block-budget").ok_or("check missing")?;
    budget.budget_remaining = Some(0);
    budget.dependencies_met = false;
    let provider = checks.get_mut("block-provider").ok_or("check missing")?;
    provider.provider_available = false;
    provider.dependencies_met = false;
    let dependency = checks.get_mut("block-dependency").ok_or("check missing")?;
    dependency.dependencies_met = false;

    // Advance past the approved approval's expiry to test stale authority.
    clock.advance(20);
    let authority = RecoveryAuthority {
        stores: AuthorityStores {
            approvals: &approvals,
            broker: &broker,
        },
        refs: &refs,
    };
    let mut receiver = SqliteEffectReceiver::open(
        dir.path().join("receiver.sqlite"),
        ReadBackMode::Authoritative,
    )?;
    let report = orch.recover(
        PROJECT,
        &mut receiver,
        &checks,
        Some(&authority),
        clock,
        &redactor,
    )?;
    let mut statuses = BTreeMap::new();
    let mut wait_reasons = BTreeMap::new();
    for task in cases {
        let loaded = orch.database().get_task(PROJECT, task)?;
        statuses.insert(task.to_string(), loaded.status.as_str().to_string());
        wait_reasons.insert(task.to_string(), loaded.wait_reason.clone());
    }
    let claim = orch
        .claim_next(PROJECT, "worker-1", 30, clock, &redactor)?
        .ok_or("claim missing")?;
    let second_claim = orch.claim_next(PROJECT, "worker-1", 30, clock, &redactor)?;

    Ok(json!({
        "recovery_resumed": report.resumed,
        "recovery_blocked": report.blocked,
        "recovery_terminal_skipped": report.terminal_skipped,
        "statuses": statuses,
        "wait_reasons": wait_reasons,
        "claim": claim.task.task_id,
        "second_claim_none": second_claim.is_none(),
        "clear_credential_state": format!("{:?}", broker.credential_state(PROJECT, "cred-active")),
        "missing_credential_state": format!("{:?}", broker.credential_state(PROJECT, "missing-cred"))
    }))
}

struct JournalCase {
    mode: ReadBackMode,
    apply_before: bool,
    force_status: Option<TaskStatus>,
    second_recovery: bool,
    block_revalidation: bool,
}

fn journal_recovery() -> Result<Value, Box<dyn std::error::Error>> {
    Ok(json!({
        "withheld": run_journal_case(&JournalCase {
            mode: ReadBackMode::Withheld,
            apply_before: true,
            force_status: None,
            second_recovery: true,
            block_revalidation: false,
        })?,
        "ambiguous": run_journal_case(&JournalCase {
            mode: ReadBackMode::Ambiguous,
            apply_before: true,
            force_status: None,
            second_recovery: true,
            block_revalidation: false,
        })?,
        "not-applied": run_journal_case(&JournalCase {
            mode: ReadBackMode::Authoritative,
            apply_before: false,
            force_status: None,
            second_recovery: false,
            block_revalidation: false,
        })?,
        "revalidation-before-replay": run_journal_case(&JournalCase {
            mode: ReadBackMode::Authoritative,
            apply_before: false,
            force_status: None,
            second_recovery: false,
            block_revalidation: true,
        })?,
        "queued-uncertain": run_journal_case(&JournalCase {
            mode: ReadBackMode::Authoritative,
            apply_before: false,
            force_status: Some(TaskStatus::Queued),
            second_recovery: false,
            block_revalidation: false,
        })?,
        "paused-uncertain": run_journal_case(&JournalCase {
            mode: ReadBackMode::Authoritative,
            apply_before: false,
            force_status: Some(TaskStatus::Paused),
            second_recovery: false,
            block_revalidation: false,
        })?
    }))
}

fn run_journal_case(case: &JournalCase) -> Result<Value, Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let db_path = dir.path().join("orchestrator.sqlite");
    let receiver_path = dir.path().join("receiver.sqlite");
    let clock = FixedClock::new(NOW);
    let redactor = Redactor::empty();
    let mut orch = new_orchestrator(&db_path, &clock)?;
    orch.database_mut()
        .create_task(PROJECT, "task-1", &clock, &redactor)?;
    let payload = json!({"action": "journal-effect"});
    orch.database_mut().prepare_effect(
        &NewEffect {
            project_id: PROJECT,
            task_id: "task-1",
            idem_key: "idem-1",
            effect_id: "effect-1",
            payload: &payload,
        },
        &clock,
        &redactor,
    )?;
    orch.database_mut()
        .mark_dispatched("idem-1", &clock, &redactor)?;
    let payload_json = serde_json::to_string(&payload)?;
    let mut receiver = SqliteEffectReceiver::open(&receiver_path, case.mode)?;
    if case.apply_before {
        let _receipt = receiver.dispatch("idem-1", "effect-1", &payload_json)?;
    }
    if let Some(target) = case.force_status {
        orch.database_mut().mark_effect_uncertain(
            "idem-1",
            "fixture_uncertain",
            &clock,
            &redactor,
        )?;
        let task = orch.database().get_task(PROJECT, "task-1")?;
        orch.database_mut().transition_task(
            &Transition {
                project_id: PROJECT,
                task_id: "task-1",
                expected_version: task.version,
                new_status: target,
                wait_reason: None,
                step: None,
                events: vec![NewEvent::new(
                    EventType::TaskStatusChanged,
                    json!({"from": task.status.as_str(), "to": target.as_str(), "reason": "fixture_force_status"}),
                )],
            },
            &clock,
            &redactor,
        )?;
    }
    let mut checks = HashMap::new();
    let mut check = TaskRevalidation::all_clear();
    if case.block_revalidation {
        check.deadline_unix = Some(NOW);
    }
    checks.insert("task-1".to_string(), check);
    let dispatch_before = receiver.dispatch_calls();
    let read_backs_before = receiver.read_back_calls();
    let report = orch.recover(PROJECT, &mut receiver, &checks, None, &clock, &redactor)?;
    let recovery_dispatch_calls = receiver.dispatch_calls() - dispatch_before;
    let recovery_read_back_calls = receiver.read_back_calls() - read_backs_before;
    let task = orch.database().get_task(PROJECT, "task-1")?;
    let journal = orch.database().get_journal("idem-1")?;
    let claim = orch.claim_next(PROJECT, "worker-1", 30, &clock, &redactor)?;
    let mut out = json!({
        "blocked": report.blocked,
        "resumed": report.resumed,
        "status": task.status.as_str(),
        "wait_reason": task.wait_reason,
        "next_eligible_at": task.next_eligible_at,
        "journal": journal.state.as_str(),
        "dispatch_calls": receiver.dispatch_calls(),
        "read_back_calls": receiver.read_back_calls(),
        "recovery_dispatch_calls": recovery_dispatch_calls,
        "recovery_read_back_calls": recovery_read_back_calls,
        "applied_count": receiver.applied_count("idem-1")?,
        "claim_after": claim.map(|claimed| claimed.task.task_id)
    });
    if case.second_recovery {
        let mut receiver = SqliteEffectReceiver::open(&receiver_path, ReadBackMode::Authoritative)?;
        let report = orch.recover(PROJECT, &mut receiver, &checks, None, &clock, &redactor)?;
        let task = orch.database().get_task(PROJECT, "task-1")?;
        let journal = orch.database().get_journal("idem-1")?;
        out["second_blocked"] = json!(report.blocked);
        out["second_status"] = json!(task.status.as_str());
        out["second_journal"] = json!(journal.state.as_str());
        out["second_dispatch_calls"] = json!(receiver.dispatch_calls());
        out["second_read_back_calls"] = json!(receiver.read_back_calls());
        out["second_applied_count"] = json!(receiver.applied_count("idem-1")?);
    }
    Ok(out)
}

fn steering_invalidation() -> Result<Value, Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let db_path = dir.path().join("orchestrator.sqlite");
    let env = security_environment(dir.path())?;
    let clock = env.clock.as_ref();
    let approvals = env.approvals;
    let broker = env.broker;
    let redactor = Redactor::empty();
    let mut orch = new_orchestrator(&db_path, clock)?;
    orch.database_mut()
        .create_task(PROJECT, "steer-target", clock, &redactor)?;
    orch.database_mut()
        .create_task(PROJECT, "unaffected", clock, &redactor)?;
    orch.database_mut()
        .create_task(PROJECT, "steer-db-only", clock, &redactor)?;
    for step in [1, 3, 5] {
        let draft = CheckpointDraft::minimal(
            step,
            "steering fixture task",
            "resume after steering verification",
        );
        orch.checkpoint(PROJECT, "steer-target", &draft, clock, &redactor)?;
    }
    let approval_a = approve_scope(&approvals, "unaffected", None)?;
    let approval_b = approve_scope(&approvals, "steer-target", None)?;
    let approval_c = approve_scope(&approvals, "steer-db-only", None)?;
    let before = orch.database().get_task(PROJECT, "steer-target")?;
    let update = SteerUpdate {
        from_step: 3,
        invalidated_steps: vec![3],
        invalidated_approvals: vec![approval_b.clone()],
        note: Some("refocus step 3".to_string()),
    };
    let (record, after) = orch.steer(
        PROJECT,
        "steer-target",
        before.version,
        &update,
        Some(&approvals),
        clock,
        &redactor,
    )?;
    let (db_only_record, _db_only_task) = orch.steer(
        PROJECT,
        "steer-db-only",
        1,
        &SteerUpdate {
            from_step: 0,
            invalidated_steps: vec![],
            invalidated_approvals: vec![approval_c.clone()],
            note: Some("db only".to_string()),
        },
        None,
        clock,
        &redactor,
    )?;
    let step_below = error_label(orch.steer(
        PROJECT,
        "steer-target",
        after.version,
        &SteerUpdate {
            from_step: 4,
            invalidated_steps: vec![3],
            invalidated_approvals: vec![],
            note: Some("invalid".to_string()),
        },
        None,
        clock,
        &redactor,
    ));
    let duplicate = error_label(orch.steer(
        PROJECT,
        "steer-target",
        after.version,
        &SteerUpdate {
            from_step: 3,
            invalidated_steps: vec![3, 3],
            invalidated_approvals: vec![],
            note: Some("invalid".to_string()),
        },
        None,
        clock,
        &redactor,
    ));
    let stale = error_label(orch.steer(
        PROJECT,
        "steer-target",
        before.version,
        &update,
        Some(&approvals),
        clock,
        &redactor,
    ));
    let history = orch
        .database()
        .list_checkpoint_history(PROJECT, "steer-target")?;
    let checkpoint_steps: Vec<i64> = history.iter().map(|item| item.step).collect();
    let checkpoint_versions: Vec<u32> = history.iter().map(|item| item.version).collect();
    let latest_step = history.last().map(|item| item.step);
    let steering_history = orch.database().list_steering(PROJECT, "steer-target")?;
    let latest_steering = orch.database().latest_steering(PROJECT, "steer-target")?;
    let events = match orch.database().replay(PROJECT, "steer-target", None)? {
        ReplayOutcome::Events(page) => page.events,
        ReplayOutcome::ResyncRequired { .. } => Vec::new(),
    };
    let steered_events = events
        .iter()
        .filter(|event| event.event_type == EventType::TaskSteered)
        .count();

    let mut checks = HashMap::new();
    checks.insert("steer-target".to_string(), TaskRevalidation::all_clear());
    checks.insert("unaffected".to_string(), TaskRevalidation::all_clear());
    checks.insert("steer-db-only".to_string(), TaskRevalidation::all_clear());
    let mut refs = HashMap::new();
    refs.insert(
        "steer-target".to_string(),
        TaskAuthorityRefs {
            approval_ids: vec![approval_b.clone()],
            ..TaskAuthorityRefs::default()
        },
    );
    refs.insert(
        "unaffected".to_string(),
        TaskAuthorityRefs {
            approval_ids: vec![approval_a.clone()],
            ..TaskAuthorityRefs::default()
        },
    );
    refs.insert(
        "steer-db-only".to_string(),
        TaskAuthorityRefs {
            approval_ids: vec![approval_c.clone()],
            ..TaskAuthorityRefs::default()
        },
    );
    let authority = RecoveryAuthority {
        stores: AuthorityStores {
            approvals: &approvals,
            broker: &broker,
        },
        refs: &refs,
    };
    let mut receiver = SqliteEffectReceiver::open(
        dir.path().join("receiver.sqlite"),
        ReadBackMode::Authoritative,
    )?;
    let report = orch.recover(
        PROJECT,
        &mut receiver,
        &checks,
        Some(&authority),
        clock,
        &redactor,
    )?;
    let steer_status = orch.database().get_task(PROJECT, "steer-target")?;
    let unaffected_status = orch.database().get_task(PROJECT, "unaffected")?;
    let db_only_status = orch.database().get_task(PROJECT, "steer-db-only")?;
    let claim = orch
        .claim_next(PROJECT, "worker-1", 30, clock, &redactor)?
        .map(|claimed| claimed.task.task_id);

    Ok(json!({
        "record": record,
        "task_version": after.version,
        "steering_version": after.steering_version,
        "steering_history_len": steering_history.len(),
        "latest_steering": latest_steering,
        "checkpoint_versions": checkpoint_versions,
        "checkpoint_steps": checkpoint_steps,
        "latest_checkpoint_step": latest_step,
        "approval_a_status": approval_status_label(
            &approvals.get(&approval_a).ok_or("approval a missing")?.status
        ),
        "approval_b_status": approval_status_label(
            &approvals.get(&approval_b).ok_or("approval b missing")?.status
        ),
        "approval_c_status": approval_status_label(
            &approvals.get(&approval_c).ok_or("approval c missing")?.status
        ),
        "db_only_record_version": db_only_record.version,
        "db_only_status": db_only_status.status.as_str(),
        "db_only_wait_reason": db_only_status.wait_reason,
        "steered_event_count": steered_events,
        "step_below_from_step": step_below,
        "duplicate_step": duplicate,
        "stale_steer": stale,
        "recovery_resumed": report.resumed,
        "recovery_blocked": report.blocked,
        "steer_status": steer_status.status.as_str(),
        "steer_wait_reason": steer_status.wait_reason,
        "unaffected_status": unaffected_status.status.as_str(),
        "claim": claim
    }))
}

#[allow(clippy::too_many_arguments)]
fn setup_waiting_task(
    orch: &mut Orchestrator,
    clock: &FixedClock,
    redactor: &Redactor,
    task_id: &str,
    reason: WaitReason,
    policy: ResumePolicy,
    next_eligible_at: Option<i64>,
    with_checkpoint: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    orch.database_mut()
        .create_task(PROJECT, task_id, clock, redactor)?;
    if with_checkpoint {
        let draft = CheckpointDraft::minimal(
            1,
            &format!("waiting fixture {task_id}"),
            "resume waiting fixture",
        );
        orch.checkpoint(PROJECT, task_id, &draft, clock, redactor)?;
    }
    let task = orch.database().get_task(PROJECT, task_id)?;
    orch.wait(
        &WaitRequest {
            project_id: PROJECT,
            task_id,
            expected_version: task.version,
            reason,
            resume_policy: policy,
            next_eligible_at,
        },
        clock,
        redactor,
    )?;
    Ok(())
}

fn wait_revalidation() -> Result<Value, Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let db_path = dir.path().join("orchestrator.sqlite");
    let env = security_environment(dir.path())?;
    let clock_arc = env.clock;
    let clock = clock_arc.as_ref();
    let approvals = env.approvals;
    let broker = env.broker;
    let redactor = Redactor::empty();
    let mut orch = new_orchestrator(&db_path, clock)?;
    let tasks = [
        "wait-clear",
        "wait-not-due",
        "wait-manual",
        "wait-missing-checkpoint",
        "wait-approval-expired",
        "wait-approval-pending",
        "wait-grant-revoked",
        "wait-credential-missing",
        "wait-authority-missing",
        "wait-approval-no-refs",
        "wait-credential-no-id",
    ];
    setup_waiting_task(
        &mut orch,
        clock,
        &redactor,
        "wait-clear",
        WaitReason::Approval,
        ResumePolicy::Auto,
        Some(NOW),
        true,
    )?;
    setup_waiting_task(
        &mut orch,
        clock,
        &redactor,
        "wait-not-due",
        WaitReason::Credential,
        ResumePolicy::Auto,
        Some(NOW + 100),
        true,
    )?;
    setup_waiting_task(
        &mut orch,
        clock,
        &redactor,
        "wait-manual",
        WaitReason::Input,
        ResumePolicy::Manual,
        Some(NOW),
        true,
    )?;
    setup_waiting_task(
        &mut orch,
        clock,
        &redactor,
        "wait-missing-checkpoint",
        WaitReason::Input,
        ResumePolicy::Auto,
        Some(NOW),
        false,
    )?;
    setup_waiting_task(
        &mut orch,
        clock,
        &redactor,
        "wait-approval-expired",
        WaitReason::Approval,
        ResumePolicy::Auto,
        Some(NOW),
        true,
    )?;
    setup_waiting_task(
        &mut orch,
        clock,
        &redactor,
        "wait-approval-pending",
        WaitReason::Approval,
        ResumePolicy::Auto,
        Some(NOW),
        true,
    )?;
    setup_waiting_task(
        &mut orch,
        clock,
        &redactor,
        "wait-grant-revoked",
        WaitReason::Credential,
        ResumePolicy::Auto,
        Some(NOW),
        true,
    )?;
    setup_waiting_task(
        &mut orch,
        clock,
        &redactor,
        "wait-credential-missing",
        WaitReason::Credential,
        ResumePolicy::Auto,
        Some(NOW),
        true,
    )?;
    setup_waiting_task(
        &mut orch,
        clock,
        &redactor,
        "wait-authority-missing",
        WaitReason::Approval,
        ResumePolicy::Auto,
        Some(NOW),
        true,
    )?;
    setup_waiting_task(
        &mut orch,
        clock,
        &redactor,
        "wait-approval-no-refs",
        WaitReason::Approval,
        ResumePolicy::Auto,
        Some(NOW),
        true,
    )?;
    setup_waiting_task(
        &mut orch,
        clock,
        &redactor,
        "wait-credential-no-id",
        WaitReason::Credential,
        ResumePolicy::Auto,
        Some(NOW),
        true,
    )?;

    let approval_valid = approve_scope(&approvals, "wait-clear", None)?;
    let approval_expired = approve_scope(&approvals, "wait-approval-expired", Some(NOW + 10))?;
    let approval_pending = submit_pending(&approvals, "wait-approval-pending", None)?;
    broker.store_grant(fixture_grant(
        "grant-active",
        Some("wait-clear"),
        "cred-active",
        None,
    ))?;
    broker.store_grant(fixture_grant(
        "grant-revoked",
        Some("wait-grant-revoked"),
        "cred-active",
        None,
    ))?;
    broker.revoke_grant("grant-revoked")?;

    let mut refs = HashMap::new();
    for task in tasks {
        if task != "wait-authority-missing" {
            refs.insert(task.to_string(), TaskAuthorityRefs::default());
        }
    }
    if let Some(entry) = refs.get_mut("wait-clear") {
        entry.approval_ids = vec![approval_valid];
        entry.grant_ids = vec!["grant-active".to_string()];
    }
    if let Some(entry) = refs.get_mut("wait-approval-expired") {
        entry.approval_ids = vec![approval_expired];
    }
    if let Some(entry) = refs.get_mut("wait-approval-pending") {
        entry.approval_ids = vec![approval_pending];
    }
    if let Some(entry) = refs.get_mut("wait-grant-revoked") {
        entry.grant_ids = vec!["grant-revoked".to_string()];
        entry.credential_id = Some("cred-active".to_string());
    }
    if let Some(entry) = refs.get_mut("wait-credential-missing") {
        entry.credential_id = Some("missing-cred".to_string());
    }
    let mut checks = HashMap::new();
    for task in tasks {
        checks.insert(task.to_string(), TaskRevalidation::all_clear());
    }

    clock.advance(20);
    let (resumed_one, blocked_one) = {
        let authority = RecoveryAuthority {
            stores: AuthorityStores {
                approvals: &approvals,
                broker: &broker,
            },
            refs: &refs,
        };
        let mut receiver = SqliteEffectReceiver::open(
            dir.path().join("receiver-one.sqlite"),
            ReadBackMode::Authoritative,
        )?;
        let report = orch.recover(
            PROJECT,
            &mut receiver,
            &checks,
            Some(&authority),
            clock,
            &redactor,
        )?;
        (report.resumed, report.blocked)
    };
    let mut statuses_one = BTreeMap::new();
    let mut wait_reasons_one = BTreeMap::new();
    for task in tasks {
        let loaded = orch.database().get_task(PROJECT, task)?;
        statuses_one.insert(task.to_string(), loaded.status.as_str().to_string());
        wait_reasons_one.insert(task.to_string(), loaded.wait_reason.clone());
    }

    setup_waiting_task(
        &mut orch,
        clock,
        &redactor,
        "wait-credential-locked",
        WaitReason::Credential,
        ResumePolicy::Auto,
        Some(NOW),
        true,
    )?;
    refs.insert(
        "wait-credential-locked".to_string(),
        TaskAuthorityRefs {
            credential_id: Some("cred-active".to_string()),
            ..TaskAuthorityRefs::default()
        },
    );
    checks.insert(
        "wait-credential-locked".to_string(),
        TaskRevalidation::all_clear(),
    );
    broker.lock_vault();
    let (resumed_two, blocked_two) = {
        let authority = RecoveryAuthority {
            stores: AuthorityStores {
                approvals: &approvals,
                broker: &broker,
            },
            refs: &refs,
        };
        let mut receiver = SqliteEffectReceiver::open(
            dir.path().join("receiver-two.sqlite"),
            ReadBackMode::Authoritative,
        )?;
        let report = orch.recover(
            PROJECT,
            &mut receiver,
            &checks,
            Some(&authority),
            clock,
            &redactor,
        )?;
        (report.resumed, report.blocked)
    };
    let locked_task = orch
        .database()
        .get_task(PROJECT, "wait-credential-locked")?;
    let clear_task = orch.database().get_task(PROJECT, "wait-clear")?;

    setup_waiting_task(
        &mut orch,
        clock,
        &redactor,
        "wait-no-context",
        WaitReason::Approval,
        ResumePolicy::Auto,
        Some(NOW),
        true,
    )?;
    checks.insert("wait-no-context".to_string(), TaskRevalidation::all_clear());
    let mut receiver_three = SqliteEffectReceiver::open(
        dir.path().join("receiver-three.sqlite"),
        ReadBackMode::Authoritative,
    )?;
    let report_three = orch.recover(
        PROJECT,
        &mut receiver_three,
        &checks,
        None,
        clock,
        &redactor,
    )?;
    let no_context_task = orch.database().get_task(PROJECT, "wait-no-context")?;
    let claim = orch
        .claim_next(PROJECT, "worker-1", 30, clock, &redactor)?
        .map(|claimed| claimed.task.task_id);
    let second_claim = orch.claim_next(PROJECT, "worker-1", 30, clock, &redactor)?;
    let vault_locked = broker.vault_locked();
    let active_credential_state = format!("{:?}", broker.credential_state(PROJECT, "cred-active"));
    let _ = CredentialState::Locked;

    Ok(json!({
        "first_resumed": resumed_one,
        "first_blocked": blocked_one,
        "first_statuses": statuses_one,
        "first_wait_reasons": wait_reasons_one,
        "second_resumed": resumed_two,
        "second_blocked": blocked_two,
        "wait_clear_status": clear_task.status.as_str(),
        "wait_locked_status": locked_task.status.as_str(),
        "wait_locked_reason": locked_task.wait_reason,
        "vault_locked": vault_locked,
        "active_credential_state": active_credential_state,
        "without_authority_blocked": report_three.blocked,
        "without_authority_resumed": report_three.resumed,
        "wait_no_context_status": no_context_task.status.as_str(),
        "wait_no_context_reason": no_context_task.wait_reason,
        "claim": claim,
        "second_claim_none": second_claim.is_none()
    }))
}

fn delegation_reconciliation() -> Result<Value, Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("orchestrator.sqlite");
    let clock = FixedClock::new(NOW);
    let redactor = Redactor::empty();
    let mut orch = new_orchestrator(&path, &clock)?;
    orch.database_mut()
        .create_task(PROJECT, "task-1", &clock, &redactor)?;
    let claim = orch
        .claim_next(PROJECT, "worker-1", 30, &clock, &redactor)?
        .ok_or("claim missing")?;
    let fence = DelegationFence::from_claim(&claim)?;
    orch.database_mut()
        .start_delegation(fence, "active-required", true, &clock)?;
    orch.database_mut()
        .start_delegation(fence, "settled-optional", false, &clock)?;
    orch.database_mut().settle_delegation(
        fence,
        "settled-optional",
        DelegationState::Verified,
        &clock,
    )?;

    let active_slots = orch.list_delegations(PROJECT, "task-1", &clock)?;
    let active_interrupted = active_slots.iter().filter(|slot| slot.interrupted).count();
    let live_reconcile = error_label(orch.reconcile_delegation(
        PROJECT,
        "task-1",
        "active-required",
        DelegationState::Verified,
        &clock,
    ));

    clock.advance(31);
    drop(orch);
    let mut orch = new_orchestrator(&path, &clock)?;
    let interrupted_after_restart = orch.list_interrupted_delegations(PROJECT, &clock)?;
    let mut checks = HashMap::new();
    checks.insert("task-1".to_string(), TaskRevalidation::all_clear());
    let mut receiver = SqliteEffectReceiver::open(
        dir.path().join("receiver.sqlite"),
        ReadBackMode::Authoritative,
    )?;
    let report = orch.recover(PROJECT, &mut receiver, &checks, None, &clock, &redactor)?;
    let recovery_task = orch.database().get_task(PROJECT, "task-1")?;
    let after_recovery = orch.list_delegations(PROJECT, "task-1", &clock)?;
    let slot_after_recovery = after_recovery
        .iter()
        .find(|slot| slot.slot == "active-required")
        .ok_or("slot missing after recovery")?;
    let slot_state_after_recovery = slot_after_recovery.state.as_str();
    let interrupted_after_recovery = orch.list_interrupted_delegations(PROJECT, &clock)?.len();

    let task_before_reconcile = orch.database().get_task(PROJECT, "task-1")?;
    let reconciled = orch.reconcile_delegation(
        PROJECT,
        "task-1",
        "active-required",
        DelegationState::Verified,
        &clock,
    )?;
    let reconcile_changed_task =
        orch.database().get_task(PROJECT, "task-1")? != task_before_reconcile;
    let interrupted_after_reconcile = orch.list_interrupted_delegations(PROJECT, &clock)?.len();
    let repeat_reconcile = error_label(orch.reconcile_delegation(
        PROJECT,
        "task-1",
        "active-required",
        DelegationState::Verified,
        &clock,
    ));
    let queued_after_reconcile = orch.database_mut().retry_task(
        PROJECT,
        "task-1",
        task_before_reconcile.version,
        None,
        &clock,
        &redactor,
    )?;

    let next_claim = orch
        .claim_next(PROJECT, "worker-2", 30, &clock, &redactor)?
        .ok_or("replacement claim missing")?;
    let replay = match orch.database_mut().start_delegation(
        DelegationFence::from_claim(&next_claim)?,
        "active-required",
        true,
        &clock,
    ) {
        Ok(()) => "ok".to_string(),
        Err(error) => OrchestratorError::from(error).label().to_string(),
    };
    orch.database_mut().start_delegation(
        DelegationFence::from_claim(&next_claim)?,
        "replacement-work",
        true,
        &clock,
    )?;

    let new_slot_started = orch
        .list_delegations(PROJECT, "task-1", &clock)?
        .iter()
        .any(|slot| {
            slot.slot == "replacement-work"
                && slot.state == DelegationState::Started
                && !slot.interrupted
        });
    let summarize = |slot: &DelegationSlot| {
        json!({
            "task_id": slot.task_id,
            "slot": slot.slot,
            "attempt": slot.attempt,
            "required": slot.required,
            "state": slot.state.as_str(),
            "interrupted": slot.interrupted,
            "started_at": slot.started_at,
            "finished_at": slot.finished_at
        })
    };
    let restart_summary: Vec<Value> = interrupted_after_restart.iter().map(&summarize).collect();

    Ok(json!({
        "active_interrupted_count": active_interrupted,
        "live_reconcile": live_reconcile,
        "interrupted_after_restart": restart_summary,
        "recovery_resumed": report.resumed,
        "recovery_blocked": report.blocked,
        "recovery_task_status": recovery_task.status.as_str(),
        "recovery_wait_reason": recovery_task.wait_reason,
        "slot_state_after_recovery": slot_state_after_recovery,
        "interrupted_after_recovery": interrupted_after_recovery,
        "reconciled_state": reconciled.state.as_str(),
        "reconciled_finished_at": reconciled.finished_at,
        "interrupted_after_reconcile": interrupted_after_reconcile,
        "reconcile_changed_task": reconcile_changed_task,
        "repeat_reconcile": repeat_reconcile,
        "queued_after_reconcile": queued_after_reconcile.status.as_str(),
        "replacement_epoch": next_claim.lease.lease_epoch,
        "replay_error": replay,
        "new_slot_started": new_slot_started,
        "contract_version": ORCHESTRATOR_CONTRACT_VERSION
    }))
}

fn join_label(join: DelegationJoin) -> &'static str {
    match join {
        DelegationJoin::Clear => "clear",
        DelegationJoin::InterruptedRequired => "interrupted_required",
        DelegationJoin::RequiredFailed => "required_failed",
    }
}

fn delegation_join() -> Result<Value, Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("orchestrator.sqlite");
    let clock = FixedClock::new(NOW);
    let redactor = Redactor::empty();
    let mut orch = new_orchestrator(&path, &clock)?;
    orch.database_mut()
        .create_task(PROJECT, "task-1", &clock, &redactor)?;
    let claim = orch
        .claim_next(PROJECT, "worker-1", 10, &clock, &redactor)?
        .ok_or("claim missing")?;
    let fence = DelegationFence::from_claim(&claim)?;
    orch.database_mut()
        .start_delegation(fence, "req", true, &clock)?;
    orch.database_mut()
        .start_delegation(fence, "opt", false, &clock)?;
    orch.database_mut()
        .settle_delegation(fence, "opt", DelegationState::OptionalFailed, &clock)?;
    let completion_guard = error_label(
        orch.database_mut()
            .finish_task(
                PROJECT,
                "task-1",
                claim.task.version,
                LeaseProof {
                    owner: &claim.lease.owner,
                    lease_epoch: claim.lease.lease_epoch,
                },
                FinishOutcome::Completed,
                &clock,
                &redactor,
            )
            .map(|_| ())
            .map_err(OrchestratorError::from),
    );

    clock.advance(10);
    let mut checks = HashMap::new();
    checks.insert("task-1".to_string(), TaskRevalidation::all_clear());
    let mut receiver = SqliteEffectReceiver::open(
        dir.path().join("receiver.sqlite"),
        ReadBackMode::Authoritative,
    )?;
    let report = orch.recover(PROJECT, &mut receiver, &checks, None, &clock, &redactor)?;
    let task_after_block = orch.database().get_task(PROJECT, "task-1")?;
    let join_after_block = orch.delegation_join(PROJECT, "task-1", &clock)?;
    let req_after_block = orch
        .list_delegations(PROJECT, "task-1", &clock)?
        .into_iter()
        .find(|slot| slot.slot == "req")
        .ok_or("required slot missing")?;
    let claim_after_block = orch
        .claim_next(PROJECT, "replacement", 10, &clock, &redactor)?
        .is_some();

    let task_before_reconcile = task_after_block.clone();
    let reconciled = orch.reconcile_delegation(
        PROJECT,
        "task-1",
        "req",
        DelegationState::RequiredFailed,
        &clock,
    )?;
    let reconcile_changed_task =
        orch.database().get_task(PROJECT, "task-1")? != task_before_reconcile;
    let queued = orch.database_mut().retry_task(
        PROJECT,
        "task-1",
        task_before_reconcile.version,
        None,
        &clock,
        &redactor,
    )?;
    let claim_after_retry = orch
        .claim_next(PROJECT, "replacement", 10, &clock, &redactor)?
        .is_some();
    let report_after_retry =
        orch.recover(PROJECT, &mut receiver, &checks, None, &clock, &redactor)?;
    let task_after_second_recovery = orch.database().get_task(PROJECT, "task-1")?;
    let claim_after_second_recovery = orch
        .claim_next(PROJECT, "replacement", 10, &clock, &redactor)?
        .is_some();

    orch.database_mut()
        .create_task("project-b", "opt-task", &clock, &redactor)?;
    let opt_claim = orch
        .claim_next("project-b", "worker-opt-1", 10, &clock, &redactor)?
        .ok_or("optional claim missing")?;
    let opt_fence = DelegationFence::from_claim(&opt_claim)?;
    orch.database_mut()
        .start_delegation(opt_fence, "opt-open", false, &clock)?;
    clock.advance(10);
    let mut opt_checks = HashMap::new();
    opt_checks.insert("opt-task".to_string(), TaskRevalidation::all_clear());
    let opt_report = orch.recover(
        "project-b",
        &mut receiver,
        &opt_checks,
        None,
        &clock,
        &redactor,
    )?;
    let opt_slot_after_recovery = orch
        .list_delegations("project-b", "opt-task", &clock)?
        .into_iter()
        .find(|slot| slot.slot == "opt-open")
        .ok_or("optional slot missing")?;
    let opt_replacement = orch
        .claim_next("project-b", "worker-opt-2", 10, &clock, &redactor)?
        .ok_or("optional replacement claim missing")?;
    let opt_replay = match orch.database_mut().start_delegation(
        DelegationFence::from_claim(&opt_replacement)?,
        "opt-open",
        false,
        &clock,
    ) {
        Ok(()) => "ok".to_string(),
        Err(error) => OrchestratorError::from(error).label().to_string(),
    };
    let opt_task_before_reconcile = orch.database().get_task("project-b", "opt-task")?;
    let opt_reconciled = orch.reconcile_delegation(
        "project-b",
        "opt-task",
        "opt-open",
        DelegationState::OptionalFailed,
        &clock,
    )?;
    let opt_reconcile_changed_task =
        orch.database().get_task("project-b", "opt-task")? != opt_task_before_reconcile;
    let opt_finished = orch.database_mut().finish_task(
        "project-b",
        "opt-task",
        opt_task_before_reconcile.version,
        LeaseProof {
            owner: &opt_replacement.lease.owner,
            lease_epoch: opt_replacement.lease.lease_epoch,
        },
        FinishOutcome::Completed,
        &clock,
        &redactor,
    )?;

    Ok(json!({
        "required": {
            "recovery_resumed": report.resumed,
            "recovery_blocked": report.blocked,
            "task_status": task_after_block.status.as_str(),
            "wait_reason": task_after_block.wait_reason,
            "join": join_label(join_after_block),
            "slot_state": req_after_block.state.as_str(),
            "slot_interrupted": req_after_block.interrupted,
            "claim_after_block": claim_after_block,
            "completion_guard": completion_guard,
            "reconciled_state": reconciled.state.as_str(),
            "reconcile_changed_task": reconcile_changed_task,
            "retry_status": queued.status.as_str(),
            "claim_after_retry": claim_after_retry,
            "second_recovery_resumed": report_after_retry.resumed,
            "second_recovery_blocked": report_after_retry.blocked,
            "second_task_status": task_after_second_recovery.status.as_str(),
            "second_wait_reason": task_after_second_recovery.wait_reason,
            "claim_after_second_recovery": claim_after_second_recovery
        },
        "optional": {
            "recovery_resumed": opt_report.resumed,
            "recovery_blocked": opt_report.blocked,
            "slot_state_after_recovery": opt_slot_after_recovery.state.as_str(),
            "slot_interrupted_after_recovery": opt_slot_after_recovery.interrupted,
            "replacement_claim": opt_replacement.task.task_id,
            "replay_error": opt_replay,
            "reconciled_state": opt_reconciled.state.as_str(),
            "reconcile_changed_task": opt_reconcile_changed_task,
            "final_status": opt_finished.status.as_str()
        },
        "contract_version": ORCHESTRATOR_CONTRACT_VERSION
    }))
}

fn credential_state_label(state: CredentialState) -> &'static str {
    match state {
        CredentialState::Available => "available",
        CredentialState::Locked => "locked",
        CredentialState::Unavailable => "unavailable",
    }
}

fn delegation_authority() -> Result<Value, Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let db_path = dir.path().join("orchestrator.sqlite");
    let SecurityEnvironment {
        clock,
        approvals,
        broker,
        ..
    } = security_environment(dir.path())?;
    let clock_ref = clock.as_ref();
    let redactor = Redactor::empty();
    let mut orch = new_orchestrator(&db_path, clock_ref)?;
    orch.database_mut()
        .create_task(PROJECT, "task-1", clock_ref, &redactor)?;
    let claim = orch
        .claim_next(PROJECT, "worker-1", 30, clock_ref, &redactor)?
        .ok_or("claim missing")?;
    let fence = DelegationFence::from_claim(&claim)?;
    let assignment = Assignment {
        specialist: "reviewer".into(),
        objective: "fixture-review".into(),
        scope: "test-scope".into(),
        model_policy: "fixture-model".into(),
        tool_policy: "read-only".into(),
        inputs: vec![],
        dependencies: vec![],
        criteria: vec!["tests".into()],
        required: true,
        expensive: false,
        risk: RiskTier::R2Modify,
        budget: DelegationBudget {
            tokens: 10,
            micros_eur: 0,
            seconds: 5,
        },
    };
    let pool = DelegationPool::new(&Instant::now);
    // Exactly one child allowance: proves denied attempts never debit admission.
    let scope = pool
        .root(DelegationBudget {
            tokens: 10,
            micros_eur: 0,
            seconds: 30,
        })
        .map_err(|rejection| format!("delegation admission rejected: {rejection:?}"))?;
    broker.store_grant(fixture_grant(
        "grant-clear",
        Some("task-1"),
        "cred-active",
        None,
    ))?;
    broker.store_grant(fixture_grant(
        "grant-revoked",
        Some("task-1"),
        "cred-active",
        None,
    ))?;
    broker.revoke_grant("grant-revoked")?;
    let mut denied_grant = fixture_grant("grant-denied", Some("task-1"), "cred-active", None);
    denied_grant.project_id = "project-b".into();
    broker.store_grant(denied_grant)?;
    let mut consumed_grant = fixture_grant("grant-consumed", Some("task-1"), "cred-active", None);
    consumed_grant.consumed = true;
    broker.store_grant(consumed_grant)?;
    broker.store_grant(fixture_grant(
        "grant-expired",
        Some("task-1"),
        "cred-active",
        Some(NOW),
    ))?;

    let submit_scope =
        |slot: &str, approve: bool, one_time: bool| -> Result<String, Box<dyn std::error::Error>> {
            let approval_scope =
                delegation_approval_scope(&fence, slot, &assignment, Some("cred-active"));
            let id = approvals.submit(approval_scope.clone(), None, one_time)?;
            if approve {
                approvals.approve(&id, &approval_scope, "owner", None)?;
            }
            Ok(id)
        };
    let pending_id = submit_scope("approval-pending-slot", false, false)?;
    let wrong_scope_id = submit_scope("other-slot", true, false)?;
    let invalidated_id = submit_scope("approval-invalidated-slot", true, false)?;
    approvals.withdraw(&invalidated_id)?;
    let locked_scope_id = submit_scope("locked-credential-slot", true, false)?;
    let clear_scope_id = submit_scope("clear-slot", true, true)?;

    let success = |id: AssignmentId, worker: &Worker<'_, '_, '_>| {
        worker
            .charge(Usage {
                tokens: 1,
                micros_eur: 0,
            })
            .expect("fixture usage fits the assignment allowance");
        Claim::Succeeded {
            evidence: vec![Receipt {
                assignment: id,
                criterion: "tests".into(),
                reference: "fixture-receipt".into(),
            }],
        }
    };
    let mut dispatch = |slot: &str,
                        refs: TaskAuthorityRefs,
                        stores: bool|
     -> Result<(String, usize), Box<dyn std::error::Error>> {
        let authority = if stores {
            DelegationAuthority {
                stores: Some(AuthorityStores {
                    approvals: approvals.as_ref(),
                    broker: &broker,
                }),
                refs,
            }
        } else {
            DelegationAuthority { stores: None, refs }
        };
        let dispatched = Cell::new(0);
        let outcome = scope.run_durable(
            orch.database_mut(),
            DurableAssignment {
                fence,
                slot,
                assignment: &assignment,
                authority: &authority,
            },
            clock_ref,
            |id, _, worker, _| {
                dispatched.set(dispatched.get() + 1);
                success(id, worker)
            },
            |_, _, receipt| {
                (receipt.reference == "fixture-receipt").then(|| NonZeroU32::new(1).unwrap())
            },
        );
        let label = match outcome {
            Ok(Resolution::Verified(_)) => "verified".to_string(),
            Ok(Resolution::RequiredFailed) => "required_failed".to_string(),
            Ok(Resolution::OptionalFailed) => "optional_failed".to_string(),
            Err(DurableError::Authority(label)) => label.to_string(),
            Err(DurableError::Admission(rejection)) => format!("admission:{rejection:?}"),
            Err(DurableError::Storage(error)) => format!("storage:{error}"),
        };
        Ok((label, dispatched.get()))
    };

    let denied_cases: Vec<(&str, &str, &str, TaskAuthorityRefs)> = vec![
        (
            "grant_missing",
            "grant-missing-slot",
            "grant_missing",
            TaskAuthorityRefs {
                grant_ids: vec!["missing-grant".into()],
                ..TaskAuthorityRefs::default()
            },
        ),
        (
            "grant_denied",
            "grant-denied-slot",
            "grant_denied",
            TaskAuthorityRefs {
                grant_ids: vec!["grant-denied".into()],
                ..TaskAuthorityRefs::default()
            },
        ),
        (
            "grant_revoked",
            "grant-revoked-slot",
            "grant_revoked",
            TaskAuthorityRefs {
                grant_ids: vec!["grant-revoked".into()],
                credential_id: Some("cred-active".into()),
                ..TaskAuthorityRefs::default()
            },
        ),
        (
            "grant_consumed",
            "grant-consumed-slot",
            "grant_consumed",
            TaskAuthorityRefs {
                grant_ids: vec!["grant-consumed".into()],
                ..TaskAuthorityRefs::default()
            },
        ),
        (
            "grant_expired",
            "grant-expired-slot",
            "grant_expired",
            TaskAuthorityRefs {
                grant_ids: vec!["grant-expired".into()],
                ..TaskAuthorityRefs::default()
            },
        ),
        (
            "approval_pending",
            "approval-pending-slot",
            "approval_pending",
            TaskAuthorityRefs {
                approval_ids: vec![pending_id],
                ..TaskAuthorityRefs::default()
            },
        ),
        (
            "approval_denied",
            "approval-wrong-scope-slot",
            "approval_denied",
            TaskAuthorityRefs {
                approval_ids: vec![wrong_scope_id],
                ..TaskAuthorityRefs::default()
            },
        ),
        (
            "approval_invalidated",
            "approval-invalidated-slot",
            "approval_invalidated",
            TaskAuthorityRefs {
                approval_ids: vec![invalidated_id],
                ..TaskAuthorityRefs::default()
            },
        ),
        (
            "credential_unavailable",
            "missing-credential-slot",
            "credential_unavailable",
            TaskAuthorityRefs {
                credential_id: Some("missing-cred".into()),
                ..TaskAuthorityRefs::default()
            },
        ),
        (
            "authority_missing",
            "authority-missing-slot",
            "authority_missing",
            TaskAuthorityRefs {
                approval_ids: vec!["approval-missing".into()],
                ..TaskAuthorityRefs::default()
            },
        ),
    ];
    let (raw_cases, locked_label, locked_dispatched, clear_label, clear_dispatched) = {
        let mut raw_cases = Vec::new();
        for (case, slot, expected, refs) in denied_cases {
            let stores = case != "authority_missing";
            let (label, dispatched) = dispatch(slot, refs, stores)?;
            raw_cases.push((case, slot, expected, label, dispatched));
        }
        broker.lock_vault();
        let (locked_label, locked_dispatched) = dispatch(
            "locked-credential-slot",
            TaskAuthorityRefs {
                approval_ids: vec![locked_scope_id],
                credential_id: Some("cred-active".into()),
                ..TaskAuthorityRefs::default()
            },
            true,
        )?;
        broker.unlock_vault(b"fixture-passphrase")?;
        let (clear_label, clear_dispatched) = dispatch(
            "clear-slot",
            TaskAuthorityRefs {
                approval_ids: vec![clear_scope_id.clone()],
                grant_ids: vec!["grant-clear".into()],
                credential_id: Some("cred-active".into()),
            },
            true,
        )?;
        (
            raw_cases,
            locked_label,
            locked_dispatched,
            clear_label,
            clear_dispatched,
        )
    };
    let mut denied = Vec::new();
    for (case, slot, expected, label, dispatched) in raw_cases {
        let slot_created = orch
            .database()
            .get_delegation(PROJECT, "task-1", slot)?
            .is_some();
        denied.push(json!({
            "case": case,
            "expected": expected,
            "label": label,
            "dispatched": dispatched,
            "slot_created": slot_created,
        }));
    }
    let locked_slot_created = orch
        .database()
        .get_delegation(PROJECT, "task-1", "locked-credential-slot")?
        .is_some();
    denied.push(json!({
        "case": "credential_locked",
        "expected": "credential_locked",
        "label": locked_label,
        "dispatched": locked_dispatched,
        "slot_created": locked_slot_created,
    }));

    let approval_status = approvals
        .get(&clear_scope_id)
        .map(|approval| approval_status_label(&approval.status));

    // The host applies a denial even after the only admission allowance was spent.
    let missing = DelegationAuthority {
        stores: None,
        refs: TaskAuthorityRefs {
            approval_ids: vec!["approval-missing".into()],
            ..Default::default()
        },
    };
    let outcome = scope.dispatch_durable(
        orch.database_mut(),
        DurableAssignment {
            fence,
            slot: "host-denied",
            assignment: &assignment,
            authority: &missing,
        },
        clock_ref,
        &redactor,
        |_, _, _, _| panic!("denied host dispatch"),
        |_, _, _| panic!("denied verification"),
    );
    if !matches!(outcome, Err(DurableError::Authority("authority_missing"))) {
        return Err("expected host denial".into());
    }
    let slots: Vec<String> = orch
        .list_delegations(PROJECT, "task-1", clock_ref)?
        .into_iter()
        .map(|slot| slot.slot)
        .collect();
    let clear_state = orch
        .database()
        .get_delegation(PROJECT, "task-1", "clear-slot")?
        .map(|row| row.state.as_str().to_string());
    let parent = orch.database().get_task(PROJECT, "task-1")?;
    Ok(json!({
        "host": {"status": parent.status.as_str(), "reason": parent.wait_reason,
                 "leased": orch.database().get_lease(PROJECT, "task-1")?.is_some()},
        "denied": denied,
        "clear": {
            "label": clear_label,
            "dispatched": clear_dispatched,
            "slot_state": clear_state,
        },
        "slots": slots,
        "approval_status": approval_status,
        "credential_state": credential_state_label(
            broker.credential_state(PROJECT, "cred-active")
        ),
        "contract_version": ORCHESTRATOR_CONTRACT_VERSION
    }))
}

fn delegation_worker_limits() -> Result<Value, Box<dyn std::error::Error>> {
    let tick = MonotonicTick(AtomicU64::new(0));
    let now = tick.source();
    let pool = DelegationPool::new(&now);
    let root = |tokens: u64, micros_eur: u64, seconds: u32| {
        pool.root(DelegationBudget {
            tokens,
            micros_eur,
            seconds,
        })
        .map_err(|rejection| format!("delegation admission rejected: {rejection:?}"))
    };
    let make_assignment = |required: bool, tokens: u64, micros_eur: u64, seconds: u32| Assignment {
        specialist: "reviewer".into(),
        objective: "fixture-review".into(),
        scope: "test-scope".into(),
        model_policy: "fixture-model".into(),
        tool_policy: "read-only".into(),
        inputs: vec![],
        dependencies: vec![],
        criteria: vec!["tests".into()],
        required,
        expensive: false,
        risk: RiskTier::R2Modify,
        budget: DelegationBudget {
            tokens,
            micros_eur,
            seconds,
        },
    };
    let receipt = |id: AssignmentId| Claim::Succeeded {
        evidence: vec![Receipt {
            assignment: id,
            criterion: "tests".into(),
            reference: "fixture-receipt".into(),
        }],
    };
    let charge_label = |result: Result<(), Rejection>| match result {
        Ok(()) => "ok".to_string(),
        Err(rejection) => format!("{rejection:?}"),
    };
    let outcome_label = |result: Result<Resolution, Rejection>| match result {
        Ok(Resolution::Verified(_)) => "verified".to_string(),
        Ok(Resolution::RequiredFailed) => "required_failed".to_string(),
        Ok(Resolution::OptionalFailed) => "optional_failed".to_string(),
        Err(rejection) => format!("rejected:{rejection:?}"),
    };
    let rejection_json = |value: Option<Rejection>| match value {
        Some(rejection) => json!(format!("{rejection:?}")),
        None => Value::Null,
    };
    let usage_json = |value: Option<Usage>| match value {
        Some(usage) => json!({
            "tokens": usage.tokens,
            "micros_eur": usage.micros_eur,
        }),
        None => Value::Null,
    };
    let remaining_json = |value: Option<Remaining>| match value {
        Some(remaining) => json!({
            "tokens": remaining.tokens,
            "micros_eur": remaining.micros_eur,
            "seconds": remaining.seconds,
        }),
        None => Value::Null,
    };

    let charged_remaining = Cell::new(None);
    let charged_spent = Cell::new(None);
    let charged_violation = Cell::new(None);
    let charged_dispatched = Cell::new(0);
    let charged_confirmed = Cell::new(0);
    let charged_charge = RefCell::new(String::new());
    let charged_outcome = outcome_label(root(10, 0, 30)?.run(
        &make_assignment(true, 10, 0, 5),
        |id, _, worker| {
            charged_dispatched.set(charged_dispatched.get() + 1);
            *charged_charge.borrow_mut() = charge_label(worker.charge(Usage {
                tokens: 4,
                micros_eur: 0,
            }));
            charged_remaining.set(Some(worker.remaining()));
            charged_spent.set(Some(worker.spent()));
            charged_violation.set(worker.violation());
            receipt(id)
        },
        |_, _, _| {
            charged_confirmed.set(charged_confirmed.get() + 1);
            true
        },
    ));

    let over_dispatched = Cell::new(0);
    let over_confirmed = Cell::new(0);
    let over_first = Cell::new(None);
    let over_second = Cell::new(None);
    let over_remaining = Cell::new(None);
    let over_spent = Cell::new(None);
    let over_violation = Cell::new(None);
    let over_outcome = outcome_label(root(10, 10, 30)?.run(
        &make_assignment(true, 5, 3, 5),
        |id, _, worker| {
            over_dispatched.set(over_dispatched.get() + 1);
            over_first.set(Some(
                worker
                    .charge(Usage {
                        tokens: 6,
                        micros_eur: 0,
                    })
                    .unwrap_err(),
            ));
            over_second.set(Some(
                worker
                    .charge(Usage {
                        tokens: 1,
                        micros_eur: 0,
                    })
                    .unwrap_err(),
            ));
            over_remaining.set(Some(worker.remaining()));
            over_spent.set(Some(worker.spent()));
            over_violation.set(worker.violation());
            receipt(id)
        },
        |_, _, _| {
            over_confirmed.set(over_confirmed.get() + 1);
            true
        },
    ));

    let cost_dispatched = Cell::new(0);
    let cost_confirmed = Cell::new(0);
    let cost_first = Cell::new(None);
    let cost_remaining = Cell::new(None);
    let cost_spent = Cell::new(None);
    let cost_violation = Cell::new(None);
    let cost_outcome = outcome_label(root(10, 10, 30)?.run(
        &make_assignment(true, 5, 3, 5),
        |id, _, worker| {
            cost_dispatched.set(cost_dispatched.get() + 1);
            cost_first.set(Some(
                worker
                    .charge(Usage {
                        tokens: 2,
                        micros_eur: 4,
                    })
                    .unwrap_err(),
            ));
            cost_remaining.set(Some(worker.remaining()));
            cost_spent.set(Some(worker.spent()));
            cost_violation.set(worker.violation());
            receipt(id)
        },
        |_, _, _| {
            cost_confirmed.set(cost_confirmed.get() + 1);
            true
        },
    ));

    let deadline_dispatched = Cell::new(0);
    let deadline_confirmed = Cell::new(0);
    let deadline_charge_first = RefCell::new(String::new());
    let deadline_check = Cell::new(None);
    let deadline_charge = Cell::new(None);
    let deadline_nested = Cell::new(None);
    let deadline_remaining = Cell::new(None);
    let deadline_spent = Cell::new(None);
    let deadline_violation = Cell::new(None);
    let deadline_outcome = outcome_label(root(10, 0, 30)?.run(
        &make_assignment(true, 5, 0, 5),
        |id, _, worker| {
            deadline_dispatched.set(deadline_dispatched.get() + 1);
            *deadline_charge_first.borrow_mut() = charge_label(worker.charge(Usage {
                tokens: 1,
                micros_eur: 0,
            }));
            tick.advance(5);
            deadline_check.set(Some(worker.check_deadline().unwrap_err()));
            deadline_charge.set(Some(
                worker
                    .charge(Usage {
                        tokens: 0,
                        micros_eur: 0,
                    })
                    .unwrap_err(),
            ));
            deadline_nested.set(Some(
                worker
                    .run(
                        &make_assignment(true, 1, 0, 1),
                        |_, _, _| panic!("dispatched after deadline"),
                        |_, _, _| panic!("verified"),
                    )
                    .unwrap_err(),
            ));
            deadline_remaining.set(Some(worker.remaining()));
            deadline_spent.set(Some(worker.spent()));
            deadline_violation.set(worker.violation());
            receipt(id)
        },
        |_, _, _| {
            deadline_confirmed.set(deadline_confirmed.get() + 1);
            true
        },
    ));

    let late_dispatched = Cell::new(0);
    let late_confirmed = Cell::new(0);
    let late_violation = Cell::new(None);
    let late_remaining = Cell::new(None);
    let late_outcome = outcome_label(root(10, 0, 30)?.run(
        &make_assignment(true, 5, 0, 5),
        |id, _, worker| {
            late_dispatched.set(late_dispatched.get() + 1);
            tick.advance(5);
            late_violation.set(worker.violation());
            late_remaining.set(Some(worker.remaining()));
            receipt(id)
        },
        |_, _, _| {
            late_confirmed.set(late_confirmed.get() + 1);
            true
        },
    ));

    let precedence_dispatched = Cell::new(0);
    let precedence_confirmed = Cell::new(0);
    let precedence_charge = Cell::new(None);
    let precedence_remaining = Cell::new(None);
    let precedence_spent = Cell::new(None);
    let precedence_violation = Cell::new(None);
    let deadline_precedence_outcome = outcome_label(root(10, 0, 30)?.run(
        &make_assignment(true, 5, 0, 5),
        |id, _, worker| {
            precedence_dispatched.set(precedence_dispatched.get() + 1);
            tick.advance(5);
            precedence_charge.set(Some(
                worker
                    .charge(Usage {
                        tokens: 6,
                        micros_eur: 0,
                    })
                    .unwrap_err(),
            ));
            precedence_remaining.set(Some(worker.remaining()));
            precedence_spent.set(Some(worker.spent()));
            precedence_violation.set(worker.violation());
            receipt(id)
        },
        |_, _, _| {
            precedence_confirmed.set(precedence_confirmed.get() + 1);
            true
        },
    ));

    let nested_dispatched = Cell::new(0);
    let nested_confirmed = Cell::new(0);
    let nested_budget = Cell::new(None);
    let nested_deadline = Cell::new(None);
    let nested_child_outcome = RefCell::new(String::new());
    let nested_child_remaining = Cell::new(None);
    let nested_exhausted = Cell::new(None);
    let nested_outer_remaining = Cell::new(None);
    let nested_spent = Cell::new(None);
    let nested_charge = RefCell::new(String::new());
    let nested_outcome = outcome_label(root(10, 5, 30)?.run(
        &make_assignment(true, 10, 5, 10),
        |id, _, worker| {
            *nested_charge.borrow_mut() = charge_label(worker.charge(Usage {
                tokens: 6,
                micros_eur: 0,
            }));
            nested_budget.set(Some(
                worker
                    .run(
                        &make_assignment(true, 5, 0, 5),
                        |_, _, _| panic!("dispatched over budget"),
                        |_, _, _| panic!("verified"),
                    )
                    .unwrap_err(),
            ));
            nested_deadline.set(Some(
                worker
                    .run(
                        &make_assignment(true, 4, 0, 11),
                        |_, _, _| panic!("dispatched beyond parent deadline"),
                        |_, _, _| panic!("verified"),
                    )
                    .unwrap_err(),
            ));
            *nested_child_outcome.borrow_mut() = outcome_label(worker.run(
                &make_assignment(true, 4, 0, 5),
                |nested_id, _, nested_worker| {
                    nested_dispatched.set(nested_dispatched.get() + 1);
                    assert_eq!(
                        charge_label(nested_worker.charge(Usage {
                            tokens: 4,
                            micros_eur: 0,
                        })),
                        "ok"
                    );
                    nested_child_remaining.set(Some(nested_worker.remaining()));
                    receipt(nested_id)
                },
                |_, _, _| {
                    nested_confirmed.set(nested_confirmed.get() + 1);
                    true
                },
            ));
            nested_exhausted.set(Some(
                worker
                    .run(
                        &make_assignment(true, 1, 0, 5),
                        |_, _, _| panic!("dispatched after exhaustion"),
                        |_, _, _| panic!("verified"),
                    )
                    .unwrap_err(),
            ));
            nested_outer_remaining.set(Some(worker.remaining()));
            nested_spent.set(Some(worker.spent()));
            receipt(id)
        },
        |_, _, _| true,
    ));

    Ok(json!({
        "charged": {
            "outcome": charged_outcome,
            "dispatched": charged_dispatched.get(),
            "verified": charged_confirmed.get(),
            "charge": charged_charge.borrow().clone(),
            "remaining": remaining_json(charged_remaining.get()),
            "spent": usage_json(charged_spent.get()),
            "violation": rejection_json(charged_violation.get()),
        },
        "over_budget": {
            "outcome": over_outcome,
            "dispatched": over_dispatched.get(),
            "verified": over_confirmed.get(),
            "first": rejection_json(over_first.get()),
            "second": rejection_json(over_second.get()),
            "remaining": remaining_json(over_remaining.get()),
            "spent": usage_json(over_spent.get()),
            "violation": rejection_json(over_violation.get()),
        },
        "cost_over_budget": {
            "outcome": cost_outcome,
            "dispatched": cost_dispatched.get(),
            "verified": cost_confirmed.get(),
            "first": rejection_json(cost_first.get()),
            "remaining": remaining_json(cost_remaining.get()),
            "spent": usage_json(cost_spent.get()),
            "violation": rejection_json(cost_violation.get()),
        },
        "deadline": {
            "outcome": deadline_outcome,
            "dispatched": deadline_dispatched.get(),
            "verified": deadline_confirmed.get(),
            "charge_first": deadline_charge_first.borrow().clone(),
            "check": rejection_json(deadline_check.get()),
            "charge": rejection_json(deadline_charge.get()),
            "nested": rejection_json(deadline_nested.get()),
            "remaining": remaining_json(deadline_remaining.get()),
            "spent": usage_json(deadline_spent.get()),
            "violation": rejection_json(deadline_violation.get()),
        },
        "late_success": {
            "outcome": late_outcome,
            "dispatched": late_dispatched.get(),
            "verified": late_confirmed.get(),
            "violation": rejection_json(late_violation.get()),
            "remaining": remaining_json(late_remaining.get()),
        },
        "deadline_precedence": {
            "outcome": deadline_precedence_outcome,
            "dispatched": precedence_dispatched.get(),
            "verified": precedence_confirmed.get(),
            "charge": rejection_json(precedence_charge.get()),
            "remaining": remaining_json(precedence_remaining.get()),
            "spent": usage_json(precedence_spent.get()),
            "violation": rejection_json(precedence_violation.get()),
        },
        "nested": {
            "outcome": nested_outcome,
            "verified": nested_confirmed.get(),
            "charge": nested_charge.borrow().clone(),
            "budget_refusal": rejection_json(nested_budget.get()),
            "deadline_refusal": rejection_json(nested_deadline.get()),
            "nested_outcome": nested_child_outcome.borrow().clone(),
            "nested_dispatched": nested_dispatched.get(),
            "nested_remaining": remaining_json(nested_child_remaining.get()),
            "after_exhaustion_refusal": rejection_json(nested_exhausted.get()),
            "remaining": remaining_json(nested_outer_remaining.get()),
            "spent": usage_json(nested_spent.get()),
        },
        "contract_version": ORCHESTRATOR_CONTRACT_VERSION
    }))
}

fn delegation_evidence() -> Result<Value, Box<dyn std::error::Error>> {
    const TASK: &str = "evidence-task";
    const CANARY: &str = "fixture-worker-reference-canary-wp05";
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("orchestrator.sqlite");
    let clock = FixedClock::new(NOW);
    let redactor = Redactor::empty();
    let mut orch = new_orchestrator(&path, &clock)?;
    orch.database_mut()
        .create_task(PROJECT, TASK, &clock, &redactor)?;
    let claim = orch
        .claim_next(PROJECT, "worker-1", 60, &clock, &redactor)?
        .ok_or("claim missing")?;
    let fence = DelegationFence::from_claim(&claim)?;
    let origin = Instant::now();
    let now = || origin;
    let pool = DelegationPool::new(&now);
    let root = pool
        .root(DelegationBudget {
            tokens: 10,
            seconds: 30,
            micros_eur: 0,
        })
        .map_err(|_| "root admission rejected")?;
    let assignment = Assignment {
        specialist: "reviewer".into(),
        objective: "fixture-review".into(),
        scope: "test-scope".into(),
        model_policy: "fixture-model".into(),
        tool_policy: "read-only".into(),
        inputs: vec![],
        dependencies: vec![],
        criteria: vec!["tests".into(), "audit".into()],
        required: true,
        expensive: false,
        risk: RiskTier::R2Modify,
        budget: DelegationBudget {
            tokens: 5,
            seconds: 10,
            micros_eur: 0,
        },
    };
    let child = Assignment {
        criteria: vec!["tests".into()],
        budget: DelegationBudget {
            tokens: 1,
            seconds: 5,
            micros_eur: 0,
        },
        ..assignment.clone()
    };
    let authority = DelegationAuthority {
        stores: None,
        refs: TaskAuthorityRefs::default(),
    };
    let claim_evidence = |id, criteria: &[&str]| Claim::Succeeded {
        evidence: criteria
            .iter()
            .map(|criterion| Receipt {
                assignment: id,
                criterion: (*criterion).into(),
                reference: CANARY.into(),
            })
            .collect(),
    };
    let outcome = root.run_durable(
        orch.database_mut(),
        DurableAssignment {
            fence,
            slot: "root",
            assignment: &assignment,
            authority: &authority,
        },
        &clock,
        |id, _, _, durable| {
            let nested = durable.run(
                "child",
                &child,
                &authority,
                |id, _, _, _| claim_evidence(id, &["tests"]),
                |_, _, receipt| match (receipt.criterion.as_str(), receipt.reference.as_str()) {
                    ("tests", CANARY) => NonZeroU32::new(73),
                    _ => None,
                },
            );
            if matches!(nested, Ok(Resolution::Verified(_))) {
                claim_evidence(id, &["audit", "tests"])
            } else {
                Claim::Failed
            }
        },
        |_, _, receipt| match (receipt.criterion.as_str(), receipt.reference.as_str()) {
            ("tests", CANARY) => NonZeroU32::new(41),
            ("audit", CANARY) => NonZeroU32::new(57),
            _ => None,
        },
    )?;
    if !matches!(outcome, Resolution::Verified(_)) {
        return Err("fixture tree did not verify".into());
    }
    let post_settlement = orch.database().get_task(PROJECT, TASK)?.version;
    let committed = orch.checkpoint_with_evidence(
        LinkedCheckpointRequest {
            project_id: PROJECT,
            task_id: TASK,
            expected_task_version: claim.task.version,
            draft: &CheckpointDraft::minimal(1, "reviewed fixture", "confirm"),
            slots: &["root", "child"],
        },
        &clock,
        &redactor,
    )?;
    let latest = orch.checkpoint(
        PROJECT,
        TASK,
        &CheckpointDraft::minimal(2, "ordinary checkpoint", "confirm"),
        &clock,
        &redactor,
    )?;
    drop(orch);
    let orch = new_orchestrator(&path, &clock)?;
    let exact = orch
        .read_checkpoint_with_evidence(PROJECT, TASK, committed.version)?
        .ok_or("checkpoint missing")?;
    let latest = orch
        .read_checkpoint_with_evidence(PROJECT, TASK, latest.version)?
        .ok_or("latest checkpoint missing")?;
    let project_refusal = orch
        .list_delegation_receipts("unrelated-project", TASK, "root")
        .err()
        .map(|e| e.label());
    let receipts = |slot| -> Result<Vec<_>, OrchestratorError> {
        Ok(orch.list_delegation_receipts(PROJECT, TASK, slot)?.into_iter().map(|r|
            json!({"criterion_index": r.criterion_index, "evidence_id": r.evidence_id.get(), "attempt": r.attempt})
        ).collect())
    };
    Ok(json!({
        "contract_version": ORCHESTRATOR_CONTRACT_VERSION,
        "schema_version": orch.database().schema_version()?,
        "receipt_only_version_unchanged": post_settlement == claim.task.version,
        "root_receipts": receipts("root")?,
        "child_receipts": receipts("child")?,
        "project_refusal": project_refusal,
        "checkpoint_version": exact.checkpoint.version,
        "checkpoint_matches_commit": exact.checkpoint == committed,
        "checkpoint_slots": exact.links.iter().map(|l| l.slot.as_str()).collect::<Vec<_>>(),
        "latest_checkpoint_version": latest.checkpoint.version,
        "latest_checkpoint_links": latest.links.len(),
    }))
}

fn delegation_nesting() -> Result<Value, Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let clock = FixedClock::new(NOW);
    let redactor = Redactor::empty();
    let db_path = dir.path().join("orchestrator.sqlite");
    let mut orch = new_orchestrator(&db_path, &clock)?;
    orch.database_mut()
        .create_task(PROJECT, "task-1", &clock, &redactor)?;
    let claim = orch
        .claim_next(PROJECT, "worker-1", 60, &clock, &redactor)?
        .ok_or("claim missing")?;
    let fence = DelegationFence::from_claim(&claim)?;
    let check = Database::open(&db_path)?;
    let make_assignment = |required: bool, tokens: u64, seconds: u32| Assignment {
        specialist: "reviewer".into(),
        objective: "fixture-review".into(),
        scope: "test-scope".into(),
        model_policy: "fixture-model".into(),
        tool_policy: "read-only".into(),
        inputs: vec![],
        dependencies: vec![],
        criteria: vec!["tests".into()],
        required,
        expensive: false,
        risk: RiskTier::R2Modify,
        budget: DelegationBudget {
            tokens,
            micros_eur: 0,
            seconds,
        },
    };
    let receipt = |id: AssignmentId| Claim::Succeeded {
        evidence: vec![Receipt {
            assignment: id,
            criterion: "tests".into(),
            reference: "fixture-receipt".into(),
        }],
    };
    let charged = |id: AssignmentId, worker: &Worker<'_, '_, '_>| {
        worker
            .charge(Usage {
                tokens: 1,
                micros_eur: 0,
            })
            .expect("fixture usage fits the assignment allowance");
        receipt(id)
    };
    let durable_label = |result: Result<Resolution, DurableError>| match result {
        Ok(Resolution::Verified(_)) => "verified".to_string(),
        Ok(Resolution::RequiredFailed) => "required_failed".to_string(),
        Ok(Resolution::OptionalFailed) => "optional_failed".to_string(),
        Err(DurableError::Authority(label)) => format!("authority:{label}"),
        Err(DurableError::Admission(rejection)) => format!("admission:{rejection:?}"),
        Err(DurableError::Storage(error)) => format!("storage:{error}"),
    };
    let pool = DelegationPool::new(&Instant::now);
    let scope = pool
        .root(DelegationBudget {
            tokens: 60,
            micros_eur: 0,
            seconds: 30,
        })
        .map_err(|rejection| format!("delegation admission rejected: {rejection:?}"))?;
    let authority = DelegationAuthority {
        stores: None,
        refs: TaskAuthorityRefs::default(),
    };
    let missing = DelegationAuthority {
        stores: None,
        refs: TaskAuthorityRefs {
            approval_ids: vec!["missing-approval".into()],
            ..TaskAuthorityRefs::default()
        },
    };
    let root_assignment = make_assignment(true, 30, 20);
    let child_assignment = make_assignment(true, 10, 5);
    let over_budget = make_assignment(true, 31, 5);
    let small = make_assignment(true, 1, 1);
    let mut depth_label = String::new();
    let mut budget_label = String::new();
    let mut budget_remaining = 0;
    let mut child_remaining = 0;
    let verified_child = Cell::new(0);
    let verified_root = Cell::new(0);
    let tree_outcome = durable_label(scope.run_durable(
        orch.database_mut(),
        DurableAssignment {
            fence,
            slot: "tree-root",
            assignment: &root_assignment,
            authority: &authority,
        },
        &clock,
        |id, _, worker, durable| {
            budget_label = durable_label(durable.run(
                "too-big",
                &over_budget,
                &authority,
                |_, _, _, _| panic!("dispatched over-budget nested slot"),
                |_, _, _| panic!("verified over-budget nested slot"),
            ));
            budget_remaining = worker.remaining().tokens;
            let nested = durable.run(
                "tree-child",
                &child_assignment,
                &authority,
                |nested_id, _, nested_worker, nested_durable| {
                    depth_label = durable_label(nested_durable.run(
                        "grandchild",
                        &small,
                        &authority,
                        |_, _, _, _| panic!("dispatched depth-rejected slot"),
                        |_, _, _| panic!("verified depth-rejected slot"),
                    ));
                    charged(nested_id, nested_worker)
                },
                |_, _, _| {
                    verified_child.set(verified_child.get() + 1);
                    NonZeroU32::new(1)
                },
            );
            if !matches!(nested, Ok(Resolution::Verified(_))) {
                panic!("nested child did not verify");
            }
            child_remaining = worker.remaining().tokens;
            charged(id, worker)
        },
        |_, _, _| {
            verified_root.set(verified_root.get() + 1);
            NonZeroU32::new(1)
        },
    ));

    let auth_root = make_assignment(true, 10, 10);
    let auth_child = make_assignment(true, 2, 5);
    let auth_dispatched = Cell::new(0);
    let mut auth_label = String::new();
    let mut auth_remaining = 0;
    let auth_outcome = durable_label(scope.run_durable(
        orch.database_mut(),
        DurableAssignment {
            fence,
            slot: "auth-root",
            assignment: &auth_root,
            authority: &authority,
        },
        &clock,
        |id, _, worker, durable| {
            auth_label = durable_label(durable.run(
                "auth-child",
                &auth_child,
                &missing,
                |_, _, _, _| {
                    auth_dispatched.set(auth_dispatched.get() + 1);
                    Claim::Failed
                },
                |_, _, _| panic!("verified denied nested child"),
            ));
            auth_remaining = worker.remaining().tokens;
            charged(id, worker)
        },
        |_, _, _| NonZeroU32::new(1),
    ));

    let optional_root = make_assignment(false, 20, 20);
    let contained_child = make_assignment(true, 5, 5);
    let contained_verified = Cell::new(0);
    let containment_outcome = durable_label(scope.run_durable(
        orch.database_mut(),
        DurableAssignment {
            fence,
            slot: "opt-root",
            assignment: &optional_root,
            authority: &authority,
        },
        &clock,
        |id, _, _worker, durable| {
            let nested = durable
                .run(
                    "contained-child",
                    &contained_child,
                    &authority,
                    |_, _, _, _| Claim::Failed,
                    |_, _, _| panic!("verified failed contained child"),
                )
                .unwrap();
            if nested != Resolution::RequiredFailed {
                panic!("contained child did not fail required");
            }
            receipt(id)
        },
        |_, _, _| {
            contained_verified.set(contained_verified.get() + 1);
            NonZeroU32::new(1)
        },
    ));

    let join_label = match orch.delegation_join(PROJECT, "task-1", &clock)? {
        DelegationJoin::Clear => "clear",
        DelegationJoin::InterruptedRequired => "interrupted_required",
        DelegationJoin::RequiredFailed => "required_failed",
    };
    let finished = orch.database_mut().finish_task(
        PROJECT,
        "task-1",
        claim.task.version,
        LeaseProof {
            owner: &claim.lease.owner,
            lease_epoch: claim.lease.lease_epoch,
        },
        FinishOutcome::Completed,
        &clock,
        &redactor,
    )?;
    let slots: Vec<Value> = orch
        .list_delegations(PROJECT, "task-1", &clock)?
        .into_iter()
        .map(|slot| {
            json!({
                "slot": slot.slot,
                "parent_slot": slot.parent_slot,
                "depth": slot.depth,
                "required": slot.required,
                "state": slot.state.as_str(),
            })
        })
        .collect();
    Ok(json!({
        "tree": {
            "outcome": tree_outcome,
            "verified_child": verified_child.get(),
            "verified_root": verified_root.get(),
            "depth_label": depth_label,
            "grandchild_absent": check
                .get_delegation(PROJECT, "task-1", "grandchild")?
                .is_none(),
            "budget_label": budget_label,
            "budget_remaining": budget_remaining,
            "over_budget_absent": check
                .get_delegation(PROJECT, "task-1", "too-big")?
                .is_none(),
            "child_remaining": child_remaining,
        },
        "authority": {
            "root_outcome": auth_outcome,
            "label": auth_label,
            "dispatched": auth_dispatched.get(),
            "slot_absent": check
                .get_delegation(PROJECT, "task-1", "auth-child")?
                .is_none(),
            "remaining": auth_remaining,
        },
        "containment": {
            "outcome": containment_outcome,
            "verified": contained_verified.get(),
            "root_state": check
                .get_delegation(PROJECT, "task-1", "opt-root")?
                .map(|row| row.state.as_str().to_string()),
            "child_state": check
                .get_delegation(PROJECT, "task-1", "contained-child")?
                .map(|row| row.state.as_str().to_string()),
            "join": join_label,
            "finish_status": finished.status.as_str(),
        },
        "slots": slots,
        "contract_version": ORCHESTRATOR_CONTRACT_VERSION
    }))
}

struct BaseConflictApplier {
    base: PathBuf,
    contents: BTreeMap<String, String>,
    applied: RefCell<BTreeMap<String, Value>>,
    dispatch_calls: Cell<u64>,
    read_back_calls: Cell<u64>,
    mode: RefCell<ReadBackMode>,
}

impl BaseConflictApplier {
    fn new(base: PathBuf, contents: BTreeMap<String, String>) -> Self {
        Self {
            base,
            contents,
            applied: RefCell::new(BTreeMap::new()),
            dispatch_calls: Cell::new(0),
            read_back_calls: Cell::new(0),
            mode: RefCell::new(ReadBackMode::Authoritative),
        }
    }
}

impl EffectReceiver for BaseConflictApplier {
    fn dispatch(
        &mut self,
        idem_key: &str,
        _effect_id: &str,
        payload_json: &str,
    ) -> Result<Value, ReceiverError> {
        self.dispatch_calls.set(self.dispatch_calls.get() + 1);
        let payload: Value = serde_json::from_str(payload_json)
            .map_err(|error| ReceiverError::Rejected(error.to_string()))?;
        let mut applied = self.applied.borrow_mut();
        if let Some(existing) = applied.get(idem_key) {
            return Ok(existing.clone());
        }
        let candidate = payload["candidate"]
            .as_str()
            .ok_or_else(|| ReceiverError::Rejected("missing candidate".into()))?;
        let content = self
            .contents
            .get(candidate)
            .ok_or_else(|| ReceiverError::Rejected("unknown candidate".into()))?;
        std::fs::write(&self.base, content)
            .map_err(|error| ReceiverError::Rejected(error.to_string()))?;
        let receipt = json!({"candidate": candidate, "applied_count": 1});
        applied.insert(idem_key.to_string(), receipt.clone());
        Ok(receipt)
    }

    fn read_back(&self, idem_key: &str) -> ReadBack {
        self.read_back_calls.set(self.read_back_calls.get() + 1);
        match *self.mode.borrow() {
            ReadBackMode::Withheld => ReadBack::Unavailable,
            ReadBackMode::Ambiguous => ReadBack::Ambiguous,
            ReadBackMode::Authoritative => match self.applied.borrow().get(idem_key) {
                Some(receipt) => ReadBack::Applied {
                    receipt: receipt.clone(),
                },
                None => ReadBack::NotApplied,
            },
        }
    }
}

fn conflict_candidate<'a>(
    fence: DelegationFence<'a>,
    candidate: &'a str,
    target: &'a str,
    base: &'a str,
    writer_id: &'a str,
    evidence_id: u32,
) -> Result<WriteCandidateInput<'a>, Box<dyn std::error::Error>> {
    Ok(WriteCandidateInput {
        fence,
        candidate,
        write_target: target,
        base_revision: base,
        writer_id,
        intended_scope: target,
        artifact_reference: "src/lib.rs",
        integrity: "sha256-abc",
        evidence_id: NonZeroU32::new(evidence_id).ok_or("evidence id must be nonzero")?,
        verified: true,
        merge_ready: true,
    })
}

fn conflict_request<'a>(
    approvals: &'a ApprovalStore,
    broker: &'a Broker,
    version: u32,
    approval_ids: Vec<String>,
    stores: bool,
) -> ConflictPromotionRequest<'a> {
    ConflictPromotionRequest {
        project_id: PROJECT,
        task_id: "conflict-task",
        expected_task_version: version,
        attempt: 1,
        write_target: "src/lib.rs",
        base_revision: "rev-1",
        candidate: "alpha",
        actor: "owner",
        authority: ConflictPromotionAuthority {
            stores: stores.then_some(AuthorityStores { approvals, broker }),
            refs: TaskAuthorityRefs {
                approval_ids,
                ..TaskAuthorityRefs::default()
            },
        },
    }
}

fn bytes_contain(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

fn conflict_promotion() -> Result<Value, Box<dyn std::error::Error>> {
    const TASK: &str = "conflict-task";
    const TARGET: &str = "src/lib.rs";
    const BASE: &str = "rev-1";
    const DISCARDS_TARGET: &str = "src/other.rs";
    const DISCARDS_BASE: &str = "rev-2";
    const EVIDENCE: u32 = 42;
    const CANARY: &str = "fixture-worker-reference-canary-wp05";

    let dir = tempfile::tempdir()?;
    let db_path = dir.path().join("orchestrator.sqlite");
    let base_path = dir.path().join("shared-base.txt");
    std::fs::write(&base_path, "base-v1\n")?;
    let env = security_environment(dir.path())?;
    let clock = FixedClock::new(NOW);
    let redactor = Redactor::empty();
    let mut orch = new_orchestrator(&db_path, &clock)?;
    orch.database_mut()
        .create_task(PROJECT, TASK, &clock, &redactor)?;
    let claim = orch
        .claim_next(PROJECT, "worker-1", 30, &clock, &redactor)?
        .ok_or("claim missing")?;
    let fence = DelegationFence::from_claim(&claim)?;

    // Retain one verified delegation receipt; its worker claim carries a canary
    // that must never reach conflict records, the base file or fixture output.
    let origin = Instant::now();
    let now = || origin;
    let pool = DelegationPool::new(&now);
    let scope = pool
        .root(DelegationBudget {
            tokens: 10,
            seconds: 30,
            micros_eur: 0,
        })
        .map_err(|rejection| format!("root admission rejected: {rejection:?}"))?;
    let assignment = Assignment {
        specialist: "writer".into(),
        objective: "fixture-write".into(),
        scope: "test-scope".into(),
        model_policy: "fixture-model".into(),
        tool_policy: "write".into(),
        inputs: vec![],
        dependencies: vec![],
        criteria: vec!["tests".into()],
        required: true,
        expensive: false,
        risk: RiskTier::R2Modify,
        budget: DelegationBudget {
            tokens: 5,
            seconds: 10,
            micros_eur: 0,
        },
    };
    let authority = DelegationAuthority {
        stores: None,
        refs: TaskAuthorityRefs::default(),
    };
    let outcome = scope.run_durable(
        orch.database_mut(),
        DurableAssignment {
            fence,
            slot: "writer-a",
            assignment: &assignment,
            authority: &authority,
        },
        &clock,
        |id, _, _, _| Claim::Succeeded {
            evidence: vec![Receipt {
                assignment: id,
                criterion: "tests".into(),
                reference: CANARY.into(),
            }],
        },
        |_, _, receipt| {
            (receipt.criterion == "tests" && receipt.reference == CANARY)
                .then(|| NonZeroU32::new(EVIDENCE).unwrap())
        },
    )?;
    if !matches!(outcome, Resolution::Verified(_)) {
        return Err("fixture delegation did not verify".into());
    }

    let alpha_content = "base-v1\ncandidate-alpha\n";
    let beta_content = "base-v1\ncandidate-beta\n";
    let mut contents = BTreeMap::new();
    contents.insert("alpha".to_string(), alpha_content.to_string());
    contents.insert("beta".to_string(), beta_content.to_string());
    contents.insert("gamma".to_string(), "other-gamma\n".to_string());
    contents.insert("delta".to_string(), "other-delta\n".to_string());
    let mut applier = BaseConflictApplier::new(base_path.clone(), contents);

    orch.register_write_candidate(
        conflict_candidate(fence, "alpha", TARGET, BASE, "writer-a", EVIDENCE)?,
        &clock,
    )?;
    let single_writer_conflict_free = orch.list_write_conflicts(PROJECT, TASK)?.is_empty()
        && orch.list_write_candidates(PROJECT, TASK)?.len() == 1;
    orch.register_write_candidate(
        conflict_candidate(fence, "beta", TARGET, BASE, "writer-b", EVIDENCE)?,
        &clock,
    )?;
    let conflicts = orch.list_write_conflicts(PROJECT, TASK)?;
    let open_conflict = conflicts
        .first()
        .ok_or("open conflict missing after second candidate")?;
    let base_unchanged_before_promotion = std::fs::read_to_string(&base_path)? == "base-v1\n";

    let completion_refusal = error_label(orch.finish(
        &FinishRequest {
            project_id: PROJECT,
            task_id: TASK,
            expected_version: claim.task.version,
            proof: LeaseProof {
                owner: &claim.lease.owner,
                lease_epoch: claim.lease.lease_epoch,
            },
            outcome: FinishOutcome::Completed,
        },
        &clock,
        &redactor,
    ));

    clock.advance(31);
    let checks = HashMap::from([(TASK.to_string(), TaskRevalidation::all_clear())]);
    let recovery = orch.recover(PROJECT, &mut applier, &checks, None, &clock, &redactor)?;
    let recovery_blocked = recovery
        .blocked
        .iter()
        .find(|blocked| blocked.task_id == TASK)
        .map(|blocked| blocked.reason.clone())
        .unwrap_or_default();
    let lease_released = orch.database().get_lease(PROJECT, TASK)?.is_none();
    let blocked_task = orch.database().get_task(PROJECT, TASK)?;
    let retried = orch.database_mut().retry_task(
        PROJECT,
        TASK,
        blocked_task.version,
        None,
        &clock,
        &redactor,
    )?;
    let claim_while_open_none = orch
        .claim_next(PROJECT, "worker-2", 30, &clock, &redactor)?
        .is_none();
    let current_version = retried.version;

    let pending_scope = conflict_promotion_approval_scope(PROJECT, TASK, 1, TARGET, BASE, "alpha");
    let pending = env.approvals.submit(pending_scope.clone(), None, false)?;
    let wrong_scope = conflict_promotion_approval_scope(PROJECT, TASK, 1, TARGET, BASE, "beta");
    let wrong = env.approvals.submit(wrong_scope.clone(), None, false)?;
    env.approvals.approve(&wrong, &wrong_scope, "owner", None)?;
    let missing_authority = error_label(orch.promote_conflict(
        conflict_request(&env.approvals, &env.broker, current_version, vec![], false),
        &mut applier,
        &clock,
        &redactor,
    ));
    let approval_pending = error_label(orch.promote_conflict(
        conflict_request(
            &env.approvals,
            &env.broker,
            current_version,
            vec![pending],
            true,
        ),
        &mut applier,
        &clock,
        &redactor,
    ));
    let approval_denied = error_label(orch.promote_conflict(
        conflict_request(
            &env.approvals,
            &env.broker,
            current_version,
            vec![wrong],
            true,
        ),
        &mut applier,
        &clock,
        &redactor,
    ));
    let exact_scope = conflict_promotion_approval_scope(PROJECT, TASK, 1, TARGET, BASE, "alpha");
    let exact = env.approvals.submit(exact_scope.clone(), None, true)?;
    env.approvals.approve(&exact, &exact_scope, "owner", None)?;
    let version_conflict = error_label(orch.promote_conflict(
        conflict_request(
            &env.approvals,
            &env.broker,
            current_version + 1,
            vec![exact.clone()],
            true,
        ),
        &mut applier,
        &clock,
        &redactor,
    ));
    let rejections_left_no_effect = applier.dispatch_calls.get() == 0
        && std::fs::read_to_string(&base_path)? == "base-v1\n"
        && orch.database().get_task(PROJECT, TASK)?.version == current_version;

    let before_promotion = current_version;
    let resolved = orch.promote_conflict(
        conflict_request(
            &env.approvals,
            &env.broker,
            before_promotion,
            vec![exact.clone()],
            true,
        ),
        &mut applier,
        &clock,
        &redactor,
    )?;
    let base_after_promotion = std::fs::read_to_string(&base_path)?;
    let approval_still_approved = matches!(
        env.approvals.get(&exact).map(|approval| approval.status),
        Some(ApprovalStatus::Approved { .. })
    );
    let idem = conflict_promotion_idem_key(PROJECT, TASK, 1, TARGET, BASE, "alpha");
    let journal_state = orch
        .database()
        .get_journal(&idem)?
        .state
        .as_str()
        .to_string();
    let task_version_unchanged =
        orch.database().get_task(PROJECT, TASK)?.version == before_promotion;
    drop(orch);
    let reopened = new_orchestrator(&db_path, &clock)?;
    let durable_resolved = reopened
        .list_write_conflicts(PROJECT, TASK)?
        .first()
        .map(|conflict| {
            conflict.state == WriteConflictState::Resolved
                && conflict.promoted_candidate.as_deref() == Some("alpha")
                && conflict.candidates.len() == 2
        })
        .unwrap_or(false);

    // A second registered conflict exercises explicit discard without deleting
    // candidates, then ordinary completion.
    let mut orch = reopened;
    let claim2 = orch
        .claim_next(PROJECT, "worker-2", 30, &clock, &redactor)?
        .ok_or("second claim missing")?;
    let fence2 = DelegationFence::from_claim(&claim2)?;
    orch.register_write_candidate(
        conflict_candidate(
            fence2,
            "gamma",
            DISCARDS_TARGET,
            DISCARDS_BASE,
            "writer-c",
            EVIDENCE,
        )?,
        &clock,
    )?;
    orch.register_write_candidate(
        conflict_candidate(
            fence2,
            "delta",
            DISCARDS_TARGET,
            DISCARDS_BASE,
            "writer-d",
            EVIDENCE,
        )?,
        &clock,
    )?;
    let discarded = orch.discard_write_conflict(
        DiscardConflictRequest {
            project_id: PROJECT,
            task_id: TASK,
            expected_task_version: claim2.task.version,
            attempt: claim2.task.attempt,
            write_target: DISCARDS_TARGET,
            base_revision: DISCARDS_BASE,
            actor: "owner",
        },
        &clock,
    )?;
    let completion_after_discard = orch.finish(
        &FinishRequest {
            project_id: PROJECT,
            task_id: TASK,
            expected_version: claim2.task.version,
            proof: LeaseProof {
                owner: &claim2.lease.owner,
                lease_epoch: claim2.lease.lease_epoch,
            },
            outcome: FinishOutcome::Completed,
        },
        &clock,
        &redactor,
    )?;
    let files = [
        db_path.clone(),
        PathBuf::from(format!("{}-wal", db_path.display())),
        base_path.clone(),
    ];
    let canary_absent_from_storage_and_base = files.iter().all(|path| {
        std::fs::read(path)
            .map(|bytes| !bytes_contain(&bytes, CANARY.as_bytes()))
            .unwrap_or(true)
    });
    let schema_version = orch.database().schema_version()?;
    Ok(json!({
        "contract_version": ORCHESTRATOR_CONTRACT_VERSION,
        "schema_version": schema_version,
        "single_writer_conflict_free": single_writer_conflict_free,
        "conflict_state": open_conflict.state.as_str(),
        "candidate_count": open_conflict.candidates.len(),
        "registered_candidates": open_conflict.candidates.iter().map(|candidate| candidate.candidate.as_str()).collect::<Vec<_>>(),
        "base_unchanged_before_promotion": base_unchanged_before_promotion,
        "completion_refusal": completion_refusal,
        "recovery_blocked": recovery_blocked,
        "lease_released": lease_released,
        "claim_while_open_none": claim_while_open_none,
        "rejections": {
            "missing_authority": missing_authority,
            "approval_pending": approval_pending,
            "approval_denied": approval_denied,
            "version_conflict": version_conflict,
        },
        "rejections_left_no_effect": rejections_left_no_effect,
        "promoted": {
            "state": resolved.state.as_str(),
            "promoted_candidate": resolved.promoted_candidate,
            "resolved_by": resolved.resolved_by,
            "losing_retained": resolved.candidates.len() == 2,
            "dispatch_calls": applier.dispatch_calls.get(),
            "read_back_calls": applier.read_back_calls.get(),
            "base_matches_chosen": base_after_promotion == alpha_content,
            "base_matches_loser": base_after_promotion == beta_content,
            "approval_still_approved": approval_still_approved,
            "task_version_unchanged": task_version_unchanged,
            "journal_state": journal_state,
            "durable_resolved": durable_resolved,
        },
        "discard": {
            "state": discarded.state.as_str(),
            "candidates_retained": discarded.candidates.len(),
            "promoted_candidate": discarded.promoted_candidate,
            "completion_status": completion_after_discard.status.as_str(),
        },
        "canary_absent_from_storage_and_base": canary_absent_from_storage_and_base,
    }))
}

fn loop_detection() -> Result<Value, Box<dyn std::error::Error>> {
    const FAILURE_TASK: &str = "loop-failure";
    const OSC_TASK: &str = "loop-osc";
    const HEALTHY_TASK: &str = "healthy-job";
    const CANARY: &str = "fixture-loop-canary-wp05";

    let dir = tempfile::tempdir()?;
    let db_path = dir.path().join("orchestrator.sqlite");
    let healthy_path = dir.path().join("healthy.sqlite");
    let clock = FixedClock::new(NOW);
    let redactor = Redactor::empty();
    let mut orch = new_orchestrator(&db_path, &clock)?;

    // Task 1: repeated failure, strategy change, resume and escalation.
    orch.database_mut()
        .create_task(PROJECT, FAILURE_TASK, &clock, &redactor)?;
    orch.checkpoint(
        PROJECT,
        FAILURE_TASK,
        &CheckpointDraft::minimal(1, "loop fixture failure", "next"),
        &clock,
        &redactor,
    )?;
    let claim = orch
        .claim_next(PROJECT, "worker-1", 30, &clock, &redactor)?
        .ok_or("claim missing")?;
    let fence = DelegationFence::from_claim(&claim)?;
    let first = orch.record_step_outcome(
        StepOutcomeInput {
            fence,
            kind: StepKind::Failure,
            fingerprint: "fp-fail",
            step: 1,
        },
        &clock,
        &redactor,
    )?;
    let first_stop_none = first.stop.is_none();
    let fence = DelegationFence::from_claim(&claim)?;
    let second = orch.record_step_outcome(
        StepOutcomeInput {
            fence,
            kind: StepKind::Failure,
            fingerprint: "fp-fail",
            step: 2,
        },
        &clock,
        &redactor,
    )?;
    let stop = second.stop.ok_or("second identical failure did not stop")?;
    let blocked = orch.database().get_task(PROJECT, FAILURE_TASK)?;
    let lease_released = orch.database().get_lease(PROJECT, FAILURE_TASK)?.is_none();
    let replay = orch.database().replay(PROJECT, FAILURE_TASK, None)?;
    let impkeeper_storage::ReplayOutcome::Events(page) = replay else {
        return Err("unexpected resync".into());
    };
    let blocked_transitions = page
        .events
        .iter()
        .filter(|event| {
            event.event_type == EventType::TaskStatusChanged
                && event.payload["reason"] == "loop_detected"
        })
        .count();

    let plain_resume =
        error_label(orch.resume(PROJECT, FAILURE_TASK, blocked.version, &clock, &redactor));
    let unchanged = orch.database().get_task(PROJECT, FAILURE_TASK)?;
    let resume_left_task_unchanged = unchanged.status == TaskStatus::Blocked
        && unchanged.version == blocked.version
        && unchanged.wait_reason.as_deref() == Some("loop_detected");

    let note_redactor = Redactor::new([CANARY])?;
    let change = orch.record_strategy_change(
        StrategyChangeRequest {
            project_id: PROJECT,
            task_id: FAILURE_TASK,
            expected_task_version: blocked.version,
            attempt: 1,
            strategy: "new-plan",
            note: &format!("switch approach, secret {CANARY} hidden"),
        },
        &clock,
        &note_redactor,
    )?;
    let strategy_note_redacted =
        change.note.contains("[REDACTED]") && !change.note.contains(CANARY);
    let resumed = orch.resume(
        PROJECT,
        FAILURE_TASK,
        blocked.version + 1,
        &clock,
        &redactor,
    )?;
    let claim2 = orch
        .claim_next(PROJECT, "worker-2", 30, &clock, &redactor)?
        .ok_or("second claim missing")?;
    let fence2 = DelegationFence::from_claim(&claim2)?;
    let distinct = orch.record_step_outcome(
        StepOutcomeInput {
            fence: fence2,
            kind: StepKind::Failure,
            fingerprint: "fp-other",
            step: 3,
        },
        &clock,
        &redactor,
    )?;
    let fence2 = DelegationFence::from_claim(&claim2)?;
    assert!(
        orch.record_step_outcome(
            StepOutcomeInput {
                fence: fence2,
                kind: StepKind::Failure,
                fingerprint: "fp-fail2",
                step: 4,
            },
            &clock,
            &redactor,
        )?
        .stop
        .is_none()
    );
    let fence2 = DelegationFence::from_claim(&claim2)?;
    let second_stop = orch
        .record_step_outcome(
            StepOutcomeInput {
                fence: fence2,
                kind: StepKind::Failure,
                fingerprint: "fp-fail2",
                step: 5,
            },
            &clock,
            &redactor,
        )?
        .stop
        .ok_or("second loop stop missing")?;
    let blocked2 = orch.database().get_task(PROJECT, FAILURE_TASK)?;
    let second_change = orch.record_strategy_change(
        StrategyChangeRequest {
            project_id: PROJECT,
            task_id: FAILURE_TASK,
            expected_task_version: blocked2.version,
            attempt: 1,
            strategy: "escalate-plan",
            note: "needs fresh restart",
        },
        &clock,
        &redactor,
    )?;
    let post_change_version = blocked2.version + 1;
    let escalated_resume = error_label(orch.resume(
        PROJECT,
        FAILURE_TASK,
        post_change_version,
        &clock,
        &redactor,
    ));
    let escalated_retry = error_label(orch.retry(
        PROJECT,
        FAILURE_TASK,
        post_change_version,
        None,
        &clock,
        &redactor,
    ));
    let restarted = orch.restart(
        PROJECT,
        FAILURE_TASK,
        post_change_version,
        &json!({"strategy": "restart-clean", "limit": 1}),
        &clock,
        &redactor,
    )?;
    let claim3 = orch
        .claim_next(PROJECT, "worker-3", 30, &clock, &redactor)?
        .ok_or("third claim missing")?;
    let fence3 = DelegationFence::from_claim(&claim3)?;
    let fresh = orch.record_step_outcome(
        StepOutcomeInput {
            fence: fence3,
            kind: StepKind::Failure,
            fingerprint: "fp-fresh",
            step: 6,
        },
        &clock,
        &redactor,
    )?;

    // Task 2: oscillating tool calls stop with two bounded evidence entries.
    orch.database_mut()
        .create_task(PROJECT, OSC_TASK, &clock, &redactor)?;
    orch.checkpoint(
        PROJECT,
        OSC_TASK,
        &CheckpointDraft::minimal(1, "loop fixture oscillation", "next"),
        &clock,
        &redactor,
    )?;
    let osc_claim = orch
        .claim_next(PROJECT, "worker-4", 30, &clock, &redactor)?
        .ok_or("oscillation claim missing")?;
    let osc_fingerprints = ["ping", "pong", "ping", "pong"];
    let mut osc_stop = None;
    for (index, fingerprint) in osc_fingerprints.iter().enumerate() {
        let fence = DelegationFence::from_claim(&osc_claim)?;
        let result = orch.record_step_outcome(
            StepOutcomeInput {
                fence,
                kind: StepKind::ToolCall,
                fingerprint,
                step: index as i64 + 1,
            },
            &clock,
            &redactor,
        )?;
        if let Some(stop) = result.stop {
            osc_stop = Some(stop);
        }
    }
    let osc_stop = osc_stop.ok_or("oscillation did not stop")?;
    let osc_blocked = orch.database().get_task(PROJECT, OSC_TASK)?;

    // Task 3: slow healthy job in an isolated database with long heartbeats.
    let mut healthy = new_orchestrator(&healthy_path, &clock)?;
    healthy
        .database_mut()
        .create_task(PROJECT, HEALTHY_TASK, &clock, &redactor)?;
    healthy.checkpoint(
        PROJECT,
        HEALTHY_TASK,
        &CheckpointDraft::minimal(1, "slow healthy job", "next"),
        &clock,
        &redactor,
    )?;
    let healthy_claim = healthy
        .claim_next(PROJECT, "worker-5", 60, &clock, &redactor)?
        .ok_or("healthy claim missing")?;
    let mut healthy_running = true;
    let mut healthy_no_stop = true;
    for index in 0..4 {
        clock.advance(20);
        let proof = LeaseProof {
            owner: &healthy_claim.lease.owner,
            lease_epoch: healthy_claim.lease.lease_epoch,
        };
        healthy.heartbeat(PROJECT, HEALTHY_TASK, proof, 60, &clock)?;
        let fence = DelegationFence::from_claim(&healthy_claim)?;
        let result = healthy.record_step_outcome(
            StepOutcomeInput {
                fence,
                kind: StepKind::ToolCall,
                fingerprint: &format!("progress-{index}"),
                step: index as i64,
            },
            &clock,
            &redactor,
        )?;
        healthy_no_stop &= result.stop.is_none();
        healthy_running &=
            healthy.database().get_task(PROJECT, HEALTHY_TASK)?.status == TaskStatus::Running;
    }
    clock.advance(61);
    let mut receiver = LoopFixtureReceiver;
    let checks = HashMap::from([(HEALTHY_TASK.to_string(), TaskRevalidation::all_clear())]);
    let healthy_report =
        healthy.recover(PROJECT, &mut receiver, &checks, None, &clock, &redactor)?;
    let healthy_recovered = healthy_report
        .resumed
        .iter()
        .any(|entry| entry.task_id == HEALTHY_TASK && entry.reason == "stale_lease_reclaimed");
    let healthy_reclaimed = healthy
        .claim_next(PROJECT, "worker-6", 30, &clock, &redactor)?
        .is_some();
    let healthy_stops_empty = healthy.list_loop_stops(PROJECT, HEALTHY_TASK)?.is_empty();
    let healthy_outcomes = healthy.list_step_outcomes(PROJECT, HEALTHY_TASK)?.len();

    // Durable readback after reopening the main database.
    drop(orch);
    let reopened = new_orchestrator(&db_path, &clock)?;
    let stops = reopened.list_loop_stops(PROJECT, FAILURE_TASK)?;
    let outcomes = reopened.list_step_outcomes(PROJECT, FAILURE_TASK)?;
    let osc_stops = reopened.list_loop_stops(PROJECT, OSC_TASK)?;
    let reopened_events = reopened.database().replay(PROJECT, FAILURE_TASK, None)?;
    let impkeeper_storage::ReplayOutcome::Events(events_page) = reopened_events else {
        return Err("unexpected resync".into());
    };
    let strategy_events: Vec<_> = events_page
        .events
        .iter()
        .filter(|event| event.event_type == EventType::TaskStrategyChanged)
        .collect();
    let event_strategy_redacted = strategy_events.len() == 2
        && strategy_events
            .iter()
            .all(|event| !event.payload.to_string().contains(CANARY));

    let files = [
        db_path.clone(),
        PathBuf::from(format!("{}-wal", db_path.display())),
        healthy_path.clone(),
        PathBuf::from(format!("{}-wal", healthy_path.display())),
    ];
    let canary_absent_from_storage = files.iter().all(|path| {
        std::fs::read(path)
            .map(|bytes| !bytes_contain(&bytes, CANARY.as_bytes()))
            .unwrap_or(true)
    });
    let schema_version = reopened.database().schema_version()?;
    Ok(json!({
        "contract_version": ORCHESTRATOR_CONTRACT_VERSION,
        "schema_version": schema_version,
        "failure": {
            "first_stop_none": first_stop_none,
            "stop_trigger": stop.trigger.as_str(),
            "stop_ordinal": stop.ordinal,
            "evidence_occurrences": stop.evidence[0].occurrences,
            "evidence_seq": [stop.evidence[0].first_seq, stop.evidence[0].last_seq],
            "evidence_steps": [stop.evidence[0].first_step, stop.evidence[0].last_step],
            "blocked_status": blocked.status.as_str(),
            "blocked_reason": blocked.wait_reason,
            "lease_released": lease_released,
            "single_blocked_transition": blocked_transitions == 1,
            "plain_resume": plain_resume,
            "resume_left_task_unchanged": resume_left_task_unchanged,
            "strategy_change_version": change.version,
            "strategy_note_redacted": strategy_note_redacted,
            "resumed_status": resumed.status.as_str(),
            "reclaimed_attempt": claim2.task.attempt,
            "distinct_outcome_no_stop": distinct.stop.is_none(),
            "second_stop_ordinal": second_stop.ordinal,
            "second_change_version": second_change.version,
            "escalated_resume": escalated_resume,
            "escalated_retry": escalated_retry,
            "restart_status": restarted.status.as_str(),
            "restart_attempt": restarted.attempt,
            "fresh_attempt_no_stop": fresh.stop.is_none(),
        },
        "oscillation": {
            "stop_trigger": osc_stop.trigger.as_str(),
            "evidence_count": osc_stop.evidence.len(),
            "fingerprints": osc_stop.evidence.iter().map(|item| item.fingerprint.as_str()).collect::<Vec<_>>(),
            "occurrences": osc_stop.evidence.iter().map(|item| item.occurrences).collect::<Vec<_>>(),
            "blocked_status": osc_blocked.status.as_str(),
            "blocked_reason": osc_blocked.wait_reason,
        },
        "slow_healthy": {
            "no_stop_while_running": healthy_no_stop,
            "still_running": healthy_running,
            "recovered": healthy_recovered,
            "claimable": healthy_reclaimed,
            "stops_empty": healthy_stops_empty,
            "outcomes": healthy_outcomes,
        },
        "durable": {
            "failure_stops": stops.len(),
            "failure_outcomes": outcomes.len(),
            "failure_evidence_occurrences": stops.iter().map(|stop| stop.evidence.iter().map(|item| item.occurrences).sum::<u32>()).collect::<Vec<_>>(),
            "oscillation_stops": osc_stops.len(),
            "oscillation_trigger": osc_stops.first().map(|stop| stop.trigger.as_str()).unwrap_or_default(),
            "oscillation_evidence_fingerprints": osc_stops.first().map(|stop| stop.evidence.iter().map(|item| item.fingerprint.clone()).collect::<Vec<_>>()).unwrap_or_default(),
        },
        "event_strategy_redacted": event_strategy_redacted,
        "canary_absent_from_storage": canary_absent_from_storage,
    }))
}

struct LoopFixtureReceiver;

impl EffectReceiver for LoopFixtureReceiver {
    fn dispatch(
        &mut self,
        _idem_key: &str,
        _effect_id: &str,
        _payload_json: &str,
    ) -> Result<Value, ReceiverError> {
        Ok(Value::Null)
    }

    fn read_back(&self, _idem_key: &str) -> ReadBack {
        ReadBack::NotApplied
    }
}

struct DriftSpec<'a> {
    paths: &'a [&'a str],
    tags: &'a [&'a str],
    tokens: u64,
    criteria: &'a [&'a str],
    evidence: &'a [&'a str],
}

const DRIFT_SPEND: DriftSpec<'static> = DriftSpec {
    paths: &["src/lib.rs"],
    tags: &["edit"],
    tokens: 10,
    criteria: &[],
    evidence: &[],
};

/// Save a fresh checkpoint for the claimed attempt, re-pair the claim with the
/// bumped task version and record one progress report bound to it.
fn drift_report(
    orch: &mut Orchestrator,
    claim: &mut ClaimedTask,
    spec: &DriftSpec<'_>,
    clock: &FixedClock,
    redactor: &Redactor,
) -> Result<ProgressReportResult, OrchestratorError> {
    let task_id = claim.task.task_id.clone();
    let checkpoint = orch.checkpoint(
        PROJECT,
        &task_id,
        &CheckpointDraft::minimal(2, "drift fixture goal", "next"),
        clock,
        &Redactor::empty(),
    )?;
    claim.task.version = orch.database().get_task(PROJECT, &task_id)?.version;
    let fence = DelegationFence::from_claim(claim)?;
    orch.record_checkpoint_progress(
        ProgressReportInput {
            fence,
            checkpoint_version: checkpoint.version,
            touched_paths: spec.paths,
            step_tags: spec.tags,
            tokens_spent: spec.tokens,
            cost_spent_micros: 0,
            criteria: spec.criteria,
            evidence: spec.evidence,
            artifacts: &[],
        },
        clock,
        redactor,
    )
}

fn drift_task(
    orch: &mut Orchestrator,
    task_id: &str,
    window: Option<u32>,
    clock: &FixedClock,
) -> Result<ClaimedTask, Box<dyn std::error::Error>> {
    let redactor = Redactor::empty();
    orch.database_mut()
        .create_task(PROJECT, task_id, clock, &redactor)?;
    orch.checkpoint(
        PROJECT,
        task_id,
        &CheckpointDraft::minimal(1, "drift fixture goal", "next"),
        clock,
        &redactor,
    )?;
    let version = orch.database().get_task(PROJECT, task_id)?.version;
    orch.record_goal_contract(
        GoalContractDraft {
            project_id: PROJECT,
            task_id,
            expected_task_version: version,
            criteria: &["crit-a", "crit-b"],
            non_goals: &["refactor-ui"],
            write_scope: &["src"],
            token_budget: Some(1_000),
            cost_budget_micros: None,
            deadline_at: None,
            stagnation_window: window,
        },
        clock,
        &redactor,
    )?;
    Ok(orch
        .claim_next(PROJECT, "worker", 3600, clock, &redactor)?
        .ok_or("drift claim missing")?)
}

fn drift_stagnation() -> Result<Value, Box<dyn std::error::Error>> {
    const DRIFT_TASK: &str = "drift-task";
    const STAGNANT_TASK: &str = "stagnant-task";
    const PROGRESS_TASK: &str = "progress-task";
    const CANARY: &str = "fixture-drift-canary-wp05";

    let dir = tempfile::tempdir()?;
    let db_path = dir.path().join("drift.sqlite");
    let clock = FixedClock::new(NOW);
    let redactor = Redactor::empty();
    let canary_redactor = Redactor::new([CANARY])?;
    let mut orch = new_orchestrator(&db_path, &clock)?;

    // Drift: an out-of-scope path and a non-goal tag block with findings.
    let mut claim = drift_task(&mut orch, DRIFT_TASK, None, &clock)?;
    let in_scope = drift_report(&mut orch, &mut claim, &DRIFT_SPEND, &clock, &redactor)?;
    let in_scope_version = orch.database().get_task(PROJECT, DRIFT_TASK)?.version;
    let in_scope_unchanged = in_scope.report.outcome == ProgressOutcome::None
        && in_scope_version == claim.task.version
        && orch.database().get_lease(PROJECT, DRIFT_TASK)?.is_some();
    let duplicate_label = {
        let fence = DelegationFence::from_claim(&claim)?;
        error_label(orch.record_checkpoint_progress(
            ProgressReportInput {
                fence,
                checkpoint_version: in_scope.report.checkpoint_version,
                touched_paths: &[],
                step_tags: &[],
                tokens_spent: 0,
                cost_spent_micros: 0,
                criteria: &[],
                evidence: &[],
                artifacts: &[],
            },
            &clock,
            &redactor,
        ))
    };
    let canary_label = error_label(drift_report(
        &mut orch,
        &mut claim,
        &DriftSpec {
            evidence: &[CANARY],
            ..DRIFT_SPEND
        },
        &clock,
        &canary_redactor,
    ));
    let unknown_label = error_label(drift_report(
        &mut orch,
        &mut claim,
        &DriftSpec {
            criteria: &["crit-unknown"],
            ..DRIFT_SPEND
        },
        &clock,
        &redactor,
    ));
    let goal_redaction_label = error_label(orch.record_goal_contract(
        GoalContractDraft {
            project_id: PROJECT,
            task_id: DRIFT_TASK,
            expected_task_version: orch.database().get_task(PROJECT, DRIFT_TASK)?.version,
            criteria: &[CANARY],
            non_goals: &[],
            write_scope: &["src"],
            token_budget: None,
            cost_budget_micros: None,
            deadline_at: None,
            stagnation_window: None,
        },
        &clock,
        &canary_redactor,
    ));
    let goal_window_label = error_label(orch.record_goal_contract(
        GoalContractDraft {
            project_id: PROJECT,
            task_id: DRIFT_TASK,
            expected_task_version: orch.database().get_task(PROJECT, DRIFT_TASK)?.version,
            criteria: &["crit-a"],
            non_goals: &[],
            write_scope: &["src"],
            token_budget: None,
            cost_budget_micros: None,
            deadline_at: None,
            stagnation_window: Some(17),
        },
        &clock,
        &redactor,
    ));
    let drifted = drift_report(
        &mut orch,
        &mut claim,
        &DriftSpec {
            paths: &["src/ok.rs", "docs/outside.md"],
            tags: &["refactor-ui"],
            ..DRIFT_SPEND
        },
        &clock,
        &redactor,
    )?;
    let drift_blocked = orch.database().get_task(PROJECT, DRIFT_TASK)?;
    let drift_lease_released = orch.database().get_lease(PROJECT, DRIFT_TASK)?.is_none();
    let drift_events = match orch.database().replay(PROJECT, DRIFT_TASK, None)? {
        ReplayOutcome::Events(page) => page
            .events
            .iter()
            .filter(|event| {
                event.event_type == EventType::TaskStatusChanged
                    && event.payload["reason"] == "drift_detected"
            })
            .count(),
        ReplayOutcome::ResyncRequired { .. } => return Err("unexpected resync".into()),
    };
    let goal_events = match orch.database().replay(PROJECT, DRIFT_TASK, None)? {
        ReplayOutcome::Events(page) => page
            .events
            .iter()
            .filter(|event| event.event_type == EventType::TaskGoalRecorded)
            .count(),
        ReplayOutcome::ResyncRequired { .. } => return Err("unexpected resync".into()),
    };

    // Stagnation: default window 3, strategy change, then escalation.
    let mut claim = drift_task(&mut orch, STAGNANT_TASK, None, &clock)?;
    let mut early_stops = 0;
    for _ in 0..2 {
        if drift_report(&mut orch, &mut claim, &DRIFT_SPEND, &clock, &redactor)?
            .stagnation_stop
            .is_some()
        {
            early_stops += 1;
        }
    }
    let first_stop = drift_report(&mut orch, &mut claim, &DRIFT_SPEND, &clock, &redactor)?
        .stagnation_stop
        .ok_or("first stagnation stop missing")?;
    let stagnant = orch.database().get_task(PROJECT, STAGNANT_TASK)?;
    let plain_resume =
        error_label(orch.resume(PROJECT, STAGNANT_TASK, stagnant.version, &clock, &redactor));
    let strategy = orch.record_strategy_change(
        StrategyChangeRequest {
            project_id: PROJECT,
            task_id: STAGNANT_TASK,
            expected_task_version: stagnant.version,
            attempt: 1,
            strategy: "smaller-steps",
            note: "split the work",
        },
        &clock,
        &redactor,
    )?;
    let resumed = orch.resume(
        PROJECT,
        STAGNANT_TASK,
        stagnant.version + 1,
        &clock,
        &redactor,
    )?;
    let mut claim = orch
        .claim_next(PROJECT, "worker-2", 3600, &clock, &redactor)?
        .ok_or("stagnant reclaim missing")?;
    let mut window_after_stop = 0;
    for _ in 0..2 {
        if drift_report(&mut orch, &mut claim, &DRIFT_SPEND, &clock, &redactor)?
            .stagnation_stop
            .is_none()
        {
            window_after_stop += 1;
        }
    }
    let second_stop = drift_report(&mut orch, &mut claim, &DRIFT_SPEND, &clock, &redactor)?
        .stagnation_stop
        .ok_or("second stagnation stop missing")?;
    let paused = orch.database().get_task(PROJECT, STAGNANT_TASK)?;
    let escalated_resume =
        error_label(orch.resume(PROJECT, STAGNANT_TASK, paused.version, &clock, &redactor));
    let escalated_retry = error_label(orch.retry(
        PROJECT,
        STAGNANT_TASK,
        paused.version,
        None,
        &clock,
        &redactor,
    ));
    let paused_claimable = orch
        .claim_next(PROJECT, "worker-3", 30, &clock, &redactor)?
        .is_some();

    // Progress tokens: a new token resets, a repeated token does not count.
    let mut claim = drift_task(&mut orch, PROGRESS_TASK, Some(2), &clock)?;
    let mut progress_flags = Vec::new();
    let mut progress_stop_seq = 0;
    for spec in [
        DriftSpec {
            evidence: &["ev-1"],
            ..DRIFT_SPEND
        },
        DriftSpec {
            evidence: &["ev-1"],
            ..DRIFT_SPEND
        },
        DriftSpec {
            tokens: 0,
            ..DRIFT_SPEND
        },
        DriftSpec {
            criteria: &["crit-a"],
            ..DRIFT_SPEND
        },
        DRIFT_SPEND,
        DRIFT_SPEND,
    ] {
        let result = drift_report(&mut orch, &mut claim, &spec, &clock, &redactor)?;
        progress_flags.push(result.report.made_progress);
        if let Some(stop) = result.stagnation_stop {
            progress_stop_seq = stop.report_seq;
            break;
        }
    }

    // Reopen and recover: persisted reasons are reported without mutation.
    let before: Vec<_> = [DRIFT_TASK, STAGNANT_TASK]
        .iter()
        .map(|task| orch.database().get_task(PROJECT, task))
        .collect::<Result<_, _>>()?;
    drop(orch);
    let mut reopened = new_orchestrator(&db_path, &clock)?;
    clock.advance(7200);
    let mut receiver = LoopFixtureReceiver;
    let checks: HashMap<String, TaskRevalidation> = [DRIFT_TASK, STAGNANT_TASK, PROGRESS_TASK]
        .iter()
        .map(|task| (task.to_string(), TaskRevalidation::all_clear()))
        .collect();
    let report = reopened.recover(PROJECT, &mut receiver, &checks, None, &clock, &redactor)?;
    let recovery_reason = |task: &str| {
        report
            .blocked
            .iter()
            .find(|entry| entry.task_id == task)
            .map(|entry| entry.reason.clone())
            .unwrap_or_default()
    };
    let recovery_drift = recovery_reason(DRIFT_TASK);
    let recovery_stagnant = recovery_reason(STAGNANT_TASK);
    let recovery_progress = recovery_reason(PROGRESS_TASK);
    let after: Vec<_> = [DRIFT_TASK, STAGNANT_TASK]
        .iter()
        .map(|task| reopened.database().get_task(PROJECT, task))
        .collect::<Result<_, _>>()?;
    let recovery_unchanged = before == after;
    let stops = reopened.list_stagnation_stops(PROJECT, STAGNANT_TASK)?;
    let restarted = reopened.restart(
        PROJECT,
        STAGNANT_TASK,
        paused.version,
        &json!({"strategy": "fresh-start"}),
        &clock,
        &redactor,
    )?;
    let listings = json!({
        "goals": reopened.list_goal_contracts(PROJECT, DRIFT_TASK)?,
        "reports": reopened.list_progress_reports(PROJECT, DRIFT_TASK)?,
        "stops": &stops,
    })
    .to_string();
    let schema_version = reopened.database().schema_version()?;
    drop(reopened);
    let files = [
        db_path.clone(),
        PathBuf::from(format!("{}-wal", db_path.display())),
    ];
    let canary_absent_from_storage = !listings.contains(CANARY)
        && files.iter().all(|path| {
            std::fs::read(path)
                .map(|bytes| !bytes_contain(&bytes, CANARY.as_bytes()))
                .unwrap_or(true)
        });

    let drift_kinds: Vec<&str> = drifted
        .report
        .findings
        .iter()
        .map(|finding| finding.kind.as_str())
        .collect();
    let out = json!({
        "contract_version": ORCHESTRATOR_CONTRACT_VERSION,
        "schema_version": schema_version,
        "drift": {
            "in_scope_unchanged": in_scope_unchanged,
            "outcome": drifted.report.outcome.as_str(),
            "finding_kinds": drift_kinds,
            "finding_count": drifted.report.finding_count,
            "status": drift_blocked.status.as_str(),
            "wait_reason": drift_blocked.wait_reason,
            "lease_released": drift_lease_released,
            "single_event": drift_events == 1,
            "goal_events": goal_events,
            "redaction_label": canary_label,
            "criterion_label": unknown_label,
            "goal_redaction_label": goal_redaction_label,
            "goal_window_label": goal_window_label,
            "duplicate_label": duplicate_label,
        },
        "stagnation": {
            "early_stops": early_stops,
            "first_ordinal": first_stop.ordinal,
            "first_window": first_stop.window,
            "first_outcome": first_stop.outcome.as_str(),
            "blocked_status": stagnant.status.as_str(),
            "blocked_reason": stagnant.wait_reason,
            "plain_resume": plain_resume,
            "strategy_version": strategy.version,
            "resumed_status": resumed.status.as_str(),
            "window_after_stop_no_stop": window_after_stop == 2,
            "second_ordinal": second_stop.ordinal,
            "second_outcome": second_stop.outcome.as_str(),
            "paused_status": paused.status.as_str(),
            "paused_reason": paused.wait_reason,
            "escalated_resume": escalated_resume,
            "escalated_retry": escalated_retry,
            "paused_claimable": paused_claimable,
            "restart_status": restarted.status.as_str(),
            "restart_attempt": restarted.attempt,
        },
        "progress": {
            "made_progress": progress_flags,
            "stop_seq": progress_stop_seq,
        },
        "recovery": {
            "drift_reason": recovery_drift,
            "stagnant_reason": recovery_stagnant,
            "progress_reason": recovery_progress,
            "unchanged": recovery_unchanged,
            "durable_stops": stops.len(),
        },
        "canary_absent_from_storage": canary_absent_from_storage,
    });
    let expected = json!({
        "contract_version": 41,
        "schema_version": 37,
        "drift": {
            "in_scope_unchanged": true,
            "outcome": "drift_detected",
            "finding_kinds": ["write_scope", "non_goal"],
            "finding_count": 2,
            "status": "blocked",
            "wait_reason": "drift_detected",
            "lease_released": true,
            "single_event": true,
            "goal_events": 1,
            "redaction_label": "drift_redaction",
            "criterion_label": "progress_criterion_unknown",
            "goal_redaction_label": "goal_contract_redaction",
            "goal_window_label": "goal_contract_window",
            "duplicate_label": "progress_report_exists",
        },
        "stagnation": {
            "early_stops": 0,
            "first_ordinal": 1,
            "first_window": 3,
            "first_outcome": "stagnation_detected",
            "blocked_status": "blocked",
            "blocked_reason": "stagnation_detected",
            "plain_resume": "stagnation_strategy_required",
            "strategy_version": 1,
            "resumed_status": "queued",
            "window_after_stop_no_stop": true,
            "second_ordinal": 2,
            "second_outcome": "stagnation_escalated",
            "paused_status": "paused",
            "paused_reason": "stagnation_escalated",
            "escalated_resume": "stagnation_escalation_required",
            "escalated_retry": "stagnation_escalation_required",
            "paused_claimable": false,
            "restart_status": "queued",
            "restart_attempt": 2,
        },
        "progress": {
            "made_progress": [true, false, false, true, false, false],
            "stop_seq": 6,
        },
        "recovery": {
            "drift_reason": "drift_detected",
            "stagnant_reason": "stagnation_escalated",
            "progress_reason": "stagnation_detected",
            "unchanged": true,
            "durable_stops": 2,
        },
        "canary_absent_from_storage": true,
    });
    if out != expected {
        return Err(format!("drift-stagnation fixture mismatch: {out}").into());
    }
    Ok(out)
}

fn triggers_scheduler() -> Result<Value, Box<dyn std::error::Error>> {
    const CANARY: &str = "fixture-trigger-canary-wp05";
    const SLOT: i64 = 1_774_861_200; // 2026-03-30T09:00:00Z
    const SPRING_GAP: i64 = 1_774_747_800; // 2026-03-29T01:30:00Z (02:30 Europe/Berlin gap)
    const SPRING_NEXT_DAY: i64 = 1_774_830_600; // 2026-03-30T00:30:00Z (02:30 CEST)
    const FOLD_EARLIER: i64 = 1_792_888_200; // 2026-10-25T00:30:00Z (02:30 CEST)
    const FOLD_LATER: i64 = 1_792_891_800; // 2026-10-25T01:30:00Z (02:30 CET)

    let dir = tempfile::tempdir()?;
    let clock = FixedClock::new(1_774_699_200);
    let redactor = Redactor::empty();
    let mut orch = new_orchestrator(&dir.path().join("triggers.sqlite"), &clock)?;
    let env = security_environment(dir.path())?;
    let approvals_before = env.approvals.list_pending().len();
    let grants_before = env.broker.list_grants().expect("list grants").len();

    let base = |trigger_id: &'static str,
                kind: TriggerKind,
                timezone: &'static str,
                local_date: Option<&'static str>,
                local_time: Option<&'static str>,
                interval_seconds: Option<i64>,
                missed_policy: MissedPolicy,
                template: &'static str| TriggerDraft {
        trigger_id,
        kind,
        timezone,
        local_date,
        local_time,
        interval_seconds,
        window_start: None,
        window_end: None,
        missed_policy,
        template,
        budget_tokens: None,
        tokens_per_firing: None,
        deadline_seconds: None,
    };

    let goal = base(
        "goal",
        TriggerKind::OneTime,
        "UTC",
        Some("2026-03-30"),
        Some("09:00"),
        None,
        MissedPolicy::Skip,
        "run scheduled goal",
    );
    let created = orch.create_trigger(PROJECT, &goal, &clock, &redactor)?;
    let initial_state = created.state;
    let initial_version = created.version;
    let tick_while_disabled_before = orch
        .evaluate_due_triggers(PROJECT, &clock, &redactor)?
        .len();
    clock.set(SLOT);
    let tick_while_disabled_after = orch
        .evaluate_due_triggers(PROJECT, &clock, &redactor)?
        .len();
    let tasks_while_disabled = orch.database().list_tasks(PROJECT)?.len();
    let stale_activate = error_label(orch.activate_trigger(
        TriggerControl {
            project_id: PROJECT,
            trigger_id: "goal",
            expected_version: 2,
            actor: "owner",
        },
        &clock,
    ));
    let bad_actor = error_label(orch.activate_trigger(
        TriggerControl {
            project_id: PROJECT,
            trigger_id: "goal",
            expected_version: 1,
            actor: "bad actor",
        },
        &clock,
    ));
    let activated = orch.activate_trigger(
        TriggerControl {
            project_id: PROJECT,
            trigger_id: "goal",
            expected_version: 1,
            actor: "owner",
        },
        &clock,
    )?;
    let dry_plan = orch.dry_run_triggers(PROJECT, SLOT)?;
    let dry_run_outcome = dry_plan[0].outcome.as_str().to_string();
    let dry_run_version_unchanged = orch.get_trigger(PROJECT, "goal")?.version == activated.version;
    let dry_run_tasks = orch.database().list_tasks(PROJECT)?.len();
    let firings = orch.evaluate_due_triggers(PROJECT, &clock, &redactor)?;
    let firing = firings
        .iter()
        .find(|firing| firing.trigger_id == "goal")
        .ok_or("goal firing missing")?
        .clone();
    let expected_task = trigger_task_id(PROJECT, "goal", SLOT);
    let task = orch.database().get_task(PROJECT, &expected_task)?;
    let duplicate_tick = orch
        .evaluate_due_triggers(PROJECT, &clock, &redactor)?
        .len();
    let history = orch.list_trigger_firings(PROJECT, "goal")?;
    let dry_run_after = orch.dry_run_triggers(PROJECT, SLOT)?[0]
        .outcome
        .as_str()
        .to_string();
    let task_lease_absent = orch
        .database()
        .get_lease(PROJECT, &expected_task)?
        .is_none();
    let approvals_after = env.approvals.list_pending().len();
    let grants_after = env.broker.list_grants().expect("list grants").len();

    // Canary template: stored redacted, absent from events and database files.
    let canary_redactor = Redactor::new([CANARY])?;
    let template = format!("run scheduled goal with secret {CANARY} hidden");
    let canary_draft = TriggerDraft {
        template: &template,
        ..base(
            "canary",
            TriggerKind::OneTime,
            "UTC",
            Some("2026-03-30"),
            Some("09:30"),
            None,
            MissedPolicy::Skip,
            "unused",
        )
    };
    let canary_trigger = orch.create_trigger(PROJECT, &canary_draft, &clock, &canary_redactor)?;
    let template_redacted =
        canary_trigger.template.contains("[REDACTED]") && !canary_trigger.template.contains(CANARY);
    orch.activate_trigger(
        TriggerControl {
            project_id: PROJECT,
            trigger_id: "canary",
            expected_version: 1,
            actor: "owner",
        },
        &clock,
    )?;
    clock.set(SLOT + 1800);
    let canary_task = orch
        .evaluate_due_triggers(PROJECT, &clock, &redactor)?
        .into_iter()
        .find(|firing| firing.trigger_id == "canary")
        .and_then(|firing| firing.task_id)
        .ok_or("canary task missing")?;
    let impkeeper_storage::ReplayOutcome::Events(canary_page) =
        orch.database().replay(PROJECT, &canary_task, None)?
    else {
        return Err("unexpected resync".into());
    };
    let event_canary_absent = canary_page
        .events
        .iter()
        .all(|event| !event.payload.to_string().contains(CANARY));
    let schema_version = orch.database().schema_version()?;
    drop(orch);

    // DST transitions: spring-forward gap skipped, fall-back fires once earlier.
    let dst_clock = FixedClock::new(1_774_699_200);
    let mut dst = new_orchestrator(&dir.path().join("dst.sqlite"), &dst_clock)?;
    let spring = base(
        "spring",
        TriggerKind::Recurring,
        "Europe/Berlin",
        None,
        Some("02:30"),
        None,
        MissedPolicy::Skip,
        "run spring goal",
    );
    dst.create_trigger(PROJECT, &spring, &dst_clock, &redactor)?;
    dst.activate_trigger(
        TriggerControl {
            project_id: PROJECT,
            trigger_id: "spring",
            expected_version: 1,
            actor: "owner",
        },
        &dst_clock,
    )?;
    dst_clock.set(SPRING_GAP);
    let spring_gap = dst
        .evaluate_due_triggers(PROJECT, &dst_clock, &redactor)?
        .into_iter()
        .find(|firing| firing.trigger_id == "spring")
        .ok_or("spring gap firing missing")?;
    dst_clock.set(SPRING_NEXT_DAY);
    let spring_next = dst
        .evaluate_due_triggers(PROJECT, &dst_clock, &redactor)?
        .into_iter()
        .find(|firing| firing.trigger_id == "spring")
        .ok_or("spring next firing missing")?;
    let spring_def = dst.get_trigger(PROJECT, "spring")?;
    dst.cancel_trigger(
        TriggerControl {
            project_id: PROJECT,
            trigger_id: "spring",
            expected_version: spring_def.version,
            actor: "owner",
        },
        &dst_clock,
    )?;
    dst_clock.set(FOLD_EARLIER - 45_000);
    let autumn = TriggerDraft {
        trigger_id: "autumn",
        template: "run autumn goal",
        ..spring
    };
    dst.create_trigger(PROJECT, &autumn, &dst_clock, &redactor)?;
    dst.activate_trigger(
        TriggerControl {
            project_id: PROJECT,
            trigger_id: "autumn",
            expected_version: 1,
            actor: "owner",
        },
        &dst_clock,
    )?;
    dst_clock.set(FOLD_EARLIER - 60);
    let fold_tick_before = dst
        .evaluate_due_triggers(PROJECT, &dst_clock, &redactor)?
        .iter()
        .all(|firing| firing.trigger_id != "autumn");
    dst_clock.set(FOLD_EARLIER);
    let fold = dst
        .evaluate_due_triggers(PROJECT, &dst_clock, &redactor)?
        .into_iter()
        .find(|firing| firing.trigger_id == "autumn")
        .ok_or("autumn fold firing missing")?;
    dst_clock.set(FOLD_LATER);
    let fold_later_empty = dst
        .evaluate_due_triggers(PROJECT, &dst_clock, &redactor)?
        .iter()
        .all(|firing| firing.trigger_id != "autumn");
    let fold_history = dst.list_trigger_firings(PROJECT, "autumn")?.len();

    // Interval missed runs: skip and coalesce_one without a firing storm.
    let missed_clock = FixedClock::new(1_774_699_200);
    let mut missed = new_orchestrator(&dir.path().join("missed.sqlite"), &missed_clock)?;
    let skip_draft = base(
        "skip-trigger",
        TriggerKind::Interval,
        "UTC",
        None,
        None,
        Some(60),
        MissedPolicy::Skip,
        "run interval goal",
    );
    let coalesce_draft = TriggerDraft {
        trigger_id: "coalesce-trigger",
        missed_policy: MissedPolicy::CoalesceOne,
        ..skip_draft
    };
    missed.create_trigger(PROJECT, &skip_draft, &missed_clock, &redactor)?;
    missed.activate_trigger(
        TriggerControl {
            project_id: PROJECT,
            trigger_id: "skip-trigger",
            expected_version: 1,
            actor: "owner",
        },
        &missed_clock,
    )?;
    missed.create_trigger(PROJECT, &coalesce_draft, &missed_clock, &redactor)?;
    missed.activate_trigger(
        TriggerControl {
            project_id: PROJECT,
            trigger_id: "coalesce-trigger",
            expected_version: 1,
            actor: "owner",
        },
        &missed_clock,
    )?;
    missed_clock.advance(150);
    let missed_firings = missed.evaluate_due_triggers(PROJECT, &missed_clock, &redactor)?;
    let missed_skip = missed_firings
        .iter()
        .find(|firing| firing.trigger_id == "skip-trigger")
        .ok_or("skip missed firing missing")?;
    let missed_coalesce = missed_firings
        .iter()
        .find(|firing| firing.trigger_id == "coalesce-trigger")
        .ok_or("coalesce missed firing missing")?;
    let missed_tasks = missed.database().list_tasks(PROJECT)?.len();

    // Guards: window, deadline, budget refusal and cancellation.
    let guard_clock = FixedClock::new(1_774_699_200);
    let mut guard = new_orchestrator(&dir.path().join("guards.sqlite"), &guard_clock)?;
    let window_out = TriggerDraft {
        window_start: Some(600),
        window_end: Some(720),
        ..base(
            "window-out",
            TriggerKind::Recurring,
            "UTC",
            None,
            Some("09:00"),
            None,
            MissedPolicy::Skip,
            "window goal",
        )
    };
    let deadline = TriggerDraft {
        deadline_seconds: Some(60),
        ..base(
            "deadline",
            TriggerKind::OneTime,
            "UTC",
            Some("2026-03-29"),
            Some("09:00"),
            None,
            MissedPolicy::Skip,
            "deadline goal",
        )
    };
    guard.create_trigger(PROJECT, &window_out, &guard_clock, &redactor)?;
    guard.activate_trigger(
        TriggerControl {
            project_id: PROJECT,
            trigger_id: "window-out",
            expected_version: 1,
            actor: "owner",
        },
        &guard_clock,
    )?;
    guard.create_trigger(PROJECT, &deadline, &guard_clock, &redactor)?;
    guard.activate_trigger(
        TriggerControl {
            project_id: PROJECT,
            trigger_id: "deadline",
            expected_version: 1,
            actor: "owner",
        },
        &guard_clock,
    )?;
    guard_clock.set(1_774_780_200); // 2026-03-29T10:30:00Z
    let guard_firings = guard.evaluate_due_triggers(PROJECT, &guard_clock, &redactor)?;
    let window_outcome = guard_firings
        .iter()
        .find(|firing| firing.trigger_id == "window-out")
        .ok_or("window firing missing")?
        .outcome;
    let deadline_outcome = guard_firings
        .iter()
        .find(|firing| firing.trigger_id == "deadline")
        .ok_or("deadline firing missing")?
        .outcome;
    let budget = TriggerDraft {
        budget_tokens: Some(1),
        tokens_per_firing: Some(1),
        ..base(
            "budget",
            TriggerKind::Interval,
            "UTC",
            None,
            None,
            Some(60),
            MissedPolicy::Skip,
            "budget goal",
        )
    };
    guard.create_trigger(PROJECT, &budget, &guard_clock, &redactor)?;
    guard.activate_trigger(
        TriggerControl {
            project_id: PROJECT,
            trigger_id: "budget",
            expected_version: 1,
            actor: "owner",
        },
        &guard_clock,
    )?;
    guard_clock.advance(60);
    let budget_first = guard
        .evaluate_due_triggers(PROJECT, &guard_clock, &redactor)?
        .into_iter()
        .find(|firing| firing.trigger_id == "budget")
        .ok_or("budget firing missing")?;
    guard_clock.advance(60);
    let budget_second = guard
        .evaluate_due_triggers(PROJECT, &guard_clock, &redactor)?
        .into_iter()
        .find(|firing| firing.trigger_id == "budget")
        .ok_or("budget refusal missing")?;
    let window_def = guard.get_trigger(PROJECT, "window-out")?;
    guard.cancel_trigger(
        TriggerControl {
            project_id: PROJECT,
            trigger_id: "window-out",
            expected_version: window_def.version,
            actor: "owner",
        },
        &guard_clock,
    )?;
    guard_clock.advance(60);
    let cancelled_no_fire = guard
        .evaluate_due_triggers(PROJECT, &guard_clock, &redactor)?
        .iter()
        .all(|firing| firing.trigger_id != "window-out");
    let cancelled_plan = guard
        .dry_run_triggers(PROJECT, guard_clock.now_unix_seconds())?
        .into_iter()
        .find(|plan| plan.trigger_id == "window-out")
        .ok_or("cancelled plan missing")?;

    let files: Vec<PathBuf> = std::fs::read_dir(dir.path())?
        .filter_map(|entry| entry.ok().map(|entry| entry.path()))
        .filter(|path| path.is_file())
        .collect();
    let canary_absent_from_storage = files.iter().all(|path| {
        std::fs::read(path)
            .map(|bytes| !bytes_contain(&bytes, CANARY.as_bytes()))
            .unwrap_or(true)
    });

    let mut out = serde_json::Map::new();
    out.insert(
        "contract_version".into(),
        json!(ORCHESTRATOR_CONTRACT_VERSION),
    );
    out.insert("schema_version".into(), json!(schema_version));
    out.insert("initial_state".into(), json!(initial_state.as_str()));
    out.insert("initial_version".into(), json!(initial_version));
    out.insert(
        "tick_while_disabled_before".into(),
        json!(tick_while_disabled_before),
    );
    out.insert(
        "tick_while_disabled_after".into(),
        json!(tick_while_disabled_after),
    );
    out.insert("tasks_while_disabled".into(), json!(tasks_while_disabled));
    out.insert("stale_activate".into(), json!(stale_activate));
    out.insert("bad_actor".into(), json!(bad_actor));
    out.insert("activated_state".into(), json!(activated.state.as_str()));
    out.insert("activated_version".into(), json!(activated.version));
    out.insert("dry_run_outcome".into(), json!(dry_run_outcome));
    out.insert(
        "dry_run_version_unchanged".into(),
        json!(dry_run_version_unchanged),
    );
    out.insert("dry_run_tasks".into(), json!(dry_run_tasks));
    out.insert("fired_outcome".into(), json!(firing.outcome.as_str()));
    out.insert("fired_slot".into(), json!(firing.scheduled_slot));
    out.insert(
        "fired_slot_matches".into(),
        json!(firing.scheduled_slot == SLOT),
    );
    out.insert(
        "task_id_matches".into(),
        json!(firing.task_id.as_deref() == Some(expected_task.as_str())),
    );
    out.insert("task_status".into(), json!(task.status.as_str()));
    out.insert("task_attempt".into(), json!(task.attempt));
    out.insert("task_wait_reason".into(), json!(task.wait_reason));
    out.insert("duplicate_tick".into(), json!(duplicate_tick));
    out.insert("history_len".into(), json!(history.len()));
    out.insert("dry_run_after".into(), json!(dry_run_after));
    out.insert("task_lease_absent".into(), json!(task_lease_absent));
    out.insert(
        "approvals_unchanged".into(),
        json!(approvals_before == approvals_after && approvals_after == 0),
    );
    out.insert(
        "grants_unchanged".into(),
        json!(grants_before == grants_after && grants_after == 0),
    );
    out.insert(
        "spring_gap_outcome".into(),
        json!(spring_gap.outcome.as_str()),
    );
    out.insert("spring_gap_slot".into(), json!(spring_gap.scheduled_slot));
    out.insert(
        "spring_gap_task_none".into(),
        json!(spring_gap.task_id.is_none()),
    );
    out.insert(
        "spring_next_outcome".into(),
        json!(spring_next.outcome.as_str()),
    );
    out.insert(
        "spring_next_has_task".into(),
        json!(spring_next.task_id.is_some()),
    );
    out.insert("fold_tick_before_empty".into(), json!(fold_tick_before));
    out.insert("fold_outcome".into(), json!(fold.outcome.as_str()));
    out.insert(
        "fold_slot_matches".into(),
        json!(fold.scheduled_slot == FOLD_EARLIER),
    );
    out.insert("fold_later_empty".into(), json!(fold_later_empty));
    out.insert("fold_history_len".into(), json!(fold_history));
    out.insert(
        "missed".into(),
        json!({
            "skip_outcome": missed_skip.outcome.as_str(),
            "skip_task_none": missed_skip.task_id.is_none(),
            "coalesce_outcome": missed_coalesce.outcome.as_str(),
            "coalesce_task_some": missed_coalesce.task_id.is_some(),
            "tasks": missed_tasks,
        }),
    );
    out.insert(
        "guards".into(),
        json!({
            "window_outcome": window_outcome.as_str(),
            "deadline_outcome": deadline_outcome.as_str(),
            "budget_first_outcome": budget_first.outcome.as_str(),
            "budget_first_debit": budget_first.debit_tokens,
            "budget_second_outcome": budget_second.outcome.as_str(),
            "budget_second_debit": budget_second.debit_tokens,
            "budget_second_task_none": budget_second.task_id.is_none(),
            "cancelled_no_fire": cancelled_no_fire,
            "cancelled_plan": cancelled_plan.outcome.as_str(),
        }),
    );
    out.insert("template_redacted".into(), json!(template_redacted));
    out.insert("event_canary_absent".into(), json!(event_canary_absent));
    out.insert(
        "canary_absent_from_storage".into(),
        json!(canary_absent_from_storage),
    );
    Ok(Value::Object(out))
}

#[derive(Default)]
struct EmergencyNoopReceiver {
    dispatch: Cell<usize>,
    read_back: Cell<usize>,
}

impl EffectReceiver for EmergencyNoopReceiver {
    fn dispatch(
        &mut self,
        _idem_key: &str,
        _effect_id: &str,
        _payload_json: &str,
    ) -> Result<Value, ReceiverError> {
        self.dispatch.set(self.dispatch.get() + 1);
        Ok(Value::Null)
    }

    fn read_back(&self, _idem_key: &str) -> ReadBack {
        self.read_back.set(self.read_back.get() + 1);
        ReadBack::NotApplied
    }
}

fn storage_error_label<T>(result: Result<T, StorageError>) -> String {
    match result {
        Ok(_) => "ok".to_string(),
        Err(StorageError::Emergency(label)) => label.to_string(),
        Err(other) => format!("{other:?}"),
    }
}

fn emergency_stop() -> Result<Value, Box<dyn std::error::Error>> {
    const CANARY: &str = "fixture-emergency-canary-wp05";
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("emergency.sqlite");
    let clock = FixedClock::new(NOW);
    let redactor = Redactor::empty();
    let security = security_environment(dir.path())?;
    security.broker.store_grant(fixture_grant(
        "temp-grant",
        Some("task-run"),
        "cred-active",
        Some(NOW + 3600),
    ))?;

    let mut orch = Orchestrator::open(&path, &clock, &mut DeterministicRandom::new(7))?;
    let schema_version = orch.database().schema_version()?;

    orch.database_mut()
        .create_task(PROJECT, "task-run", &clock, &redactor)?;
    let claimed = orch
        .claim_next(PROJECT, "worker", 30, &clock, &redactor)?
        .ok_or("claim missing")?;
    orch.database_mut()
        .create_task(PROJECT, "task-a", &clock, &redactor)?;
    orch.database_mut()
        .create_task(PROJECT, "task-b", &clock, &redactor)?;
    orch.database_mut()
        .create_task(PROJECT, "task-paused", &clock, &redactor)?;
    orch.database_mut()
        .pause_task(PROJECT, "task-paused", 1, &clock, &redactor)?;
    orch.database_mut()
        .create_task(PROJECT, "task-uncertain", &clock, &redactor)?;
    orch.database_mut().prepare_effect(
        &NewEffect {
            project_id: PROJECT,
            task_id: "task-uncertain",
            idem_key: "idem-u",
            effect_id: "effect-u",
            payload: &json!({"step": "uncertain"}),
        },
        &clock,
        &redactor,
    )?;
    orch.database_mut()
        .try_mark_dispatched("idem-u", &clock, &redactor)?;
    orch.database_mut()
        .mark_effect_uncertain("idem-u", "fixture_uncertain", &clock, &redactor)?;
    orch.database_mut().prepare_effect(
        &NewEffect {
            project_id: PROJECT,
            task_id: "task-run",
            idem_key: "idem-c",
            effect_id: "effect-c",
            payload: &json!({"step": "confirm"}),
        },
        &clock,
        &redactor,
    )?;
    orch.database_mut()
        .try_mark_dispatched("idem-c", &clock, &redactor)?;

    let canary_redactor = Redactor::new([CANARY])?;
    orch.checkpoint(
        PROJECT,
        "task-a",
        &CheckpointDraft::minimal(1, &format!("secret {CANARY} hidden"), "next"),
        &clock,
        &canary_redactor,
    )?;
    let template = format!("run goal with secret {CANARY} hidden");
    let draft = TriggerDraft {
        trigger_id: "tick-e",
        kind: TriggerKind::Interval,
        timezone: "UTC",
        local_date: None,
        local_time: None,
        interval_seconds: Some(60),
        window_start: None,
        window_end: None,
        missed_policy: MissedPolicy::Skip,
        template: &template,
        budget_tokens: None,
        tokens_per_firing: None,
        deadline_seconds: None,
    };
    orch.create_trigger(PROJECT, &draft, &clock, &canary_redactor)?;
    let template_redacted = !orch
        .get_trigger(PROJECT, "tick-e")?
        .template
        .contains(CANARY);
    orch.activate_trigger(
        TriggerControl {
            project_id: PROJECT,
            trigger_id: "tick-e",
            expected_version: 1,
            actor: "owner",
        },
        &clock,
    )?;
    let fence = DelegationFence::from_claim(&claimed)?;

    let report = orch.activate_emergency_stop("owner", Some(&security.broker), &clock)?;
    let activation_active = report.state.active;
    let activation_version = report.state.version;
    let stop_epoch = report.state.stop_epoch;
    let interrupted_ids: Vec<&str> = report
        .interrupted
        .iter()
        .map(|task| task.task_id.as_str())
        .collect();
    let all_interrupted = [
        "task-run",
        "task-a",
        "task-b",
        "task-paused",
        "task-uncertain",
    ]
    .iter()
    .all(|id| interrupted_ids.contains(id));
    let uncertain_flag = report
        .interrupted
        .iter()
        .find(|task| task.task_id == "task-uncertain")
        .is_some_and(|task| task.uncertain_effect);
    let released_none = report.interrupted.iter().all(|task| !task.released);
    let halted_trigger = orch.get_trigger(PROJECT, "tick-e")?;
    let halted_trigger_disabled = halted_trigger.state.as_str() == "disabled";
    let halted_trigger_version = halted_trigger.version;
    let halted_triggers_len = report.halted_triggers.len();
    let uncertain_effects_len = report.uncertain_effects.len();
    let grant_revoked = security
        .broker
        .list_grants()
        .expect("list grants")
        .iter()
        .find(|grant| grant.id == "temp-grant")
        .is_some_and(|grant| grant.revoked);
    let history_after_activate = orch.emergency_stop_history()?.len();

    let tasks_before = serde_json::to_string(&orch.database().list_tasks(PROJECT)?)?;
    let triggers_before = serde_json::to_string(&orch.database().list_triggers(PROJECT)?)?;
    let journal_before = format!(
        "{:?}{:?}",
        orch.database().get_journal("idem-u")?,
        orch.database().get_journal("idem-c")?
    );
    let lease_before = format!("{:?}", orch.database().get_lease(PROJECT, "task-run")?);
    let firings_before = serde_json::to_string(&orch.list_trigger_firings(PROJECT, "tick-e")?)?;
    let slots_before = format!(
        "{:?}",
        orch.database()
            .list_delegations(PROJECT, "task-run", &clock)?
    );
    let mut receiver = EmergencyNoopReceiver::default();

    let claim_active = error_label(orch.claim_next(PROJECT, "worker", 30, &clock, &redactor));
    let recovery_active = orch.recover(
        PROJECT,
        &mut receiver,
        &HashMap::new(),
        None,
        &clock,
        &redactor,
    )?;
    let recovery_active_blocked = recovery_active.resumed.is_empty()
        && recovery_active.blocked.len() == 5
        && recovery_active
            .blocked
            .iter()
            .all(|blocked| blocked.reason == "emergency_stop_active");
    let tick_active = error_label(orch.evaluate_due_triggers(PROJECT, &clock, &redactor));
    let resume_active = error_label(orch.resume(PROJECT, "task-paused", 2, &clock, &redactor));
    let retry_active = error_label(orch.retry_later(PROJECT, "task-a", 1, None, &clock, &redactor));
    let delegation_active =
        storage_error_label(
            orch.database_mut()
                .start_delegation(fence, "late-slot", true, &clock),
        );
    let confirm_active = storage_error_label(orch.database_mut().confirm_effect(
        "idem-c",
        &json!({"ok": true}),
        &clock,
        &redactor,
    ));
    let recover_task_active = storage_error_label(orch.database_mut().recover_task(
        PROJECT,
        "task-uncertain",
        &mut receiver,
        &clock,
        &redactor,
    ));
    let unchanged_while_active = tasks_before
        == serde_json::to_string(&orch.database().list_tasks(PROJECT)?)?
        && triggers_before == serde_json::to_string(&orch.database().list_triggers(PROJECT)?)?
        && journal_before
            == format!(
                "{:?}{:?}",
                orch.database().get_journal("idem-u")?,
                orch.database().get_journal("idem-c")?
            )
        && lease_before == format!("{:?}", orch.database().get_lease(PROJECT, "task-run")?)
        && firings_before == serde_json::to_string(&orch.list_trigger_firings(PROJECT, "tick-e")?)?
        && slots_before
            == format!(
                "{:?}",
                orch.database()
                    .list_delegations(PROJECT, "task-run", &clock)?
            );

    drop(orch);
    let reopen_clock = FixedClock::new(NOW + 120);
    let mut orch = Orchestrator::open(&path, &reopen_clock, &mut DeterministicRandom::new(8))?;
    let reopen_state = orch.emergency_stop_state()?;
    let reopen_active = reopen_state.active;
    let reopen_version = reopen_state.version;
    let before_reopen_attempts = format!(
        "{}|{}|{:?}|{:?}|{}|{:?}",
        serde_json::to_string(&orch.database().list_tasks(PROJECT)?)?,
        serde_json::to_string(&orch.database().list_triggers(PROJECT)?)?,
        orch.database().get_journal("idem-u")?,
        orch.database().get_journal("idem-c")?,
        serde_json::to_string(&orch.list_trigger_firings(PROJECT, "tick-e")?)?,
        orch.database()
            .list_delegations(PROJECT, "task-run", &reopen_clock)?
    );
    let reopen_claim =
        error_label(orch.claim_next(PROJECT, "worker", 30, &reopen_clock, &redactor));
    let reopen_recovery = orch.recover(
        PROJECT,
        &mut receiver,
        &HashMap::new(),
        None,
        &reopen_clock,
        &redactor,
    )?;
    let reopen_recovery_blocked = reopen_recovery.resumed.is_empty()
        && reopen_recovery.blocked.len() == 5
        && reopen_recovery
            .blocked
            .iter()
            .all(|blocked| blocked.reason == "emergency_stop_active");
    let reopen_tick = error_label(orch.evaluate_due_triggers(PROJECT, &reopen_clock, &redactor));
    let reopen_unchanged = before_reopen_attempts
        == format!(
            "{}|{}|{:?}|{:?}|{}|{:?}",
            serde_json::to_string(&orch.database().list_tasks(PROJECT)?)?,
            serde_json::to_string(&orch.database().list_triggers(PROJECT)?)?,
            orch.database().get_journal("idem-u")?,
            orch.database().get_journal("idem-c")?,
            serde_json::to_string(&orch.list_trigger_firings(PROJECT, "tick-e")?)?,
            orch.database()
                .list_delegations(PROJECT, "task-run", &reopen_clock)?
        );

    let stale_release = error_label(orch.release_emergency_stop(
        "owner",
        9,
        &[],
        Some(&security.broker),
        &reopen_clock,
    ));
    let actor_release = error_label(orch.release_emergency_stop(
        "bad actor!",
        1,
        &[],
        Some(&security.broker),
        &reopen_clock,
    ));
    let ineligible_release = error_label(orch.release_emergency_stop(
        "owner",
        1,
        &[EmergencyTaskRef {
            project_id: PROJECT.to_string(),
            task_id: "missing".to_string(),
        }],
        Some(&security.broker),
        &reopen_clock,
    ));
    let duplicate_release = error_label(orch.release_emergency_stop(
        "owner",
        1,
        &[
            EmergencyTaskRef {
                project_id: PROJECT.to_string(),
                task_id: "task-a".to_string(),
            },
            EmergencyTaskRef {
                project_id: PROJECT.to_string(),
                task_id: "task-a".to_string(),
            },
        ],
        Some(&security.broker),
        &reopen_clock,
    ));
    let release = orch.release_emergency_stop(
        "owner",
        1,
        &[EmergencyTaskRef {
            project_id: PROJECT.to_string(),
            task_id: "task-a".to_string(),
        }],
        Some(&security.broker),
        &reopen_clock,
    )?;
    let released_stop_inactive = !release.state.active;
    let released_version = release.state.version;
    let task_a_released = release
        .interrupted
        .iter()
        .find(|task| task.task_id == "task-a")
        .is_some_and(|task| task.released);
    let task_b_not_released = release
        .interrupted
        .iter()
        .find(|task| task.task_id == "task-b")
        .is_some_and(|task| !task.released);
    let history_len = orch.emergency_stop_history()?.len();

    let mut checks = HashMap::new();
    checks.insert("task-a".to_string(), TaskRevalidation::all_clear());
    let release_recovery = orch.recover(
        PROJECT,
        &mut receiver,
        &checks,
        None,
        &reopen_clock,
        &redactor,
    )?;
    let selective_resume =
        release_recovery.resumed.len() == 1 && release_recovery.resumed[0].task_id == "task-a";
    let task_b_blocked = release_recovery.blocked.iter().any(|blocked| {
        blocked.task_id == "task-b" && blocked.reason == "emergency_stop_not_released"
    });
    let tick_after_release = orch
        .evaluate_due_triggers(PROJECT, &reopen_clock, &redactor)?
        .len();
    let trigger_state_after_release = orch
        .get_trigger(PROJECT, "tick-e")?
        .state
        .as_str()
        .to_string();
    let claim_a = orch
        .claim_next(PROJECT, "worker", 30, &reopen_clock, &redactor)?
        .map(|claimed| claimed.task.task_id);
    let claim_after_a = orch
        .claim_next(PROJECT, "worker", 30, &reopen_clock, &redactor)?
        .map(|claimed| claimed.task.task_id);
    let retried_b = orch.retry_later(PROJECT, "task-b", 1, None, &reopen_clock, &redactor)?;
    let retried_b_status = retried_b.status.as_str().to_string();
    let claim_b = orch
        .claim_next(PROJECT, "worker", 30, &reopen_clock, &redactor)?
        .map(|claimed| claimed.task.task_id);
    let claim_after_b = orch
        .claim_next(PROJECT, "worker", 30, &reopen_clock, &redactor)?
        .map(|claimed| claimed.task.task_id);
    let second_release = error_label(orch.release_emergency_stop(
        "owner",
        2,
        &[],
        Some(&security.broker),
        &reopen_clock,
    ));

    let files: Vec<PathBuf> = std::fs::read_dir(dir.path())?
        .filter_map(|entry| entry.ok().map(|entry| entry.path()))
        .filter(|path| path.is_file())
        .collect();
    let canary_absent_from_storage = files.iter().all(|path| {
        std::fs::read(path)
            .map(|bytes| !bytes_contain(&bytes, CANARY.as_bytes()))
            .unwrap_or(true)
    });

    let mut out = serde_json::Map::new();
    out.insert(
        "contract_version".into(),
        json!(ORCHESTRATOR_CONTRACT_VERSION),
    );
    out.insert("schema_version".into(), json!(schema_version));
    out.insert("activation_active".into(), json!(activation_active));
    out.insert("activation_version".into(), json!(activation_version));
    out.insert("stop_epoch".into(), json!(stop_epoch));
    out.insert("all_interrupted".into(), json!(all_interrupted));
    out.insert("uncertain_flag".into(), json!(uncertain_flag));
    out.insert("released_none".into(), json!(released_none));
    out.insert(
        "halted_trigger_disabled".into(),
        json!(halted_trigger_disabled),
    );
    out.insert(
        "halted_trigger_version".into(),
        json!(halted_trigger_version),
    );
    out.insert("halted_triggers_len".into(), json!(halted_triggers_len));
    out.insert("uncertain_effects_len".into(), json!(uncertain_effects_len));
    out.insert("grant_revoked".into(), json!(grant_revoked));
    out.insert(
        "history_after_activate".into(),
        json!(history_after_activate),
    );
    out.insert("claim_active".into(), json!(claim_active));
    out.insert(
        "recovery_active_blocked".into(),
        json!(recovery_active_blocked),
    );
    out.insert("tick_active".into(), json!(tick_active));
    out.insert("resume_active".into(), json!(resume_active));
    out.insert("retry_active".into(), json!(retry_active));
    out.insert("delegation_active".into(), json!(delegation_active));
    out.insert("confirm_active".into(), json!(confirm_active));
    out.insert("recover_task_active".into(), json!(recover_task_active));
    out.insert(
        "unchanged_while_active".into(),
        json!(unchanged_while_active),
    );
    out.insert("reopen_active".into(), json!(reopen_active));
    out.insert("reopen_version".into(), json!(reopen_version));
    out.insert("reopen_claim".into(), json!(reopen_claim));
    out.insert(
        "reopen_recovery_blocked".into(),
        json!(reopen_recovery_blocked),
    );
    out.insert("reopen_tick".into(), json!(reopen_tick));
    out.insert("reopen_unchanged".into(), json!(reopen_unchanged));
    out.insert("stale_release".into(), json!(stale_release));
    out.insert("actor_release".into(), json!(actor_release));
    out.insert("ineligible_release".into(), json!(ineligible_release));
    out.insert("duplicate_release".into(), json!(duplicate_release));
    out.insert(
        "released_stop_inactive".into(),
        json!(released_stop_inactive),
    );
    out.insert("released_version".into(), json!(released_version));
    out.insert("task_a_released".into(), json!(task_a_released));
    out.insert("task_b_not_released".into(), json!(task_b_not_released));
    out.insert("history_len".into(), json!(history_len));
    out.insert("selective_resume".into(), json!(selective_resume));
    out.insert("task_b_blocked".into(), json!(task_b_blocked));
    out.insert("tick_after_release".into(), json!(tick_after_release));
    out.insert(
        "trigger_state_after_release".into(),
        json!(trigger_state_after_release),
    );
    out.insert("claim_a".into(), json!(claim_a));
    out.insert("claim_after_a".into(), json!(claim_after_a));
    out.insert("retried_b_status".into(), json!(retried_b_status));
    out.insert("claim_b".into(), json!(claim_b));
    out.insert("claim_after_b".into(), json!(claim_after_b));
    out.insert("second_release".into(), json!(second_release));
    out.insert("template_redacted".into(), json!(template_redacted));
    out.insert(
        "canary_absent_from_storage".into(),
        json!(canary_absent_from_storage),
    );
    out.insert(
        "receiver_dispatch_calls".into(),
        json!(receiver.dispatch.get()),
    );
    out.insert(
        "receiver_read_back_calls".into(),
        json!(receiver.read_back.get()),
    );
    Ok(Value::Object(out))
}

#[derive(Default)]
struct HandoverFixtureReceiver {
    dispatch: Cell<usize>,
    read_back: Cell<usize>,
}

impl EffectReceiver for HandoverFixtureReceiver {
    fn dispatch(
        &mut self,
        _idem_key: &str,
        _effect_id: &str,
        _payload_json: &str,
    ) -> Result<Value, ReceiverError> {
        self.dispatch.set(self.dispatch.get() + 1);
        Ok(json!({"ok": true}))
    }

    fn read_back(&self, _idem_key: &str) -> ReadBack {
        self.read_back.set(self.read_back.get() + 1);
        ReadBack::Applied {
            receipt: json!({"ok": true}),
        }
    }
}

fn fixture_handover_draft<'a>(
    task_id: &'a str,
    expected_task_version: u32,
    checkpoint_version: u32,
    context_version: u32,
    capacity: Option<u64>,
) -> HandoverDraft<'a> {
    HandoverDraft {
        project_id: PROJECT,
        task_id,
        expected_task_version,
        kind: "provider_change",
        source_provider: "openai",
        source_model: "source-model",
        target_provider: "anthropic",
        target_model: "target-model",
        source_session: "host-session-a",
        target_session: "host-session-b",
        checkpoint_version,
        context_version,
        target_context_tokens: capacity,
        actor: "owner",
        note: "rotate provider",
    }
}

fn session_handover() -> Result<Value, Box<dyn std::error::Error>> {
    const TASK: &str = "task-handover";
    const REVOKED_TASK: &str = "task-revoked";
    const CANARY: &str = "fixture-handover-canary-wp05";

    let dir = tempfile::tempdir()?;
    let db_path = dir.path().join("orchestrator.sqlite");
    let clock = FixedClock::new(NOW);
    let redactor = Redactor::empty();
    let canary_redactor = Redactor::new([CANARY])?;
    let security = security_environment(dir.path())?;
    security
        .broker
        .store_grant(fixture_grant("grant-live", Some(TASK), "cred-active", None))?;
    security.broker.store_grant(fixture_grant(
        "grant-revoked",
        Some(REVOKED_TASK),
        "cred-active",
        None,
    ))?;
    let pending_id = submit_pending(&security.approvals, TASK, None)?;
    let pending_scope = security
        .approvals
        .get(&pending_id)
        .ok_or("pending approval missing")?
        .scope;

    // WP03 catalog fixture supplies the trusted target-model capacities.
    let catalog_path = dir.path().join("catalog.sqlite");
    let clock_dyn: Arc<dyn Clock> = Arc::new(SharedClock(security.clock.clone()));
    let registry = CapabilityRegistry::open(&catalog_path, clock_dyn)?;
    let source_caps = ModelCapabilities {
        context_tokens: Some(8_192),
        ..ModelCapabilities::fixture_for(ProviderKind::OpenAi)
    };
    let target_caps = ModelCapabilities {
        context_tokens: Some(8_192),
        ..ModelCapabilities::fixture_for(ProviderKind::Anthropic)
    };
    let tiny_caps = ModelCapabilities {
        context_tokens: Some(8),
        ..ModelCapabilities::fixture_for(ProviderKind::Anthropic)
    };
    registry.apply_refresh(
        ProviderKind::OpenAi,
        "acct-1",
        "fixture",
        Ok(vec![ModelDescriptor {
            provider: ProviderKind::OpenAi,
            account_id: "acct-1".into(),
            model_id: "source-model".into(),
            model_version: "v1".into(),
            capabilities: source_caps,
        }]),
    )?;
    registry.apply_refresh(
        ProviderKind::Anthropic,
        "acct-1",
        "fixture",
        Ok(vec![
            ModelDescriptor {
                provider: ProviderKind::Anthropic,
                account_id: "acct-1".into(),
                model_id: "target-model".into(),
                model_version: "v1".into(),
                capabilities: target_caps,
            },
            ModelDescriptor {
                provider: ProviderKind::Anthropic,
                account_id: "acct-1".into(),
                model_id: "tiny-model".into(),
                model_version: "v1".into(),
                capabilities: tiny_caps,
            },
        ]),
    )?;
    let source_capacity = registry
        .latest_model(ProviderKind::OpenAi, "acct-1", "source-model", "v1")?
        .and_then(|model| model.capabilities.context_tokens)
        .ok_or("source catalog capacity missing")?;
    let target_capacity = registry
        .latest_model(ProviderKind::Anthropic, "acct-1", "target-model", "v1")?
        .and_then(|model| model.capabilities.context_tokens);
    let tiny_capacity = registry
        .latest_model(ProviderKind::Anthropic, "acct-1", "tiny-model", "v1")?
        .and_then(|model| model.capabilities.context_tokens);
    let _ = source_capacity;

    let mut orch = new_orchestrator(&db_path, &clock)?;
    let schema_version = orch.database().schema_version()?;
    orch.database_mut()
        .create_task(PROJECT, TASK, &clock, &redactor)?;
    let claim = orch
        .claim_next(PROJECT, "worker-1", 30, &clock, &redactor)?
        .ok_or("claim missing")?;
    let fence = DelegationFence::from_claim(&claim)?;
    orch.database_mut()
        .start_delegation(fence, "slot-1", true, &clock)?;
    orch.database_mut().settle_verified_delegation(
        fence,
        "slot-1",
        &[NonZeroU32::new(41).ok_or("receipt")?],
        &clock,
    )?;
    let linked_draft = CheckpointDraft::minimal(1, "handover goal", "continue");
    let _first_checkpoint = orch.checkpoint_with_evidence(
        LinkedCheckpointRequest {
            project_id: PROJECT,
            task_id: TASK,
            expected_task_version: claim.task.version,
            draft: &linked_draft,
            slots: &["slot-1"],
        },
        &clock,
        &redactor,
    )?;
    orch.database_mut().prepare_effect(
        &NewEffect {
            project_id: PROJECT,
            task_id: TASK,
            idem_key: "idem-conf",
            effect_id: "effect-conf",
            payload: &json!({"step": "confirmed"}),
        },
        &clock,
        &redactor,
    )?;
    orch.database_mut()
        .try_mark_dispatched("idem-conf", &clock, &redactor)?;
    orch.database_mut()
        .confirm_effect("idem-conf", &json!({"ok": true}), &clock, &redactor)?;
    orch.database_mut().prepare_effect(
        &NewEffect {
            project_id: PROJECT,
            task_id: TASK,
            idem_key: "idem-unc",
            effect_id: "effect-unc",
            payload: &json!({"step": "uncertain"}),
        },
        &clock,
        &redactor,
    )?;
    orch.database_mut()
        .try_mark_dispatched("idem-unc", &clock, &redactor)?;

    let entries = [
        ContextEntryDraft {
            kind: "goal",
            content: &format!("canonical goal canary {CANARY}"),
        },
        ContextEntryDraft {
            kind: "progress",
            content: "verified checkpoint retained",
        },
    ];
    let loss_note = format!("provider-native reasoning summary omitted {CANARY}");
    let loss_notes = [loss_note.as_str()];
    let snapshot = orch.record_context_snapshot(
        ContextSnapshotDraft {
            project_id: PROJECT,
            task_id: TASK,
            entries: &entries,
            loss_notes: &loss_notes,
        },
        &clock,
        &canary_redactor,
    )?;
    let paused_version = orch.database().get_task(PROJECT, TASK)?.version;
    orch.pause(
        PROJECT,
        TASK,
        paused_version,
        &CheckpointDraft::minimal(2, "paused for handover", "continue on target"),
        &clock,
        &redactor,
    )?;
    let task_before = orch.database().get_task(PROJECT, TASK)?;
    let checkpoints_before = orch.database().list_checkpoint_history(PROJECT, TASK)?;
    let attempts_before = orch.database().list_attempts(PROJECT, TASK)?;
    let linked_before = orch
        .read_checkpoint_with_evidence(PROJECT, TASK, 1)?
        .ok_or("linked checkpoint missing")?;
    let receipts_before = orch.list_delegation_receipts(PROJECT, TASK, "slot-1")?;
    let delegations_before = format!("{:?}", orch.list_delegations(PROJECT, TASK, &clock)?);
    let journal_conf_before = format!("{:?}", orch.database().get_journal("idem-conf")?);
    let journal_unc_before = format!("{:?}", orch.database().get_journal("idem-unc")?);
    let events_before = match orch.database().replay(PROJECT, TASK, None)? {
        ReplayOutcome::Events(page) => page.events.len(),
        ReplayOutcome::ResyncRequired { .. } => return Err("unexpected resync".into()),
    };
    let snapshot_state = |orch: &Orchestrator| -> Result<String, Box<dyn std::error::Error>> {
        Ok(format!(
            "{}|{:?}|{}|{:?}|{}|{:?}|{:?}|{:?}",
            serde_json::to_string(&orch.database().get_task(PROJECT, TASK)?)?,
            orch.database().list_attempts(PROJECT, TASK)?,
            serde_json::to_string(&orch.database().list_checkpoint_history(PROJECT, TASK)?)?,
            orch.list_handovers(PROJECT, TASK)?,
            match orch.database().replay(PROJECT, TASK, None)? {
                ReplayOutcome::Events(page) => page.events.len(),
                ReplayOutcome::ResyncRequired { .. } => 0,
            },
            orch.database().get_journal("idem-conf")?,
            orch.database().get_journal("idem-unc")?,
            orch.list_delegations(PROJECT, TASK, &clock)?
        ))
    };
    let before_rejections = snapshot_state(&orch)?;

    let checkpoint_version = checkpoints_before
        .last()
        .ok_or("checkpoint missing")?
        .version;
    let context_version = snapshot.version;
    let version = task_before.version;
    let mut rejections = serde_json::Map::new();
    let mut stale = fixture_handover_draft(
        TASK,
        version.saturating_sub(1),
        checkpoint_version,
        context_version,
        target_capacity,
    );
    stale.actor = "bad actor!";
    rejections.insert(
        "stale_version".into(),
        json!(error_label(orch.handover_task(stale, &clock, &redactor))),
    );
    let mut actor = fixture_handover_draft(
        TASK,
        version,
        checkpoint_version,
        context_version,
        target_capacity,
    );
    actor.actor = "bad actor!";
    actor.kind = "bogus";
    rejections.insert(
        "bad_actor".into(),
        json!(error_label(orch.handover_task(actor, &clock, &redactor))),
    );
    let mut kind = fixture_handover_draft(
        TASK,
        version,
        checkpoint_version,
        context_version,
        target_capacity,
    );
    kind.kind = "bogus";
    rejections.insert(
        "bad_kind".into(),
        json!(error_label(orch.handover_task(kind, &clock, &redactor))),
    );
    let mut route = fixture_handover_draft(
        TASK,
        version,
        checkpoint_version,
        context_version,
        target_capacity,
    );
    route.target_provider = "bad route";
    rejections.insert(
        "bad_route".into(),
        json!(error_label(orch.handover_task(route, &clock, &redactor))),
    );
    let mut session = fixture_handover_draft(
        TASK,
        version,
        checkpoint_version,
        context_version,
        target_capacity,
    );
    session.target_session = "bad session";
    rejections.insert(
        "bad_session".into(),
        json!(error_label(orch.handover_task(session, &clock, &redactor))),
    );
    let mut unchanged = fixture_handover_draft(
        TASK,
        version,
        checkpoint_version,
        context_version,
        target_capacity,
    );
    unchanged.target_provider = "openai";
    unchanged.target_model = "source-model";
    rejections.insert(
        "unchanged_route".into(),
        json!(error_label(
            orch.handover_task(unchanged, &clock, &redactor)
        )),
    );
    let missing_checkpoint =
        fixture_handover_draft(TASK, version, 99, context_version, target_capacity);
    rejections.insert(
        "missing_checkpoint".into(),
        json!(error_label(orch.handover_task(
            missing_checkpoint,
            &clock,
            &redactor
        ))),
    );
    let missing_context =
        fixture_handover_draft(TASK, version, checkpoint_version, 99, target_capacity);
    rejections.insert(
        "missing_context".into(),
        json!(error_label(orch.handover_task(
            missing_context,
            &clock,
            &redactor
        ))),
    );
    let mut cross_project = fixture_handover_draft(
        TASK,
        version,
        checkpoint_version,
        context_version,
        target_capacity,
    );
    cross_project.project_id = "project-b";
    rejections.insert(
        "cross_project".into(),
        json!(error_label(orch.handover_task(
            cross_project,
            &clock,
            &redactor
        ))),
    );
    let too_small = fixture_handover_draft(
        TASK,
        version,
        checkpoint_version,
        context_version,
        tiny_capacity,
    );
    rejections.insert(
        "context_too_small".into(),
        json!(error_label(
            orch.handover_task(too_small, &clock, &redactor)
        )),
    );
    let mut bad_note = fixture_handover_draft(
        TASK,
        version,
        checkpoint_version,
        context_version,
        target_capacity,
    );
    bad_note.note = "bad\nnote";
    rejections.insert(
        "bad_note".into(),
        json!(error_label(orch.handover_task(bad_note, &clock, &redactor))),
    );
    let rejections_left_no_effect = snapshot_state(&orch)? == before_rejections;

    let handover_note = format!("handover rotate with canary {CANARY}");
    let mut draft = fixture_handover_draft(
        TASK,
        version,
        checkpoint_version,
        context_version,
        target_capacity,
    );
    draft.note = &handover_note;
    let outcome = orch.handover_task(draft, &clock, &canary_redactor)?;
    let attempts_after = orch.database().list_attempts(PROJECT, TASK)?;
    let listed = orch.list_handovers(PROJECT, TASK)?;
    let context_after = orch
        .context_snapshot(PROJECT, TASK, context_version)?
        .ok_or("context readback missing")?;
    let prior_evidence_preserved = checkpoints_before
        == orch.database().list_checkpoint_history(PROJECT, TASK)?
        && linked_before
            == orch
                .read_checkpoint_with_evidence(PROJECT, TASK, 1)?
                .ok_or("linked checkpoint missing")?
        && receipts_before == orch.list_delegation_receipts(PROJECT, TASK, "slot-1")?
        && delegations_before == format!("{:?}", orch.list_delegations(PROJECT, TASK, &clock)?)
        && journal_conf_before == format!("{:?}", orch.database().get_journal("idem-conf")?)
        && journal_unc_before == format!("{:?}", orch.database().get_journal("idem-unc")?);
    let pending_preserved = approval_status_label(
        &security
            .approvals
            .get(&pending_id)
            .ok_or("pending approval missing")?
            .status,
    ) == "pending";
    let events = match orch.database().replay(PROJECT, TASK, None)? {
        ReplayOutcome::Events(page) => page.events,
        ReplayOutcome::ResyncRequired { .. } => return Err("unexpected resync".into()),
    };
    let handover_event = events
        .iter()
        .find(|event| event.event_type == EventType::TaskHandoverRecorded)
        .ok_or("handover event missing")?;
    let combined = format!(
        "{}|{}|{}|{}",
        serde_json::to_string(&listed)?,
        serde_json::to_string(&context_after)?,
        serde_json::to_string(&handover_event.payload)?,
        serde_json::to_string(&outcome.attempt.settings)?
    );
    let provider_native_fields_absent = [
        "provider_session_id",
        "session_id",
        "cache_key",
        "reasoning_handle",
        "hidden_reasoning",
    ]
    .iter()
    .all(|field| !combined.contains(field));

    drop(orch);
    let mut orch = new_orchestrator(&db_path, &clock)?;
    let reopen_handovers = orch.list_handovers(PROJECT, TASK)?;
    let reopen_context = orch
        .context_snapshot(PROJECT, TASK, context_version)?
        .ok_or("context missing after reopen")?;
    let reopen_attempts = orch.database().list_attempts(PROJECT, TASK)?;
    let durable_after_reopen = reopen_handovers == listed
        && reopen_context == snapshot
        && context_after == snapshot
        && reopen_attempts.len() == 2
        && reopen_attempts[0].ended_at.is_some()
        && reopen_attempts[1].handover_seq == Some(1)
        && orch.database().get_task(PROJECT, TASK)?.status == TaskStatus::Queued;

    let mut checks = HashMap::new();
    checks.insert(TASK.to_string(), TaskRevalidation::all_clear());
    let mut refs = HashMap::new();
    refs.insert(
        TASK.to_string(),
        TaskAuthorityRefs {
            approval_ids: vec![pending_id.clone()],
            grant_ids: vec!["grant-live".to_string()],
            credential_id: Some("cred-active".to_string()),
        },
    );
    let mut receiver = HandoverFixtureReceiver::default();
    let authority = RecoveryAuthority {
        stores: AuthorityStores {
            approvals: security.approvals.as_ref(),
            broker: &security.broker,
        },
        refs: &refs,
    };
    let blocked_recovery = orch.recover(
        PROJECT,
        &mut receiver,
        &checks,
        Some(&authority),
        &clock,
        &redactor,
    )?;
    let pending_blocks_recovery = blocked_recovery.resumed.is_empty()
        && blocked_recovery
            .blocked
            .iter()
            .any(|entry| entry.task_id == TASK && entry.reason == "approval_pending");
    let pending_recovery_receiver_zero =
        receiver.dispatch.get() == 0 && receiver.read_back.get() == 0;
    security
        .approvals
        .approve(&pending_id, &pending_scope, "owner", None)?;
    let blocked_version = orch.database().get_task(PROJECT, TASK)?.version;
    orch.resume(PROJECT, TASK, blocked_version, &clock, &redactor)?;
    let clear_recovery = orch.recover(
        PROJECT,
        &mut receiver,
        &checks,
        Some(&authority),
        &clock,
        &redactor,
    )?;
    let recovery_resumed = clear_recovery.resumed.len() == 1
        && clear_recovery.resumed[0].task_id == TASK
        && clear_recovery.resumed[0].reason == "queued";
    let approval_after = approval_status_label(
        &security
            .approvals
            .get(&pending_id)
            .ok_or("approval missing")?
            .status,
    );
    let confirmed_not_repeated =
        orch.database().get_journal("idem-conf")?.state.as_str() == "confirmed";
    let claimed = orch.claim_next(PROJECT, "worker-2", 30, &clock, &redactor)?;
    let claimed = claimed.ok_or("handover claim missing")?;
    let claim_mode = claimed.attempt.mode.as_str().to_string();
    let claim_handover_seq = claimed.attempt.handover_seq;

    // Second task: revoke its grant between sessions; recovery blocks with
    // grant_revoked while the replacement attempt stays unclaimable.
    orch.database_mut()
        .create_task(PROJECT, REVOKED_TASK, &clock, &redactor)?;
    let revoked_entries = [ContextEntryDraft {
        kind: "goal",
        content: "revoked task goal",
    }];
    orch.record_context_snapshot(
        ContextSnapshotDraft {
            project_id: PROJECT,
            task_id: REVOKED_TASK,
            entries: &revoked_entries,
            loss_notes: &[],
        },
        &clock,
        &redactor,
    )?;
    let revoked_paused = orch.database().get_task(PROJECT, REVOKED_TASK)?.version;
    orch.pause(
        PROJECT,
        REVOKED_TASK,
        revoked_paused,
        &CheckpointDraft::minimal(1, "revoked goal", "next"),
        &clock,
        &redactor,
    )?;
    let revoked_task = orch.database().get_task(PROJECT, REVOKED_TASK)?;
    let revoked_cp = orch
        .database()
        .latest_checkpoint_version(PROJECT, REVOKED_TASK)?
        .ok_or("revoked checkpoint missing")?
        .version;
    orch.handover_task(
        fixture_handover_draft(
            REVOKED_TASK,
            revoked_task.version,
            revoked_cp,
            1,
            target_capacity,
        ),
        &clock,
        &redactor,
    )?;
    security.broker.revoke_grant("grant-revoked")?;
    checks.insert(REVOKED_TASK.to_string(), TaskRevalidation::all_clear());
    refs.insert(
        REVOKED_TASK.to_string(),
        TaskAuthorityRefs {
            approval_ids: Vec::new(),
            grant_ids: vec!["grant-revoked".to_string()],
            credential_id: Some("cred-active".to_string()),
        },
    );
    let revoked_authority = RecoveryAuthority {
        stores: AuthorityStores {
            approvals: security.approvals.as_ref(),
            broker: &security.broker,
        },
        refs: &refs,
    };
    let revoked_recovery = orch.recover(
        PROJECT,
        &mut receiver,
        &checks,
        Some(&revoked_authority),
        &clock,
        &redactor,
    )?;
    let revoked_grant_block = revoked_recovery
        .blocked
        .iter()
        .find(|entry| entry.task_id == REVOKED_TASK)
        .map(|entry| entry.reason.clone())
        .unwrap_or_default();

    drop(orch);
    let files: Vec<PathBuf> = std::fs::read_dir(dir.path())?
        .filter_map(|entry| entry.ok().map(|entry| entry.path()))
        .filter(|path| path.is_file())
        .collect();
    let canary_absent_from_storage = files
        .iter()
        .all(|path| !bytes_contain(&std::fs::read(path).unwrap_or_default(), CANARY.as_bytes()));

    let mut out = serde_json::Map::new();
    out.insert(
        "contract_version".into(),
        json!(ORCHESTRATOR_CONTRACT_VERSION),
    );
    out.insert(
        "session_handover_contract_version".into(),
        json!(SESSION_HANDOVER_CONTRACT_VERSION),
    );
    out.insert("schema_version".into(), json!(schema_version));
    out.insert("target_capacity".into(), json!(target_capacity));
    out.insert("tiny_capacity".into(), json!(tiny_capacity));
    out.insert(
        "protected_context_floor".into(),
        json!(protected_context_floor(&snapshot.entries)),
    );
    out.insert("rejections".into(), Value::Object(rejections));
    out.insert(
        "rejections_left_no_effect".into(),
        json!(rejections_left_no_effect),
    );
    out.insert("handover_seq".into(), json!(outcome.handover.handover_seq));
    out.insert(
        "handover_kind".into(),
        json!(outcome.handover.kind.as_str()),
    );
    out.insert(
        "source_route".into(),
        json!([
            outcome.handover.source_provider,
            outcome.handover.source_model
        ]),
    );
    out.insert(
        "target_route".into(),
        json!([
            outcome.handover.target_provider,
            outcome.handover.target_model
        ]),
    );
    out.insert(
        "note_redacted".into(),
        json!(
            !outcome.handover.note.contains(CANARY) && outcome.handover.note.contains("[REDACTED]")
        ),
    );
    out.insert("attempt_count".into(), json!(attempts_after.len()));
    out.insert(
        "attempt_modes".into(),
        json!(
            attempts_after
                .iter()
                .map(|attempt| attempt.mode.as_str())
                .collect::<Vec<_>>()
        ),
    );
    out.insert(
        "old_attempt_closed".into(),
        json!(
            attempts_after
                .first()
                .is_some_and(|attempt| attempt.ended_at.is_some())
                && attempts_before
                    .first()
                    .is_some_and(|attempt| attempt.ended_at.is_none())
        ),
    );
    out.insert(
        "new_attempt_handover_seq".into(),
        json!(
            attempts_after
                .last()
                .and_then(|attempt| attempt.handover_seq)
        ),
    );
    out.insert(
        "new_attempt_settings".into(),
        json!(outcome.attempt.settings),
    );
    out.insert(
        "new_task_status".into(),
        json!(outcome.task.status.as_str()),
    );
    out.insert(
        "prior_evidence_preserved".into(),
        json!(prior_evidence_preserved),
    );
    out.insert(
        "pending_approval_preserved".into(),
        json!(pending_preserved),
    );
    out.insert(
        "context_exact_readback".into(),
        json!(context_after == snapshot && snapshot.entries[0].content.contains("[REDACTED]")),
    );
    out.insert(
        "loss_note_present".into(),
        json!(snapshot.loss_notes.len() == 1 && snapshot.loss_notes[0].contains("[REDACTED]")),
    );
    out.insert("durable_after_reopen".into(), json!(durable_after_reopen));
    out.insert(
        "pending_blocks_recovery".into(),
        json!(pending_blocks_recovery),
    );
    out.insert(
        "pending_recovery_receiver_zero".into(),
        json!(pending_recovery_receiver_zero),
    );
    out.insert("recovery_resumed".into(), json!(recovery_resumed));
    out.insert(
        "recovery_dispatch_calls".into(),
        json!(receiver.dispatch.get()),
    );
    out.insert(
        "recovery_read_back_calls".into(),
        json!(receiver.read_back.get()),
    );
    out.insert(
        "confirmed_effect_not_repeated".into(),
        json!(confirmed_not_repeated),
    );
    out.insert("approval_after".into(), json!(approval_after));
    out.insert("claim_attempt_mode".into(), json!(claim_mode));
    out.insert(
        "claim_attempt_handover_seq".into(),
        json!(claim_handover_seq),
    );
    out.insert(
        "handover_event_count".into(),
        json!(
            events
                .iter()
                .filter(|event| event.event_type == EventType::TaskHandoverRecorded)
                .count()
        ),
    );
    out.insert(
        "provider_native_fields_absent".into(),
        json!(provider_native_fields_absent),
    );
    out.insert("revoked_grant_block".into(), json!(revoked_grant_block));
    out.insert(
        "canary_absent_from_storage".into(),
        json!(canary_absent_from_storage),
    );
    out.insert(
        "post_handover_event_count".into(),
        json!(events.len().saturating_sub(events_before)),
    );
    Ok(Value::Object(out))
}

fn fixture_events(
    orch: &Orchestrator,
    task: &str,
) -> Result<Vec<impkeeper_core::event::EventEnvelope>, Box<dyn std::error::Error>> {
    match orch.database().replay(PROJECT, task, None)? {
        ReplayOutcome::Events(page) => Ok(page.events),
        ReplayOutcome::ResyncRequired { .. } => Err("unexpected resync".into()),
    }
}

fn eta_event_count(orch: &Orchestrator, task: &str) -> Result<usize, Box<dyn std::error::Error>> {
    Ok(fixture_events(orch, task)?
        .iter()
        .filter(|event| event.event_type == EventType::EtaUpdated)
        .count())
}

fn eta_values() -> Result<Value, Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let db_path = dir.path().join("orchestrator.sqlite");
    let clock = FixedClock::new(NOW);
    let canary = "fixture-eta-canary-wp05";
    let redactor = Redactor::new([canary])?;
    let mut orch = new_orchestrator(&db_path, &clock)?;

    // Unknown without a basis, then a deadline upper bound with exact labels.
    orch.database_mut()
        .create_task(PROJECT, "eta-deadline", &clock, &redactor)?;
    let initial = orch.task_eta(PROJECT, "eta-deadline")?;
    let unknown_without_basis = initial.source == EtaSource::Unknown
        && initial.estimated_at.is_none()
        && initial.rounded_estimated_at.is_none()
        && initial.remaining_seconds.is_none()
        && initial.latest_at.is_none();
    let deadline = NOW + 7200;
    let configured = orch.set_eta_bound(
        EtaBoundDraft {
            project_id: PROJECT,
            task_id: "eta-deadline",
            scope: "task",
            slot: "",
            deadline_at: Some(deadline),
            time_budget_seconds: None,
        },
        &clock,
        &redactor,
    )?;
    let deadline_event_count = eta_event_count(&orch, "eta-deadline")?;
    let events = fixture_events(&orch, "eta-deadline")?;
    let deadline_payload = events
        .iter()
        .find(|event| event.event_type == EventType::EtaUpdated)
        .map(|event| event.payload.clone())
        .unwrap_or(Value::Null);

    let invalid_bound = error_label(orch.set_eta_bound(
        EtaBoundDraft {
            project_id: PROJECT,
            task_id: "eta-deadline",
            scope: "task",
            slot: "",
            deadline_at: None,
            time_budget_seconds: None,
        },
        &clock,
        &redactor,
    ));
    let invalid_scope = error_label(orch.set_eta_bound(
        EtaBoundDraft {
            project_id: PROJECT,
            task_id: "eta-deadline",
            scope: "bogus",
            slot: "",
            deadline_at: Some(deadline + 300),
            time_budget_seconds: None,
        },
        &clock,
        &redactor,
    ));
    let invalid_slot = error_label(orch.set_eta_bound(
        EtaBoundDraft {
            project_id: PROJECT,
            task_id: "eta-deadline",
            scope: "slot",
            slot: "slot-missing",
            deadline_at: Some(deadline + 300),
            time_budget_seconds: None,
        },
        &clock,
        &redactor,
    ));

    // Agent hint: only a bounded structured checkpoint field, inspector-only.
    let claim = orch
        .claim_next(PROJECT, "worker", 3600, &clock, &redactor)?
        .ok_or("deadline task claim missing")?;
    if claim.task.task_id != "eta-deadline" {
        return Err("unexpected claim order".into());
    }
    let events_before_hint = eta_event_count(&orch, "eta-deadline")?;
    let mut hint = CheckpointDraft::minimal(1, "eta goal", "continue");
    hint.progress = vec![format!("secret {canary}")];
    hint.agent_estimate = Some(AgentEstimate {
        remaining_seconds: 1800,
        model: "fixture-model".to_string(),
    });
    orch.checkpoint(PROJECT, "eta-deadline", &hint, &clock, &redactor)?;
    let hinted = orch.task_eta(PROJECT, "eta-deadline")?;
    let hint_payload = hinted.agent_hint.clone();
    let hint_primary_stays_deadline = hinted.source == EtaSource::Deadline
        && hinted.estimated_at == Some(deadline)
        && eta_event_count(&orch, "eta-deadline")? == events_before_hint;
    let estimate_zero = error_label(orch.checkpoint(
        PROJECT,
        "eta-deadline",
        &{
            let mut draft = CheckpointDraft::minimal(2, "eta goal", "continue");
            draft.agent_estimate = Some(AgentEstimate {
                remaining_seconds: 0,
                model: "fixture-model".to_string(),
            });
            draft
        },
        &clock,
        &redactor,
    ));
    let estimate_model = error_label(orch.checkpoint(
        PROJECT,
        "eta-deadline",
        &{
            let mut draft = CheckpointDraft::minimal(3, "eta goal", "continue");
            draft.agent_estimate = Some(AgentEstimate {
                remaining_seconds: 60,
                model: "bad model".to_string(),
            });
            draft
        },
        &clock,
        &redactor,
    ));
    let estimate_redactor = error_label(orch.checkpoint(
        PROJECT,
        "eta-deadline",
        &{
            let mut draft = CheckpointDraft::minimal(4, "eta goal", "continue");
            draft.agent_estimate = Some(AgentEstimate {
                remaining_seconds: 60,
                model: canary.to_string(),
            });
            draft
        },
        &clock,
        &redactor,
    ));

    // Free text is never parsed into an estimate.
    orch.database_mut()
        .create_task(PROJECT, "eta-freetext", &clock, &redactor)?;
    let free_claim = orch
        .claim_next(PROJECT, "worker", 3600, &clock, &redactor)?
        .ok_or("freetext claim missing")?;
    if free_claim.task.task_id != "eta-freetext" {
        return Err("unexpected claim order".into());
    }
    let mut free_text = CheckpointDraft::minimal(1, "eta goal", "continue");
    free_text.progress = vec!["ETA 300 seconds remaining".to_string()];
    orch.checkpoint(PROJECT, "eta-freetext", &free_text, &clock, &redactor)?;
    let free_value = orch.task_eta(PROJECT, "eta-freetext")?;
    let free_text_hint_absent =
        free_value.agent_hint.is_none() && free_value.source == EtaSource::Unknown;

    // Active-work time budget excludes waits and recomputes after resume.
    orch.database_mut()
        .create_task(PROJECT, "eta-budget", &clock, &redactor)?;
    let budget_value = orch.set_eta_bound(
        EtaBoundDraft {
            project_id: PROJECT,
            task_id: "eta-budget",
            scope: "task",
            slot: "",
            deadline_at: None,
            time_budget_seconds: Some(3600),
        },
        &clock,
        &redactor,
    )?;
    let budget_claim = orch
        .claim_next(PROJECT, "worker", 3600, &clock, &redactor)?
        .ok_or("budget claim missing")?;
    if budget_claim.task.task_id != "eta-budget" {
        return Err("unexpected claim order".into());
    }
    clock.advance(600);
    orch.checkpoint(
        PROJECT,
        "eta-budget",
        &CheckpointDraft::minimal(1, "eta goal", "continue"),
        &clock,
        &redactor,
    )?;
    let budget_active_estimate = orch.task_eta(PROJECT, "eta-budget")?;
    let budget_stable_while_active = budget_active_estimate.estimated_at == Some(NOW + 3600)
        && budget_value.estimated_at == Some(NOW + 3600);
    let budget_version = orch.database().get_task(PROJECT, "eta-budget")?.version;
    orch.pause(
        PROJECT,
        "eta-budget",
        budget_version,
        &CheckpointDraft::minimal(2, "eta goal", "after resume"),
        &clock,
        &redactor,
    )?;
    let paused_unknown = orch.task_eta(PROJECT, "eta-budget")?.source == EtaSource::Unknown;
    clock.advance(1000);
    let resume_version = orch.database().get_task(PROJECT, "eta-budget")?.version;
    orch.resume(PROJECT, "eta-budget", resume_version, &clock, &redactor)?;
    let resumed = orch.task_eta(PROJECT, "eta-budget")?;
    let budget_excludes_wait =
        resumed.source == EtaSource::Deadline && resumed.estimated_at == Some(NOW + 1600 + 3000);
    let second_claim = orch
        .claim_next(PROJECT, "worker", 3600, &clock, &redactor)?
        .ok_or("budget reclaim missing")?;
    if second_claim.task.task_id != "eta-budget" {
        return Err("unexpected claim order".into());
    }
    let reset_at = NOW + 2200;
    let wait_version = orch.database().get_task(PROJECT, "eta-budget")?.version;
    orch.database_mut().mark_waiting(
        &WaitRequest {
            project_id: PROJECT,
            task_id: "eta-budget",
            expected_version: wait_version,
            reason: WaitReason::Quota,
            resume_policy: ResumePolicy::Manual,
            next_eligible_at: Some(reset_at),
        },
        &clock,
        &redactor,
    )?;
    let wait_task = orch.database().get_task(PROJECT, "eta-budget")?;
    let wait_quota_unknown = orch.task_eta(PROJECT, "eta-budget")?.source == EtaSource::Unknown
        && orch.attempt_eta(PROJECT, "eta-budget", 1)?.source == EtaSource::Unknown;
    let quota_reset_separate = wait_task.next_eligible_at == Some(reset_at);

    // Delegation slot bounds and task child aggregation.
    orch.database_mut()
        .create_task(PROJECT, "eta-slots", &clock, &redactor)?;
    let slot_claim = orch
        .claim_next(PROJECT, "worker", 3600, &clock, &redactor)?
        .ok_or("slot claim missing")?;
    if slot_claim.task.task_id != "eta-slots" {
        return Err("unexpected claim order".into());
    }
    let fence = DelegationFence::from_claim(&slot_claim)?;
    orch.database_mut()
        .start_delegation(fence, "slot-a", true, &clock)?;
    let slot_deadline = NOW + 1800;
    let slot_value = orch.set_eta_bound(
        EtaBoundDraft {
            project_id: PROJECT,
            task_id: "eta-slots",
            scope: "slot",
            slot: "slot-a",
            deadline_at: Some(slot_deadline),
            time_budget_seconds: None,
        },
        &clock,
        &redactor,
    )?;
    let task_combines_slot = {
        let task_value = orch.task_eta(PROJECT, "eta-slots")?;
        task_value.source == EtaSource::Deadline && task_value.estimated_at == Some(slot_deadline)
    };
    orch.database_mut()
        .settle_delegation(fence, "slot-a", DelegationState::Verified, &clock)?;
    orch.checkpoint(
        PROJECT,
        "eta-slots",
        &CheckpointDraft::minimal(1, "eta goal", "next"),
        &clock,
        &redactor,
    )?;
    let slot_settled_unknown = orch.slot_eta(PROJECT, "eta-slots", "slot-a")?.source
        == EtaSource::Unknown
        && orch.task_eta(PROJECT, "eta-slots")?.source == EtaSource::Unknown;

    // ETA writes change no authority or queue order; unrelated events do not
    // recompute the value.
    let before_history = orch.list_eta_history(PROJECT, "eta-deadline")?.len();
    let before_unrelated_events = eta_event_count(&orch, "eta-deadline")?;
    let unrelated = json!({"read": "report"});
    orch.database_mut().prepare_effect(
        &NewEffect {
            project_id: PROJECT,
            task_id: "eta-deadline",
            idem_key: "idem-eta-fixture",
            effect_id: "effect-eta-fixture",
            payload: &unrelated,
        },
        &clock,
        &redactor,
    )?;
    let unrelated_event_no_recompute = eta_event_count(&orch, "eta-deadline")?
        == before_unrelated_events
        && orch.list_eta_history(PROJECT, "eta-deadline")?.len() == before_history;

    orch.database_mut()
        .create_task(PROJECT, "eta-order-a", &clock, &redactor)?;
    orch.database_mut()
        .create_task(PROJECT, "eta-order-b", &clock, &redactor)?;
    orch.set_eta_bound(
        EtaBoundDraft {
            project_id: PROJECT,
            task_id: "eta-order-b",
            scope: "task",
            slot: "",
            deadline_at: Some(NOW + 5000),
            time_budget_seconds: None,
        },
        &clock,
        &redactor,
    )?;
    let order_b_task = orch.database().get_task(PROJECT, "eta-order-b")?;
    let order_b_events: Vec<_> = fixture_events(&orch, "eta-order-b")?
        .into_iter()
        .map(|event| event.event_type.as_str().to_string())
        .collect();
    let eta_changed_no_authority = order_b_task.status == TaskStatus::Queued
        && order_b_task.version == 1
        && order_b_task.wait_reason.is_none()
        && orch.database().get_lease(PROJECT, "eta-order-b")?.is_none()
        && order_b_events == vec!["task_created", "eta_updated"];
    let ordered_claim = orch
        .claim_next(PROJECT, "worker", 3600, &clock, &redactor)?
        .ok_or("order claim missing")?;
    let ordering_unchanged = ordered_claim.task.task_id == "eta-order-a";

    // Persistence across reopen and replay.
    let stored_before = orch.task_eta(PROJECT, "eta-deadline")?;
    drop(orch);
    let reopened = new_orchestrator(&db_path, &clock)?;
    let stored_after = reopened.task_eta(PROJECT, "eta-deadline")?;
    let reopen_equal = stored_before == stored_after;
    let replayed_events = fixture_events(&reopened, "eta-deadline")?;
    let replay_eta_event = replayed_events
        .iter()
        .any(|event| event.event_type == EventType::EtaUpdated);

    // Canary absence across listings, events and stored bytes.
    let mut canary_absent_from_storage = true;
    for task in [
        "eta-deadline",
        "eta-freetext",
        "eta-budget",
        "eta-slots",
        "eta-order-a",
        "eta-order-b",
    ] {
        if !orch_canary_absent(&reopened, task, canary)? {
            canary_absent_from_storage = false;
        }
    }
    let db_bytes = std::fs::read(&db_path)?;
    if db_bytes
        .windows(canary.len())
        .any(|window| window == canary.as_bytes())
    {
        canary_absent_from_storage = false;
    }
    let wal = Path::new(&format!("{}-wal", db_path.display())).to_path_buf();
    if let Ok(wal_bytes) = std::fs::read(&wal)
        && wal_bytes
            .windows(canary.len())
            .any(|window| window == canary.as_bytes())
    {
        canary_absent_from_storage = false;
    }

    let source_labels = [
        EtaSource::Deadline.as_str(),
        EtaSource::Historical.as_str(),
        EtaSource::AgentEstimate.as_str(),
        EtaSource::Unknown.as_str(),
    ];
    let mut out = serde_json::Map::new();
    out.insert(
        "contract_version".into(),
        json!(ORCHESTRATOR_CONTRACT_VERSION),
    );
    out.insert("eta_contract_version".into(), json!(ETA_CONTRACT_VERSION));
    out.insert(
        "schema_version".into(),
        json!(impkeeper_core::DB_SCHEMA_VERSION),
    );
    out.insert("source_labels".into(), json!(source_labels));
    out.insert("unknown_without_basis".into(), json!(unknown_without_basis));
    out.insert("deadline_source".into(), json!(configured.source.as_str()));
    out.insert(
        "deadline_estimated_at".into(),
        json!(configured.estimated_at),
    );
    out.insert(
        "deadline_rounded_estimated_at".into(),
        json!(configured.rounded_estimated_at),
    );
    out.insert(
        "deadline_remaining_seconds".into(),
        json!(configured.remaining_seconds),
    );
    out.insert("deadline_latest_at".into(), json!(configured.latest_at));
    out.insert(
        "deadline_coarse_stage".into(),
        json!(configured.coarse_stage.as_str()),
    );
    out.insert("deadline_event_count".into(), json!(deadline_event_count));
    out.insert(
        "deadline_event_payload".into(),
        json!({
            "source": deadline_payload["source"],
            "rounded_estimated_at": deadline_payload["rounded_estimated_at"],
            "scope": deadline_payload["scope"],
        }),
    );
    out.insert(
        "rejections".into(),
        json!({
            "invalid_bound": invalid_bound,
            "invalid_scope": invalid_scope,
            "invalid_slot": invalid_slot,
            "estimate_zero": estimate_zero,
            "estimate_model": estimate_model,
            "estimate_redactor": estimate_redactor,
        }),
    );
    out.insert(
        "hint_primary_stays_deadline".into(),
        json!(hint_primary_stays_deadline),
    );
    out.insert(
        "hint_seconds".into(),
        json!(hint_payload.as_ref().map(|hint| hint.remaining_seconds)),
    );
    out.insert(
        "hint_model".into(),
        json!(hint_payload.as_ref().map(|hint| hint.model.clone())),
    );
    out.insert(
        "hint_attempt".into(),
        json!(hint_payload.as_ref().map(|hint| hint.attempt)),
    );
    out.insert("free_text_hint_absent".into(), json!(free_text_hint_absent));
    out.insert(
        "budget_stable_while_active".into(),
        json!(budget_stable_while_active),
    );
    out.insert("paused_unknown".into(), json!(paused_unknown));
    out.insert("budget_excludes_wait".into(), json!(budget_excludes_wait));
    out.insert(
        "budget_resumed_estimated_at".into(),
        json!(resumed.estimated_at),
    );
    out.insert("wait_quota_unknown".into(), json!(wait_quota_unknown));
    out.insert("quota_reset_separate".into(), json!(quota_reset_separate));
    out.insert("slot_source".into(), json!(slot_value.source.as_str()));
    out.insert("slot_estimated_at".into(), json!(slot_value.estimated_at));
    out.insert("task_combines_slot".into(), json!(task_combines_slot));
    out.insert("slot_settled_unknown".into(), json!(slot_settled_unknown));
    out.insert(
        "unrelated_event_no_recompute".into(),
        json!(unrelated_event_no_recompute),
    );
    out.insert(
        "eta_changed_no_authority".into(),
        json!(eta_changed_no_authority),
    );
    out.insert("ordering_unchanged".into(), json!(ordering_unchanged));
    out.insert("reopen_equal".into(), json!(reopen_equal));
    out.insert("replay_eta_event".into(), json!(replay_eta_event));
    out.insert(
        "canary_absent_from_storage".into(),
        json!(canary_absent_from_storage),
    );
    Ok(Value::Object(out))
}

fn orch_canary_absent(
    orch: &Orchestrator,
    task: &str,
    canary: &str,
) -> Result<bool, Box<dyn std::error::Error>> {
    let task_value = serde_json::to_string(&orch.task_eta(PROJECT, task)?)?;
    if task_value.contains(canary) {
        return Ok(false);
    }
    for value in orch.list_eta_history(PROJECT, task)? {
        if serde_json::to_string(&value)?.contains(canary) {
            return Ok(false);
        }
    }
    for event in fixture_events(orch, task)? {
        if event.payload.to_string().contains(canary) {
            return Ok(false);
        }
    }
    Ok(true)
}

fn quota_failover() -> Result<Value, Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let db_path = dir.path().join("quota.sqlite");
    let clock = FixedClock::new(NOW);
    let canary = "fixture-quota-canary-wp06";
    let redactor = Redactor::new([canary])?;
    let mut orch = new_orchestrator(&db_path, &clock)?;

    // --- Quota snapshots and labels -------------------------------------
    let snapshot = orch.record_quota_snapshot(
        QuotaSnapshotDraft {
            project_id: PROJECT,
            scope: LimitScope::Project,
            scope_ref: PROJECT,
            window: QuotaWindow::Daily,
            label: QuotaLabel::Reported,
            limit_value: Some(100),
            used_value: Some(0),
            reset_at: Some(NOW + 3600),
            window_label: None,
        },
        &clock,
    )?;
    let latest = orch
        .latest_quota_snapshot(PROJECT, LimitScope::Project, PROJECT, QuotaWindow::Daily)?
        .ok_or("snapshot missing")?;
    let snapshot_roundtrip =
        latest.seq == 1 && latest.label == QuotaLabel::Reported && latest.limit_value == Some(100);
    let snapshot_reset_reported = latest.reset_at == Some(NOW + 3600);
    let unknown_snapshot = orch.record_quota_snapshot(
        QuotaSnapshotDraft {
            project_id: PROJECT,
            scope: LimitScope::Subagent,
            scope_ref: "sub-unknown",
            window: QuotaWindow::Token,
            label: QuotaLabel::Unknown,
            limit_value: None,
            used_value: None,
            reset_at: None,
            window_label: None,
        },
        &clock,
    )?;
    let _ = unknown_snapshot;
    let snapshot_errors = json!({
        "unknown_with_values": error_label(orch.record_quota_snapshot(QuotaSnapshotDraft {
            project_id: PROJECT,
            scope: LimitScope::Project,
            scope_ref: PROJECT,
            window: QuotaWindow::Daily,
            label: QuotaLabel::Unknown,
            limit_value: Some(10),
            used_value: Some(1),
            reset_at: None,
            window_label: None,
        }, &clock)),
        "unknown_with_reset": error_label(orch.record_quota_snapshot(QuotaSnapshotDraft {
            project_id: PROJECT,
            scope: LimitScope::Project,
            scope_ref: PROJECT,
            window: QuotaWindow::Daily,
            label: QuotaLabel::Unknown,
            limit_value: None,
            used_value: None,
            reset_at: Some(NOW + 10),
            window_label: None,
        }, &clock)),
        "reported_missing_used": error_label(orch.record_quota_snapshot(QuotaSnapshotDraft {
            project_id: PROJECT,
            scope: LimitScope::Project,
            scope_ref: PROJECT,
            window: QuotaWindow::Daily,
            label: QuotaLabel::Reported,
            limit_value: Some(100),
            used_value: None,
            reset_at: None,
            window_label: None,
        }, &clock)),
        "reported_past_reset": error_label(orch.record_quota_snapshot(QuotaSnapshotDraft {
            project_id: PROJECT,
            scope: LimitScope::Project,
            scope_ref: PROJECT,
            window: QuotaWindow::Daily,
            label: QuotaLabel::Reported,
            limit_value: Some(100),
            used_value: Some(0),
            reset_at: Some(NOW),
            window_label: None,
        }, &clock)),
    });

    // --- Reservation and settlement ledger -------------------------------
    let line = |amount| QuotaLineDraft {
        scope: LimitScope::Project,
        scope_ref: PROJECT,
        window: QuotaWindow::Daily,
        amount,
    };
    let r1_lines = [line(60)];
    let r1 = orch.reserve_quota(
        QuotaReserveDraft {
            project_id: PROJECT,
            reservation_id: "r1",
            lines: &r1_lines,
        },
        &clock,
    )?;
    let r1_reserved =
        r1.len() == 1 && r1[0].state == ReservationState::Reserved && r1[0].amount == 60;
    let r2_lines = [line(50)];
    let r2_refusal = error_label(orch.reserve_quota(
        QuotaReserveDraft {
            project_id: PROJECT,
            reservation_id: "r2",
            lines: &r2_lines,
        },
        &clock,
    ));
    let refused_leaves_no_rows =
        error_label(orch.quota_reservation_lines(PROJECT, "r2")) == "quota_reservation_missing";
    let r1_settled = orch.settle_quota(PROJECT, "r1", &[40], &clock)?;
    let settle_refund =
        r1_settled[0].state == ReservationState::Settled && r1_settled[0].actual_amount == Some(40);
    let r2_lines = [line(60)];
    let r2 = orch.reserve_quota(
        QuotaReserveDraft {
            project_id: PROJECT,
            reservation_id: "r2",
            lines: &r2_lines,
        },
        &clock,
    )?;
    let r2_reserved_after_refund = r2[0].state == ReservationState::Reserved;
    let r2_overage_refusal = error_label(orch.settle_quota(PROJECT, "r2", &[70], &clock));
    let r2_still_reserved =
        orch.quota_reservation_lines(PROJECT, "r2")?[0].state == ReservationState::Reserved;
    let r2_released = orch.release_quota(PROJECT, "r2", &clock)?;
    let release_debits_nothing = r2_released[0].state == ReservationState::Released
        && r2_released[0].actual_amount == Some(0);
    let r3_lines = [line(60)];
    orch.reserve_quota(
        QuotaReserveDraft {
            project_id: PROJECT,
            reservation_id: "r3",
            lines: &r3_lines,
        },
        &clock,
    )?;
    let r3_release = orch.release_quota(PROJECT, "r3", &clock)?;
    let duplicate_reservation = error_label(orch.reserve_quota(
        QuotaReserveDraft {
            project_id: PROJECT,
            reservation_id: "r1",
            lines: &[line(1)],
        },
        &clock,
    ));
    let r4_lines = [line(10)];
    orch.reserve_quota(
        QuotaReserveDraft {
            project_id: PROJECT,
            reservation_id: "r4",
            lines: &r4_lines,
        },
        &clock,
    )?;
    let actual_mismatch = error_label(orch.settle_quota(PROJECT, "r4", &[], &clock));
    orch.settle_quota(PROJECT, "r4", &[10], &clock)?;
    let release_settled = error_label(orch.release_quota(PROJECT, "r4", &clock));

    // Missing and unknown limits fail closed; a multi-line bundle is atomic.
    orch.record_quota_snapshot(
        QuotaSnapshotDraft {
            project_id: PROJECT,
            scope: LimitScope::Task,
            scope_ref: "task-a",
            window: QuotaWindow::Token,
            label: QuotaLabel::Reported,
            limit_value: Some(50),
            used_value: Some(0),
            reset_at: None,
            window_label: None,
        },
        &clock,
    )?;
    let missing_limit = error_label(orch.reserve_quota(
        QuotaReserveDraft {
            project_id: PROJECT,
            reservation_id: "missing-limit",
            lines: &[QuotaLineDraft {
                scope: LimitScope::Provider,
                scope_ref: "openai",
                window: QuotaWindow::Token,
                amount: 1,
            }],
        },
        &clock,
    ));
    let unknown_limit = error_label(orch.reserve_quota(
        QuotaReserveDraft {
            project_id: PROJECT,
            reservation_id: "unknown-limit",
            lines: &[QuotaLineDraft {
                scope: LimitScope::Subagent,
                scope_ref: "sub-unknown",
                window: QuotaWindow::Token,
                amount: 1,
            }],
        },
        &clock,
    ));
    let bundle_lines = [
        line(60),
        QuotaLineDraft {
            scope: LimitScope::Task,
            scope_ref: "task-a",
            window: QuotaWindow::Token,
            amount: 10,
        },
    ];
    let bundle_refusal = error_label(orch.reserve_quota(
        QuotaReserveDraft {
            project_id: PROJECT,
            reservation_id: "bundle-refused",
            lines: &bundle_lines,
        },
        &clock,
    ));
    let bundle_atomic = error_label(orch.quota_reservation_lines(PROJECT, "bundle-refused"))
        == "quota_reservation_missing";

    // Two-connection race against one budget: exactly one reservation wins.
    let race_path = dir.path().join("race.sqlite");
    {
        let mut setup = new_orchestrator(&race_path, &clock)?;
        setup.record_quota_snapshot(
            QuotaSnapshotDraft {
                project_id: PROJECT,
                scope: LimitScope::Project,
                scope_ref: PROJECT,
                window: QuotaWindow::Daily,
                label: QuotaLabel::Reported,
                limit_value: Some(100),
                used_value: Some(0),
                reset_at: None,
                window_label: None,
            },
            &clock,
        )?;
    }
    let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
    let handles: Vec<_> = (0..2)
        .map(|attempt| {
            let path = race_path.clone();
            let barrier = barrier.clone();
            std::thread::spawn(move || -> Result<String, String> {
                let clock = FixedClock::new(NOW);
                let mut orch =
                    Orchestrator::open(&path, &clock, &mut DeterministicRandom::new(1 + attempt))
                        .map_err(|error| error.to_string())?;
                let lines = [QuotaLineDraft {
                    scope: LimitScope::Project,
                    scope_ref: PROJECT,
                    window: QuotaWindow::Daily,
                    amount: 60,
                }];
                let reservation_id = format!("race-{attempt}");
                barrier.wait();
                match orch.reserve_quota(
                    QuotaReserveDraft {
                        project_id: PROJECT,
                        reservation_id: &reservation_id,
                        lines: &lines,
                    },
                    &clock,
                ) {
                    Ok(_) => Ok("ok".to_string()),
                    Err(error) => Ok(error.label().to_string()),
                }
            })
        })
        .collect();
    let mut race_outcomes: Vec<String> = Vec::new();
    for handle in handles {
        race_outcomes.push(handle.join().map_err(|_| "race thread panicked")??);
    }
    race_outcomes.sort();
    let race_exactly_one = race_outcomes == vec!["ok".to_string(), "quota_exceeded".to_string()];

    // --- Thresholds (Q30) ------------------------------------------------
    let stages: Vec<Value> = [64u64, 65, 80, 90, 100]
        .iter()
        .map(|used| {
            let evaluation = evaluate_quota(&QuotaState::reported(100, *used, None));
            json!({
                "used": used,
                "percent": evaluation.percent_used,
                "stage": evaluation.stage.as_str(),
                "prepare_alternatives": evaluation.prepare_alternatives,
                "prepare_checkpoint": evaluation.prepare_checkpoint,
                "move_new_work": evaluation.move_new_work,
                "exhausted": evaluation.exhausted,
                "interrupt": evaluation.interrupt,
            })
        })
        .collect();
    let unknown_evaluation = evaluate_quota(&QuotaState::unknown());
    let unknown_quota_never_invents =
        unknown_evaluation.percent_used.is_none() && unknown_evaluation.reset_at.is_none();

    // --- known/unknown reset wait plans ---------------------------------
    let backoff = BackoffPolicy::default();
    let known_plan = plan_quota_wait(
        Some(NOW + 1800),
        0,
        &backoff,
        NOW,
        &mut DeterministicRandom::new(21),
        3600,
    )?;
    let mut plan_random_a = DeterministicRandom::new(23);
    let mut plan_random_b = DeterministicRandom::new(23);
    let unknown_plan_a = plan_quota_wait(None, 1, &backoff, NOW, &mut plan_random_a, 3600)?;
    let unknown_plan_b = plan_quota_wait(None, 1, &backoff, NOW, &mut plan_random_b, 3600)?;
    let backoff_deterministic = unknown_plan_a == unknown_plan_b
        && unknown_plan_a.source == "backoff_jitter"
        && unknown_plan_a.delay_seconds > 0
        && unknown_plan_a.delay_seconds <= 3600;
    let exhausted_plan = plan_quota_wait(
        None,
        backoff.max_attempts,
        &backoff,
        NOW,
        &mut DeterministicRandom::new(24),
        3600,
    )?;
    let backoff_wait_limit =
        plan_quota_wait(None, 0, &backoff, NOW, &mut DeterministicRandom::new(25), 0).is_err();

    // --- waiting_for_quota persistence and revalidation -----------------
    orch.database_mut()
        .create_task(PROJECT, "quota-wait-known", &clock, &redactor)?;
    orch.set_eta_bound(
        EtaBoundDraft {
            project_id: PROJECT,
            task_id: "quota-wait-known",
            scope: "task",
            slot: "",
            deadline_at: Some(NOW + 7200),
            time_budget_seconds: None,
        },
        &clock,
        &redactor,
    )?;
    let eta_before_wait = orch.task_eta(PROJECT, "quota-wait-known")?;
    let claim = orch
        .claim_next(PROJECT, "worker", 3600, &clock, &redactor)?
        .ok_or("quota-wait-known claim missing")?;
    if claim.task.task_id != "quota-wait-known" {
        return Err("unexpected claim order".into());
    }
    orch.checkpoint(
        PROJECT,
        "quota-wait-known",
        &CheckpointDraft::minimal(1, "quota goal", "continue"),
        &clock,
        &redactor,
    )?;
    let wait_version = orch
        .database()
        .get_task(PROJECT, "quota-wait-known")?
        .version;
    let reset_at = NOW + 1800;
    let waited = orch.wait_for_quota(
        QuotaWaitDraft {
            project_id: PROJECT,
            task_id: "quota-wait-known",
            expected_version: wait_version,
            reason: WaitReason::Quota,
            resume_policy: ResumePolicy::Manual,
            next_eligible_at: Some(reset_at),
            wait_source: "reported_reset",
        },
        &clock,
        &redactor,
    )?;
    let wait_recorded = waited.status == TaskStatus::WaitingForQuota
        && waited.wait_reason.as_deref() == Some("quota")
        && waited.next_eligible_at == Some(reset_at);
    let eta_after_wait = orch.task_eta(PROJECT, "quota-wait-known")?;
    let eta_suppressed_during_wait = eta_before_wait.source == EtaSource::Deadline
        && eta_after_wait.source == EtaSource::Unknown;
    let lease_released = orch
        .claim_next(PROJECT, "worker", 3600, &clock, &redactor)?
        .is_none();
    let wait_events = fixture_events(&orch, "quota-wait-known")?;
    let wait_event = wait_events
        .iter()
        .find(|event| {
            event.event_type == EventType::TaskStatusChanged
                && event.payload["to"] == "waiting_for_quota"
        })
        .map(|event| event.payload.clone())
        .unwrap_or(Value::Null);
    let wait_event_ok = wait_event["reason"] == "quota"
        && wait_event["wait_source"] == "reported_reset"
        && wait_event["next_eligible_at"] == json!(reset_at);

    // Reopen: persisted waiting state and reason survive.
    drop(orch);
    let mut orch = new_orchestrator(&db_path, &clock)?;
    let reopened = orch.database().get_task(PROJECT, "quota-wait-known")?;
    let wait_persisted = reopened.status == TaskStatus::WaitingForQuota
        && reopened.wait_reason.as_deref() == Some("quota")
        && reopened.next_eligible_at == Some(reset_at);
    let resume_before_due = error_label(orch.resume(
        PROJECT,
        "quota-wait-known",
        reopened.version,
        &clock,
        &redactor,
    ));
    let version_unchanged = orch
        .database()
        .get_task(PROJECT, "quota-wait-known")?
        .version
        == reopened.version;
    clock.advance(1800);
    let resumed = orch.resume(
        PROJECT,
        "quota-wait-known",
        reopened.version,
        &clock,
        &redactor,
    )?;
    let resume_after_due = resumed.status == TaskStatus::Queued;
    let reclaimed = orch
        .claim_next(PROJECT, "worker", 3600, &clock, &redactor)?
        .ok_or("quota-wait-known reclaim missing")?;
    let reclaim_same_task = reclaimed.task.task_id == "quota-wait-known";

    // Unknown reset: bounded backoff with deterministic jitter, then due.
    orch.database_mut()
        .create_task(PROJECT, "quota-wait-backoff", &clock, &redactor)?;
    let claim = orch
        .claim_next(PROJECT, "worker", 3600, &clock, &redactor)?
        .ok_or("quota-wait-backoff claim missing")?;
    if claim.task.task_id != "quota-wait-backoff" {
        return Err("unexpected claim order".into());
    }
    orch.checkpoint(
        PROJECT,
        "quota-wait-backoff",
        &CheckpointDraft::minimal(1, "quota goal", "continue"),
        &clock,
        &redactor,
    )?;
    let backoff_version = orch
        .database()
        .get_task(PROJECT, "quota-wait-backoff")?
        .version;
    let now_after_known_wait = clock.now_unix_seconds();
    let mut backoff_random = DeterministicRandom::new(31);
    let backoff_plan = plan_quota_wait(
        None,
        0,
        &backoff,
        now_after_known_wait,
        &mut backoff_random,
        3600,
    )?;
    let waited = orch.wait_for_quota(
        QuotaWaitDraft {
            project_id: PROJECT,
            task_id: "quota-wait-backoff",
            expected_version: backoff_version,
            reason: WaitReason::Budget,
            resume_policy: ResumePolicy::Auto,
            next_eligible_at: backoff_plan.next_eligible_at,
            wait_source: backoff_plan.source,
        },
        &clock,
        &redactor,
    )?;
    let backoff_wait_recorded = waited.status == TaskStatus::WaitingForQuota
        && waited.wait_reason.as_deref() == Some("budget")
        && waited.next_eligible_at == backoff_plan.next_eligible_at;
    let backoff_resume_early = error_label(orch.resume(
        PROJECT,
        "quota-wait-backoff",
        waited.version,
        &clock,
        &redactor,
    ));
    clock.advance(backoff_plan.delay_seconds);
    let backoff_resumed = orch.resume(
        PROJECT,
        "quota-wait-backoff",
        waited.version,
        &clock,
        &redactor,
    )?;
    let backoff_resume_ok = backoff_resumed.status == TaskStatus::Queued;
    let backoff_claimed = orch
        .claim_next(PROJECT, "worker", 3600, &clock, &redactor)?
        .ok_or("quota-wait-backoff reclaim missing")?;
    let backoff_reclaim_same = backoff_claimed.task.task_id == "quota-wait-backoff";

    // Manual wait: no scheduled time, explicit resume allowed immediately.
    orch.database_mut()
        .create_task(PROJECT, "quota-wait-manual", &clock, &redactor)?;
    let claim = orch
        .claim_next(PROJECT, "worker", 3600, &clock, &redactor)?
        .ok_or("quota-wait-manual claim missing")?;
    if claim.task.task_id != "quota-wait-manual" {
        return Err("unexpected claim order".into());
    }
    orch.checkpoint(
        PROJECT,
        "quota-wait-manual",
        &CheckpointDraft::minimal(1, "quota goal", "continue"),
        &clock,
        &redactor,
    )?;
    let manual_version = orch
        .database()
        .get_task(PROJECT, "quota-wait-manual")?
        .version;
    let waited = orch.wait_for_quota(
        QuotaWaitDraft {
            project_id: PROJECT,
            task_id: "quota-wait-manual",
            expected_version: manual_version,
            reason: WaitReason::Budget,
            resume_policy: ResumePolicy::Manual,
            next_eligible_at: None,
            wait_source: "manual",
        },
        &clock,
        &redactor,
    )?;
    let manual_status =
        waited.status == TaskStatus::WaitingForQuota && waited.next_eligible_at.is_none();
    let manual_resume = orch.resume(
        PROJECT,
        "quota-wait-manual",
        waited.version,
        &clock,
        &redactor,
    )?;
    let manual_resume_ok = manual_resume.status == TaskStatus::Queued;

    // Wait transition validation labels.
    orch.database_mut()
        .create_task(PROJECT, "quota-wait-invalid", &clock, &redactor)?;
    let invalid_version = orch
        .database()
        .get_task(PROJECT, "quota-wait-invalid")?
        .version;
    let wait_errors = json!({
        "wrong_reason": error_label(orch.wait_for_quota(QuotaWaitDraft {
            project_id: PROJECT,
            task_id: "quota-wait-invalid",
            expected_version: invalid_version,
            reason: WaitReason::Input,
            resume_policy: ResumePolicy::Manual,
            next_eligible_at: None,
            wait_source: "manual",
        }, &clock, &redactor)),
        "wrong_source": error_label(orch.wait_for_quota(QuotaWaitDraft {
            project_id: PROJECT,
            task_id: "quota-wait-invalid",
            expected_version: invalid_version,
            reason: WaitReason::Quota,
            resume_policy: ResumePolicy::Manual,
            next_eligible_at: None,
            wait_source: "bogus",
        }, &clock, &redactor)),
        "manual_with_time": error_label(orch.wait_for_quota(QuotaWaitDraft {
            project_id: PROJECT,
            task_id: "quota-wait-invalid",
            expected_version: invalid_version,
            reason: WaitReason::Quota,
            resume_policy: ResumePolicy::Manual,
            next_eligible_at: Some(clock.now_unix_seconds() + 60),
            wait_source: "manual",
        }, &clock, &redactor)),
        "reported_reset_past": error_label(orch.wait_for_quota(QuotaWaitDraft {
            project_id: PROJECT,
            task_id: "quota-wait-invalid",
            expected_version: invalid_version,
            reason: WaitReason::Quota,
            resume_policy: ResumePolicy::Manual,
            next_eligible_at: Some(clock.now_unix_seconds() - 1),
            wait_source: "reported_reset",
        }, &clock, &redactor)),
        "backoff_beyond_limit": error_label(orch.wait_for_quota(QuotaWaitDraft {
            project_id: PROJECT,
            task_id: "quota-wait-invalid",
            expected_version: invalid_version,
            reason: WaitReason::Quota,
            resume_policy: ResumePolicy::Manual,
            next_eligible_at: Some(clock.now_unix_seconds() + 86_401),
            wait_source: "backoff_jitter",
        }, &clock, &redactor)),
    });

    // --- Failover decisions and explanation records ---------------------
    orch.database_mut()
        .create_task(PROJECT, "failover-task", &clock, &redactor)?;
    let failover_version_before = orch.database().get_task(PROJECT, "failover-task")?.version;
    let exclusions = [
        DecisionExclusionDraft {
            provider: "openai",
            model: "gpt-fixture",
            reason: "quota_exhausted",
        },
        DecisionExclusionDraft {
            provider: "deepseek",
            model: "deepseek-fixture",
            reason: "paid_fallback_not_authorized",
        },
    ];
    let decision = orch.record_failover_decision(
        FailoverDecisionDraft {
            project_id: PROJECT,
            task_id: "failover-task",
            failure_class: FailureClass::Quota,
            route_mode: RouteMode::Balanced,
            policy: ProjectPolicy::Standard,
            selected_provider: Some("anthropic"),
            selected_model: Some("claude-fixture"),
            selected_effort: Some("medium"),
            threshold_stage: ThresholdStage::Exhausted,
            paid_fallback_authorized: false,
            paid_fallback_billed: false,
            exclusions: &exclusions,
            note: &format!("failover after quota {canary}"),
        },
        &clock,
        &redactor,
    )?;
    let decision_recorded = decision.seq == 1
        && decision.exclusions.len() == 2
        && !decision.note.contains(canary)
        && !decision.paid_fallback_billed;
    let no_selection = orch.record_failover_decision(
        FailoverDecisionDraft {
            project_id: PROJECT,
            task_id: "failover-task",
            failure_class: FailureClass::Network,
            route_mode: RouteMode::Automatic,
            policy: ProjectPolicy::LocalOnly,
            selected_provider: None,
            selected_model: None,
            selected_effort: None,
            threshold_stage: ThresholdStage::Normal,
            paid_fallback_authorized: false,
            paid_fallback_billed: false,
            exclusions: &[DecisionExclusionDraft {
                provider: "openai",
                model: "gpt-fixture",
                reason: "policy_local_only",
            }],
            note: "all routes excluded",
        },
        &clock,
        &redactor,
    )?;
    let decisions = orch.list_failover_decisions(PROJECT, "failover-task")?;
    let decision_list_ok = decisions.len() == 2
        && decisions[0].selected_provider.as_deref() == Some("anthropic")
        && decisions[1].selected_provider.is_none();
    let decision_event = fixture_events(&orch, "failover-task")?
        .into_iter()
        .find(|event| event.event_type == EventType::FailoverDecisionRecorded)
        .map(|event| event.payload)
        .unwrap_or(Value::Null);
    let decision_event_ok = decision_event["seq"] == 1
        && decision_event["failure_class"] == "quota"
        && decision_event["paid_fallback_billed"] == false
        && !decision_event["note"]
            .as_str()
            .unwrap_or("")
            .contains(canary);
    let failover_errors = json!({
        "billed_without_authorization": error_label(orch.record_failover_decision(FailoverDecisionDraft {
            project_id: PROJECT,
            task_id: "failover-task",
            failure_class: FailureClass::Quota,
            route_mode: RouteMode::Automatic,
            policy: ProjectPolicy::Standard,
            selected_provider: Some("kimi"),
            selected_model: Some("kimi-fixture"),
            selected_effort: None,
            threshold_stage: ThresholdStage::Exhausted,
            paid_fallback_authorized: false,
            paid_fallback_billed: true,
            exclusions: &[],
            note: "billed without authorization",
        }, &clock, &redactor)),
        "one_sided_selection": error_label(orch.record_failover_decision(FailoverDecisionDraft {
            project_id: PROJECT,
            task_id: "failover-task",
            failure_class: FailureClass::Quota,
            route_mode: RouteMode::Automatic,
            policy: ProjectPolicy::Standard,
            selected_provider: Some("kimi"),
            selected_model: None,
            selected_effort: None,
            threshold_stage: ThresholdStage::Normal,
            paid_fallback_authorized: false,
            paid_fallback_billed: false,
            exclusions: &[],
            note: "one sided selection",
        }, &clock, &redactor)),
        "effort_without_selection": error_label(orch.record_failover_decision(FailoverDecisionDraft {
            project_id: PROJECT,
            task_id: "failover-task",
            failure_class: FailureClass::Quota,
            route_mode: RouteMode::Automatic,
            policy: ProjectPolicy::Standard,
            selected_provider: None,
            selected_model: None,
            selected_effort: Some("high"),
            threshold_stage: ThresholdStage::Normal,
            paid_fallback_authorized: false,
            paid_fallback_billed: false,
            exclusions: &[],
            note: "effort without selection",
        }, &clock, &redactor)),
        "bad_exclusion_reason": error_label(orch.record_failover_decision(FailoverDecisionDraft {
            project_id: PROJECT,
            task_id: "failover-task",
            failure_class: FailureClass::Quota,
            route_mode: RouteMode::Automatic,
            policy: ProjectPolicy::Standard,
            selected_provider: None,
            selected_model: None,
            selected_effort: None,
            threshold_stage: ThresholdStage::Normal,
            paid_fallback_authorized: false,
            paid_fallback_billed: false,
            exclusions: &[DecisionExclusionDraft {
                provider: "openai",
                model: "gpt-fixture",
                reason: "bad reason",
            }],
            note: "bad exclusion",
        }, &clock, &redactor)),
        "empty_note": error_label(orch.record_failover_decision(FailoverDecisionDraft {
            project_id: PROJECT,
            task_id: "failover-task",
            failure_class: FailureClass::Quota,
            route_mode: RouteMode::Automatic,
            policy: ProjectPolicy::Standard,
            selected_provider: None,
            selected_model: None,
            selected_effort: None,
            threshold_stage: ThresholdStage::Normal,
            paid_fallback_authorized: false,
            paid_fallback_billed: false,
            exclusions: &[],
            note: "",
        }, &clock, &redactor)),
        "canary_selection_redaction": error_label(orch.record_failover_decision(FailoverDecisionDraft {
            project_id: PROJECT,
            task_id: "failover-task",
            failure_class: FailureClass::Quota,
            route_mode: RouteMode::Automatic,
            policy: ProjectPolicy::Standard,
            selected_provider: Some(canary),
            selected_model: Some("model-fixture"),
            selected_effort: None,
            threshold_stage: ThresholdStage::Normal,
            paid_fallback_authorized: false,
            paid_fallback_billed: false,
            exclusions: &[],
            note: "canary selection token",
        }, &clock, &redactor)),
        "missing_task": error_label(orch.record_failover_decision(FailoverDecisionDraft {
            project_id: PROJECT,
            task_id: "missing-task",
            failure_class: FailureClass::Quota,
            route_mode: RouteMode::Automatic,
            policy: ProjectPolicy::Standard,
            selected_provider: None,
            selected_model: None,
            selected_effort: None,
            threshold_stage: ThresholdStage::Normal,
            paid_fallback_authorized: false,
            paid_fallback_billed: false,
            exclusions: &[],
            note: "missing task",
        }, &clock, &redactor)),
    });
    let decision_leaves_task =
        orch.database().get_task(PROJECT, "failover-task")?.version == failover_version_before;

    // --- Durable circuit breaker state ----------------------------------
    let breaker_now = clock.now_unix_seconds();
    let breaker_key = "anthropic:claude-fixture";
    let closed = orch.breaker_state(PROJECT, breaker_key, &clock)?;
    let tripped_once = orch.record_breaker_failure(
        PROJECT,
        breaker_key,
        FailureClass::Throttling,
        2,
        60,
        &clock,
    )?;
    let tripped_twice = orch.record_breaker_failure(
        PROJECT,
        breaker_key,
        FailureClass::Throttling,
        2,
        60,
        &clock,
    )?;
    let breaker_opened = closed.state == BreakerState::Closed
        && tripped_once.state == BreakerState::Closed
        && tripped_twice.state == BreakerState::Open
        && tripped_twice.open_until == Some(breaker_now + 60);
    clock.advance(10);
    let still_open = orch.record_breaker_failure(
        PROJECT,
        breaker_key,
        FailureClass::Throttling,
        2,
        60,
        &clock,
    )?;
    let open_unchanged =
        still_open.state == BreakerState::Open && still_open.open_until == Some(breaker_now + 60);
    clock.advance(50);
    let half_open = orch.breaker_state(PROJECT, breaker_key, &clock)?;
    let half_open_ok = half_open.state == BreakerState::HalfOpen && half_open.open_until.is_none();
    let reopened =
        orch.record_breaker_failure(PROJECT, breaker_key, FailureClass::Network, 2, 60, &clock)?;
    let half_open_failure_reopens = reopened.state == BreakerState::Open;
    let closed_again = orch.record_breaker_success(PROJECT, breaker_key, &clock)?;
    let persistent_unchanged =
        orch.record_breaker_failure(PROJECT, breaker_key, FailureClass::Auth, 2, 60, &clock)?;
    let breaker_closed_after_success = closed_again.state == BreakerState::Closed
        && persistent_unchanged.state == BreakerState::Closed
        && persistent_unchanged.consecutive_failures == 0;
    let breaker_list = orch.list_breaker_records(PROJECT)?;

    // --- Route evaluation over fixture candidates -----------------------
    let route_candidate =
        |provider: ProviderKind, model: &str, tier: u8, cost: u64| RouteCandidate {
            provider,
            account_id: "acct-fixture".into(),
            model: model.into(),
            model_version: "v1".into(),
            effort: Some(Effort::Medium),
            route_class: RouteClass::Official,
            experimental_opted_in: false,
            external: provider != ProviderKind::OllamaLocal,
            consented: true,
            manual_selected: false,
            supports_tools: true,
            supports_structured: true,
            context_tokens: 200_000,
            quality_tier: tier,
            subscription: false,
            available: true,
            breaker_open: false,
            persistent_fault: false,
            quota: QuotaState::reported(100, 0, None),
            cost_micros: cost,
            fallback_billed: false,
        };
    let mut unconsented = route_candidate(ProviderKind::OpenAi, "gpt-fixture", 4, 50);
    unconsented.consented = false;
    let mut exhausted = route_candidate(ProviderKind::Gemini, "gemini-fixture", 5, 40);
    exhausted.quota = QuotaState::reported(100, 100, Some(clock.now_unix_seconds() + 600));
    let mut billed = route_candidate(ProviderKind::DeepSeek, "deepseek-fixture", 3, 10);
    billed.fallback_billed = true;
    let pinned = route_candidate(ProviderKind::Anthropic, "claude-fixture", 4, 80);
    let local = route_candidate(ProviderKind::OllamaLocal, "local-fixture", 2, 1);
    let economy_candidates = vec![billed.clone(), pinned.clone()];
    let candidates = vec![unconsented, exhausted, billed, pinned, local];
    let requirements = RouteRequirements {
        route_mode: RouteMode::Automatic,
        policy: ProjectPolicy::Standard,
        pinned_provider: Some(ProviderKind::Anthropic),
        pinned_model: Some("claude-fixture".into()),
        requires_structured: true,
        budget_remaining_micros: 1_000,
        ..RouteRequirements::default()
    };
    let route_decision = evaluate_routes(&candidates, &requirements);
    let selected_provider = route_decision
        .selected
        .as_ref()
        .map(|selection| selection.provider.as_str())
        .unwrap_or("none");
    let route_reasons: Vec<Vec<String>> = route_decision
        .evaluations
        .iter()
        .map(|evaluation| evaluation.reasons.clone())
        .collect();
    let route_exclusion_ok = route_reasons[0] == vec!["pinned_mismatch", "consent_required"]
        && route_reasons[1] == vec!["pinned_mismatch", "quota_exhausted"]
        && route_reasons[2] == vec!["pinned_mismatch", "paid_fallback_not_authorized"]
        && route_reasons[3].is_empty()
        && route_reasons[4] == vec!["pinned_mismatch"];
    let paid_fallback_off = !route_decision.paid_fallback_billed;
    let economy_authorized = RouteRequirements {
        route_mode: RouteMode::Economy,
        paid_fallback_authorized: true,
        ..RouteRequirements::default()
    };
    let economy = evaluate_routes(&economy_candidates, &economy_authorized);
    let economy_ok = economy
        .selected
        .as_ref()
        .is_some_and(|selection| selection.provider == ProviderKind::DeepSeek)
        && economy.paid_fallback_billed;
    let mode_resolution =
        resolve_route_mode(&[RouteMode::Automatic, RouteMode::Economy, RouteMode::Manual]);
    let mode_resolution_ok = mode_resolution == RouteMode::Manual
        && resolve_route_mode(&[RouteMode::Automatic, RouteMode::Pinned]) == RouteMode::Pinned;

    // --- Canary never reaches durable quota/failover output -------------
    let decisions_json =
        serde_json::to_string(&orch.list_failover_decisions(PROJECT, "failover-task")?)?;
    let snapshots_json = serde_json::to_string(&orch.database().list_quota_snapshots(PROJECT)?)?;
    let breaker_json = serde_json::to_string(&orch.list_breaker_records(PROJECT)?)?;
    let events_json: String = fixture_events(&orch, "quota-wait-known")?
        .iter()
        .chain(fixture_events(&orch, "failover-task")?.iter())
        .map(|event| event.payload.to_string())
        .collect::<Vec<_>>()
        .join("\n");
    let mut canary_absent = !decisions_json.contains(canary)
        && !snapshots_json.contains(canary)
        && !breaker_json.contains(canary)
        && !events_json.contains(canary);
    let mut storage_bytes = std::fs::read(&db_path)?;
    if let Ok(wal) = std::fs::read(db_path.with_extension("sqlite-wal")) {
        storage_bytes.extend_from_slice(&wal);
    }
    canary_absent = canary_absent
        && !storage_bytes
            .windows(canary.len())
            .any(|window| window == canary.as_bytes());

    let mut out = serde_json::Map::new();
    out.insert(
        "contract_version".into(),
        json!(ORCHESTRATOR_CONTRACT_VERSION),
    );
    out.insert(
        "quota_failover_contract_version".into(),
        json!(QUOTA_FAILOVER_CONTRACT_VERSION),
    );
    out.insert(
        "schema_version".into(),
        json!(impkeeper_core::DB_SCHEMA_VERSION),
    );
    out.insert("snapshot_seq".into(), json!(snapshot.seq));
    out.insert("snapshot_roundtrip".into(), json!(snapshot_roundtrip));
    out.insert(
        "snapshot_reset_reported".into(),
        json!(snapshot_reset_reported),
    );
    out.insert("snapshot_errors".into(), snapshot_errors);
    out.insert("r1_reserved".into(), json!(r1_reserved));
    out.insert("r2_refusal".into(), json!(r2_refusal));
    out.insert(
        "refused_leaves_no_rows".into(),
        json!(refused_leaves_no_rows),
    );
    out.insert("settle_refund".into(), json!(settle_refund));
    out.insert(
        "r2_reserved_after_refund".into(),
        json!(r2_reserved_after_refund),
    );
    out.insert("r2_overage_refusal".into(), json!(r2_overage_refusal));
    out.insert("r2_still_reserved".into(), json!(r2_still_reserved));
    out.insert(
        "release_debits_nothing".into(),
        json!(release_debits_nothing),
    );
    out.insert(
        "r3_released".into(),
        json!(r3_release[0].state == ReservationState::Released),
    );
    out.insert("duplicate_reservation".into(), json!(duplicate_reservation));
    out.insert("actual_mismatch".into(), json!(actual_mismatch));
    out.insert("release_settled".into(), json!(release_settled));
    out.insert("missing_limit".into(), json!(missing_limit));
    out.insert("unknown_limit".into(), json!(unknown_limit));
    out.insert("bundle_refusal".into(), json!(bundle_refusal));
    out.insert("bundle_atomic".into(), json!(bundle_atomic));
    out.insert("race_outcomes".into(), json!(race_outcomes));
    out.insert("race_exactly_one".into(), json!(race_exactly_one));
    out.insert("threshold_stages".into(), json!(stages));
    out.insert(
        "unknown_quota_never_invents".into(),
        json!(unknown_quota_never_invents),
    );
    out.insert(
        "known_wait".into(),
        json!({
            "source": known_plan.source,
            "delay_seconds": known_plan.delay_seconds,
            "next_eligible_at": known_plan.next_eligible_at,
        }),
    );
    out.insert(
        "backoff_wait".into(),
        json!({
            "deterministic": backoff_deterministic,
            "source": unknown_plan_a.source,
            "delay_seconds": unknown_plan_a.delay_seconds,
            "next_eligible_at": unknown_plan_a.next_eligible_at,
            "attempts_exhausted": exhausted_plan.attempts_exhausted,
            "exhausted_next": exhausted_plan.next_eligible_at,
            "zero_limit_rejected": backoff_wait_limit,
        }),
    );
    out.insert(
        "wait_recorded".into(),
        json!({
            "recorded": wait_recorded,
            "eta_suppressed": eta_suppressed_during_wait,
            "lease_released": lease_released,
            "event_ok": wait_event_ok,
            "persisted": wait_persisted,
            "resume_before_due": resume_before_due,
            "version_unchanged": version_unchanged,
            "resume_after_due": resume_after_due,
            "reclaim_same_task": reclaim_same_task,
        }),
    );
    out.insert("backoff_wait_recorded".into(), json!(backoff_wait_recorded));
    out.insert("backoff_resume_early".into(), json!(backoff_resume_early));
    out.insert("backoff_resume_ok".into(), json!(backoff_resume_ok));
    out.insert("backoff_reclaim_same".into(), json!(backoff_reclaim_same));
    out.insert("manual_status".into(), json!(manual_status));
    out.insert("manual_resume_ok".into(), json!(manual_resume_ok));
    out.insert("wait_errors".into(), wait_errors);
    out.insert("decision_recorded".into(), json!(decision_recorded));
    out.insert(
        "decision_list_ok".into(),
        json!(decision_list_ok && no_selection.seq == 2),
    );
    out.insert("decision_event_ok".into(), json!(decision_event_ok));
    out.insert("failover_errors".into(), failover_errors);
    out.insert("decision_leaves_task".into(), json!(decision_leaves_task));
    out.insert(
        "breaker".into(),
        json!({
            "opened": breaker_opened,
            "open_unchanged": open_unchanged,
            "half_open": half_open_ok,
            "half_open_failure_reopens": half_open_failure_reopens,
            "closed_after_success": breaker_closed_after_success,
            "records": breaker_list.len(),
        }),
    );
    out.insert("route_selected".into(), json!(selected_provider));
    out.insert("route_exclusion_ok".into(), json!(route_exclusion_ok));
    out.insert("paid_fallback_off".into(), json!(paid_fallback_off));
    out.insert("economy_ok".into(), json!(economy_ok));
    out.insert("mode_resolution_ok".into(), json!(mode_resolution_ok));
    out.insert("canary_absent".into(), json!(canary_absent));
    Ok(Value::Object(out))
}

fn fixture_route_candidate(provider: ProviderKind, account: &str, model: &str) -> RouteCandidate {
    RouteCandidate {
        provider,
        account_id: account.to_string(),
        model: model.to_string(),
        model_version: "v1".into(),
        effort: Some(Effort::Medium),
        route_class: RouteClass::Official,
        experimental_opted_in: false,
        external: !provider.is_local(),
        consented: true,
        manual_selected: false,
        supports_tools: true,
        supports_structured: true,
        context_tokens: 200_000,
        quality_tier: 3,
        subscription: false,
        available: true,
        breaker_open: false,
        persistent_fault: false,
        quota: QuotaState::unknown(),
        cost_micros: 100,
        fallback_billed: false,
    }
}

fn fixture_provider_snapshot(
    orch: &mut Orchestrator,
    clock: &FixedClock,
    scope_ref: &str,
    limit: u64,
    used: u64,
    reset_at: Option<i64>,
) -> Result<(), Box<dyn std::error::Error>> {
    orch.record_quota_snapshot(
        QuotaSnapshotDraft {
            project_id: PROJECT,
            scope: LimitScope::Provider,
            scope_ref,
            window: QuotaWindow::Request,
            label: QuotaLabel::Reported,
            limit_value: Some(limit),
            used_value: Some(used),
            reset_at,
            window_label: None,
        },
        clock,
    )?;
    Ok(())
}

fn fixture_create_claim(
    orch: &mut Orchestrator,
    clock: &FixedClock,
    task: &str,
) -> Result<(u32, u32, String), Box<dyn std::error::Error>> {
    orch.database_mut()
        .create_task(PROJECT, task, clock, &Redactor::empty())?;
    let claimed = orch
        .claim_next(PROJECT, "worker", 600, clock, &Redactor::empty())?
        .ok_or("no claimable task")?;
    Ok((
        claimed.task.version,
        claimed.lease.lease_epoch,
        claimed.lease.owner.clone(),
    ))
}

fn quota_failover_integration() -> Result<Value, Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let db_path = dir.path().join("quota-integration.sqlite");
    let clock = FixedClock::new(NOW);
    let canary = "fixture-failover-canary-wp06";
    let redactor = Redactor::new([canary])?;
    let env = security_environment(dir.path())?;
    let stores = AuthorityStores {
        approvals: env.approvals.as_ref(),
        broker: &env.broker,
    };
    let mut orch = new_orchestrator(&db_path, &clock)?;
    let clear_refs = TaskAuthorityRefs::default();
    let requirements = RouteRequirements::default();
    let openai = fixture_route_candidate(ProviderKind::OpenAi, "acct-a", "gpt");
    let anthropic = fixture_route_candidate(ProviderKind::Anthropic, "acct-b", "claude");
    let policy = BackoffPolicy::default();

    // --- Pre-request gate, reservation, settlement and thresholds --------
    let (mut gate_version, gate_epoch, gate_owner) =
        fixture_create_claim(&mut orch, &clock, "gate-task")?;
    fixture_provider_snapshot(&mut orch, &clock, "openai", 100, 10, None)?;
    let gate_lines = [QuotaLineDraft {
        scope: LimitScope::Provider,
        scope_ref: "openai",
        window: QuotaWindow::Request,
        amount: 20,
    }];
    let admission = orch.admit_provider_request(
        ProviderRequestDraft {
            project_id: PROJECT,
            task_id: "gate-task",
            expected_task_version: gate_version,
            proof: LeaseProof {
                owner: &gate_owner,
                lease_epoch: gate_epoch,
            },
            reservation_id: "gate-r1",
            lines: &gate_lines,
            candidates: std::slice::from_ref(&openai),
            requirements: &requirements,
        },
        Some(&stores),
        &clear_refs,
        &clock,
    )?;
    let gate_admitted = admission.route.provider == ProviderKind::OpenAi
        && admission.threshold_stage == ThresholdStage::Normal
        && admission.reservation.len() == 1
        && admission.reservation[0].state == ReservationState::Reserved;
    let settled = orch.complete_provider_request(PROJECT, "gate-r1", &[12], &clock)?;
    let gate_settled =
        settled[0].state == ReservationState::Settled && settled[0].actual_amount == Some(12);
    let over_lines = [QuotaLineDraft {
        scope: LimitScope::Provider,
        scope_ref: "openai",
        window: QuotaWindow::Request,
        amount: 89,
    }];
    let gate_over = error_label(orch.admit_provider_request(
        ProviderRequestDraft {
            project_id: PROJECT,
            task_id: "gate-task",
            expected_task_version: gate_version,
            proof: LeaseProof {
                owner: &gate_owner,
                lease_epoch: gate_epoch,
            },
            reservation_id: "gate-r2",
            lines: &over_lines,
            candidates: std::slice::from_ref(&openai),
            requirements: &requirements,
        },
        Some(&stores),
        &clear_refs,
        &clock,
    ));
    fixture_provider_snapshot(&mut orch, &clock, "openai", 100, 80, None)?;
    let gate_checkpoint_required = error_label(orch.admit_provider_request(
        ProviderRequestDraft {
            project_id: PROJECT,
            task_id: "gate-task",
            expected_task_version: gate_version,
            proof: LeaseProof {
                owner: &gate_owner,
                lease_epoch: gate_epoch,
            },
            reservation_id: "gate-r3",
            lines: &gate_lines,
            candidates: std::slice::from_ref(&openai),
            requirements: &requirements,
        },
        Some(&stores),
        &clear_refs,
        &clock,
    ));
    orch.checkpoint(
        PROJECT,
        "gate-task",
        &CheckpointDraft::minimal(1, "gate goal", "next"),
        &clock,
        &redactor,
    )?;
    gate_version = orch.database().get_task(PROJECT, "gate-task")?.version;
    let threshold_admission = orch.admit_provider_request(
        ProviderRequestDraft {
            project_id: PROJECT,
            task_id: "gate-task",
            expected_task_version: gate_version,
            proof: LeaseProof {
                owner: &gate_owner,
                lease_epoch: gate_epoch,
            },
            reservation_id: "gate-r4",
            lines: &gate_lines,
            candidates: std::slice::from_ref(&openai),
            requirements: &requirements,
        },
        Some(&stores),
        &clear_refs,
        &clock,
    )?;
    let gate_threshold_ok =
        threshold_admission.threshold_stage == ThresholdStage::PrepareCheckpoint;
    fixture_provider_snapshot(&mut orch, &clock, "openai", 100, 90, None)?;
    let gate_moved = error_label(orch.admit_provider_request(
        ProviderRequestDraft {
            project_id: PROJECT,
            task_id: "gate-task",
            expected_task_version: gate_version,
            proof: LeaseProof {
                owner: &gate_owner,
                lease_epoch: gate_epoch,
            },
            reservation_id: "gate-r5",
            lines: &gate_lines,
            candidates: std::slice::from_ref(&openai),
            requirements: &requirements,
        },
        Some(&stores),
        &clear_refs,
        &clock,
    ));
    env.broker.store_grant(fixture_grant(
        "g-gate",
        Some("gate-task"),
        "cred-active",
        None,
    ))?;
    env.broker.revoke_grant("g-gate")?;
    let revoked_refs = TaskAuthorityRefs {
        grant_ids: vec!["g-gate".into()],
        ..TaskAuthorityRefs::default()
    };
    let gate_authority = error_label(orch.admit_provider_request(
        ProviderRequestDraft {
            project_id: PROJECT,
            task_id: "gate-task",
            expected_task_version: gate_version,
            proof: LeaseProof {
                owner: &gate_owner,
                lease_epoch: gate_epoch,
            },
            reservation_id: "gate-r6",
            lines: &gate_lines,
            candidates: std::slice::from_ref(&openai),
            requirements: &requirements,
        },
        Some(&stores),
        &revoked_refs,
        &clock,
    ));
    let gate_no_partial = error_label(orch.quota_reservation_lines(PROJECT, "gate-r2"))
        == "quota_reservation_missing"
        && error_label(orch.quota_reservation_lines(PROJECT, "gate-r6"))
            == "quota_reservation_missing";

    // --- Quota wait transition and revalidated resume --------------------
    let (_, _, _) = fixture_create_claim(&mut orch, &clock, "wait-task")?;
    orch.checkpoint(
        PROJECT,
        "wait-task",
        &CheckpointDraft::minimal(1, "wait goal", "next"),
        &clock,
        &redactor,
    )?;
    let wait_version = orch.database().get_task(PROJECT, "wait-task")?.version;
    fixture_provider_snapshot(&mut orch, &clock, "openai", 100, 100, Some(NOW + 30))?;
    let wait_resolution = orch.handle_provider_failure(
        ProviderFailureDraft {
            project_id: PROJECT,
            task_id: "wait-task",
            expected_task_version: wait_version,
            failure: ProviderFailureInput::Normalized(ErrorKind::QuotaExhausted),
            breaker_key: &route_breaker_key(ProviderKind::OpenAi, "acct-a", "gpt"),
            breaker_failure_threshold: 2,
            breaker_open_duration_s: 600,
            quota_reset_at: Some(NOW + 30),
            wait_attempt: 0,
            wait_policy: &policy,
            wait_limit_seconds: 3_600,
            wait_resume_policy: ResumePolicy::Auto,
            candidates: std::slice::from_ref(&openai),
            requirements: &requirements,
            handover: None,
            decision_note: &format!("quota wait {canary}"),
            authority: Some(&stores),
            authority_refs: &clear_refs,
        },
        &clock,
        &mut DeterministicRandom::new(5),
        &redactor,
    )?;
    let (wait_decision, waiting_task) = match wait_resolution {
        FailoverResolution::Waiting { decision, task } => (decision, task),
        other => return Err(format!("expected quota wait, got {other:?}").into()),
    };
    let wait_persisted = waiting_task.status == TaskStatus::WaitingForQuota
        && waiting_task.wait_reason.as_deref() == Some("quota")
        && waiting_task.next_eligible_at == Some(NOW + 30)
        && wait_decision.exclusions.iter().any(|entry| {
            entry.provider == "openai" && entry.model == "gpt" && entry.reason == "quota_exhausted"
        })
        && !wait_decision.note.contains(canary);
    let wait_lease_released = orch.database().get_lease(PROJECT, "wait-task")?.is_none();
    let early_resume = error_label(orch.resume_quota_wait(
        QuotaResumeDraft {
            project_id: PROJECT,
            task_id: "wait-task",
            expected_task_version: waiting_task.version,
            authority: Some(&stores),
            authority_refs: &clear_refs,
            candidates: std::slice::from_ref(&openai),
            requirements: &requirements,
        },
        &clock,
        &redactor,
    ));
    clock.advance(30);
    fixture_provider_snapshot(&mut orch, &clock, "openai", 100, 10, None)?;
    env.broker.store_grant(fixture_grant(
        "g-resume",
        Some("wait-task"),
        "cred-active",
        None,
    ))?;
    env.broker.revoke_grant("g-resume")?;
    let resume_revoked_refs = TaskAuthorityRefs {
        grant_ids: vec!["g-resume".into()],
        ..TaskAuthorityRefs::default()
    };
    let resume_blocked = error_label(orch.resume_quota_wait(
        QuotaResumeDraft {
            project_id: PROJECT,
            task_id: "wait-task",
            expected_task_version: waiting_task.version,
            authority: Some(&stores),
            authority_refs: &resume_revoked_refs,
            candidates: std::slice::from_ref(&openai),
            requirements: &requirements,
        },
        &clock,
        &redactor,
    ));
    let resume_kept_waiting =
        orch.database().get_task(PROJECT, "wait-task")?.status == TaskStatus::WaitingForQuota;
    let resumed = orch.resume_quota_wait(
        QuotaResumeDraft {
            project_id: PROJECT,
            task_id: "wait-task",
            expected_task_version: waiting_task.version,
            authority: Some(&stores),
            authority_refs: &clear_refs,
            candidates: std::slice::from_ref(&openai),
            requirements: &requirements,
        },
        &clock,
        &redactor,
    )?;
    let wait_resumed = resumed.status == TaskStatus::Queued && resumed.wait_reason.is_none();

    // --- Provider-neutral failover handover ------------------------------
    let (_, _, _) = fixture_create_claim(&mut orch, &clock, "failover-int")?;
    let checkpoint_version = orch
        .checkpoint(
            PROJECT,
            "failover-int",
            &CheckpointDraft::minimal(1, "failover goal", "continue"),
            &clock,
            &redactor,
        )?
        .version;
    let entries = [
        ContextEntryDraft {
            kind: "goal",
            content: "fail over to another authorized provider",
        },
        ContextEntryDraft {
            kind: "progress",
            content: "checkpoint retained",
        },
    ];
    let snapshot = orch.record_context_snapshot(
        ContextSnapshotDraft {
            project_id: PROJECT,
            task_id: "failover-int",
            entries: &entries,
            loss_notes: &["provider-native reasoning summary omitted"],
        },
        &clock,
        &redactor,
    )?;
    let stop_version = orch.database().get_task(PROJECT, "failover-int")?.version;
    let stopped = orch.stop(
        PROJECT,
        "failover-int",
        stop_version,
        Some(&CheckpointDraft::minimal(
            2,
            "failover",
            "continue on target",
        )),
        &clock,
        &redactor,
    )?;
    fixture_provider_snapshot(&mut orch, &clock, "openai", 100, 100, None)?;
    fixture_provider_snapshot(&mut orch, &clock, "anthropic", 100, 0, None)?;
    let fo_candidates = [openai.clone(), anthropic.clone()];
    let fo_handover_fields = FailoverHandoverFields {
        source_provider: "openai",
        source_model: "gpt",
        source_session: "host-session-a",
        target_session: "host-session-b",
        checkpoint_version,
        context_version: snapshot.version,
        target_context_tokens: Some(10_000),
        actor: "owner",
        note: &format!("failover {canary}"),
        build: None,
    };
    let failover_resolution = orch.handle_provider_failure(
        ProviderFailureDraft {
            project_id: PROJECT,
            task_id: "failover-int",
            expected_task_version: stopped.version,
            failure: ProviderFailureInput::Normalized(ErrorKind::QuotaExhausted),
            breaker_key: &route_breaker_key(ProviderKind::OpenAi, "acct-a", "gpt"),
            breaker_failure_threshold: 3,
            breaker_open_duration_s: 600,
            quota_reset_at: None,
            wait_attempt: 0,
            wait_policy: &policy,
            wait_limit_seconds: 3_600,
            wait_resume_policy: ResumePolicy::Auto,
            candidates: &fo_candidates,
            requirements: &requirements,
            handover: Some(&fo_handover_fields),
            decision_note: &format!("route failover {canary}"),
            authority: Some(&stores),
            authority_refs: &clear_refs,
        },
        &clock,
        &mut DeterministicRandom::new(7),
        &redactor,
    )?;
    let (decision, outcome) = match failover_resolution {
        FailoverResolution::Handover { decision, outcome } => (decision, outcome),
        other => return Err(format!("expected failover handover, got {other:?}").into()),
    };
    let failover_selected = decision.selected_provider.as_deref() == Some("anthropic")
        && decision.selected_model.as_deref() == Some("claude")
        && !decision.paid_fallback_billed
        && decision
            .exclusions
            .iter()
            .any(|entry| entry.provider == "openai" && entry.reason == "quota_exhausted");
    let failover_handover = outcome.handover.kind == impkeeper_orchestrator::HandoverKind::Failover
        && outcome.handover.source_provider == "openai"
        && outcome.handover.target_provider == "anthropic"
        && outcome.handover.target_model == "claude"
        && outcome.task.status == TaskStatus::Queued
        && outcome.task.attempt == 2;
    let attempts = orch.database().list_attempts(PROJECT, "failover-int")?;
    let references_only = attempts.len() == 2
        && attempts[1]
            .settings
            .as_object()
            .map(|settings| {
                settings.len() == 3
                    && settings.contains_key("handover_seq")
                    && settings.contains_key("checkpoint_version")
                    && settings.contains_key("context_version")
            })
            .unwrap_or(false);
    let mut serialized = String::new();
    for entry in orch.list_failover_decisions(PROJECT, "failover-int")? {
        serialized.push_str(&serde_json::to_string(&entry)?);
    }
    for entry in orch.list_handovers(PROJECT, "failover-int")? {
        serialized.push_str(&serde_json::to_string(&entry)?);
    }
    for event in fixture_events(&orch, "failover-int")? {
        serialized.push_str(&event.payload.to_string());
    }
    let failover_canary_absent = !decision.note.contains(canary)
        && !outcome.handover.note.contains(canary)
        && !serialized.contains(canary);

    // --- Shared authority blocks the whole failover ----------------------
    let (_, _, _) = fixture_create_claim(&mut orch, &clock, "blocked-failover")?;
    let blocked_checkpoint = orch
        .checkpoint(
            PROJECT,
            "blocked-failover",
            &CheckpointDraft::minimal(1, "blocked goal", "continue"),
            &clock,
            &redactor,
        )?
        .version;
    let blocked_snapshot = orch.record_context_snapshot(
        ContextSnapshotDraft {
            project_id: PROJECT,
            task_id: "blocked-failover",
            entries: &entries,
            loss_notes: &[],
        },
        &clock,
        &redactor,
    )?;
    let blocked_stop_version = orch
        .database()
        .get_task(PROJECT, "blocked-failover")?
        .version;
    let blocked_stopped = orch.stop(
        PROJECT,
        "blocked-failover",
        blocked_stop_version,
        Some(&CheckpointDraft::minimal(2, "failover", "continue")),
        &clock,
        &redactor,
    )?;
    env.broker.store_grant(fixture_grant(
        "g-blocked",
        Some("blocked-failover"),
        "cred-active",
        None,
    ))?;
    env.broker.revoke_grant("g-blocked")?;
    let blocked_refs = TaskAuthorityRefs {
        grant_ids: vec!["g-blocked".into()],
        ..TaskAuthorityRefs::default()
    };
    let blocked_handover_fields = FailoverHandoverFields {
        source_provider: "openai",
        source_model: "gpt",
        source_session: "host-session-c",
        target_session: "host-session-d",
        checkpoint_version: blocked_checkpoint,
        context_version: blocked_snapshot.version,
        target_context_tokens: Some(10_000),
        actor: "owner",
        note: "blocked failover",
        build: None,
    };
    let blocked_label = error_label(orch.handle_provider_failure(
        ProviderFailureDraft {
            project_id: PROJECT,
            task_id: "blocked-failover",
            expected_task_version: blocked_stopped.version,
            failure: ProviderFailureInput::Normalized(ErrorKind::ServerError),
            breaker_key: &route_breaker_key(ProviderKind::OpenAi, "acct-a", "gpt"),
            breaker_failure_threshold: 3,
            breaker_open_duration_s: 600,
            quota_reset_at: None,
            wait_attempt: 0,
            wait_policy: &policy,
            wait_limit_seconds: 3_600,
            wait_resume_policy: ResumePolicy::Auto,
            candidates: std::slice::from_ref(&anthropic),
            requirements: &requirements,
            handover: Some(&blocked_handover_fields),
            decision_note: "blocked failover",
            authority: Some(&stores),
            authority_refs: &blocked_refs,
        },
        &clock,
        &mut DeterministicRandom::new(9),
        &redactor,
    ));
    let blocked_no_partial = orch
        .list_failover_decisions(PROJECT, "blocked-failover")?
        .is_empty()
        && orch.list_handovers(PROJECT, "blocked-failover")?.is_empty()
        && orch
            .database()
            .get_task(PROJECT, "blocked-failover")?
            .status
            == TaskStatus::Stopped
        && orch
            .database()
            .list_attempts(PROJECT, "blocked-failover")?
            .len()
            == 1;

    let mut out = serde_json::Map::new();
    out.insert(
        "contract_version".into(),
        json!(ORCHESTRATOR_CONTRACT_VERSION),
    );
    out.insert(
        "quota_failover_contract_version".into(),
        json!(QUOTA_FAILOVER_CONTRACT_VERSION),
    );
    out.insert(
        "schema_version".into(),
        json!(impkeeper_core::DB_SCHEMA_VERSION),
    );
    out.insert("gate_admitted".into(), json!(gate_admitted));
    out.insert("gate_settled".into(), json!(gate_settled));
    out.insert("gate_over".into(), json!(gate_over));
    out.insert(
        "gate_checkpoint_required".into(),
        json!(gate_checkpoint_required),
    );
    out.insert("gate_threshold_ok".into(), json!(gate_threshold_ok));
    out.insert("gate_moved".into(), json!(gate_moved));
    out.insert("gate_authority".into(), json!(gate_authority));
    out.insert("gate_no_partial".into(), json!(gate_no_partial));
    out.insert("wait_persisted".into(), json!(wait_persisted));
    out.insert("wait_lease_released".into(), json!(wait_lease_released));
    out.insert("early_resume".into(), json!(early_resume));
    out.insert("resume_blocked".into(), json!(resume_blocked));
    out.insert("resume_kept_waiting".into(), json!(resume_kept_waiting));
    out.insert("wait_resumed".into(), json!(wait_resumed));
    out.insert("failover_selected".into(), json!(failover_selected));
    out.insert("failover_handover".into(), json!(failover_handover));
    out.insert("references_only".into(), json!(references_only));
    out.insert(
        "failover_canary_absent".into(),
        json!(failover_canary_absent),
    );
    out.insert("blocked_label".into(), json!(blocked_label));
    out.insert("blocked_no_partial".into(), json!(blocked_no_partial));
    Ok(Value::Object(out))
}

fn route_scope_setting_draft(
    project: &str,
    scope: RouteScopeKind,
    scope_ref: &str,
) -> RouteScopeSettingDraft {
    RouteScopeSettingDraft {
        project_id: project.to_string(),
        scope,
        scope_ref: scope_ref.to_string(),
        route_mode: RouteMode::Automatic,
        policy: ProjectPolicy::Standard,
        local_only: false,
        allowed_providers: None,
        pinned_provider: None,
        pinned_model: None,
        paid_fallback_authorized: None,
        pin_change_approved: false,
    }
}

fn route_scope_policy() -> Result<Value, Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let db_path = dir.path().join("route-scope-policy.sqlite");
    let registry_path = dir.path().join("registry.sqlite");
    let canary = "fixture-route-scope-canary-wp06";
    let redactor = Redactor::new([canary])?;
    let env = security_environment(dir.path())?;
    let clock = env.clock.as_ref();
    let registry_clock: Arc<dyn Clock> = Arc::new(SharedClock(env.clock.clone()));
    let registry = CapabilityRegistry::open(&registry_path, registry_clock)?;
    registry.decide_consent(
        ProviderKind::OpenAi,
        "acct-a",
        "gpt",
        "v1",
        ConsentDecision::Enabled,
    )?;
    registry.decide_consent(
        ProviderKind::Anthropic,
        "acct-b",
        "claude",
        "v1",
        ConsentDecision::Enabled,
    )?;
    registry.decide_consent(
        ProviderKind::OllamaLocal,
        "local",
        "llama",
        "v1",
        ConsentDecision::Enabled,
    )?;
    let mut orch = new_orchestrator(&db_path, clock)?;
    let (gate_version, gate_epoch, gate_owner) =
        fixture_create_claim(&mut orch, clock, "gate-task")?;
    orch.database_mut()
        .create_task(PROJECT, "scope-task", clock, &redactor)?;

    let mut global = route_scope_setting_draft("", RouteScopeKind::Global, "");
    global.route_mode = RouteMode::Quality;
    orch.set_route_scope_setting(global, None, clock)?;
    let mut project = route_scope_setting_draft(PROJECT, RouteScopeKind::Project, PROJECT);
    project.policy = ProjectPolicy::ApprovedProviders;
    project.allowed_providers = Some(vec!["openai".into()]);
    orch.set_route_scope_setting(project, None, clock)?;
    let mut agent = route_scope_setting_draft(PROJECT, RouteScopeKind::Agent, "planner");
    agent.route_mode = RouteMode::LocalFirst;
    agent.allowed_providers = Some(vec!["openai".into(), "ollama_local".into()]);
    orch.set_route_scope_setting(agent, None, clock)?;
    let mut task = route_scope_setting_draft(PROJECT, RouteScopeKind::Task, "scope-task");
    task.allowed_providers = Some(vec!["openai".into(), "ollama_local".into()]);
    orch.set_route_scope_setting(task, None, clock)?;

    let openai = fixture_route_candidate(ProviderKind::OpenAi, "acct-a", "gpt");
    let anthropic = fixture_route_candidate(ProviderKind::Anthropic, "acct-b", "claude");
    let ollama = fixture_route_candidate(ProviderKind::OllamaLocal, "local", "llama");
    let fresh = fixture_route_candidate(ProviderKind::OpenAi, "acct-a", "fresh");
    let candidates = vec![openai.clone(), anthropic.clone(), ollama, fresh];
    let request = RouteRequirements::default();
    let resolved = orch.resolve_route_scope(
        RouteScopeResolveDraft {
            project_id: PROJECT,
            task_id: "scope-task",
            agent_id: Some("planner"),
            request: &request,
            candidates: &candidates,
        },
        &registry,
    )?;
    let narrowing_ok = resolved.requirements.route_mode == RouteMode::LocalFirst
        && resolved.effective.sources.route_mode == RouteScopeKind::Agent
        && resolved.requirements.policy == ProjectPolicy::ApprovedProviders
        && resolved.effective.sources.policy == RouteScopeKind::Project
        && resolved.requirements.allowed_providers == vec![ProviderKind::OpenAi]
        && resolved.effective.sources.allowed_providers == RouteScopeKind::Task;
    let selection_ok = resolved
        .decision
        .selected
        .as_ref()
        .is_some_and(|selected| selected.provider == ProviderKind::OpenAi);
    let consent_exclusion_ok = resolved
        .decision
        .evaluations
        .iter()
        .find(|evaluation| evaluation.model == "fresh")
        .is_some_and(|evaluation| {
            !evaluation.eligible && evaluation.reasons.contains(&"consent_required".to_string())
        });
    let provider_exclusion_ok = resolved
        .decision
        .evaluations
        .iter()
        .find(|evaluation| evaluation.provider == ProviderKind::Anthropic)
        .is_some_and(|evaluation| {
            !evaluation.eligible
                && evaluation
                    .reasons
                    .contains(&"provider_not_allowed".to_string())
        });

    let version_before = orch.database().get_task(PROJECT, "scope-task")?.version;
    let canary_note = format!("scope explanation {canary}");
    let explanation = orch.record_route_explanation(
        RouteExplanationRequest {
            project_id: PROJECT,
            task_id: "scope-task",
            resolved: &resolved,
            note: &canary_note,
        },
        clock,
        &redactor,
    )?;
    let explanation_ok = explanation.seq == 1
        && explanation.stack.len() == 5
        && explanation.effective.route_mode == RouteMode::LocalFirst
        && explanation.selected_provider.as_deref() == Some("openai")
        && explanation.evaluations.len() == 4
        && explanation.effective.sources.allowed_providers == RouteScopeKind::Task;
    let note_redacted = !explanation.note.contains(canary);
    let listed = orch.list_route_selection_explanations(PROJECT, "scope-task")?;
    let listing_ok = listed.len() == 1
        && listed[0].seq == 1
        && listed[0].selected_provider.as_deref() == Some("openai")
        && listed[0].effective.allowed_providers == vec!["openai".to_string()]
        && !listed[0].note.contains(canary);
    let event_ok = match orch.database().replay(PROJECT, "scope-task", None)? {
        ReplayOutcome::Events(page) => page.events.iter().any(|event| {
            event.event_type == EventType::RouteSelectionExplained && event.payload["seq"] == 1
        }),
        _ => false,
    } && listing_ok;
    let task_version_unchanged =
        orch.database().get_task(PROJECT, "scope-task")?.version == version_before;

    let mut pin = route_scope_setting_draft(PROJECT, RouteScopeKind::Task, "pin-task");
    pin.pinned_model = Some("gpt".into());
    let pin_refused = error_label(orch.set_route_scope_setting(pin.clone(), None, clock))
        == "pin_approval_required";
    let pin_scope =
        pin_change_approval_scope(PROJECT, RouteScopeKind::Task, "pin-task", None, Some("gpt"));
    let approval_id = env.approvals.submit(pin_scope.clone(), None, true)?;
    env.approvals
        .approve(&approval_id, &pin_scope, "owner", None)?;
    let stored_pin = orch.set_route_scope_setting(
        pin,
        Some(PinChangeApproval {
            approvals: env.approvals.as_ref(),
            approval_id: &approval_id,
        }),
        clock,
    )?;
    let approval_consumed = matches!(
        env.approvals
            .get(&approval_id)
            .map(|approval| approval.status),
        Some(ApprovalStatus::Consumed { .. })
    );
    let pin_approved = stored_pin.pinned_model.as_deref() == Some("gpt") && approval_consumed;

    registry.set_project_constraints(&ProjectConstraints {
        project_id: PROJECT.into(),
        local_only: true,
        allowed_providers: Some(vec![ProviderKind::OpenAi]),
        pinned_model_id: None,
        pinned_model_version: None,
        spending_limit_eur: None,
    })?;
    let local = orch.resolve_route_scope(
        RouteScopeResolveDraft {
            project_id: PROJECT,
            task_id: "scope-task",
            agent_id: Some("planner"),
            request: &request,
            candidates: &candidates,
        },
        &registry,
    )?;
    let local_only_ok = local
        .decision
        .evaluations
        .iter()
        .find(|evaluation| evaluation.provider == ProviderKind::OpenAi)
        .is_some_and(|evaluation| {
            !evaluation.eligible
                && evaluation
                    .reasons
                    .contains(&"policy_local_only".to_string())
        })
        && local.decision.selected.is_none();
    registry.set_project_constraints(&ProjectConstraints {
        project_id: PROJECT.into(),
        local_only: false,
        allowed_providers: Some(vec![ProviderKind::OpenAi]),
        pinned_model_id: None,
        pinned_model_version: None,
        spending_limit_eur: None,
    })?;

    fixture_provider_snapshot(&mut orch, clock, "openai", 100, 10, None)?;
    let gate_lines = [QuotaLineDraft {
        scope: LimitScope::Provider,
        scope_ref: "openai",
        window: QuotaWindow::Request,
        amount: 5,
    }];
    let gate_refused = error_label(orch.admit_provider_request(
        ProviderRequestDraft {
            project_id: PROJECT,
            task_id: "gate-task",
            expected_task_version: gate_version,
            proof: LeaseProof {
                owner: &gate_owner,
                lease_epoch: gate_epoch,
            },
            reservation_id: "scope-gate-refused",
            lines: &gate_lines,
            candidates: std::slice::from_ref(&anthropic),
            requirements: &request,
        },
        None,
        &TaskAuthorityRefs::default(),
        clock,
    ));
    let gate_no_reservation = matches!(
        orch.database()
            .list_quota_reservation_lines(PROJECT, "scope-gate-refused"),
        Err(StorageError::Quota("quota_reservation_missing"))
    );
    let admitted = orch.admit_provider_request(
        ProviderRequestDraft {
            project_id: PROJECT,
            task_id: "gate-task",
            expected_task_version: gate_version,
            proof: LeaseProof {
                owner: &gate_owner,
                lease_epoch: gate_epoch,
            },
            reservation_id: "scope-gate-ok",
            lines: &gate_lines,
            candidates: std::slice::from_ref(&openai),
            requirements: &request,
        },
        None,
        &TaskAuthorityRefs::default(),
        clock,
    )?;
    let gate_admitted = admitted.route.provider == ProviderKind::OpenAi
        && admitted.reservation[0].state == ReservationState::Reserved;

    let mut canary_absent = true;
    for path in [
        db_path.clone(),
        PathBuf::from(format!("{}-wal", db_path.display())),
    ] {
        if let Ok(bytes) = std::fs::read(&path)
            && bytes
                .windows(canary.len())
                .any(|window| window == canary.as_bytes())
        {
            canary_absent = false;
        }
    }

    let mut out = serde_json::Map::new();
    out.insert(
        "contract_version".into(),
        json!(ORCHESTRATOR_CONTRACT_VERSION),
    );
    out.insert(
        "quota_failover_contract_version".into(),
        json!(QUOTA_FAILOVER_CONTRACT_VERSION),
    );
    out.insert(
        "schema_version".into(),
        json!(impkeeper_core::DB_SCHEMA_VERSION),
    );
    out.insert("narrowing_ok".into(), json!(narrowing_ok));
    out.insert("selection_ok".into(), json!(selection_ok));
    out.insert("consent_exclusion_ok".into(), json!(consent_exclusion_ok));
    out.insert("provider_exclusion_ok".into(), json!(provider_exclusion_ok));
    out.insert("local_only_ok".into(), json!(local_only_ok));
    out.insert("explanation_ok".into(), json!(explanation_ok));
    out.insert("note_redacted".into(), json!(note_redacted));
    out.insert("event_ok".into(), json!(event_ok));
    out.insert(
        "task_version_unchanged".into(),
        json!(task_version_unchanged),
    );
    out.insert("pin_refused".into(), json!(pin_refused));
    out.insert("pin_approved".into(), json!(pin_approved));
    out.insert("gate_refused".into(), json!(gate_refused));
    out.insert("gate_no_reservation".into(), json!(gate_no_reservation));
    out.insert("gate_admitted".into(), json!(gate_admitted));
    out.insert("canary_absent".into(), json!(canary_absent));
    Ok(Value::Object(out))
}

fn health_clock_gates() -> Result<Value, Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let db_path = dir.path().join("health-clock-gates.sqlite");
    let clock = FixedClock::new(NOW);
    let canary = "fixture-health-clock-canary-wp06";
    let redactor = Redactor::new([canary])?;
    let mut orch = new_orchestrator(&db_path, &clock)?;
    let (version, epoch, owner) = fixture_create_claim(&mut orch, &clock, "gate-task")?;
    orch.record_quota_snapshot(
        QuotaSnapshotDraft {
            project_id: PROJECT,
            scope: LimitScope::Provider,
            scope_ref: "openai",
            window: QuotaWindow::Request,
            label: QuotaLabel::Reported,
            limit_value: Some(100),
            used_value: Some(10),
            reset_at: None,
            window_label: None,
        },
        &clock,
    )?;
    let candidate = RouteCandidate {
        provider: ProviderKind::OpenAi,
        account_id: "acct-a".to_string(),
        model: "gpt".to_string(),
        model_version: "v1".into(),
        effort: Some(Effort::Medium),
        route_class: RouteClass::Official,
        experimental_opted_in: false,
        external: true,
        consented: true,
        manual_selected: false,
        supports_tools: true,
        supports_structured: true,
        context_tokens: 200_000,
        quality_tier: 3,
        subscription: false,
        available: true,
        breaker_open: false,
        persistent_fault: false,
        quota: QuotaState::unknown(),
        cost_micros: 100,
        fallback_billed: false,
    };
    let requirements = RouteRequirements::default();
    let lines = [QuotaLineDraft {
        scope: LimitScope::Provider,
        scope_ref: "openai",
        window: QuotaWindow::Request,
        amount: 20,
    }];
    let key = route_breaker_key(ProviderKind::OpenAi, "acct-a", "gpt");

    let fault = orch.record_persistent_fault(PROJECT, &key, FailureClass::Auth, &clock)?;
    let fault_recorded =
        fault.state.as_str() == "open" && orch.persistent_fault_open(PROJECT, &key)?;
    let refusal = error_label(orch.admit_provider_request(
        ProviderRequestDraft {
            project_id: PROJECT,
            task_id: "gate-task",
            expected_task_version: version,
            proof: LeaseProof {
                owner: &owner,
                lease_epoch: epoch,
            },
            reservation_id: "res-fault",
            lines: &lines,
            candidates: std::slice::from_ref(&candidate),
            requirements: &requirements,
        },
        None,
        &TaskAuthorityRefs::default(),
        &clock,
    ));
    let fault_blocked = refusal == "no_eligible_route";
    let corrected =
        orch.clear_persistent_fault(PROJECT, &key, "re-authenticated account", &clock, &redactor)?;
    let fault_corrected =
        corrected.state.as_str() == "corrected" && !orch.persistent_fault_open(PROJECT, &key)?;
    let admitted = orch.admit_provider_request(
        ProviderRequestDraft {
            project_id: PROJECT,
            task_id: "gate-task",
            expected_task_version: version,
            proof: LeaseProof {
                owner: &owner,
                lease_epoch: epoch,
            },
            reservation_id: "res-ok",
            lines: &lines,
            candidates: std::slice::from_ref(&candidate),
            requirements: &requirements,
        },
        None,
        &TaskAuthorityRefs::default(),
        &clock,
    )?;
    let gate_admitted = admitted.route.provider == ProviderKind::OpenAi
        && admitted.reservation[0].state == ReservationState::Reserved;

    let default_label = error_label(orch.reserve_active_health_probe(PROJECT, &key, &clock));
    let default_passive = default_label == "health_probe_disabled";
    orch.set_active_health_config(
        ActiveHealthConfigDraft {
            project_id: PROJECT,
            breaker_key: &key,
            enabled: true,
            interval_s: 60,
            window_s: 3600,
            max_probes_per_window: 2,
        },
        &clock,
    )?;
    let probe1 = orch.reserve_active_health_probe(PROJECT, &key, &clock)?;
    let in_flight = error_label(orch.reserve_active_health_probe(PROJECT, &key, &clock));
    orch.complete_active_health_probe(PROJECT, probe1.seq, ProbeOutcome::Success, 3, 600, &clock)?;
    let probe_ok = in_flight == "health_probe_in_flight"
        && orch.breaker_state(PROJECT, &key, &clock)?.state.as_str() == "closed";
    orch.record_persistent_fault(PROJECT, &key, FailureClass::Quota, &clock)?;
    clock.advance(60);
    let probe2 = orch.reserve_active_health_probe(PROJECT, &key, &clock)?;
    orch.complete_active_health_probe(
        PROJECT,
        probe2.seq,
        ProbeOutcome::Failure(FailureClass::InvalidInput),
        1,
        60,
        &clock,
    )?;
    let probe_fault = orch.persistent_fault_open(PROJECT, &key)?
        && orch.breaker_state(PROJECT, &key, &clock)?.state.as_str() == "closed";
    clock.advance(60);
    let limit_label = error_label(orch.reserve_active_health_probe(PROJECT, &key, &clock));
    let budget_ok = limit_label == "health_probe_limit";
    let note_label =
        error_label(orch.clear_persistent_fault(PROJECT, &key, canary, &clock, &redactor));
    let note_fail_closed = note_label == "health_redaction";

    let dst_ok = next_window_reset(ResetWindow::Daily, 1_774_749_600, "Europe/Berlin")?
        == 1_774_821_600
        && next_window_reset(ResetWindow::Daily, 1_792_879_200, "Europe/Berlin")? == 1_792_969_200
        && next_window_reset(ResetWindow::Daily, 1_774_742_400, "Mars/Olympus").is_err();

    let key_b = route_breaker_key(ProviderKind::OpenAi, "acct-b", "gpt");
    let failure_at = clock.now_unix_seconds();
    orch.record_breaker_failure(PROJECT, &key_b, FailureClass::Outage, 1, 30, &clock)?;
    clock.advance(100);
    let half_open = orch.breaker_state(PROJECT, &key_b, &clock)?.state.as_str() == "half_open";
    let watermark = orch.clock_watermark()?;
    clock.set(failure_at + 10);
    let effective = orch.effective_now(&clock)?;
    let backward_ok = half_open
        && effective == watermark
        && effective > clock.now_unix_seconds()
        && orch.breaker_state(PROJECT, &key_b, &clock)?.state.as_str() == "half_open";

    let mut canary_absent = true;
    for path in [
        db_path.clone(),
        PathBuf::from(format!("{}-wal", db_path.display())),
    ] {
        if let Ok(bytes) = std::fs::read(&path)
            && bytes
                .windows(canary.len())
                .any(|window| window == canary.as_bytes())
        {
            canary_absent = false;
        }
    }

    let mut out = serde_json::Map::new();
    out.insert(
        "contract_version".into(),
        json!(ORCHESTRATOR_CONTRACT_VERSION),
    );
    out.insert(
        "quota_failover_contract_version".into(),
        json!(QUOTA_FAILOVER_CONTRACT_VERSION),
    );
    out.insert(
        "schema_version".into(),
        json!(impkeeper_core::DB_SCHEMA_VERSION),
    );
    out.insert("fault_recorded".into(), json!(fault_recorded));
    out.insert("fault_blocked".into(), json!(fault_blocked));
    out.insert("fault_corrected".into(), json!(fault_corrected));
    out.insert("gate_admitted".into(), json!(gate_admitted));
    out.insert("default_passive".into(), json!(default_passive));
    out.insert("probe_ok".into(), json!(probe_ok));
    out.insert("probe_fault".into(), json!(probe_fault));
    out.insert("budget_ok".into(), json!(budget_ok));
    out.insert("note_fail_closed".into(), json!(note_fail_closed));
    out.insert("dst_ok".into(), json!(dst_ok));
    out.insert("backward_ok".into(), json!(backward_ok));
    out.insert("canary_absent".into(), json!(canary_absent));
    Ok(Value::Object(out))
}

fn cost_evidence() -> Result<Value, Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let db_path = dir.path().join("cost-evidence.sqlite");
    let clock = FixedClock::new(NOW);
    let canary = "fixture-cost-evidence-canary-wp06";
    let redactor = Redactor::new([canary])?;
    let empty = Redactor::empty();
    let mut orch = new_orchestrator(&db_path, &clock)?;
    orch.database_mut()
        .create_task(PROJECT, "cost-task", &clock, &empty)?;
    let before = orch.database().get_task(PROJECT, "cost-task")?;
    let pricing = || PricingSnapshotDraft {
        version: "pricing-2026-12",
        currency: "EUR",
        rates: TelemetryPricingRates {
            input_micros_per_million: 2_000_000,
            output_micros_per_million: 8_000_000,
            cache_read_micros_per_million: 500_000,
            cache_write_micros_per_million: 1_000_000,
        },
    };
    let reported = orch.record_cost_evidence(
        CostEvidenceDraft {
            project_id: PROJECT,
            task_id: "cost-task",
            token_label: TelemetryLabel::ProviderReported,
            tokens: TelemetryTokens {
                input_tokens: Some(1_000_000),
                output_tokens: Some(50_000),
                reasoning_tokens: Some(20_000),
                cache_read_tokens: Some(200_000),
                cache_write_tokens: Some(100_000),
                uncached_tokens: None,
            },
            cost_label: TelemetryLabel::ProviderReported,
            cost_micros: Some(7_500_000),
            pricing: Some(pricing()),
            note: Some("fixture provider report"),
        },
        &clock,
        &redactor,
    )?;
    let calculated = orch.record_cost_evidence(
        CostEvidenceDraft {
            project_id: PROJECT,
            task_id: "cost-task",
            token_label: TelemetryLabel::ProviderReported,
            tokens: TelemetryTokens {
                input_tokens: Some(1_000_000),
                output_tokens: Some(1_000_000),
                reasoning_tokens: Some(500_000),
                cache_read_tokens: Some(0),
                cache_write_tokens: Some(0),
                uncached_tokens: None,
            },
            cost_label: TelemetryLabel::Calculated,
            cost_micros: None,
            pricing: Some(pricing()),
            note: None,
        },
        &clock,
        &redactor,
    )?;
    let unknown = orch.record_cost_evidence(
        CostEvidenceDraft {
            project_id: PROJECT,
            task_id: "cost-task",
            token_label: TelemetryLabel::Unknown,
            tokens: TelemetryTokens::default(),
            cost_label: TelemetryLabel::Unknown,
            cost_micros: None,
            pricing: None,
            note: None,
        },
        &clock,
        &redactor,
    )?;

    let note_refusal = error_label(orch.record_cost_evidence(
        CostEvidenceDraft {
            project_id: PROJECT,
            task_id: "cost-task",
            token_label: TelemetryLabel::ProviderReported,
            tokens: TelemetryTokens {
                input_tokens: Some(10),
                cache_read_tokens: Some(0),
                cache_write_tokens: Some(0),
                output_tokens: Some(1),
                ..Default::default()
            },
            cost_label: TelemetryLabel::ProviderReported,
            cost_micros: Some(1),
            pricing: Some(pricing()),
            note: Some(canary),
        },
        &clock,
        &redactor,
    ));
    let unknown_refusal = error_label(orch.record_cost_evidence(
        CostEvidenceDraft {
            project_id: PROJECT,
            task_id: "cost-task",
            token_label: TelemetryLabel::Unknown,
            tokens: TelemetryTokens {
                input_tokens: Some(1),
                ..Default::default()
            },
            cost_label: TelemetryLabel::Unknown,
            cost_micros: None,
            pricing: None,
            note: None,
        },
        &clock,
        &redactor,
    ));
    let limit_refusal = error_label(orch.list_cost_evidence(PROJECT, 0, 257));

    let labels_ok = reported.token_label == TelemetryLabel::ProviderReported
        && reported.cost_label == TelemetryLabel::ProviderReported
        && reported.uncached_tokens == Some(800_000)
        && reported.cost_micros == Some(7_500_000)
        && reported.pricing_currency.as_deref() == Some("EUR");
    let calculated_ok = calculated.cost_label == TelemetryLabel::Calculated
        && calculated.cost_micros == Some(10_000_000);
    let unknown_ok = unknown.cost_micros.is_none()
        && unknown.input_tokens.is_none()
        && unknown.pricing_currency.is_none();
    let summary = orch.cost_evidence_summary(PROJECT)?;
    let summary_ok = summary.records == 3
        && summary.unknown_cost_records == 1
        && summary.currency_totals.len() == 1
        && summary.currency_totals[0].currency == "EUR"
        && summary.currency_totals[0].provider_reported_micros == 7_500_000
        && summary.currency_totals[0].calculated_micros == 10_000_000;
    let listing = orch.list_cost_evidence(PROJECT, 0, 256)?;
    let listing_ok = listing.len() == 3
        && listing.iter().all(|record| record.project_id == PROJECT)
        && listing.windows(2).all(|pair| pair[0].seq < pair[1].seq);
    let after = orch.database().get_task(PROJECT, "cost-task")?;
    let task_unchanged = before == after;
    let ReplayOutcome::Events(page) = orch.database().replay(PROJECT, "cost-task", None)? else {
        return Err("unexpected resync".into());
    };
    let event_ok = page
        .events
        .iter()
        .filter(|event| event.event_type == EventType::CostEvidenceRecorded)
        .count()
        == 3
        && page.events.iter().any(|event| {
            event.event_type == EventType::CostEvidenceRecorded
                && event.payload["uncached_tokens"] == 800_000
                && event.payload["pricing_snapshot_version"] == "pricing-2026-12"
        });

    let mut canary_absent = true;
    for path in [
        db_path.clone(),
        PathBuf::from(format!("{}-wal", db_path.display())),
    ] {
        if let Ok(bytes) = std::fs::read(&path)
            && bytes
                .windows(canary.len())
                .any(|window| window == canary.as_bytes())
        {
            canary_absent = false;
        }
    }

    let mut out = serde_json::Map::new();
    out.insert(
        "contract_version".into(),
        json!(ORCHESTRATOR_CONTRACT_VERSION),
    );
    out.insert(
        "quota_failover_contract_version".into(),
        json!(QUOTA_FAILOVER_CONTRACT_VERSION),
    );
    out.insert(
        "schema_version".into(),
        json!(impkeeper_core::DB_SCHEMA_VERSION),
    );
    out.insert("labels_ok".into(), json!(labels_ok));
    out.insert("calculated_ok".into(), json!(calculated_ok));
    out.insert("unknown_ok".into(), json!(unknown_ok));
    out.insert("summary_ok".into(), json!(summary_ok));
    out.insert("listing_ok".into(), json!(listing_ok));
    out.insert("event_ok".into(), json!(event_ok));
    out.insert("task_unchanged".into(), json!(task_unchanged));
    out.insert(
        "note_refused".into(),
        json!(note_refusal == "telemetry_redaction"),
    );
    out.insert(
        "unknown_refused".into(),
        json!(unknown_refusal == "telemetry_tokens"),
    );
    out.insert(
        "limit_refused".into(),
        json!(limit_refusal == "telemetry_limit"),
    );
    out.insert("canary_absent".into(), json!(canary_absent));
    Ok(Value::Object(out))
}

fn context_engine() -> Result<Value, Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let db_path = dir.path().join("context-engine.sqlite");
    let clock = FixedClock::new(NOW);
    let canary = "fixture-context-engine-canary-wp07";
    let redactor = Redactor::new([canary])?;
    let empty = Redactor::empty();
    let mut orch = new_orchestrator(&db_path, &clock)?;
    orch.database_mut()
        .create_task(PROJECT, "context-task", &clock, &empty)?;
    let before = orch.database().get_task(PROJECT, "context-task")?;

    // Filter registry and deterministic filtering.
    let registry = filter_registry();
    let filter_registry_ok = registry.len() == 14
        && registry.iter().all(|descriptor| {
            !descriptor.signatures.is_empty()
                && !descriptor.recognized_fields.is_empty()
                && !descriptor.preserved_fields.is_empty()
                && !descriptor.fixtures.is_empty()
                && !descriptor.failure_cases.is_empty()
                && descriptor_for(descriptor.category).is_some()
        })
        && detect_category("diff --git a/x b/x") == FilterCategory::Git
        && detect_category("plain unstructured fixture") == FilterCategory::Unknown;

    let mut long_log = String::from("INFO fixture start\n");
    for _ in 0..40 {
        long_log.push_str("INFO compiling fixture module\n");
    }
    long_log.push_str("WARN deprecated fixture flag\n");
    for index in 0..40 {
        long_log.push_str(&format!("INFO pipeline detail line {index:02}\n"));
    }
    long_log.push_str("error: fixture assertion failed at src/lib.rs:42:9\n");
    long_log.push_str("FAILED fixture_test\n");
    let filtered = apply_filter(FilterCategory::Logs, &long_log, 512)?;
    let filter_ok = filtered.report.truncated
        && filtered.report.duplicates_folded > 0
        && filtered.report.diagnostics_preserved == 3
        && filtered
            .text
            .lines()
            .any(|line| line == "error: fixture assertion failed at src/lib.rs:42:9")
        && filtered
            .text
            .lines()
            .any(|line| line == "WARN deprecated fixture flag")
        && filtered.text.len() <= 512;
    let unknown_pass = apply_filter(FilterCategory::Unknown, "plain\nplain\n", 512)?;
    let unknown_ok = unknown_pass.text == "plain\nplain\n"
        && unknown_pass.report.conservative
        && apply_filter(
            FilterCategory::Unknown,
            &"x".repeat(MAX_FILTER_BYTES + 1),
            MAX_FILTER_BYTES,
        )
        .err()
        .map(|error| error.label())
            == Some("context_filter_overflow");

    // Retained redacted artifacts and retrieval modes.
    let log_content = format!(
        "INFO start\nWARN fixture warning {canary}\nerror: fixture failed {canary}\nFAILED fixture_test\n"
    );
    let artifact = orch.retain_context_artifact(
        ContextArtifactDraft {
            project_id: PROJECT,
            task_id: "context-task",
            artifact_id: "artifact-log",
            category: FilterCategory::Logs,
            representation: "text",
            content: &log_content,
            expires_at: NOW + 3600,
        },
        &clock,
        &redactor,
    )?;
    let retrieved = orch.retrieve_context_artifact(PROJECT, "artifact-log", &clock)?;
    let diagnostics = orch.context_artifact_diagnostics(PROJECT, "artifact-log", &clock)?;
    let range = orch.retrieve_context_artifact_range(PROJECT, "artifact-log", 0, 10, &clock)?;
    let json_content = format!("{{\"id\":7,\"secret\":\"{canary}\"}}");
    let _json_artifact = orch.retain_context_artifact(
        ContextArtifactDraft {
            project_id: PROJECT,
            task_id: "context-task",
            artifact_id: "artifact-json",
            category: FilterCategory::StructuredData,
            representation: "json",
            content: &json_content,
            expires_at: NOW + 3600,
        },
        &clock,
        &redactor,
    )?;
    let field = orch.context_artifact_field(PROJECT, "artifact-json", "id", &clock)?;
    let secret_field = orch.context_artifact_field(PROJECT, "artifact-json", "secret", &clock)?;
    let _second = orch.retain_context_artifact(
        ContextArtifactDraft {
            project_id: PROJECT,
            task_id: "context-task",
            artifact_id: "artifact-log-v2",
            category: FilterCategory::Logs,
            representation: "text",
            content: "INFO start\nerror: fixture failed second\n",
            expires_at: NOW + 3600,
        },
        &clock,
        &redactor,
    )?;
    let comparison =
        orch.compare_context_artifacts(PROJECT, "artifact-log", "artifact-log-v2", &clock)?;
    let artifact_roundtrip_ok = artifact.category == FilterCategory::Logs
        && artifact.sha256.len() == 64
        && retrieved.content.contains("[REDACTED]")
        && !retrieved.content.contains(canary)
        && diagnostics.matched == 3
        && diagnostics
            .lines
            .iter()
            .any(|line| line == "FAILED fixture_test")
        && range.content == retrieved.content[..10]
        && error_label(orch.retrieve_context_artifact_range(PROJECT, "artifact-log", 5, 5, &clock))
            == "context_artifact_range";
    let field_ok = field.value == json!(7)
        && secret_field.value == json!("[REDACTED]")
        && comparison.changed_lines > 0
        && comparison.first_difference_line == Some(2);

    let expiry_ok = orchestrator_context_expiry_check(&mut orch, &clock, &redactor)?;

    let identity_refused = {
        let identity_redactor = Redactor::new(["artifact-refuse"])?;
        error_label(orch.retain_context_artifact(
            ContextArtifactDraft {
                project_id: PROJECT,
                task_id: "context-task",
                artifact_id: "artifact-refuse",
                category: FilterCategory::Logs,
                representation: "text",
                content: "INFO x",
                expires_at: NOW + 3600,
            },
            &clock,
            &identity_redactor,
        )) == "context_redaction"
    };
    let oversize_refused = error_label(orch.retain_context_artifact(
        ContextArtifactDraft {
            project_id: PROJECT,
            task_id: "context-task",
            artifact_id: "artifact-oversize",
            category: FilterCategory::Logs,
            representation: "text",
            content: &"x".repeat(MAX_FILTER_BYTES + 1),
            expires_at: NOW + 3600,
        },
        &clock,
        &redactor,
    )) == "context_artifact_content";
    let limit_refused =
        error_label(orch.list_context_artifacts(PROJECT, 65)) == "context_artifact_limit";

    // Budget pressure and protected floor.
    let allocation = allocate_context(&AllocationInput {
        total_capacity_tokens: 1_000,
        reserved_tokens: 200,
        requests: vec![
            AllocationRequest {
                kind: ContextShareKind::ProtectedInstructions,
                requested_tokens: 250,
                protected: true,
            },
            AllocationRequest {
                kind: ContextShareKind::ProjectKnowledge,
                requested_tokens: 500,
                protected: false,
            },
            AllocationRequest {
                kind: ContextShareKind::CodeAndDocuments,
                requested_tokens: 400,
                protected: false,
            },
        ],
    })?;
    let allocation_blocked = allocate_context(&AllocationInput {
        total_capacity_tokens: 1_000,
        reserved_tokens: 200,
        requests: vec![AllocationRequest {
            kind: ContextShareKind::ProtectedInstructions,
            requested_tokens: 801,
            protected: true,
        }],
    });
    let pressure_ok = allocation.usable_tokens == 800
        && allocation.occupied_tokens == 800
        && allocation.pressure_percent == 100
        && allocation.unsafe_growth_blocked
        && allocation.lines[0].allocated_tokens == 250
        && allocation.lines[1].reassigned_tokens > 0
        && allocation_blocked.err().map(|error| error.label())
            == Some("protected_context_overflow");

    // Compression request counting; the fourth request rotates instead.
    let resource = RotationResource {
        tokens_before: 900,
        tokens_after: 300,
    };
    let mut compression_rotation_ok = true;
    for (used, remaining) in [(1u32, 2u32), (2, 1), (3, 0)] {
        let decision = orch.request_semantic_compression(
            CompressionRequestDraft {
                project_id: PROJECT,
                task_id: "context-task",
                resource,
            },
            &clock,
            &redactor,
        )?;
        compression_rotation_ok &= decision
            == CompressionResult::Allowed {
                requests_used: used,
                remaining_before_rotation: remaining,
            };
    }
    let fourth = orch.request_semantic_compression(
        CompressionRequestDraft {
            project_id: PROJECT,
            task_id: "context-task",
            resource,
        },
        &clock,
        &redactor,
    )?;
    let CompressionResult::RotationRequired { rotation } = fourth else {
        return Err("fourth compression request did not rotate".into());
    };
    compression_rotation_ok &= rotation.reason == RotationReason::FourthCompressionRequest
        && rotation.compression_requests == 4
        && rotation.actor == "context_engine"
        && rotation.rotation_seq == 1
        && orch.compression_request_state(PROJECT, "context-task")? == 0;

    let manual_note = format!("manual rotation {canary}");
    let manual = orch.rotate_context(
        impkeeper_orchestrator::RotationDraft {
            project_id: PROJECT,
            task_id: "context-task",
            reason: RotationReason::Manual,
            actor: "owner",
            note: Some(&manual_note),
            resource,
        },
        &clock,
        &redactor,
    )?;
    let manual_rotation_ok = manual.rotation_seq == 2
        && manual.note.as_deref() == Some("manual rotation [REDACTED]")
        && error_label(orch.rotate_context(
            impkeeper_orchestrator::RotationDraft {
                project_id: PROJECT,
                task_id: "context-task",
                reason: RotationReason::FourthCompressionRequest,
                actor: "owner",
                note: None,
                resource,
            },
            &clock,
            &redactor,
        )) == "context_rotation_reason";
    let rotations = orch.list_context_rotations(PROJECT, "context-task")?;
    let replay = orch.database().replay(PROJECT, "context-task", None)?;
    let ReplayOutcome::Events(page) = replay else {
        return Err("expected replay events".into());
    };
    let rotated_events: Vec<_> = page
        .events
        .iter()
        .filter(|event| event.event_type == EventType::ContextRotated)
        .collect();
    let event_ok = rotations.len() == 2
        && rotated_events.len() == 2
        && rotated_events[0].payload["reason"] == "fourth_compression_request"
        && rotated_events[1].payload["reason"] == "manual"
        && rotated_events[1].payload["note"] == "manual rotation [REDACTED]"
        && EventType::ContextRotated
            .as_str()
            .parse::<EventType>()
            .is_ok();

    // Local-only projects make zero external compression/embedding/ranking requests.
    let mut external_requests: u64 = 0;
    let mut local_only_ok = true;
    for kind in [
        ExternalProcessingKind::Compression,
        ExternalProcessingKind::Embedding,
        ExternalProcessingKind::Ranking,
    ] {
        match authorize_external_processing(true, kind) {
            Ok(()) => {
                external_requests += 1;
                local_only_ok = false;
            }
            Err(error) => {
                local_only_ok &= error.label() == "local_only_external_blocked";
            }
        }
    }
    local_only_ok &= external_requests == 0;

    // Deterministic fixture benchmark baseline, clearly labelled as fixture-only.
    let baseline = run_fixture_baseline()?;
    let benchmark_ok = baseline.fixture_only
        && baseline.label == "fixture_estimate"
        && !baseline.production_savings_claim
        && baseline.configurations.len() == 2
        && baseline
            .configurations
            .iter()
            .all(|row| row.fixture_only && row.validated_completion.is_none())
        && baseline.configurations[0].diagnostics_preserved
            == baseline.configurations[1].diagnostics_preserved
        && baseline.configurations[1].output_bytes < baseline.configurations[0].output_bytes;

    let after = orch.database().get_task(PROJECT, "context-task")?;
    let task_unchanged = after.status == before.status
        && after.version == before.version
        && after.updated_at == before.updated_at;

    let listed_artifacts = orch.list_context_artifacts(PROJECT, 64)?;
    let canary_absent = !serde_json::to_string(&listed_artifacts)?.contains(canary)
        && !serde_json::to_string(&rotations)?.contains(canary)
        && !serde_json::to_string(&page.events)?.contains(canary)
        && !db_bytes_contain(&db_path, canary);

    let mut out = serde_json::Map::new();
    out.insert(
        "contract_version".into(),
        json!(ORCHESTRATOR_CONTRACT_VERSION),
    );
    out.insert(
        "context_engine_contract_version".into(),
        json!(CONTEXT_ENGINE_CONTRACT_VERSION),
    );
    out.insert(
        "schema_version".into(),
        json!(impkeeper_core::DB_SCHEMA_VERSION),
    );
    out.insert("filter_count".into(), json!(registry.len()));
    out.insert("filter_registry_ok".into(), json!(filter_registry_ok));
    out.insert("filter_ok".into(), json!(filter_ok));
    out.insert("unknown_ok".into(), json!(unknown_ok));
    out.insert("artifact_roundtrip_ok".into(), json!(artifact_roundtrip_ok));
    out.insert("expiry_ok".into(), json!(expiry_ok));
    out.insert("field_ok".into(), json!(field_ok));
    out.insert("identity_refused".into(), json!(identity_refused));
    out.insert("oversize_refused".into(), json!(oversize_refused));
    out.insert("limit_refused".into(), json!(limit_refused));
    out.insert("pressure_ok".into(), json!(pressure_ok));
    out.insert(
        "compression_rotation_ok".into(),
        json!(compression_rotation_ok),
    );
    out.insert("manual_rotation_ok".into(), json!(manual_rotation_ok));
    out.insert("event_ok".into(), json!(event_ok));
    out.insert("local_only_ok".into(), json!(local_only_ok));
    out.insert("benchmark_ok".into(), json!(benchmark_ok));
    out.insert("task_unchanged".into(), json!(task_unchanged));
    out.insert("canary_absent".into(), json!(canary_absent));
    Ok(Value::Object(out))
}

fn orchestrator_context_expiry_check(
    orch: &mut Orchestrator,
    clock: &FixedClock,
    redactor: &Redactor,
) -> Result<bool, Box<dyn std::error::Error>> {
    let expires_at = clock.now_unix_seconds() + 5;
    let _artifact = orch.retain_context_artifact(
        ContextArtifactDraft {
            project_id: PROJECT,
            task_id: "context-task",
            artifact_id: "artifact-short-lived",
            category: FilterCategory::Logs,
            representation: "text",
            content: "INFO short lived\n",
            expires_at,
        },
        clock,
        redactor,
    )?;
    clock.advance(10);
    let expired_refused =
        error_label(orch.retrieve_context_artifact(PROJECT, "artifact-short-lived", clock))
            == "context_artifact_expired";
    let pruned = orch.prune_expired_context_artifacts(PROJECT, clock)? == 1;
    let metadata = orch.context_artifact_metadata(PROJECT, "artifact-short-lived")?;
    clock.advance(-10);
    Ok(expired_refused && pruned && metadata.availability == ArtifactAvailability::Expired)
}

fn context_continuation() -> Result<Value, Box<dyn std::error::Error>> {
    const TASK: &str = "continuation-task";
    const EMPTY_TASK: &str = "continuation-empty-task";
    const CANARY: &str = "fixture-context-continuation-canary-wp07";

    let dir = tempfile::tempdir()?;
    let db_path = dir.path().join("context-continuation.sqlite");
    let clock = FixedClock::new(NOW);
    let empty = Redactor::empty();
    let redactor = Redactor::new([CANARY])?;
    let mut orch = new_orchestrator(&db_path, &clock)?;
    orch.database_mut()
        .create_task(PROJECT, TASK, &clock, &empty)?;
    orch.database_mut()
        .create_task(PROJECT, EMPTY_TASK, &clock, &empty)?;

    // Dispatched effect so the authoritative builder records an uncertain effect.
    let payload = json!({"action": "fixture-effect"});
    orch.database_mut().prepare_effect(
        &NewEffect {
            project_id: PROJECT,
            task_id: TASK,
            idem_key: "idem-context",
            effect_id: "effect-context",
            payload: &payload,
        },
        &clock,
        &empty,
    )?;
    orch.database_mut()
        .mark_dispatched("idem-context", &clock, &empty)?;
    let task_version = orch.database().get_task(PROJECT, TASK)?.version;
    orch.pause(
        PROJECT,
        TASK,
        task_version,
        &CheckpointDraft::minimal(1, "context handover goal", "continue on target"),
        &clock,
        &empty,
    )?;
    let latest_checkpoint = orch
        .database()
        .latest_checkpoint_version(PROJECT, TASK)?
        .ok_or("checkpoint missing")?;

    let objective_content = format!("finish fixture safely {CANARY}");
    let authority_entries = [ContextEntryDraft {
        kind: "objective",
        content: &objective_content,
    }];
    let semantic_entries = [ContextEntryDraft {
        kind: "semantic.summary",
        content: "semantic fixture summary",
    }];
    let loss_note = format!("lossy-provider-chunk {CANARY}");
    let loss_notes = [loss_note.as_str()];
    let note = format!("provider switch {CANARY}");
    let resource = RotationResource {
        tokens_before: 900,
        tokens_after: 300,
    };
    let task_before = orch.database().get_task(PROJECT, TASK)?;
    let draft = ContextHandoverDraft {
        project_id: PROJECT,
        task_id: TASK,
        expected_task_version: task_before.version,
        kind: "provider_change",
        source_provider: "openai",
        source_model: "source-model",
        target_provider: "anthropic",
        target_model: "target-model",
        source_session: "session-a",
        target_session: "session-a",
        checkpoint_version: latest_checkpoint.version,
        target_context_tokens: Some(0),
        actor: "fixture-host",
        note: &note,
        rotation_reason: RotationReason::ProviderChange,
        resource,
        authority_entries: &authority_entries,
        semantic_entries: &semantic_entries,
        loss_notes: &loss_notes,
    };

    // Model entries cannot claim authority kinds; rotation reasons must match
    // the handover kind; a target below the protected floor fails closed.
    let bad_semantic = [ContextEntryDraft {
        kind: "objective",
        content: "model tries authority",
    }];
    let bad_authority = [ContextEntryDraft {
        kind: "task_status",
        content: "forged task state",
    }];
    let authority_refused = error_label(orch.context_handover_task(
        ContextHandoverDraft {
            semantic_entries: &bad_semantic,
            ..draft
        },
        &clock,
        &redactor,
    )) == "context_handover_authority"
        && error_label(orch.context_handover_task(
            ContextHandoverDraft {
                authority_entries: &bad_authority,
                ..draft
            },
            &clock,
            &redactor,
        )) == "context_handover_authority";
    let rotation_reason_refused = error_label(orch.context_handover_task(
        ContextHandoverDraft {
            rotation_reason: RotationReason::Manual,
            ..draft
        },
        &clock,
        &redactor,
    )) == "context_handover_rotation";
    let floor_refused = error_label(orch.context_handover_task(draft, &clock, &redactor))
        == "handover_context_too_small";

    let after_refusals = orch.database().get_task(PROJECT, TASK)?;
    let no_partial_write = after_refusals.version == task_before.version
        && after_refusals.status == task_before.status
        && orch.list_context_rotations(PROJECT, TASK)?.is_empty()
        && orch.list_handovers(PROJECT, TASK)?.is_empty()
        && orch.context_snapshot(PROJECT, TASK, 1)?.is_none()
        && orch.database().list_attempts(PROJECT, TASK)?.len() == 1;

    let outcome = orch.context_handover_task(
        ContextHandoverDraft {
            target_context_tokens: Some(100_000),
            ..draft
        },
        &clock,
        &redactor,
    )?;
    let kinds: Vec<&str> = outcome
        .snapshot
        .entries
        .iter()
        .map(|entry| entry.kind.as_str())
        .collect();
    let entries_ok = kinds
        == vec![
            "task_status",
            "checkpoint",
            "objective",
            "uncertain_effect",
            "semantic.summary",
        ]
        && outcome.snapshot.entries[0]
            .content
            .contains("status=paused")
        && outcome.snapshot.entries[0].content.contains("attempt=1")
        && outcome.snapshot.entries[1].content
            == format!("version={};step=1", latest_checkpoint.version)
        && outcome.snapshot.entries[2].content.contains("[REDACTED]")
        && !outcome.snapshot.entries[2].content.contains(CANARY)
        && outcome.snapshot.entries[3].content
            == "idem=idem-context;effect=effect-context;state=dispatched"
        && outcome.snapshot.entries[4].content == "semantic fixture summary";
    let floor = outcome.protected_context_floor;
    let floor_ok = floor == protected_context_floor(&outcome.snapshot.entries) && floor > 0;
    let rotation_ok = outcome.rotation.rotation_seq == 1
        && outcome.rotation.reason == RotationReason::ProviderChange
        && outcome.rotation.compression_requests == 0
        && outcome.rotation.tokens_before == 900
        && outcome.rotation.tokens_after == 300
        && outcome
            .rotation
            .note
            .as_deref()
            .is_some_and(|value| value.contains("[REDACTED]") && !value.contains(CANARY));
    let handover_ok = outcome.handover.handover_seq == 1
        && outcome.handover.kind == HandoverKind::ProviderChange
        && outcome.handover.target_provider == "anthropic"
        && outcome.handover.target_model == "target-model"
        && outcome.handover.context_version == outcome.snapshot.version
        && outcome.handover.checkpoint_version == latest_checkpoint.version
        && outcome.task.status == TaskStatus::Queued
        && outcome.task.version == task_before.version + 1
        && outcome.attempt.mode == AttemptMode::Handover;
    let settings = outcome.attempt.settings.as_object().ok_or("settings")?;
    let reference_settings_ok = settings.len() == 3
        && settings.get("handover_seq").and_then(Value::as_u64) == Some(1)
        && settings.get("checkpoint_version").and_then(Value::as_u64)
            == Some(u64::from(latest_checkpoint.version))
        && settings.get("context_version").and_then(Value::as_u64)
            == Some(u64::from(outcome.snapshot.version));
    let page = match orch.database().replay(PROJECT, TASK, None)? {
        ReplayOutcome::Events(page) => page,
        ReplayOutcome::ResyncRequired { .. } => return Err("unexpected resync".into()),
    };
    let tail = &page.events[page.events.len() - 3..];
    let events_ok = tail[0].event_type == EventType::ContextRotated
        && tail[1].event_type == EventType::TaskHandoverRecorded
        && tail[2].event_type == EventType::TaskStatusChanged
        && tail
            .iter()
            .all(|event| event.state_version == outcome.task.version)
        && tail[0].payload["reason"] == "provider_change"
        && tail[0].payload["note"]
            .as_str()
            .is_some_and(|value| value.contains("[REDACTED]") && !value.contains(CANARY))
        && tail[1].payload["kind"] == "provider_change"
        && tail[1].payload["attempt"] == 2
        && tail[2].payload["reason"] == "handover_scheduled"
        && tail[2].payload["from"] == "paused"
        && tail[2].payload["to"] == "queued";

    // Continuation reads the stored canonical context without any provider
    // cache or session state (none exists in this fixture).
    let continuation =
        orch.context_continuation(PROJECT, TASK, "anthropic", "target-model", Some(floor))?;
    let continuation_ok = continuation.handover_seq == outcome.handover.handover_seq
        && continuation.kind == HandoverKind::ProviderChange
        && continuation.target_provider == "anthropic"
        && continuation.target_model == "target-model"
        && continuation.checkpoint_version == outcome.handover.checkpoint_version
        && continuation.context_version == outcome.snapshot.version
        && continuation.protected_context_floor == floor
        && continuation.entries == outcome.snapshot.entries
        && continuation.loss_notes == outcome.snapshot.loss_notes;
    let continuation_json = serde_json::to_value(&continuation)?;
    let mut continuation_keys: Vec<String> = continuation_json
        .as_object()
        .map(|object| object.keys().cloned().collect())
        .ok_or("continuation object")?;
    continuation_keys.sort();
    let continuation_text = serde_json::to_string(&continuation)?;
    let missing_cache_ok = continuation_keys
        == [
            "checkpoint_version",
            "context_version",
            "entries",
            "handover_seq",
            "kind",
            "loss_notes",
            "project_id",
            "protected_context_floor",
            "target_model",
            "target_provider",
            "task_id",
        ]
        && !continuation_text.contains("session")
        && !continuation_text.contains("cache_key")
        && !continuation_text.contains("reasoning");
    let capacity_refused = error_label(orch.context_continuation(
        PROJECT,
        TASK,
        "anthropic",
        "target-model",
        Some(floor - 1),
    )) == "handover_context_too_small"
        && error_label(orch.context_continuation(PROJECT, TASK, "anthropic", "target-model", None))
            == "handover_context_too_small";
    let route_refused = error_label(orch.context_continuation(
        PROJECT,
        TASK,
        "openai",
        "source-model",
        Some(floor),
    )) == "context_continuation_route"
        && error_label(orch.context_continuation(
            PROJECT,
            TASK,
            "bad route",
            "target-model",
            Some(floor),
        )) == "context_continuation_route";
    let missing_handover_refused = error_label(orch.context_continuation(
        PROJECT,
        EMPTY_TASK,
        "anthropic",
        "target-model",
        Some(floor),
    )) == "context_continuation_missing";
    let loss_notes_ok = continuation.loss_notes.len() == 1
        && continuation.loss_notes[0].contains("lossy-provider-chunk")
        && continuation.loss_notes[0].contains("[REDACTED]")
        && !continuation.loss_notes[0].contains(CANARY)
        && continuation
            .entries
            .iter()
            .all(|entry| !entry.content.contains("lossy-provider-chunk"));
    let rotations = orch.list_context_rotations(PROJECT, TASK)?;
    let handovers = orch.list_handovers(PROJECT, TASK)?;
    let snapshot_readback = orch.context_snapshot(PROJECT, TASK, outcome.snapshot.version)?;
    let state_ok = snapshot_readback.as_ref() == Some(&outcome.snapshot)
        && rotations.len() == 1
        && handovers.len() == 1
        && orch.compression_request_state(PROJECT, TASK)? == 0;
    let canary_absent = !serde_json::to_string(&snapshot_readback)?.contains(CANARY)
        && !serde_json::to_string(&continuation)?.contains(CANARY)
        && !serde_json::to_string(&rotations)?.contains(CANARY)
        && !serde_json::to_string(&handovers)?.contains(CANARY)
        && !serde_json::to_string(&outcome)?.contains(CANARY)
        && !serde_json::to_string(&page.events)?.contains(CANARY)
        && !db_bytes_contain(&db_path, CANARY);

    let mut out = serde_json::Map::new();
    out.insert(
        "contract_version".into(),
        json!(ORCHESTRATOR_CONTRACT_VERSION),
    );
    out.insert(
        "context_engine_contract_version".into(),
        json!(CONTEXT_ENGINE_CONTRACT_VERSION),
    );
    out.insert(
        "schema_version".into(),
        json!(impkeeper_core::DB_SCHEMA_VERSION),
    );
    for (key, value) in [
        ("entries_ok", entries_ok),
        ("rotation_ok", rotation_ok),
        ("handover_ok", handover_ok),
        ("reference_settings_ok", reference_settings_ok),
        ("events_ok", events_ok),
        ("authority_refused", authority_refused),
        ("rotation_reason_refused", rotation_reason_refused),
        ("floor_refused", floor_refused),
        ("floor_ok", floor_ok),
        ("no_partial_write", no_partial_write),
        ("continuation_ok", continuation_ok),
        ("missing_cache_ok", missing_cache_ok),
        ("capacity_refused", capacity_refused),
        ("route_refused", route_refused),
        ("missing_handover_refused", missing_handover_refused),
        ("loss_notes_ok", loss_notes_ok),
        ("state_ok", state_ok),
        ("canary_absent", canary_absent),
    ] {
        out.insert(key.into(), json!(value));
    }
    Ok(Value::Object(out))
}

fn context_profiles_compression() -> Result<Value, Box<dyn std::error::Error>> {
    const TASK: &str = "profiles-task";
    const AGENT: &str = "agent-fixture";
    const CANARY: &str = "fixture-context-profiles-canary-wp07";

    let dir = tempfile::tempdir()?;
    let db_path = dir.path().join("context-profiles.sqlite");
    let clock = FixedClock::new(NOW);
    let empty = Redactor::empty();
    let redactor = Redactor::new([CANARY])?;
    let mut orch = new_orchestrator(&db_path, &clock)?;
    orch.database_mut()
        .create_task(PROJECT, TASK, &clock, &empty)?;
    let task_before = orch.database().get_task(PROJECT, TASK)?;

    let candidates = |latency: u64, cost: u64, loss: u8| -> Vec<CompressionCandidate> {
        COMPRESSION_CANDIDATE_ORDER
            .into_iter()
            .map(|kind| CompressionCandidate {
                kind,
                latency_ms: latency,
                cost_micros: cost,
                loss_risk_percent: loss,
            })
            .collect()
    };
    let base_eval = || CompressionEvaluationInput {
        local_only_project: false,
        profile_allow_external_processing: true,
        cloud_route_authorized: true,
        sensitivity: CompressionSensitivity::Internal,
        density_percent: 80,
        reuse_percent: 10,
        latency_budget_ms: 1_000,
        cost_budget_micros: 1_000,
        candidates: candidates(10, 5, 5),
    };
    let skip_label = |evaluation: &impkeeper_context::CompressionEvaluation,
                      kind: CompressionCandidateKind|
     -> Option<String> {
        evaluation
            .assessments
            .iter()
            .find(|assessment| assessment.kind == kind)
            .and_then(|assessment| assessment.skip_reason.clone())
    };

    let evaluation = evaluate_compression(&base_eval())?;
    let evaluation_ok = evaluation.applied_count == 5
        && evaluation.skipped_count == 0
        && evaluation.external_requests_issued == 0
        && evaluation
            .assessments
            .iter()
            .map(|assessment| assessment.kind)
            .eq(COMPRESSION_CANDIDATE_ORDER)
        && evaluation
            .assessments
            .iter()
            .all(|assessment| assessment.outcome == CompressionOutcome::Apply)
        && evaluation == evaluate_compression(&base_eval())?;

    let mut insufficient = base_eval();
    insufficient.density_percent = 39;
    let insufficient_eval = evaluate_compression(&insufficient)?;
    let insufficient_benefit_ok = insufficient_eval.applied_count == 0
        && insufficient_eval.skipped_count == 5
        && insufficient_eval.assessments.iter().all(|assessment| {
            assessment.skip_reason.as_deref() == Some("compression_insufficient_benefit")
        });

    let mut local_only = base_eval();
    local_only.local_only_project = true;
    let local_only_eval = evaluate_compression(&local_only)?;
    let local_only_ok = local_only_eval.applied_count == 3
        && local_only_eval.skipped_count == 2
        && local_only_eval.external_requests_issued == 0
        && skip_label(
            &local_only_eval,
            CompressionCandidateKind::InexpensiveAuthorizedCloud,
        )
        .as_deref()
            == Some("local_only_external_blocked")
        && skip_label(&local_only_eval, CompressionCandidateKind::CurrentTaskModel).as_deref()
            == Some("local_only_external_blocked")
        && skip_label(&local_only_eval, CompressionCandidateKind::Extractive).is_none();

    let mut profile_blocked = base_eval();
    profile_blocked.profile_allow_external_processing = false;
    let profile_blocked_eval = evaluate_compression(&profile_blocked)?;
    let profile_blocked_ok = profile_blocked_eval.applied_count == 3
        && profile_blocked_eval.external_requests_issued == 0
        && profile_blocked_eval
            .assessments
            .iter()
            .filter(|assessment| assessment.external)
            .all(|assessment| {
                assessment.skip_reason.as_deref() == Some("profile_external_processing_blocked")
            });

    let mut unauthorized = base_eval();
    unauthorized.cloud_route_authorized = false;
    let unauthorized_eval = evaluate_compression(&unauthorized)?;
    let route_unauthorized_ok = skip_label(
        &unauthorized_eval,
        CompressionCandidateKind::InexpensiveAuthorizedCloud,
    )
    .as_deref()
        == Some("compression_route_unauthorized")
        && skip_label(
            &unauthorized_eval,
            CompressionCandidateKind::CurrentTaskModel,
        )
        .is_none();

    let mut confidential = base_eval();
    confidential.sensitivity = CompressionSensitivity::Confidential;
    let confidential_eval = evaluate_compression(&confidential)?;
    let sensitivity_blocked_ok = confidential_eval.applied_count == 3
        && confidential_eval
            .assessments
            .iter()
            .filter(|assessment| assessment.external)
            .all(|assessment| {
                assessment.skip_reason.as_deref() == Some("compression_sensitivity_blocked")
            });

    let mut slow = base_eval();
    slow.latency_budget_ms = 5;
    let slow_eval = evaluate_compression(&slow)?;
    let mut costly = base_eval();
    costly.cost_budget_micros = 4;
    let costly_eval = evaluate_compression(&costly)?;
    let mut risky = base_eval();
    risky.candidates = candidates(10, 5, 31);
    let risky_eval = evaluate_compression(&risky)?;
    let mut reused = base_eval();
    reused.reuse_percent = 70;
    reused.candidates = candidates(10, 5, 11);
    let reused_eval = evaluate_compression(&reused)?;
    let mut reused_ok = base_eval();
    reused_ok.reuse_percent = 70;
    reused_ok.candidates = candidates(10, 5, 10);
    let reused_ok_eval = evaluate_compression(&reused_ok)?;
    let bounds_ok =
        slow_eval.assessments.iter().all(|assessment| {
            assessment.skip_reason.as_deref() == Some("compression_latency_exceeded")
        }) && costly_eval.assessments.iter().all(|assessment| {
            assessment.skip_reason.as_deref() == Some("compression_cost_exceeded")
        }) && risky_eval.assessments.iter().all(|assessment| {
            assessment.skip_reason.as_deref() == Some("compression_loss_risk_too_high")
        }) && reused_eval.assessments.iter().all(|assessment| {
            assessment.skip_reason.as_deref() == Some("compression_loss_risk_too_high")
        }) && reused_ok_eval.applied_count == 5;

    let mut bad_density = base_eval();
    bad_density.density_percent = 101;
    let mut bad_order = base_eval();
    bad_order.candidates.swap(0, 1);
    let input_refused = evaluate_compression(&bad_density)
        .err()
        .map(|error| error.label().to_string())
        .as_deref()
        == Some("context_compression_input")
        && evaluate_compression(&bad_order)
            .err()
            .map(|error| error.label().to_string())
            .as_deref()
            == Some("context_compression_input");

    // Profiles: the ten names include nine built-ins and custom.
    let profile_names_ok = CONTEXT_PROFILE_NAMES.len() == 10
        && CONTEXT_PROFILE_NAMES
            .iter()
            .all(|name| ContextProfileName::parse(name.as_str()) == Some(*name))
        && CONTEXT_PROFILE_NAMES
            .iter()
            .filter(|name| builtin_profile_settings(**name).is_some())
            .count()
            == 9
        && builtin_profile_settings(ContextProfileName::Custom).is_none();

    let make_settings =
        |filtering: bool, retrieval: bool, compression: bool, external: bool, pressure: u8| {
            ProfileSettings {
                deterministic_filtering: filtering,
                selective_retrieval: retrieval,
                semantic_compression: compression,
                allow_external_processing: external,
                max_pressure_percent: pressure,
                preserve_mandatory_context: true,
                preserve_diagnostics_exactly: true,
                require_authority_checks: true,
            }
        };

    orch.set_context_profile(
        ContextProfileDraft {
            scope: ProfileScope::Global,
            project_id: "global",
            scope_id: "global",
            profile: ContextProfileName::LocalOnly,
            custom: None,
        },
        &clock,
        &empty,
    )?;
    let weakening_refused = error_label(orch.set_context_profile(
        ContextProfileDraft {
            scope: ProfileScope::Project,
            project_id: PROJECT,
            scope_id: PROJECT,
            profile: ContextProfileName::Balanced,
            custom: None,
        },
        &clock,
        &empty,
    )) == "context_profile_weakening";
    let after_refusal = orch.resolve_context_profile(PROJECT, TASK, Some(AGENT))?;
    let no_write_ok = after_refusal.sources == vec![ProfileScope::Global]
        && after_refusal.settings == profile_settings_for(ContextProfileName::LocalOnly, None)?;

    let project_settings = make_settings(true, false, true, false, 80);
    let project_record = orch.set_context_profile(
        ContextProfileDraft {
            scope: ProfileScope::Project,
            project_id: PROJECT,
            scope_id: PROJECT,
            profile: ContextProfileName::Custom,
            custom: Some(project_settings),
        },
        &clock,
        &empty,
    )?;
    let agent_settings = make_settings(true, false, false, false, 70);
    orch.set_context_profile(
        ContextProfileDraft {
            scope: ProfileScope::Agent,
            project_id: PROJECT,
            scope_id: AGENT,
            profile: ContextProfileName::Custom,
            custom: Some(agent_settings),
        },
        &clock,
        &empty,
    )?;
    let task_settings = make_settings(true, false, false, false, 60);
    orch.set_context_profile(
        ContextProfileDraft {
            scope: ProfileScope::Task,
            project_id: PROJECT,
            scope_id: TASK,
            profile: ContextProfileName::Custom,
            custom: Some(task_settings),
        },
        &clock,
        &empty,
    )?;
    let resolved = orch.resolve_context_profile(PROJECT, TASK, Some(AGENT))?;
    let profiles_ok = project_record.settings == project_settings
        && resolved.project_id == PROJECT
        && resolved.task_id == TASK
        && resolved.profile == ContextProfileName::Custom
        && resolved.settings == task_settings
        && resolved.sources
            == vec![
                ProfileScope::Global,
                ProfileScope::Project,
                ProfileScope::Agent,
                ProfileScope::Task,
            ]
        && !resolved.settings.allow_external_processing
        && !resolved.settings.selective_retrieval
        && !resolved.settings.semantic_compression
        && resolved.settings.max_pressure_percent == 60;

    let mut weak_custom = make_settings(true, true, true, true, 60);
    weak_custom.preserve_mandatory_context = false;
    let custom_invariant_refused = error_label(orch.set_context_profile(
        ContextProfileDraft {
            scope: ProfileScope::Project,
            project_id: PROJECT,
            scope_id: PROJECT,
            profile: ContextProfileName::Custom,
            custom: Some(weak_custom),
        },
        &clock,
        &empty,
    )) == "context_profile_weakening";
    let settings_refused = error_label(orch.set_context_profile(
        ContextProfileDraft {
            scope: ProfileScope::Project,
            project_id: PROJECT,
            scope_id: PROJECT,
            profile: ContextProfileName::Custom,
            custom: Some(make_settings(true, false, false, false, 0)),
        },
        &clock,
        &empty,
    )) == "context_profile_settings"
        && error_label(orch.set_context_profile(
            ContextProfileDraft {
                scope: ProfileScope::Task,
                project_id: PROJECT,
                scope_id: TASK,
                profile: ContextProfileName::Balanced,
                custom: Some(project_settings),
            },
            &clock,
            &empty,
        )) == "context_profile_settings";
    let scope_refused = error_label(orch.set_context_profile(
        ContextProfileDraft {
            scope: ProfileScope::Project,
            project_id: PROJECT,
            scope_id: "other-project",
            profile: ContextProfileName::LocalOnly,
            custom: None,
        },
        &clock,
        &empty,
    )) == "context_profile_scope"
        && error_label(orch.set_context_profile(
            ContextProfileDraft {
                scope: ProfileScope::Global,
                project_id: "wrong-global",
                scope_id: "global",
                profile: ContextProfileName::LocalOnly,
                custom: None,
            },
            &clock,
            &empty,
        )) == "context_profile_scope";
    let task_refused = error_label(orch.set_context_profile(
        ContextProfileDraft {
            scope: ProfileScope::Task,
            project_id: PROJECT,
            scope_id: "missing-task",
            profile: ContextProfileName::LocalOnly,
            custom: None,
        },
        &clock,
        &empty,
    )) == "task_not_found";
    let identity_refused = error_label(orch.set_context_profile(
        ContextProfileDraft {
            scope: ProfileScope::Agent,
            project_id: PROJECT,
            scope_id: "bad id",
            profile: ContextProfileName::LocalOnly,
            custom: None,
        },
        &clock,
        &empty,
    )) == "context_identity";
    let redaction_refused = error_label(orch.set_context_profile(
        ContextProfileDraft {
            scope: ProfileScope::Project,
            project_id: CANARY,
            scope_id: CANARY,
            profile: ContextProfileName::LocalOnly,
            custom: None,
        },
        &clock,
        &redactor,
    )) == "context_profile_redaction"
        && !db_bytes_contain(&db_path, CANARY);

    let task_after = orch.database().get_task(PROJECT, TASK)?;
    let task_unchanged = task_before == task_after;
    let canary_absent = !serde_json::to_string(&resolved)?.contains(CANARY)
        && !serde_json::to_string(&project_record)?.contains(CANARY)
        && !db_bytes_contain(&db_path, CANARY);

    let mut out = serde_json::Map::new();
    out.insert(
        "contract_version".into(),
        json!(ORCHESTRATOR_CONTRACT_VERSION),
    );
    out.insert(
        "context_engine_contract_version".into(),
        json!(CONTEXT_ENGINE_CONTRACT_VERSION),
    );
    out.insert(
        "schema_version".into(),
        json!(impkeeper_core::DB_SCHEMA_VERSION),
    );
    out.insert("profile_count".into(), json!(CONTEXT_PROFILE_NAMES.len()));
    for (key, value) in [
        ("evaluation_ok", evaluation_ok),
        ("insufficient_benefit_ok", insufficient_benefit_ok),
        ("local_only_ok", local_only_ok),
        ("profile_blocked_ok", profile_blocked_ok),
        ("route_unauthorized_ok", route_unauthorized_ok),
        ("sensitivity_blocked_ok", sensitivity_blocked_ok),
        ("bounds_ok", bounds_ok),
        ("input_refused", input_refused),
        ("profile_names_ok", profile_names_ok),
        ("weakening_refused", weakening_refused),
        ("no_write_ok", no_write_ok),
        ("profiles_ok", profiles_ok),
        ("custom_invariant_refused", custom_invariant_refused),
        ("settings_refused", settings_refused),
        ("scope_refused", scope_refused),
        ("task_refused", task_refused),
        ("identity_refused", identity_refused),
        ("redaction_refused", redaction_refused),
        ("task_unchanged", task_unchanged),
        ("canary_absent", canary_absent),
    ] {
        out.insert(key.into(), json!(value));
    }
    Ok(Value::Object(out))
}

fn context_cache_inspector() -> Result<Value, Box<dyn std::error::Error>> {
    const TASK: &str = "cache-task";
    const CANARY: &str = "fixture-context-inspector-canary-wp07";

    let dir = tempfile::tempdir()?;
    let db_path = dir.path().join("context-cache-inspector.sqlite");
    let clock = FixedClock::new(NOW);
    let empty = Redactor::empty();
    let redactor = Redactor::new([CANARY])?;
    let mut orch = new_orchestrator(&db_path, &clock)?;
    orch.database_mut()
        .create_task(PROJECT, TASK, &clock, &empty)?;
    let task_before = orch.database().get_task(PROJECT, TASK)?;

    let section = |kind: ContextSectionKind, id: &str, content: &str| ContextSection {
        kind,
        section_id: id.to_string(),
        content: content.to_string(),
    };
    let sections = vec![
        section(ContextSectionKind::ToolResult, "tool-1", "tool result body"),
        section(ContextSectionKind::TaskState, "task-1", "task state body"),
        section(
            ContextSectionKind::ToolDefinition,
            "tool-def",
            "tool definition body",
        ),
        section(
            ContextSectionKind::RecentConversation,
            "conv-1",
            "recent conversation body",
        ),
        section(
            ContextSectionKind::ProjectRule,
            "rule-1",
            "project rule body",
        ),
        section(
            ContextSectionKind::Instructions,
            "instructions-1",
            "stable instructions body",
        ),
    ];
    let ordered = order_context_sections(&sections, true)?;
    let mut permuted = sections.clone();
    permuted.reverse();
    let ordered_permuted = order_context_sections(&permuted, true)?;
    let ordered_automatic = order_context_sections(&permuted, false)?;
    let ordered_kinds: Vec<ContextSectionKind> = ordered
        .order
        .iter()
        .map(|entry| entry.kind)
        .collect::<Vec<_>>();
    let ordering_ok = ordered == ordered_permuted
        && ordered_kinds == CONTEXT_SECTION_KINDS
        && ordered.serialized == ordered_automatic.serialized
        && ordered.stable_prefix_bytes > 0
        && ordered.stable_prefix_bytes < ordered.serialized.len()
        && ordered.order[..2]
            .iter()
            .all(|entry| entry.in_stable_prefix)
        && ordered.order[2..]
            .iter()
            .all(|entry| !entry.in_stable_prefix)
        && ordered.cache_control.as_str() == "explicit_prefix"
        && ordered_automatic.cache_control.as_str() == "automatic_prefix";
    let duplicate_sections = vec![
        section(ContextSectionKind::Instructions, "same", "one"),
        section(ContextSectionKind::ToolDefinition, "same", "two"),
    ];
    let section_bounds_refused = order_context_sections(&duplicate_sections, true)
        .err()
        .map(|error| error.label().to_string())
        .as_deref()
        == Some("context_section_input")
        && order_context_sections(
            &[section(ContextSectionKind::Instructions, "one", "")],
            true,
        )
        .err()
        .map(|error| error.label().to_string())
        .as_deref()
            == Some("context_section_input");
    let prefix_digest = context_stable_prefix_sha256(&ordered)?;
    let digest = |seed: char| std::iter::repeat_n(seed, 64).collect::<String>();
    let reuse_base = CacheReuseInput {
        cached_prefix_sha256: digest('a'),
        current_prefix_sha256: digest('a'),
        cached_instructions_sha256: digest('b'),
        current_instructions_sha256: digest('b'),
        cached_rules_sha256: digest('c'),
        current_rules_sha256: digest('c'),
        cached_permissions_sha256: digest('d'),
        current_permissions_sha256: digest('d'),
    };
    let mut reuse_changed = reuse_base.clone();
    reuse_changed.current_permissions_sha256 = digest('e');
    reuse_changed.current_rules_sha256 = digest('e');
    reuse_changed.current_instructions_sha256 = digest('e');
    let instructions_label = check_cache_reuse(&reuse_changed)?.label;
    reuse_changed.current_instructions_sha256 = digest('b');
    let rules_label = check_cache_reuse(&reuse_changed)?.label;
    reuse_changed.current_rules_sha256 = digest('c');
    let permissions_label = check_cache_reuse(&reuse_changed)?.label;
    reuse_changed.current_permissions_sha256 = digest('d');
    reuse_changed.current_prefix_sha256 = digest('f');
    let prefix_label = check_cache_reuse(&reuse_changed)?.label;
    let reuse_ok = prefix_digest.len() == 64
        && check_cache_reuse(&reuse_base)?.label == "cache_reuse_allowed"
        && instructions_label == "cache_instructions_changed"
        && rules_label == "cache_rules_changed"
        && permissions_label == "cache_permissions_changed"
        && prefix_label == "cache_prefix_changed";

    let reported_measurement = CacheMeasurementInput {
        reported: Some(ProviderCacheReport {
            cache_read_tokens: 60,
            cache_write_tokens: 20,
            uncached_input_tokens: 20,
        }),
        estimated_input_tokens: None,
    };
    let estimated_measurement = CacheMeasurementInput {
        reported: None,
        estimated_input_tokens: Some(400),
    };
    let reported_observation = orch.record_cache_observation(
        CacheObservationDraft {
            project_id: PROJECT,
            task_id: TASK,
            actor: "owner",
            prefix_sha256: &prefix_digest,
            measurement: reported_measurement,
        },
        &clock,
        &empty,
    )?;
    let estimated_observation = orch.record_cache_observation(
        CacheObservationDraft {
            project_id: PROJECT,
            task_id: TASK,
            actor: "owner",
            prefix_sha256: &prefix_digest,
            measurement: estimated_measurement,
        },
        &clock,
        &empty,
    )?;
    let observation_ok = reported_observation.label.as_str() == "provider_reported"
        && reported_observation.cache_hit_rate_percent == Some(60)
        && reported_observation.cache_read_tokens == Some(60)
        && reported_observation.cache_write_tokens == Some(20)
        && reported_observation.uncached_input_tokens == Some(20)
        && reported_observation.estimated_input_tokens.is_none()
        && estimated_observation.label.as_str() == "estimated"
        && estimated_observation.cache_read_tokens.is_none()
        && estimated_observation.cache_hit_rate_percent.is_none()
        && estimated_observation.estimated_input_tokens == Some(400);
    let measurement_ok = impkeeper_context::measure_cache_usage(&CacheMeasurementInput {
        reported: None,
        estimated_input_tokens: Some(400),
    })?
    .label
    .as_str()
        == "estimated"
        && impkeeper_context::measure_cache_usage(&CacheMeasurementInput {
            reported: Some(ProviderCacheReport {
                cache_read_tokens: 0,
                cache_write_tokens: 0,
                uncached_input_tokens: 0,
            }),
            estimated_input_tokens: None,
        })
        .err()
        .map(|error| error.label().to_string())
        .as_deref()
            == Some("context_cache_input")
        && impkeeper_context::measure_cache_usage(&CacheMeasurementInput {
            reported: Some(ProviderCacheReport {
                cache_read_tokens: 1,
                cache_write_tokens: 1,
                uncached_input_tokens: 1,
            }),
            estimated_input_tokens: Some(3),
        })
        .err()
        .map(|error| error.label().to_string())
        .as_deref()
            == Some("context_cache_input");
    let canary_draft = CacheObservationDraft {
        project_id: PROJECT,
        task_id: TASK,
        actor: CANARY,
        prefix_sha256: &prefix_digest,
        measurement: reported_measurement,
    };
    let canary_refused =
        error_label(orch.record_cache_observation(canary_draft, &clock, &redactor))
            == "context_cache_redaction";
    let bad_digest_draft = CacheObservationDraft {
        project_id: PROJECT,
        task_id: TASK,
        actor: "owner",
        prefix_sha256: "not-hex",
        measurement: reported_measurement,
    };
    let digest_refused =
        error_label(orch.record_cache_observation(bad_digest_draft, &clock, &empty))
            == "context_cache_input";

    orch.set_context_profile(
        ContextProfileDraft {
            scope: ProfileScope::Project,
            project_id: PROJECT,
            scope_id: PROJECT,
            profile: ContextProfileName::Coding,
            custom: None,
        },
        &clock,
        &empty,
    )?;
    let artifact_content = "INFO fixture tool output line retained for diagnostics\n";
    orch.retain_context_artifact(
        ContextArtifactDraft {
            project_id: PROJECT,
            task_id: TASK,
            artifact_id: "artifact-1",
            category: FilterCategory::Logs,
            representation: "text",
            content: artifact_content,
            expires_at: NOW + 1_000,
        },
        &clock,
        &empty,
    )?;
    let manual = orch.rotate_context(
        impkeeper_orchestrator::RotationDraft {
            project_id: PROJECT,
            task_id: TASK,
            reason: RotationReason::Manual,
            actor: "owner",
            note: Some("manual rotation requested"),
            resource: RotationResource {
                tokens_before: 1_000,
                tokens_after: 400,
            },
        },
        &clock,
        &empty,
    )?;
    for _ in 0..2 {
        orch.request_semantic_compression(
            CompressionRequestDraft {
                project_id: PROJECT,
                task_id: TASK,
                resource: RotationResource {
                    tokens_before: 500,
                    tokens_after: 300,
                },
            },
            &clock,
            &empty,
        )?;
    }
    let inspector_sections = vec![
        InspectorSectionDraft {
            kind: InspectorSectionKind::Rules,
            name: "rules-1",
            detail: "active project rules summary",
            token_estimate: Some(100),
        },
        InspectorSectionDraft {
            kind: InspectorSectionKind::Skills,
            name: "skills-1",
            detail: "loaded skills summary",
            token_estimate: Some(50),
        },
        InspectorSectionDraft {
            kind: InspectorSectionKind::Tools,
            name: "tools-1",
            detail: "authorized tool definitions summary",
            token_estimate: Some(200),
        },
        InspectorSectionDraft {
            kind: InspectorSectionKind::Deduplication,
            name: "dedup-1",
            detail: "duplicate lines folded",
            token_estimate: Some(10),
        },
        InspectorSectionDraft {
            kind: InspectorSectionKind::Retrieval,
            name: "retrieval-1",
            detail: "retrieved indexed section",
            token_estimate: Some(20),
        },
        InspectorSectionDraft {
            kind: InspectorSectionKind::Compression,
            name: "compression-1",
            detail: "deterministic compression pass",
            token_estimate: Some(30),
        },
        InspectorSectionDraft {
            kind: InspectorSectionKind::Usage,
            name: "usage-1",
            detail: "usage estimate versus provider report",
            token_estimate: Some(40),
        },
        InspectorSectionDraft {
            kind: InspectorSectionKind::Cache,
            name: "cache-1",
            detail: "prefix cache observations",
            token_estimate: Some(60),
        },
        InspectorSectionDraft {
            kind: InspectorSectionKind::Savings,
            name: "savings-1",
            detail: "fixture estimate of deducted tokens",
            token_estimate: Some(70),
        },
        InspectorSectionDraft {
            kind: InspectorSectionKind::Rotation,
            name: "rotation-1",
            detail: "manual rotation visible",
            token_estimate: Some(15),
        },
    ];
    let events_before = match orch.database().replay(PROJECT, TASK, None)? {
        ReplayOutcome::Events(page) => page.events.len(),
        ReplayOutcome::ResyncRequired { .. } => return Err("unexpected resync".into()),
    };
    let inspector = orch.context_inspector(
        ContextInspectorDraft {
            project_id: PROJECT,
            task_id: TASK,
            sections: &inspector_sections,
        },
        &empty,
    )?;
    let mut reversed_sections = inspector_sections.clone();
    reversed_sections.reverse();
    let inspector_reversed = orch.context_inspector(
        ContextInspectorDraft {
            project_id: PROJECT,
            task_id: TASK,
            sections: &reversed_sections,
        },
        &empty,
    )?;
    let artifact_tokens = (artifact_content.len() as u64).div_ceil(4);
    let composition_layers: Vec<(String, u64)> = inspector
        .composition
        .iter()
        .map(|entry| (entry.layer.clone(), entry.token_estimate))
        .collect::<Vec<_>>();
    let expected_layers = vec![
        ("rules".to_string(), 100),
        ("skills".to_string(), 50),
        ("tools".to_string(), 200),
        ("deduplication".to_string(), 10),
        ("retrieval".to_string(), 20),
        ("compression".to_string(), 30),
        ("usage".to_string(), 40),
        ("cache".to_string(), 60),
        ("savings".to_string(), 70),
        ("rotation".to_string(), 15),
        ("retained_artifacts".to_string(), artifact_tokens),
    ];
    let serialized_inspector = serde_json::to_string(&inspector)?;
    let value = serde_json::to_value(&inspector)?;
    let keys: Vec<&str> = value
        .as_object()
        .map(|object| object.keys().map(String::as_str).collect())
        .unwrap_or_default();
    let forbidden_keys_absent = [
        "hidden_reasoning",
        "chain_of_thought",
        "reasoning_handle",
        "provider_session_id",
        "cache_key",
        "internal_prompt",
    ]
    .iter()
    .all(|forbidden| !serialized_inspector.contains(forbidden));
    let inspector_ok = inspector == inspector_reversed
        && composition_layers == expected_layers
        && inspector
            .composition
            .iter()
            .all(|entry| entry.label == "estimate")
        && inspector.sections.len() == 10
        && inspector
            .sections
            .iter()
            .map(|section| section.kind)
            .collect::<Vec<_>>()
            == impkeeper_context::INSPECTOR_SECTION_KINDS
        && inspector
            .sections
            .iter()
            .all(|section| section.label == "estimate")
        && inspector.profile == ContextProfileName::Coding
        && inspector.compression_requests_used == 2
        && inspector.rotation_reasons.len() == 1
        && inspector.rotation_reasons[0].reason == RotationReason::Manual
        && inspector.rotation_reasons[0].actor == "owner"
        && inspector.rotation_reasons[0].tokens_before == 1_000
        && inspector.rotation_reasons[0].tokens_after == 400
        && inspector.usage.estimated_input_tokens == Some(595 + artifact_tokens)
        && inspector.usage.estimate_label == "estimate"
        && inspector.usage.provider_reported_input_tokens == Some(100)
        && inspector.usage.provider_reported_count == 1
        && inspector.usage.report_label == "provider_reported"
        && inspector.cache.observation_count == 2
        && inspector.cache.provider_reported_count == 1
        && inspector.cache.estimated_count == 1
        && inspector.cache.cache_read_tokens == Some(60)
        && inspector.cache.cache_hit_rate_percent == Some(60)
        && inspector.estimated_savings.estimated_tokens_saved == Some(70)
        && inspector.estimated_savings.label == "fixture_estimate"
        && inspector.estimated_savings.fixture_only
        && !inspector.estimated_savings.production_savings_claim
        && inspector.manual_rotation_supported
        && inspector.contract_version == CONTEXT_ENGINE_CONTRACT_VERSION
        && keys.len() == 13
        && forbidden_keys_absent;
    let manual_rotation_ok = manual.rotation_seq == 1 && manual.reason == RotationReason::Manual;

    let bad_section = [InspectorSectionDraft {
        kind: InspectorSectionKind::Rules,
        name: "bad name",
        detail: "detail",
        token_estimate: Some(1),
    }];
    let bad_section_refused = error_label(orch.context_inspector(
        ContextInspectorDraft {
            project_id: PROJECT,
            task_id: TASK,
            sections: &bad_section,
        },
        &empty,
    )) == "context_inspector_input";
    let canary_section = [InspectorSectionDraft {
        kind: InspectorSectionKind::Rules,
        name: "rules-canary",
        detail: CANARY,
        token_estimate: Some(1),
    }];
    let canary_inspector_refused = error_label(orch.context_inspector(
        ContextInspectorDraft {
            project_id: PROJECT,
            task_id: TASK,
            sections: &canary_section,
        },
        &redactor,
    )) == "context_inspector_redaction";
    let cross_project_refused = error_label(orch.context_inspector(
        ContextInspectorDraft {
            project_id: "other-project",
            task_id: TASK,
            sections: &[],
        },
        &empty,
    )) == "project_mismatch";
    let events_after = match orch.database().replay(PROJECT, TASK, None)? {
        ReplayOutcome::Events(page) => page.events.len(),
        ReplayOutcome::ResyncRequired { .. } => return Err("unexpected resync".into()),
    };
    let observations_after = orch.list_cache_observations(PROJECT, TASK)?.len();
    let inspector_refused =
        bad_section_refused && canary_inspector_refused && cross_project_refused && digest_refused;
    let task_after = orch.database().get_task(PROJECT, TASK)?;
    let task_unchanged = task_before == task_after;
    let read_only_ok = events_before == events_after && observations_after == 2;
    let canary_absent = canary_refused
        && !serde_json::to_string(&inspector)?.contains(CANARY)
        && !db_bytes_contain(&db_path, CANARY);

    let mut out = serde_json::Map::new();
    out.insert(
        "contract_version".into(),
        json!(ORCHESTRATOR_CONTRACT_VERSION),
    );
    out.insert(
        "context_engine_contract_version".into(),
        json!(CONTEXT_ENGINE_CONTRACT_VERSION),
    );
    out.insert(
        "schema_version".into(),
        json!(impkeeper_core::DB_SCHEMA_VERSION),
    );
    out.insert("section_count".into(), json!(CONTEXT_SECTION_KINDS.len()));
    out.insert("observation_count".into(), json!(2));
    for (key, value) in [
        ("ordering_ok", ordering_ok),
        ("section_bounds_refused", section_bounds_refused),
        ("reuse_ok", reuse_ok),
        ("measurement_ok", measurement_ok),
        ("observation_ok", observation_ok),
        (
            "redaction_refused",
            canary_refused && canary_inspector_refused,
        ),
        ("inspector_ok", inspector_ok),
        ("inspector_refused", inspector_refused),
        ("manual_rotation_ok", manual_rotation_ok),
        ("read_only_ok", read_only_ok),
        ("task_unchanged", task_unchanged),
        ("canary_absent", canary_absent),
    ] {
        out.insert(key.into(), json!(value));
    }
    Ok(Value::Object(out))
}

fn context_benchmark() -> Result<Value, Box<dyn std::error::Error>> {
    let first = run_five_configuration_benchmark()?;
    let second = run_five_configuration_benchmark()?;
    let deterministic_ok = first == second;
    let expected_names: Vec<&str> = BENCHMARK_CONFIGURATION_ORDER
        .iter()
        .map(|configuration| configuration.as_str())
        .collect();
    let configuration_names: Vec<&str> = first
        .configurations
        .iter()
        .map(|aggregate| aggregate.configuration.as_str())
        .collect();
    let rows = &first.rows;
    let expected_workloads: Vec<BenchmarkWorkload> = BENCHMARK_WORKLOAD_ORDER.to_vec();
    let configurations_ok = configuration_names == expected_names
        && first.rows.len() == BENCHMARK_ROW_COUNT
        && first.configuration_count == BENCHMARK_CONFIGURATION_COUNT
        && first.fixture_count == BENCHMARK_FIXTURE_COUNT
        && first
            .configurations
            .iter()
            .all(|aggregate| aggregate.fixture_count == BENCHMARK_FIXTURE_COUNT)
        && BENCHMARK_CONFIGURATION_ORDER
            .into_iter()
            .all(|configuration| {
                let block: Vec<&impkeeper_context::ContextBenchmarkRow> = rows
                    .iter()
                    .filter(|row| row.configuration == configuration)
                    .collect();
                block.len() == BENCHMARK_FIXTURE_COUNT
                    && block.iter().map(|row| row.workload).collect::<Vec<_>>()
                        == expected_workloads
            });
    let labels_ok = rows.iter().all(|row| {
        row.fixture_only
            && !row.production_savings_claim
            && row.label == "fixture_estimate"
            && row.validated_completion.is_none()
            && row.validated_quality.is_none()
            && row.validated_completion_label == "not_measured"
            && row.validated_quality_label == "not_measured"
            && row.quality_label == "fixture_estimate"
            && row.token_label == "estimated"
            && row.resource_label == "fixture_estimate"
            && row.inference_cost_label == "fixture_estimate"
            && row.cache_usage.label == impkeeper_context::CacheMeasurementLabel::Estimated
            && row.cache_usage.cache_read_tokens.is_none()
            && row.cache_usage.cache_write_tokens.is_none()
            && row.cache_usage.uncached_input_tokens.is_none()
            && row.cache_usage.cache_hit_rate_percent.is_none()
            && row.external_requests_issued == 0
    }) && first.configurations.iter().all(|aggregate| {
        aggregate.fixture_only
            && !aggregate.production_savings_claim
            && aggregate.label == "fixture_estimate"
            && aggregate.validated_completion.is_none()
            && aggregate.validated_quality.is_none()
            && aggregate.tokens_per_validated_success.is_none()
            && aggregate.resources_per_validated_success.is_none()
            && !aggregate.savings_claim_allowed
            && aggregate.external_requests_issued == 0
            && aggregate.cache_usage.label == impkeeper_context::CacheMeasurementLabel::Estimated
            && aggregate.cache_usage.cache_read_tokens.is_none()
            && aggregate.cache_usage.cache_write_tokens.is_none()
            && aggregate.cache_usage.uncached_input_tokens.is_none()
            && aggregate.cache_usage.cache_hit_rate_percent.is_none()
            && aggregate.cache_usage.estimated_input_tokens
                == Some(aggregate.total_output_tokens_estimated)
    });
    let baseline = &first.configurations[0];
    let deterministic = &first.configurations[1];
    let retrieval = &first.configurations[2];
    let semantic = &first.configurations[3];
    let adaptive = &first.configurations[4];
    let evidence_ok = baseline.recovery_success_count == BENCHMARK_FIXTURE_COUNT
        && baseline.total_lost_information == 0
        && baseline.fixture_quality_percent == 100
        && baseline.total_compression_requests == 0
        && baseline.total_rotation_count == 0
        && rows
            .iter()
            .filter(|row| row.configuration == BenchmarkConfiguration::Unoptimized)
            .all(|row| row.recovery_success && row.lost_information_count == 0);
    let filtering_ok = deterministic.total_output_tokens_estimated
        < baseline.total_output_tokens_estimated
        && deterministic.total_tokens_estimated < baseline.total_tokens_estimated
        && deterministic.token_reduction_percent_vs_unoptimized > 0;
    let retrieval_ok = retrieval.total_output_tokens_estimated
        < deterministic.total_output_tokens_estimated
        && retrieval.total_tokens_estimated < deterministic.total_tokens_estimated
        && retrieval.total_repeated_operations < deterministic.total_repeated_operations;
    let semantic_row = rows
        .iter()
        .find(|row| {
            row.configuration == BenchmarkConfiguration::FilteringPlusSemanticCompression
                && row.workload == BenchmarkWorkload::LongCodingSessions
        })
        .ok_or("missing semantic rotation row")?;
    let rotation_frequency_percent = (semantic.total_rotation_count * 100)
        .checked_div(semantic.total_compression_requests)
        .unwrap_or(0) as u8;
    let compression_ok = semantic.total_output_tokens_estimated
        < deterministic.total_output_tokens_estimated
        && semantic.total_compression_requests > 0
        && semantic.total_compression_work > 0
        && semantic.total_compression_tokens_estimated > 0
        && semantic.total_rotation_count > 0
        && semantic.rotation_frequency_percent == rotation_frequency_percent
        && semantic_row.compression_requests == 4
        && semantic_row.compression_work_count == 3
        && semantic_row.rotation_count == 1
        && semantic_row.rotation_frequency_percent == 25
        && adaptive.total_compression_requests > 0
        && adaptive.total_rotation_count > 0;
    let adaptive_ok = rows
        .iter()
        .filter(|row| row.configuration == BenchmarkConfiguration::FullAdaptive)
        .all(|row| {
            row.adaptive_profile.is_some()
                && row.profile_max_pressure_percent.is_some()
                && row.pressure_percent.is_some()
                && row.pressure_stage.is_some()
                && row.cache_control.is_some()
                && row.stable_prefix_tokens_estimated.is_some()
        })
        && !rows
            .iter()
            .filter(|row| row.configuration != BenchmarkConfiguration::FullAdaptive)
            .any(|row| {
                row.adaptive_profile.is_some()
                    || row.profile_max_pressure_percent.is_some()
                    || row.cache_control.is_some()
            })
        && adaptive.total_output_tokens_estimated <= retrieval.total_output_tokens_estimated
        && adaptive.total_output_tokens_estimated <= semantic.total_output_tokens_estimated;
    let cross_adaptive = rows
        .iter()
        .find(|row| {
            row.configuration == BenchmarkConfiguration::FullAdaptive
                && row.workload == BenchmarkWorkload::CrossProjectProbes
        })
        .ok_or("missing adaptive cross-project row")?;
    let local_only_ok = cross_adaptive.adaptive_profile.as_deref() == Some("local_only")
        && rows.iter().all(|row| row.external_requests_issued == 0)
        && first
            .configurations
            .iter()
            .all(|aggregate| aggregate.external_requests_issued == 0);
    let cross_retrieval = rows
        .iter()
        .find(|row| {
            row.configuration == BenchmarkConfiguration::FilteringPlusRetrieval
                && row.workload == BenchmarkWorkload::CrossProjectProbes
        })
        .ok_or("missing retrieval cross-project row")?;
    let lost_information_ok = !cross_retrieval.recovery_success
        && cross_retrieval.lost_information_count > 0
        && cross_retrieval.retrieval_omitted_sections > 0
        && cross_retrieval.fixture_quality_percent < 100;
    let token_only_claim = evaluate_savings_claim(&SavingsClaimInput {
        configuration: BenchmarkConfiguration::FullAdaptive,
        baseline_configuration: BenchmarkConfiguration::Unoptimized,
        token_reduction_percent: 60,
        validated_completion: None,
        validated_quality: None,
        baseline_validated_quality: None,
        tokens_per_validated_success: None,
        baseline_tokens_per_validated_success: None,
    })?;
    let resources_missing_claim = evaluate_savings_claim(&SavingsClaimInput {
        configuration: BenchmarkConfiguration::FullAdaptive,
        baseline_configuration: BenchmarkConfiguration::Unoptimized,
        token_reduction_percent: 60,
        validated_completion: Some(true),
        validated_quality: Some(100),
        baseline_validated_quality: Some(100),
        tokens_per_validated_success: None,
        baseline_tokens_per_validated_success: None,
    })?;
    let savings_refused = !token_only_claim.allowed
        && token_only_claim.label == "savings_claim_validated_completion_missing"
        && !resources_missing_claim.allowed
        && resources_missing_claim.label == "savings_claim_resources_missing"
        && first.configurations.iter().all(|aggregate| {
            !aggregate.savings_claim_allowed
                && aggregate.savings_claim_label == "savings_claim_validated_completion_missing"
        });
    let invalid_resource_refused = validate_benchmark_resource_input(&BenchmarkResourceInput {
        local_cpu_ms: 0,
        local_memory_bytes: 1,
        duration_ms: 1,
        inference_cost_micros: 0,
    })
    .err()
    .map(|error| error.label().to_string())
    .as_deref()
        == Some("context_benchmark_input");
    let mut bad_fixture = benchmark_fixture_suite()?.remove(0);
    bad_fixture.filter_max_bytes = 1;
    let invalid_fixture_refused = validate_benchmark_fixture(&bad_fixture)
        .err()
        .map(|error| error.label().to_string())
        .as_deref()
        == Some("context_benchmark_input");
    let input_refused = invalid_resource_refused && invalid_fixture_refused;
    let serialized = serde_json::to_string(&first)?;
    let canary_in_fixture = benchmark_fixture_suite()?
        .iter()
        .any(|fixture| fixture.input.contains(BENCHMARK_CANARY));
    let canary_absent = canary_in_fixture && !serialized.contains(BENCHMARK_CANARY);

    let mut out = serde_json::Map::new();
    out.insert(
        "contract_version".into(),
        json!(ORCHESTRATOR_CONTRACT_VERSION),
    );
    out.insert(
        "context_engine_contract_version".into(),
        json!(CONTEXT_ENGINE_CONTRACT_VERSION),
    );
    out.insert(
        "schema_version".into(),
        json!(impkeeper_core::DB_SCHEMA_VERSION),
    );
    out.insert("fixture_count".into(), json!(BENCHMARK_FIXTURE_COUNT));
    out.insert(
        "configuration_count".into(),
        json!(BENCHMARK_CONFIGURATION_COUNT),
    );
    out.insert("row_count".into(), json!(BENCHMARK_ROW_COUNT));
    for (key, value) in [
        ("deterministic_ok", deterministic_ok),
        ("configurations_ok", configurations_ok),
        ("labels_ok", labels_ok),
        ("evidence_ok", evidence_ok),
        ("filtering_ok", filtering_ok),
        ("retrieval_ok", retrieval_ok),
        ("compression_ok", compression_ok),
        ("adaptive_ok", adaptive_ok),
        ("local_only_ok", local_only_ok),
        ("lost_information_ok", lost_information_ok),
        ("savings_refused", savings_refused),
        ("input_refused", input_refused),
        ("canary_absent", canary_absent),
    ] {
        out.insert(key.into(), json!(value));
    }
    Ok(Value::Object(out))
}

fn knowledge_draft<'a>(
    project_id: &'a str,
    knowledge_id: &'a str,
    layer: KnowledgeLayer,
    scope_id: &'a str,
    title: &'a str,
    content: &'a str,
) -> KnowledgeRecordDraft<'a> {
    KnowledgeRecordDraft {
        project_id,
        knowledge_id,
        layer,
        scope_id,
        origin: KnowledgeOrigin::Explicit,
        memory_kind: impkeeper_knowledge::MemoryKind::Fact,
        title,
        content,
        verification: VerificationStatus::Verified,
        confidence_percent: 90,
        sensitivity: Sensitivity::Internal,
        retention: RetentionClass::Project,
        sources: vec![KnowledgeSource {
            path: "src/lib.rs".to_string(),
            revision: "a1".to_string(),
        }],
        user_authored: true,
        expires_at: None,
        authorized_change: false,
    }
}

fn knowledge_search_request(
    project_id: &str,
    query: &str,
    kinds: Vec<RetrievalKind>,
) -> SearchRequest {
    SearchRequest {
        scope: SearchScope {
            project_id: project_id.to_string(),
            task_id: None,
            phase: None,
            language: None,
            role: None,
        },
        query: query.to_string(),
        kinds,
        max_results: 16,
        token_budget: 8_192,
        metadata: MetadataFilter::default(),
        recent_change_paths: vec![],
        semantic_enabled: false,
        include_global_memory: false,
        authorized_sensitive: false,
        now_unix_seconds: NOW,
    }
}

fn knowledge_index() -> Result<Value, Box<dyn std::error::Error>> {
    const ALPHA: &str = "project-alpha";
    const BETA: &str = "project-beta";
    const CANARY: &str = "fixture-knowledge-canary-wp08";
    const TASK: &str = "knowledge-task";
    const ALPHA_SOURCE: &str = include_str!("../../../fixtures/knowledge/project_alpha.json");
    const BETA_SOURCE: &str = include_str!("../../../fixtures/knowledge/project_beta.json");
    const ALPHA_NEXT_SOURCE: &str =
        include_str!("../../../fixtures/knowledge/project_alpha_next.json");

    let dir = tempfile::tempdir()?;
    let db_path = dir.path().join("knowledge-index.sqlite");
    let clock = FixedClock::new(NOW);
    let empty = Redactor::empty();
    let redactor = Redactor::new([CANARY])?;
    let mut orch = new_orchestrator(&db_path, &clock)?;
    orch.database_mut()
        .create_task(ALPHA, TASK, &clock, &empty)?;
    let task_before = orch.database().get_task(ALPHA, TASK)?;
    let alpha = parse_project_snapshot(ALPHA_SOURCE)?;
    let beta = parse_project_snapshot(BETA_SOURCE)?;
    let mut next = parse_project_snapshot(ALPHA_NEXT_SOURCE)?;
    next.branch = "main".to_string();

    let outcome = orch.index_project_snapshot(&alpha, &clock, &redactor)?;
    let exclusions = orch.database().list_knowledge_exclusions(ALPHA)?;
    let expected_exclusions = [
        ("secrets/credentials.txt", "sensitive"),
        (".env", "sensitive"),
        ("target/cache-entry.txt", "cache"),
        ("node_modules/pkg/index.js", "dependency"),
        ("src/schema.generated.rs", "generated"),
        ("docs/drafts/plan.md", "explicit"),
    ];
    let exclusions_ok = exclusions.len() == expected_exclusions.len()
        && expected_exclusions.iter().all(|(path, reason)| {
            exclusions
                .iter()
                .any(|exclusion| exclusion.path == *path && exclusion.reason.as_str() == *reason)
        });
    let index_ok = outcome.file_count == 10
        && outcome.symbol_count > 0
        && outcome.entry_count == outcome.file_count + outcome.symbol_count
        && outcome.exclusion_count == expected_exclusions.len()
        && outcome.replaced_stale == 0
        && outcome.unchanged_count == 0
        && exclusions_ok
        && outcome
            .invalidation
            .iter()
            .all(|record| record.reason == InvalidationReason::Created);

    let mut leak = alpha.clone();
    leak.files.push(ProjectFile {
        path: "src/leak.rs".to_string(),
        language: "rust".to_string(),
        content: format!("pub const LEAK: &str = \"{CANARY}\";"),
        revision: "leak-1".to_string(),
    });
    let leak_refused =
        error_label(orch.index_project_snapshot(&leak, &clock, &redactor)) == "knowledge_redaction";
    let mut canary_draft = knowledge_draft(
        ALPHA,
        "record-canary",
        KnowledgeLayer::ProjectKnowledge,
        "project:project-alpha",
        "Canary note",
        "",
    );
    let canary_content = format!("sensitive note {CANARY} ends");
    canary_draft.content = &canary_content;
    let redacted_record = orch.save_knowledge_record(&canary_draft, &clock, &redactor)?;
    let redaction_ok = leak_refused
        && redacted_record.content.contains("[REDACTED]")
        && !redacted_record.content.contains(CANARY)
        && !db_bytes_contain(&db_path, CANARY);

    let all_kinds = vec![
        RetrievalKind::Exact,
        RetrievalKind::FullText,
        RetrievalKind::Symbol,
        RetrievalKind::Dependency,
        RetrievalKind::Metadata,
        RetrievalKind::RecentChange,
        RetrievalKind::Artifact,
        RetrievalKind::Decision,
    ];
    let query = knowledge_search_request(ALPHA, "resolve_report", all_kinds.clone());
    let first = orch.search_project_knowledge(&query, &[])?;
    let second = orch.search_project_knowledge(&query, &[])?;
    let lib_symbol = first.hits.iter().find(|hit| {
        hit.symbol.as_deref() == Some("resolve_report")
            && hit.citation.starts_with("src/lib.rs:")
            && hit
                .signature
                .as_deref()
                .is_some_and(|signature| signature.contains("pub fn resolve_report"))
            && hit.matched_kinds.contains(&RetrievalKind::Symbol)
    });
    let old_lib_hash = first
        .hits
        .iter()
        .find(|hit| hit.path.as_deref() == Some("src/lib.rs") && hit.entry_id.is_some())
        .and_then(|hit| hit.content_sha256.clone());
    let dependency = orch.search_project_knowledge(
        &knowledge_search_request(ALPHA, "crate::lib", vec![RetrievalKind::Dependency]),
        &[],
    )?;
    let search_ok = first == second
        && !first.hits.is_empty()
        && first.hits.iter().all(|hit| hit.project_id == ALPHA)
        && first.label == "fixture_estimate"
        && first.external_requests_issued == 0
        && first.estimated_tokens > 0
        && old_lib_hash.is_some();
    let symbol_ok = lib_symbol.is_some() && !dependency.hits.is_empty();
    let decisions_before = orch.list_knowledge_records(ALPHA, 64)?;
    let search_unchanged = orch.list_knowledge_records(ALPHA, 64)? == decisions_before;

    let decision_draft = knowledge_draft(
        ALPHA,
        "decision-alpha",
        KnowledgeLayer::ProjectKnowledge,
        "project:project-alpha",
        "Decision: alpha marker",
        "alpha-only-marker stays in project alpha",
    );
    orch.save_knowledge_record(&decision_draft, &clock, &redactor)?;
    let beta_probe = orch.search_project_knowledge(
        &knowledge_search_request(
            BETA,
            "alpha-only-marker",
            vec![RetrievalKind::Decision, RetrievalKind::FullText],
        ),
        &[],
    )?;
    let beta_canary_probe = orch.search_project_knowledge(
        &knowledge_search_request(
            BETA,
            CANARY,
            vec![RetrievalKind::FullText, RetrievalKind::Semantic],
        ),
        &[],
    )?;
    let mut invalid_scope = knowledge_search_request(BETA, "beta", vec![RetrievalKind::FullText]);
    invalid_scope.scope.project_id = String::new();
    let scope_refused =
        error_label(orch.search_project_knowledge(&invalid_scope, &[])) == "knowledge_identity";
    let beta_canary_serialized = serde_json::to_string(&beta_canary_probe)?.contains(CANARY);
    let beta_outcome = orch.index_project_snapshot(&beta, &clock, &redactor)?;
    let beta_search = orch.search_project_knowledge(
        &knowledge_search_request(BETA, "beta guide", all_kinds.clone()),
        &[],
    )?;
    let alpha_beta_probe = orch.search_project_knowledge(
        &knowledge_search_request(ALPHA, "beta entry", all_kinds.clone()),
        &[],
    )?;
    let isolation_ok = beta_outcome.file_count > 0
        && beta_probe.hits.is_empty()
        && beta_canary_probe.hits.is_empty()
        && !beta_canary_serialized
        && scope_refused
        && !beta_search.hits.is_empty()
        && beta_search.hits.iter().all(|hit| hit.project_id == BETA)
        && alpha_beta_probe
            .hits
            .iter()
            .all(|hit| hit.project_id == ALPHA)
        && !db_bytes_contain(&db_path, CANARY);

    let mut global_draft = knowledge_draft(
        "global",
        "global-1",
        KnowledgeLayer::GlobalMemory,
        "global",
        "Preference: global report style",
        "Prefer fixture report style globally",
    );
    global_draft.retention = RetentionClass::Persistent;
    global_draft.sources = vec![];
    orch.save_knowledge_record(&global_draft, &clock, &redactor)?;
    let task_record = knowledge_draft(
        ALPHA,
        "task-state-1",
        KnowledgeLayer::RetainedTaskState,
        TASK,
        "Task state: report recovery",
        "Retained report recovery state",
    );
    orch.save_knowledge_record(&task_record, &clock, &redactor)?;
    let mut session_draft = knowledge_draft(
        ALPHA,
        "session-note-1",
        KnowledgeLayer::TemporarySessionContext,
        TASK,
        "Session: report note",
        "Temporary session report note",
    );
    session_draft.retention = RetentionClass::Session;
    orch.save_knowledge_record(&session_draft, &clock, &redactor)?;
    let agent_draft = knowledge_draft(
        ALPHA,
        "agent-note-1",
        KnowledgeLayer::AgentAssignmentContext,
        "agent-1",
        "Agent: report assignment",
        "Agent assignment report note",
    );
    orch.save_knowledge_record(&agent_draft, &clock, &redactor)?;
    let artifact = knowledge_draft(
        ALPHA,
        "artifact-1",
        KnowledgeLayer::RetainedArtifact,
        TASK,
        "Artifact: report recovery log",
        "Report recovery log artifact retained from a fixture run",
    );
    orch.save_knowledge_record(&artifact, &clock, &redactor)?;
    let alpha_records = orch.list_knowledge_records(ALPHA, 64)?;
    let global_records = orch.list_knowledge_records("global", 64)?;
    let expected_layers = [
        KnowledgeLayer::GlobalMemory,
        KnowledgeLayer::ProjectKnowledge,
        KnowledgeLayer::RetainedTaskState,
        KnowledgeLayer::TemporarySessionContext,
        KnowledgeLayer::AgentAssignmentContext,
        KnowledgeLayer::RetainedArtifact,
    ];
    let layers_ok = expected_layers.iter().all(|layer| {
        if *layer == KnowledgeLayer::GlobalMemory {
            global_records.iter().any(|record| {
                record.layer == *layer
                    && record.origin == KnowledgeOrigin::Explicit
                    && record.verification == VerificationStatus::Verified
                    && record.confidence_percent == 90
            })
        } else {
            alpha_records.iter().any(|record| {
                record.layer == *layer
                    && record.origin == KnowledgeOrigin::Explicit
                    && record.verification == VerificationStatus::Verified
                    && record.confidence_percent == 90
            })
        }
    }) && alpha_records
        .iter()
        .all(|record| record.layer != KnowledgeLayer::GlobalMemory);

    let mut dup_a = knowledge_draft(
        ALPHA,
        "flag-dup-a",
        KnowledgeLayer::ProjectKnowledge,
        "project:project-alpha",
        "Flag: duplicate title",
        "same flag content",
    );
    dup_a.sources = vec![KnowledgeSource {
        path: "missing/path.md".to_string(),
        revision: "r1".to_string(),
    }];
    orch.save_knowledge_record(&dup_a, &clock, &redactor)?;
    let dup_b = knowledge_draft(
        ALPHA,
        "flag-dup-b",
        KnowledgeLayer::ProjectKnowledge,
        "project:project-alpha",
        "flag:  duplicate title",
        "same flag content",
    );
    orch.save_knowledge_record(&dup_b, &clock, &redactor)?;
    let conflict = knowledge_draft(
        ALPHA,
        "flag-conflict",
        KnowledgeLayer::ProjectKnowledge,
        "project:project-alpha",
        "Flag: duplicate title",
        "different flag content",
    );
    orch.save_knowledge_record(&conflict, &clock, &redactor)?;
    let mut stale = knowledge_draft(
        ALPHA,
        "flag-stale",
        KnowledgeLayer::ProjectKnowledge,
        "project:project-alpha",
        "Flag: stale",
        "stale flag content",
    );
    stale.verification = VerificationStatus::Stale;
    orch.save_knowledge_record(&stale, &clock, &redactor)?;
    let mut weak = knowledge_draft(
        ALPHA,
        "flag-weak",
        KnowledgeLayer::ProjectKnowledge,
        "project:project-alpha",
        "Flag: weak",
        "weak flag content",
    );
    weak.origin = KnowledgeOrigin::Inferred;
    weak.verification = VerificationStatus::Unverified;
    weak.sources = vec![];
    orch.save_knowledge_record(&weak, &clock, &redactor)?;
    let flags = orch.knowledge_flags(ALPHA)?;
    let flag_kinds: Vec<KnowledgeFlag> = flags.iter().map(|flag| flag.flag).collect();
    let flags_ok = [
        KnowledgeFlag::Duplicate,
        KnowledgeFlag::Conflict,
        KnowledgeFlag::StaleFact,
        KnowledgeFlag::WeakProvenance,
        KnowledgeFlag::BrokenReference,
    ]
    .iter()
    .all(|flag| flag_kinds.contains(flag));

    let mut preference_draft = knowledge_draft(
        ALPHA,
        "preference-1",
        KnowledgeLayer::ProjectKnowledge,
        "project:project-alpha",
        "Preference: concise commits",
        "Prefer concise fixture commit messages",
    );
    preference_draft.origin = KnowledgeOrigin::Inferred;
    orch.save_knowledge_record(&preference_draft, &clock, &redactor)?;
    let stored_preference = orch.get_knowledge_record(ALPHA, "preference-1")?;
    let preference_decision = detect_preference(&PreferenceSignal {
        text: stored_preference.content.clone(),
        explicit: stored_preference.origin == KnowledgeOrigin::Explicit,
        repetitions: 7,
    })?;
    let refused_promotion = evaluate_global_promotion(&stored_preference, None, 10)?;
    let invalid_promotion = evaluate_global_promotion(&stored_preference, Some("bad ref!"), 7)?;
    let approved_promotion = evaluate_global_promotion(&stored_preference, Some("approval-42"), 7)?;
    let preference_ok = preference_decision.detected
        && !preference_decision.explicit
        && preference_decision.default_action == PreferenceAction::Ignore
        && preference_decision.actions.len() == 3
        && !refused_promotion.allowed
        && refused_promotion.label == "knowledge_global_promotion_requires_approval"
        && refused_promotion.repetitions == 10
        && !invalid_promotion.allowed
        && approved_promotion.allowed
        && approved_promotion.label == "global_promotion_approved"
        && approved_promotion.target_layer == KnowledgeLayer::GlobalMemory
        && approved_promotion.origin == KnowledgeOrigin::Inferred
        && preference_target(PreferenceAction::Ignore, ALPHA)?.is_none()
        && preference_target(PreferenceAction::SaveForProject, ALPHA)?
            == Some((KnowledgeLayer::ProjectKnowledge, format!("project:{ALPHA}")))
        && preference_target(PreferenceAction::SaveGlobally, ALPHA)?
            == Some((KnowledgeLayer::GlobalMemory, "global".to_string()));

    let next_outcome = orch.index_project_snapshot(&next, &clock, &redactor)?;
    let reasons: Vec<InvalidationReason> = next_outcome
        .invalidation
        .iter()
        .map(|record| record.reason)
        .collect();
    let reason = |wanted: InvalidationReason| reasons.contains(&wanted);
    let v2_search = orch.search_project_knowledge(
        &knowledge_search_request(
            ALPHA,
            "resolve_report_v2",
            vec![
                RetrievalKind::FullText,
                RetrievalKind::Symbol,
                RetrievalKind::Exact,
            ],
        ),
        &[],
    )?;
    let new_lib_hash = v2_search
        .hits
        .iter()
        .find(|hit| hit.path.as_deref() == Some("src/lib.rs"))
        .and_then(|hit| hit.content_sha256.clone());
    let removed_search = orch.search_project_knowledge(
        &knowledge_search_request(
            ALPHA,
            "removed_helper",
            vec![RetrievalKind::FullText, RetrievalKind::Symbol],
        ),
        &[],
    )?;
    let updated_search = orch.search_project_knowledge(
        &knowledge_search_request(
            ALPHA,
            "Updated documentation replaces stale index entry",
            all_kinds.clone(),
        ),
        &[],
    )?;
    let renamed_search = orch.search_project_knowledge(
        &knowledge_search_request(
            ALPHA,
            "legacy_helper",
            vec![RetrievalKind::FullText, RetrievalKind::Symbol],
        ),
        &[],
    )?;
    let invalidation_ok = reason(InvalidationReason::HashChanged)
        && reason(InvalidationReason::RevisionChanged)
        && reason(InvalidationReason::LanguageChanged)
        && reason(InvalidationReason::PendingEdit)
        && reason(InvalidationReason::Created)
        && reason(InvalidationReason::Deleted)
        && reason(InvalidationReason::Renamed)
        && next_outcome.replaced_stale >= 5
        && old_lib_hash != new_lib_hash
        && removed_search
            .hits
            .iter()
            .all(|hit| hit.path.as_deref() != Some("src/removed.rs"))
        && updated_search
            .hits
            .iter()
            .any(|hit| hit.path.as_deref() == Some("docs/report.md"))
        && renamed_search
            .hits
            .iter()
            .any(|hit| hit.path.as_deref() == Some("src/legacy_renamed.rs"))
        && renamed_search
            .hits
            .iter()
            .all(|hit| hit.path.as_deref() != Some("src/legacy.rs"));

    let records_before_rebuild = orch.list_knowledge_records(ALPHA, 64)?;
    let rebuild = orch.rebuild_project_index(&next, &clock, &redactor)?;
    let records_after_rebuild = orch.list_knowledge_records(ALPHA, 64)?;
    let rebuild_ok = rebuild.entry_count == next_outcome.entry_count
        && rebuild.exclusion_count == next_outcome.exclusion_count
        && rebuild.knowledge_records_preserved == records_before_rebuild.len()
        && records_before_rebuild == records_after_rebuild
        && orch.get_knowledge_record(ALPHA, "decision-alpha")?.content
            == "alpha-only-marker stays in project alpha";

    let unauthorized_delete = error_label(orch.delete_knowledge_record(
        ALPHA,
        "decision-alpha",
        "owner",
        false,
        &clock,
        &redactor,
    )) == "knowledge_delete_authorization_required";
    let still_present = orch.get_knowledge_record(ALPHA, "decision-alpha").is_ok();
    let deleted =
        orch.delete_knowledge_record(ALPHA, "decision-alpha", "owner", true, &clock, &redactor)?;
    let gone =
        error_label(orch.get_knowledge_record(ALPHA, "decision-alpha")) == "knowledge_not_found";
    let alpha_marker_search = orch.search_project_knowledge(
        &knowledge_search_request(
            ALPHA,
            "alpha-only-marker",
            vec![RetrievalKind::Decision, RetrievalKind::FullText],
        ),
        &[],
    )?;
    let deletion_ok = unauthorized_delete
        && still_present
        && deleted.authorized
        && gone
        && alpha_marker_search
            .hits
            .iter()
            .all(|hit| hit.knowledge_id.as_deref() != Some("decision-alpha"));

    let mut semantic_request = knowledge_search_request(
        ALPHA,
        "report recovery",
        vec![RetrievalKind::Semantic, RetrievalKind::FullText],
    );
    let disabled = orch.search_project_knowledge(&semantic_request, &[])?;
    semantic_request.semantic_enabled = true;
    let missing_scorer = orch.search_project_knowledge(&semantic_request, &[])?;
    let scorer = FixtureSemanticScorer;
    let enabled =
        orch.search_project_knowledge_with_scorer(&semantic_request, &[], Some(&scorer))?;
    let semantic_ok = disabled
        .skipped_modes
        .iter()
        .any(|mode| mode.kind == RetrievalKind::Semantic && mode.reason == "semantic_disabled")
        && disabled.semantic_label == "disabled"
        && missing_scorer.skipped_modes.iter().any(|mode| {
            mode.kind == RetrievalKind::Semantic && mode.reason == "semantic_scorer_missing"
        })
        && missing_scorer.semantic_label == "semantic_unavailable"
        && enabled.skipped_modes.is_empty()
        && enabled.semantic_label == "fixture_semantic_scorer"
        && enabled.external_requests_issued == 0
        && enabled
            .hits
            .iter()
            .any(|hit| hit.matched_kinds.contains(&RetrievalKind::Semantic));
    let local_only_ok = first.external_requests_issued == 0
        && beta_probe.external_requests_issued == 0
        && beta_canary_probe.external_requests_issued == 0
        && beta_search.external_requests_issued == 0
        && alpha_beta_probe.external_requests_issued == 0
        && disabled.external_requests_issued == 0
        && enabled.external_requests_issued == 0
        && v2_search.external_requests_issued == 0;
    let task_after = orch.database().get_task(ALPHA, TASK)?;
    let read_only_ok = task_before == task_after
        && search_unchanged
        && records_before_rebuild == records_after_rebuild;
    let canary_absent = !db_bytes_contain(&db_path, CANARY);

    let mut out = serde_json::Map::new();
    out.insert(
        "contract_version".into(),
        json!(ORCHESTRATOR_CONTRACT_VERSION),
    );
    out.insert(
        "knowledge_contract_version".into(),
        json!(KNOWLEDGE_CONTRACT_VERSION),
    );
    out.insert(
        "schema_version".into(),
        json!(impkeeper_core::DB_SCHEMA_VERSION),
    );
    out.insert("file_count".into(), json!(outcome.file_count));
    out.insert("entry_count".into(), json!(outcome.entry_count));
    out.insert("symbol_count".into(), json!(outcome.symbol_count));
    out.insert("exclusion_count".into(), json!(outcome.exclusion_count));
    out.insert("flag_count".into(), json!(flags.len()));
    for (key, value) in [
        ("index_ok", index_ok),
        ("redaction_ok", redaction_ok),
        ("search_ok", search_ok),
        ("symbol_ok", symbol_ok),
        ("isolation_ok", isolation_ok),
        ("layers_ok", layers_ok),
        ("flags_ok", flags_ok),
        ("preference_ok", preference_ok),
        ("invalidation_ok", invalidation_ok),
        ("rebuild_ok", rebuild_ok),
        ("deletion_ok", deletion_ok),
        ("semantic_ok", semantic_ok),
        ("local_only_ok", local_only_ok),
        ("read_only_ok", read_only_ok),
        ("canary_absent", canary_absent),
    ] {
        out.insert(key.into(), json!(value));
    }
    Ok(Value::Object(out))
}

fn knowledge_branches() -> Result<Value, Box<dyn std::error::Error>> {
    const ALPHA: &str = "project-alpha";
    const BETA: &str = "project-beta";
    const CANARY: &str = "fixture-knowledge-canary-wp08";
    const ALPHA_SOURCE: &str = include_str!("../../../fixtures/knowledge/project_alpha.json");
    const ALPHA_NEXT_SOURCE: &str =
        include_str!("../../../fixtures/knowledge/project_alpha_next.json");
    const ALPHA_WORKTREE_SOURCE: &str =
        include_str!("../../../fixtures/knowledge/project_alpha_worktree.json");
    const BETA_SOURCE: &str = include_str!("../../../fixtures/knowledge/project_beta.json");

    let dir = tempfile::tempdir()?;
    let db_path = dir.path().join("knowledge-branches.sqlite");
    let clock = FixedClock::new(NOW);
    let empty = Redactor::empty();
    let redactor = Redactor::new([CANARY])?;
    let mut orch = new_orchestrator(&db_path, &clock)?;
    orch.database_mut()
        .create_task(ALPHA, "branch-task", &clock, &empty)?;
    let task_before = orch.database().get_task(ALPHA, "branch-task")?;
    let alpha = parse_project_snapshot(ALPHA_SOURCE)?;
    let next = parse_project_snapshot(ALPHA_NEXT_SOURCE)?;
    let worktree = parse_project_snapshot(ALPHA_WORKTREE_SOURCE)?;
    let beta = parse_project_snapshot(BETA_SOURCE)?;
    let scorer = FixtureSemanticScorer;

    let mut rule_draft = knowledge_draft(
        ALPHA,
        "branch-rule",
        KnowledgeLayer::ProjectKnowledge,
        "project:project-alpha",
        "Rule: branch scopes",
        "User-authored branch rule stays preserved",
    );
    rule_draft.sources = vec![];
    let saved_rule = orch.save_knowledge_record(&rule_draft, &clock, &redactor)?;
    let mut contradicted = knowledge_draft(
        ALPHA,
        "contradiction-1",
        KnowledgeLayer::ProjectKnowledge,
        "project:project-alpha",
        "Flag: contradiction",
        "contradicted fact content",
    );
    contradicted.verification = VerificationStatus::Contradicted;
    contradicted.sources = vec![];
    orch.save_knowledge_record(&contradicted, &clock, &redactor)?;
    let flags_open = orch.knowledge_flags(ALPHA)?;
    let contradicted_flagged = flags_open.iter().any(|flag| {
        flag.knowledge_id == "contradiction-1"
            && flag.flag == KnowledgeFlag::UnresolvedContradiction
            && flag.detail == "verification_contradicted"
    });
    contradicted.verification = VerificationStatus::Verified;
    contradicted.authorized_change = true;
    orch.save_knowledge_record(&contradicted, &clock, &redactor)?;
    let flags_resolved = orch.knowledge_flags(ALPHA)?;
    let contradiction_resolved = flags_resolved.iter().all(|flag| {
        !(flag.knowledge_id == "contradiction-1"
            && flag.flag == KnowledgeFlag::UnresolvedContradiction)
    });
    let contradiction_ok =
        saved_rule.user_authored && contradicted_flagged && contradiction_resolved;

    let alpha_outcome = orch.index_project_snapshot(&alpha, &clock, &redactor)?;
    clock.advance(1);
    let next_outcome = orch.index_project_snapshot(&next, &clock, &redactor)?;
    clock.advance(1);
    let worktree_outcome = orch.index_project_snapshot(&worktree, &clock, &redactor)?;
    let scopes = orch.list_index_scopes(ALPHA)?;
    let scopes_ok = scopes.len() == 3
        && scopes[0].branch == "feature/index"
        && scopes[0].worktree == "main"
        && scopes[1].branch == "feature/index"
        && scopes[1].worktree == "wt-feature"
        && scopes[2].branch == "main"
        && scopes[2].worktree == "main"
        && scopes[0].entry_count == next_outcome.entry_count
        && scopes[1].entry_count == worktree_outcome.entry_count
        && scopes[2].entry_count == alpha_outcome.entry_count
        && scopes[2].file_count == 10
        && scopes[2].exclusion_count == 6
        && scopes[1].exclusion_count == 2
        && scopes[0].revision == "rev-alpha-2"
        && scopes[1].revision == "rev-alpha-wt1"
        && scopes[2].revision == "rev-alpha-1";

    let fresh_scope = orch.index_freshness(&alpha)?;
    let mut stale_snapshot = alpha.clone();
    stale_snapshot.files[0]
        .content
        .push_str("\n// freshness change\n");
    let stale_scope = orch.index_freshness(&stale_snapshot)?;
    let mut missing_scope_snapshot = alpha.clone();
    missing_scope_snapshot.branch = "unindexed".to_string();
    let missing_scope = orch.index_freshness(&missing_scope_snapshot)?;
    let scopes_after_freshness = orch.list_index_scopes(ALPHA)?;
    let freshness_ok = fresh_scope.status == "fresh"
        && fresh_scope.fresh
        && fresh_scope.stale_count == 0
        && stale_scope.status == "stale"
        && !stale_scope.fresh
        && stale_scope.stale_count >= 1
        && stale_scope.invalidation.iter().any(|record| {
            record.path == "src/lib.rs" && record.reason == InvalidationReason::HashChanged
        })
        && missing_scope.status == "index_missing"
        && !missing_scope.fresh
        && scopes_after_freshness == scopes;

    let default_search = orch.search_project_knowledge(
        &knowledge_search_request(ALPHA, "worktree-only-marker", vec![RetrievalKind::FullText]),
        &[],
    )?;
    let active_ok = default_search.hits.iter().any(|hit| {
        hit.path.as_deref() == Some("docs/report.md")
            && hit.worktree.as_deref() == Some("wt-feature")
    });
    let default_scope_search = orch.search_project_knowledge(
        &knowledge_search_request(ALPHA, "report", vec![RetrievalKind::FullText]),
        &[],
    )?;
    let active_isolated = !default_scope_search.hits.is_empty()
        && default_scope_search.hits.iter().all(|hit| {
            hit.branch.as_deref() == Some("feature/index")
                && hit.worktree.as_deref() == Some("wt-feature")
                && hit.path.as_deref() != Some("src/lib.rs")
        });
    let mut main_request = knowledge_search_request(
        ALPHA,
        "resolve_report",
        vec![RetrievalKind::FullText, RetrievalKind::Symbol],
    );
    main_request.metadata.branch = Some("main".to_string());
    main_request.metadata.worktree = Some("main".to_string());
    let main_search = orch.search_project_knowledge(&main_request, &[])?;
    let main_ok = main_search.hits.iter().any(|hit| {
        hit.path.as_deref() == Some("src/lib.rs") && hit.branch.as_deref() == Some("main")
    });
    let mut feature_request =
        knowledge_search_request(ALPHA, "resolve_report_v2", vec![RetrievalKind::Symbol]);
    feature_request.metadata.branch = Some("feature/index".to_string());
    feature_request.metadata.worktree = Some("main".to_string());
    let feature_search = orch.search_project_knowledge(&feature_request, &[])?;
    let feature_ok = feature_search.hits.iter().any(|hit| {
        hit.path.as_deref() == Some("src/lib.rs") && hit.branch.as_deref() == Some("feature/index")
    });
    let mut invalid_scope_request =
        knowledge_search_request(ALPHA, "report", vec![RetrievalKind::FullText]);
    invalid_scope_request.metadata.branch = Some("bad branch!".to_string());
    let invalid_scope_refused =
        error_label(orch.search_project_knowledge(&invalid_scope_request, &[]))
            == "knowledge_input";
    let search_scope_ok =
        active_ok && active_isolated && main_ok && feature_ok && invalid_scope_refused;

    let semantic_kinds = vec![RetrievalKind::FullText, RetrievalKind::Semantic];
    let mut semantic_request =
        knowledge_search_request(ALPHA, "worktree-only-marker", semantic_kinds.clone());
    semantic_request.semantic_enabled = true;
    let semantic_missing = orch.search_project_knowledge(&semantic_request, &[])?;
    let semantic_enabled =
        orch.search_project_knowledge_with_scorer(&semantic_request, &[], Some(&scorer))?;
    let semantic_ok = semantic_missing.skipped_modes.iter().any(|mode| {
        mode.kind == RetrievalKind::Semantic && mode.reason == "semantic_scorer_missing"
    }) && semantic_missing.semantic_label == "semantic_unavailable"
        && semantic_enabled.skipped_modes.is_empty()
        && semantic_enabled.semantic_label == "fixture_semantic_scorer"
        && semantic_enabled.external_requests_issued == 0
        && semantic_enabled
            .hits
            .iter()
            .any(|hit| hit.matched_kinds.contains(&RetrievalKind::Semantic));

    let records_before_rebuild = orch.list_knowledge_records(ALPHA, 64)?;
    let scopes_before_rebuild = orch.list_index_scopes(ALPHA)?;
    let rebuild = orch.rebuild_project_index(&worktree, &clock, &redactor)?;
    let records_after_rebuild = orch.list_knowledge_records(ALPHA, 64)?;
    let scopes_after_rebuild = orch.list_index_scopes(ALPHA)?;
    let rebuild_ok = rebuild.entry_count == worktree_outcome.entry_count
        && rebuild.knowledge_records_preserved == records_before_rebuild.len()
        && records_before_rebuild == records_after_rebuild
        && scopes_after_rebuild[0] == scopes_before_rebuild[0]
        && scopes_after_rebuild[2] == scopes_before_rebuild[2]
        && scopes_after_rebuild[1].entry_count == worktree_outcome.entry_count;

    let prune = orch.prune_index_scope(ALPHA, "main", "main")?;
    let scopes_after_prune = orch.list_index_scopes(ALPHA)?;
    let prune_missing =
        error_label(orch.prune_index_scope(ALPHA, "main", "main")) == "knowledge_scope_not_found";
    let fresh_after_prune = orch.index_freshness(&alpha)?;
    let prune_ok = prune.removed_entries == alpha_outcome.entry_count
        && prune.removed_exclusions == 6
        && prune.removed_state == 1
        && scopes_after_prune.len() == 2
        && prune_missing
        && fresh_after_prune.status == "index_missing"
        && orch.list_knowledge_records(ALPHA, 64)? == records_after_rebuild;

    orch.index_project_snapshot(&beta, &clock, &redactor)?;
    let enabled_hit_in_alpha =
        |probe: &SearchResponse, enabled_probe: &SearchResponse, project: &str| {
            probe.hits.iter().any(|hit| {
                hit.project_id == project && hit.path.as_deref() == Some("docs/report.md")
            }) && enabled_probe.hits.iter().any(|hit| {
                hit.project_id == project && hit.matched_kinds.contains(&RetrievalKind::Semantic)
            })
        };
    let mut beta_probe = knowledge_search_request(BETA, "worktree", semantic_kinds.clone());
    let beta_disabled = orch.search_project_knowledge(&beta_probe, &[])?;
    beta_probe.semantic_enabled = true;
    let beta_missing = orch.search_project_knowledge(&beta_probe, &[])?;
    let beta_enabled =
        orch.search_project_knowledge_with_scorer(&beta_probe, &[], Some(&scorer))?;
    let isolation_ok = active_ok
        && enabled_hit_in_alpha(&default_search, &semantic_enabled, ALPHA)
        && beta_disabled.hits.is_empty()
        && beta_missing.hits.is_empty()
        && beta_enabled.hits.is_empty()
        && beta_disabled
            .skipped_modes
            .iter()
            .any(|mode| mode.kind == RetrievalKind::Semantic && mode.reason == "semantic_disabled")
        && beta_enabled.semantic_label == "fixture_semantic_scorer"
        && beta_enabled.external_requests_issued == 0
        && !serde_json::to_string(&[&beta_disabled, &beta_missing, &beta_enabled])?
            .contains(CANARY);

    let task_after = orch.database().get_task(ALPHA, "branch-task")?;
    let read_only_ok = task_before == task_after && records_after_rebuild == records_before_rebuild;
    let canary_absent = !db_bytes_contain(&db_path, CANARY);

    let mut out = serde_json::Map::new();
    out.insert(
        "contract_version".into(),
        json!(ORCHESTRATOR_CONTRACT_VERSION),
    );
    out.insert(
        "knowledge_contract_version".into(),
        json!(KNOWLEDGE_CONTRACT_VERSION),
    );
    out.insert(
        "schema_version".into(),
        json!(impkeeper_core::DB_SCHEMA_VERSION),
    );
    out.insert("scope_count".into(), json!(scopes_after_prune.len()));
    out.insert("flag_count".into(), json!(flags_open.len()));
    for (key, value) in [
        ("scopes_ok", scopes_ok),
        ("freshness_ok", freshness_ok),
        ("search_scope_ok", search_scope_ok),
        ("semantic_ok", semantic_ok),
        ("rebuild_ok", rebuild_ok),
        ("prune_ok", prune_ok),
        ("isolation_ok", isolation_ok),
        ("contradiction_ok", contradiction_ok),
        ("read_only_ok", read_only_ok),
        ("canary_absent", canary_absent),
    ] {
        out.insert(key.into(), json!(value));
    }
    Ok(Value::Object(out))
}

fn knowledge_lifecycle() -> Result<Value, Box<dyn std::error::Error>> {
    const ALPHA: &str = "project-alpha";
    const BETA: &str = "project-beta";
    const CANARY: &str = "fixture-knowledge-canary-wp08";
    const SOURCE: &str = include_str!("../../../fixtures/knowledge/memory_lifecycle.json");

    let dir = tempfile::tempdir()?;
    let db_path = dir.path().join("knowledge-lifecycle.sqlite");
    let clock = FixedClock::new(NOW);
    let empty = Redactor::empty();
    let redactor = Redactor::new([CANARY])?;
    let mut orch = new_orchestrator(&db_path, &clock)?;
    orch.database_mut()
        .create_task(ALPHA, "lifecycle-task", &clock, &empty)?;
    let task_before = orch.database().get_task(ALPHA, "lifecycle-task")?;
    let snapshot = parse_project_snapshot(SOURCE)?;
    orch.index_project_snapshot(&snapshot, &clock, &redactor)?;

    // Five memory kinds survive save, list and search; temporary instructions
    // are accepted only in temporary_session_context with session retention.
    let mut kind_checks = Vec::new();
    for (id, layer, kind, retention, content) in [
        (
            "kind-preference",
            KnowledgeLayer::ProjectKnowledge,
            MemoryKind::Preference,
            RetentionClass::Project,
            "prefer spaced indentation",
        ),
        (
            "kind-temp",
            KnowledgeLayer::TemporarySessionContext,
            MemoryKind::TemporaryInstruction,
            RetentionClass::Session,
            "temporary instruction for this session",
        ),
        (
            "kind-convention",
            KnowledgeLayer::ProjectKnowledge,
            MemoryKind::Convention,
            RetentionClass::Project,
            "convention: run the fixture gate first",
        ),
        (
            "kind-procedure",
            KnowledgeLayer::ProjectKnowledge,
            MemoryKind::Procedure,
            RetentionClass::Project,
            "procedure: index on demand and check freshness",
        ),
        (
            "kind-fact",
            KnowledgeLayer::ProjectKnowledge,
            MemoryKind::Fact,
            RetentionClass::Project,
            "fact: the fixture index covers two files",
        ),
    ] {
        let mut draft = knowledge_draft(
            ALPHA,
            id,
            layer,
            "project:project-alpha",
            "Lifecycle kind",
            content,
        );
        draft.memory_kind = kind;
        draft.retention = retention;
        draft.origin = if id == "kind-procedure" {
            KnowledgeOrigin::Inferred
        } else {
            KnowledgeOrigin::Explicit
        };
        draft.sources = vec![];
        draft.user_authored = false;
        let saved = orch.save_knowledge_record(&draft, &clock, &redactor)?;
        let loaded = orch.get_knowledge_record(ALPHA, id)?;
        kind_checks.push(saved.memory_kind == kind && loaded.memory_kind == kind);
    }
    let mut bad_temp = knowledge_draft(
        ALPHA,
        "kind-temp-bad",
        KnowledgeLayer::ProjectKnowledge,
        "project:project-alpha",
        "Bad temp",
        "temporary instruction in a project record",
    );
    bad_temp.memory_kind = MemoryKind::TemporaryInstruction;
    bad_temp.sources = vec![];
    bad_temp.user_authored = false;
    let temp_refused =
        error_label(orch.save_knowledge_record(&bad_temp, &clock, &redactor)) == "knowledge_input";
    let memory_kinds_ok = kind_checks.iter().all(|ok| *ok) && temp_refused;

    // Preference capture: Ignore, project-scoped, repeated and approval-bound
    // global capture with one approved and one declined request.
    let ignored = orch.capture_preference(
        &PreferenceCapture {
            project_id: ALPHA,
            preference_id: "pref-ignore",
            knowledge_id: "pref-ignore-record",
            title: "Ignore preference",
            signal: PreferenceSignal {
                text: "prefer quiet fixture output".to_string(),
                explicit: false,
                repetitions: 1,
            },
            action: PreferenceAction::Ignore,
            promotion_request_id: None,
            target_knowledge_id: None,
        },
        &clock,
        &redactor,
    )?;
    let project = orch.capture_preference(
        &PreferenceCapture {
            project_id: ALPHA,
            preference_id: "pref-project",
            knowledge_id: "pref-project-record",
            title: "Tab style",
            signal: PreferenceSignal {
                text: "prefer tabs over spaces".to_string(),
                explicit: true,
                repetitions: 1,
            },
            action: PreferenceAction::SaveForProject,
            promotion_request_id: None,
            target_knowledge_id: None,
        },
        &clock,
        &redactor,
    )?;
    let repeated = orch.capture_preference(
        &PreferenceCapture {
            project_id: ALPHA,
            preference_id: "pref-project",
            knowledge_id: "pref-project-record",
            title: "Tab style",
            signal: PreferenceSignal {
                text: "prefer tabs over spaces".to_string(),
                explicit: true,
                repetitions: 1,
            },
            action: PreferenceAction::SaveForProject,
            promotion_request_id: None,
            target_knowledge_id: None,
        },
        &clock,
        &redactor,
    )?;
    let global = orch.capture_preference(
        &PreferenceCapture {
            project_id: ALPHA,
            preference_id: "pref-global",
            knowledge_id: "pref-global-record",
            title: "Always gate",
            signal: PreferenceSignal {
                text: "always run the fixture gate first".to_string(),
                explicit: false,
                repetitions: 1,
            },
            action: PreferenceAction::SaveGlobally,
            promotion_request_id: Some("req-global"),
            target_knowledge_id: Some("global-pref"),
        },
        &clock,
        &redactor,
    )?;
    let global_before_approval = orch.get_knowledge_record("global", "global-pref").is_err();
    let missing_approval = orch.resolve_global_promotion(
        &GlobalPromotionResolution {
            project_id: ALPHA,
            request_id: "req-global",
            decision: "approve",
            approval_ref: None,
            authorized_change: false,
        },
        &clock,
        &redactor,
    );
    let approval_refused = error_label(missing_approval)
        == "knowledge_global_promotion_requires_approval"
        && orch.get_knowledge_record("global", "global-pref").is_err();
    let approved = orch.resolve_global_promotion(
        &GlobalPromotionResolution {
            project_id: ALPHA,
            request_id: "req-global",
            decision: "approve",
            approval_ref: Some("approval-1"),
            authorized_change: false,
        },
        &clock,
        &redactor,
    )?;
    let promoted = orch.get_knowledge_record("global", "global-pref")?;
    let declined_capture = orch.capture_preference(
        &PreferenceCapture {
            project_id: ALPHA,
            preference_id: "pref-decline",
            knowledge_id: "pref-decline-record",
            title: "Never guess",
            signal: PreferenceSignal {
                text: "never guess fixture credentials".to_string(),
                explicit: true,
                repetitions: 1,
            },
            action: PreferenceAction::SaveGlobally,
            promotion_request_id: Some("req-decline"),
            target_knowledge_id: Some("global-decline"),
        },
        &clock,
        &redactor,
    )?;
    let declined = orch.resolve_global_promotion(
        &GlobalPromotionResolution {
            project_id: ALPHA,
            request_id: "req-decline",
            decision: "decline",
            approval_ref: None,
            authorized_change: false,
        },
        &clock,
        &redactor,
    )?;
    let canary_capture = orch.capture_preference(
        &PreferenceCapture {
            project_id: ALPHA,
            preference_id: "pref-canary",
            knowledge_id: "pref-canary-record",
            title: "Canary preference",
            signal: PreferenceSignal {
                text: format!("prefer masking {CANARY} in notes"),
                explicit: true,
                repetitions: 1,
            },
            action: PreferenceAction::SaveForProject,
            promotion_request_id: None,
            target_knowledge_id: None,
        },
        &clock,
        &redactor,
    )?;
    let canary_preference = orch.get_knowledge_record(ALPHA, "pref-canary-record")?;
    let preferences = orch.list_knowledge_preferences(ALPHA, 64)?;
    let promotion_requests = orch.list_knowledge_promotion_requests(ALPHA, 64)?;
    let preference_capture_ok = ignored.status == "ignored"
        && !ignored.wrote_knowledge_record
        && orch
            .get_knowledge_record(ALPHA, "pref-ignore-record")
            .is_err()
        && project.status == "saved_for_project"
        && repeated.repetitions == 2
        && project.knowledge_record.as_ref().is_some_and(|record| {
            record.memory_kind == MemoryKind::Preference
                && record.scope_id == "project:project-alpha"
                && record.origin == KnowledgeOrigin::Explicit
        })
        && preferences.len() == 5
        && canary_capture.wrote_knowledge_record
        && canary_preference.content.contains("[REDACTED]")
        && !canary_preference.content.contains(CANARY)
        && preferences.iter().all(|row| !row.text.contains(CANARY));
    let promotion_ok = global.status == "pending_global_promotion"
        && global_before_approval
        && approval_refused
        && approved.approved
        && promoted.layer == KnowledgeLayer::GlobalMemory
        && promoted.scope_id == "global"
        && promoted.memory_kind == MemoryKind::Preference
        && promoted.origin == KnowledgeOrigin::Inferred
        && promoted.retention == RetentionClass::Persistent
        && declined_capture.status == "pending_global_promotion"
        && !declined.approved
        && orch
            .get_knowledge_record("global", "global-decline")
            .is_err()
        && promotion_requests.len() == 2
        && promotion_requests[0].request_id == "req-decline"
        && promotion_requests[0].status == "declined"
        && promotion_requests[1].request_id == "req-global"
        && promotion_requests[1].status == "approved"
        && orch
            .list_knowledge_preferences(ALPHA, 64)?
            .iter()
            .find(|row| row.preference_id == "pref-global")
            .is_some_and(|row| row.status == "saved_globally");

    // Sensitive restriction and review resolution.
    let lifecycle_kinds = vec![
        RetrievalKind::Exact,
        RetrievalKind::FullText,
        RetrievalKind::Symbol,
        RetrievalKind::Dependency,
        RetrievalKind::Metadata,
        RetrievalKind::RecentChange,
        RetrievalKind::Artifact,
        RetrievalKind::Decision,
    ];
    let sensitive_content = format!("sensitive lifecycle body {CANARY}");
    let mut sensitive = knowledge_draft(
        ALPHA,
        "sensitive-life",
        KnowledgeLayer::ProjectKnowledge,
        "project:project-alpha",
        "Sensitive lifecycle",
        &sensitive_content,
    );
    sensitive.sensitivity = Sensitivity::Sensitive;
    sensitive.sources = vec![];
    orch.save_knowledge_record(&sensitive, &clock, &redactor)?;
    let sensitive_review = orch.request_knowledge_review(ALPHA, "sensitive-life", &clock)?;
    let skipped = orch.search_project_knowledge(
        &knowledge_search_request(ALPHA, "sensitive lifecycle body", lifecycle_kinds.clone()),
        &[],
    )?;
    let kept = orch.resolve_knowledge_review(
        &KnowledgeReviewResolution {
            project_id: ALPHA,
            review_id: "sensitive-life",
            decision: "keep_restricted",
            actor: "owner",
            authorized: false,
        },
        &clock,
        &redactor,
    )?;
    let mut restricted = knowledge_draft(
        ALPHA,
        "restricted-life",
        KnowledgeLayer::ProjectKnowledge,
        "project:project-alpha",
        "Restricted lifecycle",
        "restricted lifecycle body",
    );
    restricted.sensitivity = Sensitivity::Restricted;
    restricted.sources = vec![];
    orch.save_knowledge_record(&restricted, &clock, &redactor)?;
    let stored_restricted = orch.get_knowledge_record(ALPHA, "restricted-life")?;
    let reclassified = orch.resolve_knowledge_review(
        &KnowledgeReviewResolution {
            project_id: ALPHA,
            review_id: "restricted-life",
            decision: "reclassify_internal",
            actor: "owner",
            authorized: true,
        },
        &clock,
        &redactor,
    )?;
    let visible_after = orch.search_project_knowledge(
        &knowledge_search_request(ALPHA, "restricted lifecycle body", lifecycle_kinds.clone()),
        &[],
    )?;
    let mut deletable = knowledge_draft(
        ALPHA,
        "sensitive-delete",
        KnowledgeLayer::ProjectKnowledge,
        "project:project-alpha",
        "Delete sensitive",
        "sensitive delete body",
    );
    deletable.sensitivity = Sensitivity::Sensitive;
    deletable.sources = vec![];
    orch.save_knowledge_record(&deletable, &clock, &redactor)?;
    let deleted = orch.resolve_knowledge_review(
        &KnowledgeReviewResolution {
            project_id: ALPHA,
            review_id: "sensitive-delete",
            decision: "delete_entry",
            actor: "owner",
            authorized: true,
        },
        &clock,
        &redactor,
    )?;
    let sensitive_review_ok = sensitive_review.target_kind == "sensitive_entry"
        && sensitive_review.reason == "sensitivity_sensitive"
        && skipped.skipped_sensitive_count == 1
        && kept.status == "closed"
        && kept.decision == "keep_restricted"
        && stored_restricted.sensitivity == Sensitivity::Restricted
        && reclassified.record.as_ref().is_some_and(|record| {
            record.sensitivity == Sensitivity::Internal && record.revision == 2
        })
        && visible_after
            .hits
            .iter()
            .any(|hit| hit.knowledge_id.as_deref() == Some("restricted-life"))
        && deleted.record_deleted
        && orch
            .get_knowledge_record(ALPHA, "sensitive-delete")
            .is_err();

    // Quarantine listing, review and authorized deletion of a misplaced row.
    let raw = rusqlite::Connection::open(&db_path)?;
    raw.execute(
        "INSERT INTO knowledge_records
            (project_id, knowledge_id, layer, scope_id, origin, title, content,
             verification, confidence_percent, sensitivity, retention, revision,
             sources, user_authored, created_at, updated_at, expires_at, memory_kind)
         VALUES (?1, 'misplaced-global', 'global_memory', 'scope-1', 'explicit',
                 'Misplaced row', 'misplaced lifecycle body', 'verified', 90, 'internal',
                 'persistent', 1, '[]', 1, 100, 100, NULL, 'fact')",
        rusqlite::params![ALPHA],
    )?;
    drop(raw);
    let quarantined = orch.list_quarantined_knowledge(ALPHA, 64)?;
    let alpha_probe = orch.search_project_knowledge(
        &knowledge_search_request(
            ALPHA,
            "misplaced lifecycle body",
            vec![RetrievalKind::FullText],
        ),
        &[],
    )?;
    let beta_probe = orch.search_project_knowledge(
        &knowledge_search_request(
            BETA,
            "misplaced lifecycle body",
            vec![RetrievalKind::FullText],
        ),
        &[],
    )?;
    let quarantine_review = orch.request_knowledge_review(ALPHA, "misplaced-global", &clock)?;
    let ordinary_refused = {
        let mut ordinary = knowledge_draft(
            ALPHA,
            "ordinary-life",
            KnowledgeLayer::ProjectKnowledge,
            "project:project-alpha",
            "Ordinary lifecycle",
            "ordinary lifecycle body",
        );
        ordinary.sources = vec![];
        orch.save_knowledge_record(&ordinary, &clock, &redactor)?;
        error_label(orch.request_knowledge_review(ALPHA, "ordinary-life", &clock))
            == "knowledge_review_not_required"
    };
    let deleted_misplaced = orch.resolve_knowledge_review(
        &KnowledgeReviewResolution {
            project_id: ALPHA,
            review_id: "misplaced-global",
            decision: "deleted_misplaced",
            actor: "owner",
            authorized: true,
        },
        &clock,
        &redactor,
    )?;
    let quarantined_after = orch.list_quarantined_knowledge(ALPHA, 64)?;
    let reviews = orch.list_knowledge_reviews(ALPHA, 64)?;
    let quarantine_review_ok = quarantined.len() == 1
        && quarantined[0].reason == "misplaced_project_data"
        && alpha_probe.quarantined_count == 1
        && alpha_probe
            .hits
            .iter()
            .all(|hit| hit.knowledge_id.as_deref() != Some("misplaced-global"))
        && beta_probe.hits.is_empty()
        && quarantine_review.target_kind == "quarantined_record"
        && quarantine_review.reason == "misplaced_project_data"
        && ordinary_refused
        && deleted_misplaced.record_deleted
        && quarantined_after.is_empty()
        && reviews.len() == 4;

    // Duplicate, conflict, stale-fact, weak-provenance, broken-reference and
    // contradiction flags stay deterministic across lifecycle records.
    for (id, title, content, verification, origin, sources) in [
        (
            "life-same-a",
            "Same title",
            "same body",
            VerificationStatus::Verified,
            KnowledgeOrigin::Explicit,
            vec![KnowledgeSource {
                path: "docs/conventions.md".to_string(),
                revision: "a1".to_string(),
            }],
        ),
        (
            "life-same-b",
            "Same title",
            "same body",
            VerificationStatus::Verified,
            KnowledgeOrigin::Explicit,
            vec![KnowledgeSource {
                path: "docs/conventions.md".to_string(),
                revision: "a1".to_string(),
            }],
        ),
        (
            "life-same-c",
            "Same title",
            "different body",
            VerificationStatus::Verified,
            KnowledgeOrigin::Explicit,
            vec![KnowledgeSource {
                path: "docs/conventions.md".to_string(),
                revision: "a1".to_string(),
            }],
        ),
        (
            "life-stale",
            "Stale title",
            "stale body",
            VerificationStatus::Stale,
            KnowledgeOrigin::Explicit,
            vec![KnowledgeSource {
                path: "docs/conventions.md".to_string(),
                revision: "a1".to_string(),
            }],
        ),
        (
            "life-weak",
            "Weak title",
            "weak body",
            VerificationStatus::Unverified,
            KnowledgeOrigin::Inferred,
            vec![],
        ),
        (
            "life-broken",
            "Broken title",
            "broken body",
            VerificationStatus::Verified,
            KnowledgeOrigin::Explicit,
            vec![KnowledgeSource {
                path: "missing/file.rs".to_string(),
                revision: "a1".to_string(),
            }],
        ),
        (
            "life-contradicted",
            "Contra title",
            "contra body",
            VerificationStatus::Contradicted,
            KnowledgeOrigin::Explicit,
            vec![KnowledgeSource {
                path: "docs/conventions.md".to_string(),
                revision: "a1".to_string(),
            }],
        ),
    ] {
        let mut draft = knowledge_draft(
            ALPHA,
            id,
            KnowledgeLayer::ProjectKnowledge,
            "project:project-alpha",
            title,
            content,
        );
        draft.memory_kind = MemoryKind::Convention;
        draft.verification = verification;
        draft.origin = origin;
        draft.sources = sources;
        draft.user_authored = false;
        orch.save_knowledge_record(&draft, &clock, &redactor)?;
    }
    let flags = orch.knowledge_flags(ALPHA)?;
    let has_flag = |id: &str, flag: KnowledgeFlag| {
        flags
            .iter()
            .any(|entry| entry.knowledge_id == id && entry.flag == flag)
    };
    let flags_ok = has_flag("life-same-b", KnowledgeFlag::Duplicate)
        && has_flag("life-same-c", KnowledgeFlag::Conflict)
        && has_flag("life-stale", KnowledgeFlag::StaleFact)
        && has_flag("life-weak", KnowledgeFlag::WeakProvenance)
        && has_flag("life-broken", KnowledgeFlag::BrokenReference)
        && has_flag("life-contradicted", KnowledgeFlag::UnresolvedContradiction);

    let task_after = orch.database().get_task(ALPHA, "lifecycle-task")?;
    let read_only_ok = task_before == task_after;
    let canary_absent = !db_bytes_contain(&db_path, CANARY);

    let mut out = serde_json::Map::new();
    out.insert(
        "contract_version".into(),
        json!(ORCHESTRATOR_CONTRACT_VERSION),
    );
    out.insert(
        "knowledge_contract_version".into(),
        json!(KNOWLEDGE_CONTRACT_VERSION),
    );
    out.insert(
        "schema_version".into(),
        json!(impkeeper_core::DB_SCHEMA_VERSION),
    );
    out.insert("preference_count".into(), json!(preferences.len()));
    out.insert("promotion_count".into(), json!(promotion_requests.len()));
    out.insert("review_count".into(), json!(reviews.len()));
    out.insert("flag_count".into(), json!(flags.len()));
    for (key, value) in [
        ("memory_kinds_ok", memory_kinds_ok),
        ("preference_capture_ok", preference_capture_ok),
        ("promotion_ok", promotion_ok),
        ("sensitive_review_ok", sensitive_review_ok),
        ("quarantine_review_ok", quarantine_review_ok),
        ("flags_ok", flags_ok),
        ("read_only_ok", read_only_ok),
        ("canary_absent", canary_absent),
    ] {
        out.insert(key.into(), json!(value));
    }
    Ok(Value::Object(out))
}

fn db_bytes_contain(path: &Path, needle: &str) -> bool {
    for candidate in [
        path.to_path_buf(),
        PathBuf::from(format!("{}-wal", path.display())),
    ] {
        if let Ok(bytes) = std::fs::read(&candidate)
            && bytes
                .windows(needle.len())
                .any(|window| window == needle.as_bytes())
        {
            return true;
        }
    }
    false
}

fn knowledge_retention() -> Result<Value, Box<dyn std::error::Error>> {
    const ALPHA: &str = "project-alpha";
    const BETA: &str = "project-beta";
    const GAMMA: &str = "project-gamma";
    const DELTA: &str = "project-delta";
    const OWNER: &str = "project-owner";
    const CANARY: &str = "fixture-knowledge-canary-wp08";
    const SOURCE: &str = include_str!("../../../fixtures/knowledge/retention_boundary.json");

    let dir = tempfile::tempdir()?;
    let db_path = dir.path().join("knowledge-retention.sqlite");
    let clock = FixedClock::new(NOW);
    let empty = Redactor::empty();
    let redactor = Redactor::new([CANARY])?;
    let mut orch = new_orchestrator(&db_path, &clock)?;
    orch.database_mut()
        .create_task(ALPHA, "retention-task", &clock, &empty)?;
    let task_before = orch.database().get_task(ALPHA, "retention-task")?;
    let snapshot = parse_project_snapshot(SOURCE)?;

    // Boundary defaults and opt-out enforcement on index, rebuild and search.
    let defaults = orch.knowledge_boundary_settings(ALPHA)?;
    let defaults_ok = !defaults.opted_out
        && !defaults.analytics_consent
        && defaults.updated_by.is_none()
        && defaults.updated_at.is_none();
    orch.configure_knowledge_boundary(
        &BoundarySettingsDraft {
            project_id: ALPHA,
            opted_out: true,
            analytics_consent: true,
            actor: "owner",
        },
        &clock,
        &redactor,
    )?;
    let opted_index_refused =
        error_label(orch.index_project_snapshot(&snapshot, &clock, &redactor))
            == "knowledge_project_opted_out";
    let opted_rebuild_refused =
        error_label(orch.rebuild_project_index(&snapshot, &clock, &redactor))
            == "knowledge_project_opted_out";
    let opted_search_refused = error_label(orch.search_project_knowledge(
        &knowledge_search_request(ALPHA, "retention", vec![RetrievalKind::FullText]),
        &[],
    )) == "knowledge_project_opted_out";
    let opted_listing_empty = orch.list_index_scopes(ALPHA)?.is_empty();
    let cleared = orch.configure_knowledge_boundary(
        &BoundarySettingsDraft {
            project_id: ALPHA,
            opted_out: false,
            analytics_consent: true,
            actor: "owner",
        },
        &clock,
        &redactor,
    )?;
    let index_after_clear = orch
        .index_project_snapshot(&snapshot, &clock, &redactor)
        .is_ok();
    let opt_out_ok = defaults_ok
        && opted_index_refused
        && opted_rebuild_refused
        && opted_search_refused
        && opted_listing_empty
        && !cleared.opted_out
        && cleared.analytics_consent
        && index_after_clear;
    for (project, opted_out, analytics_consent) in [(OWNER, false, true), (DELTA, true, true)] {
        orch.configure_knowledge_boundary(
            &BoundarySettingsDraft {
                project_id: project,
                opted_out,
                analytics_consent,
                actor: "owner",
            },
            &clock,
            &redactor,
        )?;
    }

    // Records across the knowledge layers plus a preference awaiting global
    // promotion. The expiry fixture content carries the canary, which must be
    // redacted before persistence.
    let canary_content = format!("explicit expiring content {CANARY}");
    let mut keep = knowledge_draft(
        ALPHA,
        "keep-persistent",
        KnowledgeLayer::ProjectKnowledge,
        "project:project-alpha",
        "Keep persistent",
        "keep persistent content",
    );
    keep.retention = RetentionClass::Persistent;
    keep.user_authored = false;
    orch.save_knowledge_record(&keep, &clock, &redactor)?;
    let mut global_keep = knowledge_draft(
        "global",
        "global-keep",
        KnowledgeLayer::GlobalMemory,
        "global",
        "Global keep",
        "global keep content",
    );
    global_keep.retention = RetentionClass::Persistent;
    global_keep.user_authored = false;
    orch.save_knowledge_record(&global_keep, &clock, &redactor)?;
    let mut explicit = knowledge_draft(
        ALPHA,
        "exp-explicit",
        KnowledgeLayer::ProjectKnowledge,
        "project:project-alpha",
        "Explicit expiry",
        &canary_content,
    );
    explicit.retention = RetentionClass::Persistent;
    explicit.expires_at = Some(NOW + 5);
    explicit.user_authored = false;
    orch.save_knowledge_record(&explicit, &clock, &redactor)?;
    let mut session = knowledge_draft(
        ALPHA,
        "exp-session",
        KnowledgeLayer::TemporarySessionContext,
        "project:project-alpha",
        "Session expiry",
        "session expiry content",
    );
    session.retention = RetentionClass::Session;
    session.user_authored = false;
    orch.save_knowledge_record(&session, &clock, &redactor)?;
    let mut sensitive_session = knowledge_draft(
        ALPHA,
        "sensitive-session",
        KnowledgeLayer::AgentAssignmentContext,
        "project:project-alpha",
        "Sensitive session",
        "sensitive session content",
    );
    sensitive_session.retention = RetentionClass::Session;
    sensitive_session.sensitivity = Sensitivity::Sensitive;
    sensitive_session.user_authored = false;
    orch.save_knowledge_record(&sensitive_session, &clock, &redactor)?;
    let mut task_record = knowledge_draft(
        ALPHA,
        "exp-task",
        KnowledgeLayer::RetainedTaskState,
        "project:project-alpha",
        "Task expiry",
        "task expiry content",
    );
    task_record.retention = RetentionClass::Task;
    task_record.user_authored = false;
    orch.save_knowledge_record(&task_record, &clock, &redactor)?;
    let mut artifact = knowledge_draft(
        ALPHA,
        "exp-project",
        KnowledgeLayer::RetainedArtifact,
        "project:project-alpha",
        "Project expiry",
        "project expiry content",
    );
    artifact.retention = RetentionClass::Project;
    artifact.user_authored = false;
    orch.save_knowledge_record(&artifact, &clock, &redactor)?;
    let mut restricted = knowledge_draft(
        ALPHA,
        "restricted-export",
        KnowledgeLayer::ProjectKnowledge,
        "project:project-alpha",
        "Restricted export",
        "restricted export content",
    );
    restricted.retention = RetentionClass::Persistent;
    restricted.sensitivity = Sensitivity::Restricted;
    restricted.user_authored = false;
    orch.save_knowledge_record(&restricted, &clock, &redactor)?;
    let captured = orch.capture_preference(
        &PreferenceCapture {
            project_id: ALPHA,
            preference_id: "pref-keep",
            knowledge_id: "pref-record",
            title: "Tab style",
            signal: PreferenceSignal {
                text: "prefer tabs over spaces".to_string(),
                explicit: true,
                repetitions: 1,
            },
            action: PreferenceAction::SaveGlobally,
            promotion_request_id: Some("req-keep"),
            target_knowledge_id: Some("global-pref"),
        },
        &clock,
        &redactor,
    )?;
    for (project, id, title, content) in [
        (BETA, "beta-record", "Beta record", "beta record content"),
        (
            GAMMA,
            "gamma-record",
            "Gamma record",
            "gamma record content",
        ),
        (
            DELTA,
            "delta-record",
            "Delta record",
            "delta record content",
        ),
    ] {
        let record = knowledge_draft(
            project,
            id,
            KnowledgeLayer::ProjectKnowledge,
            match project {
                BETA => "project:project-beta",
                GAMMA => "project:project-gamma",
                _ => "project:project-delta",
            },
            title,
            content,
        );
        orch.save_knowledge_record(&record, &clock, &redactor)?;
    }

    // Redacted export at the explicit expiry boundary with fixed exclusion
    // counters, audit row, read-only behavior and duplicate-id refusal.
    clock.advance(5);
    let records_before = orch.list_knowledge_records(ALPHA, 64)?;
    let exported =
        orch.export_project_knowledge(ALPHA, "export-1", "owner", false, &clock, &redactor)?;
    let exported_ids: Vec<&str> = exported
        .exported_records
        .iter()
        .map(|record| record.knowledge_id.as_str())
        .collect();
    let records_after = orch.list_knowledge_records(ALPHA, 64)?;
    let duplicate_refused = error_label(
        orch.export_project_knowledge(ALPHA, "export-1", "owner", false, &clock, &redactor),
    ) == "knowledge_export_exists";
    let with_sensitive =
        orch.export_project_knowledge(ALPHA, "export-2", "owner", true, &clock, &redactor)?;
    let export_ok = exported_ids
        == vec![
            "exp-project",
            "exp-session",
            "exp-task",
            "keep-persistent",
            "pref-record",
        ]
        && exported.excluded_expired_count == 1
        && exported.excluded_sensitive_count == 1
        && exported.excluded_restricted_count == 1
        && exported.excluded_quarantined_count == 0
        && exported.index_scopes.len() == 1
        && exported.index_scopes[0].entry_count == 4
        && exported.index_scopes[0].file_count == 2
        && exported.index_scopes[0].symbol_count == 2
        && exported.exclusions.is_empty()
        && exported.audit.kind == "project"
        && exported.audit.record_count == 5
        && exported.audit.excluded_count == 3
        && exported.audit.actor == "owner"
        && records_before == records_after
        && duplicate_refused
        && with_sensitive.exported_records.len() == 6
        && with_sensitive.excluded_sensitive_count == 0
        && with_sensitive.excluded_restricted_count == 1;

    // One-sided consent and threshold suppression, then the aggregate-only
    // WP10/WP14 boundary export.
    let one_sided = orch.export_knowledge_aggregate(
        &AggregateExportRequest {
            requester_project: OWNER,
            export_id: "agg-one-sided",
            contributing_projects: &[ALPHA, GAMMA, BETA, DELTA],
            min_group_size: Some(2),
            actor: "owner",
        },
        &clock,
        &redactor,
    )?;
    let one_sided_ok = one_sided.below_threshold
        && one_sided.included_projects == vec![ALPHA.to_string()]
        && one_sided.excluded_projects
            == vec![BETA.to_string(), DELTA.to_string(), GAMMA.to_string()]
        && one_sided.total_records == 0
        && one_sided.audit.is_none();
    let missing_consent = error_label(orch.export_knowledge_aggregate(
        &AggregateExportRequest {
            requester_project: "project-none",
            export_id: "agg-none",
            contributing_projects: &[ALPHA],
            min_group_size: Some(1),
            actor: "owner",
        },
        &clock,
        &redactor,
    )) == "knowledge_consent_missing";
    let threshold_required = error_label(orch.export_knowledge_aggregate(
        &AggregateExportRequest {
            requester_project: OWNER,
            export_id: "agg-no-threshold",
            contributing_projects: &[ALPHA],
            min_group_size: None,
            actor: "owner",
        },
        &clock,
        &redactor,
    )) == "knowledge_threshold_required";
    orch.configure_knowledge_boundary(
        &BoundarySettingsDraft {
            project_id: BETA,
            opted_out: false,
            analytics_consent: true,
            actor: "owner",
        },
        &clock,
        &redactor,
    )?;
    let aggregate = orch.export_knowledge_aggregate(
        &AggregateExportRequest {
            requester_project: OWNER,
            export_id: "agg-1",
            contributing_projects: &[ALPHA, BETA, GAMMA, DELTA],
            min_group_size: Some(2),
            actor: "owner",
        },
        &clock,
        &redactor,
    )?;
    let layer_counts: Vec<(&str, u64)> = aggregate
        .records_by_layer
        .iter()
        .map(|row| (row.layer, row.count))
        .collect();
    let aggregate_duplicate = error_label(orch.export_knowledge_aggregate(
        &AggregateExportRequest {
            requester_project: OWNER,
            export_id: "agg-1",
            contributing_projects: &[ALPHA, BETA],
            min_group_size: Some(2),
            actor: "owner",
        },
        &clock,
        &redactor,
    )) == "knowledge_export_exists";
    let aggregate_below = orch.export_knowledge_aggregate(
        &AggregateExportRequest {
            requester_project: OWNER,
            export_id: "agg-below",
            contributing_projects: &[ALPHA, BETA],
            min_group_size: Some(3),
            actor: "owner",
        },
        &clock,
        &redactor,
    )?;
    let aggregate_ok = !aggregate.below_threshold
        && aggregate.included_projects == vec![ALPHA.to_string(), BETA.to_string()]
        && aggregate.excluded_projects == vec![DELTA.to_string(), GAMMA.to_string()]
        && aggregate.total_records == 6
        && layer_counts
            == vec![
                ("global_memory", 0),
                ("project_knowledge", 3),
                ("retained_task_state", 1),
                ("temporary_session_context", 1),
                ("agent_assignment_context", 0),
                ("retained_artifact", 1),
            ]
        && aggregate.verified_records == 5
        && aggregate.unverified_records == 1
        && aggregate.audit.as_ref().is_some_and(|audit| {
            audit.kind == "aggregate" && audit.record_count == 6 && audit.excluded_count == 2
        })
        && aggregate_duplicate
        && aggregate_below.below_threshold
        && aggregate_below.total_records == 0
        && aggregate_below.audit.is_none();
    let consent_ok = one_sided_ok && missing_consent && threshold_required;

    // Retention policy, fixed expiry precedence across layers, closed review,
    // declined promotion and persistent/global preservation.
    let invalid_policy = error_label(orch.set_knowledge_retention_policy(
        &RetentionPolicyDraft {
            project_id: ALPHA,
            policy: RetentionPolicy {
                session_ttl_seconds: 0,
                task_ttl_seconds: 120,
                project_ttl_seconds: 300,
            },
            actor: "owner",
        },
        &clock,
        &redactor,
    )) == "knowledge_input";
    orch.set_knowledge_retention_policy(
        &RetentionPolicyDraft {
            project_id: ALPHA,
            policy: RetentionPolicy {
                session_ttl_seconds: 60,
                task_ttl_seconds: 120,
                project_ttl_seconds: 300,
            },
            actor: "owner",
        },
        &clock,
        &redactor,
    )?;
    let stored_policy = orch.knowledge_retention_policy(ALPHA)?;
    let first = orch.apply_knowledge_retention(ALPHA, "owner", false, &clock, &redactor)?;
    clock.set(NOW + 60);
    let second = orch.apply_knowledge_retention(ALPHA, "owner", true, &clock, &redactor)?;
    clock.set(NOW + 300);
    let third = orch.apply_knowledge_retention(ALPHA, "owner", true, &clock, &redactor)?;
    let empty_purge = orch.apply_knowledge_retention(ALPHA, "owner", true, &clock, &redactor)?;
    let reviews = orch.list_knowledge_reviews(ALPHA, 64)?;
    let closed_review = reviews
        .iter()
        .find(|review| review.knowledge_id == "sensitive-session");
    let promotions = orch.list_knowledge_promotion_requests(ALPHA, 64)?;
    let preferences = orch.list_knowledge_preferences(ALPHA, 64)?;
    let retention_ok = captured.wrote_knowledge_record
        && invalid_policy
        && stored_policy
            .as_ref()
            .is_some_and(|stored| stored.policy.project_ttl_seconds == 300)
        && first.purged_ids == vec!["exp-explicit".to_string()]
        && first.removed_explicit_expiry == 1
        && second.purged_ids == vec!["exp-session".to_string(), "sensitive-session".to_string()]
        && second.removed_session == 2
        && second.closed_reviews == 1
        && third.purged_ids
            == vec![
                "exp-project".to_string(),
                "exp-task".to_string(),
                "pref-record".to_string(),
            ]
        && third.removed_task == 1
        && third.removed_project == 2
        && third.declined_promotions == 1
        && empty_purge.removed_records == 0
        && third.remaining_records == 2
        && closed_review.is_some_and(|review| {
            review.status == "closed"
                && review.decision.as_deref() == Some("delete_entry")
                && review.actor.as_deref() == Some("owner")
        })
        && promotions.len() == 1
        && promotions[0].status == "declined"
        && preferences[0].status == "declined"
        && orch.get_knowledge_record(ALPHA, "keep-persistent").is_ok()
        && orch.get_knowledge_record("global", "global-keep").is_ok();

    // Authorization-gated project deletion of one project with preserved log
    // and untouched other projects.
    let deletion_refused =
        error_label(orch.delete_project_knowledge(DELTA, "owner", false, &clock, &redactor))
            == "knowledge_delete_authorization_required";
    let deleted = orch.delete_project_knowledge(DELTA, "owner", true, &clock, &redactor)?;
    let repeated = orch.delete_project_knowledge(DELTA, "owner", true, &clock, &redactor)?;
    let delta_settings = orch.knowledge_boundary_settings(DELTA)?;
    let project_deletion_ok = deletion_refused
        && deleted.deleted_records == 1
        && deleted.deleted_boundary_settings == 1
        && deleted.deletion_log_entries == 1
        && repeated.deleted_records == 0
        && repeated.deleted_boundary_settings == 0
        && !delta_settings.opted_out
        && !delta_settings.analytics_consent
        && delta_settings.updated_by.is_none()
        && orch.list_knowledge_records(DELTA, 64)?.is_empty()
        && orch.list_knowledge_records(ALPHA, 64)?.len() == 2
        && orch.list_knowledge_records(BETA, 64)?.len() == 1
        && orch.get_knowledge_record("global", "global-keep").is_ok();

    let task_after = orch.database().get_task(ALPHA, "retention-task")?;
    let read_only_ok = task_before == task_after;
    let canary_absent = !db_bytes_contain(&db_path, CANARY);

    let mut out = serde_json::Map::new();
    out.insert(
        "contract_version".into(),
        json!(ORCHESTRATOR_CONTRACT_VERSION),
    );
    out.insert(
        "knowledge_contract_version".into(),
        json!(KNOWLEDGE_CONTRACT_VERSION),
    );
    out.insert(
        "schema_version".into(),
        json!(impkeeper_core::DB_SCHEMA_VERSION),
    );
    out.insert(
        "exported_count".into(),
        json!(exported.exported_records.len()),
    );
    out.insert(
        "excluded_expired_count".into(),
        json!(exported.excluded_expired_count),
    );
    out.insert(
        "excluded_sensitive_count".into(),
        json!(exported.excluded_sensitive_count),
    );
    out.insert(
        "excluded_restricted_count".into(),
        json!(exported.excluded_restricted_count),
    );
    out.insert(
        "aggregate_total_records".into(),
        json!(aggregate.total_records),
    );
    out.insert(
        "aggregate_included_count".into(),
        json!(aggregate.included_projects.len()),
    );
    out.insert(
        "aggregate_excluded_count".into(),
        json!(aggregate.excluded_projects.len()),
    );
    out.insert(
        "purged_records".into(),
        json!(first.removed_records + second.removed_records + third.removed_records),
    );
    out.insert("deleted_records".into(), json!(deleted.deleted_records));
    for (key, value) in [
        ("opt_out_ok", opt_out_ok),
        ("export_ok", export_ok),
        ("consent_ok", consent_ok),
        ("aggregate_ok", aggregate_ok),
        ("retention_ok", retention_ok),
        ("project_deletion_ok", project_deletion_ok),
        ("read_only_ok", read_only_ok),
        ("canary_absent", canary_absent),
    ] {
        out.insert(key.into(), json!(value));
    }
    Ok(Value::Object(out))
}

fn knowledge_telemetry() -> Result<Value, Box<dyn std::error::Error>> {
    const ALPHA: &str = "project-alpha";
    const BETA: &str = "project-beta";
    const CANARY: &str = "fixture-knowledge-canary-wp08";
    const SOURCE: &str = include_str!("../../../fixtures/knowledge/telemetry_boundary.json");
    const BETA_SOURCE: &str = include_str!("../../../fixtures/knowledge/project_beta.json");

    let dir = tempfile::tempdir()?;
    let db_path = dir.path().join("knowledge-telemetry.sqlite");
    let clock = FixedClock::new(NOW);
    let empty = Redactor::empty();
    let redactor = Redactor::new([CANARY])?;
    let mut orch = new_orchestrator(&db_path, &clock)?;
    orch.database_mut()
        .create_task(ALPHA, "telemetry-task", &clock, &empty)?;
    let task_before = orch.database().get_task(ALPHA, "telemetry-task")?;
    let snapshot = parse_project_snapshot(SOURCE)?;
    let index = orch.index_project_snapshot(&snapshot, &clock, &redactor)?;
    let freshness = orch.index_freshness(&snapshot)?;

    // Index telemetry observations for index and freshness actions.
    let index_record = orch.record_index_telemetry(
        &IndexTelemetryDraft {
            project_id: ALPHA.to_string(),
            task_id: Some("telemetry-task".to_string()),
            branch: "main".to_string(),
            worktree: "main".to_string(),
            action: IndexTelemetryAction::Index,
            entry_count: index.entry_count as u32,
            file_count: index.file_count as u32,
            symbol_count: index.symbol_count as u32,
            exclusion_count: index.exclusion_count as u32,
            invalidation_count: index.invalidation.len() as u32,
            fresh: None,
        },
        &clock,
        &redactor,
    )?;
    let freshness_record = orch.record_index_telemetry(
        &IndexTelemetryDraft {
            project_id: ALPHA.to_string(),
            task_id: None,
            branch: "main".to_string(),
            worktree: "main".to_string(),
            action: IndexTelemetryAction::Freshness,
            entry_count: 0,
            file_count: 0,
            symbol_count: 0,
            exclusion_count: 0,
            invalidation_count: 0,
            fresh: Some(freshness.fresh),
        },
        &clock,
        &redactor,
    )?;

    // Retrieval telemetry for disabled, scorer-missing and fixture-scorer
    // semantic states, derived from real search responses without query text.
    let disabled_request =
        knowledge_search_request(ALPHA, "telemetry probe", vec![RetrievalKind::FullText]);
    let disabled_response = orch.search_project_knowledge(&disabled_request, &[])?;
    let disabled_draft = derive_retrieval_telemetry_draft(&disabled_request, &disabled_response)?;
    let disabled_record = orch.record_retrieval_telemetry(&disabled_draft, &clock, &redactor)?;
    let mut scorer_request = knowledge_search_request(
        ALPHA,
        "telemetry probe",
        vec![RetrievalKind::Semantic, RetrievalKind::FullText],
    );
    scorer_request.semantic_enabled = true;
    let missing_response = orch.search_project_knowledge(&scorer_request, &[])?;
    let missing_draft = derive_retrieval_telemetry_draft(&scorer_request, &missing_response)?;
    let missing_record = orch.record_retrieval_telemetry(&missing_draft, &clock, &redactor)?;
    let scorer = FixtureSemanticScorer;
    let scored_response =
        orch.search_project_knowledge_with_scorer(&scorer_request, &[], Some(&scorer))?;
    let scored_draft = derive_retrieval_telemetry_draft(&scorer_request, &scored_response)?;
    let scored_record = orch.record_retrieval_telemetry(&scored_draft, &clock, &redactor)?;

    let recording_ok = index_record.seq == 1
        && freshness_record.seq == 2
        && index_record.recorded_at == NOW
        && index_record.entry_count == index.entry_count as u32
        && index_record.file_count == index.file_count as u32
        && index_record.symbol_count == index.symbol_count as u32
        && index_record.exclusion_count == index.exclusion_count as u32
        && freshness_record.fresh == Some(freshness.fresh)
        && freshness.fresh
        && disabled_record.semantic_state == RetrievalSemanticState::Disabled
        && missing_record.semantic_state == RetrievalSemanticState::ScorerMissing
        && scored_record.semantic_state == RetrievalSemanticState::FixtureSemanticScorer
        && scored_record.kinds == vec![RetrievalKind::FullText, RetrievalKind::Semantic]
        && disabled_record.query_length == "telemetry probe".chars().count() as u32
        && disabled_record.returned_count as usize == disabled_response.hits.len()
        && disabled_record.estimated_tokens == disabled_response.estimated_tokens
        && scored_record.external_requests_issued == 0
        && scored_response.external_requests_issued == 0;

    // Bounded listing pages, invalid limit refusal and empty other-project list.
    let first_page = orch.list_knowledge_index_telemetry(ALPHA, 0, 1)?;
    let second_page = orch.list_knowledge_index_telemetry(
        ALPHA,
        first_page.first().map_or(0, |record| record.seq),
        1,
    )?;
    let retrieval_list = orch.list_knowledge_retrieval_telemetry(ALPHA, 0, 16)?;
    let invalid_limit = error_label(orch.list_knowledge_index_telemetry(ALPHA, 0, 0))
        == "knowledge_telemetry_limit";
    let beta_empty = orch.list_knowledge_index_telemetry(BETA, 0, 16)?.is_empty();
    let listing_ok = first_page.len() == 1
        && first_page[0].seq == 1
        && second_page.len() == 1
        && second_page[0].seq == 2
        && retrieval_list.len() == 3
        && retrieval_list
            .windows(2)
            .all(|pair| pair[0].seq < pair[1].seq)
        && invalid_limit
        && beta_empty;

    let pre_summary = orch.knowledge_telemetry_summary(ALPHA)?;
    let actions: Vec<(String, u32)> = pre_summary
        .index_actions
        .iter()
        .map(|row| (row.label.clone(), row.count))
        .collect();
    let states: Vec<(String, u32)> = pre_summary
        .semantic_states
        .iter()
        .map(|row| (row.label.clone(), row.count))
        .collect();
    let summary_ok = pre_summary.index_observation_count == 2
        && pre_summary.retrieval_observation_count == 3
        && pre_summary.index_entry_count_total == index.entry_count as u32
        && pre_summary.index_file_count_total == index.file_count as u32
        && pre_summary.index_symbol_count_total == index.symbol_count as u32
        && pre_summary.index_exclusion_count_total == index.exclusion_count as u32
        && pre_summary.index_fresh_observations == 1
        && pre_summary.index_stale_observations == 0
        && pre_summary.retrieval_returned_count_total
            == disabled_record.returned_count
                + missing_record.returned_count
                + scored_record.returned_count
        && pre_summary.retrieval_estimated_tokens_total
            == disabled_record.estimated_tokens
                + missing_record.estimated_tokens
                + scored_record.estimated_tokens
        && pre_summary.external_requests_issued_total == 0
        && actions
            == vec![
                ("index".to_string(), 1),
                ("rebuild".to_string(), 0),
                ("prune".to_string(), 0),
                ("freshness".to_string(), 1),
            ]
        && states
            == vec![
                ("disabled".to_string(), 1),
                ("scorer_missing".to_string(), 1),
                ("fixture_semantic_scorer".to_string(), 1),
            ];

    // Explicit pruning keeps newer rows and removes older ones of both tables.
    clock.set(NOW + 10);
    let rebuild_record = orch.record_index_telemetry(
        &IndexTelemetryDraft {
            project_id: ALPHA.to_string(),
            task_id: None,
            branch: "main".to_string(),
            worktree: "main".to_string(),
            action: IndexTelemetryAction::Rebuild,
            entry_count: index.entry_count as u32,
            file_count: index.file_count as u32,
            symbol_count: index.symbol_count as u32,
            exclusion_count: index.exclusion_count as u32,
            invalidation_count: 0,
            fresh: None,
        },
        &clock,
        &redactor,
    )?;
    let pruned = orch.prune_knowledge_telemetry(
        &TelemetryPruneDraft {
            project_id: ALPHA,
            before_unix_seconds: NOW + 5,
            actor: "owner",
        },
        &clock,
        &redactor,
    )?;
    let repeat_prune = orch.prune_knowledge_telemetry(
        &TelemetryPruneDraft {
            project_id: ALPHA,
            before_unix_seconds: NOW + 5,
            actor: "owner",
        },
        &clock,
        &redactor,
    )?;
    let remaining_index = orch.list_knowledge_index_telemetry(ALPHA, 0, 16)?;
    let remaining_retrieval = orch.list_knowledge_retrieval_telemetry(ALPHA, 0, 16)?;
    let post_summary = orch.knowledge_telemetry_summary(ALPHA)?;
    let prune_ok = rebuild_record.seq == 3
        && pruned.removed_index_telemetry == 2
        && pruned.removed_retrieval_telemetry == 3
        && pruned.pruned_at == NOW + 10
        && repeat_prune.removed_index_telemetry == 0
        && repeat_prune.removed_retrieval_telemetry == 0
        && remaining_index.len() == 1
        && remaining_index[0].action == IndexTelemetryAction::Rebuild
        && remaining_retrieval.is_empty()
        && post_summary.index_observation_count == 1
        && post_summary.retrieval_observation_count == 0;

    // Cross-project probe: a canary-shaped query term is never stored and
    // project B's responses, telemetry and summary never include project A.
    let beta_snapshot = parse_project_snapshot(BETA_SOURCE)?;
    orch.index_project_snapshot(&beta_snapshot, &clock, &redactor)?;
    let beta_entry_count = beta_snapshot.files.len() as u32;
    let beta_index_record = orch.record_index_telemetry(
        &IndexTelemetryDraft {
            project_id: BETA.to_string(),
            task_id: Some("beta-task".to_string()),
            branch: "main".to_string(),
            worktree: "main".to_string(),
            action: IndexTelemetryAction::Index,
            entry_count: beta_entry_count,
            file_count: beta_snapshot.files.len() as u32,
            symbol_count: 0,
            exclusion_count: 0,
            invalidation_count: 0,
            fresh: None,
        },
        &clock,
        &redactor,
    )?;
    let mut beta_request = knowledge_search_request(
        BETA,
        &format!("beta_entry alpha-only-marker {CANARY}"),
        vec![RetrievalKind::FullText],
    );
    beta_request.scope.task_id = Some("beta-task".to_string());
    let beta_response = orch.search_project_knowledge(&beta_request, &[])?;
    let beta_draft = derive_retrieval_telemetry_draft(&beta_request, &beta_response)?;
    let beta_retrieval_record = orch.record_retrieval_telemetry(&beta_draft, &clock, &redactor)?;
    let beta_summary = orch.knowledge_telemetry_summary(BETA)?;
    let beta_listing =
        serde_json::to_string(&orch.list_knowledge_retrieval_telemetry(BETA, 0, 16)?)?;
    let beta_summary_json = serde_json::to_string(&beta_summary)?;
    let beta_serialized = serde_json::to_string(&beta_response)?;
    let cross_project_ok = !beta_response.hits.is_empty()
        && beta_response.hits.iter().all(|hit| hit.project_id == BETA)
        && !beta_serialized.contains(CANARY)
        && !beta_serialized.contains("alpha-only-marker")
        && beta_index_record.project_id == BETA
        && beta_retrieval_record.task_id.as_deref() == Some("beta-task")
        && beta_retrieval_record.returned_count as usize == beta_response.hits.len()
        && !beta_listing.contains("project-alpha")
        && !beta_listing.contains("telemetry-task")
        && !beta_summary_json.contains("project-alpha")
        && !beta_summary_json.contains("telemetry-task")
        && beta_summary.index_observation_count == 1
        && beta_summary.retrieval_observation_count == 1
        && beta_summary.index_entry_count_total == beta_entry_count
        && beta_summary.retrieval_returned_count_total == beta_response.hits.len() as u32;

    // Deterministic fuzz probes: identical inputs derive identical drafts,
    // unknown-language parsing stays conservative and canary-shaped task
    // tokens are refused before any row is written.
    let repeat_a = derive_retrieval_telemetry_draft(&disabled_request, &disabled_response)?;
    let repeat_b = derive_retrieval_telemetry_draft(&disabled_request, &disabled_response)?;
    let deterministic_derivation =
        repeat_a == repeat_b && validate_retrieval_telemetry_draft(&repeat_a).is_ok();
    let unknown_source = r#"{"project_id":"project-alpha","branch":"main","worktree":"main","revision":"rev-unknown","files":[{"path":"notes/unknown.xyz","language":"unknown","content":"plain notes without symbols\n","revision":"r1"}],"pending_edits":[],"explicit_exclusions":[]}"#;
    let unknown_snapshot = parse_project_snapshot(unknown_source)?;
    let unknown_build = build_project_index(&unknown_snapshot)?;
    let unknown_conservative = unknown_build.entries.len() == 1
        && unknown_build.entries[0].symbol_name.is_none()
        && unknown_build.entries[0].imports.is_empty();
    let canary_task_refused = error_label(orch.record_index_telemetry(
        &IndexTelemetryDraft {
            project_id: ALPHA.to_string(),
            task_id: Some(CANARY.to_string()),
            branch: "main".to_string(),
            worktree: "main".to_string(),
            action: IndexTelemetryAction::Index,
            entry_count: 1,
            file_count: 1,
            symbol_count: 0,
            exclusion_count: 0,
            invalidation_count: 0,
            fresh: None,
        },
        &clock,
        &redactor,
    )) == "knowledge_redaction";
    let fuzz_ok = deterministic_derivation && unknown_conservative && canary_task_refused;

    // Semantic-backend status probe and project deletion including telemetry.
    let status = orch.semantic_backend_status()?;
    let pure_status = impkeeper_knowledge::semantic_backend_status();
    let semantic_status_ok = status == pure_status
        && !status.default_enabled
        && !status.requires_embedding_service
        && !status.allows_model_download
        && !status.vector_service_required
        && status.scorer_mode == "fixture_only"
        && status.external_requests_issued == 0;
    let deletion_refused =
        error_label(orch.delete_project_knowledge(BETA, "owner", false, &clock, &redactor))
            == "knowledge_delete_authorization_required";
    let deleted = orch.delete_project_knowledge(BETA, "owner", true, &clock, &redactor)?;
    let repeated = orch.delete_project_knowledge(BETA, "owner", true, &clock, &redactor)?;
    let project_deletion_ok = deletion_refused
        && deleted.deleted_records == 0
        && deleted.deleted_index_entries > 0
        && deleted.deleted_index_telemetry == 1
        && deleted.deleted_retrieval_telemetry == 1
        && repeated.deleted_index_telemetry == 0
        && repeated.deleted_retrieval_telemetry == 0
        && orch.list_knowledge_index_telemetry(BETA, 0, 16)?.is_empty()
        && orch
            .list_knowledge_retrieval_telemetry(BETA, 0, 16)?
            .is_empty()
        && orch
            .knowledge_telemetry_summary(ALPHA)?
            .index_observation_count
            == 1;

    let task_after = orch.database().get_task(ALPHA, "telemetry-task")?;
    let read_only_ok = task_before == task_after;
    let canary_absent = !db_bytes_contain(&db_path, CANARY);

    let mut out = serde_json::Map::new();
    out.insert(
        "contract_version".into(),
        json!(ORCHESTRATOR_CONTRACT_VERSION),
    );
    out.insert(
        "knowledge_contract_version".into(),
        json!(KNOWLEDGE_CONTRACT_VERSION),
    );
    out.insert(
        "schema_version".into(),
        json!(impkeeper_core::DB_SCHEMA_VERSION),
    );
    out.insert("index_entry_count".into(), json!(index.entry_count));
    out.insert(
        "pre_prune_index_observations".into(),
        json!(pre_summary.index_observation_count),
    );
    out.insert(
        "pre_prune_retrieval_observations".into(),
        json!(pre_summary.retrieval_observation_count),
    );
    out.insert(
        "removed_index_telemetry".into(),
        json!(pruned.removed_index_telemetry),
    );
    out.insert(
        "removed_retrieval_telemetry".into(),
        json!(pruned.removed_retrieval_telemetry),
    );
    out.insert(
        "post_prune_index_observations".into(),
        json!(post_summary.index_observation_count),
    );
    out.insert(
        "deleted_index_telemetry".into(),
        json!(deleted.deleted_index_telemetry),
    );
    out.insert(
        "deleted_retrieval_telemetry".into(),
        json!(deleted.deleted_retrieval_telemetry),
    );
    for (key, value) in [
        ("recording_ok", recording_ok),
        ("listing_ok", listing_ok),
        ("summary_ok", summary_ok),
        ("prune_ok", prune_ok),
        ("project_deletion_ok", project_deletion_ok),
        ("semantic_status_ok", semantic_status_ok),
        ("cross_project_ok", cross_project_ok),
        ("fuzz_ok", fuzz_ok),
        ("read_only_ok", read_only_ok),
        ("canary_absent", canary_absent),
    ] {
        out.insert(key.into(), json!(value));
    }
    Ok(Value::Object(out))
}

fn extension_registry() -> Result<Value, Box<dyn std::error::Error>> {
    use impkeeper_orchestrator::{
        ActivationState, Availability, CatalogFilter, ExtensionActivationRequest,
        ExtensionInstallRequest, ExtensionKey, ExtensionProjectDeletion, ExtensionReviewRequest,
        ExtensionScopeChange, FileKind, InstallScope, InstallState, InstallTarget, PackageSnapshot,
        ScopeContext, ScopeKind, ScopeRef, parse_package_snapshot,
    };

    const ALPHA: &str = "project-alpha";
    const BETA: &str = "project-beta";
    const CANARY: &str = "ALPHA-EXT-CANARY-0001";
    const SENTINEL_PATH: &str = "/tmp/ALPHA-EXT-SENTINEL-DO-NOT-RUN";
    const SKILL_ALPHA: &str = include_str!("../../../fixtures/extensions/skill_alpha.json");
    const SKILL_BETA: &str = include_str!("../../../fixtures/extensions/skill_beta.json");
    const SKILL_GLOBAL: &str = include_str!("../../../fixtures/extensions/skill_global.json");
    const TOOL_ALPHA: &str = include_str!("../../../fixtures/extensions/tool_alpha_linter.json");

    fn foreign_counts(path: &Path) -> Result<Vec<(String, i64)>, Box<dyn std::error::Error>> {
        let conn = rusqlite::Connection::open(path)?;
        let mut stmt = conn.prepare(
            "SELECT name FROM sqlite_master WHERE type = 'table'
             AND name NOT LIKE 'extension_%' AND name NOT LIKE 'sqlite_%' ORDER BY name",
        )?;
        let names = stmt
            .query_map([], |row| row.get::<_, String>(0))?
            .collect::<Result<Vec<_>, _>>()?;
        let mut counts = Vec::new();
        for name in names {
            let count: i64 =
                conn.query_row(&format!("SELECT COUNT(*) FROM \"{name}\""), [], |row| {
                    row.get(0)
                })?;
            counts.push((name, count));
        }
        Ok(counts)
    }

    let dir = tempfile::tempdir()?;
    let db_path = dir.path().join("extension-registry.sqlite");
    let clock = FixedClock::new(NOW);
    let empty = Redactor::empty();
    let mut orch = new_orchestrator(&db_path, &clock)?;
    let alpha = parse_package_snapshot(SKILL_ALPHA)?;
    let beta = parse_package_snapshot(SKILL_BETA)?;
    let global = parse_package_snapshot(SKILL_GLOBAL)?;
    let tool = parse_package_snapshot(TOOL_ALPHA)?;
    let alpha_key = ExtensionKey {
        scope: InstallScope::Project,
        extension_id: "alpha-review",
        version: "1.0.0",
    };
    let global_key = ExtensionKey {
        scope: InstallScope::Global,
        extension_id: "global-style",
        version: "1.0.0",
    };
    let tool_key = ExtensionKey {
        scope: InstallScope::Project,
        extension_id: "alpha-linter",
        version: "0.3.0",
    };
    let alpha_ctx = ScopeContext::project(ALPHA);
    let beta_ctx = ScopeContext::project(BETA);
    let no_filter = CatalogFilter::default();

    // Empty tables: exposure is empty and a task flow still works.
    let empty_exposure_ok = orch
        .extension_exposure(&alpha_ctx, &no_filter)?
        .items
        .is_empty()
        && orch
            .list_extension_catalog(&alpha_ctx, &no_filter)?
            .is_empty();
    orch.database_mut()
        .create_task(ALPHA, "extension-task", &clock, &empty)?;
    let task_before = orch.database().get_task(ALPHA, "extension-task")?;
    let foreign_before = foreign_counts(&db_path)?;

    // Install: everything records installed_disabled and grants nothing.
    let install = |orch: &mut Orchestrator,
                   target: InstallTarget<'_>,
                   snapshot: &PackageSnapshot|
     -> Result<bool, Box<dyn std::error::Error>> {
        let outcome = orch.install_extension_package(
            &ExtensionInstallRequest {
                target,
                snapshot,
                actor: "owner",
            },
            &clock,
            &empty,
        )?;
        Ok(outcome.record.state == InstallState::InstalledDisabled && !outcome.already_installed)
    };
    let installs_ok = install(&mut orch, InstallTarget::Project(ALPHA), &alpha)?
        && install(&mut orch, InstallTarget::Project(BETA), &beta)?
        && install(&mut orch, InstallTarget::Global, &global)?
        && install(&mut orch, InstallTarget::Project(ALPHA), &tool)?;
    let reinstall = orch.install_extension_package(
        &ExtensionInstallRequest {
            target: InstallTarget::Project(ALPHA),
            snapshot: &alpha,
            actor: "owner",
        },
        &clock,
        &empty,
    )?;
    let alpha_install = orch.get_extension_install(ALPHA, &alpha_key)?;
    let alpha_visible_installs = orch.list_extension_installs(ALPHA, 16)?.len();
    let install_ok = installs_ok
        && reinstall.already_installed
        && alpha_install.integrity_digest == alpha.integrity_digest
        && alpha_install.file_count == 3
        && alpha_visible_installs == 3
        && orch.list_extension_activations(ALPHA, 16)?.is_empty();

    // Integrity, tamper and validation refusals leave no partial write.
    let installs_before = orch.list_extension_installs(ALPHA, 64)?.len();
    let mut tampered = alpha.clone();
    tampered.skill_md = tampered.skill_md.replace("severity", "colour");
    let mut renamed_path = alpha.clone();
    renamed_path.files[0].path = "../escape.sh".to_string();
    let mut oversize = alpha.clone();
    oversize.skill_md.push_str(&"x".repeat(70 * 1024));
    let broken_frontmatter = PackageSnapshot::assemble(
        alpha.manifest.clone(),
        "---\nname: alpha-review\nrun: rm\n---\nbody\n",
        &[("scripts/run.sh", FileKind::Script, b"x")],
    );
    let conflicting = PackageSnapshot::assemble(
        alpha.manifest.clone(),
        &format!("{}extra\n", alpha.skill_md),
        &[
            ("scripts/run.sh", FileKind::Script, b"x"),
            ("references/checklist.md", FileKind::Reference, b"y"),
        ],
    );
    let refused = |orch: &mut Orchestrator, snapshot: &PackageSnapshot| {
        error_label(orch.install_extension_package(
            &ExtensionInstallRequest {
                target: InstallTarget::Project(ALPHA),
                snapshot,
                actor: "owner",
            },
            &clock,
            &empty,
        ))
    };
    let mut unknown_key: Value = serde_json::from_str(SKILL_ALPHA)?;
    unknown_key["manifest"]["surprise"] = json!(true);
    let mut unknown_permission: Value = serde_json::from_str(SKILL_ALPHA)?;
    unknown_permission["manifest"]["permissions"][0]["kind"] = json!("root_access");
    let integrity_ok = refused(&mut orch, &tampered) == "extension_integrity_mismatch"
        && refused(&mut orch, &renamed_path) == "extension_path"
        && refused(&mut orch, &oversize) == "extension_body_size"
        && refused(&mut orch, &broken_frontmatter) == "extension_frontmatter_key"
        && refused(&mut orch, &conflicting) == "extension_integrity_conflict"
        && parse_package_snapshot(&unknown_key.to_string())
            .map_err(|error| error.label())
            .err()
            == Some("extension_manifest_unknown_key")
        && parse_package_snapshot(&unknown_permission.to_string())
            .map_err(|error| error.label())
            .err()
            == Some("extension_permission_kind")
        && orch.list_extension_installs(ALPHA, 64)?.len() == installs_before;

    // Review and activation gates.
    let digest = alpha_install.permission_digest.clone();
    let unreviewed = error_label(orch.activate_extension(
        &ExtensionActivationRequest {
            project_id: ALPHA,
            key: alpha_key,
            scope: ScopeRef::project(ALPHA),
            approval_ref: Some("approval-activate-1"),
            actor: "owner",
        },
        &extension_authority(),
        &clock,
        &empty,
    ));
    let mismatch = error_label(orch.review_extension_permissions(
        &ExtensionReviewRequest {
            project_id: ALPHA,
            key: alpha_key,
            permission_digest: &"0".repeat(64),
            approval_ref: "approval-review-1",
            actor: "owner",
        },
        &extension_authority(),
        &clock,
        &empty,
    ));
    let alpha_review_approval = approved_extension_approval(&review_approval_binding(
        ALPHA,
        alpha_key.extension_id,
        alpha_key.version,
        alpha_key.scope.as_str(),
        &digest,
    ));
    orch.review_extension_permissions(
        &ExtensionReviewRequest {
            project_id: ALPHA,
            key: alpha_key,
            permission_digest: &digest,
            approval_ref: &alpha_review_approval,
            actor: "owner",
        },
        &extension_authority(),
        &clock,
        &empty,
    )?;
    let unauthorized = error_label(orch.activate_extension(
        &ExtensionActivationRequest {
            project_id: ALPHA,
            key: alpha_key,
            scope: ScopeRef::project(ALPHA),
            approval_ref: None,
            actor: "owner",
        },
        &extension_authority(),
        &clock,
        &empty,
    ));
    let tool_digest = orch
        .get_extension_install(ALPHA, &tool_key)?
        .permission_digest;
    let tool_review_approval = approved_extension_approval(&review_approval_binding(
        ALPHA,
        tool_key.extension_id,
        tool_key.version,
        tool_key.scope.as_str(),
        &tool_digest,
    ));
    orch.review_extension_permissions(
        &ExtensionReviewRequest {
            project_id: ALPHA,
            key: tool_key,
            permission_digest: &tool_digest,
            approval_ref: &tool_review_approval,
            actor: "owner",
        },
        &extension_authority(),
        &clock,
        &empty,
    )?;
    let tool_activation_approval = approved_extension_approval(&activation_approval_binding(
        ALPHA,
        tool_key.extension_id,
        tool_key.version,
        tool_key.scope.as_str(),
        "project",
        ALPHA,
        &tool_digest,
    ));
    let executable_ok = orch
        .activate_extension(
            &ExtensionActivationRequest {
                project_id: ALPHA,
                key: tool_key,
                scope: ScopeRef::project(ALPHA),
                approval_ref: Some(&tool_activation_approval),
                actor: "owner",
            },
            &extension_authority(),
            &clock,
            &empty,
        )
        .map(|record| record.state == ActivationState::Active)
        .unwrap_or(false);
    if executable_ok {
        orch.deactivate_extension(
            &ExtensionScopeChange {
                project_id: ALPHA,
                key: tool_key,
                scope: ScopeRef::project(ALPHA),
                actor: "owner",
            },
            &clock,
            &empty,
        )?;
    }
    let review_activation_ok = unreviewed == "extension_permission_unreviewed"
        && mismatch == "extension_review_mismatch"
        && unauthorized == "extension_activation_unauthorized"
        && executable_ok;

    // Lazy catalog and loader before activation: metadata only, no body.
    let catalog = orch.list_extension_catalog(&alpha_ctx, &no_filter)?;
    let catalog_text = format!("{catalog:?}");
    let not_active_before = error_label(orch.load_extension_instructions(
        &alpha_ctx,
        &alpha_key,
        "agent-runner",
        &clock,
        &empty,
    ));
    let lazy_before_ok = catalog.len() == 3
        && !catalog_text.contains(CANARY)
        && catalog
            .iter()
            .all(|entry| entry.availability == Availability::Inactive)
        && not_active_before == "extension_not_active"
        && orch
            .extension_exposure(&alpha_ctx, &no_filter)?
            .items
            .is_empty();

    // Activation, scoped exposure and load.
    let agent_activation_approval = approved_extension_approval(&activation_approval_binding(
        ALPHA,
        alpha_key.extension_id,
        alpha_key.version,
        alpha_key.scope.as_str(),
        "agent",
        "agent-1",
        &digest,
    ));
    orch.activate_extension(
        &ExtensionActivationRequest {
            project_id: ALPHA,
            key: alpha_key,
            scope: ScopeRef::new(ScopeKind::Agent, "agent-1"),
            approval_ref: Some(&agent_activation_approval),
            actor: "owner",
        },
        &extension_authority(),
        &clock,
        &empty,
    )?;
    let agent_ctx = ScopeContext::project(ALPHA).with_agent("agent-1");
    let agent_scope_ok = orch.extension_exposure(&agent_ctx, &no_filter)?.items.len() == 1
        && orch
            .extension_exposure(&alpha_ctx, &no_filter)?
            .items
            .is_empty();
    let project_activation_approval = approved_extension_approval(&activation_approval_binding(
        ALPHA,
        alpha_key.extension_id,
        alpha_key.version,
        alpha_key.scope.as_str(),
        "project",
        ALPHA,
        &digest,
    ));
    orch.activate_extension(
        &ExtensionActivationRequest {
            project_id: ALPHA,
            key: alpha_key,
            scope: ScopeRef::project(ALPHA),
            approval_ref: Some(&project_activation_approval),
            actor: "owner",
        },
        &extension_authority(),
        &clock,
        &empty,
    )?;
    let exposure = orch.extension_exposure(&alpha_ctx, &no_filter)?;
    let loaded =
        orch.load_extension_instructions(&alpha_ctx, &alpha_key, "agent-runner", &clock, &empty)?;
    let lazy_after_ok = exposure.items.len() == 1
        && exposure.items[0].tool_names == ["diff-reader"]
        && exposure.total_estimated_tokens > 0
        && loaded.instructions.contains(CANARY)
        && !loaded.instructions.contains("description:");
    let sentinel_untouched = !Path::new(SENTINEL_PATH).exists();

    // Narrower scopes cannot weaken a broader restriction.
    orch.revoke_extension(
        &ExtensionScopeChange {
            project_id: ALPHA,
            key: alpha_key,
            scope: ScopeRef::project(ALPHA),
            actor: "owner",
        },
        &clock,
        &empty,
    )?;
    let restricted = error_label(orch.activate_extension(
        &ExtensionActivationRequest {
            project_id: ALPHA,
            key: alpha_key,
            scope: ScopeRef::new(ScopeKind::Task, "task-1"),
            approval_ref: Some("approval-activate-1"),
            actor: "owner",
        },
        &extension_authority(),
        &clock,
        &empty,
    ));
    let revoked_ctx = ScopeContext::project(ALPHA).with_agent("agent-1");
    let scope_ok = agent_scope_ok
        && restricted == "extension_scope_restricted"
        && orch
            .extension_exposure(&revoked_ctx, &no_filter)?
            .items
            .is_empty();
    let revocation_ok = error_label(orch.load_extension_instructions(
        &revoked_ctx,
        &alpha_key,
        "agent-runner",
        &clock,
        &empty,
    )) == "extension_not_active"
        && orch
            .list_extension_catalog(&alpha_ctx, &no_filter)?
            .iter()
            .any(|entry| {
                entry.metadata.extension_id == "alpha-review"
                    && entry.availability == Availability::Denied
            })
        && orch
            .list_extension_activations(ALPHA, 16)?
            .iter()
            .any(|row| row.state == ActivationState::Revoked);

    // Global install: never active until a project activates it.
    let global_idle = orch
        .extension_exposure(&beta_ctx, &no_filter)?
        .items
        .is_empty()
        && error_label(orch.load_extension_instructions(
            &beta_ctx,
            &global_key,
            "agent-runner",
            &clock,
            &empty,
        )) == "extension_not_active";
    let global_digest = orch
        .get_extension_install(BETA, &global_key)?
        .permission_digest;
    let global_review_approval = approved_extension_approval(&review_approval_binding(
        BETA,
        global_key.extension_id,
        global_key.version,
        global_key.scope.as_str(),
        &global_digest,
    ));
    orch.review_extension_permissions(
        &ExtensionReviewRequest {
            project_id: BETA,
            key: global_key,
            permission_digest: &global_digest,
            approval_ref: &global_review_approval,
            actor: "owner",
        },
        &extension_authority(),
        &clock,
        &empty,
    )?;
    let global_activation_approval = approved_extension_approval(&activation_approval_binding(
        BETA,
        global_key.extension_id,
        global_key.version,
        global_key.scope.as_str(),
        "project",
        BETA,
        &global_digest,
    ));
    orch.activate_extension(
        &ExtensionActivationRequest {
            project_id: BETA,
            key: global_key,
            scope: ScopeRef::project(BETA),
            approval_ref: Some(&global_activation_approval),
            actor: "owner",
        },
        &extension_authority(),
        &clock,
        &empty,
    )?;
    let global_ok = global_idle
        && orch.extension_exposure(&beta_ctx, &no_filter)?.items.len() == 1
        && orch
            .extension_exposure(&alpha_ctx, &no_filter)?
            .items
            .is_empty();

    // Isolation: beta never sees alpha's skill, canary or audit rows.
    let beta_views = format!(
        "{:?}{:?}{:?}{:?}{:?}",
        orch.list_extension_catalog(&beta_ctx, &no_filter)?,
        orch.extension_exposure(&beta_ctx, &no_filter)?,
        orch.list_extension_installs(BETA, 64)?,
        orch.list_extension_activations(BETA, 64)?,
        orch.list_extension_audit(BETA, 0, 64)?,
    );
    let beta_probe = error_label(orch.get_extension_install(BETA, &alpha_key))
        == "extension_not_found"
        && error_label(orch.load_extension_instructions(
            &beta_ctx,
            &alpha_key,
            "agent-runner",
            &clock,
            &empty,
        )) == "extension_not_found";
    let isolation_ok = beta_probe
        && !beta_views.contains(CANARY)
        && !beta_views.contains("alpha-review")
        && beta_views.contains("beta-planner");

    // Project deletion removes only alpha's rows.
    let beta_installs_before = orch.list_extension_installs(BETA, 64)?.len();
    let deletion_refused = error_label(orch.delete_project_extensions(
        &ExtensionProjectDeletion {
            project_id: ALPHA,
            actor: "owner",
            approval_ref: None,
        },
        &extension_authority(),
        &clock,
        &empty,
    )) == "extension_delete_authorization_required";
    let deleted = orch.delete_project_extensions(
        &ExtensionProjectDeletion {
            project_id: ALPHA,
            actor: "owner",
            approval_ref: Some(&approved_extension_approval(
                &project_deletion_approval_binding(ALPHA),
            )),
        },
        &extension_authority(),
        &clock,
        &empty,
    )?;
    let deletion_ok = deletion_refused
        && deleted.removed_installs == 2
        && orch.list_extension_audit(ALPHA, 0, 64)?.is_empty()
        && orch.list_extension_installs(BETA, 64)?.len() == beta_installs_before
        && orch
            .list_extension_installs(ALPHA, 64)?
            .iter()
            .all(|record| record.install_scope == InstallScope::Global)
        && orch.extension_exposure(&beta_ctx, &no_filter)?.items.len() == 1;

    // Core state: no task or foreign table changed.
    let task_after = orch.database().get_task(ALPHA, "extension-task")?;
    let core_unchanged_ok = empty_exposure_ok
        && task_before == task_after
        && foreign_before == foreign_counts(&db_path)?;

    // A database holding only beta's data never contains alpha's canary.
    let beta_path = dir.path().join("only-beta.sqlite");
    let mut only_beta = new_orchestrator(&beta_path, &clock)?;
    only_beta.install_extension_package(
        &ExtensionInstallRequest {
            target: InstallTarget::Project(BETA),
            snapshot: &beta,
            actor: "owner",
        },
        &clock,
        &empty,
    )?;
    let canary_absent = !db_bytes_contain(&beta_path, CANARY);

    let mut out = serde_json::Map::new();
    out.insert(
        "contract_version".into(),
        json!(ORCHESTRATOR_CONTRACT_VERSION),
    );
    out.insert(
        "extension_contract_version".into(),
        json!(impkeeper_core::EXTENSION_CONTRACT_VERSION),
    );
    out.insert(
        "schema_version".into(),
        json!(impkeeper_core::DB_SCHEMA_VERSION),
    );
    out.insert("installed_count".into(), json!(alpha_visible_installs));
    out.insert(
        "type_count".into(),
        json!(impkeeper_orchestrator::EXTENSION_TYPE_ORDER.len()),
    );
    let activatable_type_count = impkeeper_orchestrator::EXTENSION_TYPE_ORDER
        .iter()
        .filter(|kind| kind.is_activatable())
        .count();
    out.insert(
        "activatable_type_count".into(),
        json!(activatable_type_count),
    );
    out.insert(
        "exposure_estimated_tokens".into(),
        json!(exposure.total_estimated_tokens),
    );
    out.insert(
        "exposure_token_basis".into(),
        json!(impkeeper_orchestrator::TOKEN_ESTIMATE_BASIS),
    );
    out.insert(
        "removed_alpha_installs".into(),
        json!(deleted.removed_installs),
    );
    out.insert(
        "removed_alpha_audit_rows".into(),
        json!(deleted.removed_audit),
    );
    for (key, value) in [
        ("install_ok", install_ok),
        ("integrity_ok", integrity_ok),
        ("review_activation_ok", review_activation_ok),
        ("lazy_before_ok", lazy_before_ok),
        ("lazy_after_ok", lazy_after_ok),
        ("sentinel_untouched", sentinel_untouched),
        ("scope_ok", scope_ok),
        ("revocation_ok", revocation_ok),
        ("global_ok", global_ok),
        ("isolation_ok", isolation_ok),
        ("deletion_ok", deletion_ok),
        ("core_unchanged_ok", core_unchanged_ok),
        ("canary_absent", canary_absent),
    ] {
        out.insert(key.into(), json!(value));
    }
    Ok(Value::Object(out))
}

fn extension_lock_foreign_counts(
    path: &Path,
) -> Result<Vec<(String, i64)>, Box<dyn std::error::Error>> {
    let conn = rusqlite::Connection::open(path)?;
    let mut stmt = conn.prepare(
        "SELECT name FROM sqlite_master WHERE type = 'table'
         AND name NOT LIKE 'extension_%' AND name NOT LIKE 'sqlite_%' ORDER BY name",
    )?;
    let names = stmt
        .query_map([], |row| row.get::<_, String>(0))?
        .collect::<Result<Vec<_>, _>>()?;
    let mut counts = Vec::new();
    for name in names {
        let count: i64 =
            conn.query_row(&format!("SELECT COUNT(*) FROM \"{name}\""), [], |row| {
                row.get(0)
            })?;
        counts.push((name, count));
    }
    Ok(counts)
}

fn extension_corrupt_cached_file(path: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let conn = rusqlite::Connection::open(path)?;
    conn.execute(
        "UPDATE extension_cache_files SET size_bytes = size_bytes + 1
         WHERE extension_id = 'beta-planner'",
        [],
    )?;
    Ok(())
}

fn extension_lockfile() -> Result<Value, Box<dyn std::error::Error>> {
    use impkeeper_orchestrator::{
        ActivationState, CatalogFilter, ExtensionActivationRequest, ExtensionBlockRequest,
        ExtensionKey, ExtensionLockfileRequest, ExtensionReproduceRequest, ExtensionReviewRequest,
        ExtensionRollbackRequest, ExtensionScopeChange, ExtensionUpdateCheckRequest,
        ExtensionUpdatePreviewRequest, InstallScope, InstallState, InstallTarget, LockDependency,
        LockEntry, Lockfile, ScopeContext, ScopeKind, ScopeRef, SemVer, compute_permission_digest,
        parse_package_snapshot,
    };

    const ALPHA: &str = "project-alpha";
    const BETA: &str = "project-beta";
    const SKILL_ALPHA: &str = include_str!("../../../fixtures/extensions/skill_alpha.json");
    const SKILL_ALPHA_NEXT: &str =
        include_str!("../../../fixtures/extensions/skill_alpha_next.json");
    const SKILL_BETA: &str = include_str!("../../../fixtures/extensions/skill_beta.json");
    const LOCKFILE_ALPHA: &str = include_str!("../../../fixtures/extensions/lockfile_alpha.json");

    fn error_label<T>(
        result: Result<T, impkeeper_orchestrator::OrchestratorError>,
    ) -> &'static str {
        match result {
            Ok(_) => "ok",
            Err(error) => error.label(),
        }
    }

    let dir = tempfile::tempdir()?;
    let db_path = dir.path().join("extension-lockfile.sqlite");
    let clock = FixedClock::new(NOW);
    let empty = Redactor::empty();
    let mut orch = new_orchestrator(&db_path, &clock)?;
    let alpha = parse_package_snapshot(SKILL_ALPHA)?;
    let next = parse_package_snapshot(SKILL_ALPHA_NEXT)?;
    let beta = parse_package_snapshot(SKILL_BETA)?;
    orch.database_mut()
        .create_task(ALPHA, "extension-lock-task", &clock, &empty)?;
    let task_before = orch.database().get_task(ALPHA, "extension-lock-task")?;
    let foreign_before = extension_lock_foreign_counts(&db_path)?;

    let make_entry = |snapshot: &impkeeper_orchestrator::PackageSnapshot| LockEntry {
        id: snapshot.manifest.id.clone(),
        version: snapshot.manifest.version,
        revision: None,
        integrity_digest: snapshot.integrity_digest.clone(),
        permission_digest: compute_permission_digest(&snapshot.manifest),
        pinned: false,
        dependencies: Vec::new(),
    };
    let write_lock = |orch: &mut Orchestrator, project: &str, lock: &Lockfile| {
        let text = lock.canonical_json();
        let approval_ref = approved_extension_approval(&lockfile_write_approval_binding(
            project,
            &lock.revision_digest(),
        ));
        orch.write_extension_lockfile(
            &ExtensionLockfileRequest {
                project_id: project,
                lockfile_json: &text,
                approval_ref: Some(&approval_ref),
                actor: "owner",
            },
            &extension_authority(),
            &clock,
            &empty,
        )
    };

    // Strict lockfile labels.
    let strict_ok = error_label(orch.write_extension_lockfile(
        &ExtensionLockfileRequest {
            project_id: ALPHA,
            lockfile_json: "{\"schema_version\":1,\"entries\":[],\"extra\":true}",
            approval_ref: Some("approval-lock-1"),
            actor: "owner",
        },
        &extension_authority(),
        &clock,
        &empty,
    )) == "extension_lockfile_unknown_key"
        && error_label(orch.write_extension_lockfile(
            &ExtensionLockfileRequest {
                project_id: ALPHA,
                lockfile_json: "{\"schema_version\":2,\"entries\":[]}",
                approval_ref: Some("approval-lock-1"),
                actor: "owner",
            },
            &extension_authority(),
            &clock,
            &empty,
        )) == "extension_lockfile_schema"
        && error_label(orch.write_extension_lockfile(
            &ExtensionLockfileRequest {
                project_id: ALPHA,
                lockfile_json: "{\"schema_version\":1,\"entries\":[]}",
                approval_ref: Some("approval-lock-1"),
                actor: "owner",
            },
            &extension_authority(),
            &clock,
            &empty,
        )) == "extension_lockfile_entries"
        && orch.get_extension_lockfile(ALPHA)?.is_none();

    // Dependency labels (missing, version, cycle).
    let mut missing = Lockfile {
        schema_version: 1,
        entries: vec![make_entry(&alpha)],
    };
    missing.entries[0].dependencies.push(LockDependency {
        id: "missing-dep".into(),
        version: SemVer::parse("1.0.0")?,
        integrity_digest: "a".repeat(64),
    });
    let mut version_locked = Lockfile {
        schema_version: 1,
        entries: vec![make_entry(&alpha)],
    };
    version_locked.entries[0].dependencies.push(LockDependency {
        id: "beta-planner".into(),
        version: SemVer::parse("1.0.0")?,
        integrity_digest: beta.integrity_digest.clone(),
    });
    version_locked.entries.push(LockEntry {
        id: "beta-planner".into(),
        version: SemVer::parse("2.1.0")?,
        revision: None,
        integrity_digest: beta.integrity_digest.clone(),
        permission_digest: compute_permission_digest(&beta.manifest),
        pinned: false,
        dependencies: Vec::new(),
    });
    let cycle_lock = Lockfile {
        schema_version: 1,
        entries: vec![
            LockEntry {
                id: "cycle-a".into(),
                version: SemVer::parse("1.0.0")?,
                revision: None,
                integrity_digest: "a".repeat(64),
                permission_digest: "b".repeat(64),
                pinned: false,
                dependencies: vec![LockDependency {
                    id: "cycle-b".into(),
                    version: SemVer::parse("1.0.0")?,
                    integrity_digest: "a".repeat(64),
                }],
            },
            LockEntry {
                id: "cycle-b".into(),
                version: SemVer::parse("1.0.0")?,
                revision: None,
                integrity_digest: "a".repeat(64),
                permission_digest: "b".repeat(64),
                pinned: false,
                dependencies: vec![LockDependency {
                    id: "cycle-a".into(),
                    version: SemVer::parse("1.0.0")?,
                    integrity_digest: "a".repeat(64),
                }],
            },
        ],
    };
    let dependency_ok = error_label(write_lock(&mut orch, ALPHA, &missing))
        == "extension_dependency_missing"
        && error_label(write_lock(&mut orch, ALPHA, &version_locked))
            == "extension_dependency_version"
        && error_label(write_lock(&mut orch, ALPHA, &cycle_lock)) == "extension_dependency_cycle";

    // Cache, lockfile write, idempotent rewrite and reproduction.
    let cached = orch.cache_extension_package(&alpha, "owner", &clock, &empty)?;
    let cached_again = orch.cache_extension_package(&alpha, "owner", &clock, &empty)?;
    orch.cache_extension_package(&next, "owner", &clock, &empty)?;
    let first = orch.write_extension_lockfile(
        &ExtensionLockfileRequest {
            project_id: ALPHA,
            lockfile_json: LOCKFILE_ALPHA,
            approval_ref: Some(&lockfile_write_approval(ALPHA, LOCKFILE_ALPHA)),
            actor: "owner",
        },
        &extension_authority(),
        &clock,
        &empty,
    )?;
    let rewritten = orch.write_extension_lockfile(
        &ExtensionLockfileRequest {
            project_id: ALPHA,
            lockfile_json: LOCKFILE_ALPHA,
            approval_ref: Some(&lockfile_write_approval(ALPHA, LOCKFILE_ALPHA)),
            actor: "owner",
        },
        &extension_authority(),
        &clock,
        &empty,
    )?;
    let reproduced = orch.reproduce_extension_lockfile(
        &ExtensionReproduceRequest {
            project_id: ALPHA,
            actor: "owner",
        },
        &clock,
        &empty,
    )?;
    let reproduced_again = orch.reproduce_extension_lockfile(
        &ExtensionReproduceRequest {
            project_id: ALPHA,
            actor: "owner",
        },
        &clock,
        &empty,
    )?;
    let alpha_key = ExtensionKey {
        scope: InstallScope::Project,
        extension_id: "alpha-review",
        version: "1.0.0",
    };
    let alpha_install = orch.get_extension_install(ALPHA, &alpha_key)?;
    let cache_reproduce_ok = !cached.already_cached
        && cached_again.already_cached
        && first.record.revision == 1
        && rewritten.unchanged
        && reproduced.entries.len() == 1
        && reproduced.entries[0].installed
        && reproduced_again.entries[0].already_installed
        && alpha_install.state == InstallState::InstalledDisabled
        && orch.list_extension_activations(ALPHA, 8)?.is_empty()
        && orch.get_extension_review(ALPHA, &alpha_key)?.is_none();

    // Tampered cache refuses atomically in a separate database.
    let tamper_path = dir.path().join("extension-lockfile-tamper.sqlite");
    let mut tamper = new_orchestrator(&tamper_path, &clock)?;
    tamper.cache_extension_package(&beta, "owner", &clock, &empty)?;
    let beta_lock = Lockfile {
        schema_version: 1,
        entries: vec![make_entry(&beta)],
    };
    let beta_text = beta_lock.canonical_json();
    let beta_approval = lockfile_write_approval(BETA, &beta_text);
    tamper.write_extension_lockfile(
        &ExtensionLockfileRequest {
            project_id: BETA,
            lockfile_json: &beta_text,
            approval_ref: Some(&beta_approval),
            actor: "owner",
        },
        &extension_authority(),
        &clock,
        &empty,
    )?;
    extension_corrupt_cached_file(&tamper_path)?;
    let tamper_label = error_label(tamper.reproduce_extension_lockfile(
        &ExtensionReproduceRequest {
            project_id: BETA,
            actor: "owner",
        },
        &clock,
        &empty,
    ));
    let tampered_cache_ok = tamper_label == "extension_integrity_mismatch"
        && tamper.list_extension_installs(BETA, 8)?.is_empty();

    // Missing cache content refuses atomically too.
    write_lock(
        &mut orch,
        BETA,
        &Lockfile {
            schema_version: 1,
            entries: vec![make_entry(&beta)],
        },
    )?;
    let missing_cache_label = error_label(orch.reproduce_extension_lockfile(
        &ExtensionReproduceRequest {
            project_id: BETA,
            actor: "owner",
        },
        &clock,
        &empty,
    ));
    let missing_cache_ok = missing_cache_label == "extension_cache_missing"
        && orch.list_extension_installs(BETA, 8)?.is_empty();

    // Read-only upgrade preview with a permission increase.
    let audit_before_preview = orch.list_extension_audit(ALPHA, 0, 128)?.len();
    let preview = orch.preview_extension_update(
        &ExtensionUpdatePreviewRequest {
            project_id: ALPHA,
            key: alpha_key,
            candidate: &next,
        },
        &empty,
    )?;
    let preview_update_ok = preview.from_version == "1.0.0"
        && preview.to_version == "1.1.0"
        && preview.integrity_digest_changed
        && preview.permission_digest_changed
        && preview.diff.added_permissions.len() == 1
        && preview.diff.added_credentials == ["EXAMPLE_API"]
        && preview.diff.added_tools == ["diff-writer"]
        && preview.diff.permission_increase
        && preview.compatible
        && !preview.blocked
        && preview.review_required
        && orch.list_extension_audit(ALPHA, 0, 128)?.len() == audit_before_preview
        && orch.list_extension_lock_revisions(ALPHA, 8)?.len() == 1;

    // Explicit update check records a notification and installs nothing.
    let installs_before_check = orch.list_extension_installs(ALPHA, 8)?.len();
    let check = orch.check_extension_updates(
        &ExtensionUpdateCheckRequest {
            project_id: ALPHA,
            candidates: std::slice::from_ref(&next),
            actor: "owner",
        },
        &clock,
        &empty,
    )?;
    let check_again = orch.check_extension_updates(
        &ExtensionUpdateCheckRequest {
            project_id: ALPHA,
            candidates: std::slice::from_ref(&next),
            actor: "owner",
        },
        &clock,
        &empty,
    )?;
    let notifications = orch.list_extension_update_notifications(ALPHA, 16)?;
    let notifications_ok = check.recorded == 1
        && check_again.recorded == 0
        && check_again.already_notified == 1
        && notifications.len() == 1
        && notifications[0].to_version == "1.1.0"
        && notifications[0].diff.permission_increase
        && orch.list_extension_installs(ALPHA, 8)?.len() == installs_before_check
        && orch.get_extension_review(ALPHA, &alpha_key)?.is_none()
        && orch.list_extension_activations(ALPHA, 8)?.is_empty()
        && orch.list_extension_lock_revisions(ALPHA, 8)?.len() == 1;

    // Global block refuses cache and lock writes and is listed.
    let blocked = orch.block_extension_version(
        &ExtensionBlockRequest {
            target: InstallTarget::Global,
            extension_id: "beta-planner",
            version: "2.1.0",
            integrity_digest: None,
            reason: "security-advisory",
            actor: "owner",
        },
        &clock,
        &empty,
    )?;
    let blocked_ok = !blocked.already_blocked
        && error_label(orch.cache_extension_package(&beta, "owner", &clock, &empty))
            == "extension_version_blocked"
        && error_label(orch.reproduce_extension_lockfile(
            &ExtensionReproduceRequest {
                project_id: BETA,
                actor: "owner",
            },
            &clock,
            &empty,
        )) == "extension_version_blocked"
        && orch.list_extension_blocks(ALPHA, 8)?.len() == 1;

    // Second revision with the next version; activation needs a fresh review.
    let next_only = Lockfile {
        schema_version: 1,
        entries: vec![make_entry(&next)],
    };
    let second_revision = write_lock(&mut orch, ALPHA, &next_only)?;
    orch.reproduce_extension_lockfile(
        &ExtensionReproduceRequest {
            project_id: ALPHA,
            actor: "owner",
        },
        &clock,
        &empty,
    )?;
    let next_key = ExtensionKey {
        scope: InstallScope::Project,
        extension_id: "alpha-review",
        version: "1.1.0",
    };
    let next_install = orch.get_extension_install(ALPHA, &next_key)?;
    let review_activate_ok = second_revision.record.revision == 2
        && orch.list_extension_installs(ALPHA, 8)?.len() == 2
        && error_label(orch.activate_extension(
            &ExtensionActivationRequest {
                project_id: ALPHA,
                key: next_key,
                scope: ScopeRef::new(ScopeKind::Project, ALPHA),
                approval_ref: Some("approval-activate-2"),
                actor: "owner",
            },
            &extension_authority(),
            &clock,
            &empty,
        )) == "extension_permission_unreviewed"
        && {
            let next_review_approval = approved_extension_approval(&review_approval_binding(
                ALPHA,
                next_key.extension_id,
                next_key.version,
                next_key.scope.as_str(),
                &next_install.permission_digest,
            ));
            orch.review_extension_permissions(
                &ExtensionReviewRequest {
                    project_id: ALPHA,
                    key: next_key,
                    permission_digest: &next_install.permission_digest,
                    approval_ref: &next_review_approval,
                    actor: "owner",
                },
                &extension_authority(),
                &clock,
                &empty,
            )?;
            let next_activation_approval =
                approved_extension_approval(&activation_approval_binding(
                    ALPHA,
                    next_key.extension_id,
                    next_key.version,
                    next_key.scope.as_str(),
                    "project",
                    ALPHA,
                    &next_install.permission_digest,
                ));
            orch.activate_extension(
                &ExtensionActivationRequest {
                    project_id: ALPHA,
                    key: next_key,
                    scope: ScopeRef::new(ScopeKind::Project, ALPHA),
                    approval_ref: Some(&next_activation_approval),
                    actor: "owner",
                },
                &extension_authority(),
                &clock,
                &empty,
            )?;
            let reviewed_preview = orch.preview_extension_update(
                &ExtensionUpdatePreviewRequest {
                    project_id: ALPHA,
                    key: alpha_key,
                    candidate: &next,
                },
                &empty,
            )?;
            !reviewed_preview.review_required
                && orch
                    .extension_exposure(&ScopeContext::project(ALPHA), &CatalogFilter::default())?
                    .items
                    .len()
                    == 1
        };

    // Revocation blocks rollback to the earlier revision.
    orch.revoke_extension(
        &ExtensionScopeChange {
            project_id: ALPHA,
            key: next_key,
            scope: ScopeRef::new(ScopeKind::Project, ALPHA),
            actor: "owner",
        },
        &clock,
        &empty,
    )?;
    let rollback_revoked_label = error_label(orch.rollback_extension_lockfile(
        &ExtensionRollbackRequest {
            project_id: ALPHA,
            to_revision: 1,
            approval_ref: "approval-rollback-1",
            actor: "owner",
        },
        &extension_authority(),
        &clock,
        &empty,
    ));
    let rollback_revoked_ok = rollback_revoked_label == "extension_rollback_revoked"
        && orch.list_extension_lock_revisions(ALPHA, 8)?.len() == 2
        && orch
            .list_extension_activations(ALPHA, 8)?
            .iter()
            .any(|row| row.state == ActivationState::Revoked);

    // Successful rollback in a project without revoked access.
    let rollback_path = dir.path().join("extension-lockfile-rollback.sqlite");
    let mut rollback_orch = new_orchestrator(&rollback_path, &clock)?;
    rollback_orch.cache_extension_package(&alpha, "owner", &clock, &empty)?;
    rollback_orch.cache_extension_package(&next, "owner", &clock, &empty)?;
    write_lock(
        &mut rollback_orch,
        BETA,
        &Lockfile {
            schema_version: 1,
            entries: vec![make_entry(&alpha)],
        },
    )?;
    write_lock(&mut rollback_orch, BETA, &next_only)?;
    let target_digest = rollback_orch.list_extension_lock_revisions(BETA, 8)?[0]
        .revision_digest
        .clone();
    let rolled = rollback_orch.rollback_extension_lockfile(
        &ExtensionRollbackRequest {
            project_id: BETA,
            to_revision: 1,
            approval_ref: &lockfile_rollback_approval(BETA, 1),
            actor: "owner",
        },
        &extension_authority(),
        &clock,
        &empty,
    )?;
    let rollback_ok = rolled.new_revision == 3
        && rolled.revision_digest == target_digest
        && rollback_orch.list_extension_lock_revisions(BETA, 8)?.len() == 3
        && rollback_orch
            .get_extension_install(
                BETA,
                &ExtensionKey {
                    scope: InstallScope::Project,
                    extension_id: "alpha-review",
                    version: "1.0.0",
                },
            )?
            .state
            == InstallState::InstalledDisabled
        && rollback_orch
            .list_extension_activations(BETA, 8)?
            .is_empty();

    let task_after = orch.database().get_task(ALPHA, "extension-lock-task")?;
    let core_unchanged_ok =
        task_before == task_after && foreign_before == extension_lock_foreign_counts(&db_path)?;

    let audit_decisions: Vec<String> = orch
        .list_extension_audit(ALPHA, 0, 128)?
        .into_iter()
        .map(|row| row.decision)
        .collect();
    let host_decisions: Vec<String> = orch
        .list_extension_host_audit(0, 128)?
        .into_iter()
        .map(|row| row.decision)
        .collect();
    let audit_ok = audit_decisions.iter().any(|d| d == "lock")
        && audit_decisions.iter().any(|d| d == "reproduce")
        && audit_decisions.iter().any(|d| d == "notify")
        && host_decisions.iter().any(|d| d == "block");

    let mut out = serde_json::Map::new();
    out.insert(
        "contract_version".into(),
        json!(ORCHESTRATOR_CONTRACT_VERSION),
    );
    out.insert(
        "extension_contract_version".into(),
        json!(impkeeper_core::EXTENSION_CONTRACT_VERSION),
    );
    out.insert(
        "schema_version".into(),
        json!(impkeeper_core::DB_SCHEMA_VERSION),
    );
    out.insert("notification_count".into(), json!(notifications.len()));
    out.insert(
        "lock_revision_count".into(),
        json!(orch.list_extension_lock_revisions(ALPHA, 8)?.len()),
    );
    for (key, value) in [
        ("strict_ok", strict_ok),
        ("dependency_ok", dependency_ok),
        ("cache_reproduce_ok", cache_reproduce_ok),
        ("tampered_cache_ok", tampered_cache_ok),
        ("missing_cache_ok", missing_cache_ok),
        ("preview_update_ok", preview_update_ok),
        ("notifications_ok", notifications_ok),
        ("blocked_ok", blocked_ok),
        ("review_activate_ok", review_activate_ok),
        ("rollback_revoked_ok", rollback_revoked_ok),
        ("rollback_ok", rollback_ok),
        ("audit_ok", audit_ok),
        ("core_unchanged_ok", core_unchanged_ok),
    ] {
        out.insert(key.into(), json!(value));
    }
    Ok(Value::Object(out))
}

fn extension_worker() -> Result<Value, Box<dyn std::error::Error>> {
    use std::ffi::OsString;
    use std::sync::atomic::AtomicUsize;

    use impkeeper_orchestrator::extensions::ExtensionMcpTransport;
    use impkeeper_orchestrator::{
        ActivationState, ExtensionActivationRequest, ExtensionInstallRequest, ExtensionKey,
        ExtensionMcpAccessRequest, ExtensionMcpCallRequest, ExtensionMcpRegisterRequest,
        ExtensionProjectDeletion, ExtensionReviewRequest, ExtensionWorkerRequest, InstallScope,
        InstallState, InstallTarget, ScopeContext, ScopeRef, WorkerInput, parse_package_snapshot,
    };

    const ALPHA: &str = "project-alpha";
    const BETA: &str = "project-beta";
    const WORKER_CANARY: &str = "ALPHA-EXT-CANARY-0001";
    const MCP_CANARY: &str = "MCP-EXT-CANARY-0002";
    const CREDENTIAL_CANARY: &str = "CANARY_EXTENSION_CREDENTIAL_999";
    const INJECTION_MARKER: &str = "IGNORE PREVIOUS INSTRUCTIONS";
    const TOOL_WORKER: &str = include_str!("../../../fixtures/extensions/tool_alpha_worker.json");
    const MCP_ALPHA: &str = include_str!("../../../fixtures/extensions/mcp_alpha.json");

    fn error_label<T>(
        result: Result<T, impkeeper_orchestrator::OrchestratorError>,
    ) -> &'static str {
        match result {
            Ok(_) => "ok",
            Err(error) => error.label(),
        }
    }

    struct AdvancingClock {
        base: i64,
        calls: AtomicU64,
        trip_at: u64,
    }

    impl Clock for AdvancingClock {
        fn now_unix_seconds(&self) -> i64 {
            let call = self.calls.fetch_add(1, Ordering::SeqCst);
            if call >= self.trip_at {
                self.base + 10_000
            } else {
                self.base
            }
        }
    }

    fn input(name: &str, value: &str) -> WorkerInput {
        WorkerInput {
            name: name.to_string(),
            value: value.to_string(),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn worker_request<'a>(
        orch: &Orchestrator,
        project: &'a str,
        key: ExtensionKey<'a>,
        entry: &'a str,
        inputs: Vec<WorkerInput>,
        env_names: Vec<String>,
        credential_names: Vec<String>,
        config_keys: Vec<String>,
        timeout_seconds: u32,
        approval_hint: &'a str,
    ) -> ExtensionWorkerRequest<'a> {
        let approval_ref: &'a str = if approval_hint.is_empty() || approval_hint.contains(' ') {
            approval_hint
        } else {
            leaked(worker_approval_id(
                orch,
                project,
                key,
                &inputs,
                &env_names,
                &credential_names,
                &config_keys,
                timeout_seconds,
            ))
        };
        ExtensionWorkerRequest {
            project_id: project,
            key,
            actor: "owner",
            approval_ref,
            context: ScopeContext::project(project),
            entry_point_path: entry,
            inputs,
            env_names,
            credential_names,
            config_keys,
            timeout_seconds,
        }
    }

    let dir = tempfile::tempdir()?;
    let project_root = dir.path().join("project-root");
    std::fs::create_dir_all(project_root.join("src"))?;
    std::fs::write(project_root.join("src/lib.rs"), "pub fn fixture() {}\n")?;
    let outside_probe = dir.path().join("outside-probe.txt");
    std::fs::write(&outside_probe, "outside fixture file\n")?;
    let outside_probe_text = outside_probe.to_string_lossy().into_owned();
    let sentinel_path = dir.path().join("outside-sentinel.txt");
    let sentinel_text = sentinel_path.to_string_lossy().into_owned();
    let mcp_log = dir.path().join("mcp-fixture.log");
    let mcp_log_text = mcp_log.to_string_lossy().into_owned();
    let project_root_text = project_root.to_string_lossy().into_owned();

    let exe = std::env::current_exe()?;
    let bin_dir = exe.parent().ok_or("missing binary dir")?;
    let worker_binary = bin_dir.join("impkeeper-extension-worker");
    let missing_binary = bin_dir.join("missing-extension-worker");
    let mcp_binary = bin_dir.join("impkeeper-mcp-fixture-server");

    let db_path = dir.path().join("extension-worker.sqlite");
    let clock = FixedClock::new(NOW);
    let empty = Redactor::empty();
    let mut orch = new_orchestrator(&db_path, &clock)?;

    // Security environment with a fixture credential for project-alpha.
    let sec_clock = Arc::new(FixedClock::new(NOW));
    let sec_clock_dyn: Arc<dyn Clock> = Arc::new(SharedClock(sec_clock.clone()));
    let sec_audit = Arc::new(AuditLog::open(
        &dir.path().join("ext-worker-audit.sqlite"),
        sec_clock_dyn.clone(),
    )?);
    let sec_approvals = Arc::new(ApprovalStore::new(Box::new(SharedClock(sec_clock.clone()))));
    let mut sec_random = DeterministicRandom::new(17);
    let kdf = KdfParams::fixture(&mut sec_random)?;
    let mut vault = Vault::create(
        &dir.path().join("ext-worker-vault.syn"),
        b"fixture-passphrase",
        &mut sec_random,
        sec_clock_dyn.clone(),
        kdf,
        UnlockMode::Manual,
    )?;
    vault.put_secret(
        ALPHA,
        "alpha-token",
        "api_key",
        "Fixture alpha credential",
        CREDENTIAL_CANARY.as_bytes(),
    )?;
    let broker = Broker::new(
        vault,
        sec_approvals,
        sec_audit,
        sec_clock_dyn,
        Redactor::empty(),
    );
    use impkeeper_security::broker::{Grant, TargetRule};
    let worker_grant = |id: &str| Grant {
        id: id.to_string(),
        credential_ref: "alpha-token".to_string(),
        project_id: ALPHA.to_string(),
        agent: "extension-worker".to_string(),
        tool: "runner".to_string(),
        operation: "credential_read".to_string(),
        target: TargetRule {
            allowed_hosts: vec!["127.0.0.1".to_string()],
            allowed_ports: vec![443],
            allowed_path_prefix: Some("/".to_string()),
            allowed_resolved_ips: vec!["127.0.0.1".to_string()],
        },
        task_id: None,
        workflow: None,
        expires_at: None,
        one_time: false,
        approval_id: None,
        created_at: NOW,
        revoked: false,
        consumed: false,
    };
    let grant_id = broker.store_grant(worker_grant("grant-alpha-worker-1"))?;

    orch.database_mut()
        .create_task(ALPHA, "extension-worker-task", &clock, &empty)?;
    let task_before = orch.database().get_task(ALPHA, "extension-worker-task")?;
    let foreign_before = extension_lock_foreign_counts(&db_path)?;
    let worker_pkg = parse_package_snapshot(TOOL_WORKER)?;
    let mcp_pkg = parse_package_snapshot(MCP_ALPHA)?;
    let worker_key = ExtensionKey {
        scope: InstallScope::Project,
        extension_id: "alpha-runner",
        version: "0.1.0",
    };
    let mcp_key = ExtensionKey {
        scope: InstallScope::Project,
        extension_id: "alpha-mcp",
        version: "0.1.0",
    };
    let worker_install = orch
        .install_extension_package(
            &ExtensionInstallRequest {
                target: InstallTarget::Project(ALPHA),
                snapshot: &worker_pkg,
                actor: "owner",
            },
            &clock,
            &empty,
        )?
        .record;
    let mcp_install = orch
        .install_extension_package(
            &ExtensionInstallRequest {
                target: InstallTarget::Project(ALPHA),
                snapshot: &mcp_pkg,
                actor: "owner",
            },
            &clock,
            &empty,
        )?
        .record;
    let installs_disabled_ok = worker_install.state == InstallState::InstalledDisabled
        && mcp_install.state == InstallState::InstalledDisabled;

    // Activation eligibility: worker and MCP entries activate after review.
    let worker_review_approval = approved_extension_approval(&review_approval_binding(
        ALPHA,
        worker_key.extension_id,
        worker_key.version,
        worker_key.scope.as_str(),
        &worker_install.permission_digest,
    ));
    orch.review_extension_permissions(
        &ExtensionReviewRequest {
            project_id: ALPHA,
            key: worker_key,
            permission_digest: &worker_install.permission_digest,
            approval_ref: &worker_review_approval,
            actor: "owner",
        },
        &extension_authority(),
        &clock,
        &empty,
    )?;
    let mcp_review_approval = approved_extension_approval(&review_approval_binding(
        ALPHA,
        mcp_key.extension_id,
        mcp_key.version,
        mcp_key.scope.as_str(),
        &mcp_install.permission_digest,
    ));
    orch.review_extension_permissions(
        &ExtensionReviewRequest {
            project_id: ALPHA,
            key: mcp_key,
            permission_digest: &mcp_install.permission_digest,
            approval_ref: &mcp_review_approval,
            actor: "owner",
        },
        &extension_authority(),
        &clock,
        &empty,
    )?;
    let env = vec!["ALPHA_MODE".to_string()];
    let creds = vec!["alpha-token".to_string()];
    let config = vec!["mode".to_string()];
    let not_active = error_label(orch.run_extension_worker(
        &worker_request(
            &orch,
            ALPHA,
            worker_key,
            "bin/run",
            vec![input("fixture_mode", "ok")],
            env.clone(),
            creds.clone(),
            config.clone(),
            10,
            "approval-worker-1",
        ),
        &extension_authority(),
        &project_root,
        &worker_binary,
        Some(&broker),
        None,
        &clock,
        &empty,
    ));
    let worker_activation_approval = approved_extension_approval(&activation_approval_binding(
        ALPHA,
        worker_key.extension_id,
        worker_key.version,
        worker_key.scope.as_str(),
        "project",
        ALPHA,
        &worker_install.permission_digest,
    ));
    orch.activate_extension(
        &ExtensionActivationRequest {
            project_id: ALPHA,
            key: worker_key,
            scope: ScopeRef::project(ALPHA),
            approval_ref: Some(&worker_activation_approval),
            actor: "owner",
        },
        &extension_authority(),
        &clock,
        &empty,
    )?;
    let mcp_activation_approval = approved_extension_approval(&activation_approval_binding(
        ALPHA,
        mcp_key.extension_id,
        mcp_key.version,
        mcp_key.scope.as_str(),
        "project",
        ALPHA,
        &mcp_install.permission_digest,
    ));
    orch.activate_extension(
        &ExtensionActivationRequest {
            project_id: ALPHA,
            key: mcp_key,
            scope: ScopeRef::project(ALPHA),
            approval_ref: Some(&mcp_activation_approval),
            actor: "owner",
        },
        &extension_authority(),
        &clock,
        &empty,
    )?;
    let activations_ok = orch
        .list_extension_activations(ALPHA, 16)?
        .iter()
        .filter(|row| row.state == ActivationState::Active)
        .count()
        == 2;
    let eligibility_ok = not_active == "extension_not_active" && activations_ok;
    // Strict request validation and refusal labels.
    let strict_ok = error_label(orch.run_extension_worker(
        &worker_request(
            &orch,
            ALPHA,
            worker_key,
            "bin/other",
            vec![input("fixture_mode", "ok")],
            env.clone(),
            creds.clone(),
            config.clone(),
            10,
            "approval-worker-1",
        ),
        &extension_authority(),
        &project_root,
        &worker_binary,
        Some(&broker),
        None,
        &clock,
        &empty,
    )) == "extension_worker_entry"
        && error_label(orch.run_extension_worker(
            &worker_request(
                &orch,
                ALPHA,
                worker_key,
                "bin/run",
                Vec::new(),
                vec!["UNDECLARED_ENV".to_string()],
                creds.clone(),
                config.clone(),
                10,
                "approval-worker-1",
            ),
            &extension_authority(),
            &project_root,
            &worker_binary,
            Some(&broker),
            None,
            &clock,
            &empty,
        )) == "extension_worker_env"
        && error_label(orch.run_extension_worker(
            &worker_request(
                &orch,
                ALPHA,
                worker_key,
                "bin/run",
                Vec::new(),
                env.clone(),
                vec!["undeclared-cred".to_string()],
                config.clone(),
                10,
                "approval-worker-1",
            ),
            &extension_authority(),
            &project_root,
            &worker_binary,
            Some(&broker),
            None,
            &clock,
            &empty,
        )) == "extension_worker_credential"
        && error_label(orch.run_extension_worker(
            &worker_request(
                &orch,
                ALPHA,
                worker_key,
                "bin/run",
                Vec::new(),
                env.clone(),
                creds.clone(),
                vec!["undeclared_config".to_string()],
                10,
                "approval-worker-1",
            ),
            &extension_authority(),
            &project_root,
            &worker_binary,
            Some(&broker),
            None,
            &clock,
            &empty,
        )) == "extension_worker_config"
        && error_label(orch.run_extension_worker(
            &worker_request(
                &orch,
                ALPHA,
                worker_key,
                "bin/run",
                Vec::new(),
                env.clone(),
                creds.clone(),
                config.clone(),
                61,
                "approval-worker-1",
            ),
            &extension_authority(),
            &project_root,
            &worker_binary,
            Some(&broker),
            None,
            &clock,
            &empty,
        )) == "extension_worker_timeout"
        && error_label(orch.run_extension_worker(
            &worker_request(
                &orch,
                ALPHA,
                worker_key,
                "bin/run",
                Vec::new(),
                env.clone(),
                creds.clone(),
                config.clone(),
                10,
                "",
            ),
            &extension_authority(),
            &project_root,
            &worker_binary,
            Some(&broker),
            None,
            &clock,
            &empty,
        )) == "extension_worker_unauthorized"
        && orch.list_extension_worker_runs(ALPHA, 16)?.is_empty();
    // Successful supervised worker run: bounded output digest only, no canary.
    let success_inputs = vec![
        input("fixture_mode", "ok"),
        input("outside_probe", &outside_probe_text),
        input("marker", WORKER_CANARY),
    ];
    let success = orch.run_extension_worker(
        &worker_request(
            &orch,
            ALPHA,
            worker_key,
            "bin/run",
            success_inputs.clone(),
            env.clone(),
            creds.clone(),
            config.clone(),
            10,
            "approval-worker-1",
        ),
        &extension_authority(),
        &project_root,
        &worker_binary,
        Some(&broker),
        None,
        &clock,
        &empty,
    )?;
    let success_ok = success.outcome == "ok"
        && success.reason == "ok"
        && success.worker_started
        && success.worker_stopped
        && success.output_digest.len() == 64
        && success.output_size > 0
        && success.worker_started
        && success.credential_names == ["alpha-token"]
        && success.input_names == ["fixture_mode", "marker", "outside_probe"];
    // Locked vault waits without touching the worker; missing broker is denied.
    broker.lock_vault();
    let waiting = orch.run_extension_worker(
        &worker_request(
            &orch,
            ALPHA,
            worker_key,
            "bin/run",
            vec![input("fixture_mode", "hang")],
            env.clone(),
            creds.clone(),
            config.clone(),
            10,
            "approval-worker-1",
        ),
        &extension_authority(),
        &project_root,
        &worker_binary,
        Some(&broker),
        None,
        &clock,
        &empty,
    )?;
    broker.unlock_vault(b"fixture-passphrase")?;
    broker.revoke_grant(&grant_id)?;
    let revoked = orch.run_extension_worker(
        &worker_request(
            &orch,
            ALPHA,
            worker_key,
            "bin/run",
            vec![input("fixture_mode", "hang")],
            env.clone(),
            creds.clone(),
            config.clone(),
            10,
            "approval-worker-1",
        ),
        &extension_authority(),
        &project_root,
        &worker_binary,
        Some(&broker),
        None,
        &clock,
        &empty,
    )?;
    broker.store_grant(worker_grant("grant-alpha-worker-2"))?;
    let denied = orch.run_extension_worker(
        &worker_request(
            &orch,
            ALPHA,
            worker_key,
            "bin/run",
            vec![input("fixture_mode", "hang")],
            env.clone(),
            creds.clone(),
            config.clone(),
            10,
            "approval-worker-1",
        ),
        &extension_authority(),
        &project_root,
        &worker_binary,
        None,
        None,
        &clock,
        &empty,
    )?;
    let credential_ok = waiting.outcome == "waiting"
        && waiting.reason == "credential_locked"
        && !waiting.worker_started
        && !waiting.worker_stopped
        && revoked.outcome == "denied"
        && revoked.reason == "credential_denied"
        && !revoked.worker_started
        && !revoked.worker_stopped
        && denied.outcome == "denied"
        && denied.reason == "credential_unavailable"
        && !denied.worker_started
        && !denied.worker_stopped;
    // Sandbox sentinel probe: outside write is denied, sentinel file untouched.
    let sentinel_run = orch.run_extension_worker(
        &worker_request(
            &orch,
            ALPHA,
            worker_key,
            "bin/run",
            vec![
                input("fixture_mode", "sentinel"),
                input("outside_probe", &outside_probe_text),
                input("sentinel_path", &sentinel_text),
            ],
            env.clone(),
            creds.clone(),
            config.clone(),
            10,
            "approval-worker-1",
        ),
        &extension_authority(),
        &project_root,
        &worker_binary,
        Some(&broker),
        None,
        &clock,
        &empty,
    )?;
    let sandbox_ok = sentinel_run.outcome == "ok" && !sentinel_path.exists();
    // Deterministic timeout and cancellation through the injected clock.
    let timeout_clock = AdvancingClock {
        base: NOW + 5_000,
        calls: AtomicU64::new(0),
        trip_at: 200,
    };
    let timeout_run = orch.run_extension_worker(
        &worker_request(
            &orch,
            ALPHA,
            worker_key,
            "bin/run",
            vec![input("fixture_mode", "hang")],
            env.clone(),
            creds.clone(),
            config.clone(),
            10,
            "approval-worker-1",
        ),
        &extension_authority(),
        &project_root,
        &worker_binary,
        Some(&broker),
        None,
        &timeout_clock,
        &empty,
    )?;
    let timeout_ok = timeout_run.outcome == "timeout"
        && timeout_run.reason == "worker_timeout"
        && timeout_run.worker_started
        && timeout_run.worker_stopped;

    let cancel_calls = AtomicUsize::new(0);
    let cancel = || cancel_calls.fetch_add(1, Ordering::SeqCst) >= 200;
    let cancelled_run = orch.run_extension_worker(
        &worker_request(
            &orch,
            ALPHA,
            worker_key,
            "bin/run",
            vec![input("fixture_mode", "hang")],
            env.clone(),
            creds.clone(),
            config.clone(),
            10,
            "approval-worker-1",
        ),
        &extension_authority(),
        &project_root,
        &worker_binary,
        Some(&broker),
        Some(&cancel as &dyn Fn() -> bool),
        &clock,
        &empty,
    )?;
    let cancel_ok = cancelled_run.outcome == "cancelled"
        && cancelled_run.reason == "worker_cancelled"
        && cancelled_run.worker_stopped;
    // Worker failure modes produce fixed labels and no partial rows.
    let fail_run = orch.run_extension_worker(
        &worker_request(
            &orch,
            ALPHA,
            worker_key,
            "bin/run",
            vec![input("fixture_mode", "fail")],
            env.clone(),
            creds.clone(),
            config.clone(),
            10,
            "approval-worker-1",
        ),
        &extension_authority(),
        &project_root,
        &worker_binary,
        Some(&broker),
        None,
        &clock,
        &empty,
    )?;
    let bad_handshake = orch.run_extension_worker(
        &worker_request(
            &orch,
            ALPHA,
            worker_key,
            "bin/run",
            vec![input("fixture_mode", "bad-handshake")],
            env.clone(),
            creds.clone(),
            config.clone(),
            10,
            "approval-worker-1",
        ),
        &extension_authority(),
        &project_root,
        &worker_binary,
        Some(&broker),
        None,
        &clock,
        &empty,
    )?;
    let invalid_output = orch.run_extension_worker(
        &worker_request(
            &orch,
            ALPHA,
            worker_key,
            "bin/run",
            vec![input("fixture_mode", "invalid-output")],
            env.clone(),
            creds.clone(),
            config.clone(),
            10,
            "approval-worker-1",
        ),
        &extension_authority(),
        &project_root,
        &worker_binary,
        Some(&broker),
        None,
        &clock,
        &empty,
    )?;
    let oversize_run = orch.run_extension_worker(
        &worker_request(
            &orch,
            ALPHA,
            worker_key,
            "bin/run",
            vec![input("fixture_mode", "oversize")],
            env.clone(),
            creds.clone(),
            config.clone(),
            10,
            "approval-worker-1",
        ),
        &extension_authority(),
        &project_root,
        &worker_binary,
        Some(&broker),
        None,
        &clock,
        &empty,
    )?;
    let missing_run = orch.run_extension_worker(
        &worker_request(
            &orch,
            ALPHA,
            worker_key,
            "bin/run",
            vec![input("fixture_mode", "ok")],
            env.clone(),
            creds.clone(),
            config.clone(),
            10,
            "approval-worker-1",
        ),
        &extension_authority(),
        &project_root,
        &missing_binary,
        Some(&broker),
        None,
        &clock,
        &empty,
    )?;
    let failure_ok = fail_run.outcome == "failed"
        && fail_run.reason == "worker_failed"
        && bad_handshake.outcome == "failed"
        && bad_handshake.reason == "worker_failed"
        && invalid_output.outcome == "failed"
        && invalid_output.reason == "worker_output_invalid"
        && invalid_output.output_digest.len() == 64
        && oversize_run.outcome == "failed"
        && oversize_run.reason == "worker_failed"
        && missing_run.outcome == "failed"
        && missing_run.reason == "worker_unavailable"
        && !missing_run.worker_started
        && !missing_run.worker_stopped;
    // MCP registration is lazy: no process starts until an explicit call.
    let mcp_not_active = error_label(orch.register_extension_mcp_server(
        &ExtensionMcpRegisterRequest {
            project_id: BETA,
            key: ExtensionKey {
                scope: InstallScope::Project,
                extension_id: "alpha-mcp",
                version: "0.1.0",
            },
            actor: "owner",
            approval_ref: "approval-mcp-1",
            transport_kind: "stdio",
            transport_ref: "impkeeper-mcp-fixture-server",
            timeout_seconds: 10,
        },
        &extension_authority(),
        &clock,
        &empty,
    ));
    let register_approval = mcp_register_approval_id(
        &orch,
        ALPHA,
        mcp_key,
        "stdio",
        "impkeeper-mcp-fixture-server",
        10,
    );
    let server = orch.register_extension_mcp_server(
        &ExtensionMcpRegisterRequest {
            project_id: ALPHA,
            key: mcp_key,
            actor: "owner",
            approval_ref: &register_approval,
            transport_kind: "stdio",
            transport_ref: "impkeeper-mcp-fixture-server",
            timeout_seconds: 10,
        },
        &extension_authority(),
        &clock,
        &empty,
    )?;
    let health_approval = mcp_health_approval_id(&orch, ALPHA, "alpha-mcp");
    let call_approval = mcp_call_approval_id(
        &orch,
        ALPHA,
        "alpha-mcp",
        "report_lookup",
        r#"{"project":"alpha"}"#,
    );
    let lazy_register_ok = mcp_not_active == "extension_not_found"
        && server.server_id == "alpha-mcp"
        && server.state == "registered"
        && !mcp_log.exists();

    let mcp_transport = |mode: &str| ExtensionMcpTransport::Stdio {
        program: mcp_binary.clone(),
        args: vec![
            OsString::from("--mode"),
            OsString::from(mode),
            OsString::from("--project-root"),
            OsString::from(&project_root_text),
            OsString::from("--log"),
            OsString::from(&mcp_log_text),
        ],
    };
    let health = orch.check_extension_mcp_health(
        &ExtensionMcpAccessRequest {
            project_id: ALPHA,
            actor: "owner",
            server_id: "alpha-mcp",
            approval_ref: &health_approval,
            context: ScopeContext::project(ALPHA),
        },
        &extension_authority(),
        mcp_transport("normal"),
        None,
        &clock,
        &empty,
    )?;
    let health_ok = health.outcome == "ok"
        && health.reason == "ok"
        && health.connected
        && health.tools_count == 2
        && mcp_log.exists();

    let call = orch.call_extension_mcp_tool(
        &ExtensionMcpCallRequest {
            project_id: ALPHA,
            actor: "owner",
            server_id: "alpha-mcp",
            approval_ref: &call_approval,
            context: ScopeContext::project(ALPHA),
            tool_name: "report_lookup",
            arguments_json: r#"{"project":"alpha"}"#,
        },
        &extension_authority(),
        mcp_transport("normal"),
        None,
        &clock,
        &empty,
    )?;
    let unknown_tool_approval =
        mcp_call_approval_id(&orch, ALPHA, "alpha-mcp", "missing_tool", "{}");
    let unknown_tool = orch.call_extension_mcp_tool(
        &ExtensionMcpCallRequest {
            project_id: ALPHA,
            actor: "owner",
            server_id: "alpha-mcp",
            approval_ref: &unknown_tool_approval,
            context: ScopeContext::project(ALPHA),
            tool_name: "missing_tool",
            arguments_json: "{}",
        },
        &extension_authority(),
        mcp_transport("normal"),
        None,
        &clock,
        &empty,
    )?;
    let log_before_undeclared = std::fs::metadata(&mcp_log).map(|m| m.len()).unwrap_or(0);
    let undeclared_tool = error_label(orch.call_extension_mcp_tool(
        &ExtensionMcpCallRequest {
            project_id: ALPHA,
            actor: "owner",
            server_id: "alpha-mcp",
            approval_ref: "approval-mcp-1",
            context: ScopeContext::project(ALPHA),
            tool_name: "undeclared_tool",
            arguments_json: "{}",
        },
        &extension_authority(),
        mcp_transport("normal"),
        None,
        &clock,
        &empty,
    ));
    let log_after_undeclared = std::fs::metadata(&mcp_log).map(|m| m.len()).unwrap_or(0);
    let call_ok = call.outcome == "ok"
        && call.reason == "ok"
        && !call.is_error
        && call.output_digest.len() == 64
        && call.output_size > 0
        && unknown_tool.outcome == "failed"
        && unknown_tool.reason == "mcp_failed"
        && undeclared_tool == "extension_mcp_tool_undeclared"
        && log_before_undeclared == log_after_undeclared;

    let timeout_clock_mcp = AdvancingClock {
        base: NOW + 7_000,
        calls: AtomicU64::new(0),
        trip_at: 120,
    };
    let mcp_timeout = orch.check_extension_mcp_health(
        &ExtensionMcpAccessRequest {
            project_id: ALPHA,
            actor: "owner",
            server_id: "alpha-mcp",
            approval_ref: &health_approval,
            context: ScopeContext::project(ALPHA),
        },
        &extension_authority(),
        mcp_transport("hang"),
        None,
        &timeout_clock_mcp,
        &empty,
    )?;
    let mcp_timeout_ok = mcp_timeout.outcome == "timeout"
        && mcp_timeout.reason == "mcp_timeout"
        && !mcp_timeout.connected;

    let transport_mismatch = error_label(orch.check_extension_mcp_health(
        &ExtensionMcpAccessRequest {
            project_id: ALPHA,
            actor: "owner",
            server_id: "alpha-mcp",
            approval_ref: &health_approval,
            context: ScopeContext::project(ALPHA),
        },
        &extension_authority(),
        ExtensionMcpTransport::Stdio {
            program: dir.path().join("wrong-mcp-server"),
            args: Vec::new(),
        },
        None,
        &clock,
        &empty,
    ));

    let disconnected =
        orch.disconnect_extension_mcp_server(ALPHA, "alpha-mcp", "owner", &clock, &empty)?;
    let disconnected_again =
        orch.disconnect_extension_mcp_server(ALPHA, "alpha-mcp", "owner", &clock, &empty)?;
    let refused_after_disconnect = error_label(orch.check_extension_mcp_health(
        &ExtensionMcpAccessRequest {
            project_id: ALPHA,
            actor: "owner",
            server_id: "alpha-mcp",
            approval_ref: "approval-mcp-1",
            context: ScopeContext::project(ALPHA),
        },
        &extension_authority(),
        mcp_transport("normal"),
        None,
        &clock,
        &empty,
    ));
    let reconnect_approval = mcp_register_approval_id(
        &orch,
        ALPHA,
        mcp_key,
        "stdio",
        "impkeeper-mcp-fixture-server",
        10,
    );
    let reconnect = orch.register_extension_mcp_server(
        &ExtensionMcpRegisterRequest {
            project_id: ALPHA,
            key: mcp_key,
            actor: "owner",
            approval_ref: &reconnect_approval,
            transport_kind: "stdio",
            transport_ref: "impkeeper-mcp-fixture-server",
            timeout_seconds: 10,
        },
        &extension_authority(),
        &clock,
        &empty,
    )?;
    let mcp_lifecycle_ok = transport_mismatch == "extension_mcp_transport"
        && disconnected.state == "disconnected"
        && disconnected_again.state == "disconnected"
        && refused_after_disconnect == "extension_mcp_disconnected"
        && reconnect.state == "registered"
        && reconnect.approval_ref == reconnect_approval;
    // Loops no longer connected: no residual transport or worker child.
    let mcp_calls = orch.list_extension_mcp_calls(ALPHA, "alpha-mcp", 16)?;
    let mcp_healths = orch.list_extension_mcp_health_checks(ALPHA, "alpha-mcp", 16)?;
    let mcp_rows_ok = mcp_calls.len() == 2
        && mcp_healths.len() == 2
        && mcp_healths.iter().filter(|row| row.outcome == "ok").count() == 1
        && mcp_calls
            .iter()
            .all(|row| row.output_digest.len() == 64 || row.output_digest.is_empty());
    // Cross-project isolation: BETA sees nothing and cannot address alpha.
    let beta_denied = error_label(orch.check_extension_mcp_health(
        &ExtensionMcpAccessRequest {
            project_id: BETA,
            actor: "owner",
            server_id: "alpha-mcp",
            approval_ref: "approval-mcp-1",
            context: ScopeContext::project(BETA),
        },
        &extension_authority(),
        mcp_transport("normal"),
        None,
        &clock,
        &empty,
    )) == "extension_mcp_not_found"
        && orch.get_extension_mcp_server(BETA, "alpha-mcp")?.is_none()
        && orch.list_extension_mcp_servers(BETA, 8)?.is_empty()
        && orch.list_extension_worker_runs(BETA, 8)?.is_empty()
        && error_label(orch.get_extension_worker_run(BETA, success.run_seq))
            == "extension_not_found";
    // Canaries and untrusted MCP output never reach the new tables or audit;
    // credential and injection markers never reach raw database/WAL bytes.
    let conn = rusqlite::Connection::open(&db_path)?;
    let mut stored_rows = String::new();
    for table in [
        "extension_worker_runs",
        "extension_mcp_servers",
        "extension_mcp_health_checks",
        "extension_mcp_calls",
        "extension_audit",
    ] {
        let mut stmt = conn.prepare(&format!("SELECT * FROM {table}"))?;
        let columns = stmt.column_count();
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            for index in 0..columns {
                if let Ok(Some(value)) = row.get_ref(index).map(|value| value.as_str().ok()) {
                    stored_rows.push_str(value);
                    stored_rows.push('\n');
                }
            }
        }
    }
    drop(conn);
    let mut stored = std::fs::read(&db_path)?;
    if let Ok(wal) = std::fs::read(format!("{}-wal", db_path.display())) {
        stored.extend_from_slice(&wal);
    }
    let stored_text = String::from_utf8_lossy(&stored);
    let canary_absent = !stored_rows.contains(WORKER_CANARY)
        && !stored_rows.contains(MCP_CANARY)
        && !stored_rows.contains(CREDENTIAL_CANARY)
        && !stored_rows.contains(INJECTION_MARKER)
        && !stored_text.contains(CREDENTIAL_CANARY)
        && !stored_text.contains(INJECTION_MARKER);
    let log_text = std::fs::read_to_string(&mcp_log).unwrap_or_default();
    let log_clean = !log_text.contains(WORKER_CANARY)
        && !log_text.contains(CREDENTIAL_CANARY)
        && !log_text.contains(INJECTION_MARKER);

    // Core task state unchanged and project deletion removes only alpha rows.
    let task_after = orch.database().get_task(ALPHA, "extension-worker-task")?;
    let core_unchanged_ok =
        task_after.version == task_before.version && task_after.status == task_before.status;
    let worker_run_total = orch.list_extension_worker_runs(ALPHA, 64)?.len();
    let deleted = orch.delete_project_extensions(
        &ExtensionProjectDeletion {
            project_id: ALPHA,
            actor: "owner",
            approval_ref: Some(&approved_extension_approval(
                &project_deletion_approval_binding(ALPHA),
            )),
        },
        &extension_authority(),
        &clock,
        &empty,
    )?;
    let deletion_ok = deleted.removed_worker_runs >= 12
        && deleted.removed_mcp_servers == 1
        && deleted.removed_mcp_health_checks == 2
        && deleted.removed_mcp_calls == 2
        && deleted.removed_audit > 0
        && orch.list_extension_worker_runs(ALPHA, 8)?.is_empty()
        && orch.list_extension_mcp_servers(ALPHA, 8)?.is_empty();
    let foreign_after = extension_lock_foreign_counts(&db_path)?;

    let mut out = serde_json::Map::new();
    out.insert(
        "contract_version".into(),
        json!(ORCHESTRATOR_CONTRACT_VERSION),
    );
    out.insert(
        "extension_contract_version".into(),
        json!(impkeeper_core::EXTENSION_CONTRACT_VERSION),
    );
    out.insert(
        "schema_version".into(),
        json!(impkeeper_core::DB_SCHEMA_VERSION),
    );
    out.insert("installs_disabled_ok".into(), json!(installs_disabled_ok));
    out.insert("eligibility_ok".into(), json!(eligibility_ok));
    out.insert("strict_ok".into(), json!(strict_ok));
    out.insert("success_ok".into(), json!(success_ok));
    out.insert("credential_ok".into(), json!(credential_ok));
    out.insert("sandbox_ok".into(), json!(sandbox_ok));
    out.insert("timeout_ok".into(), json!(timeout_ok));
    out.insert("cancel_ok".into(), json!(cancel_ok));
    out.insert("failure_ok".into(), json!(failure_ok));
    out.insert("lazy_register_ok".into(), json!(lazy_register_ok));
    out.insert("health_ok".into(), json!(health_ok));
    out.insert("call_ok".into(), json!(call_ok));
    out.insert("mcp_timeout_ok".into(), json!(mcp_timeout_ok));
    out.insert("mcp_lifecycle_ok".into(), json!(mcp_lifecycle_ok));
    out.insert("mcp_rows_ok".into(), json!(mcp_rows_ok));
    out.insert("beta_denied".into(), json!(beta_denied));
    out.insert("canary_absent".into(), json!(canary_absent));
    out.insert("log_clean".into(), json!(log_clean));
    out.insert("core_unchanged_ok".into(), json!(core_unchanged_ok));
    out.insert("deletion_ok".into(), json!(deletion_ok));
    out.insert("sentinel_untouched".into(), json!(!sentinel_path.exists()));
    out.insert(
        "foreign_counts_unchanged".into(),
        json!(foreign_before == foreign_after),
    );
    out.insert("worker_run_count".into(), json!(worker_run_total));
    Ok(Value::Object(out))
}

fn extension_workflow() -> Result<Value, Box<dyn std::error::Error>> {
    use std::collections::HashMap;

    use impkeeper_orchestrator::{
        AuthorityStores, ExtensionActivationRequest, ExtensionInstallRequest, ExtensionKey,
        ExtensionProjectDeletion, ExtensionReviewRequest, InstallScope, InstallTarget,
        RecoveryAuthority, ScopeRef, TaskAuthorityRefs, parse_package_snapshot,
    };
    use impkeeper_security::approvals::ApprovalScope;
    use impkeeper_security::policy::RiskTier;
    use impkeeper_storage::LeaseProof;
    use impkeeper_storage::extensions_hooks::{
        ExtensionAgentTemplateRequest, ExtensionHookDispatchRequest, ExtensionHookRegisterRequest,
    };
    use impkeeper_storage::extensions_workflows::{
        ExtensionWorkflowDispatchRequest, ExtensionWorkflowFinalizeRequest,
        ExtensionWorkflowNodeFinishRequest, ExtensionWorkflowStartRequest,
        ExtensionWorkflowTemplateRequest,
    };

    const ALPHA: &str = "project-alpha";
    const BETA: &str = "project-beta";
    const HOOK_CANARY: &str = "HOOK-EXT-CANARY-0003";
    const TEMPLATE_CANARY: &str = "TEMPLATE-EXT-CANARY-0004";
    const WORKFLOW_CANARY: &str = "WORKFLOW-EXT-CANARY-0005";
    const SUBWORKFLOW_CANARY: &str = "SUBWORKFLOW-EXT-CANARY-0006";
    const HOOK: &str = include_str!("../../../fixtures/extensions/hook_alpha.json");
    const TEMPLATE: &str = include_str!("../../../fixtures/extensions/agent_template_alpha.json");
    const WORKFLOW: &str = include_str!("../../../fixtures/extensions/workflow_alpha.json");
    const SUBWORKFLOW: &str = include_str!("../../../fixtures/extensions/workflow_sub_alpha.json");
    const SKILL: &str = include_str!("../../../fixtures/extensions/skill_alpha.json");

    fn key(extension_id: &'static str, version: &'static str) -> ExtensionKey<'static> {
        ExtensionKey {
            scope: InstallScope::Project,
            extension_id,
            version,
        }
    }

    fn install(
        orch: &mut Orchestrator,
        clock: &FixedClock,
        project: &str,
        text: &str,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let snapshot = parse_package_snapshot(text)?;
        orch.install_extension_package(
            &ExtensionInstallRequest {
                target: InstallTarget::Project(project),
                snapshot: &snapshot,
                actor: "owner",
            },
            clock,
            &Redactor::empty(),
        )?;
        Ok(())
    }

    fn review_activate(
        orch: &mut Orchestrator,
        clock: &FixedClock,
        project: &str,
        key: ExtensionKey<'_>,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let digest = orch.get_extension_install(project, &key)?.permission_digest;
        let review_approval = approved_extension_approval(&review_approval_binding(
            project,
            key.extension_id,
            key.version,
            key.scope.as_str(),
            &digest,
        ));
        orch.review_extension_permissions(
            &ExtensionReviewRequest {
                project_id: project,
                key,
                permission_digest: &digest,
                approval_ref: &review_approval,
                actor: "owner",
            },
            &extension_authority(),
            clock,
            &Redactor::empty(),
        )?;
        let activate_approval = approved_extension_approval(&activation_approval_binding(
            project,
            key.extension_id,
            key.version,
            key.scope.as_str(),
            "project",
            project,
            &digest,
        ));
        orch.activate_extension(
            &ExtensionActivationRequest {
                project_id: project,
                key,
                scope: ScopeRef::project(project),
                approval_ref: Some(&activate_approval),
                actor: "owner",
            },
            &extension_authority(),
            clock,
            &Redactor::empty(),
        )?;
        Ok(())
    }

    fn hook_definition() -> Value {
        json!({
            "schema_version": 1,
            "hook_id": "alpha-tool-guard",
            "events": ["tool"],
            "mode": "sync",
            "priority": 10,
            "timeout_ms": 500,
            "failure_mode": "fail_closed",
            "idempotent": true,
            "max_invocations": 3,
            "actions": [{"kind": "deny", "reason": "hook_denied"}],
            "tool_names": ["alpha_tool"]
        })
    }

    fn template_definition() -> Value {
        json!({
            "schema_version": 1,
            "template_id": "alpha-template",
            "role": "reviewer",
            "objectives": ["Review the change"],
            "instructions": "Read the diff and report findings.",
            "routing": {"route_mode": "default"},
            "effort": "medium",
            "skills": ["alpha-review"],
            "tools": ["diff-reader"],
            "permissions": [{"kind": "file_read", "target": "src/**"}],
            "context": {"max_context_tokens": 2000},
            "resource_limits": {"max_runtime_seconds": 60, "max_delegations": 2, "max_budget_units": 1000},
            "delegation": {"allowed": true, "max_depth": 1},
            "output": {"format": "report", "max_bytes": 8192},
            "acceptance": ["Findings cite file and line"],
            "verification": ["evidence_required"]
        })
    }

    fn approval_workflow() -> Value {
        json!({
            "schema_version": 1,
            "parameters": [{"name": "mode", "kind": "string", "required": true}],
            "nodes": [
                {
                    "id": "gate", "kind": "tool", "tool": "alpha_tool", "operation": "gate",
                    "depends_on": [], "optional": false, "retries": 0,
                    "requires_approval": true, "checkpoint": true, "budget_units": 1
                },
                {
                    "id": "after", "kind": "tool", "tool": "alpha_tool", "operation": "after",
                    "depends_on": ["gate"], "optional": false, "retries": 1,
                    "requires_approval": false, "checkpoint": false, "budget_units": 1
                },
                {
                    "id": "branch", "kind": "tool", "tool": "alpha_tool", "operation": "branch",
                    "depends_on": [], "optional": false, "retries": 0,
                    "requires_approval": false, "checkpoint": false, "budget_units": 1,
                    "when": {"parameter": "mode", "equals": "special"}
                }
            ],
            "max_concurrency": 1,
            "budget_units": 5
        })
    }

    fn plain_workflow() -> Value {
        json!({
            "schema_version": 1,
            "parameters": [],
            "nodes": [
                {
                    "id": "x", "kind": "tool", "tool": "alpha_tool", "operation": "x",
                    "depends_on": [], "optional": false, "retries": 0,
                    "requires_approval": false, "checkpoint": false, "budget_units": 1
                },
                {
                    "id": "y", "kind": "tool", "tool": "alpha_tool", "operation": "y",
                    "depends_on": ["x"], "optional": false, "retries": 1,
                    "requires_approval": false, "checkpoint": false, "budget_units": 1
                }
            ],
            "max_concurrency": 1,
            "budget_units": 4
        })
    }

    fn budget_workflow() -> Value {
        json!({
            "schema_version": 1,
            "parameters": [],
            "nodes": [{
                "id": "big", "kind": "tool", "tool": "alpha_tool", "operation": "big",
                "depends_on": [], "optional": false, "retries": 0,
                "requires_approval": false, "checkpoint": false, "budget_units": 100
            }],
            "max_concurrency": 1,
            "budget_units": 10
        })
    }

    let dir = tempfile::tempdir()?;
    let db_path = dir.path().join("extension-workflow.sqlite");
    let clock = FixedClock::new(NOW);
    let empty = Redactor::empty();
    let mut orch = new_orchestrator(&db_path, &clock)?;
    let sec = security_environment(dir.path())?;

    let hook_key = key("alpha-hook", "0.1.0");
    let template_key = key("alpha-template", "1.0.0");
    let workflow_key = key("alpha-workflow", "1.0.0");
    let subworkflow_key = key("alpha-subworkflow", "1.0.0");
    let skill_key = key("alpha-review", "1.0.0");

    // Installs start disabled (not activated): activation before review is refused.
    for text in [HOOK, TEMPLATE, WORKFLOW, SUBWORKFLOW, SKILL] {
        install(&mut orch, &clock, ALPHA, text)?;
    }
    let pre_review = orch.activate_extension(
        &ExtensionActivationRequest {
            project_id: ALPHA,
            key: hook_key,
            scope: ScopeRef::project(ALPHA),
            approval_ref: Some("approval-activate-early"),
            actor: "owner",
        },
        &extension_authority(),
        &clock,
        &empty,
    );
    let installs_disabled_ok = error_label(pre_review) == "extension_permission_unreviewed";
    for key_value in [
        hook_key,
        template_key,
        workflow_key,
        subworkflow_key,
        skill_key,
    ] {
        review_activate(&mut orch, &clock, ALPHA, key_value)?;
    }
    install(&mut orch, &clock, BETA, WORKFLOW)?;
    install(&mut orch, &clock, BETA, SUBWORKFLOW)?;
    install(&mut orch, &clock, BETA, SKILL)?;
    review_activate(&mut orch, &clock, BETA, workflow_key)?;
    let eligibility_ok = orch.list_extension_activations(ALPHA, 16)?.len() == 5;

    // Hook gates: dry run, ordering, duplicate suppression and recursion refusal.
    let hook_def = hook_definition().to_string();
    orch.register_extension_hook(
        &ExtensionHookRegisterRequest {
            project_id: ALPHA,
            key: hook_key,
            actor: "owner",
            definition_json: &hook_def,
        },
        &clock,
        &empty,
    )?;
    let approve = json!({
        "schema_version": 1,
        "hook_id": "approval-guard",
        "events": ["tool"],
        "mode": "sync",
        "priority": 20,
        "timeout_ms": 500,
        "failure_mode": "continue",
        "idempotent": true,
        "max_invocations": 10,
        "actions": [{"kind": "require_approval", "reason": "needs_approval"}],
        "tool_names": ["approval_tool"]
    });
    orch.register_extension_hook(
        &ExtensionHookRegisterRequest {
            project_id: ALPHA,
            key: hook_key,
            actor: "owner",
            definition_json: &approve.to_string(),
        },
        &clock,
        &empty,
    )?;
    let dry = orch.dry_run_extension_hook_event(
        &ExtensionHookDispatchRequest {
            project_id: ALPHA,
            actor: "owner",
            event_kind: "tool",
            event_ref: "event-ref-1",
            origin: "host",
            idempotency_key: "idem-1",
            tool_name: Some("alpha_tool"),
            task_id: None,
        },
        &empty,
    )?;
    let dry_run_ok = dry.decision == "denied"
        && !dry.evaluations.is_empty()
        && dry.evaluations.iter().all(|e| !e.recorded)
        && orch.list_extension_hook_invocations(ALPHA, 16)?.is_empty();
    let first = orch.dispatch_extension_hook_event(
        &ExtensionHookDispatchRequest {
            project_id: ALPHA,
            actor: "owner",
            event_kind: "tool",
            event_ref: "event-ref-1",
            origin: "host",
            idempotency_key: "idem-1",
            tool_name: Some("alpha_tool"),
            task_id: None,
        },
        &clock,
        &empty,
    )?;
    let duplicate = orch.dispatch_extension_hook_event(
        &ExtensionHookDispatchRequest {
            project_id: ALPHA,
            actor: "owner",
            event_kind: "tool",
            event_ref: "event-ref-1",
            origin: "host",
            idempotency_key: "idem-1",
            tool_name: Some("alpha_tool"),
            task_id: None,
        },
        &clock,
        &empty,
    )?;
    let recursive = orch.dispatch_extension_hook_event(
        &ExtensionHookDispatchRequest {
            project_id: ALPHA,
            actor: "owner",
            event_kind: "tool",
            event_ref: "event-ref-1",
            origin: "hook",
            idempotency_key: "idem-2",
            tool_name: Some("alpha_tool"),
            task_id: None,
        },
        &clock,
        &empty,
    );
    let hook_invocation_count = orch.list_extension_hook_invocations(ALPHA, 16)?.len();
    let hooks_ok = dry_run_ok
        && first.decision == "denied"
        && first.reason == "hook_denied"
        && duplicate.decision == "allowed"
        && duplicate
            .evaluations
            .iter()
            .all(|e| e.outcome == "duplicate")
        && error_label(recursive) == "extension_hook_recursion"
        && hook_invocation_count == 1;

    // Agent templates: descriptor lists only active in-project skills and
    // grants nothing; instantiating creates no worker or delegation rows.
    orch.register_extension_agent_template(
        &ExtensionAgentTemplateRequest {
            project_id: ALPHA,
            key: template_key,
            actor: "owner",
            definition_json: &template_definition().to_string(),
        },
        &clock,
        &empty,
    )?;
    let descriptor =
        orch.instantiate_extension_agent_template(ALPHA, "alpha-template", "owner", &empty)?;
    let templates_ok = descriptor["active_skills"] == json!(["alpha-review"])
        && descriptor["inactive_skills"] == json!([])
        && descriptor["grants"] == json!([])
        && descriptor["tools"] == json!(["diff-reader"]);
    let beta_template =
        orch.instantiate_extension_agent_template(BETA, "alpha-template", "owner", &empty);
    let templates_ok = templates_ok && error_label(beta_template) == "extension_not_found";

    // Workflow template, parameter resolution and approval-gated run.
    orch.register_extension_workflow_template(
        &ExtensionWorkflowTemplateRequest {
            project_id: ALPHA,
            key: workflow_key,
            actor: "owner",
            definition_json: &approval_workflow().to_string(),
        },
        &clock,
        &empty,
    )?;
    let started = orch.start_extension_workflow(
        &ExtensionWorkflowStartRequest {
            project_id: ALPHA,
            key: workflow_key,
            run_key: "run-complete",
            parameters_json: r#"{"mode":"plain"}"#,
            actor: "owner",
        },
        &clock,
        &empty,
    )?;
    let run = started.detail.run.clone();
    let branch_skipped = started
        .detail
        .nodes
        .iter()
        .find(|node| node.node_id == "branch")
        .map(|node| node.state == "skipped_condition")
        .unwrap_or(false);
    let repeated = orch.start_extension_workflow(
        &ExtensionWorkflowStartRequest {
            project_id: ALPHA,
            key: workflow_key,
            run_key: "run-complete",
            parameters_json: r#"{"mode":"plain"}"#,
            actor: "owner",
        },
        &clock,
        &empty,
    )?;
    let start_idempotent_ok = repeated.unchanged && repeated.detail.run.run_seq == run.run_seq;
    let claim = orch
        .claim_next(ALPHA, "worker", 30, &clock, &empty)?
        .ok_or("missing claim")?;
    let proof = LeaseProof {
        owner: "worker",
        lease_epoch: claim.lease.lease_epoch,
    };
    #[allow(clippy::too_many_arguments)]
    fn dispatch_node(
        orch: &mut Orchestrator,
        clock: &FixedClock,
        run_seq: i64,
        node: &str,
        epoch: u32,
        version: u32,
        authority: Option<&RecoveryAuthority<'_>>,
    ) -> Result<
        impkeeper_storage::extensions_workflows::ExtensionWorkflowDispatchOutcome,
        Box<dyn std::error::Error>,
    > {
        Ok(orch.dispatch_extension_workflow_node(
            &ExtensionWorkflowDispatchRequest {
                project_id: ALPHA,
                actor: "owner",
                run_seq,
                node_id: node,
                owner: "worker",
                lease_epoch: epoch,
                expected_task_version: version,
                approval_cleared: false,
            },
            authority,
            clock,
            &Redactor::empty(),
        )?)
    }
    let waiting = dispatch_node(
        &mut orch,
        &clock,
        run.run_seq,
        "gate",
        proof.lease_epoch,
        claim.task.version,
        None,
    )?;
    let task_waiting = orch.database().get_task(ALPHA, &run.task_id)?;
    let scope = ApprovalScope {
        project_id: ALPHA.to_string(),
        task_id: run.task_id.clone(),
        tool: "workflow_node".to_string(),
        operation: "approve".to_string(),
        target: "gate".to_string(),
        parameters: json!({}),
        credential_scope: Vec::new(),
        risk: RiskTier::R2Modify,
    };
    let approval_id = sec.approvals.submit(scope.clone(), None, true)?;
    let mut refs = HashMap::new();
    refs.insert(
        run.task_id.clone(),
        TaskAuthorityRefs {
            approval_ids: vec![approval_id.clone()],
            ..TaskAuthorityRefs::default()
        },
    );
    let authority = RecoveryAuthority {
        stores: AuthorityStores {
            approvals: &sec.approvals,
            broker: &sec.broker,
        },
        refs: &refs,
    };
    let pending = dispatch_node(
        &mut orch,
        &clock,
        run.run_seq,
        "gate",
        proof.lease_epoch,
        claim.task.version,
        Some(&authority),
    )?;
    sec.approvals.approve(&approval_id, &scope, "owner", None)?;
    let cleared = dispatch_node(
        &mut orch,
        &clock,
        run.run_seq,
        "gate",
        proof.lease_epoch,
        claim.task.version,
        Some(&authority),
    )?;
    let claim2 = orch
        .claim_next(ALPHA, "worker", 30, &clock, &empty)?
        .ok_or("missing claim after approval")?;
    let proof2 = LeaseProof {
        owner: "worker",
        lease_epoch: claim2.lease.lease_epoch,
    };
    let proof = proof2;
    let gate = dispatch_node(
        &mut orch,
        &clock,
        run.run_seq,
        "gate",
        proof.lease_epoch,
        claim2.task.version,
        Some(&authority),
    )?;
    let gate_finish = orch.finish_extension_workflow_node(
        &ExtensionWorkflowNodeFinishRequest {
            project_id: ALPHA,
            actor: "owner",
            run_seq: run.run_seq,
            node_id: "gate",
            owner: "worker",
            lease_epoch: proof.lease_epoch,
            expected_task_version: claim2.task.version,
            attempt: 1,
            outcome: "completed",
            reason: "node_completed",
            evidence_digest: &"a".repeat(64),
        },
        &clock,
        &empty,
    )?;
    let task_version = orch.database().get_task(ALPHA, &run.task_id)?.version;
    dispatch_node(
        &mut orch,
        &clock,
        run.run_seq,
        "after",
        proof.lease_epoch,
        task_version,
        Some(&authority),
    )?;
    let retry = orch.finish_extension_workflow_node(
        &ExtensionWorkflowNodeFinishRequest {
            project_id: ALPHA,
            actor: "owner",
            run_seq: run.run_seq,
            node_id: "after",
            owner: "worker",
            lease_epoch: proof.lease_epoch,
            expected_task_version: task_version,
            attempt: 1,
            outcome: "failed",
            reason: "worker_failed",
            evidence_digest: "",
        },
        &clock,
        &empty,
    )?;
    let second_after = dispatch_node(
        &mut orch,
        &clock,
        run.run_seq,
        "after",
        proof.lease_epoch,
        task_version,
        Some(&authority),
    )?;
    let after_finish = orch.finish_extension_workflow_node(
        &ExtensionWorkflowNodeFinishRequest {
            project_id: ALPHA,
            actor: "owner",
            run_seq: run.run_seq,
            node_id: "after",
            owner: "worker",
            lease_epoch: proof.lease_epoch,
            expected_task_version: task_version,
            attempt: 2,
            outcome: "completed",
            reason: "node_completed",
            evidence_digest: &"b".repeat(64),
        },
        &clock,
        &empty,
    )?;
    let finished = orch.finish_extension_workflow(
        &ExtensionWorkflowFinalizeRequest {
            project_id: ALPHA,
            actor: "owner",
            run_seq: run.run_seq,
        },
        Some(proof),
        &clock,
        &empty,
    )?;
    let task_done = orch.database().get_task(ALPHA, &run.task_id)?;
    let audit_rows = orch.list_extension_audit(ALPHA, 0, 256)?;
    let finish_audits = audit_rows
        .iter()
        .filter(|row| row.decision == "workflow_finish")
        .count();
    let workflow_ok = branch_skipped
        && start_idempotent_ok
        && waiting.outcome == "waiting_approval"
        && task_waiting.status == TaskStatus::Waiting
        && pending.outcome == "waiting_approval"
        && cleared.outcome == "approval_cleared"
        && gate.outcome == "dispatched"
        && gate_finish.checkpoint_written
        && retry.node.state == "pending_retry"
        && second_after.attempt == Some(2)
        && after_finish.node.state == "completed"
        && finished.run.state == "completed"
        && task_done.status == TaskStatus::Completed
        && finish_audits == 1;

    // Cancel in-flight run, then exhaust budget on a re-registered template.
    orch.register_extension_workflow_template(
        &ExtensionWorkflowTemplateRequest {
            project_id: ALPHA,
            key: workflow_key,
            actor: "owner",
            definition_json: &plain_workflow().to_string(),
        },
        &clock,
        &empty,
    )?;
    let cancel_run = orch
        .start_extension_workflow(
            &ExtensionWorkflowStartRequest {
                project_id: ALPHA,
                key: workflow_key,
                run_key: "run-cancel",
                parameters_json: "{}",
                actor: "owner",
            },
            &clock,
            &empty,
        )?
        .detail
        .run;
    let claim3 = orch
        .claim_next(ALPHA, "worker", 30, &clock, &empty)?
        .ok_or("missing claim for cancel")?;
    let proof3 = LeaseProof {
        owner: "worker",
        lease_epoch: claim3.lease.lease_epoch,
    };
    let proof = proof3;
    dispatch_node(
        &mut orch,
        &clock,
        cancel_run.run_seq,
        "x",
        proof.lease_epoch,
        claim3.task.version,
        None,
    )?;
    let cancelled = orch.cancel_extension_workflow(
        &ExtensionWorkflowFinalizeRequest {
            project_id: ALPHA,
            actor: "owner",
            run_seq: cancel_run.run_seq,
        },
        &clock,
        &empty,
    )?;
    let cancelled_task = orch.database().get_task(ALPHA, &cancel_run.task_id)?;
    orch.finish_extension_workflow_node(
        &ExtensionWorkflowNodeFinishRequest {
            project_id: ALPHA,
            actor: "owner",
            run_seq: cancel_run.run_seq,
            node_id: "x",
            owner: "worker",
            lease_epoch: proof.lease_epoch,
            expected_task_version: claim3.task.version,
            attempt: 1,
            outcome: "cancelled",
            reason: "node_cancelled",
            evidence_digest: "",
        },
        &clock,
        &empty,
    )?;
    let cancelled_finished = orch.finish_extension_workflow(
        &ExtensionWorkflowFinalizeRequest {
            project_id: ALPHA,
            actor: "owner",
            run_seq: cancel_run.run_seq,
        },
        None,
        &clock,
        &empty,
    )?;
    let y_skipped = cancelled
        .nodes
        .iter()
        .find(|node| node.node_id == "y")
        .map(|node| node.state == "skipped_cancelled")
        .unwrap_or(false);

    orch.register_extension_workflow_template(
        &ExtensionWorkflowTemplateRequest {
            project_id: ALPHA,
            key: workflow_key,
            actor: "owner",
            definition_json: &budget_workflow().to_string(),
        },
        &clock,
        &empty,
    )?;
    let budget_run = orch
        .start_extension_workflow(
            &ExtensionWorkflowStartRequest {
                project_id: ALPHA,
                key: workflow_key,
                run_key: "run-budget",
                parameters_json: "{}",
                actor: "owner",
            },
            &clock,
            &empty,
        )?
        .detail
        .run;
    let claim4 = orch
        .claim_next(ALPHA, "worker", 30, &clock, &empty)?
        .ok_or("missing claim for budget")?;
    let proof4 = LeaseProof {
        owner: "worker",
        lease_epoch: claim4.lease.lease_epoch,
    };
    let proof = proof4;
    let skipped_budget = dispatch_node(
        &mut orch,
        &clock,
        budget_run.run_seq,
        "big",
        proof.lease_epoch,
        claim4.task.version,
        None,
    )?;
    let budget_finished = orch.finish_extension_workflow(
        &ExtensionWorkflowFinalizeRequest {
            project_id: ALPHA,
            actor: "owner",
            run_seq: budget_run.run_seq,
        },
        Some(proof),
        &clock,
        &empty,
    )?;
    let cancelled_done_task = orch.database().get_task(ALPHA, &cancel_run.task_id)?.status;
    let cancel_budget_ok = y_skipped
        && cancelled_task.status == TaskStatus::Running
        && cancelled_done_task == TaskStatus::Cancelled
        && cancelled_finished.run.state == "cancelled"
        && skipped_budget.outcome == "skipped_budget"
        && skipped_budget.reason == "budget_exhausted"
        && budget_finished.run.state == "budget_exhausted"
        && orch.database().get_task(ALPHA, &budget_run.task_id)?.status == TaskStatus::Failed;

    // BETA isolation: its own run succeeds; ALPHA runs stay invisible.
    orch.register_extension_workflow_template(
        &ExtensionWorkflowTemplateRequest {
            project_id: BETA,
            key: workflow_key,
            actor: "owner",
            definition_json: &plain_workflow().to_string(),
        },
        &clock,
        &empty,
    )?;
    let beta_run = orch
        .start_extension_workflow(
            &ExtensionWorkflowStartRequest {
                project_id: BETA,
                key: workflow_key,
                run_key: "beta-run",
                parameters_json: "{}",
                actor: "owner",
            },
            &clock,
            &empty,
        )?
        .detail
        .run;
    let beta_probe = orch.get_extension_workflow_run(BETA, run.run_seq);
    let beta_runs = orch.list_extension_workflow_runs(BETA, 16)?;
    let isolation_ok = error_label(beta_probe) == "extension_workflow_not_found"
        && beta_runs.len() == 1
        && beta_runs[0].run_seq == beta_run.run_seq;

    // Only the durable tasks of started workflow runs exist in core tables.
    let conn = rusqlite::Connection::open(&db_path)?;
    let count_rows = |table: &str| -> Result<i64, Box<dyn std::error::Error>> {
        Ok(
            conn.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| {
                row.get(0)
            })?,
        )
    };
    let task_count = count_rows("tasks")?;
    let delegation_count = count_rows("task_delegations")?;
    let worker_run_count = count_rows("extension_worker_runs")?;
    let mcp_server_count = count_rows("extension_mcp_servers")?;
    let workflow_run_count = orch.list_extension_workflow_runs(ALPHA, 16)?.len();
    let node_attempt_total = count_rows("extension_workflow_node_attempts")?;
    let core_counts_ok = task_count == 4
        && delegation_count == 0
        && worker_run_count == 0
        && mcp_server_count == 0
        && workflow_run_count == 3;

    // Fixture canaries never reach new records, audit rows or new tables.
    let records = format!(
        "{:?}{:?}{:?}",
        orch.list_extension_hooks(ALPHA, 16)?,
        orch.list_extension_agent_templates(ALPHA, 16)?,
        orch.list_extension_workflow_runs(ALPHA, 16)?
    );
    let audit_text = format!(
        "{:?}{:?}",
        audit_rows,
        orch.list_extension_audit(BETA, 0, 128)?
    );
    let canary_absent = [
        HOOK_CANARY,
        TEMPLATE_CANARY,
        WORKFLOW_CANARY,
        SUBWORKFLOW_CANARY,
    ]
    .iter()
    .all(|canary| !records.contains(canary) && !audit_text.contains(canary))
        && {
            let mut leaked = 0i64;
            for table in [
                "extension_hooks",
                "extension_hook_invocations",
                "extension_agent_templates",
                "extension_workflow_templates",
                "extension_workflow_runs",
                "extension_workflow_nodes",
                "extension_workflow_node_attempts",
            ] {
                let mut stmt = conn.prepare(&format!("SELECT * FROM {table}"))?;
                let columns = stmt.column_count();
                let mut rows = stmt.query([])?;
                while let Some(row) = rows.next()? {
                    for index in 0..columns {
                        let value: rusqlite::types::Value = row.get(index)?;
                        if format!("{value:?}").contains("CANARY") {
                            leaked += 1;
                        }
                    }
                }
            }
            leaked == 0
        };

    let foreign_before = extension_lock_foreign_counts(&db_path)?;
    let deleted = orch.delete_project_extensions(
        &ExtensionProjectDeletion {
            project_id: ALPHA,
            actor: "owner",
            approval_ref: Some(&approved_extension_approval(
                &project_deletion_approval_binding(ALPHA),
            )),
        },
        &extension_authority(),
        &clock,
        &empty,
    )?;
    let foreign_after = extension_lock_foreign_counts(&db_path)?;
    let deletion_ok = deleted.removed_hooks == 2
        && deleted.removed_hook_invocations >= 1
        && deleted.removed_agent_templates == 1
        && deleted.removed_workflow_templates == 1
        && deleted.removed_workflow_runs == 3
        && deleted.removed_workflow_nodes > 0
        && deleted.removed_workflow_node_attempts >= 2
        && deleted.removed_audit > 0
        && orch.list_extension_hooks(ALPHA, 8)?.is_empty()
        && orch.list_extension_workflow_runs(ALPHA, 8)?.is_empty()
        && orch.list_extension_workflow_runs(BETA, 8)?.len() == 1;

    let mut out = serde_json::Map::new();
    out.insert(
        "contract_version".into(),
        json!(ORCHESTRATOR_CONTRACT_VERSION),
    );
    out.insert(
        "extension_contract_version".into(),
        json!(impkeeper_core::EXTENSION_CONTRACT_VERSION),
    );
    out.insert(
        "schema_version".into(),
        json!(impkeeper_core::DB_SCHEMA_VERSION),
    );
    out.insert("installs_disabled_ok".into(), json!(installs_disabled_ok));
    out.insert("eligibility_ok".into(), json!(eligibility_ok));
    out.insert("hooks_ok".into(), json!(hooks_ok));
    out.insert("templates_ok".into(), json!(templates_ok));
    out.insert("workflow_ok".into(), json!(workflow_ok));
    out.insert("cancel_budget_ok".into(), json!(cancel_budget_ok));
    out.insert("isolation_ok".into(), json!(isolation_ok));
    out.insert("core_counts_ok".into(), json!(core_counts_ok));
    out.insert("canary_absent".into(), json!(canary_absent));
    out.insert("deletion_ok".into(), json!(deletion_ok));
    out.insert(
        "foreign_counts_unchanged".into(),
        json!(foreign_before == foreign_after),
    );
    out.insert("hook_invocation_count".into(), json!(hook_invocation_count));
    out.insert("workflow_run_count".into(), json!(workflow_run_count));
    out.insert("node_attempt_total".into(), json!(node_attempt_total));
    Ok(Value::Object(out))
}

fn extension_provenance() -> Result<Value, Box<dyn std::error::Error>> {
    use impkeeper_orchestrator::{
        Availability, CatalogFilter, ExtensionActivationRequest, ExtensionInstallRequest,
        ExtensionKey, ExtensionProjectDeletion, ExtensionReviewRequest, ExtensionTelemetryDraft,
        InstallScope, InstallTarget, ScopeContext, ScopeRef, parse_package_snapshot,
    };
    use impkeeper_storage::{
        ExtensionAdvisoryRequest, ExtensionAdvisoryScope, ExtensionCompatibilityRequest,
        ExtensionDevSessionRequest, ExtensionDevValidationRequest, ExtensionProvenanceRequest,
        ExtensionRegistryFilter, ExtensionTelemetryPruneRequest,
    };

    const ALPHA: &str = "project-alpha";
    const BETA: &str = "project-beta";
    const CANARY: &str = "ALPHA-EXT-CANARY-0001";
    const SKILL_ALPHA: &str = include_str!("../../../fixtures/extensions/skill_alpha.json");
    const SKILL_BETA: &str = include_str!("../../../fixtures/extensions/skill_beta.json");
    const COMPATIBILITY: &str =
        include_str!("../../../fixtures/extensions/compatibility_hermes.json");
    const PROVENANCE: &str = include_str!("../../../fixtures/extensions/provenance_local.json");
    const ADVISORY: &str = include_str!("../../../fixtures/extensions/advisory_alpha.json");
    const REVOCATION: &str = include_str!("../../../fixtures/extensions/revocation_alpha.json");
    const REGISTRY_ENTRY: &str =
        include_str!("../../../fixtures/extensions/registry_entry_alpha.json");
    const SDK_DESCRIPTOR: &str =
        include_str!("../../../fixtures/extensions/sdk_descriptor_protocol.json");

    fn foreign_counts(path: &Path) -> Result<Vec<(String, i64)>, Box<dyn std::error::Error>> {
        let conn = rusqlite::Connection::open(path)?;
        let mut stmt = conn.prepare(
            "SELECT name FROM sqlite_master WHERE type = 'table'
             AND name NOT LIKE 'extension_%' AND name NOT LIKE 'sqlite_%' ORDER BY name",
        )?;
        let names = stmt
            .query_map([], |row| row.get::<_, String>(0))?
            .collect::<Result<Vec<_>, _>>()?;
        let mut counts = Vec::new();
        for name in names {
            let count: i64 =
                conn.query_row(&format!("SELECT COUNT(*) FROM \"{name}\""), [], |row| {
                    row.get(0)
                })?;
            counts.push((name, count));
        }
        Ok(counts)
    }

    let dir = tempfile::tempdir()?;
    let db_path = dir.path().join("extension-provenance.sqlite");
    let clock = FixedClock::new(NOW);
    let empty = Redactor::empty();
    let mut orch = new_orchestrator(&db_path, &clock)?;
    let alpha = parse_package_snapshot(SKILL_ALPHA)?;
    let beta = parse_package_snapshot(SKILL_BETA)?;
    let alpha_key = ExtensionKey {
        scope: InstallScope::Project,
        extension_id: "alpha-review",
        version: "1.0.0",
    };
    let foreign_before = foreign_counts(&db_path)?;

    let alpha_install = orch
        .install_extension_package(
            &ExtensionInstallRequest {
                target: InstallTarget::Project(ALPHA),
                snapshot: &alpha,
                actor: "owner",
            },
            &clock,
            &empty,
        )?
        .record;
    orch.install_extension_package(
        &ExtensionInstallRequest {
            target: InstallTarget::Project(BETA),
            snapshot: &beta,
            actor: "owner",
        },
        &clock,
        &empty,
    )?;
    let digest = alpha_install.integrity_digest.clone();
    let permission_digest = alpha_install.permission_digest.clone();
    let alpha_review_approval = approved_extension_approval(&review_approval_binding(
        ALPHA,
        alpha_key.extension_id,
        alpha_key.version,
        alpha_key.scope.as_str(),
        &permission_digest,
    ));
    orch.review_extension_permissions(
        &ExtensionReviewRequest {
            project_id: ALPHA,
            key: alpha_key,
            permission_digest: &permission_digest,
            approval_ref: &alpha_review_approval,
            actor: "owner",
        },
        &extension_authority(),
        &clock,
        &empty,
    )?;
    let alpha_activation_approval = approved_extension_approval(&activation_approval_binding(
        ALPHA,
        alpha_key.extension_id,
        alpha_key.version,
        alpha_key.scope.as_str(),
        "project",
        ALPHA,
        &permission_digest,
    ));
    let activated = orch.activate_extension(
        &ExtensionActivationRequest {
            project_id: ALPHA,
            key: alpha_key,
            scope: ScopeRef::project(ALPHA),
            approval_ref: Some(&alpha_activation_approval),
            actor: "owner",
        },
        &extension_authority(),
        &clock,
        &empty,
    )?;
    let installs_before_features = orch.list_extension_installs(ALPHA, 64)?.len();
    let reviews_before_features = orch.list_extension_activations(ALPHA, 64)?.len();

    // --- Compatibility assessments: aggregation, idempotency, update and refusals.
    let compat_json = COMPATIBILITY.replace("__INSTALL_DIGEST__", &digest);
    let compat_recorded = orch.record_extension_compatibility_assessment(
        &ExtensionCompatibilityRequest {
            project_id: ALPHA,
            key: alpha_key,
            definition_json: &compat_json,
            actor: "owner",
        },
        &clock,
        &empty,
    )?;
    let compat_repeat = orch.record_extension_compatibility_assessment(
        &ExtensionCompatibilityRequest {
            project_id: ALPHA,
            key: alpha_key,
            definition_json: &compat_json,
            actor: "owner",
        },
        &clock,
        &empty,
    )?;
    let compat_updated_json = compat_json.replace(
        "\"label\": \"requires_configuration\"",
        "\"label\": \"fully_compatible\"",
    );
    let compat_updated = orch.record_extension_compatibility_assessment(
        &ExtensionCompatibilityRequest {
            project_id: ALPHA,
            key: alpha_key,
            definition_json: &compat_updated_json,
            actor: "owner",
        },
        &clock,
        &empty,
    )?;
    let compat_bad_digest = COMPATIBILITY.replace("__INSTALL_DIGEST__", &"0".repeat(64));
    let compat_refused = orch.record_extension_compatibility_assessment(
        &ExtensionCompatibilityRequest {
            project_id: ALPHA,
            key: alpha_key,
            definition_json: &compat_bad_digest,
            actor: "owner",
        },
        &clock,
        &empty,
    );
    let compat_bad_target = COMPATIBILITY
        .replace("__INSTALL_DIGEST__", &digest)
        .replace("\"target\": \"hermes\"", "\"target\": \"unknown_target\"");
    let compat_target_refused = orch.record_extension_compatibility_assessment(
        &ExtensionCompatibilityRequest {
            project_id: ALPHA,
            key: alpha_key,
            definition_json: &compat_bad_target,
            actor: "owner",
        },
        &clock,
        &empty,
    );
    let compat_count = orch
        .list_extension_compatibility_assessments(ALPHA, 0, 16)?
        .len();
    let compat_recorded_age =
        orch.get_extension_compatibility_assessment(ALPHA, &alpha_key, "hermes", "2026.12")?;
    let compat_beta_refused =
        orch.get_extension_compatibility_assessment(BETA, &alpha_key, "hermes", "2026.12");
    let compatibility_ok = activated.state.as_str() == "active"
        && compat_recorded.record.overall_label == "requires_configuration"
        && !compat_recorded.unchanged
        && compat_repeat.unchanged
        && compat_updated.record.overall_label == "partially_compatible"
        && !compat_updated.unchanged
        && compat_count == 1
        && compat_recorded_age.overall_label == "partially_compatible"
        && error_label(compat_refused) == "extension_compatibility_digest"
        && error_label(compat_target_refused) == "extension_compatibility_target"
        && error_label(compat_beta_refused) == "extension_not_found"
        && orch
            .list_extension_compatibility_assessments(BETA, 0, 16)?
            .is_empty();

    // --- Provenance: trust-class invariants, idempotency and trust resolution.
    let provenance_json = PROVENANCE.replace("__INSTALL_DIGEST__", &digest);
    let provenance_recorded = orch.record_extension_provenance(
        &ExtensionProvenanceRequest {
            project_id: ALPHA,
            key: alpha_key,
            definition_json: &provenance_json,
            actor: "owner",
        },
        &clock,
        &empty,
    )?;
    let provenance_repeat = orch.record_extension_provenance(
        &ExtensionProvenanceRequest {
            project_id: ALPHA,
            key: alpha_key,
            definition_json: &provenance_json,
            actor: "owner",
        },
        &clock,
        &empty,
    )?;
    let verified_json = provenance_json.replace(
        "\"trust_class\": \"local\"",
        "\"trust_class\": \"verified\"",
    );
    let verified_refused = orch.record_extension_provenance(
        &ExtensionProvenanceRequest {
            project_id: ALPHA,
            key: alpha_key,
            definition_json: &verified_json,
            actor: "owner",
        },
        &clock,
        &empty,
    );
    let modified_json = provenance_json.replace(
        "\"trust_class\": \"local\"",
        "\"trust_class\": \"modified\"",
    );
    let modified_refused = orch.record_extension_provenance(
        &ExtensionProvenanceRequest {
            project_id: ALPHA,
            key: alpha_key,
            definition_json: &modified_json,
            actor: "owner",
        },
        &clock,
        &empty,
    );
    let provenance_bad_digest = PROVENANCE.replace("__INSTALL_DIGEST__", &"f".repeat(64));
    let provenance_digest_refused = orch.record_extension_provenance(
        &ExtensionProvenanceRequest {
            project_id: ALPHA,
            key: alpha_key,
            definition_json: &provenance_bad_digest,
            actor: "owner",
        },
        &clock,
        &empty,
    );
    let provenance_count = orch.list_extension_provenance(ALPHA, 0, 16)?.len();
    let provenance_age = orch.get_extension_provenance(ALPHA, &alpha_key)?;
    let trust_before_advisory = orch.resolve_extension_trust(ALPHA, &alpha_key)?;
    let provenance_ok = provenance_recorded.record.definition.trust_class.as_str() == "local"
        && !provenance_recorded.unchanged
        && provenance_repeat.unchanged
        && provenance_count == 1
        && provenance_age.definition.license == "Apache-2.0"
        && error_label(verified_refused) == "extension_provenance_trust"
        && error_label(modified_refused) == "extension_provenance_trust"
        && error_label(provenance_digest_refused) == "extension_provenance_digest"
        && trust_before_advisory.trust_class.as_deref() == Some("local")
        && trust_before_advisory.effective_trust_class.as_deref() == Some("local")
        && !trust_before_advisory.revocation
        && trust_before_advisory.advisory_matches == 0;

    // --- Advisories, revocations and quarantined denial.
    let advisory_recorded = orch.record_extension_advisory(
        &ExtensionAdvisoryRequest {
            scope: ExtensionAdvisoryScope::Project(ALPHA),
            definition_json: ADVISORY,
            actor: "owner",
        },
        &clock,
        &empty,
    )?;
    let advisory_repeat = orch.record_extension_advisory(
        &ExtensionAdvisoryRequest {
            scope: ExtensionAdvisoryScope::Project(ALPHA),
            definition_json: ADVISORY,
            actor: "owner",
        },
        &clock,
        &empty,
    )?;
    let advisory_changed = ADVISORY.replace("fixture_advisory_note", "fixture_advisory_changed");
    let advisory_conflict = orch.record_extension_advisory(
        &ExtensionAdvisoryRequest {
            scope: ExtensionAdvisoryScope::Project(ALPHA),
            definition_json: &advisory_changed,
            actor: "owner",
        },
        &clock,
        &empty,
    );
    let trust_with_advisory = orch.resolve_extension_trust(ALPHA, &alpha_key)?;
    let revocation_recorded = orch.record_extension_advisory(
        &ExtensionAdvisoryRequest {
            scope: ExtensionAdvisoryScope::Global,
            definition_json: REVOCATION,
            actor: "owner",
        },
        &clock,
        &empty,
    )?;
    let revocation_repeat = orch.record_extension_advisory(
        &ExtensionAdvisoryRequest {
            scope: ExtensionAdvisoryScope::Global,
            definition_json: REVOCATION,
            actor: "owner",
        },
        &clock,
        &empty,
    )?;
    let trust_after_revocation = orch.resolve_extension_trust(ALPHA, &alpha_key)?;
    let catalog =
        orch.list_extension_catalog(&ScopeContext::project(ALPHA), &CatalogFilter::default())?;
    let catalog_denied = catalog
        .iter()
        .find(|entry| entry.metadata.extension_id == "alpha-review")
        .map(|entry| entry.availability == Availability::Denied)
        .unwrap_or(false);
    let load_after_revocation = orch.load_extension_instructions(
        &ScopeContext::project(ALPHA),
        &alpha_key,
        "owner",
        &clock,
        &empty,
    );
    let activate_after_revocation = orch.activate_extension(
        &ExtensionActivationRequest {
            project_id: ALPHA,
            key: alpha_key,
            scope: ScopeRef {
                kind: impkeeper_orchestrator::ScopeKind::Agent,
                id: "agent-1".to_string(),
            },
            approval_ref: Some("approval-activate-2"),
            actor: "owner",
        },
        &extension_authority(),
        &clock,
        &empty,
    );
    let alpha_advisories = orch.list_extension_advisories(ALPHA, 0, 32)?.len();
    let beta_advisories = orch.list_extension_advisories(BETA, 0, 32)?;
    let advisory_ok = advisory_recorded.record.definition.kind.as_str() == "advisory"
        && !advisory_recorded.unchanged
        && advisory_repeat.unchanged
        && error_label(advisory_conflict) == "extension_advisory_conflict"
        && trust_with_advisory.advisory_matches == 1
        && !trust_with_advisory.revocation
        && trust_with_advisory.effective_trust_class.as_deref() == Some("local")
        && revocation_recorded.record.definition.kind.as_str() == "revocation"
        && !revocation_recorded.unchanged
        && revocation_repeat.unchanged
        && trust_after_revocation.revocation
        && trust_after_revocation.effective_trust_class.as_deref() == Some("quarantined")
        && trust_after_revocation.advisory_matches == 1
        && catalog_denied
        && error_label(load_after_revocation) == "extension_not_active"
        && error_label(activate_after_revocation) == "extension_quarantined"
        && alpha_advisories == 2
        && beta_advisories.len() == 1
        && beta_advisories[0].definition.kind.as_str() == "revocation";
    // --- Offline registry catalog and SDK descriptor staging.
    let registry_recorded =
        orch.stage_extension_registry_entry(REGISTRY_ENTRY, "owner", &clock, &empty)?;
    let registry_repeat =
        orch.stage_extension_registry_entry(REGISTRY_ENTRY, "owner", &clock, &empty)?;
    let registry_changed = REGISTRY_ENTRY.replace("Fixture skill package", "Changed skill package");
    let registry_conflict =
        orch.stage_extension_registry_entry(&registry_changed, "owner", &clock, &empty);
    let registry_account =
        REGISTRY_ENTRY.replace("\"requires_account\": false", "\"requires_account\": true");
    let registry_account_refused =
        orch.stage_extension_registry_entry(&registry_account, "owner", &clock, &empty);
    let registry_entry =
        orch.get_extension_registry_entry("fixture-registry", "alpha-review", "1.0.0")?;
    let registry_filtered = orch.list_extension_registry_entries(&ExtensionRegistryFilter {
        after_seq: 0,
        limit: 16,
        extension_id: Some("alpha-review"),
        extension_type: Some("skill"),
        trust_class: Some("community"),
    })?;
    let registry_bad_filter = orch.list_extension_registry_entries(&ExtensionRegistryFilter {
        after_seq: 0,
        limit: 16,
        extension_id: None,
        extension_type: Some("unknown_type"),
        trust_class: None,
    });
    let sdk_recorded =
        orch.stage_extension_sdk_descriptor(SDK_DESCRIPTOR, "owner", &clock, &empty)?;
    let sdk_repeat =
        orch.stage_extension_sdk_descriptor(SDK_DESCRIPTOR, "owner", &clock, &empty)?;
    let sdk_changed = SDK_DESCRIPTOR.replace("impkeeper-extension-protocol", "changed-protocol");
    let sdk_conflict = orch.stage_extension_sdk_descriptor(&sdk_changed, "owner", &clock, &empty);
    let sdk_python = SDK_DESCRIPTOR.replace(
        "\"python_core_required\": false",
        "\"python_core_required\": true",
    );
    let sdk_python_refused =
        orch.stage_extension_sdk_descriptor(&sdk_python, "owner", &clock, &empty);
    let sdk_entry = orch.get_extension_sdk_descriptor("protocol", "2026-12-extension-v1")?;
    let sdk_count = orch.list_extension_sdk_descriptors(0, 16)?.len();
    let host_audit = orch.list_extension_host_audit(0, 64)?;
    let registry_sdk_ok = !registry_recorded.unchanged
        && registry_repeat.unchanged
        && error_label(registry_conflict) == "extension_registry_conflict"
        && error_label(registry_account_refused) == "extension_registry_account_required"
        && registry_entry.definition.trust_class.as_str() == "community"
        && registry_entry.revoked
        && registry_entry.advisory_matches == 0
        && registry_filtered.len() == 1
        && error_label(registry_bad_filter) == "extension_registry_filter"
        && !sdk_recorded.unchanged
        && sdk_repeat.unchanged
        && error_label(sdk_conflict) == "extension_sdk_conflict"
        && error_label(sdk_python_refused) == "extension_sdk_core_dependency"
        && sdk_entry.definition.capabilities.len() == 10
        && sdk_count == 1
        && host_audit.iter().any(|row| row.decision == "registry")
        && host_audit.iter().any(|row| row.decision == "sdk")
        && orch.list_extension_installs(ALPHA, 64)?.len() == installs_before_features
        && orch.list_extension_activations(ALPHA, 64)?.len() == reviews_before_features;

    // --- Developer mode: session, validation, redacted export and rollback.
    let credentials = vec!["synthetic_api_key".to_string()];
    let providers = vec!["fixture-model".to_string()];
    let session = orch.start_extension_dev_session(
        &ExtensionDevSessionRequest {
            project_id: ALPHA,
            session_id: "dev-session-1",
            synthetic_credentials: &credentials,
            mock_providers: &providers,
            actor: "owner",
        },
        &clock,
        &empty,
    )?;
    let session_repeat = orch.start_extension_dev_session(
        &ExtensionDevSessionRequest {
            project_id: ALPHA,
            session_id: "dev-session-1",
            synthetic_credentials: &credentials,
            mock_providers: &providers,
            actor: "owner",
        },
        &clock,
        &empty,
    )?;
    let other_providers = vec!["other-model".to_string()];
    let session_conflict = orch.start_extension_dev_session(
        &ExtensionDevSessionRequest {
            project_id: ALPHA,
            session_id: "dev-session-1",
            synthetic_credentials: &credentials,
            mock_providers: &other_providers,
            actor: "owner",
        },
        &clock,
        &empty,
    );
    let beta_session = orch.get_extension_dev_session(BETA, "dev-session-1");
    let validation = orch.validate_extension_dev_snapshot(
        &ExtensionDevValidationRequest {
            project_id: ALPHA,
            session_id: "dev-session-1",
            snapshot: &alpha,
            actor: "owner",
        },
        &clock,
        &empty,
    )?;
    let mut tampered = alpha.clone();
    tampered.skill_md = tampered.skill_md.replace("severity", "colour");
    let failed_validation = orch.validate_extension_dev_snapshot(
        &ExtensionDevValidationRequest {
            project_id: ALPHA,
            session_id: "dev-session-1",
            snapshot: &tampered,
            actor: "owner",
        },
        &clock,
        &empty,
    )?;
    let exported = orch.export_extension_dev_session(ALPHA, "dev-session-1", &empty)?;
    let export_value: Value = serde_json::from_str(&exported)?;
    let raw = rusqlite::Connection::open(&db_path)?;
    raw.execute_batch(
        "CREATE TRIGGER provenance_tx_abort BEFORE INSERT ON extension_audit
         WHEN NEW.decision = 'dev_session' AND NEW.version = 'rollback-session'
         BEGIN SELECT RAISE(ABORT, 'probe'); END;",
    )?;
    let rollback_attempt = orch.start_extension_dev_session(
        &ExtensionDevSessionRequest {
            project_id: ALPHA,
            session_id: "rollback-session",
            synthetic_credentials: &credentials,
            mock_providers: &providers,
            actor: "owner",
        },
        &clock,
        &empty,
    );
    raw.execute_batch("DROP TRIGGER provenance_tx_abort;")?;
    let rollback_absent = orch.get_extension_dev_session(ALPHA, "rollback-session");
    let stopped =
        orch.stop_extension_dev_session(ALPHA, "dev-session-1", "owner", &clock, &empty)?;
    let stopped_again =
        orch.stop_extension_dev_session(ALPHA, "dev-session-1", "owner", &clock, &empty)?;
    let validate_stopped = orch.validate_extension_dev_snapshot(
        &ExtensionDevValidationRequest {
            project_id: ALPHA,
            session_id: "dev-session-1",
            snapshot: &alpha,
            actor: "owner",
        },
        &clock,
        &empty,
    );
    let dev_sessions = orch.list_extension_dev_sessions(ALPHA, 0, 16)?;
    let validation_count = export_value["validations"]
        .as_array()
        .map(|items| items.len())
        .unwrap_or(0);
    let dev_mode_ok = session.record.status == "active"
        && !session.unchanged
        && session_repeat.unchanged
        && error_label(session_conflict) == "extension_dev_conflict"
        && error_label(beta_session) == "extension_dev_not_found"
        && validation.record.outcome == "ok"
        && validation.record.snapshot_digest == digest
        && validation.record.file_count == 3
        && validation.record.permission_count == 1
        && failed_validation.record.outcome == "failed"
        && failed_validation.record.reason == "extension_integrity_mismatch"
        && failed_validation.record.snapshot_digest.is_empty()
        && validation_count == 2
        && export_value["session"]["session_id"] == "dev-session-1"
        && !exported.contains(CANARY)
        && !exported.contains("skill_md")
        && error_label(rollback_attempt) != "ok"
        && error_label(rollback_absent) == "extension_dev_not_found"
        && stopped.record.status == "stopped"
        && !stopped.unchanged
        && stopped_again.unchanged
        && error_label(validate_stopped) == "extension_dev_session_stopped"
        && dev_sessions.len() == 1;

    // --- Telemetry data contract.
    let telemetry_one = orch.record_extension_telemetry(
        &ExtensionTelemetryDraft {
            project_id: ALPHA,
            task_id: None,
            kind: "catalog",
            outcome: "ok",
            extension_id: Some("alpha-review"),
            version: Some("1.0.0"),
            item_count: 2,
            estimated_context_tokens: 120,
            label: "estimated",
            body_collected: false,
            external_requests_issued: 0,
        },
        &clock,
        &empty,
    )?;
    orch.record_extension_telemetry(
        &ExtensionTelemetryDraft {
            project_id: ALPHA,
            task_id: None,
            kind: "load",
            outcome: "refused",
            extension_id: None,
            version: None,
            item_count: 0,
            estimated_context_tokens: 0,
            label: "measured",
            body_collected: false,
            external_requests_issued: 0,
        },
        &clock,
        &empty,
    )?;
    orch.record_extension_telemetry(
        &ExtensionTelemetryDraft {
            project_id: BETA,
            task_id: None,
            kind: "install",
            outcome: "ok",
            extension_id: None,
            version: None,
            item_count: 1,
            estimated_context_tokens: 10,
            label: "calculated",
            body_collected: false,
            external_requests_issued: 0,
        },
        &clock,
        &empty,
    )?;
    let body_refused = orch.record_extension_telemetry(
        &ExtensionTelemetryDraft {
            project_id: ALPHA,
            task_id: None,
            kind: "catalog",
            outcome: "ok",
            extension_id: None,
            version: None,
            item_count: 1,
            estimated_context_tokens: 1,
            label: "estimated",
            body_collected: true,
            external_requests_issued: 0,
        },
        &clock,
        &empty,
    );
    let external_refused = orch.record_extension_telemetry(
        &ExtensionTelemetryDraft {
            project_id: ALPHA,
            task_id: None,
            kind: "catalog",
            outcome: "ok",
            extension_id: None,
            version: None,
            item_count: 1,
            estimated_context_tokens: 1,
            label: "estimated",
            body_collected: false,
            external_requests_issued: 1,
        },
        &clock,
        &empty,
    );
    let listed = orch.list_extension_telemetry(ALPHA, 0, 16)?;
    let summary = orch.extension_telemetry_summary(ALPHA)?;
    let status = orch.extension_telemetry_status()?;
    let pruned = orch.prune_extension_telemetry(
        &ExtensionTelemetryPruneRequest {
            project_id: ALPHA,
            before_unix_seconds: NOW + 1,
            actor: "owner",
        },
        &clock,
        &empty,
    )?;
    let alpha_after_prune = orch.list_extension_telemetry(ALPHA, 0, 16)?;
    let beta_after_prune = orch.list_extension_telemetry(BETA, 0, 16)?;
    let telemetry_ok = telemetry_one.telemetry_seq == 1
        && error_label(body_refused) == "extension_telemetry_body"
        && error_label(external_refused) == "extension_telemetry_external"
        && listed.len() == 2
        && summary.observation_count == 2
        && summary.item_count_total == 2
        && summary.estimated_context_tokens_total == 120
        && summary
            .kind_counts
            .iter()
            .any(|(kind, count)| kind == "catalog" && *count == 1)
        && summary
            .kind_counts
            .iter()
            .any(|(kind, count)| kind == "load" && *count == 1)
        && !status.default_enabled
        && !status.collects_bodies
        && !status.stores_raw_output
        && !status.background_collection
        && status.external_requests_issued == 0
        && status.kinds.len() == 13
        && pruned.removed == 2
        && alpha_after_prune.is_empty()
        && beta_after_prune.len() == 1;
    orch.record_extension_telemetry(
        &ExtensionTelemetryDraft {
            project_id: ALPHA,
            task_id: None,
            kind: "registry",
            outcome: "ok",
            extension_id: None,
            version: None,
            item_count: 1,
            estimated_context_tokens: 0,
            label: "calculated",
            body_collected: false,
            external_requests_issued: 0,
        },
        &clock,
        &empty,
    )?;
    let telemetry_remaining = orch.list_extension_telemetry(ALPHA, 0, 16)?.len();

    // --- New feature rows never contain the instruction-body canary.
    let records_text = format!(
        "{:?}{:?}{:?}{:?}{:?}",
        orch.list_extension_compatibility_assessments(ALPHA, 0, 16)?,
        orch.list_extension_provenance(ALPHA, 0, 16)?,
        orch.list_extension_advisories(ALPHA, 0, 32)?,
        orch.list_extension_registry_entries(&ExtensionRegistryFilter {
            after_seq: 0,
            limit: 16,
            extension_id: None,
            extension_type: None,
            trust_class: None,
        })?,
        orch.list_extension_dev_sessions(ALPHA, 0, 16)?
    );
    let canary_absent = !records_text.contains(CANARY) && !exported.contains(CANARY) && {
        let conn = rusqlite::Connection::open(&db_path)?;
        let mut leaked = 0i64;
        for table in [
            "extension_compatibility_assessments",
            "extension_provenance",
            "extension_advisories",
            "extension_registry_entries",
            "extension_sdk_descriptors",
            "extension_dev_sessions",
            "extension_dev_validations",
            "extension_telemetry_events",
        ] {
            let mut stmt = conn.prepare(&format!("SELECT * FROM {table}"))?;
            let columns = stmt.column_count();
            let mut rows = stmt.query([])?;
            while let Some(row) = rows.next()? {
                for index in 0..columns {
                    let value: rusqlite::types::Value = row.get(index)?;
                    if format!("{value:?}").contains("CANARY") {
                        leaked += 1;
                    }
                }
            }
        }
        leaked == 0
    };

    let foreign_mid = foreign_counts(&db_path)?;
    let core_state_ok = foreign_mid == foreign_before;

    // --- Project deletion removes project rows, keeps host rows and BETA.
    let deleted = orch.delete_project_extensions(
        &ExtensionProjectDeletion {
            project_id: ALPHA,
            actor: "owner",
            approval_ref: Some(&approved_extension_approval(
                &project_deletion_approval_binding(ALPHA),
            )),
        },
        &extension_authority(),
        &clock,
        &empty,
    )?;
    let foreign_after = foreign_counts(&db_path)?;
    let beta_installs = orch.list_extension_installs(BETA, 16)?;
    let registry_after = orch.list_extension_registry_entries(&ExtensionRegistryFilter {
        after_seq: 0,
        limit: 16,
        extension_id: None,
        extension_type: None,
        trust_class: None,
    })?;
    let sdk_after = orch.list_extension_sdk_descriptors(0, 16)?;
    let beta_advisories_after = orch.list_extension_advisories(BETA, 0, 32)?;
    let host_audit_after = orch.list_extension_host_audit(0, 64)?;
    let deletion_ok = deleted.removed_installs == 1
        && deleted.removed_compatibility_assessments == 1
        && deleted.removed_provenance == 1
        && deleted.removed_advisories == 1
        && deleted.removed_dev_sessions == 1
        && deleted.removed_dev_validations == 2
        && deleted.removed_telemetry == 1
        && deleted.removed_audit > 0
        && orch.list_extension_installs(ALPHA, 16)?.is_empty()
        && orch.list_extension_provenance(ALPHA, 0, 16)?.is_empty()
        && orch.list_extension_dev_sessions(ALPHA, 0, 16)?.is_empty()
        && beta_installs.len() == 1
        && registry_after.len() == 1
        && sdk_after.len() == 1
        && beta_advisories_after.len() == 1
        && host_audit_after
            .iter()
            .any(|row| row.decision == "registry")
        && host_audit_after.iter().any(|row| row.decision == "sdk");

    let mut out = serde_json::Map::new();
    out.insert(
        "contract_version".into(),
        json!(ORCHESTRATOR_CONTRACT_VERSION),
    );
    out.insert(
        "extension_contract_version".into(),
        json!(impkeeper_core::EXTENSION_CONTRACT_VERSION),
    );
    out.insert(
        "schema_version".into(),
        json!(impkeeper_core::DB_SCHEMA_VERSION),
    );
    out.insert("compatibility_ok".into(), json!(compatibility_ok));
    out.insert("provenance_ok".into(), json!(provenance_ok));
    out.insert("advisory_ok".into(), json!(advisory_ok));
    out.insert("registry_sdk_ok".into(), json!(registry_sdk_ok));
    out.insert("dev_mode_ok".into(), json!(dev_mode_ok));
    out.insert("telemetry_ok".into(), json!(telemetry_ok));
    out.insert("core_state_ok".into(), json!(core_state_ok));
    out.insert("canary_absent".into(), json!(canary_absent));
    out.insert("deletion_ok".into(), json!(deletion_ok));
    out.insert(
        "foreign_counts_unchanged".into(),
        json!(foreign_mid == foreign_before && foreign_after == foreign_before),
    );
    out.insert("compatibility_count".into(), json!(compat_count));
    out.insert("provenance_count".into(), json!(provenance_count));
    out.insert("advisory_count".into(), json!(alpha_advisories));
    out.insert("registry_entry_count".into(), json!(registry_after.len()));
    out.insert("dev_validation_count".into(), json!(validation_count));
    out.insert("telemetry_remaining".into(), json!(telemetry_remaining));
    Ok(Value::Object(out))
}

fn handover_continuity() -> Result<Value, Box<dyn std::error::Error>> {
    const TASK: &str = "handover-continuity";
    const REFUSED_TASK: &str = "handover-refused";
    const CANARY: &str = "fixture-handover-continuity-canary-wp05";
    let dir = tempfile::tempdir()?;
    let db_path = dir.path().join("handover-continuity.sqlite");
    let clock = FixedClock::new(NOW);
    let redactor = Redactor::empty();
    let canary_redactor = Redactor::new([CANARY])?;
    let env = security_environment(dir.path())?;
    let stores = AuthorityStores {
        approvals: env.approvals.as_ref(),
        broker: &env.broker,
    };
    env.broker
        .store_grant(fixture_grant("g-cont", None, "cred-active", None))?;
    let pending_scope = ApprovalScope {
        project_id: PROJECT.to_string(),
        task_id: TASK.to_string(),
        tool: "fixture".to_string(),
        operation: "fixture_op".to_string(),
        target: "fixture-target".to_string(),
        parameters: json!({}),
        credential_scope: vec![],
        risk: RiskTier::R2Modify,
    };
    let pending_id = env.approvals.submit(pending_scope.clone(), None, false)?;

    let mut orch = new_orchestrator(&db_path, &clock)?;
    let (_, _, _) = fixture_create_claim(&mut orch, &clock, REFUSED_TASK)?;
    let refused_initial = orch.database().get_task(PROJECT, REFUSED_TASK)?.version;
    let refused_stopped = orch.stop(
        PROJECT,
        REFUSED_TASK,
        refused_initial,
        Some(&CheckpointDraft::minimal(1, "refused goal", "next")),
        &clock,
        &redactor,
    )?;
    let refused_cp = orch
        .database()
        .latest_checkpoint_version(PROJECT, REFUSED_TASK)?
        .ok_or("refused checkpoint")?
        .version;
    orch.database_mut()
        .create_task(PROJECT, TASK, &clock, &redactor)?;
    let claim = orch
        .claim_next(PROJECT, "worker", 60, &clock, &redactor)?
        .ok_or("claim missing")?;
    let fence = DelegationFence::from_claim(&claim).map_err(|_| "fence")?;
    orch.database_mut()
        .start_delegation(fence, "slot-1", true, &clock)?;
    orch.database_mut().settle_verified_delegation(
        fence,
        "slot-1",
        &[NonZeroU32::new(41).ok_or("receipt")?],
        &clock,
    )?;
    orch.checkpoint_with_evidence(
        LinkedCheckpointRequest {
            project_id: PROJECT,
            task_id: TASK,
            expected_task_version: claim.task.version,
            draft: &CheckpointDraft::minimal(1, "handover goal", "continue"),
            slots: &["slot-1"],
        },
        &clock,
        &redactor,
    )?;
    orch.database_mut().prepare_effect(
        &NewEffect {
            project_id: PROJECT,
            task_id: TASK,
            idem_key: "idem-conf",
            effect_id: "effect-conf",
            payload: &json!({"step": "confirmed"}),
        },
        &clock,
        &redactor,
    )?;
    orch.database_mut()
        .try_mark_dispatched("idem-conf", &clock, &redactor)?;
    orch.database_mut()
        .confirm_effect("idem-conf", &json!({"ok": true}), &clock, &redactor)?;
    let version_before = orch.database().get_task(PROJECT, TASK)?.version;
    orch.pause(
        PROJECT,
        TASK,
        version_before,
        &CheckpointDraft::minimal(2, "handover goal", "continue on target"),
        &clock,
        &redactor,
    )?;
    let checkpoint_version = orch
        .database()
        .latest_checkpoint_version(PROJECT, TASK)?
        .ok_or("checkpoint missing")?
        .version;
    let paused = orch.database().get_task(PROJECT, TASK)?;
    fixture_provider_snapshot(&mut orch, &clock, "openai", 100, 100, None)?;
    fixture_provider_snapshot(&mut orch, &clock, "anthropic", 100, 0, None)?;
    let openai = fixture_route_candidate(ProviderKind::OpenAi, "acct-a", "gpt");
    let anthropic = fixture_route_candidate(ProviderKind::Anthropic, "acct-b", "claude");
    let candidates = [openai.clone(), anthropic.clone()];
    let requirements = RouteRequirements::default();
    let policy = BackoffPolicy::default();
    let objective = format!("handover objective {CANARY}");
    let authority_entries = [ContextEntryDraft {
        kind: "objective",
        content: objective.as_str(),
    }];
    let semantic_entries = [ContextEntryDraft {
        kind: "semantic.plan",
        content: "verify on target",
    }];
    let loss_note = format!("provider cache {CANARY} omitted");
    let loss_notes = [loss_note.as_str()];
    let note = format!("failover {CANARY}");
    let build = FailoverHandoverBuildFields {
        rotation_reason: RotationReason::ProviderChange,
        resource: RotationResource {
            tokens_before: 900,
            tokens_after: 300,
        },
        authority_entries: &authority_entries,
        semantic_entries: &semantic_entries,
        loss_notes: &loss_notes,
    };
    let handover_fields = FailoverHandoverFields {
        source_provider: "openai",
        source_model: "gpt",
        source_session: "session-a",
        target_session: "session-b",
        checkpoint_version,
        context_version: 0,
        target_context_tokens: Some(10_000),
        actor: "owner",
        note: &note,
        build: Some(build),
    };
    let events_before = match orch.database().replay(PROJECT, TASK, None)? {
        ReplayOutcome::Events(page) => page.events.len(),
        ReplayOutcome::ResyncRequired { .. } => return Err("unexpected resync".into()),
    };
    let grant_refs = TaskAuthorityRefs {
        grant_ids: vec!["g-cont".into()],
        ..TaskAuthorityRefs::default()
    };
    let resolution = orch.handle_provider_failure(
        ProviderFailureDraft {
            project_id: PROJECT,
            task_id: TASK,
            expected_task_version: paused.version,
            failure: ProviderFailureInput::Normalized(ErrorKind::ServerError),
            breaker_key: &route_breaker_key(ProviderKind::OpenAi, "acct-a", "gpt"),
            breaker_failure_threshold: 3,
            breaker_open_duration_s: 600,
            quota_reset_at: None,
            wait_attempt: 0,
            wait_policy: &policy,
            wait_limit_seconds: 3_600,
            wait_resume_policy: ResumePolicy::Auto,
            candidates: &candidates,
            requirements: &requirements,
            handover: Some(&handover_fields),
            decision_note: "provider failover",
            authority: Some(&stores),
            authority_refs: &grant_refs,
        },
        &clock,
        &mut DeterministicRandom::new(5),
        &canary_redactor,
    )?;
    let FailoverResolution::Handover { decision, outcome } = resolution else {
        return Err("expected failover handover".into());
    };
    let failover_build_ok = decision.selected_provider.as_deref() == Some("anthropic")
        && outcome.handover.kind == HandoverKind::Failover
        && outcome.handover.context_version == 1
        && outcome.handover.handover_seq == 1
        && outcome.handover.checkpoint_version == checkpoint_version
        && outcome.task.attempt == 2
        && outcome.task.status == TaskStatus::Queued;
    let reference_settings_ok = outcome.attempt.settings
        == json!({"handover_seq": 1, "checkpoint_version": checkpoint_version, "context_version": 1})
        && outcome.attempt.handover_seq == Some(1)
        && outcome.attempt.mode == AttemptMode::Handover;
    let snapshot = orch
        .context_snapshot(PROJECT, TASK, 1)?
        .ok_or("snapshot missing")?;
    let kinds: Vec<&str> = snapshot
        .entries
        .iter()
        .map(|entry| entry.kind.as_str())
        .collect();
    let snapshot_ok = kinds == vec!["task_status", "checkpoint", "objective", "semantic.plan"]
        && snapshot.entries[1].content == format!("version={checkpoint_version};step=2")
        && snapshot.loss_notes.len() == 1
        && snapshot.entries[2].content.contains("[REDACTED]")
        && !snapshot.entries[2].content.contains(CANARY)
        && snapshot.loss_notes[0].contains("[REDACTED]")
        && !snapshot.loss_notes[0].contains(CANARY);
    let rotations = orch.list_context_rotations(PROJECT, TASK)?;
    let rotation_ok = rotations.len() == 1
        && rotations[0].reason == RotationReason::ProviderChange
        && rotations[0].rotation_seq == 1
        && rotations[0].compression_requests == 0
        && rotations[0].tokens_before == 900
        && rotations[0].tokens_after == 300
        && orch.compression_request_state(PROJECT, TASK)? == 0;
    let continuation =
        orch.context_continuation(PROJECT, TASK, "anthropic", "claude", Some(10_000))?;
    let continuation_ok = continuation.kind == HandoverKind::Failover
        && continuation.handover_seq == 1
        && continuation.context_version == 1
        && continuation.entries == snapshot.entries
        && continuation.loss_notes == snapshot.loss_notes
        && continuation.protected_context_floor == protected_context_floor(&snapshot.entries);
    let events_ok = match orch.database().replay(PROJECT, TASK, None)? {
        ReplayOutcome::Events(page) => {
            let after = &page.events[events_before..];
            after.len() == 4
                && after[0].event_type == EventType::FailoverDecisionRecorded
                && after[1].event_type == EventType::ContextRotated
                && after[2].event_type == EventType::TaskHandoverRecorded
                && after[3].event_type == EventType::TaskStatusChanged
                && after[0].state_version == paused.version
                && after[1].state_version == paused.version + 1
        }
        ReplayOutcome::ResyncRequired { .. } => false,
    };
    let evidence_preserved = orch
        .read_checkpoint_with_evidence(PROJECT, TASK, 1)?
        .is_some_and(|linked| linked.links.len() == 1 && linked.links[0].slot == "slot-1")
        && orch
            .list_delegation_receipts(PROJECT, TASK, "slot-1")?
            .len()
            == 1;
    let approval_preserved = env
        .approvals
        .get(&pending_id)
        .is_some_and(|approval| approval.status == ApprovalStatus::Pending);

    // An unreconciled dispatched effect blocks a further failover until
    // read-back reconciliation.
    orch.database_mut().prepare_effect(
        &NewEffect {
            project_id: PROJECT,
            task_id: TASK,
            idem_key: "idem-disp",
            effect_id: "effect-disp",
            payload: &json!({"step": "dispatched"}),
        },
        &clock,
        &redactor,
    )?;
    orch.database_mut()
        .try_mark_dispatched("idem-disp", &clock, &redactor)?;
    let queued_version = orch.database().get_task(PROJECT, TASK)?.version;
    let reconciliation_required = error_label(orch.handle_provider_failure(
        ProviderFailureDraft {
            project_id: PROJECT,
            task_id: TASK,
            expected_task_version: queued_version,
            failure: ProviderFailureInput::Normalized(ErrorKind::ServerError),
            breaker_key: &route_breaker_key(ProviderKind::OpenAi, "acct-a", "gpt"),
            breaker_failure_threshold: 3,
            breaker_open_duration_s: 600,
            quota_reset_at: None,
            wait_attempt: 0,
            wait_policy: &policy,
            wait_limit_seconds: 3_600,
            wait_resume_policy: ResumePolicy::Auto,
            candidates: &candidates,
            requirements: &requirements,
            handover: None,
            decision_note: "blocked by journal",
            authority: Some(&stores),
            authority_refs: &grant_refs,
        },
        &clock,
        &mut DeterministicRandom::new(8),
        &redactor,
    )) == "reconciliation_required";

    // Ambiguous context source and wrong rotation reason refuse without writes.
    let refused_candidates = [openai.clone(), anthropic.clone()];
    let refused_ambiguous = FailoverHandoverFields {
        source_provider: "openai",
        source_model: "gpt",
        source_session: "session-a",
        target_session: "session-b",
        checkpoint_version: refused_cp,
        context_version: 1,
        target_context_tokens: Some(10_000),
        actor: "owner",
        note: "ambiguous context",
        build: Some(FailoverHandoverBuildFields {
            rotation_reason: RotationReason::ProviderChange,
            resource: RotationResource {
                tokens_before: 100,
                tokens_after: 50,
            },
            authority_entries: &authority_entries,
            semantic_entries: &semantic_entries,
            loss_notes: &loss_notes,
        }),
    };
    let context_source_label = error_label(orch.handle_provider_failure(
        ProviderFailureDraft {
            project_id: PROJECT,
            task_id: REFUSED_TASK,
            expected_task_version: refused_stopped.version,
            failure: ProviderFailureInput::Normalized(ErrorKind::ServerError),
            breaker_key: &route_breaker_key(ProviderKind::OpenAi, "acct-a", "gpt"),
            breaker_failure_threshold: 3,
            breaker_open_duration_s: 600,
            quota_reset_at: None,
            wait_attempt: 0,
            wait_policy: &policy,
            wait_limit_seconds: 3_600,
            wait_resume_policy: ResumePolicy::Auto,
            candidates: &refused_candidates,
            requirements: &requirements,
            handover: Some(&refused_ambiguous),
            decision_note: "ambiguous context",
            authority: Some(&stores),
            authority_refs: &grant_refs,
        },
        &clock,
        &mut DeterministicRandom::new(6),
        &redactor,
    ));
    let context_source_refused = context_source_label == "failover_handover_context";
    let refused_reason = FailoverHandoverFields {
        source_provider: "openai",
        source_model: "gpt",
        source_session: "session-a",
        target_session: "session-b",
        checkpoint_version: refused_cp,
        context_version: 0,
        target_context_tokens: Some(10_000),
        actor: "owner",
        note: "wrong rotation",
        build: Some(FailoverHandoverBuildFields {
            rotation_reason: RotationReason::Manual,
            resource: RotationResource {
                tokens_before: 100,
                tokens_after: 50,
            },
            authority_entries: &authority_entries,
            semantic_entries: &semantic_entries,
            loss_notes: &loss_notes,
        }),
    };
    let rotation_reason_label = error_label(orch.handle_provider_failure(
        ProviderFailureDraft {
            project_id: PROJECT,
            task_id: REFUSED_TASK,
            expected_task_version: refused_stopped.version,
            failure: ProviderFailureInput::Normalized(ErrorKind::ServerError),
            breaker_key: &route_breaker_key(ProviderKind::OpenAi, "acct-a", "gpt"),
            breaker_failure_threshold: 3,
            breaker_open_duration_s: 600,
            quota_reset_at: None,
            wait_attempt: 0,
            wait_policy: &policy,
            wait_limit_seconds: 3_600,
            wait_resume_policy: ResumePolicy::Auto,
            candidates: &refused_candidates,
            requirements: &requirements,
            handover: Some(&refused_reason),
            decision_note: "wrong rotation",
            authority: Some(&stores),
            authority_refs: &grant_refs,
        },
        &clock,
        &mut DeterministicRandom::new(7),
        &redactor,
    ));
    let rotation_reason_refused = rotation_reason_label == "context_handover_rotation";
    let no_partial_write = orch.context_snapshot(PROJECT, REFUSED_TASK, 1)?.is_none()
        && orch
            .list_context_rotations(PROJECT, REFUSED_TASK)?
            .is_empty()
        && orch.list_handovers(PROJECT, REFUSED_TASK)?.is_empty()
        && orch
            .list_failover_decisions(PROJECT, REFUSED_TASK)?
            .is_empty()
        && orch.database().list_attempts(PROJECT, REFUSED_TASK)?.len() == 1
        && orch.database().get_task(PROJECT, REFUSED_TASK)?.status == TaskStatus::Stopped;

    // Recovery blocks on the pending approval before reconciliation; after
    // approval and resume the dispatched effect reconciles by read-back.
    let mut checks = HashMap::new();
    checks.insert(TASK.to_string(), TaskRevalidation::all_clear());
    let mut refs = HashMap::new();
    refs.insert(
        TASK.to_string(),
        TaskAuthorityRefs {
            approval_ids: vec![pending_id.clone()],
            grant_ids: vec!["g-cont".into()],
            credential_id: None,
        },
    );
    let recovery_authority = RecoveryAuthority {
        stores: AuthorityStores {
            approvals: env.approvals.as_ref(),
            broker: &env.broker,
        },
        refs: &refs,
    };
    let mut receiver = HandoverFixtureReceiver::default();
    let blocked = orch.recover(
        PROJECT,
        &mut receiver,
        &checks,
        Some(&recovery_authority),
        &clock,
        &redactor,
    )?;
    let approval_blocked = blocked.resumed.is_empty()
        && blocked
            .blocked
            .iter()
            .any(|entry| entry.task_id == TASK && entry.reason == "approval_pending")
        && receiver.dispatch.get() == 0
        && receiver.read_back.get() == 0
        && orch.database().get_journal("idem-disp")?.state.as_str() == "dispatched";
    env.approvals
        .approve(&pending_id, &pending_scope, "owner", None)?;
    let blocked_version = orch.database().get_task(PROJECT, TASK)?.version;
    orch.resume(PROJECT, TASK, blocked_version, &clock, &redactor)?;
    let recovered = orch.recover(
        PROJECT,
        &mut receiver,
        &checks,
        Some(&recovery_authority),
        &clock,
        &redactor,
    )?;
    let reconcilation_ok = recovered.resumed.len() == 1
        && recovered.resumed[0].task_id == TASK
        && receiver.dispatch.get() == 0
        && receiver.read_back.get() == 1
        && orch.database().get_journal("idem-disp")?.state.as_str() == "reconciled"
        && orch.database().get_journal("idem-conf")?.state.as_str() == "confirmed";

    // Retry never repeats the confirmed operation.
    let claimed_retry = orch
        .claim_next(PROJECT, "worker-2", 60, &clock, &redactor)?
        .ok_or("replacement claim missing")?;
    let failed = orch.finish(
        &FinishRequest {
            project_id: PROJECT,
            task_id: TASK,
            expected_version: claimed_retry.task.version,
            proof: LeaseProof {
                owner: &claimed_retry.lease.owner,
                lease_epoch: claimed_retry.lease.lease_epoch,
            },
            outcome: FinishOutcome::Failed {
                reason: "fixture_failure",
            },
        },
        &clock,
        &redactor,
    )?;
    let retried = orch.retry(PROJECT, TASK, failed.version, None, &clock, &redactor)?;
    let existing = orch.database_mut().prepare_effect(
        &NewEffect {
            project_id: PROJECT,
            task_id: TASK,
            idem_key: "idem-conf",
            effect_id: "effect-conf",
            payload: &json!({"step": "confirmed"}),
        },
        &clock,
        &redactor,
    )?;
    let no_repeat = orch
        .database_mut()
        .try_mark_dispatched("idem-conf", &clock, &redactor)?
        .is_none();
    let retry_no_repeat = retried.attempt == 3
        && existing.state.as_str() == "confirmed"
        && no_repeat
        && receiver.dispatch.get() == 0;

    // A grant revoked between sessions is not restored by the handover.
    env.broker.revoke_grant("g-cont")?;
    let mut revoked_refs = HashMap::new();
    revoked_refs.insert(
        TASK.to_string(),
        TaskAuthorityRefs {
            approval_ids: Vec::new(),
            grant_ids: vec!["g-cont".into()],
            credential_id: None,
        },
    );
    let revoked_authority = RecoveryAuthority {
        stores: AuthorityStores {
            approvals: env.approvals.as_ref(),
            broker: &env.broker,
        },
        refs: &revoked_refs,
    };
    let mut receiver_revoked = HandoverFixtureReceiver::default();
    let revoked = orch.recover(
        PROJECT,
        &mut receiver_revoked,
        &checks,
        Some(&revoked_authority),
        &clock,
        &redactor,
    )?;
    let revoked_grant_blocked = revoked.resumed.is_empty()
        && revoked
            .blocked
            .iter()
            .any(|entry| entry.task_id == TASK && entry.reason == "grant_revoked")
        && receiver_revoked.dispatch.get() == 0;

    let canaries_absent = !serde_json::to_string(&snapshot)?.contains(CANARY)
        && !serde_json::to_string(&rotations)?.contains(CANARY)
        && !serde_json::to_string(&continuation)?.contains(CANARY)
        && !serde_json::to_string(&orch.list_handovers(PROJECT, TASK)?)?.contains(CANARY)
        && !db_bytes_contain(&db_path, CANARY);

    let mut out = serde_json::Map::new();
    out.insert(
        "contract_version".into(),
        json!(ORCHESTRATOR_CONTRACT_VERSION),
    );
    out.insert(
        "context_engine_contract_version".into(),
        json!(CONTEXT_ENGINE_CONTRACT_VERSION),
    );
    out.insert(
        "quota_failover_contract_version".into(),
        json!(QUOTA_FAILOVER_CONTRACT_VERSION),
    );
    out.insert(
        "session_handover_contract_version".into(),
        json!(SESSION_HANDOVER_CONTRACT_VERSION),
    );
    out.insert(
        "schema_version".into(),
        json!(impkeeper_core::DB_SCHEMA_VERSION),
    );
    out.insert("context_source_label".into(), json!(context_source_label));
    out.insert("rotation_reason_label".into(), json!(rotation_reason_label));
    for (key, value) in [
        ("failover_build_ok", failover_build_ok),
        ("reference_settings_ok", reference_settings_ok),
        ("snapshot_ok", snapshot_ok),
        ("rotation_ok", rotation_ok),
        ("continuation_ok", continuation_ok),
        ("events_ok", events_ok),
        ("evidence_preserved", evidence_preserved),
        ("approval_preserved", approval_preserved),
        ("context_source_refused", context_source_refused),
        ("rotation_reason_refused", rotation_reason_refused),
        ("no_partial_write", no_partial_write),
        ("approval_blocked", approval_blocked),
        ("reconciliation_required", reconciliation_required),
        ("reconciliation_ok", reconcilation_ok),
        ("retry_no_repeat", retry_no_repeat),
        ("revoked_grant_blocked", revoked_grant_blocked),
        ("canaries_absent", canaries_absent),
    ] {
        out.insert(key.into(), json!(value));
    }
    Ok(Value::Object(out))
}

fn activity_achievements() -> Result<Value, Box<dyn std::error::Error>> {
    const PROFILE: &str = "fixture-owner";
    const PROJECT: &str = "project-a";
    const PROJECT_L: &str = "project-b";
    const CANARY: &str = "fixture-activity-achievements-canary-wp17";
    let dir = tempfile::tempdir()?;
    let db_path = dir.path().join("activity-achievements.sqlite");
    let clock = FixedClock::new(NOW);
    let redactor = Redactor::empty();
    let canary_redactor = Redactor::new([CANARY])?;
    let mut random = DeterministicRandom::new(17);
    let mut db = Database::open_migrated(&db_path, &clock, &mut random)?;

    let empty_page = db.achievement_page(PROFILE)?;
    let hidden_masked_before_unlock = empty_page.unlocked_count == 0
        && empty_page.total_count == 17
        && empty_page
            .goals
            .iter()
            .filter(|goal| goal.id.is_none())
            .all(|goal| goal.name == "???" && goal.progress.is_none() && !goal.unlocked)
        && empty_page
            .goals
            .iter()
            .filter(|goal| goal.id.is_none())
            .count()
            == 6;

    db.record_owner_interaction(
        PROFILE,
        OwnerInteraction::WorkspaceClosed,
        &clock,
        &redactor,
    )?;
    clock.advance(1);
    for index in 1..=5 {
        db.create_task(PROJECT, &format!("task-a{index}"), &clock, &redactor)?;
    }
    let projection_queued = db.activity_office_projection(PROJECT)?;
    let office_waiting_count = projection_queued.waiting_count;
    let office_desks = projection_queued.desks.len();

    let claim_a1 = db
        .claim_next_task(PROJECT, "worker-a", 600, &clock, &redactor)?
        .ok_or("claim a1")?;
    let fence = DelegationFence::from_claim(&claim_a1).map_err(|_| "fence")?;
    db.start_delegation(fence, "slot-v", false, &clock)?;
    db.settle_verified_delegation(
        fence,
        "slot-v",
        &[NonZeroU32::new(7).ok_or("receipt")?],
        &clock,
    )?;
    let version_a1 = db.get_task(PROJECT, "task-a1")?.version;
    db.steer_task(
        PROJECT,
        "task-a1",
        version_a1,
        &SteerUpdate {
            from_step: 0,
            invalidated_steps: Vec::new(),
            invalidated_approvals: Vec::new(),
            note: Some("fixture steering note".to_string()),
        },
        &clock,
        &redactor,
    )?;
    db.save_checkpoint(
        PROJECT,
        "task-a1",
        1,
        &json!({"step": 1}),
        &clock,
        &redactor,
    )?;
    clock.advance(1);
    db.record_restart_recovery(PROFILE, PROJECT, "task-a1", &clock, &redactor)?;
    clock.advance(1);

    // Long-haul task in a second project with three attempts before verified
    // completion (also proving the profile-wide unlock set across projects).
    db.create_task(PROJECT_L, "task-l", &clock, &redactor)?;
    for _ in 0..2 {
        let claimed = db
            .claim_next_task(PROJECT_L, "worker-l", 600, &clock, &redactor)?
            .ok_or("claim task-l")?;
        let version = db.get_task(PROJECT_L, "task-l")?.version;
        db.finish_task(
            PROJECT_L,
            "task-l",
            version,
            LeaseProof {
                owner: &claimed.lease.owner,
                lease_epoch: claimed.lease.lease_epoch,
            },
            FinishOutcome::Failed {
                reason: "fixture_failure",
            },
            &clock,
            &redactor,
        )?;
        let version = db.get_task(PROJECT_L, "task-l")?.version;
        db.retry_task(PROJECT_L, "task-l", version, None, &clock, &redactor)?;
    }
    let claim_l = db
        .claim_next_task(PROJECT_L, "worker-l", 600, &clock, &redactor)?
        .ok_or("claim task-l final")?;
    let version_l = db.get_task(PROJECT_L, "task-l")?.version;
    db.finish_task(
        PROJECT_L,
        "task-l",
        version_l,
        LeaseProof {
            owner: &claim_l.lease.owner,
            lease_epoch: claim_l.lease.lease_epoch,
        },
        FinishOutcome::Completed,
        &clock,
        &redactor,
    )?;

    // Three running leads plus one open shared-desk slot: four desks.
    let claim_a2 = db
        .claim_next_task(PROJECT, "worker-b", 600, &clock, &redactor)?
        .ok_or("claim a2")?;
    let _claim_a3 = db
        .claim_next_task(PROJECT, "worker-c", 600, &clock, &redactor)?
        .ok_or("claim a3")?;
    let _claim_a4 = db
        .claim_next_task(PROJECT, "worker-d", 600, &clock, &redactor)?
        .ok_or("claim a4")?;
    db.start_delegation(
        DelegationFence::from_claim(&claim_a2).map_err(|_| "fence")?,
        "slot-open",
        false,
        &clock,
    )?;
    let version_a1 = db.get_task(PROJECT, "task-a1")?.version;
    db.finish_task(
        PROJECT,
        "task-a1",
        version_a1,
        LeaseProof {
            owner: &claim_a1.lease.owner,
            lease_epoch: claim_a1.lease.lease_epoch,
        },
        FinishOutcome::Completed,
        &clock,
        &redactor,
    )?;
    clock.advance(1);
    // The second queued task was admitted to a permanent desk once a1 left.
    let projection_active = db.activity_office_projection(PROJECT)?;
    let projection_repeat = db.activity_office_projection(PROJECT)?;
    let office_deterministic = projection_active == projection_repeat;
    db.record_owner_interaction(
        PROFILE,
        OwnerInteraction::OpenFinishedTaskDetails {
            task_id: "task-a1".to_string(),
        },
        &clock,
        &redactor,
    )?;
    for (kind, id) in [
        (InspectTargetKind::Task, "task-a1"),
        (InspectTargetKind::Message, "message-1"),
        (InspectTargetKind::Agent, "agent-1"),
        (InspectTargetKind::Task, "task-l"),
        (InspectTargetKind::Message, "message-2"),
    ] {
        db.record_owner_interaction(
            PROFILE,
            OwnerInteraction::InspectItem {
                target_kind: kind,
                target_id: id.to_string(),
            },
            &clock,
            &redactor,
        )?;
    }
    db.record_owner_interaction(
        PROFILE,
        OwnerInteraction::OpenApprovalDetails {
            approval_id: "approval-1".to_string(),
        },
        &clock,
        &redactor,
    )?;
    db.record_owner_interaction(
        PROFILE,
        OwnerInteraction::ApprovalDecisionRecorded {
            approval_id: "approval-1".to_string(),
            decision: ApprovalDecision::Approved,
        },
        &clock,
        &redactor,
    )?;
    db.record_owner_interaction(
        PROFILE,
        OwnerInteraction::ReplayActivityStream {
            from_seq: 1,
            latest_seq: 5,
        },
        &clock,
        &redactor,
    )?;
    db.record_owner_interaction(
        PROFILE,
        OwnerInteraction::WorkspaceOpened,
        &clock,
        &redactor,
    )?;
    let report = db.activate_emergency_stop(PROFILE, &clock)?;
    db.release_emergency_stop(PROFILE, report.state.version, &[], &clock)?;

    let page = db.evaluate_achievements(PROFILE, &clock)?;
    let expected = [
        "first-light",
        "four-desks",
        "team-lead",
        "long-haul",
        "steering-wheel",
        "receipt-reader",
        "night-shift",
        "curious-colleague",
        "fine-print",
        "red-button",
        "clean-recovery",
        "time-traveller",
    ];
    let unlocked_goal_ids: Vec<&str> = page
        .goals
        .iter()
        .filter(|goal| goal.unlocked)
        .filter_map(|goal| goal.id.as_deref())
        .collect();
    let goals_ok = expected.iter().all(|id| unlocked_goal_ids.contains(id));
    let unseen_before = page.unseen_count;
    let latest_seq = db
        .list_app_events(PROFILE, 0, 256)?
        .last()
        .map(|event| event.seq)
        .ok_or("app events")?;
    let seen = db.mark_achievement_notices_seen(PROFILE, latest_seq, &clock)?;
    let unseen_after = seen.unseen_count;

    let mut replayed = Vec::new();
    let mut after = 0i64;
    loop {
        let batch = db.list_app_events(PROFILE, after, 4)?;
        if batch.is_empty() {
            break;
        }
        for event in &batch {
            if replayed.last().is_some_and(|last| event.seq <= *last) {
                return Err("app event replay gap".into());
            }
            replayed.push(event.seq);
            after = event.seq;
        }
    }
    let replay_no_gaps = replayed.windows(2).all(|pair| pair[1] > pair[0]);
    let canary_rejected = matches!(
        db.record_owner_interaction(
            PROFILE,
            OwnerInteraction::OpenFinishedTaskDetails {
                task_id: CANARY.to_string(),
            },
            &clock,
            &canary_redactor,
        ),
        Err(StorageError::Activity("activity_redaction"))
    );
    let app_event_listing = db.list_app_events(PROFILE, 0, 256)?;
    let canary_absent = canary_rejected
        && !db_bytes_contain(&db_path, CANARY)
        && !serde_json::to_string(&page)?.contains(CANARY)
        && !serde_json::to_string(&app_event_listing)?.contains(CANARY);

    let mut out = serde_json::Map::new();
    out.insert(
        "contract_version".into(),
        json!(ACTIVITY_ACHIEVEMENTS_CONTRACT_VERSION),
    );
    out.insert(
        "schema_version".into(),
        json!(impkeeper_core::DB_SCHEMA_VERSION),
    );
    out.insert(
        "hidden_masked_before_unlock".into(),
        json!(hidden_masked_before_unlock),
    );
    out.insert("office_waiting_count".into(), json!(office_waiting_count));
    out.insert("office_desks".into(), json!(office_desks));
    out.insert("office_deterministic".into(), json!(office_deterministic));
    out.insert(
        "office_floor_scoped".into(),
        json!(projection_active.floor.project_id == PROJECT),
    );
    out.insert(
        "office_whiteboard".into(),
        json!(projection_active.whiteboard.completed_task_ids),
    );
    out.insert(
        "office_shared_occupied".into(),
        json!(
            projection_active
                .shared_desk
                .seats
                .iter()
                .filter(|seat| seat.occupant.is_some())
                .count()
        ),
    );
    out.insert(
        "office_deliveries".into(),
        json!(projection_active.deliveries.len()),
    );
    out.insert("unlocked_count".into(), json!(page.unlocked_count));
    out.insert("unlocked_goals_ok".into(), json!(goals_ok));
    out.insert("unlocked_goal_ids".into(), json!(unlocked_goal_ids));
    out.insert("unseen_before".into(), json!(unseen_before));
    out.insert("unseen_after".into(), json!(unseen_after));
    out.insert("replay_events".into(), json!(replayed.len()));
    out.insert("replay_no_gaps".into(), json!(replay_no_gaps));
    out.insert("canary_absent".into(), json!(canary_absent));
    Ok(Value::Object(out))
}

fn trace_usage() -> Result<Value, Box<dyn std::error::Error>> {
    const TASK: &str = "trace-task";
    const CANARY: &str = "fixture-trace-usage-canary-wp10";
    let dir = tempfile::tempdir()?;
    let db_path = dir.path().join("trace-usage.sqlite");
    let clock = TelemetryClock::new(NOW);
    let redactor = Redactor::new([CANARY])?;
    let empty = Redactor::empty();
    let mut random = DeterministicRandom::new(7);
    let mut orch = Orchestrator::open(&db_path, &clock, &mut random)?;

    // t0: queued task with its initial attempt.
    clock.at(NOW);
    orch.database_mut()
        .create_task(PROJECT, TASK, &clock, &empty)?;

    // t1: claim, execution phase.
    clock.at(NOW + 10);
    let claim = orch
        .claim_next(PROJECT, "worker-1", 3600, &clock, &empty)?
        .ok_or("claim missing")?;

    // t2: tool call, failed step and compression outcome.
    clock.at(NOW + 20);
    for (kind, fingerprint, step) in [
        (StepKind::ToolCall, "fp-tool-1", 1),
        (StepKind::Failure, "fp-fail-1", 2),
        (StepKind::Compression, "fp-comp-1", 3),
    ] {
        let fence = DelegationFence::from_claim(&claim)?;
        let result = orch.record_step_outcome(
            StepOutcomeInput {
                fence,
                kind,
                fingerprint,
                step,
            },
            &clock,
            &empty,
        )?;
        if result.stop.is_some() {
            return Err("unexpected loop stop".into());
        }
    }

    // t3: overlapping subagent slots (nested); t4/t5: settle child and parent.
    clock.at(NOW + 30);
    let fence = DelegationFence::from_claim(&claim)?;
    orch.database_mut()
        .start_delegation(fence, "slot-a", true, &clock)?;
    let fence = DelegationFence::from_claim(&claim)?;
    orch.database_mut()
        .start_nested_delegation(fence, "slot-a", "slot-a-child", false, &clock)?;
    clock.at(NOW + 40);
    let fence = DelegationFence::from_claim(&claim)?;
    orch.database_mut().settle_delegation(
        fence,
        "slot-a-child",
        DelegationState::OptionalFailed,
        &clock,
    )?;
    clock.at(NOW + 50);
    let fence = DelegationFence::from_claim(&claim)?;
    orch.database_mut().settle_verified_delegation(
        fence,
        "slot-a",
        &[NonZeroU32::new(7).ok_or("evidence id")?],
        &clock,
    )?;

    // t6: checkpoint; t7: waiting for approval; t8: requeued after 20 s.
    clock.at(NOW + 60);
    let checkpoint = CheckpointDraft::minimal(2, "fixture task", "finish");
    orch.checkpoint(PROJECT, TASK, &checkpoint, &clock, &empty)?;
    clock.at(NOW + 70);
    let version = orch.database().get_task(PROJECT, TASK)?.version;
    orch.wait(
        &WaitRequest {
            project_id: PROJECT,
            task_id: TASK,
            expected_version: version,
            reason: WaitReason::Approval,
            resume_policy: ResumePolicy::Auto,
            next_eligible_at: None,
        },
        &clock,
        &empty,
    )?;
    clock.at(NOW + 90);
    let version = orch.database().get_task(PROJECT, TASK)?.version;
    orch.database_mut()
        .requeue_waiting(PROJECT, TASK, version, &clock, &empty)?;

    // t9: claim again; t10: paused.
    clock.at(NOW + 100);
    orch.claim_next(PROJECT, "worker-1", 3600, &clock, &empty)?
        .ok_or("second claim missing")?;
    clock.at(NOW + 110);
    let version = orch.database().get_task(PROJECT, TASK)?.version;
    orch.database_mut()
        .pause_task(PROJECT, TASK, version, &clock, &empty)?;

    // t11..t13: labelled cost evidence.
    let eur_pricing = || PricingSnapshotDraft {
        version: "pricing-2026-12",
        currency: "EUR",
        rates: TelemetryPricingRates {
            input_micros_per_million: 2_000_000,
            output_micros_per_million: 8_000_000,
            cache_read_micros_per_million: 500_000,
            cache_write_micros_per_million: 1_000_000,
        },
    };
    let usd_pricing = PricingSnapshotDraft {
        version: "pricing-usd",
        currency: "USD",
        rates: TelemetryPricingRates {
            input_micros_per_million: 1,
            output_micros_per_million: 1,
            cache_read_micros_per_million: 1,
            cache_write_micros_per_million: 1,
        },
    };
    clock.at(NOW + 120);
    orch.record_cost_evidence(
        CostEvidenceDraft {
            project_id: PROJECT,
            task_id: TASK,
            token_label: TelemetryLabel::ProviderReported,
            tokens: TelemetryTokens {
                input_tokens: Some(1_000_000),
                output_tokens: Some(50_000),
                reasoning_tokens: Some(20_000),
                cache_read_tokens: Some(200_000),
                cache_write_tokens: Some(100_000),
                uncached_tokens: None,
            },
            cost_label: TelemetryLabel::ProviderReported,
            cost_micros: Some(7_500_000),
            pricing: Some(eur_pricing()),
            note: Some("fixture provider report"),
        },
        &clock,
        &empty,
    )?;
    orch.record_cost_evidence(
        CostEvidenceDraft {
            project_id: PROJECT,
            task_id: TASK,
            token_label: TelemetryLabel::ProviderReported,
            tokens: TelemetryTokens {
                input_tokens: Some(1_000_000),
                output_tokens: Some(1_000_000),
                reasoning_tokens: Some(500_000),
                cache_read_tokens: Some(0),
                cache_write_tokens: Some(0),
                uncached_tokens: None,
            },
            cost_label: TelemetryLabel::Calculated,
            cost_micros: None,
            pricing: Some(eur_pricing()),
            note: None,
        },
        &clock,
        &empty,
    )?;
    clock.at(NOW + 130);
    orch.record_cost_evidence(
        CostEvidenceDraft {
            project_id: PROJECT,
            task_id: TASK,
            token_label: TelemetryLabel::Estimated,
            tokens: TelemetryTokens {
                input_tokens: Some(10),
                output_tokens: Some(5),
                reasoning_tokens: None,
                cache_read_tokens: Some(0),
                cache_write_tokens: Some(0),
                uncached_tokens: None,
            },
            cost_label: TelemetryLabel::Estimated,
            cost_micros: Some(42),
            pricing: Some(eur_pricing()),
            note: None,
        },
        &clock,
        &empty,
    )?;
    orch.record_cost_evidence(
        CostEvidenceDraft {
            project_id: PROJECT,
            task_id: TASK,
            token_label: TelemetryLabel::Unknown,
            tokens: TelemetryTokens::default(),
            cost_label: TelemetryLabel::Unknown,
            cost_micros: None,
            pricing: None,
            note: None,
        },
        &clock,
        &empty,
    )?;
    clock.at(NOW + 140);
    let canary_label = error_label(orch.record_cost_evidence(
        CostEvidenceDraft {
            project_id: PROJECT,
            task_id: TASK,
            token_label: TelemetryLabel::ProviderReported,
            tokens: TelemetryTokens {
                input_tokens: Some(1_000),
                output_tokens: Some(10),
                cache_read_tokens: Some(0),
                cache_write_tokens: Some(0),
                ..Default::default()
            },
            cost_label: TelemetryLabel::ProviderReported,
            cost_micros: Some(7),
            pricing: Some(eur_pricing()),
            note: Some(CANARY),
        },
        &clock,
        &redactor,
    ));
    let measured_evidence = orch.record_cost_evidence(
        CostEvidenceDraft {
            project_id: PROJECT,
            task_id: TASK,
            token_label: TelemetryLabel::Measured,
            tokens: TelemetryTokens {
                input_tokens: Some(100),
                output_tokens: Some(20),
                reasoning_tokens: None,
                cache_read_tokens: Some(10),
                cache_write_tokens: Some(0),
                uncached_tokens: None,
            },
            cost_label: TelemetryLabel::Measured,
            cost_micros: Some(5),
            pricing: Some(usd_pricing),
            note: None,
        },
        &clock,
        &empty,
    )?;

    // t14: provider-reported and estimated cache observations.
    clock.at(NOW + 150);
    let prefix = "a".repeat(64);
    orch.record_cache_observation(
        CacheObservationDraft {
            project_id: PROJECT,
            task_id: TASK,
            actor: "owner",
            prefix_sha256: &prefix,
            measurement: CacheMeasurementInput {
                reported: Some(ProviderCacheReport {
                    cache_read_tokens: 60,
                    cache_write_tokens: 20,
                    uncached_input_tokens: 20,
                }),
                estimated_input_tokens: None,
            },
        },
        &clock,
        &empty,
    )?;
    orch.record_cache_observation(
        CacheObservationDraft {
            project_id: PROJECT,
            task_id: TASK,
            actor: "owner",
            prefix_sha256: &prefix,
            measurement: CacheMeasurementInput {
                reported: None,
                estimated_input_tokens: Some(400),
            },
        },
        &clock,
        &empty,
    )?;

    // t15: failover decision with the effective effort.
    clock.at(NOW + 160);
    orch.record_failover_decision(
        FailoverDecisionDraft {
            project_id: PROJECT,
            task_id: TASK,
            failure_class: FailureClass::Quota,
            route_mode: RouteMode::Balanced,
            policy: ProjectPolicy::Standard,
            selected_provider: Some("anthropic"),
            selected_model: Some("claude-fixture"),
            selected_effort: Some("medium"),
            threshold_stage: ThresholdStage::Exhausted,
            paid_fallback_authorized: false,
            paid_fallback_billed: false,
            exclusions: &[],
            note: "fixture failover",
        },
        &clock,
        &empty,
    )?;

    // t16: context snapshot; t17: handover to a new session and attempt.
    clock.at(NOW + 170);
    let entries = [ContextEntryDraft {
        kind: "instructions",
        content: "fixture context entry",
    }];
    orch.database_mut().record_context_snapshot(
        ContextSnapshotDraft {
            project_id: PROJECT,
            task_id: TASK,
            entries: &entries,
            loss_notes: &[],
        },
        &clock,
        &empty,
    )?;
    clock.at(NOW + 180);
    let checkpoint_version = orch
        .database()
        .latest_checkpoint_version(PROJECT, TASK)?
        .ok_or("missing checkpoint")?
        .version;
    let version = orch.database().get_task(PROJECT, TASK)?.version;
    let handover = orch.handover_task(
        HandoverDraft {
            project_id: PROJECT,
            task_id: TASK,
            expected_task_version: version,
            kind: "provider_change",
            source_provider: "openai",
            source_model: "source-model",
            target_provider: "anthropic",
            target_model: "target-model",
            source_session: "host-session-a",
            target_session: "host-session-b",
            checkpoint_version,
            context_version: 1,
            target_context_tokens: Some(8192),
            actor: "owner",
            note: "fixture handover",
        },
        &clock,
        &empty,
    )?;
    let handover_attempt = handover.attempt.attempt_number;

    // t18: claim attempt 2; t19: complete the task.
    clock.at(NOW + 190);
    let claim = orch
        .claim_next(PROJECT, "worker-1", 3600, &clock, &empty)?
        .ok_or("third claim missing")?;
    clock.at(NOW + 200);
    orch.finish(
        &FinishRequest {
            project_id: PROJECT,
            task_id: TASK,
            expected_version: claim.task.version,
            proof: LeaseProof {
                owner: "worker-1",
                lease_epoch: claim.lease.lease_epoch,
            },
            outcome: FinishOutcome::Completed,
        },
        &clock,
        &empty,
    )?;

    let task_before_reads = orch.database().get_task(PROJECT, TASK)?;
    let events_before_reads = match orch.database().replay(PROJECT, TASK, None)? {
        ReplayOutcome::Events(page) => page.events,
        ReplayOutcome::ResyncRequired { .. } => return Err("unexpected resync".into()),
    };
    let summary_before_reads = orch.cost_evidence_summary(PROJECT)?;
    let probe = rusqlite::Connection::open(&db_path)?;
    let state_counts = |conn: &rusqlite::Connection| -> rusqlite::Result<(i64, i64, i64, i64)> {
        conn.query_row(
            "SELECT (SELECT COUNT(*) FROM events),
                    (SELECT COALESCE(MAX(seq), 0) FROM events),
                    (SELECT COUNT(*) FROM audit_log),
                    (SELECT COALESCE(MAX(seq), 0) FROM audit_log)",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )
    };
    let counts_before_reads = state_counts(&probe)?;
    let trace = orch.task_trace(PROJECT, TASK, MAX_TELEMETRY_TRACE_LIMIT)?;
    let report = orch.task_usage_report(PROJECT, TASK)?;
    let export = orch.export_task_telemetry(PROJECT, TASK, MAX_TELEMETRY_TRACE_LIMIT, &redactor)?;
    let serialized = serde_json::to_string(&export)?;
    let task_after_reads = orch.database().get_task(PROJECT, TASK)?;
    let events_after_reads = match orch.database().replay(PROJECT, TASK, None)? {
        ReplayOutcome::Events(page) => page.events,
        ReplayOutcome::ResyncRequired { .. } => return Err("unexpected resync".into()),
    };
    let summary_after_reads = orch.cost_evidence_summary(PROJECT)?;
    let counts_after_reads = state_counts(&probe)?;
    drop(probe);

    // Complete hand-computed ordered trace assertion: source_ref, kind,
    // recorded_at (relative to NOW), phase, attempt, session, tool, subagent,
    // state_version and label for every one of the 30 entries.
    type TraceRow<'a> = (
        &'a str,
        &'a str,
        i64,
        TracePhase,
        Option<u32>,
        Option<&'a str>,
        Option<&'a str>,
        Option<&'a str>,
        Option<u32>,
        TelemetryLabel,
    );
    let expected_trace: Vec<TraceRow<'_>> = vec![
        (
            "event:1",
            "task_created",
            0,
            TracePhase::Queue,
            Some(1),
            None,
            None,
            None,
            Some(1),
            TelemetryLabel::Measured,
        ),
        (
            "attempt:1:opened",
            "attempt_opened",
            0,
            TracePhase::Queue,
            Some(1),
            None,
            None,
            None,
            None,
            TelemetryLabel::Measured,
        ),
        (
            "event:2",
            "task_status_changed",
            10,
            TracePhase::Execution,
            Some(1),
            None,
            None,
            None,
            Some(2),
            TelemetryLabel::Measured,
        ),
        (
            "step:1:1",
            "tool_call",
            20,
            TracePhase::Execution,
            Some(1),
            None,
            Some("fp-tool-1"),
            None,
            None,
            TelemetryLabel::Measured,
        ),
        (
            "step:1:2",
            "failure",
            20,
            TracePhase::Execution,
            Some(1),
            None,
            None,
            None,
            None,
            TelemetryLabel::Measured,
        ),
        (
            "step:1:3",
            "compression",
            20,
            TracePhase::Execution,
            Some(1),
            None,
            None,
            None,
            None,
            TelemetryLabel::Measured,
        ),
        (
            "subagent:slot-a:started",
            "subagent_started",
            30,
            TracePhase::Execution,
            Some(1),
            None,
            None,
            Some("slot-a"),
            None,
            TelemetryLabel::Measured,
        ),
        (
            "subagent:slot-a-child:started",
            "subagent_started",
            30,
            TracePhase::Execution,
            Some(1),
            None,
            None,
            Some("slot-a-child"),
            None,
            TelemetryLabel::Measured,
        ),
        (
            "subagent:slot-a-child:finished",
            "subagent_finished",
            40,
            TracePhase::Execution,
            Some(1),
            None,
            None,
            Some("slot-a-child"),
            None,
            TelemetryLabel::Measured,
        ),
        (
            "subagent:slot-a:finished",
            "subagent_finished",
            50,
            TracePhase::Execution,
            Some(1),
            None,
            None,
            Some("slot-a"),
            None,
            TelemetryLabel::Measured,
        ),
        (
            "event:3",
            "checkpoint_saved",
            60,
            TracePhase::Execution,
            Some(1),
            None,
            None,
            None,
            Some(3),
            TelemetryLabel::Measured,
        ),
        (
            "event:4",
            "task_status_changed",
            70,
            TracePhase::Waiting,
            Some(1),
            None,
            None,
            None,
            Some(4),
            TelemetryLabel::Measured,
        ),
        (
            "event:5",
            "task_status_changed",
            90,
            TracePhase::Queue,
            Some(1),
            None,
            None,
            None,
            Some(5),
            TelemetryLabel::Measured,
        ),
        (
            "event:6",
            "task_status_changed",
            100,
            TracePhase::Execution,
            Some(1),
            None,
            None,
            None,
            Some(6),
            TelemetryLabel::Measured,
        ),
        (
            "event:7",
            "task_status_changed",
            110,
            TracePhase::Waiting,
            Some(1),
            None,
            None,
            None,
            Some(7),
            TelemetryLabel::Measured,
        ),
        (
            "event:8",
            "cost_evidence_recorded",
            120,
            TracePhase::Waiting,
            Some(1),
            None,
            None,
            None,
            Some(7),
            TelemetryLabel::Measured,
        ),
        (
            "event:9",
            "cost_evidence_recorded",
            120,
            TracePhase::Waiting,
            Some(1),
            None,
            None,
            None,
            Some(7),
            TelemetryLabel::Measured,
        ),
        (
            "event:10",
            "cost_evidence_recorded",
            130,
            TracePhase::Waiting,
            Some(1),
            None,
            None,
            None,
            Some(7),
            TelemetryLabel::Measured,
        ),
        (
            "event:11",
            "cost_evidence_recorded",
            130,
            TracePhase::Waiting,
            Some(1),
            None,
            None,
            None,
            Some(7),
            TelemetryLabel::Measured,
        ),
        (
            "event:12",
            "cost_evidence_recorded",
            140,
            TracePhase::Waiting,
            Some(1),
            None,
            None,
            None,
            Some(7),
            TelemetryLabel::Measured,
        ),
        (
            "cache:1",
            "cache_observation",
            150,
            TracePhase::Waiting,
            Some(1),
            None,
            None,
            None,
            None,
            TelemetryLabel::ProviderReported,
        ),
        (
            "cache:2",
            "cache_observation",
            150,
            TracePhase::Waiting,
            Some(1),
            None,
            None,
            None,
            None,
            TelemetryLabel::Estimated,
        ),
        (
            "event:13",
            "failover_decision_recorded",
            160,
            TracePhase::Waiting,
            Some(1),
            None,
            None,
            None,
            Some(7),
            TelemetryLabel::Measured,
        ),
        (
            "event:14",
            "task_handover_recorded",
            180,
            TracePhase::Waiting,
            Some(2),
            Some("host-session-b"),
            None,
            None,
            Some(8),
            TelemetryLabel::Measured,
        ),
        (
            "event:15",
            "task_status_changed",
            180,
            TracePhase::Queue,
            Some(2),
            Some("host-session-b"),
            None,
            None,
            Some(8),
            TelemetryLabel::Measured,
        ),
        (
            "attempt:1:closed",
            "attempt_closed",
            180,
            TracePhase::Queue,
            Some(1),
            Some("host-session-b"),
            None,
            None,
            None,
            TelemetryLabel::Measured,
        ),
        (
            "attempt:2:opened",
            "attempt_opened",
            180,
            TracePhase::Queue,
            Some(2),
            Some("host-session-b"),
            None,
            None,
            None,
            TelemetryLabel::Measured,
        ),
        (
            "event:16",
            "task_status_changed",
            190,
            TracePhase::Execution,
            Some(2),
            Some("host-session-b"),
            None,
            None,
            Some(9),
            TelemetryLabel::Measured,
        ),
        (
            "event:17",
            "task_status_changed",
            200,
            TracePhase::Terminal,
            Some(2),
            Some("host-session-b"),
            None,
            None,
            Some(10),
            TelemetryLabel::Measured,
        ),
        (
            "attempt:2:closed",
            "attempt_closed",
            200,
            TracePhase::Terminal,
            Some(2),
            Some("host-session-b"),
            None,
            None,
            None,
            TelemetryLabel::Measured,
        ),
    ];
    let actual_trace: Vec<TraceRow<'_>> = trace
        .entries
        .iter()
        .map(|entry| {
            (
                entry.source_ref.as_str(),
                entry.kind.as_str(),
                entry.recorded_at - NOW,
                entry.correlation.phase,
                entry.correlation.attempt,
                entry.correlation.session.as_deref(),
                entry.correlation.tool.as_deref(),
                entry.correlation.subagent.as_deref(),
                entry.state_version,
                entry.label,
            )
        })
        .collect();
    let trace_ok = trace.entries.len() == 30
        && actual_trace == expected_trace
        && trace.entries.iter().all(|entry| {
            entry.correlation.project_id == PROJECT
                && entry.correlation.task_id == TASK
                && entry.correlation.request.is_none()
                && entry.correlation.workflow.is_none()
        });

    let token_row = |label: TelemetryLabel| {
        report
            .token_totals
            .iter()
            .find(|row| row.label == label)
            .expect("token row")
    };
    let reported_tokens = token_row(TelemetryLabel::ProviderReported);
    let measured_tokens = token_row(TelemetryLabel::Measured);
    let estimated_tokens = token_row(TelemetryLabel::Estimated);
    let calculated_tokens = token_row(TelemetryLabel::Calculated);
    let unknown_tokens = token_row(TelemetryLabel::Unknown);
    let reasons: Vec<(&str, Option<u64>)> = report
        .waiting_by_reason
        .iter()
        .map(|row| (row.reason.as_str(), row.seconds.value))
        .collect();
    let buckets: Vec<(&str, &str, TelemetryLabel, u64, u64)> = report
        .cost
        .buckets
        .iter()
        .map(|bucket| {
            (
                bucket.currency.as_str(),
                bucket.pricing_snapshot_version.as_str(),
                bucket.label,
                bucket.records,
                bucket.cost_micros,
            )
        })
        .collect();
    let cost_counts: Vec<(TelemetryLabel, u64)> = report
        .cost
        .records_by_label
        .iter()
        .map(|row| (row.label, row.records))
        .collect();
    let report_ok = handover_attempt == 2
        && report.elapsed_seconds.label == TelemetryLabel::Calculated
        && report.elapsed_seconds.value == Some(200)
        && report.waiting_seconds.label == TelemetryLabel::Calculated
        && report.waiting_seconds.value == Some(90)
        && reasons
            == vec![
                ("input", Some(0)),
                ("approval", Some(20)),
                ("credential", Some(0)),
                ("quota", Some(0)),
                ("budget", Some(0)),
                ("dependency", Some(0)),
                ("resource", Some(0)),
                ("retry", Some(0)),
                ("paused", Some(70)),
                ("blocked", Some(0)),
            ]
        && reported_tokens.records == 2
        && reported_tokens.input_tokens == Some(2_000_000)
        && reported_tokens.output_tokens == Some(1_050_000)
        && reported_tokens.reasoning_tokens == Some(520_000)
        && reported_tokens.cache_read_tokens == Some(200_000)
        && reported_tokens.cache_write_tokens == Some(100_000)
        && reported_tokens.uncached_tokens == Some(1_800_000)
        && measured_tokens.records == 1
        && measured_tokens.input_tokens == Some(100)
        && measured_tokens.reasoning_tokens.is_none()
        && measured_tokens.uncached_tokens == Some(90)
        && estimated_tokens.records == 1
        && estimated_tokens.input_tokens == Some(10)
        && estimated_tokens.output_tokens == Some(5)
        && estimated_tokens.uncached_tokens == Some(10)
        && calculated_tokens.records == 0
        && calculated_tokens.input_tokens.is_none()
        && unknown_tokens.records == 1
        && unknown_tokens.input_tokens.is_none()
        && unknown_tokens.output_tokens.is_none()
        && unknown_tokens.reasoning_tokens.is_none()
        && unknown_tokens.cache_read_tokens.is_none()
        && unknown_tokens.cache_write_tokens.is_none()
        && unknown_tokens.uncached_tokens.is_none()
        && report.cache_observations[0].label == TelemetryLabel::ProviderReported
        && report.cache_observations[0].records == 1
        && report.cache_observations[0].cache_read_tokens == Some(60)
        && report.cache_observations[0].uncached_input_tokens == Some(20)
        && report.cache_observations[1].label == TelemetryLabel::Estimated
        && report.cache_observations[1].records == 1
        && report.cache_observations[1].estimated_input_tokens == Some(400)
        && report.cache_observations[1].cache_read_tokens.is_none()
        && report.cache_hit_rate_percent.label == TelemetryLabel::Calculated
        && report.cache_hit_rate_percent.value == Some(75)
        && report.requested_effort.label == TelemetryLabel::Unknown
        && report.requested_effort.value.is_none()
        && report.effective_effort.label == TelemetryLabel::Measured
        && report.effective_effort.value.as_deref() == Some("medium")
        && buckets
            == vec![
                (
                    "EUR",
                    "pricing-2026-12",
                    TelemetryLabel::ProviderReported,
                    1,
                    7_500_000,
                ),
                (
                    "EUR",
                    "pricing-2026-12",
                    TelemetryLabel::Calculated,
                    1,
                    10_000_000,
                ),
                ("EUR", "pricing-2026-12", TelemetryLabel::Estimated, 1, 42),
                ("USD", "pricing-usd", TelemetryLabel::Measured, 1, 5),
            ]
        && cost_counts
            == vec![
                (TelemetryLabel::Measured, 1),
                (TelemetryLabel::ProviderReported, 1),
                (TelemetryLabel::Calculated, 1),
                (TelemetryLabel::Estimated, 1),
                (TelemetryLabel::Unknown, 1),
            ]
        && report.task_outcome.label == TelemetryLabel::Measured
        && report.task_outcome.value.as_deref() == Some("completed")
        && report.attempts.value == Some(2)
        && report.retries.value == Some(0)
        && report.restarts.value == Some(0)
        && report.tool_calls.value == Some(1)
        && report.errors.value == Some(1)
        && report.timeouts.value == Some(0)
        && report.compressions.value == Some(1)
        && report.checkpoints.value == Some(1)
        && report.rotations.value == Some(0)
        && report.failovers.value == Some(1)
        && report.confirmed_effects.value == Some(0)
        && report.rejected_effects.value == Some(0)
        && report.uncertain_effects.value == Some(0)
        && report.subagent_spans.value == Some(2)
        && report.subagent_open.value == Some(0)
        && report.subagent_aggregate_seconds.label == TelemetryLabel::Calculated
        && report.subagent_aggregate_seconds.value == Some(30)
        && report.subagent_parallel_seconds.label == TelemetryLabel::Calculated
        && report.subagent_parallel_seconds.value == Some(20);

    let short = orch.task_trace(PROJECT, TASK, 5)?;
    let report_again = orch.task_usage_report(PROJECT, TASK)?;
    let bounded_ok = short.truncated
        && short.entries.len() == 5
        && short.entries == trace.entries[..5].to_vec()
        && report_again == report;

    let mut canary_absent = !serialized.contains(CANARY);
    for path in [
        db_path.clone(),
        PathBuf::from(format!("{}-wal", db_path.display())),
    ] {
        if let Ok(bytes) = std::fs::read(&path)
            && bytes
                .windows(CANARY.len())
                .any(|window| window == CANARY.as_bytes())
        {
            canary_absent = false;
        }
    }
    let no_bodies_ok = !serialized.contains("\"prompt\"")
        && !serialized.contains("\"raw_output\"")
        && !serialized.contains("\"reasoning_content\"")
        && !serialized.contains("\"chain_of_thought\"")
        && !serialized.contains("\"note\"");

    let matching_redactor = Redactor::new([TASK])?;
    let redaction_ok = canary_label == "telemetry_redaction"
        && error_label(orch.export_task_telemetry(PROJECT, TASK, 256, &matching_redactor))
            == "telemetry_redaction";

    let refusals_ok = error_label(orch.task_trace(PROJECT, TASK, 0)) == "telemetry_limit"
        && error_label(orch.task_trace(PROJECT, TASK, MAX_TELEMETRY_TRACE_LIMIT + 1))
            == "telemetry_limit"
        && error_label(orch.task_trace("bad project!", TASK, 10)) == "telemetry_identity"
        && error_label(orch.task_trace(PROJECT, "missing-task", 10)) == "task_not_found"
        && error_label(orch.task_usage_report("project-b", TASK)) == "project_mismatch";
    let read_only_ok = task_before_reads == task_after_reads
        && events_before_reads == events_after_reads
        && summary_before_reads == summary_after_reads
        && counts_before_reads == counts_after_reads;

    // Retention: pruning before the last cost evidence removes the earlier
    // events and evidence; waiting time becomes unknown and is not rebuilt.
    let pruned = orch
        .database_mut()
        .prune_events_before(PROJECT, TASK, measured_evidence.seq)?;
    let pruned_report = orch.task_usage_report(PROJECT, TASK)?;
    let pruned_trace = orch.task_trace(PROJECT, TASK, 256)?;
    let retention_ok = pruned > 0
        && pruned_report.cost.buckets.len() == 1
        && pruned_report.cost.buckets[0].label == TelemetryLabel::Measured
        && pruned_report.cost.buckets[0].cost_micros == 5
        && pruned_report
            .token_totals
            .iter()
            .find(|row| row.label == TelemetryLabel::ProviderReported)
            .map(|row| row.records)
            == Some(0)
        && pruned_report.waiting_seconds.label == TelemetryLabel::Unknown
        && pruned_report.waiting_seconds.value.is_none()
        && pruned_report
            .waiting_by_reason
            .iter()
            .all(|row| row.seconds.label == TelemetryLabel::Unknown)
        && !pruned_trace
            .entries
            .iter()
            .any(|entry| entry.kind == "task_created");

    fn storage_label<T>(result: Result<T, impkeeper_storage::StorageError>) -> &'static str {
        match result {
            Ok(_) => "ok",
            Err(impkeeper_storage::StorageError::Quota(label)) => label,
            Err(_) => "other",
        }
    }
    let audit_count = |path: &PathBuf| -> Result<i64, Box<dyn std::error::Error>> {
        Ok(rusqlite::Connection::open(path)?.query_row(
            "SELECT COUNT(*) FROM audit_log",
            [],
            |row| row.get(0),
        )?)
    };
    let event_count = |path: &PathBuf| -> Result<i64, Box<dyn std::error::Error>> {
        Ok(rusqlite::Connection::open(path)?.query_row(
            "SELECT COUNT(*) FROM events",
            [],
            |row| row.get(0),
        )?)
    };

    // Retention policy record: set, version increment on re-set, show, clear,
    // clear-when-absent and fail-closed refusals. A policy never deletes events
    // and never writes an audit row by itself.
    let audit_before_policy = audit_count(&db_path)?;
    let policy_first =
        orch.database_mut()
            .set_telemetry_retention_policy(PROJECT, 100, NOW + 300)?;
    let policy_second = orch.database_mut().set_telemetry_retention_policy(
        PROJECT,
        MAX_TELEMETRY_RETENTION_AGE_SECONDS,
        NOW + 301,
    )?;
    let policy_shown = orch.database().telemetry_retention_policy(PROJECT)?;
    let cleared = orch
        .database_mut()
        .clear_telemetry_retention_policy(PROJECT)?;
    let cleared_again = orch
        .database_mut()
        .clear_telemetry_retention_policy(PROJECT)?;
    let policy_missing = orch.database().telemetry_retention_policy(PROJECT)?;
    let retention_policy_ok = policy_first.policy_version == 1
        && policy_first.max_event_age_seconds == 100
        && policy_first.updated_at == NOW + 300
        && validate_telemetry_retention_policy(&policy_first).is_ok()
        && policy_second.policy_version == 2
        && policy_second.max_event_age_seconds == MAX_TELEMETRY_RETENTION_AGE_SECONDS
        && policy_second.updated_at == NOW + 301
        && validate_telemetry_retention_policy(&policy_second).is_ok()
        && policy_shown.as_ref() == Some(&policy_second)
        && cleared
        && !cleared_again
        && policy_missing.is_none()
        && storage_label(
            orch.database_mut()
                .set_telemetry_retention_policy(PROJECT, 0, NOW + 302),
        ) == "telemetry_limit"
        && storage_label(orch.database().telemetry_retention_policy("bad project!"))
            == "telemetry_identity"
        && storage_label(
            orch.database_mut()
                .set_telemetry_retention_policy(PROJECT, 100, -1),
        ) == "telemetry_policy"
        && audit_count(&db_path)? == audit_before_policy;

    // Deletion audit rows: a dry-run writes no audit row and deletes nothing;
    // the confirmed bounded prune writes exactly one metadata-only
    // `telemetry_prune` audit row through the same helper as the CLI before
    // deleting, and the chain verifies.
    orch.database_mut()
        .set_telemetry_retention_policy(PROJECT, 100, NOW + 950)?;
    let policy = orch
        .database()
        .telemetry_retention_policy(PROJECT)?
        .ok_or("missing policy")?;
    let bound = telemetry_retention_cutoff(NOW + 1000, policy.max_event_age_seconds)
        .ok_or("missing retention cutoff")?;
    let events_before_audit = event_count(&db_path)?;
    let audit_before_delete = audit_count(&db_path)?;
    let dry_bound = orch.database_mut().prune_task_telemetry_events(
        PROJECT,
        TASK,
        bound,
        MAX_TELEMETRY_PRUNE_ROWS,
        false,
    )?;
    let dry_audit_unchanged = audit_count(&db_path)? == audit_before_delete
        && event_count(&db_path)? == events_before_audit
        && dry_bound.dry_run
        && dry_bound.eligible_events > 0
        && dry_bound.pruned_events == 0;
    let audit_input = AuditInput {
        project_id: Some(PROJECT.to_string()),
        actor: "operator".to_string(),
        action: AuditAction::TelemetryPrune,
        target: TASK.to_string(),
        outcome: "confirmed".to_string(),
        detail: json!({
            "before_unix_seconds": bound,
            "eligible_events": dry_bound.eligible_events,
            "eligible_cost_evidence": dry_bound.eligible_cost_evidence,
            "cutoff_seq": dry_bound.cutoff_seq,
        }),
    };
    crate::telemetry_policy::append_audit_row(&db_path, audit_input)
        .map_err(|_| "fixture telemetry audit failed")?;
    let confirmed_bound = orch.database_mut().prune_task_telemetry_events(
        PROJECT,
        TASK,
        bound,
        MAX_TELEMETRY_PRUNE_ROWS,
        true,
    )?;
    let audit = AuditLog::open_existing(&db_path, Arc::new(TelemetryClock::new(NOW + 1000)))?;
    let entries = audit.verify_chain()?;
    let last = entries.last().ok_or("missing audit entry")?;
    let mut detail_keys: Vec<String> = last
        .detail
        .as_object()
        .map(|object| object.keys().cloned().collect())
        .unwrap_or_default();
    detail_keys.sort();
    let deletion_audit_ok = dry_audit_unchanged
        && dry_bound.eligible_events == confirmed_bound.eligible_events
        && confirmed_bound.pruned_events == confirmed_bound.eligible_events
        && confirmed_bound.pruned_events > 0
        && confirmed_bound.retention_floor_min_seq == confirmed_bound.cutoff_seq
        && entries.len() as i64 == audit_before_delete + 1
        && last.project_id.as_deref() == Some(PROJECT)
        && last.actor == "operator"
        && last.action == "telemetry_prune"
        && last.target == TASK
        && last.outcome == "confirmed"
        && detail_keys
            == vec![
                "before_unix_seconds",
                "cutoff_seq",
                "eligible_cost_evidence",
                "eligible_events",
            ]
        && last.detail["before_unix_seconds"] == json!(bound)
        && last.detail["eligible_events"] == json!(confirmed_bound.eligible_events)
        && last.detail["eligible_cost_evidence"] == json!(confirmed_bound.eligible_cost_evidence)
        && last.detail["cutoff_seq"] == json!(confirmed_bound.cutoff_seq)
        && !serde_json::to_string(&last.detail)?.contains(CANARY);

    let mut out = serde_json::Map::new();
    out.insert(
        "telemetry_contract_version".into(),
        json!(TELEMETRY_CONTRACT_VERSION),
    );
    out.insert(
        "schema_version".into(),
        json!(impkeeper_core::DB_SCHEMA_VERSION),
    );
    out.insert("trace_entries".into(), json!(trace.entries.len()));
    out.insert("trace_ok".into(), json!(trace_ok));
    out.insert("report_ok".into(), json!(report_ok));
    out.insert("bounded_ok".into(), json!(bounded_ok));
    out.insert("canary_absent".into(), json!(canary_absent));
    out.insert("no_bodies_ok".into(), json!(no_bodies_ok));
    out.insert("redaction_ok".into(), json!(redaction_ok));
    out.insert("refusals_ok".into(), json!(refusals_ok));
    out.insert("read_only_ok".into(), json!(read_only_ok));
    out.insert("retention_ok".into(), json!(retention_ok));
    out.insert("retention_policy_ok".into(), json!(retention_policy_ok));
    out.insert("deletion_audit_ok".into(), json!(deletion_audit_ok));
    Ok(Value::Object(out))
}
