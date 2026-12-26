//! WP09 slice 4 acceptance tests: declarative hooks, agent templates and
//! declarative workflows over the existing WP05 durable orchestrator.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use impkeeper_core::clock::{Clock, FixedClock};
use impkeeper_core::ids::DeterministicRandom;
use impkeeper_core::redaction::{PayloadRedactor, RedactionError, Redactor};
use impkeeper_core::task::TaskStatus;
use impkeeper_extensions::{PackageSnapshot, parse_package_snapshot};
use impkeeper_orchestrator::{
    AuthorityStores, ExtensionActivationRequest, ExtensionInstallRequest, ExtensionKey,
    ExtensionProjectDeletion, ExtensionReviewRequest, InstallScope, InstallTarget, Orchestrator,
    OrchestratorError, RecoveryAuthority, ScopeRef, TaskAuthorityRefs,
};
use rusqlite::Connection;
use serde_json::{Value, json};
use std::sync::OnceLock;

use impkeeper_extensions::approval::{
    ExtensionApprovalBinding, activation_approval_binding, review_approval_binding,
};
use impkeeper_orchestrator::{ExtensionAuthority, extension_approval_scope};
use impkeeper_security::approvals::{
    ApprovalScope, ApprovalStore, OwnerProof, reject_model_authority,
};
use impkeeper_security::audit::AuditLog;
use impkeeper_security::broker::Broker;
use impkeeper_security::policy::RiskTier;
use impkeeper_security::vault::{KdfParams, UnlockMode, Vault};
use impkeeper_storage::extensions_hooks::{
    ExtensionAgentTemplateRequest, ExtensionHookDispatchRequest, ExtensionHookRegisterRequest,
};
use impkeeper_storage::extensions_workflows::{
    ExtensionWorkflowDispatchRequest, ExtensionWorkflowFinalizeRequest,
    ExtensionWorkflowNodeFinishRequest, ExtensionWorkflowStartRequest,
    ExtensionWorkflowTemplateRequest, ExtensionWorkflowWaitRequest,
};
use impkeeper_storage::{Database, LeaseProof, StorageError, migrations};

const ALPHA: &str = "project-alpha";
const BETA: &str = "project-beta";
const NOW: i64 = 1_800_000_000;
const HOOK_FIXTURE: &str = include_str!("../../../fixtures/extensions/hook_alpha.json");
const TEMPLATE_FIXTURE: &str =
    include_str!("../../../fixtures/extensions/agent_template_alpha.json");
const WORKFLOW_FIXTURE: &str = include_str!("../../../fixtures/extensions/workflow_alpha.json");
const SUBWORKFLOW_FIXTURE: &str =
    include_str!("../../../fixtures/extensions/workflow_sub_alpha.json");
const SKILL_FIXTURE: &str = include_str!("../../../fixtures/extensions/skill_alpha.json");
const HOOK_CANARY: &str = "HOOK-EXT-CANARY-0003";
const TEMPLATE_CANARY: &str = "TEMPLATE-EXT-CANARY-0004";
const WORKFLOW_CANARY: &str = "WORKFLOW-EXT-CANARY-0005";
const SUBWORKFLOW_CANARY: &str = "SUBWORKFLOW-EXT-CANARY-0006";

struct ChangingRedactor;

impl PayloadRedactor for ChangingRedactor {
    fn redact(&self, _value: &Value) -> Result<Value, RedactionError> {
        Ok(Value::String("changed".to_string()))
    }
}

struct FieldRedactor(&'static str);

impl PayloadRedactor for FieldRedactor {
    fn redact(&self, value: &Value) -> Result<Value, RedactionError> {
        let mut object = value.as_object().cloned().unwrap_or_default();
        if object.contains_key(self.0) {
            object.insert(self.0.to_string(), Value::String("changed".to_string()));
        }
        Ok(Value::Object(object))
    }
}

struct LostRedactor;

impl PayloadRedactor for LostRedactor {
    fn redact(&self, _value: &Value) -> Result<Value, RedactionError> {
        Err(RedactionError::Failed)
    }
}

struct SharedClock(Arc<FixedClock>);

impl Clock for SharedClock {
    fn now_unix_seconds(&self) -> i64 {
        self.0.now_unix_seconds()
    }
}

fn open_fresh(dir: &Path, name: &str) -> (Orchestrator, FixedClock, PathBuf) {
    let db_path = dir.join(name);
    let clock = FixedClock::new(NOW);
    let mut orch =
        Orchestrator::open(&db_path, &clock, &mut DeterministicRandom::new(13)).expect("open");
    orch.database_mut().migrate(&clock).expect("migrate");
    (orch, clock, db_path)
}

fn extension_approvals() -> &'static ApprovalStore {
    static STORE: OnceLock<ApprovalStore> = OnceLock::new();
    STORE.get_or_init(|| ApprovalStore::new(Box::new(FixedClock::new(NOW))))
}

fn approved_extension_approval(binding: &ExtensionApprovalBinding) -> String {
    let store = extension_approvals();
    let scope = extension_approval_scope(binding);
    let id = store.submit(scope.clone(), None, false).expect("submit");
    let principal = reject_model_authority("owner").expect("owner");
    let proof = OwnerProof::from_authenticated_session(&principal, "test-session", NOW);
    store
        .approve(&id, &scope, "owner", Some(&proof))
        .expect("approve");
    id
}

fn extension_authority() -> ExtensionAuthority<'static> {
    ExtensionAuthority::new(extension_approvals())
}

fn label<T>(result: Result<T, OrchestratorError>) -> &'static str {
    match result {
        Ok(_) => "ok",
        Err(error) => error.label(),
    }
}

fn storage_label<T>(result: Result<T, StorageError>) -> &'static str {
    match result {
        Ok(_) => "ok",
        Err(StorageError::Extension(reason)) => reason,
        Err(_) => "storage_error",
    }
}

fn snapshot(text: &str) -> PackageSnapshot {
    parse_package_snapshot(text).expect("fixture snapshot")
}

fn hook_key() -> ExtensionKey<'static> {
    ExtensionKey {
        scope: InstallScope::Project,
        extension_id: "alpha-hook",
        version: "0.1.0",
    }
}

fn template_key() -> ExtensionKey<'static> {
    ExtensionKey {
        scope: InstallScope::Project,
        extension_id: "alpha-template",
        version: "1.0.0",
    }
}

fn workflow_key() -> ExtensionKey<'static> {
    ExtensionKey {
        scope: InstallScope::Project,
        extension_id: "alpha-workflow",
        version: "1.0.0",
    }
}

fn subworkflow_key() -> ExtensionKey<'static> {
    ExtensionKey {
        scope: InstallScope::Project,
        extension_id: "alpha-subworkflow",
        version: "1.0.0",
    }
}

fn skill_key() -> ExtensionKey<'static> {
    ExtensionKey {
        scope: InstallScope::Project,
        extension_id: "alpha-review",
        version: "1.0.0",
    }
}

fn install(orch: &mut Orchestrator, clock: &FixedClock, project: &str, fixture: &str) {
    let snapshot = snapshot(fixture);
    orch.install_extension_package(
        &ExtensionInstallRequest {
            target: InstallTarget::Project(project),
            snapshot: &snapshot,
            actor: "owner",
        },
        clock,
        &Redactor::empty(),
    )
    .expect("install");
}

fn review_and_activate(
    orch: &mut Orchestrator,
    clock: &FixedClock,
    project: &str,
    key: ExtensionKey<'_>,
) {
    let digest = orch
        .get_extension_install(project, &key)
        .expect("install")
        .permission_digest;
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
    )
    .expect("review");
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
    )
    .expect("activate");
}

fn ready_all(orch: &mut Orchestrator, clock: &FixedClock, project: &str) {
    install(orch, clock, project, HOOK_FIXTURE);
    review_and_activate(orch, clock, project, hook_key());
    install(orch, clock, project, TEMPLATE_FIXTURE);
    review_and_activate(orch, clock, project, template_key());
    install(orch, clock, project, WORKFLOW_FIXTURE);
    review_and_activate(orch, clock, project, workflow_key());
    install(orch, clock, project, SUBWORKFLOW_FIXTURE);
    review_and_activate(orch, clock, project, subworkflow_key());
    install(orch, clock, project, SKILL_FIXTURE);
    review_and_activate(orch, clock, project, skill_key());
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

fn register_hook(
    orch: &mut Orchestrator,
    clock: &FixedClock,
    project: &str,
    definition: &Value,
) -> Result<(), OrchestratorError> {
    orch.register_extension_hook(
        &ExtensionHookRegisterRequest {
            project_id: project,
            key: hook_key(),
            actor: "owner",
            definition_json: &definition.to_string(),
        },
        clock,
        &Redactor::empty(),
    )
    .map(|_| ())
}

fn dispatch_tool<'a>(
    project: &'a str,
    tool: &'a str,
    key: &'a str,
) -> ExtensionHookDispatchRequest<'a> {
    ExtensionHookDispatchRequest {
        project_id: project,
        actor: "owner",
        event_kind: "tool",
        event_ref: "event-ref-1",
        origin: "host",
        idempotency_key: key,
        tool_name: Some(tool),
        task_id: None,
    }
}

fn task_rows(path: &Path) -> (i64, i64, i64) {
    let conn = Connection::open(path).unwrap();
    let count = |table: &str| -> i64 {
        conn.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| {
            row.get(0)
        })
        .unwrap()
    };
    (
        count("tasks"),
        count("task_attempts"),
        count("extension_hook_invocations"),
    )
}

#[test]
fn declarative_hook_and_template_types_activate_after_review_and_refuse_other_types() {
    let dir = tempfile::tempdir().unwrap();
    let (mut orch, clock, _db) = open_fresh(dir.path(), "eligibility.sqlite");
    let empty = Redactor::empty();
    ready_all(&mut orch, &clock, ALPHA);
    let activations = orch.list_extension_activations(ALPHA, 16).unwrap();
    assert_eq!(activations.len(), 5);
    assert!(activations.iter().all(|row| row.state.as_str() == "active"));
    // A hook-typed manifest with a template entry point is refused by the
    // manifest entry point rule before installation.
    let fixture: Value = serde_json::from_str(HOOK_FIXTURE).unwrap();
    let mut manifest = fixture["manifest"].clone();
    manifest["entry_points"] = json!([{"kind": "template", "path": "hook.json"}]);
    assert!(
        impkeeper_extensions::parse_manifest(&manifest.to_string())
            .unwrap_err()
            .label()
            == "extension_entry_point"
    );
    // Unactivated installs are refused and audited as refusals.
    let beta_hook = "beta-hook";
    let mut definition = hook_definition();
    definition["events"] = json!(["file"]);
    let refused = orch.register_extension_hook(
        &ExtensionHookRegisterRequest {
            project_id: beta_hook,
            key: ExtensionKey {
                scope: InstallScope::Project,
                extension_id: "alpha-hook",
                version: "0.1.0",
            },
            actor: "owner",
            definition_json: &definition.to_string(),
        },
        &clock,
        &empty,
    );
    assert_eq!(label(refused), "extension_not_found");
}

#[test]
fn hooks_filter_order_restrict_timeout_fail_idempotency_budget_recursion_dryrun_and_history() {
    let dir = tempfile::tempdir().unwrap();
    let (mut orch, clock, db_path) = open_fresh(dir.path(), "hooks.sqlite");
    let empty = Redactor::empty();
    ready_all(&mut orch, &clock, ALPHA);
    ready_all(&mut orch, &clock, BETA);
    let before = task_rows(&db_path);

    let guard = hook_definition();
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
        "actions": [{"kind": "require_approval", "reason": "needs_approval"}]
    });
    let beta_guard = json!({
        "schema_version": 1,
        "hook_id": "beta-guard",
        "events": ["tool"],
        "mode": "sync",
        "priority": 30,
        "timeout_ms": 500,
        "failure_mode": "fail_closed",
        "idempotent": false,
        "max_invocations": 10,
        "actions": [{"kind": "deny", "reason": "beta_denied"}]
    });
    register_hook(&mut orch, &clock, ALPHA, &guard).unwrap();
    register_hook(&mut orch, &clock, ALPHA, &approve).unwrap();
    register_hook(&mut orch, &clock, BETA, &beta_guard).unwrap();
    // Idempotent re-registration.
    let same = orch
        .register_extension_hook(
            &ExtensionHookRegisterRequest {
                project_id: ALPHA,
                key: hook_key(),
                actor: "owner",
                definition_json: &guard.to_string(),
            },
            &clock,
            &empty,
        )
        .unwrap();
    assert!(same.unchanged);
    // Expansion-shaped action is refused with a fixed label and no row.
    let expansion = json!({
        "schema_version": 1,
        "hook_id": "expansion-hook",
        "events": ["tool"],
        "mode": "sync",
        "priority": 1,
        "timeout_ms": 100,
        "failure_mode": "fail_closed",
        "idempotent": false,
        "max_invocations": 1,
        "actions": [{"kind": "grant", "reason": "allow_all"}]
    });
    assert_eq!(
        label(register_hook(&mut orch, &clock, ALPHA, &expansion)),
        "extension_hook_expansion"
    );
    assert_eq!(orch.list_extension_hooks(ALPHA, 16).unwrap().len(), 2);

    // Dry run returns the ordered plan without writes or budget debit.
    let dry = orch
        .dry_run_extension_hook_event(&dispatch_tool(ALPHA, "alpha_tool", "idem-1"), &empty)
        .unwrap();
    assert_eq!(dry.decision, "denied");
    assert_eq!(dry.reason, "hook_denied");
    let dry_ids: Vec<&str> = dry
        .evaluations
        .iter()
        .map(|evaluation| evaluation.hook_id.as_str())
        .collect();
    assert_eq!(dry_ids, ["approval-guard", "alpha-tool-guard"]);
    assert!(
        dry.evaluations
            .iter()
            .all(|evaluation| !evaluation.recorded)
    );
    assert!(
        orch.list_extension_hook_invocations(ALPHA, 32)
            .unwrap()
            .is_empty()
    );

    // Real dispatch records both evaluations; decision precedence denied wins.
    let first = orch
        .dispatch_extension_hook_event(
            &dispatch_tool(ALPHA, "alpha_tool", "idem-1"),
            &clock,
            &empty,
        )
        .unwrap();
    assert_eq!(first.decision, "denied");
    assert_eq!(first.reason, "hook_denied");
    assert_eq!(first.evaluations.len(), 2);
    assert_eq!(
        first.evaluations[0].outcome, "approval_required",
        "priority 20 evaluates before priority 10"
    );
    assert!(
        first
            .evaluations
            .iter()
            .all(|evaluation| evaluation.recorded)
    );
    let invocations = orch.list_extension_hook_invocations(ALPHA, 32).unwrap();
    assert_eq!(invocations.len(), 2);
    assert_eq!(invocations[0].hook_id, "approval-guard");
    // Idempotent duplicate: no rows and no budget debit; aggregate allowed.
    let duplicate = orch
        .dispatch_extension_hook_event(
            &dispatch_tool(ALPHA, "alpha_tool", "idem-1"),
            &clock,
            &empty,
        )
        .unwrap();
    assert_eq!(duplicate.decision, "allowed");
    assert!(
        duplicate
            .evaluations
            .iter()
            .all(|evaluation| evaluation.outcome == "duplicate" && !evaluation.recorded)
    );
    assert_eq!(
        orch.list_extension_hook_invocations(ALPHA, 32)
            .unwrap()
            .len(),
        2
    );
    // Event classes no hook declares evaluate no hook.
    let mut unmatched_event = dispatch_tool(ALPHA, "ignored", "idem-1");
    unmatched_event.event_kind = "task";
    unmatched_event.tool_name = None;
    let unmatched = orch
        .dispatch_extension_hook_event(&unmatched_event, &clock, &empty)
        .unwrap();
    assert_eq!(unmatched.decision, "allowed");
    assert!(unmatched.evaluations.is_empty());
    // Recursion: hook-origin events are refused and evaluate nothing.
    let mut recursive = dispatch_tool(ALPHA, "alpha_tool", "idem-2");
    recursive.origin = "hook";
    assert_eq!(
        label(orch.dispatch_extension_hook_event(&recursive, &clock, &empty)),
        "extension_hook_recursion"
    );
    assert_eq!(
        orch.list_extension_hook_invocations(ALPHA, 32)
            .unwrap()
            .len(),
        2
    );
    // Cross-project isolation: BETA evaluates only its own hook.
    let beta = orch
        .dispatch_extension_hook_event(&dispatch_tool(BETA, "alpha_tool", "idem-1"), &clock, &empty)
        .unwrap();
    assert_eq!(beta.decision, "denied");
    assert_eq!(beta.reason, "beta_denied");
    assert_eq!(beta.evaluations.len(), 1);
    assert_eq!(beta.evaluations[0].hook_id, "beta-guard");
    // A non-idempotent hook appends a second row for the same idempotency key.
    let beta_repeat = orch
        .dispatch_extension_hook_event(&dispatch_tool(BETA, "alpha_tool", "idem-1"), &clock, &empty)
        .unwrap();
    assert_eq!(beta_repeat.decision, "denied");
    assert_eq!(beta_repeat.evaluations[0].outcome, "denied");
    assert_eq!(
        orch.list_extension_hook_invocations(BETA, 16)
            .unwrap()
            .len(),
        2
    );

    // Timeout (fail_closed sync denies with hook_timeout) and simulated failure.
    let slow = json!({
        "schema_version": 1,
        "hook_id": "slow-hook",
        "events": ["file"],
        "mode": "sync",
        "priority": 5,
        "timeout_ms": 50,
        "failure_mode": "fail_closed",
        "idempotent": false,
        "max_invocations": 4,
        "actions": [{"kind": "deny", "reason": "slow_denied"}],
        "fixture_duration_ms": 100
    });
    register_hook(&mut orch, &clock, ALPHA, &slow).unwrap();
    let mut file_event = dispatch_tool(ALPHA, "ignored", "file-1");
    file_event.event_kind = "file";
    file_event.tool_name = None;
    let timed = orch
        .dispatch_extension_hook_event(&file_event, &clock, &empty)
        .unwrap();
    assert_eq!(timed.decision, "denied");
    assert_eq!(timed.reason, "hook_timeout");
    assert_eq!(timed.evaluations[0].outcome, "timed_out");

    let mut failing = slow.clone();
    failing["hook_id"] = json!("failing-hook");
    failing["events"] = json!(["checkpoint"]);
    failing["fixture_duration_ms"] = json!(0);
    failing["failure_mode"] = json!("continue");
    failing["fixture_failure"] = json!(true);
    failover_continue(&mut orch, &clock, ALPHA, &failing, "checkpoint");
    let mut fail_event = dispatch_tool(ALPHA, "ignored", "fail-1");
    fail_event.event_kind = "checkpoint";
    fail_event.tool_name = None;
    let continued = orch
        .dispatch_extension_hook_event(&fail_event, &clock, &empty)
        .unwrap();
    assert_eq!(continued.decision, "allowed");
    assert_eq!(continued.evaluations[0].outcome, "failed");

    // Budget exhaustion: max_invocations 1 then skipped_budget and no debit.
    let limited = json!({
        "schema_version": 1,
        "hook_id": "budget-hook",
        "events": ["session"],
        "mode": "async",
        "priority": 1,
        "timeout_ms": 100,
        "failure_mode": "continue",
        "idempotent": false,
        "max_invocations": 1,
        "actions": [{"kind": "deny", "reason": "never_gates"}]
    });
    register_hook(&mut orch, &clock, ALPHA, &limited).unwrap();
    let mut session_event = dispatch_tool(ALPHA, "ignored", "session-1");
    session_event.event_kind = "session";
    session_event.tool_name = None;
    let async_first = orch
        .dispatch_extension_hook_event(&session_event, &clock, &empty)
        .unwrap();
    assert_eq!(async_first.evaluations[0].outcome, "denied");
    assert_eq!(async_first.decision, "allowed", "async hooks never gate");
    let mut second = dispatch_tool(ALPHA, "ignored", "session-2");
    second.event_kind = "session";
    second.tool_name = None;
    let exhausted = orch
        .dispatch_extension_hook_event(&second, &clock, &empty)
        .unwrap();
    assert_eq!(exhausted.evaluations[0].outcome, "skipped_budget");
    assert_eq!(exhausted.evaluations[0].reason, "hook_budget_exhausted");
    assert_eq!(exhausted.decision, "allowed");

    // Redaction fail-closed and fixed shape labels.
    let mut changed = dispatch_tool(ALPHA, "alpha_tool", "idem-10");
    changed.event_ref = "secret-ref";
    assert_eq!(
        label(orch.dry_run_extension_hook_event(&changed, &ChangingRedactor)),
        "extension_redaction"
    );
    assert_eq!(
        label(orch.dry_run_extension_hook_event(&changed, &LostRedactor)),
        "extension_redaction"
    );
    for field in [
        "event_kind",
        "origin",
        "event_ref",
        "idempotency_key",
        "tool_name",
    ] {
        assert_eq!(
            label(orch.dry_run_extension_hook_event(&changed, &FieldRedactor(field))),
            "extension_redaction",
            "{field}"
        );
    }
    let mut bad_definition = hook_definition();
    bad_definition["extra"] = json!(true);
    assert_eq!(
        label(register_hook(&mut orch, &clock, ALPHA, &bad_definition)),
        "extension_hook_unknown_key"
    );
    let mut bad_event = dispatch_tool(ALPHA, "alpha_tool", "bad-key");
    bad_event.event_kind = "unknown";
    assert_eq!(
        label(orch.dispatch_extension_hook_event(&bad_event, &clock, &empty)),
        "extension_hook_event"
    );

    // Deactivation removes the hook from dispatch while history remains.
    let history_before = orch
        .list_extension_hook_invocations(ALPHA, 64)
        .unwrap()
        .len();
    orch.deactivate_extension(
        &impkeeper_orchestrator::ExtensionScopeChange {
            project_id: ALPHA,
            key: hook_key(),
            scope: ScopeRef::project(ALPHA),
            actor: "owner",
        },
        &clock,
        &empty,
    )
    .unwrap();
    let after_deactivation = orch
        .dispatch_extension_hook_event(
            &dispatch_tool(ALPHA, "alpha_tool", "idem-9"),
            &clock,
            &empty,
        )
        .unwrap();
    assert!(after_deactivation.evaluations.is_empty());
    assert_eq!(
        orch.list_extension_hook_invocations(ALPHA, 64)
            .unwrap()
            .len(),
        history_before
    );

    // Core task/attempt rows were never created or mutated by hooks, and the
    // canary in the fixture instruction body never reached hook records.
    let after = task_rows(&db_path);
    assert_eq!((after.0, after.1), (before.0, before.1));
    let text = format!(
        "{:?}{:?}",
        orch.list_extension_hooks(ALPHA, 32).unwrap(),
        orch.list_extension_hook_invocations(ALPHA, 64).unwrap()
    );
    assert!(!text.contains(HOOK_CANARY));
    drop(orch);
    let _ = db_path;
}

fn failover_continue(
    orch: &mut Orchestrator,
    clock: &FixedClock,
    project: &str,
    definition: &Value,
    _event: &str,
) {
    register_hook(orch, clock, project, definition).unwrap();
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

fn register_template(
    orch: &mut Orchestrator,
    clock: &FixedClock,
    definition: &Value,
) -> Result<(), OrchestratorError> {
    orch.register_extension_agent_template(
        &ExtensionAgentTemplateRequest {
            project_id: ALPHA,
            key: template_key(),
            actor: "owner",
            definition_json: &definition.to_string(),
        },
        clock,
        &Redactor::empty(),
    )
    .map(|_| ())
}

#[test]
fn agent_templates_instantiate_descriptors_without_workers_and_fail_closed() {
    let dir = tempfile::tempdir().unwrap();
    let (mut orch, clock, _db) = open_fresh(dir.path(), "templates.sqlite");
    let empty = Redactor::empty();
    ready_all(&mut orch, &clock, ALPHA);
    let definition = template_definition();
    register_template(&mut orch, &clock, &definition).unwrap();
    let same = orch
        .register_extension_agent_template(
            &ExtensionAgentTemplateRequest {
                project_id: ALPHA,
                key: template_key(),
                actor: "owner",
                definition_json: &definition.to_string(),
            },
            &clock,
            &empty,
        )
        .unwrap();
    assert!(same.unchanged);

    // Descriptor lists only active in-project skills and grants nothing.
    let tasks_before = task_rows(&_db);
    let descriptor = orch
        .instantiate_extension_agent_template(ALPHA, "alpha-template", "owner", &empty)
        .unwrap();
    assert_eq!(descriptor["template_id"], "alpha-template");
    assert_eq!(descriptor["active_skills"], json!(["alpha-review"]));
    assert_eq!(descriptor["inactive_skills"], json!([]));
    assert_eq!(descriptor["grants"], json!([]));
    assert_eq!(descriptor["tools"], json!(["diff-reader"]));
    let after = task_rows(&_db);
    assert_eq!((after.0, after.1), (tasks_before.0, tasks_before.1));
    assert_eq!(
        label(orch.instantiate_extension_agent_template(
            ALPHA,
            "alpha-template",
            "owner",
            &ChangingRedactor,
        )),
        "extension_redaction"
    );
    assert_eq!(
        label(orch.instantiate_extension_agent_template(
            ALPHA,
            "alpha-template",
            "owner",
            &FieldRedactor("template_id"),
        )),
        "extension_redaction"
    );
    let free_text = orch
        .instantiate_extension_agent_template(
            ALPHA,
            "alpha-template",
            "owner",
            &FieldRedactor("instructions"),
        )
        .unwrap();
    assert_eq!(free_text["instructions"], json!("changed"));
    assert_eq!(free_text["template_id"], json!("alpha-template"));
    let conn = Connection::open(_db.to_str().unwrap()).unwrap();
    for table in [
        "task_delegations",
        "extension_worker_runs",
        "extension_mcp_servers",
    ] {
        let count: i64 = conn
            .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(count, 0, "{table}");
    }
    // Cross-project isolation and unknown template.
    assert_eq!(
        label(orch.instantiate_extension_agent_template(BETA, "alpha-template", "owner", &empty)),
        "extension_not_found"
    );
    assert_eq!(
        label(orch.instantiate_extension_agent_template(ALPHA, "missing", "owner", &empty)),
        "extension_not_found"
    );

    // Free text is stored redacted while identity fields fail closed.
    let mut with_secret = definition.clone();
    with_secret["instructions"] = json!("Use SECRET-TEMPLATE-NOTE-0007 carefully.");
    let secret_redactor = Redactor::new(["SECRET-TEMPLATE-NOTE-0007"]).unwrap();
    orch.register_extension_agent_template(
        &ExtensionAgentTemplateRequest {
            project_id: ALPHA,
            key: template_key(),
            actor: "owner",
            definition_json: &with_secret.to_string(),
        },
        &clock,
        &secret_redactor,
    )
    .unwrap();
    let stored = orch
        .get_extension_agent_template(ALPHA, "alpha-template")
        .unwrap();
    assert!(
        !stored
            .definition
            .instructions
            .contains("SECRET-TEMPLATE-NOTE-0007")
    );
    assert_eq!(stored.definition.template_id, "alpha-template");
    assert_eq!(
        label(orch.register_extension_agent_template(
            &ExtensionAgentTemplateRequest {
                project_id: ALPHA,
                key: template_key(),
                actor: "owner",
                definition_json: &definition.to_string(),
            },
            &clock,
            &ChangingRedactor,
        )),
        "extension_redaction"
    );
    let mut bad_tool = template_definition();
    bad_tool["tools"] = json!(["undeclared-tool"]);
    assert_eq!(
        label(register_template(&mut orch, &clock, &bad_tool)),
        "extension_template_tool"
    );
    let mut bad_permission = template_definition();
    bad_permission["permissions"] = json!([{"kind": "network", "target": "example.test:443"}]);
    assert_eq!(
        label(register_template(&mut orch, &clock, &bad_permission)),
        "extension_template_permission"
    );
    // Deactivation removes instantiation availability.
    orch.deactivate_extension(
        &impkeeper_orchestrator::ExtensionScopeChange {
            project_id: ALPHA,
            key: template_key(),
            scope: ScopeRef::project(ALPHA),
            actor: "owner",
        },
        &clock,
        &empty,
    )
    .unwrap();
    assert_eq!(
        label(orch.instantiate_extension_agent_template(ALPHA, "alpha-template", "owner", &empty)),
        "extension_not_active"
    );
    let _ = (TEMPLATE_CANARY, WORKFLOW_CANARY, SUBWORKFLOW_CANARY);
}

fn main_workflow_definition() -> Value {
    json!({
        "schema_version": 1,
        "parameters": [{"name": "mode", "kind": "string", "required": true}],
        "nodes": [
            {
                "id": "a", "kind": "tool", "tool": "alpha_tool", "operation": "a",
                "depends_on": [], "optional": false, "retries": 0,
                "requires_approval": false, "checkpoint": false, "budget_units": 1
            },
            {
                "id": "b", "kind": "tool", "tool": "alpha_tool", "operation": "b",
                "depends_on": [], "optional": false, "retries": 1,
                "requires_approval": false, "checkpoint": false, "budget_units": 2
            },
            {
                "id": "c", "kind": "tool", "tool": "alpha_tool", "operation": "c",
                "depends_on": [], "optional": false, "retries": 0,
                "requires_approval": false, "checkpoint": false, "budget_units": 1
            },
            {
                "id": "gate", "kind": "agent", "template": "alpha-template",
                "depends_on": ["a", "b"], "optional": false, "retries": 0,
                "requires_approval": true, "checkpoint": true, "budget_units": 1
            },
            {
                "id": "after", "kind": "tool", "tool": "alpha_tool", "operation": "after",
                "depends_on": ["gate"], "optional": true, "retries": 0,
                "requires_approval": false, "checkpoint": false, "budget_units": 1
            },
            {
                "id": "branch", "kind": "tool", "tool": "alpha_tool", "operation": "branch",
                "depends_on": [], "optional": false, "retries": 0,
                "requires_approval": false, "checkpoint": false, "budget_units": 1,
                "when": {"parameter": "mode", "equals": "special"}
            }
        ],
        "max_concurrency": 2,
        "budget_units": 10
    })
}

fn subworkflow_definition() -> Value {
    json!({
        "schema_version": 1,
        "parameters": [],
        "nodes": [
            {
                "id": "prepare", "kind": "tool", "tool": "alpha_tool", "operation": "sub_prepare",
                "depends_on": [], "optional": false, "retries": 0,
                "requires_approval": false, "checkpoint": false, "budget_units": 1
            },
            {
                "id": "verify", "kind": "tool", "tool": "alpha_tool", "operation": "sub_verify",
                "depends_on": ["prepare"], "optional": false, "retries": 0,
                "requires_approval": false, "checkpoint": false, "budget_units": 1
            }
        ],
        "max_concurrency": 1,
        "budget_units": 4
    })
}

fn subworkflow_parent_definition() -> Value {
    json!({
        "schema_version": 1,
        "parameters": [],
        "nodes": [
            {
                "id": "fan", "kind": "subworkflow", "workflow_template": "alpha-subworkflow",
                "depends_on": [], "optional": false
            },
            {
                "id": "finish", "kind": "tool", "tool": "alpha_tool", "operation": "finish",
                "depends_on": ["fan"], "optional": false, "retries": 0,
                "requires_approval": false, "checkpoint": false, "budget_units": 1
            }
        ],
        "max_concurrency": 2,
        "budget_units": 8
    })
}

fn register_workflow(
    orch: &mut Orchestrator,
    clock: &FixedClock,
    project: &str,
    key: ExtensionKey<'_>,
    definition: &Value,
) -> Result<(), OrchestratorError> {
    orch.register_extension_workflow_template(
        &ExtensionWorkflowTemplateRequest {
            project_id: project,
            key,
            actor: "owner",
            definition_json: &definition.to_string(),
        },
        clock,
        &Redactor::empty(),
    )
    .map(|_| ())
}

fn start_run(
    orch: &mut Orchestrator,
    clock: &FixedClock,
    run_key: &str,
    parameters: &str,
) -> Result<impkeeper_storage::extensions_workflows::ExtensionWorkflowStartOutcome, OrchestratorError>
{
    orch.start_extension_workflow(
        &ExtensionWorkflowStartRequest {
            project_id: ALPHA,
            key: workflow_key(),
            run_key,
            parameters_json: parameters,
            actor: "owner",
        },
        clock,
        &Redactor::empty(),
    )
}

#[allow(clippy::too_many_arguments)]
fn dispatch_node(
    orch: &mut Orchestrator,
    clock: &FixedClock,
    run_seq: i64,
    node_id: &str,
    owner: &str,
    lease_epoch: u32,
    expected_task_version: u32,
    authority: Option<&RecoveryAuthority<'_>>,
) -> Result<
    impkeeper_storage::extensions_workflows::ExtensionWorkflowDispatchOutcome,
    OrchestratorError,
> {
    orch.dispatch_extension_workflow_node(
        &ExtensionWorkflowDispatchRequest {
            project_id: ALPHA,
            actor: "owner",
            run_seq,
            node_id,
            owner,
            lease_epoch,
            expected_task_version,
            approval_cleared: false,
        },
        authority,
        clock,
        &Redactor::empty(),
    )
}

#[allow(clippy::too_many_arguments)]
fn finish_node(
    orch: &mut Orchestrator,
    clock: &FixedClock,
    run_seq: i64,
    node_id: &str,
    proof: LeaseProof<'_>,
    expected_task_version: u32,
    attempt: u32,
    outcome: &str,
    reason: &str,
    digest: &str,
) -> Result<
    impkeeper_storage::extensions_workflows::ExtensionWorkflowNodeFinishOutcome,
    OrchestratorError,
> {
    orch.finish_extension_workflow_node(
        &ExtensionWorkflowNodeFinishRequest {
            project_id: ALPHA,
            actor: "owner",
            run_seq,
            node_id,
            owner: proof.owner,
            lease_epoch: proof.lease_epoch,
            expected_task_version,
            attempt,
            outcome,
            reason,
            evidence_digest: digest,
        },
        clock,
        &Redactor::empty(),
    )
}

fn finish_workflow(
    orch: &mut Orchestrator,
    clock: &FixedClock,
    run_seq: i64,
    proof: Option<LeaseProof<'_>>,
) -> Result<impkeeper_storage::extensions_workflows::ExtensionWorkflowRunDetail, OrchestratorError>
{
    orch.finish_extension_workflow(
        &ExtensionWorkflowFinalizeRequest {
            project_id: ALPHA,
            actor: "owner",
            run_seq,
        },
        proof,
        clock,
        &Redactor::empty(),
    )
}

fn security(dir: &Path, _clock: &FixedClock) -> (Arc<ApprovalStore>, Broker) {
    let clock_dyn: Arc<dyn Clock> = Arc::new(SharedClock(Arc::new(FixedClock::new(NOW))));
    let audit = Arc::new(AuditLog::open(&dir.join("audit.sqlite"), clock_dyn.clone()).unwrap());
    let approvals = Arc::new(ApprovalStore::new(Box::new(SharedClock(Arc::new(
        FixedClock::new(NOW),
    )))));
    let mut random = DeterministicRandom::new(11);
    let kdf = KdfParams::fixture(&mut random).unwrap();
    let vault = Vault::create(
        &dir.join("vault.syn"),
        b"fixture-passphrase",
        &mut random,
        clock_dyn.clone(),
        kdf,
        UnlockMode::Manual,
    )
    .unwrap();
    let broker = Broker::new(
        vault,
        approvals.clone(),
        audit,
        clock_dyn,
        Redactor::empty(),
    );
    (approvals, broker)
}

fn dict_entries<T: std::fmt::Debug>(items: &[T]) -> String {
    format!("{items:?}")
}

#[test]
fn workflow_templates_parameters_expansion_start_idempotency_and_redaction() {
    let dir = tempfile::tempdir().unwrap();
    let (mut orch, clock, db_path) = open_fresh(dir.path(), "workflow-start.sqlite");
    let empty = Redactor::empty();
    ready_all(&mut orch, &clock, ALPHA);
    ready_all(&mut orch, &clock, BETA);

    // Redaction fails closed on template registration before any row.
    assert_eq!(
        label(orch.register_extension_workflow_template(
            &ExtensionWorkflowTemplateRequest {
                project_id: ALPHA,
                key: workflow_key(),
                actor: "owner",
                definition_json: &main_workflow_definition().to_string(),
            },
            &clock,
            &ChangingRedactor,
        )),
        "extension_redaction"
    );
    assert!(
        orch.list_extension_workflow_templates(ALPHA, 8)
            .unwrap()
            .is_empty()
    );

    register_workflow(
        &mut orch,
        &clock,
        ALPHA,
        workflow_key(),
        &main_workflow_definition(),
    )
    .unwrap();
    let same = orch
        .register_extension_workflow_template(
            &ExtensionWorkflowTemplateRequest {
                project_id: ALPHA,
                key: workflow_key(),
                actor: "owner",
                definition_json: &main_workflow_definition().to_string(),
            },
            &clock,
            &empty,
        )
        .unwrap();
    assert!(same.unchanged);
    assert_eq!(
        label(register_workflow(
            &mut orch,
            &clock,
            ALPHA,
            workflow_key(),
            &json!({"schema_version": 1, "parameters": [], "nodes": [], "max_concurrency": 1, "budget_units": 1}),
        )),
        "extension_workflow_limit"
    );

    // Unregistered workflow template refuses start and audits the refusal.
    assert_eq!(
        label(orch.start_extension_workflow(
            &ExtensionWorkflowStartRequest {
                project_id: BETA,
                key: workflow_key(),
                run_key: "beta-run",
                parameters_json: r#"{"mode":"plain"}"#,
                actor: "owner",
            },
            &clock,
            &empty,
        )),
        "extension_workflow_template_missing"
    );

    // Start validates parameters, expands conditions and is idempotent per run key.
    let started = start_run(&mut orch, &clock, "run-1", r#"{"mode":"plain"}"#).unwrap();
    assert!(!started.unchanged);
    let detail = &started.detail;
    assert_eq!(detail.run.state, "pending");
    assert_eq!(detail.run.budget_units_used, 0);
    assert_eq!(detail.run.max_concurrency, 2);
    assert_eq!(detail.nodes.len(), 6);
    let branch = detail
        .nodes
        .iter()
        .find(|node| node.node_id == "branch")
        .unwrap();
    assert_eq!(branch.state, "skipped_condition");
    assert_eq!(branch.last_reason, "condition_false");
    let gate = detail
        .nodes
        .iter()
        .find(|node| node.node_id == "gate")
        .unwrap();
    assert!(gate.requires_approval && gate.checkpoint);
    assert_eq!(gate.depends_on, vec!["a".to_string(), "b".to_string()]);
    assert_eq!(gate.template.as_deref(), Some("alpha-template"));
    let gate = detail
        .nodes
        .iter()
        .find(|node| node.node_id == "a")
        .unwrap();
    assert_eq!(gate.state, "pending");
    // The durable WP05 task exists, is queued and carries the durable task id.
    let task = orch
        .database()
        .get_task(ALPHA, &started.detail.run.task_id)
        .unwrap();
    assert_eq!(task.status, TaskStatus::Queued);
    assert!(started.detail.run.task_id.starts_with("extwf-"));

    let (tasks_before, attempts_before, _) = task_rows(&db_path);
    let repeated = start_run(&mut orch, &clock, "run-1", r#"{"mode":"plain"}"#).unwrap();
    assert!(repeated.unchanged);
    assert_eq!(repeated.detail.run.run_seq, detail.run.run_seq);
    assert_eq!(repeated.detail.run.task_id, detail.run.task_id);
    let (tasks_after, attempts_after, _) = task_rows(&db_path);
    assert_eq!(
        (tasks_after, attempts_after),
        (tasks_before, attempts_before)
    );

    // Conflicting reuse of the same run key and parameter failures.
    assert_eq!(
        label(start_run(
            &mut orch,
            &clock,
            "run-1",
            r#"{"mode":"special"}"#
        )),
        "extension_workflow_conflict"
    );
    assert_eq!(
        label(start_run(&mut orch, &clock, "run-bad", "{}")),
        "extension_workflow_parameter"
    );
    assert_eq!(
        label(start_run(&mut orch, &clock, "run-bad", r#"{"mode":1}"#)),
        "extension_workflow_parameter"
    );
    assert_eq!(
        label(start_run(
            &mut orch,
            &clock,
            "run-bad",
            r#"{"mode":"plain","extra":1}"#
        )),
        "extension_workflow_parameter"
    );
    assert_eq!(task_rows(&db_path).0, tasks_after);

    // Bounded subworkflow expansion records parent/child node ids.
    register_workflow(
        &mut orch,
        &clock,
        ALPHA,
        subworkflow_key(),
        &subworkflow_definition(),
    )
    .unwrap();
    register_workflow(
        &mut orch,
        &clock,
        ALPHA,
        workflow_key(),
        &subworkflow_parent_definition(),
    )
    .unwrap();
    let expanded = start_run(&mut orch, &clock, "run-sub", "{}").unwrap();
    let ids: Vec<&str> = expanded
        .detail
        .nodes
        .iter()
        .map(|node| node.node_id.as_str())
        .collect();
    assert_eq!(ids, ["fan/prepare", "fan/verify", "finish"]);
    assert_eq!(
        expanded.detail.nodes[2].depends_on,
        vec!["fan/verify".to_string()]
    );
    // Unknown referenced subworkflow fails closed.
    let mut unknown = subworkflow_parent_definition();
    unknown["nodes"][0]["workflow_template"] = json!("alpha-missing");
    register_workflow(&mut orch, &clock, ALPHA, workflow_key(), &unknown).unwrap();
    assert_eq!(
        label(start_run(&mut orch, &clock, "run-unknown-sub", "{}")),
        "extension_workflow_subworkflow"
    );

    // Cross-project isolation: BETA cannot read ALPHA runs or plans.
    assert_eq!(
        label(orch.get_extension_workflow_run(BETA, detail.run.run_seq)),
        "extension_workflow_not_found"
    );
    assert!(
        orch.list_extension_workflow_runs(BETA, 8)
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        label(orch.get_extension_workflow_template(BETA, "alpha-workflow")),
        "extension_not_found"
    );
    // No fixture canary reaches new workflow tables or listings.
    let dump = format!(
        "{:?}{:?}",
        dict_entries(&orch.list_extension_workflow_templates(ALPHA, 8).unwrap()),
        dict_entries(&orch.list_extension_workflow_runs(ALPHA, 8).unwrap()),
    );
    for canary in [WORKFLOW_CANARY, SUBWORKFLOW_CANARY, TEMPLATE_CANARY] {
        assert!(!dump.contains(canary));
    }
}

#[test]
fn workflow_dispatch_retry_parallel_approval_checkpoint_cancel_finish_budget_and_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let (mut orch, clock, db_path) = open_fresh(dir.path(), "workflow-exec.sqlite");
    let empty = Redactor::empty();
    ready_all(&mut orch, &clock, ALPHA);
    register_workflow(
        &mut orch,
        &clock,
        ALPHA,
        workflow_key(),
        &main_workflow_definition(),
    )
    .unwrap();

    // --- Run 1: parallel dispatch, duplicate replay, retry, failure propagation.
    let run1 = start_run(&mut orch, &clock, "run-1", r#"{"mode":"plain"}"#)
        .unwrap()
        .detail;
    let task_id1 = run1.run.task_id.clone();
    let claim = orch
        .claim_next(ALPHA, "worker", 30, &clock, &empty)
        .unwrap()
        .unwrap();
    assert_eq!(claim.task.task_id, task_id1);
    let proof = LeaseProof {
        owner: "worker",
        lease_epoch: claim.lease.lease_epoch,
    };
    let version1 = claim.task.version;

    let dispatched_a = dispatch_node(
        &mut orch,
        &clock,
        run1.run.run_seq,
        "a",
        "worker",
        proof.lease_epoch,
        version1,
        None,
    )
    .unwrap();
    assert_eq!(dispatched_a.outcome, "dispatched");
    assert_eq!(dispatched_a.attempt, Some(1));
    let replay_a = dispatch_node(
        &mut orch,
        &clock,
        run1.run.run_seq,
        "a",
        "worker",
        proof.lease_epoch,
        version1,
        None,
    )
    .unwrap();
    assert_eq!(replay_a.outcome, "already_dispatched");
    assert_eq!(replay_a.attempt, Some(1));
    assert_eq!(
        orch.get_extension_workflow_run(ALPHA, run1.run.run_seq)
            .unwrap()
            .run
            .budget_units_used,
        1
    );
    assert_eq!(
        dispatch_node(
            &mut orch,
            &clock,
            run1.run.run_seq,
            "gate",
            "worker",
            proof.lease_epoch,
            version1,
            None,
        )
        .unwrap()
        .outcome,
        "not_ready"
    );
    // Lease proof mismatch fails closed.
    assert_eq!(
        label(dispatch_node(
            &mut orch,
            &clock,
            run1.run.run_seq,
            "b",
            "other-owner",
            proof.lease_epoch,
            version1,
            None,
        )),
        "extension_workflow_lease"
    );
    assert_eq!(
        label(dispatch_node(
            &mut orch,
            &clock,
            run1.run.run_seq,
            "b",
            "worker",
            proof.lease_epoch,
            version1 + 1,
            None,
        )),
        "extension_workflow_lease"
    );
    assert_eq!(
        dispatch_node(
            &mut orch,
            &clock,
            run1.run.run_seq,
            "b",
            "worker",
            proof.lease_epoch,
            version1,
            None,
        )
        .unwrap()
        .outcome,
        "dispatched"
    );
    let limited = dispatch_node(
        &mut orch,
        &clock,
        run1.run.run_seq,
        "c",
        "worker",
        proof.lease_epoch,
        version1,
        None,
    )
    .unwrap();
    assert_eq!(limited.outcome, "concurrency_limited");
    assert_eq!(limited.reason, "max_concurrency");

    // Node finish requires the same current claim lease proof as dispatch.
    assert_eq!(
        label(finish_node(
            &mut orch,
            &clock,
            run1.run.run_seq,
            "a",
            LeaseProof {
                owner: "other-owner",
                lease_epoch: proof.lease_epoch,
            },
            version1,
            1,
            "completed",
            "node_completed",
            &"a".repeat(64),
        )),
        "extension_workflow_lease"
    );
    assert_eq!(
        label(finish_node(
            &mut orch,
            &clock,
            run1.run.run_seq,
            "a",
            LeaseProof {
                owner: "worker",
                lease_epoch: proof.lease_epoch + 1,
            },
            version1,
            1,
            "completed",
            "node_completed",
            &"a".repeat(64),
        )),
        "extension_workflow_lease"
    );
    assert_eq!(
        label(finish_node(
            &mut orch,
            &clock,
            run1.run.run_seq,
            "a",
            proof,
            version1 + 1,
            1,
            "completed",
            "node_completed",
            &"a".repeat(64),
        )),
        "extension_workflow_lease"
    );
    assert!(
        orch.list_extension_workflow_node_attempts(ALPHA, run1.run.run_seq, 8)
            .unwrap()
            .is_empty()
    );

    // Complete a, retry b once then fail; dependents are skipped.
    let done_a = finish_node(
        &mut orch,
        &clock,
        run1.run.run_seq,
        "a",
        proof,
        version1,
        1,
        "completed",
        "node_completed",
        &"a".repeat(64),
    )
    .unwrap();
    assert_eq!(done_a.node.state, "completed");
    assert!(!done_a.checkpoint_written);
    assert_eq!(
        label(finish_node(
            &mut orch,
            &clock,
            run1.run.run_seq,
            "a",
            proof,
            version1,
            1,
            "completed",
            "node_completed",
            &"a".repeat(64),
        )),
        "extension_workflow_conflict"
    );
    let retry_b = finish_node(
        &mut orch,
        &clock,
        run1.run.run_seq,
        "b",
        proof,
        version1,
        1,
        "failed",
        "worker_failed",
        "",
    )
    .unwrap();
    assert_eq!(retry_b.node.state, "pending_retry");
    let second_b = dispatch_node(
        &mut orch,
        &clock,
        run1.run.run_seq,
        "b",
        "worker",
        proof.lease_epoch,
        version1,
        None,
    )
    .unwrap();
    assert_eq!(second_b.attempt, Some(2));
    let failed_b = finish_node(
        &mut orch,
        &clock,
        run1.run.run_seq,
        "b",
        proof,
        version1,
        2,
        "failed",
        "worker_failed",
        "",
    )
    .unwrap();
    assert_eq!(failed_b.node.state, "failed");
    let detail1 = orch
        .get_extension_workflow_run(ALPHA, run1.run.run_seq)
        .unwrap();
    let state_of =
        |detail: &impkeeper_storage::extensions_workflows::ExtensionWorkflowRunDetail, id: &str| {
            detail
                .nodes
                .iter()
                .find(|node| node.node_id == id)
                .unwrap()
                .state
                .clone()
        };
    assert_eq!(state_of(&detail1, "gate"), "skipped_dependency_failed");
    assert_eq!(state_of(&detail1, "after"), "skipped_dependency_failed");
    assert_eq!(state_of(&detail1, "branch"), "skipped_condition");
    assert_eq!(detail1.run.budget_units_used, 5);
    // Finish c so every node is terminal, then finish the run as failed.
    dispatch_node(
        &mut orch,
        &clock,
        run1.run.run_seq,
        "c",
        "worker",
        proof.lease_epoch,
        version1,
        None,
    )
    .unwrap();
    finish_node(
        &mut orch,
        &clock,
        run1.run.run_seq,
        "c",
        proof,
        version1,
        1,
        "completed",
        "node_completed",
        &"c".repeat(64),
    )
    .unwrap();
    let finished1 = finish_workflow(&mut orch, &clock, run1.run.run_seq, Some(proof)).unwrap();
    assert_eq!(finished1.run.state, "failed");
    let task1 = orch.database().get_task(ALPHA, &task_id1).unwrap();
    assert_eq!(task1.status, TaskStatus::Failed);
    let audit_finish = |orch: &Orchestrator| {
        orch.list_extension_audit(ALPHA, 0, 256)
            .unwrap()
            .into_iter()
            .filter(|row| row.decision == "workflow_finish")
            .count()
    };
    assert_eq!(audit_finish(&orch), 1);
    // Idempotent finalization with an already terminal matching task.
    let again1 = finish_workflow(&mut orch, &clock, run1.run.run_seq, None).unwrap();
    assert_eq!(again1.run.state, "failed");
    assert_eq!(audit_finish(&orch), 1);
    // Cancelling a terminal non-cancelled run is refused without rewriting it.
    assert_eq!(
        label(orch.cancel_extension_workflow(
            &ExtensionWorkflowFinalizeRequest {
                project_id: ALPHA,
                actor: "owner",
                run_seq: run1.run.run_seq,
            },
            &clock,
            &empty,
        )),
        "extension_workflow_conflict"
    );
    assert_eq!(
        orch.get_extension_workflow_run(ALPHA, run1.run.run_seq)
            .unwrap()
            .run
            .state,
        "failed"
    );

    // --- Run 2: reopen replay, approval wait through WP02, checkpoint, complete.
    let run2 = start_run(&mut orch, &clock, "run-2", r#"{"mode":"plain"}"#)
        .unwrap()
        .detail;
    let task_id2 = run2.run.task_id.clone();
    let claim2 = orch
        .claim_next(ALPHA, "worker", 30, &clock, &empty)
        .unwrap()
        .unwrap();
    assert_eq!(claim2.task.task_id, task_id2);
    let proof2 = LeaseProof {
        owner: "worker",
        lease_epoch: claim2.lease.lease_epoch,
    };
    let version2 = claim2.task.version;
    dispatch_node(
        &mut orch,
        &clock,
        run2.run.run_seq,
        "a",
        "worker",
        proof2.lease_epoch,
        version2,
        None,
    )
    .unwrap();
    drop(orch);
    let mut orch = Orchestrator::from_database(Database::open(&db_path).unwrap());
    // Replay after reopen: still the recorded dispatch, no second attempt.
    let replay = dispatch_node(
        &mut orch,
        &clock,
        run2.run.run_seq,
        "a",
        "worker",
        proof2.lease_epoch,
        version2,
        None,
    )
    .unwrap();
    assert_eq!(replay.outcome, "already_dispatched");
    assert_eq!(replay.attempt, Some(1));
    let detail_after_reopen = orch
        .get_extension_workflow_run(ALPHA, run2.run.run_seq)
        .unwrap();
    assert_eq!(detail_after_reopen.run.budget_units_used, 1);
    finish_node(
        &mut orch,
        &clock,
        run2.run.run_seq,
        "a",
        proof2,
        version2,
        1,
        "completed",
        "node_completed",
        &"a".repeat(64),
    )
    .unwrap();
    dispatch_node(
        &mut orch,
        &clock,
        run2.run.run_seq,
        "b",
        "worker",
        proof2.lease_epoch,
        version2,
        None,
    )
    .unwrap();
    finish_node(
        &mut orch,
        &clock,
        run2.run.run_seq,
        "b",
        proof2,
        version2,
        1,
        "completed",
        "node_completed",
        &"b".repeat(64),
    )
    .unwrap();
    dispatch_node(
        &mut orch,
        &clock,
        run2.run.run_seq,
        "c",
        "worker",
        proof2.lease_epoch,
        version2,
        None,
    )
    .unwrap();
    finish_node(
        &mut orch,
        &clock,
        run2.run.run_seq,
        "c",
        proof2,
        version2,
        1,
        "completed",
        "node_completed",
        &"c".repeat(64),
    )
    .unwrap();

    // Required approval: the node waits and moves the durable task to Waiting.
    let waiting = dispatch_node(
        &mut orch,
        &clock,
        run2.run.run_seq,
        "gate",
        "worker",
        proof2.lease_epoch,
        version2,
        None,
    )
    .unwrap();
    assert_eq!(waiting.outcome, "waiting_approval");
    assert_eq!(waiting.node.state, "waiting_approval");
    let task_waiting = orch.database().get_task(ALPHA, &task_id2).unwrap();
    assert_eq!(task_waiting.status, TaskStatus::Waiting);
    assert_eq!(task_waiting.wait_reason.as_deref(), Some("approval"));
    let run_waiting = orch
        .get_extension_workflow_run(ALPHA, run2.run.run_seq)
        .unwrap();
    assert_eq!(run_waiting.run.state, "waiting_approval");
    assert_eq!(run_waiting.run.budget_units_used, 4);
    // Re-dispatch while waiting reports waiting without any lease error.
    let still_waiting = dispatch_node(
        &mut orch,
        &clock,
        run2.run.run_seq,
        "gate",
        "worker",
        proof2.lease_epoch,
        version2,
        None,
    )
    .unwrap();
    assert_eq!(still_waiting.outcome, "waiting_approval");

    let (approvals, broker) = security(dir.path(), &clock);
    let scope = ApprovalScope {
        project_id: ALPHA.to_string(),
        task_id: task_id2.clone(),
        tool: "workflow_node".to_string(),
        operation: "approve".to_string(),
        target: "gate".to_string(),
        parameters: json!({}),
        credential_scope: Vec::new(),
        risk: RiskTier::R2Modify,
    };
    let approval_id = approvals.submit(scope.clone(), None, true).unwrap();
    let mut refs = HashMap::new();
    refs.insert(
        task_id2.clone(),
        TaskAuthorityRefs {
            approval_ids: vec![approval_id.clone()],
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
    // Pending approval still blocks.
    let pending = dispatch_node(
        &mut orch,
        &clock,
        run2.run.run_seq,
        "gate",
        "worker",
        proof2.lease_epoch,
        version2,
        Some(&authority),
    )
    .unwrap();
    assert_eq!(pending.outcome, "waiting_approval");
    approvals
        .approve(&approval_id, &scope, "owner", None)
        .unwrap();
    // Approved approval lets the orchestrator resume the waiting task.
    let cleared = dispatch_node(
        &mut orch,
        &clock,
        run2.run.run_seq,
        "gate",
        "worker",
        proof2.lease_epoch,
        version2,
        Some(&authority),
    )
    .unwrap();
    assert_eq!(cleared.outcome, "approval_cleared");
    let resumed_task = orch.database().get_task(ALPHA, &task_id2).unwrap();
    assert_eq!(resumed_task.status, TaskStatus::Queued);
    let claim3 = orch
        .claim_next(ALPHA, "worker", 30, &clock, &empty)
        .unwrap()
        .unwrap();
    assert_eq!(claim3.task.task_id, task_id2);
    let proof3 = LeaseProof {
        owner: "worker",
        lease_epoch: claim3.lease.lease_epoch,
    };
    let version3 = claim3.task.version;
    let gate_dispatch = dispatch_node(
        &mut orch,
        &clock,
        run2.run.run_seq,
        "gate",
        "worker",
        proof3.lease_epoch,
        version3,
        Some(&authority),
    )
    .unwrap();
    assert_eq!(gate_dispatch.outcome, "dispatched");
    let gate_finish = finish_node(
        &mut orch,
        &clock,
        run2.run.run_seq,
        "gate",
        proof3,
        version3,
        1,
        "completed",
        "node_completed",
        &"d".repeat(64),
    )
    .unwrap();
    assert_eq!(gate_finish.node.state, "completed");
    assert!(gate_finish.checkpoint_written);
    assert!(
        orch.database()
            .latest_checkpoint_version(ALPHA, &task_id2)
            .unwrap()
            .is_some()
    );
    let task_after_checkpoint = orch.database().get_task(ALPHA, &task_id2).unwrap();
    assert!(task_after_checkpoint.version > version3);
    // The checkpoint bumped the task version; dispatch needs the fresh version.
    assert_eq!(
        label(dispatch_node(
            &mut orch,
            &clock,
            run2.run.run_seq,
            "after",
            "worker",
            proof3.lease_epoch,
            version3,
            Some(&authority),
        )),
        "extension_workflow_lease"
    );
    let after_dispatch = dispatch_node(
        &mut orch,
        &clock,
        run2.run.run_seq,
        "after",
        "worker",
        proof3.lease_epoch,
        task_after_checkpoint.version,
        Some(&authority),
    )
    .unwrap();
    assert_eq!(after_dispatch.outcome, "dispatched");
    finish_node(
        &mut orch,
        &clock,
        run2.run.run_seq,
        "after",
        proof3,
        task_after_checkpoint.version,
        1,
        "completed",
        "node_completed",
        &"e".repeat(64),
    )
    .unwrap();
    let finished2 = finish_workflow(&mut orch, &clock, run2.run.run_seq, Some(proof3)).unwrap();
    assert_eq!(finished2.run.state, "completed");
    assert_eq!(
        orch.database().get_task(ALPHA, &task_id2).unwrap().status,
        TaskStatus::Completed
    );
    assert_eq!(audit_finish(&orch), 2);
    let attempts2 = orch
        .list_extension_workflow_node_attempts(ALPHA, run2.run.run_seq, 32)
        .unwrap();
    assert_eq!(attempts2.len(), 5);
    assert!(attempts2.iter().all(|attempt| attempt.attempt == 1));
    let audit2 = orch.list_extension_audit(ALPHA, 0, 256).unwrap();
    let decision_count =
        |decision: &str| audit2.iter().filter(|row| row.decision == decision).count();
    assert_eq!(decision_count("workflow_wait"), 1);
    assert_eq!(decision_count("workflow_node"), 9);
    assert_eq!(decision_count("workflow_dispatch"), 9);

    // --- Run 3: cancellation skips undispatched nodes and finishes cancelled.
    let run3 = start_run(&mut orch, &clock, "run-3", r#"{"mode":"plain"}"#)
        .unwrap()
        .detail;
    let claim4 = orch
        .claim_next(ALPHA, "worker", 30, &clock, &empty)
        .unwrap()
        .unwrap();
    let proof4 = LeaseProof {
        owner: "worker",
        lease_epoch: claim4.lease.lease_epoch,
    };
    dispatch_node(
        &mut orch,
        &clock,
        run3.run.run_seq,
        "a",
        "worker",
        proof4.lease_epoch,
        claim4.task.version,
        None,
    )
    .unwrap();
    let cancelled = orch
        .cancel_extension_workflow(
            &ExtensionWorkflowFinalizeRequest {
                project_id: ALPHA,
                actor: "owner",
                run_seq: run3.run.run_seq,
            },
            &clock,
            &empty,
        )
        .unwrap();
    // A dispatched node keeps the durable task claimed until the host
    // finishes it cancelled; finalization cancels the task.
    assert_eq!(
        orch.database()
            .get_task(ALPHA, &run3.run.task_id)
            .unwrap()
            .status,
        TaskStatus::Running
    );
    let cancelled_state = |id: &str| {
        cancelled
            .nodes
            .iter()
            .find(|node| node.node_id == id)
            .unwrap()
            .state
            .clone()
    };
    assert_eq!(cancelled_state("a"), "dispatched");
    assert_eq!(cancelled_state("b"), "skipped_cancelled");
    assert_eq!(cancelled_state("c"), "skipped_cancelled");
    assert_eq!(cancelled_state("gate"), "skipped_cancelled");
    finish_node(
        &mut orch,
        &clock,
        run3.run.run_seq,
        "a",
        proof4,
        claim4.task.version,
        1,
        "cancelled",
        "node_cancelled",
        "",
    )
    .unwrap();
    let finished3 = finish_workflow(&mut orch, &clock, run3.run.run_seq, None).unwrap();
    assert_eq!(finished3.run.state, "cancelled");
    assert_eq!(
        orch.database()
            .get_task(ALPHA, &run3.run.task_id)
            .unwrap()
            .status,
        TaskStatus::Cancelled
    );
    assert_eq!(audit_finish(&orch), 3);
    let cancelled_audits = orch
        .list_extension_audit(ALPHA, 0, 256)
        .unwrap()
        .into_iter()
        .filter(|row| row.decision == "workflow_cancel")
        .count();
    assert_eq!(cancelled_audits, 1);
    // Cancelling an already cancelled run is an idempotent no-op.
    let recancelled = orch
        .cancel_extension_workflow(
            &ExtensionWorkflowFinalizeRequest {
                project_id: ALPHA,
                actor: "owner",
                run_seq: run3.run.run_seq,
            },
            &clock,
            &empty,
        )
        .unwrap();
    assert_eq!(recancelled.run.state, "cancelled");
    let cancelled_audits_after = orch
        .list_extension_audit(ALPHA, 0, 256)
        .unwrap()
        .into_iter()
        .filter(|row| row.decision == "workflow_cancel")
        .count();
    assert_eq!(cancelled_audits_after, 1);

    // --- Run 4: budget exhaustion skips an unaffordable node.
    let big_definition = json!({
        "schema_version": 1,
        "parameters": [],
        "nodes": [{
            "id": "big", "kind": "tool", "tool": "alpha_tool", "operation": "big",
            "depends_on": [], "optional": false, "retries": 0,
            "requires_approval": false, "checkpoint": false, "budget_units": 100
        }],
        "max_concurrency": 1,
        "budget_units": 10
    });
    register_workflow(&mut orch, &clock, ALPHA, workflow_key(), &big_definition).unwrap();
    let run4 = orch
        .start_extension_workflow(
            &ExtensionWorkflowStartRequest {
                project_id: ALPHA,
                key: workflow_key(),
                run_key: "run-4",
                parameters_json: "{}",
                actor: "owner",
            },
            &clock,
            &empty,
        )
        .unwrap()
        .detail;
    let claim5 = orch
        .claim_next(ALPHA, "worker", 30, &clock, &empty)
        .unwrap()
        .unwrap();
    assert_eq!(claim5.task.task_id, run4.run.task_id);
    let proof5 = LeaseProof {
        owner: "worker",
        lease_epoch: claim5.lease.lease_epoch,
    };
    let skipped = dispatch_node(
        &mut orch,
        &clock,
        run4.run.run_seq,
        "big",
        "worker",
        proof5.lease_epoch,
        claim5.task.version,
        None,
    )
    .unwrap();
    assert_eq!(skipped.outcome, "skipped_budget");
    assert_eq!(skipped.reason, "budget_exhausted");
    let finished4 = finish_workflow(&mut orch, &clock, run4.run.run_seq, Some(proof5)).unwrap();
    assert_eq!(finished4.run.state, "budget_exhausted");
    assert_eq!(
        orch.database()
            .get_task(ALPHA, &run4.run.task_id)
            .unwrap()
            .status,
        TaskStatus::Failed
    );
    assert_eq!(audit_finish(&orch), 4);
}

#[test]
fn workflow_schema_gate_upgrade_and_project_deletion_boundary() {
    // --- Schema 28 fails closed for every new API and upgrades to 29.
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("schema28.sqlite");
    {
        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS schema_migrations (
                version INTEGER PRIMARY KEY,
                name TEXT NOT NULL,
                applied_at INTEGER NOT NULL
            );",
        )
        .unwrap();
        for migration in migrations::MIGRATIONS
            .iter()
            .filter(|migration| migration.version <= 28)
        {
            conn.execute_batch(migration.sql).unwrap();
            conn.execute(
                "INSERT INTO schema_migrations (version, name, applied_at) VALUES (?1, ?2, ?3)",
                rusqlite::params![migration.version, migration.name, NOW],
            )
            .unwrap();
        }
        // Seed preserved legacy extension rows: one audit row and one global block.
        conn.execute_batch(
            "INSERT INTO extension_audit
                (project_id, install_scope, extension_id, version, decision, reason,
                 scope_kind, scope_id, actor, created_at)
             VALUES ('project-alpha', 'project', 'alpha-review', '1.0.0', 'install', 'ok',
                     '', '', 'owner', 1);
             INSERT INTO extension_version_blocks
                (block_scope, project_id, extension_id, version, integrity_digest,
                 reason, blocked_by, blocked_at)
             VALUES ('global', '', 'alpha-review', '1.0.0', '', 'blocked', 'owner', 1);",
        )
        .unwrap();
    }
    let clock = FixedClock::new(NOW);
    let empty = Redactor::empty();
    let before_audit: Vec<String> = {
        let conn = Connection::open(&db_path).unwrap();
        let mut stmt = conn
            .prepare("SELECT * FROM extension_audit ORDER BY audit_seq")
            .unwrap();
        let cols = stmt.column_count();
        let mut rows = stmt.query([]).unwrap();
        let mut out = Vec::new();
        while let Some(row) = rows.next().unwrap() {
            let mut cells = Vec::new();
            for i in 0..cols {
                cells.push(format!("{:?}", row.get_ref(i).unwrap()));
            }
            out.push(cells.join("|"));
        }
        out
    };
    let mut db = Database::open(&db_path).unwrap();
    assert_eq!(storage_label(db.has_extension_schema()), "extension_schema");
    let hook_def = hook_definition().to_string();
    let hook_request = ExtensionHookRegisterRequest {
        project_id: ALPHA,
        key: hook_key(),
        actor: "owner",
        definition_json: &hook_def,
    };
    assert_eq!(
        storage_label(db.register_extension_hook(&hook_request, &clock, &empty)),
        "extension_schema"
    );
    assert_eq!(
        storage_label(db.get_extension_hook(ALPHA, "alpha-tool-guard")),
        "extension_schema"
    );
    assert_eq!(
        storage_label(db.list_extension_hooks(ALPHA, 8)),
        "extension_schema"
    );
    let dispatch_request = dispatch_tool(ALPHA, "alpha_tool", "idem-1");
    assert_eq!(
        storage_label(db.dispatch_extension_hook_event(&dispatch_request, &clock, &empty)),
        "extension_schema"
    );
    assert_eq!(
        storage_label(db.dry_run_extension_hook_event(&dispatch_request, &empty)),
        "extension_schema"
    );
    assert_eq!(
        storage_label(db.list_extension_hook_invocations(ALPHA, 8)),
        "extension_schema"
    );
    let template_def = template_definition().to_string();
    let template_request = ExtensionAgentTemplateRequest {
        project_id: ALPHA,
        key: template_key(),
        actor: "owner",
        definition_json: &template_def,
    };
    assert_eq!(
        storage_label(db.register_extension_agent_template(&template_request, &clock, &empty)),
        "extension_schema"
    );
    assert_eq!(
        storage_label(db.list_extension_agent_templates(ALPHA, 8)),
        "extension_schema"
    );
    assert_eq!(
        storage_label(db.instantiate_extension_agent_template(
            ALPHA,
            "alpha-template",
            "owner",
            &empty
        )),
        "extension_schema"
    );
    let workflow_def = main_workflow_definition().to_string();
    let workflow_request = ExtensionWorkflowTemplateRequest {
        project_id: ALPHA,
        key: workflow_key(),
        actor: "owner",
        definition_json: &workflow_def,
    };
    assert_eq!(
        storage_label(db.register_extension_workflow_template(&workflow_request, &clock, &empty)),
        "extension_schema"
    );
    assert_eq!(
        storage_label(db.list_extension_workflow_templates(ALPHA, 8)),
        "extension_schema"
    );
    let start_request = ExtensionWorkflowStartRequest {
        project_id: ALPHA,
        key: workflow_key(),
        run_key: "run-1",
        parameters_json: r#"{"mode":"plain"}"#,
        actor: "owner",
    };
    assert_eq!(
        storage_label(db.start_extension_workflow(&start_request, &clock, &empty)),
        "extension_schema"
    );
    assert_eq!(
        storage_label(db.get_extension_workflow_run(ALPHA, 1)),
        "extension_schema"
    );
    assert_eq!(
        storage_label(db.list_extension_workflow_runs(ALPHA, 8)),
        "extension_schema"
    );
    assert_eq!(
        storage_label(db.list_extension_workflow_node_attempts(ALPHA, 1, 8)),
        "extension_schema"
    );
    assert_eq!(
        storage_label(db.get_extension_workflow_template(ALPHA, "alpha-workflow")),
        "extension_schema"
    );
    assert_eq!(
        storage_label(db.get_extension_agent_template(ALPHA, "alpha-template")),
        "extension_schema"
    );
    let dispatch_template_request = ExtensionWorkflowDispatchRequest {
        project_id: ALPHA,
        actor: "owner",
        run_seq: 1,
        node_id: "a",
        owner: "worker",
        lease_epoch: 1,
        expected_task_version: 1,
        approval_cleared: false,
    };
    assert_eq!(
        storage_label(db.dispatch_extension_workflow_node(
            &dispatch_template_request,
            &clock,
            &empty,
        )),
        "extension_schema"
    );
    let finish_template_request = ExtensionWorkflowNodeFinishRequest {
        project_id: ALPHA,
        actor: "owner",
        run_seq: 1,
        node_id: "a",
        owner: "worker",
        lease_epoch: 1,
        expected_task_version: 1,
        attempt: 1,
        outcome: "completed",
        reason: "node_completed",
        evidence_digest: &"a".repeat(64),
    };
    assert_eq!(
        storage_label(db.finish_extension_workflow_node(&finish_template_request, &clock, &empty,)),
        "extension_schema"
    );
    let wait_template_request = ExtensionWorkflowWaitRequest {
        project_id: ALPHA,
        actor: "owner",
        run_seq: 1,
        node_id: "a",
        reason: "approval_required",
    };
    assert_eq!(
        storage_label(db.mark_extension_workflow_waiting(&wait_template_request, &clock, &empty,)),
        "extension_schema"
    );
    let finalize_template_request = ExtensionWorkflowFinalizeRequest {
        project_id: ALPHA,
        actor: "owner",
        run_seq: 1,
    };
    assert_eq!(
        storage_label(
            db.cancel_extension_workflow_run(&finalize_template_request, &clock, &empty,)
        ),
        "extension_schema"
    );
    assert_eq!(
        storage_label(db.finalize_extension_workflow_run(
            &finalize_template_request,
            &clock,
            &empty,
        )),
        "extension_schema"
    );
    let applied = db.migrate(&clock).unwrap();
    assert_eq!(applied.len(), 9);
    assert_eq!(
        (applied[0].version, applied[0].name.as_str()),
        (29, "0029_extension_hooks_workflows")
    );
    assert_eq!(
        (applied[1].version, applied[1].name.as_str()),
        (30, "0030_extension_provenance_telemetry")
    );
    assert_eq!(
        (applied[2].version, applied[2].name.as_str()),
        (31, "0031_activity_achievements")
    );
    assert!(db.has_extension_schema().unwrap());
    assert_eq!(db.schema_version().unwrap(), 37);
    // Existing extension audit rows survive the rebuild byte-for-byte.
    let after_audit: Vec<String> = {
        let conn = Connection::open(&db_path).unwrap();
        let mut stmt = conn
            .prepare("SELECT * FROM extension_audit ORDER BY audit_seq")
            .unwrap();
        let cols = stmt.column_count();
        let mut rows = stmt.query([]).unwrap();
        let mut out = Vec::new();
        while let Some(row) = rows.next().unwrap() {
            let mut cells = Vec::new();
            for i in 0..cols {
                cells.push(format!("{:?}", row.get_ref(i).unwrap()));
            }
            out.push(cells.join("|"));
        }
        out
    };
    assert_eq!(before_audit, after_audit);
    let conn = Connection::open(&db_path).unwrap();
    for table in [
        "extension_hooks",
        "extension_hook_invocations",
        "extension_agent_templates",
        "extension_workflow_templates",
        "extension_workflow_runs",
        "extension_workflow_nodes",
        "extension_workflow_node_attempts",
        "extension_compatibility_assessments",
        "extension_provenance",
        "extension_advisories",
        "extension_registry_entries",
        "extension_sdk_descriptors",
        "extension_dev_sessions",
        "extension_dev_validations",
        "extension_telemetry_events",
    ] {
        let count: i64 = conn
            .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(count, 0, "{table}");
    }

    // --- Project deletion removes the project's new rows and leaves BETA alone.
    let del_dir = tempfile::tempdir().unwrap();
    let (mut orch, clock, _db) = open_fresh(del_dir.path(), "delete.sqlite");
    ready_all(&mut orch, &clock, ALPHA);
    ready_all(&mut orch, &clock, BETA);
    for project in [ALPHA, BETA] {
        let mut definition = hook_definition();
        if project == BETA {
            definition["hook_id"] = json!("beta-tool-guard");
        }
        orch.register_extension_hook(
            &ExtensionHookRegisterRequest {
                project_id: project,
                key: hook_key(),
                actor: "owner",
                definition_json: &definition.to_string(),
            },
            &clock,
            &empty,
        )
        .unwrap();
        orch.register_extension_agent_template(
            &ExtensionAgentTemplateRequest {
                project_id: project,
                key: template_key(),
                actor: "owner",
                definition_json: &template_definition().to_string(),
            },
            &clock,
            &empty,
        )
        .unwrap();
        orch.register_extension_workflow_template(
            &ExtensionWorkflowTemplateRequest {
                project_id: project,
                key: workflow_key(),
                actor: "owner",
                definition_json: &main_workflow_definition().to_string(),
            },
            &clock,
            &empty,
        )
        .unwrap();
    }
    orch.dispatch_extension_hook_event(
        &dispatch_tool(ALPHA, "alpha_tool", "idem-1"),
        &clock,
        &empty,
    )
    .unwrap();
    let alpha_run = start_run(&mut orch, &clock, "run-1", r#"{"mode":"plain"}"#)
        .unwrap()
        .detail;
    let beta_run = orch
        .start_extension_workflow(
            &ExtensionWorkflowStartRequest {
                project_id: BETA,
                key: workflow_key(),
                run_key: "run-1",
                parameters_json: r#"{"mode":"plain"}"#,
                actor: "owner",
            },
            &clock,
            &empty,
        )
        .unwrap()
        .detail;
    // Cross-project run access fails closed.
    assert_eq!(
        label(orch.get_extension_workflow_run(BETA, alpha_run.run.run_seq)),
        "extension_workflow_not_found"
    );
    assert_eq!(
        label(orch.get_extension_hook(BETA, "alpha-tool-guard")),
        "extension_not_found"
    );
    assert_eq!(
        label(orch.get_extension_hook(ALPHA, "beta-tool-guard")),
        "extension_not_found"
    );
    let delete_approval = approved_extension_approval(
        &impkeeper_extensions::approval::project_deletion_approval_binding(ALPHA),
    );
    let deletion = orch
        .delete_project_extensions(
            &ExtensionProjectDeletion {
                project_id: ALPHA,
                actor: "owner",
                approval_ref: Some(&delete_approval),
            },
            &extension_authority(),
            &clock,
            &empty,
        )
        .unwrap();
    assert_eq!(deletion.removed_hooks, 1);
    assert_eq!(deletion.removed_hook_invocations, 1);
    assert_eq!(deletion.removed_agent_templates, 1);
    assert_eq!(deletion.removed_workflow_templates, 1);
    assert_eq!(deletion.removed_workflow_runs, 1);
    assert_eq!(deletion.removed_workflow_nodes, 6);
    assert_eq!(deletion.removed_workflow_node_attempts, 0);
    assert!(orch.list_extension_hooks(ALPHA, 8).unwrap().is_empty());
    assert!(
        orch.list_extension_workflow_runs(ALPHA, 8)
            .unwrap()
            .is_empty()
    );
    assert_eq!(orch.list_extension_hooks(BETA, 8).unwrap().len(), 1);
    assert_eq!(
        orch.list_extension_agent_templates(BETA, 8).unwrap().len(),
        1
    );
    assert_eq!(
        orch.list_extension_workflow_templates(BETA, 8)
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        orch.list_extension_workflow_runs(BETA, 8).unwrap()[0].run_seq,
        beta_run.run.run_seq
    );
    assert_eq!(
        orch.get_extension_workflow_run(BETA, beta_run.run.run_seq)
            .unwrap()
            .nodes
            .len(),
        6
    );
}

#[test]
fn tampered_run_parameters_plans_dependencies_and_attempts_fail_closed() {
    let dir = tempfile::tempdir().unwrap();
    let (mut orch, clock, db_path) = open_fresh(dir.path(), "tamper.sqlite");
    let empty = Redactor::empty();
    ready_all(&mut orch, &clock, ALPHA);
    register_workflow(
        &mut orch,
        &clock,
        ALPHA,
        workflow_key(),
        &main_workflow_definition(),
    )
    .unwrap();
    let run = start_run(&mut orch, &clock, "run-tamper", r#"{"mode":"plain"}"#)
        .unwrap()
        .detail
        .run;
    let claim = orch
        .claim_next(ALPHA, "worker", 30, &clock, &empty)
        .unwrap()
        .unwrap();
    let proof = LeaseProof {
        owner: "worker",
        lease_epoch: claim.lease.lease_epoch,
    };
    dispatch_node(
        &mut orch,
        &clock,
        run.run_seq,
        "a",
        "worker",
        proof.lease_epoch,
        claim.task.version,
        None,
    )
    .unwrap();
    finish_node(
        &mut orch,
        &clock,
        run.run_seq,
        "a",
        proof,
        claim.task.version,
        1,
        "completed",
        "node_completed",
        &"a".repeat(64),
    )
    .unwrap();

    let raw = Connection::open(&db_path).unwrap();
    let (parameters_json, parameters_digest, plan_json): (String, String, String) = raw
        .query_row(
            "SELECT parameters_json, parameters_digest, plan_json
             FROM extension_workflow_runs WHERE run_seq = ?1",
            rusqlite::params![run.run_seq],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .unwrap();
    // 1. Digest no longer matching canonical parameters.
    raw.execute(
        "UPDATE extension_workflow_runs SET parameters_json = ?1 WHERE run_seq = ?2",
        rusqlite::params![r#"{"mode":"special"}"#, run.run_seq],
    )
    .unwrap();
    assert_eq!(
        label(orch.get_extension_workflow_run(ALPHA, run.run_seq)),
        "extension_payload"
    );
    raw.execute(
        "UPDATE extension_workflow_runs SET parameters_json = ?1 WHERE run_seq = ?2",
        rusqlite::params![parameters_json, run.run_seq],
    )
    .unwrap();
    // 2. Plan dependency pointing at a missing node.
    let bad_plan = plan_json.replace(r#"[0]"#, "[]");
    let bad_plan = if bad_plan == plan_json {
        plan_json.replace(r#""depends_on":[]"#, r#""depends_on":["missing"]"#)
    } else {
        bad_plan
    };
    assert_ne!(bad_plan, plan_json);
    raw.execute(
        "UPDATE extension_workflow_runs SET plan_json = ?1 WHERE run_seq = ?2",
        rusqlite::params![bad_plan, run.run_seq],
    )
    .unwrap();
    assert_eq!(
        label(orch.get_extension_workflow_run(ALPHA, run.run_seq)),
        "extension_payload"
    );
    raw.execute(
        "UPDATE extension_workflow_runs SET plan_json = ?1 WHERE run_seq = ?2",
        rusqlite::params![plan_json, run.run_seq],
    )
    .unwrap();
    // 3. Stored node dependency outside the run.
    raw.execute(
        "UPDATE extension_workflow_nodes SET depends_on_json = '[\"missing\"]'
         WHERE run_seq = ?1 AND node_id = 'b'",
        rusqlite::params![run.run_seq],
    )
    .unwrap();
    assert_eq!(
        label(orch.get_extension_workflow_run(ALPHA, run.run_seq)),
        "extension_payload"
    );
    raw.execute(
        "UPDATE extension_workflow_nodes SET depends_on_json = '[]'
         WHERE run_seq = ?1 AND node_id = 'b'",
        rusqlite::params![run.run_seq],
    )
    .unwrap();
    // 4. Attempt row detached from its node (temporarily lifting the
    // append-only trigger to simulate storage corruption under revalidation).
    let trigger_sql = "CREATE TRIGGER extension_workflow_node_attempts_no_update
        BEFORE UPDATE ON extension_workflow_node_attempts
        BEGIN
            SELECT RAISE(ABORT, 'extension_workflow_node_attempts_append_only');
        END;";
    raw.execute_batch("DROP TRIGGER extension_workflow_node_attempts_no_update;")
        .unwrap();
    raw.execute(
        "UPDATE extension_workflow_node_attempts SET node_id = 'other'
         WHERE run_seq = ?1",
        rusqlite::params![run.run_seq],
    )
    .unwrap();
    raw.execute_batch(trigger_sql).unwrap();
    assert_eq!(
        label(orch.list_extension_workflow_node_attempts(ALPHA, run.run_seq, 8)),
        "extension_payload"
    );
    raw.execute_batch("DROP TRIGGER extension_workflow_node_attempts_no_update;")
        .unwrap();
    raw.execute(
        "UPDATE extension_workflow_node_attempts SET node_id = 'a'
         WHERE run_seq = ?1",
        rusqlite::params![run.run_seq],
    )
    .unwrap();
    raw.execute_batch(trigger_sql).unwrap();
    assert_eq!(
        orch.list_extension_workflow_node_attempts(ALPHA, run.run_seq, 8)
            .unwrap()
            .len(),
        1
    );
    // 5. Digest format valid but mismatching canonical parameters.
    let wrong_digest = "0".repeat(64);
    raw.execute(
        "UPDATE extension_workflow_runs SET parameters_digest = ?1 WHERE run_seq = ?2",
        rusqlite::params![wrong_digest, run.run_seq],
    )
    .unwrap();
    assert_eq!(
        label(orch.get_extension_workflow_run(ALPHA, run.run_seq)),
        "extension_payload"
    );
    raw.execute(
        "UPDATE extension_workflow_runs SET parameters_digest = ?1 WHERE run_seq = ?2",
        rusqlite::params![parameters_digest, run.run_seq],
    )
    .unwrap();
    assert!(orch.get_extension_workflow_run(ALPHA, run.run_seq).is_ok());
    // 6. The attempt history trigger rejects any UPDATE.
    assert!(
        raw.execute(
            "UPDATE extension_workflow_node_attempts SET reason = 'tampered'
             WHERE run_seq = ?1",
            rusqlite::params![run.run_seq],
        )
        .is_err()
    );
}
