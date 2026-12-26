use std::path::{Path, PathBuf};

use impkeeper_core::clock::FixedClock;
use impkeeper_core::ids::DeterministicRandom;
use impkeeper_core::redaction::{PayloadRedactor, RedactionError, Redactor};
use impkeeper_extensions::{
    Availability, CatalogFilter, ExtensionTelemetryDraft, InstallScope, PermissionKind,
    PermissionRequest, ScopeContext, ScopeKind, ScopeRef, compute_integrity_digest,
    parse_package_snapshot,
};
use impkeeper_orchestrator::{
    ExtensionActivationRequest, ExtensionInstallRequest, ExtensionKey, ExtensionMcpAccessRequest,
    ExtensionMcpRegisterRequest, ExtensionProjectDeletion, ExtensionReviewRequest,
    ExtensionWorkerRequest, InstallTarget, Orchestrator, OrchestratorError, PackageSnapshot,
};
use rusqlite::Connection;
use serde_json::{Value, json};
use std::sync::OnceLock;

use impkeeper_extensions::approval::{
    ExtensionApprovalBinding, McpAccessApprovalInput, McpRegisterApprovalInput,
    WorkerRunApprovalInput, activation_approval_binding, mcp_health_approval_binding,
    mcp_register_approval_binding, project_deletion_approval_binding, review_approval_binding,
    worker_run_approval_binding,
};
use impkeeper_orchestrator::{ExtensionAuthority, extension_approval_scope};
use impkeeper_security::approvals::{ApprovalStore, OwnerProof, reject_model_authority};
use impkeeper_storage::{
    Database, ExtensionAdvisoryRequest, ExtensionAdvisoryScope, ExtensionCompatibilityRequest,
    ExtensionDevSessionRequest, ExtensionDevValidationRequest, ExtensionProvenanceRequest,
    ExtensionRegistryFilter, ExtensionTelemetryPruneRequest, StorageError, WorkerInput,
};

const ALPHA: &str = "project-alpha";
const BETA: &str = "project-beta";
const NOW: i64 = 1_800_000_000;
const CANARY: &str = "ALPHA-EXT-CANARY-0001";
const SKILL_ALPHA: &str = include_str!("../../../fixtures/extensions/skill_alpha.json");
const SKILL_BETA: &str = include_str!("../../../fixtures/extensions/skill_beta.json");
const WORKER_FIXTURE: &str = include_str!("../../../fixtures/extensions/tool_alpha_worker.json");
const MCP_FIXTURE: &str = include_str!("../../../fixtures/extensions/mcp_alpha.json");
const COMPATIBILITY: &str = include_str!("../../../fixtures/extensions/compatibility_hermes.json");
const PROVENANCE: &str = include_str!("../../../fixtures/extensions/provenance_local.json");
const ADVISORY: &str = include_str!("../../../fixtures/extensions/advisory_alpha.json");
const REVOCATION: &str = include_str!("../../../fixtures/extensions/revocation_alpha.json");
const REGISTRY_ENTRY: &str = include_str!("../../../fixtures/extensions/registry_entry_alpha.json");
const SDK_DESCRIPTOR: &str =
    include_str!("../../../fixtures/extensions/sdk_descriptor_protocol.json");

struct ChangingRedactor;

impl PayloadRedactor for ChangingRedactor {
    fn redact(&self, _value: &Value) -> Result<Value, RedactionError> {
        Ok(Value::String("changed".to_string()))
    }
}

struct SessionRedactor;

fn replace_strings(value: &Value, from: &str, to: &str) -> Value {
    match value {
        Value::String(text) if text == from => Value::String(to.to_string()),
        Value::Array(items) => Value::Array(
            items
                .iter()
                .map(|item| replace_strings(item, from, to))
                .collect(),
        ),
        Value::Object(object) => Value::Object(
            object
                .iter()
                .map(|(key, item)| (key.clone(), replace_strings(item, from, to)))
                .collect(),
        ),
        other => other.clone(),
    }
}

impl PayloadRedactor for SessionRedactor {
    fn redact(&self, value: &Value) -> Result<Value, RedactionError> {
        Ok(replace_strings(value, "dev-session-1", "redacted-session"))
    }
}

fn open_fresh(dir: &Path, name: &str) -> (Orchestrator, FixedClock, PathBuf) {
    let db_path = dir.join(name);
    let clock = FixedClock::new(NOW);
    let mut orch =
        Orchestrator::open(&db_path, &clock, &mut DeterministicRandom::new(9)).expect("open");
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

fn worker_approval_id(
    orch: &Orchestrator,
    extension_id: &'static str,
    version: &'static str,
) -> String {
    let key = key(extension_id, version);
    let install = orch
        .get_extension_install(ALPHA, &key)
        .expect("worker install");
    let entry =
        impkeeper_extensions::worker_entry_point(&install.manifest).expect("worker entry point");
    let empty_inputs: Vec<WorkerInput> = Vec::new();
    let empty_names: Vec<String> = Vec::new();
    let digest = impkeeper_extensions::worker_input_digest(&empty_inputs);
    approved_extension_approval(&worker_run_approval_binding(WorkerRunApprovalInput {
        project_id: ALPHA,
        extension_id: &install.extension_id,
        version: &install.version,
        install_scope: install.install_scope.as_str(),
        scope_kind: "project",
        scope_id: ALPHA,
        permission_digest: &install.permission_digest,
        entry_point_kind: entry.kind.as_str(),
        entry_point_path: &entry.path,
        input_digest: &digest,
        env_names: &empty_names,
        credential_names: &empty_names,
        config_keys: &empty_names,
        timeout_seconds: 5,
    }))
}

fn mcp_register_approval_id(orch: &Orchestrator, extension_id: &'static str) -> String {
    let key = key(extension_id, "0.1.0");
    let install = orch
        .get_extension_install(ALPHA, &key)
        .expect("mcp install");
    approved_extension_approval(&mcp_register_approval_binding(McpRegisterApprovalInput {
        project_id: ALPHA,
        extension_id: &install.extension_id,
        version: &install.version,
        install_scope: install.install_scope.as_str(),
        server_id: &install.manifest.id,
        transport_kind: "stdio",
        transport_ref: "impkeeper-mcp-fixture-server",
        timeout_seconds: 10,
    }))
}

fn mcp_health_approval_id(orch: &Orchestrator, server_id: &str) -> String {
    let server = orch
        .get_extension_mcp_server(ALPHA, server_id)
        .expect("server query")
        .expect("server row");
    approved_extension_approval(&mcp_health_approval_binding(McpAccessApprovalInput {
        project_id: ALPHA,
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

fn label<T>(result: Result<T, OrchestratorError>) -> &'static str {
    match result {
        Ok(_) => panic!("expected refusal"),
        Err(error) => error.label(),
    }
}

fn storage_label<T>(result: Result<T, StorageError>) -> &'static str {
    match result {
        Ok(_) => panic!("expected refusal"),
        Err(StorageError::Extension(label)) => label,
        Err(other) => panic!("unexpected storage error: {other:?}"),
    }
}

fn snapshot_tables(db_path: &Path, tables: &[&str]) -> Vec<(String, Vec<String>)> {
    let conn = Connection::open(db_path).unwrap();
    let mut out = Vec::new();
    for table in tables {
        let mut stmt = conn
            .prepare(&format!("SELECT * FROM {table} ORDER BY rowid"))
            .unwrap();
        let columns = stmt.column_count();
        let mut rows = stmt.query([]).unwrap();
        let mut values = Vec::new();
        while let Some(row) = rows.next().unwrap() {
            let mut cells = Vec::new();
            for index in 0..columns {
                cells.push(format!("{:?}", row.get_ref(index).unwrap()));
            }
            values.push(cells.join("|"));
        }
        out.push(((*table).to_string(), values));
    }
    out
}

const EXISTING_EXTENSION_TABLES: [&str; 5] = [
    "extension_installs",
    "extension_files",
    "extension_reviews",
    "extension_activations",
    "extension_audit",
];

fn snap(text: &str) -> PackageSnapshot {
    parse_package_snapshot(text).expect("fixture snapshot")
}

fn key(extension_id: &'static str, version: &'static str) -> ExtensionKey<'static> {
    ExtensionKey {
        scope: InstallScope::Project,
        extension_id,
        version,
    }
}

fn install(orch: &mut Orchestrator, clock: &FixedClock, project: &str, snapshot: &PackageSnapshot) {
    orch.install_extension_package(
        &ExtensionInstallRequest {
            target: InstallTarget::Project(project),
            snapshot,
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

fn alpha_digest(orch: &Orchestrator) -> String {
    orch.get_extension_install(ALPHA, &key("alpha-review", "1.0.0"))
        .unwrap()
        .integrity_digest
}

#[test]
fn compatibility_provenance_advisories_and_quarantine_are_enforced() {
    let dir = tempfile::tempdir().unwrap();
    let (mut orch, clock, db_path) = open_fresh(dir.path(), "provenance.sqlite");
    let empty = Redactor::empty();
    let alpha = snap(SKILL_ALPHA);
    install(&mut orch, &clock, ALPHA, &alpha);
    review_and_activate(&mut orch, &clock, ALPHA, key("alpha-review", "1.0.0"));
    let alpha_key = key("alpha-review", "1.0.0");
    let digest = alpha_digest(&orch);
    let context = ScopeContext::project(ALPHA);
    let before_installs = orch.list_extension_installs(ALPHA, 64).unwrap().len();
    let before_reviews = orch.list_extension_activations(ALPHA, 64).unwrap().len();

    // Compatibility: aggregation, idempotency, update, digest and target refusals.
    let compat_json = COMPATIBILITY.replace("__INSTALL_DIGEST__", &digest);
    let first = orch
        .record_extension_compatibility_assessment(
            &ExtensionCompatibilityRequest {
                project_id: ALPHA,
                key: alpha_key,
                definition_json: &compat_json,
                actor: "owner",
            },
            &clock,
            &empty,
        )
        .unwrap();
    assert_eq!(first.record.overall_label, "requires_configuration");
    assert!(!first.unchanged);
    let repeat = orch
        .record_extension_compatibility_assessment(
            &ExtensionCompatibilityRequest {
                project_id: ALPHA,
                key: alpha_key,
                definition_json: &compat_json,
                actor: "owner",
            },
            &clock,
            &empty,
        )
        .unwrap();
    assert!(repeat.unchanged);
    let updated_json = compat_json.replace(
        "\"label\": \"requires_configuration\"",
        "\"label\": \"fully_compatible\"",
    );
    let updated = orch
        .record_extension_compatibility_assessment(
            &ExtensionCompatibilityRequest {
                project_id: ALPHA,
                key: alpha_key,
                definition_json: &updated_json,
                actor: "owner",
            },
            &clock,
            &empty,
        )
        .unwrap();
    assert_eq!(updated.record.overall_label, "partially_compatible");
    assert!(!updated.unchanged);
    assert_eq!(
        orch.list_extension_compatibility_assessments(ALPHA, 0, 8)
            .unwrap()
            .len(),
        1
    );
    let bad_digest = COMPATIBILITY.replace("__INSTALL_DIGEST__", &"0".repeat(64));
    assert_eq!(
        label(orch.record_extension_compatibility_assessment(
            &ExtensionCompatibilityRequest {
                project_id: ALPHA,
                key: alpha_key,
                definition_json: &bad_digest,
                actor: "owner",
            },
            &clock,
            &empty,
        )),
        "extension_compatibility_digest"
    );
    let bad_target = compat_json.replace("\"target\": \"hermes\"", "\"target\": \"unknown\"");
    assert_eq!(
        label(orch.record_extension_compatibility_assessment(
            &ExtensionCompatibilityRequest {
                project_id: ALPHA,
                key: alpha_key,
                definition_json: &bad_target,
                actor: "owner",
            },
            &clock,
            &empty,
        )),
        "extension_compatibility_target"
    );
    assert_eq!(
        label(orch.record_extension_compatibility_assessment(
            &ExtensionCompatibilityRequest {
                project_id: ALPHA,
                key: alpha_key,
                definition_json: &compat_json,
                actor: "owner",
            },
            &clock,
            &ChangingRedactor,
        )),
        "extension_redaction"
    );
    assert_eq!(
        label(orch.get_extension_compatibility_assessment(BETA, &alpha_key, "hermes", "2026.12")),
        "extension_not_found"
    );
    assert!(
        orch.list_extension_compatibility_assessments(BETA, 0, 8)
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        orch.list_extension_installs(ALPHA, 64).unwrap().len(),
        before_installs
    );
    assert_eq!(
        orch.list_extension_activations(ALPHA, 64).unwrap().len(),
        before_reviews
    );

    // Provenance: invariants, idempotency, redaction and resolution.
    let provenance_json = PROVENANCE.replace("__INSTALL_DIGEST__", &digest);
    let provenance = orch
        .record_extension_provenance(
            &ExtensionProvenanceRequest {
                project_id: ALPHA,
                key: alpha_key,
                definition_json: &provenance_json,
                actor: "owner",
            },
            &clock,
            &empty,
        )
        .unwrap();
    assert_eq!(provenance.record.definition.trust_class.as_str(), "local");
    let provenance_repeat = orch
        .record_extension_provenance(
            &ExtensionProvenanceRequest {
                project_id: ALPHA,
                key: alpha_key,
                definition_json: &provenance_json,
                actor: "owner",
            },
            &clock,
            &empty,
        )
        .unwrap();
    assert!(provenance_repeat.unchanged);
    let mut provenance_value: Value = serde_json::from_str(&provenance_json).unwrap();
    provenance_value["license"] = json!("MIT");
    let updated_provenance = provenance_value.to_string();
    let provenance_updated = orch
        .record_extension_provenance(
            &ExtensionProvenanceRequest {
                project_id: ALPHA,
                key: alpha_key,
                definition_json: &updated_provenance,
                actor: "owner",
            },
            &clock,
            &empty,
        )
        .unwrap();
    assert!(!provenance_updated.unchanged);
    assert_eq!(provenance_updated.record.definition.license, "MIT");
    let provenance_updated_repeat = orch
        .record_extension_provenance(
            &ExtensionProvenanceRequest {
                project_id: ALPHA,
                key: alpha_key,
                definition_json: &updated_provenance,
                actor: "owner",
            },
            &clock,
            &empty,
        )
        .unwrap();
    assert!(provenance_updated_repeat.unchanged);
    let verified = provenance_json.replace(
        "\"trust_class\": \"local\"",
        "\"trust_class\": \"verified\"",
    );
    assert_eq!(
        label(orch.record_extension_provenance(
            &ExtensionProvenanceRequest {
                project_id: ALPHA,
                key: alpha_key,
                definition_json: &verified,
                actor: "owner",
            },
            &clock,
            &empty,
        )),
        "extension_provenance_trust"
    );
    let trust_before = orch.resolve_extension_trust(ALPHA, &alpha_key).unwrap();
    assert_eq!(trust_before.trust_class.as_deref(), Some("local"));
    assert_eq!(trust_before.effective_trust_class.as_deref(), Some("local"));
    assert!(!trust_before.revocation);
    assert_eq!(trust_before.advisory_matches, 0);

    // An advisory alone is reported but does not deny availability.
    let advisory = orch
        .record_extension_advisory(
            &ExtensionAdvisoryRequest {
                scope: ExtensionAdvisoryScope::Project(ALPHA),
                definition_json: ADVISORY,
                actor: "owner",
            },
            &clock,
            &empty,
        )
        .unwrap();
    assert!(!advisory.unchanged);
    let advisory_repeat = orch
        .record_extension_advisory(
            &ExtensionAdvisoryRequest {
                scope: ExtensionAdvisoryScope::Project(ALPHA),
                definition_json: ADVISORY,
                actor: "owner",
            },
            &clock,
            &empty,
        )
        .unwrap();
    assert!(advisory_repeat.unchanged);
    let changed_advisory = ADVISORY.replace("fixture_advisory_note", "fixture_changed");
    assert_eq!(
        label(orch.record_extension_advisory(
            &ExtensionAdvisoryRequest {
                scope: ExtensionAdvisoryScope::Project(ALPHA),
                definition_json: &changed_advisory,
                actor: "owner",
            },
            &clock,
            &empty,
        )),
        "extension_advisory_conflict"
    );
    let trust_advisory = orch.resolve_extension_trust(ALPHA, &alpha_key).unwrap();
    assert_eq!(trust_advisory.advisory_matches, 1);
    assert!(!trust_advisory.revocation);
    assert_eq!(
        trust_advisory.effective_trust_class.as_deref(),
        Some("local")
    );
    let catalog = orch
        .list_extension_catalog(&ScopeContext::project(ALPHA), &CatalogFilter::default())
        .unwrap();
    assert!(
        catalog
            .iter()
            .any(|entry| entry.metadata.extension_id == "alpha-review"
                && entry.availability == Availability::Active)
    );
    assert!(
        orch.load_extension_instructions(&context, &alpha_key, "owner", &clock, &empty)
            .is_ok()
    );
    assert!(
        orch.list_extension_advisories(BETA, 0, 8)
            .unwrap()
            .is_empty()
    );

    // A global revocation forces quarantined and denies activation, catalog,
    // load, worker runs and MCP calls while preserving existing history.
    let revocation = orch
        .record_extension_advisory(
            &ExtensionAdvisoryRequest {
                scope: ExtensionAdvisoryScope::Global,
                definition_json: REVOCATION,
                actor: "owner",
            },
            &clock,
            &empty,
        )
        .unwrap();
    assert!(!revocation.unchanged);
    let trust_after = orch.resolve_extension_trust(ALPHA, &alpha_key).unwrap();
    assert!(trust_after.revocation);
    assert_eq!(
        trust_after.effective_trust_class.as_deref(),
        Some("quarantined")
    );
    let catalog = orch
        .list_extension_catalog(&ScopeContext::project(ALPHA), &CatalogFilter::default())
        .unwrap();
    assert!(
        catalog
            .iter()
            .any(|entry| entry.metadata.extension_id == "alpha-review"
                && entry.availability == Availability::Denied)
    );
    assert_eq!(
        label(orch.load_extension_instructions(&context, &alpha_key, "owner", &clock, &empty)),
        "extension_not_active"
    );
    assert_eq!(
        label(orch.activate_extension(
            &ExtensionActivationRequest {
                project_id: ALPHA,
                key: alpha_key,
                scope: ScopeRef::new(ScopeKind::Agent, "agent-1"),
                approval_ref: Some("approval-activate-2"),
                actor: "owner",
            },
            &extension_authority(),
            &clock,
            &empty,
        )),
        "extension_quarantined"
    );
    assert_eq!(orch.list_extension_advisories(BETA, 0, 8).unwrap().len(), 1);
    let refusals = orch
        .list_extension_audit(ALPHA, 0, 256)
        .unwrap()
        .into_iter()
        .filter(|row| row.decision == "refusal" && row.reason == "extension_quarantined")
        .count();
    assert_eq!(refusals, 1);

    // Worker and MCP preparation refuse new dispatch when a revocation matches.
    let worker = snap(WORKER_FIXTURE);
    let mcp = snap(MCP_FIXTURE);
    install(&mut orch, &clock, ALPHA, &worker);
    install(&mut orch, &clock, ALPHA, &mcp);
    review_and_activate(&mut orch, &clock, ALPHA, key("alpha-runner", "0.1.0"));
    review_and_activate(&mut orch, &clock, ALPHA, key("alpha-mcp", "0.1.0"));
    let worker_approval = worker_approval_id(&orch, "alpha-runner", "0.1.0");
    let worker_request = ExtensionWorkerRequest {
        project_id: ALPHA,
        key: key("alpha-runner", "0.1.0"),
        actor: "owner",
        approval_ref: &worker_approval,
        context: ScopeContext::project(ALPHA),
        entry_point_path: "bin/run",
        inputs: Vec::<WorkerInput>::new(),
        env_names: Vec::new(),
        credential_names: Vec::new(),
        config_keys: Vec::new(),
        timeout_seconds: 5,
    };
    assert!(
        orch.database_mut()
            .prepare_extension_worker_run(&worker_request, &extension_authority(), &clock, &empty)
            .is_ok()
    );
    let register_mcp = |orch: &mut Orchestrator, extension_id: &'static str| {
        let approval_ref = mcp_register_approval_id(orch, extension_id);
        orch.register_extension_mcp_server(
            &ExtensionMcpRegisterRequest {
                project_id: ALPHA,
                key: key(extension_id, "0.1.0"),
                actor: "owner",
                approval_ref: &approval_ref,
                transport_kind: "stdio",
                transport_ref: "impkeeper-mcp-fixture-server",
                timeout_seconds: 10,
            },
            &extension_authority(),
            &clock,
            &empty,
        )
    };
    register_mcp(&mut orch, "alpha-mcp").unwrap();
    let mcp_access_approval = mcp_health_approval_id(&orch, "alpha-mcp");
    let mcp_access = ExtensionMcpAccessRequest {
        project_id: ALPHA,
        actor: "owner",
        server_id: "alpha-mcp",
        approval_ref: &mcp_access_approval,
        context: ScopeContext::project(ALPHA),
    };
    assert!(
        orch.database_mut()
            .prepare_extension_mcp_health(&mcp_access, &extension_authority(), &clock, &empty)
            .is_ok()
    );
    for (extension_id, version) in [("alpha-runner", "0.1.0"), ("alpha-mcp", "0.1.0")] {
        let revocation_json = json!({
            "schema_version": 1,
            "advisory_id": format!("revocation-{extension_id}"),
            "kind": "revocation",
            "extension_id": extension_id,
            "version": version,
            "severity": "high",
            "reason": "fixture_revocation_reason",
            "issuer": "fixture-issuer"
        })
        .to_string();
        orch.record_extension_advisory(
            &ExtensionAdvisoryRequest {
                scope: ExtensionAdvisoryScope::Global,
                definition_json: &revocation_json,
                actor: "owner",
            },
            &clock,
            &empty,
        )
        .unwrap();
    }
    assert_eq!(
        storage_label(orch.database_mut().prepare_extension_worker_run(
            &worker_request,
            &extension_authority(),
            &clock,
            &empty
        )),
        "extension_quarantined"
    );
    assert_eq!(
        storage_label(orch.database_mut().prepare_extension_mcp_health(
            &mcp_access,
            &extension_authority(),
            &clock,
            &empty
        )),
        "extension_quarantined"
    );

    // Rollback: a mid-transaction failure leaves no partial compatibility row.
    let raw = Connection::open(&db_path).unwrap();
    raw.execute_batch(
        "CREATE TRIGGER provenance_rollback_abort BEFORE INSERT ON extension_audit
         WHEN NEW.decision = 'compatibility' BEGIN SELECT RAISE(ABORT, 'probe'); END;",
    )
    .unwrap();
    let mcp_compat = json!({
        "schema_version": 1,
        "target": "mcp",
        "target_version": "fixture-1",
        "integrity_digest": digest,
        "components": {
            "instructions": {"label": "fully_compatible", "note": ""},
            "skills": {"label": "fully_compatible", "note": ""},
            "commands": {"label": "fully_compatible", "note": ""},
            "hooks": {"label": "fully_compatible", "note": ""},
            "configuration": {"label": "fully_compatible", "note": ""}
        }
    })
    .to_string();
    assert_eq!(
        label(orch.record_extension_compatibility_assessment(
            &ExtensionCompatibilityRequest {
                project_id: ALPHA,
                key: alpha_key,
                definition_json: &mcp_compat,
                actor: "owner",
            },
            &clock,
            &empty,
        )),
        "storage_error"
    );
    raw.execute_batch("DROP TRIGGER provenance_rollback_abort;")
        .unwrap();
    assert_eq!(
        orch.list_extension_compatibility_assessments(ALPHA, 0, 8)
            .unwrap()
            .len(),
        1
    );
    // Stored identity columns must agree with the parent install row.
    raw.execute(
        "UPDATE extension_compatibility_assessments
         SET extension_id = 'beta-review' WHERE assessment_seq = 1",
        [],
    )
    .unwrap();
    assert_eq!(
        label(orch.get_extension_compatibility_assessment(ALPHA, &alpha_key, "hermes", "2026.12")),
        "extension_payload"
    );
    raw.execute(
        "UPDATE extension_provenance SET extension_id = 'beta-review' WHERE provenance_seq = 1",
        [],
    )
    .unwrap();
    assert_eq!(
        label(orch.get_extension_provenance(ALPHA, &alpha_key)),
        "extension_payload"
    );
    raw.execute(
        "UPDATE extension_provenance
         SET extension_id = 'alpha-review', trust_class = 'verified'
         WHERE provenance_seq = 1",
        [],
    )
    .unwrap();
    assert_eq!(
        label(orch.resolve_extension_trust(ALPHA, &alpha_key)),
        "extension_payload"
    );
}

#[test]
fn registry_sdk_and_developer_mode_stay_offline_and_isolated() {
    let dir = tempfile::tempdir().unwrap();
    let (mut orch, clock, db_path) = open_fresh(dir.path(), "registry.sqlite");
    let empty = Redactor::empty();
    let alpha = snap(SKILL_ALPHA);
    install(&mut orch, &clock, ALPHA, &alpha);
    review_and_activate(&mut orch, &clock, ALPHA, key("alpha-review", "1.0.0"));
    let digest = alpha_digest(&orch);
    let receipts_before = (
        orch.list_extension_installs(ALPHA, 64).unwrap().len(),
        orch.list_extension_activations(ALPHA, 64).unwrap().len(),
    );

    // Registry staging: idempotent, conflict, account refusal, filters and flags.
    let staged = orch
        .stage_extension_registry_entry(REGISTRY_ENTRY, "owner", &clock, &empty)
        .unwrap();
    assert!(!staged.unchanged);
    assert_eq!(staged.record.definition.trust_class.as_str(), "community");
    assert!(!staged.record.revoked);
    let repeat = orch
        .stage_extension_registry_entry(REGISTRY_ENTRY, "owner", &clock, &empty)
        .unwrap();
    assert!(repeat.unchanged);
    let changed = REGISTRY_ENTRY.replace("Fixture skill package", "Changed skill package");
    assert_eq!(
        label(orch.stage_extension_registry_entry(&changed, "owner", &clock, &empty)),
        "extension_registry_conflict"
    );
    let account =
        REGISTRY_ENTRY.replace("\"requires_account\": false", "\"requires_account\": true");
    assert_eq!(
        label(orch.stage_extension_registry_entry(&account, "owner", &clock, &empty)),
        "extension_registry_account_required"
    );
    assert_eq!(
        label(orch.stage_extension_registry_entry(
            REGISTRY_ENTRY,
            "owner",
            &clock,
            &ChangingRedactor
        )),
        "extension_redaction"
    );
    let entry = orch
        .get_extension_registry_entry("fixture-registry", "alpha-review", "1.0.0")
        .unwrap();
    assert_eq!(entry.definition.release_versions, ["1.0.0", "1.1.0"]);
    let filtered = orch
        .list_extension_registry_entries(&ExtensionRegistryFilter {
            after_seq: 0,
            limit: 8,
            extension_id: Some("alpha-review"),
            extension_type: Some("skill"),
            trust_class: Some("community"),
        })
        .unwrap();
    assert_eq!(filtered.len(), 1);
    assert_eq!(
        label(
            orch.list_extension_registry_entries(&ExtensionRegistryFilter {
                after_seq: 0,
                limit: 8,
                extension_id: None,
                extension_type: Some("bad_type"),
                trust_class: None,
            })
        ),
        "extension_registry_filter"
    );
    assert_eq!(
        label(orch.get_extension_registry_entry("fixture-registry", "missing", "1.0.0")),
        "extension_registry_not_found"
    );
    assert_eq!(
        orch.stage_extension_registry_entry(REGISTRY_ENTRY, "owner", &clock, &empty)
            .unwrap()
            .record
            .to_owned()
            .definition
            .extension_id,
        "alpha-review"
    );
    // A global revocation flags the staged catalog entry without installing it.
    orch.record_extension_advisory(
        &ExtensionAdvisoryRequest {
            scope: ExtensionAdvisoryScope::Global,
            definition_json: REVOCATION,
            actor: "owner",
        },
        &clock,
        &empty,
    )
    .unwrap();
    let flagged = orch
        .get_extension_registry_entry("fixture-registry", "alpha-review", "1.0.0")
        .unwrap();
    assert!(flagged.revoked);

    // SDK descriptors: idempotent, conflict, python-core refusal, listing.
    let sdk = orch
        .stage_extension_sdk_descriptor(SDK_DESCRIPTOR, "owner", &clock, &empty)
        .unwrap();
    assert!(!sdk.unchanged);
    assert!(
        orch.stage_extension_sdk_descriptor(SDK_DESCRIPTOR, "owner", &clock, &empty)
            .unwrap()
            .unchanged
    );
    let sdk_changed = SDK_DESCRIPTOR.replace("impkeeper-extension-protocol", "changed-protocol");
    assert_eq!(
        label(orch.stage_extension_sdk_descriptor(&sdk_changed, "owner", &clock, &empty)),
        "extension_sdk_conflict"
    );
    let sdk_python = SDK_DESCRIPTOR.replace(
        "\"python_core_required\": false",
        "\"python_core_required\": true",
    );
    assert_eq!(
        label(orch.stage_extension_sdk_descriptor(&sdk_python, "owner", &clock, &empty)),
        "extension_sdk_core_dependency"
    );
    assert_eq!(
        orch.get_extension_sdk_descriptor("protocol", "2026-12-extension-v1")
            .unwrap()
            .definition
            .capabilities
            .len(),
        10
    );
    assert_eq!(orch.list_extension_sdk_descriptors(0, 8).unwrap().len(), 1);
    let host_audit = orch.list_extension_host_audit(0, 64).unwrap();
    assert!(host_audit.iter().any(|row| row.decision == "registry"));
    assert!(host_audit.iter().any(|row| row.decision == "sdk"));
    assert_eq!(
        (
            orch.list_extension_installs(ALPHA, 64).unwrap().len(),
            orch.list_extension_activations(ALPHA, 64).unwrap().len()
        ),
        receipts_before
    );
    // Parser-canonicalized fields must stay idempotent across input orderings.
    let mut unsorted_registry: Value = serde_json::from_str(REGISTRY_ENTRY).unwrap();
    unsorted_registry["extension_id"] = json!("alpha-review-two");
    unsorted_registry["release_versions"] = json!(["1.1.0", "1.0.0"]);
    unsorted_registry["tool_names"] = json!(["zeta-tool", "alpha-tool"]);
    let mut sorted_registry = unsorted_registry.clone();
    sorted_registry["release_versions"] = json!(["1.0.0", "1.1.0"]);
    sorted_registry["tool_names"] = json!(["alpha-tool", "zeta-tool"]);
    let first_unsorted = orch
        .stage_extension_registry_entry(&unsorted_registry.to_string(), "owner", &clock, &empty)
        .unwrap();
    assert!(!first_unsorted.unchanged);
    assert_eq!(
        first_unsorted.record.definition.release_versions,
        ["1.0.0", "1.1.0"]
    );
    let second_sorted = orch
        .stage_extension_registry_entry(&sorted_registry.to_string(), "owner", &clock, &empty)
        .unwrap();
    assert!(second_sorted.unchanged);
    let mut reordered_sdk: Value = serde_json::from_str(SDK_DESCRIPTOR).unwrap();
    reordered_sdk["protocol_version"] = json!("fixture-protocol-2");
    reordered_sdk["capabilities"] = json!([
        "documentation",
        "examples",
        "packaging",
        "testing",
        "mock_runtime",
        "structured_logging",
        "permission_declarations",
        "typed_schemas",
        "validation",
        "scaffolding"
    ]);
    let mut sorted_sdk = reordered_sdk.clone();
    sorted_sdk["capabilities"] = json!([
        "scaffolding",
        "validation",
        "typed_schemas",
        "permission_declarations",
        "structured_logging",
        "mock_runtime",
        "testing",
        "packaging",
        "examples",
        "documentation"
    ]);
    assert!(
        !orch
            .stage_extension_sdk_descriptor(&reordered_sdk.to_string(), "owner", &clock, &empty)
            .unwrap()
            .unchanged
    );
    assert!(
        orch.stage_extension_sdk_descriptor(&sorted_sdk.to_string(), "owner", &clock, &empty)
            .unwrap()
            .unchanged
    );

    // Developer mode: session, validation, drift, redacted export and isolation.
    let credentials = vec!["synthetic_api_key".to_string()];
    let providers = vec!["fixture-model".to_string()];
    let session = orch
        .start_extension_dev_session(
            &ExtensionDevSessionRequest {
                project_id: ALPHA,
                session_id: "dev-session-1",
                synthetic_credentials: &credentials,
                mock_providers: &providers,
                actor: "owner",
            },
            &clock,
            &empty,
        )
        .unwrap();
    assert_eq!(session.record.status, "active");
    assert!(!session.unchanged);
    assert!(
        orch.start_extension_dev_session(
            &ExtensionDevSessionRequest {
                project_id: ALPHA,
                session_id: "dev-session-1",
                synthetic_credentials: &credentials,
                mock_providers: &providers,
                actor: "owner",
            },
            &clock,
            &empty,
        )
        .unwrap()
        .unchanged
    );
    let other_providers = vec!["other-model".to_string()];
    assert_eq!(
        label(orch.start_extension_dev_session(
            &ExtensionDevSessionRequest {
                project_id: ALPHA,
                session_id: "dev-session-1",
                synthetic_credentials: &credentials,
                mock_providers: &other_providers,
                actor: "owner",
            },
            &clock,
            &empty,
        )),
        "extension_dev_conflict"
    );
    assert_eq!(
        label(orch.start_extension_dev_session(
            &ExtensionDevSessionRequest {
                project_id: ALPHA,
                session_id: "bad/session",
                synthetic_credentials: &credentials,
                mock_providers: &providers,
                actor: "owner",
            },
            &clock,
            &empty,
        )),
        "extension_dev_session"
    );
    assert_eq!(
        label(orch.get_extension_dev_session(BETA, "dev-session-1")),
        "extension_dev_not_found"
    );
    assert_eq!(
        label(orch.start_extension_dev_session(
            &ExtensionDevSessionRequest {
                project_id: ALPHA,
                session_id: "dev-session-redacted",
                synthetic_credentials: &credentials,
                mock_providers: &providers,
                actor: "owner",
            },
            &clock,
            &ChangingRedactor,
        )),
        "extension_redaction"
    );
    let validated = orch
        .validate_extension_dev_snapshot(
            &ExtensionDevValidationRequest {
                project_id: ALPHA,
                session_id: "dev-session-1",
                snapshot: &alpha,
                actor: "owner",
            },
            &clock,
            &empty,
        )
        .unwrap();
    assert_eq!(validated.record.outcome, "ok");
    assert_eq!(validated.record.snapshot_digest, digest);
    assert_eq!(validated.record.file_count, 3);
    assert_eq!(validated.record.permission_count, 1);
    let mut tampered = alpha.clone();
    tampered.skill_md = tampered.skill_md.replace("severity", "colour");
    let failed = orch
        .validate_extension_dev_snapshot(
            &ExtensionDevValidationRequest {
                project_id: ALPHA,
                session_id: "dev-session-1",
                snapshot: &tampered,
                actor: "owner",
            },
            &clock,
            &empty,
        )
        .unwrap();
    assert_eq!(failed.record.outcome, "failed");
    assert_eq!(failed.record.reason, "extension_integrity_mismatch");
    assert!(failed.record.snapshot_digest.is_empty());
    let mut drifted = alpha.clone();
    drifted.manifest.permissions.push(PermissionRequest {
        kind: PermissionKind::Network,
        target: "api.example.test:443".to_string(),
    });
    drifted.integrity_digest = compute_integrity_digest(&drifted.manifest, &drifted.files);
    let drift = orch
        .validate_extension_dev_snapshot(
            &ExtensionDevValidationRequest {
                project_id: ALPHA,
                session_id: "dev-session-1",
                snapshot: &drifted,
                actor: "owner",
            },
            &clock,
            &empty,
        )
        .unwrap();
    assert_eq!(drift.record.outcome, "failed");
    assert_eq!(drift.record.reason, "extension_dev_permission_drift");
    let exported = orch
        .export_extension_dev_session(ALPHA, "dev-session-1", &empty)
        .unwrap();
    let export_value: Value = serde_json::from_str(&exported).unwrap();
    assert_eq!(export_value["validations"].as_array().unwrap().len(), 3);
    assert!(!exported.contains(CANARY));
    assert!(!exported.contains("skill_md"));
    let redacted = orch
        .export_extension_dev_session(ALPHA, "dev-session-1", &SessionRedactor)
        .unwrap();
    assert!(redacted.contains("redacted-session"));
    assert!(!redacted.contains("dev-session-1"));
    assert_eq!(
        label(orch.export_extension_dev_session(ALPHA, "dev-session-1", &ChangingRedactor)),
        "extension_redaction"
    );
    let stopped = orch
        .stop_extension_dev_session(ALPHA, "dev-session-1", "owner", &clock, &empty)
        .unwrap();
    assert_eq!(stopped.record.status, "stopped");
    assert!(!stopped.unchanged);
    assert!(
        orch.stop_extension_dev_session(ALPHA, "dev-session-1", "owner", &clock, &empty)
            .unwrap()
            .unchanged
    );
    assert_eq!(
        label(orch.validate_extension_dev_snapshot(
            &ExtensionDevValidationRequest {
                project_id: ALPHA,
                session_id: "dev-session-1",
                snapshot: &alpha,
                actor: "owner",
            },
            &clock,
            &empty,
        )),
        "extension_dev_session_stopped"
    );
    // Developer mode never installs, reviews or activates anything, and the
    // instruction-body canary never reaches the new durable tables or bytes.
    assert_eq!(
        (
            orch.list_extension_installs(ALPHA, 64).unwrap().len(),
            orch.list_extension_activations(ALPHA, 64).unwrap().len()
        ),
        receipts_before
    );
    let conn = Connection::open(&db_path).unwrap();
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
        let mut stmt = conn.prepare(&format!("SELECT * FROM {table}")).unwrap();
        let columns = stmt.column_count();
        let mut rows = stmt.query([]).unwrap();
        while let Some(row) = rows.next().unwrap() {
            for index in 0..columns {
                let value: rusqlite::types::Value = row.get(index).unwrap();
                assert!(
                    !format!("{value:?}").contains("CANARY"),
                    "{table} leaked canary"
                );
            }
        }
    }
}

#[test]
fn telemetry_boundary_records_redacts_summarizes_and_prunes() {
    let dir = tempfile::tempdir().unwrap();
    let (mut orch, clock, db_path) = open_fresh(dir.path(), "telemetry.sqlite");
    let empty = Redactor::empty();
    let draft = |project_id: &'static str, kind: &'static str, outcome: &'static str| {
        ExtensionTelemetryDraft {
            project_id,
            task_id: None,
            kind,
            outcome,
            extension_id: Some("alpha-review"),
            version: Some("1.0.0"),
            item_count: 2,
            estimated_context_tokens: 120,
            label: "estimated",
            body_collected: false,
            external_requests_issued: 0,
        }
    };
    let first = orch
        .record_extension_telemetry(&draft(ALPHA, "catalog", "ok"), &clock, &empty)
        .unwrap();
    assert_eq!(first.telemetry_seq, 1);
    orch.record_extension_telemetry(&draft(ALPHA, "load", "refused"), &clock, &empty)
        .unwrap();
    orch.record_extension_telemetry(&draft(BETA, "catalog", "ok"), &clock, &empty)
        .unwrap();
    assert_eq!(
        label(orch.record_extension_telemetry(
            &ExtensionTelemetryDraft {
                body_collected: true,
                ..draft(ALPHA, "catalog", "ok")
            },
            &clock,
            &empty,
        )),
        "extension_telemetry_body"
    );
    assert_eq!(
        label(orch.record_extension_telemetry(
            &ExtensionTelemetryDraft {
                external_requests_issued: 1,
                ..draft(ALPHA, "catalog", "ok")
            },
            &clock,
            &empty,
        )),
        "extension_telemetry_external"
    );
    assert_eq!(
        label(orch.record_extension_telemetry(
            &draft(ALPHA, "catalog", "ok"),
            &clock,
            &ChangingRedactor
        )),
        "extension_redaction"
    );
    let listed = orch.list_extension_telemetry(ALPHA, 0, 8).unwrap();
    assert_eq!(listed.len(), 2);
    assert_eq!(orch.list_extension_telemetry(BETA, 0, 8).unwrap().len(), 1);
    assert_eq!(
        label(orch.list_extension_telemetry(ALPHA, 0, 0)),
        "extension_telemetry_limit"
    );
    assert_eq!(
        label(orch.list_extension_telemetry(ALPHA, -1, 8)),
        "extension_telemetry_limit"
    );
    let summary = orch.extension_telemetry_summary(ALPHA).unwrap();
    assert_eq!(summary.observation_count, 2);
    assert_eq!(summary.item_count_total, 4);
    assert_eq!(summary.estimated_context_tokens_total, 240);
    assert_eq!(
        summary
            .kind_counts
            .iter()
            .find(|(kind, _)| kind == "catalog")
            .unwrap()
            .1,
        1
    );
    let status = orch.extension_telemetry_status().unwrap();
    assert!(!status.default_enabled);
    assert!(!status.collects_bodies);
    assert!(!status.stores_raw_output);
    assert!(!status.background_collection);
    assert_eq!(status.external_requests_issued, 0);
    assert_eq!(status.kinds.len(), 13);
    let prune_before = orch
        .prune_extension_telemetry(
            &ExtensionTelemetryPruneRequest {
                project_id: ALPHA,
                before_unix_seconds: NOW + 1,
                actor: "owner",
            },
            &clock,
            &empty,
        )
        .unwrap();
    assert_eq!(prune_before.removed, 2);
    assert!(
        orch.list_extension_telemetry(ALPHA, 0, 8)
            .unwrap()
            .is_empty()
    );
    assert_eq!(orch.list_extension_telemetry(BETA, 0, 8).unwrap().len(), 1);
    assert_eq!(
        label(orch.prune_extension_telemetry(
            &ExtensionTelemetryPruneRequest {
                project_id: ALPHA,
                before_unix_seconds: 0,
                actor: "owner",
            },
            &clock,
            &empty,
        )),
        "extension_telemetry_limit"
    );
    // Raw tampering is rejected on read after the UPDATE-rejecting trigger is
    // restored (the schema gate refuses a missing trigger).
    orch.record_extension_telemetry(&draft(ALPHA, "catalog", "ok"), &clock, &empty)
        .unwrap();
    let raw = Connection::open(&db_path).unwrap();
    let blocked = raw
        .execute("UPDATE extension_telemetry_events SET item_count = 9", [])
        .unwrap_err()
        .to_string();
    assert!(
        blocked.contains("extension_telemetry_events_append_only"),
        "{blocked}"
    );
    raw.execute_batch(
        "DROP TRIGGER extension_telemetry_events_no_update;
         UPDATE extension_telemetry_events SET version = '' WHERE project_id = 'project-alpha';
         CREATE TRIGGER extension_telemetry_events_no_update
         BEFORE UPDATE ON extension_telemetry_events
         BEGIN
             SELECT RAISE(ABORT, 'extension_telemetry_events_append_only');
         END;",
    )
    .unwrap();
    assert_eq!(
        label(orch.list_extension_telemetry(ALPHA, 0, 8)),
        "extension_telemetry_payload"
    );
    let conn_text: String = raw
        .query_row(
            "SELECT COALESCE(GROUP_CONCAT(project_id), '') FROM extension_telemetry_events",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert!(!conn_text.contains(CANARY));
}

#[test]
fn schema_29_fails_closed_upgrades_without_backfill_and_deletion_counts_every_group() {
    // --- Schema 29 fails closed for every new API and upgrades to 30.
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("schema29.sqlite");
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
        for migration in impkeeper_storage::MIGRATIONS
            .iter()
            .filter(|migration| migration.version <= 29)
        {
            conn.execute_batch(migration.sql).unwrap();
            conn.execute(
                "INSERT INTO schema_migrations (version, name, applied_at) VALUES (?1, ?2, ?3)",
                rusqlite::params![migration.version, migration.name, NOW],
            )
            .unwrap();
        }
        let digest = "a".repeat(64);
        let permission_digest = "b".repeat(64);
        let file_digest = "c".repeat(64);
        conn.execute_batch(&format!(
            "INSERT INTO extension_installs
                (install_scope, project_id, extension_id, version, extension_type,
                 integrity_digest, permission_digest, origin_kind, state, manifest_json,
                 instruction_body, file_count, installed_by, installed_at)
             VALUES ('project', 'project-alpha', 'alpha-review', '1.0.0', 'skill',
                     '{digest}', '{permission_digest}', 'local_directory', 'installed_disabled',
                     '{{}}', 'body', 1, 'owner', 1);
             INSERT INTO extension_files (install_seq, path, size_bytes, sha256, kind)
             VALUES (1, 'SKILL.md', 4, '{file_digest}', 'instructions');
             INSERT INTO extension_reviews
                (project_id, install_seq, permission_digest, approval_ref, reviewed_by,
                 reviewed_at)
             VALUES ('project-alpha', 1, '{permission_digest}', 'approval-review-1', 'owner', 2);
             INSERT INTO extension_activations
                (project_id, install_seq, scope_kind, scope_id, state, approval_ref,
                 updated_by, created_at, updated_at)
             VALUES ('project-alpha', 1, 'project', 'project-alpha', 'active',
                     'approval-activate-1', 'owner', 2, 2);
             INSERT INTO extension_audit
                (project_id, install_scope, extension_id, version, decision, reason,
                 scope_kind, scope_id, actor, created_at)
             VALUES ('project-alpha', 'project', 'alpha-review', '1.0.0', 'install', 'ok',
                     '', '', 'owner', 1);"
        ))
        .unwrap();
    }
    let clock = FixedClock::new(NOW);
    let empty = Redactor::empty();
    let before_existing = snapshot_tables(&db_path, &EXISTING_EXTENSION_TABLES);
    let mut db = Database::open(&db_path).unwrap();
    assert_eq!(storage_label(db.has_extension_schema()), "extension_schema");
    let alpha = snap(SKILL_ALPHA);
    let alpha_key = key("alpha-review", "1.0.0");
    let compatibility_json = COMPATIBILITY.replace("__INSTALL_DIGEST__", &"a".repeat(64));
    let provenance_json = PROVENANCE.replace("__INSTALL_DIGEST__", &"a".repeat(64));
    assert_eq!(
        storage_label(db.record_extension_compatibility_assessment(
            &ExtensionCompatibilityRequest {
                project_id: ALPHA,
                key: alpha_key,
                definition_json: &compatibility_json,
                actor: "owner",
            },
            &clock,
            &empty,
        )),
        "extension_schema"
    );
    assert_eq!(
        storage_label(db.list_extension_compatibility_assessments(ALPHA, 0, 8)),
        "extension_schema"
    );
    assert_eq!(
        storage_label(db.record_extension_provenance(
            &ExtensionProvenanceRequest {
                project_id: ALPHA,
                key: alpha_key,
                definition_json: &provenance_json,
                actor: "owner",
            },
            &clock,
            &empty,
        )),
        "extension_schema"
    );
    assert_eq!(
        storage_label(db.list_extension_provenance(ALPHA, 0, 8)),
        "extension_schema"
    );
    assert_eq!(
        storage_label(db.record_extension_advisory(
            &ExtensionAdvisoryRequest {
                scope: ExtensionAdvisoryScope::Global,
                definition_json: ADVISORY,
                actor: "owner",
            },
            &clock,
            &empty,
        )),
        "extension_schema"
    );
    assert_eq!(
        storage_label(db.list_extension_advisories(ALPHA, 0, 8)),
        "extension_schema"
    );
    assert_eq!(
        storage_label(db.resolve_extension_trust(ALPHA, &alpha_key)),
        "extension_schema"
    );
    assert_eq!(
        storage_label(db.stage_extension_registry_entry(REGISTRY_ENTRY, "owner", &clock, &empty)),
        "extension_schema"
    );
    assert_eq!(
        storage_label(
            db.list_extension_registry_entries(&ExtensionRegistryFilter {
                after_seq: 0,
                limit: 8,
                extension_id: None,
                extension_type: None,
                trust_class: None,
            })
        ),
        "extension_schema"
    );
    assert_eq!(
        storage_label(db.stage_extension_sdk_descriptor(SDK_DESCRIPTOR, "owner", &clock, &empty)),
        "extension_schema"
    );
    assert_eq!(
        storage_label(db.list_extension_sdk_descriptors(0, 8)),
        "extension_schema"
    );
    assert_eq!(
        storage_label(db.start_extension_dev_session(
            &ExtensionDevSessionRequest {
                project_id: ALPHA,
                session_id: "dev-session-1",
                synthetic_credentials: &[],
                mock_providers: &[],
                actor: "owner",
            },
            &clock,
            &empty,
        )),
        "extension_schema"
    );
    assert_eq!(
        storage_label(db.validate_extension_dev_snapshot(
            &ExtensionDevValidationRequest {
                project_id: ALPHA,
                session_id: "dev-session-1",
                snapshot: &alpha,
                actor: "owner",
            },
            &clock,
            &empty,
        )),
        "extension_schema"
    );
    assert_eq!(
        storage_label(db.export_extension_dev_session(ALPHA, "dev-session-1", &empty)),
        "extension_schema"
    );
    let draft = ExtensionTelemetryDraft {
        project_id: ALPHA,
        task_id: None,
        kind: "catalog",
        outcome: "ok",
        extension_id: None,
        version: None,
        item_count: 0,
        estimated_context_tokens: 0,
        label: "estimated",
        body_collected: false,
        external_requests_issued: 0,
    };
    assert_eq!(
        storage_label(db.record_extension_telemetry(&draft, &clock, &empty)),
        "extension_schema"
    );
    assert_eq!(
        storage_label(db.list_extension_telemetry(ALPHA, 0, 8)),
        "extension_schema"
    );
    assert_eq!(
        storage_label(db.extension_telemetry_summary(ALPHA)),
        "extension_schema"
    );
    assert_eq!(
        storage_label(db.extension_telemetry_status()),
        "extension_schema"
    );
    let applied = db.migrate(&clock).unwrap();
    assert_eq!(applied.len(), 8);
    assert_eq!(
        (applied[0].version, applied[0].name.as_str()),
        (30, "0030_extension_provenance_telemetry")
    );
    assert_eq!(
        (applied[1].version, applied[1].name.as_str()),
        (31, "0031_activity_achievements")
    );
    assert!(db.has_extension_schema().unwrap());
    assert_eq!(db.schema_version().unwrap(), 37);
    assert_eq!(
        before_existing,
        snapshot_tables(&db_path, &EXISTING_EXTENSION_TABLES)
    );
    {
        let conn = Connection::open(&db_path).unwrap();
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
            let count: i64 = conn
                .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| {
                    row.get(0)
                })
                .unwrap();
            assert_eq!(count, 0, "{table}");
        }
    }

    // --- Deletion removes and counts every new project-scoped group.
    let del_dir = tempfile::tempdir().unwrap();
    let (mut orch, clock, delete_db) = open_fresh(del_dir.path(), "delete.sqlite");
    let alpha = snap(SKILL_ALPHA);
    let beta = snap(SKILL_BETA);
    install(&mut orch, &clock, ALPHA, &alpha);
    install(&mut orch, &clock, BETA, &beta);
    review_and_activate(&mut orch, &clock, ALPHA, key("alpha-review", "1.0.0"));
    let alpha_key = key("alpha-review", "1.0.0");
    let digest = alpha_digest(&orch);
    let compatibility_json = COMPATIBILITY.replace("__INSTALL_DIGEST__", &digest);
    let provenance_json = PROVENANCE.replace("__INSTALL_DIGEST__", &digest);
    orch.record_extension_compatibility_assessment(
        &ExtensionCompatibilityRequest {
            project_id: ALPHA,
            key: alpha_key,
            definition_json: &compatibility_json,
            actor: "owner",
        },
        &clock,
        &empty,
    )
    .unwrap();
    orch.record_extension_provenance(
        &ExtensionProvenanceRequest {
            project_id: ALPHA,
            key: alpha_key,
            definition_json: &provenance_json,
            actor: "owner",
        },
        &clock,
        &empty,
    )
    .unwrap();
    orch.record_extension_advisory(
        &ExtensionAdvisoryRequest {
            scope: ExtensionAdvisoryScope::Project(ALPHA),
            definition_json: ADVISORY,
            actor: "owner",
        },
        &clock,
        &empty,
    )
    .unwrap();
    orch.record_extension_advisory(
        &ExtensionAdvisoryRequest {
            scope: ExtensionAdvisoryScope::Global,
            definition_json: REVOCATION,
            actor: "owner",
        },
        &clock,
        &empty,
    )
    .unwrap();
    orch.stage_extension_registry_entry(REGISTRY_ENTRY, "owner", &clock, &empty)
        .unwrap();
    orch.stage_extension_sdk_descriptor(SDK_DESCRIPTOR, "owner", &clock, &empty)
        .unwrap();
    let credentials = vec!["synthetic_api_key".to_string()];
    let providers = vec!["fixture-model".to_string()];
    orch.start_extension_dev_session(
        &ExtensionDevSessionRequest {
            project_id: ALPHA,
            session_id: "dev-session-1",
            synthetic_credentials: &credentials,
            mock_providers: &providers,
            actor: "owner",
        },
        &clock,
        &empty,
    )
    .unwrap();
    orch.validate_extension_dev_snapshot(
        &ExtensionDevValidationRequest {
            project_id: ALPHA,
            session_id: "dev-session-1",
            snapshot: &alpha,
            actor: "owner",
        },
        &clock,
        &empty,
    )
    .unwrap();
    let draft = ExtensionTelemetryDraft {
        project_id: ALPHA,
        task_id: None,
        kind: "catalog",
        outcome: "ok",
        extension_id: None,
        version: None,
        item_count: 1,
        estimated_context_tokens: 10,
        label: "estimated",
        body_collected: false,
        external_requests_issued: 0,
    };
    orch.record_extension_telemetry(&draft, &clock, &empty)
        .unwrap();
    let raw = Connection::open(&delete_db).unwrap();
    for (sql, marker) in [
        (
            "UPDATE extension_advisories SET reason = 'other'",
            "extension_advisories_append_only",
        ),
        (
            "UPDATE extension_dev_validations SET snapshot_digest = ''",
            "extension_dev_validations_append_only",
        ),
        (
            "UPDATE extension_telemetry_events SET item_count = 0",
            "extension_telemetry_events_append_only",
        ),
    ] {
        let error = raw.execute(sql, []).unwrap_err().to_string();
        assert!(error.contains(marker), "{sql}: {error}");
    }
    drop(raw);
    let delete_approval = approved_extension_approval(&project_deletion_approval_binding(ALPHA));
    let deleted = orch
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
    assert_eq!(deleted.removed_installs, 1);
    assert_eq!(deleted.removed_compatibility_assessments, 1);
    assert_eq!(deleted.removed_provenance, 1);
    assert_eq!(deleted.removed_advisories, 1);
    assert_eq!(deleted.removed_dev_sessions, 1);
    assert_eq!(deleted.removed_dev_validations, 1);
    assert_eq!(deleted.removed_telemetry, 1);
    assert!(deleted.removed_audit > 0);
    assert!(orch.list_extension_installs(ALPHA, 16).unwrap().is_empty());
    assert!(
        orch.list_extension_compatibility_assessments(ALPHA, 0, 8)
            .unwrap()
            .is_empty()
    );
    assert!(
        orch.list_extension_provenance(ALPHA, 0, 8)
            .unwrap()
            .is_empty()
    );
    assert!(
        orch.list_extension_dev_sessions(ALPHA, 0, 8)
            .unwrap()
            .is_empty()
    );
    assert!(
        orch.list_extension_telemetry(ALPHA, 0, 8)
            .unwrap()
            .is_empty()
    );
    assert_eq!(orch.list_extension_installs(BETA, 16).unwrap().len(), 1);
    assert_eq!(orch.list_extension_advisories(BETA, 0, 8).unwrap().len(), 1);
    assert_eq!(
        orch.list_extension_registry_entries(&ExtensionRegistryFilter {
            after_seq: 0,
            limit: 8,
            extension_id: None,
            extension_type: None,
            trust_class: None,
        })
        .unwrap()
        .len(),
        1
    );
    assert_eq!(orch.list_extension_sdk_descriptors(0, 8).unwrap().len(), 1);
    let host_audit = orch.list_extension_host_audit(0, 64).unwrap();
    assert!(host_audit.iter().any(|row| row.decision == "registry"));
    assert!(host_audit.iter().any(|row| row.decision == "sdk"));
    let delete_approval = approved_extension_approval(&project_deletion_approval_binding(ALPHA));
    let again = orch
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
    assert_eq!(again.removed_compatibility_assessments, 0);
    assert_eq!(again.removed_provenance, 0);
    assert_eq!(again.removed_telemetry, 0);
}
