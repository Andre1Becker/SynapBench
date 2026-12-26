use std::path::{Path, PathBuf};

use impkeeper_core::clock::FixedClock;
use impkeeper_core::ids::DeterministicRandom;
use impkeeper_core::redaction::{PayloadRedactor, RedactionError, Redactor};
use impkeeper_extensions::{
    EXTENSION_TYPE_ORDER, FileKind, PackageSnapshot, parse_manifest_value, parse_package_snapshot,
};
use rusqlite::Connection;
use serde_json::{Value, json};
use std::sync::OnceLock;

use impkeeper_extensions::approval::{
    ExtensionApprovalBinding, activation_approval_binding, project_deletion_approval_binding,
    review_approval_binding,
};
use impkeeper_orchestrator::{ExtensionAuthority, extension_approval_scope};
use impkeeper_security::approvals::{ApprovalStore, OwnerProof, reject_model_authority};

use impkeeper_orchestrator::{
    ActivationState, Availability, CatalogFilter, CheckpointDraft, EXTENSION_SCHEMA_REASON,
    ExtensionActivationRequest, ExtensionBlockRequest, ExtensionInstallRequest, ExtensionKey,
    ExtensionLockfileRequest, ExtensionMcpRegisterRequest, ExtensionProjectDeletion,
    ExtensionReproduceRequest, ExtensionReviewRequest, ExtensionRollbackRequest,
    ExtensionScopeChange, ExtensionUpdateCheckRequest, ExtensionUpdatePreviewRequest,
    FinishRequest, InstallScope, InstallState, InstallTarget, Orchestrator, OrchestratorError,
    ScopeContext, ScopeKind, ScopeRef,
};
use impkeeper_storage::extensions_hooks::{
    ExtensionAgentTemplateRequest, ExtensionHookDispatchRequest, ExtensionHookRegisterRequest,
};
use impkeeper_storage::extensions_workflows::{
    ExtensionWorkflowDispatchRequest, ExtensionWorkflowFinalizeRequest,
    ExtensionWorkflowNodeFinishRequest, ExtensionWorkflowStartRequest,
    ExtensionWorkflowTemplateRequest, ExtensionWorkflowWaitRequest,
};
use impkeeper_storage::{FinishOutcome, LeaseProof};

const ALPHA: &str = "project-alpha";
const BETA: &str = "project-beta";
const NOW: i64 = 1_800_000_000;
const CANARY: &str = "ALPHA-EXT-CANARY-0001";
const SKILL_ALPHA: &str = include_str!("../../../fixtures/extensions/skill_alpha.json");
const SKILL_BETA: &str = include_str!("../../../fixtures/extensions/skill_beta.json");
const SKILL_GLOBAL: &str = include_str!("../../../fixtures/extensions/skill_global.json");

struct ChangingRedactor;

impl PayloadRedactor for ChangingRedactor {
    fn redact(&self, _value: &Value) -> Result<Value, RedactionError> {
        Ok(Value::String("changed".to_string()))
    }
}

struct FailingRedactor;

impl PayloadRedactor for FailingRedactor {
    fn redact(&self, _value: &Value) -> Result<Value, RedactionError> {
        Err(RedactionError::Failed)
    }
}

fn open_fresh(dir: &Path, name: &str) -> (Orchestrator, FixedClock, PathBuf) {
    let db_path = dir.join(name);
    let clock = FixedClock::new(NOW);
    let mut orch =
        Orchestrator::open(&db_path, &clock, &mut DeterministicRandom::new(11)).expect("open");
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
        Ok(_) => panic!("expected refusal"),
        Err(error) => error.label(),
    }
}

fn snap(text: &str) -> PackageSnapshot {
    parse_package_snapshot(text).expect("fixture snapshot")
}

fn project_key(extension_id: &'static str, version: &'static str) -> ExtensionKey<'static> {
    ExtensionKey {
        scope: InstallScope::Project,
        extension_id,
        version,
    }
}

fn global_key(extension_id: &'static str, version: &'static str) -> ExtensionKey<'static> {
    ExtensionKey {
        scope: InstallScope::Global,
        extension_id,
        version,
    }
}

fn count_query(path: &Path, sql: &str) -> i64 {
    let conn = Connection::open(path).unwrap();
    conn.query_row(sql, [], |row| row.get(0)).unwrap()
}

fn extension_row_counts(path: &Path) -> [i64; 5] {
    let mut counts = [0; 5];
    for (index, table) in [
        "extension_installs",
        "extension_files",
        "extension_reviews",
        "extension_activations",
        "extension_audit",
    ]
    .iter()
    .enumerate()
    {
        counts[index] = count_query(path, &format!("SELECT COUNT(*) FROM {table}"));
    }
    counts
}

/// Row counts of every table that is not an extension table.
fn foreign_table_counts(path: &Path) -> Vec<(String, i64)> {
    let conn = Connection::open(path).unwrap();
    let names: Vec<String> = {
        let mut stmt = conn
            .prepare(
                "SELECT name FROM sqlite_master WHERE type = 'table'
                 AND name NOT LIKE 'extension_%' AND name NOT LIKE 'sqlite_%' ORDER BY name",
            )
            .unwrap();
        stmt.query_map([], |row| row.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap()
    };
    names
        .into_iter()
        .map(|name| {
            let count = conn
                .query_row(&format!("SELECT COUNT(*) FROM \"{name}\""), [], |row| {
                    row.get(0)
                })
                .unwrap();
            (name, count)
        })
        .collect()
}

fn db_contains(path: &Path, needle: &str) -> bool {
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

fn install_project(
    orch: &mut Orchestrator,
    clock: &FixedClock,
    project: &str,
    snapshot: &PackageSnapshot,
) -> impkeeper_orchestrator::ExtensionInstallOutcome {
    orch.install_extension_package(
        &ExtensionInstallRequest {
            target: InstallTarget::Project(project),
            snapshot,
            actor: "owner",
        },
        clock,
        &Redactor::empty(),
    )
    .expect("install")
}

fn install_global(
    orch: &mut Orchestrator,
    clock: &FixedClock,
    snapshot: &PackageSnapshot,
) -> impkeeper_orchestrator::ExtensionInstallOutcome {
    orch.install_extension_package(
        &ExtensionInstallRequest {
            target: InstallTarget::Global,
            snapshot,
            actor: "owner",
        },
        clock,
        &Redactor::empty(),
    )
    .expect("install global")
}

fn review(
    orch: &mut Orchestrator,
    clock: &FixedClock,
    project: &str,
    key: ExtensionKey<'_>,
) -> impkeeper_orchestrator::ExtensionReviewRecord {
    let digest = orch
        .get_extension_install(project, &key)
        .expect("install visible")
        .permission_digest;
    let approval_ref = approved_extension_approval(&review_approval_binding(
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
            approval_ref: &approval_ref,
            actor: "owner",
        },
        &extension_authority(),
        clock,
        &Redactor::empty(),
    )
    .expect("review")
}

fn activate_at(
    orch: &mut Orchestrator,
    clock: &FixedClock,
    project: &str,
    key: ExtensionKey<'_>,
    scope: ScopeRef,
) -> Result<impkeeper_orchestrator::ExtensionActivationRecord, OrchestratorError> {
    let digest = orch
        .get_extension_install(project, &key)
        .map(|record| record.permission_digest)
        .unwrap_or_default();
    let approval_ref = approved_extension_approval(&activation_approval_binding(
        project,
        key.extension_id,
        key.version,
        key.scope.as_str(),
        scope.kind.as_str(),
        &scope.id,
        &digest,
    ));
    orch.activate_extension(
        &ExtensionActivationRequest {
            project_id: project,
            key,
            scope,
            approval_ref: Some(&approval_ref),
            actor: "owner",
        },
        &extension_authority(),
        clock,
        &Redactor::empty(),
    )
}

fn change<'a>(
    project: &'a str,
    key: ExtensionKey<'a>,
    scope: ScopeRef,
) -> ExtensionScopeChange<'a> {
    ExtensionScopeChange {
        project_id: project,
        key,
        scope,
        actor: "owner",
    }
}

fn load(
    orch: &mut Orchestrator,
    clock: &FixedClock,
    context: &ScopeContext,
    key: ExtensionKey<'_>,
) -> Result<impkeeper_orchestrator::ExtensionInstructions, OrchestratorError> {
    orch.load_extension_instructions(context, &key, "agent-runner", clock, &Redactor::empty())
}

fn exposure_ids(orch: &Orchestrator, context: &ScopeContext) -> Vec<String> {
    orch.extension_exposure(context, &CatalogFilter::default())
        .unwrap()
        .items
        .iter()
        .map(|item| item.extension_id.clone())
        .collect()
}

fn catalog_availability(orch: &Orchestrator, context: &ScopeContext, id: &str) -> Availability {
    orch.list_extension_catalog(context, &CatalogFilter::default())
        .unwrap()
        .into_iter()
        .find(|entry| entry.metadata.extension_id == id)
        .expect("catalog entry")
        .availability
}

fn assert_no_rows(path: &Path) {
    assert_eq!(extension_row_counts(path), [0; 5], "partial write");
}

// ---------------------------------------------------------------------------
// Install without execution or grant
// ---------------------------------------------------------------------------

#[test]
fn install_records_disabled_without_execution_grant_or_foreign_state() {
    let dir = tempfile::tempdir().unwrap();
    let (mut orch, clock, db_path) = open_fresh(dir.path(), "install.sqlite");
    let sentinel = dir.path().join("sentinel-must-never-exist");
    // The package's script would write the sentinel if anything ran it.
    let script = format!("#!/bin/sh\ntouch {}\n", sentinel.display());
    let alpha = snap(SKILL_ALPHA);
    let rebuilt = PackageSnapshot::assemble(
        alpha.manifest.clone(),
        &alpha.skill_md,
        &[
            ("scripts/run.sh", FileKind::Script, script.as_bytes()),
            (
                "references/checklist.md",
                FileKind::Reference,
                b"reference\n",
            ),
        ],
    );
    let before = foreign_table_counts(&db_path);

    let outcome = install_project(&mut orch, &clock, ALPHA, &rebuilt);
    assert!(!outcome.already_installed);
    let record = outcome.record;
    assert_eq!(record.state, InstallState::InstalledDisabled);
    assert_eq!(record.install_scope, InstallScope::Project);
    assert_eq!(record.project_id, ALPHA);
    assert_eq!(record.integrity_digest, rebuilt.integrity_digest);
    assert_eq!(record.file_count, 3);
    assert_eq!(record.manifest.permissions.len(), 1);
    assert_eq!(record.manifest.permissions[0].target, "src/**");
    // Review, activation, load and exposure still execute nothing.
    review(
        &mut orch,
        &clock,
        ALPHA,
        project_key("alpha-review", "1.0.0"),
    );
    let context = ScopeContext::project(ALPHA);
    activate_at(
        &mut orch,
        &clock,
        ALPHA,
        project_key("alpha-review", "1.0.0"),
        ScopeRef::project(ALPHA),
    )
    .unwrap();
    let loaded = load(
        &mut orch,
        &clock,
        &context,
        project_key("alpha-review", "1.0.0"),
    )
    .unwrap();
    assert!(loaded.instructions.contains(CANARY));
    assert_eq!(exposure_ids(&orch, &context), ["alpha-review"]);
    assert!(!sentinel.exists(), "package script must never run");

    // Inventory is metadata only.
    let files = orch
        .list_extension_files(ALPHA, &project_key("alpha-review", "1.0.0"))
        .unwrap();
    let paths: Vec<&str> = files.iter().map(|file| file.path.as_str()).collect();
    assert_eq!(
        paths,
        ["SKILL.md", "references/checklist.md", "scripts/run.sh"]
    );
    assert!(
        !db_contains(&db_path, "touch "),
        "script content must not be stored"
    );
    // No other table changed: no task, grant, approval, credential or event.
    assert_eq!(foreign_table_counts(&db_path), before);
    let audit = orch.list_extension_audit(ALPHA, 0, 64).unwrap();
    let decisions: Vec<&str> = audit.iter().map(|row| row.decision.as_str()).collect();
    assert_eq!(decisions, ["install", "review", "activate", "load"]);
    assert!(audit.iter().all(|row| row.reason == "ok"));
}

#[test]
fn source_gate_new_modules_have_no_process_network_or_file_read_surface() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut sources: Vec<PathBuf> = std::fs::read_dir(root.join("impkeeper-extensions/src"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    sources.push(root.join("impkeeper-storage/src/extensions.rs"));
    sources.push(root.join("impkeeper-storage/src/extensions_hooks.rs"));
    sources.push(root.join("impkeeper-storage/src/extensions_workflows.rs"));
    sources.push(root.join("impkeeper-storage/src/extensions_provenance.rs"));
    sources.push(root.join("impkeeper-orchestrator/src/extensions.rs"));
    sources.push(root.join("impkeeper-orchestrator/src/extensions_authority.rs"));
    assert!(sources.len() >= 8);
    let forbidden = [
        "std::process",
        "std::os",
        "process::",
        "Command",
        "std::net",
        "std::fs",
        "File::open",
        "read_to_string",
        "TcpStream",
        "UdpSocket",
        "std::thread",
        "std::env",
        ".spawn(",
        "tokio",
        "reqwest",
        "libc",
    ];
    for source in &sources {
        let text = std::fs::read_to_string(source).unwrap();
        for needle in forbidden {
            assert!(
                !text.contains(needle),
                "{} contains forbidden `{needle}`",
                source.display()
            );
        }
    }
    // The CLI `extension-registry` scenario only assembles in-memory snapshots
    // from compiled-in fixture text; its function body must stay free of the
    // same surface too.
    let cli_source = root.join("impkeeper-cli/src/orchestrator_fixture.rs");
    let cli_text = std::fs::read_to_string(&cli_source).unwrap();
    for function in [
        "extension_registry",
        "extension_lockfile",
        "extension_workflow",
        "extension_provenance",
    ] {
        let marker = format!("fn {function}() ->");
        let start = cli_text
            .find(&marker)
            .unwrap_or_else(|| panic!("{function} scenario exists"));
        let rest = &cli_text[start + 1..];
        let end = rest.find("\nfn ").unwrap_or(rest.len());
        let scenario = &cli_text[start..start + 1 + end];
        assert!(scenario.contains("include_str!(\"../../../fixtures/extensions/"));
        for needle in forbidden {
            assert!(
                !scenario.contains(needle),
                "{function} scenario contains forbidden `{needle}`"
            );
        }
    }
}

#[test]
fn invalid_packages_fail_closed_without_partial_writes() {
    let dir = tempfile::tempdir().unwrap();
    let (mut orch, clock, db_path) = open_fresh(dir.path(), "invalid.sqlite");
    let install = |orch: &mut Orchestrator, snapshot: &PackageSnapshot| {
        label(orch.install_extension_package(
            &ExtensionInstallRequest {
                target: InstallTarget::Project(ALPHA),
                snapshot,
                actor: "owner",
            },
            &clock,
            &Redactor::empty(),
        ))
    };
    let valid = snap(SKILL_ALPHA);

    // Tampered body: SKILL.md text changed after the digest was computed.
    let mut tampered = valid.clone();
    tampered.skill_md = tampered.skill_md.replace("severity", "colour");
    assert_eq!(
        install(&mut orch, &tampered),
        "extension_integrity_mismatch"
    );
    // Tampered inventory entry, manifest or declared digest.
    let mut tampered = valid.clone();
    tampered.files[0].sha256 = "0".repeat(64);
    assert_eq!(
        install(&mut orch, &tampered),
        "extension_integrity_mismatch"
    );
    let mut tampered = valid.clone();
    tampered.manifest.description = "changed".to_string();
    assert_eq!(
        install(&mut orch, &tampered),
        "extension_integrity_mismatch"
    );
    let mut tampered = valid.clone();
    tampered.integrity_digest = "f".repeat(64);
    assert_eq!(
        install(&mut orch, &tampered),
        "extension_integrity_mismatch"
    );
    // Unsafe or duplicate paths.
    for bad in ["../escape.sh", "/abs/run.sh", "a//b", "scripts\\run.sh"] {
        let mut broken = valid.clone();
        broken.files[0].path = bad.to_string();
        assert_eq!(install(&mut orch, &broken), "extension_path", "{bad}");
    }
    let mut duplicate = valid.clone();
    let copy = duplicate.files[0].clone();
    duplicate.files.push(copy);
    assert_eq!(install(&mut orch, &duplicate), "extension_path_duplicate");
    // Oversize body and oversize inventory entry.
    let mut oversize = valid.clone();
    oversize.skill_md = format!("{}{}", oversize.skill_md, "x".repeat(70 * 1024));
    assert_eq!(install(&mut orch, &oversize), "extension_body_size");
    let mut oversize = valid.clone();
    oversize.files[0].size = 5 * 1024 * 1024;
    assert_eq!(install(&mut orch, &oversize), "extension_file_size");
    // Malformed frontmatter (rebuilt so hashes agree).
    for (md, expected) in [
        ("no fences here\n", "extension_frontmatter_missing"),
        (
            "---\nname: alpha-review\ndescription: x\n",
            "extension_frontmatter_unterminated",
        ),
        (
            "---\nname: alpha-review\n---\nbody\n",
            "extension_frontmatter_required",
        ),
        (
            "---\nname: alpha-review\ndescription: x\nrun: rm -rf\n---\nbody\n",
            "extension_frontmatter_key",
        ),
        (
            "---\nname: alpha-review\ndescription: [x]\n---\nbody\n",
            "extension_frontmatter_value",
        ),
        (
            "---\nname: other\ndescription: x\n---\nbody\n",
            "extension_frontmatter_mismatch",
        ),
    ] {
        let rebuilt = PackageSnapshot::assemble(valid.manifest.clone(), md, &[]);
        let mut rebuilt = rebuilt;
        // Keep the manifest's script entry point inventoried.
        rebuilt = PackageSnapshot::assemble(
            rebuilt.manifest.clone(),
            md,
            &[("scripts/run.sh", FileKind::Script, b"x")],
        );
        assert_eq!(install(&mut orch, &rebuilt), expected, "{md:?}");
    }
    // Unknown manifest key and unknown permission kind never reach storage.
    let mut value: Value = serde_json::from_str(SKILL_ALPHA).unwrap();
    value["manifest"]["surprise"] = json!(true);
    assert_eq!(
        parse_package_snapshot(&value.to_string())
            .unwrap_err()
            .label(),
        "extension_manifest_unknown_key"
    );
    let mut value: Value = serde_json::from_str(SKILL_ALPHA).unwrap();
    value["manifest"]["permissions"][0]["kind"] = json!("root_access");
    assert_eq!(
        parse_package_snapshot(&value.to_string())
            .unwrap_err()
            .label(),
        "extension_permission_kind"
    );
    let mut value: Value = serde_json::from_str(SKILL_ALPHA).unwrap();
    value["manifest"]["description"] = json!("x".repeat(600));
    assert_eq!(
        parse_package_snapshot(&value.to_string())
            .unwrap_err()
            .label(),
        "extension_text"
    );
    // Invalid targets and actors.
    assert_eq!(
        label(orch.install_extension_package(
            &ExtensionInstallRequest {
                target: InstallTarget::Project("global"),
                snapshot: &valid,
                actor: "owner",
            },
            &clock,
            &Redactor::empty(),
        )),
        "extension_identity"
    );
    assert_eq!(
        label(orch.install_extension_package(
            &ExtensionInstallRequest {
                target: InstallTarget::Project(ALPHA),
                snapshot: &valid,
                actor: "bad actor",
            },
            &clock,
            &Redactor::empty(),
        )),
        "extension_identity"
    );
    assert_no_rows(&db_path);
}

#[test]
fn all_fifteen_types_install_disabled_and_only_skills_activate() {
    let dir = tempfile::tempdir().unwrap();
    let (mut orch, clock, _db) = open_fresh(dir.path(), "types.sqlite");
    let skill = snap(SKILL_ALPHA);
    for extension_type in EXTENSION_TYPE_ORDER {
        let label_text = extension_type.as_str();
        let id = format!("typed-{}", label_text.replace('_', "-"));
        let snapshot = if label_text == "skill" {
            let mut manifest = skill.manifest.clone();
            manifest.id = id.clone();
            let md = skill
                .skill_md
                .replace("name: alpha-review", &format!("name: {id}"));
            PackageSnapshot::assemble(manifest, &md, &[("scripts/run.sh", FileKind::Script, b"x")])
        } else {
            let (kind, path) = match label_text {
                "hook" => ("hook", "hook.json"),
                "agent_template" => ("template", "agent-template.json"),
                "workflow_template" => ("workflow", "workflow.json"),
                _ => ("module", "module.bin"),
            };
            let mut value = skill.manifest.to_value();
            value["id"] = json!(id);
            value["type"] = json!(label_text);
            value["entry_points"] = json!([{"kind": kind, "path": path}]);
            let manifest = parse_manifest_value(&value).unwrap();
            PackageSnapshot::assemble(manifest, "", &[(path, FileKind::Other, b"bytes")])
        };
        let installed = install_project(&mut orch, &clock, ALPHA, &snapshot).record;
        assert_eq!(installed.extension_type, extension_type);
        assert_eq!(installed.state, InstallState::InstalledDisabled);
        let key = ExtensionKey {
            scope: InstallScope::Project,
            extension_id: &id,
            version: "1.0.0",
        };
        review(&mut orch, &clock, ALPHA, key);
        let result = activate_at(&mut orch, &clock, ALPHA, key, ScopeRef::project(ALPHA));
        if matches!(
            label_text,
            "skill" | "hook" | "agent_template" | "workflow_template"
        ) {
            assert_eq!(result.unwrap().state, ActivationState::Active);
        } else {
            assert_eq!(
                label(result),
                "extension_executable_unsupported",
                "{label_text}"
            );
        }
    }
    let installs = orch.list_extension_installs(ALPHA, 64).unwrap();
    assert_eq!(installs.len(), 15);
    // Only the skill is exposed.
    let exposure = exposure_ids(&orch, &ScopeContext::project(ALPHA));
    assert_eq!(exposure, ["typed-skill"]);
    // Executable-type refusals are audited.
    let refusals = orch
        .list_extension_audit(ALPHA, 0, 256)
        .unwrap()
        .into_iter()
        .filter(|row| row.reason == "extension_executable_unsupported")
        .count();
    assert_eq!(refusals, 11);
}

#[test]
fn reinstall_is_idempotent_and_conflicting_digest_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let (mut orch, clock, db_path) = open_fresh(dir.path(), "reinstall.sqlite");
    let alpha = snap(SKILL_ALPHA);
    let first = install_project(&mut orch, &clock, ALPHA, &alpha);
    assert!(!first.already_installed);
    let before = extension_row_counts(&db_path);
    let again = install_project(&mut orch, &clock, ALPHA, &alpha);
    assert!(again.already_installed);
    assert_eq!(again.record, first.record);
    assert_eq!(extension_row_counts(&db_path), before);

    // Same id and version, different digest: refused and audited.
    let mut changed_md = alpha.skill_md.clone();
    changed_md.push_str("An extra line changes the digest.\n");
    let conflicting = PackageSnapshot::assemble(
        alpha.manifest.clone(),
        &changed_md,
        &[
            ("scripts/run.sh", FileKind::Script, b"x"),
            ("references/checklist.md", FileKind::Reference, b"y"),
        ],
    );
    let error = label(orch.install_extension_package(
        &ExtensionInstallRequest {
            target: InstallTarget::Project(ALPHA),
            snapshot: &conflicting,
            actor: "owner",
        },
        &clock,
        &Redactor::empty(),
    ));
    assert_eq!(error, "extension_integrity_conflict");
    let after = extension_row_counts(&db_path);
    assert_eq!(after[0], before[0]);
    assert_eq!(after[1], before[1]);
    assert_eq!(after[4], before[4] + 1, "only a refusal audit row is added");
    let audit = orch.list_extension_audit(ALPHA, 0, 16).unwrap();
    assert_eq!(audit.last().unwrap().decision, "refusal");
    assert_eq!(audit.last().unwrap().reason, "extension_integrity_conflict");

    // A different version coexists.
    let mut manifest = alpha.manifest.clone();
    manifest.version = impkeeper_orchestrator::SemVer::parse("1.0.1").unwrap();
    let next = PackageSnapshot::assemble(
        manifest,
        &alpha.skill_md.replace("version: 1.0.0", "version: 1.0.1"),
        &[
            ("scripts/run.sh", FileKind::Script, b"x"),
            ("references/checklist.md", FileKind::Reference, b"y"),
        ],
    );
    install_project(&mut orch, &clock, ALPHA, &next);
    assert_eq!(orch.list_extension_installs(ALPHA, 16).unwrap().len(), 2);
}

#[test]
fn review_mismatch_and_activation_gates_fail_closed_with_fixed_labels() {
    let dir = tempfile::tempdir().unwrap();
    let (mut orch, clock, db_path) = open_fresh(dir.path(), "gates.sqlite");
    let alpha = snap(SKILL_ALPHA);
    install_project(&mut orch, &clock, ALPHA, &alpha);
    let key = project_key("alpha-review", "1.0.0");
    let install = orch.get_extension_install(ALPHA, &key).unwrap();

    // Request is inspectable before any review.
    assert_eq!(install.manifest.permissions.len(), 1);
    assert_eq!(install.permission_digest.len(), 64);
    assert!(orch.get_extension_review(ALPHA, &key).unwrap().is_none());

    // Activation without review / approval.
    assert_eq!(
        label(activate_at(
            &mut orch,
            &clock,
            ALPHA,
            key,
            ScopeRef::project(ALPHA)
        )),
        "extension_permission_unreviewed"
    );
    let no_approval = orch.activate_extension(
        &ExtensionActivationRequest {
            project_id: ALPHA,
            key,
            scope: ScopeRef::project(ALPHA),
            approval_ref: None,
            actor: "owner",
        },
        &extension_authority(),
        &clock,
        &Redactor::empty(),
    );
    assert_eq!(label(no_approval), "extension_activation_unauthorized");

    // Review bound to the exact digest.
    let wrong = "0".repeat(64);
    let mismatch = orch.review_extension_permissions(
        &ExtensionReviewRequest {
            project_id: ALPHA,
            key,
            permission_digest: &wrong,
            approval_ref: "approval-1",
            actor: "owner",
        },
        &extension_authority(),
        &clock,
        &Redactor::empty(),
    );
    assert_eq!(label(mismatch), "extension_review_mismatch");
    let bad_ref = orch.review_extension_permissions(
        &ExtensionReviewRequest {
            project_id: ALPHA,
            key,
            permission_digest: &install.permission_digest,
            approval_ref: "bad ref with spaces",
            actor: "owner",
        },
        &extension_authority(),
        &clock,
        &Redactor::empty(),
    );
    assert_eq!(label(bad_ref), "extension_approval_ref");
    assert_eq!(
        label(activate_at(
            &mut orch,
            &clock,
            ALPHA,
            key,
            ScopeRef::project(ALPHA)
        )),
        "extension_permission_unreviewed",
        "a failed review grants nothing"
    );
    let recorded = review(&mut orch, &clock, ALPHA, key);
    assert_eq!(recorded.permission_digest, install.permission_digest);
    // Idempotent review keeps the first record and adds no audit row.
    let audit_before = orch.list_extension_audit(ALPHA, 0, 64).unwrap().len();
    let second_approval = approved_extension_approval(&review_approval_binding(
        ALPHA,
        key.extension_id,
        key.version,
        key.scope.as_str(),
        &install.permission_digest,
    ));
    let second = orch
        .review_extension_permissions(
            &ExtensionReviewRequest {
                project_id: ALPHA,
                key,
                permission_digest: &install.permission_digest,
                approval_ref: &second_approval,
                actor: "someone-else",
            },
            &extension_authority(),
            &clock,
            &Redactor::empty(),
        )
        .unwrap();
    assert_eq!(second, recorded);
    assert_eq!(
        orch.list_extension_audit(ALPHA, 0, 64).unwrap().len(),
        audit_before
    );

    // Invalid scopes and refused target.
    for scope in [
        ScopeRef::global(),
        ScopeRef::project(BETA),
        ScopeRef::new(ScopeKind::Task, "bad task"),
    ] {
        assert_eq!(
            label(activate_at(&mut orch, &clock, ALPHA, key, scope)),
            "extension_scope_invalid"
        );
    }
    // Activation works and is idempotent.
    let active = activate_at(&mut orch, &clock, ALPHA, key, ScopeRef::project(ALPHA)).unwrap();
    assert_eq!(active.state, ActivationState::Active);
    assert!(
        active
            .approval_ref
            .as_deref()
            .is_some_and(|value| value.starts_with("approval-"))
    );
    let audit_before = orch.list_extension_audit(ALPHA, 0, 64).unwrap().len();
    let again = activate_at(&mut orch, &clock, ALPHA, key, ScopeRef::project(ALPHA)).unwrap();
    assert_eq!(again, active);
    assert_eq!(
        orch.list_extension_audit(ALPHA, 0, 64).unwrap().len(),
        audit_before
    );
    // Refusals were audited with fixed labels and no bodies.
    let reasons: Vec<String> = orch
        .list_extension_audit(ALPHA, 0, 64)
        .unwrap()
        .into_iter()
        .filter(|row| row.decision == "refusal")
        .map(|row| row.reason)
        .collect();
    assert_eq!(
        reasons,
        [
            "extension_permission_unreviewed",
            "extension_activation_unauthorized",
            "extension_review_mismatch",
            "extension_permission_unreviewed"
        ]
    );
    assert_eq!(
        count_query(&db_path, "SELECT COUNT(*) FROM extension_reviews"),
        1
    );
    assert_eq!(
        label(orch.get_extension_install(ALPHA, &project_key("missing", "1.0.0"))),
        "extension_not_found"
    );
    assert_eq!(
        label(orch.get_extension_install(ALPHA, &project_key("alpha-review", "1.0"))),
        "extension_identity"
    );
}

// ---------------------------------------------------------------------------
// Scope narrowing, lazy loading and revocation
// ---------------------------------------------------------------------------

fn skill_ready(orch: &mut Orchestrator, clock: &FixedClock, project: &str) -> PackageSnapshot {
    let alpha = snap(SKILL_ALPHA);
    install_project(orch, clock, project, &alpha);
    review(orch, clock, project, project_key("alpha-review", "1.0.0"));
    alpha
}

#[test]
fn scope_narrowing_table_narrower_scopes_cannot_weaken_broader_restrictions() {
    let dir = tempfile::tempdir().unwrap();
    let (mut orch, clock, _db) = open_fresh(dir.path(), "scopes.sqlite");
    skill_ready(&mut orch, &clock, ALPHA);
    let key = project_key("alpha-review", "1.0.0");
    let project_ctx = ScopeContext::project(ALPHA);
    let agent_ctx = ScopeContext::project(ALPHA).with_agent("agent-1");
    let other_agent_ctx = ScopeContext::project(ALPHA).with_agent("agent-2");
    let task_ctx = ScopeContext::project(ALPHA)
        .with_agent("agent-1")
        .with_task("task-1");

    // Nothing active before activation.
    assert!(exposure_ids(&orch, &project_ctx).is_empty());
    assert_eq!(
        catalog_availability(&orch, &project_ctx, "alpha-review"),
        Availability::Inactive
    );

    // Agent-scoped activation applies to that agent only.
    activate_at(
        &mut orch,
        &clock,
        ALPHA,
        key,
        ScopeRef::new(ScopeKind::Agent, "agent-1"),
    )
    .unwrap();
    assert_eq!(exposure_ids(&orch, &agent_ctx), ["alpha-review"]);
    assert_eq!(exposure_ids(&orch, &task_ctx), ["alpha-review"]);
    assert!(exposure_ids(&orch, &project_ctx).is_empty());
    assert!(exposure_ids(&orch, &other_agent_ctx).is_empty());
    assert_eq!(
        label(load(&mut orch, &clock, &other_agent_ctx, key)),
        "extension_not_active"
    );
    assert!(load(&mut orch, &clock, &agent_ctx, key).is_ok());

    // Project activation covers every narrower context.
    activate_at(&mut orch, &clock, ALPHA, key, ScopeRef::project(ALPHA)).unwrap();
    assert_eq!(exposure_ids(&orch, &other_agent_ctx), ["alpha-review"]);

    // A narrower restriction narrows: agent-2 is denied, others stay active.
    orch.revoke_extension(
        &change(ALPHA, key, ScopeRef::new(ScopeKind::Agent, "agent-2")),
        &clock,
        &Redactor::empty(),
    )
    .unwrap();
    assert!(exposure_ids(&orch, &other_agent_ctx).is_empty());
    assert_eq!(
        catalog_availability(&orch, &other_agent_ctx, "alpha-review"),
        Availability::Denied
    );
    assert_eq!(exposure_ids(&orch, &agent_ctx), ["alpha-review"]);
    assert_eq!(exposure_ids(&orch, &project_ctx), ["alpha-review"]);
    // The revoked scope cannot be re-enabled.
    assert_eq!(
        label(activate_at(
            &mut orch,
            &clock,
            ALPHA,
            key,
            ScopeRef::new(ScopeKind::Agent, "agent-2")
        )),
        "extension_scope_restricted"
    );

    // A broader restriction beats every narrower activation.
    orch.revoke_extension(
        &change(ALPHA, key, ScopeRef::project(ALPHA)),
        &clock,
        &Redactor::empty(),
    )
    .unwrap();
    for context in [&project_ctx, &agent_ctx, &task_ctx, &other_agent_ctx] {
        assert!(exposure_ids(&orch, context).is_empty());
        assert_eq!(
            label(load(&mut orch, &clock, context, key)),
            "extension_not_active"
        );
        assert_eq!(
            catalog_availability(&orch, context, "alpha-review"),
            Availability::Denied
        );
    }
    for scope in [
        ScopeRef::new(ScopeKind::Task, "task-1"),
        ScopeRef::new(ScopeKind::Session, "session-1"),
        ScopeRef::new(ScopeKind::Request, "request-1"),
        ScopeRef::new(ScopeKind::Workflow, "workflow-1"),
        ScopeRef::new(ScopeKind::Agent, "agent-3"),
        ScopeRef::project(ALPHA),
    ] {
        assert_eq!(
            label(activate_at(&mut orch, &clock, ALPHA, key, scope)),
            "extension_scope_restricted"
        );
    }
    // Already-active narrower rows stay denied because resolution is deny-wins.
    assert_eq!(
        label(load(&mut orch, &clock, &agent_ctx, key)),
        "extension_not_active"
    );
}

#[test]
fn deactivate_and_revoke_are_idempotent_and_leave_no_residue() {
    let dir = tempfile::tempdir().unwrap();
    let (mut orch, clock, _db) = open_fresh(dir.path(), "residue.sqlite");
    skill_ready(&mut orch, &clock, ALPHA);
    let key = project_key("alpha-review", "1.0.0");
    let context = ScopeContext::project(ALPHA);
    let scope = ScopeRef::project(ALPHA);

    assert_eq!(
        label(orch.deactivate_extension(
            &change(ALPHA, key, scope.clone()),
            &clock,
            &Redactor::empty()
        )),
        "extension_activation_not_found"
    );
    activate_at(&mut orch, &clock, ALPHA, key, scope.clone()).unwrap();
    assert_eq!(exposure_ids(&orch, &context), ["alpha-review"]);
    let deactivated = orch
        .deactivate_extension(
            &change(ALPHA, key, scope.clone()),
            &clock,
            &Redactor::empty(),
        )
        .unwrap();
    assert_eq!(deactivated.state, ActivationState::Deactivated);
    let audit_len = orch.list_extension_audit(ALPHA, 0, 64).unwrap().len();
    let again = orch
        .deactivate_extension(
            &change(ALPHA, key, scope.clone()),
            &clock,
            &Redactor::empty(),
        )
        .unwrap();
    assert_eq!(again, deactivated);
    assert_eq!(
        orch.list_extension_audit(ALPHA, 0, 64).unwrap().len(),
        audit_len
    );
    // No residual availability after deactivation.
    assert!(exposure_ids(&orch, &context).is_empty());
    assert_eq!(
        label(load(&mut orch, &clock, &context, key)),
        "extension_not_active"
    );
    assert_eq!(
        catalog_availability(&orch, &context, "alpha-review"),
        Availability::Inactive
    );
    // Re-activation after deactivation needs a fresh approval and works.
    let reactivated = activate_at(&mut orch, &clock, ALPHA, key, scope.clone()).unwrap();
    assert_eq!(reactivated.state, ActivationState::Active);
    assert!(load(&mut orch, &clock, &context, key).is_ok());

    let revoked = orch
        .revoke_extension(
            &change(ALPHA, key, scope.clone()),
            &clock,
            &Redactor::empty(),
        )
        .unwrap();
    assert_eq!(revoked.state, ActivationState::Revoked);
    let audit_len = orch.list_extension_audit(ALPHA, 0, 64).unwrap().len();
    let again = orch
        .revoke_extension(
            &change(ALPHA, key, scope.clone()),
            &clock,
            &Redactor::empty(),
        )
        .unwrap();
    assert_eq!(again, revoked);
    assert_eq!(
        orch.list_extension_audit(ALPHA, 0, 64).unwrap().len(),
        audit_len
    );
    // Deactivating a revoked scope does not soften the restriction.
    let still = orch
        .deactivate_extension(
            &change(ALPHA, key, scope.clone()),
            &clock,
            &Redactor::empty(),
        )
        .unwrap();
    assert_eq!(still.state, ActivationState::Revoked);
    assert!(exposure_ids(&orch, &context).is_empty());
    assert_eq!(
        label(load(&mut orch, &clock, &context, key)),
        "extension_not_active"
    );
    assert_eq!(
        catalog_availability(&orch, &context, "alpha-review"),
        Availability::Denied
    );
    // Global scope never carries a restriction row in this slice.
    assert_eq!(
        label(orch.revoke_extension(
            &change(ALPHA, key, ScopeRef::global()),
            &clock,
            &Redactor::empty()
        )),
        "extension_scope_invalid"
    );
    // Revocation is per install: another version is a separate install. A second
    // version cannot be active in the same scope at once.
    let alpha = snap(SKILL_ALPHA);
    let mut manifest = alpha.manifest.clone();
    manifest.version = impkeeper_orchestrator::SemVer::parse("1.0.1").unwrap();
    let next = PackageSnapshot::assemble(
        manifest,
        &alpha.skill_md.replace("version: 1.0.0", "version: 1.0.1"),
        &[
            ("scripts/run.sh", FileKind::Script, b"x"),
            ("references/checklist.md", FileKind::Reference, b"y"),
        ],
    );
    let next_key = project_key("alpha-review", "1.0.1");
    let session = ScopeRef::new(ScopeKind::Session, "session-9");
    let (mut orch2, clock2, _db2) = open_fresh(dir.path(), "versions.sqlite");
    install_project(&mut orch2, &clock2, ALPHA, &alpha);
    install_project(&mut orch2, &clock2, ALPHA, &next);
    review(&mut orch2, &clock2, ALPHA, key);
    review(&mut orch2, &clock2, ALPHA, next_key);
    activate_at(&mut orch2, &clock2, ALPHA, key, session.clone()).unwrap();
    assert_eq!(
        label(activate_at(
            &mut orch2,
            &clock2,
            ALPHA,
            next_key,
            session.clone()
        )),
        "extension_version_conflict"
    );
    // The conflict is project-wide, not per scope row: another scope cannot
    // host a second active version of the same id in the same project.
    assert_eq!(
        label(activate_at(
            &mut orch2,
            &clock2,
            ALPHA,
            next_key,
            ScopeRef::new(ScopeKind::Agent, "agent-1")
        )),
        "extension_version_conflict"
    );
    // A deactivated version frees the scope for the other one.
    orch2
        .deactivate_extension(
            &change(ALPHA, key, session.clone()),
            &clock2,
            &Redactor::empty(),
        )
        .unwrap();
    activate_at(&mut orch2, &clock2, ALPHA, next_key, session).unwrap();
}

#[test]
fn lazy_catalog_has_metadata_only_and_instructions_load_only_when_active() {
    let dir = tempfile::tempdir().unwrap();
    let (mut orch, clock, _db) = open_fresh(dir.path(), "lazy.sqlite");
    let alpha = skill_ready(&mut orch, &clock, ALPHA);
    let key = project_key("alpha-review", "1.0.0");
    let context = ScopeContext::project(ALPHA);

    let catalog = orch
        .list_extension_catalog(&context, &CatalogFilter::default())
        .unwrap();
    assert_eq!(catalog.len(), 1);
    let rendered = format!("{catalog:?}");
    assert!(
        !rendered.contains(CANARY),
        "catalog must never carry bodies"
    );
    assert!(!rendered.contains("list findings"));
    assert!(!rendered.contains("scripts/run.sh"));
    assert_eq!(catalog[0].availability, Availability::Inactive);
    assert_eq!(catalog[0].state, InstallState::InstalledDisabled);
    assert!(catalog[0].metadata.estimated_instruction_tokens > 0);
    assert!(catalog[0].metadata.estimated_metadata_tokens > 0);
    assert_eq!(
        catalog[0].metadata.estimated_instruction_tokens,
        impkeeper_extensions::estimate_tokens(alpha.skill_md.len())
    );

    // Not loadable before activation; the refusal is audited without a body.
    assert_eq!(
        label(load(&mut orch, &clock, &context, key)),
        "extension_not_active"
    );
    activate_at(&mut orch, &clock, ALPHA, key, ScopeRef::project(ALPHA)).unwrap();

    // Filters: language, phase, role and explicit names.
    let by = |filter: CatalogFilter| {
        orch.list_extension_catalog(&context, &filter)
            .unwrap()
            .len()
    };
    assert_eq!(
        by(CatalogFilter {
            language: Some("rust".into()),
            phase: Some("review".into()),
            ..CatalogFilter::default()
        }),
        1
    );
    assert_eq!(
        by(CatalogFilter {
            language: Some("python".into()),
            ..CatalogFilter::default()
        }),
        0
    );
    assert_eq!(
        by(CatalogFilter {
            requested_names: vec!["alpha-review".into()],
            language: Some("python".into()),
            ..CatalogFilter::default()
        }),
        1
    );
    assert_eq!(
        by(CatalogFilter {
            only_active: true,
            ..CatalogFilter::default()
        }),
        1
    );
    assert_eq!(
        by(CatalogFilter {
            extension_type: Some(impkeeper_orchestrator::ExtensionType::Tool),
            ..CatalogFilter::default()
        }),
        0
    );
    assert_eq!(
        label(orch.list_extension_catalog(
            &context,
            &CatalogFilter {
                language: Some("bad lang".into()),
                ..CatalogFilter::default()
            }
        )),
        "extension_filter"
    );

    // Exposure lists only the active, relevant skill with tool names.
    let exposure = orch
        .extension_exposure(
            &context,
            &CatalogFilter {
                language: Some("rust".into()),
                ..CatalogFilter::default()
            },
        )
        .unwrap();
    assert_eq!(exposure.items.len(), 1);
    assert_eq!(exposure.items[0].tool_names, ["diff-reader"]);
    assert_eq!(
        exposure.total_estimated_tokens,
        exposure.items[0].estimated_tokens
    );
    assert!(
        orch.extension_exposure(
            &context,
            &CatalogFilter {
                language: Some("python".into()),
                ..CatalogFilter::default()
            }
        )
        .unwrap()
        .items
        .is_empty()
    );

    // The loaded body is the markdown after the frontmatter fence.
    let loaded = load(&mut orch, &clock, &context, key).unwrap();
    assert!(loaded.instructions.starts_with("# Alpha review"));
    assert!(!loaded.instructions.contains("description:"));
    assert_eq!(
        loaded.estimated_tokens,
        impkeeper_extensions::estimate_tokens(loaded.instructions.len())
    );
    // Audit records the load and the refusal without any body text.
    let audit = orch.list_extension_audit(ALPHA, 0, 64).unwrap();
    let rendered = format!("{audit:?}");
    assert!(!rendered.contains(CANARY));
    assert!(!rendered.contains("# Alpha review"));
    assert!(audit.iter().any(|row| row.decision == "load"));
    assert!(
        audit
            .iter()
            .any(|row| row.decision == "refusal" && row.reason == "extension_not_active")
    );
}

#[test]
fn global_install_is_never_active_in_a_project_until_that_project_activates() {
    let dir = tempfile::tempdir().unwrap();
    let (mut orch, clock, _db) = open_fresh(dir.path(), "global.sqlite");
    let global = snap(SKILL_GLOBAL);
    let installed = install_global(&mut orch, &clock, &global).record;
    assert_eq!(installed.install_scope, InstallScope::Global);
    assert_eq!(installed.project_id, "");
    let key = global_key("global-style", "1.0.0");
    let alpha_ctx = ScopeContext::project(ALPHA);
    let beta_ctx = ScopeContext::project(BETA);

    // Visible as metadata, active nowhere.
    for context in [&alpha_ctx, &beta_ctx] {
        assert_eq!(
            catalog_availability(&orch, context, "global-style"),
            Availability::Inactive
        );
        assert!(exposure_ids(&orch, context).is_empty());
        assert_eq!(
            label(load(&mut orch, &clock, context, key)),
            "extension_not_active"
        );
    }
    // Activation needs this project's own review.
    assert_eq!(
        label(activate_at(
            &mut orch,
            &clock,
            ALPHA,
            key,
            ScopeRef::project(ALPHA)
        )),
        "extension_permission_unreviewed"
    );
    review(&mut orch, &clock, ALPHA, key);
    assert_eq!(
        label(activate_at(
            &mut orch,
            &clock,
            BETA,
            key,
            ScopeRef::project(BETA)
        )),
        "extension_permission_unreviewed",
        "alpha's review is not beta's review"
    );
    activate_at(&mut orch, &clock, ALPHA, key, ScopeRef::project(ALPHA)).unwrap();
    assert_eq!(exposure_ids(&orch, &alpha_ctx), ["global-style"]);
    assert!(exposure_ids(&orch, &beta_ctx).is_empty());
    assert!(load(&mut orch, &clock, &alpha_ctx, key).is_ok());
    assert_eq!(
        label(load(&mut orch, &clock, &beta_ctx, key)),
        "extension_not_active"
    );
    // A project that activates it later gets it; revoking in alpha is local.
    review(&mut orch, &clock, BETA, key);
    activate_at(&mut orch, &clock, BETA, key, ScopeRef::project(BETA)).unwrap();
    orch.revoke_extension(
        &change(ALPHA, key, ScopeRef::project(ALPHA)),
        &clock,
        &Redactor::empty(),
    )
    .unwrap();
    assert!(exposure_ids(&orch, &alpha_ctx).is_empty());
    assert_eq!(exposure_ids(&orch, &beta_ctx), ["global-style"]);
    // A global key cannot address a project install and vice versa.
    install_project(&mut orch, &clock, ALPHA, &snap(SKILL_ALPHA));
    assert_eq!(
        label(orch.get_extension_install(
            ALPHA,
            &ExtensionKey {
                scope: InstallScope::Global,
                extension_id: "alpha-review",
                version: "1.0.0"
            }
        )),
        "extension_not_found"
    );
    // Host-level audit holds the global install decision.
    let host = orch.list_extension_host_audit(0, 16).unwrap();
    assert_eq!(host.len(), 1);
    assert_eq!(host[0].decision, "install");
    assert_eq!(host[0].install_scope, InstallScope::Global);
}

// ---------------------------------------------------------------------------
// Project isolation
// ---------------------------------------------------------------------------

#[test]
fn project_alpha_skill_is_invisible_to_project_beta_everywhere() {
    let dir = tempfile::tempdir().unwrap();
    let (mut orch, clock, db_path) = open_fresh(dir.path(), "isolation.sqlite");
    skill_ready(&mut orch, &clock, ALPHA);
    let alpha_key = project_key("alpha-review", "1.0.0");
    activate_at(
        &mut orch,
        &clock,
        ALPHA,
        alpha_key,
        ScopeRef::project(ALPHA),
    )
    .unwrap();
    load(&mut orch, &clock, &ScopeContext::project(ALPHA), alpha_key).unwrap();
    // Beta has its own, different skill.
    install_project(&mut orch, &clock, BETA, &snap(SKILL_BETA));

    let beta_ctx = ScopeContext::project(BETA);
    let mut seen = String::new();
    seen.push_str(&format!(
        "{:?}",
        orch.list_extension_catalog(&beta_ctx, &CatalogFilter::default())
    ));
    seen.push_str(&format!(
        "{:?}",
        orch.extension_exposure(&beta_ctx, &CatalogFilter::default())
    ));
    seen.push_str(&format!("{:?}", orch.list_extension_installs(BETA, 64)));
    seen.push_str(&format!("{:?}", orch.list_extension_activations(BETA, 64)));
    seen.push_str(&format!("{:?}", orch.list_extension_audit(BETA, 0, 64)));
    seen.push_str(&format!("{:?}", orch.list_extension_host_audit(0, 64)));
    assert!(!seen.contains(CANARY));
    assert!(!seen.contains("alpha-review"));
    assert!(!seen.contains(ALPHA));
    assert!(seen.contains("beta-planner"));

    // Every addressed call on alpha's identity from beta is "not found".
    let attempts: Vec<&'static str> = vec![
        label(orch.get_extension_install(BETA, &alpha_key)),
        label(orch.list_extension_files(BETA, &alpha_key)),
        label(orch.get_extension_review(BETA, &alpha_key)),
        label(load(&mut orch, &clock, &beta_ctx, alpha_key)),
        label(activate_at(
            &mut orch,
            &clock,
            BETA,
            alpha_key,
            ScopeRef::project(BETA),
        )),
        label(orch.deactivate_extension(
            &change(BETA, alpha_key, ScopeRef::project(BETA)),
            &clock,
            &Redactor::empty(),
        )),
        label(orch.revoke_extension(
            &change(BETA, alpha_key, ScopeRef::project(BETA)),
            &clock,
            &Redactor::empty(),
        )),
        label(orch.review_extension_permissions(
            &ExtensionReviewRequest {
                project_id: BETA,
                key: alpha_key,
                permission_digest: &"0".repeat(64),
                approval_ref: "approval-x",
                actor: "owner",
            },
            &extension_authority(),
            &clock,
            &Redactor::empty(),
        )),
    ];
    assert!(attempts.iter().all(|label| *label == "extension_not_found"));

    // Alpha's state is untouched by beta's attempts.
    let alpha_ctx = ScopeContext::project(ALPHA);
    assert_eq!(exposure_ids(&orch, &alpha_ctx), ["alpha-review"]);
    assert_eq!(
        orch.list_extension_activations(ALPHA, 64).unwrap()[0].state,
        ActivationState::Active
    );
    let alpha_audit = orch.list_extension_audit(ALPHA, 0, 64).unwrap();
    assert!(alpha_audit.iter().all(|row| row.project_id == ALPHA));
    assert!(!format!("{alpha_audit:?}").contains("beta-planner"));

    // A database holding only beta's data never contains alpha's canary.
    let (mut only_beta, clock_b, beta_path) = open_fresh(dir.path(), "only-beta.sqlite");
    install_project(&mut only_beta, &clock_b, BETA, &snap(SKILL_BETA));
    assert!(!db_contains(&beta_path, CANARY));
    assert!(
        db_contains(&db_path, CANARY),
        "canary is stored for alpha only"
    );
    // In the shared database every row owned by beta is free of alpha's canary.
    let raw = Connection::open(&db_path).unwrap();
    let beta_rows_with_canary: i64 = raw
        .query_row(
            "SELECT
               (SELECT count(*) FROM extension_installs WHERE project_id = ?1
                  AND (manifest_json LIKE '%' || ?2 || '%'
                    OR instruction_body LIKE '%' || ?2 || '%'
                    OR extension_id LIKE '%' || ?2 || '%'))
             + (SELECT count(*) FROM extension_reviews WHERE project_id = ?1
                  AND approval_ref LIKE '%' || ?2 || '%')
             + (SELECT count(*) FROM extension_activations WHERE project_id = ?1
                  AND (scope_id LIKE '%' || ?2 || '%'
                    OR approval_ref LIKE '%' || ?2 || '%'))
             + (SELECT count(*) FROM extension_audit WHERE project_id = ?1
                  AND (extension_id LIKE '%' || ?2 || '%'
                    OR scope_id LIKE '%' || ?2 || '%'
                    OR reason LIKE '%' || ?2 || '%'))",
            [BETA, CANARY],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(beta_rows_with_canary, 0);
    let beta_installs = orch.list_extension_installs(BETA, 64).unwrap();
    assert!(!format!("{beta_installs:?}").contains(CANARY));
}

#[test]
fn delete_project_extensions_removes_only_that_projects_rows() {
    let dir = tempfile::tempdir().unwrap();
    let (mut orch, clock, db_path) = open_fresh(dir.path(), "delete.sqlite");
    // Global install reviewed and activated by both projects.
    install_global(&mut orch, &clock, &snap(SKILL_GLOBAL));
    let global = global_key("global-style", "1.0.0");
    for project in [ALPHA, BETA] {
        review(&mut orch, &clock, project, global);
        activate_at(
            &mut orch,
            &clock,
            project,
            global,
            ScopeRef::project(project),
        )
        .unwrap();
    }
    skill_ready(&mut orch, &clock, ALPHA);
    activate_at(
        &mut orch,
        &clock,
        ALPHA,
        project_key("alpha-review", "1.0.0"),
        ScopeRef::project(ALPHA),
    )
    .unwrap();
    install_project(&mut orch, &clock, BETA, &snap(SKILL_BETA));
    let beta_before = (
        orch.list_extension_installs(BETA, 64).unwrap(),
        orch.list_extension_activations(BETA, 64).unwrap(),
        orch.list_extension_audit(BETA, 0, 64).unwrap(),
    );

    // Authorization is required.
    assert_eq!(
        label(orch.delete_project_extensions(
            &ExtensionProjectDeletion {
                project_id: ALPHA,
                actor: "owner",
                approval_ref: None
            },
            &extension_authority(),
            &clock,
            &Redactor::empty()
        )),
        "extension_delete_authorization_required"
    );
    assert_eq!(
        count_query(&db_path, "SELECT COUNT(*) FROM extension_installs"),
        3
    );

    let delete_approval = approved_extension_approval(&project_deletion_approval_binding(ALPHA));
    let outcome = orch
        .delete_project_extensions(
            &ExtensionProjectDeletion {
                project_id: ALPHA,
                actor: "owner",
                approval_ref: Some(&delete_approval),
            },
            &extension_authority(),
            &clock,
            &Redactor::empty(),
        )
        .unwrap();
    assert_eq!(outcome.removed_installs, 1);
    assert_eq!(outcome.removed_files, 3);
    assert_eq!(outcome.removed_reviews, 2);
    assert_eq!(outcome.removed_activations, 2);
    assert_eq!(outcome.removed_lock_revisions, 0);
    assert_eq!(outcome.removed_blocks, 0);
    assert_eq!(outcome.removed_notifications, 0);
    assert_eq!(outcome.removed_audit, 5);
    // Alpha has nothing left; the global install and beta are unchanged.
    assert!(orch.list_extension_audit(ALPHA, 0, 64).unwrap().is_empty());
    assert!(
        orch.list_extension_activations(ALPHA, 64)
            .unwrap()
            .is_empty()
    );
    let alpha_installs = orch.list_extension_installs(ALPHA, 64).unwrap();
    assert_eq!(alpha_installs.len(), 1, "only the global install remains");
    assert_eq!(alpha_installs[0].install_scope, InstallScope::Global);
    assert_eq!(
        catalog_availability(&orch, &ScopeContext::project(ALPHA), "global-style"),
        Availability::Inactive
    );
    let beta_after = (
        orch.list_extension_installs(BETA, 64).unwrap(),
        orch.list_extension_activations(BETA, 64).unwrap(),
        orch.list_extension_audit(BETA, 0, 64).unwrap(),
    );
    assert_eq!(beta_before, beta_after);
    assert_eq!(
        exposure_ids(&orch, &ScopeContext::project(BETA)),
        ["global-style"]
    );
    assert_eq!(orch.list_extension_host_audit(0, 16).unwrap().len(), 1);
    assert_eq!(
        count_query(
            &db_path,
            "SELECT COUNT(*) FROM extension_files WHERE install_seq IN (SELECT install_seq FROM extension_installs WHERE project_id = 'project-alpha')"
        ),
        0
    );
}

#[test]
fn core_flows_are_unchanged_with_empty_extension_tables() {
    let dir = tempfile::tempdir().unwrap();
    let (mut orch, clock, db_path) = open_fresh(dir.path(), "core.sqlite");
    assert_no_rows(&db_path);
    let context = ScopeContext::project(ALPHA);
    assert!(exposure_ids(&orch, &context).is_empty());
    assert_eq!(
        orch.extension_exposure(&context, &CatalogFilter::default())
            .unwrap()
            .total_estimated_tokens,
        0
    );
    assert!(
        orch.list_extension_catalog(&context, &CatalogFilter::default())
            .unwrap()
            .is_empty()
    );
    let redactor = Redactor::empty();
    orch.database_mut()
        .create_task(ALPHA, "core-task", &clock, &redactor)
        .unwrap();
    orch.checkpoint(
        ALPHA,
        "core-task",
        &CheckpointDraft::minimal(1, "core goal", "next step"),
        &clock,
        &redactor,
    )
    .unwrap();
    let claimed = orch
        .claim_next(ALPHA, "worker", 30, &clock, &redactor)
        .unwrap()
        .expect("claimed");
    let finished = orch
        .finish(
            &FinishRequest {
                project_id: ALPHA,
                task_id: "core-task",
                expected_version: claimed.task.version,
                proof: LeaseProof {
                    owner: "worker",
                    lease_epoch: claimed.lease.lease_epoch,
                },
                outcome: FinishOutcome::Completed,
            },
            &clock,
            &redactor,
        )
        .unwrap();
    assert_eq!(finished.status, impkeeper_core::task::TaskStatus::Completed);
    // The extension tables stayed empty and the exposure stayed empty.
    assert_no_rows(&db_path);
    assert!(exposure_ids(&orch, &context).is_empty());
}

// ---------------------------------------------------------------------------
// Redaction, constraints, audit, rollback and limits
// ---------------------------------------------------------------------------

fn install_with(
    orch: &mut Orchestrator,
    clock: &FixedClock,
    redactor: &dyn PayloadRedactor,
    snapshot: &PackageSnapshot,
) -> Result<impkeeper_orchestrator::ExtensionInstallOutcome, OrchestratorError> {
    orch.install_extension_package(
        &ExtensionInstallRequest {
            target: InstallTarget::Project(ALPHA),
            snapshot,
            actor: "owner",
        },
        clock,
        redactor,
    )
}

#[test]
fn redaction_is_fail_closed_on_identity_fields_and_redacts_free_text() {
    let dir = tempfile::tempdir().unwrap();
    let alpha = snap(SKILL_ALPHA);

    // A secret that matches an identity or token field refuses the write.
    for (name, secret) in [
        ("id", "alpha-review"),
        ("project", "project-alpha"),
        ("actor", "owner"),
        ("permission target", "src/**"),
        ("file path", "references/checklist.md"),
        ("version", "1.0.0"),
    ] {
        let (mut orch, clock, db_path) = open_fresh(dir.path(), &format!("id-{name}.sqlite"));
        let redactor = Redactor::new([secret]).unwrap();
        assert_eq!(
            label(install_with(&mut orch, &clock, &redactor, &alpha)),
            "extension_redaction",
            "{name}"
        );
        assert_no_rows(&db_path);
        // The extension tables are empty, and the raw scan additionally proves
        // nothing reached the file or WAL unless the secret already occurs in
        // the untouched schema text of an empty database.
        let (_, _, empty_path) = open_fresh(dir.path(), &format!("empty-{name}.sqlite"));
        if !db_contains(&empty_path, secret) {
            assert!(
                !db_contains(&db_path, secret),
                "{name}: secret {secret} was written to the database"
            );
        }
    }

    // A secret that only matches free text is redacted at rest; the integrity
    // digest still binds the submitted snapshot.
    let (mut orch, clock, db_path) = open_fresh(dir.path(), "free-text.sqlite");
    let redactor = Redactor::new([CANARY, "alpha checklist"]).unwrap();
    let outcome = install_with(&mut orch, &clock, &redactor, &alpha).unwrap();
    assert_eq!(outcome.record.integrity_digest, alpha.integrity_digest);
    assert!(outcome.record.manifest.description.contains("[REDACTED]"));
    assert!(
        !outcome
            .record
            .manifest
            .description
            .contains("alpha checklist")
    );
    let key = project_key("alpha-review", "1.0.0");
    review(&mut orch, &clock, ALPHA, key);
    activate_at(&mut orch, &clock, ALPHA, key, ScopeRef::project(ALPHA)).unwrap();
    let loaded = load(&mut orch, &clock, &ScopeContext::project(ALPHA), key).unwrap();
    assert!(loaded.instructions.contains("[REDACTED]"));
    assert!(!loaded.instructions.contains(CANARY));
    assert!(!db_contains(&db_path, CANARY));
    assert!(!db_contains(&db_path, "alpha checklist"));
    // Idempotent re-install keeps working with the redacting redactor.
    assert!(
        install_with(&mut orch, &clock, &redactor, &alpha)
            .unwrap()
            .already_installed
    );

    // Token fields on the other APIs fail closed too.
    let (mut orch, clock, db_path) = open_fresh(dir.path(), "token-fields.sqlite");
    install_project(&mut orch, &clock, ALPHA, &alpha);
    let digest = orch
        .get_extension_install(ALPHA, &key)
        .unwrap()
        .permission_digest;
    let approval_secret = Redactor::new(["approval-review-1"]).unwrap();
    assert_eq!(
        label(orch.review_extension_permissions(
            &ExtensionReviewRequest {
                project_id: ALPHA,
                key,
                permission_digest: &digest,
                approval_ref: "approval-review-1",
                actor: "owner",
            },
            &extension_authority(),
            &clock,
            &approval_secret,
        )),
        "extension_redaction"
    );
    assert_eq!(
        count_query(&db_path, "SELECT COUNT(*) FROM extension_reviews"),
        0
    );

    // Changing and failing redactors fail every mutating API closed.
    review(&mut orch, &clock, ALPHA, key);
    activate_at(&mut orch, &clock, ALPHA, key, ScopeRef::project(ALPHA)).unwrap();
    let counts = extension_row_counts(&db_path);
    for redactor in [&ChangingRedactor as &dyn PayloadRedactor, &FailingRedactor] {
        assert_eq!(
            label(install_with(&mut orch, &clock, redactor, &snap(SKILL_BETA))),
            "extension_redaction"
        );
        assert_eq!(
            label(orch.review_extension_permissions(
                &ExtensionReviewRequest {
                    project_id: ALPHA,
                    key,
                    permission_digest: &digest,
                    approval_ref: "approval-1",
                    actor: "owner",
                },
                &extension_authority(),
                &clock,
                redactor,
            )),
            "extension_redaction"
        );
        assert_eq!(
            label(orch.activate_extension(
                &ExtensionActivationRequest {
                    project_id: ALPHA,
                    key,
                    scope: ScopeRef::new(ScopeKind::Task, "task-1"),
                    approval_ref: Some("approval-1"),
                    actor: "owner",
                },
                &extension_authority(),
                &clock,
                redactor,
            )),
            "extension_redaction"
        );
        assert_eq!(
            label(orch.deactivate_extension(
                &change(ALPHA, key, ScopeRef::project(ALPHA)),
                &clock,
                redactor
            )),
            "extension_redaction"
        );
        assert_eq!(
            label(orch.revoke_extension(
                &change(ALPHA, key, ScopeRef::project(ALPHA)),
                &clock,
                redactor
            )),
            "extension_redaction"
        );
        assert_eq!(
            label(orch.load_extension_instructions(
                &ScopeContext::project(ALPHA),
                &key,
                "agent-runner",
                &clock,
                redactor
            )),
            "extension_redaction"
        );
        assert_eq!(
            label(orch.delete_project_extensions(
                &ExtensionProjectDeletion {
                    project_id: ALPHA,
                    actor: "owner",
                    approval_ref: Some("approval-delete-1"),
                },
                &extension_authority(),
                &clock,
                redactor
            )),
            "extension_redaction"
        );
    }
    assert_eq!(extension_row_counts(&db_path), counts);
    assert_eq!(
        orch.list_extension_activations(ALPHA, 8).unwrap()[0].state,
        ActivationState::Active
    );
}

#[test]
fn audit_is_append_only_and_constraints_reject_invalid_rows() {
    let dir = tempfile::tempdir().unwrap();
    let (mut orch, clock, db_path) = open_fresh(dir.path(), "audit.sqlite");
    install_project(&mut orch, &clock, ALPHA, &snap(SKILL_ALPHA));
    let raw = Connection::open(&db_path).unwrap();
    let error = raw
        .execute("UPDATE extension_audit SET reason = 'tampered'", [])
        .unwrap_err()
        .to_string();
    assert!(error.contains("extension_audit_append_only"), "{error}");
    let error = raw
        .execute(
            "UPDATE extension_audit SET actor = 'x' WHERE audit_seq = 1",
            [],
        )
        .unwrap_err()
        .to_string();
    assert!(error.contains("extension_audit_append_only"), "{error}");
    assert_eq!(
        orch.list_extension_audit(ALPHA, 0, 8).unwrap()[0].reason,
        "ok"
    );
    // Table constraints.
    let digest = "a".repeat(64);
    let insert_install = |scope: &str, project: &str, state: &str, kind: &str, origin: &str| {
        raw.execute(
            "INSERT INTO extension_installs
                (install_scope, project_id, extension_id, version, extension_type, integrity_digest,
                 permission_digest, origin_kind, state, manifest_json, instruction_body, file_count,
                 installed_by, installed_at)
             VALUES (?1, ?2, 'x', '1.0.0', ?3, ?4, ?4, ?5, ?6, '{}', '', 0, 'owner', 1)",
            rusqlite::params![scope, project, kind, digest, origin, state],
        )
    };
    assert!(
        insert_install(
            "global",
            "project-alpha",
            "installed_disabled",
            "skill",
            "manual"
        )
        .is_err()
    );
    assert!(insert_install("project", "", "installed_disabled", "skill", "manual").is_err());
    assert!(insert_install("project", "p", "enabled", "skill", "manual").is_err());
    assert!(insert_install("project", "p", "installed_disabled", "gadget", "manual").is_err());
    assert!(insert_install("project", "p", "installed_disabled", "skill", "registry").is_err());
    assert!(insert_install("project", "p", "disabled", "theme", "archive").is_ok());
    assert!(
        insert_install("project", "p", "disabled", "theme", "archive").is_err(),
        "unique identity"
    );
    let seq: i64 = raw
        .query_row(
            "SELECT install_seq FROM extension_installs WHERE project_id = 'p'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    let activation = |scope_kind: &str, scope_id: &str, state: &str, approval: Option<&str>| {
        raw.execute(
            "INSERT INTO extension_activations
                (project_id, install_seq, scope_kind, scope_id, state, approval_ref, updated_by, created_at, updated_at)
             VALUES ('p', ?1, ?2, ?3, ?4, ?5, 'owner', 1, 1)",
            rusqlite::params![seq, scope_kind, scope_id, state, approval],
        )
    };
    assert!(activation("global", "global", "revoked", None).is_err());
    assert!(activation("project", "other", "revoked", None).is_err());
    assert!(activation("agent", "a", "active", None).is_err());
    assert!(activation("agent", "a", "pending", Some("x")).is_err());
    assert!(activation("agent", "a", "revoked", None).is_ok());
    assert!(
        raw.execute(
            "INSERT INTO extension_reviews VALUES ('p', 999, ?1, 'a', 'o', 1)",
            rusqlite::params![digest]
        )
        .is_err(),
        "foreign key to installs"
    );
    assert!(
        raw.execute(
            "INSERT INTO extension_audit (project_id, install_scope, extension_id, version, decision, reason, scope_kind, scope_id, actor, created_at)
             VALUES ('p', 'project', 'x', '1.0.0', 'execute', 'ok', '', '', 'o', 1)",
            []
        )
        .is_err()
    );
    for table in [
        "extension_installs",
        "extension_files",
        "extension_reviews",
        "extension_activations",
        "extension_audit",
    ] {
        let strict: i64 = raw
            .query_row(
                "SELECT strict FROM pragma_table_list(?1)",
                rusqlite::params![table],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(strict, 1, "{table} must be STRICT");
    }
}

#[test]
fn late_failure_rolls_back_every_state_changing_api_without_partial_rows() {
    let dir = tempfile::tempdir().unwrap();
    let (mut orch, clock, db_path) = open_fresh(dir.path(), "rollback.sqlite");
    let alpha = snap(SKILL_ALPHA);
    let key = project_key("alpha-review", "1.0.0");
    let raw = Connection::open(&db_path).unwrap();
    let add_trigger = |event: &str| {
        raw.execute_batch(&format!(
            "CREATE TRIGGER extension_forced_failure BEFORE {event} ON extension_audit
             BEGIN SELECT RAISE(ABORT, 'forced_audit_failure'); END;"
        ))
        .unwrap();
    };
    let drop_trigger = || {
        raw.execute_batch("DROP TRIGGER extension_forced_failure;")
            .unwrap();
    };

    // Install writes install and file rows before the audit row fails.
    add_trigger("INSERT");
    assert!(install_with(&mut orch, &clock, &Redactor::empty(), &alpha).is_err());
    assert_no_rows(&db_path);
    drop_trigger();
    install_project(&mut orch, &clock, ALPHA, &alpha);
    let digest = orch
        .get_extension_install(ALPHA, &key)
        .unwrap()
        .permission_digest;

    // Review row is rolled back when its audit row fails.
    let trigger_approval = approved_extension_approval(&review_approval_binding(
        ALPHA,
        key.extension_id,
        key.version,
        key.scope.as_str(),
        &digest,
    ));
    add_trigger("INSERT");
    assert!(
        orch.review_extension_permissions(
            &ExtensionReviewRequest {
                project_id: ALPHA,
                key,
                permission_digest: &digest,
                approval_ref: &trigger_approval,
                actor: "owner",
            },
            &extension_authority(),
            &clock,
            &Redactor::empty(),
        )
        .is_err()
    );
    assert_eq!(
        count_query(&db_path, "SELECT COUNT(*) FROM extension_reviews"),
        0
    );
    // A failing refusal audit still refuses and writes nothing.
    assert!(activate_at(&mut orch, &clock, ALPHA, key, ScopeRef::project(ALPHA)).is_err());
    drop_trigger();
    let installed_audit = count_query(&db_path, "SELECT COUNT(*) FROM extension_audit");
    assert_eq!(
        installed_audit, 1,
        "only the original install audit row survives"
    );
    review(&mut orch, &clock, ALPHA, key);

    // Activation row is rolled back.
    add_trigger("INSERT");
    assert!(activate_at(&mut orch, &clock, ALPHA, key, ScopeRef::project(ALPHA)).is_err());
    assert_eq!(
        count_query(&db_path, "SELECT COUNT(*) FROM extension_activations"),
        0
    );
    // Revocation of a never-activated scope is rolled back too.
    assert!(
        orch.revoke_extension(
            &change(ALPHA, key, ScopeRef::project(ALPHA)),
            &clock,
            &Redactor::empty()
        )
        .is_err()
    );
    assert_eq!(
        count_query(&db_path, "SELECT COUNT(*) FROM extension_activations"),
        0
    );
    drop_trigger();
    activate_at(&mut orch, &clock, ALPHA, key, ScopeRef::project(ALPHA)).unwrap();

    // Deactivation and revocation keep the active row when the audit fails.
    add_trigger("INSERT");
    assert!(
        orch.deactivate_extension(
            &change(ALPHA, key, ScopeRef::project(ALPHA)),
            &clock,
            &Redactor::empty()
        )
        .is_err()
    );
    assert!(
        orch.revoke_extension(
            &change(ALPHA, key, ScopeRef::project(ALPHA)),
            &clock,
            &Redactor::empty()
        )
        .is_err()
    );
    assert_eq!(
        count_query(
            &db_path,
            "SELECT COUNT(*) FROM extension_activations WHERE state = 'active'"
        ),
        1
    );
    // A load whose audit fails returns no body.
    assert!(load(&mut orch, &clock, &ScopeContext::project(ALPHA), key).is_err());
    drop_trigger();
    let audit_rows = count_query(&db_path, "SELECT COUNT(*) FROM extension_audit");

    // Project deletion deletes audit rows last: everything earlier rolls back.
    add_trigger("DELETE");
    let before = extension_row_counts(&db_path);
    let trigger_delete_approval =
        approved_extension_approval(&project_deletion_approval_binding(ALPHA));
    assert!(
        orch.delete_project_extensions(
            &ExtensionProjectDeletion {
                project_id: ALPHA,
                actor: "owner",
                approval_ref: Some(&trigger_delete_approval),
            },
            &extension_authority(),
            &clock,
            &Redactor::empty(),
        )
        .is_err()
    );
    assert_eq!(extension_row_counts(&db_path), before);
    assert_eq!(before[4], audit_rows);
    drop_trigger();
    assert_eq!(
        orch.delete_project_extensions(
            &ExtensionProjectDeletion {
                project_id: ALPHA,
                actor: "owner",
                approval_ref: Some(&trigger_delete_approval),
            },
            &extension_authority(),
            &clock,
            &Redactor::empty(),
        )
        .unwrap()
        .removed_installs,
        1
    );
    assert_no_rows(&db_path);
}

#[test]
fn bounded_listings_and_identity_validation_use_fixed_labels() {
    let dir = tempfile::tempdir().unwrap();
    let (mut orch, clock, _db) = open_fresh(dir.path(), "limits.sqlite");
    skill_ready(&mut orch, &clock, ALPHA);
    for limit in [0, 257, u32::MAX] {
        assert_eq!(
            label(orch.list_extension_installs(ALPHA, limit)),
            "extension_limit"
        );
        assert_eq!(
            label(orch.list_extension_activations(ALPHA, limit)),
            "extension_limit"
        );
        assert_eq!(
            label(orch.list_extension_audit(ALPHA, 0, limit)),
            "extension_limit"
        );
        assert_eq!(
            label(orch.list_extension_host_audit(0, limit)),
            "extension_limit"
        );
    }
    assert_eq!(
        label(orch.list_extension_audit(ALPHA, -1, 8)),
        "extension_limit"
    );
    assert_eq!(orch.list_extension_installs(ALPHA, 256).unwrap().len(), 1);
    assert_eq!(orch.list_extension_installs(ALPHA, 1).unwrap().len(), 1);
    // Audit paging by cursor.
    let first = orch.list_extension_audit(ALPHA, 0, 1).unwrap();
    assert_eq!(first.len(), 1);
    let rest = orch
        .list_extension_audit(ALPHA, first[0].audit_seq, 8)
        .unwrap();
    assert_eq!(rest.len(), 1);
    assert!(
        orch.list_extension_audit(ALPHA, rest[0].audit_seq, 8)
            .unwrap()
            .is_empty()
    );
    for bad in ["", "bad project", "global", &"p".repeat(65)] {
        assert_eq!(
            label(orch.list_extension_installs(bad, 8)),
            "extension_identity",
            "{bad:?}"
        );
        assert_eq!(
            label(
                orch.list_extension_catalog(&ScopeContext::project(bad), &CatalogFilter::default())
            ),
            "extension_scope_invalid",
            "{bad:?}"
        );
    }
    assert_eq!(
        label(orch.extension_exposure(
            &ScopeContext::project(ALPHA).with_task("bad task"),
            &CatalogFilter::default()
        )),
        "extension_scope_invalid"
    );
    for key in [
        ExtensionKey {
            scope: InstallScope::Project,
            extension_id: "Alpha",
            version: "1.0.0",
        },
        ExtensionKey {
            scope: InstallScope::Project,
            extension_id: "alpha-review",
            version: "1.0",
        },
        ExtensionKey {
            scope: InstallScope::Project,
            extension_id: "alpha-review",
            version: "01.0.0",
        },
        ExtensionKey {
            scope: InstallScope::Project,
            extension_id: "",
            version: "1.0.0",
        },
    ] {
        assert_eq!(
            label(orch.get_extension_install(ALPHA, &key)),
            "extension_identity"
        );
    }
    assert_eq!(impkeeper_core::EXTENSION_CONTRACT_VERSION, 6);
    assert_eq!(impkeeper_core::DB_SCHEMA_VERSION, 37);
    assert_eq!(impkeeper_core::ORCHESTRATOR_CONTRACT_VERSION, 41);
    assert_eq!(
        impkeeper_extensions::SUPPORTED_EXTENSION_CONTRACT_VERSION,
        impkeeper_core::EXTENSION_CONTRACT_VERSION
    );
}

// ---------------------------------------------------------------------------
// Schema gate and upgrade from schema 25
// ---------------------------------------------------------------------------

fn dump_table(conn: &Connection, table: &str) -> Vec<String> {
    let mut stmt = conn.prepare(&format!("SELECT * FROM \"{table}\"")).unwrap();
    let columns = stmt.column_count();
    let mut rows = stmt.query([]).unwrap();
    let mut out = Vec::new();
    while let Some(row) = rows.next().unwrap() {
        let cells: Vec<String> = (0..columns)
            .map(|index| match row.get_ref(index).unwrap() {
                rusqlite::types::ValueRef::Text(bytes) => {
                    format!("text:{}", String::from_utf8_lossy(bytes))
                }
                other => format!("{other:?}"),
            })
            .collect();
        out.push(cells.join("|"));
    }
    out.sort();
    out
}

fn legacy_tables(conn: &Connection) -> Vec<String> {
    let mut stmt = conn
        .prepare(
            "SELECT name FROM sqlite_master WHERE type = 'table'
             AND name NOT LIKE 'extension_%' AND name NOT LIKE 'sqlite_%'
             AND name NOT IN ('app_events', 'achievement_unlocks', 'achievement_notice_state',
                              'task_goal_contracts', 'checkpoint_attempts', 'progress_reports',
                              'drift_findings', 'stagnation_stops', 'approvals',
                              'telemetry_retention_policies', 'resource_leases',
                              'task_impact_ledger', 'task_impact_actions')
             ORDER BY name",
        )
        .unwrap();
    stmt.query_map([], |row| row.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}

fn seed_legacy_db(dir: &Path, name: &str) -> PathBuf {
    let (mut orch, clock, db_path) = open_fresh(dir, name);
    let redactor = Redactor::empty();
    orch.database_mut()
        .create_task(ALPHA, "legacy-task", &clock, &redactor)
        .unwrap();
    orch.checkpoint(
        ALPHA,
        "legacy-task",
        &CheckpointDraft::minimal(1, "legacy goal", "legacy step"),
        &clock,
        &redactor,
    )
    .unwrap();
    // Drop the extension tables and the 0026 migration row: a schema-25 database.
    drop(orch);
    let raw = Connection::open(&db_path).unwrap();
    raw.execute_batch(
        "DROP TRIGGER extension_telemetry_events_no_update;
         DROP TABLE extension_telemetry_events;
         DROP TRIGGER extension_dev_validations_no_update;
         DROP TABLE extension_dev_validations;
         DROP TABLE extension_dev_sessions;
         DROP TABLE extension_sdk_descriptors;
         DROP TABLE extension_registry_entries;
         DROP TRIGGER extension_advisories_no_update;
         DROP TABLE extension_advisories;
         DROP TABLE extension_provenance;
         DROP TABLE extension_compatibility_assessments;
         DROP TABLE extension_workflow_node_attempts;
         DROP TABLE extension_workflow_nodes;
         DROP TABLE extension_workflow_runs;
         DROP TABLE extension_workflow_templates;
         DROP TABLE extension_agent_templates;
         DROP TABLE extension_hook_invocations;
         DROP TABLE extension_hooks;
         DROP TABLE extension_mcp_calls;
         DROP TABLE extension_mcp_health_checks;
         DROP TABLE extension_mcp_servers;
         DROP TABLE extension_worker_runs;
         DROP TABLE extension_cache_files;
         DROP TABLE extension_cache_entries;
         DROP TABLE extension_update_notifications;
         DROP TABLE extension_version_blocks;
         DROP TRIGGER extension_lock_revisions_no_update;
         DROP TABLE extension_lock_revisions;
         DROP TABLE extension_files;
         DROP TABLE extension_reviews;
         DROP TABLE extension_activations;
         DROP TABLE extension_audit;
         DROP TABLE extension_installs;
         DROP TABLE achievement_notice_state;
         DROP TABLE achievement_unlocks;
         DROP TABLE app_events;
         DROP TABLE stagnation_stops;
         DROP TABLE drift_findings;
         DROP TABLE progress_reports;
         DROP TABLE checkpoint_attempts;
         DROP TABLE task_goal_contracts;
         DROP TABLE approvals;
         DROP TABLE telemetry_retention_policies;
         DROP TABLE resource_leases;
         DROP TABLE task_impact_ledger;
         DROP TABLE task_impact_actions;
         DELETE FROM sqlite_sequence WHERE name LIKE 'extension_%';
         ALTER TABLE quota_snapshots DROP COLUMN window_label;
         DELETE FROM schema_migrations WHERE version IN (26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37);",
    )
    .unwrap();
    db_path
}

fn schema_calls(orch: &mut Orchestrator, clock: &FixedClock) -> Vec<&'static str> {
    let redactor = Redactor::empty();
    let alpha = snap(SKILL_ALPHA);
    let key = project_key("alpha-review", "1.0.0");
    let context = ScopeContext::project(ALPHA);
    vec![
        label(orch.install_extension_package(
            &ExtensionInstallRequest {
                target: InstallTarget::Project(ALPHA),
                snapshot: &alpha,
                actor: "owner",
            },
            clock,
            &redactor,
        )),
        label(orch.get_extension_install(ALPHA, &key)),
        label(orch.list_extension_installs(ALPHA, 8)),
        label(orch.list_extension_files(ALPHA, &key)),
        label(orch.review_extension_permissions(
            &ExtensionReviewRequest {
                project_id: ALPHA,
                key,
                permission_digest: &"0".repeat(64),
                approval_ref: "approval-1",
                actor: "owner",
            },
            &extension_authority(),
            clock,
            &redactor,
        )),
        label(orch.get_extension_review(ALPHA, &key)),
        label(activate_at(
            orch,
            clock,
            ALPHA,
            key,
            ScopeRef::project(ALPHA),
        )),
        label(orch.deactivate_extension(
            &change(ALPHA, key, ScopeRef::project(ALPHA)),
            clock,
            &redactor,
        )),
        label(orch.revoke_extension(
            &change(ALPHA, key, ScopeRef::project(ALPHA)),
            clock,
            &redactor,
        )),
        label(orch.list_extension_activations(ALPHA, 8)),
        label(orch.list_extension_catalog(&context, &CatalogFilter::default())),
        label(orch.extension_exposure(&context, &CatalogFilter::default())),
        label(orch.load_extension_instructions(&context, &key, "agent-runner", clock, &redactor)),
        label(orch.list_extension_audit(ALPHA, 0, 8)),
        label(orch.list_extension_host_audit(0, 8)),
        label(orch.cache_extension_package(&alpha, "owner", clock, &redactor)),
        label(orch.get_extension_cache_entry("alpha-review", "1.0.0", &"0".repeat(64))),
        label(orch.list_extension_cache_entries(8)),
        label(orch.write_extension_lockfile(
            &ExtensionLockfileRequest {
                project_id: ALPHA,
                lockfile_json: "{}",
                approval_ref: Some("approval-1"),
                actor: "owner",
            },
            &extension_authority(),
            clock,
            &redactor,
        )),
        label(orch.get_extension_lockfile(ALPHA)),
        label(orch.list_extension_lock_revisions(ALPHA, 8)),
        label(orch.reproduce_extension_lockfile(
            &ExtensionReproduceRequest {
                project_id: ALPHA,
                actor: "owner",
            },
            clock,
            &redactor,
        )),
        label(orch.block_extension_version(
            &ExtensionBlockRequest {
                target: InstallTarget::Project(ALPHA),
                extension_id: "alpha-review",
                version: "1.0.0",
                integrity_digest: None,
                reason: "security",
                actor: "owner",
            },
            clock,
            &redactor,
        )),
        label(orch.list_extension_blocks(ALPHA, 8)),
        label(orch.preview_extension_update(
            &ExtensionUpdatePreviewRequest {
                project_id: ALPHA,
                key,
                candidate: &alpha,
            },
            &redactor,
        )),
        label(orch.check_extension_updates(
            &ExtensionUpdateCheckRequest {
                project_id: ALPHA,
                candidates: std::slice::from_ref(&alpha),
                actor: "owner",
            },
            clock,
            &redactor,
        )),
        label(orch.list_extension_update_notifications(ALPHA, 8)),
        label(orch.rollback_extension_lockfile(
            &ExtensionRollbackRequest {
                project_id: ALPHA,
                to_revision: 1,
                approval_ref: "approval-1",
                actor: "owner",
            },
            &extension_authority(),
            clock,
            &redactor,
        )),
        label(orch.delete_project_extensions(
            &ExtensionProjectDeletion {
                project_id: ALPHA,
                actor: "owner",
                approval_ref: Some("approval-delete-1"),
            },
            &extension_authority(),
            clock,
            &redactor,
        )),
        label(orch.get_extension_worker_run(ALPHA, 1)),
        label(orch.list_extension_worker_runs(ALPHA, 8)),
        label(orch.register_extension_mcp_server(
            &ExtensionMcpRegisterRequest {
                project_id: ALPHA,
                key,
                actor: "owner",
                approval_ref: "approval-1",
                transport_kind: "stdio",
                transport_ref: "fixture-mcp",
                timeout_seconds: 5,
            },
            &extension_authority(),
            clock,
            &redactor,
        )),
        label(orch.get_extension_mcp_server(ALPHA, "alpha-review")),
        label(orch.list_extension_mcp_servers(ALPHA, 8)),
        label(orch.disconnect_extension_mcp_server(
            ALPHA,
            "alpha-review",
            "owner",
            clock,
            &redactor,
        )),
        label(orch.list_extension_mcp_health_checks(ALPHA, "alpha-review", 8)),
        label(orch.list_extension_mcp_calls(ALPHA, "alpha-review", 8)),
        label(orch.register_extension_hook(
            &ExtensionHookRegisterRequest {
                project_id: ALPHA,
                key,
                actor: "owner",
                definition_json: "{}",
            },
            clock,
            &redactor,
        )),
        label(orch.get_extension_hook(ALPHA, "alpha-review")),
        label(orch.list_extension_hooks(ALPHA, 8)),
        label(orch.dispatch_extension_hook_event(
            &ExtensionHookDispatchRequest {
                project_id: ALPHA,
                actor: "owner",
                event_kind: "tool",
                event_ref: "event-ref-1",
                origin: "host",
                idempotency_key: "idem-1",
                tool_name: Some("alpha-review"),
                task_id: None,
            },
            clock,
            &redactor,
        )),
        label(orch.dry_run_extension_hook_event(
            &ExtensionHookDispatchRequest {
                project_id: ALPHA,
                actor: "owner",
                event_kind: "tool",
                event_ref: "event-ref-1",
                origin: "host",
                idempotency_key: "idem-1",
                tool_name: Some("alpha-review"),
                task_id: None,
            },
            &redactor,
        )),
        label(orch.list_extension_hook_invocations(ALPHA, 8)),
        label(orch.register_extension_agent_template(
            &ExtensionAgentTemplateRequest {
                project_id: ALPHA,
                key,
                actor: "owner",
                definition_json: "{}",
            },
            clock,
            &redactor,
        )),
        label(orch.get_extension_agent_template(ALPHA, "alpha-review")),
        label(orch.list_extension_agent_templates(ALPHA, 8)),
        label(orch.instantiate_extension_agent_template(ALPHA, "alpha-review", "owner", &redactor)),
        label(orch.register_extension_workflow_template(
            &ExtensionWorkflowTemplateRequest {
                project_id: ALPHA,
                key,
                actor: "owner",
                definition_json: "{}",
            },
            clock,
            &redactor,
        )),
        label(orch.get_extension_workflow_template(ALPHA, "alpha-review")),
        label(orch.list_extension_workflow_templates(ALPHA, 8)),
        label(orch.start_extension_workflow(
            &ExtensionWorkflowStartRequest {
                project_id: ALPHA,
                key,
                run_key: "run-1",
                parameters_json: "{}",
                actor: "owner",
            },
            clock,
            &redactor,
        )),
        label(orch.get_extension_workflow_run(ALPHA, 1)),
        label(orch.list_extension_workflow_runs(ALPHA, 8)),
        label(orch.list_extension_workflow_node_attempts(ALPHA, 1, 8)),
        label(orch.dispatch_extension_workflow_node(
            &ExtensionWorkflowDispatchRequest {
                project_id: ALPHA,
                actor: "owner",
                run_seq: 1,
                node_id: "a",
                owner: "worker",
                lease_epoch: 1,
                expected_task_version: 1,
                approval_cleared: false,
            },
            None,
            clock,
            &redactor,
        )),
        label(orch.finish_extension_workflow_node(
            &ExtensionWorkflowNodeFinishRequest {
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
            },
            clock,
            &redactor,
        )),
        match orch.database_mut().mark_extension_workflow_waiting(
            &ExtensionWorkflowWaitRequest {
                project_id: ALPHA,
                actor: "owner",
                run_seq: 1,
                node_id: "a",
                reason: "approval_required",
            },
            clock,
            &redactor,
        ) {
            Err(impkeeper_storage::StorageError::Extension(reason)) => reason,
            other => panic!("expected schema refusal, got {other:?}"),
        },
        label(orch.cancel_extension_workflow(
            &ExtensionWorkflowFinalizeRequest {
                project_id: ALPHA,
                actor: "owner",
                run_seq: 1,
            },
            clock,
            &redactor,
        )),
        label(orch.finish_extension_workflow(
            &ExtensionWorkflowFinalizeRequest {
                project_id: ALPHA,
                actor: "owner",
                run_seq: 1,
            },
            None,
            clock,
            &redactor,
        )),
        label(orch.record_extension_compatibility_assessment(
            &impkeeper_storage::ExtensionCompatibilityRequest {
                project_id: ALPHA,
                key,
                definition_json: "{}",
                actor: "owner",
            },
            clock,
            &redactor,
        )),
        label(orch.get_extension_compatibility_assessment(ALPHA, &key, "hermes", "2026.12")),
        label(orch.list_extension_compatibility_assessments(ALPHA, 0, 8)),
        label(orch.record_extension_provenance(
            &impkeeper_storage::ExtensionProvenanceRequest {
                project_id: ALPHA,
                key,
                definition_json: "{}",
                actor: "owner",
            },
            clock,
            &redactor,
        )),
        label(orch.get_extension_provenance(ALPHA, &key)),
        label(orch.list_extension_provenance(ALPHA, 0, 8)),
        label(orch.record_extension_advisory(
            &impkeeper_storage::ExtensionAdvisoryRequest {
                scope: impkeeper_storage::ExtensionAdvisoryScope::Project(ALPHA),
                definition_json: "{}",
                actor: "owner",
            },
            clock,
            &redactor,
        )),
        label(orch.list_extension_advisories(ALPHA, 0, 8)),
        label(orch.resolve_extension_trust(ALPHA, &key)),
        label(orch.stage_extension_registry_entry("{}", "owner", clock, &redactor)),
        label(orch.get_extension_registry_entry("fixture-registry", "alpha-review", "1.0.0")),
        label(
            orch.list_extension_registry_entries(&impkeeper_storage::ExtensionRegistryFilter {
                after_seq: 0,
                limit: 8,
                extension_id: None,
                extension_type: None,
                trust_class: None,
            }),
        ),
        label(orch.stage_extension_sdk_descriptor("{}", "owner", clock, &redactor)),
        label(orch.get_extension_sdk_descriptor("protocol", "2026-12-extension-v1")),
        label(orch.list_extension_sdk_descriptors(0, 8)),
        label(orch.start_extension_dev_session(
            &impkeeper_storage::ExtensionDevSessionRequest {
                project_id: ALPHA,
                session_id: "dev-session-1",
                synthetic_credentials: &[],
                mock_providers: &[],
                actor: "owner",
            },
            clock,
            &redactor,
        )),
        label(orch.stop_extension_dev_session(ALPHA, "dev-session-1", "owner", clock, &redactor)),
        label(orch.get_extension_dev_session(ALPHA, "dev-session-1")),
        label(orch.list_extension_dev_sessions(ALPHA, 0, 8)),
        label(orch.validate_extension_dev_snapshot(
            &impkeeper_storage::ExtensionDevValidationRequest {
                project_id: ALPHA,
                session_id: "dev-session-1",
                snapshot: &alpha,
                actor: "owner",
            },
            clock,
            &redactor,
        )),
        label(orch.export_extension_dev_session(ALPHA, "dev-session-1", &redactor)),
        label(orch.record_extension_telemetry(
            &impkeeper_orchestrator::ExtensionTelemetryDraft {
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
            },
            clock,
            &redactor,
        )),
        label(orch.list_extension_telemetry(ALPHA, 0, 8)),
        label(orch.extension_telemetry_summary(ALPHA)),
        label(orch.prune_extension_telemetry(
            &impkeeper_storage::ExtensionTelemetryPruneRequest {
                project_id: ALPHA,
                before_unix_seconds: NOW,
                actor: "owner",
            },
            clock,
            &redactor,
        )),
        label(orch.extension_telemetry_status()),
    ]
}

fn assert_all_schema_refusals(path: &Path, clock: &FixedClock) {
    let mut orch = Orchestrator::from_database(impkeeper_storage::Database::open(path).unwrap());
    let probe = orch.has_extension_schema();
    assert_eq!(
        match probe {
            Err(impkeeper_orchestrator::OrchestratorError::Storage(
                impkeeper_storage::StorageError::Extension(reason),
            )) => reason,
            other => panic!("expected schema refusal, got {other:?}"),
        },
        EXTENSION_SCHEMA_REASON
    );
    let labels = schema_calls(&mut orch, clock);
    assert_eq!(labels.len(), 85);
    assert!(
        labels.iter().all(|label| *label == EXTENSION_SCHEMA_REASON),
        "{labels:?}"
    );
}

#[test]
fn schema_25_gate_upgrade_preserves_every_legacy_row_and_enables_the_registry() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = seed_legacy_db(dir.path(), "legacy25.sqlite");
    let clock = FixedClock::new(NOW);
    let mut orch =
        Orchestrator::from_database(impkeeper_storage::Database::open(&db_path).unwrap());
    assert_eq!(orch.database().schema_version().unwrap(), 25);
    // Missing tables on schema 25: every API fails closed, the probe says false.
    assert!(!orch.database().has_extension_schema().unwrap());
    let labels = schema_calls(&mut orch, &clock);
    assert_eq!(labels.len(), 85);
    assert!(
        labels.iter().all(|label| *label == EXTENSION_SCHEMA_REASON),
        "{labels:?}"
    );
    // Legacy core flows keep working on schema 25.
    assert_eq!(orch.database().list_tasks(ALPHA).unwrap().len(), 1);

    let before: Vec<(String, Vec<String>)> = {
        let raw = Connection::open(&db_path).unwrap();
        legacy_tables(&raw)
            .into_iter()
            .map(|table| {
                let rows = dump_table(&raw, &table);
                (table, rows)
            })
            .collect()
    };
    let applied = orch.database_mut().migrate(&clock).unwrap();
    assert_eq!(applied.len(), 12);
    assert_eq!(applied[0].version, 26);
    assert_eq!(applied[0].name, "0026_extensions");
    assert_eq!(applied[1].version, 27);
    assert_eq!(applied[1].name, "0027_extension_lockfile");
    assert_eq!(applied[2].version, 28);
    assert_eq!(applied[2].name, "0028_extension_workers");
    assert_eq!(applied[3].version, 29);
    assert_eq!(applied[3].name, "0029_extension_hooks_workflows");
    assert_eq!(applied[4].version, 30);
    assert_eq!(applied[4].name, "0030_extension_provenance_telemetry");
    assert_eq!(applied[5].version, 31);
    assert_eq!(applied[5].name, "0031_activity_achievements");
    assert_eq!(applied[6].version, 32);
    assert_eq!(applied[6].name, "0032_drift_stagnation");
    assert_eq!(applied[7].version, 33);
    assert_eq!(applied[7].name, "0033_approval_store");
    assert_eq!(applied[8].version, 34);
    assert_eq!(applied[8].name, "0034_plan_quota_window_label");
    assert_eq!(applied[9].version, 35);
    assert_eq!(applied[9].name, "0035_telemetry_retention");
    assert_eq!(applied[10].version, 36);
    assert_eq!(applied[10].name, "0036_resource_leases");
    assert_eq!(applied[11].version, 37);
    assert_eq!(applied[11].name, "0037_task_impact_budget");
    assert_eq!(orch.database().schema_version().unwrap(), 37);
    assert!(orch.database().has_extension_schema().unwrap());
    let after: Vec<(String, Vec<String>)> = {
        let raw = Connection::open(&db_path).unwrap();
        legacy_tables(&raw)
            .into_iter()
            .map(|table| {
                let rows = dump_table(&raw, &table);
                (table, rows)
            })
            .collect()
    };
    // schema_migrations gained exactly the 0026 through 0037 rows; every other table is identical.
    for ((table, rows_before), (_, rows_after)) in before.iter().zip(after.iter()) {
        if table == "schema_migrations" {
            assert_eq!(rows_after.len(), rows_before.len() + 12);
            assert!(rows_after.iter().any(|row| row.contains("0026_extensions")));
            assert!(
                rows_after
                    .iter()
                    .any(|row| row.contains("0027_extension_lockfile"))
            );
            assert!(
                rows_after
                    .iter()
                    .any(|row| row.contains("0028_extension_workers"))
            );
            assert!(
                rows_after
                    .iter()
                    .any(|row| row.contains("0029_extension_hooks_workflows"))
            );
            assert!(
                rows_after
                    .iter()
                    .any(|row| row.contains("0030_extension_provenance_telemetry"))
            );
            assert!(
                rows_after
                    .iter()
                    .any(|row| row.contains("0031_activity_achievements"))
            );
            assert!(
                rows_after
                    .iter()
                    .any(|row| row.contains("0032_drift_stagnation"))
            );
            assert!(
                rows_after
                    .iter()
                    .any(|row| row.contains("0033_approval_store"))
            );
            assert!(
                rows_after
                    .iter()
                    .any(|row| row.contains("0034_plan_quota_window_label"))
            );
            assert!(
                rows_after
                    .iter()
                    .any(|row| row.contains("0035_telemetry_retention"))
            );
            assert!(
                rows_after
                    .iter()
                    .any(|row| row.contains("0036_resource_leases"))
            );
            assert!(
                rows_after
                    .iter()
                    .any(|row| row.contains("0037_task_impact_budget"))
            );
        } else {
            assert_eq!(rows_before, rows_after, "{table} changed during upgrade");
        }
    }
    assert_no_rows(&db_path);
    {
        let raw = Connection::open(&db_path).unwrap();
        for table in [
            "app_events",
            "achievement_unlocks",
            "achievement_notice_state",
            "approvals",
            "telemetry_retention_policies",
            "resource_leases",
            "task_impact_ledger",
            "task_impact_actions",
        ] {
            let count: i64 = raw
                .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| {
                    row.get(0)
                })
                .unwrap();
            assert_eq!(count, 0, "{table} backfilled during upgrade");
        }
    }
    // The registry works after the upgrade.
    install_project(&mut orch, &clock, ALPHA, &snap(SKILL_ALPHA));
    assert_eq!(orch.list_extension_installs(ALPHA, 8).unwrap().len(), 1);
    // Migration list ends at 0037.
    let last = impkeeper_storage::MIGRATIONS.last().unwrap();
    assert_eq!((last.version, last.name), (37, "0037_task_impact_budget"));
}

#[test]
fn partial_drifted_and_trigger_less_schemas_fail_closed_for_every_api() {
    let dir = tempfile::tempdir().unwrap();
    let clock = FixedClock::new(NOW);
    let drops = [
        ("extension_files", "DROP TABLE extension_files;"),
        ("extension_reviews", "DROP TABLE extension_reviews;"),
        ("extension_activations", "DROP TABLE extension_activations;"),
        ("extension_audit", "DROP TABLE extension_audit;"),
        ("extension_cache_files", "DROP TABLE extension_cache_files;"),
        (
            "extension_cache_entries",
            "DROP TABLE extension_cache_entries;",
        ),
        (
            "extension_update_notifications",
            "DROP TABLE extension_update_notifications;",
        ),
        (
            "extension_version_blocks",
            "DROP TABLE extension_version_blocks;",
        ),
        (
            "extension_lock_revisions",
            "DROP TRIGGER extension_lock_revisions_no_update; DROP TABLE extension_lock_revisions;",
        ),
        ("extension_worker_runs", "DROP TABLE extension_worker_runs;"),
        ("extension_mcp_servers", "DROP TABLE extension_mcp_servers;"),
        (
            "extension_mcp_health_checks",
            "DROP TABLE extension_mcp_health_checks;",
        ),
        ("extension_mcp_calls", "DROP TABLE extension_mcp_calls;"),
        ("extension_hooks", "DROP TABLE extension_hooks;"),
        (
            "extension_hook_invocations",
            "DROP TRIGGER extension_hook_invocations_no_update; DROP TABLE extension_hook_invocations;",
        ),
        (
            "extension_agent_templates",
            "DROP TABLE extension_agent_templates;",
        ),
        (
            "extension_workflow_templates",
            "DROP TABLE extension_workflow_templates;",
        ),
        (
            "extension_workflow_runs",
            "DROP TABLE extension_workflow_runs;",
        ),
        (
            "extension_workflow_nodes",
            "DROP TABLE extension_workflow_nodes;",
        ),
        (
            "extension_workflow_node_attempts",
            "DROP TRIGGER extension_workflow_node_attempts_no_update; DROP TABLE extension_workflow_node_attempts;",
        ),
        (
            "extension_compatibility_assessments",
            "DROP TABLE extension_compatibility_assessments;",
        ),
        ("extension_provenance", "DROP TABLE extension_provenance;"),
        (
            "extension_advisories",
            "DROP TRIGGER extension_advisories_no_update; DROP TABLE extension_advisories;",
        ),
        (
            "extension_registry_entries",
            "DROP TABLE extension_registry_entries;",
        ),
        (
            "extension_sdk_descriptors",
            "DROP TABLE extension_sdk_descriptors;",
        ),
        (
            "extension_dev_sessions",
            "DROP TABLE extension_dev_sessions;",
        ),
        (
            "extension_dev_validations",
            "DROP TRIGGER extension_dev_validations_no_update; DROP TABLE extension_dev_validations;",
        ),
        (
            "extension_telemetry_events",
            "DROP TRIGGER extension_telemetry_events_no_update; DROP TABLE extension_telemetry_events;",
        ),
    ];
    for (table, sql) in drops {
        let (orch, _clock, db_path) = open_fresh(dir.path(), &format!("partial-{table}.sqlite"));
        drop(orch);
        Connection::open(&db_path)
            .unwrap()
            .execute_batch(sql)
            .unwrap();
        assert_all_schema_refusals(&db_path, &clock);
    }
    for table in [
        "extension_installs",
        "extension_files",
        "extension_reviews",
        "extension_activations",
        "extension_audit",
        "extension_cache_entries",
        "extension_cache_files",
        "extension_lock_revisions",
        "extension_version_blocks",
        "extension_update_notifications",
        "extension_worker_runs",
        "extension_mcp_servers",
        "extension_mcp_health_checks",
        "extension_mcp_calls",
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
        let (orch, _clock, db_path) = open_fresh(dir.path(), &format!("drift-{table}.sqlite"));
        drop(orch);
        Connection::open(&db_path)
            .unwrap()
            .execute_batch(&format!("ALTER TABLE {table} ADD COLUMN extra TEXT;"))
            .unwrap();
        assert_all_schema_refusals(&db_path, &clock);
    }
    for trigger in [
        "extension_audit_no_update",
        "extension_lock_revisions_no_update",
        "extension_worker_runs_no_update",
        "extension_mcp_health_checks_no_update",
        "extension_mcp_calls_no_update",
        "extension_hook_invocations_no_update",
        "extension_workflow_node_attempts_no_update",
        "extension_advisories_no_update",
        "extension_dev_validations_no_update",
        "extension_telemetry_events_no_update",
    ] {
        let (orch, _clock, db_path) =
            open_fresh(dir.path(), &format!("no-trigger-{trigger}.sqlite"));
        drop(orch);
        Connection::open(&db_path)
            .unwrap()
            .execute_batch(&format!("DROP TRIGGER {trigger};"))
            .unwrap();
        assert_all_schema_refusals(&db_path, &clock);
    }
}

#[test]
fn reserved_disabled_state_and_tampered_rows_fail_closed() {
    let dir = tempfile::tempdir().unwrap();
    let (mut orch, clock, db_path) = open_fresh(dir.path(), "reserved.sqlite");
    skill_ready(&mut orch, &clock, ALPHA);
    let key = project_key("alpha-review", "1.0.0");
    let context = ScopeContext::project(ALPHA);
    activate_at(&mut orch, &clock, ALPHA, key, ScopeRef::project(ALPHA)).unwrap();
    assert_eq!(exposure_ids(&orch, &context), ["alpha-review"]);
    let raw = Connection::open(&db_path).unwrap();

    // The reserved `disabled` install state is refused by every path.
    raw.execute("UPDATE extension_installs SET state = 'disabled'", [])
        .unwrap();
    assert!(exposure_ids(&orch, &context).is_empty());
    assert_eq!(
        label(load(&mut orch, &clock, &context, key)),
        "extension_not_active"
    );
    assert_eq!(
        label(activate_at(
            &mut orch,
            &clock,
            ALPHA,
            key,
            ScopeRef::new(ScopeKind::Task, "task-1")
        )),
        "extension_install_disabled"
    );
    let digest = orch
        .get_extension_install(ALPHA, &key)
        .unwrap()
        .permission_digest;
    assert_eq!(
        label(orch.review_extension_permissions(
            &ExtensionReviewRequest {
                project_id: ALPHA,
                key,
                permission_digest: &digest,
                approval_ref: "approval-1",
                actor: "owner",
            },
            &extension_authority(),
            &clock,
            &Redactor::empty(),
        )),
        "extension_install_disabled"
    );
    assert_eq!(
        orch.get_extension_install(ALPHA, &key).unwrap().state,
        InstallState::Disabled
    );
    raw.execute(
        "UPDATE extension_installs SET state = 'installed_disabled'",
        [],
    )
    .unwrap();
    assert_eq!(exposure_ids(&orch, &context), ["alpha-review"]);

    // Stored rows are revalidated on read: a tampered column is rejected.
    raw.execute(
        "UPDATE extension_installs SET permission_digest = ?1",
        rusqlite::params!["b".repeat(64)],
    )
    .unwrap();
    assert_eq!(
        label(orch.get_extension_install(ALPHA, &key)),
        "extension_payload"
    );
    assert_eq!(
        label(orch.list_extension_catalog(&context, &CatalogFilter::default())),
        "extension_payload"
    );
    raw.execute(
        "UPDATE extension_installs SET permission_digest = ?1",
        rusqlite::params![digest],
    )
    .unwrap();
    raw.execute(
        "UPDATE extension_installs SET manifest_json = '{\"id\":\"alpha-review\"}'",
        [],
    )
    .unwrap();
    assert_eq!(
        label(orch.list_extension_installs(ALPHA, 8)),
        "extension_payload"
    );
}

#[test]
fn approval_store_refusals_write_nothing_and_never_consume_approvals() {
    let dir = tempfile::tempdir().unwrap();
    let (mut orch, clock, db_path) = open_fresh(dir.path(), "approval-store.sqlite");
    install_project(&mut orch, &clock, ALPHA, &snap(SKILL_ALPHA));
    let key = project_key("alpha-review", "1.0.0");
    let digest = orch
        .get_extension_install(ALPHA, &key)
        .unwrap()
        .permission_digest;
    let store = extension_approvals();
    let binding = review_approval_binding(
        ALPHA,
        key.extension_id,
        key.version,
        key.scope.as_str(),
        &digest,
    );
    let scope = extension_approval_scope(&binding);
    let before = extension_row_counts(&db_path);
    let approve_scope = |scope: &impkeeper_security::approvals::ApprovalScope,
                         expires_at: Option<i64>,
                         one_time: bool|
     -> String {
        let id = store.submit(scope.clone(), expires_at, one_time).unwrap();
        let principal = reject_model_authority("owner").unwrap();
        let proof = OwnerProof::from_authenticated_session(&principal, "test-session", NOW);
        store.approve(&id, scope, "owner", Some(&proof)).unwrap();
        id
    };
    let review_with = |orch: &mut Orchestrator,
                       clock: &dyn impkeeper_core::clock::Clock,
                       approval_ref: &str|
     -> &'static str {
        label(orch.review_extension_permissions(
            &ExtensionReviewRequest {
                project_id: ALPHA,
                key,
                permission_digest: &digest,
                approval_ref,
                actor: "owner",
            },
            &extension_authority(),
            clock,
            &Redactor::empty(),
        ))
    };

    assert_eq!(
        review_with(&mut orch, &clock, "approval-missing-1"),
        "extension_approval_missing"
    );
    let pending_id = store.submit(scope.clone(), None, false).unwrap();
    assert_eq!(
        review_with(&mut orch, &clock, &pending_id),
        "extension_approval_pending"
    );
    let foreign_scope = extension_approval_scope(&review_approval_binding(
        BETA,
        key.extension_id,
        key.version,
        key.scope.as_str(),
        &digest,
    ));
    let foreign_id = approve_scope(&foreign_scope, None, false);
    assert_eq!(
        review_with(&mut orch, &clock, &foreign_id),
        "extension_approval_denied"
    );
    let mismatch_scope = extension_approval_scope(&review_approval_binding(
        ALPHA,
        key.extension_id,
        key.version,
        "global",
        &digest,
    ));
    let mismatch_id = approve_scope(&mismatch_scope, None, false);
    assert_eq!(
        review_with(&mut orch, &clock, &mismatch_id),
        "extension_approval_mismatch"
    );
    let expiring_id = approve_scope(&scope, Some(NOW + 10), false);
    assert_eq!(
        review_with(&mut orch, &FixedClock::new(NOW + 10), &expiring_id),
        "extension_approval_expired"
    );
    let withdrawn_id = approve_scope(&scope, None, false);
    store.withdraw(&withdrawn_id).unwrap();
    assert_eq!(
        review_with(&mut orch, &clock, &withdrawn_id),
        "extension_approval_invalidated"
    );
    let consumed_id = approve_scope(&scope, None, true);
    store.revalidate(&consumed_id, &scope).unwrap();
    assert_eq!(
        review_with(&mut orch, &clock, &consumed_id),
        "extension_approval_consumed"
    );
    assert_eq!(extension_row_counts(&db_path), before);
    assert!(matches!(
        store.get(&pending_id).unwrap().status,
        impkeeper_security::approvals::ApprovalStatus::Pending
    ));

    // Success is read-only and leaves a one-time approval approved.
    let success_id = approve_scope(&scope, None, true);
    let recorded = orch
        .review_extension_permissions(
            &ExtensionReviewRequest {
                project_id: ALPHA,
                key,
                permission_digest: &digest,
                approval_ref: &success_id,
                actor: "owner",
            },
            &extension_authority(),
            &clock,
            &Redactor::empty(),
        )
        .unwrap();
    assert_eq!(recorded.approval_ref, success_id);
    assert!(matches!(
        store.get(&success_id).unwrap().status,
        impkeeper_security::approvals::ApprovalStatus::Approved { .. }
    ));
}

#[test]
fn activation_approval_is_bound_to_exact_scope_and_never_consumed() {
    let dir = tempfile::tempdir().unwrap();
    let (mut orch, clock, db_path) = open_fresh(dir.path(), "approval-activation.sqlite");
    install_project(&mut orch, &clock, ALPHA, &snap(SKILL_ALPHA));
    let key = project_key("alpha-review", "1.0.0");
    review(&mut orch, &clock, ALPHA, key);
    let digest = orch
        .get_extension_install(ALPHA, &key)
        .unwrap()
        .permission_digest;
    let store = extension_approvals();
    let project_binding = activation_approval_binding(
        ALPHA,
        key.extension_id,
        key.version,
        key.scope.as_str(),
        "project",
        ALPHA,
        &digest,
    );
    let project_scope = extension_approval_scope(&project_binding);
    let project_id = store.submit(project_scope.clone(), None, true).unwrap();
    let principal = reject_model_authority("owner").unwrap();
    let proof = OwnerProof::from_authenticated_session(&principal, "test-session", NOW);
    store
        .approve(&project_id, &project_scope, "owner", Some(&proof))
        .unwrap();
    let before = extension_row_counts(&db_path);
    // The approval was issued for the project scope, not the agent scope.
    let mismatch = orch.activate_extension(
        &ExtensionActivationRequest {
            project_id: ALPHA,
            key,
            scope: ScopeRef::new(ScopeKind::Agent, "agent-1"),
            approval_ref: Some(&project_id),
            actor: "owner",
        },
        &extension_authority(),
        &clock,
        &Redactor::empty(),
    );
    assert_eq!(label(mismatch), "extension_approval_mismatch");
    assert_eq!(extension_row_counts(&db_path), before);
    assert!(matches!(
        store.get(&project_id).unwrap().status,
        impkeeper_security::approvals::ApprovalStatus::Approved { .. }
    ));
    // The matching scope succeeds with the same one-time approval and keeps it unconsumed.
    let active = orch
        .activate_extension(
            &ExtensionActivationRequest {
                project_id: ALPHA,
                key,
                scope: ScopeRef::project(ALPHA),
                approval_ref: Some(&project_id),
                actor: "owner",
            },
            &extension_authority(),
            &clock,
            &Redactor::empty(),
        )
        .unwrap();
    assert_eq!(active.approval_ref.as_deref(), Some(project_id.as_str()));
    assert!(matches!(
        store.get(&project_id).unwrap().status,
        impkeeper_security::approvals::ApprovalStatus::Approved { .. }
    ));
}

#[test]
fn project_deletion_approval_is_required_bound_and_not_consumed() {
    let dir = tempfile::tempdir().unwrap();
    let (mut orch, clock, db_path) = open_fresh(dir.path(), "approval-deletion.sqlite");
    install_project(&mut orch, &clock, ALPHA, &snap(SKILL_ALPHA));
    let key = project_key("alpha-review", "1.0.0");
    let store = extension_approvals();
    let binding = project_deletion_approval_binding(ALPHA);
    let scope = extension_approval_scope(&binding);
    let before = extension_row_counts(&db_path);
    let approve =
        |scope: &impkeeper_security::approvals::ApprovalScope, one_time: bool| -> String {
            let id = store.submit(scope.clone(), None, one_time).unwrap();
            let principal = reject_model_authority("owner").unwrap();
            let proof = OwnerProof::from_authenticated_session(&principal, "test-session", NOW);
            store.approve(&id, scope, "owner", Some(&proof)).unwrap();
            id
        };
    let delete_with = |orch: &mut Orchestrator, approval_ref: &str| {
        label(orch.delete_project_extensions(
            &ExtensionProjectDeletion {
                project_id: ALPHA,
                actor: "owner",
                approval_ref: Some(approval_ref),
            },
            &extension_authority(),
            &clock,
            &Redactor::empty(),
        ))
    };

    let pending_id = store.submit(scope.clone(), None, false).unwrap();
    assert_eq!(
        delete_with(&mut orch, &pending_id),
        "extension_approval_pending"
    );
    assert_eq!(extension_row_counts(&db_path), before);
    let foreign_scope = extension_approval_scope(&project_deletion_approval_binding(BETA));
    let foreign_id = approve(&foreign_scope, false);
    assert_eq!(
        delete_with(&mut orch, &foreign_id),
        "extension_approval_denied"
    );
    let mut tampered_scope = scope.clone();
    tampered_scope.target = "other-project".to_string();
    let tampered_id = approve(&tampered_scope, false);
    assert_eq!(
        delete_with(&mut orch, &tampered_id),
        "extension_approval_mismatch"
    );
    let withdrawn_id = approve(&scope, false);
    store.withdraw(&withdrawn_id).unwrap();
    assert_eq!(
        delete_with(&mut orch, &withdrawn_id),
        "extension_approval_invalidated"
    );
    assert_eq!(extension_row_counts(&db_path), before);
    assert!(orch.get_extension_install(ALPHA, &key).is_ok());
    assert!(matches!(
        store.get(&pending_id).unwrap().status,
        impkeeper_security::approvals::ApprovalStatus::Pending
    ));

    let success_id = approve(&scope, true);
    let deleted = orch
        .delete_project_extensions(
            &ExtensionProjectDeletion {
                project_id: ALPHA,
                actor: "owner",
                approval_ref: Some(&success_id),
            },
            &extension_authority(),
            &clock,
            &Redactor::empty(),
        )
        .unwrap();
    assert!(deleted.removed_installs >= 1);
    assert!(orch.get_extension_install(ALPHA, &key).is_err());
    assert!(matches!(
        store.get(&success_id).unwrap().status,
        impkeeper_security::approvals::ApprovalStatus::Approved { .. }
    ));
}
