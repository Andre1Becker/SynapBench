use std::path::{Path, PathBuf};

use impkeeper_core::clock::FixedClock;
use impkeeper_core::ids::DeterministicRandom;
use impkeeper_core::redaction::{PayloadRedactor, RedactionError, Redactor};
use impkeeper_extensions::{
    LockDependency, LockEntry, Lockfile, PackageSnapshot, ScopeKind, SemVer,
    compute_permission_digest, parse_manifest_value, parse_package_snapshot,
};
use rusqlite::Connection;
use serde_json::{Value, json};
use std::sync::OnceLock;

use impkeeper_extensions::approval::{
    ExtensionApprovalBinding, activation_approval_binding, lockfile_rollback_approval_binding,
    lockfile_write_approval_binding, project_deletion_approval_binding, review_approval_binding,
};
use impkeeper_orchestrator::{ExtensionAuthority, extension_approval_scope};
use impkeeper_security::approvals::{ApprovalStore, OwnerProof, reject_model_authority};

use impkeeper_orchestrator::{
    ActivationState, CatalogFilter, ExtensionActivationRequest, ExtensionBlockRequest,
    ExtensionInstallRequest, ExtensionKey, ExtensionLockfileRequest, ExtensionProjectDeletion,
    ExtensionReproduceRequest, ExtensionReviewRequest, ExtensionRollbackRequest,
    ExtensionScopeChange, ExtensionUpdateCheckRequest, ExtensionUpdatePreviewRequest, InstallScope,
    InstallState, InstallTarget, Orchestrator, OrchestratorError, ScopeContext, ScopeRef,
};
use impkeeper_storage::migrations::MIGRATIONS;

const ALPHA: &str = "project-alpha";
const BETA: &str = "project-beta";
const NOW: i64 = 1_800_000_000;
const CANARY: &str = "ALPHA-EXT-CANARY-0001";
const SKILL_ALPHA: &str = include_str!("../../../fixtures/extensions/skill_alpha.json");
const SKILL_ALPHA_NEXT: &str = include_str!("../../../fixtures/extensions/skill_alpha_next.json");
const SKILL_BETA: &str = include_str!("../../../fixtures/extensions/skill_beta.json");
const LOCKFILE_ALPHA: &str = include_str!("../../../fixtures/extensions/lockfile_alpha.json");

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

fn lockfile_write_approval(project_id: &str, text: &str) -> String {
    match impkeeper_extensions::parse_lockfile(text) {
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

fn manifest_value(
    id: &str,
    version: &str,
    dependencies: &[(&str, &str)],
    tools: &[&str],
    permissions: &[(&str, &str)],
    credentials: &[&str],
) -> Value {
    json!({
        "schema_version": 1,
        "id": id,
        "type": "skill",
        "version": version,
        "name": format!("{id} name"),
        "description": "synthetic lockfile test skill",
        "license": "Apache-2.0",
        "origin": "local_directory",
        "compatibility": {"min_extension_contract": 2, "platforms": ["any"]},
        "dependencies": dependencies
            .iter()
            .map(|(dep_id, dep_version)| json!({"id": dep_id, "version": dep_version}))
            .collect::<Vec<_>>(),
        "entry_points": [{"kind": "instructions", "path": "SKILL.md"}],
        "tools": tools,
        "permissions": permissions
            .iter()
            .map(|(kind, target)| json!({"kind": kind, "target": target}))
            .collect::<Vec<_>>(),
        "credentials": credentials,
        "resource_limits": {
            "max_context_tokens": 2000,
            "max_runtime_seconds": 0,
            "max_memory_mb": 0
        },
        "config_keys": [],
        "persistence": "none",
        "activation": {"languages": [], "phases": [], "roles": []}
    })
}

fn assembled(
    id: &str,
    version: &str,
    dependencies: &[(&str, &str)],
    tools: &[&str],
    permissions: &[(&str, &str)],
    credentials: &[&str],
    marker: &str,
) -> PackageSnapshot {
    let manifest = parse_manifest_value(&manifest_value(
        id,
        version,
        dependencies,
        tools,
        permissions,
        credentials,
    ))
    .expect("manifest");
    let skill_md = format!(
        "---\nname: {id}\ndescription: synthetic lockfile test skill\nversion: {version}\n---\n# {id}\n\nMarker {marker} in this synthetic skill.\n"
    );
    PackageSnapshot::assemble(manifest, &skill_md, &[])
}

fn lock_entry(snapshot: &PackageSnapshot, revision: Option<&str>, pinned: bool) -> LockEntry {
    LockEntry {
        id: snapshot.manifest.id.clone(),
        version: snapshot.manifest.version,
        revision: revision.map(str::to_string),
        integrity_digest: snapshot.integrity_digest.clone(),
        permission_digest: compute_permission_digest(&snapshot.manifest),
        pinned,
        dependencies: Vec::new(),
    }
}

fn lock_for(entries: Vec<LockEntry>) -> Lockfile {
    Lockfile {
        schema_version: 1,
        entries,
    }
}

fn write_lock(
    orch: &mut Orchestrator,
    clock: &FixedClock,
    project_id: &str,
    lockfile: &Lockfile,
) -> Result<impkeeper_orchestrator::ExtensionLockWriteOutcome, OrchestratorError> {
    let text = lockfile.canonical_json();
    let approval_ref = approved_extension_approval(&lockfile_write_approval_binding(
        project_id,
        &lockfile.revision_digest(),
    ));
    orch.write_extension_lockfile(
        &ExtensionLockfileRequest {
            project_id,
            lockfile_json: &text,
            approval_ref: Some(&approval_ref),
            actor: "owner",
        },
        &extension_authority(),
        clock,
        &Redactor::empty(),
    )
}

fn reproduce(
    orch: &mut Orchestrator,
    clock: &FixedClock,
    project_id: &str,
) -> Result<impkeeper_orchestrator::ExtensionReproduceOutcome, OrchestratorError> {
    orch.reproduce_extension_lockfile(
        &ExtensionReproduceRequest {
            project_id,
            actor: "owner",
        },
        clock,
        &Redactor::empty(),
    )
}

fn cache_alpha_and_next(
    orch: &mut Orchestrator,
    clock: &FixedClock,
) -> (PackageSnapshot, PackageSnapshot) {
    let alpha = snap(SKILL_ALPHA);
    let next = snap(SKILL_ALPHA_NEXT);
    for snapshot in [&alpha, &next] {
        orch.cache_extension_package(snapshot, "owner", clock, &Redactor::empty())
            .unwrap();
    }
    (alpha, next)
}

fn review_and_activate(
    orch: &mut Orchestrator,
    clock: &FixedClock,
    project_id: &str,
    key: ExtensionKey<'_>,
) {
    let install = orch.get_extension_install(project_id, &key).unwrap();
    let review_approval = approved_extension_approval(&review_approval_binding(
        project_id,
        key.extension_id,
        key.version,
        key.scope.as_str(),
        &install.permission_digest,
    ));
    orch.review_extension_permissions(
        &ExtensionReviewRequest {
            project_id,
            key,
            permission_digest: &install.permission_digest,
            approval_ref: &review_approval,
            actor: "owner",
        },
        &extension_authority(),
        clock,
        &Redactor::empty(),
    )
    .unwrap();
    let activate_approval = approved_extension_approval(&activation_approval_binding(
        project_id,
        key.extension_id,
        key.version,
        key.scope.as_str(),
        ScopeKind::Project.as_str(),
        project_id,
        &install.permission_digest,
    ));
    orch.activate_extension(
        &ExtensionActivationRequest {
            project_id,
            key,
            scope: ScopeRef::new(ScopeKind::Project, project_id),
            approval_ref: Some(&activate_approval),
            actor: "owner",
        },
        &extension_authority(),
        clock,
        &Redactor::empty(),
    )
    .unwrap();
}

fn count_query(path: &Path, sql: &str) -> i64 {
    let conn = Connection::open(path).unwrap();
    conn.query_row(sql, [], |row| row.get(0)).unwrap()
}

fn db_contains(path: &Path, needle: &str) -> bool {
    let needle = needle.as_bytes();
    for suffix in ["", "-wal"] {
        let file = if suffix.is_empty() {
            path.to_path_buf()
        } else {
            PathBuf::from(format!("{}{suffix}", path.display()))
        };
        if let Ok(bytes) = std::fs::read(&file)
            && bytes.windows(needle.len()).any(|window| window == needle)
        {
            return true;
        }
    }
    false
}

fn invalid_lock(mutate: impl FnOnce(&mut Value)) -> String {
    let mut value: Value = serde_json::from_str(LOCKFILE_ALPHA).unwrap();
    mutate(&mut value);
    value.to_string()
}

#[test]
fn lockfile_shape_pins_and_offline_reproduction() {
    let dir = tempfile::tempdir().unwrap();
    let (mut orch, clock, _db_path) = open_fresh(dir.path(), "lock-reproduce.sqlite");
    let redactor = Redactor::empty();
    let alpha = snap(SKILL_ALPHA);

    // Cache is host-scoped, metadata + instruction body only, idempotent.
    let cached = orch
        .cache_extension_package(&alpha, "owner", &clock, &redactor)
        .unwrap();
    assert!(!cached.already_cached);
    assert_eq!(cached.record.extension_id, "alpha-review");
    assert_eq!(cached.record.file_count, 3);
    assert_eq!(cached.record.manifest.name, "Alpha review");
    let cached_again = orch
        .cache_extension_package(&alpha, "owner", &clock, &redactor)
        .unwrap();
    assert!(cached_again.already_cached);
    assert_eq!(orch.list_extension_cache_entries(8).unwrap().len(), 1);
    assert!(
        orch.get_extension_cache_entry("alpha-review", "1.0.0", &alpha.integrity_digest)
            .unwrap()
            .is_some()
    );

    // Strict lockfile labels, fixed order and no partial writes.
    let cases: Vec<(&str, String)> = vec![
        ("extension_lockfile_parse", "not json".to_string()),
        (
            "extension_lockfile_unknown_key",
            invalid_lock(|v| {
                v["credentials"] = json!(["secret"]);
            }),
        ),
        (
            "extension_lockfile_missing_key",
            invalid_lock(|v| {
                v["entries"][0].as_object_mut().unwrap().remove("pinned");
            }),
        ),
        (
            "extension_lockfile_field",
            invalid_lock(|v| {
                v["entries"][0]["pinned"] = json!("yes");
            }),
        ),
        (
            "extension_lockfile_schema",
            invalid_lock(|v| {
                v["schema_version"] = json!(2);
            }),
        ),
        (
            "extension_lockfile_entries",
            invalid_lock(|v| {
                v["entries"] = json!([]);
            }),
        ),
        (
            "extension_lockfile_id",
            invalid_lock(|v| {
                v["entries"][0]["id"] = json!("Alpha");
            }),
        ),
        (
            "extension_lockfile_version",
            invalid_lock(|v| {
                v["entries"][0]["version"] = json!("1.0");
            }),
        ),
        (
            "extension_lockfile_revision",
            invalid_lock(|v| {
                v["entries"][0].as_object_mut().unwrap().remove("revision");
            }),
        ),
        (
            "extension_lockfile_digest",
            invalid_lock(|v| {
                v["entries"][0]["permission_digest"] = json!("not-a-digest");
            }),
        ),
        (
            "extension_lockfile_dependency",
            invalid_lock(|v| {
                v["entries"][0]["dependencies"] = json!([{
                    "id": "alpha-review",
                    "version": "1.0.0",
                    "integrity_digest": "0".repeat(64)
                }]);
            }),
        ),
        (
            "extension_lockfile_duplicate",
            invalid_lock(|v| {
                let entry = v["entries"][0].clone();
                v["entries"].as_array_mut().unwrap().push(entry);
            }),
        ),
        (
            "extension_lockfile_size",
            format!(
                "{}{}",
                " ".repeat(impkeeper_extensions::MAX_LOCKFILE_BYTES),
                "{}"
            ),
        ),
    ];
    for (expected, text) in cases {
        let result = orch.write_extension_lockfile(
            &ExtensionLockfileRequest {
                project_id: ALPHA,
                lockfile_json: &text,
                approval_ref: Some(&lockfile_write_approval(ALPHA, &text)),
                actor: "owner",
            },
            &extension_authority(),
            &clock,
            &redactor,
        );
        assert_eq!(label(result), expected);
    }
    assert!(orch.get_extension_lockfile(ALPHA).unwrap().is_none());

    // Write revision 1, identical rewrite is idempotent, changed content appends.
    let first = orch
        .write_extension_lockfile(
            &ExtensionLockfileRequest {
                project_id: ALPHA,
                lockfile_json: LOCKFILE_ALPHA,
                approval_ref: Some(&lockfile_write_approval(ALPHA, LOCKFILE_ALPHA)),
                actor: "owner",
            },
            &extension_authority(),
            &clock,
            &redactor,
        )
        .unwrap();
    assert!(!first.unchanged);
    assert_eq!(first.record.revision, 1);
    assert_eq!(
        first.record.lockfile.entries[0].version,
        SemVer::parse("1.0.0").unwrap()
    );
    assert_eq!(
        first.record.lockfile.entries[0].revision.as_deref(),
        Some("rev-alpha-1")
    );
    let again = orch
        .write_extension_lockfile(
            &ExtensionLockfileRequest {
                project_id: ALPHA,
                lockfile_json: LOCKFILE_ALPHA,
                approval_ref: Some(&lockfile_write_approval(ALPHA, LOCKFILE_ALPHA)),
                actor: "owner",
            },
            &extension_authority(),
            &clock,
            &redactor,
        )
        .unwrap();
    assert!(again.unchanged);
    assert_eq!(again.record.revision, 1);
    assert_eq!(
        orch.list_extension_lock_revisions(ALPHA, 8).unwrap().len(),
        1
    );

    // Reproduce from the offline cache only: installs disabled, grants nothing.
    let outcome = reproduce(&mut orch, &clock, ALPHA).unwrap();
    assert_eq!(outcome.revision, 1);
    assert_eq!(outcome.entries.len(), 1);
    assert!(outcome.entries[0].installed);
    assert!(!outcome.entries[0].already_installed);
    let install = orch
        .get_extension_install(ALPHA, &project_key("alpha-review", "1.0.0"))
        .unwrap();
    assert_eq!(install.state, InstallState::InstalledDisabled);
    assert_eq!(install.integrity_digest, alpha.integrity_digest);
    assert!(
        orch.list_extension_activations(ALPHA, 8)
            .unwrap()
            .is_empty()
    );
    assert!(
        orch.get_extension_review(ALPHA, &project_key("alpha-review", "1.0.0"))
            .unwrap()
            .is_none()
    );
    let audit_after_first = orch.list_extension_audit(ALPHA, 0, 256).unwrap().len();
    let second = reproduce(&mut orch, &clock, ALPHA).unwrap();
    assert!(!second.entries[0].installed);
    assert!(second.entries[0].already_installed);
    assert_eq!(orch.list_extension_installs(ALPHA, 8).unwrap().len(), 1);
    assert_eq!(
        orch.list_extension_audit(ALPHA, 0, 256).unwrap().len(),
        audit_after_first,
        "an already-present reproduction entry writes no audit row"
    );

    // Audit records the decisions without bodies; canary is absent from outputs,
    // audit rows, lock records and a database that never cached alpha.
    let audit = orch.list_extension_audit(ALPHA, 0, 64).unwrap();
    let decisions: Vec<&str> = audit.iter().map(|row| row.decision.as_str()).collect();
    assert!(decisions.contains(&"lock"));
    assert!(decisions.contains(&"reproduce"));
    let host_audit = orch.list_extension_host_audit(0, 64).unwrap();
    assert!(host_audit.iter().any(|row| row.decision == "cache"));
    let lock_debug = format!("{:?}", orch.get_extension_lockfile(ALPHA).unwrap());
    let outcome_debug = format!("{outcome:?}");
    let audit_debug = format!("{audit:?}{host_audit:?}");
    for text in [&lock_debug, &outcome_debug, &audit_debug] {
        assert!(!text.contains(CANARY));
    }
    let beta_path = dir.path().join("only-beta.sqlite");
    let mut beta_orch =
        Orchestrator::open(&beta_path, &clock, &mut DeterministicRandom::new(13)).unwrap();
    beta_orch.database_mut().migrate(&clock).unwrap();
    beta_orch
        .cache_extension_package(&snap(SKILL_BETA), "owner", &clock, &redactor)
        .unwrap();
    assert!(!db_contains(&beta_path, CANARY));

    // Missing cache content refuses atomically (no partial install).
    let beta = snap(SKILL_BETA);
    let beta_lock = lock_for(vec![lock_entry(&beta, None, false)]);
    write_lock(&mut orch, &clock, BETA, &beta_lock).unwrap();
    assert_eq!(
        label(reproduce(&mut orch, &clock, BETA)),
        "extension_cache_missing"
    );
    assert!(orch.list_extension_installs(BETA, 8).unwrap().is_empty());

    // Tampered cache: a changed cached file size/hash is refused with the
    // integrity label and writes nothing.
    let (mut orch, clock, db_path) = open_fresh(dir.path(), "tampered-cache.sqlite");
    let cached_beta = orch
        .cache_extension_package(&beta, "owner", &clock, &redactor)
        .unwrap();
    write_lock(&mut orch, &clock, BETA, &beta_lock).unwrap();
    let conn = Connection::open(&db_path).unwrap();
    conn.execute(
        "UPDATE extension_cache_files SET size_bytes = size_bytes + 1
         WHERE extension_id = 'beta-planner'",
        [],
    )
    .unwrap();
    drop(conn);
    assert_eq!(
        label(reproduce(&mut orch, &clock, BETA)),
        "extension_integrity_mismatch"
    );
    assert!(orch.list_extension_installs(BETA, 8).unwrap().is_empty());
    assert_eq!(cached_beta.record.permission_digest.len(), 64);
}

#[test]
fn dependencies_blocks_and_coexistence_refusals() {
    let dir = tempfile::tempdir().unwrap();
    let (mut orch, clock, _) = open_fresh(dir.path(), "deps-blocks.sqlite");
    let redactor = Redactor::empty();

    // Dependency labels: missing, version mismatch, digest mismatch, cycle.
    let base = assembled("app-one", "1.0.0", &[], &[], &[], &[], "DEP");
    let mut missing = lock_for(vec![lock_entry(&base, None, false)]);
    missing.entries[0].dependencies.push(LockDependency {
        id: "absent-dep".into(),
        version: SemVer::parse("1.0.0").unwrap(),
        integrity_digest: "a".repeat(64),
    });
    assert_eq!(
        label(write_lock(&mut orch, &clock, ALPHA, &missing)),
        "extension_dependency_missing"
    );

    let dep_v1 = assembled("dep-one", "1.0.0", &[], &[], &[], &[], "DEP1");
    let dep_v2 = assembled("dep-one", "2.0.0", &[], &[], &[], &[], "DEP2");
    let mut version_mismatch = lock_for(vec![
        lock_entry(&base, None, false),
        lock_entry(&dep_v2, None, false),
    ]);
    version_mismatch.entries[0]
        .dependencies
        .push(LockDependency {
            id: "dep-one".into(),
            version: SemVer::parse("1.0.0").unwrap(),
            integrity_digest: dep_v1.integrity_digest.clone(),
        });
    assert_eq!(
        label(write_lock(&mut orch, &clock, ALPHA, &version_mismatch)),
        "extension_dependency_version"
    );
    let mut digest_mismatch = lock_for(vec![
        lock_entry(&base, None, false),
        lock_entry(&dep_v1, None, false),
    ]);
    digest_mismatch.entries[0]
        .dependencies
        .push(LockDependency {
            id: "dep-one".into(),
            version: SemVer::parse("1.0.0").unwrap(),
            integrity_digest: "b".repeat(64),
        });
    assert_eq!(
        label(write_lock(&mut orch, &clock, ALPHA, &digest_mismatch)),
        "extension_dependency_missing"
    );

    let cycle_a = assembled(
        "cycle-a",
        "1.0.0",
        &[("cycle-b", "1.0.0")],
        &[],
        &[],
        &[],
        "CA",
    );
    let cycle_b = assembled(
        "cycle-b",
        "1.0.0",
        &[("cycle-a", "1.0.0")],
        &[],
        &[],
        &[],
        "CB",
    );
    let mut cycle = lock_for(vec![
        lock_entry(&cycle_a, None, false),
        lock_entry(&cycle_b, None, false),
    ]);
    cycle.entries[0].dependencies = vec![LockDependency {
        id: "cycle-b".into(),
        version: SemVer::parse("1.0.0").unwrap(),
        integrity_digest: cycle_b.integrity_digest.clone(),
    }];
    cycle.entries[1].dependencies = vec![LockDependency {
        id: "cycle-a".into(),
        version: SemVer::parse("1.0.0").unwrap(),
        integrity_digest: cycle_a.integrity_digest.clone(),
    }];
    assert_eq!(
        label(write_lock(&mut orch, &clock, ALPHA, &cycle)),
        "extension_dependency_cycle"
    );

    // A valid dependency closure writes and reproduces from the cache.
    let alpha = snap(SKILL_ALPHA);
    let beta = snap(SKILL_BETA);
    for snapshot in [&alpha, &beta, &dep_v1, &base] {
        orch.cache_extension_package(snapshot, "owner", &clock, &redactor)
            .unwrap();
    }
    let mut valid = lock_for(vec![
        lock_entry(&base, None, false),
        lock_entry(&dep_v1, None, false),
    ]);
    valid.entries[0].dependencies = vec![LockDependency {
        id: "dep-one".into(),
        version: SemVer::parse("1.0.0").unwrap(),
        integrity_digest: dep_v1.integrity_digest.clone(),
    }];
    let written = write_lock(&mut orch, &clock, ALPHA, &valid).unwrap();
    assert_eq!(written.record.revision, 1);
    let reproduced = reproduce(&mut orch, &clock, ALPHA).unwrap();
    assert_eq!(reproduced.entries.len(), 2);
    assert!(reproduced.entries.iter().all(|entry| entry.installed));

    // Blocks: global blocks apply to every project and cannot be weakened by a
    // project scope; project blocks refuse lock writes and reproduction.
    let beta_snapshot = assembled("beta-planner", "2.1.0", &[], &[], &[], &[], "BLOCKED");
    let global = orch
        .block_extension_version(
            &ExtensionBlockRequest {
                target: InstallTarget::Global,
                extension_id: "dep-one",
                version: "1.0.0",
                integrity_digest: None,
                reason: "security-advisory",
                actor: "owner",
            },
            &clock,
            &redactor,
        )
        .unwrap();
    assert!(!global.already_blocked);
    assert_eq!(global.record.block_scope, InstallScope::Global);
    let repeat = orch
        .block_extension_version(
            &ExtensionBlockRequest {
                target: InstallTarget::Global,
                extension_id: "dep-one",
                version: "1.0.0",
                integrity_digest: None,
                reason: "security-advisory",
                actor: "owner",
            },
            &clock,
            &redactor,
        )
        .unwrap();
    assert!(repeat.already_blocked);
    let global_digest_block = orch
        .block_extension_version(
            &ExtensionBlockRequest {
                target: InstallTarget::Global,
                extension_id: "beta-planner",
                version: "2.1.0",
                integrity_digest: Some(&beta.integrity_digest),
                reason: "bad-digest",
                actor: "owner",
            },
            &clock,
            &redactor,
        )
        .unwrap();
    assert_eq!(
        global_digest_block.record.integrity_digest,
        beta.integrity_digest
    );
    assert_eq!(
        label(write_lock(
            &mut orch,
            &clock,
            ALPHA,
            &lock_for(vec![lock_entry(&dep_v1, None, false)])
        )),
        "extension_version_blocked"
    );
    // Digest-specific block: a different digest of the same version is allowed.
    write_lock(
        &mut orch,
        &clock,
        BETA,
        &lock_for(vec![lock_entry(&beta_snapshot, None, false)]),
    )
    .unwrap();
    assert_eq!(
        label(reproduce(&mut orch, &clock, BETA)),
        "extension_cache_missing"
    );
    // The unblocked beta fixture digest is refused for a blocked id/version.
    assert_eq!(
        label(write_lock(
            &mut orch,
            &clock,
            BETA,
            &lock_for(vec![lock_entry(&beta, None, false)])
        )),
        "extension_version_blocked"
    );
    // A block now refuses an already-written lock on reproduction, no write.
    let (mut orch2, clock2, _) = open_fresh(dir.path(), "block-reproduce.sqlite");
    orch2
        .cache_extension_package(&alpha, "owner", &clock2, &redactor)
        .unwrap();
    write_lock(
        &mut orch2,
        &clock2,
        ALPHA,
        &lock_for(vec![lock_entry(&alpha, None, false)]),
    )
    .unwrap();
    orch2
        .block_extension_version(
            &ExtensionBlockRequest {
                target: InstallTarget::Project(ALPHA),
                extension_id: "alpha-review",
                version: "1.0.0",
                integrity_digest: None,
                reason: "project-ban",
                actor: "owner",
            },
            &clock2,
            &redactor,
        )
        .unwrap();
    assert_eq!(
        label(reproduce(&mut orch2, &clock2, ALPHA)),
        "extension_version_blocked"
    );
    assert!(orch2.list_extension_installs(ALPHA, 8).unwrap().is_empty());
    let blocks = orch2.list_extension_blocks(ALPHA, 16).unwrap();
    assert_eq!(blocks.len(), 1);
    assert_eq!(blocks[0].reason, "project-ban");
    assert!(orch2.list_extension_blocks(BETA, 16).unwrap().is_empty());
    // Caching a globally blocked package is refused.
    assert_eq!(
        label(orch.cache_extension_package(&dep_v1, "owner", &clock, &redactor)),
        "extension_version_blocked"
    );

    // Coexistence: two installed versions reproduce together; only one version
    // of an id may be active in the project (existing single-active rule).
    let (mut orch3, clock3, _) = open_fresh(dir.path(), "coexist.sqlite");
    let next = snap(SKILL_ALPHA_NEXT);
    for snapshot in [&alpha, &next] {
        orch3
            .cache_extension_package(snapshot, "owner", &clock3, &redactor)
            .unwrap();
    }
    let both = lock_for(vec![
        lock_entry(&alpha, None, false),
        lock_entry(&next, None, false),
    ]);
    write_lock(&mut orch3, &clock3, ALPHA, &both).unwrap();
    let reproduced = reproduce(&mut orch3, &clock3, ALPHA).unwrap();
    assert_eq!(reproduced.entries.len(), 2);
    assert_eq!(orch3.list_extension_installs(ALPHA, 8).unwrap().len(), 2);
    let v1 = project_key("alpha-review", "1.0.0");
    let v2 = ExtensionKey {
        scope: InstallScope::Project,
        extension_id: "alpha-review",
        version: "1.1.0",
    };
    review_and_activate(&mut orch3, &clock3, ALPHA, v1);
    let install_v2 = orch3.get_extension_install(ALPHA, &v2).unwrap();
    orch3
        .review_extension_permissions(
            &ExtensionReviewRequest {
                project_id: ALPHA,
                key: v2,
                permission_digest: &install_v2.permission_digest,
                approval_ref: &approved_extension_approval(&review_approval_binding(
                    ALPHA,
                    v2.extension_id,
                    v2.version,
                    v2.scope.as_str(),
                    &install_v2.permission_digest,
                )),
                actor: "owner",
            },
            &extension_authority(),
            &clock3,
            &redactor,
        )
        .unwrap();
    assert_eq!(
        label(orch3.activate_extension(
            &ExtensionActivationRequest {
                project_id: ALPHA,
                key: v2,
                scope: ScopeRef::new(ScopeKind::Project, ALPHA),
                approval_ref: Some(&approved_extension_approval(&activation_approval_binding(
                    ALPHA,
                    v2.extension_id,
                    v2.version,
                    v2.scope.as_str(),
                    ScopeKind::Project.as_str(),
                    ALPHA,
                    &install_v2.permission_digest,
                ))),
                actor: "owner",
            },
            &extension_authority(),
            &clock3,
            &redactor,
        )),
        "extension_version_conflict"
    );
    // Deactivating the first version frees the single-active place.
    orch3
        .deactivate_extension(
            &ExtensionScopeChange {
                project_id: ALPHA,
                key: v1,
                scope: ScopeRef::new(ScopeKind::Project, ALPHA),
                actor: "owner",
            },
            &clock3,
            &redactor,
        )
        .unwrap();
    orch3
        .activate_extension(
            &ExtensionActivationRequest {
                project_id: ALPHA,
                key: v2,
                scope: ScopeRef::new(ScopeKind::Project, ALPHA),
                approval_ref: Some(&approved_extension_approval(&activation_approval_binding(
                    ALPHA,
                    v2.extension_id,
                    v2.version,
                    v2.scope.as_str(),
                    ScopeKind::Project.as_str(),
                    ALPHA,
                    &install_v2.permission_digest,
                ))),
                actor: "owner",
            },
            &extension_authority(),
            &clock3,
            &redactor,
        )
        .unwrap();
    let exposure = orch3
        .extension_exposure(&ScopeContext::project(ALPHA), &CatalogFilter::default())
        .unwrap();
    assert_eq!(exposure.items.len(), 1);
    assert_eq!(exposure.items[0].version, SemVer::parse("1.1.0").unwrap());

    // Deletion removes only the project's lock, blocks, notifications and
    // installs; global blocks and the host cache stay.
    orch3
        .block_extension_version(
            &ExtensionBlockRequest {
                target: InstallTarget::Project(ALPHA),
                extension_id: "dep-one",
                version: "9.9.9",
                integrity_digest: None,
                reason: "project-ban",
                actor: "owner",
            },
            &clock3,
            &redactor,
        )
        .unwrap();
    let deleted = orch3
        .delete_project_extensions(
            &ExtensionProjectDeletion {
                project_id: ALPHA,
                actor: "owner",
                approval_ref: Some(&approved_extension_approval(
                    &project_deletion_approval_binding(ALPHA),
                )),
            },
            &extension_authority(),
            &clock3,
            &redactor,
        )
        .unwrap();
    assert_eq!(deleted.removed_lock_revisions, 1);
    assert_eq!(deleted.removed_blocks, 1);
    assert_eq!(deleted.removed_installs, 2);
    assert!(orch3.get_extension_lockfile(ALPHA).unwrap().is_none());
    assert!(orch3.list_extension_blocks(ALPHA, 16).unwrap().is_empty());
    assert_eq!(orch3.list_extension_cache_entries(8).unwrap().len(), 2);
}

#[test]
fn upgrade_preview_permission_increase_and_notifications() {
    let dir = tempfile::tempdir().unwrap();
    let (mut orch, clock, db_path) = open_fresh(dir.path(), "preview.sqlite");
    let redactor = Redactor::empty();
    let alpha = snap(SKILL_ALPHA);
    let next = snap(SKILL_ALPHA_NEXT);

    // Current package installed from the lockfile.
    orch.cache_extension_package(&alpha, "owner", &clock, &redactor)
        .unwrap();
    write_lock(
        &mut orch,
        &clock,
        ALPHA,
        &lock_for(vec![lock_entry(&alpha, None, false)]),
    )
    .unwrap();
    reproduce(&mut orch, &clock, ALPHA).unwrap();
    let current_key = project_key("alpha-review", "1.0.0");

    let before = (
        count_query(
            &db_path,
            "SELECT COUNT(*) FROM extension_update_notifications",
        ),
        count_query(&db_path, "SELECT COUNT(*) FROM extension_lock_revisions"),
        count_query(&db_path, "SELECT COUNT(*) FROM extension_reviews"),
        count_query(&db_path, "SELECT COUNT(*) FROM extension_activations"),
        count_query(&db_path, "SELECT COUNT(*) FROM extension_audit"),
    );

    // Read-only preview reports the full documented shape.
    let preview = orch
        .preview_extension_update(
            &ExtensionUpdatePreviewRequest {
                project_id: ALPHA,
                key: current_key,
                candidate: &next,
            },
            &redactor,
        )
        .unwrap();
    assert_eq!(preview.extension_id, "alpha-review");
    assert_eq!(preview.from_version, "1.0.0");
    assert_eq!(preview.to_version, "1.1.0");
    assert_ne!(preview.from_integrity_digest, preview.to_integrity_digest);
    assert_ne!(preview.from_permission_digest, preview.to_permission_digest);
    assert!(preview.integrity_digest_changed);
    assert!(preview.permission_digest_changed);
    assert_eq!(preview.diff.added_permissions.len(), 1);
    assert_eq!(preview.diff.added_permissions[0].kind.as_str(), "network");
    assert_eq!(
        preview.diff.added_permissions[0].target,
        "api.example.test:443"
    );
    assert!(preview.diff.removed_permissions.is_empty());
    assert_eq!(preview.diff.added_credentials, ["EXAMPLE_API"]);
    assert_eq!(preview.diff.added_tools, ["diff-writer"]);
    assert!(preview.diff.permission_increase);
    assert!(preview.added_dependencies.is_empty());
    assert!(preview.removed_dependencies.is_empty());
    assert!(preview.compatible);
    assert!(!preview.blocked);
    assert!(preview.review_required);
    let after = (
        count_query(
            &db_path,
            "SELECT COUNT(*) FROM extension_update_notifications",
        ),
        count_query(&db_path, "SELECT COUNT(*) FROM extension_lock_revisions"),
        count_query(&db_path, "SELECT COUNT(*) FROM extension_reviews"),
        count_query(&db_path, "SELECT COUNT(*) FROM extension_activations"),
        count_query(&db_path, "SELECT COUNT(*) FROM extension_audit"),
    );
    assert_eq!(before, after, "preview must write nothing");

    // A removal-only candidate has no permission increase.
    let removal = assembled("alpha-review", "1.2.0", &[], &[], &[], &[], "REMOVAL");
    let removal_preview = orch
        .preview_extension_update(
            &ExtensionUpdatePreviewRequest {
                project_id: ALPHA,
                key: current_key,
                candidate: &removal,
            },
            &redactor,
        )
        .unwrap();
    assert!(!removal_preview.diff.permission_increase);
    assert_eq!(removal_preview.diff.removed_permissions.len(), 1);
    assert_eq!(removal_preview.diff.removed_tools, ["diff-reader"]);
    assert!(removal_preview.review_required);

    // Explicit update check: notifications only, no install or lock change.
    let before_write = count_query(&db_path, "SELECT COUNT(*) FROM extension_audit");
    let unchanged_candidate = assembled(
        "alpha-review",
        "1.0.0",
        &[],
        &["diff-reader"],
        &[("file_read", "src/**")],
        &[],
        "SAME-PERMISSIONS",
    );
    let beta = snap(SKILL_BETA);
    orch.block_extension_version(
        &ExtensionBlockRequest {
            target: InstallTarget::Project(ALPHA),
            extension_id: "beta-planner",
            version: "2.1.0",
            integrity_digest: None,
            reason: "hold",
            actor: "owner",
        },
        &clock,
        &redactor,
    )
    .unwrap();
    let check = orch
        .check_extension_updates(
            &ExtensionUpdateCheckRequest {
                project_id: ALPHA,
                candidates: &[
                    next.clone(),
                    beta.clone(),
                    removal.clone(),
                    unchanged_candidate.clone(),
                ],
                actor: "owner",
            },
            &clock,
            &redactor,
        )
        .unwrap();
    assert_eq!(check.checked, 4);
    assert_eq!(check.recorded, 2);
    assert_eq!(check.already_notified, 0);
    assert_eq!(check.not_applicable, 1);
    assert_eq!(check.blocked_skipped, 1);
    assert_eq!(check.notifications.len(), 2);
    assert_eq!(
        count_query(&db_path, "SELECT COUNT(*) FROM extension_installs"),
        1
    );
    assert!(count_query(&db_path, "SELECT COUNT(*) FROM extension_activations") == 0);
    assert!(count_query(&db_path, "SELECT COUNT(*) FROM extension_reviews") == 0);
    assert_eq!(
        count_query(&db_path, "SELECT COUNT(*) FROM extension_lock_revisions"),
        1
    );
    assert_eq!(
        count_query(
            &db_path,
            "SELECT COUNT(*) FROM extension_update_notifications"
        ),
        2
    );
    assert!(
        count_query(&db_path, "SELECT COUNT(*) FROM extension_audit") > before_write,
        "notify decisions are audited"
    );
    let listed = orch.list_extension_update_notifications(ALPHA, 16).unwrap();
    assert_eq!(listed.len(), 2);
    assert_eq!(listed[0].extension_id, "alpha-review");
    assert_eq!(listed[0].from_version, "1.0.0");
    assert_eq!(listed[0].to_version, "1.1.0");
    assert_eq!(listed[0].diff.added_permissions.len(), 1);
    assert!(listed[0].diff.permission_increase);
    assert_eq!(listed[1].to_version, "1.2.0");
    assert!(!listed[1].diff.permission_increase);
    assert!(
        orch.list_extension_update_notifications(BETA, 16)
            .unwrap()
            .is_empty()
    );
    // Re-running the identical check records nothing new.
    let repeat = orch
        .check_extension_updates(
            &ExtensionUpdateCheckRequest {
                project_id: ALPHA,
                candidates: std::slice::from_ref(&next),
                actor: "owner",
            },
            &clock,
            &redactor,
        )
        .unwrap();
    assert_eq!(repeat.recorded, 0);
    assert_eq!(repeat.already_notified, 1);

    // Blocked preview reports block status instead of refusing.
    orch.block_extension_version(
        &ExtensionBlockRequest {
            target: InstallTarget::Project(ALPHA),
            extension_id: "alpha-review",
            version: "1.1.0",
            integrity_digest: Some(&next.integrity_digest),
            reason: "hold",
            actor: "owner",
        },
        &clock,
        &redactor,
    )
    .unwrap();
    let blocked_preview = orch
        .preview_extension_update(
            &ExtensionUpdatePreviewRequest {
                project_id: ALPHA,
                key: current_key,
                candidate: &next,
            },
            &redactor,
        )
        .unwrap();
    assert!(blocked_preview.blocked);

    // Permission increase blocks activation until the new digest is reviewed.
    orch.install_extension_package(
        &ExtensionInstallRequest {
            target: InstallTarget::Project(ALPHA),
            snapshot: &next,
            actor: "owner",
        },
        &clock,
        &redactor,
    )
    .unwrap();
    let next_key = ExtensionKey {
        scope: InstallScope::Project,
        extension_id: "alpha-review",
        version: "1.1.0",
    };
    assert_eq!(
        label(orch.activate_extension(
            &ExtensionActivationRequest {
                project_id: ALPHA,
                key: next_key,
                scope: ScopeRef::new(ScopeKind::Project, ALPHA),
                approval_ref: Some("approval-activate-2"),
                actor: "owner",
            },
            &extension_authority(),
            &clock,
            &redactor,
        )),
        "extension_permission_unreviewed"
    );
    // Reviewing the old version does not authorize the new permission set.
    review_and_activate(&mut orch, &clock, ALPHA, current_key);
    assert_eq!(
        label(orch.activate_extension(
            &ExtensionActivationRequest {
                project_id: ALPHA,
                key: next_key,
                scope: ScopeRef::new(ScopeKind::Project, ALPHA),
                approval_ref: Some("approval-activate-2"),
                actor: "owner",
            },
            &extension_authority(),
            &clock,
            &redactor,
        )),
        "extension_permission_unreviewed"
    );
    // Reviewing the candidate unlocks its own install-activated path.
    let next_install = orch.get_extension_install(ALPHA, &next_key).unwrap();
    orch.review_extension_permissions(
        &ExtensionReviewRequest {
            project_id: ALPHA,
            key: next_key,
            permission_digest: &next_install.permission_digest,
            approval_ref: &approved_extension_approval(&review_approval_binding(
                ALPHA,
                next_key.extension_id,
                next_key.version,
                next_key.scope.as_str(),
                &next_install.permission_digest,
            )),
            actor: "owner",
        },
        &extension_authority(),
        &clock,
        &redactor,
    )
    .unwrap();
    let reviewed_preview = orch
        .preview_extension_update(
            &ExtensionUpdatePreviewRequest {
                project_id: ALPHA,
                key: current_key,
                candidate: &next,
            },
            &redactor,
        )
        .unwrap();
    assert!(!reviewed_preview.review_required);
    assert!(reviewed_preview.diff.permission_increase);

    // Update check needs a lockfile and bounded candidates.
    let empty_dir = tempfile::tempdir().unwrap();
    let (mut bare, clock2, _) = open_fresh(empty_dir.path(), "no-lock.sqlite");
    assert_eq!(
        label(bare.check_extension_updates(
            &ExtensionUpdateCheckRequest {
                project_id: ALPHA,
                candidates: std::slice::from_ref(&next),
                actor: "owner",
            },
            &clock2,
            &redactor,
        )),
        "extension_lockfile_missing"
    );
    let many: Vec<PackageSnapshot> = (0..impkeeper_extensions::MAX_LOCK_ENTRIES + 1)
        .map(|_| next.clone())
        .collect();
    assert_eq!(
        label(orch.check_extension_updates(
            &ExtensionUpdateCheckRequest {
                project_id: ALPHA,
                candidates: &many,
                actor: "owner",
            },
            &clock,
            &redactor,
        )),
        "extension_limit"
    );

    // Project deletion counts the new table groups and leaves other projects.
    let deleted = orch
        .delete_project_extensions(
            &ExtensionProjectDeletion {
                project_id: ALPHA,
                actor: "owner",
                approval_ref: Some(&approved_extension_approval(
                    &project_deletion_approval_binding(ALPHA),
                )),
            },
            &extension_authority(),
            &clock,
            &redactor,
        )
        .unwrap();
    assert_eq!(deleted.removed_lock_revisions, 1);
    assert_eq!(deleted.removed_blocks, 2);
    assert_eq!(deleted.removed_notifications, 2);
    assert!(
        orch.list_extension_update_notifications(ALPHA, 16)
            .unwrap()
            .is_empty()
    );
    assert!(orch.list_extension_blocks(ALPHA, 16).unwrap().is_empty());
}

#[test]
fn rollback_cannot_restore_revoked_access_and_atomicity() {
    let dir = tempfile::tempdir().unwrap();
    let (mut orch, clock, db_path) = open_fresh(dir.path(), "rollback.sqlite");
    let redactor = Redactor::empty();
    let (alpha, next) = cache_alpha_and_next(&mut orch, &clock);

    // Revisions: rev1 = alpha 1.0.0, rev2 = alpha 1.1.0.
    write_lock(
        &mut orch,
        &clock,
        ALPHA,
        &lock_for(vec![lock_entry(&alpha, None, false)]),
    )
    .unwrap();
    write_lock(
        &mut orch,
        &clock,
        ALPHA,
        &lock_for(vec![lock_entry(&next, None, false)]),
    )
    .unwrap();
    let revisions = orch.list_extension_lock_revisions(ALPHA, 8).unwrap();
    assert_eq!(revisions.len(), 2);

    // Install, review and activate v1, then revoke it.
    let v1 = project_key("alpha-review", "1.0.0");
    orch.install_extension_package(
        &ExtensionInstallRequest {
            target: InstallTarget::Project(ALPHA),
            snapshot: &alpha,
            actor: "owner",
        },
        &clock,
        &redactor,
    )
    .unwrap();
    review_and_activate(&mut orch, &clock, ALPHA, v1);
    orch.revoke_extension(
        &ExtensionScopeChange {
            project_id: ALPHA,
            key: v1,
            scope: ScopeRef::new(ScopeKind::Project, ALPHA),
            actor: "owner",
        },
        &clock,
        &redactor,
    )
    .unwrap();
    let before = (
        orch.list_extension_lock_revisions(ALPHA, 8).unwrap().len(),
        orch.list_extension_installs(ALPHA, 8).unwrap().len(),
        orch.list_extension_activations(ALPHA, 8).unwrap().len(),
        count_query(&db_path, "SELECT COUNT(*) FROM extension_audit"),
    );
    assert_eq!(
        label(orch.rollback_extension_lockfile(
            &ExtensionRollbackRequest {
                project_id: ALPHA,
                to_revision: 1,
                approval_ref: "approval-rollback-1",
                actor: "owner",
            },
            &extension_authority(),
            &clock,
            &redactor,
        )),
        "extension_rollback_revoked"
    );
    let after = (
        orch.list_extension_lock_revisions(ALPHA, 8).unwrap().len(),
        orch.list_extension_installs(ALPHA, 8).unwrap().len(),
        orch.list_extension_activations(ALPHA, 8).unwrap().len(),
        count_query(&db_path, "SELECT COUNT(*) FROM extension_audit"),
    );
    assert_eq!(before, after, "refused rollback writes nothing");
    let revoked = orch.list_extension_activations(ALPHA, 8).unwrap();
    assert!(
        revoked
            .iter()
            .any(|row| row.state == ActivationState::Revoked)
    );

    // A project without revoked access can roll back: a new revision equal to
    // the target is appended, missing entries are reinstalled disabled only.
    let beta = snap(SKILL_BETA);
    orch.cache_extension_package(&beta, "owner", &clock, &redactor)
        .unwrap();
    write_lock(
        &mut orch,
        &clock,
        BETA,
        &lock_for(vec![lock_entry(&alpha, None, false)]),
    )
    .unwrap();
    write_lock(
        &mut orch,
        &clock,
        BETA,
        &lock_for(vec![lock_entry(&beta, None, false)]),
    )
    .unwrap();
    let beta_revisions = orch.list_extension_lock_revisions(BETA, 8).unwrap();
    let target_digest = beta_revisions[0].revision_digest.clone();
    let rollback = orch
        .rollback_extension_lockfile(
            &ExtensionRollbackRequest {
                project_id: BETA,
                to_revision: 1,
                approval_ref: &lockfile_rollback_approval(BETA, 1),
                actor: "owner",
            },
            &extension_authority(),
            &clock,
            &redactor,
        )
        .unwrap();
    assert_eq!(rollback.new_revision, 3);
    assert_eq!(rollback.source_revision, 1);
    assert_eq!(rollback.revision_digest, target_digest);
    assert_eq!(rollback.entries.len(), 1);
    assert!(rollback.entries[0].installed);
    assert!(!rollback.entries[0].already_installed);
    let beta_revisions = orch.list_extension_lock_revisions(BETA, 8).unwrap();
    assert_eq!(beta_revisions.len(), 3);
    assert_eq!(beta_revisions[2].lockfile, beta_revisions[0].lockfile);
    assert_eq!(beta_revisions[2].revision_digest, target_digest);
    let beta_install = orch
        .get_extension_install(BETA, &project_key("alpha-review", "1.0.0"))
        .unwrap();
    assert_eq!(beta_install.state, InstallState::InstalledDisabled);
    assert!(orch.list_extension_activations(BETA, 8).unwrap().is_empty());
    assert!(
        orch.list_extension_audit(BETA, 0, 64)
            .unwrap()
            .iter()
            .any(|row| row.decision == "rollback")
    );

    // Missing target revision and invalid approval token shape fail closed.
    assert_eq!(
        label(orch.rollback_extension_lockfile(
            &ExtensionRollbackRequest {
                project_id: BETA,
                to_revision: 99,
                approval_ref: "approval-rollback-1",
                actor: "owner",
            },
            &extension_authority(),
            &clock,
            &redactor,
        )),
        "extension_lockfile_missing"
    );
    assert_eq!(
        label(orch.rollback_extension_lockfile(
            &ExtensionRollbackRequest {
                project_id: BETA,
                to_revision: 1,
                approval_ref: "bad approval!",
                actor: "owner",
            },
            &extension_authority(),
            &clock,
            &redactor,
        )),
        "extension_approval_ref"
    );

    // Missing cache entry for a target refuses the whole rollback atomically.
    let gamma_dir = tempfile::tempdir().unwrap();
    let (mut gamma, clock_g, gamma_path) = open_fresh(gamma_dir.path(), "gamma.sqlite");
    write_lock(
        &mut gamma,
        &clock_g,
        BETA,
        &lock_for(vec![lock_entry(&beta, None, false)]),
    )
    .unwrap();
    write_lock(
        &mut gamma,
        &clock_g,
        BETA,
        &lock_for(vec![lock_entry(&alpha, None, false)]),
    )
    .unwrap();
    let gamma_revs_before = gamma.list_extension_lock_revisions(BETA, 8).unwrap().len();
    assert_eq!(
        label(gamma.rollback_extension_lockfile(
            &ExtensionRollbackRequest {
                project_id: BETA,
                to_revision: 1,
                approval_ref: "approval-rollback-1",
                actor: "owner",
            },
            &extension_authority(),
            &clock_g,
            &redactor,
        )),
        "extension_cache_missing"
    );
    assert_eq!(
        gamma.list_extension_lock_revisions(BETA, 8).unwrap().len(),
        gamma_revs_before
    );
    assert!(gamma.list_extension_installs(BETA, 8).unwrap().is_empty());
    assert_eq!(
        count_query(&gamma_path, "SELECT COUNT(*) FROM extension_audit"),
        2
    );

    // Late failure rollback: a temporary abort trigger on the rollback audit
    // row proves revision, install and audit writes roll back together.
    let raw = Connection::open(&db_path).unwrap();
    raw.execute_batch(
        "CREATE TRIGGER test_abort_rollback BEFORE INSERT ON extension_audit
         WHEN NEW.decision = 'rollback' AND NEW.project_id = 'project-beta'
         BEGIN SELECT RAISE(ABORT, 'forced_rollback_failure'); END;",
    )
    .unwrap();
    drop(raw);
    let revisions_before = orch.list_extension_lock_revisions(BETA, 8).unwrap().len();
    let installs_before = count_query(
        &db_path,
        "SELECT COUNT(*) FROM extension_installs WHERE project_id = 'project-beta'",
    );
    let audit_before = count_query(&db_path, "SELECT COUNT(*) FROM extension_audit");
    let failed = orch.rollback_extension_lockfile(
        &ExtensionRollbackRequest {
            project_id: BETA,
            to_revision: 2,
            approval_ref: &lockfile_rollback_approval(BETA, 2),
            actor: "owner",
        },
        &extension_authority(),
        &clock,
        &redactor,
    );
    assert!(failed.is_err());
    assert_eq!(
        orch.list_extension_lock_revisions(BETA, 8).unwrap().len(),
        revisions_before
    );
    assert_eq!(
        count_query(
            &db_path,
            "SELECT COUNT(*) FROM extension_installs WHERE project_id = 'project-beta'"
        ),
        installs_before
    );
    assert_eq!(
        count_query(&db_path, "SELECT COUNT(*) FROM extension_audit"),
        audit_before
    );
    let raw = Connection::open(&db_path).unwrap();
    raw.execute_batch("DROP TRIGGER test_abort_rollback;")
        .unwrap();
    drop(raw);
    let recovered = orch
        .rollback_extension_lockfile(
            &ExtensionRollbackRequest {
                project_id: BETA,
                to_revision: 2,
                approval_ref: &lockfile_rollback_approval(BETA, 2),
                actor: "owner",
            },
            &extension_authority(),
            &clock,
            &redactor,
        )
        .unwrap();
    assert_eq!(recovered.new_revision, 4);
    // Installs a previously missing package from cache on rollback.
    let recovered_install = orch
        .get_extension_install(BETA, &project_key("beta-planner", "2.1.0"))
        .unwrap();
    assert_eq!(recovered_install.state, InstallState::InstalledDisabled);
    assert_eq!(recovered_install.integrity_digest, beta.integrity_digest);
}

#[test]
fn redaction_identity_and_bounded_listings_fail_closed() {
    let dir = tempfile::tempdir().unwrap();
    let (mut orch, clock, _) = open_fresh(dir.path(), "redaction.sqlite");
    let alpha = snap(SKILL_ALPHA);
    let lock = lock_for(vec![lock_entry(&alpha, None, false)]);
    let lock_json = lock.canonical_json();
    let failing = FailingRedactor;
    let changing = ChangingRedactor;

    for bad in [
        &failing as &dyn PayloadRedactor,
        &changing as &dyn PayloadRedactor,
    ] {
        assert_eq!(
            label(orch.cache_extension_package(&alpha, "owner", &clock, bad)),
            "extension_redaction"
        );
        assert_eq!(
            label(orch.write_extension_lockfile(
                &ExtensionLockfileRequest {
                    project_id: ALPHA,
                    lockfile_json: &lock_json,
                    approval_ref: Some("approval-lock-1"),
                    actor: "owner",
                },
                &extension_authority(),
                &clock,
                bad,
            )),
            "extension_redaction"
        );
        assert_eq!(
            label(orch.reproduce_extension_lockfile(
                &ExtensionReproduceRequest {
                    project_id: ALPHA,
                    actor: "owner",
                },
                &clock,
                bad,
            )),
            "extension_redaction"
        );
        assert_eq!(
            label(orch.block_extension_version(
                &ExtensionBlockRequest {
                    target: InstallTarget::Project(ALPHA),
                    extension_id: "alpha-review",
                    version: "1.0.0",
                    integrity_digest: None,
                    reason: "hold",
                    actor: "owner",
                },
                &clock,
                bad,
            )),
            "extension_redaction"
        );
        assert_eq!(
            label(orch.rollback_extension_lockfile(
                &ExtensionRollbackRequest {
                    project_id: ALPHA,
                    to_revision: 1,
                    approval_ref: "approval-rollback-1",
                    actor: "owner",
                },
                &extension_authority(),
                &clock,
                bad,
            )),
            "extension_redaction"
        );
        assert_eq!(
            label(orch.preview_extension_update(
                &ExtensionUpdatePreviewRequest {
                    project_id: ALPHA,
                    key: project_key("alpha-review", "1.0.0"),
                    candidate: &alpha,
                },
                bad,
            )),
            "extension_redaction"
        );
        assert_eq!(
            label(orch.check_extension_updates(
                &ExtensionUpdateCheckRequest {
                    project_id: ALPHA,
                    candidates: std::slice::from_ref(&alpha),
                    actor: "owner",
                },
                &clock,
                bad,
            )),
            "extension_redaction"
        );
    }
    assert!(orch.list_extension_cache_entries(8).unwrap().is_empty());
    assert!(orch.get_extension_lockfile(ALPHA).unwrap().is_none());
    assert!(orch.list_extension_blocks(ALPHA, 8).unwrap().is_empty());

    // Identity and input validation labels.
    assert_eq!(
        label(orch.write_extension_lockfile(
            &ExtensionLockfileRequest {
                project_id: "global",
                lockfile_json: &lock_json,
                approval_ref: None,
                actor: "owner",
            },
            &extension_authority(),
            &clock,
            &Redactor::empty(),
        )),
        "extension_identity"
    );
    assert_eq!(
        label(orch.write_extension_lockfile(
            &ExtensionLockfileRequest {
                project_id: ALPHA,
                lockfile_json: &lock_json,
                approval_ref: Some("bad approval!"),
                actor: "owner",
            },
            &extension_authority(),
            &clock,
            &Redactor::empty(),
        )),
        "extension_approval_ref"
    );
    assert_eq!(
        label(orch.block_extension_version(
            &ExtensionBlockRequest {
                target: InstallTarget::Project(ALPHA),
                extension_id: "alpha-review",
                version: "1.0.0",
                integrity_digest: None,
                reason: "bad reason!",
                actor: "owner",
            },
            &clock,
            &Redactor::empty(),
        )),
        "extension_block"
    );
    assert_eq!(
        label(orch.block_extension_version(
            &ExtensionBlockRequest {
                target: InstallTarget::Project(ALPHA),
                extension_id: "Alpha",
                version: "1.0.0",
                integrity_digest: None,
                reason: "ok",
                actor: "owner",
            },
            &clock,
            &Redactor::empty(),
        )),
        "extension_identity"
    );
    assert_eq!(
        label(orch.list_extension_blocks(ALPHA, 0)),
        "extension_limit"
    );
    assert_eq!(
        label(orch.list_extension_cache_entries(257)),
        "extension_limit"
    );
    assert_eq!(
        label(orch.list_extension_lock_revisions(ALPHA, 0)),
        "extension_limit"
    );
    assert_eq!(
        label(orch.list_extension_update_notifications(ALPHA, 257)),
        "extension_limit"
    );
    assert_eq!(
        label(orch.get_extension_cache_entry("alpha-review", "1.0", &"0".repeat(64))),
        "extension_identity"
    );

    // The lock revision audit trigger rejects updates and the schema stays
    // fail-closed on tampered stored payloads.
    let db_path = dir.path().join("redaction.sqlite");
    let redactor = Redactor::empty();
    orch.cache_extension_package(&alpha, "owner", &clock, &redactor)
        .unwrap();
    write_lock(&mut orch, &clock, ALPHA, &lock).unwrap();
    let raw = Connection::open(&db_path).unwrap();
    let err = raw
        .execute("UPDATE extension_lock_revisions SET lock_json = '{}'", [])
        .unwrap_err();
    assert!(
        err.to_string()
            .contains("extension_lock_revisions_append_only")
    );
    raw.execute_batch(
        "DROP TRIGGER extension_lock_revisions_no_update;
         UPDATE extension_lock_revisions SET lock_json = '{}';
         CREATE TRIGGER extension_lock_revisions_no_update
         BEFORE UPDATE ON extension_lock_revisions
         BEGIN SELECT RAISE(ABORT, 'extension_lock_revisions_append_only'); END;",
    )
    .unwrap();
    drop(raw);
    assert_eq!(
        label(orch.get_extension_lockfile(ALPHA)),
        "extension_payload"
    );
    // A tampered cached manifest fails stored-row decoding.
    let raw = Connection::open(&db_path).unwrap();
    raw.execute(
        "UPDATE extension_cache_entries SET manifest_json = '{}'",
        [],
    )
    .unwrap();
    drop(raw);
    assert_eq!(
        label(orch.get_extension_cache_entry("alpha-review", "1.0.0", &alpha.integrity_digest)),
        "extension_payload"
    );
}

#[test]
fn schema_26_gate_upgrade_preserves_rows_and_rebuilds_audit() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("legacy26.sqlite");
    let clock = FixedClock::new(NOW);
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
        for migration in MIGRATIONS.iter().filter(|m| m.version <= 26) {
            conn.execute_batch(migration.sql).unwrap();
            conn.execute(
                "INSERT INTO schema_migrations (version, name, applied_at) VALUES (?1, ?2, ?3)",
                rusqlite::params![migration.version, migration.name, NOW],
            )
            .unwrap();
        }
        // Seed legacy schema-26 extension rows directly (slice-1 shape).
        conn.execute_batch(
            "INSERT INTO extension_installs
                (install_scope, project_id, extension_id, version, extension_type,
                 integrity_digest, permission_digest, origin_kind, state, manifest_json,
                 instruction_body, file_count, installed_by, installed_at)
             VALUES ('project', 'project-alpha', 'alpha-review', '1.0.0', 'skill',
                 '1111111111111111111111111111111111111111111111111111111111111111',
                 '2222222222222222222222222222222222222222222222222222222222222222',
                 'local_directory', 'installed_disabled', '{}', '', 0, 'owner', 1);
             INSERT INTO extension_files (install_seq, path, size_bytes, sha256, kind)
                 VALUES (1, 'SKILL.md', 10, '3333333333333333333333333333333333333333333333333333333333333333', 'instructions');
             INSERT INTO extension_reviews
                 (project_id, install_seq, permission_digest, approval_ref, reviewed_by, reviewed_at)
                 VALUES ('project-alpha', 1,
                 '2222222222222222222222222222222222222222222222222222222222222222',
                 'approval-1', 'owner', 2);
             INSERT INTO extension_activations
                 (project_id, install_seq, scope_kind, scope_id, state, approval_ref,
                  updated_by, created_at, updated_at)
                 VALUES ('project-alpha', 1, 'project', 'project-alpha', 'active', 'approval-1',
                 'owner', 2, 2);
             INSERT INTO extension_audit
                 (project_id, install_scope, extension_id, version, decision, reason,
                  scope_kind, scope_id, actor, created_at)
                 VALUES ('project-alpha', 'project', 'alpha-review', '1.0.0', 'install', 'ok',
                 '', '', 'owner', 1);
             INSERT INTO extension_audit
                 (project_id, install_scope, extension_id, version, decision, reason,
                  scope_kind, scope_id, actor, created_at)
                 VALUES ('project-alpha', 'project', 'alpha-review', '1.0.0', 'activate', 'ok',
                 'project', 'project-alpha', 'owner', 2);
             INSERT INTO extension_audit
                 (project_id, install_scope, extension_id, version, decision, reason,
                  scope_kind, scope_id, actor, created_at)
                 VALUES ('project-alpha', 'project', 'alpha-review', '1.0.0', 'load', 'ok',
                 '', '', 'owner', 3);
             DELETE FROM extension_audit WHERE audit_seq > 1;",
        )
        .unwrap();
    }

    // Schema 26 fails closed for the extension APIs and the probe.
    let mut db = impkeeper_storage::Database::open(&db_path).unwrap();
    assert_eq!(db.schema_version().unwrap(), 26);
    let probe = db.has_extension_schema().unwrap_err();
    assert!(probe.to_string().contains("extension_schema"));
    for result in [
        db.get_extension_lockfile(ALPHA).map(|_| ()),
        db.list_extension_cache_entries(8).map(|_| ()),
        db.list_extension_blocks(ALPHA, 8).map(|_| ()),
        db.get_extension_install(ALPHA, &project_key("alpha-review", "1.0.0"))
            .map(|_| ()),
    ] {
        assert!(matches!(
            result,
            Err(impkeeper_storage::StorageError::Extension(
                "extension_schema"
            ))
        ));
    }

    let before: Vec<Vec<String>> = [
        "extension_installs",
        "extension_files",
        "extension_reviews",
        "extension_activations",
        "extension_audit",
    ]
    .iter()
    .map(|table| dump_table(&db_path, table))
    .collect();
    let applied = db.migrate(&clock).unwrap();
    assert_eq!(applied.len(), 11);
    assert_eq!(applied[0].version, 27);
    assert_eq!(applied[1].name, "0028_extension_workers");
    assert_eq!(applied[2].version, 29);
    assert_eq!(applied[2].name, "0029_extension_hooks_workflows");
    assert_eq!(applied[3].version, 30);
    assert_eq!(applied[3].name, "0030_extension_provenance_telemetry");
    assert_eq!(applied[4].version, 31);
    assert_eq!(applied[4].name, "0031_activity_achievements");
    assert_eq!(db.schema_version().unwrap(), 37);
    assert!(db.has_extension_schema().unwrap());
    let after: Vec<Vec<String>> = [
        "extension_installs",
        "extension_files",
        "extension_reviews",
        "extension_activations",
        "extension_audit",
    ]
    .iter()
    .map(|table| dump_table(&db_path, table))
    .collect();
    assert_eq!(before, after, "existing extension rows must be preserved");
    let conn = Connection::open(&db_path).unwrap();
    for table in [
        "extension_cache_entries",
        "extension_cache_files",
        "extension_lock_revisions",
        "extension_version_blocks",
        "extension_update_notifications",
        "extension_worker_runs",
        "extension_mcp_servers",
        "extension_mcp_health_checks",
        "extension_mcp_calls",
    ] {
        let count: i64 = conn
            .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(count, 0, "{table} must start empty");
    }
    let index_exists: bool = conn
        .query_row(
            "SELECT EXISTS (SELECT 1 FROM sqlite_master
             WHERE type = 'index' AND name = 'extension_audit_project_seq_idx'
               AND tbl_name = 'extension_audit')",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert!(index_exists, "audit index must survive the rebuild");
    // The rebuilt audit table still rejects updates.
    let err = conn
        .execute("UPDATE extension_audit SET reason = 'tampered'", [])
        .unwrap_err();
    assert!(err.to_string().contains("extension_audit_append_only"));
    // Deleted tail rows (2, 3) must not let the rebuilt table reuse their
    // audit_seq values: the old sqlite_sequence high-water mark (3) survives.
    conn.execute(
        "INSERT INTO extension_audit
            (project_id, install_scope, extension_id, version, decision, reason,
             scope_kind, scope_id, actor, created_at)
         VALUES ('project-alpha', 'project', 'alpha-review', '1.0.0', 'notify', 'ok',
         '', '', 'owner', 4)",
        [],
    )
    .unwrap();
    let new_seq: i64 = conn
        .query_row("SELECT MAX(audit_seq) FROM extension_audit", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(
        new_seq, 4,
        "audit sequence must continue above the old high-water mark"
    );
}

#[test]
fn schema_26_upgrade_keeps_audit_sequence_when_table_is_empty() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("empty-audit26.sqlite");
    let clock = FixedClock::new(NOW);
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
        for migration in MIGRATIONS.iter().filter(|m| m.version <= 26) {
            conn.execute_batch(migration.sql).unwrap();
            conn.execute(
                "INSERT INTO schema_migrations (version, name, applied_at) VALUES (?1, ?2, ?3)",
                rusqlite::params![migration.version, migration.name, NOW],
            )
            .unwrap();
        }
        conn.execute_batch(
            "INSERT INTO extension_audit
                (project_id, install_scope, extension_id, version, decision, reason,
                 scope_kind, scope_id, actor, created_at)
             VALUES ('project-alpha', 'project', 'alpha-review', '1.0.0', 'install', 'ok',
             '', '', 'owner', 1);
             DELETE FROM extension_audit;",
        )
        .unwrap();
    }
    let mut db = impkeeper_storage::Database::open(&db_path).unwrap();
    let applied = db.migrate(&clock).unwrap();
    assert_eq!(applied.len(), 11);
    assert_eq!(applied[1].name, "0028_extension_workers");
    assert_eq!(applied[2].version, 29);
    assert_eq!(applied[2].name, "0029_extension_hooks_workflows");
    assert_eq!(applied[3].version, 30);
    assert_eq!(applied[3].name, "0030_extension_provenance_telemetry");
    assert_eq!(applied[4].version, 31);
    assert_eq!(applied[4].name, "0031_activity_achievements");
    let conn = Connection::open(&db_path).unwrap();
    let old_seq: i64 = conn
        .query_row(
            "SELECT seq FROM sqlite_sequence WHERE name = 'extension_audit'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(
        old_seq, 1,
        "empty rebuilt audit table keeps the old sequence"
    );
    conn.execute(
        "INSERT INTO extension_audit
            (project_id, install_scope, extension_id, version, decision, reason,
             scope_kind, scope_id, actor, created_at)
         VALUES ('project-alpha', 'project', 'alpha-review', '1.0.0', 'cache', 'ok',
         '', '', 'owner', 2)",
        [],
    )
    .unwrap();
    let new_seq: i64 = conn
        .query_row("SELECT audit_seq FROM extension_audit", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(
        new_seq, 2,
        "empty audit table must not restart its sequence"
    );
}

fn dump_table(path: &Path, table: &str) -> Vec<String> {
    let conn = Connection::open(path).unwrap();
    let mut stmt = conn
        .prepare(&format!("SELECT * FROM \"{table}\" ORDER BY rowid"))
        .unwrap();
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
    out
}

#[test]
fn cross_project_lockfile_isolation_and_canary_boundary() {
    let dir = tempfile::tempdir().unwrap();
    let (mut orch, clock, db_path) = open_fresh(dir.path(), "isolation.sqlite");
    let redactor = Redactor::empty();
    let alpha = snap(SKILL_ALPHA);
    let beta = snap(SKILL_BETA);
    for snapshot in [&alpha, &beta] {
        orch.cache_extension_package(snapshot, "owner", &clock, &redactor)
            .unwrap();
    }
    // Both projects reproduce the same cached host package into their own scope.
    write_lock(
        &mut orch,
        &clock,
        ALPHA,
        &lock_for(vec![lock_entry(&alpha, None, false)]),
    )
    .unwrap();
    write_lock(
        &mut orch,
        &clock,
        BETA,
        &lock_for(vec![lock_entry(&alpha, None, false)]),
    )
    .unwrap();
    reproduce(&mut orch, &clock, ALPHA).unwrap();
    reproduce(&mut orch, &clock, BETA).unwrap();
    assert_eq!(orch.list_extension_installs(ALPHA, 8).unwrap().len(), 1);
    assert_eq!(orch.list_extension_installs(BETA, 8).unwrap().len(), 1);
    // Lock revisions and project blocks are project-scoped.
    orch.block_extension_version(
        &ExtensionBlockRequest {
            target: InstallTarget::Project(ALPHA),
            extension_id: "beta-planner",
            version: "2.1.0",
            integrity_digest: None,
            reason: "alpha-ban",
            actor: "owner",
        },
        &clock,
        &redactor,
    )
    .unwrap();
    assert_eq!(orch.list_extension_blocks(ALPHA, 8).unwrap().len(), 1);
    assert!(orch.list_extension_blocks(BETA, 8).unwrap().is_empty());
    let alpha_lock = orch.get_extension_lockfile(ALPHA).unwrap().unwrap();
    assert_eq!(alpha_lock.project_id, ALPHA);
    write_lock(
        &mut orch,
        &clock,
        BETA,
        &lock_for(vec![lock_entry(&beta, None, false)]),
    )
    .unwrap();
    assert_eq!(
        orch.get_extension_lockfile(BETA).unwrap().unwrap().revision,
        2
    );
    assert_eq!(
        orch.get_extension_lockfile(ALPHA)
            .unwrap()
            .unwrap()
            .revision,
        1
    );
    let beta_revisions_before = orch.list_extension_lock_revisions(BETA, 8).unwrap().len();
    // Deleting alpha removes only alpha's lockfile rows; beta stays intact.
    orch.delete_project_extensions(
        &ExtensionProjectDeletion {
            project_id: ALPHA,
            actor: "owner",
            approval_ref: Some(&approved_extension_approval(
                &project_deletion_approval_binding(ALPHA),
            )),
        },
        &extension_authority(),
        &clock,
        &redactor,
    )
    .unwrap();
    assert!(orch.get_extension_lockfile(ALPHA).unwrap().is_none());
    assert!(orch.list_extension_installs(ALPHA, 8).unwrap().is_empty());
    assert_eq!(
        orch.get_extension_lockfile(BETA).unwrap().unwrap().revision,
        2
    );
    assert_eq!(orch.list_extension_installs(BETA, 8).unwrap().len(), 1);
    assert!(
        orch.list_extension_lock_revisions(ALPHA, 8)
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        orch.list_extension_lock_revisions(BETA, 8).unwrap().len(),
        beta_revisions_before
    );
    // The canary only ever lives in instruction bodies and caches of databases
    // that cached alpha; a beta-only database never contains it, and project
    // B's records and listings never leak alpha's body.
    let beta_only = dir.path().join("beta-only.sqlite");
    let mut beta_orch =
        Orchestrator::open(&beta_only, &clock, &mut DeterministicRandom::new(17)).unwrap();
    beta_orch.database_mut().migrate(&clock).unwrap();
    beta_orch
        .cache_extension_package(&beta, "owner", &clock, &redactor)
        .unwrap();
    write_lock(
        &mut beta_orch,
        &clock,
        BETA,
        &lock_for(vec![lock_entry(&beta, None, false)]),
    )
    .unwrap();
    reproduce(&mut beta_orch, &clock, BETA).unwrap();
    assert!(!db_contains(&beta_only, CANARY));
    for text in [
        format!("{:?}", orch.list_extension_lock_revisions(BETA, 8).unwrap()),
        format!("{:?}", orch.list_extension_installs(BETA, 8).unwrap()),
        format!("{:?}", orch.list_extension_audit(BETA, 0, 64).unwrap()),
        format!("{:?}", orch.list_extension_blocks(BETA, 8).unwrap()),
        format!(
            "{:?}",
            orch.list_extension_update_notifications(BETA, 8).unwrap()
        ),
    ] {
        assert!(!text.contains(CANARY));
    }
    // Cache entries are host-scoped and visible to both projects, but a project
    // can only read its own audits.
    assert!(orch.list_extension_cache_entries(8).unwrap().len() >= 2);
    assert!(orch.list_extension_audit(ALPHA, 0, 64).unwrap().is_empty());
    assert!(
        db_contains(&db_path, CANARY),
        "alpha body stays in the shared cache"
    );
}

// ---------------------------------------------------------------------------
// Review regression tests (parser/redaction order, stored-row tampering,
// constraints, atomicity, preview guards, global fallback)
// ---------------------------------------------------------------------------

struct TokenRedactor {
    needle: String,
}

fn replace_tokens(value: &Value, needle: &str) -> Value {
    match value {
        Value::String(text) => Value::String(text.replace(needle, "REDACTED")),
        Value::Array(items) => Value::Array(
            items
                .iter()
                .map(|item| replace_tokens(item, needle))
                .collect(),
        ),
        Value::Object(map) => Value::Object(
            map.iter()
                .map(|(key, item)| (key.clone(), replace_tokens(item, needle)))
                .collect(),
        ),
        other => other.clone(),
    }
}

impl PayloadRedactor for TokenRedactor {
    fn redact(&self, value: &Value) -> Result<Value, RedactionError> {
        Ok(replace_tokens(value, &self.needle))
    }
}

fn token_redactor(needle: &str) -> TokenRedactor {
    TokenRedactor {
        needle: needle.to_string(),
    }
}

fn write_lock_text(
    orch: &mut Orchestrator,
    clock: &FixedClock,
    project_id: &str,
    text: &str,
    redactor: &dyn PayloadRedactor,
) -> Result<impkeeper_orchestrator::ExtensionLockWriteOutcome, OrchestratorError> {
    let approval_ref = lockfile_write_approval(project_id, text);
    orch.write_extension_lockfile(
        &ExtensionLockfileRequest {
            project_id,
            lockfile_json: text,
            approval_ref: Some(&approval_ref),
            actor: "owner",
        },
        &extension_authority(),
        clock,
        redactor,
    )
}

#[test]
fn lockfile_parser_order_and_field_level_redaction() {
    let dir = tempfile::tempdir().unwrap();
    let (mut orch, clock, _) = open_fresh(dir.path(), "parser-order.sqlite");
    let alpha = snap(SKILL_ALPHA);
    let next = snap(SKILL_ALPHA_NEXT);
    let redactor = Redactor::empty();

    // Fixed parser order: dependency key sets precede entry identity and
    // dependency count; all entries are parsed before duplicate detection.
    let mut invalid_id_with_dep_key: Value = serde_json::from_str(LOCKFILE_ALPHA).unwrap();
    invalid_id_with_dep_key["entries"][0]["id"] = json!("Bad");
    invalid_id_with_dep_key["entries"][0]["dependencies"] = json!([{
        "id": "beta-planner",
        "version": "2.1.0",
        "integrity_digest": "a".repeat(64),
        "extra": true
    }]);
    assert_eq!(
        label(write_lock_text(
            &mut orch,
            &clock,
            ALPHA,
            &invalid_id_with_dep_key.to_string(),
            &redactor
        )),
        "extension_lockfile_unknown_key"
    );
    let mut too_many_with_unknown: Value = serde_json::from_str(LOCKFILE_ALPHA).unwrap();
    let many_deps: Vec<Value> = (0..17)
        .map(|index| {
            let mut dep = json!({
                "id": "beta-planner",
                "version": "2.1.0",
                "integrity_digest": "a".repeat(64)
            });
            if index == 0 {
                dep["extra"] = json!(true);
            }
            dep
        })
        .collect();
    too_many_with_unknown["entries"][0]["dependencies"] = Value::Array(many_deps);
    assert_eq!(
        label(write_lock_text(
            &mut orch,
            &clock,
            ALPHA,
            &too_many_with_unknown.to_string(),
            &redactor
        )),
        "extension_lockfile_unknown_key"
    );
    let mut duplicate_before_invalid: Value = serde_json::from_str(LOCKFILE_ALPHA).unwrap();
    let first_entry = duplicate_before_invalid["entries"][0].clone();
    let mut invalid_entry = first_entry.clone();
    invalid_entry["id"] = json!("Bad");
    duplicate_before_invalid["entries"] = json!([first_entry.clone(), first_entry, invalid_entry]);
    assert_eq!(
        label(write_lock_text(
            &mut orch,
            &clock,
            ALPHA,
            &duplicate_before_invalid.to_string(),
            &redactor
        )),
        "extension_lockfile_id"
    );
    let mut non_object_dependency: Value = serde_json::from_str(LOCKFILE_ALPHA).unwrap();
    non_object_dependency["entries"][0]["dependencies"] = json!(["not-an-object"]);
    assert_eq!(
        label(write_lock_text(
            &mut orch,
            &clock,
            ALPHA,
            &non_object_dependency.to_string(),
            &redactor
        )),
        "extension_lockfile_dependency"
    );
    let mut invalid_id_with_non_object_dep: Value = serde_json::from_str(LOCKFILE_ALPHA).unwrap();
    invalid_id_with_non_object_dep["entries"][0]["id"] = json!("Bad");
    invalid_id_with_non_object_dep["entries"][0]["dependencies"] = json!(["not-an-object"]);
    assert_eq!(
        label(write_lock_text(
            &mut orch,
            &clock,
            ALPHA,
            &invalid_id_with_non_object_dep.to_string(),
            &redactor
        )),
        "extension_lockfile_id"
    );
    let mut bad_pinned_with_non_object_dep: Value = serde_json::from_str(LOCKFILE_ALPHA).unwrap();
    bad_pinned_with_non_object_dep["entries"][0]["pinned"] = json!("yes");
    bad_pinned_with_non_object_dep["entries"][0]["dependencies"] = json!(["not-an-object"]);
    assert_eq!(
        label(write_lock_text(
            &mut orch,
            &clock,
            ALPHA,
            &bad_pinned_with_non_object_dep.to_string(),
            &redactor
        )),
        "extension_lockfile_field"
    );
    let mut missing_dependency_key: Value = serde_json::from_str(LOCKFILE_ALPHA).unwrap();
    missing_dependency_key["entries"][0]["dependencies"] = json!([{
        "id": "beta-planner",
        "version": "2.1.0"
    }]);
    assert_eq!(
        label(write_lock_text(
            &mut orch,
            &clock,
            ALPHA,
            &missing_dependency_key.to_string(),
            &redactor
        )),
        "extension_lockfile_missing_key"
    );

    // Redaction fails closed before lockfile parsing.
    let failing = FailingRedactor;
    let changing = ChangingRedactor;
    for bad in [
        &failing as &dyn PayloadRedactor,
        &changing as &dyn PayloadRedactor,
    ] {
        assert_eq!(
            label(write_lock_text(&mut orch, &clock, ALPHA, "{not json", bad)),
            "extension_redaction"
        );
    }

    // Field-selective redaction checks: lock entries, revisions, stored cache
    // identities and current/candidate manifests are all covered.
    orch.cache_extension_package(&alpha, "owner", &clock, &redactor)
        .unwrap();
    assert_eq!(
        label(write_lock_text(
            &mut orch,
            &clock,
            ALPHA,
            LOCKFILE_ALPHA,
            &token_redactor("rev-alpha-1")
        )),
        "extension_redaction"
    );
    write_lock_text(&mut orch, &clock, ALPHA, LOCKFILE_ALPHA, &redactor).unwrap();
    assert_eq!(
        label(orch.reproduce_extension_lockfile(
            &ExtensionReproduceRequest {
                project_id: ALPHA,
                actor: "owner",
            },
            &clock,
            &token_redactor("rev-alpha-1"),
        )),
        "extension_redaction"
    );
    assert_eq!(
        label(orch.rollback_extension_lockfile(
            &ExtensionRollbackRequest {
                project_id: ALPHA,
                to_revision: 1,
                approval_ref: "approval-rollback-1",
                actor: "owner",
            },
            &extension_authority(),
            &clock,
            &token_redactor("rev-alpha-1"),
        )),
        "extension_redaction"
    );
    reproduce(&mut orch, &clock, ALPHA).unwrap();
    let alpha_key = project_key("alpha-review", "1.0.0");
    assert_eq!(
        label(orch.preview_extension_update(
            &ExtensionUpdatePreviewRequest {
                project_id: ALPHA,
                key: alpha_key,
                candidate: &next,
            },
            &token_redactor("diff-reader"),
        )),
        "extension_redaction"
    );
    assert_eq!(
        label(orch.preview_extension_update(
            &ExtensionUpdatePreviewRequest {
                project_id: ALPHA,
                key: alpha_key,
                candidate: &next,
            },
            &token_redactor("EXAMPLE_API"),
        )),
        "extension_redaction"
    );
    assert_eq!(
        label(orch.check_extension_updates(
            &ExtensionUpdateCheckRequest {
                project_id: ALPHA,
                candidates: std::slice::from_ref(&next),
                actor: "owner",
            },
            &clock,
            &token_redactor("diff-reader"),
        )),
        "extension_redaction"
    );
    assert_eq!(
        label(orch.check_extension_updates(
            &ExtensionUpdateCheckRequest {
                project_id: ALPHA,
                candidates: std::slice::from_ref(&next),
                actor: "owner",
            },
            &clock,
            &token_redactor("EXAMPLE_API"),
        )),
        "extension_redaction"
    );
    assert!(
        orch.list_extension_update_notifications(ALPHA, 8)
            .unwrap()
            .is_empty()
    );
}

#[test]
fn new_tables_constraints_atomicity_and_tampered_rows_fail_closed() {
    let dir = tempfile::tempdir().unwrap();
    let (mut orch, clock, db_path) = open_fresh(dir.path(), "constraints.sqlite");
    let redactor = Redactor::empty();
    let alpha = snap(SKILL_ALPHA);
    let next = snap(SKILL_ALPHA_NEXT);

    // Raw-insert CHECK, UNIQUE, FK and STRICT constraints of the five new tables.
    {
        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch("PRAGMA foreign_keys = ON;").unwrap();
        let digest = "a".repeat(64);
        let bad = |sql: &str| conn.execute(sql, []).is_err();
        assert!(bad(&format!(
            "INSERT INTO extension_cache_entries (extension_id, version, integrity_digest, permission_digest, extension_type, manifest_json, instruction_body, rendition_digest, file_count, cached_by, cached_at) VALUES ('alpha-review','1.0.0','{digest}','{digest}','skill','{{}}','', 'short', 0, 'owner', 1)"
        )));
        assert!(bad(&format!(
            "INSERT INTO extension_cache_entries (extension_id, version, integrity_digest, permission_digest, extension_type, manifest_json, instruction_body, rendition_digest, file_count, cached_by, cached_at) VALUES ('alpha-review','1.0.0','{digest}','{digest}','skill','{{}}','', '{digest}', 'not-an-integer', 'owner', 1)"
        )));
        // Orphan cache file violates the composite foreign key.
        assert!(bad(&format!(
            "INSERT INTO extension_cache_files (extension_id, version, integrity_digest, path, size_bytes, sha256, kind) VALUES ('alpha-review','1.0.0','{digest}','SKILL.md',1,'{digest}','instructions')"
        )));
        conn.execute(&format!(
            "INSERT INTO extension_cache_entries (extension_id, version, integrity_digest, permission_digest, extension_type, manifest_json, instruction_body, rendition_digest, file_count, cached_by, cached_at) VALUES ('alpha-review','1.0.0','{digest}','{digest}','skill','{{}}','', '{digest}', 1, 'owner', 1)"
        ), []).unwrap();
        conn.execute(&format!(
            "INSERT INTO extension_cache_files (extension_id, version, integrity_digest, path, size_bytes, sha256, kind) VALUES ('alpha-review','1.0.0','{digest}','SKILL.md',1,'{digest}','instructions')"
        ), []).unwrap();
        assert!(bad(&format!(
            "INSERT INTO extension_cache_files (extension_id, version, integrity_digest, path, size_bytes, sha256, kind) VALUES ('alpha-review','1.0.0','{digest}','other.md',1,'{digest}','bogus')"
        )));
        assert!(bad(&format!(
            "INSERT INTO extension_lock_revisions (project_id, revision, lock_json, revision_digest, written_by, created_at) VALUES ('project-alpha', 0, '{{}}', '{digest}', 'owner', 1)"
        )));
        assert!(bad(
            "INSERT INTO extension_version_blocks (block_scope, project_id, extension_id, version, integrity_digest, reason, blocked_by, blocked_at) VALUES ('global', 'project-alpha', 'alpha-review', '1.0.0', '', 'hold', 'owner', 1)"
        ));
        assert!(bad(
            "INSERT INTO extension_version_blocks (block_scope, project_id, extension_id, version, integrity_digest, reason, blocked_by, blocked_at) VALUES ('project', '', 'alpha-review', '1.0.0', '', 'hold', 'owner', 1)"
        ));
        assert!(bad(&format!(
            "INSERT INTO extension_update_notifications (project_id, extension_id, from_version, to_version, integrity_digest, permission_digest, permission_diff_json, checked_by, created_at) VALUES ('project-alpha', 'alpha-review', '1.0.0', '1.1.0', 'short', '{digest}', '{{}}', 'owner', 1)"
        )));
        assert!(bad(
            "INSERT INTO extension_update_notifications (project_id, extension_id, from_version, to_version, integrity_digest, permission_digest, permission_diff_json, checked_by, created_at) VALUES ('', 'alpha-review', '1.0.0', '1.1.0', 'a', 'a', '{}', 'owner', 1)"
        ));
    }

    // Abort triggers prove every new state-changing API rolls back its rows and
    // audit row together.
    fn abort_trigger(conn: &Connection, decision: &str) {
        conn.execute_batch(&format!(
            "CREATE TRIGGER test_abort_{decision} BEFORE INSERT ON extension_audit
             WHEN NEW.decision = '{decision}'
             BEGIN SELECT RAISE(ABORT, 'forced_{decision}'); END;"
        ))
        .unwrap();
    }
    fn drop_trigger(conn: &Connection, decision: &str) {
        conn.execute_batch(&format!("DROP TRIGGER test_abort_{decision};"))
            .unwrap();
    }
    let counts = |conn: &Connection| -> (i64, i64, i64, i64, i64, i64) {
        (
            conn.query_row("SELECT COUNT(*) FROM extension_cache_entries", [], |r| {
                r.get(0)
            })
            .unwrap(),
            conn.query_row("SELECT COUNT(*) FROM extension_lock_revisions", [], |r| {
                r.get(0)
            })
            .unwrap(),
            conn.query_row("SELECT COUNT(*) FROM extension_version_blocks", [], |r| {
                r.get(0)
            })
            .unwrap(),
            conn.query_row(
                "SELECT COUNT(*) FROM extension_update_notifications",
                [],
                |r| r.get(0),
            )
            .unwrap(),
            conn.query_row("SELECT COUNT(*) FROM extension_installs", [], |r| r.get(0))
                .unwrap(),
            conn.query_row("SELECT COUNT(*) FROM extension_audit", [], |r| r.get(0))
                .unwrap(),
        )
    };
    // cache
    orch.cache_extension_package(&alpha, "owner", &clock, &redactor)
        .unwrap();
    {
        let conn = Connection::open(&db_path).unwrap();
        abort_trigger(&conn, "cache");
    }
    let before = counts(&Connection::open(&db_path).unwrap());
    assert!(
        orch.cache_extension_package(&next, "owner", &clock, &redactor)
            .is_err()
    );
    assert_eq!(counts(&Connection::open(&db_path).unwrap()), before);
    drop_trigger(&Connection::open(&db_path).unwrap(), "cache");
    // lock write
    write_lock(
        &mut orch,
        &clock,
        ALPHA,
        &lock_for(vec![lock_entry(&alpha, None, false)]),
    )
    .unwrap();
    {
        let conn = Connection::open(&db_path).unwrap();
        abort_trigger(&conn, "lock");
    }
    let before = counts(&Connection::open(&db_path).unwrap());
    let next_only = lock_for(vec![lock_entry(&next, None, false)]);
    assert!(write_lock(&mut orch, &clock, ALPHA, &next_only).is_err());
    assert_eq!(counts(&Connection::open(&db_path).unwrap()), before);
    drop_trigger(&Connection::open(&db_path).unwrap(), "lock");
    // block
    {
        let conn = Connection::open(&db_path).unwrap();
        abort_trigger(&conn, "block");
    }
    let before = counts(&Connection::open(&db_path).unwrap());
    assert!(
        orch.block_extension_version(
            &ExtensionBlockRequest {
                target: InstallTarget::Project(ALPHA),
                extension_id: "alpha-review",
                version: "1.0.0",
                integrity_digest: None,
                reason: "hold",
                actor: "owner",
            },
            &clock,
            &redactor,
        )
        .is_err()
    );
    assert_eq!(counts(&Connection::open(&db_path).unwrap()), before);
    drop_trigger(&Connection::open(&db_path).unwrap(), "block");
    // reproduce
    {
        let conn = Connection::open(&db_path).unwrap();
        abort_trigger(&conn, "reproduce");
    }
    let before = counts(&Connection::open(&db_path).unwrap());
    assert!(reproduce(&mut orch, &clock, ALPHA).is_err());
    assert_eq!(counts(&Connection::open(&db_path).unwrap()), before);
    drop_trigger(&Connection::open(&db_path).unwrap(), "reproduce");
    reproduce(&mut orch, &clock, ALPHA).unwrap();
    // notify
    {
        let conn = Connection::open(&db_path).unwrap();
        abort_trigger(&conn, "notify");
    }
    let before = counts(&Connection::open(&db_path).unwrap());
    assert!(
        orch.check_extension_updates(
            &ExtensionUpdateCheckRequest {
                project_id: ALPHA,
                candidates: std::slice::from_ref(&next),
                actor: "owner",
            },
            &clock,
            &redactor,
        )
        .is_err()
    );
    assert_eq!(counts(&Connection::open(&db_path).unwrap()), before);
    drop_trigger(&Connection::open(&db_path).unwrap(), "notify");
    let checked = orch
        .check_extension_updates(
            &ExtensionUpdateCheckRequest {
                project_id: ALPHA,
                candidates: std::slice::from_ref(&next),
                actor: "owner",
            },
            &clock,
            &redactor,
        )
        .unwrap();
    assert_eq!(checked.recorded, 1);

    // Tampered stored rows fail closed with extension_payload on read.
    {
        let conn = Connection::open(&db_path).unwrap();
        conn.execute(
            "UPDATE extension_update_notifications SET permission_diff_json =
             '{\"added_credentials\":[],\"added_permissions\":[],\"added_tools\":[],\"permission_increase\":true,\"removed_credentials\":[],\"removed_permissions\":[],\"removed_tools\":[]}'",
            [],
        )
        .unwrap();
    }
    assert_eq!(
        label(orch.list_extension_update_notifications(ALPHA, 8)),
        "extension_payload"
    );
    orch.block_extension_version(
        &ExtensionBlockRequest {
            target: InstallTarget::Project(ALPHA),
            extension_id: "alpha-review",
            version: "1.0.0",
            integrity_digest: None,
            reason: "hold",
            actor: "owner",
        },
        &clock,
        &redactor,
    )
    .unwrap();
    {
        let conn = Connection::open(&db_path).unwrap();
        conn.execute(
            "UPDATE extension_version_blocks SET version = 'bad-version'",
            [],
        )
        .unwrap();
    }
    assert_eq!(
        label(orch.list_extension_blocks(ALPHA, 8)),
        "extension_payload"
    );

    // Tampered cache file metadata and instruction body fail closed.
    let tamper_dir = tempfile::tempdir().unwrap();
    let (mut tamper, clock_t, tamper_path) = open_fresh(tamper_dir.path(), "cache-tamper.sqlite");
    let beta = snap(SKILL_BETA);
    tamper
        .cache_extension_package(&beta, "owner", &clock_t, &redactor)
        .unwrap();
    {
        let conn = Connection::open(&tamper_path).unwrap();
        conn.execute(
            "UPDATE extension_cache_files SET sha256 = ?1 WHERE extension_id = 'beta-planner'",
            rusqlite::params!["z".repeat(64)],
        )
        .unwrap();
    }
    assert_eq!(
        label(tamper.get_extension_cache_entry("beta-planner", "2.1.0", &beta.integrity_digest)),
        "extension_payload"
    );
    let tamper2_dir = tempfile::tempdir().unwrap();
    let (mut tamper2, clock_t2, tamper2_path) =
        open_fresh(tamper2_dir.path(), "cache-body-tamper.sqlite");
    tamper2
        .cache_extension_package(&beta, "owner", &clock_t2, &redactor)
        .unwrap();
    {
        let conn = Connection::open(&tamper2_path).unwrap();
        conn.execute(
            "UPDATE extension_cache_entries SET instruction_body = instruction_body || 'tampered'",
            [],
        )
        .unwrap();
    }
    assert_eq!(
        label(tamper2.get_extension_cache_entry("beta-planner", "2.1.0", &beta.integrity_digest)),
        "extension_payload"
    );
    assert_eq!(
        label(tamper2.list_extension_cache_entries(8)),
        "extension_payload"
    );

    // A schema-27 database with all extension tables dropped fails the probe.
    let probe_dir = tempfile::tempdir().unwrap();
    let (probe, _, probe_path) = open_fresh(probe_dir.path(), "dropped-all.sqlite");
    drop(probe);
    {
        let conn = Connection::open(&probe_path).unwrap();
        conn.execute_batch(
            "DROP TABLE extension_cache_files;
             DROP TABLE extension_cache_entries;
             DROP TABLE extension_update_notifications;
             DROP TABLE extension_version_blocks;
             DROP TABLE extension_lock_revisions;
             DROP TABLE extension_files;
             DROP TABLE extension_reviews;
             DROP TABLE extension_activations;
             DROP TABLE extension_audit;
             DROP TABLE extension_installs;",
        )
        .unwrap();
    }
    let probe_db = impkeeper_storage::Database::open(&probe_path).unwrap();
    assert_eq!(
        label(
            probe_db
                .has_extension_schema()
                .map_err(OrchestratorError::Storage)
        ),
        "extension_schema"
    );
}

#[test]
fn preview_guards_global_fallback_and_rollback_refusals() {
    let dir = tempfile::tempdir().unwrap();
    let (mut orch, clock, db_path) = open_fresh(dir.path(), "guards.sqlite");
    let redactor = Redactor::empty();
    let alpha = snap(SKILL_ALPHA);
    let next = snap(SKILL_ALPHA_NEXT);
    let beta = snap(SKILL_BETA);
    let alpha_key = project_key("alpha-review", "1.0.0");

    // Missing current install is refused with extension_not_found.
    assert_eq!(
        label(orch.preview_extension_update(
            &ExtensionUpdatePreviewRequest {
                project_id: ALPHA,
                key: alpha_key,
                candidate: &next,
            },
            &redactor,
        )),
        "extension_not_found"
    );
    orch.install_extension_package(
        &ExtensionInstallRequest {
            target: InstallTarget::Project(ALPHA),
            snapshot: &alpha,
            actor: "owner",
        },
        &clock,
        &redactor,
    )
    .unwrap();
    // Cross-id preview is refused with the fixed target label.
    assert_eq!(
        label(orch.preview_extension_update(
            &ExtensionUpdatePreviewRequest {
                project_id: ALPHA,
                key: alpha_key,
                candidate: &beta,
            },
            &redactor,
        )),
        "extension_update_target"
    );
    // Incompatible candidate platform is reported, not silently upgraded.
    let mut manifest = manifest_value(
        "alpha-review",
        "1.2.0",
        &[],
        &["diff-reader"],
        &[("file_read", "src/**")],
        &[],
    );
    manifest["compatibility"]["platforms"] = json!(["windows"]);
    let windows_manifest = parse_manifest_value(&manifest).unwrap();
    let windows = PackageSnapshot::assemble(
        windows_manifest,
        "---\nname: alpha-review\ndescription: synthetic lockfile test skill\nversion: 1.2.0\n---\n# win\n",
        &[],
    );
    let windows_preview = orch
        .preview_extension_update(
            &ExtensionUpdatePreviewRequest {
                project_id: ALPHA,
                key: alpha_key,
                candidate: &windows,
            },
            &redactor,
        )
        .unwrap();
    assert!(!windows_preview.compatible);

    // Update check falls back to a visible global install for the current manifest.
    let fallback_dir = tempfile::tempdir().unwrap();
    let (mut fallback, clock_f, _) = open_fresh(fallback_dir.path(), "global-fallback.sqlite");
    fallback
        .install_extension_package(
            &ExtensionInstallRequest {
                target: InstallTarget::Global,
                snapshot: &alpha,
                actor: "owner",
            },
            &clock_f,
            &redactor,
        )
        .unwrap();
    write_lock(
        &mut fallback,
        &clock_f,
        ALPHA,
        &lock_for(vec![lock_entry(&alpha, None, false)]),
    )
    .unwrap();
    let checked = fallback
        .check_extension_updates(
            &ExtensionUpdateCheckRequest {
                project_id: ALPHA,
                candidates: std::slice::from_ref(&next),
                actor: "owner",
            },
            &clock_f,
            &redactor,
        )
        .unwrap();
    assert_eq!(checked.recorded, 1);
    assert_eq!(
        fallback
            .list_extension_update_notifications(ALPHA, 8)
            .unwrap()
            .len(),
        1
    );

    // Rollback refuses a blocked target entry without appending a revision.
    let block_dir = tempfile::tempdir().unwrap();
    let (mut blocked, clock_b, _) = open_fresh(block_dir.path(), "rollback-blocked.sqlite");
    blocked
        .cache_extension_package(&alpha, "owner", &clock_b, &redactor)
        .unwrap();
    blocked
        .cache_extension_package(&next, "owner", &clock_b, &redactor)
        .unwrap();
    write_lock(
        &mut blocked,
        &clock_b,
        ALPHA,
        &lock_for(vec![lock_entry(&alpha, None, false)]),
    )
    .unwrap();
    write_lock(
        &mut blocked,
        &clock_b,
        ALPHA,
        &lock_for(vec![lock_entry(&next, None, false)]),
    )
    .unwrap();
    blocked
        .block_extension_version(
            &ExtensionBlockRequest {
                target: InstallTarget::Project(ALPHA),
                extension_id: "alpha-review",
                version: "1.0.0",
                integrity_digest: None,
                reason: "hold",
                actor: "owner",
            },
            &clock_b,
            &redactor,
        )
        .unwrap();
    assert_eq!(
        label(blocked.rollback_extension_lockfile(
            &ExtensionRollbackRequest {
                project_id: ALPHA,
                to_revision: 1,
                approval_ref: "approval-rollback-1",
                actor: "owner",
            },
            &extension_authority(),
            &clock_b,
            &redactor,
        )),
        "extension_version_blocked"
    );
    assert_eq!(
        blocked
            .list_extension_lock_revisions(ALPHA, 8)
            .unwrap()
            .len(),
        2
    );

    // Rollback revalidates the dependency closure of the stored lock payload.
    let deps_dir = tempfile::tempdir().unwrap();
    let (mut deps, clock_d, deps_path) = open_fresh(deps_dir.path(), "rollback-deps.sqlite");
    deps.cache_extension_package(&alpha, "owner", &clock_d, &redactor)
        .unwrap();
    write_lock(
        &mut deps,
        &clock_d,
        ALPHA,
        &lock_for(vec![lock_entry(&alpha, None, false)]),
    )
    .unwrap();
    let mut missing_dep = lock_for(vec![lock_entry(&alpha, None, false)]);
    missing_dep.entries[0].dependencies.push(LockDependency {
        id: "missing-dep".into(),
        version: SemVer::parse("1.0.0").unwrap(),
        integrity_digest: "a".repeat(64),
    });
    let bad_json = missing_dep.canonical_json();
    let bad_digest = missing_dep.revision_digest();
    {
        let conn = Connection::open(&deps_path).unwrap();
        conn.execute_batch("DROP TRIGGER extension_lock_revisions_no_update;")
            .unwrap();
        let rows = conn
            .execute(
                "UPDATE extension_lock_revisions SET lock_json = ?1, revision_digest = ?2
                 WHERE project_id = 'project-alpha' AND revision = 1",
                rusqlite::params![bad_json, bad_digest],
            )
            .unwrap();
        assert_eq!(rows, 1);
        conn.execute_batch(
            "CREATE TRIGGER extension_lock_revisions_no_update
             BEFORE UPDATE ON extension_lock_revisions
             BEGIN SELECT RAISE(ABORT, 'extension_lock_revisions_append_only'); END;",
        )
        .unwrap();
    }
    assert_eq!(
        label(deps.rollback_extension_lockfile(
            &ExtensionRollbackRequest {
                project_id: ALPHA,
                to_revision: 1,
                approval_ref: "approval-rollback-1",
                actor: "owner",
            },
            &extension_authority(),
            &clock_d,
            &redactor,
        )),
        "extension_dependency_missing"
    );
    assert_eq!(
        deps.list_extension_lock_revisions(ALPHA, 8).unwrap().len(),
        1
    );
    let _ = db_path;
}

#[test]
fn lockfile_write_and_rollback_approvals_are_bound_and_not_consumed() {
    let dir = tempfile::tempdir().unwrap();
    let (mut orch, clock, db_path) = open_fresh(dir.path(), "lock-approval.sqlite");
    let (_alpha, next) = cache_alpha_and_next(&mut orch, &clock);
    let store = extension_approvals();
    let lock1 = impkeeper_extensions::parse_lockfile(LOCKFILE_ALPHA).unwrap();
    let write_binding = lockfile_write_approval_binding(ALPHA, &lock1.revision_digest());
    let write_scope = extension_approval_scope(&write_binding);
    let approve =
        |scope: &impkeeper_security::approvals::ApprovalScope, one_time: bool| -> String {
            let id = store.submit(scope.clone(), None, one_time).unwrap();
            let principal = reject_model_authority("owner").unwrap();
            let proof = OwnerProof::from_authenticated_session(&principal, "test-session", NOW);
            store.approve(&id, scope, "owner", Some(&proof)).unwrap();
            id
        };
    let revisions = || count_query(&db_path, "SELECT COUNT(*) FROM extension_lock_revisions");
    let audits = || count_query(&db_path, "SELECT COUNT(*) FROM extension_audit");
    let write_with = |orch: &mut Orchestrator, text: &str, approval_ref: &str| {
        label(orch.write_extension_lockfile(
            &ExtensionLockfileRequest {
                project_id: ALPHA,
                lockfile_json: text,
                approval_ref: Some(approval_ref),
                actor: "owner",
            },
            &extension_authority(),
            &clock,
            &Redactor::empty(),
        ))
    };
    let audit_baseline = audits();
    let pending_id = store.submit(write_scope.clone(), None, false).unwrap();
    assert_eq!(
        write_with(&mut orch, LOCKFILE_ALPHA, &pending_id),
        "extension_approval_pending"
    );
    assert_eq!(revisions(), 0);
    assert_eq!(audits(), audit_baseline);
    assert_eq!(
        write_with(
            &mut orch,
            LOCKFILE_ALPHA,
            &approved_extension_approval(&lockfile_write_approval_binding(ALPHA, &"0".repeat(64),))
        ),
        "extension_approval_mismatch"
    );
    assert_eq!(revisions(), 0);
    assert_eq!(audits(), audit_baseline);
    assert!(matches!(
        store.get(&pending_id).unwrap().status,
        impkeeper_security::approvals::ApprovalStatus::Pending
    ));

    let first_id = approve(&write_scope, true);
    let first = orch
        .write_extension_lockfile(
            &ExtensionLockfileRequest {
                project_id: ALPHA,
                lockfile_json: LOCKFILE_ALPHA,
                approval_ref: Some(&first_id),
                actor: "owner",
            },
            &extension_authority(),
            &clock,
            &Redactor::empty(),
        )
        .unwrap();
    assert_eq!(first.record.revision, 1);
    assert!(matches!(
        store.get(&first_id).unwrap().status,
        impkeeper_security::approvals::ApprovalStatus::Approved { .. }
    ));
    let lock2 = lock_for(vec![lock_entry(&next, Some("rev-alpha-2"), true)]);
    let lock2_text = lock2.canonical_json();
    let second_id = approved_extension_approval(&lockfile_write_approval_binding(
        ALPHA,
        &lock2.revision_digest(),
    ));
    let second = orch
        .write_extension_lockfile(
            &ExtensionLockfileRequest {
                project_id: ALPHA,
                lockfile_json: &lock2_text,
                approval_ref: Some(&second_id),
                actor: "owner",
            },
            &extension_authority(),
            &clock,
            &Redactor::empty(),
        )
        .unwrap();
    assert_eq!(second.record.revision, 2);
    assert_eq!(revisions(), 2);
    let audit_before = audits();

    let rollback_binding = lockfile_rollback_approval_binding(ALPHA, 1);
    let rollback_scope = extension_approval_scope(&rollback_binding);
    let pending_rollback = store.submit(rollback_scope.clone(), None, false).unwrap();
    let rollback_with = |orch: &mut Orchestrator, approval_ref: &str| {
        label(orch.rollback_extension_lockfile(
            &ExtensionRollbackRequest {
                project_id: ALPHA,
                to_revision: 1,
                approval_ref,
                actor: "owner",
            },
            &extension_authority(),
            &clock,
            &Redactor::empty(),
        ))
    };
    assert_eq!(
        rollback_with(&mut orch, &pending_rollback),
        "extension_approval_pending"
    );
    assert_eq!(
        rollback_with(
            &mut orch,
            &approved_extension_approval(&lockfile_rollback_approval_binding(ALPHA, 2))
        ),
        "extension_approval_mismatch"
    );
    assert_eq!(revisions(), 2);
    assert_eq!(audits(), audit_before);
    assert!(matches!(
        store.get(&pending_rollback).unwrap().status,
        impkeeper_security::approvals::ApprovalStatus::Pending
    ));

    let rollback_id = approve(&rollback_scope, true);
    orch.rollback_extension_lockfile(
        &ExtensionRollbackRequest {
            project_id: ALPHA,
            to_revision: 1,
            approval_ref: &rollback_id,
            actor: "owner",
        },
        &extension_authority(),
        &clock,
        &Redactor::empty(),
    )
    .unwrap();
    assert_eq!(revisions(), 3);
    assert!(matches!(
        store.get(&rollback_id).unwrap().status,
        impkeeper_security::approvals::ApprovalStatus::Approved { .. }
    ));
}
