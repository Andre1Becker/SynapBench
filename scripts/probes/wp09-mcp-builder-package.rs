// Standalone evidence probe: published skill directory with reference and
// script files -> ImpKeeper package via the recorded skill adapter rules.
// See "Published-directory package check: Anthropic mcp-builder" in the WP09
// brief for invocation.
// Arguments: <directory holding the pinned mcp-builder files> <fresh scratch dir>.
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use impkeeper_core::clock::FixedClock;
use impkeeper_core::ids::DeterministicRandom;
use impkeeper_core::redaction::Redactor;
use impkeeper_extensions::approval::{activation_approval_binding, review_approval_binding};
use impkeeper_extensions::{
    ActivationKind, CatalogFilter, FileKind, PackageSnapshot, content_sha256, estimate_tokens,
    manifest_activation_kind, parse_manifest, parse_skill_md, validate_package, worker_entry_point,
};
use impkeeper_orchestrator::{
    ExtensionActivationRequest, ExtensionAuthority, ExtensionInstallRequest, ExtensionKey,
    ExtensionReviewRequest, InstallScope, InstallState, InstallTarget, Orchestrator,
    OrchestratorError, ScopeContext, ScopeRef, extension_approval_scope,
};
use impkeeper_security::approvals::{ApprovalStore, OwnerProof, reject_model_authority};

/// Pinned anthropics/skills c82f95bc9d46711013adb11f692bcd915f559ce0,
/// `skills/mcp-builder`: every published file with its SHA-256.
const PINNED: [(&str, &str); 11] = [
    (
        "LICENSE.txt",
        "bc6b3af2f331cbc7fb0da1344efb2cbe5877a31498b4d70dbc7000f3405a1362",
    ),
    (
        "SKILL.md",
        "b483b56d6673134497e45489c317f26ae0f1429c194db0297e43073e17e6748c",
    ),
    (
        "reference/evaluation.md",
        "8c99479f8a2d22a636c38e274537aac3610879e26f34e0709825077c4576f427",
    ),
    (
        "reference/mcp_best_practices.md",
        "80fb4369a349447cf18ecdd7494fe7938b6065377e9f08c077cec411093a3007",
    ),
    (
        "reference/node_mcp_server.md",
        "ee3c95d812e450f6168b734390d0c9ef6f8ebeef041d73a122c972dfbd4d476a",
    ),
    (
        "reference/node_mcp_server_v2.md",
        "49b2fe48f33910b743ae3a56353fffa5d5f252f531053f24f2da4e5914c0d3aa",
    ),
    (
        "reference/python_mcp_server.md",
        "2da52f77e675191014ca2e146a4b95aa04d0ca7dd7e2b100322df15ade685e80",
    ),
    (
        "scripts/connections.py",
        "9403668a2041568772082a8b334122c1f88daf0541fb393af4522d0094a47a6e",
    ),
    (
        "scripts/evaluation.py",
        "49ed1d17cdce5da101b210197740713f49b935c29d4f339542a14b132658e6f7",
    ),
    (
        "scripts/example_evaluation.xml",
        "9272b348ddcc4b06ba562367ccd0770e018158c0068ac5116d5e34aaeff8777a",
    ),
    (
        "scripts/requirements.txt",
        "d5d7558b2368ecea9dfeed7d1fbc71ee9e0750bebd1282faa527d528a344c3c7",
    ),
];
/// The Apache License 2.0 text the host recognises as `Apache-2.0` (the same
/// file is published in `skills/brand-guidelines`).
const APACHE_2_0_SHA256: &str = "bc6b3af2f331cbc7fb0da1344efb2cbe5877a31498b4d70dbc7000f3405a1362";
const PROJECT: &str = "project-probe";
const NOW: i64 = 1_800_000_000;

/// Adapter rule A3: file kind from the first path segment.
fn classify(path: &str) -> FileKind {
    if path == "SKILL.md" {
        return FileKind::Instructions;
    }
    match path.split('/').next() {
        Some("reference" | "references") if path.contains('/') => FileKind::Reference,
        Some("scripts") if path.contains('/') => FileKind::Script,
        Some("templates") if path.contains('/') => FileKind::Template,
        Some("assets") if path.contains('/') => FileKind::Asset,
        _ => FileKind::Other,
    }
}

fn walk(root: &Path, dir: &Path, out: &mut Vec<String>) {
    for entry in std::fs::read_dir(dir).expect("list directory") {
        let entry = entry.expect("entry");
        let kind = entry.file_type().expect("file type");
        assert!(!kind.is_symlink(), "symlinks are refused by the adapter");
        if kind.is_dir() {
            walk(root, &entry.path(), out);
        } else {
            let relative = entry.path();
            let relative = relative.strip_prefix(root).expect("relative path");
            out.push(relative.to_str().expect("utf-8 path").replace('\\', "/"));
        }
    }
}

fn read_tree(root: &Path) -> BTreeMap<String, Vec<u8>> {
    let mut paths = Vec::new();
    walk(root, root, &mut paths);
    paths
        .into_iter()
        .map(|path| {
            let bytes = std::fs::read(root.join(&path)).expect("read file");
            (path, bytes)
        })
        .collect()
}

fn copy_tree(files: &BTreeMap<String, Vec<u8>>, target: &Path) {
    for (path, bytes) in files {
        let destination = target.join(path);
        std::fs::create_dir_all(destination.parent().expect("parent")).expect("mkdir");
        std::fs::write(destination, bytes).expect("write copy");
    }
}

fn label<T>(result: Result<T, OrchestratorError>) -> &'static str {
    match result {
        Ok(_) => panic!("expected refusal"),
        Err(error) => error.label(),
    }
}

fn approve(
    store: &ApprovalStore,
    binding: &impkeeper_extensions::approval::ExtensionApprovalBinding,
) -> String {
    let scope = extension_approval_scope(binding);
    let id = store.submit(scope.clone(), None, false).expect("submit");
    let principal = reject_model_authority("owner").expect("owner");
    let proof = OwnerProof::from_authenticated_session(&principal, "probe-session", NOW);
    store
        .approve(&id, &scope, "owner", Some(&proof))
        .expect("approve");
    id
}

/// Up to three distinctive lines (>= 32 bytes after trimming) of a non-SKILL
/// file that do not occur in `SKILL.md`, or the whole trimmed text of a short
/// file; used to prove content is never stored.
fn markers(bytes: &[u8], skill_md: &str) -> Vec<String> {
    let text = String::from_utf8_lossy(bytes);
    let mut found = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.len() >= 32 && !skill_md.contains(line) && !found.iter().any(|f| f == line) {
            found.push(line.to_string());
            if found.len() == 3 {
                break;
            }
        }
    }
    // A short file (for example a 29-byte requirements list) is its own marker.
    let whole = text.trim();
    if found.is_empty() && whole.len() >= 16 && !skill_md.contains(whole) {
        found.push(whole.to_string());
    }
    found
}

fn contains(haystack: &[u8], needle: &str) -> bool {
    let needle = needle.as_bytes();
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

fn main() {
    let mut args = std::env::args_os().skip(1);
    let source = PathBuf::from(args.next().expect("source directory"));
    let scratch = PathBuf::from(args.next().expect("scratch directory"));
    assert!(
        !scratch.exists(),
        "scratch directory must be fresh (it holds the staging copy and the database)"
    );

    // 0. Pinned source: exact file list and digests before anything else.
    let published = read_tree(&source);
    let listed: Vec<&str> = published.keys().map(String::as_str).collect();
    let pinned: Vec<&str> = PINNED.iter().map(|(path, _)| *path).collect();
    assert_eq!(listed, pinned, "published file list differs from the pin");
    for (path, digest) in PINNED {
        assert_eq!(content_sha256(&published[path]), digest, "{path} digest");
    }

    // 1. Staging copy: the adapter hashes this copy only, then deletes it
    //    before install, so install, review, activation and load cannot read
    //    any package file from disk.
    let staging = scratch.join("staging");
    copy_tree(&published, &staging);
    let staged = read_tree(&staging);
    let skill_md = String::from_utf8(staged["SKILL.md"].clone()).expect("utf-8 SKILL.md");
    let (front, body) = parse_skill_md(&skill_md).expect("frontmatter");

    // 2. Adapter rules A1-A6 (recorded in the extension contract).
    let mut by_kind: BTreeMap<&str, usize> = BTreeMap::new();
    let inventory: Vec<(String, FileKind, Vec<u8>)> = staged
        .iter()
        .filter(|(path, _)| path.as_str() != "SKILL.md")
        .map(|(path, bytes)| {
            let kind = classify(path);
            *by_kind.entry(kind.as_str()).or_default() += 1;
            (path.clone(), kind, bytes.clone())
        })
        .collect();
    assert_eq!(
        by_kind,
        BTreeMap::from([("other", 1), ("reference", 5), ("script", 4)])
    );
    assert_eq!(content_sha256(&staged["LICENSE.txt"]), APACHE_2_0_SHA256);
    let context_tokens = estimate_tokens(body.len());
    let adapter = |license: &str, entry_points: &str| {
        let quoted = |text: &str| text.replace('\\', "\\\\").replace('"', "\\\"");
        format!(
            r#"{{"schema_version":1,"id":"{id}","type":"skill","version":"0.0.0","name":"{id}","description":"{description}","license":"{license}","origin":"local_directory","compatibility":{{"min_extension_contract":1,"platforms":["any"]}},"dependencies":[],"entry_points":[{entry_points}],"tools":[],"permissions":[],"credentials":[],"resource_limits":{{"max_context_tokens":{context_tokens},"max_runtime_seconds":0,"max_memory_mb":0}},"config_keys":[],"persistence":"none","activation":{{"languages":[],"phases":[],"roles":[]}}}}"#,
            id = quoted(&front.name),
            description = quoted(&front.description),
            license = quoted(license),
        )
    };
    let instructions_only = r#"{"kind":"instructions","path":"SKILL.md"}"#;
    let verbatim_license = parse_manifest(&adapter(
        front.license.as_deref().expect("license text"),
        instructions_only,
    ))
    .unwrap_err()
    .label();
    assert_eq!(verbatim_license, "extension_text");
    let manifest =
        parse_manifest(&adapter("Apache-2.0", instructions_only)).expect("adapter manifest");
    assert_eq!(
        manifest_activation_kind(&manifest),
        Some(ActivationKind::Skill)
    );
    assert!(worker_entry_point(&manifest).is_none());
    let entries: Vec<(&str, FileKind, &[u8])> = inventory
        .iter()
        .map(|(path, kind, bytes)| (path.as_str(), *kind, bytes.as_slice()))
        .collect();
    let snapshot = PackageSnapshot::assemble(manifest.clone(), &skill_md, &entries);
    let validated = validate_package(&snapshot).expect("validated package");
    assert_eq!(validated.snapshot.files.len(), 11);

    // Controls: script content is bound by its hash, kind is bound by the
    // digest, and only SKILL.md may carry the instructions kind.
    let mut tampered_script = staged["scripts/evaluation.py"].clone();
    tampered_script[0] ^= 0x01;
    let tampered_entries: Vec<(&str, FileKind, &[u8])> = entries
        .iter()
        .map(|(path, kind, bytes)| {
            if *path == "scripts/evaluation.py" {
                (*path, *kind, tampered_script.as_slice())
            } else {
                (*path, *kind, *bytes)
            }
        })
        .collect();
    let mut tampered = PackageSnapshot::assemble(manifest.clone(), &skill_md, &tampered_entries);
    tampered.integrity_digest = snapshot.integrity_digest.clone();
    let tampered_label = validate_package(&tampered).unwrap_err().label();
    assert_eq!(tampered_label, "extension_integrity_mismatch");
    let reclassified_entries: Vec<(&str, FileKind, &[u8])> = entries
        .iter()
        .map(|(path, kind, bytes)| {
            if *path == "scripts/evaluation.py" {
                (*path, FileKind::Other, *bytes)
            } else {
                (*path, *kind, *bytes)
            }
        })
        .collect();
    let reclassified =
        PackageSnapshot::assemble(manifest.clone(), &skill_md, &reclassified_entries);
    assert_ne!(reclassified.integrity_digest, snapshot.integrity_digest);
    let mut relabelled = reclassified.clone();
    relabelled.integrity_digest = snapshot.integrity_digest.clone();
    let relabel_label = validate_package(&relabelled).unwrap_err().label();
    assert_eq!(relabel_label, "extension_integrity_mismatch");
    let wrong_kind_entries: Vec<(&str, FileKind, &[u8])> = entries
        .iter()
        .map(|(path, kind, bytes)| {
            if *path == "scripts/evaluation.py" {
                (*path, FileKind::Instructions, *bytes)
            } else {
                (*path, *kind, *bytes)
            }
        })
        .collect();
    let wrong_kind_label = validate_package(&PackageSnapshot::assemble(
        manifest.clone(),
        &skill_md,
        &wrong_kind_entries,
    ))
    .unwrap_err()
    .label();
    assert_eq!(wrong_kind_label, "extension_file_kind");

    // Snapshot text carries metadata and SKILL.md only, never file content.
    let content_markers: Vec<(String, String)> = staged
        .iter()
        .filter(|(path, _)| path.as_str() != "SKILL.md")
        .flat_map(|(path, bytes)| {
            let found = markers(bytes, &skill_md);
            assert!(!found.is_empty(), "{path} has no distinctive marker line");
            found.into_iter().map(move |line| (path.clone(), line))
        })
        .collect();
    let snapshot_text = snapshot.to_value().to_string();
    for (path, line) in &content_markers {
        assert!(
            !snapshot_text.contains(line.as_str()),
            "{path} content in snapshot"
        );
    }
    std::fs::remove_dir_all(&staging).expect("remove staging copy");
    assert!(!staging.exists());

    // 3. Install into a disposable database: installed_disabled, nothing loadable.
    let db_path = scratch.join("wp09-mcp-builder.sqlite");
    let clock = FixedClock::new(NOW);
    let mut orch = Orchestrator::open(
        Path::new(&db_path),
        &clock,
        &mut DeterministicRandom::new(7),
    )
    .expect("open");
    orch.database_mut().migrate(&clock).expect("migrate");
    let install = orch
        .install_extension_package(
            &ExtensionInstallRequest {
                target: InstallTarget::Project(PROJECT),
                snapshot: &snapshot,
                actor: "owner",
            },
            &clock,
            &Redactor::empty(),
        )
        .expect("install");
    let key = ExtensionKey {
        scope: InstallScope::Project,
        extension_id: "mcp-builder",
        version: "0.0.0",
    };
    let record = orch
        .get_extension_install(PROJECT, &key)
        .expect("install record");
    assert_eq!(record.state, InstallState::InstalledDisabled);
    assert_eq!(record.integrity_digest, validated.integrity_digest);
    let files = orch.list_extension_files(PROJECT, &key).expect("inventory");
    assert_eq!(files.len(), 11);
    for file in &files {
        let pinned = PINNED
            .iter()
            .find(|(path, _)| *path == file.path)
            .expect("pinned path");
        assert_eq!(file.sha256, pinned.1, "{} inventory digest", file.path);
        assert_eq!(file.size, published[&file.path].len() as u64);
        assert_eq!(
            file.kind,
            classify(&file.path),
            "{} inventory kind",
            file.path
        );
    }
    let context = ScopeContext::project(PROJECT);
    let not_active = label(orch.load_extension_instructions(
        &context,
        &key,
        "probe",
        &clock,
        &Redactor::empty(),
    ));
    assert_eq!(not_active, "extension_not_active");
    let approvals = ApprovalStore::new(Box::new(FixedClock::new(NOW)));
    let authority = ExtensionAuthority::new(&approvals);
    let scope = ScopeRef::project(PROJECT);
    let activation_ref = approve(
        &approvals,
        &activation_approval_binding(
            PROJECT,
            key.extension_id,
            key.version,
            "project",
            scope.kind.as_str(),
            &scope.id,
            &record.permission_digest,
        ),
    );
    let unreviewed = label(orch.activate_extension(
        &ExtensionActivationRequest {
            project_id: PROJECT,
            key,
            scope: ScopeRef::project(PROJECT),
            approval_ref: Some(&activation_ref),
            actor: "owner",
        },
        &authority,
        &clock,
        &Redactor::empty(),
    ));
    assert_eq!(unreviewed, "extension_permission_unreviewed");

    // 4. WP02-approved review of the empty permission set, then activation.
    let review_ref = approve(
        &approvals,
        &review_approval_binding(
            PROJECT,
            key.extension_id,
            key.version,
            "project",
            &record.permission_digest,
        ),
    );
    orch.review_extension_permissions(
        &ExtensionReviewRequest {
            project_id: PROJECT,
            key,
            permission_digest: &record.permission_digest,
            approval_ref: &review_ref,
            actor: "owner",
        },
        &authority,
        &clock,
        &Redactor::empty(),
    )
    .expect("review");
    orch.activate_extension(
        &ExtensionActivationRequest {
            project_id: PROJECT,
            key,
            scope,
            approval_ref: Some(&activation_ref),
            actor: "owner",
        },
        &authority,
        &clock,
        &Redactor::empty(),
    )
    .expect("activate");
    let active_only = CatalogFilter {
        only_active: true,
        ..CatalogFilter::default()
    };
    let catalog = orch
        .list_extension_catalog(&context, &active_only)
        .expect("catalog");
    assert_eq!(catalog.len(), 1);
    let loaded = orch
        .load_extension_instructions(&context, &key, "probe", &clock, &Redactor::empty())
        .expect("load");
    assert_eq!(loaded.instructions.as_bytes(), body.as_bytes());
    assert_eq!(loaded.estimated_tokens, context_tokens);
    drop(orch);

    // 5. Database bytes (main file plus any WAL/SHM): no reference, script or
    //    licence content; the stored SKILL.md body is the positive control.
    let mut stored = Vec::new();
    for suffix in ["", "-wal", "-shm"] {
        let path = PathBuf::from(format!("{}{suffix}", db_path.display()));
        if path.exists() {
            stored.extend(std::fs::read(path).expect("read database file"));
        }
    }
    let body_control = body
        .lines()
        .map(str::trim)
        .find(|line| line.len() >= 32)
        .expect("body control line");
    assert!(contains(&stored, body_control), "positive control missing");
    for (path, line) in &content_markers {
        assert!(
            !contains(&stored, line),
            "{path} content stored in the database"
        );
    }

    // 6. The pinned source is unchanged after the run.
    let after = read_tree(&source);
    assert_eq!(after, published, "source directory changed");

    println!(
        "published files: {}; kinds {by_kind:?} + instructions; verbatim frontmatter license -> {verbatim_license}",
        published.len()
    );
    println!(
        "adapter package: activation kind Skill, no worker entry point, max_context_tokens {context_tokens}; integrity {}",
        validated.integrity_digest
    );
    println!(
        "controls: tampered script -> {tampered_label}; script relabelled other -> new digest, under old digest -> {relabel_label}; script as instructions -> {wrong_kind_label}"
    );
    println!(
        "staging copy deleted before install; install: {:?} ({} inventory rows, kinds and digests match, already_installed={}); before review: load -> {not_active}, approved activation -> {unreviewed}",
        record.state,
        files.len(),
        install.already_installed
    );
    println!(
        "after WP02 review+activation: catalog entries {}, loaded {} body bytes unchanged ({} estimated tokens)",
        catalog.len(),
        loaded.instructions.len(),
        loaded.estimated_tokens
    );
    println!(
        "content scan: {} marker lines from 10 non-SKILL files absent from snapshot text and {} database bytes; body control present; source unchanged",
        content_markers.len(),
        stored.len()
    );
}
