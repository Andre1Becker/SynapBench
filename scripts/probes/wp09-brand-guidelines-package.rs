// Standalone evidence probe: published skill directory -> ImpKeeper package.
// See "Published-directory package check" in the WP09 brief for invocation.
// Arguments: <directory holding the pinned SKILL.md and LICENSE.txt> <scratch dir>.
use std::path::Path;

use impkeeper_core::clock::FixedClock;
use impkeeper_core::ids::DeterministicRandom;
use impkeeper_core::redaction::Redactor;
use impkeeper_extensions::approval::{activation_approval_binding, review_approval_binding};
use impkeeper_extensions::{
    CatalogFilter, FileKind, PackageSnapshot, content_sha256, parse_manifest, parse_skill_md,
    validate_package,
};
use impkeeper_orchestrator::{
    ExtensionActivationRequest, ExtensionAuthority, ExtensionInstallRequest, ExtensionKey,
    ExtensionReviewRequest, InstallScope, InstallState, InstallTarget, Orchestrator,
    OrchestratorError, ScopeContext, ScopeRef, extension_approval_scope,
};
use impkeeper_security::approvals::{ApprovalStore, OwnerProof, reject_model_authority};

const SKILL_SHA256: &str = "1120b3769e2985cefb3d25be981b1f914abeba57ae079b83c20c666c164fa9fe";
const LICENSE_SHA256: &str = "bc6b3af2f331cbc7fb0da1344efb2cbe5877a31498b4d70dbc7000f3405a1362";
const PROJECT: &str = "project-probe";
const NOW: i64 = 1_800_000_000;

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

fn main() {
    let mut args = std::env::args_os().skip(1);
    let source = std::path::PathBuf::from(args.next().expect("source directory"));
    let scratch = std::path::PathBuf::from(args.next().expect("scratch directory"));
    let skill_md = std::fs::read_to_string(source.join("SKILL.md")).expect("SKILL.md");
    let license = std::fs::read(source.join("LICENSE.txt")).expect("LICENSE.txt");
    assert_eq!(content_sha256(skill_md.as_bytes()), SKILL_SHA256);
    assert_eq!(content_sha256(&license), LICENSE_SHA256);
    let mut published: Vec<String> = std::fs::read_dir(&source)
        .expect("list source")
        .map(|entry| {
            entry
                .expect("entry")
                .file_name()
                .into_string()
                .expect("utf-8 name")
        })
        .collect();
    published.sort();
    assert_eq!(published, ["LICENSE.txt", "SKILL.md"]);

    // 1. The published directory carries no ImpKeeper manifest; the frontmatter
    //    license sentence is not a manifest license token.
    let (front, body) = parse_skill_md(&skill_md).expect("frontmatter");
    let frontmatter_license = front.license.clone().expect("license text");
    let adapter = |license: &str| {
        let quoted = |text: &str| text.replace('\\', "\\\\").replace('"', "\\\"");
        format!(
            r#"{{"schema_version":1,"id":"{id}","type":"skill","version":"0.0.0","name":"{id}","description":"{description}","license":"{license}","origin":"local_directory","compatibility":{{"min_extension_contract":1,"platforms":["any"]}},"dependencies":[],"entry_points":[{{"kind":"instructions","path":"SKILL.md"}}],"tools":[],"permissions":[],"credentials":[],"resource_limits":{{"max_context_tokens":2000,"max_runtime_seconds":0,"max_memory_mb":0}},"config_keys":[],"persistence":"none","activation":{{"languages":[],"phases":[],"roles":[]}}}}"#,
            id = quoted(&front.name),
            description = quoted(&front.description),
            license = quoted(license),
        )
    };
    let verbatim_license = parse_manifest(&adapter(&frontmatter_license))
        .unwrap_err()
        .label();
    assert_eq!(verbatim_license, "extension_text");

    // 2. Host-authored adapter manifest: Apache-2.0 identified from LICENSE.txt
    //    by the host and an assigned version 0.0.0 (upstream has none).
    let manifest = parse_manifest(&adapter("Apache-2.0")).expect("adapter manifest");
    let snapshot = PackageSnapshot::assemble(
        manifest.clone(),
        &skill_md,
        &[("LICENSE.txt", FileKind::Other, license.as_slice())],
    );
    let validated = validate_package(&snapshot).expect("validated package");
    assert!(
        validated
            .snapshot
            .files
            .iter()
            .any(|f| f.path == "SKILL.md" && f.sha256 == SKILL_SHA256)
    );
    assert!(
        validated
            .snapshot
            .files
            .iter()
            .any(|f| f.path == "LICENSE.txt" && f.sha256 == LICENSE_SHA256)
    );

    // Tampered control: one changed licence byte under the original digest.
    let mut tampered_license = license.clone();
    tampered_license[0] ^= 0x01;
    let mut tampered = PackageSnapshot::assemble(
        manifest,
        &skill_md,
        &[("LICENSE.txt", FileKind::Other, tampered_license.as_slice())],
    );
    tampered.integrity_digest = snapshot.integrity_digest.clone();
    let tampered_label = validate_package(&tampered).unwrap_err().label();
    assert_eq!(tampered_label, "extension_integrity_mismatch");

    // 3. Install into a disposable database: installed_disabled, nothing loadable.
    std::fs::create_dir_all(&scratch).expect("scratch dir");
    let db_path = scratch.join("wp09-brand-guidelines.sqlite");
    assert!(!db_path.exists(), "scratch database must be fresh");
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
        extension_id: "brand-guidelines",
        version: "0.0.0",
    };
    let record = orch
        .get_extension_install(PROJECT, &key)
        .expect("install record");
    assert_eq!(record.state, InstallState::InstalledDisabled);
    assert_eq!(record.integrity_digest, validated.integrity_digest);
    let files = orch.list_extension_files(PROJECT, &key).expect("inventory");
    assert_eq!(files.len(), 2);
    let context = ScopeContext::project(PROJECT);
    let not_active = label(orch.load_extension_instructions(
        &context,
        &key,
        "probe",
        &clock,
        &Redactor::empty(),
    ));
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
    assert_eq!(not_active, "extension_not_active");
    let active_only = CatalogFilter {
        only_active: true,
        ..CatalogFilter::default()
    };
    let active_before = orch
        .list_extension_catalog(&context, &active_only)
        .expect("catalog")
        .len();
    assert_eq!(active_before, 0);

    // 4. WP02-approved permission review, then the same activation succeeds.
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
    let catalog = orch
        .list_extension_catalog(&context, &active_only)
        .expect("catalog");
    assert_eq!(catalog.len(), 1);
    let loaded = orch
        .load_extension_instructions(&context, &key, "probe", &clock, &Redactor::empty())
        .expect("load");
    assert_eq!(loaded.instructions.as_bytes(), body.as_bytes());

    println!("published files: {published:?}; verbatim frontmatter license -> {verbatim_license}");
    println!(
        "adapter package: validated, integrity {}, tampered licence -> {tampered_label}",
        validated.integrity_digest
    );
    println!(
        "install: {:?} ({} inventory rows, already_installed={}); before review: load -> {not_active}, approved activation -> {unreviewed}, active catalog entries {active_before}",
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
}
