//! `impkeeper extension ...`: operator management of local skills in an
//! existing service database (runner contract version 27, ADR 0154).
//!
//! The commands submit approval requests and present decided approvals; they
//! never decide one. The owner decides through the service approval inbox.
//! Every refusal is a fixed label without paths, bodies or secrets.

use std::path::{Path, PathBuf};

use clap::{Args, Subcommand, ValueEnum};
use impkeeper_core::DB_SCHEMA_VERSION;
use impkeeper_core::clock::SystemClock;
use impkeeper_core::redaction::Redactor;
use impkeeper_orchestrator::approval::{activation_approval_binding, review_approval_binding};
use impkeeper_orchestrator::{
    ActivationState, Availability, CatalogEntry, CatalogFilter, ExtensionActivationRecord,
    ExtensionActivationRequest, ExtensionAuthority, ExtensionInstallRecord,
    ExtensionInstallRequest, ExtensionKey, ExtensionReviewRequest, ExtensionScopeChange,
    ExtensionType, InstallScope, InstallTarget, MAX_EXTENSION_LIST, Orchestrator,
    OrchestratorError, ScopeContext, ScopeKind, ScopeRef, extension_approval_scope,
};
use impkeeper_security::approvals::{ApprovalError, ApprovalStore};
use impkeeper_storage::{Database, StorageError};
use rusqlite::ErrorCode;
use serde_json::{Value, json};

use crate::extension_package::{read_manifest, read_package};
use crate::vault_command::existing_regular;

const DATABASE_LABEL: &str = "extension_database";
const SCHEMA_LABEL: &str = "extension_schema";
const BUSY_LABEL: &str = "extension_database_busy";
const STORAGE_LABEL: &str = "extension_storage";
const APPROVAL_STORE_LABEL: &str = "extension_approval_store";

/// Validity bounds of a submitted approval. Extension verification does not
/// consume an approval, so its expiry is the only limit on reuse.
const MIN_EXPIRY_SECONDS: i64 = 60;
const MAX_EXPIRY_SECONDS: i64 = 3600;
/// Pending requests per operation, shared across all projects. Neither this cap
/// nor the reuse of a pending request is atomic across processes: concurrent
/// invocations can exceed the cap or submit the same scope twice.
const MAX_PENDING_APPROVALS: usize = 64;

#[derive(Debug, Args)]
pub struct ExtensionArgs {
    #[command(subcommand)]
    pub command: ExtensionCommand,
}

#[derive(Debug, Subcommand)]
pub enum ExtensionCommand {
    /// Record a local skill directory as installed and disabled (runs nothing).
    Install(InstallArgs),
    /// List installed extensions with their review and availability state.
    List(DatabaseArgs),
    /// Show metadata, requested permissions and file inventory of one install (never the body).
    Inspect(TargetArgs),
    /// Submit a pending approval that the owner decides in the service inbox.
    RequestApproval(RequestApprovalArgs),
    /// Record the permission review with an approved review request.
    Review(ApprovedArgs),
    /// Activate a reviewed skill for the project with an approved activation request.
    Activate(ApprovedArgs),
    /// Print the instruction body of an active skill.
    Load(ActorArgs),
    /// Withdraw the project activation.
    Deactivate(ActorArgs),
    /// Permanently restrict this install in the project.
    Revoke(ActorArgs),
}

#[derive(Debug, Args)]
pub struct DatabaseArgs {
    /// Existing, fully migrated service database.
    #[arg(long)]
    pub db: PathBuf,
    /// Project that owns the install.
    #[arg(long)]
    pub project: String,
}

#[derive(Debug, Args)]
pub struct InstallArgs {
    #[command(flatten)]
    pub database: DatabaseArgs,
    /// Local skill directory containing `SKILL.md`.
    #[arg(long)]
    pub package_dir: PathBuf,
    /// Extension manifest JSON file.
    #[arg(long)]
    pub manifest: PathBuf,
    /// Operator identifier recorded in the extension audit.
    #[arg(long)]
    pub actor: String,
}

#[derive(Debug, Args)]
pub struct TargetArgs {
    #[command(flatten)]
    pub database: DatabaseArgs,
    /// Extension id from the manifest.
    #[arg(long)]
    pub extension: String,
    /// Exact installed version.
    #[arg(long)]
    pub extension_version: String,
}

#[derive(Debug, Args)]
pub struct ActorArgs {
    #[command(flatten)]
    pub target: TargetArgs,
    /// Operator identifier recorded in the extension audit.
    #[arg(long)]
    pub actor: String,
}

#[derive(Debug, Args)]
pub struct ApprovedArgs {
    #[command(flatten)]
    pub acting: ActorArgs,
    /// Approval id returned by `request-approval`.
    #[arg(long)]
    pub approval: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ApprovalOperation {
    Review,
    Activate,
}

#[derive(Debug, Args)]
pub struct RequestApprovalArgs {
    #[command(flatten)]
    pub target: TargetArgs,
    /// Operation the approval authorizes.
    #[arg(long, value_enum)]
    pub operation: ApprovalOperation,
    /// Validity of the request and of the approval in seconds (60..=3600).
    #[arg(long, default_value_t = 900, allow_hyphen_values = true)]
    pub expires_in_seconds: i64,
}

type Labelled<T> = Result<T, &'static str>;

pub fn run(args: &ExtensionArgs) -> Labelled<Value> {
    match &args.command {
        ExtensionCommand::Install(args) => install(args),
        ExtensionCommand::List(args) => list(args),
        ExtensionCommand::Inspect(args) => inspect(args),
        ExtensionCommand::RequestApproval(args) => request_approval(args),
        ExtensionCommand::Review(args) => review(args),
        ExtensionCommand::Activate(args) => activate(args),
        ExtensionCommand::Load(args) => load(args),
        ExtensionCommand::Deactivate(args) => change_scope(args, ActivationState::Deactivated),
        ExtensionCommand::Revoke(args) => change_scope(args, ActivationState::Revoked),
    }
}

fn sqlite_label(error: &StorageError, fallback: &'static str) -> &'static str {
    let StorageError::Sqlite(error) = error else {
        return fallback;
    };
    match error.sqlite_error_code() {
        Some(ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked) => BUSY_LABEL,
        Some(ErrorCode::NotADatabase) => DATABASE_LABEL,
        _ => fallback,
    }
}

fn storage_label(error: OrchestratorError) -> &'static str {
    match &error {
        OrchestratorError::Storage(storage @ StorageError::Sqlite(_)) => {
            sqlite_label(storage, STORAGE_LABEL)
        }
        other => match other.label() {
            "storage_error" => STORAGE_LABEL,
            label => label,
        },
    }
}

fn approval_label(error: ApprovalError) -> &'static str {
    match error {
        ApprovalError::LimitReached => "extension_approval_limit",
        ApprovalError::SchemaMismatch => SCHEMA_LABEL,
        // ADR 0160: a submission in the emergency-stop activation second is
        // dead on arrival; the closest fixed label of the closed set is the
        // same invalidated-approval label the authority check reports for a
        // pre-stop approval, so no internals leak.
        ApprovalError::EmergencyStop => "extension_approval_invalidated",
        _ => APPROVAL_STORE_LABEL,
    }
}

fn require_current_schema(db: &Database) -> Labelled<()> {
    let version = db
        .schema_version()
        .map_err(|error| sqlite_label(&error, SCHEMA_LABEL))?;
    if version != i64::from(DB_SCHEMA_VERSION) {
        return Err(SCHEMA_LABEL);
    }
    Ok(())
}

/// Opens the database read-only after checking that it is an existing regular
/// file with the current schema. Returns the absolute path for later opens.
fn open_read_only(path: &Path) -> Labelled<(PathBuf, Orchestrator)> {
    if !existing_regular(path, u64::MAX) {
        return Err(DATABASE_LABEL);
    }
    // An absolute path is never parsed as an SQLite `file:` URI.
    let path = std::fs::canonicalize(path).map_err(|_| DATABASE_LABEL)?;
    let db =
        Database::open_read_only(&path).map_err(|error| sqlite_label(&error, DATABASE_LABEL))?;
    require_current_schema(&db)?;
    Ok((path, Orchestrator::from_database(db)))
}

/// Opens the database writable, only after the read-only checks passed.
fn open_writable(path: &Path) -> Labelled<(PathBuf, Orchestrator)> {
    let (path, _) = open_read_only(path)?;
    let db = Database::open(&path).map_err(|error| sqlite_label(&error, DATABASE_LABEL))?;
    require_current_schema(&db)?;
    Ok((path, Orchestrator::from_database(db)))
}

fn open_approvals(path: &Path) -> Labelled<ApprovalStore> {
    ApprovalStore::open_durable(path, Box::new(SystemClock), Redactor::empty())
        .map_err(approval_label)
}

impl TargetArgs {
    fn key(&self) -> ExtensionKey<'_> {
        ExtensionKey {
            scope: InstallScope::Project,
            extension_id: &self.extension,
            version: &self.extension_version,
        }
    }

    fn project(&self) -> &str {
        &self.database.project
    }

    fn install(&self, orch: &Orchestrator) -> Labelled<ExtensionInstallRecord> {
        orch.get_extension_install(self.project(), &self.key())
            .map_err(storage_label)
    }

    /// Activation rows of this install within the bounded project listing.
    fn activations(&self, orch: &Orchestrator) -> Labelled<Vec<ExtensionActivationRecord>> {
        Ok(orch
            .list_extension_activations(self.project(), MAX_EXTENSION_LIST)
            .map_err(storage_label)?
            .into_iter()
            .filter(|row| {
                row.install_scope == InstallScope::Project
                    && row.extension_id == self.extension
                    && row.version == self.extension_version
            })
            .collect())
    }

    /// Refuses a version revoked for this project before anything is asked of
    /// the owner or recorded.
    fn refuse_revoked(&self, orch: &Orchestrator) -> Labelled<()> {
        let revoked = orch
            .extension_project_revoked(self.project(), &self.extension, &self.extension_version)
            .map_err(storage_label)?;
        if revoked {
            return Err("extension_scope_restricted");
        }
        Ok(())
    }

    fn availability(&self, orch: &Orchestrator) -> Labelled<Availability> {
        catalog(orch, self.project())?
            .into_iter()
            .find(|entry| {
                entry.metadata.install_scope == InstallScope::Project
                    && entry.metadata.extension_id == self.extension
                    && entry.metadata.version.to_string() == self.extension_version
            })
            .map(|entry| entry.availability)
            .ok_or("extension_not_found")
    }
}

fn catalog(orch: &Orchestrator, project: &str) -> Labelled<Vec<CatalogEntry>> {
    orch.list_extension_catalog(&ScopeContext::project(project), &CatalogFilter::default())
        .map_err(storage_label)
}

fn activation_json(row: &ExtensionActivationRecord) -> Value {
    json!({
        "project_id": row.project_id,
        "extension_id": row.extension_id,
        "version": row.version,
        "scope_kind": row.scope.kind.as_str(),
        "scope_id": row.scope.id,
        "state": row.state.as_str(),
        "approval_id": row.approval_ref,
        "updated_by": row.updated_by,
        "updated_at": row.updated_at,
    })
}

fn install(args: &InstallArgs) -> Labelled<Value> {
    // The database is checked before any package file is read.
    open_read_only(&args.database.db)?;
    let manifest = read_manifest(&args.manifest)?;
    if manifest.extension_type != ExtensionType::Skill {
        return Err("extension_type_unsupported");
    }
    let snapshot = read_package(&args.package_dir, manifest)?;
    let (_, mut orch) = open_writable(&args.database.db)?;
    let outcome = orch
        .install_extension_package(
            &ExtensionInstallRequest {
                target: InstallTarget::Project(&args.database.project),
                snapshot: &snapshot,
                actor: &args.actor,
            },
            &SystemClock,
            &Redactor::empty(),
        )
        .map_err(storage_label)?;
    let record = outcome.record;
    Ok(json!({
        "project_id": record.project_id,
        "extension_id": record.extension_id,
        "version": record.version,
        "type": record.extension_type.as_str(),
        "install_scope": record.install_scope.as_str(),
        "state": record.state.as_str(),
        "integrity_digest": record.integrity_digest,
        "permission_digest": record.permission_digest,
        "file_count": record.file_count,
        "already_installed": outcome.already_installed,
    }))
}

fn list(args: &DatabaseArgs) -> Labelled<Value> {
    let (_, orch) = open_read_only(&args.db)?;
    let entries = catalog(&orch, &args.project)?;
    let limit = MAX_EXTENSION_LIST as usize;
    let extensions = entries
        .iter()
        .take(limit)
        .map(|entry| {
            let metadata = &entry.metadata;
            let version = metadata.version.to_string();
            let key = ExtensionKey {
                scope: metadata.install_scope,
                extension_id: &metadata.extension_id,
                version: &version,
            };
            let review = orch
                .get_extension_review(&args.project, &key)
                .map_err(storage_label)?;
            Ok(json!({
                "extension_id": metadata.extension_id,
                "version": version,
                "type": metadata.extension_type.as_str(),
                "name": metadata.name,
                "install_scope": metadata.install_scope.as_str(),
                "state": entry.state.as_str(),
                "reviewed": review.is_some(),
                "availability": entry.availability.as_str(),
            }))
        })
        .collect::<Labelled<Vec<Value>>>()?;
    Ok(json!({
        "project_id": args.project,
        "extensions": extensions,
        "truncated": entries.len() > limit,
    }))
}

fn inspect(args: &TargetArgs) -> Labelled<Value> {
    let (_, orch) = open_read_only(&args.database.db)?;
    let record = args.install(&orch)?;
    let files = orch
        .list_extension_files(args.project(), &args.key())
        .map_err(storage_label)?;
    let review = orch
        .get_extension_review(args.project(), &args.key())
        .map_err(storage_label)?;
    let activations: Vec<Value> = args
        .activations(&orch)?
        .iter()
        .map(|row| {
            json!({
                "scope_kind": row.scope.kind.as_str(),
                "scope_id": row.scope.id,
                "state": row.state.as_str(),
                "approval_id": row.approval_ref,
                "updated_by": row.updated_by,
                "updated_at": row.updated_at,
            })
        })
        .collect();
    let manifest = &record.manifest;
    Ok(json!({
        "project_id": args.project(),
        "extension_id": record.extension_id,
        "version": record.version,
        "type": record.extension_type.as_str(),
        "name": manifest.name,
        "description": manifest.description,
        "license": manifest.license,
        "origin": record.origin.as_str(),
        "install_scope": record.install_scope.as_str(),
        "state": record.state.as_str(),
        "installed_by": record.installed_by,
        "installed_at": record.installed_at,
        "integrity_digest": record.integrity_digest,
        "permission_digest": record.permission_digest,
        "permissions": manifest.permissions.iter().map(|request| json!({
            "kind": request.kind.as_str(),
            "target": request.target,
        })).collect::<Vec<_>>(),
        "credentials": manifest.credentials,
        "tools": manifest.tools,
        "config_keys": manifest.config_keys,
        "files": files.iter().map(|file| json!({
            "path": file.path,
            "size": file.size,
            "sha256": file.sha256,
            "kind": file.kind.as_str(),
        })).collect::<Vec<_>>(),
        "review": review.map(|review| json!({
            "permission_digest": review.permission_digest,
            "approval_id": review.approval_ref,
            "reviewed_by": review.reviewed_by,
            "reviewed_at": review.reviewed_at,
        })),
        "activations": activations,
        "availability": args.availability(&orch)?.as_str(),
    }))
}

fn request_approval(args: &RequestApprovalArgs) -> Labelled<Value> {
    if !(MIN_EXPIRY_SECONDS..=MAX_EXPIRY_SECONDS).contains(&args.expires_in_seconds) {
        return Err("extension_approval_expiry");
    }
    let target = &args.target;
    let (path, orch) = open_read_only(&target.database.db)?;
    let record = target.install(&orch)?;
    target.refuse_revoked(&orch)?;
    let binding = match args.operation {
        ApprovalOperation::Review => review_approval_binding(
            target.project(),
            &record.extension_id,
            &record.version,
            record.install_scope.as_str(),
            &record.permission_digest,
        ),
        ApprovalOperation::Activate => {
            // A denied extension can never be activated: ask the owner nothing.
            if target.availability(&orch)? == Availability::Denied {
                return Err("extension_quarantined");
            }
            activation_approval_binding(
                target.project(),
                &record.extension_id,
                &record.version,
                record.install_scope.as_str(),
                ScopeKind::Project.as_str(),
                target.project(),
                &record.permission_digest,
            )
        }
    };
    let operation = binding.operation;
    let scope = extension_approval_scope(&binding);
    let scope_hash = scope.request_hash();
    let store = open_approvals(&path)?;
    let now = store.now_unix_seconds();
    let latest = now + args.expires_in_seconds;
    // Reuse keeps the original expiry: it is never extended, and a request
    // about to expire is replaced instead of returned. A request from before
    // an emergency stop is dead (ADR 0160): its expiry is not carried over
    // to the replacement.
    let reusable = store
        .try_list_pending()
        .map_err(approval_label)?
        .into_iter()
        .filter(|approval| approval.scope_hash == scope_hash && !approval.one_time)
        .filter(|approval| {
            !store
                .is_stale_against_emergency_stop(approval.created_at)
                .unwrap_or(true)
        })
        .filter_map(|approval| approval.expires_at)
        .filter(|expires_at| (now + MIN_EXPIRY_SECONDS..=latest).contains(expires_at))
        .max();
    let expires_at = reusable.unwrap_or(latest);
    let (approval, created) = store
        .submit_reusing_pending(scope, Some(expires_at), false, MAX_PENDING_APPROVALS)
        .map_err(approval_label)?;
    Ok(json!({
        "project_id": target.project(),
        "extension_id": record.extension_id,
        "version": record.version,
        "operation": operation,
        "approval_id": approval.id,
        "scope_hash": approval.scope_hash,
        "status": "pending",
        "expires_at": approval.expires_at,
        "created": created,
    }))
}

fn review(args: &ApprovedArgs) -> Labelled<Value> {
    let target = &args.acting.target;
    let (path, mut orch) = open_writable(&target.database.db)?;
    let store = open_approvals(&path)?;
    let record = target.install(&orch)?;
    target.refuse_revoked(&orch)?;
    let review = orch
        .review_extension_permissions(
            &ExtensionReviewRequest {
                project_id: target.project(),
                key: target.key(),
                permission_digest: &record.permission_digest,
                approval_ref: &args.approval,
                actor: &args.acting.actor,
            },
            &ExtensionAuthority::new(&store),
            &SystemClock,
            &Redactor::empty(),
        )
        .map_err(storage_label)?;
    Ok(json!({
        "project_id": review.project_id,
        "extension_id": review.extension_id,
        "version": review.version,
        "permission_digest": review.permission_digest,
        "approval_id": review.approval_ref,
        "reviewed_by": review.reviewed_by,
        "reviewed_at": review.reviewed_at,
    }))
}

fn activate(args: &ApprovedArgs) -> Labelled<Value> {
    let target = &args.acting.target;
    let (path, mut orch) = open_writable(&target.database.db)?;
    let store = open_approvals(&path)?;
    let row = orch
        .activate_extension(
            &ExtensionActivationRequest {
                project_id: target.project(),
                key: target.key(),
                scope: ScopeRef::project(target.project()),
                approval_ref: Some(&args.approval),
                actor: &args.acting.actor,
            },
            &ExtensionAuthority::new(&store),
            &SystemClock,
            &Redactor::empty(),
        )
        .map_err(storage_label)?;
    Ok(activation_json(&row))
}

fn change_scope(args: &ActorArgs, state: ActivationState) -> Labelled<Value> {
    let target = &args.target;
    let (_, mut orch) = open_writable(&target.database.db)?;
    let change = ExtensionScopeChange {
        project_id: target.project(),
        key: target.key(),
        scope: ScopeRef::project(target.project()),
        actor: &args.actor,
    };
    let row = if state == ActivationState::Revoked {
        orch.revoke_extension(&change, &SystemClock, &Redactor::empty())
    } else {
        orch.deactivate_extension(&change, &SystemClock, &Redactor::empty())
    }
    .map_err(storage_label)?;
    Ok(activation_json(&row))
}

fn load(args: &ActorArgs) -> Labelled<Value> {
    let target = &args.target;
    let (_, mut orch) = open_writable(&target.database.db)?;
    let loaded = orch
        .load_extension_instructions(
            &ScopeContext::project(target.project()),
            &target.key(),
            &args.actor,
            &SystemClock,
            &Redactor::empty(),
        )
        .map_err(storage_label)?;
    Ok(json!({
        "project_id": target.project(),
        "extension_id": loaded.extension_id,
        "version": loaded.version,
        "estimated_tokens": loaded.estimated_tokens,
        "instructions": loaded.instructions,
    }))
}
