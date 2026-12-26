//! WP09 extension manager: durable extension registry, permission reviews,
//! scoped activation of declarative skills, the metadata-only lazy catalog,
//! the instruction loader, the exposure projection, an append-only audit, the
//! project lockfile with an offline package cache, blocked versions, update
//! notifications and rollback.
//!
//! Version-3 APIs add durable worker-run planning/completion records and
//! project-scoped MCP server registration, health checks and tool-call records
//! that the orchestrator composes around the WP04 process-worker and MCP
//! client boundaries. Every API is an explicit trusted-host call, is
//! schema-28 gated (failing closed with `extension_schema` on older, partial or
//! drifted schemas) and never spawns a process, opens a network connection,
//! reads package files or calls a provider, model, worker or MCP server. Installation records
//! identity, integrity, inventory and requested permissions as
//! `installed_disabled` and grants nothing. Reviews and activations are
//! separate, authorized steps. Every state change commits in one immediate
//! transaction together with its audit row, and every query is keyed by the
//! calling project so a project can never read or modify another project's
//! rows.

use std::collections::{BTreeMap, BTreeSet};

use impkeeper_core::clock::Clock;
use impkeeper_core::redaction::PayloadRedactor;
use impkeeper_extensions::approval::{
    ExtensionApprovalVerifier, McpAccessApprovalInput, McpCallApprovalInput,
    McpRegisterApprovalInput, WorkerRunApprovalInput, activation_approval_binding,
    lockfile_rollback_approval_binding, lockfile_write_approval_binding, mcp_call_approval_binding,
    mcp_health_approval_binding, mcp_register_approval_binding, project_deletion_approval_binding,
    review_approval_binding, worker_run_approval_binding,
};
use impkeeper_extensions::{
    ActivationState, Availability, CatalogCandidate, CatalogEntry, CatalogFilter, CatalogMetadata,
    Dependency, ExposureProjection, ExtensionError, ExtensionType, FileEntry, FileKind,
    InstallScope, InstallState, LockEntry, Lockfile, Manifest, OriginKind, PackageSnapshot,
    PermissionDiff, PermissionKind, PermissionRequest, ScopeContext, ScopeKind, ScopeRef,
    ScopeRule, SemVer, WorkerInput, canonical_json, check_activation_allowed, check_dependencies,
    compute_permission_digest, content_sha256, dependency_diff, estimate_tokens, filter_catalog,
    input_names, is_extension_id, is_host_token, is_name_token, is_permission_target,
    is_update_candidate, manifest_activation_kind, mcp_entry_point, parse_lockfile, parse_manifest,
    parse_manifest_value, parse_skill_md, permission_diff, platform_compatible, project_exposure,
    resolve_availability, split_skill_md, validate_activation_scope, validate_mcp_arguments,
    validate_mcp_call_completion, validate_mcp_health_completion, validate_mcp_permission,
    validate_mcp_timeout, validate_mcp_tool_name, validate_mcp_transport, validate_package,
    validate_relative_path, validate_worker_completion, validate_worker_config_keys,
    validate_worker_credential_names, validate_worker_entry, validate_worker_env_names,
    validate_worker_inputs, validate_worker_timeout, worker_entry_point, worker_input_digest,
    worker_payload_json,
};
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use serde_json::{Value, json};

use crate::db::Database;
use crate::error::StorageError;
use crate::orchestrator::table_exists;

pub const EXTENSION_SCHEMA_REASON: &str = "extension_schema";
pub const EXTENSION_TABLES: [&str; 29] = [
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
];
pub const MAX_EXTENSION_LIST: u32 = 256;
pub const MAX_EXTENSION_ACTOR_CHARS: usize = 128;
pub const MAX_EXTENSION_PROJECT_CHARS: usize = 64;
pub const MAX_EXTENSION_APPROVAL_REF_CHARS: usize = 128;
pub const MAX_EXTENSION_REASON_CHARS: usize = 128;

const _: () = assert!(
    impkeeper_extensions::SUPPORTED_EXTENSION_CONTRACT_VERSION
        == impkeeper_core::EXTENSION_CONTRACT_VERSION
);

const INSTALL_COLUMNS: [&str; 15] = [
    "install_seq",
    "install_scope",
    "project_id",
    "extension_id",
    "version",
    "extension_type",
    "integrity_digest",
    "permission_digest",
    "origin_kind",
    "state",
    "manifest_json",
    "instruction_body",
    "file_count",
    "installed_by",
    "installed_at",
];
const FILE_COLUMNS: [&str; 5] = ["install_seq", "path", "size_bytes", "sha256", "kind"];
const REVIEW_COLUMNS: [&str; 6] = [
    "project_id",
    "install_seq",
    "permission_digest",
    "approval_ref",
    "reviewed_by",
    "reviewed_at",
];
const ACTIVATION_COLUMNS: [&str; 9] = [
    "project_id",
    "install_seq",
    "scope_kind",
    "scope_id",
    "state",
    "approval_ref",
    "updated_by",
    "created_at",
    "updated_at",
];
const AUDIT_COLUMNS: [&str; 11] = [
    "audit_seq",
    "project_id",
    "install_scope",
    "extension_id",
    "version",
    "decision",
    "reason",
    "scope_kind",
    "scope_id",
    "actor",
    "created_at",
];
const CACHE_ENTRY_COLUMNS: [&str; 11] = [
    "extension_id",
    "version",
    "integrity_digest",
    "permission_digest",
    "extension_type",
    "manifest_json",
    "instruction_body",
    "rendition_digest",
    "file_count",
    "cached_by",
    "cached_at",
];
const CACHE_FILE_COLUMNS: [&str; 7] = [
    "extension_id",
    "version",
    "integrity_digest",
    "path",
    "size_bytes",
    "sha256",
    "kind",
];
const LOCK_REVISION_COLUMNS: [&str; 6] = [
    "project_id",
    "revision",
    "lock_json",
    "revision_digest",
    "written_by",
    "created_at",
];
const BLOCK_COLUMNS: [&str; 9] = [
    "block_seq",
    "block_scope",
    "project_id",
    "extension_id",
    "version",
    "integrity_digest",
    "reason",
    "blocked_by",
    "blocked_at",
];
const NOTIFICATION_COLUMNS: [&str; 10] = [
    "notification_seq",
    "project_id",
    "extension_id",
    "from_version",
    "to_version",
    "integrity_digest",
    "permission_digest",
    "permission_diff_json",
    "checked_by",
    "created_at",
];
const WORKER_RUN_COLUMNS: [&str; 24] = [
    "run_seq",
    "project_id",
    "install_seq",
    "install_scope",
    "extension_id",
    "version",
    "scope_kind",
    "scope_id",
    "entry_point_kind",
    "entry_point_path",
    "input_names_json",
    "input_digest",
    "env_names_json",
    "credential_names_json",
    "config_keys_json",
    "timeout_seconds",
    "outcome",
    "reason",
    "worker_started",
    "worker_stopped",
    "output_digest",
    "output_size",
    "actor",
    "created_at",
];
const MCP_SERVER_COLUMNS: [&str; 16] = [
    "server_seq",
    "project_id",
    "install_seq",
    "install_scope",
    "extension_id",
    "version",
    "server_id",
    "transport_kind",
    "transport_ref",
    "timeout_seconds",
    "permission_digest",
    "state",
    "approval_ref",
    "registered_by",
    "created_at",
    "updated_at",
];
const MCP_HEALTH_COLUMNS: [&str; 10] = [
    "check_seq",
    "server_seq",
    "project_id",
    "server_id",
    "outcome",
    "reason",
    "connected",
    "tools_count",
    "checked_by",
    "created_at",
];
const MCP_CALL_COLUMNS: [&str; 13] = [
    "call_seq",
    "server_seq",
    "project_id",
    "server_id",
    "tool_name",
    "arguments_digest",
    "outcome",
    "reason",
    "is_error",
    "output_digest",
    "output_size",
    "called_by",
    "created_at",
];
const HOOK_COLUMNS: [&str; 15] = [
    "hook_seq",
    "project_id",
    "install_seq",
    "install_scope",
    "extension_id",
    "version",
    "hook_id",
    "definition_json",
    "definition_digest",
    "priority",
    "mode",
    "events_json",
    "registered_by",
    "created_at",
    "updated_at",
];
const HOOK_INVOCATION_COLUMNS: [&str; 14] = [
    "invocation_seq",
    "hook_seq",
    "project_id",
    "hook_id",
    "event_kind",
    "event_ref",
    "idempotency_key",
    "origin",
    "outcome",
    "reason",
    "action",
    "duration_ms",
    "actor",
    "created_at",
];
const AGENT_TEMPLATE_COLUMNS: [&str; 12] = [
    "template_seq",
    "project_id",
    "install_seq",
    "install_scope",
    "extension_id",
    "version",
    "template_id",
    "definition_json",
    "definition_digest",
    "registered_by",
    "created_at",
    "updated_at",
];
const WORKFLOW_TEMPLATE_COLUMNS: [&str; 11] = [
    "workflow_seq",
    "project_id",
    "install_seq",
    "install_scope",
    "extension_id",
    "version",
    "definition_json",
    "definition_digest",
    "registered_by",
    "created_at",
    "updated_at",
];
const WORKFLOW_RUN_COLUMNS: [&str; 19] = [
    "run_seq",
    "project_id",
    "install_seq",
    "install_scope",
    "extension_id",
    "version",
    "run_key",
    "task_id",
    "definition_digest",
    "parameters_json",
    "parameters_digest",
    "plan_json",
    "max_concurrency",
    "budget_units_total",
    "budget_units_used",
    "state",
    "created_by",
    "created_at",
    "updated_at",
];
const WORKFLOW_NODE_COLUMNS: [&str; 20] = [
    "node_seq",
    "run_seq",
    "project_id",
    "node_id",
    "kind",
    "tool",
    "operation",
    "template",
    "depends_on_json",
    "conditions_json",
    "optional",
    "retries",
    "requires_approval",
    "checkpoint",
    "budget_units",
    "state",
    "attempts",
    "last_reason",
    "evidence_digest",
    "updated_at",
];
const WORKFLOW_ATTEMPT_COLUMNS: [&str; 11] = [
    "attempt_seq",
    "node_seq",
    "run_seq",
    "project_id",
    "node_id",
    "attempt",
    "outcome",
    "reason",
    "evidence_digest",
    "actor",
    "created_at",
];
const COMPATIBILITY_COLUMNS: [&str; 15] = [
    "assessment_seq",
    "project_id",
    "install_seq",
    "install_scope",
    "extension_id",
    "version",
    "integrity_digest",
    "target",
    "target_version",
    "definition_json",
    "overall_label",
    "evidence_ref",
    "assessed_by",
    "created_at",
    "updated_at",
];
const PROVENANCE_COLUMNS: [&str; 20] = [
    "provenance_seq",
    "project_id",
    "install_seq",
    "install_scope",
    "extension_id",
    "version",
    "integrity_digest",
    "trust_class",
    "source_kind",
    "source_ref",
    "revision",
    "base_digest",
    "dependency_provenance_json",
    "license",
    "signatures_json",
    "publisher",
    "local_edited",
    "recorded_by",
    "created_at",
    "updated_at",
];
const ADVISORY_COLUMNS: [&str; 13] = [
    "advisory_seq",
    "advisory_scope",
    "project_id",
    "advisory_id",
    "kind",
    "extension_id",
    "version",
    "integrity_digest",
    "severity",
    "reason",
    "issuer",
    "recorded_by",
    "created_at",
];
const REGISTRY_ENTRY_COLUMNS: [&str; 19] = [
    "registry_seq",
    "registry_source",
    "extension_id",
    "version",
    "extension_type",
    "name",
    "description",
    "author",
    "license",
    "trust_class",
    "dependencies_json",
    "permissions_json",
    "tool_names_json",
    "release_versions_json",
    "size_bytes",
    "context_overhead_tokens",
    "definition_json",
    "staged_by",
    "staged_at",
];
const SDK_DESCRIPTOR_COLUMNS: [&str; 8] = [
    "sdk_seq",
    "sdk",
    "protocol_version",
    "capabilities_json",
    "package_name",
    "definition_json",
    "staged_by",
    "staged_at",
];
const DEV_SESSION_COLUMNS: [&str; 9] = [
    "session_seq",
    "project_id",
    "session_id",
    "status",
    "synthetic_credentials_json",
    "mock_providers_json",
    "created_by",
    "created_at",
    "stopped_at",
];
const DEV_VALIDATION_COLUMNS: [&str; 14] = [
    "validation_seq",
    "session_seq",
    "project_id",
    "session_id",
    "extension_id",
    "version",
    "snapshot_digest",
    "outcome",
    "reason",
    "file_count",
    "permission_count",
    "estimated_context_tokens",
    "validated_by",
    "created_at",
];
const TELEMETRY_EVENT_COLUMNS: [&str; 13] = [
    "telemetry_seq",
    "project_id",
    "task_id",
    "kind",
    "outcome",
    "extension_id",
    "version",
    "item_count",
    "estimated_context_tokens",
    "measurement_label",
    "body_collected",
    "external_requests_issued",
    "created_at",
];
const AUDIT_TRIGGER: &str = "extension_audit_no_update";
const LOCK_TRIGGER: &str = "extension_lock_revisions_no_update";
const WORKER_TRIGGER: &str = "extension_worker_runs_no_update";
const MCP_HEALTH_TRIGGER: &str = "extension_mcp_health_checks_no_update";
const MCP_CALL_TRIGGER: &str = "extension_mcp_calls_no_update";
const HOOK_INVOCATION_TRIGGER: &str = "extension_hook_invocations_no_update";
const WORKFLOW_ATTEMPT_TRIGGER: &str = "extension_workflow_node_attempts_no_update";
const ADVISORY_TRIGGER: &str = "extension_advisories_no_update";
const DEV_VALIDATION_TRIGGER: &str = "extension_dev_validations_no_update";
const TELEMETRY_TRIGGER: &str = "extension_telemetry_events_no_update";

pub(crate) fn ext_error(label: &'static str) -> StorageError {
    StorageError::Extension(label)
}

pub(crate) fn pure_error(error: ExtensionError) -> StorageError {
    StorageError::Extension(error.label())
}

fn table_columns(conn: &Connection, table: &str) -> Result<Vec<String>, StorageError> {
    let mut stmt = conn.prepare(&format!("PRAGMA table_info({table})"))?;
    let columns: Vec<String> = stmt
        .query_map([], |row| row.get::<_, String>(1))?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(columns)
}

pub(crate) fn has_extension_schema(conn: &Connection) -> Result<bool, StorageError> {
    let mut present = 0usize;
    for table in EXTENSION_TABLES {
        if table_exists(conn, table)? {
            present += 1;
        }
    }
    let version: i64 = if table_exists(conn, "schema_migrations")? {
        conn.query_row(
            "SELECT COALESCE(MAX(version), 0) FROM schema_migrations",
            [],
            |row| row.get(0),
        )?
    } else {
        0
    };
    if version < 30 {
        return if present == 0 {
            Ok(false)
        } else {
            Err(ext_error(EXTENSION_SCHEMA_REASON))
        };
    }
    if present != EXTENSION_TABLES.len() {
        return Err(ext_error(EXTENSION_SCHEMA_REASON));
    }
    let expected: [(&str, &[&str]); 29] = [
        (EXTENSION_TABLES[0], &INSTALL_COLUMNS),
        (EXTENSION_TABLES[1], &FILE_COLUMNS),
        (EXTENSION_TABLES[2], &REVIEW_COLUMNS),
        (EXTENSION_TABLES[3], &ACTIVATION_COLUMNS),
        (EXTENSION_TABLES[4], &AUDIT_COLUMNS),
        (EXTENSION_TABLES[5], &CACHE_ENTRY_COLUMNS),
        (EXTENSION_TABLES[6], &CACHE_FILE_COLUMNS),
        (EXTENSION_TABLES[7], &LOCK_REVISION_COLUMNS),
        (EXTENSION_TABLES[8], &BLOCK_COLUMNS),
        (EXTENSION_TABLES[9], &NOTIFICATION_COLUMNS),
        (EXTENSION_TABLES[10], &WORKER_RUN_COLUMNS),
        (EXTENSION_TABLES[11], &MCP_SERVER_COLUMNS),
        (EXTENSION_TABLES[12], &MCP_HEALTH_COLUMNS),
        (EXTENSION_TABLES[13], &MCP_CALL_COLUMNS),
        (EXTENSION_TABLES[14], &HOOK_COLUMNS),
        (EXTENSION_TABLES[15], &HOOK_INVOCATION_COLUMNS),
        (EXTENSION_TABLES[16], &AGENT_TEMPLATE_COLUMNS),
        (EXTENSION_TABLES[17], &WORKFLOW_TEMPLATE_COLUMNS),
        (EXTENSION_TABLES[18], &WORKFLOW_RUN_COLUMNS),
        (EXTENSION_TABLES[19], &WORKFLOW_NODE_COLUMNS),
        (EXTENSION_TABLES[20], &WORKFLOW_ATTEMPT_COLUMNS),
        (EXTENSION_TABLES[21], &COMPATIBILITY_COLUMNS),
        (EXTENSION_TABLES[22], &PROVENANCE_COLUMNS),
        (EXTENSION_TABLES[23], &ADVISORY_COLUMNS),
        (EXTENSION_TABLES[24], &REGISTRY_ENTRY_COLUMNS),
        (EXTENSION_TABLES[25], &SDK_DESCRIPTOR_COLUMNS),
        (EXTENSION_TABLES[26], &DEV_SESSION_COLUMNS),
        (EXTENSION_TABLES[27], &DEV_VALIDATION_COLUMNS),
        (EXTENSION_TABLES[28], &TELEMETRY_EVENT_COLUMNS),
    ];
    for (table, columns) in expected {
        if table_columns(conn, table)? != columns {
            return Err(ext_error(EXTENSION_SCHEMA_REASON));
        }
    }
    for (trigger, table) in [
        (AUDIT_TRIGGER, "extension_audit"),
        (LOCK_TRIGGER, "extension_lock_revisions"),
        (WORKER_TRIGGER, "extension_worker_runs"),
        (MCP_HEALTH_TRIGGER, "extension_mcp_health_checks"),
        (MCP_CALL_TRIGGER, "extension_mcp_calls"),
        (HOOK_INVOCATION_TRIGGER, "extension_hook_invocations"),
        (WORKFLOW_ATTEMPT_TRIGGER, "extension_workflow_node_attempts"),
        (ADVISORY_TRIGGER, "extension_advisories"),
        (DEV_VALIDATION_TRIGGER, "extension_dev_validations"),
        (TELEMETRY_TRIGGER, "extension_telemetry_events"),
    ] {
        let exists: bool = conn.query_row(
            "SELECT EXISTS (SELECT 1 FROM sqlite_master
             WHERE type = 'trigger' AND name = ?1 AND tbl_name = ?2)",
            params![trigger, table],
            |row| row.get(0),
        )?;
        if !exists {
            return Err(ext_error(EXTENSION_SCHEMA_REASON));
        }
    }
    Ok(true)
}

pub(crate) fn require_extension_schema(conn: &Connection) -> Result<(), StorageError> {
    if !has_extension_schema(conn)? {
        return Err(ext_error(EXTENSION_SCHEMA_REASON));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Validation helpers
// ---------------------------------------------------------------------------

pub(crate) fn validate_project(project_id: &str) -> Result<(), StorageError> {
    if !is_host_token(project_id, MAX_EXTENSION_PROJECT_CHARS) || project_id == "global" {
        return Err(ext_error("extension_identity"));
    }
    Ok(())
}

pub(crate) fn validate_actor(actor: &str) -> Result<(), StorageError> {
    if !is_host_token(actor, MAX_EXTENSION_ACTOR_CHARS) {
        return Err(ext_error("extension_identity"));
    }
    Ok(())
}

fn validate_approval_ref(value: &str) -> Result<(), StorageError> {
    if !is_host_token(value, MAX_EXTENSION_APPROVAL_REF_CHARS) {
        return Err(ext_error("extension_approval_ref"));
    }
    Ok(())
}

fn validate_version_text(version: &str) -> Result<(), StorageError> {
    match SemVer::parse(version) {
        Ok(parsed) if parsed.to_string() == version => Ok(()),
        _ => Err(ext_error("extension_identity")),
    }
}

pub(crate) fn validate_key(key: &ExtensionKey<'_>) -> Result<(), StorageError> {
    if !is_extension_id(key.extension_id) {
        return Err(ext_error("extension_identity"));
    }
    validate_version_text(key.version)
}

fn validate_context(context: &ScopeContext) -> Result<(), StorageError> {
    context.validate().map_err(pure_error)
}

pub(crate) fn redact_unchanged(
    redactor: &dyn PayloadRedactor,
    payload: &Value,
    label: &'static str,
) -> Result<(), StorageError> {
    let redacted = redactor.redact(payload).map_err(|_| ext_error(label))?;
    if &redacted != payload {
        return Err(ext_error(label));
    }
    Ok(())
}

pub(crate) fn limit_ok(limit: u32) -> Result<(), StorageError> {
    if limit == 0 || limit > MAX_EXTENSION_LIST {
        return Err(ext_error("extension_limit"));
    }
    Ok(())
}

fn project_key(scope: InstallScope, project_id: &str) -> String {
    match scope {
        InstallScope::Global => String::new(),
        InstallScope::Project => project_id.to_string(),
    }
}

// ---------------------------------------------------------------------------
// Public request and record types
// ---------------------------------------------------------------------------

/// Where an extension package is installed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstallTarget<'a> {
    /// Global install: never active in any project until that project
    /// activates it.
    Global,
    /// Install owned by one project; invisible to every other project.
    Project(&'a str),
}

/// Identity of an install as seen by a calling project. A project install can
/// only be addressed by its own project; a global install by any project.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExtensionKey<'a> {
    pub scope: InstallScope,
    pub extension_id: &'a str,
    pub version: &'a str,
}

pub struct ExtensionInstallRequest<'a> {
    pub target: InstallTarget<'a>,
    pub snapshot: &'a PackageSnapshot,
    pub actor: &'a str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtensionInstallRecord {
    pub install_scope: InstallScope,
    /// Owning project; empty for global installs.
    pub project_id: String,
    pub extension_id: String,
    pub version: String,
    pub extension_type: ExtensionType,
    pub integrity_digest: String,
    pub permission_digest: String,
    pub origin: OriginKind,
    pub state: InstallState,
    pub file_count: u32,
    pub installed_by: String,
    pub installed_at: i64,
    /// Stored (redacted) manifest including the requested permissions.
    pub manifest: Manifest,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtensionInstallOutcome {
    pub record: ExtensionInstallRecord,
    /// True when an identical package (same digest) was already installed.
    pub already_installed: bool,
}

pub struct ExtensionReviewRequest<'a> {
    pub project_id: &'a str,
    pub key: ExtensionKey<'a>,
    /// The permission-set digest the reviewer approved.
    pub permission_digest: &'a str,
    pub approval_ref: &'a str,
    pub actor: &'a str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtensionReviewRecord {
    pub project_id: String,
    pub install_scope: InstallScope,
    pub extension_id: String,
    pub version: String,
    pub permission_digest: String,
    pub approval_ref: String,
    pub reviewed_by: String,
    pub reviewed_at: i64,
}

pub struct ExtensionActivationRequest<'a> {
    pub project_id: &'a str,
    pub key: ExtensionKey<'a>,
    pub scope: ScopeRef,
    /// `None` fails closed with `extension_activation_unauthorized`.
    pub approval_ref: Option<&'a str>,
    pub actor: &'a str,
}

/// Deactivation and revocation request.
pub struct ExtensionScopeChange<'a> {
    pub project_id: &'a str,
    pub key: ExtensionKey<'a>,
    pub scope: ScopeRef,
    pub actor: &'a str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtensionActivationRecord {
    pub project_id: String,
    pub install_scope: InstallScope,
    pub extension_id: String,
    pub version: String,
    pub scope: ScopeRef,
    pub state: ActivationState,
    pub approval_ref: Option<String>,
    pub updated_by: String,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtensionOverviewRecord {
    pub extension_id: String,
    pub version: String,
    pub extension_type: ExtensionType,
    pub name: String,
    pub install_scope: InstallScope,
    pub install_state: InstallState,
    pub permissions: Vec<PermissionRequest>,
    pub credential_names: Vec<String>,
    pub permission_digest: String,
    pub reviewed: bool,
    pub project_activation: Availability,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtensionInstructions {
    pub extension_id: String,
    pub version: String,
    pub install_scope: InstallScope,
    /// Markdown after the frontmatter fence. Data only; never executed.
    pub instructions: String,
    pub estimated_tokens: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtensionAuditRecord {
    pub audit_seq: i64,
    pub project_id: String,
    pub install_scope: InstallScope,
    pub extension_id: String,
    pub version: String,
    pub decision: String,
    pub reason: String,
    pub scope_kind: String,
    pub scope_id: String,
    pub actor: String,
    pub created_at: i64,
}

pub struct ExtensionProjectDeletion<'a> {
    pub project_id: &'a str,
    pub actor: &'a str,
    /// `None` fails closed with `extension_delete_authorization_required`.
    pub approval_ref: Option<&'a str>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtensionDeletionOutcome {
    pub project_id: String,
    pub removed_installs: usize,
    pub removed_files: usize,
    pub removed_reviews: usize,
    pub removed_activations: usize,
    pub removed_lock_revisions: usize,
    pub removed_blocks: usize,
    pub removed_notifications: usize,
    pub removed_worker_runs: usize,
    pub removed_mcp_servers: usize,
    pub removed_mcp_health_checks: usize,
    pub removed_mcp_calls: usize,
    pub removed_hooks: usize,
    pub removed_hook_invocations: usize,
    pub removed_agent_templates: usize,
    pub removed_workflow_templates: usize,
    pub removed_workflow_runs: usize,
    pub removed_workflow_nodes: usize,
    pub removed_workflow_node_attempts: usize,
    pub removed_compatibility_assessments: usize,
    pub removed_provenance: usize,
    pub removed_advisories: usize,
    pub removed_dev_sessions: usize,
    pub removed_dev_validations: usize,
    pub removed_telemetry: usize,
    pub removed_audit: usize,
}

// ---------------------------------------------------------------------------
// Slice 2 public request and record types (lockfile, cache, blocks, updates,
// rollback)
// ---------------------------------------------------------------------------

pub struct ExtensionCacheOutcome {
    pub record: ExtensionCacheEntryRecord,
    pub already_cached: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtensionCacheEntryRecord {
    pub extension_id: String,
    pub version: String,
    pub integrity_digest: String,
    pub permission_digest: String,
    pub extension_type: ExtensionType,
    pub file_count: u32,
    pub cached_by: String,
    pub cached_at: i64,
    pub manifest: Manifest,
}

pub struct ExtensionLockfileRequest<'a> {
    pub project_id: &'a str,
    /// Raw `.impkeeper/extensions.lock` JSON text (in memory).
    pub lockfile_json: &'a str,
    pub approval_ref: Option<&'a str>,
    pub actor: &'a str,
}

pub struct ExtensionLockWriteOutcome {
    pub record: ExtensionLockRevisionRecord,
    /// True when the canonical lockfile equals the latest revision already.
    pub unchanged: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtensionLockRevisionRecord {
    pub project_id: String,
    pub revision: u32,
    pub revision_digest: String,
    pub lockfile: Lockfile,
    pub written_by: String,
    pub created_at: i64,
}

pub struct ExtensionReproduceRequest<'a> {
    pub project_id: &'a str,
    pub actor: &'a str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtensionLockEntryOutcome {
    pub extension_id: String,
    pub version: String,
    pub installed: bool,
    pub already_installed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtensionReproduceOutcome {
    pub project_id: String,
    pub revision: u32,
    pub entries: Vec<ExtensionLockEntryOutcome>,
}

pub struct ExtensionBlockRequest<'a> {
    pub target: InstallTarget<'a>,
    pub extension_id: &'a str,
    pub version: &'a str,
    /// `None` blocks every digest of this id and version.
    pub integrity_digest: Option<&'a str>,
    pub reason: &'a str,
    pub actor: &'a str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtensionBlockRecord {
    pub block_scope: InstallScope,
    /// Owning project; empty for global blocks.
    pub project_id: String,
    pub extension_id: String,
    pub version: String,
    /// Empty string means every digest of this id and version is blocked.
    pub integrity_digest: String,
    pub reason: String,
    pub blocked_by: String,
    pub blocked_at: i64,
}

pub struct ExtensionBlockOutcome {
    pub record: ExtensionBlockRecord,
    pub already_blocked: bool,
}

pub struct ExtensionUpdatePreviewRequest<'a> {
    pub project_id: &'a str,
    pub key: ExtensionKey<'a>,
    pub candidate: &'a PackageSnapshot,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtensionUpdatePreview {
    pub project_id: String,
    pub extension_id: String,
    pub from_version: String,
    pub to_version: String,
    pub from_integrity_digest: String,
    pub to_integrity_digest: String,
    pub from_permission_digest: String,
    pub to_permission_digest: String,
    pub integrity_digest_changed: bool,
    pub permission_digest_changed: bool,
    pub diff: PermissionDiff,
    pub added_dependencies: Vec<Dependency>,
    pub removed_dependencies: Vec<Dependency>,
    pub compatible: bool,
    pub blocked: bool,
    pub review_required: bool,
}

pub struct ExtensionUpdateCheckRequest<'a> {
    pub project_id: &'a str,
    pub candidates: &'a [PackageSnapshot],
    pub actor: &'a str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtensionUpdateNotificationRecord {
    pub notification_seq: i64,
    pub project_id: String,
    pub extension_id: String,
    pub from_version: String,
    pub to_version: String,
    pub integrity_digest: String,
    pub permission_digest: String,
    pub diff: PermissionDiff,
    pub checked_by: String,
    pub created_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtensionUpdateCheckOutcome {
    pub checked: usize,
    pub recorded: usize,
    pub already_notified: usize,
    pub not_applicable: usize,
    pub blocked_skipped: usize,
    pub notifications: Vec<ExtensionUpdateNotificationRecord>,
}

pub struct ExtensionRollbackRequest<'a> {
    pub project_id: &'a str,
    pub to_revision: u32,
    pub approval_ref: &'a str,
    pub actor: &'a str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtensionRollbackOutcome {
    pub project_id: String,
    pub new_revision: u32,
    pub source_revision: u32,
    pub revision_digest: String,
    pub entries: Vec<ExtensionLockEntryOutcome>,
}

// ---------------------------------------------------------------------------
// Slice 3 public request, plan and record types (workers and MCP servers)
// ---------------------------------------------------------------------------

pub struct ExtensionWorkerRequest<'a> {
    pub project_id: &'a str,
    pub key: ExtensionKey<'a>,
    pub actor: &'a str,
    /// Required opaque approval token. An empty value fails closed with
    /// `extension_worker_unauthorized`; an invalid token fails
    /// `extension_approval_ref`.
    pub approval_ref: &'a str,
    /// Request context used to resolve the install's activation availability.
    pub context: ScopeContext,
    pub entry_point_path: &'a str,
    pub inputs: Vec<WorkerInput>,
    pub env_names: Vec<String>,
    pub credential_names: Vec<String>,
    pub config_keys: Vec<String>,
    pub timeout_seconds: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtensionWorkerPlan {
    pub project_id: String,
    pub install_seq: i64,
    pub install_scope: InstallScope,
    pub extension_id: String,
    pub version: String,
    pub permission_digest: String,
    pub scope_kind: String,
    pub scope_id: String,
    pub entry_point_kind: String,
    pub entry_point_path: String,
    pub input_names: Vec<String>,
    pub input_digest: String,
    pub env_names: Vec<String>,
    pub credential_names: Vec<String>,
    pub config_keys: Vec<String>,
    pub timeout_seconds: u32,
    pub actor: String,
    pub approval_ref: String,
    /// Canonical bounded JSON passed to the host-selected fixture worker.
    pub payload_json: String,
}

pub struct ExtensionWorkerCompletion<'a> {
    pub outcome: &'a str,
    pub reason: &'a str,
    pub worker_started: bool,
    pub worker_stopped: bool,
    /// Empty string when the worker produced no bounded payload.
    pub output_digest: &'a str,
    pub output_size: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtensionWorkerRunRecord {
    pub run_seq: i64,
    pub project_id: String,
    pub install_scope: InstallScope,
    pub extension_id: String,
    pub version: String,
    pub scope_kind: String,
    pub scope_id: String,
    pub entry_point_kind: String,
    pub entry_point_path: String,
    pub input_names: Vec<String>,
    pub input_digest: String,
    pub env_names: Vec<String>,
    pub credential_names: Vec<String>,
    pub config_keys: Vec<String>,
    pub timeout_seconds: u32,
    pub outcome: String,
    pub reason: String,
    pub worker_started: bool,
    pub worker_stopped: bool,
    pub output_digest: String,
    pub output_size: u32,
    pub actor: String,
    pub created_at: i64,
}

pub struct ExtensionMcpRegisterRequest<'a> {
    pub project_id: &'a str,
    pub key: ExtensionKey<'a>,
    pub actor: &'a str,
    /// Required opaque approval token. An empty value fails closed with
    /// `extension_mcp_unauthorized`.
    pub approval_ref: &'a str,
    pub transport_kind: &'a str,
    pub transport_ref: &'a str,
    pub timeout_seconds: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtensionMcpServerRecord {
    pub server_seq: i64,
    pub project_id: String,
    pub install_seq: i64,
    pub install_scope: InstallScope,
    pub extension_id: String,
    pub version: String,
    pub server_id: String,
    pub transport_kind: String,
    pub transport_ref: String,
    pub timeout_seconds: u32,
    pub permission_digest: String,
    pub state: String,
    pub approval_ref: String,
    pub registered_by: String,
    pub created_at: i64,
    pub updated_at: i64,
}

/// Validated plan for one lazy MCP health check or tool call. Health plans
/// leave `tool_name`, `arguments_json` and `arguments_digest` empty.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtensionMcpPlan {
    pub project_id: String,
    pub server_seq: i64,
    pub server_id: String,
    pub install_seq: i64,
    pub install_scope: InstallScope,
    pub extension_id: String,
    pub version: String,
    pub permission_digest: String,
    pub transport_kind: String,
    pub transport_ref: String,
    pub timeout_seconds: u32,
    pub actor: String,
    pub approval_ref: String,
    pub scope_kind: String,
    pub scope_id: String,
    pub tool_name: String,
    pub arguments_json: String,
    pub arguments_digest: String,
}

pub struct ExtensionMcpAccessRequest<'a> {
    pub project_id: &'a str,
    pub actor: &'a str,
    pub server_id: &'a str,
    /// Required opaque approval token.
    pub approval_ref: &'a str,
    pub context: ScopeContext,
}

pub struct ExtensionMcpCallRequest<'a> {
    pub project_id: &'a str,
    pub actor: &'a str,
    pub server_id: &'a str,
    pub approval_ref: &'a str,
    pub context: ScopeContext,
    pub tool_name: &'a str,
    pub arguments_json: &'a str,
}

pub struct ExtensionMcpHealthCompletion<'a> {
    pub outcome: &'a str,
    pub reason: &'a str,
    pub connected: bool,
    pub tools_count: u32,
}

pub struct ExtensionMcpCallCompletion<'a> {
    pub outcome: &'a str,
    pub reason: &'a str,
    pub is_error: bool,
    pub output_digest: &'a str,
    pub output_size: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtensionMcpHealthRecord {
    pub check_seq: i64,
    pub server_seq: i64,
    pub project_id: String,
    pub server_id: String,
    pub outcome: String,
    pub reason: String,
    pub connected: bool,
    pub tools_count: u32,
    pub checked_by: String,
    pub created_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtensionMcpCallRecord {
    pub call_seq: i64,
    pub server_seq: i64,
    pub project_id: String,
    pub server_id: String,
    pub tool_name: String,
    pub arguments_digest: String,
    pub outcome: String,
    pub reason: String,
    pub is_error: bool,
    pub output_digest: String,
    pub output_size: u32,
    pub called_by: String,
    pub created_at: i64,
}

// ---------------------------------------------------------------------------
// Slice 2 internal helpers
// ---------------------------------------------------------------------------

fn validate_digest(value: &str) -> Result<(), StorageError> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(ext_error("extension_identity"));
    }
    Ok(())
}

/// Redacts the free-text manifest fields and the instruction body, revalidates
/// the stored rendition and returns `(stored_manifest, manifest_json, body)`.
fn redact_package_free_text(
    manifest: &Manifest,
    skill_md: &str,
    redactor: &dyn PayloadRedactor,
) -> Result<(Manifest, String, String), StorageError> {
    let text = json!({
        "name": manifest.name,
        "description": manifest.description,
        "license": manifest.license,
        "instruction_body": skill_md,
    });
    let redacted = redactor
        .redact(&text)
        .map_err(|_| ext_error("extension_redaction"))?;
    let redacted_field = |key: &str| -> Result<String, StorageError> {
        redacted
            .get(key)
            .and_then(Value::as_str)
            .map(str::to_string)
            .ok_or_else(|| ext_error("extension_redaction"))
    };
    if redacted.as_object().map(|map| map.len()) != Some(4) {
        return Err(ext_error("extension_redaction"));
    }
    let mut stored_manifest = manifest.clone();
    stored_manifest.name = redacted_field("name")?;
    stored_manifest.description = redacted_field("description")?;
    stored_manifest.license = redacted_field("license")?;
    let stored_body = redacted_field("instruction_body")?;
    let stored_manifest = parse_manifest_value(&stored_manifest.to_value())
        .map_err(|_| ext_error("extension_redaction"))?;
    if stored_body.len() > impkeeper_extensions::MAX_BODY_BYTES
        || (stored_body.is_empty() != skill_md.is_empty())
    {
        return Err(ext_error("extension_redaction"));
    }
    if !stored_body.is_empty() {
        let Ok((frontmatter, _)) = parse_skill_md(&stored_body) else {
            return Err(ext_error("extension_redaction"));
        };
        let version_text = stored_manifest.version.to_string();
        if frontmatter.name != stored_manifest.id
            || frontmatter
                .version
                .as_deref()
                .is_some_and(|version| version != version_text)
        {
            return Err(ext_error("extension_redaction"));
        }
    }
    let manifest_json = canonical_json(&stored_manifest.to_value());
    Ok((stored_manifest, manifest_json, stored_body))
}

fn identity_manifest_value(manifest: &Manifest) -> Value {
    let mut value = manifest.to_value();
    if let Some(map) = value.as_object_mut() {
        for key in ["name", "description", "license"] {
            map.remove(key);
        }
    }
    value
}

fn is_hex_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

struct CachedPackage {
    manifest_json: String,
    instruction_body: String,
    manifest: Manifest,
    files: Vec<FileEntry>,
}

fn files_identity(files: &[FileEntry]) -> Value {
    let mut sorted: Vec<&FileEntry> = files.iter().collect();
    sorted.sort_by(|a, b| a.path.cmp(&b.path));
    Value::Array(
        sorted
            .iter()
            .map(|file| {
                json!({
                    "path": file.path,
                    "size": file.size,
                    "sha256": file.sha256,
                    "kind": file.kind.as_str(),
                })
            })
            .collect(),
    )
}

fn cached_identity(cached: &CachedPackage) -> Value {
    json!({
        "manifest": identity_manifest_value(&cached.manifest),
        "files": files_identity(&cached.files),
    })
}

fn load_latest_lock_row(
    conn: &Connection,
    project_id: &str,
) -> Result<Option<ExtensionLockRevisionRecord>, StorageError> {
    let raw = conn
        .query_row(
            "SELECT project_id, revision, lock_json, revision_digest, written_by, created_at
             FROM extension_lock_revisions WHERE project_id = ?1
             ORDER BY revision DESC LIMIT 1",
            params![project_id],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, i64>(5)?,
                ))
            },
        )
        .optional()?;
    raw.map(
        |(project_id, revision, lock_json, revision_digest, written_by, created_at)| {
            let lockfile = parse_lockfile(&lock_json).map_err(|_| payload_error())?;
            if lockfile.revision_digest() != revision_digest
                || u32::try_from(revision).map_err(|_| payload_error())? == 0
            {
                return Err(payload_error());
            }
            Ok(ExtensionLockRevisionRecord {
                project_id,
                revision: u32::try_from(revision).map_err(|_| payload_error())?,
                revision_digest,
                lockfile,
                written_by,
                created_at,
            })
        },
    )
    .transpose()
}

fn load_lock_revision(
    conn: &Connection,
    project_id: &str,
    revision: u32,
) -> Result<Option<ExtensionLockRevisionRecord>, StorageError> {
    let raw = conn
        .query_row(
            "SELECT project_id, revision, lock_json, revision_digest, written_by, created_at
             FROM extension_lock_revisions WHERE project_id = ?1 AND revision = ?2",
            params![project_id, i64::from(revision)],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, i64>(5)?,
                ))
            },
        )
        .optional()?;
    raw.map(
        |(project_id, revision, lock_json, revision_digest, written_by, created_at)| {
            let lockfile = parse_lockfile(&lock_json).map_err(|_| payload_error())?;
            if lockfile.revision_digest() != revision_digest {
                return Err(payload_error());
            }
            Ok(ExtensionLockRevisionRecord {
                project_id,
                revision: u32::try_from(revision).map_err(|_| payload_error())?,
                revision_digest,
                lockfile,
                written_by,
                created_at,
            })
        },
    )
    .transpose()
}

/// First visible block (global or the project's own) matching id, version and
/// digest (an empty stored digest matches every digest). Returns the reason.
fn lookup_block(
    conn: &Connection,
    project_id: &str,
    extension_id: &str,
    version: &str,
    integrity_digest: &str,
) -> Result<Option<String>, StorageError> {
    conn.query_row(
        "SELECT reason FROM extension_version_blocks
         WHERE (block_scope = 'global' OR (block_scope = 'project' AND project_id = ?1))
           AND extension_id = ?2 AND version = ?3
           AND (integrity_digest = '' OR integrity_digest = ?4)
         ORDER BY block_seq ASC LIMIT 1",
        params![project_id, extension_id, version, integrity_digest],
        |row| row.get::<_, String>(0),
    )
    .optional()
    .map_err(Into::into)
}

type RawCacheTuple = (
    String,
    String,
    String,
    String,
    String,
    String,
    String,
    String,
    i64,
    String,
    i64,
);

struct CachedRow {
    record: ExtensionCacheEntryRecord,
    body: String,
    files: Vec<FileEntry>,
}

const CACHE_SELECT: &str = "SELECT extension_id, version, integrity_digest, permission_digest,
        extension_type, manifest_json, instruction_body, rendition_digest, file_count, cached_by,
        cached_at
     FROM extension_cache_entries";

/// Deterministic digest over the stored rendition (redacted manifest, stored
/// inventory metadata and stored instruction body). It detects tampering of
/// any stored cache field even when free text was redacted at write time.
fn cache_rendition_digest(manifest: &Manifest, files: &[FileEntry], body: &str) -> String {
    let mut sorted: Vec<&FileEntry> = files.iter().collect();
    sorted.sort_by(|a, b| a.path.cmp(&b.path));
    // The `synapbench-` prefix is part of the persisted rendition digest input
    // and must never change, so pre-rename cache entries keep matching.
    let mut buffer = String::from("synapbench-extension-cache-rendition-v1\n");
    buffer.push_str(&canonical_json(&manifest.to_value()));
    buffer.push('\n');
    for file in sorted {
        buffer.push_str(&format!(
            "{}\0{}\0{}\0{}\n",
            file.path,
            file.sha256,
            file.size,
            file.kind.as_str()
        ));
    }
    buffer.push_str(body);
    content_sha256(buffer.as_bytes())
}

fn decode_cache_tuple(
    raw: RawCacheTuple,
) -> Result<(ExtensionCacheEntryRecord, String, String), StorageError> {
    let (
        id,
        version,
        digest,
        permission_digest,
        type_label,
        manifest_json,
        body,
        rendition_digest,
        file_count,
        cached_by,
        cached_at,
    ) = raw;
    let manifest = parse_manifest(&manifest_json).map_err(|_| payload_error())?;
    let extension_type = ExtensionType::from_label(&type_label).ok_or_else(payload_error)?;
    if !is_hex_digest(&digest)
        || !is_hex_digest(&permission_digest)
        || !is_hex_digest(&rendition_digest)
        || manifest.id != id
        || manifest.version.to_string() != version
        || manifest.extension_type != extension_type
        || compute_permission_digest(&manifest) != permission_digest
        || !(0..=impkeeper_extensions::MAX_PACKAGE_FILES as i64).contains(&file_count)
        || body.len() > impkeeper_extensions::MAX_BODY_BYTES
        || !is_host_token(&cached_by, MAX_EXTENSION_ACTOR_CHARS)
    {
        return Err(payload_error());
    }
    Ok((
        ExtensionCacheEntryRecord {
            extension_id: id,
            version,
            integrity_digest: digest,
            permission_digest,
            extension_type,
            file_count: u32::try_from(file_count).map_err(|_| payload_error())?,
            cached_by,
            cached_at,
            manifest,
        },
        body,
        rendition_digest,
    ))
}

fn validate_cached_body(
    manifest: &Manifest,
    files: &[FileEntry],
    body: &str,
) -> Result<(), StorageError> {
    if body.len() > impkeeper_extensions::MAX_BODY_BYTES
        || body
            .chars()
            .any(|c| c == '\0' || (c.is_control() && !matches!(c, '\n' | '\t' | '\r')))
    {
        return Err(payload_error());
    }
    let skill_entry = files
        .iter()
        .any(|file| file.path == impkeeper_extensions::SKILL_FILE_PATH);
    if manifest.extension_type == ExtensionType::Skill && (!skill_entry || body.is_empty()) {
        return Err(payload_error());
    }
    if body.is_empty() == skill_entry {
        return Err(payload_error());
    }
    if !body.is_empty() {
        let Ok((frontmatter, _)) = parse_skill_md(body) else {
            return Err(payload_error());
        };
        let version_text = manifest.version.to_string();
        if frontmatter.name != manifest.id
            || frontmatter
                .version
                .as_deref()
                .is_some_and(|version| version != version_text)
        {
            return Err(payload_error());
        }
    }
    for entry in &manifest.entry_points {
        if !files.iter().any(|file| file.path == entry.path) {
            return Err(payload_error());
        }
    }
    Ok(())
}

fn load_cache_row(
    conn: &Connection,
    extension_id: &str,
    version: &str,
    integrity_digest: &str,
) -> Result<Option<CachedRow>, StorageError> {
    let stored = conn
        .query_row(
            &format!(
                "{CACHE_SELECT} WHERE extension_id = ?1 AND version = ?2 AND integrity_digest = ?3"
            ),
            params![extension_id, version, integrity_digest],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, String>(5)?,
                    row.get::<_, String>(6)?,
                    row.get::<_, String>(7)?,
                    row.get::<_, i64>(8)?,
                    row.get::<_, String>(9)?,
                    row.get::<_, i64>(10)?,
                ))
            },
        )
        .optional()?;
    let Some((record, body, rendition_digest)) = stored.map(decode_cache_tuple).transpose()? else {
        return Ok(None);
    };
    let files = load_cache_files(conn, extension_id, version, integrity_digest)?;
    if files.len() != record.file_count as usize
        || cache_rendition_digest(&record.manifest, &files, &body) != rendition_digest
    {
        return Err(payload_error());
    }
    validate_cached_body(&record.manifest, &files, &body)?;
    Ok(Some(CachedRow {
        record,
        body,
        files,
    }))
}

fn load_cache_files(
    conn: &Connection,
    extension_id: &str,
    version: &str,
    integrity_digest: &str,
) -> Result<Vec<FileEntry>, StorageError> {
    let mut stmt = conn.prepare(
        "SELECT path, size_bytes, sha256, kind FROM extension_cache_files
         WHERE extension_id = ?1 AND version = ?2 AND integrity_digest = ?3
         ORDER BY path ASC",
    )?;
    let rows = stmt
        .query_map(params![extension_id, version, integrity_digest], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    let mut total: u64 = 0;
    let mut files = Vec::with_capacity(rows.len());
    for (path, size, sha256, kind) in rows {
        validate_relative_path(&path, "extension_payload").map_err(|_| payload_error())?;
        if !is_hex_digest(&sha256) {
            return Err(payload_error());
        }
        let size = u64::try_from(size).map_err(|_| payload_error())?;
        if size > impkeeper_extensions::MAX_FILE_BYTES {
            return Err(payload_error());
        }
        total = total.saturating_add(size);
        let kind = FileKind::from_label(&kind).ok_or_else(payload_error)?;
        if (kind == FileKind::Instructions) != (path == impkeeper_extensions::SKILL_FILE_PATH) {
            return Err(payload_error());
        }
        files.push(FileEntry {
            path,
            size,
            sha256,
            kind,
        });
    }
    if total > impkeeper_extensions::MAX_PACKAGE_BYTES {
        return Err(payload_error());
    }
    let mut seen = std::collections::BTreeSet::new();
    for file in &files {
        if !seen.insert(file.path.to_ascii_lowercase()) {
            return Err(payload_error());
        }
    }
    Ok(files)
}

/// Loads and revalidates a cached package against a lock entry. Any missing
/// cache row, malformed stored row or digest mismatch fails with the fixed
/// label `extension_integrity_mismatch` (a tampered cache).
fn prepare_cached_entry(
    conn: &Connection,
    entry: &LockEntry,
) -> Result<CachedPackage, StorageError> {
    let version_text = entry.version.to_string();
    let Some(row) = load_cache_row(conn, &entry.id, &version_text, &entry.integrity_digest)
        .map_err(|_| ext_error("extension_integrity_mismatch"))?
    else {
        return Err(ext_error("extension_cache_missing"));
    };
    if row.record.permission_digest != entry.permission_digest
        || row.record.integrity_digest != entry.integrity_digest
        || row.record.manifest.id != entry.id
        || row.record.manifest.version != entry.version
    {
        return Err(ext_error("extension_integrity_mismatch"));
    }
    let manifest_json = canonical_json(&row.record.manifest.to_value());
    Ok(CachedPackage {
        manifest_json,
        instruction_body: row.body,
        manifest: row.record.manifest,
        files: row.files,
    })
}

/// Installs a prepared cached package into the project's own scope as
/// `installed_disabled`, writing the audit row with `decision`. Never writes
/// a review, activation or grant.
fn write_cached_install(
    tx: &Transaction<'_>,
    project_id: &str,
    entry: &LockEntry,
    cached: &CachedPackage,
    actor: &str,
    now: i64,
    decision: &'static str,
) -> Result<ExtensionLockEntryOutcome, StorageError> {
    let version_text = entry.version.to_string();
    let key = ExtensionKey {
        scope: InstallScope::Project,
        extension_id: &entry.id,
        version: &version_text,
    };
    if let Some(existing) = load_install(tx, project_id, &key)? {
        if existing.record.integrity_digest != entry.integrity_digest {
            return Err(ext_error("extension_integrity_conflict"));
        }
        // Already present: pure no-op with no audit row.
        return Ok(ExtensionLockEntryOutcome {
            extension_id: entry.id.clone(),
            version: version_text,
            installed: false,
            already_installed: true,
        });
    }
    tx.execute(
        "INSERT INTO extension_installs
            (install_scope, project_id, extension_id, version, extension_type,
             integrity_digest, permission_digest, origin_kind, state, manifest_json,
             instruction_body, file_count, installed_by, installed_at)
         VALUES ('project', ?1, ?2, ?3, ?4, ?5, ?6, ?7, 'installed_disabled', ?8, ?9, ?10, ?11, ?12)",
        params![
            project_id,
            entry.id,
            version_text,
            cached.manifest.extension_type.as_str(),
            entry.integrity_digest,
            entry.permission_digest,
            cached.manifest.origin.as_str(),
            cached.manifest_json,
            cached.instruction_body,
            cached.files.len() as i64,
            actor,
            now,
        ],
    )?;
    let install_seq = tx.last_insert_rowid();
    for file in &cached.files {
        tx.execute(
            "INSERT INTO extension_files (install_seq, path, size_bytes, sha256, kind)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                install_seq,
                file.path,
                i64::try_from(file.size).map_err(|_| payload_error())?,
                file.sha256,
                file.kind.as_str(),
            ],
        )?;
    }
    insert_audit(
        tx,
        &AuditEntry {
            project_id,
            install_scope: InstallScope::Project,
            extension_id: &entry.id,
            version: &version_text,
            decision,
            reason: "installed",
            scope_kind: "",
            scope_id: "",
            actor,
            now,
        },
    )?;
    Ok(ExtensionLockEntryOutcome {
        extension_id: entry.id.clone(),
        version: version_text,
        installed: true,
        already_installed: false,
    })
}

type RawBlockTuple = (String, String, String, String, String, String, String, i64);

fn decode_block_tuple(raw: RawBlockTuple) -> Result<ExtensionBlockRecord, StorageError> {
    let (
        scope_label,
        project_id,
        extension_id,
        version,
        integrity_digest,
        reason,
        blocked_by,
        blocked_at,
    ) = raw;
    let block_scope = InstallScope::from_label(&scope_label).ok_or_else(payload_error)?;
    if !is_extension_id(&extension_id)
        || validate_version_text(&version).is_err()
        || !(integrity_digest.is_empty() || is_hex_digest(&integrity_digest))
        || !is_host_token(&reason, MAX_EXTENSION_REASON_CHARS)
        || !is_host_token(&blocked_by, MAX_EXTENSION_ACTOR_CHARS)
    {
        return Err(payload_error());
    }
    match block_scope {
        InstallScope::Global if !project_id.is_empty() => return Err(payload_error()),
        InstallScope::Project
            if !is_host_token(&project_id, MAX_EXTENSION_PROJECT_CHARS)
                || project_id == "global" =>
        {
            return Err(payload_error());
        }
        _ => {}
    }
    Ok(ExtensionBlockRecord {
        block_scope,
        project_id,
        extension_id,
        version,
        integrity_digest,
        reason,
        blocked_by,
        blocked_at,
    })
}

fn load_block(
    conn: &Connection,
    scope: InstallScope,
    owner: &str,
    extension_id: &str,
    version: &str,
    integrity_digest: &str,
) -> Result<Option<ExtensionBlockRecord>, StorageError> {
    let raw = conn
        .query_row(
            "SELECT block_scope, project_id, extension_id, version, integrity_digest,
                    reason, blocked_by, blocked_at
             FROM extension_version_blocks
             WHERE block_scope = ?1 AND project_id = ?2 AND extension_id = ?3
               AND version = ?4 AND integrity_digest = ?5",
            params![
                scope.as_str(),
                owner,
                extension_id,
                version,
                integrity_digest
            ],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, String>(5)?,
                    row.get::<_, String>(6)?,
                    row.get::<_, i64>(7)?,
                ))
            },
        )
        .optional()?;
    raw.map(decode_block_tuple).transpose()
}

fn decode_permission_request(value: &Value) -> Result<PermissionRequest, StorageError> {
    let map = value.as_object().ok_or_else(payload_error)?;
    if map.len() != 2 || !map.contains_key("kind") || !map.contains_key("target") {
        return Err(payload_error());
    }
    let kind_label = map
        .get("kind")
        .and_then(Value::as_str)
        .ok_or_else(payload_error)?;
    let target = map
        .get("target")
        .and_then(Value::as_str)
        .ok_or_else(payload_error)?;
    let kind = PermissionKind::from_label(kind_label).ok_or_else(payload_error)?;
    if !is_permission_target(target) {
        return Err(payload_error());
    }
    Ok(PermissionRequest {
        kind,
        target: target.to_string(),
    })
}

fn decode_string_list(value: &Value) -> Result<Vec<String>, StorageError> {
    let items = value.as_array().ok_or_else(payload_error)?;
    let mut names = Vec::with_capacity(items.len());
    for item in items {
        let name = item.as_str().ok_or_else(payload_error)?;
        if !impkeeper_extensions::is_name_token(name) {
            return Err(payload_error());
        }
        names.push(name.to_string());
    }
    if names.windows(2).any(|pair| pair[0] >= pair[1]) {
        return Err(payload_error());
    }
    Ok(names)
}

fn decode_permission_diff(text: &str) -> Result<PermissionDiff, StorageError> {
    let value: Value = serde_json::from_str(text).map_err(|_| payload_error())?;
    let map = value.as_object().ok_or_else(payload_error)?;
    let expected = [
        "added_permissions",
        "removed_permissions",
        "added_credentials",
        "removed_credentials",
        "added_tools",
        "removed_tools",
        "permission_increase",
    ];
    if map.len() != expected.len() || expected.iter().any(|key| !map.contains_key(*key)) {
        return Err(payload_error());
    }
    let decode_perms = |key: &str| -> Result<Vec<PermissionRequest>, StorageError> {
        let requests: Vec<PermissionRequest> = map
            .get(key)
            .and_then(Value::as_array)
            .ok_or_else(payload_error)?
            .iter()
            .map(decode_permission_request)
            .collect::<Result<_, _>>()?;
        if requests.windows(2).any(|pair| pair[0] >= pair[1]) {
            return Err(payload_error());
        }
        Ok(requests)
    };
    let added_permissions = decode_perms("added_permissions")?;
    let removed_permissions = decode_perms("removed_permissions")?;
    let added_credentials =
        decode_string_list(map.get("added_credentials").ok_or_else(payload_error)?)?;
    let removed_credentials =
        decode_string_list(map.get("removed_credentials").ok_or_else(payload_error)?)?;
    let added_tools = decode_string_list(map.get("added_tools").ok_or_else(payload_error)?)?;
    let removed_tools = decode_string_list(map.get("removed_tools").ok_or_else(payload_error)?)?;
    let permission_increase = map
        .get("permission_increase")
        .and_then(Value::as_bool)
        .ok_or_else(payload_error)?;
    let expected_increase =
        !added_permissions.is_empty() || !added_credentials.is_empty() || !added_tools.is_empty();
    if permission_increase != expected_increase {
        return Err(payload_error());
    }
    Ok(PermissionDiff {
        added_permissions,
        removed_permissions,
        added_credentials,
        removed_credentials,
        added_tools,
        removed_tools,
        permission_increase,
    })
}

// ---------------------------------------------------------------------------
// Row decoding
// ---------------------------------------------------------------------------

pub(crate) struct InstallRow {
    pub(crate) install_seq: i64,
    pub(crate) record: ExtensionInstallRecord,
    pub(crate) instruction_bytes: usize,
}

const INSTALL_SELECT: &str = "SELECT install_seq, install_scope, project_id, extension_id, version,
        extension_type, integrity_digest, permission_digest, origin_kind, state, manifest_json,
        file_count, installed_by, installed_at, length(CAST(instruction_body AS BLOB))
     FROM extension_installs";

type RawInstall = (
    i64,
    String,
    String,
    String,
    String,
    String,
    String,
    String,
    String,
    String,
    String,
    i64,
    String,
    i64,
    i64,
);

fn raw_install(row: &rusqlite::Row<'_>) -> rusqlite::Result<RawInstall> {
    Ok((
        row.get(0)?,
        row.get(1)?,
        row.get(2)?,
        row.get(3)?,
        row.get(4)?,
        row.get(5)?,
        row.get(6)?,
        row.get(7)?,
        row.get(8)?,
        row.get(9)?,
        row.get(10)?,
        row.get(11)?,
        row.get(12)?,
        row.get(13)?,
        row.get(14)?,
    ))
}

pub(crate) fn payload_error() -> StorageError {
    ext_error("extension_payload")
}

fn decode_install(raw: RawInstall) -> Result<InstallRow, StorageError> {
    let (
        install_seq,
        scope_label,
        project_id,
        extension_id,
        version,
        type_label,
        integrity_digest,
        permission_digest,
        origin_label,
        state_label,
        manifest_json,
        file_count,
        installed_by,
        installed_at,
        instruction_bytes,
    ) = raw;
    let install_scope = InstallScope::from_label(&scope_label).ok_or_else(payload_error)?;
    let manifest = parse_manifest(&manifest_json).map_err(|_| payload_error())?;
    let extension_type = ExtensionType::from_label(&type_label).ok_or_else(payload_error)?;
    let origin = OriginKind::from_label(&origin_label).ok_or_else(payload_error)?;
    let state = InstallState::from_label(&state_label).ok_or_else(payload_error)?;
    if manifest.id != extension_id
        || manifest.version.to_string() != version
        || manifest.extension_type != extension_type
        || manifest.origin != origin
        || compute_permission_digest(&manifest) != permission_digest
        || (install_scope == InstallScope::Global) != project_id.is_empty()
    {
        return Err(payload_error());
    }
    Ok(InstallRow {
        install_seq,
        instruction_bytes: usize::try_from(instruction_bytes).map_err(|_| payload_error())?,
        record: ExtensionInstallRecord {
            install_scope,
            project_id,
            extension_id,
            version,
            extension_type,
            integrity_digest,
            permission_digest,
            origin,
            state,
            file_count: u32::try_from(file_count).map_err(|_| payload_error())?,
            installed_by,
            installed_at,
            manifest,
        },
    })
}

pub(crate) fn load_install(
    conn: &Connection,
    project_id: &str,
    key: &ExtensionKey<'_>,
) -> Result<Option<InstallRow>, StorageError> {
    let owner = project_key(key.scope, project_id);
    let raw = conn
        .query_row(
            &format!(
                "{INSTALL_SELECT}
                 WHERE install_scope = ?1 AND project_id = ?2 AND extension_id = ?3 AND version = ?4"
            ),
            params![key.scope.as_str(), owner, key.extension_id, key.version],
            raw_install,
        )
        .optional()?;
    raw.map(decode_install).transpose()
}

pub(crate) fn require_install(
    conn: &Connection,
    project_id: &str,
    key: &ExtensionKey<'_>,
) -> Result<InstallRow, StorageError> {
    load_install(conn, project_id, key)?.ok_or_else(|| ext_error("extension_not_found"))
}

pub(crate) fn visible_installs(
    conn: &Connection,
    project_id: &str,
) -> Result<Vec<InstallRow>, StorageError> {
    let mut stmt = conn.prepare(&format!(
        "{INSTALL_SELECT}
         WHERE (install_scope = 'project' AND project_id = ?1) OR install_scope = 'global'
         ORDER BY install_seq ASC"
    ))?;
    let raws = stmt
        .query_map(params![project_id], raw_install)?
        .collect::<Result<Vec<_>, _>>()?;
    raws.into_iter().map(decode_install).collect()
}

fn decode_scope_rule(kind: &str, id: String, state: &str) -> Result<ScopeRule, StorageError> {
    let kind = ScopeKind::from_label(kind).ok_or_else(payload_error)?;
    let state = ActivationState::from_label(state).ok_or_else(payload_error)?;
    Ok(ScopeRule {
        scope: ScopeRef { kind, id },
        state,
    })
}

pub(crate) fn install_rules(
    conn: &Connection,
    project_id: &str,
    install_seq: i64,
) -> Result<Vec<ScopeRule>, StorageError> {
    let mut stmt = conn.prepare(
        "SELECT scope_kind, scope_id, state FROM extension_activations
         WHERE project_id = ?1 AND install_seq = ?2
         ORDER BY scope_kind, scope_id",
    )?;
    let rows = stmt
        .query_map(params![project_id, install_seq], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    rows.into_iter()
        .map(|(kind, id, state)| decode_scope_rule(&kind, id, &state))
        .collect()
}

fn all_project_rules(
    conn: &Connection,
    project_id: &str,
) -> Result<BTreeMap<i64, Vec<ScopeRule>>, StorageError> {
    let mut stmt = conn.prepare(
        "SELECT install_seq, scope_kind, scope_id, state FROM extension_activations
         WHERE project_id = ?1 ORDER BY install_seq, scope_kind, scope_id",
    )?;
    let rows = stmt
        .query_map(params![project_id], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    let mut map: BTreeMap<i64, Vec<ScopeRule>> = BTreeMap::new();
    for (seq, kind, id, state) in rows {
        map.entry(seq)
            .or_default()
            .push(decode_scope_rule(&kind, id, &state)?);
    }
    Ok(map)
}

struct RawActivation {
    project_id: String,
    kind: String,
    id: String,
    state: String,
    approval_ref: Option<String>,
    updated_by: String,
    created_at: i64,
    updated_at: i64,
}

fn decode_activation(
    install: &ExtensionInstallRecord,
    raw: RawActivation,
) -> Result<ExtensionActivationRecord, StorageError> {
    let rule = decode_scope_rule(&raw.kind, raw.id, &raw.state)?;
    Ok(ExtensionActivationRecord {
        project_id: raw.project_id,
        install_scope: install.install_scope,
        extension_id: install.extension_id.clone(),
        version: install.version.clone(),
        scope: rule.scope,
        state: rule.state,
        approval_ref: raw.approval_ref,
        updated_by: raw.updated_by,
        created_at: raw.created_at,
        updated_at: raw.updated_at,
    })
}

fn raw_activation(row: &rusqlite::Row<'_>) -> rusqlite::Result<RawActivation> {
    Ok(RawActivation {
        project_id: row.get(0)?,
        kind: row.get(1)?,
        id: row.get(2)?,
        state: row.get(3)?,
        approval_ref: row.get(4)?,
        updated_by: row.get(5)?,
        created_at: row.get(6)?,
        updated_at: row.get(7)?,
    })
}

const ACTIVATION_SELECT: &str = "SELECT project_id, scope_kind, scope_id, state, approval_ref,
        updated_by, created_at, updated_at FROM extension_activations";

fn load_activation(
    conn: &Connection,
    project_id: &str,
    install: &InstallRow,
    scope: &ScopeRef,
) -> Result<Option<ExtensionActivationRecord>, StorageError> {
    let raw = conn
        .query_row(
            &format!(
                "{ACTIVATION_SELECT}
                 WHERE project_id = ?1 AND install_seq = ?2 AND scope_kind = ?3 AND scope_id = ?4"
            ),
            params![
                project_id,
                install.install_seq,
                scope.kind.as_str(),
                scope.id
            ],
            raw_activation,
        )
        .optional()?;
    raw.map(|raw| decode_activation(&install.record, raw))
        .transpose()
}

// ---------------------------------------------------------------------------
// Audit
// ---------------------------------------------------------------------------

pub(crate) struct AuditEntry<'a> {
    pub(crate) project_id: &'a str,
    pub(crate) install_scope: InstallScope,
    pub(crate) extension_id: &'a str,
    pub(crate) version: &'a str,
    pub(crate) decision: &'static str,
    pub(crate) reason: &'a str,
    pub(crate) scope_kind: &'a str,
    pub(crate) scope_id: &'a str,
    pub(crate) actor: &'a str,
    pub(crate) now: i64,
}

pub(crate) fn insert_audit(tx: &Connection, entry: &AuditEntry<'_>) -> Result<(), StorageError> {
    tx.execute(
        "INSERT INTO extension_audit
            (project_id, install_scope, extension_id, version, decision, reason,
             scope_kind, scope_id, actor, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        params![
            entry.project_id,
            entry.install_scope.as_str(),
            entry.extension_id,
            entry.version,
            entry.decision,
            entry.reason,
            entry.scope_kind,
            entry.scope_id,
            entry.actor,
            entry.now,
        ],
    )?;
    Ok(())
}

/// Records a refusal against a visible install and commits it, then returns
/// the refusal label as the call's error.
pub(crate) fn refuse<T>(
    tx: Transaction<'_>,
    project_id: &str,
    install: &ExtensionInstallRecord,
    scope: Option<&ScopeRef>,
    actor: &str,
    now: i64,
    label: &'static str,
) -> Result<T, StorageError> {
    insert_audit(
        &tx,
        &AuditEntry {
            project_id,
            install_scope: install.install_scope,
            extension_id: &install.extension_id,
            version: &install.version,
            decision: "refusal",
            reason: label,
            scope_kind: scope.map(|s| s.kind.as_str()).unwrap_or(""),
            scope_id: scope.map(|s| s.id.as_str()).unwrap_or(""),
            actor,
            now,
        },
    )?;
    tx.commit()?;
    Err(ext_error(label))
}

fn decode_audit(row: &rusqlite::Row<'_>) -> Result<ExtensionAuditRecord, StorageError> {
    let scope_label: String = row.get(2)?;
    Ok(ExtensionAuditRecord {
        audit_seq: row.get(0)?,
        project_id: row.get(1)?,
        install_scope: InstallScope::from_label(&scope_label).ok_or_else(payload_error)?,
        extension_id: row.get(3)?,
        version: row.get(4)?,
        decision: row.get(5)?,
        reason: row.get(6)?,
        scope_kind: row.get(7)?,
        scope_id: row.get(8)?,
        actor: row.get(9)?,
        created_at: row.get(10)?,
    })
}

const AUDIT_SELECT: &str = "SELECT audit_seq, project_id, install_scope, extension_id, version,
        decision, reason, scope_kind, scope_id, actor, created_at FROM extension_audit";

fn list_audit(
    conn: &Connection,
    owner: &str,
    after_seq: i64,
    limit: u32,
) -> Result<Vec<ExtensionAuditRecord>, StorageError> {
    if after_seq < 0 {
        return Err(ext_error("extension_limit"));
    }
    limit_ok(limit)?;
    let mut stmt = conn.prepare(&format!(
        "{AUDIT_SELECT} WHERE project_id = ?1 AND audit_seq > ?2 ORDER BY audit_seq ASC LIMIT ?3"
    ))?;
    let mut rows = stmt.query(params![owner, after_seq, i64::from(limit)])?;
    let mut records = Vec::new();
    while let Some(row) = rows.next()? {
        records.push(decode_audit(row)?);
    }
    Ok(records)
}

pub(crate) fn load_review(
    conn: &Connection,
    project_id: &str,
    install: &InstallRow,
) -> Result<Option<ExtensionReviewRecord>, StorageError> {
    let raw = conn
        .query_row(
            "SELECT permission_digest, approval_ref, reviewed_by, reviewed_at
             FROM extension_reviews WHERE project_id = ?1 AND install_seq = ?2",
            params![project_id, install.install_seq],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, i64>(3)?,
                ))
            },
        )
        .optional()?;
    Ok(raw.map(
        |(permission_digest, approval_ref, reviewed_by, reviewed_at)| ExtensionReviewRecord {
            project_id: project_id.to_string(),
            install_scope: install.record.install_scope,
            extension_id: install.record.extension_id.clone(),
            version: install.record.version.clone(),
            permission_digest,
            approval_ref,
            reviewed_by,
            reviewed_at,
        },
    ))
}

fn validate_filter(filter: &CatalogFilter) -> Result<(), StorageError> {
    if filter.requested_names.len() > 32
        || filter
            .requested_names
            .iter()
            .any(|name| !is_extension_id(name))
    {
        return Err(ext_error("extension_filter"));
    }
    for value in [&filter.language, &filter.phase, &filter.role]
        .into_iter()
        .flatten()
    {
        if !impkeeper_extensions::is_name_token(value) {
            return Err(ext_error("extension_filter"));
        }
    }
    Ok(())
}

fn candidates(
    conn: &Connection,
    context: &ScopeContext,
) -> Result<Vec<CatalogCandidate>, StorageError> {
    let installs = visible_installs(conn, &context.project_id)?;
    let rules = all_project_rules(conn, &context.project_id)?;
    let empty = Vec::new();
    let mut candidates = Vec::with_capacity(installs.len());
    for install in installs {
        let revoked = crate::extensions_provenance::extension_revoked(
            conn,
            &context.project_id,
            &install.record.extension_id,
            &install.record.version,
            &install.record.integrity_digest,
        )?;
        let availability = if revoked {
            Availability::Denied
        } else {
            resolve_availability(rules.get(&install.install_seq).unwrap_or(&empty), context)
        };
        candidates.push(CatalogCandidate {
            metadata: CatalogMetadata::from_manifest(
                &install.record.manifest,
                install.record.install_scope,
                install.instruction_bytes,
            ),
            state: install.record.state,
            availability,
        });
    }
    Ok(candidates)
}

// ---------------------------------------------------------------------------
// Slice 3 helpers, decoding and stored-row revalidation
// ---------------------------------------------------------------------------

fn decode_token_list(
    text: &str,
    max_items: usize,
    check: fn(&str) -> bool,
) -> Result<Vec<String>, StorageError> {
    let value: Value = serde_json::from_str(text).map_err(|_| payload_error())?;
    let items = value.as_array().ok_or_else(payload_error)?;
    if items.len() > max_items {
        return Err(payload_error());
    }
    let mut names = Vec::with_capacity(items.len());
    for item in items {
        let name = item.as_str().ok_or_else(payload_error)?;
        if !check(name) {
            return Err(payload_error());
        }
        names.push(name.to_string());
    }
    if names.windows(2).any(|pair| pair[0] >= pair[1]) {
        return Err(payload_error());
    }
    Ok(names)
}

fn name_token_check(name: &str) -> bool {
    is_name_token(name)
}

fn host_token_check(name: &str) -> bool {
    is_host_token(name, 64)
}

fn encode_sorted(mut values: Vec<String>) -> String {
    values.sort();
    json!(values).to_string()
}

pub(crate) fn install_active_for(
    conn: &Connection,
    project_id: &str,
    install_seq: i64,
    context: &ScopeContext,
) -> Result<bool, StorageError> {
    let rules = install_rules(conn, project_id, install_seq)?;
    Ok(resolve_availability(&rules, context) == Availability::Active)
}

fn check_unique_tokens(
    values: &[String],
    max: usize,
    check: fn(&str) -> bool,
    label: &'static str,
) -> Result<(), StorageError> {
    if values.len() > max {
        return Err(ext_error(label));
    }
    let mut seen = BTreeSet::new();
    for value in values {
        if !check(value) || !seen.insert(value.as_str()) {
            return Err(ext_error(label));
        }
    }
    Ok(())
}

pub(crate) fn load_install_by_seq(
    conn: &Connection,
    project_id: &str,
    install_seq: i64,
) -> Result<Option<InstallRow>, StorageError> {
    let raw = conn
        .query_row(
            &format!(
                "{INSTALL_SELECT} WHERE install_seq = ?1 AND (install_scope = 'global' \
                 OR (install_scope = 'project' AND project_id = ?2))"
            ),
            params![install_seq, project_id],
            raw_install,
        )
        .optional()?;
    raw.map(decode_install).transpose()
}

fn digest_or_empty(value: &str) -> bool {
    value.is_empty() || (value.len() == 64 && is_hex_digest(value))
}

fn u32_field(value: i64) -> Result<u32, StorageError> {
    u32::try_from(value).map_err(|_| payload_error())
}

type RawWorkerRun = (
    i64,
    String,
    i64,
    String,
    String,
    String,
    String,
    String,
    String,
    String,
    String,
    String,
    String,
    String,
    String,
    i64,
    String,
    String,
    i64,
    i64,
    String,
    i64,
    String,
    i64,
);

const WORKER_RUN_SELECT: &str = "SELECT run_seq, project_id, install_seq, install_scope, extension_id, \
    version, scope_kind, scope_id, entry_point_kind, entry_point_path, input_names_json, input_digest, \
    env_names_json, credential_names_json, config_keys_json, timeout_seconds, outcome, reason, \
    worker_started, worker_stopped, output_digest, output_size, actor, created_at \
    FROM extension_worker_runs";

fn raw_worker_run(row: &rusqlite::Row<'_>) -> rusqlite::Result<RawWorkerRun> {
    Ok((
        row.get(0)?,
        row.get(1)?,
        row.get(2)?,
        row.get(3)?,
        row.get(4)?,
        row.get(5)?,
        row.get(6)?,
        row.get(7)?,
        row.get(8)?,
        row.get(9)?,
        row.get(10)?,
        row.get(11)?,
        row.get(12)?,
        row.get(13)?,
        row.get(14)?,
        row.get(15)?,
        row.get(16)?,
        row.get(17)?,
        row.get(18)?,
        row.get(19)?,
        row.get(20)?,
        row.get(21)?,
        row.get(22)?,
        row.get(23)?,
    ))
}

fn decode_worker_run(raw: RawWorkerRun) -> Result<ExtensionWorkerRunRecord, StorageError> {
    let (
        run_seq,
        project_id,
        _install_seq,
        install_scope_label,
        extension_id,
        version,
        scope_kind_label,
        scope_id,
        entry_point_kind,
        entry_point_path,
        input_names_json,
        input_digest,
        env_names_json,
        credential_names_json,
        config_keys_json,
        timeout_seconds,
        outcome,
        reason,
        worker_started,
        worker_stopped,
        output_digest,
        output_size,
        actor,
        created_at,
    ) = raw;
    if run_seq < 1
        || !is_host_token(&project_id, MAX_EXTENSION_PROJECT_CHARS)
        || project_id == "global"
        || !is_extension_id(&extension_id)
        || validate_version_text(&version).is_err()
        || ScopeKind::from_label(&scope_kind_label).is_none()
        || !is_host_token(&scope_id, 64)
        || !matches!(entry_point_kind.as_str(), "script" | "executable")
        || validate_relative_path(&entry_point_path, "extension_payload").is_err()
        || !is_hex_digest(&input_digest)
        || !(1..=60).contains(&timeout_seconds)
        || !(0..=1).contains(&worker_started)
        || !(0..=1).contains(&worker_stopped)
        || !digest_or_empty(&output_digest)
        || (output_digest.is_empty() && output_size != 0)
        || !(0..=4096).contains(&output_size)
        || !is_host_token(&actor, MAX_EXTENSION_ACTOR_CHARS)
    {
        return Err(payload_error());
    }
    let install_scope = InstallScope::from_label(&install_scope_label).ok_or_else(payload_error)?;
    let input_names = decode_token_list(&input_names_json, 16, name_token_check)?;
    let env_names = decode_token_list(&env_names_json, 16, host_token_check)?;
    let credential_names = decode_token_list(&credential_names_json, 16, name_token_check)?;
    let config_keys = decode_token_list(&config_keys_json, 16, name_token_check)?;
    let started = worker_started != 0;
    let stopped = worker_stopped != 0;
    validate_worker_completion(&outcome, &reason, started, stopped).map_err(|_| payload_error())?;
    Ok(ExtensionWorkerRunRecord {
        run_seq,
        project_id,
        install_scope,
        extension_id,
        version,
        scope_kind: scope_kind_label,
        scope_id,
        entry_point_kind,
        entry_point_path,
        input_names,
        input_digest,
        env_names,
        credential_names,
        config_keys,
        timeout_seconds: u32_field(timeout_seconds)?,
        outcome,
        reason,
        worker_started: started,
        worker_stopped: stopped,
        output_digest,
        output_size: u32_field(output_size)?,
        actor,
        created_at,
    })
}

type RawMcpServer = (
    i64,
    String,
    i64,
    String,
    String,
    String,
    String,
    String,
    String,
    i64,
    String,
    String,
    String,
    String,
    i64,
    i64,
);

const MCP_SERVER_SELECT: &str = "SELECT server_seq, project_id, install_seq, install_scope, extension_id, \
    version, server_id, transport_kind, transport_ref, timeout_seconds, permission_digest, state, \
    approval_ref, registered_by, created_at, updated_at FROM extension_mcp_servers";

fn raw_mcp_server(row: &rusqlite::Row<'_>) -> rusqlite::Result<RawMcpServer> {
    Ok((
        row.get(0)?,
        row.get(1)?,
        row.get(2)?,
        row.get(3)?,
        row.get(4)?,
        row.get(5)?,
        row.get(6)?,
        row.get(7)?,
        row.get(8)?,
        row.get(9)?,
        row.get(10)?,
        row.get(11)?,
        row.get(12)?,
        row.get(13)?,
        row.get(14)?,
        row.get(15)?,
    ))
}

fn decode_mcp_server(raw: RawMcpServer) -> Result<ExtensionMcpServerRecord, StorageError> {
    let (
        server_seq,
        project_id,
        install_seq,
        install_scope_label,
        extension_id,
        version,
        server_id,
        transport_kind,
        transport_ref,
        timeout_seconds,
        permission_digest,
        state,
        approval_ref,
        registered_by,
        created_at,
        updated_at,
    ) = raw;
    if server_seq < 1
        || !is_host_token(&project_id, MAX_EXTENSION_PROJECT_CHARS)
        || project_id == "global"
        || !is_extension_id(&extension_id)
        || validate_version_text(&version).is_err()
        || !is_extension_id(&server_id)
        || validate_mcp_transport(&transport_kind, &transport_ref).is_err()
        || !(1..=60).contains(&timeout_seconds)
        || !is_hex_digest(&permission_digest)
        || !matches!(state.as_str(), "registered" | "disconnected")
        || !is_host_token(&approval_ref, MAX_EXTENSION_APPROVAL_REF_CHARS)
        || !is_host_token(&registered_by, MAX_EXTENSION_ACTOR_CHARS)
    {
        return Err(payload_error());
    }
    let install_scope = InstallScope::from_label(&install_scope_label).ok_or_else(payload_error)?;
    Ok(ExtensionMcpServerRecord {
        server_seq,
        project_id,
        install_seq,
        install_scope,
        extension_id,
        version,
        server_id,
        transport_kind,
        transport_ref,
        timeout_seconds: u32_field(timeout_seconds)?,
        permission_digest,
        state,
        approval_ref,
        registered_by,
        created_at,
        updated_at,
    })
}

fn load_mcp_server(
    conn: &Connection,
    project_id: &str,
    server_id: &str,
) -> Result<Option<ExtensionMcpServerRecord>, StorageError> {
    let raw = conn
        .query_row(
            &format!("{MCP_SERVER_SELECT} WHERE project_id = ?1 AND server_id = ?2"),
            params![project_id, server_id],
            raw_mcp_server,
        )
        .optional()?;
    raw.map(decode_mcp_server).transpose()
}

fn load_mcp_server_by_seq(
    conn: &Connection,
    project_id: &str,
    server_seq: i64,
) -> Result<Option<ExtensionMcpServerRecord>, StorageError> {
    let raw = conn
        .query_row(
            &format!("{MCP_SERVER_SELECT} WHERE project_id = ?1 AND server_seq = ?2"),
            params![project_id, server_seq],
            raw_mcp_server,
        )
        .optional()?;
    raw.map(decode_mcp_server).transpose()
}

type RawMcpHealth = (
    i64,
    i64,
    String,
    String,
    String,
    String,
    i64,
    i64,
    String,
    i64,
);

const MCP_HEALTH_SELECT: &str = "SELECT check_seq, server_seq, project_id, server_id, outcome, reason, \
    connected, tools_count, checked_by, created_at FROM extension_mcp_health_checks";

fn raw_mcp_health(row: &rusqlite::Row<'_>) -> rusqlite::Result<RawMcpHealth> {
    Ok((
        row.get(0)?,
        row.get(1)?,
        row.get(2)?,
        row.get(3)?,
        row.get(4)?,
        row.get(5)?,
        row.get(6)?,
        row.get(7)?,
        row.get(8)?,
        row.get(9)?,
    ))
}

fn decode_mcp_health(raw: RawMcpHealth) -> Result<ExtensionMcpHealthRecord, StorageError> {
    let (
        check_seq,
        server_seq,
        project_id,
        server_id,
        outcome,
        reason,
        connected,
        tools_count,
        checked_by,
        created_at,
    ) = raw;
    if check_seq < 1
        || server_seq < 1
        || !is_host_token(&project_id, MAX_EXTENSION_PROJECT_CHARS)
        || project_id == "global"
        || !is_extension_id(&server_id)
        || !(0..=1).contains(&connected)
        || !(0..=32).contains(&tools_count)
        || !is_host_token(&checked_by, MAX_EXTENSION_ACTOR_CHARS)
    {
        return Err(payload_error());
    }
    let is_connected = connected != 0;
    let count = u32_field(tools_count)?;
    validate_mcp_health_completion(&outcome, &reason, is_connected, count)
        .map_err(|_| payload_error())?;
    Ok(ExtensionMcpHealthRecord {
        check_seq,
        server_seq,
        project_id,
        server_id,
        outcome,
        reason,
        connected: is_connected,
        tools_count: count,
        checked_by,
        created_at,
    })
}

type RawMcpCall = (
    i64,
    i64,
    String,
    String,
    String,
    String,
    String,
    String,
    i64,
    String,
    i64,
    String,
    i64,
);

const MCP_CALL_SELECT: &str = "SELECT call_seq, server_seq, project_id, server_id, tool_name, \
    arguments_digest, outcome, reason, is_error, output_digest, output_size, called_by, created_at \
    FROM extension_mcp_calls";

fn raw_mcp_call(row: &rusqlite::Row<'_>) -> rusqlite::Result<RawMcpCall> {
    Ok((
        row.get(0)?,
        row.get(1)?,
        row.get(2)?,
        row.get(3)?,
        row.get(4)?,
        row.get(5)?,
        row.get(6)?,
        row.get(7)?,
        row.get(8)?,
        row.get(9)?,
        row.get(10)?,
        row.get(11)?,
        row.get(12)?,
    ))
}

fn decode_mcp_call(raw: RawMcpCall) -> Result<ExtensionMcpCallRecord, StorageError> {
    let (
        call_seq,
        server_seq,
        project_id,
        server_id,
        tool_name,
        arguments_digest,
        outcome,
        reason,
        is_error,
        output_digest,
        output_size,
        called_by,
        created_at,
    ) = raw;
    if call_seq < 1
        || server_seq < 1
        || !is_host_token(&project_id, MAX_EXTENSION_PROJECT_CHARS)
        || project_id == "global"
        || !is_extension_id(&server_id)
        || validate_mcp_tool_name(&tool_name).is_err()
        || !is_hex_digest(&arguments_digest)
        || !(0..=1).contains(&is_error)
        || !digest_or_empty(&output_digest)
        || (output_digest.is_empty() && output_size != 0)
        || !(0..=65536).contains(&output_size)
        || !is_host_token(&called_by, MAX_EXTENSION_ACTOR_CHARS)
    {
        return Err(payload_error());
    }
    let size = u32_field(output_size)?;
    let error_flag = is_error != 0;
    validate_mcp_call_completion(&outcome, &reason, error_flag, size)
        .map_err(|_| payload_error())?;
    Ok(ExtensionMcpCallRecord {
        call_seq,
        server_seq,
        project_id,
        server_id,
        tool_name,
        arguments_digest,
        outcome,
        reason,
        is_error: error_flag,
        output_digest,
        output_size: size,
        called_by,
        created_at,
    })
}

fn prepare_mcp_plan(
    conn: &mut Connection,
    request: &ExtensionMcpAccessRequest<'_>,
    tool: Option<(&str, &str, &str)>,
    approval: &dyn ExtensionApprovalVerifier,
    clock: &dyn Clock,
    redactor: &dyn PayloadRedactor,
) -> Result<ExtensionMcpPlan, StorageError> {
    require_extension_schema(conn)?;
    validate_project(request.project_id)?;
    validate_actor(request.actor)?;
    if !is_extension_id(request.server_id) {
        return Err(ext_error("extension_identity"));
    }
    if request.approval_ref.is_empty() {
        return Err(ext_error("extension_mcp_unauthorized"));
    }
    validate_approval_ref(request.approval_ref)?;
    request.context.validate().map_err(pure_error)?;
    if request.context.project_id != request.project_id {
        return Err(ext_error("extension_scope_invalid"));
    }
    let mut payload = json!({
        "project_id": request.project_id,
        "actor": request.actor,
        "server_id": request.server_id,
        "approval_ref": request.approval_ref,
    });
    if let Some((tool_name, arguments_json, arguments_digest)) = tool {
        payload["tool"] = json!({
            "tool_name": tool_name,
            "arguments_json": arguments_json,
            "arguments_digest": arguments_digest,
        });
    }
    redact_unchanged(redactor, &payload, "extension_redaction")?;
    let now = clock.now_unix_seconds();
    let project_id = request.project_id;
    let scope = ScopeRef::project(project_id);
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let server = load_mcp_server(&tx, project_id, request.server_id)?
        .ok_or_else(|| ext_error("extension_mcp_not_found"))?;
    let install = load_install_by_seq(&tx, project_id, server.install_seq)?
        .ok_or_else(|| ext_error("extension_mcp_not_found"))?;
    let refusal = |tx: Transaction<'_>, label: &'static str| {
        refuse::<ExtensionMcpPlan>(
            tx,
            project_id,
            &install.record,
            Some(&scope),
            request.actor,
            now,
            label,
        )
    };
    if server.state == "disconnected" {
        return refusal(tx, "extension_mcp_disconnected");
    }
    if install.record.state == InstallState::Disabled {
        return refusal(tx, "extension_install_disabled");
    }
    let manifest = &install.record.manifest;
    if mcp_entry_point(manifest).is_none() {
        return refusal(tx, "extension_executable_unsupported");
    }
    if crate::extensions_provenance::extension_revoked(
        &tx,
        project_id,
        &install.record.extension_id,
        &install.record.version,
        &install.record.integrity_digest,
    )? {
        return refusal(tx, "extension_quarantined");
    }
    match load_review(&tx, project_id, &install)? {
        Some(review)
            if review.permission_digest == install.record.permission_digest
                && server.permission_digest == install.record.permission_digest => {}
        _ => return refusal(tx, "extension_permission_unreviewed"),
    }
    if !install_active_for(&tx, project_id, install.install_seq, &request.context)? {
        return refusal(tx, "extension_not_active");
    }
    if let Err(error) = validate_mcp_permission(manifest) {
        return refusal(tx, error.label());
    }
    if let Err(error) = validate_mcp_timeout(server.timeout_seconds, manifest) {
        return refusal(tx, error.label());
    }
    if let Some((tool_name, _, _)) = tool
        && !manifest.tools.iter().any(|declared| declared == tool_name)
    {
        return refusal(tx, "extension_mcp_tool_undeclared");
    }
    redact_unchanged(
        redactor,
        &json!({
            "extension_id": server.extension_id,
            "version": server.version,
            "server_id": server.server_id,
            "transport_kind": server.transport_kind,
            "transport_ref": server.transport_ref,
        }),
        "extension_redaction",
    )?;
    let (tool_name, arguments_json, arguments_digest) = match tool {
        Some((name, json_text, digest)) => {
            (name.to_string(), json_text.to_string(), digest.to_string())
        }
        None => (String::new(), String::new(), String::new()),
    };
    let binding = if tool_name.is_empty() {
        mcp_health_approval_binding(McpAccessApprovalInput {
            project_id,
            extension_id: &server.extension_id,
            version: &server.version,
            install_scope: server.install_scope.as_str(),
            permission_digest: &server.permission_digest,
            server_id: &server.server_id,
            transport_kind: &server.transport_kind,
            transport_ref: &server.transport_ref,
            timeout_seconds: server.timeout_seconds,
        })
    } else {
        mcp_call_approval_binding(McpCallApprovalInput {
            project_id,
            extension_id: &server.extension_id,
            version: &server.version,
            install_scope: server.install_scope.as_str(),
            permission_digest: &server.permission_digest,
            server_id: &server.server_id,
            transport_kind: &server.transport_kind,
            transport_ref: &server.transport_ref,
            timeout_seconds: server.timeout_seconds,
            tool_name: &tool_name,
            arguments_digest: &arguments_digest,
        })
    };
    if let Err(label) = approval.verify_extension_approval(request.approval_ref, &binding, now) {
        return Err(ext_error(label));
    }
    Ok(ExtensionMcpPlan {
        project_id: project_id.to_string(),
        server_seq: server.server_seq,
        server_id: server.server_id.clone(),
        install_seq: server.install_seq,
        install_scope: server.install_scope,
        extension_id: server.extension_id,
        version: server.version,
        permission_digest: server.permission_digest,
        transport_kind: server.transport_kind,
        transport_ref: server.transport_ref,
        timeout_seconds: server.timeout_seconds,
        actor: request.actor.to_string(),
        approval_ref: request.approval_ref.to_string(),
        scope_kind: "project".to_string(),
        scope_id: project_id.to_string(),
        tool_name,
        arguments_json,
        arguments_digest,
    })
}

fn validate_mcp_plan(plan: &ExtensionMcpPlan) -> Result<(), StorageError> {
    validate_project(&plan.project_id)?;
    validate_actor(&plan.actor)?;
    if plan.server_seq < 1
        || plan.install_seq < 1
        || !is_extension_id(&plan.server_id)
        || !is_extension_id(&plan.extension_id)
        || validate_version_text(&plan.version).is_err()
        || !is_hex_digest(&plan.permission_digest)
        || validate_mcp_transport(&plan.transport_kind, &plan.transport_ref).is_err()
        || !(1..=60).contains(&plan.timeout_seconds)
        || validate_approval_ref(&plan.approval_ref).is_err()
        || !is_host_token(&plan.scope_id, 64)
        || ScopeKind::from_label(&plan.scope_kind).is_none()
    {
        return Err(payload_error());
    }
    Ok(())
}

fn verify_plan_server(tx: &Transaction<'_>, plan: &ExtensionMcpPlan) -> Result<(), StorageError> {
    let server = load_mcp_server_by_seq(tx, &plan.project_id, plan.server_seq)?
        .ok_or_else(|| ext_error("extension_mcp_not_found"))?;
    if server.server_id != plan.server_id
        || server.state != "registered"
        || server.install_seq != plan.install_seq
        || server.extension_id != plan.extension_id
        || server.version != plan.version
        || server.install_scope != plan.install_scope
        || server.permission_digest != plan.permission_digest
        || server.transport_kind != plan.transport_kind
        || server.transport_ref != plan.transport_ref
        || server.timeout_seconds != plan.timeout_seconds
    {
        return Err(ext_error("extension_mcp_conflict"));
    }
    Ok(())
}

fn verify_worker_plan_install(
    tx: &Transaction<'_>,
    plan: &ExtensionWorkerPlan,
) -> Result<(), StorageError> {
    let install = load_install_by_seq(tx, &plan.project_id, plan.install_seq)?
        .ok_or_else(|| ext_error("extension_worker_conflict"))?;
    if install.record.extension_id != plan.extension_id
        || install.record.version != plan.version
        || install.record.install_scope != plan.install_scope
        || install.record.permission_digest != plan.permission_digest
    {
        return Err(ext_error("extension_worker_conflict"));
    }
    Ok(())
}

fn validate_plan_token_list(values: &[String], max: usize, check: fn(&str) -> bool) -> bool {
    values.len() <= max
        && values.iter().all(|value| check(value))
        && !values.windows(2).any(|pair| pair[0] >= pair[1])
}

impl Database {
    /// True when the schema-28 extension tables are present and exact.
    pub fn has_extension_schema(&self) -> Result<bool, StorageError> {
        has_extension_schema(&self.conn)
    }

    /// Records a validated package snapshot as `installed_disabled`. Nothing is
    /// executed, read from disk or granted. Re-installing an identical package
    /// is idempotent; the same identity with a different digest fails with
    /// `extension_integrity_conflict`.
    pub fn install_extension_package(
        &mut self,
        request: &ExtensionInstallRequest<'_>,
        clock: &dyn Clock,
        redactor: &dyn PayloadRedactor,
    ) -> Result<ExtensionInstallOutcome, StorageError> {
        require_extension_schema(&self.conn)?;
        let (install_scope, owner) = match request.target {
            InstallTarget::Global => (InstallScope::Global, ""),
            InstallTarget::Project(project_id) => {
                validate_project(project_id)?;
                (InstallScope::Project, project_id)
            }
        };
        validate_actor(request.actor)?;
        let validated = validate_package(request.snapshot).map_err(pure_error)?;
        let manifest = &validated.snapshot.manifest;
        let files: Vec<&FileEntry> = {
            let mut sorted: Vec<&FileEntry> = validated.snapshot.files.iter().collect();
            sorted.sort_by(|a, b| a.path.cmp(&b.path));
            sorted
        };

        // Identity and token fields must survive redaction unchanged; the
        // free-text fields are stored in their redacted rendition.
        let identity_manifest = identity_manifest_value(manifest);
        let identity = json!({
            "project_id": owner,
            "install_scope": install_scope.as_str(),
            "actor": request.actor,
            "integrity_digest": validated.integrity_digest,
            "permission_digest": validated.permission_digest,
            "manifest": identity_manifest,
            "files": files.iter().map(|file| json!({
                "path": file.path,
                "size": file.size,
                "sha256": file.sha256,
                "kind": file.kind.as_str(),
            })).collect::<Vec<_>>(),
        });
        redact_unchanged(redactor, &identity, "extension_redaction")?;
        let (_stored_manifest, manifest_json, stored_body) =
            redact_package_free_text(manifest, &validated.snapshot.skill_md, redactor)?;

        let now = clock.now_unix_seconds();
        let key = ExtensionKey {
            scope: install_scope,
            extension_id: &manifest.id,
            version: &manifest.version.to_string(),
        };
        let version = manifest.version.to_string();
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if let Some(existing) = load_install(&tx, owner, &key)? {
            if existing.record.integrity_digest == validated.integrity_digest {
                return Ok(ExtensionInstallOutcome {
                    record: existing.record,
                    already_installed: true,
                });
            }
            return refuse(
                tx,
                owner,
                &existing.record,
                None,
                request.actor,
                now,
                "extension_integrity_conflict",
            );
        }
        tx.execute(
            "INSERT INTO extension_installs
                (install_scope, project_id, extension_id, version, extension_type,
                 integrity_digest, permission_digest, origin_kind, state, manifest_json,
                 instruction_body, file_count, installed_by, installed_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'installed_disabled', ?9, ?10, ?11, ?12, ?13)",
            params![
                install_scope.as_str(),
                owner,
                manifest.id,
                version,
                manifest.extension_type.as_str(),
                validated.integrity_digest,
                validated.permission_digest,
                manifest.origin.as_str(),
                manifest_json,
                stored_body,
                files.len() as i64,
                request.actor,
                now,
            ],
        )?;
        let install_seq = tx.last_insert_rowid();
        for file in &files {
            tx.execute(
                "INSERT INTO extension_files (install_seq, path, size_bytes, sha256, kind)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    install_seq,
                    file.path,
                    i64::try_from(file.size).map_err(|_| payload_error())?,
                    file.sha256,
                    file.kind.as_str(),
                ],
            )?;
        }
        insert_audit(
            &tx,
            &AuditEntry {
                project_id: owner,
                install_scope,
                extension_id: &manifest.id,
                version: &version,
                decision: "install",
                reason: "ok",
                scope_kind: "",
                scope_id: "",
                actor: request.actor,
                now,
            },
        )?;
        let record = require_install(&tx, owner, &key)?.record;
        tx.commit()?;
        Ok(ExtensionInstallOutcome {
            record,
            already_installed: false,
        })
    }

    /// Reads one install visible to the calling project (its own project
    /// install or a global install); anything else is `extension_not_found`.
    pub fn get_extension_install(
        &self,
        project_id: &str,
        key: &ExtensionKey<'_>,
    ) -> Result<ExtensionInstallRecord, StorageError> {
        require_extension_schema(&self.conn)?;
        validate_project(project_id)?;
        validate_key(key)?;
        Ok(require_install(&self.conn, project_id, key)?.record)
    }

    /// Bounded listing (1..=256) of the installs visible to the project:
    /// its own installs and global installs, ascending by install order.
    pub fn list_extension_installs(
        &self,
        project_id: &str,
        limit: u32,
    ) -> Result<Vec<ExtensionInstallRecord>, StorageError> {
        require_extension_schema(&self.conn)?;
        validate_project(project_id)?;
        limit_ok(limit)?;
        let mut installs = visible_installs(&self.conn, project_id)?;
        installs.truncate(limit as usize);
        Ok(installs.into_iter().map(|install| install.record).collect())
    }

    /// Bounded metadata-only overview (at most `MAX_EXTENSION_LIST` = 256
    /// rows) of the installs visible to the project: its own project installs
    /// and global installs in ascending install order. Each row carries the
    /// stored manifest name, requested permissions sorted by kind order then
    /// target, credential names sorted ascending, the permission digest,
    /// whether this project has a review matching that digest, and the WP09
    /// availability resolved for the project request context
    /// (`ScopeContext::project(project_id)`). Refuses a missing or drifted
    /// extension schema with `extension_schema`. Never reads or returns
    /// instruction bodies, file contents, approval references or actors.
    pub fn list_extension_overview_bounded(
        &self,
        project_id: &str,
    ) -> Result<(Vec<ExtensionOverviewRecord>, bool), StorageError> {
        require_extension_schema(&self.conn)?;
        validate_project(project_id)?;
        let limit = i64::from(MAX_EXTENSION_LIST);
        let mut stmt = self.conn.prepare(&format!(
            "{INSTALL_SELECT}
             WHERE (install_scope = 'project' AND project_id = ?1) OR install_scope = 'global'
             ORDER BY install_seq ASC LIMIT ?2"
        ))?;
        let raws = stmt
            .query_map(params![project_id, limit + 1], raw_install)?
            .collect::<Result<Vec<_>, _>>()?;
        let truncated = raws.len() > MAX_EXTENSION_LIST as usize;
        let context = ScopeContext::project(project_id);
        let mut rows = Vec::new();
        for raw in raws.into_iter().take(MAX_EXTENSION_LIST as usize) {
            let install = decode_install(raw)?;
            let mut permissions = install.record.manifest.permissions.clone();
            permissions
                .sort_by(|a, b| (a.kind, a.target.as_str()).cmp(&(b.kind, b.target.as_str())));
            let mut credential_names = install.record.manifest.credentials.clone();
            credential_names.sort();
            let rules = install_rules(&self.conn, project_id, install.install_seq)?;
            let project_activation = resolve_availability(&rules, &context);
            let reviewed = load_review(&self.conn, project_id, &install)?
                .is_some_and(|review| review.permission_digest == install.record.permission_digest);
            rows.push(ExtensionOverviewRecord {
                extension_id: install.record.extension_id,
                version: install.record.version,
                extension_type: install.record.extension_type,
                name: install.record.manifest.name,
                install_scope: install.record.install_scope,
                install_state: install.record.state,
                permissions,
                credential_names,
                permission_digest: install.record.permission_digest,
                reviewed,
                project_activation,
            });
        }
        Ok((rows, truncated))
    }

    /// Inventory metadata of one visible install (never file content).
    pub fn list_extension_files(
        &self,
        project_id: &str,
        key: &ExtensionKey<'_>,
    ) -> Result<Vec<FileEntry>, StorageError> {
        require_extension_schema(&self.conn)?;
        validate_project(project_id)?;
        validate_key(key)?;
        let install = require_install(&self.conn, project_id, key)?;
        let mut stmt = self.conn.prepare(
            "SELECT path, size_bytes, sha256, kind FROM extension_files
             WHERE install_seq = ?1 ORDER BY path ASC",
        )?;
        let rows = stmt
            .query_map(params![install.install_seq], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        rows.into_iter()
            .map(|(path, size, sha256, kind)| {
                Ok(FileEntry {
                    path,
                    size: u64::try_from(size).map_err(|_| payload_error())?,
                    sha256,
                    kind: FileKind::from_label(&kind).ok_or_else(payload_error)?,
                })
            })
            .collect()
    }

    /// Records a permission review bound to the install and its exact
    /// permission-set digest. A request is not a grant: the review only makes
    /// activation possible.
    pub fn review_extension_permissions(
        &mut self,
        request: &ExtensionReviewRequest<'_>,
        approval: &dyn ExtensionApprovalVerifier,
        clock: &dyn Clock,
        redactor: &dyn PayloadRedactor,
    ) -> Result<ExtensionReviewRecord, StorageError> {
        require_extension_schema(&self.conn)?;
        validate_project(request.project_id)?;
        validate_key(&request.key)?;
        validate_actor(request.actor)?;
        validate_approval_ref(request.approval_ref)?;
        redact_unchanged(
            redactor,
            &json!({
                "project_id": request.project_id,
                "extension_id": request.key.extension_id,
                "version": request.key.version,
                "install_scope": request.key.scope.as_str(),
                "permission_digest": request.permission_digest,
                "approval_ref": request.approval_ref,
                "actor": request.actor,
            }),
            "extension_redaction",
        )?;
        let now = clock.now_unix_seconds();
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let install = require_install(&tx, request.project_id, &request.key)?;
        if install.record.state == InstallState::Disabled {
            return refuse(
                tx,
                request.project_id,
                &install.record,
                None,
                request.actor,
                now,
                "extension_install_disabled",
            );
        }
        if request.permission_digest != install.record.permission_digest {
            return refuse(
                tx,
                request.project_id,
                &install.record,
                None,
                request.actor,
                now,
                "extension_review_mismatch",
            );
        }
        let binding = review_approval_binding(
            request.project_id,
            &install.record.extension_id,
            &install.record.version,
            install.record.install_scope.as_str(),
            &install.record.permission_digest,
        );
        if let Err(label) = approval.verify_extension_approval(request.approval_ref, &binding, now)
        {
            return Err(ext_error(label));
        }
        if let Some(existing) = load_review(&tx, request.project_id, &install)? {
            return Ok(existing);
        }
        tx.execute(
            "INSERT INTO extension_reviews
                (project_id, install_seq, permission_digest, approval_ref, reviewed_by, reviewed_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                request.project_id,
                install.install_seq,
                install.record.permission_digest,
                request.approval_ref,
                request.actor,
                now,
            ],
        )?;
        insert_audit(
            &tx,
            &AuditEntry {
                project_id: request.project_id,
                install_scope: install.record.install_scope,
                extension_id: &install.record.extension_id,
                version: &install.record.version,
                decision: "review",
                reason: "ok",
                scope_kind: "",
                scope_id: "",
                actor: request.actor,
                now,
            },
        )?;
        let record = load_review(&tx, request.project_id, &install)?.ok_or_else(payload_error)?;
        tx.commit()?;
        Ok(record)
    }

    /// Reads the calling project's review of a visible install, if any.
    pub fn get_extension_review(
        &self,
        project_id: &str,
        key: &ExtensionKey<'_>,
    ) -> Result<Option<ExtensionReviewRecord>, StorageError> {
        require_extension_schema(&self.conn)?;
        validate_project(project_id)?;
        validate_key(key)?;
        let install = require_install(&self.conn, project_id, key)?;
        load_review(&self.conn, project_id, &install)
    }

    /// Activates a declarative skill at one scope of the calling project.
    /// Requires an approval reference and a review matching the install's
    /// permission-set digest; refuses executable types and any scope a
    /// broader restriction already covers.
    pub fn activate_extension(
        &mut self,
        request: &ExtensionActivationRequest<'_>,
        approval: &dyn ExtensionApprovalVerifier,
        clock: &dyn Clock,
        redactor: &dyn PayloadRedactor,
    ) -> Result<ExtensionActivationRecord, StorageError> {
        require_extension_schema(&self.conn)?;
        validate_project(request.project_id)?;
        validate_key(&request.key)?;
        validate_actor(request.actor)?;
        validate_activation_scope(&request.scope, request.project_id).map_err(pure_error)?;
        if let Some(approval_ref) = request.approval_ref {
            validate_approval_ref(approval_ref)?;
        }
        redact_unchanged(
            redactor,
            &json!({
                "project_id": request.project_id,
                "extension_id": request.key.extension_id,
                "version": request.key.version,
                "install_scope": request.key.scope.as_str(),
                "scope_kind": request.scope.kind.as_str(),
                "scope_id": request.scope.id,
                "approval_ref": request.approval_ref,
                "actor": request.actor,
            }),
            "extension_redaction",
        )?;
        let now = clock.now_unix_seconds();
        let project_id = request.project_id;
        let scope = &request.scope;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let install = require_install(&tx, project_id, &request.key)?;
        let refusal = |tx: Transaction<'_>, label: &'static str| {
            refuse::<ExtensionActivationRecord>(
                tx,
                project_id,
                &install.record,
                Some(scope),
                request.actor,
                now,
                label,
            )
        };
        if install.record.state == InstallState::Disabled {
            return refusal(tx, "extension_install_disabled");
        }
        if manifest_activation_kind(&install.record.manifest).is_none() {
            return refusal(tx, "extension_executable_unsupported");
        }
        let Some(approval_ref) = request.approval_ref else {
            return refusal(tx, "extension_activation_unauthorized");
        };
        match load_review(&tx, project_id, &install)? {
            Some(review) if review.permission_digest == install.record.permission_digest => {}
            _ => return refusal(tx, "extension_permission_unreviewed"),
        }
        let rules = install_rules(&tx, project_id, install.install_seq)?;
        if check_activation_allowed(&rules, scope, project_id).is_err() {
            return refusal(tx, "extension_scope_restricted");
        }
        if crate::extensions_provenance::extension_revoked(
            &tx,
            project_id,
            &install.record.extension_id,
            &install.record.version,
            &install.record.integrity_digest,
        )? {
            return refusal(tx, "extension_quarantined");
        }
        let binding = activation_approval_binding(
            project_id,
            &install.record.extension_id,
            &install.record.version,
            install.record.install_scope.as_str(),
            scope.kind.as_str(),
            &scope.id,
            &install.record.permission_digest,
        );
        if let Err(label) = approval.verify_extension_approval(approval_ref, &binding, now) {
            return Err(ext_error(label));
        }
        let existing = load_activation(&tx, project_id, &install, scope)?;
        if let Some(existing) = &existing
            && existing.state == ActivationState::Active
        {
            return Ok(existing.clone());
        }
        // Any active version of the same extension id in the project conflicts,
        // whatever scope row it was activated at: two versions of one id must
        // never be active (or exposed) together in the same project.
        let conflicting: bool = tx.query_row(
            "SELECT EXISTS (
                SELECT 1 FROM extension_activations a
                JOIN extension_installs i ON i.install_seq = a.install_seq
                WHERE a.project_id = ?1
                  AND a.state = 'active' AND i.extension_id = ?2 AND a.install_seq <> ?3)",
            params![project_id, install.record.extension_id, install.install_seq,],
            |row| row.get(0),
        )?;
        if conflicting {
            return refusal(tx, "extension_version_conflict");
        }
        if existing.is_some() {
            tx.execute(
                "UPDATE extension_activations
                 SET state = 'active', approval_ref = ?5, updated_by = ?6, updated_at = ?7
                 WHERE project_id = ?1 AND install_seq = ?2 AND scope_kind = ?3 AND scope_id = ?4",
                params![
                    project_id,
                    install.install_seq,
                    scope.kind.as_str(),
                    scope.id,
                    approval_ref,
                    request.actor,
                    now,
                ],
            )?;
        } else {
            tx.execute(
                "INSERT INTO extension_activations
                    (project_id, install_seq, scope_kind, scope_id, state, approval_ref,
                     updated_by, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, 'active', ?5, ?6, ?7, ?7)",
                params![
                    project_id,
                    install.install_seq,
                    scope.kind.as_str(),
                    scope.id,
                    approval_ref,
                    request.actor,
                    now,
                ],
            )?;
        }
        insert_audit(
            &tx,
            &AuditEntry {
                project_id,
                install_scope: install.record.install_scope,
                extension_id: &install.record.extension_id,
                version: &install.record.version,
                decision: "activate",
                reason: "ok",
                scope_kind: scope.kind.as_str(),
                scope_id: &scope.id,
                actor: request.actor,
                now,
            },
        )?;
        let record =
            load_activation(&tx, project_id, &install, scope)?.ok_or_else(payload_error)?;
        tx.commit()?;
        Ok(record)
    }

    /// Withdraws the activation at one scope. Idempotent: an already
    /// deactivated or revoked scope is returned unchanged; a scope that never
    /// had an activation is `extension_activation_not_found`.
    pub fn deactivate_extension(
        &mut self,
        change: &ExtensionScopeChange<'_>,
        clock: &dyn Clock,
        redactor: &dyn PayloadRedactor,
    ) -> Result<ExtensionActivationRecord, StorageError> {
        self.change_scope_state(change, ActivationState::Deactivated, clock, redactor)
    }

    /// Records an explicit restriction at one scope. A revoked scope denies
    /// the extension for that scope and everything narrower, cannot be
    /// re-activated in this slice and is idempotent. Revoking a scope that
    /// never had an activation creates the restriction.
    pub fn revoke_extension(
        &mut self,
        change: &ExtensionScopeChange<'_>,
        clock: &dyn Clock,
        redactor: &dyn PayloadRedactor,
    ) -> Result<ExtensionActivationRecord, StorageError> {
        self.change_scope_state(change, ActivationState::Revoked, clock, redactor)
    }

    fn change_scope_state(
        &mut self,
        change: &ExtensionScopeChange<'_>,
        target: ActivationState,
        clock: &dyn Clock,
        redactor: &dyn PayloadRedactor,
    ) -> Result<ExtensionActivationRecord, StorageError> {
        require_extension_schema(&self.conn)?;
        validate_project(change.project_id)?;
        validate_key(&change.key)?;
        validate_actor(change.actor)?;
        validate_activation_scope(&change.scope, change.project_id).map_err(pure_error)?;
        redact_unchanged(
            redactor,
            &json!({
                "project_id": change.project_id,
                "extension_id": change.key.extension_id,
                "version": change.key.version,
                "install_scope": change.key.scope.as_str(),
                "scope_kind": change.scope.kind.as_str(),
                "scope_id": change.scope.id,
                "actor": change.actor,
            }),
            "extension_redaction",
        )?;
        let now = clock.now_unix_seconds();
        let project_id = change.project_id;
        let scope = &change.scope;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let install = require_install(&tx, project_id, &change.key)?;
        let existing = load_activation(&tx, project_id, &install, scope)?;
        let decision = match target {
            ActivationState::Revoked => "revoke",
            _ => "deactivate",
        };
        match (&existing, target) {
            (Some(row), ActivationState::Revoked) if row.state == ActivationState::Revoked => {
                return Ok(row.clone());
            }
            (Some(row), ActivationState::Deactivated) if row.state != ActivationState::Active => {
                return Ok(row.clone());
            }
            (None, ActivationState::Deactivated) => {
                return Err(ext_error("extension_activation_not_found"));
            }
            _ => {}
        }
        if existing.is_some() {
            tx.execute(
                "UPDATE extension_activations
                 SET state = ?5, updated_by = ?6, updated_at = ?7
                 WHERE project_id = ?1 AND install_seq = ?2 AND scope_kind = ?3 AND scope_id = ?4",
                params![
                    project_id,
                    install.install_seq,
                    scope.kind.as_str(),
                    scope.id,
                    target.as_str(),
                    change.actor,
                    now,
                ],
            )?;
        } else {
            tx.execute(
                "INSERT INTO extension_activations
                    (project_id, install_seq, scope_kind, scope_id, state, approval_ref,
                     updated_by, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, NULL, ?6, ?7, ?7)",
                params![
                    project_id,
                    install.install_seq,
                    scope.kind.as_str(),
                    scope.id,
                    target.as_str(),
                    change.actor,
                    now,
                ],
            )?;
        }
        insert_audit(
            &tx,
            &AuditEntry {
                project_id,
                install_scope: install.record.install_scope,
                extension_id: &install.record.extension_id,
                version: &install.record.version,
                decision,
                reason: "ok",
                scope_kind: scope.kind.as_str(),
                scope_id: &scope.id,
                actor: change.actor,
                now,
            },
        )?;
        let record =
            load_activation(&tx, project_id, &install, scope)?.ok_or_else(payload_error)?;
        tx.commit()?;
        Ok(record)
    }

    /// Whether this project-scoped install is revoked for the calling project.
    pub fn extension_project_revoked(
        &self,
        project_id: &str,
        extension_id: &str,
        version: &str,
    ) -> Result<bool, StorageError> {
        require_extension_schema(&self.conn)?;
        validate_project(project_id)?;
        Ok(self
            .conn
            .query_row(
                "SELECT 1 FROM extension_activations a
                 JOIN extension_installs i ON i.install_seq = a.install_seq
                 WHERE a.project_id = ?1 AND a.scope_kind = 'project' AND a.state = 'revoked'
                   AND i.install_scope = 'project' AND i.project_id = ?1
                   AND i.extension_id = ?2 AND i.version = ?3",
                params![project_id, extension_id, version],
                |_| Ok(()),
            )
            .optional()?
            .is_some())
    }

    /// Bounded listing (1..=256) of the calling project's activation rows.
    pub fn list_extension_activations(
        &self,
        project_id: &str,
        limit: u32,
    ) -> Result<Vec<ExtensionActivationRecord>, StorageError> {
        require_extension_schema(&self.conn)?;
        validate_project(project_id)?;
        limit_ok(limit)?;
        let installs: BTreeMap<i64, InstallRow> = visible_installs(&self.conn, project_id)?
            .into_iter()
            .map(|install| (install.install_seq, install))
            .collect();
        let mut stmt = self.conn.prepare(
            "SELECT install_seq, project_id, scope_kind, scope_id, state, approval_ref,
                    updated_by, created_at, updated_at
             FROM extension_activations WHERE project_id = ?1
             ORDER BY install_seq ASC, scope_kind ASC, scope_id ASC LIMIT ?2",
        )?;
        let rows = stmt
            .query_map(params![project_id, i64::from(limit)], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    RawActivation {
                        project_id: row.get(1)?,
                        kind: row.get(2)?,
                        id: row.get(3)?,
                        state: row.get(4)?,
                        approval_ref: row.get(5)?,
                        updated_by: row.get(6)?,
                        created_at: row.get(7)?,
                        updated_at: row.get(8)?,
                    },
                ))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        rows.into_iter()
            .map(|(seq, raw)| {
                let install = installs.get(&seq).ok_or_else(payload_error)?;
                decode_activation(&install.record, raw)
            })
            .collect()
    }

    /// Metadata-only lazy catalog for a request context: no bodies, no
    /// manifests, no file inventory; each entry carries its availability for
    /// the context and estimated context overhead. Reads every install
    /// visible to the project (uncapped).
    pub fn list_extension_catalog(
        &self,
        context: &ScopeContext,
        filter: &CatalogFilter,
    ) -> Result<Vec<CatalogEntry>, StorageError> {
        require_extension_schema(&self.conn)?;
        validate_context(context)?;
        validate_filter(filter)?;
        Ok(filter_catalog(&candidates(&self.conn, context)?, filter))
    }

    /// Projection of the extensions that may reach model context for the
    /// request: active in scope, relevant, activatable. Empty when nothing is
    /// installed or active.
    pub fn extension_exposure(
        &self,
        context: &ScopeContext,
        filter: &CatalogFilter,
    ) -> Result<ExposureProjection, StorageError> {
        require_extension_schema(&self.conn)?;
        validate_context(context)?;
        validate_filter(filter)?;
        Ok(project_exposure(&candidates(&self.conn, context)?, filter))
    }

    /// Returns the instruction body of an install only when an active,
    /// in-scope activation covers the request context; otherwise
    /// `extension_not_active`. The load is audited without the body.
    pub fn load_extension_instructions(
        &mut self,
        context: &ScopeContext,
        key: &ExtensionKey<'_>,
        actor: &str,
        clock: &dyn Clock,
        redactor: &dyn PayloadRedactor,
    ) -> Result<ExtensionInstructions, StorageError> {
        require_extension_schema(&self.conn)?;
        validate_context(context)?;
        validate_key(key)?;
        validate_actor(actor)?;
        redact_unchanged(
            redactor,
            &json!({
                "project_id": context.project_id,
                "extension_id": key.extension_id,
                "version": key.version,
                "install_scope": key.scope.as_str(),
                "agent_id": context.agent_id,
                "workflow_id": context.workflow_id,
                "task_id": context.task_id,
                "session_id": context.session_id,
                "request_id": context.request_id,
                "actor": actor,
            }),
            "extension_redaction",
        )?;
        let now = clock.now_unix_seconds();
        let project_id = context.project_id.as_str();
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let install = require_install(&tx, project_id, key)?;
        let rules = install_rules(&tx, project_id, install.install_seq)?;
        let availability = resolve_availability(&rules, context);
        if availability != Availability::Active
            || install.record.state == InstallState::Disabled
            || !install.record.extension_type.is_activatable()
            || crate::extensions_provenance::extension_revoked(
                &tx,
                project_id,
                &install.record.extension_id,
                &install.record.version,
                &install.record.integrity_digest,
            )?
        {
            return refuse(
                tx,
                project_id,
                &install.record,
                None,
                actor,
                now,
                "extension_not_active",
            );
        }
        let stored: String = tx.query_row(
            "SELECT instruction_body FROM extension_installs WHERE install_seq = ?1",
            params![install.install_seq],
            |row| row.get(0),
        )?;
        let (_, body) = split_skill_md(&stored).map_err(|_| payload_error())?;
        let instructions = body.to_string();
        insert_audit(
            &tx,
            &AuditEntry {
                project_id,
                install_scope: install.record.install_scope,
                extension_id: &install.record.extension_id,
                version: &install.record.version,
                decision: "load",
                reason: "ok",
                scope_kind: "",
                scope_id: "",
                actor,
                now,
            },
        )?;
        tx.commit()?;
        Ok(ExtensionInstructions {
            extension_id: install.record.extension_id,
            version: install.record.version,
            install_scope: install.record.install_scope,
            estimated_tokens: estimate_tokens(instructions.len()),
            instructions,
        })
    }

    /// Bounded ascending audit page of the calling project (1..=256).
    pub fn list_extension_audit(
        &self,
        project_id: &str,
        after_seq: i64,
        limit: u32,
    ) -> Result<Vec<ExtensionAuditRecord>, StorageError> {
        require_extension_schema(&self.conn)?;
        validate_project(project_id)?;
        list_audit(&self.conn, project_id, after_seq, limit)
    }

    /// Bounded ascending audit page of host-level (global install) decisions.
    pub fn list_extension_host_audit(
        &self,
        after_seq: i64,
        limit: u32,
    ) -> Result<Vec<ExtensionAuditRecord>, StorageError> {
        require_extension_schema(&self.conn)?;
        list_audit(&self.conn, "", after_seq, limit)
    }

    /// Validates and caches a package snapshot in the host-scoped offline
    /// cache (metadata and instruction body only; no script, reference,
    /// template or asset content). Runs nothing, downloads nothing and grants
    /// nothing.
    pub fn cache_extension_package(
        &mut self,
        snapshot: &PackageSnapshot,
        actor: &str,
        clock: &dyn Clock,
        redactor: &dyn PayloadRedactor,
    ) -> Result<ExtensionCacheOutcome, StorageError> {
        require_extension_schema(&self.conn)?;
        validate_actor(actor)?;
        let validated = validate_package(snapshot).map_err(pure_error)?;
        let manifest = &validated.snapshot.manifest;
        let version_text = manifest.version.to_string();
        if lookup_block(
            &self.conn,
            "",
            &manifest.id,
            &version_text,
            &validated.integrity_digest,
        )?
        .is_some()
        {
            return Err(ext_error("extension_version_blocked"));
        }
        let mut files: Vec<&FileEntry> = validated.snapshot.files.iter().collect();
        files.sort_by(|a, b| a.path.cmp(&b.path));
        let identity = json!({
            "actor": actor,
            "extension_id": manifest.id,
            "version": version_text,
            "integrity_digest": validated.integrity_digest,
            "permission_digest": validated.permission_digest,
            "manifest": identity_manifest_value(manifest),
            "files": files.iter().map(|file| json!({
                "path": file.path,
                "size": file.size,
                "sha256": file.sha256,
                "kind": file.kind.as_str(),
            })).collect::<Vec<_>>(),
        });
        redact_unchanged(redactor, &identity, "extension_redaction")?;
        let (stored_manifest, manifest_json, stored_body) =
            redact_package_free_text(manifest, &validated.snapshot.skill_md, redactor)?;
        let rendition_digest =
            cache_rendition_digest(&stored_manifest, &validated.snapshot.files, &stored_body);
        let now = clock.now_unix_seconds();
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if let Some(row) = load_cache_row(
            &tx,
            &manifest.id,
            &version_text,
            &validated.integrity_digest,
        )? {
            return Ok(ExtensionCacheOutcome {
                record: row.record,
                already_cached: true,
            });
        }
        tx.execute(
            "INSERT INTO extension_cache_entries
                (extension_id, version, integrity_digest, permission_digest, extension_type,
                 manifest_json, instruction_body, rendition_digest, file_count, cached_by,
                 cached_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                manifest.id,
                version_text,
                validated.integrity_digest,
                validated.permission_digest,
                manifest.extension_type.as_str(),
                manifest_json,
                stored_body,
                rendition_digest,
                files.len() as i64,
                actor,
                now,
            ],
        )?;
        for file in &files {
            tx.execute(
                "INSERT INTO extension_cache_files
                    (extension_id, version, integrity_digest, path, size_bytes, sha256, kind)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    manifest.id,
                    version_text,
                    validated.integrity_digest,
                    file.path,
                    i64::try_from(file.size).map_err(|_| payload_error())?,
                    file.sha256,
                    file.kind.as_str(),
                ],
            )?;
        }
        insert_audit(
            &tx,
            &AuditEntry {
                project_id: "",
                install_scope: InstallScope::Global,
                extension_id: &manifest.id,
                version: &version_text,
                decision: "cache",
                reason: "ok",
                scope_kind: "",
                scope_id: "",
                actor,
                now,
            },
        )?;
        let row = load_cache_row(
            &tx,
            &manifest.id,
            &version_text,
            &validated.integrity_digest,
        )?
        .ok_or_else(payload_error)?;
        tx.commit()?;
        Ok(ExtensionCacheOutcome {
            record: row.record,
            already_cached: false,
        })
    }

    /// Reads one offline-cache entry by exact identity.
    pub fn get_extension_cache_entry(
        &self,
        extension_id: &str,
        version: &str,
        integrity_digest: &str,
    ) -> Result<Option<ExtensionCacheEntryRecord>, StorageError> {
        require_extension_schema(&self.conn)?;
        if !is_extension_id(extension_id) {
            return Err(ext_error("extension_identity"));
        }
        validate_version_text(version)?;
        validate_digest(integrity_digest)?;
        Ok(
            load_cache_row(&self.conn, extension_id, version, integrity_digest)?
                .map(|row| row.record),
        )
    }

    /// Bounded listing (1..=256) of cache entries in deterministic order.
    pub fn list_extension_cache_entries(
        &self,
        limit: u32,
    ) -> Result<Vec<ExtensionCacheEntryRecord>, StorageError> {
        require_extension_schema(&self.conn)?;
        limit_ok(limit)?;
        let mut stmt = self.conn.prepare(
            "SELECT extension_id, version, integrity_digest FROM extension_cache_entries
             ORDER BY extension_id ASC, version ASC, integrity_digest ASC LIMIT ?1",
        )?;
        let keys = stmt
            .query_map(params![i64::from(limit)], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        keys.into_iter()
            .map(|(id, version, digest)| {
                load_cache_row(&self.conn, &id, &version, &digest)?
                    .map(|row| row.record)
                    .ok_or_else(payload_error)
            })
            .collect()
    }

    /// Validates a strict lockfile, refuses blocked entries and appends one
    /// redacted revision when the canonical content changed. Identical rewrite
    /// is idempotent.
    pub fn write_extension_lockfile(
        &mut self,
        request: &ExtensionLockfileRequest<'_>,
        approval: &dyn ExtensionApprovalVerifier,
        clock: &dyn Clock,
        redactor: &dyn PayloadRedactor,
    ) -> Result<ExtensionLockWriteOutcome, StorageError> {
        require_extension_schema(&self.conn)?;
        validate_project(request.project_id)?;
        validate_actor(request.actor)?;
        if let Some(approval_ref) = request.approval_ref {
            validate_approval_ref(approval_ref)?;
        }
        redact_unchanged(
            redactor,
            &json!({
                "project_id": request.project_id,
                "actor": request.actor,
                "approval_ref": request.approval_ref,
            }),
            "extension_redaction",
        )?;
        let lockfile = parse_lockfile(request.lockfile_json).map_err(pure_error)?;
        check_dependencies(&lockfile).map_err(pure_error)?;
        redact_unchanged(
            redactor,
            &json!({ "lockfile": lockfile.to_value() }),
            "extension_redaction",
        )?;
        let lock_json = lockfile.canonical_json();
        let revision_digest = lockfile.revision_digest();
        let now = clock.now_unix_seconds();
        let project_id = request.project_id;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        for entry in &lockfile.entries {
            let version_text = entry.version.to_string();
            if lookup_block(
                &tx,
                project_id,
                &entry.id,
                &version_text,
                &entry.integrity_digest,
            )?
            .is_some()
            {
                return Err(ext_error("extension_version_blocked"));
            }
        }
        if let Some(approval_ref) = request.approval_ref {
            let binding = lockfile_write_approval_binding(project_id, &revision_digest);
            if let Err(label) = approval.verify_extension_approval(approval_ref, &binding, now) {
                return Err(ext_error(label));
            }
        }
        if let Some(latest) = load_latest_lock_row(&tx, project_id)?
            && latest.lockfile.canonical_json() == lock_json
        {
            return Ok(ExtensionLockWriteOutcome {
                record: latest,
                unchanged: true,
            });
        }
        let next_revision = match load_latest_lock_row(&tx, project_id)? {
            Some(latest) => latest.revision.checked_add(1).ok_or_else(payload_error)?,
            None => 1,
        };
        tx.execute(
            "INSERT INTO extension_lock_revisions
                (project_id, revision, lock_json, revision_digest, written_by, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                project_id,
                i64::from(next_revision),
                lock_json,
                revision_digest,
                request.actor,
                now,
            ],
        )?;
        for entry in &lockfile.entries {
            let version_text = entry.version.to_string();
            insert_audit(
                &tx,
                &AuditEntry {
                    project_id,
                    install_scope: InstallScope::Project,
                    extension_id: &entry.id,
                    version: &version_text,
                    decision: "lock",
                    reason: "ok",
                    scope_kind: "",
                    scope_id: "",
                    actor: request.actor,
                    now,
                },
            )?;
        }
        let record = load_latest_lock_row(&tx, project_id)?.ok_or_else(payload_error)?;
        tx.commit()?;
        Ok(ExtensionLockWriteOutcome {
            record,
            unchanged: false,
        })
    }

    /// Current (latest) lockfile revision of the project, if any.
    pub fn get_extension_lockfile(
        &self,
        project_id: &str,
    ) -> Result<Option<ExtensionLockRevisionRecord>, StorageError> {
        require_extension_schema(&self.conn)?;
        validate_project(project_id)?;
        load_latest_lock_row(&self.conn, project_id)
    }

    /// Bounded ascending listing (1..=256) of one project's lock revisions.
    pub fn list_extension_lock_revisions(
        &self,
        project_id: &str,
        limit: u32,
    ) -> Result<Vec<ExtensionLockRevisionRecord>, StorageError> {
        require_extension_schema(&self.conn)?;
        validate_project(project_id)?;
        limit_ok(limit)?;
        let mut stmt = self.conn.prepare(
            "SELECT revision FROM extension_lock_revisions
             WHERE project_id = ?1 ORDER BY revision ASC LIMIT ?2",
        )?;
        let revisions = stmt
            .query_map(params![project_id, i64::from(limit)], |row| {
                row.get::<_, i64>(0)
            })?
            .collect::<Result<Vec<_>, _>>()?;
        revisions
            .into_iter()
            .map(|revision| {
                let revision = u32::try_from(revision).map_err(|_| payload_error())?;
                load_lock_revision(&self.conn, project_id, revision)?.ok_or_else(payload_error)
            })
            .collect()
    }

    /// Resolves every entry of the project's latest lockfile from the offline
    /// cache only and installs missing entries as `installed_disabled`.
    /// Writes nothing on any refusal.
    pub fn reproduce_extension_lockfile(
        &mut self,
        request: &ExtensionReproduceRequest<'_>,
        clock: &dyn Clock,
        redactor: &dyn PayloadRedactor,
    ) -> Result<ExtensionReproduceOutcome, StorageError> {
        require_extension_schema(&self.conn)?;
        validate_project(request.project_id)?;
        validate_actor(request.actor)?;
        redact_unchanged(
            redactor,
            &json!({
                "project_id": request.project_id,
                "actor": request.actor,
            }),
            "extension_redaction",
        )?;
        let project_id = request.project_id;
        let now = clock.now_unix_seconds();
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let record = load_latest_lock_row(&tx, project_id)?
            .ok_or_else(|| ext_error("extension_lockfile_missing"))?;
        check_dependencies(&record.lockfile).map_err(pure_error)?;
        let mut prepared: Vec<(LockEntry, CachedPackage)> =
            Vec::with_capacity(record.lockfile.entries.len());
        for entry in &record.lockfile.entries {
            let version_text = entry.version.to_string();
            if lookup_block(
                &tx,
                project_id,
                &entry.id,
                &version_text,
                &entry.integrity_digest,
            )?
            .is_some()
            {
                return Err(ext_error("extension_version_blocked"));
            }
            prepared.push((entry.clone(), prepare_cached_entry(&tx, entry)?));
        }
        redact_unchanged(
            redactor,
            &json!({
                "project_id": project_id,
                "actor": request.actor,
                "lockfile": record.lockfile.to_value(),
                "packages": prepared
                    .iter()
                    .map(|(_, cached)| cached_identity(cached))
                    .collect::<Vec<_>>(),
            }),
            "extension_redaction",
        )?;
        let mut entries = Vec::with_capacity(prepared.len());
        for (entry, cached) in &prepared {
            entries.push(write_cached_install(
                &tx,
                project_id,
                entry,
                cached,
                request.actor,
                now,
                "reproduce",
            )?);
        }
        tx.commit()?;
        Ok(ExtensionReproduceOutcome {
            project_id: project_id.to_string(),
            revision: record.revision,
            entries,
        })
    }

    /// Records a global or project-scoped block for an extension version
    /// and/or digest. Idempotent for an exact duplicate.
    pub fn block_extension_version(
        &mut self,
        request: &ExtensionBlockRequest<'_>,
        clock: &dyn Clock,
        redactor: &dyn PayloadRedactor,
    ) -> Result<ExtensionBlockOutcome, StorageError> {
        require_extension_schema(&self.conn)?;
        let (block_scope, owner) = match request.target {
            InstallTarget::Global => (InstallScope::Global, ""),
            InstallTarget::Project(project_id) => {
                validate_project(project_id)?;
                (InstallScope::Project, project_id)
            }
        };
        if !is_extension_id(request.extension_id) {
            return Err(ext_error("extension_identity"));
        }
        validate_version_text(request.version)?;
        if let Some(digest) = request.integrity_digest {
            validate_digest(digest)?;
        }
        validate_actor(request.actor)?;
        if !is_host_token(request.reason, MAX_EXTENSION_REASON_CHARS) {
            return Err(ext_error("extension_block"));
        }
        let digest = request.integrity_digest.unwrap_or("");
        redact_unchanged(
            redactor,
            &json!({
                "project_id": owner,
                "block_scope": block_scope.as_str(),
                "extension_id": request.extension_id,
                "version": request.version,
                "integrity_digest": digest,
                "reason": request.reason,
                "actor": request.actor,
            }),
            "extension_redaction",
        )?;
        let now = clock.now_unix_seconds();
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if let Some(record) = load_block(
            &tx,
            block_scope,
            owner,
            request.extension_id,
            request.version,
            digest,
        )? {
            return Ok(ExtensionBlockOutcome {
                record,
                already_blocked: true,
            });
        }
        tx.execute(
            "INSERT INTO extension_version_blocks
                (block_scope, project_id, extension_id, version, integrity_digest,
                 reason, blocked_by, blocked_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                block_scope.as_str(),
                owner,
                request.extension_id,
                request.version,
                digest,
                request.reason,
                request.actor,
                now,
            ],
        )?;
        insert_audit(
            &tx,
            &AuditEntry {
                project_id: owner,
                install_scope: block_scope,
                extension_id: request.extension_id,
                version: request.version,
                decision: "block",
                reason: "ok",
                scope_kind: "",
                scope_id: "",
                actor: request.actor,
                now,
            },
        )?;
        let record = load_block(
            &tx,
            block_scope,
            owner,
            request.extension_id,
            request.version,
            digest,
        )?
        .ok_or_else(payload_error)?;
        tx.commit()?;
        Ok(ExtensionBlockOutcome {
            record,
            already_blocked: false,
        })
    }

    /// Bounded listing (1..=256) of the blocks visible to a project: global
    /// blocks and its own project blocks.
    pub fn list_extension_blocks(
        &self,
        project_id: &str,
        limit: u32,
    ) -> Result<Vec<ExtensionBlockRecord>, StorageError> {
        require_extension_schema(&self.conn)?;
        validate_project(project_id)?;
        limit_ok(limit)?;
        let mut stmt = self.conn.prepare(
            "SELECT block_scope, project_id, extension_id, version, integrity_digest,
                    reason, blocked_by, blocked_at
             FROM extension_version_blocks
             WHERE block_scope = 'global' OR (block_scope = 'project' AND project_id = ?1)
             ORDER BY block_seq ASC LIMIT ?2",
        )?;
        let rows = stmt
            .query_map(params![project_id, i64::from(limit)], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, String>(5)?,
                    row.get::<_, String>(6)?,
                    row.get::<_, i64>(7)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        rows.into_iter().map(decode_block_tuple).collect()
    }

    /// Read-only upgrade preview comparing one installed current package with
    /// a candidate snapshot. Writes no row and audits nothing.
    pub fn preview_extension_update(
        &self,
        request: &ExtensionUpdatePreviewRequest<'_>,
        redactor: &dyn PayloadRedactor,
    ) -> Result<ExtensionUpdatePreview, StorageError> {
        require_extension_schema(&self.conn)?;
        validate_project(request.project_id)?;
        validate_key(&request.key)?;
        let validated = validate_package(request.candidate).map_err(pure_error)?;
        let candidate = &validated.snapshot.manifest;
        let to_version = candidate.version.to_string();
        redact_unchanged(
            redactor,
            &json!({
                "project_id": request.project_id,
                "key": {
                    "scope": request.key.scope.as_str(),
                    "extension_id": request.key.extension_id,
                    "version": request.key.version,
                },
                "candidate": {
                    "integrity_digest": validated.integrity_digest,
                    "permission_digest": validated.permission_digest,
                    "manifest": identity_manifest_value(candidate),
                    "files": files_identity(&validated.snapshot.files),
                },
            }),
            "extension_redaction",
        )?;
        let current_install = load_install(&self.conn, request.project_id, &request.key)?;
        let current_identity = match &current_install {
            Some(row) => json!({
                "scope": request.key.scope.as_str(),
                "extension_id": request.key.extension_id,
                "version": request.key.version,
                "integrity_digest": row.record.integrity_digest,
                "permission_digest": row.record.permission_digest,
                "manifest": identity_manifest_value(&row.record.manifest),
            }),
            None => Value::Null,
        };
        redact_unchanged(
            redactor,
            &json!({
                "project_id": request.project_id,
                "current": current_identity,
                "candidate": {
                    "integrity_digest": validated.integrity_digest,
                    "permission_digest": validated.permission_digest,
                    "manifest": identity_manifest_value(candidate),
                    "files": files_identity(&validated.snapshot.files),
                },
            }),
            "extension_redaction",
        )?;
        if candidate.id != request.key.extension_id {
            return Err(ext_error("extension_update_target"));
        }
        let current = current_install.ok_or_else(|| ext_error("extension_not_found"))?;
        let blocked = lookup_block(
            &self.conn,
            request.project_id,
            &candidate.id,
            &to_version,
            &validated.integrity_digest,
        )?
        .is_some();
        let diff = permission_diff(&current.record.manifest, candidate);
        let (added_dependencies, removed_dependencies) =
            dependency_diff(&current.record.manifest, candidate);
        let candidate_key = ExtensionKey {
            scope: request.key.scope,
            extension_id: &candidate.id,
            version: &to_version,
        };
        let review_required = match load_install(&self.conn, request.project_id, &candidate_key)? {
            Some(install) => match load_review(&self.conn, request.project_id, &install)? {
                Some(review) => review.permission_digest != validated.permission_digest,
                None => true,
            },
            None => true,
        };
        Ok(ExtensionUpdatePreview {
            project_id: request.project_id.to_string(),
            extension_id: candidate.id.clone(),
            from_version: current.record.version.clone(),
            to_version,
            from_integrity_digest: current.record.integrity_digest.clone(),
            to_integrity_digest: validated.integrity_digest.clone(),
            from_permission_digest: current.record.permission_digest.clone(),
            to_permission_digest: validated.permission_digest.clone(),
            integrity_digest_changed: current.record.integrity_digest != validated.integrity_digest,
            permission_digest_changed: current.record.permission_digest
                != validated.permission_digest,
            diff,
            added_dependencies,
            removed_dependencies,
            compatible: platform_compatible(candidate),
            blocked,
            review_required,
        })
    }

    /// Explicit update check over local candidate snapshots. Records project
    /// notification rows for higher or permission-changed candidates; installs
    /// nothing and changes no lockfile, install, review or activation.
    pub fn check_extension_updates(
        &mut self,
        request: &ExtensionUpdateCheckRequest<'_>,
        clock: &dyn Clock,
        redactor: &dyn PayloadRedactor,
    ) -> Result<ExtensionUpdateCheckOutcome, StorageError> {
        require_extension_schema(&self.conn)?;
        validate_project(request.project_id)?;
        validate_actor(request.actor)?;
        if request.candidates.len() > impkeeper_extensions::MAX_LOCK_ENTRIES {
            return Err(ext_error("extension_limit"));
        }
        let mut validated_candidates = Vec::with_capacity(request.candidates.len());
        for candidate in request.candidates {
            validated_candidates.push(validate_package(candidate).map_err(pure_error)?);
        }
        let identities: Vec<Value> = validated_candidates
            .iter()
            .map(|validated| {
                json!({
                    "integrity_digest": validated.integrity_digest,
                    "permission_digest": validated.permission_digest,
                    "manifest": identity_manifest_value(&validated.snapshot.manifest),
                    "files": files_identity(&validated.snapshot.files),
                })
            })
            .collect();
        redact_unchanged(
            redactor,
            &json!({
                "project_id": request.project_id,
                "actor": request.actor,
                "candidates": &identities,
            }),
            "extension_redaction",
        )?;
        let now = clock.now_unix_seconds();
        let project_id = request.project_id;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let record = load_latest_lock_row(&tx, project_id)?
            .ok_or_else(|| ext_error("extension_lockfile_missing"))?;
        let lockfile = record.lockfile.canonicalized();
        let mut current_identities = Vec::new();
        for validated in &validated_candidates {
            let candidate = &validated.snapshot.manifest;
            let Some(current) = lockfile
                .entries
                .iter()
                .filter(|entry| entry.id == candidate.id)
                .max_by(|a, b| a.version.cmp(&b.version))
            else {
                continue;
            };
            let from_version = current.version.to_string();
            let project_key = ExtensionKey {
                scope: InstallScope::Project,
                extension_id: &current.id,
                version: &from_version,
            };
            let global_key = ExtensionKey {
                scope: InstallScope::Global,
                extension_id: &current.id,
                version: &from_version,
            };
            if let Some(install) = load_install(&tx, project_id, &project_key)? {
                current_identities.push(json!({
                    "from_version": from_version,
                    "integrity_digest": current.integrity_digest,
                    "permission_digest": current.permission_digest,
                    "manifest": identity_manifest_value(&install.record.manifest),
                }));
            } else if let Some(install) = load_install(&tx, project_id, &global_key)? {
                current_identities.push(json!({
                    "from_version": from_version,
                    "integrity_digest": current.integrity_digest,
                    "permission_digest": current.permission_digest,
                    "manifest": identity_manifest_value(&install.record.manifest),
                }));
            } else if let Some(row) =
                load_cache_row(&tx, &current.id, &from_version, &current.integrity_digest)?
            {
                current_identities.push(json!({
                    "from_version": from_version,
                    "integrity_digest": current.integrity_digest,
                    "permission_digest": current.permission_digest,
                    "manifest": identity_manifest_value(&row.record.manifest),
                    "files": files_identity(&row.files),
                }));
            }
        }
        redact_unchanged(
            redactor,
            &json!({
                "project_id": project_id,
                "actor": request.actor,
                "lockfile": lockfile.to_value(),
                "current": current_identities,
                "candidates": identities,
            }),
            "extension_redaction",
        )?;
        let mut recorded = 0usize;
        let mut already_notified = 0usize;
        let mut not_applicable = 0usize;
        let mut blocked_skipped = 0usize;
        let mut notifications = Vec::new();
        for validated in &validated_candidates {
            let candidate = &validated.snapshot.manifest;
            let to_version = candidate.version.to_string();
            if lookup_block(
                &tx,
                project_id,
                &candidate.id,
                &to_version,
                &validated.integrity_digest,
            )?
            .is_some()
            {
                blocked_skipped += 1;
                continue;
            }
            let Some(current) = lockfile
                .entries
                .iter()
                .filter(|entry| entry.id == candidate.id)
                .max_by(|a, b| a.version.cmp(&b.version))
            else {
                not_applicable += 1;
                continue;
            };
            let from_version = current.version.to_string();
            if !is_update_candidate(
                current.version,
                &current.permission_digest,
                candidate.version,
                &validated.permission_digest,
            ) {
                not_applicable += 1;
                continue;
            }
            let current_manifest = if let Some(install) = load_install(
                &tx,
                project_id,
                &ExtensionKey {
                    scope: InstallScope::Project,
                    extension_id: &current.id,
                    version: &from_version,
                },
            )? {
                install.record.manifest
            } else if let Some(install) = load_install(
                &tx,
                project_id,
                &ExtensionKey {
                    scope: InstallScope::Global,
                    extension_id: &current.id,
                    version: &from_version,
                },
            )? {
                install.record.manifest
            } else {
                prepare_cached_entry(&tx, current)?.manifest
            };
            let diff = permission_diff(&current_manifest, candidate);
            let existing: Option<i64> = tx
                .query_row(
                    "SELECT notification_seq FROM extension_update_notifications
                     WHERE project_id = ?1 AND extension_id = ?2 AND from_version = ?3
                       AND to_version = ?4 AND integrity_digest = ?5",
                    params![
                        project_id,
                        candidate.id,
                        from_version,
                        to_version,
                        validated.integrity_digest,
                    ],
                    |row| row.get(0),
                )
                .optional()?;
            if existing.is_some() {
                already_notified += 1;
                continue;
            }
            let diff_json = canonical_json(&diff.to_value());
            tx.execute(
                "INSERT INTO extension_update_notifications
                    (project_id, extension_id, from_version, to_version, integrity_digest,
                     permission_digest, permission_diff_json, checked_by, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![
                    project_id,
                    candidate.id,
                    from_version,
                    to_version,
                    validated.integrity_digest,
                    validated.permission_digest,
                    diff_json,
                    request.actor,
                    now,
                ],
            )?;
            let notification_seq = tx.last_insert_rowid();
            insert_audit(
                &tx,
                &AuditEntry {
                    project_id,
                    install_scope: InstallScope::Project,
                    extension_id: &candidate.id,
                    version: &to_version,
                    decision: "notify",
                    reason: "ok",
                    scope_kind: "",
                    scope_id: "",
                    actor: request.actor,
                    now,
                },
            )?;
            recorded += 1;
            notifications.push(ExtensionUpdateNotificationRecord {
                notification_seq,
                project_id: project_id.to_string(),
                extension_id: candidate.id.clone(),
                from_version,
                to_version,
                integrity_digest: validated.integrity_digest.clone(),
                permission_digest: validated.permission_digest.clone(),
                diff,
                checked_by: request.actor.to_string(),
                created_at: now,
            });
        }
        tx.commit()?;
        Ok(ExtensionUpdateCheckOutcome {
            checked: validated_candidates.len(),
            recorded,
            already_notified,
            not_applicable,
            blocked_skipped,
            notifications,
        })
    }

    /// Bounded ascending listing (1..=256) of one project's update
    /// notifications.
    pub fn list_extension_update_notifications(
        &self,
        project_id: &str,
        limit: u32,
    ) -> Result<Vec<ExtensionUpdateNotificationRecord>, StorageError> {
        require_extension_schema(&self.conn)?;
        validate_project(project_id)?;
        limit_ok(limit)?;
        let mut stmt = self.conn.prepare(
            "SELECT notification_seq, project_id, extension_id, from_version, to_version,
                    integrity_digest, permission_digest, permission_diff_json, checked_by,
                    created_at
             FROM extension_update_notifications
             WHERE project_id = ?1 ORDER BY notification_seq ASC LIMIT ?2",
        )?;
        let raws = stmt
            .query_map(params![project_id, i64::from(limit)], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, String>(5)?,
                    row.get::<_, String>(6)?,
                    row.get::<_, String>(7)?,
                    row.get::<_, String>(8)?,
                    row.get::<_, i64>(9)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        raws.into_iter()
            .map(
                |(
                    notification_seq,
                    project_id,
                    extension_id,
                    from_version,
                    to_version,
                    integrity_digest,
                    permission_digest,
                    permission_diff_json,
                    checked_by,
                    created_at,
                )| {
                    if !is_hex_digest(&integrity_digest)
                        || !is_hex_digest(&permission_digest)
                        || !is_extension_id(&extension_id)
                    {
                        return Err(payload_error());
                    }
                    validate_version_text(&from_version).map_err(|_| payload_error())?;
                    validate_version_text(&to_version).map_err(|_| payload_error())?;
                    Ok(ExtensionUpdateNotificationRecord {
                        notification_seq,
                        project_id,
                        extension_id,
                        from_version,
                        to_version,
                        integrity_digest,
                        permission_digest,
                        diff: decode_permission_diff(&permission_diff_json)?,
                        checked_by,
                        created_at,
                    })
                },
            )
            .collect()
    }

    /// Appends a new lockfile revision equal to `to_revision`, reinstalls only
    /// missing target packages as `installed_disabled` from the offline cache
    /// and refuses with `extension_rollback_revoked` when any target extension
    /// has a revoked activation in the project. Never writes or deletes
    /// activation, review or revocation rows.
    pub fn rollback_extension_lockfile(
        &mut self,
        request: &ExtensionRollbackRequest<'_>,
        approval: &dyn ExtensionApprovalVerifier,
        clock: &dyn Clock,
        redactor: &dyn PayloadRedactor,
    ) -> Result<ExtensionRollbackOutcome, StorageError> {
        require_extension_schema(&self.conn)?;
        validate_project(request.project_id)?;
        validate_actor(request.actor)?;
        validate_approval_ref(request.approval_ref)?;
        redact_unchanged(
            redactor,
            &json!({
                "project_id": request.project_id,
                "actor": request.actor,
                "approval_ref": request.approval_ref,
                "to_revision": request.to_revision,
            }),
            "extension_redaction",
        )?;
        let project_id = request.project_id;
        let now = clock.now_unix_seconds();
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let target = load_lock_revision(&tx, project_id, request.to_revision)?
            .ok_or_else(|| ext_error("extension_lockfile_missing"))?;
        check_dependencies(&target.lockfile).map_err(pure_error)?;
        for entry in &target.lockfile.entries {
            let revoked: bool = tx.query_row(
                "SELECT EXISTS (
                    SELECT 1 FROM extension_activations a
                    JOIN extension_installs i ON i.install_seq = a.install_seq
                    WHERE a.project_id = ?1 AND a.state = 'revoked'
                      AND i.extension_id = ?2)",
                params![project_id, entry.id],
                |row| row.get(0),
            )?;
            if revoked {
                return Err(ext_error("extension_rollback_revoked"));
            }
        }
        let mut prepared: Vec<(LockEntry, CachedPackage)> =
            Vec::with_capacity(target.lockfile.entries.len());
        for entry in &target.lockfile.entries {
            let version_text = entry.version.to_string();
            if lookup_block(
                &tx,
                project_id,
                &entry.id,
                &version_text,
                &entry.integrity_digest,
            )?
            .is_some()
            {
                return Err(ext_error("extension_version_blocked"));
            }
            prepared.push((entry.clone(), prepare_cached_entry(&tx, entry)?));
        }
        redact_unchanged(
            redactor,
            &json!({
                "project_id": project_id,
                "actor": request.actor,
                "approval_ref": request.approval_ref,
                "to_revision": request.to_revision,
                "lockfile": target.lockfile.to_value(),
                "packages": prepared
                    .iter()
                    .map(|(_, cached)| cached_identity(cached))
                    .collect::<Vec<_>>(),
            }),
            "extension_redaction",
        )?;
        let binding = lockfile_rollback_approval_binding(project_id, request.to_revision);
        if let Err(label) = approval.verify_extension_approval(request.approval_ref, &binding, now)
        {
            return Err(ext_error(label));
        }
        let next_revision = match load_latest_lock_row(&tx, project_id)? {
            Some(latest) => latest.revision.checked_add(1).ok_or_else(payload_error)?,
            None => 1,
        };
        tx.execute(
            "INSERT INTO extension_lock_revisions
                (project_id, revision, lock_json, revision_digest, written_by, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                project_id,
                i64::from(next_revision),
                target.lockfile.canonical_json(),
                target.lockfile.revision_digest(),
                request.actor,
                now,
            ],
        )?;
        let mut entries = Vec::with_capacity(prepared.len());
        for (entry, cached) in &prepared {
            entries.push(write_cached_install(
                &tx,
                project_id,
                entry,
                cached,
                request.actor,
                now,
                "rollback",
            )?);
        }
        tx.commit()?;
        Ok(ExtensionRollbackOutcome {
            project_id: project_id.to_string(),
            new_revision: next_revision,
            source_revision: request.to_revision,
            revision_digest: target.lockfile.revision_digest(),
            entries,
        })
    }

    /// Validates a worker-run request and returns a plan for the orchestrator
    /// to supervise through the WP04 process-worker boundary. Nothing is
    /// written; post-install refusals are recorded as refusal audit rows.
    pub fn prepare_extension_worker_run(
        &mut self,
        request: &ExtensionWorkerRequest<'_>,
        approval: &dyn ExtensionApprovalVerifier,
        clock: &dyn Clock,
        redactor: &dyn PayloadRedactor,
    ) -> Result<ExtensionWorkerPlan, StorageError> {
        require_extension_schema(&self.conn)?;
        validate_project(request.project_id)?;
        validate_key(&request.key)?;
        validate_actor(request.actor)?;
        if request.approval_ref.is_empty() {
            return Err(ext_error("extension_worker_unauthorized"));
        }
        validate_approval_ref(request.approval_ref)?;
        request.context.validate().map_err(pure_error)?;
        if request.context.project_id != request.project_id {
            return Err(ext_error("extension_scope_invalid"));
        }
        validate_relative_path(request.entry_point_path, "extension_worker_entry")
            .map_err(pure_error)?;
        validate_worker_inputs(&request.inputs).map_err(pure_error)?;
        check_unique_tokens(
            &request.env_names,
            16,
            host_token_check,
            "extension_worker_env",
        )?;
        check_unique_tokens(
            &request.credential_names,
            16,
            name_token_check,
            "extension_worker_credential",
        )?;
        check_unique_tokens(
            &request.config_keys,
            16,
            name_token_check,
            "extension_worker_config",
        )?;
        if request.timeout_seconds == 0 || request.timeout_seconds > 60 {
            return Err(ext_error("extension_worker_timeout"));
        }
        redact_unchanged(
            redactor,
            &json!({
                "project_id": request.project_id,
                "actor": request.actor,
                "approval_ref": request.approval_ref,
                "extension_id": request.key.extension_id,
                "version": request.key.version,
                "install_scope": request.key.scope.as_str(),
                "entry_point_path": request.entry_point_path,
                "inputs": request
                    .inputs
                    .iter()
                    .map(|input| json!({ "name": input.name, "value": input.value }))
                    .collect::<Vec<_>>(),
                "env_names": request.env_names,
                "credential_names": request.credential_names,
                "config_keys": request.config_keys,
                "timeout_seconds": request.timeout_seconds,
            }),
            "extension_redaction",
        )?;
        let now = clock.now_unix_seconds();
        let project_id = request.project_id;
        let scope = ScopeRef::project(project_id);
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let install = require_install(&tx, project_id, &request.key)?;
        let refusal = |tx: Transaction<'_>, label: &'static str| {
            refuse::<ExtensionWorkerPlan>(
                tx,
                project_id,
                &install.record,
                Some(&scope),
                request.actor,
                now,
                label,
            )
        };
        if install.record.state == InstallState::Disabled {
            return refusal(tx, "extension_install_disabled");
        }
        let manifest = &install.record.manifest;
        if worker_entry_point(manifest).is_none() {
            return refusal(tx, "extension_executable_unsupported");
        }
        if crate::extensions_provenance::extension_revoked(
            &tx,
            project_id,
            &install.record.extension_id,
            &install.record.version,
            &install.record.integrity_digest,
        )? {
            return refusal(tx, "extension_quarantined");
        }
        match load_review(&tx, project_id, &install)? {
            Some(review) if review.permission_digest == install.record.permission_digest => {}
            _ => return refusal(tx, "extension_permission_unreviewed"),
        }
        if !install_active_for(&tx, project_id, install.install_seq, &request.context)? {
            return refusal(tx, "extension_not_active");
        }
        let entry = match validate_worker_entry(manifest, request.entry_point_path) {
            Ok(entry) => entry,
            Err(error) => return refusal(tx, error.label()),
        };
        if let Err(error) = validate_worker_env_names(&request.env_names, manifest) {
            return refusal(tx, error.label());
        }
        if let Err(error) = validate_worker_credential_names(&request.credential_names, manifest) {
            return refusal(tx, error.label());
        }
        if let Err(error) = validate_worker_config_keys(&request.config_keys, manifest) {
            return refusal(tx, error.label());
        }
        if let Err(error) = validate_worker_timeout(request.timeout_seconds, manifest) {
            return refusal(tx, error.label());
        }
        let input_digest = worker_input_digest(&request.inputs);
        let input_names = input_names(&request.inputs);
        let payload_json = worker_payload_json(
            entry.kind.as_str(),
            &entry.path,
            &input_digest,
            &request.inputs,
            &request.env_names,
            &request.credential_names,
            &request.config_keys,
        );
        let payload_value: Value =
            serde_json::from_str(&payload_json).map_err(|_| payload_error())?;
        redact_unchanged(
            redactor,
            &json!({ "worker_payload": payload_value }),
            "extension_redaction",
        )?;
        let binding = worker_run_approval_binding(WorkerRunApprovalInput {
            project_id,
            extension_id: &install.record.extension_id,
            version: &install.record.version,
            install_scope: install.record.install_scope.as_str(),
            scope_kind: "project",
            scope_id: project_id,
            permission_digest: &install.record.permission_digest,
            entry_point_kind: entry.kind.as_str(),
            entry_point_path: &entry.path,
            input_digest: &input_digest,
            env_names: &request.env_names,
            credential_names: &request.credential_names,
            config_keys: &request.config_keys,
            timeout_seconds: request.timeout_seconds,
        });
        if let Err(label) = approval.verify_extension_approval(request.approval_ref, &binding, now)
        {
            return Err(ext_error(label));
        }
        Ok(ExtensionWorkerPlan {
            project_id: project_id.to_string(),
            install_seq: install.install_seq,
            install_scope: install.record.install_scope,
            extension_id: install.record.extension_id.clone(),
            version: install.record.version.clone(),
            permission_digest: install.record.permission_digest.clone(),
            scope_kind: "project".to_string(),
            scope_id: project_id.to_string(),
            entry_point_kind: entry.kind.as_str().to_string(),
            entry_point_path: entry.path.clone(),
            input_names,
            input_digest,
            env_names: request.env_names.clone(),
            credential_names: request.credential_names.clone(),
            config_keys: request.config_keys.clone(),
            timeout_seconds: request.timeout_seconds,
            actor: request.actor.to_string(),
            approval_ref: request.approval_ref.to_string(),
            payload_json,
        })
    }

    /// Records the supervised outcome of a prepared worker run in one
    /// immediate transaction with its audit row. No output body is stored,
    /// only its digest and size.
    pub fn finish_extension_worker_run(
        &mut self,
        plan: &ExtensionWorkerPlan,
        completion: &ExtensionWorkerCompletion<'_>,
        clock: &dyn Clock,
        redactor: &dyn PayloadRedactor,
    ) -> Result<ExtensionWorkerRunRecord, StorageError> {
        require_extension_schema(&self.conn)?;
        validate_project(&plan.project_id)?;
        validate_actor(&plan.actor)?;
        if plan.install_seq < 1
            || !is_extension_id(&plan.extension_id)
            || validate_version_text(&plan.version).is_err()
            || !is_hex_digest(&plan.permission_digest)
            || !is_hex_digest(&plan.input_digest)
            || !(1..=60).contains(&plan.timeout_seconds)
            || validate_approval_ref(&plan.approval_ref).is_err()
            || validate_relative_path(&plan.entry_point_path, "extension_payload").is_err()
            || !matches!(plan.entry_point_kind.as_str(), "script" | "executable")
            || !matches!(
                plan.scope_kind.as_str(),
                "project" | "agent" | "workflow" | "task" | "session" | "request"
            )
            || !is_host_token(&plan.scope_id, 64)
            || !validate_plan_token_list(&plan.input_names, 16, name_token_check)
            || !validate_plan_token_list(&plan.env_names, 16, host_token_check)
            || !validate_plan_token_list(&plan.credential_names, 16, name_token_check)
            || !validate_plan_token_list(&plan.config_keys, 16, name_token_check)
        {
            return Err(payload_error());
        }
        validate_worker_completion(
            completion.outcome,
            completion.reason,
            completion.worker_started,
            completion.worker_stopped,
        )
        .map_err(pure_error)?;
        if !digest_or_empty(completion.output_digest)
            || completion.output_size > 4096
            || (completion.output_digest.is_empty() && completion.output_size != 0)
        {
            return Err(ext_error("extension_worker_label"));
        }
        redact_unchanged(
            redactor,
            &json!({
                "project_id": plan.project_id,
                "actor": plan.actor,
                "approval_ref": plan.approval_ref,
                "extension_id": plan.extension_id,
                "version": plan.version,
                "install_scope": plan.install_scope.as_str(),
                "permission_digest": plan.permission_digest,
                "scope_kind": plan.scope_kind,
                "scope_id": plan.scope_id,
                "entry_point_kind": plan.entry_point_kind,
                "entry_point_path": plan.entry_point_path,
                "input_digest": plan.input_digest,
                "input_names": plan.input_names,
                "env_names": plan.env_names,
                "credential_names": plan.credential_names,
                "config_keys": plan.config_keys,
                "timeout_seconds": plan.timeout_seconds,
                "outcome": completion.outcome,
                "reason": completion.reason,
                "worker_started": completion.worker_started,
                "worker_stopped": completion.worker_stopped,
                "output_digest": completion.output_digest,
                "output_size": completion.output_size,
            }),
            "extension_redaction",
        )?;
        let now = clock.now_unix_seconds();
        let project_id = &plan.project_id;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        verify_worker_plan_install(&tx, plan)?;
        let input_names_json = encode_sorted(plan.input_names.clone());
        let env_names_json = encode_sorted(plan.env_names.clone());
        let credential_names_json = encode_sorted(plan.credential_names.clone());
        let config_keys_json = encode_sorted(plan.config_keys.clone());
        tx.execute(
            "INSERT INTO extension_worker_runs
                (project_id, install_seq, install_scope, extension_id, version, scope_kind,
                 scope_id, entry_point_kind, entry_point_path, input_names_json, input_digest,
                 env_names_json, credential_names_json, config_keys_json, timeout_seconds,
                 outcome, reason, worker_started, worker_stopped, output_digest, output_size,
                 actor, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15,
                     ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23)",
            params![
                project_id,
                plan.install_seq,
                plan.install_scope.as_str(),
                plan.extension_id,
                plan.version,
                plan.scope_kind,
                plan.scope_id,
                plan.entry_point_kind,
                plan.entry_point_path,
                input_names_json,
                plan.input_digest,
                env_names_json,
                credential_names_json,
                config_keys_json,
                i64::from(plan.timeout_seconds),
                completion.outcome,
                completion.reason,
                i64::from(completion.worker_started),
                i64::from(completion.worker_stopped),
                completion.output_digest,
                i64::from(completion.output_size),
                plan.actor,
                now,
            ],
        )?;
        let run_seq = tx.last_insert_rowid();
        insert_audit(
            &tx,
            &AuditEntry {
                project_id,
                install_scope: plan.install_scope,
                extension_id: &plan.extension_id,
                version: &plan.version,
                decision: "worker",
                reason: completion.reason,
                scope_kind: &plan.scope_kind,
                scope_id: &plan.scope_id,
                actor: &plan.actor,
                now,
            },
        )?;
        let raw = tx
            .query_row(
                &format!("{WORKER_RUN_SELECT} WHERE run_seq = ?1"),
                params![run_seq],
                raw_worker_run,
            )
            .optional()?
            .ok_or_else(payload_error)?;
        let record = decode_worker_run(raw)?;
        tx.commit()?;
        Ok(record)
    }

    pub fn get_extension_worker_run(
        &self,
        project_id: &str,
        run_seq: i64,
    ) -> Result<ExtensionWorkerRunRecord, StorageError> {
        require_extension_schema(&self.conn)?;
        validate_project(project_id)?;
        if run_seq < 1 {
            return Err(ext_error("extension_limit"));
        }
        let raw = self
            .conn
            .query_row(
                &format!("{WORKER_RUN_SELECT} WHERE project_id = ?1 AND run_seq = ?2"),
                params![project_id, run_seq],
                raw_worker_run,
            )
            .optional()?
            .ok_or_else(|| ext_error("extension_not_found"))?;
        decode_worker_run(raw)
    }

    pub fn list_extension_worker_runs(
        &self,
        project_id: &str,
        limit: u32,
    ) -> Result<Vec<ExtensionWorkerRunRecord>, StorageError> {
        require_extension_schema(&self.conn)?;
        validate_project(project_id)?;
        limit_ok(limit)?;
        let mut stmt = self.conn.prepare(&format!(
            "{WORKER_RUN_SELECT} WHERE project_id = ?1 ORDER BY run_seq ASC LIMIT ?2"
        ))?;
        let raws = stmt
            .query_map(params![project_id, i64::from(limit)], raw_worker_run)?
            .collect::<Result<Vec<_>, _>>()?;
        raws.into_iter().map(decode_worker_run).collect()
    }

    /// Registers (or refreshes) a project-scoped MCP server bound to an
    /// active, reviewed `mcp_server` install. Never starts a transport.
    pub fn register_extension_mcp_server(
        &mut self,
        request: &ExtensionMcpRegisterRequest<'_>,
        approval: &dyn ExtensionApprovalVerifier,
        clock: &dyn Clock,
        redactor: &dyn PayloadRedactor,
    ) -> Result<ExtensionMcpServerRecord, StorageError> {
        require_extension_schema(&self.conn)?;
        validate_project(request.project_id)?;
        validate_key(&request.key)?;
        validate_actor(request.actor)?;
        if request.approval_ref.is_empty() {
            return Err(ext_error("extension_mcp_unauthorized"));
        }
        validate_approval_ref(request.approval_ref)?;
        validate_mcp_transport(request.transport_kind, request.transport_ref)
            .map_err(pure_error)?;
        if request.timeout_seconds == 0 || request.timeout_seconds > 60 {
            return Err(ext_error("extension_mcp_timeout"));
        }
        redact_unchanged(
            redactor,
            &json!({
                "project_id": request.project_id,
                "actor": request.actor,
                "approval_ref": request.approval_ref,
                "extension_id": request.key.extension_id,
                "version": request.key.version,
                "install_scope": request.key.scope.as_str(),
                "transport_kind": request.transport_kind,
                "transport_ref": request.transport_ref,
                "timeout_seconds": request.timeout_seconds,
            }),
            "extension_redaction",
        )?;
        let now = clock.now_unix_seconds();
        let project_id = request.project_id;
        let scope = ScopeRef::project(project_id);
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let install = require_install(&tx, project_id, &request.key)?;
        let refusal = |tx: Transaction<'_>, label: &'static str| {
            refuse::<ExtensionMcpServerRecord>(
                tx,
                project_id,
                &install.record,
                Some(&scope),
                request.actor,
                now,
                label,
            )
        };
        if install.record.state == InstallState::Disabled {
            return refusal(tx, "extension_install_disabled");
        }
        let manifest = &install.record.manifest;
        if mcp_entry_point(manifest).is_none() {
            return refusal(tx, "extension_executable_unsupported");
        }
        match load_review(&tx, project_id, &install)? {
            Some(review) if review.permission_digest == install.record.permission_digest => {}
            _ => return refusal(tx, "extension_permission_unreviewed"),
        }
        let project_context = ScopeContext::project(project_id);
        if !install_active_for(&tx, project_id, install.install_seq, &project_context)? {
            return refusal(tx, "extension_not_active");
        }
        if let Err(error) = validate_mcp_permission(manifest) {
            return refusal(tx, error.label());
        }
        if let Err(error) = validate_mcp_timeout(request.timeout_seconds, manifest) {
            return refusal(tx, error.label());
        }
        let server_id = manifest.id.clone();
        let binding = mcp_register_approval_binding(McpRegisterApprovalInput {
            project_id,
            extension_id: &install.record.extension_id,
            version: &install.record.version,
            install_scope: install.record.install_scope.as_str(),
            server_id: &server_id,
            transport_kind: request.transport_kind,
            transport_ref: request.transport_ref,
            timeout_seconds: request.timeout_seconds,
        });
        if let Err(label) = approval.verify_extension_approval(request.approval_ref, &binding, now)
        {
            return Err(ext_error(label));
        }
        let existing = load_mcp_server(&tx, project_id, &server_id)?;
        if let Some(row) = &existing
            && row.install_seq == install.install_seq
            && row.transport_kind == request.transport_kind
            && row.transport_ref == request.transport_ref
            && row.timeout_seconds == request.timeout_seconds
            && row.permission_digest == install.record.permission_digest
            && row.state == "registered"
            && row.approval_ref == request.approval_ref
        {
            return Ok(row.clone());
        }
        if existing.is_some() {
            tx.execute(
                "UPDATE extension_mcp_servers
                 SET install_seq = ?3, install_scope = ?4, extension_id = ?5, version = ?6,
                     transport_kind = ?7, transport_ref = ?8, timeout_seconds = ?9,
                     permission_digest = ?10, state = 'registered', approval_ref = ?11,
                     registered_by = ?12, updated_at = ?13
                 WHERE project_id = ?1 AND server_id = ?2",
                params![
                    project_id,
                    server_id,
                    install.install_seq,
                    install.record.install_scope.as_str(),
                    install.record.extension_id,
                    install.record.version,
                    request.transport_kind,
                    request.transport_ref,
                    i64::from(request.timeout_seconds),
                    install.record.permission_digest,
                    request.approval_ref,
                    request.actor,
                    now,
                ],
            )?;
        } else {
            tx.execute(
                "INSERT INTO extension_mcp_servers
                    (project_id, install_seq, install_scope, extension_id, version, server_id,
                     transport_kind, transport_ref, timeout_seconds, permission_digest, state,
                     approval_ref, registered_by, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, 'registered', ?11, ?12, ?13, ?13)",
                params![
                    project_id,
                    install.install_seq,
                    install.record.install_scope.as_str(),
                    install.record.extension_id,
                    install.record.version,
                    server_id,
                    request.transport_kind,
                    request.transport_ref,
                    i64::from(request.timeout_seconds),
                    install.record.permission_digest,
                    request.approval_ref,
                    request.actor,
                    now,
                ],
            )?;
        }
        insert_audit(
            &tx,
            &AuditEntry {
                project_id,
                install_scope: install.record.install_scope,
                extension_id: &install.record.extension_id,
                version: &install.record.version,
                decision: "mcp_register",
                reason: "ok",
                scope_kind: "project",
                scope_id: project_id,
                actor: request.actor,
                now,
            },
        )?;
        let record = load_mcp_server(&tx, project_id, &server_id)?.ok_or_else(payload_error)?;
        tx.commit()?;
        Ok(record)
    }

    pub fn get_extension_mcp_server(
        &self,
        project_id: &str,
        server_id: &str,
    ) -> Result<Option<ExtensionMcpServerRecord>, StorageError> {
        require_extension_schema(&self.conn)?;
        validate_project(project_id)?;
        if !is_extension_id(server_id) {
            return Err(ext_error("extension_identity"));
        }
        load_mcp_server(&self.conn, project_id, server_id)
    }

    pub fn list_extension_mcp_servers(
        &self,
        project_id: &str,
        limit: u32,
    ) -> Result<Vec<ExtensionMcpServerRecord>, StorageError> {
        require_extension_schema(&self.conn)?;
        validate_project(project_id)?;
        limit_ok(limit)?;
        let mut stmt = self.conn.prepare(&format!(
            "{MCP_SERVER_SELECT} WHERE project_id = ?1 ORDER BY server_seq ASC LIMIT ?2"
        ))?;
        let raws = stmt
            .query_map(params![project_id, i64::from(limit)], raw_mcp_server)?
            .collect::<Result<Vec<_>, _>>()?;
        raws.into_iter().map(decode_mcp_server).collect()
    }

    /// Validates a lazy MCP health check against the project's registered
    /// server, activation, review digest and permissions. Writes nothing.
    pub fn prepare_extension_mcp_health(
        &mut self,
        request: &ExtensionMcpAccessRequest<'_>,
        approval: &dyn ExtensionApprovalVerifier,
        clock: &dyn Clock,
        redactor: &dyn PayloadRedactor,
    ) -> Result<ExtensionMcpPlan, StorageError> {
        prepare_mcp_plan(&mut self.conn, request, None, approval, clock, redactor)
    }

    /// Validates a lazy MCP tool call against the project's registered server,
    /// activation, review digest, permissions and bounded arguments. Writes
    /// nothing.
    pub fn prepare_extension_mcp_call(
        &mut self,
        request: &ExtensionMcpCallRequest<'_>,
        approval: &dyn ExtensionApprovalVerifier,
        clock: &dyn Clock,
        redactor: &dyn PayloadRedactor,
    ) -> Result<ExtensionMcpPlan, StorageError> {
        validate_mcp_tool_name(request.tool_name).map_err(pure_error)?;
        validate_mcp_arguments(request.arguments_json).map_err(pure_error)?;
        let parsed: Value =
            serde_json::from_str(request.arguments_json).map_err(|_| payload_error())?;
        let canonical = canonical_json(&parsed);
        let digest = content_sha256(canonical.as_bytes());
        let access = ExtensionMcpAccessRequest {
            project_id: request.project_id,
            actor: request.actor,
            server_id: request.server_id,
            approval_ref: request.approval_ref,
            context: request.context.clone(),
        };
        prepare_mcp_plan(
            &mut self.conn,
            &access,
            Some((request.tool_name, &canonical, &digest)),
            approval,
            clock,
            redactor,
        )
    }

    pub fn finish_extension_mcp_health(
        &mut self,
        plan: &ExtensionMcpPlan,
        completion: &ExtensionMcpHealthCompletion<'_>,
        clock: &dyn Clock,
        redactor: &dyn PayloadRedactor,
    ) -> Result<ExtensionMcpHealthRecord, StorageError> {
        require_extension_schema(&self.conn)?;
        validate_mcp_plan(plan)?;
        if !plan.tool_name.is_empty() || !plan.arguments_json.is_empty() {
            return Err(payload_error());
        }
        validate_mcp_health_completion(
            completion.outcome,
            completion.reason,
            completion.connected,
            completion.tools_count,
        )
        .map_err(pure_error)?;
        redact_unchanged(
            redactor,
            &json!({
                "project_id": plan.project_id,
                "server_id": plan.server_id,
                "actor": plan.actor,
                "approval_ref": plan.approval_ref,
                "transport_kind": plan.transport_kind,
                "transport_ref": plan.transport_ref,
                "outcome": completion.outcome,
                "reason": completion.reason,
                "connected": completion.connected,
                "tools_count": completion.tools_count,
            }),
            "extension_redaction",
        )?;
        let now = clock.now_unix_seconds();
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        verify_plan_server(&tx, plan)?;
        tx.execute(
            "INSERT INTO extension_mcp_health_checks
                (server_seq, project_id, server_id, outcome, reason, connected, tools_count,
                 checked_by, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                plan.server_seq,
                plan.project_id,
                plan.server_id,
                completion.outcome,
                completion.reason,
                i64::from(completion.connected),
                i64::from(completion.tools_count),
                plan.actor,
                now,
            ],
        )?;
        let check_seq = tx.last_insert_rowid();
        if completion.outcome == "ok" {
            insert_audit(
                &tx,
                &AuditEntry {
                    project_id: &plan.project_id,
                    install_scope: plan.install_scope,
                    extension_id: &plan.extension_id,
                    version: &plan.version,
                    decision: "mcp_connect",
                    reason: "ok",
                    scope_kind: &plan.scope_kind,
                    scope_id: &plan.scope_id,
                    actor: &plan.actor,
                    now,
                },
            )?;
        }
        insert_audit(
            &tx,
            &AuditEntry {
                project_id: &plan.project_id,
                install_scope: plan.install_scope,
                extension_id: &plan.extension_id,
                version: &plan.version,
                decision: "mcp_health",
                reason: completion.reason,
                scope_kind: &plan.scope_kind,
                scope_id: &plan.scope_id,
                actor: &plan.actor,
                now,
            },
        )?;
        let raw = tx
            .query_row(
                &format!("{MCP_HEALTH_SELECT} WHERE check_seq = ?1"),
                params![check_seq],
                raw_mcp_health,
            )
            .optional()?
            .ok_or_else(payload_error)?;
        let record = decode_mcp_health(raw)?;
        tx.commit()?;
        Ok(record)
    }

    pub fn finish_extension_mcp_call(
        &mut self,
        plan: &ExtensionMcpPlan,
        completion: &ExtensionMcpCallCompletion<'_>,
        clock: &dyn Clock,
        redactor: &dyn PayloadRedactor,
    ) -> Result<ExtensionMcpCallRecord, StorageError> {
        require_extension_schema(&self.conn)?;
        validate_mcp_plan(plan)?;
        if validate_mcp_tool_name(&plan.tool_name).is_err()
            || !is_hex_digest(&plan.arguments_digest)
            || plan.arguments_json.is_empty()
        {
            return Err(payload_error());
        }
        validate_mcp_call_completion(
            completion.outcome,
            completion.reason,
            completion.is_error,
            completion.output_size,
        )
        .map_err(pure_error)?;
        if !digest_or_empty(completion.output_digest)
            || (completion.output_digest.is_empty() && completion.output_size != 0)
        {
            return Err(ext_error("extension_mcp_label"));
        }
        redact_unchanged(
            redactor,
            &json!({
                "project_id": plan.project_id,
                "server_id": plan.server_id,
                "actor": plan.actor,
                "approval_ref": plan.approval_ref,
                "tool_name": plan.tool_name,
                "arguments_digest": plan.arguments_digest,
                "transport_kind": plan.transport_kind,
                "transport_ref": plan.transport_ref,
                "extension_id": plan.extension_id,
                "version": plan.version,
                "install_scope": plan.install_scope.as_str(),
                "outcome": completion.outcome,
                "reason": completion.reason,
                "is_error": completion.is_error,
                "output_digest": completion.output_digest,
                "output_size": completion.output_size,
            }),
            "extension_redaction",
        )?;
        let now = clock.now_unix_seconds();
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        verify_plan_server(&tx, plan)?;
        tx.execute(
            "INSERT INTO extension_mcp_calls
                (server_seq, project_id, server_id, tool_name, arguments_digest, outcome, reason,
                 is_error, output_digest, output_size, called_by, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            params![
                plan.server_seq,
                plan.project_id,
                plan.server_id,
                plan.tool_name,
                plan.arguments_digest,
                completion.outcome,
                completion.reason,
                i64::from(completion.is_error),
                completion.output_digest,
                i64::from(completion.output_size),
                plan.actor,
                now,
            ],
        )?;
        let call_seq = tx.last_insert_rowid();
        insert_audit(
            &tx,
            &AuditEntry {
                project_id: &plan.project_id,
                install_scope: plan.install_scope,
                extension_id: &plan.extension_id,
                version: &plan.version,
                decision: "mcp_call",
                reason: completion.reason,
                scope_kind: &plan.scope_kind,
                scope_id: &plan.scope_id,
                actor: &plan.actor,
                now,
            },
        )?;
        let raw = tx
            .query_row(
                &format!("{MCP_CALL_SELECT} WHERE call_seq = ?1"),
                params![call_seq],
                raw_mcp_call,
            )
            .optional()?
            .ok_or_else(payload_error)?;
        let record = decode_mcp_call(raw)?;
        tx.commit()?;
        Ok(record)
    }

    /// Marks one registered server disconnected. Idempotent; no transport is
    /// contacted.
    pub fn disconnect_extension_mcp_server(
        &mut self,
        project_id: &str,
        server_id: &str,
        actor: &str,
        clock: &dyn Clock,
        redactor: &dyn PayloadRedactor,
    ) -> Result<ExtensionMcpServerRecord, StorageError> {
        require_extension_schema(&self.conn)?;
        validate_project(project_id)?;
        validate_actor(actor)?;
        if !is_extension_id(server_id) {
            return Err(ext_error("extension_identity"));
        }
        redact_unchanged(
            redactor,
            &json!({
                "project_id": project_id,
                "server_id": server_id,
                "actor": actor,
            }),
            "extension_redaction",
        )?;
        let now = clock.now_unix_seconds();
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let server = load_mcp_server(&tx, project_id, server_id)?
            .ok_or_else(|| ext_error("extension_mcp_not_found"))?;
        if server.state == "disconnected" {
            return Ok(server);
        }
        tx.execute(
            "UPDATE extension_mcp_servers SET state = 'disconnected', updated_at = ?3
             WHERE project_id = ?1 AND server_id = ?2",
            params![project_id, server_id, now],
        )?;
        insert_audit(
            &tx,
            &AuditEntry {
                project_id,
                install_scope: server.install_scope,
                extension_id: &server.extension_id,
                version: &server.version,
                decision: "mcp_disconnect",
                reason: "ok",
                scope_kind: "project",
                scope_id: project_id,
                actor,
                now,
            },
        )?;
        let record = load_mcp_server(&tx, project_id, server_id)?.ok_or_else(payload_error)?;
        tx.commit()?;
        Ok(record)
    }

    pub fn list_extension_mcp_health_checks(
        &self,
        project_id: &str,
        server_id: &str,
        limit: u32,
    ) -> Result<Vec<ExtensionMcpHealthRecord>, StorageError> {
        require_extension_schema(&self.conn)?;
        validate_project(project_id)?;
        if !is_extension_id(server_id) {
            return Err(ext_error("extension_identity"));
        }
        limit_ok(limit)?;
        load_mcp_server(&self.conn, project_id, server_id)?
            .ok_or_else(|| ext_error("extension_mcp_not_found"))?;
        let mut stmt = self.conn.prepare(&format!(
            "{MCP_HEALTH_SELECT} WHERE project_id = ?1 AND server_id = ?2 \
             ORDER BY check_seq ASC LIMIT ?3"
        ))?;
        let raws = stmt
            .query_map(
                params![project_id, server_id, i64::from(limit)],
                raw_mcp_health,
            )?
            .collect::<Result<Vec<_>, _>>()?;
        raws.into_iter().map(decode_mcp_health).collect()
    }

    pub fn list_extension_mcp_calls(
        &self,
        project_id: &str,
        server_id: &str,
        limit: u32,
    ) -> Result<Vec<ExtensionMcpCallRecord>, StorageError> {
        require_extension_schema(&self.conn)?;
        validate_project(project_id)?;
        if !is_extension_id(server_id) {
            return Err(ext_error("extension_identity"));
        }
        limit_ok(limit)?;
        load_mcp_server(&self.conn, project_id, server_id)?
            .ok_or_else(|| ext_error("extension_mcp_not_found"))?;
        let mut stmt = self.conn.prepare(&format!(
            "{MCP_CALL_SELECT} WHERE project_id = ?1 AND server_id = ?2 \
             ORDER BY call_seq ASC LIMIT ?3"
        ))?;
        let raws = stmt
            .query_map(
                params![project_id, server_id, i64::from(limit)],
                raw_mcp_call,
            )?
            .collect::<Result<Vec<_>, _>>()?;
        raws.into_iter().map(decode_mcp_call).collect()
    }

    /// Deletes one project's extension rows (its installs, inventories,
    /// reviews, activations and audit rows) in one immediate transaction.
    /// Global installs and every other project stay untouched.
    pub fn delete_project_extensions(
        &mut self,
        request: &ExtensionProjectDeletion<'_>,
        approval: &dyn ExtensionApprovalVerifier,
        clock: &dyn Clock,
        redactor: &dyn PayloadRedactor,
    ) -> Result<ExtensionDeletionOutcome, StorageError> {
        require_extension_schema(&self.conn)?;
        validate_project(request.project_id)?;
        validate_actor(request.actor)?;
        redact_unchanged(
            redactor,
            &json!({
                "project_id": request.project_id,
                "actor": request.actor,
                "approval_ref": request.approval_ref,
            }),
            "extension_redaction",
        )?;
        let Some(approval_ref) = request.approval_ref else {
            return Err(ext_error("extension_delete_authorization_required"));
        };
        validate_approval_ref(approval_ref)
            .map_err(|_| ext_error("extension_delete_authorization_required"))?;
        let binding = project_deletion_approval_binding(request.project_id);
        if let Err(label) =
            approval.verify_extension_approval(approval_ref, &binding, clock.now_unix_seconds())
        {
            return Err(ext_error(label));
        }
        let project_id = request.project_id;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let removed_telemetry = tx.execute(
            "DELETE FROM extension_telemetry_events WHERE project_id = ?1",
            params![project_id],
        )?;
        let removed_dev_validations = tx.execute(
            "DELETE FROM extension_dev_validations WHERE project_id = ?1",
            params![project_id],
        )?;
        let removed_dev_sessions = tx.execute(
            "DELETE FROM extension_dev_sessions WHERE project_id = ?1",
            params![project_id],
        )?;
        let removed_advisories = tx.execute(
            "DELETE FROM extension_advisories
             WHERE advisory_scope = 'project' AND project_id = ?1",
            params![project_id],
        )?;
        let removed_provenance = tx.execute(
            "DELETE FROM extension_provenance WHERE project_id = ?1",
            params![project_id],
        )?;
        let removed_compatibility_assessments = tx.execute(
            "DELETE FROM extension_compatibility_assessments WHERE project_id = ?1",
            params![project_id],
        )?;
        let removed_workflow_node_attempts = tx.execute(
            "DELETE FROM extension_workflow_node_attempts WHERE project_id = ?1",
            params![project_id],
        )?;
        let removed_workflow_nodes = tx.execute(
            "DELETE FROM extension_workflow_nodes WHERE project_id = ?1",
            params![project_id],
        )?;
        let removed_workflow_runs = tx.execute(
            "DELETE FROM extension_workflow_runs WHERE project_id = ?1",
            params![project_id],
        )?;
        let removed_workflow_templates = tx.execute(
            "DELETE FROM extension_workflow_templates WHERE project_id = ?1",
            params![project_id],
        )?;
        let removed_agent_templates = tx.execute(
            "DELETE FROM extension_agent_templates WHERE project_id = ?1",
            params![project_id],
        )?;
        let removed_hook_invocations = tx.execute(
            "DELETE FROM extension_hook_invocations WHERE project_id = ?1",
            params![project_id],
        )?;
        let removed_hooks = tx.execute(
            "DELETE FROM extension_hooks WHERE project_id = ?1",
            params![project_id],
        )?;
        let removed_mcp_calls = tx.execute(
            "DELETE FROM extension_mcp_calls WHERE project_id = ?1",
            params![project_id],
        )?;
        let removed_mcp_health_checks = tx.execute(
            "DELETE FROM extension_mcp_health_checks WHERE project_id = ?1",
            params![project_id],
        )?;
        let removed_mcp_servers = tx.execute(
            "DELETE FROM extension_mcp_servers WHERE project_id = ?1",
            params![project_id],
        )?;
        let removed_worker_runs = tx.execute(
            "DELETE FROM extension_worker_runs WHERE project_id = ?1",
            params![project_id],
        )?;
        let removed_reviews = tx.execute(
            "DELETE FROM extension_reviews WHERE project_id = ?1",
            params![project_id],
        )?;
        let removed_activations = tx.execute(
            "DELETE FROM extension_activations WHERE project_id = ?1",
            params![project_id],
        )?;
        let removed_files = tx.execute(
            "DELETE FROM extension_files WHERE install_seq IN (
                SELECT install_seq FROM extension_installs
                WHERE install_scope = 'project' AND project_id = ?1)",
            params![project_id],
        )?;
        let removed_installs = tx.execute(
            "DELETE FROM extension_installs WHERE install_scope = 'project' AND project_id = ?1",
            params![project_id],
        )?;
        let removed_lock_revisions = tx.execute(
            "DELETE FROM extension_lock_revisions WHERE project_id = ?1",
            params![project_id],
        )?;
        let removed_blocks = tx.execute(
            "DELETE FROM extension_version_blocks
             WHERE block_scope = 'project' AND project_id = ?1",
            params![project_id],
        )?;
        let removed_notifications = tx.execute(
            "DELETE FROM extension_update_notifications WHERE project_id = ?1",
            params![project_id],
        )?;
        let removed_audit = tx.execute(
            "DELETE FROM extension_audit WHERE project_id = ?1",
            params![project_id],
        )?;
        tx.commit()?;
        Ok(ExtensionDeletionOutcome {
            project_id: project_id.to_string(),
            removed_installs,
            removed_files,
            removed_reviews,
            removed_activations,
            removed_lock_revisions,
            removed_blocks,
            removed_notifications,
            removed_worker_runs,
            removed_mcp_servers,
            removed_mcp_health_checks,
            removed_mcp_calls,
            removed_hooks,
            removed_hook_invocations,
            removed_agent_templates,
            removed_workflow_templates,
            removed_workflow_runs,
            removed_workflow_nodes,
            removed_workflow_node_attempts,
            removed_compatibility_assessments,
            removed_provenance,
            removed_advisories,
            removed_dev_sessions,
            removed_dev_validations,
            removed_telemetry,
            removed_audit,
        })
    }
}
