//! WP13 product API read model and write/control boundary, contract versions
//! 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13 and 14.
//!
//! Durable task listing/detail and stored-event replay behind the WP02 remote
//! boundary, plus the contract-version-2 task submission and stop/cancel/resume
//! control source, the contract-version-3 steering and global emergency-stop
//! source, the contract-version-4 approval inbox and decision source, the
//! contract-version-5 optional goal binding on task submission (made required
//! by contract version 11), the
//! contract-version-6 pause control with a runner-supplied safe-point
//! checkpoint, the contract-version-7 instance-level emergency-stop
//! read/report route filtered to the session's allowed projects, the
//! contract-version-8 project route-scope read and set/clear routes and the
//! contract-version-9 route-scope pin-approval request and one-time approval
//! consumption flow, the contract-version-10 project quota-usage read
//! route exposing the latest recorded plan-quota usage snapshots and the
//! contract-version-11 required bounded task-submission goal. Contract version
//! 12 adds the admin device-enrollment token status and reissue routes over
//! the optional durable token store, and contract version 13 adds the
//! read-only project extensions route over the bounded metadata-only overview
//! read of the accepted WP09 extension storage. Contract version 14 adds the
//! checkpoint-less pause at the retained checkpoint. Contract version 15 makes
//! emergency-stop activation revoke temporary broker grants and adds the fixed
//! `emergency_stop_grant_revoke_failed` refusal (ADR 0162). The
//! traits keep the HTTP/auth boundary independent from storage; `StorageProductData`
//! maps the existing `Database::list_tasks`, `Database::get_task` and
//! `Database::replay` read paths, `StorageProductControl` maps the existing
//! storage task-control APIs into fixed product DTOs and fixed error labels,
//! `steer_task` maps `Database::steer_task`,
//! `activate_emergency_stop`/`release_emergency_stop` map the existing storage
//! emergency-stop APIs without schema changes, and `ApprovalStoreSource` maps
//! the shared WP02 `ApprovalStore` (in-memory fixture or durable SQLite
//! backing) into the fixed approval summary and decision boundary.

use std::str::FromStr;
use std::sync::{Arc, Mutex};

use impkeeper_core::citation::valid_citation;
use impkeeper_core::clock::Clock;
use impkeeper_core::cursor::{CursorError, encode_cursor};
use impkeeper_core::quota::{ProjectPolicy, RouteMode, RouteScopeKind};
use impkeeper_core::redaction::Redactor;
use impkeeper_storage::Database;
use impkeeper_storage::ExtensionOverviewRecord;
use impkeeper_storage::RouteScopeSettingDraft;
use impkeeper_storage::db::{ReplayOutcome, Task};
use impkeeper_storage::emergency_stop::{EmergencyStopState, EmergencyTaskRef};
use impkeeper_storage::error::StorageError;
use impkeeper_storage::eta::{MAX_AGENT_ESTIMATE_SECONDS, validate_eta_model};
use impkeeper_storage::orchestrator::SteerUpdate;
use impkeeper_storage::quota::QuotaSnapshot;
use impkeeper_storage::route_pin_change_required;
use impkeeper_storage::route_policy::RouteScopeSetting;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::approvals::{
    Approval, ApprovalError, ApprovalOutcome, ApprovalScope, ApprovalStatus, ApprovalStore,
    OwnerPrincipal, OwnerProof, created_at_is_stale,
};
use crate::broker::Broker;
use crate::policy::RiskTier;

pub const PRODUCT_API_CONTRACT_VERSION: u32 = 18;
/// Bounded task listing cap; a larger project returns the first
/// `PRODUCT_TASK_LIST_LIMIT` tasks in ascending `task_id` order with
/// `truncated: true`.
pub const PRODUCT_TASK_LIST_LIMIT: usize = 256;

/// Stored receipt bytes beyond which a tool result is refused, never cut.
pub const PRODUCT_RESULT_MAX_BYTES: usize = 4096;
pub const PRODUCT_ERROR_RESULT_UNSUPPORTED: &str = "result_unsupported";

/// The report citation of one confirmed read-tool call.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProductToolReport {
    pub test: String,
    pub file: String,
    pub line: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReportReceipt {
    report: ProductToolReport,
}

pub const PRODUCT_ERROR_INVALID_CURSOR: &str = "invalid_cursor";
pub const PRODUCT_ERROR_CURSOR_BINDING_MISMATCH: &str = "cursor_binding_mismatch";
pub const PRODUCT_ERROR_RESYNC_REQUIRED: &str = "resync_required";
pub const PRODUCT_ERROR_NOT_FOUND: &str = "not_found";
pub const PRODUCT_ERROR_INVALID_QUERY: &str = "invalid_query";
pub const PRODUCT_ERROR_SOURCE_UNAVAILABLE: &str = "source_unavailable";
pub const PRODUCT_ERROR_INVALID_BODY: &str = "invalid_body";
pub const PRODUCT_ERROR_TASK_ALREADY_EXISTS: &str = "task_already_exists";
pub const PRODUCT_ERROR_VERSION_CONFLICT: &str = "version_conflict";
pub const PRODUCT_ERROR_INVALID_TRANSITION: &str = "invalid_transition";
pub const PRODUCT_ERROR_MISSING_CHECKPOINT: &str = "missing_checkpoint";
pub const PRODUCT_ERROR_CONTROL_BLOCKED: &str = "control_blocked";
/// Same fixed label as the trusted-host emergency-stop path (ADR 0162).
pub const PRODUCT_ERROR_GRANT_REVOKE_FAILED: &str = "emergency_stop_grant_revoke_failed";
/// The global emergency stop is active, so the write is refused.
pub const PRODUCT_ERROR_EMERGENCY_STOP_ACTIVE: &str = "emergency_stop_active";
/// The task was halted by the stop and the release did not select it.
pub const PRODUCT_ERROR_EMERGENCY_STOP_NOT_RELEASED: &str = "emergency_stop_not_released";
pub const PRODUCT_ERROR_OWNER_REQUIRED: &str = "owner_required";
pub const PRODUCT_ERROR_SCOPE_MISMATCH: &str = "scope_mismatch";
pub const PRODUCT_ERROR_APPROVAL_EXPIRED: &str = "approval_expired";
/// ADR 0160: the approval was created at or before the current emergency-stop
/// watermark and is stale; it is refused at decision and pin-consumption time.
pub const PRODUCT_ERROR_EMERGENCY_STOP_AUTHORITY: &str = "emergency_stop_authority";
pub const PRODUCT_ERROR_PIN_APPROVAL_REQUIRED: &str = "pin_approval_required";
pub const PRODUCT_ERROR_PIN_APPROVAL_MISSING: &str = "pin_approval_missing";
pub const PRODUCT_ERROR_PIN_APPROVAL_PENDING: &str = "pin_approval_pending";
pub const PRODUCT_ERROR_PIN_APPROVAL_DENIED: &str = "pin_approval_denied";
pub const PRODUCT_ERROR_PIN_APPROVAL_EXPIRED: &str = "pin_approval_expired";
pub const PRODUCT_ERROR_PIN_APPROVAL_CONSUMED: &str = "pin_approval_consumed";
pub const PRODUCT_ERROR_PIN_APPROVAL_MISMATCH: &str = "pin_approval_mismatch";
pub const PRODUCT_ERROR_PIN_APPROVAL_NOT_ONE_TIME: &str = "pin_approval_not_one_time";
pub const PRODUCT_ERROR_PIN_APPROVAL_LIMIT: &str = "pin_approval_limit";

/// Exact approval-summary keys shared by the contract-version-4 inbox listing
/// and decision response. `decided_at` and `decided_by` are `null` unless the
/// approval is approved or denied.
pub const PRODUCT_APPROVAL_KEYS: [&str; 16] = [
    "approval_id",
    "project_id",
    "task_id",
    "tool",
    "operation",
    "target",
    "parameters",
    "credential_scope",
    "risk",
    "scope_hash",
    "status",
    "created_at",
    "expires_at",
    "one_time",
    "decided_at",
    "decided_by",
];
/// Exact response body keys for the approval inbox listing route.
pub const PRODUCT_APPROVAL_LIST_KEYS: [&str; 4] =
    ["contract_version", "project_id", "approvals", "truncated"];
/// Exact response body keys for the approval decision route.
pub const PRODUCT_APPROVAL_RESPONSE_KEYS: [&str; 2] = ["contract_version", "approval"];
/// Bounded approval-inbox listing cap; a project with more pending approvals
/// returns the first `PRODUCT_APPROVAL_LIST_LIMIT` entries with `truncated: true`.
pub const PRODUCT_APPROVAL_LIST_LIMIT: usize = 256;
/// Length of the lowercase hexadecimal approval scope hash.
pub const PRODUCT_APPROVAL_HASH_CHARS: usize = 64;
/// Bound on pending one-time pin-change approvals held in the shared WP02
/// store across all projects (`tool = route_scope`, `operation = pin_change`).
/// An identical pending request reuses its existing record; a new scope over
/// the cap is refused `pin_approval_limit`.
pub const PRODUCT_PIN_APPROVAL_PENDING_LIMIT: usize = 64;

/// Exact response body keys for the task submission and control routes.
pub const PRODUCT_WRITE_RESPONSE_KEYS: [&str; 2] = ["contract_version", "task"];
pub const PRODUCT_TASK_ID_MAX_BYTES: usize = 64;
/// Maximum character length of the required submission `goal`; mirrors the
/// runner's `MAX_GOAL_CHARS` and the storage goal-binding bound.
pub const PRODUCT_MAX_GOAL_CHARS: usize = 512;
pub const PRODUCT_MAX_EXPECTED_VERSION: u32 = 1_000_000;
/// Contract-version-3 steering limits mirroring the storage steering
/// validation: at most 16 invalidated steps and approvals, an optional note of
/// 1..=256 characters and a non-negative `from_step` up to `PRODUCT_MAX_STEP`.
pub const PRODUCT_MAX_STEER_ITEMS: usize = 16;
pub const PRODUCT_MAX_NOTE_CHARS: usize = 256;
pub const PRODUCT_MAX_STEP: i64 = 1_000_000;
/// Contract-version-3 emergency-stop release selection cap.
pub const PRODUCT_MAX_EMERGENCY_SELECTION: usize = 64;
/// Maximum character length of one release-selection token; mirrors the
/// trusted-host emergency-stop actor/token bound so a halted task or project
/// accepted by storage can always be named in a release selection.
pub const PRODUCT_SELECTION_TOKEN_MAX_CHARS: usize = 128;
/// Exact response body keys for the emergency-stop state object.
pub const PRODUCT_EMERGENCY_STOP_KEYS: [&str; 7] = [
    "active",
    "version",
    "stop_epoch",
    "last_actor",
    "activated_at",
    "released_at",
    "updated_at",
];

/// Contract-version-6 pause safe-point checkpoint limits mirroring the
/// orchestrator `CheckpointDraft` validation bounds: goal/next-step text of
/// 1..=512 characters, list items of 1..=256 characters, at most 16 list
/// entries and tokens of `[A-Za-z0-9_.:-]` up to 128 bytes.
pub const PRODUCT_PAUSE_MAX_TEXT_CHARS: usize = 512;
pub const PRODUCT_PAUSE_MAX_ITEM_CHARS: usize = 256;
pub const PRODUCT_PAUSE_MAX_LIST_ITEMS: usize = 16;
pub const PRODUCT_PAUSE_MAX_TOKEN_CHARS: usize = 128;
/// Stored checkpoint state schema version added to the pause draft state.
pub const PRODUCT_PAUSE_CHECKPOINT_SCHEMA_VERSION: u32 = 1;

/// Contract-version-7 instance-level emergency-stop read/report bounds and
/// exact key sets. Every report list is bounded to
/// `PRODUCT_EMERGENCY_REPORT_LIMIT = 256` entries (mirroring the storage
/// `MAX_EMERGENCY_REPORT_ROWS`) and filtered to the session's allowed projects;
/// `truncated` is true when any such list hit the bound.
pub const PRODUCT_EMERGENCY_REPORT_LIMIT: usize = 256;
pub const PRODUCT_EMERGENCY_REPORT_RESPONSE_KEYS: [&str; 3] =
    ["contract_version", "emergency_stop", "report"];
pub const PRODUCT_EMERGENCY_REPORT_KEYS: [&str; 4] = [
    "halted_tasks",
    "halted_triggers",
    "uncertain_effects",
    "truncated",
];
pub const PRODUCT_EMERGENCY_HALTED_TASK_KEYS: [&str; 6] = [
    "project_id",
    "task_id",
    "status",
    "wait_reason",
    "released",
    "uncertain_effect",
];
pub const PRODUCT_EMERGENCY_TRIGGER_KEYS: [&str; 2] = ["project_id", "trigger_id"];
pub const PRODUCT_EMERGENCY_EFFECT_KEYS: [&str; 4] =
    ["project_id", "task_id", "idem_key", "effect_id"];

/// Task summary keys shared by the list and detail resources. The body
/// wrapper key (`tasks` vs `task`) is added by the route layer.
pub const PRODUCT_TASK_KEYS: [&str; 9] = [
    "task_id",
    "status",
    "step",
    "version",
    "attempt",
    "wait_reason",
    "resume_policy",
    "next_eligible_at",
    "updated_at",
];

/// Event envelope keys emitted on the SSE stream. No reasoning/thinking keys
/// are ever added by the server.
pub const PRODUCT_EVENT_KEYS: [&str; 8] = [
    "seq",
    "project_id",
    "task_id",
    "type",
    "payload",
    "state_version",
    "created_at",
    "schema_version",
];

pub const PRODUCT_FRAME_KEYS: [&str; 3] = ["contract_version", "cursor", "event"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProductTask {
    pub task_id: String,
    pub status: String,
    pub step: i64,
    pub version: u32,
    pub attempt: u32,
    pub wait_reason: Option<String>,
    pub resume_policy: String,
    pub next_eligible_at: Option<i64>,
    pub updated_at: i64,
}

impl ProductTask {
    fn from_storage(task: Task) -> Self {
        Self {
            task_id: task.task_id,
            status: task.status.as_str().to_string(),
            step: task.step,
            version: task.version,
            attempt: task.attempt,
            wait_reason: task.wait_reason,
            resume_policy: task.resume_policy.as_str().to_string(),
            next_eligible_at: task.next_eligible_at,
            updated_at: task.updated_at,
        }
    }

    pub fn to_json(&self) -> Value {
        json!({
            "task_id": self.task_id,
            "status": self.status,
            "step": self.step,
            "version": self.version,
            "attempt": self.attempt,
            "wait_reason": self.wait_reason,
            "resume_policy": self.resume_policy,
            "next_eligible_at": self.next_eligible_at,
            "updated_at": self.updated_at,
        })
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct ProductEvent {
    pub seq: i64,
    pub project_id: String,
    pub task_id: String,
    pub event_type: String,
    pub payload: Value,
    pub state_version: u32,
    pub created_at: i64,
    pub schema_version: u32,
    /// Signed cursor anchored at this event's sequence; carried beside the
    /// envelope in the SSE frame and never inside the event object.
    pub cursor: String,
}

impl ProductEvent {
    pub fn envelope_json(&self) -> Value {
        json!({
            "seq": self.seq,
            "project_id": self.project_id,
            "task_id": self.task_id,
            "type": self.event_type,
            "payload": self.payload,
            "state_version": self.state_version,
            "created_at": self.created_at,
            "schema_version": self.schema_version,
        })
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum ProductReplay {
    Events {
        events: Vec<ProductEvent>,
        next_cursor: Option<String>,
    },
    ResyncRequired {
        min_seq: i64,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProductDataError {
    NotFound,
    InvalidCursor,
    CursorBindingMismatch,
    ResyncRequired { min_seq: i64 },
    ResultUnsupported,
    Unavailable,
}

impl ProductDataError {
    pub fn label(&self) -> &'static str {
        match self {
            Self::NotFound => PRODUCT_ERROR_NOT_FOUND,
            Self::ResultUnsupported => PRODUCT_ERROR_RESULT_UNSUPPORTED,
            Self::InvalidCursor => PRODUCT_ERROR_INVALID_CURSOR,
            Self::CursorBindingMismatch => PRODUCT_ERROR_CURSOR_BINDING_MISMATCH,
            Self::ResyncRequired { .. } => PRODUCT_ERROR_RESYNC_REQUIRED,
            Self::Unavailable => PRODUCT_ERROR_SOURCE_UNAVAILABLE,
        }
    }
}

/// Contract-version-8 project route-scope bounds, exact key sets and the
/// body key sets of the set/clear write. The bounds mirror the storage
/// route-scope validation (`MAX_ROUTE_LIST`, provider list/token sizes and
/// the 128-character scope reference); the setting listing is capped at
/// `PRODUCT_ROUTE_SCOPE_LIST_LIMIT = 256` rows with a truncation flag.
pub const PRODUCT_ROUTE_SCOPE_LIST_LIMIT: usize = 256;
pub const PRODUCT_ROUTE_SCOPE_PROVIDER_LIMIT: usize = 32;
pub const PRODUCT_ROUTE_SCOPE_PROVIDER_TOKEN_CHARS: usize = 64;
pub const PRODUCT_ROUTE_SCOPE_PIN_PROVIDER_CHARS: usize = 64;
pub const PRODUCT_ROUTE_SCOPE_PIN_MODEL_CHARS: usize = 128;
pub const PRODUCT_ROUTE_SCOPE_REF_CHARS: usize = 128;
pub const PRODUCT_ROUTE_SCOPE_LIST_RESPONSE_KEYS: [&str; 4] =
    ["contract_version", "project_id", "settings", "truncated"];
pub const PRODUCT_ROUTE_SCOPE_SETTING_KEYS: [&str; 10] = [
    "scope",
    "scope_ref",
    "route_mode",
    "policy",
    "local_only",
    "allowed_providers",
    "pinned_provider",
    "pinned_model",
    "paid_fallback_authorized",
    "updated_at",
];
pub const PRODUCT_ROUTE_SCOPE_WRITE_RESPONSE_KEYS: [&str; 3] =
    ["contract_version", "action", "setting"];
pub const PRODUCT_ROUTE_SCOPE_SET_BODY_KEYS: [&str; 11] = [
    "action",
    "scope",
    "scope_ref",
    "route_mode",
    "policy",
    "local_only",
    "allowed_providers",
    "pinned_provider",
    "pinned_model",
    "paid_fallback_authorized",
    "approval_id",
];
pub const PRODUCT_ROUTE_SCOPE_CLEAR_BODY_KEYS: [&str; 4] =
    ["action", "scope", "scope_ref", "approval_id"];
/// Contract-version-9 pin-approval request route exact body key sets and the
/// 64-character approval-id token bound (mirroring the decision-route token
/// grammar `[A-Za-z0-9_.:-]`).
pub const PRODUCT_PIN_APPROVAL_ID_CHARS: usize = 64;
pub const PRODUCT_ROUTE_SCOPE_PIN_APPROVAL_SET_BODY_KEYS: [&str; 5] = [
    "action",
    "scope",
    "scope_ref",
    "pinned_provider",
    "pinned_model",
];
pub const PRODUCT_ROUTE_SCOPE_PIN_APPROVAL_CLEAR_BODY_KEYS: [&str; 3] =
    ["action", "scope", "scope_ref"];

/// Contract-version-8 project route-scope setting DTO with the fixed ten-key
/// shape (no `project_id` inside the row; the path carries it).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProductRouteScopeSetting {
    pub scope: String,
    pub scope_ref: String,
    pub route_mode: String,
    pub policy: String,
    pub local_only: bool,
    pub allowed_providers: Option<Vec<String>>,
    pub pinned_provider: Option<String>,
    pub pinned_model: Option<String>,
    pub paid_fallback_authorized: Option<bool>,
    pub updated_at: i64,
}

impl ProductRouteScopeSetting {
    fn from_storage(setting: RouteScopeSetting) -> Self {
        Self {
            scope: setting.scope.as_str().to_string(),
            scope_ref: setting.scope_ref,
            route_mode: setting.route_mode.as_str().to_string(),
            policy: setting.policy.as_str().to_string(),
            local_only: setting.local_only,
            allowed_providers: setting.allowed_providers,
            pinned_provider: setting.pinned_provider,
            pinned_model: setting.pinned_model,
            paid_fallback_authorized: setting.paid_fallback_authorized,
            updated_at: setting.updated_at,
        }
    }

    pub fn to_json(&self) -> Value {
        json!({
            "scope": self.scope,
            "scope_ref": self.scope_ref,
            "route_mode": self.route_mode,
            "policy": self.policy,
            "local_only": self.local_only,
            "allowed_providers": self.allowed_providers,
            "pinned_provider": self.pinned_provider,
            "pinned_model": self.pinned_model,
            "paid_fallback_authorized": self.paid_fallback_authorized,
            "updated_at": self.updated_at,
        })
    }
}

/// Contract-version-8 bounded project route-scope listing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProductRouteScopeList {
    pub settings: Vec<ProductRouteScopeSetting>,
    pub truncated: bool,
}

impl ProductRouteScopeList {
    pub fn to_json(&self, project_id: &str) -> Value {
        json!({
            "contract_version": PRODUCT_API_CONTRACT_VERSION,
            "project_id": project_id,
            "settings": self.settings.iter().map(ProductRouteScopeSetting::to_json).collect::<Vec<_>>(),
            "truncated": self.truncated,
        })
    }
}

/// Contract-version-8 validated set request passed to the control source. A
/// differing stored pin pair requires a contract-version-9 one-time approval
/// passed as `approval_id` and consumed through the shared WP02 store before
/// the storage write sets `pin_change_approved = true`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProductRouteScopeSetDraft {
    pub project_id: String,
    pub scope: String,
    pub scope_ref: String,
    pub route_mode: String,
    pub policy: String,
    pub local_only: bool,
    pub allowed_providers: Option<Vec<String>>,
    pub pinned_provider: Option<String>,
    pub pinned_model: Option<String>,
    pub paid_fallback_authorized: Option<bool>,
    pub approval_id: Option<String>,
}

/// Contract-version-9 pin-approval request draft bound to one exact project,
/// scope, scope reference and requested pin pair (`None`/`None` for a clear).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProductPinChangeApprovalDraft {
    pub project_id: String,
    pub scope: RouteScopeKind,
    pub scope_ref: String,
    pub pinned_provider: Option<String>,
    pub pinned_model: Option<String>,
}

/// Canonical WP02 approval scope for one exact route-scope pin change,
/// mirroring the orchestrator `pin_change_approval_scope` (tool `route_scope`,
/// operation `pin_change`, target `<scope>:<scope_ref>`, parameters `scope`,
/// `scope_ref`, `pinned_provider`, `pinned_model`, risk `R2Modify`, empty
/// credential scope). A drift test in the orchestrator crate keeps both copies
/// identical.
pub fn pin_change_approval_scope(
    project_id: &str,
    scope: RouteScopeKind,
    scope_ref: &str,
    pinned_provider: Option<&str>,
    pinned_model: Option<&str>,
) -> ApprovalScope {
    ApprovalScope {
        project_id: project_id.to_string(),
        task_id: String::new(),
        tool: "route_scope".into(),
        operation: "pin_change".into(),
        target: format!("{}:{}", scope.as_str(), scope_ref),
        parameters: json!({
            "scope": scope.as_str(),
            "scope_ref": scope_ref,
            "pinned_provider": pinned_provider,
            "pinned_model": pinned_model,
        }),
        credential_scope: Vec::new(),
        risk: RiskTier::R2Modify,
    }
}

/// Contract-version-10 project quota-usage listing bounds and exact key sets.
/// The listing is capped at `PRODUCT_QUOTA_USAGE_LIMIT = 256` latest snapshot
/// rows (one per `(scope, scope_ref, window)`) in ascending
/// `scope`/`scope_ref`/`window` order.
pub const PRODUCT_QUOTA_USAGE_LIMIT: usize = 256;
pub const PRODUCT_QUOTA_USAGE_RESPONSE_KEYS: [&str; 4] =
    ["contract_version", "project_id", "snapshots", "truncated"];
pub const PRODUCT_QUOTA_USAGE_SNAPSHOT_KEYS: [&str; 9] = [
    "scope",
    "scope_ref",
    "window",
    "window_label",
    "label",
    "limit_value",
    "used_value",
    "reset_at",
    "recorded_at",
];

/// Contract-version-10 latest recorded quota snapshot DTO with the fixed
/// nine-key shape. `window_label` keeps the provider-declared plan window
/// period (for example `5h` or `Weekly`); an unknown label carries no limit,
/// used value or reset.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProductQuotaSnapshot {
    pub scope: String,
    pub scope_ref: String,
    pub window: String,
    pub window_label: Option<String>,
    pub label: String,
    pub limit_value: Option<u64>,
    pub used_value: Option<u64>,
    pub reset_at: Option<i64>,
    pub recorded_at: i64,
}

impl ProductQuotaSnapshot {
    fn from_storage(snapshot: QuotaSnapshot) -> Self {
        Self {
            scope: snapshot.scope.as_str().to_string(),
            scope_ref: snapshot.scope_ref,
            window: snapshot.window.as_str().to_string(),
            window_label: snapshot.window_label,
            label: snapshot.label.as_str().to_string(),
            limit_value: snapshot.limit_value,
            used_value: snapshot.used_value,
            reset_at: snapshot.reset_at,
            recorded_at: snapshot.recorded_at,
        }
    }

    pub fn to_json(&self) -> Value {
        json!({
            "scope": self.scope,
            "scope_ref": self.scope_ref,
            "window": self.window,
            "window_label": self.window_label,
            "label": self.label,
            "limit_value": self.limit_value,
            "used_value": self.used_value,
            "reset_at": self.reset_at,
            "recorded_at": self.recorded_at,
        })
    }
}

/// Contract-version-10 bounded latest-snapshot listing for one project.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProductQuotaUsageList {
    pub snapshots: Vec<ProductQuotaSnapshot>,
    pub truncated: bool,
}

impl ProductQuotaUsageList {
    pub fn to_json(&self, project_id: &str) -> Value {
        json!({
            "contract_version": PRODUCT_API_CONTRACT_VERSION,
            "project_id": project_id,
            "snapshots": self
                .snapshots
                .iter()
                .map(ProductQuotaSnapshot::to_json)
                .collect::<Vec<_>>(),
            "truncated": self.truncated,
        })
    }
}

/// Contract-version-13 project extensions listing bounds and exact key sets.
/// The listing is capped at `PRODUCT_EXTENSIONS_LIMIT = 256` visible installs
/// in ascending storage install order.
pub const PRODUCT_EXTENSIONS_LIMIT: usize = 256;
pub const PRODUCT_EXTENSIONS_RESPONSE_KEYS: [&str; 4] =
    ["contract_version", "project_id", "extensions", "truncated"];
pub const PRODUCT_EXTENSION_KEYS: [&str; 11] = [
    "extension_id",
    "version",
    "extension_type",
    "name",
    "install_scope",
    "install_state",
    "requested_permissions",
    "credential_names",
    "permission_digest",
    "review_state",
    "project_activation_state",
];
pub const PRODUCT_EXTENSION_PERMISSION_KEYS: [&str; 2] = ["kind", "target"];
/// WP09 extension vocabulary mirrored as fixed value lists over the wire.
pub const PRODUCT_EXTENSION_TYPES: [&str; 15] = [
    "skill",
    "tool",
    "plugin",
    "mcp_server",
    "hook",
    "agent_template",
    "workflow_template",
    "provider_adapter",
    "context_processor",
    "output_filter",
    "knowledge_connector",
    "notification_connector",
    "evaluator",
    "ui_extension",
    "theme",
];
pub const PRODUCT_EXTENSION_PERMISSION_KINDS: [&str; 9] = [
    "file_read",
    "file_write",
    "network",
    "credential",
    "shell",
    "process",
    "mcp",
    "browser",
    "env",
];
pub const PRODUCT_EXTENSION_INSTALL_SCOPES: [&str; 2] = ["global", "project"];
pub const PRODUCT_EXTENSION_INSTALL_STATES: [&str; 2] = ["installed_disabled", "disabled"];
pub const PRODUCT_EXTENSION_REVIEW_STATES: [&str; 2] = ["unreviewed", "reviewed"];
pub const PRODUCT_EXTENSION_ACTIVATION_STATES: [&str; 3] = ["active", "inactive", "denied"];
pub const PRODUCT_EXTENSION_ID_MAX_CHARS: usize = 64;
pub const PRODUCT_EXTENSION_NAME_MAX_CHARS: usize = 80;
pub const PRODUCT_EXTENSION_PERMISSION_LIMIT: usize = 32;
pub const PRODUCT_EXTENSION_TARGET_MAX_CHARS: usize = 256;
pub const PRODUCT_EXTENSION_CREDENTIAL_LIMIT: usize = 16;
pub const PRODUCT_EXTENSION_CREDENTIAL_MAX_CHARS: usize = 64;
pub const PRODUCT_EXTENSION_DIGEST_CHARS: usize = 64;

/// Contract-version-13 requested permission entry with the exact two-key
/// shape (`kind` in `PERMISSION_KIND_ORDER`, `target` a WP09 permission
/// target).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProductExtensionPermission {
    pub kind: String,
    pub target: String,
}

impl ProductExtensionPermission {
    pub fn to_json(&self) -> Value {
        json!({ "kind": self.kind, "target": self.target })
    }
}

/// Contract-version-13 metadata-only extension overview row with the fixed
/// eleven-key shape. Never carries an instruction body, file content, file
/// path, approval reference, actor or credential value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProductExtension {
    pub extension_id: String,
    pub version: String,
    pub extension_type: String,
    pub name: String,
    pub install_scope: String,
    pub install_state: String,
    pub requested_permissions: Vec<ProductExtensionPermission>,
    pub credential_names: Vec<String>,
    pub permission_digest: String,
    pub review_state: String,
    pub project_activation_state: String,
}

impl ProductExtension {
    fn from_storage(row: ExtensionOverviewRecord) -> Self {
        Self {
            extension_id: row.extension_id,
            version: row.version,
            extension_type: row.extension_type.as_str().to_string(),
            name: row.name,
            install_scope: row.install_scope.as_str().to_string(),
            install_state: row.install_state.as_str().to_string(),
            requested_permissions: row
                .permissions
                .into_iter()
                .map(|permission| ProductExtensionPermission {
                    kind: permission.kind.as_str().to_string(),
                    target: permission.target,
                })
                .collect(),
            credential_names: row.credential_names,
            permission_digest: row.permission_digest,
            review_state: if row.reviewed {
                "reviewed"
            } else {
                "unreviewed"
            }
            .to_string(),
            project_activation_state: row.project_activation.as_str().to_string(),
        }
    }

    pub fn to_json(&self) -> Value {
        json!({
            "extension_id": self.extension_id,
            "version": self.version,
            "extension_type": self.extension_type,
            "name": self.name,
            "install_scope": self.install_scope,
            "install_state": self.install_state,
            "requested_permissions": self
                .requested_permissions
                .iter()
                .map(ProductExtensionPermission::to_json)
                .collect::<Vec<_>>(),
            "credential_names": self.credential_names,
            "permission_digest": self.permission_digest,
            "review_state": self.review_state,
            "project_activation_state": self.project_activation_state,
        })
    }
}

/// Contract-version-13 bounded extension overview listing for one project.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProductExtensionsList {
    pub extensions: Vec<ProductExtension>,
    pub truncated: bool,
}

impl ProductExtensionsList {
    pub fn to_json(&self, project_id: &str) -> Value {
        json!({
            "contract_version": PRODUCT_API_CONTRACT_VERSION,
            "project_id": project_id,
            "extensions": self
                .extensions
                .iter()
                .map(ProductExtension::to_json)
                .collect::<Vec<_>>(),
            "truncated": self.truncated,
        })
    }
}

pub trait ProductDataSource: Send + Sync {
    /// Returns at most `PRODUCT_TASK_LIST_LIMIT + 1` tasks in ascending
    /// `task_id` order (the caller derives the truncation flag and the cap).
    fn list_tasks(&self, project_id: &str) -> Result<Vec<ProductTask>, ProductDataError>;
    fn get_task(&self, project_id: &str, task_id: &str) -> Result<ProductTask, ProductDataError>;
    fn replay_events(
        &self,
        project_id: &str,
        task_id: &str,
        cursor: Option<&str>,
    ) -> Result<ProductReplay, ProductDataError>;
    /// Contract-version-7 instance-level emergency-stop read/report filtered
    /// to the session's allowed projects. A source without emergency-stop data
    /// (for example a fixture test double) answers `Unavailable`.
    fn emergency_stop_report(
        &self,
        _allowed_projects: &[String],
    ) -> Result<ProductEmergencyReport, ProductDataError> {
        Err(ProductDataError::Unavailable)
    }
    /// Contract-version-17 report citation behind one `effect_confirmed` event.
    /// A source without journal data answers `Unavailable`.
    fn tool_result(
        &self,
        _project_id: &str,
        _task_id: &str,
        _seq: i64,
    ) -> Result<ProductToolReport, ProductDataError> {
        Err(ProductDataError::Unavailable)
    }
    /// Contract-version-8 bounded project route-scope listing in ascending
    /// `scope`/`scope_ref` order. A source without route-scope data answers
    /// `Unavailable`.
    fn route_scope_settings(
        &self,
        _project_id: &str,
    ) -> Result<ProductRouteScopeList, ProductDataError> {
        Err(ProductDataError::Unavailable)
    }
    /// Contract-version-10 bounded latest plan-quota usage snapshot listing
    /// for one project. A source without quota-usage data answers
    /// `Unavailable`.
    fn quota_usage(&self, _project_id: &str) -> Result<ProductQuotaUsageList, ProductDataError> {
        Err(ProductDataError::Unavailable)
    }
    /// Contract-version-13 bounded metadata-only extension overview listing
    /// for one project in ascending storage install order. A source without
    /// extension data answers `Unavailable`.
    fn extensions(&self, _project_id: &str) -> Result<ProductExtensionsList, ProductDataError> {
        Err(ProductDataError::Unavailable)
    }
}

/// Durable SQLite-backed product data source over the existing storage read
/// APIs. One connection is shared behind a mutex; the trusted host may write
/// through a second connection to the same WAL database.
pub struct StorageProductData {
    db: Mutex<Database>,
}

impl StorageProductData {
    pub fn new(db: Database) -> Self {
        Self { db: Mutex::new(db) }
    }
}

fn map_storage_error(error: StorageError) -> ProductDataError {
    match error {
        StorageError::TaskNotFound { .. } | StorageError::ProjectMismatch { .. } => {
            ProductDataError::NotFound
        }
        StorageError::Cursor(CursorError::CrossProject | CursorError::CrossTask) => {
            ProductDataError::CursorBindingMismatch
        }
        StorageError::Cursor(_) | StorageError::FutureCursor { .. } => {
            ProductDataError::InvalidCursor
        }
        _ => ProductDataError::Unavailable,
    }
}

impl ProductDataSource for StorageProductData {
    fn list_tasks(&self, project_id: &str) -> Result<Vec<ProductTask>, ProductDataError> {
        let db = self.db.lock().map_err(|_| ProductDataError::Unavailable)?;
        let tasks = db
            .list_tasks_bounded(project_id, PRODUCT_TASK_LIST_LIMIT)
            .map_err(map_storage_error)?;
        Ok(tasks.into_iter().map(ProductTask::from_storage).collect())
    }

    fn get_task(&self, project_id: &str, task_id: &str) -> Result<ProductTask, ProductDataError> {
        let db = self.db.lock().map_err(|_| ProductDataError::Unavailable)?;
        db.get_task(project_id, task_id)
            .map(ProductTask::from_storage)
            .map_err(map_storage_error)
    }

    fn replay_events(
        &self,
        project_id: &str,
        task_id: &str,
        cursor: Option<&str>,
    ) -> Result<ProductReplay, ProductDataError> {
        let db = self.db.lock().map_err(|_| ProductDataError::Unavailable)?;
        let secret = db.cursor_secret().map_err(map_storage_error)?;
        if secret.is_empty() {
            return Err(ProductDataError::Unavailable);
        }
        match db.replay(project_id, task_id, cursor) {
            Ok(ReplayOutcome::ResyncRequired { min_seq, .. }) => {
                Ok(ProductReplay::ResyncRequired { min_seq })
            }
            Ok(ReplayOutcome::Events(page)) => {
                let mut events = Vec::with_capacity(page.events.len());
                for envelope in page.events {
                    let cursor = encode_cursor(&secret, project_id, task_id, envelope.seq)
                        .map_err(|_| ProductDataError::Unavailable)?;
                    events.push(ProductEvent {
                        seq: envelope.seq,
                        project_id: envelope.project_id,
                        task_id: envelope.task_id,
                        event_type: envelope.event_type.as_str().to_string(),
                        payload: envelope.payload,
                        state_version: envelope.state_version,
                        created_at: envelope.created_at,
                        schema_version: envelope.schema_version,
                        cursor,
                    });
                }
                Ok(ProductReplay::Events {
                    events,
                    next_cursor: page.next_cursor,
                })
            }
            Err(error) => Err(map_storage_error(error)),
        }
    }

    fn tool_result(
        &self,
        project_id: &str,
        task_id: &str,
        seq: i64,
    ) -> Result<ProductToolReport, ProductDataError> {
        let db = self.db.lock().map_err(|_| ProductDataError::Unavailable)?;
        let receipt = db
            .confirmed_receipt_json(project_id, task_id, seq, PRODUCT_RESULT_MAX_BYTES)
            .map_err(map_storage_error)?
            .ok_or(ProductDataError::NotFound)?;
        receipt
            .and_then(|json| serde_json::from_str::<ReportReceipt>(&json).ok())
            .map(|receipt| receipt.report)
            .filter(|report| valid_citation(&report.test, &report.file, report.line))
            .ok_or(ProductDataError::ResultUnsupported)
    }

    fn emergency_stop_report(
        &self,
        allowed_projects: &[String],
    ) -> Result<ProductEmergencyReport, ProductDataError> {
        let db = self.db.lock().map_err(|_| ProductDataError::Unavailable)?;
        let (report, truncated) = db
            .emergency_stop_report_scoped(allowed_projects)
            .map_err(map_storage_error)?;
        Ok(ProductEmergencyReport {
            emergency_stop: ProductEmergencyStopState::from_storage(report.state),
            halted_tasks: report
                .interrupted
                .into_iter()
                .map(|task| ProductEmergencyHaltedTask {
                    project_id: task.project_id,
                    task_id: task.task_id,
                    status: task.status.as_str().to_string(),
                    wait_reason: task.wait_reason,
                    released: task.released,
                    uncertain_effect: task.uncertain_effect,
                })
                .collect(),
            halted_triggers: report
                .halted_triggers
                .into_iter()
                .map(|trigger| ProductEmergencyTriggerRef {
                    project_id: trigger.project_id,
                    trigger_id: trigger.trigger_id,
                })
                .collect(),
            uncertain_effects: report
                .uncertain_effects
                .into_iter()
                .map(|effect| ProductEmergencyUncertainEffect {
                    project_id: effect.project_id,
                    task_id: effect.task_id,
                    idem_key: effect.idem_key,
                    effect_id: effect.effect_id,
                })
                .collect(),
            truncated,
        })
    }

    fn route_scope_settings(
        &self,
        project_id: &str,
    ) -> Result<ProductRouteScopeList, ProductDataError> {
        let db = self.db.lock().map_err(|_| ProductDataError::Unavailable)?;
        let (settings, truncated) = db
            .list_route_scope_settings_bounded(project_id)
            .map_err(map_storage_error)?;
        Ok(ProductRouteScopeList {
            settings: settings
                .into_iter()
                .map(ProductRouteScopeSetting::from_storage)
                .collect(),
            truncated,
        })
    }

    fn quota_usage(&self, project_id: &str) -> Result<ProductQuotaUsageList, ProductDataError> {
        let db = self.db.lock().map_err(|_| ProductDataError::Unavailable)?;
        let (snapshots, truncated) = db
            .list_latest_quota_snapshots_bounded(project_id)
            .map_err(map_storage_error)?;
        Ok(ProductQuotaUsageList {
            snapshots: snapshots
                .into_iter()
                .map(ProductQuotaSnapshot::from_storage)
                .collect(),
            truncated,
        })
    }

    fn extensions(&self, project_id: &str) -> Result<ProductExtensionsList, ProductDataError> {
        let db = self.db.lock().map_err(|_| ProductDataError::Unavailable)?;
        let (rows, truncated) = db
            .list_extension_overview_bounded(project_id)
            .map_err(map_storage_error)?;
        Ok(ProductExtensionsList {
            extensions: rows
                .into_iter()
                .map(ProductExtension::from_storage)
                .collect(),
            truncated,
        })
    }
}

/// Fixed task-control actions exposed by the product API write route.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProductControlAction {
    Stop,
    Cancel,
    Resume,
    /// With a runner-supplied checkpoint draft (contract version 6) handled by
    /// `ProductControlSource::pause_task`; without one (contract version 14)
    /// `control_task` pauses at the retained checkpoint.
    Pause,
}

impl ProductControlAction {
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "stop" => Some(Self::Stop),
            "cancel" => Some(Self::Cancel),
            "resume" => Some(Self::Resume),
            "pause" => Some(Self::Pause),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Stop => "stop",
            Self::Cancel => "cancel",
            Self::Resume => "resume",
            Self::Pause => "pause",
        }
    }
}

/// Fixed control refusal labels mapped to HTTP statuses by the route layer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProductControlError {
    NotFound,
    AlreadyExists,
    VersionConflict,
    InvalidTransition,
    MissingCheckpoint,
    Blocked,
    EmergencyStopActive,
    EmergencyStopNotReleased,
    InvalidBody,
    PinApprovalRequired,
    PinApprovalMissing,
    PinApprovalPending,
    PinApprovalDenied,
    PinApprovalExpired,
    PinApprovalConsumed,
    PinApprovalMismatch,
    PinApprovalNotOneTime,
    PinApprovalLimit,
    /// The emergency stop is committed but temporary broker grants could not
    /// all be revoked (ADR 0162).
    GrantRevokeFailed,
    /// ADR 0160: the presented pin approval was created at or before the
    /// current emergency-stop watermark and is stale.
    PinApprovalEmergencyStop,
    Unavailable,
}

impl ProductControlError {
    pub fn label(&self) -> &'static str {
        match self {
            Self::NotFound => PRODUCT_ERROR_NOT_FOUND,
            Self::AlreadyExists => PRODUCT_ERROR_TASK_ALREADY_EXISTS,
            Self::VersionConflict => PRODUCT_ERROR_VERSION_CONFLICT,
            Self::InvalidTransition => PRODUCT_ERROR_INVALID_TRANSITION,
            Self::MissingCheckpoint => PRODUCT_ERROR_MISSING_CHECKPOINT,
            Self::Blocked => PRODUCT_ERROR_CONTROL_BLOCKED,
            Self::EmergencyStopActive => PRODUCT_ERROR_EMERGENCY_STOP_ACTIVE,
            Self::EmergencyStopNotReleased => PRODUCT_ERROR_EMERGENCY_STOP_NOT_RELEASED,
            Self::InvalidBody => PRODUCT_ERROR_INVALID_BODY,
            Self::PinApprovalRequired => PRODUCT_ERROR_PIN_APPROVAL_REQUIRED,
            Self::PinApprovalMissing => PRODUCT_ERROR_PIN_APPROVAL_MISSING,
            Self::PinApprovalPending => PRODUCT_ERROR_PIN_APPROVAL_PENDING,
            Self::PinApprovalDenied => PRODUCT_ERROR_PIN_APPROVAL_DENIED,
            Self::PinApprovalExpired => PRODUCT_ERROR_PIN_APPROVAL_EXPIRED,
            Self::PinApprovalConsumed => PRODUCT_ERROR_PIN_APPROVAL_CONSUMED,
            Self::PinApprovalMismatch => PRODUCT_ERROR_PIN_APPROVAL_MISMATCH,
            Self::PinApprovalNotOneTime => PRODUCT_ERROR_PIN_APPROVAL_NOT_ONE_TIME,
            Self::PinApprovalLimit => PRODUCT_ERROR_PIN_APPROVAL_LIMIT,
            Self::GrantRevokeFailed => PRODUCT_ERROR_GRANT_REVOKE_FAILED,
            Self::PinApprovalEmergencyStop => PRODUCT_ERROR_EMERGENCY_STOP_AUTHORITY,
            Self::Unavailable => PRODUCT_ERROR_SOURCE_UNAVAILABLE,
        }
    }

    pub fn status(&self) -> u16 {
        match self {
            Self::NotFound => 404,
            Self::InvalidBody => 400,
            Self::AlreadyExists
            | Self::VersionConflict
            | Self::InvalidTransition
            | Self::MissingCheckpoint
            | Self::Blocked
            | Self::EmergencyStopActive
            | Self::EmergencyStopNotReleased
            | Self::PinApprovalRequired
            | Self::PinApprovalMissing
            | Self::PinApprovalPending
            | Self::PinApprovalDenied
            | Self::PinApprovalExpired
            | Self::PinApprovalConsumed
            | Self::PinApprovalMismatch
            | Self::PinApprovalNotOneTime
            | Self::PinApprovalLimit => 409,
            Self::PinApprovalEmergencyStop => 409,
            Self::GrantRevokeFailed | Self::Unavailable => 503,
        }
    }
}

/// Contract-version-3 steering update passed to `Database::steer_task`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProductSteerUpdate {
    pub from_step: i64,
    pub invalidated_steps: Vec<i64>,
    pub invalidated_approvals: Vec<String>,
    pub note: Option<String>,
}

/// Contract-version-3 emergency-stop state DTO with the fixed seven-key shape.
/// The per-task halted snapshot, uncertain effects and triggers stay out of
/// the product API so no foreign-project task or journal data leaks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProductEmergencyStopState {
    pub active: bool,
    pub version: u32,
    pub stop_epoch: u32,
    pub last_actor: String,
    pub activated_at: Option<i64>,
    pub released_at: Option<i64>,
    pub updated_at: i64,
}

impl ProductEmergencyStopState {
    fn from_storage(state: EmergencyStopState) -> Self {
        Self {
            active: state.active,
            version: state.version,
            stop_epoch: state.stop_epoch,
            last_actor: state.last_actor,
            activated_at: state.activated_at,
            released_at: state.released_at,
            updated_at: state.updated_at,
        }
    }

    pub fn to_json(&self) -> Value {
        json!({
            "active": self.active,
            "version": self.version,
            "stop_epoch": self.stop_epoch,
            "last_actor": self.last_actor,
            "activated_at": self.activated_at,
            "released_at": self.released_at,
            "updated_at": self.updated_at,
        })
    }
}

/// Contract-version-6 runner-supplied safe-point checkpoint for the pause
/// control. It mirrors the orchestrator `CheckpointDraft` field set, exact
/// keys and bounds; a checkpoint never carries authority, credentials or hidden
/// reasoning. `to_state` adds the stored `schema_version: 1` marker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProductPauseCheckpoint {
    pub step: i64,
    pub goal: String,
    pub progress: Vec<String>,
    pub remaining_work: Vec<String>,
    pub decisions: Vec<String>,
    pub dependencies: Vec<String>,
    pub artifacts: Vec<ProductPauseArtifact>,
    pub verification: Vec<String>,
    pub usage: ProductPauseUsage,
    pub pending_approvals: Vec<String>,
    pub external_effects: Vec<String>,
    pub next_step: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_estimate: Option<ProductPauseAgentEstimate>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProductPauseArtifact {
    pub reference: String,
    pub integrity: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProductPauseUsage {
    pub estimated_tokens: u64,
    pub estimated_cost_micros_eur: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProductPauseAgentEstimate {
    pub remaining_seconds: u64,
    pub model: String,
}

impl ProductPauseCheckpoint {
    /// Validates the draft with the same bounds as the orchestrator checkpoint
    /// validation (`step >= 0`, text, token, artifact and agent-estimate
    /// rules) and returns the failing field label on a refusal; the labels
    /// mirror the orchestrator labels (`token` for an invalid artifact
    /// integrity) and are not part of the HTTP contract (the route answers
    /// `invalid_body`).
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.step < 0 {
            return Err("step");
        }
        valid_pause_text(&self.goal, PRODUCT_PAUSE_MAX_TEXT_CHARS).map_err(|_| "goal")?;
        valid_pause_text(&self.next_step, PRODUCT_PAUSE_MAX_TEXT_CHARS).map_err(|_| "next_step")?;
        valid_pause_text_list(&self.progress).map_err(|_| "progress")?;
        valid_pause_text_list(&self.remaining_work).map_err(|_| "remaining_work")?;
        valid_pause_text_list(&self.decisions).map_err(|_| "decisions")?;
        valid_pause_text_list(&self.verification).map_err(|_| "verification")?;
        valid_pause_token_list(&self.dependencies).map_err(|_| "dependencies")?;
        valid_pause_token_list(&self.pending_approvals).map_err(|_| "pending_approvals")?;
        valid_pause_token_list(&self.external_effects).map_err(|_| "external_effects")?;
        if self.artifacts.len() > PRODUCT_PAUSE_MAX_LIST_ITEMS {
            return Err("artifacts");
        }
        for artifact in &self.artifacts {
            valid_pause_reference(&artifact.reference).map_err(|_| "artifact_reference")?;
            // Mirrors the orchestrator `validate_checkpoint` label for an
            // invalid artifact integrity token (`token`).
            valid_pause_token(&artifact.integrity).map_err(|_| "token")?;
        }
        if let Some(estimate) = &self.agent_estimate {
            if estimate.remaining_seconds == 0
                || estimate.remaining_seconds > MAX_AGENT_ESTIMATE_SECONDS
            {
                return Err("agent_estimate");
            }
            if !validate_eta_model(&estimate.model) {
                return Err("agent_model");
            }
        }
        Ok(())
    }

    /// The stored checkpoint state value: the draft JSON plus the
    /// `schema_version: 1` marker, matching the orchestrator
    /// `checkpoint_state` serialization.
    pub fn to_state(&self) -> Value {
        let mut value = serde_json::to_value(self).expect("pause checkpoint serializes");
        if let Value::Object(map) = &mut value {
            map.insert(
                "schema_version".to_string(),
                json!(PRODUCT_PAUSE_CHECKPOINT_SCHEMA_VERSION),
            );
        }
        value
    }
}

fn valid_pause_text(value: &str, max: usize) -> Result<(), ()> {
    if value.is_empty() || value.chars().count() > max || value.chars().any(char::is_control) {
        return Err(());
    }
    Ok(())
}

fn valid_pause_text_list(items: &[String]) -> Result<(), ()> {
    if items.len() > PRODUCT_PAUSE_MAX_LIST_ITEMS {
        return Err(());
    }
    for item in items {
        valid_pause_text(item, PRODUCT_PAUSE_MAX_ITEM_CHARS)?;
    }
    Ok(())
}

fn valid_pause_token(value: &str) -> Result<(), ()> {
    if value.is_empty()
        || value.len() > PRODUCT_PAUSE_MAX_TOKEN_CHARS
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':'))
    {
        return Err(());
    }
    Ok(())
}

fn valid_pause_token_list(items: &[String]) -> Result<(), ()> {
    if items.len() > PRODUCT_PAUSE_MAX_LIST_ITEMS {
        return Err(());
    }
    for item in items {
        valid_pause_token(item)?;
    }
    Ok(())
}

fn valid_pause_reference(value: &str) -> Result<(), ()> {
    if value.is_empty()
        || value.len() > PRODUCT_PAUSE_MAX_ITEM_CHARS
        || value.starts_with('/')
        || value.chars().any(char::is_control)
    {
        return Err(());
    }
    for segment in value.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(());
        }
        if !segment
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':'))
        {
            return Err(());
        }
    }
    Ok(())
}

/// Contract-version-7 halted task entry in the project-scoped emergency-stop
/// report (six keys; no foreign-project task and no journal payload).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProductEmergencyHaltedTask {
    pub project_id: String,
    pub task_id: String,
    pub status: String,
    pub wait_reason: Option<String>,
    pub released: bool,
    pub uncertain_effect: bool,
}

impl ProductEmergencyHaltedTask {
    fn to_json(&self) -> Value {
        json!({
            "project_id": self.project_id,
            "task_id": self.task_id,
            "status": self.status,
            "wait_reason": self.wait_reason,
            "released": self.released,
            "uncertain_effect": self.uncertain_effect,
        })
    }
}

/// Contract-version-7 halted trigger entry in the emergency-stop report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProductEmergencyTriggerRef {
    pub project_id: String,
    pub trigger_id: String,
}

impl ProductEmergencyTriggerRef {
    fn to_json(&self) -> Value {
        json!({
            "project_id": self.project_id,
            "trigger_id": self.trigger_id,
        })
    }
}

/// Contract-version-7 uncertain journal effect entry in the emergency-stop
/// report (identifiers only, no payload or receipt).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProductEmergencyUncertainEffect {
    pub project_id: String,
    pub task_id: String,
    pub idem_key: String,
    pub effect_id: String,
}

impl ProductEmergencyUncertainEffect {
    fn to_json(&self) -> Value {
        json!({
            "project_id": self.project_id,
            "task_id": self.task_id,
            "idem_key": self.idem_key,
            "effect_id": self.effect_id,
        })
    }
}

/// Contract-version-7 instance-level emergency-stop read/report filtered to
/// the session's allowed projects: the seven-key state plus bounded project
/// lists. Foreign-project halted tasks, triggers and uncertain effects are
/// absent and the payload/halted-snapshot internals stay out of the product
/// API.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProductEmergencyReport {
    pub emergency_stop: ProductEmergencyStopState,
    pub halted_tasks: Vec<ProductEmergencyHaltedTask>,
    pub halted_triggers: Vec<ProductEmergencyTriggerRef>,
    pub uncertain_effects: Vec<ProductEmergencyUncertainEffect>,
    pub truncated: bool,
}

impl ProductEmergencyReport {
    pub fn to_json(&self) -> Value {
        json!({
            "contract_version": PRODUCT_API_CONTRACT_VERSION,
            "emergency_stop": self.emergency_stop.to_json(),
            "report": {
                "halted_tasks": self
                    .halted_tasks
                    .iter()
                    .map(ProductEmergencyHaltedTask::to_json)
                    .collect::<Vec<_>>(),
                "halted_triggers": self
                    .halted_triggers
                    .iter()
                    .map(ProductEmergencyTriggerRef::to_json)
                    .collect::<Vec<_>>(),
                "uncertain_effects": self
                    .uncertain_effects
                    .iter()
                    .map(ProductEmergencyUncertainEffect::to_json)
                    .collect::<Vec<_>>(),
                "truncated": self.truncated,
            },
        })
    }
}

/// Trusted-host task submission and control boundary. The HTTP layer never
/// infers the expected task version and never fabricates a mid-run checkpoint;
/// the only checkpoint it can create are the documented initial step-0 goal
/// binding of every task submission and the contract-version-6 pause
/// safe-point checkpoint supplied in the control request.
pub trait ProductControlSource: Send + Sync {
    /// Contract-version-11 required goal submission: the goal is always
    /// present and non-empty, and the storage task plus retained initial
    /// step-0 checkpoint are created in one immediate transaction.
    fn submit_task(
        &self,
        project_id: &str,
        task_id: &str,
        goal: &str,
    ) -> Result<ProductTask, ProductControlError>;
    fn control_task(
        &self,
        project_id: &str,
        task_id: &str,
        action: ProductControlAction,
        expected_version: u32,
    ) -> Result<ProductTask, ProductControlError>;
    /// Contract-version-6 pause at a safe point: commits the runner-supplied
    /// checkpoint draft, its events, the status transition and lease release
    /// in one storage transaction (`Database::pause_task_with_checkpoint`).
    fn pause_task(
        &self,
        project_id: &str,
        task_id: &str,
        expected_version: u32,
        checkpoint: &ProductPauseCheckpoint,
    ) -> Result<ProductTask, ProductControlError>;
    fn steer_task(
        &self,
        project_id: &str,
        task_id: &str,
        expected_version: u32,
        update: &ProductSteerUpdate,
    ) -> Result<ProductTask, ProductControlError>;
    fn activate_emergency_stop(
        &self,
        actor: &str,
    ) -> Result<ProductEmergencyStopState, ProductControlError>;
    fn release_emergency_stop(
        &self,
        actor: &str,
        expected_version: u32,
        selected: &[(String, String)],
    ) -> Result<ProductEmergencyStopState, ProductControlError>;
    /// Contract-version-8 project route-scope set: stores one project, agent
    /// or task scope row through `Database::set_route_scope_setting`. A
    /// differing stored pin pair consumes the presented contract-version-9
    /// one-time approval before the storage write sets `pin_change_approved`.
    fn set_route_scope_setting(
        &self,
        draft: &ProductRouteScopeSetDraft,
    ) -> Result<ProductRouteScopeSetting, ProductControlError>;
    /// Contract-version-8 project route-scope clear: removes one stored row;
    /// clearing an existing pin consumes the presented contract-version-9
    /// one-time approval; idempotent when absent (`Ok(None)`).
    fn clear_route_scope_setting(
        &self,
        project_id: &str,
        scope: &str,
        scope_ref: &str,
        approval_id: Option<&str>,
    ) -> Result<Option<ProductRouteScopeSetting>, ProductControlError>;
}

/// Commits the emergency stop, or with `adopt_active` returns the stop that is
/// already active. Another writer of the database can release it between the
/// refused activation and the state read; then activation runs again, and a
/// second lost race answers `control_blocked` instead of an inactive state.
fn activate_or_adopt_stop<D>(
    db: &mut D,
    adopt_active: bool,
    mut activate: impl FnMut(&mut D) -> Result<EmergencyStopState, StorageError>,
    current: impl Fn(&D) -> Result<EmergencyStopState, StorageError>,
) -> Result<EmergencyStopState, ProductControlError> {
    for _ in 0..2 {
        match activate(db) {
            Ok(state) => return Ok(state),
            Err(StorageError::Emergency("emergency_stop_already_active")) if adopt_active => {
                let state = current(db).map_err(map_control_error)?;
                if state.active {
                    return Ok(state);
                }
            }
            Err(error) => return Err(map_control_error(error)),
        }
    }
    Err(ProductControlError::Blocked)
}

/// Durable SQLite-backed control source over the existing storage task-control
/// APIs. It uses a second connection to the same WAL database with the injected
/// clock and redactor; expected-version checks, guard ordering and atomicity
/// stay with the storage control methods.
pub struct StorageProductControl {
    db: Mutex<Database>,
    clock: Arc<dyn Clock>,
    redactor: Redactor,
    approvals: Option<Arc<ApprovalStore>>,
    broker: Option<Arc<Broker>>,
}

impl StorageProductControl {
    pub fn new(db: Database, clock: Arc<dyn Clock>, redactor: Redactor) -> Self {
        Self {
            db: Mutex::new(db),
            clock,
            redactor,
            approvals: None,
            broker: None,
        }
    }

    /// Shares the provider route's WP02 `Broker` so emergency-stop activation
    /// revokes its temporary grants (ADR 0162).
    pub fn with_broker(mut self, broker: Arc<Broker>) -> Self {
        self.broker = Some(broker);
        self
    }

    /// Shares the process-local WP02 `ApprovalStore` with the control bridge so
    /// contract-version-9 route-scope pin changes consume a real one-time
    /// approval before setting `pin_change_approved`.
    pub fn with_approvals(mut self, approvals: Arc<ApprovalStore>) -> Self {
        self.approvals = Some(approvals);
        self
    }
}

/// Revalidates and consumes one exact canonical pin-change approval, mapping
/// the WP02 `ApprovalStore` outcome to the fixed product control labels. A
/// missing approval id is `pin_approval_required`; an approval id presented
/// for a required pin change with no shared store configured is
/// `source_unavailable`. A foreign-project approval is refused
/// `pin_approval_missing` (indistinguishable from an unknown id, matching the
/// decision route's no-oracle rule) and a same-project scope mismatch is
/// refused `pin_approval_mismatch` without calling `revalidate`, so neither
/// mutates the stored approval record. A one-time approved record is consumed
/// by `revalidate` and must be in status `consumed` afterwards.
fn consume_pin_approval(
    approvals: Option<&ApprovalStore>,
    approval_id: Option<&str>,
    expected: &ApprovalScope,
) -> Result<(), ProductControlError> {
    let Some(approval_id) = approval_id else {
        return Err(ProductControlError::PinApprovalRequired);
    };
    let Some(approvals) = approvals else {
        return Err(ProductControlError::Unavailable);
    };
    consume_pin_approval_outcome(approvals, approval_id, expected)
}

fn consume_pin_approval_outcome(
    approvals: &ApprovalStore,
    approval_id: &str,
    expected: &ApprovalScope,
) -> Result<(), ProductControlError> {
    // Non-mutating pre-check before `revalidate`: an unknown or foreign-project
    // approval id must not reveal existence or invalidate another project's
    // record, and a same-project scope mismatch is refused without marking
    // the approval invalidated.
    let Some(stored) = approvals
        .try_get(approval_id)
        .map_err(|error| pin_approval_error(&error))?
    else {
        return Err(ProductControlError::PinApprovalMissing);
    };
    if stored.scope.project_id != expected.project_id {
        return Err(ProductControlError::PinApprovalMissing);
    }
    if stored.scope_hash != expected.request_hash() {
        return Err(ProductControlError::PinApprovalMismatch);
    }
    match approvals.revalidate(approval_id, expected) {
        Ok(ApprovalOutcome::Approved { .. }) => {
            let consumed = approvals
                .try_get(approval_id)
                .map_err(|error| pin_approval_error(&error))?
                .is_some_and(|stored| matches!(stored.status, ApprovalStatus::Consumed { .. }));
            if consumed {
                Ok(())
            } else {
                Err(ProductControlError::PinApprovalNotOneTime)
            }
        }
        Ok(ApprovalOutcome::AwaitingDecision) => Err(ProductControlError::PinApprovalPending),
        Err(error) => Err(pin_approval_error(&error)),
    }
}

fn pin_approval_error(error: &ApprovalError) -> ProductControlError {
    match error {
        ApprovalError::NotFound => ProductControlError::PinApprovalMissing,
        ApprovalError::AlreadyConsumed => ProductControlError::PinApprovalConsumed,
        ApprovalError::Expired => ProductControlError::PinApprovalExpired,
        ApprovalError::MaterialChange => ProductControlError::PinApprovalMismatch,
        ApprovalError::NotPending
        | ApprovalError::NotApproved
        | ApprovalError::OwnerProofRequired
        | ApprovalError::ModelAuthorityDenied => ProductControlError::PinApprovalDenied,
        ApprovalError::LimitReached => ProductControlError::PinApprovalLimit,
        ApprovalError::EmergencyStop => ProductControlError::PinApprovalEmergencyStop,
        ApprovalError::SchemaMismatch
        | ApprovalError::RedactionFailed
        | ApprovalError::StoreUnavailable => ProductControlError::Unavailable,
    }
}

fn map_control_error(error: StorageError) -> ProductControlError {
    match error {
        // Contract-version-9 route-scope pin changes consume the canonical
        // approval and pass `pin_change_approved = true`; a storage
        // `pin_approval_required` refusal still maps to the fixed label as a
        // defensive parity path, and every other route-scope validation
        // refusal mirrors the handler pre-validation.
        StorageError::RoutePolicy("pin_approval_required") => {
            ProductControlError::PinApprovalRequired
        }
        StorageError::RoutePolicy(_) => ProductControlError::InvalidBody,
        StorageError::TaskNotFound { .. } | StorageError::ProjectMismatch { .. } => {
            ProductControlError::NotFound
        }
        StorageError::TaskAlreadyExists { .. } => ProductControlError::AlreadyExists,
        StorageError::VersionConflict { .. } => ProductControlError::VersionConflict,
        StorageError::InvalidTaskTransition { .. } => ProductControlError::InvalidTransition,
        StorageError::MissingCheckpoint { .. } => ProductControlError::MissingCheckpoint,
        StorageError::InvalidSteer(_) => ProductControlError::InvalidBody,
        // Goal-binding validation refusals (`goal` bounds, `goal_redaction`
        // fail-closed redactor change) are input refusals of the submission
        // route, like the steering body rules; every other `InvalidInput`
        // failure keeps the generic `source_unavailable` answer.
        StorageError::InvalidInput(label) if label == "goal" || label == "goal_redaction" => {
            ProductControlError::InvalidBody
        }
        StorageError::Emergency(label) => match label {
            "emergency_stop_version_conflict" => ProductControlError::VersionConflict,
            "emergency_stop_selection"
            | "emergency_stop_selection_duplicate"
            | "emergency_stop_actor" => ProductControlError::InvalidBody,
            // `emergency_stop_already_active`, `emergency_stop_not_active`,
            // `emergency_stop_task_ineligible` and every other stop guard are
            // trusted-host refusals answered as `control_blocked`.
            "emergency_stop_active" => ProductControlError::EmergencyStopActive,
            "emergency_stop_not_released" => ProductControlError::EmergencyStopNotReleased,
            _ => ProductControlError::Blocked,
        },
        StorageError::Loop(_)
        | StorageError::Drift(_)
        | StorageError::Quota(_)
        | StorageError::EffectInFlight { .. } => ProductControlError::Blocked,
        _ => ProductControlError::Unavailable,
    }
}

impl ProductControlSource for StorageProductControl {
    fn submit_task(
        &self,
        project_id: &str,
        task_id: &str,
        goal: &str,
    ) -> Result<ProductTask, ProductControlError> {
        let mut db = self
            .db
            .lock()
            .map_err(|_| ProductControlError::Unavailable)?;
        db.create_task_with_goal(
            project_id,
            task_id,
            goal,
            self.clock.as_ref(),
            &self.redactor,
        )
        .map(|_| ())
        .map_err(map_control_error)?;
        db.get_task(project_id, task_id)
            .map(ProductTask::from_storage)
            .map_err(map_control_error)
    }

    fn control_task(
        &self,
        project_id: &str,
        task_id: &str,
        action: ProductControlAction,
        expected_version: u32,
    ) -> Result<ProductTask, ProductControlError> {
        let mut db = self
            .db
            .lock()
            .map_err(|_| ProductControlError::Unavailable)?;
        // Resolve the task before any control guard so unknown and
        // foreign-project tasks always answer `not_found` (no existence
        // oracle from a different guard precedence).
        db.get_task(project_id, task_id)
            .map_err(map_control_error)?;
        let task = match action {
            ProductControlAction::Stop => db.stop_task(
                project_id,
                task_id,
                expected_version,
                self.clock.as_ref(),
                &self.redactor,
            ),
            ProductControlAction::Cancel => db.cancel_task(
                project_id,
                task_id,
                expected_version,
                self.clock.as_ref(),
                &self.redactor,
            ),
            ProductControlAction::Resume => db.resume_task(
                project_id,
                task_id,
                expected_version,
                self.clock.as_ref(),
                &self.redactor,
            ),
            // The runner-supplied checkpoint form is served by `pause_task`;
            // the plain call pauses at the retained checkpoint.
            ProductControlAction::Pause => db.pause_task_at_checkpoint(
                project_id,
                task_id,
                expected_version,
                self.clock.as_ref(),
                &self.redactor,
            ),
        }
        .map_err(map_control_error)?;
        Ok(ProductTask::from_storage(task))
    }

    fn pause_task(
        &self,
        project_id: &str,
        task_id: &str,
        expected_version: u32,
        checkpoint: &ProductPauseCheckpoint,
    ) -> Result<ProductTask, ProductControlError> {
        let mut db = self
            .db
            .lock()
            .map_err(|_| ProductControlError::Unavailable)?;
        // Resolve the task before the pause guard, consistent with the sibling
        // `control_task`/`steer_task` methods; an unknown or foreign-project
        // task answers `not_found` with no existence oracle.
        db.get_task(project_id, task_id)
            .map_err(map_control_error)?;
        let (_checkpoint, task) = db
            .pause_task_with_checkpoint(
                project_id,
                task_id,
                expected_version,
                checkpoint.step,
                &checkpoint.to_state(),
                self.clock.as_ref(),
                &self.redactor,
            )
            .map_err(map_control_error)?;
        Ok(ProductTask::from_storage(task))
    }

    fn steer_task(
        &self,
        project_id: &str,
        task_id: &str,
        expected_version: u32,
        update: &ProductSteerUpdate,
    ) -> Result<ProductTask, ProductControlError> {
        let mut db = self
            .db
            .lock()
            .map_err(|_| ProductControlError::Unavailable)?;
        // Resolve the task before the steering validation so unknown and
        // foreign-project tasks always answer `not_found` (no existence oracle
        // from a different guard precedence).
        db.get_task(project_id, task_id)
            .map_err(map_control_error)?;
        let steer = SteerUpdate {
            from_step: update.from_step,
            invalidated_steps: update.invalidated_steps.clone(),
            invalidated_approvals: update.invalidated_approvals.clone(),
            note: update.note.clone(),
        };
        let (_record, task) = db
            .steer_task(
                project_id,
                task_id,
                expected_version,
                &steer,
                self.clock.as_ref(),
                &self.redactor,
            )
            .map_err(map_control_error)?;
        Ok(ProductTask::from_storage(task))
    }

    fn activate_emergency_stop(
        &self,
        actor: &str,
    ) -> Result<ProductEmergencyStopState, ProductControlError> {
        let mut db = self
            .db
            .lock()
            .map_err(|_| ProductControlError::Unavailable)?;
        // With a broker a repeated activation is the retry path of a failed
        // or interrupted revocation.
        let state = activate_or_adopt_stop(
            &mut *db,
            self.broker.is_some(),
            |db| {
                db.activate_emergency_stop(actor, self.clock.as_ref())
                    .map(|report| report.state)
            },
            |db| db.emergency_stop_state(),
        )?;
        // The stop is committed; the control lock stays held so a release
        // through this instance cannot overtake the revocation.
        if let Some(broker) = &self.broker {
            broker
                .revoke_temporary_grants()
                .map_err(|_| ProductControlError::GrantRevokeFailed)?;
        }
        Ok(ProductEmergencyStopState::from_storage(state))
    }

    fn release_emergency_stop(
        &self,
        actor: &str,
        expected_version: u32,
        selected: &[(String, String)],
    ) -> Result<ProductEmergencyStopState, ProductControlError> {
        let mut db = self
            .db
            .lock()
            .map_err(|_| ProductControlError::Unavailable)?;
        let refs: Vec<EmergencyTaskRef> = selected
            .iter()
            .map(|(project_id, task_id)| EmergencyTaskRef {
                project_id: project_id.clone(),
                task_id: task_id.clone(),
            })
            .collect();
        // ADR 0166: a release repeats the activation's revocation and refuses
        // while it fails. A request the storage call will refuse (inactive
        // stop, stale version) changes no grant.
        if let Some(broker) = &self.broker {
            let state = db.emergency_stop_state().map_err(map_control_error)?;
            if state.active && state.version == expected_version {
                broker
                    .revoke_temporary_grants_for_release(
                        state.activated_at.unwrap_or(i64::MAX),
                        self.clock.now_unix_seconds(),
                    )
                    .map_err(|_| ProductControlError::GrantRevokeFailed)?;
            }
        }
        let report = db
            .release_emergency_stop(actor, expected_version, &refs, self.clock.as_ref())
            .map_err(map_control_error)?;
        Ok(ProductEmergencyStopState::from_storage(report.state))
    }

    fn set_route_scope_setting(
        &self,
        draft: &ProductRouteScopeSetDraft,
    ) -> Result<ProductRouteScopeSetting, ProductControlError> {
        let scope =
            RouteScopeKind::from_str(&draft.scope).map_err(|_| ProductControlError::InvalidBody)?;
        let route_mode =
            RouteMode::from_str(&draft.route_mode).map_err(|_| ProductControlError::InvalidBody)?;
        let policy =
            ProjectPolicy::from_str(&draft.policy).map_err(|_| ProductControlError::InvalidBody)?;
        let mut storage_draft = RouteScopeSettingDraft {
            project_id: draft.project_id.clone(),
            scope,
            scope_ref: draft.scope_ref.clone(),
            route_mode,
            policy,
            local_only: draft.local_only,
            allowed_providers: draft.allowed_providers.clone(),
            pinned_provider: draft.pinned_provider.clone(),
            pinned_model: draft.pinned_model.clone(),
            paid_fallback_authorized: draft.paid_fallback_authorized,
            pin_change_approved: false,
        };
        let mut db = self
            .db
            .lock()
            .map_err(|_| ProductControlError::Unavailable)?;
        // Mirror the WP06 orchestrator order: validate the draft before looking
        // up the stored row or consuming a one-time approval. Consumption
        // precedes the storage write and is not rolled back if the storage
        // write or the response shape/redaction check fails afterwards.
        db.validate_route_scope_setting_input(&storage_draft)
            .map_err(map_control_error)?;
        let existing = db
            .route_scope_setting(&draft.project_id, scope, &draft.scope_ref)
            .map_err(map_control_error)?;
        if route_pin_change_required(
            existing.as_ref(),
            draft.pinned_provider.as_deref(),
            draft.pinned_model.as_deref(),
        ) {
            // The pin change is only applied when the exact canonical one-time
            // approval is approved; consumption happens before the storage
            // write and is not rolled back on a later failure.
            let expected = pin_change_approval_scope(
                &draft.project_id,
                scope,
                &draft.scope_ref,
                draft.pinned_provider.as_deref(),
                draft.pinned_model.as_deref(),
            );
            consume_pin_approval(
                self.approvals.as_deref(),
                draft.approval_id.as_deref(),
                &expected,
            )?;
            storage_draft.pin_change_approved = true;
        }
        let setting = db
            .set_route_scope_setting(&storage_draft, self.clock.as_ref())
            .map_err(map_control_error)?;
        Ok(ProductRouteScopeSetting::from_storage(setting))
    }

    fn clear_route_scope_setting(
        &self,
        project_id: &str,
        scope: &str,
        scope_ref: &str,
        approval_id: Option<&str>,
    ) -> Result<Option<ProductRouteScopeSetting>, ProductControlError> {
        let scope =
            RouteScopeKind::from_str(scope).map_err(|_| ProductControlError::InvalidBody)?;
        let mut db = self
            .db
            .lock()
            .map_err(|_| ProductControlError::Unavailable)?;
        let existing = db
            .route_scope_setting(project_id, scope, scope_ref)
            .map_err(map_control_error)?;
        let Some(existing) = existing else {
            return Ok(None);
        };
        let mut approved = false;
        if route_pin_change_required(Some(&existing), None, None) {
            // Consumption precedes the storage delete and is not rolled back
            // if the delete or the response check fails afterwards.
            let expected = pin_change_approval_scope(project_id, scope, scope_ref, None, None);
            consume_pin_approval(self.approvals.as_deref(), approval_id, &expected)?;
            approved = true;
        }
        let removed = db
            .clear_route_scope_setting(project_id, scope, scope_ref, approved, self.clock.as_ref())
            .map_err(map_control_error)?;
        Ok(removed.map(ProductRouteScopeSetting::from_storage))
    }
}

/// Fixed approval decision values accepted by the contract-version-4 decision
/// route.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProductApprovalDecision {
    Approve,
    Deny,
}

impl ProductApprovalDecision {
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "approve" => Some(Self::Approve),
            "deny" => Some(Self::Deny),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Approve => "approve",
            Self::Deny => "deny",
        }
    }

    /// Fixed audit action label for an allowed decision.
    pub fn audit_action(self) -> &'static str {
        match self {
            Self::Approve => "approval_approve",
            Self::Deny => "approval_deny",
        }
    }
}

/// Fixed approval refusal labels mapped to HTTP statuses by the route layer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProductApprovalError {
    NotFound,
    ScopeMismatch,
    InvalidTransition,
    Expired,
    /// ADR 0160: the approval was created at or before the current
    /// emergency-stop watermark; it is refused and left unchanged.
    EmergencyStopAuthority,
    Limit,
    Unavailable,
}

impl ProductApprovalError {
    pub fn label(&self) -> &'static str {
        match self {
            Self::NotFound => PRODUCT_ERROR_NOT_FOUND,
            Self::ScopeMismatch => PRODUCT_ERROR_SCOPE_MISMATCH,
            Self::InvalidTransition => PRODUCT_ERROR_INVALID_TRANSITION,
            Self::Expired => PRODUCT_ERROR_APPROVAL_EXPIRED,
            Self::EmergencyStopAuthority => PRODUCT_ERROR_EMERGENCY_STOP_AUTHORITY,
            Self::Limit => PRODUCT_ERROR_PIN_APPROVAL_LIMIT,
            Self::Unavailable => PRODUCT_ERROR_SOURCE_UNAVAILABLE,
        }
    }

    pub fn status(&self) -> u16 {
        match self {
            Self::NotFound => 404,
            Self::ScopeMismatch | Self::InvalidTransition | Self::Expired | Self::Limit => 409,
            Self::EmergencyStopAuthority => 409,
            Self::Unavailable => 503,
        }
    }
}

/// Contract-version-4 approval summary DTO with the fixed sixteen-key shape.
/// `decided_at` and `decided_by` stay `null` unless the approval is approved
/// or denied.
#[derive(Debug, Clone, PartialEq)]
pub struct ProductApproval {
    pub approval_id: String,
    pub project_id: String,
    pub task_id: String,
    pub tool: String,
    pub operation: String,
    pub target: String,
    pub parameters: Value,
    pub credential_scope: Vec<String>,
    pub risk: String,
    pub scope_hash: String,
    pub status: String,
    pub created_at: i64,
    pub expires_at: Option<i64>,
    pub one_time: bool,
    pub decided_at: Option<i64>,
    pub decided_by: Option<String>,
}

impl ProductApproval {
    fn from_store(approval: Approval) -> Self {
        let (status, decided_at, decided_by) = match &approval.status {
            ApprovalStatus::Pending => ("pending", None, None),
            ApprovalStatus::Approved {
                decided_by,
                decided_at,
                ..
            } => ("approved", Some(*decided_at), Some(decided_by.clone())),
            ApprovalStatus::Denied { decided_at } => ("denied", Some(*decided_at), None),
            ApprovalStatus::Invalidated { .. } => ("invalidated", None, None),
            ApprovalStatus::Consumed { .. } => ("consumed", None, None),
            ApprovalStatus::Expired { .. } => ("expired", None, None),
        };
        Self {
            approval_id: approval.id,
            project_id: approval.scope.project_id,
            task_id: approval.scope.task_id,
            tool: approval.scope.tool,
            operation: approval.scope.operation,
            target: approval.scope.target,
            parameters: approval.scope.parameters,
            credential_scope: approval.scope.credential_scope,
            risk: approval.scope.risk.as_str().to_string(),
            scope_hash: approval.scope_hash,
            status: status.to_string(),
            created_at: approval.created_at,
            expires_at: approval.expires_at,
            one_time: approval.one_time,
            decided_at,
            decided_by,
        }
    }

    pub fn to_json(&self) -> Value {
        json!({
            "approval_id": self.approval_id,
            "project_id": self.project_id,
            "task_id": self.task_id,
            "tool": self.tool,
            "operation": self.operation,
            "target": self.target,
            "parameters": self.parameters,
            "credential_scope": self.credential_scope,
            "risk": self.risk,
            "scope_hash": self.scope_hash,
            "status": self.status,
            "created_at": self.created_at,
            "expires_at": self.expires_at,
            "one_time": self.one_time,
            "decided_at": self.decided_at,
            "decided_by": self.decided_by,
        })
    }
}

/// Typed trusted-host input of one approval decision. The HTTP layer supplies
/// the authenticated owner session's id and the decision time; the
/// adapter derives the `OwnerProof` inside the security crate so model or
/// tool input cannot fabricate authority.
pub struct ProductApprovalDecisionRequest<'a> {
    pub project_id: &'a str,
    pub approval_id: &'a str,
    pub decision: ProductApprovalDecision,
    pub expected_scope_hash: &'a str,
    pub actor: &'a str,
    pub session_id: &'a str,
}

/// Result of a contract-version-9 pin-change approval request: the approval
/// summary plus whether this request created a new pending record (false when
/// an existing matching pending record was reused).
#[derive(Debug, Clone, PartialEq)]
pub struct ProductPinChangeApproval {
    pub approval: ProductApproval,
    pub created: bool,
}

/// One bounded approval-inbox page for a project: at most
/// `PRODUCT_APPROVAL_LIST_LIMIT` pending summaries in strictly ascending
/// `approval_id` order, plus whether further pending approvals exist beyond the
/// page. The page is selected with fresh (post-emergency-stop-watermark)
/// pending approvals first and stale pre-stop pending approvals filling only
/// the remaining slots, so a stale record stays visible and deniable but can
/// never crowd a fresh one out of the cap.
#[derive(Debug, Clone, PartialEq)]
pub struct ProductApprovalPage {
    pub approvals: Vec<ProductApproval>,
    pub truncated: bool,
}

/// Trusted-host approval inbox and decision boundary. Reading never
/// authorizes; only `decide` can change an approval in the WP02 store.
pub trait ProductApprovalSource: Send + Sync {
    /// One bounded pending-approval page for `project_id`: pending approvals
    /// whose scope project is `project_id`, selected with fresh (post-emergency
    /// stop) pending approvals first and stale pre-stop pending approvals only
    /// filling the remaining slots of the 256-entry page, then returned in
    /// strictly ascending `approval_id` order with the truncation flag.
    fn list_pending(&self, project_id: &str) -> Result<ProductApprovalPage, ProductApprovalError>;
    fn decide(
        &self,
        request: &ProductApprovalDecisionRequest<'_>,
    ) -> Result<ProductApproval, ProductApprovalError>;
    /// Contract-version-9 one-time pending pin-change approval request bound to
    /// the canonical `pin_change_approval_scope`. Reports whether a new
    /// pending record was created so the caller withdraws only a record its own
    /// request created. A source without this capability answers `Unavailable`.
    fn request_pin_change(
        &self,
        _request: &ProductPinChangeApprovalDraft,
    ) -> Result<ProductPinChangeApproval, ProductApprovalError> {
        Err(ProductApprovalError::Unavailable)
    }
    /// Fail-closed cleanup for a pin-change approval whose response cannot be
    /// returned safely (for example a response-redaction failure): withdraws
    /// only a still-`Pending` record created by the caller's own request so it
    /// neither lingers pending in the inbox nor authorizes a later write, and
    /// leaves a decided or reused record untouched. Implementations must
    /// override this (there is no silent default no-op).
    fn withdraw_pin_change(&self, approval_id: &str) -> Result<(), ProductApprovalError>;
}

/// Approval source over the shared WP02 `ApprovalStore` (in-memory fixture or
/// durable SQLite service backing).
pub struct ApprovalStoreSource {
    store: Arc<ApprovalStore>,
}

impl ApprovalStoreSource {
    pub fn new(store: Arc<ApprovalStore>) -> Self {
        Self { store }
    }
}

fn map_approval_error(error: ApprovalError) -> ProductApprovalError {
    match error {
        ApprovalError::NotFound => ProductApprovalError::NotFound,
        ApprovalError::NotPending | ApprovalError::NotApproved | ApprovalError::AlreadyConsumed => {
            ProductApprovalError::InvalidTransition
        }
        ApprovalError::Expired => ProductApprovalError::Expired,
        ApprovalError::MaterialChange => ProductApprovalError::ScopeMismatch,
        // The adapter always presents a proof for an approve decision.
        ApprovalError::OwnerProofRequired => ProductApprovalError::Unavailable,
        ApprovalError::ModelAuthorityDenied
        | ApprovalError::SchemaMismatch
        | ApprovalError::RedactionFailed
        | ApprovalError::StoreUnavailable => ProductApprovalError::Unavailable,
        ApprovalError::LimitReached => ProductApprovalError::Limit,
        ApprovalError::EmergencyStop => ProductApprovalError::EmergencyStopAuthority,
    }
}

impl ProductApprovalSource for ApprovalStoreSource {
    fn list_pending(&self, project_id: &str) -> Result<ProductApprovalPage, ProductApprovalError> {
        // Read the watermark once before selecting: the staleness key comes
        // from a single snapshot (never queried per comparison) and a missing
        // or unreadable emergency-stop schema fails closed instead of looking
        // like an unstoppable store.
        let watermark = self
            .store
            .emergency_stop_watermark()
            .map_err(map_approval_error)?;
        let pending: Vec<Approval> = self
            .store
            .try_list_pending()
            .map_err(map_approval_error)?
            .into_iter()
            .filter(|approval| approval.scope.project_id == project_id)
            .collect();
        // ADR 0160: pending records that predate the latest emergency stop can
        // never be decided, so fresh post-stop records are selected first and
        // stale ones only fill the remaining slots of the 256-entry page; a
        // stale record can never crowd a fresh one out of the cap. The selected
        // page is then returned in strictly ascending `approval_id` order (the
        // wire order clients enforce), while a stale pending approval stays
        // listed and deniable.
        let total = pending.len();
        let (mut fresh, mut stale): (Vec<Approval>, Vec<Approval>) = pending
            .into_iter()
            .partition(|approval| !created_at_is_stale(watermark, approval.created_at));
        // Sort each partition before the cap so the selected records are
        // deterministic whatever order the store listed them in.
        fresh.sort_by(|left, right| left.id.cmp(&right.id));
        stale.sort_by(|left, right| left.id.cmp(&right.id));
        let mut selected: Vec<Approval> = fresh
            .into_iter()
            .chain(stale)
            .take(PRODUCT_APPROVAL_LIST_LIMIT)
            .collect();
        selected.sort_by(|left, right| left.id.cmp(&right.id));
        Ok(ProductApprovalPage {
            approvals: selected
                .into_iter()
                .map(ProductApproval::from_store)
                .collect(),
            truncated: total > PRODUCT_APPROVAL_LIST_LIMIT,
        })
    }

    fn decide(
        &self,
        request: &ProductApprovalDecisionRequest<'_>,
    ) -> Result<ProductApproval, ProductApprovalError> {
        let approval = self
            .store
            .try_get(request.approval_id)
            .map_err(map_approval_error)?
            .ok_or(ProductApprovalError::NotFound)?;
        // An approval of another project is indistinguishable from a missing
        // one (no cross-project existence oracle).
        if approval.scope.project_id != request.project_id {
            return Err(ProductApprovalError::NotFound);
        }
        // The decision is bound to the exact scope hash the owner saw; a
        // mismatch leaves the stored approval untouched.
        if approval.scope_hash != request.expected_scope_hash {
            return Err(ProductApprovalError::ScopeMismatch);
        }
        if !matches!(approval.status, ApprovalStatus::Pending) {
            return Err(ProductApprovalError::InvalidTransition);
        }
        let now = self.store.now_unix_seconds();
        if approval
            .expires_at
            .is_some_and(|expires_at| now >= expires_at)
        {
            return Err(ProductApprovalError::Expired);
        }
        match request.decision {
            ProductApprovalDecision::Approve => {
                let principal = OwnerPrincipal::owner();
                let proof =
                    OwnerProof::from_authenticated_session(&principal, request.session_id, now);
                self.store
                    .approve(&approval.id, &approval.scope, request.actor, Some(&proof))
                    .map_err(map_approval_error)?;
            }
            ProductApprovalDecision::Deny => {
                self.store.deny(&approval.id).map_err(map_approval_error)?;
            }
        }
        let decided = self
            .store
            .try_get(&approval.id)
            .map_err(map_approval_error)?
            .ok_or(ProductApprovalError::Unavailable)?;
        Ok(ProductApproval::from_store(decided))
    }

    fn request_pin_change(
        &self,
        request: &ProductPinChangeApprovalDraft,
    ) -> Result<ProductPinChangeApproval, ProductApprovalError> {
        let scope = pin_change_approval_scope(
            &request.project_id,
            request.scope,
            &request.scope_ref,
            request.pinned_provider.as_deref(),
            request.pinned_model.as_deref(),
        );
        // Reuse an existing pending approval only when the exact canonical
        // scope hash, one_time and expires_at match, and cap the global
        // pending pin-change approvals in the shared store; expired pending
        // records are excluded from both reuse and the cap. No expiry is set
        // for the in-memory store.
        let (approval, created) = self
            .store
            .submit_reusing_pending(scope, None, true, PRODUCT_PIN_APPROVAL_PENDING_LIMIT)
            .map_err(map_approval_error)?;
        Ok(ProductPinChangeApproval {
            approval: ProductApproval::from_store(approval),
            created,
        })
    }

    fn withdraw_pin_change(&self, approval_id: &str) -> Result<(), ProductApprovalError> {
        self.store
            .withdraw_pending(approval_id)
            .map_err(map_approval_error)
    }
}

/// Exact top-level key set check used by the route layer after redaction.
pub fn has_exact_keys(value: &Value, expected: &[&str]) -> bool {
    value.as_object().is_some_and(|object| {
        object.len() == expected.len() && expected.iter().all(|k| object.contains_key(*k))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// ADR 0162: another writer releases the stop between the refused
    /// activation and the state read. The inactive state is never returned.
    #[test]
    fn released_stop_is_activated_again_instead_of_reported_inactive() {
        let stop = |active: bool| EmergencyStopState {
            active,
            version: 3,
            stop_epoch: 2,
            last_actor: "owner-cli".into(),
            activated_at: Some(10),
            released_at: None,
            updated_at: 10,
        };
        let refused = || StorageError::Emergency("emergency_stop_already_active");

        let mut calls = 0;
        let state = activate_or_adopt_stop(
            &mut calls,
            true,
            |calls| {
                *calls += 1;
                if *calls == 1 {
                    Err(refused())
                } else {
                    Ok(stop(true))
                }
            },
            |_| Ok(stop(false)),
        );
        assert_eq!((state, calls), (Ok(stop(true)), 2));

        let mut calls = 0;
        let state = activate_or_adopt_stop(
            &mut calls,
            true,
            |calls| {
                *calls += 1;
                Err(refused())
            },
            |_| Ok(stop(false)),
        );
        assert_eq!((state, calls), (Err(ProductControlError::Blocked), 2));

        let adopted = activate_or_adopt_stop(&mut (), true, |_| Err(refused()), |_| Ok(stop(true)));
        assert_eq!(adopted, Ok(stop(true)));
        // Without a broker the refusal stays as before.
        let without_broker =
            activate_or_adopt_stop(&mut (), false, |_| Err(refused()), |_| Ok(stop(true)));
        assert_eq!(without_broker, Err(ProductControlError::Blocked));
    }

    fn max_checkpoint() -> ProductPauseCheckpoint {
        ProductPauseCheckpoint {
            step: 1_000_000,
            goal: "g".repeat(PRODUCT_PAUSE_MAX_TEXT_CHARS),
            progress: vec!["p".repeat(PRODUCT_PAUSE_MAX_ITEM_CHARS)],
            remaining_work: vec!["r".repeat(PRODUCT_PAUSE_MAX_ITEM_CHARS)],
            decisions: vec!["d".repeat(PRODUCT_PAUSE_MAX_ITEM_CHARS)],
            dependencies: vec!["t".repeat(PRODUCT_PAUSE_MAX_TOKEN_CHARS)],
            artifacts: vec![ProductPauseArtifact {
                reference: "a".repeat(PRODUCT_PAUSE_MAX_ITEM_CHARS),
                integrity: "i".repeat(PRODUCT_PAUSE_MAX_TOKEN_CHARS),
            }],
            verification: vec!["v".repeat(PRODUCT_PAUSE_MAX_ITEM_CHARS)],
            usage: ProductPauseUsage {
                estimated_tokens: u64::MAX,
                estimated_cost_micros_eur: u64::MAX,
            },
            pending_approvals: vec!["approval:1".into()],
            external_effects: vec!["effect.1".into()],
            next_step: "n".repeat(PRODUCT_PAUSE_MAX_TEXT_CHARS),
            agent_estimate: Some(ProductPauseAgentEstimate {
                remaining_seconds: MAX_AGENT_ESTIMATE_SECONDS,
                model: "deepseek-v3".into(),
            }),
        }
    }

    #[test]
    fn product_pause_checkpoint_accepts_orchestrator_bounds_and_refuses_one_past() {
        let max = max_checkpoint();
        assert_eq!(max.validate(), Ok(()));
        let mut list = max.clone();
        list.progress =
            vec!["p".repeat(PRODUCT_PAUSE_MAX_ITEM_CHARS); PRODUCT_PAUSE_MAX_LIST_ITEMS];
        assert_eq!(list.validate(), Ok(()));

        let mut over_goal = max.clone();
        over_goal.goal = "g".repeat(PRODUCT_PAUSE_MAX_TEXT_CHARS + 1);
        assert_eq!(over_goal.validate(), Err("goal"));
        let mut over_item = max.clone();
        over_item.next_step = "n".repeat(PRODUCT_PAUSE_MAX_TEXT_CHARS + 1);
        assert_eq!(over_item.validate(), Err("next_step"));
        let mut over_items = max.clone();
        over_items.progress =
            vec!["p".repeat(PRODUCT_PAUSE_MAX_ITEM_CHARS); PRODUCT_PAUSE_MAX_LIST_ITEMS + 1];
        assert_eq!(over_items.validate(), Err("progress"));
        let mut over_token = max.clone();
        over_token.dependencies = vec!["t".repeat(PRODUCT_PAUSE_MAX_TOKEN_CHARS + 1)];
        assert_eq!(over_token.validate(), Err("dependencies"));
        let mut over_tokens = max.clone();
        over_tokens.external_effects =
            vec!["e".repeat(PRODUCT_PAUSE_MAX_TOKEN_CHARS); PRODUCT_PAUSE_MAX_LIST_ITEMS + 1];
        assert_eq!(over_tokens.validate(), Err("external_effects"));
        let mut over_reference = max.clone();
        over_reference.artifacts[0].reference = "a".repeat(PRODUCT_PAUSE_MAX_ITEM_CHARS + 1);
        assert_eq!(over_reference.validate(), Err("artifact_reference"));
        let mut bad_integrity = max.clone();
        bad_integrity.artifacts[0].integrity = "bad token".into();
        assert_eq!(bad_integrity.validate(), Err("token"));
        let mut negative_step = max.clone();
        negative_step.step = -1;
        assert_eq!(negative_step.validate(), Err("step"));
        let mut zero_estimate = max.clone();
        zero_estimate.agent_estimate = Some(ProductPauseAgentEstimate {
            remaining_seconds: 0,
            model: "m".into(),
        });
        assert_eq!(zero_estimate.validate(), Err("agent_estimate"));
        let mut over_estimate = max.clone();
        over_estimate.agent_estimate = Some(ProductPauseAgentEstimate {
            remaining_seconds: MAX_AGENT_ESTIMATE_SECONDS + 1,
            model: "m".into(),
        });
        assert_eq!(over_estimate.validate(), Err("agent_estimate"));
        let mut bad_model = max.clone();
        bad_model.agent_estimate = Some(ProductPauseAgentEstimate {
            remaining_seconds: 1,
            model: "bad model".into(),
        });
        assert_eq!(bad_model.validate(), Err("agent_model"));
    }

    #[test]
    fn product_pause_checkpoint_state_shape_and_explicit_null_agent_estimate() {
        let state = max_checkpoint().to_state();
        assert_eq!(
            state,
            json!({
                "step": 1_000_000,
                "goal": "g".repeat(PRODUCT_PAUSE_MAX_TEXT_CHARS),
                "progress": ["p".repeat(PRODUCT_PAUSE_MAX_ITEM_CHARS)],
                "remaining_work": ["r".repeat(PRODUCT_PAUSE_MAX_ITEM_CHARS)],
                "decisions": ["d".repeat(PRODUCT_PAUSE_MAX_ITEM_CHARS)],
                "dependencies": ["t".repeat(PRODUCT_PAUSE_MAX_TOKEN_CHARS)],
                "artifacts": [{
                    "reference": "a".repeat(PRODUCT_PAUSE_MAX_ITEM_CHARS),
                    "integrity": "i".repeat(PRODUCT_PAUSE_MAX_TOKEN_CHARS),
                }],
                "verification": ["v".repeat(PRODUCT_PAUSE_MAX_ITEM_CHARS)],
                "usage": {
                    "estimated_tokens": u64::MAX,
                    "estimated_cost_micros_eur": u64::MAX,
                },
                "pending_approvals": ["approval:1"],
                "external_effects": ["effect.1"],
                "next_step": "n".repeat(PRODUCT_PAUSE_MAX_TEXT_CHARS),
                "agent_estimate": {
                    "remaining_seconds": MAX_AGENT_ESTIMATE_SECONDS,
                    "model": "deepseek-v3",
                },
                "schema_version": 1,
            })
        );
        // An explicit `null` agent_estimate is treated as absent, matching the
        // orchestrator `CheckpointDraft` serde default, and `to_state` omits it.
        let explicit_null: ProductPauseCheckpoint = serde_json::from_value(json!({
            "step": 0,
            "goal": "g",
            "progress": [],
            "remaining_work": [],
            "decisions": [],
            "dependencies": [],
            "artifacts": [],
            "verification": [],
            "usage": {"estimated_tokens": 0, "estimated_cost_micros_eur": 0},
            "pending_approvals": [],
            "external_effects": [],
            "next_step": "n",
            "agent_estimate": null,
        }))
        .expect("explicit null agent_estimate deserializes as absent");
        assert_eq!(explicit_null.agent_estimate, None);
        let state = explicit_null.to_state();
        assert!(state.get("agent_estimate").is_none());
        assert_eq!(state["schema_version"], 1);
        assert_eq!(state.as_object().unwrap().len(), 13);
        // Unknown and missing keys fail closed at deserialization.
        let mut with_extra = serde_json::to_value(max_checkpoint()).unwrap();
        with_extra["extra"] = json!(1);
        assert!(serde_json::from_value::<ProductPauseCheckpoint>(with_extra).is_err());
        let mut missing = serde_json::to_value(max_checkpoint()).unwrap();
        missing.as_object_mut().unwrap().remove("usage");
        assert!(serde_json::from_value::<ProductPauseCheckpoint>(missing).is_err());
    }

    #[test]
    fn pin_change_approval_error_labels_and_statuses_cover_every_store_refusal() {
        let expected = [
            (ApprovalError::NotFound, "pin_approval_missing"),
            (ApprovalError::AlreadyConsumed, "pin_approval_consumed"),
            (ApprovalError::Expired, "pin_approval_expired"),
            (ApprovalError::MaterialChange, "pin_approval_mismatch"),
            (ApprovalError::OwnerProofRequired, "pin_approval_denied"),
            (ApprovalError::NotPending, "pin_approval_denied"),
            (ApprovalError::NotApproved, "pin_approval_denied"),
            (ApprovalError::ModelAuthorityDenied, "pin_approval_denied"),
            (ApprovalError::LimitReached, "pin_approval_limit"),
            (ApprovalError::EmergencyStop, "emergency_stop_authority"),
        ];
        for (error, label) in expected {
            let mapped = pin_approval_error(&error);
            assert_eq!(mapped.label(), label, "approval error {error:?}");
            assert_eq!(mapped.status(), 409, "approval error {error:?}");
        }
        for error in [
            ApprovalError::SchemaMismatch,
            ApprovalError::RedactionFailed,
            ApprovalError::StoreUnavailable,
        ] {
            let mapped = pin_approval_error(&error);
            assert_eq!(mapped, ProductControlError::Unavailable);
            assert_eq!(mapped.label(), "source_unavailable");
            assert_eq!(mapped.status(), 503);
        }
        assert_eq!(
            ProductControlError::PinApprovalRequired.label(),
            "pin_approval_required"
        );
        assert_eq!(
            ProductControlError::PinApprovalPending.label(),
            "pin_approval_pending"
        );
        assert_eq!(
            ProductControlError::PinApprovalNotOneTime.label(),
            "pin_approval_not_one_time"
        );
        assert_eq!(ProductControlError::PinApprovalNotOneTime.status(), 409);
        assert_eq!(
            ProductControlError::PinApprovalLimit.label(),
            "pin_approval_limit"
        );
        assert_eq!(ProductControlError::PinApprovalLimit.status(), 409);
        assert_eq!(ProductApprovalError::Limit.label(), "pin_approval_limit");
        assert_eq!(ProductApprovalError::Limit.status(), 409);
        let scope = pin_change_approval_scope(
            "project-a",
            RouteScopeKind::Task,
            "task-1",
            Some("provider-a"),
            Some("model-x"),
        );
        assert_eq!(
            consume_pin_approval(None, None, &scope),
            Err(ProductControlError::PinApprovalRequired)
        );
        assert_eq!(
            consume_pin_approval(None, Some("approval-000001"), &scope),
            Err(ProductControlError::Unavailable)
        );
    }

    #[test]
    fn consume_pin_approval_refuses_mismatch_and_foreign_without_mutating_approval() {
        use impkeeper_core::clock::FixedClock;
        let store = ApprovalStore::new(Box::new(FixedClock::new(1000)));
        let expected = pin_change_approval_scope(
            "project-a",
            RouteScopeKind::Task,
            "task-1",
            Some("provider-a"),
            Some("model-x"),
        );
        let id = store.submit(expected.clone(), None, true).unwrap();
        let principal = OwnerPrincipal::owner();
        let proof = OwnerProof::from_authenticated_session(&principal, "session-owner", 1000);
        store
            .approve(&id, &expected, "owner", Some(&proof))
            .unwrap();
        assert!(matches!(
            store.get(&id).unwrap().status,
            ApprovalStatus::Approved { .. }
        ));

        // Same project, different provider: mismatch without invalidating.
        let provider_mismatch = pin_change_approval_scope(
            "project-a",
            RouteScopeKind::Task,
            "task-1",
            Some("provider-b"),
            Some("model-x"),
        );
        assert_eq!(
            consume_pin_approval(Some(&store), Some(&id), &provider_mismatch),
            Err(ProductControlError::PinApprovalMismatch)
        );
        assert!(matches!(
            store.get(&id).unwrap().status,
            ApprovalStatus::Approved { .. }
        ));

        // Foreign project: indistinguishable from an unknown id, unchanged.
        let foreign = pin_change_approval_scope(
            "project-b",
            RouteScopeKind::Task,
            "task-1",
            Some("provider-a"),
            Some("model-x"),
        );
        assert_eq!(
            consume_pin_approval(Some(&store), Some(&id), &foreign),
            Err(ProductControlError::PinApprovalMissing)
        );
        assert!(matches!(
            store.get(&id).unwrap().status,
            ApprovalStatus::Approved { .. }
        ));

        // The exact canonical scope still consumes the approval once.
        assert_eq!(
            consume_pin_approval(Some(&store), Some(&id), &expected),
            Ok(())
        );
        assert!(matches!(
            store.get(&id).unwrap().status,
            ApprovalStatus::Consumed { .. }
        ));
        assert_eq!(
            consume_pin_approval(Some(&store), Some(&id), &expected),
            Err(ProductControlError::PinApprovalConsumed)
        );
    }

    #[test]
    fn approval_store_source_deduplicates_and_bounds_pending_pin_changes() {
        use impkeeper_core::clock::FixedClock;
        use std::sync::Arc;

        let store = Arc::new(ApprovalStore::new(Box::new(FixedClock::new(1000))));
        let source = ApprovalStoreSource::new(Arc::clone(&store));
        // Unrelated pending approvals (other tool or other operation) do not
        // count against the pin-change pending cap even at the same limit.
        for index in 0..PRODUCT_PIN_APPROVAL_PENDING_LIMIT {
            let mut other_tool = pin_change_approval_scope(
                "project-a",
                RouteScopeKind::Task,
                &format!("unrelated-tool-{index}"),
                None,
                None,
            );
            other_tool.tool = "http".into();
            other_tool.operation = "publish".into();
            store.submit(other_tool, None, true).unwrap();
            let mut other_operation = pin_change_approval_scope(
                "project-a",
                RouteScopeKind::Task,
                &format!("unrelated-operation-{index}"),
                None,
                None,
            );
            other_operation.operation = "other_operation".into();
            store.submit(other_operation, None, true).unwrap();
        }
        let pin_pending = || {
            store
                .list_pending()
                .into_iter()
                .filter(|approval| {
                    approval.scope.tool == "route_scope" && approval.scope.operation == "pin_change"
                })
                .count()
        };
        let draft = ProductPinChangeApprovalDraft {
            project_id: "project-a".into(),
            scope: RouteScopeKind::Task,
            scope_ref: "task-0".into(),
            pinned_provider: Some("provider-a".into()),
            pinned_model: Some("model-x".into()),
        };
        let first = source.request_pin_change(&draft).unwrap();
        assert!(first.created);
        assert_eq!(first.approval.status, "pending");
        // An identical pending request reuses the exact record.
        let again = source.request_pin_change(&draft).unwrap();
        assert!(!again.created);
        assert_eq!(again.approval.approval_id, first.approval.approval_id);
        assert_eq!(pin_pending(), 1);

        // Fill the pending budget with distinct scopes.
        for index in 1..PRODUCT_PIN_APPROVAL_PENDING_LIMIT {
            let mut next = draft.clone();
            next.scope_ref = format!("task-{index}");
            assert!(source.request_pin_change(&next).unwrap().created);
        }
        assert_eq!(pin_pending(), PRODUCT_PIN_APPROVAL_PENDING_LIMIT);
        let mut overflow = draft.clone();
        overflow.scope_ref = "task-overflow".into();
        let error = source.request_pin_change(&overflow).unwrap_err();
        assert_eq!(error.label(), "pin_approval_limit");
        assert_eq!(error.status(), 409);
        assert_eq!(pin_pending(), PRODUCT_PIN_APPROVAL_PENDING_LIMIT);
        // Reusing an existing pending scope is still allowed at the cap.
        let reused = source.request_pin_change(&draft).unwrap();
        assert!(!reused.created);
        assert_eq!(reused.approval.approval_id, first.approval.approval_id);
        // Withdrawing the created pending approval removes it from the inbox.
        source
            .withdraw_pin_change(&first.approval.approval_id)
            .unwrap();
        assert_eq!(pin_pending(), PRODUCT_PIN_APPROVAL_PENDING_LIMIT - 1);
    }

    #[test]
    fn approval_store_source_does_not_reuse_mismatched_or_expired_pending_records() {
        use impkeeper_core::clock::FixedClock;
        use std::sync::Arc;

        let store = Arc::new(ApprovalStore::new(Box::new(FixedClock::new(1000))));
        let source = ApprovalStoreSource::new(Arc::clone(&store));
        let draft = ProductPinChangeApprovalDraft {
            project_id: "project-a".into(),
            scope: RouteScopeKind::Task,
            scope_ref: "task-0".into(),
            pinned_provider: Some("provider-a".into()),
            pinned_model: Some("model-x".into()),
        };
        let scope = pin_change_approval_scope(
            "project-a",
            RouteScopeKind::Task,
            "task-0",
            Some("provider-a"),
            Some("model-x"),
        );
        // A pre-existing non-one-time pending record with the same scope hash
        // is not reused for the one-time contract request.
        let not_one_time = store.submit(scope.clone(), None, false).unwrap();
        let first = source.request_pin_change(&draft).unwrap();
        assert!(first.created);
        assert_ne!(first.approval.approval_id, not_one_time);
        assert!(first.approval.one_time);
        assert!(first.approval.expires_at.is_none());
        assert!(
            !store.get(&not_one_time).unwrap().one_time,
            "existing non-one-time record is left untouched"
        );
        // Withdrawal via the source is compare-and-set: an approved record is
        // never overwritten.
        let principal = OwnerPrincipal::owner();
        let proof = OwnerProof::from_authenticated_session(&principal, "session-owner", 1000);
        store
            .approve(&first.approval.approval_id, &scope, "owner", Some(&proof))
            .unwrap();
        assert_eq!(
            source.withdraw_pin_change(&first.approval.approval_id),
            Err(ProductApprovalError::InvalidTransition)
        );
        assert!(matches!(
            store.get(&first.approval.approval_id).unwrap().status,
            ApprovalStatus::Approved { .. }
        ));
    }
}
