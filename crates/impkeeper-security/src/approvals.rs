use std::collections::HashMap;
use std::path::Path;
use std::sync::Mutex;

use impkeeper_core::clock::Clock;
use impkeeper_core::redaction::Redactor;
use impkeeper_storage::approvals::{
    APPROVALS_CONFLICT_LABEL, APPROVALS_REDACTION_LABEL, APPROVALS_SCHEMA_REASON, ApprovalRecord,
    ApprovalRecordStatus, DurableApprovalStore,
};
use impkeeper_storage::error::StorageError;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::policy::RiskTier;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ApprovalError {
    #[error("approval not found")]
    NotFound,
    #[error("approval is not pending")]
    NotPending,
    #[error("approval is not approved")]
    NotApproved,
    #[error("approval expired")]
    Expired,
    #[error("approval invalidated by material change")]
    MaterialChange,
    #[error("approval already consumed")]
    AlreadyConsumed,
    #[error("authenticated owner decision required")]
    OwnerProofRequired,
    #[error("authority cannot be created from model output")]
    ModelAuthorityDenied,
    #[error("approval pending limit reached")]
    LimitReached,
    #[error("approval store schema mismatch")]
    SchemaMismatch,
    #[error("approval redaction failed")]
    RedactionFailed,
    #[error("approval store unavailable")]
    StoreUnavailable,
    #[error("approval predates an emergency stop")]
    EmergencyStop,
}

impl ApprovalError {
    /// Fixed label for durable-store failures and store refusals used by the
    /// service startup and tests; route layers keep their own fixed labels.
    pub fn label(&self) -> &'static str {
        match self {
            Self::NotFound => "not_found",
            Self::NotPending => "not_pending",
            Self::NotApproved => "not_approved",
            Self::Expired => "expired",
            Self::MaterialChange => "material_change",
            Self::AlreadyConsumed => "consumed",
            Self::OwnerProofRequired => "owner_proof_required",
            Self::ModelAuthorityDenied => "model_authority_denied",
            Self::LimitReached => "limit_reached",
            Self::SchemaMismatch => APPROVALS_SCHEMA_REASON,
            Self::RedactionFailed => APPROVALS_REDACTION_LABEL,
            Self::StoreUnavailable => "approval_store_unavailable",
            Self::EmergencyStop => "emergency_stop_authority",
        }
    }
}

fn map_store_error(error: StorageError) -> ApprovalError {
    match error {
        StorageError::Approval(APPROVALS_SCHEMA_REASON) => ApprovalError::SchemaMismatch,
        StorageError::Approval(APPROVALS_REDACTION_LABEL) => ApprovalError::RedactionFailed,
        _ => ApprovalError::StoreUnavailable,
    }
}

/// Immutable scope an approval is bound to. Any material change to one of
/// these fields changes the hash and invalidates the approval.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalScope {
    pub project_id: String,
    pub task_id: String,
    pub tool: String,
    pub operation: String,
    pub target: String,
    pub parameters: Value,
    pub credential_scope: Vec<String>,
    pub risk: RiskTier,
}

impl ApprovalScope {
    /// Canonical SHA-256 hash over the exact operation, target and parameters.
    pub fn request_hash(&self) -> String {
        let canonical = serde_json::to_vec(self).expect("approval scope serializes");
        hex::encode(Sha256::digest(&canonical))
    }
}

/// Proof that an authenticated owner session made the decision (ADR 0172: no
/// re-authentication and no age limit).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnerProof {
    pub session_id: String,
    pub authenticated_at: i64,
    /// Only the runtime's authentication boundary constructs this.
    principal: OwnerPrincipal,
}

/// Marker for the owner principal. Its constructor is private to this crate's
/// authentication boundary, so model/tool code cannot fabricate authority.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnerPrincipal {
    _private: (),
}

impl OwnerPrincipal {
    pub(crate) fn owner() -> Self {
        Self { _private: () }
    }
}

impl OwnerProof {
    pub fn from_authenticated_session(
        principal: &OwnerPrincipal,
        session_id: impl Into<String>,
        authenticated_at: i64,
    ) -> Self {
        Self {
            session_id: session_id.into(),
            authenticated_at,
            principal: principal.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ApprovalStatus {
    Pending,
    Approved {
        decided_by: String,
        decided_at: i64,
        high_assurance: bool,
    },
    Denied {
        decided_at: i64,
    },
    Invalidated {
        at: i64,
        reason: String,
    },
    Consumed {
        at: i64,
    },
    Expired {
        at: i64,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Approval {
    pub id: String,
    pub scope: ApprovalScope,
    pub scope_hash: String,
    pub status: ApprovalStatus,
    pub created_at: i64,
    pub expires_at: Option<i64>,
    pub one_time: bool,
}

/// Approval store with an injected clock. The accepted in-memory backing is
/// used by fixture paths; a durable SQLite-backed variant over the registered
/// `approvals` table is used by the write-capable service so pending approvals
/// survive restart. Reading the inbox never approves anything; only an
/// authenticated owner decision creates consent.
pub struct ApprovalStore {
    inner: Mutex<StoreBackend>,
    clock: Box<dyn Clock>,
}

impl std::fmt::Debug for ApprovalStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ApprovalStore").finish_non_exhaustive()
    }
}

struct StoreState {
    approvals: HashMap<String, Approval>,
    counter: u64,
}

struct DurableBackend {
    store: DurableApprovalStore,
    redactor: Redactor,
}

enum StoreBackend {
    Memory(StoreState),
    Durable(DurableBackend),
}

trait ApprovalBackend {
    fn next_id(&mut self) -> Result<String, ApprovalError>;
    fn get(&mut self, id: &str) -> Result<Option<Approval>, ApprovalError>;
    fn list(&mut self) -> Result<Vec<Approval>, ApprovalError>;
    /// Insert one record and return the store-assigned id (the durable store
    /// derives it from the transaction's creation sequence).
    fn insert(&mut self, approval: &Approval) -> Result<String, ApprovalError>;
    /// Compare-and-set a transition from `expected` to `approval.status`. A
    /// stale expected status fails closed with the current-state label.
    fn update(
        &mut self,
        expected: &ApprovalStatus,
        approval: &Approval,
    ) -> Result<(), ApprovalError>;
    /// Emergency-stop activation watermark (ADR 0160). Only the durable
    /// backing has one; in-memory records never outlive their process.
    fn emergency_watermark(&mut self) -> Result<Option<i64>, ApprovalError>;
}

/// ADR 0160: a record created at or before the watermark predates the stop.
fn predates_stop(watermark: Option<i64>, created_at: i64) -> bool {
    watermark.is_some_and(|watermark| created_at <= watermark)
}

/// ADR 0160 rule for callers that select or order approvals by the emergency
/// stop (for example the product API inbox): a record created at or before the
/// activation watermark is stale (equality included, matching the orchestrator
/// authority evaluation); no watermark means no stop yet, so nothing is stale.
pub fn created_at_is_stale(watermark: Option<i64>, created_at: i64) -> bool {
    predates_stop(watermark, created_at)
}

/// Only a pending or approved record can still turn into authority.
fn can_grant_authority(status: &ApprovalStatus) -> bool {
    matches!(
        status,
        ApprovalStatus::Pending | ApprovalStatus::Approved { .. }
    )
}

impl ApprovalBackend for StoreState {
    fn emergency_watermark(&mut self) -> Result<Option<i64>, ApprovalError> {
        Ok(None)
    }

    fn next_id(&mut self) -> Result<String, ApprovalError> {
        self.counter += 1;
        Ok(format!("approval-{:06}", self.counter))
    }

    fn get(&mut self, id: &str) -> Result<Option<Approval>, ApprovalError> {
        Ok(self.approvals.get(id).cloned())
    }

    fn list(&mut self) -> Result<Vec<Approval>, ApprovalError> {
        Ok(self.approvals.values().cloned().collect())
    }

    fn insert(&mut self, approval: &Approval) -> Result<String, ApprovalError> {
        self.approvals.insert(approval.id.clone(), approval.clone());
        Ok(approval.id.clone())
    }

    fn update(
        &mut self,
        expected: &ApprovalStatus,
        approval: &Approval,
    ) -> Result<(), ApprovalError> {
        let Some(current) = self.approvals.get(&approval.id) else {
            return Err(ApprovalError::StoreUnavailable);
        };
        if status_label(&current.status) != status_label(expected) {
            return Err(match current.status {
                ApprovalStatus::Consumed { .. } => ApprovalError::AlreadyConsumed,
                _ => ApprovalError::NotPending,
            });
        }
        self.approvals.insert(approval.id.clone(), approval.clone());
        Ok(())
    }
}

fn status_label(status: &ApprovalStatus) -> &'static str {
    match status {
        ApprovalStatus::Pending => "pending",
        ApprovalStatus::Approved { .. } => "approved",
        ApprovalStatus::Denied { .. } => "denied",
        ApprovalStatus::Invalidated { .. } => "invalidated",
        ApprovalStatus::Consumed { .. } => "consumed",
        ApprovalStatus::Expired { .. } => "expired",
    }
}

fn record_status(status: &ApprovalStatus) -> ApprovalRecordStatus {
    match status {
        ApprovalStatus::Pending => ApprovalRecordStatus::Pending,
        ApprovalStatus::Approved {
            decided_by,
            decided_at,
            high_assurance,
        } => ApprovalRecordStatus::Approved {
            decided_by: decided_by.clone(),
            decided_at: *decided_at,
            high_assurance: *high_assurance,
        },
        ApprovalStatus::Denied { decided_at } => ApprovalRecordStatus::Denied {
            decided_at: *decided_at,
        },
        ApprovalStatus::Invalidated { at, reason } => ApprovalRecordStatus::Invalidated {
            at: *at,
            reason: reason.clone(),
        },
        ApprovalStatus::Consumed { at } => ApprovalRecordStatus::Consumed { at: *at },
        ApprovalStatus::Expired { at } => ApprovalRecordStatus::Expired { at: *at },
    }
}

fn status_from_record(status: ApprovalRecordStatus) -> ApprovalStatus {
    match status {
        ApprovalRecordStatus::Pending => ApprovalStatus::Pending,
        ApprovalRecordStatus::Approved {
            decided_by,
            decided_at,
            high_assurance,
        } => ApprovalStatus::Approved {
            decided_by,
            decided_at,
            high_assurance,
        },
        ApprovalRecordStatus::Denied { decided_at } => ApprovalStatus::Denied { decided_at },
        ApprovalRecordStatus::Invalidated { at, reason } => {
            ApprovalStatus::Invalidated { at, reason }
        }
        ApprovalRecordStatus::Consumed { at } => ApprovalStatus::Consumed { at },
        ApprovalRecordStatus::Expired { at } => ApprovalStatus::Expired { at },
    }
}

fn record_from_approval(approval: &Approval) -> Result<ApprovalRecord, ApprovalError> {
    let risk = serde_json::to_value(approval.scope.risk)
        .ok()
        .and_then(|value| value.as_str().map(str::to_string))
        .ok_or(ApprovalError::StoreUnavailable)?;
    Ok(ApprovalRecord {
        id: approval.id.clone(),
        project_id: approval.scope.project_id.clone(),
        task_id: approval.scope.task_id.clone(),
        tool: approval.scope.tool.clone(),
        operation: approval.scope.operation.clone(),
        target: approval.scope.target.clone(),
        parameters: approval.scope.parameters.clone(),
        credential_scope: approval.scope.credential_scope.clone(),
        risk,
        scope_hash: approval.scope_hash.clone(),
        status: record_status(&approval.status),
        one_time: approval.one_time,
        created_at: approval.created_at,
        expires_at: approval.expires_at,
    })
}

fn approval_from_record(record: ApprovalRecord) -> Result<Approval, ApprovalError> {
    let risk = serde_json::from_value::<RiskTier>(Value::String(record.risk))
        .map_err(|_| ApprovalError::StoreUnavailable)?;
    Ok(Approval {
        id: record.id,
        scope: ApprovalScope {
            project_id: record.project_id,
            task_id: record.task_id,
            tool: record.tool,
            operation: record.operation,
            target: record.target,
            parameters: record.parameters,
            credential_scope: record.credential_scope,
            risk,
        },
        scope_hash: record.scope_hash,
        status: status_from_record(record.status),
        created_at: record.created_at,
        expires_at: record.expires_at,
        one_time: record.one_time,
    })
}

impl ApprovalBackend for DurableBackend {
    fn emergency_watermark(&mut self) -> Result<Option<i64>, ApprovalError> {
        self.store
            .emergency_authority_watermark()
            .map_err(map_store_error)
    }

    fn next_id(&mut self) -> Result<String, ApprovalError> {
        self.store.next_approval_id().map_err(map_store_error)
    }

    fn get(&mut self, id: &str) -> Result<Option<Approval>, ApprovalError> {
        self.store
            .get(id)
            .map_err(map_store_error)?
            .map(approval_from_record)
            .transpose()
    }

    fn list(&mut self) -> Result<Vec<Approval>, ApprovalError> {
        self.store
            .list()
            .map_err(map_store_error)?
            .into_iter()
            .map(approval_from_record)
            .collect()
    }

    fn insert(&mut self, approval: &Approval) -> Result<String, ApprovalError> {
        let record = record_from_approval(approval)?;
        self.store
            .insert(&record, &self.redactor)
            .map_err(map_store_error)
    }

    fn update(
        &mut self,
        expected: &ApprovalStatus,
        approval: &Approval,
    ) -> Result<(), ApprovalError> {
        let expected_record = record_status(expected);
        let record = record_from_approval(approval)?;
        match self.store.update(&expected_record, &record, &self.redactor) {
            Ok(()) => Ok(()),
            Err(StorageError::Approval(APPROVALS_CONFLICT_LABEL)) => {
                // Another connection or process changed the row between our
                // read and this transition: report the current-state label
                // and never overwrite the recorded decision or consumption.
                match self.store.get(&approval.id).map_err(map_store_error)? {
                    None => Err(ApprovalError::NotFound),
                    Some(current) => match current.status {
                        ApprovalRecordStatus::Consumed { .. } => {
                            Err(ApprovalError::AlreadyConsumed)
                        }
                        _ => Err(ApprovalError::NotPending),
                    },
                }
            }
            Err(error) => Err(map_store_error(error)),
        }
    }
}

impl ApprovalBackend for StoreBackend {
    fn emergency_watermark(&mut self) -> Result<Option<i64>, ApprovalError> {
        match self {
            StoreBackend::Memory(state) => state.emergency_watermark(),
            StoreBackend::Durable(backend) => backend.emergency_watermark(),
        }
    }

    fn next_id(&mut self) -> Result<String, ApprovalError> {
        match self {
            StoreBackend::Memory(state) => state.next_id(),
            StoreBackend::Durable(backend) => backend.next_id(),
        }
    }

    fn get(&mut self, id: &str) -> Result<Option<Approval>, ApprovalError> {
        match self {
            StoreBackend::Memory(state) => state.get(id),
            StoreBackend::Durable(backend) => backend.get(id),
        }
    }

    fn list(&mut self) -> Result<Vec<Approval>, ApprovalError> {
        match self {
            StoreBackend::Memory(state) => state.list(),
            StoreBackend::Durable(backend) => backend.list(),
        }
    }

    fn insert(&mut self, approval: &Approval) -> Result<String, ApprovalError> {
        match self {
            StoreBackend::Memory(state) => state.insert(approval),
            StoreBackend::Durable(backend) => backend.insert(approval),
        }
    }

    fn update(
        &mut self,
        expected: &ApprovalStatus,
        approval: &Approval,
    ) -> Result<(), ApprovalError> {
        match self {
            StoreBackend::Memory(state) => state.update(expected, approval),
            StoreBackend::Durable(backend) => backend.update(expected, approval),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApprovalOutcome {
    Approved { high_assurance: bool },
    AwaitingDecision,
}

impl ApprovalStore {
    /// Accepted in-memory approval store used by fixture paths.
    pub fn new(clock: Box<dyn Clock>) -> Self {
        Self {
            inner: Mutex::new(StoreBackend::Memory(StoreState {
                approvals: HashMap::new(),
                counter: 0,
            })),
            clock,
        }
    }

    /// Durable SQLite-backed approval store over an already migrated database.
    /// Fails closed with `ApprovalError::SchemaMismatch` on an old, partial or
    /// drifted schema.
    pub fn open_durable(
        path: impl AsRef<Path>,
        clock: Box<dyn Clock>,
        redactor: Redactor,
    ) -> Result<Self, ApprovalError> {
        let store = DurableApprovalStore::open(path).map_err(map_store_error)?;
        Ok(Self {
            inner: Mutex::new(StoreBackend::Durable(DurableBackend { store, redactor })),
            clock,
        })
    }

    /// Replace an empty in-memory backing with a durable SQLite backing over
    /// the given migrated database. Refuses a non-empty store and an already
    /// durable backing so no approval record can be lost silently.
    pub fn attach_durable(
        &self,
        path: impl AsRef<Path>,
        redactor: Redactor,
    ) -> Result<(), ApprovalError> {
        let mut guard = self.inner.lock().expect("approval store lock");
        match &*guard {
            StoreBackend::Memory(state) if state.approvals.is_empty() => {}
            StoreBackend::Memory(_) | StoreBackend::Durable(_) => {
                return Err(ApprovalError::StoreUnavailable);
            }
        }
        let store = DurableApprovalStore::open(path).map_err(map_store_error)?;
        *guard = StoreBackend::Durable(DurableBackend { store, redactor });
        Ok(())
    }

    /// True when this store persists through the durable SQLite backing.
    pub fn is_durable(&self) -> bool {
        matches!(
            &*self.inner.lock().expect("approval store lock"),
            StoreBackend::Durable(_)
        )
    }

    pub fn submit(
        &self,
        scope: ApprovalScope,
        expires_at: Option<i64>,
        one_time: bool,
    ) -> Result<String, ApprovalError> {
        let now = self.clock.now_unix_seconds();
        let mut backend = self.inner.lock().expect("approval store lock");
        // ADR 0160 same-second boundary: a record created in the activation
        // second (`now <= watermark`) would be dead on arrival, so it is never
        // inserted; repeated requests in that second fail closed instead of
        // accumulating unusable pending rows.
        if predates_stop(backend.emergency_watermark()?, now) {
            return Err(ApprovalError::EmergencyStop);
        }
        let provisional = backend.next_id()?;
        let approval = Approval {
            id: provisional,
            scope_hash: scope.request_hash(),
            scope,
            status: ApprovalStatus::Pending,
            created_at: now,
            expires_at,
            one_time,
        };
        backend.insert(&approval)
    }

    /// Return the most recently created approval whose scope hash equals the
    /// presented scope hash, whatever its status, and submit a new pending
    /// request only when none exists. A later invocation for the exact same
    /// scope therefore reuses the owner's recorded decision instead of
    /// creating a duplicate request. A pending or approved record that
    /// predates the latest emergency stop (ADR 0160) is left unchanged and a
    /// new pending request is submitted. A submission in the activation
    /// second itself (`now <= watermark`) is refused with
    /// `ApprovalError::EmergencyStop` instead of inserting a dead-on-arrival
    /// record.
    pub fn resolve_or_submit(
        &self,
        scope: ApprovalScope,
        expires_at: Option<i64>,
        one_time: bool,
    ) -> Result<String, ApprovalError> {
        let now = self.clock.now_unix_seconds();
        let scope_hash = scope.request_hash();
        let mut backend = self.inner.lock().expect("approval store lock");
        let watermark = backend.emergency_watermark()?;
        // ADR 0160 same-second boundary: a new record created in the activation
        // second would be dead on arrival, so the submission itself is
        // refused instead of inserting an unusable pending row.
        if predates_stop(watermark, now) {
            return Err(ApprovalError::EmergencyStop);
        }
        if let Some(existing) = backend
            .list()?
            .into_iter()
            .filter(|approval| approval.scope_hash == scope_hash)
            .max_by_key(|approval| approval_counter(&approval.id))
            && !(can_grant_authority(&existing.status)
                && predates_stop(watermark, existing.created_at))
        {
            return Ok(existing.id);
        }
        let provisional = backend.next_id()?;
        let approval = Approval {
            id: provisional,
            scope_hash,
            scope,
            status: ApprovalStatus::Pending,
            created_at: now,
            expires_at,
            one_time,
        };
        backend.insert(&approval)
    }

    /// Submit a pending approval while reusing an existing pending record with
    /// the exact canonical scope hash, `one_time` and `expires_at` values, and
    /// bounding the number of pending records for the same `(tool, operation)`
    /// pair. Pending records at or past `expires_at` are first transitioned to
    /// `Expired`, so they are neither reused nor counted against the cap. A
    /// repeated matching request returns `(existing_snapshot, false)` instead of
    /// growing the store; once `max_pending` pending records exist for that
    /// tool and operation (globally, across projects), a new scope is refused
    /// with `ApprovalError::LimitReached`. Returns `(approval_snapshot, created)`
    /// taken under the same lock, so callers never need a second lookup.
    /// Pending records that predate the latest emergency stop (ADR 0160) can
    /// never be decided, so they are neither reused nor counted. A submission
    /// in the activation second itself (`now <= watermark`) is refused with
    /// `ApprovalError::EmergencyStop` instead of inserting a dead-on-arrival
    /// pending row that would bypass deduplication and the cap.
    pub fn submit_reusing_pending(
        &self,
        scope: ApprovalScope,
        expires_at: Option<i64>,
        one_time: bool,
        max_pending: usize,
    ) -> Result<(Approval, bool), ApprovalError> {
        let now = self.clock.now_unix_seconds();
        let scope_hash = scope.request_hash();
        let mut backend = self.inner.lock().expect("approval store lock");
        let watermark = backend.emergency_watermark()?;
        // ADR 0160 same-second boundary: a new record created in the
        // activation second would be dead on arrival, so the submission is
        // refused before any state change instead of inserting an unusable
        // pending row that would bypass deduplication and the cap.
        if predates_stop(watermark, now) {
            return Err(ApprovalError::EmergencyStop);
        }
        let mut approvals = backend.list()?;
        for approval in &mut approvals {
            if matches!(approval.status, ApprovalStatus::Pending)
                && approval
                    .expires_at
                    .is_some_and(|expires_at| now >= expires_at)
            {
                approval.status = ApprovalStatus::Expired { at: now };
                backend.update(&ApprovalStatus::Pending, approval)?;
            }
        }
        approvals.retain(|approval| !predates_stop(watermark, approval.created_at));
        if let Some(existing) = approvals
            .iter()
            .filter(|approval| {
                matches!(approval.status, ApprovalStatus::Pending)
                    && approval.scope_hash == scope_hash
                    && approval.one_time == one_time
                    && approval.expires_at == expires_at
            })
            .max_by_key(|approval| approval_counter(&approval.id))
        {
            return Ok((existing.clone(), false));
        }
        let pending = approvals
            .iter()
            .filter(|approval| {
                matches!(approval.status, ApprovalStatus::Pending)
                    && approval.scope.tool == scope.tool
                    && approval.scope.operation == scope.operation
            })
            .count();
        if pending >= max_pending {
            return Err(ApprovalError::LimitReached);
        }
        let provisional = backend.next_id()?;
        let mut approval = Approval {
            id: provisional,
            scope_hash,
            scope,
            status: ApprovalStatus::Pending,
            created_at: now,
            expires_at,
            one_time,
        };
        approval.id = backend.insert(&approval)?;
        Ok((approval, true))
    }

    /// List pending requests for the approval inbox. This is read-only and
    /// grants no authority.
    pub fn list_pending(&self) -> Vec<Approval> {
        self.try_list_pending().unwrap_or_default()
    }

    /// Fallible read-only inbox listing for trusted-host callers: a durable
    /// store failure fails closed instead of looking like an empty inbox.
    pub fn try_list_pending(&self) -> Result<Vec<Approval>, ApprovalError> {
        let mut backend = self.inner.lock().expect("approval store lock");
        Ok(backend
            .list()?
            .into_iter()
            .filter(|approval| matches!(approval.status, ApprovalStatus::Pending))
            .collect())
    }

    /// Record an explicit owner decision bound to the exact scope hash.
    pub fn approve(
        &self,
        id: &str,
        presented_scope: &ApprovalScope,
        decided_by: &str,
        proof: Option<&OwnerProof>,
    ) -> Result<(), ApprovalError> {
        let now = self.clock.now_unix_seconds();
        let mut backend = self.inner.lock().expect("approval store lock");
        let Some(mut approval) = backend.get(id)? else {
            return Err(ApprovalError::NotFound);
        };
        // A decided approval keeps its recorded status; expiry only applies to
        // a pending request.
        if !matches!(approval.status, ApprovalStatus::Pending) {
            return Err(ApprovalError::NotPending);
        }
        if let Some(expires_at) = approval.expires_at
            && now >= expires_at
        {
            approval.status = ApprovalStatus::Expired { at: now };
            backend.update(&ApprovalStatus::Pending, &approval)?;
            return Err(ApprovalError::Expired);
        }
        if approval.scope_hash != presented_scope.request_hash() {
            approval.status = ApprovalStatus::Invalidated {
                at: now,
                reason: "material_change_at_decision".into(),
            };
            backend.update(&ApprovalStatus::Pending, &approval)?;
            return Err(ApprovalError::MaterialChange);
        }
        if predates_stop(backend.emergency_watermark()?, approval.created_at) {
            return Err(ApprovalError::EmergencyStop);
        }
        let needs_high_assurance = matches!(
            approval.scope.risk,
            RiskTier::R3Sensitive | RiskTier::R4Critical
        );
        if needs_high_assurance && proof.is_none() {
            return Err(ApprovalError::OwnerProofRequired);
        }
        approval.status = ApprovalStatus::Approved {
            decided_by: decided_by.to_string(),
            decided_at: now,
            high_assurance: needs_high_assurance,
        };
        backend.update(&ApprovalStatus::Pending, &approval)?;
        Ok(())
    }

    /// Denies a pending approval. A pending approval past its `expires_at`
    /// becomes `Expired` and is refused instead of being denied. A request
    /// from before an emergency stop can still be denied (ADR 0160): denial
    /// grants nothing and clears the inbox.
    pub fn deny(&self, id: &str) -> Result<(), ApprovalError> {
        let now = self.clock.now_unix_seconds();
        let mut backend = self.inner.lock().expect("approval store lock");
        let Some(mut approval) = backend.get(id)? else {
            return Err(ApprovalError::NotFound);
        };
        // A decided approval keeps its recorded status; expiry only applies to
        // a pending request.
        if !matches!(approval.status, ApprovalStatus::Pending) {
            return Err(ApprovalError::NotPending);
        }
        if let Some(expires_at) = approval.expires_at
            && now >= expires_at
        {
            approval.status = ApprovalStatus::Expired { at: now };
            backend.update(&ApprovalStatus::Pending, &approval)?;
            return Err(ApprovalError::Expired);
        }
        approval.status = ApprovalStatus::Denied { decided_at: now };
        backend.update(&ApprovalStatus::Pending, &approval)?;
        Ok(())
    }

    /// Withdraw an approval before it is used. This unconditional form is kept
    /// for the accepted WP02 callers that explicitly invalidate a decided
    /// record; new cleanup paths must use [`Self::withdraw_pending`].
    pub fn withdraw(&self, id: &str) -> Result<(), ApprovalError> {
        let now = self.clock.now_unix_seconds();
        let mut backend = self.inner.lock().expect("approval store lock");
        let Some(mut approval) = backend.get(id)? else {
            return Err(ApprovalError::NotFound);
        };
        let expected = approval.status.clone();
        approval.status = ApprovalStatus::Invalidated {
            at: now,
            reason: "withdrawn_by_owner".into(),
        };
        backend.update(&expected, &approval)?;
        Ok(())
    }

    /// Compare-and-set withdrawal for cleanup paths: only a still-`Pending`
    /// record is invalidated. An approved, denied, consumed, expired or
    /// invalidated record keeps its recorded status and returns
    /// `ApprovalError::NotPending`.
    pub fn withdraw_pending(&self, id: &str) -> Result<(), ApprovalError> {
        let now = self.clock.now_unix_seconds();
        let mut backend = self.inner.lock().expect("approval store lock");
        let Some(mut approval) = backend.get(id)? else {
            return Err(ApprovalError::NotFound);
        };
        if !matches!(approval.status, ApprovalStatus::Pending) {
            return Err(ApprovalError::NotPending);
        }
        approval.status = ApprovalStatus::Invalidated {
            at: now,
            reason: "withdrawn_by_owner".into(),
        };
        backend.update(&ApprovalStatus::Pending, &approval)?;
        Ok(())
    }

    /// Timeout or ambiguous response leaves the action blocked; never assumes
    /// consent.
    pub fn resolve_timeout(&self, id: &str) -> Result<(), ApprovalError> {
        let now = self.clock.now_unix_seconds();
        let mut backend = self.inner.lock().expect("approval store lock");
        let Some(mut approval) = backend.get(id)? else {
            return Err(ApprovalError::NotFound);
        };
        if matches!(approval.status, ApprovalStatus::Pending) {
            approval.status = ApprovalStatus::Denied { decided_at: now };
            backend.update(&ApprovalStatus::Pending, &approval)?;
        }
        Ok(())
    }

    /// Revalidate at execution time. A material change invalidates the
    /// approval; a one-time approval is consumed exactly once. Expiry only
    /// transitions a `Pending` or `Approved` record to `Expired`; a decided,
    /// consumed or already-invalidated record keeps its recorded status.
    pub fn revalidate(
        &self,
        id: &str,
        presented_scope: &ApprovalScope,
    ) -> Result<ApprovalOutcome, ApprovalError> {
        let now = self.clock.now_unix_seconds();
        let mut backend = self.inner.lock().expect("approval store lock");
        let Some(mut approval) = backend.get(id)? else {
            return Err(ApprovalError::NotFound);
        };
        if let Some(expires_at) = approval.expires_at
            && now >= expires_at
            && matches!(
                approval.status,
                ApprovalStatus::Pending | ApprovalStatus::Approved { .. }
            )
        {
            let expected = approval.status.clone();
            approval.status = ApprovalStatus::Expired { at: now };
            backend.update(&expected, &approval)?;
            return Err(ApprovalError::Expired);
        }
        if approval.scope_hash != presented_scope.request_hash() {
            let expected = approval.status.clone();
            approval.status = ApprovalStatus::Invalidated {
                at: now,
                reason: "material_change".into(),
            };
            backend.update(&expected, &approval)?;
            return Err(ApprovalError::MaterialChange);
        }
        // Expiry and material change keep their precedence; a record that can
        // no longer grant authority keeps its own fixed outcome below.
        if can_grant_authority(&approval.status)
            && predates_stop(backend.emergency_watermark()?, approval.created_at)
        {
            return Err(ApprovalError::EmergencyStop);
        }
        match &approval.status {
            ApprovalStatus::Approved { high_assurance, .. } => {
                let high_assurance = *high_assurance;
                if approval.one_time {
                    let expected = approval.status.clone();
                    approval.status = ApprovalStatus::Consumed { at: now };
                    backend.update(&expected, &approval)?;
                }
                Ok(ApprovalOutcome::Approved { high_assurance })
            }
            ApprovalStatus::Consumed { .. } => Err(ApprovalError::AlreadyConsumed),
            ApprovalStatus::Pending => Ok(ApprovalOutcome::AwaitingDecision),
            ApprovalStatus::Denied { .. } | ApprovalStatus::Invalidated { .. } => {
                Err(ApprovalError::NotApproved)
            }
            // A record already transitioned to `expired` keeps its status and
            // reports the fixed expiry error rather than a generic denial.
            ApprovalStatus::Expired { .. } => Err(ApprovalError::Expired),
        }
    }

    /// Read-only: whether the latest record of exactly this scope is a grant
    /// that is still usable (approved, not expired and, per ADR 0160, not
    /// older than the latest emergency stop). Never decides or consumes.
    pub fn is_granted(&self, scope: &ApprovalScope) -> Result<bool, ApprovalError> {
        let now = self.clock.now_unix_seconds();
        let scope_hash = scope.request_hash();
        let mut backend = self.inner.lock().expect("approval store lock");
        let watermark = backend.emergency_watermark()?;
        Ok(backend
            .list()?
            .into_iter()
            .filter(|approval| approval.scope_hash == scope_hash)
            .max_by_key(|approval| approval_counter(&approval.id))
            .is_some_and(|approval| {
                matches!(approval.status, ApprovalStatus::Approved { .. })
                    && approval
                        .expires_at
                        .is_none_or(|expires_at| now < expires_at)
                    && !predates_stop(watermark, approval.created_at)
            }))
    }

    /// Current time of the store's injected clock (read-only).
    pub fn now_unix_seconds(&self) -> i64 {
        self.clock.now_unix_seconds()
    }

    /// Latest emergency-stop activation watermark (ADR 0160): `None` before any
    /// stop and for the in-memory backing; a durable read failure (for example
    /// a missing emergency-stop schema) is an error so callers fail closed.
    pub fn emergency_stop_watermark(&self) -> Result<Option<i64>, ApprovalError> {
        let mut backend = self.inner.lock().expect("approval store lock");
        backend.emergency_watermark()
    }

    /// ADR 0160 rule for callers that read an approval's status directly: a
    /// record created at or before the latest emergency-stop activation is
    /// stale (equality included, as in the orchestrator authority evaluation).
    /// Never stale before any stop or with the in-memory backing; a read
    /// failure is an error.
    pub fn is_stale_against_emergency_stop(&self, created_at: i64) -> Result<bool, ApprovalError> {
        let watermark = self.emergency_stop_watermark()?;
        Ok(created_at_is_stale(watermark, created_at))
    }

    pub fn get(&self, id: &str) -> Option<Approval> {
        self.try_get(id).ok().flatten()
    }

    /// Fallible single-record lookup for trusted-host callers: a durable
    /// store failure fails closed instead of looking like a missing approval.
    pub fn try_get(&self, id: &str) -> Result<Option<Approval>, ApprovalError> {
        let mut backend = self.inner.lock().expect("approval store lock");
        backend.get(id)
    }
}

/// Monotonic creation sequence of a store-generated approval id.
fn approval_counter(id: &str) -> u64 {
    id.strip_prefix("approval-")
        .and_then(|suffix| suffix.parse().ok())
        .unwrap_or(0)
}

/// Reject attempts to turn model/tool text into an owner principal.
pub fn reject_model_authority(actor: &str) -> Result<OwnerPrincipal, ApprovalError> {
    if actor == "owner" {
        Ok(OwnerPrincipal::owner())
    } else {
        Err(ApprovalError::ModelAuthorityDenied)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use impkeeper_core::clock::FixedClock;
    use impkeeper_storage::Database;
    use serde_json::json;
    use std::sync::Arc;

    fn migrate_database(path: &std::path::Path, clock: &FixedClock) {
        let mut db = Database::open(path).expect("open storage");
        db.migrate(clock).expect("migrate storage");
    }

    fn scope(risk: RiskTier) -> ApprovalScope {
        ApprovalScope {
            project_id: "project-a".into(),
            task_id: "task-1".into(),
            tool: "http".into(),
            operation: "publish".into(),
            target: "api.allowed.test:443".into(),
            parameters: json!({"method": "POST", "path": "/v1/post"}),
            credential_scope: vec!["provider-key".into()],
            risk,
        }
    }

    fn owner_proof(now: i64) -> OwnerProof {
        let principal = OwnerPrincipal::owner();
        OwnerProof::from_authenticated_session(&principal, "session-owner", now)
    }

    struct SharedClock(Arc<FixedClock>);

    impl Clock for SharedClock {
        fn now_unix_seconds(&self) -> i64 {
            self.0.now_unix_seconds()
        }
    }

    #[test]
    fn opening_the_inbox_creates_no_grant_and_pending_is_not_consent() {
        let store = ApprovalStore::new(Box::new(FixedClock::new(1000)));
        let id = store
            .submit(scope(RiskTier::R3Sensitive), None, true)
            .unwrap();
        let pending = store.list_pending();
        assert_eq!(pending.len(), 1);
        assert_eq!(store.get(&id).unwrap().status, ApprovalStatus::Pending);
        assert_eq!(
            store.revalidate(&id, &scope(RiskTier::R3Sensitive)),
            Ok(ApprovalOutcome::AwaitingDecision)
        );
    }

    #[test]
    fn r3_and_r4_require_an_owner_proof_of_any_age() {
        let clock = Arc::new(FixedClock::new(1000));
        let store = ApprovalStore::new(Box::new(SharedClock(clock.clone())));
        let id = store
            .submit(scope(RiskTier::R4Critical), None, true)
            .unwrap();
        assert_eq!(
            store.approve(&id, &scope(RiskTier::R4Critical), "owner", None),
            Err(ApprovalError::OwnerProofRequired)
        );
        clock.set(5000);
        store
            .approve(
                &id,
                &scope(RiskTier::R4Critical),
                "owner",
                Some(&owner_proof(1000)),
            )
            .unwrap();
        assert!(matches!(
            store.revalidate(&id, &scope(RiskTier::R4Critical)),
            Ok(ApprovalOutcome::Approved {
                high_assurance: true
            })
        ));
    }

    #[test]
    fn material_change_invalidates_and_blocks() {
        let store = ApprovalStore::new(Box::new(FixedClock::new(1000)));
        let original = scope(RiskTier::R2Modify);
        let id = store.submit(original.clone(), None, true).unwrap();
        let fresh = owner_proof(1000);
        store
            .approve(&id, &original, "owner", Some(&fresh))
            .unwrap();

        let mut mutated = original.clone();
        mutated.parameters = json!({"method": "POST", "path": "/v1/delete-all"});
        assert_eq!(
            store.revalidate(&id, &mutated),
            Err(ApprovalError::MaterialChange)
        );
        assert!(matches!(
            store.get(&id).unwrap().status,
            ApprovalStatus::Invalidated { .. }
        ));
        // Even the original scope is now denied.
        assert_eq!(
            store.revalidate(&id, &original),
            Err(ApprovalError::NotApproved)
        );
    }

    #[test]
    fn timeout_and_ambiguous_response_leave_action_blocked() {
        let store = ApprovalStore::new(Box::new(FixedClock::new(1000)));
        let s = scope(RiskTier::R2Modify);
        let id = store.submit(s.clone(), None, false).unwrap();
        store.resolve_timeout(&id).unwrap();
        assert!(matches!(
            store.get(&id).unwrap().status,
            ApprovalStatus::Denied { .. }
        ));
        assert_eq!(store.revalidate(&id, &s), Err(ApprovalError::NotApproved));
    }

    #[test]
    fn expiry_by_injected_clock_blocks_use() {
        let clock = Arc::new(FixedClock::new(1000));
        let store = ApprovalStore::new(Box::new(SharedClock(clock.clone())));
        let s = scope(RiskTier::R2Modify);
        let id = store.submit(s.clone(), Some(2000), false).unwrap();
        let fresh = owner_proof(1000);
        store.approve(&id, &s, "owner", Some(&fresh)).unwrap();
        clock.set(2001);
        assert_eq!(store.revalidate(&id, &s), Err(ApprovalError::Expired));
    }

    #[test]
    fn one_time_approval_is_consumed_exactly_once_under_race() {
        let clock = Arc::new(FixedClock::new(1000));
        let store = Arc::new(ApprovalStore::new(Box::new(SharedClock(clock))));
        let s = scope(RiskTier::R2Modify);
        let id = store.submit(s.clone(), None, true).unwrap();
        let fresh = owner_proof(1000);
        store.approve(&id, &s, "owner", Some(&fresh)).unwrap();

        let mut handles = Vec::new();
        for _ in 0..2 {
            let store = Arc::clone(&store);
            let id = id.clone();
            let s = s.clone();
            handles.push(std::thread::spawn(move || store.revalidate(&id, &s)));
        }
        let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        let ok = results
            .iter()
            .filter(|r| matches!(r, Ok(ApprovalOutcome::Approved { .. })))
            .count();
        assert_eq!(ok, 1, "exactly one request may consume a one-time approval");
        let consumed = results
            .iter()
            .filter(|r| matches!(r, Err(ApprovalError::AlreadyConsumed)))
            .count();
        assert_eq!(consumed, 1);
    }

    #[test]
    fn deny_past_expiry_marks_expired_without_denying() {
        let clock = Arc::new(FixedClock::new(1000));
        let store = ApprovalStore::new(Box::new(SharedClock(clock.clone())));
        let s = scope(RiskTier::R2Modify);
        let id = store.submit(s, Some(2000), false).unwrap();
        clock.set(2001);
        assert_eq!(store.deny(&id), Err(ApprovalError::Expired));
        assert!(matches!(
            store.get(&id).unwrap().status,
            ApprovalStatus::Expired { at: 2001 }
        ));
    }

    #[test]
    fn decided_approval_past_expiry_keeps_its_status() {
        let clock = Arc::new(FixedClock::new(1000));
        let store = ApprovalStore::new(Box::new(SharedClock(clock.clone())));
        let s = scope(RiskTier::R2Modify);
        let approved = store.submit(s.clone(), Some(2000), false).unwrap();
        let fresh = owner_proof(1000);
        store.approve(&approved, &s, "owner", Some(&fresh)).unwrap();
        let denied = store.submit(s.clone(), Some(2000), false).unwrap();
        store.deny(&denied).unwrap();
        clock.set(2001);
        // A decided approval keeps its recorded status and refuses further
        // decisions with `NotPending` instead of being overwritten as Expired.
        assert_eq!(store.deny(&approved), Err(ApprovalError::NotPending));
        assert_eq!(
            store.approve(&approved, &s, "owner", Some(&fresh)),
            Err(ApprovalError::NotPending)
        );
        assert_eq!(store.deny(&denied), Err(ApprovalError::NotPending));
        assert_eq!(
            store.approve(&denied, &s, "owner", Some(&fresh)),
            Err(ApprovalError::NotPending)
        );
        assert!(matches!(
            store.get(&approved).unwrap().status,
            ApprovalStatus::Approved { .. }
        ));
        assert!(matches!(
            store.get(&denied).unwrap().status,
            ApprovalStatus::Denied { .. }
        ));
    }

    #[test]
    fn resolve_or_submit_reuses_the_exact_scope_record_across_statuses() {
        let store = ApprovalStore::new(Box::new(FixedClock::new(1000)));
        let original = scope(RiskTier::R2Modify);
        let first = store
            .resolve_or_submit(original.clone(), None, true)
            .unwrap();
        // An identical scope reuses the pending request instead of adding one.
        assert_eq!(
            store
                .resolve_or_submit(original.clone(), None, true)
                .unwrap(),
            first
        );
        assert_eq!(store.list_pending().len(), 1);
        let fresh = owner_proof(1000);
        store
            .approve(&first, &original, "owner", Some(&fresh))
            .unwrap();
        // An approved record is still the same record, never re-submitted.
        assert_eq!(
            store
                .resolve_or_submit(original.clone(), None, true)
                .unwrap(),
            first
        );
        assert_eq!(store.list_pending().len(), 0);
        // A material scope change gets a separate record.
        let mut changed = original.clone();
        changed.target = "api.other.test:443".into();
        let second = store
            .resolve_or_submit(changed.clone(), None, true)
            .unwrap();
        assert_ne!(second, first);
        assert_eq!(store.list_pending().len(), 1);
        // A denied record is returned as-is, never replaced by a new request.
        store.deny(&second).unwrap();
        assert_eq!(
            store.resolve_or_submit(changed, None, true).unwrap(),
            second
        );
        assert_eq!(store.list_pending().len(), 0);
        // `submit` keeps creating independent pending requests.
        let one = store.submit(original.clone(), None, true).unwrap();
        let two = store.submit(original, None, true).unwrap();
        assert_ne!(one, two);
        assert_eq!(store.list_pending().len(), 2);
    }

    #[test]
    fn resolve_or_submit_picks_the_latest_record_for_a_scope() {
        let store = ApprovalStore::new(Box::new(FixedClock::new(1000)));
        let s = scope(RiskTier::R2Modify);
        let older = store.submit(s.clone(), None, true).unwrap();
        let newer = store.submit(s.clone(), Some(5000), true).unwrap();
        // The newest record for the exact scope wins even when the older one
        // was decided or expired.
        store.deny(&older).unwrap();
        assert_eq!(
            store.resolve_or_submit(s.clone(), None, true).unwrap(),
            newer
        );
        assert_eq!(store.get(&newer).unwrap().expires_at, Some(5000));
        let mut fresh_scope = scope(RiskTier::R2Modify);
        fresh_scope.task_id = "task-2".into();
        let created = store
            .resolve_or_submit(fresh_scope.clone(), Some(6000), false)
            .unwrap();
        let record = store.get(&created).unwrap();
        assert_eq!(record.expires_at, Some(6000));
        assert!(!record.one_time);
        assert_eq!(record.scope, fresh_scope);
        // Numeric comparison keeps the latest record after six digits.
        assert!(approval_counter("approval-1000000") > approval_counter("approval-999999"));
    }

    #[test]
    fn resolve_or_submit_reuses_consumed_invalidated_and_expired_records() {
        let clock = Arc::new(FixedClock::new(1000));
        let store = ApprovalStore::new(Box::new(SharedClock(clock.clone())));
        let fresh = owner_proof(1000);

        let original = scope(RiskTier::R2Modify);
        let consumed = store
            .resolve_or_submit(original.clone(), None, true)
            .unwrap();
        store
            .approve(&consumed, &original, "owner", Some(&fresh))
            .unwrap();
        assert!(matches!(
            store.revalidate(&consumed, &original),
            Ok(ApprovalOutcome::Approved { .. })
        ));
        assert_eq!(
            store.resolve_or_submit(original, None, true).unwrap(),
            consumed
        );
        assert!(store.list_pending().is_empty());

        let mut second = scope(RiskTier::R2Modify);
        second.task_id = "task-2".into();
        let withdrawn = store.resolve_or_submit(second.clone(), None, true).unwrap();
        store.withdraw(&withdrawn).unwrap();
        assert_eq!(
            store.resolve_or_submit(second, None, true).unwrap(),
            withdrawn
        );

        let mut third = scope(RiskTier::R2Modify);
        third.task_id = "task-3".into();
        let expired = store
            .resolve_or_submit(third.clone(), Some(2000), true)
            .unwrap();
        clock.set(2001);
        assert_eq!(
            store.approve(&expired, &third, "owner", Some(&fresh)),
            Err(ApprovalError::Expired)
        );
        assert_eq!(store.resolve_or_submit(third, None, true).unwrap(), expired);
        assert!(store.list_pending().is_empty());
    }

    #[test]
    fn submit_reusing_pending_deduplicates_and_bounds_pending_records() {
        let store = ApprovalStore::new(Box::new(FixedClock::new(1000)));
        let original = scope(RiskTier::R2Modify);
        let (first, created) = store
            .submit_reusing_pending(original.clone(), None, true, 2)
            .unwrap();
        assert!(created);
        let (reused, created) = store
            .submit_reusing_pending(original.clone(), None, true, 2)
            .unwrap();
        assert_eq!(reused.id, first.id);
        assert!(!created);
        assert_eq!(store.list_pending().len(), 1);
        let mut second = original.clone();
        second.task_id = "task-2".into();
        let (second_approval, created) =
            store.submit_reusing_pending(second, None, true, 2).unwrap();
        assert!(created);
        assert_ne!(second_approval.id, first.id);
        // A third distinct pending scope hits the cap for this tool/operation.
        let mut third = original.clone();
        third.task_id = "task-3".into();
        assert!(matches!(
            store.submit_reusing_pending(third.clone(), None, true, 2),
            Err(ApprovalError::LimitReached)
        ));
        assert_eq!(store.list_pending().len(), 2);
        // An existing matching pending scope is still reused at the cap.
        let (again, created) = store
            .submit_reusing_pending(original, None, true, 2)
            .unwrap();
        assert_eq!(again.id, first.id);
        assert!(!created);
        // A different tool/operation pair has its own pending budget.
        let mut other = third;
        other.tool = "other_tool".into();
        assert!(store.submit_reusing_pending(other, None, true, 1).is_ok());
    }

    #[test]
    fn submit_reusing_pending_requires_matching_metadata_and_expires_stale_pending() {
        let clock = Arc::new(FixedClock::new(1000));
        let store = ApprovalStore::new(Box::new(SharedClock(clock.clone())));
        let original = scope(RiskTier::R2Modify);
        // A pending record with the same scope hash but different `one_time` is
        // not reused for a one-time request.
        let not_one_time = store.submit(original.clone(), None, false).unwrap();
        let (created_one_time, created) = store
            .submit_reusing_pending(original.clone(), None, true, 4)
            .unwrap();
        assert!(created);
        assert_ne!(created_one_time.id, not_one_time);
        assert!(!store.get(&not_one_time).unwrap().one_time);
        assert!(store.get(&created_one_time.id).unwrap().one_time);

        // Different `expires_at` also prevents reuse.
        let mut expiring = original.clone();
        expiring.task_id = "task-expiring".into();
        let short = store.submit(expiring.clone(), Some(2000), true).unwrap();
        let (long_lived, created) = store
            .submit_reusing_pending(expiring.clone(), Some(5000), true, 4)
            .unwrap();
        assert!(created);
        assert_ne!(long_lived.id, short);

        // A pending record at or past expiry transitions to `Expired` and is
        // neither reused nor counted against the cap.
        let mut stale = original.clone();
        stale.tool = "stale_tool".into();
        let stale_id = store
            .submit_reusing_pending(stale.clone(), Some(1500), true, 2)
            .unwrap()
            .0
            .id;
        clock.set(1500);
        let (fresh_approval, created) = store
            .submit_reusing_pending(stale.clone(), Some(1500), true, 2)
            .unwrap();
        assert!(created);
        assert_ne!(fresh_approval.id, stale_id);
        assert!(matches!(
            store.get(&stale_id).unwrap().status,
            ApprovalStatus::Expired { at: 1500 }
        ));
        assert_eq!(
            store.list_pending().len(),
            5,
            "five non-expired pending records remain"
        );
    }

    #[test]
    fn withdraw_pending_only_invalidates_a_pending_record() {
        let store = ApprovalStore::new(Box::new(FixedClock::new(1000)));
        let s = scope(RiskTier::R2Modify);
        let fresh = owner_proof(1000);

        // Pending -> Invalidated.
        let pending = store.submit(s.clone(), None, true).unwrap();
        store.withdraw_pending(&pending).unwrap();
        assert!(matches!(
            store.get(&pending).unwrap().status,
            ApprovalStatus::Invalidated { .. }
        ));

        // Approved keeps its status and refuses withdrawal.
        let approved = store.submit(s.clone(), None, true).unwrap();
        store.approve(&approved, &s, "owner", Some(&fresh)).unwrap();
        assert_eq!(
            store.withdraw_pending(&approved),
            Err(ApprovalError::NotPending)
        );
        assert!(matches!(
            store.get(&approved).unwrap().status,
            ApprovalStatus::Approved { .. }
        ));

        // Denied keeps its status.
        let denied = store.submit(s.clone(), None, true).unwrap();
        store.deny(&denied).unwrap();
        assert_eq!(
            store.withdraw_pending(&denied),
            Err(ApprovalError::NotPending)
        );
        assert!(matches!(
            store.get(&denied).unwrap().status,
            ApprovalStatus::Denied { .. }
        ));

        // Consumed keeps its status.
        let consumed = store.submit(s.clone(), None, true).unwrap();
        store.approve(&consumed, &s, "owner", Some(&fresh)).unwrap();
        assert!(matches!(
            store.revalidate(&consumed, &s),
            Ok(ApprovalOutcome::Approved { .. })
        ));
        assert_eq!(
            store.withdraw_pending(&consumed),
            Err(ApprovalError::NotPending)
        );
        assert!(matches!(
            store.get(&consumed).unwrap().status,
            ApprovalStatus::Consumed { .. }
        ));

        // Expired keeps its status.
        let expired = store.submit(s.clone(), Some(500), true).unwrap();
        assert_eq!(store.deny(&expired), Err(ApprovalError::Expired));
        assert!(matches!(
            store.get(&expired).unwrap().status,
            ApprovalStatus::Expired { .. }
        ));
        assert_eq!(
            store.withdraw_pending(&expired),
            Err(ApprovalError::NotPending)
        );
        assert!(matches!(
            store.get(&expired).unwrap().status,
            ApprovalStatus::Expired { .. }
        ));
        assert_eq!(
            store.withdraw_pending("approval-missing"),
            Err(ApprovalError::NotFound)
        );
    }

    #[test]
    fn withdrawn_or_decided_records_past_expiry_keep_their_status() {
        let clock = Arc::new(FixedClock::new(1000));
        let store = ApprovalStore::new(Box::new(SharedClock(clock.clone())));
        let s = scope(RiskTier::R2Modify);
        let fresh = owner_proof(1000);

        let denied = store.submit(s.clone(), Some(2000), false).unwrap();
        store.deny(&denied).unwrap();
        let invalidated = store.submit(s.clone(), Some(2000), false).unwrap();
        store.withdraw_pending(&invalidated).unwrap();
        let consumed = store.submit(s.clone(), Some(2000), true).unwrap();
        store.approve(&consumed, &s, "owner", Some(&fresh)).unwrap();
        let expiring = store.submit(s.clone(), Some(2000), false).unwrap();
        store.approve(&expiring, &s, "owner", Some(&fresh)).unwrap();
        assert!(matches!(
            store.revalidate(&consumed, &s),
            Ok(ApprovalOutcome::Approved { .. })
        ));
        clock.set(2001);
        // Denied/invalidated/consumed stay decided even past expiry.
        assert_eq!(
            store.revalidate(&denied, &s),
            Err(ApprovalError::NotApproved)
        );
        assert_eq!(
            store.revalidate(&invalidated, &s),
            Err(ApprovalError::NotApproved)
        );
        assert_eq!(
            store.revalidate(&consumed, &s),
            Err(ApprovalError::AlreadyConsumed)
        );
        // An approved record past expiry transitions to `expired`; a second
        // revalidation keeps the fixed expiry error and the recorded status.
        assert_eq!(store.revalidate(&expiring, &s), Err(ApprovalError::Expired));
        assert!(matches!(
            store.get(&expiring).unwrap().status,
            ApprovalStatus::Expired { at: 2001 }
        ));
        assert_eq!(store.revalidate(&expiring, &s), Err(ApprovalError::Expired));
        assert!(matches!(
            store.get(&expiring).unwrap().status,
            ApprovalStatus::Expired { at: 2001 }
        ));
        assert!(matches!(
            store.get(&denied).unwrap().status,
            ApprovalStatus::Denied { .. }
        ));
        assert!(matches!(
            store.get(&invalidated).unwrap().status,
            ApprovalStatus::Invalidated { .. }
        ));
        assert!(matches!(
            store.get(&consumed).unwrap().status,
            ApprovalStatus::Consumed { .. }
        ));
    }

    #[test]
    fn model_or_tool_cannot_fabricate_owner_principal() {
        assert_eq!(
            reject_model_authority("assistant-model"),
            Err(ApprovalError::ModelAuthorityDenied)
        );
        assert!(reject_model_authority("owner").is_ok());
    }

    #[test]
    fn durable_store_survives_reopen_and_consumes_once() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("durable-approvals.sqlite");
        let clock = Arc::new(FixedClock::new(1000));
        migrate_database(&path, &FixedClock::new(1000));
        let store = ApprovalStore::open_durable(
            &path,
            Box::new(SharedClock(clock.clone())),
            Redactor::empty(),
        )
        .expect("open durable store");
        assert!(store.is_durable());
        let s = scope(RiskTier::R2Modify);
        let id = store.submit(s.clone(), None, true).expect("submit");
        assert_eq!(id, "approval-000001");
        assert_eq!(store.try_list_pending().expect("pending").len(), 1);
        drop(store);

        // Reopen over the same SQLite file: the pending request and exact
        // scope binding survive a full restart.
        let store = ApprovalStore::open_durable(
            &path,
            Box::new(SharedClock(clock.clone())),
            Redactor::empty(),
        )
        .expect("reopen durable store");
        let loaded = store.try_get(&id).expect("get").expect("pending record");
        assert_eq!(loaded.status, ApprovalStatus::Pending);
        assert_eq!(loaded.scope, s);
        assert_eq!(loaded.scope_hash, s.request_hash());
        assert_eq!(
            store.revalidate(&id, &s),
            Ok(ApprovalOutcome::AwaitingDecision)
        );
        let fresh = owner_proof(1000);
        store
            .approve(&id, &s, "owner", Some(&fresh))
            .expect("approve exact hash");
        drop(store);

        let store = ApprovalStore::open_durable(
            &path,
            Box::new(SharedClock(clock.clone())),
            Redactor::empty(),
        )
        .expect("reopen approved");
        assert!(matches!(
            store.try_get(&id).expect("get").expect("approved").status,
            ApprovalStatus::Approved {
                decided_by: ref actor,
                decided_at: 1000,
                high_assurance: false,
            } if actor == "owner"
        ));
        assert_eq!(
            store.revalidate(&id, &s),
            Ok(ApprovalOutcome::Approved {
                high_assurance: false
            })
        );
        assert!(matches!(
            store.try_get(&id).expect("get").expect("consumed").status,
            ApprovalStatus::Consumed { at: 1000 }
        ));
        assert_eq!(
            store.revalidate(&id, &s),
            Err(ApprovalError::AlreadyConsumed)
        );
        // A later invocation for the exact scope reuses the recorded decision
        // and never creates a duplicate pending request.
        assert_eq!(store.resolve_or_submit(s.clone(), None, true).unwrap(), id);
        assert!(store.try_list_pending().expect("pending").is_empty());
        // The next generated id continues after the persisted creation sequence.
        let mut other = s.clone();
        other.task_id = "task-2".into();
        let second = store.submit(other, None, true).expect("second submit");
        assert_eq!(second, "approval-000002");
    }

    #[test]
    fn durable_store_matches_pending_reuse_expiry_and_denial_semantics() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("durable-semantics.sqlite");
        let clock = Arc::new(FixedClock::new(1000));
        migrate_database(&path, &FixedClock::new(1000));
        let store = ApprovalStore::open_durable(
            &path,
            Box::new(SharedClock(clock.clone())),
            Redactor::empty(),
        )
        .expect("open durable store");
        let original = scope(RiskTier::R2Modify);
        let (first, created) = store
            .submit_reusing_pending(original.clone(), Some(2000), true, 2)
            .expect("first pending");
        assert!(created);
        let (reused, created) = store
            .submit_reusing_pending(original.clone(), Some(2000), true, 2)
            .expect("reused pending");
        assert_eq!(reused.id, first.id);
        assert!(!created);
        let mut other = original.clone();
        other.task_id = "task-2".into();
        assert!(
            store
                .submit_reusing_pending(other, Some(1500), true, 2)
                .is_ok()
        );
        assert_eq!(store.try_list_pending().expect("pending").len(), 2);

        // A pending record at expiry becomes Expired and is excluded from reuse
        // and the pending cap after reopening.
        clock.set(2000);
        let (fresh, created) = store
            .submit_reusing_pending(original.clone(), Some(3000), true, 1)
            .expect("expired record does not consume the cap");
        assert!(created);
        assert_ne!(fresh.id, first.id);
        assert!(matches!(
            store
                .try_get(&first.id)
                .expect("get")
                .expect("expired")
                .status,
            ApprovalStatus::Expired { at: 2000 }
        ));

        // Denial keeps its fixed label and status across reopen.
        store.deny(&fresh.id).expect("deny");
        assert_eq!(
            store.revalidate(&fresh.id, &original),
            Err(ApprovalError::NotApproved)
        );
        assert!(matches!(
            store
                .try_get(&fresh.id)
                .expect("get")
                .expect("denied")
                .status,
            ApprovalStatus::Denied { .. }
        ));
        drop(store);
        let store = ApprovalStore::open_durable(
            &path,
            Box::new(SharedClock(clock.clone())),
            Redactor::empty(),
        )
        .expect("reopen");
        assert_eq!(
            store.revalidate(&first.id, &original),
            Err(ApprovalError::Expired)
        );
        assert!(matches!(
            store
                .try_get(&fresh.id)
                .expect("get")
                .expect("denied")
                .status,
            ApprovalStatus::Denied { .. }
        ));
        assert_eq!(
            store
                .resolve_or_submit(original.clone(), None, true)
                .unwrap(),
            fresh.id
        );

        // Material-change invalidation is persisted and keeps its status.
        let mut third = original.clone();
        third.task_id = "task-3".into();
        let (pending, _) = store
            .submit_reusing_pending(third.clone(), None, true, 4)
            .expect("third pending");
        let mut mutated = third;
        mutated.parameters = json!({"method": "POST", "path": "/v1/delete-all"});
        assert_eq!(
            store.revalidate(&pending.id, &mutated),
            Err(ApprovalError::MaterialChange)
        );
        drop(store);
        let store = ApprovalStore::open_durable(
            &path,
            Box::new(SharedClock(clock.clone())),
            Redactor::empty(),
        )
        .expect("reopen invalidated");
        assert!(matches!(
            store
                .try_get(&pending.id)
                .expect("get")
                .expect("invalidated")
                .status,
            ApprovalStatus::Invalidated { reason, .. } if reason == "material_change"
        ));
    }

    #[test]
    fn durable_store_fails_closed_on_redaction_schema_and_attach() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("durable-redaction.sqlite");
        let clock = FixedClock::new(1000);
        // A missing path fails closed without creating an empty database file.
        let missing = dir.path().join("missing.sqlite");
        assert!(matches!(
            ApprovalStore::open_durable(
                &missing,
                Box::new(FixedClock::new(1000)),
                Redactor::empty()
            ),
            Err(ApprovalError::StoreUnavailable)
        ));
        assert!(
            !missing.exists(),
            "opening a missing path must not create an empty database file"
        );
        // An existing but unmigrated database fails closed with the schema
        // error label.
        let unmigrated = dir.path().join("unmigrated.sqlite");
        drop(Database::open(&unmigrated).expect("create unmigrated database"));
        assert!(matches!(
            ApprovalStore::open_durable(
                &unmigrated,
                Box::new(FixedClock::new(1000)),
                Redactor::empty()
            ),
            Err(ApprovalError::SchemaMismatch)
        ));
        migrate_database(&path, &clock);
        let canary = "APPROVAL_STORE_CANARY_3d8e71";
        let redactor = Redactor::new([canary]).expect("redactor");
        let store = ApprovalStore::open_durable(
            &path,
            Box::new(SharedClock(Arc::new(FixedClock::new(1000)))),
            redactor.clone(),
        )
        .expect("durable store");
        let mut secret_scope = scope(RiskTier::R2Modify);
        secret_scope.parameters = json!({"note": format!("token={canary}")});
        assert_eq!(
            store.submit(secret_scope, None, true),
            Err(ApprovalError::RedactionFailed)
        );
        assert!(store.try_list_pending().expect("pending").is_empty());
        drop(store);
        for suffix in ["", "-wal", "-shm"] {
            let candidate = format!("{}{}", path.display(), suffix);
            if let Ok(bytes) = std::fs::read(&candidate) {
                assert!(
                    !bytes
                        .windows(canary.len())
                        .any(|window| window == canary.as_bytes()),
                    "canary found in durable store file {candidate}"
                );
            }
        }

        // attach_durable refuses a non-empty or already durable store and
        // upgrades an empty in-memory store in place.
        let memory = ApprovalStore::new(Box::new(FixedClock::new(1000)));
        let s = scope(RiskTier::R2Modify);
        memory.submit(s.clone(), None, true).expect("memory submit");
        assert_eq!(
            memory.attach_durable(&path, Redactor::empty()),
            Err(ApprovalError::StoreUnavailable)
        );
        assert!(!memory.is_durable());
        let empty = ApprovalStore::new(Box::new(SharedClock(Arc::new(FixedClock::new(1000)))));
        empty
            .attach_durable(&path, Redactor::empty())
            .expect("attach empty store");
        assert!(empty.is_durable());
        let id = empty.submit(s.clone(), None, true).expect("durable submit");
        drop(empty);
        let reopened = ApprovalStore::open_durable(
            &path,
            Box::new(SharedClock(Arc::new(FixedClock::new(1000)))),
            Redactor::empty(),
        )
        .expect("reopen");
        assert_eq!(reopened.try_get(&id).expect("get").unwrap().scope, s);
        assert_eq!(
            reopened.attach_durable(&path, Redactor::empty()),
            Err(ApprovalError::StoreUnavailable)
        );
    }

    #[test]
    fn durable_store_cross_connection_consumption_is_atomic_and_stale_decision_fails_closed() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("durable-cross-connection.sqlite");
        let clock = Arc::new(FixedClock::new(1000));
        migrate_database(&path, &FixedClock::new(1000));
        let fresh = owner_proof(1000);
        let base_scope = scope(RiskTier::R2Modify);
        for round in 0..3 {
            // Two durable stores open their own SQLite connections to the same
            // database file, as two service connections or processes would.
            let first = Arc::new(
                ApprovalStore::open_durable(
                    &path,
                    Box::new(SharedClock(clock.clone())),
                    Redactor::empty(),
                )
                .expect("first durable store"),
            );
            let second = Arc::new(
                ApprovalStore::open_durable(
                    &path,
                    Box::new(SharedClock(clock.clone())),
                    Redactor::empty(),
                )
                .expect("second durable store"),
            );
            let mut round_scope = base_scope.clone();
            round_scope.task_id = format!("task-cross-{round}");
            let id = first
                .submit(round_scope.clone(), None, true)
                .expect("submit");
            // The first connection records the owner decision; a stale
            // decision attempt from the second connection fails closed and
            // leaves the recorded decision unchanged.
            first
                .approve(&id, &round_scope, "owner", Some(&fresh))
                .expect("first decision wins");
            assert_eq!(
                second.approve(&id, &round_scope, "owner", Some(&fresh)),
                Err(ApprovalError::NotPending)
            );
            assert!(matches!(
                second.try_get(&id).expect("get").expect("record").status,
                ApprovalStatus::Approved { .. }
            ));

            // Both connections race to consume the one-time approval over
            // separate SQLite connections: exactly one consumption succeeds
            // and the losing stale transition reports `AlreadyConsumed`.
            let barrier = Arc::new(std::sync::Barrier::new(2));
            let mut handles = Vec::new();
            for store in [Arc::clone(&first), Arc::clone(&second)] {
                let barrier = Arc::clone(&barrier);
                let id = id.clone();
                let scope = round_scope.clone();
                handles.push(std::thread::spawn(move || {
                    barrier.wait();
                    store.revalidate(&id, &scope)
                }));
            }
            let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
            let approved = results
                .iter()
                .filter(|result| matches!(result, Ok(ApprovalOutcome::Approved { .. })))
                .count();
            assert_eq!(approved, 1, "round {round}: {results:?}");
            let consumed = results
                .iter()
                .filter(|result| matches!(result, Err(ApprovalError::AlreadyConsumed)))
                .count();
            assert_eq!(consumed, 1, "round {round}: {results:?}");
            assert!(matches!(
                second.try_get(&id).expect("get").expect("record").status,
                ApprovalStatus::Consumed { .. }
            ));
        }
    }

    #[test]
    fn durable_backend_stale_cas_maps_to_the_current_state_label() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("stale-cas.sqlite");
        migrate_database(&path, &FixedClock::new(1000));
        let fresh = owner_proof(1000);
        let s = scope(RiskTier::R2Modify);
        let first = ApprovalStore::open_durable(
            &path,
            Box::new(SharedClock(Arc::new(FixedClock::new(1000)))),
            Redactor::empty(),
        )
        .expect("first durable store");
        let second = ApprovalStore::open_durable(
            &path,
            Box::new(SharedClock(Arc::new(FixedClock::new(1000)))),
            Redactor::empty(),
        )
        .expect("second durable store");
        let id = first.submit(s.clone(), None, true).expect("submit");
        first
            .approve(&id, &s, "owner", Some(&fresh))
            .expect("first decision");
        // Force the compare-and-set conflict branch deterministically: the
        // backend still expects `pending` while the persisted row is approved.
        let mut stale = first.try_get(&id).expect("get").expect("record");
        stale.status = ApprovalStatus::Pending;
        let result = {
            let mut backend = first.inner.lock().expect("approval store lock");
            backend.update(&ApprovalStatus::Pending, &stale)
        };
        assert_eq!(result, Err(ApprovalError::NotPending));
        assert!(matches!(
            second.try_get(&id).expect("get").expect("record").status,
            ApprovalStatus::Approved { .. }
        ));
    }

    /// ADR 0160 watermark gate: a pre-stop pending approval is refused at
    /// approve and revalidate time with the fixed `emergency_stop_authority`
    /// label and no state change (deny stays allowed, it grants nothing), a
    /// later stop advances the watermark, and an approval created after the
    /// watermark keeps working; durable across a restart.
    #[test]
    fn durable_store_gates_pre_stop_approvals_by_the_emergency_watermark() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("watermark-gate.sqlite");
        let clock = Arc::new(FixedClock::new(1000));
        migrate_database(&path, &FixedClock::new(1000));
        let open = |clock: Arc<FixedClock>| {
            ApprovalStore::open_durable(&path, Box::new(SharedClock(clock)), Redactor::empty())
                .expect("open durable store")
        };
        let store = open(clock.clone());
        let s = scope(RiskTier::R2Modify);
        let pre_stop = store
            .submit(s.clone(), None, true)
            .expect("pre-stop submit");

        // No stop yet: no watermark, no gate.
        assert_eq!(
            store.is_stale_against_emergency_stop(1000),
            Ok(false),
            "no watermark before any stop"
        );

        // Activate the stop at 2000: the watermark is 2000.
        {
            let mut db = Database::open(&path).expect("open db");
            db.migrate(&FixedClock::new(1000)).expect("migrate");
            db.activate_emergency_stop("owner", &FixedClock::new(2000))
                .expect("activate stop");
        }
        assert_eq!(
            store.is_stale_against_emergency_stop(2000),
            Ok(true),
            "boundary equality is stale"
        );
        assert_eq!(
            store.is_stale_against_emergency_stop(2001),
            Ok(false),
            "created after the watermark is not stale"
        );
        // The pre-stop pending approval cannot be approved; the fixed label
        // and no state change.
        let fresh = owner_proof(2000);
        assert_eq!(
            store.approve(&pre_stop, &s, "owner", Some(&fresh)),
            Err(ApprovalError::EmergencyStop)
        );
        assert_eq!(
            ApprovalError::EmergencyStop.label(),
            "emergency_stop_authority"
        );
        assert!(matches!(
            store
                .try_get(&pre_stop)
                .expect("get")
                .expect("record")
                .status,
            ApprovalStatus::Pending
        ));
        // Consumption (revalidate) of the stale pending record is refused too.
        assert_eq!(
            store.revalidate(&pre_stop, &s),
            Err(ApprovalError::EmergencyStop)
        );
        // Deny is allowed on a pre-stop approval (denial grants nothing).
        store.deny(&pre_stop).expect("deny pre-stop allowed");
        assert!(matches!(
            store
                .try_get(&pre_stop)
                .expect("get")
                .expect("record")
                .status,
            ApprovalStatus::Denied { .. }
        ));

        // A fresh approval created after the watermark works end to end.
        clock.set(2001);
        let post_stop = store
            .submit(s.clone(), None, true)
            .expect("post-stop submit");
        let fresh = owner_proof(2000);
        store
            .approve(&post_stop, &s, "owner", Some(&fresh))
            .expect("approve post-stop");
        assert_eq!(
            store.revalidate(&post_stop, &s),
            Ok(ApprovalOutcome::Approved {
                high_assurance: false
            })
        );

        // Durable across restart plus a later stop: reopen, activate again at
        // 3000; an approval created between the two stops (at 2001) dies
        // against the advanced watermark, one created after it survives.
        clock.set(2500);
        let between = store
            .submit(s.clone(), None, false)
            .expect("between submit");
        {
            let mut db = Database::open(&path).expect("open db");
            db.release_emergency_stop("owner", 1, &[], &FixedClock::new(2500))
                .ok();
            db.activate_emergency_stop("owner", &FixedClock::new(3000))
                .expect("second stop advances the watermark");
        }
        clock.set(3001);
        let store = open(clock.clone());
        assert_eq!(
            store.is_stale_against_emergency_stop(3000),
            Ok(true),
            "a later activation advances the watermark"
        );
        assert_eq!(
            store.approve(&between, &s, "owner", Some(&owner_proof(3000))),
            Err(ApprovalError::EmergencyStop),
            "approvals created between the two activations die against the later stop"
        );
        let fresh_id = store.submit(s.clone(), None, true).expect("fresh submit");
        store
            .approve(&fresh_id, &s, "owner", Some(&owner_proof(3000)))
            .expect("approve after the latest stop");
    }

    /// ADR 0160 same-second boundary: a submission whose `created_at` would
    /// land at or before the watermark (the activation second itself) is
    /// refused with `ApprovalError::EmergencyStop` instead of inserting a
    /// dead-on-arrival record. Repeated requests in that second neither
    /// deduplicate nor count against `max_pending`, and stale pending
    /// records stay excluded while a fresh post-second submission works.
    #[test]
    fn same_second_submission_is_refused_and_stale_pending_is_not_counted() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("same-second-gate.sqlite");
        let clock = Arc::new(FixedClock::new(1000));
        migrate_database(&path, &FixedClock::new(1000));
        let open = |clock: Arc<FixedClock>| {
            ApprovalStore::open_durable(&path, Box::new(SharedClock(clock)), Redactor::empty())
                .expect("open durable store")
        };
        let store = open(clock.clone());
        let s = scope(RiskTier::R2Modify);

        // A pre-stop pending record exists before the stop (created_at 1999).
        clock.set(1999);
        let stale = store
            .submit(s.clone(), None, true)
            .expect("pre-stop submit before activation");

        // Activate the stop at 2000 while the store clock is at 2000: the
        // activation second itself.
        {
            let mut db = Database::open(&path).expect("open db");
            db.migrate(&FixedClock::new(1000)).expect("migrate");
            db.activate_emergency_stop("owner", &FixedClock::new(2000))
                .expect("activate stop");
        }
        clock.set(2000);
        assert_eq!(
            store.is_stale_against_emergency_stop(1999),
            Ok(true),
            "the pre-stop record is stale"
        );
        // `submit`, `resolve_or_submit` and `submit_reusing_pending` all refuse
        // to insert a record with `created_at == watermark`.
        assert_eq!(
            store.submit(s.clone(), None, true).err(),
            Some(ApprovalError::EmergencyStop)
        );
        assert_eq!(
            store.resolve_or_submit(s.clone(), None, true).err(),
            Some(ApprovalError::EmergencyStop)
        );
        assert_eq!(
            store
                .submit_reusing_pending(s.clone(), None, true, 64)
                .err(),
            Some(ApprovalError::EmergencyStop)
        );
        assert_eq!(
            store.try_list_pending().expect("list").len(),
            1,
            "no dead-on-arrival pending row is inserted in the activation second"
        );

        // Repeated requests in the activation second still refuse (no dedup
        // bypass, no accumulation).
        for _ in 0..5 {
            assert_eq!(
                store
                    .submit_reusing_pending(s.clone(), None, true, 64)
                    .err(),
                Some(ApprovalError::EmergencyStop)
            );
        }
        assert_eq!(store.try_list_pending().expect("list").len(), 1);

        // The stale pending record is excluded from dedup and the pending cap,
        // and does not block fresh submissions.
        // The stale record is not reused: a fresh post-second submission
        // succeeds and counts normally against the cap.
        clock.set(2001);
        let (fresh, created) = store
            .submit_reusing_pending(s.clone(), None, true, 64)
            .expect("post-second submission works");
        assert!(created, "the stale record is not reused");
        assert_eq!(
            store.resolve_or_submit(s.clone(), None, true),
            Ok(fresh.id.clone()),
            "the fresh record is reused by resolve_or_submit"
        );
        let pending = store.try_list_pending().expect("list");
        assert_eq!(
            pending.len(),
            2,
            "stale pending stays listed, fresh one added"
        );
        assert!(
            pending.iter().any(|approval| approval.id == stale),
            "the stale pending approval is still listed (deniable)"
        );
        // The stale record does not count against the cap: filling to the cap
        // with fresh scopes leaves room exactly for the fresh pending records.
        let mut other = scope(RiskTier::R2Modify);
        other.task_id = "task-cap".into();
        for index in 0..63 {
            other.parameters = json!({"index": index});
            let (approval, created) = store
                .submit_reusing_pending(other.clone(), None, true, 64)
                .expect("fresh pending under the cap");
            assert!(created);
            let _ = approval;
        }
        other.parameters = json!({"index": 64});
        assert_eq!(
            store
                .submit_reusing_pending(other.clone(), None, true, 64)
                .err(),
            Some(ApprovalError::LimitReached),
            "the stale pending record is not counted against max_pending"
        );
    }

    /// ADR 0160: a durable store whose database lacks the emergency-stop
    /// schema fails closed with `StoreUnavailable` (never "no watermark"), so
    /// no approval decision, consumption or submission silently bypasses the
    /// gate.
    #[test]
    fn durable_store_fails_closed_without_the_emergency_stop_schema() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("missing-schema.sqlite");
        let clock = Arc::new(FixedClock::new(1000));
        migrate_database(&path, &FixedClock::new(1000));
        let store =
            ApprovalStore::open_durable(&path, Box::new(SharedClock(clock)), Redactor::empty())
                .expect("open durable store");
        let s = scope(RiskTier::R2Modify);
        let id = store
            .submit(s.clone(), None, true)
            .expect("pre-stop submit");
        {
            let conn = rusqlite::Connection::open(&path).expect("open raw db");
            conn.execute_batch("DROP TABLE emergency_stop_history;")
                .expect("drop emergency schema table");
        }
        assert_eq!(
            store.is_stale_against_emergency_stop(1000),
            Err(ApprovalError::StoreUnavailable)
        );
        assert_eq!(
            store.submit(s.clone(), None, true),
            Err(ApprovalError::StoreUnavailable)
        );
        assert_eq!(
            store.approve(&id, &s, "owner", Some(&owner_proof(1000))),
            Err(ApprovalError::StoreUnavailable)
        );
        assert_eq!(
            store.revalidate(&id, &s),
            Err(ApprovalError::StoreUnavailable)
        );
    }
}
