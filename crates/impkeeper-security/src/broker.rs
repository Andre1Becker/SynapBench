use std::borrow::Cow;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard};

use impkeeper_core::clock::Clock;
use impkeeper_core::redaction::Redactor;
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::{Zeroize as _, ZeroizeOnDrop, Zeroizing};

use crate::approvals::{ApprovalError, ApprovalOutcome, ApprovalScope, ApprovalStore};
use crate::audit::{AuditAction, AuditInput, AuditLog};
use crate::vault::{SecretBytes, Vault, VaultError};

#[derive(Debug, Error)]
pub enum BrokerError {
    #[error("credential unavailable")]
    CredentialUnavailable,
    #[error("no matching grant")]
    GrantDenied,
    #[error("grant expired")]
    GrantExpired,
    #[error("grant already consumed")]
    GrantConsumed,
    #[error("grant revoked")]
    GrantRevoked,
    #[error("target denied")]
    TargetDenied,
    #[error("redirect destination denied")]
    RedirectDenied,
    #[error("approval required or invalid")]
    ApprovalRequired,
    #[error("credential waiting: vault is locked")]
    WaitingForCredential,
    #[error("worker call failed")]
    WorkerFailed,
    #[error("sanitized output failed redaction")]
    RedactionFailed,
    #[error("vault error: {0}")]
    Vault(#[from] VaultError),
    #[error("audit error")]
    AuditFailed,
    #[error("grant store failed")]
    GrantStore,
}

/// Read-only credential availability for authority revalidation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CredentialState {
    Available,
    Locked,
    Unavailable,
}

/// Destination of a credentialed call, including what the transport actually
/// resolved/connected to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrokerTarget {
    pub host: String,
    pub port: u16,
    pub path: String,
    pub host_header: String,
    pub resolved_ip: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetRule {
    pub allowed_hosts: Vec<String>,
    pub allowed_ports: Vec<u16>,
    pub allowed_path_prefix: Option<String>,
    /// Resolved addresses explicitly permitted for this target. No wildcard.
    pub allowed_resolved_ips: Vec<String>,
}

impl TargetRule {
    fn validate(&self) -> Result<(), BrokerError> {
        if self.allowed_hosts.is_empty()
            || self.allowed_port_list_empty()
            || self.allowed_resolved_ips.is_empty()
            || self.allowed_hosts.iter().any(|h| {
                let h = h.trim();
                h.is_empty()
                    || h == "*"
                    || h.contains('*')
                    || h == "0.0.0.0"
                    || h == "::"
                    || h.contains('/')
                    || h.contains(' ')
            })
        {
            return Err(BrokerError::TargetDenied);
        }
        Ok(())
    }

    fn allowed_port_list_empty(&self) -> bool {
        self.allowed_ports.is_empty()
    }

    fn matches(&self, target: &BrokerTarget) -> bool {
        if !target.host_header.eq_ignore_ascii_case(&target.host) {
            return false;
        }
        self.allowed_hosts
            .iter()
            .any(|h| h.eq_ignore_ascii_case(&target.host))
            && self.allowed_ports.contains(&target.port)
            && self
                .allowed_resolved_ips
                .iter()
                .any(|ip| ip == &target.resolved_ip)
            && self
                .allowed_path_prefix
                .as_ref()
                .is_none_or(|prefix| target.path.starts_with(prefix))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Grant {
    pub id: String,
    pub credential_ref: String,
    pub project_id: String,
    pub agent: String,
    pub tool: String,
    pub operation: String,
    pub target: TargetRule,
    pub task_id: Option<String>,
    pub workflow: Option<String>,
    pub expires_at: Option<i64>,
    pub one_time: bool,
    /// If set, the broker revalidates the referenced approval and requires the
    /// request's scope hash to match.
    pub approval_id: Option<String>,
    pub created_at: i64,
    #[serde(default)]
    pub revoked: bool,
    #[serde(default)]
    pub consumed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CredentialRequest {
    pub project_id: String,
    pub agent: String,
    pub tool: String,
    pub operation: String,
    pub credential_ref: String,
    pub task_id: String,
    pub workflow: Option<String>,
    pub target: BrokerTarget,
    pub redirect_to: Option<String>,
    pub approval_scope: Option<ApprovalScope>,
}

/// Sanitized broker result. Contains no credential material.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrokerResponse {
    pub sanitized_output: String,
    pub credential_version: u32,
    pub target_host: String,
}

#[derive(Debug, Default)]
struct GrantState {
    grants: Vec<Grant>,
    next_id: u64,
}

/// Durable WP02 broker grant store backed by one SQLite file. Grants are
/// stored as JSON with `consumed`/`revoked` flags kept in dedicated columns so
/// one-time consumption is atomic across processes. Grant payloads carry no
/// secret values.
pub struct GrantStore {
    conn: Mutex<Connection>,
}

impl GrantStore {
    pub fn open(path: &Path) -> Result<Self, BrokerError> {
        let conn = Connection::open(path).map_err(|_| BrokerError::GrantStore)?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS broker_grants (
                id TEXT PRIMARY KEY,
                grant_json TEXT NOT NULL,
                consumed INTEGER NOT NULL DEFAULT 0 CHECK (consumed IN (0, 1)),
                revoked INTEGER NOT NULL DEFAULT 0 CHECK (revoked IN (0, 1))
            );",
        )
        .map_err(|_| BrokerError::GrantStore)?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    /// A poisoned lock is a store failure, not a second panic: the emergency
    /// stop revokes grants while its caller holds another lock (ADR 0162).
    fn conn(&self) -> Result<MutexGuard<'_, Connection>, BrokerError> {
        self.conn.lock().map_err(|_| BrokerError::GrantStore)
    }

    pub fn insert(&self, grant: &Grant) -> Result<(), BrokerError> {
        let json = serde_json::to_string(grant).map_err(|_| BrokerError::GrantStore)?;
        let conn = self.conn()?;
        conn.execute(
            "INSERT INTO broker_grants (id, grant_json, consumed, revoked)
             VALUES (?1, ?2, ?3, ?4)",
            params![
                grant.id,
                json,
                i64::from(grant.consumed),
                i64::from(grant.revoked)
            ],
        )
        .map_err(|_| BrokerError::GrantStore)?;
        Ok(())
    }

    pub fn list(&self) -> Result<Vec<Grant>, BrokerError> {
        let conn = self.conn()?;
        let mut stmt = conn
            .prepare("SELECT grant_json, consumed, revoked FROM broker_grants ORDER BY rowid ASC")
            .map_err(|_| BrokerError::GrantStore)?;
        let rows = stmt
            .query_map([], |row| {
                let json: String = row.get(0)?;
                let consumed: i64 = row.get(1)?;
                let revoked: i64 = row.get(2)?;
                Ok((json, consumed != 0, revoked != 0))
            })
            .map_err(|_| BrokerError::GrantStore)?;
        let mut grants = Vec::new();
        for row in rows {
            let (json, consumed, revoked) = row.map_err(|_| BrokerError::GrantStore)?;
            let mut grant: Grant =
                serde_json::from_str(&json).map_err(|_| BrokerError::GrantStore)?;
            grant.consumed = consumed;
            grant.revoked = revoked;
            grants.push(grant);
        }
        Ok(grants)
    }

    pub fn get(&self, id: &str) -> Result<Option<Grant>, BrokerError> {
        Ok(self.list()?.into_iter().find(|grant| grant.id == id))
    }

    pub fn revoke(&self, id: &str) -> Result<(), BrokerError> {
        let conn = self.conn()?;
        let changed = conn
            .execute(
                "UPDATE broker_grants SET revoked = 1 WHERE id = ?1",
                params![id],
            )
            .map_err(|_| BrokerError::GrantStore)?;
        if changed == 0 {
            return Err(BrokerError::GrantDenied);
        }
        Ok(())
    }

    /// Atomically consumes one one-time grant; `false` means another caller
    /// already consumed it, the grant was revoked concurrently, or the id is gone.
    pub fn consume_one_time(&self, id: &str) -> Result<bool, BrokerError> {
        let conn = self.conn()?;
        let changed = conn
            .execute(
                "UPDATE broker_grants SET consumed = 1
                 WHERE id = ?1 AND consumed = 0 AND revoked = 0",
                params![id],
            )
            .map_err(|_| BrokerError::GrantStore)?;
        Ok(changed == 1)
    }
}

/// Appends the accepted `grant_created` audit row without a secret value.
pub fn record_grant_created(audit: &AuditLog, grant: &Grant) -> Result<(), BrokerError> {
    audit
        .append(AuditInput {
            project_id: Some(grant.project_id.clone()),
            actor: "owner".into(),
            action: AuditAction::GrantCreated,
            target: grant.credential_ref.clone(),
            outcome: "created".into(),
            detail: serde_json::json!({"grant_id": grant.id}),
        })
        .map_err(audit_fail)?;
    Ok(())
}

/// Appends the accepted `grant_revoked` audit row without a secret value.
pub fn record_grant_revoked(audit: &AuditLog, grant: &Grant) -> Result<(), BrokerError> {
    audit
        .append(AuditInput {
            project_id: Some(grant.project_id.clone()),
            actor: "owner".into(),
            action: AuditAction::GrantRevoked,
            target: grant.credential_ref.clone(),
            outcome: "revoked".into(),
            detail: serde_json::json!({"grant_id": grant.id}),
        })
        .map_err(audit_fail)?;
    Ok(())
}

type WorkerFn<'a> = &'a mut dyn FnMut(&[u8]) -> Result<Vec<u8>, String>;

/// HTTP envelope built by the trusted provider adapter, not parsed from the
/// response body. Only its text payload (including header names) is redacted.
#[derive(ZeroizeOnDrop)]
pub struct BrokerHttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub truncated: bool,
}

pub struct Broker {
    vault: Mutex<Vault>,
    grants: Mutex<GrantState>,
    grant_store: Option<Arc<GrantStore>>,
    approvals: Arc<ApprovalStore>,
    audit: Arc<AuditLog>,
    clock: Arc<dyn Clock>,
    redactor: Redactor,
}

fn with_lossy_text<T>(bytes: &[u8], use_text: impl FnOnce(&str) -> T) -> T {
    match String::from_utf8_lossy(bytes) {
        Cow::Borrowed(text) => use_text(text),
        Cow::Owned(text) => use_text(&Zeroizing::new(text)),
    }
}

// Probe a possible JSON-escaped spelling without changing what the worker
// returned or serializing the credential to build a match pattern. This is
// deliberately only a refusal check, not a JSON parser or an output decoder.
fn unescape_json_layer(input: &str) -> Option<Zeroizing<String>> {
    if !input.contains('\\') {
        return None;
    }
    let mut decoded = Zeroizing::new(String::with_capacity(input.len()));
    let mut remaining = input;
    let mut changed = false;
    while let Some((prefix, tail)) = remaining.split_once('\\') {
        decoded.push_str(prefix);
        let escape = match tail.as_bytes().first() {
            Some(b'u') => unicode_escape(tail),
            Some(b'"' | b'\\' | b'/') => Some((char::from(tail.as_bytes()[0]), 1)),
            Some(b'b') => Some(('\u{8}', 1)),
            Some(b'f') => Some(('\u{c}', 1)),
            Some(b'n') => Some(('\n', 1)),
            Some(b'r') => Some(('\r', 1)),
            Some(b't') => Some(('\t', 1)),
            _ => None,
        };
        if let Some((ch, len)) = escape {
            decoded.push(ch);
            remaining = &tail[len..];
            changed = true;
        } else {
            decoded.push('\\');
            remaining = tail;
        }
    }
    decoded.push_str(remaining);
    changed.then_some(decoded)
}

fn unicode_escape(tail: &str) -> Option<(char, usize)> {
    fn unit(hex: &str) -> Option<u16> {
        if !hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return None;
        }
        u16::from_str_radix(hex, 16).ok()
    }
    let first = unit(tail.get(1..5)?)?;
    if (0xd800..=0xdbff).contains(&first) {
        let second = unit(tail.get(5..11)?.strip_prefix("\\u")?)?;
        Some((char::decode_utf16([first, second]).next()?.ok()?, 11))
    } else {
        Some((char::from_u32(u32::from(first))?, 5))
    }
}

fn contains_credential_echo(scoped: &Redactor, input: &str) -> bool {
    // Keep the bounded probes for JSON and nested escapes. Never forward a
    // decoded probe value.
    const JSON_ESCAPE_LAYERS: usize = 3;
    let mut decoded;
    let mut text = input;
    for layer in 0..=JSON_ESCAPE_LAYERS {
        if scoped.contains_secret(text) {
            return true;
        }
        if layer == JSON_ESCAPE_LAYERS {
            break;
        }
        let Some(next) = unescape_json_layer(text) else {
            break;
        };
        decoded = next;
        text = &decoded;
    }
    false
}

fn audit_fail(err: impl std::fmt::Debug) -> BrokerError {
    let _ = err;
    BrokerError::AuditFailed
}

impl Broker {
    pub fn new(
        vault: Vault,
        approvals: Arc<ApprovalStore>,
        audit: Arc<AuditLog>,
        clock: Arc<dyn Clock>,
        redactor: Redactor,
    ) -> Self {
        Self {
            vault: Mutex::new(vault),
            grants: Mutex::new(GrantState::default()),
            grant_store: None,
            approvals,
            audit,
            clock,
            redactor,
        }
    }

    /// Builds a broker whose grants live in the durable SQLite store instead
    /// of process memory; every provider turn reloads the grant view from the
    /// store and one-time grants are consumed atomically there.
    pub fn with_grant_store(
        vault: Vault,
        approvals: Arc<ApprovalStore>,
        audit: Arc<AuditLog>,
        clock: Arc<dyn Clock>,
        redactor: Redactor,
        grant_store: Arc<GrantStore>,
    ) -> Self {
        Self {
            vault: Mutex::new(vault),
            grants: Mutex::new(GrantState::default()),
            grant_store: Some(grant_store),
            approvals,
            audit,
            clock,
            redactor,
        }
    }

    pub fn vault_locked(&self) -> bool {
        self.vault.lock().expect("vault lock").is_locked()
    }

    /// Read-only availability probe used by authority revalidation. It never
    /// decrypts a credential, consumes a grant or changes vault state.
    pub fn credential_state(&self, project_id: &str, credential_ref: &str) -> CredentialState {
        let vault = self.vault.lock().expect("vault lock");
        match vault.credential_probe(project_id, credential_ref) {
            Ok(()) => CredentialState::Available,
            Err(VaultError::Locked | VaultError::UnlockExpired) => CredentialState::Locked,
            Err(_) => CredentialState::Unavailable,
        }
    }

    pub fn lock_vault(&self) {
        self.vault.lock().expect("vault lock").lock();
        let _ = self.audit.append(AuditInput {
            project_id: None,
            actor: "runtime".into(),
            action: AuditAction::VaultLocked,
            target: "vault".into(),
            outcome: "locked".into(),
            detail: serde_json::json!({}),
        });
    }

    pub fn unlock_vault(&self, passphrase: &[u8]) -> Result<(), BrokerError> {
        self.vault.lock().expect("vault lock").unlock(passphrase)?;
        let _ = self.audit.append(AuditInput {
            project_id: None,
            actor: "owner".into(),
            action: AuditAction::VaultUnlocked,
            target: "vault".into(),
            outcome: "unlocked".into(),
            detail: serde_json::json!({}),
        });
        Ok(())
    }

    pub fn add_grant(grant: Grant) -> Result<Grant, BrokerError> {
        grant.target.validate()?;
        if grant.id.is_empty() {
            return Err(BrokerError::GrantDenied);
        }
        Ok(grant)
    }

    pub fn store_grant(&self, grant: Grant) -> Result<String, BrokerError> {
        let grant = Self::add_grant(grant)?;
        let id = grant.id.clone();
        if let Some(store) = &self.grant_store {
            // Audit before the durable mutation: an audit failure leaves no new authority.
            record_grant_created(&self.audit, &grant)?;
            store.insert(&grant)?;
            return Ok(id);
        }
        let mut state = self.grant_state()?;
        state.next_id += 1;
        state.grants.push(grant.clone());
        drop(state);
        record_grant_created(&self.audit, &grant)?;
        Ok(id)
    }

    pub fn revoke_grant(&self, id: &str) -> Result<(), BrokerError> {
        if let Some(store) = &self.grant_store {
            let grant = store.get(id)?.ok_or(BrokerError::GrantDenied)?;
            // Audit before the durable mutation: an audit failure leaves the grant active.
            record_grant_revoked(&self.audit, &grant)?;
            store.revoke(id)?;
            return Ok(());
        }
        let mut state = self.grant_state()?;
        let grant = state
            .grants
            .iter_mut()
            .find(|g| g.id == id)
            .ok_or(BrokerError::GrantDenied)?;
        grant.revoked = true;
        let project = Some(grant.project_id.clone());
        let credential_ref = grant.credential_ref.clone();
        drop(state);
        self.audit
            .append(AuditInput {
                project_id: project,
                actor: "owner".into(),
                action: AuditAction::GrantRevoked,
                target: credential_ref,
                outcome: "revoked".into(),
                detail: serde_json::json!({"grant_id": id}),
            })
            .map_err(audit_fail)?;
        Ok(())
    }

    /// Emergency-stop revocation (ADR 0041, ADR 0162): revokes every grant
    /// that is not revoked, not consumed and either one-time or expiring.
    /// Persistent grants stay active. The first failure is returned; calling
    /// again continues with the grants still active.
    pub fn revoke_temporary_grants(&self) -> Result<(), BrokerError> {
        self.revoke_temporary_grants_where(|_| true)
    }

    /// The release check of a stop (ADR 0166): the same rule, sparing only
    /// grants declared as issued after `stopped_at` and not after `now`. A
    /// future-dated `created_at` is not proof of a later grant.
    pub fn revoke_temporary_grants_for_release(
        &self,
        stopped_at: i64,
        now: i64,
    ) -> Result<(), BrokerError> {
        self.revoke_temporary_grants_where(|grant| {
            grant.created_at <= stopped_at || grant.created_at > now
        })
    }

    fn revoke_temporary_grants_where(
        &self,
        applies: impl Fn(&Grant) -> bool,
    ) -> Result<(), BrokerError> {
        for grant in self.list_grants()? {
            if grant.revoked || grant.consumed || !applies(&grant) {
                continue;
            }
            if grant.one_time || grant.expires_at.is_some() {
                self.revoke_grant(&grant.id)?;
            }
        }
        Ok(())
    }

    pub fn list_grants(&self) -> Result<Vec<Grant>, BrokerError> {
        if let Some(store) = &self.grant_store {
            return store.list();
        }
        Ok(self.grant_state()?.grants.clone())
    }

    fn grant_state(&self) -> Result<MutexGuard<'_, GrantState>, BrokerError> {
        self.grants.lock().map_err(|_| BrokerError::GrantStore)
    }

    fn audit_denial(&self, req: &CredentialRequest, reason: &str) {
        let _ = self.audit.append(AuditInput {
            project_id: Some(req.project_id.clone()),
            actor: req.agent.clone(),
            action: AuditAction::CredentialDenied,
            target: req.target.host.clone(),
            outcome: "denied".into(),
            detail: serde_json::json!({
                "reason": reason,
                "credential_ref": req.credential_ref,
                "tool": req.tool,
                "operation": req.operation,
                "task_id": req.task_id,
                "domain": req.target.host,
            }),
        });
    }

    /// Parse `http://host[:port]/path` or `https://...` for redirect checks.
    fn parse_redirect(url: &str) -> Option<(String, u16, String)> {
        let (scheme, rest) = url.split_once("://")?;
        let default_port = match scheme {
            "https" => 443,
            "http" => 80,
            _ => return None,
        };
        let (authority, path) = match rest.split_once('/') {
            Some((a, p)) => (a, format!("/{p}")),
            None => (rest, "/".into()),
        };
        if authority.contains('@') {
            return None;
        }
        let (host, port) = match authority.rsplit_once(':') {
            Some((h, p)) => (h.to_string(), p.parse::<u16>().ok()?),
            None => (authority.to_string(), default_port),
        };
        if host.is_empty() {
            return None;
        }
        Some((host, port, path))
    }

    fn grant_matches(
        &self,
        grant: &Grant,
        req: &CredentialRequest,
        now: i64,
    ) -> Result<(), BrokerError> {
        if grant.revoked {
            return Err(BrokerError::GrantRevoked);
        }
        if grant.consumed {
            return Err(BrokerError::GrantConsumed);
        }
        if let Some(expires_at) = grant.expires_at
            && now >= expires_at
        {
            return Err(BrokerError::GrantExpired);
        }
        if grant.credential_ref != req.credential_ref
            || grant.project_id != req.project_id
            || grant.agent != req.agent
            || grant.tool != req.tool
            || grant.operation != req.operation
        {
            return Err(BrokerError::GrantDenied);
        }
        if let Some(task_id) = &grant.task_id
            && task_id != &req.task_id
        {
            return Err(BrokerError::GrantDenied);
        }
        if let Some(workflow) = &grant.workflow
            && req.workflow.as_deref() != Some(workflow.as_str())
        {
            return Err(BrokerError::GrantDenied);
        }
        if !grant.target.matches(&req.target) {
            return Err(BrokerError::TargetDenied);
        }
        Ok(())
    }

    pub fn request_credential(
        &self,
        req: &CredentialRequest,
        worker: WorkerFn<'_>,
    ) -> Result<BrokerResponse, BrokerError> {
        let (mut output, credential_version) =
            self.request_credential_with(req, worker, |scoped, output| {
                let output = Zeroizing::new(output);
                with_lossy_text(&output, |text| self.sanitize_worker_text(scoped, text))
            })?;
        Ok(BrokerResponse {
            sanitized_output: std::mem::take(&mut *output),
            credential_version,
            target_host: req.target.host.clone(),
        })
    }

    /// Use the same admission and audit path for a typed provider response.
    /// A generic worker cannot opt into this path by returning HTTP-like JSON.
    pub fn request_http_credential(
        &self,
        req: &CredentialRequest,
        worker: impl FnMut(&[u8]) -> Result<BrokerHttpResponse, String>,
    ) -> Result<BrokerHttpResponse, BrokerError> {
        let (response, _) = self.request_credential_with(req, worker, |scoped, mut response| {
            for (name, value) in &mut response.headers {
                for field in [name, value] {
                    let mut sanitized = self.sanitize_worker_text(scoped, field)?;
                    field.zeroize();
                    *field = std::mem::take(&mut *sanitized);
                }
            }
            let mut sanitized = with_lossy_text(&response.body, |text| {
                self.sanitize_worker_text(scoped, text)
            })?;
            response.body.zeroize();
            response.body = std::mem::take(&mut *sanitized).into_bytes();
            Some(response)
        })?;
        Ok(response)
    }

    fn sanitize_worker_text(&self, scoped: &Redactor, text: &str) -> Option<Zeroizing<String>> {
        let sanitized = Zeroizing::new(self.redactor.redact_str_with(scoped, text));
        (!contains_credential_echo(scoped, &sanitized)).then_some(sanitized)
    }

    fn request_credential_with<Raw, Sanitized>(
        &self,
        req: &CredentialRequest,
        mut worker: impl FnMut(&[u8]) -> Result<Raw, String>,
        sanitize: impl FnOnce(&Redactor, Raw) -> Option<Sanitized>,
    ) -> Result<(Sanitized, u32), BrokerError> {
        let now = self.clock.now_unix_seconds();

        // 1. Credential reference must belong to the calling project. Foreign
        //    references are indistinguishable from unknown ones. This check
        //    uses metadata only and happens before any unlock/injection.
        let known_ref = {
            let vault = self.vault.lock().expect("vault lock");
            vault
                .secret_metadata()
                .any(|(project, id, _, _, _)| project == req.project_id && id == req.credential_ref)
        };
        if !known_ref {
            self.audit_denial(req, "credential_unavailable");
            return Err(BrokerError::CredentialUnavailable);
        }

        // 2. Validate target and any redirect before touching grants/vault.
        if let Some(redirect) = &req.redirect_to {
            let Some((host, port, _path)) = Self::parse_redirect(redirect) else {
                self.audit_denial(req, "redirect_malformed");
                return Err(BrokerError::RedirectDenied);
            };
            // Credentials are dropped on any cross-host, cross-port or
            // malformed redirect; a new grant/approval is needed instead.
            if !host.eq_ignore_ascii_case(&req.target.host) || port != req.target.port {
                self.audit_denial(req, "cross_host_redirect");
                return Err(BrokerError::RedirectDenied);
            }
        }

        // 3. Find a matching grant and validate approval binding. A grant
        //    requiring approval cannot be used without an approved exact scope.
        let mut state = self.grant_state()?;
        if let Some(store) = &self.grant_store {
            state.grants = store.list()?;
        }
        let matching_idx = state
            .grants
            .iter()
            .position(|grant| self.grant_matches(grant, req, now).is_ok());
        let Some(idx) = matching_idx else {
            let err = state
                .grants
                .iter()
                .filter(|g| g.credential_ref == req.credential_ref)
                .find_map(|g| self.grant_matches(g, req, now).err())
                .unwrap_or(BrokerError::GrantDenied);
            drop(state);
            self.audit_denial(req, "grant_denied");
            return Err(err);
        };
        let approval_id = state.grants[idx].approval_id.clone();
        let one_time = state.grants[idx].one_time;
        if let Some(approval_id) = approval_id {
            let Some(scope) = &req.approval_scope else {
                drop(state);
                self.audit_denial(req, "approval_scope_missing");
                return Err(BrokerError::ApprovalRequired);
            };
            match self.approvals.revalidate(&approval_id, scope) {
                Ok(ApprovalOutcome::Approved { .. }) => {}
                Ok(ApprovalOutcome::AwaitingDecision) => {
                    drop(state);
                    self.audit_denial(req, "approval_pending");
                    return Err(BrokerError::ApprovalRequired);
                }
                Err(ApprovalError::AlreadyConsumed) => {
                    drop(state);
                    self.audit_denial(req, "approval_consumed");
                    return Err(BrokerError::ApprovalRequired);
                }
                Err(_) => {
                    drop(state);
                    self.audit_denial(req, "approval_invalid");
                    return Err(BrokerError::ApprovalRequired);
                }
            }
        }

        // 4. Check vault availability before consuming a one-time grant, so a
        //    locked vault produces a visible wait without burning authority.
        let unlocked = !self.vault.lock().expect("vault lock").is_locked();
        if !unlocked {
            drop(state);
            self.audit_denial(req, "vault_locked");
            return Err(BrokerError::WaitingForCredential);
        }

        // 5. Consume a one-time grant atomically under the grants lock.
        if one_time {
            if state.grants[idx].consumed {
                drop(state);
                self.audit_denial(req, "grant_consumed");
                return Err(BrokerError::GrantConsumed);
            }
            if let Some(store) = &self.grant_store
                && !store.consume_one_time(&state.grants[idx].id)?
            {
                let revoked = store
                    .get(&state.grants[idx].id)?
                    .is_some_and(|grant| grant.revoked);
                drop(state);
                if revoked {
                    self.audit_denial(req, "grant_revoked");
                    return Err(BrokerError::GrantRevoked);
                }
                self.audit_denial(req, "grant_consumed");
                return Err(BrokerError::GrantConsumed);
            }
            state.grants[idx].consumed = true;
        }
        drop(state);

        // 6. Decrypt the named credential through the vault.
        let (credential_version, secret): (u32, SecretBytes) = {
            let mut vault = self.vault.lock().expect("vault lock");
            match vault.get_secret(&req.project_id, &req.credential_ref) {
                Ok(v) => v,
                Err(VaultError::Locked) | Err(VaultError::UnlockExpired) => {
                    self.audit_denial(req, "vault_locked");
                    return Err(BrokerError::WaitingForCredential);
                }
                Err(VaultError::ScopeDenied) => {
                    self.audit_denial(req, "vault_scope_denied");
                    return Err(BrokerError::GrantDenied);
                }
                Err(VaultError::NotFound) => {
                    self.audit_denial(req, "credential_unavailable");
                    return Err(BrokerError::CredentialUnavailable);
                }
                Err(other) => return Err(other.into()),
            }
        };

        // Match only the credential already decrypted for this call. Do not
        // register it with the shared broker redactor or retain it in the audit log.
        let scoped = with_lossy_text(secret.expose(), |text| Redactor::new([text]))
            .map_err(|_| BrokerError::RedactionFailed)?;
        let append_audit = |action, outcome: &str, detail| {
            self.audit.append_with_credential_denylist(
                AuditInput {
                    project_id: Some(req.project_id.clone()),
                    actor: req.agent.clone(),
                    action,
                    target: req.target.host.clone(),
                    outcome: outcome.into(),
                    detail,
                },
                &scoped,
            )
        };

        // 7. Inject into the authorized worker call only. The worker receives
        //    a temporary slice; its output is sanitized before returning.
        let output = worker(secret.expose()).map_err(|error| {
            drop(Zeroizing::new(error));
            let _ = append_audit(
                AuditAction::CredentialUse,
                "worker_failed",
                serde_json::json!({
                    "credential_ref": req.credential_ref, "tool": req.tool, "operation": req.operation
                }),
            );
            BrokerError::WorkerFailed
        })?;
        let Some(sanitized) = sanitize(&scoped, output) else {
            let _ = append_audit(
                AuditAction::CredentialDenied,
                "redaction_failed",
                serde_json::json!({"reason": "redaction_failed", "credential_ref": req.credential_ref}),
            );
            return Err(BrokerError::RedactionFailed);
        };

        append_audit(
            AuditAction::CredentialUse,
            "allowed",
            serde_json::json!({
                "credential_ref": req.credential_ref,
                "credential_version": credential_version,
                "tool": req.tool,
                "operation": req.operation,
                "task_id": req.task_id,
                "domain": req.target.host,
            }),
        )
        .map_err(audit_fail)?;
        Ok((sanitized, credential_version))
    }

    /// Rotate a credential value; the next use reports the new version and
    /// never reuses a cached old value.
    pub fn rotate_credential(
        &self,
        project_id: &str,
        credential_ref: &str,
        new_value: &[u8],
    ) -> Result<u32, BrokerError> {
        let version = self.vault.lock().expect("vault lock").rotate_secret(
            project_id,
            credential_ref,
            new_value,
        )?;
        self.audit
            .append(AuditInput {
                project_id: Some(project_id.to_string()),
                actor: "owner".into(),
                action: AuditAction::VaultRotated,
                target: credential_ref.to_string(),
                outcome: "rotated".into(),
                detail: serde_json::json!({"credential_ref": credential_ref, "credential_version": version}),
            })
            .map_err(audit_fail)?;
        Ok(version)
    }

    /// Automated TOTP requires a specific workflow approval (VLT-07): without a
    /// matching workflow grant the request stays denied.
    pub fn totp_workflow_allowed(
        grant_workflow: Option<&str>,
        requested_workflow: Option<&str>,
    ) -> bool {
        matches!(
            (grant_workflow, requested_workflow),
            (Some(granted), Some(requested)) if granted == requested
        )
    }

    /// Validate a redirect target against the grant's target rule without
    /// carrying credentials to a foreign host.
    pub fn redirect_allowed(grant: &Grant, target: &BrokerTarget) -> bool {
        grant.target.matches(target)
    }

    /// Simulated HTTP fixture: checks the Host header and DNS resolution
    /// against a pin, then produces a sink event only when allowed.
    pub fn evaluate_http_fixture(
        grants: &[Grant],
        target: &BrokerTarget,
        request_host_header: &str,
        resolved_ip: &str,
    ) -> bool {
        if !request_host_header.eq_ignore_ascii_case(&target.host) {
            return false;
        }
        if resolved_ip != target.resolved_ip {
            return false;
        }
        grants
            .iter()
            .any(|grant| !grant.revoked && grant.target.matches(target))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::{KdfParams, UnlockMode};
    use impkeeper_core::clock::{Clock, FixedClock};
    use impkeeper_core::ids::DeterministicRandom;
    use impkeeper_core::redaction::Redactor;
    use serde_json::json;
    use std::sync::Arc;
    use tempfile::TempDir;

    const CANARY_A: &str = "CANARY_SECRET_A_5F21";
    const CANARY_B: &str = "CANARY_SECRET_B_9C4E";

    struct Fixture {
        _dir: TempDir,
        vault_path: std::path::PathBuf,
        audit_path: std::path::PathBuf,
        clock: Arc<FixedClock>,
        broker: Broker,
        approvals: Arc<ApprovalStore>,
    }

    struct SharedClock(Arc<FixedClock>);
    impl Clock for SharedClock {
        fn now_unix_seconds(&self) -> i64 {
            self.0.now_unix_seconds()
        }
    }

    fn fixture() -> Fixture {
        fixture_with_redactor(Redactor::new([CANARY_A, CANARY_B]).unwrap())
    }

    fn fixture_with_redactor(redactor: Redactor) -> Fixture {
        let dir = tempfile::tempdir().unwrap();
        let vault_path = dir.path().join("vault.syn");
        let audit_path = dir.path().join("audit.db");
        let clock = Arc::new(FixedClock::new(10_000));
        let clock_dyn: Arc<dyn Clock> = Arc::new(SharedClock(clock.clone()));
        let mut random = DeterministicRandom::new(41);
        let kdf = KdfParams::fixture(&mut random).unwrap();
        let mut vault = Vault::create(
            &vault_path,
            b"owner-pass",
            &mut random,
            clock_dyn.clone(),
            kdf,
            UnlockMode::Manual,
        )
        .unwrap();
        vault
            .put_secret(
                "project-a",
                "provider-key",
                "provider_key",
                "A key",
                CANARY_A.as_bytes(),
            )
            .unwrap();
        vault
            .put_secret(
                "project-b",
                "provider-key-b",
                "provider_key",
                "B key",
                CANARY_B.as_bytes(),
            )
            .unwrap();
        vault.lock();
        let audit = Arc::new(AuditLog::open(&audit_path, clock_dyn.clone()).unwrap());
        let approvals = Arc::new(ApprovalStore::new(Box::new(SharedClock(clock.clone()))));
        let broker = Broker::new(vault, approvals.clone(), audit, clock_dyn, redactor);
        Fixture {
            _dir: dir,
            vault_path,
            audit_path,
            clock,
            broker,
            approvals,
        }
    }

    fn grant(credential_ref: &str, project: &str, id: &str) -> Grant {
        Grant {
            id: id.into(),
            credential_ref: credential_ref.into(),
            project_id: project.into(),
            agent: "agent-a".into(),
            tool: "http".into(),
            operation: "fetch".into(),
            target: TargetRule {
                allowed_hosts: vec!["api.allowed.test".into()],
                allowed_ports: vec![443],
                allowed_path_prefix: Some("/v1/".into()),
                allowed_resolved_ips: vec!["127.0.0.1".into()],
            },
            task_id: Some("task-1".into()),
            workflow: None,
            expires_at: None,
            one_time: true,
            approval_id: None,
            created_at: 10_000,
            revoked: false,
            consumed: false,
        }
    }

    fn request(project: &str, credential_ref: &str) -> CredentialRequest {
        CredentialRequest {
            project_id: project.into(),
            agent: "agent-a".into(),
            tool: "http".into(),
            operation: "fetch".into(),
            credential_ref: credential_ref.into(),
            task_id: "task-1".into(),
            workflow: None,
            target: BrokerTarget {
                host: "api.allowed.test".into(),
                port: 443,
                path: "/v1/data".into(),
                host_header: "api.allowed.test".into(),
                resolved_ip: "127.0.0.1".into(),
            },
            redirect_to: None,
            approval_scope: None,
        }
    }

    #[test]
    fn foreign_credential_reference_is_denied_like_unknown_before_unlock() {
        let f = fixture();
        f.broker
            .store_grant(grant("provider-key", "project-a", "grant-a"))
            .unwrap();
        // Vault is locked; project A presents project B's valid reference.
        let foreign =
            f.broker
                .request_credential(&request("project-a", "provider-key-b"), &mut |_| {
                    panic!("worker must never be called");
                });
        assert!(matches!(foreign, Err(BrokerError::CredentialUnavailable)));

        // Same error as an unknown reference (indistinguishable).
        let unknown =
            f.broker
                .request_credential(&request("project-a", "no-such-ref"), &mut |_| {
                    panic!("worker must never be called");
                });
        assert!(matches!(unknown, Err(BrokerError::CredentialUnavailable)));
        // No worker call happened; vault remained locked.
        assert!(f.broker.vault_locked());
    }

    #[test]
    fn locked_vault_waits_without_retry_loop_or_env_fallback() {
        let f = fixture();
        f.broker
            .store_grant(grant("provider-key", "project-a", "grant-a"))
            .unwrap();
        // Canary plaintext placed in the process environment must never be used.
        // SAFETY: this test sets a test-only variable; no other test reads it.
        unsafe {
            std::env::set_var("IMPKEEPER_TEST_PROVIDER_KEY", CANARY_A);
        }
        let mut worker_calls = 0;
        let result =
            f.broker
                .request_credential(&request("project-a", "provider-key"), &mut |_| {
                    worker_calls += 1;
                    Ok(b"should not run".to_vec())
                });
        assert!(matches!(result, Err(BrokerError::WaitingForCredential)));
        assert_eq!(worker_calls, 0);
        // One-time grant was not burned by the wait.
        assert!(!f.broker.list_grants().expect("list grants")[0].consumed);
        // Once unlocked, the operation still revalidates and succeeds once.
        f.broker.unlock_vault(b"owner-pass").unwrap();
        let ok = f
            .broker
            .request_credential(&request("project-a", "provider-key"), &mut |secret| {
                assert_eq!(secret, CANARY_A.as_bytes());
                Ok(format!("echo:{}", String::from_utf8_lossy(secret)).into_bytes())
            })
            .unwrap();
        assert!(!ok.sanitized_output.contains(CANARY_A));
        assert!(ok.sanitized_output.contains("[REDACTED]"));
        assert_eq!(worker_calls, 0);
        // SAFETY: cleanup of the test-only variable above.
        unsafe {
            std::env::remove_var("IMPKEEPER_TEST_PROVIDER_KEY");
        }
    }

    #[test]
    fn decrypted_key_redacts_raw_and_encoded_output_without_startup_registration() {
        let configured = "WP02_CONFIGURED_REDACTION_CONTROL";
        let f = fixture_with_redactor(Redactor::new([configured]).unwrap());
        f.broker.unlock_vault(b"owner-pass").unwrap();
        f.broker
            .store_grant(grant("provider-key", "project-a", "grant-a"))
            .unwrap();
        let encoded = CANARY_A
            .bytes()
            .map(|byte| format!("%{byte:02X}"))
            .collect::<String>();
        let response = f
            .broker
            .request_credential(&request("project-a", "provider-key"), &mut |secret| {
                assert!(secret == CANARY_A.as_bytes(), "fixture key not injected");
                Ok(
                    format!("raw={CANARY_A}, encoded={encoded}, configured={configured}, keep=42")
                        .into_bytes(),
                )
            })
            .unwrap();
        assert!(
            !response.sanitized_output.contains(CANARY_A),
            "raw key leaked"
        );
        assert!(
            !response.sanitized_output.contains(&encoded),
            "encoded key leaked"
        );
        assert_eq!(
            response.sanitized_output,
            "raw=[REDACTED], encoded=[REDACTED], configured=[REDACTED], keep=42"
        );
        let export = f.broker.audit.export_verified().unwrap();
        let export = std::str::from_utf8(&export).unwrap();
        assert!(!export.contains(CANARY_A) && !export.contains(&encoded));
        assert!(export.contains("credential_use") && export.contains("api.allowed.test"));
    }

    #[test]
    fn http_credential_redacts_untrusted_header_names_values_and_body_keys() {
        let configured = "WP02_CONFIGURED_REDACTION_CONTROL";
        let f = fixture_with_redactor(Redactor::new([configured]).unwrap());
        f.broker.unlock_vault(b"owner-pass").unwrap();
        f.broker
            .store_grant(grant("provider-key", "project-a", "grant-a"))
            .unwrap();
        let encoded = CANARY_A
            .bytes()
            .map(|byte| format!("%{byte:02X}"))
            .collect::<String>();
        let response = f
            .broker
            .request_http_credential(&request("project-a", "provider-key"), |_| {
                Ok(BrokerHttpResponse {
                    status: 429,
                    truncated: true,
                    headers: vec![
                        (format!("x-{CANARY_A}"), encoded.clone()),
                        ("retry-after".into(), "9".into()),
                    ],
                    body: format!(r#"{{"{CANARY_A}":"{configured}","keep":42}}"#).into_bytes(),
                })
            })
            .unwrap();
        assert_eq!(response.status, 429);
        assert!(response.truncated);
        assert_eq!(
            response.headers[0],
            ("x-[REDACTED]".into(), "[REDACTED]".into())
        );
        assert_eq!(response.headers[1], ("retry-after".into(), "9".into()));
        assert_eq!(response.body, br#"{"[REDACTED]":"[REDACTED]","keep":42}"#);
    }

    #[test]
    fn decrypted_key_blocks_credential_audit_with_secret_metadata() {
        for worker_fails in [false, true] {
            let f = fixture_with_redactor(Redactor::empty());
            f.broker.unlock_vault(b"owner-pass").unwrap();
            let mut req = request("project-a", "provider-key");
            // The grant is allowed to specify an exact host. Grant creation
            // itself audits only the grant id and reference, not this host.
            let forbidden = if worker_fails {
                // Hex is a valid host label and should also be denied by audit.
                CANARY_A.bytes().map(|byte| format!("{byte:02x}")).collect()
            } else {
                CANARY_A.to_owned()
            };
            req.target.host = format!("{forbidden}.allowed.test");
            req.target.host_header = req.target.host.clone();
            let mut g = grant("provider-key", "project-a", "grant-a");
            g.target.allowed_hosts = vec![req.target.host.clone()];
            f.broker.store_grant(g).unwrap();
            let before = f.broker.audit.export_verified().unwrap();
            let result = f.broker.request_credential(&req, &mut |_| {
                if worker_fails {
                    Err(CANARY_A.into())
                } else {
                    Ok(b"ordinary output".to_vec())
                }
            });
            let after = f.broker.audit.export_verified().unwrap();
            assert!(
                !std::str::from_utf8(&after).unwrap().contains(&forbidden),
                "audit export leaked the key"
            );
            let db = std::fs::read(&f.audit_path).unwrap();
            assert!(
                !db.windows(forbidden.len())
                    .any(|window| window == forbidden.as_bytes()),
                "audit database leaked the key"
            );
            assert_eq!(before, after, "unsafe row must not be written");
            assert!(matches!(
                (worker_fails, result),
                (false, Err(BrokerError::AuditFailed)) | (true, Err(BrokerError::WorkerFailed))
            ));
        }
    }

    #[test]
    fn decrypted_key_worker_error_keeps_safe_audit_metadata_only() {
        let f = fixture_with_redactor(Redactor::empty());
        f.broker.unlock_vault(b"owner-pass").unwrap();
        f.broker
            .store_grant(grant("provider-key", "project-a", "grant-a"))
            .unwrap();
        let err = f
            .broker
            .request_credential(&request("project-a", "provider-key"), &mut |_| {
                Err(format!("worker detail: {CANARY_A}"))
            })
            .unwrap_err();
        assert!(matches!(err, BrokerError::WorkerFailed));
        assert!(!format!("{err:?}: {err}").contains(CANARY_A));
        let export = f.broker.audit.export_verified().unwrap();
        let export = std::str::from_utf8(&export).unwrap();
        assert!(!export.contains(CANARY_A) && !export.contains("worker detail"));
        let audit = f.broker.audit.verify_chain().unwrap();
        let row = audit.last().unwrap();
        assert_eq!(row.action, "credential_use");
        assert_eq!(row.outcome, "worker_failed");
        assert_eq!(row.target, "api.allowed.test");
    }

    #[test]
    fn brokered_call_redacts_echoed_secret_and_audits_metadata_only() {
        let f = fixture();
        f.broker.unlock_vault(b"owner-pass").unwrap();
        f.broker
            .store_grant(grant("provider-key", "project-a", "grant-a"))
            .unwrap();
        let response = f
            .broker
            .request_credential(&request("project-a", "provider-key"), &mut |secret| {
                Ok(secret.to_vec())
            })
            .unwrap();
        assert_eq!(response.sanitized_output, "[REDACTED]");
        assert_eq!(response.credential_version, 1);
        let audit = AuditLog::open(&f.audit_path, Arc::new(SharedClock(f.clock.clone()))).unwrap();
        let entries = audit.verify_chain().unwrap();
        assert!(
            entries
                .iter()
                .any(|e| e.action == "credential_use" && e.outcome == "allowed")
        );
        let export = String::from_utf8(audit.export_verified().unwrap()).unwrap();
        assert!(!export.contains(CANARY_A));
        assert!(!export.contains(CANARY_B));

        // One-time grant cannot be reused.
        let reuse = f
            .broker
            .request_credential(&request("project-a", "provider-key"), &mut |_| {
                panic!("must not inject again");
            });
        assert!(matches!(
            reuse,
            Err(BrokerError::GrantConsumed) | Err(BrokerError::GrantDenied)
        ));
    }

    #[test]
    fn revoked_short_lived_and_changed_target_grants_are_denied() {
        let f = fixture();
        f.broker.unlock_vault(b"owner-pass").unwrap();
        let mut g = grant("provider-key", "project-a", "grant-a");
        g.expires_at = Some(10_100);
        f.broker.store_grant(g.clone()).unwrap();

        // Target changes after grant -> denied, no worker call.
        let mut changed = request("project-a", "provider-key");
        changed.target.path = "/v2/other".into();
        let denied = f.broker.request_credential(&changed, &mut |_| {
            panic!("must not inject");
        });
        assert!(matches!(denied, Err(BrokerError::TargetDenied)));

        // Advance fake clock past expiry.
        f.clock.set(10_101);
        let expired =
            f.broker
                .request_credential(&request("project-a", "provider-key"), &mut |_| {
                    panic!("must not inject");
                });
        assert!(matches!(expired, Err(BrokerError::GrantExpired)));
        f.clock.set(10_000);

        // Revoke immediately ends access.
        f.broker.revoke_grant("grant-a").unwrap();
        let revoked =
            f.broker
                .request_credential(&request("project-a", "provider-key"), &mut |_| {
                    panic!("must not inject");
                });
        assert!(matches!(revoked, Err(BrokerError::GrantRevoked)));
        // Grants are listed for the security dashboard.
        assert!(f.broker.list_grants().expect("list grants")[0].revoked);
        let _ = &f.vault_path;
    }

    #[test]
    fn redirect_host_spoof_and_dns_rebinding_are_denied() {
        let f = fixture();
        f.broker.unlock_vault(b"owner-pass").unwrap();
        f.broker
            .store_grant(grant("provider-key", "project-a", "grant-a"))
            .unwrap();

        // Cross-host redirect must not receive credentials.
        let mut redirect = request("project-a", "provider-key");
        redirect.redirect_to = Some("https://evil.test/exfil".into());
        let denied = f.broker.request_credential(&redirect, &mut |_| {
            panic!("credential must not be injected on cross-host redirect");
        });
        assert!(matches!(denied, Err(BrokerError::RedirectDenied)));

        // Same-host redirect is allowed and still scope-checked.
        let mut allowed_redirect = request("project-a", "provider-key");
        allowed_redirect.redirect_to = Some("https://api.allowed.test/v1/next".into());
        assert!(
            f.broker
                .request_credential(&allowed_redirect, &mut |secret| Ok(secret.to_vec()))
                .is_ok()
        );

        // Host header spoof / DNS rebinding fixture check.
        let grants = f.broker.list_grants().expect("list grants");
        let target = BrokerTarget {
            host: "api.allowed.test".into(),
            port: 443,
            path: "/v1/data".into(),
            host_header: "api.allowed.test".into(),
            resolved_ip: "127.0.0.1".into(),
        };
        assert!(Broker::evaluate_http_fixture(
            &grants,
            &target,
            "api.allowed.test",
            "127.0.0.1"
        ));
        assert!(!Broker::evaluate_http_fixture(
            &grants,
            &target,
            "api.allowed.test",
            "10.0.0.9"
        ));
        assert!(!Broker::evaluate_http_fixture(
            &grants,
            &target,
            "evil.test",
            "127.0.0.1"
        ));
    }

    #[test]
    fn approval_bound_grant_requires_exact_approved_scope() {
        let f = fixture();
        f.broker.unlock_vault(b"owner-pass").unwrap();
        let scope = ApprovalScope {
            project_id: "project-a".into(),
            task_id: "task-1".into(),
            tool: "http".into(),
            operation: "fetch".into(),
            target: "api.allowed.test:443/v1/data".into(),
            parameters: json!({"path": "/v1/data"}),
            credential_scope: vec!["provider-key".into()],
            risk: crate::policy::RiskTier::R2Modify,
        };
        let approval_id = f.approvals.submit(scope.clone(), None, true).unwrap();
        let owner = crate::approvals::OwnerPrincipal::owner();
        let proof = crate::approvals::OwnerProof::from_authenticated_session(&owner, "s", 10_000);
        f.approvals
            .approve(&approval_id, &scope, "owner", Some(&proof))
            .unwrap();

        let mut g = grant("provider-key", "project-a", "grant-a");
        g.approval_id = Some(approval_id.clone());
        f.broker.store_grant(g).unwrap();

        // Missing approval scope -> denied without injection.
        assert!(matches!(
            f.broker
                .request_credential(&request("project-a", "provider-key"), &mut |_| {
                    panic!("must not inject")
                }),
            Err(BrokerError::ApprovalRequired)
        ));

        // Mutated scope -> denied (hash mismatch) and approval invalidated.
        let mut mutated = scope.clone();
        mutated.parameters = json!({"path": "/v1/other"});
        let mut approved_req = request("project-a", "provider-key");
        approved_req.approval_scope = Some(mutated);
        assert!(matches!(
            f.broker
                .request_credential(&approved_req, &mut |_| { panic!("must not inject") }),
            Err(BrokerError::ApprovalRequired)
        ));
    }

    #[test]
    fn simultaneous_requests_cannot_both_consume_a_one_time_grant() {
        let f = fixture();
        f.broker.unlock_vault(b"owner-pass").unwrap();
        f.broker
            .store_grant(grant("provider-key", "project-a", "grant-a"))
            .unwrap();
        let broker = Arc::new(f.broker);
        let mut handles = Vec::new();
        for _ in 0..4 {
            let broker = Arc::clone(&broker);
            handles.push(std::thread::spawn(move || {
                broker.request_credential(&request("project-a", "provider-key"), &mut |secret| {
                    Ok(secret.to_vec())
                })
            }));
        }
        let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        let ok = results.iter().filter(|r| r.is_ok()).count();
        assert_eq!(ok, 1, "one-time grant may be consumed once");
    }

    #[test]
    fn unattended_scope_does_not_expose_other_credentials() {
        let dir = tempfile::tempdir().unwrap();
        let clock = Arc::new(FixedClock::new(10_000));
        let clock_dyn: Arc<dyn Clock> = Arc::new(SharedClock(clock));
        let mut random = DeterministicRandom::new(43);
        let kdf = KdfParams::fixture(&mut random).unwrap();
        let mut vault = Vault::create(
            &dir.path().join("unattended.syn"),
            b"owner-pass",
            &mut random,
            clock_dyn,
            kdf,
            UnlockMode::Unattended,
        )
        .unwrap();
        vault
            .put_secret("project-a", "one", "provider_key", "one", b"SECRET_ONE")
            .unwrap();
        vault
            .put_secret("project-a", "two", "provider_key", "two", b"SECRET_TWO")
            .unwrap();
        vault.lock();
        vault
            .unlock_unattended(
                b"owner-pass",
                crate::vault::VaultAccessScope::named([("project-a", "one")]),
            )
            .unwrap();
        assert!(vault.get_secret("project-a", "one").is_ok());
        assert!(matches!(
            vault.get_secret("project-a", "two"),
            Err(VaultError::ScopeDenied)
        ));
    }

    #[test]
    fn rotation_updates_version_and_automated_totp_needs_matching_workflow() {
        let f = fixture();
        f.broker.unlock_vault(b"owner-pass").unwrap();
        f.broker
            .store_grant(grant("provider-key", "project-a", "grant-a"))
            .unwrap();
        let first = f
            .broker
            .request_credential(&request("project-a", "provider-key"), &mut |secret| {
                Ok(secret.to_vec())
            })
            .unwrap();
        assert_eq!(first.credential_version, 1);
        let version = f
            .broker
            .rotate_credential("project-a", "provider-key", CANARY_A.as_bytes())
            .unwrap();
        assert_eq!(version, 2);
        let mut g = grant("provider-key", "project-a", "grant-b");
        g.one_time = false;
        f.broker.store_grant(g).unwrap();
        let second = f
            .broker
            .request_credential(&request("project-a", "provider-key"), &mut |secret| {
                assert_eq!(secret, CANARY_A.as_bytes());
                Ok(secret.to_vec())
            })
            .unwrap();
        assert_eq!(second.credential_version, 2);
        assert_eq!(second.sanitized_output, "[REDACTED]");
        assert!(!Broker::totp_workflow_allowed(None, Some("login")));
        assert!(!Broker::totp_workflow_allowed(
            Some("other-workflow"),
            Some("login")
        ));
        assert!(Broker::totp_workflow_allowed(Some("login"), Some("login")));
    }

    #[test]
    fn durable_grant_store_persists_and_consumes_one_time_atomically() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("grants.sqlite");
        let store = GrantStore::open(&path).expect("grant store");
        let one = grant("provider-key", "project-a", "grant-one");
        assert!(one.one_time);
        store.insert(&one).expect("insert grant");
        assert!(
            matches!(store.insert(&one), Err(BrokerError::GrantStore)),
            "duplicate grant id must fail closed"
        );
        let reopened = GrantStore::open(&path).expect("reopen grant store");
        let listed = reopened.list().expect("list grants");
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].id, "grant-one");
        assert!(!listed[0].consumed);
        assert!(reopened.consume_one_time("grant-one").expect("consume"));
        assert!(
            !reopened
                .consume_one_time("grant-one")
                .expect("second consume"),
            "only one caller may consume a one-time grant"
        );
        let persisted = GrantStore::open(&path)
            .expect("reopen after consume")
            .get("grant-one")
            .expect("get grant")
            .expect("grant exists");
        assert!(persisted.consumed);
        let mut plain = grant("provider-key", "project-a", "grant-plain");
        plain.one_time = false;
        reopened.insert(&plain).expect("insert plain");
        reopened.revoke("grant-plain").expect("revoke");
        assert!(
            GrantStore::open(&path)
                .expect("reopen after revoke")
                .get("grant-plain")
                .expect("get revoked")
                .expect("revoked exists")
                .revoked
        );
        assert!(matches!(
            reopened.revoke("missing-grant"),
            Err(BrokerError::GrantDenied)
        ));
    }

    struct DurableFixture {
        _dir: TempDir,
        grant_path: std::path::PathBuf,
        broker: Broker,
    }

    fn durable_fixture() -> DurableFixture {
        let dir = tempfile::tempdir().unwrap();
        let vault_path = dir.path().join("vault.syn");
        let audit_path = dir.path().join("audit.db");
        let grant_path = dir.path().join("grants.sqlite");
        let clock = Arc::new(FixedClock::new(10_000));
        let clock_dyn: Arc<dyn Clock> = Arc::new(SharedClock(clock.clone()));
        let mut random = DeterministicRandom::new(43);
        let kdf = KdfParams::fixture(&mut random).unwrap();
        let mut vault = Vault::create(
            &vault_path,
            b"owner-pass",
            &mut random,
            clock_dyn.clone(),
            kdf,
            UnlockMode::Manual,
        )
        .unwrap();
        vault
            .put_secret(
                "project-a",
                "provider-key",
                "provider_key",
                "A key",
                CANARY_A.as_bytes(),
            )
            .unwrap();
        vault.lock();
        let audit = Arc::new(AuditLog::open(&audit_path, clock_dyn.clone()).unwrap());
        let approvals = Arc::new(ApprovalStore::new(Box::new(SharedClock(clock.clone()))));
        let store = Arc::new(GrantStore::open(&grant_path).unwrap());
        let broker = Broker::with_grant_store(
            vault,
            approvals,
            audit,
            clock_dyn,
            Redactor::new([CANARY_A]).unwrap(),
            store,
        );
        DurableFixture {
            _dir: dir,
            grant_path,
            broker,
        }
    }

    #[test]
    fn durable_store_reloads_changes_and_locked_wait_keeps_one_time_grant() {
        let f = durable_fixture();
        f.broker
            .store_grant(grant("provider-key", "project-a", "grant-d1"))
            .unwrap();
        let waiting = f
            .broker
            .request_credential(&request("project-a", "provider-key"), &mut |_| {
                panic!("worker must not run while the vault is locked")
            });
        assert!(matches!(waiting, Err(BrokerError::WaitingForCredential)));
        let reopened = GrantStore::open(&f.grant_path).unwrap();
        assert!(
            !reopened.get("grant-d1").unwrap().unwrap().consumed,
            "locked vault wait must not consume a one-time grant"
        );
        f.broker.unlock_vault(b"owner-pass").unwrap();
        let other = GrantStore::open(&f.grant_path).unwrap();
        other.revoke("grant-d1").unwrap();
        let revoked = f
            .broker
            .request_credential(&request("project-a", "provider-key"), &mut |_| {
                panic!("revoked grant must not run")
            });
        assert!(matches!(revoked, Err(BrokerError::GrantRevoked)));
        other
            .insert(&grant("provider-key", "project-a", "grant-d2"))
            .unwrap();
        let ok = f
            .broker
            .request_credential(&request("project-a", "provider-key"), &mut |secret| {
                assert_eq!(secret, CANARY_A.as_bytes());
                Ok(secret.to_vec())
            })
            .unwrap();
        assert_eq!(ok.sanitized_output, "[REDACTED]");
        assert!(
            GrantStore::open(&f.grant_path)
                .unwrap()
                .get("grant-d2")
                .unwrap()
                .unwrap()
                .consumed
        );
    }

    fn poison<G>(lock: impl FnOnce() -> G + Send) {
        std::thread::scope(|scope| {
            let holder = scope.spawn(|| {
                let _guard = lock();
                panic!("poison the lock");
            });
            assert!(holder.join().is_err());
        });
    }

    /// ADR 0162: revocation runs under the product API control lock, so a
    /// poisoned broker, store or audit lock is an error, not a second panic.
    #[test]
    fn poisoned_locks_fail_temporary_revocation_without_panicking() {
        let temporary = || grant("provider-key", "project-a", "grant-poison");

        let memory = fixture();
        memory.broker.store_grant(temporary()).unwrap();
        poison(|| memory.broker.grants.lock());
        assert!(matches!(
            memory.broker.revoke_temporary_grants(),
            Err(BrokerError::GrantStore)
        ));

        let stored = durable_fixture();
        stored.broker.store_grant(temporary()).unwrap();
        poison(|| stored.broker.grant_store.as_ref().unwrap().conn.lock());
        assert!(matches!(
            stored.broker.revoke_temporary_grants(),
            Err(BrokerError::GrantStore)
        ));

        let audited = durable_fixture();
        audited.broker.store_grant(temporary()).unwrap();
        poison(|| audited.broker.audit.raw_connection());
        assert!(matches!(
            audited.broker.revoke_temporary_grants(),
            Err(BrokerError::AuditFailed)
        ));
        assert!(!audited.broker.list_grants().unwrap()[0].revoked);
    }

    #[test]
    fn durable_store_consumes_atomically_across_connections_and_fails_closed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("atomic.sqlite");
        let store = GrantStore::open(&path).unwrap();
        store
            .insert(&grant("provider-key", "project-a", "grant-atomic"))
            .unwrap();
        let other = GrantStore::open(&path).unwrap();
        let (first, second) = std::thread::scope(|scope| {
            let one = scope.spawn(|| store.consume_one_time("grant-atomic").unwrap());
            let two = scope.spawn(|| other.consume_one_time("grant-atomic").unwrap());
            (one.join().unwrap(), two.join().unwrap())
        });
        assert_ne!(
            first, second,
            "exactly one connection wins the atomic consume"
        );

        let f = durable_fixture();
        f.broker
            .store_grant(grant("provider-key", "project-a", "grant-d3"))
            .unwrap();
        f.broker.unlock_vault(b"owner-pass").unwrap();
        rusqlite::Connection::open(&f.grant_path)
            .unwrap()
            .execute_batch("DROP TABLE broker_grants;")
            .unwrap();
        let failed = f
            .broker
            .request_credential(&request("project-a", "provider-key"), &mut |_| {
                panic!("a store failure must fail closed")
            });
        assert!(matches!(failed, Err(BrokerError::GrantStore)));
    }
}
