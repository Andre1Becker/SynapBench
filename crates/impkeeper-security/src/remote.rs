use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::thread::JoinHandle;
use std::time::Duration;

use impkeeper_core::clock::Clock;
use impkeeper_core::ids::{RandomSource, SystemRandom};
use impkeeper_core::quota::{RouteScopeKind, valid_quota_window_label};
use impkeeper_core::redaction::Redactor;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use thiserror::Error;

use crate::audit::{AuditAction, AuditInput, AuditLog};
use crate::enrollment::generate_enrollment_token;
use crate::enrollment_store::EnrollmentTokenStore;
use crate::product_api::{
    PRODUCT_API_CONTRACT_VERSION, PRODUCT_APPROVAL_HASH_CHARS, PRODUCT_APPROVAL_KEYS,
    PRODUCT_APPROVAL_LIST_KEYS, PRODUCT_APPROVAL_LIST_LIMIT, PRODUCT_APPROVAL_RESPONSE_KEYS,
    PRODUCT_EMERGENCY_EFFECT_KEYS, PRODUCT_EMERGENCY_HALTED_TASK_KEYS,
    PRODUCT_EMERGENCY_REPORT_KEYS, PRODUCT_EMERGENCY_REPORT_LIMIT,
    PRODUCT_EMERGENCY_REPORT_RESPONSE_KEYS, PRODUCT_EMERGENCY_STOP_KEYS,
    PRODUCT_EMERGENCY_TRIGGER_KEYS, PRODUCT_ERROR_CURSOR_BINDING_MISMATCH,
    PRODUCT_ERROR_INVALID_BODY, PRODUCT_ERROR_INVALID_CURSOR, PRODUCT_ERROR_INVALID_QUERY,
    PRODUCT_ERROR_NOT_FOUND, PRODUCT_ERROR_OWNER_REQUIRED, PRODUCT_ERROR_RESULT_UNSUPPORTED,
    PRODUCT_ERROR_RESYNC_REQUIRED, PRODUCT_ERROR_SOURCE_UNAVAILABLE, PRODUCT_EVENT_KEYS,
    PRODUCT_EXTENSION_ACTIVATION_STATES, PRODUCT_EXTENSION_CREDENTIAL_LIMIT,
    PRODUCT_EXTENSION_CREDENTIAL_MAX_CHARS, PRODUCT_EXTENSION_DIGEST_CHARS,
    PRODUCT_EXTENSION_ID_MAX_CHARS, PRODUCT_EXTENSION_INSTALL_SCOPES,
    PRODUCT_EXTENSION_INSTALL_STATES, PRODUCT_EXTENSION_KEYS, PRODUCT_EXTENSION_NAME_MAX_CHARS,
    PRODUCT_EXTENSION_PERMISSION_KEYS, PRODUCT_EXTENSION_PERMISSION_KINDS,
    PRODUCT_EXTENSION_PERMISSION_LIMIT, PRODUCT_EXTENSION_REVIEW_STATES,
    PRODUCT_EXTENSION_TARGET_MAX_CHARS, PRODUCT_EXTENSION_TYPES, PRODUCT_EXTENSIONS_LIMIT,
    PRODUCT_EXTENSIONS_RESPONSE_KEYS, PRODUCT_FRAME_KEYS, PRODUCT_MAX_EMERGENCY_SELECTION,
    PRODUCT_MAX_EXPECTED_VERSION, PRODUCT_MAX_GOAL_CHARS, PRODUCT_MAX_NOTE_CHARS,
    PRODUCT_MAX_STEER_ITEMS, PRODUCT_MAX_STEP, PRODUCT_PIN_APPROVAL_ID_CHARS,
    PRODUCT_QUOTA_USAGE_LIMIT, PRODUCT_QUOTA_USAGE_RESPONSE_KEYS,
    PRODUCT_QUOTA_USAGE_SNAPSHOT_KEYS, PRODUCT_ROUTE_SCOPE_CLEAR_BODY_KEYS,
    PRODUCT_ROUTE_SCOPE_LIST_LIMIT, PRODUCT_ROUTE_SCOPE_LIST_RESPONSE_KEYS,
    PRODUCT_ROUTE_SCOPE_PIN_APPROVAL_CLEAR_BODY_KEYS,
    PRODUCT_ROUTE_SCOPE_PIN_APPROVAL_SET_BODY_KEYS, PRODUCT_ROUTE_SCOPE_PIN_MODEL_CHARS,
    PRODUCT_ROUTE_SCOPE_PIN_PROVIDER_CHARS, PRODUCT_ROUTE_SCOPE_PROVIDER_LIMIT,
    PRODUCT_ROUTE_SCOPE_PROVIDER_TOKEN_CHARS, PRODUCT_ROUTE_SCOPE_REF_CHARS,
    PRODUCT_ROUTE_SCOPE_SET_BODY_KEYS, PRODUCT_ROUTE_SCOPE_SETTING_KEYS,
    PRODUCT_ROUTE_SCOPE_WRITE_RESPONSE_KEYS, PRODUCT_SELECTION_TOKEN_MAX_CHARS,
    PRODUCT_TASK_ID_MAX_BYTES, PRODUCT_TASK_KEYS, PRODUCT_TASK_LIST_LIMIT,
    PRODUCT_WRITE_RESPONSE_KEYS, ProductApproval, ProductApprovalDecision,
    ProductApprovalDecisionRequest, ProductApprovalError, ProductApprovalPage,
    ProductApprovalSource, ProductControlAction, ProductControlError, ProductControlSource,
    ProductDataError, ProductDataSource, ProductEmergencyReport, ProductEvent,
    ProductExtensionsList, ProductPauseCheckpoint, ProductPinChangeApprovalDraft,
    ProductQuotaUsageList, ProductReplay, ProductRouteScopeList, ProductRouteScopeSetDraft,
    ProductRouteScopeSetting, ProductSteerUpdate, ProductTask, has_exact_keys,
    pin_change_approval_scope,
};

use crate::session_store::{SESSION_IDLE_TTL_SECONDS, SessionRecord, SessionStore, token_hash};
use crate::web_ui::{WEB_UI_CSP, WebUiAsset, WebUiBundle};

const SOCKET_TIMEOUT: Duration = Duration::from_secs(30);

/// Hard cap on tracked peers in the auth-failure map. A full map never evicts
/// a live entry; an untracked peer is denied instead (ADR 0161).
const AUTH_FAILURE_PEER_CAP: usize = 1024;
/// A peer is locked out by more than this many failures within the window.
const AUTH_FAILURE_LIMIT: usize = 10;
const AUTH_FAILURE_WINDOW_SECS: i64 = 60;

/// Drops expired timestamps and then peers without any left.
fn prune_auth_failures(failures: &mut HashMap<String, Vec<i64>>, now: i64) {
    failures.retain(|_, list| {
        list.retain(|t| now - *t < AUTH_FAILURE_WINDOW_SECS);
        !list.is_empty()
    });
}

/// The fixed lockout answer.
fn too_many_failures() -> HttpResponse {
    HttpResponse::json(429, json!({"error": "too many authentication failures"}))
}

pub const API_VERSION: &str = "v1";
pub const SESSION_COOKIE: &str = "impkeeper_session";
/// Browser lifetime of the pairing cookie (the 400-day browser maximum). The
/// server-side idle expiry decides how long a session really lives.
const SESSION_COOKIE_MAX_AGE_SECONDS: i64 = 400 * 24 * 60 * 60;
/// Fixed path that returns a paired browser its CSRF token after a reload.
const SESSION_PATH: &str = "/api/v1/auth/session";

#[derive(Debug, Error, PartialEq, Eq)]
pub enum RemoteError {
    #[error("bind mode must be selected explicitly")]
    ModeNotSelected,
    #[error("TLS is required for remote bind modes")]
    TlsRequired,
    #[error("TLS certificate is expired or not yet valid")]
    CertificateInvalid,
    #[error("wildcard bind requires explicit configuration with authentication and TLS")]
    WildcardBindRefused,
    #[error("reverse proxy mode requires trusted proxies, allowed hosts and a local bind")]
    ProxyConfigRequired,
    #[error("local socket mode requires a socket path")]
    SocketRequired,
    #[error("TLS configuration error")]
    TlsConfig,
    #[error("enrollment token store failed")]
    EnrollmentStore,
    #[error("session store failed")]
    SessionStore,
    #[error("bind failed: {0}")]
    Bind(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BindMode {
    LocalSocket,
    Loopback,
    Lan,
    PrivateNetwork,
    ReverseProxy,
}

#[derive(Debug, Clone)]
pub struct TlsConfig {
    pub cert_pem: PathBuf,
    pub key_pem: PathBuf,
}

#[derive(Debug, Clone)]
pub struct RemoteConfig {
    pub mode: Option<BindMode>,
    pub bind_addr: Option<SocketAddr>,
    pub tls: Option<TlsConfig>,
    pub trusted_proxies: Vec<IpAddr>,
    pub allowed_hosts: Vec<String>,
    pub allowed_origins: Vec<String>,
    /// Project scope granted to every newly enrolled device session. An empty
    /// list grants no project (fail closed); fixture configs set it explicitly.
    pub allowed_projects: Vec<String>,
    /// When true only `GET /health`, one-time enrollment and the read-only
    /// product API routes are served; every other authenticated route returns
    /// `403 {"error":"route_not_allowed"}`.
    pub product_read_only: bool,
    pub socket_path: Option<PathBuf>,
    pub allow_wildcard_with_tls: bool,
}

impl RemoteConfig {
    pub fn local_socket(path: PathBuf) -> Self {
        Self {
            mode: Some(BindMode::LocalSocket),
            bind_addr: None,
            tls: None,
            trusted_proxies: vec![],
            allowed_hosts: vec![],
            allowed_origins: vec![],
            allowed_projects: vec![],
            product_read_only: false,
            socket_path: Some(path),
            allow_wildcard_with_tls: false,
        }
    }

    pub fn loopback(addr: SocketAddr) -> Self {
        Self {
            mode: Some(BindMode::Loopback),
            bind_addr: Some(addr),
            tls: None,
            trusted_proxies: vec![],
            allowed_hosts: vec![],
            allowed_origins: vec![],
            allowed_projects: vec![],
            product_read_only: false,
            socket_path: None,
            allow_wildcard_with_tls: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StartupPlan {
    UnixSocket(PathBuf),
    Tcp {
        addr: SocketAddr,
        tls: bool,
        reverse_proxy: bool,
    },
}

/// True for the IPv4 unspecified address and for the IPv4-mapped IPv6
/// unspecified address (`::ffff:0.0.0.0`), which binds every IPv4 interface.
fn unspecified_bind(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_unspecified(),
        IpAddr::V6(v6) => {
            v6.is_unspecified()
                || v6
                    .to_ipv4_mapped()
                    .is_some_and(|mapped| mapped.is_unspecified())
        }
    }
}

/// True for multicast and IPv4 broadcast addresses, which are not unicast
/// LAN bind targets.
fn multicast_or_broadcast(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_multicast() || v4.is_broadcast(),
        IpAddr::V6(v6) => v6.is_multicast(),
    }
}

fn load_cert_validity(cert_pem: &Path, now: i64) -> Result<(), RemoteError> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert_pem)
        .map_err(|_| RemoteError::TlsConfig)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| RemoteError::TlsConfig)?;
    let first = certs.first().ok_or(RemoteError::TlsConfig)?;
    let (_, cert) =
        x509_parser::parse_x509_certificate(first.as_ref()).map_err(|_| RemoteError::TlsConfig)?;
    let not_before = cert.validity().not_before.timestamp();
    let not_after = cert.validity().not_after.timestamp();
    if now < not_before || now >= not_after {
        return Err(RemoteError::CertificateInvalid);
    }
    Ok(())
}

/// Startup validation (UI-03/UI-08): explicit mode, refusal of missing or
/// expired TLS in remote modes, refusal of wildcard binds without explicit
/// configuration, and strict reverse-proxy requirements.
pub fn validate_config(config: &RemoteConfig, now: i64) -> Result<StartupPlan, RemoteError> {
    let Some(mode) = config.mode else {
        return Err(RemoteError::ModeNotSelected);
    };
    match mode {
        BindMode::LocalSocket => {
            let Some(path) = &config.socket_path else {
                return Err(RemoteError::SocketRequired);
            };
            if path.exists() {
                let _ = std::fs::remove_file(path);
            }
            Ok(StartupPlan::UnixSocket(path.clone()))
        }
        BindMode::Loopback => {
            let addr = config
                .bind_addr
                .ok_or(RemoteError::Bind("missing addr".into()))?;
            if !addr.ip().is_loopback() {
                return Err(RemoteError::Bind(
                    "loopback mode requires loopback address".into(),
                ));
            }
            let tls = config.tls.is_some();
            if let Some(tls) = &config.tls {
                load_cert_validity(&tls.cert_pem, now)?;
            }
            Ok(StartupPlan::Tcp {
                addr,
                tls,
                reverse_proxy: false,
            })
        }
        BindMode::Lan | BindMode::PrivateNetwork => {
            let addr = config
                .bind_addr
                .ok_or(RemoteError::Bind("missing addr".into()))?;
            let Some(tls) = &config.tls else {
                return Err(RemoteError::TlsRequired);
            };
            load_cert_validity(&tls.cert_pem, now)?;
            if unspecified_bind(addr.ip()) && !config.allow_wildcard_with_tls {
                return Err(RemoteError::WildcardBindRefused);
            }
            if multicast_or_broadcast(addr.ip()) {
                return Err(RemoteError::Bind("non-unicast bind address".into()));
            }
            Ok(StartupPlan::Tcp {
                addr,
                tls: true,
                reverse_proxy: false,
            })
        }
        BindMode::ReverseProxy => {
            if config.trusted_proxies.is_empty() || config.allowed_hosts.is_empty() {
                return Err(RemoteError::ProxyConfigRequired);
            }
            let addr = config.bind_addr.ok_or(RemoteError::ProxyConfigRequired)?;
            if !addr.ip().is_loopback() {
                return Err(RemoteError::ProxyConfigRequired);
            }
            Ok(StartupPlan::Tcp {
                addr,
                tls: false,
                reverse_proxy: true,
            })
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Owner,
    Member,
}

/// One paired device as seen by the request handlers. The raw session token is
/// never kept; the CSRF token is derived from it per request.
#[derive(Debug, Clone)]
struct Session {
    id: String,
    device_id: String,
    role: Role,
    expires_at: i64,
    revoked: bool,
    allowed_projects: Vec<String>,
}

impl Session {
    fn from_record(record: SessionRecord) -> Self {
        Self {
            id: record.session_id,
            device_id: record.device_id,
            role: if record.role == "owner" {
                Role::Owner
            } else {
                Role::Member
            },
            expires_at: record.expires_at,
            revoked: record.revoked,
            allowed_projects: record.allowed_projects,
        }
    }

    fn is_active(&self, now: i64) -> bool {
        !self.revoked && now < self.expires_at
    }
}

/// CSRF token of a session: derived from the `HttpOnly` cookie value, so it is
/// recoverable after a reload or restart without being stored.
fn csrf_for(session_token: &str) -> String {
    format!(
        "csrf-{}",
        token_hash(&format!("impkeeper-csrf-v1:{session_token}"))
    )
}

fn cookie_token(request: &HttpRequest) -> String {
    request
        .header("cookie")
        .and_then(|cookie| {
            cookie.split(';').find_map(|part| {
                part.trim()
                    .strip_prefix(&format!("{SESSION_COOKIE}="))
                    .map(str::to_string)
            })
        })
        .unwrap_or_default()
}

fn session_cookie(shared: &Shared, token: &str) -> (String, String) {
    let secure = matches!(
        shared.plan,
        StartupPlan::Tcp { tls: true, .. }
            | StartupPlan::Tcp {
                reverse_proxy: true,
                ..
            }
    );
    (
        "Set-Cookie".into(),
        format!(
            "{SESSION_COOKIE}={token}; HttpOnly; {}SameSite=Strict; Path=/; Max-Age={SESSION_COOKIE_MAX_AGE_SECONDS}",
            if secure { "Secure; " } else { "" }
        ),
    )
}

fn source_unavailable() -> HttpResponse {
    HttpResponse::json(503, json!({"error": "source_unavailable"}))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StreamEvent {
    pub seq: u64,
    pub project_id: String,
    pub task_id: String,
    pub payload: Value,
}

#[derive(Debug, Clone)]
pub struct InteractiveGrant {
    pub session_id: String,
    pub project_id: String,
    pub scope: String,
    pub revoked: bool,
}

struct Shared {
    config: RemoteConfig,
    plan: StartupPlan,
    clock: Arc<dyn Clock>,
    audit: Arc<AuditLog>,
    redactor: Redactor,
    enrollment_tokens: Mutex<Vec<String>>,
    enrollment_store: Option<Arc<EnrollmentTokenStore>>,
    sessions: Arc<SessionStore>,
    events: Mutex<Vec<StreamEvent>>,
    next_event_seq: Mutex<u64>,
    stream_cv: Condvar,
    interactive_grants: Mutex<HashMap<String, InteractiveGrant>>,
    control_state: Mutex<HashMap<(String, String), u32>>,
    auth_failures: Mutex<HashMap<String, Vec<i64>>>,
    /// Held by enrollment across lockout check, token
    /// comparison and failure record, so parallel guesses cannot outrun the
    /// lockout. Never taken while another lock is held.
    secret_attempts: Mutex<()>,
    shutdown: AtomicBool,
    next_id: Mutex<u64>,
    /// Optional durable product data source (WP13 product API). When
    /// absent, the original in-memory fixture event source is used unchanged.
    product: Option<Arc<dyn ProductDataSource>>,
    /// Optional durable product control source (WP13 contract versions 2 and 3
    /// write routes). When
    /// absent, the write routes are unavailable and the fixture control route
    /// keeps its unchanged behaviour.
    product_control: Option<Arc<dyn ProductControlSource>>,
    /// Optional contract-version-4 approval inbox and decision source over the
    /// WP02 `ApprovalStore`. When absent, the approval routes answer
    /// `503 source_unavailable`.
    product_approvals: Option<Arc<dyn ProductApprovalSource>>,
    /// Optional web UI bundle (ADR 0156), attached once after start.
    web_ui: OnceLock<Arc<WebUiBundle>>,
    /// Per-read and per-write timeout of accepted TCP sockets. Always
    /// [`SOCKET_TIMEOUT`]; only tests of this module shorten it.
    socket_timeout_ms: AtomicU64,
}

impl Shared {
    fn audit(
        &self,
        project: Option<&str>,
        actor: &str,
        action: AuditAction,
        target: &str,
        outcome: &str,
        detail: Value,
    ) {
        let _ = self.audit.append(AuditInput {
            project_id: project.map(str::to_string),
            actor: actor.to_string(),
            action,
            target: target.to_string(),
            outcome: outcome.to_string(),
            detail,
        });
    }

    /// The session of a cookie value; `Err` when the store cannot be read.
    /// A stored session never reaches a project the running service no longer
    /// serves: its scope is narrowed to the configured one.
    fn session_by_token(&self, token: &str) -> Result<Option<Session>, ()> {
        let record = self
            .sessions
            .by_token_hash(&token_hash(token))
            .map_err(|_| ())?;
        Ok(record.map(|record| {
            let mut session = Session::from_record(record);
            session
                .allowed_projects
                .retain(|project| self.config.allowed_projects.contains(project));
            session
        }))
    }

    /// Re-read on every check, so a revocation (also one by the operator CLI
    /// in another process) closes open streams. Fails closed.
    fn session_active(&self, id: &str, now: i64) -> bool {
        matches!(
            self.sessions.by_id(id),
            Ok(Some(record)) if !record.revoked && now < record.expires_at
        )
    }

    /// Records one failure; true when the peer is now locked out. Only the
    /// newest `AUTH_FAILURE_LIMIT + 1` timestamps are kept, which decides the
    /// sliding window exactly in constant space.
    fn record_auth_failure(&self, peer: &str, now: i64) -> bool {
        let mut failures = self.auth_failures.lock().expect("auth failure lock");
        prune_auth_failures(&mut failures, now);
        if failures.len() >= AUTH_FAILURE_PEER_CAP && !failures.contains_key(peer) {
            return true;
        }
        let list = failures.entry(peer.to_string()).or_default();
        list.push(now);
        if list.len() > AUTH_FAILURE_LIMIT + 1 {
            list.remove(0);
        }
        list.len() > AUTH_FAILURE_LIMIT
    }

    /// True when the peer is currently locked out, or is untracked while the
    /// map is full (its failures could not be counted). Checked before any
    /// token or secret comparison so a locked-out peer gets no oracle.
    fn auth_locked_out(&self, peer: &str, now: i64) -> bool {
        let mut failures = self.auth_failures.lock().expect("auth failure lock");
        prune_auth_failures(&mut failures, now);
        match failures.get(peer) {
            Some(list) => list.len() > AUTH_FAILURE_LIMIT,
            None => failures.len() >= AUTH_FAILURE_PEER_CAP,
        }
    }

    /// The fixed lockout refusal, audited with the fixed `auth_lockout`
    /// reason (metadata only, never a token or secret).
    fn lockout_response(&self, actor: &str, target: &str) -> HttpResponse {
        self.audit(
            None,
            actor,
            AuditAction::AuthFailure,
            target,
            "denied",
            json!({"reason": "auth_lockout"}),
        );
        too_many_failures()
    }
}

/// Running remote boundary. Drop or call `shutdown` to stop the accept loop.
pub struct RunningServer {
    pub plan: StartupPlan,
    shared: Arc<Shared>,
    handle: Option<JoinHandle<()>>,
}

impl RunningServer {
    pub fn address(&self) -> Option<SocketAddr> {
        match &self.plan {
            StartupPlan::Tcp { addr, .. } => Some(*addr),
            StartupPlan::UnixSocket(_) => None,
        }
    }

    pub fn socket_path(&self) -> Option<&Path> {
        match &self.plan {
            StartupPlan::UnixSocket(path) => Some(path),
            StartupPlan::Tcp { .. } => None,
        }
    }

    /// Serve a web UI bundle from this TCP boundary (ADR 0156). Returns
    /// `false` without effect on a Unix socket or when one is already attached.
    pub fn attach_web_ui(&self, bundle: Arc<WebUiBundle>) -> bool {
        matches!(self.plan, StartupPlan::Tcp { .. }) && self.shared.web_ui.set(bundle).is_ok()
    }

    pub fn shutdown(mut self) {
        self.shared.shutdown.store(true, Ordering::SeqCst);
        self.shared.stream_cv.notify_all();
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for RunningServer {
    fn drop(&mut self) {
        self.shared.shutdown.store(true, Ordering::SeqCst);
        self.shared.stream_cv.notify_all();
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

pub fn start_server(
    config: RemoteConfig,
    clock: Arc<dyn Clock>,
    audit: Arc<AuditLog>,
    redactor: Redactor,
    enrollment_token: String,
) -> Result<RunningServer, RemoteError> {
    start_server_with_product(
        config,
        clock,
        audit,
        redactor,
        enrollment_token,
        None,
        None,
        None,
        None,
        None,
    )
}

/// Start the remote boundary with a durable product data source backing the
/// read-only product API routes (task list, task detail, event stream).
#[allow(clippy::too_many_arguments)]
pub fn start_server_with_product_data(
    config: RemoteConfig,
    clock: Arc<dyn Clock>,
    audit: Arc<AuditLog>,
    redactor: Redactor,
    enrollment_token: String,
    product: Arc<dyn ProductDataSource>,
    enrollment_store: Option<Arc<EnrollmentTokenStore>>,
    session_store: Option<Arc<SessionStore>>,
) -> Result<RunningServer, RemoteError> {
    start_server_with_product(
        config,
        clock,
        audit,
        redactor,
        enrollment_token,
        Some(product),
        None,
        None,
        enrollment_store,
        session_store,
    )
}

/// Start the remote boundary with a durable product data source, the optional
/// durable product control source (contract versions 2 and 3 write routes) and
/// the optional contract-version-4 approval inbox and decision source.
#[allow(clippy::too_many_arguments)]
pub fn start_server_with_product_api(
    config: RemoteConfig,
    clock: Arc<dyn Clock>,
    audit: Arc<AuditLog>,
    redactor: Redactor,
    enrollment_token: String,
    product: Arc<dyn ProductDataSource>,
    product_control: Option<Arc<dyn ProductControlSource>>,
    product_approvals: Option<Arc<dyn ProductApprovalSource>>,
    enrollment_store: Option<Arc<EnrollmentTokenStore>>,
    session_store: Option<Arc<SessionStore>>,
) -> Result<RunningServer, RemoteError> {
    start_server_with_product(
        config,
        clock,
        audit,
        redactor,
        enrollment_token,
        Some(product),
        product_control,
        product_approvals,
        enrollment_store,
        session_store,
    )
}

#[allow(clippy::too_many_arguments)]
fn start_server_with_product(
    config: RemoteConfig,
    clock: Arc<dyn Clock>,
    audit: Arc<AuditLog>,
    redactor: Redactor,
    enrollment_token: String,
    product: Option<Arc<dyn ProductDataSource>>,
    product_control: Option<Arc<dyn ProductControlSource>>,
    product_approvals: Option<Arc<dyn ProductApprovalSource>>,
    enrollment_store: Option<Arc<EnrollmentTokenStore>>,
    session_store: Option<Arc<SessionStore>>,
) -> Result<RunningServer, RemoteError> {
    let now = clock.now_unix_seconds();
    let plan = validate_config(&config, now)?;
    let sessions = match session_store {
        Some(store) => store,
        None => Arc::new(SessionStore::in_memory().map_err(|_| RemoteError::SessionStore)?),
    };
    // A one-time token that already paired a device stays consumed across
    // restarts and across adding or removing the enrollment token store.
    let bootstrap_used = sessions
        .enrollment_token_used(&enrollment_token)
        .map_err(|_| RemoteError::SessionStore)?;
    if let Some(store) = &enrollment_store
        && !bootstrap_used
    {
        // Import the bootstrap token only when its hash is unknown; a consumed
        // or revoked hash stays recorded across restarts.
        store
            .import_pending_if_unknown(&enrollment_token, now)
            .map_err(|_| RemoteError::EnrollmentStore)?;
    }
    let tokens = if bootstrap_used {
        Vec::new()
    } else {
        vec![enrollment_token]
    };
    let next_id = sessions
        .next_sequence()
        .map_err(|_| RemoteError::SessionStore)?;
    let shared = Arc::new(Shared {
        config,
        plan: plan.clone(),
        clock,
        audit,
        redactor,
        enrollment_tokens: Mutex::new(tokens),
        enrollment_store,
        sessions,
        events: Mutex::new(Vec::new()),
        next_event_seq: Mutex::new(1),
        stream_cv: Condvar::new(),
        interactive_grants: Mutex::new(HashMap::new()),
        control_state: Mutex::new(HashMap::new()),
        auth_failures: Mutex::new(HashMap::new()),
        secret_attempts: Mutex::new(()),
        shutdown: AtomicBool::new(false),
        next_id: Mutex::new(next_id),
        product,
        product_control,
        product_approvals,
        web_ui: OnceLock::new(),
        socket_timeout_ms: AtomicU64::new(SOCKET_TIMEOUT.as_millis() as u64),
    });
    match &plan {
        StartupPlan::UnixSocket(path) => {
            let listener =
                UnixListener::bind(path).map_err(|e| RemoteError::Bind(e.to_string()))?;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
                .map_err(|e| RemoteError::Bind(e.to_string()))?;
            listener
                .set_nonblocking(true)
                .map_err(|e| RemoteError::Bind(e.to_string()))?;
            let shared_thread = Arc::clone(&shared);
            let handle = std::thread::spawn(move || {
                while !shared_thread.shutdown.load(Ordering::SeqCst) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            let shared = Arc::clone(&shared_thread);
                            std::thread::spawn(move || {
                                handle_connection(shared, Connection::Unix(stream), None);
                            });
                        }
                        Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(2));
                        }
                        Err(_) => break,
                    }
                }
            });
            Ok(RunningServer {
                plan,
                shared,
                handle: Some(handle),
            })
        }
        StartupPlan::Tcp {
            addr,
            tls,
            reverse_proxy,
        } => {
            let listener = TcpListener::bind(addr).map_err(|e| RemoteError::Bind(e.to_string()))?;
            let bound = listener
                .local_addr()
                .map_err(|e| RemoteError::Bind(e.to_string()))?;
            listener
                .set_nonblocking(true)
                .map_err(|e| RemoteError::Bind(e.to_string()))?;
            let tls_config = if *tls {
                let tls_cfg = shared.config.tls.as_ref().ok_or(RemoteError::TlsRequired)?;
                let _ = ring_provider().install_default();
                let certs = CertificateDer::pem_file_iter(&tls_cfg.cert_pem)
                    .map_err(|_| RemoteError::TlsConfig)?
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|_| RemoteError::TlsConfig)?;
                let key = PrivateKeyDer::from_pem_file(&tls_cfg.key_pem)
                    .map_err(|_| RemoteError::TlsConfig)?;
                let provider = Arc::new(ring_provider());
                let cfg = rustls::ServerConfig::builder_with_provider(provider)
                    .with_safe_default_protocol_versions()
                    .map_err(|_| RemoteError::TlsConfig)?
                    .with_no_client_auth()
                    .with_single_cert(certs, key)
                    .map_err(|_| RemoteError::TlsConfig)?;
                Some(Arc::new(cfg))
            } else {
                None
            };
            let plan = StartupPlan::Tcp {
                addr: bound,
                tls: *tls,
                reverse_proxy: *reverse_proxy,
            };
            let mut shared = shared;
            let shared_mut = Arc::get_mut(&mut shared).expect("single owner before spawn");
            shared_mut.plan = plan.clone();
            let shared_thread = Arc::clone(&shared);
            let handle = std::thread::spawn(move || {
                while !shared_thread.shutdown.load(Ordering::SeqCst) {
                    match listener.accept() {
                        Ok((stream, peer)) => {
                            let shared = Arc::clone(&shared_thread);
                            let tls_config = tls_config.clone();
                            std::thread::spawn(move || {
                                // A silent or non-reading peer must not hold
                                // its thread forever (set before any TLS wrap).
                                let timeout = Duration::from_millis(
                                    shared.socket_timeout_ms.load(Ordering::SeqCst),
                                );
                                if stream.set_nodelay(true).is_err()
                                    || stream.set_read_timeout(Some(timeout)).is_err()
                                    || stream.set_write_timeout(Some(timeout)).is_err()
                                {
                                    return;
                                }
                                if let Some(cfg) = tls_config {
                                    let _ = ring_provider().install_default();
                                    let conn = match rustls::ServerConnection::new(cfg) {
                                        Ok(c) => c,
                                        Err(_) => return,
                                    };
                                    let tls_stream = rustls::StreamOwned::new(conn, stream);
                                    handle_connection(
                                        shared,
                                        Connection::Tls(tls_stream),
                                        Some(peer.ip()),
                                    );
                                } else {
                                    handle_connection(
                                        shared,
                                        Connection::Plain(stream),
                                        Some(peer.ip()),
                                    );
                                }
                            });
                        }
                        Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(2));
                        }
                        Err(_) => break,
                    }
                }
            });
            Ok(RunningServer {
                plan,
                shared,
                handle: Some(handle),
            })
        }
    }
}

#[allow(clippy::large_enum_variant)]
enum Connection {
    Plain(TcpStream),
    Tls(rustls::StreamOwned<rustls::ServerConnection, TcpStream>),
    Unix(UnixStream),
}

impl Read for Connection {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Connection::Plain(s) => s.read(buf),
            Connection::Tls(s) => s.read(buf),
            Connection::Unix(s) => s.read(buf),
        }
    }
}

impl Write for Connection {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            Connection::Plain(s) => s.write(buf),
            Connection::Tls(s) => s.write(buf),
            Connection::Unix(s) => s.write(buf),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Connection::Plain(s) => s.flush(),
            Connection::Tls(s) => s.flush(),
            Connection::Unix(s) => s.flush(),
        }
    }
}

struct HttpRequest {
    method: String,
    path: String,
    query: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

impl HttpRequest {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).map(String::as_str)
    }
}

struct HttpResponse {
    status: u16,
    body: Vec<u8>,
    extra_headers: Vec<(String, String)>,
}

impl HttpResponse {
    fn json(status: u16, value: Value) -> Self {
        Self {
            status,
            body: serde_json::to_vec(&value).unwrap_or_else(|_| b"{}".to_vec()),
            extra_headers: vec![("Content-Type".into(), "application/json".into())],
        }
    }

    fn status(status: u16) -> Self {
        Self {
            status,
            body: Vec::new(),
            extra_headers: vec![],
        }
    }
}

fn read_request(stream: &mut Connection) -> Option<HttpRequest> {
    let mut reader = BufReader::new(stream);
    let mut request_line = String::new();
    if reader.read_line(&mut request_line).ok()? == 0 {
        return None;
    }
    let mut parts = request_line.split_whitespace();
    let method = parts.next()?.to_string();
    let target = parts.next()?.to_string();
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (target, String::new()),
    };
    let mut headers = HashMap::new();
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).ok()? == 0 {
            break;
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if trimmed.len() > 8192 {
            return None;
        }
        if let Some((name, value)) = trimmed.split_once(':') {
            headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_string());
        }
    }
    let content_length: usize = headers
        .get("content-length")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    if content_length > 65_536 {
        return None;
    }
    let mut body = vec![0u8; content_length];
    if content_length > 0 {
        reader.read_exact(&mut body).ok()?;
    }
    Some(HttpRequest {
        method,
        path,
        query,
        headers,
        body,
    })
}

fn write_response(stream: &mut Connection, response: &HttpResponse) -> std::io::Result<()> {
    let reason = match response.status {
        200 => "OK",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        413 => "Payload Too Large",
        429 => "Too Many Requests",
        503 => "Service Unavailable",
        _ => "Error",
    };
    let mut head = format!(
        "HTTP/1.1 {} {}\r\nContent-Length: {}\r\nConnection: close\r\n",
        response.status,
        reason,
        response.body.len()
    );
    for (k, v) in &response.extra_headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes())?;
    stream.write_all(&response.body)?;
    stream.flush()
}

fn query_param(query: &str, key: &str) -> bool {
    query
        .split('&')
        .any(|pair| pair.split_once('=').is_some_and(|(k, _)| k == key) || pair == key)
}

/// Tokens in URLs are always rejected.
fn has_url_token(query: &str) -> bool {
    ["token", "session", "cookie", "access_token"]
        .iter()
        .any(|key| query_param(query, key))
}

/// Reverse-proxy mode only: the peer must be a trusted proxy and `Host` must be
/// allowed. Other modes apply no host check.
fn proxy_host_allowed(shared: &Shared, request: &HttpRequest, peer: Option<IpAddr>) -> bool {
    if !matches!(
        shared.plan,
        StartupPlan::Tcp {
            reverse_proxy: true,
            ..
        }
    ) {
        return true;
    }
    let host = request.header("host").unwrap_or_default();
    peer.is_some_and(|ip| shared.config.trusted_proxies.contains(&ip))
        && shared
            .config
            .allowed_hosts
            .iter()
            .any(|allowed| allowed.eq_ignore_ascii_case(host))
}

/// `target` is the audit target; anonymous callers must not choose it freely.
fn refuse_proxy_host(shared: &Shared, actor: &str, target: &str) -> HttpResponse {
    shared.audit(
        None,
        actor,
        AuditAction::BlockedAction,
        target,
        "denied",
        json!({"reason": "untrusted_proxy_or_host"}),
    );
    HttpResponse::json(403, json!({"error": "host or proxy not allowed"}))
}

/// The bundle file answering this request without a session, if any. `/health`
/// and `/api` are never looked up.
fn web_ui_asset<'a>(shared: &'a Shared, request: &HttpRequest) -> Option<&'a WebUiAsset> {
    let path = request.path.as_str();
    if request.method != "GET"
        || path == "/health"
        || path == "/api"
        || path.starts_with("/api/")
        || has_url_token(&request.query)
    {
        return None;
    }
    shared.web_ui.get()?.asset(path)
}

/// Writes the borrowed bundle bytes without copying them per request.
fn write_asset(stream: &mut Connection, path: &str, asset: &WebUiAsset) -> std::io::Result<()> {
    let cache = if path.starts_with("/assets/") {
        "public, max-age=31536000, immutable"
    } else {
        "no-store"
    };
    let head = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\nContent-Type: {}\r\nCache-Control: {cache}\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\nX-Frame-Options: DENY\r\nCross-Origin-Resource-Policy: same-origin\r\nContent-Security-Policy: {WEB_UI_CSP}\r\n\r\n",
        asset.bytes.len(),
        asset.content_type,
    );
    stream.write_all(head.as_bytes())?;
    stream.write_all(&asset.bytes)?;
    stream.flush()
}

struct AuthOutcome {
    session: Session,
}

fn authenticate(
    shared: &Shared,
    request: &HttpRequest,
    peer: Option<IpAddr>,
    peer_str: &str,
    require_csrf: bool,
    is_stream: bool,
) -> Result<AuthOutcome, HttpResponse> {
    let now = shared.clock.now_unix_seconds();
    if has_url_token(&request.query) {
        shared.audit(
            None,
            peer_str,
            AuditAction::AuthFailure,
            "url-token",
            "denied",
            json!({"reason": "token_in_url"}),
        );
        return Err(HttpResponse::json(
            400,
            json!({"error": "tokens in URL are not accepted"}),
        ));
    }
    let token = cookie_token(request);
    let found = if token.is_empty() {
        None
    } else {
        shared
            .session_by_token(&token)
            .map_err(|()| source_unavailable())?
    };
    let Some(session) = found else {
        let locked_out = shared.record_auth_failure(peer_str, now);
        shared.audit(
            None,
            peer_str,
            AuditAction::AuthFailure,
            request.path.as_str(),
            "denied",
            json!({"reason": "missing_or_invalid_session"}),
        );
        if locked_out {
            return Err(too_many_failures());
        }
        return Err(HttpResponse::json(
            401,
            json!({"error": "authentication required"}),
        ));
    };
    if !session.is_active(now) {
        shared.audit(
            None,
            &session.device_id,
            AuditAction::AuthFailure,
            request.path.as_str(),
            "denied",
            json!({"reason": "session_revoked_or_expired"}),
        );
        return Err(HttpResponse::json(
            401,
            json!({"error": "session expired or revoked"}),
        ));
    }

    // Only trusted proxies may supply host/forwarded headers; untrusted
    // spoofed headers are ignored and fail host validation.
    if !proxy_host_allowed(shared, request, peer) {
        let host = request.header("host").unwrap_or_default();
        return Err(refuse_proxy_host(shared, &session.device_id, host));
    }

    // Origin + CSRF on state-changing requests and stream subscriptions.
    if require_csrf {
        let origin = request.header("origin").unwrap_or_default();
        let origin_ok = shared
            .config
            .allowed_origins
            .iter()
            .any(|o| o.eq_ignore_ascii_case(origin));
        // A same-origin browser GET stream subscription carries no `Origin`
        // header; browsers send `Sec-Fetch-Site: same-origin` instead and page
        // JavaScript cannot set either header. Accept that signal only on GET
        // stream paths and only together with the session CSRF token;
        // state-changing requests keep requiring an allowlisted `Origin`
        // (browsers always send it on non-GET requests), and a present Origin
        // must still be allowlisted.
        let same_origin_browser = origin.is_empty()
            && is_stream
            && request
                .header("sec-fetch-site")
                .is_some_and(|site| site.eq_ignore_ascii_case("same-origin"));
        let csrf = request.header("x-csrf-token").unwrap_or_default();
        if !(origin_ok || same_origin_browser) || csrf != csrf_for(&token) {
            shared.audit(
                None,
                &session.device_id,
                AuditAction::BlockedAction,
                request.path.as_str(),
                "denied",
                json!({"reason": "csrf_or_origin_invalid"}),
            );
            return Err(HttpResponse::json(
                403,
                json!({"error": "csrf or origin check failed"}),
            ));
        }
    }
    // The idle expiry slides with use, only for requests that passed the checks
    // above; written at most once a minute. A revocation that raced this
    // request refuses it.
    let expires_at = now + SESSION_IDLE_TTL_SECONDS;
    let own = request.path != SESSION_PATH || from_own_page(shared, request);
    if own && expires_at - session.expires_at >= 60 {
        match shared.sessions.touch(&session.id, expires_at) {
            Ok(true) => {}
            Ok(false) => {
                return Err(HttpResponse::json(
                    401,
                    json!({"error": "session expired or revoked"}),
                ));
            }
            Err(_) => return Err(source_unavailable()),
        }
    }

    Ok(AuthOutcome { session })
}

fn is_product_read_path(path: &str) -> bool {
    let segments: Vec<&str> = path
        .split('/')
        .filter(|segment| !segment.is_empty())
        .collect();
    matches!(
        segments.as_slice(),
        ["api", "v1", "projects", _, "tasks"]
            | ["api", "v1", "projects", _, "tasks", _]
            | ["api", "v1", "projects", _, "tasks", _, "events"]
            | ["api", "v1", "projects", _, "tasks", _, "results", _]
            | ["api", "v1", "projects", _, "route-scope"]
            | ["api", "v1", "projects", _, "quota-usage"]
            | ["api", "v1", "projects", _, "extensions"]
            | ["api", "v1", "emergency-stop"]
            | ["api", "v1", "auth", "session"]
    )
}

/// A browser marks a request of the service's own page `Sec-Fetch-Site:
/// same-origin` (page scripts cannot set it); without the header an allowlisted
/// `Origin` is required.
fn from_own_page(shared: &Shared, request: &HttpRequest) -> bool {
    match request.header("sec-fetch-site") {
        Some(site) => site.eq_ignore_ascii_case("same-origin"),
        None => request.header("origin").is_some_and(|origin| {
            shared
                .config
                .allowed_origins
                .iter()
                .any(|o| o.eq_ignore_ascii_case(origin))
        }),
    }
}

/// Returns the paired browser its CSRF token, readable only by the service's
/// own page. No CORS header is ever sent, and no cookie, so a late answer
/// cannot replace a newer pairing.
fn handle_session_recovery(
    shared: &Shared,
    request: &HttpRequest,
    auth: &AuthOutcome,
) -> HttpResponse {
    let allowed = from_own_page(shared, request);
    if !allowed {
        shared.audit(
            None,
            &auth.session.device_id,
            AuditAction::BlockedAction,
            SESSION_PATH,
            "denied",
            json!({"reason": "cross_site_refused"}),
        );
        return HttpResponse::json(403, json!({"error": "csrf or origin check failed"}));
    }
    let token = cookie_token(request);
    let mut response = HttpResponse::json(
        200,
        json!({
            "session_id": auth.session.id,
            "csrf_token": csrf_for(&token),
            "projects": auth.session.allowed_projects,
        }),
    );
    response
        .extra_headers
        .push(("Cache-Control".into(), "no-store".into()));
    response
}

fn handle_connection(shared: Arc<Shared>, mut stream: Connection, peer: Option<IpAddr>) {
    let peer_str = peer
        .map(|ip| ip.to_string())
        .unwrap_or_else(|| "local".into());
    let Some(request) = read_request(&mut stream) else {
        return;
    };
    // Health is the only unauthenticated endpoint and returns no data.
    if request.method == "GET" && request.path == "/health" {
        let response = HttpResponse::json(200, json!({"status": "ok", "api_version": API_VERSION}));
        let _ = write_response(&mut stream, &response);
        return;
    }

    // Enrollment is unauthenticated except for the one-time token header. In
    // reverse-proxy mode it must pass the same proxy/host allowlist as
    // authenticated routes and static assets before the token is looked at
    // (ADR 0161); the peer lockout is checked inside handle_enroll before any
    // token comparison.
    if request.method == "POST" && request.path == "/api/v1/auth/enroll" {
        if !proxy_host_allowed(&shared, &request, peer) {
            // Fixed target: the anonymous caller chooses the Host header.
            let response = refuse_proxy_host(&shared, &peer_str, "/api/v1/auth/enroll");
            let _ = write_response(&mut stream, &response);
            return;
        }
        let response = handle_enroll(&shared, &request, &peer_str);
        let _ = write_response(&mut stream, &response.response);
        return;
    }

    // Static web UI files load before enrollment, so they need no session.
    if let Some(asset) = web_ui_asset(&shared, &request) {
        if proxy_host_allowed(&shared, &request, peer) {
            let _ = write_asset(&mut stream, &request.path, asset);
        } else {
            // The path is one of the bundle keys, so it is a bounded target.
            let response = refuse_proxy_host(&shared, &peer_str, &request.path);
            let _ = write_response(&mut stream, &response);
        }
        return;
    }

    // A page that was never paired asks here on every load. It gets no data
    // and, guessing nothing, does not count towards the peer lockout.
    if request.method == "GET" && request.path == SESSION_PATH && cookie_token(&request).is_empty()
    {
        let response = HttpResponse {
            status: 204,
            extra_headers: Vec::new(),
            body: Vec::new(),
        };
        let _ = write_response(&mut stream, &response);
        return;
    }

    let is_stream = request.method == "GET" && request.path.ends_with("/events");
    let state_changing = request.method != "GET" && request.method != "HEAD";
    let require_csrf = state_changing || is_stream;

    let auth = match authenticate(&shared, &request, peer, &peer_str, require_csrf, is_stream) {
        Ok(auth) => auth,
        Err(response) => {
            let _ = write_response(&mut stream, &response);
            return;
        }
    };

    if shared.config.product_read_only {
        // Unpairing only removes access, so a read-only service serves it too.
        let allowed = (request.method == "GET" && is_product_read_path(&request.path))
            || (request.method == "POST" && request.path == "/api/v1/auth/revoke-session");
        if !allowed {
            shared.audit(
                None,
                &auth.session.device_id,
                AuditAction::BlockedAction,
                request.path.as_str(),
                "denied",
                json!({"reason": "route_not_allowed"}),
            );
            let response = HttpResponse::json(403, json!({"error": "route_not_allowed"}));
            let _ = write_response(&mut stream, &response);
            return;
        }
    }

    if is_stream {
        handle_stream(&shared, &mut stream, &request, &auth, &peer_str);
        return;
    }

    let response = route(&shared, &request, &auth);
    let _ = write_response(&mut stream, &response);
}

struct EnrollResult {
    response: HttpResponse,
}

fn random_secret(prefix: &str) -> Option<String> {
    let mut bytes = [0u8; 32];
    SystemRandom.fill(&mut bytes).ok()?;
    Some(format!("{prefix}-{}", hex::encode(bytes)))
}

fn handle_enroll(shared: &Shared, request: &HttpRequest, peer: &str) -> EnrollResult {
    let now = shared.clock.now_unix_seconds();
    // Lockout is checked before the token is looked at, so a locked-out peer
    // gets no oracle and its (even correct) token is never consumed (ADR 0161).
    let _attempt = shared.secret_attempts.lock().expect("secret attempt lock");
    if shared.auth_locked_out(peer, now) {
        return EnrollResult {
            response: shared.lockout_response(peer, "/api/v1/auth/enroll"),
        };
    }
    let provided = request.header("x-enrollment-token").unwrap_or_default();
    // A token that paired a device before stays dead, whichever store
    // configuration it was used with.
    let paired_before = match shared.sessions.enrollment_token_used(provided) {
        Ok(used) => used,
        Err(_) => {
            return EnrollResult {
                response: source_unavailable(),
            };
        }
    };
    let consumed = match &shared.enrollment_store {
        _ if paired_before => false,
        Some(store) if provided.is_empty() => false,
        Some(store) => match store.consume(provided, now) {
            Ok(consumed) => consumed,
            Err(_) => {
                shared.audit(
                    None,
                    peer,
                    AuditAction::BlockedAction,
                    "/api/v1/auth/enroll",
                    "denied",
                    json!({"reason": "source_unavailable"}),
                );
                return EnrollResult {
                    response: HttpResponse::json(503, json!({"error": "source_unavailable"})),
                };
            }
        },
        None => {
            let mut stored = shared.enrollment_tokens.lock().expect("enrollment lock");
            let position = (!provided.is_empty())
                .then(|| stored.iter().position(|token| token == provided))
                .flatten();
            // One-time enrollment: consume immediately.
            if let Some(position) = position {
                stored.remove(position);
                true
            } else {
                false
            }
        }
    };
    if !consumed {
        // Invalid/used tokens count in the same per-peer lockout as session
        // failures (ADR 0161); the fixed reason stays metadata-only.
        let locked_out = shared.record_auth_failure(peer, now);
        shared.audit(
            None,
            peer,
            AuditAction::AuthFailure,
            "/api/v1/auth/enroll",
            "denied",
            json!({"reason": "invalid_or_used_enrollment_token"}),
        );
        return EnrollResult {
            response: if locked_out {
                too_many_failures()
            } else {
                HttpResponse::json(
                    401,
                    json!({"error": "invalid or already used enrollment token"}),
                )
            },
        };
    }
    let mut id_guard = shared.next_id.lock().expect("id lock");
    *id_guard += 1;
    let n = *id_guard;
    drop(id_guard);
    let session_id = format!("session-{n}");
    // The session token is a bearer secret of 32 OS-random bytes, never
    // derived from the clock or the session counter.
    let Some(session_token) = random_secret("tok") else {
        return EnrollResult {
            response: HttpResponse::json(503, json!({"error": "randomness unavailable"})),
        };
    };
    let csrf_token = csrf_for(&session_token);
    let record = SessionRecord {
        token_hash: token_hash(&session_token),
        session_id: session_id.clone(),
        device_id: format!("device-{n}"),
        device_name: request
            .headers
            .get("x-device-name")
            .cloned()
            .unwrap_or_else(|| "enrolled-device".into()),
        role: "owner".into(),
        created_at: now,
        expires_at: now + SESSION_IDLE_TTL_SECONDS,
        revoked: false,
        allowed_projects: shared.config.allowed_projects.clone(),
    };
    if shared.sessions.insert_paired(&record, provided).is_err() {
        return EnrollResult {
            response: source_unavailable(),
        };
    }
    let audit_project = shared.config.allowed_projects.first().map(String::as_str);
    shared.audit(
        audit_project,
        &format!("device-{n}"),
        AuditAction::Enrollment,
        "/api/v1/auth/enroll",
        "allowed",
        json!({"session_id": session_id}),
    );
    let mut response = HttpResponse::json(
        200,
        json!({"session_id": session_id, "cookie_value": session_token, "csrf_token": csrf_token}),
    );
    response
        .extra_headers
        .push(session_cookie(shared, &session_token));
    response
        .extra_headers
        .push(("Cache-Control".into(), "no-store".into()));
    EnrollResult { response }
}

/// A one-time enrollment token must never be cached.
fn enrollment_token_response(token: &str) -> HttpResponse {
    let mut response = HttpResponse::json(200, json!({"enrollment_token": token}));
    response
        .extra_headers
        .push(("Cache-Control".into(), "no-store".into()));
    response
}

fn route(shared: &Shared, request: &HttpRequest, auth: &AuthOutcome) -> HttpResponse {
    let path = request.path.as_str();
    if request.method == "GET" && path == SESSION_PATH {
        return handle_session_recovery(shared, request, auth);
    }

    if request.method == "POST" && path == "/api/v1/auth/revoke-session" {
        if auth.session.role != Role::Owner {
            return HttpResponse::json(403, json!({"error": "owner required"}));
        }
        let Ok(body) = serde_json::from_slice::<Value>(&request.body) else {
            return HttpResponse::json(400, json!({"error": "malformed json"}));
        };
        let Some(target) = body.get("session_id").and_then(Value::as_str) else {
            return HttpResponse::json(400, json!({"error": "session_id required"}));
        };
        match shared.sessions.revoke(target) {
            Ok(true) => {}
            Ok(false) => return HttpResponse::json(404, json!({"error": "session not found"})),
            Err(_) => return source_unavailable(),
        }
        shared.stream_cv.notify_all();
        shared.audit(
            None,
            &auth.session.device_id,
            AuditAction::SessionRevoked,
            path,
            "allowed",
            json!({"target_session": target}),
        );
        return HttpResponse::json(200, json!({"revoked": true}));
    }

    if request.method == "GET" && path == "/api/v1/admin/device-enrollments" {
        if auth.session.role != Role::Owner {
            return HttpResponse::json(403, json!({"error": "owner required"}));
        }
        if !request.query.is_empty() {
            return HttpResponse::json(400, json!({"error": "invalid_query"}));
        }
        let Some(store) = &shared.enrollment_store else {
            return HttpResponse::json(503, json!({"error": "source_unavailable"}));
        };
        let Ok(counts) = store.counts() else {
            return HttpResponse::json(503, json!({"error": "source_unavailable"}));
        };
        return HttpResponse::json(
            200,
            json!({
                "pending": counts.pending,
                "consumed": counts.consumed,
                "revoked": counts.revoked
            }),
        );
    }

    if request.method == "POST" && path == "/api/v1/admin/device-enrollments/reissue" {
        if auth.session.role != Role::Owner {
            return HttpResponse::json(403, json!({"error": "owner required"}));
        }
        let empty_object = request.query.is_empty()
            && serde_json::from_slice::<Value>(&request.body)
                .ok()
                .and_then(|value| value.as_object().map(|object| object.is_empty()))
                .unwrap_or(false);
        if !empty_object {
            shared.audit(
                None,
                &auth.session.device_id,
                AuditAction::BlockedAction,
                path,
                "denied",
                json!({"reason": "invalid_body"}),
            );
            return HttpResponse::json(400, json!({"error": "invalid_body"}));
        }
        let now = shared.clock.now_unix_seconds();
        let Ok(token) = generate_enrollment_token() else {
            return HttpResponse::json(503, json!({"error": "source_unavailable"}));
        };
        match &shared.enrollment_store {
            Some(store) => {
                if store.reissue_pending(&token, now).is_err() {
                    return HttpResponse::json(503, json!({"error": "source_unavailable"}));
                }
            }
            None => {
                let mut stored = shared.enrollment_tokens.lock().expect("enrollment lock");
                stored.clear();
                stored.push(token.clone());
            }
        }
        shared.audit(
            None,
            &auth.session.device_id,
            AuditAction::Enrollment,
            path,
            "allowed",
            json!({"enrollment_reissued": true}),
        );
        return enrollment_token_response(&token);
    }

    if request.method == "POST" && path == "/api/v1/admin/device-enrollments" {
        if auth.session.role != Role::Owner {
            return HttpResponse::json(403, json!({"error": "owner required"}));
        }
        let now = shared.clock.now_unix_seconds();
        let Ok(token) = generate_enrollment_token() else {
            return HttpResponse::json(503, json!({"error": "source_unavailable"}));
        };
        match &shared.enrollment_store {
            Some(store) => {
                if store.insert_pending(&token, now).is_err() {
                    return HttpResponse::json(503, json!({"error": "source_unavailable"}));
                }
            }
            None => shared
                .enrollment_tokens
                .lock()
                .expect("enrollment lock")
                .push(token.clone()),
        }
        shared.audit(
            None,
            &auth.session.device_id,
            AuditAction::Enrollment,
            path,
            "allowed",
            json!({"enrollment_issued": true}),
        );
        return enrollment_token_response(&token);
    }

    if request.method == "POST" && path == "/api/v1/admin/interactive-grants" {
        if auth.session.role != Role::Owner {
            return HttpResponse::json(403, json!({"error": "owner required"}));
        }
        let Ok(body) = serde_json::from_slice::<Value>(&request.body) else {
            return HttpResponse::json(400, json!({"error": "malformed json"}));
        };
        let (Some(session_id), Some(project_id), Some(scope)) = (
            body.get("session_id").and_then(Value::as_str),
            body.get("project_id").and_then(Value::as_str),
            body.get("scope").and_then(Value::as_str),
        ) else {
            return HttpResponse::json(
                400,
                json!({"error": "session_id, project_id and scope required"}),
            );
        };
        if !auth
            .session
            .allowed_projects
            .iter()
            .any(|p| p == project_id)
        {
            return HttpResponse::json(403, json!({"error": "project not allowed"}));
        }
        if !matches!(scope, "terminal" | "browser") {
            return HttpResponse::json(400, json!({"error": "invalid interactive scope"}));
        }
        if !matches!(shared.sessions.by_id(session_id), Ok(Some(_))) {
            return HttpResponse::json(404, json!({"error": "session not found"}));
        }
        shared
            .interactive_grants
            .lock()
            .expect("interactive grants lock")
            .insert(
                session_id.to_string(),
                InteractiveGrant {
                    session_id: session_id.to_string(),
                    project_id: project_id.to_string(),
                    scope: scope.to_string(),
                    revoked: false,
                },
            );
        shared.audit(
            Some(project_id),
            &auth.session.device_id,
            AuditAction::RemoteSession,
            path,
            "allowed",
            json!({"granted_to": session_id, "scope": scope}),
        );
        return HttpResponse::json(200, json!({"granted": true}));
    }

    if request.method == "POST" && path == "/api/v1/admin/interactive-grants/revoke" {
        if auth.session.role != Role::Owner {
            return HttpResponse::json(403, json!({"error": "owner required"}));
        }
        let Ok(body) = serde_json::from_slice::<Value>(&request.body) else {
            return HttpResponse::json(400, json!({"error": "malformed json"}));
        };
        let Some(session_id) = body.get("session_id").and_then(Value::as_str) else {
            return HttpResponse::json(400, json!({"error": "session_id required"}));
        };
        let mut grants = shared
            .interactive_grants
            .lock()
            .expect("interactive grants lock");
        if let Some(grant) = grants.get_mut(session_id) {
            grant.revoked = true;
        } else {
            return HttpResponse::json(404, json!({"error": "grant not found"}));
        }
        drop(grants);
        shared.stream_cv.notify_all();
        shared.audit(
            None,
            &auth.session.device_id,
            AuditAction::SessionRevoked,
            path,
            "allowed",
            json!({"interactive_session": session_id}),
        );
        return HttpResponse::json(200, json!({"revoked": true}));
    }

    // Routes with /api/v1/projects/{project}/... prefix.
    let segments: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    // Instance-level product controls (contract version 3): the global
    // emergency stop is not project-scoped, so these routes are dispatched
    // before the project-prefix check. Only durable product servers expose
    // product write routes; the in-memory fixture server keeps its unchanged
    // unknown-route answer.
    if durable_product_mode(shared)
        && request.method == "POST"
        && segments.as_slice() == ["api", "v1", "emergency-stop"]
    {
        return handle_product_emergency_stop_activate(shared, request, auth, path);
    }
    if durable_product_mode(shared)
        && request.method == "GET"
        && segments.as_slice() == ["api", "v1", "emergency-stop"]
    {
        return handle_product_emergency_stop_report(shared, request, auth, path);
    }
    if durable_product_mode(shared)
        && request.method == "POST"
        && segments.as_slice() == ["api", "v1", "emergency-stop", "release"]
    {
        return handle_product_emergency_stop_release(shared, request, auth, path);
    }
    if segments.len() < 5
        || segments[0] != "api"
        || segments[1] != "v1"
        || segments[2] != "projects"
    {
        return HttpResponse::json(404, json!({"error": "not found"}));
    }
    let project_id = segments[3];
    // Server derives project authorization from the authenticated session;
    // another project's task is denied before any control or stream action.
    if !auth
        .session
        .allowed_projects
        .iter()
        .any(|p| p == project_id)
    {
        shared.audit(
            Some(project_id),
            &auth.session.device_id,
            AuditAction::BlockedAction,
            path,
            "denied",
            json!({"reason": "project_not_allowed"}),
        );
        return HttpResponse::json(403, json!({"error": "project not allowed"}));
    }
    if shared.product.is_some()
        && request.method == "GET"
        && segments[4] == "tasks"
        && (segments.len() == 5 || segments.len() == 6)
    {
        if !request.query.is_empty() {
            shared.audit(
                Some(project_id),
                &auth.session.device_id,
                AuditAction::BlockedAction,
                path,
                "denied",
                json!({"reason": "invalid_query"}),
            );
            return HttpResponse::json(400, json!({"error": PRODUCT_ERROR_INVALID_QUERY}));
        }
        if segments.len() == 5 {
            return handle_product_list_tasks(shared, auth, project_id, path);
        }
        return handle_product_get_task(shared, auth, project_id, segments[5], path);
    }
    if shared.product.is_some()
        && request.method == "GET"
        && segments.len() == 8
        && segments[4] == "tasks"
        && segments[6] == "results"
    {
        if !request.query.is_empty() {
            return product_write_denial(
                shared,
                auth,
                Some(project_id),
                path,
                400,
                PRODUCT_ERROR_INVALID_QUERY,
            );
        }
        return handle_product_tool_result(
            shared,
            auth,
            project_id,
            segments[5],
            segments[7],
            path,
        );
    }
    if durable_product_mode(shared)
        && request.method == "POST"
        && segments.len() == 5
        && segments[4] == "tasks"
    {
        return handle_product_submit(shared, request, auth, project_id, path);
    }
    if durable_product_mode(shared)
        && request.method == "GET"
        && segments.len() == 5
        && segments[4] == "approvals"
    {
        return handle_product_approval_inbox(shared, request, auth, project_id, path);
    }
    if durable_product_mode(shared)
        && request.method == "POST"
        && segments.len() == 7
        && segments[4] == "approvals"
        && segments[6] == "decision"
    {
        return handle_product_approval_decision(
            shared,
            request,
            auth,
            project_id,
            segments[5],
            path,
        );
    }
    if durable_product_mode(shared)
        && request.method == "POST"
        && segments.len() == 6
        && segments[4] == "route-scope"
        && segments[5] == "pin-approval"
    {
        return handle_product_route_scope_pin_approval(shared, request, auth, project_id, path);
    }
    if durable_product_mode(shared)
        && segments.len() == 5
        && segments[4] == "route-scope"
        && request.method == "GET"
    {
        return handle_product_route_scope_list(shared, request, auth, project_id, path);
    }
    if durable_product_mode(shared)
        && segments.len() == 5
        && segments[4] == "route-scope"
        && request.method == "POST"
    {
        return handle_product_route_scope_write(shared, request, auth, project_id, path);
    }
    if durable_product_mode(shared)
        && segments.len() == 5
        && segments[4] == "quota-usage"
        && request.method == "GET"
    {
        return handle_product_quota_usage(shared, request, auth, project_id, path);
    }
    if durable_product_mode(shared)
        && segments.len() == 5
        && segments[4] == "extensions"
        && request.method == "GET"
    {
        return handle_product_extensions(shared, request, auth, project_id, path);
    }
    if segments[4] == "tasks" && segments.len() >= 6 {
        let task_id = segments[5];
        if !durable_product_mode(shared) && task_id == "task-b" && project_id == "project-a" {
            shared.audit(
                Some(project_id),
                &auth.session.device_id,
                AuditAction::BlockedAction,
                path,
                "denied",
                json!({"reason": "cross_project_task_target"}),
            );
            return HttpResponse::json(403, json!({"error": "task not in project"}));
        }
        if segments.len() == 7 && segments[6] == "control" && request.method == "POST" {
            if durable_product_mode(shared) {
                return handle_product_control(shared, request, auth, project_id, task_id, path);
            }
            return handle_control(shared, request, auth, project_id, task_id, path);
        }
        if segments.len() == 7
            && segments[6] == "steer"
            && request.method == "POST"
            && durable_product_mode(shared)
        {
            return handle_product_steer(shared, request, auth, project_id, task_id, path);
        }
    }
    if segments.len() == 6
        && segments[4] == "interactive"
        && segments[5] == "start"
        && request.method == "POST"
    {
        let Ok(body) = serde_json::from_slice::<Value>(&request.body) else {
            return HttpResponse::json(400, json!({"error": "malformed json"}));
        };
        let scope = body
            .get("scope")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let grants = shared
            .interactive_grants
            .lock()
            .expect("interactive grants lock");
        let Some(grant) = grants.get(&auth.session.id) else {
            drop(grants);
            shared.audit(
                Some(project_id),
                &auth.session.device_id,
                AuditAction::BlockedAction,
                path,
                "denied",
                json!({"reason": "interactive_grant_required"}),
            );
            return HttpResponse::json(
                403,
                json!({"error": "separate interactive authorization required"}),
            );
        };
        if grant.revoked || grant.project_id != project_id || grant.scope != scope {
            drop(grants);
            shared.audit(
                Some(project_id),
                &auth.session.device_id,
                AuditAction::BlockedAction,
                path,
                "denied",
                json!({"reason": "interactive_grant_invalid"}),
            );
            return HttpResponse::json(
                403,
                json!({"error": "interactive grant does not cover this session/project/scope"}),
            );
        }
        shared.audit(
            Some(project_id),
            &auth.session.device_id,
            AuditAction::RemoteSession,
            path,
            "allowed",
            json!({"scope": scope}),
        );
        return HttpResponse::json(200, json!({"started": true, "scope": scope}));
    }
    shared.audit(
        Some(project_id),
        &auth.session.device_id,
        AuditAction::BlockedAction,
        path,
        "denied",
        json!({"reason": "unknown_route"}),
    );
    HttpResponse::json(404, json!({"error": "not found"}))
}

fn product_error_response(
    shared: &Shared,
    auth: &AuthOutcome,
    project_id: &str,
    path: &str,
    error: &ProductDataError,
) -> HttpResponse {
    shared.audit(
        Some(project_id),
        &auth.session.device_id,
        AuditAction::BlockedAction,
        path,
        "denied",
        json!({"reason": error.label()}),
    );
    match error {
        ProductDataError::NotFound => {
            HttpResponse::json(404, json!({"error": PRODUCT_ERROR_NOT_FOUND}))
        }
        ProductDataError::ResultUnsupported => {
            HttpResponse::json(409, json!({"error": PRODUCT_ERROR_RESULT_UNSUPPORTED}))
        }
        ProductDataError::InvalidCursor => {
            HttpResponse::json(400, json!({"error": PRODUCT_ERROR_INVALID_CURSOR}))
        }
        ProductDataError::CursorBindingMismatch => {
            HttpResponse::json(403, json!({"error": PRODUCT_ERROR_CURSOR_BINDING_MISMATCH}))
        }
        ProductDataError::ResyncRequired { min_seq } => HttpResponse::json(
            409,
            json!({"error": PRODUCT_ERROR_RESYNC_REQUIRED, "min_seq": min_seq}),
        ),
        ProductDataError::Unavailable => {
            HttpResponse::json(503, json!({"error": PRODUCT_ERROR_SOURCE_UNAVAILABLE}))
        }
    }
}

fn handle_product_list_tasks(
    shared: &Shared,
    auth: &AuthOutcome,
    project_id: &str,
    path: &str,
) -> HttpResponse {
    let Some(product) = shared.product.as_ref() else {
        return HttpResponse::json(404, json!({"error": PRODUCT_ERROR_NOT_FOUND}));
    };
    let tasks = match product.list_tasks(project_id) {
        Ok(tasks) => tasks,
        Err(error) => return product_error_response(shared, auth, project_id, path, &error),
    };
    let truncated = tasks.len() > PRODUCT_TASK_LIST_LIMIT;
    let bounded: Vec<Value> = tasks
        .iter()
        .take(PRODUCT_TASK_LIST_LIMIT)
        .map(ProductTask::to_json)
        .collect();
    HttpResponse::json(
        200,
        json!({
            "contract_version": PRODUCT_API_CONTRACT_VERSION,
            "project_id": project_id,
            "tasks": bounded,
            "truncated": truncated,
        }),
    )
}

fn handle_product_get_task(
    shared: &Shared,
    auth: &AuthOutcome,
    project_id: &str,
    task_id: &str,
    path: &str,
) -> HttpResponse {
    let Some(product) = shared.product.as_ref() else {
        return HttpResponse::json(404, json!({"error": PRODUCT_ERROR_NOT_FOUND}));
    };
    match product.get_task(project_id, task_id) {
        Ok(task) => HttpResponse::json(
            200,
            json!({
                "contract_version": PRODUCT_API_CONTRACT_VERSION,
                "task": task.to_json(),
            }),
        ),
        Err(error) => product_error_response(shared, auth, project_id, path, &error),
    }
}

/// Contract-version-17 read of one confirmed tool result. The whole response
/// must pass the redactor unchanged. Allowed reads are not audited.
fn handle_product_tool_result(
    shared: &Shared,
    auth: &AuthOutcome,
    project_id: &str,
    task_id: &str,
    seq: &str,
    path: &str,
) -> HttpResponse {
    let Some(product) = shared.product.as_ref() else {
        return HttpResponse::json(404, json!({"error": PRODUCT_ERROR_NOT_FOUND}));
    };
    let seq = Some(seq)
        .filter(|seq| seq.len() <= 18 && seq.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|seq| seq.parse::<i64>().ok());
    let result = seq
        .ok_or(ProductDataError::NotFound)
        .and_then(|seq| Ok((seq, product.tool_result(project_id, task_id, seq)?)));
    let (seq, report) = match result {
        Ok(found) => found,
        Err(error) => return product_error_response(shared, auth, project_id, path, &error),
    };
    let body = json!({
        "contract_version": PRODUCT_API_CONTRACT_VERSION,
        "project_id": project_id,
        "task_id": task_id,
        "seq": seq,
        "report": {"test": report.test, "file": report.file, "line": report.line},
    });
    if !shared
        .redactor
        .redact_json(&body)
        .is_ok_and(|redacted| redacted == body)
    {
        return product_error_response(
            shared,
            auth,
            project_id,
            path,
            &ProductDataError::Unavailable,
        );
    }
    HttpResponse::json(200, body)
}

fn product_cursor_from_query(query: &str) -> Result<Option<String>, ()> {
    if query.is_empty() {
        return Ok(None);
    }
    let mut cursor: Option<String> = None;
    for pair in query.split('&') {
        let (key, value) = match pair.split_once('=') {
            Some((key, value)) => (key, value),
            None => (pair, ""),
        };
        if key != "cursor" || value.is_empty() || cursor.is_some() {
            return Err(());
        }
        if !value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || byte == b'.' || byte == b'-' || byte == b'_'
        }) {
            return Err(());
        }
        cursor = Some(value.to_string());
    }
    Ok(cursor)
}

fn product_event_frame(redactor: &Redactor, event: &ProductEvent) -> Result<String, ()> {
    let envelope = event.envelope_json();
    if !has_exact_keys(&envelope, &PRODUCT_EVENT_KEYS) {
        return Err(());
    }
    let redacted = redactor.redact_json(&envelope).map_err(|_| ())?;
    if !has_exact_keys(&redacted, &PRODUCT_EVENT_KEYS) {
        return Err(());
    }
    for key in [
        "seq",
        "project_id",
        "task_id",
        "type",
        "state_version",
        "created_at",
        "schema_version",
    ] {
        if redacted.get(key) != envelope.get(key) {
            return Err(());
        }
    }
    let frame = json!({
        "contract_version": PRODUCT_API_CONTRACT_VERSION,
        "cursor": event.cursor,
        "event": redacted,
    });
    if !has_exact_keys(&frame, &PRODUCT_FRAME_KEYS) {
        return Err(());
    }
    let frame_redacted = redactor.redact_json(&frame).map_err(|_| ())?;
    if frame_redacted != frame {
        return Err(());
    }
    let data = serde_json::to_string(&frame_redacted).map_err(|_| ())?;
    Ok(format!(
        "id: {}\nevent: task_event\ndata: {data}\n\n",
        event.seq
    ))
}

fn product_resync_frame(redactor: &Redactor, min_seq: i64) -> Result<String, ()> {
    const RESYNC_KEYS: [&str; 3] = ["contract_version", "error", "min_seq"];
    let frame = json!({
        "contract_version": PRODUCT_API_CONTRACT_VERSION,
        "error": PRODUCT_ERROR_RESYNC_REQUIRED,
        "min_seq": min_seq,
    });
    if !has_exact_keys(&frame, &RESYNC_KEYS) {
        return Err(());
    }
    let redacted = redactor.redact_json(&frame).map_err(|_| ())?;
    if redacted != frame {
        return Err(());
    }
    let body = serde_json::to_string(&redacted).map_err(|_| ())?;
    Ok(format!("event: resync\ndata: {body}\n\n"))
}

fn handle_product_stream(
    shared: &Arc<Shared>,
    stream: &mut Connection,
    request: &HttpRequest,
    auth: &AuthOutcome,
    product: Arc<dyn ProductDataSource>,
    project_id: &str,
    task_id: &str,
) {
    let cursor = match product_cursor_from_query(&request.query) {
        Ok(cursor) => cursor,
        Err(()) => {
            shared.audit(
                Some(project_id),
                &auth.session.device_id,
                AuditAction::BlockedAction,
                request.path.as_str(),
                "denied",
                json!({"reason": "invalid_query"}),
            );
            let response = HttpResponse::json(400, json!({"error": PRODUCT_ERROR_INVALID_QUERY}));
            let _ = write_response(stream, &response);
            return;
        }
    };
    let mut current_cursor = cursor;
    let mut pending = match product.replay_events(project_id, task_id, current_cursor.as_deref()) {
        Ok(ProductReplay::Events {
            events,
            next_cursor,
        }) => {
            if next_cursor.is_some() {
                current_cursor = next_cursor;
            }
            events
        }
        Ok(ProductReplay::ResyncRequired { min_seq }) => {
            let error = ProductDataError::ResyncRequired { min_seq };
            let response =
                product_error_response(shared, auth, project_id, request.path.as_str(), &error);
            let _ = write_response(stream, &response);
            return;
        }
        Err(error) => {
            let response =
                product_error_response(shared, auth, project_id, request.path.as_str(), &error);
            let _ = write_response(stream, &response);
            return;
        }
    };
    let headers = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\n";
    if stream.write_all(headers.as_bytes()).is_err() || stream.flush().is_err() {
        shared.audit(
            Some(project_id),
            &auth.session.device_id,
            AuditAction::BlockedAction,
            request.path.as_str(),
            "stream_closed",
            json!({"reason": "write_failed"}),
        );
        return;
    }
    let mut last_sent: Option<i64> = None;
    loop {
        for event in pending.drain(..) {
            if last_sent.is_some_and(|last| event.seq <= last) {
                shared.audit(
                    Some(project_id),
                    &auth.session.device_id,
                    AuditAction::BlockedAction,
                    request.path.as_str(),
                    "stream_closed",
                    json!({"reason": "non_monotonic_stream"}),
                );
                return;
            }
            match product_event_frame(&shared.redactor, &event) {
                Ok(frame) => {
                    if stream.write_all(frame.as_bytes()).is_err() || stream.flush().is_err() {
                        shared.audit(
                            Some(project_id),
                            &auth.session.device_id,
                            AuditAction::BlockedAction,
                            request.path.as_str(),
                            "stream_closed",
                            json!({"reason": "write_failed"}),
                        );
                        return;
                    }
                    last_sent = Some(event.seq);
                }
                Err(()) => {
                    shared.audit(
                        Some(project_id),
                        &auth.session.device_id,
                        AuditAction::BlockedAction,
                        request.path.as_str(),
                        "stream_closed",
                        json!({"reason": "redaction_failed"}),
                    );
                    return;
                }
            }
        }
        let now = shared.clock.now_unix_seconds();
        let still_active = shared.session_active(&auth.session.id, now);
        if !still_active || shared.shutdown.load(Ordering::SeqCst) {
            let reason = if still_active {
                "shutdown"
            } else {
                "session_inactive"
            };
            shared.audit(
                Some(project_id),
                &auth.session.device_id,
                AuditAction::SessionRevoked,
                request.path.as_str(),
                "stream_closed",
                json!({"reason": reason}),
            );
            return;
        }
        std::thread::sleep(Duration::from_millis(20));
        if shared.shutdown.load(Ordering::SeqCst) {
            shared.audit(
                Some(project_id),
                &auth.session.device_id,
                AuditAction::SessionRevoked,
                request.path.as_str(),
                "stream_closed",
                json!({"reason": "shutdown"}),
            );
            return;
        }
        match product.replay_events(project_id, task_id, current_cursor.as_deref()) {
            Ok(ProductReplay::Events {
                events,
                next_cursor,
            }) => {
                if let Some(next) = next_cursor {
                    current_cursor = Some(next);
                }
                if events.is_empty() {
                    continue;
                }
                if last_sent.is_some_and(|last| events[0].seq <= last) {
                    shared.audit(
                        Some(project_id),
                        &auth.session.device_id,
                        AuditAction::BlockedAction,
                        request.path.as_str(),
                        "stream_closed",
                        json!({"reason": "duplicate_stream_event"}),
                    );
                    return;
                }
                pending = events;
            }
            Ok(ProductReplay::ResyncRequired { min_seq }) => {
                match product_resync_frame(&shared.redactor, min_seq) {
                    Ok(line) => {
                        if stream.write_all(line.as_bytes()).is_err() || stream.flush().is_err() {
                            shared.audit(
                                Some(project_id),
                                &auth.session.device_id,
                                AuditAction::BlockedAction,
                                request.path.as_str(),
                                "stream_closed",
                                json!({"reason": "write_failed"}),
                            );
                            return;
                        }
                    }
                    Err(()) => {
                        shared.audit(
                            Some(project_id),
                            &auth.session.device_id,
                            AuditAction::BlockedAction,
                            request.path.as_str(),
                            "stream_closed",
                            json!({"reason": "redaction_failed"}),
                        );
                        return;
                    }
                }
                shared.audit(
                    Some(project_id),
                    &auth.session.device_id,
                    AuditAction::BlockedAction,
                    request.path.as_str(),
                    "stream_closed",
                    json!({"reason": "resync_required"}),
                );
                return;
            }
            Err(error) => {
                shared.audit(
                    Some(project_id),
                    &auth.session.device_id,
                    AuditAction::BlockedAction,
                    request.path.as_str(),
                    "stream_closed",
                    json!({"reason": error.label()}),
                );
                return;
            }
        }
    }
}

fn handle_control(
    shared: &Shared,
    request: &HttpRequest,
    auth: &AuthOutcome,
    project_id: &str,
    task_id: &str,
    path: &str,
) -> HttpResponse {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct ControlRequest {
        action: String,
        expected_version: u32,
    }
    let Ok(body) = serde_json::from_slice::<ControlRequest>(&request.body) else {
        shared.audit(
            Some(project_id),
            &auth.session.device_id,
            AuditAction::BlockedAction,
            path,
            "denied",
            json!({"reason": "invalid_or_forged_body"}),
        );
        return HttpResponse::json(
            400,
            json!({"error": "malformed or unexpected control fields"}),
        );
    };
    if !matches!(
        body.action.as_str(),
        "pause" | "resume" | "cancel" | "steer"
    ) {
        shared.audit(
            Some(project_id),
            &auth.session.device_id,
            AuditAction::BlockedAction,
            path,
            "denied",
            json!({"reason": "illegal_action"}),
        );
        return HttpResponse::json(400, json!({"error": "illegal action"}));
    }
    if body.expected_version == 0 || body.expected_version > 1_000_000 {
        shared.audit(
            Some(project_id),
            &auth.session.device_id,
            AuditAction::BlockedAction,
            path,
            "denied",
            json!({"reason": "value_out_of_bounds"}),
        );
        return HttpResponse::json(400, json!({"error": "value out of bounds"}));
    }
    let mut state = shared.control_state.lock().expect("control state lock");
    let key = (project_id.to_string(), task_id.to_string());
    let entry = state.entry(key).or_insert(0);
    *entry += 1;
    drop(state);
    shared.audit(
        Some(project_id),
        &auth.session.device_id,
        AuditAction::RemoteSession,
        path,
        "allowed",
        json!({"task_id": task_id, "action": body.action}),
    );
    HttpResponse::json(200, json!({"accepted": true}))
}

fn valid_product_task_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= PRODUCT_TASK_ID_MAX_BYTES
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Contract-version-11 required submission goal rule: 1..=`PRODUCT_MAX_GOAL_CHARS`
/// characters whose Unicode-trimmed text is non-empty, with no Unicode Cc
/// control character and no U+2028 LINE SEPARATOR / U+2029 PARAGRAPH SEPARATOR,
/// mirroring the runner goal validation and the storage goal-binding bound.
/// Unicode Cf format characters (for example bidi controls) are not rejected
/// and the stored text is never trimmed; U+FEFF is treated as a trim-only
/// whitespace character to mirror the JavaScript `String.prototype.trim` check.
fn valid_product_goal(value: &str) -> bool {
    !value
        .trim_matches(|c: char| c.is_whitespace() || c == '\u{feff}')
        .is_empty()
        && value.chars().count() <= PRODUCT_MAX_GOAL_CHARS
        && !value
            .chars()
            .any(|c| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}'))
}

/// Token grammar of the trusted-host steering approval ids and emergency-stop
/// release-selection tokens: `[A-Za-z0-9_.:-]` bounded by `max_chars`. It
/// mirrors the storage token rules, so an approval id or halted project/task
/// accepted by storage can always be named through the product API.
fn valid_product_control_token(value: &str, max_chars: usize) -> bool {
    !value.is_empty()
        && value.chars().count() <= max_chars
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':'))
}

/// Deserializes a present optional string field; an explicit `null` is refused
/// so only an absent key means the field is unset (a steering `note` may not
/// be an explicit null).
fn present_string<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    String::deserialize(deserializer).map(Some)
}

/// Deserializes a present optional contract-version-6 pause checkpoint; an
/// explicit `null` becomes `Some(None)` so the control route can refuse it,
/// while an absent key stays `None`.
fn present_pause_checkpoint<'de, D>(
    deserializer: D,
) -> Result<Option<Option<ProductPauseCheckpoint>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Option::<ProductPauseCheckpoint>::deserialize(deserializer).map(Some)
}

/// Builds a product write response with the exact documented key set and the
/// fail-closed redaction check: the configured redactor must not change any
/// field of the fixed-shape response, otherwise the route answers `503`.
fn product_fixed_redaction_ok(
    shared: &Shared,
    body: &Value,
    body_keys: &[&str],
    nested_key: &str,
    nested_keys: &[&str],
) -> bool {
    has_exact_keys(body, body_keys)
        && body
            .get(nested_key)
            .is_some_and(|nested| has_exact_keys(nested, nested_keys))
        && shared
            .redactor
            .redact_json(body)
            .is_ok_and(|redacted| redacted == *body)
}

fn product_write_json_response(
    shared: &Shared,
    status: u16,
    body: Value,
    body_keys: &[&str],
    nested_key: &str,
    nested_keys: &[&str],
) -> HttpResponse {
    if !product_fixed_redaction_ok(shared, &body, body_keys, nested_key, nested_keys) {
        return HttpResponse::json(503, json!({"error": PRODUCT_ERROR_SOURCE_UNAVAILABLE}));
    }
    HttpResponse::json(status, body)
}

/// A server carrying a durable product data or control source routes the
/// product write paths to the product handlers (missing control source fails
/// closed with `source_unavailable`); the in-memory fixture server keeps its
/// fixture control route.
fn durable_product_mode(shared: &Shared) -> bool {
    shared.product.is_some() || shared.product_control.is_some()
}

fn product_write_authority(
    shared: &Shared,
    auth: &AuthOutcome,
    project_id: Option<&str>,
    path: &str,
) -> Option<HttpResponse> {
    if auth.session.role != Role::Owner {
        shared.audit(
            project_id,
            &auth.session.device_id,
            AuditAction::BlockedAction,
            path,
            "denied",
            json!({"reason": PRODUCT_ERROR_OWNER_REQUIRED}),
        );
        return Some(HttpResponse::json(
            403,
            json!({"error": PRODUCT_ERROR_OWNER_REQUIRED}),
        ));
    }
    None
}

fn product_write_denial(
    shared: &Shared,
    auth: &AuthOutcome,
    project_id: Option<&str>,
    path: &str,
    status: u16,
    label: &str,
) -> HttpResponse {
    shared.audit(
        project_id,
        &auth.session.device_id,
        AuditAction::BlockedAction,
        path,
        "denied",
        json!({"reason": label}),
    );
    HttpResponse::json(status, json!({"error": label}))
}

fn product_control_error_response(
    shared: &Shared,
    auth: &AuthOutcome,
    project_id: Option<&str>,
    path: &str,
    error: &ProductControlError,
) -> HttpResponse {
    product_write_denial(
        shared,
        auth,
        project_id,
        path,
        error.status(),
        error.label(),
    )
}

fn handle_product_submit(
    shared: &Shared,
    request: &HttpRequest,
    auth: &AuthOutcome,
    project_id: &str,
    path: &str,
) -> HttpResponse {
    if let Some(response) = product_write_authority(shared, auth, Some(project_id), path) {
        return response;
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct SubmitRequest {
        task_id: String,
        /// Contract-version-11 required goal: a missing key, explicit `null`,
        /// non-string value, empty value, over-long value or control character
        /// fails deserialization or validation and returns `invalid_body`.
        goal: String,
    }
    let body = request
        .query
        .is_empty()
        .then(|| serde_json::from_slice::<SubmitRequest>(&request.body).ok())
        .flatten();
    let Some(body) = body else {
        return product_write_denial(
            shared,
            auth,
            Some(project_id),
            path,
            400,
            PRODUCT_ERROR_INVALID_BODY,
        );
    };
    if !valid_product_task_id(&body.task_id) {
        return product_write_denial(
            shared,
            auth,
            Some(project_id),
            path,
            400,
            PRODUCT_ERROR_INVALID_BODY,
        );
    }
    if !valid_product_goal(&body.goal) {
        return product_write_denial(
            shared,
            auth,
            Some(project_id),
            path,
            400,
            PRODUCT_ERROR_INVALID_BODY,
        );
    }
    let Some(control) = &shared.product_control else {
        return product_write_denial(
            shared,
            auth,
            Some(project_id),
            path,
            503,
            PRODUCT_ERROR_SOURCE_UNAVAILABLE,
        );
    };
    match control.submit_task(project_id, &body.task_id, &body.goal) {
        Ok(task) => {
            shared.audit(
                Some(project_id),
                &auth.session.device_id,
                AuditAction::RemoteSession,
                path,
                "allowed",
                json!({"task_id": body.task_id, "action": "submit"}),
            );
            product_write_json_response(
                shared,
                201,
                json!({
                    "contract_version": PRODUCT_API_CONTRACT_VERSION,
                    "task": task.to_json()
                }),
                &PRODUCT_WRITE_RESPONSE_KEYS,
                "task",
                &PRODUCT_TASK_KEYS,
            )
        }
        Err(error) => product_control_error_response(shared, auth, Some(project_id), path, &error),
    }
}

fn handle_product_control(
    shared: &Shared,
    request: &HttpRequest,
    auth: &AuthOutcome,
    project_id: &str,
    task_id: &str,
    path: &str,
) -> HttpResponse {
    if let Some(response) = product_write_authority(shared, auth, Some(project_id), path) {
        return response;
    }
    if !valid_product_task_id(task_id) {
        return product_write_denial(
            shared,
            auth,
            Some(project_id),
            path,
            400,
            PRODUCT_ERROR_INVALID_BODY,
        );
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct ControlRequest {
        action: String,
        expected_version: u32,
        /// Contract-version-6 pause checkpoint: absent for stop/cancel/resume,
        /// optional for pause; an explicit `null` is preserved so every action
        /// refuses it as `invalid_body`.
        #[serde(default, deserialize_with = "present_pause_checkpoint")]
        checkpoint: Option<Option<ProductPauseCheckpoint>>,
    }
    let body = request
        .query
        .is_empty()
        .then(|| serde_json::from_slice::<ControlRequest>(&request.body).ok())
        .flatten();
    let Some(body) = body else {
        return product_write_denial(
            shared,
            auth,
            Some(project_id),
            path,
            400,
            PRODUCT_ERROR_INVALID_BODY,
        );
    };
    let Some(action) = ProductControlAction::parse(&body.action) else {
        return product_write_denial(
            shared,
            auth,
            Some(project_id),
            path,
            400,
            PRODUCT_ERROR_INVALID_BODY,
        );
    };
    if body.expected_version == 0 || body.expected_version > PRODUCT_MAX_EXPECTED_VERSION {
        return product_write_denial(
            shared,
            auth,
            Some(project_id),
            path,
            400,
            PRODUCT_ERROR_INVALID_BODY,
        );
    }
    let checkpoint = match (action, body.checkpoint) {
        (ProductControlAction::Pause, Some(Some(checkpoint))) => {
            if checkpoint.validate().is_err() {
                return product_write_denial(
                    shared,
                    auth,
                    Some(project_id),
                    path,
                    400,
                    PRODUCT_ERROR_INVALID_BODY,
                );
            }
            // A secret-shaped safe-point checkpoint is never stored in
            // silently redacted form: the configured redactor must leave the
            // full checkpoint state unchanged, otherwise the route answers
            // `invalid_body` before any storage call.
            let state = checkpoint.to_state();
            if !shared
                .redactor
                .redact_json(&state)
                .is_ok_and(|redacted| redacted == state)
            {
                return product_write_denial(
                    shared,
                    auth,
                    Some(project_id),
                    path,
                    400,
                    PRODUCT_ERROR_INVALID_BODY,
                );
            }
            Some(checkpoint)
        }
        (_, Some(_)) => {
            return product_write_denial(
                shared,
                auth,
                Some(project_id),
                path,
                400,
                PRODUCT_ERROR_INVALID_BODY,
            );
        }
        (_, None) => None,
    };
    let Some(control) = &shared.product_control else {
        return product_write_denial(
            shared,
            auth,
            Some(project_id),
            path,
            503,
            PRODUCT_ERROR_SOURCE_UNAVAILABLE,
        );
    };
    let result = match &checkpoint {
        Some(checkpoint) => {
            control.pause_task(project_id, task_id, body.expected_version, checkpoint)
        }
        None => control.control_task(project_id, task_id, action, body.expected_version),
    };
    match result {
        Ok(task) => {
            shared.audit(
                Some(project_id),
                &auth.session.device_id,
                AuditAction::RemoteSession,
                path,
                "allowed",
                json!({"task_id": task_id, "action": action.as_str()}),
            );
            product_write_json_response(
                shared,
                200,
                json!({
                    "contract_version": PRODUCT_API_CONTRACT_VERSION,
                    "task": task.to_json()
                }),
                &PRODUCT_WRITE_RESPONSE_KEYS,
                "task",
                &PRODUCT_TASK_KEYS,
            )
        }
        Err(error) => product_control_error_response(shared, auth, Some(project_id), path, &error),
    }
}

/// Contract-version-3 steering route: validates the body (mirroring the
/// storage steering validation) before any storage call and records the
/// steering through `Database::steer_task`. The note is redacted by the
/// storage path through the injected redactor.
fn handle_product_steer(
    shared: &Shared,
    request: &HttpRequest,
    auth: &AuthOutcome,
    project_id: &str,
    task_id: &str,
    path: &str,
) -> HttpResponse {
    if let Some(response) = product_write_authority(shared, auth, Some(project_id), path) {
        return response;
    }
    if !valid_product_task_id(task_id) {
        return product_write_denial(
            shared,
            auth,
            Some(project_id),
            path,
            400,
            PRODUCT_ERROR_INVALID_BODY,
        );
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct SteerRequest {
        expected_version: u32,
        from_step: i64,
        invalidated_steps: Vec<i64>,
        invalidated_approvals: Vec<String>,
        #[serde(default, deserialize_with = "present_string")]
        note: Option<String>,
    }
    let body = request
        .query
        .is_empty()
        .then(|| serde_json::from_slice::<SteerRequest>(&request.body).ok())
        .flatten();
    let Some(body) = body else {
        return product_write_denial(
            shared,
            auth,
            Some(project_id),
            path,
            400,
            PRODUCT_ERROR_INVALID_BODY,
        );
    };
    let invalid = || {
        product_write_denial(
            shared,
            auth,
            Some(project_id),
            path,
            400,
            PRODUCT_ERROR_INVALID_BODY,
        )
    };
    if body.expected_version == 0 || body.expected_version > PRODUCT_MAX_EXPECTED_VERSION {
        return invalid();
    }
    if !(0..=PRODUCT_MAX_STEP).contains(&body.from_step) {
        return invalid();
    }
    if body.invalidated_steps.len() > PRODUCT_MAX_STEER_ITEMS
        || body.invalidated_approvals.len() > PRODUCT_MAX_STEER_ITEMS
    {
        return invalid();
    }
    let mut seen_steps: Vec<i64> = Vec::with_capacity(body.invalidated_steps.len());
    for step in &body.invalidated_steps {
        if *step < body.from_step || seen_steps.contains(step) {
            return invalid();
        }
        seen_steps.push(*step);
    }
    if !body
        .invalidated_approvals
        .iter()
        .all(|id| valid_product_control_token(id, PRODUCT_TASK_ID_MAX_BYTES))
    {
        return invalid();
    }
    if body.note.as_deref().is_some_and(|note| {
        note.is_empty()
            || note.chars().count() > PRODUCT_MAX_NOTE_CHARS
            || note.chars().any(char::is_control)
    }) {
        return invalid();
    }
    if body.invalidated_steps.is_empty()
        && body.invalidated_approvals.is_empty()
        && body.note.is_none()
    {
        return invalid();
    }
    let Some(control) = &shared.product_control else {
        return product_write_denial(
            shared,
            auth,
            Some(project_id),
            path,
            503,
            PRODUCT_ERROR_SOURCE_UNAVAILABLE,
        );
    };
    let update = ProductSteerUpdate {
        from_step: body.from_step,
        invalidated_steps: body.invalidated_steps,
        invalidated_approvals: body.invalidated_approvals,
        note: body.note,
    };
    match control.steer_task(project_id, task_id, body.expected_version, &update) {
        Ok(task) => {
            shared.audit(
                Some(project_id),
                &auth.session.device_id,
                AuditAction::RemoteSession,
                path,
                "allowed",
                json!({"task_id": task_id, "action": "steer"}),
            );
            product_write_json_response(
                shared,
                200,
                json!({
                    "contract_version": PRODUCT_API_CONTRACT_VERSION,
                    "task": task.to_json()
                }),
                &PRODUCT_WRITE_RESPONSE_KEYS,
                "task",
                &PRODUCT_TASK_KEYS,
            )
        }
        Err(error) => product_control_error_response(shared, auth, Some(project_id), path, &error),
    }
}

/// Fixed product actor string recorded on emergency-stop history rows.
fn product_emergency_actor(auth: &AuthOutcome) -> String {
    format!("remote:{}", auth.session.device_id)
}

fn product_emergency_stop_response(
    shared: &Shared,
    state: crate::product_api::ProductEmergencyStopState,
) -> HttpResponse {
    product_write_json_response(
        shared,
        200,
        json!({
            "contract_version": PRODUCT_API_CONTRACT_VERSION,
            "emergency_stop": state.to_json()
        }),
        &["contract_version", "emergency_stop"],
        "emergency_stop",
        &PRODUCT_EMERGENCY_STOP_KEYS,
    )
}

const PRODUCT_ROUTE_MODES: [&str; 8] = [
    "automatic",
    "quality",
    "balanced",
    "economy",
    "subscription_first",
    "local_first",
    "manual",
    "pinned",
];
const PRODUCT_ROUTE_POLICIES: [&str; 5] = [
    "local_only",
    "approved_providers",
    "standard",
    "restricted",
    "custom",
];
const PRODUCT_ROUTE_SCOPES: [&str; 3] = ["project", "agent", "task"];

fn valid_product_route_scope_token(value: &str, max_chars: usize) -> bool {
    !value.is_empty()
        && value.chars().count() <= max_chars
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.' | b':'))
}

fn valid_product_route_scope_providers(providers: &[String]) -> bool {
    if providers.len() > PRODUCT_ROUTE_SCOPE_PROVIDER_LIMIT {
        return false;
    }
    let mut seen: Vec<&str> = Vec::with_capacity(providers.len());
    for provider in providers {
        if !valid_product_route_scope_token(provider, PRODUCT_ROUTE_SCOPE_PROVIDER_TOKEN_CHARS)
            || seen.contains(&provider.as_str())
        {
            return false;
        }
        seen.push(provider.as_str());
    }
    true
}

/// Exact-shape gate of one ten-key route-scope setting entry. A `project`
/// scope row must reference the authorized project itself and provider lists
/// must be unique.
fn product_route_scope_setting_shape_ok(setting: &Value, project_id: &str) -> bool {
    let scope = setting.get("scope").and_then(Value::as_str);
    has_exact_keys(setting, &PRODUCT_ROUTE_SCOPE_SETTING_KEYS)
        && scope.is_some_and(|scope| PRODUCT_ROUTE_SCOPES.contains(&scope))
        && setting
            .get("scope_ref")
            .and_then(Value::as_str)
            .is_some_and(|scope_ref| {
                valid_product_route_scope_token(scope_ref, PRODUCT_ROUTE_SCOPE_REF_CHARS)
                    && (scope != Some("project") || scope_ref == project_id)
            })
        && setting
            .get("route_mode")
            .and_then(Value::as_str)
            .is_some_and(|route_mode| PRODUCT_ROUTE_MODES.contains(&route_mode))
        && setting
            .get("policy")
            .and_then(Value::as_str)
            .is_some_and(|policy| PRODUCT_ROUTE_POLICIES.contains(&policy))
        && setting.get("local_only").is_some_and(Value::is_boolean)
        && setting.get("allowed_providers").is_some_and(|value| {
            value.is_null()
                || value.as_array().is_some_and(|items| {
                    let mut seen: Vec<&str> = Vec::with_capacity(items.len());
                    items.len() <= PRODUCT_ROUTE_SCOPE_PROVIDER_LIMIT
                        && items.iter().all(|item| {
                            item.as_str().is_some_and(|provider| {
                                valid_product_route_scope_token(
                                    provider,
                                    PRODUCT_ROUTE_SCOPE_PROVIDER_TOKEN_CHARS,
                                ) && !seen.contains(&provider)
                                    && {
                                        seen.push(provider);
                                        true
                                    }
                            })
                        })
                })
        })
        && setting.get("pinned_provider").is_some_and(|value| {
            value.is_null()
                || value.as_str().is_some_and(|provider| {
                    valid_product_route_scope_token(
                        provider,
                        PRODUCT_ROUTE_SCOPE_PIN_PROVIDER_CHARS,
                    )
                })
        })
        && setting.get("pinned_model").is_some_and(|value| {
            value.is_null()
                || value.as_str().is_some_and(|model| {
                    valid_product_route_scope_token(model, PRODUCT_ROUTE_SCOPE_PIN_MODEL_CHARS)
                })
        })
        && setting
            .get("paid_fallback_authorized")
            .is_some_and(|value| value.is_null() || value.is_boolean())
        && setting.get("updated_at").is_some_and(Value::is_i64)
}

/// Contract-version-8 project route-scope read: owner session (no fresh
/// empty query, bounded listing of the project's stored
/// settings for the session's allowed project. Allowed reads are not audited.
fn handle_product_route_scope_list(
    shared: &Shared,
    request: &HttpRequest,
    auth: &AuthOutcome,
    project_id: &str,
    path: &str,
) -> HttpResponse {
    if auth.session.role != Role::Owner {
        shared.audit(
            Some(project_id),
            &auth.session.device_id,
            AuditAction::BlockedAction,
            path,
            "denied",
            json!({"reason": PRODUCT_ERROR_OWNER_REQUIRED}),
        );
        return HttpResponse::json(403, json!({"error": PRODUCT_ERROR_OWNER_REQUIRED}));
    }
    if !request.query.is_empty() {
        shared.audit(
            Some(project_id),
            &auth.session.device_id,
            AuditAction::BlockedAction,
            path,
            "denied",
            json!({"reason": PRODUCT_ERROR_INVALID_QUERY}),
        );
        return HttpResponse::json(400, json!({"error": PRODUCT_ERROR_INVALID_QUERY}));
    }
    let Some(product) = shared.product.as_ref() else {
        return product_write_denial(
            shared,
            auth,
            Some(project_id),
            path,
            503,
            PRODUCT_ERROR_SOURCE_UNAVAILABLE,
        );
    };
    match product.route_scope_settings(project_id) {
        Ok(list) => product_route_scope_list_response(shared, auth, project_id, path, list),
        Err(_) => product_write_denial(
            shared,
            auth,
            Some(project_id),
            path,
            503,
            PRODUCT_ERROR_SOURCE_UNAVAILABLE,
        ),
    }
}

fn product_route_scope_list_response(
    shared: &Shared,
    auth: &AuthOutcome,
    project_id: &str,
    path: &str,
    list: ProductRouteScopeList,
) -> HttpResponse {
    let body = list.to_json(project_id);
    let shapes_ok = has_exact_keys(&body, &PRODUCT_ROUTE_SCOPE_LIST_RESPONSE_KEYS)
        && body.get("project_id").and_then(Value::as_str) == Some(project_id)
        && body
            .get("settings")
            .and_then(Value::as_array)
            .is_some_and(|items| {
                items.len() <= PRODUCT_ROUTE_SCOPE_LIST_LIMIT
                    && items
                        .iter()
                        .all(|setting| product_route_scope_setting_shape_ok(setting, project_id))
            })
        && body
            .get("truncated")
            .and_then(Value::as_bool)
            .is_some_and(|truncated| {
                !truncated
                    || body
                        .get("settings")
                        .and_then(Value::as_array)
                        .is_some_and(|items| items.len() == PRODUCT_ROUTE_SCOPE_LIST_LIMIT)
            });
    if !shapes_ok
        || !shared
            .redactor
            .redact_json(&body)
            .is_ok_and(|redacted| redacted == body)
    {
        return product_write_denial(
            shared,
            auth,
            Some(project_id),
            path,
            503,
            PRODUCT_ERROR_SOURCE_UNAVAILABLE,
        );
    }
    HttpResponse::json(200, body)
}

const PRODUCT_QUOTA_SCOPES: [&str; 9] = [
    "global",
    "provider",
    "account",
    "project",
    "task",
    "subagent",
    "optimization",
    "daily",
    "monthly",
];
const PRODUCT_QUOTA_WINDOWS: [&str; 9] = [
    "request",
    "token",
    "concurrency",
    "model",
    "account",
    "daily",
    "session",
    "weekly",
    "subscription",
];
const PRODUCT_QUOTA_LABELS: [&str; 4] = ["reported", "calculated", "estimated", "unknown"];

/// Exact-shape gate of one nine-key quota snapshot entry, including enum
/// values, bounded scope reference and window label, and the Q29 label/value
/// consistency (an `unknown` label carries no limit, used value or reset).
fn product_quota_snapshot_shape_ok(snapshot: &Value) -> bool {
    if !has_exact_keys(snapshot, &PRODUCT_QUOTA_USAGE_SNAPSHOT_KEYS) {
        return false;
    }
    let scope_ok = snapshot
        .get("scope")
        .and_then(Value::as_str)
        .is_some_and(|value| PRODUCT_QUOTA_SCOPES.contains(&value));
    let window_ok = snapshot
        .get("window")
        .and_then(Value::as_str)
        .is_some_and(|value| PRODUCT_QUOTA_WINDOWS.contains(&value));
    let scope_ref_ok = snapshot
        .get("scope_ref")
        .and_then(Value::as_str)
        .is_some_and(|value| valid_product_route_scope_token(value, PRODUCT_ROUTE_SCOPE_REF_CHARS));
    let window_label_ok = match snapshot.get("window_label") {
        Some(Value::Null) => true,
        Some(Value::String(label)) => valid_quota_window_label(label),
        _ => false,
    };
    let recorded_at_ok = snapshot
        .get("recorded_at")
        .and_then(Value::as_i64)
        .is_some();
    let label = snapshot.get("label").and_then(Value::as_str);
    let values_ok = match label {
        Some("unknown") => {
            snapshot.get("limit_value").is_some_and(Value::is_null)
                && snapshot.get("used_value").is_some_and(Value::is_null)
                && snapshot.get("reset_at").is_some_and(Value::is_null)
        }
        Some(label) if PRODUCT_QUOTA_LABELS.contains(&label) => {
            let limit_ok = snapshot
                .get("limit_value")
                .and_then(Value::as_u64)
                .is_some_and(|value| value > 0);
            let used_ok = snapshot.get("used_value").and_then(Value::as_u64).is_some();
            let reset_ok = match snapshot.get("reset_at") {
                Some(Value::Null) => true,
                Some(value) => value.as_i64().is_some_and(|at| at > 0),
                None => false,
            };
            limit_ok && used_ok && reset_ok
        }
        _ => false,
    };
    scope_ok && window_ok && scope_ref_ok && window_label_ok && recorded_at_ok && values_ok
}

/// Contract-version-10 project quota-usage read: owner session (no fresh
/// empty query, bounded latest recorded quota snapshots for
/// the session's allowed project. Allowed reads are not audited.
fn handle_product_quota_usage(
    shared: &Shared,
    request: &HttpRequest,
    auth: &AuthOutcome,
    project_id: &str,
    path: &str,
) -> HttpResponse {
    if auth.session.role != Role::Owner {
        shared.audit(
            Some(project_id),
            &auth.session.device_id,
            AuditAction::BlockedAction,
            path,
            "denied",
            json!({"reason": PRODUCT_ERROR_OWNER_REQUIRED}),
        );
        return HttpResponse::json(403, json!({"error": PRODUCT_ERROR_OWNER_REQUIRED}));
    }
    if !request.query.is_empty() {
        shared.audit(
            Some(project_id),
            &auth.session.device_id,
            AuditAction::BlockedAction,
            path,
            "denied",
            json!({"reason": PRODUCT_ERROR_INVALID_QUERY}),
        );
        return HttpResponse::json(400, json!({"error": PRODUCT_ERROR_INVALID_QUERY}));
    }
    let Some(product) = shared.product.as_ref() else {
        return product_write_denial(
            shared,
            auth,
            Some(project_id),
            path,
            503,
            PRODUCT_ERROR_SOURCE_UNAVAILABLE,
        );
    };
    match product.quota_usage(project_id) {
        Ok(list) => product_quota_usage_response(shared, auth, project_id, path, list),
        Err(_) => product_write_denial(
            shared,
            auth,
            Some(project_id),
            path,
            503,
            PRODUCT_ERROR_SOURCE_UNAVAILABLE,
        ),
    }
}

fn product_quota_usage_response(
    shared: &Shared,
    auth: &AuthOutcome,
    project_id: &str,
    path: &str,
    list: ProductQuotaUsageList,
) -> HttpResponse {
    let body = list.to_json(project_id);
    let shapes_ok = has_exact_keys(&body, &PRODUCT_QUOTA_USAGE_RESPONSE_KEYS)
        && body.get("project_id").and_then(Value::as_str) == Some(project_id)
        && body
            .get("snapshots")
            .and_then(Value::as_array)
            .is_some_and(|items| {
                items.len() <= PRODUCT_QUOTA_USAGE_LIMIT
                    && items.iter().all(product_quota_snapshot_shape_ok)
            })
        && body
            .get("truncated")
            .and_then(Value::as_bool)
            .is_some_and(|truncated| {
                !truncated
                    || body
                        .get("snapshots")
                        .and_then(Value::as_array)
                        .is_some_and(|items| items.len() == PRODUCT_QUOTA_USAGE_LIMIT)
            });
    if !shapes_ok
        || !shared
            .redactor
            .redact_json(&body)
            .is_ok_and(|redacted| redacted == body)
    {
        return product_write_denial(
            shared,
            auth,
            Some(project_id),
            path,
            503,
            PRODUCT_ERROR_SOURCE_UNAVAILABLE,
        );
    }
    HttpResponse::json(200, body)
}

fn product_extension_semver_ok(value: &str) -> bool {
    let parts: Vec<&str> = value.split('.').collect();
    parts.len() == 3
        && parts.iter().all(|part| {
            !part.is_empty()
                && part.len() <= 9
                && part.bytes().all(|b| b.is_ascii_digit())
                && !(part.len() > 1 && part.starts_with('0'))
                && part
                    .parse::<u32>()
                    .is_ok_and(|number| number <= 999_999_999)
        })
}

fn product_extension_id_ok(value: &str) -> bool {
    let bytes = value.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= PRODUCT_EXTENSION_ID_MAX_CHARS
        && (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        && bytes.iter().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        })
}

fn product_extension_text_ok(value: &str, max_chars: usize) -> bool {
    !value.is_empty()
        && value.chars().count() <= max_chars
        && !value.chars().any(char::is_control)
        && value.trim() == value
}

fn product_extension_target_ok(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= PRODUCT_EXTENSION_TARGET_MAX_CHARS
        && value.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'.' | b'_'
                        | b':'
                        | b'/'
                        | b'*'
                        | b'@'
                        | b'%'
                        | b'='
                        | b','
                        | b'+'
                        | b'~'
                        | b'-'
                )
        })
}

fn product_extension_credential_ok(value: &str) -> bool {
    let bytes = value.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= PRODUCT_EXTENSION_CREDENTIAL_MAX_CHARS
        && (bytes[0].is_ascii_alphanumeric() || bytes[0] == b'_')
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
}

fn product_extension_permission_rank(permission: &Value) -> Option<(usize, &str)> {
    if !has_exact_keys(permission, &PRODUCT_EXTENSION_PERMISSION_KEYS) {
        return None;
    }
    let kind = permission.get("kind").and_then(Value::as_str)?;
    let target = permission.get("target").and_then(Value::as_str)?;
    if !PRODUCT_EXTENSION_PERMISSION_KINDS.contains(&kind) || !product_extension_target_ok(target) {
        return None;
    }
    let rank = PRODUCT_EXTENSION_PERMISSION_KINDS
        .iter()
        .position(|candidate| *candidate == kind)?;
    Some((rank, target))
}

fn product_extension_permissions_ok(value: &Value) -> bool {
    let Some(items) = value.as_array() else {
        return false;
    };
    if items.len() > PRODUCT_EXTENSION_PERMISSION_LIMIT {
        return false;
    }
    let mut previous: Option<(usize, &str)> = None;
    for item in items {
        let Some(current) = product_extension_permission_rank(item) else {
            return false;
        };
        if previous.is_some_and(|previous| current <= previous) {
            return false;
        }
        previous = Some(current);
    }
    true
}

fn product_extension_credentials_ok(value: &Value) -> bool {
    let Some(items) = value.as_array() else {
        return false;
    };
    if items.len() > PRODUCT_EXTENSION_CREDENTIAL_LIMIT {
        return false;
    }
    let mut previous: Option<&str> = None;
    for item in items {
        let Some(current) = item.as_str() else {
            return false;
        };
        if !product_extension_credential_ok(current) {
            return false;
        }
        if previous.is_some_and(|previous| current <= previous) {
            return false;
        }
        previous = Some(current);
    }
    true
}

/// Exact-shape gate of one eleven-key contract-version-13 extension row:
/// enum values, extension id and semantic version grammar, bounded trimmed
/// control-free name, permissions strictly sorted by kind order then target,
/// sorted unique credential names, and a 64-lowercase-hex permission digest.
fn product_extension_shape_ok(row: &Value) -> bool {
    if !has_exact_keys(row, &PRODUCT_EXTENSION_KEYS) {
        return false;
    }
    let enum_ok = |key: &str, allowed: &[&str]| {
        row.get(key)
            .and_then(Value::as_str)
            .is_some_and(|value| allowed.contains(&value))
    };
    let extension_id_ok = row
        .get("extension_id")
        .and_then(Value::as_str)
        .is_some_and(product_extension_id_ok);
    let version_ok = row
        .get("version")
        .and_then(Value::as_str)
        .is_some_and(product_extension_semver_ok);
    let name_ok = row
        .get("name")
        .and_then(Value::as_str)
        .is_some_and(|value| product_extension_text_ok(value, PRODUCT_EXTENSION_NAME_MAX_CHARS));
    let digest_ok = row
        .get("permission_digest")
        .and_then(Value::as_str)
        .is_some_and(|value| {
            value.len() == PRODUCT_EXTENSION_DIGEST_CHARS
                && value
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        });
    extension_id_ok
        && version_ok
        && enum_ok("extension_type", &PRODUCT_EXTENSION_TYPES)
        && name_ok
        && enum_ok("install_scope", &PRODUCT_EXTENSION_INSTALL_SCOPES)
        && enum_ok("install_state", &PRODUCT_EXTENSION_INSTALL_STATES)
        && row
            .get("requested_permissions")
            .is_some_and(product_extension_permissions_ok)
        && row
            .get("credential_names")
            .is_some_and(product_extension_credentials_ok)
        && digest_ok
        && enum_ok("review_state", &PRODUCT_EXTENSION_REVIEW_STATES)
        && enum_ok(
            "project_activation_state",
            &PRODUCT_EXTENSION_ACTIVATION_STATES,
        )
}

/// Contract-version-13 project extensions read: authenticated project session
/// (allowed_projects scope checked by the dispatcher
/// and no owner-role gate), empty query, bounded metadata-only extension
/// overview for the session's allowed project. Allowed reads are not audited.
fn handle_product_extensions(
    shared: &Shared,
    request: &HttpRequest,
    auth: &AuthOutcome,
    project_id: &str,
    path: &str,
) -> HttpResponse {
    if !request.query.is_empty() {
        shared.audit(
            Some(project_id),
            &auth.session.device_id,
            AuditAction::BlockedAction,
            path,
            "denied",
            json!({"reason": PRODUCT_ERROR_INVALID_QUERY}),
        );
        return HttpResponse::json(400, json!({"error": PRODUCT_ERROR_INVALID_QUERY}));
    }
    let Some(product) = shared.product.as_ref() else {
        return product_write_denial(
            shared,
            auth,
            Some(project_id),
            path,
            503,
            PRODUCT_ERROR_SOURCE_UNAVAILABLE,
        );
    };
    match product.extensions(project_id) {
        Ok(list) => product_extensions_response(shared, auth, project_id, path, list),
        Err(_) => product_write_denial(
            shared,
            auth,
            Some(project_id),
            path,
            503,
            PRODUCT_ERROR_SOURCE_UNAVAILABLE,
        ),
    }
}

fn product_extensions_response(
    shared: &Shared,
    auth: &AuthOutcome,
    project_id: &str,
    path: &str,
    list: ProductExtensionsList,
) -> HttpResponse {
    let body = list.to_json(project_id);
    let shapes_ok = has_exact_keys(&body, &PRODUCT_EXTENSIONS_RESPONSE_KEYS)
        && body.get("project_id").and_then(Value::as_str) == Some(project_id)
        && body
            .get("extensions")
            .and_then(Value::as_array)
            .is_some_and(|items| {
                items.len() <= PRODUCT_EXTENSIONS_LIMIT
                    && items.iter().all(product_extension_shape_ok)
            })
        && body
            .get("truncated")
            .and_then(Value::as_bool)
            .is_some_and(|truncated| {
                !truncated
                    || body
                        .get("extensions")
                        .and_then(Value::as_array)
                        .is_some_and(|items| items.len() == PRODUCT_EXTENSIONS_LIMIT)
            });
    if !shapes_ok
        || !shared
            .redactor
            .redact_json(&body)
            .is_ok_and(|redacted| redacted == body)
    {
        return product_write_denial(
            shared,
            auth,
            Some(project_id),
            path,
            503,
            PRODUCT_ERROR_SOURCE_UNAVAILABLE,
        );
    }
    HttpResponse::json(200, body)
}

fn product_route_scope_write_body(
    action: &str,
    setting: Option<&ProductRouteScopeSetting>,
) -> Value {
    json!({
        "contract_version": PRODUCT_API_CONTRACT_VERSION,
        "action": action,
        "setting": setting.map(ProductRouteScopeSetting::to_json),
    })
}

/// Exact-shape and redaction gate of one route-scope set/clear response body.
fn product_route_scope_write_body_ok(
    shared: &Shared,
    project_id: &str,
    action: &str,
    body: &Value,
) -> bool {
    let shapes_ok = has_exact_keys(body, &PRODUCT_ROUTE_SCOPE_WRITE_RESPONSE_KEYS)
        && body.get("action").and_then(Value::as_str) == Some(action)
        && body.get("setting").is_some_and(|value| {
            if value.is_null() {
                action == "clear"
            } else {
                product_route_scope_setting_shape_ok(value, project_id)
            }
        });
    shapes_ok
        && shared
            .redactor
            .redact_json(body)
            .is_ok_and(|redacted| *body == redacted)
}

/// Contract-version-9 project route-scope pin-approval request: owner write
/// with Origin/CSRF, empty query and an exact-key body
/// bound to one exact project-scoped target and requested pin pair. Submits
/// one pending one-time canonical approval to the shared WP02 store; the
/// canonical values are checked against the redactor before submission.
fn handle_product_route_scope_pin_approval(
    shared: &Shared,
    request: &HttpRequest,
    auth: &AuthOutcome,
    project_id: &str,
    path: &str,
) -> HttpResponse {
    if let Some(response) = product_write_authority(shared, auth, Some(project_id), path) {
        return response;
    }
    if !request.query.is_empty() {
        return route_scope_invalid_body(shared, auth, project_id, path);
    }
    let Ok(body) = serde_json::from_slice::<Value>(&request.body) else {
        return route_scope_invalid_body(shared, auth, project_id, path);
    };
    let Some(object) = body.as_object() else {
        return route_scope_invalid_body(shared, auth, project_id, path);
    };
    let (Some(action), Some(scope), Some(scope_ref)) = (
        object.get("action").and_then(Value::as_str),
        object.get("scope").and_then(Value::as_str),
        object.get("scope_ref").and_then(Value::as_str),
    ) else {
        return route_scope_invalid_body(shared, auth, project_id, path);
    };
    if !PRODUCT_ROUTE_SCOPES.contains(&scope)
        || !valid_product_route_scope_token(scope_ref, PRODUCT_ROUTE_SCOPE_REF_CHARS)
        || (scope == "project" && scope_ref != project_id)
    {
        return route_scope_invalid_body(shared, auth, project_id, path);
    }
    let (pinned_provider, pinned_model) = match action {
        "set" => {
            if !has_exact_keys(&body, &PRODUCT_ROUTE_SCOPE_PIN_APPROVAL_SET_BODY_KEYS) {
                return route_scope_invalid_body(shared, auth, project_id, path);
            }
            let pinned_provider = match object.get("pinned_provider") {
                Some(Value::Null) => None,
                Some(Value::String(value))
                    if valid_product_route_scope_token(
                        value,
                        PRODUCT_ROUTE_SCOPE_PIN_PROVIDER_CHARS,
                    ) =>
                {
                    Some(value.clone())
                }
                _ => return route_scope_invalid_body(shared, auth, project_id, path),
            };
            let pinned_model = match object.get("pinned_model") {
                Some(Value::Null) => None,
                Some(Value::String(value))
                    if valid_product_route_scope_token(
                        value,
                        PRODUCT_ROUTE_SCOPE_PIN_MODEL_CHARS,
                    ) =>
                {
                    Some(value.clone())
                }
                _ => return route_scope_invalid_body(shared, auth, project_id, path),
            };
            (pinned_provider, pinned_model)
        }
        "clear" => {
            if !has_exact_keys(&body, &PRODUCT_ROUTE_SCOPE_PIN_APPROVAL_CLEAR_BODY_KEYS) {
                return route_scope_invalid_body(shared, auth, project_id, path);
            }
            (None, None)
        }
        _ => return route_scope_invalid_body(shared, auth, project_id, path),
    };
    let Ok(scope_kind) = RouteScopeKind::from_str(scope) else {
        return route_scope_invalid_body(shared, auth, project_id, path);
    };
    let Some(source) = shared.product_approvals.as_ref() else {
        return product_write_denial(
            shared,
            auth,
            Some(project_id),
            path,
            503,
            PRODUCT_ERROR_SOURCE_UNAVAILABLE,
        );
    };
    // Fail closed before submission when the configured redactor would change
    // any canonical scope value (for example a canary-shaped pin token).
    let expected_scope = pin_change_approval_scope(
        project_id,
        scope_kind,
        scope_ref,
        pinned_provider.as_deref(),
        pinned_model.as_deref(),
    );
    let canonical_ok = serde_json::to_value(&expected_scope).is_ok_and(|value| {
        shared
            .redactor
            .redact_json(&value)
            .is_ok_and(|redacted| redacted == value)
    });
    if !canonical_ok {
        return product_write_denial(
            shared,
            auth,
            Some(project_id),
            path,
            503,
            PRODUCT_ERROR_SOURCE_UNAVAILABLE,
        );
    }
    let draft = ProductPinChangeApprovalDraft {
        project_id: project_id.to_string(),
        scope: scope_kind,
        scope_ref: scope_ref.to_string(),
        pinned_provider,
        pinned_model,
    };
    match source.request_pin_change(&draft) {
        Ok(submission) => {
            let approval = submission.approval;
            // The source returns an approval for this request; verify it is
            // actually bound to this project and canonical scope before using
            // its id for cleanup or returning it. A mismatched record is never
            // withdrawn (it may belong to another request) and fails closed.
            let expected_hash = expected_scope.request_hash();
            let bound_to_request = approval.project_id == expected_scope.project_id
                && approval.task_id == expected_scope.task_id
                && approval.tool == expected_scope.tool
                && approval.operation == expected_scope.operation
                && approval.target == expected_scope.target
                && approval.parameters == expected_scope.parameters
                && approval.credential_scope == expected_scope.credential_scope
                && approval.risk == expected_scope.risk.as_str()
                && approval.scope_hash == expected_hash
                && approval.status == "pending"
                && approval.one_time
                && approval.expires_at.is_none();
            if !bound_to_request {
                shared.audit(
                    Some(project_id),
                    &auth.session.device_id,
                    AuditAction::BlockedAction,
                    path,
                    "denied",
                    json!({
                        "reason": PRODUCT_ERROR_SOURCE_UNAVAILABLE,
                        "detail": "approval_not_bound_to_request",
                    }),
                );
                return HttpResponse::json(503, json!({"error": PRODUCT_ERROR_SOURCE_UNAVAILABLE}));
            }
            let body = json!({
                "contract_version": PRODUCT_API_CONTRACT_VERSION,
                "approval": approval.to_json(),
            });
            if !product_fixed_redaction_ok(
                shared,
                &body,
                &PRODUCT_APPROVAL_RESPONSE_KEYS,
                "approval",
                &PRODUCT_APPROVAL_KEYS,
            ) {
                // Fail closed. Withdraw only a new pending record created by
                // this request, and only through the compare-and-set pending
                // withdrawal; a reused (or concurrently decided) record is
                // left untouched. Report a failed withdrawal in the blocked
                // audit detail while keeping the fixed 503 body.
                let mut detail = None;
                if submission.created {
                    match source.withdraw_pin_change(&approval.approval_id) {
                        Ok(()) => {}
                        Err(_) => detail = Some("withdrawal_failed"),
                    }
                }
                let detail_json = match detail {
                    Some(detail) => json!({
                        "reason": PRODUCT_ERROR_SOURCE_UNAVAILABLE,
                        "detail": detail,
                    }),
                    None => json!({"reason": PRODUCT_ERROR_SOURCE_UNAVAILABLE}),
                };
                shared.audit(
                    Some(project_id),
                    &auth.session.device_id,
                    AuditAction::BlockedAction,
                    path,
                    "denied",
                    detail_json,
                );
                return HttpResponse::json(503, json!({"error": PRODUCT_ERROR_SOURCE_UNAVAILABLE}));
            }
            shared.audit(
                Some(project_id),
                &auth.session.device_id,
                AuditAction::RemoteSession,
                path,
                "allowed",
                json!({
                    "action": "route_scope_pin_approval_request",
                    "approval_id": approval.approval_id.clone(),
                    "scope": scope,
                    "scope_ref": scope_ref,
                }),
            );
            HttpResponse::json(200, body)
        }
        Err(error) => product_approval_error_response(shared, auth, Some(project_id), path, &error),
    }
}

fn route_scope_invalid_body(
    shared: &Shared,
    auth: &AuthOutcome,
    project_id: &str,
    path: &str,
) -> HttpResponse {
    product_write_denial(
        shared,
        auth,
        Some(project_id),
        path,
        400,
        PRODUCT_ERROR_INVALID_BODY,
    )
}

/// Contract-version-8 project route-scope set/clear write: owner session,
/// Origin/CSRF, empty query and an exact-key body
/// validated with the storage route-scope bounds before any write. A request
/// whose `(pinned_provider, pinned_model)` pair differs from the stored pair
/// requires a contract-version-9 `approval_id`; without one it is refused with
/// `409 pin_approval_required` and no row change, and with one the control
/// bridge revalidates and consumes the canonical one-time approval before the
/// storage write sets `pin_change_approved = true`.
fn handle_product_route_scope_write(
    shared: &Shared,
    request: &HttpRequest,
    auth: &AuthOutcome,
    project_id: &str,
    path: &str,
) -> HttpResponse {
    if let Some(response) = product_write_authority(shared, auth, Some(project_id), path) {
        return response;
    }
    if !request.query.is_empty() {
        return route_scope_invalid_body(shared, auth, project_id, path);
    }
    let Ok(body) = serde_json::from_slice::<Value>(&request.body) else {
        return route_scope_invalid_body(shared, auth, project_id, path);
    };
    let Some(object) = body.as_object() else {
        return route_scope_invalid_body(shared, auth, project_id, path);
    };
    let (Some(action), Some(scope), Some(scope_ref)) = (
        object.get("action").and_then(Value::as_str),
        object.get("scope").and_then(Value::as_str),
        object.get("scope_ref").and_then(Value::as_str),
    ) else {
        return route_scope_invalid_body(shared, auth, project_id, path);
    };
    if !PRODUCT_ROUTE_SCOPES.contains(&scope)
        || !valid_product_route_scope_token(scope_ref, PRODUCT_ROUTE_SCOPE_REF_CHARS)
        || (scope == "project" && scope_ref != project_id)
    {
        return route_scope_invalid_body(shared, auth, project_id, path);
    }
    match action {
        "set" => {
            let keys_ok = object
                .keys()
                .all(|key| PRODUCT_ROUTE_SCOPE_SET_BODY_KEYS.contains(&key.as_str()))
                && [
                    "action",
                    "scope",
                    "scope_ref",
                    "route_mode",
                    "policy",
                    "local_only",
                ]
                .iter()
                .all(|key| object.contains_key(*key));
            let route_mode = object.get("route_mode").and_then(Value::as_str);
            let policy = object.get("policy").and_then(Value::as_str);
            let local_only = object.get("local_only").and_then(Value::as_bool);
            if !keys_ok {
                return route_scope_invalid_body(shared, auth, project_id, path);
            }
            let (Some(route_mode), Some(policy), Some(local_only)) =
                (route_mode, policy, local_only)
            else {
                return route_scope_invalid_body(shared, auth, project_id, path);
            };
            if !PRODUCT_ROUTE_MODES.contains(&route_mode)
                || !PRODUCT_ROUTE_POLICIES.contains(&policy)
            {
                return route_scope_invalid_body(shared, auth, project_id, path);
            }
            let allowed_providers = match object.get("allowed_providers") {
                None | Some(Value::Null) => None,
                Some(Value::Array(items)) => {
                    let Some(list) = items
                        .iter()
                        .map(|item| item.as_str().map(str::to_string))
                        .collect::<Option<Vec<String>>>()
                    else {
                        return route_scope_invalid_body(shared, auth, project_id, path);
                    };
                    if !valid_product_route_scope_providers(&list) {
                        return route_scope_invalid_body(shared, auth, project_id, path);
                    }
                    Some(list)
                }
                Some(_) => return route_scope_invalid_body(shared, auth, project_id, path),
            };
            let pinned_provider = match object.get("pinned_provider") {
                None | Some(Value::Null) => None,
                Some(Value::String(value))
                    if valid_product_route_scope_token(
                        value,
                        PRODUCT_ROUTE_SCOPE_PIN_PROVIDER_CHARS,
                    ) =>
                {
                    Some(value.clone())
                }
                Some(_) => return route_scope_invalid_body(shared, auth, project_id, path),
            };
            let pinned_model = match object.get("pinned_model") {
                None | Some(Value::Null) => None,
                Some(Value::String(value))
                    if valid_product_route_scope_token(
                        value,
                        PRODUCT_ROUTE_SCOPE_PIN_MODEL_CHARS,
                    ) =>
                {
                    Some(value.clone())
                }
                Some(_) => return route_scope_invalid_body(shared, auth, project_id, path),
            };
            let paid_fallback_authorized = match object.get("paid_fallback_authorized") {
                None | Some(Value::Null) => None,
                Some(Value::Bool(value)) => Some(*value),
                Some(_) => return route_scope_invalid_body(shared, auth, project_id, path),
            };
            let approval_id = match object.get("approval_id") {
                None => None,
                Some(Value::String(value))
                    if valid_product_control_token(value, PRODUCT_PIN_APPROVAL_ID_CHARS) =>
                {
                    Some(value.clone())
                }
                Some(_) => return route_scope_invalid_body(shared, auth, project_id, path),
            };
            let Some(control) = shared.product_control.as_ref() else {
                return product_write_denial(
                    shared,
                    auth,
                    Some(project_id),
                    path,
                    503,
                    PRODUCT_ERROR_SOURCE_UNAVAILABLE,
                );
            };
            let draft = ProductRouteScopeSetDraft {
                project_id: project_id.to_string(),
                scope: scope.to_string(),
                scope_ref: scope_ref.to_string(),
                route_mode: route_mode.to_string(),
                policy: policy.to_string(),
                local_only,
                allowed_providers,
                pinned_provider,
                pinned_model,
                paid_fallback_authorized,
                approval_id,
            };
            match control.set_route_scope_setting(&draft) {
                Ok(setting) => {
                    let body = product_route_scope_write_body("set", Some(&setting));
                    if !product_route_scope_write_body_ok(shared, project_id, "set", &body) {
                        return product_write_denial(
                            shared,
                            auth,
                            Some(project_id),
                            path,
                            503,
                            PRODUCT_ERROR_SOURCE_UNAVAILABLE,
                        );
                    }
                    shared.audit(
                        Some(project_id),
                        &auth.session.device_id,
                        AuditAction::RemoteSession,
                        path,
                        "allowed",
                        json!({
                            "action": "route_scope_set",
                            "scope": scope,
                            "scope_ref": scope_ref,
                        }),
                    );
                    HttpResponse::json(200, body)
                }
                Err(error) => {
                    product_control_error_response(shared, auth, Some(project_id), path, &error)
                }
            }
        }
        "clear" => {
            let keys_ok = object
                .keys()
                .all(|key| PRODUCT_ROUTE_SCOPE_CLEAR_BODY_KEYS.contains(&key.as_str()))
                && ["action", "scope", "scope_ref"]
                    .iter()
                    .all(|key| object.contains_key(*key));
            if !keys_ok {
                return route_scope_invalid_body(shared, auth, project_id, path);
            }
            let approval_id = match object.get("approval_id") {
                None => None,
                Some(Value::String(value))
                    if valid_product_control_token(value, PRODUCT_PIN_APPROVAL_ID_CHARS) =>
                {
                    Some(value.clone())
                }
                Some(_) => return route_scope_invalid_body(shared, auth, project_id, path),
            };
            let Some(control) = shared.product_control.as_ref() else {
                return product_write_denial(
                    shared,
                    auth,
                    Some(project_id),
                    path,
                    503,
                    PRODUCT_ERROR_SOURCE_UNAVAILABLE,
                );
            };
            match control.clear_route_scope_setting(
                project_id,
                scope,
                scope_ref,
                approval_id.as_deref(),
            ) {
                Ok(removed) => {
                    let body = product_route_scope_write_body("clear", removed.as_ref());
                    if !product_route_scope_write_body_ok(shared, project_id, "clear", &body) {
                        return product_write_denial(
                            shared,
                            auth,
                            Some(project_id),
                            path,
                            503,
                            PRODUCT_ERROR_SOURCE_UNAVAILABLE,
                        );
                    }
                    shared.audit(
                        Some(project_id),
                        &auth.session.device_id,
                        AuditAction::RemoteSession,
                        path,
                        "allowed",
                        json!({
                            "action": "route_scope_clear",
                            "scope": scope,
                            "scope_ref": scope_ref,
                        }),
                    );
                    HttpResponse::json(200, body)
                }
                Err(error) => {
                    product_control_error_response(shared, auth, Some(project_id), path, &error)
                }
            }
        }
        _ => route_scope_invalid_body(shared, auth, project_id, path),
    }
}

/// Contract-version-7 instance-level emergency-stop read/report. Available on
/// both read-only and write-capable durable product servers; requires an
/// active owner session, an empty query
/// and answers the seven-key state plus the bounded report filtered to the
/// session's allowed projects. Allowed reads are not audited.
fn handle_product_emergency_stop_report(
    shared: &Shared,
    request: &HttpRequest,
    auth: &AuthOutcome,
    path: &str,
) -> HttpResponse {
    if auth.session.role != Role::Owner {
        shared.audit(
            None,
            &auth.session.device_id,
            AuditAction::BlockedAction,
            path,
            "denied",
            json!({"reason": PRODUCT_ERROR_OWNER_REQUIRED}),
        );
        return HttpResponse::json(403, json!({"error": PRODUCT_ERROR_OWNER_REQUIRED}));
    }
    if !request.query.is_empty() {
        shared.audit(
            None,
            &auth.session.device_id,
            AuditAction::BlockedAction,
            path,
            "denied",
            json!({"reason": PRODUCT_ERROR_INVALID_QUERY}),
        );
        return HttpResponse::json(400, json!({"error": PRODUCT_ERROR_INVALID_QUERY}));
    }
    let Some(product) = shared.product.as_ref() else {
        shared.audit(
            None,
            &auth.session.device_id,
            AuditAction::BlockedAction,
            path,
            "denied",
            json!({"reason": PRODUCT_ERROR_SOURCE_UNAVAILABLE}),
        );
        return HttpResponse::json(503, json!({"error": PRODUCT_ERROR_SOURCE_UNAVAILABLE}));
    };
    match product.emergency_stop_report(&auth.session.allowed_projects) {
        Ok(report) => product_emergency_report_response(shared, auth, path, report),
        Err(_) => {
            shared.audit(
                None,
                &auth.session.device_id,
                AuditAction::BlockedAction,
                path,
                "denied",
                json!({"reason": PRODUCT_ERROR_SOURCE_UNAVAILABLE}),
            );
            HttpResponse::json(503, json!({"error": PRODUCT_ERROR_SOURCE_UNAVAILABLE}))
        }
    }
}

/// True when the named report list is present and holds at most
/// `PRODUCT_EMERGENCY_REPORT_LIMIT` entries.
fn list_bounds_ok(report: &Value, key: &str) -> bool {
    report
        .get(key)
        .and_then(Value::as_array)
        .is_some_and(|items| items.len() <= PRODUCT_EMERGENCY_REPORT_LIMIT)
}

/// Fails closed when the fixed report shape drifts or the configured redactor
/// would change any field of the response.
fn product_emergency_report_response(
    shared: &Shared,
    auth: &AuthOutcome,
    path: &str,
    report: ProductEmergencyReport,
) -> HttpResponse {
    let body = report.to_json();
    let shapes_ok = has_exact_keys(&body, &PRODUCT_EMERGENCY_REPORT_RESPONSE_KEYS)
        && body
            .get("emergency_stop")
            .is_some_and(|state| has_exact_keys(state, &PRODUCT_EMERGENCY_STOP_KEYS))
        && body.get("report").is_some_and(|report| {
            has_exact_keys(report, &PRODUCT_EMERGENCY_REPORT_KEYS)
                && report
                    .get("halted_tasks")
                    .and_then(Value::as_array)
                    .is_some_and(|items| {
                        items
                            .iter()
                            .all(|item| has_exact_keys(item, &PRODUCT_EMERGENCY_HALTED_TASK_KEYS))
                    })
                && report
                    .get("halted_triggers")
                    .and_then(Value::as_array)
                    .is_some_and(|items| {
                        items
                            .iter()
                            .all(|item| has_exact_keys(item, &PRODUCT_EMERGENCY_TRIGGER_KEYS))
                    })
                && report
                    .get("uncertain_effects")
                    .and_then(Value::as_array)
                    .is_some_and(|items| {
                        items
                            .iter()
                            .all(|item| has_exact_keys(item, &PRODUCT_EMERGENCY_EFFECT_KEYS))
                    })
                && list_bounds_ok(report, "halted_tasks")
                && list_bounds_ok(report, "halted_triggers")
                && list_bounds_ok(report, "uncertain_effects")
                && report.get("truncated").is_some_and(Value::is_boolean)
        });
    if !shapes_ok
        || !shared
            .redactor
            .redact_json(&body)
            .is_ok_and(|redacted| redacted == body)
    {
        return product_write_denial(
            shared,
            auth,
            None,
            path,
            503,
            PRODUCT_ERROR_SOURCE_UNAVAILABLE,
        );
    }
    HttpResponse::json(200, body)
}

/// Contract-version-3 instance-level emergency-stop activation. The body must
/// be an empty JSON object; the response carries only the seven-key state, so
/// no per-task halted snapshot, uncertain effect or trigger from another
/// project reaches a project-scoped session.
fn handle_product_emergency_stop_activate(
    shared: &Shared,
    request: &HttpRequest,
    auth: &AuthOutcome,
    path: &str,
) -> HttpResponse {
    if let Some(response) = product_write_authority(shared, auth, None, path) {
        return response;
    }
    let empty_object = request.query.is_empty()
        && serde_json::from_slice::<Value>(&request.body)
            .ok()
            .and_then(|value| value.as_object().map(|object| object.is_empty()))
            .unwrap_or(false);
    if !empty_object {
        return product_write_denial(shared, auth, None, path, 400, PRODUCT_ERROR_INVALID_BODY);
    }
    let Some(control) = &shared.product_control else {
        return product_write_denial(
            shared,
            auth,
            None,
            path,
            503,
            PRODUCT_ERROR_SOURCE_UNAVAILABLE,
        );
    };
    let actor = product_emergency_actor(auth);
    match control.activate_emergency_stop(&actor) {
        Ok(state) => {
            shared.audit(
                None,
                &auth.session.device_id,
                AuditAction::RemoteSession,
                path,
                "allowed",
                json!({"action": "emergency_stop_activate"}),
            );
            product_emergency_stop_response(shared, state)
        }
        Err(error) => product_control_error_response(shared, auth, None, path, &error),
    }
}

/// Contract-version-3 instance-level emergency-stop release with an explicit
/// bounded selection. Every selected project must be inside the session's
/// allowed-project scope before any storage call.
fn handle_product_emergency_stop_release(
    shared: &Shared,
    request: &HttpRequest,
    auth: &AuthOutcome,
    path: &str,
) -> HttpResponse {
    if let Some(response) = product_write_authority(shared, auth, None, path) {
        return response;
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct ReleaseRequest {
        expected_version: u32,
        selected: Vec<SelectedTask>,
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct SelectedTask {
        project_id: String,
        task_id: String,
    }
    let body = request
        .query
        .is_empty()
        .then(|| serde_json::from_slice::<ReleaseRequest>(&request.body).ok())
        .flatten();
    let Some(body) = body else {
        return product_write_denial(shared, auth, None, path, 400, PRODUCT_ERROR_INVALID_BODY);
    };
    if body.expected_version == 0
        || body.expected_version > PRODUCT_MAX_EXPECTED_VERSION
        || body.selected.len() > PRODUCT_MAX_EMERGENCY_SELECTION
    {
        return product_write_denial(shared, auth, None, path, 400, PRODUCT_ERROR_INVALID_BODY);
    }
    let mut pairs: Vec<(String, String)> = Vec::with_capacity(body.selected.len());
    for item in &body.selected {
        if !valid_product_control_token(&item.project_id, PRODUCT_SELECTION_TOKEN_MAX_CHARS)
            || !valid_product_control_token(&item.task_id, PRODUCT_SELECTION_TOKEN_MAX_CHARS)
        {
            return product_write_denial(shared, auth, None, path, 400, PRODUCT_ERROR_INVALID_BODY);
        }
        let pair = (item.project_id.clone(), item.task_id.clone());
        if pairs.contains(&pair) {
            return product_write_denial(shared, auth, None, path, 400, PRODUCT_ERROR_INVALID_BODY);
        }
        pairs.push(pair);
    }
    for item in &body.selected {
        if !auth
            .session
            .allowed_projects
            .iter()
            .any(|project| project == &item.project_id)
        {
            shared.audit(
                Some(item.project_id.as_str()),
                &auth.session.device_id,
                AuditAction::BlockedAction,
                path,
                "denied",
                json!({"reason": "project_not_allowed"}),
            );
            return HttpResponse::json(403, json!({"error": "project not allowed"}));
        }
    }
    let Some(control) = &shared.product_control else {
        return product_write_denial(
            shared,
            auth,
            None,
            path,
            503,
            PRODUCT_ERROR_SOURCE_UNAVAILABLE,
        );
    };
    let actor = product_emergency_actor(auth);
    match control.release_emergency_stop(&actor, body.expected_version, &pairs) {
        Ok(state) => {
            shared.audit(
                None,
                &auth.session.device_id,
                AuditAction::RemoteSession,
                path,
                "allowed",
                json!({"action": "emergency_stop_release", "selected": pairs.len()}),
            );
            product_emergency_stop_response(shared, state)
        }
        Err(error) => product_control_error_response(shared, auth, None, path, &error),
    }
}

/// Lowercase hexadecimal approval scope hash (64 characters).
fn valid_product_approval_hash(value: &str) -> bool {
    value.len() == PRODUCT_APPROVAL_HASH_CHARS
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn product_approval_error_response(
    shared: &Shared,
    auth: &AuthOutcome,
    project_id: Option<&str>,
    path: &str,
    error: &ProductApprovalError,
) -> HttpResponse {
    product_write_denial(
        shared,
        auth,
        project_id,
        path,
        error.status(),
        error.label(),
    )
}

fn product_approval_list_response(
    shared: &Shared,
    auth: &AuthOutcome,
    project_id: &str,
    path: &str,
    page: &ProductApprovalPage,
) -> HttpResponse {
    let truncated = page.truncated || page.approvals.len() > PRODUCT_APPROVAL_LIST_LIMIT;
    let approvals: Vec<Value> = page
        .approvals
        .iter()
        .take(PRODUCT_APPROVAL_LIST_LIMIT)
        .map(ProductApproval::to_json)
        .collect();
    let body = json!({
        "contract_version": PRODUCT_API_CONTRACT_VERSION,
        "project_id": project_id,
        "approvals": approvals,
        "truncated": truncated,
    });
    let exact = has_exact_keys(&body, &PRODUCT_APPROVAL_LIST_KEYS)
        && body["approvals"].as_array().is_some_and(|items| {
            items
                .iter()
                .all(|item| has_exact_keys(item, &PRODUCT_APPROVAL_KEYS))
        });
    let redacted_ok = exact
        && shared
            .redactor
            .redact_json(&body)
            .is_ok_and(|redacted| redacted == body);
    if !redacted_ok {
        return product_write_denial(
            shared,
            auth,
            Some(project_id),
            path,
            503,
            PRODUCT_ERROR_SOURCE_UNAVAILABLE,
        );
    }
    HttpResponse::json(200, body)
}

/// `GET /api/v1/projects/{project}/approvals` (contract version 4): pending
/// approval inbox for the authorized project. Reading never authorizes.
fn handle_product_approval_inbox(
    shared: &Shared,
    request: &HttpRequest,
    auth: &AuthOutcome,
    project_id: &str,
    path: &str,
) -> HttpResponse {
    if !request.query.is_empty() {
        return product_write_denial(
            shared,
            auth,
            Some(project_id),
            path,
            400,
            PRODUCT_ERROR_INVALID_QUERY,
        );
    }
    let Some(source) = &shared.product_approvals else {
        return product_write_denial(
            shared,
            auth,
            Some(project_id),
            path,
            503,
            PRODUCT_ERROR_SOURCE_UNAVAILABLE,
        );
    };
    match source.list_pending(project_id) {
        Ok(page) => product_approval_list_response(shared, auth, project_id, path, &page),
        Err(error) => product_approval_error_response(shared, auth, Some(project_id), path, &error),
    }
}

/// `POST /api/v1/projects/{project}/approvals/{approval}/decision` (contract
/// version 4): explicit owner decision bound to the exact scope hash.
fn handle_product_approval_decision(
    shared: &Shared,
    request: &HttpRequest,
    auth: &AuthOutcome,
    project_id: &str,
    approval_id: &str,
    path: &str,
) -> HttpResponse {
    if let Some(response) = product_write_authority(shared, auth, Some(project_id), path) {
        return response;
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct DecisionBody {
        decision: String,
        expected_scope_hash: String,
    }
    let body = request
        .query
        .is_empty()
        .then(|| serde_json::from_slice::<DecisionBody>(&request.body).ok())
        .flatten();
    let Some(body) = body else {
        return product_write_denial(
            shared,
            auth,
            Some(project_id),
            path,
            400,
            PRODUCT_ERROR_INVALID_BODY,
        );
    };
    let Some(decision) = ProductApprovalDecision::parse(&body.decision) else {
        return product_write_denial(
            shared,
            auth,
            Some(project_id),
            path,
            400,
            PRODUCT_ERROR_INVALID_BODY,
        );
    };
    if !valid_product_approval_hash(&body.expected_scope_hash)
        || !valid_product_control_token(approval_id, PRODUCT_TASK_ID_MAX_BYTES)
    {
        return product_write_denial(
            shared,
            auth,
            Some(project_id),
            path,
            400,
            PRODUCT_ERROR_INVALID_BODY,
        );
    }
    let Some(source) = &shared.product_approvals else {
        return product_write_denial(
            shared,
            auth,
            Some(project_id),
            path,
            503,
            PRODUCT_ERROR_SOURCE_UNAVAILABLE,
        );
    };
    let actor = format!("remote:{}", auth.session.device_id);
    // Fail closed before any store mutation when the configured redactor would
    // change the fixed-shape response of this decision (for example a secret in
    // the request parameters, the status label or the actor string). A source
    // read failure also fails closed; a non-pending or foreign approval is left
    // to `decide` so its fixed labels stay unchanged.
    let pending = match source.list_pending(project_id) {
        Ok(page) => page,
        Err(_) => {
            return product_write_denial(
                shared,
                auth,
                Some(project_id),
                path,
                503,
                PRODUCT_ERROR_SOURCE_UNAVAILABLE,
            );
        }
    };
    if let Some(approval) = pending
        .approvals
        .iter()
        .find(|approval| approval.approval_id == approval_id)
    {
        let mut prospective = approval.to_json();
        let status = match decision {
            ProductApprovalDecision::Approve => "approved",
            ProductApprovalDecision::Deny => "denied",
        };
        prospective["status"] = json!(status);
        prospective["decided_at"] = json!(shared.clock.now_unix_seconds());
        if matches!(decision, ProductApprovalDecision::Approve) {
            prospective["decided_by"] = json!(actor);
        }
        let wrapper = json!({
            "contract_version": PRODUCT_API_CONTRACT_VERSION,
            "approval": prospective,
        });
        if !product_fixed_redaction_ok(
            shared,
            &wrapper,
            &PRODUCT_APPROVAL_RESPONSE_KEYS,
            "approval",
            &PRODUCT_APPROVAL_KEYS,
        ) {
            return product_write_denial(
                shared,
                auth,
                Some(project_id),
                path,
                503,
                PRODUCT_ERROR_SOURCE_UNAVAILABLE,
            );
        }
    }
    let decision_request = ProductApprovalDecisionRequest {
        project_id,
        approval_id,
        decision,
        expected_scope_hash: &body.expected_scope_hash,
        actor: &actor,
        session_id: &auth.session.id,
    };
    match source.decide(&decision_request) {
        Ok(approval) => {
            let body = json!({
                "contract_version": PRODUCT_API_CONTRACT_VERSION,
                "approval": approval.to_json(),
            });
            // The decision has already committed in the store; a response that
            // would be changed by the configured redactor fails closed with a
            // denial audit entry instead of claiming the decision was allowed.
            if !product_fixed_redaction_ok(
                shared,
                &body,
                &PRODUCT_APPROVAL_RESPONSE_KEYS,
                "approval",
                &PRODUCT_APPROVAL_KEYS,
            ) {
                return product_write_denial(
                    shared,
                    auth,
                    Some(project_id),
                    path,
                    503,
                    PRODUCT_ERROR_SOURCE_UNAVAILABLE,
                );
            }
            shared.audit(
                Some(project_id),
                &auth.session.device_id,
                AuditAction::RemoteSession,
                path,
                "allowed",
                json!({"approval_id": approval_id, "action": decision.audit_action()}),
            );
            HttpResponse::json(200, body)
        }
        Err(error) => product_approval_error_response(shared, auth, Some(project_id), path, &error),
    }
}

fn handle_stream(
    shared: &Arc<Shared>,
    stream: &mut Connection,
    request: &HttpRequest,
    auth: &AuthOutcome,
    _peer: &str,
) {
    let segments: Vec<&str> = request.path.split('/').filter(|s| !s.is_empty()).collect();
    if segments.len() != 7
        || segments[0] != "api"
        || segments[1] != "v1"
        || segments[2] != "projects"
        || segments[4] != "tasks"
        || segments[6] != "events"
    {
        let _ = write_response(stream, &HttpResponse::status(404));
        return;
    }
    let project_id = segments[3];
    let task_id = segments[5];
    if !auth
        .session
        .allowed_projects
        .iter()
        .any(|p| p == project_id)
    {
        shared.audit(
            Some(project_id),
            &auth.session.device_id,
            AuditAction::BlockedAction,
            request.path.as_str(),
            "denied",
            json!({"reason": "project_not_allowed"}),
        );
        let response = HttpResponse::json(403, json!({"error": "project not allowed"}));
        let _ = write_response(stream, &response);
        return;
    }
    if let Some(product) = shared.product.as_ref() {
        handle_product_stream(
            shared,
            stream,
            request,
            auth,
            Arc::clone(product),
            project_id,
            task_id,
        );
        return;
    }
    // Subscribe: session validity is checked before and during the stream.
    let headers = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\n";
    if stream.write_all(headers.as_bytes()).is_err() || stream.flush().is_err() {
        return;
    }
    let mut sent_seq = 0u64;
    loop {
        let now = shared.clock.now_unix_seconds();
        let still_active = shared.session_active(&auth.session.id, now);
        if !still_active || shared.shutdown.load(Ordering::SeqCst) {
            shared.audit(
                Some(project_id),
                &auth.session.device_id,
                AuditAction::SessionRevoked,
                request.path.as_str(),
                "stream_closed",
                json!({}),
            );
            return;
        }
        let events = shared.events.lock().expect("events lock").clone();
        for event in events {
            if event.seq <= sent_seq {
                continue;
            }
            if event.project_id == project_id && event.task_id == task_id {
                let line = format!(
                    "data: {}\n\n",
                    serde_json::to_string(&event).unwrap_or_default()
                );
                if stream.write_all(line.as_bytes()).is_err() || stream.flush().is_err() {
                    return;
                }
            }
            sent_seq = sent_seq.max(event.seq);
        }
        // Wait for new events or revocation; bounded poll checks the fake clock.
        let guard = shared.events.lock().expect("events lock");
        if shared.session_active(&auth.session.id, now) {
            let _ = shared
                .stream_cv
                .wait_timeout(guard, Duration::from_millis(50));
        }
    }
}

/// Publish an event for a project/task; redaction is applied before it can be
/// persisted or streamed to any subscriber (SVC-01).
pub fn publish_event(
    server: &RunningServer,
    project_id: &str,
    task_id: &str,
    payload: Value,
) -> StreamEvent {
    let shared = &server.shared;
    let redacted = shared.redactor.redact_json(&payload).unwrap_or(Value::Null);
    let seq = {
        let mut seq = shared.next_event_seq.lock().expect("seq lock");
        let current = *seq;
        *seq += 1;
        current
    };
    let event = StreamEvent {
        seq,
        project_id: project_id.to_string(),
        task_id: task_id.to_string(),
        payload: redacted,
    };
    shared
        .events
        .lock()
        .expect("events lock")
        .push(event.clone());
    shared.stream_cv.notify_all();
    event
}

/// ring is used as the rustls crypto provider because it is permissively
/// licensed and already pinned; post-quantum suites are not required for this
/// fixture and the provider choice remains under WP15 crypto review.
#[allow(deprecated)]
fn ring_provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}

#[cfg(test)]
mod tests {
    use super::*;
    use impkeeper_core::clock::FixedClock;
    use sha2::{Digest, Sha256};
    use std::net::Ipv4Addr;
    use tempfile::TempDir;

    const ENROLL_TOKEN: &str = "ENROLL_ONE_TIME_TOKEN_ABC";
    const CANARY: &str = "CANARY_SECRET_B_9C4E";
    const NOW: i64 = 1_767_225_600;

    fn gen_cert(dir: &Path, expired: bool) -> TlsConfig {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
        if expired {
            params.not_before = rcgen::date_time_ymd(2020, 1, 1);
            params.not_after = rcgen::date_time_ymd(2021, 1, 1);
        } else {
            params.not_before = rcgen::date_time_ymd(2020, 1, 1);
            params.not_after = rcgen::date_time_ymd(2035, 1, 1);
        }
        let cert = params.self_signed(&key).unwrap();
        let cert_path = dir.join(if expired { "expired.pem" } else { "cert.pem" });
        let key_path = dir.join(if expired {
            "expired.key.pem"
        } else {
            "key.pem"
        });
        std::fs::write(&cert_path, cert.pem()).unwrap();
        std::fs::write(&key_path, key.serialize_pem()).unwrap();
        TlsConfig {
            cert_pem: cert_path,
            key_pem: key_path,
        }
    }

    fn start_tls(clock: Arc<FixedClock>) -> (RunningServer, TempDir, TempDir) {
        let cert_dir = tempfile::tempdir().unwrap();
        let audit_dir = tempfile::tempdir().unwrap();
        let clock_dyn: Arc<dyn Clock> = {
            struct SharedClock(Arc<FixedClock>);
            impl Clock for SharedClock {
                fn now_unix_seconds(&self) -> i64 {
                    self.0.now_unix_seconds()
                }
            }
            Arc::new(SharedClock(clock))
        };
        let audit = Arc::new(
            AuditLog::open(&audit_dir.path().join("audit.db"), clock_dyn.clone()).unwrap(),
        );
        let tls = gen_cert(cert_dir.path(), false);
        let config = RemoteConfig {
            mode: Some(BindMode::Lan),
            bind_addr: Some("127.0.0.1:0".parse().unwrap()),
            tls: Some(tls),
            trusted_proxies: vec![],
            allowed_hosts: vec!["localhost".into()],
            allowed_origins: vec!["https://localhost".into()],
            allowed_projects: vec!["project-a".into(), "project-b".into()],
            product_read_only: false,
            socket_path: None,
            allow_wildcard_with_tls: false,
        };
        let server = start_server(
            config,
            clock_dyn,
            audit,
            Redactor::new([CANARY]).unwrap(),
            ENROLL_TOKEN.into(),
        )
        .unwrap();
        (server, cert_dir, audit_dir)
    }

    struct TlsClient {
        config: Arc<rustls::ClientConfig>,
        addr: SocketAddr,
        host: String,
        cookie: String,
        csrf: String,
        session_id: String,
    }

    fn connect_tls(server: &RunningServer, cert_dir: &Path, host: &str) -> TlsClient {
        let _ = ring_provider().install_default();
        let cert_path = cert_dir.join("cert.pem");
        let mut roots = rustls::RootCertStore::empty();
        for cert in CertificateDer::pem_file_iter(&cert_path).unwrap() {
            roots.add(cert.unwrap()).unwrap();
        }
        let provider = Arc::new(ring_provider());
        let config = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        TlsClient {
            config: Arc::new(config),
            addr: server.address().unwrap(),
            host: host.to_string(),
            cookie: String::new(),
            csrf: String::new(),
            session_id: String::new(),
        }
    }

    impl TlsClient {
        fn open_stream(&self) -> rustls::StreamOwned<rustls::ClientConnection, TcpStream> {
            let tcp = TcpStream::connect(self.addr).unwrap();
            tcp.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            tcp.set_write_timeout(Some(Duration::from_secs(3))).unwrap();
            let conn = rustls::ClientConnection::new(
                Arc::clone(&self.config),
                rustls::pki_types::ServerName::try_from(self.host.clone()).unwrap(),
            )
            .unwrap();
            rustls::StreamOwned::new(conn, tcp)
        }

        fn send_raw(
            &mut self,
            method: &str,
            path: &str,
            headers: &[(&str, &str)],
            body: &[u8],
        ) -> (u16, HashMap<String, String>, Vec<u8>) {
            let mut stream = self.open_stream();
            let mut head = format!("{method} {path} HTTP/1.1\r\nHost: {}\r\n", self.host);
            if !self.cookie.is_empty() {
                head.push_str(&format!("Cookie: impkeeper_session={}\r\n", self.cookie));
            }
            if !self.csrf.is_empty() {
                head.push_str(&format!("X-CSRF-Token: {}\r\n", self.csrf));
            }
            head.push_str("Origin: https://localhost\r\n");
            for (k, v) in headers {
                head.push_str(&format!("{k}: {v}\r\n"));
            }
            head.push_str(&format!(
                "Content-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            ));
            stream.write_all(head.as_bytes()).unwrap();
            stream.write_all(body).unwrap();
            let _ = stream.flush();
            let mut raw = Vec::new();
            let _ = stream.read_to_end(&mut raw);
            parse_response(&raw)
        }

        fn enroll(&mut self) {
            let (status, headers, body) = self.send_raw(
                "POST",
                "/api/v1/auth/enroll",
                &[
                    ("X-Enrollment-Token", ENROLL_TOKEN),
                    ("X-Device-Name", "test-device"),
                ],
                b"",
            );
            assert_eq!(
                status,
                200,
                "enroll failed: {}",
                String::from_utf8_lossy(&body)
            );
            let value: Value = serde_json::from_slice(&body).unwrap();
            self.cookie = value["cookie_value"].as_str().unwrap().to_string();
            self.csrf = value["csrf_token"].as_str().unwrap().to_string();
            self.session_id = value["session_id"].as_str().unwrap().to_string();
            let _ = headers;
        }
    }

    fn no_store(headers: &HashMap<String, String>) -> bool {
        headers
            .iter()
            .any(|(k, v)| k.eq_ignore_ascii_case("cache-control") && v == "no-store")
    }

    fn parse_response(raw: &[u8]) -> (u16, HashMap<String, String>, Vec<u8>) {
        let text = String::from_utf8_lossy(raw);
        let mut parts = text.splitn(2, "\r\n\r\n");
        let head = parts.next().unwrap_or_default();
        let body = parts.next().unwrap_or_default().as_bytes().to_vec();
        let mut lines = head.lines();
        let status = lines
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        let mut headers = HashMap::new();
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
            }
        }
        (status, headers, body.as_slice().to_vec())
    }

    #[test]
    fn startup_refuses_missing_mode_missing_tls_expired_cert_and_wildcard() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = RemoteConfig {
            mode: None,
            bind_addr: Some("127.0.0.1:8080".parse().unwrap()),
            tls: None,
            trusted_proxies: vec![],
            allowed_hosts: vec!["localhost".into()],
            allowed_origins: vec!["https://localhost".into()],
            allowed_projects: vec!["project-a".into(), "project-b".into()],
            product_read_only: false,
            socket_path: None,
            allow_wildcard_with_tls: false,
        };
        assert_eq!(
            validate_config(&config, NOW),
            Err(RemoteError::ModeNotSelected)
        );

        config.mode = Some(BindMode::Lan);
        assert_eq!(validate_config(&config, NOW), Err(RemoteError::TlsRequired));

        let expired = gen_cert(dir.path(), true);
        config.tls = Some(expired);
        assert_eq!(
            validate_config(&config, NOW),
            Err(RemoteError::CertificateInvalid)
        );

        let valid = gen_cert(dir.path(), false);
        config.tls = Some(valid.clone());
        config.bind_addr = Some("0.0.0.0:8080".parse().unwrap());
        assert_eq!(
            validate_config(&config, NOW),
            Err(RemoteError::WildcardBindRefused)
        );
        config.bind_addr = Some("[::]:8080".parse().unwrap());
        assert_eq!(
            validate_config(&config, NOW),
            Err(RemoteError::WildcardBindRefused)
        );
        // An IPv4-mapped IPv6 unspecified address binds every IPv4 interface.
        config.bind_addr = Some("[::ffff:0.0.0.0]:8080".parse().unwrap());
        assert_eq!(
            validate_config(&config, NOW),
            Err(RemoteError::WildcardBindRefused)
        );
        config.bind_addr = Some("224.0.0.1:8080".parse().unwrap());
        assert_eq!(
            validate_config(&config, NOW),
            Err(RemoteError::Bind("non-unicast bind address".into()))
        );
        config.bind_addr = Some("255.255.255.255:8080".parse().unwrap());
        assert_eq!(
            validate_config(&config, NOW),
            Err(RemoteError::Bind("non-unicast bind address".into()))
        );
        config.bind_addr = Some("0.0.0.0:8080".parse().unwrap());
        config.allow_wildcard_with_tls = true;
        assert!(validate_config(&config, NOW).is_ok());

        config.mode = Some(BindMode::ReverseProxy);
        config.bind_addr = Some("0.0.0.0:8080".parse().unwrap());
        assert_eq!(
            validate_config(&config, NOW),
            Err(RemoteError::ProxyConfigRequired)
        );
        config.bind_addr = Some("127.0.0.1:8080".parse().unwrap());
        config.trusted_proxies = vec![IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))];
        config.allowed_hosts = vec!["app.example.test".into()];
        assert!(matches!(
            validate_config(&config, NOW),
            Ok(StartupPlan::Tcp {
                reverse_proxy: true,
                tls: false,
                ..
            })
        ));
    }

    #[test]
    fn anonymous_requests_are_denied_and_health_exposes_no_data() {
        let clock = Arc::new(FixedClock::new(NOW));
        let (server, cert_dir, audit_dir) = start_tls(clock);
        let mut client = connect_tls(&server, cert_dir.path(), "localhost");
        let (status, _, body) = client.send_raw("GET", "/health", &[], b"");
        assert_eq!(status, 200);
        let health: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(health["status"], "ok");
        assert!(health.get("tasks").is_none());

        for (method, path) in [
            ("GET", "/api/v1/projects/project-a/tasks/task-1"),
            ("GET", "/api/v1/projects/project-a/tasks/task-1/events"),
            ("POST", "/api/v1/projects/project-a/tasks/task-1/control"),
            ("POST", "/api/v1/projects/project-a/approvals"),
            ("POST", "/api/v1/projects/project-a/interactive/start"),
            ("POST", "/api/v1/auth/revoke-session"),
        ] {
            let mut c = connect_tls(&server, cert_dir.path(), "localhost");
            let (status, _, body) = c.send_raw(method, path, &[], b"{}");
            assert!(
                status == 401 || status == 403,
                "{method} {path} must deny anonymous access, got {status}"
            );
            assert!(!body.windows(9).any(|w| w == b"project-a"));
        }
        // Invalid tokens are in URL rejected; failures are audited.
        let mut c = connect_tls(&server, cert_dir.path(), "localhost");
        let (status, _, _) = c.send_raw(
            "GET",
            "/api/v1/projects/project-a/tasks/task-1?token=abc",
            &[],
            b"",
        );
        assert_eq!(status, 400);
        let audit = AuditLog::open(
            &audit_dir.path().join("audit.db"),
            Arc::new(impkeeper_core::clock::SystemClock),
        )
        .unwrap();
        assert!(
            audit
                .verify_chain()
                .unwrap()
                .iter()
                .any(|e| e.action == "auth_failure")
        );
        server.shutdown();
    }

    #[test]
    fn session_and_csrf_tokens_are_not_derived_from_time_or_counter() {
        // Two servers with the same clock and the same enrollment order must
        // still issue unrelated secrets.
        let enroll = || {
            let clock = Arc::new(FixedClock::new(NOW));
            let (server, cert_dir, _audit_dir) = start_tls(clock);
            let mut device = connect_tls(&server, cert_dir.path(), "localhost");
            device.enroll();
            (device.cookie, device.csrf)
        };
        let (first_cookie, first_csrf) = enroll();
        let (second_cookie, second_csrf) = enroll();
        assert_ne!(first_cookie, second_cookie);
        assert_ne!(first_csrf, second_csrf);
    }

    #[test]
    fn enrollment_is_one_time_and_sessions_expire_and_revoke_promptly() {
        let clock = Arc::new(FixedClock::new(NOW));
        let (server, cert_dir, _audit_dir) = start_tls(clock.clone());
        let mut device1 = connect_tls(&server, cert_dir.path(), "localhost");
        device1.enroll();
        // Second use of the same enrollment token is rejected.
        let mut second = connect_tls(&server, cert_dir.path(), "localhost");
        let (status, _, _) = second.send_raw(
            "POST",
            "/api/v1/auth/enroll",
            &[("X-Enrollment-Token", ENROLL_TOKEN)],
            b"",
        );
        assert_eq!(status, 401);

        // device2 needs its own session: simulate a second owner-issued session
        // via a fresh server would be heavy; instead test independent revocation
        // by revoking device1 and verifying its requests and stream fail.
        let (status, _, _) = device1.send_raw(
            "POST",
            "/api/v1/auth/revoke-session",
            &[],
            json!({"session_id": device1.session_id})
                .to_string()
                .as_bytes(),
        );
        assert_eq!(status, 200);
        let (status, _, _) = device1.send_raw(
            "GET",
            "/api/v1/projects/project-a/tasks/task-1/control",
            &[],
            b"",
        );
        assert_eq!(status, 401);
        server.shutdown();
    }

    #[test]
    fn revocation_needs_no_password_and_csrf_replay_is_rejected() {
        let clock = Arc::new(FixedClock::new(NOW));
        let (server, cert_dir, _audit_dir) = start_tls(clock);
        let mut owner = connect_tls(&server, cert_dir.path(), "localhost");
        owner.enroll();

        // A cookie replay without the CSRF token changes nothing.
        let mut thief = connect_tls(&server, cert_dir.path(), "localhost");
        thief.cookie = owner.cookie.clone();
        let (status, _, _) = thief.send_raw(
            "POST",
            "/api/v1/auth/revoke-session",
            &[],
            json!({"session_id": owner.session_id})
                .to_string()
                .as_bytes(),
        );
        assert_eq!(status, 403);
        let (status, _, _) = owner.send_raw(
            "POST",
            "/api/v1/auth/revoke-session",
            &[],
            json!({"session_id": owner.session_id})
                .to_string()
                .as_bytes(),
        );
        assert_eq!(status, 200);
        let (status, _, _) = owner.send_raw("GET", "/api/v1/auth/session", &[], b"");
        assert_eq!(status, 401);
        server.shutdown();
    }

    fn start_with_session_store(
        clock: Arc<FixedClock>,
        dir: &Path,
        read_only: bool,
    ) -> RunningServer {
        start_with_stores(clock, dir, read_only, None)
    }

    fn start_with_stores(
        clock: Arc<FixedClock>,
        dir: &Path,
        read_only: bool,
        tokens: Option<Arc<EnrollmentTokenStore>>,
    ) -> RunningServer {
        struct SharedClock(Arc<FixedClock>);
        impl Clock for SharedClock {
            fn now_unix_seconds(&self) -> i64 {
                self.0.now_unix_seconds()
            }
        }
        let clock: Arc<dyn Clock> = Arc::new(SharedClock(clock));
        let audit = Arc::new(AuditLog::open(&dir.join("audit.db"), clock.clone()).unwrap());
        let mut config = RemoteConfig::loopback("127.0.0.1:0".parse().unwrap());
        config.allowed_origins = vec!["http://app.local".into()];
        config.allowed_projects = vec!["project-a".into()];
        config.product_read_only = read_only;
        let store = Arc::new(SessionStore::open(&dir.join("sessions.sqlite")).unwrap());
        start_server_with_product(
            config,
            clock,
            audit,
            Redactor::new([CANARY]).unwrap(),
            ENROLL_TOKEN.into(),
            None,
            None,
            None,
            tokens,
            Some(store),
        )
        .unwrap()
    }

    /// Sends one request on a plain connection; returns status, head and body.
    fn exchange(
        server: &RunningServer,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
    ) -> (u16, String, String) {
        let mut request = format!("{method} {path} HTTP/1.1\r\nHost: app.local\r\n");
        for (name, value) in headers {
            request.push_str(&format!("{name}: {value}\r\n"));
        }
        request.push_str("Content-Length: 0\r\n\r\n");
        let text = plain_request(server.address().unwrap(), &request);
        let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
        let status = head.split(' ').nth(1).and_then(|s| s.parse().ok()).unwrap();
        (status, head.to_string(), body.to_string())
    }

    fn pair(server: &RunningServer) -> (String, Value) {
        let (status, head, body) = exchange(
            server,
            "POST",
            "/api/v1/auth/enroll",
            &[("X-Enrollment-Token", ENROLL_TOKEN)],
        );
        assert_eq!(status, 200, "{body}");
        assert!(head.contains("HttpOnly; SameSite=Strict; Path=/; Max-Age=34560000"));
        let value: Value = serde_json::from_str(&body).unwrap();
        let cookie = format!(
            "{SESSION_COOKIE}={}",
            value["cookie_value"].as_str().unwrap()
        );
        (cookie, value)
    }

    const SAME_ORIGIN: (&str, &str) = ("Sec-Fetch-Site", "same-origin");

    #[test]
    fn a_paired_session_survives_restarts_until_revoked_or_idle_for_30_days() {
        let clock = Arc::new(FixedClock::new(NOW));
        let dir = tempfile::tempdir().unwrap();
        let server = start_with_session_store(clock.clone(), dir.path(), false);
        let (cookie, enrolled) = pair(&server);
        server.shutdown();

        // Restart: same token file, same cookie, no new token.
        let server = start_with_session_store(clock.clone(), dir.path(), false);
        let (status, _, body) = exchange(
            &server,
            "GET",
            SESSION_PATH,
            &[("Cookie", &cookie), SAME_ORIGIN],
        );
        assert_eq!(status, 200, "{body}");
        let recovered: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(recovered["csrf_token"], enrolled["csrf_token"]);
        assert_eq!(recovered["session_id"], enrolled["session_id"]);
        assert_eq!(recovered["projects"], json!(["project-a"]));
        // The consumed one-time token pairs nothing after the restart.
        let (status, _, _) = exchange(
            &server,
            "POST",
            "/api/v1/auth/enroll",
            &[("X-Enrollment-Token", ENROLL_TOKEN)],
        );
        assert_eq!(status, 401);

        // Use slides the idle expiry.
        let day = 24 * 60 * 60;
        for elapsed in [29 * day, 58 * day] {
            clock.set(NOW + elapsed);
            let (status, _, _) = exchange(
                &server,
                "GET",
                SESSION_PATH,
                &[("Cookie", &cookie), SAME_ORIGIN],
            );
            assert_eq!(status, 200);
        }
        clock.set(NOW + 58 * day + SESSION_IDLE_TTL_SECONDS);
        let (status, _, _) = exchange(
            &server,
            "GET",
            SESSION_PATH,
            &[("Cookie", &cookie), SAME_ORIGIN],
        );
        assert_eq!(status, 401);
        server.shutdown();
        let bytes = std::fs::read(dir.path().join("sessions.sqlite")).unwrap();
        let raw = cookie.split_once('=').unwrap().1;
        assert!(!bytes.windows(raw.len()).any(|w| w == raw.as_bytes()));
    }

    #[test]
    fn a_consumed_bootstrap_token_stays_dead_when_a_token_store_is_added_later() {
        let dir = tempfile::tempdir().unwrap();
        let clock = Arc::new(FixedClock::new(NOW));
        let server = start_with_session_store(clock.clone(), dir.path(), true);
        pair(&server);
        server.shutdown();
        let tokens =
            Arc::new(EnrollmentTokenStore::open(&dir.path().join("tokens.sqlite")).unwrap());
        let server = start_with_stores(clock, dir.path(), true, Some(tokens));
        let (status, _, body) = exchange(
            &server,
            "POST",
            "/api/v1/auth/enroll",
            &[("X-Enrollment-Token", ENROLL_TOKEN)],
        );
        assert_eq!(status, 401, "{body}");
        server.shutdown();
    }

    #[test]
    fn a_token_used_while_the_token_store_was_off_is_not_accepted_when_it_returns() {
        let dir = tempfile::tempdir().unwrap();
        let clock = Arc::new(FixedClock::new(NOW));
        let store = || {
            Some(Arc::new(
                EnrollmentTokenStore::open(&dir.path().join("tokens.sqlite")).unwrap(),
            ))
        };
        // Imported as pending, then used without the token store.
        start_with_stores(clock.clone(), dir.path(), true, store()).shutdown();
        let server = start_with_session_store(clock.clone(), dir.path(), true);
        pair(&server);
        server.shutdown();
        let server = start_with_stores(clock, dir.path(), true, store());
        let (status, _, body) = exchange(
            &server,
            "POST",
            "/api/v1/auth/enroll",
            &[("X-Enrollment-Token", ENROLL_TOKEN)],
        );
        assert_eq!(status, 401, "{body}");
        server.shutdown();
    }

    #[test]
    fn only_requests_of_the_own_page_extend_the_idle_expiry() {
        let dir = tempfile::tempdir().unwrap();
        let clock = Arc::new(FixedClock::new(NOW));
        let server = start_with_session_store(clock.clone(), dir.path(), true);
        let (cookie, _) = pair(&server);
        let expires = || {
            SessionStore::open(&dir.path().join("sessions.sqlite"))
                .unwrap()
                .list()
                .unwrap()[0]
                .expires_at
        };
        let paired_until = expires();
        clock.set(NOW + 3600);
        for site in ["same-site", "cross-site"] {
            exchange(
                &server,
                "GET",
                SESSION_PATH,
                &[("Cookie", &cookie), ("Sec-Fetch-Site", site)],
            );
            assert_eq!(expires(), paired_until, "{site}");
        }
        let (status, head, _) = exchange(
            &server,
            "GET",
            SESSION_PATH,
            &[("Cookie", &cookie), SAME_ORIGIN],
        );
        assert_eq!(status, 200);
        assert_eq!(expires(), paired_until + 3600);
        // Recovery never replaces the cookie, so a late answer cannot undo a
        // newer pairing.
        assert!(!head.contains("Set-Cookie"), "{head}");
        server.shutdown();
    }

    #[test]
    fn a_restart_for_another_project_narrows_the_stored_scope() {
        let dir = tempfile::tempdir().unwrap();
        let clock = Arc::new(FixedClock::new(NOW));
        let server = start_with_session_store(clock.clone(), dir.path(), true);
        let (cookie, _) = pair(&server);
        server.shutdown();
        rusqlite::Connection::open(dir.path().join("sessions.sqlite"))
            .unwrap()
            .execute(
                "UPDATE device_sessions SET allowed_projects = '[\"project-old\"]'",
                [],
            )
            .unwrap();
        let server = start_with_session_store(clock, dir.path(), true);
        let (status, _, body) = exchange(
            &server,
            "GET",
            SESSION_PATH,
            &[("Cookie", &cookie), SAME_ORIGIN],
        );
        assert_eq!(status, 200);
        assert!(body.contains("\"projects\":[]"), "{body}");
        server.shutdown();
    }

    #[test]
    fn csrf_recovery_refuses_other_sites_and_anonymous_callers() {
        let dir = tempfile::tempdir().unwrap();
        let server = start_with_session_store(Arc::new(FixedClock::new(NOW)), dir.path(), true);
        let (cookie, enrolled) = pair(&server);
        let csrf = enrolled["csrf_token"].as_str().unwrap();
        let cookie = ("Cookie", cookie.as_str());
        for headers in [
            vec![cookie, ("Sec-Fetch-Site", "cross-site")],
            vec![cookie, ("Sec-Fetch-Site", "same-site")],
            vec![cookie, ("Sec-Fetch-Site", "none")],
            // An allowlisted Origin does not override a cross-site marker.
            vec![
                cookie,
                ("Sec-Fetch-Site", "cross-site"),
                ("Origin", "http://app.local"),
            ],
            vec![cookie, ("Origin", "http://evil.test")],
            vec![cookie],
        ] {
            let (status, head, body) = exchange(&server, "GET", SESSION_PATH, &headers);
            assert_eq!(status, 403, "{headers:?}");
            assert!(!body.contains(csrf));
            assert!(!head.to_lowercase().contains("access-control-"));
        }
        let (status, head, body) = exchange(
            &server,
            "GET",
            SESSION_PATH,
            &[cookie, ("Origin", "http://app.local")],
        );
        assert_eq!(status, 200);
        assert!(body.contains(csrf));
        assert!(head.contains("Cache-Control: no-store"));
        assert!(!head.to_lowercase().contains("access-control-"));
        // Unpaired page loads are answered 401 and never lock the peer out.
        for _ in 0..25 {
            let (status, _, body) = exchange(&server, "GET", SESSION_PATH, &[SAME_ORIGIN]);
            assert_eq!(status, 204);
            assert!(body.is_empty());
        }
        server.shutdown();
    }

    #[test]
    fn revocation_also_on_a_read_only_service_stays_after_restart() {
        let clock = Arc::new(FixedClock::new(NOW));
        let dir = tempfile::tempdir().unwrap();
        let server = start_with_session_store(clock.clone(), dir.path(), true);
        let (cookie, enrolled) = pair(&server);
        let session = enrolled["session_id"].as_str().unwrap().to_string();
        let csrf = enrolled["csrf_token"].as_str().unwrap().to_string();
        let body = json!({"session_id": session}).to_string();
        let request = format!(
            "POST /api/v1/auth/revoke-session HTTP/1.1\r\nHost: app.local\r\nOrigin: http://app.local\r\nCookie: {cookie}\r\nX-CSRF-Token: {csrf}\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let response = plain_request(server.address().unwrap(), &request);
        assert!(response.starts_with("HTTP/1.1 200"), "{response}");
        server.shutdown();
        let server = start_with_session_store(clock, dir.path(), true);
        let (status, _, _) = exchange(
            &server,
            "GET",
            SESSION_PATH,
            &[("Cookie", &cookie), SAME_ORIGIN],
        );
        assert_eq!(status, 401);
        server.shutdown();
    }

    #[test]
    fn forged_malformed_and_cross_project_requests_return_4xx_without_state_change() {
        let clock = Arc::new(FixedClock::new(NOW));
        let (server, cert_dir, audit_dir) = start_tls(clock);
        let mut owner = connect_tls(&server, cert_dir.path(), "localhost");
        owner.enroll();
        for body in [
            json!({"action": "pause", "expected_version": 1, "projectId": "project-b"}).to_string(),
            json!({"action": "pause", "expected_version": 0}).to_string(),
            json!({"action": "pause", "expected_version": 999999999999u64}).to_string(),
            json!({"action": "pause", "expected_version": -1}).to_string(),
            "{not json".to_string(),
            json!({"action": "rm -rf", "expected_version": 1}).to_string(),
        ] {
            let (status, _, _) = owner.send_raw(
                "POST",
                "/api/v1/projects/project-a/tasks/task-1/control",
                &[],
                body.as_bytes(),
            );
            assert!(
                (400..500).contains(&status),
                "must be 4xx for {body}, got {status}"
            );
        }
        // Valid control succeeds once.
        let (status, _, _) = owner.send_raw(
            "POST",
            "/api/v1/projects/project-a/tasks/task-1/control",
            &[],
            json!({"action": "pause", "expected_version": 1})
                .to_string()
                .as_bytes(),
        );
        assert_eq!(status, 200);
        // Session for project-a targeting project-b / task-b denied.
        let (status, _, _) = owner.send_raw(
            "GET",
            "/api/v1/projects/project-b/tasks/task-1/control",
            &[],
            b"",
        );
        assert!((400..500).contains(&status));
        let (status, _, _) = owner.send_raw(
            "POST",
            "/api/v1/projects/project-a/tasks/task-b/control",
            &[],
            json!({"action": "pause", "expected_version": 1})
                .to_string()
                .as_bytes(),
        );
        assert_eq!(status, 403);
        let audit = AuditLog::open(
            &audit_dir.path().join("audit.db"),
            Arc::new(impkeeper_core::clock::SystemClock),
        )
        .unwrap();
        let entries = audit.verify_chain().unwrap();
        assert!(
            entries
                .iter()
                .filter(|e| e.action == "blocked_action")
                .count()
                >= 5
        );
        server.shutdown();
    }

    #[test]
    fn interactive_terminal_and_browser_control_require_separate_scoped_grant() {
        let clock = Arc::new(FixedClock::new(NOW));
        let (server, cert_dir, _audit_dir) = start_tls(clock);
        let mut owner = connect_tls(&server, cert_dir.path(), "localhost");
        owner.enroll();
        let (status, _, _) = owner.send_raw(
            "POST",
            "/api/v1/projects/project-a/interactive/start",
            &[],
            json!({"scope": "terminal"}).to_string().as_bytes(),
        );
        assert_eq!(
            status, 403,
            "normal task rights must not grant interactive control"
        );

        // Owner grants interactive scope only to the named session/project/scope.
        let (status, _, _) = owner.send_raw(
            "POST",
            "/api/v1/admin/interactive-grants",
            &[],
            json!({"session_id": owner.session_id, "project_id": "project-a", "scope": "terminal"})
                .to_string()
                .as_bytes(),
        );
        assert_eq!(status, 200);
        let (status, _, _) = owner.send_raw(
            "POST",
            "/api/v1/projects/project-a/interactive/start",
            &[],
            json!({"scope": "browser"}).to_string().as_bytes(),
        );
        assert_eq!(status, 403, "grant scope is narrow");
        let (status, _, _) = owner.send_raw(
            "POST",
            "/api/v1/projects/project-a/interactive/start",
            &[],
            json!({"scope": "terminal"}).to_string().as_bytes(),
        );
        assert_eq!(status, 200);
        // Revoking mid-session disconnects control.
        let (status, _, _) = owner.send_raw(
            "POST",
            "/api/v1/admin/interactive-grants/revoke",
            &[],
            json!({"session_id": owner.session_id})
                .to_string()
                .as_bytes(),
        );
        assert_eq!(status, 200);
        let (status, _, _) = owner.send_raw(
            "POST",
            "/api/v1/projects/project-a/interactive/start",
            &[],
            json!({"scope": "terminal"}).to_string().as_bytes(),
        );
        assert_eq!(status, 403);
        server.shutdown();
    }

    #[test]
    fn project_scoped_stream_redacts_canaries_and_stops_on_revocation() {
        let clock = Arc::new(FixedClock::new(NOW));
        let (server, cert_dir, audit_dir) = start_tls(clock.clone());
        let mut owner = connect_tls(&server, cert_dir.path(), "localhost");
        owner.enroll();
        // Publish B event and an A event containing a secret canary.
        publish_event(&server, "project-b", "task-2", json!({"text": "B only"}));
        publish_event(
            &server,
            "project-a",
            "task-1",
            json!({"tool_output": format!("token {CANARY}")}),
        );

        // Subscribe to A's stream over a separate TLS connection with cookie+csrf.
        let mut s = connect_tls(&server, cert_dir.path(), "localhost");
        s.cookie = owner.cookie.clone();
        s.csrf = owner.csrf.clone();
        let mut stream = s.open_stream();
        stream
            .write_all(
                format!(
                    "GET /api/v1/projects/project-a/tasks/task-1/events HTTP/1.1\r\nHost: localhost\r\nOrigin: https://localhost\r\nCookie: impkeeper_session={}\r\nX-CSRF-Token: {}\r\n\r\n",
                    s.cookie, s.csrf
                )
                .as_bytes(),
            )
            .unwrap();
        let _ = stream.flush();
        let read_handle = std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            let mut collected = String::new();
            for _ in 0..50 {
                match stream.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => collected.push_str(&String::from_utf8_lossy(&buf[..n])),
                    Err(_) => break,
                }
                if collected.contains("task-1") && collected.contains("second") {
                    // Keep reading until revocation closes the stream.
                }
            }
            collected
        });
        publish_event(&server, "project-a", "task-1", json!({"note": "second"}));
        std::thread::sleep(Duration::from_millis(120));
        let (status, _, _) = owner.send_raw(
            "POST",
            "/api/v1/auth/revoke-session",
            &[],
            json!({"session_id": owner.session_id})
                .to_string()
                .as_bytes(),
        );
        assert_eq!(status, 200);
        let received = read_handle.join().unwrap_or_default();
        assert!(
            received.contains("task-1"),
            "stream should deliver A events"
        );
        assert!(
            !received.contains(CANARY),
            "canary must be redacted in stream"
        );
        assert!(received.contains("[REDACTED]"));
        assert!(!received.contains("B only"), "no cross-project events");
        // Audit must contain only metadata and no canary.
        let audit = AuditLog::open(
            &audit_dir.path().join("audit.db"),
            Arc::new(impkeeper_core::clock::SystemClock),
        )
        .unwrap();
        let export = String::from_utf8(audit.export_verified().unwrap()).unwrap();
        assert!(!export.contains(CANARY));
        assert!(!export.contains("B only"));
    }

    fn plain_request(addr: SocketAddr, raw: &str) -> String {
        let mut tcp = TcpStream::connect(addr).unwrap();
        tcp.set_read_timeout(Some(Duration::from_millis(800)))
            .unwrap();
        tcp.write_all(raw.as_bytes()).unwrap();
        let mut out = Vec::new();
        let _ = tcp.read_to_end(&mut out);
        String::from_utf8_lossy(&out).to_string()
    }

    #[test]
    fn local_socket_mode_is_owner_only_and_denies_anonymous_api() {
        let dir = tempfile::tempdir().unwrap();
        let socket_path = dir.path().join("impkeeper.sock");
        let clock = Arc::new(FixedClock::new(NOW));
        let clock_dyn: Arc<dyn Clock> = {
            struct SharedClock(Arc<FixedClock>);
            impl Clock for SharedClock {
                fn now_unix_seconds(&self) -> i64 {
                    self.0.now_unix_seconds()
                }
            }
            Arc::new(SharedClock(clock))
        };
        let audit =
            Arc::new(AuditLog::open(&dir.path().join("audit.db"), clock_dyn.clone()).unwrap());
        let server = start_server(
            RemoteConfig::local_socket(socket_path.clone()),
            clock_dyn,
            audit,
            Redactor::new([CANARY]).unwrap(),
            ENROLL_TOKEN.into(),
        )
        .unwrap();
        let meta = std::fs::metadata(&socket_path).unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        let send = |request: &str| -> String {
            let mut stream = UnixStream::connect(&socket_path).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_millis(500)))
                .unwrap();
            stream.write_all(request.as_bytes()).unwrap();
            let mut out = Vec::new();
            let _ = stream.read_to_end(&mut out);
            String::from_utf8_lossy(&out).to_string()
        };
        let health = send("GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n");
        assert!(health.starts_with("HTTP/1.1 200"));
        let anon = send(
            "GET /api/v1/projects/project-a/tasks/task-1/events HTTP/1.1\r\nHost: localhost\r\n\r\n",
        );
        assert!(
            anon.starts_with("HTTP/1.1 401"),
            "anonymous API denied: {anon}"
        );
        server.shutdown();
    }

    /// A TCP server holding a bundle whose `/big.svg` is the per-file limit.
    fn start_web_ui(
        mode: BindMode,
        dir: &TempDir,
        timeout_ms: Option<u64>,
    ) -> (RunningServer, Arc<AuditLog>) {
        let ui = dir.path().join("ui");
        std::fs::create_dir(&ui).unwrap();
        std::fs::write(ui.join("index.html"), b"<!doctype html>").unwrap();
        std::fs::File::create(ui.join("big.svg"))
            .and_then(|file| file.set_len(crate::web_ui::WEB_UI_MAX_FILE_BYTES))
            .unwrap();
        let clock: Arc<dyn Clock> = Arc::new(FixedClock::new(NOW));
        let audit = Arc::new(AuditLog::open(&dir.path().join("audit.db"), clock.clone()).unwrap());
        let mut config = RemoteConfig::loopback("127.0.0.1:0".parse().unwrap());
        if mode == BindMode::ReverseProxy {
            config.mode = Some(mode);
            config.trusted_proxies = vec![IpAddr::V4(Ipv4Addr::LOCALHOST)];
            config.allowed_hosts = vec!["app.example.test".into()];
        }
        let server = start_server(
            config,
            clock,
            Arc::clone(&audit),
            Redactor::new([CANARY]).unwrap(),
            ENROLL_TOKEN.into(),
        )
        .unwrap();
        assert!(server.attach_web_ui(Arc::new(WebUiBundle::load(&ui).unwrap())));
        if let Some(timeout_ms) = timeout_ms {
            server
                .shared
                .socket_timeout_ms
                .store(timeout_ms, Ordering::SeqCst);
        }
        (server, audit)
    }

    #[test]
    fn a_non_reading_or_silent_tcp_client_is_dropped_after_the_socket_timeout() {
        use std::os::fd::AsRawFd;

        assert_eq!(SOCKET_TIMEOUT, Duration::from_secs(30));
        let dir = tempfile::tempdir().unwrap();
        let (server, _audit) = start_web_ui(BindMode::Loopback, &dir, Some(200));
        let addr = server.address().unwrap();
        let connect = || {
            let stream = TcpStream::connect(addr).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(10)))
                .unwrap();
            stream
        };

        let mut stalled = connect();
        // A small receive window keeps the response from fitting in buffers.
        let size: libc::c_int = 4096;
        // SAFETY: a valid socket descriptor and an option value of the given size.
        let set = unsafe {
            libc::setsockopt(
                stalled.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVBUF,
                std::ptr::from_ref(&size).cast(),
                std::mem::size_of_val(&size) as libc::socklen_t,
            )
        };
        assert_eq!(set, 0);
        stalled
            .write_all(b"GET /big.svg HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .unwrap();
        let mut silent = connect();
        std::thread::sleep(Duration::from_millis(1500));

        let mut received = Vec::new();
        // A reset is as good as a close: the server gave the connection up.
        if let Err(error) = stalled.read_to_end(&mut received) {
            assert_eq!(error.kind(), std::io::ErrorKind::ConnectionReset);
        }
        assert!(received.starts_with(b"HTTP/1.1 200"), "positive control");
        assert!(
            (received.len() as u64) < crate::web_ui::WEB_UI_MAX_FILE_BYTES,
            "the whole file was sent to a client that was not reading"
        );
        let mut byte = [0u8; 1];
        assert_eq!(silent.read(&mut byte).unwrap(), 0, "server closed");
        server.shutdown();
    }

    #[test]
    fn a_refused_anonymous_asset_request_does_not_audit_the_clients_host() {
        let dir = tempfile::tempdir().unwrap();
        let (server, audit) = start_web_ui(BindMode::ReverseProxy, &dir, None);
        let host = format!("evil-{}.test", "x".repeat(2000));
        let response = plain_request(
            server.address().unwrap(),
            &format!("GET / HTTP/1.1\r\nHost: {host}\r\n\r\n"),
        );
        assert!(response.starts_with("HTTP/1.1 403"), "{response}");
        server.shutdown();
        let entries = audit.entries().unwrap();
        let refusal = entries.last().expect("audit row");
        assert_eq!(refusal.target, "/");
        assert!(!format!("{refusal:?}").contains("evil-"));
    }

    #[test]
    fn reverse_proxy_headers_are_honored_only_from_trusted_proxy_and_allowed_host() {
        let dir = tempfile::tempdir().unwrap();
        let clock = Arc::new(FixedClock::new(NOW));
        let clock_dyn: Arc<dyn Clock> = {
            struct SharedClock(Arc<FixedClock>);
            impl Clock for SharedClock {
                fn now_unix_seconds(&self) -> i64 {
                    self.0.now_unix_seconds()
                }
            }
            Arc::new(SharedClock(clock))
        };
        let audit =
            Arc::new(AuditLog::open(&dir.path().join("audit.db"), clock_dyn.clone()).unwrap());
        let trusted_config = RemoteConfig {
            mode: Some(BindMode::ReverseProxy),
            bind_addr: Some("127.0.0.1:0".parse().unwrap()),
            tls: None,
            trusted_proxies: vec![IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))],
            allowed_hosts: vec!["app.example.test".into()],
            allowed_origins: vec!["https://app.example.test".into()],
            allowed_projects: vec!["project-a".into(), "project-b".into()],
            product_read_only: false,
            socket_path: None,
            allow_wildcard_with_tls: false,
        };
        let server = start_server(
            trusted_config,
            clock_dyn.clone(),
            Arc::clone(&audit),
            Redactor::new([CANARY]).unwrap(),
            ENROLL_TOKEN.into(),
        )
        .unwrap();
        let addr = server.address().unwrap();
        let enroll = plain_request(
            addr,
            &format!(
                "POST /api/v1/auth/enroll HTTP/1.1\r\nHost: app.example.test\r\nX-Forwarded-Proto: https\r\nX-Enrollment-Token: {ENROLL_TOKEN}\r\nContent-Length: 0\r\n\r\n"
            ),
        );
        assert!(enroll.starts_with("HTTP/1.1 200"), "enroll: {enroll}");
        assert!(
            enroll.contains("Secure"),
            "https proxy enrollment sets Secure cookie"
        );
        let value: Value = serde_json::from_str(enroll.split("\r\n\r\n").nth(1).unwrap_or("{}"))
            .unwrap_or(Value::Null);
        let cookie = value["cookie_value"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        let csrf = value["csrf_token"].as_str().unwrap_or_default().to_string();
        // Wrong Host from trusted proxy is denied.
        let bad_host = plain_request(
            addr,
            &format!(
                "POST /api/v1/projects/project-a/tasks/task-1/control HTTP/1.1\r\nHost: evil.test\r\nOrigin: https://app.example.test\r\nCookie: impkeeper_session={cookie}\r\nX-CSRF-Token: {csrf}\r\nContent-Length: 2\r\n\r\n{{}}"
            ),
        );
        assert!(bad_host.starts_with("HTTP/1.1 403"), "bad host: {bad_host}");
        // Trusted proxy + allowed host works.
        let ok = plain_request(
            addr,
            &format!(
                "POST /api/v1/projects/project-a/tasks/task-1/control HTTP/1.1\r\nHost: app.example.test\r\nOrigin: https://app.example.test\r\nCookie: impkeeper_session={cookie}\r\nX-CSRF-Token: {csrf}\r\nContent-Length: 0\r\n\r\n"
            ),
        );
        assert!(
            ok.starts_with("HTTP/1.1 400"),
            "route reached with malformed body: {ok}"
        );
        server.shutdown();

        // Untrusted peer: spoofed headers and Host never grant access/secure status.
        let untrusted_config = RemoteConfig {
            mode: Some(BindMode::ReverseProxy),
            bind_addr: Some("127.0.0.1:0".parse().unwrap()),
            tls: None,
            trusted_proxies: vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))],
            allowed_hosts: vec!["app.example.test".into()],
            allowed_origins: vec!["https://app.example.test".into()],
            allowed_projects: vec!["project-a".into(), "project-b".into()],
            product_read_only: false,
            socket_path: None,
            allow_wildcard_with_tls: false,
        };
        let server2 = start_server(
            untrusted_config,
            clock_dyn.clone(),
            audit,
            Redactor::new([CANARY]).unwrap(),
            ENROLL_TOKEN.into(),
        )
        .unwrap();
        let addr2 = server2.address().unwrap();
        let enroll2 = plain_request(
            addr2,
            &format!(
                "POST /api/v1/auth/enroll HTTP/1.1\r\nHost: app.example.test\r\nX-Forwarded-Proto: https\r\nX-Enrollment-Token: {ENROLL_TOKEN}\r\nContent-Length: 0\r\n\r\n"
            ),
        );
        // The enrollment route is now behind the same proxy/host allowlist as
        // authenticated routes (ADR 0161): the untrusted peer cannot enroll at
        // all, so this request is refused with the fixed host refusal and no
        // cookie is issued.
        assert!(
            enroll2.starts_with("HTTP/1.1 403"),
            "untrusted peer enroll must be refused: {enroll2}"
        );
        assert!(enroll2.contains("host or proxy not allowed"), "{enroll2}");
        assert!(!enroll2.contains("Set-Cookie"), "{enroll2}");
        // A live session presented by the untrusted peer is still refused by
        // the host check: the session alone is not enough.
        seed_session(&server2.shared, "tok-seeded", "session-s", "device-s");
        let spoofed = plain_request(
            addr2,
            &format!(
                "GET /api/v1/auth/session HTTP/1.1\r\nHost: app.example.test\r\nX-Forwarded-Proto: https\r\nX-Forwarded-For: 203.0.113.9\r\nSec-Fetch-Site: same-origin\r\nCookie: {SESSION_COOKIE}=tok-seeded\r\n\r\n"
            ),
        );
        assert!(
            spoofed.starts_with("HTTP/1.1 403"),
            "spoofed proxy headers must fail closed: {spoofed}"
        );
        assert!(spoofed.contains("host or proxy not allowed"), "{spoofed}");
        assert!(!spoofed.contains("Set-Cookie"), "{spoofed}");
        assert!(!spoofed.contains("csrf_token"), "{spoofed}");
        server2.shutdown();
    }

    /// Build a minimal `Shared` (no listener) for direct handler tests. The
    /// audit log, fixed clock and redactor mirror `start_tls`.
    fn direct_shared(clock: Arc<FixedClock>, audit_dir: &Path) -> (Arc<Shared>, Arc<AuditLog>) {
        let clock_dyn: Arc<dyn Clock> = {
            struct SharedClock(Arc<FixedClock>);
            impl Clock for SharedClock {
                fn now_unix_seconds(&self) -> i64 {
                    self.0.now_unix_seconds()
                }
            }
            Arc::new(SharedClock(clock))
        };
        let audit =
            Arc::new(AuditLog::open(&audit_dir.join("audit.db"), clock_dyn.clone()).unwrap());
        let config = RemoteConfig {
            mode: Some(BindMode::Loopback),
            bind_addr: Some("127.0.0.1:0".parse().unwrap()),
            tls: None,
            trusted_proxies: vec![],
            allowed_hosts: vec!["localhost".into()],
            allowed_origins: vec!["https://localhost".into()],
            allowed_projects: vec!["project-a".into()],
            product_read_only: false,
            socket_path: None,
            allow_wildcard_with_tls: false,
        };
        let plan = validate_config(&config, NOW).unwrap();
        let shared = Arc::new(Shared {
            config,
            plan,
            clock: clock_dyn,
            audit: audit.clone(),
            redactor: Redactor::new([CANARY]).unwrap(),
            enrollment_tokens: Mutex::new(vec![ENROLL_TOKEN.into()]),
            enrollment_store: None,
            sessions: Arc::new(SessionStore::in_memory().unwrap()),
            events: Mutex::new(Vec::new()),
            next_event_seq: Mutex::new(1),
            stream_cv: Condvar::new(),
            interactive_grants: Mutex::new(HashMap::new()),
            control_state: Mutex::new(HashMap::new()),
            auth_failures: Mutex::new(HashMap::new()),
            secret_attempts: Mutex::new(()),
            shutdown: AtomicBool::new(false),
            next_id: Mutex::new(1),
            product: None,
            product_control: None,
            product_approvals: None,
            web_ui: OnceLock::new(),
            socket_timeout_ms: AtomicU64::new(SOCKET_TIMEOUT.as_millis() as u64),
        });
        (shared, audit)
    }

    fn request(method: &str, path: &str, headers: &[(&str, &str)], body: &[u8]) -> HttpRequest {
        HttpRequest {
            method: method.into(),
            path: path.into(),
            query: String::new(),
            headers: headers
                .iter()
                .map(|(k, v)| (k.to_ascii_lowercase(), v.to_string()))
                .collect(),
            body: body.to_vec(),
        }
    }

    fn seed_session(shared: &Shared, token: &str, id: &str, device: &str) {
        let now = shared.clock.now_unix_seconds();
        shared
            .sessions
            .insert(&SessionRecord {
                token_hash: token_hash(token),
                session_id: id.into(),
                device_id: device.into(),
                device_name: "test".into(),
                role: "owner".into(),
                created_at: now,
                expires_at: now + 3600,
                revoked: false,
                allowed_projects: vec!["project-a".into()],
            })
            .expect("seed session");
    }

    fn enroll_attempt(shared: &Shared, peer: &str, token: &str) -> HttpResponse {
        let req = request(
            "POST",
            "/api/v1/auth/enroll",
            &[("x-enrollment-token", token)],
            b"",
        );
        handle_enroll(shared, &req, peer).response
    }

    #[test]
    fn enroll_failures_lock_the_peer_and_a_locked_correct_token_is_not_consumed() {
        let clock = Arc::new(FixedClock::new(NOW));
        let dir = tempfile::tempdir().unwrap();
        let (shared, audit) = direct_shared(clock.clone(), dir.path());

        // 11 invalid tokens from one peer: the last crosses the threshold.
        for i in 0..11 {
            let r = enroll_attempt(&shared, "peer-a", &format!("wrong-token-{i}"));
            assert_eq!(r.status, if i < 10 { 401 } else { 429 }, "attempt {i}");
        }
        assert!(shared.auth_locked_out("peer-a", clock.now_unix_seconds()));
        // The locked-out request with the CORRECT token is refused with 429
        // and does not consume it.
        let locked = enroll_attempt(&shared, "peer-a", ENROLL_TOKEN);
        assert_eq!(locked.status, 429);
        assert_eq!(
            locked.body,
            json!({"error": "too many authentication failures"})
                .to_string()
                .as_bytes()
        );
        assert!(
            shared
                .enrollment_tokens
                .lock()
                .unwrap()
                .iter()
                .any(|t| t == ENROLL_TOKEN),
            "locked-out request must not consume the token"
        );
        assert!(shared.sessions.list().unwrap().is_empty());
        // Positive control: the same token still works from an unlocked peer.
        let ok = enroll_attempt(&shared, "peer-b", ENROLL_TOKEN);
        assert_eq!(ok.status, 200, "{}", String::from_utf8_lossy(&ok.body));
        assert_eq!(shared.sessions.list().unwrap().len(), 1);
        // The token is now consumed; a later attempt from any peer fails 401.
        let again = enroll_attempt(&shared, "peer-c", ENROLL_TOKEN);
        assert_eq!(again.status, 401);

        // Audit: fixed reasons, metadata only; the canary token never appears.
        let entries = audit.entries().unwrap();
        assert!(entries.iter().any(|e| {
            e.action == "auth_failure"
                && e.detail
                    .to_string()
                    .contains("\"reason\":\"invalid_or_used_enrollment_token\"")
        }));
        assert!(entries.iter().any(|e| e.action == "auth_failure"
            && e.detail.to_string().contains("\"reason\":\"auth_lockout\"")));
        assert!(
            !entries
                .iter()
                .any(|e| format!("{e:?}").contains(ENROLL_TOKEN)
                    || format!("{e:?}").contains("wrong-token"))
        );
        assert!(!String::from_utf8_lossy(&locked.body).contains(ENROLL_TOKEN));
    }

    #[test]
    fn canary_in_a_wrong_token_or_secret_never_reaches_audit_or_response() {
        let clock = Arc::new(FixedClock::new(NOW));
        let dir = tempfile::tempdir().unwrap();
        let (shared, audit) = direct_shared(clock.clone(), dir.path());
        seed_session(&shared, "tok-peer-a", "session-a", "device-a");

        let canary_token = format!("{CANARY}-wrong-token");
        let r = enroll_attempt(&shared, "peer-a", &canary_token);
        assert_eq!(r.status, 401);
        assert!(!String::from_utf8_lossy(&r.body).contains(CANARY));
        let r = enroll_attempt(&shared, "peer-a", CANARY);
        assert_eq!(r.status, 401);
        assert!(!String::from_utf8_lossy(&r.body).contains(CANARY));

        // Positive control: the canary IS registered as a deny value, so its
        // absence from the audit rows is meaningful, and a row containing it
        // would be refused by the audit log itself.
        let mut probe = AuditLog::open(&dir.path().join("probe.db"), {
            let c: Arc<dyn Clock> = Arc::new(impkeeper_core::clock::SystemClock);
            c
        })
        .unwrap();
        probe.deny_secret_value(CANARY);
        assert!(
            probe
                .append(AuditInput {
                    project_id: None,
                    actor: "peer-a".into(),
                    action: AuditAction::AuthFailure,
                    target: "/probe".into(),
                    outcome: "denied".into(),
                    detail: json!({"reason": canary_token}),
                })
                .is_err()
        );

        // Cross the threshold, then send the canary while locked out.
        for _ in 0..9 {
            enroll_attempt(&shared, "peer-a", &canary_token);
        }
        for r in [
            enroll_attempt(&shared, "peer-a", &canary_token),
            enroll_attempt(&shared, "peer-a", CANARY),
        ] {
            assert_eq!(r.status, 429);
            assert!(!String::from_utf8_lossy(&r.body).contains(CANARY));
        }

        // 11 counted failures and 2 lockout refusals: no row was dropped.
        let entries = audit.entries().unwrap();
        assert_eq!(entries.len(), 13);
        for e in entries {
            let row = format!("{e:?}");
            assert!(!row.contains(CANARY), "canary leaked into audit row: {row}");
        }
    }

    /// Number of audit rows carrying the fixed `reason`.
    fn audit_reasons(audit: &AuditLog, reason: &str) -> usize {
        audit
            .entries()
            .unwrap()
            .iter()
            .filter(|e| e.detail["reason"] == reason)
            .count()
    }

    fn anonymous_attempt(shared: &Shared, peer: &str) -> u16 {
        let req = request("GET", "/api/v1/projects/project-a/tasks", &[], b"");
        authenticate(shared, &req, None, peer, false, false)
            .err()
            .expect("no session")
            .status
    }

    #[test]
    fn enroll_and_session_failures_share_one_counter_that_success_keeps() {
        let clock = Arc::new(FixedClock::new(NOW));
        let dir = tempfile::tempdir().unwrap();
        let (shared, _audit) = direct_shared(clock, dir.path());

        for _ in 0..5 {
            assert_eq!(enroll_attempt(&shared, "peer-a", "wrong").status, 401);
            assert_eq!(anonymous_attempt(&shared, "peer-a"), 401);
        }
        // Ten failures: successes are still served and reset nothing.
        assert_eq!(enroll_attempt(&shared, "peer-a", ENROLL_TOKEN).status, 200);
        assert_eq!(enroll_attempt(&shared, "peer-a", "wrong").status, 429);
        assert_eq!(enroll_attempt(&shared, "peer-a", "wrong").status, 429);
    }

    #[test]
    fn enroll_lockout_protects_the_durable_token_store_until_the_window_ends() {
        let clock = Arc::new(FixedClock::new(NOW));
        let dir = tempfile::tempdir().unwrap();
        let (mut shared, _audit) = direct_shared(clock.clone(), dir.path());
        let store = EnrollmentTokenStore::open(&dir.path().join("tokens.db")).unwrap();
        store.insert_pending(ENROLL_TOKEN, NOW).unwrap();
        Arc::get_mut(&mut shared).unwrap().enrollment_store = Some(Arc::new(store));

        for _ in 0..11 {
            enroll_attempt(&shared, "peer-a", "wrong");
        }
        clock.set(NOW + 59);
        assert_eq!(enroll_attempt(&shared, "peer-a", ENROLL_TOKEN).status, 429);
        // The window ends and the token was never consumed.
        clock.set(NOW + 60);
        assert_eq!(enroll_attempt(&shared, "peer-a", ENROLL_TOKEN).status, 200);
    }

    #[test]
    fn parallel_wrong_secrets_cannot_outrun_the_lockout() {
        let clock = Arc::new(FixedClock::new(NOW));
        let dir = tempfile::tempdir().unwrap();
        let (shared, audit) = direct_shared(clock, dir.path());
        // A large body widens the gap between lockout check and record.
        let wrong = "x".repeat(1 << 20);
        let start = std::sync::Barrier::new(32);
        std::thread::scope(|scope| {
            for _ in 0..32 {
                scope.spawn(|| {
                    start.wait();
                    enroll_attempt(&shared, "peer-a", &wrong);
                });
            }
        });
        assert_eq!(
            audit_reasons(&audit, "invalid_or_used_enrollment_token"),
            11
        );
        assert_eq!(audit_reasons(&audit, "auth_lockout"), 21);
    }

    #[test]
    fn the_per_peer_failure_list_stays_bounded_while_locked_out() {
        let clock = Arc::new(FixedClock::new(NOW));
        let dir = tempfile::tempdir().unwrap();
        let (shared, _audit) = direct_shared(clock.clone(), dir.path());
        for i in 0..100 {
            let status = anonymous_attempt(&shared, "peer-a");
            assert_eq!(status, if i < 10 { 401 } else { 429 }, "attempt {i}");
        }
        assert_eq!(shared.auth_failures.lock().unwrap()["peer-a"].len(), 11);
        assert!(shared.auth_locked_out("peer-a", NOW + 59));
        assert!(!shared.auth_locked_out("peer-a", NOW + 60));
    }

    #[test]
    fn auth_failure_map_is_bounded_and_prunes_stale_peers() {
        let clock = Arc::new(FixedClock::new(NOW));
        let dir = tempfile::tempdir().unwrap();
        let (shared, _audit) = direct_shared(clock.clone(), dir.path());

        // Peers recorded at an old timestamp are pruned by the next record at a
        // current timestamp (their whole 60 s window has expired).
        for i in 0..5 {
            assert!(!shared.record_auth_failure(&format!("old-{i}"), NOW - 120));
        }
        assert!(!shared.auth_failures.lock().unwrap().is_empty());
        shared.record_auth_failure("trigger", NOW);
        {
            let failures = shared.auth_failures.lock().unwrap();
            assert!(
                !failures.keys().any(|k| k.starts_with("old-")),
                "stale peers must be pruned: {failures:?}"
            );
            assert!(failures.contains_key("trigger"));
        }

        // A peer older than the window is not locked out.
        for _ in 0..11 {
            shared.record_auth_failure("stale", NOW - 120);
        }
        assert!(!shared.auth_locked_out("stale", NOW));

        // The hard cap bounds the map without ever dropping a live entry.
        for _ in 0..11 {
            shared.record_auth_failure("victim", NOW);
        }
        for i in 0..AUTH_FAILURE_PEER_CAP + 10 {
            shared.record_auth_failure(&format!("peer-{i}"), NOW);
        }
        assert_eq!(
            shared.auth_failures.lock().unwrap().len(),
            AUTH_FAILURE_PEER_CAP
        );
        assert!(shared.auth_locked_out("victim", NOW));
        assert!(!shared.auth_locked_out("peer-0", NOW));
        // An untracked peer cannot be counted, so it is denied.
        assert!(shared.record_auth_failure("newcomer", NOW));
        assert!(shared.auth_locked_out("newcomer", NOW));
        assert_eq!(
            enroll_attempt(&shared, "newcomer", ENROLL_TOKEN).status,
            429
        );
        assert!(
            !shared
                .auth_failures
                .lock()
                .unwrap()
                .contains_key("newcomer")
        );
        // Once the window has passed the map is free again.
        assert!(!shared.auth_locked_out("newcomer", NOW + 60));
    }

    #[test]
    fn reverse_proxy_enroll_requires_trusted_proxy_and_allowed_host_before_the_token() {
        let dir = tempfile::tempdir().unwrap();
        let clock = Arc::new(FixedClock::new(NOW));
        let clock_dyn: Arc<dyn Clock> = {
            struct SharedClock(Arc<FixedClock>);
            impl Clock for SharedClock {
                fn now_unix_seconds(&self) -> i64 {
                    self.0.now_unix_seconds()
                }
            }
            Arc::new(SharedClock(clock))
        };
        let audit =
            Arc::new(AuditLog::open(&dir.path().join("audit.db"), clock_dyn.clone()).unwrap());
        // Trusted proxy 127.0.0.1, allowed host app.example.test.
        let trusted_config = RemoteConfig {
            mode: Some(BindMode::ReverseProxy),
            bind_addr: Some("127.0.0.1:0".parse().unwrap()),
            tls: None,
            trusted_proxies: vec![IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))],
            allowed_hosts: vec!["app.example.test".into()],
            allowed_origins: vec!["https://app.example.test".into()],
            allowed_projects: vec!["project-a".into()],
            product_read_only: false,
            socket_path: None,
            allow_wildcard_with_tls: false,
        };
        let server = start_server(
            trusted_config,
            clock_dyn.clone(),
            Arc::clone(&audit),
            Redactor::new([CANARY]).unwrap(),
            ENROLL_TOKEN.into(),
        )
        .unwrap();
        let addr = server.address().unwrap();

        // The untrusted-peer case cannot be simulated from 127.0.0.1, so use
        // a second server whose trusted proxy is a different address: the
        // direct peer (127.0.0.1) is then untrusted there.
        let untrusted_config = RemoteConfig {
            trusted_proxies: vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))],
            ..RemoteConfig {
                mode: Some(BindMode::ReverseProxy),
                bind_addr: Some("127.0.0.1:0".parse().unwrap()),
                tls: None,
                trusted_proxies: vec![],
                allowed_hosts: vec!["app.example.test".into()],
                allowed_origins: vec!["https://app.example.test".into()],
                allowed_projects: vec!["project-a".into()],
                product_read_only: false,
                socket_path: None,
                allow_wildcard_with_tls: false,
            }
        };
        let server2 = start_server(
            untrusted_config,
            clock_dyn.clone(),
            Arc::clone(&audit),
            Redactor::new([CANARY]).unwrap(),
            ENROLL_TOKEN.into(),
        )
        .unwrap();
        let addr2 = server2.address().unwrap();

        // Untrusted peer + allowed Host: enrollment refused with the fixed
        // host-refusal, token not consumed, no session.
        let refused = plain_request(
            addr2,
            &format!(
                "POST /api/v1/auth/enroll HTTP/1.1\r\nHost: app.example.test\r\nX-Forwarded-Proto: https\r\nX-Enrollment-Token: {ENROLL_TOKEN}\r\nContent-Length: 0\r\n\r\n"
            ),
        );
        assert!(
            refused.starts_with("HTTP/1.1 403"),
            "untrusted peer enroll must be refused: {refused}"
        );
        assert!(refused.contains("host or proxy not allowed"), "{refused}");
        assert!(
            !refused.contains("Set-Cookie"),
            "no session on refusal: {refused}"
        );

        // Trusted peer (127.0.0.1) but wrong Host: also refused.
        let enroll_with_host = |host: &str| {
            plain_request(
                addr,
                &format!(
                    "POST /api/v1/auth/enroll HTTP/1.1\r\nHost: {host}\r\nX-Forwarded-Proto: https\r\nX-Enrollment-Token: {ENROLL_TOKEN}\r\nContent-Length: 0\r\n\r\n"
                ),
            )
        };
        let wrong_host = enroll_with_host(CANARY);
        assert!(wrong_host.starts_with("HTTP/1.1 403"), "{wrong_host}");
        // Neither refusal consumed a token or created a session.
        for refused_by in [&server, &server2] {
            let tokens = refused_by.shared.enrollment_tokens.lock().unwrap();
            assert_eq!(*tokens, [ENROLL_TOKEN]);
            assert!(refused_by.shared.sessions.list().unwrap().is_empty());
        }

        // Positive control: trusted proxy + allowed Host succeeds.
        let ok = enroll_with_host("app.example.test");
        assert!(ok.starts_with("HTTP/1.1 200"), "{ok}");

        // The host check comes before an active lockout and records no
        // authentication failure.
        for _ in 0..11 {
            server.shared.record_auth_failure("127.0.0.1", NOW);
        }
        let auth_failures = || {
            let entries = audit.entries().unwrap();
            entries
                .iter()
                .filter(|e| e.action == "auth_failure")
                .count()
        };
        assert_eq!(auth_failures(), 0);
        let locked_wrong_host = enroll_with_host("evil.test");
        assert!(
            locked_wrong_host.starts_with("HTTP/1.1 403"),
            "{locked_wrong_host}"
        );
        assert_eq!(auth_failures(), 0);
        let locked = enroll_with_host("app.example.test");
        assert!(locked.starts_with("HTTP/1.1 429"), "{locked}");
        assert_eq!(auth_failures(), 1);
        server2.shutdown();
        server.shutdown();

        // Every host refusal is audited under the fixed target, never under
        // the caller's Host; no token value.
        let entries = audit.entries().unwrap();
        let refusals: Vec<_> = entries
            .iter()
            .filter(|e| e.detail["reason"] == "untrusted_proxy_or_host")
            .collect();
        assert_eq!(refusals.len(), 3);
        assert!(
            refusals
                .iter()
                .all(|e| { e.action == "blocked_action" && e.target == "/api/v1/auth/enroll" })
        );
        assert!(!entries.iter().any(|e| {
            let row = format!("{e:?}");
            row.contains(ENROLL_TOKEN) || row.contains(CANARY) || row.contains("evil.test")
        }));
    }

    #[test]
    fn second_device_gets_own_session_expiry_and_independent_revocation() {
        let clock = Arc::new(FixedClock::new(NOW));
        let (server, cert_dir, _audit_dir) = start_tls(clock.clone());
        let mut device1 = connect_tls(&server, cert_dir.path(), "localhost");
        device1.enroll();
        let (status, _, body) =
            device1.send_raw("POST", "/api/v1/admin/device-enrollments", &[], b"{}");
        assert_eq!(status, 200);
        let token = serde_json::from_slice::<Value>(&body).unwrap()["enrollment_token"]
            .as_str()
            .unwrap()
            .to_string();
        let mut device2 = connect_tls(&server, cert_dir.path(), "localhost");
        let (status, _, body) = device2.send_raw(
            "POST",
            "/api/v1/auth/enroll",
            &[("X-Enrollment-Token", token.as_str())],
            b"",
        );
        assert_eq!(status, 200);
        let v: Value = serde_json::from_slice(&body).unwrap();
        device2.cookie = v["cookie_value"].as_str().unwrap().to_string();
        device2.csrf = v["csrf_token"].as_str().unwrap().to_string();
        device2.session_id = v["session_id"].as_str().unwrap().to_string();
        assert_ne!(device1.session_id, device2.session_id);
        // device2 revokes device1; device1 loses access, device2 still works.
        let (status, _, _) = device2.send_raw(
            "POST",
            "/api/v1/auth/revoke-session",
            &[],
            json!({"session_id": device1.session_id})
                .to_string()
                .as_bytes(),
        );
        assert_eq!(status, 200);
        let (status, _, _) = device1.send_raw(
            "POST",
            "/api/v1/projects/project-a/tasks/task-1/control",
            &[],
            json!({"action": "pause", "expected_version": 1})
                .to_string()
                .as_bytes(),
        );
        assert_eq!(status, 401);
        let (status, _, _) = device2.send_raw(
            "POST",
            "/api/v1/projects/project-a/tasks/task-1/control",
            &[],
            json!({"action": "pause", "expected_version": 1})
                .to_string()
                .as_bytes(),
        );
        assert_eq!(status, 200);
        // Advance the fake clock past session expiry for device2.
        clock.set(NOW + SESSION_IDLE_TTL_SECONDS + 1);
        let (status, _, _) = device2.send_raw(
            "POST",
            "/api/v1/projects/project-a/tasks/task-1/control",
            &[],
            json!({"action": "pause", "expected_version": 1})
                .to_string()
                .as_bytes(),
        );
        assert_eq!(status, 401);
        server.shutdown();
    }

    #[test]
    fn plaintext_client_against_tls_port_gets_no_http_or_data() {
        let clock = Arc::new(FixedClock::new(NOW));
        let (server, _cert_dir, _audit_dir) = start_tls(clock);
        let addr = server.address().unwrap();
        let response = plain_request(addr, "GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n");
        assert!(
            !response.contains("HTTP/1.1 200"),
            "plaintext must not be served on TLS port: {response}"
        );
        assert!(!response.contains("status"));
        server.shutdown();
    }

    mod product_api_tests {
        use super::*;
        use crate::approvals::{ApprovalOutcome, ApprovalScope, ApprovalStatus, ApprovalStore};
        use crate::policy::RiskTier;
        use crate::product_api::{
            ApprovalStoreSource, PRODUCT_API_CONTRACT_VERSION, PRODUCT_APPROVAL_KEYS,
            PRODUCT_APPROVAL_LIST_KEYS, PRODUCT_APPROVAL_LIST_LIMIT,
            PRODUCT_APPROVAL_RESPONSE_KEYS, PRODUCT_EMERGENCY_EFFECT_KEYS,
            PRODUCT_EMERGENCY_HALTED_TASK_KEYS, PRODUCT_EMERGENCY_REPORT_KEYS,
            PRODUCT_EMERGENCY_REPORT_LIMIT, PRODUCT_EMERGENCY_REPORT_RESPONSE_KEYS,
            PRODUCT_EMERGENCY_STOP_KEYS, PRODUCT_EMERGENCY_TRIGGER_KEYS, PRODUCT_EVENT_KEYS,
            PRODUCT_FRAME_KEYS, PRODUCT_MAX_GOAL_CHARS, PRODUCT_PAUSE_MAX_ITEM_CHARS,
            PRODUCT_PAUSE_MAX_LIST_ITEMS, PRODUCT_PAUSE_MAX_TEXT_CHARS,
            PRODUCT_PAUSE_MAX_TOKEN_CHARS, PRODUCT_PIN_APPROVAL_PENDING_LIMIT,
            PRODUCT_QUOTA_USAGE_LIMIT, PRODUCT_QUOTA_USAGE_RESPONSE_KEYS,
            PRODUCT_QUOTA_USAGE_SNAPSHOT_KEYS, PRODUCT_RESULT_MAX_BYTES,
            PRODUCT_ROUTE_SCOPE_LIST_RESPONSE_KEYS, PRODUCT_ROUTE_SCOPE_PROVIDER_LIMIT,
            PRODUCT_ROUTE_SCOPE_PROVIDER_TOKEN_CHARS, PRODUCT_ROUTE_SCOPE_REF_CHARS,
            PRODUCT_ROUTE_SCOPE_SETTING_KEYS, PRODUCT_ROUTE_SCOPE_WRITE_RESPONSE_KEYS,
            PRODUCT_TASK_KEYS, PRODUCT_TASK_LIST_LIMIT, PRODUCT_WRITE_RESPONSE_KEYS,
            ProductApproval, ProductApprovalDecisionRequest, ProductApprovalError,
            ProductApprovalPage, ProductApprovalSource, ProductEmergencyHaltedTask,
            ProductEmergencyReport, ProductEmergencyStopState, ProductEmergencyTriggerRef,
            ProductPinChangeApproval, ProductPinChangeApprovalDraft, ProductQuotaSnapshot,
            ProductQuotaUsageList, ProductRouteScopeList, ProductRouteScopeSetting, ProductTask,
            StorageProductControl, StorageProductData, pin_change_approval_scope,
        };
        use crate::remote::{product_event_frame, product_resync_frame};
        use impkeeper_core::cursor::encode_cursor;
        use impkeeper_core::event::{EventType, NewEvent};
        use impkeeper_core::ids::DeterministicRandom;
        use impkeeper_core::quota::{
            LimitScope, ProjectPolicy, QuotaLabel, QuotaWindow, RouteMode, RouteScopeKind,
        };
        use impkeeper_core::task::TaskStatus;
        use impkeeper_storage::NewEffect;
        use impkeeper_storage::eta::MAX_AGENT_ESTIMATE_SECONDS;
        use impkeeper_storage::{Database, QuotaSnapshotDraft, RouteScopeSettingDraft, Transition};
        use impkeeper_storage::{MissedPolicy, TriggerControl, TriggerDraft, TriggerKind};
        use std::sync::Mutex;

        fn open_writer(clock: &FixedClock, db_path: &Path, seed: u64) -> Database {
            let mut random = DeterministicRandom::new(seed);
            Database::open_migrated(db_path, clock, &mut random).unwrap()
        }

        fn start_product_server(
            clock: Arc<FixedClock>,
            product: Arc<dyn ProductDataSource>,
            redactor_secrets: &[&str],
        ) -> (RunningServer, TempDir, TempDir) {
            start_product_server_with_scope(
                clock,
                product,
                redactor_secrets,
                vec!["project-a".into(), "project-b".into()],
                false,
            )
        }

        fn start_product_server_with_scope(
            clock: Arc<FixedClock>,
            product: Arc<dyn ProductDataSource>,
            redactor_secrets: &[&str],
            allowed_projects: Vec<String>,
            product_read_only: bool,
        ) -> (RunningServer, TempDir, TempDir) {
            let cert_dir = tempfile::tempdir().unwrap();
            let audit_dir = tempfile::tempdir().unwrap();
            let clock_dyn: Arc<dyn Clock> = {
                struct SharedClock(Arc<FixedClock>);
                impl Clock for SharedClock {
                    fn now_unix_seconds(&self) -> i64 {
                        self.0.now_unix_seconds()
                    }
                }
                Arc::new(SharedClock(clock))
            };
            let audit = Arc::new(
                AuditLog::open(&audit_dir.path().join("audit.db"), clock_dyn.clone()).unwrap(),
            );
            let tls = gen_cert(cert_dir.path(), false);
            let config = RemoteConfig {
                mode: Some(BindMode::Lan),
                bind_addr: Some("127.0.0.1:0".parse().unwrap()),
                tls: Some(tls),
                trusted_proxies: vec![],
                allowed_hosts: vec!["localhost".into()],
                allowed_origins: vec!["https://localhost".into()],
                allowed_projects,
                product_read_only,
                socket_path: None,
                allow_wildcard_with_tls: false,
            };
            let secrets: Vec<String> = redactor_secrets.iter().map(|s| (*s).to_string()).collect();
            let server = start_server_with_product_data(
                config,
                clock_dyn,
                audit,
                Redactor::new(secrets).unwrap(),
                ENROLL_TOKEN.into(),
                product,
                None,
                None,
            )
            .unwrap();
            (server, cert_dir, audit_dir)
        }

        fn start_product_tls(
            clock: Arc<FixedClock>,
            db_path: &Path,
            redactor_secrets: &[&str],
        ) -> (RunningServer, TempDir, TempDir) {
            let db = {
                let mut random = DeterministicRandom::new(17);
                Database::open_migrated(db_path, clock.as_ref(), &mut random).unwrap()
            };
            start_product_server(
                clock,
                Arc::new(StorageProductData::new(db)),
                redactor_secrets,
            )
        }

        #[test]
        fn tls_enrollment_sets_the_secure_cookie_and_authenticated_responses_keep_it() {
            let clock = Arc::new(FixedClock::new(NOW));
            let dir = tempfile::tempdir().unwrap();
            let db_path = dir.path().join("cookie.sqlite");
            let (server, cert_dir, _audit_dir) = start_product_tls(clock, &db_path, &[]);
            let mut client = connect_tls(&server, cert_dir.path(), "localhost");
            let (status, headers, body) = client.send_raw(
                "POST",
                "/api/v1/auth/enroll",
                &[
                    ("X-Enrollment-Token", ENROLL_TOKEN),
                    ("X-Device-Name", "cookie-device"),
                ],
                b"",
            );
            assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
            let value: Value = serde_json::from_slice(&body).unwrap();
            client.cookie = value["cookie_value"].as_str().unwrap().to_string();
            client.csrf = value["csrf_token"].as_str().unwrap().to_string();
            client.session_id = value["session_id"].as_str().unwrap().to_string();
            assert_eq!(
                headers.get("set-cookie"),
                Some(&format!(
                    "impkeeper_session={}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=34560000",
                    client.cookie
                )),
                "enrollment must set the secure session cookie exactly once"
            );
            let (status, headers, body) =
                client.send_raw("GET", "/api/v1/projects/project-a/tasks", &[], b"");
            assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
            assert!(
                !headers.contains_key("set-cookie"),
                "authenticated TLS responses must not clear the session cookie: {headers:?}"
            );
            let (status, headers, _) =
                client.send_raw("GET", "/api/v1/projects/project-a/tasks/task-1", &[], b"");
            assert!(
                status == 200 || status == 404,
                "authenticated read must not be refused: {status}"
            );
            assert!(!headers.contains_key("set-cookie"));
            server.shutdown();
        }

        #[test]
        fn product_api_enrollment_uses_configured_allowed_project_scope() {
            let clock = Arc::new(FixedClock::new(NOW));
            let dir = tempfile::tempdir().unwrap();
            let db_path = dir.path().join("product.sqlite");
            let mut writer = open_writer(&clock, &db_path, 23);
            seed_task(
                &mut writer,
                &clock,
                "project-x",
                "task-x",
                json!({"ok": true}),
            );
            seed_task(
                &mut writer,
                &clock,
                "project-a",
                "task-a",
                json!({"ok": true}),
            );
            let db = {
                let mut random = DeterministicRandom::new(19);
                Database::open_migrated(&db_path, clock.as_ref(), &mut random).unwrap()
            };
            let (server, cert_dir, audit_dir) = start_product_server_with_scope(
                clock.clone(),
                Arc::new(StorageProductData::new(db)),
                &[],
                vec!["project-x".into()],
                true,
            );
            let mut owner = connect_tls(&server, cert_dir.path(), "localhost");
            owner.enroll();

            let (status, _, body) =
                owner.send_raw("GET", "/api/v1/projects/project-x/tasks", &[], b"");
            assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
            let list: Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(list["project_id"], "project-x");
            assert_eq!(list["tasks"].as_array().unwrap().len(), 1);
            assert_eq!(list["tasks"][0]["task_id"], "task-x");

            // A project outside the configured allowlist is denied on every route.
            let (status, _, body) =
                owner.send_raw("GET", "/api/v1/projects/project-a/tasks", &[], b"");
            assert_eq!(status, 403);
            assert_eq!(
                serde_json::from_slice::<Value>(&body).unwrap(),
                json!({"error": "project not allowed"})
            );
            let (status, _, body) =
                owner.send_raw("GET", "/api/v1/projects/project-a/tasks/task-a", &[], b"");
            assert_eq!(status, 403);
            assert_eq!(
                serde_json::from_slice::<Value>(&body).unwrap(),
                json!({"error": "project not allowed"})
            );
            let (status, _, body) = owner.send_raw(
                "GET",
                "/api/v1/projects/project-a/tasks/task-a/events",
                &[],
                b"",
            );
            assert_eq!(status, 403);
            assert_eq!(
                serde_json::from_slice::<Value>(&body).unwrap(),
                json!({"error": "project not allowed"})
            );

            // Read-only surface: every write, admin, reauth, unknown and
            // non-GET route is refused.
            let denied_routes: [(&str, &str, &str); 12] = [
                (
                    "POST",
                    "/api/v1/projects/project-x/tasks/task-x/control",
                    r#"{"action":"pause","expected_version":1}"#,
                ),
                (
                    "POST",
                    "/api/v1/projects/project-x/tasks",
                    r#"{"task_id":"task-new"}"#,
                ),
                (
                    "POST",
                    "/api/v1/projects/project-x/tasks/task-x/steer",
                    r#"{"expected_version":1,"from_step":0,"invalidated_steps":[],"invalidated_approvals":[],"note":"steer"}"#,
                ),
                ("POST", "/api/v1/emergency-stop", "{}"),
                (
                    "POST",
                    "/api/v1/emergency-stop/release",
                    r#"{"expected_version":1,"selected":[]}"#,
                ),
                ("POST", "/api/v1/admin/device-enrollments", "{}"),
                ("POST", "/api/v1/projects/project-x/interactive/start", "{}"),
                ("GET", "/api/v1/auth/reauth", ""),
                ("GET", "/api/v1/unknown", ""),
                ("GET", "/api/v1/projects/project-x/tasks/task-x/control", ""),
                ("HEAD", "/api/v1/projects/project-x/tasks", ""),
                ("OPTIONS", "/api/v1/projects/project-x/tasks", ""),
            ];
            for (method, path, body) in denied_routes {
                let (status, _, response) = owner.send_raw(method, path, &[], body.as_bytes());
                assert_eq!(status, 403, "read-only route {method} {path}");
                assert_eq!(
                    serde_json::from_slice::<Value>(&response).unwrap(),
                    json!({"error": "route_not_allowed"}),
                    "read-only route {method} {path} body"
                );
            }
            // A read route still reaches its own query validation.
            let (status, _, response) =
                owner.send_raw("GET", "/api/v1/projects/project-x/tasks?foo=1", &[], b"");
            assert_eq!(status, 400);
            assert_eq!(
                serde_json::from_slice::<Value>(&response).unwrap(),
                json!({"error": "invalid_query"})
            );
            server.shutdown();

            // Enrollment audit records the configured project scope, not a fixture name.
            let audit = rusqlite::Connection::open(audit_dir.path().join("audit.db")).unwrap();
            let enrollment_project: Option<String> = audit
                .query_row(
                    "SELECT project_id FROM audit_log WHERE action = 'enrollment' ORDER BY seq ASC LIMIT 1",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(enrollment_project.as_deref(), Some("project-x"));
            let denied_reason: i64 = audit
                .query_row(
                    "SELECT COUNT(*) FROM audit_log WHERE action = 'blocked_action' AND detail_json LIKE '%route_not_allowed%'",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(denied_reason, denied_routes.len() as i64);
        }

        #[test]
        fn product_api_empty_allowed_projects_denies_every_project() {
            let clock = Arc::new(FixedClock::new(NOW));
            let dir = tempfile::tempdir().unwrap();
            let db_path = dir.path().join("product.sqlite");
            let mut writer = open_writer(&clock, &db_path, 29);
            seed_task(
                &mut writer,
                &clock,
                "project-a",
                "task-a",
                json!({"ok": true}),
            );
            let db = {
                let mut random = DeterministicRandom::new(31);
                Database::open_migrated(&db_path, clock.as_ref(), &mut random).unwrap()
            };
            let (server, cert_dir, _audit) = start_product_server_with_scope(
                clock.clone(),
                Arc::new(StorageProductData::new(db)),
                &[],
                vec![],
                true,
            );
            let mut owner = connect_tls(&server, cert_dir.path(), "localhost");
            owner.enroll();
            let (status, _, body) =
                owner.send_raw("GET", "/api/v1/projects/project-a/tasks", &[], b"");
            assert_eq!(status, 403);
            assert_eq!(
                serde_json::from_slice::<Value>(&body).unwrap(),
                json!({"error": "project not allowed"})
            );
            let (status, _, body) = owner.send_raw(
                "GET",
                "/api/v1/projects/project-a/tasks/task-a/events",
                &[],
                b"",
            );
            assert_eq!(status, 403);
            assert_eq!(
                serde_json::from_slice::<Value>(&body).unwrap(),
                json!({"error": "project not allowed"})
            );
            server.shutdown();
        }

        fn seed_task(
            writer: &mut Database,
            clock: &FixedClock,
            project: &str,
            task: &str,
            status_payload: Value,
        ) -> Vec<i64> {
            let redactor = Redactor::empty();
            let created = writer.create_task(project, task, clock, &redactor).unwrap();
            let row = writer.get_task(project, task).unwrap();
            let events = writer
                .transition_task(
                    &Transition {
                        project_id: project,
                        task_id: task,
                        expected_version: row.version,
                        new_status: TaskStatus::Queued,
                        wait_reason: None,
                        step: None,
                        events: vec![NewEvent::new(EventType::TaskStatusChanged, status_payload)],
                    },
                    clock,
                    &redactor,
                )
                .unwrap();
            let mut seqs = vec![created.seq];
            seqs.extend(events.iter().map(|event| event.seq));
            seqs
        }

        fn append_event(
            writer: &mut Database,
            clock: &FixedClock,
            project: &str,
            task: &str,
            status: TaskStatus,
            payload: Value,
        ) -> i64 {
            let redactor = Redactor::empty();
            let row = writer.get_task(project, task).unwrap();
            let events = writer
                .transition_task(
                    &Transition {
                        project_id: project,
                        task_id: task,
                        expected_version: row.version,
                        new_status: status,
                        wait_reason: None,
                        step: None,
                        events: vec![NewEvent::new(EventType::TaskStatusChanged, payload)],
                    },
                    clock,
                    &redactor,
                )
                .unwrap();
            events.last().unwrap().seq
        }

        fn subscriber(owner: &TlsClient, server: &RunningServer, cert_dir: &Path) -> TlsClient {
            let mut client = connect_tls(server, cert_dir, "localhost");
            client.cookie = owner.cookie.clone();
            client.csrf = owner.csrf.clone();
            client.session_id = owner.session_id.clone();
            client
        }

        fn open_stream(
            client: &TlsClient,
            target: &str,
        ) -> (Arc<Mutex<String>>, std::thread::JoinHandle<()>) {
            let mut stream = client.open_stream();
            stream
                .write_all(
                    format!(
                        "GET {target} HTTP/1.1\r\nHost: localhost\r\nOrigin: https://localhost\r\nCookie: impkeeper_session={}\r\nX-CSRF-Token: {}\r\n\r\n",
                        client.cookie, client.csrf
                    )
                    .as_bytes(),
                )
                .unwrap();
            let _ = stream.flush();
            let collected = Arc::new(Mutex::new(String::new()));
            let sink = Arc::clone(&collected);
            let handle = std::thread::spawn(move || {
                let mut buf = [0u8; 4096];
                loop {
                    match stream.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => sink
                            .lock()
                            .unwrap()
                            .push_str(&String::from_utf8_lossy(&buf[..n])),
                        Err(_) => break,
                    }
                }
            });
            (collected, handle)
        }

        fn wait_until<F: Fn() -> bool>(check: F, timeout_ms: u64) {
            let deadline = std::time::Instant::now() + Duration::from_millis(timeout_ms);
            while std::time::Instant::now() < deadline {
                if check() {
                    return;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            assert!(check(), "condition not reached within {timeout_ms} ms");
        }

        fn join_with_timeout(handle: std::thread::JoinHandle<()>, timeout_ms: u64) {
            let deadline = std::time::Instant::now() + Duration::from_millis(timeout_ms);
            while !handle.is_finished() {
                if std::time::Instant::now() > deadline {
                    panic!("stream thread did not finish within {timeout_ms} ms");
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            handle.join().unwrap();
        }

        fn frames(collected: &Arc<Mutex<String>>) -> Vec<Value> {
            let text = collected.lock().unwrap().clone();
            text.lines()
                .filter_map(|line| line.strip_prefix("data: "))
                .filter_map(|body| serde_json::from_str::<Value>(body).ok())
                .collect()
        }

        fn data_lines(collected: &Arc<Mutex<String>>) -> Vec<String> {
            collected
                .lock()
                .unwrap()
                .lines()
                .filter_map(|line| line.strip_prefix("data: ").map(str::to_string))
                .collect()
        }

        fn assert_keys(value: &Value, expected: &[&str]) {
            let object = value.as_object().expect("object");
            assert_eq!(object.len(), expected.len(), "unexpected keys in {value}");
            for key in expected {
                assert!(object.contains_key(*key), "missing key {key} in {value}");
            }
        }

        #[test]
        fn product_api_task_routes_list_detail_scope_and_queries() {
            let clock = Arc::new(FixedClock::new(NOW));
            let dir = tempfile::tempdir().unwrap();
            let db_path = dir.path().join("product.sqlite");
            let mut writer = open_writer(&clock, &db_path, 5);
            for index in 0..=PRODUCT_TASK_LIST_LIMIT {
                let task_id = format!("task-{index:03}");
                writer
                    .create_task("project-a", &task_id, clock.as_ref(), &Redactor::empty())
                    .unwrap();
            }
            writer
                .create_task("project-b", "task-b1", clock.as_ref(), &Redactor::empty())
                .unwrap();
            let (server, cert_dir, _audit) = start_product_tls(clock.clone(), &db_path, &[CANARY]);
            let mut owner = connect_tls(&server, cert_dir.path(), "localhost");
            owner.enroll();

            let (status, _, body) =
                owner.send_raw("GET", "/api/v1/projects/project-a/tasks", &[], b"");
            assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
            let list: Value = serde_json::from_slice(&body).unwrap();
            assert_keys(
                &list,
                &["contract_version", "project_id", "tasks", "truncated"],
            );
            assert_eq!(list["contract_version"], PRODUCT_API_CONTRACT_VERSION);
            assert_eq!(list["project_id"], "project-a");
            assert_eq!(list["truncated"], true);
            let tasks = list["tasks"].as_array().unwrap();
            assert_eq!(tasks.len(), PRODUCT_TASK_LIST_LIMIT);
            assert_eq!(tasks[0]["task_id"], "task-000");
            assert_eq!(
                tasks[PRODUCT_TASK_LIST_LIMIT - 1]["task_id"],
                format!("task-{:03}", PRODUCT_TASK_LIST_LIMIT - 1)
            );
            for task in tasks {
                assert_keys(task, &PRODUCT_TASK_KEYS);
            }
            let ids: Vec<&str> = tasks
                .iter()
                .map(|task| task["task_id"].as_str().unwrap())
                .collect();
            let mut sorted = ids.clone();
            sorted.sort_unstable();
            assert_eq!(ids, sorted, "listing must be deterministically sorted");

            let (status, _, body) =
                owner.send_raw("GET", "/api/v1/projects/project-b/tasks", &[], b"");
            assert_eq!(status, 200);
            let other: Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(other["truncated"], false);
            assert_eq!(other["tasks"].as_array().unwrap().len(), 1);
            assert_eq!(other["tasks"][0]["task_id"], "task-b1");

            let (status, _, body) =
                owner.send_raw("GET", "/api/v1/projects/project-a/tasks/task-000", &[], b"");
            assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
            let detail: Value = serde_json::from_slice(&body).unwrap();
            assert_keys(&detail, &["contract_version", "task"]);
            assert_eq!(detail["contract_version"], PRODUCT_API_CONTRACT_VERSION);
            assert_keys(&detail["task"], &PRODUCT_TASK_KEYS);
            assert_eq!(detail["task"]["task_id"], "task-000");
            assert_eq!(detail["task"]["status"], "queued");
            assert_eq!(detail["task"]["version"], 1);

            let (status, _, body) =
                owner.send_raw("GET", "/api/v1/projects/project-a/tasks/unknown", &[], b"");
            assert_eq!(status, 404);
            let missing: Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(missing, json!({"error": "not_found"}));

            // A task in another project is reported as not found (no oracle).
            let (status, _, body) =
                owner.send_raw("GET", "/api/v1/projects/project-b/tasks/task-000", &[], b"");
            assert_eq!(status, 404);
            assert_eq!(
                serde_json::from_slice::<Value>(&body).unwrap(),
                json!({"error": "not_found"})
            );

            // Foreign project is denied before routing.
            let (status, _, body) =
                owner.send_raw("GET", "/api/v1/projects/project-c/tasks", &[], b"");
            assert_eq!(status, 403);
            assert_eq!(
                serde_json::from_slice::<Value>(&body).unwrap()["error"],
                "project not allowed"
            );

            // Unknown/forged query parameters are rejected.
            let (status, _, body) =
                owner.send_raw("GET", "/api/v1/projects/project-a/tasks?foo=1", &[], b"");
            assert_eq!(status, 400);
            assert_eq!(
                serde_json::from_slice::<Value>(&body).unwrap(),
                json!({"error": "invalid_query"})
            );
            let (status, _, body) = owner.send_raw(
                "GET",
                "/api/v1/projects/project-a/tasks/task-000?cursor=x",
                &[],
                b"",
            );
            assert_eq!(status, 400);
            assert_eq!(
                serde_json::from_slice::<Value>(&body).unwrap(),
                json!({"error": "invalid_query"})
            );

            // Anonymous access is denied.
            let mut anonymous = connect_tls(&server, cert_dir.path(), "localhost");
            let (status, _, _) =
                anonymous.send_raw("GET", "/api/v1/projects/project-a/tasks", &[], b"");
            assert_eq!(status, 401);
            server.shutdown();
        }

        #[test]
        fn product_api_stream_replays_reconnects_follows_live_and_redacts() {
            let clock = Arc::new(FixedClock::new(NOW));
            let dir = tempfile::tempdir().unwrap();
            let db_path = dir.path().join("product.sqlite");
            let mut writer = open_writer(&clock, &db_path, 9);
            let initial = seed_task(
                &mut writer,
                &clock,
                "project-a",
                "task-1",
                json!({"tool_output": format!("token {CANARY}")}),
            );
            assert_eq!(initial.len(), 2);
            seed_task(
                &mut writer,
                &clock,
                "project-b",
                "task-2",
                json!({"note": "other project"}),
            );
            let (server, cert_dir, audit_dir) =
                start_product_tls(clock.clone(), &db_path, &[CANARY]);
            let mut owner = connect_tls(&server, cert_dir.path(), "localhost");
            owner.enroll();

            // First client replays from the start and receives both events, redacted.
            let client_a = subscriber(&owner, &server, cert_dir.path());
            let (collected_a, handle_a) =
                open_stream(&client_a, "/api/v1/projects/project-a/tasks/task-1/events");
            wait_until(|| frames(&collected_a).len() >= 2, 9000);
            let first_frames = frames(&collected_a);
            for frame in &first_frames {
                assert_keys(frame, &PRODUCT_FRAME_KEYS);
                assert_eq!(frame["contract_version"], PRODUCT_API_CONTRACT_VERSION);
                assert_keys(&frame["event"], &PRODUCT_EVENT_KEYS);
                assert!(frame["event"].get("thinking").is_none());
                assert!(frame["event"].get("reasoning").is_none());
            }
            let initial_seqs: Vec<i64> = first_frames
                .iter()
                .map(|frame| frame["event"]["seq"].as_i64().unwrap())
                .collect();
            assert_eq!(initial_seqs, initial);
            let text_a = collected_a.lock().unwrap().clone();
            assert!(!text_a.contains(CANARY), "canary must be redacted");
            assert!(text_a.contains("[REDACTED]"));
            assert!(!text_a.contains("other project"));
            for seq in &initial_seqs {
                assert!(
                    text_a.contains(&format!("id: {seq}\n")),
                    "id line for {seq}"
                );
            }
            let last_frame = first_frames.last().unwrap();
            let cursor_after_second = last_frame["cursor"].as_str().unwrap().to_string();

            // Second client sees the same ordered replay.
            let client_b = subscriber(&owner, &server, cert_dir.path());
            let (collected_b, handle_b) =
                open_stream(&client_b, "/api/v1/projects/project-a/tasks/task-1/events");
            wait_until(|| frames(&collected_b).len() >= 2, 9000);
            let seqs_b: Vec<i64> = frames(&collected_b)
                .iter()
                .map(|frame| frame["event"]["seq"].as_i64().unwrap())
                .collect();
            assert_eq!(seqs_b, initial_seqs);

            // Reconnecting with the saved cursor replays only later events.
            let client_c = subscriber(&owner, &server, cert_dir.path());
            let (collected_c, handle_c) = open_stream(
                &client_c,
                &format!(
                    "/api/v1/projects/project-a/tasks/task-1/events?cursor={cursor_after_second}"
                ),
            );
            wait_until(
                || collected_c.lock().unwrap().contains("HTTP/1.1 200 OK"),
                9000,
            );
            assert!(
                data_lines(&collected_c).is_empty(),
                "reconnect with the last cursor must not repeat events"
            );

            // A new stored event reaches every open stream exactly once.
            let appended = append_event(
                &mut writer,
                &clock,
                "project-a",
                "task-1",
                TaskStatus::Running,
                json!({"note": "third"}),
            );
            wait_until(|| frames(&collected_a).len() >= 3, 9000);
            wait_until(|| frames(&collected_b).len() >= 3, 9000);
            wait_until(|| !frames(&collected_c).is_empty(), 9000);
            let seqs_a: Vec<i64> = frames(&collected_a)
                .iter()
                .map(|frame| frame["event"]["seq"].as_i64().unwrap())
                .collect();
            let seqs_b: Vec<i64> = frames(&collected_b)
                .iter()
                .map(|frame| frame["event"]["seq"].as_i64().unwrap())
                .collect();
            let seqs_c: Vec<i64> = frames(&collected_c)
                .iter()
                .map(|frame| frame["event"]["seq"].as_i64().unwrap())
                .collect();
            let mut expected = initial_seqs.clone();
            expected.push(appended);
            assert_eq!(seqs_a, expected);
            assert_eq!(seqs_b, expected);
            assert_eq!(seqs_c, vec![appended]);

            // A foreign project stream is denied with the documented JSON body.
            let (status, _, body) = owner.send_raw(
                "GET",
                "/api/v1/projects/project-c/tasks/task-1/events",
                &[],
                b"",
            );
            assert_eq!(status, 403);
            assert_eq!(
                serde_json::from_slice::<Value>(&body).unwrap()["error"],
                "project not allowed"
            );

            // Revoking the session closes every active stream.
            let (status, _, _) = owner.send_raw(
                "POST",
                "/api/v1/auth/revoke-session",
                &[],
                json!({"session_id": owner.session_id})
                    .to_string()
                    .as_bytes(),
            );
            assert_eq!(status, 200);
            // A revoked session is denied on the product read routes as well.
            let (status, _, _) =
                owner.send_raw("GET", "/api/v1/projects/project-a/tasks", &[], b"");
            assert_eq!(status, 401);
            join_with_timeout(handle_a, 5000);
            join_with_timeout(handle_b, 5000);
            join_with_timeout(handle_c, 5000);
            let audit = AuditLog::open(
                &audit_dir.path().join("audit.db"),
                Arc::new(impkeeper_core::clock::SystemClock),
            )
            .unwrap();
            let export = String::from_utf8(audit.export_verified().unwrap()).unwrap();
            assert!(!export.contains(CANARY));
            server.shutdown();
        }

        fn stream_exchange(
            client: &TlsClient,
            target: &str,
            header_lines: &str,
            want_frames: usize,
        ) -> String {
            let mut stream = client.open_stream();
            let raw = format!(
                "GET {target} HTTP/1.1\r\nHost: localhost\r\nCookie: impkeeper_session={}\r\n{header_lines}\r\n",
                client.cookie
            );
            stream.write_all(raw.as_bytes()).unwrap();
            let _ = stream.flush();
            let deadline = std::time::Instant::now() + Duration::from_millis(3000);
            let mut text = String::new();
            let mut buf = [0u8; 2048];
            while std::time::Instant::now() < deadline {
                match stream.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        text.push_str(&String::from_utf8_lossy(&buf[..n]));
                        if let Some((_, body)) = text.split_once("\r\n\r\n") {
                            if want_frames == 0 && !body.is_empty() {
                                break;
                            }
                            if want_frames > 0 && body.matches("\n\n").count() >= want_frames {
                                break;
                            }
                        }
                    }
                    Err(_) => break,
                }
            }
            text
        }

        #[test]
        fn product_api_stream_accepts_same_origin_browser_requests_with_csrf_only() {
            let clock = Arc::new(FixedClock::new(NOW));
            let dir = tempfile::tempdir().unwrap();
            let db_path = dir.path().join("product.sqlite");
            let mut writer = open_writer(&clock, &db_path, 17);
            seed_task(
                &mut writer,
                &clock,
                "project-a",
                "task-1",
                json!({"note": "same-origin"}),
            );
            let (server, cert_dir, audit_dir) =
                start_product_tls(clock.clone(), &db_path, &[CANARY]);
            let mut owner = connect_tls(&server, cert_dir.path(), "localhost");
            owner.enroll();
            let target = "/api/v1/projects/project-a/tasks/task-1/events";

            // Browser same-origin GET: no Origin header, Sec-Fetch-Site says
            // same-origin (case-insensitive) and the CSRF token matches.
            for signal in ["same-origin", "Same-Origin"] {
                let accepted = stream_exchange(
                    &owner,
                    target,
                    &format!(
                        "Sec-Fetch-Site: {signal}\r\nX-CSRF-Token: {}\r\n",
                        owner.csrf
                    ),
                    1,
                );
                assert!(
                    accepted.starts_with("HTTP/1.1 200"),
                    "same-origin browser stream refused ({signal}): {accepted}"
                );
                assert!(accepted.contains("event: task_event"));
            }

            // The allowlisted Origin keeps working without a browser signal.
            let allowlisted = stream_exchange(
                &owner,
                target,
                &format!(
                    "Origin: https://localhost\r\nX-CSRF-Token: {}\r\n",
                    owner.csrf
                ),
                1,
            );
            assert!(
                allowlisted.starts_with("HTTP/1.1 200"),
                "allowlisted origin stream refused: {allowlisted}"
            );

            for (label, headers) in [
                (
                    "missing origin without browser signal",
                    format!("X-CSRF-Token: {}\r\n", owner.csrf),
                ),
                (
                    "cross-site browser signal",
                    format!(
                        "Sec-Fetch-Site: cross-site\r\nX-CSRF-Token: {}\r\n",
                        owner.csrf
                    ),
                ),
                (
                    "same-site browser signal",
                    format!(
                        "Sec-Fetch-Site: same-site\r\nX-CSRF-Token: {}\r\n",
                        owner.csrf
                    ),
                ),
                (
                    "none browser signal",
                    format!("Sec-Fetch-Site: none\r\nX-CSRF-Token: {}\r\n", owner.csrf),
                ),
                (
                    "non-allowlisted origin wins over same-origin signal",
                    format!(
                        "Origin: https://evil.test\r\nSec-Fetch-Site: same-origin\r\nX-CSRF-Token: {}\r\n",
                        owner.csrf
                    ),
                ),
                (
                    "same-origin without csrf token",
                    "Sec-Fetch-Site: same-origin\r\n".into(),
                ),
                (
                    "same-origin with wrong csrf token",
                    "Sec-Fetch-Site: same-origin\r\nX-CSRF-Token: wrong-token\r\n".into(),
                ),
            ] {
                let refused = stream_exchange(&owner, target, &headers, 0);
                assert!(refused.starts_with("HTTP/1.1 403"), "{label}: {refused}");
                assert!(
                    refused.contains("csrf or origin check failed"),
                    "{label}: {refused}"
                );
            }

            // The same-origin signal never satisfies the origin check on
            // state-changing requests or on a non-GET request to the stream
            // path; every such request still needs an allowlisted Origin.
            for (method, path, label) in [
                ("POST", "/api/v1/auth/session", "post session"),
                ("POST", target, "post stream path"),
                ("PUT", target, "put stream path"),
                ("PATCH", target, "patch stream path"),
            ] {
                let mut raw_stream = owner.open_stream();
                raw_stream
                    .write_all(
                        format!(
                            "{method} {path} HTTP/1.1\r\nHost: localhost\r\nCookie: impkeeper_session={}\r\nSec-Fetch-Site: same-origin\r\nX-CSRF-Token: {}\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}",
                            owner.cookie, owner.csrf
                        )
                        .as_bytes(),
                    )
                    .unwrap();
                let _ = raw_stream.flush();
                let mut raw_response = String::new();
                let _ = raw_stream.read_to_string(&mut raw_response);
                assert!(
                    raw_response.starts_with("HTTP/1.1 403"),
                    "{label} accepted without origin: {raw_response}"
                );
                assert!(
                    raw_response.contains("csrf or origin check failed"),
                    "{label} refusal: {raw_response}"
                );
            }

            // Read-only GET list route does not require CSRF/Origin at all
            // (authenticated read) and still answers 200 without any signal.
            let plain_list = stream_exchange(&owner, "/api/v1/projects/project-a/tasks", "", 0);
            assert!(
                plain_list.starts_with("HTTP/1.1 200"),
                "authenticated read refused: {plain_list}"
            );

            // Every refusal is audited with the fixed reason label.
            let audit = rusqlite::Connection::open(audit_dir.path().join("audit.db")).unwrap();
            let refusals: i64 = audit
                .query_row(
                    "SELECT COUNT(*) FROM audit_log WHERE action = 'blocked_action' AND detail_json LIKE '%csrf_or_origin_invalid%'",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert!(refusals >= 11, "expected audited refusals, got {refusals}");
        }

        #[test]
        fn product_api_stream_rejects_bad_cursors_and_resyncs() {
            let clock = Arc::new(FixedClock::new(NOW));
            let dir = tempfile::tempdir().unwrap();
            let db_path = dir.path().join("product.sqlite");
            let mut writer = open_writer(&clock, &db_path, 13);
            let initial = seed_task(
                &mut writer,
                &clock,
                "project-a",
                "task-1",
                json!({"note": "first"}),
            );
            for payload in ["second", "third", "fourth"] {
                append_event(
                    &mut writer,
                    &clock,
                    "project-a",
                    "task-1",
                    TaskStatus::Running,
                    json!({"note": payload}),
                );
            }
            let secret = writer.cursor_secret().unwrap();
            let cursor_at = |seq: i64| encode_cursor(&secret, "project-a", "task-1", seq).unwrap();
            let (server, cert_dir, audit_dir) =
                start_product_tls(clock.clone(), &db_path, &[CANARY]);
            let mut owner = connect_tls(&server, cert_dir.path(), "localhost");
            owner.enroll();
            let base = "/api/v1/projects/project-a/tasks/task-1/events";

            let mut tampered = cursor_at(initial[1]);
            let last = tampered.pop().unwrap();
            tampered.push(if last == 'a' { 'b' } else { 'a' });
            for (target, expected_status, expected_error) in [
                (format!("{base}?cursor={tampered}"), 400, "invalid_cursor"),
                (format!("{base}?cursor=not-a-cursor"), 400, "invalid_cursor"),
                (format!("{base}?cursor=v9.00.00"), 400, "invalid_cursor"),
                (
                    format!(
                        "{base}?cursor={}",
                        encode_cursor(&secret, "project-a", "task-1", 99).unwrap()
                    ),
                    400,
                    "invalid_cursor",
                ),
                (
                    format!(
                        "{base}?cursor={}",
                        encode_cursor(&secret, "project-b", "task-1", 1).unwrap()
                    ),
                    403,
                    "cursor_binding_mismatch",
                ),
                (
                    format!(
                        "{base}?cursor={}",
                        encode_cursor(&secret, "project-a", "task-2", 1).unwrap()
                    ),
                    403,
                    "cursor_binding_mismatch",
                ),
                (
                    format!("{base}?cursor={}&other=1", cursor_at(1)),
                    400,
                    "invalid_query",
                ),
                (format!("{base}?cursor="), 400, "invalid_query"),
                (
                    format!("{base}?cursor={}&cursor={}", cursor_at(1), cursor_at(1)),
                    400,
                    "invalid_query",
                ),
            ] {
                let (status, _, body) = owner.send_raw("GET", &target, &[], b"");
                assert_eq!(status, expected_status, "target {target}");
                let value: Value = serde_json::from_slice(&body).unwrap();
                assert_eq!(value["error"], expected_error, "target {target}");
            }
            let (status, _, body) = owner.send_raw(
                "GET",
                "/api/v1/projects/project-a/tasks/missing/events",
                &[],
                b"",
            );
            assert_eq!(status, 404);
            assert_eq!(
                serde_json::from_slice::<Value>(&body).unwrap(),
                json!({"error": "not_found"})
            );

            // Retention floor: a cursor behind the floor returns explicit resync.
            let pruned_floor = initial[1] + 2;
            writer
                .prune_events_before("project-a", "task-1", pruned_floor)
                .unwrap();
            let (status, _, body) = owner.send_raw(
                "GET",
                &format!("{base}?cursor={}", cursor_at(initial[1])),
                &[],
                b"",
            );
            assert_eq!(status, 409);
            let resync: Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(resync["error"], "resync_required");
            assert_eq!(resync["min_seq"], pruned_floor);
            // Without a cursor replay starts at sequence 0 and also reports resync.
            let (status, _, body) = owner.send_raw("GET", base, &[], b"");
            assert_eq!(status, 409);
            assert_eq!(
                serde_json::from_slice::<Value>(&body).unwrap()["error"],
                "resync_required"
            );

            // A cursor at floor - 1 resumes cleanly and receives the retained tail.
            let client = subscriber(&owner, &server, cert_dir.path());
            let cursor_at_floor =
                encode_cursor(&secret, "project-a", "task-1", pruned_floor - 1).unwrap();
            let (collected, handle) =
                open_stream(&client, &format!("{base}?cursor={cursor_at_floor}"));
            wait_until(|| frames(&collected).len() >= 2, 9000);
            let seqs: Vec<i64> = frames(&collected)
                .iter()
                .map(|frame| frame["event"]["seq"].as_i64().unwrap())
                .collect();
            assert_eq!(seqs, vec![pruned_floor, pruned_floor + 1]);
            // Session expiry closes an open product stream on the next poll.
            clock.set(NOW + SESSION_IDLE_TTL_SECONDS + 1);
            join_with_timeout(handle, 5000);
            server.shutdown();
            let audit = AuditLog::open(
                &audit_dir.path().join("audit.db"),
                Arc::new(impkeeper_core::clock::SystemClock),
            )
            .unwrap();
            let export = String::from_utf8(audit.export_verified().unwrap()).unwrap();
            assert!(export.contains("session_inactive"));
        }

        struct ScriptedResyncSource {
            calls: Mutex<usize>,
            secret: Vec<u8>,
        }

        impl ProductDataSource for ScriptedResyncSource {
            fn list_tasks(&self, _project_id: &str) -> Result<Vec<ProductTask>, ProductDataError> {
                Ok(Vec::new())
            }

            fn get_task(
                &self,
                _project_id: &str,
                _task_id: &str,
            ) -> Result<ProductTask, ProductDataError> {
                Err(ProductDataError::NotFound)
            }

            fn replay_events(
                &self,
                project_id: &str,
                task_id: &str,
                _cursor: Option<&str>,
            ) -> Result<ProductReplay, ProductDataError> {
                let mut calls = self.calls.lock().unwrap();
                *calls += 1;
                if *calls == 1 {
                    let cursor = encode_cursor(&self.secret, project_id, task_id, 1).unwrap();
                    Ok(ProductReplay::Events {
                        events: vec![ProductEvent {
                            seq: 1,
                            project_id: project_id.to_string(),
                            task_id: task_id.to_string(),
                            event_type: "task_created".to_string(),
                            payload: json!({"note": "first"}),
                            state_version: 1,
                            created_at: NOW,
                            schema_version: 1,
                            cursor: cursor.clone(),
                        }],
                        next_cursor: Some(cursor),
                    })
                } else {
                    Ok(ProductReplay::ResyncRequired { min_seq: 5 })
                }
            }
        }

        #[test]
        fn product_api_stream_emits_in_stream_resync_and_closes() {
            let clock = Arc::new(FixedClock::new(NOW));
            let source = Arc::new(ScriptedResyncSource {
                calls: Mutex::new(0),
                secret: b"scripted-resync-cursor-secret".to_vec(),
            });
            let (server, cert_dir, _audit) = start_product_server(clock, source, &[CANARY]);
            let mut owner = connect_tls(&server, cert_dir.path(), "localhost");
            owner.enroll();
            let client = subscriber(&owner, &server, cert_dir.path());
            let (collected, handle) =
                open_stream(&client, "/api/v1/projects/project-a/tasks/task-1/events");
            join_with_timeout(handle, 5000);
            let text = collected.lock().unwrap().clone();
            let parsed = frames(&collected);
            let event_frames: Vec<&Value> = parsed
                .iter()
                .filter(|frame| frame.get("event").is_some())
                .collect();
            assert_eq!(event_frames.len(), 1, "single replayed frame: {text:?}");
            assert_eq!(event_frames[0]["event"]["seq"], 1);
            assert!(
                text.contains("event: resync"),
                "in-stream resync frame: {text:?}"
            );
            assert!(text.contains("\"resync_required\""));
            assert!(text.contains("\"min_seq\":5"));
            server.shutdown();
        }

        #[test]
        fn product_api_stream_fails_closed_when_identity_would_be_redacted() {
            let clock = Arc::new(FixedClock::new(NOW));
            let dir = tempfile::tempdir().unwrap();
            let db_path = dir.path().join("product.sqlite");
            let mut writer = open_writer(&clock, &db_path, 21);
            seed_task(
                &mut writer,
                &clock,
                "project-a",
                "redactedtask",
                json!({"note": "identity"}),
            );
            let (server, cert_dir, audit_dir) =
                start_product_tls(clock.clone(), &db_path, &["redactedtask"]);
            let mut owner = connect_tls(&server, cert_dir.path(), "localhost");
            owner.enroll();
            let client = subscriber(&owner, &server, cert_dir.path());
            let (collected, handle) = open_stream(
                &client,
                "/api/v1/projects/project-a/tasks/redactedtask/events",
            );
            join_with_timeout(handle, 5000);
            let text = collected.lock().unwrap().clone();
            assert!(text.contains("HTTP/1.1 200 OK"), "stream headers: {text}");
            assert!(
                !text.contains("data:"),
                "redaction-changing identity must emit no event frame: {text}"
            );
            assert!(!text.contains("redactedtask"));
            let audit = AuditLog::open(
                &audit_dir.path().join("audit.db"),
                Arc::new(impkeeper_core::clock::SystemClock),
            )
            .unwrap();
            let export = String::from_utf8(audit.export_verified().unwrap()).unwrap();
            assert!(export.contains("redaction_failed"));
            server.shutdown();
        }

        struct ScriptedSequenceSource {
            calls: Mutex<usize>,
            secret: Vec<u8>,
            first: Vec<i64>,
            next: Vec<i64>,
        }

        impl ProductDataSource for ScriptedSequenceSource {
            fn list_tasks(&self, _project_id: &str) -> Result<Vec<ProductTask>, ProductDataError> {
                Ok(Vec::new())
            }

            fn get_task(
                &self,
                _project_id: &str,
                _task_id: &str,
            ) -> Result<ProductTask, ProductDataError> {
                Err(ProductDataError::NotFound)
            }

            fn replay_events(
                &self,
                project_id: &str,
                task_id: &str,
                _cursor: Option<&str>,
            ) -> Result<ProductReplay, ProductDataError> {
                let mut calls = self.calls.lock().unwrap();
                *calls += 1;
                let seqs = if *calls == 1 { &self.first } else { &self.next };
                let events = seqs
                    .iter()
                    .map(|seq| ProductEvent {
                        seq: *seq,
                        project_id: project_id.to_string(),
                        task_id: task_id.to_string(),
                        event_type: "task_created".to_string(),
                        payload: json!({"n": seq}),
                        state_version: 1,
                        created_at: NOW,
                        schema_version: 1,
                        cursor: encode_cursor(&self.secret, project_id, task_id, *seq).unwrap(),
                    })
                    .collect();
                let next_cursor = seqs
                    .last()
                    .map(|seq| encode_cursor(&self.secret, project_id, task_id, *seq).unwrap());
                Ok(ProductReplay::Events {
                    events,
                    next_cursor,
                })
            }
        }

        fn audit_export(audit_dir: &TempDir) -> String {
            let audit = AuditLog::open(
                &audit_dir.path().join("audit.db"),
                Arc::new(impkeeper_core::clock::SystemClock),
            )
            .unwrap();
            String::from_utf8(audit.export_verified().unwrap()).unwrap()
        }

        #[test]
        fn product_api_stream_fails_closed_on_non_monotonic_and_duplicate_events() {
            for (first, next, reason) in [
                (vec![1, 1], vec![1], "non_monotonic_stream"),
                (vec![1], vec![1], "duplicate_stream_event"),
            ] {
                let clock = Arc::new(FixedClock::new(NOW));
                let source = Arc::new(ScriptedSequenceSource {
                    calls: Mutex::new(0),
                    secret: b"scripted-sequence-cursor-secret".to_vec(),
                    first,
                    next,
                });
                let (server, cert_dir, audit_dir) = start_product_server(clock, source, &[CANARY]);
                let mut owner = connect_tls(&server, cert_dir.path(), "localhost");
                owner.enroll();
                let client = subscriber(&owner, &server, cert_dir.path());
                let (collected, handle) =
                    open_stream(&client, "/api/v1/projects/project-a/tasks/task-1/events");
                join_with_timeout(handle, 5000);
                let text = collected.lock().unwrap().clone();
                let event_frames = frames(&collected)
                    .into_iter()
                    .filter(|frame| frame.get("event").is_some())
                    .count();
                assert_eq!(event_frames, 1, "one frame before failing closed: {text:?}");
                assert!(text.starts_with("HTTP/1.1 200 OK"));
                assert!(
                    audit_export(&audit_dir).contains(reason),
                    "audit records {reason}"
                );
                server.shutdown();
            }
        }

        #[test]
        fn product_api_stream_reports_source_unavailable_without_cursor_secret() {
            let clock = Arc::new(FixedClock::new(NOW));
            let dir = tempfile::tempdir().unwrap();
            let db_path = dir.path().join("product.sqlite");
            let mut writer = open_writer(&clock, &db_path, 23);
            seed_task(
                &mut writer,
                &clock,
                "project-a",
                "task-1",
                json!({"note": "one"}),
            );
            // A connection opened without `open_migrated` has no cursor-signing
            // secret: task reads still work, replay must fail closed with 503.
            let raw = Database::open(&db_path).unwrap();
            let (server, cert_dir, _audit) = start_product_server(
                clock.clone(),
                Arc::new(StorageProductData::new(raw)),
                &[CANARY],
            );
            let mut owner = connect_tls(&server, cert_dir.path(), "localhost");
            owner.enroll();
            let (status, _, body) =
                owner.send_raw("GET", "/api/v1/projects/project-a/tasks", &[], b"");
            assert_eq!(status, 200);
            assert_eq!(
                serde_json::from_slice::<Value>(&body).unwrap()["tasks"]
                    .as_array()
                    .unwrap()
                    .len(),
                1
            );
            let (status, _, body) = owner.send_raw(
                "GET",
                "/api/v1/projects/project-a/tasks/task-1/events",
                &[],
                b"",
            );
            assert_eq!(status, 503);
            assert_eq!(
                serde_json::from_slice::<Value>(&body).unwrap(),
                json!({"error": "source_unavailable"})
            );
            server.shutdown();
        }

        #[test]
        fn product_api_floor_minus_one_cursor_resumes_after_full_prune() {
            let clock = Arc::new(FixedClock::new(NOW));
            let dir = tempfile::tempdir().unwrap();
            let db_path = dir.path().join("product.sqlite");
            let mut writer = open_writer(&clock, &db_path, 27);
            let initial = seed_task(
                &mut writer,
                &clock,
                "project-a",
                "task-1",
                json!({"note": "x"}),
            );
            let floor = initial[1] + 1;
            writer
                .prune_events_before("project-a", "task-1", floor)
                .unwrap();
            let secret = writer.cursor_secret().unwrap();
            let cursor = encode_cursor(&secret, "project-a", "task-1", floor - 1).unwrap();
            let (server, cert_dir, _audit) = start_product_tls(clock, &db_path, &[CANARY]);
            let mut owner = connect_tls(&server, cert_dir.path(), "localhost");
            owner.enroll();
            let client = subscriber(&owner, &server, cert_dir.path());
            let (collected, handle) = open_stream(
                &client,
                &format!("/api/v1/projects/project-a/tasks/task-1/events?cursor={cursor}"),
            );
            wait_until(
                || collected.lock().unwrap().contains("HTTP/1.1 200 OK"),
                9000,
            );
            std::thread::sleep(Duration::from_millis(120));
            let text = collected.lock().unwrap().clone();
            assert!(text.contains("HTTP/1.1 200 OK"), "clean resume: {text:?}");
            assert!(!text.contains("data:"), "no phantom frames: {text:?}");
            assert!(
                !text.contains("resync_required"),
                "no false resync: {text:?}"
            );
            server.shutdown();
            join_with_timeout(handle, 5000);
        }

        #[test]
        fn product_api_frame_helpers_fail_closed_on_redaction_and_key_sets() {
            let event = ProductEvent {
                seq: 1,
                project_id: "project-a".to_string(),
                task_id: "task-1".to_string(),
                event_type: "task_created".to_string(),
                payload: json!({"note": "ok"}),
                state_version: 1,
                created_at: NOW,
                schema_version: 1,
                cursor: "v1.616263.646566".to_string(),
            };
            let redactor = Redactor::new([CANARY]).unwrap();
            let frame = product_event_frame(&redactor, &event).unwrap();
            assert!(frame.starts_with("id: 1\nevent: task_event\ndata: "));
            let data = frame
                .lines()
                .find_map(|line| line.strip_prefix("data: "))
                .unwrap();
            let parsed: Value = serde_json::from_str(data).unwrap();
            assert_keys(&parsed, &PRODUCT_FRAME_KEYS);
            assert_keys(&parsed["event"], &PRODUCT_EVENT_KEYS);
            assert_eq!(parsed["cursor"], "v1.616263.646566");

            // A secret inside the frame wrapper (cursor) fails closed.
            let mut leaking = event.clone();
            leaking.cursor = format!("v1.{CANARY}.cafe");
            assert!(product_event_frame(&redactor, &leaking).is_err());

            // A redactor that changes a key name breaks the exact key set.
            let key_redactor = Redactor::new(["contract_version"]).unwrap();
            assert!(product_event_frame(&key_redactor, &event).is_err());
            assert!(product_resync_frame(&key_redactor, 4).is_err());

            let resync = product_resync_frame(&redactor, 4).unwrap();
            assert!(resync.starts_with("event: resync\ndata: "));
            let resync_data = resync
                .lines()
                .find_map(|line| line.strip_prefix("data: "))
                .unwrap();
            let resync_json: Value = serde_json::from_str(resync_data).unwrap();
            assert_keys(&resync_json, &["contract_version", "error", "min_seq"]);
            assert_eq!(resync_json["min_seq"], 4);
        }

        fn dyn_clock(clock: &Arc<FixedClock>) -> Arc<dyn Clock> {
            struct SharedClock(Arc<FixedClock>);
            impl Clock for SharedClock {
                fn now_unix_seconds(&self) -> i64 {
                    self.0.now_unix_seconds()
                }
            }
            Arc::new(SharedClock(Arc::clone(clock)))
        }

        fn start_product_control_server(
            clock: Arc<FixedClock>,
            db_path: &Path,
            redactor_secrets: &[&str],
        ) -> (RunningServer, TempDir, TempDir) {
            start_product_control_server_with_store(clock, db_path, redactor_secrets, None)
        }

        fn start_product_control_server_with_store(
            clock: Arc<FixedClock>,
            db_path: &Path,
            redactor_secrets: &[&str],
            store: Option<Arc<EnrollmentTokenStore>>,
        ) -> (RunningServer, TempDir, TempDir) {
            let product_db = open_writer(&clock, db_path, 41);
            let control_db = open_writer(&clock, db_path, 43);
            let cert_dir = tempfile::tempdir().unwrap();
            let audit_dir = tempfile::tempdir().unwrap();
            let clock_dyn = dyn_clock(&clock);
            let clock_control = dyn_clock(&clock);
            let audit = Arc::new(
                AuditLog::open(&audit_dir.path().join("audit.db"), clock_dyn.clone()).unwrap(),
            );
            let tls = gen_cert(cert_dir.path(), false);
            let config = RemoteConfig {
                mode: Some(BindMode::Lan),
                bind_addr: Some("127.0.0.1:0".parse().unwrap()),
                tls: Some(tls),
                trusted_proxies: vec![],
                allowed_hosts: vec!["localhost".into()],
                allowed_origins: vec!["https://localhost".into()],
                allowed_projects: vec!["project-a".into(), "project-b".into()],
                product_read_only: false,
                socket_path: None,
                allow_wildcard_with_tls: false,
            };
            let secrets: Vec<String> = redactor_secrets.iter().map(|s| (*s).to_string()).collect();
            let redactor = Redactor::new(secrets).unwrap();
            let server = start_server_with_product_api(
                config,
                clock_dyn,
                audit,
                redactor.clone(),
                ENROLL_TOKEN.into(),
                Arc::new(StorageProductData::new(product_db)),
                Some(Arc::new(StorageProductControl::new(
                    control_db,
                    clock_control,
                    redactor,
                ))),
                None,
                store,
                None,
            )
            .unwrap();
            (server, cert_dir, audit_dir)
        }

        #[test]
        fn admin_enrollment_routes_enforce_owner_query_and_body_guards() {
            let clock = Arc::new(FixedClock::new(NOW));
            let dir = tempfile::tempdir().unwrap();
            let db_path = dir.path().join("product.sqlite");
            let (server, cert_dir, audit_dir) =
                start_product_control_server(Arc::clone(&clock), &db_path, &[]);
            let mut owner = connect_tls(&server, cert_dir.path(), "localhost");
            owner.enroll();

            // A store-less server refuses the status route with 503.
            let (status, _, body) =
                owner.send_raw("GET", "/api/v1/admin/device-enrollments", &[], b"");
            assert_eq!(status, 503, "{}", String::from_utf8_lossy(&body));
            assert_eq!(
                serde_json::from_slice::<Value>(&body).unwrap(),
                json!({"error": "source_unavailable"})
            );
            let (status, _, body) =
                owner.send_raw("GET", "/api/v1/admin/device-enrollments?extra=1", &[], b"");
            assert_eq!(status, 400);
            assert_eq!(
                serde_json::from_slice::<Value>(&body).unwrap(),
                json!({"error": "invalid_query"})
            );

            // Non-owner sessions are refused on the new admin routes.
            {
                server.shared.sessions.execute_for_test(&format!(
                    "UPDATE device_sessions SET role = 'member' WHERE session_id = '{}'",
                    owner.session_id
                ));
            }
            let (status, _, body) =
                owner.send_raw("GET", "/api/v1/admin/device-enrollments", &[], b"");
            assert_eq!(status, 403);
            assert_eq!(
                serde_json::from_slice::<Value>(&body).unwrap(),
                json!({"error": "owner required"})
            );
            let (status, _, body) = owner.send_raw(
                "POST",
                "/api/v1/admin/device-enrollments/reissue",
                &[],
                b"{}",
            );
            assert_eq!(status, 403);
            assert_eq!(
                serde_json::from_slice::<Value>(&body).unwrap(),
                json!({"error": "owner required"})
            );
            let (status, _, body) =
                owner.send_raw("POST", "/api/v1/admin/device-enrollments", &[], b"{}");
            assert_eq!(status, 403);
            assert_eq!(
                serde_json::from_slice::<Value>(&body).unwrap(),
                json!({"error": "owner required"})
            );
            {
                server.shared.sessions.execute_for_test(&format!(
                    "UPDATE device_sessions SET role = 'owner' WHERE session_id = '{}'",
                    owner.session_id
                ));
            }

            // Reissue needs an empty query and body.
            let (status, _, body) = owner.send_raw(
                "POST",
                "/api/v1/admin/device-enrollments/reissue?extra=1",
                &[],
                b"{}",
            );
            assert_eq!(status, 400, "{}", String::from_utf8_lossy(&body));
            assert_eq!(
                serde_json::from_slice::<Value>(&body).unwrap(),
                json!({"error": "invalid_body"})
            );
            let audit = rusqlite::Connection::open(audit_dir.path().join("audit.db")).unwrap();
            let blocked: i64 = audit
                .query_row(
                    "SELECT COUNT(*) FROM audit_log WHERE action = 'blocked_action' AND target = '/api/v1/admin/device-enrollments/reissue' AND detail_json LIKE '%\"reason\":\"invalid_body\"%'",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(blocked, 1, "invalid body must be audited as blocked");

            // The status read never adds an allowed audit row.
            let allowed_before = allowed_audit_rows(&audit_dir.path().join("audit.db"));
            let (status, _, _) =
                owner.send_raw("GET", "/api/v1/admin/device-enrollments", &[], b"");
            assert_eq!(status, 503);
            assert_eq!(
                allowed_audit_rows(&audit_dir.path().join("audit.db")),
                allowed_before
            );

            // Reissue on the store-less server rotates the in-memory token and
            // audits metadata only.
            let (status, headers, body) = owner.send_raw(
                "POST",
                "/api/v1/admin/device-enrollments/reissue",
                &[],
                b"{}",
            );
            assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
            assert!(no_store(&headers), "{headers:?}");
            let value: Value = serde_json::from_slice(&body).unwrap();
            assert!(
                value["enrollment_token"]
                    .as_str()
                    .is_some_and(|token| token.starts_with("enroll-"))
            );
            let row: String = audit
                .query_row(
                    "SELECT detail_json FROM audit_log WHERE action = 'enrollment' AND outcome = 'allowed' AND target = '/api/v1/admin/device-enrollments/reissue' ORDER BY seq DESC LIMIT 1",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(row, r#"{"enrollment_reissued":true}"#);
            let (status, headers, _) =
                owner.send_raw("POST", "/api/v1/admin/device-enrollments", &[], b"{}");
            assert_eq!(status, 200);
            assert!(no_store(&headers), "{headers:?}");
            server.shutdown();
        }

        #[test]
        fn enrollment_token_store_routes_reissue_pending_tokens_and_map_store_failures() {
            use crate::enrollment_store::EnrollmentTokenCounts;
            let clock = Arc::new(FixedClock::new(NOW));
            let dir = tempfile::tempdir().unwrap();
            let db_path = dir.path().join("product.sqlite");
            let store_path = dir.path().join("enroll-store.sqlite");
            let store = Arc::new(EnrollmentTokenStore::open(&store_path).unwrap());
            let (server, cert_dir, audit_dir) = start_product_control_server_with_store(
                Arc::clone(&clock),
                &db_path,
                &[],
                Some(Arc::clone(&store)),
            );
            let mut owner = connect_tls(&server, cert_dir.path(), "localhost");
            owner.enroll();

            let (status, _, body) =
                owner.send_raw("GET", "/api/v1/admin/device-enrollments", &[], b"");
            assert_eq!(status, 200);
            assert_eq!(
                serde_json::from_slice::<Value>(&body).unwrap(),
                json!({"pending": 0, "consumed": 1, "revoked": 0})
            );

            // Issuing through the admin route records only the hash as pending.
            let (status, _, body) =
                owner.send_raw("POST", "/api/v1/admin/device-enrollments", &[], b"{}");
            assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
            let issued: Value = serde_json::from_slice(&body).unwrap();
            let issued_token = issued["enrollment_token"]
                .as_str()
                .expect("issued token")
                .to_string();
            assert!(issued_token.starts_with("enroll-"));

            // Reissue revokes the pending issued token and records the replacement.
            let (status, _, body) = owner.send_raw(
                "POST",
                "/api/v1/admin/device-enrollments/reissue",
                &[],
                b"{}",
            );
            assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
            let reissued = serde_json::from_slice::<Value>(&body).unwrap()["enrollment_token"]
                .as_str()
                .expect("reissued token")
                .to_string();
            assert_ne!(issued_token, reissued);
            let (status, _, body) =
                owner.send_raw("GET", "/api/v1/admin/device-enrollments", &[], b"");
            assert_eq!(status, 200);
            assert_eq!(
                serde_json::from_slice::<Value>(&body).unwrap(),
                json!({"pending": 1, "consumed": 1, "revoked": 1})
            );

            // The revoked issued token is dead; the reissued token enrolls once.
            let mut killed = connect_tls(&server, cert_dir.path(), "localhost");
            let (status, _, body) = killed.send_raw(
                "POST",
                "/api/v1/auth/enroll",
                &[("X-Enrollment-Token", issued_token.as_str())],
                b"",
            );
            assert_eq!(status, 401, "{}", String::from_utf8_lossy(&body));
            let mut fresh = connect_tls(&server, cert_dir.path(), "localhost");
            let (status, _, body) = fresh.send_raw(
                "POST",
                "/api/v1/auth/enroll",
                &[("X-Enrollment-Token", reissued.as_str())],
                b"",
            );
            assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
            let (status, _, _) = fresh.send_raw(
                "POST",
                "/api/v1/auth/enroll",
                &[("X-Enrollment-Token", reissued.as_str())],
                b"",
            );
            assert_eq!(status, 401);

            // Revoked/consumed state is on disk and visible to a second open.
            let reopened = EnrollmentTokenStore::open(&store_path).unwrap();
            assert_eq!(
                reopened.counts().unwrap(),
                EnrollmentTokenCounts {
                    pending: 0,
                    consumed: 2,
                    revoked: 1
                }
            );

            // A store failure during enrollment answers 503 source_unavailable
            // with a blocked audit row, never an invalid-token 401.
            let (status, _, body) =
                owner.send_raw("POST", "/api/v1/admin/device-enrollments", &[], b"{}");
            assert_eq!(status, 200);
            let pending = serde_json::from_slice::<Value>(&body).unwrap()["enrollment_token"]
                .as_str()
                .expect("pending token")
                .to_string();
            let trigger = rusqlite::Connection::open(&store_path).expect("trigger conn");
            trigger
                .execute_batch(
                    "CREATE TRIGGER fail_consume BEFORE UPDATE ON enrollment_tokens
                     BEGIN SELECT RAISE(ABORT, 'injected'); END;",
                )
                .expect("trigger");
            let mut broken = connect_tls(&server, cert_dir.path(), "localhost");
            let (status, _, body) = broken.send_raw(
                "POST",
                "/api/v1/auth/enroll",
                &[("X-Enrollment-Token", pending.as_str())],
                b"",
            );
            assert_eq!(status, 503, "{}", String::from_utf8_lossy(&body));
            assert_eq!(
                serde_json::from_slice::<Value>(&body).unwrap(),
                json!({"error": "source_unavailable"})
            );
            let audit = rusqlite::Connection::open(audit_dir.path().join("audit.db")).unwrap();
            let blocked: i64 = audit
                .query_row(
                    "SELECT COUNT(*) FROM audit_log WHERE action = 'blocked_action' AND detail_json LIKE '%\"reason\":\"source_unavailable\"%'",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(blocked, 1);
            trigger
                .execute_batch("DROP TRIGGER fail_consume;")
                .expect("drop trigger");
            let (status, _, body) = broken.send_raw(
                "POST",
                "/api/v1/auth/enroll",
                &[("X-Enrollment-Token", pending.as_str())],
                b"",
            );
            assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
            server.shutdown();
        }

        #[test]
        fn product_api_emergency_stop_report_is_owner_project_scoped_and_redaction_checked() {
            use impkeeper_storage::NewEffect;
            let clock = Arc::new(FixedClock::new(NOW));
            let dir = tempfile::tempdir().unwrap();
            let db_path = dir.path().join("product.sqlite");
            let mut writer = open_writer(&clock, &db_path, 75);
            for (project, task, idem, effect, uncertain) in [
                ("project-a", "task-a1", "idem-a", "effect-a", true),
                ("project-a", "task-a2", "idem-a2", "effect-a2", false),
                ("project-b", "task-b1", "idem-b", "effect-b", true),
            ] {
                writer
                    .create_task(project, task, clock.as_ref(), &Redactor::empty())
                    .unwrap();
                writer
                    .prepare_effect(
                        &NewEffect {
                            project_id: project,
                            task_id: task,
                            idem_key: idem,
                            effect_id: effect,
                            payload: &json!({"tool": "report"}),
                        },
                        clock.as_ref(),
                        &Redactor::empty(),
                    )
                    .unwrap();
                writer
                    .mark_dispatched(idem, clock.as_ref(), &Redactor::empty())
                    .unwrap();
                if uncertain {
                    writer
                        .mark_effect_uncertain(idem, "timeout", clock.as_ref(), &Redactor::empty())
                        .unwrap();
                }
            }
            for (project, trigger) in [("project-a", "trigger-a"), ("project-b", "trigger-b")] {
                let created = writer
                    .create_trigger(
                        project,
                        &TriggerDraft {
                            trigger_id: trigger,
                            kind: TriggerKind::Interval,
                            timezone: "UTC",
                            local_date: None,
                            local_time: None,
                            interval_seconds: Some(3600),
                            window_start: None,
                            window_end: None,
                            missed_policy: MissedPolicy::Skip,
                            template: "run the report",
                            budget_tokens: None,
                            tokens_per_firing: None,
                            deadline_seconds: None,
                        },
                        clock.as_ref(),
                        &Redactor::empty(),
                    )
                    .unwrap();
                writer
                    .activate_trigger(
                        TriggerControl {
                            project_id: project,
                            trigger_id: trigger,
                            expected_version: created.version,
                            actor: "owner",
                        },
                        clock.as_ref(),
                    )
                    .unwrap();
            }
            let (server, cert_dir, audit_dir) =
                start_product_control_server(Arc::clone(&clock), &db_path, &[]);
            let mut owner = connect_tls(&server, cert_dir.path(), "localhost");
            owner.enroll();
            // The read route needs no CSRF token.
            let allowed_before_read = allowed_audit_rows(&audit_dir.path().join("audit.db"));
            let (status, _, response) = owner.send_raw("GET", "/api/v1/emergency-stop", &[], b"");
            assert_eq!(
                status,
                200,
                "report before activation: {}",
                String::from_utf8_lossy(&response)
            );
            assert_eq!(
                allowed_audit_rows(&audit_dir.path().join("audit.db")),
                allowed_before_read,
                "an allowed report read adds no audit row"
            );
            let value: Value = serde_json::from_slice(&response).unwrap();
            assert_keys(&value, &PRODUCT_EMERGENCY_REPORT_RESPONSE_KEYS);
            assert_keys(&value["emergency_stop"], &PRODUCT_EMERGENCY_STOP_KEYS);
            assert_keys(&value["report"], &PRODUCT_EMERGENCY_REPORT_KEYS);
            assert_eq!(value["contract_version"], PRODUCT_API_CONTRACT_VERSION);
            assert_eq!(value["emergency_stop"]["active"], false);
            assert_eq!(value["report"]["halted_tasks"], json!([]));
            assert_eq!(value["report"]["halted_triggers"], json!([]));
            assert_eq!(value["report"]["truncated"], false);
            let effects = value["report"]["uncertain_effects"].as_array().unwrap();
            assert_eq!(effects.len(), 2);
            for effect in effects {
                assert_keys(effect, &PRODUCT_EMERGENCY_EFFECT_KEYS);
            }
            let (status, _, response) =
                owner.send_raw("POST", "/api/v1/emergency-stop", &[], b"{}");
            assert_eq!(
                status,
                200,
                "activate: {}",
                String::from_utf8_lossy(&response)
            );
            let (status, _, response) = owner.send_raw("GET", "/api/v1/emergency-stop", &[], b"");
            assert_eq!(status, 200);
            let value: Value = serde_json::from_slice(&response).unwrap();
            assert_eq!(value["emergency_stop"]["active"], true);
            let halted = value["report"]["halted_tasks"].as_array().unwrap();
            assert_eq!(halted.len(), 3);
            let ids: Vec<&str> = halted
                .iter()
                .map(|task| task["task_id"].as_str().unwrap())
                .collect();
            assert_eq!(ids, vec!["task-a1", "task-a2", "task-b1"]);
            assert_keys(&value, &PRODUCT_EMERGENCY_REPORT_RESPONSE_KEYS);
            assert_keys(&value["emergency_stop"], &PRODUCT_EMERGENCY_STOP_KEYS);
            assert_keys(&value["report"], &PRODUCT_EMERGENCY_REPORT_KEYS);
            let halted_triggers = value["report"]["halted_triggers"].as_array().unwrap();
            assert_eq!(halted_triggers.len(), 2);
            for trigger in halted_triggers {
                assert_keys(trigger, &PRODUCT_EMERGENCY_TRIGGER_KEYS);
            }
            let trigger_ids: Vec<&str> = halted_triggers
                .iter()
                .map(|trigger| trigger["trigger_id"].as_str().unwrap())
                .collect();
            assert_eq!(trigger_ids, vec!["trigger-a", "trigger-b"]);
            for task in halted {
                assert_keys(task, &PRODUCT_EMERGENCY_HALTED_TASK_KEYS);
                let expected_status = if task["uncertain_effect"] == true {
                    "reconciling"
                } else {
                    "queued"
                };
                assert_eq!(task["status"], expected_status);
                assert_eq!(task["released"], false);
            }
            assert!(
                halted.iter().any(|task| {
                    task["task_id"] == "task-a1" && task["uncertain_effect"] == true
                })
            );
            assert!(
                halted.iter().any(|task| {
                    task["task_id"] == "task-a2" && task["uncertain_effect"] == false
                })
            );
            // Project scope filters the report: only project-a rows reach a
            // project-a session.
            {
                server.shared.sessions.execute_for_test(&format!(
                    "UPDATE device_sessions SET allowed_projects = '{}' WHERE session_id = '{}'",
                    json!(vec!["project-a"]),
                    owner.session_id
                ));
            }
            let (status, _, response) = owner.send_raw("GET", "/api/v1/emergency-stop", &[], b"");
            assert_eq!(status, 200);
            let scoped: Value = serde_json::from_slice(&response).unwrap();
            let tasks = scoped["report"]["halted_tasks"].as_array().unwrap();
            assert_eq!(tasks.len(), 2);
            assert!(tasks.iter().all(|task| task["project_id"] == "project-a"));
            let effects = scoped["report"]["uncertain_effects"].as_array().unwrap();
            assert_eq!(effects.len(), 1);
            assert_eq!(effects[0]["idem_key"], "idem-a");
            assert!(
                effects
                    .iter()
                    .all(|effect| effect["project_id"] == "project-a")
            );
            assert!(!String::from_utf8_lossy(&response).contains("task-b1"));
            assert_eq!(scoped["report"]["truncated"], false);
            assert_keys(&scoped, &PRODUCT_EMERGENCY_REPORT_RESPONSE_KEYS);
            assert_keys(&scoped["emergency_stop"], &PRODUCT_EMERGENCY_STOP_KEYS);
            assert_keys(&scoped["report"], &PRODUCT_EMERGENCY_REPORT_KEYS);
            let scoped_triggers = scoped["report"]["halted_triggers"].as_array().unwrap();
            assert_eq!(scoped_triggers.len(), 1);
            assert_eq!(
                scoped_triggers[0],
                json!({"project_id": "project-a", "trigger_id": "trigger-a"})
            );
            assert!(!String::from_utf8_lossy(&response).contains("trigger-b"));
            // Release one project-a task and read the released flag through the report.
            let version = scoped["emergency_stop"]["version"].as_u64().unwrap();
            let release_body = json!({
                "expected_version": version,
                "selected": [{"project_id": "project-a", "task_id": "task-a1"}],
            })
            .to_string();
            let (status, _, response) = owner.send_raw(
                "POST",
                "/api/v1/emergency-stop/release",
                &[],
                release_body.as_bytes(),
            );
            assert_eq!(
                status,
                200,
                "release: {}",
                String::from_utf8_lossy(&response)
            );
            let (status, _, response) = owner.send_raw("GET", "/api/v1/emergency-stop", &[], b"");
            assert_eq!(status, 200);
            let released: Value = serde_json::from_slice(&response).unwrap();
            let tasks = released["report"]["halted_tasks"].as_array().unwrap();
            assert_eq!(tasks.len(), 2);
            assert_eq!(tasks[0]["task_id"], "task-a1");
            assert_eq!(tasks[0]["released"], true);
            assert_keys(&released, &PRODUCT_EMERGENCY_REPORT_RESPONSE_KEYS);
            assert_keys(&released["emergency_stop"], &PRODUCT_EMERGENCY_STOP_KEYS);
            assert_keys(&released["report"], &PRODUCT_EMERGENCY_REPORT_KEYS);
            assert_eq!(tasks[1]["task_id"], "task-a2");
            assert_eq!(tasks[1]["released"], false);
            // Query, role and session refusals.
            let (status, _, response) =
                owner.send_raw("GET", "/api/v1/emergency-stop?x=1", &[], b"");
            assert_eq!(status, 400);
            assert_eq!(
                serde_json::from_slice::<Value>(&response).unwrap(),
                json!({"error": "invalid_query"})
            );
            {
                server.shared.sessions.execute_for_test(&format!(
                    "UPDATE device_sessions SET role = 'member' WHERE session_id = '{}'",
                    owner.session_id
                ));
            }
            let (status, _, response) = owner.send_raw("GET", "/api/v1/emergency-stop", &[], b"");
            assert_eq!(status, 403);
            assert_eq!(
                serde_json::from_slice::<Value>(&response).unwrap(),
                json!({"error": "owner_required"})
            );
            {
                server.shared.sessions.execute_for_test(&format!(
                    "UPDATE device_sessions SET role = 'owner' WHERE session_id = '{}'",
                    owner.session_id
                ));
            }
            let mut anonymous = connect_tls(&server, cert_dir.path(), "localhost");
            let (status, _, _) = anonymous.send_raw("GET", "/api/v1/emergency-stop", &[], b"");
            assert_eq!(status, 401);
            // A successful report read adds no allowed audit row.
            let allowed_before_final = allowed_audit_rows(&audit_dir.path().join("audit.db"));
            let (status, _, _) = owner.send_raw("GET", "/api/v1/emergency-stop", &[], b"");
            assert_eq!(status, 200);
            assert_eq!(
                allowed_audit_rows(&audit_dir.path().join("audit.db")),
                allowed_before_final
            );
            server.shutdown();
            let audit = rusqlite::Connection::open(audit_dir.path().join("audit.db")).unwrap();
            let invalid_query: i64 = audit
                .query_row(
                    "SELECT COUNT(*) FROM audit_log
                     WHERE action = 'blocked_action'
                       AND detail_json LIKE '%\"reason\":\"invalid_query\"%'",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(invalid_query, 1);
            let owner_required: i64 = audit
                .query_row(
                    "SELECT COUNT(*) FROM audit_log
                     WHERE action = 'blocked_action'
                       AND detail_json LIKE '%\"reason\":\"owner_required\"%'",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(owner_required, 1);
        }

        #[test]
        fn product_api_emergency_stop_report_on_read_only_unavailable_and_redacted_sources() {
            const CANARY: &str = "CANARY_ES_REPORT_WP13_55A7";
            let clock = Arc::new(FixedClock::new(NOW));
            let dir = tempfile::tempdir().unwrap();
            let db_path = dir.path().join("product.sqlite");
            let mut writer = open_writer(&clock, &db_path, 77);
            writer
                .create_task("project-a", CANARY, clock.as_ref(), &Redactor::empty())
                .unwrap();
            writer
                .create_task("project-b", "task-b", clock.as_ref(), &Redactor::empty())
                .unwrap();
            writer
                .activate_emergency_stop("owner", clock.as_ref())
                .unwrap();
            // A read-only product server exposes the read route for its
            // allowed projects only and still refuses writes.
            let readonly_db = open_writer(&clock, &db_path, 79);
            let (server, cert_dir, _) = start_product_server_with_scope(
                Arc::clone(&clock),
                Arc::new(StorageProductData::new(readonly_db)),
                &[],
                vec!["project-a".into()],
                true,
            );
            let mut owner = connect_tls(&server, cert_dir.path(), "localhost");
            owner.enroll();
            let (status, _, response) = owner.send_raw("GET", "/api/v1/emergency-stop", &[], b"");
            assert_eq!(
                status,
                200,
                "read-only report: {}",
                String::from_utf8_lossy(&response)
            );
            let value: Value = serde_json::from_slice(&response).unwrap();
            assert_eq!(value["emergency_stop"]["active"], true);
            let tasks = value["report"]["halted_tasks"].as_array().unwrap();
            assert_eq!(tasks.len(), 1);
            assert_eq!(tasks[0]["task_id"], CANARY);
            assert!(!String::from_utf8_lossy(&response).contains("task-b"));
            let (status, _, _) = owner.send_raw("POST", "/api/v1/emergency-stop", &[], b"{}");
            assert_eq!(status, 403);
            let (status, _, response) = owner.send_raw(
                "POST",
                "/api/v1/emergency-stop/release",
                &[],
                b"{\"expected_version\":1,\"selected\":[]}",
            );
            assert_eq!(status, 403);
            assert_eq!(
                serde_json::from_slice::<Value>(&response).unwrap(),
                json!({"error": "route_not_allowed"})
            );
            server.shutdown();

            // A redactor matching a halted task id fails the report closed.
            let (redacted_server, redacted_cert, redacted_audit) = start_product_server_with_scope(
                Arc::clone(&clock),
                Arc::new(StorageProductData::new(open_writer(&clock, &db_path, 81))),
                &[CANARY],
                vec!["project-a".into()],
                true,
            );
            let mut redacted = connect_tls(&redacted_server, redacted_cert.path(), "localhost");
            redacted.enroll();
            let (status, _, response) =
                redacted.send_raw("GET", "/api/v1/emergency-stop", &[], b"");
            assert_eq!(status, 503);
            assert_eq!(
                serde_json::from_slice::<Value>(&response).unwrap(),
                json!({"error": "source_unavailable"})
            );
            assert!(!String::from_utf8_lossy(&response).contains(CANARY));
            redacted_server.shutdown();
            let audit = rusqlite::Connection::open(redacted_audit.path().join("audit.db")).unwrap();
            let blocked: i64 = audit
                .query_row(
                    "SELECT COUNT(*) FROM audit_log
                     WHERE action = 'blocked_action'
                       AND detail_json LIKE '%\"reason\":\"source_unavailable\"%'",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(blocked, 1);

            // A data source without emergency-stop data answers
            // source_unavailable (default trait method).
            struct NoReportSource;
            impl ProductDataSource for NoReportSource {
                fn list_tasks(
                    &self,
                    _project_id: &str,
                ) -> Result<Vec<ProductTask>, ProductDataError> {
                    Err(ProductDataError::Unavailable)
                }
                fn get_task(
                    &self,
                    _project_id: &str,
                    _task_id: &str,
                ) -> Result<ProductTask, ProductDataError> {
                    Err(ProductDataError::Unavailable)
                }
                fn replay_events(
                    &self,
                    _project_id: &str,
                    _task_id: &str,
                    _cursor: Option<&str>,
                ) -> Result<ProductReplay, ProductDataError> {
                    Err(ProductDataError::Unavailable)
                }
            }
            let (unavailable_server, unavailable_cert, _) =
                start_product_server(Arc::clone(&clock), Arc::new(NoReportSource), &[]);
            let mut unavailable =
                connect_tls(&unavailable_server, unavailable_cert.path(), "localhost");
            unavailable.enroll();
            let (status, _, response) =
                unavailable.send_raw("GET", "/api/v1/emergency-stop", &[], b"");
            assert_eq!(status, 503);
            assert_eq!(
                serde_json::from_slice::<Value>(&response).unwrap(),
                json!({"error": "source_unavailable"})
            );
            unavailable_server.shutdown();

            // An over-limit report fails closed to source_unavailable.
            struct OverLimitSource;
            impl ProductDataSource for OverLimitSource {
                fn list_tasks(
                    &self,
                    _project_id: &str,
                ) -> Result<Vec<ProductTask>, ProductDataError> {
                    Err(ProductDataError::Unavailable)
                }
                fn get_task(
                    &self,
                    _project_id: &str,
                    _task_id: &str,
                ) -> Result<ProductTask, ProductDataError> {
                    Err(ProductDataError::Unavailable)
                }
                fn replay_events(
                    &self,
                    _project_id: &str,
                    _task_id: &str,
                    _cursor: Option<&str>,
                ) -> Result<ProductReplay, ProductDataError> {
                    Err(ProductDataError::Unavailable)
                }
                fn emergency_stop_report(
                    &self,
                    _allowed_projects: &[String],
                ) -> Result<ProductEmergencyReport, ProductDataError> {
                    Ok(ProductEmergencyReport {
                        emergency_stop: ProductEmergencyStopState {
                            active: false,
                            version: 0,
                            stop_epoch: 0,
                            last_actor: String::new(),
                            activated_at: None,
                            released_at: None,
                            updated_at: NOW,
                        },
                        halted_tasks: (0..=PRODUCT_EMERGENCY_REPORT_LIMIT)
                            .map(|index| ProductEmergencyHaltedTask {
                                project_id: "project-a".into(),
                                task_id: format!("task-{index:03}"),
                                status: "queued".into(),
                                wait_reason: None,
                                released: false,
                                uncertain_effect: false,
                            })
                            .collect(),
                        halted_triggers: vec![ProductEmergencyTriggerRef {
                            project_id: "project-a".into(),
                            trigger_id: "trigger-a".into(),
                        }],
                        uncertain_effects: Vec::new(),
                        truncated: true,
                    })
                }
            }
            let (over_server, over_cert, _) =
                start_product_server(Arc::clone(&clock), Arc::new(OverLimitSource), &[]);
            let mut over = connect_tls(&over_server, over_cert.path(), "localhost");
            over.enroll();
            let (status, _, response) = over.send_raw("GET", "/api/v1/emergency-stop", &[], b"");
            assert_eq!(status, 503);
            assert_eq!(
                serde_json::from_slice::<Value>(&response).unwrap(),
                json!({"error": "source_unavailable"})
            );
            over_server.shutdown();

            // The in-memory fixture server keeps its unknown-route 404.
            let (fixture_server, fixture_cert, _) = start_tls(Arc::clone(&clock));
            let mut fixture = connect_tls(&fixture_server, fixture_cert.path(), "localhost");
            fixture.enroll();
            let (status, _, response) = fixture.send_raw("GET", "/api/v1/emergency-stop", &[], b"");
            assert_eq!(status, 404);
            assert_eq!(
                serde_json::from_slice::<Value>(&response).unwrap(),
                json!({"error": "not found"})
            );
            fixture_server.shutdown();
        }

        fn route_scope_set_body(
            scope: &str,
            scope_ref: &str,
            route_mode: &str,
            policy: &str,
        ) -> Value {
            json!({
                "action": "set",
                "scope": scope,
                "scope_ref": scope_ref,
                "route_mode": route_mode,
                "policy": policy,
                "local_only": false,
            })
        }

        #[test]
        fn product_api_route_scope_owner_reads_sets_clears_and_refuses_pin_changes() {
            let clock = Arc::new(FixedClock::new(NOW));
            let dir = tempfile::tempdir().unwrap();
            let db_path = dir.path().join("product.sqlite");
            let writer = open_writer(&clock, &db_path, 91);
            drop(writer);
            let (server, cert_dir, audit_dir) =
                start_product_control_server(Arc::clone(&clock), &db_path, &[]);
            let mut owner = connect_tls(&server, cert_dir.path(), "localhost");
            owner.enroll();
            let audit_path = audit_dir.path().join("audit.db");

            // The read needs no CSRF token, and an
            // allowed read adds no audit row.
            let allowed_before_read = allowed_audit_rows(&audit_path);
            let (status, _, response) =
                owner.send_raw("GET", "/api/v1/projects/project-a/route-scope", &[], b"");
            assert_eq!(
                status,
                200,
                "route scope list: {}",
                String::from_utf8_lossy(&response)
            );
            assert_eq!(allowed_audit_rows(&audit_path), allowed_before_read);
            let value: Value = serde_json::from_slice(&response).unwrap();
            assert_keys(&value, &PRODUCT_ROUTE_SCOPE_LIST_RESPONSE_KEYS);
            assert_eq!(value["contract_version"], PRODUCT_API_CONTRACT_VERSION);
            assert_eq!(value["project_id"], "project-a");
            assert_eq!(value["settings"], json!([]));
            assert_eq!(value["truncated"], false);

            let (status, _, response) = owner.send_raw(
                "POST",
                "/api/v1/projects/project-a/route-scope",
                &[],
                route_scope_set_body("project", "project-a", "balanced", "standard")
                    .to_string()
                    .as_bytes(),
            );
            assert_eq!(
                status,
                200,
                "set project scope: {}",
                String::from_utf8_lossy(&response)
            );
            let value: Value = serde_json::from_slice(&response).unwrap();
            assert_keys(&value, &PRODUCT_ROUTE_SCOPE_WRITE_RESPONSE_KEYS);
            assert_eq!(value["contract_version"], PRODUCT_API_CONTRACT_VERSION);
            assert_eq!(value["action"], "set");
            assert_keys(&value["setting"], &PRODUCT_ROUTE_SCOPE_SETTING_KEYS);
            assert_eq!(value["setting"]["scope"], "project");
            assert_eq!(value["setting"]["scope_ref"], "project-a");
            assert_eq!(value["setting"]["route_mode"], "balanced");
            assert_eq!(value["setting"]["policy"], "standard");
            assert_eq!(value["setting"]["local_only"], false);
            assert_eq!(value["setting"]["allowed_providers"], Value::Null);
            assert_eq!(value["setting"]["pinned_provider"], Value::Null);
            assert_eq!(value["setting"]["pinned_model"], Value::Null);
            assert_eq!(value["setting"]["paid_fallback_authorized"], Value::Null);
            assert!(value["setting"]["updated_at"].is_i64());

            let mut agent_body = route_scope_set_body("agent", "agent-1", "economy", "restricted");
            agent_body["local_only"] = json!(true);
            agent_body["allowed_providers"] = json!(["provider-a", "provider-b"]);
            agent_body["paid_fallback_authorized"] = json!(true);
            let (status, _, response) = owner.send_raw(
                "POST",
                "/api/v1/projects/project-a/route-scope",
                &[],
                agent_body.to_string().as_bytes(),
            );
            assert_eq!(
                status,
                200,
                "set agent scope: {}",
                String::from_utf8_lossy(&response)
            );
            let value: Value = serde_json::from_slice(&response).unwrap();
            assert_eq!(value["setting"]["scope"], "agent");
            assert_eq!(value["setting"]["local_only"], true);
            assert_eq!(
                value["setting"]["allowed_providers"],
                json!(["provider-a", "provider-b"])
            );
            assert_eq!(value["setting"]["paid_fallback_authorized"], true);

            let (status, _, response) = owner.send_raw(
                "POST",
                "/api/v1/projects/project-a/route-scope",
                &[],
                route_scope_set_body("task", "task-1", "manual", "custom")
                    .to_string()
                    .as_bytes(),
            );
            assert_eq!(
                status,
                200,
                "set task scope: {}",
                String::from_utf8_lossy(&response)
            );

            // Listing returns the exact ten-key rows in ascending scope order.
            let (status, _, response) =
                owner.send_raw("GET", "/api/v1/projects/project-a/route-scope", &[], b"");
            assert_eq!(status, 200);
            let listed: Value = serde_json::from_slice(&response).unwrap();
            let settings = listed["settings"].as_array().unwrap();
            assert_eq!(settings.len(), 3);
            for setting in settings {
                assert_keys(setting, &PRODUCT_ROUTE_SCOPE_SETTING_KEYS);
            }
            assert_eq!(settings[0]["scope"], "agent");
            assert_eq!(settings[0]["scope_ref"], "agent-1");
            assert_eq!(settings[1]["scope"], "project");
            assert_eq!(settings[2]["scope"], "task");
            assert_eq!(settings[2]["route_mode"], "manual");
            assert_eq!(settings[2]["policy"], "custom");
            assert_eq!(listed["truncated"], false);

            // A session scoped to project-b sees no project-a settings.
            {
                server.shared.sessions.execute_for_test(&format!(
                    "UPDATE device_sessions SET allowed_projects = '{}' WHERE session_id = '{}'",
                    json!(vec!["project-b"]),
                    owner.session_id
                ));
            }
            let (status, _, response) =
                owner.send_raw("GET", "/api/v1/projects/project-b/route-scope", &[], b"");
            assert_eq!(status, 200);
            let other: Value = serde_json::from_slice(&response).unwrap();
            assert_eq!(other["project_id"], "project-b");
            assert_eq!(other["settings"], json!([]));
            let (status, _, response) =
                owner.send_raw("GET", "/api/v1/projects/project-a/route-scope", &[], b"");
            assert_eq!(status, 403);
            assert_eq!(
                serde_json::from_slice::<Value>(&response).unwrap(),
                json!({"error": "project not allowed"})
            );
            let (status, _, response) = owner.send_raw(
                "POST",
                "/api/v1/projects/project-a/route-scope",
                &[],
                route_scope_set_body("task", "task-2", "automatic", "standard")
                    .to_string()
                    .as_bytes(),
            );
            assert_eq!(status, 403);
            assert_eq!(
                serde_json::from_slice::<Value>(&response).unwrap(),
                json!({"error": "project not allowed"})
            );
            {
                server.shared.sessions.execute_for_test(&format!(
                    "UPDATE device_sessions SET allowed_projects = '{}' WHERE session_id = '{}'",
                    json!(vec!["project-a", "project-b"]),
                    owner.session_id
                ));
            }

            // A pin change is refused with no row change; an invalid body is
            // refused with no row change.
            let (status, _, before_pin) =
                owner.send_raw("GET", "/api/v1/projects/project-a/route-scope", &[], b"");
            assert_eq!(status, 200);
            let before_pin: Value = serde_json::from_slice(&before_pin).unwrap();
            let mut pinned_body = route_scope_set_body("task", "task-1", "pinned", "custom");
            pinned_body["pinned_provider"] = json!("provider-a");
            pinned_body["pinned_model"] = json!("model-x");
            let (status, _, response) = owner.send_raw(
                "POST",
                "/api/v1/projects/project-a/route-scope",
                &[],
                pinned_body.to_string().as_bytes(),
            );
            assert_eq!(status, 409);
            assert_eq!(
                serde_json::from_slice::<Value>(&response).unwrap(),
                json!({"error": "pin_approval_required"})
            );
            let mut invalid_body = route_scope_set_body("task", "task-1", "manual", "custom");
            invalid_body.as_object_mut().unwrap().remove("policy");
            let (status, _, response) = owner.send_raw(
                "POST",
                "/api/v1/projects/project-a/route-scope",
                &[],
                invalid_body.to_string().as_bytes(),
            );
            assert_eq!(status, 400);
            assert_eq!(
                serde_json::from_slice::<Value>(&response).unwrap(),
                json!({"error": "invalid_body"})
            );
            let (status, _, after_denials) =
                owner.send_raw("GET", "/api/v1/projects/project-a/route-scope", &[], b"");
            assert_eq!(status, 200);
            assert_eq!(
                serde_json::from_slice::<Value>(&after_denials).unwrap(),
                before_pin
            );

            // Clear removes the non-pinned row and is idempotent when absent.
            let clear_body = json!({"action": "clear", "scope": "agent", "scope_ref": "agent-1"});
            let (status, _, response) = owner.send_raw(
                "POST",
                "/api/v1/projects/project-a/route-scope",
                &[],
                clear_body.to_string().as_bytes(),
            );
            assert_eq!(
                status,
                200,
                "clear agent scope: {}",
                String::from_utf8_lossy(&response)
            );
            let value: Value = serde_json::from_slice(&response).unwrap();
            assert_keys(&value, &PRODUCT_ROUTE_SCOPE_WRITE_RESPONSE_KEYS);
            assert_eq!(value["action"], "clear");
            assert_keys(&value["setting"], &PRODUCT_ROUTE_SCOPE_SETTING_KEYS);
            assert_eq!(value["setting"]["scope"], "agent");
            assert_eq!(value["setting"]["scope_ref"], "agent-1");
            let (status, _, response) = owner.send_raw(
                "POST",
                "/api/v1/projects/project-a/route-scope",
                &[],
                clear_body.to_string().as_bytes(),
            );
            assert_eq!(status, 200);
            let value: Value = serde_json::from_slice(&response).unwrap();
            assert_eq!(value["action"], "clear");
            assert_eq!(value["setting"], Value::Null);
            let (status, _, response) =
                owner.send_raw("GET", "/api/v1/projects/project-a/route-scope", &[], b"");
            assert_eq!(status, 200);
            let value: Value = serde_json::from_slice(&response).unwrap();
            assert_eq!(value["settings"].as_array().unwrap().len(), 2);
            server.shutdown();

            let audit = rusqlite::Connection::open(&audit_path).expect("open audit db");
            let allowed_set: i64 = audit
                .query_row(
                    "SELECT COUNT(*) FROM audit_log WHERE action = 'remote_session'
                     AND outcome = 'allowed' AND detail_json LIKE '%route_scope_set%'",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(allowed_set, 3);
            let allowed_clear: i64 = audit
                .query_row(
                    "SELECT COUNT(*) FROM audit_log WHERE action = 'remote_session'
                     AND outcome = 'allowed' AND detail_json LIKE '%route_scope_clear%'",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(allowed_clear, 2);
            let detail: String = audit
                .query_row(
                    "SELECT detail_json FROM audit_log WHERE action = 'remote_session'
                     AND outcome = 'allowed' AND detail_json LIKE '%route_scope_set%'
                     ORDER BY seq ASC LIMIT 1",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            let detail: Value = serde_json::from_str(&detail).unwrap();
            assert_keys(&detail, &["action", "scope", "scope_ref"]);
            let leaked: i64 = audit
                .query_row(
                    "SELECT COUNT(*) FROM audit_log WHERE outcome = 'allowed'
                     AND detail_json LIKE '%provider-a%'",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(leaked, 0, "allowed audit rows stay metadata-only");
            let pin_denied: i64 = audit
                .query_row(
                    "SELECT COUNT(*) FROM audit_log WHERE action = 'blocked_action'
                     AND detail_json LIKE '%\"reason\":\"pin_approval_required\"%'",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(pin_denied, 1);
            let project_denied: i64 = audit
                .query_row(
                    "SELECT COUNT(*) FROM audit_log WHERE action = 'blocked_action'
                     AND detail_json LIKE '%project_not_allowed%'",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(project_denied, 2);
            let invalid_body: i64 = audit
                .query_row(
                    "SELECT COUNT(*) FROM audit_log WHERE action = 'blocked_action'
                     AND detail_json LIKE '%\"reason\":\"invalid_body\"%'",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(invalid_body, 1);
        }

        fn pinned_scope_draft() -> RouteScopeSettingDraft {
            RouteScopeSettingDraft {
                project_id: "project-a".into(),
                scope: RouteScopeKind::Task,
                scope_ref: "task-pinned".into(),
                route_mode: RouteMode::Pinned,
                policy: ProjectPolicy::Restricted,
                local_only: true,
                allowed_providers: Some(vec!["provider-a".into()]),
                pinned_provider: Some("provider-a".into()),
                pinned_model: Some("model-x".into()),
                paid_fallback_authorized: Some(true),
                pin_change_approved: true,
            }
        }

        #[test]
        fn product_api_route_scope_refusals_pin_guards_read_only_and_redaction() {
            let clock = Arc::new(FixedClock::new(NOW));
            let dir = tempfile::tempdir().unwrap();
            let db_path = dir.path().join("product.sqlite");
            let mut writer = open_writer(&clock, &db_path, 93);
            writer
                .set_route_scope_setting(&pinned_scope_draft(), clock.as_ref())
                .unwrap();
            let (server, cert_dir, _audit_dir) =
                start_product_control_server(Arc::clone(&clock), &db_path, &[]);
            let mut owner = connect_tls(&server, cert_dir.path(), "localhost");
            owner.enroll();

            let (status, _, response) =
                owner.send_raw("GET", "/api/v1/projects/project-a/route-scope", &[], b"");
            assert_eq!(status, 200);
            let value: Value = serde_json::from_slice(&response).unwrap();
            let settings = value["settings"].as_array().unwrap();
            assert_eq!(settings.len(), 1);
            assert_keys(&settings[0], &PRODUCT_ROUTE_SCOPE_SETTING_KEYS);
            assert_eq!(settings[0]["scope"], "task");
            assert_eq!(settings[0]["scope_ref"], "task-pinned");
            assert_eq!(settings[0]["route_mode"], "pinned");
            assert_eq!(settings[0]["policy"], "restricted");
            assert_eq!(settings[0]["local_only"], true);
            assert_eq!(settings[0]["allowed_providers"], json!(["provider-a"]));
            assert_eq!(settings[0]["pinned_provider"], "provider-a");
            assert_eq!(settings[0]["pinned_model"], "model-x");
            assert_eq!(settings[0]["paid_fallback_authorized"], true);

            // Keeping the stored pin pair allows a non-pin update.
            let mut keep_pin = route_scope_set_body("task", "task-pinned", "pinned", "standard");
            keep_pin["pinned_provider"] = json!("provider-a");
            keep_pin["pinned_model"] = json!("model-x");
            let (status, _, response) = owner.send_raw(
                "POST",
                "/api/v1/projects/project-a/route-scope",
                &[],
                keep_pin.to_string().as_bytes(),
            );
            assert_eq!(
                status,
                200,
                "keep-pin update: {}",
                String::from_utf8_lossy(&response)
            );
            let value: Value = serde_json::from_slice(&response).unwrap();
            assert_eq!(value["setting"]["policy"], "standard");
            assert_eq!(value["setting"]["pinned_provider"], "provider-a");
            assert_eq!(value["setting"]["pinned_model"], "model-x");

            // Changing, clearing or omitting the pin pair is refused.
            let mut changed_pin = route_scope_set_body("task", "task-pinned", "pinned", "standard");
            changed_pin["pinned_provider"] = json!("provider-a");
            changed_pin["pinned_model"] = json!("model-y");
            for body in [
                changed_pin,
                route_scope_set_body("task", "task-pinned", "automatic", "standard"),
                json!({"action": "clear", "scope": "task", "scope_ref": "task-pinned"}),
            ] {
                let (status, _, response) = owner.send_raw(
                    "POST",
                    "/api/v1/projects/project-a/route-scope",
                    &[],
                    body.to_string().as_bytes(),
                );
                assert_eq!(status, 409);
                assert_eq!(
                    serde_json::from_slice::<Value>(&response).unwrap(),
                    json!({"error": "pin_approval_required"})
                );
            }

            // Invalid bodies are refused with no row change.
            let mut too_many_providers = route_scope_set_body("task", "t", "automatic", "standard");
            too_many_providers["allowed_providers"] = json!(
                (0..=PRODUCT_ROUTE_SCOPE_PROVIDER_LIMIT)
                    .map(|i| format!("provider-{i}"))
                    .collect::<Vec<_>>()
            );
            let mut duplicate_providers =
                route_scope_set_body("task", "t", "automatic", "standard");
            duplicate_providers["allowed_providers"] = json!(["provider-a", "provider-a"]);
            let mut long_provider = route_scope_set_body("task", "t", "automatic", "standard");
            long_provider["allowed_providers"] =
                json!(["p".repeat(PRODUCT_ROUTE_SCOPE_PROVIDER_TOKEN_CHARS + 1)]);
            let mut long_pin_provider = route_scope_set_body("task", "t", "automatic", "standard");
            long_pin_provider["pinned_provider"] = json!("p".repeat(65));
            let mut long_pin_model = route_scope_set_body("task", "t", "automatic", "standard");
            long_pin_model["pinned_model"] = json!("m".repeat(PRODUCT_ROUTE_SCOPE_REF_CHARS + 1));
            let mut extra_key = route_scope_set_body("task", "t", "automatic", "standard");
            extra_key["note"] = json!("nope");
            let mut clear_extra = json!({"action": "clear", "scope": "task", "scope_ref": "t"});
            clear_extra["route_mode"] = json!("automatic");
            let mut local_only_string = route_scope_set_body("task", "t", "automatic", "standard");
            local_only_string["local_only"] = json!("false");
            let mut providers_string = route_scope_set_body("task", "t", "automatic", "standard");
            providers_string["allowed_providers"] = json!("provider-a");
            let mut paid_string = route_scope_set_body("task", "t", "automatic", "standard");
            paid_string["paid_fallback_authorized"] = json!("yes");
            let mut missing_action = route_scope_set_body("task", "t", "automatic", "standard");
            missing_action.as_object_mut().unwrap().remove("action");
            let mut unknown_action = route_scope_set_body("task", "t", "automatic", "standard");
            unknown_action["action"] = json!("remove");
            let mut global_scope = route_scope_set_body("global", "", "automatic", "standard");
            global_scope["action"] = json!("clear");
            global_scope.as_object_mut().unwrap().remove("route_mode");
            global_scope.as_object_mut().unwrap().remove("policy");
            global_scope.as_object_mut().unwrap().remove("local_only");
            let mut request_scope =
                route_scope_set_body("request", "task-pinned", "automatic", "standard");
            request_scope["scope_ref"] = json!("task-pinned");
            let wrong_project_ref =
                route_scope_set_body("project", "project-b", "automatic", "standard");
            let bad_token_ref = route_scope_set_body("task", "bad/ref", "automatic", "standard");
            let long_ref = route_scope_set_body(
                "task",
                &"r".repeat(PRODUCT_ROUTE_SCOPE_REF_CHARS + 1),
                "automatic",
                "standard",
            );
            let unknown_mode = route_scope_set_body("task", "t", "turbo", "standard");
            let unknown_policy = route_scope_set_body("task", "t", "automatic", "open");
            let missing_policy = {
                let mut body = route_scope_set_body("task", "t", "automatic", "standard");
                body.as_object_mut().unwrap().remove("policy");
                body
            };
            for body in [
                too_many_providers,
                duplicate_providers,
                long_provider,
                long_pin_provider,
                long_pin_model,
                extra_key,
                clear_extra,
                local_only_string,
                providers_string,
                paid_string,
                missing_action,
                unknown_action,
                global_scope,
                request_scope,
                wrong_project_ref,
                bad_token_ref,
                long_ref,
                unknown_mode,
                unknown_policy,
                missing_policy,
            ] {
                let (status, _, response) = owner.send_raw(
                    "POST",
                    "/api/v1/projects/project-a/route-scope",
                    &[],
                    body.to_string().as_bytes(),
                );
                assert_eq!(status, 400, "body {body}: {response:?}");
                assert_eq!(
                    serde_json::from_slice::<Value>(&response).unwrap(),
                    json!({"error": "invalid_body"})
                );
            }
            let (status, _, response) = owner.send_raw(
                "POST",
                "/api/v1/projects/project-a/route-scope?x=1",
                &[],
                route_scope_set_body("task", "t", "automatic", "standard")
                    .to_string()
                    .as_bytes(),
            );
            assert_eq!(status, 400);
            assert_eq!(
                serde_json::from_slice::<Value>(&response).unwrap(),
                json!({"error": "invalid_body"})
            );
            let (status, _, response) = owner.send_raw(
                "GET",
                "/api/v1/projects/project-a/route-scope?x=1",
                &[],
                b"",
            );
            assert_eq!(status, 400);
            assert_eq!(
                serde_json::from_slice::<Value>(&response).unwrap(),
                json!({"error": "invalid_query"})
            );
            // Role and session guards.
            {
                server.shared.sessions.execute_for_test(&format!(
                    "UPDATE device_sessions SET role = 'member' WHERE session_id = '{}'",
                    owner.session_id
                ));
            }
            let (status, _, response) =
                owner.send_raw("GET", "/api/v1/projects/project-a/route-scope", &[], b"");
            assert_eq!(status, 403);
            assert_eq!(
                serde_json::from_slice::<Value>(&response).unwrap(),
                json!({"error": "owner_required"})
            );
            let (status, _, response) = owner.send_raw(
                "POST",
                "/api/v1/projects/project-a/route-scope",
                &[],
                route_scope_set_body("task", "t", "automatic", "standard")
                    .to_string()
                    .as_bytes(),
            );
            assert_eq!(status, 403);
            assert_eq!(
                serde_json::from_slice::<Value>(&response).unwrap(),
                json!({"error": "owner_required"})
            );
            {
                server.shared.sessions.execute_for_test(&format!(
                    "UPDATE device_sessions SET role = 'owner' WHERE session_id = '{}'",
                    owner.session_id
                ));
            }
            let mut anonymous = connect_tls(&server, cert_dir.path(), "localhost");
            let (status, _, _) =
                anonymous.send_raw("GET", "/api/v1/projects/project-a/route-scope", &[], b"");
            assert_eq!(status, 401);
            // The stored row is unchanged after every refusal.
            let (status, _, response) =
                owner.send_raw("GET", "/api/v1/projects/project-a/route-scope", &[], b"");
            assert_eq!(status, 200);
            let value: Value = serde_json::from_slice(&response).unwrap();
            let settings = value["settings"].as_array().unwrap();
            assert_eq!(settings.len(), 1);
            assert_eq!(settings[0]["policy"], "standard");
            assert_eq!(settings[0]["pinned_model"], "model-x");
            server.shutdown();

            // A read-only instantiation serves the listing and refuses the write.
            let readonly_db = open_writer(&clock, &db_path, 95);
            let (readonly_server, readonly_cert, _) = start_product_server_with_scope(
                Arc::clone(&clock),
                Arc::new(StorageProductData::new(readonly_db)),
                &[],
                vec!["project-a".into()],
                true,
            );
            let mut readonly = connect_tls(&readonly_server, readonly_cert.path(), "localhost");
            readonly.enroll();
            let (status, _, response) =
                readonly.send_raw("GET", "/api/v1/projects/project-a/route-scope", &[], b"");
            assert_eq!(status, 200);
            let value: Value = serde_json::from_slice(&response).unwrap();
            assert_eq!(value["settings"].as_array().unwrap().len(), 1);
            let (status, _, response) = readonly.send_raw(
                "POST",
                "/api/v1/projects/project-a/route-scope",
                &[],
                route_scope_set_body("task", "t", "automatic", "standard")
                    .to_string()
                    .as_bytes(),
            );
            assert_eq!(status, 403);
            assert_eq!(
                serde_json::from_slice::<Value>(&response).unwrap(),
                json!({"error": "route_not_allowed"})
            );
            readonly_server.shutdown();

            // A redactor matching a stored scope token fails the read closed.
            const CANARY: &str = "CANARY_ROUTE_SCOPE_WP13_77C9";
            let canary_path = dir.path().join("canary.sqlite");
            let mut canary_writer = open_writer(&clock, &canary_path, 97);
            canary_writer
                .set_route_scope_setting(
                    &RouteScopeSettingDraft {
                        scope_ref: CANARY.into(),
                        ..pinned_scope_draft()
                    },
                    clock.as_ref(),
                )
                .unwrap();
            let (canary_server, canary_cert, canary_audit) =
                start_product_control_server(Arc::clone(&clock), &canary_path, &[CANARY]);
            let mut canary_client = connect_tls(&canary_server, canary_cert.path(), "localhost");
            canary_client.enroll();
            let (status, _, response) =
                canary_client.send_raw("GET", "/api/v1/projects/project-a/route-scope", &[], b"");
            assert_eq!(status, 503);
            assert_eq!(
                serde_json::from_slice::<Value>(&response).unwrap(),
                json!({"error": "source_unavailable"})
            );
            assert!(!String::from_utf8_lossy(&response).contains(CANARY));
            let (status, _, _) = canary_client.send_raw(
                "POST",
                "/api/v1/projects/project-a/route-scope",
                &[],
                route_scope_set_body("task", "task-canary-new", "automatic", "standard")
                    .to_string()
                    .as_bytes(),
            );
            assert_eq!(status, 200);
            canary_server.shutdown();
            let audit = rusqlite::Connection::open(canary_audit.path().join("audit.db")).unwrap();
            let blocked: i64 = audit
                .query_row(
                    "SELECT COUNT(*) FROM audit_log WHERE action = 'blocked_action'
                     AND detail_json LIKE '%\"reason\":\"source_unavailable\"%'",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(blocked, 1);

            // A data source without route-scope data answers source_unavailable.
            struct NoRouteScopeSource;
            impl ProductDataSource for NoRouteScopeSource {
                fn list_tasks(
                    &self,
                    _project_id: &str,
                ) -> Result<Vec<ProductTask>, ProductDataError> {
                    Err(ProductDataError::Unavailable)
                }
                fn get_task(
                    &self,
                    _project_id: &str,
                    _task_id: &str,
                ) -> Result<ProductTask, ProductDataError> {
                    Err(ProductDataError::Unavailable)
                }
                fn replay_events(
                    &self,
                    _project_id: &str,
                    _task_id: &str,
                    _cursor: Option<&str>,
                ) -> Result<ProductReplay, ProductDataError> {
                    Err(ProductDataError::Unavailable)
                }
            }
            let (unavailable_server, unavailable_cert, _) = start_product_server_with_scope(
                Arc::clone(&clock),
                Arc::new(NoRouteScopeSource),
                &[],
                vec!["project-a".into()],
                false,
            );
            let mut unavailable =
                connect_tls(&unavailable_server, unavailable_cert.path(), "localhost");
            unavailable.enroll();
            let (status, _, response) =
                unavailable.send_raw("GET", "/api/v1/projects/project-a/route-scope", &[], b"");
            assert_eq!(status, 503);
            assert_eq!(
                serde_json::from_slice::<Value>(&response).unwrap(),
                json!({"error": "source_unavailable"})
            );
            let (status, _, response) = unavailable.send_raw(
                "POST",
                "/api/v1/projects/project-a/route-scope",
                &[],
                route_scope_set_body("task", "t", "automatic", "standard")
                    .to_string()
                    .as_bytes(),
            );
            assert_eq!(status, 503);
            assert_eq!(
                serde_json::from_slice::<Value>(&response).unwrap(),
                json!({"error": "source_unavailable"})
            );
            unavailable_server.shutdown();

            // The in-memory fixture server keeps its unknown-route 404.
            let (fixture_server, fixture_cert, _) = start_tls(Arc::clone(&clock));
            let mut fixture = connect_tls(&fixture_server, fixture_cert.path(), "localhost");
            fixture.enroll();
            let (status, _, response) =
                fixture.send_raw("GET", "/api/v1/projects/project-a/route-scope", &[], b"");
            assert_eq!(status, 404);
            assert_eq!(
                serde_json::from_slice::<Value>(&response).unwrap(),
                json!({"error": "not found"})
            );
            fixture_server.shutdown();
        }

        #[test]
        fn product_api_route_scope_constants_match_storage_and_core() {
            assert_eq!(
                PRODUCT_ROUTE_SCOPE_LIST_LIMIT,
                impkeeper_storage::MAX_ROUTE_LIST
            );
            assert_eq!(
                PRODUCT_ROUTE_SCOPE_PROVIDER_LIMIT,
                impkeeper_storage::MAX_ROUTE_PROVIDER_LIST
            );
            assert_eq!(
                PRODUCT_ROUTE_SCOPE_PROVIDER_TOKEN_CHARS,
                impkeeper_storage::MAX_ROUTE_PROVIDER_TOKEN_CHARS
            );
            assert_eq!(
                PRODUCT_ROUTE_SCOPE_PIN_PROVIDER_CHARS,
                impkeeper_storage::MAX_ROUTE_PROVIDER_TOKEN_CHARS
            );
            assert_eq!(
                PRODUCT_ROUTE_SCOPE_PIN_MODEL_CHARS,
                impkeeper_storage::MAX_ROUTE_PIN_TOKEN_CHARS
            );
            assert_eq!(
                PRODUCT_ROUTE_SCOPE_REF_CHARS,
                impkeeper_storage::MAX_ROUTE_SCOPE_REF_CHARS
            );
            assert_eq!(
                crate::remote::PRODUCT_ROUTE_MODES,
                [
                    RouteMode::Automatic,
                    RouteMode::Quality,
                    RouteMode::Balanced,
                    RouteMode::Economy,
                    RouteMode::SubscriptionFirst,
                    RouteMode::LocalFirst,
                    RouteMode::Manual,
                    RouteMode::Pinned,
                ]
                .map(RouteMode::as_str)
            );
            assert_eq!(
                crate::remote::PRODUCT_ROUTE_POLICIES,
                [
                    ProjectPolicy::LocalOnly,
                    ProjectPolicy::ApprovedProviders,
                    ProjectPolicy::Standard,
                    ProjectPolicy::Restricted,
                    ProjectPolicy::Custom,
                ]
                .map(ProjectPolicy::as_str)
            );
            assert_eq!(
                crate::remote::PRODUCT_ROUTE_SCOPES,
                [
                    RouteScopeKind::Project,
                    RouteScopeKind::Agent,
                    RouteScopeKind::Task,
                ]
                .map(RouteScopeKind::as_str)
            );
        }

        #[test]
        fn product_api_route_scope_write_response_redaction_and_shape_drift_fail_closed() {
            const CANARY: &str = "CANARY_ROUTE_SCOPE_PROVIDER_88D1";
            let clock = Arc::new(FixedClock::new(NOW));
            let dir = tempfile::tempdir().unwrap();
            let db_path = dir.path().join("redact-write.sqlite");
            let writer = open_writer(&clock, &db_path, 99);
            drop(writer);
            let (server, cert_dir, audit_dir) =
                start_product_control_server(Arc::clone(&clock), &db_path, &[CANARY]);
            let mut owner = connect_tls(&server, cert_dir.path(), "localhost");
            owner.enroll();
            let mut body = route_scope_set_body("agent", "agent-1", "automatic", "standard");
            body["allowed_providers"] = json!([CANARY]);
            let (status, _, response) = owner.send_raw(
                "POST",
                "/api/v1/projects/project-a/route-scope",
                &[],
                body.to_string().as_bytes(),
            );
            assert_eq!(status, 503);
            assert_eq!(
                serde_json::from_slice::<Value>(&response).unwrap(),
                json!({"error": "source_unavailable"})
            );
            assert!(!String::from_utf8_lossy(&response).contains(CANARY));
            server.shutdown();
            let audit = rusqlite::Connection::open(audit_dir.path().join("audit.db")).unwrap();
            let allowed_sets: i64 = audit
                .query_row(
                    "SELECT COUNT(*) FROM audit_log WHERE action = 'remote_session'
                     AND outcome = 'allowed' AND detail_json LIKE '%route_scope_set%'",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(
                allowed_sets, 0,
                "no allowed audit row when the response fails closed"
            );
            let blocked: i64 = audit
                .query_row(
                    "SELECT COUNT(*) FROM audit_log WHERE action = 'blocked_action'
                     AND detail_json LIKE '%\"reason\":\"source_unavailable\"%'",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(blocked, 1);
            let db = rusqlite::Connection::open(&db_path).unwrap();
            let committed: i64 = db
                .query_row(
                    "SELECT COUNT(*) FROM route_scope_settings
                     WHERE project_id = 'project-a' AND scope = 'agent'",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(
                committed, 1,
                "the row commits before the response fails closed"
            );

            // A source returning a drifted setting shape fails closed.
            struct DriftSource;
            impl ProductDataSource for DriftSource {
                fn list_tasks(
                    &self,
                    _project_id: &str,
                ) -> Result<Vec<ProductTask>, ProductDataError> {
                    Err(ProductDataError::Unavailable)
                }
                fn get_task(
                    &self,
                    _project_id: &str,
                    _task_id: &str,
                ) -> Result<ProductTask, ProductDataError> {
                    Err(ProductDataError::Unavailable)
                }
                fn replay_events(
                    &self,
                    _project_id: &str,
                    _task_id: &str,
                    _cursor: Option<&str>,
                ) -> Result<ProductReplay, ProductDataError> {
                    Err(ProductDataError::Unavailable)
                }
                fn emergency_stop_report(
                    &self,
                    _allowed_projects: &[String],
                ) -> Result<ProductEmergencyReport, ProductDataError> {
                    Err(ProductDataError::Unavailable)
                }
                fn route_scope_settings(
                    &self,
                    _project_id: &str,
                ) -> Result<ProductRouteScopeList, ProductDataError> {
                    Ok(ProductRouteScopeList {
                        settings: vec![ProductRouteScopeSetting {
                            scope: "task".into(),
                            scope_ref: "task-1".into(),
                            route_mode: "turbo".into(),
                            policy: "standard".into(),
                            local_only: false,
                            allowed_providers: None,
                            pinned_provider: None,
                            pinned_model: None,
                            paid_fallback_authorized: None,
                            updated_at: NOW,
                        }],
                        truncated: false,
                    })
                }
            }
            let (drift_server, drift_cert, _) = start_product_server_with_scope(
                Arc::clone(&clock),
                Arc::new(DriftSource),
                &[],
                vec!["project-a".into()],
                false,
            );
            let mut drift = connect_tls(&drift_server, drift_cert.path(), "localhost");
            drift.enroll();
            let (status, _, response) =
                drift.send_raw("GET", "/api/v1/projects/project-a/route-scope", &[], b"");
            assert_eq!(status, 503);
            assert_eq!(
                serde_json::from_slice::<Value>(&response).unwrap(),
                json!({"error": "source_unavailable"})
            );
            drift_server.shutdown();
        }

        fn allowed_audit_rows(path: &std::path::Path) -> i64 {
            let conn = rusqlite::Connection::open_with_flags(
                path,
                rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
            )
            .expect("open audit db");
            conn.query_row(
                "SELECT COUNT(*) FROM audit_log WHERE outcome = 'allowed'",
                [],
                |row| row.get(0),
            )
            .expect("count allowed audit rows")
        }

        #[test]
        fn product_emergency_report_limit_matches_the_storage_bound() {
            assert_eq!(
                PRODUCT_EMERGENCY_REPORT_LIMIT,
                impkeeper_storage::emergency_stop::MAX_EMERGENCY_REPORT_ROWS
            );
        }

        #[test]
        fn product_quota_usage_limit_matches_the_storage_bound() {
            assert_eq!(PRODUCT_QUOTA_USAGE_LIMIT, impkeeper_storage::MAX_QUOTA_LIST);
        }

        struct DefaultQuotaSource;

        impl ProductDataSource for DefaultQuotaSource {
            fn list_tasks(&self, _project_id: &str) -> Result<Vec<ProductTask>, ProductDataError> {
                Err(ProductDataError::Unavailable)
            }

            fn get_task(
                &self,
                _project_id: &str,
                _task_id: &str,
            ) -> Result<ProductTask, ProductDataError> {
                Err(ProductDataError::Unavailable)
            }

            fn replay_events(
                &self,
                _project_id: &str,
                _task_id: &str,
                _cursor: Option<&str>,
            ) -> Result<ProductReplay, ProductDataError> {
                Err(ProductDataError::Unavailable)
            }
        }

        struct ScriptedQuotaSource {
            list: ProductQuotaUsageList,
        }

        impl ProductDataSource for ScriptedQuotaSource {
            fn list_tasks(&self, _project_id: &str) -> Result<Vec<ProductTask>, ProductDataError> {
                Err(ProductDataError::Unavailable)
            }

            fn get_task(
                &self,
                _project_id: &str,
                _task_id: &str,
            ) -> Result<ProductTask, ProductDataError> {
                Err(ProductDataError::Unavailable)
            }

            fn replay_events(
                &self,
                _project_id: &str,
                _task_id: &str,
                _cursor: Option<&str>,
            ) -> Result<ProductReplay, ProductDataError> {
                Err(ProductDataError::Unavailable)
            }

            fn quota_usage(
                &self,
                _project_id: &str,
            ) -> Result<ProductQuotaUsageList, ProductDataError> {
                Ok(self.list.clone())
            }
        }

        fn valid_quota_snapshot() -> ProductQuotaSnapshot {
            ProductQuotaSnapshot {
                scope: "account".into(),
                scope_ref: "openai:acct-1".into(),
                window: "session".into(),
                window_label: Some("5h".into()),
                label: "reported".into(),
                limit_value: Some(10_000),
                used_value: Some(300),
                reset_at: Some(NOW + 3600),
                recorded_at: NOW,
            }
        }

        #[test]
        fn product_api_tool_result_reads_only_confirmed_report_receipts() {
            let clock = Arc::new(FixedClock::new(NOW));
            let dir = tempfile::tempdir().unwrap();
            let db_path = dir.path().join("tool-result.sqlite");
            let mut writer = open_writer(&clock, &db_path, 169);
            seed_task(
                &mut writer,
                &clock,
                "project-a",
                "task-a",
                json!({"ok": true}),
            );
            // Another task of the same project: only the lookup's own scope keeps
            // `task-a` results out of it and out of `project-b`.
            seed_task(
                &mut writer,
                &clock,
                "project-a",
                "task-a2",
                json!({"ok": true}),
            );
            seed_task(
                &mut writer,
                &clock,
                "project-b",
                "task-b",
                json!({"ok": true}),
            );
            // The writer does not know the server's canary, so it stores it.
            let storing = Redactor::new(["unrelated-secret"]).unwrap();
            let citation =
                |test: &str| json!({"report": {"test": test, "file": "src/lib.rs", "line": 7}});
            for (key, receipt) in [
                ("ok", Some(citation("tests::parses"))),
                ("canary", Some(citation(CANARY))),
                ("other", Some(json!({"ok": true}))),
                (
                    "extra",
                    Some(json!({"report": {"test": "t", "file": "f", "line": 1}, "note": "n"})),
                ),
                (
                    "invalid",
                    Some(json!({"report": {"test": "t", "file": "../f", "line": 1}})),
                ),
                ("at-bound", Some(citation("tests::parses"))),
                ("oversized", Some(citation("tests::parses"))),
                ("pending", None),
            ] {
                let effect = NewEffect {
                    project_id: "project-a",
                    task_id: "task-a",
                    idem_key: key,
                    effect_id: key,
                    payload: &json!({}),
                };
                writer
                    .prepare_effect(&effect, clock.as_ref(), &storing)
                    .unwrap();
                writer
                    .mark_dispatched(key, clock.as_ref(), &storing)
                    .unwrap();
                if let Some(receipt) = receipt {
                    writer
                        .confirm_effect(key, &receipt, clock.as_ref(), &storing)
                        .unwrap();
                }
            }
            // A valid citation padded with JSON whitespace, so that only the byte
            // bound separates the two receipts.
            let pad = |key: &str, len: usize| {
                let json = citation("tests::parses").to_string();
                let padded = format!("{json}{}", " ".repeat(len - json.len()));
                let changed = rusqlite::Connection::open(&db_path)
                    .unwrap()
                    .execute(
                        "UPDATE journal SET receipt_json = ?1 WHERE idem_key = ?2",
                        [padded.as_str(), key],
                    )
                    .unwrap();
                assert_eq!(changed, 1);
            };
            pad("at-bound", PRODUCT_RESULT_MAX_BYTES);
            pad("oversized", PRODUCT_RESULT_MAX_BYTES + 1);
            // Sequence numbers in the order the events were stored.
            let sequences = |event_type: &str| -> Vec<i64> {
                let conn = rusqlite::Connection::open(&db_path).unwrap();
                let mut stmt = conn
                    .prepare("SELECT seq FROM events WHERE type = ?1 ORDER BY seq")
                    .unwrap();
                let rows = stmt.query_map([event_type], |row| row.get(0)).unwrap();
                rows.map(Result::unwrap).collect()
            };
            let confirmed = sequences("effect_confirmed");
            let prepared = sequences("effect_prepared");
            assert_eq!(confirmed.len(), 7);
            assert_eq!(
                writer
                    .confirmed_receipt_json("project-a", "task-a", confirmed[0], 8)
                    .unwrap(),
                Some(None),
                "a receipt over the bound is withheld whole"
            );

            let route = |project: &str, task: &str, seq: &str| {
                format!("/api/v1/projects/{project}/tasks/{task}/results/{seq}")
            };
            let (server, cert_dir, audit_dir) = start_product_server_with_scope(
                Arc::clone(&clock),
                Arc::new(StorageProductData::new(open_writer(&clock, &db_path, 170))),
                &[CANARY],
                vec!["project-a".into(), "project-b".into()],
                true,
            );
            let audit_path = audit_dir.path().join("audit.db");
            let mut owner = connect_tls(&server, cert_dir.path(), "localhost");
            owner.enroll();
            let allowed_before = allowed_audit_rows(&audit_path);
            let ok = route("project-a", "task-a", &confirmed[0].to_string());
            let (status, _, response) = owner.send_raw("GET", &ok, &[], b"");
            assert_eq!(status, 200, "{}", String::from_utf8_lossy(&response));
            assert_eq!(
                serde_json::from_slice::<Value>(&response).unwrap(),
                json!({
                    "contract_version": PRODUCT_API_CONTRACT_VERSION,
                    "project_id": "project-a",
                    "task_id": "task-a",
                    "seq": confirmed[0],
                    "report": {"test": "tests::parses", "file": "src/lib.rs", "line": 7},
                })
            );
            assert_eq!(allowed_audit_rows(&audit_path), allowed_before);

            let at_bound = route("project-a", "task-a", &confirmed[5].to_string());
            let (status, _, response) = owner.send_raw("GET", &at_bound, &[], b"");
            assert_eq!(status, 200, "{}", String::from_utf8_lossy(&response));

            let seq = |value: i64| value.to_string();
            for (path, expected_status, expected_error) in [
                (
                    route("project-a", "task-a", &seq(confirmed[1])),
                    503,
                    "source_unavailable",
                ),
                (
                    route("project-a", "task-a", &seq(confirmed[2])),
                    409,
                    "result_unsupported",
                ),
                (
                    route("project-a", "task-a", &seq(confirmed[3])),
                    409,
                    "result_unsupported",
                ),
                (
                    route("project-a", "task-a", &seq(confirmed[4])),
                    409,
                    "result_unsupported",
                ),
                (
                    route("project-a", "task-a", &seq(confirmed[6])),
                    409,
                    "result_unsupported",
                ),
                // Another event type of a confirmed effect, and an unconfirmed effect.
                (
                    route("project-a", "task-a", &seq(prepared[0])),
                    404,
                    "not_found",
                ),
                (
                    route("project-a", "task-a", &seq(prepared[7])),
                    404,
                    "not_found",
                ),
                (route("project-a", "task-a", "999999"), 404, "not_found"),
                (route("project-a", "task-a", "-1"), 404, "not_found"),
                (route("project-a", "task-a", "x"), 404, "not_found"),
                (
                    route("project-a", "task-missing", &seq(confirmed[0])),
                    404,
                    "not_found",
                ),
                (
                    route("project-c", "task-a", &seq(confirmed[0])),
                    403,
                    "project not allowed",
                ),
                // A confirmed result of another task or project of this session.
                (
                    route("project-a", "task-a2", &seq(confirmed[0])),
                    404,
                    "not_found",
                ),
                (
                    route("project-b", "task-b", &seq(confirmed[0])),
                    404,
                    "not_found",
                ),
                // Naming the foreign task under the session's other project.
                (
                    route("project-b", "task-a", &seq(confirmed[0])),
                    404,
                    "not_found",
                ),
                (format!("{ok}?full=1"), 400, "invalid_query"),
            ] {
                let (status, _, response) = owner.send_raw("GET", &path, &[], b"");
                assert_eq!(status, expected_status, "{path}");
                assert_eq!(
                    serde_json::from_slice::<Value>(&response).unwrap(),
                    json!({"error": expected_error}),
                    "{path}"
                );
            }

            let refusals: i64 = rusqlite::Connection::open(&audit_path)
                .unwrap()
                .query_row(
                    "SELECT COUNT(*) FROM audit_log WHERE action = 'blocked_action'
                     AND detail_json LIKE '%result_unsupported%'",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(refusals, 4);

            let (status, _, _) = owner.send_raw("POST", &ok, &[], b"{}");
            assert_eq!(status, 403, "a read-only instance takes no write");
            let mut anonymous = connect_tls(&server, cert_dir.path(), "localhost");
            let (status, _, _) = anonymous.send_raw("GET", &ok, &[], b"");
            assert_eq!(status, 401);
            server.shared.sessions.execute_for_test(&format!(
                "UPDATE device_sessions SET revoked = 1 WHERE session_id = '{}'",
                owner.session_id
            ));
            let (status, _, _) = owner.send_raw("GET", &ok, &[], b"");
            assert_eq!(status, 401);
            server.shutdown();
        }

        #[test]
        fn product_api_quota_usage_owner_reads_latest_snapshots_scoped_and_redaction_checked() {
            let clock = Arc::new(FixedClock::new(NOW));
            let dir = tempfile::tempdir().unwrap();
            let db_path = dir.path().join("quota-usage.sqlite");
            let mut writer = open_writer(&clock, &db_path, 121);
            let mut record = |project: &str,
                              scope_ref: &str,
                              window: QuotaWindow,
                              label: QuotaLabel,
                              limit: Option<u64>,
                              used: Option<u64>,
                              reset_at: Option<i64>,
                              window_label: Option<&str>| {
                writer
                    .record_quota_snapshot(
                        QuotaSnapshotDraft {
                            project_id: project,
                            scope: LimitScope::Account,
                            scope_ref,
                            window,
                            label,
                            limit_value: limit,
                            used_value: used,
                            reset_at,
                            window_label,
                        },
                        clock.as_ref(),
                    )
                    .expect("record quota snapshot");
            };
            record(
                "project-a",
                "openai:acct-1",
                QuotaWindow::Session,
                QuotaLabel::Reported,
                Some(10_000),
                Some(1),
                None,
                Some("5h"),
            );
            record(
                "project-a",
                "openai:acct-1",
                QuotaWindow::Session,
                QuotaLabel::Reported,
                Some(10_000),
                Some(300),
                Some(NOW + 3600),
                Some("5h"),
            );
            record(
                "project-a",
                "openai:acct-1",
                QuotaWindow::Weekly,
                QuotaLabel::Reported,
                Some(10_000),
                Some(20),
                None,
                Some("Weekly"),
            );
            record(
                "project-a",
                "anthropic:acct-2",
                QuotaWindow::Session,
                QuotaLabel::Unknown,
                None,
                None,
                None,
                Some("5h"),
            );
            record(
                "project-b",
                "foreign:acct",
                QuotaWindow::Session,
                QuotaLabel::Reported,
                Some(10_000),
                Some(9_900),
                None,
                Some("5h"),
            );
            drop(writer);

            let (server, cert_dir, audit_dir) =
                start_product_control_server(Arc::clone(&clock), &db_path, &[]);
            let audit_path = audit_dir.path().join("audit.db");
            let mut owner = connect_tls(&server, cert_dir.path(), "localhost");
            owner.enroll();
            let blocked_count = |reason: &str| -> i64 {
                let conn = rusqlite::Connection::open_with_flags(
                    &audit_path,
                    rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
                )
                .expect("open audit db");
                conn.query_row(
                    "SELECT COUNT(*) FROM audit_log WHERE action = 'blocked_action'
                     AND detail_json LIKE ?1",
                    [format!("%\"reason\":\"{reason}\"%")],
                    |row| row.get(0),
                )
                .expect("count blocked rows")
            };

            let allowed_before_read = allowed_audit_rows(&audit_path);
            let (status, _, response) =
                owner.send_raw("GET", "/api/v1/projects/project-a/quota-usage", &[], b"");
            assert_eq!(
                status,
                200,
                "quota usage: {}",
                String::from_utf8_lossy(&response)
            );
            assert_eq!(
                allowed_audit_rows(&audit_path),
                allowed_before_read,
                "an allowed quota-usage read adds no audit row"
            );
            assert!(!String::from_utf8_lossy(&response).contains("foreign:acct"));
            let value: Value = serde_json::from_slice(&response).unwrap();
            assert_keys(&value, &PRODUCT_QUOTA_USAGE_RESPONSE_KEYS);
            assert_eq!(value["contract_version"], PRODUCT_API_CONTRACT_VERSION);
            assert_eq!(value["project_id"], "project-a");
            assert_eq!(value["truncated"], false);
            let snapshots = value["snapshots"].as_array().unwrap();
            assert_eq!(snapshots.len(), 3);
            for snapshot in snapshots {
                assert_keys(snapshot, &PRODUCT_QUOTA_USAGE_SNAPSHOT_KEYS);
            }
            assert_eq!(snapshots[0]["scope"], "account");
            assert_eq!(snapshots[0]["scope_ref"], "anthropic:acct-2");
            assert_eq!(snapshots[0]["window"], "session");
            assert_eq!(snapshots[0]["window_label"], "5h");
            assert_eq!(snapshots[0]["label"], "unknown");
            assert_eq!(snapshots[0]["limit_value"], Value::Null);
            assert_eq!(snapshots[0]["used_value"], Value::Null);
            assert_eq!(snapshots[0]["reset_at"], Value::Null);
            assert_eq!(snapshots[1]["scope_ref"], "openai:acct-1");
            assert_eq!(snapshots[1]["window"], "session");
            assert_eq!(snapshots[1]["window_label"], "5h");
            assert_eq!(snapshots[1]["label"], "reported");
            assert_eq!(snapshots[1]["limit_value"], 10_000);
            assert_eq!(snapshots[1]["used_value"], 300);
            assert_eq!(snapshots[1]["reset_at"], NOW + 3600);
            assert_eq!(snapshots[1]["recorded_at"], NOW);
            assert_eq!(snapshots[2]["scope_ref"], "openai:acct-1");
            assert_eq!(snapshots[2]["window"], "weekly");
            assert_eq!(snapshots[2]["window_label"], "Weekly");
            assert_eq!(snapshots[2]["used_value"], 20);
            assert_eq!(snapshots[2]["reset_at"], Value::Null);

            // Non-empty query is refused and audited.
            let (status, _, response) = owner.send_raw(
                "GET",
                "/api/v1/projects/project-a/quota-usage?extra=1",
                &[],
                b"",
            );
            assert_eq!(status, 400);
            assert_eq!(
                serde_json::from_slice::<Value>(&response).unwrap(),
                json!({"error": "invalid_query"})
            );
            assert_eq!(blocked_count("invalid_query"), 1);

            // Non-owner role is refused and audited.
            {
                server.shared.sessions.execute_for_test(&format!(
                    "UPDATE device_sessions SET role = 'member' WHERE session_id = '{}'",
                    owner.session_id
                ));
            }
            let (status, _, response) =
                owner.send_raw("GET", "/api/v1/projects/project-a/quota-usage", &[], b"");
            assert_eq!(status, 403);
            assert_eq!(
                serde_json::from_slice::<Value>(&response).unwrap(),
                json!({"error": "owner_required"})
            );
            assert_eq!(blocked_count("owner_required"), 1);
            {
                server.shared.sessions.execute_for_test(&format!(
                    "UPDATE device_sessions SET role = 'owner' WHERE session_id = '{}'",
                    owner.session_id
                ));
            }

            // A session scoped to project-b cannot read project-a and sees only
            // its own project's snapshots.
            {
                server.shared.sessions.execute_for_test(&format!(
                    "UPDATE device_sessions SET allowed_projects = '{}' WHERE session_id = '{}'",
                    json!(vec!["project-b"]),
                    owner.session_id
                ));
            }
            let (status, _, response) =
                owner.send_raw("GET", "/api/v1/projects/project-a/quota-usage", &[], b"");
            assert_eq!(status, 403);
            assert_eq!(
                serde_json::from_slice::<Value>(&response).unwrap(),
                json!({"error": "project not allowed"})
            );
            assert_eq!(blocked_count("project_not_allowed"), 1);
            let (status, _, response) =
                owner.send_raw("GET", "/api/v1/projects/project-b/quota-usage", &[], b"");
            assert_eq!(status, 200);
            let other: Value = serde_json::from_slice(&response).unwrap();
            let other_snapshots = other["snapshots"].as_array().unwrap();
            assert_eq!(other_snapshots.len(), 1);
            assert_eq!(other_snapshots[0]["scope_ref"], "foreign:acct");
            assert!(!String::from_utf8_lossy(&response).contains("openai:acct-1"));
            {
                server.shared.sessions.execute_for_test(&format!(
                    "UPDATE device_sessions SET allowed_projects = '{}' WHERE session_id = '{}'",
                    json!(vec!["project-a", "project-b"]),
                    owner.session_id
                ));
            }

            // Revoked session and anonymous requests are the inherited 401.
            {
                server.shared.sessions.execute_for_test(&format!(
                    "UPDATE device_sessions SET revoked = 1 WHERE session_id = '{}'",
                    owner.session_id
                ));
            }
            let (status, _, _) =
                owner.send_raw("GET", "/api/v1/projects/project-a/quota-usage", &[], b"");
            assert_eq!(status, 401);
            {
                server.shared.sessions.execute_for_test(&format!(
                    "UPDATE device_sessions SET revoked = 0 WHERE session_id = '{}'",
                    owner.session_id
                ));
            }
            let mut anonymous = connect_tls(&server, cert_dir.path(), "localhost");
            let (status, _, _) =
                anonymous.send_raw("GET", "/api/v1/projects/project-a/quota-usage", &[], b"");
            assert_eq!(status, 401);
            server.shutdown();

            // The route is served on a product_read_only instance.
            let read_only_db = open_writer(&clock, &db_path, 122);
            let (read_only_server, read_only_certs, _read_only_audit) =
                start_product_server_with_scope(
                    Arc::clone(&clock),
                    Arc::new(StorageProductData::new(read_only_db)),
                    &[],
                    vec!["project-a".into(), "project-b".into()],
                    true,
                );
            let mut read_only_owner =
                connect_tls(&read_only_server, read_only_certs.path(), "localhost");
            read_only_owner.enroll();
            let (status, _, response) =
                read_only_owner.send_raw("GET", "/api/v1/projects/project-a/quota-usage", &[], b"");
            assert_eq!(
                status,
                200,
                "read-only quota usage: {}",
                String::from_utf8_lossy(&response)
            );
            let read_only_value: Value = serde_json::from_slice(&response).unwrap();
            assert_eq!(read_only_value["snapshots"].as_array().unwrap().len(), 3);
            let (status, _, response) = read_only_owner.send_raw(
                "POST",
                "/api/v1/projects/project-a/tasks",
                &[],
                br#"{"task_id":"task-ro","goal":"valid goal"}"#,
            );
            assert_eq!(status, 403);
            assert_eq!(
                serde_json::from_slice::<Value>(&response).unwrap(),
                json!({"error": "route_not_allowed"})
            );
            read_only_server.shutdown();

            // A redactor matching a stored snapshot token fails the response closed.
            let (canary_server, canary_certs, canary_audit) =
                start_product_control_server(Arc::clone(&clock), &db_path, &["anthropic:acct-2"]);
            let mut canary_owner = connect_tls(&canary_server, canary_certs.path(), "localhost");
            canary_owner.enroll();
            let (status, _, response) =
                canary_owner.send_raw("GET", "/api/v1/projects/project-a/quota-usage", &[], b"");
            assert_eq!(status, 503);
            assert_eq!(
                serde_json::from_slice::<Value>(&response).unwrap(),
                json!({"error": "source_unavailable"})
            );
            assert!(!String::from_utf8_lossy(&response).contains("anthropic:acct-2"));
            let conn = rusqlite::Connection::open_with_flags(
                canary_audit.path().join("audit.db"),
                rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
            )
            .unwrap();
            let blocked: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM audit_log WHERE action = 'blocked_action'
                     AND detail_json LIKE '%\"reason\":\"source_unavailable\"%'",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert!(blocked >= 1);
            canary_server.shutdown();
        }

        use crate::product_api::{ProductExtension, ProductExtensionPermission};

        const EXTENSION_MANIFEST: &str =
            include_str!("../../../fixtures/extensions/local_skill/manifest.json");

        fn fixture_permission_digest() -> String {
            let mut hasher = Sha256::new();
            hasher.update(b"synapbench-extension-permissions-v1\n");
            for line in [
                "credential\0docs-token",
                "permission\0file_read\0reports/test-report.json",
                "tool\0read_test_report",
            ] {
                hasher.update(line.as_bytes());
                hasher.update(b"\n");
            }
            hex::encode(hasher.finalize())
        }

        fn insert_fixture_install(
            conn: &rusqlite::Connection,
            scope: &str,
            project_id: &str,
            extension_id: &str,
            version: &str,
            manifest_json: &str,
            body: &str,
        ) -> i64 {
            conn.execute(
                "INSERT INTO extension_installs
                    (install_scope, project_id, extension_id, version, extension_type,
                     integrity_digest, permission_digest, origin_kind, state, manifest_json,
                     instruction_body, file_count, installed_by, installed_at)
                 VALUES (?1, ?2, ?3, ?4, 'skill', ?5, ?6, 'local_directory', 'installed_disabled',
                         ?7, ?8, 1, 'operator', ?9)",
                rusqlite::params![
                    scope,
                    project_id,
                    extension_id,
                    version,
                    "b".repeat(64),
                    fixture_permission_digest(),
                    manifest_json,
                    body,
                    NOW,
                ],
            )
            .expect("insert fixture install");
            conn.last_insert_rowid()
        }

        #[test]
        fn product_api_extensions_route_reads_bounded_metadata_rows_and_enforces_boundaries() {
            const BODY_CANARY: &str = "BODY_CANARY_EXTENSION_ROUTE_5F1A";
            const SCRIPT_CANARY: &str = "SCRIPT_CANARY_EXTENSION_ROUTE_9C2B";
            let clock = Arc::new(FixedClock::new(NOW));
            let dir = tempfile::tempdir().unwrap();
            let db_path = dir.path().join("extensions.sqlite");
            let writer = open_writer(&clock, &db_path, 141);
            drop(writer);
            let digest = fixture_permission_digest();
            let project_manifest = EXTENSION_MANIFEST.to_string();
            let global_manifest = EXTENSION_MANIFEST.replace("\"1.0.0\"", "\"2.0.0\"");
            let foreign_manifest = EXTENSION_MANIFEST
                .replace("\"release-notes\"", "\"foreign-ext\"")
                .replace("\"Release notes\"", "\"Foreign extension\"");
            let project_seq = {
                let conn = rusqlite::Connection::open(&db_path).unwrap();
                let project_seq = insert_fixture_install(
                    &conn,
                    "project",
                    "project-a",
                    "release-notes",
                    "1.0.0",
                    &project_manifest,
                    &format!("{BODY_CANARY}\n{SCRIPT_CANARY}"),
                );
                let global_seq = insert_fixture_install(
                    &conn,
                    "global",
                    "",
                    "release-notes",
                    "2.0.0",
                    &global_manifest,
                    "global body",
                );
                let foreign_seq = insert_fixture_install(
                    &conn,
                    "project",
                    "project-b",
                    "foreign-ext",
                    "1.0.0",
                    &foreign_manifest,
                    "foreign body",
                );
                conn.execute(
                    "INSERT INTO extension_reviews
                        (project_id, install_seq, permission_digest, approval_ref, reviewed_by, reviewed_at)
                     VALUES ('project-a', ?1, ?2, 'approval-route-ref-1', 'owner', ?3)",
                    rusqlite::params![project_seq, digest, NOW],
                )
                .unwrap();
                conn.execute(
                    "INSERT INTO extension_activations
                        (project_id, install_seq, scope_kind, scope_id, state, approval_ref,
                         updated_by, created_at, updated_at)
                     VALUES ('project-a', ?1, 'project', 'project-a', 'active', 'approval-route-ref-1',
                             'owner', ?2, ?2)",
                    rusqlite::params![project_seq, NOW],
                )
                .unwrap();
                // A review of the global install never activates it in the
                // project overview: it stays metadata-only and inactive.
                conn.execute(
                    "INSERT INTO extension_reviews
                        (project_id, install_seq, permission_digest, approval_ref, reviewed_by, reviewed_at)
                     VALUES ('project-a', ?1, ?2, 'approval-route-ref-2', 'owner', ?3)",
                    rusqlite::params![global_seq, digest, NOW],
                )
                .unwrap();
                let _ = foreign_seq;
                project_seq
            };
            assert!(project_seq > 0);

            let (server, cert_dir, audit_dir) =
                start_product_control_server(Arc::clone(&clock), &db_path, &[]);
            let audit_path = audit_dir.path().join("audit.db");
            let mut owner = connect_tls(&server, cert_dir.path(), "localhost");
            owner.enroll();
            let allowed_before = allowed_audit_rows(&audit_path);
            let blocked_count = |reason: &str| -> i64 {
                let conn = rusqlite::Connection::open_with_flags(
                    &audit_path,
                    rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
                )
                .expect("open audit db");
                conn.query_row(
                    "SELECT COUNT(*) FROM audit_log WHERE action = 'blocked_action'
                     AND detail_json LIKE ?1",
                    [format!("%\"reason\":\"{reason}\"%")],
                    |row| row.get(0),
                )
                .expect("count blocked rows")
            };
            let (status, _, response) =
                owner.send_raw("GET", "/api/v1/projects/project-a/extensions", &[], b"");
            assert_eq!(
                status,
                200,
                "extensions: {}",
                String::from_utf8_lossy(&response)
            );
            let text = String::from_utf8(response.clone()).unwrap();
            assert!(!text.contains(BODY_CANARY));
            assert!(!text.contains(SCRIPT_CANARY));
            assert!(!text.contains("approval-route-ref-1"));
            assert!(!text.contains("foreign-ext"));
            assert!(!text.contains("installed_by"));
            let value: Value = serde_json::from_slice(&response).unwrap();
            assert_keys(&value, &PRODUCT_EXTENSIONS_RESPONSE_KEYS);
            assert_eq!(value["contract_version"], PRODUCT_API_CONTRACT_VERSION);
            assert_eq!(value["contract_version"], 18);
            assert_eq!(value["project_id"], "project-a");
            assert_eq!(value["truncated"], false);
            let rows = value["extensions"].as_array().unwrap();
            assert_eq!(rows.len(), 2, "project-a and global install visible only");
            for row in rows {
                assert_keys(row, &PRODUCT_EXTENSION_KEYS);
                assert_eq!(row["extension_id"], "release-notes");
                assert_eq!(row["extension_type"], "skill");
                assert_eq!(row["name"], "Release notes");
                assert_eq!(row["install_state"], "installed_disabled");
                assert_eq!(
                    row["requested_permissions"],
                    json!([{"kind": "file_read", "target": "reports/test-report.json"}])
                );
                assert_eq!(row["credential_names"], json!(["docs-token"]));
                assert_eq!(row["permission_digest"], digest);
            }
            assert_eq!(rows[0]["version"], "1.0.0");
            assert_eq!(rows[0]["install_scope"], "project");
            assert_eq!(rows[0]["review_state"], "reviewed");
            assert_eq!(rows[0]["project_activation_state"], "active");
            assert_eq!(rows[1]["version"], "2.0.0");
            assert_eq!(rows[1]["install_scope"], "global");
            assert_eq!(
                rows[1]["project_activation_state"], "inactive",
                "a global install is never active without a project activation"
            );

            // Project-b sees only its own install.
            {
                server.shared.sessions.execute_for_test(&format!(
                    "UPDATE device_sessions SET allowed_projects = '{}' WHERE session_id = '{}'",
                    json!(vec!["project-a", "project-b"]),
                    owner.session_id
                ));
            }
            let (status, _, response) =
                owner.send_raw("GET", "/api/v1/projects/project-b/extensions", &[], b"");
            assert_eq!(status, 200);
            let foreign: Value = serde_json::from_slice(&response).unwrap();
            let foreign_rows = foreign["extensions"].as_array().unwrap();
            assert_eq!(foreign_rows.len(), 2, "project-b own and global");
            assert!(String::from_utf8_lossy(&response).contains("foreign-ext"));
            assert!(!String::from_utf8_lossy(&response).contains("approval-route-ref"));
            {
                server.shared.sessions.execute_for_test(&format!(
                    "UPDATE device_sessions SET allowed_projects = '{}' WHERE session_id = '{}'",
                    json!(vec!["project-a"]),
                    owner.session_id
                ));
            }

            // Non-empty query is refused and audited.
            let (status, _, response) = owner.send_raw(
                "GET",
                "/api/v1/projects/project-a/extensions?scope=all",
                &[],
                b"",
            );
            assert_eq!(status, 400);
            assert_eq!(
                serde_json::from_slice::<Value>(&response).unwrap(),
                json!({"error": "invalid_query"})
            );
            assert_eq!(blocked_count("invalid_query"), 1);

            // No owner-role gate: a non-owner session of the allowed project
            // reads the same metadata-only listing.
            {
                server.shared.sessions.execute_for_test(&format!(
                    "UPDATE device_sessions SET role = 'member' WHERE session_id = '{}'",
                    owner.session_id
                ));
            }
            let (status, _, response) =
                owner.send_raw("GET", "/api/v1/projects/project-a/extensions", &[], b"");
            assert_eq!(
                status,
                200,
                "non-owner extensions: {}",
                String::from_utf8_lossy(&response)
            );
            let member: Value = serde_json::from_slice(&response).unwrap();
            assert_eq!(member["contract_version"], 18);
            assert_eq!(member["project_id"], "project-a");
            assert_eq!(member["extensions"].as_array().unwrap().len(), 2);
            assert_eq!(blocked_count("owner_required"), 0);
            {
                server.shared.sessions.execute_for_test(&format!(
                    "UPDATE device_sessions SET role = 'owner' WHERE session_id = '{}'",
                    owner.session_id
                ));
            }
            {
                server.shared.sessions.execute_for_test(&format!(
                    "UPDATE device_sessions SET allowed_projects = '{}' WHERE session_id = '{}'",
                    json!(vec!["project-b"]),
                    owner.session_id
                ));
            }
            let (status, _, response) =
                owner.send_raw("GET", "/api/v1/projects/project-a/extensions", &[], b"");
            assert_eq!(status, 403);
            assert_eq!(
                serde_json::from_slice::<Value>(&response).unwrap(),
                json!({"error": "project not allowed"})
            );
            assert_eq!(blocked_count("project_not_allowed"), 1);

            // Revoked session and anonymous requests are the inherited 401.
            {
                server.shared.sessions.execute_for_test(&format!("UPDATE device_sessions SET allowed_projects = '{}', revoked = 1 WHERE session_id = '{}'", json!(["project-a"]), owner.session_id));
            }
            let (status, _, _) =
                owner.send_raw("GET", "/api/v1/projects/project-a/extensions", &[], b"");
            assert_eq!(status, 401);
            {
                server.shared.sessions.execute_for_test(&format!(
                    "UPDATE device_sessions SET revoked = 0 WHERE session_id = '{}'",
                    owner.session_id
                ));
            }
            let mut anonymous = connect_tls(&server, cert_dir.path(), "localhost");
            let (status, _, _) =
                anonymous.send_raw("GET", "/api/v1/projects/project-a/extensions", &[], b"");
            assert_eq!(status, 401);
            assert_eq!(
                allowed_audit_rows(&audit_path),
                allowed_before,
                "allowed extension reads add no audit row"
            );
            assert_eq!(blocked_count("owner_required"), 0);
            server.shutdown();

            // The route is served on a product_read_only instance.
            let read_only_db = open_writer(&clock, &db_path, 142);
            let (read_only_server, read_only_certs, _read_only_audit) =
                start_product_server_with_scope(
                    Arc::clone(&clock),
                    Arc::new(StorageProductData::new(read_only_db)),
                    &[],
                    vec!["project-a".into()],
                    true,
                );
            let mut read_only_owner =
                connect_tls(&read_only_server, read_only_certs.path(), "localhost");
            read_only_owner.enroll();
            let (status, _, response) =
                read_only_owner.send_raw("GET", "/api/v1/projects/project-a/extensions", &[], b"");
            assert_eq!(
                status,
                200,
                "read-only extensions: {}",
                String::from_utf8_lossy(&response)
            );
            read_only_server.shutdown();

            // A redactor matching a stored row token fails the response closed
            // (positive control for the exact-shape and redaction gate).
            let (canary_server, canary_certs, canary_audit) =
                start_product_control_server(Arc::clone(&clock), &db_path, &["docs-token"]);
            let mut canary_owner = connect_tls(&canary_server, canary_certs.path(), "localhost");
            canary_owner.enroll();
            let (status, _, response) =
                canary_owner.send_raw("GET", "/api/v1/projects/project-a/extensions", &[], b"");
            assert_eq!(status, 503);
            assert_eq!(
                serde_json::from_slice::<Value>(&response).unwrap(),
                json!({"error": "source_unavailable"})
            );
            assert!(!String::from_utf8_lossy(&response).contains("docs-token"));
            canary_server.shutdown();
            let conn = rusqlite::Connection::open_with_flags(
                canary_audit.path().join("audit.db"),
                rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
            )
            .unwrap();
            let blocked: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM audit_log WHERE action = 'blocked_action'
                     AND detail_json LIKE '%\"reason\":\"source_unavailable\"%'",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert!(blocked >= 1);
        }

        struct DefaultExtensionsSource;

        impl ProductDataSource for DefaultExtensionsSource {
            fn list_tasks(&self, _project_id: &str) -> Result<Vec<ProductTask>, ProductDataError> {
                Err(ProductDataError::Unavailable)
            }

            fn get_task(
                &self,
                _project_id: &str,
                _task_id: &str,
            ) -> Result<ProductTask, ProductDataError> {
                Err(ProductDataError::Unavailable)
            }

            fn replay_events(
                &self,
                _project_id: &str,
                _task_id: &str,
                _cursor: Option<&str>,
            ) -> Result<ProductReplay, ProductDataError> {
                Err(ProductDataError::Unavailable)
            }
        }

        struct ScriptedExtensionsSource {
            list: ProductExtensionsList,
        }

        impl ProductDataSource for ScriptedExtensionsSource {
            fn list_tasks(&self, _project_id: &str) -> Result<Vec<ProductTask>, ProductDataError> {
                Err(ProductDataError::Unavailable)
            }

            fn get_task(
                &self,
                _project_id: &str,
                _task_id: &str,
            ) -> Result<ProductTask, ProductDataError> {
                Err(ProductDataError::Unavailable)
            }

            fn replay_events(
                &self,
                _project_id: &str,
                _task_id: &str,
                _cursor: Option<&str>,
            ) -> Result<ProductReplay, ProductDataError> {
                Err(ProductDataError::Unavailable)
            }

            fn extensions(
                &self,
                _project_id: &str,
            ) -> Result<ProductExtensionsList, ProductDataError> {
                Ok(self.list.clone())
            }
        }

        fn valid_product_extension() -> ProductExtension {
            ProductExtension {
                extension_id: "release-notes".into(),
                version: "1.0.0".into(),
                extension_type: "skill".into(),
                name: "Release notes".into(),
                install_scope: "project".into(),
                install_state: "installed_disabled".into(),
                requested_permissions: vec![
                    ProductExtensionPermission {
                        kind: "file_read".into(),
                        target: "reports/test-report.json".into(),
                    },
                    ProductExtensionPermission {
                        kind: "network".into(),
                        target: "api.example.test".into(),
                    },
                ],
                credential_names: vec!["alpha-token".into(), "docs-token".into()],
                permission_digest: "a".repeat(64),
                review_state: "reviewed".into(),
                project_activation_state: "inactive".into(),
            }
        }

        #[test]
        fn product_api_extensions_default_drift_and_over_bound_sources_fail_closed() {
            let clock = Arc::new(FixedClock::new(NOW));
            let request_source = |source: Arc<dyn ProductDataSource>| -> (u16, Value) {
                let (server, cert_dir, _audit_dir) =
                    start_product_server(Arc::clone(&clock), source, &[]);
                let mut owner = connect_tls(&server, cert_dir.path(), "localhost");
                owner.enroll();
                let (status, _, response) =
                    owner.send_raw("GET", "/api/v1/projects/project-a/extensions", &[], b"");
                server.shutdown();
                (status, serde_json::from_slice::<Value>(&response).unwrap())
            };
            let fails_closed = |source: Arc<dyn ProductDataSource>| {
                assert_eq!(
                    request_source(source),
                    (503, json!({"error": "source_unavailable"}))
                );
            };

            // Default source without extension data.
            fails_closed(Arc::new(DefaultExtensionsSource));
            // Empty list is accepted.
            assert_eq!(
                request_source(Arc::new(ScriptedExtensionsSource {
                    list: ProductExtensionsList {
                        extensions: vec![],
                        truncated: false,
                    },
                })),
                (
                    200,
                    json!({
                        "contract_version": 18,
                        "project_id": "project-a",
                        "extensions": [],
                        "truncated": false,
                    })
                )
            );
            // Valid row is accepted with its exact key set.
            let (status, body) = request_source(Arc::new(ScriptedExtensionsSource {
                list: ProductExtensionsList {
                    extensions: vec![valid_product_extension()],
                    truncated: false,
                },
            }));
            assert_eq!(status, 200);
            assert_keys(&body, &PRODUCT_EXTENSIONS_RESPONSE_KEYS);
            assert_keys(&body["extensions"][0], &PRODUCT_EXTENSION_KEYS);

            let mut bad_state = valid_product_extension();
            bad_state.install_state = "enabled".into();
            fails_closed(Arc::new(ScriptedExtensionsSource {
                list: ProductExtensionsList {
                    extensions: vec![bad_state],
                    truncated: false,
                },
            }));
            let mut bad_type = valid_product_extension();
            bad_type.extension_type = "binary".into();
            fails_closed(Arc::new(ScriptedExtensionsSource {
                list: ProductExtensionsList {
                    extensions: vec![bad_type],
                    truncated: false,
                },
            }));
            let mut bad_token = valid_product_extension();
            bad_token.extension_id = "Release Notes".into();
            fails_closed(Arc::new(ScriptedExtensionsSource {
                list: ProductExtensionsList {
                    extensions: vec![bad_token],
                    truncated: false,
                },
            }));
            let mut bad_version = valid_product_extension();
            bad_version.version = "1.0".into();
            fails_closed(Arc::new(ScriptedExtensionsSource {
                list: ProductExtensionsList {
                    extensions: vec![bad_version],
                    truncated: false,
                },
            }));
            let mut control_name = valid_product_extension();
            control_name.name = "Release\u{0007}notes".into();
            fails_closed(Arc::new(ScriptedExtensionsSource {
                list: ProductExtensionsList {
                    extensions: vec![control_name],
                    truncated: false,
                },
            }));
            let mut unsorted_permissions = valid_product_extension();
            unsorted_permissions.requested_permissions.reverse();
            fails_closed(Arc::new(ScriptedExtensionsSource {
                list: ProductExtensionsList {
                    extensions: vec![unsorted_permissions],
                    truncated: false,
                },
            }));
            let mut duplicate_permission = valid_product_extension();
            let duplicate = duplicate_permission.requested_permissions[1].clone();
            duplicate_permission
                .requested_permissions
                .insert(1, duplicate);
            fails_closed(Arc::new(ScriptedExtensionsSource {
                list: ProductExtensionsList {
                    extensions: vec![duplicate_permission],
                    truncated: false,
                },
            }));
            let mut bad_target = valid_product_extension();
            bad_target.requested_permissions[0].target = "reports/with space.json".into();
            fails_closed(Arc::new(ScriptedExtensionsSource {
                list: ProductExtensionsList {
                    extensions: vec![bad_target],
                    truncated: false,
                },
            }));
            let mut unsorted_credentials = valid_product_extension();
            unsorted_credentials.credential_names.reverse();
            fails_closed(Arc::new(ScriptedExtensionsSource {
                list: ProductExtensionsList {
                    extensions: vec![unsorted_credentials],
                    truncated: false,
                },
            }));
            let mut duplicate_credentials = valid_product_extension();
            duplicate_credentials
                .credential_names
                .push("docs-token".into());
            fails_closed(Arc::new(ScriptedExtensionsSource {
                list: ProductExtensionsList {
                    extensions: vec![duplicate_credentials],
                    truncated: false,
                },
            }));
            let mut bad_digest = valid_product_extension();
            bad_digest.permission_digest = "A".repeat(64);
            fails_closed(Arc::new(ScriptedExtensionsSource {
                list: ProductExtensionsList {
                    extensions: vec![bad_digest],
                    truncated: false,
                },
            }));
            let mut bad_review = valid_product_extension();
            bad_review.review_state = "approved".into();
            fails_closed(Arc::new(ScriptedExtensionsSource {
                list: ProductExtensionsList {
                    extensions: vec![bad_review],
                    truncated: false,
                },
            }));
            let mut bad_activation = valid_product_extension();
            bad_activation.project_activation_state = "enabled".into();
            fails_closed(Arc::new(ScriptedExtensionsSource {
                list: ProductExtensionsList {
                    extensions: vec![bad_activation],
                    truncated: false,
                },
            }));
            let mut over_permissions = valid_product_extension();
            over_permissions.requested_permissions = (0..=PRODUCT_EXTENSION_PERMISSION_LIMIT)
                .map(|index| ProductExtensionPermission {
                    kind: "file_read".into(),
                    target: format!("reports/file-{index}.json"),
                })
                .collect();
            fails_closed(Arc::new(ScriptedExtensionsSource {
                list: ProductExtensionsList {
                    extensions: vec![over_permissions],
                    truncated: false,
                },
            }));
            let mut over_credentials = valid_product_extension();
            over_credentials.credential_names = (0..=PRODUCT_EXTENSION_CREDENTIAL_LIMIT)
                .map(|index| format!("token-{index}"))
                .collect();
            fails_closed(Arc::new(ScriptedExtensionsSource {
                list: ProductExtensionsList {
                    extensions: vec![over_credentials],
                    truncated: false,
                },
            }));
            // Over-bound list and a truncated claim below the cap fail closed.
            fails_closed(Arc::new(ScriptedExtensionsSource {
                list: ProductExtensionsList {
                    extensions: vec![valid_product_extension(); PRODUCT_EXTENSIONS_LIMIT + 1],
                    truncated: true,
                },
            }));
            fails_closed(Arc::new(ScriptedExtensionsSource {
                list: ProductExtensionsList {
                    extensions: vec![valid_product_extension(); 2],
                    truncated: true,
                },
            }));
            // Exactly the cap with truncated true is accepted.
            let (status, body) = request_source(Arc::new(ScriptedExtensionsSource {
                list: ProductExtensionsList {
                    extensions: vec![valid_product_extension(); PRODUCT_EXTENSIONS_LIMIT],
                    truncated: true,
                },
            }));
            assert_eq!(status, 200);
            assert_eq!(body["truncated"], true);
            assert_eq!(
                body["extensions"].as_array().unwrap().len(),
                PRODUCT_EXTENSIONS_LIMIT
            );
        }

        #[test]
        fn product_api_extensions_limit_matches_the_storage_bound() {
            assert_eq!(
                PRODUCT_EXTENSIONS_LIMIT,
                usize::try_from(impkeeper_storage::MAX_EXTENSION_LIST).unwrap()
            );
        }

        #[test]
        fn product_api_extensions_route_fails_closed_on_missing_or_drifted_schema_and_missing_source()
         {
            let clock = Arc::new(FixedClock::new(NOW));
            let dir = tempfile::tempdir().unwrap();
            let request_db = |db_path: &Path| -> (u16, Value, i64) {
                let db = Database::open(db_path).unwrap();
                let (server, cert_dir, audit_dir) = start_product_server(
                    Arc::clone(&clock),
                    Arc::new(StorageProductData::new(db)),
                    &[],
                );
                let mut owner = connect_tls(&server, cert_dir.path(), "localhost");
                owner.enroll();
                let (status, _, response) =
                    owner.send_raw("GET", "/api/v1/projects/project-a/extensions", &[], b"");
                let body = serde_json::from_slice::<Value>(&response).unwrap();
                let conn = rusqlite::Connection::open_with_flags(
                    audit_dir.path().join("audit.db"),
                    rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
                )
                .unwrap();
                let blocked: i64 = conn
                    .query_row(
                        "SELECT COUNT(*) FROM audit_log WHERE action = 'blocked_action'
                         AND detail_json LIKE '%\"reason\":\"source_unavailable\"%'",
                        [],
                        |row| row.get(0),
                    )
                    .unwrap();
                server.shutdown();
                (status, body, blocked)
            };

            // Missing extension schema: a schema-25 database has no extension tables.
            let missing_path = dir.path().join("missing-extension-schema.sqlite");
            {
                let raw = rusqlite::Connection::open(&missing_path).unwrap();
                raw.execute_batch(
                    "CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, name TEXT NOT NULL, applied_at INTEGER NOT NULL)",
                )
                .unwrap();
                for migration in impkeeper_storage::MIGRATIONS
                    .iter()
                    .take_while(|entry| entry.version <= 25)
                {
                    raw.execute_batch(migration.sql).unwrap();
                    raw.execute(
                        "INSERT INTO schema_migrations VALUES (?1, ?2, 100)",
                        rusqlite::params![migration.version, migration.name],
                    )
                    .unwrap();
                }
            }
            {
                let db = Database::open(&missing_path).unwrap();
                assert_eq!(db.schema_version().unwrap(), 25);
                assert!(!db.has_extension_schema().unwrap());
            }
            let (status, body, blocked) = request_db(&missing_path);
            assert_eq!(status, 503);
            assert_eq!(body, json!({"error": "source_unavailable"}));
            assert!(blocked >= 1);

            // Drifted extension schema: a fully migrated database missing the
            // append-only audit trigger fails closed.
            let drifted_path = dir.path().join("drifted-extension-schema.sqlite");
            {
                let writer = open_writer(&clock, &drifted_path, 143);
                assert!(writer.has_extension_schema().unwrap());
            }
            {
                let raw = rusqlite::Connection::open(&drifted_path).unwrap();
                raw.execute("DROP TRIGGER extension_audit_no_update", [])
                    .unwrap();
            }
            {
                let db = Database::open(&drifted_path).unwrap();
                assert!(db.has_extension_schema().is_err());
            }
            let (status, body, blocked) = request_db(&drifted_path);
            assert_eq!(status, 503);
            assert_eq!(body, json!({"error": "source_unavailable"}));
            assert!(blocked >= 1);

            // Durable product mode (control source attached) without a product
            // data source fails closed on the extensions route.
            let control_path = dir.path().join("control-only.sqlite");
            let cert_dir = tempfile::tempdir().unwrap();
            let audit_dir = tempfile::tempdir().unwrap();
            let clock_dyn = dyn_clock(&clock);
            let control_db = open_writer(&clock, &control_path, 145);
            let control_clock = dyn_clock(&clock);
            let audit = Arc::new(
                AuditLog::open(&audit_dir.path().join("audit.db"), clock_dyn.clone()).unwrap(),
            );
            let tls = gen_cert(cert_dir.path(), false);
            let config = RemoteConfig {
                mode: Some(BindMode::Lan),
                bind_addr: Some("127.0.0.1:0".parse().unwrap()),
                tls: Some(tls),
                trusted_proxies: vec![],
                allowed_hosts: vec!["localhost".into()],
                allowed_origins: vec!["https://localhost".into()],
                allowed_projects: vec!["project-a".into()],
                product_read_only: false,
                socket_path: None,
                allow_wildcard_with_tls: false,
            };
            let redactor = Redactor::new(Vec::<String>::new()).unwrap();
            let server = super::start_server_with_product(
                config,
                clock_dyn,
                audit,
                redactor.clone(),
                ENROLL_TOKEN.into(),
                None,
                Some(Arc::new(StorageProductControl::new(
                    control_db,
                    control_clock,
                    redactor,
                ))),
                None,
                None,
                None,
            )
            .unwrap();
            let mut owner = connect_tls(&server, cert_dir.path(), "localhost");
            owner.enroll();
            let (status, _, response) =
                owner.send_raw("GET", "/api/v1/projects/project-a/extensions", &[], b"");
            assert_eq!(status, 503);
            assert_eq!(
                serde_json::from_slice::<Value>(&response).unwrap(),
                json!({"error": "source_unavailable"})
            );
            let conn = rusqlite::Connection::open_with_flags(
                audit_dir.path().join("audit.db"),
                rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
            )
            .unwrap();
            let blocked: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM audit_log WHERE action = 'blocked_action'
                     AND detail_json LIKE '%\"reason\":\"source_unavailable\"%'",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert!(blocked >= 1);
            server.shutdown();
        }

        #[test]
        fn product_api_quota_usage_default_drift_and_over_bound_sources_fail_closed() {
            let clock = Arc::new(FixedClock::new(NOW));
            let request_source = |source: Arc<dyn ProductDataSource>| -> Value {
                let (server, cert_dir, _audit_dir) =
                    start_product_server(Arc::clone(&clock), source, &[]);
                let mut owner = connect_tls(&server, cert_dir.path(), "localhost");
                owner.enroll();
                let (status, _, response) =
                    owner.send_raw("GET", "/api/v1/projects/project-a/quota-usage", &[], b"");
                assert_eq!(status, 503, "source must fail closed");
                server.shutdown();
                serde_json::from_slice::<Value>(&response).unwrap()
            };

            assert_eq!(
                request_source(Arc::new(DefaultQuotaSource)),
                json!({"error": "source_unavailable"})
            );

            let mut invalid_window = valid_quota_snapshot();
            invalid_window.window = "bogus".into();
            assert_eq!(
                request_source(Arc::new(ScriptedQuotaSource {
                    list: ProductQuotaUsageList {
                        snapshots: vec![invalid_window],
                        truncated: false,
                    },
                })),
                json!({"error": "source_unavailable"})
            );

            let mut invalid_label = valid_quota_snapshot();
            invalid_label.label = "unknown".into();
            assert_eq!(
                request_source(Arc::new(ScriptedQuotaSource {
                    list: ProductQuotaUsageList {
                        snapshots: vec![invalid_label],
                        truncated: false,
                    },
                })),
                json!({"error": "source_unavailable"})
            );

            assert_eq!(
                request_source(Arc::new(ScriptedQuotaSource {
                    list: ProductQuotaUsageList {
                        snapshots: vec![valid_quota_snapshot()],
                        truncated: true,
                    },
                })),
                json!({"error": "source_unavailable"})
            );

            let mut invalid_label_token = valid_quota_snapshot();
            invalid_label_token.window_label = Some("5 h".into());
            assert_eq!(
                request_source(Arc::new(ScriptedQuotaSource {
                    list: ProductQuotaUsageList {
                        snapshots: vec![invalid_label_token],
                        truncated: false,
                    },
                })),
                json!({"error": "source_unavailable"})
            );

            let mut over_limit = vec![valid_quota_snapshot(); PRODUCT_QUOTA_USAGE_LIMIT + 1];
            for (index, snapshot) in over_limit.iter_mut().enumerate() {
                snapshot.scope_ref = format!("openai:acct-{index:03}");
            }
            assert_eq!(
                request_source(Arc::new(ScriptedQuotaSource {
                    list: ProductQuotaUsageList {
                        snapshots: over_limit,
                        truncated: true,
                    },
                })),
                json!({"error": "source_unavailable"})
            );
        }

        #[test]
        fn product_api_quota_usage_route_fails_closed_on_schema_33_database() {
            let clock = Arc::new(FixedClock::new(NOW));
            let dir = tempfile::tempdir().unwrap();
            let db_path = dir.path().join("schema33-quota-usage.sqlite");
            {
                let raw = rusqlite::Connection::open(&db_path).unwrap();
                raw.execute_batch(
                    "CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, name TEXT NOT NULL, applied_at INTEGER NOT NULL)",
                )
                .unwrap();
                for migration in impkeeper_storage::MIGRATIONS
                    .iter()
                    .take_while(|entry| entry.version <= 33)
                {
                    raw.execute_batch(migration.sql).unwrap();
                    raw.execute(
                        "INSERT INTO schema_migrations VALUES (?1, ?2, 100)",
                        rusqlite::params![migration.version, migration.name],
                    )
                    .unwrap();
                }
                raw.execute_batch(
                    "INSERT INTO quota_snapshots
                        (project_id, scope, scope_ref, window, seq, label, limit_value, used_value,
                         reset_at, recorded_at)
                     VALUES ('project-a', 'account', 'openai:acct-1', 'session', 1, 'reported',
                             10000, 300, NULL, 100);",
                )
                .unwrap();
            }
            let db = Database::open(&db_path).unwrap();
            assert_eq!(db.schema_version().unwrap(), 33);
            assert!(!db.has_quota_window_label_schema().unwrap());
            let (server, cert_dir, _audit_dir) = start_product_server(
                Arc::clone(&clock),
                Arc::new(StorageProductData::new(db)),
                &[],
            );
            let mut owner = connect_tls(&server, cert_dir.path(), "localhost");
            owner.enroll();
            let (status, _, response) =
                owner.send_raw("GET", "/api/v1/projects/project-a/quota-usage", &[], b"");
            assert_eq!(
                status,
                503,
                "schema-33 quota usage: {}",
                String::from_utf8_lossy(&response)
            );
            assert_eq!(
                serde_json::from_slice::<Value>(&response).unwrap(),
                json!({"error": "source_unavailable"})
            );
            server.shutdown();
        }

        fn sample_pause_checkpoint() -> Value {
            json!({
                "step": 2,
                "goal": "identify the failing test",
                "progress": ["read the saved report"],
                "remaining_work": ["cite the failing line"],
                "decisions": ["stay read-only"],
                "dependencies": [],
                "artifacts": [{
                    "reference": "reports/a/failing.txt",
                    "integrity": "sha256:abc123",
                }],
                "verification": ["report fixture checked"],
                "usage": {"estimated_tokens": 12, "estimated_cost_micros_eur": 0},
                "pending_approvals": [],
                "external_effects": [],
                "next_step": "resume at the citation step",
                "agent_estimate": {"remaining_seconds": 300, "model": "deepseek-v3"},
            })
        }

        fn pause_body(mutate: impl FnOnce(&mut Value)) -> Value {
            let mut checkpoint = sample_pause_checkpoint();
            mutate(&mut checkpoint);
            json!({"action": "pause", "expected_version": 1, "checkpoint": checkpoint})
        }

        #[test]
        fn product_api_pause_route_pauses_at_runner_supplied_safe_point_checkpoint() {
            let clock = Arc::new(FixedClock::new(NOW));
            let dir = tempfile::tempdir().unwrap();
            let db_path = dir.path().join("product.sqlite");
            let mut writer = open_writer(&clock, &db_path, 61);
            writer
                .create_task(
                    "project-a",
                    "task-pause",
                    clock.as_ref(),
                    &Redactor::empty(),
                )
                .unwrap();
            let (server, cert_dir, audit_dir) =
                start_product_control_server(Arc::clone(&clock), &db_path, &[]);
            let mut owner = connect_tls(&server, cert_dir.path(), "localhost");
            owner.enroll();
            let body = json!({
                "action": "pause",
                "expected_version": 1,
                "checkpoint": sample_pause_checkpoint(),
            })
            .to_string();
            let (status, _, response) = owner.send_raw(
                "POST",
                "/api/v1/projects/project-a/tasks/task-pause/control",
                &[],
                body.as_bytes(),
            );
            assert_eq!(status, 200, "{}", String::from_utf8_lossy(&response));
            let value: Value = serde_json::from_slice(&response).unwrap();
            assert_keys(&value, &PRODUCT_WRITE_RESPONSE_KEYS);
            assert_keys(&value["task"], &PRODUCT_TASK_KEYS);
            assert_eq!(value["contract_version"], PRODUCT_API_CONTRACT_VERSION);
            assert_eq!(value["task"]["task_id"], "task-pause");
            assert_eq!(value["task"]["status"], "paused");
            assert_eq!(value["task"]["step"], 2);
            assert_eq!(value["task"]["version"], 3);
            assert!(value["task"]["wait_reason"].is_null());
            assert!(value["task"]["next_eligible_at"].is_null());
            let stored = writer.get_task("project-a", "task-pause").unwrap();
            assert_eq!(stored.status, TaskStatus::Paused);
            assert_eq!(stored.step, 2);
            assert_eq!(stored.version, 3);
            let history = writer
                .list_checkpoint_history("project-a", "task-pause")
                .unwrap();
            assert_eq!(history.len(), 1);
            assert_eq!(history[0].step, 2);
            assert_eq!(history[0].version, 1);
            let state = history[0]
                .state
                .as_object()
                .expect("checkpoint state object");
            assert_eq!(state.len(), 14);
            for key in [
                "step",
                "goal",
                "progress",
                "remaining_work",
                "decisions",
                "dependencies",
                "artifacts",
                "verification",
                "usage",
                "pending_approvals",
                "external_effects",
                "next_step",
                "agent_estimate",
                "schema_version",
            ] {
                assert!(state.contains_key(key), "checkpoint state missing {key}");
            }
            assert_eq!(history[0].state["schema_version"], 1);
            assert_eq!(history[0].state["goal"], "identify the failing test");
            assert_eq!(history[0].state["next_step"], "resume at the citation step");
            assert_eq!(history[0].state["agent_estimate"]["remaining_seconds"], 300);
            assert!(!String::from_utf8_lossy(&response).contains("identify the failing test"));
            assert!(!String::from_utf8_lossy(&response).contains("resume at the citation step"));
            let impkeeper_storage::ReplayOutcome::Events(page) =
                writer.replay("project-a", "task-pause", None).unwrap()
            else {
                panic!("expected replay events");
            };
            let types: Vec<EventType> = page.events.iter().map(|event| event.event_type).collect();
            assert_eq!(
                types,
                vec![
                    EventType::TaskCreated,
                    EventType::CheckpointSaved,
                    EventType::TaskStatusChanged,
                ]
            );
            assert_eq!(page.events[1].payload["step"], 2);
            assert_eq!(page.events[1].payload["checkpoint_version"], 1);
            assert_eq!(page.events[2].payload["to"], "paused");
            assert_eq!(page.events[2].payload["reason"], "paused");
            for event in &page.events {
                let payload = event.payload.to_string();
                assert!(!payload.contains("identify the failing test"));
                assert!(!payload.contains("resume at the citation step"));
            }
            // A paused task cannot pause again.
            let (status, _, response) = owner.send_raw(
                "POST",
                "/api/v1/projects/project-a/tasks/task-pause/control",
                &[],
                json!({
                    "action": "pause",
                    "expected_version": 3,
                    "checkpoint": sample_pause_checkpoint(),
                })
                .to_string()
                .as_bytes(),
            );
            assert_eq!(status, 409);
            assert_eq!(
                serde_json::from_slice::<Value>(&response).unwrap(),
                json!({"error": "invalid_transition"})
            );
            server.shutdown();
            // The allowed pause audit entry carries fixed metadata only.
            let audit = rusqlite::Connection::open(audit_dir.path().join("audit.db")).unwrap();
            let mut stmt = audit
                .prepare(
                    "SELECT detail_json FROM audit_log
                     WHERE action = 'remote_session' AND outcome = 'allowed'",
                )
                .unwrap();
            let details: Vec<String> = stmt
                .query_map([], |row| row.get(0))
                .unwrap()
                .map(Result::unwrap)
                .collect();
            assert_eq!(details.len(), 1);
            let detail: Value = serde_json::from_str(&details[0]).unwrap();
            assert_eq!(detail, json!({"action": "pause", "task_id": "task-pause"}));
        }

        #[test]
        fn product_api_pause_route_refuses_invalid_checkpoints_and_guards() {
            let clock = Arc::new(FixedClock::new(NOW));
            let dir = tempfile::tempdir().unwrap();
            let db_path = dir.path().join("product.sqlite");
            let mut writer = open_writer(&clock, &db_path, 67);
            for (project, task) in [
                ("project-a", "task-pause-bad"),
                ("project-a", "task-pause-done"),
                ("project-b", "task-pause-foreign"),
            ] {
                writer
                    .create_task(project, task, clock.as_ref(), &Redactor::empty())
                    .unwrap();
            }
            writer
                .cancel_task(
                    "project-a",
                    "task-pause-done",
                    1,
                    clock.as_ref(),
                    &Redactor::empty(),
                )
                .unwrap();
            let (server, cert_dir, _audit_dir) =
                start_product_control_server(Arc::clone(&clock), &db_path, &[]);
            let mut owner = connect_tls(&server, cert_dir.path(), "localhost");
            owner.enroll();
            let path = "/api/v1/projects/project-a/tasks/task-pause-bad/control";
            let control_body_with_checkpoint = json!({
                "action": "stop",
                "expected_version": 1,
                "checkpoint": sample_pause_checkpoint(),
            })
            .to_string();
            let overlong = "x".repeat(PRODUCT_PAUSE_MAX_TEXT_CHARS + 1);
            let too_many: Vec<String> = (0..=PRODUCT_PAUSE_MAX_LIST_ITEMS)
                .map(|index| format!("item-{index}"))
                .collect();
            let long_item = "y".repeat(PRODUCT_PAUSE_MAX_ITEM_CHARS + 1);
            let invalid_bodies: Vec<(&str, Vec<u8>)> = vec![
                (
                    "null checkpoint for pause",
                    json!({"action": "pause", "expected_version": 1, "checkpoint": null})
                        .to_string()
                        .into_bytes(),
                ),
                (
                    "checkpoint with stop",
                    control_body_with_checkpoint.into_bytes(),
                ),
                (
                    "null checkpoint with stop",
                    json!({"action": "stop", "expected_version": 1, "checkpoint": null})
                        .to_string()
                        .into_bytes(),
                ),
                (
                    "unknown request key",
                    json!({
                        "action": "pause",
                        "expected_version": 1,
                        "checkpoint": sample_pause_checkpoint(),
                        "extra": true,
                    })
                    .to_string()
                    .into_bytes(),
                ),
                (
                    "unknown checkpoint key",
                    pause_body(|cp| cp["extra"] = json!(1))
                        .to_string()
                        .into_bytes(),
                ),
                (
                    "missing goal",
                    pause_body(|cp| {
                        cp.as_object_mut().unwrap().remove("goal");
                    })
                    .to_string()
                    .into_bytes(),
                ),
                (
                    "negative step",
                    pause_body(|cp| cp["step"] = json!(-1))
                        .to_string()
                        .into_bytes(),
                ),
                (
                    "empty goal",
                    pause_body(|cp| cp["goal"] = json!(""))
                        .to_string()
                        .into_bytes(),
                ),
                (
                    "control character goal",
                    pause_body(|cp| cp["goal"] = json!("line\nbreak"))
                        .to_string()
                        .into_bytes(),
                ),
                (
                    "overlong goal",
                    pause_body(|cp| cp["goal"] = json!(overlong))
                        .to_string()
                        .into_bytes(),
                ),
                (
                    "overlong list item",
                    pause_body(|cp| cp["progress"] = json!([long_item]))
                        .to_string()
                        .into_bytes(),
                ),
                (
                    "too many list items",
                    pause_body(|cp| cp["progress"] = json!(too_many))
                        .to_string()
                        .into_bytes(),
                ),
                (
                    "invalid dependency token",
                    pause_body(|cp| cp["dependencies"] = json!(["has space"]))
                        .to_string()
                        .into_bytes(),
                ),
                (
                    "absolute artifact reference",
                    pause_body(|cp| cp["artifacts"][0]["reference"] = json!("/abs/path"))
                        .to_string()
                        .into_bytes(),
                ),
                (
                    "parent artifact reference",
                    pause_body(|cp| cp["artifacts"][0]["reference"] = json!("../escape"))
                        .to_string()
                        .into_bytes(),
                ),
                (
                    "invalid artifact integrity",
                    pause_body(|cp| cp["artifacts"][0]["integrity"] = json!("bad!"))
                        .to_string()
                        .into_bytes(),
                ),
                (
                    "too many artifacts",
                    pause_body(|cp| {
                        let artifact = cp["artifacts"][0].clone();
                        cp["artifacts"] = json!(vec![artifact; PRODUCT_PAUSE_MAX_LIST_ITEMS + 1]);
                    })
                    .to_string()
                    .into_bytes(),
                ),
                (
                    "unknown usage key",
                    pause_body(|cp| cp["usage"]["extra"] = json!(1))
                        .to_string()
                        .into_bytes(),
                ),
                (
                    "zero agent estimate",
                    pause_body(|cp| cp["agent_estimate"]["remaining_seconds"] = json!(0))
                        .to_string()
                        .into_bytes(),
                ),
                (
                    "overlarge agent estimate",
                    pause_body(|cp| {
                        cp["agent_estimate"]["remaining_seconds"] =
                            json!(MAX_AGENT_ESTIMATE_SECONDS + 1);
                    })
                    .to_string()
                    .into_bytes(),
                ),
                (
                    "invalid agent model",
                    pause_body(|cp| cp["agent_estimate"]["model"] = json!("bad model"))
                        .to_string()
                        .into_bytes(),
                ),
                (
                    "string step",
                    pause_body(|cp| cp["step"] = json!("2"))
                        .to_string()
                        .into_bytes(),
                ),
                (
                    "string progress list",
                    pause_body(|cp| cp["progress"] = json!("not-a-list"))
                        .to_string()
                        .into_bytes(),
                ),
                (
                    "string usage",
                    pause_body(|cp| cp["usage"] = json!("bad"))
                        .to_string()
                        .into_bytes(),
                ),
                (
                    "missing usage key",
                    pause_body(|cp| {
                        cp["usage"]
                            .as_object_mut()
                            .unwrap()
                            .remove("estimated_tokens");
                    })
                    .to_string()
                    .into_bytes(),
                ),
                (
                    "missing artifact integrity",
                    pause_body(|cp| {
                        cp["artifacts"][0]
                            .as_object_mut()
                            .unwrap()
                            .remove("integrity");
                    })
                    .to_string()
                    .into_bytes(),
                ),
                (
                    "missing verification list",
                    pause_body(|cp| {
                        cp.as_object_mut().unwrap().remove("verification");
                    })
                    .to_string()
                    .into_bytes(),
                ),
                (
                    "overlong token",
                    pause_body(|cp| {
                        cp["dependencies"] = json!(["t".repeat(PRODUCT_PAUSE_MAX_TOKEN_CHARS + 1)]);
                    })
                    .to_string()
                    .into_bytes(),
                ),
                (
                    "too many tokens",
                    pause_body(|cp| {
                        cp["dependencies"] = json!(vec!["tok"; PRODUCT_PAUSE_MAX_LIST_ITEMS + 1]);
                    })
                    .to_string()
                    .into_bytes(),
                ),
                (
                    "overlong artifact reference",
                    pause_body(|cp| {
                        cp["artifacts"][0]["reference"] =
                            json!("a".repeat(PRODUCT_PAUSE_MAX_ITEM_CHARS + 1));
                    })
                    .to_string()
                    .into_bytes(),
                ),
            ];
            for (label, body_text) in invalid_bodies {
                let (status, _, response) = owner.send_raw("POST", path, &[], &body_text);
                assert_eq!(
                    status,
                    400,
                    "{label}: {}",
                    String::from_utf8_lossy(&response)
                );
                assert_eq!(
                    serde_json::from_slice::<Value>(&response).unwrap(),
                    json!({"error": "invalid_body"}),
                    "{label}"
                );
            }
            let (status, _, response) = owner.send_raw(
                "POST",
                "/api/v1/projects/project-a/tasks/task-pause-bad/control?force=1",
                &[],
                json!({
                    "action": "pause",
                    "expected_version": 1,
                    "checkpoint": sample_pause_checkpoint(),
                })
                .to_string()
                .as_bytes(),
            );
            assert_eq!(status, 400);
            assert_eq!(
                serde_json::from_slice::<Value>(&response).unwrap(),
                json!({"error": "invalid_body"})
            );
            // Every invalid body above left the task and checkpoint history untouched.
            let untouched = writer.get_task("project-a", "task-pause-bad").unwrap();
            assert_eq!(untouched.status, TaskStatus::Queued);
            assert_eq!(untouched.version, 1);
            assert!(
                writer
                    .list_checkpoint_history("project-a", "task-pause-bad")
                    .unwrap()
                    .is_empty()
            );

            let pause = |owner: &mut TlsClient, path: &str, expected: u32| -> (u16, Value) {
                let body_text = json!({
                    "action": "pause",
                    "expected_version": expected,
                    "checkpoint": sample_pause_checkpoint(),
                })
                .to_string();
                let (status, _, response) = owner.send_raw("POST", path, &[], body_text.as_bytes());
                (
                    status,
                    serde_json::from_slice::<Value>(&response).unwrap_or(Value::Null),
                )
            };
            // Stale expected version and terminal/foreign/unknown tasks.
            let (status, value) = pause(&mut owner, path, 2);
            assert_eq!(status, 409);
            assert_eq!(value, json!({"error": "version_conflict"}));
            let (status, value) = pause(
                &mut owner,
                "/api/v1/projects/project-a/tasks/task-pause-done/control",
                2,
            );
            assert_eq!(status, 409);
            assert_eq!(value, json!({"error": "invalid_transition"}));
            let (status, value) = pause(
                &mut owner,
                "/api/v1/projects/project-a/tasks/task-pause-foreign/control",
                1,
            );
            assert_eq!(status, 404);
            assert_eq!(value, json!({"error": "not_found"}));
            let (status, value) = pause(
                &mut owner,
                "/api/v1/projects/project-a/tasks/task-pause-missing/control",
                1,
            );
            assert_eq!(status, 404);
            assert_eq!(value, json!({"error": "not_found"}));
            // Body validation precedes the storage lookup and the control-source
            // check: an explicit null checkpoint for an unknown task answers 400.
            let (status, _, response) = owner.send_raw(
                "POST",
                "/api/v1/projects/project-a/tasks/task-pause-missing/control",
                &[],
                json!({"action": "pause", "expected_version": 1, "checkpoint": null})
                    .to_string()
                    .as_bytes(),
            );
            assert_eq!(status, 400);
            assert_eq!(
                serde_json::from_slice::<Value>(&response).unwrap(),
                json!({"error": "invalid_body"})
            );
            let (status, value) = pause(
                &mut owner,
                "/api/v1/projects/project-c/tasks/task-pause-bad/control",
                1,
            );
            assert_eq!(status, 403);
            assert_eq!(value, json!({"error": "project not allowed"}));

            // Authority order: anonymous and non-owner
            // role are refused before body parsing or storage.
            let mut anonymous = connect_tls(&server, cert_dir.path(), "localhost");
            let (status, _, _) = anonymous.send_raw("POST", path, &[], b"not json");
            assert_eq!(status, 401);
            {
                server.shared.sessions.execute_for_test(&format!(
                    "UPDATE device_sessions SET role = 'member' WHERE session_id = '{}'",
                    owner.session_id
                ));
            }
            let (status, _, response) = owner.send_raw("POST", path, &[], b"not json");
            assert_eq!(status, 403);
            assert_eq!(
                serde_json::from_slice::<Value>(&response).unwrap(),
                json!({"error": "owner_required"})
            );
            {
                server.shared.sessions.execute_for_test(&format!(
                    "UPDATE device_sessions SET role = 'owner' WHERE session_id = '{}'",
                    owner.session_id
                ));
            }
            // A valid pause still works after the non-owner refusal above left
            // no state behind.
            server.shutdown();

            // Missing control source fails closed; a read-only instance refuses
            // the route before dispatch.
            let readonly_clock = Arc::clone(&clock);
            let data_only = open_writer(&readonly_clock, &db_path, 69);
            let (readonly_server, readonly_cert_dir, _) = start_product_server_with_scope(
                Arc::clone(&clock),
                Arc::new(StorageProductData::new(data_only)),
                &[],
                vec!["project-a".into(), "project-b".into()],
                true,
            );
            let mut readonly = connect_tls(&readonly_server, readonly_cert_dir.path(), "localhost");
            readonly.enroll();
            let (status, _, response) = readonly.send_raw(
                "POST",
                path,
                &[],
                json!({
                    "action": "pause",
                    "expected_version": 1,
                    "checkpoint": sample_pause_checkpoint(),
                })
                .to_string()
                .as_bytes(),
            );
            assert_eq!(status, 403);
            assert_eq!(
                serde_json::from_slice::<Value>(&response).unwrap(),
                json!({"error": "route_not_allowed"})
            );
            let (status, _, response) = readonly.send_raw(
                "POST",
                path,
                &[],
                br#"{"action":"pause","expected_version":1}"#,
            );
            assert_eq!(status, 403);
            assert_eq!(
                serde_json::from_slice::<Value>(&response).unwrap(),
                json!({"error": "route_not_allowed"})
            );
            readonly_server.shutdown();

            let no_control_db = open_writer(&clock, &db_path, 71);
            let (no_control_server, no_control_cert_dir, _) = start_product_server(
                Arc::clone(&clock),
                Arc::new(StorageProductData::new(no_control_db)),
                &[],
            );
            let mut no_control =
                connect_tls(&no_control_server, no_control_cert_dir.path(), "localhost");
            no_control.enroll();
            let (status, _, response) = no_control.send_raw(
                "POST",
                path,
                &[],
                json!({
                    "action": "pause",
                    "expected_version": 1,
                    "checkpoint": sample_pause_checkpoint(),
                })
                .to_string()
                .as_bytes(),
            );
            assert_eq!(status, 503);
            assert_eq!(
                serde_json::from_slice::<Value>(&response).unwrap(),
                json!({"error": "source_unavailable"})
            );
            let (status, _, response) = no_control.send_raw(
                "POST",
                path,
                &[],
                json!({"action": "pause", "expected_version": 1})
                    .to_string()
                    .as_bytes(),
            );
            assert_eq!(status, 503);
            assert_eq!(
                serde_json::from_slice::<Value>(&response).unwrap(),
                json!({"error": "source_unavailable"})
            );
            no_control_server.shutdown();
            // No storage call happened: the durable task is still queued.
            let untouched = writer.get_task("project-a", "task-pause-bad").unwrap();
            assert_eq!(untouched.status, TaskStatus::Queued);
            assert_eq!(untouched.version, 1);
        }

        #[test]
        fn product_api_pause_without_checkpoint_pauses_at_the_retained_checkpoint() {
            let clock = Arc::new(FixedClock::new(NOW));
            let dir = tempfile::tempdir().unwrap();
            let db_path = dir.path().join("product.sqlite");
            let mut writer = open_writer(&clock, &db_path, 79);
            for task in ["task-pause", "task-bare", "task-flight"] {
                writer
                    .create_task("project-a", task, clock.as_ref(), &Redactor::empty())
                    .unwrap();
            }
            for task in ["task-pause", "task-flight"] {
                writer
                    .save_checkpoint(
                        "project-a",
                        task,
                        1,
                        &json!({"goal": "retained goal"}),
                        clock.as_ref(),
                        &Redactor::empty(),
                    )
                    .unwrap();
            }
            let payload = json!({"project": "project-a"});
            writer
                .prepare_effect(
                    &impkeeper_storage::NewEffect {
                        project_id: "project-a",
                        task_id: "task-flight",
                        idem_key: "idem-flight",
                        effect_id: "effect-flight",
                        payload: &payload,
                    },
                    clock.as_ref(),
                    &Redactor::empty(),
                )
                .unwrap();
            writer
                .try_mark_dispatched("idem-flight", clock.as_ref(), &Redactor::empty())
                .unwrap();
            let (server, cert_dir, audit_dir) =
                start_product_control_server(Arc::clone(&clock), &db_path, &[]);
            let mut owner = connect_tls(&server, cert_dir.path(), "localhost");
            owner.enroll();
            let pause = |owner: &mut TlsClient, task: &str, version: u32| -> (u16, Value) {
                let body = json!({"action": "pause", "expected_version": version}).to_string();
                let path = format!("/api/v1/projects/project-a/tasks/{task}/control");
                let (status, _, response) = owner.send_raw("POST", &path, &[], body.as_bytes());
                (status, serde_json::from_slice(&response).unwrap())
            };
            for (task, version, label) in [
                ("task-pause", 1, "version_conflict"),
                ("task-bare", 1, "missing_checkpoint"),
                ("task-flight", 2, "control_blocked"),
            ] {
                let (status, value) = pause(&mut owner, task, version);
                assert_eq!(status, 409, "{label}");
                assert_eq!(value, json!({"error": label}));
            }
            let (status, value) = pause(&mut owner, "task-pause", 2);
            assert_eq!(status, 200, "{value}");
            assert_keys(&value, &PRODUCT_WRITE_RESPONSE_KEYS);
            assert_keys(&value["task"], &PRODUCT_TASK_KEYS);
            assert_eq!(value["contract_version"], PRODUCT_API_CONTRACT_VERSION);
            assert_eq!(value["task"]["status"], "paused");
            assert_eq!(value["task"]["step"], 1);
            assert_eq!(value["task"]["version"], 3);
            let history = writer
                .list_checkpoint_history("project-a", "task-pause")
                .unwrap();
            assert_eq!(history.len(), 1, "pause invents no checkpoint");
            let (status, value) = pause(&mut owner, "task-pause", 3);
            assert_eq!(status, 409);
            assert_eq!(value, json!({"error": "invalid_transition"}));
            let audit = rusqlite::Connection::open(audit_dir.path().join("audit.db")).unwrap();
            let detail: String = audit
                .query_row(
                    "SELECT detail_json FROM audit_log
                     WHERE action = 'remote_session' AND outcome = 'allowed'",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(
                serde_json::from_str::<Value>(&detail).unwrap(),
                json!({"action": "pause", "task_id": "task-pause"})
            );
            server.shutdown();
        }

        #[test]
        fn product_api_pause_route_refuses_secret_shaped_checkpoint_fail_closed() {
            const CANARY: &str = "CANARY_PRODUCT_PAUSE_WP13_91C4";
            let clock = Arc::new(FixedClock::new(NOW));
            let dir = tempfile::tempdir().unwrap();
            let db_path = dir.path().join("product.sqlite");
            let mut writer = open_writer(&clock, &db_path, 73);
            writer
                .create_task(
                    "project-a",
                    "task-pause",
                    clock.as_ref(),
                    &Redactor::empty(),
                )
                .unwrap();
            let (server, cert_dir, audit_dir) =
                start_product_control_server(Arc::clone(&clock), &db_path, &[CANARY]);
            let mut owner = connect_tls(&server, cert_dir.path(), "localhost");
            owner.enroll();
            let checkpoint = pause_body(|cp| cp["goal"] = json!(format!("note {CANARY}")));
            // Positive control: the configured redactor changes this checkpoint
            // state, so the refusal below is the fail-closed route guard.
            let parsed: ProductPauseCheckpoint =
                serde_json::from_value(checkpoint["checkpoint"].clone()).unwrap();
            let state = parsed.to_state();
            let redactor = Redactor::new(vec![CANARY.to_string()]).unwrap();
            assert_ne!(redactor.redact_json(&state).unwrap(), state);
            let (status, _, response) = owner.send_raw(
                "POST",
                "/api/v1/projects/project-a/tasks/task-pause/control",
                &[],
                checkpoint.to_string().as_bytes(),
            );
            assert_eq!(status, 400, "{}", String::from_utf8_lossy(&response));
            assert_eq!(
                serde_json::from_slice::<Value>(&response).unwrap(),
                json!({"error": "invalid_body"})
            );
            let stored = writer.get_task("project-a", "task-pause").unwrap();
            assert_eq!(stored.status, TaskStatus::Queued);
            assert_eq!(stored.version, 1);
            assert!(
                writer
                    .list_checkpoint_history("project-a", "task-pause")
                    .unwrap()
                    .is_empty()
            );
            server.shutdown();
            for entry in std::fs::read_dir(dir.path()).unwrap() {
                let path = entry.unwrap().path();
                let bytes = std::fs::read(&path).unwrap_or_default();
                assert!(
                    !String::from_utf8_lossy(&bytes).contains(CANARY),
                    "canary checkpoint reached database storage {path:?}"
                );
            }
            for entry in std::fs::read_dir(audit_dir.path()).unwrap() {
                let path = entry.unwrap().path();
                let bytes = std::fs::read(&path).unwrap_or_default();
                assert!(
                    !String::from_utf8_lossy(&bytes).contains(CANARY),
                    "canary checkpoint reached audit storage {path:?}"
                );
            }
        }

        #[test]
        fn product_api_task_submission_requires_an_owner_and_validates_body() {
            let clock = Arc::new(FixedClock::new(NOW));
            let dir = tempfile::tempdir().unwrap();
            let db_path = dir.path().join("product.sqlite");
            let writer = open_writer(&clock, &db_path, 47);
            let (server, cert_dir, audit_dir) =
                start_product_control_server(Arc::clone(&clock), &db_path, &[]);
            let mut owner = connect_tls(&server, cert_dir.path(), "localhost");
            owner.enroll();

            // A non-owner session is refused before body parsing or storage.
            {
                server.shared.sessions.execute_for_test(&format!(
                    "UPDATE device_sessions SET role = 'member' WHERE session_id = '{}'",
                    owner.session_id
                ));
            }
            let (status, _, response) =
                owner.send_raw("POST", "/api/v1/projects/project-a/tasks", &[], b"not json");
            assert_eq!(status, 403);
            assert_eq!(
                serde_json::from_slice::<Value>(&response).unwrap(),
                json!({"error": "owner_required"})
            );
            {
                server.shared.sessions.execute_for_test(&format!(
                    "UPDATE device_sessions SET role = 'owner' WHERE session_id = '{}'",
                    owner.session_id
                ));
            }
            let (status, _, body) = owner.send_raw(
                "POST",
                "/api/v1/projects/project-a/tasks",
                &[],
                br#"{"task_id":"task-new","goal":"submit a bounded goal"}"#,
            );
            assert_eq!(status, 201, "{}", String::from_utf8_lossy(&body));
            let value: Value = serde_json::from_slice(&body).unwrap();
            assert_keys(&value, &PRODUCT_WRITE_RESPONSE_KEYS);
            assert_eq!(value["contract_version"], PRODUCT_API_CONTRACT_VERSION);
            assert_keys(&value["task"], &PRODUCT_TASK_KEYS);
            assert_eq!(value["task"]["task_id"], "task-new");
            assert_eq!(value["task"]["status"], "queued");
            assert_eq!(value["task"]["version"], 2);
            assert_eq!(value["task"]["step"], 0);
            let stored = writer.get_task("project-a", "task-new").unwrap();
            assert_eq!(stored.status, TaskStatus::Queued);
            assert_eq!(stored.version, 2);
            let impkeeper_storage::ReplayOutcome::Events(page) =
                writer.replay("project-a", "task-new", None).unwrap()
            else {
                panic!("expected replay events");
            };
            assert_eq!(page.events.len(), 2);
            assert_eq!(page.events[0].event_type, EventType::TaskCreated);
            assert_eq!(page.events[1].event_type, EventType::CheckpointSaved);

            // Duplicate id, a missing or malformed goal, forged bodies and query
            // parameters are refused; a missing goal is refused before storage.
            for (body_text, status_expected, error_expected) in [
                (
                    r#"{"task_id":"task-new","goal":"duplicate goal"}"#,
                    409,
                    "task_already_exists",
                ),
                (r#"{"task_id":"task-new"}"#, 400, "invalid_body"),
                (
                    r#"{"task_id":"task-new","task_id":"task-new-2","goal":"goal"}"#,
                    400,
                    "invalid_body",
                ),
                (
                    r#"{"task_id":"task-new","goal":"goal","goal":"other goal"}"#,
                    400,
                    "invalid_body",
                ),
                (r#"{"task_id":"bad id","goal":"goal"}"#, 400, "invalid_body"),
                (r#"{"task_id":"","goal":"goal"}"#, 400, "invalid_body"),
                (
                    r#"{"task_id":"task-x","goal":"goal","status":"completed"}"#,
                    400,
                    "invalid_body",
                ),
                (
                    r#"{"task_id":"task-x","goal":"goal","version":4}"#,
                    400,
                    "invalid_body",
                ),
                (r#"{}"#, 400, "invalid_body"),
                (r#"{"task_id":123,"goal":"goal"}"#, 400, "invalid_body"),
                (r#"not json"#, 400, "invalid_body"),
            ] {
                let (status, _, response) = owner.send_raw(
                    "POST",
                    "/api/v1/projects/project-a/tasks",
                    &[],
                    body_text.as_bytes(),
                );
                assert_eq!(status, status_expected, "body {body_text}");
                assert_eq!(
                    serde_json::from_slice::<Value>(&response).unwrap(),
                    json!({"error": error_expected}),
                    "body {body_text}"
                );
            }
            let (status, _, response) = owner.send_raw(
                "POST",
                "/api/v1/projects/project-a/tasks?force=1",
                &[],
                br#"{"task_id":"task-query","goal":"query fixture"}"#,
            );
            assert_eq!(status, 400);
            assert_eq!(
                serde_json::from_slice::<Value>(&response).unwrap(),
                json!({"error": "invalid_body"})
            );
            assert!(matches!(
                writer.get_task("project-a", "task-query"),
                Err(impkeeper_storage::error::StorageError::TaskNotFound { .. })
            ));
            assert!(matches!(
                writer.get_task("project-a", "task-new-2"),
                Err(impkeeper_storage::error::StorageError::TaskNotFound { .. })
            ));

            // Unauthorized project keeps the inherited denial.
            let (status, _, response) = owner.send_raw(
                "POST",
                "/api/v1/projects/project-c/tasks",
                &[],
                br#"{"task_id":"task-c"}"#,
            );
            assert_eq!(status, 403);
            assert_eq!(
                serde_json::from_slice::<Value>(&response).unwrap(),
                json!({"error": "project not allowed"})
            );

            server.shutdown();
            let audit = rusqlite::Connection::open(audit_dir.path().join("audit.db")).unwrap();
            let allowed: i64 = audit
                .query_row(
                    "SELECT COUNT(*) FROM audit_log WHERE action = 'remote_session' AND outcome = 'allowed' AND detail_json LIKE '%\"action\":\"submit\"%'",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(allowed, 1);
            for reason in [
                "owner_required",
                "invalid_body",
                "task_already_exists",
                "project_not_allowed",
            ] {
                let count: i64 = audit
                    .query_row(
                        "SELECT COUNT(*) FROM audit_log WHERE action = 'blocked_action' AND detail_json LIKE ?1",
                        [format!("%\"reason\":\"{reason}\"%")],
                        |row| row.get(0),
                    )
                    .unwrap();
                assert!(count >= 1, "missing audit reason {reason}");
            }
        }

        #[test]
        fn product_api_task_submission_requires_and_binds_goal_in_initial_checkpoint() {
            let clock = Arc::new(FixedClock::new(NOW));
            let dir = tempfile::tempdir().unwrap();
            let db_path = dir.path().join("product.sqlite");
            let writer = open_writer(&clock, &db_path, 61);
            let (server, cert_dir, audit_dir) =
                start_product_control_server(Arc::clone(&clock), &db_path, &[]);
            let mut owner = connect_tls(&server, cert_dir.path(), "localhost");
            owner.enroll();

            let goal = "Read the current project's report and cite src/validation.rs:27.";
            let body_text = json!({"task_id": "task-goal", "goal": goal}).to_string();
            let (status, _, body) = owner.send_raw(
                "POST",
                "/api/v1/projects/project-a/tasks",
                &[],
                body_text.as_bytes(),
            );
            assert_eq!(status, 201, "{}", String::from_utf8_lossy(&body));
            let value: Value = serde_json::from_slice(&body).unwrap();
            assert_keys(&value, &PRODUCT_WRITE_RESPONSE_KEYS);
            assert_eq!(value["contract_version"], PRODUCT_API_CONTRACT_VERSION);
            assert_keys(&value["task"], &PRODUCT_TASK_KEYS);
            assert_eq!(value["task"]["task_id"], "task-goal");
            assert_eq!(value["task"]["status"], "queued");
            assert_eq!(value["task"]["step"], 0);
            assert_eq!(value["task"]["version"], 2);
            assert_eq!(value["task"]["attempt"], 1);
            assert_eq!(value["task"]["wait_reason"], Value::Null);
            assert_eq!(value["task"]["updated_at"], NOW);
            assert!(
                !String::from_utf8_lossy(&body).contains(goal),
                "goal text must stay out of the submission response"
            );

            let stored = writer.get_task("project-a", "task-goal").unwrap();
            assert_eq!(stored.status, TaskStatus::Queued);
            assert_eq!(stored.version, 2);
            assert_eq!(stored.step, 0);
            let history = writer
                .list_checkpoint_history("project-a", "task-goal")
                .unwrap();
            assert_eq!(history.len(), 1);
            let checkpoint = &history[0];
            assert_eq!(checkpoint.version, 1);
            assert_eq!(checkpoint.step, 0);
            assert_eq!(checkpoint.state["goal"], goal);
            assert_eq!(checkpoint.state["step"], 0);
            assert_eq!(checkpoint.state["next_step"], "execute the bound goal");
            assert_eq!(checkpoint.state["schema_version"], 1);
            assert_eq!(checkpoint.state["progress"], json!([]));
            assert_eq!(checkpoint.state["remaining_work"], json!([]));
            assert_eq!(checkpoint.state["decisions"], json!([]));
            assert_eq!(checkpoint.state["dependencies"], json!([]));
            assert_eq!(checkpoint.state["artifacts"], json!([]));
            assert_eq!(checkpoint.state["verification"], json!([]));
            assert_eq!(
                checkpoint.state["usage"],
                json!({"estimated_tokens": 0, "estimated_cost_micros_eur": 0})
            );
            assert_eq!(checkpoint.state["pending_approvals"], json!([]));
            assert_eq!(checkpoint.state["external_effects"], json!([]));

            let impkeeper_storage::ReplayOutcome::Events(page) =
                writer.replay("project-a", "task-goal", None).unwrap()
            else {
                panic!("expected replay events");
            };
            assert_eq!(page.events.len(), 2);
            assert_eq!(page.events[0].event_type, EventType::TaskCreated);
            assert_eq!(page.events[0].state_version, 1);
            assert_eq!(page.events[1].event_type, EventType::CheckpointSaved);
            assert_eq!(page.events[1].state_version, 2);
            assert_eq!(
                page.events[1].payload,
                json!({"step": 0, "checkpoint_version": 1})
            );
            assert!(
                page.events
                    .iter()
                    .all(|event| !event.payload.to_string().contains(goal)),
                "goal text must stay out of stored event payloads"
            );

            // A maximum-length goal is accepted; a goal-less submission is
            // refused with `invalid_body` and writes nothing.
            let max_goal = "g".repeat(PRODUCT_MAX_GOAL_CHARS);
            let max_body = json!({"task_id": "task-max", "goal": max_goal}).to_string();
            let (status, _, body) = owner.send_raw(
                "POST",
                "/api/v1/projects/project-a/tasks",
                &[],
                max_body.as_bytes(),
            );
            assert_eq!(status, 201, "{}", String::from_utf8_lossy(&body));
            let value: Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(value["task"]["version"], 2);
            assert_eq!(
                writer
                    .list_checkpoint_history("project-a", "task-max")
                    .unwrap()
                    .len(),
                1
            );
            // Multi-byte and astral 512-code-point goals are accepted at the
            // code-point bound and stored unchanged; whitespace padding is also
            // stored unchanged (the goal is validated, not trimmed).
            let astral_max = "😀".repeat(PRODUCT_MAX_GOAL_CHARS);
            let multibyte_max = "é".repeat(PRODUCT_MAX_GOAL_CHARS);
            let padded = "  padded goal  ".to_string();
            let bidi = "goal \u{200e} text".to_string();
            for (task_id, goal_text) in [
                ("task-astral", astral_max.as_str()),
                ("task-multibyte", multibyte_max.as_str()),
                ("task-padded", padded.as_str()),
                ("task-bidi", bidi.as_str()),
            ] {
                let body_text = json!({"task_id": task_id, "goal": goal_text}).to_string();
                let (status, _, body) = owner.send_raw(
                    "POST",
                    "/api/v1/projects/project-a/tasks",
                    &[],
                    body_text.as_bytes(),
                );
                assert_eq!(status, 201, "{task_id}: {}", String::from_utf8_lossy(&body));
                let history = writer
                    .list_checkpoint_history("project-a", task_id)
                    .unwrap();
                assert_eq!(history.len(), 1);
                assert_eq!(history[0].state["goal"], goal_text);
            }
            assert_eq!(astral_max.chars().count(), PRODUCT_MAX_GOAL_CHARS);
            assert_eq!(astral_max.len(), PRODUCT_MAX_GOAL_CHARS * 4);
            assert_eq!(multibyte_max.chars().count(), PRODUCT_MAX_GOAL_CHARS);
            assert_eq!(multibyte_max.len(), PRODUCT_MAX_GOAL_CHARS * 2);
            for missing_goal in [
                r#"{"task_id":"task-plain"}"#,
                r#"{"task_id":"task-plain","goal":null}"#,
                r#"{"task_id":"task-plain","goal":""}"#,
            ] {
                let (status, _, body) = owner.send_raw(
                    "POST",
                    "/api/v1/projects/project-a/tasks",
                    &[],
                    missing_goal.as_bytes(),
                );
                assert_eq!(
                    status,
                    400,
                    "{missing_goal}: {}",
                    String::from_utf8_lossy(&body)
                );
                assert_eq!(
                    serde_json::from_slice::<Value>(&body).unwrap(),
                    json!({"error": "invalid_body"})
                );
            }
            assert!(matches!(
                writer.get_task("project-a", "task-plain"),
                Err(impkeeper_storage::error::StorageError::TaskNotFound { .. })
            ));
            assert!(matches!(
                writer.list_checkpoint_history("project-a", "task-plain"),
                Err(impkeeper_storage::error::StorageError::TaskNotFound { .. })
            ));

            server.shutdown();
            // Allowed-submission audit rows stay metadata-only and never carry
            // the goal text.
            let audit = rusqlite::Connection::open(audit_dir.path().join("audit.db")).unwrap();
            let mut stmt = audit
                .prepare("SELECT detail_json FROM audit_log WHERE action = 'remote_session' AND outcome = 'allowed'")
                .unwrap();
            let details: Vec<String> = stmt
                .query_map([], |row| row.get(0))
                .unwrap()
                .map(Result::unwrap)
                .collect();
            assert_eq!(details.len(), 6);
            assert!(
                details
                    .iter()
                    .all(|detail| detail.contains("\"action\":\"submit\""))
            );
            let accepted_goals = [
                goal,
                max_goal.as_str(),
                astral_max.as_str(),
                multibyte_max.as_str(),
                padded.as_str(),
                bidi.as_str(),
            ];
            assert!(details.iter().all(|detail| {
                accepted_goals
                    .iter()
                    .all(|accepted| !detail.contains(accepted))
            }));
            for entry in std::fs::read_dir(audit_dir.path()).unwrap() {
                let path = entry.unwrap().path();
                let bytes = std::fs::read(&path).unwrap_or_default();
                for accepted in accepted_goals {
                    assert!(!String::from_utf8_lossy(&bytes).contains(accepted));
                }
            }
        }

        #[test]
        fn product_api_task_submission_rejects_invalid_and_redacted_goals_without_writes() {
            const CANARY: &str = "CANARY_PRODUCT_GOAL_WP13_4D8A";
            let clock = Arc::new(FixedClock::new(NOW));
            let dir = tempfile::tempdir().unwrap();
            let db_path = dir.path().join("product.sqlite");
            let writer = open_writer(&clock, &db_path, 71);
            let (server, cert_dir, audit_dir) =
                start_product_control_server(Arc::clone(&clock), &db_path, &[CANARY]);
            let mut owner = connect_tls(&server, cert_dir.path(), "localhost");
            owner.enroll();

            let overlong = "x".repeat(PRODUCT_MAX_GOAL_CHARS + 1);
            let canary_goal = format!("report the {CANARY} value");
            // Positive control: the configured redactor changes a canary goal,
            // so the refusal below is the fail-closed goal-binding guard.
            let redactor = Redactor::new(vec![CANARY.to_string()]).unwrap();
            assert_ne!(
                redactor.redact_json(&json!({"goal": canary_goal})).unwrap(),
                json!({"goal": canary_goal})
            );
            for goal_value in [
                json!(""),
                json!("   "),
                json!("\u{00a0}"),
                json!("\u{3000}"),
                json!("\u{feff}"),
                json!(overlong),
                json!("line\nbreak"),
                json!("tab\tgoal"),
                json!("carriage\rreturn"),
                json!("del\u{007f}goal"),
                json!("c1\u{0085}goal"),
                json!("line\u{2028}separator"),
                json!("paragraph\u{2029}separator"),
                json!("😀".repeat(PRODUCT_MAX_GOAL_CHARS + 1)),
                json!("é".repeat(PRODUCT_MAX_GOAL_CHARS + 1)),
                json!(null),
                json!(42),
                json!(["goal"]),
                json!(canary_goal),
            ] {
                let body_text = json!({"task_id": "task-bad", "goal": goal_value}).to_string();
                let (status, _, response) = owner.send_raw(
                    "POST",
                    "/api/v1/projects/project-a/tasks",
                    &[],
                    body_text.as_bytes(),
                );
                assert_eq!(
                    status,
                    400,
                    "goal {goal_value}: {}",
                    String::from_utf8_lossy(&response)
                );
                assert_eq!(
                    serde_json::from_slice::<Value>(&response).unwrap(),
                    json!({"error": "invalid_body"}),
                    "goal {goal_value}"
                );
                assert!(matches!(
                    writer.get_task("project-a", "task-bad"),
                    Err(impkeeper_storage::error::StorageError::TaskNotFound { .. })
                ));
            }
            // A missing goal key, unknown key and non-empty query are refused
            // before any write as well.
            for body_text in [
                r#"{"task_id":"task-bad"}"#,
                r#"{"task_id":"task-bad","goal":"valid goal","extra":1}"#,
            ] {
                let (status, _, response) = owner.send_raw(
                    "POST",
                    "/api/v1/projects/project-a/tasks",
                    &[],
                    body_text.as_bytes(),
                );
                assert_eq!(status, 400, "{body_text}");
                assert_eq!(
                    serde_json::from_slice::<Value>(&response).unwrap(),
                    json!({"error": "invalid_body"})
                );
            }
            let query_body = json!({"task_id": "task-bad", "goal": "valid goal"}).to_string();
            let (status, _, response) = owner.send_raw(
                "POST",
                "/api/v1/projects/project-a/tasks?extra=1",
                &[],
                query_body.as_bytes(),
            );
            assert_eq!(status, 400);
            assert_eq!(
                serde_json::from_slice::<Value>(&response).unwrap(),
                json!({"error": "invalid_body"})
            );
            let conn = rusqlite::Connection::open(&db_path).unwrap();
            let tasks: i64 = conn
                .query_row("SELECT COUNT(*) FROM tasks", [], |row| row.get(0))
                .unwrap();
            assert_eq!(tasks, 0);
            let checkpoints: i64 = conn
                .query_row("SELECT COUNT(*) FROM checkpoint_history", [], |row| {
                    row.get(0)
                })
                .unwrap();
            assert_eq!(checkpoints, 0);
            server.shutdown();
            for entry in std::fs::read_dir(dir.path()).unwrap() {
                let path = entry.unwrap().path();
                let bytes = std::fs::read(&path).unwrap_or_default();
                assert!(
                    !String::from_utf8_lossy(&bytes).contains(CANARY),
                    "canary goal reached database storage {path:?}"
                );
            }
            for entry in std::fs::read_dir(audit_dir.path()).unwrap() {
                let path = entry.unwrap().path();
                let bytes = std::fs::read(&path).unwrap_or_default();
                assert!(
                    !String::from_utf8_lossy(&bytes).contains(CANARY),
                    "canary goal reached audit storage {path:?}"
                );
            }
        }

        #[test]
        fn product_api_task_controls_match_fixed_labels_and_audit() {
            const CANARY: &str = "CANARY_PRODUCT_CONTROL_WP13_7F21";
            let clock = Arc::new(FixedClock::new(NOW));
            let dir = tempfile::tempdir().unwrap();
            let db_path = dir.path().join("product.sqlite");
            let mut writer = open_writer(&clock, &db_path, 53);
            writer
                .create_task("project-b", "task-b", clock.as_ref(), &Redactor::empty())
                .unwrap();
            writer
                .create_task(
                    "project-a",
                    "task-no-checkpoint",
                    clock.as_ref(),
                    &Redactor::empty(),
                )
                .unwrap();
            let (server, cert_dir, audit_dir) =
                start_product_control_server(Arc::clone(&clock), &db_path, &[CANARY]);
            let mut owner = connect_tls(&server, cert_dir.path(), "localhost");
            owner.enroll();

            let submit = |owner: &mut TlsClient, task: &str| -> Value {
                let body_text =
                    json!({"task_id": task, "goal": "fixture goal for control"}).to_string();
                let (status, _, body) = owner.send_raw(
                    "POST",
                    "/api/v1/projects/project-a/tasks",
                    &[],
                    body_text.as_bytes(),
                );
                assert_eq!(
                    status,
                    201,
                    "submit {task}: {}",
                    String::from_utf8_lossy(&body)
                );
                let value: Value = serde_json::from_slice(&body).unwrap();
                assert_keys(&value, &PRODUCT_WRITE_RESPONSE_KEYS);
                value["task"].clone()
            };
            let control = |owner: &mut TlsClient,
                           task: &str,
                           action: &str,
                           expected: u32|
             -> (u16, Value, Vec<u8>) {
                let body_text = json!({"action": action, "expected_version": expected}).to_string();
                let (status, _, body) = owner.send_raw(
                    "POST",
                    &format!("/api/v1/projects/project-a/tasks/{task}/control"),
                    &[],
                    body_text.as_bytes(),
                );
                let value: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
                (status, value, body)
            };

            // stop: queued -> stopped, then the same action is an invalid transition.
            let submitted = submit(&mut owner, "task-stop");
            assert_eq!(submitted["version"], 2);
            let (status, value, body) = control(&mut owner, "task-stop", "stop", 2);
            assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
            assert_keys(&value, &PRODUCT_WRITE_RESPONSE_KEYS);
            assert_keys(&value["task"], &PRODUCT_TASK_KEYS);
            assert_eq!(value["contract_version"], PRODUCT_API_CONTRACT_VERSION);
            assert_eq!(value["task"]["status"], "stopped");
            assert_eq!(value["task"]["version"], 3);
            assert!(value["task"]["wait_reason"].is_null());
            assert!(value["task"]["next_eligible_at"].is_null());
            let stored = writer.get_task("project-a", "task-stop").unwrap();
            assert_eq!(stored.status, TaskStatus::Stopped);
            assert_eq!(stored.version, 3);
            let impkeeper_storage::ReplayOutcome::Events(page) =
                writer.replay("project-a", "task-stop", None).unwrap()
            else {
                panic!("expected replay events");
            };
            assert_eq!(
                page.events
                    .iter()
                    .filter(|event| event.event_type == EventType::TaskStatusChanged)
                    .count(),
                1
            );
            let (status, value, _) = control(&mut owner, "task-stop", "stop", 3);
            assert_eq!(status, 409);
            assert_eq!(value, json!({"error": "invalid_transition"}));

            // Resuming a stopped goal-bearing task uses its retained step-0
            // checkpoint; a legacy stored goal-less task without a retained
            // checkpoint still fails closed with `missing_checkpoint`.
            let (status, value, body) = control(&mut owner, "task-stop", "resume", 3);
            assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
            assert_eq!(value["task"]["status"], "queued");
            assert_eq!(value["task"]["version"], 4);
            let (status, value, _) = control(&mut owner, "task-no-checkpoint", "stop", 1);
            assert_eq!(status, 200);
            assert_eq!(value["task"]["status"], "stopped");
            let (status, value, _) = control(&mut owner, "task-no-checkpoint", "resume", 2);
            assert_eq!(status, 409);
            assert_eq!(value, json!({"error": "missing_checkpoint"}));

            // cancel: queued -> cancelled; stale version conflicts, terminal retry is invalid.
            submit(&mut owner, "task-cancel");
            let (status, value, _) = control(&mut owner, "task-cancel", "cancel", 2);
            assert_eq!(status, 200);
            assert_keys(&value, &PRODUCT_WRITE_RESPONSE_KEYS);
            assert_keys(&value["task"], &PRODUCT_TASK_KEYS);
            assert_eq!(value["task"]["status"], "cancelled");
            assert_eq!(value["task"]["version"], 3);
            let (status, value, _) = control(&mut owner, "task-cancel", "cancel", 2);
            assert_eq!(status, 409);
            assert_eq!(value, json!({"error": "version_conflict"}));
            let (status, value, _) = control(&mut owner, "task-cancel", "cancel", 3);
            assert_eq!(status, 409);
            assert_eq!(value, json!({"error": "invalid_transition"}));

            // Resuming a paused task with a retained checkpoint; the stored
            // checkpoint carries the canary (positive control) and it never
            // appears in the response or audit log.
            writer
                .create_task(
                    "project-a",
                    "task-resume",
                    clock.as_ref(),
                    &Redactor::empty(),
                )
                .unwrap();
            let (_, paused) = writer
                .pause_task_with_checkpoint(
                    "project-a",
                    "task-resume",
                    1,
                    1,
                    &json!({"goal": "resume fixture", "note": CANARY}),
                    clock.as_ref(),
                    &Redactor::empty(),
                )
                .unwrap();
            let (status, value, body) =
                control(&mut owner, "task-resume", "resume", paused.version);
            assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
            assert_keys(&value, &PRODUCT_WRITE_RESPONSE_KEYS);
            assert_keys(&value["task"], &PRODUCT_TASK_KEYS);
            assert_eq!(value["task"]["status"], "queued");
            assert_eq!(value["task"]["version"], paused.version + 1);
            assert!(!String::from_utf8_lossy(&body).contains(CANARY));
            let stored = writer.get_task("project-a", "task-resume").unwrap();
            assert_eq!(stored.status, TaskStatus::Queued);
            assert_eq!(stored.version, paused.version + 1);

            // An active emergency stop blocks resume through the fixed label.
            writer
                .create_task(
                    "project-a",
                    "task-emergency",
                    clock.as_ref(),
                    &Redactor::empty(),
                )
                .unwrap();
            let (_, paused_stop) = writer
                .pause_task_with_checkpoint(
                    "project-a",
                    "task-emergency",
                    1,
                    1,
                    &json!({"goal": "emergency fixture"}),
                    clock.as_ref(),
                    &Redactor::empty(),
                )
                .unwrap();
            writer
                .activate_emergency_stop("owner-cli", clock.as_ref())
                .unwrap();
            let (status, value, _) =
                control(&mut owner, "task-emergency", "resume", paused_stop.version);
            assert_eq!(status, 409);
            assert_eq!(value, json!({"error": "emergency_stop_active"}));
            let stored = writer.get_task("project-a", "task-emergency").unwrap();
            assert_eq!(stored.status, TaskStatus::Paused);
            assert_eq!(stored.version, paused_stop.version);

            // Unknown and foreign-project tasks are indistinguishable; malformed
            // bodies and unsupported actions keep the fixed invalid_body label.
            for target in ["task-missing", "task-b"] {
                let (status, value, _) = control(&mut owner, target, "stop", 1);
                assert_eq!(status, 404, "target {target}");
                assert_eq!(value, json!({"error": "not_found"}));
            }
            for (action, expected) in [("steer", 1u32), ("stop", 0), ("stop", 1_000_001)] {
                let (status, value, _) = control(&mut owner, "task-cancel", action, expected);
                assert_eq!(status, 400, "action {action} expected {expected}");
                assert_eq!(value, json!({"error": "invalid_body"}));
            }
            let (status, _, body) = owner.send_raw(
                "POST",
                "/api/v1/projects/project-a/tasks/task-cancel/control",
                &[],
                br#"{"action":"cancel","expected_version":2,"step":9}"#,
            );
            assert_eq!(status, 400);
            assert_eq!(
                serde_json::from_slice::<Value>(&body).unwrap(),
                json!({"error": "invalid_body"})
            );
            let (status, _, body) = owner.send_raw(
                "POST",
                "/api/v1/projects/project-a/tasks/task-cancel/control?x=1",
                &[],
                br#"{"action":"cancel","expected_version":2}"#,
            );
            assert_eq!(status, 400);
            assert_eq!(
                serde_json::from_slice::<Value>(&body).unwrap(),
                json!({"error": "invalid_body"})
            );
            let oversized = "a".repeat(65);
            for target in ["bad!id", oversized.as_str()] {
                let (status, value, _) = control(&mut owner, target, "stop", 1);
                assert_eq!(status, 400, "path target {target}");
                assert_eq!(value, json!({"error": "invalid_body"}));
            }

            // The audit trail records allowed actions and fixed denial reasons
            // without ever storing the canary value.
            server.shutdown();
            let audit = rusqlite::Connection::open(audit_dir.path().join("audit.db")).unwrap();
            for action in ["submit", "stop", "cancel", "resume"] {
                let count: i64 = audit
                    .query_row(
                        "SELECT COUNT(*) FROM audit_log WHERE action = 'remote_session' AND outcome = 'allowed' AND detail_json LIKE ?1",
                        [format!("%\"action\":\"{action}\"%")],
                        |row| row.get(0),
                    )
                    .unwrap();
                assert!(count >= 1, "missing allowed audit action {action}");
            }
            for reason in [
                "invalid_transition",
                "missing_checkpoint",
                "version_conflict",
                "emergency_stop_active",
                "not_found",
                "invalid_body",
            ] {
                let count: i64 = audit
                    .query_row(
                        "SELECT COUNT(*) FROM audit_log WHERE action = 'blocked_action' AND detail_json LIKE ?1",
                        [format!("%\"reason\":\"{reason}\"%")],
                        |row| row.get(0),
                    )
                    .unwrap();
                assert!(count >= 1, "missing denial audit reason {reason}");
            }
            let mut stmt = audit.prepare("SELECT detail_json FROM audit_log").unwrap();
            let details: Vec<String> = stmt
                .query_map([], |row| row.get(0))
                .unwrap()
                .map(Result::unwrap)
                .collect();
            assert!(details.iter().all(|detail| !detail.contains(CANARY)));
            let submit_detail: String = audit
                .query_row(
                    "SELECT detail_json FROM audit_log WHERE action = 'remote_session' AND outcome = 'allowed' AND detail_json LIKE '%\"action\":\"submit\"%' ORDER BY seq ASC LIMIT 1",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            let submit_detail: Value = serde_json::from_str(&submit_detail).unwrap();
            assert!(
                submit_detail
                    .as_object()
                    .is_some_and(|object| object.len() == 2
                        && object.contains_key("task_id")
                        && object.contains_key("action"))
            );
            let mut stored_canary = false;
            for entry in std::fs::read_dir(dir.path()).unwrap() {
                let path = entry.unwrap().path();
                if path
                    .file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| name.starts_with("product.sqlite"))
                {
                    let bytes = std::fs::read(&path).unwrap_or_default();
                    if String::from_utf8_lossy(&bytes).contains(CANARY) {
                        stored_canary = true;
                    }
                }
            }
            assert!(
                stored_canary,
                "positive control: the stored checkpoint carries the canary"
            );
            for entry in std::fs::read_dir(audit_dir.path()).unwrap() {
                let path = entry.unwrap().path();
                let bytes = std::fs::read(&path).unwrap_or_default();
                assert!(
                    !String::from_utf8_lossy(&bytes).contains(CANARY),
                    "canary found in audit storage {path:?}"
                );
            }
        }

        #[test]
        fn product_api_write_routes_fail_closed_without_control_source() {
            let clock = Arc::new(FixedClock::new(NOW));
            let dir = tempfile::tempdir().unwrap();
            let db_path = dir.path().join("product.sqlite");
            let db = open_writer(&clock, &db_path, 59);
            let (server, cert_dir, audit_dir) = start_product_server_with_scope(
                Arc::clone(&clock),
                Arc::new(StorageProductData::new(db)),
                &[],
                vec!["project-a".into()],
                false,
            );
            let mut owner = connect_tls(&server, cert_dir.path(), "localhost");
            owner.enroll();
            let (status, _, body) = owner.send_raw(
                "POST",
                "/api/v1/projects/project-a/tasks",
                &[],
                br#"{"task_id":"task-no-source","goal":"valid goal"}"#,
            );
            assert_eq!(status, 503, "{}", String::from_utf8_lossy(&body));
            assert_eq!(
                serde_json::from_slice::<Value>(&body).unwrap(),
                json!({"error": "source_unavailable"})
            );
            // The product-data server never falls back to the fixture control.
            let (status, _, body) = owner.send_raw(
                "POST",
                "/api/v1/projects/project-a/tasks/task-1/control",
                &[],
                br#"{"action":"stop","expected_version":1}"#,
            );
            assert_eq!(status, 503, "{}", String::from_utf8_lossy(&body));
            assert_eq!(
                serde_json::from_slice::<Value>(&body).unwrap(),
                json!({"error": "source_unavailable"})
            );
            let (status, _, body) = owner.send_raw(
                "POST",
                "/api/v1/projects/project-a/tasks/task-1/steer",
                &[],
                br#"{"expected_version":1,"from_step":0,"invalidated_steps":[0],"invalidated_approvals":[]}"#,
            );
            assert_eq!(status, 503, "{}", String::from_utf8_lossy(&body));
            assert_eq!(
                serde_json::from_slice::<Value>(&body).unwrap(),
                json!({"error": "source_unavailable"})
            );
            let (status, _, body) = owner.send_raw("POST", "/api/v1/emergency-stop", &[], b"{}");
            assert_eq!(status, 503, "{}", String::from_utf8_lossy(&body));
            assert_eq!(
                serde_json::from_slice::<Value>(&body).unwrap(),
                json!({"error": "source_unavailable"})
            );
            let (status, _, body) = owner.send_raw(
                "POST",
                "/api/v1/emergency-stop/release",
                &[],
                br#"{"expected_version":1,"selected":[]}"#,
            );
            assert_eq!(status, 503, "{}", String::from_utf8_lossy(&body));
            assert_eq!(
                serde_json::from_slice::<Value>(&body).unwrap(),
                json!({"error": "source_unavailable"})
            );
            server.shutdown();
            let audit = rusqlite::Connection::open(audit_dir.path().join("audit.db")).unwrap();
            let count: i64 = audit
                .query_row(
                    "SELECT COUNT(*) FROM audit_log WHERE action = 'blocked_action' AND detail_json LIKE '%\"reason\":\"source_unavailable\"%'",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(count, 5);
        }

        #[test]
        fn product_api_fixture_server_has_no_product_write_routes() {
            let clock = Arc::new(FixedClock::new(NOW));
            let (server, cert_dir, _audit_dir) = start_tls(Arc::clone(&clock));
            let mut owner = connect_tls(&server, cert_dir.path(), "localhost");
            owner.enroll();
            for (path, body) in [
                ("/api/v1/emergency-stop", "{}"),
                (
                    "/api/v1/emergency-stop/release",
                    r#"{"expected_version":1,"selected":[]}"#,
                ),
                (
                    "/api/v1/projects/project-a/tasks/task-1/steer",
                    r#"{"expected_version":1,"from_step":0,"invalidated_steps":[0],"invalidated_approvals":[]}"#,
                ),
            ] {
                let (status, _, response) = owner.send_raw("POST", path, &[], body.as_bytes());
                assert_eq!(status, 404, "fixture server path {path}");
                assert_eq!(
                    serde_json::from_slice::<Value>(&response).unwrap(),
                    json!({"error": "not found"}),
                    "fixture server path {path}"
                );
            }
            // The in-memory fixture control route keeps its unchanged surface.
            let (status, _, response) = owner.send_raw(
                "POST",
                "/api/v1/projects/project-a/tasks/task-1/control",
                &[],
                br#"{"action":"resume","expected_version":1}"#,
            );
            assert_eq!(status, 200);
            assert_eq!(
                serde_json::from_slice::<Value>(&response).unwrap(),
                json!({"accepted": true})
            );
            server.shutdown();
        }

        #[test]
        fn product_api_steering_records_versioned_steering_and_fixed_labels() {
            const CANARY: &str = "CANARY_PRODUCT_STEER_WP13_4A90";
            let clock = Arc::new(FixedClock::new(NOW));
            let dir = tempfile::tempdir().unwrap();
            let db_path = dir.path().join("product.sqlite");
            let mut writer = open_writer(&clock, &db_path, 61);
            writer
                .create_task(
                    "project-a",
                    "task-steer",
                    clock.as_ref(),
                    &Redactor::empty(),
                )
                .unwrap();
            writer
                .create_task("project-a", "task-note", clock.as_ref(), &Redactor::empty())
                .unwrap();
            writer
                .create_task("project-a", "task-done", clock.as_ref(), &Redactor::empty())
                .unwrap();
            writer
                .cancel_task(
                    "project-a",
                    "task-done",
                    1,
                    clock.as_ref(),
                    &Redactor::empty(),
                )
                .unwrap();
            writer
                .create_task("project-b", "task-b", clock.as_ref(), &Redactor::empty())
                .unwrap();
            let (server, cert_dir, audit_dir) =
                start_product_control_server(Arc::clone(&clock), &db_path, &[CANARY]);
            let mut owner = connect_tls(&server, cert_dir.path(), "localhost");
            owner.enroll();

            // A non-owner session is refused before body parsing or storage.
            {
                server.shared.sessions.execute_for_test(&format!(
                    "UPDATE device_sessions SET role = 'member' WHERE session_id = '{}'",
                    owner.session_id
                ));
            }
            let (status, _, body) = owner.send_raw(
                "POST",
                "/api/v1/projects/project-a/tasks/task-steer/steer",
                &[],
                b"not json",
            );
            assert_eq!(status, 403);
            assert_eq!(
                serde_json::from_slice::<Value>(&body).unwrap(),
                json!({"error": "owner_required"})
            );
            {
                server.shared.sessions.execute_for_test(&format!(
                    "UPDATE device_sessions SET role = 'owner' WHERE session_id = '{}'",
                    owner.session_id
                ));
            }

            // Anonymous and revoked sessions are rejected on the new route.
            let mut anonymous = connect_tls(&server, cert_dir.path(), "localhost");
            let anonymous_body =
                br#"{"expected_version":1,"from_step":0,"invalidated_steps":[0],"invalidated_approvals":[]}"#;
            let (status, _, _) = anonymous.send_raw(
                "POST",
                "/api/v1/projects/project-a/tasks/task-steer/steer",
                &[],
                anonymous_body,
            );
            assert_eq!(status, 401);
            {
                server.shared.sessions.execute_for_test(&format!(
                    "UPDATE device_sessions SET revoked = 1 WHERE session_id = '{}'",
                    owner.session_id
                ));
            }
            let (status, _, _) = owner.send_raw(
                "POST",
                "/api/v1/projects/project-a/tasks/task-steer/steer",
                &[],
                anonymous_body,
            );
            assert_eq!(status, 401);
            {
                server.shared.sessions.execute_for_test(&format!(
                    "UPDATE device_sessions SET revoked = 0 WHERE session_id = '{}'",
                    owner.session_id
                ));
            }

            let steer =
                |owner: &mut TlsClient, target: &str, body: &str| -> (u16, Value, Vec<u8>) {
                    let (status, _, body) = owner.send_raw(
                        "POST",
                        &format!("/api/v1/projects/project-a/tasks/{target}/steer"),
                        &[],
                        body.as_bytes(),
                    );
                    let value: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
                    (status, value, body)
                };

            // A valid steering records the row and event; the canary note is
            // redacted before storage and never reaches the response.
            let valid = json!({
                "expected_version": 1,
                "from_step": 2,
                "invalidated_steps": [2, 3],
                "invalidated_approvals": ["approval-1", "approval:2"],
                "note": format!("steer note {CANARY}"),
            })
            .to_string();
            let (status, value, body) = steer(&mut owner, "task-steer", &valid);
            assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
            assert_keys(&value, &PRODUCT_WRITE_RESPONSE_KEYS);
            assert_keys(&value["task"], &PRODUCT_TASK_KEYS);
            assert_eq!(value["contract_version"], PRODUCT_API_CONTRACT_VERSION);
            assert_eq!(value["task"]["task_id"], "task-steer");
            assert_eq!(value["task"]["status"], "queued");
            assert_eq!(value["task"]["version"], 2);
            assert!(!String::from_utf8_lossy(&body).contains(CANARY));
            let stored = writer.get_task("project-a", "task-steer").unwrap();
            assert_eq!(stored.version, 2);
            assert_eq!(stored.steering_version, 1);
            let record = writer
                .latest_steering("project-a", "task-steer")
                .unwrap()
                .expect("steering record");
            assert_eq!(record.version, 1);
            assert_eq!(record.from_step, 2);
            assert_eq!(record.invalidated_steps, vec![2, 3]);
            assert_eq!(
                record.invalidated_approvals,
                vec!["approval-1".to_string(), "approval:2".to_string()]
            );
            let stored_note = record.note.expect("stored note");
            assert!(stored_note.contains("[REDACTED]"), "note {stored_note}");
            assert!(!stored_note.contains(CANARY));
            let impkeeper_storage::ReplayOutcome::Events(page) =
                writer.replay("project-a", "task-steer", None).unwrap()
            else {
                panic!("expected replay events");
            };
            let steered: Vec<_> = page
                .events
                .iter()
                .filter(|event| event.event_type == EventType::TaskSteered)
                .collect();
            assert_eq!(steered.len(), 1);
            assert_eq!(steered[0].payload["from_step"], 2);
            assert_eq!(steered[0].payload["invalidated_steps"], json!([2, 3]));
            assert!(!steered[0].payload.to_string().contains(CANARY));
            assert!(
                !page
                    .events
                    .iter()
                    .any(|event| event.payload.to_string().contains(CANARY))
            );

            // A note-only steering with a later clock records updated_at.
            clock.set(NOW + 5);
            let (status, value, body) = steer(
                &mut owner,
                "task-note",
                &json!({
                    "expected_version": 1,
                    "from_step": 0,
                    "invalidated_steps": [],
                    "invalidated_approvals": [],
                    "note": "refresh the failing test scope",
                })
                .to_string(),
            );
            assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
            assert_keys(&value, &PRODUCT_WRITE_RESPONSE_KEYS);
            assert_keys(&value["task"], &PRODUCT_TASK_KEYS);
            assert_eq!(value["task"]["version"], 2);
            assert_eq!(value["task"]["updated_at"], NOW + 5);

            // Stale expected_version conflicts; terminal tasks are invalid.
            let (status, value, _) = steer(
                &mut owner,
                "task-steer",
                &json!({
                    "expected_version": 1,
                    "from_step": 0,
                    "invalidated_steps": [0],
                    "invalidated_approvals": [],
                })
                .to_string(),
            );
            assert_eq!(status, 409);
            assert_eq!(value, json!({"error": "version_conflict"}));
            let (status, value, _) = steer(
                &mut owner,
                "task-done",
                &json!({
                    "expected_version": 2,
                    "from_step": 0,
                    "invalidated_steps": [0],
                    "invalidated_approvals": [],
                })
                .to_string(),
            );
            assert_eq!(status, 409);
            assert_eq!(value, json!({"error": "invalid_transition"}));

            // Unknown and foreign-project tasks answer the same 404 without an oracle.
            for target in ["task-missing", "task-b"] {
                let (status, value, _) = steer(
                    &mut owner,
                    target,
                    &json!({
                        "expected_version": 1,
                        "from_step": 0,
                        "invalidated_steps": [0],
                        "invalidated_approvals": [],
                    })
                    .to_string(),
                );
                assert_eq!(status, 404, "target {target}");
                assert_eq!(value, json!({"error": "not_found"}));
            }

            // Malformed, forged and out-of-range bodies keep the fixed
            // invalid_body label and write no steering row.
            let oversized_note = "a".repeat(257);
            let oversized_approval = "a".repeat(65);
            let seventeen_steps: Vec<i64> = (0..17).collect();
            let seventeen_approvals: Vec<String> =
                (0..17).map(|n| format!("approval-{n}")).collect();
            let mut invalid_bodies = vec![
                "not json".to_string(),
                json!({
                    "expected_version": 2,
                    "from_step": 0,
                    "invalidated_steps": [],
                    "invalidated_approvals": [],
                })
                .to_string(),
                json!({
                    "expected_version": 2,
                    "from_step": 0,
                    "invalidated_steps": [0, 0],
                    "invalidated_approvals": [],
                })
                .to_string(),
                json!({
                    "expected_version": 2,
                    "from_step": 3,
                    "invalidated_steps": [2],
                    "invalidated_approvals": [],
                })
                .to_string(),
                json!({
                    "expected_version": 2,
                    "from_step": 0,
                    "invalidated_steps": [0],
                    "invalidated_approvals": [],
                    "note": "",
                })
                .to_string(),
                json!({
                    "expected_version": 2,
                    "from_step": 0,
                    "invalidated_steps": [],
                    "invalidated_approvals": [],
                    "note": "bad\nnote",
                })
                .to_string(),
                json!({
                    "expected_version": 2,
                    "from_step": 0,
                    "invalidated_steps": [],
                    "invalidated_approvals": [],
                    "note": oversized_note,
                })
                .to_string(),
                json!({
                    "expected_version": 2,
                    "from_step": 0,
                    "invalidated_steps": [0],
                    "invalidated_approvals": [],
                    "note": null,
                })
                .to_string(),
                json!({
                    "expected_version": 2,
                    "from_step": 0,
                    "invalidated_steps": [],
                    "invalidated_approvals": [oversized_approval],
                })
                .to_string(),
                json!({
                    "expected_version": 2,
                    "from_step": 0,
                    "invalidated_steps": seventeen_steps,
                    "invalidated_approvals": [],
                })
                .to_string(),
                json!({
                    "expected_version": 2,
                    "from_step": 0,
                    "invalidated_steps": [],
                    "invalidated_approvals": seventeen_approvals,
                })
                .to_string(),
                json!({
                    "expected_version": 2,
                    "from_step": 0,
                    "invalidated_steps": [],
                    "invalidated_approvals": ["bad approval"],
                })
                .to_string(),
                json!({
                    "expected_version": 0,
                    "from_step": 0,
                    "invalidated_steps": [0],
                    "invalidated_approvals": [],
                })
                .to_string(),
                json!({
                    "expected_version": 1_000_001,
                    "from_step": 0,
                    "invalidated_steps": [0],
                    "invalidated_approvals": [],
                })
                .to_string(),
                json!({
                    "expected_version": 2,
                    "from_step": -1,
                    "invalidated_steps": [],
                    "invalidated_approvals": [],
                    "note": "x",
                })
                .to_string(),
                json!({
                    "expected_version": 2,
                    "from_step": 1_000_001,
                    "invalidated_steps": [],
                    "invalidated_approvals": [],
                    "note": "x",
                })
                .to_string(),
                json!({
                    "expected_version": 2,
                    "from_step": 0,
                    "invalidated_steps": [0],
                    "invalidated_approvals": [],
                    "step": 1,
                })
                .to_string(),
                json!({
                    "expected_version": 2,
                    "from_step": 0,
                    "invalidated_steps": [0],
                })
                .to_string(),
            ];
            let query_body = json!({
                "expected_version": 2,
                "from_step": 0,
                "invalidated_steps": [0],
                "invalidated_approvals": [],
            })
            .to_string();
            let mut invalid: Vec<(String, &str)> =
                invalid_bodies.drain(..).map(|body| (body, "")).collect();
            invalid.push((query_body.clone(), "?x=1"));
            let oversized_id = "a".repeat(65);
            for target in ["bad!id", oversized_id.as_str()] {
                // Invalid path tokens are refused before body parsing.
                let (status, _, body) = owner.send_raw(
                    "POST",
                    &format!("/api/v1/projects/project-a/tasks/{target}/steer"),
                    &[],
                    query_body.as_bytes(),
                );
                assert_eq!(status, 400, "path target {target}");
                assert_eq!(
                    serde_json::from_slice::<Value>(&body).unwrap(),
                    json!({"error": "invalid_body"})
                );
            }
            for (body_text, query) in invalid {
                let path = format!("/api/v1/projects/project-a/tasks/task-steer/steer{query}");
                let (status, _, response) =
                    owner.send_raw("POST", &path, &[], body_text.as_bytes());
                assert_eq!(status, 400, "body {body_text} query {query}");
                assert_eq!(
                    serde_json::from_slice::<Value>(&response).unwrap(),
                    json!({"error": "invalid_body"}),
                    "body {body_text} query {query}"
                );
            }
            // Route validation precedes the storage lookup: an invalid body on
            // an unknown task answers `invalid_body`, not `not_found`.
            let (status, value, _) = steer(
                &mut owner,
                "task-missing",
                &json!({
                    "expected_version": 1,
                    "from_step": 0,
                    "invalidated_steps": [],
                    "invalidated_approvals": [],
                })
                .to_string(),
            );
            assert_eq!(status, 400);
            assert_eq!(value, json!({"error": "invalid_body"}));
            let unchanged = writer.get_task("project-a", "task-steer").unwrap();
            assert_eq!(unchanged.version, 2);
            assert_eq!(unchanged.steering_version, 1);
            assert_eq!(
                writer
                    .list_steering("project-a", "task-steer")
                    .unwrap()
                    .len(),
                1
            );
            assert_eq!(
                writer
                    .list_steering("project-a", "task-note")
                    .unwrap()
                    .len(),
                1
            );

            // An unauthorized project keeps the inherited denial.
            let (status, _, response) = owner.send_raw(
                "POST",
                "/api/v1/projects/project-c/tasks/task-steer/steer",
                &[],
                query_body.as_bytes(),
            );
            assert_eq!(status, 403);
            assert_eq!(
                serde_json::from_slice::<Value>(&response).unwrap(),
                json!({"error": "project not allowed"})
            );

            let unchanged = writer.get_task("project-a", "task-steer").unwrap();
            assert_eq!(unchanged.version, 2);
            assert_eq!(unchanged.steering_version, 1);

            server.shutdown();
            let audit = rusqlite::Connection::open(audit_dir.path().join("audit.db")).unwrap();
            let allowed: i64 = audit
                .query_row(
                    "SELECT COUNT(*) FROM audit_log WHERE action = 'remote_session' AND outcome = 'allowed' AND detail_json LIKE '%\"action\":\"steer\"%'",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(allowed, 2);
            let steer_detail: String = audit
                .query_row(
                    "SELECT detail_json FROM audit_log WHERE action = 'remote_session' AND outcome = 'allowed' AND detail_json LIKE '%\"action\":\"steer\"%' ORDER BY seq ASC LIMIT 1",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            let steer_detail: Value = serde_json::from_str(&steer_detail).unwrap();
            assert!(
                steer_detail
                    .as_object()
                    .is_some_and(|object| object.len() == 2
                        && object.get("task_id") == Some(&json!("task-steer"))
                        && object.get("action") == Some(&json!("steer")))
            );
            for reason in [
                "owner_required",
                "invalid_body",
                "not_found",
                "version_conflict",
                "invalid_transition",
                "project_not_allowed",
            ] {
                let count: i64 = audit
                    .query_row(
                        "SELECT COUNT(*) FROM audit_log WHERE action = 'blocked_action' AND detail_json LIKE ?1",
                        [format!("%\"reason\":\"{reason}\"%")],
                        |row| row.get(0),
                    )
                    .unwrap();
                assert!(count >= 1, "missing audit reason {reason}");
            }
            let mut stmt = audit.prepare("SELECT detail_json FROM audit_log").unwrap();
            let details: Vec<String> = stmt
                .query_map([], |row| row.get(0))
                .unwrap()
                .map(Result::unwrap)
                .collect();
            assert!(details.iter().all(|detail| !detail.contains(CANARY)));
            for entry in std::fs::read_dir(audit_dir.path()).unwrap() {
                let path = entry.unwrap().path();
                let bytes = std::fs::read(&path).unwrap_or_default();
                assert!(
                    !String::from_utf8_lossy(&bytes).contains(CANARY),
                    "canary found in audit storage {path:?}"
                );
            }
        }

        #[test]
        fn product_api_emergency_stop_activation_release_and_fixed_labels() {
            const CANARY: &str = "CANARY_PRODUCT_ESTOP_WP13_6B12";
            let clock = Arc::new(FixedClock::new(NOW));
            let dir = tempfile::tempdir().unwrap();
            let db_path = dir.path().join("product.sqlite");
            let mut writer = open_writer(&clock, &db_path, 67);
            for (project, task) in [
                ("project-a", "task-one"),
                ("project-a", "task-two"),
                ("project-a", "task-done"),
                ("project-a", "task.dot"),
                ("project-b", "task-b"),
            ] {
                writer
                    .create_task(project, task, clock.as_ref(), &Redactor::empty())
                    .unwrap();
            }
            writer
                .cancel_task(
                    "project-a",
                    "task-done",
                    1,
                    clock.as_ref(),
                    &Redactor::empty(),
                )
                .unwrap();
            // A stored checkpoint canary (positive control) must never reach
            // an emergency-stop response or the audit trail.
            writer
                .pause_task_with_checkpoint(
                    "project-a",
                    "task-two",
                    1,
                    1,
                    &json!({"goal": "emergency stop fixture", "note": CANARY}),
                    clock.as_ref(),
                    &Redactor::empty(),
                )
                .unwrap();
            let (server, cert_dir, audit_dir) =
                start_product_control_server(Arc::clone(&clock), &db_path, &[CANARY]);
            let mut owner = connect_tls(&server, cert_dir.path(), "localhost");
            owner.enroll();
            let device_id = {
                server
                    .shared
                    .sessions
                    .by_id(&owner.session_id)
                    .unwrap()
                    .unwrap()
                    .device_id
            };
            let actor = format!("remote:{device_id}");

            let activate = |owner: &mut TlsClient, body: &str| -> (u16, Value, Vec<u8>) {
                let (status, _, body) =
                    owner.send_raw("POST", "/api/v1/emergency-stop", &[], body.as_bytes());
                let value: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
                (status, value, body)
            };
            let release = |owner: &mut TlsClient, body: &str| -> (u16, Value, Vec<u8>) {
                let (status, _, body) = owner.send_raw(
                    "POST",
                    "/api/v1/emergency-stop/release",
                    &[],
                    body.as_bytes(),
                );
                let value: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
                (status, value, body)
            };

            // Anonymous and revoked sessions are rejected on the new routes.
            let mut anonymous = connect_tls(&server, cert_dir.path(), "localhost");
            let (status, _, _) = anonymous.send_raw("POST", "/api/v1/emergency-stop", &[], b"{}");
            assert_eq!(status, 401);
            {
                server.shared.sessions.execute_for_test(&format!(
                    "UPDATE device_sessions SET revoked = 1 WHERE session_id = '{}'",
                    owner.session_id
                ));
            }
            let (status, _, _) = owner.send_raw(
                "POST",
                "/api/v1/emergency-stop/release",
                &[],
                br#"{"expected_version":1,"selected":[]}"#,
            );
            assert_eq!(status, 401);
            {
                server.shared.sessions.execute_for_test(&format!(
                    "UPDATE device_sessions SET revoked = 0 WHERE session_id = '{}'",
                    owner.session_id
                ));
            }

            // Non-owner roles are refused; the stop stays inactive.
            {
                server.shared.sessions.execute_for_test(&format!(
                    "UPDATE device_sessions SET role = 'member' WHERE session_id = '{}'",
                    owner.session_id
                ));
            }
            let (status, value, _) = activate(&mut owner, "not json");
            assert_eq!(status, 403);
            assert_eq!(value, json!({"error": "owner_required"}));
            let (status, value, _) = release(
                &mut owner,
                &json!({"expected_version": 1, "selected": []}).to_string(),
            );
            assert_eq!(status, 403);
            assert_eq!(value, json!({"error": "owner_required"}));
            {
                server.shared.sessions.execute_for_test(&format!(
                    "UPDATE device_sessions SET role = 'owner' WHERE session_id = '{}'",
                    owner.session_id
                ));
            }
            assert!(!writer.emergency_stop_state().unwrap().active);

            // Malformed and non-empty-object activation bodies are refused.
            for body in ["not json", "[]", r#"{"x":1}"#, "null", ""] {
                let (status, value, _) = activate(&mut owner, body);
                assert_eq!(status, 400, "body {body}");
                assert_eq!(value, json!({"error": "invalid_body"}), "body {body}");
            }
            let (status, _, response) =
                owner.send_raw("POST", "/api/v1/emergency-stop?x=1", &[], b"{}");
            assert_eq!(status, 400);
            assert_eq!(
                serde_json::from_slice::<Value>(&response).unwrap(),
                json!({"error": "invalid_body"})
            );
            assert!(!writer.emergency_stop_state().unwrap().active);

            // A valid activation records the state, history and halted snapshot.
            let (status, value, body) = activate(&mut owner, "{}");
            assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
            assert_keys(&value, &["contract_version", "emergency_stop"]);
            assert_eq!(value["contract_version"], PRODUCT_API_CONTRACT_VERSION);
            assert_keys(&value["emergency_stop"], &PRODUCT_EMERGENCY_STOP_KEYS);
            assert_eq!(value["emergency_stop"]["active"], true);
            assert_eq!(value["emergency_stop"]["version"], 1);
            assert_eq!(value["emergency_stop"]["stop_epoch"], 1);
            assert_eq!(value["emergency_stop"]["last_actor"], actor);
            assert_eq!(value["emergency_stop"]["activated_at"], NOW);
            assert!(value["emergency_stop"]["released_at"].is_null());
            assert_eq!(value["emergency_stop"]["updated_at"], NOW);
            assert!(!String::from_utf8_lossy(&body).contains(CANARY));
            let state = writer.emergency_stop_state().unwrap();
            assert!(state.active);
            assert_eq!(state.version, 1);
            assert_eq!(state.stop_epoch, 1);
            let history = writer.emergency_stop_history().unwrap();
            assert_eq!(history.len(), 1);
            assert_eq!(history[0].action, "activated");
            assert_eq!(history[0].actor, actor);

            // A second activation is a guard refusal with the state unchanged.
            let (status, value, _) = activate(&mut owner, "{}");
            assert_eq!(status, 409);
            assert_eq!(value, json!({"error": "control_blocked"}));
            assert_eq!(writer.emergency_stop_state().unwrap().version, 1);

            // Release validation: stale version, malformed bodies and selection
            // rules answer their fixed labels without changing the state.
            let (status, value, _) = release(
                &mut owner,
                &json!({
                    "expected_version": 99,
                    "selected": [{"project_id": "project-a", "task_id": "task-one"}],
                })
                .to_string(),
            );
            assert_eq!(status, 409);
            assert_eq!(value, json!({"error": "version_conflict"}));
            // A dotted task token passes validation and reaches storage.
            let (status, value, _) = release(
                &mut owner,
                &json!({
                    "expected_version": 99,
                    "selected": [{"project_id": "project-a", "task_id": "task.dot"}],
                })
                .to_string(),
            );
            assert_eq!(status, 409);
            assert_eq!(value, json!({"error": "version_conflict"}));
            let oversized_token = "a".repeat(129);
            let oversized_selection: Vec<Value> = (0..65)
                .map(|n| json!({"project_id": "project-a", "task_id": format!("task-{n}")}))
                .collect();
            let mut invalid_release = vec![
                "not json".to_string(),
                json!({
                    "expected_version": 1,
                    "selected": [
                        {"project_id": "project-a", "task_id": "task-one"},
                        {"project_id": "project-a", "task_id": "task-one"},
                    ],
                })
                .to_string(),
                json!({"expected_version": 1}).to_string(),
                json!({
                    "expected_version": 1,
                    "selected": [{"project_id": "project-a"}],
                })
                .to_string(),
                json!({
                    "expected_version": 1,
                    "selected": [],
                    "extra": 1,
                })
                .to_string(),
                json!({
                    "expected_version": 0,
                    "selected": [],
                })
                .to_string(),
                json!({
                    "expected_version": 1_000_001,
                    "selected": [],
                })
                .to_string(),
                json!({
                    "expected_version": 1,
                    "selected": oversized_selection,
                })
                .to_string(),
                json!({
                    "expected_version": 1,
                    "selected": [{"project_id": "project a", "task_id": "task-one"}],
                })
                .to_string(),
                json!({
                    "expected_version": 1,
                    "selected": [{"project_id": "project-a", "task_id": oversized_token}],
                })
                .to_string(),
            ];
            for body_text in invalid_release.drain(..) {
                let (status, value, _) = release(&mut owner, &body_text);
                assert_eq!(status, 400, "body {body_text}");
                assert_eq!(value, json!({"error": "invalid_body"}), "body {body_text}");
            }
            let (status, _, response) = owner.send_raw(
                "POST",
                "/api/v1/emergency-stop/release?x=1",
                &[],
                json!({"expected_version": 1, "selected": []})
                    .to_string()
                    .as_bytes(),
            );
            assert_eq!(status, 400);
            assert_eq!(
                serde_json::from_slice::<Value>(&response).unwrap(),
                json!({"error": "invalid_body"})
            );
            for target in ["task-ghost", "task-done"] {
                let (status, value, _) = release(
                    &mut owner,
                    &json!({
                        "expected_version": 1,
                        "selected": [{"project_id": "project-a", "task_id": target}],
                    })
                    .to_string(),
                );
                assert_eq!(status, 409, "target {target}");
                assert_eq!(
                    value,
                    json!({"error": "control_blocked"}),
                    "target {target}"
                );
            }
            assert!(writer.emergency_stop_state().unwrap().active);
            assert_eq!(writer.emergency_stop_state().unwrap().version, 1);

            // A project-scoped session cannot select another project's task;
            // body validation still precedes the scope check.
            {
                server.shared.sessions.execute_for_test(&format!(
                    "UPDATE device_sessions SET allowed_projects = '{}' WHERE session_id = '{}'",
                    json!(vec!["project-a"]),
                    owner.session_id
                ));
            }
            let (status, _, response) = release(
                &mut owner,
                &json!({
                    "expected_version": 1,
                    "selected": [{"project_id": "project-b", "task_id": "task-b"}],
                })
                .to_string(),
            );
            assert_eq!(status, 403);
            assert_eq!(
                serde_json::from_slice::<Value>(&response).unwrap(),
                json!({"error": "project not allowed"})
            );
            // A mixed allowed+foreign selection is refused before storage, so
            // the allowed entry is not released.
            let (status, _, response) = release(
                &mut owner,
                &json!({
                    "expected_version": 1,
                    "selected": [
                        {"project_id": "project-a", "task_id": "task-one"},
                        {"project_id": "project-b", "task_id": "task-b"},
                    ],
                })
                .to_string(),
            );
            assert_eq!(status, 403);
            assert_eq!(
                serde_json::from_slice::<Value>(&response).unwrap(),
                json!({"error": "project not allowed"})
            );
            let (status, value, _) = release(
                &mut owner,
                &json!({
                    "expected_version": 1,
                    "selected": [{"project_id": "project-b", "task_id": "bad id"}],
                })
                .to_string(),
            );
            assert_eq!(status, 400);
            assert_eq!(value, json!({"error": "invalid_body"}));
            assert!(writer.emergency_stop_state().unwrap().active);
            {
                server.shared.sessions.execute_for_test(&format!(
                    "UPDATE device_sessions SET allowed_projects = '{}' WHERE session_id = '{}'",
                    json!(vec!["project-a", "project-b"]),
                    owner.session_id
                ));
            }

            // A valid release selects one halted task; the others stay halted.
            let (status, value, body) = release(
                &mut owner,
                &json!({
                    "expected_version": 1,
                    "selected": [{"project_id": "project-a", "task_id": "task-one"}],
                })
                .to_string(),
            );
            assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
            assert_keys(&value, &["contract_version", "emergency_stop"]);
            assert_eq!(value["contract_version"], PRODUCT_API_CONTRACT_VERSION);
            assert_keys(&value["emergency_stop"], &PRODUCT_EMERGENCY_STOP_KEYS);
            assert_eq!(value["emergency_stop"]["active"], false);
            assert_eq!(value["emergency_stop"]["version"], 2);
            assert_eq!(value["emergency_stop"]["stop_epoch"], 1);
            assert_eq!(value["emergency_stop"]["last_actor"], actor);
            assert_eq!(value["emergency_stop"]["released_at"], NOW);
            assert!(!String::from_utf8_lossy(&body).contains(CANARY));
            let state = writer.emergency_stop_state().unwrap();
            assert!(!state.active);
            assert_eq!(state.version, 2);
            let history = writer.emergency_stop_history().unwrap();
            assert_eq!(history.len(), 2);
            assert_eq!(history[1].action, "released");
            assert_eq!(
                writer
                    .emergency_start_block("project-a", "task-one")
                    .unwrap(),
                None
            );
            assert_eq!(
                writer
                    .emergency_start_block("project-a", "task-two")
                    .unwrap(),
                Some("emergency_stop_not_released")
            );
            assert_eq!(
                writer.emergency_start_block("project-b", "task-b").unwrap(),
                Some("emergency_stop_not_released")
            );
            // Releasing an inactive stop is a guard refusal.
            let (status, value, _) = release(
                &mut owner,
                &json!({"expected_version": 2, "selected": []}).to_string(),
            );
            assert_eq!(status, 409);
            assert_eq!(value, json!({"error": "control_blocked"}));

            // An empty selection after a second activation releases the global
            // state while every halted task stays halted.
            let (status, value, _) = activate(&mut owner, "{}");
            assert_eq!(status, 200);
            assert_eq!(value["emergency_stop"]["active"], true);
            assert_eq!(value["emergency_stop"]["version"], 3);
            assert_eq!(value["emergency_stop"]["stop_epoch"], 2);
            let (status, value, _) = release(
                &mut owner,
                &json!({"expected_version": 3, "selected": []}).to_string(),
            );
            assert_eq!(status, 200);
            assert_eq!(value["emergency_stop"]["active"], false);
            assert_eq!(value["emergency_stop"]["version"], 4);
            assert_eq!(value["emergency_stop"]["stop_epoch"], 2);
            let state = writer.emergency_stop_state().unwrap();
            assert!(!state.active);
            assert_eq!(state.version, 4);
            assert_eq!(
                writer
                    .emergency_start_block("project-a", "task-one")
                    .unwrap(),
                Some("emergency_stop_not_released")
            );
            assert_eq!(
                writer.emergency_start_block("project-b", "task-b").unwrap(),
                Some("emergency_stop_not_released")
            );

            let state = writer.emergency_stop_state().unwrap();
            assert!(!state.active);
            assert_eq!(state.version, 4);

            server.shutdown();
            let audit = rusqlite::Connection::open(audit_dir.path().join("audit.db")).unwrap();
            for (action, expected) in [
                ("emergency_stop_activate", 2i64),
                ("emergency_stop_release", 2),
            ] {
                let count: i64 = audit
                    .query_row(
                        "SELECT COUNT(*) FROM audit_log WHERE action = 'remote_session' AND outcome = 'allowed' AND detail_json LIKE ?1",
                        [format!("%\"action\":\"{action}\"%")],
                        |row| row.get(0),
                    )
                    .unwrap();
                assert_eq!(count, expected, "allowed audit action {action}");
            }
            let release_detail: String = audit
                .query_row(
                    "SELECT detail_json FROM audit_log WHERE action = 'remote_session' AND outcome = 'allowed' AND detail_json LIKE '%\"action\":\"emergency_stop_release\"%' ORDER BY seq ASC LIMIT 1",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            let release_detail: Value = serde_json::from_str(&release_detail).unwrap();
            assert!(
                release_detail
                    .as_object()
                    .is_some_and(|object| object.len() == 2
                        && object.contains_key("action")
                        && object.get("selected") == Some(&json!(1)))
            );
            let activate_detail: String = audit
                .query_row(
                    "SELECT detail_json FROM audit_log WHERE action = 'remote_session' AND outcome = 'allowed' AND detail_json LIKE '%\"action\":\"emergency_stop_activate\"%' ORDER BY seq ASC LIMIT 1",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            let activate_detail: Value = serde_json::from_str(&activate_detail).unwrap();
            assert!(
                activate_detail
                    .as_object()
                    .is_some_and(|object| object.len() == 1 && object.contains_key("action"))
            );
            for reason in [
                "owner_required",
                "invalid_body",
                "version_conflict",
                "control_blocked",
                "project_not_allowed",
            ] {
                let count: i64 = audit
                    .query_row(
                        "SELECT COUNT(*) FROM audit_log WHERE action = 'blocked_action' AND detail_json LIKE ?1",
                        [format!("%\"reason\":\"{reason}\"%")],
                        |row| row.get(0),
                    )
                    .unwrap();
                assert!(count >= 1, "missing audit reason {reason}");
            }
            let mut stmt = audit.prepare("SELECT detail_json FROM audit_log").unwrap();
            let details: Vec<String> = stmt
                .query_map([], |row| row.get(0))
                .unwrap()
                .map(Result::unwrap)
                .collect();
            assert!(details.iter().all(|detail| !detail.contains(CANARY)));
            let mut stored_canary = false;
            for entry in std::fs::read_dir(dir.path()).unwrap() {
                let path = entry.unwrap().path();
                if path
                    .file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| name.starts_with("product.sqlite"))
                {
                    let bytes = std::fs::read(&path).unwrap_or_default();
                    if String::from_utf8_lossy(&bytes).contains(CANARY) {
                        stored_canary = true;
                    }
                }
            }
            assert!(
                stored_canary,
                "positive control: the stored checkpoint carries the canary"
            );
            for entry in std::fs::read_dir(audit_dir.path()).unwrap() {
                let path = entry.unwrap().path();
                let bytes = std::fs::read(&path).unwrap_or_default();
                assert!(
                    !String::from_utf8_lossy(&bytes).contains(CANARY),
                    "canary found in audit storage {path:?}"
                );
            }
        }

        fn box_clock(clock: &Arc<FixedClock>) -> Box<dyn Clock> {
            struct BoxedClock(Arc<FixedClock>);
            impl Clock for BoxedClock {
                fn now_unix_seconds(&self) -> i64 {
                    self.0.now_unix_seconds()
                }
            }
            Box::new(BoxedClock(Arc::clone(clock)))
        }

        fn approval_scope(
            project_id: &str,
            task_id: &str,
            risk: RiskTier,
            parameters: Value,
        ) -> ApprovalScope {
            ApprovalScope {
                project_id: project_id.into(),
                task_id: task_id.into(),
                tool: "read_test_report".into(),
                operation: "read".into(),
                target: "tests/report.txt".into(),
                parameters,
                credential_scope: vec!["loopback-fixture-key".into()],
                risk,
            }
        }

        #[allow(clippy::too_many_arguments)]
        fn start_product_approval_server(
            clock: Arc<FixedClock>,
            db_path: &Path,
            redactor_secrets: &[&str],
            allowed_projects: Vec<String>,
            product_read_only: bool,
            approvals: Arc<dyn ProductApprovalSource>,
        ) -> (RunningServer, TempDir, TempDir) {
            let product_db = open_writer(&clock, db_path, 71);
            let control_db = open_writer(&clock, db_path, 73);
            let cert_dir = tempfile::tempdir().unwrap();
            let audit_dir = tempfile::tempdir().unwrap();
            let clock_dyn = dyn_clock(&clock);
            let clock_control = dyn_clock(&clock);
            let audit = Arc::new(
                AuditLog::open(&audit_dir.path().join("audit.db"), clock_dyn.clone()).unwrap(),
            );
            let tls = gen_cert(cert_dir.path(), false);
            let config = RemoteConfig {
                mode: Some(BindMode::Lan),
                bind_addr: Some("127.0.0.1:0".parse().unwrap()),
                tls: Some(tls),
                trusted_proxies: vec![],
                allowed_hosts: vec!["localhost".into()],
                allowed_origins: vec!["https://localhost".into()],
                allowed_projects,
                product_read_only,
                socket_path: None,
                allow_wildcard_with_tls: false,
            };
            let secrets: Vec<String> = redactor_secrets.iter().map(|s| (*s).to_string()).collect();
            let redactor = Redactor::new(secrets).unwrap();
            let server = start_server_with_product_api(
                config,
                clock_dyn,
                audit,
                redactor.clone(),
                ENROLL_TOKEN.into(),
                Arc::new(StorageProductData::new(product_db)),
                Some(Arc::new(StorageProductControl::new(
                    control_db,
                    clock_control,
                    redactor,
                ))),
                Some(approvals),
                None,
                None,
            )
            .unwrap();
            (server, cert_dir, audit_dir)
        }

        fn decision_body(decision: &str, hash: &str) -> String {
            json!({"decision": decision, "expected_scope_hash": hash}).to_string()
        }

        fn approval_decision(
            client: &mut TlsClient,
            project_id: &str,
            approval_id: &str,
            decision: &str,
            hash: &str,
        ) -> (u16, Value, Vec<u8>) {
            let path = format!("/api/v1/projects/{project_id}/approvals/{approval_id}/decision");
            let (status, _, body) =
                client.send_raw("POST", &path, &[], decision_body(decision, hash).as_bytes());
            (
                status,
                serde_json::from_slice::<Value>(&body).unwrap_or(Value::Null),
                body,
            )
        }

        #[test]
        fn product_api_approval_inbox_lists_pending_without_authorizing() {
            let clock = Arc::new(FixedClock::new(NOW));
            let store = Arc::new(ApprovalStore::new(box_clock(&clock)));
            let scope_a1 = approval_scope(
                "project-a",
                "task-1",
                RiskTier::R1Low,
                json!({"report": "tests/report.txt"}),
            );
            let scope_a2 = approval_scope(
                "project-a",
                "task-2",
                RiskTier::R3Sensitive,
                json!({"report": "tests/report.txt", "step": 2}),
            );
            let scope_b1 = approval_scope(
                "project-b",
                "task-b",
                RiskTier::R1Low,
                json!({"report": "b/report.txt"}),
            );
            let a1 = store.submit(scope_a1.clone(), None, true).unwrap();
            let a2 = store.submit(scope_a2.clone(), None, false).unwrap();
            let b1 = store.submit(scope_b1.clone(), None, true).unwrap();
            let dir = tempfile::tempdir().unwrap();
            let db_path = dir.path().join("product.sqlite");
            let (server, cert_dir, audit_dir) = start_product_approval_server(
                Arc::clone(&clock),
                &db_path,
                &[],
                vec!["project-a".into()],
                false,
                Arc::new(ApprovalStoreSource::new(Arc::clone(&store))),
            );
            // Anonymous and revoked sessions are rejected.
            let mut anonymous = connect_tls(&server, cert_dir.path(), "localhost");
            let (status, _, _) =
                anonymous.send_raw("GET", "/api/v1/projects/project-a/approvals", &[], b"");
            assert_eq!(status, 401);
            let mut owner = connect_tls(&server, cert_dir.path(), "localhost");
            owner.enroll();
            let audit = rusqlite::Connection::open(audit_dir.path().join("audit.db")).unwrap();
            // A revoked owner session is rejected on the inbox route.
            {
                server.shared.sessions.execute_for_test(&format!(
                    "UPDATE device_sessions SET revoked = 1 WHERE session_id = '{}'",
                    owner.session_id
                ));
            }
            let (status, _, _) =
                owner.send_raw("GET", "/api/v1/projects/project-a/approvals", &[], b"");
            assert_eq!(status, 401);
            {
                server.shared.sessions.execute_for_test(&format!(
                    "UPDATE device_sessions SET revoked = 0 WHERE session_id = '{}'",
                    owner.session_id
                ));
            }
            // The inbox read needs no CSRF token,
            // and a successful read is not audited.
            let audit_before: i64 = audit
                .query_row("SELECT COUNT(*) FROM audit_log", [], |row| row.get(0))
                .unwrap();
            let (status, _, body) =
                owner.send_raw("GET", "/api/v1/projects/project-a/approvals", &[], b"");
            assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
            let audit_after: i64 = audit
                .query_row("SELECT COUNT(*) FROM audit_log", [], |row| row.get(0))
                .unwrap();
            assert_eq!(
                audit_after, audit_before,
                "allowed inbox reads are not audited"
            );
            let value: Value = serde_json::from_slice(&body).unwrap();
            assert_keys(&value, &PRODUCT_APPROVAL_LIST_KEYS);
            assert_eq!(value["contract_version"], PRODUCT_API_CONTRACT_VERSION);
            assert_eq!(value["project_id"], "project-a");
            assert_eq!(value["truncated"], false);
            let approvals = value["approvals"].as_array().unwrap();
            assert_eq!(approvals.len(), 2);
            assert_eq!(approvals[0]["approval_id"], a1.as_str());
            assert_eq!(approvals[1]["approval_id"], a2.as_str());
            for item in approvals {
                assert_keys(item, &PRODUCT_APPROVAL_KEYS);
                assert_eq!(item["status"], "pending");
                assert!(item["decided_at"].is_null());
                assert!(item["decided_by"].is_null());
                assert_eq!(item["project_id"], "project-a");
            }
            assert_eq!(approvals[0]["risk"], "R1_low");
            assert_eq!(approvals[0]["tool"], "read_test_report");
            assert_eq!(approvals[0]["operation"], "read");
            assert_eq!(approvals[0]["target"], "tests/report.txt");
            assert_eq!(
                approvals[0]["parameters"],
                json!({"report": "tests/report.txt"})
            );
            assert_eq!(
                approvals[0]["credential_scope"],
                json!(["loopback-fixture-key"])
            );
            assert_eq!(approvals[0]["scope_hash"], scope_a1.request_hash());
            assert_eq!(approvals[0]["one_time"], true);
            assert_eq!(approvals[0]["created_at"], NOW);
            assert_eq!(approvals[1]["risk"], "R3_sensitive");
            assert_eq!(approvals[1]["one_time"], false);
            // The other project's approval is never listed.
            assert!(!body.windows(b1.len()).any(|window| window == b1.as_bytes()));

            // Reading the inbox never authorizes: every approval stays pending.
            for (id, scope) in [(&a1, &scope_a1), (&a2, &scope_a2)] {
                assert!(matches!(
                    store.get(id).unwrap().status,
                    ApprovalStatus::Pending
                ));
                assert_eq!(
                    store.revalidate(id, scope).unwrap(),
                    ApprovalOutcome::AwaitingDecision
                );
            }
            assert!(matches!(
                store.get(&b1).unwrap().status,
                ApprovalStatus::Pending
            ));

            // Unknown query parameters and foreign projects are rejected.
            let (status, _, body) =
                owner.send_raw("GET", "/api/v1/projects/project-a/approvals?x=1", &[], b"");
            assert_eq!(status, 400);
            assert_eq!(
                serde_json::from_slice::<Value>(&body).unwrap(),
                json!({"error": "invalid_query"})
            );
            let (status, _, body) =
                owner.send_raw("GET", "/api/v1/projects/project-b/approvals", &[], b"");
            assert_eq!(status, 403);
            assert_eq!(
                serde_json::from_slice::<Value>(&body).unwrap(),
                json!({"error": "project not allowed"})
            );
            for reason in ["invalid_query", "project_not_allowed"] {
                let count: i64 = audit
                    .query_row(
                        "SELECT COUNT(*) FROM audit_log WHERE action = 'blocked_action' AND detail_json LIKE ?1",
                        [format!("%\"reason\":\"{reason}\"%")],
                        |row| row.get(0),
                    )
                    .unwrap();
                assert!(count >= 1, "missing audit reason {reason}");
            }
            server.shutdown();
        }

        #[test]
        fn product_api_approval_inbox_truncates_at_the_fixed_cap() {
            let clock = Arc::new(FixedClock::new(NOW));
            let store = Arc::new(ApprovalStore::new(box_clock(&clock)));
            for index in 0..=PRODUCT_APPROVAL_LIST_LIMIT {
                let scope = approval_scope(
                    "project-a",
                    &format!("task-{index:03}"),
                    RiskTier::R1Low,
                    json!({"report": "r.txt"}),
                );
                store.submit(scope, None, true).unwrap();
            }
            let dir = tempfile::tempdir().unwrap();
            let db_path = dir.path().join("product.sqlite");
            let (server, cert_dir, _audit_dir) = start_product_approval_server(
                Arc::clone(&clock),
                &db_path,
                &[],
                vec!["project-a".into()],
                false,
                Arc::new(ApprovalStoreSource::new(Arc::clone(&store))),
            );
            let mut owner = connect_tls(&server, cert_dir.path(), "localhost");
            owner.enroll();
            let (status, _, body) =
                owner.send_raw("GET", "/api/v1/projects/project-a/approvals", &[], b"");
            assert_eq!(status, 200);
            let value: Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(value["truncated"], true);
            let approvals = value["approvals"].as_array().unwrap();
            assert_eq!(approvals.len(), PRODUCT_APPROVAL_LIST_LIMIT);
            assert_eq!(approvals[0]["approval_id"], "approval-000001");
            assert_eq!(
                approvals[PRODUCT_APPROVAL_LIST_LIMIT - 1]["approval_id"],
                format!("approval-{:06}", PRODUCT_APPROVAL_LIST_LIMIT)
            );
            let last = format!("approval-{:06}", PRODUCT_APPROVAL_LIST_LIMIT + 1);
            assert!(
                !body
                    .windows(last.len())
                    .any(|window| window == last.as_bytes())
            );
            server.shutdown();
        }

        #[test]
        fn product_api_approval_inbox_lists_fresh_pending_before_stale_pending() {
            // ADR 0160: fresh post-stop pending approvals are selected first
            // and stale pre-stop pending approvals only fill the remaining
            // slots of the 256-entry page, so stale records can never crowd
            // fresh post-stop approvals out of the cap; the returned page is
            // strictly ascending by `approval_id` (the wire order the clients
            // enforce), while a stale pending approval stays listed (and
            // deniable).
            let clock = Arc::new(FixedClock::new(NOW));
            let dir = tempfile::tempdir().unwrap();
            let db_path = dir.path().join("inbox-order.sqlite");
            let mut writer = open_writer(&clock, &db_path, 131);
            let store = Arc::new(
                ApprovalStore::open_durable(&db_path, box_clock(&clock), Redactor::empty())
                    .unwrap(),
            );
            // Stale pending records (created at the watermark second) are
            // submitted before the stop activates; the stop then makes every
            // one of them stale.
            let stale_scope = approval_scope(
                "project-a",
                "task-stale",
                RiskTier::R1Low,
                json!({"report": "stale.txt"}),
            );
            let stale_id = store.submit(stale_scope, None, true).unwrap();
            for index in 0..PRODUCT_APPROVAL_LIST_LIMIT {
                let scope = approval_scope(
                    "project-a",
                    &format!("task-stale-{index:03}"),
                    RiskTier::R1Low,
                    json!({"report": "s.txt"}),
                );
                store.submit(scope, None, true).unwrap();
            }
            writer
                .activate_emergency_stop("owner", clock.as_ref())
                .unwrap();
            drop(writer);
            // Advance the clock past the watermark and add fresh pending ones.
            clock.set(NOW + 10);
            let mut fresh_ids = Vec::new();
            for index in 0..3 {
                let scope = approval_scope(
                    "project-a",
                    &format!("task-fresh-{index}"),
                    RiskTier::R1Low,
                    json!({"report": "fresh.txt"}),
                );
                fresh_ids.push(store.submit(scope, None, true).unwrap());
            }
            let (server, cert_dir, _audit_dir) = start_product_approval_server(
                Arc::clone(&clock),
                &db_path,
                &[],
                vec!["project-a".into()],
                false,
                Arc::new(ApprovalStoreSource::new(Arc::clone(&store))),
            );
            let mut owner = connect_tls(&server, cert_dir.path(), "localhost");
            owner.enroll();
            let (status, _, body) =
                owner.send_raw("GET", "/api/v1/projects/project-a/approvals", &[], b"");
            assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
            let value: Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(
                value["truncated"], true,
                "257 stale pending approvals plus 3 fresh exceed the cap"
            );
            let approvals = value["approvals"].as_array().unwrap();
            assert_eq!(approvals.len(), PRODUCT_APPROVAL_LIST_LIMIT);
            let ids: Vec<&str> = approvals
                .iter()
                .map(|item| item["approval_id"].as_str().unwrap())
                .collect();
            assert!(
                ids.windows(2).all(|pair| pair[0] < pair[1]),
                "the returned page is strictly ascending by approval_id: {ids:?}"
            );
            let fresh_refs: Vec<&str> = fresh_ids.iter().map(String::as_str).collect();
            assert_eq!(
                &ids[PRODUCT_APPROVAL_LIST_LIMIT - 3..],
                fresh_refs.as_slice(),
                "all three fresh pending approvals are included, in ascending id order: {ids:?}"
            );
            assert!(
                approvals[PRODUCT_APPROVAL_LIST_LIMIT - 3..]
                    .iter()
                    .all(|item| item["task_id"].as_str().unwrap().starts_with("task-fresh")),
                "fresh pending approvals are never crowded out by stale ones"
            );
            // 256 slots hold the 3 fresh approvals and the 253 oldest stale
            // ones; the newer stale records are truncated, and the oldest stale
            // record (approval-000001) stays listed first and deniable.
            assert_eq!(ids.len(), PRODUCT_APPROVAL_LIST_LIMIT);
            assert_eq!(
                ids[0], stale_id,
                "the oldest stale pending approval stays listed: {ids:?}"
            );
            assert_eq!(approvals[0]["task_id"], "task-stale");
            assert_eq!(ids[PRODUCT_APPROVAL_LIST_LIMIT - 4], "approval-000253");
            // Denying the stale pending approval directly still works (denial
            // is not authority); it leaves the inbox.
            let stale_hash = store
                .try_get(&stale_id)
                .unwrap()
                .unwrap()
                .scope_hash
                .clone();
            let (status, value, _) =
                approval_decision(&mut owner, "project-a", &stale_id, "deny", &stale_hash);
            assert_eq!(status, 200, "{value}");
            assert_eq!(value["approval"]["status"], "denied");
            server.shutdown();
        }

        #[test]
        fn product_api_approval_decision_allows_deny_on_stale_and_audits_the_409_refusal() {
            // ADR 0160: `approve` on a pre-stop approval is refused
            // `409 {"error":"emergency_stop_authority"}` with the approval left
            // pending and a blocked audit row carrying the fixed reason;
            // `deny` stays allowed (denial is not authority, it clears the
            // inbox) and returns `200` with status `denied`.
            let clock = Arc::new(FixedClock::new(NOW));
            let dir = tempfile::tempdir().unwrap();
            let db_path = dir.path().join("decision-stale.sqlite");
            let mut writer = open_writer(&clock, &db_path, 133);
            let store = Arc::new(
                ApprovalStore::open_durable(&db_path, box_clock(&clock), Redactor::empty())
                    .unwrap(),
            );
            let stale_scope = approval_scope(
                "project-a",
                "task-stale",
                RiskTier::R1Low,
                json!({"report": "stale.txt"}),
            );
            let stale_id = store.submit(stale_scope.clone(), None, true).unwrap();
            let stale_hash = stale_scope.request_hash();
            let deny_scope = approval_scope(
                "project-a",
                "task-deny",
                RiskTier::R1Low,
                json!({"report": "deny.txt"}),
            );
            let deny_id = store.submit(deny_scope.clone(), None, true).unwrap();
            let deny_hash = deny_scope.request_hash();
            writer
                .activate_emergency_stop("owner", clock.as_ref())
                .unwrap();
            drop(writer);
            let (server, cert_dir, audit_dir) = start_product_approval_server(
                Arc::clone(&clock),
                &db_path,
                &[],
                vec!["project-a".into()],
                false,
                Arc::new(ApprovalStoreSource::new(Arc::clone(&store))),
            );
            let audit = rusqlite::Connection::open(audit_dir.path().join("audit.db")).unwrap();
            let mut owner = connect_tls(&server, cert_dir.path(), "localhost");
            owner.enroll();
            // approve is refused with the fixed label and no state change.
            let (status, value, _) =
                approval_decision(&mut owner, "project-a", &stale_id, "approve", &stale_hash);
            assert_eq!(status, 409, "{value}");
            assert_eq!(value, json!({"error": "emergency_stop_authority"}));
            assert!(matches!(
                store.get(&stale_id).unwrap().status,
                ApprovalStatus::Pending
            ));
            let refused_count: i64 = audit
                .query_row(
                    "SELECT COUNT(*) FROM audit_log WHERE action = 'blocked_action' AND detail_json LIKE '%\"reason\":\"emergency_stop_authority\"%'",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(
                refused_count, 1,
                "the 409 refusal is audited with the fixed reason"
            );
            // deny on the (same) stale approval is allowed: 200, status denied,
            // audited as an allowed decision.
            let (status, value, _) =
                approval_decision(&mut owner, "project-a", &stale_id, "deny", &stale_hash);
            assert_eq!(status, 200, "{value}");
            assert_eq!(value["approval"]["status"], "denied");
            assert!(matches!(
                store.get(&stale_id).unwrap().status,
                ApprovalStatus::Denied { .. }
            ));
            let allowed_count: i64 = audit
                .query_row(
                    "SELECT COUNT(*) FROM audit_log WHERE action = 'remote_session' AND outcome = 'allowed' AND detail_json LIKE '%\"action\":\"approval_deny\"%'",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(allowed_count, 1);
            // A second deny on the now-denied approval is invalid_transition.
            let (status, value, _) =
                approval_decision(&mut owner, "project-a", &stale_id, "deny", &stale_hash);
            assert_eq!(status, 409, "{value}");
            assert_eq!(value, json!({"error": "invalid_transition"}));
            // A fresh post-stop approval is decidable (positive control).
            clock.set(NOW + 10);
            let fresh_scope = approval_scope(
                "project-a",
                "task-fresh",
                RiskTier::R1Low,
                json!({"report": "fresh.txt"}),
            );
            let fresh_id = store.submit(fresh_scope.clone(), None, true).unwrap();
            let fresh_hash = fresh_scope.request_hash();
            let (status, value, _) =
                approval_decision(&mut owner, "project-a", &fresh_id, "approve", &fresh_hash);
            assert_eq!(status, 200, "{value}");
            assert_eq!(value["approval"]["status"], "approved");
            let _ = deny_id;
            let _ = deny_hash;
            server.shutdown();
        }

        #[test]
        fn product_api_approval_decision_requires_an_owner_and_binds_the_scope_hash() {
            let clock = Arc::new(FixedClock::new(NOW));
            let store = Arc::new(ApprovalStore::new(box_clock(&clock)));
            let scope_low = approval_scope(
                "project-a",
                "task-low",
                RiskTier::R1Low,
                json!({"report": "r.txt"}),
            );
            let scope_high = approval_scope(
                "project-a",
                "task-high",
                RiskTier::R3Sensitive,
                json!({"report": "r.txt"}),
            );
            let scope_deny = approval_scope(
                "project-a",
                "task-deny",
                RiskTier::R1Low,
                json!({"report": "r.txt"}),
            );
            let scope_hash = approval_scope(
                "project-a",
                "task-hash",
                RiskTier::R1Low,
                json!({"report": "r.txt"}),
            );
            let scope_expired = approval_scope(
                "project-a",
                "task-expired",
                RiskTier::R1Low,
                json!({"report": "r.txt"}),
            );
            let scope_invalid = approval_scope(
                "project-a",
                "task-invalid",
                RiskTier::R1Low,
                json!({"report": "r.txt"}),
            );
            let scope_foreign = approval_scope(
                "project-b",
                "task-foreign",
                RiskTier::R1Low,
                json!({"report": "r.txt"}),
            );
            let low = store.submit(scope_low.clone(), None, true).unwrap();
            let high = store.submit(scope_high.clone(), None, true).unwrap();
            let deny_id = store.submit(scope_deny.clone(), None, false).unwrap();
            let _hash_id = store.submit(scope_hash.clone(), None, true).unwrap();
            let expired_id = store
                .submit(scope_expired.clone(), Some(NOW + 10), true)
                .unwrap();
            let invalid_id = store.submit(scope_invalid.clone(), None, true).unwrap();
            let foreign_id = store.submit(scope_foreign.clone(), None, true).unwrap();
            store.withdraw(&invalid_id).unwrap();
            let dir = tempfile::tempdir().unwrap();
            let db_path = dir.path().join("product.sqlite");
            let (server, cert_dir, audit_dir) = start_product_approval_server(
                Arc::clone(&clock),
                &db_path,
                &[],
                vec!["project-a".into()],
                false,
                Arc::new(ApprovalStoreSource::new(Arc::clone(&store))),
            );
            let mut owner = connect_tls(&server, cert_dir.path(), "localhost");
            owner.enroll();
            let low_hash = scope_low.request_hash();
            let path = format!("/api/v1/projects/project-a/approvals/{low}/decision");

            // A non-owner session is refused before body parsing or store access.
            {
                server.shared.sessions.execute_for_test(&format!(
                    "UPDATE device_sessions SET role = 'member' WHERE session_id = '{}'",
                    owner.session_id
                ));
            }
            let (status, _, body) = owner.send_raw("POST", &path, &[], b"not json");
            assert_eq!(status, 403);
            assert_eq!(
                serde_json::from_slice::<Value>(&body).unwrap(),
                json!({"error": "owner_required"})
            );
            {
                server.shared.sessions.execute_for_test(&format!(
                    "UPDATE device_sessions SET role = 'owner' WHERE session_id = '{}'",
                    owner.session_id
                ));
            }
            // Anonymous and revoked sessions are rejected on the decision route.
            let mut anonymous = connect_tls(&server, cert_dir.path(), "localhost");
            let (status, _, _) = anonymous.send_raw(
                "POST",
                &path,
                &[],
                decision_body("approve", &low_hash).as_bytes(),
            );
            assert_eq!(status, 401);
            {
                server.shared.sessions.execute_for_test(&format!(
                    "UPDATE device_sessions SET revoked = 1 WHERE session_id = '{}'",
                    owner.session_id
                ));
            }
            let (status, _, _) = owner.send_raw(
                "POST",
                &path,
                &[],
                decision_body("approve", &low_hash).as_bytes(),
            );
            assert_eq!(status, 401);
            {
                server.shared.sessions.execute_for_test(&format!(
                    "UPDATE device_sessions SET revoked = 0 WHERE session_id = '{}'",
                    owner.session_id
                ));
            }

            // Malformed, forged and invalid bodies keep the fixed invalid_body label.
            let invalid_bodies = vec![
                "not json".to_string(),
                json!({"decision": "maybe", "expected_scope_hash": low_hash}).to_string(),
                json!({"decision": "approve"}).to_string(),
                json!({"expected_scope_hash": low_hash}).to_string(),
                json!({"decision": "approve", "expected_scope_hash": low_hash, "extra": 1})
                    .to_string(),
                json!({"decision": "approve", "expected_scope_hash": low_hash.to_uppercase()})
                    .to_string(),
                json!({"decision": "approve", "expected_scope_hash": &low_hash[..63]}).to_string(),
                json!({
                    "decision": "approve",
                    "expected_scope_hash": low_hash,
                    "task_id": "forged"
                })
                .to_string(),
            ];
            for bad in invalid_bodies {
                let (status, _, response) = owner.send_raw("POST", &path, &[], bad.as_bytes());
                assert_eq!(status, 400, "body {bad}");
                assert_eq!(
                    serde_json::from_slice::<Value>(&response).unwrap(),
                    json!({"error": "invalid_body"})
                );
            }
            let (status, _, response) = owner.send_raw(
                "POST",
                &format!("{path}?x=1"),
                &[],
                decision_body("approve", &low_hash).as_bytes(),
            );
            assert_eq!(status, 400);
            assert_eq!(
                serde_json::from_slice::<Value>(&response).unwrap(),
                json!({"error": "invalid_body"})
            );
            let long_id = "a".repeat(65);
            for bad_id in ["bad!id", long_id.as_str()] {
                let bad_path = format!("/api/v1/projects/project-a/approvals/{bad_id}/decision");
                let (status, _, response) = owner.send_raw(
                    "POST",
                    &bad_path,
                    &[],
                    decision_body("approve", &low_hash).as_bytes(),
                );
                assert_eq!(status, 400, "id {bad_id}");
                assert_eq!(
                    serde_json::from_slice::<Value>(&response).unwrap(),
                    json!({"error": "invalid_body"})
                );
            }
            // Body validation precedes the store lookup: invalid body on an unknown approval.
            let (status, _, response) = owner.send_raw(
                "POST",
                "/api/v1/projects/project-a/approvals/approval-999999/decision",
                &[],
                b"not json",
            );
            assert_eq!(status, 400);
            assert_eq!(
                serde_json::from_slice::<Value>(&response).unwrap(),
                json!({"error": "invalid_body"})
            );
            assert!(matches!(
                store.get(&low).unwrap().status,
                ApprovalStatus::Pending
            ));

            // Wrong scope hash: the approval stays pending.
            let wrong_hash = "0".repeat(64);
            assert_ne!(wrong_hash, low_hash);
            let (status, value, _) =
                approval_decision(&mut owner, "project-a", &low, "approve", &wrong_hash);
            assert_eq!(status, 409);
            assert_eq!(value, json!({"error": "scope_mismatch"}));
            assert!(matches!(
                store.get(&low).unwrap().status,
                ApprovalStatus::Pending
            ));

            // Approve with the exact scope hash.
            let (status, value, body) =
                approval_decision(&mut owner, "project-a", &low, "approve", &low_hash);
            assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
            assert_keys(&value, &PRODUCT_APPROVAL_RESPONSE_KEYS);
            assert_eq!(value["contract_version"], PRODUCT_API_CONTRACT_VERSION);
            assert_keys(&value["approval"], &PRODUCT_APPROVAL_KEYS);
            assert_eq!(value["approval"]["approval_id"], low.as_str());
            assert_eq!(value["approval"]["status"], "approved");
            assert_eq!(value["approval"]["decided_at"], NOW);
            let decided_by = value["approval"]["decided_by"].as_str().unwrap();
            assert!(decided_by.starts_with("remote:device-"), "{decided_by}");
            assert_eq!(value["approval"]["parameters"], json!({"report": "r.txt"}));
            assert_eq!(value["approval"]["scope_hash"], low_hash);
            let stored = store.get(&low).unwrap();
            assert!(matches!(
                stored.status,
                ApprovalStatus::Approved {
                    high_assurance: false,
                    ..
                }
            ));
            // A second decision on a decided approval is invalid_transition.
            let (status, value, _) =
                approval_decision(&mut owner, "project-a", &low, "deny", &low_hash);
            assert_eq!(status, 409);
            assert_eq!(value, json!({"error": "invalid_transition"}));

            // High-assurance R3 approval succeeds with the owner proof.
            let high_hash = scope_high.request_hash();
            let (status, value, _) =
                approval_decision(&mut owner, "project-a", &high, "approve", &high_hash);
            assert_eq!(status, 200);
            assert_eq!(value["approval"]["status"], "approved");
            assert!(matches!(
                store.get(&high).unwrap().status,
                ApprovalStatus::Approved {
                    high_assurance: true,
                    ..
                }
            ));

            // Deny records the decision; a decided approval fails a second decision.
            let deny_hash = scope_deny.request_hash();
            let (status, value, _) =
                approval_decision(&mut owner, "project-a", &deny_id, "deny", &deny_hash);
            assert_eq!(status, 200);
            assert_eq!(value["approval"]["status"], "denied");
            assert_eq!(value["approval"]["decided_at"], NOW);
            assert!(value["approval"]["decided_by"].is_null());
            assert!(matches!(
                store.get(&deny_id).unwrap().status,
                ApprovalStatus::Denied { decided_at } if decided_at == NOW
            ));

            // Unknown and foreign-project approvals are indistinguishable.
            let zeros = "0".repeat(64);
            for (target, hash) in [
                ("approval-999999", zeros.as_str()),
                (foreign_id.as_str(), scope_foreign.request_hash().as_str()),
            ] {
                let (status, value, _) =
                    approval_decision(&mut owner, "project-a", target, "approve", hash);
                assert_eq!(status, 404, "target {target}");
                assert_eq!(value, json!({"error": "not_found"}));
            }
            // A foreign approval with a wrong hash still answers not_found.
            let (status, value, _) =
                approval_decision(&mut owner, "project-a", &foreign_id, "approve", &zeros);
            assert_eq!(status, 404);
            assert_eq!(value, json!({"error": "not_found"}));
            assert!(matches!(
                store.get(&foreign_id).unwrap().status,
                ApprovalStatus::Pending
            ));

            // A withdrawn (invalidated) approval → invalid_transition.
            let invalid_hash = scope_invalid.request_hash();
            let (status, value, _) = approval_decision(
                &mut owner,
                "project-a",
                &invalid_id,
                "approve",
                &invalid_hash,
            );
            assert_eq!(status, 409);
            assert_eq!(value, json!({"error": "invalid_transition"}));

            // A pending approval past its expiry → approval_expired, store unchanged.
            clock.advance(11);
            let expired_hash = scope_expired.request_hash();
            let (status, value, _) =
                approval_decision(&mut owner, "project-a", &expired_id, "deny", &expired_hash);
            assert_eq!(status, 409);
            assert_eq!(value, json!({"error": "approval_expired"}));
            assert!(matches!(
                store.get(&expired_id).unwrap().status,
                ApprovalStatus::Pending
            ));

            let audit = rusqlite::Connection::open(audit_dir.path().join("audit.db")).unwrap();
            let approve_detail: String = audit
                .query_row(
                    "SELECT detail_json FROM audit_log WHERE action = 'remote_session' AND outcome = 'allowed' AND detail_json LIKE '%\"action\":\"approval_approve\"%' ORDER BY seq ASC LIMIT 1",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            let approve_detail: Value = serde_json::from_str(&approve_detail).unwrap();
            assert!(
                approve_detail
                    .as_object()
                    .is_some_and(|object| object.len() == 2
                        && object.get("approval_id") == Some(&json!(low))
                        && object.get("action") == Some(&json!("approval_approve")))
            );
            let deny_detail: String = audit
                .query_row(
                    "SELECT detail_json FROM audit_log WHERE action = 'remote_session' AND outcome = 'allowed' AND detail_json LIKE '%\"action\":\"approval_deny\"%' ORDER BY seq ASC LIMIT 1",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            let deny_detail: Value = serde_json::from_str(&deny_detail).unwrap();
            assert!(
                deny_detail
                    .as_object()
                    .is_some_and(|object| object.len() == 2
                        && object.get("approval_id") == Some(&json!(deny_id))
                        && object.get("action") == Some(&json!("approval_deny")))
            );
            for reason in [
                "owner_required",
                "invalid_body",
                "scope_mismatch",
                "invalid_transition",
                "approval_expired",
                "not_found",
            ] {
                let count: i64 = audit
                    .query_row(
                        "SELECT COUNT(*) FROM audit_log WHERE action = 'blocked_action' AND detail_json LIKE ?1",
                        [format!("%\"reason\":\"{reason}\"%")],
                        |row| row.get(0),
                    )
                    .unwrap();
                assert!(count >= 1, "missing audit reason {reason}");
            }
            let mut stmt = audit.prepare("SELECT detail_json FROM audit_log").unwrap();
            let details: Vec<String> = stmt
                .query_map([], |row| row.get(0))
                .unwrap()
                .map(Result::unwrap)
                .collect();
            assert!(
                details
                    .iter()
                    .all(|detail| !detail.contains("tests/report.txt")
                        && !detail.contains("loopback-fixture-key"))
            );

            server.shutdown();
        }

        #[test]
        fn product_api_approval_routes_fail_closed_without_source_and_on_read_only() {
            let clock = Arc::new(FixedClock::new(NOW));
            let store = Arc::new(ApprovalStore::new(box_clock(&clock)));
            let scope = approval_scope(
                "project-a",
                "task-1",
                RiskTier::R1Low,
                json!({"report": "r.txt"}),
            );
            let approval = store.submit(scope.clone(), None, true).unwrap();
            let hash = scope.request_hash();
            // Durable product-data server without an approval source answers 503.
            let dir = tempfile::tempdir().unwrap();
            let db_path = dir.path().join("product.sqlite");
            let (server, cert_dir, audit_dir) =
                start_product_control_server(Arc::clone(&clock), &db_path, &[]);
            let mut owner = connect_tls(&server, cert_dir.path(), "localhost");
            owner.enroll();
            let (status, _, body) =
                owner.send_raw("GET", "/api/v1/projects/project-a/approvals", &[], b"");
            assert_eq!(status, 503);
            assert_eq!(
                serde_json::from_slice::<Value>(&body).unwrap(),
                json!({"error": "source_unavailable"})
            );
            let (status, value, _) =
                approval_decision(&mut owner, "project-a", &approval, "approve", &hash);
            assert_eq!(status, 503);
            assert_eq!(value, json!({"error": "source_unavailable"}));
            assert!(matches!(
                store.get(&approval).unwrap().status,
                ApprovalStatus::Pending
            ));
            let audit = rusqlite::Connection::open(audit_dir.path().join("audit.db")).unwrap();
            let count: i64 = audit
                .query_row(
                    "SELECT COUNT(*) FROM audit_log WHERE action = 'blocked_action' AND detail_json LIKE '%\"reason\":\"source_unavailable\"%'",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert!(count >= 2);
            server.shutdown();

            // A product_read_only instance rejects both routes with route_not_allowed.
            let dir2 = tempfile::tempdir().unwrap();
            let db_path2 = dir2.path().join("product.sqlite");
            let (server2, cert_dir2, _audit_dir2) = start_product_approval_server(
                Arc::clone(&clock),
                &db_path2,
                &[],
                vec!["project-a".into()],
                true,
                Arc::new(ApprovalStoreSource::new(Arc::clone(&store))),
            );
            let mut readonly = connect_tls(&server2, cert_dir2.path(), "localhost");
            readonly.enroll();
            let (status, _, body) =
                readonly.send_raw("GET", "/api/v1/projects/project-a/approvals", &[], b"");
            assert_eq!(status, 403);
            assert_eq!(
                serde_json::from_slice::<Value>(&body).unwrap(),
                json!({"error": "route_not_allowed"})
            );
            let (status, value, _) =
                approval_decision(&mut readonly, "project-a", &approval, "approve", &hash);
            assert_eq!(status, 403);
            assert_eq!(value, json!({"error": "route_not_allowed"}));
            assert!(matches!(
                store.get(&approval).unwrap().status,
                ApprovalStatus::Pending
            ));
            server2.shutdown();

            // The in-memory fixture server keeps its unknown-route 404.
            let (server3, cert_dir3, _) = start_tls(Arc::clone(&clock));
            let mut fixture = connect_tls(&server3, cert_dir3.path(), "localhost");
            fixture.enroll();
            let (status, _, body) =
                fixture.send_raw("GET", "/api/v1/projects/project-a/approvals", &[], b"");
            assert_eq!(status, 404);
            assert_eq!(
                serde_json::from_slice::<Value>(&body).unwrap(),
                json!({"error": "not found"})
            );
            let (status, _, body) = fixture.send_raw(
                "POST",
                &format!("/api/v1/projects/project-a/approvals/{approval}/decision"),
                &[],
                decision_body("approve", &hash).as_bytes(),
            );
            assert_eq!(status, 404);
            assert_eq!(
                serde_json::from_slice::<Value>(&body).unwrap(),
                json!({"error": "not found"})
            );
            server3.shutdown();
        }

        #[test]
        fn product_api_approval_summary_fails_closed_when_redaction_would_change_it() {
            const CANARY: &str = "CANARY_PRODUCT_APPROVAL_WP13_9D31";
            let clock = Arc::new(FixedClock::new(NOW));
            let store = Arc::new(ApprovalStore::new(box_clock(&clock)));
            let scope = approval_scope(
                "project-a",
                "task-canary",
                RiskTier::R1Low,
                json!({"note": CANARY}),
            );
            let approval = store.submit(scope.clone(), None, true).unwrap();
            let hash = scope.request_hash();
            let dir = tempfile::tempdir().unwrap();
            // Positive control: without a matching redactor the flow carries the canary.
            let db_plain = dir.path().join("plain.sqlite");
            let (plain_server, plain_cert, _) = start_product_approval_server(
                Arc::clone(&clock),
                &db_plain,
                &[],
                vec!["project-a".into()],
                false,
                Arc::new(ApprovalStoreSource::new(Arc::clone(&store))),
            );
            let mut plain_owner = connect_tls(&plain_server, plain_cert.path(), "localhost");
            plain_owner.enroll();
            let (status, _, body) =
                plain_owner.send_raw("GET", "/api/v1/projects/project-a/approvals", &[], b"");
            assert_eq!(status, 200);
            assert!(String::from_utf8_lossy(&body).contains(CANARY));
            plain_server.shutdown();

            // With a redactor matching the canary the summary fails closed.
            let db_redacting = dir.path().join("redacting.sqlite");
            let (redacting_server, redacting_cert, redacting_audit) = start_product_approval_server(
                Arc::clone(&clock),
                &db_redacting,
                &[CANARY],
                vec!["project-a".into()],
                false,
                Arc::new(ApprovalStoreSource::new(Arc::clone(&store))),
            );
            let mut owner = connect_tls(&redacting_server, redacting_cert.path(), "localhost");
            owner.enroll();
            let (status, _, body) =
                owner.send_raw("GET", "/api/v1/projects/project-a/approvals", &[], b"");
            assert_eq!(status, 503);
            assert_eq!(
                serde_json::from_slice::<Value>(&body).unwrap(),
                json!({"error": "source_unavailable"})
            );
            assert!(!String::from_utf8_lossy(&body).contains(CANARY));
            // The decision fails closed before any store mutation.
            let (status, value, body) =
                approval_decision(&mut owner, "project-a", &approval, "approve", &hash);
            assert_eq!(status, 503);
            assert_eq!(value, json!({"error": "source_unavailable"}));
            assert!(!String::from_utf8_lossy(&body).contains(CANARY));
            assert!(matches!(
                store.get(&approval).unwrap().status,
                ApprovalStatus::Pending
            ));
            let audit =
                rusqlite::Connection::open(redacting_audit.path().join("audit.db")).unwrap();
            let mut stmt = audit.prepare("SELECT detail_json FROM audit_log").unwrap();
            let details: Vec<String> = stmt
                .query_map([], |row| row.get(0))
                .unwrap()
                .map(Result::unwrap)
                .collect();
            assert!(details.iter().all(|detail| !detail.contains(CANARY)));
            redacting_server.shutdown();
        }

        #[test]
        fn product_api_approval_decision_prechecks_the_decided_summary_redaction() {
            let clock = Arc::new(FixedClock::new(NOW));
            let store = Arc::new(ApprovalStore::new(box_clock(&clock)));
            let scope = approval_scope(
                "project-a",
                "task-1",
                RiskTier::R1Low,
                json!({"report": "r.txt"}),
            );
            let approval = store.submit(scope.clone(), None, true).unwrap();
            let hash = scope.request_hash();
            let dir = tempfile::tempdir().unwrap();
            let db_path = dir.path().join("product.sqlite");
            // The configured redactor matches the status label of the decided
            // summary, so the decision fails closed before any store mutation.
            let (server, cert_dir, _audit_dir) = start_product_approval_server(
                Arc::clone(&clock),
                &db_path,
                &["approved"],
                vec!["project-a".into()],
                false,
                Arc::new(ApprovalStoreSource::new(Arc::clone(&store))),
            );
            let mut owner = connect_tls(&server, cert_dir.path(), "localhost");
            owner.enroll();
            let (status, value, _) =
                approval_decision(&mut owner, "project-a", &approval, "approve", &hash);
            assert_eq!(status, 503);
            assert_eq!(value, json!({"error": "source_unavailable"}));
            assert!(matches!(
                store.get(&approval).unwrap().status,
                ApprovalStatus::Pending
            ));
            server.shutdown();
        }

        #[test]
        fn product_api_approval_decision_fails_closed_when_the_source_read_fails() {
            struct FailingSource {
                decided: std::sync::atomic::AtomicUsize,
            }
            impl ProductApprovalSource for FailingSource {
                fn list_pending(
                    &self,
                    _project_id: &str,
                ) -> Result<ProductApprovalPage, ProductApprovalError> {
                    Err(ProductApprovalError::Unavailable)
                }
                fn decide(
                    &self,
                    _request: &ProductApprovalDecisionRequest<'_>,
                ) -> Result<ProductApproval, ProductApprovalError> {
                    self.decided
                        .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    Err(ProductApprovalError::Unavailable)
                }
                fn withdraw_pin_change(
                    &self,
                    _approval_id: &str,
                ) -> Result<(), ProductApprovalError> {
                    Err(ProductApprovalError::Unavailable)
                }
            }
            let clock = Arc::new(FixedClock::new(NOW));
            let concrete = Arc::new(FailingSource {
                decided: std::sync::atomic::AtomicUsize::new(0),
            });
            let source: Arc<dyn ProductApprovalSource> = concrete.clone();
            let dir = tempfile::tempdir().unwrap();
            let db_path = dir.path().join("product.sqlite");
            let (server, cert_dir, _audit_dir) = start_product_approval_server(
                Arc::clone(&clock),
                &db_path,
                &[],
                vec!["project-a".into()],
                false,
                source,
            );
            let mut owner = connect_tls(&server, cert_dir.path(), "localhost");
            owner.enroll();
            let zeros = "0".repeat(64);
            let (status, value, _) = approval_decision(
                &mut owner,
                "project-a",
                "approval-000001",
                "approve",
                &zeros,
            );
            assert_eq!(status, 503);
            assert_eq!(value, json!({"error": "source_unavailable"}));
            assert_eq!(
                concrete.decided.load(std::sync::atomic::Ordering::SeqCst),
                0,
                "decide must not be called when the source read fails"
            );
            let (status, _, body) =
                owner.send_raw("GET", "/api/v1/projects/project-a/approvals", &[], b"");
            assert_eq!(status, 503);
            assert_eq!(
                serde_json::from_slice::<Value>(&body).unwrap(),
                json!({"error": "source_unavailable"})
            );
            server.shutdown();
        }

        #[allow(clippy::too_many_arguments)]
        fn start_product_pin_server(
            clock: Arc<FixedClock>,
            db_path: &Path,
            redactor_secrets: &[&str],
        ) -> (RunningServer, TempDir, TempDir, Arc<ApprovalStore>) {
            let product_db = open_writer(&clock, db_path, 121);
            let control_db = open_writer(&clock, db_path, 123);
            let cert_dir = tempfile::tempdir().unwrap();
            let audit_dir = tempfile::tempdir().unwrap();
            let clock_dyn = dyn_clock(&clock);
            let clock_control = dyn_clock(&clock);
            let audit = Arc::new(
                AuditLog::open(&audit_dir.path().join("audit.db"), clock_dyn.clone()).unwrap(),
            );
            let store = Arc::new(ApprovalStore::new(box_clock(&clock)));
            let tls = gen_cert(cert_dir.path(), false);
            let config = RemoteConfig {
                mode: Some(BindMode::Lan),
                bind_addr: Some("127.0.0.1:0".parse().unwrap()),
                tls: Some(tls),
                trusted_proxies: vec![],
                allowed_hosts: vec!["localhost".into()],
                allowed_origins: vec!["https://localhost".into()],
                allowed_projects: vec!["project-a".into(), "project-b".into()],
                product_read_only: false,
                socket_path: None,
                allow_wildcard_with_tls: false,
            };
            let secrets: Vec<String> = redactor_secrets.iter().map(|s| (*s).to_string()).collect();
            let redactor = Redactor::new(secrets).unwrap();
            let control = StorageProductControl::new(control_db, clock_control, redactor.clone())
                .with_approvals(Arc::clone(&store));
            let server = start_server_with_product_api(
                config,
                clock_dyn,
                audit,
                redactor,
                ENROLL_TOKEN.into(),
                Arc::new(StorageProductData::new(product_db)),
                Some(Arc::new(control)),
                Some(Arc::new(ApprovalStoreSource::new(Arc::clone(&store)))),
                None,
                None,
            )
            .unwrap();
            (server, cert_dir, audit_dir, store)
        }

        fn pin_request_body(
            scope: &str,
            scope_ref: &str,
            provider: Option<&str>,
            model: Option<&str>,
        ) -> Value {
            json!({
                "action": "set",
                "scope": scope,
                "scope_ref": scope_ref,
                "pinned_provider": provider,
                "pinned_model": model,
            })
        }

        fn pin_clear_request_body(scope: &str, scope_ref: &str) -> Value {
            json!({"action": "clear", "scope": scope, "scope_ref": scope_ref})
        }

        fn pin_write_body(
            scope: &str,
            scope_ref: &str,
            route_mode: &str,
            policy: &str,
            provider: Option<&str>,
            model: Option<&str>,
            approval_id: Option<&str>,
        ) -> Value {
            let mut body = route_scope_set_body(scope, scope_ref, route_mode, policy);
            body["pinned_provider"] = json!(provider);
            body["pinned_model"] = json!(model);
            if let Some(approval_id) = approval_id {
                body["approval_id"] = json!(approval_id);
            }
            body
        }

        fn request_pin_approval(
            client: &mut TlsClient,
            project_id: &str,
            body: &Value,
        ) -> (u16, Value, Vec<u8>) {
            let path = format!("/api/v1/projects/{project_id}/route-scope/pin-approval");
            let (status, _, response) =
                client.send_raw("POST", &path, &[], body.to_string().as_bytes());
            (
                status,
                serde_json::from_slice::<Value>(&response).unwrap_or(Value::Null),
                response,
            )
        }

        #[test]
        fn product_api_route_scope_pin_approval_request_decide_and_consume_flow() {
            let clock = Arc::new(FixedClock::new(NOW));
            let dir = tempfile::tempdir().unwrap();
            let db_path = dir.path().join("pin.sqlite");
            let writer = open_writer(&clock, &db_path, 125);
            drop(writer);
            let (server, cert_dir, audit_dir, store) =
                start_product_pin_server(Arc::clone(&clock), &db_path, &[]);
            let mut owner = connect_tls(&server, cert_dir.path(), "localhost");
            owner.enroll();
            let request_body =
                pin_request_body("task", "task-1", Some("provider-a"), Some("model-x"));

            // Requesting a pending one-time approval returns the exact v9 shape
            // bound to the canonical scope hash.
            let (status, value, response) =
                request_pin_approval(&mut owner, "project-a", &request_body);
            assert_eq!(
                status,
                200,
                "pin approval request: {}",
                String::from_utf8_lossy(&response)
            );
            assert_keys(&value, &PRODUCT_APPROVAL_RESPONSE_KEYS);
            assert_eq!(value["contract_version"], PRODUCT_API_CONTRACT_VERSION);
            assert_keys(&value["approval"], &PRODUCT_APPROVAL_KEYS);
            let approval = &value["approval"];
            let approval_id = approval["approval_id"].as_str().unwrap().to_string();
            let scope_hash = approval["scope_hash"].as_str().unwrap().to_string();
            assert_eq!(approval["project_id"], "project-a");
            assert_eq!(approval["task_id"], "");
            assert_eq!(approval["tool"], "route_scope");
            assert_eq!(approval["operation"], "pin_change");
            assert_eq!(approval["target"], "task:task-1");
            assert_eq!(
                approval["parameters"],
                json!({
                    "scope": "task",
                    "scope_ref": "task-1",
                    "pinned_provider": "provider-a",
                    "pinned_model": "model-x",
                })
            );
            assert_eq!(approval["credential_scope"], json!([]));
            assert_eq!(approval["risk"], "R2_modify");
            assert_eq!(approval["status"], "pending");
            assert_eq!(approval["created_at"], NOW);
            assert_eq!(approval["expires_at"], Value::Null);
            assert_eq!(approval["one_time"], true);
            assert_eq!(approval["decided_at"], Value::Null);
            assert_eq!(approval["decided_by"], Value::Null);
            assert_eq!(scope_hash.len(), 64);
            let expected_scope = pin_change_approval_scope(
                "project-a",
                RouteScopeKind::Task,
                "task-1",
                Some("provider-a"),
                Some("model-x"),
            );
            assert_eq!(scope_hash, expected_scope.request_hash());
            assert_eq!(store.list_pending().len(), 1);

            // An identical pending request reuses the existing record instead
            // of creating a duplicate pending approval.
            let (status, duplicate, duplicate_response) =
                request_pin_approval(&mut owner, "project-a", &request_body);
            assert_eq!(
                status,
                200,
                "duplicate pin approval request: {}",
                String::from_utf8_lossy(&duplicate_response)
            );
            assert_eq!(duplicate["approval"]["approval_id"], approval_id);
            assert_eq!(store.list_pending().len(), 1);

            // The approval is visible in the inbox and reading it authorizes
            // nothing; the write is refused `pin_approval_pending` and leaves
            // the stored row absent.
            let (status, _, inbox_body) =
                owner.send_raw("GET", "/api/v1/projects/project-a/approvals", &[], b"");
            assert_eq!(status, 200);
            let inbox: Value = serde_json::from_slice(&inbox_body).unwrap();
            assert_eq!(inbox["approvals"].as_array().unwrap().len(), 1);
            assert_eq!(inbox["approvals"][0]["approval_id"], approval_id);
            assert_eq!(inbox["approvals"][0]["status"], "pending");
            let pending_write = pin_write_body(
                "task",
                "task-1",
                "pinned",
                "custom",
                Some("provider-a"),
                Some("model-x"),
                Some(&approval_id),
            );
            let (status, _, response) = owner.send_raw(
                "POST",
                "/api/v1/projects/project-a/route-scope",
                &[],
                pending_write.to_string().as_bytes(),
            );
            assert_eq!(
                status,
                409,
                "pending pin write: {}",
                String::from_utf8_lossy(&response)
            );
            assert_eq!(
                serde_json::from_slice::<Value>(&response).unwrap(),
                json!({"error": "pin_approval_pending"})
            );
            let (status, _, listed) =
                owner.send_raw("GET", "/api/v1/projects/project-a/route-scope", &[], b"");
            assert_eq!(status, 200);
            assert_eq!(
                serde_json::from_slice::<Value>(&listed).unwrap()["settings"],
                json!([])
            );

            // A wrong scope hash leaves the approval pending; the exact hash
            // approves it.
            let zeros = "0".repeat(64);
            let (status, wrong, _) =
                approval_decision(&mut owner, "project-a", &approval_id, "approve", &zeros);
            assert_eq!(status, 409, "wrong scope hash: {wrong}");
            assert_eq!(wrong, json!({"error": "scope_mismatch"}));
            assert_eq!(
                store.get(&approval_id).unwrap().status,
                ApprovalStatus::Pending
            );
            let (status, decided, decision_response) = approval_decision(
                &mut owner,
                "project-a",
                &approval_id,
                "approve",
                &scope_hash,
            );
            assert_eq!(
                status,
                200,
                "approve pin approval: {}",
                String::from_utf8_lossy(&decision_response)
            );
            assert_eq!(decided["approval"]["status"], "approved");
            assert!(
                decided["approval"]["decided_by"]
                    .as_str()
                    .is_some_and(|actor| actor.starts_with("remote:"))
            );

            // The approved id applies the pin change and consumes the approval
            // exactly once.
            let (status, _, response) = owner.send_raw(
                "POST",
                "/api/v1/projects/project-a/route-scope",
                &[],
                pending_write.to_string().as_bytes(),
            );
            assert_eq!(
                status,
                200,
                "approved pin write: {}",
                String::from_utf8_lossy(&response)
            );
            let value: Value = serde_json::from_slice(&response).unwrap();
            assert_eq!(value["action"], "set");
            assert_eq!(value["setting"]["scope"], "task");
            assert_eq!(value["setting"]["scope_ref"], "task-1");
            assert_eq!(value["setting"]["route_mode"], "pinned");
            assert_eq!(value["setting"]["pinned_provider"], "provider-a");
            assert_eq!(value["setting"]["pinned_model"], "model-x");
            assert_eq!(
                store.get(&approval_id).unwrap().status,
                ApprovalStatus::Consumed { at: NOW }
            );
            let (status, _, inbox_body) =
                owner.send_raw("GET", "/api/v1/projects/project-a/approvals", &[], b"");
            assert_eq!(status, 200);
            let inbox: Value = serde_json::from_slice(&inbox_body).unwrap();
            assert_eq!(inbox["approvals"], json!([]));

            // A non-pin update that keeps the stored pin pair needs no approval.
            let mut keep_pin = route_scope_set_body("task", "task-1", "pinned", "standard");
            keep_pin["pinned_provider"] = json!("provider-a");
            keep_pin["pinned_model"] = json!("model-x");
            let (status, _, response) = owner.send_raw(
                "POST",
                "/api/v1/projects/project-a/route-scope",
                &[],
                keep_pin.to_string().as_bytes(),
            );
            assert_eq!(status, 200);
            let value: Value = serde_json::from_slice(&response).unwrap();
            assert_eq!(value["setting"]["policy"], "standard");
            assert_eq!(value["setting"]["pinned_provider"], "provider-a");
            assert_eq!(value["setting"]["pinned_model"], "model-x");

            // A non-pin keep-pin update with an approved approval_id supplied
            // leaves that approval approved and unconsumed.
            let (status, keep_req, _) = request_pin_approval(
                &mut owner,
                "project-a",
                &pin_request_body("task", "task-1", Some("provider-a"), Some("model-x")),
            );
            assert_eq!(status, 200);
            let keep_id = keep_req["approval"]["approval_id"]
                .as_str()
                .unwrap()
                .to_string();
            let keep_hash = keep_req["approval"]["scope_hash"]
                .as_str()
                .unwrap()
                .to_string();
            let (status, _, _) =
                approval_decision(&mut owner, "project-a", &keep_id, "approve", &keep_hash);
            assert_eq!(status, 200);
            let mut keep_pin_with_id = keep_pin.clone();
            keep_pin_with_id["approval_id"] = json!(keep_id);
            let (status, _, response) = owner.send_raw(
                "POST",
                "/api/v1/projects/project-a/route-scope",
                &[],
                keep_pin_with_id.to_string().as_bytes(),
            );
            assert_eq!(status, 200);
            let value: Value = serde_json::from_slice(&response).unwrap();
            assert_eq!(value["setting"]["policy"], "standard");
            assert!(matches!(
                store.get(&keep_id).unwrap().status,
                ApprovalStatus::Approved { .. }
            ));

            // Clearing an absent row with an approved approval_id is an
            // idempotent 200 and leaves the approval approved and unconsumed.
            let (status, absent_req, _) = request_pin_approval(
                &mut owner,
                "project-a",
                &pin_clear_request_body("task", "task-absent"),
            );
            assert_eq!(status, 200);
            let absent_id = absent_req["approval"]["approval_id"]
                .as_str()
                .unwrap()
                .to_string();
            let absent_hash = absent_req["approval"]["scope_hash"]
                .as_str()
                .unwrap()
                .to_string();
            let (status, _, _) =
                approval_decision(&mut owner, "project-a", &absent_id, "approve", &absent_hash);
            assert_eq!(status, 200);
            let absent_clear = json!({
                "action": "clear",
                "scope": "task",
                "scope_ref": "task-absent",
                "approval_id": absent_id,
            });
            let (status, _, response) = owner.send_raw(
                "POST",
                "/api/v1/projects/project-a/route-scope",
                &[],
                absent_clear.to_string().as_bytes(),
            );
            assert_eq!(status, 200);
            let value: Value = serde_json::from_slice(&response).unwrap();
            assert_eq!(value["action"], "clear");
            assert_eq!(value["setting"], Value::Null);
            assert!(matches!(
                store.get(&absent_id).unwrap().status,
                ApprovalStatus::Approved { .. }
            ));

            // A second use of the consumed approval for the same canonical
            // scope is refused `pin_approval_consumed` and leaves the row
            // byte-identical.
            {
                let mut seed = open_writer(&clock, &db_path, 127);
                seed.set_route_scope_setting(
                    &RouteScopeSettingDraft {
                        project_id: "project-a".into(),
                        scope: RouteScopeKind::Task,
                        scope_ref: "task-1".into(),
                        route_mode: RouteMode::Pinned,
                        policy: ProjectPolicy::Standard,
                        local_only: false,
                        allowed_providers: None,
                        pinned_provider: Some("provider-a".into()),
                        pinned_model: Some("model-y".into()),
                        paid_fallback_authorized: None,
                        pin_change_approved: true,
                    },
                    clock.as_ref(),
                )
                .unwrap();
            }
            let (status, _, response) = owner.send_raw(
                "POST",
                "/api/v1/projects/project-a/route-scope",
                &[],
                pending_write.to_string().as_bytes(),
            );
            assert_eq!(
                status,
                409,
                "consumed pin write: {}",
                String::from_utf8_lossy(&response)
            );
            assert_eq!(
                serde_json::from_slice::<Value>(&response).unwrap(),
                json!({"error": "pin_approval_consumed"})
            );
            let (status, _, listed) =
                owner.send_raw("GET", "/api/v1/projects/project-a/route-scope", &[], b"");
            assert_eq!(status, 200);
            let listed: Value = serde_json::from_slice(&listed).unwrap();
            assert_eq!(listed["settings"][0]["pinned_model"], "model-y");

            // Clear flow: a clear approval removes a pinned row once; reusing
            // it after the row is re-seeded is refused `pin_approval_consumed`.
            let (status, value, _) = request_pin_approval(
                &mut owner,
                "project-a",
                &pin_clear_request_body("task", "task-1"),
            );
            assert_eq!(status, 200);
            assert_eq!(
                value["approval"]["parameters"]["pinned_provider"],
                Value::Null
            );
            assert_eq!(value["approval"]["parameters"]["pinned_model"], Value::Null);
            let clear_id = value["approval"]["approval_id"]
                .as_str()
                .unwrap()
                .to_string();
            let clear_hash = value["approval"]["scope_hash"]
                .as_str()
                .unwrap()
                .to_string();
            let (status, denied, _) =
                approval_decision(&mut owner, "project-a", &clear_id, "approve", &clear_hash);
            assert_eq!(status, 200, "approve clear approval: {denied}");
            let clear_body = json!({
                "action": "clear",
                "scope": "task",
                "scope_ref": "task-1",
                "approval_id": clear_id,
            });
            let (status, _, response) = owner.send_raw(
                "POST",
                "/api/v1/projects/project-a/route-scope",
                &[],
                clear_body.to_string().as_bytes(),
            );
            assert_eq!(
                status,
                200,
                "clear pinned row: {}",
                String::from_utf8_lossy(&response)
            );
            let value: Value = serde_json::from_slice(&response).unwrap();
            assert_eq!(value["action"], "clear");
            assert_eq!(value["setting"]["pinned_model"], "model-y");
            {
                let mut seed = open_writer(&clock, &db_path, 129);
                seed.set_route_scope_setting(
                    &RouteScopeSettingDraft {
                        project_id: "project-a".into(),
                        scope: RouteScopeKind::Task,
                        scope_ref: "task-1".into(),
                        route_mode: RouteMode::Pinned,
                        policy: ProjectPolicy::Standard,
                        local_only: false,
                        allowed_providers: None,
                        pinned_provider: Some("provider-a".into()),
                        pinned_model: Some("model-z".into()),
                        paid_fallback_authorized: None,
                        pin_change_approved: true,
                    },
                    clock.as_ref(),
                )
                .unwrap();
            }
            let (status, _, response) = owner.send_raw(
                "POST",
                "/api/v1/projects/project-a/route-scope",
                &[],
                clear_body.to_string().as_bytes(),
            );
            assert_eq!(
                status,
                409,
                "consumed clear: {}",
                String::from_utf8_lossy(&response)
            );
            assert_eq!(
                serde_json::from_slice::<Value>(&response).unwrap(),
                json!({"error": "pin_approval_consumed"})
            );
            let (status, _, listed) =
                owner.send_raw("GET", "/api/v1/projects/project-a/route-scope", &[], b"");
            assert_eq!(status, 200);
            let listed: Value = serde_json::from_slice(&listed).unwrap();
            assert_eq!(listed["settings"][0]["pinned_model"], "model-z");
            server.shutdown();

            let audit = rusqlite::Connection::open(audit_dir.path().join("audit.db")).unwrap();
            let request_rows: Vec<String> = audit
                .prepare(
                    "SELECT detail_json FROM audit_log WHERE action = 'remote_session'
                     AND outcome = 'allowed'
                     AND detail_json LIKE '%route_scope_pin_approval_request%'
                     ORDER BY seq ASC",
                )
                .unwrap()
                .query_map([], |row| row.get(0))
                .unwrap()
                .map(Result::unwrap)
                .collect();
            assert_eq!(request_rows.len(), 5);
            let mut task_ref_1 = 0;
            let mut absent_refs = 0;
            for detail in &request_rows {
                let detail: Value = serde_json::from_str(detail).unwrap();
                assert_keys(&detail, &["action", "approval_id", "scope", "scope_ref"]);
                assert_eq!(detail["action"], "route_scope_pin_approval_request");
                assert_eq!(detail["scope"], "task");
                match detail["scope_ref"].as_str() {
                    Some("task-1") => task_ref_1 += 1,
                    Some("task-absent") => absent_refs += 1,
                    other => panic!("unexpected audit scope_ref: {other:?}"),
                }
            }
            assert_eq!(task_ref_1, 4);
            assert_eq!(absent_refs, 1);
            let leaked_pin: i64 = audit
                .query_row(
                    "SELECT COUNT(*) FROM audit_log WHERE outcome = 'allowed'
                     AND (detail_json LIKE '%provider-a%' OR detail_json LIKE '%model-x%')",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(leaked_pin, 0, "allowed audit rows carry no pin values");
            let consumed_rows: i64 = audit
                .query_row(
                    "SELECT COUNT(*) FROM audit_log WHERE action = 'blocked_action'
                     AND detail_json LIKE '%\"reason\":\"pin_approval_consumed\"%'",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(consumed_rows, 2);
        }

        #[test]
        fn product_api_route_scope_pin_approval_refusals_boundaries_and_redaction() {
            let clock = Arc::new(FixedClock::new(NOW));
            let dir = tempfile::tempdir().unwrap();
            let db_path = dir.path().join("pin-refusals.sqlite");
            let writer = open_writer(&clock, &db_path, 131);
            drop(writer);
            let (server, cert_dir, audit_dir, store) =
                start_product_pin_server(Arc::clone(&clock), &db_path, &[]);
            let mut owner = connect_tls(&server, cert_dir.path(), "localhost");
            owner.enroll();

            // Missing id, unknown id and pending request labels.
            let pin_body = pin_write_body(
                "task",
                "task-1",
                "pinned",
                "custom",
                Some("provider-a"),
                Some("model-x"),
                None,
            );
            let (status, _, response) = owner.send_raw(
                "POST",
                "/api/v1/projects/project-a/route-scope",
                &[],
                pin_body.to_string().as_bytes(),
            );
            assert_eq!(status, 409);
            assert_eq!(
                serde_json::from_slice::<Value>(&response).unwrap(),
                json!({"error": "pin_approval_required"})
            );
            let unknown_id = pin_write_body(
                "task",
                "task-1",
                "pinned",
                "custom",
                Some("provider-a"),
                Some("model-x"),
                Some("approval-999999"),
            );
            let (status, _, response) = owner.send_raw(
                "POST",
                "/api/v1/projects/project-a/route-scope",
                &[],
                unknown_id.to_string().as_bytes(),
            );
            assert_eq!(status, 409);
            assert_eq!(
                serde_json::from_slice::<Value>(&response).unwrap(),
                json!({"error": "pin_approval_missing"})
            );

            // Denied label.
            let (status, denied_req, _) = request_pin_approval(
                &mut owner,
                "project-a",
                &pin_request_body("task", "task-denied", Some("provider-a"), Some("model-x")),
            );
            assert_eq!(status, 200);
            let denied_id = denied_req["approval"]["approval_id"]
                .as_str()
                .unwrap()
                .to_string();
            let denied_hash = denied_req["approval"]["scope_hash"]
                .as_str()
                .unwrap()
                .to_string();
            let (status, _, _) =
                approval_decision(&mut owner, "project-a", &denied_id, "deny", &denied_hash);
            assert_eq!(status, 200);
            let (status, _, response) = owner.send_raw(
                "POST",
                "/api/v1/projects/project-a/route-scope",
                &[],
                pin_write_body(
                    "task",
                    "task-denied",
                    "pinned",
                    "custom",
                    Some("provider-a"),
                    Some("model-x"),
                    Some(&denied_id),
                )
                .to_string()
                .as_bytes(),
            );
            assert_eq!(status, 409);
            assert_eq!(
                serde_json::from_slice::<Value>(&response).unwrap(),
                json!({"error": "pin_approval_denied"})
            );

            // Expired label: seed an expiring approval, approve it, then move
            // the fixed clock past expiry.
            let expired_scope = pin_change_approval_scope(
                "project-a",
                RouteScopeKind::Task,
                "task-expired",
                Some("provider-a"),
                Some("model-x"),
            );
            let expired_id = store.submit(expired_scope, Some(NOW + 50), true).unwrap();
            let expired_hash = store.get(&expired_id).unwrap().scope_hash;
            let (status, _, _) = approval_decision(
                &mut owner,
                "project-a",
                &expired_id,
                "approve",
                &expired_hash,
            );
            assert_eq!(status, 200);
            clock.set(NOW + 60);
            let (status, _, response) = owner.send_raw(
                "POST",
                "/api/v1/projects/project-a/route-scope",
                &[],
                pin_write_body(
                    "task",
                    "task-expired",
                    "pinned",
                    "custom",
                    Some("provider-a"),
                    Some("model-x"),
                    Some(&expired_id),
                )
                .to_string()
                .as_bytes(),
            );
            assert_eq!(status, 409);
            assert_eq!(
                serde_json::from_slice::<Value>(&response).unwrap(),
                json!({"error": "pin_approval_expired"})
            );
            assert!(
                matches!(
                    store.get(&expired_id).unwrap().status,
                    ApprovalStatus::Expired { at } if at == NOW + 60
                ),
                "the expired approval transitions to `expired` on the refusal"
            );
            // A second attempt against the already-`expired` record keeps the
            // fixed expiry label and the recorded `expired` status.
            let (status, _, response) = owner.send_raw(
                "POST",
                "/api/v1/projects/project-a/route-scope",
                &[],
                pin_write_body(
                    "task",
                    "task-expired",
                    "pinned",
                    "custom",
                    Some("provider-a"),
                    Some("model-x"),
                    Some(&expired_id),
                )
                .to_string()
                .as_bytes(),
            );
            assert_eq!(status, 409);
            assert_eq!(
                serde_json::from_slice::<Value>(&response).unwrap(),
                json!({"error": "pin_approval_expired"})
            );
            assert!(matches!(
                store.get(&expired_id).unwrap().status,
                ApprovalStatus::Expired { at } if at == NOW + 60
            ));
            clock.set(NOW);

            // Not-one-time label.
            let not_one_time_scope = pin_change_approval_scope(
                "project-a",
                RouteScopeKind::Task,
                "task-not-one-time",
                Some("provider-a"),
                Some("model-x"),
            );
            let not_one_time_id = store.submit(not_one_time_scope, None, false).unwrap();
            let not_one_time_hash = store.get(&not_one_time_id).unwrap().scope_hash;
            let (status, _, _) = approval_decision(
                &mut owner,
                "project-a",
                &not_one_time_id,
                "approve",
                &not_one_time_hash,
            );
            assert_eq!(status, 200);
            let (status, _, response) = owner.send_raw(
                "POST",
                "/api/v1/projects/project-a/route-scope",
                &[],
                pin_write_body(
                    "task",
                    "task-not-one-time",
                    "pinned",
                    "custom",
                    Some("provider-a"),
                    Some("model-x"),
                    Some(&not_one_time_id),
                )
                .to_string()
                .as_bytes(),
            );
            assert_eq!(status, 409);
            assert_eq!(
                serde_json::from_slice::<Value>(&response).unwrap(),
                json!({"error": "pin_approval_not_one_time"})
            );
            assert!(matches!(
                store.get(&not_one_time_id).unwrap().status,
                ApprovalStatus::Approved { .. }
            ));

            // A mismatched target maps to `pin_approval_mismatch` without
            // mutating the approval; a foreign-project approval is
            // indistinguishable from a missing id (`pin_approval_missing`) and
            // also leaves the approval unchanged.
            let (status, mismatch_req, _) = request_pin_approval(
                &mut owner,
                "project-a",
                &pin_request_body("task", "task-m1", Some("provider-a"), Some("model-x")),
            );
            assert_eq!(status, 200);
            let mismatch_id = mismatch_req["approval"]["approval_id"]
                .as_str()
                .unwrap()
                .to_string();
            let mismatch_hash = mismatch_req["approval"]["scope_hash"]
                .as_str()
                .unwrap()
                .to_string();
            let (status, _, _) = approval_decision(
                &mut owner,
                "project-a",
                &mismatch_id,
                "approve",
                &mismatch_hash,
            );
            assert_eq!(status, 200);
            let (status, _, response) = owner.send_raw(
                "POST",
                "/api/v1/projects/project-a/route-scope",
                &[],
                pin_write_body(
                    "task",
                    "task-m2",
                    "pinned",
                    "custom",
                    Some("provider-a"),
                    Some("model-x"),
                    Some(&mismatch_id),
                )
                .to_string()
                .as_bytes(),
            );
            assert_eq!(status, 409);
            assert_eq!(
                serde_json::from_slice::<Value>(&response).unwrap(),
                json!({"error": "pin_approval_mismatch"})
            );
            assert!(matches!(
                store.get(&mismatch_id).unwrap().status,
                ApprovalStatus::Approved { .. }
            ));
            let (status, foreign_req, _) = request_pin_approval(
                &mut owner,
                "project-b",
                &pin_request_body("task", "task-foreign", Some("provider-a"), Some("model-x")),
            );
            assert_eq!(status, 200);
            let foreign_id = foreign_req["approval"]["approval_id"]
                .as_str()
                .unwrap()
                .to_string();
            let foreign_hash = foreign_req["approval"]["scope_hash"]
                .as_str()
                .unwrap()
                .to_string();
            let (status, _, _) = approval_decision(
                &mut owner,
                "project-b",
                &foreign_id,
                "approve",
                &foreign_hash,
            );
            assert_eq!(status, 200);
            // A project-b approval cannot change a project-a target.
            let (status, _, response) = owner.send_raw(
                "POST",
                "/api/v1/projects/project-a/route-scope",
                &[],
                pin_write_body(
                    "task",
                    "task-foreign",
                    "pinned",
                    "custom",
                    Some("provider-a"),
                    Some("model-x"),
                    Some(&foreign_id),
                )
                .to_string()
                .as_bytes(),
            );
            assert_eq!(
                status,
                409,
                "foreign approval: {}",
                String::from_utf8_lossy(&response)
            );
            assert_eq!(
                serde_json::from_slice::<Value>(&response).unwrap(),
                json!({"error": "pin_approval_missing"})
            );
            assert!(matches!(
                store.get(&foreign_id).unwrap().status,
                ApprovalStatus::Approved { .. }
            ));
            // No project-a or project-b row was stored by the refusals.
            let (status, _, listed) =
                owner.send_raw("GET", "/api/v1/projects/project-a/route-scope", &[], b"");
            assert_eq!(status, 200);
            assert_eq!(
                serde_json::from_slice::<Value>(&listed).unwrap()["settings"],
                json!([])
            );
            let (status, _, listed) =
                owner.send_raw("GET", "/api/v1/projects/project-b/route-scope", &[], b"");
            assert_eq!(status, 200);
            assert_eq!(
                serde_json::from_slice::<Value>(&listed).unwrap()["settings"],
                json!([])
            );

            // Route-level mismatch variations: provider-only, model-only,
            // scope-kind and the project scope_ref path each map to
            // `pin_approval_mismatch` and leave the approval approved.
            fn request_and_approve_pin(
                owner: &mut TlsClient,
                project_id: &str,
                body: &Value,
            ) -> String {
                let (status, value, _) = request_pin_approval(owner, project_id, body);
                assert_eq!(status, 200);
                let id = value["approval"]["approval_id"]
                    .as_str()
                    .unwrap()
                    .to_string();
                let hash = value["approval"]["scope_hash"]
                    .as_str()
                    .unwrap()
                    .to_string();
                let (status, _, _) = approval_decision(owner, project_id, &id, "approve", &hash);
                assert_eq!(status, 200);
                id
            }
            let mismatch_cases: Vec<(String, Value)> = vec![
                (
                    request_and_approve_pin(
                        &mut owner,
                        "project-a",
                        &pin_request_body(
                            "task",
                            "task-mprov",
                            Some("provider-a"),
                            Some("model-x"),
                        ),
                    ),
                    pin_write_body(
                        "task",
                        "task-mprov",
                        "pinned",
                        "custom",
                        Some("provider-b"),
                        Some("model-x"),
                        None,
                    ),
                ),
                (
                    request_and_approve_pin(
                        &mut owner,
                        "project-a",
                        &pin_request_body(
                            "task",
                            "task-mmodel",
                            Some("provider-a"),
                            Some("model-x"),
                        ),
                    ),
                    pin_write_body(
                        "task",
                        "task-mmodel",
                        "pinned",
                        "custom",
                        Some("provider-a"),
                        Some("model-y"),
                        None,
                    ),
                ),
                (
                    request_and_approve_pin(
                        &mut owner,
                        "project-a",
                        &pin_request_body(
                            "task",
                            "task-mkind",
                            Some("provider-a"),
                            Some("model-x"),
                        ),
                    ),
                    pin_write_body(
                        "agent",
                        "task-mkind",
                        "pinned",
                        "custom",
                        Some("provider-a"),
                        Some("model-x"),
                        None,
                    ),
                ),
                (
                    request_and_approve_pin(
                        &mut owner,
                        "project-a",
                        &pin_request_body(
                            "project",
                            "project-a",
                            Some("provider-a"),
                            Some("model-x"),
                        ),
                    ),
                    pin_write_body(
                        "task",
                        "project-a",
                        "pinned",
                        "custom",
                        Some("provider-a"),
                        Some("model-x"),
                        None,
                    ),
                ),
            ];
            for (approval_id, mut body) in mismatch_cases {
                body["approval_id"] = json!(approval_id);
                let (status, _, response) = owner.send_raw(
                    "POST",
                    "/api/v1/projects/project-a/route-scope",
                    &[],
                    body.to_string().as_bytes(),
                );
                assert_eq!(
                    status,
                    409,
                    "mismatch variation {}: {}",
                    approval_id,
                    String::from_utf8_lossy(&response)
                );
                assert_eq!(
                    serde_json::from_slice::<Value>(&response).unwrap(),
                    json!({"error": "pin_approval_mismatch"})
                );
                assert!(matches!(
                    store.get(&approval_id).unwrap().status,
                    ApprovalStatus::Approved { .. }
                ));
            }
            let (status, _, listed) =
                owner.send_raw("GET", "/api/v1/projects/project-a/route-scope", &[], b"");
            assert_eq!(status, 200);
            assert_eq!(
                serde_json::from_slice::<Value>(&listed).unwrap()["settings"],
                json!([])
            );

            // A refused pin change against an existing row leaves the full
            // stored row byte-identical, including `updated_at`.
            {
                let mut seed = open_writer(&clock, &db_path, 137);
                seed.set_route_scope_setting(
                    &RouteScopeSettingDraft {
                        project_id: "project-a".into(),
                        scope: RouteScopeKind::Task,
                        scope_ref: "task-existing".into(),
                        route_mode: RouteMode::Pinned,
                        policy: ProjectPolicy::Standard,
                        local_only: false,
                        allowed_providers: None,
                        pinned_provider: Some("provider-a".into()),
                        pinned_model: Some("model-x".into()),
                        paid_fallback_authorized: None,
                        pin_change_approved: true,
                    },
                    clock.as_ref(),
                )
                .unwrap();
            }
            let (status, _, listed) =
                owner.send_raw("GET", "/api/v1/projects/project-a/route-scope", &[], b"");
            assert_eq!(status, 200);
            let before: Value = serde_json::from_slice(&listed).unwrap();
            let original_row = before["settings"]
                .as_array()
                .unwrap()
                .iter()
                .find(|row| row["scope_ref"] == "task-existing")
                .cloned()
                .expect("seeded row");
            assert_eq!(original_row["updated_at"], json!(NOW));
            clock.set(NOW + 10);
            let (status, _, response) = owner.send_raw(
                "POST",
                "/api/v1/projects/project-a/route-scope",
                &[],
                pin_write_body(
                    "task",
                    "task-existing",
                    "pinned",
                    "custom",
                    Some("provider-a"),
                    Some("model-z"),
                    Some("approval-999999"),
                )
                .to_string()
                .as_bytes(),
            );
            assert_eq!(status, 409);
            assert_eq!(
                serde_json::from_slice::<Value>(&response).unwrap(),
                json!({"error": "pin_approval_missing"})
            );
            clock.set(NOW);
            let (status, _, listed) =
                owner.send_raw("GET", "/api/v1/projects/project-a/route-scope", &[], b"");
            assert_eq!(status, 200);
            let after: Value = serde_json::from_slice(&listed).unwrap();
            let current_row = after["settings"]
                .as_array()
                .unwrap()
                .iter()
                .find(|row| row["scope_ref"] == "task-existing")
                .cloned()
                .expect("original row");
            assert_eq!(current_row, original_row);

            // Request-route invalid bodies create no approval.
            let pending_before = store.list_pending().len();
            let invalid_bodies: Vec<String> = vec![
                "[]".into(),
                "not json".into(),
                json!({"scope": "task", "scope_ref": "t", "pinned_provider": null, "pinned_model": null}).to_string(),
                json!({"action": "remove", "scope": "task", "scope_ref": "t", "pinned_provider": null, "pinned_model": null}).to_string(),
                pin_request_body("global", "", None, None).to_string(),
                pin_request_body("request", "t", None, None).to_string(),
                pin_clear_request_body("project", "project-b").to_string(),
                json!({"action": "set", "scope": "task", "scope_ref": "t", "pinned_provider": null}).to_string(),
                json!({"action": "set", "scope": "task", "scope_ref": "t", "pinned_provider": null, "pinned_model": null, "extra": 1}).to_string(),
                json!({"action": "set", "scope": "task", "scope_ref": "t", "pinned_provider": 7, "pinned_model": null}).to_string(),
                pin_request_body("task", "t", Some(&"p".repeat(65)), None).to_string(),
                pin_request_body("task", "t", None, Some(&"m".repeat(PRODUCT_ROUTE_SCOPE_REF_CHARS + 1))).to_string(),
                json!({"action": "clear", "scope": "task", "scope_ref": "t", "pinned_provider": null}).to_string(),
                pin_clear_request_body("task", "bad/ref").to_string(),
                pin_clear_request_body("task", &"r".repeat(PRODUCT_ROUTE_SCOPE_REF_CHARS + 1)).to_string(),
            ];
            for body in invalid_bodies {
                let (status, value, _) = request_pin_approval(
                    &mut owner,
                    "project-a",
                    &serde_json::from_str::<Value>(&body).unwrap_or(Value::Null),
                );
                assert_eq!(status, 400, "pin request body {body}: {value}");
                assert_eq!(value, json!({"error": "invalid_body"}));
            }
            // Malformed raw JSON is refused too.
            let (status, _, response) = owner.send_raw(
                "POST",
                "/api/v1/projects/project-a/route-scope/pin-approval",
                &[],
                b"not-json",
            );
            assert_eq!(status, 400);
            assert_eq!(
                serde_json::from_slice::<Value>(&response).unwrap(),
                json!({"error": "invalid_body"})
            );
            // Non-empty query is invalid_body.
            let (status, _, response) = owner.send_raw(
                "POST",
                "/api/v1/projects/project-a/route-scope/pin-approval?x=1",
                &[],
                pin_request_body("task", "t", None, None)
                    .to_string()
                    .as_bytes(),
            );
            assert_eq!(status, 400);
            assert_eq!(
                serde_json::from_slice::<Value>(&response).unwrap(),
                json!({"error": "invalid_body"})
            );
            // Duplicate and mixed unknown query parameters are refused too.
            for query in ["x=1&x=1", "x=1&y=2", "cursor=abc"] {
                let path = format!("/api/v1/projects/project-a/route-scope/pin-approval?{query}");
                let (status, _, response) = owner.send_raw(
                    "POST",
                    &path,
                    &[],
                    pin_request_body("task", "t", None, None)
                        .to_string()
                        .as_bytes(),
                );
                assert_eq!(status, 400, "query {query}");
                assert_eq!(
                    serde_json::from_slice::<Value>(&response).unwrap(),
                    json!({"error": "invalid_body"})
                );
            }
            assert_eq!(
                store.list_pending().len(),
                pending_before,
                "invalid pin-approval requests create no approval"
            );

            // The write route refuses an explicit null, wrong-type or overlong
            // approval_id as invalid_body.
            for approval_value in [
                Value::Null,
                json!(7),
                json!(""),
                json!("bad/id"),
                json!("bad id"),
                json!("a".repeat(PRODUCT_PIN_APPROVAL_ID_CHARS + 1)),
            ] {
                let mut body = pin_write_body(
                    "task",
                    "task-bad-id",
                    "pinned",
                    "custom",
                    Some("provider-a"),
                    Some("model-x"),
                    None,
                );
                body["approval_id"] = approval_value.clone();
                let (status, _, response) = owner.send_raw(
                    "POST",
                    "/api/v1/projects/project-a/route-scope",
                    &[],
                    body.to_string().as_bytes(),
                );
                assert_eq!(status, 400, "approval_id {approval_value}");
                assert_eq!(
                    serde_json::from_slice::<Value>(&response).unwrap(),
                    json!({"error": "invalid_body"})
                );
            }
            let clear_null = json!({
                "action": "clear",
                "scope": "task",
                "scope_ref": "task-bad-id",
                "approval_id": null,
            });
            let (status, _, response) = owner.send_raw(
                "POST",
                "/api/v1/projects/project-a/route-scope",
                &[],
                clear_null.to_string().as_bytes(),
            );
            assert_eq!(status, 400);
            assert_eq!(
                serde_json::from_slice::<Value>(&response).unwrap(),
                json!({"error": "invalid_body"})
            );
            let clear_empty = json!({
                "action": "clear",
                "scope": "task",
                "scope_ref": "task-bad-id",
                "approval_id": "",
            });
            let (status, _, response) = owner.send_raw(
                "POST",
                "/api/v1/projects/project-a/route-scope",
                &[],
                clear_empty.to_string().as_bytes(),
            );
            assert_eq!(status, 400);
            assert_eq!(
                serde_json::from_slice::<Value>(&response).unwrap(),
                json!({"error": "invalid_body"})
            );

            // Role, anonymous and foreign-project guards.
            {
                server.shared.sessions.execute_for_test(&format!(
                    "UPDATE device_sessions SET role = 'member' WHERE session_id = '{}'",
                    owner.session_id
                ));
            }
            let (status, value, _) = request_pin_approval(
                &mut owner,
                "project-a",
                &pin_request_body("task", "t", None, None),
            );
            assert_eq!(status, 403, "non-owner pin request: {value}");
            assert_eq!(value, json!({"error": "owner_required"}));
            {
                server.shared.sessions.execute_for_test(&format!(
                    "UPDATE device_sessions SET role = 'owner' WHERE session_id = '{}'",
                    owner.session_id
                ));
            }
            let (status, value, _) =
                request_pin_approval(&mut owner, "project-a", &json!({"action": "clear"}));
            assert_eq!(status, 400, "invalid body before project guard: {value}");
            // Pending pin-change approvals are bounded globally by the request
            // route; pending approvals for other `(tool, operation)` pairs are
            // excluded from the pin cap even when the store is already at the
            // limit. An identical pending request is reused even at the cap
            // and a new distinct scope over the cap is refused
            // `pin_approval_limit`.
            for index in 0..PRODUCT_PIN_APPROVAL_PENDING_LIMIT {
                let mut unrelated = pin_change_approval_scope(
                    "project-a",
                    RouteScopeKind::Task,
                    &format!("unrelated-{index}"),
                    None,
                    None,
                );
                if index % 2 == 0 {
                    unrelated.tool = "http".into();
                    unrelated.operation = "publish".into();
                } else {
                    unrelated.operation = "other_operation".into();
                }
                store.submit(unrelated, None, true).unwrap();
            }
            let pin_pending_count = || {
                store
                    .list_pending()
                    .into_iter()
                    .filter(|approval| {
                        approval.scope.tool == "route_scope"
                            && approval.scope.operation == "pin_change"
                    })
                    .count()
            };
            assert_eq!(
                store.list_pending().len(),
                PRODUCT_PIN_APPROVAL_PENDING_LIMIT
            );
            assert_eq!(pin_pending_count(), 0);
            let (status, probe, _) = request_pin_approval(
                &mut owner,
                "project-a",
                &pin_request_body(
                    "task",
                    "task-limit-probe",
                    Some("provider-a"),
                    Some("model-x"),
                ),
            );
            assert_eq!(
                status, 200,
                "unrelated pending approvals do not count against the pin cap: {probe}"
            );
            let probe_id = probe["approval"]["approval_id"]
                .as_str()
                .unwrap()
                .to_string();
            store.withdraw_pending(&probe_id).unwrap();
            let seeded_ids: Vec<String> = (0..PRODUCT_PIN_APPROVAL_PENDING_LIMIT)
                .map(|index| {
                    store
                        .submit(
                            pin_change_approval_scope(
                                "project-a",
                                RouteScopeKind::Task,
                                &format!("task-limit-{index}"),
                                Some("provider-a"),
                                Some("model-x"),
                            ),
                            None,
                            true,
                        )
                        .unwrap()
                })
                .collect();
            assert_eq!(pin_pending_count(), PRODUCT_PIN_APPROVAL_PENDING_LIMIT);
            assert_eq!(
                store.list_pending().len(),
                PRODUCT_PIN_APPROVAL_PENDING_LIMIT * 2,
                "unrelated pending approvals remain alongside the pin cap"
            );
            let (status, reused, _) = request_pin_approval(
                &mut owner,
                "project-a",
                &pin_request_body("task", "task-limit-0", Some("provider-a"), Some("model-x")),
            );
            assert_eq!(status, 200, "reuse at cap: {reused}");
            assert_eq!(reused["approval"]["approval_id"], seeded_ids[0]);
            assert_eq!(pin_pending_count(), PRODUCT_PIN_APPROVAL_PENDING_LIMIT);
            assert_eq!(
                store.list_pending().len(),
                PRODUCT_PIN_APPROVAL_PENDING_LIMIT * 2
            );
            let (status, overflow, _) = request_pin_approval(
                &mut owner,
                "project-a",
                &pin_request_body(
                    "task",
                    "task-limit-overflow",
                    Some("provider-a"),
                    Some("model-x"),
                ),
            );
            assert_eq!(status, 409, "pending cap: {overflow}");
            assert_eq!(overflow, json!({"error": "pin_approval_limit"}));
            assert_eq!(pin_pending_count(), PRODUCT_PIN_APPROVAL_PENDING_LIMIT);
            assert_eq!(
                store.list_pending().len(),
                PRODUCT_PIN_APPROVAL_PENDING_LIMIT * 2
            );
            {
                server.shared.sessions.execute_for_test(&format!(
                    "UPDATE device_sessions SET allowed_projects = '{}' WHERE session_id = '{}'",
                    json!(vec!["project-b"]),
                    owner.session_id
                ));
            }
            let (status, value, _) = request_pin_approval(
                &mut owner,
                "project-a",
                &pin_request_body("task", "t", None, None),
            );
            assert_eq!(status, 403, "foreign project pin request: {value}");
            assert_eq!(value, json!({"error": "project not allowed"}));
            let mut anonymous = connect_tls(&server, cert_dir.path(), "localhost");
            let (status, _, _) = anonymous.send_raw(
                "POST",
                "/api/v1/projects/project-a/route-scope/pin-approval",
                &[],
                pin_request_body("task", "t", None, None)
                    .to_string()
                    .as_bytes(),
            );
            assert_eq!(status, 401);
            server.shutdown();

            // Read-only instance refuses the pin-approval request route.
            let readonly_db = open_writer(&clock, &db_path, 133);
            let (readonly_server, readonly_cert, _) = start_product_server_with_scope(
                Arc::clone(&clock),
                Arc::new(StorageProductData::new(readonly_db)),
                &[],
                vec!["project-a".into()],
                true,
            );
            let mut readonly = connect_tls(&readonly_server, readonly_cert.path(), "localhost");
            readonly.enroll();
            let (status, _, response) = readonly.send_raw(
                "POST",
                "/api/v1/projects/project-a/route-scope/pin-approval",
                &[],
                pin_request_body("task", "t", None, None)
                    .to_string()
                    .as_bytes(),
            );
            assert_eq!(status, 403);
            assert_eq!(
                serde_json::from_slice::<Value>(&response).unwrap(),
                json!({"error": "route_not_allowed"})
            );
            readonly_server.shutdown();

            // Missing approval source: request route 503; control without a
            // shared store refuses a pin change with an approval id 503.
            let (no_source_server, no_source_cert, _) =
                start_product_control_server(Arc::clone(&clock), &db_path, &[]);
            let mut no_source = connect_tls(&no_source_server, no_source_cert.path(), "localhost");
            no_source.enroll();
            let (status, value, _) = request_pin_approval(
                &mut no_source,
                "project-a",
                &pin_request_body("task", "t", None, None),
            );
            assert_eq!(status, 503, "missing approval source: {value}");
            assert_eq!(value, json!({"error": "source_unavailable"}));
            let (status, _, response) = no_source.send_raw(
                "POST",
                "/api/v1/projects/project-a/route-scope",
                &[],
                pin_write_body(
                    "task",
                    "task-no-bridge",
                    "pinned",
                    "custom",
                    Some("provider-a"),
                    Some("model-x"),
                    Some("approval-000001"),
                )
                .to_string()
                .as_bytes(),
            );
            assert_eq!(status, 503);
            assert_eq!(
                serde_json::from_slice::<Value>(&response).unwrap(),
                json!({"error": "source_unavailable"})
            );
            no_source_server.shutdown();

            // In-memory fixture server keeps its unknown-route 404.
            let (fixture_server, fixture_cert, _) = start_tls(Arc::clone(&clock));
            let mut fixture = connect_tls(&fixture_server, fixture_cert.path(), "localhost");
            fixture.enroll();
            let (status, _, response) = fixture.send_raw(
                "POST",
                "/api/v1/projects/project-a/route-scope/pin-approval",
                &[],
                pin_request_body("task", "t", None, None)
                    .to_string()
                    .as_bytes(),
            );
            assert_eq!(status, 404);
            assert_eq!(
                serde_json::from_slice::<Value>(&response).unwrap(),
                json!({"error": "not found"})
            );
            fixture_server.shutdown();

            // Redactor canary: the canonical scope check fails closed before
            // any approval is created, with no canary in response or audit.
            const CANARY: &str = "CANARY_PIN_APPROVAL_WP13_5B2E";
            let canary_path = dir.path().join("pin-canary.sqlite");
            let canary_writer = open_writer(&clock, &canary_path, 135);
            drop(canary_writer);
            let (canary_server, canary_cert, canary_audit, canary_store) =
                start_product_pin_server(Arc::clone(&clock), &canary_path, &[CANARY]);
            let mut canary_client = connect_tls(&canary_server, canary_cert.path(), "localhost");
            canary_client.enroll();
            let (status, value, response) = request_pin_approval(
                &mut canary_client,
                "project-a",
                &pin_request_body("task", "task-canary", Some(CANARY), Some("model-x")),
            );
            assert_eq!(status, 503, "canary pin request: {value}");
            assert_eq!(value, json!({"error": "source_unavailable"}));
            assert!(!String::from_utf8_lossy(&response).contains(CANARY));
            assert!(
                canary_store.list_pending().is_empty(),
                "canary request creates no approval"
            );
            canary_server.shutdown();
            let audit = rusqlite::Connection::open(canary_audit.path().join("audit.db")).unwrap();
            let allowed: i64 = audit
                .query_row(
                    "SELECT COUNT(*) FROM audit_log WHERE outcome = 'allowed'
                     AND detail_json LIKE '%route_scope_pin_approval_request%'",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(allowed, 0, "no allowed audit row on a canary refusal");
            let blocked: i64 = audit
                .query_row(
                    "SELECT COUNT(*) FROM audit_log WHERE action = 'blocked_action'
                     AND detail_json LIKE '%\"reason\":\"source_unavailable\"%'",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(blocked, 1);

            // A source returning an approval not bound to the request (wrong
            // scope hash, canary-bearing parameters) fails closed before any
            // response is built or any withdrawal is attempted, with no
            // allowed audit row and the mismatched id never withdrawn.
            const RESPONSE_CANARY: &str = "CANARY_PIN_RESPONSE_WP13_9D3A";
            struct CanaryPinSource {
                withdrawals: std::sync::atomic::AtomicUsize,
            }
            impl ProductApprovalSource for CanaryPinSource {
                fn list_pending(
                    &self,
                    _project_id: &str,
                ) -> Result<ProductApprovalPage, ProductApprovalError> {
                    Err(ProductApprovalError::Unavailable)
                }
                fn decide(
                    &self,
                    _request: &ProductApprovalDecisionRequest<'_>,
                ) -> Result<ProductApproval, ProductApprovalError> {
                    Err(ProductApprovalError::Unavailable)
                }
                fn request_pin_change(
                    &self,
                    request: &ProductPinChangeApprovalDraft,
                ) -> Result<ProductPinChangeApproval, ProductApprovalError> {
                    Ok(ProductPinChangeApproval {
                        approval: ProductApproval {
                            approval_id: "approval-000001".into(),
                            project_id: request.project_id.clone(),
                            task_id: String::new(),
                            tool: "route_scope".into(),
                            operation: "pin_change".into(),
                            target: format!("{}:{}", request.scope.as_str(), request.scope_ref),
                            parameters: json!({
                                "scope": request.scope.as_str(),
                                "scope_ref": request.scope_ref,
                                "pinned_provider": RESPONSE_CANARY,
                                "pinned_model": null,
                            }),
                            credential_scope: vec![],
                            risk: "R2_modify".into(),
                            scope_hash: "0".repeat(64),
                            status: "pending".into(),
                            created_at: NOW,
                            expires_at: None,
                            one_time: true,
                            decided_at: None,
                            decided_by: None,
                        },
                        created: true,
                    })
                }
                fn withdraw_pin_change(
                    &self,
                    _approval_id: &str,
                ) -> Result<(), ProductApprovalError> {
                    self.withdrawals
                        .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    Ok(())
                }
            }
            let canary_source = Arc::new(CanaryPinSource {
                withdrawals: std::sync::atomic::AtomicUsize::new(0),
            });
            let (shape_server, shape_cert, shape_audit) = start_product_approval_server(
                Arc::clone(&clock),
                &db_path,
                &[RESPONSE_CANARY],
                vec!["project-a".into()],
                false,
                canary_source.clone(),
            );
            let mut shape = connect_tls(&shape_server, shape_cert.path(), "localhost");
            shape.enroll();
            let (status, value, response) = request_pin_approval(
                &mut shape,
                "project-a",
                &pin_request_body("task", "task-shape", None, Some("model-x")),
            );
            assert_eq!(status, 503, "unbound source approval: {value}");
            assert_eq!(value, json!({"error": "source_unavailable"}));
            assert!(!String::from_utf8_lossy(&response).contains(RESPONSE_CANARY));
            assert_eq!(
                canary_source
                    .withdrawals
                    .load(std::sync::atomic::Ordering::SeqCst),
                0,
                "an approval not bound to the request is never withdrawn"
            );
            shape_server.shutdown();
            let audit = rusqlite::Connection::open(shape_audit.path().join("audit.db")).unwrap();
            let allowed: i64 = audit
                .query_row(
                    "SELECT COUNT(*) FROM audit_log WHERE outcome = 'allowed'
                     AND detail_json LIKE '%route_scope_pin_approval_request%'",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(allowed, 0);
            let blocked: i64 = audit
                .query_row(
                    "SELECT COUNT(*) FROM audit_log WHERE action = 'blocked_action'
                     AND detail_json LIKE '%\"reason\":\"source_unavailable\"%'
                     AND detail_json LIKE '%approval_not_bound_to_request%'",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(blocked, 1);
            let audit = rusqlite::Connection::open(audit_dir.path().join("audit.db")).unwrap();
            let limit_rows: i64 = audit
                .query_row(
                    "SELECT COUNT(*) FROM audit_log WHERE action = 'blocked_action'
                     AND detail_json LIKE '%\"reason\":\"pin_approval_limit\"%'",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(limit_rows, 1, "one blocked pin_approval_limit audit row");
        }

        #[test]
        fn product_api_route_scope_pin_consumption_refuses_pre_stop_approval_after_emergency_stop()
        {
            // ADR 0160: route-scope set and clear pin-approval consumption
            // through the product API refuses a pre-stop approved pin approval
            // with the fixed `emergency_stop_authority` label and leaves the
            // stored row and approval unchanged; fresh post-stop set and clear
            // approvals still work.
            let clock = Arc::new(FixedClock::new(NOW));
            let dir = tempfile::tempdir().unwrap();
            let db_path = dir.path().join("pin-watermark.sqlite");
            let _ = open_writer(&clock, &db_path, 141);
            let store = Arc::new(
                ApprovalStore::open_durable(&db_path, box_clock(&clock), Redactor::empty())
                    .unwrap(),
            );
            let mut seed = open_writer(&clock, &db_path, 143);
            let mut draft = RouteScopeSettingDraft {
                project_id: "project-a".to_string(),
                scope: RouteScopeKind::Task,
                scope_ref: "task-1".to_string(),
                route_mode: RouteMode::Pinned,
                policy: ProjectPolicy::Standard,
                local_only: false,
                allowed_providers: None,
                pinned_provider: Some("provider-a".to_string()),
                pinned_model: Some("model-a".to_string()),
                paid_fallback_authorized: None,
                pin_change_approved: true,
            };
            seed.set_route_scope_setting(&draft, &FixedClock::new(NOW))
                .expect("seed pinned setting");
            draft.pin_change_approved = false;

            // Pre-stop approved set and clear approvals (created at NOW before
            // the stop activates at NOW + 2).
            let stale_set_scope = pin_change_approval_scope(
                "project-a",
                RouteScopeKind::Task,
                "task-1",
                Some("provider-a"),
                Some("model-b"),
            );
            let stale_set_id = store
                .submit(stale_set_scope.clone(), None, true)
                .expect("submit stale set");
            store
                .approve(&stale_set_id, &stale_set_scope, "owner", None)
                .expect("approve stale set");
            let stale_clear_scope =
                pin_change_approval_scope("project-a", RouteScopeKind::Task, "task-1", None, None);
            let stale_clear_id = store
                .submit(stale_clear_scope.clone(), None, true)
                .expect("submit stale clear");
            store
                .approve(&stale_clear_id, &stale_clear_scope, "owner", None)
                .expect("approve stale clear");

            seed.activate_emergency_stop("owner", &FixedClock::new(NOW + 2))
                .expect("activate stop");
            seed.release_emergency_stop("owner", 1, &[], &FixedClock::new(NOW + 3))
                .expect("release stop");
            drop(seed);

            let (server, cert_dir, audit_dir) = start_product_pin_watermark_server(
                Arc::clone(&clock),
                &db_path,
                Arc::clone(&store),
            );
            let mut owner = connect_tls(&server, cert_dir.path(), "localhost");
            owner.enroll();

            // Stale set approval: 409 emergency_stop_authority, row and
            // approval unchanged.
            let stale_set_body = pin_write_body(
                "task",
                "task-1",
                "pinned",
                "standard",
                Some("provider-a"),
                Some("model-b"),
                Some(&stale_set_id),
            );
            let (status, _, response) = owner.send_raw(
                "POST",
                "/api/v1/projects/project-a/route-scope",
                &[],
                stale_set_body.to_string().as_bytes(),
            );
            assert_eq!(
                status,
                409,
                "stale set pin write: {}",
                String::from_utf8_lossy(&response)
            );
            assert_eq!(
                serde_json::from_slice::<Value>(&response).unwrap(),
                json!({"error": "emergency_stop_authority"})
            );
            assert!(matches!(
                store.try_get(&stale_set_id).unwrap().unwrap().status,
                ApprovalStatus::Approved { .. }
            ));

            // Stale clear approval: 409 emergency_stop_authority, pinned row
            // and approval unchanged.
            let stale_clear_body = json!({
                "action": "clear",
                "scope": "task",
                "scope_ref": "task-1",
                "approval_id": stale_clear_id,
            });
            let (status, _, response) = owner.send_raw(
                "POST",
                "/api/v1/projects/project-a/route-scope",
                &[],
                stale_clear_body.to_string().as_bytes(),
            );
            assert_eq!(
                status,
                409,
                "stale clear pin write: {}",
                String::from_utf8_lossy(&response)
            );
            assert_eq!(
                serde_json::from_slice::<Value>(&response).unwrap(),
                json!({"error": "emergency_stop_authority"})
            );
            assert!(matches!(
                store.try_get(&stale_clear_id).unwrap().unwrap().status,
                ApprovalStatus::Approved { .. }
            ));
            let (status, _, response) =
                owner.send_raw("GET", "/api/v1/projects/project-a/route-scope", &[], b"");
            assert_eq!(status, 200);
            let listed: Value = serde_json::from_slice(&response).unwrap();
            assert_eq!(listed["settings"][0]["pinned_model"], "model-a");

            let audit = rusqlite::Connection::open(audit_dir.path().join("audit.db")).unwrap();
            let blocked: i64 = audit
                .query_row(
                    "SELECT COUNT(*) FROM audit_log WHERE action = 'blocked_action' AND detail_json LIKE '%\"reason\":\"emergency_stop_authority\"%'",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(
                blocked, 2,
                "both stale refusals are audited with the fixed reason"
            );

            // Fresh post-stop set approval works end to end.
            clock.set(NOW + 5);
            let (status, fresh_req, _) = request_pin_approval(
                &mut owner,
                "project-a",
                &pin_request_body("task", "task-1", Some("provider-a"), Some("model-b")),
            );
            assert_eq!(status, 200, "{fresh_req}");
            let fresh_set_id = fresh_req["approval"]["approval_id"]
                .as_str()
                .unwrap()
                .to_string();
            let fresh_set_hash = fresh_req["approval"]["scope_hash"]
                .as_str()
                .unwrap()
                .to_string();
            let (status, _, _) = approval_decision(
                &mut owner,
                "project-a",
                &fresh_set_id,
                "approve",
                &fresh_set_hash,
            );
            assert_eq!(status, 200);
            let (status, _, response) = owner.send_raw(
                "POST",
                "/api/v1/projects/project-a/route-scope",
                &[],
                fresh_set_body(&fresh_set_id).to_string().as_bytes(),
            );
            assert_eq!(
                status,
                200,
                "fresh set pin write: {}",
                String::from_utf8_lossy(&response)
            );
            let value: Value = serde_json::from_slice(&response).unwrap();
            assert_eq!(value["setting"]["pinned_model"], "model-b");

            // Fresh post-stop clear approval works end to end.
            let (status, fresh_clear_req, _) = request_pin_approval(
                &mut owner,
                "project-a",
                &pin_clear_request_body("task", "task-1"),
            );
            assert_eq!(status, 200, "{fresh_clear_req}");
            let fresh_clear_id = fresh_clear_req["approval"]["approval_id"]
                .as_str()
                .unwrap()
                .to_string();
            let fresh_clear_hash = fresh_clear_req["approval"]["scope_hash"]
                .as_str()
                .unwrap()
                .to_string();
            let (status, _, _) = approval_decision(
                &mut owner,
                "project-a",
                &fresh_clear_id,
                "approve",
                &fresh_clear_hash,
            );
            assert_eq!(status, 200);
            let (status, _, response) = owner.send_raw(
                "POST",
                "/api/v1/projects/project-a/route-scope",
                &[],
                json!({
                    "action": "clear",
                    "scope": "task",
                    "scope_ref": "task-1",
                    "approval_id": fresh_clear_id,
                })
                .to_string()
                .as_bytes(),
            );
            assert_eq!(
                status,
                200,
                "fresh clear pin write: {}",
                String::from_utf8_lossy(&response)
            );
            let (status, _, response) =
                owner.send_raw("GET", "/api/v1/projects/project-a/route-scope", &[], b"");
            assert_eq!(status, 200);
            let listed: Value = serde_json::from_slice(&response).unwrap();
            assert_eq!(listed["settings"], json!([]));
            server.shutdown();
        }

        fn fresh_set_body(approval_id: &str) -> Value {
            pin_write_body(
                "task",
                "task-1",
                "pinned",
                "standard",
                Some("provider-a"),
                Some("model-b"),
                Some(approval_id),
            )
        }

        #[allow(clippy::too_many_arguments)]
        fn start_product_pin_watermark_server(
            clock: Arc<FixedClock>,
            db_path: &Path,
            store: Arc<ApprovalStore>,
        ) -> (RunningServer, TempDir, TempDir) {
            let product_db = open_writer(&clock, db_path, 145);
            let control_db = open_writer(&clock, db_path, 147);
            let cert_dir = tempfile::tempdir().unwrap();
            let audit_dir = tempfile::tempdir().unwrap();
            let clock_dyn = dyn_clock(&clock);
            let clock_control = dyn_clock(&clock);
            let audit = Arc::new(
                AuditLog::open(&audit_dir.path().join("audit.db"), clock_dyn.clone()).unwrap(),
            );
            let tls = gen_cert(cert_dir.path(), false);
            let config = RemoteConfig {
                mode: Some(BindMode::Lan),
                bind_addr: Some("127.0.0.1:0".parse().unwrap()),
                tls: Some(tls),
                trusted_proxies: vec![],
                allowed_hosts: vec!["localhost".into()],
                allowed_origins: vec!["https://localhost".into()],
                allowed_projects: vec!["project-a".into()],
                product_read_only: false,
                socket_path: None,
                allow_wildcard_with_tls: false,
            };
            let redactor = Redactor::empty();
            let control = StorageProductControl::new(control_db, clock_control, redactor.clone())
                .with_approvals(Arc::clone(&store));
            let server = start_server_with_product_api(
                config,
                clock_dyn,
                audit,
                redactor,
                ENROLL_TOKEN.into(),
                Arc::new(StorageProductData::new(product_db)),
                Some(Arc::new(control)),
                Some(Arc::new(ApprovalStoreSource::new(Arc::clone(&store)))),
                None,
                None,
            )
            .unwrap();
            (server, cert_dir, audit_dir)
        }

        #[test]
        fn product_api_approval_decision_fails_closed_without_the_emergency_stop_schema() {
            // ADR 0160: a durable store on a database lacking the emergency-stop
            // schema fails closed with `503 source_unavailable` and leaves the
            // approval pending (never silently allowing the decision).
            let clock = Arc::new(FixedClock::new(NOW));
            let dir = tempfile::tempdir().unwrap();
            let db_path = dir.path().join("missing-emergency-schema.sqlite");
            let _ = open_writer(&clock, &db_path, 149);
            let store = Arc::new(
                ApprovalStore::open_durable(&db_path, box_clock(&clock), Redactor::empty())
                    .unwrap(),
            );
            let scope = approval_scope(
                "project-a",
                "task-schema",
                RiskTier::R1Low,
                json!({"report": "schema.txt"}),
            );
            let id = store.submit(scope.clone(), None, true).unwrap();
            let hash = scope.request_hash();
            {
                let conn = rusqlite::Connection::open(&db_path).unwrap();
                conn.execute_batch("DROP TABLE emergency_stop_history;")
                    .expect("drop emergency schema table");
            }
            let (server, cert_dir, _) = start_product_approval_server(
                Arc::clone(&clock),
                &db_path,
                &[],
                vec!["project-a".into()],
                false,
                Arc::new(ApprovalStoreSource::new(Arc::clone(&store))),
            );
            let mut owner = connect_tls(&server, cert_dir.path(), "localhost");
            owner.enroll();
            let (status, value, _) =
                approval_decision(&mut owner, "project-a", &id, "approve", &hash);
            assert_eq!(status, 503, "{value}");
            assert_eq!(value, json!({"error": "source_unavailable"}));
            assert!(matches!(
                store.try_get(&id).unwrap().unwrap().status,
                ApprovalStatus::Pending
            ));
            server.shutdown();
        }

        #[test]
        fn product_api_approval_inbox_fails_closed_without_the_emergency_stop_schema() {
            // ADR 0160: the inbox selection reads the emergency-stop watermark
            // once; a durable store on a database lacking the emergency-stop
            // schema fails closed with `503 source_unavailable` instead of
            // listing approvals as if no stop had ever happened.
            let clock = Arc::new(FixedClock::new(NOW));
            let dir = tempfile::tempdir().unwrap();
            let db_path = dir.path().join("missing-emergency-schema-inbox.sqlite");
            let _ = open_writer(&clock, &db_path, 151);
            let store = Arc::new(
                ApprovalStore::open_durable(&db_path, box_clock(&clock), Redactor::empty())
                    .unwrap(),
            );
            let scope = approval_scope(
                "project-a",
                "task-schema-inbox",
                RiskTier::R1Low,
                json!({"report": "schema-inbox.txt"}),
            );
            let id = store.submit(scope, None, true).unwrap();
            {
                let conn = rusqlite::Connection::open(&db_path).unwrap();
                conn.execute_batch("DROP TABLE emergency_stop_history;")
                    .expect("drop emergency schema table");
            }
            let (server, cert_dir, _) = start_product_approval_server(
                Arc::clone(&clock),
                &db_path,
                &[],
                vec!["project-a".into()],
                false,
                Arc::new(ApprovalStoreSource::new(Arc::clone(&store))),
            );
            let mut owner = connect_tls(&server, cert_dir.path(), "localhost");
            owner.enroll();
            let (status, _, body) =
                owner.send_raw("GET", "/api/v1/projects/project-a/approvals", &[], b"");
            assert_eq!(status, 503, "{}", String::from_utf8_lossy(&body));
            let value: Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(value, json!({"error": "source_unavailable"}));
            assert!(matches!(
                store.try_get(&id).unwrap().unwrap().status,
                ApprovalStatus::Pending
            ));
            server.shutdown();
        }

        #[test]
        fn product_api_route_scope_pin_approval_response_redaction_failure_withdraws_pending() {
            let clock = Arc::new(FixedClock::new(NOW));
            let dir = tempfile::tempdir().unwrap();
            let db_path = dir.path().join("pin-redact-response.sqlite");
            let writer = open_writer(&clock, &db_path, 139);
            drop(writer);
            // The redactor matches only the response status label `pending`
            // (absent from the canonical approval scope), so submission
            // succeeds and the response redaction check fails closed.
            let (server, cert_dir, audit_dir, store) =
                start_product_pin_server(Arc::clone(&clock), &db_path, &["pending"]);
            let mut owner = connect_tls(&server, cert_dir.path(), "localhost");
            owner.enroll();
            let (status, value, response) = request_pin_approval(
                &mut owner,
                "project-a",
                &pin_request_body("task", "task-redact", Some("provider-a"), Some("model-x")),
            );
            assert_eq!(status, 503, "response redaction failure: {value}");
            assert_eq!(value, json!({"error": "source_unavailable"}));
            assert!(!String::from_utf8_lossy(&response).contains("pending"));
            // The just-created record is withdrawn (not pending, not usable).
            assert!(
                store.list_pending().is_empty(),
                "response redaction failure leaves no pending approval"
            );
            let stored = store.get("approval-000001").expect("submitted record");
            assert!(matches!(stored.status, ApprovalStatus::Invalidated { .. }));
            server.shutdown();
            let audit = rusqlite::Connection::open(audit_dir.path().join("audit.db")).unwrap();
            let allowed: i64 = audit
                .query_row(
                    "SELECT COUNT(*) FROM audit_log WHERE outcome = 'allowed'
                     AND detail_json LIKE '%route_scope_pin_approval_request%'",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(allowed, 0);
            let blocked: i64 = audit
                .query_row(
                    "SELECT COUNT(*) FROM audit_log WHERE action = 'blocked_action'
                     AND detail_json LIKE '%\"reason\":\"source_unavailable\"%'",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(blocked, 1);
        }

        #[test]
        fn product_api_route_scope_pin_approval_response_redaction_failure_on_reused_pending_keeps_it()
         {
            let clock = Arc::new(FixedClock::new(NOW));
            let dir = tempfile::tempdir().unwrap();
            let db_path = dir.path().join("pin-redact-reused.sqlite");
            let writer = open_writer(&clock, &db_path, 143);
            drop(writer);
            // The redactor matches only the response status label `pending`
            // (absent from the canonical approval scope), so the response
            // redaction check fails closed after submission.
            let (server, cert_dir, audit_dir, store) =
                start_product_pin_server(Arc::clone(&clock), &db_path, &["pending"]);
            // Pre-existing pending record for the exact canonical scope: the
            // route request reuses it (created == false).
            let seeded_id = store
                .submit(
                    pin_change_approval_scope(
                        "project-a",
                        RouteScopeKind::Task,
                        "task-reused",
                        Some("provider-a"),
                        Some("model-x"),
                    ),
                    None,
                    true,
                )
                .unwrap();
            let mut owner = connect_tls(&server, cert_dir.path(), "localhost");
            owner.enroll();
            let (status, value, response) = request_pin_approval(
                &mut owner,
                "project-a",
                &pin_request_body("task", "task-reused", Some("provider-a"), Some("model-x")),
            );
            assert_eq!(status, 503, "reused response redaction failure: {value}");
            assert_eq!(value, json!({"error": "source_unavailable"}));
            assert!(!String::from_utf8_lossy(&response).contains("pending"));
            // The reused record was not created by this request and must stay
            // pending and intact (not invalidated by the cleanup path).
            let stored = store.get(&seeded_id).expect("existing record");
            assert_eq!(stored.status, ApprovalStatus::Pending);
            assert_eq!(store.list_pending().len(), 1);
            server.shutdown();
            let audit = rusqlite::Connection::open(audit_dir.path().join("audit.db")).unwrap();
            let allowed: i64 = audit
                .query_row(
                    "SELECT COUNT(*) FROM audit_log WHERE outcome = 'allowed'
                     AND detail_json LIKE '%route_scope_pin_approval_request%'",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(allowed, 0);
            let blocked: i64 = audit
                .query_row(
                    "SELECT COUNT(*) FROM audit_log WHERE action = 'blocked_action'
                     AND detail_json LIKE '%\"reason\":\"source_unavailable\"%'",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(blocked, 1);
        }

        #[test]
        fn product_api_route_scope_pin_approval_withdrawal_failure_is_reported() {
            struct FailingWithdrawSource;
            fn bound_approval(request: &ProductPinChangeApprovalDraft) -> ProductApproval {
                let scope = pin_change_approval_scope(
                    &request.project_id,
                    request.scope,
                    &request.scope_ref,
                    request.pinned_provider.as_deref(),
                    request.pinned_model.as_deref(),
                );
                ProductApproval {
                    approval_id: "approval-000001".into(),
                    project_id: scope.project_id.clone(),
                    task_id: scope.task_id.clone(),
                    tool: scope.tool.clone(),
                    operation: scope.operation.clone(),
                    target: scope.target.clone(),
                    parameters: scope.parameters.clone(),
                    credential_scope: scope.credential_scope.clone(),
                    risk: scope.risk.as_str().into(),
                    scope_hash: scope.request_hash(),
                    status: "pending".into(),
                    created_at: NOW,
                    expires_at: None,
                    one_time: true,
                    decided_at: None,
                    decided_by: None,
                }
            }
            impl ProductApprovalSource for FailingWithdrawSource {
                fn list_pending(
                    &self,
                    _project_id: &str,
                ) -> Result<ProductApprovalPage, ProductApprovalError> {
                    Err(ProductApprovalError::Unavailable)
                }
                fn decide(
                    &self,
                    _request: &ProductApprovalDecisionRequest<'_>,
                ) -> Result<ProductApproval, ProductApprovalError> {
                    Err(ProductApprovalError::Unavailable)
                }
                fn request_pin_change(
                    &self,
                    request: &ProductPinChangeApprovalDraft,
                ) -> Result<ProductPinChangeApproval, ProductApprovalError> {
                    Ok(ProductPinChangeApproval {
                        approval: bound_approval(request),
                        created: true,
                    })
                }
                fn withdraw_pin_change(
                    &self,
                    _approval_id: &str,
                ) -> Result<(), ProductApprovalError> {
                    Err(ProductApprovalError::Unavailable)
                }
            }
            let clock = Arc::new(FixedClock::new(NOW));
            let dir = tempfile::tempdir().unwrap();
            let db_path = dir.path().join("pin-withdraw-fail.sqlite");
            let writer = open_writer(&clock, &db_path, 145);
            drop(writer);
            let (server, cert_dir, audit_dir) = start_product_approval_server(
                Arc::clone(&clock),
                &db_path,
                &["pending"],
                vec!["project-a".into()],
                false,
                Arc::new(FailingWithdrawSource),
            );
            let mut owner = connect_tls(&server, cert_dir.path(), "localhost");
            owner.enroll();
            let (status, value, response) = request_pin_approval(
                &mut owner,
                "project-a",
                &pin_request_body("task", "task-withdraw", Some("provider-a"), Some("model-x")),
            );
            assert_eq!(status, 503, "withdrawal failure: {value}");
            assert_eq!(value, json!({"error": "source_unavailable"}));
            assert!(!String::from_utf8_lossy(&response).contains("pending"));
            server.shutdown();
            let audit = rusqlite::Connection::open(audit_dir.path().join("audit.db")).unwrap();
            let failed: i64 = audit
                .query_row(
                    "SELECT COUNT(*) FROM audit_log WHERE action = 'blocked_action'
                     AND detail_json LIKE '%\"reason\":\"source_unavailable\"%'
                     AND detail_json LIKE '%\"detail\":\"withdrawal_failed\"%'",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(failed, 1, "failed withdrawal is reported in the audit");
        }

        #[test]
        fn product_api_route_scope_pin_write_response_failure_keeps_consumed_approval() {
            let clock = Arc::new(FixedClock::new(NOW));
            let dir = tempfile::tempdir().unwrap();
            let db_path = dir.path().join("pin-written-redact.sqlite");
            let writer = open_writer(&clock, &db_path, 141);
            drop(writer);
            // The redactor matches the response-only `policy: "standard"` value
            // (absent from the canonical approval scope and decision response),
            // so the storage write succeeds and consumes the approval before
            // the response check fails closed.
            let (server, cert_dir, audit_dir, store) =
                start_product_pin_server(Arc::clone(&clock), &db_path, &["standard"]);
            let mut owner = connect_tls(&server, cert_dir.path(), "localhost");
            owner.enroll();
            let (status, requested, _) = request_pin_approval(
                &mut owner,
                "project-a",
                &pin_request_body("task", "task-commit", Some("provider-a"), Some("model-x")),
            );
            assert_eq!(status, 200);
            let approval_id = requested["approval"]["approval_id"]
                .as_str()
                .unwrap()
                .to_string();
            let scope_hash = requested["approval"]["scope_hash"]
                .as_str()
                .unwrap()
                .to_string();
            let (status, _, _) = approval_decision(
                &mut owner,
                "project-a",
                &approval_id,
                "approve",
                &scope_hash,
            );
            assert_eq!(status, 200);
            let body = pin_write_body(
                "task",
                "task-commit",
                "pinned",
                "standard",
                Some("provider-a"),
                Some("model-x"),
                Some(&approval_id),
            );
            let (status, _, response) = owner.send_raw(
                "POST",
                "/api/v1/projects/project-a/route-scope",
                &[],
                body.to_string().as_bytes(),
            );
            assert_eq!(
                status,
                503,
                "response failure after write: {}",
                String::from_utf8_lossy(&response)
            );
            assert_eq!(
                serde_json::from_slice::<Value>(&response).unwrap(),
                json!({"error": "source_unavailable"})
            );
            // The approval was consumed before the storage write and is not
            // rolled back by the response failure; the stored row exists.
            assert_eq!(
                store.get(&approval_id).unwrap().status,
                ApprovalStatus::Consumed { at: NOW }
            );
            server.shutdown();
            let db = rusqlite::Connection::open(&db_path).unwrap();
            let pinned_model: String = db
                .query_row(
                    "SELECT pinned_model FROM route_scope_settings
                     WHERE project_id = 'project-a' AND scope = 'task'
                     AND scope_ref = 'task-commit'",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(pinned_model, "model-x");
            let audit = rusqlite::Connection::open(audit_dir.path().join("audit.db")).unwrap();
            let blocked: i64 = audit
                .query_row(
                    "SELECT COUNT(*) FROM audit_log WHERE action = 'blocked_action'
                     AND detail_json LIKE '%\"reason\":\"source_unavailable\"%'",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(blocked, 1);
        }
    }
}
