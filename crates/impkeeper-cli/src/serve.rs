use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use clap::Args;
use impkeeper_core::clock::{Clock, SystemClock};
use impkeeper_core::ids::SystemRandom;
use impkeeper_core::redaction::Redactor;
use impkeeper_orchestrator::runner::{RUNNER_CONTRACT_VERSION, RunnerProviderAuth, RunnerRoute};
use impkeeper_orchestrator::service::{
    ServeRequest, ServeSeed, ServeTick, serve_loop, validate_serve_request,
};
use impkeeper_orchestrator::{Orchestrator, TaskRevalidation};
use impkeeper_security::approvals::ApprovalStore;
use impkeeper_security::audit::AuditLog;
use impkeeper_security::enrollment::validate_enrollment_token_text;
use impkeeper_security::enrollment_store::{
    EnrollmentTokenStore, validate_enrollment_token_store_path,
};
use impkeeper_security::product_api::{
    ApprovalStoreSource, ProductApprovalSource, ProductControlSource, ProductDataSource,
    StorageProductControl, StorageProductData,
};
use impkeeper_security::remote::{
    BindMode, RemoteConfig, TlsConfig, start_server_with_product_api,
    start_server_with_product_data,
};
use impkeeper_security::session_store::SessionStore;
use impkeeper_security::web_ui::WebUiBundle;
use impkeeper_storage::Database;
use serde::Serialize;

use crate::provider_route::{
    ArcClock, ProviderRouteConfig, failover_candidates_from_gate, failover_requirements,
    failover_runner_routes, injected_quota_note, load_provider_route, prepare_provider_auth,
    provider_broker, quota_injection, read_passphrase_file, runner_failover, same_path,
    validate_inject_quota_request, validate_provider_route_paths,
};
use crate::run::{report_job, report_worker_binary};

const MAX_API_ORIGIN_BYTES: usize = 128;
const MAX_API_HOST_BYTES: usize = 128;
const MAX_API_PATH_CHARS: usize = 1024;
const PRODUCT_API_READY_KIND: &str = "product_api_ready";

/// Long-running single-project worker loop over the durable queue on an
/// explicit loopback openai-compatible provider route, with optional product-API
/// exposure on an explicit loopback remote boundary (read-only by default, write
/// and control routes behind `--api-write`), on an explicit LAN TLS remote
/// boundary when `--api-tls-cert` and `--api-tls-key` are given, on an
/// owner-only Unix-domain socket with `--api-unix-socket` or on a loopback
/// reverse-proxy boundary with `--api-reverse-proxy`, `--api-trusted-proxy`
/// and `--api-allowed-host`.
#[derive(Debug, Args)]
pub struct ServeArgs {
    /// SQLite database path (opened and migrated).
    #[arg(long)]
    pub db: PathBuf,
    /// Project that owns the tasks.
    #[arg(long)]
    pub project: String,
    /// Project root holding the bound test report.
    #[arg(long)]
    pub project_root: PathBuf,
    /// Relative report name inside the project root.
    #[arg(long)]
    pub report: String,
    /// Loopback http base URL of the openai-compatible fixture route (or use --provider-route).
    #[arg(long)]
    pub base_url: Option<String>,
    /// Model id sent on the loopback route (or use --provider-route).
    #[arg(long)]
    pub model: Option<String>,
    /// Model version sent on the loopback route (or use --provider-route).
    #[arg(long)]
    pub model_version: Option<String>,
    /// Operator provider route file selecting the production HTTPS broker route.
    #[arg(long)]
    pub provider_route: Option<PathBuf>,
    /// Inject the documented quota 429 on the Nth live provider request of each tick's runner invocation (1..=64; requires --provider-route).
    #[arg(long)]
    pub inject_quota_at_request: Option<u32>,
    /// Lease owner name.
    #[arg(long, default_value = "headless-serve")]
    pub owner: String,
    /// Lease duration in seconds (1..3600).
    #[arg(long, default_value_t = 60)]
    pub lease_seconds: u32,
    /// Tool dispatch deadline in seconds.
    #[arg(long, default_value_t = 30)]
    pub tool_timeout_seconds: u32,
    /// Maximum output tokens requested from the route.
    #[arg(long, default_value_t = 256)]
    pub max_output_tokens: u32,
    /// Ask the owner before the routine read-only report read; the task waits for the decision.
    #[arg(long)]
    pub ask_read: bool,
    /// Accepted for older scripts: approving the read automatically is the default.
    #[arg(long, conflicts_with = "ask_read")]
    pub approve_read: bool,
    /// Report worker binary; defaults to `impkeeper-report-worker` beside this binary.
    #[arg(long)]
    pub worker: Option<PathBuf>,
    /// Seed task id submitted once when the queue has no candidate (requires --goal).
    #[arg(long)]
    pub task: Option<String>,
    /// Seed task goal submitted with --task (requires --task).
    #[arg(long)]
    pub goal: Option<String>,
    /// Poll interval in milliseconds between idle or busy ticks (0..=60000).
    #[arg(long, default_value_t = 1000)]
    pub poll_millis: u64,
    /// Stop after this many ticks (0 is refused); absent runs until the stop file or a fail-closed stop.
    #[arg(long)]
    pub max_ticks: Option<u32>,
    /// Graceful stop request file; the loop stops before the next tick when it exists.
    #[arg(long)]
    pub stop_file: Option<PathBuf>,
    /// Socket address of the product API: loopback only for the plain-HTTP default, any unicast address with the TLS pair (e.g. 127.0.0.1:0 or 192.0.2.10:8443).
    #[arg(long)]
    pub api_addr: Option<String>,
    /// Allowed browser Origin for product-API stream subscriptions (repeatable; at least one).
    #[arg(long = "api-allowed-origin")]
    pub api_allowed_origins: Vec<String>,
    /// Audit database path of the product-API remote boundary.
    #[arg(long)]
    pub api_audit_db: Option<PathBuf>,
    /// File holding the one-time device enrollment token.
    #[arg(long)]
    pub api_enrollment_token_file: Option<PathBuf>,
    /// Optional durable SQLite enrollment-token store path (SHA-256-only token records).
    #[arg(long)]
    pub api_enrollment_token_store: Option<PathBuf>,
    /// Paired-device session store (mode 0600, hashed tokens only); defaults
    /// to `<db>.sessions`.
    #[arg(long)]
    pub api_session_store: Option<PathBuf>,
    /// Enable the write/control product API surface (requires the API flag group).
    #[arg(long)]
    pub api_write: bool,
    /// TLS certificate PEM file for the LAN product API (requires --api-tls-key).
    #[arg(long)]
    pub api_tls_cert: Option<PathBuf>,
    /// TLS private key PEM file for the LAN product API (requires --api-tls-cert).
    #[arg(long)]
    pub api_tls_key: Option<PathBuf>,
    /// Unix-domain socket path for the product API (owner-only 0600 socket; replaces --api-addr).
    #[arg(long)]
    pub api_unix_socket: Option<PathBuf>,
    /// Serve the product API on a loopback plain-HTTP boundary behind a local TLS-terminating reverse proxy (requires --api-addr, --api-trusted-proxy and --api-allowed-host).
    #[arg(long)]
    pub api_reverse_proxy: bool,
    /// Trusted reverse-proxy IP address (repeatable; requires --api-reverse-proxy).
    #[arg(long = "api-trusted-proxy")]
    pub api_trusted_proxies: Vec<String>,
    /// Allowed Host header value for the reverse-proxy mode (repeatable; requires --api-reverse-proxy).
    #[arg(long = "api-allowed-host")]
    pub api_allowed_hosts: Vec<String>,
    /// Built web UI directory (ui/dist/web) served on the product API listener (requires a TCP product API).
    #[arg(long)]
    pub api_ui_dir: Option<PathBuf>,
}

enum ApiTransport {
    Loopback {
        addr: SocketAddr,
    },
    LanTls {
        addr: SocketAddr,
        tls: TlsConfig,
    },
    ReverseProxy {
        addr: SocketAddr,
        trusted_proxies: Vec<IpAddr>,
        allowed_hosts: Vec<String>,
    },
    UnixSocket {
        path: PathBuf,
    },
}

struct ProductApiOptions {
    transport: ApiTransport,
    allowed_origins: Vec<String>,
    audit_db: PathBuf,
    enrollment_token: String,
    enrollment_token_store: Option<PathBuf>,
    session_store: PathBuf,
    write_enabled: bool,
    web_ui: Option<Arc<WebUiBundle>>,
}

#[derive(Serialize)]
struct ProductApiReadyLine {
    contract_version: u32,
    kind: &'static str,
    address: String,
}

fn invalid_api_input(label: &'static str) -> Box<dyn std::error::Error> {
    format!("invalid service input: {label}").into()
}

fn valid_origin(origin: &str) -> bool {
    if origin.is_empty() || origin.len() > MAX_API_ORIGIN_BYTES {
        return false;
    }
    let Some(rest) = origin
        .strip_prefix("http://")
        .or_else(|| origin.strip_prefix("https://"))
    else {
        return false;
    };
    if rest.is_empty()
        || rest
            .bytes()
            .any(|b| !(0x21..=0x7e).contains(&b) || matches!(b, b'/' | b'?' | b'#' | b'@' | b'\\'))
    {
        return false;
    }
    if let Some(after_bracket) = rest.strip_prefix('[') {
        let Some(end) = after_bracket.find(']') else {
            return false;
        };
        let host = &after_bracket[..end];
        if host.is_empty()
            || host
                .bytes()
                .any(|b| !(b.is_ascii_hexdigit() || b == b':' || b == b'.'))
        {
            return false;
        }
        let tail = &after_bracket[end + 1..];
        tail.is_empty()
            || (tail.starts_with(':')
                && tail.len() > 1
                && tail[1..].bytes().all(|b| b.is_ascii_digit())
                && tail[1..].parse::<u16>().is_ok())
    } else {
        match rest.split_once(':') {
            None => true,
            Some((host, port)) => {
                !host.is_empty()
                    && !port.is_empty()
                    && port.bytes().all(|b| b.is_ascii_digit())
                    && port.parse::<u16>().is_ok()
            }
        }
    }
}

fn read_secret_file(
    path: &Path,
    label: &'static str,
) -> Result<String, Box<dyn std::error::Error>> {
    let content = std::fs::read_to_string(path).map_err(|_| invalid_api_input(label))?;
    validate_enrollment_token_text(&content)
        .map(str::to_string)
        .ok_or_else(|| invalid_api_input(label))
}

/// True for the IPv4 unspecified address and for the IPv4-mapped IPv6
/// unspecified address (`::ffff:0.0.0.0`), which binds every IPv4 interface.
fn unspecified_bind(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => v4.is_unspecified(),
        std::net::IpAddr::V6(v6) => {
            v6.is_unspecified()
                || v6
                    .to_ipv4_mapped()
                    .is_some_and(|mapped| mapped.is_unspecified())
        }
    }
}

/// True for multicast and IPv4 broadcast addresses, which are not unicast
/// LAN bind targets.
fn multicast_or_broadcast(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => v4.is_multicast() || v4.is_broadcast(),
        std::net::IpAddr::V6(v6) => v6.is_multicast(),
    }
}

fn validate_tls_pem_path(path: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let text = path.to_str().ok_or_else(|| invalid_api_input("api_tls"))?;
    if text.is_empty() || text.len() > MAX_API_PATH_CHARS || text.chars().any(char::is_control) {
        return Err(invalid_api_input("api_tls"));
    }
    let metadata = std::fs::symlink_metadata(path).map_err(|_| invalid_api_input("api_tls"))?;
    if !metadata.file_type().is_file() {
        return Err(invalid_api_input("api_tls"));
    }
    std::fs::File::open(path).map_err(|_| invalid_api_input("api_tls"))?;
    Ok(())
}

fn validate_unix_socket_path(path: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let Some(text) = path.to_str() else {
        return Err(invalid_api_input("api_unix_socket"));
    };
    if text.is_empty() || text.len() > MAX_API_PATH_CHARS || text.chars().any(char::is_control) {
        return Err(invalid_api_input("api_unix_socket"));
    }
    Ok(())
}

fn valid_allowed_host(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= MAX_API_HOST_BYTES
        && host.bytes().all(|b| {
            (0x21..=0x7e).contains(&b) && !matches!(b, b'/' | b'\\' | b'?' | b'#' | b'@' | b',')
        })
}

fn validate_product_api_args(
    args: &ServeArgs,
) -> Result<Option<ProductApiOptions>, Box<dyn std::error::Error>> {
    let group_present = args.api_addr.is_some()
        || !args.api_allowed_origins.is_empty()
        || args.api_audit_db.is_some()
        || args.api_enrollment_token_file.is_some()
        || args.api_enrollment_token_store.is_some()
        || args.api_session_store.is_some()
        || args.api_write
        || args.api_tls_cert.is_some()
        || args.api_tls_key.is_some()
        || args.api_unix_socket.is_some()
        || args.api_reverse_proxy
        || !args.api_trusted_proxies.is_empty()
        || !args.api_allowed_hosts.is_empty()
        || args.api_ui_dir.is_some();
    if !group_present {
        return Ok(None);
    }
    let complete =
        (args.api_addr.is_some() || args.api_unix_socket.is_some() || args.api_reverse_proxy)
            && !args.api_allowed_origins.is_empty()
            && args.api_audit_db.is_some()
            && args.api_enrollment_token_file.is_some();
    if !complete {
        return Err(invalid_api_input("api_flags"));
    }
    let tls = match (args.api_tls_cert.as_deref(), args.api_tls_key.as_deref()) {
        (None, None) => None,
        (Some(cert_pem), Some(key_pem)) => {
            validate_tls_pem_path(cert_pem)?;
            validate_tls_pem_path(key_pem)?;
            Some(TlsConfig {
                cert_pem: cert_pem.to_path_buf(),
                key_pem: key_pem.to_path_buf(),
            })
        }
        _ => return Err(invalid_api_input("api_tls")),
    };
    let reverse_inputs_present =
        !args.api_trusted_proxies.is_empty() || !args.api_allowed_hosts.is_empty();
    let transport = if let Some(socket_path) = &args.api_unix_socket {
        if args.api_addr.is_some()
            || tls.is_some()
            || args.api_reverse_proxy
            || reverse_inputs_present
            || args.api_ui_dir.is_some()
        {
            return Err(invalid_api_input("api_mode"));
        }
        validate_unix_socket_path(socket_path)?;
        ApiTransport::UnixSocket {
            path: socket_path.clone(),
        }
    } else if args.api_reverse_proxy {
        if tls.is_some() {
            return Err(invalid_api_input("api_mode"));
        }
        if args.api_trusted_proxies.is_empty() || args.api_allowed_hosts.is_empty() {
            return Err(invalid_api_input("api_reverse_proxy"));
        }
        let mut trusted_proxies = Vec::with_capacity(args.api_trusted_proxies.len());
        for text in &args.api_trusted_proxies {
            let ip: IpAddr = text
                .parse()
                .map_err(|_| invalid_api_input("api_reverse_proxy"))?;
            trusted_proxies.push(ip);
        }
        let mut allowed_hosts = Vec::with_capacity(args.api_allowed_hosts.len());
        for host in &args.api_allowed_hosts {
            if !valid_allowed_host(host) {
                return Err(invalid_api_input("api_reverse_proxy"));
            }
            allowed_hosts.push(host.clone());
        }
        let addr_text = args.api_addr.as_deref().unwrap_or_default();
        let addr: SocketAddr = addr_text
            .parse()
            .map_err(|_| invalid_api_input("api_addr"))?;
        if !addr.ip().is_loopback() {
            return Err(invalid_api_input("api_addr"));
        }
        ApiTransport::ReverseProxy {
            addr,
            trusted_proxies,
            allowed_hosts,
        }
    } else {
        if reverse_inputs_present {
            return Err(invalid_api_input("api_reverse_proxy"));
        }
        let addr_text = args.api_addr.as_deref().unwrap_or_default();
        let addr: SocketAddr = addr_text
            .parse()
            .map_err(|_| invalid_api_input("api_addr"))?;
        if let Some(tls) = tls {
            // LAN TLS mode binds a unicast address only: the wildcard form
            // (including the IPv4-mapped IPv6 `::ffff:0.0.0.0`), multicast and
            // broadcast addresses are refused up front.
            if unspecified_bind(addr.ip()) || multicast_or_broadcast(addr.ip()) {
                return Err(invalid_api_input("api_addr"));
            }
            ApiTransport::LanTls { addr, tls }
        } else {
            if !addr.ip().is_loopback() {
                return Err(invalid_api_input("api_addr"));
            }
            ApiTransport::Loopback { addr }
        }
    };
    // The optional durable store path must be valid text and distinct from
    // every other configured path before any file is opened.
    if let Some(store_path) = &args.api_enrollment_token_store {
        if !validate_enrollment_token_store_path(store_path) {
            return Err(invalid_api_input("api_enrollment_token_store"));
        }
        let mut other_paths: Vec<&Path> = Vec::new();
        for other in [
            Some(args.db.as_path()),
            args.api_audit_db.as_deref(),
            args.api_enrollment_token_file.as_deref(),
            args.api_session_store.as_deref(),
            args.stop_file.as_deref(),
            args.worker.as_deref(),
            args.api_tls_cert.as_deref(),
            args.api_tls_key.as_deref(),
        ]
        .into_iter()
        .flatten()
        {
            other_paths.push(other);
        }
        if let ApiTransport::UnixSocket { path } = &transport {
            other_paths.push(path);
        }
        if other_paths.iter().any(|other| same_path(store_path, other)) {
            return Err(invalid_api_input("api_enrollment_token_store"));
        }
    }
    // The socket transport removes an existing target path at startup, so its
    // path must differ from every other configured path unconditionally.
    if let ApiTransport::UnixSocket { path } = &transport {
        let other_paths: [Option<&Path>; 6] = [
            Some(args.db.as_path()),
            args.api_audit_db.as_deref(),
            args.api_enrollment_token_file.as_deref(),
            args.api_session_store.as_deref(),
            args.stop_file.as_deref(),
            args.worker.as_deref(),
        ];
        if other_paths
            .into_iter()
            .flatten()
            .any(|other| same_path(path, other))
        {
            return Err(invalid_api_input("api_unix_socket"));
        }
    }
    for origin in &args.api_allowed_origins {
        if !valid_origin(origin) {
            return Err(invalid_api_input("api_allowed_origin"));
        }
    }
    let audit_db = args.api_audit_db.clone().unwrap_or_default();
    let audit_text = audit_db
        .to_str()
        .ok_or_else(|| invalid_api_input("api_audit_db"))?;
    if audit_text.is_empty()
        || audit_text.len() > MAX_API_PATH_CHARS
        || audit_text.chars().any(char::is_control)
        || same_path(&audit_db, &args.db)
    {
        return Err(invalid_api_input("api_audit_db"));
    }
    let enrollment_token = read_secret_file(
        args.api_enrollment_token_file
            .as_deref()
            .unwrap_or_else(|| Path::new("")),
        "api_enrollment_token_file",
    )?;
    let session_store = args.api_session_store.clone().unwrap_or_else(|| {
        let mut path = args.db.clone().into_os_string();
        path.push(".sessions");
        path.into()
    });
    let session_others = [
        Some(args.db.as_path()),
        Some(audit_db.as_path()),
        args.api_enrollment_token_file.as_deref(),
        args.api_enrollment_token_store.as_deref(),
        args.api_tls_cert.as_deref(),
        args.api_tls_key.as_deref(),
        args.api_unix_socket.as_deref(),
        args.stop_file.as_deref(),
    ];
    if !validate_enrollment_token_store_path(&session_store)
        || session_others
            .into_iter()
            .flatten()
            .any(|other| same_path(&session_store, other))
    {
        return Err(invalid_api_input("api_session_store"));
    }
    let web_ui = match &args.api_ui_dir {
        Some(dir) => Some(Arc::new(
            WebUiBundle::load(dir).map_err(|_| invalid_api_input("api_ui_dir"))?,
        )),
        None => None,
    };
    Ok(Some(ProductApiOptions {
        transport,
        allowed_origins: args.api_allowed_origins.clone(),
        audit_db,
        enrollment_token,
        enrollment_token_store: args.api_enrollment_token_store.clone(),
        session_store,
        write_enabled: args.api_write,
        web_ui,
    }))
}

/// With a provider route file every configured store, database, secret and PEM
/// path must be pairwise distinct, including the optional product-API paths.
fn validate_combined_paths(
    args: &ServeArgs,
    provider: &ProviderRouteConfig,
) -> Result<(), Box<dyn std::error::Error>> {
    // A collision between the optional enrollment-token store and a provider
    // path keeps the store flag's own fixed preflight label.
    if let Some(store) = &args.api_enrollment_token_store {
        let mut provider_paths: Vec<&Path> = vec![
            &provider.vault_file,
            &provider.vault_passphrase_file,
            &provider.grant_store_file,
            &provider.broker_audit_db,
            &provider.capability_db,
        ];
        if let Some(ca) = &provider.ca_certificate_file {
            provider_paths.push(ca);
        }
        if let Some(route_file) = &args.provider_route {
            provider_paths.push(route_file);
        }
        if provider_paths.iter().any(|path| same_path(store, path)) {
            return Err(invalid_api_input("api_enrollment_token_store"));
        }
    }
    let mut paths: Vec<&Path> = vec![
        &args.db,
        &provider.vault_file,
        &provider.vault_passphrase_file,
        &provider.grant_store_file,
        &provider.broker_audit_db,
        &provider.capability_db,
    ];
    if let Some(ca) = &provider.ca_certificate_file {
        paths.push(ca);
    }
    if let Some(route_file) = &args.provider_route {
        paths.push(route_file);
    }
    for path in [
        &args.api_audit_db,
        &args.api_enrollment_token_file,
        &args.api_enrollment_token_store,
        &args.api_session_store,
        &args.api_tls_cert,
        &args.api_tls_key,
        &args.api_unix_socket,
    ]
    .into_iter()
    .flatten()
    {
        paths.push(path);
    }
    for (index, left) in paths.iter().enumerate() {
        for right in &paths[index + 1..] {
            if same_path(left, right) {
                return Err("invalid service input: provider_route".into());
            }
        }
    }
    Ok(())
}

pub fn serve_command(args: &ServeArgs) -> Result<ExitCode, Box<dyn std::error::Error>> {
    let seed = match (&args.task, &args.goal) {
        (None, None) => None,
        (Some(task_id), Some(goal)) => Some(ServeSeed { task_id, goal }),
        _ => return Err("seed: --task and --goal must be given together".into()),
    };
    if !args.project_root.is_dir() {
        return Err("project root is not a directory".into());
    }
    let project_root = std::fs::canonicalize(&args.project_root)?;
    let worker = report_worker_binary(args.worker.as_ref())?;
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let provider_config = match (
        &args.provider_route,
        &args.base_url,
        &args.model,
        &args.model_version,
    ) {
        (Some(route_file), None, None, None) => {
            let config = load_provider_route(route_file, "service")?;
            validate_provider_route_paths(&config, &args.db, "service")?;
            Some(config)
        }
        (None, Some(_), Some(_), Some(_)) => None,
        _ => return Err("invalid service input: provider_route".into()),
    };
    validate_inject_quota_request(
        args.inject_quota_at_request,
        provider_config.is_some(),
        "service",
    )?;
    let route_fields = match &provider_config {
        Some(config) => (
            config.base_url.clone(),
            config.model.clone(),
            config.model_version.clone(),
        ),
        None => (
            args.base_url.clone().unwrap_or_default(),
            args.model.clone().unwrap_or_default(),
            args.model_version.clone().unwrap_or_default(),
        ),
    };
    {
        // Validate every bounded service input before the API flags or any store/credential open.
        let placeholder = "http://127.0.0.1:1";
        let provisional = ServeRequest {
            project_id: &args.project,
            project_root: &project_root,
            report: &args.report,
            owner: &args.owner,
            lease_seconds: args.lease_seconds,
            tool_deadline_seconds: Some(args.tool_timeout_seconds),
            approve_read: args.approve_read || !args.ask_read,
            route: RunnerRoute {
                base_url: if provider_config.is_some() {
                    placeholder
                } else {
                    &route_fields.0
                },
                model_id: &route_fields.1,
                model_version: &route_fields.2,
                max_output_tokens: Some(args.max_output_tokens),
            },
            provider_auth: RunnerProviderAuth::LoopbackFixture,
            failover: None,
            approvals: None,
            seed: seed.clone(),
            poll_interval_millis: args.poll_millis,
            max_ticks: args.max_ticks,
            stop_file: args.stop_file.as_deref(),
            waiting_revalidation: Some(TaskRevalidation::all_clear()),
        };
        validate_serve_request(&provisional).map_err(|err| -> Box<dyn std::error::Error> {
            format!("invalid service input: {}", err.label()).into()
        })?;
    }
    let product_api = validate_product_api_args(args)?;
    if let Some(options) = &product_api
        && let ApiTransport::UnixSocket { path } = &options.transport
        && same_path(path, &worker)
    {
        return Err(invalid_api_input("api_unix_socket"));
    }
    if let Some(config) = &provider_config {
        validate_combined_paths(args, config)?;
    }
    // The write-capable service shares one process-local approval store between
    // the service loop (runner invocations) and the product-API approval routes.
    let approvals: Option<Arc<ApprovalStore>> = match &product_api {
        Some(options) if options.write_enabled => Some(Arc::new(ApprovalStore::new(Box::new(
            ArcClock(clock.clone()),
        )))),
        _ => None,
    };
    let route_passphrase = match &provider_config {
        Some(config) => Some(read_passphrase_file(
            &config.vault_passphrase_file,
            "service",
        )?),
        None => None,
    };
    let api_secret_values: Vec<String> = match &product_api {
        Some(options) => vec![options.enrollment_token.clone()],
        None => Vec::new(),
    };
    let mut redaction_secrets = api_secret_values.clone();
    if let Some(passphrase) = &route_passphrase {
        redaction_secrets.push(passphrase.clone());
    }
    let redactor = if redaction_secrets.is_empty() {
        Redactor::empty()
    } else {
        Redactor::new(redaction_secrets).map_err(|_| -> Box<dyn std::error::Error> {
            "invalid configured secret".to_string().into()
        })?
    };
    let api_audit = match &product_api {
        Some(options) => {
            let mut audit = AuditLog::open(&options.audit_db, clock.clone())
                .map_err(|err| format!("product API audit log failed: {err}"))?;
            audit.deny_secret_value(options.enrollment_token.clone());
            if let Some(passphrase) = &route_passphrase {
                audit.deny_secret_value(passphrase.clone());
            }
            Some(Arc::new(audit))
        }
        None => None,
    };
    let provider_auth = match &provider_config {
        Some(config) => prepare_provider_auth(
            config,
            "service",
            route_passphrase.as_deref().unwrap_or_default(),
            &api_secret_values,
            clock.clone(),
            redactor.clone(),
            approvals.clone(),
            args.inject_quota_at_request,
        )?,
        None => RunnerProviderAuth::LoopbackFixture,
    };
    let armed_quota_injection = quota_injection(&provider_auth);
    let route_broker = provider_broker(&provider_auth);
    // A version-2 route file adds the operator failover routes, forwarded to
    // every tick and to the revalidated wake of due `waiting_for_quota` tasks.
    let failover_config = provider_config
        .as_ref()
        .and_then(|config| config.failover.as_ref());
    let failover_routes = failover_config
        .map(failover_runner_routes)
        .unwrap_or_default();
    let failover_candidates = match (failover_config, &provider_auth) {
        (Some(config), RunnerProviderAuth::BrokerHttps { gate, .. }) => {
            failover_candidates_from_gate(config, gate.as_ref())
        }
        _ => Vec::new(),
    };
    let route_requirements = failover_config
        .map(failover_requirements)
        .unwrap_or_default();
    let failover = failover_config.map(|config| {
        runner_failover(
            config,
            &failover_candidates,
            &route_requirements,
            &failover_routes,
        )
    });
    let mut request = ServeRequest {
        project_id: &args.project,
        project_root: &project_root,
        report: &args.report,
        owner: &args.owner,
        lease_seconds: args.lease_seconds,
        tool_deadline_seconds: Some(args.tool_timeout_seconds),
        approve_read: args.approve_read || !args.ask_read,
        route: RunnerRoute {
            base_url: &route_fields.0,
            model_id: &route_fields.1,
            model_version: &route_fields.2,
            max_output_tokens: Some(args.max_output_tokens),
        },
        provider_auth,
        failover,
        approvals: None,
        seed,
        poll_interval_millis: args.poll_millis,
        max_ticks: args.max_ticks,
        stop_file: args.stop_file.as_deref(),
        waiting_revalidation: Some(TaskRevalidation::all_clear()),
    };
    request.approvals = approvals.as_deref();
    // Reject every invalid input and unbound project root before opening or migrating the database.
    validate_serve_request(&request).map_err(|err| -> Box<dyn std::error::Error> {
        format!("invalid service input: {}", err.label()).into()
    })?;
    let mut random = SystemRandom;
    let mut orch = Orchestrator::open(&args.db, clock.as_ref(), &mut random)?;
    // The write-capable service attaches the durable SQLite-backed approval
    // store over the same migrated database before any request or tick, so
    // pending approvals and owner decisions survive a full service restart.
    if let Some(store) = approvals.as_ref() {
        store.attach_durable(&args.db, redactor.clone()).map_err(
            |err| -> Box<dyn std::error::Error> {
                format!("product API approval store failed: {}", err.label()).into()
            },
        )?;
    }
    let mut api_server = match (&product_api, api_audit) {
        (Some(options), Some(audit)) => {
            let product_db = Database::open_migrated(&args.db, clock.as_ref(), &mut random)?;
            let product: Arc<dyn ProductDataSource> = Arc::new(StorageProductData::new(product_db));
            let mut config = RemoteConfig {
                mode: None,
                bind_addr: None,
                tls: None,
                trusted_proxies: vec![],
                allowed_hosts: vec![],
                allowed_origins: options.allowed_origins.clone(),
                allowed_projects: vec![args.project.clone()],
                product_read_only: !options.write_enabled,
                socket_path: None,
                allow_wildcard_with_tls: false,
            };
            match &options.transport {
                ApiTransport::Loopback { addr } => {
                    config.mode = Some(BindMode::Loopback);
                    config.bind_addr = Some(*addr);
                }
                ApiTransport::LanTls { addr, tls } => {
                    config.mode = Some(BindMode::Lan);
                    config.bind_addr = Some(*addr);
                    config.tls = Some(tls.clone());
                }
                ApiTransport::ReverseProxy {
                    addr,
                    trusted_proxies,
                    allowed_hosts,
                } => {
                    config.mode = Some(BindMode::ReverseProxy);
                    config.bind_addr = Some(*addr);
                    config.trusted_proxies = trusted_proxies.clone();
                    config.allowed_hosts = allowed_hosts.clone();
                }
                ApiTransport::UnixSocket { path } => {
                    config.mode = Some(BindMode::LocalSocket);
                    config.socket_path = Some(path.clone());
                }
            }
            let enrollment_store = match &options.enrollment_token_store {
                Some(path) => Some(Arc::new(EnrollmentTokenStore::open(path).map_err(
                    |err| -> Box<dyn std::error::Error> {
                        format!("product API enrollment token store failed: {err}").into()
                    },
                )?)),
                None => None,
            };
            let session_store = Some(Arc::new(
                SessionStore::open(&options.session_store).map_err(
                    |err| -> Box<dyn std::error::Error> {
                        format!("product API session store failed: {err}").into()
                    },
                )?,
            ));
            let server = if options.write_enabled {
                let control_db = Database::open_migrated(&args.db, clock.as_ref(), &mut random)?;
                let mut control =
                    StorageProductControl::new(control_db, clock.clone(), redactor.clone());
                if let Some(store) = approvals.as_ref() {
                    control = control.with_approvals(Arc::clone(store));
                }
                if let Some(broker) = &route_broker {
                    control = control.with_broker(Arc::clone(broker));
                }
                let control: Arc<dyn ProductControlSource> = Arc::new(control);
                start_server_with_product_api(
                    config,
                    clock.clone(),
                    audit,
                    redactor.clone(),
                    options.enrollment_token.clone(),
                    product,
                    Some(control),
                    approvals.as_ref().map(|store| {
                        Arc::new(ApprovalStoreSource::new(Arc::clone(store)))
                            as Arc<dyn ProductApprovalSource>
                    }),
                    enrollment_store,
                    session_store,
                )
            } else {
                start_server_with_product_data(
                    config,
                    clock.clone(),
                    audit,
                    redactor.clone(),
                    options.enrollment_token.clone(),
                    product,
                    enrollment_store,
                    session_store,
                )
            }
            .map_err(|err| format!("product API startup failed: {err}"))?;
            // Attached before the ready line announces the listener.
            if let Some(bundle) = &options.web_ui
                && !server.attach_web_ui(Arc::clone(bundle))
            {
                return Err("product API startup failed: web UI".into());
            }
            let address = server
                .address()
                .map(|addr| addr.to_string())
                .or_else(|| server.socket_path().map(|path| path.display().to_string()))
                .ok_or_else(|| -> Box<dyn std::error::Error> {
                    "product API address unavailable".to_string().into()
                })?;
            let ready = ProductApiReadyLine {
                contract_version: RUNNER_CONTRACT_VERSION,
                kind: PRODUCT_API_READY_KIND,
                address,
            };
            println!("{}", serde_json::to_string(&ready)?);
            Some(server)
        }
        _ => None,
    };
    let mut job_factory = || report_job(&worker, &project_root, &args.report);
    let sink_failed = std::cell::Cell::new(false);
    let mut on_tick = |current: &ServeTick| {
        if let Some(injection) = armed_quota_injection.as_ref()
            && injection.take_note()
        {
            eprintln!("{}", injected_quota_note(injection.request()));
        }
        match serde_json::to_string(current) {
            Ok(line) => println!("{line}"),
            Err(_) => sink_failed.set(true),
        }
    };
    let loop_result = serve_loop(
        &mut orch,
        &request,
        &mut job_factory,
        clock.clone(),
        &redactor,
        &mut on_tick,
    );
    if let Some(server) = api_server.take() {
        server.shutdown();
    }
    let summary = loop_result.map_err(|err| -> Box<dyn std::error::Error> {
        format!("service loop failed: {}", err.label()).into()
    })?;
    if sink_failed.get() {
        return Err("tick serialization failed".into());
    }
    println!("{}", serde_json::to_string(&summary)?);
    Ok(match summary.stop_reason {
        "tick_limit" | "stop_requested" => ExitCode::SUCCESS,
        _ => ExitCode::from(1),
    })
}
