//! Real-process tests for the operator failover route in the headless CLI
//! (provider route file version 2, runner contract version 17). Two localhost
//! TLS fixture providers with one synthetic self-signed certificate stand in
//! for routes A and B; every secret is synthetic and every assertion here is
//! fixture evidence, never live provider evidence.

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::ops::RangeInclusive;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use impkeeper_core::clock::{Clock, FixedClock, SystemClock};
use impkeeper_core::ids::DeterministicRandom;
use impkeeper_core::quota::{
    LimitScope, ProjectPolicy, QuotaLabel, QuotaWindow, RouteMode, RouteScopeKind,
};
use impkeeper_core::task::TaskStatus;
use impkeeper_orchestrator::{CheckpointDraft, HandoverKind, Orchestrator};
use impkeeper_providers::capability::{
    CapabilityRegistry, ConsentDecision, ModelCapabilities, ModelDescriptor,
};
use impkeeper_providers::contract::{Modality, ProviderKind};
use impkeeper_security::broker::{Grant, GrantStore, TargetRule};
use impkeeper_security::vault::{KdfParams, UnlockMode, Vault};
use impkeeper_storage::{QuotaSnapshotDraft, RouteScopeSettingDraft};
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use serde_json::{Value, json};

const PROJECT: &str = "project-a";
const TASK: &str = "task-1";
const GOAL: &str =
    "Read the current project's report and return a JSON citation (test, file, line).";
const ANSWER: &str = "`rejects_empty_name` failed at `src/validation.rs:27`.";
const REPORT: &str = "reports/test-report.json";
const ACCOUNT_A: &str = "acct-runner";
const ACCOUNT_B: &str = "acct-runner-b";
const CREDENTIAL_A: &str = "runner-key";
const CREDENTIAL_B: &str = "runner-key-b";
const MODEL_A: &str = "fixture-model";
const MODEL_B: &str = "fixture-model-b";
const MODEL_VERSION: &str = "1";
/// Synthetic vault credential values and passphrase; never live secrets.
const SECRET_A: &str = "wp05-cli-failover-route-a-secret-5d21";
const SECRET_B: &str = "wp05-cli-failover-route-b-secret-c8e4";
const PASSPHRASE: &str = "fixture-failover-passphrase";
const TOOL_TURN: &[u8] = include_bytes!("../../../fixtures/wp04/tool-turn.sse");
const CITATION_TURN: &[u8] = include_bytes!("../../../fixtures/wp04/citation-turn.sse");
const QUOTA_BODY: &[u8] = br#"{"error":{"code":"insufficient_quota","message":"quota exhausted"}}"#;

struct TestClock(Arc<FixedClock>);

impl Clock for TestClock {
    fn now_unix_seconds(&self) -> i64 {
        self.0.now_unix_seconds()
    }
}

struct RunOutput {
    success: bool,
    code: Option<i32>,
    stdout: String,
    stderr: String,
}

impl RunOutput {
    fn json(&self) -> Value {
        serde_json::from_str(self.stdout.trim()).unwrap_or(Value::Null)
    }

    fn lines(&self) -> Vec<Value> {
        self.stdout
            .lines()
            .filter(|line| !line.trim().is_empty())
            .map(|line| serde_json::from_str(line).expect("JSON line"))
            .collect()
    }
}

fn cli(args: &[String]) -> RunOutput {
    let output = Command::new(env!("CARGO_BIN_EXE_impkeeper"))
        .args(args)
        .output()
        .expect("launch impkeeper");
    RunOutput {
        success: output.status.success(),
        code: output.status.code(),
        stdout: String::from_utf8_lossy(&output.stdout).to_string(),
        stderr: String::from_utf8_lossy(&output.stderr).to_string(),
    }
}

fn copy_dir(from: &Path, to: &Path) {
    fs::create_dir_all(to).expect("fixture dir");
    for entry in fs::read_dir(from).expect("read fixture dir") {
        let entry = entry.expect("fixture entry");
        if entry.file_name() == "target" || entry.file_name() == "Cargo.lock" {
            continue;
        }
        let target = to.join(entry.file_name());
        if entry.file_type().expect("fixture type").is_dir() {
            copy_dir(&entry.path(), &target);
        } else {
            fs::copy(entry.path(), &target).expect("copy fixture file");
        }
    }
}

fn project_root(dir: &Path) -> PathBuf {
    let root = dir.join(PROJECT);
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/mvp/project-a");
    copy_dir(&source, &root);
    root
}

/// One scripted reply: status line, content type, extra headers and body.
type Reply = (&'static str, &'static str, &'static str, &'static [u8]);

const OK_SSE: &str = "HTTP/1.1 200 OK";
const QUOTA_STATUS: &str = "HTTP/1.1 429 Too Many Requests";

fn tool_reply() -> Reply {
    (OK_SSE, "text/event-stream", "", TOOL_TURN)
}

fn citation_reply() -> Reply {
    (OK_SSE, "text/event-stream", "", CITATION_TURN)
}

fn quota_reply() -> Reply {
    (QUOTA_STATUS, "application/json", "", QUOTA_BODY)
}

/// Captured provider request: authorization header value and JSON body.
#[derive(Clone)]
struct Captured {
    authorization: String,
    body: Value,
}

struct TlsFixtureServer {
    port: u16,
    stop: Arc<AtomicBool>,
    captured: Arc<Mutex<Vec<Captured>>>,
    handle: Option<thread::JoinHandle<()>>,
}

impl TlsFixtureServer {
    fn count(&self) -> usize {
        self.captured.lock().expect("captured").len()
    }

    fn requests(&self) -> Vec<Captured> {
        self.captured.lock().expect("captured").clone()
    }

    fn finish(mut self) -> Vec<Captured> {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(handle) = self.handle.take() {
            handle.join().expect("server thread");
        }
        self.requests()
    }
}

struct TlsMaterial {
    cert_pem: String,
    config: Arc<rustls::ServerConfig>,
}

fn tls_material() -> TlsMaterial {
    let issued =
        rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).expect("TLS certificate");
    let cert_pem = issued.cert.pem();
    let cert_der: CertificateDer<'static> = issued.cert.der().clone();
    let key = PrivatePkcs8KeyDer::from(issued.signing_key.serialize_der());
    #[allow(deprecated)]
    let provider = rustls::crypto::ring::default_provider();
    let config = Arc::new(
        rustls::ServerConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .expect("TLS versions")
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key.into())
            .expect("TLS configuration"),
    );
    TlsMaterial { cert_pem, config }
}

/// Starts a localhost TLS fixture provider that answers each accepted request
/// with the next scripted reply (and `500` once the script is exhausted).
fn start_tls_server(material: &TlsMaterial, replies: Vec<Reply>) -> TlsFixtureServer {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind TLS fixture");
    let port = listener.local_addr().expect("fixture addr").port();
    listener
        .set_nonblocking(true)
        .expect("nonblocking listener");
    let config = Arc::clone(&material.config);
    let stop = Arc::new(AtomicBool::new(false));
    let stop_thread = Arc::clone(&stop);
    let captured = Arc::new(Mutex::new(Vec::new()));
    let captured_thread = Arc::clone(&captured);
    let handle = thread::spawn(move || {
        let mut next = 0usize;
        let deadline = Instant::now() + Duration::from_secs(120);
        while !stop_thread.load(Ordering::SeqCst) && Instant::now() < deadline {
            match listener.accept() {
                Ok((socket, _)) => {
                    socket.set_nonblocking(false).expect("blocking socket");
                    socket
                        .set_read_timeout(Some(Duration::from_secs(3)))
                        .expect("read timeout");
                    socket
                        .set_write_timeout(Some(Duration::from_secs(3)))
                        .expect("write timeout");
                    let connection =
                        rustls::ServerConnection::new(Arc::clone(&config)).expect("TLS server");
                    let mut stream = BufReader::new(rustls::StreamOwned::new(connection, socket));
                    let mut length = 0usize;
                    let mut authorization = String::new();
                    let mut ok = true;
                    loop {
                        let mut line = String::new();
                        match stream.read_line(&mut line) {
                            Ok(0) | Err(_) => {
                                ok = false;
                                break;
                            }
                            Ok(_) => {}
                        }
                        let lower = line.to_ascii_lowercase();
                        if let Some(size) = lower.strip_prefix("content-length:") {
                            length = size.trim().parse::<usize>().unwrap_or(0);
                        }
                        if lower.starts_with("authorization:") {
                            authorization = line["authorization:".len()..].trim().to_string();
                        }
                        if line == "\r\n" {
                            break;
                        }
                    }
                    if !ok {
                        continue;
                    }
                    let mut body = vec![0u8; length];
                    if stream.read_exact(&mut body).is_err() {
                        continue;
                    }
                    captured_thread.lock().expect("captured").push(Captured {
                        authorization,
                        body: serde_json::from_slice(&body).unwrap_or(Value::Null),
                    });
                    let tls = stream.get_mut();
                    match replies.get(next) {
                        Some((status, content_type, extra_headers, reply)) => {
                            next += 1;
                            let _ = write!(
                                tls,
                                "{status}\r\nContent-Type: {content_type}\r\n{extra_headers}Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
                            );
                            let mid = reply.len() / 2;
                            for chunk in [&reply[..mid], &reply[mid..]] {
                                let _ = write!(tls, "{:x}\r\n", chunk.len());
                                let _ = tls.write_all(chunk);
                                let _ = tls.write_all(b"\r\n");
                            }
                            let _ = tls.write_all(b"0\r\n\r\n");
                            let _ = tls.flush();
                        }
                        None => {
                            let _ = tls.write_all(
                                b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            );
                            let _ = tls.flush();
                        }
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::park_timeout(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });
    TlsFixtureServer {
        port,
        stop,
        captured,
        handle: Some(handle),
    }
}

fn fixed_clock() -> Arc<dyn Clock> {
    Arc::new(TestClock(Arc::new(FixedClock::new(1_000))))
}

fn create_vault(dir: &Path) -> (PathBuf, PathBuf) {
    let vault_path = dir.join("provider.vault");
    let passphrase_path = dir.join("provider.passphrase");
    fs::write(&passphrase_path, format!("{PASSPHRASE}\n")).expect("passphrase file");
    let mut random = DeterministicRandom::new(11);
    let kdf = KdfParams::fixture(&mut random).expect("kdf fixture");
    let mut vault = Vault::create(
        &vault_path,
        PASSPHRASE.as_bytes(),
        &mut random,
        fixed_clock(),
        kdf,
        UnlockMode::Manual,
    )
    .expect("vault create");
    for (credential, secret) in [(CREDENTIAL_A, SECRET_A), (CREDENTIAL_B, SECRET_B)] {
        vault
            .put_secret(
                PROJECT,
                credential,
                "api_key",
                "CLI failover credential",
                secret.as_bytes(),
            )
            .expect("put secret");
    }
    (vault_path, passphrase_path)
}

/// Registry with both models catalogued; consent is enabled for route A and
/// enabled or missing for route B.
fn create_registry(dir: &Path, consent_b: bool) -> PathBuf {
    let path = dir.join("capability.sqlite");
    let registry = CapabilityRegistry::open(&path, fixed_clock()).expect("registry open");
    for (account, model, consent) in [(ACCOUNT_A, MODEL_A, true), (ACCOUNT_B, MODEL_B, consent_b)] {
        registry
            .apply_refresh(
                ProviderKind::OpenAiCompatible,
                account,
                "fixture-catalog",
                Ok(vec![ModelDescriptor {
                    provider: ProviderKind::OpenAiCompatible,
                    account_id: account.into(),
                    model_id: model.into(),
                    model_version: MODEL_VERSION.into(),
                    capabilities: ModelCapabilities {
                        streaming: true,
                        tools: true,
                        modalities: vec![Modality::Text],
                        ..ModelCapabilities::default()
                    },
                }]),
            )
            .expect("apply refresh");
        if consent {
            registry
                .decide_consent(
                    ProviderKind::OpenAiCompatible,
                    account,
                    model,
                    MODEL_VERSION,
                    ConsentDecision::Enabled,
                )
                .expect("decide consent");
        }
    }
    path
}

fn grant(id: &str, credential_ref: &str, port: u16) -> Grant {
    Grant {
        id: id.to_string(),
        credential_ref: credential_ref.to_string(),
        project_id: PROJECT.to_string(),
        agent: "synapbench-runner".to_string(),
        tool: "provider".to_string(),
        operation: "generate".to_string(),
        target: TargetRule {
            allowed_hosts: vec!["localhost".to_string()],
            allowed_ports: vec![port],
            allowed_path_prefix: Some("/".to_string()),
            allowed_resolved_ips: vec!["localhost".to_string()],
        },
        task_id: Some(TASK.to_string()),
        workflow: None,
        expires_at: None,
        one_time: false,
        approval_id: None,
        created_at: 1_000,
        revoked: false,
        consumed: false,
    }
}

struct Fixture {
    dir: PathBuf,
    root: PathBuf,
    db: PathBuf,
    vault_file: PathBuf,
    grant_store_file: PathBuf,
    broker_audit_db: PathBuf,
    capability_db: PathBuf,
    base: Value,
    server_a: TlsFixtureServer,
    server_b: TlsFixtureServer,
}

/// Prepares the vault, registry, grants and a version-2 route value over two
/// localhost TLS fixture providers sharing one synthetic certificate.
fn prepare(
    dir: &Path,
    replies_a: Vec<Reply>,
    replies_b: Vec<Reply>,
    consent_b: bool,
    fallback_billed: bool,
    paid_fallback_authorized: bool,
) -> Fixture {
    let material = tls_material();
    let server_a = start_tls_server(&material, replies_a);
    let server_b = start_tls_server(&material, replies_b);
    let root = project_root(dir);
    let (vault_file, passphrase_file) = create_vault(dir);
    let capability_db = create_registry(dir, consent_b);
    let grant_store_file = dir.join("grants.sqlite");
    let broker_audit_db = dir.join("broker-audit.sqlite");
    let ca_file = dir.join("provider-ca.pem");
    fs::write(&ca_file, &material.cert_pem).expect("ca file");
    let store = GrantStore::open(&grant_store_file).expect("grant store");
    store
        .insert(&grant("grant-a", CREDENTIAL_A, server_a.port))
        .expect("grant A");
    store
        .insert(&grant("grant-b", CREDENTIAL_B, server_b.port))
        .expect("grant B");
    let base = json!({
        "version": 2,
        "provider": "openai_compatible",
        "base_url": format!("https://localhost:{}/v1", server_a.port),
        "model": MODEL_A,
        "model_version": MODEL_VERSION,
        "account_id": ACCOUNT_A,
        "credential_ref": CREDENTIAL_A,
        "vault_file": vault_file,
        "vault_passphrase_file": passphrase_file,
        "grant_store_file": grant_store_file,
        "broker_audit_db": broker_audit_db,
        "capability_db": capability_db,
        "ca_certificate_file": ca_file,
        "failover": {
            "routes": [{
                "base_url": format!("https://localhost:{}/v1", server_b.port),
                "model": MODEL_B,
                "model_version": MODEL_VERSION,
                "account_id": ACCOUNT_B,
                "credential_ref": CREDENTIAL_B,
                "fallback_billed": fallback_billed,
            }],
            "paid_fallback_authorized": paid_fallback_authorized,
        },
    });
    Fixture {
        dir: dir.to_path_buf(),
        root,
        db: dir.join("cli.sqlite"),
        vault_file,
        grant_store_file,
        broker_audit_db,
        capability_db,
        base,
        server_a,
        server_b,
    }
}

impl Fixture {
    fn write_route(&self, name: &str, value: &Value) -> PathBuf {
        let path = self.dir.join(name);
        fs::write(&path, serde_json::to_vec(value).expect("route json")).expect("route file");
        path
    }

    fn run_args(&self, route: &Path) -> Vec<String> {
        self.run_args_with(Some(route), &[])
    }

    fn run_args_with(&self, route: Option<&Path>, extra: &[&str]) -> Vec<String> {
        let mut args: Vec<String> = vec![
            "run".into(),
            "--db".into(),
            self.db.display().to_string(),
            "--project".into(),
            PROJECT.into(),
            "--task".into(),
            TASK.into(),
            "--goal".into(),
            GOAL.into(),
            "--project-root".into(),
            self.root.display().to_string(),
            "--report".into(),
            REPORT.into(),
        ];
        match route {
            Some(route) => {
                args.push("--provider-route".into());
                args.push(route.display().to_string());
            }
            None => {
                args.extend([
                    "--base-url".to_string(),
                    "http://127.0.0.1:1".to_string(),
                    "--model".to_string(),
                    MODEL_A.to_string(),
                    "--model-version".to_string(),
                    MODEL_VERSION.to_string(),
                ]);
            }
        }
        args.extend([
            "--owner".to_string(),
            "cli-runner".to_string(),
            "--approve-read".to_string(),
        ]);
        args.extend(extra.iter().map(|value| value.to_string()));
        args
    }

    fn serve_args(&self, route: &Path, seed: bool) -> Vec<String> {
        self.serve_args_with(Some(route), seed, 1, &[])
    }

    fn serve_args_with(
        &self,
        route: Option<&Path>,
        seed: bool,
        max_ticks: u32,
        extra: &[&str],
    ) -> Vec<String> {
        let mut args: Vec<String> = vec![
            "serve".into(),
            "--db".into(),
            self.db.display().to_string(),
            "--project".into(),
            PROJECT.into(),
            "--project-root".into(),
            self.root.display().to_string(),
            "--report".into(),
            REPORT.into(),
        ];
        match route {
            Some(route) => {
                args.push("--provider-route".into());
                args.push(route.display().to_string());
            }
            None => {
                args.extend([
                    "--base-url".to_string(),
                    "http://127.0.0.1:1".to_string(),
                    "--model".to_string(),
                    MODEL_A.to_string(),
                    "--model-version".to_string(),
                    MODEL_VERSION.to_string(),
                ]);
            }
        }
        args.extend([
            "--max-ticks".to_string(),
            max_ticks.to_string(),
            "--poll-millis".into(),
            "0".into(),
            "--approve-read".into(),
            "--owner".into(),
            "cli-serve".into(),
        ]);
        if seed {
            args.extend([
                "--task".to_string(),
                TASK.to_string(),
                "--goal".to_string(),
                GOAL.to_string(),
            ]);
        }
        args.extend(extra.iter().map(|value| value.to_string()));
        args
    }

    fn seed_goal_task(&self, task: &str) {
        let clock = SystemClock;
        let redactor = impkeeper_core::redaction::Redactor::empty();
        let mut orch = self.orchestrator();
        orch.database_mut()
            .create_task(PROJECT, task, &clock, &redactor)
            .expect("create seeded task");
        let draft = CheckpointDraft::minimal(
            1,
            GOAL,
            "read the bound test report and verify the citation",
        );
        orch.checkpoint(PROJECT, task, &draft, &clock, &redactor)
            .expect("seed goal checkpoint");
    }

    fn orchestrator(&self) -> Orchestrator {
        let clock = SystemClock;
        let mut random = DeterministicRandom::new(3);
        Orchestrator::open(&self.db, &clock, &mut random).expect("open orchestrator")
    }

    fn set_stored_paid_authorization(&self, authorized: bool) {
        self.orchestrator()
            .set_route_scope_setting(
                RouteScopeSettingDraft {
                    project_id: PROJECT.into(),
                    scope: RouteScopeKind::Project,
                    scope_ref: PROJECT.into(),
                    route_mode: RouteMode::Automatic,
                    policy: ProjectPolicy::Standard,
                    local_only: false,
                    allowed_providers: None,
                    pinned_provider: None,
                    pinned_model: None,
                    paid_fallback_authorized: Some(authorized),
                    pin_change_approved: false,
                },
                None,
                &SystemClock,
            )
            .expect("store paid fallback authorization");
    }

    fn record_account_quota(&self, account: &str, used: u64) {
        self.orchestrator()
            .record_quota_snapshot(
                QuotaSnapshotDraft {
                    project_id: PROJECT,
                    scope: LimitScope::Account,
                    scope_ref: account,
                    window: QuotaWindow::Daily,
                    label: QuotaLabel::Reported,
                    limit_value: Some(100),
                    used_value: Some(used),
                    reset_at: None,
                    window_label: None,
                },
                &SystemClock,
            )
            .expect("record fixture account quota");
    }

    /// Seeds a Global and a Project route-scope pin with different pinned
    /// models so route-policy resolution fails with `pin_conflict`.
    fn seed_conflicting_pins(&self, global: &str, project: &str) {
        self.orchestrator();
        let conn = rusqlite::Connection::open(&self.db).expect("open db");
        for (project_id, scope, scope_ref, pinned_model) in [
            ("", "global", "", global),
            (PROJECT, "project", PROJECT, project),
        ] {
            assert_eq!(
                conn.execute(
                    "INSERT INTO route_scope_settings
                        (project_id, scope, scope_ref, route_mode, policy, local_only,
                         allowed_providers_json, pinned_provider, pinned_model,
                         paid_fallback_authorized, updated_at)
                     VALUES (?1, ?2, ?3, 'automatic', 'standard', 0, NULL, NULL, ?4, NULL, 1)",
                    [project_id, scope, scope_ref, pinned_model],
                )
                .expect("seed route scope setting"),
                1
            );
        }
    }

    fn make_quota_wait_due(&self) {
        let conn = rusqlite::Connection::open(&self.db).expect("open db");
        assert_eq!(
            conn.execute(
                "UPDATE tasks SET next_eligible_at = 1 WHERE task_id = ?1
             AND status = 'waiting_for_quota' AND resume_policy = 'auto'
             AND next_eligible_at IS NOT NULL",
                [TASK],
            )
            .expect("seed due time"),
            1
        );
    }

    fn journal_rows(&self) -> Vec<(String, String)> {
        let conn = rusqlite::Connection::open(&self.db).expect("open db");
        let mut stmt = conn
            .prepare("SELECT idem_key, state FROM journal ORDER BY rowid")
            .expect("journal query");
        stmt.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .expect("journal rows")
            .collect::<Result<Vec<_>, _>>()
            .expect("journal values")
    }

    fn event_count(&self, task: &str, event_type: &str) -> usize {
        let conn = rusqlite::Connection::open(&self.db).expect("open db");
        conn.query_row(
            "SELECT COUNT(*) FROM events WHERE project_id = ?1 AND task_id = ?2 AND type = ?3",
            rusqlite::params![PROJECT, task, event_type],
            |row| row.get::<_, i64>(0),
        )
        .expect("event count") as usize
    }

    /// Secret scan over every process and store surface.
    fn assert_secrets_absent(&self, outputs: &[&RunOutput]) {
        for out in outputs {
            assert_secret_absent("stdout", out.stdout.as_bytes());
            assert_secret_absent("stderr", out.stderr.as_bytes());
        }
        for (label, path) in [
            ("orchestrator db", &self.db),
            ("broker audit", &self.broker_audit_db),
            ("grant store", &self.grant_store_file),
            ("vault", &self.vault_file),
            ("capability db", &self.capability_db),
        ] {
            for suffix in ["", "-wal", "-shm"] {
                let candidate = format!("{}{}", path.display(), suffix);
                match fs::read(&candidate) {
                    Ok(bytes) => assert_secret_absent(&format!("{label} {candidate}"), &bytes),
                    Err(error)
                        if !suffix.is_empty() && error.kind() == std::io::ErrorKind::NotFound => {}
                    Err(error) => panic!("read {label} {candidate}: {error}"),
                }
            }
        }
    }
}

fn assert_secret_absent(label: &str, bytes: &[u8]) {
    for secret in [SECRET_A, SECRET_B, PASSPHRASE] {
        assert!(
            !bytes
                .windows(secret.len())
                .any(|window| window == secret.as_bytes()),
            "{label} leaked a configured secret"
        );
    }
}

fn assert_routed(request: &Captured, model: &str, secret: &str, other: &str) {
    assert_eq!(request.body["model"], model);
    assert_eq!(request.authorization, format!("Bearer {secret}"));
    assert!(!request.authorization.contains(other));
}

#[test]
fn run_v2_route_fails_over_to_route_b_after_quota_error() {
    let dir = tempfile::tempdir().expect("tempdir");
    let fixture = prepare(
        dir.path(),
        vec![tool_reply(), quota_reply()],
        vec![citation_reply()],
        true,
        false,
        false,
    );
    let route = fixture.write_route("route-v2.json", &fixture.base);
    let out = cli(&fixture.run_args(&route));
    assert!(
        out.success,
        "run failed: stdout={} stderr={}",
        out.stdout, out.stderr
    );
    let value = out.json();
    assert_eq!(value["contract_version"], 35);
    assert_eq!(value["outcome"], "completed");
    assert_eq!(value["status"], "completed");
    assert_eq!(value["answer"], ANSWER);
    assert_eq!(value["provider_turns"], 3);
    assert_eq!(value["checkpoints"], 3);
    assert_eq!(value["tool_dispatched"], true);
    assert_eq!(value["journal_state"], "confirmed");
    assert_eq!(value["lease_epoch"], 2);
    assert!(value.get("injected_quota").is_none());
    assert!(value.get("injected_quota_request").is_none());

    let requests_a = fixture.server_a.requests();
    let requests_b = fixture.server_b.requests();
    assert_eq!(requests_a.len(), 2, "route A: tool turn and quota error");
    assert_eq!(requests_b.len(), 1, "route B: one continuation turn");
    for request in &requests_a {
        assert_routed(request, MODEL_A, SECRET_A, SECRET_B);
    }
    assert_routed(&requests_b[0], MODEL_B, SECRET_B, SECRET_A);
    assert!(
        requests_b[0]
            .body
            .to_string()
            .contains("rejects_empty_name")
    );

    // One confirmed read journal row: the report read ran exactly once.
    let journal = fixture.journal_rows();
    assert_eq!(
        journal,
        vec![(
            format!("{PROJECT}:{TASK}:attempt1:read_test_report"),
            "confirmed".to_string()
        )]
    );
    let orch = fixture.orchestrator();
    let decisions = orch
        .list_failover_decisions(PROJECT, TASK)
        .expect("decisions");
    assert_eq!(decisions.len(), 1);
    assert_eq!(decisions[0].selected_model.as_deref(), Some(MODEL_B));
    assert!(!decisions[0].paid_fallback_billed);
    assert_eq!(decisions[0].note, "operator route file quota failover");
    let handovers = orch.list_handovers(PROJECT, TASK).expect("handovers");
    assert_eq!(handovers.len(), 1);
    assert_eq!(handovers[0].kind, HandoverKind::Failover);
    assert_eq!(handovers[0].source_model, MODEL_A);
    assert_eq!(handovers[0].target_model, MODEL_B);
    drop(orch);
    fixture.assert_secrets_absent(&[&out]);
    fixture.server_a.finish();
    fixture.server_b.finish();
}

#[test]
fn serve_v2_target_quota_wake_keeps_the_handover_binding_and_rechecks_billing() {
    for (automatic, keep_paid_authority) in
        [(false, true), (false, false), (true, true), (true, false)]
    {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut target_quota = quota_reply();
        // Quota exhaustion ignores Retry-After; only the authoritative reset
        // header makes this target wait eligible for automatic wake.
        target_quota.2 = if automatic {
            "X-RateLimit-Reset-At: 4102444800\r\n"
        } else {
            "Retry-After: 120\r\n"
        };
        let fixture = prepare(
            dir.path(),
            vec![tool_reply(), quota_reply()],
            vec![target_quota, citation_reply()],
            true,
            true,
            true,
        );
        fixture.set_stored_paid_authorization(true);
        let route = fixture.write_route("route-v2.json", &fixture.base);
        let first = cli(&fixture.serve_args(&route, true));
        assert!(first.success, "{}", first.stderr);
        let lines = first.lines();
        let out = &lines[0]["runner"];
        assert_eq!(out["outcome"], "waiting");
        assert_eq!(out["status"], "waiting");
        assert_eq!(out["wait_reason"], "quota");
        assert_eq!(out["reason"], "quota_exhausted");
        assert_eq!(out["provider_turns"], 3);
        assert_eq!(out["journal_state"], "confirmed");
        assert_eq!(fixture.server_a.count(), 2);
        let requests_b = fixture.server_b.requests();
        assert_eq!(requests_b.len(), 1);
        assert_routed(&requests_b[0], MODEL_B, SECRET_B, SECRET_A);
        assert!(
            requests_b[0]
                .body
                .to_string()
                .contains("rejects_empty_name")
        );

        let mut orch = fixture.orchestrator();
        let task = orch.database().get_task(PROJECT, TASK).expect("task");
        assert_eq!(task.attempt, 2);
        assert_eq!(
            task.resume_policy.as_str(),
            if automatic { "auto" } else { "manual" }
        );
        assert_eq!(task.next_eligible_at, automatic.then_some(4_102_444_800));
        assert!(
            orch.database()
                .get_lease(PROJECT, TASK)
                .expect("lease")
                .is_none()
        );
        let handovers = orch.list_handovers(PROJECT, TASK).expect("handovers");
        assert_eq!(handovers.len(), 1);
        assert_eq!(handovers[0].target_model, MODEL_B);
        let checkpoint = orch
            .database()
            .latest_checkpoint_version(PROJECT, TASK)
            .expect("load checkpoint")
            .expect("retained checkpoint");
        assert_eq!(checkpoint.version, handovers[0].checkpoint_version);
        let journal = vec![(
            format!("{PROJECT}:{TASK}:attempt1:read_test_report"),
            "confirmed".to_string(),
        )];
        assert_eq!(fixture.journal_rows(), journal);

        let restarted = cli(&fixture.serve_args(&route, false));
        assert!(restarted.success, "{}", restarted.stderr);
        assert_eq!(restarted.lines()[0]["kind"], "idle");
        assert_eq!(
            orch.database()
                .get_task(PROJECT, TASK)
                .expect("task")
                .version,
            task.version
        );
        assert_eq!(fixture.server_a.count(), 2);
        assert_eq!(fixture.server_b.count(), 1);

        if !keep_paid_authority {
            fixture.set_stored_paid_authorization(false);
        }
        if automatic {
            // Advance just the persisted scheduling deadline instead of
            // sleeping or changing the wall clock of a real CLI process.
            let conn = rusqlite::Connection::open(&fixture.db).expect("open db");
            assert_eq!(conn.execute(
                "UPDATE tasks SET next_eligible_at = 1 WHERE task_id = ?1
                 AND status = 'waiting' AND resume_policy = 'auto' AND next_eligible_at = 4102444800",
                [TASK],
            ).expect("make target wait due"), 1);
        } else {
            orch.resume(
                PROJECT,
                TASK,
                task.version,
                &SystemClock,
                &impkeeper_core::redaction::Redactor::empty(),
            )
            .expect("explicit resume");
        }
        let resumed = cli(&fixture.serve_args(&route, false));
        let lines = resumed.lines();
        if automatic {
            assert_eq!(lines[0]["reason"], "waiting_due", "{}", resumed.stderr);
        }
        let out = &lines[0]["runner"];
        assert_eq!(out["tool_dispatched"], false, "{}", resumed.stderr);
        if keep_paid_authority {
            assert!(resumed.success, "{}", resumed.stderr);
            assert_eq!(out["outcome"], "completed");
            assert_eq!(out["answer"], ANSWER);
            assert_eq!(out["provider_turns"], 1);
            let requests_b = fixture.server_b.requests();
            assert_eq!(requests_b.len(), 2);
            assert_routed(&requests_b[1], MODEL_B, SECRET_B, SECRET_A);
        } else {
            assert_eq!(out["status"], "blocked");
            assert_eq!(out["reason"], "paid_fallback_not_authorized");
            assert_eq!(out["provider_turns"], 0);
            assert_eq!(fixture.server_b.count(), 1);
        }
        assert_eq!(fixture.server_a.count(), 2);
        assert_eq!(fixture.journal_rows(), journal);
        assert_eq!(fixture.event_count(TASK, "effect_confirmed"), 1);
        drop(orch);
        let orch = fixture.orchestrator();
        let resumed_task = orch.database().get_task(PROJECT, TASK).expect("task");
        assert_eq!(
            resumed_task.status,
            if keep_paid_authority {
                TaskStatus::Completed
            } else {
                TaskStatus::Blocked
            }
        );
        let resumed_handovers = orch.list_handovers(PROJECT, TASK).expect("handovers");
        assert_eq!(resumed_handovers, handovers);
        let attempts = orch
            .database()
            .list_attempts(PROJECT, TASK)
            .expect("attempts");
        assert_eq!(attempts.len(), 2);
        assert_eq!(
            attempts[1].handover_seq,
            Some(resumed_handovers[0].handover_seq)
        );
        assert_eq!(
            orch.list_failover_decisions(PROJECT, TASK)
                .expect("decisions")
                .len(),
            1
        );
        fixture.server_a.finish();
        fixture.server_b.finish();
    }
}

#[test]
fn run_v2_file_denial_caps_stored_authorization_without_route_b_request() {
    let dir = tempfile::tempdir().expect("tempdir");
    let fixture = prepare(
        dir.path(),
        vec![tool_reply(), quota_reply()],
        vec![citation_reply()],
        true,
        true,
        false,
    );
    fixture.set_stored_paid_authorization(true);
    let route = fixture.write_route("route-v2-paid.json", &fixture.base);
    let out = cli(&fixture.run_args(&route));
    assert!(
        out.success,
        "run failed: stdout={} stderr={}",
        out.stdout, out.stderr
    );
    let value = out.json();
    assert_eq!(value["contract_version"], 35);
    assert_eq!(value["outcome"], "waiting");
    assert_eq!(value["status"], "waiting_for_quota");
    assert_eq!(value["reason"], "quota_exhausted");
    assert_eq!(value["wait_reason"], "quota");
    assert_eq!(value["journal_state"], "confirmed");
    assert_eq!(value["provider_turns"], 2, "no further provider turn");
    assert_eq!(fixture.server_a.count(), 2);
    assert_eq!(
        fixture.server_b.count(),
        0,
        "denied fallback spends nothing"
    );
    assert_eq!(fixture.journal_rows().len(), 1);
    let orch = fixture.orchestrator();
    let decisions = orch
        .list_failover_decisions(PROJECT, TASK)
        .expect("decisions");
    assert_eq!(decisions.len(), 1);
    assert!(decisions[0].selected_provider.is_none());
    assert!(!decisions[0].paid_fallback_authorized);
    assert!(decisions[0].exclusions.iter().any(|exclusion| {
        exclusion.reason == "paid_fallback_not_authorized" && exclusion.model == MODEL_B
    }));
    assert!(
        orch.list_handovers(PROJECT, TASK)
            .expect("handovers")
            .is_empty()
    );
    drop(orch);
    fixture.assert_secrets_absent(&[&out]);
    fixture.server_a.finish();
    fixture.server_b.finish();
}

#[test]
fn run_v2_persisted_paid_handover_blocks_after_authorization_withdrawal() {
    for (withdraw_in_file, relabel_route) in [(true, false), (false, false), (true, true)] {
        let dir = tempfile::tempdir().expect("tempdir");
        let fixture = prepare(
            dir.path(),
            vec![tool_reply(), quota_reply()],
            vec![citation_reply()],
            true,
            true,
            true,
        );
        fixture.set_stored_paid_authorization(true);
        let route = fixture.write_route("authorized.json", &fixture.base);
        // Stop the real process after the handover commits but before the
        // second claim. The failed claim rolls back independently.
        let conn = rusqlite::Connection::open(&fixture.db).expect("open db");
        conn.execute_batch(
            "CREATE TRIGGER fixture_stop_before_b BEFORE UPDATE OF status ON tasks
             WHEN OLD.status = 'queued' AND OLD.attempt = 2 AND NEW.status = 'running'
             BEGIN SELECT RAISE(ABORT, 'fixture stop'); END;",
        )
        .expect("install fixture stop");
        let first = cli(&fixture.run_args(&route));
        assert!(!first.success, "injected second-claim refusal");
        assert_eq!(fixture.server_a.count(), 2);
        assert_eq!(fixture.server_b.count(), 0);
        let orch = fixture.orchestrator();
        let task = orch.database().get_task(PROJECT, TASK).expect("task");
        assert_eq!(task.status.as_str(), "queued");
        assert_eq!(task.attempt, 2);
        assert_eq!(
            orch.list_handovers(PROJECT, TASK).expect("handovers").len(),
            1
        );
        let decisions = orch
            .list_failover_decisions(PROJECT, TASK)
            .expect("decisions");
        assert_eq!(decisions.len(), 1);
        assert!(decisions[0].paid_fallback_billed && decisions[0].paid_fallback_authorized);
        drop(orch);
        conn.execute_batch("DROP TRIGGER fixture_stop_before_b")
            .expect("remove fixture stop");
        drop(conn);

        let mut current = fixture.base.clone();
        if withdraw_in_file {
            current["failover"]["paid_fallback_authorized"] = json!(false);
        } else {
            fixture.set_stored_paid_authorization(false);
        }
        if relabel_route {
            current["failover"]["routes"][0]["fallback_billed"] = json!(false);
        }
        let route = fixture.write_route("current.json", &current);
        let resumed = cli(&fixture.run_args(&route));
        let out = resumed.json();
        assert_eq!(
            fixture.server_b.count(),
            0,
            "withdraw_in_file={withdraw_in_file}, relabel_route={relabel_route}"
        );
        assert_eq!(fixture.server_a.count(), 2);
        assert_eq!(out["outcome"], "failed", "{}", resumed.stderr);
        assert_eq!(out["reason"], "paid_fallback_not_authorized");
        assert_eq!(out["status"], "blocked");
        assert_eq!(out["provider_turns"], 0);
        let orch = fixture.orchestrator();
        let task = orch.database().get_task(PROJECT, TASK).expect("task");
        assert_eq!(task.status.as_str(), "blocked");
        assert_eq!(
            task.wait_reason.as_deref(),
            Some("paid_fallback_not_authorized")
        );
        assert!(
            orch.database()
                .get_lease(PROJECT, TASK)
                .expect("lease")
                .is_none()
        );
        assert_eq!(fixture.journal_rows().len(), 1);
        drop(orch);
        fixture.assert_secrets_absent(&[&first, &resumed]);
        fixture.server_a.finish();
        fixture.server_b.finish();
    }
}

#[test]
fn run_v2_route_without_route_b_consent_waits_with_consent_required() {
    let dir = tempfile::tempdir().expect("tempdir");
    let fixture = prepare(
        dir.path(),
        vec![tool_reply(), quota_reply()],
        vec![citation_reply()],
        false,
        false,
        true,
    );
    let route = fixture.write_route("route-v2-consent.json", &fixture.base);
    let out = cli(&fixture.run_args(&route));
    assert!(
        out.success,
        "run failed: stdout={} stderr={}",
        out.stdout, out.stderr
    );
    let value = out.json();
    assert_eq!(value["outcome"], "waiting");
    assert_eq!(value["status"], "waiting_for_quota");
    assert_eq!(value["wait_reason"], "quota");
    assert_eq!(fixture.server_a.count(), 2);
    assert_eq!(
        fixture.server_b.count(),
        0,
        "unconsented route B is never called"
    );
    let orch = fixture.orchestrator();
    let decisions = orch
        .list_failover_decisions(PROJECT, TASK)
        .expect("decisions");
    assert_eq!(decisions.len(), 1);
    assert!(decisions[0].selected_provider.is_none());
    assert!(
        decisions[0].exclusions.iter().any(|exclusion| {
            exclusion.reason == "consent_required" && exclusion.model == MODEL_B
        })
    );
    drop(orch);
    fixture.assert_secrets_absent(&[&out]);
    fixture.server_a.finish();
    fixture.server_b.finish();
}

#[test]
fn run_v1_positional_route_keeps_waiting_without_failover() {
    let dir = tempfile::tempdir().expect("tempdir");
    let fixture = prepare(
        dir.path(),
        vec![tool_reply(), quota_reply()],
        vec![citation_reply()],
        true,
        false,
        true,
    );
    let mut v1 = fixture.base.clone();
    v1["version"] = json!(1);
    v1.as_object_mut().expect("object").remove("failover");
    let route = fixture.write_route("route-v1.json", &positional_route(&v1));
    let out = cli(&fixture.run_args(&route));
    assert!(out.success, "run failed: stderr={}", out.stderr);
    let value = out.json();
    assert_eq!(value["contract_version"], 35);
    assert_eq!(value["outcome"], "waiting");
    assert_eq!(value["wait_reason"], "quota");
    assert_eq!(fixture.server_a.count(), 2);
    assert_eq!(fixture.server_b.count(), 0);
    let orch = fixture.orchestrator();
    assert!(
        orch.list_failover_decisions(PROJECT, TASK)
            .expect("decisions")
            .is_empty(),
        "a version-1 route file passes no failover configuration"
    );
    drop(orch);
    fixture.server_a.finish();
    fixture.server_b.finish();
}

#[test]
fn serve_v2_route_completes_seeded_task_through_failover_in_one_tick() {
    let dir = tempfile::tempdir().expect("tempdir");
    let fixture = prepare(
        dir.path(),
        vec![tool_reply(), quota_reply()],
        vec![citation_reply()],
        true,
        false,
        false,
    );
    let route = fixture.write_route("route-v2-serve.json", &fixture.base);
    let out = cli(&fixture.serve_args(&route, true));
    assert!(
        out.success,
        "serve failed: stdout={} stderr={}",
        out.stdout, out.stderr
    );
    let lines = out.lines();
    assert_eq!(lines.len(), 2, "one tick and one summary: {lines:?}");
    let tick = &lines[0];
    assert_eq!(tick["contract_version"], 35);
    assert_eq!(tick["kind"], "ran");
    assert_eq!(tick["runner"]["contract_version"], 35);
    assert_eq!(tick["runner"]["outcome"], "completed");
    assert_eq!(tick["runner"]["answer"], ANSWER);
    assert_eq!(tick["runner"]["provider_turns"], 3);
    assert!(tick["runner"].get("injected_quota").is_none());
    assert!(tick["runner"].get("injected_quota_request").is_none());
    assert_eq!(lines[1]["stop_reason"], "tick_limit");
    assert_eq!(lines[1]["completed"], 1);
    assert_eq!(fixture.server_a.count(), 2);
    assert_eq!(fixture.server_b.count(), 1);
    assert_eq!(fixture.journal_rows().len(), 1);
    let orch = fixture.orchestrator();
    assert_eq!(
        orch.list_handovers(PROJECT, TASK).expect("handovers").len(),
        1
    );
    drop(orch);
    fixture.assert_secrets_absent(&[&out]);
    fixture.server_a.finish();
    fixture.server_b.finish();
}

#[test]
fn serve_v2_route_revalidates_due_quota_wait() {
    let dir = tempfile::tempdir().expect("tempdir");
    // Route A: tool turn and quota error while parking, then quota errors on
    // the denied-primary retry and on the authorized continuation; route B:
    // one citation turn.
    let fixture = prepare(
        dir.path(),
        vec![tool_reply(), quota_reply(), quota_reply(), quota_reply()],
        vec![citation_reply()],
        true,
        true,
        false,
    );
    let denied_route = fixture.write_route("route-v2-denied.json", &fixture.base);
    let parked = cli(&fixture.run_args(&denied_route));
    assert!(parked.success, "park failed: stderr={}", parked.stderr);
    assert_eq!(parked.json()["status"], "waiting_for_quota");
    assert_eq!(fixture.server_a.count(), 2);
    assert_eq!(fixture.server_b.count(), 0);

    fixture.set_stored_paid_authorization(true);

    // Deterministic seeding: move the planned due time into the past instead
    // of sleeping until the backoff elapses.
    fixture.make_quota_wait_due();

    // Paid fallback still unauthorized: the wake retries the primary
    // continuation on route A, hits the quota error again and parks the task
    // again without any route-B request.
    let retried = cli(&fixture.serve_args(&denied_route, false));
    assert!(
        retried.success,
        "serve failed: stdout={} stderr={}",
        retried.stdout, retried.stderr
    );
    let lines = retried.lines();
    assert_eq!(lines.len(), 2, "one tick and one summary: {lines:?}");
    assert_eq!(lines[0]["kind"], "ran");
    assert_eq!(lines[0]["task_id"], TASK);
    assert_eq!(lines[0]["reason"], "quota_wait_due");
    let runner = &lines[0]["runner"];
    assert_eq!(runner["contract_version"], 35);
    assert_eq!(runner["outcome"], "waiting");
    assert_eq!(runner["status"], "waiting_for_quota");
    assert_eq!(runner["reason"], "quota_exhausted");
    assert_eq!(runner["wait_reason"], "quota");
    assert_eq!(runner["tool_dispatched"], false);
    assert_eq!(runner["provider_turns"], 1);
    assert_eq!(runner["journal_state"], "confirmed");
    assert_eq!(lines[1]["stop_reason"], "tick_limit");
    assert_eq!(lines[1]["waiting"], 1);
    assert_eq!(lines[1]["completed"], 0);
    assert_eq!(fixture.server_a.count(), 3);
    assert_eq!(fixture.server_b.count(), 0);
    assert_eq!(fixture.journal_rows().len(), 1, "no second report read");
    assert_eq!(fixture.event_count(TASK, "effect_confirmed"), 1);
    fixture.make_quota_wait_due();

    // The operator authorizes the paid fallback: the wake requeues the task,
    // the continuation on route A hits the quota error again and fails over
    // to route B without repeating the report read.
    let mut authorized = fixture.base.clone();
    authorized["failover"]["paid_fallback_authorized"] = json!(true);
    let authorized_route = fixture.write_route("route-v2-authorized.json", &authorized);
    let woke = cli(&fixture.serve_args(&authorized_route, false));
    assert!(
        woke.success,
        "serve failed: stdout={} stderr={}",
        woke.stdout, woke.stderr
    );
    let lines = woke.lines();
    assert_eq!(lines.len(), 2, "one tick and one summary: {lines:?}");
    assert_eq!(lines[0]["kind"], "ran");
    assert_eq!(lines[0]["reason"], "quota_wait_due");
    let runner = &lines[0]["runner"];
    assert_eq!(runner["contract_version"], 35);
    assert_eq!(runner["outcome"], "completed");
    assert_eq!(runner["answer"], ANSWER);
    assert_eq!(runner["tool_dispatched"], false);
    assert_eq!(runner["provider_turns"], 2);
    assert_eq!(lines[1]["completed"], 1);
    assert_eq!(fixture.server_a.count(), 4);
    assert_eq!(fixture.server_b.count(), 1);
    assert_routed(&fixture.server_a.requests()[3], MODEL_A, SECRET_A, SECRET_B);
    let requests_b = fixture.server_b.requests();
    assert_routed(&requests_b[0], MODEL_B, SECRET_B, SECRET_A);
    assert_eq!(fixture.journal_rows().len(), 1, "no second report read");
    let orch = fixture.orchestrator();
    let decisions = orch
        .list_failover_decisions(PROJECT, TASK)
        .expect("decisions");
    assert_eq!(decisions.len(), 3);
    assert_eq!(decisions[2].selected_model.as_deref(), Some(MODEL_B));
    assert!(decisions[2].paid_fallback_authorized);
    assert!(decisions[2].paid_fallback_billed);
    drop(orch);
    fixture.assert_secrets_absent(&[&parked, &retried, &woke]);
    fixture.server_a.finish();
    fixture.server_b.finish();
}

#[test]
fn serve_v2_quota_wake_refuses_when_primary_consent_is_disabled_and_fallback_denied() {
    let dir = tempfile::tempdir().expect("tempdir");
    let fixture = prepare(
        dir.path(),
        vec![tool_reply(), quota_reply(), citation_reply()],
        vec![],
        true,
        true,
        false,
    );
    let route = fixture.write_route("route-v2-consent.json", &fixture.base);
    let parked = cli(&fixture.run_args(&route));
    assert_eq!(parked.json()["status"], "waiting_for_quota");
    assert_eq!(fixture.server_a.count(), 2);
    assert_eq!(fixture.server_b.count(), 0);
    CapabilityRegistry::open(&fixture.capability_db, fixed_clock())
        .expect("registry")
        .decide_consent(
            ProviderKind::OpenAiCompatible,
            ACCOUNT_A,
            MODEL_A,
            MODEL_VERSION,
            ConsentDecision::Declined,
        )
        .expect("revoke route A consent");
    fixture.make_quota_wait_due();
    let waiting = fixture
        .orchestrator()
        .database()
        .get_task(PROJECT, TASK)
        .expect("task");

    let refused = cli(&fixture.serve_args(&route, false));
    assert!(refused.success, "{}", refused.stderr);
    let lines = refused.lines();
    assert_eq!(lines[0]["kind"], "skipped");
    assert_eq!(lines[0]["reason"], "quota_still_exhausted");
    assert_eq!(lines[1]["stop_reason"], "tick_limit");
    assert_eq!(fixture.server_a.count(), 2);
    assert_eq!(fixture.server_b.count(), 0);
    assert_eq!(
        fixture
            .orchestrator()
            .database()
            .get_task(PROJECT, TASK)
            .expect("task"),
        waiting
    );
    fixture.assert_secrets_absent(&[&parked, &refused]);
    fixture.server_a.finish();
    fixture.server_b.finish();
}

/// Whether a stored `next_eligible_at - updated_at` matches a delay planned in
/// `planned`. The service reads the wall clock separately for the two values, so
/// the difference can fall short by the seconds between the reads. The slack
/// stays below the gap between two backoff steps.
fn matches_planned_delay(stored: i64, planned: RangeInclusive<i64>) -> bool {
    (planned.start() - 5..=*planned.end()).contains(&stored)
}

#[test]
fn serve_v2_denied_fallback_quota_wait_wakes_after_restart_and_completes_on_primary() {
    let dir = tempfile::tempdir().expect("tempdir");
    let fixture = prepare(
        dir.path(),
        vec![tool_reply(), citation_reply()],
        vec![],
        true,
        true,
        false,
    );
    let route = fixture.write_route("route-v2-restart.json", &fixture.base);

    // First service process: the injected continuation quota with denied paid
    // fallback parks the task after the confirmed report read.
    let first =
        cli(&fixture.serve_args_with(Some(&route), true, 1, &["--inject-quota-at-request", "2"]));
    assert!(
        first.success,
        "serve failed: stdout={} stderr={}",
        first.stdout, first.stderr
    );
    let lines = first.lines();
    assert_eq!(lines.len(), 2, "one tick and one summary: {lines:?}");
    assert_eq!(lines[0]["kind"], "ran");
    assert_eq!(lines[0]["task_id"], TASK);
    let parked = &lines[0]["runner"];
    assert_eq!(parked["outcome"], "waiting");
    assert_eq!(parked["status"], "waiting_for_quota");
    assert_eq!(parked["reason"], "quota_exhausted");
    assert_eq!(parked["wait_reason"], "quota");
    assert_eq!(parked["tool_dispatched"], true);
    assert_eq!(parked["provider_turns"], 2);
    assert_eq!(parked["journal_state"], "confirmed");
    assert_eq!(parked["injected_quota"], true);
    assert_eq!(parked["injected_quota_request"], 2);
    assert_eq!(lines[1]["waiting"], 1);
    assert_eq!(
        fixture.server_a.count(),
        1,
        "only the tool turn reached route A"
    );
    assert_eq!(fixture.server_b.count(), 0);
    assert_eq!(fixture.event_count(TASK, "effect_confirmed"), 1);
    assert_eq!(fixture.journal_rows().len(), 1);

    // Without a reported reset the default backoff starts at 10 s plus at most
    // 25 % jitter.
    let delay: i64 = rusqlite::Connection::open(&fixture.db)
        .expect("open db")
        .query_row(
            "SELECT next_eligible_at - updated_at FROM tasks WHERE task_id = ?1",
            [TASK],
            |row| row.get(0),
        )
        .expect("planned delay");
    assert!(
        matches_planned_delay(delay, 10..=13),
        "planned delay: {delay}"
    );

    // The service process is gone; the wait becomes due and a fresh service
    // process starts without injection on the same database and denied route.
    fixture.make_quota_wait_due();
    let second = cli(&fixture.serve_args(&route, false));
    assert!(
        second.success,
        "serve failed: stdout={} stderr={}",
        second.stdout, second.stderr
    );
    let lines = second.lines();
    assert_eq!(lines.len(), 2, "one tick and one summary: {lines:?}");
    assert_eq!(lines[0]["kind"], "ran");
    assert_eq!(lines[0]["task_id"], TASK);
    assert_eq!(lines[0]["reason"], "quota_wait_due");
    let resumed = &lines[0]["runner"];
    assert_eq!(resumed["contract_version"], 35);
    assert_eq!(resumed["outcome"], "completed");
    assert_eq!(resumed["status"], "completed");
    assert_eq!(resumed["answer"], ANSWER);
    assert_eq!(resumed["provider_turns"], 1);
    assert_eq!(resumed["tool_dispatched"], false);
    assert_eq!(resumed["journal_state"], "confirmed");
    assert!(resumed.get("injected_quota").is_none());
    assert_eq!(lines[1]["stop_reason"], "tick_limit");
    assert_eq!(lines[1]["completed"], 1);
    assert_eq!(fixture.server_a.count(), 2);
    assert_eq!(fixture.server_b.count(), 0, "no Mistral/route-B access");
    assert_eq!(fixture.journal_rows().len(), 1, "no second report read");
    assert_eq!(fixture.event_count(TASK, "effect_confirmed"), 1);
    let continuation = &fixture.server_a.requests()[1];
    assert_routed(continuation, MODEL_A, SECRET_A, SECRET_B);
    assert!(continuation.body.to_string().contains("rejects_empty_name"));
    let task = fixture
        .orchestrator()
        .database()
        .get_task(PROJECT, TASK)
        .expect("task");
    assert_eq!(task.status.as_str(), "completed");
    fixture.assert_secrets_absent(&[&first, &second]);
    fixture.server_a.finish();
    fixture.server_b.finish();
}

/// The documented denial flow: the continuation quota parks the task, then
/// services whose every continuation is still refused at the adapter boundary
/// (`--inject-quota-at-request 1`, zero provider connections) must back off
/// with a growing durable wait attempt and park it for the owner after
/// `max_attempts`.
#[test]
fn serve_v2_denied_fallback_quota_waits_back_off_and_park_after_max_attempts() {
    let dir = tempfile::tempdir().expect("tempdir");
    let fixture = prepare(
        dir.path(),
        vec![tool_reply(), citation_reply()],
        vec![],
        true,
        true,
        false,
    );
    let mut value = fixture.base.clone();
    value["failover"]["wait"] = json!({
        "base_ms": 10_000,
        "max_ms": 60_000,
        "max_attempts": 3,
        "limit_seconds": 3_600,
    });
    let route = fixture.write_route("route-v2-backoff.json", &value);
    let parked = cli(&fixture.run_args_with(Some(&route), &["--inject-quota-at-request", "2"]));
    assert_eq!(
        parked.json()["status"],
        "waiting_for_quota",
        "{}",
        parked.stderr
    );
    assert_eq!(fixture.server_a.count(), 1);

    let wait = || -> (Option<i64>, String) {
        rusqlite::Connection::open(&fixture.db)
            .expect("open db")
            .query_row(
                "SELECT next_eligible_at - updated_at, resume_policy FROM tasks WHERE task_id = ?1",
                [TASK],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .expect("wait fields")
    };
    let inject = ["--inject-quota-at-request", "1"];
    let (first, policy) = wait();
    assert!(
        matches_planned_delay(first.expect("due"), 10..=13),
        "wait 1: {first:?}"
    );
    assert_eq!(policy, "auto");

    // Waits 2 and 3 double the planned delay.
    for (number, range) in [(2, 20..=25), (3, 40..=50)] {
        fixture.make_quota_wait_due();
        let woke = cli(&fixture.serve_args_with(Some(&route), false, 1, &inject));
        assert!(woke.success, "{} {}", woke.stdout, woke.stderr);
        let lines = woke.lines();
        assert_eq!(lines[0]["reason"], "quota_wait_due");
        assert_eq!(lines[0]["runner"]["status"], "waiting_for_quota");
        assert_eq!(lines[0]["runner"]["reason"], "quota_exhausted");
        let (planned, _) = wait();
        assert!(
            matches_planned_delay(planned.expect("due"), range),
            "wait {number}: {planned:?}"
        );
    }

    // The third automatic retry fails too: no further automatic retry.
    fixture.make_quota_wait_due();
    let exhausted = cli(&fixture.serve_args_with(Some(&route), false, 1, &inject));
    assert!(
        exhausted.success,
        "{} {}",
        exhausted.stdout, exhausted.stderr
    );
    let runner = exhausted.lines()[0]["runner"].clone();
    assert_eq!(runner["outcome"], "waiting");
    assert_eq!(runner["status"], "waiting");
    assert_eq!(runner["reason"], "quota_wait_exhausted");
    assert_eq!(wait(), (None, "manual".to_string()));

    // Without injection a later service makes no request at all.
    let idle = cli(&fixture.serve_args_with(Some(&route), false, 3, &[]));
    assert!(idle.success, "{}", idle.stderr);
    assert_eq!(idle.lines()[3]["idle"], 3);
    assert_eq!(
        fixture.server_a.count(),
        1,
        "only the tool turn reached route A"
    );
    assert_eq!(fixture.server_b.count(), 0);
    assert_eq!(fixture.journal_rows().len(), 1);
    fixture.assert_secrets_absent(&[&parked, &exhausted, &idle]);
    fixture.server_a.finish();
    fixture.server_b.finish();
}

/// The owner demonstration's no-spend setting: a one-hour `failover.wait`
/// holds the denied wait, so the service sends nothing while it is shown.
#[test]
fn serve_v2_denial_with_a_one_hour_wait_sends_no_further_request() {
    let dir = tempfile::tempdir().expect("tempdir");
    let fixture = prepare(
        dir.path(),
        vec![tool_reply(), citation_reply()],
        vec![],
        true,
        true,
        false,
    );
    let mut value = fixture.base.clone();
    value["failover"]["wait"] = json!({
        "base_ms": 3_600_000,
        "max_ms": 3_600_000,
        "max_attempts": 5,
        "limit_seconds": 3_600,
    });
    let route = fixture.write_route("route-v2-hold.json", &value);
    let served =
        cli(&fixture.serve_args_with(Some(&route), true, 4, &["--inject-quota-at-request", "2"]));
    assert!(served.success, "{} {}", served.stdout, served.stderr);
    let lines = served.lines();
    assert_eq!(lines[0]["runner"]["status"], "waiting_for_quota");
    assert_eq!(lines[4]["idle"], 3);
    let task = fixture
        .orchestrator()
        .database()
        .get_task(PROJECT, TASK)
        .expect("task");
    let held = task.next_eligible_at.expect("due") - task.updated_at;
    assert!(matches_planned_delay(held, 3_600..=3_600), "held: {held}");
    assert_eq!(fixture.server_a.count(), 1);
    assert_eq!(fixture.server_b.count(), 0);
    fixture.server_a.finish();
    fixture.server_b.finish();
}

/// A refused quota wake keeps the service polling instead of stopping it.
#[test]
fn serve_v2_refused_quota_wake_keeps_the_service_polling() {
    let dir = tempfile::tempdir().expect("tempdir");
    let fixture = prepare(
        dir.path(),
        vec![tool_reply(), quota_reply(), citation_reply()],
        vec![],
        true,
        true,
        false,
    );
    fixture.record_account_quota(ACCOUNT_A, 100);
    let route = fixture.write_route("route-v2-polling.json", &fixture.base);
    let parked = cli(&fixture.run_args(&route));
    assert_eq!(
        parked.json()["status"],
        "waiting_for_quota",
        "{}",
        parked.stderr
    );
    fixture.make_quota_wait_due();
    let task = || {
        fixture
            .orchestrator()
            .database()
            .get_task(PROJECT, TASK)
            .expect("task")
    };
    let waiting = task();

    let refused = cli(&fixture.serve_args_with(Some(&route), false, 3, &[]));
    assert!(refused.success, "{} {}", refused.stdout, refused.stderr);
    let lines = refused.lines();
    assert_eq!(lines.len(), 4, "three ticks and one summary: {lines:?}");
    assert_eq!(lines[0]["kind"], "skipped");
    assert_eq!(lines[0]["reason"], "quota_still_exhausted");
    // The refused task is left alone for a few seconds: no retry per poll.
    assert_eq!(lines[1]["kind"], "idle");
    assert_eq!(lines[2]["kind"], "idle");
    assert_eq!(lines[3]["stop_reason"], "tick_limit");
    assert_eq!(lines[3]["skipped"], 1);
    assert_eq!(lines[3]["idle"], 2);
    assert_eq!(task(), waiting);
    assert_eq!(fixture.server_a.count(), 2);
    assert_eq!(fixture.server_b.count(), 0);
    fixture.server_a.finish();
    fixture.server_b.finish();
}

#[test]
fn serve_v2_quota_wake_refuses_when_primary_quota_still_exhausted_and_fallback_denied() {
    let dir = tempfile::tempdir().expect("tempdir");
    let fixture = prepare(
        dir.path(),
        vec![tool_reply(), quota_reply(), citation_reply()],
        vec![],
        true,
        false,
        false,
    );
    fixture.record_account_quota(ACCOUNT_A, 100);
    fixture.record_account_quota(ACCOUNT_B, 100);
    let route = fixture.write_route("route-v2.json", &fixture.base);
    let parked = cli(&fixture.run_args(&route));
    assert_eq!(parked.json()["status"], "waiting_for_quota");
    fixture.make_quota_wait_due();
    let waiting = fixture
        .orchestrator()
        .database()
        .get_task(PROJECT, TASK)
        .expect("task");

    let both_exhausted = cli(&fixture.serve_args(&route, false));
    assert!(both_exhausted.success, "{}", both_exhausted.stderr);
    assert_eq!(both_exhausted.lines()[0]["reason"], "quota_still_exhausted");
    assert_eq!(
        fixture
            .orchestrator()
            .database()
            .get_task(PROJECT, TASK)
            .expect("task"),
        waiting
    );
    assert_eq!(fixture.server_a.count(), 2);
    assert_eq!(fixture.server_b.count(), 0);

    // Only the primary route recovers: the fallback stays quarantined by its
    // durable quota snapshot and the denied paid fallback never blocks retry.
    fixture.record_account_quota(ACCOUNT_A, 0);
    let woke = cli(&fixture.serve_args(&route, false));
    assert!(woke.success, "{}", woke.stderr);
    let lines = woke.lines();
    assert_eq!(lines[0]["reason"], "quota_wait_due");
    assert_eq!(lines[0]["runner"]["answer"], ANSWER);
    assert_eq!(lines[0]["runner"]["provider_turns"], 1);
    assert_eq!(lines[0]["runner"]["tool_dispatched"], false);
    assert_eq!(fixture.server_a.count(), 3);
    assert_eq!(fixture.server_b.count(), 0);
    assert_routed(&fixture.server_a.requests()[2], MODEL_A, SECRET_A, SECRET_B);
    assert_eq!(fixture.journal_rows().len(), 1);
    fixture.assert_secrets_absent(&[&parked, &both_exhausted, &woke]);
    fixture.server_a.finish();
    fixture.server_b.finish();
}

#[test]
fn run_v2_injected_continuation_quota_fails_over_without_contacting_provider_a() {
    let dir = tempfile::tempdir().expect("tempdir");
    let fixture = prepare(
        dir.path(),
        vec![tool_reply()],
        vec![citation_reply()],
        true,
        false,
        false,
    );
    let route = fixture.write_route("route-v2-injected.json", &fixture.base);
    let out = cli(&fixture.run_args_with(Some(&route), &["--inject-quota-at-request", "2"]));
    assert!(
        out.success,
        "run failed: stdout={} stderr={}",
        out.stdout, out.stderr
    );
    let value = out.json();
    assert_eq!(value["contract_version"], 35);
    assert_eq!(value["outcome"], "completed");
    assert_eq!(value["status"], "completed");
    assert_eq!(value["answer"], ANSWER);
    assert_eq!(value["provider_turns"], 3);
    assert_eq!(value["checkpoints"], 3);
    assert_eq!(value["tool_dispatched"], true);
    assert_eq!(value["journal_state"], "confirmed");
    assert_eq!(value["injected_quota"], true);
    assert_eq!(value["injected_quota_request"], 2);
    assert!(
        out.stdout.trim().ends_with(
            "\"tool_dispatched\":true,\"injected_quota\":true,\"injected_quota_request\":2}"
        ),
        "additive keys follow tool_dispatched: {}",
        out.stdout
    );
    assert_eq!(
        out.stderr.trim(),
        "note: injected quota 429 on provider request 2 of this invocation (fault injection; the injected request made no provider connection)"
    );

    // The injected continuation never reached route A: only the tool turn did.
    assert_eq!(fixture.server_a.count(), 1);
    assert_eq!(fixture.server_b.count(), 1);
    assert_routed(&fixture.server_a.requests()[0], MODEL_A, SECRET_A, SECRET_B);
    assert_routed(&fixture.server_b.requests()[0], MODEL_B, SECRET_B, SECRET_A);
    assert!(
        fixture.server_b.requests()[0]
            .body
            .to_string()
            .contains("rejects_empty_name")
    );
    assert_eq!(
        fixture.journal_rows(),
        vec![(
            format!("{PROJECT}:{TASK}:attempt1:read_test_report"),
            "confirmed".to_string()
        )]
    );
    assert_eq!(fixture.event_count(TASK, "effect_confirmed"), 1);
    let orch = fixture.orchestrator();
    let decisions = orch
        .list_failover_decisions(PROJECT, TASK)
        .expect("decisions");
    assert_eq!(decisions.len(), 1);
    assert_eq!(decisions[0].selected_model.as_deref(), Some(MODEL_B));
    assert!(!decisions[0].paid_fallback_billed);
    drop(orch);
    fixture.assert_secrets_absent(&[&out]);
    fixture.server_a.finish();
    fixture.server_b.finish();
}

#[test]
fn run_v2_injected_quota_denied_fallback_waits_without_provider_b_or_cost() {
    let dir = tempfile::tempdir().expect("tempdir");
    let fixture = prepare(
        dir.path(),
        vec![tool_reply()],
        vec![citation_reply()],
        true,
        true,
        false,
    );
    let route = fixture.write_route("route-v2-injected-denied.json", &fixture.base);
    let out = cli(&fixture.run_args_with(Some(&route), &["--inject-quota-at-request", "2"]));
    assert!(
        out.success,
        "run failed: stdout={} stderr={}",
        out.stdout, out.stderr
    );
    let value = out.json();
    assert_eq!(value["contract_version"], 35);
    assert_eq!(value["outcome"], "waiting");
    assert_eq!(value["status"], "waiting_for_quota");
    assert_eq!(value["reason"], "quota_exhausted");
    assert_eq!(value["wait_reason"], "quota");
    assert_eq!(value["journal_state"], "confirmed");
    assert_eq!(value["provider_turns"], 2);
    assert_eq!(value["injected_quota"], true);
    assert_eq!(value["injected_quota_request"], 2);
    assert_eq!(fixture.server_a.count(), 1);
    assert_eq!(fixture.server_b.count(), 0);
    assert_eq!(fixture.journal_rows().len(), 1);
    assert_eq!(fixture.event_count(TASK, "effect_confirmed"), 1);
    assert_eq!(fixture.event_count(TASK, "cost_evidence_recorded"), 0);
    let orch = fixture.orchestrator();
    let decisions = orch
        .list_failover_decisions(PROJECT, TASK)
        .expect("decisions");
    assert_eq!(decisions.len(), 1);
    assert!(decisions[0].selected_provider.is_none());
    assert!(!decisions[0].paid_fallback_authorized);
    assert!(!decisions[0].paid_fallback_billed);
    assert!(decisions[0].exclusions.iter().any(|exclusion| {
        exclusion.reason == "paid_fallback_not_authorized" && exclusion.model == MODEL_B
    }));
    assert!(
        orch.list_handovers(PROJECT, TASK)
            .expect("handovers")
            .is_empty()
    );
    drop(orch);
    fixture.assert_secrets_absent(&[&out]);
    fixture.server_a.finish();
    fixture.server_b.finish();
}

#[test]
fn run_v1_route_injected_quota_waits_without_failover_or_spend() {
    let dir = tempfile::tempdir().expect("tempdir");
    let fixture = prepare(
        dir.path(),
        vec![tool_reply()],
        vec![citation_reply()],
        true,
        false,
        true,
    );
    let mut v1 = fixture.base.clone();
    v1["version"] = json!(1);
    v1.as_object_mut().expect("object").remove("failover");
    let route = fixture.write_route("route-v1-injected.json", &positional_route(&v1));
    let out = cli(&fixture.run_args_with(Some(&route), &["--inject-quota-at-request", "2"]));
    assert!(out.success, "run failed: stderr={}", out.stderr);
    let value = out.json();
    assert_eq!(value["contract_version"], 35);
    assert_eq!(value["outcome"], "waiting");
    assert_eq!(value["status"], "waiting");
    assert_eq!(value["reason"], "quota_exhausted");
    assert_eq!(value["wait_reason"], "quota");
    assert_eq!(value["injected_quota"], true);
    assert_eq!(value["injected_quota_request"], 2);
    assert_eq!(fixture.server_a.count(), 1);
    assert_eq!(fixture.server_b.count(), 0);
    assert_eq!(fixture.event_count(TASK, "cost_evidence_recorded"), 0);
    let orch = fixture.orchestrator();
    assert!(
        orch.list_failover_decisions(PROJECT, TASK)
            .expect("decisions")
            .is_empty()
    );
    drop(orch);
    fixture.assert_secrets_absent(&[&out]);
    fixture.server_a.finish();
    fixture.server_b.finish();
}

#[test]
fn run_v2_injected_quota_beyond_requests_never_triggers_and_is_unlabelled() {
    let dir = tempfile::tempdir().expect("tempdir");
    let fixture = prepare(
        dir.path(),
        vec![tool_reply(), citation_reply()],
        vec![],
        true,
        false,
        false,
    );
    let route = fixture.write_route("route-v2-beyond.json", &fixture.base);
    let out = cli(&fixture.run_args_with(Some(&route), &["--inject-quota-at-request", "3"]));
    assert!(out.success, "run failed: stderr={}", out.stderr);
    let value = out.json();
    assert_eq!(value["contract_version"], 35);
    assert_eq!(value["outcome"], "completed");
    assert_eq!(value["answer"], ANSWER);
    assert_eq!(value["provider_turns"], 2);
    assert!(value.get("injected_quota").is_none());
    assert!(value.get("injected_quota_request").is_none());
    assert!(out.stderr.trim().is_empty());
    assert_eq!(fixture.server_a.count(), 2);
    assert_eq!(fixture.server_b.count(), 0);
    fixture.server_a.finish();
    fixture.server_b.finish();
}

#[test]
fn run_v2_injected_quota_runner_error_still_prints_note_once() {
    let dir = tempfile::tempdir().expect("tempdir");
    let fixture = prepare(
        dir.path(),
        vec![tool_reply()],
        vec![citation_reply()],
        true,
        false,
        false,
    );
    let route = fixture.write_route("route-v2-injected-runner-error.json", &fixture.base);
    fixture.seed_conflicting_pins(MODEL_A, MODEL_B);
    let out = cli(&fixture.run_args_with(Some(&route), &["--inject-quota-at-request", "2"]));
    assert!(
        !out.success,
        "expected a runner error: stdout={} stderr={}",
        out.stdout, out.stderr
    );
    assert_eq!(out.code, Some(1));
    assert!(
        out.stdout.trim().is_empty(),
        "no outcome JSON: {}",
        out.stdout
    );
    assert_eq!(
        out.stderr.trim(),
        "note: injected quota 429 on provider request 2 of this invocation (fault injection; the injected request made no provider connection)\nerror: invalid runner input: pin_conflict"
    );
    // The note appears exactly once and only the tool turn reached route A.
    assert_eq!(
        out.stderr
            .matches("note: injected quota 429 on provider request 2 of this invocation")
            .count(),
        1
    );
    assert_eq!(fixture.server_a.count(), 1);
    assert_eq!(fixture.server_b.count(), 0);
    fixture.assert_secrets_absent(&[&out]);
    fixture.server_a.finish();
    fixture.server_b.finish();
}

#[test]
fn run_v2_injects_failover_handover_turn_at_third_request() {
    let dir = tempfile::tempdir().expect("tempdir");
    let fixture = prepare(
        dir.path(),
        vec![tool_reply(), quota_reply()],
        vec![citation_reply()],
        true,
        false,
        false,
    );
    let route = fixture.write_route("route-v2-handover-count.json", &fixture.base);
    let out = cli(&fixture.run_args_with(Some(&route), &["--inject-quota-at-request", "3"]));
    assert!(out.success, "run failed: stderr={}", out.stderr);
    let value = out.json();
    assert_eq!(value["contract_version"], 35);
    assert_eq!(value["outcome"], "waiting");
    assert_eq!(value["status"], "waiting");
    assert_eq!(value["reason"], "quota_exhausted");
    assert_eq!(value["journal_state"], "confirmed");
    assert_eq!(value["provider_turns"], 3);
    assert_eq!(value["injected_quota"], true);
    assert_eq!(value["injected_quota_request"], 3);
    assert_eq!(
        out.stderr.trim(),
        "note: injected quota 429 on provider request 3 of this invocation (fault injection; the injected request made no provider connection)"
    );
    // Route A saw only the real tool turn and quota error; the injected third
    // request was the failover handover continuation and never reached route B.
    assert_eq!(fixture.server_a.count(), 2);
    assert_eq!(fixture.server_b.count(), 0);
    let orch = fixture.orchestrator();
    assert_eq!(
        orch.list_handovers(PROJECT, TASK).expect("handovers").len(),
        1
    );
    let decisions = orch
        .list_failover_decisions(PROJECT, TASK)
        .expect("decisions");
    assert_eq!(decisions.len(), 1);
    assert_eq!(decisions[0].selected_model.as_deref(), Some(MODEL_B));
    drop(orch);
    fixture.assert_secrets_absent(&[&out]);
    fixture.server_a.finish();
    fixture.server_b.finish();
}

#[test]
fn serve_v2_injected_quota_fails_over_in_one_tick() {
    let dir = tempfile::tempdir().expect("tempdir");
    let fixture = prepare(
        dir.path(),
        vec![tool_reply()],
        vec![citation_reply()],
        true,
        false,
        false,
    );
    let route = fixture.write_route("route-v2-serve-injected.json", &fixture.base);
    let out =
        cli(&fixture.serve_args_with(Some(&route), true, 1, &["--inject-quota-at-request", "2"]));
    assert!(
        out.success,
        "serve failed: stdout={} stderr={}",
        out.stdout, out.stderr
    );
    let lines = out.lines();
    assert_eq!(lines.len(), 2, "one tick and one summary: {lines:?}");
    let tick = &lines[0];
    assert_eq!(tick["contract_version"], 35);
    assert_eq!(tick["kind"], "ran");
    assert_eq!(tick["runner"]["contract_version"], 35);
    assert_eq!(tick["runner"]["outcome"], "completed");
    assert_eq!(tick["runner"]["answer"], ANSWER);
    assert_eq!(tick["runner"]["injected_quota"], true);
    assert_eq!(tick["runner"]["injected_quota_request"], 2);
    assert_eq!(lines[1]["completed"], 1);
    assert_eq!(
        out.stderr.trim(),
        "note: injected quota 429 on provider request 2 of this invocation (fault injection; the injected request made no provider connection)"
    );
    assert_eq!(fixture.server_a.count(), 1);
    assert_eq!(fixture.server_b.count(), 1);
    assert_eq!(fixture.journal_rows().len(), 1);
    fixture.assert_secrets_absent(&[&out]);
    fixture.server_a.finish();
    fixture.server_b.finish();
}

#[test]
fn serve_v2_injected_quota_counts_requests_per_tick_runner_invocation() {
    let dir = tempfile::tempdir().expect("tempdir");
    let fixture = prepare(
        dir.path(),
        vec![tool_reply(), tool_reply()],
        vec![citation_reply(), citation_reply()],
        true,
        false,
        false,
    );
    let route = fixture.write_route("route-v2-serve-reset.json", &fixture.base);
    fixture.seed_goal_task("task-1");
    fixture.seed_goal_task("task-2");
    let store = GrantStore::open(&fixture.grant_store_file).expect("grant store");
    for (id, credential_ref, port) in [
        ("grant-a-task-2", CREDENTIAL_A, fixture.server_a.port),
        ("grant-b-task-2", CREDENTIAL_B, fixture.server_b.port),
    ] {
        let mut entry = grant(id, credential_ref, port);
        entry.task_id = Some("task-2".to_string());
        store.insert(&entry).expect("insert task-2 grant");
    }
    let out =
        cli(&fixture.serve_args_with(Some(&route), false, 2, &["--inject-quota-at-request", "2"]));
    assert!(
        out.success,
        "serve failed: stdout={} stderr={}",
        out.stdout, out.stderr
    );
    let lines = out.lines();
    assert_eq!(lines.len(), 3, "two ticks and one summary: {lines:?}");
    for (tick, task) in lines[..2].iter().zip(["task-1", "task-2"]) {
        assert_eq!(tick["kind"], "ran");
        assert_eq!(tick["task_id"], task);
        assert_eq!(
            tick["runner"]["outcome"], "completed",
            "lines={lines:?} stderr={}",
            out.stderr
        );
        assert_eq!(tick["runner"]["answer"], ANSWER);
        assert_eq!(tick["runner"]["injected_quota"], true);
        assert_eq!(tick["runner"]["injected_quota_request"], 2);
    }
    assert_eq!(lines[2]["stop_reason"], "tick_limit");
    assert_eq!(lines[2]["completed"], 2);
    // Each tick restarted at request 1: route A saw one tool turn per task and
    // route B one citation turn per task; both continuations were injected.
    assert_eq!(fixture.server_a.count(), 2);
    assert_eq!(fixture.server_b.count(), 2);
    assert_eq!(fixture.journal_rows().len(), 2);
    assert_eq!(
        out.stderr
            .lines()
            .filter(|line| line.contains("injected quota 429 on provider request 2"))
            .count(),
        2
    );
    fixture.assert_secrets_absent(&[&out]);
    fixture.server_a.finish();
    fixture.server_b.finish();
}

fn without_route_flag(mut args: Vec<String>) -> Vec<String> {
    let position = args
        .iter()
        .position(|value| value == "--provider-route")
        .expect("provider route flag");
    args.drain(position..position + 2);
    args
}

#[test]
fn run_and_serve_refuse_invalid_quota_injection_before_store_open() {
    let dir = tempfile::tempdir().expect("tempdir");
    let fixture = prepare(dir.path(), vec![], vec![], true, false, false);
    let route = fixture.write_route("route-v2-refusal.json", &fixture.base);
    let mut bare_run = without_route_flag(fixture.run_args(&route));
    bare_run.extend(["--inject-quota-at-request".into(), "2".into()]);
    let mut bare_serve = without_route_flag(fixture.serve_args(&route, true));
    bare_serve.extend(["--inject-quota-at-request".into(), "2".into()]);
    let cases: Vec<(Vec<String>, &str)> = vec![
        (
            fixture.run_args_with(None, &["--inject-quota-at-request", "2"]),
            "error: invalid run input: inject_quota_at_request",
        ),
        (
            fixture.serve_args_with(None, true, 1, &["--inject-quota-at-request", "2"]),
            "error: invalid service input: inject_quota_at_request",
        ),
        (
            fixture.run_args_with(Some(&route), &["--inject-quota-at-request", "0"]),
            "error: invalid run input: inject_quota_at_request",
        ),
        (
            fixture.run_args_with(Some(&route), &["--inject-quota-at-request", "65"]),
            "error: invalid run input: inject_quota_at_request",
        ),
        (
            fixture.serve_args_with(Some(&route), true, 1, &["--inject-quota-at-request", "0"]),
            "error: invalid service input: inject_quota_at_request",
        ),
        (
            fixture.serve_args_with(Some(&route), true, 1, &["--inject-quota-at-request", "65"]),
            "error: invalid service input: inject_quota_at_request",
        ),
        (bare_run, "error: invalid run input: provider_route"),
        (bare_serve, "error: invalid service input: provider_route"),
        (
            fixture.run_args_with(
                Some(&route),
                &[
                    "--base-url",
                    "http://127.0.0.1:1",
                    "--inject-quota-at-request",
                    "2",
                ],
            ),
            "error: invalid run input: provider_route",
        ),
    ];
    for (args, expected) in cases {
        let out = cli(&args);
        assert!(!out.success, "expected refusal: {args:?}");
        assert!(out.stdout.is_empty(), "no stdout: {args:?}");
        assert_eq!(out.stderr.trim(), expected, "args: {args:?}");
        assert!(!fixture.db.exists(), "database not created: {args:?}");
    }
    let malformed =
        cli(&fixture.run_args_with(Some(&route), &["--inject-quota-at-request", "not-a-number"]));
    assert!(!malformed.success);
    assert_eq!(malformed.code, Some(2));
    assert!(malformed.stderr.contains("invalid value"));
    assert!(!fixture.db.exists());
    assert!(fixture.server_a.finish().is_empty());
    assert!(fixture.server_b.finish().is_empty());
}

fn positional_route(value: &Value) -> Value {
    let mut fields: Vec<Value> = [
        "version",
        "provider",
        "base_url",
        "model",
        "model_version",
        "account_id",
        "credential_ref",
        "vault_file",
        "vault_passphrase_file",
        "grant_store_file",
        "broker_audit_db",
        "capability_db",
        "ca_certificate_file",
    ]
    .map(|field| value[field].clone())
    .into();
    if let Some(failover) = value.get("failover") {
        fields.push(failover.clone());
    }
    Value::Array(fields)
}

#[test]
fn run_and_serve_preserve_v1_primary_validation_labels() {
    let dir = tempfile::tempdir().expect("tempdir");
    let fixture = prepare(dir.path(), vec![], vec![], true, false, false);
    for (field, invalid, label) in [
        ("base_url", "http://localhost:8443/v1", "base_url"),
        ("model", "", "model_id"),
        ("model_version", "", "model_version"),
        ("account_id", "bad account", "provider_auth"),
        ("credential_ref", "bad/ref", "provider_auth"),
    ] {
        let mut v1 = fixture.base.clone();
        v1["version"] = json!(1);
        v1[field] = json!(invalid);
        v1.as_object_mut().expect("object").remove("failover");
        for value in [positional_route(&v1), v1] {
            let route = fixture.write_route("invalid-v1.json", &value);
            for (command, args) in [
                ("run", fixture.run_args(&route)),
                ("service", fixture.serve_args(&route, true)),
            ] {
                let out = cli(&args);
                assert!(!out.success);
                assert!(out.stdout.is_empty());
                assert_eq!(
                    out.stderr.trim(),
                    format!("error: invalid {command} input: {label}")
                );
                assert!(!fixture.db.exists());
                assert!(!fixture.broker_audit_db.exists());
            }
        }
    }
    assert!(fixture.server_a.finish().is_empty());
    assert!(fixture.server_b.finish().is_empty());
}

#[test]
fn run_and_serve_refuse_invalid_v2_route_files_before_store_open() {
    let dir = tempfile::tempdir().expect("tempdir");
    let fixture = prepare(dir.path(), vec![], vec![], true, false, false);
    let base = fixture.base.clone();
    let route_b = base["failover"]["routes"][0].clone();
    let mut cases: Vec<(&str, Value)> = Vec::new();
    let with = |edit: &dyn Fn(&mut Value)| -> Value {
        let mut value = base.clone();
        edit(&mut value);
        value
    };
    cases.push(("positional-v2-root", positional_route(&base)));
    cases.push((
        "positional-failover",
        with(&|value| {
            value["failover"] = json!([[route_b.clone()], false, null]);
        }),
    ));
    cases.push((
        "positional-fallback",
        with(&|value| {
            value["failover"]["routes"][0] = json!([
                route_b["base_url"],
                MODEL_B,
                MODEL_VERSION,
                ACCOUNT_B,
                CREDENTIAL_B,
                false
            ]);
        }),
    ));
    cases.push((
        "positional-wait",
        with(&|value| {
            value["failover"]["wait"] = json!([1000, 2000, 2, 60]);
        }),
    ));
    cases.push((
        "fallback-breaker-key-too-long",
        with(&|value| {
            let mut second = route_b.clone();
            second["account_id"] = json!("a".repeat(64));
            second["model"] = json!("m".repeat(64));
            value["failover"]["routes"] = json!([route_b.clone(), second]);
        }),
    ));
    cases.push((
        "invalid-primary-url",
        with(&|value| {
            value["base_url"] = json!("http://localhost:8443/v1");
        }),
    ));
    cases.push((
        "invalid-primary-auth",
        with(&|value| value["credential_ref"] = json!("bad/ref")),
    ));
    cases.push((
        "invalid-primary-version",
        with(&|value| value["model_version"] = json!("")),
    ));
    cases.push((
        "v1-positional-with-null-failover",
        positional_route(&with(&|value| {
            value["version"] = json!(1);
            value["failover"] = Value::Null;
        })),
    ));
    cases.push((
        "v1-with-failover",
        with(&|value| value["version"] = json!(1)),
    ));
    cases.push((
        "v1-with-null-failover",
        with(&|value| {
            value["version"] = json!(1);
            value["failover"] = Value::Null;
        }),
    ));
    cases.push((
        "v2-without-failover",
        with(&|value| {
            value.as_object_mut().unwrap().remove("failover");
        }),
    ));
    cases.push((
        "v2-null-failover",
        with(&|value| value["failover"] = Value::Null),
    ));
    cases.push((
        "unknown-top-level",
        with(&|value| value["extra"] = json!(true)),
    ));
    cases.push((
        "unknown-failover-key",
        with(&|value| value["failover"]["extra"] = json!(true)),
    ));
    cases.push((
        "unknown-route-key",
        with(&|value| value["failover"]["routes"][0]["cost_micros"] = json!(5)),
    ));
    cases.push((
        "unknown-wait-key",
        with(&|value| {
            value["failover"]["wait"] = json!({
                "base_ms": 1000, "max_ms": 2000, "max_attempts": 2, "limit_seconds": 60,
                "jitter": 1
            })
        }),
    ));
    cases.push((
        "empty-routes",
        with(&|value| value["failover"]["routes"] = json!([])),
    ));
    cases.push((
        "five-routes",
        with(&|value| {
            let routes: Vec<Value> = (0..5)
                .map(|index| {
                    let mut route = route_b.clone();
                    route["model"] = json!(format!("fixture-model-{index}"));
                    route
                })
                .collect();
            value["failover"]["routes"] = json!(routes);
        }),
    ));
    for (label, url) in [
        ("http-route", "http://localhost:8443/v1"),
        ("userinfo-route", "https://user@localhost:8443/v1"),
        ("query-route", "https://localhost:8443/v1?x=1"),
        ("zero-port-route", "https://localhost:0/v1"),
    ] {
        cases.push((
            label,
            with(&|value| value["failover"]["routes"][0]["base_url"] = json!(url)),
        ));
    }
    cases.push((
        "bad-account",
        with(&|value| value["failover"]["routes"][0]["account_id"] = json!("bad account")),
    ));
    cases.push((
        "bad-credential",
        with(&|value| value["failover"]["routes"][0]["credential_ref"] = json!("bad/ref")),
    ));
    cases.push((
        "route-equals-primary",
        with(&|value| {
            value["failover"]["routes"][0]["account_id"] = json!(ACCOUNT_A);
            value["failover"]["routes"][0]["model"] = json!(MODEL_A);
        }),
    ));
    cases.push((
        "duplicate-route-model",
        with(&|value| {
            let mut second = route_b.clone();
            second["account_id"] = json!("acct-other");
            value["failover"]["routes"] = json!([route_b.clone(), second]);
        }),
    ));
    cases.push((
        "missing-paid-flag",
        with(&|value| {
            value["failover"]
                .as_object_mut()
                .unwrap()
                .remove("paid_fallback_authorized");
        }),
    ));
    cases.push((
        "missing-fallback-billed",
        with(&|value| {
            value["failover"]["routes"][0]
                .as_object_mut()
                .unwrap()
                .remove("fallback_billed");
        }),
    ));
    cases.push((
        "null-wait",
        with(&|value| value["failover"]["wait"] = Value::Null),
    ));
    cases.push((
        "partial-wait",
        with(&|value| value["failover"]["wait"] = json!({"base_ms": 1000})),
    ));
    for (label, wait) in [
        (
            "zero-base",
            json!({"base_ms": 0, "max_ms": 1000, "max_attempts": 1, "limit_seconds": 60}),
        ),
        (
            "max-below-base",
            json!({"base_ms": 2000, "max_ms": 1000, "max_attempts": 1, "limit_seconds": 60}),
        ),
        (
            "over-max",
            json!({"base_ms": 1000, "max_ms": 86_400_001u64, "max_attempts": 1, "limit_seconds": 60}),
        ),
        (
            "zero-attempts",
            json!({"base_ms": 1000, "max_ms": 1000, "max_attempts": 0, "limit_seconds": 60}),
        ),
        (
            "too-many-attempts",
            json!({"base_ms": 1000, "max_ms": 1000, "max_attempts": 101, "limit_seconds": 60}),
        ),
        (
            "zero-limit",
            json!({"base_ms": 1000, "max_ms": 1000, "max_attempts": 1, "limit_seconds": 0}),
        ),
        (
            "over-limit",
            json!({"base_ms": 1000, "max_ms": 1000, "max_attempts": 1, "limit_seconds": 86_401}),
        ),
    ] {
        cases.push((
            label,
            with(&|value| value["failover"]["wait"] = wait.clone()),
        ));
    }
    cases.push((
        "primary-model-not-route-token",
        with(&|value| value["model"] = json!("vendor/model")),
    ));

    let check = |out: &RunOutput, label: &str, command: &str| {
        assert!(
            !out.success,
            "{label}: expected refusal, stdout={}",
            out.stdout
        );
        assert!(
            out.stderr
                .contains(&format!("invalid {command} input: provider_route")),
            "{label}: stderr {:?}",
            out.stderr
        );
        assert!(
            out.stdout.trim().is_empty(),
            "{label}: no tick or outcome line"
        );
        assert!(
            !fixture.db.exists(),
            "{label}: database must not be created"
        );
        assert!(
            !fixture.broker_audit_db.exists(),
            "{label}: broker audit must not be opened"
        );
    };
    for (label, value) in &cases {
        let path = fixture.write_route(&format!("invalid-{label}.json"), value);
        check(&cli(&fixture.run_args(&path)), label, "run");
        check(&cli(&fixture.serve_args(&path, true)), label, "service");
    }
    // The valid baseline is accepted by the same preflight (sanity check that
    // the refusals come from the edited keys): a wrong passphrase fails later
    // at vault unlock, still before the orchestrator database opens.
    let valid = fixture.write_route("valid.json", &base);
    let mut wrong = base.clone();
    let wrong_pass = fixture.dir.join("wrong.passphrase");
    fs::write(&wrong_pass, "wrong-passphrase-value\n").expect("wrong passphrase");
    wrong["vault_passphrase_file"] = json!(wrong_pass);
    let wrong_route = fixture.write_route("wrong-pass.json", &wrong);
    let out = cli(&fixture.run_args(&wrong_route));
    assert!(!out.success);
    assert!(out.stderr.contains("vault unlock failed"), "{}", out.stderr);
    assert!(!fixture.db.exists());
    drop(valid);
    assert_eq!(fixture.server_a.count(), 0);
    assert_eq!(fixture.server_b.count(), 0);
    let grants = GrantStore::open(&fixture.grant_store_file)
        .expect("grant store")
        .list()
        .expect("grants");
    assert!(grants.iter().all(|grant| !grant.consumed));
    fixture.server_a.finish();
    fixture.server_b.finish();
}
