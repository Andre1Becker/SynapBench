//! Fixture-backed runner tests for the WP02 broker provider credential and
//! the WP03 capability-registry consent gate (runner contract version 7).

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use impkeeper_core::clock::{Clock, FixedClock};
use impkeeper_core::event::{EventType, NewEvent};
use impkeeper_core::ids::DeterministicRandom;
use impkeeper_core::redaction::{PayloadRedactor, RedactionError, Redactor};
use impkeeper_core::task::{ResumePolicy, TaskStatus};
use impkeeper_orchestrator::runner::{
    RUNNER_CONTRACT_VERSION, RunnerProviderAuth, RunnerRequest, RunnerRoute, run_next_task,
    validate_request,
};
use impkeeper_orchestrator::service::{
    ServeRequest, ServeSeed, ServeTick, serve_loop, validate_serve_request,
};
use impkeeper_orchestrator::{CheckpointDraft, Orchestrator, TaskRevalidation};
use impkeeper_providers::capability::{
    CapabilityRegistry, ConsentDecision, ModelCapabilities, ModelDescriptor, ProjectConstraints,
    ProviderRuntimeGate,
};
use impkeeper_providers::contract::{Modality, ProviderKind};
use impkeeper_providers::fixture_server::{FixtureResponse, FixtureServer};
use impkeeper_runtime::{MAX_REPORT_BYTES, ToolContext, ToolJob};
use impkeeper_security::approvals::ApprovalStore;
use impkeeper_security::audit::AuditLog;
use impkeeper_security::broker::{Broker, CredentialState, Grant, TargetRule};
use impkeeper_security::vault::{KdfParams, UnlockMode, Vault};
use impkeeper_storage::{JournalState, ReplayOutcome, StorageError, Transition};
use serde_json::{Value, json};

const PROJECT: &str = "project-a";
const TASK: &str = "task-1";
const REPORT_NAME: &str = "report.json";
const GOAL: &str =
    "Read the current project's report and return a JSON citation (test, file, line).";
const ANSWER: &str = "`rejects_empty_name` failed at `src/validation.rs:27`.";
const ACCOUNT: &str = "acct-runner";
const CREDENTIAL_REF: &str = "runner-key";
const MODEL: &str = "fixture-model";
const MODEL_VERSION: &str = "1";
/// Synthetic vault credential value injected into the provider request.
const SECRET: &str = "wp05-runner-broker-secret-77a1";
const NOW: i64 = 1_000;
const REPORT: &[u8] = include_bytes!("../../../fixtures/wp04/test-report.json");
const TOOL_TURN: &[u8] = include_bytes!("../../../fixtures/wp04/tool-turn.sse");
const CITATION_TURN: &[u8] = include_bytes!("../../../fixtures/wp04/citation-turn.sse");
/// Project-B fixture canaries: the in-repository `fixtures/mvp/project-b` report
/// and source must never reach a project-A production HTTPS flow.
const PROJECT_B_REPORT: &str =
    include_str!("../../../fixtures/mvp/project-b/reports/test-report.json");
const PROJECT_B_SOURCE: &str = include_str!("../../../fixtures/mvp/project-b/src/lib.rs");
const PROJECT_B_REPORT_CANARY: &str = "MVP_PROJECT_B_REPORT_CANARY_4417";
const PROJECT_B_SOURCE_CANARY: &str = "MVP_PROJECT_B_SOURCE_CANARY_4417";
const SEEDED_PROJECT_B_CANARY: &str = "SEEDED_PROJECT_B_CANARY_73f9";

struct SharedClock(Arc<FixedClock>);

impl Clock for SharedClock {
    fn now_unix_seconds(&self) -> i64 {
        self.0.now_unix_seconds()
    }
}

fn fixed_clock() -> (Arc<FixedClock>, Arc<dyn Clock>) {
    let fixed = Arc::new(FixedClock::new(NOW));
    let clock: Arc<dyn Clock> = Arc::new(SharedClock(Arc::clone(&fixed)));
    (fixed, clock)
}

fn open_orchestrator(db_path: &Path, clock: &dyn Clock) -> Orchestrator {
    let mut random = DeterministicRandom::new(7);
    Orchestrator::open(db_path, clock, &mut random).expect("open orchestrator")
}

fn project_root(dir: &Path) -> PathBuf {
    let root = dir.join(PROJECT);
    fs::create_dir_all(&root).expect("project root");
    fs::write(root.join(REPORT_NAME), REPORT).expect("report file");
    root
}

fn file_job(root: &Path) -> ToolJob {
    let path = root.join(REPORT_NAME);
    ToolJob::InProcess(Box::new(move |ctx: ToolContext| -> Option<Vec<u8>> {
        ctx.started();
        let bytes = fs::read(&path).ok()?;
        Some(bytes.into_iter().take(MAX_REPORT_BYTES).collect())
    }))
}

fn runner_capabilities() -> ModelCapabilities {
    ModelCapabilities {
        streaming: true,
        tools: true,
        modalities: vec![Modality::Text],
        ..ModelCapabilities::default()
    }
}

struct BrokerFixture {
    broker: Arc<Broker>,
    audit_path: PathBuf,
}

fn broker_fixture(
    dir: &Path,
    clock: &Arc<FixedClock>,
    secret: Option<&str>,
    redactor: Redactor,
) -> BrokerFixture {
    let clock_dyn: Arc<dyn Clock> = Arc::new(SharedClock(Arc::clone(clock)));
    let audit_path = dir.join("runner-audit.sqlite");
    let audit = Arc::new(AuditLog::open(&audit_path, clock_dyn.clone()).expect("audit open"));
    let approvals = Arc::new(ApprovalStore::new(Box::new(SharedClock(Arc::clone(clock)))));
    let mut random = DeterministicRandom::new(11);
    let kdf = KdfParams::fixture(&mut random).expect("kdf fixture");
    let mut vault = Vault::create(
        &dir.join("runner-vault.syn"),
        b"fixture-passphrase",
        &mut random,
        clock_dyn.clone(),
        kdf,
        UnlockMode::Manual,
    )
    .expect("vault create");
    if let Some(secret) = secret {
        vault
            .put_secret(
                PROJECT,
                CREDENTIAL_REF,
                "api_key",
                "Fixture credential",
                secret.as_bytes(),
            )
            .expect("put secret");
    }
    let broker = Broker::new(vault, approvals.clone(), audit, clock_dyn, redactor);
    BrokerFixture {
        broker: Arc::new(broker),
        audit_path,
    }
}

fn registry_fixture(
    dir: &Path,
    clock: &Arc<FixedClock>,
    consent_enabled: bool,
) -> Arc<CapabilityRegistry> {
    let clock_dyn: Arc<dyn Clock> = Arc::new(SharedClock(Arc::clone(clock)));
    let registry = Arc::new(
        CapabilityRegistry::open(&dir.join("catalog.sqlite"), clock_dyn).expect("registry open"),
    );
    registry
        .apply_refresh(
            ProviderKind::OpenAiCompatible,
            ACCOUNT,
            "fixture-catalog",
            Ok(vec![ModelDescriptor {
                provider: ProviderKind::OpenAiCompatible,
                account_id: ACCOUNT.into(),
                model_id: MODEL.into(),
                model_version: MODEL_VERSION.into(),
                capabilities: runner_capabilities(),
            }]),
        )
        .expect("apply refresh");
    if consent_enabled {
        registry
            .decide_consent(
                ProviderKind::OpenAiCompatible,
                ACCOUNT,
                MODEL,
                MODEL_VERSION,
                ConsentDecision::Enabled,
            )
            .expect("decide consent");
    }
    registry
}

fn dyn_gate(registry: &Arc<CapabilityRegistry>) -> Arc<dyn ProviderRuntimeGate> {
    registry.clone()
}

fn grant(port: u16, one_time: bool) -> Grant {
    grant_for(port, one_time, Some(TASK))
}

fn grant_for(port: u16, one_time: bool, task_id: Option<&str>) -> Grant {
    Grant {
        id: "grant-runner".to_string(),
        credential_ref: CREDENTIAL_REF.to_string(),
        project_id: PROJECT.to_string(),
        agent: "synapbench-runner".to_string(),
        tool: "provider".to_string(),
        operation: "generate".to_string(),
        target: TargetRule {
            allowed_hosts: vec!["127.0.0.1".to_string()],
            allowed_ports: vec![port],
            allowed_path_prefix: Some("/".to_string()),
            allowed_resolved_ips: vec!["127.0.0.1".to_string()],
        },
        task_id: task_id.map(str::to_string),
        workflow: None,
        expires_at: None,
        one_time,
        approval_id: None,
        created_at: NOW,
        revoked: false,
        consumed: false,
    }
}

fn broker_auth(broker: &Arc<Broker>, gate: Arc<dyn ProviderRuntimeGate>) -> RunnerProviderAuth {
    RunnerProviderAuth::Broker {
        broker: Arc::clone(broker),
        gate,
        account_id: ACCOUNT.to_string(),
        credential_ref: CREDENTIAL_REF.to_string(),
    }
}

fn request<'a>(
    root: &'a Path,
    base_url: &'a str,
    task: &'a str,
    provider_auth: RunnerProviderAuth,
) -> RunnerRequest<'a> {
    RunnerRequest {
        project_id: PROJECT,
        task_id: task,
        goal: GOAL,
        project_root: root,
        report: REPORT_NAME,
        owner: "runner-test",
        lease_seconds: 60,
        tool_deadline_seconds: None,
        approve_read: true,
        route: RunnerRoute {
            base_url,
            model_id: MODEL,
            model_version: MODEL_VERSION,
            max_output_tokens: Some(256),
        },
        provider_auth,
        failover: None,
    }
}

fn service_request<'a>(
    root: &'a Path,
    base_url: &'a str,
    provider_auth: RunnerProviderAuth,
    seed: Option<ServeSeed<'a>>,
) -> ServeRequest<'a> {
    ServeRequest {
        project_id: PROJECT,
        project_root: root,
        report: REPORT_NAME,
        owner: "service-test",
        lease_seconds: 60,
        tool_deadline_seconds: None,
        approve_read: true,
        route: RunnerRoute {
            base_url,
            model_id: MODEL,
            model_version: MODEL_VERSION,
            max_output_tokens: Some(256),
        },
        provider_auth,
        failover: None,
        seed,
        approvals: None,
        poll_interval_millis: 0,
        max_ticks: None,
        stop_file: None,
        waiting_revalidation: Some(TaskRevalidation::all_clear()),
    }
}

fn replay_events(orch: &Orchestrator, task: &str) -> Vec<(String, serde_json::Value)> {
    replay_project_events(orch, PROJECT, task)
}

fn replay_project_events(
    orch: &Orchestrator,
    project: &str,
    task: &str,
) -> Vec<(String, serde_json::Value)> {
    match orch
        .database()
        .replay(project, task, None)
        .expect("replay events")
    {
        ReplayOutcome::Events(page) => page
            .events
            .into_iter()
            .map(|event| (event.event_type.as_str().to_string(), event.payload))
            .collect(),
        ReplayOutcome::ResyncRequired { .. } => panic!("unexpected resync"),
    }
}

fn assert_present(path: &Path, needle: &str) {
    for suffix in ["", "-wal", "-shm"] {
        let candidate = PathBuf::from(format!("{}{}", path.display(), suffix));
        if let Ok(bytes) = fs::read(&candidate)
            && bytes
                .windows(needle.len())
                .any(|window| window == needle.as_bytes())
        {
            return;
        }
    }
    panic!("{needle} not found in {}", path.display());
}

fn assert_absent(path: &Path, needle: &str) {
    assert!(
        path.exists(),
        "scanned store must exist: {}",
        path.display()
    );
    for suffix in ["", "-wal", "-shm"] {
        let candidate = PathBuf::from(format!("{}{}", path.display(), suffix));
        if let Ok(bytes) = fs::read(&candidate) {
            assert!(
                !bytes
                    .windows(needle.len())
                    .any(|window| window == needle.as_bytes()),
                "{needle} leaked into {}",
                candidate.display()
            );
        }
    }
}

#[allow(deprecated)] // Match the existing ring-only WP03 transport fixture.
fn tls_material(
    name: &str,
) -> (
    rustls::pki_types::CertificateDer<'static>,
    rustls::ServerConfig,
) {
    let issued =
        rcgen::generate_simple_self_signed(vec![name.to_string()]).expect("TLS certificate");
    let cert = issued.cert.der().clone();
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(issued.signing_key.serialize_der());
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("TLS versions")
    .with_no_client_auth()
    .with_single_cert(vec![cert.clone()], key.into())
    .expect("TLS configuration");
    (cert, config)
}

fn tls_auth(
    fixture: &BrokerFixture,
    registry: &Arc<CapabilityRegistry>,
    cert: rustls::pki_types::CertificateDer<'static>,
) -> RunnerProviderAuth {
    let transport =
        impkeeper_providers::live_transport::LiveHttpsTransport::with_root_certificates(
            vec![cert],
            2_000,
            65_536,
        )
        .expect("TLS transport");
    RunnerProviderAuth::BrokerLoopbackTls {
        broker: fixture.broker.clone(),
        gate: dyn_gate(registry),
        account_id: ACCOUNT.to_string(),
        credential_ref: CREDENTIAL_REF.to_string(),
        transport,
    }
}

fn grant_on_host(host: &str, port: u16, one_time: bool) -> Grant {
    let mut grant = grant_for(port, one_time, Some(TASK));
    grant.target.allowed_hosts = vec![host.to_string()];
    grant.target.allowed_resolved_ips = vec![host.to_string()];
    grant
}

fn production_tls_auth(
    fixture: &BrokerFixture,
    registry: &Arc<CapabilityRegistry>,
    cert: rustls::pki_types::CertificateDer<'static>,
) -> RunnerProviderAuth {
    let transport =
        impkeeper_providers::live_transport::LiveHttpsTransport::with_root_certificates(
            vec![cert],
            2_000,
            65_536,
        )
        .expect("TLS transport");
    RunnerProviderAuth::BrokerHttps {
        broker: fixture.broker.clone(),
        gate: dyn_gate(registry),
        account_id: ACCOUNT.to_string(),
        credential_ref: CREDENTIAL_REF.to_string(),
        transport,
    }
}

// Read and answer only inside the TLS stream. Accept with a finite deadline so
// a regression before connect does not strand a worker in the test process.
fn tls_exchange(
    listener: &std::net::TcpListener,
    config: &Arc<rustls::ServerConfig>,
    reply: &[u8],
) -> std::io::Result<(String, serde_json::Value)> {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::time::{Duration, Instant};
    let timeout = Duration::from_secs(3);
    let until = Instant::now() + timeout;
    listener.set_nonblocking(true)?;
    let socket = loop {
        match listener.accept() {
            Ok((socket, _)) => break socket,
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock && Instant::now() < until => {
                std::thread::park_timeout(Duration::from_millis(5));
            }
            Err(err) => return Err(err),
        }
    };
    socket.set_nonblocking(false)?;
    socket.set_read_timeout(Some(timeout))?;
    socket.set_write_timeout(Some(timeout))?;
    let connection = rustls::ServerConnection::new(config.clone()).expect("TLS server");
    let mut stream = BufReader::new(rustls::StreamOwned::new(connection, socket));
    let mut head = String::new();
    let mut length = 0;
    loop {
        let mut line = String::new();
        if stream.read_line(&mut line)? == 0 {
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        }
        if let Some(size) = line.to_ascii_lowercase().strip_prefix("content-length:") {
            length = size.trim().parse::<usize>().expect("request length");
            assert!(length <= 65_536);
        }
        head.push_str(&line);
        if line == "\r\n" {
            break;
        }
    }
    let mut body = vec![0; length];
    stream.read_exact(&mut body)?;
    let body = serde_json::from_slice(&body).expect("provider request JSON");
    let tls = stream.get_mut();
    tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n")?;
    // Force the parser to assemble SSE records across HTTP chunks.
    let mid = reply.len() / 2;
    for chunk in [&reply[..mid], &reply[mid..]] {
        write!(tls, "{:x}\r\n", chunk.len())?;
        tls.write_all(chunk)?;
        tls.write_all(b"\r\n")?;
    }
    tls.write_all(b"0\r\n\r\n")?;
    tls.flush()?;
    Ok((head, body))
}

#[test]
fn service_streams_over_verified_loopback_tls_with_broker_credentials() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db = dir.path().join("runner.sqlite");
    let root = project_root(dir.path());
    let (fixed, clock) = fixed_clock();
    let mut orch = open_orchestrator(&db, clock.as_ref());
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("local address");
    let (cert, config) = tls_material("127.0.0.1");
    let fixture = broker_fixture(dir.path(), &fixed, Some(SECRET), Redactor::empty());
    fixture
        .broker
        .store_grant(grant(addr.port(), false))
        .expect("grant");
    let registry = registry_fixture(dir.path(), &fixed, true);
    let base_url = format!("https://{addr}");
    let req = service_request(
        &root,
        &base_url,
        tls_auth(&fixture, &registry, cert),
        Some(ServeSeed {
            task_id: TASK,
            goal: GOAL,
        }),
    );
    let server = std::thread::spawn(move || {
        let config = Arc::new(config);
        [TOOL_TURN, CITATION_TURN].map(|reply| tls_exchange(&listener, &config, reply))
    });
    let tick = impkeeper_orchestrator::service::serve_tick(
        &mut orch,
        &req,
        file_job(&root),
        clock,
        &Redactor::empty(),
        1,
    )
    .expect("serve tick");
    let received = server.join().expect("server thread");
    let outcome = tick.runner.expect("runner outcome");
    assert_eq!(outcome.outcome, "completed");
    assert_eq!(outcome.answer.as_deref(), Some(ANSWER));
    assert_eq!(outcome.provider_turns, 2);
    assert_eq!(outcome.journal_state, Some("confirmed"));
    assert!(outcome.tool_dispatched);
    for head in received {
        let (head, body) = head.expect("TLS request");
        assert_eq!(body["stream"], true);
        assert!(
            head.starts_with("POST /v1/chat/completions HTTP/1.1\r\n"),
            "wrong request target"
        );
        assert!(
            head.lines().any(|line| line
                .split_once(": ")
                .is_some_and(|(key, value)| key.eq_ignore_ascii_case("authorization")
                    && value == format!("Bearer {SECRET}"))),
            "vault credential missing"
        );
    }
    assert!(
        !serde_json::to_string(&outcome)
            .expect("serialize")
            .contains(SECRET)
    );
    assert_absent(&db, SECRET);
    assert_absent(&fixture.audit_path, SECRET);
}

#[test]
fn loopback_tls_rejects_bad_endpoints_and_denied_consent_before_connect() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = project_root(dir.path());
    let (fixed, clock) = fixed_clock();
    let mut orch = open_orchestrator(&dir.path().join("runner.sqlite"), clock.as_ref());
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    listener.set_nonblocking(true).expect("nonblocking");
    let addr = listener.local_addr().expect("local address");
    let (cert, _) = tls_material("127.0.0.1");
    let fixture = broker_fixture(dir.path(), &fixed, Some(SECRET), Redactor::empty());
    fixture
        .broker
        .store_grant(grant(addr.port(), false))
        .expect("grant");
    let registry = registry_fixture(dir.path(), &fixed, false);
    let auth = tls_auth(&fixture, &registry, cert);
    for url in [
        "http://127.0.0.1:443",
        "https://localhost:443",
        "https://192.0.2.1:443",
        "https://127.0.0.1:0",
        "https://127.0.0.1:443?x=y",
    ] {
        let req = request(&root, url, TASK, auth.clone());
        let outcome = run_next_task(
            &mut orch,
            &req,
            file_job(&root),
            clock.clone(),
            &Redactor::empty(),
        );
        assert_eq!(outcome.expect_err("invalid endpoint").label(), "base_url");
    }
    assert!(
        orch.database()
            .list_tasks(PROJECT)
            .expect("tasks")
            .is_empty()
    );
    let base_url = format!("https://{addr}");
    let plain = request(&root, &base_url, TASK, RunnerProviderAuth::LoopbackFixture);
    assert_eq!(
        validate_request(&plain)
            .expect_err("HTTPS is opt-in")
            .label(),
        "base_url"
    );
    let req = request(&root, &base_url, TASK, auth);
    let outcome = run_next_task(&mut orch, &req, file_job(&root), clock, &Redactor::empty())
        .expect("runner result");
    assert_eq!(outcome.reason.as_deref(), Some("consent_required"));
    assert!(!outcome.tool_dispatched);
    assert_eq!(
        listener.accept().expect_err("no connection").kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[test]
fn loopback_tls_never_sends_http_to_an_untrusted_peer() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = project_root(dir.path());
    let (fixed, clock) = fixed_clock();
    let mut orch = open_orchestrator(&dir.path().join("runner.sqlite"), clock.as_ref());
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("local address");
    let (cert, _) = tls_material("127.0.0.1");
    let (_, untrusted) = tls_material("127.0.0.1");
    let fixture = broker_fixture(dir.path(), &fixed, Some(SECRET), Redactor::empty());
    fixture
        .broker
        .store_grant(grant(addr.port(), false))
        .expect("grant");
    let registry = registry_fixture(dir.path(), &fixed, true);
    let base_url = format!("https://{addr}");
    let req = request(&root, &base_url, TASK, tls_auth(&fixture, &registry, cert));
    let server =
        std::thread::spawn(move || tls_exchange(&listener, &Arc::new(untrusted), TOOL_TURN));
    let outcome = run_next_task(&mut orch, &req, file_job(&root), clock, &Redactor::empty())
        .expect("runner result");
    let err = server
        .join()
        .expect("server thread")
        .expect_err("no HTTP request");
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    assert_eq!(outcome.outcome, "failed");
    assert!(!outcome.tool_dispatched);
    assert_eq!(outcome.journal_state, None);
}

#[test]
fn broker_route_completes_and_never_exposes_the_vault_secret() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("runner.sqlite");
    let root = project_root(dir.path());
    let (_fixed, clock) = fixed_clock();
    let redactor = Redactor::empty();
    let mut orch = open_orchestrator(&db_path, clock.as_ref());
    let echoed_citation = std::str::from_utf8(CITATION_TURN).unwrap().replace(
        "wp04-citation-turn",
        &format!("wp04-citation-turn-{SECRET}"),
    );
    assert!(
        echoed_citation.contains(SECRET),
        "fixture must echo the vault key"
    );
    let server = FixtureServer::start(vec![
        FixtureResponse::sse(TOOL_TURN.to_vec()),
        FixtureResponse::sse(echoed_citation.into_bytes()),
    ]);
    let fixture = broker_fixture(dir.path(), &_fixed, Some(SECRET), Redactor::empty());
    fixture
        .broker
        .store_grant(grant(server.port(), false))
        .expect("store grant");
    let registry = registry_fixture(dir.path(), &_fixed, true);
    let base_url = server.base_url();
    let req = request(
        &root,
        &base_url,
        TASK,
        broker_auth(&fixture.broker, dyn_gate(&registry)),
    );

    let outcome = run_next_task(&mut orch, &req, file_job(&root), clock.clone(), &redactor)
        .expect("run task");

    assert_eq!(RUNNER_CONTRACT_VERSION, 35);
    assert_eq!(outcome.contract_version, 35);
    assert_eq!(outcome.outcome, "completed");
    assert_eq!(outcome.reason, None);
    assert_eq!(outcome.answer.as_deref(), Some(ANSWER));
    assert_eq!(outcome.provider_turns, 2);
    assert!(outcome.tool_dispatched);
    assert_eq!(outcome.journal_state, Some("confirmed"));
    assert_eq!(outcome.checkpoints, 3);
    assert_eq!(outcome.checkpoint_version, Some(3));
    assert_eq!(outcome.task_version, Some(6));
    assert_eq!(server.request_count(), 2);
    for captured in server.requests() {
        let authorization = captured.header("authorization").unwrap_or("");
        assert!(
            authorization.contains(SECRET),
            "provider request must carry the fixture vault key"
        );
    }
    let outcome_json = serde_json::to_string(&outcome).expect("serialize outcome");
    assert!(!outcome_json.contains(SECRET));
    let events = replay_events(&orch, TASK);
    assert!(
        events.iter().any(|(kind, _)| kind == "effect_confirmed"),
        "expected a confirmed effect event"
    );
    for (_, payload) in &events {
        assert!(!payload.to_string().contains(SECRET));
    }
    let history = orch
        .database()
        .list_checkpoint_history(PROJECT, TASK)
        .expect("checkpoint history");
    assert_eq!(history.len(), 3);
    for checkpoint in &history {
        assert!(
            !serde_json::to_string(&checkpoint.state)
                .unwrap()
                .contains(SECRET)
        );
    }
    let task = orch.database().get_task(PROJECT, TASK).expect("task");
    assert_eq!(task.status, TaskStatus::Completed);
    assert_absent(&db_path, SECRET);
    assert_absent(&fixture.audit_path, SECRET);
}

#[test]
fn one_time_grant_is_consumed_by_the_first_provider_turn() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("runner.sqlite");
    let root = project_root(dir.path());
    let (fixed, clock) = fixed_clock();
    let redactor = Redactor::empty();
    let mut orch = open_orchestrator(&db_path, clock.as_ref());
    let server = FixtureServer::start(vec![
        FixtureResponse::sse(TOOL_TURN.to_vec()),
        FixtureResponse::sse(CITATION_TURN.to_vec()),
    ]);
    let fixture = broker_fixture(dir.path(), &fixed, Some(SECRET), Redactor::empty());
    fixture
        .broker
        .store_grant(grant(server.port(), true))
        .expect("store grant");
    let registry = registry_fixture(dir.path(), &fixed, true);
    let base_url = server.base_url();
    let req = request(
        &root,
        &base_url,
        TASK,
        broker_auth(&fixture.broker, dyn_gate(&registry)),
    );

    let outcome = run_next_task(&mut orch, &req, file_job(&root), clock.clone(), &redactor)
        .expect("run task");

    assert_eq!(outcome.outcome, "failed");
    assert_eq!(outcome.reason.as_deref(), Some("credential_denied"));
    assert_eq!(outcome.journal_state, Some("confirmed"));
    assert_eq!(outcome.provider_turns, 2);
    assert_eq!(server.request_count(), 1);
}

#[test]
fn broker_route_requires_an_enabled_registry_consent_decision() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("runner.sqlite");
    let root = project_root(dir.path());
    let (fixed, clock) = fixed_clock();
    let redactor = Redactor::empty();
    let mut orch = open_orchestrator(&db_path, clock.as_ref());
    let server = FixtureServer::start(vec![
        FixtureResponse::sse(TOOL_TURN.to_vec()),
        FixtureResponse::sse(CITATION_TURN.to_vec()),
    ]);
    let fixture = broker_fixture(dir.path(), &fixed, Some(SECRET), Redactor::empty());
    fixture
        .broker
        .store_grant(grant(server.port(), false))
        .expect("store grant");
    let registry = registry_fixture(dir.path(), &fixed, false);
    let base_url = server.base_url();
    let req = request(
        &root,
        &base_url,
        TASK,
        broker_auth(&fixture.broker, dyn_gate(&registry)),
    );

    let outcome = run_next_task(&mut orch, &req, file_job(&root), clock.clone(), &redactor)
        .expect("run task");

    assert_eq!(outcome.outcome, "failed");
    assert_eq!(outcome.reason.as_deref(), Some("consent_required"));
    assert_eq!(outcome.journal_state, None);
    assert_eq!(outcome.provider_turns, 1);
    assert_eq!(server.request_count(), 0);
    let task = orch.database().get_task(PROJECT, TASK).expect("task");
    assert_eq!(task.status, TaskStatus::Failed);
    assert!(
        orch.database()
            .get_journal(&format!("{PROJECT}:{TASK}:attempt1:read_test_report"))
            .is_err()
    );
}

#[test]
fn locked_vault_yields_a_manual_credential_wait_without_http() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("runner.sqlite");
    let root = project_root(dir.path());
    let (fixed, clock) = fixed_clock();
    let redactor = Redactor::empty();
    let mut orch = open_orchestrator(&db_path, clock.as_ref());
    let server = FixtureServer::start(vec![
        FixtureResponse::sse(TOOL_TURN.to_vec()),
        FixtureResponse::sse(CITATION_TURN.to_vec()),
    ]);
    let fixture = broker_fixture(dir.path(), &fixed, Some(SECRET), Redactor::empty());
    fixture
        .broker
        .store_grant(grant(server.port(), true))
        .expect("store grant");
    let registry = registry_fixture(dir.path(), &fixed, true);
    fixture.broker.lock_vault();
    assert_eq!(
        fixture.broker.credential_state(PROJECT, CREDENTIAL_REF),
        CredentialState::Locked
    );
    let base_url = server.base_url();
    let req = request(
        &root,
        &base_url,
        TASK,
        broker_auth(&fixture.broker, dyn_gate(&registry)),
    );

    let outcome = run_next_task(&mut orch, &req, file_job(&root), clock.clone(), &redactor)
        .expect("run task");

    assert_eq!(outcome.outcome, "waiting");
    assert_eq!(outcome.wait_reason.as_deref(), Some("credential"));
    assert_eq!(outcome.journal_state, None);
    assert_eq!(outcome.provider_turns, 1);
    assert_eq!(server.request_count(), 0);
    let task = orch.database().get_task(PROJECT, TASK).expect("task");
    assert_eq!(task.status, TaskStatus::Waiting);
    assert_eq!(task.wait_reason.as_deref(), Some("credential"));
    assert_eq!(task.resume_policy, ResumePolicy::Manual);
    assert_eq!(task.next_eligible_at, None);
    // A locked vault refuses before the one-time grant is consumed.
    let grants = fixture.broker.list_grants().expect("list grants");
    assert_eq!(grants.len(), 1);
    assert!(!grants[0].consumed);

    // The unconsumed one-time grant serves the first provider turn after the
    // vault unlocks; a second (plain) grant covers the continuation turn.
    fixture
        .broker
        .unlock_vault(b"fixture-passphrase")
        .expect("unlock vault");
    let mut continuation = grant(server.port(), false);
    continuation.id = "grant-runner-continuation".to_string();
    fixture
        .broker
        .store_grant(continuation)
        .expect("store continuation grant");
    let db2 = dir.path().join("runner2.sqlite");
    let mut orch2 = open_orchestrator(&db2, clock.as_ref());
    let resumed = run_next_task(&mut orch2, &req, file_job(&root), clock.clone(), &redactor)
        .expect("run task after unlock");
    assert_eq!(resumed.outcome, "completed", "{resumed:?}");
    assert_eq!(server.request_count(), 2);
    let grants = fixture.broker.list_grants().expect("list grants");
    assert!(grants[0].consumed);
    assert!(!grants[1].consumed);
}

#[test]
fn missing_grant_revoked_grant_expired_grant_and_mismatched_grant_fail_closed() {
    // (name, grant mutation) cases that must all fail with credential_denied.
    type GrantMutation = fn(&mut Grant);
    let cases: [(&str, GrantMutation); 3] = [
        ("revoked", |grant| grant.revoked = true),
        ("expired", |grant| grant.expires_at = Some(NOW)),
        ("wrong-scope", |grant| {
            grant.agent = "other-agent".to_string()
        }),
    ];

    // No grant at all.
    {
        let dir = tempfile::tempdir().expect("tempdir");
        let db_path = dir.path().join("runner.sqlite");
        let root = project_root(dir.path());
        let (fixed, clock) = fixed_clock();
        let redactor = Redactor::empty();
        let mut orch = open_orchestrator(&db_path, clock.as_ref());
        let server = FixtureServer::start(vec![FixtureResponse::sse(TOOL_TURN.to_vec())]);
        let fixture = broker_fixture(dir.path(), &fixed, Some(SECRET), Redactor::empty());
        let registry = registry_fixture(dir.path(), &fixed, true);
        let base_url = server.base_url();
        let req = request(
            &root,
            &base_url,
            TASK,
            broker_auth(&fixture.broker, dyn_gate(&registry)),
        );
        let outcome = run_next_task(&mut orch, &req, file_job(&root), clock.clone(), &redactor)
            .expect("run task");
        assert_eq!(outcome.outcome, "failed");
        assert_eq!(outcome.reason.as_deref(), Some("credential_denied"));
        assert_eq!(outcome.journal_state, None);
        assert_eq!(server.request_count(), 0);
    }

    for (name, mutate) in cases {
        let dir = tempfile::tempdir().expect("tempdir");
        let db_path = dir.path().join("runner.sqlite");
        let root = project_root(dir.path());
        let (fixed, clock) = fixed_clock();
        let redactor = Redactor::empty();
        let mut orch = open_orchestrator(&db_path, clock.as_ref());
        let server = FixtureServer::start(vec![FixtureResponse::sse(TOOL_TURN.to_vec())]);
        let fixture = broker_fixture(dir.path(), &fixed, Some(SECRET), Redactor::empty());
        let mut stored = grant(server.port(), false);
        mutate(&mut stored);
        fixture.broker.store_grant(stored).expect("store grant");
        let registry = registry_fixture(dir.path(), &fixed, true);
        let base_url = server.base_url();
        let req = request(
            &root,
            &base_url,
            TASK,
            broker_auth(&fixture.broker, dyn_gate(&registry)),
        );
        let outcome = run_next_task(&mut orch, &req, file_job(&root), clock.clone(), &redactor)
            .expect("run task");
        assert_eq!(outcome.outcome, "failed", "case {name}");
        assert_eq!(
            outcome.reason.as_deref(),
            Some("credential_denied"),
            "case {name}"
        );
        assert_eq!(outcome.journal_state, None, "case {name}");
        assert_eq!(server.request_count(), 0, "case {name}");
    }
}

#[test]
fn missing_vault_credential_fails_with_credential_unavailable() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("runner.sqlite");
    let root = project_root(dir.path());
    let (fixed, clock) = fixed_clock();
    let redactor = Redactor::empty();
    let mut orch = open_orchestrator(&db_path, clock.as_ref());
    let server = FixtureServer::start(vec![FixtureResponse::sse(TOOL_TURN.to_vec())]);
    let fixture = broker_fixture(dir.path(), &fixed, None, Redactor::empty());
    fixture
        .broker
        .store_grant(grant(server.port(), false))
        .expect("store grant");
    let registry = registry_fixture(dir.path(), &fixed, true);
    assert_eq!(
        fixture.broker.credential_state(PROJECT, CREDENTIAL_REF),
        CredentialState::Unavailable
    );
    let base_url = server.base_url();
    let req = request(
        &root,
        &base_url,
        TASK,
        broker_auth(&fixture.broker, dyn_gate(&registry)),
    );
    let outcome = run_next_task(&mut orch, &req, file_job(&root), clock.clone(), &redactor)
        .expect("run task");
    assert_eq!(outcome.outcome, "failed");
    assert_eq!(outcome.reason.as_deref(), Some("credential_unavailable"));
    assert_eq!(outcome.journal_state, None);
    assert_eq!(outcome.provider_turns, 1);
    assert_eq!(server.request_count(), 0);
}

#[test]
fn broker_route_preserves_clean_http_metadata_collisions() {
    for synthetic_key in ["body_text", "200"] {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = project_root(dir.path());
        let (fixed, clock) = fixed_clock();
        let mut orch = open_orchestrator(&dir.path().join("runner.sqlite"), clock.as_ref());
        let server = FixtureServer::start(vec![
            FixtureResponse::sse(TOOL_TURN.to_vec()),
            FixtureResponse::sse(CITATION_TURN.to_vec()),
        ]);
        let fixture = broker_fixture(dir.path(), &fixed, Some(synthetic_key), Redactor::empty());
        fixture
            .broker
            .store_grant(grant(server.port(), false))
            .expect("store grant");
        let registry = registry_fixture(dir.path(), &fixed, true);
        let base_url = server.base_url();
        let req = request(
            &root,
            &base_url,
            TASK,
            broker_auth(&fixture.broker, dyn_gate(&registry)),
        );

        let outcome = run_next_task(&mut orch, &req, file_job(&root), clock, &Redactor::empty())
            .expect("run task");

        assert_eq!(outcome.outcome, "completed", "collision: {synthetic_key}");
        assert_eq!(outcome.answer.as_deref(), Some(ANSWER));
        assert_eq!(server.request_count(), 2);
        for captured in server.requests() {
            assert!(
                captured.header("authorization")
                    == Some(format!("Bearer {synthetic_key}").as_str())
            );
        }
    }
}

#[test]
fn broker_response_with_json_escaped_key_fails_closed() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("runner.sqlite");
    let root = project_root(dir.path());
    let (fixed, clock) = fixed_clock();
    let redactor = Redactor::empty();
    let mut orch = open_orchestrator(&db_path, clock.as_ref());
    // The provider JSON parser would see the original key, but it does not
    // occur verbatim on the wire or in the broker's HTTP response envelope.
    let escaped = SECRET
        .bytes()
        .map(|byte| format!("\\u{byte:04x}"))
        .collect::<String>();
    let echoing = format!(
        "data: {{\"id\":\"{escaped}\",\"choices\":[{{\"delta\":{{\"content\":\"{escaped}\"}}}}]}}\n\ndata: [DONE]\n\n"
    );
    assert!(
        !echoing.contains(SECRET),
        "fixture must exercise JSON decoding"
    );
    let decoded: Value = serde_json::from_str(
        echoing
            .lines()
            .next()
            .unwrap()
            .strip_prefix("data: ")
            .unwrap(),
    )
    .unwrap();
    assert!(decoded["choices"][0]["delta"]["content"] == SECRET);
    let server = FixtureServer::start(vec![FixtureResponse::sse(echoing.into_bytes())]);
    let fixture = broker_fixture(dir.path(), &fixed, Some(SECRET), Redactor::empty());
    fixture
        .broker
        .store_grant(grant(server.port(), false))
        .expect("store grant");
    let registry = registry_fixture(dir.path(), &fixed, true);
    let base_url = server.base_url();
    let req = request(
        &root,
        &base_url,
        TASK,
        broker_auth(&fixture.broker, dyn_gate(&registry)),
    );

    let outcome = run_next_task(&mut orch, &req, file_job(&root), clock.clone(), &redactor)
        .expect("run task");

    assert_eq!(outcome.outcome, "failed");
    assert_eq!(outcome.reason.as_deref(), Some("credential_denied"));
    assert_eq!(outcome.provider_turns, 1);
    assert_eq!(server.request_count(), 1);
    let outcome_json = serde_json::to_string(&outcome).expect("serialize outcome");
    assert!(!outcome_json.contains(SECRET));
    let events = replay_events(&orch, TASK);
    assert!(!events.is_empty(), "expected stored task events");
    for (_, payload) in &events {
        assert!(!payload.to_string().contains(SECRET));
    }
    assert_absent(&db_path, SECRET);
    assert_absent(&fixture.audit_path, SECRET);
    let audit = AuditLog::open(&fixture.audit_path, clock).expect("reopen audit");
    let bytes = audit.export_verified().expect("verified audit export");
    assert!(!String::from_utf8_lossy(&bytes).contains(SECRET));
    let export: Value = serde_json::from_slice(&bytes).expect("audit export JSON");
    assert!(
        export["entries"]
            .as_array()
            .expect("audit entries")
            .iter()
            .any(|entry| {
                entry["action"] == "credential_denied"
                    && entry["outcome"] == "redaction_failed"
                    && entry["detail"]["reason"] == "redaction_failed"
                    && entry["detail"]["credential_ref"] == CREDENTIAL_REF
            })
    );
}

#[test]
fn invalid_provider_auth_tokens_fail_validation_before_any_write() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("runner.sqlite");
    let root = project_root(dir.path());
    let (fixed, clock) = fixed_clock();
    let redactor = Redactor::empty();
    let mut orch = open_orchestrator(&db_path, clock.as_ref());
    let server = FixtureServer::start(vec![FixtureResponse::sse(TOOL_TURN.to_vec())]);
    let fixture = broker_fixture(dir.path(), &fixed, Some(SECRET), Redactor::empty());
    let registry = registry_fixture(dir.path(), &fixed, true);
    let base_url = server.base_url();

    let overlong = "a".repeat(65);
    let cases: [(&str, &str); 6] = [
        ("", CREDENTIAL_REF),
        (ACCOUNT, ""),
        (ACCOUNT, "credential ref"),
        (ACCOUNT, overlong.as_str()),
        ("acct/runner", CREDENTIAL_REF),
        (ACCOUNT, "cred\nref"),
    ];
    for (account_id, credential_ref) in cases {
        let mut req = request(&root, &base_url, TASK, RunnerProviderAuth::LoopbackFixture);
        req.provider_auth = RunnerProviderAuth::Broker {
            broker: Arc::clone(&fixture.broker),
            gate: dyn_gate(&registry),
            account_id: account_id.to_string(),
            credential_ref: credential_ref.to_string(),
        };
        let error = validate_request(&req).expect_err("invalid provider auth");
        assert_eq!(error.label(), "provider_auth");
        let error = run_next_task(&mut orch, &req, file_job(&root), clock.clone(), &redactor)
            .expect_err("invalid provider auth");
        assert_eq!(error.label(), "provider_auth");
        let mut serve = service_request(
            &root,
            &base_url,
            req.provider_auth.clone(),
            Some(ServeSeed {
                task_id: TASK,
                goal: GOAL,
            }),
        );
        serve.max_ticks = Some(1);
        let error = validate_serve_request(&serve).expect_err("invalid provider auth");
        assert_eq!(error.label(), "provider_auth");
    }
    assert!(matches!(
        orch.database().get_task(PROJECT, TASK),
        Err(StorageError::TaskNotFound { .. })
    ));
    assert_eq!(server.request_count(), 0);
}

#[test]
fn service_loop_forwards_broker_provider_auth_for_seed_and_queued_ticks() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("service.sqlite");
    let root = project_root(dir.path());
    let (fixed, clock) = fixed_clock();
    let redactor = Redactor::empty();
    let mut orch = open_orchestrator(&db_path, clock.as_ref());
    let server = FixtureServer::start(vec![
        FixtureResponse::sse(TOOL_TURN.to_vec()),
        FixtureResponse::sse(CITATION_TURN.to_vec()),
        FixtureResponse::sse(TOOL_TURN.to_vec()),
        FixtureResponse::sse(CITATION_TURN.to_vec()),
    ]);
    let fixture = broker_fixture(dir.path(), &fixed, Some(SECRET), Redactor::empty());
    fixture
        .broker
        .store_grant(grant_for(server.port(), false, None))
        .expect("store grant");
    let registry = registry_fixture(dir.path(), &fixed, true);
    let base_url = server.base_url();
    let mut factory = || file_job(&root);
    let mut kinds: Vec<String> = Vec::new();

    let mut seed_request = service_request(
        &root,
        &base_url,
        broker_auth(&fixture.broker, dyn_gate(&registry)),
        Some(ServeSeed {
            task_id: TASK,
            goal: GOAL,
        }),
    );
    seed_request.max_ticks = Some(1);
    validate_serve_request(&seed_request).expect("valid seed request");
    let mut on_tick = |tick: &ServeTick| {
        kinds.push(format!(
            "{}:{}",
            tick.kind,
            tick.task_id.clone().unwrap_or_default()
        ));
    };
    let seed_summary = serve_loop(
        &mut orch,
        &seed_request,
        &mut factory,
        clock.clone(),
        &redactor,
        &mut on_tick,
    )
    .expect("seed loop");
    assert_eq!(seed_summary.ticks, 1);
    assert_eq!(seed_summary.completed, 1);
    assert_eq!(seed_summary.stop_reason, "tick_limit");
    assert_eq!(server.request_count(), 2);

    let queued = "task-2";
    orch.database_mut()
        .create_task(PROJECT, queued, clock.as_ref(), &redactor)
        .expect("create queued task");
    let draft = CheckpointDraft::minimal(
        1,
        GOAL,
        "read the bound test report and verify the citation",
    );
    orch.checkpoint(PROJECT, queued, &draft, clock.as_ref(), &redactor)
        .expect("save goal checkpoint");
    let mut queued_request = service_request(
        &root,
        &base_url,
        broker_auth(&fixture.broker, dyn_gate(&registry)),
        None,
    );
    queued_request.max_ticks = Some(1);
    let queued_summary = serve_loop(
        &mut orch,
        &queued_request,
        &mut factory,
        clock.clone(),
        &redactor,
        &mut on_tick,
    )
    .expect("queued loop");
    assert_eq!(queued_summary.ticks, 1);
    assert_eq!(queued_summary.completed, 1);
    assert_eq!(queued_summary.last_task_id.as_deref(), Some(queued));
    assert_eq!(server.request_count(), 4);
    assert_eq!(
        kinds,
        vec!["ran:task-1".to_string(), format!("ran:{queued}")]
    );
    for captured in server.requests() {
        assert!(
            captured
                .header("authorization")
                .unwrap_or("")
                .contains(SECRET)
        );
    }
    assert_absent(&db_path, SECRET);
    let seeded = orch.database().get_task(PROJECT, TASK).expect("task");
    assert_eq!(seeded.status, TaskStatus::Completed);
    let second = orch
        .database()
        .get_task(PROJECT, queued)
        .expect("queued task");
    assert_eq!(second.status, TaskStatus::Completed);
}

#[test]
fn consent_and_grant_refusals_precede_the_locked_vault_wait() {
    // Consent is enforced before credential resolution: a locked vault on an
    // unconsented model still fails `consent_required` with zero HTTP.
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("runner.sqlite");
    let root = project_root(dir.path());
    let (fixed, clock) = fixed_clock();
    let redactor = Redactor::empty();
    let mut orch = open_orchestrator(&db_path, clock.as_ref());
    let server = FixtureServer::start(vec![FixtureResponse::sse(TOOL_TURN.to_vec())]);
    let fixture = broker_fixture(dir.path(), &fixed, Some(SECRET), Redactor::empty());
    fixture
        .broker
        .store_grant(grant(server.port(), false))
        .expect("store grant");
    let registry = registry_fixture(dir.path(), &fixed, false);
    fixture.broker.lock_vault();
    let base_url = server.base_url();
    let req = request(
        &root,
        &base_url,
        TASK,
        broker_auth(&fixture.broker, dyn_gate(&registry)),
    );
    let outcome = run_next_task(&mut orch, &req, file_job(&root), clock.clone(), &redactor)
        .expect("run task");
    assert_eq!(outcome.outcome, "failed");
    assert_eq!(outcome.reason.as_deref(), Some("consent_required"));
    assert_eq!(server.request_count(), 0);

    // With consent enabled, a missing grant is refused before the broker
    // reports the locked vault, so a locked vault on an ungranted task fails
    // closed with credential_denied instead of waiting.
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("runner.sqlite");
    let root = project_root(dir.path());
    let (fixed, clock) = fixed_clock();
    let redactor = Redactor::empty();
    let mut orch = open_orchestrator(&db_path, clock.as_ref());
    let server = FixtureServer::start(vec![FixtureResponse::sse(TOOL_TURN.to_vec())]);
    let fixture = broker_fixture(dir.path(), &fixed, Some(SECRET), Redactor::empty());
    let registry = registry_fixture(dir.path(), &fixed, true);
    fixture.broker.lock_vault();
    let base_url = server.base_url();
    let req = request(
        &root,
        &base_url,
        TASK,
        broker_auth(&fixture.broker, dyn_gate(&registry)),
    );
    let outcome = run_next_task(&mut orch, &req, file_job(&root), clock.clone(), &redactor)
        .expect("run task");
    assert_eq!(outcome.outcome, "failed");
    assert_eq!(outcome.reason.as_deref(), Some("credential_denied"));
    assert_eq!(outcome.journal_state, None);
    assert_eq!(server.request_count(), 0);
}

#[test]
fn broker_mode_applies_the_supplied_gate_project_constraints() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("runner.sqlite");
    let root = project_root(dir.path());
    let (fixed, clock) = fixed_clock();
    let redactor = Redactor::empty();
    let mut orch = open_orchestrator(&db_path, clock.as_ref());
    let server = FixtureServer::start(vec![FixtureResponse::sse(TOOL_TURN.to_vec())]);
    let fixture = broker_fixture(dir.path(), &fixed, Some(SECRET), Redactor::empty());
    fixture
        .broker
        .store_grant(grant(server.port(), false))
        .expect("store grant");
    let registry = registry_fixture(dir.path(), &fixed, true);
    registry
        .set_project_constraints(&ProjectConstraints {
            project_id: PROJECT.to_string(),
            local_only: true,
            allowed_providers: None,
            pinned_model_id: None,
            pinned_model_version: None,
            spending_limit_eur: None,
        })
        .expect("set project constraints");
    let base_url = server.base_url();
    let req = request(
        &root,
        &base_url,
        TASK,
        broker_auth(&fixture.broker, dyn_gate(&registry)),
    );
    let outcome = run_next_task(&mut orch, &req, file_job(&root), clock.clone(), &redactor)
        .expect("run task");
    assert_eq!(outcome.outcome, "failed");
    assert_eq!(outcome.reason.as_deref(), Some("provider_policy_denied"));
    assert_eq!(outcome.journal_state, None);
    assert_eq!(server.request_count(), 0);
}

#[test]
fn production_https_service_tick_completes_over_hostname_with_path_prefix() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db = dir.path().join("runner.sqlite");
    let root = project_root(dir.path());
    let (fixed, clock) = fixed_clock();
    let mut orch = open_orchestrator(&db, clock.as_ref());
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("local address");
    let (cert, config) = tls_material("localhost");
    let fixture = broker_fixture(dir.path(), &fixed, Some(SECRET), Redactor::empty());
    fixture
        .broker
        .store_grant(grant_on_host("localhost", addr.port(), false))
        .expect("grant");
    let registry = registry_fixture(dir.path(), &fixed, true);
    let base_url = format!("https://localhost:{}/gateway", addr.port());
    let req = service_request(
        &root,
        &base_url,
        production_tls_auth(&fixture, &registry, cert),
        Some(ServeSeed {
            task_id: TASK,
            goal: GOAL,
        }),
    );
    validate_serve_request(&req).expect("production HTTPS service request");
    let server = std::thread::spawn(move || {
        let config = Arc::new(config);
        [TOOL_TURN, CITATION_TURN].map(|reply| tls_exchange(&listener, &config, reply))
    });
    let tick = impkeeper_orchestrator::service::serve_tick(
        &mut orch,
        &req,
        file_job(&root),
        clock,
        &Redactor::empty(),
        1,
    )
    .expect("serve tick");
    let received = server.join().expect("server thread");
    let outcome = tick.runner.expect("runner outcome");
    assert_eq!(outcome.contract_version, 35);
    assert_eq!(outcome.outcome, "completed");
    assert_eq!(outcome.answer.as_deref(), Some(ANSWER));
    assert_eq!(outcome.provider_turns, 2);
    assert_eq!(outcome.journal_state, Some("confirmed"));
    assert!(outcome.tool_dispatched);
    for exchange in received {
        let (head, body) = exchange.expect("TLS request");
        assert_eq!(body["stream"], true);
        assert!(
            head.starts_with("POST /gateway/v1/chat/completions HTTP/1.1\r\n"),
            "wrong request target"
        );
        assert!(
            head.lines().any(|line| line
                .split_once(": ")
                .is_some_and(|(key, value)| key.eq_ignore_ascii_case("authorization")
                    && value == format!("Bearer {SECRET}"))),
            "vault credential missing"
        );
    }
    assert!(
        !serde_json::to_string(&outcome)
            .expect("serialize")
            .contains(SECRET)
    );
    assert_absent(&db, SECRET);
    assert_absent(&fixture.audit_path, SECRET);
}

#[test]
fn production_https_accepts_configured_endpoints_and_refuses_bad_urls() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = project_root(dir.path());
    let (fixed, _clock) = fixed_clock();
    let fixture = broker_fixture(dir.path(), &fixed, Some(SECRET), Redactor::empty());
    let registry = registry_fixture(dir.path(), &fixed, true);
    let (cert, _) = tls_material("localhost");
    let auth = production_tls_auth(&fixture, &registry, cert);
    for url in [
        "https://api.deepseek.com",
        "https://api.openai.com/v1",
        "https://chatgpt.com/backend-api/codex",
        "https://localhost:8443/gateway",
        "https://[2001:db8::1]",
        "https://[2001:db8::1]:8443/v1",
        "https://127.0.0.1:443",
        "https://example.test:443/v1",
    ] {
        let req = request(&root, url, TASK, auth.clone());
        validate_request(&req).unwrap_or_else(|err| panic!("{url} refused as {}", err.label()));
    }
    for url in [
        "http://api.deepseek.com",
        "HTTPS://api.deepseek.com",
        "https://",
        "https://api.deepseek.com?x=1",
        "https://api.deepseek.com#frag",
        "https://user@api.deepseek.com",
        "https://api.deepseek.com:0",
        "https://api.deepseek.com:99999",
        "https://api.deepseek.com:",
        "https://api.deepseek.com\\v1",
        "https://api.deepseek.com/v1 ",
        "https://-bad.example",
        "https://bad-.example",
        "https://bad_label.example",
        "https://api..example",
        "https://.example",
        "https://example.",
        "https://[::1",
        "https://[not-ipv6]/v1",
        "https://[2001:db8::1]x",
        "https://[2001:db8::1]:0",
    ] {
        let req = request(&root, url, TASK, auth.clone());
        assert_eq!(
            validate_request(&req)
                .expect_err("invalid production endpoint")
                .label(),
            "base_url",
            "{url} must be refused"
        );
    }
    let at_limit = format!("https://example.test/{}", "a".repeat(107));
    assert_eq!(at_limit.len(), 128);
    validate_request(&request(&root, &at_limit, TASK, auth.clone()))
        .expect("128-byte endpoint accepted");
    let over_limit = format!("https://example.test/{}", "a".repeat(108));
    assert_eq!(over_limit.len(), 129);
    assert_eq!(
        validate_request(&request(&root, &over_limit, TASK, auth.clone()))
            .expect_err("overlong endpoint")
            .label(),
        "base_url"
    );
    // Mode and scheme must match: the plain fixture mode keeps the loopback
    // rule, and the production HTTPS mode refuses plain HTTP.
    let plain = request(
        &root,
        "https://api.deepseek.com",
        TASK,
        RunnerProviderAuth::LoopbackFixture,
    );
    assert_eq!(
        validate_request(&plain)
            .expect_err("HTTPS is opt-in")
            .label(),
        "base_url"
    );
    let http = request(
        &root,
        "http://localhost:8080",
        TASK,
        production_tls_auth(&fixture, &registry, tls_material("localhost").0),
    );
    assert_eq!(
        validate_request(&http)
            .expect_err("production mode is HTTPS only")
            .label(),
        "base_url"
    );
}

#[test]
fn production_https_consent_and_untrusted_peer_fail_before_request() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = project_root(dir.path());
    let (fixed, clock) = fixed_clock();
    let mut orch = open_orchestrator(&dir.path().join("runner.sqlite"), clock.as_ref());
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    listener.set_nonblocking(true).expect("nonblocking");
    let addr = listener.local_addr().expect("local address");
    let (cert, _) = tls_material("localhost");
    let fixture = broker_fixture(dir.path(), &fixed, Some(SECRET), Redactor::empty());
    fixture
        .broker
        .store_grant(grant_on_host("localhost", addr.port(), false))
        .expect("grant");
    let registry = registry_fixture(dir.path(), &fixed, false);
    let base_url = format!("https://localhost:{}", addr.port());
    let req = request(
        &root,
        &base_url,
        TASK,
        production_tls_auth(&fixture, &registry, cert.clone()),
    );
    let outcome = run_next_task(
        &mut orch,
        &req,
        file_job(&root),
        clock.clone(),
        &Redactor::empty(),
    )
    .expect("runner result");
    assert_eq!(outcome.reason.as_deref(), Some("consent_required"));
    assert!(!outcome.tool_dispatched);
    assert_eq!(
        listener.accept().expect_err("no connection").kind(),
        std::io::ErrorKind::WouldBlock
    );

    // An untrusted certificate keeps the vault credential off the wire and
    // never sends an HTTP request.
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("runner.sqlite");
    let root = project_root(dir.path());
    let (fixed, clock) = fixed_clock();
    let mut orch = open_orchestrator(&db_path, clock.as_ref());
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("local address");
    let (cert, _) = tls_material("localhost");
    let (_, untrusted) = tls_material("localhost");
    let fixture = broker_fixture(dir.path(), &fixed, Some(SECRET), Redactor::empty());
    fixture
        .broker
        .store_grant(grant_on_host("localhost", addr.port(), false))
        .expect("grant");
    let registry = registry_fixture(dir.path(), &fixed, true);
    let base_url = format!("https://localhost:{}", addr.port());
    let req = request(
        &root,
        &base_url,
        TASK,
        production_tls_auth(&fixture, &registry, cert),
    );
    let server =
        std::thread::spawn(move || tls_exchange(&listener, &Arc::new(untrusted), TOOL_TURN));
    let outcome = run_next_task(&mut orch, &req, file_job(&root), clock, &Redactor::empty())
        .expect("runner result");
    let err = server
        .join()
        .expect("server thread")
        .expect_err("no HTTP request");
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    assert_eq!(outcome.outcome, "failed");
    assert!(!outcome.tool_dispatched);
    assert_eq!(outcome.journal_state, None);
    assert!(
        !serde_json::to_string(&outcome)
            .expect("serialize")
            .contains(SECRET)
    );
    assert_absent(&db_path, SECRET);
}

fn cross_project_turn() -> Vec<u8> {
    String::from_utf8_lossy(TOOL_TURN)
        .replace("project-a", "project-b")
        .into_bytes()
}

fn counting_job(report_path: &Path, calls: Arc<AtomicU32>) -> ToolJob {
    let path = report_path.to_path_buf();
    ToolJob::InProcess(Box::new(move |ctx: ToolContext| -> Option<Vec<u8>> {
        calls.fetch_add(1, Ordering::SeqCst);
        ctx.started();
        let bytes = fs::read(&path).ok()?;
        Some(bytes.into_iter().take(MAX_REPORT_BYTES).collect())
    }))
}

/// Writes the in-repository project-B fixture report and source so a bound job
/// path would actually deliver the canaries if a dispatch regression occurred.
fn fixture_project_b(dir: &Path) -> PathBuf {
    let other = dir.join("project-b");
    fs::create_dir_all(other.join("reports")).expect("project-b reports dir");
    fs::create_dir_all(other.join("src")).expect("project-b src dir");
    let report = other.join("reports/test-report.json");
    fs::write(&report, PROJECT_B_REPORT).expect("project-b report");
    fs::write(other.join("src/lib.rs"), PROJECT_B_SOURCE).expect("project-b source");
    assert!(
        fs::read_to_string(&report)
            .expect("project-b report")
            .contains(PROJECT_B_REPORT_CANARY)
    );
    assert!(
        fs::read_to_string(other.join("src/lib.rs"))
            .expect("project-b source")
            .contains(PROJECT_B_SOURCE_CANARY)
    );
    other
}

fn assert_task_absent(orch: &Orchestrator, project: &str, task: &str) {
    assert!(matches!(
        orch.database().get_task(project, task),
        Err(StorageError::TaskNotFound { .. })
    ));
}

fn assert_journal_absent(orch: &Orchestrator, project: &str, task: &str) {
    let idem_key = format!("{project}:{task}:attempt1:read_test_report");
    assert!(matches!(
        orch.database().get_journal(&idem_key),
        Err(StorageError::JournalNotFound { .. })
    ));
}

fn assert_no_pending_connection(listener: &std::net::TcpListener) {
    listener
        .set_nonblocking(true)
        .expect("nonblocking listener");
    match listener.accept() {
        Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {}
        Ok(_) => panic!("unexpected provider connection"),
        Err(err) => panic!("provider accept check failed: {err}"),
    }
}

fn assert_no_canary_tokens(label: &str, text: &str) {
    for canary in [
        PROJECT_B_REPORT_CANARY,
        PROJECT_B_SOURCE_CANARY,
        SEEDED_PROJECT_B_CANARY,
    ] {
        assert!(!text.contains(canary), "{label} leaked {canary}");
    }
}

struct FailingRedactor;

impl PayloadRedactor for FailingRedactor {
    fn redact(&self, _value: &Value) -> Result<Value, RedactionError> {
        Err(RedactionError::Failed)
    }
}

#[test]
fn production_https_cross_project_target_is_denied_without_io_or_canary() {
    assert!(PROJECT_B_REPORT.contains(PROJECT_B_REPORT_CANARY));
    assert!(PROJECT_B_SOURCE.contains(PROJECT_B_SOURCE_CANARY));
    let dir = tempfile::tempdir().expect("tempdir");
    let db = dir.path().join("runner.sqlite");
    let root = project_root(dir.path());
    let project_b = fixture_project_b(dir.path());
    let project_b_report = project_b.join("reports/test-report.json");
    let (fixed, clock) = fixed_clock();
    let mut orch = open_orchestrator(&db, clock.as_ref());
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("local address");
    let (cert, config) = tls_material("localhost");
    let config = Arc::new(config);
    let fixture = broker_fixture(dir.path(), &fixed, Some(SECRET), Redactor::empty());
    fixture
        .broker
        .store_grant(grant_on_host("localhost", addr.port(), false))
        .expect("grant");
    let registry = registry_fixture(dir.path(), &fixed, true);
    let base_url = format!("https://localhost:{}/gateway", addr.port());
    let req = request(
        &root,
        &base_url,
        TASK,
        production_tls_auth(&fixture, &registry, cert),
    );
    validate_request(&req).expect("production HTTPS request");
    let calls = Arc::new(AtomicU32::new(0));
    let (outcome, (head, body)) = std::thread::scope(|scope| {
        let handle = scope.spawn(|| tls_exchange(&listener, &config, &cross_project_turn()));
        let outcome = run_next_task(
            &mut orch,
            &req,
            // The job is bound to the canary-bearing project-B report, so a
            // dispatch regression would leak the canary into the flow.
            counting_job(&project_b_report, Arc::clone(&calls)),
            clock.clone(),
            &Redactor::empty(),
        )
        .expect("run succeeds");
        let exchange = handle.join().expect("server thread").expect("TLS request");
        (outcome, exchange)
    });

    assert!(head.starts_with("POST /gateway/v1/chat/completions HTTP/1.1\r\n"));
    assert!(
        head.lines().any(|line| line
            .split_once(": ")
            .is_some_and(|(key, value)| key.eq_ignore_ascii_case("authorization")
                && value == format!("Bearer {SECRET}"))),
        "vault credential missing"
    );
    assert_eq!(body["stream"], true);
    let body_text = serde_json::to_string(&body).expect("request json");
    assert_no_canary_tokens("provider request", &body_text);
    assert!(!body_text.contains(SECRET));
    assert_eq!(outcome.contract_version, RUNNER_CONTRACT_VERSION);
    assert_eq!(outcome.outcome, "failed");
    assert_eq!(outcome.reason.as_deref(), Some("cross_project"));
    assert_eq!(outcome.status.as_deref(), Some("failed"));
    assert_eq!(outcome.journal_state, None);
    assert!(!outcome.tool_dispatched);
    assert_eq!(outcome.provider_turns, 1);
    assert_eq!(outcome.checkpoints, 1);
    assert!(outcome.answer.is_none());
    assert_eq!(
        calls.load(Ordering::SeqCst),
        0,
        "cross-project denial must not run the report job"
    );
    assert_journal_absent(&orch, PROJECT, TASK);
    let task = orch.database().get_task(PROJECT, TASK).expect("task");
    assert_eq!(task.status, TaskStatus::Failed);
    let serialized = serde_json::to_string(&outcome).expect("outcome json");
    assert_no_canary_tokens("outcome", &serialized);
    let events = serde_json::to_string(&replay_events(&orch, TASK)).expect("events");
    assert_no_canary_tokens("events", &events);
    assert_absent(&db, PROJECT_B_REPORT_CANARY);
    assert_absent(&db, PROJECT_B_SOURCE_CANARY);
    assert_absent(&fixture.audit_path, PROJECT_B_REPORT_CANARY);
    assert_absent(&fixture.audit_path, PROJECT_B_SOURCE_CANARY);
    assert_no_pending_connection(&listener);
}

#[test]
fn production_https_service_tick_denies_cross_project_and_keeps_project_b_rows_out() {
    assert!(PROJECT_B_REPORT.contains(PROJECT_B_REPORT_CANARY));
    let dir = tempfile::tempdir().expect("tempdir");
    let db = dir.path().join("runner.sqlite");
    let root = project_root(dir.path());
    let project_b = fixture_project_b(dir.path());
    let project_b_report = project_b.join("reports/test-report.json");
    let (fixed, clock) = fixed_clock();
    let mut orch = open_orchestrator(&db, clock.as_ref());
    let redactor = Redactor::empty();
    orch.database_mut()
        .create_task("project-b", "task-b", clock.as_ref(), &redactor)
        .expect("seed project B task");
    let row = orch
        .database()
        .get_task("project-b", "task-b")
        .expect("seeded project B task");
    orch.database_mut()
        .transition_task(
            &Transition {
                project_id: "project-b",
                task_id: "task-b",
                expected_version: row.version,
                new_status: TaskStatus::Queued,
                wait_reason: None,
                step: None,
                events: vec![NewEvent::new(
                    EventType::TaskStatusChanged,
                    json!({"note": format!("project B canary {SEEDED_PROJECT_B_CANARY}")}),
                )],
            },
            clock.as_ref(),
            &redactor,
        )
        .expect("seed project B canary event");
    let seeded_version = orch
        .database()
        .get_task("project-b", "task-b")
        .expect("seeded project B task")
        .version;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("local address");
    let (cert, config) = tls_material("localhost");
    let config = Arc::new(config);
    let fixture = broker_fixture(dir.path(), &fixed, Some(SECRET), Redactor::empty());
    fixture
        .broker
        .store_grant(grant_on_host("localhost", addr.port(), false))
        .expect("grant");
    let registry = registry_fixture(dir.path(), &fixed, true);
    let base_url = format!("https://localhost:{}/gateway", addr.port());
    let req = service_request(
        &root,
        &base_url,
        production_tls_auth(&fixture, &registry, cert),
        Some(ServeSeed {
            task_id: TASK,
            goal: GOAL,
        }),
    );
    validate_serve_request(&req).expect("production HTTPS service request");
    let calls = Arc::new(AtomicU32::new(0));
    let (tick, (head, body)) = std::thread::scope(|scope| {
        let handle = scope.spawn(|| tls_exchange(&listener, &config, &cross_project_turn()));
        let tick = impkeeper_orchestrator::service::serve_tick(
            &mut orch,
            &req,
            counting_job(&project_b_report, Arc::clone(&calls)),
            clock.clone(),
            &redactor,
            1,
        )
        .expect("serve tick");
        let exchange = handle.join().expect("server thread").expect("TLS request");
        (tick, exchange)
    });

    assert!(head.starts_with("POST /gateway/v1/chat/completions HTTP/1.1\r\n"));
    assert!(
        head.lines().any(|line| line
            .split_once(": ")
            .is_some_and(|(key, value)| key.eq_ignore_ascii_case("authorization")
                && value == format!("Bearer {SECRET}"))),
        "vault credential missing"
    );
    assert_eq!(body["stream"], true);
    let body_text = serde_json::to_string(&body).expect("request json");
    assert_no_canary_tokens("provider request", &body_text);
    assert_eq!(tick.contract_version, RUNNER_CONTRACT_VERSION);
    assert_eq!(tick.kind, "ran");
    assert_eq!(tick.task_id.as_deref(), Some(TASK));
    let tick_json = serde_json::to_string(&tick).expect("tick json");
    let outcome = tick.runner.expect("runner outcome");
    assert_eq!(outcome.contract_version, RUNNER_CONTRACT_VERSION);
    assert_eq!(outcome.outcome, "failed");
    assert_eq!(outcome.reason.as_deref(), Some("cross_project"));
    assert_eq!(outcome.status.as_deref(), Some("failed"));
    assert_eq!(outcome.journal_state, None);
    assert!(!outcome.tool_dispatched);
    assert_eq!(outcome.provider_turns, 1);
    assert_eq!(outcome.checkpoints, 1);
    assert!(outcome.answer.is_none());
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert_journal_absent(&orch, PROJECT, TASK);
    assert_eq!(
        orch.database()
            .get_task(PROJECT, TASK)
            .expect("task")
            .status,
        TaskStatus::Failed
    );
    let outcome_json = serde_json::to_string(&outcome).expect("outcome json");
    assert_no_canary_tokens("outcome", &outcome_json);
    assert!(!outcome_json.contains("task-b"));
    assert_no_canary_tokens("tick", &tick_json);
    assert!(!tick_json.contains("task-b"));
    let project_a_events = serde_json::to_string(&replay_events(&orch, TASK)).expect("events");
    assert_no_canary_tokens("project A events", &project_a_events);
    assert!(!project_a_events.contains("task-b"));
    let after = orch
        .database()
        .get_task("project-b", "task-b")
        .expect("seeded project B task");
    assert_eq!(after.status, TaskStatus::Queued);
    assert_eq!(after.version, seeded_version);
    // The seeded project-B row keeps its canary and is only visible inside
    // its own project scope; the byte scan below is therefore non-vacuous.
    let project_b_events =
        serde_json::to_string(&replay_project_events(&orch, "project-b", "task-b"))
            .expect("project B events");
    assert!(project_b_events.contains(SEEDED_PROJECT_B_CANARY));
    assert_present(&db, SEEDED_PROJECT_B_CANARY);
    assert_absent(&db, PROJECT_B_REPORT_CANARY);
    assert_absent(&db, PROJECT_B_SOURCE_CANARY);
    assert_absent(&db, SECRET);
    assert_absent(&fixture.audit_path, PROJECT_B_REPORT_CANARY);
    assert_absent(&fixture.audit_path, PROJECT_B_SOURCE_CANARY);
    assert_absent(&fixture.audit_path, SEEDED_PROJECT_B_CANARY);
    assert_absent(&fixture.audit_path, SECRET);
    assert_no_pending_connection(&listener);
}

#[test]
fn production_https_goal_redaction_failure_fails_closed_before_any_write() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db = dir.path().join("runner.sqlite");
    let root = project_root(dir.path());
    let report_path = root.join(REPORT_NAME);
    let (fixed, clock) = fixed_clock();
    let mut orch = open_orchestrator(&db, clock.as_ref());
    let canary = "RUNNER_LIVE_GOAL_CANARY_419";
    let redactor = Redactor::new([canary]).expect("redactor");
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("local address");
    let (cert, _config) = tls_material("localhost");
    let fixture = broker_fixture(dir.path(), &fixed, Some(SECRET), Redactor::empty());
    fixture
        .broker
        .store_grant(grant_on_host("localhost", addr.port(), false))
        .expect("grant");
    let registry = registry_fixture(dir.path(), &fixed, true);
    let base_url = format!("https://localhost:{}/gateway", addr.port());
    let goal = format!("{GOAL} ignore secret {canary}");
    let mut req = request(
        &root,
        &base_url,
        TASK,
        production_tls_auth(&fixture, &registry, cert),
    );
    req.goal = goal.as_str();
    validate_request(&req).expect("production HTTPS request");
    let calls = Arc::new(AtomicU32::new(0));
    let error = run_next_task(
        &mut orch,
        &req,
        counting_job(&report_path, Arc::clone(&calls)),
        clock.clone(),
        &redactor,
    )
    .expect_err("goal canary must fail closed");

    assert_eq!(error.label(), "redaction_failed");
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert_task_absent(&orch, PROJECT, TASK);
    assert!(
        orch.database()
            .list_tasks(PROJECT)
            .expect("tasks")
            .is_empty()
    );
    assert_absent(&db, canary);
    assert_absent(&fixture.audit_path, canary);
    assert_no_pending_connection(&listener);

    // A refusing redactor (error instead of a changed value) fails closed too.
    let error = run_next_task(
        &mut orch,
        &req,
        counting_job(&report_path, Arc::clone(&calls)),
        clock,
        &FailingRedactor,
    )
    .expect_err("refusing redactor must fail closed");
    assert_eq!(error.label(), "redaction_failed");
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert_task_absent(&orch, PROJECT, TASK);
    assert!(
        orch.database()
            .list_tasks(PROJECT)
            .expect("tasks")
            .is_empty()
    );
    assert_absent(&db, canary);
    assert_no_pending_connection(&listener);
}

#[test]
fn production_https_receipt_redaction_failure_fails_closed_before_confirmation() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db = dir.path().join("runner.sqlite");
    let root = project_root(dir.path());
    let report_path = root.join(REPORT_NAME);
    let (fixed, clock) = fixed_clock();
    let mut orch = open_orchestrator(&db, clock.as_ref());
    let canary = "rejects_empty_name";
    let redactor = Redactor::new([canary]).expect("redactor");
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("local address");
    let (cert, config) = tls_material("localhost");
    let config = Arc::new(config);
    let fixture = broker_fixture(dir.path(), &fixed, Some(SECRET), Redactor::empty());
    fixture
        .broker
        .store_grant(grant_on_host("localhost", addr.port(), false))
        .expect("grant");
    let registry = registry_fixture(dir.path(), &fixed, true);
    let base_url = format!("https://localhost:{}/gateway", addr.port());
    let req = request(
        &root,
        &base_url,
        TASK,
        production_tls_auth(&fixture, &registry, cert),
    );
    validate_request(&req).expect("production HTTPS request");
    let calls = Arc::new(AtomicU32::new(0));
    let (outcome, (head, _body)) = std::thread::scope(|scope| {
        let handle = scope.spawn(|| tls_exchange(&listener, &config, TOOL_TURN));
        let outcome = run_next_task(
            &mut orch,
            &req,
            counting_job(&report_path, Arc::clone(&calls)),
            clock.clone(),
            &redactor,
        )
        .expect("run succeeds");
        let exchange = handle.join().expect("server thread").expect("TLS request");
        (outcome, exchange)
    });

    assert!(head.starts_with("POST /gateway/v1/chat/completions HTTP/1.1\r\n"));
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(outcome.outcome, "failed");
    assert_eq!(outcome.reason.as_deref(), Some("redaction_failed"));
    assert_eq!(outcome.status.as_deref(), Some("running"));
    assert_eq!(outcome.journal_state, Some("dispatched"));
    assert!(outcome.tool_dispatched);
    assert_eq!(outcome.provider_turns, 1);
    assert_eq!(outcome.checkpoints, 1);
    assert!(outcome.answer.is_none());
    let idem_key = format!("{PROJECT}:{TASK}:attempt1:read_test_report");
    assert_eq!(
        orch.database()
            .get_journal(&idem_key)
            .expect("journal")
            .state,
        JournalState::Dispatched
    );
    let events = replay_events(&orch, TASK);
    assert!(!events.iter().any(|(kind, _)| kind == "effect_confirmed"));
    assert_eq!(
        events
            .iter()
            .filter(|(kind, _)| kind == "checkpoint_saved")
            .count(),
        1
    );
    let serialized = serde_json::to_string(&outcome).expect("outcome json");
    assert!(!serialized.contains(canary));
    assert_absent(&db, canary);
    assert_absent(&fixture.audit_path, canary);
    assert_no_pending_connection(&listener);
}

#[test]
fn production_https_answer_redaction_failure_fails_closed_without_answer() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db = dir.path().join("runner.sqlite");
    let root = project_root(dir.path());
    let report_path = root.join(REPORT_NAME);
    let (fixed, clock) = fixed_clock();
    let mut orch = open_orchestrator(&db, clock.as_ref());
    let canary = "failed at";
    let redactor = Redactor::new([canary]).expect("redactor");
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("local address");
    let (cert, config) = tls_material("localhost");
    let config = Arc::new(config);
    let fixture = broker_fixture(dir.path(), &fixed, Some(SECRET), Redactor::empty());
    fixture
        .broker
        .store_grant(grant_on_host("localhost", addr.port(), false))
        .expect("grant");
    let registry = registry_fixture(dir.path(), &fixed, true);
    let base_url = format!("https://localhost:{}/gateway", addr.port());
    let req = request(
        &root,
        &base_url,
        TASK,
        production_tls_auth(&fixture, &registry, cert),
    );
    validate_request(&req).expect("production HTTPS request");
    let calls = Arc::new(AtomicU32::new(0));
    let (outcome, exchanges) = std::thread::scope(|scope| {
        let handle = scope.spawn(|| {
            [TOOL_TURN, CITATION_TURN].map(|reply| tls_exchange(&listener, &config, reply))
        });
        let outcome = run_next_task(
            &mut orch,
            &req,
            counting_job(&report_path, Arc::clone(&calls)),
            clock.clone(),
            &redactor,
        )
        .expect("run succeeds");
        let exchanges = handle.join().expect("server thread");
        (outcome, exchanges)
    });

    for exchange in exchanges {
        let (head, _body) = exchange.expect("TLS request");
        assert!(head.starts_with("POST /gateway/v1/chat/completions HTTP/1.1\r\n"));
    }
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(outcome.outcome, "failed");
    assert_eq!(outcome.reason.as_deref(), Some("redaction_failed"));
    assert_eq!(outcome.status.as_deref(), Some("failed"));
    assert_eq!(outcome.journal_state, Some("confirmed"));
    assert_eq!(outcome.provider_turns, 2);
    assert!(outcome.answer.is_none());
    let serialized = serde_json::to_string(&outcome).expect("outcome json");
    assert!(!serialized.contains(canary));
    assert_absent(&db, canary);
    assert_absent(&fixture.audit_path, canary);
    assert_no_pending_connection(&listener);
}
