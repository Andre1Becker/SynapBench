use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use impkeeper_core::clock::{Clock, FixedClock, SystemClock};
use impkeeper_core::ids::DeterministicRandom;
use impkeeper_core::redaction::Redactor;
use impkeeper_providers::capability::{
    CapabilityRegistry, ConsentDecision, ModelCapabilities, ModelDescriptor,
};
use impkeeper_providers::contract::{Modality, ProviderKind};
use impkeeper_security::approvals::ApprovalStore;
use impkeeper_security::audit::AuditLog;
use impkeeper_security::broker::{
    Broker, BrokerError, BrokerTarget, CredentialRequest, Grant, GrantStore, TargetRule,
};
use impkeeper_security::vault::{KdfParams, UnlockMode, Vault};
use rustls::pki_types::PrivatePkcs8KeyDer;
use serde_json::{Value, json};

const PROJECT: &str = "project-a";
const TASK: &str = "task-1";
const GOAL: &str =
    "Read the current project's report and return a JSON citation (test, file, line).";
const ANSWER: &str = "`rejects_empty_name` failed at `src/validation.rs:27`.";
const ACCOUNT: &str = "acct-runner";
const CREDENTIAL_REF: &str = "runner-key";
const MODEL: &str = "fixture-model";
const MODEL_VERSION: &str = "1";
const SECRET: &str = "wp05-cli-broker-secret-77a1";
const PASSPHRASE: &str = "fixture-provider-passphrase";
const TOOL_TURN: &[u8] = include_bytes!("../../../fixtures/wp04/tool-turn.sse");
const CITATION_TURN: &[u8] = include_bytes!("../../../fixtures/wp04/citation-turn.sse");

#[derive(Clone, Copy)]
enum Consent {
    Enabled,
    Disabled,
    Missing,
}

struct TestClock(Arc<FixedClock>);

impl Clock for TestClock {
    fn now_unix_seconds(&self) -> i64 {
        self.0.now_unix_seconds()
    }
}

struct RunOutput {
    success: bool,
    stdout: String,
    stderr: String,
}

impl RunOutput {
    fn json(&self) -> Value {
        serde_json::from_str(self.stdout.trim()).unwrap_or(Value::Null)
    }
}

fn cli(args: &[String]) -> RunOutput {
    let output = Command::new(env!("CARGO_BIN_EXE_impkeeper"))
        .args(args)
        .output()
        .expect("launch impkeeper");
    RunOutput {
        success: output.status.success(),
        stdout: String::from_utf8_lossy(&output.stdout).to_string(),
        stderr: String::from_utf8_lossy(&output.stderr).to_string(),
    }
}

fn copy_fixture_project(name: &str, dest: &Path) {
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
    let source = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/mvp")
        .join(name);
    copy_dir(&source, dest);
}

fn project_root(dir: &Path) -> PathBuf {
    let root = dir.join(PROJECT);
    fs::create_dir_all(&root).expect("project root");
    copy_fixture_project("project-a", &root);
    root
}

fn create_vault(dir: &Path) -> (PathBuf, PathBuf) {
    let vault_path = dir.join("provider.vault");
    let passphrase_path = dir.join("provider.passphrase");
    fs::write(&passphrase_path, format!("{PASSPHRASE}\n")).expect("passphrase file");
    let clock: Arc<dyn Clock> = Arc::new(TestClock(Arc::new(FixedClock::new(1_000))));
    let mut random = DeterministicRandom::new(11);
    let kdf = KdfParams::fixture(&mut random).expect("kdf fixture");
    let mut vault = Vault::create(
        &vault_path,
        PASSPHRASE.as_bytes(),
        &mut random,
        clock,
        kdf,
        UnlockMode::Manual,
    )
    .expect("vault create");
    vault
        .put_secret(
            PROJECT,
            CREDENTIAL_REF,
            "api_key",
            "CLI credential",
            SECRET.as_bytes(),
        )
        .expect("put secret");
    (vault_path, passphrase_path)
}

fn create_registry(dir: &Path, consent: Consent) -> PathBuf {
    let path = dir.join("capability.sqlite");
    let clock: Arc<dyn Clock> = Arc::new(TestClock(Arc::new(FixedClock::new(1_000))));
    let registry = CapabilityRegistry::open(&path, clock).expect("registry open");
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
                capabilities: ModelCapabilities {
                    streaming: true,
                    tools: true,
                    modalities: vec![Modality::Text],
                    ..ModelCapabilities::default()
                },
            }]),
        )
        .expect("apply refresh");
    let decision = match consent {
        Consent::Enabled => Some(ConsentDecision::Enabled),
        Consent::Disabled => Some(ConsentDecision::Declined),
        Consent::Missing => None,
    };
    if let Some(decision) = decision {
        registry
            .decide_consent(
                ProviderKind::OpenAiCompatible,
                ACCOUNT,
                MODEL,
                MODEL_VERSION,
                decision,
            )
            .expect("decide consent");
    }
    path
}

fn grant(port: u16, id: &str, one_time: bool) -> Grant {
    Grant {
        id: id.to_string(),
        credential_ref: CREDENTIAL_REF.to_string(),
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
        one_time,
        approval_id: None,
        created_at: 1_000,
        revoked: false,
        consumed: false,
    }
}

struct RouteFixture {
    route_file: PathBuf,
    vault_file: PathBuf,
    passphrase_file: PathBuf,
    grant_store_file: PathBuf,
    broker_audit_db: PathBuf,
    capability_db: PathBuf,
    ca_file: PathBuf,
}

fn prepare_route_fixture(
    dir: &Path,
    port: u16,
    cert_pem: &str,
    consent: Consent,
    grant_one_time: Option<bool>,
) -> RouteFixture {
    let (vault_file, passphrase_file) = create_vault(dir);
    let capability_db = create_registry(dir, consent);
    let grant_store_file = dir.join("grants.sqlite");
    let broker_audit_db = dir.join("broker-audit.sqlite");
    let ca_file = dir.join("provider-ca.pem");
    fs::write(&ca_file, cert_pem).expect("ca file");
    let route_file = dir.join("provider-route.json");
    let route = json!({
        "version": 1,
        "provider": "openai_compatible",
        "base_url": format!("https://localhost:{port}/v1"),
        "model": MODEL,
        "model_version": MODEL_VERSION,
        "account_id": ACCOUNT,
        "credential_ref": CREDENTIAL_REF,
        "vault_file": vault_file,
        "vault_passphrase_file": passphrase_file,
        "grant_store_file": grant_store_file,
        "broker_audit_db": broker_audit_db,
        "capability_db": capability_db,
        "ca_certificate_file": ca_file,
    });
    fs::write(&route_file, serde_json::to_vec(&route).unwrap()).expect("route file");
    if let Some(one_time) = grant_one_time {
        let store = GrantStore::open(&grant_store_file).expect("grant store");
        store
            .insert(&grant(port, "grant-cli", one_time))
            .expect("grant");
    }
    RouteFixture {
        route_file,
        vault_file,
        passphrase_file,
        grant_store_file,
        broker_audit_db,
        capability_db,
        ca_file,
    }
}

struct TlsFixtureServer {
    port: u16,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<Vec<Value>>>,
}

fn start_tls_server(responses: Vec<&[u8]>) -> (TlsFixtureServer, String) {
    let responses: Vec<_> = responses.into_iter().map(<[u8]>::to_vec).collect();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind TLS fixture");
    let port = listener.local_addr().expect("fixture addr").port();
    listener
        .set_nonblocking(true)
        .expect("nonblocking listener");
    let issued =
        rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).expect("TLS certificate");
    let cert_pem = issued.cert.pem();
    let cert_der = issued.cert.der().clone();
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
    let stop = Arc::new(AtomicBool::new(false));
    let stop_thread = Arc::clone(&stop);
    let handle = thread::spawn(move || {
        let mut captured = Vec::new();
        let mut next = 0usize;
        let deadline = Instant::now() + Duration::from_secs(20);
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
                        if let Some(size) =
                            line.to_ascii_lowercase().strip_prefix("content-length:")
                        {
                            length = size.trim().parse::<usize>().unwrap_or(0);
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
                    captured.push(serde_json::from_slice(&body).unwrap_or(Value::Null));
                    let tls = stream.get_mut();
                    match responses.get(next) {
                        Some(reply) => {
                            next += 1;
                            let _ = tls.write_all(
                                b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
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
        captured
    });
    (
        TlsFixtureServer {
            port,
            stop,
            handle: Some(handle),
        },
        cert_pem,
    )
}

impl TlsFixtureServer {
    fn finish(mut self) -> Vec<Value> {
        self.stop.store(true, Ordering::SeqCst);
        self.handle
            .take()
            .expect("handle")
            .join()
            .expect("server thread")
    }
}

fn run_route_args(db: &Path, root: &Path, route: &Path) -> Vec<String> {
    vec![
        "run".into(),
        "--db".into(),
        db.display().to_string(),
        "--project".into(),
        PROJECT.into(),
        "--task".into(),
        TASK.into(),
        "--goal".into(),
        GOAL.into(),
        "--project-root".into(),
        root.display().to_string(),
        "--report".into(),
        "reports/test-report.json".into(),
        "--provider-route".into(),
        route.display().to_string(),
        "--owner".into(),
        "cli-runner".into(),
        "--approve-read".into(),
    ]
}

fn assert_secret_absent(label: &str, bytes: &[u8]) {
    for secret in [SECRET, PASSPHRASE] {
        assert!(
            !bytes
                .windows(secret.len())
                .any(|window| window == secret.as_bytes()),
            "{label} leaked a configured secret"
        );
    }
}

fn assert_file_and_wal_clean(label: &str, path: &Path) {
    for suffix in ["", "-wal", "-shm"] {
        let candidate = format!("{}{}", path.display(), suffix);
        if let Ok(bytes) = fs::read(&candidate) {
            assert_secret_absent(&format!("{label} {candidate}"), &bytes);
        }
    }
}

fn grant_file_value(port: u16) -> Value {
    serde_json::to_value(grant(port, "grant-cli", false)).expect("grant json")
}

#[test]
fn broker_grant_command_adds_lists_revokes_and_refuses_invalid_input() {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = dir.path().join("grants.sqlite");
    let audit_db = dir.path().join("audit.sqlite");
    let grant_path = dir.path().join("grant.json");
    fs::write(
        &grant_path,
        serde_json::to_vec(&grant_file_value(8443)).unwrap(),
    )
    .expect("grant file");
    let base = |action: &[&str]| -> Vec<String> {
        let mut args = vec![
            "broker-grant".to_string(),
            "--store".into(),
            store.display().to_string(),
            "--audit-db".into(),
            audit_db.display().to_string(),
        ];
        args.extend(action.iter().map(|value| value.to_string()));
        args
    };

    let added = cli(&base(&["--add", &grant_path.display().to_string()]));
    assert!(
        added.success,
        "add failed: stdout={} stderr={}",
        added.stdout, added.stderr
    );
    let added_json = added.json();
    assert_eq!(added_json["grant"]["id"], "grant-cli");
    assert_eq!(added_json["grant"]["one_time"], false);

    let listed = cli(&base(&["--list"]));
    assert!(listed.success, "list failed: {}", listed.stderr);
    let listed_json = listed.json();
    let grants = listed_json["grants"].as_array().expect("grants array");
    assert_eq!(grants.len(), 1);
    assert_eq!(grants[0]["id"], "grant-cli");
    assert_eq!(grants[0]["revoked"], false);

    let duplicate = cli(&base(&["--add", &grant_path.display().to_string()]));
    assert!(!duplicate.success);
    assert!(duplicate.stderr.contains("already exists"));

    let unknown_field = dir.path().join("unknown.json");
    let mut value = grant_file_value(8443);
    value["extra"] = json!(true);
    fs::write(&unknown_field, serde_json::to_vec(&value).unwrap()).unwrap();
    let refused_unknown = cli(&base(&["--add", &unknown_field.display().to_string()]));
    assert!(!refused_unknown.success);

    let mut invalid_target = grant_file_value(8443);
    invalid_target["target"]["allowed_hosts"] = json!([]);
    let invalid_path = dir.path().join("invalid-target.json");
    fs::write(&invalid_path, serde_json::to_vec(&invalid_target).unwrap()).unwrap();
    let refused_target = cli(&base(&["--add", &invalid_path.display().to_string()]));
    assert!(!refused_target.success);

    let symlink_path = dir.path().join("grant-link.json");
    std::os::unix::fs::symlink(&grant_path, &symlink_path).expect("symlink");
    let refused_symlink = cli(&base(&["--add", &symlink_path.display().to_string()]));
    assert!(!refused_symlink.success);

    let oversized = dir.path().join("oversized.json");
    fs::write(&oversized, " ".repeat(17 * 1024)).unwrap();
    let refused_oversized = cli(&base(&["--add", &oversized.display().to_string()]));
    assert!(!refused_oversized.success);

    assert!(!cli(&base(&[])).success);
    assert!(!cli(&base(&["--revoke", "grant-cli", "--list"])).success);
    assert!(!cli(&base(&["--revoke", "missing-grant"])).success);

    let revoked = cli(&base(&["--revoke", "grant-cli"]));
    assert!(revoked.success, "revoke failed: {}", revoked.stderr);
    assert_eq!(revoked.json()["revoked"], "grant-cli");
    let listed = cli(&base(&["--list"]));
    assert_eq!(listed.json()["grants"][0]["revoked"], true);

    let audit = AuditLog::open(&audit_db, Arc::new(SystemClock)).expect("audit");
    let entries = audit.verify_chain().expect("audit chain");
    let actions: Vec<&str> = entries.iter().map(|entry| entry.action.as_str()).collect();
    assert_eq!(actions, vec!["grant_created", "grant_revoked"]);
    for entry in &entries {
        assert_eq!(entry.detail["grant_id"], "grant-cli");
        let text = serde_json::to_string(entry).unwrap();
        assert_secret_absent("grant audit", text.as_bytes());
    }
}

#[test]
fn run_provider_route_completes_with_broker_credentials_over_tls() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db = dir.path().join("cli.sqlite");
    let root = project_root(dir.path());
    let echoing_citation = std::str::from_utf8(CITATION_TURN).unwrap().replace(
        "wp04-citation-turn",
        &format!("wp04-citation-turn-{SECRET}"),
    );
    assert!(
        echoing_citation.contains(SECRET),
        "TLS fixture must echo the key"
    );
    let (server, cert_pem) = start_tls_server(vec![TOOL_TURN, echoing_citation.as_bytes()]);
    let fixture = prepare_route_fixture(
        dir.path(),
        server.port,
        &cert_pem,
        Consent::Enabled,
        Some(false),
    );
    let out = cli(&run_route_args(&db, &root, &fixture.route_file));
    let requests = server.finish();

    assert_secret_absent("stdout", out.stdout.as_bytes());
    assert_secret_absent("stderr", out.stderr.as_bytes());
    assert!(
        out.success,
        "run failed: stdout={} stderr={}",
        out.stdout, out.stderr
    );
    let value = out.json();
    assert_eq!(value["contract_version"], 35);
    assert_eq!(value["project_id"], PROJECT);
    assert_eq!(value["task_id"], TASK);
    assert_eq!(value["outcome"], "completed");
    assert_eq!(value["status"], "completed");
    assert_eq!(value["answer"], ANSWER);
    assert_eq!(value["task_version"], 6);
    assert_eq!(value["checkpoints"], 3);
    assert_eq!(value["checkpoint_version"], 3);
    assert_eq!(value["journal_state"], "confirmed");
    assert_eq!(value["provider_turns"], 2);
    assert_eq!(value["tool_dispatched"], true);
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[0]["stream"], true);
    assert_eq!(requests[1]["stream"], true);
    assert_file_and_wal_clean("orchestrator db", &db);
    assert_file_and_wal_clean("broker audit", &fixture.broker_audit_db);
    let audit = AuditLog::open_existing(&fixture.broker_audit_db, Arc::new(SystemClock)).unwrap();
    assert_secret_absent(
        "verified broker audit export",
        &audit.export_verified().unwrap(),
    );
    assert_eq!(
        audit
            .verify_chain()
            .unwrap()
            .iter()
            .filter(|row| row.action == "credential_use"
                && row.outcome == "allowed"
                && row.target == "localhost")
            .count(),
        2
    );
    assert_file_and_wal_clean("grant store", &fixture.grant_store_file);
    assert_file_and_wal_clean("vault", &fixture.vault_file);
    assert_file_and_wal_clean("capability db", &fixture.capability_db);
    let grants = GrantStore::open(&fixture.grant_store_file)
        .unwrap()
        .list()
        .unwrap();
    assert!(!grants[0].consumed, "non-one-time grant stays unconsumed");
}

#[test]
fn run_provider_route_refuses_invalid_inputs_before_database_open() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = project_root(dir.path());
    let (server, cert_pem) = start_tls_server(vec![]);
    let port = server.port;
    let fixture = prepare_route_fixture(dir.path(), port, &cert_pem, Consent::Enabled, Some(true));
    let db = dir.path().join("must-not-exist.sqlite");
    let baseline = fs::read_to_string(&fixture.route_file).unwrap();

    let run_with = |route: &Path, extra: &[String]| -> RunOutput {
        let mut args = run_route_args(&db, &root, route);
        args.extend(extra.iter().cloned());
        cli(&args)
    };
    let assert_refused = |out: &RunOutput, expected: &str| {
        assert!(!out.success, "expected refusal, stdout={}", out.stdout);
        assert!(
            out.stderr.contains(expected),
            "stderr {:?} lacks {expected:?}",
            out.stderr
        );
        assert!(
            !db.exists(),
            "database must not be created for invalid input: {}",
            out.stderr
        );
    };

    // Missing route file and a directory are route-file errors.
    let missing = dir.path().join("missing-route.json");
    assert_refused(&run_with(&missing, &[]), "provider_route");
    assert_refused(&run_with(dir.path(), &[]), "provider_route");

    // Neither route file nor the loopback trio.
    let mut neither = run_route_args(&db, &root, &fixture.route_file);
    let route_flag = neither
        .iter()
        .position(|arg| arg == "--provider-route")
        .expect("route flag");
    neither.drain(route_flag..route_flag + 2);
    assert_refused(&cli(&neither), "provider_route");

    // Route file combined with the loopback trio.
    let mut combined = run_route_args(&db, &root, &fixture.route_file);
    combined.extend([
        "--base-url".to_string(),
        "http://127.0.0.1:1".to_string(),
        "--model".to_string(),
        MODEL.to_string(),
        "--model-version".to_string(),
        MODEL_VERSION.to_string(),
    ]);
    assert_refused(&cli(&combined), "provider_route");

    // Invalid route file shapes: unknown key, wrong version, wrong provider, bad fields.
    let mut cases: Vec<(String, &'static str)> = Vec::new();
    let mut unknown = serde_json::from_str::<Value>(&baseline).unwrap();
    unknown["extra"] = json!(1);
    cases.push((unknown.to_string(), "provider_route"));
    let mut version = serde_json::from_str::<Value>(&baseline).unwrap();
    version["version"] = json!(2);
    cases.push((version.to_string(), "provider_route"));
    let mut provider = serde_json::from_str::<Value>(&baseline).unwrap();
    provider["provider"] = json!("anthropic");
    cases.push((provider.to_string(), "provider_route"));
    let mut http_url = serde_json::from_str::<Value>(&baseline).unwrap();
    http_url["base_url"] = json!(format!("http://localhost:{port}/v1"));
    cases.push((http_url.to_string(), "invalid run input: base_url"));
    let mut bad_account = serde_json::from_str::<Value>(&baseline).unwrap();
    bad_account["account_id"] = json!("bad account");
    cases.push((bad_account.to_string(), "invalid run input: provider_auth"));
    let mut missing_cap = serde_json::from_str::<Value>(&baseline).unwrap();
    missing_cap["capability_db"] = json!(dir.path().join("absent-capability.sqlite"));
    cases.push((missing_cap.to_string(), "provider_route"));
    let mut colliding = serde_json::from_str::<Value>(&baseline).unwrap();
    colliding["grant_store_file"] = colliding["broker_audit_db"].clone();
    cases.push((colliding.to_string(), "provider_route"));
    for (index, (body, expected)) in cases.iter().enumerate() {
        let path = dir.path().join(format!("route-case-{index}.json"));
        fs::write(&path, body).unwrap();
        assert_refused(&run_with(&path, &[]), expected);
    }

    // Malformed JSON, bad credential_ref and a route-vs-database collision.
    let malformed = dir.path().join("malformed-route.json");
    fs::write(&malformed, "{ not json").unwrap();
    assert_refused(&run_with(&malformed, &[]), "provider_route");
    let mut bad_credential = serde_json::from_str::<Value>(&baseline).unwrap();
    bad_credential["credential_ref"] = json!("bad ref");
    let bad_credential_path = dir.path().join("bad-credential-route.json");
    fs::write(&bad_credential_path, bad_credential.to_string()).unwrap();
    assert_refused(
        &run_with(&bad_credential_path, &[]),
        "invalid run input: provider_auth",
    );
    let mut db_collision = serde_json::from_str::<Value>(&baseline).unwrap();
    db_collision["grant_store_file"] = json!(db);
    let db_collision_path = dir.path().join("db-collision-route.json");
    fs::write(&db_collision_path, db_collision.to_string()).unwrap();
    assert_refused(&run_with(&db_collision_path, &[]), "provider_route");

    // Symlinked route and CA files are refused.
    let route_link = dir.path().join("route-link.json");
    std::os::unix::fs::symlink(&fixture.route_file, &route_link).unwrap();
    assert_refused(&run_with(&route_link, &[]), "provider_route");
    let ca_link = dir.path().join("ca-link.pem");
    std::os::unix::fs::symlink(&fixture.ca_file, &ca_link).unwrap();
    let mut linked_ca = serde_json::from_str::<Value>(&baseline).unwrap();
    linked_ca["ca_certificate_file"] = json!(ca_link);
    let linked_ca_path = dir.path().join("route-linked-ca.json");
    fs::write(&linked_ca_path, linked_ca.to_string()).unwrap();
    assert_refused(&run_with(&linked_ca_path, &[]), "provider_route");

    // Oversized route file.
    let oversized = dir.path().join("oversized-route.json");
    fs::write(&oversized, " ".repeat(17 * 1024)).unwrap();
    assert_refused(&run_with(&oversized, &[]), "provider_route");

    // Missing/symlinked operator files and malformed passphrase or vault files.
    let vault_link = dir.path().join("vault-link.syn");
    std::os::unix::fs::symlink(&fixture.vault_file, &vault_link).unwrap();
    let capability_link = dir.path().join("cap-link.sqlite");
    std::os::unix::fs::symlink(&fixture.capability_db, &capability_link).unwrap();
    let file_cases: Vec<(&str, Value)> = vec![
        ("symlinked-vault", json!({"vault_file": vault_link})),
        (
            "missing-passphrase",
            json!({"vault_passphrase_file": dir.path().join("no-passphrase-file")}),
        ),
        (
            "symlinked-capability",
            json!({"capability_db": capability_link}),
        ),
    ];
    for (label, patch) in file_cases {
        let mut value = serde_json::from_str::<Value>(&baseline).unwrap();
        for (key, replacement) in patch.as_object().unwrap() {
            value[key.as_str()] = replacement.clone();
        }
        let path = dir.path().join(format!("{label}-route.json"));
        fs::write(&path, value.to_string()).unwrap();
        assert_refused(&run_with(&path, &[]), "provider_route");
    }
    let malformed_vault = dir.path().join("malformed-vault.syn");
    fs::write(&malformed_vault, "not a vault document").unwrap();
    let mut malformed_vault_route = serde_json::from_str::<Value>(&baseline).unwrap();
    malformed_vault_route["vault_file"] = json!(malformed_vault);
    let malformed_vault_path = dir.path().join("malformed-vault-route.json");
    fs::write(&malformed_vault_path, malformed_vault_route.to_string()).unwrap();
    let malformed_vault_out = run_with(&malformed_vault_path, &[]);
    assert!(!malformed_vault_out.success);
    assert!(
        malformed_vault_out.stderr.contains("vault open failed"),
        "stderr={}",
        malformed_vault_out.stderr
    );
    assert!(!db.exists());
    for (label, content) in [
        ("control-passphrase", format!("{PASSPHRASE}\u{0001}\n")),
        ("oversized-passphrase", "p".repeat(600)),
    ] {
        let pass_path = dir.path().join(format!("{label}.txt"));
        fs::write(&pass_path, content).unwrap();
        let mut value = serde_json::from_str::<Value>(&baseline).unwrap();
        value["vault_passphrase_file"] = json!(pass_path);
        let route_path = dir.path().join(format!("{label}-route.json"));
        fs::write(&route_path, value.to_string()).unwrap();
        assert_refused(&run_with(&route_path, &[]), "provider_route");
    }

    // Wrong passphrase fails closed without opening the orchestrator database.
    fs::write(&fixture.passphrase_file, "wrong-passphrase-value").unwrap();
    let wrong = run_with(&fixture.route_file, &[]);
    assert!(!wrong.success);
    assert!(
        wrong.stderr.contains("vault unlock failed"),
        "stderr={}",
        wrong.stderr
    );
    assert!(
        !db.exists(),
        "database must not be created on wrong passphrase"
    );
    let grants = GrantStore::open(&fixture.grant_store_file)
        .unwrap()
        .list()
        .unwrap();
    assert!(!grants.is_empty() && !grants.iter().any(|grant| grant.consumed));
    fs::write(&fixture.passphrase_file, format!("{PASSPHRASE}\n")).unwrap();

    let requests = server.finish();
    assert!(requests.is_empty(), "no provider request may be sent");
    drop(fixture.vault_file);
    drop(fixture.passphrase_file);
    drop(fixture.grant_store_file);
    drop(fixture.broker_audit_db);
    drop(fixture.capability_db);
}

#[test]
fn run_provider_route_enforces_registry_consent_without_http_or_grant_spend() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db = dir.path().join("cli.sqlite");
    let root = project_root(dir.path());
    let (server, cert_pem) = start_tls_server(vec![]);
    let fixture = prepare_route_fixture(
        dir.path(),
        server.port,
        &cert_pem,
        Consent::Missing,
        Some(true),
    );
    let out = cli(&run_route_args(&db, &root, &fixture.route_file));
    let requests = server.finish();

    assert!(
        out.success,
        "run exits zero for a failed outcome: stdout={} stderr={}",
        out.stdout, out.stderr
    );
    let value = out.json();
    assert_eq!(value["outcome"], "failed");
    assert_eq!(value["reason"], "consent_required");
    assert_eq!(value["provider_turns"], 1);
    assert_eq!(value["journal_state"], Value::Null);
    assert!(
        requests.is_empty(),
        "consent denial must send no HTTP request"
    );
    let grants = GrantStore::open(&fixture.grant_store_file)
        .unwrap()
        .list()
        .unwrap();
    assert_eq!(grants.len(), 1);
    assert!(
        !grants[0].consumed,
        "consent denial must not consume a one-time grant"
    );
    assert_secret_absent("stdout", out.stdout.as_bytes());
    assert_file_and_wal_clean("broker audit", &fixture.broker_audit_db);
}

#[test]
fn serve_provider_route_completes_seeded_task_in_one_tick() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db = dir.path().join("cli.sqlite");
    let root = project_root(dir.path());
    let (server, cert_pem) = start_tls_server(vec![TOOL_TURN, CITATION_TURN]);
    let fixture = prepare_route_fixture(
        dir.path(),
        server.port,
        &cert_pem,
        Consent::Enabled,
        Some(false),
    );
    let args = vec![
        "serve".to_string(),
        "--db".into(),
        db.display().to_string(),
        "--project".into(),
        PROJECT.into(),
        "--project-root".into(),
        root.display().to_string(),
        "--report".into(),
        "reports/test-report.json".into(),
        "--provider-route".into(),
        fixture.route_file.display().to_string(),
        "--task".into(),
        TASK.into(),
        "--goal".into(),
        GOAL.into(),
        "--max-ticks".into(),
        "1".into(),
        "--approve-read".into(),
        "--owner".into(),
        "cli-serve".into(),
    ];
    let out = cli(&args);
    let requests = server.finish();
    assert!(
        out.success,
        "serve failed: stdout={} stderr={}",
        out.stdout, out.stderr
    );
    let lines: Vec<&str> = out
        .stdout
        .lines()
        .filter(|line| !line.trim().is_empty())
        .collect();
    assert_eq!(lines.len(), 2, "one tick and one summary line: {lines:?}");
    let tick: Value = serde_json::from_str(lines[0]).expect("tick json");
    let summary: Value = serde_json::from_str(lines[1]).expect("summary json");
    assert_eq!(tick["contract_version"], 35);
    assert_eq!(tick["kind"], "ran");
    assert_eq!(tick["runner"]["contract_version"], 35);
    assert_eq!(tick["runner"]["outcome"], "completed");
    assert_eq!(tick["runner"]["answer"], ANSWER);
    assert_eq!(summary["contract_version"], 35);
    assert_eq!(summary["stop_reason"], "tick_limit");
    assert_eq!(summary["ticks"], 1);
    assert_eq!(summary["completed"], 1);
    assert_eq!(requests.len(), 2);
    assert_secret_absent("serve stdout", out.stdout.as_bytes());
    assert_secret_absent("serve stderr", out.stderr.as_bytes());
    assert_file_and_wal_clean("orchestrator db", &db);
    assert_file_and_wal_clean("broker audit", &fixture.broker_audit_db);
}

fn assert_value_absent(label: &str, bytes: &[u8], value: &str) {
    assert!(
        !bytes
            .windows(value.len())
            .any(|window| window == value.as_bytes()),
        "{label} leaked a configured secret"
    );
}

#[test]
fn run_provider_route_refuses_declined_consent_without_http_or_grant_spend() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db = dir.path().join("cli.sqlite");
    let root = project_root(dir.path());
    let (server, cert_pem) = start_tls_server(vec![]);
    let fixture = prepare_route_fixture(
        dir.path(),
        server.port,
        &cert_pem,
        Consent::Disabled,
        Some(true),
    );
    let out = cli(&run_route_args(&db, &root, &fixture.route_file));
    let requests = server.finish();

    assert!(
        out.success,
        "run exits zero for a failed outcome: stdout={} stderr={}",
        out.stdout, out.stderr
    );
    let value = out.json();
    assert_eq!(value["outcome"], "failed");
    assert_eq!(value["reason"], "consent_required");
    assert_eq!(value["provider_turns"], 1);
    assert_eq!(value["journal_state"], Value::Null);
    assert!(
        requests.is_empty(),
        "declined consent must send no HTTP request"
    );
    let grants = GrantStore::open(&fixture.grant_store_file)
        .unwrap()
        .list()
        .unwrap();
    assert_eq!(grants.len(), 1);
    assert!(!grants[0].consumed);
    assert_secret_absent("stdout", out.stdout.as_bytes());
    assert_file_and_wal_clean("broker audit", &fixture.broker_audit_db);
}

#[test]
fn serve_provider_route_refuses_invalid_inputs_before_store_open() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = project_root(dir.path());
    let (server, cert_pem) = start_tls_server(vec![]);
    let fixture = prepare_route_fixture(dir.path(), server.port, &cert_pem, Consent::Enabled, None);
    let db = dir.path().join("must-not-exist.sqlite");
    let base = |route: Option<&Path>, owner: &str| -> Vec<String> {
        let mut args: Vec<String> = vec![
            "serve".into(),
            "--db".into(),
            db.display().to_string(),
            "--project".into(),
            PROJECT.into(),
            "--project-root".into(),
            root.display().to_string(),
            "--report".into(),
            "reports/test-report.json".into(),
            "--owner".into(),
            owner.into(),
            "--max-ticks".into(),
            "1".into(),
        ];
        if let Some(route) = route {
            args.push("--provider-route".into());
            args.push(route.display().to_string());
        }
        args
    };
    let assert_refused = |out: &RunOutput, expected: &str| {
        assert!(!out.success, "expected refusal, stdout={}", out.stdout);
        assert!(
            out.stderr.contains(expected),
            "stderr {:?} lacks {expected:?}",
            out.stderr
        );
        assert!(!db.exists(), "database must not be created");
    };

    // Neither route file nor the loopback trio.
    assert_refused(&cli(&base(None, "cli-serve")), "provider_route");
    // Route file combined with the loopback trio.
    let mut combined = base(Some(&fixture.route_file), "cli-serve");
    combined.extend([
        "--base-url".to_string(),
        "http://127.0.0.1:1".to_string(),
        "--model".to_string(),
        MODEL.to_string(),
        "--model-version".to_string(),
        MODEL_VERSION.to_string(),
    ]);
    assert_refused(&cli(&combined), "provider_route");
    // Invalid route field before any store opens.
    let baseline = fs::read_to_string(&fixture.route_file).unwrap();
    let mut bad_url = serde_json::from_str::<Value>(&baseline).unwrap();
    bad_url["base_url"] = json!(format!("http://localhost:{}/v1", server.port));
    let bad_url_path = dir.path().join("serve-bad-url.json");
    fs::write(&bad_url_path, bad_url.to_string()).unwrap();
    assert_refused(
        &cli(&base(Some(&bad_url_path), "cli-serve")),
        "invalid service input: base_url",
    );
    // Invalid service field fails before opening or creating any broker store.
    assert_refused(
        &cli(&base(Some(&fixture.route_file), "bad owner")),
        "invalid service input: owner",
    );
    assert!(
        !fixture.grant_store_file.exists() && !fixture.broker_audit_db.exists(),
        "invalid service input must not open broker stores"
    );

    // Product-API path collision with a route store is refused before any open.
    let token_file = dir.path().join("api-enrollment.txt");
    fs::write(&token_file, "api-enrollment-token-123456").unwrap();
    let mut collided = base(Some(&fixture.route_file), "cli-serve");
    collided.extend([
        "--api-addr".to_string(),
        "127.0.0.1:0".to_string(),
        "--api-allowed-origin".to_string(),
        "https://console.example.test".to_string(),
        "--api-audit-db".to_string(),
        fixture.broker_audit_db.display().to_string(),
        "--api-enrollment-token-file".to_string(),
        token_file.display().to_string(),
        "--api-write".to_string(),
    ]);
    assert_refused(&cli(&collided), "invalid service input: provider_route");
    assert!(
        !fixture.broker_audit_db.exists(),
        "colliding API audit path must not open the broker audit database"
    );

    // A Unix socket path colliding with a route store is refused as provider_route.
    let socket_dir = dir.path().join("socket-dir");
    fs::create_dir_all(&socket_dir).unwrap();
    let mut collided_socket = base(Some(&fixture.route_file), "cli-serve");
    collided_socket.extend([
        "--api-unix-socket".to_string(),
        fixture.grant_store_file.display().to_string(),
        "--api-allowed-origin".to_string(),
        "https://console.example.test".to_string(),
        "--api-audit-db".to_string(),
        socket_dir.join("api-audit.db").display().to_string(),
        "--api-enrollment-token-file".to_string(),
        token_file.display().to_string(),
    ]);
    assert_refused(
        &cli(&collided_socket),
        "invalid service input: provider_route",
    );

    let requests = server.finish();
    assert!(requests.is_empty());
}

#[test]
fn serve_provider_route_consent_missing_and_declined_fail_without_http() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = project_root(dir.path());
    let (server, cert_pem) = start_tls_server(vec![]);
    for (label, consent) in [
        ("missing", Consent::Missing),
        ("declined", Consent::Disabled),
    ] {
        let sub = dir.path().join(label);
        fs::create_dir_all(&sub).unwrap();
        let db = sub.join("cli.sqlite");
        let fixture = prepare_route_fixture(&sub, server.port, &cert_pem, consent, Some(true));
        let args = vec![
            "serve".to_string(),
            "--db".into(),
            db.display().to_string(),
            "--project".into(),
            PROJECT.into(),
            "--project-root".into(),
            root.display().to_string(),
            "--report".into(),
            "reports/test-report.json".into(),
            "--provider-route".into(),
            fixture.route_file.display().to_string(),
            "--task".into(),
            TASK.into(),
            "--goal".into(),
            GOAL.into(),
            "--max-ticks".into(),
            "1".into(),
            "--approve-read".into(),
            "--owner".into(),
            "cli-serve".into(),
        ];
        let out = cli(&args);
        assert!(
            out.success,
            "serve exits zero for a failed outcome: stdout={} stderr={}",
            out.stdout, out.stderr
        );
        let lines: Vec<&str> = out
            .stdout
            .lines()
            .filter(|line| !line.trim().is_empty())
            .collect();
        assert_eq!(lines.len(), 2, "one tick and one summary: {lines:?}");
        let tick: Value = serde_json::from_str(lines[0]).unwrap();
        let summary: Value = serde_json::from_str(lines[1]).unwrap();
        assert_eq!(tick["contract_version"], 35);
        assert_eq!(tick["kind"], "ran");
        assert_eq!(tick["runner"]["contract_version"], 35);
        assert_eq!(tick["runner"]["outcome"], "failed");
        assert_eq!(tick["runner"]["reason"], "consent_required");
        assert_eq!(tick["runner"]["provider_turns"], 1);
        assert_eq!(summary["contract_version"], 35);
        assert_eq!(summary["stop_reason"], "tick_limit");
        assert_eq!(summary["failed"], 1);
        let grants = GrantStore::open(&fixture.grant_store_file)
            .unwrap()
            .list()
            .unwrap();
        assert!(!grants.is_empty() && !grants.iter().any(|grant| grant.consumed));
    }
    let requests = server.finish();
    assert!(requests.is_empty());
}

#[test]
fn serve_provider_route_with_api_write_shares_approvals_and_completes_task() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db = dir.path().join("cli.sqlite");
    let root = project_root(dir.path());
    let (server, cert_pem) = start_tls_server(vec![TOOL_TURN, CITATION_TURN]);
    let fixture = prepare_route_fixture(
        dir.path(),
        server.port,
        &cert_pem,
        Consent::Enabled,
        Some(false),
    );
    let token_file = dir.path().join("api-enrollment.txt");
    let api_audit_db = dir.path().join("api-audit.sqlite");
    fs::write(&token_file, "api-enrollment-token-123456").unwrap();
    let args = vec![
        "serve".to_string(),
        "--db".into(),
        db.display().to_string(),
        "--project".into(),
        PROJECT.into(),
        "--project-root".into(),
        root.display().to_string(),
        "--report".into(),
        "reports/test-report.json".into(),
        "--provider-route".into(),
        fixture.route_file.display().to_string(),
        "--task".into(),
        TASK.into(),
        "--goal".into(),
        GOAL.into(),
        "--max-ticks".into(),
        "1".into(),
        "--approve-read".into(),
        "--owner".into(),
        "cli-serve".into(),
        "--api-addr".into(),
        "127.0.0.1:0".into(),
        "--api-allowed-origin".into(),
        "https://console.example.test".into(),
        "--api-audit-db".into(),
        api_audit_db.display().to_string(),
        "--api-enrollment-token-file".into(),
        token_file.display().to_string(),
        "--api-write".into(),
    ];
    let out = cli(&args);
    let requests = server.finish();
    assert!(
        out.success,
        "serve failed: stdout={} stderr={}",
        out.stdout, out.stderr
    );
    let lines: Vec<&str> = out
        .stdout
        .lines()
        .filter(|line| !line.trim().is_empty())
        .collect();
    assert_eq!(lines.len(), 3, "ready line, tick and summary: {lines:?}");
    let ready: Value = serde_json::from_str(lines[0]).unwrap();
    let tick: Value = serde_json::from_str(lines[1]).unwrap();
    let summary: Value = serde_json::from_str(lines[2]).unwrap();
    assert_eq!(ready["contract_version"], 35);
    assert_eq!(ready["kind"], "product_api_ready");
    assert!(ready["address"].as_str().unwrap().starts_with("127.0.0.1:"));
    assert_eq!(tick["contract_version"], 35);
    assert_eq!(tick["kind"], "ran");
    assert_eq!(tick["runner"]["outcome"], "completed");
    assert_eq!(tick["runner"]["answer"], ANSWER);
    assert_eq!(summary["contract_version"], 35);
    assert_eq!(summary["stop_reason"], "tick_limit");
    assert_eq!(summary["completed"], 1);
    assert_eq!(requests.len(), 2);
    assert_secret_absent("stdout", out.stdout.as_bytes());
    assert_secret_absent("stderr", out.stderr.as_bytes());
    for (label, path) in [
        ("orchestrator db", &db),
        ("broker audit", &fixture.broker_audit_db),
        ("api audit", &api_audit_db),
    ] {
        for suffix in ["", "-wal", "-shm"] {
            let candidate = format!("{}{}", path.display(), suffix);
            if let Ok(bytes) = fs::read(&candidate) {
                assert_secret_absent(&format!("{label} {candidate}"), &bytes);
                assert_value_absent(
                    &format!("{label} {candidate}"),
                    &bytes,
                    "api-enrollment-token-123456",
                );
            }
        }
    }
}

const API_ENROLL_TOKEN: &str = "stop-enrollment-token-123456";
const API_ORIGIN: &str = "https://console.example.test";
const GRANT_STORE_CANARY: &str = "WP02_GRANT_STORE_CANARY_7d31";

/// A running `impkeeper serve` with the product API, killed on drop.
struct ApiServe {
    child: std::process::Child,
    stdout: std::sync::mpsc::Receiver<String>,
    address: String,
}

impl Drop for ApiServe {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl ApiServe {
    fn start(dir: &Path, route: &Path, stop_file: &Path, api_audit_db: &Path, write: bool) -> Self {
        let token_file = dir.join("api-enrollment.txt");
        fs::write(&token_file, API_ENROLL_TOKEN).expect("token file");
        let root = project_root(dir);
        let mut command = Command::new(env!("CARGO_BIN_EXE_impkeeper"));
        command
            .arg("serve")
            .arg("--db")
            .arg(dir.join("cli.sqlite"))
            .args(["--project", PROJECT])
            .arg("--project-root")
            .arg(root)
            .args(["--report", "reports/test-report.json"])
            .arg("--provider-route")
            .arg(route)
            .args(["--poll-millis", "20", "--owner", "cli-serve"])
            .arg("--stop-file")
            .arg(stop_file)
            .args(["--api-addr", "127.0.0.1:0"])
            .args(["--api-allowed-origin", API_ORIGIN])
            .arg("--api-audit-db")
            .arg(api_audit_db)
            .arg("--api-enrollment-token-file")
            .arg(token_file)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        if write {
            command.arg("--api-write");
        }
        let mut child = command.spawn().expect("spawn serve");
        let stdout = child.stdout.take().expect("stdout");
        let (tx, rx) = std::sync::mpsc::channel();
        thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                let Ok(line) = line else { break };
                if tx.send(line).is_err() {
                    break;
                }
            }
        });
        let mut serve = Self {
            child,
            stdout: rx,
            address: String::new(),
        };
        let line = serve
            .stdout
            .recv_timeout(Duration::from_secs(30))
            .expect("ready line");
        let ready: Value = serde_json::from_str(&line).expect("ready JSON");
        serve.address = ready["address"].as_str().expect("address").to_string();
        serve
    }

    fn request(&self, method: &str, path: &str, headers: &str, body: &str) -> (u16, String) {
        let mut stream = std::net::TcpStream::connect(&self.address).expect("connect API");
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .expect("read timeout");
        write!(
            stream,
            "{method} {path} HTTP/1.1\r\nHost: localhost\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
        .expect("send request");
        let mut raw = String::new();
        let _ = stream.read_to_string(&mut raw);
        let (head, body) = raw.split_once("\r\n\r\n").expect("HTTP response");
        let status = head
            .split_whitespace()
            .nth(1)
            .and_then(|status| status.parse().ok())
            .expect("status");
        (status, body.to_string())
    }

    /// Enrolls one device and returns its session headers.
    fn enroll(&self) -> String {
        let (status, body) = self.request(
            "POST",
            "/api/v1/auth/enroll",
            &format!("X-Enrollment-Token: {API_ENROLL_TOKEN}\r\nX-Device-Name: test-device\r\n"),
            "",
        );
        assert_eq!(status, 200, "enroll: {body}");
        let value: Value = serde_json::from_str(&body).expect("enroll JSON");
        format!(
            "Origin: {API_ORIGIN}\r\nCookie: impkeeper_session={}\r\nX-CSRF-Token: {}\r\n",
            value["cookie_value"].as_str().expect("cookie"),
            value["csrf_token"].as_str().expect("csrf"),
        )
    }

    /// Requests a graceful stop and returns everything the process printed.
    fn finish(mut self, stop_file: &Path) -> String {
        fs::write(stop_file, "stop").expect("stop file");
        let mut output = String::new();
        while let Ok(line) = self.stdout.recv_timeout(Duration::from_secs(30)) {
            output.push_str(&line);
            output.push('\n');
        }
        let status = self.child.wait().expect("wait serve");
        let mut stderr = String::new();
        self.child
            .stderr
            .take()
            .expect("stderr")
            .read_to_string(&mut stderr)
            .expect("read stderr");
        assert!(status.success(), "serve failed: {output}{stderr}");
        fs::remove_file(stop_file).expect("remove stop file");
        output + &stderr
    }
}

/// `(id, revoked)` rows read without decoding the grant payload, so it also
/// works on a deliberately corrupted store.
fn revoked_flags(store: &Path) -> Vec<(String, bool)> {
    let conn = rusqlite::Connection::open(store).expect("open grant store");
    let mut statement = conn
        .prepare("SELECT id, revoked FROM broker_grants ORDER BY rowid")
        .expect("prepare");
    statement
        .query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)? != 0))
        })
        .expect("query")
        .map(|row| row.expect("row"))
        .collect()
}

fn database_bytes(path: &Path) -> Vec<u8> {
    let mut bytes = fs::read(path).expect("scanned database must exist");
    for suffix in ["-wal", "-journal"] {
        if let Ok(more) = fs::read(format!("{}{suffix}", path.display())) {
            bytes.extend(more);
        }
    }
    bytes
}

fn contains(haystack: &[u8], needle: &str) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle.as_bytes())
}

/// Grant ids of the `grant_revoked` audit rows, in append order.
fn revoked_audit_ids(audit_db: &Path) -> Vec<String> {
    let conn = rusqlite::Connection::open(audit_db).expect("open audit");
    let mut statement = conn
        .prepare("SELECT detail_json FROM audit_log WHERE action = 'grant_revoked' ORDER BY seq")
        .expect("prepare");
    statement
        .query_map([], |row| row.get::<_, String>(0))
        .expect("query")
        .map(|row| {
            let detail: Value = serde_json::from_str(&row.expect("row")).expect("detail JSON");
            detail["grant_id"].as_str().expect("grant id").to_string()
        })
        .collect()
}

/// `(action, outcome, detail)` of every audit row of one route, in order.
fn route_audit_rows(audit_db: &Path, route: &str) -> Vec<(String, String, Value)> {
    let conn = rusqlite::Connection::open(audit_db).expect("open audit");
    let mut statement = conn
        .prepare(
            "SELECT action, outcome, detail_json FROM audit_log WHERE target = ?1 ORDER BY seq",
        )
        .expect("prepare");
    statement
        .query_map([route], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
            ))
        })
        .expect("query")
        .map(|row| {
            let (action, outcome, detail) = row.expect("row");
            let detail = serde_json::from_str(&detail).expect("detail JSON");
            (action, outcome, detail)
        })
        .collect()
}

/// A peer process sharing the grant store: its own broker over the same
/// vault and store, with a worker that makes no outbound call.
fn peer_broker(dir: &Path, fixture: &RouteFixture) -> Broker {
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let vault = Vault::open(&fixture.vault_file, clock.clone()).expect("peer vault");
    let broker = Broker::with_grant_store(
        vault,
        Arc::new(ApprovalStore::new(Box::new(SystemClock))),
        Arc::new(AuditLog::open(&dir.join("peer-audit.sqlite"), clock.clone()).expect("audit")),
        clock,
        Redactor::empty(),
        Arc::new(GrantStore::open(&fixture.grant_store_file).expect("peer grant store")),
    );
    broker
        .unlock_vault(PASSPHRASE.as_bytes())
        .expect("unlock peer vault");
    broker
}

/// Each grant is bound to its own task id (the grant id), so one request
/// can only match that grant.
fn peer_use(broker: &Broker, port: u16, grant_id: &str) -> Result<(), BrokerError> {
    let request = CredentialRequest {
        project_id: PROJECT.into(),
        agent: "synapbench-runner".into(),
        tool: "provider".into(),
        operation: "generate".into(),
        credential_ref: CREDENTIAL_REF.into(),
        task_id: grant_id.into(),
        workflow: None,
        target: BrokerTarget {
            host: "localhost".into(),
            port,
            path: "/v1".into(),
            host_header: "localhost".into(),
            resolved_ip: "localhost".into(),
        },
        redirect_to: None,
        approval_scope: None,
    };
    broker
        .request_credential(&request, &mut |_secret| Ok(Vec::new()))
        .map(|_| ())
}

#[test]
fn serve_product_api_emergency_stop_revokes_temporary_broker_grants() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (server, cert_pem) = start_tls_server(vec![]);
    let fixture = prepare_route_fixture(dir.path(), server.port, &cert_pem, Consent::Enabled, None);
    let store = GrantStore::open(&fixture.grant_store_file).expect("grant store");
    let port = server.port;
    let bound = |id: &str, one_time: bool| Grant {
        task_id: Some(id.to_string()),
        ..grant(port, id, one_time)
    };
    let mut expiring = bound("grant-expiring", false);
    expiring.expires_at = Some(4_000_000_000);
    let mut consumed = bound("grant-consumed", true);
    consumed.consumed = true;
    let mut revoked = bound("grant-revoked", true);
    revoked.revoked = true;
    for item in [
        &bound("grant-one-time", true),
        &expiring,
        &bound("grant-persistent", false),
        &consumed,
        &revoked,
    ] {
        store.insert(item).expect("insert grant");
    }
    let stop_file = dir.path().join("service.stop");
    let api_audit_db = dir.path().join("api-audit.sqlite");
    let flags = |one_time: bool, expiring: bool| {
        let expected: Vec<(String, bool)> = [
            ("grant-one-time", one_time),
            ("grant-expiring", expiring),
            ("grant-persistent", false),
            ("grant-consumed", false),
            ("grant-revoked", true),
        ]
        .map(|(id, revoked)| (id.to_string(), revoked))
        .to_vec();
        assert_eq!(revoked_flags(&fixture.grant_store_file), expected);
    };
    // Positive control: a temporary grant is usable by a peer before the stop.
    let peer = peer_broker(dir.path(), &fixture);
    peer_use(&peer, port, "grant-expiring").expect("usable before the stop");

    // A read-only instance over the same route refuses the stop route.
    let serve = ApiServe::start(
        dir.path(),
        &fixture.route_file,
        &stop_file,
        &api_audit_db,
        false,
    );
    let session = serve.enroll();
    let (status, body) = serve.request("POST", "/api/v1/emergency-stop", &session, "{}");
    assert_eq!((status, body.contains("route_not_allowed")), (403, true));
    serve.finish(&stop_file);
    flags(false, false);

    let serve = ApiServe::start(
        dir.path(),
        &fixture.route_file,
        &stop_file,
        &api_audit_db,
        true,
    );
    // The pairing made on the first instance stays valid; no new token.
    let (status, first) = serve.request("POST", "/api/v1/emergency-stop", &session, "{}");
    assert_eq!(status, 200, "activate: {first}");
    let state: Value = serde_json::from_str(&first).expect("state JSON");
    assert_eq!(state["emergency_stop"]["active"], true);
    flags(true, true);
    for id in ["grant-one-time", "grant-expiring"] {
        let refused = peer_use(&peer, port, id);
        assert!(
            matches!(refused, Err(BrokerError::GrantRevoked)),
            "{id}: {refused:?}"
        );
    }
    peer_use(&peer, port, "grant-persistent").expect("persistent grant stays usable");

    // A repeated activation re-reports the unchanged state.
    let (status, second) = serve.request("POST", "/api/v1/emergency-stop", &session, "{}");
    assert_eq!(status, 200, "repeat: {second}");
    assert_eq!(second, first);

    // A temporary grant created after the stop is not touched by it.
    let mut late = bound("grant-late", false);
    late.expires_at = Some(4_000_000_000);
    store.insert(&late).expect("insert late grant");
    peer_use(&peer, port, "grant-late").expect("late grant usable");

    let release = |version: &Value| {
        let (status, released) = serve.request(
            "POST",
            "/api/v1/emergency-stop/release",
            &session,
            &format!(r#"{{"expected_version":{version},"selected":[]}}"#),
        );
        assert_eq!(status, 200, "release: {released}");
    };
    let report = || {
        let (status, body) = serve.request("GET", "/api/v1/emergency-stop", &session, "");
        assert_eq!(status, 200, "report: {body}");
        let body: Value = serde_json::from_str(&body).expect("report JSON");
        body["emergency_stop"].clone()
    };
    // Release does not give a revoked grant back.
    release(&state["emergency_stop"]["version"]);
    assert!(matches!(
        peer_use(&peer, port, "grant-expiring"),
        Err(BrokerError::GrantRevoked)
    ));

    // An initial activation whose revocation fails still commits the stop,
    // for a listing failure (unreadable row) and for a refused update. Both
    // fail closed with the fixed label and no grant change, also when
    // repeated during the stop, until the store works again.
    let raw = rusqlite::Connection::open(&fixture.grant_store_file).expect("open grant store");
    let mut failures = Vec::new();
    for (label, id, inject, clear) in [
        (
            "listing",
            "grant-listing",
            format!(
                "INSERT INTO broker_grants (id, grant_json)
                 VALUES ('grant-corrupt', '{{\"{GRANT_STORE_CANARY}')"
            ),
            "DELETE FROM broker_grants WHERE id = 'grant-corrupt'",
        ),
        (
            "revocation",
            "grant-revocation",
            format!(
                "CREATE TRIGGER refuse_revoke BEFORE UPDATE OF revoked ON broker_grants
                 BEGIN SELECT RAISE(ABORT, '{GRANT_STORE_CANARY}'); END"
            ),
            "DROP TRIGGER refuse_revoke",
        ),
    ] {
        let mut pending = bound(id, false);
        pending.expires_at = Some(4_000_000_000);
        store.insert(&pending).expect("insert pending grant");
        let released = report();
        assert_eq!(released["active"], false, "{label}");
        raw.execute_batch(&inject).expect("inject the failure");
        assert!(contains(
            &database_bytes(&fixture.grant_store_file),
            GRANT_STORE_CANARY
        ));
        let before = revoked_flags(&fixture.grant_store_file);
        let mut stopped = Value::Null;
        for attempt in ["initial", "repeated"] {
            let (status, failed) = serve.request("POST", "/api/v1/emergency-stop", &session, "{}");
            assert_eq!(
                (status, failed.as_str()),
                (503, r#"{"error":"emergency_stop_grant_revoke_failed"}"#),
                "{label} {attempt}"
            );
            assert_eq!(revoked_flags(&fixture.grant_store_file), before, "{label}");
            let current = report();
            if attempt == "initial" {
                assert_eq!(current["active"], true, "{label}");
                for counter in ["version", "stop_epoch"] {
                    assert_eq!(
                        current[counter].as_u64(),
                        released[counter].as_u64().map(|value| value + 1),
                        "{label} {counter}"
                    );
                }
                stopped = current;
            } else {
                assert_eq!(current, stopped, "{label}");
            }
            failures.push(failed);
        }
        raw.execute_batch(clear).expect("clear the failure");
        let (status, retried) = serve.request("POST", "/api/v1/emergency-stop", &session, "{}");
        assert_eq!(status, 200, "{label} retry: {retried}");
        let retried: Value = serde_json::from_str(&retried).expect("retry JSON");
        assert_eq!(retried["emergency_stop"], stopped, "{label}");
        assert!(matches!(
            peer_use(&peer, port, id),
            Err(BrokerError::GrantRevoked)
        ));
        release(&stopped["version"]);
    }
    let process_output = serve.finish(&stop_file);
    assert!(server.finish().is_empty(), "no provider request");

    // Consumed, already revoked and persistent grants never get a revocation
    // row. A refused update keeps the broker's audit-before-write row, so the
    // two failed attempts and the retry each add one for that grant.
    assert_eq!(
        revoked_audit_ids(&fixture.broker_audit_db),
        [
            "grant-one-time",
            "grant-expiring",
            "grant-late",
            "grant-listing",
            "grant-revocation",
            "grant-revocation",
            "grant-revocation",
        ]
    );
    let allowed = (
        "remote_session".to_string(),
        "allowed".to_string(),
        serde_json::json!({"action": "emergency_stop_activate"}),
    );
    let denied = |reason: &str| {
        (
            "blocked_action".to_string(),
            "denied".to_string(),
            serde_json::json!({"reason": reason}),
        )
    };
    let failed = denied("emergency_stop_grant_revoke_failed");
    let mut expected = vec![
        denied("route_not_allowed"),
        allowed.clone(),
        allowed.clone(),
    ];
    for _ in ["listing", "revocation"] {
        expected.extend([failed.clone(), failed.clone(), allowed.clone()]);
    }
    assert_eq!(
        route_audit_rows(&api_audit_db, "/api/v1/emergency-stop"),
        expected
    );

    // Positive controls: every scanned surface carries its expected marker.
    let api_audit = database_bytes(&api_audit_db);
    assert!(contains(&api_audit, "emergency_stop_activate"));
    let broker_audit = database_bytes(&fixture.broker_audit_db);
    assert!(contains(&broker_audit, "grant_revoked"));
    assert!(contains(process_output.as_bytes(), "stop_reason"));
    let responses = failures.concat();
    for (label, bytes) in [
        ("failure responses", responses.as_bytes()),
        ("api audit", &api_audit),
        ("broker audit", &broker_audit),
        ("process output", process_output.as_bytes()),
    ] {
        assert!(!contains(bytes, GRANT_STORE_CANARY), "{label} leaked");
    }
}

/// ADR 0166: release repeats the revocation of temporary grants issued up to
/// the activation and refuses while it fails; later grants stay usable.
#[test]
fn serve_product_api_emergency_stop_release_checks_grant_revocation() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (server, cert_pem) = start_tls_server(vec![]);
    let fixture = prepare_route_fixture(dir.path(), server.port, &cert_pem, Consent::Enabled, None);
    let store = GrantStore::open(&fixture.grant_store_file).expect("grant store");
    let port = server.port;
    let temporary = |id: &str, created_at: i64| Grant {
        task_id: Some(id.to_string()),
        expires_at: Some(4_000_000_000),
        created_at,
        ..grant(port, id, false)
    };
    store
        .insert(&temporary("grant-before", 1_000))
        .expect("insert grant");
    let stop_file = dir.path().join("service.stop");
    let api_audit_db = dir.path().join("api-audit.sqlite");
    let peer = peer_broker(dir.path(), &fixture);
    let serve = ApiServe::start(
        dir.path(),
        &fixture.route_file,
        &stop_file,
        &api_audit_db,
        true,
    );
    let session = serve.enroll();

    let raw = rusqlite::Connection::open(&fixture.grant_store_file).expect("open grant store");
    raw.execute_batch(
        "CREATE TRIGGER refuse_revoke BEFORE UPDATE OF revoked ON broker_grants
         BEGIN SELECT RAISE(ABORT, 'refused'); END",
    )
    .expect("inject the failure");
    let (status, failed) = serve.request("POST", "/api/v1/emergency-stop", &session, "{}");
    assert_eq!(status, 503, "activate: {failed}");
    let report = || {
        let (status, body) = serve.request("GET", "/api/v1/emergency-stop", &session, "");
        assert_eq!(status, 200, "report: {body}");
        let body: Value = serde_json::from_str(&body).expect("report JSON");
        body["emergency_stop"].clone()
    };
    let stopped = report();
    assert_eq!(stopped["active"], true);
    let release = |version: u64| {
        serve.request(
            "POST",
            "/api/v1/emergency-stop/release",
            &session,
            &format!(r#"{{"expected_version":{version},"selected":[]}}"#),
        )
    };
    let version = stopped["version"].as_u64().expect("version");
    let activated_at = stopped["activated_at"].as_i64().expect("activated_at");
    let (status, refused) = release(version);
    assert_eq!(
        (status, refused.as_str()),
        (503, r#"{"error":"emergency_stop_grant_revoke_failed"}"#)
    );
    assert_eq!(report(), stopped, "a refused release changes no stop state");

    // The boundary second belongs to the stop, a later second does not, and a
    // future date proves nothing.
    for (id, created_at) in [
        ("grant-boundary", activated_at),
        ("grant-after", activated_at + 1),
        ("grant-future", 3_000_000_000),
    ] {
        store
            .insert(&temporary(id, created_at))
            .expect("insert grant");
    }
    raw.execute_batch("DROP TRIGGER refuse_revoke")
        .expect("clear the failure");
    let untouched = revoked_flags(&fixture.grant_store_file);
    let (status, stale) = release(version + 1);
    assert_eq!(status, 409, "stale release: {stale}");
    assert_eq!(revoked_flags(&fixture.grant_store_file), untouched);
    // `grant-after` must not be future-dated when the release runs.
    while std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_secs()
        <= activated_at as u64 + 1
    {
        thread::sleep(std::time::Duration::from_millis(50));
    }
    let (status, released) = release(version);
    assert_eq!(status, 200, "release: {released}");
    for id in ["grant-before", "grant-boundary", "grant-future"] {
        let refused = peer_use(&peer, port, id);
        assert!(
            matches!(refused, Err(BrokerError::GrantRevoked)),
            "{id}: {refused:?}"
        );
    }
    peer_use(&peer, port, "grant-after").expect("later grant stays usable");
    serve.finish(&stop_file);
    assert!(server.finish().is_empty(), "no provider request");
    assert_eq!(
        route_audit_rows(&api_audit_db, "/api/v1/emergency-stop/release")[0],
        (
            "blocked_action".to_string(),
            "denied".to_string(),
            serde_json::json!({"reason": "emergency_stop_grant_revoke_failed"}),
        )
    );
}
