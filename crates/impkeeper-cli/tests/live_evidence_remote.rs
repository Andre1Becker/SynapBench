//! WP15 MVP items 2 and 3 fixture proof: runs `scripts/mvp/live-remote.sh`
//! and `scripts/mvp/live-remote-client.sh` unchanged against the loopback TLS
//! rule-enforcing provider and checks the negative cases fail closed. Every
//! secret is synthetic; this is fixture evidence only, never live evidence,
//! and the browser UI interaction stays an owner manual step.

mod support;

use std::fs;
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use support::loopback_provider::{Profile, refusals, route_file, start, start_rate_limited, tls};

const PASSPHRASE: &str = "fixture-tool-loop-passphrase";
const SYNTHETIC_SECRET: &str = "synthetic-deepseek-api-secret-4b7e";
const SERVER_OK_CHECKS: usize = 11;
const CLIENT_OK_CHECKS: usize = 10;
const STORE_FIELDS: [&str; 6] = [
    "vault_file",
    "vault_passphrase_file",
    "grant_store_file",
    "broker_audit_db",
    "capability_db",
    "ca_certificate_file",
];

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("repository root")
        .to_path_buf()
}

fn free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind free port");
    listener.local_addr().expect("free port addr").port()
}

fn store_snapshot(route: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let value: Value =
        serde_json::from_slice(&fs::read(route).expect("route")).expect("route json");
    let mut snapshot = Vec::new();
    for field in STORE_FIELDS {
        let Some(path) = value[field].as_str() else {
            continue;
        };
        let path = PathBuf::from(path);
        if path.is_file() {
            snapshot.push((path.clone(), fs::read(&path).expect("store bytes")));
        }
    }
    snapshot
}

fn find_run_dir(run_root: &Path) -> Option<PathBuf> {
    let entries = fs::read_dir(run_root).ok()?;
    for entry in entries.flatten() {
        if entry.file_type().ok()?.is_dir() && entry.path().join("endpoint.json").is_file() {
            return Some(entry.path());
        }
    }
    None
}

struct ServerRun {
    child: Child,
    run_root: PathBuf,
    out_path: PathBuf,
    err_path: PathBuf,
}

impl ServerRun {
    fn start(repo: &Path, route: &Path, root: &Path, wait_timeout: &str) -> ServerRun {
        let run_root = root.join("live-run");
        let out_path = root.join("server.stdout");
        let err_path = root.join("server.stderr");
        let child = Command::new("bash")
            .arg(repo_root().join("scripts/mvp/live-remote.sh"))
            .env("REPO", repo)
            .env("BIN", env!("CARGO_BIN_EXE_impkeeper"))
            .env("ROUTE_FILE", route)
            .env("RUN_ROOT", &run_root)
            .env("API_ADDR", format!("127.0.0.1:{}", free_port()))
            .env("POLL_MILLIS", "50")
            .env("WAIT_TIMEOUT", wait_timeout)
            .env("STOP_TIMEOUT", "10")
            .env("HOLD_SECONDS", "2")
            .stdout(Stdio::from(
                fs::File::create(&out_path).expect("server stdout file"),
            ))
            .stderr(Stdio::from(
                fs::File::create(&err_path).expect("server stderr file"),
            ))
            .spawn()
            .expect("spawn live-remote script");
        ServerRun {
            child,
            run_root,
            out_path,
            err_path,
        }
    }

    fn wait_run_dir(&mut self, timeout: Duration) -> PathBuf {
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(dir) = find_run_dir(&self.run_root) {
                return dir;
            }
            if let Ok(Some(status)) = self.child.try_wait() {
                panic!(
                    "server script exited before the endpoint file ({status:?}):\nstdout={}\nstderr={}",
                    self.stdout(),
                    self.stderr()
                );
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for the endpoint file under {}\nstderr={}",
                self.run_root.display(),
                self.stderr()
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    fn wait_exit(&mut self, timeout: Duration) -> std::process::ExitStatus {
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(status) = self.child.try_wait().expect("wait server script") {
                return status;
            }
            if Instant::now() >= deadline {
                let _ = self.child.kill();
                let _ = self.child.wait();
                panic!(
                    "server script did not exit within {timeout:?}\nstdout={}\nstderr={}",
                    self.stdout(),
                    self.stderr()
                );
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    fn stdout(&self) -> String {
        fs::read_to_string(&self.out_path).unwrap_or_default()
    }

    fn stderr(&self) -> String {
        fs::read_to_string(&self.err_path).unwrap_or_default()
    }
}

impl Drop for ServerRun {
    fn drop(&mut self) {
        if let Ok(None) = self.child.try_wait() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

fn run_client(endpoint: &Path) -> Output {
    run_client_with_timeout(endpoint, "60")
}

fn run_client_with_timeout(endpoint: &Path, timeout: &str) -> Output {
    Command::new("bash")
        .arg(repo_root().join("scripts/mvp/live-remote-client.sh"))
        .env("ENDPOINT_FILE", endpoint)
        .env("TIMEOUT", timeout)
        .output()
        .expect("launch live-remote-client script")
}

fn ok_lines(text: &str) -> usize {
    text.lines().filter(|line| line.starts_with("ok  ")).count()
}

fn assert_no_secret(label: &str, text: &str, secrets: &[String]) {
    for secret in secrets {
        assert!(
            !text.contains(secret.as_str()),
            "{label} leaked a secret value"
        );
    }
    assert!(!text.contains(PASSPHRASE), "{label} leaked the passphrase");
    assert!(
        !text.contains(SYNTHETIC_SECRET),
        "{label} leaked the synthetic provider credential"
    );
}

#[test]
fn live_remote_scripts_prove_second_device_scenario_against_the_loopback_fixture() {
    let dir = tempfile::tempdir().expect("tempdir");
    let tls = tls();
    let provider = start(&tls, Profile::DeepSeek, false);
    let route = route_file(dir.path(), &tls, &[(Profile::DeepSeek, provider.port)]);
    let route_before = fs::read(&route).expect("route bytes before");
    let stores_before = store_snapshot(&route);
    assert!(!stores_before.is_empty(), "expected route stores");

    let mut server = ServerRun::start(&repo_root(), &route, dir.path(), "60");
    let run_dir = server.wait_run_dir(Duration::from_secs(30));
    let endpoint = run_dir.join("endpoint.json");
    let client = run_client(&endpoint);
    let client_stdout = String::from_utf8_lossy(&client.stdout).to_string();
    let client_stderr = String::from_utf8_lossy(&client.stderr).to_string();
    assert!(
        client.status.success(),
        "client script failed (exit {:?}):\nstdout={client_stdout}\nstderr={client_stderr}",
        client.status.code()
    );
    let status = server.wait_exit(Duration::from_secs(60));
    let server_stdout = server.stdout();
    let server_stderr = server.stderr();
    assert!(
        status.success(),
        "server script failed (exit {:?}):\nstdout={server_stdout}\nstderr={server_stderr}",
        status.code()
    );

    assert_eq!(
        ok_lines(&server_stderr),
        SERVER_OK_CHECKS,
        "expected {SERVER_OK_CHECKS} server ok checks:\n{server_stderr}"
    );
    assert!(
        !server_stderr.contains("FAIL") && !server_stdout.contains("FAIL"),
        "server reported FAIL:\nstdout={server_stdout}\nstderr={server_stderr}"
    );
    let open_lines = server_stderr
        .lines()
        .filter(|line| line.starts_with("open "))
        .count();
    assert_eq!(open_lines, 1, "expected one open line:\n{server_stderr}");
    assert!(
        server_stderr.contains("open owner browser UI interaction"),
        "open browser UI line missing:\n{server_stderr}"
    );
    assert_eq!(
        ok_lines(&client_stderr),
        CLIENT_OK_CHECKS,
        "expected {CLIENT_OK_CHECKS} client ok checks:\n{client_stderr}"
    );
    assert!(
        !client_stderr.contains("FAIL") && !client_stdout.contains("FAIL"),
        "client reported FAIL:\nstdout={client_stdout}\nstderr={client_stderr}"
    );

    // Secrets stay in their mode-0600 files and out of every script output.
    let token = fs::read_to_string(run_dir.join("enroll.token"))
        .expect("enrollment token file")
        .trim()
        .to_string();
    assert!(token.len() >= 16);
    let secrets = [token.clone()];
    for (label, text) in [
        ("server stdout", &server_stdout),
        ("server stderr", &server_stderr),
        ("client stdout", &client_stdout),
        ("client stderr", &client_stderr),
    ] {
        assert_no_secret(label, text, &secrets);
    }
    for path in [&run_dir, &run_dir.join("tls")] {
        let mode = fs::metadata(path).expect("dir mode").permissions().mode() & 0o777;
        assert_eq!(mode, 0o700, "unexpected mode of {}", path.display());
    }
    for (path, expected) in [
        (run_dir.join("tls/lan-cert.pem"), 0o644),
        (run_dir.join("tls/lan-key.pem"), 0o600),
        (run_dir.join("enroll.token"), 0o600),
        (run_dir.join("endpoint.json"), 0o600),
        (run_dir.join("route.json"), 0o600),
    ] {
        let mode = fs::metadata(&path)
            .unwrap_or_else(|_| panic!("missing {}", path.display()))
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, expected, "unexpected mode of {}", path.display());
    }
    for db in [
        run_dir.join("orchestrator.sqlite"),
        run_dir.join("api-audit.db"),
    ] {
        let bytes = fs::read(&db).unwrap_or_default();
        let text = String::from_utf8_lossy(&bytes);
        assert_no_secret(&db.display().to_string(), &text, &secrets);
    }

    // Three requests to the primary route: the tool-call turn that parks the
    // task for approval, the tool-call turn after approval and the citation
    // turn after the confirmed report read. No refusal, no failover route.
    let seen = provider.finish();
    assert_eq!(refusals(&seen), Vec::<&str>::new());
    assert_eq!(
        seen.len(),
        3,
        "approval turn, resumed tool turn and citation turn"
    );
    for exchange in &seen {
        assert_eq!(exchange.body["model"], Profile::DeepSeek.model());
        let body = exchange.body.to_string();
        assert_no_secret("provider request body", &body, &secrets);
    }
    let last_roles: Vec<&str> = seen[2].body["messages"]
        .as_array()
        .expect("messages")
        .iter()
        .filter_map(|message| message["role"].as_str())
        .collect();
    assert_eq!(
        last_roles,
        ["system", "user", "assistant", "tool"],
        "citation turn replays the tool result"
    );
    assert!(
        seen[2].body.to_string().contains("rejects_empty_name"),
        "citation turn carries the confirmed report"
    );

    // The script only copied the stores: the source route and stores are unchanged.
    assert_eq!(fs::read(&route).expect("route bytes after"), route_before);
    for (path, before) in &stores_before {
        assert_eq!(
            fs::read(path).expect("store bytes after"),
            *before,
            "source store changed: {}",
            path.display()
        );
    }
}

#[test]
fn live_remote_server_refuses_a_route_with_a_missing_store() {
    let dir = tempfile::tempdir().expect("tempdir");
    let tls = tls();
    let provider = start(&tls, Profile::DeepSeek, false);
    let route = route_file(dir.path(), &tls, &[(Profile::DeepSeek, provider.port)]);
    let mut route_json: Value =
        serde_json::from_slice(&fs::read(&route).expect("route")).expect("route json");
    route_json["grant_store_file"] = json!(
        dir.path()
            .join("missing-grants.sqlite")
            .to_string_lossy()
            .into_owned()
    );
    fs::write(&route, serde_json::to_vec(&route_json).expect("route json")).expect("write route");

    let mut server = ServerRun::start(&repo_root(), &route, dir.path(), "10");
    let status = server.wait_exit(Duration::from_secs(30));
    let stderr = server.stderr();
    assert!(
        !status.success(),
        "server script unexpectedly succeeded:\nstderr={stderr}"
    );
    assert!(
        stderr.contains("FAIL: route field grant_store_file path does not exist"),
        "expected store preflight refusal:\n{stderr}"
    );
    let seen = provider.finish();
    assert_eq!(seen.len(), 0, "preflight refusal makes no provider call");
}

#[test]
fn live_remote_client_fails_closed_when_the_enrollment_token_is_refused() {
    let dir = tempfile::tempdir().expect("tempdir");
    let tls = tls();
    let provider = start(&tls, Profile::DeepSeek, false);
    let route = route_file(dir.path(), &tls, &[(Profile::DeepSeek, provider.port)]);

    // A short wait timeout keeps the server's own failure fast; the client must
    // fail closed on the refused enrollment without printing any secret.
    let mut server = ServerRun::start(&repo_root(), &route, dir.path(), "6");
    let run_dir = server.wait_run_dir(Duration::from_secs(30));
    let endpoint: Value =
        serde_json::from_slice(&fs::read(run_dir.join("endpoint.json")).expect("endpoint json"))
            .expect("endpoint value");
    let wrong_token = dir.path().join("wrong.token");
    fs::write(&wrong_token, "wrong-enrollment-token-value-0000\n").expect("wrong token");
    let mut bad_endpoint = endpoint.clone();
    bad_endpoint["token_file"] = json!(wrong_token.to_string_lossy().into_owned());
    let bad_endpoint_path = dir.path().join("bad-endpoint.json");
    fs::write(
        &bad_endpoint_path,
        serde_json::to_vec(&bad_endpoint).expect("bad endpoint json"),
    )
    .expect("write bad endpoint");

    let client = run_client(&bad_endpoint_path);
    let client_stderr = String::from_utf8_lossy(&client.stderr).to_string();
    assert!(
        !client.status.success(),
        "client script unexpectedly succeeded:\nstderr={client_stderr}"
    );
    assert!(
        client_stderr.contains("FAIL enrollment with the one-time token file succeeds"),
        "expected enrollment refusal FAIL:\n{client_stderr}"
    );
    let token = fs::read_to_string(run_dir.join("enroll.token"))
        .expect("token file")
        .trim()
        .to_string();
    assert_no_secret(
        "client output",
        &client_stderr,
        std::slice::from_ref(&token),
    );

    let status = server.wait_exit(Duration::from_secs(40));
    let server_stderr = server.stderr();
    assert!(
        !status.success(),
        "server script unexpectedly succeeded:\nstderr={server_stderr}"
    );
    assert!(
        server_stderr.contains("FAIL timed out"),
        "expected the server to fail closed on the missing checkpoint:\n{server_stderr}"
    );
    assert_no_secret("server output", &server_stderr, &[token]);
    let seen = provider.finish();
    assert_eq!(seen.len(), 0, "no provider call without a submitted task");
}

#[test]
fn live_remote_script_keeps_a_v2_paid_route_primary_only_on_quota_429() {
    let dir = tempfile::tempdir().expect("tempdir");
    let tls = tls();
    let primary = start(&tls, Profile::DeepSeek, true);
    let fallback = start(&tls, Profile::Mistral, false);
    let route = route_file(
        dir.path(),
        &tls,
        &[
            (Profile::DeepSeek, primary.port),
            (Profile::Mistral, fallback.port),
        ],
    );
    let route_json: Value =
        serde_json::from_slice(&fs::read(&route).expect("route")).expect("route json");
    assert_eq!(route_json["version"], 2);
    assert_eq!(route_json["failover"]["paid_fallback_authorized"], true);

    let mut server = ServerRun::start(&repo_root(), &route, dir.path(), "20");
    let run_dir = server.wait_run_dir(Duration::from_secs(30));
    let client = run_client_with_timeout(&run_dir.join("endpoint.json"), "5");
    assert!(
        !client.status.success(),
        "client should not complete when the primary quota fails"
    );
    let status = server.wait_exit(Duration::from_secs(60));
    let stderr = server.stderr();
    assert!(
        !status.success(),
        "server script unexpectedly succeeded:\nstderr={stderr}"
    );
    assert!(
        stderr.contains("unexpected quota/rate-limit wait tick"),
        "expected the first quota wait to fail the server:\n{stderr}"
    );
    let route_copy: Value =
        serde_json::from_slice(&fs::read(run_dir.join("route.json")).expect("route copy"))
            .expect("route copy json");
    assert_eq!(route_copy["version"], 1);
    assert!(route_copy.get("failover").is_none());
    let seen = primary.finish();
    let seen_fallback = fallback.finish();
    assert!(!seen.is_empty(), "primary route received the turns");
    assert_eq!(
        seen_fallback.len(),
        0,
        "route B received no request even with paid fallback authorized"
    );
}

#[test]
fn live_remote_script_fails_on_a_429_rate_limit_with_retry_after_without_retrying() {
    let dir = tempfile::tempdir().expect("tempdir");
    let tls = tls();
    let primary = start_rate_limited(&tls, Profile::DeepSeek, 1);
    let route = route_file(dir.path(), &tls, &[(Profile::DeepSeek, primary.port)]);

    let mut server = ServerRun::start(&repo_root(), &route, dir.path(), "20");
    let run_dir = server.wait_run_dir(Duration::from_secs(30));
    let _client = run_client_with_timeout(&run_dir.join("endpoint.json"), "5");
    let status = server.wait_exit(Duration::from_secs(60));
    let stderr = server.stderr();
    assert!(
        !status.success(),
        "server script unexpectedly succeeded:\nstderr={stderr}"
    );
    assert!(
        stderr.contains("unexpected quota/rate-limit wait tick"),
        "expected the first rate-limit wait to stop the server:\n{stderr}"
    );
    let seen = primary.finish();
    assert_eq!(
        seen.len(),
        1,
        "the service must stop on the first 429 retry-after wait without retrying"
    );
}
