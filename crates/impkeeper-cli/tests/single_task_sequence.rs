//! WP15 MVP items 9/11 fixture proof: runs `scripts/mvp/single-task.sh`
//! unchanged against two loopback TLS rule-enforcing providers. Every secret is
//! synthetic; this is fixture evidence only, never live evidence.
//!
//! `IMPKEEPER_BROWSER_DISCONNECT=1` (local only, not CI) additionally lets a
//! headless Chromium submit the task and disconnect while it is running; it
//! needs a built `ui/dist/web`, Playwright and `CHROMIUM_PATH`/`NODE_PATH`.

mod support;

use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::Duration;

use serde_json::{Value, json};

use support::loopback_provider::{Profile, Provider, Tls, refusals, roles, route_file, start, tls};

const CANARIES: [&str; 2] = [
    "MVP_PROJECT_B_REPORT_CANARY_4417",
    "MVP_PROJECT_B_SOURCE_CANARY_4417",
];
const PASSPHRASE: &str = "fixture-tool-loop-passphrase";

struct Fixture {
    dir: tempfile::TempDir,
    primary: Provider,
    fallback: Provider,
    route: PathBuf,
}

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("repository root")
        .to_path_buf()
}

fn fixture(tls: &Tls, fallback_fails: bool) -> Fixture {
    let dir = tempfile::tempdir().expect("tempdir");
    let primary = start(tls, Profile::DeepSeek, false);
    let fallback = start(tls, Profile::Mistral, fallback_fails);
    let route = route_file(
        dir.path(),
        tls,
        &[
            (Profile::DeepSeek, primary.port),
            (Profile::Mistral, fallback.port),
        ],
    );
    // The seeded owner route denies paid fallback; the script authorizes it on
    // its own copy only.
    let mut value: Value =
        serde_json::from_slice(&fs::read(&route).expect("route")).expect("route json");
    value["failover"]["paid_fallback_authorized"] = json!(false);
    fs::write(&route, serde_json::to_vec(&value).expect("route json")).expect("route file");
    Fixture {
        dir,
        primary,
        fallback,
        route,
    }
}

fn run_script(fixture: &Fixture, args: &[&str], envs: &[(&str, &str)]) -> Output {
    let port = TcpListener::bind("127.0.0.1:0")
        .expect("free port")
        .local_addr()
        .expect("address")
        .port();
    let mut command = Command::new("bash");
    command
        .arg(repo_root().join("scripts/mvp/single-task.sh"))
        .args(args)
        .env("REPO", repo_root())
        .env("BIN", env!("CARGO_BIN_EXE_impkeeper"))
        .env("ROUTE_FILE", &fixture.route)
        .env("RUN_ROOT", fixture.dir.path().join("live-run"))
        .env("API_ADDR", format!("127.0.0.1:{port}"))
        .env("WAIT_TIMEOUT", "60")
        .env("POLL_MILLIS", "50")
        .env("QUOTA_WAIT_MS", "12000");
    for (name, value) in envs {
        command.env(name, value);
    }
    command.output().expect("launch single-task.sh")
}

fn text(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

/// A stand-in `ssh` that runs the remote command locally after `before`.
/// Returns the `PATH` value that puts it first.
fn ssh_stub(fixture: &Fixture, before: &str) -> String {
    let bin = fixture.dir.path().join("stub-bin");
    fs::create_dir(&bin).expect("stub dir");
    let stub = bin.join("ssh");
    fs::write(
        &stub,
        format!(
            "#!/usr/bin/env bash\nwhile [[ $1 == -* ]]; do shift 2; done\nshift\n{before}\n\
             exec bash -c \"$*\"\n"
        ),
    )
    .expect("stub");
    fs::set_permissions(&stub, fs::Permissions::from_mode(0o700)).expect("stub mode");
    format!("{}:{}", bin.display(), std::env::var("PATH").expect("PATH"))
}

fn assert_sequence(fixture: Fixture, envs: &[(&str, &str)], client_checks: usize) {
    let route_before = fs::read(&fixture.route).expect("route bytes");
    let output = run_script(&fixture, &["--authorize-paid-fallback"], envs);
    let log = text(&output);
    assert!(output.status.success(), "script failed:\n{log}");
    assert!(!log.contains("FAIL"), "script reported FAIL:\n{log}");
    let ok = log.lines().filter(|line| line.starts_with("ok  ")).count();
    assert_eq!(ok, client_checks + 11, "ok checks:\n{log}");
    assert!(
        log.contains("client disconnected while the task was observably running"),
        "{log}"
    );

    let run_dir = fixture.dir.path().join("live-run/single-task");
    let mode = fs::metadata(&run_dir)
        .expect("run dir")
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o700);
    for secret in [
        "client/session.json",
        "client/secrets",
        "client/enroll.token",
        "enroll.token",
        "tls/lan-key.pem",
    ] {
        assert!(!run_dir.join(secret).exists(), "{secret} kept");
    }
    // The sibling project exists and holds both canaries, so their absence
    // elsewhere is a real result.
    let seeded = ["reports/test-report.json", "src/lib.rs"]
        .map(|file| {
            let sibling = fixture.dir.path().join("live-run/single-task.project-b");
            fs::read_to_string(sibling.join(file)).expect(file)
        })
        .concat();
    for canary in CANARIES {
        assert!(seeded.contains(canary), "{canary} not seeded");
    }
    assert_eq!(fs::read(&fixture.route).expect("route bytes"), route_before);

    // A second invocation refuses before any service or provider request.
    let again = run_script(&fixture, &["--authorize-paid-fallback"], envs);
    assert!(!again.status.success());
    assert!(text(&again).contains("refusing to repeat live steps"));

    // The accepted report script reads the same run directory without a call.
    let report = Command::new("bash")
        .arg(repo_root().join("scripts/mvp/live-report.sh"))
        .arg(&run_dir)
        .env("REPO", repo_root())
        .env("BIN", env!("CARGO_BIN_EXE_impkeeper"))
        .env("RUN_ROOT", fixture.dir.path().join("report"))
        .output()
        .expect("launch live-report.sh");
    assert!(report.status.success(), "live-report:\n{}", text(&report));

    let primary = fixture.primary.finish();
    let fallback = fixture.fallback.finish();
    assert_eq!(refusals(&primary), Vec::<&str>::new());
    assert_eq!(refusals(&fallback), Vec::<&str>::new());
    assert_eq!(primary.len(), 1, "provider A answers only the tool turn");
    assert_eq!(
        fallback.len(),
        1,
        "provider B answers only the continuation"
    );
    assert_eq!(roles(&fallback[0]), ["system", "user", "assistant", "tool"]);
    for exchange in primary.iter().chain(&fallback) {
        let body = exchange.body.to_string();
        for forbidden in CANARIES.iter().chain([&PASSPHRASE]) {
            assert!(!body.contains(forbidden), "model input holds {forbidden}");
        }
    }
}

#[test]
fn single_task_script_runs_the_whole_sequence_on_one_task() {
    let tls = tls();
    let fixture = fixture(&tls, false);
    fixture.primary.set_delay(Duration::from_secs(2));
    assert_sequence(fixture, &[], 12);
}

#[test]
fn single_task_script_runs_its_client_through_ssh() {
    let tls = tls();
    let fixture = fixture(&tls, false);
    fixture.primary.set_delay(Duration::from_secs(2));
    let path = ssh_stub(&fixture, "");
    assert_sequence(
        fixture,
        &[("PATH", &path), ("CLIENT_SSH", "fixture-device")],
        12,
    );
}

#[test]
fn single_task_script_refuses_without_paid_fallback_authorization() {
    let tls = tls();
    let fixture = fixture(&tls, false);
    let output = run_script(&fixture, &[], &[]);
    assert!(!output.status.success());
    assert!(text(&output).contains("--authorize-paid-fallback"));
    assert!(!fixture.dir.path().join("live-run").exists());
    assert_eq!(fixture.primary.finish().len(), 0);
    assert_eq!(fixture.fallback.finish().len(), 0);
}

#[test]
fn single_task_script_fails_closed_when_provider_b_refuses() {
    let tls = tls();
    let fixture = fixture(&tls, true);
    fixture.primary.set_delay(Duration::from_secs(2));
    let output = run_script(&fixture, &["--authorize-paid-fallback"], &[]);
    let log = text(&output);
    assert!(!output.status.success(), "{log}");
    assert!(log.contains("FAIL task did not reach completed"), "{log}");
    assert_eq!(fixture.primary.finish().len(), 1);
    assert_eq!(
        fixture.fallback.finish().len(),
        1,
        "no retry after a refusal"
    );
}

#[test]
fn single_task_script_finishes_the_sequence_when_the_running_window_is_missed() {
    let tls = tls();
    let fixture = fixture(&tls, false);
    // Delays the client's first disconnect check until provider A has
    // answered, as a very fast provider would.
    let path = ssh_stub(
        &fixture,
        "if [[ $1 == *\"client.py' start\"* ]]; then d=${1%?}; d=${d##* ?}; \
         sed -i 's/observed = status_of_task()/time.sleep(3); observed = status_of_task()/' \
         \"$d/client.py\"; fi",
    );
    let output = run_script(
        &fixture,
        &["--authorize-paid-fallback"],
        &[("PATH", &path), ("CLIENT_SSH", "fixture-device")],
    );
    let log = text(&output);
    assert!(!output.status.success(), "{log}");
    let failed: Vec<&str> = log.lines().filter(|l| l.starts_with("FAIL")).collect();
    assert_eq!(
        failed,
        [
            "FAIL client disconnected while the task was observably running: status=waiting_for_quota",
            "FAIL the disconnect happened while the task was running",
        ],
        "{log}"
    );
    assert!(
        log.contains("ok   one task id, one confirmed read"),
        "{log}"
    );
    assert_eq!(fixture.primary.finish().len(), 1);
    assert_eq!(fixture.fallback.finish().len(), 1);
}

/// Runs the script with a client that hangs as `before` says; provider A must
/// still see one real request and the sequence must still finish.
fn assert_stalled_client(before: &str) -> String {
    let tls = tls();
    let fixture = fixture(&tls, false);
    fixture.primary.set_delay(Duration::from_secs(2));
    let path = ssh_stub(&fixture, before);
    let output = run_script(
        &fixture,
        &["--authorize-paid-fallback"],
        &[("PATH", &path), ("CLIENT_SSH", "fixture-device")],
    );
    let log = text(&output);
    assert!(!output.status.success(), "{log}");
    assert!(
        log.contains("ok   provider credential uses match the plan"),
        "{log}"
    );
    assert!(
        log.contains("ok   one task id, one confirmed read"),
        "{log}"
    );
    assert_eq!(fixture.primary.finish().len(), 1, "{log}");
    assert_eq!(fixture.fallback.finish().len(), 1, "{log}");
    log
}

#[test]
fn single_task_script_bounds_a_stalled_parked_phase() {
    // Longer than the quota wait: an unbounded phase would let service 1 wake.
    let log = assert_stalled_client("[[ $1 != *\"client.py' parked\"* ]] || sleep 30");
    assert!(log.contains("FAIL client parked phase"), "{log}");
}

#[test]
fn single_task_script_stops_service_one_before_the_wake_whatever_the_client_does() {
    // The first phase returns only after the quota wait has passed.
    let log = assert_stalled_client(
        "if [[ $1 == *\"client.py' start\"* ]]; then bash -c \"$*\"; sleep 18; exit; fi",
    );
    assert!(log.contains("FAIL client parked phase"), "{log}");
}

#[test]
fn single_task_script_refuses_bad_settings_before_creating_anything() {
    let tls = tls();
    let fixture = fixture(&tls, false);
    for (envs, message) in [
        (vec![("QUOTA_WAIT_MS", "9999")], "QUOTA_WAIT_MS"),
        (
            vec![("BROWSER", "1"), ("CLIENT_SSH", "fixture-device")],
            "BROWSER_SSH",
        ),
        (
            vec![("BROWSER", "1"), ("CHROMIUM_PATH", "/nonexistent")],
            "FAIL",
        ),
    ] {
        let output = run_script(&fixture, &["--authorize-paid-fallback"], &envs);
        let log = text(&output);
        assert!(!output.status.success(), "{log}");
        assert!(log.contains(message), "{message}: {log}");
        assert!(!fixture.dir.path().join("live-run").exists(), "{log}");
    }
    assert_eq!(fixture.primary.finish().len(), 0);
    assert_eq!(fixture.fallback.finish().len(), 0);
}

/// An event stream that stays silent for longer than any socket poll between
/// two events must not end the replay.
#[test]
fn single_task_client_survives_a_gap_in_the_event_stream() {
    let tls = tls();
    let dir = tempfile::tempdir().expect("tempdir");
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("address").port();
    let config = tls.server_config();
    std::thread::spawn(move || {
        for socket in listener.incoming() {
            let connection = rustls::ServerConnection::new(config.clone()).expect("TLS server");
            let mut stream = rustls::StreamOwned::new(connection, socket.expect("socket"));
            let mut head = Vec::new();
            let mut byte = [0u8];
            while !head.ends_with(b"\r\n\r\n") && stream.read_exact(&mut byte).is_ok() {
                head.push(byte[0]);
            }
            let head = String::from_utf8_lossy(&head).into_owned();
            let ok = "HTTP/1.1 200 OK\r\nConnection: close\r\n";
            if !head.contains("/events") {
                let body = r#"{"task":{"status":"waiting_for_quota"}}"#;
                let _ = write!(stream, "{ok}Content-Length: {}\r\n\r\n{body}", body.len());
                let _ = stream.flush();
                continue;
            }
            let event = |seq: u32, to: &str| {
                let frame = json!({"cursor": format!("c.{seq}"), "event": {
                    "seq": seq, "type": "task_status_changed", "payload": {"to": to}}});
                format!("data: {frame}\n\n")
            };
            let _ = write!(stream, "{ok}\r\n{}", event(1, "running"));
            let _ = stream.flush();
            std::thread::sleep(Duration::from_secs(7));
            let _ = stream.write_all(event(2, "waiting_for_quota").as_bytes());
            let _ = stream.flush();
        }
    });
    let write = |name: &str, content: String| {
        fs::write(dir.path().join(name), content).expect(name);
    };
    write("ca.pem", tls.cert_pem().to_string());
    write(
        "config.json",
        json!({"origin": format!("https://localhost:{port}"), "project": "project-a",
               "task_id": "single-task", "timeout": "30"})
        .to_string(),
    );
    write(
        "session.json",
        json!({"cookie": "c", "csrf": "s", "id": "i", "cursor": null, "seqs": [],
               "running": true})
        .to_string(),
    );
    let output = Command::new("python3")
        .arg(repo_root().join("scripts/mvp/single-task-client.py"))
        .arg("parked")
        .arg(dir.path())
        .output()
        .expect("launch client");
    assert!(output.status.success(), "{}", text(&output));
    let session: Value =
        serde_json::from_slice(&fs::read(dir.path().join("session.json")).expect("session"))
            .expect("session json");
    assert_eq!(session["seqs"], json!([1, 2]));
}

#[test]
fn single_task_browser_disconnects_while_running() {
    if std::env::var_os("IMPKEEPER_BROWSER_DISCONNECT").is_none() {
        eprintln!("skipped: set IMPKEEPER_BROWSER_DISCONNECT=1 (local browser check)");
        return;
    }
    let tls = tls();
    let fixture = fixture(&tls, false);
    fixture.primary.set_delay(Duration::from_secs(6));
    // Two extra checks: the second-device token and the browser step, plus the
    // browser's own line, replace the client's submission.
    assert_sequence(fixture, &[("BROWSER", "1")], 14);
}
