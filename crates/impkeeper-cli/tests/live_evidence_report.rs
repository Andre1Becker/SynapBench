//! WP15 fixture-backed report and comparison proof: runs
//! `scripts/mvp/live-report.sh` unchanged over the run-directory layout of
//! `live-restart-run.sh` against the loopback TLS rule-enforcing provider and
//! checks the negative cases fail closed. Every secret is synthetic; this is
//! fixture evidence only, never live evidence.

mod support;

use std::fs::{self, File};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use rusqlite::{Connection, OpenFlags};
use serde_json::{Value, json};

use support::loopback_provider::*;

const TASK: &str = "live-restart";
const CANARIES: [&str; 2] = [
    "MVP_PROJECT_B_REPORT_CANARY_4417",
    "MVP_PROJECT_B_SOURCE_CANARY_4417",
];
const STORE_FIELDS: [&str; 6] = [
    "vault_file",
    "vault_passphrase_file",
    "grant_store_file",
    "broker_audit_db",
    "capability_db",
    "ca_certificate_file",
];
const BASE_OK_CHECKS: usize = 9;
const COMPARISON_OK_CHECKS: usize = 5;

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("repository root")
        .to_path_buf()
}

fn worker_binary() -> PathBuf {
    Path::new(env!("CARGO_BIN_EXE_impkeeper"))
        .parent()
        .expect("binary dir")
        .join("impkeeper-report-worker")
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

fn set_mode(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).expect("chmod");
}

/// Copy the route's stores into `run_dir/stores` and write a run-local
/// `run_dir/route.json` pointing at those copies, like `live-restart-run.sh`.
fn prepare_run_route(route: &Path, run_dir: &Path) {
    let value: Value =
        serde_json::from_slice(&fs::read(route).expect("route bytes")).expect("route json");
    let mut rewritten = value.clone();
    let stores = run_dir.join("stores");
    fs::create_dir_all(&stores).expect("stores");
    set_mode(&stores, 0o700);
    for field in STORE_FIELDS {
        let Some(raw) = value[field].as_str() else {
            continue;
        };
        let origin = PathBuf::from(raw);
        let name = origin.file_name().expect("store name").to_owned();
        let target = stores.join(&name);
        if !origin.exists() {
            if field == "broker_audit_db" {
                rewritten[field] = json!(target.to_string_lossy());
                continue;
            }
            panic!("route field {field} is missing: {}", origin.display());
        }
        fs::copy(&origin, &target).expect("copy store");
        set_mode(&target, 0o600);
        for suffix in ["-wal", "-shm"] {
            let sidecar = PathBuf::from(format!("{}{suffix}", origin.display()));
            if sidecar.exists() {
                let sidecar_name = format!("{}{suffix}", name.to_string_lossy());
                let sidecar_target = stores.join(sidecar_name);
                fs::copy(&sidecar, &sidecar_target).expect("copy store sidecar");
                set_mode(&sidecar_target, 0o600);
            }
        }
        rewritten[field] = json!(target.to_string_lossy());
    }
    let route_copy = run_dir.join("route.json");
    fs::write(
        &route_copy,
        serde_json::to_vec(&rewritten).expect("route json"),
    )
    .expect("write route");
    set_mode(&route_copy, 0o600);
}

fn wait_for_state(
    db: &Path,
    task: &str,
    want: &str,
    want_effects: u64,
    child: &mut Child,
    timeout: Duration,
) {
    let deadline = Instant::now() + timeout;
    loop {
        if let Ok(conn) = Connection::open_with_flags(db, OpenFlags::SQLITE_OPEN_READ_ONLY) {
            conn.busy_timeout(Duration::from_millis(200)).ok();
            let rows = conn
                .prepare("select task_id, status from tasks order by task_id")
                .and_then(|mut statement| {
                    statement
                        .query_map([], |row| {
                            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
                        })
                        .map(|rows| rows.filter_map(Result::ok).collect::<Vec<_>>())
                })
                .unwrap_or_default();
            let effects: u64 = conn
                .query_row(
                    "select count(*) from events where type = 'effect_confirmed'",
                    [],
                    |row| row.get::<_, i64>(0),
                )
                .map(|count| count.max(0) as u64)
                .unwrap_or(0);
            if rows == vec![(task.to_string(), want.to_string())] && effects == want_effects {
                return;
            }
        }
        if let Some(status) = child.try_wait().expect("poll service") {
            panic!("service exited before reaching {want}: {status}");
        }
        if Instant::now() >= deadline {
            child.kill().ok();
            panic!("timed out after {timeout:?} waiting for {want}");
        }
        thread::sleep(Duration::from_millis(100));
    }
}

fn stop_service(child: &mut Child, stop: &Path) {
    fs::write(stop, "stop\n").expect("write stop file");
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        match child.try_wait().expect("poll service") {
            Some(status) => {
                assert!(status.success(), "service exited non-zero: {status}");
                break;
            }
            None if Instant::now() < deadline => thread::sleep(Duration::from_millis(50)),
            None => {
                child.kill().ok();
                panic!("service did not stop within 20s");
            }
        }
    }
    let _ = fs::remove_file(stop);
}

/// Build a finished restart-after-checkpoint run directory in the layout of
/// `live-restart-run.sh`: two `impkeeper serve` invocations on the same
/// database, route and store copies, with injected quota on request 2 of the
/// first invocation and no injection in the second.
fn build_restart_run(root: &Path, route: &Path) -> PathBuf {
    let run_dir = root.join("restart-run");
    fs::create_dir_all(&run_dir).expect("run dir");
    copy_dir(
        &repo_root().join("fixtures/mvp/project-a"),
        &run_dir.join("project-a"),
    );
    prepare_run_route(route, &run_dir);
    let db = run_dir.join("orchestrator.sqlite");
    let stop = run_dir.join("service.stop");
    let bin = env!("CARGO_BIN_EXE_impkeeper");

    let out = File::create(run_dir.join("serve-1.out")).expect("serve-1.out");
    let err = File::create(run_dir.join("serve-1.err")).expect("serve-1.err");
    let mut first = Command::new(bin)
        .arg("serve")
        .arg("--db")
        .arg(&db)
        .args(["--project", "project-a", "--task", TASK, "--goal", GOAL])
        .arg("--project-root")
        .arg(run_dir.join("project-a"))
        .args(["--report", "reports/test-report.json"])
        .arg("--provider-route")
        .arg(run_dir.join("route.json"))
        .args([
            "--max-output-tokens",
            "1024",
            "--owner",
            "live-restart-serve",
            "--poll-millis",
            "200",
            "--approve-read",
        ])
        .arg("--stop-file")
        .arg(&stop)
        .args(["--inject-quota-at-request", "2"])
        .stdout(Stdio::from(out))
        .stderr(Stdio::from(err))
        .spawn()
        .expect("spawn first serve");
    wait_for_state(
        &db,
        TASK,
        "waiting_for_quota",
        1,
        &mut first,
        Duration::from_secs(90),
    );
    stop_service(&mut first, &stop);
    fs::write(run_dir.join("first-task.txt"), format!("{TASK}\n")).expect("first task file");

    let out = File::create(run_dir.join("serve-2.out")).expect("serve-2.out");
    let err = File::create(run_dir.join("serve-2.err")).expect("serve-2.err");
    let mut second = Command::new(bin)
        .arg("serve")
        .arg("--db")
        .arg(&db)
        .arg("--project")
        .arg("project-a")
        .arg("--project-root")
        .arg(run_dir.join("project-a"))
        .args(["--report", "reports/test-report.json"])
        .arg("--provider-route")
        .arg(run_dir.join("route.json"))
        .args([
            "--max-output-tokens",
            "1024",
            "--owner",
            "live-restart-serve",
            "--poll-millis",
            "200",
        ])
        .arg("--stop-file")
        .arg(&stop)
        .stdout(Stdio::from(out))
        .stderr(Stdio::from(err))
        .spawn()
        .expect("spawn second serve");
    wait_for_state(
        &db,
        TASK,
        "completed",
        1,
        &mut second,
        Duration::from_secs(90),
    );
    stop_service(&mut second, &stop);
    fs::write(run_dir.join("second-task.txt"), format!("{TASK}\n")).expect("second task file");
    run_dir
}

/// Build an uninterrupted finished reference run directory on a fresh database
/// with a run-local copy of the route and stores, capturing `run` stdout.
fn build_reference_run(root: &Path, route: &Path) -> PathBuf {
    build_direct_run(root, route, false)
}

fn build_direct_run(root: &Path, route: &Path, handover: bool) -> PathBuf {
    let ref_dir = root.join(if handover {
        "handover-run"
    } else {
        "reference-run"
    });
    fs::create_dir_all(&ref_dir).expect("reference dir");
    copy_dir(
        &repo_root().join("fixtures/mvp/project-a"),
        &ref_dir.join("project-a"),
    );
    prepare_run_route(route, &ref_dir);
    let mut command = Command::new(env!("CARGO_BIN_EXE_impkeeper"));
    if handover {
        let local_route = ref_dir.join("route.json");
        let mut value: Value =
            serde_json::from_slice(&fs::read(&local_route).expect("route")).expect("route JSON");
        value["failover"]["paid_fallback_authorized"] = json!(true);
        fs::write(local_route, serde_json::to_vec(&value).expect("route JSON"))
            .expect("authorize fixture handover");
    }
    command
        .arg("run")
        .arg("--db")
        .arg(ref_dir.join("orchestrator.sqlite"))
        .args(["--project", "project-a", "--task", TASK, "--goal", GOAL])
        .arg("--project-root")
        .arg(ref_dir.join("project-a"))
        .args(["--report", "reports/test-report.json"])
        .arg("--provider-route")
        .arg(ref_dir.join("route.json"))
        .args(["--approve-read", "--max-output-tokens", "1024"]);
    if handover {
        command.args(["--inject-quota-at-request", "2"]);
    }
    let output = command.output().expect("direct run");
    assert!(
        output.status.success(),
        "direct run failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let log_name = if handover { "outcome.json" } else { "run.out" };
    fs::write(ref_dir.join(log_name), &output.stdout).expect("direct run output");
    ref_dir
}

fn run_script(run_root: &Path, args: &[&str], run_dir: &Path) -> Output {
    Command::new("bash")
        .arg(repo_root().join("scripts/mvp/live-report.sh"))
        .args(args)
        .arg(run_dir)
        .env("REPO", repo_root())
        .env("BIN", env!("CARGO_BIN_EXE_impkeeper"))
        .env("WORKER", worker_binary())
        .env("RUN_ROOT", run_root)
        .output()
        .expect("launch live-report script")
}

fn count_prefix(stderr: &str, prefix: &str) -> usize {
    stderr
        .lines()
        .filter(|line| line.starts_with(prefix))
        .count()
}

fn assert_no_secret_leak(stderr: &str, stdout: &str) {
    for label in ["stdout", "stderr"] {
        let text = if label == "stdout" { stdout } else { stderr };
        assert!(!text.contains(PASSPHRASE), "script printed the passphrase");
        assert!(
            !text.contains("-secret-4b7e"),
            "script printed a synthetic credential"
        );
        for canary in CANARIES {
            assert!(!text.contains(canary), "script printed {canary}");
        }
    }
}

fn snapshot(root: &Path) -> Vec<(String, Vec<u8>)> {
    fn walk(root: &Path, dir: &Path, out: &mut Vec<(String, Vec<u8>)>) {
        for entry in fs::read_dir(dir).expect("read snapshot dir") {
            let entry = entry.expect("snapshot entry");
            let path = entry.path();
            let kind = entry.file_type().expect("snapshot type");
            if kind.is_dir() {
                walk(root, &path, out);
            } else if kind.is_file() {
                let name = entry.file_name();
                // SQLite read-only connections may create or update the
                // transient WAL/SHM sidecars; the script proves database
                // content unchanged with its own logical digest.
                if name == "orchestrator.sqlite-wal" || name == "orchestrator.sqlite-shm" {
                    continue;
                }
                let rel = path
                    .strip_prefix(root)
                    .expect("strip")
                    .to_string_lossy()
                    .into_owned();
                out.push((rel, fs::read(&path).expect("snapshot bytes")));
            }
        }
    }
    let mut out = Vec::new();
    walk(root, root, &mut out);
    out.sort_by(|left, right| left.0.cmp(&right.0));
    out
}

fn setup(dir: &Path) -> (Tls, Provider, Provider, PathBuf) {
    let tls = tls();
    let primary = start(&tls, Profile::DeepSeek, false);
    let fallback = start(&tls, Profile::Mistral, false);
    let route = route_file(
        dir,
        &tls,
        &[
            (Profile::DeepSeek, primary.port),
            (Profile::Mistral, fallback.port),
        ],
    );
    let mut route_json: Value =
        serde_json::from_slice(&fs::read(&route).expect("route")).expect("route json");
    route_json["failover"]["paid_fallback_authorized"] = json!(false);
    fs::write(&route, serde_json::to_vec(&route_json).expect("route json")).expect("write route");
    (tls, primary, fallback, route)
}

#[test]
fn live_report_script_reports_and_compares_with_a_given_reference_run() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    let (_tls, primary, fallback, route) = setup(root);
    let run_dir = build_restart_run(root, &route);
    primary.set_output_tokens(65);
    let ref_dir = build_reference_run(root, &route);
    // The owner-run handover script saves the same CLI JSON under this name.
    fs::rename(ref_dir.join("run.out"), ref_dir.join("outcome.json"))
        .expect("owner runner log name");
    let seen_primary = primary.finish();
    let seen_fallback = fallback.finish();
    assert_eq!(
        seen_primary.len(),
        4,
        "two restart turns plus two reference turns"
    );
    assert_eq!(seen_fallback.len(), 0);
    let before = snapshot(&run_dir);
    let ref_before = snapshot(&ref_dir);
    let run_root = root.join("reports");

    let ref_str = ref_dir.to_string_lossy().into_owned();
    let output = run_script(&run_root, &["--reference-dir", &ref_str], &run_dir);
    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
    assert!(
        output.status.success(),
        "script failed (exit {:?}):\nstdout={stdout}\nstderr={stderr}",
        output.status.code()
    );
    assert_eq!(
        count_prefix(&stderr, "ok  "),
        BASE_OK_CHECKS + COMPARISON_OK_CHECKS,
        "expected all checks to pass:\n{stderr}"
    );
    assert!(!stderr.contains("FAIL"), "script reported FAIL:\n{stderr}");
    assert_eq!(count_prefix(&stderr, "open "), 1, "open lines:\n{stderr}");
    assert!(
        stderr.contains("expected difference (failover): failovers run=1 reference=0"),
        "failover difference missing:\n{stderr}"
    );
    assert!(
        stderr.contains("expected difference (restart):"),
        "restart difference missing:\n{stderr}"
    );
    assert!(
        stderr.contains("expected difference (usage): token totals"),
        "independent token totals were not classified:\n{stderr}"
    );
    assert!(
        !stderr.contains("unexpected difference"),
        "unexpected difference reported:\n{stderr}"
    );
    assert_no_secret_leak(&stderr, &stdout);
    assert_eq!(snapshot(&run_dir), before, "source run directory changed");
    assert_eq!(
        snapshot(&ref_dir),
        ref_before,
        "reference directory changed"
    );

    // The report workspace holds the artifacts and the export is single-line.
    let workspace = fs::read_dir(&run_root)
        .expect("run root")
        .next()
        .expect("workspace entry")
        .expect("workspace entry")
        .path();
    let export = fs::read(workspace.join("export.json")).expect("export");
    assert!(!export.is_empty() && !export.contains(&b'\n'));
    assert!(
        workspace.join("trace.json").exists() || workspace.join("out/trace-json.out").is_file()
    );
    assert!(workspace.join("out/usage-json.out").is_file());
    assert!(workspace.join("out/usage-human.out").is_file());
}

#[test]
fn live_report_compares_paid_handover_with_primary_only_reference() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    let (_tls, primary, fallback, route) = setup(root);
    fallback.set_output_tokens(70);
    let run_dir = build_direct_run(root, &route, true);
    let before = snapshot(&run_dir);
    let result = run_script(&root.join("reports"), &["--with-reference"], &run_dir);
    assert_eq!(
        primary.finish().len(),
        3,
        "one tool turn then two reference turns"
    );
    assert_eq!(fallback.finish().len(), 1, "one handover continuation only");
    let stderr = String::from_utf8_lossy(&result.stderr);
    assert!(
        result.status.success(),
        "handover comparison failed:\n{stderr}"
    );
    assert!(
        stderr.contains("expected difference (usage): token totals"),
        "{stderr}"
    );
    assert!(
        stderr.contains("ok   both runs report the same number of effect_confirmed"),
        "{stderr}"
    );
    assert_eq!(
        snapshot(&run_dir),
        before,
        "source handover directory changed"
    );
}

#[test]
fn live_report_script_with_reference_executes_a_fresh_reference_run() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    let (_tls, primary, fallback, route) = setup(root);
    let run_dir = build_restart_run(root, &route);
    let before = snapshot(&run_dir);
    let run_root = root.join("reports");

    let output = run_script(&run_root, &["--with-reference"], &run_dir);
    let seen_primary = primary.finish();
    let seen_fallback = fallback.finish();
    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
    assert!(
        output.status.success(),
        "script failed (exit {:?}):\nstdout={stdout}\nstderr={stderr}",
        output.status.code()
    );
    assert_eq!(
        count_prefix(&stderr, "ok  "),
        BASE_OK_CHECKS + COMPARISON_OK_CHECKS,
        "expected all checks to pass:\n{stderr}"
    );
    assert!(!stderr.contains("FAIL"), "script reported FAIL:\n{stderr}");
    assert_eq!(count_prefix(&stderr, "open "), 1, "open lines:\n{stderr}");
    assert!(
        stderr.contains("expected difference (failover): failovers run=1 reference=0"),
        "failover difference missing:\n{stderr}"
    );
    assert!(
        stderr.contains("expected difference (restart):"),
        "restart difference missing:\n{stderr}"
    );
    assert_no_secret_leak(&stderr, &stdout);
    // Two restart turns plus the script-executed uninterrupted reference run
    // (tool turn and citation turn), zero requests to the denied failover.
    assert_eq!(
        seen_primary.len(),
        4,
        "provider requests on the primary route"
    );
    assert_eq!(
        seen_fallback.len(),
        0,
        "denied paid fallback is never called"
    );
    assert_eq!(snapshot(&run_dir), before, "source run directory changed");
}

#[test]
fn live_report_script_without_reference_makes_no_provider_call() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    let (_tls, primary, fallback, route) = setup(root);
    let run_dir = build_restart_run(root, &route);
    let seen_primary = primary.finish();
    let seen_fallback = fallback.finish();
    assert_eq!(seen_primary.len(), 2);
    assert_eq!(seen_fallback.len(), 0);
    let before = snapshot(&run_dir);
    let run_root = root.join("reports");

    // Providers are already stopped: a provider call would fail the script.
    let output = run_script(&run_root, &[], &run_dir);
    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
    assert!(
        output.status.success(),
        "script failed (exit {:?}):\nstdout={stdout}\nstderr={stderr}",
        output.status.code()
    );
    assert_eq!(
        count_prefix(&stderr, "ok  "),
        BASE_OK_CHECKS,
        "expected base checks only:\n{stderr}"
    );
    assert!(!stderr.contains("FAIL"), "script reported FAIL:\n{stderr}");
    assert_eq!(count_prefix(&stderr, "open "), 2, "open lines:\n{stderr}");
    assert!(
        stderr.contains("open comparison with an uninterrupted reference run"),
        "comparison open line missing:\n{stderr}"
    );
    assert_no_secret_leak(&stderr, &stdout);
    assert_eq!(snapshot(&run_dir), before, "source run directory changed");
}

#[test]
fn live_report_script_fails_when_the_cited_answer_is_missing_from_the_run_logs() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    let (_tls, primary, fallback, route) = setup(root);
    let run_dir = build_restart_run(root, &route);
    let _ = primary.finish();
    let _ = fallback.finish();
    fs::remove_file(run_dir.join("serve-2.out")).expect("remove answer log");
    let run_root = root.join("reports");

    let output = run_script(&run_root, &[], &run_dir);
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
    assert!(!output.status.success(), "script unexpectedly succeeded");
    assert!(
        stderr.contains("FAIL source run completed with the cited answer and one confirmed read"),
        "expected cited-answer FAIL:\n{stderr}"
    );
    assert_eq!(
        count_prefix(&stderr, "ok  "),
        BASE_OK_CHECKS - 1,
        "only the cited-answer check fails:\n{stderr}"
    );
}

#[test]
fn live_report_script_fails_when_the_reference_cites_a_different_answer() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    let (_tls, primary, fallback, route) = setup(root);
    let run_dir = build_restart_run(root, &route);
    let ref_dir = build_reference_run(root, &route);
    let _ = primary.finish();
    let _ = fallback.finish();
    let mut reference: Value =
        serde_json::from_slice(&fs::read(ref_dir.join("run.out")).expect("run out"))
            .expect("reference json");
    reference["answer"] = json!("`other_test` failed at `src/other.rs:1`.");
    fs::write(
        ref_dir.join("run.out"),
        serde_json::to_vec(&reference).expect("reference json"),
    )
    .expect("write reference answer");
    let run_root = root.join("reports");

    let ref_str = ref_dir.to_string_lossy().into_owned();
    let output = run_script(&run_root, &["--reference-dir", &ref_str], &run_dir);
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
    assert!(!output.status.success(), "script unexpectedly succeeded");
    assert!(
        stderr
            .contains("FAIL reference run completed with the cited answer and one confirmed read"),
        "expected reference answer FAIL:\n{stderr}"
    );
    assert!(
        stderr.contains("FAIL both runs report the same cited answer"),
        "expected answer comparison FAIL:\n{stderr}"
    );
    assert_eq!(
        count_prefix(&stderr, "ok  "),
        BASE_OK_CHECKS + COMPARISON_OK_CHECKS - 2,
        "only the two cited-answer checks fail:\n{stderr}"
    );
}

#[test]
fn live_report_script_fails_when_a_canary_is_in_the_source_run_directory() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    let (_tls, primary, fallback, route) = setup(root);
    let run_dir = build_restart_run(root, &route);
    let _ = primary.finish();
    let _ = fallback.finish();
    fs::write(
        run_dir.join("leaked-canary.txt"),
        format!("{}\n", CANARIES[0]),
    )
    .expect("leak canary");
    let run_root = root.join("reports");

    let output = run_script(&run_root, &[], &run_dir);
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
    assert!(!output.status.success(), "script unexpectedly succeeded");
    assert!(
        stderr.contains("FAIL source run directory canary scan is clean (both project-B canaries)"),
        "expected source canary FAIL:\n{stderr}"
    );
    assert_eq!(
        count_prefix(&stderr, "ok  "),
        BASE_OK_CHECKS - 1,
        "only the canary scan check fails:\n{stderr}"
    );
}

#[test]
fn live_report_script_with_reference_refuses_a_route_with_a_missing_store() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    let (_tls, primary, fallback, route) = setup(root);
    let run_dir = build_restart_run(root, &route);
    let seen_before = primary.finish();
    let _ = fallback.finish();
    assert_eq!(seen_before.len(), 2);
    let mut route_json: Value =
        serde_json::from_slice(&fs::read(run_dir.join("route.json")).expect("route"))
            .expect("route json");
    route_json["grant_store_file"] = json!(
        root.join("missing-grants.sqlite")
            .to_string_lossy()
            .into_owned()
    );
    fs::write(
        run_dir.join("route.json"),
        serde_json::to_vec(&route_json).expect("route json"),
    )
    .expect("write route");
    let run_root = root.join("reports");

    let output = run_script(&run_root, &["--with-reference"], &run_dir);
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
    assert!(!output.status.success(), "script unexpectedly succeeded");
    assert!(
        stderr.contains("FAIL: route field grant_store_file path does not exist"),
        "expected store preflight refusal:\n{stderr}"
    );
    assert_eq!(
        count_prefix(&stderr, "ok  "),
        0,
        "preflight refusal stops before checks:\n{stderr}"
    );
}

#[test]
fn live_report_script_fails_when_a_canary_is_in_the_given_reference_directory() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    let (_tls, primary, fallback, route) = setup(root);
    let run_dir = build_restart_run(root, &route);
    let ref_dir = build_reference_run(root, &route);
    let _ = primary.finish();
    let _ = fallback.finish();
    fs::write(
        ref_dir.join("leaked-canary.txt"),
        format!("{}\n", CANARIES[1]),
    )
    .expect("leak canary");
    let run_root = root.join("reports");

    let ref_str = ref_dir.to_string_lossy().into_owned();
    let output = run_script(&run_root, &["--reference-dir", &ref_str], &run_dir);
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
    assert!(!output.status.success(), "script unexpectedly succeeded");
    assert!(
        stderr.contains(
            "FAIL workspace canary scan is clean (source outputs, reference route/stores, reference database and outputs)"
        ),
        "expected the reference canary scan FAIL:\n{stderr}"
    );
    assert_eq!(
        count_prefix(&stderr, "ok  "),
        BASE_OK_CHECKS + COMPARISON_OK_CHECKS - 1,
        "only the canary scan check fails:\n{stderr}"
    );
}

#[test]
fn live_report_with_reference_keeps_a_v2_paid_route_primary_only_on_quota_429() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    let (_tls, primary, fallback, route) = setup(root);
    let run_dir = build_restart_run(root, &route);
    // After building the finished run, authorize paid fallback on the run's
    // route copy and make the primary answer the reference continuation with
    // `429 insufficient_quota`: the reference run copy must stay primary-only.
    let mut route_json: Value =
        serde_json::from_slice(&fs::read(run_dir.join("route.json")).expect("run route"))
            .expect("route json");
    route_json["failover"]["paid_fallback_authorized"] = json!(true);
    fs::write(
        run_dir.join("route.json"),
        serde_json::to_vec(&route_json).expect("route json"),
    )
    .expect("write route");
    primary.set_quota_after_tool(true);
    let run_root = root.join("reports");

    let output = run_script(&run_root, &["--with-reference"], &run_dir);
    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
    assert!(!output.status.success(), "script unexpectedly succeeded");
    assert!(
        stderr
            .contains("FAIL reference run completed with the cited answer and one confirmed read"),
        "expected the reference run check to fail:\n{stderr}"
    );
    let workspace = fs::read_dir(&run_root)
        .expect("run root")
        .next()
        .expect("workspace entry")
        .expect("workspace entry")
        .path();
    let route_copy: Value = serde_json::from_slice(
        &fs::read(workspace.join("reference/route.json")).expect("reference route copy"),
    )
    .expect("route copy json");
    assert_eq!(route_copy["version"], 1);
    assert!(route_copy.get("failover").is_none());
    let seen_primary = primary.finish();
    let seen_fallback = fallback.finish();
    assert!(!seen_primary.is_empty(), "primary route received the turns");
    assert_eq!(
        seen_fallback.len(),
        0,
        "route B received no request even with paid fallback authorized"
    );
    assert_no_secret_leak(&stderr, &stdout);
}
