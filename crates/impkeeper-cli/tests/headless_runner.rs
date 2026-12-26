use std::fs;
use std::path::Path;
use std::process::Command;

use impkeeper_providers::fixture_server::{FixtureResponse, FixtureServer};
use serde_json::{Value, json};

const PROJECT: &str = "project-a";
const TASK: &str = "task-1";
const GOAL: &str =
    "Read the current project's report and return a JSON citation (test, file, line).";
const ANSWER: &str = "`rejects_empty_name` failed at `src/validation.rs:27`.";
const CANARY: &str = "WP04_PROJECT_B_REPORT_CANARY_671";
const TOOL_TURN: &[u8] = include_bytes!("../../../fixtures/wp04/tool-turn.sse");
const CITATION_TURN: &[u8] = include_bytes!("../../../fixtures/wp04/citation-turn.sse");

const OUTCOME_KEYS: [&str; 15] = [
    "contract_version",
    "project_id",
    "task_id",
    "outcome",
    "status",
    "reason",
    "wait_reason",
    "answer",
    "task_version",
    "lease_epoch",
    "checkpoints",
    "checkpoint_version",
    "journal_state",
    "provider_turns",
    "tool_dispatched",
];

struct RunOutput {
    success: bool,
    stdout: String,
    stderr: String,
    json: Value,
}

fn run_cli(args: &[String]) -> RunOutput {
    let output = Command::new(env!("CARGO_BIN_EXE_impkeeper"))
        .args(args)
        .output()
        .expect("launch impkeeper");
    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
    let json = serde_json::from_str(stdout.trim()).unwrap_or(Value::Null);
    RunOutput {
        success: output.status.success(),
        stdout,
        stderr,
        json,
    }
}

fn run_args(db: &Path, root: &Path, base_url: &str, approve_read: bool) -> Vec<String> {
    let mut args = vec![
        "run".to_string(),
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
        "--base-url".into(),
        base_url.into(),
        "--model".into(),
        "fixture-model".into(),
        "--model-version".into(),
        "1".into(),
        "--owner".into(),
        "cli-runner".into(),
    ];
    if approve_read {
        args.push("--approve-read".into());
    } else {
        args.push("--ask-read".into());
    }
    args
}

fn assert_no_canary(label: &str, text: &str) {
    assert!(
        !text.contains(CANARY),
        "{label} leaked the project B canary"
    );
    assert!(!text.contains("project-b"), "{label} leaked project B");
}

fn assert_db_clean(db: &Path) {
    for suffix in ["", "-wal", "-shm"] {
        let path = format!("{}{}", db.display(), suffix);
        if let Ok(bytes) = fs::read(&path) {
            assert!(
                !bytes
                    .windows(CANARY.len())
                    .any(|window| window == CANARY.as_bytes()),
                "canary leaked into {path}"
            );
        }
    }
}

fn assert_outcome_keys(stdout: &str, value: &Value) {
    let object = value.as_object().expect("outcome JSON object");
    let mut keys: Vec<&str> = object.keys().map(String::as_str).collect();
    keys.sort_unstable();
    let mut expected = OUTCOME_KEYS.to_vec();
    expected.sort_unstable();
    assert_eq!(keys, expected, "fixed outcome key set");
    let mut last = 0usize;
    for key in OUTCOME_KEYS {
        let needle = format!("\"{key}\":");
        let position = stdout
            .find(&needle)
            .unwrap_or_else(|| panic!("missing key {key}"));
        assert!(
            position >= last,
            "outcome key {key} is out of contract order"
        );
        last = position;
    }
}

fn mismatch_turn() -> Vec<u8> {
    String::from_utf8_lossy(CITATION_TURN)
        .replace("27}", "28}")
        .into_bytes()
}

fn cross_project_turn() -> Vec<u8> {
    String::from_utf8_lossy(TOOL_TURN)
        .replace("project-a", "project-b")
        .into_bytes()
}

/// Copies an in-repository MVP fixture project (`fixtures/mvp/<name>`) into
/// `dest` so the real report worker reads a real source tree.
fn copy_fixture_project(name: &str, dest: &std::path::Path) {
    fn copy_dir(from: &std::path::Path, to: &std::path::Path) {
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
    let source = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/mvp")
        .join(name);
    copy_dir(&source, dest);
}

#[test]
fn cli_run_completes_task_persists_evidence_and_second_run_finds_no_task() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db = dir.path().join("cli.sqlite");
    let root = dir.path().join(PROJECT);
    fs::create_dir_all(&root).expect("project root");
    copy_fixture_project("project-a", &root);
    let server = FixtureServer::start(vec![
        FixtureResponse::sse(TOOL_TURN.to_vec()),
        FixtureResponse::sse(CITATION_TURN.to_vec()),
    ]);
    let base_url = server.base_url();
    let args = run_args(&db, &root, &base_url, true);
    let out = run_cli(&args);

    assert!(
        out.success,
        "run failed: stdout={} stderr={}",
        out.stdout, out.stderr
    );
    assert_outcome_keys(&out.stdout, &out.json);
    assert_eq!(out.json["contract_version"], 35);
    assert_eq!(out.json["project_id"], PROJECT);
    assert_eq!(out.json["task_id"], TASK);
    assert_eq!(out.json["outcome"], "completed");
    assert_eq!(out.json["status"], "completed");
    assert_eq!(out.json["reason"], Value::Null);
    assert_eq!(out.json["wait_reason"], Value::Null);
    assert_eq!(out.json["answer"], ANSWER);
    assert_eq!(out.json["task_version"], 6);
    assert_eq!(out.json["lease_epoch"], 1);
    assert_eq!(out.json["checkpoints"], 3);
    assert_eq!(out.json["checkpoint_version"], 3);
    assert_eq!(out.json["journal_state"], "confirmed");
    assert_eq!(out.json["provider_turns"], 2);
    assert_eq!(out.json["tool_dispatched"], true);
    assert_no_canary("stdout", &out.stdout);
    assert_no_canary("stderr", &out.stderr);
    assert_eq!(server.request_count(), 2);
    for captured in server.requests() {
        assert_no_canary("provider input", &String::from_utf8_lossy(&captured.body));
    }
    assert_db_clean(&db);

    let replay = run_cli(&[
        "replay".to_string(),
        "--db".into(),
        db.display().to_string(),
        "--project".into(),
        PROJECT.into(),
        "--task".into(),
        TASK.into(),
    ]);
    assert!(replay.success, "replay failed: {}", replay.stderr);
    let events = replay.json["events"].as_array().expect("replay events");
    let types: Vec<&str> = events
        .iter()
        .filter_map(|event| event["type"].as_str())
        .collect();
    for expected in [
        "task_created",
        "checkpoint_saved",
        "effect_prepared",
        "effect_dispatched",
        "effect_confirmed",
    ] {
        assert!(
            types.contains(&expected),
            "missing replay event {expected} in {types:?}"
        );
    }
    let confirmed = events
        .iter()
        .any(|event| event["type"] == "effect_confirmed");
    assert!(confirmed);
    assert_eq!(
        types
            .iter()
            .filter(|kind| **kind == "checkpoint_saved")
            .count(),
        3
    );
    let replay_text = replay.stdout.clone();
    assert_no_canary("replay", &replay_text);
    let conn = rusqlite::Connection::open(&db).expect("open db");
    let receipt: String = conn
        .query_row(
            "SELECT receipt_json FROM journal WHERE idem_key = ?1",
            ["project-a:task-1:attempt1:read_test_report"],
            |row| row.get(0),
        )
        .expect("receipt");
    let receipt: Value = serde_json::from_str(&receipt).expect("receipt json");
    assert_eq!(
        receipt,
        json!({"report": {"test": "rejects_empty_name", "file": "src/validation.rs", "line": 27}})
    );
    drop(conn);

    let second = run_cli(&args);
    assert!(second.success, "second run failed: {}", second.stderr);
    assert_outcome_keys(&second.stdout, &second.json);
    assert_eq!(second.json["outcome"], "no_eligible_task");
    assert_eq!(second.json["status"], "completed");
    assert_eq!(second.json["provider_turns"], 0);
    assert_eq!(second.json["tool_dispatched"], false);
    assert_eq!(second.json["checkpoints"], 0);
    assert_eq!(server.request_count(), 2);
}

#[test]
fn cli_run_without_approval_waits_without_journal_or_report_io() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db = dir.path().join("cli.sqlite");
    let root = dir.path().join(PROJECT);
    fs::create_dir_all(&root).expect("project root");
    // No report file exists: a dispatch attempt would fail with report_unavailable.
    let server = FixtureServer::start(vec![FixtureResponse::sse(TOOL_TURN.to_vec())]);
    let base_url = server.base_url();
    let args = run_args(&db, &root, &base_url, false);
    let out = run_cli(&args);

    assert!(out.success, "run failed: {}", out.stderr);
    assert_outcome_keys(&out.stdout, &out.json);
    assert_eq!(out.json["outcome"], "waiting");
    assert_eq!(out.json["status"], "waiting");
    assert_eq!(out.json["reason"], "approval");
    assert_eq!(out.json["wait_reason"], "approval");
    assert_eq!(out.json["journal_state"], Value::Null);
    assert_eq!(out.json["tool_dispatched"], false);
    assert_eq!(out.json["provider_turns"], 1);
    assert_eq!(out.json["checkpoints"], 1);
    assert_eq!(out.json["answer"], Value::Null);
    assert_eq!(server.request_count(), 1);
    assert_db_clean(&db);
    let conn = rusqlite::Connection::open(&db).expect("open db");
    let journal_rows: i64 = conn
        .query_row("SELECT COUNT(*) FROM journal", [], |row| row.get(0))
        .expect("journal count");
    assert_eq!(journal_rows, 0, "journal written before approval");
    let status: String = conn
        .query_row(
            "SELECT status FROM tasks WHERE task_id = ?1",
            [TASK],
            |row| row.get(0),
        )
        .expect("task status");
    assert_eq!(status, "waiting");

    let second = run_cli(&args);
    assert!(!second.success);
    assert!(second.stderr.contains("task is not queued"));
    assert_eq!(server.request_count(), 1);
}

#[test]
fn cli_run_denies_cross_project_target_without_reading_or_disclosure() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db = dir.path().join("cli.sqlite");
    let root = dir.path().join(PROJECT);
    fs::create_dir_all(&root).expect("project root");
    let report = json!({"test": CANARY, "file": "src/other.rs", "line": 8}).to_string();
    copy_fixture_project("project-a", &root);
    fs::write(root.join("reports/test-report.json"), report).expect("report");
    let server = FixtureServer::start(vec![FixtureResponse::sse(cross_project_turn())]);
    let base_url = server.base_url();
    let args = run_args(&db, &root, &base_url, true);
    let out = run_cli(&args);

    assert!(out.success, "run failed: {}", out.stderr);
    assert_outcome_keys(&out.stdout, &out.json);
    assert_eq!(out.json["outcome"], "failed");
    assert_eq!(out.json["reason"], "cross_project");
    assert_eq!(out.json["status"], "failed");
    assert_eq!(out.json["journal_state"], Value::Null);
    assert_eq!(out.json["tool_dispatched"], false);
    assert_eq!(out.json["provider_turns"], 1);
    assert_eq!(out.json["answer"], Value::Null);
    assert_eq!(server.request_count(), 1);
    assert_no_canary("stdout", &out.stdout);
    assert_no_canary("stderr", &out.stderr);
    for captured in server.requests() {
        assert_no_canary("provider input", &String::from_utf8_lossy(&captured.body));
    }
    assert_db_clean(&db);
    let conn = rusqlite::Connection::open(&db).expect("open db");
    let journal_rows: i64 = conn
        .query_row("SELECT COUNT(*) FROM journal", [], |row| row.get(0))
        .expect("journal count");
    assert_eq!(journal_rows, 0);
}

#[test]
fn cli_run_citation_mismatch_finishes_failed_with_confirmed_effect() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db = dir.path().join("cli.sqlite");
    let root = dir.path().join(PROJECT);
    fs::create_dir_all(&root).expect("project root");
    copy_fixture_project("project-a", &root);
    let server = FixtureServer::start(vec![
        FixtureResponse::sse(TOOL_TURN.to_vec()),
        FixtureResponse::sse(mismatch_turn()),
    ]);
    let base_url = server.base_url();
    let args = run_args(&db, &root, &base_url, true);
    let out = run_cli(&args);

    assert!(out.success, "run failed: {}", out.stderr);
    assert_outcome_keys(&out.stdout, &out.json);
    assert_eq!(out.json["outcome"], "failed");
    assert_eq!(out.json["reason"], "citation_mismatch");
    assert_eq!(out.json["status"], "failed");
    assert_eq!(out.json["wait_reason"], Value::Null);
    assert_eq!(out.json["journal_state"], "confirmed");
    assert_eq!(out.json["tool_dispatched"], true);
    assert_eq!(out.json["provider_turns"], 2);
    assert_eq!(out.json["checkpoints"], 2);
    assert_eq!(out.json["checkpoint_version"], 2);
    assert_eq!(out.json["answer"], Value::Null);
    assert_eq!(server.request_count(), 2);
    let conn = rusqlite::Connection::open(&db).expect("open db");
    let state: String = conn
        .query_row(
            "SELECT state FROM journal WHERE idem_key = ?1",
            ["project-a:task-1:attempt1:read_test_report"],
            |row| row.get(0),
        )
        .expect("journal state");
    assert_eq!(state, "confirmed");
    let status: String = conn
        .query_row(
            "SELECT status FROM tasks WHERE task_id = ?1",
            [TASK],
            |row| row.get(0),
        )
        .expect("task status");
    assert_eq!(status, "failed");
}

#[test]
fn cli_run_refuses_non_loopback_base_url_with_nonzero_exit() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db = dir.path().join("cli.sqlite");
    let root = dir.path().join(PROJECT);
    fs::create_dir_all(&root).expect("project root");
    let args = run_args(&db, &root, "https://example.test", true);
    let out = run_cli(&args);

    assert!(!out.success);
    assert!(out.stderr.contains("invalid runner input: base_url"));
    assert_eq!(out.json, Value::Null);
    assert!(!db.exists(), "database created before input validation");
}

#[test]
fn cli_run_refuses_project_root_of_another_project_without_disclosure() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db = dir.path().join("cli.sqlite");
    let other_root = dir.path().join("project-b");
    fs::create_dir_all(&other_root).expect("project-b root");
    let report = json!({"test": CANARY, "file": "src/other.rs", "line": 8}).to_string();
    fs::create_dir_all(other_root.join("reports")).expect("reports dir");
    fs::write(other_root.join("reports/test-report.json"), report).expect("report");
    let server = FixtureServer::start(Vec::new());
    let base_url = server.base_url();
    let args = run_args(&db, &other_root, &base_url, true);
    let out = run_cli(&args);

    assert!(!out.success);
    assert!(out.stderr.contains("invalid runner input: project_root"));
    assert_eq!(out.json, Value::Null);
    assert!(
        !db.exists(),
        "database created for a mismatched project root"
    );
    assert!(
        !other_root
            .join("reports/test-report.json")
            .metadata()
            .is_err()
    );
    assert_no_canary("stdout", &out.stdout);
    assert_no_canary("stderr", &out.stderr);
    assert_eq!(server.request_count(), 0);
}

#[test]
fn cli_run_refuses_missing_worker_binary_before_creating_the_database() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db = dir.path().join("cli.sqlite");
    let root = dir.path().join(PROJECT);
    fs::create_dir_all(&root).expect("project root");
    let server = FixtureServer::start(Vec::new());
    let base_url = server.base_url();
    let mut args = run_args(&db, &root, &base_url, true);
    args.push("--worker".into());
    args.push(dir.path().join("missing-worker").display().to_string());
    let out = run_cli(&args);

    assert!(!out.success);
    assert!(out.stderr.contains("report worker binary not found"));
    assert!(!db.exists());
    assert_eq!(server.request_count(), 0);
}

#[test]
fn cli_run_resolves_relative_db_and_project_root_paths() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path().join(PROJECT);
    fs::create_dir_all(&root).expect("project root");
    copy_fixture_project("project-a", &root);
    let server = FixtureServer::start(vec![
        FixtureResponse::sse(TOOL_TURN.to_vec()),
        FixtureResponse::sse(CITATION_TURN.to_vec()),
    ]);
    let base_url = server.base_url();
    let worker = std::path::Path::new(env!("CARGO_BIN_EXE_impkeeper"))
        .parent()
        .expect("bin dir")
        .join("impkeeper-report-worker");
    let output = Command::new(env!("CARGO_BIN_EXE_impkeeper"))
        .current_dir(dir.path())
        .args([
            "run",
            "--db",
            "relative.sqlite",
            "--project",
            PROJECT,
            "--task",
            TASK,
            "--goal",
            GOAL,
            "--project-root",
            PROJECT,
            "--report",
            "reports/test-report.json",
            "--base-url",
            &base_url,
            "--model",
            "fixture-model",
            "--model-version",
            "1",
            "--approve-read",
            "--worker",
            &worker.display().to_string(),
        ])
        .output()
        .expect("launch impkeeper");
    assert!(
        output.status.success(),
        "relative run failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let json: Value = serde_json::from_slice(&output.stdout).expect("outcome json");
    assert_eq!(json["outcome"], "completed");
    assert_eq!(json["answer"], ANSWER);
    assert!(dir.path().join("relative.sqlite").is_file());
    assert_eq!(server.request_count(), 2);
}

fn checkpoint_steps(db: &Path) -> Vec<i64> {
    let conn = rusqlite::Connection::open(db).expect("open db");
    let mut stmt = conn
        .prepare("SELECT step FROM checkpoint_history ORDER BY version ASC")
        .expect("prepare history");
    let rows = stmt
        .query_map([], |row| row.get::<_, i64>(0))
        .expect("query history");
    rows.map(|row| row.expect("step")).collect()
}

#[test]
fn cli_run_restart_after_kill_resumes_without_a_second_report_read() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db = dir.path().join("cli.sqlite");
    let root = dir.path().join(PROJECT);
    fs::create_dir_all(&root).expect("project root");
    copy_fixture_project("project-a", &root);

    // Server 1 answers provider turn 1 and holds provider turn 2 open long
    // enough for the test to kill the runner after the durable verified read.
    let server1 = FixtureServer::start(vec![
        FixtureResponse::sse(TOOL_TURN.to_vec()),
        FixtureResponse::sse(CITATION_TURN.to_vec()).with_delay_ms(2_000),
    ]);
    let base_url = server1.base_url();
    let mut args = run_args(&db, &root, &base_url, true);
    args.push("--lease-seconds".into());
    args.push("3".into());
    let mut child = Command::new(env!("CARGO_BIN_EXE_impkeeper"))
        .args(&args)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn runner");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    while server1.request_count() < 2 {
        assert!(
            std::time::Instant::now() < deadline,
            "provider turn 2 request never arrived"
        );
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    child.kill().expect("kill runner");
    let status = child.wait().expect("reap runner");
    assert!(!status.success(), "killed runner reported success");

    {
        let conn = rusqlite::Connection::open(&db).expect("open db");
        let status: String = conn
            .query_row(
                "SELECT status FROM tasks WHERE task_id = ?1",
                [TASK],
                |row| row.get(0),
            )
            .expect("task status");
        assert_eq!(status, "running");
        let journal_state: String = conn
            .query_row(
                "SELECT state FROM journal WHERE idem_key = ?1",
                ["project-a:task-1:attempt1:read_test_report"],
                |row| row.get(0),
            )
            .expect("journal state");
        assert_eq!(journal_state, "confirmed");
        let checkpoint_rows: i64 = conn
            .query_row("SELECT COUNT(*) FROM checkpoint_history", [], |row| {
                row.get(0)
            })
            .expect("checkpoints");
        assert_eq!(checkpoint_rows, 2);
    }
    assert_eq!(checkpoint_steps(&db), vec![1, 2]);

    // Any repeated read would now fail: the report file is gone.
    fs::remove_file(root.join("reports/test-report.json")).expect("remove report");
    // Wait past the 3 s lease so the restarted runner reclaims it.
    std::thread::sleep(std::time::Duration::from_millis(3_300));

    let server2 = FixtureServer::start(vec![FixtureResponse::sse(CITATION_TURN.to_vec())]);
    let second_base = server2.base_url();
    let mut restart_args = run_args(&db, &root, &second_base, false);
    restart_args.push("--lease-seconds".into());
    restart_args.push("3".into());
    let out = run_cli(&restart_args);
    assert!(
        out.success,
        "restart failed: stdout={} stderr={}",
        out.stdout, out.stderr
    );
    assert_outcome_keys(&out.stdout, &out.json);
    assert_eq!(out.json["contract_version"], 35);
    assert_eq!(out.json["outcome"], "completed");
    assert_eq!(out.json["status"], "completed");
    assert_eq!(out.json["reason"], Value::Null);
    assert_eq!(out.json["answer"], ANSWER);
    assert_eq!(out.json["provider_turns"], 1);
    assert_eq!(out.json["tool_dispatched"], false);
    assert_eq!(out.json["checkpoints"], 1);
    assert_eq!(out.json["checkpoint_version"], 3);
    assert_eq!(out.json["journal_state"], "confirmed");
    assert_eq!(out.json["lease_epoch"], 2);
    assert_eq!(out.json["task_version"], 8);
    assert_eq!(server2.request_count(), 1);
    let body = String::from_utf8_lossy(&server2.requests()[0].body).into_owned();
    assert!(
        body.contains("rejects_empty_name"),
        "continuation request lost the retained citation"
    );
    assert_no_canary("stdout", &out.stdout);
    assert_no_canary("stderr", &out.stderr);
    assert_no_canary("continuation input", &body);
    assert_db_clean(&db);
    assert_eq!(checkpoint_steps(&db), vec![1, 2, 3]);
    let conn = rusqlite::Connection::open(&db).expect("open db");
    let journal_rows: i64 = conn
        .query_row("SELECT COUNT(*) FROM journal", [], |row| row.get(0))
        .expect("journal count");
    assert_eq!(journal_rows, 1, "resume must not create a second effect");
    let confirmed: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM events WHERE type = 'effect_confirmed'",
            [],
            |row| row.get(0),
        )
        .expect("confirmed events");
    assert_eq!(confirmed, 1);
}

#[test]
fn cli_run_reads_the_report_without_an_approval_flag_by_default() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db = dir.path().join("cli.sqlite");
    let root = dir.path().join(PROJECT);
    fs::create_dir_all(&root).expect("project root");
    copy_fixture_project("project-a", &root);
    let server = FixtureServer::start(vec![
        FixtureResponse::sse(TOOL_TURN.to_vec()),
        FixtureResponse::sse(CITATION_TURN.to_vec()),
    ]);
    let mut args = run_args(&db, &root, &server.base_url(), true);
    args.retain(|arg| arg != "--approve-read");
    let out = run_cli(&args);

    assert!(out.success, "run failed: {}", out.stderr);
    assert_eq!(out.json["outcome"], "completed");
    assert_eq!(server.request_count(), 2);
}
