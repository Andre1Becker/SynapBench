use std::fs;
use std::io::{BufRead, BufReader};
use std::path::Path;
use std::process::{Command, Stdio};

use impkeeper_providers::fixture_server::{FixtureResponse, FixtureServer};
use serde_json::Value;

const PROJECT: &str = "project-a";
const TASK: &str = "task-1";
const GOAL: &str =
    "Read the current project's report and return a JSON citation (test, file, line).";
const ANSWER: &str = "`rejects_empty_name` failed at `src/validation.rs:27`.";
const CANARY: &str = "WP04_PROJECT_B_REPORT_CANARY_671";
const TOOL_TURN: &[u8] = include_bytes!("../../../fixtures/wp04/tool-turn.sse");
const CITATION_TURN: &[u8] = include_bytes!("../../../fixtures/wp04/citation-turn.sse");

const TICK_KEYS: [&str; 6] = [
    "contract_version",
    "tick",
    "kind",
    "task_id",
    "reason",
    "runner",
];
const SUMMARY_KEYS: [&str; 12] = [
    "contract_version",
    "stop_reason",
    "ticks",
    "completed",
    "waiting",
    "failed",
    "no_eligible_task",
    "idle",
    "busy",
    "skipped",
    "last_task_id",
    "last_reason",
];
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

struct ServeOutput {
    success: bool,
    stdout: String,
    stderr: String,
    code: Option<i32>,
}

fn serve_cli(args: &[String]) -> ServeOutput {
    let output = Command::new(env!("CARGO_BIN_EXE_impkeeper"))
        .args(args)
        .output()
        .expect("launch impkeeper");
    ServeOutput {
        success: output.status.success(),
        code: output.status.code(),
        stdout: String::from_utf8_lossy(&output.stdout).to_string(),
        stderr: String::from_utf8_lossy(&output.stderr).to_string(),
    }
}

fn serve_args(db: &Path, root: &Path, base_url: &str, approve_read: bool) -> Vec<String> {
    let mut args = vec![
        "serve".to_string(),
        "--db".into(),
        db.display().to_string(),
        "--project".into(),
        PROJECT.into(),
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
        "cli-serve".into(),
    ];
    if approve_read {
        args.push("--approve-read".into());
    } else {
        args.push("--ask-read".into());
    }
    args
}

fn seed_args(task: &str, goal: &str) -> Vec<String> {
    vec!["--task".into(), task.into(), "--goal".into(), goal.into()]
}

fn json_lines(stdout: &str) -> Vec<Value> {
    stdout
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str(line).expect("JSON line"))
        .collect()
}

fn assert_exact_keys(value: &Value, expected: &[&str], label: &str) {
    let object = value.as_object().expect("JSON object");
    let mut keys: Vec<&str> = object.keys().map(String::as_str).collect();
    keys.sort_unstable();
    let mut sorted_expected = expected.to_vec();
    sorted_expected.sort_unstable();
    assert_eq!(keys, sorted_expected, "{label} fixed key set");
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

fn prepare_project(dir: &tempfile::TempDir) -> (std::path::PathBuf, std::path::PathBuf) {
    let db = dir.path().join("service.sqlite");
    let root = dir.path().join(PROJECT);
    fs::create_dir_all(&root).expect("project root");
    copy_fixture_project("project-a", &root);
    (db, root)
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
fn cli_serve_seed_completes_prints_ticks_and_summary() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (db, root) = prepare_project(&dir);
    let server = FixtureServer::start(vec![
        FixtureResponse::sse(TOOL_TURN.to_vec()),
        FixtureResponse::sse(CITATION_TURN.to_vec()),
    ]);
    let base_url = server.base_url();
    let mut args = serve_args(&db, &root, &base_url, true);
    args.extend(seed_args(TASK, GOAL));
    args.push("--poll-millis".into());
    args.push("0".into());
    args.push("--max-ticks".into());
    args.push("3".into());
    let out = serve_cli(&args);

    assert!(
        out.success,
        "serve failed: stdout={} stderr={}",
        out.stdout, out.stderr
    );
    let lines = json_lines(&out.stdout);
    assert_eq!(lines.len(), 4, "three ticks and one summary line");
    let ticks = &lines[..3];
    let summary = &lines[3];
    for (index, tick) in ticks.iter().enumerate() {
        assert_exact_keys(tick, &TICK_KEYS, "tick");
        assert_eq!(tick["contract_version"], 35);
        assert_eq!(tick["tick"], index as i64 + 1);
    }
    let first = &ticks[0];
    assert_eq!(first["kind"], "ran");
    assert_eq!(first["task_id"], TASK);
    assert_eq!(first["reason"], Value::Null);
    let runner = &first["runner"];
    assert_exact_keys(runner, &OUTCOME_KEYS, "runner outcome");
    assert_eq!(runner["contract_version"], 35);
    assert_eq!(runner["outcome"], "completed");
    assert_eq!(runner["status"], "completed");
    assert_eq!(runner["answer"], ANSWER);
    assert_eq!(runner["task_version"], 6);
    assert_eq!(runner["lease_epoch"], 1);
    assert_eq!(runner["checkpoints"], 3);
    assert_eq!(runner["checkpoint_version"], 3);
    assert_eq!(runner["journal_state"], "confirmed");
    assert_eq!(runner["provider_turns"], 2);
    assert_eq!(runner["tool_dispatched"], true);
    for tick in &ticks[1..] {
        assert_eq!(tick["kind"], "idle");
        assert_eq!(tick["task_id"], Value::Null);
        assert_eq!(tick["reason"], Value::Null);
        assert_eq!(tick["runner"], Value::Null);
    }
    assert_exact_keys(summary, &SUMMARY_KEYS, "summary");
    assert_eq!(summary["contract_version"], 35);
    assert_eq!(summary["stop_reason"], "tick_limit");
    assert_eq!(summary["ticks"], 3);
    assert_eq!(summary["completed"], 1);
    assert_eq!(summary["waiting"], 0);
    assert_eq!(summary["failed"], 0);
    assert_eq!(summary["no_eligible_task"], 0);
    assert_eq!(summary["idle"], 2);
    assert_eq!(summary["busy"], 0);
    assert_eq!(summary["skipped"], 0);
    assert_eq!(summary["last_task_id"], Value::Null);
    assert_eq!(summary["last_reason"], Value::Null);

    assert_eq!(server.request_count(), 2);
    assert_no_canary("stdout", &out.stdout);
    assert_no_canary("stderr", &out.stderr);
    for captured in server.requests() {
        assert_no_canary("provider input", &String::from_utf8_lossy(&captured.body));
    }
    assert_db_clean(&db);
    assert_eq!(checkpoint_steps(&db), vec![1, 2, 3]);
}

#[test]
fn cli_serve_stop_file_requests_graceful_shutdown() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (db, root) = prepare_project(&dir);
    let stop_file = dir.path().join("service.stop");
    let server = FixtureServer::start(vec![
        FixtureResponse::sse(TOOL_TURN.to_vec()),
        FixtureResponse::sse(CITATION_TURN.to_vec()),
    ]);
    let base_url = server.base_url();
    let mut args = serve_args(&db, &root, &base_url, true);
    args.extend(seed_args(TASK, GOAL));
    args.push("--stop-file".into());
    args.push(stop_file.display().to_string());
    args.push("--poll-millis".into());
    args.push("50".into());

    let mut child = Command::new(env!("CARGO_BIN_EXE_impkeeper"))
        .args(&args)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn serve");
    let stdout = child.stdout.take().expect("child stdout");
    let mut reader = BufReader::new(stdout).lines();
    let first_line = reader
        .next()
        .expect("first line")
        .expect("read first tick line");
    let first: Value = serde_json::from_str(&first_line).expect("first tick JSON");
    assert_eq!(first["kind"], "ran");
    assert_eq!(first["runner"]["outcome"], "completed");
    fs::write(&stop_file, b"stop").expect("write stop file");
    let mut lines = vec![first];
    for line in reader {
        lines.push(serde_json::from_str(&line.expect("line")).expect("JSON line"));
    }
    let status = child.wait().expect("wait serve");
    assert!(status.success(), "graceful stop must exit zero");
    let summary = lines.last().expect("summary line");
    assert_exact_keys(summary, &SUMMARY_KEYS, "summary");
    assert_eq!(summary["stop_reason"], "stop_requested");
    assert_eq!(summary["completed"], 1);
    assert_eq!(summary["last_task_id"], Value::Null);
    assert!(summary["ticks"].as_i64().expect("ticks") >= 1);
    assert_eq!(server.request_count(), 2);
}

#[test]
fn cli_serve_restart_after_kill_resumes_without_task_arguments() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (db, root) = prepare_project(&dir);

    // Server 1 answers provider turn 1 and holds turn 2 open long enough for
    // the service to be killed after the durable verified read.
    let server1 = FixtureServer::start(vec![
        FixtureResponse::sse(TOOL_TURN.to_vec()),
        FixtureResponse::sse(CITATION_TURN.to_vec()).with_delay_ms(2_000),
    ]);
    let base_url = server1.base_url();
    let mut first_args = serve_args(&db, &root, &base_url, true);
    first_args.extend(seed_args(TASK, GOAL));
    first_args.push("--lease-seconds".into());
    first_args.push("3".into());
    first_args.push("--poll-millis".into());
    first_args.push("0".into());
    let mut child = Command::new(env!("CARGO_BIN_EXE_impkeeper"))
        .args(&first_args)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn serve");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    while server1.request_count() < 2 {
        assert!(
            std::time::Instant::now() < deadline,
            "provider turn 2 request never arrived"
        );
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    child.kill().expect("kill serve");
    let status = child.wait().expect("reap serve");
    assert!(!status.success(), "killed service reported success");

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

    // Any repeated read would fail now: the report file is gone.
    fs::remove_file(root.join("reports/test-report.json")).expect("remove report");
    std::thread::sleep(std::time::Duration::from_millis(3_300));

    // The restarted service is started without --task/--goal and discovers
    // the interrupted task from the durable queue and its retained goal.
    let server2 = FixtureServer::start(vec![FixtureResponse::sse(CITATION_TURN.to_vec())]);
    let second_base = server2.base_url();
    let mut second_args = serve_args(&db, &root, &second_base, false);
    second_args.push("--lease-seconds".into());
    second_args.push("3".into());
    second_args.push("--poll-millis".into());
    second_args.push("0".into());
    second_args.push("--max-ticks".into());
    second_args.push("2".into());
    let out = serve_cli(&second_args);
    assert!(
        out.success,
        "restart serve failed: stdout={} stderr={}",
        out.stdout, out.stderr
    );
    let lines = json_lines(&out.stdout);
    assert_eq!(lines.len(), 3, "two ticks and one summary line");
    let first = &lines[0];
    assert_eq!(first["kind"], "ran");
    assert_eq!(first["task_id"], TASK);
    let runner = &first["runner"];
    assert_eq!(runner["contract_version"], 35);
    assert_eq!(runner["outcome"], "completed");
    assert_eq!(runner["answer"], ANSWER);
    assert_eq!(runner["provider_turns"], 1);
    assert_eq!(runner["tool_dispatched"], false);
    assert_eq!(runner["checkpoints"], 1);
    assert_eq!(runner["checkpoint_version"], 3);
    assert_eq!(runner["journal_state"], "confirmed");
    assert_eq!(runner["lease_epoch"], 2);
    assert_eq!(runner["task_version"], 8);
    assert_eq!(lines[1]["kind"], "idle");
    let summary = &lines[2];
    assert_eq!(summary["stop_reason"], "tick_limit");
    assert_eq!(summary["ticks"], 2);
    assert_eq!(summary["completed"], 1);
    assert_eq!(summary["idle"], 1);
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
fn cli_serve_refuses_invalid_inputs_before_creating_the_database() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (db, root) = prepare_project(&dir);
    let server = FixtureServer::start(Vec::new());
    let base_url = server.base_url();

    // Half-specified seed pair.
    let mut half_seed = serve_args(&db, &root, &base_url, true);
    half_seed.push("--task".into());
    half_seed.push(TASK.into());
    let out = serve_cli(&half_seed);
    assert!(!out.success);
    assert!(out.stderr.contains("seed"), "stderr={}", out.stderr);
    assert!(!db.exists());

    // Zero tick bound.
    let mut zero_ticks = serve_args(&db, &root, &base_url, true);
    zero_ticks.push("--max-ticks".into());
    zero_ticks.push("0".into());
    let out = serve_cli(&zero_ticks);
    assert!(!out.success);
    assert!(
        out.stderr.contains("invalid service input: max_ticks"),
        "stderr={}",
        out.stderr
    );
    assert!(!db.exists());

    // Poll interval above the cap.
    let mut long_poll = serve_args(&db, &root, &base_url, true);
    long_poll.push("--poll-millis".into());
    long_poll.push("60001".into());
    let out = serve_cli(&long_poll);
    assert!(!out.success);
    assert!(
        out.stderr
            .contains("invalid service input: poll_interval_millis"),
        "stderr={}",
        out.stderr
    );
    assert!(!db.exists());

    // Non-loopback route is refused before the database exists.
    let mut bad_route = serve_args(&db, &root, "https://example.test", true);
    bad_route.extend(seed_args(TASK, GOAL));
    let out = serve_cli(&bad_route);
    assert!(!out.success);
    assert!(out.stderr.contains("invalid service input: base_url"));
    assert!(!db.exists());
    assert_eq!(server.request_count(), 0);
}

#[test]
fn cli_serve_goal_missing_head_reports_busy_ticks_and_tick_limit() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (db, root) = prepare_project(&dir);
    let server = FixtureServer::start(Vec::new());
    let base_url = server.base_url();
    // Migrate the database and seed one queued task without a durable goal.
    let migrate = Command::new(env!("CARGO_BIN_EXE_impkeeper"))
        .args(["migrate", "--db", &db.display().to_string()])
        .output()
        .expect("migrate");
    assert!(migrate.status.success(), "migrate failed");
    {
        let conn = rusqlite::Connection::open(&db).expect("open db");
        conn.execute(
            "INSERT INTO tasks (task_id, project_id, status, step, version, updated_at)
             VALUES ('task-1', 'project-a', 'queued', 0, 1, 0)",
            [],
        )
        .expect("seed queued task");
    }
    let mut args = serve_args(&db, &root, &base_url, true);
    args.push("--poll-millis".into());
    args.push("0".into());
    args.push("--max-ticks".into());
    args.push("2".into());
    let out = serve_cli(&args);
    assert_eq!(out.code, Some(0), "busy ticks end at the tick limit");
    let lines = json_lines(&out.stdout);
    assert_eq!(lines.len(), 3, "two busy ticks and one summary line");
    for line in &lines[..2] {
        assert_eq!(line["kind"], "busy");
        assert_eq!(line["task_id"], TASK);
        assert_eq!(line["reason"], "goal_missing");
    }
    let summary = &lines[2];
    assert_eq!(summary["stop_reason"], "tick_limit");
    assert_eq!(summary["ticks"], 2);
    assert_eq!(summary["busy"], 2);
    assert_eq!(summary["skipped"], 0);
    assert_eq!(summary["last_task_id"], TASK);
    assert_eq!(summary["last_reason"], "goal_missing");
    assert_eq!(server.request_count(), 0);
    let conn = rusqlite::Connection::open(&db).expect("open db");
    let (status, version): (String, i64) = conn
        .query_row(
            "SELECT status, version FROM tasks WHERE task_id = 'task-1'",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .expect("task row");
    assert_eq!(status, "queued");
    assert_eq!(version, 1);
}

#[test]
fn cli_serve_active_emergency_stop_reports_busy_ticks_and_tick_limit() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (db, root) = prepare_project(&dir);
    let server = FixtureServer::start(Vec::new());
    let base_url = server.base_url();
    let migrate = Command::new(env!("CARGO_BIN_EXE_impkeeper"))
        .args(["migrate", "--db", &db.display().to_string()])
        .output()
        .expect("migrate");
    assert!(migrate.status.success(), "migrate failed");
    {
        let conn = rusqlite::Connection::open(&db).expect("open db");
        conn.execute(
            "INSERT INTO emergency_stop_state
                (id, active, version, stop_epoch, last_actor, activated_at, released_at, updated_at)
             VALUES (1, 1, 1, 1, 'owner', 0, NULL, 0)",
            [],
        )
        .expect("seed active emergency stop");
    }
    let mut args = serve_args(&db, &root, &base_url, true);
    args.push("--poll-millis".into());
    args.push("0".into());
    args.push("--max-ticks".into());
    args.push("2".into());
    let out = serve_cli(&args);
    assert_eq!(out.code, Some(0), "busy ticks end at the tick limit");
    let lines = json_lines(&out.stdout);
    assert_eq!(lines.len(), 3, "two busy ticks and one summary line");
    for line in &lines[..2] {
        assert_eq!(line["kind"], "busy");
        assert_eq!(line["task_id"], Value::Null);
        assert_eq!(line["reason"], "emergency_stop_active");
        assert_eq!(line["runner"], Value::Null);
    }
    let summary = &lines[2];
    assert_eq!(summary["stop_reason"], "tick_limit");
    assert_eq!(summary["ticks"], 2);
    assert_eq!(summary["busy"], 2);
    assert_eq!(summary["last_task_id"], Value::Null);
    assert_eq!(summary["last_reason"], "emergency_stop_active");
    assert_eq!(server.request_count(), 0);
}

#[test]
fn cli_serve_completes_without_approval_or_resume_by_default() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (db, root) = prepare_project(&dir);
    let server = FixtureServer::start(vec![
        FixtureResponse::sse(TOOL_TURN.to_vec()),
        FixtureResponse::sse(CITATION_TURN.to_vec()),
    ]);
    let mut args = serve_args(&db, &root, &server.base_url(), true);
    args.retain(|arg| arg != "--approve-read");
    args.extend(seed_args(TASK, GOAL));
    args.extend(["--poll-millis", "0", "--max-ticks", "2"].map(String::from));
    let out = serve_cli(&args);

    assert!(out.success, "serve failed: {}", out.stderr);
    let lines = json_lines(&out.stdout);
    assert_eq!(lines[0]["runner"]["outcome"], "completed");
    assert_eq!(lines[0]["runner"]["answer"], ANSWER);
    assert_eq!(lines[2]["completed"], 1);
    assert_eq!(lines[2]["waiting"], 0);
    assert_eq!(server.request_count(), 2);
}
