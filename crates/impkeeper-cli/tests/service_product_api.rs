use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use impkeeper_core::clock::{Clock, SystemClock};
use impkeeper_core::event::{EventType, NewEvent};
use impkeeper_core::ids::DeterministicRandom;
use impkeeper_core::quota::{LimitScope, QuotaLabel, QuotaWindow};
use impkeeper_core::redaction::Redactor;
use impkeeper_core::task::TaskStatus;
use impkeeper_providers::fixture_server::{FixtureResponse, FixtureServer};
use impkeeper_storage::{Database, QuotaSnapshotDraft, Transition};
use serde_json::{Value, json};

const PROJECT: &str = "project-a";
const TASK: &str = "task-1";
const GOAL: &str =
    "Read the current project's report and return a JSON citation (test, file, line).";
const ANSWER: &str = "`rejects_empty_name` failed at `src/validation.rs:27`.";
const CANARY: &str = "WP04_PROJECT_B_REPORT_CANARY_671";
const TOOL_TURN: &[u8] = include_bytes!("../../../fixtures/wp04/tool-turn.sse");
const CITATION_TURN: &[u8] = include_bytes!("../../../fixtures/wp04/citation-turn.sse");
const ENROLL_TOKEN: &str = "enroll-token-7f3c9a2e51";
const ORIGIN: &str = "http://localhost:5173";

const READY_KEYS: [&str; 3] = ["contract_version", "kind", "address"];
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
const LIST_KEYS: [&str; 4] = ["contract_version", "project_id", "tasks", "truncated"];
const DETAIL_KEYS: [&str; 2] = ["contract_version", "task"];
const TASK_KEYS: [&str; 9] = [
    "task_id",
    "status",
    "step",
    "version",
    "attempt",
    "wait_reason",
    "resume_policy",
    "next_eligible_at",
    "updated_at",
];
const FRAME_KEYS: [&str; 3] = ["contract_version", "cursor", "event"];
const EVENT_KEYS: [&str; 8] = [
    "seq",
    "project_id",
    "task_id",
    "type",
    "payload",
    "state_version",
    "created_at",
    "schema_version",
];

struct ChildGuard(Option<Child>);

impl ChildGuard {
    fn new(child: Child) -> Self {
        Self(Some(child))
    }

    fn wait(&mut self) -> std::process::ExitStatus {
        self.0
            .take()
            .expect("child already waited")
            .wait()
            .expect("wait serve")
    }

    fn kill(&mut self) -> std::process::ExitStatus {
        let mut child = self.0.take().expect("child already waited");
        child.kill().expect("kill serve");
        child.wait().expect("reap serve")
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(child) = &mut self.0 {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

struct GatedProvider {
    addr: SocketAddr,
    release: Arc<(Mutex<bool>, Condvar)>,
    requests: Arc<Mutex<Vec<String>>>,
    shutdown: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl GatedProvider {
    fn start() -> Self {
        Self::start_gating(1)
    }

    /// Holds the response of request number `gated` (0-based) until `release`.
    fn start_gating(gated: usize) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind gated provider");
        let addr = listener.local_addr().expect("gated provider addr");
        let release = Arc::new((Mutex::new(false), Condvar::new()));
        let requests = Arc::new(Mutex::new(Vec::new()));
        let shutdown = Arc::new(AtomicBool::new(false));
        let release_thread = Arc::clone(&release);
        let requests_thread = Arc::clone(&requests);
        let shutdown_thread = Arc::clone(&shutdown);
        let handle = thread::spawn(move || {
            let mut served = 0usize;
            for incoming in listener.incoming() {
                if shutdown_thread.load(Ordering::SeqCst) {
                    break;
                }
                let Ok(mut stream) = incoming else { continue };
                let Ok(clone) = stream.try_clone() else {
                    continue;
                };
                let mut reader = BufReader::new(clone);
                let mut raw = String::new();
                let mut request_line = String::new();
                if reader.read_line(&mut request_line).unwrap_or(0) == 0 {
                    continue;
                }
                raw.push_str(&request_line);
                let mut content_length = 0usize;
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 {
                        break;
                    }
                    raw.push_str(&line);
                    let trimmed = line.trim_end_matches(['\r', '\n']);
                    if trimmed.is_empty() {
                        break;
                    }
                    if let Some((name, value)) = trimmed.split_once(':')
                        && name.trim().eq_ignore_ascii_case("content-length")
                    {
                        content_length = value.trim().parse().unwrap_or(0);
                    }
                }
                if content_length > 0 {
                    let mut body = vec![0u8; content_length];
                    if reader.read_exact(&mut body).is_err() {
                        continue;
                    }
                    raw.push_str(&String::from_utf8_lossy(&body));
                }
                requests_thread
                    .lock()
                    .expect("provider requests lock")
                    .push(raw);
                if served >= gated {
                    let (lock, cv) = &*release_thread;
                    let mut released = lock.lock().expect("release lock");
                    while !*released {
                        released = cv.wait(released).expect("release wait");
                    }
                }
                let body: &[u8] = if served == 0 || (gated == 0 && served == 1) {
                    TOOL_TURN
                } else {
                    CITATION_TURN
                };
                served += 1;
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(head.as_bytes());
                let _ = stream.write_all(body);
                let _ = stream.flush();
            }
        });
        Self {
            addr,
            release,
            requests,
            shutdown,
            handle: Some(handle),
        }
    }

    fn base_url(&self) -> String {
        format!("http://127.0.0.1:{}", self.addr.port())
    }

    /// Holds every later response again until the next `release`.
    fn hold(&self) {
        *self.release.0.lock().expect("release lock") = false;
    }

    fn release(&self) {
        let (lock, cv) = &*self.release;
        *lock.lock().expect("release lock") = true;
        cv.notify_all();
    }

    fn request_count(&self) -> usize {
        self.requests.lock().expect("provider requests lock").len()
    }

    fn requests_text(&self) -> String {
        self.requests
            .lock()
            .expect("provider requests lock")
            .join("\n")
    }
}

impl Drop for GatedProvider {
    fn drop(&mut self) {
        self.release();
        self.shutdown.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(self.addr);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn assert_exact_keys(value: &Value, expected: &[&str], label: &str) {
    let object = value
        .as_object()
        .unwrap_or_else(|| panic!("{label}: not a JSON object: {value}"));
    let mut keys: Vec<&str> = object.keys().map(String::as_str).collect();
    keys.sort_unstable();
    let mut expected_sorted = expected.to_vec();
    expected_sorted.sort_unstable();
    assert_eq!(keys, expected_sorted, "{label} fixed key set");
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

fn api_args(addr: &str, origin: &str, audit_db: &Path, token_file: &Path) -> Vec<String> {
    vec![
        "--api-addr".into(),
        addr.into(),
        "--api-allowed-origin".into(),
        origin.into(),
        "--api-audit-db".into(),
        audit_db.display().to_string(),
        "--api-enrollment-token-file".into(),
        token_file.display().to_string(),
    ]
}

fn raw_http(addr: SocketAddr, request: &str) -> (u16, String, String) {
    let mut stream = TcpStream::connect(addr).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    stream.write_all(request.as_bytes()).unwrap();
    let mut raw = Vec::new();
    let _ = stream.read_to_end(&mut raw);
    let text = String::from_utf8_lossy(&raw).to_string();
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((text.as_str(), ""));
    let status = head
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    (status, head.to_string(), body.to_string())
}

fn raw_unix_http(path: &Path, request: &str) -> (u16, String, String) {
    use std::os::unix::net::UnixStream;
    let mut stream = UnixStream::connect(path).expect("connect unix socket");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    stream.write_all(request.as_bytes()).unwrap();
    let mut raw = Vec::new();
    let _ = stream.read_to_end(&mut raw);
    let text = String::from_utf8_lossy(&raw).to_string();
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((text.as_str(), ""));
    let status = head
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    (status, head.to_string(), body.to_string())
}

fn enroll(addr: SocketAddr, token: &str) -> (String, String) {
    let request = format!(
        "POST /api/v1/auth/enroll HTTP/1.1\r\nHost: localhost\r\nX-Enrollment-Token: {token}\r\nX-Device-Name: test-device\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    );
    let (status, _, body) = raw_http(addr, &request);
    assert_eq!(status, 200, "enroll failed: {body}");
    let value: Value = serde_json::from_str(&body).expect("enroll JSON");
    (
        value["cookie_value"].as_str().unwrap().to_string(),
        value["csrf_token"].as_str().unwrap().to_string(),
    )
}

fn get_json(addr: SocketAddr, path: &str, cookie: &str) -> (u16, Value) {
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: localhost\r\nCookie: impkeeper_session={cookie}\r\nConnection: close\r\n\r\n"
    );
    let (status, _, body) = raw_http(addr, &request);
    let value: Value = serde_json::from_str(&body)
        .unwrap_or_else(|_| panic!("GET {path} returned non-JSON body: {body}"));
    (status, value)
}

fn post_with_session(
    addr: SocketAddr,
    path: &str,
    cookie: &str,
    csrf: &str,
    body: &str,
) -> (u16, Value) {
    let request = format!(
        "POST {path} HTTP/1.1\r\nHost: localhost\r\nOrigin: {ORIGIN}\r\nCookie: impkeeper_session={cookie}\r\nX-CSRF-Token: {csrf}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let (status, _, response) = raw_http(addr, &request);
    (
        status,
        serde_json::from_str(&response).unwrap_or(Value::Null),
    )
}

struct SseClient {
    stream: TcpStream,
    buf: Vec<u8>,
    headers_done: bool,
    status: u16,
    eof: bool,
}

impl SseClient {
    fn open(addr: SocketAddr, path: &str, cookie: &str, csrf: &str, origin: &str) -> Self {
        let mut stream = TcpStream::connect(addr).expect("connect sse");
        stream
            .set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let request = format!(
            "GET {path} HTTP/1.1\r\nHost: localhost\r\nOrigin: {origin}\r\nCookie: impkeeper_session={cookie}\r\nX-CSRF-Token: {csrf}\r\nConnection: close\r\n\r\n"
        );
        stream.write_all(request.as_bytes()).unwrap();
        Self {
            stream,
            buf: Vec::new(),
            headers_done: false,
            status: 0,
            eof: false,
        }
    }

    fn parse_headers(&mut self) {
        if self.headers_done {
            return;
        }
        if let Some(pos) = self.buf.windows(4).position(|window| window == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&self.buf[..pos]).to_string();
            self.status = head
                .split_whitespace()
                .nth(1)
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
            self.buf.drain(..pos + 4);
            self.headers_done = true;
        }
    }

    /// Reads once (bounded by the socket timeout) and returns freshly parsed
    /// SSE `data:` frames.
    fn poll_frames(&mut self) -> Vec<Value> {
        let mut chunk = [0u8; 8192];
        match self.stream.read(&mut chunk) {
            Ok(0) => self.eof = true,
            Ok(n) => self.buf.extend_from_slice(&chunk[..n]),
            Err(err)
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) => {}
            Err(_) => self.eof = true,
        }
        self.parse_headers();
        let mut frames = Vec::new();
        if !self.headers_done {
            return frames;
        }
        while let Some(pos) = self.buf.windows(2).position(|window| window == b"\n\n") {
            let block = String::from_utf8_lossy(&self.buf[..pos]).to_string();
            self.buf.drain(..pos + 2);
            if let Some(data) = block.lines().find_map(|line| line.strip_prefix("data: "))
                && let Ok(value) = serde_json::from_str::<Value>(data)
            {
                frames.push(value);
            }
        }
        frames
    }
}

fn completion_seen(frames: &[Value]) -> bool {
    frames.iter().any(|frame| {
        frame["event"]["type"] == "task_status_changed"
            && frame["event"]["payload"]["reason"] == "completed"
    })
}

fn wait_frames_into(
    client: &mut SseClient,
    frames: &mut Vec<Value>,
    done: impl Fn(&[Value]) -> bool,
    timeout: Duration,
) {
    let deadline = Instant::now() + timeout;
    loop {
        frames.extend(client.poll_frames());
        if done(frames) {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "SSE condition not reached within {timeout:?}; frames={frames:?}"
        );
    }
}

fn wait_frames(
    client: &mut SseClient,
    done: impl Fn(&[Value]) -> bool,
    timeout: Duration,
) -> Vec<Value> {
    let mut frames = Vec::new();
    wait_frames_into(client, &mut frames, done, timeout);
    frames
}

fn file_contains(path: &Path, needle: &[u8]) -> bool {
    match fs::read(path) {
        Ok(bytes) => bytes.windows(needle.len()).any(|window| window == needle),
        Err(_) => false,
    }
}

fn assert_absent(label: &str, text: &str) {
    assert!(
        !text.contains(CANARY),
        "{label} leaked the project B canary"
    );
    assert!(
        !text.contains(ENROLL_TOKEN),
        "{label} leaked the enrollment token"
    );
}

fn assert_no_secrets_in_file_set(label: &str, base: &Path) {
    for suffix in ["", "-wal", "-shm"] {
        let path: PathBuf = format!("{}{}", base.display(), suffix).into();
        assert!(
            !file_contains(&path, ENROLL_TOKEN.as_bytes()),
            "{label} leaked the enrollment token into {path:?}"
        );
    }
}

fn seed_goal_less_task(db: &Path, task_id: &str) {
    let clock = SystemClock;
    let mut random = DeterministicRandom::new(11);
    let mut database = Database::open_migrated(db, &clock, &mut random).expect("seed database");
    database
        .create_task("project-a", task_id, &clock, &Redactor::empty())
        .expect("seed legacy goal-less task");
}

fn seed_project_b_canary(db: &Path) {
    let clock = SystemClock;
    let mut random = DeterministicRandom::new(7);
    let mut database = Database::open_migrated(db, &clock, &mut random).expect("seed database");
    let redactor = Redactor::empty();
    database
        .create_task("project-b", "task-b", &clock, &redactor)
        .expect("seed project B task");
    let row = database
        .get_task("project-b", "task-b")
        .expect("seeded project B task");
    database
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
                    json!({"note": format!("project B canary {CANARY}")}),
                )],
            },
            &clock,
            &redactor,
        )
        .expect("seed project B canary event");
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
fn cli_serve_exposes_product_api_reads_live_stream_and_shutdown() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db = dir.path().join("service.sqlite");
    let root = dir.path().join(PROJECT);
    fs::create_dir_all(&root).expect("project root");
    copy_fixture_project("project-a", &root);
    let token_file = dir.path().join("enroll.token");
    fs::write(&token_file, format!("{ENROLL_TOKEN}\r\n")).expect("token file");
    let audit_db = dir.path().join("audit.db");
    let stop_file = dir.path().join("service.stop");
    seed_project_b_canary(&db);

    let provider = GatedProvider::start();
    let mut args = serve_args(&db, &root, &provider.base_url(), true);
    args.extend([
        "--task".into(),
        TASK.into(),
        "--goal".into(),
        GOAL.into(),
        "--poll-millis".into(),
        "20".into(),
        "--stop-file".into(),
        stop_file.display().to_string(),
    ]);
    args.extend(api_args("127.0.0.1:0", ORIGIN, &audit_db, &token_file));

    let mut child = Command::new(env!("CARGO_BIN_EXE_impkeeper"))
        .args(&args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn serve");
    let stdout = child.stdout.take().expect("stdout");
    let stderr = child.stderr.take().expect("stderr");
    let mut child = ChildGuard::new(child);
    let (tx, rx): (_, Receiver<String>) = mpsc::channel();
    thread::spawn(move || {
        for line in BufReader::new(stdout).lines() {
            let Ok(line) = line else { break };
            if tx.send(line).is_err() {
                break;
            }
        }
    });
    let stderr_thread = thread::spawn(move || {
        let mut text = String::new();
        let _ = BufReader::new(stderr).read_to_string(&mut text);
        text
    });

    let mut stdout_lines: Vec<String> = Vec::new();
    let ready_line = rx
        .recv_timeout(Duration::from_secs(30))
        .expect("read product API ready line");
    stdout_lines.push(ready_line.clone());
    assert!(
        ready_line
            .starts_with("{\"contract_version\":35,\"kind\":\"product_api_ready\",\"address\":\""),
        "ready line shape and key order: {ready_line}"
    );
    let ready: Value = serde_json::from_str(&ready_line).expect("ready JSON");
    assert_exact_keys(&ready, &READY_KEYS, "ready line");
    assert_eq!(ready["contract_version"], 35);
    assert_eq!(ready["kind"], "product_api_ready");
    let address: SocketAddr = ready["address"]
        .as_str()
        .expect("bound address")
        .parse()
        .expect("socket address");
    assert!(address.ip().is_loopback());

    // Anonymous access is denied.
    let (status, _, _) = raw_http(
        address,
        "GET /api/v1/projects/project-a/tasks HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(status, 401, "anonymous product request must be denied");

    // Enrollment strips the CRLF trailing newline from the token file.
    let (cookie, csrf) = enroll(address, ENROLL_TOKEN);
    let reuse = format!(
        "POST /api/v1/auth/enroll HTTP/1.1\r\nHost: localhost\r\nX-Enrollment-Token: {ENROLL_TOKEN}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    );

    // Wait until the seeded task exists while the provider holds its second
    // turn, then open the event stream before the task can complete.
    let created_deadline = Instant::now() + Duration::from_secs(10);
    let list = loop {
        let (status, list) = get_json(address, "/api/v1/projects/project-a/tasks", &cookie);
        assert_eq!(status, 200, "task list: {list}");
        if list["tasks"].as_array().map(Vec::len) == Some(1) {
            break list;
        }
        assert!(
            Instant::now() < created_deadline,
            "seeded task was not visible in time: {list}"
        );
        thread::sleep(Duration::from_millis(20));
    };
    assert_exact_keys(&list, &LIST_KEYS, "task list");
    assert_eq!(list["contract_version"], 18);
    assert_eq!(list["project_id"], PROJECT);
    assert_eq!(list["truncated"], false);
    // The read-only service exposes the contract-version-8 route-scope listing
    // for the enrolled owner.
    let (status, scopes) = get_json(address, "/api/v1/projects/project-a/route-scope", &cookie);
    assert_eq!(status, 200, "route-scope listing: {scopes}");
    assert_exact_keys(
        &scopes,
        &["contract_version", "project_id", "settings", "truncated"],
        "route-scope listing",
    );
    assert_eq!(scopes["contract_version"], 18);
    assert_eq!(scopes["project_id"], "project-a");
    assert_eq!(scopes["settings"], json!([]));
    assert_eq!(scopes["truncated"], false);
    // The read-only service exposes the contract-version-13 extensions
    // listing for the allowed project.
    let (status, extensions) = get_json(address, "/api/v1/projects/project-a/extensions", &cookie);
    assert_eq!(status, 200, "extensions listing: {extensions}");
    assert_exact_keys(
        &extensions,
        &["contract_version", "project_id", "extensions", "truncated"],
        "extensions listing",
    );
    assert_eq!(extensions["contract_version"], 18);
    assert_eq!(extensions["project_id"], "project-a");
    assert_eq!(extensions["extensions"], json!([]));
    assert_eq!(extensions["truncated"], false);
    let (status, body) = get_json(
        address,
        "/api/v1/projects/project-a/extensions?scope=all",
        &cookie,
    );
    assert_eq!(status, 400, "extensions query refusal: {body}");
    assert_eq!(body["error"], "invalid_query");
    let (status, body) = get_json(address, "/api/v1/projects/project-b/extensions", &cookie);
    assert_eq!(status, 403, "foreign-project extensions: {body}");
    assert_eq!(body["error"], "project not allowed");
    // The read-only service refuses the route-scope write.
    let (status, body) = post_with_session(
        address,
        "/api/v1/projects/project-a/route-scope",
        &cookie,
        &csrf,
        r#"{"action":"set","scope":"project","scope_ref":"project-a","route_mode":"balanced","policy":"standard","local_only":false}"#,
    );
    assert_eq!(status, 403, "read-only route-scope write: {body}");
    assert_eq!(body["error"], "route_not_allowed");
    // The read-only service exposes the contract-version-7 emergency-stop
    // read/report route for the enrolled owner.
    let (status, report) = get_json(address, "/api/v1/emergency-stop", &cookie);
    assert_eq!(status, 200, "emergency-stop report: {report}");
    assert_exact_keys(
        &report,
        &["contract_version", "emergency_stop", "report"],
        "emergency-stop report",
    );
    assert_eq!(report["contract_version"], 18);
    assert_eq!(report["emergency_stop"]["active"], false);
    assert_eq!(report["report"]["halted_tasks"], json!([]));
    assert_eq!(report["report"]["halted_triggers"], json!([]));
    assert_eq!(report["report"]["uncertain_effects"], json!([]));
    assert_eq!(report["report"]["truncated"], false);
    assert_absent("task list body", &list.to_string());
    let tasks = list["tasks"].as_array().expect("tasks array");
    assert_eq!(tasks.len(), 1, "project B task must not appear");
    assert_exact_keys(&tasks[0], &TASK_KEYS, "task summary");
    assert_eq!(tasks[0]["task_id"], TASK);
    assert_ne!(
        tasks[0]["status"], "completed",
        "the stream must connect while the task is still held running"
    );

    let mut live = SseClient::open(
        address,
        "/api/v1/projects/project-a/tasks/task-1/events",
        &cookie,
        &csrf,
        ORIGIN,
    );

    let mut frames = Vec::new();
    wait_frames_into(
        &mut live,
        &mut frames,
        |frames| !frames.is_empty(),
        Duration::from_secs(10),
    );
    assert!(
        !completion_seen(&frames),
        "task must still be held before the provider release"
    );
    let before_release_len = frames.len();
    let before_release_seq = frames
        .last()
        .expect("initial frame")
        .get("event")
        .and_then(|event| event.get("seq"))
        .and_then(Value::as_i64)
        .expect("initial seq");

    provider.release();
    wait_frames_into(
        &mut live,
        &mut frames,
        completion_seen,
        Duration::from_secs(15),
    );
    assert_eq!(live.status, 200, "live stream HTTP status");
    assert!(
        frames.len() > before_release_len,
        "completion frames must be delivered after the stream connected"
    );
    let live_tail_seqs: Vec<i64> = frames[before_release_len..]
        .iter()
        .map(|frame| frame["event"]["seq"].as_i64().expect("live tail seq"))
        .collect();
    assert!(
        live_tail_seqs.iter().all(|seq| *seq > before_release_seq),
        "live frames must follow the pre-release frames: {live_tail_seqs:?}"
    );

    let (status, detail) = get_json(address, "/api/v1/projects/project-a/tasks/task-1", &cookie);
    assert_eq!(status, 200, "task detail: {detail}");
    assert_exact_keys(&detail, &DETAIL_KEYS, "task detail");
    assert_eq!(detail["contract_version"], 18);
    assert_exact_keys(&detail["task"], &TASK_KEYS, "task detail task");
    assert_absent("task detail body", &detail.to_string());

    // The consumed enrollment token is rejected.
    assert_eq!(raw_http(address, &reuse).0, 401);

    // A foreign project is denied on both the JSON routes and the stream, and
    // the denial body never leaks the seeded project B canary.
    let (status, _, body) = raw_http(
        address,
        &format!(
            "GET /api/v1/projects/project-b/tasks HTTP/1.1\r\nHost: localhost\r\nCookie: impkeeper_session={cookie}\r\nConnection: close\r\n\r\n"
        ),
    );
    assert_eq!(status, 403);
    assert_eq!(
        serde_json::from_str::<Value>(&body).expect("denial JSON"),
        json!({"error": "project not allowed"})
    );
    assert_absent("project B denial body", &body);
    let (status, _, body) = raw_http(
        address,
        &format!(
            "GET /api/v1/projects/project-b/tasks/task-b/events HTTP/1.1\r\nHost: localhost\r\nOrigin: {ORIGIN}\r\nCookie: impkeeper_session={cookie}\r\nX-CSRF-Token: {csrf}\r\nConnection: close\r\n\r\n"
        ),
    );
    assert_eq!(status, 403);
    assert_eq!(
        serde_json::from_str::<Value>(&body).expect("stream denial JSON"),
        json!({"error": "project not allowed"})
    );
    assert_absent("project B stream denial body", &body);

    // The live stream delivered stored and later events once in sequence order.
    let mut seqs = Vec::new();
    for frame in &frames {
        assert_exact_keys(frame, &FRAME_KEYS, "event frame");
        assert_eq!(frame["contract_version"], 18);
        assert!(frame["cursor"].as_str().is_some_and(|c| !c.is_empty()));
        assert_exact_keys(&frame["event"], &EVENT_KEYS, "event envelope");
        assert!(frame["event"].get("thinking").is_none());
        assert!(frame["event"].get("reasoning").is_none());
        seqs.push(frame["event"]["seq"].as_i64().expect("seq"));
    }
    assert!(
        seqs.windows(2).all(|pair| pair[1] == pair[0] + 1),
        "sequences must be ascending and contiguous: {seqs:?}"
    );
    assert!(
        frames
            .iter()
            .any(|frame| frame["event"]["type"] == "task_created")
    );
    assert!(
        frames
            .iter()
            .any(|frame| frame["event"]["type"] == "effect_confirmed")
    );
    assert!(frames.iter().any(|frame| {
        frame["event"]["type"] == "task_status_changed"
            && frame["event"]["payload"]["reason"] == "completed"
    }));

    // The completed task is visible through the product API.
    let deadline = Instant::now() + Duration::from_secs(10);
    let completed_detail = loop {
        let (status, detail) =
            get_json(address, "/api/v1/projects/project-a/tasks/task-1", &cookie);
        assert_eq!(status, 200);
        if detail["task"]["status"] == "completed" {
            break detail;
        }
        assert!(Instant::now() < deadline, "task never completed: {detail}");
        thread::sleep(Duration::from_millis(50));
    };
    assert_eq!(completed_detail["task"]["version"], 6);
    assert_eq!(completed_detail["task"]["attempt"], 1);
    assert_eq!(completed_detail["task"]["step"], 3);

    // The service port exposes only the read-only product surface: write,
    // admin, interactive and write routes are refused.
    let denied_routes = vec![
        (
            "/api/v1/projects/project-a/tasks/task-1/control",
            r#"{"action":"pause","expected_version":6}"#.to_string(),
        ),
        ("/api/v1/admin/device-enrollments", "{}".to_string()),
        (
            "/api/v1/projects/project-a/interactive/start",
            "{}".to_string(),
        ),
    ];
    for (path, request_body) in &denied_routes {
        let (status, body) = post_with_session(address, path, &cookie, &csrf, request_body);
        assert_eq!(status, 403, "read-only route {path}");
        assert_eq!(body, json!({"error": "route_not_allowed"}), "route {path}");
    }
    let (status, body) = get_json(address, "/api/v1/projects/project-a/approvals", &cookie);
    assert_eq!(status, 403, "read-only approval inbox");
    assert_eq!(body, json!({"error": "route_not_allowed"}));

    // A reconnect carrying a recorded cursor replays only later events.
    assert!(
        frames.len() >= 3,
        "need at least three frames for a mid cursor"
    );
    let mid_index = 1;
    let mid_cursor = frames[mid_index]["cursor"].as_str().unwrap().to_string();
    let mid_seq = seqs[mid_index];
    let expected_tail: Vec<i64> = seqs[mid_index + 1..].to_vec();
    assert!(!expected_tail.is_empty());
    let replay_path = format!("/api/v1/projects/project-a/tasks/task-1/events?cursor={mid_cursor}");
    let mut replay = SseClient::open(address, &replay_path, &cookie, &csrf, ORIGIN);
    let replayed = wait_frames(
        &mut replay,
        |got| got.len() >= expected_tail.len(),
        Duration::from_secs(10),
    );
    let replayed_seqs: Vec<i64> = replayed
        .iter()
        .take(expected_tail.len())
        .map(|frame| frame["event"]["seq"].as_i64().expect("replayed seq"))
        .collect();
    assert_eq!(replayed_seqs, expected_tail, "replay from cursor");
    assert!(replayed_seqs.iter().all(|seq| *seq > mid_seq));
    let mut reconnects = replayed_seqs.clone();
    reconnects.sort_unstable();
    reconnects.dedup();
    assert_eq!(
        reconnects.len(),
        replayed_seqs.len(),
        "replay has no duplicates"
    );
    for frame in &replayed {
        assert_absent("replayed frame", &frame.to_string());
    }
    drop(replay);
    drop(live);

    // An idle stream stays open until shutdown closes it.
    let last_cursor = frames
        .last()
        .expect("frames")
        .get("cursor")
        .unwrap()
        .as_str()
        .unwrap();
    let idle_path = format!("/api/v1/projects/project-a/tasks/task-1/events?cursor={last_cursor}");
    let mut idle = SseClient::open(address, &idle_path, &cookie, &csrf, ORIGIN);
    let deadline = Instant::now() + Duration::from_secs(5);
    while !idle.headers_done {
        assert!(
            Instant::now() < deadline,
            "idle stream headers not received"
        );
        let _ = idle.poll_frames();
    }
    assert_eq!(idle.status, 200);
    assert!(
        idle.poll_frames().is_empty(),
        "idle stream has no extra events"
    );

    // Stop the service: shutdown is initiated before the summary line; the
    // listener is joined (new connections refused) and the idle stream closes.
    fs::write(&stop_file, b"stop").expect("write stop file");
    let summary = loop {
        let line = rx
            .recv_timeout(Duration::from_secs(20))
            .expect("read summary line");
        stdout_lines.push(line.clone());
        let value: Value =
            serde_json::from_str(&line).unwrap_or_else(|_| panic!("non-JSON stdout line: {line}"));
        if value.get("stop_reason").is_some() {
            break value;
        }
        assert_exact_keys(&value, &TICK_KEYS, "tick line");
        assert_eq!(value["contract_version"], 35);
    };
    assert_exact_keys(&summary, &SUMMARY_KEYS, "summary line");
    assert_eq!(summary["contract_version"], 35);
    assert_eq!(summary["stop_reason"], "stop_requested");
    assert_eq!(summary["completed"], 1);
    let deadline = Instant::now() + Duration::from_secs(5);
    while !idle.eof {
        assert!(
            Instant::now() < deadline,
            "active stream not closed after shutdown"
        );
        let _ = idle.poll_frames();
    }
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match TcpStream::connect_timeout(&address, Duration::from_millis(100)) {
            Err(_) => break,
            Ok(_) if Instant::now() > deadline => {
                panic!("product API still accepts connections after shutdown")
            }
            Ok(_) => thread::sleep(Duration::from_millis(20)),
        }
    }
    let exit = child.wait();
    assert!(exit.success(), "serve must exit zero after stop_requested");
    for line in rx.try_iter() {
        stdout_lines.push(line);
    }
    let stderr_text = stderr_thread.join().expect("stderr thread");
    let stdout_text = stdout_lines.join("\n");

    assert_eq!(provider.request_count(), 2, "one completion path only");
    let provider_requests = provider.requests_text();
    assert_absent("provider requests", &provider_requests);
    assert_absent("stdout", &stdout_text);
    assert_absent("stderr", &stderr_text);
    for frame in &frames {
        assert_absent("event frame", &serde_json::to_string(frame).unwrap());
    }
    assert_no_secrets_in_file_set("service database", &db);
    assert_no_secrets_in_file_set("audit database", &audit_db);
    // The seeded project B canary really exists in the database bytes (stored
    // project B event) and never reaches stdout, frames, audit bytes or output.
    assert!(
        file_contains(&db, CANARY.as_bytes()),
        "seeded project B canary must exist in the database"
    );
    for suffix in ["", "-wal", "-shm"] {
        let path: PathBuf = format!("{}{}", audit_db.display(), suffix).into();
        assert!(
            !file_contains(&path, CANARY.as_bytes()),
            "project B canary leaked into audit database {path:?}"
        );
    }
    let audit = rusqlite::Connection::open(&audit_db).expect("open audit db");
    let audit_entries: i64 = audit
        .query_row("SELECT COUNT(*) FROM audit_log", [], |row| row.get(0))
        .expect("audit entries");
    assert!(audit_entries > 0, "remote session audit entries recorded");
    let enrollment_project: Option<String> = audit
        .query_row(
            "SELECT project_id FROM audit_log WHERE action = 'enrollment' ORDER BY seq ASC LIMIT 1",
            [],
            |row| row.get(0),
        )
        .expect("enrollment audit row");
    assert_eq!(enrollment_project.as_deref(), Some(PROJECT));
    let route_denials: i64 = audit
        .query_row(
            "SELECT COUNT(*) FROM audit_log WHERE action = 'blocked_action' AND detail_json LIKE '%route_not_allowed%'",
            [],
            |row| row.get(0),
        )
        .expect("route denial audit rows");
    assert_eq!(
        route_denials, 5,
        "read-only route denials are audited (including the route-scope write)"
    );
}

fn valid_api_command(dir: &tempfile::TempDir, db: &Path, root: &Path, addr: &str) -> Vec<String> {
    let token_file = dir.path().join("valid.token");
    let audit_db = dir.path().join("audit.db");
    if !token_file.exists() {
        fs::write(&token_file, ENROLL_TOKEN).unwrap();
    }
    let mut args = serve_args(db, root, "http://127.0.0.1:9", true);
    args.extend(["--task".into(), TASK.into(), "--goal".into(), GOAL.into()]);
    args.extend(api_args(addr, ORIGIN, &audit_db, &token_file));
    args
}

fn replace_flag_value(args: &mut [String], flag: &str, value: &str) {
    let index = args
        .iter()
        .position(|arg| arg == flag)
        .unwrap_or_else(|| panic!("missing flag {flag}"));
    args[index + 1] = value.to_string();
}

fn remove_flag(args: &mut Vec<String>, flag: &str) {
    let index = args
        .iter()
        .position(|arg| arg == flag)
        .unwrap_or_else(|| panic!("missing flag {flag}"));
    args.drain(index..index + 2);
}

#[test]
fn cli_serve_refuses_invalid_product_api_inputs_before_opening_the_database() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path().join(PROJECT);
    fs::create_dir_all(&root).expect("root");
    copy_fixture_project("project-a", &root);

    let empty_token = dir.path().join("empty.token");
    fs::write(&empty_token, b"").unwrap();
    let short_token = dir.path().join("short.token");
    fs::write(&short_token, b"short-token").unwrap();
    let whitespace_token = dir.path().join("whitespace.token");
    fs::write(&whitespace_token, b"token with space").unwrap();
    let control_token = dir.path().join("control.token");
    fs::write(&control_token, b"tok\nen-value-long-enough").unwrap();
    let oversized_token = dir.path().join("large.token");
    fs::write(&oversized_token, "a".repeat(513)).unwrap();
    let tls = write_tls_cert(&dir.path().join("tls-material"), false);
    let tls_dir = dir.path().join("tls-material");
    let cert_link = dir.path().join("cert-link.pem");
    std::os::unix::fs::symlink(&tls.cert_path, &cert_link).expect("cert symlink");
    let key_link = dir.path().join("key-link.pem");
    std::os::unix::fs::symlink(&tls.key_path, &key_link).expect("key symlink");

    type ArgEdit = Box<dyn Fn(&mut Vec<String>)>;
    let cases: Vec<(&str, ArgEdit)> = vec![
        (
            "api_flags",
            Box::new(|args| {
                let mut kept = Vec::new();
                let mut iter = args.clone().into_iter().peekable();
                while let Some(arg) = iter.next() {
                    if arg.starts_with("--api-") {
                        let _ = iter.next();
                    } else {
                        kept.push(arg);
                    }
                }
                *args = kept;
                args.extend(["--api-allowed-origin".into(), ORIGIN.into()]);
            }),
        ),
        (
            "api_addr",
            Box::new(|args| replace_flag_value(args, "--api-addr", "not-an-address")),
        ),
        (
            "api_addr",
            Box::new(|args| replace_flag_value(args, "--api-addr", "0.0.0.0:0")),
        ),
        (
            "api_allowed_origin",
            Box::new(|args| replace_flag_value(args, "--api-allowed-origin", "localhost:5173")),
        ),
        (
            "api_allowed_origin",
            Box::new(|args| {
                replace_flag_value(args, "--api-allowed-origin", "http://localhost:5173/path")
            }),
        ),
        (
            "api_allowed_origin",
            Box::new(|args| replace_flag_value(args, "--api-allowed-origin", "http://localhost:")),
        ),
        (
            "api_allowed_origin",
            Box::new(|args| replace_flag_value(args, "--api-allowed-origin", "http://host:99999")),
        ),
        (
            "api_allowed_origin",
            Box::new(|args| {
                replace_flag_value(args, "--api-allowed-origin", "http://local host:5173")
            }),
        ),
        (
            "api_allowed_origin",
            Box::new(|args| {
                replace_flag_value(args, "--api-allowed-origin", "http://localhost:5173?x=1")
            }),
        ),
        (
            "api_allowed_origin",
            Box::new(|args| {
                replace_flag_value(args, "--api-allowed-origin", "http://localhost:5173#frag")
            }),
        ),
        (
            "api_allowed_origin",
            Box::new(|args| {
                replace_flag_value(args, "--api-allowed-origin", "http://user@localhost:5173")
            }),
        ),
        (
            "api_allowed_origin",
            Box::new(|args| {
                replace_flag_value(
                    args,
                    "--api-allowed-origin",
                    &format!("http://{}", "a".repeat(130)),
                )
            }),
        ),
        (
            "api_audit_db",
            Box::new(|args| replace_flag_value(args, "--api-audit-db", "bad\npath")),
        ),
        (
            "api_audit_db",
            Box::new(|args| replace_flag_value(args, "--api-audit-db", &"a".repeat(1025))),
        ),
        (
            "api_audit_db",
            Box::new(|args| {
                let index = args
                    .iter()
                    .position(|arg| arg == "--db")
                    .expect("--db flag");
                let db = args[index + 1].clone();
                replace_flag_value(args, "--api-audit-db", &db);
            }),
        ),
        (
            "api_audit_db",
            Box::new(|args| {
                let index = args
                    .iter()
                    .position(|arg| arg == "--db")
                    .expect("--db flag");
                let db = PathBuf::from(&args[index + 1]);
                let alias = db
                    .parent()
                    .expect("db parent")
                    .join(".")
                    .join(db.file_name().expect("db file name"));
                replace_flag_value(args, "--api-audit-db", &alias.display().to_string());
            }),
        ),
        (
            "api_enrollment_token_file",
            Box::new(|args| {
                replace_flag_value(
                    args,
                    "--api-enrollment-token-file",
                    "/nonexistent/token.file",
                )
            }),
        ),
        (
            "api_enrollment_token_file",
            Box::new({
                let path = empty_token.display().to_string();
                move |args| replace_flag_value(args, "--api-enrollment-token-file", &path)
            }),
        ),
        (
            "api_enrollment_token_file",
            Box::new({
                let path = short_token.display().to_string();
                move |args| replace_flag_value(args, "--api-enrollment-token-file", &path)
            }),
        ),
        (
            "api_enrollment_token_file",
            Box::new({
                let path = whitespace_token.display().to_string();
                move |args| replace_flag_value(args, "--api-enrollment-token-file", &path)
            }),
        ),
        (
            "api_enrollment_token_file",
            Box::new({
                let path = control_token.display().to_string();
                move |args| replace_flag_value(args, "--api-enrollment-token-file", &path)
            }),
        ),
        (
            "api_enrollment_token_file",
            Box::new({
                let path = oversized_token.display().to_string();
                move |args| replace_flag_value(args, "--api-enrollment-token-file", &path)
            }),
        ),
        (
            "api_tls",
            Box::new({
                let cert = tls.cert_path.display().to_string();
                move |args| args.extend(["--api-tls-cert".into(), cert.clone()])
            }),
        ),
        (
            "api_tls",
            Box::new({
                let key = tls.key_path.display().to_string();
                move |args| args.extend(["--api-tls-key".into(), key.clone()])
            }),
        ),
        (
            "api_tls",
            Box::new({
                let key = tls.key_path.display().to_string();
                move |args| {
                    args.extend([
                        "--api-tls-cert".into(),
                        "/nonexistent/tls-cert.pem".into(),
                        "--api-tls-key".into(),
                        key.clone(),
                    ]);
                }
            }),
        ),
        (
            "api_tls",
            Box::new({
                let dir_path = tls_dir.display().to_string();
                let key = tls.key_path.display().to_string();
                move |args| {
                    args.extend([
                        "--api-tls-cert".into(),
                        dir_path.clone(),
                        "--api-tls-key".into(),
                        key.clone(),
                    ]);
                }
            }),
        ),
        (
            "api_tls",
            Box::new({
                let key = tls.key_path.display().to_string();
                move |args| {
                    args.extend([
                        "--api-tls-cert".into(),
                        "bad\npath".into(),
                        "--api-tls-key".into(),
                        key.clone(),
                    ]);
                }
            }),
        ),
        (
            "api_tls",
            Box::new({
                let key = tls.key_path.display().to_string();
                move |args| {
                    args.extend([
                        "--api-tls-cert".into(),
                        "a".repeat(1025),
                        "--api-tls-key".into(),
                        key.clone(),
                    ]);
                }
            }),
        ),
        (
            "api_addr",
            Box::new({
                let cert = tls.cert_path.display().to_string();
                let key = tls.key_path.display().to_string();
                move |args| {
                    replace_flag_value(args, "--api-addr", "0.0.0.0:0");
                    args.extend([
                        "--api-tls-cert".into(),
                        cert.clone(),
                        "--api-tls-key".into(),
                        key.clone(),
                    ]);
                }
            }),
        ),
        (
            "api_addr",
            Box::new({
                let cert = tls.cert_path.display().to_string();
                let key = tls.key_path.display().to_string();
                move |args| {
                    replace_flag_value(args, "--api-addr", "[::]:0");
                    args.extend([
                        "--api-tls-cert".into(),
                        cert.clone(),
                        "--api-tls-key".into(),
                        key.clone(),
                    ]);
                }
            }),
        ),
        (
            "api_addr",
            Box::new({
                let cert = tls.cert_path.display().to_string();
                let key = tls.key_path.display().to_string();
                move |args| {
                    replace_flag_value(args, "--api-addr", "[::ffff:0.0.0.0]:8443");
                    args.extend([
                        "--api-tls-cert".into(),
                        cert.clone(),
                        "--api-tls-key".into(),
                        key.clone(),
                    ]);
                }
            }),
        ),
        (
            "api_addr",
            Box::new({
                let cert = tls.cert_path.display().to_string();
                let key = tls.key_path.display().to_string();
                move |args| {
                    replace_flag_value(args, "--api-addr", "224.0.0.1:8443");
                    args.extend([
                        "--api-tls-cert".into(),
                        cert.clone(),
                        "--api-tls-key".into(),
                        key.clone(),
                    ]);
                }
            }),
        ),
        (
            "api_addr",
            Box::new({
                let cert = tls.cert_path.display().to_string();
                let key = tls.key_path.display().to_string();
                move |args| {
                    replace_flag_value(args, "--api-addr", "255.255.255.255:8443");
                    args.extend([
                        "--api-tls-cert".into(),
                        cert.clone(),
                        "--api-tls-key".into(),
                        key.clone(),
                    ]);
                }
            }),
        ),
        (
            "api_tls",
            Box::new({
                let link = cert_link.display().to_string();
                let key = tls.key_path.display().to_string();
                move |args| {
                    args.extend([
                        "--api-tls-cert".into(),
                        link.clone(),
                        "--api-tls-key".into(),
                        key.clone(),
                    ]);
                }
            }),
        ),
        (
            "api_tls",
            Box::new({
                let cert = tls.cert_path.display().to_string();
                let link = key_link.display().to_string();
                move |args| {
                    args.extend([
                        "--api-tls-cert".into(),
                        cert.clone(),
                        "--api-tls-key".into(),
                        link.clone(),
                    ]);
                }
            }),
        ),
        (
            "api_tls",
            Box::new({
                let cert = tls.cert_path.display().to_string();
                let key_path = tls_dir.display().to_string();
                move |args| {
                    args.extend([
                        "--api-tls-cert".into(),
                        cert.clone(),
                        "--api-tls-key".into(),
                        key_path.clone(),
                    ]);
                }
            }),
        ),
        (
            "api_tls",
            Box::new({
                let cert = tls.cert_path.display().to_string();
                move |args| {
                    args.extend([
                        "--api-tls-cert".into(),
                        cert.clone(),
                        "--api-tls-key".into(),
                        "bad\nkey".into(),
                    ]);
                }
            }),
        ),
        (
            "api_tls",
            Box::new({
                let cert = tls.cert_path.display().to_string();
                move |args| {
                    args.extend([
                        "--api-tls-cert".into(),
                        cert.clone(),
                        "--api-tls-key".into(),
                        "a".repeat(1025),
                    ]);
                }
            }),
        ),
        (
            "api_tls",
            Box::new({
                let cert = tls.cert_path.display().to_string();
                move |args| {
                    args.extend([
                        "--api-tls-cert".into(),
                        cert.clone(),
                        "--api-tls-key".into(),
                        "/nonexistent/tls-key.pem".into(),
                    ]);
                }
            }),
        ),
        (
            "api_mode",
            Box::new(|args| {
                args.extend(["--api-unix-socket".into(), "/tmp/impkeeper.sock".into()]);
            }),
        ),
        (
            "api_mode",
            Box::new({
                let cert = tls.cert_path.display().to_string();
                let key = tls.key_path.display().to_string();
                move |args| {
                    remove_flag(args, "--api-addr");
                    args.extend([
                        "--api-unix-socket".into(),
                        "/tmp/impkeeper.sock".into(),
                        "--api-tls-cert".into(),
                        cert.clone(),
                        "--api-tls-key".into(),
                        key.clone(),
                    ]);
                }
            }),
        ),
        (
            "api_mode",
            Box::new(|args| {
                remove_flag(args, "--api-addr");
                args.extend([
                    "--api-unix-socket".into(),
                    "/tmp/impkeeper.sock".into(),
                    "--api-reverse-proxy".into(),
                    "--api-trusted-proxy".into(),
                    "127.0.0.1".into(),
                    "--api-allowed-host".into(),
                    "app.example.test".into(),
                ]);
            }),
        ),
        (
            "api_mode",
            Box::new({
                let cert = tls.cert_path.display().to_string();
                let key = tls.key_path.display().to_string();
                move |args| {
                    args.extend([
                        "--api-reverse-proxy".into(),
                        "--api-trusted-proxy".into(),
                        "127.0.0.1".into(),
                        "--api-allowed-host".into(),
                        "app.example.test".into(),
                        "--api-tls-cert".into(),
                        cert.clone(),
                        "--api-tls-key".into(),
                        key.clone(),
                    ]);
                }
            }),
        ),
        (
            "api_unix_socket",
            Box::new(|args| {
                remove_flag(args, "--api-addr");
                args.extend(["--api-unix-socket".into(), "bad\nsock".into()]);
            }),
        ),
        (
            "api_unix_socket",
            Box::new(|args| {
                remove_flag(args, "--api-addr");
                let long = "a".repeat(1025);
                args.extend(["--api-unix-socket".into(), long]);
            }),
        ),
        (
            "api_reverse_proxy",
            Box::new(|args| {
                args.extend([
                    "--api-reverse-proxy".into(),
                    "--api-allowed-host".into(),
                    "app.example.test".into(),
                ]);
            }),
        ),
        (
            "api_reverse_proxy",
            Box::new(|args| {
                args.extend([
                    "--api-reverse-proxy".into(),
                    "--api-trusted-proxy".into(),
                    "127.0.0.1".into(),
                ]);
            }),
        ),
        (
            "api_reverse_proxy",
            Box::new(|args| {
                args.extend(["--api-trusted-proxy".into(), "127.0.0.1".into()]);
            }),
        ),
        (
            "api_reverse_proxy",
            Box::new(|args| {
                args.extend(["--api-allowed-host".into(), "app.example.test".into()]);
            }),
        ),
        (
            "api_reverse_proxy",
            Box::new(|args| {
                args.extend([
                    "--api-reverse-proxy".into(),
                    "--api-trusted-proxy".into(),
                    "not-an-ip".into(),
                    "--api-allowed-host".into(),
                    "app.example.test".into(),
                ]);
            }),
        ),
        (
            "api_reverse_proxy",
            Box::new(|args| {
                args.extend([
                    "--api-reverse-proxy".into(),
                    "--api-trusted-proxy".into(),
                    "127.0.0.1".into(),
                    "--api-allowed-host".into(),
                    "".into(),
                ]);
            }),
        ),
        (
            "api_reverse_proxy",
            Box::new(|args| {
                args.extend([
                    "--api-reverse-proxy".into(),
                    "--api-trusted-proxy".into(),
                    "127.0.0.1".into(),
                    "--api-allowed-host".into(),
                    "bad host".into(),
                ]);
            }),
        ),
        (
            "api_reverse_proxy",
            Box::new(|args| {
                args.extend([
                    "--api-reverse-proxy".into(),
                    "--api-trusted-proxy".into(),
                    "127.0.0.1".into(),
                    "--api-allowed-host".into(),
                    "bad\nhost".into(),
                ]);
            }),
        ),
        (
            "api_reverse_proxy",
            Box::new(|args| {
                let long_host = "a".repeat(129);
                args.extend([
                    "--api-reverse-proxy".into(),
                    "--api-trusted-proxy".into(),
                    "127.0.0.1".into(),
                    "--api-allowed-host".into(),
                    long_host,
                ]);
            }),
        ),
        (
            "api_reverse_proxy",
            Box::new(|args| {
                args.extend([
                    "--api-reverse-proxy".into(),
                    "--api-trusted-proxy".into(),
                    "127.0.0.1".into(),
                    "--api-allowed-host".into(),
                    "bad/host".into(),
                ]);
            }),
        ),
        (
            "api_addr",
            Box::new(|args| {
                replace_flag_value(args, "--api-addr", "192.0.2.10:8443");
                args.extend([
                    "--api-reverse-proxy".into(),
                    "--api-trusted-proxy".into(),
                    "127.0.0.1".into(),
                    "--api-allowed-host".into(),
                    "app.example.test".into(),
                ]);
            }),
        ),
        (
            "api_addr",
            Box::new(|args| {
                replace_flag_value(args, "--api-addr", "not-an-address");
                args.extend([
                    "--api-reverse-proxy".into(),
                    "--api-trusted-proxy".into(),
                    "127.0.0.1".into(),
                    "--api-allowed-host".into(),
                    "app.example.test".into(),
                ]);
            }),
        ),
        (
            "api_addr",
            Box::new(|args| {
                remove_flag(args, "--api-addr");
                args.extend([
                    "--api-reverse-proxy".into(),
                    "--api-trusted-proxy".into(),
                    "127.0.0.1".into(),
                    "--api-allowed-host".into(),
                    "app.example.test".into(),
                ]);
            }),
        ),
        (
            "api_reverse_proxy",
            Box::new(|args| {
                remove_flag(args, "--api-addr");
                args.extend(["--api-reverse-proxy".into()]);
            }),
        ),
        (
            "api_reverse_proxy",
            Box::new(|args| {
                replace_flag_value(args, "--api-addr", "not-an-address");
                args.extend(["--api-reverse-proxy".into()]);
            }),
        ),
        (
            "api_reverse_proxy",
            Box::new(|args| {
                replace_flag_value(args, "--api-addr", "192.0.2.10:8443");
                args.extend(["--api-reverse-proxy".into()]);
            }),
        ),
        (
            "api_reverse_proxy",
            Box::new(|args| {
                args.extend([
                    "--api-reverse-proxy".into(),
                    "--api-trusted-proxy".into(),
                    "127.0.0.1".into(),
                    "--api-allowed-host".into(),
                    "bad\\host".into(),
                ]);
            }),
        ),
        (
            "api_reverse_proxy",
            Box::new(|args| {
                args.extend([
                    "--api-reverse-proxy".into(),
                    "--api-trusted-proxy".into(),
                    "127.0.0.1".into(),
                    "--api-allowed-host".into(),
                    "bad?host".into(),
                ]);
            }),
        ),
        (
            "api_reverse_proxy",
            Box::new(|args| {
                args.extend([
                    "--api-reverse-proxy".into(),
                    "--api-trusted-proxy".into(),
                    "127.0.0.1".into(),
                    "--api-allowed-host".into(),
                    "bad#host".into(),
                ]);
            }),
        ),
        (
            "api_reverse_proxy",
            Box::new(|args| {
                args.extend([
                    "--api-reverse-proxy".into(),
                    "--api-trusted-proxy".into(),
                    "127.0.0.1".into(),
                    "--api-allowed-host".into(),
                    "bad@host".into(),
                ]);
            }),
        ),
        (
            "api_reverse_proxy",
            Box::new(|args| {
                args.extend([
                    "--api-reverse-proxy".into(),
                    "--api-trusted-proxy".into(),
                    "127.0.0.1".into(),
                    "--api-allowed-host".into(),
                    "bad,host".into(),
                ]);
            }),
        ),
        (
            "api_unix_socket",
            Box::new(|args| {
                let index = args
                    .iter()
                    .position(|arg| arg == "--db")
                    .expect("--db flag");
                let db = args[index + 1].clone();
                remove_flag(args, "--api-addr");
                args.extend(["--api-unix-socket".into(), db]);
            }),
        ),
        (
            "api_unix_socket",
            Box::new(|args| {
                let index = args
                    .iter()
                    .position(|arg| arg == "--api-audit-db")
                    .expect("--api-audit-db flag");
                let audit = args[index + 1].clone();
                remove_flag(args, "--api-addr");
                args.extend(["--api-unix-socket".into(), audit]);
            }),
        ),
        (
            "api_unix_socket",
            Box::new(|args| {
                let index = args
                    .iter()
                    .position(|arg| arg == "--api-enrollment-token-file")
                    .expect("--api-enrollment-token-file flag");
                let token = args[index + 1].clone();
                remove_flag(args, "--api-addr");
                args.extend(["--api-unix-socket".into(), token]);
            }),
        ),
        (
            "api_unix_socket",
            Box::new(|args| {
                remove_flag(args, "--api-addr");
                let worker = Path::new(env!("CARGO_BIN_EXE_impkeeper"))
                    .with_file_name("impkeeper-report-worker")
                    .display()
                    .to_string();
                args.extend(["--api-unix-socket".into(), worker]);
            }),
        ),
    ];

    for (index, (label, edit)) in cases.into_iter().enumerate() {
        let db = dir.path().join(format!("invalid-{index}.sqlite"));
        let mut args = valid_api_command(&dir, &db, &root, "127.0.0.1:0");
        edit(&mut args);
        let output = Command::new(env!("CARGO_BIN_EXE_impkeeper"))
            .args(&args)
            .output()
            .expect("run serve");
        assert!(!output.status.success(), "case {index} ({label}) must fail");
        assert!(
            output.stdout.is_empty(),
            "case {index} ({label}) printed stdout: {}",
            String::from_utf8_lossy(&output.stdout)
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains(&format!("invalid service input: {label}")),
            "case {index}: expected label {label} in stderr: {stderr}"
        );
        assert!(
            !db.exists(),
            "case {index} ({label}) opened the database before validation"
        );
    }

    // An empty audit path is refused by clap's argument parsing before any
    // database is opened (it never reaches the service validator label).
    let db = dir.path().join("empty-audit.sqlite");
    let mut args = valid_api_command(&dir, &db, &root, "127.0.0.1:0");
    replace_flag_value(&mut args, "--api-audit-db", "");
    let output = Command::new(env!("CARGO_BIN_EXE_impkeeper"))
        .args(&args)
        .output()
        .expect("run serve");
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("--api-audit-db"),
        "empty audit path must be refused by argument parsing"
    );
    assert!(!db.exists(), "empty audit path must not open the database");

    // An empty Unix socket path is refused by clap's argument parsing before any
    // database is opened (it never reaches the service validator label).
    let db = dir.path().join("empty-socket.sqlite");
    let mut args = valid_api_command(&dir, &db, &root, "127.0.0.1:0");
    remove_flag(&mut args, "--api-addr");
    args.extend(["--api-unix-socket".into(), "".into()]);
    let output = Command::new(env!("CARGO_BIN_EXE_impkeeper"))
        .args(&args)
        .output()
        .expect("run serve");
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("--api-unix-socket"),
        "empty socket path must be refused by argument parsing"
    );
    assert!(!db.exists(), "empty socket path must not open the database");
}

#[test]
fn cli_serve_api_bind_failure_exits_without_ticks_or_task_writes() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db = dir.path().join("bind-failure.sqlite");
    let root = dir.path().join(PROJECT);
    fs::create_dir_all(&root).expect("root");
    copy_fixture_project("project-a", &root);
    let listener = TcpListener::bind("127.0.0.1:0").expect("occupy port");
    let occupied = listener.local_addr().unwrap();
    let args = valid_api_command(&dir, &db, &root, &occupied.to_string());
    let output = Command::new(env!("CARGO_BIN_EXE_impkeeper"))
        .args(&args)
        .output()
        .expect("run serve");
    assert!(!output.status.success(), "bind failure must exit non-zero");
    assert!(
        output.stdout.is_empty(),
        "bind failure must print no tick or summary line: {}",
        String::from_utf8_lossy(&output.stdout)
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("product API startup failed"),
        "bind failure message missing: {stderr}"
    );
    let conn = rusqlite::Connection::open(&db).expect("open db");
    let tasks: i64 = conn
        .query_row("SELECT COUNT(*) FROM tasks", [], |row| row.get(0))
        .expect("task count");
    let events: i64 = conn
        .query_row("SELECT COUNT(*) FROM events", [], |row| row.get(0))
        .expect("event count");
    assert_eq!(tasks, 0, "bind failure must not create or claim a task");
    assert_eq!(events, 0, "bind failure must not record events");
    drop(listener);
}

#[test]
fn cli_serve_api_audit_open_failure_happens_before_the_service_database() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db = dir.path().join("audit-failure.sqlite");
    let root = dir.path().join(PROJECT);
    fs::create_dir_all(&root).expect("root");
    copy_fixture_project("project-a", &root);
    let mut args = valid_api_command(&dir, &db, &root, "127.0.0.1:0");
    let missing_parent = dir.path().join("missing-dir").join("audit.db");
    replace_flag_value(
        &mut args,
        "--api-audit-db",
        &missing_parent.display().to_string(),
    );
    let output = Command::new(env!("CARGO_BIN_EXE_impkeeper"))
        .args(&args)
        .output()
        .expect("run serve");
    assert!(
        !output.status.success(),
        "audit open failure must exit non-zero"
    );
    assert!(
        output.stdout.is_empty(),
        "audit open failure must print no tick or summary line"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("product API audit log failed"),
        "audit open failure message missing: {stderr}"
    );
    assert!(
        !db.exists(),
        "audit log startup failure must happen before the service database is created"
    );
}

struct ApiServe {
    child: ChildGuard,
    rx: Receiver<String>,
    stderr: Option<thread::JoinHandle<String>>,
    address: SocketAddr,
    stdout_lines: Vec<String>,
}

#[allow(clippy::too_many_arguments)]
fn spawn_api_serve(
    db: &Path,
    root: &Path,
    poll_millis: u32,
    stop_file: &Path,
    audit_db: &Path,
    token_file: &Path,
    base_url: &str,
    approve_read: bool,
    write: bool,
) -> ApiServe {
    let mut args = serve_args(db, root, base_url, approve_read);
    args.extend([
        "--poll-millis".to_string(),
        poll_millis.to_string(),
        "--stop-file".to_string(),
        stop_file.display().to_string(),
    ]);
    args.extend(api_args("127.0.0.1:0", ORIGIN, audit_db, token_file));
    if write {
        args.push("--api-write".into());
    }
    let mut child = Command::new(env!("CARGO_BIN_EXE_impkeeper"))
        .args(&args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn serve");
    let stdout = child.stdout.take().expect("stdout");
    let stderr = child.stderr.take().expect("stderr");
    let child = ChildGuard::new(child);
    let (tx, rx): (_, Receiver<String>) = mpsc::channel();
    thread::spawn(move || {
        for line in BufReader::new(stdout).lines() {
            let Ok(line) = line else { break };
            if tx.send(line).is_err() {
                break;
            }
        }
    });
    let stderr = thread::spawn(move || {
        let mut text = String::new();
        let _ = BufReader::new(stderr).read_to_string(&mut text);
        text
    });
    let ready_line = rx
        .recv_timeout(Duration::from_secs(30))
        .expect("read product API ready line");
    assert!(
        ready_line
            .starts_with("{\"contract_version\":35,\"kind\":\"product_api_ready\",\"address\":\""),
        "ready line shape and key order: {ready_line}"
    );
    let ready: Value = serde_json::from_str(&ready_line).expect("ready JSON");
    assert_exact_keys(&ready, &READY_KEYS, "ready line");
    assert_eq!(ready["contract_version"], 35);
    assert_eq!(ready["kind"], "product_api_ready");
    let address: SocketAddr = ready["address"]
        .as_str()
        .expect("bound address")
        .parse()
        .expect("socket address");
    assert!(address.ip().is_loopback());
    // Wait for the first idle discovery tick so the loop is provably inside
    // its poll sleep before any API request is issued.
    let mut stdout_lines = vec![ready_line];
    let first_tick = rx
        .recv_timeout(Duration::from_secs(30))
        .expect("read first tick line");
    let tick_value: Value = serde_json::from_str(&first_tick)
        .unwrap_or_else(|_| panic!("non-JSON first stdout line: {first_tick}"));
    assert_exact_keys(&tick_value, &TICK_KEYS, "first tick line");
    assert_eq!(tick_value["contract_version"], 35);
    assert_eq!(tick_value["tick"], 1);
    assert_eq!(tick_value["kind"], "idle");
    stdout_lines.push(first_tick);
    ApiServe {
        child,
        rx,
        stderr: Some(stderr),
        address,
        stdout_lines,
    }
}

fn read_api_summary(lines: &mut Vec<String>, rx: &Receiver<String>) -> Value {
    loop {
        let line = rx
            .recv_timeout(Duration::from_secs(30))
            .expect("read tick or summary line");
        lines.push(line.clone());
        let value: Value =
            serde_json::from_str(&line).unwrap_or_else(|_| panic!("non-JSON stdout line: {line}"));
        if value.get("stop_reason").is_some() {
            assert_exact_keys(&value, &SUMMARY_KEYS, "summary line");
            assert_eq!(value["contract_version"], 35);
            return value;
        }
        assert_exact_keys(&value, &TICK_KEYS, "tick line");
        assert_eq!(value["contract_version"], 35);
    }
}

#[test]
fn cli_serve_api_write_exposes_control_and_approval_surfaces_without_a_password() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db = dir.path().join("write-api.sqlite");
    let root = dir.path().join(PROJECT);
    fs::create_dir_all(&root).expect("root");
    copy_fixture_project("project-a", &root);
    let token_file = dir.path().join("enroll.token");
    fs::write(&token_file, format!("{ENROLL_TOKEN}\r\n")).expect("token file");
    let audit_db = dir.path().join("audit.db");
    let stop_file = dir.path().join("service.stop");

    // A long poll interval keeps the discovery tick asleep after the first
    // idle tick while the write routes are exercised; the stop file ends the
    // loop afterwards.
    let mut srv = spawn_api_serve(
        &db,
        &root,
        10_000,
        &stop_file,
        &audit_db,
        &token_file,
        "http://127.0.0.1:9",
        false,
        true,
    );
    let address = srv.address;
    let (cookie, csrf) = enroll(address, ENROLL_TOKEN);

    // The read surface is unchanged and reports the current product API version.
    let (status, list) = get_json(address, "/api/v1/projects/project-a/tasks", &cookie);
    assert_eq!(status, 200, "task list: {list}");
    assert_exact_keys(&list, &LIST_KEYS, "task list");
    assert_eq!(list["contract_version"], 18);
    assert_eq!(list["tasks"].as_array().map(Vec::len), Some(0));

    // The boundary route issues one-time tokens without any password.
    let (status, body) = post_with_session(
        address,
        "/api/v1/admin/device-enrollments",
        &cookie,
        &csrf,
        "{}",
    );
    assert_eq!(status, 200, "device enrollment: {body}");
    assert!(
        body["enrollment_token"]
            .as_str()
            .is_some_and(|token| !token.is_empty()),
        "device enrollment token missing: {body}"
    );

    // Emergency stop activate and release are reachable and carry seven keys.
    let (status, body) = post_with_session(address, "/api/v1/emergency-stop", &cookie, &csrf, "{}");
    assert_eq!(status, 200, "emergency stop activate: {body}");
    assert_exact_keys(
        &body,
        &["contract_version", "emergency_stop"],
        "emergency stop response",
    );
    assert_eq!(body["contract_version"], 18);
    let state = &body["emergency_stop"];
    assert_exact_keys(
        state,
        &[
            "active",
            "version",
            "stop_epoch",
            "last_actor",
            "activated_at",
            "released_at",
            "updated_at",
        ],
        "emergency stop state",
    );
    assert_eq!(state["active"], true);
    assert_eq!(state["version"], 1);
    assert_eq!(state["stop_epoch"], 1);
    assert_eq!(state["last_actor"], "remote:device-2");
    assert_eq!(state["released_at"], Value::Null);
    let (status, body) = post_with_session(
        address,
        "/api/v1/emergency-stop/release",
        &cookie,
        &csrf,
        r#"{"expected_version":1,"selected":[]}"#,
    );
    assert_eq!(status, 200, "emergency stop release: {body}");
    assert_exact_keys(
        &body,
        &["contract_version", "emergency_stop"],
        "emergency stop release response",
    );
    assert_eq!(body["contract_version"], 18);
    let released = &body["emergency_stop"];
    assert_exact_keys(
        released,
        &[
            "active",
            "version",
            "stop_epoch",
            "last_actor",
            "activated_at",
            "released_at",
            "updated_at",
        ],
        "released emergency stop state",
    );
    assert_eq!(released["active"], false);
    assert_eq!(released["version"], 2);
    assert_ne!(released["released_at"], Value::Null);

    // Task submission with a required goal creates a queued task at version 2
    // (task plus retained step-0 checkpoint); a duplicate is refused.
    let submit_goal = "complete the API write fixture task";
    let (status, body) = post_with_session(
        address,
        "/api/v1/projects/project-a/tasks",
        &cookie,
        &csrf,
        r#"{"task_id":"task-api","goal":"complete the API write fixture task"}"#,
    );
    assert_eq!(status, 201, "submit task: {body}");
    assert_exact_keys(&body, &["contract_version", "task"], "submit response");
    assert_eq!(body["contract_version"], 18);
    assert!(
        !body.to_string().contains(submit_goal),
        "goal text must stay out of the submission response"
    );
    let task = &body["task"];
    assert_exact_keys(task, &TASK_KEYS, "submitted task");
    assert_eq!(task["task_id"], "task-api");
    assert_eq!(task["status"], "queued");
    assert_eq!(task["version"], 2);
    assert_eq!(task["step"], 0);
    assert_eq!(task["wait_reason"], Value::Null);
    let (status, body) = post_with_session(
        address,
        "/api/v1/projects/project-a/tasks",
        &cookie,
        &csrf,
        r#"{"task_id":"task-api","goal":"duplicate goal"}"#,
    );
    assert_eq!(status, 409, "duplicate submit: {body}");
    assert_eq!(body["error"], "task_already_exists");

    // Steering accepts a valid body and refuses an invalid one before storage.
    let (status, body) = post_with_session(
        address,
        "/api/v1/projects/project-a/tasks/task-api/steer",
        &cookie,
        &csrf,
        r#"{"expected_version":2,"from_step":0,"invalidated_steps":[],"invalidated_approvals":[],"note":"focus the report citation"}"#,
    );
    assert_eq!(status, 200, "steer: {body}");
    assert_eq!(body["task"]["task_id"], "task-api");
    assert_eq!(body["task"]["version"], 3);
    assert_eq!(body["task"]["status"], "queued");
    // A steering note carrying a configured service secret (the enrollment token) proves the
    // CLI redactor is wired into the control source: the stored note is
    // redacted and the secret never reaches the database bytes.
    let secret_note = format!(
        r#"{{"expected_version":3,"from_step":0,"invalidated_steps":[],"invalidated_approvals":[],"note":"review {ENROLL_TOKEN} citation"}}"#
    );
    let (status, body) = post_with_session(
        address,
        "/api/v1/projects/project-a/tasks/task-api/steer",
        &cookie,
        &csrf,
        &secret_note,
    );
    assert_eq!(status, 200, "secret-note steer: {body}");
    assert_eq!(body["task"]["version"], 4);
    let (status, body) = post_with_session(
        address,
        "/api/v1/projects/project-a/tasks/task-api/steer",
        &cookie,
        &csrf,
        r#"{"expected_version":4,"from_step":0,"invalidated_steps":[],"invalidated_approvals":[],"note":""}"#,
    );
    assert_eq!(status, 400, "empty steering body: {body}");
    assert_eq!(body["error"], "invalid_body");

    // Task control: cancel then a second cancel is an invalid transition.
    let (status, body) = post_with_session(
        address,
        "/api/v1/projects/project-a/tasks/task-api/control",
        &cookie,
        &csrf,
        r#"{"action":"cancel","expected_version":4}"#,
    );
    assert_eq!(status, 200, "cancel control: {body}");
    assert_eq!(body["task"]["status"], "cancelled");
    assert_eq!(body["task"]["version"], 5);
    let (status, body) = post_with_session(
        address,
        "/api/v1/projects/project-a/tasks/task-api/control",
        &cookie,
        &csrf,
        r#"{"action":"cancel","expected_version":5}"#,
    );
    assert_eq!(status, 409, "second cancel: {body}");
    assert_eq!(body["error"], "invalid_transition");

    // Approval routes are backed by the shared service store: the empty inbox
    // lists no pending request, and an unknown decision target is not found.
    let (status, body) = get_json(address, "/api/v1/projects/project-a/approvals", &cookie);
    assert_eq!(status, 200, "empty approval inbox: {body}");
    assert_exact_keys(
        &body,
        &["contract_version", "project_id", "approvals", "truncated"],
        "approval inbox",
    );
    assert_eq!(body["contract_version"], 18);
    assert_eq!(body["project_id"], "project-a");
    assert_eq!(body["approvals"], json!([]));
    assert_eq!(body["truncated"], false);
    let decision_body = format!(
        r#"{{"decision":"approve","expected_scope_hash":"{}"}}"#,
        "a".repeat(64)
    );
    let (status, body) = post_with_session(
        address,
        "/api/v1/projects/project-a/approvals/approval-1/decision",
        &cookie,
        &csrf,
        &decision_body,
    );
    assert_eq!(status, 404, "unknown approval decision: {body}");
    assert_eq!(body["error"], "not_found");

    // The submitted task is visible in the bounded task list.
    let (status, list) = get_json(address, "/api/v1/projects/project-a/tasks", &cookie);
    assert_eq!(status, 200, "task list after writes: {list}");
    assert_exact_keys(&list, &LIST_KEYS, "task list after writes");
    assert_eq!(list["contract_version"], 18);
    assert_eq!(list["tasks"].as_array().map(Vec::len), Some(1));
    assert_eq!(list["tasks"][0]["task_id"], "task-api");
    assert_eq!(list["tasks"][0]["status"], "cancelled");
    assert_eq!(list["tasks"][0]["version"], 5);

    fs::write(&stop_file, b"stop").expect("stop file");
    let summary = read_api_summary(&mut srv.stdout_lines, &srv.rx);
    assert_eq!(summary["stop_reason"], "stop_requested");
    let exit = srv.child.wait();
    assert!(exit.success(), "serve must exit zero after stop_requested");
    for line in srv.rx.try_iter() {
        srv.stdout_lines.push(line);
    }
    let stderr_text = srv
        .stderr
        .take()
        .expect("stderr handle")
        .join()
        .expect("stderr thread");
    let stdout_text = srv.stdout_lines.join("\n");
    assert_absent("stdout", &stdout_text);
    assert_absent("stderr", &stderr_text);
    assert_no_secrets_in_file_set("service database", &db);
    assert_no_secrets_in_file_set("audit database", &audit_db);
    assert!(
        file_contains(&db, b"[REDACTED]"),
        "the secret steering note must be stored redacted"
    );

    let audit = rusqlite::Connection::open(&audit_db).expect("open audit db");
    let allowed_count = |action: &str| -> i64 {
        audit
            .query_row(
                "SELECT COUNT(*) FROM audit_log WHERE action = 'remote_session' AND outcome = 'allowed' AND detail_json LIKE ?1",
                [format!("%\"action\":\"{action}\"%")],
                |row| row.get(0),
            )
            .expect("allowed audit rows")
    };
    assert_eq!(allowed_count("submit"), 1, "allowed submit audit row");
    assert_eq!(allowed_count("steer"), 2, "allowed steer audit rows");
    assert_eq!(allowed_count("cancel"), 1, "allowed cancel audit row");
    assert_eq!(
        allowed_count("emergency_stop_activate"),
        1,
        "allowed emergency stop activation audit row"
    );
    assert_eq!(
        allowed_count("emergency_stop_release"),
        1,
        "allowed emergency stop release audit row"
    );
    let total_allowed: i64 = audit
        .query_row(
            "SELECT COUNT(*) FROM audit_log WHERE action = 'remote_session' AND outcome = 'allowed'",
            [],
            |row| row.get(0),
        )
        .expect("total allowed rows");
    assert_eq!(total_allowed, 6, "every allowed write route is audited");
    let denial_count = |reason: &str| -> i64 {
        audit
            .query_row(
                "SELECT COUNT(*) FROM audit_log WHERE action = 'blocked_action' AND outcome = 'denied' AND detail_json LIKE ?1",
                [format!("%\"reason\":\"{reason}\"%")],
                |row| row.get(0),
            )
            .expect("denial audit rows")
    };
    assert_eq!(
        denial_count("invalid_body"),
        1,
        "the invalid steering body denial is audited"
    );
    assert_eq!(
        denial_count("invalid_transition"),
        1,
        "the second cancel denial is audited"
    );
    assert_eq!(
        denial_count("not_found"),
        1,
        "the unknown approval decision denial is audited"
    );
    assert_eq!(
        denial_count("source_unavailable"),
        0,
        "the write-enabled service no longer answers source_unavailable on approval routes"
    );
    let note_rows: i64 = audit
        .query_row(
            "SELECT COUNT(*) FROM audit_log WHERE detail_json LIKE '%focus the report citation%' OR detail_json LIKE '%review enroll%'",
            [],
            |row| row.get(0),
        )
        .expect("steer note audit rows");
    assert_eq!(note_rows, 0, "steering note text must stay out of audit");
}

#[test]
fn cli_serve_api_write_goal_less_task_stays_polling_and_is_cancellable_via_api() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db = dir.path().join("write-goal.sqlite");
    let root = dir.path().join(PROJECT);
    fs::create_dir_all(&root).expect("root");
    copy_fixture_project("project-a", &root);
    // Seed the legacy trusted-host goal-less task after the service's first
    // idle tick: the product API now refuses a goal-less submission, while the
    // service loop's `goal_missing` behaviour for a legacy stored task stays
    // unchanged.
    let token_file = dir.path().join("enroll.token");
    fs::write(&token_file, ENROLL_TOKEN).expect("token file");
    let audit_db = dir.path().join("audit.db");
    let stop_file = dir.path().join("service.stop");

    let mut srv = spawn_api_serve(
        &db,
        &root,
        20,
        &stop_file,
        &audit_db,
        &token_file,
        "http://127.0.0.1:9",
        false,
        true,
    );
    let address = srv.address;
    seed_goal_less_task(&db, "task-api");
    let (cookie, csrf) = enroll(address, ENROLL_TOKEN);
    let (status, body) = post_with_session(
        address,
        "/api/v1/projects/project-a/tasks",
        &cookie,
        &csrf,
        r#"{"task_id":"task-no-goal"}"#,
    );
    assert_eq!(status, 400, "goal-less submit refused: {body}");
    assert_eq!(body["error"], "invalid_body");
    let mut busy_tick = None;
    let deadline = Instant::now() + Duration::from_secs(10);
    while busy_tick.is_none() {
        let line = srv
            .rx
            .recv_timeout(Duration::from_secs(10))
            .expect("tick line");
        srv.stdout_lines.push(line.clone());
        let value: Value = serde_json::from_str(&line).expect("tick JSON");
        assert_exact_keys(&value, &TICK_KEYS, "tick line");
        assert_eq!(value["contract_version"], 35);
        if value["kind"] == "busy" && value["reason"] == "goal_missing" {
            busy_tick = Some(value);
        }
        assert!(
            Instant::now() < deadline,
            "goal-less task never reported busy/goal_missing"
        );
    }
    let busy_tick = busy_tick.expect("busy tick");
    assert_eq!(busy_tick["task_id"], "task-api");
    assert_eq!(busy_tick["runner"], Value::Null);

    // The task stays queued and the API can cancel it; after that the loop
    // returns to idle ticks and a clean stop.
    let (status, list) = get_json(address, "/api/v1/projects/project-a/tasks", &cookie);
    assert_eq!(status, 200, "task list: {list}");
    assert_eq!(list["tasks"][0]["task_id"], "task-api");
    assert_eq!(list["tasks"][0]["status"], "queued");
    let (status, body) = post_with_session(
        address,
        "/api/v1/projects/project-a/tasks/task-api/control",
        &cookie,
        &csrf,
        r#"{"action":"cancel","expected_version":1}"#,
    );
    assert_eq!(status, 200, "cancel control: {body}");
    assert_eq!(body["task"]["status"], "cancelled");
    assert_eq!(body["task"]["version"], 2);

    let mut idle_seen = false;
    let deadline = Instant::now() + Duration::from_secs(10);
    while !idle_seen {
        let line = srv
            .rx
            .recv_timeout(Duration::from_secs(10))
            .expect("tick line");
        srv.stdout_lines.push(line.clone());
        let value: Value = serde_json::from_str(&line).expect("tick JSON");
        if value.get("stop_reason").is_some() {
            break;
        }
        assert_exact_keys(&value, &TICK_KEYS, "tick line");
        assert_eq!(value["contract_version"], 35);
        if value["kind"] == "idle" && value["task_id"].is_null() {
            idle_seen = true;
        }
        assert!(
            Instant::now() < deadline,
            "loop never returned to idle after the cancel"
        );
    }
    assert!(
        idle_seen,
        "loop must return to idle after the task is cancelled"
    );

    fs::write(&stop_file, b"stop").expect("stop file");
    let summary = read_api_summary(&mut srv.stdout_lines, &srv.rx);
    assert_eq!(summary["stop_reason"], "stop_requested");
    let exit = srv.child.wait();
    assert!(exit.success(), "serve must exit zero after stop_requested");
    for line in srv.rx.try_iter() {
        srv.stdout_lines.push(line);
    }
    let stderr_text = srv
        .stderr
        .take()
        .expect("stderr handle")
        .join()
        .expect("stderr thread");
    assert_absent("stdout", &srv.stdout_lines.join("\n"));
    assert_absent("stderr", &stderr_text);
    assert_no_secrets_in_file_set("service database", &db);
    assert_no_secrets_in_file_set("audit database", &audit_db);

    let conn = rusqlite::Connection::open(&db).expect("open service db");
    let (task_status, version): (String, i64) = conn
        .query_row(
            "SELECT status, version FROM tasks WHERE task_id = 'task-api'",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .expect("submitted task row");
    assert_eq!(task_status, "cancelled");
    assert_eq!(version, 2);
    let conn_after = rusqlite::Connection::open(&db).expect("open service db");
    let refused_task: i64 = conn_after
        .query_row(
            "SELECT COUNT(*) FROM tasks WHERE task_id = 'task-no-goal'",
            [],
            |row| row.get(0),
        )
        .expect("refused task row count");
    assert_eq!(
        refused_task, 0,
        "goal-less API submission must write no task"
    );
    let audit = rusqlite::Connection::open(&audit_db).expect("open audit db");
    let allowed: i64 = audit
        .query_row(
            "SELECT COUNT(*) FROM audit_log WHERE action = 'remote_session' AND outcome = 'allowed' AND detail_json LIKE '%\"action\":\"submit\"%'",
            [],
            |row| row.get(0),
        )
        .expect("allowed submit audit row");
    assert_eq!(
        allowed, 0,
        "no allowed API submission happened in this legacy seeded scenario"
    );
    let denied: i64 = audit
        .query_row(
            "SELECT COUNT(*) FROM audit_log WHERE action = 'blocked_action' AND outcome = 'denied' AND detail_json LIKE '%\"reason\":\"invalid_body\"%'",
            [],
            |row| row.get(0),
        )
        .expect("blocked invalid_body audit row");
    assert_eq!(
        denied, 1,
        "the refused goal-less API submission is audited as blocked invalid_body"
    );
}

#[test]
fn cli_serve_api_write_pause_route_pauses_goal_less_task_at_safe_point_checkpoint() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db = dir.path().join("write-pause.sqlite");
    let root = dir.path().join(PROJECT);
    fs::create_dir_all(&root).expect("root");
    copy_fixture_project("project-a", &root);
    let token_file = dir.path().join("enroll.token");
    fs::write(&token_file, ENROLL_TOKEN).expect("token file");
    let audit_db = dir.path().join("audit.db");
    let stop_file = dir.path().join("service.stop");

    let mut srv = spawn_api_serve(
        &db,
        &root,
        20,
        &stop_file,
        &audit_db,
        &token_file,
        "http://127.0.0.1:9",
        false,
        true,
    );
    let address = srv.address;
    seed_goal_less_task(&db, "task-pause");
    let (cookie, csrf) = enroll(address, ENROLL_TOKEN);

    // Wait until the loop has seen the legacy goal-less task; it stays the queued head.
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let line = srv
            .rx
            .recv_timeout(Duration::from_secs(10))
            .expect("tick line");
        srv.stdout_lines.push(line.clone());
        let value: Value = serde_json::from_str(&line).expect("tick JSON");
        if value["kind"] == "busy" && value["reason"] == "goal_missing" {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "goal-less task never reported busy/goal_missing"
        );
    }

    // Pause the queued task with a runner-supplied safe-point checkpoint.
    let pause_body = json!({
        "action": "pause",
        "expected_version": 1,
        "checkpoint": {
            "step": 2,
            "goal": "pause fixture goal",
            "progress": ["read the saved report"],
            "remaining_work": ["cite the failing line"],
            "decisions": ["stay read-only"],
            "dependencies": [],
            "artifacts": [{"reference": "reports/a/failing.txt", "integrity": "sha256:abc123"}],
            "verification": ["report fixture checked"],
            "usage": {"estimated_tokens": 12, "estimated_cost_micros_eur": 0},
            "pending_approvals": [],
            "external_effects": [],
            "next_step": "resume the citation step"
        }
    })
    .to_string();
    let (status, body) = post_with_session(
        address,
        "/api/v1/projects/project-a/tasks/task-pause/control",
        &cookie,
        &csrf,
        &pause_body,
    );
    assert_eq!(status, 200, "pause control: {body}");
    assert_exact_keys(&body, &["contract_version", "task"], "pause response");
    assert_eq!(body["contract_version"], 18);
    assert_eq!(body["task"]["status"], "paused");
    assert_eq!(body["task"]["step"], 2);
    assert_eq!(body["task"]["version"], 3);

    // Detail route reflects the paused task; the loop returns to idle ticks
    // because a paused task is never a claim candidate.
    let (status, detail) = get_json(
        address,
        "/api/v1/projects/project-a/tasks/task-pause",
        &cookie,
    );
    assert_eq!(status, 200, "task detail: {detail}");
    assert_eq!(detail["task"]["status"], "paused");
    assert_eq!(detail["task"]["step"], 2);
    assert_eq!(detail["task"]["version"], 3);
    let mut idle_seen = false;
    let deadline = Instant::now() + Duration::from_secs(10);
    while !idle_seen {
        let line = srv
            .rx
            .recv_timeout(Duration::from_secs(10))
            .expect("tick line");
        srv.stdout_lines.push(line.clone());
        let value: Value = serde_json::from_str(&line).expect("tick JSON");
        if value.get("stop_reason").is_some() {
            break;
        }
        assert_eq!(value["contract_version"], 35);
        if value["kind"] == "idle" && value["task_id"].is_null() {
            idle_seen = true;
        }
        assert!(
            Instant::now() < deadline,
            "loop never returned to idle after the pause"
        );
    }
    assert!(
        idle_seen,
        "loop must return to idle after the task is paused"
    );

    fs::write(&stop_file, b"stop").expect("stop file");
    let summary = read_api_summary(&mut srv.stdout_lines, &srv.rx);
    assert_eq!(summary["stop_reason"], "stop_requested");
    let exit = srv.child.wait();
    assert!(exit.success(), "serve must exit zero after stop_requested");
    for line in srv.rx.try_iter() {
        srv.stdout_lines.push(line);
    }
    let stderr_text = srv
        .stderr
        .take()
        .expect("stderr handle")
        .join()
        .expect("stderr thread");
    assert_absent("stdout", &srv.stdout_lines.join("\n"));
    assert_absent("stderr", &stderr_text);
    assert_no_secrets_in_file_set("service database", &db);
    assert_no_secrets_in_file_set("audit database", &audit_db);

    let conn = rusqlite::Connection::open(&db).expect("open service db");
    let (task_status, step, version): (String, i64, i64) = conn
        .query_row(
            "SELECT status, step, version FROM tasks WHERE task_id = 'task-pause'",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .expect("paused task row");
    assert_eq!(task_status, "paused");
    assert_eq!(step, 2);
    assert_eq!(version, 3);
    let history: (i64, String) = conn
        .query_row(
            "SELECT step, state_json FROM checkpoint_history
             WHERE project_id = 'project-a' AND task_id = 'task-pause'
             ORDER BY version DESC LIMIT 1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .expect("pause checkpoint row");
    assert_eq!(history.0, 2);
    let state: Value = serde_json::from_str(&history.1).expect("checkpoint state json");
    assert_eq!(state["schema_version"], 1);
    assert_eq!(state["goal"], "pause fixture goal");
    assert_eq!(state["step"], 2);
    let audit = rusqlite::Connection::open(&audit_db).expect("open audit db");
    let allowed: i64 = audit
        .query_row(
            "SELECT COUNT(*) FROM audit_log WHERE action = 'remote_session' AND outcome = 'allowed' AND detail_json LIKE '%\"action\":\"pause\"%'",
            [],
            |row| row.get(0),
        )
        .expect("allowed pause audit row");
    assert_eq!(allowed, 1, "the committed pause is audited");
}

#[test]
fn cli_serve_api_write_route_scope_set_list_and_clear_roundtrip() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db = dir.path().join("write-route-scope.sqlite");
    let root = dir.path().join(PROJECT);
    fs::create_dir_all(&root).expect("root");
    copy_fixture_project("project-a", &root);
    let token_file = dir.path().join("enroll.token");
    fs::write(&token_file, ENROLL_TOKEN).expect("token file");
    let audit_db = dir.path().join("audit.db");
    let stop_file = dir.path().join("service.stop");

    let mut srv = spawn_api_serve(
        &db,
        &root,
        20,
        &stop_file,
        &audit_db,
        &token_file,
        "http://127.0.0.1:9",
        false,
        true,
    );
    let address = srv.address;
    let (cookie, csrf) = enroll(address, ENROLL_TOKEN);
    // Set a project-scope setting.
    let (status, body) = post_with_session(
        address,
        "/api/v1/projects/project-a/route-scope",
        &cookie,
        &csrf,
        r#"{"action":"set","scope":"project","scope_ref":"project-a","route_mode":"balanced","policy":"standard","local_only":false}"#,
    );
    assert_eq!(status, 200, "route-scope set: {body}");
    assert_exact_keys(
        &body,
        &["contract_version", "action", "setting"],
        "route-scope set response",
    );
    assert_eq!(body["contract_version"], 18);
    assert_eq!(body["action"], "set");
    assert_exact_keys(
        &body["setting"],
        &[
            "scope",
            "scope_ref",
            "route_mode",
            "policy",
            "local_only",
            "allowed_providers",
            "pinned_provider",
            "pinned_model",
            "paid_fallback_authorized",
            "updated_at",
        ],
        "route-scope setting",
    );
    assert_eq!(body["setting"]["scope"], "project");
    assert_eq!(body["setting"]["scope_ref"], "project-a");
    assert_eq!(body["setting"]["route_mode"], "balanced");
    assert_eq!(body["setting"]["policy"], "standard");
    // Pin changes are refused without an approval.
    let (status, body) = post_with_session(
        address,
        "/api/v1/projects/project-a/route-scope",
        &cookie,
        &csrf,
        r#"{"action":"set","scope":"task","scope_ref":"task-pinned","route_mode":"pinned","policy":"custom","local_only":false,"pinned_provider":"provider-a","pinned_model":"model-x"}"#,
    );
    assert_eq!(status, 409, "route-scope pin change: {body}");
    assert_eq!(body["error"], "pin_approval_required");
    // List, then clear the row and clear again idempotently.
    let (status, listed) = get_json(address, "/api/v1/projects/project-a/route-scope", &cookie);
    assert_eq!(status, 200, "route-scope list: {listed}");
    let settings = listed["settings"].as_array().expect("route-scope settings");
    assert_eq!(settings.len(), 1);
    assert_eq!(settings[0]["scope"], "project");
    assert_eq!(listed["truncated"], false);
    let (status, body) = post_with_session(
        address,
        "/api/v1/projects/project-a/route-scope",
        &cookie,
        &csrf,
        r#"{"action":"clear","scope":"project","scope_ref":"project-a"}"#,
    );
    assert_eq!(status, 200, "route-scope clear: {body}");
    assert_eq!(body["action"], "clear");
    assert_eq!(body["setting"]["scope"], "project");
    let (status, body) = post_with_session(
        address,
        "/api/v1/projects/project-a/route-scope",
        &cookie,
        &csrf,
        r#"{"action":"clear","scope":"project","scope_ref":"project-a"}"#,
    );
    assert_eq!(status, 200, "route-scope repeat clear: {body}");
    assert_eq!(body["setting"], Value::Null);
    let (status, listed) = get_json(address, "/api/v1/projects/project-a/route-scope", &cookie);
    assert_eq!(status, 200);
    assert_eq!(listed["settings"], json!([]));

    fs::write(&stop_file, b"stop").expect("stop file");
    let summary = read_api_summary(&mut srv.stdout_lines, &srv.rx);
    assert_eq!(summary["stop_reason"], "stop_requested");
    let exit = srv.child.wait();
    assert!(exit.success(), "serve must exit zero after stop_requested");
    for line in srv.rx.try_iter() {
        srv.stdout_lines.push(line);
    }
    let stderr_text = srv
        .stderr
        .take()
        .expect("stderr handle")
        .join()
        .expect("stderr thread");
    assert_absent("stdout", &srv.stdout_lines.join("\n"));
    assert_absent("stderr", &stderr_text);
    assert_no_secrets_in_file_set("service database", &db);
    assert_no_secrets_in_file_set("audit database", &audit_db);
    let audit = rusqlite::Connection::open(&audit_db).expect("open audit db");
    let set_rows: i64 = audit
        .query_row(
            "SELECT COUNT(*) FROM audit_log WHERE action = 'remote_session' AND outcome = 'allowed' AND detail_json LIKE '%route_scope_set%'",
            [],
            |row| row.get(0),
        )
        .expect("allowed route_scope_set audit rows");
    assert_eq!(set_rows, 1);
    let clear_rows: i64 = audit
        .query_row(
            "SELECT COUNT(*) FROM audit_log WHERE action = 'remote_session' AND outcome = 'allowed' AND detail_json LIKE '%route_scope_clear%'",
            [],
            |row| row.get(0),
        )
        .expect("allowed route_scope_clear audit rows");
    assert_eq!(clear_rows, 2);
    let pin_rows: i64 = audit
        .query_row(
            "SELECT COUNT(*) FROM audit_log WHERE action = 'blocked_action' AND detail_json LIKE '%pin_approval_required%'",
            [],
            |row| row.get(0),
        )
        .expect("blocked pin audit rows");
    assert_eq!(pin_rows, 1);
}

#[test]
fn cli_serve_exposes_quota_usage_route_on_read_only_and_write_instances() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db = dir.path().join("quota-usage.sqlite");
    let root = dir.path().join(PROJECT);
    fs::create_dir_all(&root).expect("root");
    copy_fixture_project("project-a", &root);
    let token_file = dir.path().join("enroll.token");
    fs::write(&token_file, format!("{ENROLL_TOKEN}\r\n")).expect("token file");
    let now = SystemClock.now_unix_seconds();
    {
        let mut random = DeterministicRandom::new(9);
        let mut database =
            Database::open_migrated(&db, &SystemClock, &mut random).expect("seed database");
        let mut record = |project: &str,
                          scope_ref: &str,
                          window: QuotaWindow,
                          label: QuotaLabel,
                          limit: Option<u64>,
                          used: Option<u64>,
                          reset_at: Option<i64>,
                          window_label: Option<&str>| {
            database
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
                    &SystemClock,
                )
                .expect("seed quota snapshot");
        };
        record(
            PROJECT,
            "openai:acct-1",
            QuotaWindow::Session,
            QuotaLabel::Reported,
            Some(10_000),
            Some(300),
            Some(now + 3600),
            Some("5h"),
        );
        record(
            PROJECT,
            "openai:acct-1",
            QuotaWindow::Weekly,
            QuotaLabel::Unknown,
            None,
            None,
            None,
            Some("Weekly"),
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
    }

    // The pairing made on the first instance stays valid on the second one.
    let mut paired: Option<String> = None;
    for write in [false, true] {
        let audit_db = dir.path().join(format!("audit-{write}.db"));
        let stop_file = dir.path().join(format!("service-{write}.stop"));
        let mut srv = spawn_api_serve(
            &db,
            &root,
            10_000,
            &stop_file,
            &audit_db,
            &token_file,
            "http://127.0.0.1:9",
            false,
            write,
        );
        let address = srv.address;
        let cookie = paired
            .get_or_insert_with(|| enroll(address, ENROLL_TOKEN).0)
            .clone();
        let allowed_before = allowed_audit_count(&audit_db);
        let (status, body) = get_json(address, "/api/v1/projects/project-a/quota-usage", &cookie);
        assert_eq!(status, 200, "quota-usage (write={write}): {body}");
        assert_exact_keys(
            &body,
            &["contract_version", "project_id", "snapshots", "truncated"],
            "quota-usage response",
        );
        assert_eq!(body["contract_version"], 18);
        assert_eq!(body["project_id"], "project-a");
        assert_eq!(body["truncated"], false);
        let snapshots = body["snapshots"].as_array().expect("snapshots");
        assert_eq!(snapshots.len(), 2);
        for snapshot in snapshots {
            assert_exact_keys(
                snapshot,
                &[
                    "scope",
                    "scope_ref",
                    "window",
                    "window_label",
                    "label",
                    "limit_value",
                    "used_value",
                    "reset_at",
                    "recorded_at",
                ],
                "quota snapshot",
            );
        }
        assert_eq!(snapshots[0]["scope"], "account");
        assert_eq!(snapshots[0]["scope_ref"], "openai:acct-1");
        assert_eq!(snapshots[0]["window"], "session");
        assert_eq!(snapshots[0]["window_label"], "5h");
        assert_eq!(snapshots[0]["label"], "reported");
        assert_eq!(snapshots[0]["limit_value"], 10_000);
        assert_eq!(snapshots[0]["used_value"], 300);
        assert_eq!(snapshots[0]["reset_at"], now + 3600);
        assert_eq!(snapshots[1]["window"], "weekly");
        assert_eq!(snapshots[1]["window_label"], "Weekly");
        assert_eq!(snapshots[1]["label"], "unknown");
        assert_eq!(snapshots[1]["limit_value"], Value::Null);
        assert_eq!(snapshots[1]["used_value"], Value::Null);
        assert_eq!(snapshots[1]["reset_at"], Value::Null);
        assert!(!body.to_string().contains("foreign:acct"));
        assert_eq!(
            allowed_audit_count(&audit_db),
            allowed_before,
            "allowed quota-usage read adds no audit row"
        );

        fs::write(&stop_file, b"stop").expect("stop file");
        let summary = read_api_summary(&mut srv.stdout_lines, &srv.rx);
        assert_eq!(summary["stop_reason"], "stop_requested");
        let exit = srv.child.wait();
        assert!(exit.success(), "serve must exit zero after stop_requested");
        for line in srv.rx.try_iter() {
            srv.stdout_lines.push(line);
        }
        let stderr_text = srv
            .stderr
            .take()
            .expect("stderr handle")
            .join()
            .expect("stderr thread");
        assert_absent("stdout", &srv.stdout_lines.join("\n"));
        assert_absent("stderr", &stderr_text);
    }
}

#[test]
fn cli_serve_api_write_route_scope_pin_approval_request_decide_and_consume_flow() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db = dir.path().join("write-pin-approval.sqlite");
    let root = dir.path().join(PROJECT);
    fs::create_dir_all(&root).expect("root");
    copy_fixture_project("project-a", &root);
    let token_file = dir.path().join("enroll.token");
    fs::write(&token_file, ENROLL_TOKEN).expect("token file");
    let audit_db = dir.path().join("audit.db");
    let stop_file = dir.path().join("service.stop");

    let mut srv = spawn_api_serve(
        &db,
        &root,
        20,
        &stop_file,
        &audit_db,
        &token_file,
        "http://127.0.0.1:9",
        false,
        true,
    );
    let address = srv.address;
    let (cookie, csrf) = enroll(address, ENROLL_TOKEN);

    // Request a pending one-time pin-change approval.
    let request_body = json!({
        "action": "set",
        "scope": "task",
        "scope_ref": "task-pin",
        "pinned_provider": "provider-a",
        "pinned_model": "model-x",
    });
    let (status, body) = post_with_session(
        address,
        "/api/v1/projects/project-a/route-scope/pin-approval",
        &cookie,
        &csrf,
        &request_body.to_string(),
    );
    assert_eq!(status, 200, "pin approval request: {body}");
    assert_exact_keys(
        &body,
        &["contract_version", "approval"],
        "pin approval response",
    );
    assert_eq!(body["contract_version"], 18);
    let approval = &body["approval"];
    assert_eq!(approval["status"], "pending");
    assert_eq!(approval["one_time"], true);
    assert_eq!(approval["tool"], "route_scope");
    assert_eq!(approval["operation"], "pin_change");
    assert_eq!(approval["target"], "task:task-pin");
    assert_eq!(approval["risk"], "R2_modify");
    assert_eq!(approval["parameters"]["pinned_provider"], "provider-a");
    assert_eq!(approval["parameters"]["pinned_model"], "model-x");
    let approval_id = approval["approval_id"].as_str().unwrap().to_string();
    let scope_hash = approval["scope_hash"].as_str().unwrap().to_string();
    assert_eq!(scope_hash.len(), 64);

    // The approval is visible in the existing inbox route.
    let (status, inbox) = get_json(address, "/api/v1/projects/project-a/approvals", &cookie);
    assert_eq!(status, 200, "approval inbox: {inbox}");
    assert_eq!(inbox["contract_version"], 18);
    let pending = inbox["approvals"].as_array().expect("pending approvals");
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0]["approval_id"], approval_id);
    assert_eq!(pending[0]["scope_hash"], scope_hash);

    // A pending approval is refused and leaves the stored row absent.
    let pinned_write = json!({
        "action": "set",
        "scope": "task",
        "scope_ref": "task-pin",
        "route_mode": "pinned",
        "policy": "custom",
        "local_only": false,
        "pinned_provider": "provider-a",
        "pinned_model": "model-x",
        "approval_id": approval_id,
    });
    let (status, body) = post_with_session(
        address,
        "/api/v1/projects/project-a/route-scope",
        &cookie,
        &csrf,
        &pinned_write.to_string(),
    );
    assert_eq!(status, 409, "pending pin write: {body}");
    assert_eq!(body, json!({"error": "pin_approval_pending"}));
    let (status, listed) = get_json(address, "/api/v1/projects/project-a/route-scope", &cookie);
    assert_eq!(status, 200, "route-scope listing before approval: {listed}");
    assert_eq!(listed["settings"], json!([]));

    // Approve with the exact scope hash, then apply the pin change.
    let decision_body = json!({"decision": "approve", "expected_scope_hash": scope_hash});
    let (status, body) = post_with_session(
        address,
        &format!("/api/v1/projects/project-a/approvals/{approval_id}/decision"),
        &cookie,
        &csrf,
        &decision_body.to_string(),
    );
    assert_eq!(status, 200, "approve pin approval: {body}");
    assert_eq!(body["approval"]["status"], "approved");
    let (status, body) = post_with_session(
        address,
        "/api/v1/projects/project-a/route-scope",
        &cookie,
        &csrf,
        &pinned_write.to_string(),
    );
    assert_eq!(status, 200, "pin write with approval: {body}");
    assert_eq!(body["contract_version"], 18);
    assert_eq!(body["action"], "set");
    assert_eq!(body["setting"]["scope"], "task");
    assert_eq!(body["setting"]["scope_ref"], "task-pin");
    assert_eq!(body["setting"]["route_mode"], "pinned");
    assert_eq!(body["setting"]["pinned_provider"], "provider-a");
    assert_eq!(body["setting"]["pinned_model"], "model-x");
    let (status, listed) = get_json(address, "/api/v1/projects/project-a/route-scope", &cookie);
    assert_eq!(status, 200, "route-scope listing after pin write: {listed}");
    let settings = listed["settings"].as_array().expect("settings");
    assert_eq!(settings.len(), 1);
    assert_eq!(settings[0]["pinned_model"], "model-x");

    // Change the stored pin directly so the same canonical scope needs a pin
    // change again; reusing the consumed approval is refused and leaves the
    // stored row unchanged.
    {
        let conn = rusqlite::Connection::open(&db).expect("open service db");
        conn.execute(
            "UPDATE route_scope_settings SET pinned_model = 'model-y'
             WHERE project_id = 'project-a' AND scope = 'task' AND scope_ref = 'task-pin'",
            [],
        )
        .expect("update stored pin");
    }
    let (status, body) = post_with_session(
        address,
        "/api/v1/projects/project-a/route-scope",
        &cookie,
        &csrf,
        &pinned_write.to_string(),
    );
    assert_eq!(status, 409, "consumed pin write: {body}");
    assert_eq!(body, json!({"error": "pin_approval_consumed"}));
    let (status, listed) = get_json(address, "/api/v1/projects/project-a/route-scope", &cookie);
    assert_eq!(
        status, 200,
        "route-scope listing after consumed refusal: {listed}"
    );
    assert_eq!(listed["settings"][0]["pinned_model"], "model-y");

    fs::write(&stop_file, b"stop").expect("stop file");
    let summary = read_api_summary(&mut srv.stdout_lines, &srv.rx);
    assert_eq!(summary["stop_reason"], "stop_requested");
    let exit = srv.child.wait();
    assert!(exit.success(), "serve must exit zero after stop_requested");
    for line in srv.rx.try_iter() {
        srv.stdout_lines.push(line);
    }
    let stderr_text = srv
        .stderr
        .take()
        .expect("stderr handle")
        .join()
        .expect("stderr thread");
    assert_absent("stdout", &srv.stdout_lines.join("\n"));
    assert_absent("stderr", &stderr_text);
    assert_no_secrets_in_file_set("service database", &db);
    assert_no_secrets_in_file_set("audit database", &audit_db);
    let audit = rusqlite::Connection::open(&audit_db).expect("open audit db");
    let request_rows: i64 = audit
        .query_row(
            "SELECT COUNT(*) FROM audit_log WHERE action = 'remote_session' AND outcome = 'allowed'
             AND detail_json LIKE '%route_scope_pin_approval_request%'",
            [],
            |row| row.get(0),
        )
        .expect("allowed pin approval request rows");
    assert_eq!(request_rows, 1);
    let decision_rows: i64 = audit
        .query_row(
            "SELECT COUNT(*) FROM audit_log WHERE action = 'remote_session' AND outcome = 'allowed'
             AND detail_json LIKE '%\"action\":\"approval_approve\"%'",
            [],
            |row| row.get(0),
        )
        .expect("allowed approval decision rows");
    assert_eq!(decision_rows, 1);
    let set_rows: i64 = audit
        .query_row(
            "SELECT COUNT(*) FROM audit_log WHERE action = 'remote_session' AND outcome = 'allowed'
             AND detail_json LIKE '%route_scope_set%'",
            [],
            |row| row.get(0),
        )
        .expect("allowed route_scope_set rows");
    assert_eq!(set_rows, 1);
    let leaked_pin: i64 = audit
        .query_row(
            "SELECT COUNT(*) FROM audit_log WHERE outcome = 'allowed'
             AND (detail_json LIKE '%provider-a%' OR detail_json LIKE '%model-x%')",
            [],
            |row| row.get(0),
        )
        .expect("allowed audit rows free of pin values");
    assert_eq!(leaked_pin, 0);
    for reason in ["pin_approval_pending", "pin_approval_consumed"] {
        let count: i64 = audit
            .query_row(
                "SELECT COUNT(*) FROM audit_log WHERE action = 'blocked_action'
                 AND detail_json LIKE ?1",
                [format!("%\"reason\":\"{reason}\"%")],
                |row| row.get(0),
            )
            .expect("blocked pin approval reason rows");
        assert_eq!(count, 1, "blocked reason {reason}");
    }
}

fn allowed_audit_count(path: &std::path::Path) -> i64 {
    let conn =
        rusqlite::Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .expect("open audit db");
    conn.query_row(
        "SELECT COUNT(*) FROM audit_log WHERE outcome = 'allowed'",
        [],
        |row| row.get(0),
    )
    .expect("allowed audit rows")
}

#[test]
fn cli_serve_api_write_emergency_stop_report_lists_halted_tasks_for_the_owner() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db = dir.path().join("write-es-report.sqlite");
    let root = dir.path().join(PROJECT);
    fs::create_dir_all(&root).expect("root");
    copy_fixture_project("project-a", &root);
    let token_file = dir.path().join("enroll.token");
    fs::write(&token_file, ENROLL_TOKEN).expect("token file");
    let audit_db = dir.path().join("audit.db");
    let stop_file = dir.path().join("service.stop");

    let mut srv = spawn_api_serve(
        &db,
        &root,
        20,
        &stop_file,
        &audit_db,
        &token_file,
        "http://127.0.0.1:9",
        false,
        true,
    );
    let address = srv.address;
    // Seed a legacy trusted-host goal-less task after the serve loop has
    // completed its first idle tick: the loop reports busy/goal_missing and
    // never claims it, so the fast poll cycle cannot run or fail it before
    // the emergency-stop report.
    seed_goal_less_task(&db, "task-halted");
    let (cookie, csrf) = enroll(address, ENROLL_TOKEN);
    // Activate the persistent global emergency stop through the API.
    let (status, body) = post_with_session(address, "/api/v1/emergency-stop", &cookie, &csrf, "{}");
    assert_eq!(status, 200, "activate stop: {body}");
    assert_eq!(body["emergency_stop"]["active"], true);
    // The report lists the halted project-a task for the owner session.
    let allowed_before_report = allowed_audit_count(&audit_db);
    let (status, report) = get_json(address, "/api/v1/emergency-stop", &cookie);
    assert_eq!(status, 200, "emergency-stop report: {report}");
    assert_exact_keys(
        &report,
        &["contract_version", "emergency_stop", "report"],
        "emergency-stop report",
    );
    assert_eq!(report["contract_version"], 18);
    assert_eq!(report["emergency_stop"]["active"], true);
    let halted = report["report"]["halted_tasks"]
        .as_array()
        .expect("halted tasks");
    assert_eq!(halted.len(), 1);
    assert_exact_keys(
        &halted[0],
        &[
            "project_id",
            "task_id",
            "status",
            "wait_reason",
            "released",
            "uncertain_effect",
        ],
        "halted task",
    );
    assert_eq!(halted[0]["project_id"], "project-a");
    assert_eq!(halted[0]["task_id"], "task-halted");
    assert_eq!(halted[0]["status"], "queued");
    assert_eq!(halted[0]["wait_reason"], Value::Null);
    assert_eq!(halted[0]["released"], false);
    assert_eq!(halted[0]["uncertain_effect"], false);
    assert_eq!(report["report"]["halted_triggers"], json!([]));
    assert_eq!(report["report"]["uncertain_effects"], json!([]));
    assert_eq!(report["report"]["truncated"], false);

    let mut stopped = false;
    let deadline = Instant::now() + Duration::from_secs(10);
    while !stopped {
        let line = srv
            .rx
            .recv_timeout(Duration::from_secs(10))
            .expect("tick line");
        srv.stdout_lines.push(line.clone());
        let value: Value = serde_json::from_str(&line).expect("tick JSON");
        assert!(
            Instant::now() < deadline,
            "emergency stop never reported busy/emergency_stop_active"
        );
        if value["kind"] == "busy" && value["reason"] == "emergency_stop_active" {
            stopped = true;
        }
    }
    fs::write(&stop_file, b"stop").expect("stop file");
    let summary = read_api_summary(&mut srv.stdout_lines, &srv.rx);
    assert_eq!(summary["stop_reason"], "stop_requested");
    let exit = srv.child.wait();
    assert!(exit.success(), "serve must exit zero after stop_requested");
    for line in srv.rx.try_iter() {
        srv.stdout_lines.push(line);
    }
    let stderr_text = srv
        .stderr
        .take()
        .expect("stderr handle")
        .join()
        .expect("stderr thread");
    assert_absent("stdout", &srv.stdout_lines.join("\n"));
    assert_absent("stderr", &stderr_text);
    assert_no_secrets_in_file_set("service database", &db);
    assert_no_secrets_in_file_set("audit database", &audit_db);
    assert_eq!(
        allowed_audit_count(&audit_db),
        allowed_before_report,
        "an allowed report read adds no audit row"
    );
}

#[test]
fn cli_serve_api_write_goal_submission_executes_through_the_service_loop() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db = dir.path().join("write-goal-run.sqlite");
    let root = dir.path().join(PROJECT);
    fs::create_dir_all(&root).expect("root");
    copy_fixture_project("project-a", &root);
    let token_file = dir.path().join("enroll.token");
    fs::write(&token_file, ENROLL_TOKEN).expect("token file");
    let audit_db = dir.path().join("audit.db");
    let stop_file = dir.path().join("service.stop");

    let server = FixtureServer::start(vec![
        FixtureResponse::sse(TOOL_TURN.to_vec()),
        FixtureResponse::sse(CITATION_TURN.to_vec()),
    ]);
    let base_url = server.base_url();
    let mut srv = spawn_api_serve(
        &db,
        &root,
        20,
        &stop_file,
        &audit_db,
        &token_file,
        &base_url,
        true,
        true,
    );
    let address = srv.address;
    let (cookie, csrf) = enroll(address, ENROLL_TOKEN);

    let submit_body = json!({"task_id": "task-goal", "goal": GOAL}).to_string();
    let (status, body) = post_with_session(
        address,
        "/api/v1/projects/project-a/tasks",
        &cookie,
        &csrf,
        &submit_body,
    );
    assert_eq!(status, 201, "submit task with goal: {body}");
    assert_exact_keys(&body, &["contract_version", "task"], "submit response");
    assert_eq!(body["contract_version"], 18);
    assert_exact_keys(&body["task"], &TASK_KEYS, "submit task");
    assert_eq!(body["task"]["task_id"], "task-goal");
    assert_eq!(body["task"]["status"], "queued");
    assert_eq!(body["task"]["step"], 0);
    assert_eq!(body["task"]["version"], 2);
    assert!(
        !body.to_string().contains(GOAL),
        "goal text must stay out of the submission response"
    );

    // The next discovery tick resolves the retained goal and the runner
    // executes the task through the fixture provider route to completion.
    let mut ran = None;
    let deadline = Instant::now() + Duration::from_secs(30);
    while ran.is_none() {
        let line = srv
            .rx
            .recv_timeout(Duration::from_secs(30))
            .expect("tick line");
        srv.stdout_lines.push(line.clone());
        let value: Value = serde_json::from_str(&line).expect("tick JSON");
        assert_exact_keys(&value, &TICK_KEYS, "tick line");
        assert_eq!(value["contract_version"], 35);
        if value["kind"] == "ran" && value["task_id"] == "task-goal" {
            ran = Some(value);
        }
        assert!(
            Instant::now() < deadline,
            "goal-bound task was never executed"
        );
    }
    let ran = ran.expect("ran tick");
    assert_eq!(ran["reason"], Value::Null);
    let runner = &ran["runner"];
    assert_eq!(runner["contract_version"], 35);
    assert_eq!(runner["project_id"], PROJECT);
    assert_eq!(runner["task_id"], "task-goal");
    assert_eq!(runner["outcome"], "completed");
    assert_eq!(runner["status"], "completed");
    assert_eq!(runner["answer"], ANSWER);
    assert_eq!(runner["task_version"], 7);
    assert_eq!(runner["lease_epoch"], 1);
    assert_eq!(runner["checkpoints"], 3);
    assert_eq!(runner["checkpoint_version"], 4);
    assert_eq!(runner["journal_state"], "confirmed");
    assert_eq!(runner["provider_turns"], 2);
    assert_eq!(runner["tool_dispatched"], true);
    assert_eq!(server.request_count(), 2);
    let (status, detail) = get_json(
        address,
        "/api/v1/projects/project-a/tasks/task-goal",
        &cookie,
    );
    assert_eq!(status, 200, "task detail: {detail}");
    assert!(
        !detail.to_string().contains(GOAL),
        "goal text must stay out of read responses"
    );

    fs::write(&stop_file, b"stop").expect("stop file");
    let summary = read_api_summary(&mut srv.stdout_lines, &srv.rx);
    assert_eq!(summary["stop_reason"], "stop_requested");
    assert_eq!(summary["completed"], 1);
    let exit = srv.child.wait();
    assert!(exit.success(), "serve must exit zero after stop_requested");
    for line in srv.rx.try_iter() {
        srv.stdout_lines.push(line);
    }
    let stderr_text = srv
        .stderr
        .take()
        .expect("stderr handle")
        .join()
        .expect("stderr thread");
    assert_absent("stdout", &srv.stdout_lines.join("\n"));
    assert_absent("stderr", &stderr_text);
    assert!(
        !srv.stdout_lines.join("\n").contains(GOAL),
        "goal text must stay out of stdout"
    );
    assert!(
        !stderr_text.contains(GOAL),
        "goal text must stay out of stderr"
    );
    assert_no_secrets_in_file_set("service database", &db);
    assert_no_secrets_in_file_set("audit database", &audit_db);

    let conn = rusqlite::Connection::open(&db).expect("open service db");
    let (task_status, version, step): (String, i64, i64) = conn
        .query_row(
            "SELECT status, version, step FROM tasks WHERE task_id = 'task-goal'",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .expect("executed task row");
    assert_eq!(task_status, "completed");
    assert_eq!(version, 7);
    assert_eq!(step, 3);
    let mut stmt = conn
        .prepare(
            "SELECT step, version, state_json FROM checkpoint_history
             WHERE project_id = 'project-a' AND task_id = 'task-goal'
             ORDER BY version ASC",
        )
        .expect("checkpoint query");
    let checkpoints: Vec<(i64, i64, String)> = stmt
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
        .expect("checkpoint rows")
        .map(Result::unwrap)
        .collect();
    let steps: Vec<i64> = checkpoints.iter().map(|(step, _, _)| *step).collect();
    let versions: Vec<i64> = checkpoints.iter().map(|(_, version, _)| *version).collect();
    assert_eq!(steps, vec![0, 1, 2, 3]);
    assert_eq!(versions, vec![1, 2, 3, 4]);
    for (index, (_, _, state_json)) in checkpoints.iter().enumerate() {
        let state: Value = serde_json::from_str(state_json).expect("checkpoint state");
        assert_eq!(
            state["goal"], GOAL,
            "checkpoint {index} must carry the submitted goal"
        );
    }
    let initial: Value = serde_json::from_str(&checkpoints[0].2).expect("initial checkpoint state");
    assert_eq!(initial["goal"], GOAL);
    assert_eq!(initial["step"], 0);
    assert_eq!(initial["next_step"], "execute the bound goal");
    let mut event_stmt = conn
        .prepare(
            "SELECT type, payload_json FROM events WHERE task_id = 'task-goal' ORDER BY seq ASC",
        )
        .expect("event query");
    let events: Vec<(String, String)> = event_stmt
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
        .expect("event rows")
        .map(Result::unwrap)
        .collect();
    let event_types: Vec<String> = events.iter().map(|(kind, _)| kind.clone()).collect();
    assert_eq!(event_types[0], "task_created");
    assert_eq!(event_types[1], "checkpoint_saved");
    assert!(event_types.contains(&"task_status_changed".to_string()));
    assert!(
        events.iter().all(|(_, payload)| !payload.contains(GOAL)),
        "goal text must stay out of stored event payloads"
    );
    let audit = rusqlite::Connection::open(&audit_db).expect("open audit db");
    let allowed: Vec<String> = audit
        .prepare(
            "SELECT detail_json FROM audit_log
             WHERE action = 'remote_session' AND outcome = 'allowed'",
        )
        .expect("audit query")
        .query_map([], |row| row.get(0))
        .expect("audit rows")
        .map(Result::unwrap)
        .collect();
    assert_eq!(allowed.len(), 1);
    let detail: Value = serde_json::from_str(&allowed[0]).expect("audit detail JSON");
    assert_eq!(detail, json!({"action": "submit", "task_id": "task-goal"}));
    for suffix in ["", "-wal", "-shm"] {
        let path: PathBuf = format!("{}{}", audit_db.display(), suffix).into();
        let bytes = fs::read(&path).unwrap_or_default();
        assert!(
            !String::from_utf8_lossy(&bytes).contains(GOAL),
            "goal text found in audit storage {path:?}"
        );
    }
}

#[test]
fn cli_serve_api_write_shared_approval_source_decides_waiting_task() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db = dir.path().join("write-approval.sqlite");
    let root = dir.path().join(PROJECT);
    fs::create_dir_all(&root).expect("root");
    copy_fixture_project("project-a", &root);
    let token_file = dir.path().join("enroll.token");
    fs::write(&token_file, ENROLL_TOKEN).expect("token file");
    let audit_db = dir.path().join("audit.db");
    let stop_file = dir.path().join("service.stop");

    // Two invocations per task (initial wait and approved/denied resume): the
    // approved task then asks for one continuation answer.
    let server = FixtureServer::start(vec![
        FixtureResponse::sse(TOOL_TURN.to_vec()),
        FixtureResponse::sse(TOOL_TURN.to_vec()),
        FixtureResponse::sse(CITATION_TURN.to_vec()),
        FixtureResponse::sse(TOOL_TURN.to_vec()),
        FixtureResponse::sse(TOOL_TURN.to_vec()),
    ]);
    let base_url = server.base_url();
    let mut srv = spawn_api_serve(
        &db,
        &root,
        20,
        &stop_file,
        &audit_db,
        &token_file,
        &base_url,
        false,
        true,
    );
    let address = srv.address;
    let (cookie, csrf) = enroll(address, ENROLL_TOKEN);

    let approval_keys: [&str; 16] = [
        "approval_id",
        "project_id",
        "task_id",
        "tool",
        "operation",
        "target",
        "parameters",
        "credential_scope",
        "risk",
        "scope_hash",
        "status",
        "created_at",
        "expires_at",
        "one_time",
        "decided_at",
        "decided_by",
    ];
    let wait_ran = |srv: &mut ApiServe, task: &str, expected_outcome: &str| -> Value {
        loop {
            let line = srv
                .rx
                .recv_timeout(Duration::from_secs(30))
                .expect("tick line");
            srv.stdout_lines.push(line.clone());
            let value: Value = serde_json::from_str(&line).expect("tick JSON");
            assert_exact_keys(&value, &TICK_KEYS, "tick line");
            assert_eq!(value["contract_version"], 35);
            if value["kind"] == "ran"
                && value["task_id"] == task
                && value["runner"]["outcome"] == expected_outcome
            {
                return value;
            }
        }
    };

    // Approved flow: submit a goal-bearing task; the next tick waits approval.
    let submit_body = json!({"task_id": "task-approve", "goal": GOAL}).to_string();
    let (status, body) = post_with_session(
        address,
        "/api/v1/projects/project-a/tasks",
        &cookie,
        &csrf,
        &submit_body,
    );
    assert_eq!(status, 201, "submit task-approve: {body}");
    let ran = wait_ran(&mut srv, "task-approve", "waiting");
    let runner = &ran["runner"];
    assert_eq!(runner["wait_reason"], "approval");
    assert_eq!(runner["reason"], "approval");
    assert_eq!(runner["tool_dispatched"], false);
    assert_eq!(runner["provider_turns"], 1);

    let (status, inbox) = get_json(address, "/api/v1/projects/project-a/approvals", &cookie);
    assert_eq!(status, 200, "pending approval inbox: {inbox}");
    assert_exact_keys(
        &inbox,
        &["contract_version", "project_id", "approvals", "truncated"],
        "approval inbox",
    );
    assert_eq!(inbox["contract_version"], 18);
    assert_eq!(inbox["project_id"], "project-a");
    assert_eq!(inbox["truncated"], false);
    let approvals = inbox["approvals"].as_array().expect("approvals array");
    assert_eq!(approvals.len(), 1);
    let summary = &approvals[0];
    assert_exact_keys(summary, &approval_keys, "approval summary");
    assert_eq!(summary["project_id"], "project-a");
    assert_eq!(summary["task_id"], "task-approve");
    assert_eq!(summary["tool"], "read_test_report");
    assert_eq!(summary["operation"], "read_test_report");
    assert_eq!(summary["target"], "project-a:reports/test-report.json");
    assert_eq!(summary["credential_scope"], json!([]));
    assert_eq!(summary["risk"], "R0_observe");
    assert_eq!(summary["status"], "pending");
    assert_eq!(summary["expires_at"], Value::Null);
    assert_eq!(summary["one_time"], true);
    assert_eq!(summary["decided_at"], Value::Null);
    assert_eq!(summary["decided_by"], Value::Null);
    assert_eq!(summary["parameters"]["project"], "project-a");
    assert_eq!(summary["parameters"]["report"], "reports/test-report.json");
    let approval_id = summary["approval_id"]
        .as_str()
        .expect("approval id")
        .to_string();
    let scope_hash = summary["scope_hash"]
        .as_str()
        .expect("scope hash")
        .to_string();
    assert_eq!(scope_hash.len(), 64);
    assert!(
        scope_hash
            .chars()
            .all(|ch| ch.is_ascii_hexdigit() && !ch.is_ascii_uppercase())
    );

    // A wrong scope hash leaves the pending request unchanged.
    let wrong_hash = format!(
        r#"{{"decision":"approve","expected_scope_hash":"{}"}}"#,
        "0".repeat(64)
    );
    let (status, body) = post_with_session(
        address,
        &format!("/api/v1/projects/project-a/approvals/{approval_id}/decision"),
        &cookie,
        &csrf,
        &wrong_hash,
    );
    assert_eq!(status, 409, "wrong scope hash: {body}");
    assert_eq!(body["error"], "scope_mismatch");
    let (status, inbox) = get_json(address, "/api/v1/projects/project-a/approvals", &cookie);
    assert_eq!(status, 200);
    assert_eq!(inbox["approvals"].as_array().map(Vec::len), Some(1));
    assert_eq!(inbox["approvals"][0]["status"], "pending");

    // Owner approval of the exact scope hash.
    let approve_body = format!(r#"{{"decision":"approve","expected_scope_hash":"{scope_hash}"}}"#);
    let (status, decided) = post_with_session(
        address,
        &format!("/api/v1/projects/project-a/approvals/{approval_id}/decision"),
        &cookie,
        &csrf,
        &approve_body,
    );
    assert_eq!(status, 200, "approve decision: {decided}");
    assert_exact_keys(
        &decided,
        &["contract_version", "approval"],
        "decision response",
    );
    assert_eq!(decided["contract_version"], 18);
    assert_exact_keys(&decided["approval"], &approval_keys, "decided approval");
    assert_eq!(decided["approval"]["status"], "approved");
    assert!(decided["approval"]["decided_at"].as_i64().is_some());
    assert!(
        decided["approval"]["decided_by"]
            .as_str()
            .is_some_and(|actor| actor.starts_with("remote:"))
    );
    // The approval alone resumes the task: no control request is sent.
    let ran = wait_ran(&mut srv, "task-approve", "completed");
    assert_eq!(ran["reason"], "approval_granted");
    let runner = &ran["runner"];
    assert_eq!(runner["answer"], ANSWER);
    assert_eq!(runner["status"], "completed");
    assert_eq!(runner["wait_reason"], Value::Null);
    assert_eq!(runner["tool_dispatched"], true);
    assert_eq!(runner["journal_state"], "confirmed");
    assert_eq!(runner["provider_turns"], 2);
    assert_eq!(server.request_count(), 3);
    let (status, inbox) = get_json(address, "/api/v1/projects/project-a/approvals", &cookie);
    assert_eq!(status, 200);
    assert_eq!(inbox["approvals"], json!([]));

    // Denied flow: a second goal task waits, is denied, and its resume fails
    // with approval_invalid without a new pending request or report read.
    let submit_body = json!({"task_id": "task-deny", "goal": GOAL}).to_string();
    let (status, body) = post_with_session(
        address,
        "/api/v1/projects/project-a/tasks",
        &cookie,
        &csrf,
        &submit_body,
    );
    assert_eq!(status, 201, "submit task-deny: {body}");
    let ran = wait_ran(&mut srv, "task-deny", "waiting");
    assert_eq!(ran["runner"]["wait_reason"], "approval");
    let (status, inbox) = get_json(address, "/api/v1/projects/project-a/approvals", &cookie);
    assert_eq!(status, 200);
    let approvals = inbox["approvals"].as_array().expect("approvals array");
    assert_eq!(approvals.len(), 1);
    assert_eq!(approvals[0]["task_id"], "task-deny");
    let deny_id = approvals[0]["approval_id"]
        .as_str()
        .expect("deny id")
        .to_string();
    let deny_hash = approvals[0]["scope_hash"]
        .as_str()
        .expect("deny hash")
        .to_string();
    assert_ne!(deny_id, approval_id);
    let deny_body = format!(r#"{{"decision":"deny","expected_scope_hash":"{deny_hash}"}}"#);
    let (status, decided) = post_with_session(
        address,
        &format!("/api/v1/projects/project-a/approvals/{deny_id}/decision"),
        &cookie,
        &csrf,
        &deny_body,
    );
    assert_eq!(status, 200, "deny decision: {decided}");
    assert_eq!(decided["approval"]["status"], "denied");
    assert!(decided["approval"]["decided_at"].as_i64().is_some());
    assert_eq!(decided["approval"]["decided_by"], Value::Null);
    let (status, detail) = get_json(
        address,
        "/api/v1/projects/project-a/tasks/task-deny",
        &cookie,
    );
    assert_eq!(status, 200);
    assert_eq!(detail["task"]["status"], "waiting");
    // Many poll intervals later the denied task has not moved.
    thread::sleep(Duration::from_millis(500));
    let (_, later) = get_json(
        address,
        "/api/v1/projects/project-a/tasks/task-deny",
        &cookie,
    );
    assert_eq!(later["task"]["status"], "waiting");
    assert_eq!(later["task"]["version"], detail["task"]["version"]);
    assert_eq!(server.request_count(), 4);
    let resume_body = json!({
        "action": "resume",
        "expected_version": detail["task"]["version"],
    })
    .to_string();
    let (status, body) = post_with_session(
        address,
        "/api/v1/projects/project-a/tasks/task-deny/control",
        &cookie,
        &csrf,
        &resume_body,
    );
    assert_eq!(status, 200, "resume denied task: {body}");
    let ran = wait_ran(&mut srv, "task-deny", "failed");
    let runner = &ran["runner"];
    assert_eq!(runner["reason"], "approval_invalid");
    assert_eq!(runner["status"], "failed");
    assert_eq!(runner["tool_dispatched"], false);
    assert_eq!(server.request_count(), 5);
    let (status, inbox) = get_json(address, "/api/v1/projects/project-a/approvals", &cookie);
    assert_eq!(status, 200);
    assert_eq!(inbox["approvals"], json!([]));
    let (status, detail) = get_json(
        address,
        "/api/v1/projects/project-a/tasks/task-deny",
        &cookie,
    );
    assert_eq!(status, 200);
    assert_eq!(detail["task"]["status"], "failed");

    fs::write(&stop_file, b"stop").expect("stop file");
    let summary = read_api_summary(&mut srv.stdout_lines, &srv.rx);
    assert_eq!(summary["stop_reason"], "stop_requested");
    assert_eq!(summary["completed"], 1);
    assert_eq!(summary["failed"], 1);
    let exit = srv.child.wait();
    assert!(exit.success(), "serve must exit zero after stop_requested");
    for line in srv.rx.try_iter() {
        srv.stdout_lines.push(line);
    }
    let stderr_text = srv
        .stderr
        .take()
        .expect("stderr handle")
        .join()
        .expect("stderr thread");
    assert_absent("stdout", &srv.stdout_lines.join("\n"));
    assert_absent("stderr", &stderr_text);
    assert_no_secrets_in_file_set("service database", &db);
    assert_no_secrets_in_file_set("audit database", &audit_db);

    let audit = rusqlite::Connection::open(&audit_db).expect("open audit db");
    let decision_rows: Vec<String> = audit
        .prepare(
            "SELECT detail_json FROM audit_log
             WHERE action = 'remote_session' AND outcome = 'allowed'
               AND (detail_json LIKE '%approval_approve%' OR detail_json LIKE '%approval_deny%')",
        )
        .expect("audit query")
        .query_map([], |row| row.get(0))
        .expect("decision rows")
        .map(Result::unwrap)
        .collect();
    assert_eq!(decision_rows.len(), 2);
    let mut seen_actions = Vec::new();
    for detail_json in &decision_rows {
        let detail: Value = serde_json::from_str(detail_json).expect("audit detail");
        assert_exact_keys(&detail, &["action", "approval_id"], "decision audit detail");
        assert!(!detail_json.contains(&scope_hash));
        assert!(!detail_json.contains(&deny_hash));
        assert!(!detail_json.contains("test-report.json"));
        seen_actions.push(detail["action"].as_str().expect("action").to_string());
    }
    seen_actions.sort();
    assert_eq!(seen_actions, vec!["approval_approve", "approval_deny"]);
}

#[test]
fn cli_serve_api_write_flag_alone_is_refused_as_api_flags() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path().join(PROJECT);
    fs::create_dir_all(&root).expect("root");
    copy_fixture_project("project-a", &root);

    let db = dir.path().join("write-flag-alone.sqlite");
    let mut args = serve_args(&db, &root, "http://127.0.0.1:9", false);
    args.push("--api-write".into());
    let output = Command::new(env!("CARGO_BIN_EXE_impkeeper"))
        .args(&args)
        .output()
        .expect("run serve");
    assert!(!output.status.success(), "api-write alone must fail");
    assert!(output.stdout.is_empty(), "refusal must print no stdout");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("invalid service input: api_flags"),
        "expected api_flags label: {stderr}"
    );
    assert!(
        !db.exists(),
        "api_flags refusal must happen before the database is created"
    );

    let db = dir.path().join("write-flag-partial.sqlite");
    let token_file = dir.path().join("partial.token");
    let audit_db = dir.path().join("partial-audit.db");
    fs::write(&token_file, ENROLL_TOKEN).unwrap();
    let mut args = serve_args(&db, &root, "http://127.0.0.1:9", false);
    args.extend(api_args("127.0.0.1:0", ORIGIN, &audit_db, &token_file));
    remove_flag(&mut args, "--api-enrollment-token-file");
    args.push("--api-write".into());
    let output = Command::new(env!("CARGO_BIN_EXE_impkeeper"))
        .args(&args)
        .output()
        .expect("run serve");
    assert!(
        !output.status.success(),
        "partial group with api-write must fail"
    );
    assert!(output.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("invalid service input: api_flags"),
        "expected api_flags label: {stderr}"
    );
    assert!(
        !db.exists(),
        "partial api_flags refusal must happen before the database is created"
    );
}

struct TestTlsMaterial {
    cert_path: PathBuf,
    key_path: PathBuf,
    cert_der: Vec<u8>,
}

fn write_tls_cert(dir: &Path, expired: bool) -> TestTlsMaterial {
    fs::create_dir_all(dir).expect("tls dir");
    let key = rcgen::KeyPair::generate().expect("tls key");
    let mut params =
        rcgen::CertificateParams::new(vec!["localhost".to_string()]).expect("tls params");
    if expired {
        params.not_before = rcgen::date_time_ymd(2020, 1, 1);
        params.not_after = rcgen::date_time_ymd(2021, 1, 1);
    } else {
        params.not_before = rcgen::date_time_ymd(2020, 1, 1);
        params.not_after = rcgen::date_time_ymd(2035, 1, 1);
    }
    let cert = params.self_signed(&key).expect("self-signed cert");
    let cert_path = dir.join(if expired {
        "expired-cert.pem"
    } else {
        "lan-cert.pem"
    });
    let key_path = dir.join(if expired {
        "expired-key.pem"
    } else {
        "lan-key.pem"
    });
    fs::write(&cert_path, cert.pem()).expect("write tls cert");
    fs::write(&key_path, key.serialize_pem()).expect("write tls key");
    TestTlsMaterial {
        cert_path,
        key_path,
        cert_der: cert.der().as_ref().to_vec(),
    }
}

fn test_tls_client_config(cert_der: &[u8]) -> Arc<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(rustls::pki_types::CertificateDer::from(cert_der.to_vec()))
        .expect("add test root certificate");
    // ring matches the server's provider choice; post-quantum suites are not
    // required for this loopback fixture.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("tls versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    Arc::new(config)
}

struct TlsApi {
    config: Arc<rustls::ClientConfig>,
    addr: SocketAddr,
    cookie: String,
    csrf: String,
    session_id: String,
    enroll_set_cookie: Vec<String>,
}

impl TlsApi {
    fn new(addr: SocketAddr, config: Arc<rustls::ClientConfig>) -> Self {
        Self {
            config,
            addr,
            cookie: String::new(),
            csrf: String::new(),
            session_id: String::new(),
            enroll_set_cookie: Vec::new(),
        }
    }

    fn open(
        &self,
        read_timeout: Duration,
    ) -> rustls::StreamOwned<rustls::ClientConnection, TcpStream> {
        let tcp = TcpStream::connect(self.addr).expect("tls connect");
        tcp.set_read_timeout(Some(read_timeout))
            .expect("tls read timeout");
        tcp.set_write_timeout(Some(Duration::from_secs(10)))
            .expect("tls write timeout");
        let server_name =
            rustls::pki_types::ServerName::try_from("localhost".to_string()).expect("server name");
        let conn = rustls::ClientConnection::new(Arc::clone(&self.config), server_name)
            .expect("client connection");
        rustls::StreamOwned::new(conn, tcp)
    }

    fn request_raw(
        &mut self,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: &str,
    ) -> (u16, Vec<(String, String)>, String) {
        let mut stream = self.open(Duration::from_secs(10));
        let mut head =
            format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\nOrigin: https://localhost\r\n");
        if !self.cookie.is_empty() {
            head.push_str(&format!("Cookie: impkeeper_session={}\r\n", self.cookie));
        }
        if !self.csrf.is_empty() {
            head.push_str(&format!("X-CSRF-Token: {}\r\n", self.csrf));
        }
        for (name, value) in headers {
            head.push_str(&format!("{name}: {value}\r\n"));
        }
        head.push_str(&format!(
            "Content-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        ));
        stream.write_all(head.as_bytes()).expect("write tls head");
        stream.write_all(body.as_bytes()).expect("write tls body");
        let _ = stream.flush();
        let mut raw = Vec::new();
        let _ = stream.read_to_end(&mut raw);
        let text = String::from_utf8_lossy(&raw).to_string();
        let (response_head, response_body) =
            text.split_once("\r\n\r\n").unwrap_or((text.as_str(), ""));
        let status = response_head
            .split_whitespace()
            .nth(1)
            .and_then(|value| value.parse().ok())
            .unwrap_or(0);
        let mut response_headers = Vec::new();
        for line in response_head.lines().skip(1) {
            if let Some((name, value)) = line.split_once(':') {
                response_headers.push((name.trim().to_ascii_lowercase(), value.trim().to_string()));
            }
        }
        (status, response_headers, response_body.to_string())
    }

    fn request(
        &mut self,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: &str,
    ) -> (u16, String) {
        let (status, _, body) = self.request_raw(method, path, headers, body);
        (status, body)
    }

    fn enroll(&mut self, token: &str) -> u16 {
        let (status, headers, body) = self.request_raw(
            "POST",
            "/api/v1/auth/enroll",
            &[
                ("X-Enrollment-Token", token),
                ("X-Device-Name", "lan-device"),
            ],
            "",
        );
        if status == 200 {
            self.enroll_set_cookie = headers
                .iter()
                .filter(|(name, _)| name == "set-cookie")
                .map(|(_, value)| value.clone())
                .collect();
            let value: Value = serde_json::from_str(&body).expect("enroll JSON");
            self.cookie = value["cookie_value"]
                .as_str()
                .expect("cookie value")
                .to_string();
            self.csrf = value["csrf_token"]
                .as_str()
                .expect("csrf token")
                .to_string();
            self.session_id = value["session_id"]
                .as_str()
                .expect("session id")
                .to_string();
        }
        status
    }
}

#[test]
fn cli_serve_api_lan_tls_enrolls_streams_revokes_and_refuses_plaintext_and_anonymous() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db = dir.path().join("lan-tls.sqlite");
    let root = dir.path().join(PROJECT);
    fs::create_dir_all(&root).expect("root");
    copy_fixture_project("project-a", &root);
    let token_file = dir.path().join("enroll.token");
    fs::write(&token_file, ENROLL_TOKEN).expect("token file");
    let audit_db = dir.path().join("audit.db");
    let stop_file = dir.path().join("service.stop");
    let tls = write_tls_cert(&dir.path().join("tls"), false);
    let client_config = test_tls_client_config(&tls.cert_der);

    let mut args = serve_args(&db, &root, "http://127.0.0.1:9", false);
    // A long poll interval keeps the submitted goal-bearing task queued through
    // the TLS list/stream assertions: the atomic submission stores it at
    // version 2 and the next discovery tick cannot claim it before the test
    // revokes the session and writes the stop file.
    args.extend([
        "--poll-millis".to_string(),
        "10000".to_string(),
        "--stop-file".to_string(),
        stop_file.display().to_string(),
    ]);
    args.extend(api_args(
        "127.0.0.1:0",
        "https://localhost",
        &audit_db,
        &token_file,
    ));
    args.extend([
        "--api-tls-cert".into(),
        tls.cert_path.display().to_string(),
        "--api-tls-key".into(),
        tls.key_path.display().to_string(),
        "--api-write".into(),
    ]);

    let mut child = Command::new(env!("CARGO_BIN_EXE_impkeeper"))
        .args(&args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn serve");
    let stdout = child.stdout.take().expect("stdout");
    let stderr = child.stderr.take().expect("stderr");
    let mut child = ChildGuard::new(child);
    let (tx, rx): (_, Receiver<String>) = mpsc::channel();
    thread::spawn(move || {
        for line in BufReader::new(stdout).lines() {
            let Ok(line) = line else { break };
            if tx.send(line).is_err() {
                break;
            }
        }
    });
    let stderr_thread = thread::spawn(move || {
        let mut text = String::new();
        let _ = BufReader::new(stderr).read_to_string(&mut text);
        text
    });

    let mut stdout_lines: Vec<String> = Vec::new();
    let ready_line = rx
        .recv_timeout(Duration::from_secs(30))
        .expect("read product API ready line");
    stdout_lines.push(ready_line.clone());
    assert!(
        ready_line
            .starts_with("{\"contract_version\":35,\"kind\":\"product_api_ready\",\"address\":\""),
        "ready line shape and key order: {ready_line}"
    );
    let ready: Value = serde_json::from_str(&ready_line).expect("ready JSON");
    assert_exact_keys(&ready, &READY_KEYS, "ready line");
    assert_eq!(ready["contract_version"], 35);
    assert_eq!(ready["kind"], "product_api_ready");
    let address: SocketAddr = ready["address"]
        .as_str()
        .expect("bound address")
        .parse()
        .expect("socket address");
    assert!(address.ip().is_loopback());
    // Wait for the first idle discovery tick so the loop is provably inside its
    // 10 s poll sleep before any TLS request is issued.
    let first_tick = rx
        .recv_timeout(Duration::from_secs(30))
        .expect("read first tick line");
    let tick_value: Value = serde_json::from_str(&first_tick)
        .unwrap_or_else(|_| panic!("non-JSON first stdout line: {first_tick}"));
    assert_exact_keys(&tick_value, &TICK_KEYS, "first tick line");
    assert_eq!(tick_value["contract_version"], 35);
    assert_eq!(tick_value["tick"], 1);
    assert_eq!(tick_value["kind"], "idle");
    stdout_lines.push(first_tick);

    // A plaintext client against the TLS port gets no HTTP response or data.
    let (status, head, body) = raw_http(
        address,
        "GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(status, 0, "plaintext request must not get an HTTP status");
    assert!(
        !head.contains("HTTP/") && !body.contains("HTTP/"),
        "plaintext request must get no HTTP response: {head} {body}"
    );

    // Anonymous access over TLS is denied.
    let mut anonymous = TlsApi::new(address, Arc::clone(&client_config));
    let (status, body) = anonymous.request("GET", "/api/v1/projects/project-a/tasks", &[], "");
    assert_eq!(status, 401, "anonymous request must be denied: {body}");

    // One-time enrollment over TLS yields the session cookie and CSRF token.
    let mut api = TlsApi::new(address, Arc::clone(&client_config));
    assert_eq!(
        api.enroll(ENROLL_TOKEN),
        200,
        "first enrollment must succeed"
    );
    assert!(!api.cookie.is_empty() && !api.csrf.is_empty());
    assert_eq!(
        api.enroll_set_cookie,
        vec![format!(
            "impkeeper_session={}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=34560000",
            api.cookie
        )],
        "enrollment must set exactly one secure session cookie"
    );
    let mut second_device = TlsApi::new(address, Arc::clone(&client_config));
    assert_eq!(
        second_device.enroll(ENROLL_TOKEN),
        401,
        "a consumed enrollment token must be refused"
    );

    let (status, headers, body) =
        api.request_raw("GET", "/api/v1/projects/project-a/tasks", &[], "");
    assert_eq!(status, 200, "task list with session cookie: {body}");
    assert!(
        headers.iter().all(|(name, _)| name != "set-cookie"),
        "authenticated TLS responses must not clear the session cookie: {headers:?}"
    );
    let list: Value = serde_json::from_str(&body).expect("task list JSON");
    assert_exact_keys(&list, &LIST_KEYS, "task list");
    assert_eq!(list["contract_version"], 18);
    assert_eq!(list["project_id"], PROJECT);
    assert_eq!(list["tasks"].as_array().map(Vec::len), Some(0));

    let (status, body) = api.request(
        "POST",
        "/api/v1/projects/project-a/tasks",
        &[],
        r#"{"task_id":"task-1","goal":"TLS submission fixture goal"}"#,
    );
    assert_eq!(status, 201, "submit task over TLS: {body}");
    let submitted: Value = serde_json::from_str(&body).expect("submit JSON");
    assert_eq!(submitted["task"]["task_id"], "task-1");
    assert_eq!(submitted["task"]["status"], "queued");

    let (status, body) = api.request("GET", "/api/v1/projects/project-a/tasks/task-1", &[], "");
    assert_eq!(status, 200, "task detail over TLS: {body}");

    let (status, headers, body) =
        api.request_raw("GET", "/api/v1/projects/project-a/tasks", &[], "");
    assert_eq!(status, 200, "task list after submission: {body}");
    assert!(
        headers.iter().all(|(name, _)| name != "set-cookie"),
        "authenticated TLS responses must not clear the session cookie: {headers:?}"
    );
    let list: Value = serde_json::from_str(&body).expect("task list JSON");
    assert_exact_keys(&list, &LIST_KEYS, "task list after submission");
    let tasks = list["tasks"].as_array().expect("tasks array");
    assert_eq!(tasks.len(), 1, "submitted task must be listed: {list}");
    assert_eq!(tasks[0]["task_id"], "task-1");
    assert_eq!(tasks[0]["status"], "queued");

    // Subscribe to the event stream over TLS with the session cookie and the
    // allowlisted https origin, then revoke the session and watch it close.
    let mut stream_api = TlsApi::new(address, Arc::clone(&client_config));
    stream_api.cookie = api.cookie.clone();
    stream_api.csrf = api.csrf.clone();
    let mut stream = stream_api.open(Duration::from_millis(100));
    let stream_request = format!(
        "GET /api/v1/projects/project-a/tasks/task-1/events HTTP/1.1\r\nHost: localhost\r\nOrigin: https://localhost\r\nCookie: impkeeper_session={}\r\nX-CSRF-Token: {}\r\nConnection: close\r\n\r\n",
        stream_api.cookie, stream_api.csrf
    );
    stream
        .write_all(stream_request.as_bytes())
        .expect("write stream request");
    let _ = stream.flush();
    let received = Arc::new(Mutex::new(String::new()));
    let received_reader = Arc::clone(&received);
    let reader = thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(15);
        let mut buffer = [0u8; 4096];
        while Instant::now() < deadline {
            match stream.read(&mut buffer) {
                Ok(0) => break,
                Ok(n) => received_reader
                    .lock()
                    .expect("stream buffer")
                    .push_str(&String::from_utf8_lossy(&buffer[..n])),
                Err(err)
                    if matches!(
                        err.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) => {}
                Err(_) => break,
            }
        }
    });
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if received
            .lock()
            .expect("stream buffer")
            .contains("task_created")
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "stream never replayed the task_created event: {}",
            received.lock().expect("stream buffer")
        );
        thread::sleep(Duration::from_millis(20));
    }
    let revoke_body = format!(r#"{{"session_id":"{}"}}"#, api.session_id);
    let (status, body) = api.request("POST", "/api/v1/auth/revoke-session", &[], &revoke_body);
    assert_eq!(status, 200, "session revocation: {body}");
    let revoked_at = Instant::now();
    reader
        .join()
        .expect("stream reader exits when the stream closes");
    assert!(
        revoked_at.elapsed() < Duration::from_secs(5),
        "revocation must close the active stream promptly (the reader deadline is 15 s)"
    );
    let stream_text = received.lock().expect("stream buffer").clone();
    assert!(
        stream_text.starts_with("HTTP/1.1 200 OK"),
        "stream must open with 200 OK: {stream_text}"
    );
    assert!(
        stream_text.contains("task_created"),
        "stream must replay the task event: {stream_text}"
    );
    let frame_line = stream_text
        .lines()
        .find_map(|line| line.strip_prefix("data: "))
        .expect("SSE data frame");
    let frame: Value = serde_json::from_str(frame_line).expect("SSE frame JSON");
    assert_exact_keys(&frame, &FRAME_KEYS, "SSE frame");
    assert_eq!(frame["contract_version"], 18);
    assert_eq!(frame["event"]["type"], "task_created");
    assert_absent("tls stream", &stream_text);

    // The revoked session cookie is refused on the next request.
    let (status, body) = api.request("GET", "/api/v1/projects/project-a/tasks", &[], "");
    assert_eq!(status, 401, "revoked session must be refused: {body}");

    let (status, headers, body) = api.request_raw(
        "GET",
        "/api/v1/projects/project-a/tasks/task-1/events",
        &[],
        "",
    );
    assert_eq!(
        status, 401,
        "revoked session stream subscription must be refused: {body}"
    );
    assert!(
        headers.iter().all(|(name, _)| name != "set-cookie"),
        "refused TLS responses must not clear the session cookie: {headers:?}"
    );

    let audit = rusqlite::Connection::open(&audit_db).expect("open audit db");
    let closed: i64 = audit
        .query_row(
            "SELECT COUNT(*) FROM audit_log WHERE outcome = 'stream_closed' AND detail_json LIKE '%session_inactive%'",
            [],
            |row| row.get(0),
        )
        .expect("stream_closed audit row");
    assert_eq!(
        closed, 1,
        "revoking the session must close the active event stream"
    );

    fs::write(&stop_file, b"stop").expect("stop file");
    let summary = read_api_summary(&mut stdout_lines, &rx);
    assert_eq!(summary["stop_reason"], "stop_requested");
    let exit = child.wait();
    assert!(
        exit.success(),
        "serve must exit zero after stop_requested: {exit:?}"
    );
    for line in rx.try_iter() {
        stdout_lines.push(line);
    }
    let stderr_text = stderr_thread.join().expect("stderr thread");
    assert_absent("stdout", &stdout_lines.join("\n"));
    assert_absent("stderr", &stderr_text);
    let key_pem = fs::read_to_string(&tls.key_path).expect("read tls key");
    let key_line = key_pem
        .lines()
        .find(|line| !line.starts_with("-----") && line.len() >= 32)
        .expect("key body line");
    let key_fragment = &key_line[..24];
    let stdout_text = stdout_lines.join("\n");
    assert!(
        !stdout_text.contains(key_fragment),
        "stdout leaked the TLS private key"
    );
    assert!(
        !stderr_text.contains(key_fragment),
        "stderr leaked the TLS private key"
    );
    assert!(
        !file_contains(&db, key_fragment.as_bytes()),
        "service database leaked the TLS private key"
    );
    assert!(
        !file_contains(&audit_db, key_fragment.as_bytes()),
        "audit database leaked the TLS private key"
    );
    assert_no_secrets_in_file_set("service database", &db);
    assert_no_secrets_in_file_set("audit database", &audit_db);
}

#[test]
fn cli_serve_api_refuses_expired_tls_certificate_before_any_write() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db = dir.path().join("expired-tls.sqlite");
    let root = dir.path().join(PROJECT);
    fs::create_dir_all(&root).expect("root");
    copy_fixture_project("project-a", &root);
    let token_file = dir.path().join("enroll.token");
    fs::write(&token_file, ENROLL_TOKEN).expect("token file");
    let audit_db = dir.path().join("audit.db");
    let tls = write_tls_cert(&dir.path().join("expired-tls"), true);

    let mut args = serve_args(&db, &root, "http://127.0.0.1:9", false);
    args.extend(["--task".into(), TASK.into(), "--goal".into(), GOAL.into()]);
    args.extend(api_args(
        "127.0.0.1:0",
        "https://localhost",
        &audit_db,
        &token_file,
    ));
    args.extend([
        "--api-tls-cert".into(),
        tls.cert_path.display().to_string(),
        "--api-tls-key".into(),
        tls.key_path.display().to_string(),
    ]);
    let output = Command::new(env!("CARGO_BIN_EXE_impkeeper"))
        .args(&args)
        .output()
        .expect("run serve");
    assert!(
        !output.status.success(),
        "expired TLS certificate must refuse startup"
    );
    assert!(
        output.stdout.is_empty(),
        "startup refusal must print no ready or tick line: {}",
        String::from_utf8_lossy(&output.stdout)
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("product API startup failed"),
        "startup refusal message missing: {stderr}"
    );
    let conn = rusqlite::Connection::open(&db).expect("open db");
    let tasks: i64 = conn
        .query_row("SELECT COUNT(*) FROM tasks", [], |row| row.get(0))
        .expect("task count");
    let events: i64 = conn
        .query_row("SELECT COUNT(*) FROM events", [], |row| row.get(0))
        .expect("event count");
    assert_eq!(tasks, 0, "startup refusal must not create a task");
    assert_eq!(events, 0, "startup refusal must not record events");
}

#[test]
fn cli_serve_api_refuses_mismatched_tls_certificate_and_key_before_any_write() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db = dir.path().join("mismatched-tls.sqlite");
    let root = dir.path().join(PROJECT);
    fs::create_dir_all(&root).expect("root");
    copy_fixture_project("project-a", &root);
    let token_file = dir.path().join("enroll.token");
    fs::write(&token_file, ENROLL_TOKEN).expect("token file");
    let audit_db = dir.path().join("audit.db");
    let tls = write_tls_cert(&dir.path().join("pair-a"), false);
    let other = write_tls_cert(&dir.path().join("pair-b"), false);

    let mut args = serve_args(&db, &root, "http://127.0.0.1:9", false);
    args.extend(["--task".into(), TASK.into(), "--goal".into(), GOAL.into()]);
    args.extend(api_args(
        "127.0.0.1:0",
        "https://localhost",
        &audit_db,
        &token_file,
    ));
    args.extend([
        "--api-tls-cert".into(),
        tls.cert_path.display().to_string(),
        "--api-tls-key".into(),
        other.key_path.display().to_string(),
    ]);
    let output = Command::new(env!("CARGO_BIN_EXE_impkeeper"))
        .args(&args)
        .output()
        .expect("run serve");
    assert!(
        !output.status.success(),
        "a mismatched TLS certificate and key must refuse startup"
    );
    assert!(
        output.stdout.is_empty(),
        "startup refusal must print no ready or tick line: {}",
        String::from_utf8_lossy(&output.stdout)
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("product API startup failed"),
        "startup refusal message missing: {stderr}"
    );
    let conn = rusqlite::Connection::open(&db).expect("open db");
    let tasks: i64 = conn
        .query_row("SELECT COUNT(*) FROM tasks", [], |row| row.get(0))
        .expect("task count");
    let events: i64 = conn
        .query_row("SELECT COUNT(*) FROM events", [], |row| row.get(0))
        .expect("event count");
    assert_eq!(tasks, 0, "startup refusal must not create a task");
    assert_eq!(events, 0, "startup refusal must not record events");
}

#[test]
fn cli_serve_api_refuses_malformed_tls_certificate_before_any_write() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db = dir.path().join("malformed-tls.sqlite");
    let root = dir.path().join(PROJECT);
    fs::create_dir_all(&root).expect("root");
    copy_fixture_project("project-a", &root);
    let token_file = dir.path().join("enroll.token");
    fs::write(&token_file, ENROLL_TOKEN).expect("token file");
    let audit_db = dir.path().join("audit.db");
    let tls = write_tls_cert(&dir.path().join("pair"), false);
    let malformed = dir.path().join("malformed-cert.pem");
    fs::write(&malformed, b"this is not a pem certificate\n").expect("malformed cert");

    let mut args = serve_args(&db, &root, "http://127.0.0.1:9", false);
    args.extend(["--task".into(), TASK.into(), "--goal".into(), GOAL.into()]);
    args.extend(api_args(
        "127.0.0.1:0",
        "https://localhost",
        &audit_db,
        &token_file,
    ));
    args.extend([
        "--api-tls-cert".into(),
        malformed.display().to_string(),
        "--api-tls-key".into(),
        tls.key_path.display().to_string(),
    ]);
    let output = Command::new(env!("CARGO_BIN_EXE_impkeeper"))
        .args(&args)
        .output()
        .expect("run serve");
    assert!(
        !output.status.success(),
        "a malformed TLS certificate must refuse startup"
    );
    assert!(
        output.stdout.is_empty(),
        "startup refusal must print no ready or tick line: {}",
        String::from_utf8_lossy(&output.stdout)
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("product API startup failed"),
        "startup refusal message missing: {stderr}"
    );
    let conn = rusqlite::Connection::open(&db).expect("open db");
    let tasks: i64 = conn
        .query_row("SELECT COUNT(*) FROM tasks", [], |row| row.get(0))
        .expect("task count");
    let events: i64 = conn
        .query_row("SELECT COUNT(*) FROM events", [], |row| row.get(0))
        .expect("event count");
    assert_eq!(tasks, 0, "startup refusal must not create a task");
    assert_eq!(events, 0, "startup refusal must not record events");
}

#[test]
fn cli_serve_api_lan_tls_read_only_mode_serves_reads_and_refuses_write_routes() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db = dir.path().join("lan-tls-readonly.sqlite");
    let root = dir.path().join(PROJECT);
    fs::create_dir_all(&root).expect("root");
    copy_fixture_project("project-a", &root);
    let token_file = dir.path().join("enroll.token");
    fs::write(&token_file, ENROLL_TOKEN).expect("token file");
    let audit_db = dir.path().join("audit.db");
    let stop_file = dir.path().join("service.stop");
    let tls = write_tls_cert(&dir.path().join("tls"), false);
    let client_config = test_tls_client_config(&tls.cert_der);

    let mut args = serve_args(&db, &root, "http://127.0.0.1:9", false);
    args.extend([
        "--poll-millis".to_string(),
        "20".to_string(),
        "--stop-file".to_string(),
        stop_file.display().to_string(),
    ]);
    args.extend(api_args(
        "127.0.0.1:0",
        "https://localhost",
        &audit_db,
        &token_file,
    ));
    args.extend([
        "--api-tls-cert".into(),
        tls.cert_path.display().to_string(),
        "--api-tls-key".into(),
        tls.key_path.display().to_string(),
    ]);

    let mut child = Command::new(env!("CARGO_BIN_EXE_impkeeper"))
        .args(&args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn serve");
    let stdout = child.stdout.take().expect("stdout");
    let stderr = child.stderr.take().expect("stderr");
    let mut child = ChildGuard::new(child);
    let (tx, rx): (_, Receiver<String>) = mpsc::channel();
    thread::spawn(move || {
        for line in BufReader::new(stdout).lines() {
            let Ok(line) = line else { break };
            if tx.send(line).is_err() {
                break;
            }
        }
    });
    let stderr_thread = thread::spawn(move || {
        let mut text = String::new();
        let _ = BufReader::new(stderr).read_to_string(&mut text);
        text
    });

    let mut stdout_lines: Vec<String> = Vec::new();
    let ready_line = rx
        .recv_timeout(Duration::from_secs(30))
        .expect("read product API ready line");
    stdout_lines.push(ready_line.clone());
    assert!(
        ready_line
            .starts_with("{\"contract_version\":35,\"kind\":\"product_api_ready\",\"address\":\""),
        "ready line shape and key order: {ready_line}"
    );
    let ready: Value = serde_json::from_str(&ready_line).expect("ready JSON");
    assert_exact_keys(&ready, &READY_KEYS, "ready line");
    assert_eq!(ready["contract_version"], 35);
    let address: SocketAddr = ready["address"]
        .as_str()
        .expect("bound address")
        .parse()
        .expect("socket address");

    let mut api = TlsApi::new(address, Arc::clone(&client_config));
    assert_eq!(api.enroll(ENROLL_TOKEN), 200, "enrollment over TLS");
    assert_eq!(api.enroll_set_cookie.len(), 1);
    assert!(
        api.enroll_set_cookie[0]
            .contains("; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=34560000"),
        "read-only enrollment cookie must be secure: {:?}",
        api.enroll_set_cookie
    );

    let (status, headers, body) =
        api.request_raw("GET", "/api/v1/projects/project-a/tasks", &[], "");
    assert_eq!(status, 200, "read-only task list over TLS: {body}");
    assert!(
        headers.iter().all(|(name, _)| name != "set-cookie"),
        "authenticated TLS responses must not clear the session cookie: {headers:?}"
    );
    let list: Value = serde_json::from_str(&body).expect("task list JSON");
    assert_exact_keys(&list, &LIST_KEYS, "read-only task list");
    assert_eq!(list["contract_version"], 18);
    assert_eq!(list["project_id"], PROJECT);

    let (status, body) = api.request(
        "POST",
        "/api/v1/projects/project-a/tasks",
        &[],
        r#"{"task_id":"task-1","goal":"TLS submission fixture goal"}"#,
    );
    assert_eq!(
        status, 403,
        "read-only TLS task submission must be refused: {body}"
    );
    assert!(body.contains("route_not_allowed"));

    // Unpairing only removes access, so a read-only service serves it too.
    let revoke_body = format!(r#"{{"session_id":"{}"}}"#, api.session_id);
    let (status, body) = api.request("POST", "/api/v1/auth/revoke-session", &[], &revoke_body);
    assert_eq!(status, 200, "read-only TLS session revocation: {body}");
    let (status, _) = api.request("GET", "/api/v1/projects/project-a/tasks", &[], "");
    assert_eq!(status, 401, "a revoked device is refused");

    fs::write(&stop_file, b"stop").expect("stop file");
    let summary = read_api_summary(&mut stdout_lines, &rx);
    assert_eq!(summary["stop_reason"], "stop_requested");
    let exit = child.wait();
    assert!(
        exit.success(),
        "serve must exit zero after stop_requested: {exit:?}"
    );
    for line in rx.try_iter() {
        stdout_lines.push(line);
    }
    let stderr_text = stderr_thread.join().expect("stderr thread");
    assert_absent("stdout", &stdout_lines.join("\n"));
    assert_absent("stderr", &stderr_text);
    assert_no_secrets_in_file_set("service database", &db);
    assert_no_secrets_in_file_set("audit database", &audit_db);
}

#[test]
fn cli_serve_api_write_approval_persistence_survives_restart() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db = dir.path().join("restart-approval.sqlite");
    let root = dir.path().join(PROJECT);
    fs::create_dir_all(&root).expect("root");
    copy_fixture_project("project-a", &root);
    let token_file = dir.path().join("enroll.token");
    fs::write(&token_file, ENROLL_TOKEN).expect("token file");
    let audit_db = dir.path().join("audit.db");
    let stop_file = dir.path().join("service.stop");

    // Five provider turns: task-restart waits (1), resumes with a fresh turn and
    // continuation (2, 3); task-deny waits (4), resumes denied (5).
    let server = FixtureServer::start(vec![
        FixtureResponse::sse(TOOL_TURN.to_vec()),
        FixtureResponse::sse(TOOL_TURN.to_vec()),
        FixtureResponse::sse(CITATION_TURN.to_vec()),
        FixtureResponse::sse(TOOL_TURN.to_vec()),
        FixtureResponse::sse(TOOL_TURN.to_vec()),
    ]);
    let base_url = server.base_url();
    let approval_keys: [&str; 16] = [
        "approval_id",
        "project_id",
        "task_id",
        "tool",
        "operation",
        "target",
        "parameters",
        "credential_scope",
        "risk",
        "scope_hash",
        "status",
        "created_at",
        "expires_at",
        "one_time",
        "decided_at",
        "decided_by",
    ];

    let stop_and_collect = |mut srv: ApiServe, label: &str| -> Vec<String> {
        fs::write(&stop_file, b"stop").expect("stop file");
        let summary = read_api_summary(&mut srv.stdout_lines, &srv.rx);
        assert_eq!(summary["stop_reason"], "stop_requested", "{label}");
        let exit = srv.child.wait();
        assert!(
            exit.success(),
            "{label} must exit zero after stop_requested"
        );
        for line in srv.rx.try_iter() {
            srv.stdout_lines.push(line);
        }
        let stderr_text = srv
            .stderr
            .take()
            .expect("stderr handle")
            .join()
            .expect("stderr thread");
        assert_absent(&format!("{label} stdout"), &srv.stdout_lines.join("\n"));
        assert_absent(&format!("{label} stderr"), &stderr_text);
        let lines = std::mem::take(&mut srv.stdout_lines);
        drop(srv);
        fs::remove_file(&stop_file).expect("remove stop file for restart");
        lines
    };

    // Process 1: submit a goal-bearing task; the runner stores one pending
    // approval in the durable store and waits.
    let mut srv = spawn_api_serve(
        &db,
        &root,
        20,
        &stop_file,
        &audit_db,
        &token_file,
        &base_url,
        false,
        true,
    );
    let address = srv.address;
    let (cookie, csrf) = enroll(address, ENROLL_TOKEN);
    let submit_body = json!({"task_id": "task-restart", "goal": GOAL}).to_string();
    let (status, body) = post_with_session(
        address,
        "/api/v1/projects/project-a/tasks",
        &cookie,
        &csrf,
        &submit_body,
    );
    assert_eq!(status, 201, "submit task-restart: {body}");
    let ran = loop {
        let line = srv
            .rx
            .recv_timeout(Duration::from_secs(30))
            .expect("tick line");
        srv.stdout_lines.push(line.clone());
        let value: Value = serde_json::from_str(&line).expect("tick JSON");
        assert_exact_keys(&value, &TICK_KEYS, "tick line");
        assert_eq!(value["contract_version"], 35);
        if value["kind"] == "ran" && value["runner"]["outcome"] == "waiting" {
            break value;
        }
    };
    assert_eq!(ran["task_id"], "task-restart");
    assert_eq!(ran["runner"]["wait_reason"], "approval");
    assert_eq!(ran["runner"]["tool_dispatched"], false);
    let (status, inbox) = get_json(address, "/api/v1/projects/project-a/approvals", &cookie);
    assert_eq!(status, 200, "pending inbox: {inbox}");
    assert_exact_keys(
        &inbox,
        &["contract_version", "project_id", "approvals", "truncated"],
        "approval inbox",
    );
    let pending = inbox["approvals"].as_array().expect("pending list");
    assert_eq!(pending.len(), 1);
    assert_exact_keys(&pending[0], &approval_keys, "pending summary");
    assert_eq!(pending[0]["task_id"], "task-restart");
    assert_eq!(pending[0]["status"], "pending");
    let approval_id = pending[0]["approval_id"]
        .as_str()
        .expect("approval id")
        .to_string();
    let scope_hash = pending[0]["scope_hash"]
        .as_str()
        .expect("scope hash")
        .to_string();
    assert_eq!(scope_hash.len(), 64);
    let raw = rusqlite::Connection::open(&db).expect("raw db");
    let (stored_status, stored_hash): (String, String) = raw
        .query_row(
            "SELECT status, scope_hash FROM approvals WHERE id = ?1",
            [&approval_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .expect("durable approval row");
    assert_eq!(stored_status, "pending");
    assert_eq!(stored_hash, scope_hash);
    drop(raw);
    drop(stop_and_collect(srv, "first process"));

    // Process 2: the same SQLite file lists the pending approval after a real
    // restart, refuses a mismatched hash, approves the exact hash once, and
    // resumes the waiting task to completion.
    let mut srv = spawn_api_serve(
        &db,
        &root,
        20,
        &stop_file,
        &audit_db,
        &token_file,
        &base_url,
        false,
        true,
    );
    let address = srv.address;
    // The pairing made before the restart is still valid; no new token.
    let (status, inbox) = get_json(address, "/api/v1/projects/project-a/approvals", &cookie);
    assert_eq!(status, 200, "inbox after restart: {inbox}");
    let pending = inbox["approvals"].as_array().expect("pending list");
    assert_eq!(pending.len(), 1, "the pending approval survived restart");
    assert_exact_keys(&pending[0], &approval_keys, "restarted summary");
    assert_eq!(pending[0]["approval_id"], approval_id.as_str());
    assert_eq!(pending[0]["scope_hash"], scope_hash.as_str());
    assert_eq!(pending[0]["task_id"], "task-restart");
    assert_eq!(pending[0]["status"], "pending");

    let wrong_hash = format!(
        r#"{{"decision":"approve","expected_scope_hash":"{}"}}"#,
        "0".repeat(64)
    );
    let (status, body) = post_with_session(
        address,
        &format!("/api/v1/projects/project-a/approvals/{approval_id}/decision"),
        &cookie,
        &csrf,
        &wrong_hash,
    );
    assert_eq!(status, 409, "wrong hash after restart: {body}");
    assert_eq!(body["error"], "scope_mismatch");
    let (status, inbox) = get_json(address, "/api/v1/projects/project-a/approvals", &cookie);
    assert_eq!(status, 200);
    assert_eq!(inbox["approvals"][0]["status"], "pending");

    let approve_body = format!(r#"{{"decision":"approve","expected_scope_hash":"{scope_hash}"}}"#);
    let decision_path = format!("/api/v1/projects/project-a/approvals/{approval_id}/decision");
    let (status, decided) =
        post_with_session(address, &decision_path, &cookie, &csrf, &approve_body);
    assert_eq!(status, 200, "approve after restart: {decided}");
    assert_eq!(decided["approval"]["status"], "approved");
    // The exact decision applies only once.
    let (status, second) =
        post_with_session(address, &decision_path, &cookie, &csrf, &approve_body);
    assert_eq!(status, 409, "second decision after restart: {second}");
    assert_eq!(second["error"], "invalid_transition");
    let (status, inbox) = get_json(address, "/api/v1/projects/project-a/approvals", &cookie);
    assert_eq!(status, 200);
    assert_eq!(inbox["approvals"], json!([]));

    // No resume is sent: the restarted service honours the recorded grant.
    let ran = loop {
        let line = srv
            .rx
            .recv_timeout(Duration::from_secs(30))
            .expect("tick line");
        srv.stdout_lines.push(line.clone());
        let value: Value = serde_json::from_str(&line).expect("tick JSON");
        assert_exact_keys(&value, &TICK_KEYS, "tick line");
        assert_eq!(value["contract_version"], 35);
        if value["kind"] == "ran"
            && value["task_id"] == "task-restart"
            && value["runner"]["outcome"] == "completed"
        {
            break value;
        }
    };
    assert_eq!(ran["runner"]["answer"], ANSWER);
    assert_eq!(ran["runner"]["tool_dispatched"], true);
    assert_eq!(ran["runner"]["journal_state"], "confirmed");
    assert_eq!(ran["runner"]["provider_turns"], 2);
    assert_eq!(server.request_count(), 3);
    let raw = rusqlite::Connection::open(&db).expect("raw db");
    let (stored_status, consumed_at): (String, Option<i64>) = raw
        .query_row(
            "SELECT status, consumed_at FROM approvals WHERE id = ?1",
            [&approval_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .expect("consumed approval row");
    assert_eq!(stored_status, "consumed");
    assert!(consumed_at.is_some());
    drop(raw);

    // Denied flow across another restart: task-deny waits, the process stops,
    // the same pending record is denied after restart and resume fails closed.
    let submit_body = json!({"task_id": "task-deny", "goal": GOAL}).to_string();
    let (status, body) = post_with_session(
        address,
        "/api/v1/projects/project-a/tasks",
        &cookie,
        &csrf,
        &submit_body,
    );
    assert_eq!(status, 201, "submit task-deny: {body}");
    let ran = loop {
        let line = srv
            .rx
            .recv_timeout(Duration::from_secs(30))
            .expect("tick line");
        srv.stdout_lines.push(line.clone());
        let value: Value = serde_json::from_str(&line).expect("tick JSON");
        assert_exact_keys(&value, &TICK_KEYS, "tick line");
        assert_eq!(value["contract_version"], 35);
        if value["kind"] == "ran"
            && value["task_id"] == "task-deny"
            && value["runner"]["outcome"] == "waiting"
        {
            break value;
        }
    };
    assert_eq!(ran["runner"]["wait_reason"], "approval");
    let (status, inbox) = get_json(address, "/api/v1/projects/project-a/approvals", &cookie);
    assert_eq!(status, 200);
    let pending = inbox["approvals"].as_array().expect("pending list");
    assert_eq!(pending.len(), 1);
    let deny_id = pending[0]["approval_id"]
        .as_str()
        .expect("deny id")
        .to_string();
    let deny_hash = pending[0]["scope_hash"]
        .as_str()
        .expect("deny hash")
        .to_string();
    assert_ne!(deny_id, approval_id);
    drop(stop_and_collect(srv, "second process"));

    let mut srv = spawn_api_serve(
        &db,
        &root,
        20,
        &stop_file,
        &audit_db,
        &token_file,
        &base_url,
        false,
        true,
    );
    let address = srv.address;
    // The pairing made before the restart is still valid; no new token.
    let (status, inbox) = get_json(address, "/api/v1/projects/project-a/approvals", &cookie);
    assert_eq!(status, 200, "deny inbox after restart: {inbox}");
    let pending = inbox["approvals"].as_array().expect("pending list");
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0]["approval_id"], deny_id.as_str());
    assert_eq!(pending[0]["scope_hash"], deny_hash.as_str());
    let deny_body = format!(r#"{{"decision":"deny","expected_scope_hash":"{deny_hash}"}}"#);
    let (status, decided) = post_with_session(
        address,
        &format!("/api/v1/projects/project-a/approvals/{deny_id}/decision"),
        &cookie,
        &csrf,
        &deny_body,
    );
    assert_eq!(status, 200, "deny after restart: {decided}");
    assert_eq!(decided["approval"]["status"], "denied");
    let (status, detail) = get_json(
        address,
        "/api/v1/projects/project-a/tasks/task-deny",
        &cookie,
    );
    assert_eq!(status, 200);
    assert_eq!(detail["task"]["status"], "waiting");
    let resume_body = json!({
        "action": "resume",
        "expected_version": detail["task"]["version"],
    })
    .to_string();
    let (status, body) = post_with_session(
        address,
        "/api/v1/projects/project-a/tasks/task-deny/control",
        &cookie,
        &csrf,
        &resume_body,
    );
    assert_eq!(status, 200, "resume denied task: {body}");
    let ran = loop {
        let line = srv
            .rx
            .recv_timeout(Duration::from_secs(30))
            .expect("tick line");
        srv.stdout_lines.push(line.clone());
        let value: Value = serde_json::from_str(&line).expect("tick JSON");
        assert_exact_keys(&value, &TICK_KEYS, "tick line");
        assert_eq!(value["contract_version"], 35);
        if value["kind"] == "ran"
            && value["task_id"] == "task-deny"
            && value["runner"]["outcome"] == "failed"
        {
            break value;
        }
    };
    assert_eq!(ran["runner"]["reason"], "approval_invalid");
    assert_eq!(ran["runner"]["tool_dispatched"], false);
    assert_eq!(server.request_count(), 5);
    let (status, inbox) = get_json(address, "/api/v1/projects/project-a/approvals", &cookie);
    assert_eq!(status, 200);
    assert_eq!(inbox["approvals"], json!([]));
    let raw = rusqlite::Connection::open(&db).expect("raw db");
    let total: i64 = raw
        .query_row("SELECT COUNT(*) FROM approvals", [], |row| row.get(0))
        .expect("approval count");
    assert_eq!(total, 2, "no duplicate pending request was created");
    let denied_status: String = raw
        .query_row(
            "SELECT status FROM approvals WHERE id = ?1",
            [&deny_id],
            |row| row.get(0),
        )
        .expect("denied row");
    assert_eq!(denied_status, "denied");
    drop(raw);
    drop(stop_and_collect(srv, "third process"));

    assert_no_secrets_in_file_set("service database", &db);
    assert_no_secrets_in_file_set("audit database", &audit_db);
    let audit = rusqlite::Connection::open(&audit_db).expect("open audit db");
    let decision_rows: Vec<String> = audit
        .prepare(
            "SELECT detail_json FROM audit_log
             WHERE action = 'remote_session' AND outcome = 'allowed'
               AND (detail_json LIKE '%approval_approve%' OR detail_json LIKE '%approval_deny%')",
        )
        .expect("audit query")
        .query_map([], |row| row.get(0))
        .expect("decision rows")
        .map(Result::unwrap)
        .collect();
    assert_eq!(decision_rows.len(), 2);
    for detail_json in &decision_rows {
        let detail: Value = serde_json::from_str(detail_json).expect("audit detail");
        assert_exact_keys(&detail, &["action", "approval_id"], "decision audit detail");
        assert!(!detail_json.contains(&scope_hash));
        assert!(!detail_json.contains(&deny_hash));
        assert!(!detail_json.contains("test-report.json"));
    }
    let service = rusqlite::Connection::open(&db).expect("open service db");
    let schema_version: i64 = service
        .query_row("SELECT MAX(version) FROM schema_migrations", [], |row| {
            row.get(0)
        })
        .expect("schema version");
    assert_eq!(schema_version, i64::from(impkeeper_core::DB_SCHEMA_VERSION));
}

#[test]
fn cli_serve_api_write_approval_store_startup_refusals_exit_before_ready_or_ticks() {
    for (case_index, (label, drift_sql)) in [
        ("missing approvals table", "DROP TABLE approvals;"),
        (
            "permissive drifted approvals table",
            "DROP TABLE approvals;
             CREATE TABLE approvals (
                seq INTEGER, id TEXT, project_id TEXT, task_id TEXT, tool TEXT,
                operation TEXT, target TEXT, parameters_json TEXT,
                credential_scope_json TEXT, risk TEXT, scope_hash TEXT, status TEXT,
                one_time TEXT, created_at TEXT, expires_at TEXT, decided_at TEXT,
                decided_by TEXT, high_assurance TEXT, invalidated_at TEXT,
                invalidated_reason TEXT, consumed_at TEXT, expired_at TEXT
             );",
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let dir = tempfile::tempdir().expect("tempdir");
        let db = dir.path().join("startup-refusal.sqlite");
        let root = dir.path().join(PROJECT);
        fs::create_dir_all(&root).expect("root");
        copy_fixture_project("project-a", &root);
        {
            let clock = SystemClock;
            let mut random = DeterministicRandom::new(7);
            drop(Database::open_migrated(&db, &clock, &mut random).expect("migrate service db"));
        }
        {
            let conn = rusqlite::Connection::open(&db).expect("raw db");
            conn.execute_batch(drift_sql).expect("drift schema");
        }
        let mut args = valid_api_command(&dir, &db, &root, "127.0.0.1:0");
        args.push("--api-write".into());
        args.extend([
            "--max-ticks".into(),
            "1".into(),
            "--poll-millis".into(),
            "0".into(),
        ]);
        let output = Command::new(env!("CARGO_BIN_EXE_impkeeper"))
            .args(&args)
            .output()
            .expect("run serve");
        assert!(
            !output.status.success(),
            "case {case_index} ({label}) must exit non-zero"
        );
        assert!(
            output.stdout.is_empty(),
            "case {case_index} ({label}) must print no ready, tick or summary line: {}",
            String::from_utf8_lossy(&output.stdout)
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("product API approval store failed: approval_store_schema"),
            "case {case_index} ({label}) missing approval store failure label: {stderr}"
        );
    }
}

#[test]
fn cli_serve_api_write_pending_approval_survives_forced_kill() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db = dir.path().join("kill-approval.sqlite");
    let root = dir.path().join(PROJECT);
    fs::create_dir_all(&root).expect("root");
    copy_fixture_project("project-a", &root);
    let token_file = dir.path().join("enroll.token");
    fs::write(&token_file, ENROLL_TOKEN).expect("token file");
    let audit_db = dir.path().join("audit.db");
    let stop_file = dir.path().join("service.stop");
    let server = FixtureServer::start(vec![
        FixtureResponse::sse(TOOL_TURN.to_vec()),
        FixtureResponse::sse(TOOL_TURN.to_vec()),
        FixtureResponse::sse(CITATION_TURN.to_vec()),
    ]);
    let base_url = server.base_url();
    let approval_keys: [&str; 16] = [
        "approval_id",
        "project_id",
        "task_id",
        "tool",
        "operation",
        "target",
        "parameters",
        "credential_scope",
        "risk",
        "scope_hash",
        "status",
        "created_at",
        "expires_at",
        "one_time",
        "decided_at",
        "decided_by",
    ];

    // Process 1: submit a goal-bearing task; the runner stores one pending
    // approval in the durable store and waits.
    let mut srv = spawn_api_serve(
        &db,
        &root,
        20,
        &stop_file,
        &audit_db,
        &token_file,
        &base_url,
        false,
        true,
    );
    let address = srv.address;
    let (cookie, csrf) = enroll(address, ENROLL_TOKEN);
    let submit_body = json!({"task_id": "task-kill", "goal": GOAL}).to_string();
    let (status, body) = post_with_session(
        address,
        "/api/v1/projects/project-a/tasks",
        &cookie,
        &csrf,
        &submit_body,
    );
    assert_eq!(status, 201, "submit task-kill: {body}");
    let ran = loop {
        let line = srv
            .rx
            .recv_timeout(Duration::from_secs(30))
            .expect("tick line");
        srv.stdout_lines.push(line.clone());
        let value: Value = serde_json::from_str(&line).expect("tick JSON");
        assert_exact_keys(&value, &TICK_KEYS, "tick line");
        assert_eq!(value["contract_version"], 35);
        if value["kind"] == "ran" && value["runner"]["outcome"] == "waiting" {
            break value;
        }
    };
    assert_eq!(ran["task_id"], "task-kill");
    assert_eq!(ran["runner"]["wait_reason"], "approval");
    let (status, inbox) = get_json(address, "/api/v1/projects/project-a/approvals", &cookie);
    assert_eq!(status, 200, "pending inbox before kill: {inbox}");
    let pending = inbox["approvals"].as_array().expect("pending list");
    assert_eq!(pending.len(), 1);
    assert_exact_keys(&pending[0], &approval_keys, "pending summary");
    assert_eq!(pending[0]["task_id"], "task-kill");
    assert_eq!(pending[0]["status"], "pending");
    let approval_id = pending[0]["approval_id"]
        .as_str()
        .expect("approval id")
        .to_string();
    let scope_hash = pending[0]["scope_hash"]
        .as_str()
        .expect("scope hash")
        .to_string();
    assert_eq!(scope_hash.len(), 64);

    // Force-kill (SIGKILL) the service while the pending approval is durable.
    let exit = srv.child.kill();
    assert!(
        !exit.success(),
        "force-killed service must not report success"
    );
    for line in srv.rx.try_iter() {
        srv.stdout_lines.push(line);
    }
    let stderr_text = srv
        .stderr
        .take()
        .expect("stderr handle")
        .join()
        .expect("stderr thread");
    assert_absent("killed process stdout", &srv.stdout_lines.join("\n"));
    assert_absent("killed process stderr", &stderr_text);

    // Process 2 over the same SQLite database lists the pending approval
    // after the forced kill and stops cleanly.
    let mut srv = spawn_api_serve(
        &db,
        &root,
        20,
        &stop_file,
        &audit_db,
        &token_file,
        &base_url,
        false,
        true,
    );
    let address = srv.address;
    // The pairing made before the restart is still valid; no new token.
    let (status, inbox) = get_json(address, "/api/v1/projects/project-a/approvals", &cookie);
    assert_eq!(status, 200, "inbox after kill/restart: {inbox}");
    let pending = inbox["approvals"].as_array().expect("pending list");
    assert_eq!(pending.len(), 1, "pending approval survived the kill");
    assert_exact_keys(&pending[0], &approval_keys, "restarted summary");
    assert_eq!(pending[0]["approval_id"], approval_id.as_str());
    assert_eq!(pending[0]["scope_hash"], scope_hash.as_str());
    assert_eq!(pending[0]["task_id"], "task-kill");
    assert_eq!(pending[0]["status"], "pending");
    fs::write(&stop_file, b"stop").expect("stop file");
    let summary = read_api_summary(&mut srv.stdout_lines, &srv.rx);
    assert_eq!(summary["stop_reason"], "stop_requested");
    let exit = srv.child.wait();
    assert!(
        exit.success(),
        "restarted service exits zero after stop_requested"
    );
    for line in srv.rx.try_iter() {
        srv.stdout_lines.push(line);
    }
    let stderr_text = srv
        .stderr
        .take()
        .expect("stderr handle")
        .join()
        .expect("stderr thread");
    assert_absent("restarted stdout", &srv.stdout_lines.join("\n"));
    assert_absent("restarted stderr", &stderr_text);
    drop(srv);
    assert_no_secrets_in_file_set("service database", &db);
    assert_no_secrets_in_file_set("audit database", &audit_db);
}

#[test]
fn cli_serve_api_write_pin_change_approval_survives_restart() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db = dir.path().join("pin-restart.sqlite");
    let root = dir.path().join(PROJECT);
    fs::create_dir_all(&root).expect("root");
    copy_fixture_project("project-a", &root);
    let token_file = dir.path().join("enroll.token");
    fs::write(&token_file, ENROLL_TOKEN).expect("token file");
    let audit_db = dir.path().join("audit.db");
    let stop_file = dir.path().join("service.stop");
    let approval_keys: [&str; 16] = [
        "approval_id",
        "project_id",
        "task_id",
        "tool",
        "operation",
        "target",
        "parameters",
        "credential_scope",
        "risk",
        "scope_hash",
        "status",
        "created_at",
        "expires_at",
        "one_time",
        "decided_at",
        "decided_by",
    ];
    let request_body = json!({
        "action": "set",
        "scope": "task",
        "scope_ref": "task-pin-restart",
        "pinned_provider": "provider-a",
        "pinned_model": "model-x",
    });
    let pinned_write = json!({
        "action": "set",
        "scope": "task",
        "scope_ref": "task-pin-restart",
        "route_mode": "pinned",
        "policy": "custom",
        "local_only": false,
        "pinned_provider": "provider-a",
        "pinned_model": "model-x",
    });
    let stop_and_collect = |mut srv: ApiServe, label: &str| {
        fs::write(&stop_file, b"stop").expect("stop file");
        let summary = read_api_summary(&mut srv.stdout_lines, &srv.rx);
        assert_eq!(summary["stop_reason"], "stop_requested", "{label}");
        let exit = srv.child.wait();
        assert!(
            exit.success(),
            "{label} must exit zero after stop_requested"
        );
        for line in srv.rx.try_iter() {
            srv.stdout_lines.push(line);
        }
        let stderr_text = srv
            .stderr
            .take()
            .expect("stderr handle")
            .join()
            .expect("stderr thread");
        assert_absent(&format!("{label} stdout"), &srv.stdout_lines.join("\n"));
        assert_absent(&format!("{label} stderr"), &stderr_text);
        drop(srv);
        fs::remove_file(&stop_file).expect("remove stop file for restart");
    };

    // Process 1: request a pending one-time pin-change approval.
    let srv = spawn_api_serve(
        &db,
        &root,
        20,
        &stop_file,
        &audit_db,
        &token_file,
        "http://127.0.0.1:9",
        false,
        true,
    );
    let address = srv.address;
    let (cookie, csrf) = enroll(address, ENROLL_TOKEN);
    let (status, body) = post_with_session(
        address,
        "/api/v1/projects/project-a/route-scope/pin-approval",
        &cookie,
        &csrf,
        &request_body.to_string(),
    );
    assert_eq!(status, 200, "pin approval request: {body}");
    let approval = &body["approval"];
    assert_eq!(approval["status"], "pending");
    assert_eq!(approval["one_time"], true);
    let approval_id = approval["approval_id"].as_str().unwrap().to_string();
    let scope_hash = approval["scope_hash"].as_str().unwrap().to_string();
    assert_eq!(scope_hash.len(), 64);
    let (status, inbox) = get_json(address, "/api/v1/projects/project-a/approvals", &cookie);
    assert_eq!(status, 200, "pending inbox before restart: {inbox}");
    assert_eq!(inbox["approvals"].as_array().expect("pending").len(), 1);
    stop_and_collect(srv, "pin process 1");

    // Process 2: the pending pin approval survives the restart, is still
    // enforced by the shared pin-change bridge, and consumes once.
    let srv = spawn_api_serve(
        &db,
        &root,
        20,
        &stop_file,
        &audit_db,
        &token_file,
        "http://127.0.0.1:9",
        false,
        true,
    );
    let address = srv.address;
    // The pairing made before the restart is still valid; no new token.
    let (status, inbox) = get_json(address, "/api/v1/projects/project-a/approvals", &cookie);
    assert_eq!(status, 200, "inbox after restart: {inbox}");
    let pending = inbox["approvals"].as_array().expect("pending list");
    assert_eq!(
        pending.len(),
        1,
        "the pending pin approval survived restart"
    );
    assert_exact_keys(&pending[0], &approval_keys, "restarted pin summary");
    assert_eq!(pending[0]["approval_id"], approval_id.as_str());
    assert_eq!(pending[0]["scope_hash"], scope_hash.as_str());
    assert_eq!(pending[0]["tool"], "route_scope");
    assert_eq!(pending[0]["operation"], "pin_change");
    assert_eq!(pending[0]["status"], "pending");

    let mut approved_write = pinned_write.clone();
    approved_write["approval_id"] = json!(approval_id);
    let (status, body) = post_with_session(
        address,
        "/api/v1/projects/project-a/route-scope",
        &cookie,
        &csrf,
        &approved_write.to_string(),
    );
    assert_eq!(status, 409, "pending pin write after restart: {body}");
    assert_eq!(body, json!({"error": "pin_approval_pending"}));
    let (status, listed) = get_json(address, "/api/v1/projects/project-a/route-scope", &cookie);
    assert_eq!(status, 200, "route-scope listing before approval: {listed}");
    assert_eq!(listed["settings"], json!([]));

    let decision_body = json!({"decision": "approve", "expected_scope_hash": scope_hash});
    let (status, body) = post_with_session(
        address,
        &format!("/api/v1/projects/project-a/approvals/{approval_id}/decision"),
        &cookie,
        &csrf,
        &decision_body.to_string(),
    );
    assert_eq!(status, 200, "approve pin approval after restart: {body}");
    assert_eq!(body["approval"]["status"], "approved");
    let (status, body) = post_with_session(
        address,
        "/api/v1/projects/project-a/route-scope",
        &cookie,
        &csrf,
        &approved_write.to_string(),
    );
    assert_eq!(status, 200, "pin write with approval after restart: {body}");
    assert_eq!(body["setting"]["pinned_model"], "model-x");
    let raw = rusqlite::Connection::open(&db).expect("raw db");
    let (stored_status, consumed_at): (String, Option<i64>) = raw
        .query_row(
            "SELECT status, consumed_at FROM approvals WHERE id = ?1",
            [&approval_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .expect("consumed pin approval row");
    assert_eq!(stored_status, "consumed");
    assert!(consumed_at.is_some());
    drop(raw);
    stop_and_collect(srv, "pin process 2");
    assert_no_secrets_in_file_set("service database", &db);
    assert_no_secrets_in_file_set("audit database", &audit_db);
}

#[test]
fn cli_serve_api_unix_socket_mode_enrolls_reads_and_refuses_anonymous() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db = dir.path().join("unix-socket.sqlite");
    let root = dir.path().join(PROJECT);
    fs::create_dir_all(&root).expect("root");
    copy_fixture_project("project-a", &root);
    let token_file = dir.path().join("enroll.token");
    fs::write(&token_file, ENROLL_TOKEN).expect("token file");
    let audit_db = dir.path().join("audit.db");
    let stop_file = dir.path().join("service.stop");
    let socket_path = dir.path().join("api.sock");
    let socket_text = socket_path.display().to_string();
    assert!(
        socket_text.len() < 100,
        "unix socket path must fit the platform sun_path limit: {socket_text}"
    );

    let mut args = serve_args(&db, &root, "http://127.0.0.1:9", false);
    args.extend([
        "--poll-millis".to_string(),
        "10000".to_string(),
        "--stop-file".to_string(),
        stop_file.display().to_string(),
    ]);
    args.extend([
        "--api-allowed-origin".into(),
        ORIGIN.into(),
        "--api-audit-db".into(),
        audit_db.display().to_string(),
        "--api-enrollment-token-file".into(),
        token_file.display().to_string(),
        "--api-unix-socket".into(),
        socket_text.clone(),
    ]);

    let mut child = Command::new(env!("CARGO_BIN_EXE_impkeeper"))
        .args(&args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn serve");
    let stdout = child.stdout.take().expect("stdout");
    let stderr = child.stderr.take().expect("stderr");
    let mut child = ChildGuard::new(child);
    let (tx, rx): (_, Receiver<String>) = mpsc::channel();
    thread::spawn(move || {
        for line in BufReader::new(stdout).lines() {
            let Ok(line) = line else { break };
            if tx.send(line).is_err() {
                break;
            }
        }
    });
    let stderr_thread = thread::spawn(move || {
        let mut text = String::new();
        let _ = BufReader::new(stderr).read_to_string(&mut text);
        text
    });

    let mut stdout_lines: Vec<String> = Vec::new();
    let ready_line = rx
        .recv_timeout(Duration::from_secs(30))
        .expect("read product API ready line");
    stdout_lines.push(ready_line.clone());
    assert!(
        ready_line
            .starts_with("{\"contract_version\":35,\"kind\":\"product_api_ready\",\"address\":\""),
        "ready line shape and key order: {ready_line}"
    );
    let ready: Value = serde_json::from_str(&ready_line).expect("ready JSON");
    assert_exact_keys(&ready, &READY_KEYS, "ready line");
    assert_eq!(ready["contract_version"], 35);
    assert_eq!(ready["kind"], "product_api_ready");
    assert_eq!(
        ready["address"], socket_text,
        "ready line must report the Unix socket path as address"
    );
    let first_tick = rx
        .recv_timeout(Duration::from_secs(30))
        .expect("read first tick line");
    let tick_value: Value = serde_json::from_str(&first_tick).expect("tick JSON");
    assert_exact_keys(&tick_value, &TICK_KEYS, "first tick line");
    assert_eq!(tick_value["contract_version"], 35);
    assert_eq!(tick_value["tick"], 1);
    assert_eq!(tick_value["kind"], "idle");
    stdout_lines.push(first_tick);

    let mode = {
        use std::os::unix::fs::PermissionsExt;
        fs::metadata(&socket_path)
            .expect("socket metadata")
            .permissions()
            .mode()
            & 0o777
    };
    assert_eq!(mode, 0o600, "the unix socket must be owner-only (0600)");

    let (status, _, body) = raw_unix_http(
        &socket_path,
        "GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(status, 200, "health over the unix socket: {body}");

    let (status, _, body) = raw_unix_http(
        &socket_path,
        "GET /api/v1/projects/project-a/tasks HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(
        status, 401,
        "anonymous unix socket request must be denied: {body}"
    );

    let enroll_request = format!(
        "POST /api/v1/auth/enroll HTTP/1.1\r\nHost: localhost\r\nX-Enrollment-Token: {ENROLL_TOKEN}\r\nX-Device-Name: unix-device\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    );
    let (status, head, body) = raw_unix_http(&socket_path, &enroll_request);
    assert_eq!(status, 200, "unix socket enrollment: {body}");
    assert!(head.contains("Cache-Control: no-store"));
    let enrolled: Value = serde_json::from_str(&body).expect("enroll JSON");
    let cookie = enrolled["cookie_value"]
        .as_str()
        .expect("cookie")
        .to_string();

    assert!(
        head.contains(&format!(
            "Set-Cookie: impkeeper_session={cookie}; HttpOnly; SameSite=Strict; Path=/; Max-Age=34560000"
        )),
        "socket enrollment must set the plain session cookie: {head}"
    );

    let (status, _, body) = raw_unix_http(&socket_path, &enroll_request);
    assert_eq!(
        status, 401,
        "a consumed enrollment token must be refused over the socket: {body}"
    );

    let list_request = format!(
        "GET /api/v1/projects/project-a/tasks HTTP/1.1\r\nHost: localhost\r\nCookie: impkeeper_session={cookie}\r\nConnection: close\r\n\r\n"
    );
    let (status, _, body) = raw_unix_http(&socket_path, &list_request);
    assert_eq!(status, 200, "unix socket task list: {body}");
    let list: Value = serde_json::from_str(&body).expect("task list JSON");
    assert_exact_keys(&list, &LIST_KEYS, "unix socket task list");
    assert_eq!(list["contract_version"], 18);
    assert_eq!(list["project_id"], PROJECT);
    assert_eq!(list["tasks"].as_array().map(Vec::len), Some(0));

    fs::write(&stop_file, b"stop").expect("stop file");
    let summary = read_api_summary(&mut stdout_lines, &rx);
    assert_eq!(summary["stop_reason"], "stop_requested");
    let exit = child.wait();
    assert!(
        exit.success(),
        "serve must exit zero after stop_requested: {exit:?}"
    );
    for line in rx.try_iter() {
        stdout_lines.push(line);
    }
    let stderr_text = stderr_thread.join().expect("stderr thread");
    assert_absent("stdout", &stdout_lines.join("\n"));
    assert_absent("stderr", &stderr_text);
    assert_no_secrets_in_file_set("service database", &db);
    assert_no_secrets_in_file_set("audit database", &audit_db);
}

#[test]
fn cli_serve_api_reverse_proxy_mode_enrolls_and_enforces_host_allowlist() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db = dir.path().join("reverse-proxy.sqlite");
    let root = dir.path().join(PROJECT);
    fs::create_dir_all(&root).expect("root");
    copy_fixture_project("project-a", &root);
    let token_file = dir.path().join("enroll.token");
    fs::write(&token_file, ENROLL_TOKEN).expect("token file");
    let audit_db = dir.path().join("audit.db");
    let stop_file = dir.path().join("service.stop");

    let mut args = serve_args(&db, &root, "http://127.0.0.1:9", false);
    args.extend([
        "--poll-millis".to_string(),
        "10000".to_string(),
        "--stop-file".to_string(),
        stop_file.display().to_string(),
    ]);
    args.extend(api_args(
        "127.0.0.1:0",
        "https://app.example.test",
        &audit_db,
        &token_file,
    ));
    args.extend([
        "--api-reverse-proxy".into(),
        "--api-trusted-proxy".into(),
        "127.0.0.1".into(),
        "--api-allowed-host".into(),
        "app.example.test".into(),
    ]);

    let mut child = Command::new(env!("CARGO_BIN_EXE_impkeeper"))
        .args(&args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn serve");
    let stdout = child.stdout.take().expect("stdout");
    let stderr = child.stderr.take().expect("stderr");
    let mut child = ChildGuard::new(child);
    let (tx, rx): (_, Receiver<String>) = mpsc::channel();
    thread::spawn(move || {
        for line in BufReader::new(stdout).lines() {
            let Ok(line) = line else { break };
            if tx.send(line).is_err() {
                break;
            }
        }
    });
    let stderr_thread = thread::spawn(move || {
        let mut text = String::new();
        let _ = BufReader::new(stderr).read_to_string(&mut text);
        text
    });

    let mut stdout_lines: Vec<String> = Vec::new();
    let ready_line = rx
        .recv_timeout(Duration::from_secs(30))
        .expect("read product API ready line");
    stdout_lines.push(ready_line.clone());
    assert!(
        ready_line
            .starts_with("{\"contract_version\":35,\"kind\":\"product_api_ready\",\"address\":\""),
        "ready line shape and key order: {ready_line}"
    );
    let ready: Value = serde_json::from_str(&ready_line).expect("ready JSON");
    assert_exact_keys(&ready, &READY_KEYS, "ready line");
    assert_eq!(ready["contract_version"], 35);
    let address: SocketAddr = ready["address"]
        .as_str()
        .expect("bound address")
        .parse()
        .expect("socket address");
    assert!(address.ip().is_loopback());
    let first_tick = rx
        .recv_timeout(Duration::from_secs(30))
        .expect("read first tick line");
    let tick_value: Value = serde_json::from_str(&first_tick).expect("tick JSON");
    assert_exact_keys(&tick_value, &TICK_KEYS, "first tick line");
    assert_eq!(tick_value["contract_version"], 35);
    assert_eq!(tick_value["kind"], "idle");
    stdout_lines.push(first_tick);

    let anon = raw_http(
        address,
        "GET /api/v1/projects/project-a/tasks HTTP/1.1\r\nHost: app.example.test\r\nX-Forwarded-Proto: https\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(
        anon.0, 401,
        "anonymous request through the proxy must be denied: {anon:?}"
    );

    let enroll_request = format!(
        "POST /api/v1/auth/enroll HTTP/1.1\r\nHost: app.example.test\r\nX-Forwarded-Proto: https\r\nX-Enrollment-Token: {ENROLL_TOKEN}\r\nX-Device-Name: proxy-device\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    );
    let (status, head, body) = raw_http(address, &enroll_request);
    assert_eq!(status, 200, "enrollment through the reverse proxy: {body}");
    let enrolled: Value = serde_json::from_str(&body).expect("enroll JSON");
    let cookie = enrolled["cookie_value"]
        .as_str()
        .expect("cookie")
        .to_string();

    assert!(
        head.contains(&format!(
            "Set-Cookie: impkeeper_session={cookie}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=34560000"
        )),
        "reverse-proxy enrollment must set the secure session cookie: {head}"
    );

    let list_request = format!(
        "GET /api/v1/projects/project-a/tasks HTTP/1.1\r\nHost: app.example.test\r\nX-Forwarded-Proto: https\r\nCookie: impkeeper_session={cookie}\r\nConnection: close\r\n\r\n"
    );
    let (status, _, body) = raw_http(address, &list_request);
    assert_eq!(status, 200, "reverse-proxy task list: {body}");
    let list: Value = serde_json::from_str(&body).expect("task list JSON");
    assert_exact_keys(&list, &LIST_KEYS, "reverse-proxy task list");
    assert_eq!(list["contract_version"], 18);
    assert_eq!(list["project_id"], PROJECT);
    assert_eq!(list["tasks"].as_array().map(Vec::len), Some(0));

    let bad_host_request = format!(
        "GET /api/v1/projects/project-a/tasks HTTP/1.1\r\nHost: evil.example.test\r\nX-Forwarded-Proto: https\r\nCookie: impkeeper_session={cookie}\r\nConnection: close\r\n\r\n"
    );
    let (status, _, body) = raw_http(address, &bad_host_request);
    assert_eq!(status, 403, "disallowed Host must be refused: {body}");
    assert!(
        body.contains("host or proxy not allowed"),
        "disallowed Host answer: {body}"
    );
    assert!(
        !body.contains("\"tasks\""),
        "disallowed Host must not receive task data: {body}"
    );

    fs::write(&stop_file, b"stop").expect("stop file");
    let summary = read_api_summary(&mut stdout_lines, &rx);
    assert_eq!(summary["stop_reason"], "stop_requested");
    let exit = child.wait();
    assert!(exit.success(), "serve must exit zero: {exit:?}");
    for line in rx.try_iter() {
        stdout_lines.push(line);
    }
    let stderr_text = stderr_thread.join().expect("stderr thread");
    assert_absent("stdout", &stdout_lines.join("\n"));
    assert_absent("stderr", &stderr_text);
    assert_no_secrets_in_file_set("service database", &db);
    assert_no_secrets_in_file_set("audit database", &audit_db);

    let audit = rusqlite::Connection::open(&audit_db).expect("open audit db");
    let denied: i64 = audit
        .query_row(
            "SELECT COUNT(*) FROM audit_log WHERE outcome = 'denied' AND detail_json LIKE '%untrusted_proxy_or_host%'",
            [],
            |row| row.get(0),
        )
        .expect("disallowed host audit rows");
    assert_eq!(
        denied, 1,
        "the disallowed-Host refusal must be audited as untrusted_proxy_or_host"
    );
}

#[test]
fn cli_serve_api_reverse_proxy_refuses_enrollment_from_untrusted_peer_and_grants_nothing() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db = dir.path().join("reverse-proxy-untrusted.sqlite");
    let root = dir.path().join(PROJECT);
    fs::create_dir_all(&root).expect("root");
    copy_fixture_project("project-a", &root);
    let token_file = dir.path().join("enroll.token");
    fs::write(&token_file, ENROLL_TOKEN).expect("token file");
    let audit_db = dir.path().join("audit.db");
    let stop_file = dir.path().join("service.stop");

    let mut args = serve_args(&db, &root, "http://127.0.0.1:9", false);
    args.extend([
        "--poll-millis".to_string(),
        "10000".to_string(),
        "--stop-file".to_string(),
        stop_file.display().to_string(),
    ]);
    args.extend(api_args(
        "127.0.0.1:0",
        "https://app.example.test",
        &audit_db,
        &token_file,
    ));
    args.extend([
        "--api-reverse-proxy".into(),
        "--api-trusted-proxy".into(),
        "127.0.0.2".into(),
        "--api-allowed-host".into(),
        "app.example.test".into(),
    ]);

    let mut child = Command::new(env!("CARGO_BIN_EXE_impkeeper"))
        .args(&args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn serve");
    let stdout = child.stdout.take().expect("stdout");
    let mut child = ChildGuard::new(child);
    let (tx, rx): (_, Receiver<String>) = mpsc::channel();
    thread::spawn(move || {
        for line in BufReader::new(stdout).lines() {
            let Ok(line) = line else { break };
            if tx.send(line).is_err() {
                break;
            }
        }
    });

    let mut stdout_lines: Vec<String> = Vec::new();
    let ready_line = rx
        .recv_timeout(Duration::from_secs(30))
        .expect("read product API ready line");
    stdout_lines.push(ready_line.clone());
    let ready: Value = serde_json::from_str(&ready_line).expect("ready JSON");
    assert_eq!(ready["contract_version"], 35);
    let address: SocketAddr = ready["address"]
        .as_str()
        .expect("bound address")
        .parse()
        .expect("socket address");
    let _first_tick = rx
        .recv_timeout(Duration::from_secs(30))
        .expect("read first tick line");

    // Enrollment is behind the same proxy/host allowlist as authenticated
    // routes in reverse-proxy mode (ADR 0161): a non-trusted peer cannot
    // enroll at all, so the token is not consumed and no cookie is issued.
    let enroll_request = format!(
        "POST /api/v1/auth/enroll HTTP/1.1\r\nHost: app.example.test\r\nX-Forwarded-Proto: https\r\nX-Enrollment-Token: {ENROLL_TOKEN}\r\nX-Device-Name: untrusted-device\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    );
    let (status, head, body) = raw_http(address, &enroll_request);
    assert_eq!(
        status, 403,
        "enrollment from a non-trusted peer must be refused: {body}"
    );
    assert!(
        body.contains("host or proxy not allowed"),
        "untrusted peer enroll answer: {body}"
    );
    assert!(!head.contains("Set-Cookie"), "no cookie on refusal: {head}");

    // Without a live session the request fails at the session check, for an
    // allowed and a disallowed Host alike; the host check needs a session.
    // A live session from an untrusted peer is covered in the remote.rs tests.
    for host in ["app.example.test", "evil.example.test"] {
        let list_request = format!(
            "GET /api/v1/projects/project-a/tasks HTTP/1.1\r\nHost: {host}\r\nX-Forwarded-Proto: https\r\nCookie: impkeeper_session=unknown-session\r\nConnection: close\r\n\r\n"
        );
        let (status, _, body) = raw_http(address, &list_request);
        assert_eq!(status, 401, "unknown session fails closed: {body}");
    }

    fs::write(&stop_file, b"stop").expect("stop file");
    let summary = read_api_summary(&mut stdout_lines, &rx);
    assert_eq!(summary["stop_reason"], "stop_requested");
    let exit = child.wait();
    assert!(exit.success(), "serve must exit zero: {exit:?}");

    let audit = rusqlite::Connection::open(&audit_db).expect("open audit db");
    let denied: i64 = audit
        .query_row(
            "SELECT COUNT(*) FROM audit_log WHERE outcome = 'denied' AND detail_json LIKE '%untrusted_proxy_or_host%'",
            [],
            |row| row.get(0),
        )
        .expect("untrusted proxy audit rows");
    assert_eq!(
        denied, 1,
        "only the refused enrollment is audited as untrusted_proxy_or_host"
    );
}

#[test]
fn cli_serve_refuses_non_utf8_unix_socket_path_before_opening_the_database() {
    use std::os::unix::ffi::OsStringExt;
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path().join(PROJECT);
    fs::create_dir_all(&root).expect("root");
    let db = dir.path().join("non-utf8-socket.sqlite");
    let mut args = valid_api_command(&dir, &db, &root, "127.0.0.1:0");
    remove_flag(&mut args, "--api-addr");
    let mut command = Command::new(env!("CARGO_BIN_EXE_impkeeper"));
    command.args(&args);
    command.arg("--api-unix-socket");
    command.arg(std::ffi::OsString::from_vec(vec![
        b'/', b't', b'm', b'p', b'/', 0xff, b's',
    ]));
    let output = command.output().expect("run serve");
    assert!(!output.status.success(), "non-UTF-8 socket path must fail");
    assert!(
        output.stdout.is_empty(),
        "refusal must print no stdout: {}",
        String::from_utf8_lossy(&output.stdout)
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("invalid service input: api_unix_socket"),
        "expected api_unix_socket label: {stderr}"
    );
    assert!(
        !db.exists(),
        "refusal must happen before the database opens"
    );
}

struct StoreServe {
    child: ChildGuard,
    rx: Receiver<String>,
    stderr: Option<thread::JoinHandle<String>>,
    address: SocketAddr,
    stdout_lines: Vec<String>,
}

#[allow(clippy::too_many_arguments)]
fn spawn_store_serve(
    db: &Path,
    root: &Path,
    stop_file: &Path,
    audit_db: &Path,
    token_file: &Path,
    store: Option<&Path>,
    write: bool,
) -> StoreServe {
    let mut args = serve_args(db, root, "http://127.0.0.1:9", false);
    args.extend([
        "--poll-millis".to_string(),
        "200".to_string(),
        "--stop-file".to_string(),
        stop_file.display().to_string(),
    ]);
    args.extend(api_args("127.0.0.1:0", ORIGIN, audit_db, token_file));
    if write {
        args.push("--api-write".into());
    }
    if let Some(store) = store {
        args.extend([
            "--api-enrollment-token-store".into(),
            store.display().to_string(),
        ]);
    }
    let _ = fs::remove_file(stop_file);
    let mut child = Command::new(env!("CARGO_BIN_EXE_impkeeper"))
        .args(&args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn store serve");
    let stdout = child.stdout.take().expect("stdout");
    let stderr = child.stderr.take().expect("stderr");
    let child = ChildGuard::new(child);
    let (tx, rx): (_, Receiver<String>) = mpsc::channel();
    thread::spawn(move || {
        for line in BufReader::new(stdout).lines() {
            let Ok(line) = line else { break };
            if tx.send(line).is_err() {
                break;
            }
        }
    });
    let stderr = thread::spawn(move || {
        let mut text = String::new();
        let _ = BufReader::new(stderr).read_to_string(&mut text);
        text
    });
    let ready_line = rx
        .recv_timeout(Duration::from_secs(30))
        .expect("read store serve ready line");
    assert!(
        ready_line
            .starts_with("{\"contract_version\":35,\"kind\":\"product_api_ready\",\"address\":\""),
        "ready line shape and key order: {ready_line}"
    );
    let ready: Value = serde_json::from_str(&ready_line).expect("ready JSON");
    assert_exact_keys(&ready, &READY_KEYS, "ready line");
    let address: SocketAddr = ready["address"]
        .as_str()
        .expect("bound address")
        .parse()
        .expect("socket address");
    StoreServe {
        child,
        rx,
        stderr: Some(stderr),
        address,
        stdout_lines: vec![ready_line],
    }
}

fn stop_store_serve(mut server: StoreServe, stop_file: &Path) -> (i32, String, Vec<String>) {
    fs::write(stop_file, "").expect("write stop file");
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let status = server
            .child
            .0
            .as_mut()
            .expect("child")
            .try_wait()
            .expect("poll serve");
        match status {
            Some(status) => {
                server.child.0 = None;
                while let Ok(line) = server.rx.try_recv() {
                    server.stdout_lines.push(line);
                }
                let stderr = server
                    .stderr
                    .take()
                    .expect("stderr handle")
                    .join()
                    .expect("join stderr");
                return (
                    status.code().unwrap_or(-1),
                    stderr,
                    std::mem::take(&mut server.stdout_lines),
                );
            }
            None if Instant::now() >= deadline => {
                panic!("store serve did not stop before the deadline");
            }
            None => thread::sleep(Duration::from_millis(20)),
        }
    }
}

fn try_enroll(addr: SocketAddr, token: &str) -> u16 {
    let request = format!(
        "POST /api/v1/auth/enroll HTTP/1.1\r\nHost: localhost\r\nX-Enrollment-Token: {token}\r\nX-Device-Name: store-device\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    );
    let (status, _, _) = raw_http(addr, &request);
    status
}

fn is_generated_enrollment_token(token: &str) -> bool {
    token.len() == 71
        && token.starts_with("enroll-")
        && token[7..]
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[test]
fn cli_serve_api_write_enrollment_token_store_persists_consumption_and_reissues() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db = dir.path().join("store-api.sqlite");
    let root = dir.path().join(PROJECT);
    fs::create_dir_all(&root).expect("root");
    copy_fixture_project("project-a", &root);
    let token_file = dir.path().join("enroll.token");
    fs::write(&token_file, ENROLL_TOKEN).expect("token file");
    let audit_db = dir.path().join("audit.db");
    let stop_file = dir.path().join("service.stop");
    let store = dir.path().join("enroll-store.sqlite");

    // First run: the bootstrap token is imported pending and consumed by one enrollment.
    let server = spawn_store_serve(
        &db,
        &root,
        &stop_file,
        &audit_db,
        &token_file,
        Some(&store),
        true,
    );
    assert_eq!(
        try_enroll(server.address, ENROLL_TOKEN),
        200,
        "initial enrollment must succeed"
    );
    let (code, stderr, _) = stop_store_serve(server, &stop_file);
    assert_eq!(code, 0, "first store serve stop failed: {stderr}");
    assert!(
        fs::metadata(&store).expect("store meta").len() > 0,
        "store file must exist"
    );
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&store)
                .expect("store meta")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }
    assert!(
        !file_contains(&store, ENROLL_TOKEN.as_bytes()),
        "store file must not contain the raw bootstrap token"
    );

    // Second run over the same store: the consumed bootstrap token stays
    // consumed across the restart; a new token file supplies an owner session.
    let fresh_token = "enroll-token-1234567890abcdef";
    fs::write(&token_file, fresh_token).expect("fresh token file");
    let server = spawn_store_serve(
        &db,
        &root,
        &stop_file,
        &audit_db,
        &token_file,
        Some(&store),
        true,
    );
    assert_eq!(
        try_enroll(server.address, ENROLL_TOKEN),
        401,
        "consumed token must stay consumed after restart"
    );
    let (cookie, csrf) = enroll(server.address, fresh_token);

    let (status, counts) = get_json(server.address, "/api/v1/admin/device-enrollments", &cookie);
    assert_eq!(status, 200, "status route: {counts}");
    assert_exact_keys(
        &counts,
        &["pending", "consumed", "revoked"],
        "status counts",
    );
    assert_eq!(counts["pending"], 0);
    assert_eq!(counts["consumed"], 2);
    assert_eq!(counts["revoked"], 0);
    assert!(
        !counts.to_string().contains(ENROLL_TOKEN) && !counts.to_string().contains(fresh_token),
        "status route must never return token values"
    );
    let (status, body) = get_json(
        server.address,
        "/api/v1/admin/device-enrollments?extra=1",
        &cookie,
    );
    assert_eq!(status, 400, "status query: {body}");
    assert_eq!(body["error"], "invalid_query");

    // Reissue requires an empty object body.
    let (status, body) = post_with_session(
        server.address,
        "/api/v1/admin/device-enrollments/reissue",
        &cookie,
        &csrf,
        r#"{"unexpected":true}"#,
    );
    assert_eq!(status, 400, "reissue invalid body: {body}");
    assert_eq!(body["error"], "invalid_body");

    // The admin issuance route records a fresh pending token hash.
    let (status, issued) = post_with_session(
        server.address,
        "/api/v1/admin/device-enrollments",
        &cookie,
        &csrf,
        "{}",
    );
    assert_eq!(status, 200, "issue: {issued}");
    assert_exact_keys(&issued, &["enrollment_token"], "issue response");
    let issued_token = issued["enrollment_token"]
        .as_str()
        .expect("issued token")
        .to_string();
    assert!(
        is_generated_enrollment_token(&issued_token),
        "issued token format: {issued_token}"
    );
    let (status, counts) = get_json(server.address, "/api/v1/admin/device-enrollments", &cookie);
    assert_eq!(status, 200);
    assert_eq!(counts["pending"], 1);
    assert_eq!(counts["consumed"], 2);
    assert_eq!(counts["revoked"], 0);

    let (status, reissued) = post_with_session(
        server.address,
        "/api/v1/admin/device-enrollments/reissue",
        &cookie,
        &csrf,
        "{}",
    );
    assert_eq!(status, 200, "reissue: {reissued}");
    assert_exact_keys(&reissued, &["enrollment_token"], "reissue response");
    let reissued_token = reissued["enrollment_token"]
        .as_str()
        .expect("reissued token")
        .to_string();
    assert!(
        is_generated_enrollment_token(&reissued_token),
        "reissued token format: {reissued_token}"
    );
    assert!(
        !reissued.to_string().contains(fresh_token) && !reissued.to_string().contains(ENROLL_TOKEN)
    );
    let (status, counts) = get_json(server.address, "/api/v1/admin/device-enrollments", &cookie);
    assert_eq!(status, 200);
    assert_eq!(counts["pending"], 1);
    assert_eq!(counts["consumed"], 2);
    assert_eq!(counts["revoked"], 1);

    // The reissue revoked the pending issued token; the reissued token
    // enrolls exactly once and every earlier token stays dead.
    assert_eq!(try_enroll(server.address, &issued_token), 401);
    assert_eq!(try_enroll(server.address, &reissued_token), 200);
    assert_eq!(try_enroll(server.address, &reissued_token), 401);
    assert_eq!(try_enroll(server.address, ENROLL_TOKEN), 401);
    assert_eq!(try_enroll(server.address, fresh_token), 401);
    let (status, counts) = get_json(server.address, "/api/v1/admin/device-enrollments", &cookie);
    assert_eq!(status, 200);
    assert_eq!(counts["pending"], 0);
    assert_eq!(counts["consumed"], 3);
    assert_eq!(counts["revoked"], 1);

    let (code, stderr, lines) = stop_store_serve(server, &stop_file);
    assert_eq!(code, 0, "second store serve stop failed: {stderr}");
    let stdout = lines.join("\n");
    for secret in [
        ENROLL_TOKEN,
        fresh_token,
        issued_token.as_str(),
        reissued_token.as_str(),
    ] {
        assert!(!stdout.contains(secret), "secret leaked to stdout");
        assert!(!stderr.contains(secret), "secret leaked to stderr");
    }
    for path in [
        &store,
        &db,
        &audit_db,
        &PathBuf::from(format!("{}-wal", store.display())),
        &PathBuf::from(format!("{}-shm", store.display())),
        &PathBuf::from(format!("{}-wal", db.display())),
        &PathBuf::from(format!("{}-shm", db.display())),
        &PathBuf::from(format!("{}-wal", audit_db.display())),
        &PathBuf::from(format!("{}-shm", audit_db.display())),
    ] {
        if !path.exists() {
            continue;
        }
        for secret in [
            ENROLL_TOKEN,
            fresh_token,
            issued_token.as_str(),
            reissued_token.as_str(),
        ] {
            assert!(
                !file_contains(path, secret.as_bytes()),
                "secret leaked into {}",
                path.display()
            );
        }
    }
    let mut found_reissued = false;
    for entry in fs::read_dir(dir.path()).expect("read dir") {
        let path = entry.expect("entry").path();
        if path.is_file()
            && (file_contains(&path, reissued_token.as_bytes())
                || file_contains(&path, issued_token.as_bytes()))
        {
            found_reissued = true;
        }
    }
    assert!(
        !found_reissued,
        "issued and reissued tokens must not be persisted anywhere on disk"
    );
    let audit = rusqlite::Connection::open(&audit_db).expect("audit open");
    let reissued_rows: Vec<String> = audit
        .prepare(
            "SELECT detail_json FROM audit_log WHERE action = 'enrollment' AND outcome = 'allowed' AND detail_json LIKE '%enrollment_reissued%'",
        )
        .expect("prepare")
        .query_map([], |row| row.get(0))
        .expect("query")
        .collect::<Result<Vec<_>, _>>()
        .expect("collect");
    assert_eq!(reissued_rows, vec![r#"{"enrollment_reissued":true}"#]);
    let issued_rows: Vec<String> = audit
        .prepare(
            "SELECT detail_json FROM audit_log WHERE action = 'enrollment' AND outcome = 'allowed' AND detail_json LIKE '%enrollment_issued%'",
        )
        .expect("prepare")
        .query_map([], |row| row.get(0))
        .expect("query")
        .collect::<Result<Vec<_>, _>>()
        .expect("collect");
    assert_eq!(issued_rows, vec![r#"{"enrollment_issued":true}"#]);

    // A restart over the same store keeps the revoked/consumed counts.
    let third_token = "enroll-token-abcdef1234567890";
    fs::write(&token_file, third_token).expect("third token file");
    let server = spawn_store_serve(
        &db,
        &root,
        &stop_file,
        &audit_db,
        &token_file,
        Some(&store),
        true,
    );
    assert_eq!(try_enroll(server.address, &reissued_token), 401);
    assert_eq!(try_enroll(server.address, &issued_token), 401);
    let (cookie, _) = enroll(server.address, third_token);
    let (status, counts) = get_json(server.address, "/api/v1/admin/device-enrollments", &cookie);
    assert_eq!(status, 200);
    assert_eq!(counts["pending"], 0);
    assert_eq!(counts["consumed"], 4);
    assert_eq!(counts["revoked"], 1);
    let (code, stderr, _) = stop_store_serve(server, &stop_file);
    assert_eq!(code, 0, "third store serve stop failed: {stderr}");

    // A drifted store schema fails closed before the ready line.
    let drifted = dir.path().join("drifted-store.sqlite");
    let conn = rusqlite::Connection::open(&drifted).expect("drifted conn");
    conn.execute_batch(
        "CREATE TABLE enrollment_tokens (
            token_hash TEXT PRIMARY KEY,
            state TEXT NOT NULL,
            created_at INTEGER NOT NULL
        ) STRICT;",
    )
    .expect("drifted schema");
    drop(conn);
    let mut args = serve_args(&db, &root, "http://127.0.0.1:9", false);
    args.extend(api_args("127.0.0.1:0", ORIGIN, &audit_db, &token_file));
    args.extend([
        "--api-enrollment-token-store".into(),
        drifted.display().to_string(),
    ]);
    let output = Command::new(env!("CARGO_BIN_EXE_impkeeper"))
        .args(&args)
        .output()
        .expect("run drifted store serve");
    assert!(!output.status.success());
    assert!(
        output.stdout.is_empty(),
        "drifted store must fail before the ready line: {}",
        String::from_utf8_lossy(&output.stdout)
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("product API enrollment token store failed: enrollment token store schema"),
        "expected store schema label: {stderr}"
    );
}

#[test]
fn cli_serve_api_admin_token_routes_keep_in_memory_behavior_and_guards() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db = dir.path().join("memory-api.sqlite");
    let root = dir.path().join(PROJECT);
    fs::create_dir_all(&root).expect("root");
    copy_fixture_project("project-a", &root);
    let token_file = dir.path().join("enroll.token");
    fs::write(&token_file, ENROLL_TOKEN).expect("token file");
    let audit_db = dir.path().join("audit.db");
    let stop_file = dir.path().join("service.stop");

    // Write-enabled instance without a durable store: status is unavailable,
    // reissue rotates the in-memory token.
    let server = spawn_store_serve(&db, &root, &stop_file, &audit_db, &token_file, None, true);
    let (cookie, csrf) = enroll(server.address, ENROLL_TOKEN);
    let (status, body) = get_json(server.address, "/api/v1/admin/device-enrollments", &cookie);
    assert_eq!(status, 503, "status without store: {body}");
    assert_eq!(body["error"], "source_unavailable");
    let (status, reissued) = post_with_session(
        server.address,
        "/api/v1/admin/device-enrollments/reissue",
        &cookie,
        &csrf,
        "{}",
    );
    assert_eq!(status, 200, "in-memory reissue: {reissued}");
    let reissued_token = reissued["enrollment_token"]
        .as_str()
        .expect("reissued token")
        .to_string();
    assert!(is_generated_enrollment_token(&reissued_token));
    assert_eq!(try_enroll(server.address, ENROLL_TOKEN), 401);
    assert_eq!(try_enroll(server.address, &reissued_token), 200);
    assert_eq!(try_enroll(server.address, &reissued_token), 401);
    let (code, stderr, _) = stop_store_serve(server, &stop_file);
    assert_eq!(code, 0, "memory serve stop failed: {stderr}");

    // Read-only instance: the admin routes stay behind route_not_allowed.
    let fresh_token = "enroll-token-abcdef1234567890";
    fs::write(&token_file, fresh_token).expect("fresh token file");
    let server = spawn_store_serve(&db, &root, &stop_file, &audit_db, &token_file, None, false);
    let (cookie, csrf) = enroll(server.address, fresh_token);
    let (status, body) = get_json(server.address, "/api/v1/admin/device-enrollments", &cookie);
    assert_eq!(status, 403, "read-only status: {body}");
    assert_eq!(body["error"], "route_not_allowed");
    let (status, body) = post_with_session(
        server.address,
        "/api/v1/admin/device-enrollments/reissue",
        &cookie,
        &csrf,
        "{}",
    );
    assert_eq!(status, 403, "read-only reissue: {body}");
    assert_eq!(body["error"], "route_not_allowed");
    let (status, body) = post_with_session(
        server.address,
        "/api/v1/admin/device-enrollments",
        &cookie,
        &csrf,
        "{}",
    );
    assert_eq!(status, 403, "read-only issuance: {body}");
    assert_eq!(body["error"], "route_not_allowed");
    let (code, stderr, _) = stop_store_serve(server, &stop_file);
    assert_eq!(code, 0, "read-only serve stop failed: {stderr}");
}

#[test]
fn cli_serve_refuses_invalid_enrollment_token_store_paths_before_opening_the_database() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path().join(PROJECT);
    fs::create_dir_all(&root).expect("root");
    let db = dir.path().join("store-preflight.sqlite");
    let mut args = valid_api_command(&dir, &db, &root, "127.0.0.1:0");
    args.extend([
        "--api-enrollment-token-store".into(),
        db.display().to_string(),
    ]);
    let output = Command::new(env!("CARGO_BIN_EXE_impkeeper"))
        .args(&args)
        .output()
        .expect("run serve");
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("invalid service input: api_enrollment_token_store"),
        "db collision label: {stderr}"
    );
    assert!(!db.exists(), "preflight refusal must precede database open");

    let audit_db = dir.path().join("audit.db");
    let mut args = valid_api_command(&dir, &db, &root, "127.0.0.1:0");
    args.extend([
        "--api-enrollment-token-store".into(),
        audit_db.display().to_string(),
    ]);
    let output = Command::new(env!("CARGO_BIN_EXE_impkeeper"))
        .args(&args)
        .output()
        .expect("run serve");
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("invalid service input: api_enrollment_token_store"),
        "audit collision label: {stderr}"
    );
    assert!(!db.exists());

    let mut args = valid_api_command(&dir, &db, &root, "127.0.0.1:0");
    args.extend([
        "--api-enrollment-token-store".into(),
        "bad\nstore.sqlite".into(),
    ]);
    let output = Command::new(env!("CARGO_BIN_EXE_impkeeper"))
        .args(&args)
        .output()
        .expect("run serve");
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("invalid service input: api_enrollment_token_store"),
        "control path label: {stderr}"
    );
    assert!(!db.exists());

    // The flag alone belongs to the API group and is refused as api_flags.
    let store = dir.path().join("store.sqlite");
    let mut args = serve_args(&db, &root, "http://127.0.0.1:9", false);
    args.extend([
        "--api-enrollment-token-store".into(),
        store.display().to_string(),
    ]);
    let output = Command::new(env!("CARGO_BIN_EXE_impkeeper"))
        .args(&args)
        .output()
        .expect("run serve");
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("invalid service input: api_flags"),
        "partial group label: {stderr}"
    );
    assert!(!db.exists());
    assert!(!store.exists());
}

/// Pauses while the provider call `gated` is in flight, then resumes to
/// completion. `gated` 0 is the tool turn (nothing dispatched yet), 1 is the
/// continuation turn after the confirmed read.
fn pause_in_flight(gated: usize) {
    let dir = tempfile::tempdir().expect("tempdir");
    let db = dir.path().join("pause.sqlite");
    let root = dir.path().join(PROJECT);
    fs::create_dir_all(&root).expect("root");
    copy_fixture_project("project-a", &root);
    let token_file = dir.path().join("enroll.token");
    fs::write(&token_file, ENROLL_TOKEN).expect("token file");
    let audit_db = dir.path().join("audit.db");
    let stop_file = dir.path().join("service.stop");
    let provider = GatedProvider::start_gating(gated);
    let mut srv = spawn_api_serve(
        &db,
        &root,
        20,
        &stop_file,
        &audit_db,
        &token_file,
        &provider.base_url(),
        true,
        true,
    );
    let address = srv.address;
    let (cookie, csrf) = enroll(address, ENROLL_TOKEN);
    let post = |path: &str, body: &str| post_with_session(address, path, &cookie, &csrf, body);
    let submit = json!({"task_id": TASK, "goal": GOAL}).to_string();
    assert_eq!(post("/api/v1/projects/project-a/tasks", &submit).0, 201);

    let deadline = Instant::now() + Duration::from_secs(30);
    while provider.request_count() <= gated {
        assert!(
            Instant::now() < deadline,
            "provider call {gated} never sent"
        );
        thread::sleep(Duration::from_millis(10));
    }
    let detail_path = "/api/v1/projects/project-a/tasks/task-1";
    let control_path = "/api/v1/projects/project-a/tasks/task-1/control";
    let (_, detail) = get_json(address, detail_path, &cookie);
    assert_eq!(detail["task"]["status"], "running");
    let body = json!({"action": "pause", "expected_version": detail["task"]["version"]});
    let (status, paused) = post(control_path, &body.to_string());
    assert_eq!(status, 200, "{paused}");
    assert_eq!(paused["task"]["status"], "paused");
    provider.release();

    let next_tick = |srv_lines: &mut Vec<String>| -> Value {
        let line = srv
            .rx
            .recv_timeout(Duration::from_secs(30))
            .expect("tick line");
        srv_lines.push(line.clone());
        serde_json::from_str(&line).expect("tick JSON")
    };
    let ran = loop {
        let tick = next_tick(&mut srv.stdout_lines);
        if tick["kind"] == "ran" {
            break tick;
        }
        assert_ne!(tick["kind"], "error", "{tick}");
    };
    assert_eq!(ran["runner"]["outcome"], "failed", "{ran}");
    assert_eq!(ran["runner"]["status"], "paused", "{ran}");
    // The service keeps polling and leaves the paused task alone.
    for _ in 0..3 {
        assert_eq!(next_tick(&mut srv.stdout_lines)["kind"], "idle");
    }
    let (_, detail) = get_json(address, detail_path, &cookie);
    assert_eq!(detail["task"]["status"], "paused");
    assert_eq!(provider.request_count(), gated + 1);
    let dispatched = |db: &Path| -> i64 {
        rusqlite::Connection::open(db)
            .expect("open db")
            .query_row(
                "SELECT COUNT(*) FROM events WHERE type = 'effect_dispatched'",
                [],
                |row| row.get(0),
            )
            .expect("count")
    };
    assert_eq!(dispatched(&db), gated as i64);

    let body = json!({"action": "resume", "expected_version": detail["task"]["version"]});
    let (status, resumed) = post(control_path, &body.to_string());
    assert_eq!(status, 200, "{resumed}");
    let ran = loop {
        let tick = next_tick(&mut srv.stdout_lines);
        if tick["kind"] == "ran" {
            break tick;
        }
        assert_ne!(tick["kind"], "error", "{tick}");
    };
    assert_eq!(ran["runner"]["outcome"], "completed", "{ran}");
    assert_eq!(ran["runner"]["answer"], ANSWER);
    assert_eq!(dispatched(&db), 1, "the read is dispatched exactly once");

    fs::write(&stop_file, b"stop").expect("stop file");
    let summary = read_api_summary(&mut srv.stdout_lines, &srv.rx);
    assert_eq!(summary["stop_reason"], "stop_requested");
    assert!(srv.child.wait().success());
}

#[test]
fn cli_serve_pause_during_the_tool_turn_resumes_without_a_lost_effect() {
    pause_in_flight(0);
}

#[test]
fn cli_serve_pause_during_the_continuation_keeps_the_confirmed_read() {
    pause_in_flight(1);
}

/// Stop, cancel and a pause that is resumed before the provider answers all
/// release the claim; none of them may end the service loop.
fn control_releases_claim_in_flight(gated: usize, action: &str, resume_after_cancel: bool) {
    let dir = tempfile::tempdir().expect("tempdir");
    let db = dir.path().join("control.sqlite");
    let root = dir.path().join(PROJECT);
    fs::create_dir_all(&root).expect("root");
    copy_fixture_project("project-a", &root);
    let token_file = dir.path().join("enroll.token");
    fs::write(&token_file, ENROLL_TOKEN).expect("token file");
    let stop_file = dir.path().join("service.stop");
    let provider = GatedProvider::start_gating(gated);
    let mut srv = spawn_api_serve(
        &db,
        &root,
        20,
        &stop_file,
        &dir.path().join("audit.db"),
        &token_file,
        &provider.base_url(),
        true,
        true,
    );
    let address = srv.address;
    let (cookie, csrf) = enroll(address, ENROLL_TOKEN);
    let post = |path: &str, body: &str| post_with_session(address, path, &cookie, &csrf, body);
    let submit = json!({"task_id": TASK, "goal": GOAL}).to_string();
    assert_eq!(post("/api/v1/projects/project-a/tasks", &submit).0, 201);
    let deadline = Instant::now() + Duration::from_secs(30);
    while provider.request_count() <= gated {
        assert!(Instant::now() < deadline, "provider call never sent");
        thread::sleep(Duration::from_millis(10));
    }
    let control = |action: &str, expected_status: &str| {
        let (_, detail) = get_json(address, "/api/v1/projects/project-a/tasks/task-1", &cookie);
        let body = json!({"action": action, "expected_version": detail["task"]["version"]});
        let (status, value) = post(
            "/api/v1/projects/project-a/tasks/task-1/control",
            &body.to_string(),
        );
        assert_eq!(status, 200, "{action}: {value}");
        assert_eq!(
            value["task"]["status"], expected_status,
            "{action}: {value}"
        );
    };
    let next_run = |srv: &mut ApiServe| {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let line = srv
                .rx
                .recv_timeout(deadline.saturating_duration_since(Instant::now()))
                .expect("runner tick");
            srv.stdout_lines.push(line.clone());
            let tick: Value = serde_json::from_str(&line).expect("tick JSON");
            assert_ne!(tick["kind"], "error", "{tick}");
            if tick["kind"] == "ran" {
                break tick;
            }
            assert!(Instant::now() < deadline, "no runner tick: {tick}");
        }
    };
    let stopped_status = match action {
        "stop" => "stopped",
        "cancel" => "cancelled",
        "pause" => "paused",
        _ => panic!("unsupported control: {action}"),
    };
    control(action, stopped_status);
    if action == "pause" && !resume_after_cancel {
        control("resume", "queued");
    }

    // Keep the response gated until cancellation is observed. With immediate
    // resume, the failed tick may have sampled either side of that commit.
    let tick = next_run(&mut srv);
    let released = &tick["runner"];
    assert_eq!(released["outcome"], "failed", "{tick}");
    if action == "pause" && !resume_after_cancel {
        assert!(
            matches!(released["status"].as_str(), Some("paused" | "queued")),
            "{tick}"
        );
    } else {
        assert_eq!(released["status"], stopped_status, "{tick}");
    }
    assert_eq!(released["reason"], "lease_lost", "{tick}");
    assert_eq!(released["provider_turns"], gated + 1, "{tick}");
    assert_eq!(released["tool_dispatched"], gated == 1, "{tick}");

    if action == "pause" && resume_after_cancel {
        control("resume", "queued");
    }
    provider.release();
    if action == "pause" {
        let tick = next_run(&mut srv);
        assert_eq!(tick["runner"]["outcome"], "completed", "{tick}");
        assert_eq!(tick["runner"]["status"], "completed", "{tick}");
        assert_eq!(tick["runner"]["tool_dispatched"], true, "{tick}");
        assert_eq!(provider.request_count(), 3, "{tick}");
    }
    fs::write(&stop_file, b"stop").expect("stop file");
    let summary = read_api_summary(&mut srv.stdout_lines, &srv.rx);
    assert_eq!(summary["stop_reason"], "stop_requested");
    assert!(srv.child.wait().success());
}

#[test]
fn cli_serve_stop_during_a_provider_call_keeps_the_service_running() {
    control_releases_claim_in_flight(0, "stop", false);
}

#[test]
fn cli_serve_cancel_during_the_continuation_keeps_the_service_running() {
    control_releases_claim_in_flight(1, "cancel", false);
}

#[test]
fn cli_serve_pause_and_resume_before_the_provider_answers_completes() {
    control_releases_claim_in_flight(0, "pause", false);
}

#[test]
fn cli_serve_pause_reports_cancelled_claim_before_resume_and_provider_reply() {
    control_releases_claim_in_flight(0, "pause", true);
}

#[test]
fn cli_serve_pause_of_a_resumed_continuation_keeps_the_service_running() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db = dir.path().join("continue.sqlite");
    let root = dir.path().join(PROJECT);
    fs::create_dir_all(&root).expect("root");
    copy_fixture_project("project-a", &root);
    let token_file = dir.path().join("enroll.token");
    fs::write(&token_file, ENROLL_TOKEN).expect("token file");
    let stop_file = dir.path().join("service.stop");
    let provider = GatedProvider::start_gating(1);
    let mut srv = spawn_api_serve(
        &db,
        &root,
        20,
        &stop_file,
        &dir.path().join("audit.db"),
        &token_file,
        &provider.base_url(),
        true,
        true,
    );
    let address = srv.address;
    let (cookie, csrf) = enroll(address, ENROLL_TOKEN);
    let post = |path: &str, body: &str| post_with_session(address, path, &cookie, &csrf, body);
    let submit = json!({"task_id": TASK, "goal": GOAL}).to_string();
    assert_eq!(post("/api/v1/projects/project-a/tasks", &submit).0, 201);
    let control = |action: &str| {
        let (_, detail) = get_json(address, "/api/v1/projects/project-a/tasks/task-1", &cookie);
        let body = json!({"action": action, "expected_version": detail["task"]["version"]});
        let (status, value) = post(
            "/api/v1/projects/project-a/tasks/task-1/control",
            &body.to_string(),
        );
        assert_eq!(status, 200, "{action}: {value}");
    };
    let wait_for_requests = |count: usize| {
        let deadline = Instant::now() + Duration::from_secs(30);
        while provider.request_count() < count {
            assert!(
                Instant::now() < deadline,
                "provider call {count} never sent"
            );
            thread::sleep(Duration::from_millis(10));
        }
    };
    let next_run = |srv: &mut ApiServe| loop {
        let line = srv
            .rx
            .recv_timeout(Duration::from_secs(30))
            .expect("tick line");
        srv.stdout_lines.push(line.clone());
        let tick: Value = serde_json::from_str(&line).expect("tick JSON");
        assert_ne!(tick["kind"], "error", "{tick}");
        if tick["kind"] == "ran" {
            break tick;
        }
    };

    wait_for_requests(2);
    control("pause");
    provider.release();
    assert_eq!(next_run(&mut srv)["runner"]["status"], "paused");
    provider.hold();
    control("resume");
    wait_for_requests(3);
    control("pause");
    provider.release();
    let ran = next_run(&mut srv);
    assert_eq!(ran["runner"]["outcome"], "failed", "{ran}");
    assert_eq!(ran["runner"]["status"], "paused", "{ran}");
    assert_eq!(ran["runner"]["reason"], "invalid_transition", "{ran}");
    control("resume");
    let ran = next_run(&mut srv);
    assert_eq!(ran["runner"]["outcome"], "completed", "{ran}");
    assert_eq!(ran["runner"]["tool_dispatched"], false, "{ran}");

    fs::write(&stop_file, b"stop").expect("stop file");
    let summary = read_api_summary(&mut srv.stdout_lines, &srv.rx);
    assert_eq!(summary["stop_reason"], "stop_requested");
    assert!(srv.child.wait().success());
}

/// A refused quota wake (ADR 0159) keeps the service and its product API up.
/// The loopback mode has no failover configuration, so the wake is refused.
#[test]
fn cli_serve_refused_quota_wake_keeps_the_product_api_answering() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db = dir.path().join("refused-wake.sqlite");
    let root = dir.path().join(PROJECT);
    fs::create_dir_all(&root).expect("project root");
    copy_fixture_project("project-a", &root);
    let token_file = dir.path().join("enroll.token");
    fs::write(&token_file, ENROLL_TOKEN).expect("token file");
    let stop_file = dir.path().join("service.stop");
    let server = FixtureServer::start(Vec::new());
    let mut srv = spawn_api_serve(
        &db,
        &root,
        20,
        &stop_file,
        &dir.path().join("audit.db"),
        &token_file,
        &server.base_url(),
        true,
        false,
    );

    // A goal-less task only reports `busy`, so it cannot run before it is
    // parked in a due quota wait and given its goal.
    let clock = SystemClock;
    let redactor = Redactor::empty();
    let mut random = DeterministicRandom::new(11);
    let mut orch =
        impkeeper_orchestrator::Orchestrator::open(&db, &clock, &mut random).expect("open");
    orch.database_mut()
        .create_task(PROJECT, TASK, &clock, &redactor)
        .expect("create task");
    let task = orch.database().get_task(PROJECT, TASK).expect("task");
    orch.wait_for_quota(
        impkeeper_storage::QuotaWaitDraft {
            project_id: PROJECT,
            task_id: TASK,
            expected_version: task.version,
            reason: impkeeper_core::task::WaitReason::Quota,
            resume_policy: impkeeper_core::task::ResumePolicy::Auto,
            next_eligible_at: Some(clock.now_unix_seconds() + 1),
            wait_source: "reported_reset",
        },
        &clock,
        &redactor,
    )
    .expect("quota wait");
    orch.checkpoint(
        PROJECT,
        TASK,
        &impkeeper_orchestrator::CheckpointDraft::minimal(1, GOAL, "read the report"),
        &clock,
        &redactor,
    )
    .expect("goal checkpoint");
    let waiting = orch.database().get_task(PROJECT, TASK).expect("task");

    let next_tick = |srv: &mut ApiServe| {
        let line = srv
            .rx
            .recv_timeout(Duration::from_secs(30))
            .expect("tick line");
        srv.stdout_lines.push(line.clone());
        serde_json::from_str::<Value>(&line).expect("tick JSON")
    };
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let tick = next_tick(&mut srv);
        if tick["kind"] == "skipped" {
            assert_eq!(tick["reason"], "quota_revalidation_missing", "{tick}");
            break;
        }
        assert!(Instant::now() < deadline, "no refused wake: {tick}");
    }
    // The loop keeps ticking and leaves the refused task alone.
    for _ in 0..3 {
        let tick = next_tick(&mut srv);
        assert_eq!(tick["kind"], "idle", "{tick}");
    }
    let (cookie, _) = enroll(srv.address, ENROLL_TOKEN);
    let (status, body) = get_json(
        srv.address,
        "/api/v1/projects/project-a/tasks/task-1",
        &cookie,
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["task"]["status"], "waiting_for_quota");
    assert_eq!(
        orch.database().get_task(PROJECT, TASK).expect("task"),
        waiting
    );
    assert_eq!(server.request_count(), 0);

    fs::write(&stop_file, b"stop").expect("stop file");
    let summary = read_api_summary(&mut srv.stdout_lines, &srv.rx);
    assert_eq!(summary["stop_reason"], "stop_requested");
    assert!(srv.child.wait().success());
}

/// Usage the slow turn reports before it stalls.
const SLOW_USAGE: &[u8] = b"data: {\"choices\":[],\"usage\":{\"prompt_tokens\":3,\"completion_tokens\":2,\"total_tokens\":5}}\n\n";

/// Streams SSE comment lines for the `slow` request (0-based) until `finish`,
/// then the scripted turn. A write failure means the client closed the stream.
/// Every other request is answered at once.
struct SlowProvider {
    addr: SocketAddr,
    finish: Arc<AtomicBool>,
    closed_early: Arc<AtomicBool>,
    requests: Arc<Mutex<usize>>,
    shutdown: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl SlowProvider {
    fn start(slow: usize) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind slow provider");
        let addr = listener.local_addr().expect("slow provider addr");
        let finish = Arc::new(AtomicBool::new(false));
        let closed_early = Arc::new(AtomicBool::new(false));
        let requests = Arc::new(Mutex::new(0usize));
        let shutdown = Arc::new(AtomicBool::new(false));
        let (finish_t, closed_t, requests_t, shutdown_t) = (
            Arc::clone(&finish),
            Arc::clone(&closed_early),
            Arc::clone(&requests),
            Arc::clone(&shutdown),
        );
        let handle = thread::spawn(move || {
            for incoming in listener.incoming() {
                if shutdown_t.load(Ordering::SeqCst) {
                    break;
                }
                let Ok(mut stream) = incoming else { continue };
                let mut reader = BufReader::new(stream.try_clone().expect("clone"));
                let mut content_length = 0usize;
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                        break;
                    }
                    if let Some((name, value)) = line.split_once(':')
                        && name.eq_ignore_ascii_case("content-length")
                    {
                        content_length = value.trim().parse().unwrap_or(0);
                    }
                }
                let mut body = vec![0u8; content_length];
                if reader.read_exact(&mut body).is_err() {
                    continue;
                }
                let index = {
                    let mut count = requests_t.lock().expect("requests");
                    *count += 1;
                    *count - 1
                };
                let turn = if String::from_utf8_lossy(&body).contains(r#""role":"tool""#) {
                    CITATION_TURN
                } else {
                    TOOL_TURN
                };
                let _ = stream.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
                );
                let mut send = |data: &[u8]| {
                    stream
                        .write_all(format!("{:x}\r\n", data.len()).as_bytes())
                        .and_then(|()| stream.write_all(data))
                        .and_then(|()| stream.write_all(b"\r\n"))
                        .and_then(|()| stream.flush())
                };
                if index == slow {
                    let _ = send(SLOW_USAGE);
                    let deadline = Instant::now() + Duration::from_secs(20);
                    while !finish_t.load(Ordering::SeqCst) && Instant::now() < deadline {
                        if send(b": keepalive\n\n").is_err() {
                            closed_t.store(true, Ordering::SeqCst);
                            break;
                        }
                        thread::sleep(Duration::from_millis(50));
                    }
                }
                let _ = send(turn);
                let _ = stream.write_all(b"0\r\n\r\n");
            }
        });
        Self {
            addr,
            finish,
            closed_early,
            requests,
            shutdown,
            handle: Some(handle),
        }
    }

    fn request_count(&self) -> usize {
        *self.requests.lock().expect("requests")
    }
}

impl Drop for SlowProvider {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        self.finish.store(true, Ordering::SeqCst);
        let _ = std::net::TcpStream::connect(self.addr);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

/// Applies `control` while provider request `slow` streams: `pause`, `stop`,
/// `cancel`, `emergency`, or `none` (negative control).
fn control_cancels_provider_call(slow: usize, control: &str) {
    let dir = tempfile::tempdir().expect("tempdir");
    let db = dir.path().join("inflight.sqlite");
    let root = dir.path().join(PROJECT);
    fs::create_dir_all(&root).expect("root");
    copy_fixture_project("project-a", &root);
    let token_file = dir.path().join("enroll.token");
    fs::write(&token_file, ENROLL_TOKEN).expect("token file");
    let stop_file = dir.path().join("service.stop");
    let provider = SlowProvider::start(slow);
    let mut srv = spawn_api_serve(
        &db,
        &root,
        20,
        &stop_file,
        &dir.path().join("audit.db"),
        &token_file,
        &format!("http://127.0.0.1:{}", provider.addr.port()),
        true,
        true,
    );
    let address = srv.address;
    let (cookie, csrf) = enroll(address, ENROLL_TOKEN);
    let post = |path: &str, body: &str| post_with_session(address, path, &cookie, &csrf, body);
    let submit = json!({"task_id": TASK, "goal": GOAL}).to_string();
    assert_eq!(post("/api/v1/projects/project-a/tasks", &submit).0, 201);
    let deadline = Instant::now() + Duration::from_secs(30);
    while provider.request_count() <= slow {
        assert!(Instant::now() < deadline, "provider call {slow} never sent");
        thread::sleep(Duration::from_millis(10));
    }
    let detail_path = "/api/v1/projects/project-a/tasks/task-1";
    let control_path = "/api/v1/projects/project-a/tasks/task-1/control";
    let control_task = |action: &str| {
        let (_, detail) = get_json(address, detail_path, &cookie);
        let body = json!({"action": action, "expected_version": detail["task"]["version"]});
        let (status, value) = post(control_path, &body.to_string());
        assert_eq!(status, 200, "{action}: {value}");
    };
    match control {
        // Long enough for several signal checks on a running claim.
        "none" => {
            thread::sleep(Duration::from_millis(600));
            provider.finish.store(true, Ordering::SeqCst);
        }
        "emergency" => {
            let (status, value) = post("/api/v1/emergency-stop", "{}");
            assert_eq!(status, 200, "{value}");
        }
        action => control_task(action),
    }
    if control != "none" {
        let deadline = Instant::now() + Duration::from_secs(5);
        while !provider.closed_early.load(Ordering::SeqCst) {
            assert!(
                Instant::now() < deadline,
                "{control}: the in-flight provider call was not cancelled"
            );
            thread::sleep(Duration::from_millis(10));
        }
    }

    let next_ran = |lines: &mut Vec<String>| -> Value {
        loop {
            let line = srv
                .rx
                .recv_timeout(Duration::from_secs(30))
                .expect("tick line");
            lines.push(line.clone());
            let tick: Value = serde_json::from_str(&line).expect("tick JSON");
            assert_ne!(tick["kind"], "error", "{tick}");
            if tick["kind"] == "ran" {
                return tick["runner"].clone();
            }
        }
    };
    let ran = next_ran(&mut srv.stdout_lines);
    let count = |sql: &str| -> i64 {
        rusqlite::Connection::open(&db)
            .expect("open db")
            .query_row(sql, [], |row| row.get(0))
            .expect("count")
    };
    let dispatched = "SELECT COUNT(*) FROM events WHERE type = 'effect_dispatched'";
    let usage = "SELECT COUNT(*) FROM events WHERE type = 'cost_evidence_recorded'";
    if control == "none" {
        assert_eq!(ran["outcome"], "completed", "{ran}");
        assert!(!provider.closed_early.load(Ordering::SeqCst));
        assert_eq!(count(usage), 1, "the completed slow turn records its usage");
    } else {
        let (status, reason) = match control {
            "pause" => ("paused", "lease_lost"),
            "stop" => ("stopped", "lease_lost"),
            "cancel" => ("cancelled", "lease_lost"),
            _ => ("blocked", "emergency_stop_active"),
        };
        assert_eq!(ran["outcome"], "failed", "{ran}");
        assert_eq!(ran["status"], status, "{ran}");
        assert_eq!(ran["reason"], reason, "{ran}");
        assert_eq!(ran["answer"], Value::Null, "{ran}");
        assert_eq!(ran["provider_turns"], slow + 1, "{ran}");
        assert!(ran.get("usage_unrecorded").is_none(), "{ran}");
        let (_, detail) = get_json(address, detail_path, &cookie);
        assert_eq!(detail["task"]["status"], status);
        assert_eq!(provider.request_count(), slow + 1, "no retry");
        assert_eq!(count(dispatched), slow as i64);
        assert_eq!(count("SELECT COUNT(*) FROM failover_decisions"), 0);
        assert_eq!(count("SELECT COUNT(*) FROM circuit_breaker_state"), 0);
        // The cancelled turn reported usage; it stays unrecorded.
        assert_eq!(count(usage), 0);
    }
    if control == "emergency" {
        // Authority created in the activation second counts as older than the
        // stop, so the resume waits that second out.
        thread::sleep(Duration::from_millis(1_100));
        let release = json!({
            "expected_version": 1,
            "selected": [{"project_id": "project-a", "task_id": "task-1"}],
        });
        let (status, value) = post("/api/v1/emergency-stop/release", &release.to_string());
        assert_eq!(status, 200, "{value}");
    }
    if control == "pause" || control == "emergency" {
        control_task("resume");
        let ran = next_ran(&mut srv.stdout_lines);
        assert_eq!(ran["outcome"], "completed", "{ran}");
        assert_eq!(ran["answer"], ANSWER);
        assert_eq!(count(dispatched), 1, "the read is dispatched exactly once");
    }

    fs::write(&stop_file, b"stop").expect("stop file");
    let summary = read_api_summary(&mut srv.stdout_lines, &srv.rx);
    assert_eq!(summary["stop_reason"], "stop_requested");
    assert!(srv.child.wait().success());
}

#[test]
fn cli_serve_slow_provider_stream_completes_without_a_control() {
    control_cancels_provider_call(0, "none");
    control_cancels_provider_call(1, "none");
}

#[test]
fn cli_serve_pause_cancels_the_tool_turn_and_resumes() {
    control_cancels_provider_call(0, "pause");
}

#[test]
fn cli_serve_pause_cancels_the_continuation_and_resumes() {
    control_cancels_provider_call(1, "pause");
}

#[test]
fn cli_serve_stop_cancels_the_provider_call() {
    control_cancels_provider_call(0, "stop");
}

#[test]
fn cli_serve_cancel_cancels_the_continuation_call() {
    control_cancels_provider_call(1, "cancel");
}

#[test]
fn cli_serve_emergency_stop_cancels_the_tool_turn() {
    control_cancels_provider_call(0, "emergency");
}

#[test]
fn cli_serve_emergency_stop_cancels_the_continuation_call() {
    control_cancels_provider_call(1, "emergency");
}

/// Real processes over the durable session store: pairing survives a restart,
/// other sites get no CSRF token, the operator CLI revokes a running device,
/// an idle session ends, and only hashes reach the file.
#[test]
fn cli_serve_paired_device_survives_restart_until_revoked_or_idle() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db = dir.path().join("paired.sqlite");
    let root = dir.path().join(PROJECT);
    fs::create_dir_all(&root).expect("root");
    copy_fixture_project("project-a", &root);
    let token_file = dir.path().join("enroll.token");
    fs::write(&token_file, ENROLL_TOKEN).expect("token file");
    let audit_db = dir.path().join("audit.db");
    let stop_file = dir.path().join("service.stop");
    let session_store = dir.path().join("paired.sqlite.sessions");
    let spawn = || {
        spawn_api_serve(
            &db,
            &root,
            20,
            &stop_file,
            &audit_db,
            &token_file,
            "http://127.0.0.1:9",
            false,
            true,
        )
    };
    let stop = |mut srv: ApiServe| {
        fs::write(&stop_file, b"stop").expect("stop file");
        assert!(srv.child.wait().success());
        fs::remove_file(&stop_file).expect("remove stop file");
    };
    let recover = |address: SocketAddr, cookie: &str, site: &str| {
        let (status, _, body) = raw_http(
            address,
            &format!(
                "GET /api/v1/auth/session HTTP/1.1\r\nHost: localhost\r\nSec-Fetch-Site: {site}\r\nCookie: impkeeper_session={cookie}\r\nConnection: close\r\n\r\n"
            ),
        );
        (status, body)
    };
    let devices = |args: &[&str]| {
        let output = Command::new(env!("CARGO_BIN_EXE_impkeeper"))
            .arg("enrollment")
            .args(args)
            .arg("--session-store")
            .arg(&session_store)
            .output()
            .expect("enrollment command");
        assert!(output.status.success(), "{args:?}");
        String::from_utf8(output.stdout).expect("utf8")
    };

    let srv = spawn();
    let (first, csrf) = enroll(srv.address, ENROLL_TOKEN);
    stop(srv);

    let srv = spawn();
    let (status, body) = recover(srv.address, &first, "same-origin");
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap()["csrf_token"],
        csrf
    );
    for site in ["cross-site", "same-site", "none"] {
        let (status, body) = recover(srv.address, &first, site);
        assert_eq!(status, 403, "{site}");
        assert!(!body.contains(&csrf), "{site}");
    }
    // Revoked by the operator while the service runs.
    let listed = devices(&["devices"]);
    assert!(!listed.contains(&first), "{listed}");
    let id = serde_json::from_str::<Value>(&listed).unwrap()["devices"][0]["session_id"]
        .as_str()
        .unwrap()
        .to_string();
    devices(&["revoke", "--session", &id]);
    assert_eq!(recover(srv.address, &first, "same-origin").0, 401);
    stop(srv);
    let srv = spawn();
    assert_eq!(recover(srv.address, &first, "same-origin").0, 401);
    stop(srv);

    // Idle expiry: a fresh pairing, then 30 unused days.
    let second_token = "second-enrollment-token-0123456789";
    fs::write(&token_file, second_token).expect("token file");
    let srv = spawn();
    let (second, _) = enroll(srv.address, second_token);
    assert_eq!(recover(srv.address, &second, "same-origin").0, 200);
    rusqlite::Connection::open(&session_store)
        .unwrap()
        .execute(
            "UPDATE device_sessions SET expires_at = expires_at - 30 * 24 * 60 * 60 - 120
             WHERE revoked = 0",
            [],
        )
        .unwrap();
    assert_eq!(recover(srv.address, &second, "same-origin").0, 401);
    stop(srv);

    let bytes = fs::read(&session_store).expect("session store");
    for secret in [first.as_str(), second.as_str(), ENROLL_TOKEN, second_token] {
        assert!(!bytes.windows(secret.len()).any(|w| w == secret.as_bytes()));
    }
}
