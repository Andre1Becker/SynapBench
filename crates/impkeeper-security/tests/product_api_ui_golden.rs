//! Golden product API HTTP and SSE wire responses produced by the real
//! WP02/WP13 remote boundary over the durable SQLite product data source,
//! shared with the WP12 live UI contract tests. The UI parsers must accept
//! every response shape the server emits; run with `UPDATE_LIVE_GOLDEN=1` to
//! regenerate after an intentional contract change:
//!
//! `UPDATE_LIVE_GOLDEN=1 cargo test -p impkeeper-security --test product_api_ui_golden`

#![recursion_limit = "256"]

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use impkeeper_core::clock::{Clock, FixedClock};
use impkeeper_core::cursor::encode_cursor;
use impkeeper_core::event::{EventType, NewEvent};
use impkeeper_core::ids::DeterministicRandom;
use impkeeper_core::redaction::Redactor;
use impkeeper_core::task::TaskStatus;
use impkeeper_security::approvals::{ApprovalScope, ApprovalStore};
use impkeeper_security::audit::AuditLog;
use impkeeper_security::policy::RiskTier;
use impkeeper_security::product_api::{
    ApprovalStoreSource, ProductControlSource, ProductDataError, ProductDataSource, ProductReplay,
    ProductTask, StorageProductControl, StorageProductData,
};
use impkeeper_security::remote::{
    BindMode, RemoteConfig, RunningServer, start_server_with_product_api,
    start_server_with_product_data,
};
use impkeeper_storage::{Database, Transition};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const PROJECT: &str = "golden-project";
const TASK: &str = "task-alpha";
const NOW: i64 = 1_767_225_600;
const ENROLL_TOKEN: &str = "golden-enrollment-token-0123456789";
const WRITE_ENROLL_TOKEN: &str = "golden-write-enrollment-token-0123456789";
const ORIGIN: &str = "http://127.0.0.1:4173";
const GOLDEN_NAME: &str = "live-api-rust-golden.json";

fn golden_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../ui/packages/design-system/tests/fixtures")
        .join(GOLDEN_NAME)
}

struct SharedClock(Arc<FixedClock>);

impl Clock for SharedClock {
    fn now_unix_seconds(&self) -> i64 {
        self.0.now_unix_seconds()
    }
}

struct UnavailableSource;

impl ProductDataSource for UnavailableSource {
    fn list_tasks(&self, _project_id: &str) -> Result<Vec<ProductTask>, ProductDataError> {
        Err(ProductDataError::Unavailable)
    }

    fn get_task(&self, _project_id: &str, _task_id: &str) -> Result<ProductTask, ProductDataError> {
        Err(ProductDataError::Unavailable)
    }

    fn replay_events(
        &self,
        _project_id: &str,
        _task_id: &str,
        _cursor: Option<&str>,
    ) -> Result<ProductReplay, ProductDataError> {
        Err(ProductDataError::Unavailable)
    }
}

struct RawResponse {
    status: u16,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

fn parse_head(head: &str) -> (u16, HashMap<String, String>) {
    let mut lines = head.split("\r\n");
    let status = lines
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .expect("status line");
    let mut headers = HashMap::new();
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_string());
        }
    }
    (status, headers)
}

fn send(addr: SocketAddr, raw: &str) -> String {
    let mut stream = TcpStream::connect(addr).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("timeout");
    stream.write_all(raw.as_bytes()).expect("write");
    stream.flush().expect("flush");
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => buffer.extend_from_slice(&chunk[..n]),
            Err(_) => break,
        }
    }
    String::from_utf8_lossy(&buffer).to_string()
}

fn request_with(addr: SocketAddr, head: &str) -> RawResponse {
    let raw = format!("{head}Host: 127.0.0.1\r\nConnection: close\r\n\r\n");
    let text = send(addr, &raw);
    let (head, body) = text.split_once("\r\n\r\n").expect("http response");
    let (status, headers) = parse_head(head);
    RawResponse {
        status,
        headers,
        body: body.as_bytes().to_vec(),
    }
}

fn get(addr: SocketAddr, path: &str, cookie: Option<&str>, csrf: Option<&str>) -> RawResponse {
    let mut head = format!("GET {path} HTTP/1.1\r\n");
    if let Some(cookie) = cookie {
        head.push_str(&format!("Cookie: {cookie}\r\n"));
    }
    if let Some(csrf) = csrf {
        head.push_str(&format!("Origin: {ORIGIN}\r\nX-CSRF-Token: {csrf}\r\n"));
    }
    request_with(addr, &head)
}

fn json_body(response: &RawResponse) -> Value {
    serde_json::from_slice(&response.body).expect("json body")
}

fn response_record(response: &RawResponse) -> Value {
    json!({
        "status": response.status,
        "body": json_body(response),
        "content_type": response.headers.get("content-type").cloned().unwrap_or_default(),
    })
}

/// Browser-shaped state-changing request: allowlisted `Origin`, the session
/// `X-CSRF-Token` header and an exact JSON body.
fn post_json(
    addr: SocketAddr,
    path: &str,
    cookie: Option<&str>,
    csrf: Option<&str>,
    body: &str,
) -> RawResponse {
    let mut head = format!("POST {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n");
    if let Some(cookie) = cookie {
        head.push_str(&format!("Cookie: {cookie}\r\n"));
    }
    head.push_str(&format!(
        "Origin: {ORIGIN}\r\nContent-Type: application/json\r\n"
    ));
    if let Some(csrf) = csrf {
        head.push_str(&format!("X-CSRF-Token: {csrf}\r\n"));
    }
    head.push_str(&format!(
        "Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    ));
    let text = send(addr, &head);
    let (head, body) = text.split_once("\r\n\r\n").expect("http response");
    let (status, headers) = parse_head(head);
    RawResponse {
        status,
        headers,
        body: body.as_bytes().to_vec(),
    }
}

fn stream_frames(addr: SocketAddr, path: &str, cookie: &str, csrf: &str, want: usize) -> String {
    let mut stream = TcpStream::connect(addr).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("timeout");
    // Browser-shaped same-origin stream: no Origin header (browsers omit it
    // on same-origin GET), Sec-Fetch-Site: same-origin and the CSRF token.
    let raw = format!(
        "GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nCookie: {cookie}\r\nSec-Fetch-Site: same-origin\r\nX-CSRF-Token: {csrf}\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(raw.as_bytes()).expect("write");
    stream.flush().expect("flush");
    let mut text = String::new();
    let mut chunk = [0u8; 4096];
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => text.push_str(&String::from_utf8_lossy(&chunk[..n])),
            Err(_) => break,
        }
        let ready = text
            .split_once("\r\n\r\n")
            .is_some_and(|(_, body)| body.matches("\n\n").count() >= want);
        if ready {
            break;
        }
    }
    let (head, body) = text.split_once("\r\n\r\n").expect("stream response");
    let (status, headers) = parse_head(head);
    assert_eq!(status, 200, "stream status");
    assert_eq!(
        headers.get("content-type").map(String::as_str),
        Some("text/event-stream")
    );
    body.to_string()
}

fn start_product_server(
    clock: Arc<dyn Clock>,
    product: Arc<dyn ProductDataSource>,
    audit_dir: &std::path::Path,
) -> RunningServer {
    let audit = Arc::new(AuditLog::open(&audit_dir.join("audit.db"), Arc::clone(&clock)).unwrap());
    let config = RemoteConfig {
        mode: Some(BindMode::Loopback),
        bind_addr: Some("127.0.0.1:0".parse().unwrap()),
        tls: None,
        trusted_proxies: vec![],
        allowed_hosts: vec![],
        allowed_origins: vec![ORIGIN.into()],
        allowed_projects: vec![PROJECT.into()],
        product_read_only: true,
        socket_path: None,
        allow_wildcard_with_tls: false,
    };
    start_server_with_product_data(
        config,
        clock,
        audit,
        Redactor::empty(),
        ENROLL_TOKEN.into(),
        product,
        None,
        None,
    )
    .unwrap()
}

fn enroll(addr: SocketAddr) -> (String, String) {
    enroll_with_token(addr, ENROLL_TOKEN)
}

fn enroll_with_token(addr: SocketAddr, token: &str) -> (String, String) {
    let raw = format!(
        "POST /api/v1/auth/enroll HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Enrollment-Token: {token}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    );
    let text = send(addr, &raw);
    let (head, body) = text.split_once("\r\n\r\n").expect("enroll response");
    let (status, headers) = parse_head(head);
    assert_eq!(status, 200, "enroll status");
    let set_cookie = headers.get("set-cookie").expect("set-cookie");
    let cookie = set_cookie.split(';').next().unwrap().to_string();
    let value: Value = serde_json::from_str(body).expect("enroll json");
    let csrf = value["csrf_token"]
        .as_str()
        .expect("csrf token")
        .to_string();
    (cookie, csrf)
}

const EXTENSION_MANIFEST: &str =
    include_str!("../../../fixtures/extensions/local_skill/manifest.json");

fn golden_permission_digest() -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"synapbench-extension-permissions-v1\n");
    for line in [
        "credential\0docs-token",
        "permission\0file_read\0reports/test-report.json",
        "tool\0read_test_report",
    ] {
        hasher.update(line.as_bytes());
        hasher.update(b"\n");
    }
    hex::encode(hasher.finalize())
}

/// Seeds one reviewed and project-activated extension install plus one global
/// metadata-only install for the contract-version-13 extensions listing. The
/// instruction bodies carry canaries that must never appear in the wire
/// response.
fn seed_golden_extensions(db_path: &std::path::Path) -> Result<(), Box<dyn std::error::Error>> {
    let conn = rusqlite::Connection::open(db_path)?;
    let digest = golden_permission_digest();
    let insert = |scope: &str,
                  project: &str,
                  id: &str,
                  version: &str,
                  manifest: &str,
                  body: &str|
     -> Result<i64, rusqlite::Error> {
        conn.execute(
            "INSERT INTO extension_installs
                (install_scope, project_id, extension_id, version, extension_type,
                 integrity_digest, permission_digest, origin_kind, state, manifest_json,
                 instruction_body, file_count, installed_by, installed_at)
             VALUES (?1, ?2, ?3, ?4, 'skill', ?5, ?6, 'local_directory', 'installed_disabled',
                     ?7, ?8, 1, 'operator', ?9)",
            rusqlite::params![
                scope,
                project,
                id,
                version,
                "b".repeat(64),
                digest,
                manifest,
                body,
                NOW,
            ],
        )?;
        Ok(conn.last_insert_rowid())
    };
    let project_seq = insert(
        "project",
        PROJECT,
        "release-notes",
        "1.0.0",
        EXTENSION_MANIFEST,
        "GOLDEN_BODY_CANARY_DO_NOT_SHIP",
    )?;
    let global_manifest = EXTENSION_MANIFEST.replace("\"1.0.0\"", "\"2.0.0\"");
    insert(
        "global",
        "",
        "release-notes",
        "2.0.0",
        &global_manifest,
        "GOLDEN_GLOBAL_CANARY_DO_NOT_SHIP",
    )?;
    conn.execute(
        "INSERT INTO extension_reviews
            (project_id, install_seq, permission_digest, approval_ref, reviewed_by, reviewed_at)
         VALUES (?1, ?2, ?3, 'approval-golden-extension-ref', 'owner', ?4)",
        rusqlite::params![PROJECT, project_seq, digest, NOW],
    )?;
    conn.execute(
        "INSERT INTO extension_activations
            (project_id, install_seq, scope_kind, scope_id, state, approval_ref,
             updated_by, created_at, updated_at)
         VALUES (?1, ?2, 'project', ?1, 'active', 'approval-golden-extension-ref',
                 'owner', ?3, ?3)",
        rusqlite::params![PROJECT, project_seq, NOW],
    )?;
    Ok(())
}

/// Real write-route wire responses from a durable WP02 loopback product server
/// with both the product data and product control sources.
fn generate_write(clock: &Arc<FixedClock>) -> Result<Value, Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let db_path = dir.path().join("product-write.sqlite");
    let mut random = DeterministicRandom::new(17);
    let redactor = Redactor::empty();
    let mut writer = Database::open_migrated(&db_path, clock.as_ref(), &mut random)?;
    writer.create_task(PROJECT, TASK, clock.as_ref(), &redactor)?;
    seed_golden_extensions(&db_path)?;
    let read_db = Database::open_migrated(&db_path, clock.as_ref(), &mut random)?;
    let control_db = Database::open_migrated(&db_path, clock.as_ref(), &mut random)?;
    let clock_dyn: Arc<dyn Clock> = Arc::new(SharedClock(Arc::clone(clock)));
    let audit_dir = tempfile::tempdir()?;
    let audit = Arc::new(AuditLog::open(
        &audit_dir.path().join("audit.db"),
        Arc::clone(&clock_dyn),
    )?);
    let product: Arc<dyn ProductDataSource> = Arc::new(StorageProductData::new(read_db));
    // Pending approvals in the project for the real inbox, decision and
    // route-scope pin-approval routes: one to approve, one to deny, one for a
    // scope mismatch and and one already past
    // its expiry at the fixed fixture clock instant. The shared store is
    // durable over the fixture database, so the ADR 0160 watermark gate reads
    // the stop state from the same database and a contract-version-9 pin
    // change consumes the exact one-time approval.
    let approval_store = Arc::new(ApprovalStore::open_durable(
        &db_path,
        Box::new(SharedClock(Arc::clone(clock))),
        Redactor::empty(),
    )?);
    let approval_scope = |task_id: &str,
                          tool: &str,
                          operation: &str,
                          target: &str,
                          parameters: Value,
                          credential_scope: &[&str],
                          risk: RiskTier| ApprovalScope {
        project_id: PROJECT.to_string(),
        task_id: task_id.to_string(),
        tool: tool.to_string(),
        operation: operation.to_string(),
        target: target.to_string(),
        parameters,
        credential_scope: credential_scope
            .iter()
            .map(|item| (*item).to_string())
            .collect(),
        risk,
    };
    let approve_scope = approval_scope(
        "task-alpha",
        "filesystem",
        "write_file",
        "src/report.txt",
        json!({ "path": "src/report.txt", "mode": "append" }),
        &["workspace-files"],
        RiskTier::R2Modify,
    );
    let approve_hash = approve_scope.request_hash();
    let approve_id = approval_store.submit(approve_scope.clone(), Some(NOW + 3600), false)?;
    let deny_scope = approval_scope(
        "task-beta",
        "shell",
        "run_command",
        "tests/unit",
        json!({ "command": "cargo test --locked", "cwd": "ui" }),
        &["provider-key", "workspace-files"],
        RiskTier::R3Sensitive,
    );
    let deny_hash = deny_scope.request_hash();
    let deny_id = approval_store.submit(deny_scope.clone(), None, true)?;
    let mismatch_scope = approval_scope(
        "task-alpha",
        "filesystem",
        "write_file",
        "src/config.js",
        json!({ "path": "src/config.js", "line": 1 }),
        &[],
        RiskTier::R1Low,
    );
    let mismatch_id = approval_store.submit(mismatch_scope.clone(), Some(NOW + 7200), false)?;
    let expired_scope = approval_scope(
        "task-alpha",
        "filesystem",
        "write_file",
        "src/expired.txt",
        json!({ "path": "src/expired.txt" }),
        &[],
        RiskTier::R0Observe,
    );
    let expired_hash = expired_scope.request_hash();
    let expired_id = approval_store.submit(expired_scope.clone(), Some(NOW), false)?;
    // The control bridge shares the same durable approval store so a
    // contract-version-9 pin change consumes the exact one-time approval.
    let control: Arc<dyn ProductControlSource> = Arc::new(
        StorageProductControl::new(control_db, Arc::clone(&clock_dyn), redactor)
            .with_approvals(Arc::clone(&approval_store)),
    );
    let config = RemoteConfig {
        mode: Some(BindMode::Loopback),
        bind_addr: Some("127.0.0.1:0".parse()?),
        tls: None,
        trusted_proxies: vec![],
        allowed_hosts: vec![],
        allowed_origins: vec![ORIGIN.into()],
        allowed_projects: vec![PROJECT.into()],
        product_read_only: false,
        socket_path: None,
        allow_wildcard_with_tls: false,
    };
    let server = start_server_with_product_api(
        config,
        Arc::clone(&clock_dyn),
        audit,
        Redactor::empty(),
        WRITE_ENROLL_TOKEN.into(),
        product,
        Some(control),
        Some(Arc::new(ApprovalStoreSource::new(Arc::clone(
            &approval_store,
        )))),
        None,
        None,
    )?;
    let addr = server.address().expect("tcp address");
    let (cookie, csrf) = enroll_with_token(addr, WRITE_ENROLL_TOKEN);
    let submit_path = format!("/api/v1/projects/{PROJECT}/tasks");
    let submit_bad_csrf = post_json(
        addr,
        &submit_path,
        Some(&cookie),
        Some("wrong-csrf-token"),
        r#"{"task_id":"task-epsilon","goal":"wrong csrf goal"}"#,
    );
    assert_eq!(submit_bad_csrf.status, 403, "wrong csrf token");
    let submit_invalid = post_json(
        addr,
        &submit_path,
        Some(&cookie),
        Some(&csrf),
        r#"{"task_id":"bad id","goal":"valid goal"}"#,
    );
    assert_eq!(submit_invalid.status, 400, "invalid task id");
    let submit_missing_goal = post_json(
        addr,
        &submit_path,
        Some(&cookie),
        Some(&csrf),
        r#"{"task_id":"task-zeta"}"#,
    );
    assert_eq!(submit_missing_goal.status, 400, "missing goal");
    let submit_invalid_goal = post_json(
        addr,
        &submit_path,
        Some(&cookie),
        Some(&csrf),
        r#"{"task_id":"task-zeta","goal":"line\nbreak"}"#,
    );
    assert_eq!(submit_invalid_goal.status, 400, "control-character goal");
    let submit_duplicate = post_json(
        addr,
        &submit_path,
        Some(&cookie),
        Some(&csrf),
        &format!(r#"{{"task_id":"{TASK}","goal":"duplicate goal"}}"#),
    );
    assert_eq!(submit_duplicate.status, 409, "duplicate task id");
    let submit_created = post_json(
        addr,
        &submit_path,
        Some(&cookie),
        Some(&csrf),
        r#"{"task_id":"task-gamma","goal":"summarize the fixture report"}"#,
    );
    assert_eq!(submit_created.status, 201, "task created");
    let submit_unauthenticated = post_json(
        addr,
        &submit_path,
        None,
        None,
        r#"{"task_id":"task-delta","goal":"unauthenticated goal"}"#,
    );
    assert_eq!(submit_unauthenticated.status, 401, "unauthenticated submit");

    let control_path = |task: &str| format!("/api/v1/projects/{PROJECT}/tasks/{task}/control");
    let control_invalid_body = post_json(
        addr,
        &control_path("task-gamma"),
        Some(&cookie),
        Some(&csrf),
        r#"{"action":"resume","expected_version":0}"#,
    );
    assert_eq!(control_invalid_body.status, 400, "control invalid body");
    let control_not_found = post_json(
        addr,
        &control_path("task-missing"),
        Some(&cookie),
        Some(&csrf),
        r#"{"action":"stop","expected_version":2}"#,
    );
    assert_eq!(control_not_found.status, 404, "control not found");
    // Checkpoint-less pause at the retained step-0 checkpoint. The task is
    // cancelled afterwards so later emergency-stop goldens do not list it.
    let pause_created = post_json(
        addr,
        &submit_path,
        Some(&cookie),
        Some(&csrf),
        r#"{"task_id":"task-zeta","goal":"pause the fixture report"}"#,
    );
    assert_eq!(pause_created.status, 201, "pause task created");
    let control_pause = post_json(
        addr,
        &control_path("task-zeta"),
        Some(&cookie),
        Some(&csrf),
        r#"{"action":"pause","expected_version":2}"#,
    );
    assert_eq!(control_pause.status, 200, "control pause");
    let pause_cancelled = post_json(
        addr,
        &control_path("task-zeta"),
        Some(&cookie),
        Some(&csrf),
        r#"{"action":"cancel","expected_version":3}"#,
    );
    assert_eq!(pause_cancelled.status, 200, "pause task cancelled");
    // The goal-bearing `task-gamma` is queued at version 2 with a retained
    // step-0 checkpoint: stop, resume, stale stop, cancel and a terminal
    // cancel refusal in that order.
    let control_stop = post_json(
        addr,
        &control_path("task-gamma"),
        Some(&cookie),
        Some(&csrf),
        r#"{"action":"stop","expected_version":2}"#,
    );
    assert_eq!(control_stop.status, 200, "control stop");
    let control_resume = post_json(
        addr,
        &control_path("task-gamma"),
        Some(&cookie),
        Some(&csrf),
        r#"{"action":"resume","expected_version":3}"#,
    );
    assert_eq!(control_resume.status, 200, "control resume");
    let control_version_conflict = post_json(
        addr,
        &control_path("task-gamma"),
        Some(&cookie),
        Some(&csrf),
        r#"{"action":"stop","expected_version":3}"#,
    );
    assert_eq!(
        control_version_conflict.status, 409,
        "control version conflict"
    );
    let control_cancel = post_json(
        addr,
        &control_path("task-gamma"),
        Some(&cookie),
        Some(&csrf),
        r#"{"action":"cancel","expected_version":4}"#,
    );
    assert_eq!(control_cancel.status, 200, "control cancel");
    let control_invalid_transition = post_json(
        addr,
        &control_path("task-gamma"),
        Some(&cookie),
        Some(&csrf),
        r#"{"action":"cancel","expected_version":5}"#,
    );
    assert_eq!(
        control_invalid_transition.status, 409,
        "control invalid transition"
    );
    // The goal-less seeded task has no retained checkpoint: stop succeeds and
    // a resume is refused with `missing_checkpoint`.
    let goal_less_stop = post_json(
        addr,
        &control_path(TASK),
        Some(&cookie),
        Some(&csrf),
        r#"{"action":"stop","expected_version":1}"#,
    );
    assert_eq!(goal_less_stop.status, 200, "goal-less control stop");
    let control_missing_checkpoint = post_json(
        addr,
        &control_path(TASK),
        Some(&cookie),
        Some(&csrf),
        r#"{"action":"resume","expected_version":2}"#,
    );
    assert_eq!(
        control_missing_checkpoint.status, 409,
        "control missing checkpoint"
    );
    // Contrast task: a goal-bearing task `task-omega` submitted for steering
    // (queued at version 2 with step 0), then steered with the step from its
    // summary and refused with a stale expected version, an explicit `null`
    // note and an unknown task. `task-gamma` is cancelled (terminal) here.
    let steer_submit = post_json(
        addr,
        &submit_path,
        Some(&cookie),
        Some(&csrf),
        r#"{"task_id":"task-omega","goal":"steer the fixture task"}"#,
    );
    assert_eq!(steer_submit.status, 201, "steer contrast task created");
    let steer_submit_body = json_body(&steer_submit);
    let steer_from_step = steer_submit_body["task"]["step"]
        .as_i64()
        .expect("steer task step");
    let steer_version = steer_submit_body["task"]["version"]
        .as_u64()
        .expect("steer task version") as u32;
    let steer_path = |task: &str| format!("/api/v1/projects/{PROJECT}/tasks/{task}/steer");
    let steer_success_body = json!({
        "expected_version": steer_version,
        "from_step": steer_from_step,
        "invalidated_steps": [],
        "invalidated_approvals": [],
        "note": "focus on the verified report",
    })
    .to_string();
    let steer_success = post_json(
        addr,
        &steer_path("task-omega"),
        Some(&cookie),
        Some(&csrf),
        &steer_success_body,
    );
    assert_eq!(steer_success.status, 200, "steer success");
    let steer_success_value = json_body(&steer_success);
    assert_eq!(
        steer_success_value["task"]["version"],
        json!(steer_version + 1),
        "steer increments the task version"
    );
    assert_eq!(
        steer_success_value["task"]["task_id"],
        json!("task-omega"),
        "steer echoes the task id"
    );
    let steer_version_conflict = post_json(
        addr,
        &steer_path("task-omega"),
        Some(&cookie),
        Some(&csrf),
        &steer_success_body,
    );
    assert_eq!(steer_version_conflict.status, 409, "steer version conflict");
    let steer_invalid_transition_body = json!({
        "expected_version": 5,
        "from_step": 0,
        "invalidated_steps": [],
        "invalidated_approvals": [],
        "note": "steer a cancelled task",
    })
    .to_string();
    let steer_invalid_transition = post_json(
        addr,
        &steer_path("task-gamma"),
        Some(&cookie),
        Some(&csrf),
        &steer_invalid_transition_body,
    );
    assert_eq!(
        steer_invalid_transition.status, 409,
        "steer invalid transition"
    );
    let steer_invalid_body_payload = json!({
        "expected_version": steer_version + 1,
        "from_step": 0,
        "invalidated_steps": [],
        "invalidated_approvals": [],
        "note": null,
    })
    .to_string();
    let steer_invalid_body = post_json(
        addr,
        &steer_path("task-omega"),
        Some(&cookie),
        Some(&csrf),
        &steer_invalid_body_payload,
    );
    assert_eq!(steer_invalid_body.status, 400, "steer invalid body");
    let steer_not_found_body = json!({
        "expected_version": 1,
        "from_step": 0,
        "invalidated_steps": [],
        "invalidated_approvals": [],
        "note": "unknown task",
    })
    .to_string();
    let steer_not_found = post_json(
        addr,
        &steer_path("task-missing"),
        Some(&cookie),
        Some(&csrf),
        &steer_not_found_body,
    );
    assert_eq!(steer_not_found.status, 404, "steer not found");
    // Steering invalidation captures: one successful invalidation-only
    // steering (no note key) and the empty-steer, step-below-from-step,
    // duplicate-step, malformed-approval-token and over-bound refusals.
    let steer_invalidated = post_json(
        addr,
        &steer_path("task-omega"),
        Some(&cookie),
        Some(&csrf),
        &json!({
            "expected_version": steer_version + 1,
            "from_step": steer_from_step,
            "invalidated_steps": [steer_from_step],
            "invalidated_approvals": ["approval-1"],
        })
        .to_string(),
    );
    assert_eq!(steer_invalidated.status, 200, "steer invalidated");
    let steer_invalidated_value = json_body(&steer_invalidated);
    assert_eq!(
        steer_invalidated_value["task"]["version"],
        json!(steer_version + 2),
        "invalidated steering increments the task version"
    );
    let steer_empty_invalid_body = post_json(
        addr,
        &steer_path("task-omega"),
        Some(&cookie),
        Some(&csrf),
        &json!({
            "expected_version": steer_version + 2,
            "from_step": steer_from_step,
            "invalidated_steps": [],
            "invalidated_approvals": [],
        })
        .to_string(),
    );
    assert_eq!(
        steer_empty_invalid_body.status, 400,
        "steer empty invalid body"
    );
    let steer_step_below_from_invalid_body = post_json(
        addr,
        &steer_path("task-omega"),
        Some(&cookie),
        Some(&csrf),
        &json!({
            "expected_version": steer_version + 2,
            "from_step": steer_from_step + 1,
            "invalidated_steps": [steer_from_step],
            "invalidated_approvals": [],
        })
        .to_string(),
    );
    assert_eq!(
        steer_step_below_from_invalid_body.status, 400,
        "steer step below from-step invalid body"
    );
    let steer_duplicate_step_invalid_body = post_json(
        addr,
        &steer_path("task-omega"),
        Some(&cookie),
        Some(&csrf),
        &json!({
            "expected_version": steer_version + 2,
            "from_step": steer_from_step,
            "invalidated_steps": [steer_from_step, steer_from_step],
            "invalidated_approvals": [],
        })
        .to_string(),
    );
    assert_eq!(
        steer_duplicate_step_invalid_body.status, 400,
        "steer duplicate step invalid body"
    );
    let steer_invalid_approval_invalid_body = post_json(
        addr,
        &steer_path("task-omega"),
        Some(&cookie),
        Some(&csrf),
        &json!({
            "expected_version": steer_version + 2,
            "from_step": steer_from_step,
            "invalidated_steps": [],
            "invalidated_approvals": ["bad id"],
        })
        .to_string(),
    );
    assert_eq!(
        steer_invalid_approval_invalid_body.status, 400,
        "steer invalid approval invalid body"
    );
    let steer_too_many_steps: Vec<i64> = (0..17).collect();
    let steer_too_many_invalid_body = post_json(
        addr,
        &steer_path("task-omega"),
        Some(&cookie),
        Some(&csrf),
        &json!({
            "expected_version": steer_version + 2,
            "from_step": steer_from_step,
            "invalidated_steps": steer_too_many_steps,
            "invalidated_approvals": [],
        })
        .to_string(),
    );
    assert_eq!(
        steer_too_many_invalid_body.status, 400,
        "steer too many invalid body"
    );
    // Approval inbox and decision routes: list pending approvals, then capture
    // an invalid-query refusal, a scope mismatch, an expired pending approval,
    // an approval, a denial, a decided-approval transition refusal, an unknown
    // approval and an invalid body.
    let approvals_path = format!("/api/v1/projects/{PROJECT}/approvals");
    let decision_path =
        |approval: &str| format!("/api/v1/projects/{PROJECT}/approvals/{approval}/decision");
    let approvals_list_invalid_query =
        get(addr, &format!("{approvals_path}?x=1"), Some(&cookie), None);
    assert_eq!(
        approvals_list_invalid_query.status, 400,
        "approvals invalid query"
    );
    let approvals_list = get(addr, &approvals_path, Some(&cookie), None);
    assert_eq!(approvals_list.status, 200, "approvals list");
    let approvals_list_value = json_body(&approvals_list);
    assert_eq!(
        approvals_list_value["approvals"].as_array().map(Vec::len),
        Some(4),
        "pending approvals listed"
    );
    assert_eq!(
        approvals_list_value["approvals"][0]["approval_id"],
        json!(approve_id)
    );
    assert_eq!(
        approvals_list_value["approvals"][0]["status"],
        json!("pending")
    );
    let approval_decision_invalid_body = post_json(
        addr,
        &decision_path(&approve_id),
        Some(&cookie),
        Some(&csrf),
        r#"{"decision":"approve"}"#,
    );
    assert_eq!(
        approval_decision_invalid_body.status, 400,
        "approval decision invalid body"
    );
    let zeros = "0".repeat(64);
    let approval_decision_scope_mismatch = post_json(
        addr,
        &decision_path(&mismatch_id),
        Some(&cookie),
        Some(&csrf),
        &json!({ "decision": "approve", "expected_scope_hash": zeros }).to_string(),
    );
    assert_eq!(
        approval_decision_scope_mismatch.status, 409,
        "approval decision scope mismatch"
    );
    let approval_decision_expired = post_json(
        addr,
        &decision_path(&expired_id),
        Some(&cookie),
        Some(&csrf),
        &json!({ "decision": "approve", "expected_scope_hash": expired_hash }).to_string(),
    );
    assert_eq!(
        approval_decision_expired.status, 409,
        "approval decision expired"
    );
    let approval_decision_approve = post_json(
        addr,
        &decision_path(&approve_id),
        Some(&cookie),
        Some(&csrf),
        &json!({ "decision": "approve", "expected_scope_hash": approve_hash }).to_string(),
    );
    assert_eq!(
        approval_decision_approve.status, 200,
        "approval decision approve"
    );
    let approved_value = json_body(&approval_decision_approve);
    assert_eq!(approved_value["approval"]["status"], json!("approved"));
    assert_eq!(approved_value["approval"]["decided_at"], json!(NOW));
    assert!(
        approved_value["approval"]["decided_by"]
            .as_str()
            .is_some_and(|actor| actor.starts_with("remote:")),
        "approved decided_by actor"
    );
    let approval_decision_deny = post_json(
        addr,
        &decision_path(&deny_id),
        Some(&cookie),
        Some(&csrf),
        &json!({ "decision": "deny", "expected_scope_hash": deny_hash }).to_string(),
    );
    assert_eq!(approval_decision_deny.status, 200, "approval decision deny");
    let denied_value = json_body(&approval_decision_deny);
    assert_eq!(denied_value["approval"]["status"], json!("denied"));
    assert_eq!(denied_value["approval"]["decided_at"], json!(NOW));
    assert_eq!(denied_value["approval"]["decided_by"], Value::Null);
    let approval_decision_invalid_transition = post_json(
        addr,
        &decision_path(&approve_id),
        Some(&cookie),
        Some(&csrf),
        &json!({ "decision": "deny", "expected_scope_hash": approve_hash }).to_string(),
    );
    assert_eq!(
        approval_decision_invalid_transition.status, 409,
        "approval decision invalid transition"
    );
    let approval_decision_not_found = post_json(
        addr,
        &decision_path("approval-999999"),
        Some(&cookie),
        Some(&csrf),
        &json!({ "decision": "approve", "expected_scope_hash": zeros }).to_string(),
    );
    assert_eq!(
        approval_decision_not_found.status, 404,
        "approval decision not found"
    );
    // Route-scope and pin-approval routes: invalid body, a non-pin set with a
    // listing, a
    // non-pin clear, then the pin-change approval flow (required, pending,
    // identical reuse, invalid body, pending refusal, denied refusal, missing
    // approval, scope mismatch, approved set, consumed approval).
    let route_scope_path = format!("/api/v1/projects/{PROJECT}/route-scope");
    let pin_approval_path = format!("{route_scope_path}/pin-approval");
    let route_scope_invalid = post_json(
        addr,
        &route_scope_path,
        Some(&cookie),
        Some(&csrf),
        &json!({
            "action": "set",
            "scope": "global",
            "scope_ref": PROJECT,
            "route_mode": "automatic",
            "policy": "standard",
            "local_only": false,
        })
        .to_string(),
    );
    assert_eq!(route_scope_invalid.status, 400, "route-scope invalid body");
    let route_scope_set_body = json!({
        "action": "set",
        "scope": "project",
        "scope_ref": PROJECT,
        "route_mode": "automatic",
        "policy": "standard",
        "local_only": false,
        "allowed_providers": ["provider-a", "provider-b"],
        "paid_fallback_authorized": true,
    })
    .to_string();
    let route_scope_set = post_json(
        addr,
        &route_scope_path,
        Some(&cookie),
        Some(&csrf),
        &route_scope_set_body,
    );
    assert_eq!(route_scope_set.status, 200, "route-scope set");
    let route_scope_set_value = json_body(&route_scope_set);
    assert_eq!(
        route_scope_set_value["setting"]["scope"],
        json!("project"),
        "route-scope set echoes scope"
    );
    assert_eq!(
        route_scope_set_value["setting"]["scope_ref"],
        json!(PROJECT),
        "route-scope set echoes scope_ref"
    );
    let route_scope_list = get(addr, &route_scope_path, Some(&cookie), None);
    assert_eq!(route_scope_list.status, 200, "route-scope list");
    let route_scope_list_value = json_body(&route_scope_list);
    assert_eq!(
        route_scope_list_value["settings"].as_array().map(Vec::len),
        Some(1),
        "route-scope listing holds the set row"
    );
    let route_scope_clear = post_json(
        addr,
        &route_scope_path,
        Some(&cookie),
        Some(&csrf),
        &json!({ "action": "clear", "scope": "project", "scope_ref": PROJECT }).to_string(),
    );
    assert_eq!(route_scope_clear.status, 200, "route-scope clear");
    let route_scope_clear_value = json_body(&route_scope_clear);
    assert_eq!(
        route_scope_clear_value["setting"]["scope_ref"],
        json!(PROJECT),
        "route-scope clear returns the removed row"
    );
    let pinned_set_body = |approval_id: Option<&str>| {
        let mut body = json!({
            "action": "set",
            "scope": "project",
            "scope_ref": PROJECT,
            "route_mode": "pinned",
            "policy": "standard",
            "local_only": false,
            "pinned_provider": "provider-a",
            "pinned_model": "model-a",
        });
        if let Some(approval_id) = approval_id {
            body["approval_id"] = json!(approval_id);
        }
        body.to_string()
    };
    let route_scope_pin_required = post_json(
        addr,
        &route_scope_path,
        Some(&cookie),
        Some(&csrf),
        &pinned_set_body(None),
    );
    assert_eq!(
        route_scope_pin_required.status, 409,
        "route-scope pin required"
    );
    let pin_request_set_body = json!({
        "action": "set",
        "scope": "project",
        "scope_ref": PROJECT,
        "pinned_provider": "provider-a",
        "pinned_model": "model-a",
    })
    .to_string();
    let route_scope_pin_approval = post_json(
        addr,
        &pin_approval_path,
        Some(&cookie),
        Some(&csrf),
        &pin_request_set_body,
    );
    assert_eq!(
        route_scope_pin_approval.status, 200,
        "route-scope pin approval request"
    );
    let pin_approval_value = json_body(&route_scope_pin_approval);
    assert_eq!(
        pin_approval_value["approval"]["status"],
        json!("pending"),
        "pin approval is pending"
    );
    assert_eq!(
        pin_approval_value["approval"]["one_time"],
        json!(true),
        "pin approval is one-time"
    );
    assert_eq!(
        pin_approval_value["approval"]["expires_at"],
        Value::Null,
        "pin approval has no expiry"
    );
    assert_eq!(
        pin_approval_value["approval"]["tool"],
        json!("route_scope"),
        "pin approval tool"
    );
    assert_eq!(
        pin_approval_value["approval"]["operation"],
        json!("pin_change"),
        "pin approval operation"
    );
    assert_eq!(
        pin_approval_value["approval"]["target"],
        json!(format!("project:{PROJECT}")),
        "pin approval target"
    );
    assert_eq!(
        pin_approval_value["approval"]["risk"],
        json!("R2_modify"),
        "pin approval risk"
    );
    assert_eq!(
        pin_approval_value["approval"]["credential_scope"],
        json!([]),
        "pin approval credential scope"
    );
    assert_eq!(
        pin_approval_value["approval"]["parameters"],
        json!({
            "scope": "project",
            "scope_ref": PROJECT,
            "pinned_provider": "provider-a",
            "pinned_model": "model-a",
        }),
        "pin approval parameters"
    );
    let pending_pin_id = pin_approval_value["approval"]["approval_id"]
        .as_str()
        .expect("pending pin approval id")
        .to_string();
    let pending_pin_hash = pin_approval_value["approval"]["scope_hash"]
        .as_str()
        .expect("pending pin approval hash")
        .to_string();
    let route_scope_pin_approval_reuse = post_json(
        addr,
        &pin_approval_path,
        Some(&cookie),
        Some(&csrf),
        &pin_request_set_body,
    );
    assert_eq!(
        route_scope_pin_approval_reuse.status, 200,
        "route-scope pin approval reuse"
    );
    assert_eq!(
        json_body(&route_scope_pin_approval_reuse)["approval"]["approval_id"],
        json!(pending_pin_id),
        "identical pending pin approval is reused"
    );
    let route_scope_pin_approval_invalid_body = post_json(
        addr,
        &pin_approval_path,
        Some(&cookie),
        Some(&csrf),
        &json!({
            "action": "clear",
            "scope": "project",
            "scope_ref": PROJECT,
            "pinned_provider": null,
        })
        .to_string(),
    );
    assert_eq!(
        route_scope_pin_approval_invalid_body.status, 400,
        "pin approval invalid body"
    );
    let route_scope_pin_pending = post_json(
        addr,
        &route_scope_path,
        Some(&cookie),
        Some(&csrf),
        &pinned_set_body(Some(&pending_pin_id)),
    );
    assert_eq!(
        route_scope_pin_pending.status, 409,
        "route-scope pin pending"
    );
    let decide_pin = |approval_id: &str, scope_hash: &str, decision: &str| {
        post_json(
            addr,
            &decision_path(approval_id),
            Some(&cookie),
            Some(&csrf),
            &json!({ "decision": decision, "expected_scope_hash": scope_hash }).to_string(),
        )
    };
    let pin_deny = decide_pin(&pending_pin_id, &pending_pin_hash, "deny");
    assert_eq!(pin_deny.status, 200, "pin approval denied");
    let route_scope_pin_denied = post_json(
        addr,
        &route_scope_path,
        Some(&cookie),
        Some(&csrf),
        &pinned_set_body(Some(&pending_pin_id)),
    );
    assert_eq!(route_scope_pin_denied.status, 409, "route-scope pin denied");
    let route_scope_pin_missing = post_json(
        addr,
        &route_scope_path,
        Some(&cookie),
        Some(&csrf),
        &pinned_set_body(Some("approval-999999")),
    );
    assert_eq!(
        route_scope_pin_missing.status, 409,
        "route-scope pin missing"
    );
    let pin_mismatch_request = post_json(
        addr,
        &pin_approval_path,
        Some(&cookie),
        Some(&csrf),
        &json!({
            "action": "set",
            "scope": "task",
            "scope_ref": "task-alpha",
            "pinned_provider": "provider-a",
            "pinned_model": "model-a",
        })
        .to_string(),
    );
    assert_eq!(
        pin_mismatch_request.status, 200,
        "pin approval mismatch request"
    );
    let mismatch_pin_id = json_body(&pin_mismatch_request)["approval"]["approval_id"]
        .as_str()
        .expect("mismatch pin approval id")
        .to_string();
    let route_scope_pin_mismatch = post_json(
        addr,
        &route_scope_path,
        Some(&cookie),
        Some(&csrf),
        &pinned_set_body(Some(&mismatch_pin_id)),
    );
    assert_eq!(
        route_scope_pin_mismatch.status, 409,
        "route-scope pin mismatch"
    );
    let pin_approval_approved = post_json(
        addr,
        &pin_approval_path,
        Some(&cookie),
        Some(&csrf),
        &pin_request_set_body,
    );
    assert_eq!(
        pin_approval_approved.status, 200,
        "route-scope approved pin request"
    );
    let approved_pin_value = json_body(&pin_approval_approved);
    let approved_pin_id = approved_pin_value["approval"]["approval_id"]
        .as_str()
        .expect("approved pin approval id")
        .to_string();
    let approved_pin_hash = approved_pin_value["approval"]["scope_hash"]
        .as_str()
        .expect("approved pin approval hash")
        .to_string();
    assert_ne!(
        approved_pin_id, pending_pin_id,
        "a decided pin approval is not reused"
    );
    let pin_approve = decide_pin(&approved_pin_id, &approved_pin_hash, "approve");
    assert_eq!(pin_approve.status, 200, "pin approval approved");
    let route_scope_set_approved = post_json(
        addr,
        &route_scope_path,
        Some(&cookie),
        Some(&csrf),
        &pinned_set_body(Some(&approved_pin_id)),
    );
    assert_eq!(
        route_scope_set_approved.status, 200,
        "route-scope approved set"
    );
    let approved_setting = json_body(&route_scope_set_approved);
    assert_eq!(
        approved_setting["setting"]["pinned_provider"],
        json!("provider-a"),
        "approved set stores the pinned provider"
    );
    assert_eq!(
        approved_setting["setting"]["pinned_model"],
        json!("model-a"),
        "approved set stores the pinned model"
    );
    let pin_clear_request = post_json(
        addr,
        &pin_approval_path,
        Some(&cookie),
        Some(&csrf),
        &json!({ "action": "clear", "scope": "project", "scope_ref": PROJECT }).to_string(),
    );
    assert_eq!(pin_clear_request.status, 200, "pin clear approval request");
    let pin_clear_value = json_body(&pin_clear_request);
    let pin_clear_id = pin_clear_value["approval"]["approval_id"]
        .as_str()
        .expect("pin clear approval id")
        .to_string();
    let pin_clear_hash = pin_clear_value["approval"]["scope_hash"]
        .as_str()
        .expect("pin clear approval hash")
        .to_string();
    let pin_clear_approve = decide_pin(&pin_clear_id, &pin_clear_hash, "approve");
    assert_eq!(pin_clear_approve.status, 200, "pin clear approval approved");
    let pinned_clear = post_json(
        addr,
        &route_scope_path,
        Some(&cookie),
        Some(&csrf),
        &json!({
            "action": "clear",
            "scope": "project",
            "scope_ref": PROJECT,
            "approval_id": pin_clear_id,
        })
        .to_string(),
    );
    assert_eq!(pinned_clear.status, 200, "approved pinned clear");
    let route_scope_pin_consumed = post_json(
        addr,
        &route_scope_path,
        Some(&cookie),
        Some(&csrf),
        &pinned_set_body(Some(&approved_pin_id)),
    );
    assert_eq!(
        route_scope_pin_consumed.status, 409,
        "route-scope pin consumed"
    );
    // An active global emergency stop refuses a resume as `control_blocked`.
    // ADR 0160: a pre-stop pending approval requested at the fixed clock
    // instant; the stop below activates at that same instant, so this
    // approval becomes stale against the durable watermark.
    let stale_decision_scope = approval_scope(
        "task-gamma",
        "shell",
        "run_command",
        "tests/golden",
        json!({ "command": "cargo test --locked -p impkeeper-core" }),
        &[],
        RiskTier::R1Low,
    );
    let stale_decision_hash = stale_decision_scope.request_hash();
    let stale_decision_id = approval_store.submit(stale_decision_scope, None, true)?;
    let emergency_stop = post_json(
        addr,
        "/api/v1/emergency-stop",
        Some(&cookie),
        Some(&csrf),
        "{}",
    );
    assert_eq!(emergency_stop.status, 200, "emergency stop activate");
    let emergency_stop_value = json_body(&emergency_stop);
    assert_eq!(
        emergency_stop_value["emergency_stop"]["active"],
        json!(true),
        "emergency stop activate is active"
    );
    let emergency_stop_version = emergency_stop_value["emergency_stop"]["version"]
        .as_u64()
        .expect("emergency stop version") as u32;
    let emergency_stop_activate_conflict = post_json(
        addr,
        "/api/v1/emergency-stop",
        Some(&cookie),
        Some(&csrf),
        "{}",
    );
    assert_eq!(
        emergency_stop_activate_conflict.status, 409,
        "emergency stop activate conflict"
    );
    let emergency_stop_get = get(addr, "/api/v1/emergency-stop", Some(&cookie), None);
    assert_eq!(emergency_stop_get.status, 200, "emergency stop get");
    assert_eq!(
        json_body(&emergency_stop_get)["emergency_stop"]["active"],
        json!(true),
        "emergency stop get reports active"
    );
    let emergency_stop_get_invalid_query =
        get(addr, "/api/v1/emergency-stop?x=1", Some(&cookie), None);
    assert_eq!(
        emergency_stop_get_invalid_query.status, 400,
        "emergency stop get invalid query"
    );
    let control_blocked = post_json(
        addr,
        &control_path(TASK),
        Some(&cookie),
        Some(&csrf),
        r#"{"action":"resume","expected_version":2}"#,
    );
    assert_eq!(
        control_blocked.status, 409,
        "control blocked by emergency stop"
    );
    let release_path = "/api/v1/emergency-stop/release";
    let emergency_stop_release_invalid_body = post_json(
        addr,
        release_path,
        Some(&cookie),
        Some(&csrf),
        &json!({ "expected_version": 0, "selected": [] }).to_string(),
    );
    assert_eq!(
        emergency_stop_release_invalid_body.status, 400,
        "emergency stop release invalid body"
    );
    let emergency_stop_release_version_conflict = post_json(
        addr,
        release_path,
        Some(&cookie),
        Some(&csrf),
        &json!({ "expected_version": emergency_stop_version + 100, "selected": [] }).to_string(),
    );
    assert_eq!(
        emergency_stop_release_version_conflict.status, 409,
        "emergency stop release version conflict"
    );
    // ADR 0160: with the stop active at the fixed clock instant, a pin-approval
    // request in that very activation second is refused with the fixed
    // `emergency_stop_authority` label instead of inserting a dead record.
    let pin_approval_same_second = post_json(
        addr,
        &pin_approval_path,
        Some(&cookie),
        Some(&csrf),
        &json!({
            "action": "set",
            "scope": "task",
            "scope_ref": "task-same-second",
            "pinned_provider": "provider-a",
            "pinned_model": "model-a",
        })
        .to_string(),
    );
    assert_eq!(
        pin_approval_same_second.status, 409,
        "pin approval request in the activation second"
    );
    assert_eq!(
        json_body(&pin_approval_same_second)["error"],
        json!("emergency_stop_authority"),
        "same-second pin approval request label"
    );
    let emergency_stop_release = post_json(
        addr,
        release_path,
        Some(&cookie),
        Some(&csrf),
        &json!({ "expected_version": emergency_stop_version, "selected": [] }).to_string(),
    );
    assert_eq!(emergency_stop_release.status, 200, "emergency stop release");
    assert_eq!(
        json_body(&emergency_stop_release)["emergency_stop"]["active"],
        json!(false),
        "emergency stop release is inactive"
    );
    let emergency_stop_get_after_release = get(addr, "/api/v1/emergency-stop", Some(&cookie), None);
    assert_eq!(
        emergency_stop_get_after_release.status, 200,
        "emergency stop get after release"
    );
    assert_eq!(
        json_body(&emergency_stop_get_after_release)["emergency_stop"]["active"],
        json!(false),
        "emergency stop get after release reports inactive"
    );
    let approval_decision_emergency_stop = post_json(
        addr,
        &decision_path(&stale_decision_id),
        Some(&cookie),
        Some(&csrf),
        &json!({ "decision": "approve", "expected_scope_hash": stale_decision_hash }).to_string(),
    );
    assert_eq!(
        approval_decision_emergency_stop.status, 409,
        "approval decision emergency stop refusal"
    );
    assert_eq!(
        json_body(&approval_decision_emergency_stop)["error"],
        json!("emergency_stop_authority"),
        "approval decision emergency stop refusal label"
    );
    // A `deny` on the same stale approval stays allowed: 200, status denied.
    let approval_decision_stale_deny = post_json(
        addr,
        &decision_path(&stale_decision_id),
        Some(&cookie),
        Some(&csrf),
        &json!({ "decision": "deny", "expected_scope_hash": stale_decision_hash }).to_string(),
    );
    assert_eq!(
        approval_decision_stale_deny.status, 200,
        "stale approval deny stays allowed"
    );
    assert_eq!(
        json_body(&approval_decision_stale_deny)["approval"]["status"],
        json!("denied")
    );

    let extensions_list = get(
        addr,
        &format!("/api/v1/projects/{PROJECT}/extensions"),
        Some(&cookie),
        None,
    );
    assert_eq!(extensions_list.status, 200, "extensions list");
    let extensions_list_value = json_body(&extensions_list);
    assert_eq!(extensions_list_value["contract_version"], 18);
    assert_eq!(
        extensions_list_value["extensions"].as_array().map(Vec::len),
        Some(2),
        "golden extensions list"
    );
    assert!(
        !extensions_list_value.to_string().contains("CANARY"),
        "no body canary in extensions golden"
    );

    server.shutdown();
    Ok(json!({
        "submit_bad_csrf": response_record(&submit_bad_csrf),
        "submit_invalid_body": response_record(&submit_invalid),
        "submit_missing_goal": response_record(&submit_missing_goal),
        "submit_invalid_goal": response_record(&submit_invalid_goal),
        "submit_duplicate": response_record(&submit_duplicate),
        "submit_created": response_record(&submit_created),
        "submit_unauthenticated": response_record(&submit_unauthenticated),
        "control_pause": response_record(&control_pause),
        "control_stop": response_record(&control_stop),
        "control_resume": response_record(&control_resume),
        "control_cancel": response_record(&control_cancel),
        "control_version_conflict": response_record(&control_version_conflict),
        "control_invalid_transition": response_record(&control_invalid_transition),
        "control_missing_checkpoint": response_record(&control_missing_checkpoint),
        "control_invalid_body": response_record(&control_invalid_body),
        "control_not_found": response_record(&control_not_found),
        "control_blocked": response_record(&control_blocked),
        "emergency_stop_activate": response_record(&emergency_stop),
        "emergency_stop_activate_conflict": response_record(&emergency_stop_activate_conflict),
        "emergency_stop_get": response_record(&emergency_stop_get),
        "emergency_stop_get_invalid_query": response_record(&emergency_stop_get_invalid_query),
        "emergency_stop_release_invalid_body": response_record(
            &emergency_stop_release_invalid_body,
        ),
        "emergency_stop_release_version_conflict": response_record(
            &emergency_stop_release_version_conflict,
        ),
        "route_scope_pin_approval_same_second": response_record(&pin_approval_same_second),
        "emergency_stop_release": response_record(&emergency_stop_release),
        "emergency_stop_get_after_release": response_record(&emergency_stop_get_after_release),
        "approval_decision_emergency_stop": response_record(
            &approval_decision_emergency_stop,
        ),
        "approval_decision_stale_deny": response_record(&approval_decision_stale_deny),
        "steer_success": response_record(&steer_success),
        "steer_version_conflict": response_record(&steer_version_conflict),
        "steer_invalid_transition": response_record(&steer_invalid_transition),
        "steer_invalid_body": response_record(&steer_invalid_body),
        "steer_not_found": response_record(&steer_not_found),
        "steer_invalidated": response_record(&steer_invalidated),
        "steer_empty_invalid_body": response_record(&steer_empty_invalid_body),
        "steer_step_below_from_invalid_body": response_record(
            &steer_step_below_from_invalid_body,
        ),
        "steer_duplicate_step_invalid_body": response_record(&steer_duplicate_step_invalid_body),
        "steer_invalid_approval_invalid_body": response_record(
            &steer_invalid_approval_invalid_body,
        ),
        "steer_too_many_invalid_body": response_record(&steer_too_many_invalid_body),
        "approvals_list": response_record(&approvals_list),
        "approvals_list_invalid_query": response_record(&approvals_list_invalid_query),
        "approval_decision_approve": response_record(&approval_decision_approve),
        "approval_decision_deny": response_record(&approval_decision_deny),
        "approval_decision_scope_mismatch": response_record(&approval_decision_scope_mismatch),
        "approval_decision_invalid_transition": response_record(&approval_decision_invalid_transition),
        "approval_decision_expired": response_record(&approval_decision_expired),
        "approval_decision_not_found": response_record(&approval_decision_not_found),
        "approval_decision_invalid_body": response_record(&approval_decision_invalid_body),
        "route_scope_list": response_record(&route_scope_list),
        "route_scope_set": response_record(&route_scope_set),
        "route_scope_clear": response_record(&route_scope_clear),
        "route_scope_invalid_body": response_record(&route_scope_invalid),
        "route_scope_pin_required": response_record(&route_scope_pin_required),
        "route_scope_pin_approval": response_record(&route_scope_pin_approval),
        "route_scope_pin_approval_reuse": response_record(&route_scope_pin_approval_reuse),
        "route_scope_pin_approval_invalid_body": response_record(
            &route_scope_pin_approval_invalid_body,
        ),
        "route_scope_pin_missing": response_record(&route_scope_pin_missing),
        "route_scope_pin_pending": response_record(&route_scope_pin_pending),
        "route_scope_pin_denied": response_record(&route_scope_pin_denied),
        "route_scope_pin_mismatch": response_record(&route_scope_pin_mismatch),
        "route_scope_pin_consumed": response_record(&route_scope_pin_consumed),
        "extensions_list": response_record(&extensions_list),
        "route_scope_set_approved": response_record(&route_scope_set_approved),
    }))
}

fn generate(clock: Arc<FixedClock>) -> Result<Value, Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let db_path = dir.path().join("product.sqlite");
    let mut random = DeterministicRandom::new(7);
    let product_db = Database::open_migrated(&db_path, clock.as_ref(), &mut random)?;
    let mut writer = Database::open_migrated(&db_path, clock.as_ref(), &mut random)?;
    let redactor = Redactor::empty();

    writer.create_task(PROJECT, TASK, clock.as_ref(), &redactor)?;
    let version = writer.get_task(PROJECT, TASK)?.version;
    writer.transition_task(
        &Transition {
            project_id: PROJECT,
            task_id: TASK,
            expected_version: version,
            new_status: TaskStatus::Running,
            wait_reason: None,
            step: Some(1),
            events: vec![NewEvent::new(
                EventType::TaskStatusChanged,
                json!({ "to": "running" }),
            )],
        },
        clock.as_ref(),
        &redactor,
    )?;
    writer.create_task(PROJECT, "task-beta", clock.as_ref(), &redactor)?;

    let clock_dyn: Arc<dyn Clock> = Arc::new(SharedClock(Arc::clone(&clock)));
    let audit_dir = tempfile::tempdir()?;
    let product: Arc<dyn ProductDataSource> = Arc::new(StorageProductData::new(product_db));
    let server = start_product_server(Arc::clone(&clock_dyn), product, audit_dir.path());
    let addr = server.address().expect("tcp address");
    let (cookie, csrf) = enroll(addr);

    let list = get(
        addr,
        &format!("/api/v1/projects/{PROJECT}/tasks"),
        Some(&cookie),
        None,
    );
    assert_eq!(list.status, 200);
    let task_list = json_body(&list);
    let detail = get(
        addr,
        &format!("/api/v1/projects/{PROJECT}/tasks/{TASK}"),
        Some(&cookie),
        None,
    );
    assert_eq!(detail.status, 200);
    let task_detail = json_body(&detail);
    let events_path = format!("/api/v1/projects/{PROJECT}/tasks/{TASK}/events");
    let event_stream = stream_frames(addr, &events_path, &cookie, &csrf, 2);
    assert_eq!(event_stream.matches("\n\n").count(), 2);

    let invalid_cursor = get(
        addr,
        &format!("{events_path}?cursor=not-a-cursor"),
        Some(&cookie),
        Some(&csrf),
    );
    assert_eq!(invalid_cursor.status, 400);

    let secret = writer.cursor_secret()?;
    let cross_cursor = encode_cursor(&secret, "other-project", TASK, 1)?;
    let binding_mismatch = get(
        addr,
        &format!("{events_path}?cursor={cross_cursor}"),
        Some(&cookie),
        Some(&csrf),
    );
    assert_eq!(binding_mismatch.status, 403);

    writer.prune_events_before(PROJECT, TASK, 2)?;
    let resync_required = get(addr, &events_path, Some(&cookie), Some(&csrf));
    assert_eq!(resync_required.status, 409);

    // In-stream resync frame: open the stream at the last retained cursor,
    // then advance the retention floor beyond it while the stream is open.
    let last_cursor = event_stream
        .lines()
        .filter_map(|line| line.strip_prefix("data: "))
        .filter_map(|body| serde_json::from_str::<Value>(body).ok())
        .find(|frame| frame["event"]["seq"] == 2)
        .and_then(|frame| frame["cursor"].as_str().map(str::to_string))
        .expect("second event frame cursor");
    let mut live_stream = TcpStream::connect(addr).expect("connect");
    live_stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("timeout");
    live_stream
        .write_all(
            format!(
                "GET {events_path}?cursor={last_cursor} HTTP/1.1\r\nHost: 127.0.0.1\r\nCookie: {cookie}\r\nSec-Fetch-Site: same-origin\r\nX-CSRF-Token: {csrf}\r\nConnection: close\r\n\r\n"
            )
            .as_bytes(),
        )
        .expect("write");
    live_stream.flush().expect("flush");
    let mut live_text = String::new();
    let mut live_chunk = [0u8; 1024];
    while !live_text.contains("\r\n\r\n") {
        let n = live_stream.read(&mut live_chunk).expect("stream headers");
        assert!(n > 0, "stream closed before headers");
        live_text.push_str(&String::from_utf8_lossy(&live_chunk[..n]));
    }
    assert!(
        live_text.starts_with("HTTP/1.1 200"),
        "stream headers: {live_text}"
    );
    writer.prune_events_before(PROJECT, TASK, 4)?;
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while !live_text
        .split_once("\r\n\r\n")
        .is_some_and(|(_, body)| body.contains("\n\n"))
    {
        assert!(
            std::time::Instant::now() < deadline,
            "no in-stream resync frame: {live_text}"
        );
        let n = live_stream.read(&mut live_chunk).expect("resync frame");
        if n == 0 {
            break;
        }
        live_text.push_str(&String::from_utf8_lossy(&live_chunk[..n]));
    }
    let (_, stream_body) = live_text.split_once("\r\n\r\n").expect("stream body");
    let resync_frames: Vec<&str> = stream_body
        .split("\n\n")
        .filter(|block| block.contains("event: resync"))
        .collect();
    assert_eq!(resync_frames.len(), 1, "resync frame: {stream_body}");
    let resync_stream_frame = format!("{}\n\n", resync_frames[0]);
    let resync_payload: Value = serde_json::from_str(
        resync_frames[0]
            .lines()
            .find_map(|line| line.strip_prefix("data: "))
            .expect("resync data"),
    )?;
    assert_eq!(resync_payload["error"], "resync_required");
    assert_eq!(resync_payload["min_seq"], 4);

    let unauthorized = get(
        addr,
        &format!("/api/v1/projects/{PROJECT}/tasks"),
        None,
        None,
    );
    assert_eq!(unauthorized.status, 401);
    let project_not_allowed = get(
        addr,
        "/api/v1/projects/other-project/tasks",
        Some(&cookie),
        None,
    );
    assert_eq!(project_not_allowed.status, 403);
    let not_found = get(
        addr,
        &format!("/api/v1/projects/{PROJECT}/tasks/task-missing"),
        Some(&cookie),
        None,
    );
    assert_eq!(not_found.status, 404);

    let unavailable_dir = tempfile::tempdir()?;
    let unavailable_server = start_product_server(
        Arc::clone(&clock_dyn),
        Arc::new(UnavailableSource),
        unavailable_dir.path(),
    );
    let unavailable_addr = unavailable_server.address().expect("tcp address");
    let (unavailable_cookie, _) = enroll(unavailable_addr);
    let source_unavailable = get(
        unavailable_addr,
        &format!("/api/v1/projects/{PROJECT}/tasks"),
        Some(&unavailable_cookie),
        None,
    );
    assert_eq!(source_unavailable.status, 503);

    let error = |response: &RawResponse| response_record(response);
    let write = generate_write(&clock)?;
    let record = json!({
        "generated_by": "cargo test -p impkeeper-security --test product_api_ui_golden (UPDATE_LIVE_GOLDEN=1)",
        "contract": "docs/contracts/product-api-contracts.md",
        "project_id": PROJECT,
        "task_id": TASK,
        "task_list": task_list,
        "task_detail": task_detail,
        "event_stream": {
            "status": 200,
            "content_type": "text/event-stream",
            "body": event_stream,
        },
        "resync_stream_frame": resync_stream_frame,
        "errors": {
            "unauthorized": error(&unauthorized),
            "project_not_allowed": error(&project_not_allowed),
            "not_found": error(&not_found),
            "invalid_cursor": error(&invalid_cursor),
            "cursor_binding_mismatch": error(&binding_mismatch),
            "resync_required": error(&resync_required),
            "source_unavailable": error(&source_unavailable),
        },
        "write": write,
    });
    server.shutdown();
    unavailable_server.shutdown();
    Ok(record)
}

#[test]
fn ui_golden_live_api_responses_match_rust_output() {
    let clock = Arc::new(FixedClock::new(NOW));
    let value = generate(clock).expect("generate golden records");
    let path = golden_path();
    if std::env::var("UPDATE_LIVE_GOLDEN").is_ok() {
        std::fs::create_dir_all(path.parent().expect("golden parent")).expect("golden dir");
        std::fs::write(
            &path,
            format!(
                "{}\n",
                serde_json::to_string_pretty(&value).expect("serialize golden")
            ),
        )
        .expect("write golden");
    }
    let on_disk: Value = serde_json::from_str(
        &std::fs::read_to_string(&path).expect(
            "golden file missing: run UPDATE_LIVE_GOLDEN=1 cargo test -p impkeeper-security --test product_api_ui_golden",
        ),
    )
    .expect("golden json");
    assert_eq!(
        on_disk, value,
        "the live API golden file drifted from Rust output; regenerate it with UPDATE_LIVE_GOLDEN=1"
    );
}
