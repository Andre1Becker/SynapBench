//! `impkeeper extension ...` against real `impkeeper` processes (runner
//! contract version 27, ADR 0154). Loopback fixtures only.

use std::cell::RefCell;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::{Duration, Instant};

use impkeeper_core::clock::{Clock, FixedClock, SystemClock};
use impkeeper_core::ids::DeterministicRandom;
use impkeeper_core::redaction::Redactor;
use impkeeper_orchestrator::{CatalogFilter, Orchestrator, ScopeContext};
use impkeeper_providers::fixture_server::{FixtureResponse, FixtureServer};
use impkeeper_security::approvals::{ApprovalStore, OwnerProof, reject_model_authority};
use impkeeper_storage::{Database, ExtensionAdvisoryRequest, ExtensionAdvisoryScope};
use serde_json::{Value, json};

const A: &str = "project-a";
const B: &str = "project-b";
const SKILL: &str = "release-notes";
const VERSION: &str = "1.0.0";
const GOAL: &str =
    "Read the current project's report and return a JSON citation (test, file, line).";
const ANSWER: &str = "`rejects_empty_name` failed at `src/validation.rs:27`.";
const TOOL_TURN: &[u8] = include_bytes!("../../../fixtures/wp04/tool-turn.sse");
const CITATION_TURN: &[u8] = include_bytes!("../../../fixtures/wp04/citation-turn.sse");
const ENROLL_TOKEN: &str = "enroll-token-extension-cli";
const ORIGIN: &str = "http://localhost:5173";
const BODY_CONTROL: &str = "LOCAL-SKILL-BODY-CONTROL-0008";
const SCRIPT_CANARY: &str = "LOCAL-SKILL-SCRIPT-CANARY-0009";
const SENTINEL_ENV: &str = "IMPKEEPER_SKILL_SENTINEL";
/// Tables that a refused command must leave unchanged. The extension audit is
/// separate: some refusals add a `refusal` row there by contract.
const STATE_TABLES: [&str; 5] = [
    "extension_installs",
    "extension_files",
    "extension_reviews",
    "extension_activations",
    "approvals",
];

const INSTALL_KEYS: &[&str] = &[
    "project_id",
    "extension_id",
    "version",
    "type",
    "install_scope",
    "state",
    "integrity_digest",
    "permission_digest",
    "file_count",
    "already_installed",
];
const INSPECT_KEYS: &[&str] = &[
    "project_id",
    "extension_id",
    "version",
    "type",
    "name",
    "description",
    "license",
    "origin",
    "install_scope",
    "state",
    "installed_by",
    "installed_at",
    "integrity_digest",
    "permission_digest",
    "permissions",
    "credentials",
    "tools",
    "config_keys",
    "files",
    "review",
    "activations",
    "availability",
];
const REQUEST_KEYS: &[&str] = &[
    "project_id",
    "extension_id",
    "version",
    "operation",
    "approval_id",
    "scope_hash",
    "status",
    "expires_at",
    "created",
];
const REVIEW_KEYS: &[&str] = &[
    "project_id",
    "extension_id",
    "version",
    "permission_digest",
    "approval_id",
    "reviewed_by",
    "reviewed_at",
];
const ACTIVATION_KEYS: &[&str] = &[
    "project_id",
    "extension_id",
    "version",
    "scope_kind",
    "scope_id",
    "state",
    "approval_id",
    "updated_by",
    "updated_at",
];
const LOAD_KEYS: &[&str] = &[
    "project_id",
    "extension_id",
    "version",
    "estimated_tokens",
    "instructions",
];

fn assert_keys(value: &Value, expected: &[&str]) {
    let mut keys: Vec<&str> = value
        .as_object()
        .unwrap_or_else(|| panic!("not an object: {value}"))
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort_unstable();
    let mut expected = expected.to_vec();
    expected.sort_unstable();
    assert_eq!(keys, expected);
}

fn copy_dir(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for entry in fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let name = entry.file_name();
        if name == "target" || name == "Cargo.lock" {
            continue;
        }
        if entry.file_type().unwrap().is_dir() {
            copy_dir(&entry.path(), &to.join(name));
        } else {
            fs::copy(entry.path(), to.join(name)).unwrap();
        }
    }
}

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures")
}

/// One temporary installation: database, project root, skill package and every
/// CLI output line seen so far.
struct Site {
    dir: tempfile::TempDir,
    db: PathBuf,
    outputs: RefCell<String>,
}

impl Site {
    /// A site whose database does not exist yet (`serve` creates it).
    fn empty() -> Self {
        let dir = tempfile::tempdir().unwrap();
        copy_dir(&fixtures().join("mvp/project-a"), &dir.path().join(A));
        copy_dir(
            &fixtures().join("extensions/local_skill"),
            &dir.path().join("skill"),
        );
        fs::write(dir.path().join("enroll.token"), ENROLL_TOKEN).unwrap();
        let db = dir.path().join("service.sqlite");
        Self {
            dir,
            db,
            outputs: RefCell::new(String::new()),
        }
    }

    fn migrated() -> Self {
        let site = Self::empty();
        Database::open_migrated(&site.db, &SystemClock, &mut DeterministicRandom::new(3)).unwrap();
        site
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn package(&self) -> PathBuf {
        self.path("skill/package")
    }

    fn manifest(&self) -> PathBuf {
        self.path("skill/manifest.json")
    }

    fn sentinel(&self) -> PathBuf {
        self.path("sentinel")
    }

    fn run(&self, db: &Path, project: &str, command: &str, rest: &[&str]) -> (i32, String, String) {
        let out = Command::new(env!("CARGO_BIN_EXE_impkeeper"))
            .args(["extension", command, "--db"])
            .arg(db)
            .args(["--project", project])
            .args(rest)
            .env(SENTINEL_ENV, self.sentinel())
            .output()
            .unwrap();
        let stdout = String::from_utf8(out.stdout).unwrap();
        let stderr = String::from_utf8(out.stderr).unwrap();
        if command != "load" {
            self.outputs.borrow_mut().push_str(&stdout);
        }
        self.outputs.borrow_mut().push_str(&stderr);
        (out.status.code().unwrap(), stdout, stderr)
    }

    /// Runs a command that must succeed with exactly one JSON line.
    fn ok(&self, project: &str, command: &str, rest: &[&str]) -> Value {
        let (code, stdout, stderr) = self.run(&self.db, project, command, rest);
        assert_eq!(code, 0, "{command}: {stderr}");
        assert_eq!(stderr, "");
        assert_eq!(stdout.lines().count(), 1);
        serde_json::from_str(&stdout).unwrap()
    }

    /// Runs a command that must be refused. The complete stderr is compared,
    /// so a path, body or secret in the message fails the test.
    fn refused(&self, project: &str, command: &str, rest: &[&str], label: &str) {
        let label = match label {
            "extension_scope_restricted" => {
                "extension_scope_restricted: this extension version is revoked"
            }
            other => other,
        };
        let (code, stdout, stderr) = self.run(&self.db, project, command, rest);
        assert_eq!(
            (code, stdout.as_str(), stderr),
            (1, "", format!("error: {label}\n")),
            "{command} {rest:?}"
        );
    }

    fn install_args(&self) -> [String; 6] {
        [
            "--package-dir".into(),
            self.package().display().to_string(),
            "--manifest".into(),
            self.manifest().display().to_string(),
            "--actor".into(),
            "operator".into(),
        ]
    }

    fn install(&self, project: &str) -> Value {
        let args = self.install_args();
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        self.ok(project, "install", &args)
    }

    fn install_refused(&self, label: &str) {
        let args = self.install_args();
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        self.refused(A, "install", &args, label);
    }

    fn request(&self, project: &str, operation: &str) -> (String, String) {
        let value = self.ok(
            project,
            "request-approval",
            &target(&["--operation", operation]),
        );
        assert_keys(&value, REQUEST_KEYS);
        assert_eq!(value["status"], "pending");
        (text(&value["approval_id"]), text(&value["scope_hash"]))
    }

    /// Decides an approval as the owner through the library, for tests that
    /// need no service process.
    fn store(&self) -> ApprovalStore {
        ApprovalStore::open_durable(&self.db, Box::new(SystemClock), Redactor::empty()).unwrap()
    }

    fn approve(&self, id: &str) {
        let store = self.store();
        let scope = store.try_get(id).unwrap().unwrap().scope;
        let proof = OwnerProof::from_authenticated_session(
            &reject_model_authority("owner").unwrap(),
            "test-session",
            store.now_unix_seconds(),
        );
        store.approve(id, &scope, "owner", Some(&proof)).unwrap();
    }

    fn approved(&self, project: &str, operation: &str) -> String {
        let (id, _) = self.request(project, operation);
        self.approve(&id);
        id
    }

    /// Installs, reviews and activates the skill; returns the activation id.
    fn activate(&self, project: &str) -> String {
        self.install(project);
        let review = self.approved(project, "review");
        self.ok(project, "review", &acting(&["--approval", &review]));
        let activation = self.approved(project, "activate");
        self.ok(project, "activate", &acting(&["--approval", &activation]));
        activation
    }

    fn rows(&self, table: &str) -> Vec<String> {
        let conn = rusqlite::Connection::open(&self.db).unwrap();
        let mut stmt = conn.prepare(&format!("SELECT * FROM {table}")).unwrap();
        let columns = stmt.column_count();
        stmt.query_map([], |row| {
            (0..columns)
                .map(|index| {
                    row.get::<_, rusqlite::types::Value>(index)
                        .map(|value| format!("{value:?}"))
                })
                .collect::<Result<Vec<_>, _>>()
                .map(|cells| cells.join("|"))
        })
        .unwrap()
        .map(Result::unwrap)
        .collect()
    }

    fn state(&self) -> Vec<Vec<String>> {
        STATE_TABLES.iter().map(|table| self.rows(table)).collect()
    }

    fn execute(&self, sql: &str) {
        let conn = rusqlite::Connection::open(&self.db).unwrap();
        assert!(conn.execute(sql, []).unwrap() > 0, "no row changed: {sql}");
    }

    /// Active catalog ids and exposed ids of a project, read by the library.
    fn visible(&self, project: &str) -> (Vec<String>, Vec<String>) {
        let orch = Orchestrator::from_database(Database::open_read_only(&self.db).unwrap());
        let context = ScopeContext::project(project);
        let active = CatalogFilter {
            only_active: true,
            ..CatalogFilter::default()
        };
        let catalog = orch.list_extension_catalog(&context, &active).unwrap();
        let exposure = orch
            .extension_exposure(&context, &CatalogFilter::default())
            .unwrap();
        (
            catalog
                .into_iter()
                .map(|entry| entry.metadata.extension_id)
                .collect(),
            exposure
                .items
                .into_iter()
                .map(|item| item.extension_id)
                .collect(),
        )
    }

    fn serve(&self, base_url: &str) -> Service {
        Service::start(self, base_url)
    }
}

fn text(value: &Value) -> String {
    value.as_str().unwrap().to_string()
}

fn target<'a>(rest: &[&'a str]) -> Vec<&'a str> {
    let mut args = vec!["--extension", SKILL, "--extension-version", VERSION];
    args.extend(rest);
    args
}

fn acting<'a>(rest: &[&'a str]) -> Vec<&'a str> {
    let mut args = target(&["--actor", "operator"]);
    args.extend(rest);
    args
}

/// A running `impkeeper serve --api-write` with one enrolled owner session.
struct Service {
    child: Child,
    lines: Receiver<String>,
    seen: String,
    address: SocketAddr,
    cookie: String,
    csrf: String,
    stop_file: PathBuf,
}

impl Drop for Service {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Service {
    fn start(site: &Site, base_url: &str) -> Self {
        let stop_file = site.path("service.stop");
        let mut child = Command::new(env!("CARGO_BIN_EXE_impkeeper"))
            .arg("serve")
            .arg("--db")
            .arg(&site.db)
            .args(["--project", A, "--project-root"])
            .arg(site.path(A))
            .args(["--report", "reports/test-report.json"])
            .args(["--base-url", base_url])
            .args(["--model", "fixture-model", "--model-version", "1"])
            .args(["--owner", "cli-serve", "--approve-read"])
            .args(["--poll-millis", "20", "--stop-file"])
            .arg(&stop_file)
            .args(["--api-addr", "127.0.0.1:0"])
            .args(["--api-allowed-origin", ORIGIN, "--api-audit-db"])
            .arg(site.path("audit.db"))
            .arg("--api-enrollment-token-file")
            .arg(site.path("enroll.token"))
            .arg("--api-write")
            .env(SENTINEL_ENV, site.sentinel())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap();
        let stdout = child.stdout.take().unwrap();
        let (tx, lines) = mpsc::channel();
        thread::spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                if tx.send(line).is_err() {
                    break;
                }
            }
        });
        let ready: Value =
            serde_json::from_str(&lines.recv_timeout(Duration::from_secs(30)).unwrap()).unwrap();
        assert_eq!(ready["kind"], "product_api_ready");
        assert_eq!(ready["contract_version"], 35);
        let mut service = Self {
            child,
            lines,
            seen: String::new(),
            address: text(&ready["address"]).parse().unwrap(),
            cookie: String::new(),
            csrf: String::new(),
            stop_file,
        };
        let paired = site.path("paired.json");
        let session = match fs::read(&paired) {
            Ok(bytes) => serde_json::from_slice(&bytes).unwrap(),
            Err(_) => {
                let (status, session) = service.http(&format!(
                    "POST /api/v1/auth/enroll HTTP/1.1\r\nHost: localhost\r\nX-Enrollment-Token: {ENROLL_TOKEN}\r\nX-Device-Name: test\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                ));
                assert_eq!(status, 200, "{session}");
                fs::write(&paired, session.to_string()).unwrap();
                session
            }
        };
        service.cookie = text(&session["cookie_value"]);
        service.csrf = text(&session["csrf_token"]);
        service
    }

    fn http(&self, request: &str) -> (u16, Value) {
        let mut stream = TcpStream::connect(self.address).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        stream.write_all(request.as_bytes()).unwrap();
        let mut raw = Vec::new();
        let _ = stream.read_to_end(&mut raw);
        let raw = String::from_utf8(raw).unwrap();
        let (head, body) = raw.split_once("\r\n\r\n").unwrap();
        let status = head.split_whitespace().nth(1).unwrap().parse().unwrap();
        (status, serde_json::from_str(body).unwrap())
    }

    fn get(&self, path: &str) -> (u16, Value) {
        self.http(&format!(
            "GET {path} HTTP/1.1\r\nHost: localhost\r\nCookie: impkeeper_session={}\r\nConnection: close\r\n\r\n",
            self.cookie
        ))
    }

    fn post_with(&self, path: &str, csrf: &str, body: &Value) -> (u16, Value) {
        let body = body.to_string();
        self.http(&format!(
            "POST {path} HTTP/1.1\r\nHost: localhost\r\nOrigin: {ORIGIN}\r\nCookie: impkeeper_session={}\r\nX-CSRF-Token: {csrf}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            self.cookie,
            body.len()
        ))
    }

    fn post(&self, path: &str, body: &Value) -> (u16, Value) {
        self.post_with(path, &self.csrf, body)
    }

    fn inbox(&self) -> Vec<Value> {
        let (status, body) = self.get(&format!("/api/v1/projects/{A}/approvals"));
        assert_eq!(status, 200, "{body}");
        body["approvals"].as_array().unwrap().clone()
    }

    fn decide(&self, id: &str, hash: &str, decision: &str) -> (u16, Value) {
        self.post(
            &format!("/api/v1/projects/{A}/approvals/{id}/decision"),
            &json!({"decision": decision, "expected_scope_hash": hash}),
        )
    }

    /// Submits an ordinary task and waits until the service loop completed it.
    fn complete_task(&mut self, task: &str) {
        let (status, body) = self.post(
            &format!("/api/v1/projects/{A}/tasks"),
            &json!({"task_id": task, "goal": GOAL}),
        );
        assert_eq!(status, 201, "{body}");
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            assert!(Instant::now() < deadline, "task did not run");
            let line = self.lines.recv_timeout(Duration::from_secs(30)).unwrap();
            self.seen.push_str(&line);
            let tick: Value = serde_json::from_str(&line).unwrap();
            if tick["kind"] == "ran" {
                assert_eq!(tick["task_id"], task);
                assert_eq!(tick["runner"]["outcome"], "completed");
                assert_eq!(tick["runner"]["answer"], ANSWER);
                return;
            }
        }
    }

    fn stop(mut self) -> String {
        fs::write(&self.stop_file, "stop").unwrap();
        assert!(self.child.wait().unwrap().success());
        fs::remove_file(&self.stop_file).unwrap();
        while let Ok(line) = self.lines.recv_timeout(Duration::from_secs(5)) {
            self.seen.push_str(&line);
        }
        std::mem::take(&mut self.seen)
    }
}

fn report_provider() -> FixtureServer {
    FixtureServer::start(vec![
        FixtureResponse::sse(TOOL_TURN.to_vec()),
        FixtureResponse::sse(CITATION_TURN.to_vec()),
    ])
}

fn contains(bytes: &[u8], needle: &str) -> bool {
    bytes
        .windows(needle.len())
        .any(|window| window == needle.as_bytes())
}

/// Bytes of the database and its WAL. Both files must exist and hold data.
fn database_bytes(db: &Path) -> Vec<u8> {
    let mut all = Vec::new();
    for suffix in ["", "-wal"] {
        let path = format!("{}{suffix}", db.display());
        let bytes = fs::read(&path).unwrap_or_else(|_| panic!("missing {path}"));
        assert!(!bytes.is_empty(), "empty {path}");
        all.extend(bytes);
    }
    all
}

#[test]
fn operator_manages_a_skill_on_the_running_service() {
    let site = Site::empty();
    let provider = report_provider();
    let mut service = site.serve(&provider.base_url());

    let installed = site.install(A);
    assert_keys(&installed, INSTALL_KEYS);
    assert_eq!(installed["project_id"], A);
    assert_eq!(installed["extension_id"], SKILL);
    assert_eq!(installed["state"], "installed_disabled");
    assert_eq!(installed["install_scope"], "project");
    assert_eq!(installed["file_count"], 3);
    assert_eq!(installed["already_installed"], false);
    assert_eq!(site.install(A)["already_installed"], true);

    let inspected = site.ok(A, "inspect", &target(&[]));
    assert_keys(&inspected, INSPECT_KEYS);
    assert_eq!(
        inspected["permissions"],
        json!([{"kind": "file_read", "target": "reports/test-report.json"}])
    );
    assert_eq!(inspected["credentials"], json!(["docs-token"]));
    assert_eq!(inspected["tools"], json!(["read_test_report"]));
    assert_eq!(inspected["config_keys"], json!(["notes_format"]));
    assert_eq!(inspected["review"], Value::Null);
    assert_eq!(inspected["activations"], json!([]));
    assert_eq!(inspected["availability"], "inactive");
    let files: Vec<(String, String)> = inspected["files"]
        .as_array()
        .unwrap()
        .iter()
        .map(|file| (text(&file["path"]), text(&file["kind"])))
        .collect();
    assert_eq!(
        files,
        [
            ("SKILL.md", "instructions"),
            ("references/style.md", "reference"),
            ("scripts/collect.sh", "script"),
        ]
        .map(|(path, kind)| (path.to_string(), kind.to_string()))
    );
    site.refused(A, "load", &acting(&[]), "extension_not_active");

    // The service inbox shows what the CLI process submitted, with the exact
    // scope hash, and only a fresh owner session with CSRF can decide it.
    let before = unix_now();
    let (review_id, review_hash) = site.request(A, "review");
    let (activate_id, activate_hash) = site.request(A, "activate");
    let after = unix_now();
    let inbox = service.inbox();
    assert_eq!(inbox.len(), 2);
    for (entry, id, hash, operation) in [
        (
            &inbox[0],
            &review_id,
            &review_hash,
            "extension.review_permissions",
        ),
        (
            &inbox[1],
            &activate_id,
            &activate_hash,
            "extension.activate",
        ),
    ] {
        assert_eq!(entry["approval_id"], id.as_str());
        assert_eq!(entry["scope_hash"], hash.as_str());
        assert_eq!(entry["operation"], operation);
        assert_eq!(entry["tool"], "extension");
        assert_eq!(entry["target"], format!("{SKILL}@{VERSION}"));
        assert_eq!(entry["risk"], "R3_sensitive");
        assert_eq!(entry["one_time"], false);
        assert_requested_lifetime(
            entry["created_at"].as_i64().unwrap(),
            entry["expires_at"].as_i64().unwrap(),
            900,
            before..=after,
        );
    }
    let decision_path = format!("/api/v1/projects/{A}/approvals/{review_id}/decision");
    let decision = json!({"decision": "approve", "expected_scope_hash": review_hash});
    assert_eq!(service.post_with(&decision_path, "wrong", &decision).0, 403);
    let (status, body) = service.decide(&review_id, &activate_hash, "approve");
    assert_eq!(
        (status, body["error"].as_str()),
        (409, Some("scope_mismatch"))
    );
    site.refused(
        A,
        "review",
        &acting(&["--approval", &review_id]),
        "extension_approval_pending",
    );
    for (id, hash) in [(&review_id, &review_hash), (&activate_id, &activate_hash)] {
        let (status, body) = service.decide(id, hash, "approve");
        assert_eq!(status, 200, "{body}");
        assert_eq!(body["approval"]["status"], "approved");
    }

    site.refused(
        A,
        "activate",
        &acting(&["--approval", &activate_id]),
        "extension_permission_unreviewed",
    );
    let reviewed = site.ok(A, "review", &acting(&["--approval", &review_id]));
    assert_keys(&reviewed, REVIEW_KEYS);
    assert_eq!(reviewed["approval_id"], review_id.as_str());
    assert_eq!(
        reviewed["permission_digest"],
        installed["permission_digest"]
    );
    site.refused(A, "load", &acting(&[]), "extension_not_active");
    let active = site.ok(A, "activate", &acting(&["--approval", &activate_id]));
    assert_keys(&active, ACTIVATION_KEYS);
    assert_eq!(active["state"], "active");
    assert_eq!(
        (&active["scope_kind"], &active["scope_id"]),
        (&json!("project"), &json!(A))
    );

    let listed = site.ok(A, "list", &[]);
    assert_eq!(
        listed,
        json!({
            "project_id": A,
            "extensions": [{
                "extension_id": SKILL,
                "version": VERSION,
                "type": "skill",
                "name": "Release notes",
                "install_scope": "project",
                "state": "installed_disabled",
                "reviewed": true,
                "availability": "active",
            }],
            "truncated": false,
        })
    );
    let inspected = site.ok(A, "inspect", &target(&[]));
    assert_eq!(inspected["review"]["approval_id"], review_id.as_str());
    assert_keys(
        &inspected["review"],
        &[
            "permission_digest",
            "approval_id",
            "reviewed_by",
            "reviewed_at",
        ],
    );
    assert_eq!(inspected["activations"][0]["state"], "active");
    assert_keys(
        &inspected["activations"][0],
        &[
            "scope_kind",
            "scope_id",
            "state",
            "approval_id",
            "updated_by",
            "updated_at",
        ],
    );

    let loaded = site.ok(A, "load", &acting(&[]));
    assert_keys(&loaded, LOAD_KEYS);
    let source = fs::read_to_string(site.package().join("SKILL.md")).unwrap();
    let body = text(&loaded["instructions"]);
    assert!(source.ends_with(&body) && body.starts_with("# Release notes"));
    assert!(body.contains(BODY_CONTROL));

    // Same scan, one positive control and one canary, while the service keeps
    // the write-ahead log open.
    let stored = database_bytes(&site.db);
    assert!(contains(&stored, BODY_CONTROL));
    assert!(!contains(&stored, SCRIPT_CANARY));
    let script = fs::read(site.package().join("scripts/collect.sh")).unwrap();
    assert!(contains(&script, SCRIPT_CANARY));

    let off = site.ok(A, "deactivate", &acting(&[]));
    assert_keys(&off, ACTIVATION_KEYS);
    assert_eq!(off["state"], "deactivated");
    site.refused(A, "load", &acting(&[]), "extension_not_active");

    // The service was running all the time and still completes a task.
    service.complete_task("task-after-skill");
    assert_eq!(provider.request_count(), 2);
    let audit_log = fs::read(site.path("audit.db")).unwrap();
    assert!(contains(&audit_log, &review_id), "audit scan control");
    let service_output = service.stop();

    let audit = site.rows("extension_audit").join("\n");
    assert!(audit.contains("\"load\"") && audit.contains("\"activate\""));
    let outputs = site.outputs.borrow().clone();
    assert!(outputs.contains(SKILL));
    for (name, text) in [
        ("extension audit", audit.as_bytes()),
        ("service audit", audit_log.as_slice()),
        ("service output", service_output.as_bytes()),
        ("CLI output except load", outputs.as_bytes()),
    ] {
        assert!(!contains(text, SCRIPT_CANARY), "{name}: script content");
        assert!(!contains(text, BODY_CONTROL), "{name}: instruction body");
    }
    assert!(!loaded.to_string().contains(SCRIPT_CANARY));

    // Nothing ran the script, although it works when somebody does.
    assert!(!site.sentinel().exists());
    let ran = Command::new("sh")
        .arg(site.package().join("scripts/collect.sh"))
        .env(SENTINEL_ENV, site.sentinel())
        .status()
        .unwrap();
    assert!(ran.success() && site.sentinel().exists());
}

#[test]
fn approval_requests_survive_a_service_restart_and_can_be_denied() {
    let site = Site::empty();
    let service = site.serve("http://127.0.0.1:9");
    site.install(A);
    let (review_id, review_hash) = site.request(A, "review");
    let (denied_id, denied_hash) = site.request(A, "activate");
    service.stop();

    let service = site.serve("http://127.0.0.1:9");
    assert_eq!(service.inbox().len(), 2);
    assert_eq!(service.decide(&review_id, &review_hash, "approve").0, 200);
    assert_eq!(service.decide(&denied_id, &denied_hash, "deny").0, 200);
    site.ok(A, "review", &acting(&["--approval", &review_id]));
    site.refused(
        A,
        "activate",
        &acting(&["--approval", &denied_id]),
        "extension_approval_denied",
    );
    // A denied request is not reused; a new one needs a new decision.
    let (activate_id, activate_hash) = site.request(A, "activate");
    assert_ne!(activate_id, denied_id);
    assert_eq!(activate_hash, denied_hash);
    assert_eq!(
        service.decide(&activate_id, &activate_hash, "approve").0,
        200
    );
    site.ok(A, "activate", &acting(&["--approval", &activate_id]));
    assert!(text(&site.ok(A, "load", &acting(&[]))["instructions"]).contains(BODY_CONTROL));
    service.stop();
}

#[test]
fn another_project_cannot_see_or_use_the_skill() {
    let site = Site::migrated();
    let activation = site.activate(A);
    assert_eq!(site.visible(A), (vec![SKILL.into()], vec![SKILL.into()]));

    assert_eq!(site.visible(B), (vec![], vec![]));
    assert_eq!(site.ok(B, "list", &[])["extensions"], json!([]));
    let before = site.state();
    let audit = site.rows("extension_audit");
    let approval = ["--approval", activation.as_str()];
    let commands: [(&str, Vec<&str>); 7] = [
        ("inspect", vec![]),
        ("request-approval", vec!["--operation", "activate"]),
        ("review", [&["--actor", "operator"], &approval[..]].concat()),
        (
            "activate",
            [&["--actor", "operator"], &approval[..]].concat(),
        ),
        ("load", vec!["--actor", "operator"]),
        ("deactivate", vec!["--actor", "operator"]),
        ("revoke", vec!["--actor", "operator"]),
    ];
    // The existing foreign skill and an unknown one answer alike.
    for (command, rest) in &commands {
        for id in [SKILL, "no-such-skill"] {
            let mut args = vec!["--extension", id, "--extension-version", VERSION];
            args.extend(rest);
            site.refused(B, command, &args, "extension_not_found");
        }
    }
    assert_eq!(site.state(), before);
    assert_eq!(site.rows("extension_audit"), audit);

    // Even with its own copy, project B cannot spend project A's approval.
    site.install(B);
    let review = site.approved(B, "review");
    site.ok(B, "review", &acting(&["--approval", &review]));
    site.refused(
        B,
        "activate",
        &acting(&approval),
        "extension_approval_denied",
    );
    site.refused(B, "load", &acting(&[]), "extension_not_active");
    assert_eq!(site.visible(B), (vec![], vec![]));
}

#[test]
fn refused_approvals_change_no_state() {
    let site = Site::migrated();
    site.install(A);
    let present = |command: &str, id: &str, label: &str| {
        let before = site.state();
        site.refused(A, command, &acting(&["--approval", id]), label);
        assert_eq!(site.state(), before, "{command} {label}");
    };

    let (pending, _) = site.request(A, "review");
    present("review", &pending, "extension_approval_pending");
    present("review", "approval-999999", "extension_approval_missing");
    present("review", "not a token", "extension_approval_ref");
    site.store().deny(&pending).unwrap();
    present("review", &pending, "extension_approval_denied");
    let activation = site.approved(A, "activate");
    present("review", &activation, "extension_approval_mismatch");
    present("activate", &activation, "extension_permission_unreviewed");
    let expired = site.approved(A, "review");
    site.execute(&format!(
        "UPDATE approvals SET created_at = 1, expires_at = 2 WHERE id = '{expired}'"
    ));
    present("review", &expired, "extension_approval_expired");

    let review = site.approved(A, "review");
    site.ok(A, "review", &acting(&["--approval", &review]));
    present("activate", &review, "extension_approval_mismatch");
    present("activate", "approval-999999", "extension_approval_missing");
    let (pending, _) = site.request(A, "activate");
    present("activate", &pending, "extension_approval_pending");
    site.store().deny(&pending).unwrap();
    present("activate", &pending, "extension_approval_denied");
    let expired = site.approved(A, "activate");
    site.execute(&format!(
        "UPDATE approvals SET created_at = 1, expires_at = 2 WHERE id = '{expired}'"
    ));
    present("activate", &expired, "extension_approval_expired");
    site.refused(
        A,
        "deactivate",
        &acting(&[]),
        "extension_activation_not_found",
    );

    // Control: the untouched approval still works, and verification did not
    // consume it.
    site.ok(A, "activate", &acting(&["--approval", &activation]));
    let row = site.store().try_get(&activation).unwrap().unwrap();
    assert!(format!("{:?}", row.status).starts_with("Approved"));
}

#[test]
fn an_approval_for_another_installed_version_authorizes_nothing() {
    const OTHER: &str = "1.1.0";
    let site = Site::migrated();
    let first = site.install(A);
    let manifest = site.manifest();
    let mut value: Value = serde_json::from_str(&fs::read_to_string(&manifest).unwrap()).unwrap();
    value["version"] = json!(OTHER);
    value["permissions"][0]["target"] = json!("reports/other-report.json");
    fs::write(&manifest, value.to_string()).unwrap();
    // The frontmatter must name the manifest version.
    let skill = site.package().join("SKILL.md");
    let body = fs::read_to_string(&skill).unwrap();
    assert!(body.contains(VERSION));
    fs::write(&skill, body.replacen(VERSION, OTHER, 1)).unwrap();
    let second = site.install(A);
    assert_eq!(second["version"], OTHER);
    assert_ne!(second["permission_digest"], first["permission_digest"]);

    let other_target = ["--extension", SKILL, "--extension-version", OTHER];
    let other = |operation: &str| {
        let value = site.ok(
            A,
            "request-approval",
            &[&other_target[..], &["--operation", operation]].concat(),
        );
        let id = text(&value["approval_id"]);
        site.approve(&id);
        id
    };
    let other_review = other("review");
    let other_activation = other("activate");
    let refuse = |command: &str, id: &str| {
        let before = site.state();
        site.refused(
            A,
            command,
            &acting(&["--approval", id]),
            "extension_approval_mismatch",
        );
        assert_eq!(site.state(), before, "{command}");
    };
    refuse("review", &other_review);
    // Reviewed with its own approval, so only the foreign approval can stop
    // the activation.
    let review = site.approved(A, "review");
    site.ok(A, "review", &acting(&["--approval", &review]));
    refuse("activate", &other_activation);

    // Control: both refused approvals work for the version they name.
    for (command, id) in [("review", &other_review), ("activate", &other_activation)] {
        let acting = ["--actor", "operator", "--approval", id.as_str()];
        site.ok(A, command, &[&other_target[..], &acting].concat());
    }
}

#[test]
fn unsafe_packages_and_manifests_are_refused_without_rows() {
    let site = Site::migrated();
    let empty = site.state();
    let package = site.package();
    let refuse = |label: &str| {
        site.install_refused(label);
        assert_eq!(site.state(), empty, "{label}");
        assert_eq!(site.rows("extension_audit").len(), 0, "{label}");
    };

    let extra = package.join("assets");
    fs::create_dir(&extra).unwrap();
    let outside = site.path("outside.txt");
    fs::write(&outside, "outside").unwrap();
    symlink(&outside, extra.join("link")).unwrap();
    refuse("extension_package_entry");
    fs::remove_file(extra.join("link")).unwrap();
    symlink(site.path(A), extra.join("dir-link")).unwrap();
    refuse("extension_package_entry");
    fs::remove_file(extra.join("dir-link")).unwrap();
    let fifo = extra.join("fifo");
    assert!(
        Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap()
            .success()
    );
    refuse("extension_package_entry");
    fs::remove_file(&fifo).unwrap();
    let large = fs::File::create(extra.join("large.bin")).unwrap();
    large.set_len(4 * 1024 * 1024 + 1).unwrap();
    refuse("extension_file_size");
    fs::remove_file(extra.join("large.bin")).unwrap();

    let skill = fs::read(package.join("SKILL.md")).unwrap();
    fs::remove_file(package.join("SKILL.md")).unwrap();
    refuse("extension_skill_missing");
    fs::write(package.join("SKILL.md"), &skill).unwrap();
    let moved = site.path("skill/moved");
    fs::rename(&package, &moved).unwrap();
    refuse("extension_package_dir");
    symlink(&moved, &package).unwrap();
    refuse("extension_package_dir");
    fs::remove_file(&package).unwrap();
    fs::rename(&moved, &package).unwrap();

    let manifest = site.manifest();
    let good = fs::read_to_string(&manifest).unwrap();
    let edit = |change: &dyn Fn(&mut Value)| {
        let mut value: Value = serde_json::from_str(&good).unwrap();
        change(&mut value);
        fs::write(&manifest, value.to_string()).unwrap();
    };
    edit(&|value| value["surprise"] = json!(true));
    refuse("extension_manifest_unknown_key");
    edit(&|value| {
        value["type"] = json!("tool");
        value["entry_points"] = json!([{"kind": "script", "path": "scripts/collect.sh"}]);
    });
    refuse("extension_type_unsupported");
    fs::write(&manifest, " ".repeat(16 * 1024 + 1)).unwrap();
    refuse("extension_manifest_size");
    fs::remove_file(&manifest).unwrap();
    refuse("extension_manifest_file");
    symlink(&outside, &manifest).unwrap();
    refuse("extension_manifest_file");
    fs::remove_file(&manifest).unwrap();
    fs::write(&manifest, &good).unwrap();

    // Control: the restored package installs. Changing any file afterwards
    // under the same id and version is detected and keeps the first install.
    site.install(A);
    let installed = site.state();
    fs::write(package.join("scripts/collect.sh"), "tampered").unwrap();
    site.install_refused("extension_integrity_conflict");
    assert_eq!(site.state(), installed);
}

#[test]
fn revocation_leaves_no_residual_availability() {
    let site = Site::migrated();
    let activation = site.activate(A);
    assert_eq!(site.visible(A), (vec![SKILL.into()], vec![SKILL.into()]));
    site.ok(A, "load", &acting(&[]));

    let revoked = site.ok(A, "revoke", &acting(&[]));
    assert_keys(&revoked, ACTIVATION_KEYS);
    assert_eq!(revoked["state"], "revoked");
    assert_eq!(site.visible(A), (vec![], vec![]));
    assert_eq!(
        site.ok(A, "list", &[])["extensions"][0]["availability"],
        "denied"
    );

    let before = site.state();
    site.refused(A, "load", &acting(&[]), "extension_not_active");
    // The activation approval is still approved and unexpired.
    let row = site.store().try_get(&activation).unwrap().unwrap();
    assert!(format!("{:?}", row.status).starts_with("Approved"));
    assert!(row.expires_at.unwrap() > site.store().now_unix_seconds());
    site.refused(
        A,
        "activate",
        &acting(&["--approval", &activation]),
        "extension_scope_restricted",
    );
    site.refused(
        A,
        "request-approval",
        &target(&["--operation", "activate"]),
        "extension_scope_restricted",
    );
    // Neither a deactivation nor a re-install lifts the restriction.
    assert_eq!(site.ok(A, "deactivate", &acting(&[]))["state"], "revoked");
    assert_eq!(site.install(A)["already_installed"], true);
    assert_eq!(site.state(), before);
    // The refusal does not depend on the bounded activation listing: rows of
    // other scopes sorting before the project row do not hide the revocation.
    let conn = rusqlite::Connection::open(&site.db).unwrap();
    for n in 0..300 {
        conn.execute(
            "INSERT INTO extension_activations
             SELECT project_id, install_seq, 'agent', ?1, 'deactivated', NULL,
                    updated_by, created_at, updated_at
             FROM extension_activations WHERE scope_kind = 'project' AND state = 'revoked' LIMIT 1",
            [format!("agent-{n:03}")],
        )
        .unwrap();
    }
    drop(conn);
    site.refused(
        A,
        "request-approval",
        &target(&["--operation", "review"]),
        "extension_scope_restricted",
    );
}

#[test]
fn a_quarantined_skill_gets_no_activation_request() {
    let site = Site::migrated();
    site.install(A);
    let advisory = json!({
        "schema_version": 1,
        "advisory_id": "revocation-1",
        "kind": "revocation",
        "extension_id": SKILL,
        "version": VERSION,
        "severity": "high",
        "reason": "bad_release",
        "issuer": "operator",
    });
    Orchestrator::from_database(Database::open(&site.db).unwrap())
        .record_extension_advisory(
            &ExtensionAdvisoryRequest {
                scope: ExtensionAdvisoryScope::Project(A),
                definition_json: &advisory.to_string(),
                actor: "operator",
            },
            &SystemClock,
            &Redactor::empty(),
        )
        .unwrap();
    let before = site.state();
    site.refused(
        A,
        "request-approval",
        &target(&["--operation", "activate"]),
        "extension_quarantined",
    );
    assert_eq!(site.state(), before);
}

#[test]
fn a_service_without_extensions_runs_tasks_as_before() {
    let site = Site::empty();
    let provider = report_provider();
    let mut service = site.serve(&provider.base_url());
    service.complete_task("task-plain");
    service.stop();
    assert_eq!(provider.request_count(), 2);
    assert_eq!(
        site.ok(A, "list", &[]),
        json!({"project_id": A, "extensions": [], "truncated": false})
    );
    assert_eq!(site.visible(A), (vec![], vec![]));
    for table in STATE_TABLES.iter().filter(|table| **table != "approvals") {
        assert!(site.rows(table).is_empty(), "{table}");
    }
    assert!(site.rows("extension_audit").is_empty());
}

#[test]
fn a_missing_or_foreign_database_is_refused_before_any_write() {
    let site = Site::migrated();
    let install = site.install_args();
    let install: Vec<&str> = install.iter().map(String::as_str).collect();
    let commands: Vec<(&str, Vec<&str>)> = vec![
        ("install", install),
        ("list", vec![]),
        ("inspect", target(&[])),
        ("request-approval", target(&["--operation", "review"])),
        ("review", acting(&["--approval", "approval-000001"])),
        ("activate", acting(&["--approval", "approval-000001"])),
        ("load", acting(&[])),
        ("deactivate", acting(&[])),
        ("revoke", acting(&[])),
    ];

    let missing = site.path("missing.sqlite");
    let garbage = site.path("garbage.sqlite");
    fs::write(
        &garbage,
        "not a database, but long enough to be read as one",
    )
    .unwrap();
    let link = site.path("link.sqlite");
    symlink(&site.db, &link).unwrap();
    let older = site.path("older.sqlite");
    let newer = site.path("newer.sqlite");
    let unmigrated = site.path("unmigrated.sqlite");
    drop(Database::open(&unmigrated).unwrap());
    for (path, sql) in [
        (
            &older,
            "DELETE FROM schema_migrations WHERE version = (SELECT MAX(version) FROM schema_migrations)",
        ),
        (
            &newer,
            "UPDATE schema_migrations SET version = version + 1 WHERE version = (SELECT MAX(version) FROM schema_migrations)",
        ),
    ] {
        fs::copy(&site.db, path).unwrap();
        let conn = rusqlite::Connection::open(path).unwrap();
        assert_eq!(conn.execute(sql, []).unwrap(), 1);
    }

    for (path, label) in [
        (&missing, "extension_database"),
        (&garbage, "extension_database"),
        (&link, "extension_database"),
        (&unmigrated, "extension_schema"),
        (&older, "extension_schema"),
        (&newer, "extension_schema"),
    ] {
        let before = fs::read(path).ok();
        for (command, rest) in &commands {
            let (code, stdout, stderr) = site.run(path, A, command, rest);
            assert_eq!(
                (code, stdout.as_str(), stderr),
                (1, "", format!("error: {label}\n")),
                "{command} {path:?}"
            );
        }
        assert_eq!(fs::read(path).ok(), before, "{path:?} changed");
    }
    assert!(!missing.exists());
}

#[test]
fn a_busy_database_is_refused_after_a_bounded_wait() {
    let site = Site::migrated();
    site.install(A);
    let before = site.state();
    let writer = rusqlite::Connection::open(&site.db).unwrap();
    writer.execute_batch("BEGIN IMMEDIATE").unwrap();
    let started = Instant::now();
    site.refused(A, "revoke", &acting(&[]), "extension_database_busy");
    site.refused(
        A,
        "request-approval",
        &target(&["--operation", "review"]),
        "extension_approval_store",
    );
    assert!(started.elapsed() < Duration::from_secs(30));
    // Readers are not blocked by the writer.
    site.ok(A, "inspect", &target(&[]));
    writer.execute_batch("ROLLBACK").unwrap();
    assert_eq!(site.state(), before);
    site.request(A, "review");
}

fn unix_now() -> i64 {
    SystemClock.now_unix_seconds()
}

/// `created_at` and `expires_at` come from separate clock reads that can
/// straddle a second, so each is bounded by the request window on its own.
fn assert_requested_lifetime(
    created_at: i64,
    expires_at: i64,
    seconds: i64,
    window: std::ops::RangeInclusive<i64>,
) {
    assert!(window.contains(&created_at), "{created_at} {window:?}");
    assert!(
        window.contains(&(expires_at - seconds)),
        "{expires_at} - {seconds} {window:?}"
    );
}

#[test]
fn approval_requests_are_bounded_reused_and_always_expire() {
    let site = Site::migrated();
    site.install(A);
    let request = |seconds: &str| {
        site.ok(
            A,
            "request-approval",
            &target(&["--operation", "review", "--expires-in-seconds", seconds]),
        )
    };
    let empty = site.state();
    for seconds in ["59", "3601", "0", "-1"] {
        site.refused(
            A,
            "request-approval",
            &target(&["--operation", "review", "--expires-in-seconds", seconds]),
            "extension_approval_expiry",
        );
    }
    assert_eq!(site.state(), empty);

    let before = unix_now();
    let first = request("600");
    assert_eq!(first["created"], true);
    // Same scope: the pending request and its original expiry are kept.
    let again = request("3600");
    assert_eq!(again["created"], false);
    assert_eq!(again["approval_id"], first["approval_id"]);
    assert_eq!(again["expires_at"], first["expires_at"]);
    // A shorter validity than the pending request offers needs its own one.
    let shorter = request("120");
    assert_eq!(shorter["created"], true);
    assert_ne!(shorter["approval_id"], first["approval_id"]);
    let after = unix_now();
    let store = site.store();
    let pending = store.try_list_pending().unwrap();
    assert_eq!(pending.len(), 2);
    for approval in pending {
        let seconds = if approval.id == text(&first["approval_id"]) {
            600
        } else {
            assert_eq!(approval.id, text(&shorter["approval_id"]));
            120
        };
        assert_requested_lifetime(
            approval.created_at,
            approval.expires_at.unwrap(),
            seconds,
            before..=after,
        );
        assert!(!approval.one_time);
    }

    // The pending cap refuses a further distinct request.
    let mut scope = store
        .try_get(&text(&first["approval_id"]))
        .unwrap()
        .unwrap()
        .scope;
    scope.project_id = "project-c".into();
    while store.try_list_pending().unwrap().len() < 64 {
        store.submit(scope.clone(), None, false).unwrap();
    }
    let full = site.state();
    site.refused(
        A,
        "request-approval",
        &target(&["--operation", "review", "--expires-in-seconds", "60"]),
        "extension_approval_limit",
    );
    assert_eq!(site.state(), full);
}

/// ADR 0160: an approval created at or before the latest emergency-stop
/// activation is stale; the extension command path refuses it with
/// `extension_approval_invalidated` and a fresh post-stop approval works.
#[test]
fn an_active_emergency_stop_gates_pre_stop_extension_approvals() {
    let site = Site::empty();
    let service = site.serve("http://127.0.0.1:9");
    site.install(A);
    // Decided before the stop: still usable only while no later stop exists.
    let (early_id, early_hash) = site.request(A, "activate");
    assert_eq!(service.decide(&early_id, &early_hash, "approve").0, 200);
    // Requested before the stop but still pending when the stop activates.
    let (stale_id, stale_hash) = site.request(A, "review");
    let (status, body) = service.post("/api/v1/emergency-stop", &json!({}));
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["emergency_stop"]["active"], true);
    let activated_at = body["emergency_stop"]["activated_at"]
        .as_i64()
        .expect("emergency stop activated_at");
    // The pre-stop pending approval is stale against the watermark: the
    // decision route refuses it with the fixed 409 label, no state change.
    let (status, body) = service.decide(&stale_id, &stale_hash, "approve");
    assert_eq!(status, 409, "{body}");
    assert_eq!(body["error"], "emergency_stop_authority");
    // A request created after the activation is decidable and works. The
    // watermark is the activation second on the system clock, so poll with a
    // bound until the clock second has strictly passed it instead of a fixed
    // wall-clock sleep.
    let deadline = Instant::now() + Duration::from_secs(5);
    while SystemClock.now_unix_seconds() <= activated_at {
        assert!(Instant::now() < deadline, "clock did not pass activated_at");
        thread::sleep(Duration::from_millis(25));
    }
    let (id, hash) = site.request(A, "review");
    let (status, body) = service.decide(&id, &hash, "approve");
    assert_eq!(status, 200, "{body}");
    site.ok(A, "review", &acting(&["--approval", &id]));
    // The pre-stop approval can no longer authorize an extension command.
    site.refused(
        A,
        "activate",
        &acting(&["--approval", &early_id]),
        "extension_approval_invalidated",
    );
    site.refused(A, "load", &acting(&[]), "extension_not_active");
    let (_, report) = service.get("/api/v1/emergency-stop");
    assert_eq!(report["emergency_stop"]["active"], true);
    service.stop();
}

/// ADR 0160 same-second boundary: an extension approval request made at or
/// before the emergency-stop watermark is refused with the fixed
/// `extension_approval_invalidated` label and writes no pending approval; a
/// request after the watermark succeeds.
#[test]
fn extension_approval_request_in_the_watermark_second_is_refused() {
    let site = Site::migrated();
    site.install(A);
    let stated = SystemClock.now_unix_seconds();
    // Activate the stop with a watermark slightly ahead of the wall clock so
    // the request below deterministically lands at or before the watermark.
    let activated_at = stated + 2;
    {
        let mut db = Database::open(&site.db).unwrap();
        db.activate_emergency_stop("owner", &FixedClock::new(activated_at))
            .expect("activate stop");
    }
    let approvals_before: i64 = rusqlite::Connection::open(&site.db)
        .unwrap()
        .query_row("SELECT COUNT(*) FROM approvals", [], |row| row.get(0))
        .unwrap();
    site.refused(
        A,
        "request-approval",
        &target(&["--operation", "review"]),
        "extension_approval_invalidated",
    );
    let approvals_after: i64 = rusqlite::Connection::open(&site.db)
        .unwrap()
        .query_row("SELECT COUNT(*) FROM approvals", [], |row| row.get(0))
        .unwrap();
    assert_eq!(
        approvals_after, approvals_before,
        "no dead-on-arrival approval is inserted"
    );
    let deadline = Instant::now() + Duration::from_secs(5);
    while SystemClock.now_unix_seconds() <= activated_at {
        assert!(Instant::now() < deadline, "clock did not pass activated_at");
        thread::sleep(Duration::from_millis(25));
    }
    let (id, _) = site.request(A, "review");
    let pending = site.store().try_get(&id).unwrap().unwrap();
    assert!(
        pending.created_at > activated_at,
        "the fresh request is created after the watermark"
    );
}

#[test]
fn extensions_route_shows_real_extension_state_without_exposing_body() {
    let site = Site::empty();
    let provider = report_provider();
    let service = site.serve(&provider.base_url());
    let path = format!("/api/v1/projects/{A}/extensions");
    let (status, body) = service.get(&path);
    assert_eq!(status, 200, "{body}");
    assert_keys(
        &body,
        &["contract_version", "project_id", "extensions", "truncated"],
    );
    assert_eq!(body["contract_version"], 18);
    assert_eq!(body["project_id"], A);
    assert_eq!(body["extensions"], json!([]));
    assert_eq!(body["truncated"], false);

    let installed = site.install(A);
    // Positive control: the instruction body really is stored in the database
    // before the route response is checked for its absence.
    let stored_installs = site.rows("extension_installs");
    assert!(
        stored_installs.iter().any(|row| row.contains(BODY_CONTROL)),
        "positive control: instruction body must be stored in extension_installs"
    );
    let (status, body) = service.get(&path);
    assert_eq!(status, 200, "{body}");
    let rows = body["extensions"].as_array().unwrap();
    assert_eq!(rows.len(), 1);
    assert_keys(
        &rows[0],
        &[
            "extension_id",
            "version",
            "extension_type",
            "name",
            "install_scope",
            "install_state",
            "requested_permissions",
            "credential_names",
            "permission_digest",
            "review_state",
            "project_activation_state",
        ],
    );
    assert_eq!(rows[0]["extension_id"], SKILL);
    assert_eq!(rows[0]["version"], VERSION);
    assert_eq!(rows[0]["extension_type"], "skill");
    assert_eq!(rows[0]["name"], "Release notes");
    assert_eq!(rows[0]["install_scope"], "project");
    assert_eq!(rows[0]["install_state"], "installed_disabled");
    assert_eq!(
        rows[0]["requested_permissions"],
        json!([{"kind": "file_read", "target": "reports/test-report.json"}])
    );
    assert_eq!(rows[0]["credential_names"], json!(["docs-token"]));
    assert_eq!(rows[0]["permission_digest"], installed["permission_digest"]);
    assert_eq!(rows[0]["review_state"], "unreviewed");
    assert_eq!(rows[0]["project_activation_state"], "inactive");
    let raw = body.to_string();
    for absent in [
        BODY_CONTROL,
        SCRIPT_CANARY,
        "SKILL.md",
        "scripts/collect.sh",
        "installed_by",
        "approval",
        "operator",
    ] {
        assert!(!raw.contains(absent), "extension route leaks {absent}");
    }

    // The live route follows the real service state without a restart.
    let (review_id, review_hash) = site.request(A, "review");
    let (status, decided) = service.decide(&review_id, &review_hash, "approve");
    assert_eq!(status, 200, "{decided}");
    site.ok(A, "review", &acting(&["--approval", &review_id]));
    let (activate_id, activate_hash) = site.request(A, "activate");
    let (_, body) = service.get(&path);
    assert_eq!(body["extensions"][0]["review_state"], "reviewed");
    assert_eq!(
        body["extensions"][0]["project_activation_state"],
        "inactive"
    );
    let (status, decided) = service.decide(&activate_id, &activate_hash, "approve");
    assert_eq!(status, 200, "{decided}");
    site.ok(A, "activate", &acting(&["--approval", &activate_id]));
    let (_, body) = service.get(&path);
    assert_eq!(body["extensions"][0]["project_activation_state"], "active");
    assert!(!body.to_string().contains(BODY_CONTROL));
    site.ok(A, "deactivate", &acting(&[]));
    let (_, body) = service.get(&path);
    assert_eq!(
        body["extensions"][0]["project_activation_state"],
        "inactive"
    );
    site.ok(A, "revoke", &acting(&[]));
    let (_, body) = service.get(&path);
    assert_eq!(body["extensions"][0]["project_activation_state"], "denied");

    let (status, body) = service.get("/api/v1/projects/project-b/extensions");
    assert_eq!(status, 403, "{body}");
    assert_eq!(body["error"], "project not allowed");
    let (status, body) = service.get(&format!("{path}?scope=all"));
    assert_eq!(status, 400, "{body}");
    assert_eq!(body["error"], "invalid_query");
    service.stop();
}
