use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::{Duration, Instant};

use impkeeper_security::enrollment_store::EnrollmentTokenStore;
use impkeeper_security::session_store::SessionStore;
use serde_json::Value;

const ORIGIN: &str = "http://localhost:5173";

fn run_cli(args: &[&str]) -> (i32, String, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_impkeeper"))
        .args(args)
        .output()
        .expect("run impkeeper");
    (
        output.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

fn is_generated_token(token: &str) -> bool {
    token.len() == 71
        && token.starts_with("enroll-")
        && token[7..]
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn mode_of(path: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    fs::metadata(path).expect("metadata").permissions().mode() & 0o777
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

struct ServeProcess {
    child: Child,
    stdout: Receiver<String>,
    stderr: Option<thread::JoinHandle<String>>,
    lines: Vec<String>,
}

impl ServeProcess {
    fn ready_address(&mut self) -> SocketAddr {
        let ready_line = self
            .stdout
            .recv_timeout(Duration::from_secs(30))
            .expect("read product API ready line");
        self.lines.push(ready_line.clone());
        assert!(
            ready_line.starts_with(
                "{\"contract_version\":35,\"kind\":\"product_api_ready\",\"address\":\""
            ),
            "ready line shape and key order: {ready_line}"
        );
        let ready: Value = serde_json::from_str(&ready_line).expect("ready JSON");
        assert_eq!(ready["contract_version"], 35);
        assert_eq!(ready["kind"], "product_api_ready");
        ready["address"]
            .as_str()
            .expect("bound address")
            .parse()
            .expect("socket address")
    }

    fn stop(mut self) -> (i32, String, Vec<String>) {
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            match self.child.try_wait().expect("poll serve") {
                Some(status) => {
                    while let Ok(line) = self.stdout.try_recv() {
                        self.lines.push(line);
                    }
                    let stderr = self
                        .stderr
                        .take()
                        .expect("stderr handle")
                        .join()
                        .expect("join stderr");
                    let lines = std::mem::take(&mut self.lines);
                    return (status.code().unwrap_or(-1), stderr, lines);
                }
                None if Instant::now() >= deadline => {
                    let _ = self.child.kill();
                    let _ = self.child.wait();
                    panic!("serve did not stop before the deadline");
                }
                None => thread::sleep(Duration::from_millis(20)),
            }
        }
    }
}

impl Drop for ServeProcess {
    fn drop(&mut self) {
        if self.child.try_wait().ok().flatten().is_none() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

fn serve_args(
    db: &Path,
    root: &Path,
    audit_db: &Path,
    token_file: &Path,
    stop_file: &Path,
) -> Vec<String> {
    vec![
        "serve".into(),
        "--db".into(),
        db.display().to_string(),
        "--project".into(),
        "project-a".into(),
        "--project-root".into(),
        root.display().to_string(),
        "--report".into(),
        "reports/test-report.json".into(),
        "--base-url".into(),
        "http://127.0.0.1:9".into(),
        "--model".into(),
        "fixture-model".into(),
        "--model-version".into(),
        "1".into(),
        "--owner".into(),
        "cli-enrollment".into(),
        "--poll-millis".into(),
        "200".into(),
        "--stop-file".into(),
        stop_file.display().to_string(),
        "--api-addr".into(),
        "127.0.0.1:0".into(),
        "--api-allowed-origin".into(),
        ORIGIN.into(),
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

fn enroll(addr: SocketAddr, token: &str) -> (u16, String) {
    let request = format!(
        "POST /api/v1/auth/enroll HTTP/1.1\r\nHost: localhost\r\nX-Enrollment-Token: {token}\r\nX-Device-Name: cli-enrollment-device\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    );
    let (status, _, body) = raw_http(addr, &request);
    (status, body)
}

#[test]
fn cli_enrollment_issue_creates_private_token_file_without_printing_it() {
    let dir = tempfile::tempdir().expect("tempdir");
    let token_file = dir.path().join("enroll.token");
    let path_text = token_file.display().to_string();
    let (code, stdout, stderr) = run_cli(&["enrollment", "issue", "--token-file", &path_text]);
    assert_eq!(code, 0, "issue failed: {stderr}");
    assert!(stderr.is_empty(), "unexpected stderr: {stderr}");
    let issued: Value = serde_json::from_str(&stdout).expect("issue JSON");
    assert_eq!(issued["token_file"], path_text.as_str());
    assert_eq!(issued["issued"], true);
    assert_eq!(
        issued.as_object().expect("object").len(),
        2,
        "issue output must carry only token_file and issued"
    );
    let content = fs::read_to_string(&token_file).expect("read token file");
    assert!(is_generated_token(&content), "token format: {content}");
    assert!(
        !stdout.contains(&content) && !stderr.contains(&content),
        "issue output leaked the token value"
    );
    assert_eq!(mode_of(&token_file), 0o600);

    let shown_file = dir.path().join("shown.token");
    let shown_path = shown_file.display().to_string();
    let (code, stdout, _) = run_cli(&["enrollment", "issue", "--token-file", &shown_path]);
    assert_eq!(code, 0);
    let (code, stdout_show, stderr_show) =
        run_cli(&["enrollment", "show", "--token-file", &shown_path]);
    assert_eq!(code, 0, "show failed: {stderr_show}");
    let shown: Value = serde_json::from_str(&stdout_show).expect("show JSON");
    assert_eq!(shown["token_file"], shown_path.as_str());
    let shown_token = shown["enrollment_token"]
        .as_str()
        .expect("enrollment_token");
    assert!(is_generated_token(shown_token));
    assert_eq!(
        fs::read_to_string(&shown_file).expect("read shown"),
        shown_token
    );
    assert_eq!(shown.as_object().expect("object").len(), 2);
    assert!(!stdout.contains(shown_token), "issue leaked another token");
}

#[test]
fn cli_enrollment_issue_refuses_existing_paths_and_invalid_inputs() {
    let dir = tempfile::tempdir().expect("tempdir");
    let existing = dir.path().join("existing.token");
    fs::write(&existing, "existing-token-content-123456").expect("write");
    let (code, _, stderr) = run_cli(&[
        "enrollment",
        "issue",
        "--token-file",
        &existing.display().to_string(),
    ]);
    assert_ne!(code, 0);
    assert!(
        stderr.contains("invalid enrollment input: enrollment_token_file"),
        "stderr: {stderr}"
    );
    assert_eq!(
        fs::read_to_string(&existing).expect("read"),
        "existing-token-content-123456"
    );

    let victim = dir.path().join("victim.txt");
    fs::write(&victim, "untouched").expect("victim");
    let link = dir.path().join("link.token");
    std::os::unix::fs::symlink(&victim, &link).expect("symlink");
    let (code, _, stderr) = run_cli(&[
        "enrollment",
        "issue",
        "--token-file",
        &link.display().to_string(),
    ]);
    assert_ne!(code, 0);
    assert!(stderr.contains("invalid enrollment input: enrollment_token_file"));
    assert_eq!(fs::read_to_string(&victim).expect("victim"), "untouched");
    assert!(
        fs::symlink_metadata(&link)
            .expect("meta")
            .file_type()
            .is_symlink()
    );

    let directory = dir.path().join("as-dir");
    fs::create_dir(&directory).expect("dir");
    let (code, _, stderr) = run_cli(&[
        "enrollment",
        "issue",
        "--token-file",
        &directory.display().to_string(),
    ]);
    assert_ne!(code, 0);
    assert!(stderr.contains("invalid enrollment input: enrollment_token_file"));

    let missing_parent = dir.path().join("missing").join("enroll.token");
    let (code, _, stderr) = run_cli(&[
        "enrollment",
        "issue",
        "--token-file",
        &missing_parent.display().to_string(),
    ]);
    assert_ne!(code, 0);
    assert!(stderr.contains("invalid enrollment input: enrollment_token_file"));

    let (code, _, stderr) = run_cli(&["enrollment", "issue", "--token-file", "bad\npath"]);
    assert_ne!(code, 0);
    assert!(stderr.contains("invalid enrollment input: enrollment_token_file"));

    let (code, _, _) = run_cli(&["enrollment", "issue"]);
    assert_eq!(code, 2, "missing --token-file is an argument error");
    let (code, _, _) = run_cli(&["enrollment", "unknown", "--token-file", "x"]);
    assert_eq!(code, 2, "unknown subcommand is an argument error");
}

#[test]
fn cli_enrollment_show_accepts_legacy_newline_and_refuses_invalid_sources() {
    let dir = tempfile::tempdir().expect("tempdir");
    let token = "a".repeat(20);
    for (name, content) in [
        ("plain.token", token.clone()),
        ("lf.token", format!("{token}\n")),
        ("crlf.token", format!("{token}\r\n")),
    ] {
        let path = dir.path().join(name);
        fs::write(&path, content).expect("write");
        let (code, stdout, stderr) = run_cli(&[
            "enrollment",
            "show",
            "--token-file",
            &path.display().to_string(),
        ]);
        assert_eq!(code, 0, "show {name} failed: {stderr}");
        let shown: Value = serde_json::from_str(&stdout).expect("show JSON");
        assert_eq!(shown["enrollment_token"], token.as_str());
    }

    let missing = dir.path().join("missing.token");
    let (code, _, stderr) = run_cli(&[
        "enrollment",
        "show",
        "--token-file",
        &missing.display().to_string(),
    ]);
    assert_ne!(code, 0);
    assert!(stderr.contains("invalid enrollment input: enrollment_token_file"));

    let directory = dir.path().join("directory");
    fs::create_dir(&directory).expect("dir");
    let (code, _, stderr) = run_cli(&[
        "enrollment",
        "show",
        "--token-file",
        &directory.display().to_string(),
    ]);
    assert_ne!(code, 0);
    assert!(stderr.contains("invalid enrollment input: enrollment_token_file"));

    let target = dir.path().join("target.token");
    fs::write(&target, &token).expect("target");
    let link = dir.path().join("link.token");
    std::os::unix::fs::symlink(&target, &link).expect("symlink");
    let (code, _, stderr) = run_cli(&[
        "enrollment",
        "show",
        "--token-file",
        &link.display().to_string(),
    ]);
    assert_ne!(code, 0);
    assert!(stderr.contains("invalid enrollment input: enrollment_token_file"));

    if Path::new("/dev/null").exists() {
        let (code, _, stderr) = run_cli(&["enrollment", "show", "--token-file", "/dev/null"]);
        assert_ne!(code, 0, "show on a character device must be refused");
        assert!(stderr.contains("invalid enrollment input: enrollment_token_file"));
    }

    for (name, content) in [
        ("empty.token", String::new()),
        ("short.token", "a".repeat(15)),
        ("long.token", "a".repeat(513)),
        ("space.token", format!("{} x", "a".repeat(20))),
        ("control.token", format!("{}\u{0}", "a".repeat(20))),
    ] {
        let path = dir.path().join(name);
        fs::write(&path, content).expect("write");
        let (code, _, stderr) = run_cli(&[
            "enrollment",
            "show",
            "--token-file",
            &path.display().to_string(),
        ]);
        assert_ne!(code, 0, "show {name} should be refused");
        assert!(
            stderr.contains("invalid enrollment input: enrollment_token_content"),
            "{name} stderr: {stderr}"
        );
    }
}

#[test]
fn cli_enrollment_reissue_rotates_atomically_and_refuses_invalid_files() {
    let dir = tempfile::tempdir().expect("tempdir");
    let token_file = dir.path().join("enroll.token");
    let path_text = token_file.display().to_string();
    let (code, _, stderr) = run_cli(&["enrollment", "issue", "--token-file", &path_text]);
    assert_eq!(code, 0, "issue failed: {stderr}");
    let before = fs::read_to_string(&token_file).expect("read");
    let before_mode = mode_of(&token_file);

    let (code, stdout, stderr) = run_cli(&["enrollment", "reissue", "--token-file", &path_text]);
    assert_eq!(code, 0, "reissue failed: {stderr}");
    assert!(stderr.is_empty(), "unexpected stderr: {stderr}");
    let reissued: Value = serde_json::from_str(&stdout).expect("reissue JSON");
    assert_eq!(reissued["token_file"], path_text.as_str());
    assert_eq!(reissued["reissued"], true);
    assert_eq!(
        reissued.as_object().expect("object").len(),
        2,
        "reissue output must carry only token_file and reissued"
    );
    let after = fs::read_to_string(&token_file).expect("read after");
    assert!(is_generated_token(&after));
    assert_ne!(after, before);
    assert!(!stdout.contains(&after) && !stdout.contains(&before));
    assert_eq!(mode_of(&token_file), before_mode);
    assert_eq!(mode_of(&token_file), 0o600);
    let leftovers: Vec<_> = fs::read_dir(dir.path())
        .expect("read dir")
        .map(|entry| {
            entry
                .expect("entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .filter(|name| name.contains(".tmp-"))
        .collect();
    assert!(
        leftovers.is_empty(),
        "temp files left behind: {leftovers:?}"
    );

    let (code, stdout_show, _) = run_cli(&["enrollment", "show", "--token-file", &path_text]);
    assert_eq!(code, 0);
    let shown: Value = serde_json::from_str(&stdout_show).expect("show JSON");
    assert_eq!(shown["enrollment_token"], after.as_str());

    let missing = dir.path().join("missing.token");
    let (code, _, stderr) = run_cli(&[
        "enrollment",
        "reissue",
        "--token-file",
        &missing.display().to_string(),
    ]);
    assert_ne!(code, 0);
    assert!(stderr.contains("invalid enrollment input: enrollment_token_file"));

    let target = dir.path().join("target.txt");
    fs::write(&target, &before).expect("target");
    let link = dir.path().join("link.token");
    std::os::unix::fs::symlink(&target, &link).expect("symlink");
    let (code, _, stderr) = run_cli(&[
        "enrollment",
        "reissue",
        "--token-file",
        &link.display().to_string(),
    ]);
    assert_ne!(code, 0);
    assert!(stderr.contains("invalid enrollment input: enrollment_token_file"));
    assert_eq!(fs::read_to_string(&target).expect("target"), before);

    let invalid = dir.path().join("invalid.token");
    fs::write(&invalid, "short").expect("invalid");
    let (code, _, stderr) = run_cli(&[
        "enrollment",
        "reissue",
        "--token-file",
        &invalid.display().to_string(),
    ]);
    assert_ne!(code, 0);
    assert!(stderr.contains("invalid enrollment input: enrollment_token_content"));
    assert_eq!(fs::read_to_string(&invalid).expect("invalid"), "short");

    let directory = dir.path().join("directory");
    fs::create_dir(&directory).expect("directory");
    let (code, _, stderr) = run_cli(&[
        "enrollment",
        "reissue",
        "--token-file",
        &directory.display().to_string(),
    ]);
    assert_ne!(code, 0, "reissue on a directory must be refused");
    assert!(stderr.contains("invalid enrollment input: enrollment_token_file"));
    assert!(directory.is_dir(), "directory must stay untouched");

    if Path::new("/dev/null").exists() {
        let (code, _, stderr) = run_cli(&["enrollment", "reissue", "--token-file", "/dev/null"]);
        assert_ne!(code, 0, "reissue on a character device must be refused");
        assert!(stderr.contains("invalid enrollment input: enrollment_token_file"));
    }
}

#[test]
fn cli_enrollment_issue_show_reissue_drive_serve_enrollment_rotation() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db = dir.path().join("service.sqlite");
    let root = dir.path().join("project-a");
    copy_fixture_project("project-a", &root);
    let audit_db = dir.path().join("audit.db");
    let empty_stop_one = dir.path().join("stop-one");
    let empty_stop_two = dir.path().join("stop-two");
    let token_file = dir.path().join("enroll.token");
    let path_text = token_file.display().to_string();

    let (code, _, stderr) = run_cli(&["enrollment", "issue", "--token-file", &path_text]);
    assert_eq!(code, 0, "issue failed: {stderr}");
    let first_token = fs::read_to_string(&token_file).expect("read first token");
    let (code, stdout_show, _) = run_cli(&["enrollment", "show", "--token-file", &path_text]);
    assert_eq!(code, 0);
    let shown: Value = serde_json::from_str(&stdout_show).expect("show JSON");
    assert_eq!(shown["enrollment_token"], first_token.as_str());

    // First service process consumes the CLI-issued token.
    let args = serve_args(&db, &root, &audit_db, &token_file, &empty_stop_one);
    let mut serve = spawn_serve_process(&args);
    let address = serve.ready_address();
    let (status, body) = enroll(address, &first_token);
    assert_eq!(status, 200, "CLI-issued token must enroll: {body}");
    let (status, _) = enroll(address, &first_token);
    assert_eq!(status, 401, "consumed token must be refused");
    fs::write(&empty_stop_one, "").expect("stop file");
    let (exit_code, stderr, stdout_lines) = serve.stop();
    assert_eq!(exit_code, 0, "serve stop failed: {stderr}");
    assert!(
        !stderr.contains(&first_token),
        "serve stderr leaked the token"
    );
    assert!(
        !stdout_lines.iter().any(|line| line.contains(&first_token)),
        "serve stdout leaked the token"
    );

    // Reissue the token file; a restarted service must accept only the new token.
    let (code, stdout, stderr) = run_cli(&["enrollment", "reissue", "--token-file", &path_text]);
    assert_eq!(code, 0, "reissue failed: {stderr}");
    let reissued: Value = serde_json::from_str(&stdout).expect("reissue JSON");
    assert_eq!(reissued["reissued"], true);
    let second_token = fs::read_to_string(&token_file).expect("read second token");
    assert_ne!(second_token, first_token);
    assert!(!stdout.contains(&second_token) && !stdout.contains(&first_token));

    let args = serve_args(&db, &root, &audit_db, &token_file, &empty_stop_two);
    let mut serve = spawn_serve_process(&args);
    let address = serve.ready_address();
    let (status, body) = enroll(address, &first_token);
    assert_eq!(
        status, 401,
        "the replaced token must be refused after restart: {body}"
    );
    let (status, body) = enroll(address, &second_token);
    assert_eq!(status, 200, "the reissued token must enroll: {body}");
    let (status, _) = enroll(address, &second_token);
    assert_eq!(status, 401, "the reissued token is one-time");
    fs::write(&empty_stop_two, "").expect("stop file");
    let (exit_code, stderr, stdout_lines) = serve.stop();
    assert_eq!(exit_code, 0, "second serve stop failed: {stderr}");
    assert!(
        !stderr.contains(&second_token) && !stderr.contains(&first_token),
        "serve stderr leaked a token"
    );
    assert!(
        !stdout_lines
            .iter()
            .any(|line| line.contains(&second_token) || line.contains(&first_token)),
        "serve stdout leaked a token"
    );
}

#[test]
fn cli_enrollment_contain_revokes_all_sessions_and_pending_tokens_with_audit() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db = dir.path().join("service.sqlite");
    let root = dir.path().join("project-a");
    copy_fixture_project("project-a", &root);
    let audit_db = dir.path().join("audit.db");
    let token_file = dir.path().join("enroll.token");
    let session_path = dir.path().join("sessions.sqlite");
    let store_path = dir.path().join("tokens.sqlite");
    let token_text = token_file.display().to_string();
    let session_text = session_path.display().to_string();
    let store_text = store_path.display().to_string();
    let audit_text = audit_db.display().to_string();
    let serve_with_stores = |stop: &Path| {
        let mut args = serve_args(&db, &root, &audit_db, &token_file, stop);
        args.extend([
            "--api-session-store".into(),
            session_text.clone(),
            "--api-enrollment-token-store".into(),
            store_text.clone(),
        ]);
        spawn_serve_process(&args)
    };
    let (code, _, stderr) = run_cli(&["enrollment", "issue", "--token-file", &token_text]);
    assert_eq!(code, 0, "{stderr}");
    let first = fs::read_to_string(&token_file).expect("token");

    let stop_one = dir.path().join("stop-one");
    let mut serve = serve_with_stores(&stop_one);
    assert_eq!(enroll(serve.ready_address(), &first).0, 200);
    fs::write(&stop_one, "").expect("stop file");
    assert_eq!(serve.stop().0, 0);
    let pending = "enroll-7777777777777777777777777777777777777777777777777777777777777777";
    EnrollmentTokenStore::open(&store_path)
        .expect("token store")
        .insert_pending(pending, 1)
        .expect("pending");

    let base = ["enrollment", "contain", "--session-store", &session_text];
    let full = [
        "--enrollment-token-store",
        &store_text,
        "--audit-db",
        &audit_text,
        "--service-stopped",
    ];
    // Missing confirmation or token-store choice is refused.
    let without_flag = [&base[..], &full[..4]].concat();
    assert_ne!(run_cli(&without_flag).0, 0);
    let without_choice = [&base[..], &full[2..]].concat();
    assert_ne!(run_cli(&without_choice).0, 0);
    // Do not create a schema at a typed but empty store path.
    let empty = dir.path().join("empty.sqlite");
    fs::write(&empty, []).expect("empty file");
    let empty_text = empty.display().to_string();
    let mut bad_tokens = [&base[..], &full[..]].concat();
    bad_tokens[5] = &empty_text;
    assert_ne!(run_cli(&bad_tokens).0, 0);
    let mut bad_sessions = [&base[..], &full[..]].concat();
    bad_sessions[3] = &empty_text;
    assert_ne!(run_cli(&bad_sessions).0, 0);
    assert_eq!(fs::metadata(empty).expect("empty store metadata").len(), 0);
    // An unusable audit database changes nothing.
    let missing = dir.path().join("missing.db").display().to_string();
    let mut bad_audit = [&base[..], &full[..]].concat();
    bad_audit[7] = &missing;
    assert_ne!(run_cli(&bad_audit).0, 0);
    let sessions = SessionStore::open(&session_path).expect("sessions");
    assert!(!sessions.list().expect("list")[0].revoked);

    // A failing token step still revokes sessions and is reported and audited.
    let trigger = rusqlite::Connection::open(&store_path).expect("conn");
    trigger
        .execute_batch(
            "CREATE TRIGGER fail_revoke BEFORE UPDATE ON enrollment_tokens
             BEGIN SELECT RAISE(ABORT, 'injected'); END;",
        )
        .expect("trigger");
    let command = [&base[..], &full[..]].concat();
    let (code, stdout, stderr) = run_cli(&command);
    assert_ne!(code, 0, "{stdout}");
    assert!(
        stderr.contains("pending_revoked=FAILED, sessions_revoked=1"),
        "{stderr}"
    );
    assert!(sessions.list().expect("list")[0].revoked);
    trigger
        .execute_batch("DROP TRIGGER fail_revoke;")
        .expect("drop");

    let (code, stdout, stderr) = run_cli(&command);
    assert_eq!(code, 0, "{stderr}");
    let result: Value = serde_json::from_str(&stdout).expect("JSON");
    assert_eq!(result["pending_revoked"], 1);
    assert_eq!(result["sessions_revoked"], 0);
    let audit = rusqlite::Connection::open(&audit_db).expect("audit");
    let outcomes: Vec<String> = audit
        .prepare("SELECT outcome FROM audit_log WHERE actor = 'operator-host' ORDER BY seq")
        .expect("prepare")
        .query_map([], |row| row.get(0))
        .expect("query")
        .collect::<Result<_, _>>()
        .expect("rows");
    assert_eq!(outcomes, ["started", "partial", "started", "completed"]);

    let id = sessions.list().expect("list")[0].session_id.clone();
    let (code, stdout, stderr) = run_cli(&[
        "enrollment",
        "revoke",
        "--session-store",
        &session_text,
        "--session",
        &id,
        "--audit-db",
        &audit_text,
    ]);
    assert_eq!(code, 0, "{stderr}");
    let result: Value = serde_json::from_str(&stdout).expect("JSON");
    assert_eq!(result["audited"], true);
    let rows: i64 = audit
        .query_row(
            "SELECT COUNT(*) FROM audit_log WHERE target = 'enrollment revoke'",
            [],
            |row| row.get(0),
        )
        .expect("count");
    assert_eq!(rows, 2);

    let stop_two = dir.path().join("stop-two");
    let mut serve = serve_with_stores(&stop_two);
    assert_eq!(enroll(serve.ready_address(), pending).0, 401);
    fs::write(&stop_two, "").expect("stop file");
    assert_eq!(serve.stop().0, 0);
}

fn spawn_serve_process(args: &[String]) -> ServeProcess {
    let mut child = Command::new(env!("CARGO_BIN_EXE_impkeeper"))
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn serve");
    let stdout = child.stdout.take().expect("stdout");
    let stderr = child.stderr.take().expect("stderr");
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
    ServeProcess {
        child,
        stdout: rx,
        stderr: Some(stderr),
        lines: Vec::new(),
    }
}
