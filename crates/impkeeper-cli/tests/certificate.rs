use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::{Duration, Instant};

use rustls::pki_types::pem::PemObject;
use serde_json::Value;

const ENROLL_TOKEN: &str = "enroll-token-7f3c9a2e51";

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

#[test]
fn cli_certificate_generate_writes_bounded_self_signed_pair_without_key_output() {
    let dir = tempfile::tempdir().expect("tempdir");
    let cert_path = dir.path().join("lan-cert.pem");
    let key_path = dir.path().join("lan-key.pem");
    let cert_text = cert_path.display().to_string();
    let key_text = key_path.display().to_string();
    let (code, stdout, stderr) = run_cli(&[
        "certificate",
        "generate",
        "--cert-file",
        &cert_text,
        "--key-file",
        &key_text,
        "--san",
        "192.168.1.20",
        "--san",
        "impkeeper.local",
        "--days",
        "30",
    ]);
    assert_eq!(code, 0, "certificate generate failed: {stderr}");
    assert!(stderr.is_empty(), "unexpected stderr: {stderr}");
    let generated: Value = serde_json::from_str(&stdout).expect("generated JSON");
    let keys: Vec<&str> = generated
        .as_object()
        .expect("object")
        .keys()
        .map(String::as_str)
        .collect();
    let mut expected = vec![
        "cert_file",
        "key_file",
        "generated",
        "san",
        "not_before",
        "not_after",
        "sha256_fingerprint",
    ];
    let mut actual = keys.clone();
    expected.sort_unstable();
    actual.sort_unstable();
    assert_eq!(actual, expected);
    assert_eq!(generated["cert_file"], cert_text.as_str());
    assert_eq!(generated["key_file"], key_text.as_str());
    assert_eq!(generated["generated"], true);
    assert_eq!(
        generated["san"],
        serde_json::json!(["192.168.1.20", "impkeeper.local"])
    );
    let not_before = generated["not_before"].as_i64().expect("not_before");
    let not_after = generated["not_after"].as_i64().expect("not_after");
    assert_eq!(not_before % 86_400, 0);
    assert_eq!(not_after - not_before, 30 * 86_400);
    let fingerprint = generated["sha256_fingerprint"]
        .as_str()
        .expect("fingerprint");
    assert_eq!(fingerprint.len(), 64);
    assert!(
        fingerprint
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    );
    assert_eq!(mode_of(&cert_path), 0o644);
    assert_eq!(mode_of(&key_path), 0o600);
    let cert_pem = fs::read_to_string(&cert_path).expect("cert pem");
    let key_pem = fs::read_to_string(&key_path).expect("key pem");
    assert!(cert_pem.contains("BEGIN CERTIFICATE"));
    assert!(key_pem.contains("BEGIN PRIVATE KEY"));
    assert!(
        !stdout.contains("PRIVATE KEY"),
        "stdout leaked key material"
    );
    assert!(
        !stderr.contains("PRIVATE KEY"),
        "stderr leaked key material"
    );
    assert!(
        !stdout.contains(key_pem.trim()) && !stderr.contains(key_pem.trim()),
        "key PEM leaked into CLI output"
    );
}

#[test]
fn cli_certificate_generate_refuses_invalid_inputs_and_existing_paths() {
    let dir = tempfile::tempdir().expect("tempdir");
    let cert_path = dir.path().join("cert.pem");
    let key_path = dir.path().join("key.pem");
    let cert_text = cert_path.display().to_string();
    let key_text = key_path.display().to_string();
    let base = |args: &mut Vec<String>| {
        args.extend([
            "certificate".into(),
            "generate".into(),
            "--cert-file".into(),
            cert_text.clone(),
            "--key-file".into(),
            key_text.clone(),
        ]);
    };

    // Missing --san is an argument error (exit code 2).
    let mut args: Vec<String> = Vec::new();
    base(&mut args);
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let (code, _, _) = run_cli(&refs);
    assert_eq!(code, 2, "missing --san must be an argument error");

    // Existing certificate path is refused without touching it.
    fs::write(&cert_path, "existing cert").expect("existing cert");
    let mut args: Vec<String> = Vec::new();
    base(&mut args);
    args.extend(["--san".into(), "192.168.1.20".into()]);
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let (code, _, stderr) = run_cli(&refs);
    assert_ne!(code, 0);
    assert!(
        stderr.contains("invalid certificate input: certificate_file"),
        "existing cert label: {stderr}"
    );
    assert_eq!(fs::read_to_string(&cert_path).unwrap(), "existing cert");
    assert!(!key_path.exists());
    fs::remove_file(&cert_path).expect("remove cert");

    // Existing key path is refused and leaves no certificate behind.
    fs::write(&key_path, "existing key").expect("existing key");
    let mut args: Vec<String> = Vec::new();
    base(&mut args);
    args.extend(["--san".into(), "192.168.1.20".into()]);
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let (code, _, stderr) = run_cli(&refs);
    assert_ne!(code, 0);
    assert!(
        stderr.contains("invalid certificate input: certificate_file"),
        "existing key label: {stderr}"
    );
    assert!(!cert_path.exists());
    fs::remove_file(&key_path).expect("remove key");

    // Missing parent directory.
    let missing = dir.path().join("missing").join("cert.pem");
    let (code, _, stderr) = run_cli(&[
        "certificate",
        "generate",
        "--cert-file",
        &missing.display().to_string(),
        "--key-file",
        &key_text,
        "--san",
        "192.168.1.20",
    ]);
    assert_ne!(code, 0);
    assert!(stderr.contains("invalid certificate input: certificate_file"));
    assert!(!missing.exists() && !key_path.exists());

    // Identical cert and key paths.
    let mut args: Vec<String> = Vec::new();
    args.extend([
        "certificate".into(),
        "generate".into(),
        "--cert-file".into(),
        cert_text.clone(),
        "--key-file".into(),
        cert_text.clone(),
        "--san".into(),
        "192.168.1.20".into(),
    ]);
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let (code, _, stderr) = run_cli(&refs);
    assert_ne!(code, 0);
    assert!(stderr.contains("invalid certificate input: certificate_file"));
    assert!(!cert_path.exists());

    // Symlink targets are refused without following them.
    let target = dir.path().join("target.pem");
    fs::write(&target, "untouched").expect("target");
    let link = dir.path().join("link.pem");
    std::os::unix::fs::symlink(&target, &link).expect("symlink");
    let (code, _, stderr) = run_cli(&[
        "certificate",
        "generate",
        "--cert-file",
        &link.display().to_string(),
        "--key-file",
        &key_text,
        "--san",
        "192.168.1.20",
    ]);
    assert_ne!(code, 0);
    assert!(stderr.contains("invalid certificate input: certificate_file"));
    assert_eq!(fs::read_to_string(&target).unwrap(), "untouched");
    assert!(!key_path.exists());

    // Invalid SAN, days and common name keep their fixed labels.
    for (flag, value, label) in [
        (
            "--san",
            "bad host",
            "invalid certificate input: certificate_san",
        ),
        (
            "--san",
            "*.example.test",
            "invalid certificate input: certificate_san",
        ),
        ("--days", "0", "invalid certificate input: certificate_days"),
        (
            "--days",
            "366",
            "invalid certificate input: certificate_days",
        ),
        (
            "--common-name",
            "bad name",
            "invalid certificate input: certificate_common_name",
        ),
    ] {
        let mut args: Vec<String> = Vec::new();
        base(&mut args);
        if flag == "--san" {
            args.extend(["--san".into(), value.into()]);
        } else if flag == "--days" {
            args.extend([
                "--san".into(),
                "192.168.1.20".into(),
                "--days".into(),
                value.into(),
            ]);
        } else {
            args.extend([
                "--san".into(),
                "192.168.1.20".into(),
                "--common-name".into(),
                value.into(),
            ]);
        }
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let (code, _, stderr) = run_cli(&refs);
        assert_ne!(code, 0, "{flag} {value:?} must be refused");
        assert!(stderr.contains(label), "expected {label}: {stderr}");
        assert!(!cert_path.exists() && !key_path.exists());
    }

    // Too many SAN entries and duplicate SANs are refused.
    let mut args: Vec<String> = Vec::new();
    base(&mut args);
    for i in 0..17 {
        args.extend(["--san".into(), format!("host-{i}.example.test")]);
    }
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let (code, _, stderr) = run_cli(&refs);
    assert_ne!(code, 0);
    assert!(stderr.contains("invalid certificate input: certificate_san"));
    let mut args: Vec<String> = Vec::new();
    base(&mut args);
    args.extend([
        "--san".into(),
        "Example.Test".into(),
        "--san".into(),
        "example.test".into(),
    ]);
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let (code, _, stderr) = run_cli(&refs);
    assert_ne!(code, 0);
    assert!(stderr.contains("invalid certificate input: certificate_san"));
    assert!(!cert_path.exists() && !key_path.exists());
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

fn tls_roundtrip(
    addr: SocketAddr,
    config: std::sync::Arc<rustls::ClientConfig>,
    request: &str,
) -> (u16, String) {
    let tcp = TcpStream::connect(addr).expect("tls connect");
    tcp.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    tcp.set_write_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let server_name =
        rustls::pki_types::ServerName::try_from("localhost".to_string()).expect("server name");
    let conn = rustls::ClientConnection::new(config, server_name).expect("client connection");
    let mut stream = rustls::StreamOwned::new(conn, tcp);
    stream.write_all(request.as_bytes()).expect("write tls");
    let _ = stream.flush();
    let mut raw = Vec::new();
    let _ = stream.read_to_end(&mut raw);
    let text = String::from_utf8_lossy(&raw).to_string();
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((text.as_str(), ""));
    let status = head
        .split_whitespace()
        .nth(1)
        .and_then(|value| value.parse().ok())
        .unwrap_or(0);
    (status, body.to_string())
}

#[test]
fn cli_certificate_generate_pair_serves_real_lan_tls_api() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db = dir.path().join("cert-serve.sqlite");
    let root = dir.path().join("project-a");
    fs::create_dir_all(&root).expect("root");
    copy_fixture_project("project-a", &root);
    let cert_path = dir.path().join("tls").join("lan-cert.pem");
    let key_path = dir.path().join("tls").join("lan-key.pem");
    fs::create_dir_all(cert_path.parent().expect("parent")).expect("tls dir");
    let (code, stdout, stderr) = run_cli(&[
        "certificate",
        "generate",
        "--cert-file",
        &cert_path.display().to_string(),
        "--key-file",
        &key_path.display().to_string(),
        "--san",
        "localhost",
        "--san",
        "127.0.0.1",
    ]);
    assert_eq!(code, 0, "certificate generate failed: {stderr}");
    assert!(stdout.contains("\"generated\":true"));
    let cert_der = rustls::pki_types::CertificateDer::pem_file_iter(&cert_path)
        .expect("pem iterator")
        .collect::<Result<Vec<_>, _>>()
        .expect("cert der")
        .into_iter()
        .next()
        .expect("cert der entry");

    let token_file = dir.path().join("enroll.token");
    fs::write(&token_file, ENROLL_TOKEN).expect("token file");
    let audit_db = dir.path().join("audit.db");
    let stop_file = dir.path().join("service.stop");

    let args = vec![
        "serve".to_string(),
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
        "cli-cert-serve".into(),
        "--poll-millis".into(),
        "10000".into(),
        "--stop-file".into(),
        stop_file.display().to_string(),
        "--api-addr".into(),
        "127.0.0.1:0".into(),
        "--api-allowed-origin".into(),
        "https://localhost".into(),
        "--api-audit-db".into(),
        audit_db.display().to_string(),
        "--api-enrollment-token-file".into(),
        token_file.display().to_string(),
        "--api-tls-cert".into(),
        cert_path.display().to_string(),
        "--api-tls-key".into(),
        key_path.display().to_string(),
    ];
    let mut child = Command::new(env!("CARGO_BIN_EXE_impkeeper"))
        .args(&args)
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
    let mut process = ServeProcess {
        child,
        stdout: rx,
        stderr: Some(stderr),
        lines: Vec::new(),
    };
    let addr = process.ready_address();

    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert_der).expect("add generated root");
    #[allow(deprecated)]
    let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
    let config = std::sync::Arc::new(
        rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("tls versions")
            .with_root_certificates(roots)
            .with_no_client_auth(),
    );

    let enroll_request = format!(
        "POST /api/v1/auth/enroll HTTP/1.1\r\nHost: localhost\r\nOrigin: https://localhost\r\nX-Enrollment-Token: {ENROLL_TOKEN}\r\nX-Device-Name: cert-device\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    );
    let (status, body) = tls_roundtrip(addr, std::sync::Arc::clone(&config), &enroll_request);
    assert_eq!(status, 200, "tls enrollment failed: {body}");
    let enrolled: Value = serde_json::from_str(&body).expect("enroll JSON");
    let cookie = enrolled["cookie_value"].as_str().expect("cookie value");
    let list_request = format!(
        "GET /api/v1/projects/project-a/tasks HTTP/1.1\r\nHost: localhost\r\nCookie: impkeeper_session={cookie}\r\nConnection: close\r\n\r\n"
    );
    let (status, body) = tls_roundtrip(addr, std::sync::Arc::clone(&config), &list_request);
    assert_eq!(status, 200, "tls task list failed: {body}");
    let list: Value = serde_json::from_str(&body).expect("task list JSON");
    assert_eq!(list["contract_version"], 18);
    assert_eq!(list["project_id"], "project-a");

    fs::write(&stop_file, "").expect("stop file");
    let (code, stderr, lines) = process.stop();
    assert_eq!(code, 0, "serve stop failed: {stderr}");
    assert!(
        !stderr.contains(ENROLL_TOKEN),
        "secrets leaked to stderr: {stderr}"
    );
    assert!(
        lines.iter().all(|line| !line.contains(ENROLL_TOKEN)),
        "secrets leaked to stdout"
    );
}
