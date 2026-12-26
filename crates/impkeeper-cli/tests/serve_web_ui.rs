//! Real-process tests of `impkeeper serve --api-ui-dir` (ADR 0156) over local
//! fixtures: startup refusals, static responses, unchanged API authority and the
//! loopback, reverse-proxy and LAN TLS transports.

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdout, Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

const PROJECT: &str = "project-a";
const ENROLL_TOKEN: &str = "enroll-token-web-ui-4c1d9e7a";
const INDEX: &[u8] = b"<!doctype html><title>WEB_UI_INDEX_MARKER</title>";
const SCRIPT: &[u8] = b"// WEB_UI_SCRIPT_MARKER\nexport {};\n";
const TASKS: &str = "/api/v1/projects/project-a/tasks";
const CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

struct Fixture {
    dir: tempfile::TempDir,
    ui: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let base = dir.path();
        let project = base.join(PROJECT);
        let source =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/mvp/project-a/reports");
        fs::create_dir_all(project.join("reports")).expect("project dir");
        fs::copy(
            source.join("test-report.json"),
            project.join("reports/test-report.json"),
        )
        .expect("copy report");
        let ui = base.join("web-ui-bundle");
        fs::create_dir_all(ui.join("assets")).expect("ui dir");
        fs::write(ui.join("index.html"), INDEX).expect("index");
        fs::write(ui.join("assets/app-1.js"), SCRIPT).expect("script");
        fs::write(base.join("enroll.token"), ENROLL_TOKEN).expect("token file");
        Self { dir, ui }
    }

    fn path(&self, name: &str) -> String {
        self.dir.path().join(name).display().to_string()
    }

    fn base_command(&self) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_impkeeper"));
        command
            .args(["serve", "--db", &self.path("service.sqlite")])
            .args(["--project", PROJECT, "--project-root", &self.path(PROJECT)])
            .args(["--report", "reports/test-report.json"])
            .args(["--base-url", "http://127.0.0.1:1"])
            .args(["--model", "fixture-model", "--model-version", "1"]);
        command
    }

    fn api_command(&self) -> Command {
        let mut command = self.base_command();
        command
            .args(["--api-allowed-origin", "http://localhost:1"])
            .args(["--api-audit-db", &self.path("audit.db")])
            .args(["--api-enrollment-token-file", &self.path("enroll.token")]);
        command
    }

    fn ui_command(&self) -> Command {
        let mut command = self.api_command();
        command.arg("--api-ui-dir").arg(&self.ui);
        command
    }
}

struct Service {
    child: Child,
    _stdout: BufReader<ChildStdout>,
    addr: SocketAddr,
}

impl Service {
    fn start(mut command: Command) -> Self {
        let mut child = command
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("spawn serve");
        let mut stdout = BufReader::new(child.stdout.take().expect("stdout"));
        let mut line = String::new();
        stdout.read_line(&mut line).expect("ready line");
        let ready: serde_json::Value = serde_json::from_str(&line).expect("ready JSON");
        assert_eq!(ready["kind"], "product_api_ready");
        let addr = ready["address"].as_str().unwrap().parse().expect("address");
        Self {
            child,
            _stdout: stdout,
            addr,
        }
    }

    fn request(&self, method: &str, path: &str, headers: &[(&str, &str)]) -> Response {
        let mut stream = TcpStream::connect(self.addr).expect("connect");
        exchange(&mut stream, method, path, headers)
    }

    fn get(&self, path: &str) -> Response {
        self.request("GET", path, &[("Host", "localhost")])
    }
}

impl Drop for Service {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

struct Response {
    status: u16,
    head: String,
    body: Vec<u8>,
}

impl Response {
    fn header(&self, name: &str) -> Option<&str> {
        self.head.lines().skip(1).find_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.eq_ignore_ascii_case(name).then(|| value.trim())
        })
    }

    fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).to_string()
    }
}

fn exchange<S: Read + Write>(
    stream: &mut S,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
) -> Response {
    let mut request = format!("{method} {path} HTTP/1.1\r\n");
    for (name, value) in headers {
        request.push_str(&format!("{name}: {value}\r\n"));
    }
    request.push_str("Content-Length: 0\r\nConnection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).expect("write");
    stream.flush().expect("flush");
    let mut raw = Vec::new();
    // TLS closes without close_notify; the bytes read before that are kept.
    let _ = stream.read_to_end(&mut raw);
    let split = raw
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .expect("response head");
    let head = String::from_utf8(raw[..split].to_vec()).expect("head text");
    let status = head.split_whitespace().nth(1).unwrap().parse().unwrap();
    Response {
        status,
        head,
        body: raw[split + 4..].to_vec(),
    }
}

fn assert_static(response: &Response, body: &[u8], content_type: &str, cache: &str) {
    assert_eq!(response.status, 200, "{}", response.head);
    assert_eq!(response.body, body);
    for (name, expected) in [
        ("Content-Type", content_type),
        ("Content-Length", &body.len().to_string()),
        ("Cache-Control", cache),
        ("X-Content-Type-Options", "nosniff"),
        ("Referrer-Policy", "no-referrer"),
        ("X-Frame-Options", "DENY"),
        ("Cross-Origin-Resource-Policy", "same-origin"),
        ("Content-Security-Policy", CSP),
    ] {
        assert_eq!(response.header(name), Some(expected), "{name}");
    }
    assert_eq!(response.header("Set-Cookie"), None);
}

fn assert_not_served(response: &Response) {
    assert_ne!(response.status, 200, "{}", response.head);
    assert!(!response.text().contains("WEB_UI_"), "{}", response.text());
}

fn assert_refused(mut command: Command, label: &str, fixture: &Fixture) {
    command.args(["--max-ticks", "1"]);
    let output = command.output().expect("run serve");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "{label}");
    assert!(
        stderr.contains(&format!("invalid service input: {label}")),
        "{label}: {stderr}"
    );
    assert!(!stderr.contains("web-ui-bundle"), "{stderr}");
    assert!(output.stdout.is_empty(), "{label}");
    assert!(
        !fixture.dir.path().join("service.sqlite").exists(),
        "{label}"
    );
}

#[test]
fn serve_web_ui_refuses_invalid_flags_and_bundles_before_opening_the_database() {
    let fixture = Fixture::new();

    let mut alone = fixture.base_command();
    alone.arg("--api-ui-dir").arg(&fixture.ui);
    assert_refused(alone, "api_flags", &fixture);

    let mut unix = fixture.ui_command();
    unix.args(["--api-unix-socket", &fixture.path("api.sock")]);
    assert_refused(unix, "api_mode", &fixture);

    let loopback = || {
        let mut command = fixture.ui_command();
        command.args(["--api-addr", "127.0.0.1:0"]);
        command
    };
    let link = fixture.ui.join("assets/link.js");
    std::os::unix::fs::symlink(fixture.path("enroll.token"), &link).expect("symlink");
    assert_refused(loopback(), "api_ui_dir", &fixture);
    fs::remove_file(link).expect("remove link");

    let map = fixture.ui.join("assets/app-1.js.map");
    fs::write(&map, b"{}").expect("map");
    assert_refused(loopback(), "api_ui_dir", &fixture);
    fs::remove_file(map).expect("remove map");

    fs::remove_file(fixture.ui.join("index.html")).expect("remove index");
    assert_refused(loopback(), "api_ui_dir", &fixture);
    fs::remove_dir_all(&fixture.ui).expect("remove bundle");
    assert_refused(loopback(), "api_ui_dir", &fixture);
}

#[test]
fn serve_web_ui_serves_the_startup_bytes_without_a_session_in_both_modes() {
    for write in [false, true] {
        let fixture = Fixture::new();
        let mut command = fixture.ui_command();
        command.args(["--api-addr", "127.0.0.1:0"]);
        if write {
            command.arg("--api-write");
        }
        let service = Service::start(command);

        for path in ["/", "/index.html", "/?live=1&project=project-a"] {
            let response = service.get(path);
            assert_static(&response, INDEX, "text/html; charset=utf-8", "no-store");
        }
        let cache = "public, max-age=31536000, immutable";
        let script = service.get("/assets/app-1.js");
        assert_static(&script, SCRIPT, "text/javascript; charset=utf-8", cache);
        // The bundle was read at startup; later file changes are not served.
        fs::write(fixture.ui.join("index.html"), b"changed").expect("change");
        fs::write(fixture.ui.join("late.js"), b"late").expect("late file");
        assert_eq!(service.get("/").body, INDEX);
        assert_not_served(&service.get("/late.js"));

        let health = service.get("/health");
        assert_eq!(health.status, 200);
        assert_eq!(health.header("Content-Type"), Some("application/json"));
        let anonymous = service.get(TASKS);
        assert_eq!(anonymous.status, 401, "{}", anonymous.text());
        let enrolled = service.request(
            "POST",
            "/api/v1/auth/enroll",
            &[("X-Enrollment-Token", ENROLL_TOKEN)],
        );
        assert_eq!(enrolled.status, 200);
        let value: serde_json::Value = serde_json::from_slice(&enrolled.body).unwrap();
        let cookie = format!(
            "impkeeper_session={}",
            value["cookie_value"].as_str().unwrap()
        );
        let list = service.request("GET", TASKS, &[("Cookie", &cookie)]);
        assert_eq!(list.status, 200, "{}", list.text());
        // A session does not turn an unknown path or method into a static file.
        let unknown = service.request("GET", "/missing.js", &[("Cookie", &cookie)]);
        assert_eq!(unknown.status, if write { 404 } else { 403 });
    }
}

#[test]
fn serve_web_ui_leaves_other_methods_and_traversal_attempts_unserved() {
    let fixture = Fixture::new();
    let mut command = fixture.ui_command();
    command.args(["--api-addr", "127.0.0.1:0"]);
    let service = Service::start(command);
    assert_eq!(
        service.get("/assets/app-1.js").status,
        200,
        "positive control"
    );

    for method in ["HEAD", "POST", "PUT", "DELETE", "OPTIONS"] {
        let response = service.request(method, "/", &[]);
        // State-changing methods keep failing the session check first.
        assert_eq!(response.status, 401, "{method}");
        assert_not_served(&response);
    }
    let token = service.get("/?token=abc");
    assert_eq!(token.status, 400);
    assert_not_served(&token);
    for path in [
        "/../web-ui-bundle/index.html",
        "/assets/../index.html",
        "/assets/%2e%2e/index.html",
        "/%2e%2e/enroll.token",
        "/assets%2fapp-1.js",
        "//index.html",
        "/assets//app-1.js",
        "/./index.html",
        "http://localhost/index.html",
        "/etc/passwd",
        "/api/index.html",
    ] {
        let response = service.get(path);
        assert_not_served(&response);
        assert!(!response.text().contains("enroll.token"), "{path}");
    }
}

#[test]
fn serve_without_the_flag_keeps_requiring_a_session_for_the_root() {
    let fixture = Fixture::new();
    let mut command = fixture.api_command();
    command.args(["--api-addr", "127.0.0.1:0"]);
    let service = Service::start(command);
    for path in ["/", "/index.html", "/assets/app-1.js"] {
        let response = service.get(path);
        assert_eq!(response.status, 401, "{path}");
        assert_eq!(response.text(), r#"{"error":"authentication required"}"#);
        assert_eq!(response.header("Content-Security-Policy"), None);
    }
}

#[test]
fn serve_web_ui_applies_the_reverse_proxy_peer_and_host_check() {
    for (proxy, host, served) in [
        ("127.0.0.1", "ui.example", true),
        ("127.0.0.1", "other.example", false),
        ("10.0.0.1", "ui.example", false),
    ] {
        let fixture = Fixture::new();
        let mut command = fixture.ui_command();
        command
            .args(["--api-addr", "127.0.0.1:0", "--api-reverse-proxy"])
            .args(["--api-trusted-proxy", proxy])
            .args(["--api-allowed-host", "ui.example"]);
        let service = Service::start(command);
        let response = service.request("GET", "/", &[("Host", host)]);
        if served {
            assert_static(&response, INDEX, "text/html; charset=utf-8", "no-store");
        } else {
            assert_eq!(response.status, 403, "{proxy} {host}");
            assert_eq!(response.text(), r#"{"error":"host or proxy not allowed"}"#);
        }
    }
}

#[test]
fn serve_web_ui_over_lan_tls_sends_the_largest_allowed_file_completely() {
    let fixture = Fixture::new();
    // The per-file limit, well above the largest real asset (about 3 MB).
    let large: Vec<u8> = (0..8 * 1024 * 1024u32).map(|i| (i % 251) as u8).collect();
    fs::write(fixture.ui.join("assets/icons-1.svg"), &large).expect("large asset");

    let key = rcgen::KeyPair::generate().expect("tls key");
    let mut params =
        rcgen::CertificateParams::new(vec!["localhost".to_string()]).expect("tls params");
    params.not_before = rcgen::date_time_ymd(2020, 1, 1);
    params.not_after = rcgen::date_time_ymd(2035, 1, 1);
    let cert = params.self_signed(&key).expect("certificate");
    fs::write(fixture.path("cert.pem"), cert.pem()).expect("cert");
    fs::write(fixture.path("key.pem"), key.serialize_pem()).expect("key");
    let mut command = fixture.ui_command();
    command
        .args(["--api-addr", "127.0.0.1:0"])
        .args(["--api-tls-cert", &fixture.path("cert.pem")])
        .args(["--api-tls-key", &fixture.path("key.pem")]);
    let service = Service::start(command);

    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.der().clone()).expect("root");
    // ring matches the server provider choice for this loopback fixture.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = Arc::new(
        rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("tls versions")
            .with_root_certificates(roots)
            .with_no_client_auth(),
    );
    let fetch = |path: &str| {
        let socket = TcpStream::connect(service.addr).expect("connect");
        socket
            .set_read_timeout(Some(Duration::from_secs(30)))
            .expect("timeout");
        let name = "localhost".try_into().expect("server name");
        let connection = rustls::ClientConnection::new(Arc::clone(&config), name).expect("client");
        let mut stream = rustls::StreamOwned::new(connection, socket);
        exchange(&mut stream, "GET", path, &[("Host", "localhost")])
    };
    let cache = "public, max-age=31536000, immutable";
    assert_static(
        &fetch("/assets/icons-1.svg"),
        &large,
        "image/svg+xml",
        cache,
    );
    assert_static(&fetch("/"), INDEX, "text/html; charset=utf-8", "no-store");
    assert_eq!(fetch(TASKS).status, 401);
}
