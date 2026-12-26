//! Real-process tool-loop tests against a loopback TLS provider that enforces
//! the documented chat-completion rules of the two MVP providers. The binary
//! runs `impkeeper run --provider-route` through the vault, broker, consent
//! and HTTPS path. Every secret is synthetic; this is fixture evidence only,
//! never live provider evidence.
//!
//! Enforced rules (sources recorded in ADR 0143):
//! - an assistant `tool_calls` message is followed at once by one `tool`
//!   message per call with the matching `tool_call_id`, and no other `tool`
//!   message exists;
//! - unknown request and message fields are refused;
//! - JSON output mode needs the word "json" in a system or user message;
//! - DeepSeek: thinking is on unless `thinking.type` is `disabled`; a request
//!   that carries `tools` must replay `reasoning_content` on every assistant
//!   message while thinking is on;
//! - Mistral: tool-call ids are exactly nine ASCII alphanumerics, the last
//!   message is `user` or `tool`, and `thinking`/`reasoning_content` are
//!   unknown fields.
//!
//! The modelled assistant only knows what the request tells it: it fills the
//! `project` argument from the instructions or the tool definition, and it
//! returns a bare citation object only when the request asks for those keys
//! in JSON output mode. It also streams one fragment per character.

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use impkeeper_core::clock::{Clock, FixedClock};
use impkeeper_core::ids::DeterministicRandom;
use impkeeper_providers::capability::{
    CapabilityRegistry, ConsentDecision, ModelCapabilities, ModelDescriptor,
};
use impkeeper_providers::contract::{Modality, ProviderKind};
use impkeeper_security::broker::{Grant, GrantStore, TargetRule};
use impkeeper_security::vault::{KdfParams, UnlockMode, Vault};
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use serde_json::{Value, json};

pub const PROJECT: &str = "project-a";
pub const TASK: &str = "task-1";
/// The goal of the owner's first live run; it names no argument and no format.
pub const GOAL: &str =
    "Read the saved test report and state which test failed and at which file and line.";
pub const ANSWER: &str = "`rejects_empty_name` failed at `src/validation.rs:27`.";
pub const PASSPHRASE: &str = "fixture-tool-loop-passphrase";
pub const PREAMBLE: &str = "I will read the saved test report before answering.";
pub const DEEPSEEK_CALL_ID: &str = "call_00_kw66qNnNto11bSfJVIdlV5Oo";
pub const MISTRAL_CALL_ID: &str = "D681PevKs";
pub const QUOTA_BODY: &str =
    r#"{"error":{"code":"insufficient_quota","message":"quota exhausted"}}"#;
pub const RATE_LIMIT_BODY: &str =
    r#"{"error":{"code":"rate_limit_exceeded","message":"rate limit reached"}}"#;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Scripted {
    Normal,
    QuotaAfterTool,
    RateLimited(u32),
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Profile {
    DeepSeek,
    Mistral,
    /// Generic compatible provider that always streams a long reasoning trace.
    Reasoner,
}

impl Profile {
    pub fn model(self) -> &'static str {
        match self {
            Self::DeepSeek => "deepseek-flash",
            Self::Mistral => "mistral-small-2603",
            Self::Reasoner => "fixture-reasoner",
        }
    }

    fn account(self) -> &'static str {
        match self {
            Self::DeepSeek => "deepseek-api",
            Self::Mistral => "mistral-api",
            Self::Reasoner => "reasoner-api",
        }
    }

    fn credential(self) -> &'static str {
        match self {
            Self::DeepSeek => "deepseek-key",
            Self::Mistral => "mistral-key",
            Self::Reasoner => "reasoner-key",
        }
    }

    fn call_id(self) -> &'static str {
        match self {
            Self::DeepSeek => DEEPSEEK_CALL_ID,
            Self::Mistral => MISTRAL_CALL_ID,
            Self::Reasoner => "call_reasoner_1",
        }
    }
}

fn thinking_enabled(profile: Profile, body: &Value) -> bool {
    profile == Profile::DeepSeek && body["thinking"]["type"] != "disabled"
}

fn only_keys(value: &Value, allowed: &[&str]) -> Result<(), String> {
    let object = value.as_object().ok_or("not an object")?;
    match object.keys().find(|key| !allowed.contains(&key.as_str())) {
        Some(key) => Err(format!("unknown field {key}")),
        None => Ok(()),
    }
}

/// The documented request rules. `Err` is the reason of an HTTP refusal.
pub fn check_rules(profile: Profile, body: &Value) -> Result<(), String> {
    let mut fields = vec![
        "model",
        "stream",
        "stream_options",
        "messages",
        "max_tokens",
        "tools",
        "response_format",
    ];
    if profile == Profile::DeepSeek {
        fields.push("thinking");
    }
    only_keys(body, &fields)?;
    let messages = body["messages"].as_array().ok_or("messages missing")?;
    let mut open_calls: Vec<String> = Vec::new();
    let mut asks_for_json = false;
    for message in messages {
        let role = message["role"].as_str().ok_or("role missing")?;
        let content = message["content"].as_str().ok_or("content missing")?;
        if role != "tool" && !open_calls.is_empty() {
            return Err("tool_calls without a following tool message".into());
        }
        match role {
            "system" | "user" => {
                only_keys(message, &["role", "content"])?;
                asks_for_json |= content.to_ascii_lowercase().contains("json");
            }
            "assistant" => {
                let mut allowed = vec!["role", "content", "tool_calls"];
                if profile != Profile::Mistral {
                    allowed.push("reasoning_content");
                }
                only_keys(message, &allowed)?;
                if thinking_enabled(profile, body)
                    && body.get("tools").is_some()
                    && !message["reasoning_content"].is_string()
                {
                    return Err("reasoning_content must be passed back".into());
                }
                for call in message["tool_calls"].as_array().into_iter().flatten() {
                    only_keys(call, &["id", "type", "function"])?;
                    let id = call["id"].as_str().ok_or("tool call id missing")?;
                    if call["type"] != "function" || call["function"]["name"].as_str().is_none() {
                        return Err("malformed tool call".into());
                    }
                    let arguments = call["function"]["arguments"]
                        .as_str()
                        .ok_or("arguments must be a JSON string")?;
                    serde_json::from_str::<Value>(arguments)
                        .map_err(|_| "arguments are not JSON")?;
                    if profile == Profile::Mistral
                        && !(id.len() == 9 && id.bytes().all(|b| b.is_ascii_alphanumeric()))
                    {
                        return Err(format!("invalid tool call id {id}"));
                    }
                    open_calls.push(id.to_string());
                }
            }
            "tool" => {
                only_keys(message, &["role", "content", "tool_call_id"])?;
                let id = message["tool_call_id"]
                    .as_str()
                    .ok_or("tool_call_id missing")?;
                let position = open_calls
                    .iter()
                    .position(|open| open == id)
                    .ok_or("tool message without a matching tool_calls entry")?;
                open_calls.remove(position);
            }
            other => return Err(format!("unknown role {other}")),
        }
    }
    if !open_calls.is_empty() {
        return Err("tool_calls without a following tool message".into());
    }
    if profile == Profile::Mistral
        && !matches!(
            messages.last().and_then(|m| m["role"].as_str()),
            Some("user" | "tool")
        )
    {
        return Err("last message must be user or tool".into());
    }
    if body["response_format"]["type"] == "json_object" && !asks_for_json {
        return Err("JSON mode requires the word json in the prompt".into());
    }
    Ok(())
}

fn chunk(delta: Value) -> String {
    let payload = json!({
        "id": "071f229d-daa0-4557-a580-106a22e8df73",
        "object": "chat.completion.chunk",
        "created": 1_793_084_907_u64,
        "model": "fixture",
        "system_fingerprint": "e72d3c7f663d3e1383b00b3884cb4501",
        "choices": [{"index": 0, "delta": delta, "logprobs": null, "finish_reason": null}],
        "usage": null,
    });
    format!("data: {payload}\n\n")
}

fn last_chunk(finish_reason: &str, output_tokens: u32) -> String {
    let payload = json!({
        "id": "071f229d-daa0-4557-a580-106a22e8df73",
        "object": "chat.completion.chunk",
        "choices": [{"index": 0, "delta": {"content": ""}, "finish_reason": finish_reason}],
        "usage": {"prompt_tokens": 40, "completion_tokens": output_tokens, "total_tokens": 40 + output_tokens},
    });
    format!("data: {payload}\n\ndata: [DONE]\n\n")
}

fn fragments(text: &str) -> impl Iterator<Item = String> + '_ {
    text.chars().map(String::from)
}

/// The modelled assistant: builds the SSE answer to an accepted request.
fn answer(profile: Profile, body: &Value, output_tokens: u32) -> Result<String, String> {
    let messages = body["messages"].as_array().ok_or("messages missing")?;
    let system: String = messages
        .iter()
        .filter(|m| m["role"] == "system")
        .filter_map(|m| m["content"].as_str())
        .collect();
    let mut sse = chunk(json!({"role": "assistant", "content": ""}));
    let reasoning = match profile {
        Profile::DeepSeek if thinking_enabled(profile, body) => 150,
        Profile::Reasoner => 600,
        _ => 0,
    };
    for _ in 0..reasoning {
        sse.push_str(&chunk(json!({"reasoning_content": "hm "})));
    }
    let last = messages.last().ok_or("messages empty")?;
    if last["role"] == "tool" {
        let content = last["content"].as_str().ok_or("tool content")?;
        let report: Value = serde_json::from_str(content).map_err(|_| "tool content")?;
        let asked = ["\"test\"", "\"file\"", "\"line\""]
            .iter()
            .all(|key| system.contains(key));
        let text = if !asked {
            format!(
                "The test {} failed in {} at line {}.",
                report["test"], report["file"], report["line"]
            )
        } else if body["response_format"]["type"] == "json_object" {
            report.to_string()
        } else {
            format!("```json\n{report}\n```")
        };
        for part in fragments(&text) {
            sse.push_str(&chunk(json!({"content": part})));
        }
        sse.push_str(&last_chunk("stop", output_tokens));
        return Ok(sse);
    }
    let tool = &body["tools"][0]["function"];
    if tool["name"] != "read_test_report" {
        return Err("fixture needs the report tool".into());
    }
    let told = format!("{system}{tool}");
    let arguments = if told.contains(PROJECT) {
        json!({"project": PROJECT}).to_string()
    } else {
        "{}".into()
    };
    for part in fragments(PREAMBLE) {
        sse.push_str(&chunk(json!({"content": part})));
    }
    sse.push_str(&chunk(json!({"tool_calls": [{
        "index": 0, "id": profile.call_id(), "type": "function",
        "function": {"name": "read_test_report", "arguments": ""},
    }]})));
    for part in fragments(&arguments) {
        sse.push_str(&chunk(json!({"tool_calls": [{
            "index": 0, "function": {"arguments": part},
        }]})));
    }
    sse.push_str(&last_chunk("tool_calls", output_tokens));
    Ok(sse)
}

#[derive(Clone)]
pub struct Exchange {
    pub body: Value,
    refusal: Option<String>,
}

pub struct Provider {
    pub port: u16,
    stop: Arc<AtomicBool>,
    seen: Arc<Mutex<Vec<Exchange>>>,
    script: Arc<Mutex<Scripted>>,
    output_tokens: Arc<Mutex<u32>>,
    delay: Arc<Mutex<Duration>>,
    handle: Option<thread::JoinHandle<()>>,
}

impl Provider {
    /// Holds every reply back, so a task stays observably `running`.
    pub fn set_delay(&self, delay: Duration) {
        *self.delay.lock().expect("delay") = delay;
    }

    pub fn set_output_tokens(&self, tokens: u32) {
        *self.output_tokens.lock().expect("output tokens") = tokens;
    }

    /// Switches the running provider to answer continuation requests with
    /// `429 insufficient_quota` (or back to normal replies).
    pub fn set_quota_after_tool(&self, enabled: bool) {
        let mut script = self.script.lock().expect("script");
        *script = if enabled {
            Scripted::QuotaAfterTool
        } else {
            Scripted::Normal
        };
    }

    pub fn finish(mut self) -> Vec<Exchange> {
        self.stop.store(true, Ordering::SeqCst);
        self.handle
            .take()
            .expect("handle")
            .join()
            .expect("server thread");
        self.seen.lock().expect("seen").clone()
    }
}

pub struct Tls {
    cert_pem: String,
    config: Arc<rustls::ServerConfig>,
}

impl Tls {
    pub fn cert_pem(&self) -> &str {
        &self.cert_pem
    }

    pub fn server_config(&self) -> Arc<rustls::ServerConfig> {
        Arc::clone(&self.config)
    }
}

pub fn tls() -> Tls {
    let issued =
        rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).expect("TLS certificate");
    let cert_pem = issued.cert.pem();
    let cert_der: CertificateDer<'static> = issued.cert.der().clone();
    let key = PrivatePkcs8KeyDer::from(issued.signing_key.serialize_der());
    #[allow(deprecated)]
    let provider = rustls::crypto::ring::default_provider();
    let config = Arc::new(
        rustls::ServerConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .expect("TLS versions")
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key.into())
            .expect("TLS configuration"),
    );
    Tls { cert_pem, config }
}

fn read_body(stream: &mut impl BufRead) -> Option<Value> {
    let mut length = 0usize;
    loop {
        let mut line = String::new();
        if matches!(stream.read_line(&mut line), Ok(0) | Err(_)) {
            return None;
        }
        if let Some(size) = line.to_ascii_lowercase().strip_prefix("content-length:") {
            length = size.trim().parse().ok()?;
        }
        if line == "\r\n" {
            break;
        }
    }
    let mut body = vec![0u8; length];
    stream.read_exact(&mut body).ok()?;
    serde_json::from_slice(&body).ok()
}

/// `quota_after_tool` answers the continuation with `429 insufficient_quota`.
pub fn start(tls: &Tls, profile: Profile, quota_after_tool: bool) -> Provider {
    start_scripted(
        tls,
        profile,
        if quota_after_tool {
            Scripted::QuotaAfterTool
        } else {
            Scripted::Normal
        },
    )
}

/// Answers every request with `429` rate-limited JSON and a `Retry-After`
/// header of `retry_after` seconds.
pub fn start_rate_limited(tls: &Tls, profile: Profile, retry_after: u32) -> Provider {
    start_scripted(tls, profile, Scripted::RateLimited(retry_after))
}

fn start_scripted(tls: &Tls, profile: Profile, initial: Scripted) -> Provider {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind fixture");
    let port = listener.local_addr().expect("fixture addr").port();
    listener.set_nonblocking(true).expect("nonblocking");
    let config = Arc::clone(&tls.config);
    let stop = Arc::new(AtomicBool::new(false));
    let stop_thread = Arc::clone(&stop);
    let seen = Arc::new(Mutex::new(Vec::new()));
    let seen_thread = Arc::clone(&seen);
    let script = Arc::new(Mutex::new(initial));
    let script_thread = Arc::clone(&script);
    let output_tokens = Arc::new(Mutex::new(60));
    let output_tokens_thread = Arc::clone(&output_tokens);
    let delay = Arc::new(Mutex::new(Duration::ZERO));
    let delay_thread = Arc::clone(&delay);
    let handle = thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(120);
        while !stop_thread.load(Ordering::SeqCst) && Instant::now() < deadline {
            let socket = match listener.accept() {
                Ok((socket, _)) => socket,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::park_timeout(Duration::from_millis(5));
                    continue;
                }
                Err(_) => break,
            };
            socket.set_nonblocking(false).expect("blocking socket");
            socket
                .set_read_timeout(Some(Duration::from_secs(3)))
                .expect("read timeout");
            socket
                .set_write_timeout(Some(Duration::from_secs(3)))
                .expect("write timeout");
            let connection =
                rustls::ServerConnection::new(Arc::clone(&config)).expect("TLS server");
            let mut stream = BufReader::new(rustls::StreamOwned::new(connection, socket));
            let Some(body) = read_body(&mut stream) else {
                continue;
            };
            let continuation = body["messages"]
                .as_array()
                .is_some_and(|m| m.iter().any(|m| m["role"] == "tool"));
            let scripted = *script_thread.lock().expect("script");
            let tokens = *output_tokens_thread.lock().expect("output tokens");
            let reply = check_rules(profile, &body).and_then(|()| answer(profile, &body, tokens));
            let (status, content_type, payload, refusal, retry_after) = match reply {
                Ok(_) if scripted == Scripted::RateLimited(0) => (
                    "429 Too Many Requests",
                    "application/json",
                    RATE_LIMIT_BODY.to_string(),
                    None,
                    None,
                ),
                Ok(_) if matches!(scripted, Scripted::RateLimited(_)) => {
                    let retry_after = match scripted {
                        Scripted::RateLimited(seconds) => seconds,
                        _ => 1,
                    };
                    (
                        "429 Too Many Requests",
                        "application/json",
                        RATE_LIMIT_BODY.to_string(),
                        None,
                        Some(retry_after),
                    )
                }
                Ok(_) if scripted == Scripted::QuotaAfterTool && continuation => (
                    "429 Too Many Requests",
                    "application/json",
                    QUOTA_BODY.to_string(),
                    None,
                    None,
                ),
                Ok(sse) => ("200 OK", "text/event-stream", sse, None, None),
                Err(reason) => (
                    "400 Bad Request",
                    "application/json",
                    json!({"error": {"code": "invalid_request_error", "message": reason}})
                        .to_string(),
                    Some(reason),
                    None,
                ),
            };
            seen_thread
                .lock()
                .expect("seen")
                .push(Exchange { body, refusal });
            thread::sleep(*delay_thread.lock().expect("delay"));
            let tls = stream.get_mut();
            let retry_header = retry_after
                .map(|seconds| format!("Retry-After: {seconds}\r\n"))
                .unwrap_or_default();
            let _ = write!(
                tls,
                "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\n{retry_header}Content-Length: {}\r\nConnection: close\r\n\r\n",
                payload.len()
            );
            let _ = tls.write_all(payload.as_bytes());
            let _ = tls.flush();
        }
    });
    Provider {
        port,
        stop,
        seen,
        script,
        output_tokens,
        delay,
        handle: Some(handle),
    }
}

fn clock() -> Arc<dyn Clock> {
    Arc::new(FixedClock::new(1_000))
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

/// Vault, consent registry, broker grants and route file over the fixture
/// providers; a second provider becomes the billed failover route.
pub fn route_file(dir: &Path, tls: &Tls, routes: &[(Profile, u16)]) -> PathBuf {
    let vault_file = dir.join("provider.vault");
    let passphrase_file = dir.join("provider.passphrase");
    fs::write(&passphrase_file, format!("{PASSPHRASE}\n")).expect("passphrase file");
    let mut random = DeterministicRandom::new(11);
    let kdf = KdfParams::fixture(&mut random).expect("kdf fixture");
    let mut vault = Vault::create(
        &vault_file,
        PASSPHRASE.as_bytes(),
        &mut random,
        clock(),
        kdf,
        UnlockMode::Manual,
    )
    .expect("vault create");
    let capability_db = dir.join("capability.sqlite");
    let registry = CapabilityRegistry::open(&capability_db, clock()).expect("registry");
    let grant_store_file = dir.join("grants.sqlite");
    let grants = GrantStore::open(&grant_store_file).expect("grant store");
    for (profile, port) in routes {
        vault
            .put_secret(
                PROJECT,
                profile.credential(),
                "api_key",
                "tool loop credential",
                format!("synthetic-{}-secret-4b7e", profile.account()).as_bytes(),
            )
            .expect("put secret");
        registry
            .apply_refresh(
                ProviderKind::OpenAiCompatible,
                profile.account(),
                "fixture-catalog",
                Ok(vec![ModelDescriptor {
                    provider: ProviderKind::OpenAiCompatible,
                    account_id: profile.account().into(),
                    model_id: profile.model().into(),
                    model_version: "1".into(),
                    capabilities: ModelCapabilities {
                        streaming: true,
                        tools: true,
                        modalities: vec![Modality::Text],
                        ..ModelCapabilities::default()
                    },
                }]),
            )
            .expect("apply refresh");
        registry
            .decide_consent(
                ProviderKind::OpenAiCompatible,
                profile.account(),
                profile.model(),
                "1",
                ConsentDecision::Enabled,
            )
            .expect("consent");
        grants
            .insert(&Grant {
                id: format!("grant-{}", profile.account()),
                credential_ref: profile.credential().into(),
                project_id: PROJECT.into(),
                agent: "synapbench-runner".into(),
                tool: "provider".into(),
                operation: "generate".into(),
                target: TargetRule {
                    allowed_hosts: vec!["localhost".into()],
                    allowed_ports: vec![*port],
                    allowed_path_prefix: Some("/".into()),
                    allowed_resolved_ips: vec!["localhost".into()],
                },
                task_id: None,
                workflow: None,
                expires_at: None,
                one_time: false,
                approval_id: None,
                created_at: 1_000,
                revoked: false,
                consumed: false,
            })
            .expect("grant");
    }
    let ca_file = dir.join("provider-ca.pem");
    fs::write(&ca_file, &tls.cert_pem).expect("ca file");
    let (primary, port) = routes[0];
    let mut route = json!({
        "version": 1,
        "provider": "openai_compatible",
        "base_url": format!("https://localhost:{port}"),
        "model": primary.model(),
        "model_version": "1",
        "account_id": primary.account(),
        "credential_ref": primary.credential(),
        "vault_file": vault_file,
        "vault_passphrase_file": passphrase_file,
        "grant_store_file": grant_store_file,
        "broker_audit_db": dir.join("broker-audit.sqlite"),
        "capability_db": capability_db,
        "ca_certificate_file": ca_file,
    });
    if let Some((fallback, port)) = routes.get(1) {
        route["version"] = json!(2);
        route["failover"] = json!({
            "paid_fallback_authorized": true,
            "routes": [{
                "base_url": format!("https://localhost:{port}"),
                "model": fallback.model(),
                "model_version": "1",
                "account_id": fallback.account(),
                "credential_ref": fallback.credential(),
                "fallback_billed": true,
            }],
        });
    }
    let path = dir.join("route.json");
    fs::write(&path, serde_json::to_vec(&route).expect("route json")).expect("route file");
    path
}

pub fn run(dir: &Path, route: &Path) -> Value {
    let root = dir.join(PROJECT);
    copy_dir(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/mvp/project-a"),
        &root,
    );
    let output = Command::new(env!("CARGO_BIN_EXE_impkeeper"))
        .args(["run", "--project", PROJECT, "--task", TASK, "--goal", GOAL])
        .args(["--report", "reports/test-report.json", "--approve-read"])
        .args(["--max-output-tokens", "1024"])
        .arg("--db")
        .arg(dir.join("orchestrator.sqlite"))
        .arg("--project-root")
        .arg(&root)
        .arg("--provider-route")
        .arg(route)
        .output()
        .expect("launch impkeeper");
    assert!(
        output.status.success(),
        "run failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).expect("outcome JSON")
}

pub fn refusals(seen: &[Exchange]) -> Vec<&str> {
    seen.iter().filter_map(|e| e.refusal.as_deref()).collect()
}

/// One complete tool loop against one provider profile.
pub fn complete_loop(profile: Profile) -> Vec<Exchange> {
    let dir = tempfile::tempdir().expect("tempdir");
    let tls = tls();
    let provider = start(&tls, profile, false);
    let route = route_file(dir.path(), &tls, &[(profile, provider.port)]);
    let outcome = run(dir.path(), &route);
    let seen = provider.finish();
    assert_eq!(refusals(&seen), Vec::<&str>::new(), "outcome {outcome}");
    assert_eq!(outcome["outcome"], "completed", "outcome {outcome}");
    assert_eq!(outcome["answer"], ANSWER);
    assert_eq!(outcome["provider_turns"], 2);
    assert_eq!(outcome["tool_dispatched"], true);
    assert_eq!(seen.len(), 2);
    seen
}

pub fn messages(exchange: &Exchange) -> &[Value] {
    exchange.body["messages"].as_array().expect("messages")
}

pub fn roles(exchange: &Exchange) -> Vec<&str> {
    messages(exchange)
        .iter()
        .filter_map(|m| m["role"].as_str())
        .collect()
}
