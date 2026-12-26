//! Real-process tests for the operator seeding commands `impkeeper vault` and
//! `impkeeper provider-consent` (runner contract version 21, ADR 0139),
//! including the end-to-end CLI-only seeding of a `--provider-route` run.

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use impkeeper_core::clock::{Clock, SystemClock};
use impkeeper_providers::capability::{CapabilityRegistry, ConsentDecision};
use impkeeper_providers::contract::{Modality, ProviderKind};
use impkeeper_security::audit::AuditLog;
use impkeeper_security::vault::{MAX_VAULT_FILE_BYTES, Vault, VaultError};
use rustls::pki_types::PrivatePkcs8KeyDer;
use serde_json::{Value, json};

const PROJECT: &str = "project-a";
const TASK: &str = "task-1";
const GOAL: &str =
    "Read the current project's report and return a JSON citation (test, file, line).";
const ANSWER: &str = "`rejects_empty_name` failed at `src/validation.rs:27`.";
const ACCOUNT: &str = "acct-runner";
const CREDENTIAL_REF: &str = "runner-key";
const MODEL: &str = "fixture-model";
const MODEL_VERSION: &str = "1";
/// Synthetic credential canary; it is only ever passed on standard input.
const SECRET: &str = "wp02-seeding-canary-credential-5c8e";
const REPLACED_SECRET: &str = "wp02-seeding-canary-replaced-9d41";
const PASSPHRASE: &str = "wp02-seeding-canary-passphrase-2b7f";
const ACTOR: &str = "owner-andre";
const NOTE: &str = "Round 30 provider route seeding";
const TOOL_TURN: &[u8] = include_bytes!("../../../fixtures/wp04/tool-turn.sse");
const CITATION_TURN: &[u8] = include_bytes!("../../../fixtures/wp04/citation-turn.sse");

struct RunOutput {
    code: Option<i32>,
    stdout: String,
    stderr: String,
}

impl RunOutput {
    fn success(&self) -> bool {
        self.code == Some(0)
    }

    fn json(&self) -> Value {
        serde_json::from_str(self.stdout.trim()).unwrap_or(Value::Null)
    }
}

/// Every command output seen by a test, scanned for canaries at the end.
#[derive(Default)]
struct Transcript(Vec<String>);

impl Transcript {
    fn record(&mut self, out: &RunOutput) {
        self.0.push(out.stdout.clone());
        self.0.push(out.stderr.clone());
    }

    fn assert_clean(&self, secrets: &[&str]) {
        assert!(!self.0.is_empty(), "transcript must not be empty");
        for text in &self.0 {
            assert_absent("command output", text.as_bytes(), secrets);
        }
    }
}

fn assert_absent(label: &str, bytes: &[u8], secrets: &[&str]) {
    for secret in secrets {
        assert!(
            !bytes
                .windows(secret.len())
                .any(|window| window == secret.as_bytes()),
            "{label} leaked a configured secret"
        );
    }
}

fn cli_with_stdin(args: &[String], stdin: Option<&[u8]>) -> RunOutput {
    let mut child = Command::new(env!("CARGO_BIN_EXE_impkeeper"))
        .args(args)
        .env_clear()
        .stdin(if stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("launch impkeeper");
    if let Some(bytes) = stdin {
        let mut handle = child.stdin.take().expect("stdin");
        let bytes = bytes.to_vec();
        thread::spawn(move || {
            let _ = handle.write_all(&bytes);
        });
    }
    let deadline = Instant::now() + Duration::from_secs(120);
    loop {
        if child.try_wait().expect("wait").is_some() {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "impkeeper did not exit: {args:?}"
        );
        thread::sleep(Duration::from_millis(20));
    }
    let output = child.wait_with_output().expect("output");
    RunOutput {
        code: output.status.code(),
        stdout: String::from_utf8_lossy(&output.stdout).to_string(),
        stderr: String::from_utf8_lossy(&output.stderr).to_string(),
    }
}

fn cli(args: &[String]) -> RunOutput {
    cli_with_stdin(args, None)
}

fn strings(values: &[&str]) -> Vec<String> {
    values.iter().map(|value| value.to_string()).collect()
}

fn path_arg(path: &Path) -> String {
    path.display().to_string()
}

fn keys(value: &Value) -> Vec<String> {
    let mut keys: Vec<String> = value
        .as_object()
        .expect("JSON object")
        .keys()
        .cloned()
        .collect();
    keys.sort();
    keys
}

fn sorted(values: &[&str]) -> Vec<String> {
    let mut values = strings(values);
    values.sort();
    values
}

fn write_passphrase(dir: &Path, name: &str, content: &[u8], mode: u32) -> PathBuf {
    let path = dir.join(name);
    fs::write(&path, content).expect("passphrase file");
    fs::set_permissions(&path, fs::Permissions::from_mode(mode)).expect("mode");
    path
}

struct Seed {
    vault: PathBuf,
    passphrase: PathBuf,
    audit: PathBuf,
    capability: PathBuf,
}

impl Seed {
    fn new(dir: &Path) -> Self {
        Self {
            vault: dir.join("provider.vault"),
            passphrase: write_passphrase(
                dir,
                "provider.passphrase",
                format!("{PASSPHRASE}\n").as_bytes(),
                0o600,
            ),
            audit: dir.join("operator-audit.sqlite"),
            capability: dir.join("capability.sqlite"),
        }
    }

    fn vault_init(&self) -> Vec<String> {
        let mut args = strings(&["vault", "init"]);
        args.extend([
            "--vault-file".into(),
            path_arg(&self.vault),
            "--passphrase-file".into(),
            path_arg(&self.passphrase),
            "--audit-db".into(),
            path_arg(&self.audit),
            "--actor".into(),
            ACTOR.into(),
        ]);
        args
    }

    fn vault_put(&self, extra: &[&str]) -> Vec<String> {
        let mut args = strings(&["vault", "put"]);
        args.extend([
            "--vault-file".into(),
            path_arg(&self.vault),
            "--passphrase-file".into(),
            path_arg(&self.passphrase),
            "--audit-db".into(),
            path_arg(&self.audit),
            "--actor".into(),
            ACTOR.into(),
            "--project".into(),
            PROJECT.into(),
            "--credential-ref".into(),
            CREDENTIAL_REF.into(),
        ]);
        args.extend(strings(extra));
        args
    }

    fn vault_list(&self) -> Vec<String> {
        let mut args = strings(&["vault", "list"]);
        args.extend([
            "--vault-file".into(),
            path_arg(&self.vault),
            "--passphrase-file".into(),
            path_arg(&self.passphrase),
        ]);
        args
    }

    fn consent(&self, action: &str, model: &str) -> Vec<String> {
        let mut args = vec!["provider-consent".to_string(), action.to_string()];
        args.extend([
            "--capability-db".into(),
            path_arg(&self.capability),
            "--audit-db".into(),
            path_arg(&self.audit),
            "--account-id".into(),
            ACCOUNT.into(),
            "--model".into(),
            model.into(),
            "--model-version".into(),
            MODEL_VERSION.into(),
            "--actor".into(),
            ACTOR.into(),
            "--note".into(),
            NOTE.into(),
        ]);
        args
    }

    fn consent_list(&self) -> Vec<String> {
        vec![
            "provider-consent".into(),
            "list".into(),
            "--capability-db".into(),
            path_arg(&self.capability),
        ]
    }

    fn audit_actions(&self) -> Vec<(String, Value)> {
        let audit = AuditLog::open(&self.audit, Arc::new(SystemClock)).expect("audit");
        audit
            .verify_chain()
            .expect("audit chain verifies")
            .into_iter()
            .map(|entry| (entry.action, entry.detail))
            .collect()
    }
}

fn assert_refused(out: &RunOutput, expected: &str) {
    assert!(
        !out.success(),
        "expected refusal, stdout={} stderr={}",
        out.stdout,
        out.stderr
    );
    assert!(
        out.stderr.contains(expected),
        "stderr {:?} lacks {expected:?}",
        out.stderr
    );
}

fn open_vault_secret(seed: &Seed) -> (u32, Vec<u8>) {
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let mut vault = Vault::open(&seed.vault, clock).expect("vault open");
    vault.unlock(PASSPHRASE.as_bytes()).expect("vault unlock");
    let (version, value) = vault
        .get_secret(PROJECT, CREDENTIAL_REF)
        .expect("stored secret");
    (version, value.expose().to_vec())
}

/// Scans every regular file below `dir` for the secrets and returns the
/// number of files scanned.
fn scan_tree(dir: &Path, secrets: &[&str]) -> usize {
    let mut scanned = 0;
    for entry in fs::read_dir(dir).expect("read dir") {
        let entry = entry.expect("entry");
        let kind = entry.file_type().expect("type");
        if kind.is_dir() {
            scanned += scan_tree(&entry.path(), secrets);
        } else if kind.is_file() {
            let bytes = fs::read(entry.path()).expect("read file");
            assert_absent(&entry.path().display().to_string(), &bytes, secrets);
            scanned += 1;
        }
    }
    scanned
}

fn assert_db_and_wal_clean(path: &Path, secrets: &[&str]) {
    assert!(path.is_file(), "{} must exist for the scan", path.display());
    for suffix in ["", "-wal", "-shm", "-journal"] {
        let candidate = format!("{}{}", path.display(), suffix);
        match fs::read(&candidate) {
            Ok(bytes) => assert_absent(&candidate, &bytes, secrets),
            Err(error) if !suffix.is_empty() && error.kind() == std::io::ErrorKind::NotFound => (),
            Err(error) => panic!("failed to scan {candidate}: {error}"),
        }
    }
}

#[test]
fn vault_init_creates_owner_only_vault_and_refuses_existing_paths() {
    let dir = tempfile::tempdir().expect("tempdir");
    let seed = Seed::new(dir.path());
    let mut transcript = Transcript::default();

    let out = cli(&seed.vault_init());
    transcript.record(&out);
    assert!(out.success(), "init failed: {}", out.stderr);
    let value = out.json();
    assert_eq!(
        keys(&value),
        sorted(&["initialized", "format_version", "unlock_mode"])
    );
    assert_eq!(value["initialized"], true);
    assert_eq!(value["format_version"], 1);
    assert_eq!(value["unlock_mode"], "manual");
    let mode = fs::metadata(&seed.vault).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let mut vault = Vault::open(&seed.vault, clock).expect("open");
    vault.unlock(PASSPHRASE.as_bytes()).expect("unlock");
    assert!(vault.secret_records().is_empty());

    // An existing file, a symlink and a directory are refused and unchanged.
    let before = fs::read(&seed.vault).unwrap();
    let again = cli(&seed.vault_init());
    transcript.record(&again);
    assert_refused(&again, "invalid vault input: vault_file");
    assert_eq!(fs::read(&seed.vault).unwrap(), before);
    let victim = dir.path().join("victim.txt");
    fs::write(&victim, b"victim").unwrap();
    let link = dir.path().join("link.vault");
    std::os::unix::fs::symlink(&victim, &link).unwrap();
    let directory = dir.path().join("dir.vault");
    fs::create_dir(&directory).unwrap();
    let missing_parent = dir.path().join("missing/provider.vault");
    for target in [&link, &directory, &missing_parent] {
        let mut args = seed.vault_init();
        args[3] = path_arg(target);
        let out = cli(&args);
        transcript.record(&out);
        assert_refused(&out, "invalid vault input: vault_file");
    }
    assert_eq!(fs::read(&victim).unwrap(), b"victim");
    assert!(directory.is_dir());
    assert!(!dir.path().join("missing").exists());

    let actions = seed.audit_actions();
    assert_eq!(actions.len(), 1, "only the successful init is audited");
    assert_eq!(actions[0].0, "policy_change");
    assert_eq!(actions[0].1["change"], "vault_init_requested");
    transcript.assert_clean(&[PASSPHRASE]);
    assert_db_and_wal_clean(&seed.audit, &[PASSPHRASE]);
}

#[test]
fn vault_put_stores_stdin_value_and_enforces_replace_and_passphrase_rules() {
    let dir = tempfile::tempdir().expect("tempdir");
    let seed = Seed::new(dir.path());
    let mut transcript = Transcript::default();
    let init = cli(&seed.vault_init());
    transcript.record(&init);
    assert!(init.success(), "init failed: {}", init.stderr);

    let put = cli_with_stdin(&seed.vault_put(&[]), Some(format!("{SECRET}\n").as_bytes()));
    transcript.record(&put);
    assert!(put.success(), "put failed: {}", put.stderr);
    let value = put.json();
    assert_eq!(
        keys(&value),
        sorted(&[
            "project_id",
            "credential_ref",
            "kind",
            "label",
            "version",
            "stored",
            "replaced",
        ])
    );
    assert_eq!(value["project_id"], PROJECT);
    assert_eq!(value["credential_ref"], CREDENTIAL_REF);
    assert_eq!(value["kind"], "api_key");
    assert_eq!(value["version"], 1);
    assert_eq!(value["stored"], true);
    assert_eq!(value["replaced"], false);
    assert_eq!(open_vault_secret(&seed), (1, SECRET.as_bytes().to_vec()));
    assert_eq!(
        fs::metadata(&seed.vault).unwrap().permissions().mode() & 0o777,
        0o600
    );

    // An existing reference without --replace is refused with unchanged bytes.
    let stored = fs::read(&seed.vault).unwrap();
    let duplicate = cli_with_stdin(
        &seed.vault_put(&[]),
        Some(format!("{REPLACED_SECRET}\n").as_bytes()),
    );
    transcript.record(&duplicate);
    assert_refused(&duplicate, "vault credential exists");
    assert_eq!(fs::read(&seed.vault).unwrap(), stored);

    // A wrong passphrase fails closed with the fixed label and unchanged bytes.
    let wrong = write_passphrase(
        dir.path(),
        "wrong.passphrase",
        b"not-the-passphrase\n",
        0o600,
    );
    let mut wrong_args = seed.vault_put(&["--replace"]);
    wrong_args[5] = path_arg(&wrong);
    let refused = cli_with_stdin(&wrong_args, Some(format!("{REPLACED_SECRET}\n").as_bytes()));
    transcript.record(&refused);
    assert_refused(&refused, "vault unlock failed");
    assert_eq!(fs::read(&seed.vault).unwrap(), stored);

    // Invalid credential values are refused with unchanged bytes.
    let mut oversized = vec![b'k'; 4097];
    oversized.push(b'\n');
    for bad in [
        b"".to_vec(),
        b"\n".to_vec(),
        b"has space\n".to_vec(),
        b"tab\tvalue\n".to_vec(),
        b"two\nlines\n".to_vec(),
        oversized,
    ] {
        let out = cli_with_stdin(&seed.vault_put(&["--replace"]), Some(&bad));
        transcript.record(&out);
        assert_refused(&out, "invalid vault input: credential_value");
        assert_eq!(fs::read(&seed.vault).unwrap(), stored);
    }

    // --replace stores a new version with the new value.
    let replaced = cli_with_stdin(
        &seed.vault_put(&["--replace", "--label", "Rotated key"]),
        Some(format!("{REPLACED_SECRET}\r\n").as_bytes()),
    );
    transcript.record(&replaced);
    assert!(replaced.success(), "replace failed: {}", replaced.stderr);
    assert_eq!(replaced.json()["version"], 2);
    assert_eq!(replaced.json()["replaced"], true);
    assert_eq!(replaced.json()["label"], "Rotated key");
    assert_eq!(
        open_vault_secret(&seed),
        (2, REPLACED_SECRET.as_bytes().to_vec())
    );

    // --replace on a missing reference is refused.
    let mut missing = seed.vault_put(&["--replace"]);
    let position = missing
        .iter()
        .position(|arg| arg == CREDENTIAL_REF)
        .unwrap();
    missing[position] = "absent-key".into();
    let before = fs::read(&seed.vault).unwrap();
    let out = cli_with_stdin(&missing, Some(format!("{SECRET}\n").as_bytes()));
    transcript.record(&out);
    assert_refused(&out, "vault credential not found");
    assert_eq!(fs::read(&seed.vault).unwrap(), before);

    // There is no argv path for a secret value: clap rejects such flags.
    for flag in ["--secret", "--value", "--credential-value", "--api-key"] {
        let mut args = seed.vault_put(&[]);
        args.extend([flag.to_string(), "argv-secret-value".to_string()]);
        let out = cli(&args);
        assert_eq!(
            out.code,
            Some(2),
            "{flag} must be rejected by argument parsing"
        );
    }
    assert_eq!(fs::read(&seed.vault).unwrap(), before);

    let actions = seed.audit_actions();
    let changes: Vec<&str> = actions
        .iter()
        .map(|(action, detail)| {
            assert_eq!(action, "policy_change");
            detail["change"].as_str().unwrap()
        })
        .collect();
    assert_eq!(
        changes,
        vec![
            "vault_init_requested",
            "vault_credential_store_requested",
            "vault_credential_replace_requested"
        ]
    );
    let secrets = [SECRET, REPLACED_SECRET, PASSPHRASE];
    transcript.assert_clean(&secrets);
    assert_db_and_wal_clean(&seed.audit, &secrets);
    assert_absent("vault file", &fs::read(&seed.vault).unwrap(), &secrets);
}

#[test]
fn vault_replace_inherits_kind_and_label_when_omitted() {
    let dir = tempfile::tempdir().expect("tempdir");
    let seed = Seed::new(dir.path());
    assert!(cli(&seed.vault_init()).success());
    let put = cli_with_stdin(
        &seed.vault_put(&["--kind", "custom_kind", "--label", "old label"]),
        Some(format!("{SECRET}\n").as_bytes()),
    );
    assert!(put.success(), "put failed: {}", put.stderr);
    assert_eq!(put.json()["kind"], "custom_kind");
    assert_eq!(put.json()["label"], "old label");

    let replaced = cli_with_stdin(
        &seed.vault_put(&["--replace"]),
        Some(format!("{REPLACED_SECRET}\n").as_bytes()),
    );
    assert!(replaced.success(), "replace failed: {}", replaced.stderr);
    let value = replaced.json();
    assert_eq!(value["kind"], "custom_kind");
    assert_eq!(value["label"], "old label");
    assert_eq!(value["version"], 2);
    assert_eq!(value["replaced"], true);
    assert_eq!(
        open_vault_secret(&seed),
        (2, REPLACED_SECRET.as_bytes().to_vec())
    );
    let listed = cli(&seed.vault_list());
    assert!(listed.success(), "list failed: {}", listed.stderr);
    assert_eq!(listed.json()["credentials"][0]["kind"], "custom_kind");
    assert_eq!(listed.json()["credentials"][0]["label"], "old label");
}

#[test]
fn passphrase_matching_a_fixed_audit_literal_still_succeeds() {
    let dir = tempfile::tempdir().expect("tempdir");
    let passphrase = write_passphrase(dir.path(), "literal.passphrase", b"intent\n", 0o600);
    let vault = dir.path().join("literal.vault");
    let audit = dir.path().join("literal-audit.sqlite");
    let init = cli(&strings(&[
        "vault",
        "init",
        "--vault-file",
        &path_arg(&vault),
        "--passphrase-file",
        &path_arg(&passphrase),
        "--audit-db",
        &path_arg(&audit),
        "--actor",
        ACTOR,
    ]));
    assert!(init.success(), "init failed: {}", init.stderr);
    let mut put_args = strings(&["vault", "put"]);
    put_args.extend(config_args(&vault, &passphrase, &audit));
    let put = cli_with_stdin(&put_args, Some(format!("{SECRET}\n").as_bytes()));
    assert!(put.success(), "put failed: {}", put.stderr);
    let list = cli(&strings(&[
        "vault",
        "list",
        "--vault-file",
        &path_arg(&vault),
        "--passphrase-file",
        &path_arg(&passphrase),
    ]));
    assert!(list.success(), "list failed: {}", list.stderr);

    let mut hostile = put_args.clone();
    hostile.extend(["--replace".into(), "--label".into(), "intent-label".into()]);
    let refused = cli_with_stdin(&hostile, Some(format!("{SECRET}\n").as_bytes()));
    assert_refused(&refused, "invalid vault input: metadata");
    assert!(refused.stderr.contains("invalid vault input: metadata"));
    assert_absent("stderr", refused.stderr.as_bytes(), &["intent"]);
}

fn config_args(vault: &Path, passphrase: &Path, audit: &Path) -> Vec<String> {
    vec![
        "--vault-file".into(),
        path_arg(vault),
        "--passphrase-file".into(),
        path_arg(passphrase),
        "--audit-db".into(),
        path_arg(audit),
        "--actor".into(),
        ACTOR.into(),
        "--project".into(),
        PROJECT.into(),
        "--credential-ref".into(),
        CREDENTIAL_REF.into(),
    ]
}

#[test]
fn vault_passphrase_file_rules_refuse_unsafe_files_before_any_write() {
    let dir = tempfile::tempdir().expect("tempdir");
    let seed = Seed::new(dir.path());
    let mut cases: Vec<PathBuf> = Vec::new();
    for mode in [0o644, 0o640, 0o604] {
        cases.push(write_passphrase(
            dir.path(),
            &format!("mode-{mode:o}.passphrase"),
            format!("{PASSPHRASE}\n").as_bytes(),
            mode,
        ));
    }
    let link = dir.path().join("link.passphrase");
    std::os::unix::fs::symlink(&seed.passphrase, &link).unwrap();
    cases.push(link);
    let fifo = dir.path().join("fifo.passphrase");
    let status = Command::new("mkfifo").arg(&fifo).status().expect("mkfifo");
    assert!(status.success());
    cases.push(fifo);
    cases.push(dir.path().join("missing.passphrase"));
    let subdir = dir.path().join("passphrase-dir");
    fs::create_dir(&subdir).unwrap();
    cases.push(subdir);
    cases.push(PathBuf::from("/dev/null"));
    cases.push(write_passphrase(
        dir.path(),
        "oversized.passphrase",
        &[b'p'; 515],
        0o600,
    ));
    cases.push(write_passphrase(
        dir.path(),
        "control.passphrase",
        b"pass\x07phrase\n",
        0o600,
    ));
    cases.push(write_passphrase(
        dir.path(),
        "empty.passphrase",
        b"\n",
        0o600,
    ));
    for case in &cases {
        let mut args = seed.vault_init();
        args[5] = path_arg(case);
        let started = Instant::now();
        let out = cli(&args);
        assert!(
            started.elapsed() < Duration::from_secs(30),
            "{} blocked",
            case.display()
        );
        assert_refused(&out, "invalid vault input: passphrase_file");
        assert!(!seed.vault.exists(), "no vault for {}", case.display());
        assert!(!seed.audit.exists(), "no audit db for {}", case.display());
    }
}

#[test]
fn vault_list_prints_metadata_only() {
    let dir = tempfile::tempdir().expect("tempdir");
    let seed = Seed::new(dir.path());
    let mut transcript = Transcript::default();
    let empty_list = cli(&seed.vault_list());
    assert_refused(&empty_list, "invalid vault input: vault_file");
    assert!(cli(&seed.vault_init()).success());
    let put = cli_with_stdin(
        &seed.vault_put(&["--kind", "api_key", "--label", "DeepSeek API key"]),
        Some(SECRET.as_bytes()),
    );
    transcript.record(&put);
    assert!(put.success(), "put failed: {}", put.stderr);
    let listed = cli(&seed.vault_list());
    transcript.record(&listed);
    assert!(listed.success(), "list failed: {}", listed.stderr);
    let value = listed.json();
    assert_eq!(keys(&value), sorted(&["credentials"]));
    let credentials = value["credentials"].as_array().expect("credentials");
    assert_eq!(credentials.len(), 1);
    assert_eq!(
        keys(&credentials[0]),
        sorted(&[
            "project_id",
            "credential_ref",
            "kind",
            "label",
            "version",
            "created_at",
            "updated_at",
        ])
    );
    assert_eq!(credentials[0]["project_id"], PROJECT);
    assert_eq!(credentials[0]["credential_ref"], CREDENTIAL_REF);
    assert_eq!(credentials[0]["label"], "DeepSeek API key");
    assert_eq!(credentials[0]["version"], 1);
    let wrong = write_passphrase(dir.path(), "wrong.passphrase", b"wrong-passphrase\n", 0o600);
    let mut args = seed.vault_list();
    args[5] = path_arg(&wrong);
    let refused = cli(&args);
    transcript.record(&refused);
    assert_refused(&refused, "vault unlock failed");
    assert_eq!(refused.stdout, "");
    transcript.assert_clean(&[SECRET, PASSPHRASE]);
}

#[test]
fn oversized_vault_file_is_refused_by_open_and_list() {
    let dir = tempfile::tempdir().expect("tempdir");
    let seed = Seed::new(dir.path());
    let file = fs::File::create(&seed.vault).expect("vault file");
    file.set_len(MAX_VAULT_FILE_BYTES + 1).expect("sparse size");
    drop(file);
    fs::set_permissions(&seed.vault, fs::Permissions::from_mode(0o600)).expect("mode");
    let err = match Vault::open(&seed.vault, Arc::new(SystemClock)) {
        Ok(_) => panic!("oversized vault must not open"),
        Err(err) => err,
    };
    assert!(
        matches!(err, VaultError::UnsafeFile),
        "unexpected vault error: {err:?}"
    );
    let out = cli(&seed.vault_list());
    assert_refused(&out, "vault open failed");
    assert_eq!(
        fs::metadata(&seed.vault).unwrap().len(),
        MAX_VAULT_FILE_BYTES + 1
    );
}

#[test]
fn provider_consent_commands_print_exact_json_and_refuse_invalid_input() {
    let dir = tempfile::tempdir().expect("tempdir");
    let seed = Seed::new(dir.path());
    let entry_keys = sorted(&[
        "provider",
        "account_id",
        "model",
        "model_version",
        "catalogued",
        "consent",
    ]);

    // Invalid input is refused before any file is created.
    let mut cases: Vec<(Vec<String>, &str)> = Vec::new();
    let mut bad_account = seed.consent("catalog", MODEL);
    bad_account[7] = "bad account".into();
    cases.push((bad_account, "invalid provider-consent input: account_id"));
    let mut bad_model = seed.consent("catalog", "bad model");
    bad_model[9] = "bad model".into();
    cases.push((bad_model, "invalid provider-consent input: model"));
    let mut bad_note = seed.consent("catalog", MODEL);
    bad_note[15] = "line\nbreak".into();
    cases.push((bad_note, "invalid provider-consent input: note"));
    let mut bad_actor = seed.consent("catalog", MODEL);
    bad_actor[13] = "owner andre".into();
    cases.push((bad_actor, "invalid provider-consent input: actor"));
    let mut colliding = seed.consent("catalog", MODEL);
    colliding[5] = path_arg(&seed.capability);
    cases.push((colliding, "invalid provider-consent input: audit_db"));
    let mut missing_parent = seed.consent("catalog", MODEL);
    missing_parent[3] = path_arg(&dir.path().join("missing/capability.sqlite"));
    cases.push((
        missing_parent,
        "invalid provider-consent input: capability_db",
    ));
    // grant, revoke and list need an existing capability database.
    cases.push((
        seed.consent("grant", MODEL),
        "invalid provider-consent input: capability_db",
    ));
    cases.push((
        seed.consent("revoke", MODEL),
        "invalid provider-consent input: capability_db",
    ));
    cases.push((
        seed.consent_list(),
        "invalid provider-consent input: capability_db",
    ));
    for (args, expected) in &cases {
        let out = cli(args);
        assert_refused(&out, expected);
        assert!(!seed.capability.exists(), "{args:?} created the registry");
        assert!(!seed.audit.exists(), "{args:?} created the audit db");
        assert!(!dir.path().join("missing").exists());
    }

    let catalog = cli(&seed.consent("catalog", MODEL));
    assert!(catalog.success(), "catalog failed: {}", catalog.stderr);
    let value = catalog.json();
    assert_eq!(keys(&value), entry_keys);
    assert_eq!(value["provider"], "openai_compatible");
    assert_eq!(value["account_id"], ACCOUNT);
    assert_eq!(value["model"], MODEL);
    assert_eq!(value["model_version"], MODEL_VERSION);
    assert_eq!(value["catalogued"], true);
    assert_eq!(value["consent"], Value::Null);

    // Refusal does not grant consent. Its audit row records intent only.
    let uncatalogued = cli(&seed.consent("grant", "other-model"));
    assert_refused(&uncatalogued, "provider consent model not catalogued");

    let grant = cli(&seed.consent("grant", MODEL));
    assert!(grant.success(), "grant failed: {}", grant.stderr);
    assert_eq!(keys(&grant.json()), entry_keys);
    assert_eq!(grant.json()["consent"], "enabled");
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let registry = CapabilityRegistry::open(&seed.capability, clock.clone()).unwrap();
    assert_eq!(
        registry
            .consent_decision(
                ProviderKind::OpenAiCompatible,
                ACCOUNT,
                MODEL,
                MODEL_VERSION
            )
            .unwrap(),
        Some(ConsentDecision::Enabled)
    );
    let route = registry
        .account_route(
            ProviderKind::OpenAiCompatible,
            ACCOUNT,
            impkeeper_providers::contract::RouteClass::Official,
        )
        .unwrap()
        .expect("official account route");
    assert!(!route.experimental_opt_in);
    let model = registry
        .latest_model(
            ProviderKind::OpenAiCompatible,
            ACCOUNT,
            MODEL,
            MODEL_VERSION,
        )
        .unwrap()
        .expect("catalogued model");
    assert!(model.capabilities.streaming && model.capabilities.tools);
    assert_eq!(model.capabilities.modalities, vec![Modality::Text]);
    assert_eq!(route.permission_status, "operator_catalogued");
    {
        let conn = rusqlite::Connection::open(&seed.capability).unwrap();
        let (source, capabilities_json): (String, String) = conn
            .query_row(
                "SELECT source, capabilities_json FROM provider_catalog_snapshots
                 WHERE provider = ?1 AND account_id = ?2 AND model_id = ?3 AND model_version = ?4",
                rusqlite::params!["openai_compatible", ACCOUNT, MODEL, MODEL_VERSION],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(source, "operator-catalog");
        let stored: Value = serde_json::from_str(&capabilities_json).unwrap();
        assert_eq!(stored["modalities"], json!(["text"]));
    }
    drop(registry);

    let listed = cli(&seed.consent_list());
    assert!(listed.success(), "list failed: {}", listed.stderr);
    let value = listed.json();
    assert_eq!(keys(&value), sorted(&["models"]));
    let models = value["models"].as_array().expect("models");
    assert_eq!(models.len(), 1);
    assert_eq!(
        keys(&models[0]),
        sorted(&[
            "provider",
            "account_id",
            "model",
            "model_version",
            "catalogued",
            "consent",
            "decided_at",
        ])
    );
    assert_eq!(models[0]["consent"], "enabled");

    let revoke = cli(&seed.consent("revoke", MODEL));
    assert!(revoke.success(), "revoke failed: {}", revoke.stderr);
    assert_eq!(keys(&revoke.json()), entry_keys);
    assert_eq!(revoke.json()["consent"], "declined");
    let registry = CapabilityRegistry::open(&seed.capability, clock).unwrap();
    assert_eq!(
        registry
            .consent_decision(
                ProviderKind::OpenAiCompatible,
                ACCOUNT,
                MODEL,
                MODEL_VERSION
            )
            .unwrap(),
        Some(ConsentDecision::Declined)
    );

    let actions = seed.audit_actions();
    let rows: Vec<(String, String, String)> = actions
        .iter()
        .map(|(action, detail)| {
            (
                action.clone(),
                detail["change"].as_str().unwrap().to_string(),
                detail["note"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    assert_eq!(
        rows,
        vec![
            (
                "policy_change".to_string(),
                "provider_catalog_requested".to_string(),
                NOTE.to_string()
            ),
            (
                "policy_change".to_string(),
                "model_consent_grant_requested".to_string(),
                NOTE.to_string()
            ),
            (
                "policy_change".to_string(),
                "model_consent_grant_requested".to_string(),
                NOTE.to_string()
            ),
            (
                "policy_change".to_string(),
                "model_consent_revoke_requested".to_string(),
                NOTE.to_string()
            ),
        ]
    );
    let audit = AuditLog::open(&seed.audit, Arc::new(SystemClock)).unwrap();
    for entry in audit.verify_chain().unwrap() {
        assert_eq!(entry.actor, ACTOR);
        assert_eq!(entry.outcome, "intent");
    }
}

#[test]
fn untrusted_store_parent_reports_the_offending_field() {
    let dir = tempfile::tempdir().unwrap();
    let seed = Seed::new(dir.path());
    assert!(
        impkeeper_security::vault::open_trusted_parent(Path::new("/tmp/probe")).is_err(),
        "/tmp must be an untrusted parent for this test"
    );
    let unique = std::process::id();
    let tmp_capability = PathBuf::from(format!("/tmp/impkeeper-wp02-cap-{unique}"));
    let tmp_audit = PathBuf::from(format!("/tmp/impkeeper-wp02-audit-{unique}"));
    let tmp_vault = PathBuf::from(format!("/tmp/impkeeper-wp02-vault-{unique}"));
    for path in [&tmp_capability, &tmp_audit, &tmp_vault] {
        let _ = fs::remove_file(path);
    }

    let mut consent_cap = seed.consent("catalog", MODEL);
    consent_cap[3] = path_arg(&tmp_capability);
    let out = cli(&consent_cap);
    assert_refused(&out, "invalid provider-consent input: capability_db");
    assert!(!tmp_capability.exists());
    assert!(!seed.audit.exists());

    let mut consent_audit = seed.consent("catalog", MODEL);
    consent_audit[5] = path_arg(&tmp_audit);
    let out = cli(&consent_audit);
    assert_refused(&out, "invalid provider-consent input: audit_db");
    assert!(!tmp_audit.exists());
    assert!(!seed.capability.exists());

    let mut init_audit = seed.vault_init();
    init_audit[7] = path_arg(&tmp_audit);
    let out = cli(&init_audit);
    assert_refused(&out, "invalid vault input: audit_db");
    assert!(!seed.vault.exists());
    assert!(!tmp_audit.exists());

    let mut init_vault = seed.vault_init();
    init_vault[3] = path_arg(&tmp_vault);
    let out = cli(&init_vault);
    assert_refused(&out, "invalid vault input: vault_file");
    assert!(!tmp_vault.exists());
    assert!(!seed.audit.exists());
}

// ---------------------------------------------------------------------------
// End-to-end: CLI-only seeding followed by `impkeeper run --provider-route`.
// ---------------------------------------------------------------------------

struct TlsFixtureServer {
    port: u16,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<(usize, Vec<Value>)>>,
}

fn start_tls_server(responses: Vec<&'static [u8]>) -> (TlsFixtureServer, String) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind TLS fixture");
    let port = listener.local_addr().expect("fixture addr").port();
    listener
        .set_nonblocking(true)
        .expect("nonblocking listener");
    let issued =
        rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).expect("TLS certificate");
    let cert_pem = issued.cert.pem();
    let cert_der = issued.cert.der().clone();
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
    let stop = Arc::new(AtomicBool::new(false));
    let stop_thread = Arc::clone(&stop);
    let handle = thread::spawn(move || {
        let mut captured = Vec::new();
        let mut connections = 0;
        let mut next = 0usize;
        let deadline = Instant::now() + Duration::from_secs(120);
        while Instant::now() < deadline {
            match listener.accept() {
                Ok((socket, _)) => {
                    connections += 1;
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
                    let mut length = 0usize;
                    let mut ok = true;
                    let mut authorization = String::new();
                    loop {
                        let mut line = String::new();
                        match stream.read_line(&mut line) {
                            Ok(0) | Err(_) => {
                                ok = false;
                                break;
                            }
                            Ok(_) => {}
                        }
                        let lower = line.to_ascii_lowercase();
                        if let Some(size) = lower.strip_prefix("content-length:") {
                            length = size.trim().parse::<usize>().unwrap_or(0);
                        }
                        if lower.starts_with("authorization:") {
                            assert!(authorization.is_empty(), "duplicate authorization header");
                            authorization = line.trim_end().to_string();
                        }
                        if line == "\r\n" {
                            break;
                        }
                    }
                    if !ok {
                        continue;
                    }
                    let mut body = vec![0u8; length];
                    if stream.read_exact(&mut body).is_err() {
                        continue;
                    }
                    assert_absent("raw request body", &body, &[SECRET, PASSPHRASE]);
                    captured.push(json!({
                        "authorization": authorization,
                        "body": serde_json::from_slice::<Value>(&body).unwrap_or(Value::Null),
                    }));
                    let tls = stream.get_mut();
                    match responses.get(next) {
                        Some(reply) => {
                            next += 1;
                            let _ = tls.write_all(
                                b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
                            );
                            let mid = reply.len() / 2;
                            for chunk in [&reply[..mid], &reply[mid..]] {
                                let _ = write!(tls, "{:x}\r\n", chunk.len());
                                let _ = tls.write_all(chunk);
                                let _ = tls.write_all(b"\r\n");
                            }
                            let _ = tls.write_all(b"0\r\n\r\n");
                            let _ = tls.flush();
                        }
                        None => {
                            let _ = tls.write_all(
                                b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            );
                            let _ = tls.flush();
                        }
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    if stop_thread.load(Ordering::SeqCst) {
                        break;
                    }
                    thread::park_timeout(Duration::from_millis(5));
                }
                Err(error) => panic!("fixture accept failed: {error}"),
            }
        }
        (connections, captured)
    });
    (
        TlsFixtureServer {
            port,
            stop,
            handle: Some(handle),
        },
        cert_pem,
    )
}

impl TlsFixtureServer {
    fn finish(mut self) -> (usize, Vec<Value>) {
        self.stop.store(true, Ordering::SeqCst);
        self.handle
            .take()
            .expect("handle")
            .join()
            .expect("server thread")
    }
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

fn project_root(dir: &Path) -> PathBuf {
    let root = dir.join(PROJECT);
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/mvp/project-a");
    copy_dir(&source, &root);
    root
}

/// Seeds vault, registry and broker grant with CLI commands only and writes a
/// version-1 route file. `consent` is `None` (catalog only), `Some(true)`
/// (catalog + grant) or `Some(false)` (catalog + grant + revoke).
fn seed_route_with_cli(
    dir: &Path,
    port: u16,
    cert_pem: &str,
    consent: Option<bool>,
    transcript: &mut Transcript,
) -> (Seed, PathBuf, PathBuf) {
    let seed = Seed::new(dir);
    let mut step = |args: Vec<String>, stdin: Option<&[u8]>| {
        let out = cli_with_stdin(&args, stdin);
        transcript.record(&out);
        assert!(
            out.success(),
            "{args:?} failed: stdout={} stderr={}",
            out.stdout,
            out.stderr
        );
        out
    };
    step(seed.vault_init(), None);
    step(seed.vault_put(&[]), Some(format!("{SECRET}\n").as_bytes()));
    step(seed.consent("catalog", MODEL), None);
    if let Some(enabled) = consent {
        step(seed.consent("grant", MODEL), None);
        if !enabled {
            step(seed.consent("revoke", MODEL), None);
        }
    }
    let grant_store = dir.join("grants.sqlite");
    let grant_file = dir.join("grant.json");
    let grant = json!({
        "id": "grant-cli",
        "credential_ref": CREDENTIAL_REF,
        "project_id": PROJECT,
        "agent": "synapbench-runner",
        "tool": "provider",
        "operation": "generate",
        "target": {
            "allowed_hosts": ["localhost"],
            "allowed_ports": [port],
            "allowed_path_prefix": "/",
            "allowed_resolved_ips": ["localhost"],
        },
        "task_id": TASK,
        "workflow": null,
        "expires_at": null,
        "one_time": false,
        "approval_id": null,
        "created_at": 1_000,
        "revoked": false,
        "consumed": false,
    });
    fs::write(&grant_file, serde_json::to_vec(&grant).unwrap()).expect("grant file");
    step(
        vec![
            "broker-grant".into(),
            "--store".into(),
            path_arg(&grant_store),
            "--audit-db".into(),
            path_arg(&seed.audit),
            "--add".into(),
            path_arg(&grant_file),
        ],
        None,
    );
    let ca_file = dir.join("provider-ca.pem");
    fs::write(&ca_file, cert_pem).expect("ca file");
    let route_file = dir.join("provider-route.json");
    let route = json!({
        "version": 1,
        "provider": "openai_compatible",
        "base_url": format!("https://localhost:{port}/v1"),
        "model": MODEL,
        "model_version": MODEL_VERSION,
        "account_id": ACCOUNT,
        "credential_ref": CREDENTIAL_REF,
        "vault_file": seed.vault,
        "vault_passphrase_file": seed.passphrase,
        "grant_store_file": grant_store,
        "broker_audit_db": seed.audit,
        "capability_db": seed.capability,
        "ca_certificate_file": ca_file,
    });
    fs::write(&route_file, serde_json::to_vec(&route).unwrap()).expect("route file");
    (seed, route_file, grant_store)
}

fn run_args(db: &Path, root: &Path, route: &Path) -> Vec<String> {
    vec![
        "run".into(),
        "--db".into(),
        path_arg(db),
        "--project".into(),
        PROJECT.into(),
        "--task".into(),
        TASK.into(),
        "--goal".into(),
        GOAL.into(),
        "--project-root".into(),
        path_arg(root),
        "--report".into(),
        "reports/test-report.json".into(),
        "--provider-route".into(),
        path_arg(route),
        "--owner".into(),
        "cli-runner".into(),
        "--approve-read".into(),
    ]
}

#[test]
fn cli_only_seeding_runs_provider_route_to_cited_answer() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = project_root(dir.path());
    let db = dir.path().join("cli.sqlite");
    let (server, cert_pem) = start_tls_server(vec![TOOL_TURN, CITATION_TURN]);
    let mut transcript = Transcript::default();
    let (seed, route_file, grant_store) = seed_route_with_cli(
        dir.path(),
        server.port,
        &cert_pem,
        Some(true),
        &mut transcript,
    );
    let out = cli(&run_args(&db, &root, &route_file));
    transcript.record(&out);
    let (connections, requests) = server.finish();

    assert!(
        out.success(),
        "run failed: stdout={} stderr={}",
        out.stdout,
        out.stderr
    );
    let value = out.json();
    assert_eq!(value["contract_version"], 35);
    assert_eq!(value["outcome"], "completed");
    assert_eq!(value["answer"], ANSWER);
    assert_eq!(value["provider_turns"], 2);
    assert_eq!(value["tool_dispatched"], true);
    assert_eq!(connections, 2);
    assert_eq!(requests.len(), 2);
    // The stdin-seeded credential reached the provider only as the bearer token.
    for request in &requests {
        let header = request["authorization"]
            .as_str()
            .expect("authorization header");
        let (name, value) = header.split_once(':').expect("header format");
        assert!(name.eq_ignore_ascii_case("authorization"));
        assert!(
            value.trim_start() == format!("Bearer {SECRET}"),
            "incorrect bearer value"
        );
        assert!(request["body"].is_object(), "fixture body must parse");
        assert_absent(
            "request body",
            request["body"].to_string().as_bytes(),
            &[SECRET, PASSPHRASE],
        );
    }

    // Canary scans: every command output, the audit database (+WAL), the
    // registry, the grant store and every file in the scenario directory.
    let secrets = [SECRET, PASSPHRASE];
    transcript.assert_clean(&secrets);
    assert_db_and_wal_clean(&seed.audit, &secrets);
    assert_db_and_wal_clean(&seed.capability, &secrets);
    assert_db_and_wal_clean(&grant_store, &secrets);
    assert_db_and_wal_clean(&db, &secrets);
    assert_absent("vault file", &fs::read(&seed.vault).unwrap(), &[SECRET]);
    let scanned = scan_tree(dir.path(), &[SECRET]);
    assert!(scanned >= 8, "tree scan covered only {scanned} files");
    // The redactor configured with the canaries finds them in a positive control
    // (plain and encoded variants) in no command output.
    let redactor = impkeeper_core::redaction::Redactor::new([SECRET, PASSPHRASE]).unwrap();
    let control = format!("x {SECRET} y");
    assert_ne!(redactor.redact_str(&control), control);
    for text in &transcript.0 {
        assert_eq!(
            &redactor.redact_str(text),
            text,
            "redactor found a secret variant"
        );
    }

    let actions = seed.audit_actions();
    let changes: Vec<String> = actions
        .iter()
        .filter(|(action, _)| action == "policy_change")
        .map(|(_, detail)| detail["change"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(
        changes,
        strings(&[
            "vault_init_requested",
            "vault_credential_store_requested",
            "provider_catalog_requested",
            "model_consent_grant_requested",
        ])
    );
    assert!(actions.iter().any(|(action, _)| action == "grant_created"));
}

#[test]
fn cli_seeded_route_without_or_after_revoked_consent_fails_without_http() {
    for (label, consent) in [("missing", None), ("revoked", Some(false))] {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = project_root(dir.path());
        let db = dir.path().join("cli.sqlite");
        let (server, cert_pem) = start_tls_server(vec![TOOL_TURN, CITATION_TURN]);
        let mut transcript = Transcript::default();
        let (seed, route_file, _grant_store) =
            seed_route_with_cli(dir.path(), server.port, &cert_pem, consent, &mut transcript);
        let out = cli(&run_args(&db, &root, &route_file));
        transcript.record(&out);
        let (connections, requests) = server.finish();
        assert!(
            out.success(),
            "{label}: run exits zero for a failed outcome: {}",
            out.stderr
        );
        let value = out.json();
        assert_eq!(value["outcome"], "failed", "{label}");
        assert_eq!(value["reason"], "consent_required", "{label}");
        assert_eq!(
            connections, 0,
            "{label}: consent denial opens no TCP connection"
        );
        assert!(
            requests.is_empty(),
            "{label}: consent denial sends no HTTP request"
        );
        transcript.assert_clean(&[SECRET, PASSPHRASE]);
        assert_db_and_wal_clean(&seed.audit, &[SECRET, PASSPHRASE]);
    }
}

fn concurrent_results<A: Send, B: Send>(
    a: impl FnOnce() -> A + Send,
    b: impl FnOnce() -> B + Send,
) -> (A, B) {
    let start = std::sync::Barrier::new(3);
    thread::scope(|scope| {
        let a = scope.spawn(|| {
            start.wait();
            a()
        });
        let b = scope.spawn(|| {
            start.wait();
            b()
        });
        start.wait();
        (a.join().unwrap(), b.join().unwrap())
    })
}

#[test]
fn concurrent_vault_puts_enforce_same_ref_and_preserve_distinct_refs() {
    let dir = tempfile::tempdir().unwrap();
    let seed = Seed::new(dir.path());
    assert!(cli(&seed.vault_init()).success());
    let ref_args = |name: &str| {
        let mut args = seed.vault_put(&[]);
        args[13] = name.into();
        args
    };
    let same = ref_args(CREDENTIAL_REF);
    let put = |args: &[String], value: &str| cli_with_stdin(args, Some(value.as_bytes()));
    let (a, b) = concurrent_results(|| put(&same, SECRET), || put(&same, REPLACED_SECRET));
    let (winner, loser, value) = if a.success() {
        (&a, &b, SECRET)
    } else {
        (&b, &a, REPLACED_SECRET)
    };
    assert!(winner.success(), "neither writer won");
    assert_refused(loser, "vault credential exists");
    assert_eq!(open_vault_secret(&seed), (1, value.as_bytes().to_vec()));
    let left = ref_args("other-left");
    let right = ref_args("other-right");
    let (a, b) = concurrent_results(|| put(&left, SECRET), || put(&right, REPLACED_SECRET));
    assert!(a.success() && b.success(), "{}; {}", a.stderr, b.stderr);
    let mut vault = Vault::open(&seed.vault, Arc::new(SystemClock)).unwrap();
    vault.unlock(PASSPHRASE.as_bytes()).unwrap();
    for (name, value) in [
        ("other-left", SECRET),
        ("other-right", REPLACED_SECRET),
        (CREDENTIAL_REF, value),
    ] {
        let (version, stored) = vault.get_secret(PROJECT, name).unwrap();
        assert_eq!(version, 1);
        assert!(stored.expose() == value.as_bytes());
    }
    assert_eq!(seed.audit_actions().len(), 4);
}

#[test]
fn concurrent_vault_init_publishes_exactly_one_vault() {
    let dir = tempfile::tempdir().unwrap();
    let vault = dir.path().join("shared.vault");
    let passphrase_a = write_passphrase(
        dir.path(),
        "a.passphrase",
        b"concurrent-passphrase-a\n",
        0o600,
    );
    let passphrase_b = write_passphrase(
        dir.path(),
        "b.passphrase",
        b"concurrent-passphrase-b\n",
        0o600,
    );
    let audit_a = dir.path().join("audit-a.sqlite");
    let audit_b = dir.path().join("audit-b.sqlite");
    let init_args = |passphrase: &Path, audit: &Path| {
        vec![
            "vault".to_string(),
            "init".into(),
            "--vault-file".into(),
            path_arg(&vault),
            "--passphrase-file".into(),
            path_arg(passphrase),
            "--audit-db".into(),
            path_arg(audit),
            "--actor".into(),
            ACTOR.into(),
        ]
    };
    let args_a = init_args(&passphrase_a, &audit_a);
    let args_b = init_args(&passphrase_b, &audit_b);
    let (a, b) = concurrent_results(|| cli(&args_a), || cli(&args_b));
    assert!(
        a.success() != b.success(),
        "exactly one init must succeed: a={} b={}",
        a.stderr,
        b.stderr
    );
    let (winner_audit, loser, loser_audit, passphrase, other_passphrase) = if a.success() {
        (
            &audit_a,
            &b,
            &audit_b,
            "concurrent-passphrase-a",
            "concurrent-passphrase-b",
        )
    } else {
        (
            &audit_b,
            &a,
            &audit_a,
            "concurrent-passphrase-b",
            "concurrent-passphrase-a",
        )
    };
    assert_refused(loser, "invalid vault input: vault_file");
    assert!(winner_audit.is_file());
    assert!(!loser_audit.exists(), "loser must not create an audit db");
    assert_eq!(audit_row_count(winner_audit), 1);
    let mut opened = Vault::open(&vault, Arc::new(SystemClock)).unwrap();
    opened.unlock(passphrase.as_bytes()).unwrap();
    assert!(opened.secret_records().is_empty());
    let mut wrong = Vault::open(&vault, Arc::new(SystemClock)).unwrap();
    assert!(wrong.unlock(other_passphrase.as_bytes()).is_err());
}

#[test]
fn concurrent_grant_and_revoke_report_their_own_commits() {
    let dir = tempfile::tempdir().unwrap();
    let seed = Seed::new(dir.path());
    assert!(cli(&seed.consent("catalog", MODEL)).success());
    let (grant, revoke) = concurrent_results(
        || cli(&seed.consent("grant", MODEL)),
        || cli(&seed.consent("revoke", MODEL)),
    );
    assert!(
        grant.success() && revoke.success(),
        "{}; {}",
        grant.stderr,
        revoke.stderr
    );
    assert_eq!(grant.json()["consent"], "enabled");
    assert_eq!(revoke.json()["consent"], "declined");
    assert_eq!(seed.audit_actions().len(), 3);
}

#[test]
fn capability_list_and_failed_audit_leave_store_bytes_unchanged() {
    use rusqlite::Connection;
    let dir = tempfile::tempdir().unwrap();
    let seed = Seed::new(dir.path());
    fs::write(&seed.audit, b"not sqlite").unwrap();
    assert_refused(
        &cli(&seed.consent("catalog", MODEL)),
        "provider consent audit failed",
    );
    assert!(!seed.capability.exists());
    {
        let conn = Connection::open(&seed.capability).unwrap();
        conn.execute_batch(
            "CREATE TABLE schema_migrations(version INTEGER PRIMARY KEY, name TEXT);
            INSERT INTO schema_migrations VALUES(1, '0001_foundation');",
        )
        .unwrap();
    }
    let before = fs::read(&seed.capability).unwrap();
    assert_refused(
        &cli(&seed.consent_list()),
        "provider consent registry failed",
    );
    for change in ["catalog", "grant", "revoke"] {
        assert_refused(
            &cli(&seed.consent(change, MODEL)),
            "provider consent audit failed",
        );
        assert_eq!(fs::read(&seed.capability).unwrap(), before);
    }
    for suffix in ["-wal", "-shm", "-journal"] {
        assert!(!PathBuf::from(format!("{}{suffix}", seed.capability.display())).exists());
    }
    fs::remove_file(&seed.capability).unwrap();
    fs::remove_file(&seed.audit).unwrap();
    assert!(cli(&seed.consent("catalog", MODEL)).success());
    let before = fs::read(&seed.capability).unwrap();
    assert!(cli(&seed.consent_list()).success());
    assert_eq!(fs::read(&seed.capability).unwrap(), before);
}

#[test]
fn capability_list_refuses_wal_without_creating_sidecars() {
    let dir = tempfile::tempdir().unwrap();
    let seed = Seed::new(dir.path());
    assert!(cli(&seed.consent("catalog", MODEL)).success());
    let conn = rusqlite::Connection::open(&seed.capability).unwrap();
    let journal: String = conn
        .query_row("PRAGMA journal_mode=WAL", [], |row| row.get(0))
        .unwrap();
    assert_eq!(journal, "wal");
    drop(conn);
    let files = || {
        fs::read_dir(dir.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect::<std::collections::BTreeSet<_>>()
    };
    let names = files();
    assert!(!names.contains(std::ffi::OsStr::new("capability.sqlite-wal")));
    assert!(!names.contains(std::ffi::OsStr::new("capability.sqlite-shm")));
    let bytes = fs::read(&seed.capability).unwrap();
    assert_refused(
        &cli(&seed.consent_list()),
        "provider consent registry failed",
    );
    assert_eq!(files(), names);
    assert_eq!(fs::read(&seed.capability).unwrap(), bytes);
}

#[test]
fn vault_audit_refusal_prevents_init_and_leaves_existing_vault_unchanged() {
    let dir = tempfile::tempdir().unwrap();
    let seed = Seed::new(dir.path());
    fs::write(&seed.audit, b"not sqlite").unwrap();
    assert_refused(&cli(&seed.vault_init()), "vault audit failed");
    assert!(!seed.vault.exists());
    fs::remove_file(&seed.audit).unwrap();
    assert!(cli(&seed.vault_init()).success());
    fs::write(&seed.audit, b"not sqlite").unwrap();
    let before = fs::read(&seed.vault).unwrap();
    assert_refused(
        &cli_with_stdin(&seed.vault_put(&[]), Some(SECRET.as_bytes())),
        "vault audit failed",
    );
    assert_eq!(fs::read(&seed.vault).unwrap(), before);
}

#[test]
fn concurrent_first_catalogs_migrate_and_preserve_both_snapshots() {
    let dir = tempfile::tempdir().unwrap();
    let seed = Seed::new(dir.path());
    let (a, b) = concurrent_results(
        || cli(&seed.consent("catalog", MODEL)),
        || cli(&seed.consent("catalog", "fixture-other-model")),
    );
    assert!(a.success() && b.success(), "{}; {}", a.stderr, b.stderr);
    let listed = cli(&seed.consent_list());
    let models = listed.json()["models"].clone();
    assert_eq!(models.as_array().unwrap().len(), 2);
    assert_eq!(seed.audit_actions().len(), 2);
}

#[test]
fn catalog_snapshot_failure_rolls_back_route_but_keeps_intent() {
    let dir = tempfile::tempdir().unwrap();
    let seed = Seed::new(dir.path());
    drop(CapabilityRegistry::open(&seed.capability, Arc::new(SystemClock)).unwrap());
    let conn = rusqlite::Connection::open(&seed.capability).unwrap();
    conn.execute_batch(
        "CREATE TRIGGER reject_snapshot BEFORE INSERT ON provider_catalog_snapshots
         BEGIN SELECT RAISE(ABORT, 'fixture rejected snapshot'); END;",
    )
    .unwrap();
    let before = fs::read(&seed.capability).unwrap();
    assert_refused(
        &cli(&seed.consent("catalog", MODEL)),
        "registry write not confirmed",
    );
    let routes: i64 = conn
        .query_row("SELECT count(*) FROM provider_account_routes", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(routes, 0);
    assert_eq!(fs::read(&seed.capability).unwrap(), before);
    let audit = AuditLog::open_existing(&seed.audit, Arc::new(SystemClock)).unwrap();
    let rows = audit.verify_chain().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].outcome, "intent");
}

#[test]
fn operator_refusals_do_not_echo_secret_or_touch_aliased_stores() {
    let dir = tempfile::tempdir().unwrap();
    let seed = Seed::new(dir.path());
    assert!(cli(&seed.vault_init()).success());
    let original = fs::read(&seed.vault).unwrap();
    let audit = fs::read(&seed.audit).unwrap();
    for flag in ["--label", "--kind"] {
        let out = cli_with_stdin(&seed.vault_put(&[flag, SECRET]), Some(SECRET.as_bytes()));
        assert!(out.stderr.contains("invalid vault input: metadata"));
        assert_absent("stdout", out.stdout.as_bytes(), &[SECRET]);
        assert_absent("stderr", out.stderr.as_bytes(), &[SECRET]);
        assert_eq!(fs::read(&seed.vault).unwrap(), original);
        assert_eq!(fs::read(&seed.audit).unwrap(), audit);
    }
    let alias = dir.path().join("vault-alias");
    fs::hard_link(&seed.vault, &alias).unwrap();
    let mut put = seed.vault_put(&[]);
    put[7] = path_arg(&alias);
    assert_refused(
        &cli_with_stdin(&put, Some(SECRET.as_bytes())),
        "invalid vault input: audit_db",
    );
    assert_eq!(fs::read(&alias).unwrap(), original);
    fs::remove_file(alias).unwrap();
    fs::set_permissions(&seed.vault, fs::Permissions::from_mode(0o640)).unwrap();
    assert_refused(&cli(&seed.vault_list()), "vault open failed");
    assert_refused(
        &cli_with_stdin(&seed.vault_put(&[]), Some(SECRET.as_bytes())),
        "vault open failed",
    );
    fs::hard_link(&seed.audit, &seed.capability).unwrap();
    assert_refused(
        &cli(&seed.consent("catalog", MODEL)),
        "invalid provider-consent input: audit_db",
    );
    assert_eq!(fs::read(&seed.capability).unwrap(), audit);
    assert_eq!(fs::read(&seed.audit).unwrap(), audit);
}

fn audit_row_count(path: &Path) -> usize {
    AuditLog::open(path, Arc::new(SystemClock))
        .expect("audit")
        .entries()
        .expect("entries")
        .len()
}

/// Simulates a local admin who drops the append-only trigger and edits a row.
fn break_audit_chain(path: &Path) {
    let audit = AuditLog::open(path, Arc::new(SystemClock)).expect("audit");
    let conn = audit.raw_connection();
    conn.execute("DROP TRIGGER audit_log_no_update", [])
        .expect("drop trigger");
    conn.execute(
        "UPDATE audit_log SET outcome = 'tampered' WHERE seq = 1",
        [],
    )
    .expect("tamper row");
}

#[test]
fn broken_audit_chain_refuses_vault_and_consent_mutations_without_effect() {
    let dir = tempfile::tempdir().unwrap();
    let seed = Seed::new(dir.path());
    assert!(cli(&seed.vault_init()).success());
    assert!(cli(&seed.consent("catalog", MODEL)).success());
    break_audit_chain(&seed.audit);
    let rows = audit_row_count(&seed.audit);
    let audit_bytes = fs::read(&seed.audit).unwrap();
    let vault_bytes = fs::read(&seed.vault).unwrap();
    let registry_bytes = fs::read(&seed.capability).unwrap();
    let mut transcript = Transcript::default();

    let put = cli_with_stdin(&seed.vault_put(&[]), Some(SECRET.as_bytes()));
    transcript.record(&put);
    assert_refused(&put, "vault audit failed");
    for action in ["catalog", "grant", "revoke"] {
        let out = cli(&seed.consent(action, MODEL));
        transcript.record(&out);
        assert_refused(&out, "provider consent audit failed");
    }
    let other = dir.path().join("second.vault");
    let mut init = seed.vault_init();
    init[3] = path_arg(&other);
    let out = cli(&init);
    transcript.record(&out);
    assert_refused(&out, "vault audit failed");
    assert!(!other.exists());

    assert_eq!(fs::read(&seed.vault).unwrap(), vault_bytes);
    assert_eq!(fs::read(&seed.capability).unwrap(), registry_bytes);
    assert_eq!(fs::read(&seed.audit).unwrap(), audit_bytes);
    assert_eq!(audit_row_count(&seed.audit), rows);
    transcript.assert_clean(&[SECRET, PASSPHRASE]);
}

#[test]
fn vault_commands_never_echo_a_path_containing_the_passphrase() {
    let dir = tempfile::tempdir().unwrap();
    let seed = Seed::new(dir.path());
    let hostile_dir = dir.path().join(PASSPHRASE);
    fs::create_dir(&hostile_dir).unwrap();
    let mut transcript = Transcript::default();

    // init and put refuse a vault path that contains the passphrase.
    let mut hostile = Seed::new(dir.path());
    hostile.vault = hostile_dir.join("provider.vault");
    let init = cli(&hostile.vault_init());
    transcript.record(&init);
    assert_refused(&init, "invalid vault input: metadata");
    assert!(!hostile.vault.exists());

    // list refuses a legitimately created vault later moved under such a path.
    assert!(cli(&seed.vault_init()).success());
    assert!(cli_with_stdin(&seed.vault_put(&[]), Some(SECRET.as_bytes())).success());
    fs::rename(&seed.vault, &hostile.vault).unwrap();
    let before = fs::read(&hostile.vault).unwrap();
    for out in [
        cli(&hostile.vault_list()),
        cli_with_stdin(&hostile.vault_put(&["--replace"]), Some(SECRET.as_bytes())),
    ] {
        transcript.record(&out);
        assert_refused(&out, "invalid vault input: metadata");
        assert_eq!(out.stdout, "");
    }
    assert_eq!(fs::read(&hostile.vault).unwrap(), before);

    // Successful outputs never echo the caller's path at all.
    fs::rename(&hostile.vault, &seed.vault).unwrap();
    let listed = cli(&seed.vault_list());
    transcript.record(&listed);
    assert!(listed.success());
    assert!(!listed.stdout.contains(&path_arg(dir.path())));
    transcript.assert_clean(&[PASSPHRASE, SECRET]);
}

fn write_exec(dir: &Path, name: &str, body: &str) {
    let path = dir.join(name);
    fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
}

fn documented_seed_bash_blocks() -> Vec<String> {
    let heading = "## Seed a live provider route for `run` and `serve`";
    let start = DOC.find(heading).expect("seed runbook heading");
    let rest = &DOC[start..];
    let end = rest[heading.len()..]
        .find("\n## ")
        .map(|offset| heading.len() + offset)
        .unwrap_or(rest.len());
    let section = &rest[..end];
    let mut blocks = Vec::new();
    let mut current: Option<Vec<String>> = None;
    for line in section.lines() {
        let trimmed = line.trim_start();
        if current.is_none() {
            if trimmed == "```bash" {
                current = Some(Vec::new());
            }
        } else if trimmed == "```" {
            blocks.push(current.take().expect("open block").join("\n"));
        } else {
            current
                .as_mut()
                .expect("open block")
                .push(trimmed.to_string());
        }
    }
    assert!(current.is_none(), "unterminated bash block in seed runbook");
    blocks
}

fn documented_seed_block(marker: &str) -> String {
    documented_seed_bash_blocks()
        .into_iter()
        .find(|block| block.contains(marker))
        .unwrap_or_else(|| panic!("seed runbook block containing {marker:?} missing"))
}

#[test]
fn documented_passphrase_file_creation_refuses_to_clobber() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    fs::create_dir(&home).unwrap();
    let shims = dir.path().join("shims");
    fs::create_dir(&shims).unwrap();
    write_exec(
        &shims,
        "impkeeper",
        &format!("exec '{}' \"$@\"", env!("CARGO_BIN_EXE_impkeeper")),
    );
    write_exec(
        &shims,
        "approved-secret-manager",
        "printf '%s\\n' 'documented passphrase fixture'",
    );
    let block = documented_seed_block("ln -T");
    let run = || {
        Command::new("bash")
            .arg("-c")
            .arg(&block)
            .env_clear()
            .env("PATH", format!("{}:/usr/bin:/bin", shims.display()))
            .env("HOME", &home)
            .output()
            .expect("bash")
    };
    let first = run();
    assert!(
        first.status.success(),
        "block 1 failed: {}",
        String::from_utf8_lossy(&first.stderr)
    );
    let route = home.join(".local/share/impkeeper/live-route");
    let passphrase_file = route.join("vault.passphrase");
    let vault_file = route.join("provider.vault");
    assert_eq!(
        fs::read(&passphrase_file).unwrap(),
        b"documented passphrase fixture\n"
    );
    assert_eq!(
        fs::metadata(&passphrase_file).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(
        fs::metadata(&route).unwrap().permissions().mode() & 0o777,
        0o700
    );
    let mut vault = Vault::open(&vault_file, Arc::new(SystemClock)).unwrap();
    vault.unlock(b"documented passphrase fixture").unwrap();
    let passphrase_before = fs::read(&passphrase_file).unwrap();
    let vault_before = fs::read(&vault_file).unwrap();

    let second = run();
    assert!(
        !second.status.success(),
        "block 1 must refuse to clobber the existing passphrase"
    );
    assert_eq!(fs::read(&passphrase_file).unwrap(), passphrase_before);
    assert_eq!(fs::read(&vault_file).unwrap(), vault_before);
    for entry in fs::read_dir(&route).unwrap() {
        let name = entry.unwrap().file_name();
        assert!(
            !name.to_string_lossy().starts_with(".passphrase."),
            "passphrase temp file left behind: {name:?}"
        );
    }
}

#[test]
fn documented_grant_json_is_accepted_by_broker_grant() {
    let dir = tempfile::tempdir().unwrap();
    let route = dir.path().join("live-route");
    fs::create_dir(&route).unwrap();
    fs::set_permissions(&route, fs::Permissions::from_mode(0o700)).unwrap();
    let shims = dir.path().join("shims");
    fs::create_dir(&shims).unwrap();
    write_exec(
        &shims,
        "impkeeper",
        &format!("exec '{}' \"$@\"", env!("CARGO_BIN_EXE_impkeeper")),
    );
    let audit = dir.path().join("operator-audit.sqlite");
    let grants = dir.path().join("grants.sqlite");
    let block = format!(
        "set -euo pipefail\numask 077\n{}",
        documented_seed_block("add_provider_grant")
    );
    let out = Command::new("bash")
        .arg("-c")
        .arg(&block)
        .env_clear()
        .env("PATH", format!("{}:/usr/bin:/bin", shims.display()))
        .env("ROUTE", &route)
        .env("PROJECT", PROJECT)
        .env("A", &audit)
        .env("G", &grants)
        .output()
        .expect("bash");
    assert!(
        out.status.success(),
        "block 4 failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    for (id, credential_ref, host) in [
        ("grant-deepseek", "deepseek-key", "api.deepseek.com"),
        ("grant-mistral", "mistral-key", "api.mistral.ai"),
    ] {
        let grant: Value =
            serde_json::from_slice(&fs::read(route.join(format!("{id}.json"))).unwrap())
                .expect("documented grant JSON");
        assert_eq!(grant["id"], id);
        assert_eq!(grant["credential_ref"], credential_ref);
        assert_eq!(grant["project_id"], PROJECT);
        assert_eq!(grant["agent"], "synapbench-runner");
        assert_eq!(grant["tool"], "provider");
        assert_eq!(grant["operation"], "generate");
        assert_eq!(grant["target"]["allowed_hosts"], json!([host]));
        assert_eq!(grant["target"]["allowed_ports"], json!([443]));
        assert_eq!(grant["target"]["allowed_path_prefix"], "/");
        assert_eq!(grant["target"]["allowed_resolved_ips"], json!([host]));
        assert_eq!(grant["task_id"], Value::Null);
        assert_eq!(grant["workflow"], Value::Null);
        assert_eq!(grant["expires_at"], Value::Null);
        assert_eq!(grant["one_time"], false);
        assert_eq!(grant["approval_id"], Value::Null);
        assert_eq!(grant["created_at"], 0);
        assert_eq!(grant["revoked"], false);
        assert_eq!(grant["consumed"], false);
    }
    let listed = cli(&[
        "broker-grant".to_string(),
        "--store".into(),
        path_arg(&grants),
        "--audit-db".into(),
        path_arg(&audit),
        "--list".into(),
    ]);
    assert!(listed.success(), "list failed: {}", listed.stderr);
    let listed = listed.json();
    let grants = listed["grants"].as_array().expect("grants array");
    assert_eq!(grants.len(), 2);
    let ids: Vec<&str> = grants
        .iter()
        .map(|grant| grant["id"].as_str().expect("grant id"))
        .collect();
    assert!(ids.contains(&"grant-deepseek"));
    assert!(ids.contains(&"grant-mistral"));
    let audit_log = AuditLog::open(&audit, Arc::new(SystemClock)).unwrap();
    assert!(
        audit_log
            .verify_chain()
            .unwrap()
            .iter()
            .any(|entry| entry.action == "grant_created")
    );
}

const DOC: &str = include_str!("../../../docs/runbooks/live-smoke.md");

/// Extracts the documented `stage_put` shell function verbatim.
fn documented_stage_put() -> String {
    let mut lines = Vec::new();
    let mut inside = false;
    for line in DOC.lines().map(str::trim_start) {
        if line.starts_with("stage_put() {") {
            inside = true;
        }
        if inside {
            lines.push(line);
            if line == "}" {
                break;
            }
        }
    }
    assert!(lines.last() == Some(&"}"), "documented stage_put missing");
    lines.join("\n")
}

#[test]
fn documented_staged_procedure_stores_nothing_when_the_producer_fails() {
    // Documentation shape: no producer pipes directly into `vault put`.
    let lines: Vec<&str> = DOC.lines().collect();
    for pair in lines.windows(2) {
        assert!(
            !(pair[0].trim_end().ends_with('|') && pair[1].contains("vault put")),
            "a producer must not be piped into vault put"
        );
    }
    assert!(DOC.contains("mktemp -d"));

    let dir = tempfile::tempdir().unwrap();
    let seed = Seed::new(dir.path());
    assert!(cli(&seed.vault_init()).success());
    let shims = dir.path().join("shims");
    fs::create_dir(&shims).unwrap();
    let write_shim = |name: &str, body: &str| {
        let path = shims.join(name);
        fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
    };
    write_shim(
        "impkeeper",
        &format!("exec '{}' \"$@\"", env!("CARGO_BIN_EXE_impkeeper")),
    );
    // Valid-looking prefix, then a nonzero exit; the second producer succeeds.
    write_shim(
        "approved-secret-manager",
        &format!("printf '%s' '{SECRET}'\n[ \"$2\" = failing ] && exit 3\nexit 0"),
    );
    let script = format!(
        "set -euo pipefail\nset +x\numask 077\nROUTE='{route}'\nV='{vault}'\nP='{pass}'\nA='{audit}'\nPROJECT='{PROJECT}'\n{func}\nstage_put \"$1\" \"$2\" 'Synthetic key'\n",
        route = dir.path().display(),
        vault = seed.vault.display(),
        pass = seed.passphrase.display(),
        audit = seed.audit.display(),
        func = documented_stage_put(),
    );
    let run = |name: &str, credential_ref: &str| {
        Command::new("bash")
            .args(["-c", &script, "stage", name, credential_ref])
            .env_clear()
            .env("PATH", format!("{}:/usr/bin:/bin", shims.display()))
            .env("TMPDIR", dir.path())
            .output()
            .expect("bash")
    };
    let vault_before = fs::read(&seed.vault).unwrap();
    let rows_before = audit_row_count(&seed.audit);
    let failed = run("failing", "failing-key");
    assert!(!failed.status.success(), "failing producer must fail");
    assert_eq!(fs::read(&seed.vault).unwrap(), vault_before);
    assert_eq!(audit_row_count(&seed.audit), rows_before);
    let listed = cli(&seed.vault_list());
    assert_eq!(listed.json()["credentials"], json!([]));
    let leaks = |o: &std::process::Output| {
        [&o.stdout, &o.stderr]
            .iter()
            .any(|s| String::from_utf8_lossy(s).contains(SECRET))
    };
    assert!(!leaks(&failed));
    let stages = |dir: &Path| {
        fs::read_dir(dir)
            .unwrap()
            .filter(|e| {
                let name = e.as_ref().unwrap().file_name();
                name.to_string_lossy().starts_with("tmp.")
                    || name.to_string_lossy().starts_with(".stage")
            })
            .count()
    };
    assert_eq!(stages(dir.path()), 0, "staging directory must be removed");

    let ok = run("working", "working-key");
    assert!(
        ok.status.success(),
        "{}",
        String::from_utf8_lossy(&ok.stderr)
    );
    let listed = cli(&seed.vault_list());
    assert_eq!(listed.json()["credentials"].as_array().unwrap().len(), 1);
    assert_eq!(
        listed.json()["credentials"][0]["credential_ref"],
        "working-key"
    );
    assert_eq!(stages(dir.path()), 0, "staging directory must be removed");
    let out_text = format!(
        "{}{}",
        String::from_utf8_lossy(&ok.stdout),
        String::from_utf8_lossy(&ok.stderr)
    );
    assert!(!out_text.contains(SECRET));

    // A failing put (existing ref without --replace) under `set -euo pipefail`
    // must still remove the staged plaintext key and leave the vault untouched.
    let vault_stored = fs::read(&seed.vault).unwrap();
    let again = run("working", "working-key");
    assert!(
        !again.status.success(),
        "duplicate ref without --replace must fail"
    );
    assert_eq!(
        stages(dir.path()),
        0,
        "staging directory must be removed after a failing put"
    );
    assert_eq!(fs::read(&seed.vault).unwrap(), vault_stored);
    assert!(!leaks(&again));
}
