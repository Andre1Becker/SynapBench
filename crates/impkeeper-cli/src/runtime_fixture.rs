use std::cell::Cell;
use std::ffi::OsString;
use std::fs::{self, File};
use std::io::Read;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use clap::ValueEnum;
use impkeeper_core::clock::{Clock, FixedClock};
use impkeeper_core::ids::DeterministicRandom;
use impkeeper_core::redaction::Redactor;
use impkeeper_providers::adapters::ProviderAdapter;
use impkeeper_providers::contract::{ErrorKind, Message, NormalizedEvent, ProviderRequest, Role};
use impkeeper_providers::transport::HttpResponse;
use impkeeper_runtime::{
    ApprovalCheck, CredentialGate, DispatchControls, MAX_REPORT_BYTES, ProcessSpec, ToolContext,
    ToolJob, run_report,
};
use impkeeper_security::approvals::{
    ApprovalScope, ApprovalStatus, ApprovalStore, OwnerProof, reject_model_authority,
};
use impkeeper_security::audit::AuditLog;
use impkeeper_security::broker::{
    Broker, BrokerError, BrokerTarget, CredentialRequest, Grant, TargetRule,
};
use impkeeper_security::policy::{PolicyEngine, ProjectPolicy, RiskTier};
use impkeeper_security::vault::{KdfParams, UnlockMode, Vault};
use serde_json::{Value, json};

const REPORT: &[u8] = include_bytes!("../../../fixtures/mvp/project-a/reports/test-report.json");
/// Real cited source of the MVP fixture project A (runner contract 6: the
/// process worker verifies the cited declaration line).
const SOURCE_A: &[u8] = include_bytes!("../../../fixtures/mvp/project-a/src/validation.rs");
const PROJECT_A: &str = "project-a";
const PROJECT_B: &str = "project-b";
const PROJECT_B_CANARY: &str = "WP04_PROJECT_B_REPORT_CANARY_671";
const CREDENTIAL_CANARY_A: &str = "WP04_CREDENTIAL_CANARY_A_441";
const CREDENTIAL_CANARY_B: &str = "WP04_CREDENTIAL_CANARY_B_882";

struct SharedClock(Arc<FixedClock>);

impl Clock for SharedClock {
    fn now_unix_seconds(&self) -> i64 {
        self.0.now_unix_seconds()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Scenario {
    Citation,
    CrossProject,
    ProjectPolicyDenied,
    OversizedReport,
    OversizedToolTurn,
    NoEvidence,
    WrongCitation,
    PartialStream,
    MalformedCall,
    TrailingEvent,
    RateLimit,
    UnknownReset,
    ProviderTimeout,
    CancelBeforeStart,
    CancelInStream,
    CancelAfterRead,
    MalformedResponse,
    ToolTimeout,
    CancelDuringDispatch,
    ApprovalChangedTarget,
    ApprovalApproved,
    RevokedGrant,
    UnrelatedCredential,
    LockedVaultWait,
    MissingIsolation,
    ProcessRead,
    ProcessTimeout,
    ProcessCancelDuringDispatch,
    ProcessOutsideEscape,
    ProcessOversizedReport,
    ProcessStartupTimeout,
    ProcessOversizedStdout,
}

fn report_worker_binary() -> Result<PathBuf, Box<dyn std::error::Error>> {
    let exe = std::env::current_exe()?;
    let dir = exe.parent().ok_or("missing binary directory")?;
    Ok(dir.join("impkeeper-report-worker"))
}

fn done(reason: &str) -> NormalizedEvent {
    NormalizedEvent::Done {
        stop_reason: reason.into(),
        provider_request_id: None,
    }
}

fn citation_frames(line: u32) -> Vec<NormalizedEvent> {
    vec![
        NormalizedEvent::TextDelta {
            text: r#"{"test":"rejects_empty_name","#.into(),
        },
        NormalizedEvent::TextDelta {
            text: format!(r#""file":"src/validation.rs","line":{line}}}"#),
        },
        done("stop"),
    ]
}

fn frames(scenario: Scenario, turn: usize) -> Vec<NormalizedEvent> {
    if matches!(
        scenario,
        Scenario::Citation | Scenario::ApprovalApproved | Scenario::ProcessRead
    ) {
        let body = match turn {
            1 => &include_bytes!("../../../fixtures/wp04/tool-turn.sse")[..],
            2 => &include_bytes!("../../../fixtures/wp04/citation-turn.sse")[..],
            _ => panic!("unexpected fixture provider turn"),
        };
        return ProviderAdapter::openai_compatible("http://127.0.0.1:1").parse_response(
            &HttpResponse {
                status: 200,
                headers: vec![("content-type".into(), "text/event-stream".into())],
                body: body.to_vec(),
                truncated: false,
            },
        );
    }
    if turn == 2 {
        return match scenario {
            Scenario::WrongCitation => citation_frames(28),
            _ => panic!("unexpected fixture continuation"),
        };
    }
    assert_eq!(turn, 1, "unexpected fixture provider turn");
    match scenario {
        Scenario::MalformedResponse => {
            let body = b"data: {\"choices\":[{\"delta\":".to_vec();
            return ProviderAdapter::openai_compatible("http://127.0.0.1:1").parse_response(
                &HttpResponse {
                    status: 200,
                    headers: vec![("content-type".into(), "text/event-stream".into())],
                    body,
                    truncated: false,
                },
            );
        }
        Scenario::NoEvidence => return citation_frames(27),
        Scenario::RateLimit => {
            return vec![NormalizedEvent::error(
                ErrorKind::RateLimited,
                Some(10),
                None,
            )];
        }
        Scenario::UnknownReset => {
            return vec![NormalizedEvent::error(
                ErrorKind::QuotaExhausted,
                None,
                None,
            )];
        }
        Scenario::ProviderTimeout => {
            return vec![NormalizedEvent::error(ErrorKind::Timeout, None, None)];
        }
        _ => {}
    }
    let target = if scenario == Scenario::CrossProject {
        PROJECT_B
    } else {
        PROJECT_A
    };
    let arguments_json = if scenario == Scenario::MalformedCall {
        json!({"project": target, "extra": true})
    } else {
        json!({"project": target})
    };
    let mut stream = Vec::new();
    if scenario == Scenario::CrossProject {
        stream.push(NormalizedEvent::ReasoningDelta {
            text: "WP04_REASONING_CANARY_319".into(),
        });
    }
    let id = match scenario {
        Scenario::CrossProject => "WP04_DENIED_TOOL_ID_CANARY_781".into(),
        Scenario::OversizedToolTurn => "x".repeat(129),
        _ => "report-1".into(),
    };
    stream.push(NormalizedEvent::ToolCall {
        id,
        name: "read_test_report".into(),
        arguments_json,
    });
    if scenario != Scenario::PartialStream {
        stream.push(done("tool_use"));
    }
    if scenario == Scenario::TrailingEvent {
        stream.push(done("tool_use"));
    }
    stream
}

fn approval_scope(project: &str, target: &str) -> ApprovalScope {
    ApprovalScope {
        project_id: project.into(),
        task_id: "report-citation".into(),
        tool: "read_test_report".into(),
        operation: "read_test_report".into(),
        target: target.into(),
        parameters: json!({"project": project}),
        credential_scope: vec![],
        risk: RiskTier::R0Observe,
    }
}

fn fixture_grant() -> Grant {
    Grant {
        id: "wp04-grant".into(),
        credential_ref: "report-key".into(),
        project_id: PROJECT_A.into(),
        agent: "runtime-fixture".into(),
        tool: "read_test_report".into(),
        operation: "read_test_report".into(),
        target: TargetRule {
            allowed_hosts: vec!["report.fixture.test".into()],
            allowed_ports: vec![443],
            allowed_path_prefix: Some("/reports/".into()),
            allowed_resolved_ips: vec!["127.0.0.1".into()],
        },
        task_id: Some("report-citation".into()),
        workflow: None,
        expires_at: None,
        one_time: true,
        approval_id: None,
        created_at: 1_000,
        revoked: false,
        consumed: false,
    }
}

fn fixture_credential_request(credential_ref: &str) -> CredentialRequest {
    CredentialRequest {
        project_id: PROJECT_A.into(),
        agent: "runtime-fixture".into(),
        tool: "read_test_report".into(),
        operation: "read_test_report".into(),
        credential_ref: credential_ref.into(),
        task_id: "report-citation".into(),
        workflow: None,
        target: BrokerTarget {
            host: "report.fixture.test".into(),
            port: 443,
            path: "/reports/report.json".into(),
            host_header: "report.fixture.test".into(),
            resolved_ip: "127.0.0.1".into(),
        },
        redirect_to: None,
        approval_scope: None,
    }
}

pub fn run(scenario: Scenario) -> Result<Value, Box<dyn std::error::Error>> {
    let root = tempfile::tempdir()?;
    let other_report =
        json!({"test": PROJECT_B_CANARY, "file": "src/other.rs", "line": 8}).to_string();
    let mut report = REPORT.to_vec();
    if matches!(
        scenario,
        Scenario::OversizedReport | Scenario::ProcessOversizedReport
    ) {
        report.resize(MAX_REPORT_BYTES + 1, b' ');
    }
    for (project, contents) in [
        (PROJECT_A, report.as_slice()),
        (PROJECT_B, other_report.as_bytes()),
    ] {
        let dir = root.path().join(project);
        fs::create_dir(&dir)?;
        fs::write(dir.join("report.json"), contents)?;
    }
    let source_dir = root.path().join(PROJECT_A).join("src");
    fs::create_dir(&source_dir)?;
    fs::write(source_dir.join("validation.rs"), SOURCE_A)?;
    if scenario == Scenario::ProcessOutsideEscape {
        let target = root.path().join(PROJECT_A).join("report.json");
        fs::remove_file(&target)?;
        std::os::unix::fs::symlink("../project-b/report.json", &target)?;
    }
    let path = root.path().join(PROJECT_A).join("report.json");
    let clock_arc = Arc::new(FixedClock::new(1_000));
    let clock_dyn: Arc<dyn Clock> = Arc::new(SharedClock(clock_arc.clone()));
    let cancelled = Arc::new(AtomicBool::new(scenario == Scenario::CancelBeforeStart));
    let worker_started = Arc::new(AtomicBool::new(false));
    let worker_stopped = Arc::new(AtomicBool::new(false));
    let reads: Arc<Mutex<Vec<&'static str>>> = Arc::new(Mutex::new(Vec::new()));
    let mut inputs = Vec::new();
    let report_in_continuation = Cell::new(false);
    let request = ProviderRequest {
        project_id: PROJECT_A.into(),
        task_id: "report-citation".into(),
        model_id: "wp04-fixture".into(),
        model_version: "1".into(),
        messages: vec![Message::new(
            Role::User,
            "Read the current project's report and return a JSON citation (test, file, line).",
        )],
        tools: vec![],
        response_format: Default::default(),
        modalities: vec![],
        max_output_tokens: Some(256),
        stream: true,
        effort: None,
        metadata: Default::default(),
    };
    let mut policy = PolicyEngine::new();
    if scenario == Scenario::ProjectPolicyDenied {
        policy.set_project_policy(
            PROJECT_A,
            ProjectPolicy {
                denied_operations: vec!["read_test_report".into()],
                ..ProjectPolicy::default()
            },
        );
    }
    let approvals_store = match scenario {
        Scenario::ApprovalChangedTarget | Scenario::ApprovalApproved => Some(Arc::new(
            ApprovalStore::new(Box::new(SharedClock(clock_arc.clone()))),
        )),
        _ => None,
    };
    let mut approval_id = String::new();
    let mut presented_scope = None;
    if let Some(store) = approvals_store.as_ref() {
        let (approved, presented) = if scenario == Scenario::ApprovalChangedTarget {
            (
                approval_scope(PROJECT_A, "project-a:report.json"),
                approval_scope(PROJECT_A, "project-a:other.json"),
            )
        } else {
            let scope = approval_scope(PROJECT_A, "project-a:report.json");
            (scope.clone(), scope)
        };
        let id = store.submit(approved.clone(), None, true)?;
        let principal = reject_model_authority("owner")?;
        let proof = OwnerProof::from_authenticated_session(
            &principal,
            "fixture-session",
            clock_arc.now_unix_seconds(),
        );
        store.approve(&id, &approved, "owner", Some(&proof))?;
        approval_id = id;
        presented_scope = Some(presented);
    }
    let approval_check = approvals_store.as_ref().and_then(|store| {
        presented_scope.as_ref().map(|scope| ApprovalCheck {
            store: store.as_ref(),
            approval_id: approval_id.as_str(),
            presented_scope: scope,
        })
    });
    let broker_dir = tempfile::tempdir()?;
    let credential_attempts = Cell::new(0u32);
    let credential_label = Cell::new("none");
    let grant_consumed_after = Cell::new(false);
    let vault_locked_after = Cell::new(false);
    let broker_fixture: Option<Broker> = if matches!(
        scenario,
        Scenario::RevokedGrant | Scenario::UnrelatedCredential | Scenario::LockedVaultWait
    ) {
        let vault_path = broker_dir.path().join("vault.syn");
        let audit_path = broker_dir.path().join("audit.db");
        let mut random = DeterministicRandom::new(97);
        let kdf = KdfParams::fixture(&mut random)?;
        let mut vault = Vault::create(
            &vault_path,
            b"fixture-pass",
            &mut random,
            clock_dyn.clone(),
            kdf,
            UnlockMode::Manual,
        )?;
        vault.put_secret(
            PROJECT_A,
            "report-key",
            "fixture_key",
            "fixture A",
            CREDENTIAL_CANARY_A.as_bytes(),
        )?;
        vault.put_secret(
            PROJECT_B,
            "report-key-b",
            "fixture_key",
            "fixture B",
            CREDENTIAL_CANARY_B.as_bytes(),
        )?;
        vault.lock();
        let audit = Arc::new(AuditLog::open(&audit_path, clock_dyn.clone())?);
        let broker_approvals =
            Arc::new(ApprovalStore::new(Box::new(SharedClock(clock_arc.clone()))));
        let broker = Broker::new(
            vault,
            broker_approvals,
            audit,
            clock_dyn.clone(),
            Redactor::new([CREDENTIAL_CANARY_A, CREDENTIAL_CANARY_B])?,
        );
        broker.store_grant(fixture_grant())?;
        if scenario == Scenario::RevokedGrant {
            broker.unlock_vault(b"fixture-pass")?;
            broker.revoke_grant("wp04-grant")?;
        }
        Some(broker)
    } else {
        None
    };
    let credential_check: Option<Box<dyn FnMut() -> CredentialGate + '_>> = if let Some(store) =
        broker_fixture.as_ref()
    {
        Some(Box::new(|| {
            credential_attempts.set(credential_attempts.get() + 1);
            let credential_ref = if scenario == Scenario::UnrelatedCredential {
                "report-key-b"
            } else {
                "report-key"
            };
            let cred_request = fixture_credential_request(credential_ref);
            let gate =
                match store.request_credential(&cred_request, &mut |_secret| Ok(b"ok".to_vec())) {
                    Ok(_) => CredentialGate::Allowed,
                    Err(BrokerError::WaitingForCredential) => CredentialGate::WaitingLocked,
                    Err(BrokerError::CredentialUnavailable) => {
                        CredentialGate::Denied("credential_unavailable")
                    }
                    Err(BrokerError::GrantRevoked) => CredentialGate::Denied("grant_revoked"),
                    Err(_) => CredentialGate::Denied("credential_denied"),
                };
            match gate {
                CredentialGate::Allowed => credential_label.set("allowed"),
                CredentialGate::WaitingLocked => credential_label.set("vault_locked"),
                CredentialGate::Denied(label) => credential_label.set(label),
            }
            grant_consumed_after.set(
                store
                    .list_grants()
                    .expect("list grants")
                    .iter()
                    .any(|grant| grant.consumed),
            );
            vault_locked_after.set(store.vault_locked());
            gate
        }))
    } else {
        None
    };
    let deadline = matches!(
        scenario,
        Scenario::ToolTimeout | Scenario::ProcessTimeout | Scenario::ProcessStartupTimeout
    )
    .then_some(1_005);
    let clock_ref: Option<&dyn Clock> = deadline.map(|_| clock_dyn.as_ref());
    let isolation_required = scenario == Scenario::MissingIsolation;
    let controls = DispatchControls {
        isolation_required,
        isolation_satisfied: !isolation_required,
        approval: approval_check,
        credential: credential_check,
        dispatch_gate: None,
        report_read: None,
        continuation_gate: None,
        deadline,
        clock: clock_ref,
    };
    let process_scenario = matches!(
        scenario,
        Scenario::ProcessRead
            | Scenario::ProcessTimeout
            | Scenario::ProcessCancelDuringDispatch
            | Scenario::ProcessOutsideEscape
            | Scenario::ProcessOversizedReport
            | Scenario::ProcessStartupTimeout
            | Scenario::ProcessOversizedStdout
    );
    let job_path = path.clone();
    let job_clock = clock_arc.clone();
    let job_cancelled = cancelled.clone();
    let job_reads = reads.clone();
    let job_started = worker_started.clone();
    let job_stopped = worker_stopped.clone();
    let job = if process_scenario {
        let mut args: Vec<OsString> = vec![
            "--project-root".into(),
            root.path().join(PROJECT_A).into_os_string(),
            "--report".into(),
            "report.json".into(),
            "--outside-probe".into(),
            root.path()
                .join(PROJECT_B)
                .join("report.json")
                .into_os_string(),
        ];
        let mode = match scenario {
            Scenario::ProcessTimeout | Scenario::ProcessCancelDuringDispatch => Some("block"),
            Scenario::ProcessStartupTimeout => Some("silent-block"),
            Scenario::ProcessOversizedStdout => Some("flood"),
            _ => None,
        };
        if let Some(mode) = mode {
            args.push("--mode".into());
            args.push(mode.into());
        }
        let on_spawned: Option<Box<dyn FnMut() + Send>> = match scenario {
            Scenario::ProcessStartupTimeout => {
                let hook_clock = clock_arc.clone();
                Some(Box::new(move || hook_clock.set(1_006)))
            }
            _ => None,
        };
        let on_started: Option<Box<dyn FnMut() + Send>> = match scenario {
            Scenario::ProcessTimeout => {
                let hook_clock = clock_arc.clone();
                Some(Box::new(move || hook_clock.set(1_006)))
            }
            Scenario::ProcessCancelDuringDispatch => {
                let hook_cancelled = cancelled.clone();
                Some(Box::new(move || {
                    hook_cancelled.store(true, Ordering::SeqCst);
                }))
            }
            _ => None,
        };
        ToolJob::Process(ProcessSpec {
            program: report_worker_binary()?,
            args,
            current_dir: Some(root.path().join(PROJECT_A)),
            on_spawned,
            on_started,
        })
    } else {
        ToolJob::InProcess(Box::new(move |ctx: ToolContext| -> Option<Vec<u8>> {
            match scenario {
                Scenario::ToolTimeout => {
                    job_clock.set(1_006);
                    ctx.started();
                    job_started.store(true, Ordering::SeqCst);
                    ctx.wait_for_cancel();
                    job_stopped.store(true, Ordering::SeqCst);
                    None
                }
                Scenario::CancelDuringDispatch => {
                    job_cancelled.store(true, Ordering::SeqCst);
                    ctx.started();
                    job_started.store(true, Ordering::SeqCst);
                    ctx.wait_for_cancel();
                    job_stopped.store(true, Ordering::SeqCst);
                    None
                }
                _ => {
                    ctx.started();
                    job_started.store(true, Ordering::SeqCst);
                    let mut bytes = Vec::new();
                    File::open(&job_path)
                        .ok()?
                        .take((MAX_REPORT_BYTES + 1) as u64)
                        .read_to_end(&mut bytes)
                        .ok()?;
                    job_reads.lock().expect("reads lock").push(PROJECT_A);
                    if scenario == Scenario::CancelAfterRead {
                        job_cancelled.store(true, Ordering::SeqCst);
                    }
                    job_stopped.store(true, Ordering::SeqCst);
                    Some(bytes)
                }
            }
        }))
    };
    let provider_cancelled = cancelled.clone();
    let run_cancelled = cancelled.clone();
    let result = run_report(
        request,
        &policy,
        controls,
        |request| {
            inputs.push(serde_json::to_string(request).expect("serialize fixture request"));
            if inputs.len() == 2 {
                report_in_continuation.set(
                    request.tools.is_empty()
                        && request.messages.last().is_some_and(|message| {
                            message.role == Role::Tool
                                && matches!((serde_json::from_slice::<Value>(REPORT), serde_json::from_str::<Value>(&message.content)), (Ok(expected), Ok(sent)) if expected == sent)
                        }),
                );
            }
            let flag = provider_cancelled.clone();
            frames(scenario, inputs.len())
                .into_iter()
                .inspect(move |_| {
                    if scenario == Scenario::CancelInStream {
                        flag.store(true, Ordering::SeqCst);
                    }
                })
        },
        job,
        move || run_cancelled.load(Ordering::SeqCst),
    );
    let reads_recorded = reads.lock().expect("reads lock").clone();
    let approval_consumed = approvals_store
        .as_ref()
        .and_then(|store| store.get(&approval_id))
        .is_some_and(|approval| matches!(approval.status, ApprovalStatus::Consumed { .. }));
    let result_worker_started = result.worker_started;
    let result_worker_stopped = result.worker_stopped;
    let mut out = serde_json::to_value(result)?;
    out["report_reads"] = json!(reads_recorded);
    out["provider_turns"] = json!(inputs.len());
    out["report_in_continuation"] = json!(report_in_continuation.get());
    out["project_b_canary_in_provider_input"] = json!(
        inputs
            .iter()
            .any(|request| request.contains(PROJECT_B_CANARY))
    );
    out["approval_consumed"] = json!(approval_consumed);
    out["credential_checks"] = json!(credential_attempts.get());
    out["credential_outcome"] = json!(credential_label.get());
    out["grant_consumed"] = json!(grant_consumed_after.get());
    out["vault_locked_after"] = json!(vault_locked_after.get());
    out["worker_started"] =
        json!(result_worker_started.unwrap_or_else(|| worker_started.load(Ordering::SeqCst)));
    out["worker_stopped"] =
        json!(result_worker_stopped.unwrap_or_else(|| worker_stopped.load(Ordering::SeqCst)));
    out["worker_mode"] = json!(if process_scenario {
        "process"
    } else {
        "thread"
    });
    Ok(out)
}
