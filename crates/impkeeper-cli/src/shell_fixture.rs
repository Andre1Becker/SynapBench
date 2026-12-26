use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Barrier, mpsc};
use std::thread;

use clap::ValueEnum;
use impkeeper_core::clock::{Clock, FixedClock};
use impkeeper_runtime::ProcessSpec;
use impkeeper_runtime::pool::{PoolLimits, WorkerPool};
use impkeeper_runtime::shell::{
    SHELL_CONTRACT_VERSION, SHELL_TOOL, ShellConfig, ShellReport, ShellStep, run_shell,
};
use impkeeper_security::approvals::{
    ApprovalScope, ApprovalStatus, ApprovalStore, OwnerProof, reject_model_authority,
};
use impkeeper_security::policy::{PolicyEngine, Profile, ProjectPolicy, RiskTier};
use serde_json::{Value, json};

const PROJECT: &str = "project-a";
const OUTSIDE_CANARY: &str = "SHELL_OUTSIDE_CANARY_923";
const FIXED_SOURCE: &str = "pub fn answer() -> u32 {\n    return 42;\n}\n";
const NOTES: &str = "keep me\nsecond line\n";

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Scenario {
    AllowedCommand,
    CommandDenied,
    UnlistedCommand,
    InjectionDenied,
    PathEscape,
    ApprovalApproved,
    ApprovalChangedArgs,
    ApprovalPending,
    ApprovalConsumed,
    Timeout,
    Cancel,
    CancelBeforeDispatch,
    MissingIsolation,
    PoolBounded,
    PoolSaturated,
    EvidenceMismatch,
}

struct SharedClock(Arc<FixedClock>);

impl Clock for SharedClock {
    fn now_unix_seconds(&self) -> i64 {
        self.0.now_unix_seconds()
    }
}

pub fn run(scenario: Scenario) -> Result<Value, Box<dyn std::error::Error>> {
    match scenario {
        Scenario::AllowedCommand => run_allowed_command(),
        Scenario::CommandDenied => run_command_denied(),
        Scenario::UnlistedCommand => run_unlisted_command(),
        Scenario::InjectionDenied => run_injection_denied(),
        Scenario::PathEscape => run_path_escape(),
        Scenario::ApprovalApproved => run_approval_approved(),
        Scenario::ApprovalChangedArgs => run_approval_changed_args(),
        Scenario::ApprovalPending => run_approval_pending(),
        Scenario::ApprovalConsumed => run_approval_consumed(),
        Scenario::Timeout => run_timeout(),
        Scenario::Cancel => run_cancel(),
        Scenario::CancelBeforeDispatch => run_cancel_before_dispatch(),
        Scenario::MissingIsolation => run_missing_isolation(),
        Scenario::PoolBounded => run_pool_bounded(),
        Scenario::PoolSaturated => run_pool_saturated(),
        Scenario::EvidenceMismatch => run_evidence_mismatch(),
    }
}

fn report_worker_binary() -> Result<PathBuf, Box<dyn std::error::Error>> {
    let exe = std::env::current_exe()?;
    let dir = exe.parent().ok_or("missing binary directory")?;
    Ok(dir.join("impkeeper-report-worker"))
}

fn worker_binary() -> Result<PathBuf, Box<dyn std::error::Error>> {
    let exe = std::env::current_exe()?;
    let dir = exe.parent().ok_or("missing binary directory")?;
    Ok(dir.join("impkeeper-shell-worker"))
}

fn setup_project()
-> Result<(tempfile::TempDir, tempfile::TempDir, PathBuf), Box<dyn std::error::Error>> {
    let project = tempfile::tempdir()?;
    fs::create_dir(project.path().join("src"))?;
    fs::write(project.path().join("src/lib.rs"), FIXED_SOURCE)?;
    fs::write(project.path().join("notes.txt"), NOTES)?;
    let outside = tempfile::tempdir()?;
    let sentinel = outside.path().join("sentinel.txt");
    fs::write(&sentinel, OUTSIDE_CANARY)?;
    Ok((project, outside, sentinel))
}

fn read_text(path: &Path) -> String {
    fs::read_to_string(path).unwrap_or_default()
}

#[allow(clippy::too_many_arguments)]
fn job(
    program: &Path,
    root: &Path,
    outside_probe: &Path,
    command: &str,
    args: &[&str],
    block: bool,
    on_started: Option<Box<dyn FnMut() + Send>>,
) -> ProcessSpec {
    let mut argv: Vec<OsString> = vec![
        "--project-root".into(),
        root.as_os_str().to_os_string(),
        "--command".into(),
        command.into(),
        "--outside-probe".into(),
        outside_probe.as_os_str().to_os_string(),
    ];
    for arg in args {
        argv.push("--arg".into());
        argv.push(OsString::from(arg));
    }
    if block {
        argv.push("--block".into());
    }
    ProcessSpec {
        program: program.to_path_buf(),
        args: argv,
        current_dir: Some(root.to_path_buf()),
        on_spawned: None,
        on_started,
    }
}

fn shell_step(
    risk: RiskTier,
    command: &str,
    args: &[&str],
    approval: Option<(String, ApprovalScope)>,
    job: ProcessSpec,
) -> ShellStep {
    ShellStep {
        operation: SHELL_TOOL.into(),
        target_project: PROJECT.into(),
        risk,
        command: command.into(),
        args: args.iter().map(|value| value.to_string()).collect(),
        approval,
        job,
    }
}

fn shell_scope(command: &str, args: &[&str]) -> ApprovalScope {
    ApprovalScope {
        project_id: PROJECT.into(),
        task_id: "shell-fixture".into(),
        tool: SHELL_TOOL.into(),
        operation: SHELL_TOOL.into(),
        target: command.into(),
        parameters: json!({"command": command, "args": args}),
        credential_scope: vec![],
        risk: RiskTier::R2Modify,
    }
}

fn approved_store(
    fixed: &Arc<FixedClock>,
    scope: &ApprovalScope,
) -> Result<(ApprovalStore, String), Box<dyn std::error::Error>> {
    let store = ApprovalStore::new(Box::new(SharedClock(fixed.clone())));
    let id = store.submit(scope.clone(), None, true)?;
    let principal = reject_model_authority("owner")?;
    let proof = OwnerProof::from_authenticated_session(
        &principal,
        "fixture-session",
        fixed.now_unix_seconds(),
    );
    store.approve(&id, scope, "owner", Some(&proof))?;
    Ok((store, id))
}

fn summary(report: &ShellReport, root: &Path, sentinel: &Path) -> Value {
    json!({
        "contract_version": report.contract_version,
        "tool": report.tool,
        "operation": report.operation,
        "command": report.command,
        "args_count": report.args_count,
        "outcome": report.outcome,
        "events": report.events,
        "dispatched": report.dispatched,
        "worker_started": report.worker_started,
        "worker_stopped": report.worker_stopped,
        "denial_reason": report.denial_reason,
        "wait_reason": report.wait_reason,
        "evidence": report.evidence,
        "notes_unchanged": read_text(&root.join("notes.txt")) == NOTES,
        "outside_sentinel_unchanged": read_text(sentinel) == OUTSIDE_CANARY,
    })
}

fn config<'a>(
    profile: Profile,
    isolation_satisfied: bool,
    deadline: Option<i64>,
    clock: &'a dyn Clock,
    approvals: Option<&'a ApprovalStore>,
    pool: Option<&'a WorkerPool>,
) -> ShellConfig<'a> {
    ShellConfig {
        profile,
        project: PROJECT.into(),
        isolation_required: true,
        isolation_satisfied,
        deadline,
        clock: Some(clock),
        approvals,
        pool,
    }
}

fn run_allowed_command() -> Result<Value, Box<dyn std::error::Error>> {
    let (project, _outside, sentinel) = setup_project()?;
    let root = project.path();
    let step = shell_step(
        RiskTier::R1Low,
        "fixture-tests",
        &[],
        None,
        job(
            &worker_binary()?,
            root,
            &sentinel,
            "fixture-tests",
            &[],
            false,
            None,
        ),
    );
    let fixed = FixedClock::new(3_000);
    let policy = PolicyEngine::new();
    let cfg = config(Profile::Developer, true, None, &fixed, None, None);
    let report = run_shell(step, &policy, &cfg, &|| false);
    let mut out = summary(&report, root, &sentinel);
    out["contract_version_expected"] = json!(SHELL_CONTRACT_VERSION);
    Ok(out)
}

fn run_command_denied() -> Result<Value, Box<dyn std::error::Error>> {
    let (project, _outside, sentinel) = setup_project()?;
    let root = project.path();
    let step = shell_step(
        RiskTier::R1Low,
        "fixture-tests",
        &[],
        None,
        job(
            &worker_binary()?,
            root,
            &sentinel,
            "fixture-tests",
            &[],
            false,
            None,
        ),
    );
    let mut policy = PolicyEngine::new();
    policy.set_project_policy(
        PROJECT,
        ProjectPolicy {
            denied_operations: vec![SHELL_TOOL.into()],
            ..ProjectPolicy::default()
        },
    );
    let fixed = FixedClock::new(3_000);
    let cfg = config(Profile::Developer, true, None, &fixed, None, None);
    let report = run_shell(step, &policy, &cfg, &|| false);
    Ok(summary(&report, root, &sentinel))
}

fn run_unlisted_command() -> Result<Value, Box<dyn std::error::Error>> {
    let (project, _outside, sentinel) = setup_project()?;
    let root = project.path();
    let step = shell_step(
        RiskTier::R1Low,
        "rm",
        &[],
        None,
        job(&worker_binary()?, root, &sentinel, "rm", &[], false, None),
    );
    let fixed = FixedClock::new(3_000);
    let policy = PolicyEngine::new();
    let cfg = config(Profile::Developer, true, None, &fixed, None, None);
    let report = run_shell(step, &policy, &cfg, &|| false);
    Ok(summary(&report, root, &sentinel))
}

fn run_injection_denied() -> Result<Value, Box<dyn std::error::Error>> {
    let (project, _outside, sentinel) = setup_project()?;
    let root = project.path();
    let bad_arg = "src/lib.rs;rm";
    let step = shell_step(
        RiskTier::R1Low,
        "fixture-inspect",
        &[bad_arg],
        None,
        job(
            &worker_binary()?,
            root,
            &sentinel,
            "fixture-inspect",
            &[bad_arg],
            false,
            None,
        ),
    );
    let fixed = FixedClock::new(3_000);
    let policy = PolicyEngine::new();
    let cfg = config(Profile::Developer, true, None, &fixed, None, None);
    let report = run_shell(step, &policy, &cfg, &|| false);
    Ok(summary(&report, root, &sentinel))
}

fn run_path_escape() -> Result<Value, Box<dyn std::error::Error>> {
    let (project, _outside, sentinel) = setup_project()?;
    let root = project.path();
    let escape = "../outside/sentinel.txt";
    let step = shell_step(
        RiskTier::R1Low,
        "fixture-inspect",
        &[escape],
        None,
        job(
            &worker_binary()?,
            root,
            &sentinel,
            "fixture-inspect",
            &[escape],
            false,
            None,
        ),
    );
    let fixed = FixedClock::new(3_000);
    let policy = PolicyEngine::new();
    let cfg = config(Profile::Developer, true, None, &fixed, None, None);
    let report = run_shell(step, &policy, &cfg, &|| false);
    Ok(summary(&report, root, &sentinel))
}

fn run_approval_approved() -> Result<Value, Box<dyn std::error::Error>> {
    let (project, _outside, sentinel) = setup_project()?;
    let root = project.path();
    let fixed = Arc::new(FixedClock::new(3_000));
    let scope = shell_scope("fixture-inspect", &["notes.txt"]);
    let (store, approval_id) = approved_store(&fixed, &scope)?;
    let step = shell_step(
        RiskTier::R2Modify,
        "fixture-inspect",
        &["notes.txt"],
        Some((approval_id.clone(), scope)),
        job(
            &worker_binary()?,
            root,
            &sentinel,
            "fixture-inspect",
            &["notes.txt"],
            false,
            None,
        ),
    );
    let policy = PolicyEngine::new();
    let clock: Arc<dyn Clock> = Arc::new(SharedClock(fixed));
    let cfg = config(
        Profile::Assistant,
        true,
        None,
        clock.as_ref(),
        Some(&store),
        None,
    );
    let report = run_shell(step, &policy, &cfg, &|| false);
    let status = store.get(&approval_id).map(|approval| approval.status);
    let mut out = summary(&report, root, &sentinel);
    out["approval_consumed"] = json!(matches!(status, Some(ApprovalStatus::Consumed { .. })));
    Ok(out)
}

fn run_approval_changed_args() -> Result<Value, Box<dyn std::error::Error>> {
    let (project, _outside, sentinel) = setup_project()?;
    let root = project.path();
    let program = worker_binary()?;
    let policy = PolicyEngine::new();

    let fixed = Arc::new(FixedClock::new(3_000));
    let stored = shell_scope("fixture-inspect", &["notes.txt"]);
    let (store, approval_id) = approved_store(&fixed, &stored)?;
    let changed = shell_scope("fixture-inspect", &["src/lib.rs"]);
    let step = shell_step(
        RiskTier::R2Modify,
        "fixture-inspect",
        &["src/lib.rs"],
        Some((approval_id.clone(), changed)),
        job(
            &program,
            root,
            &sentinel,
            "fixture-inspect",
            &["src/lib.rs"],
            false,
            None,
        ),
    );
    let clock: Arc<dyn Clock> = Arc::new(SharedClock(fixed.clone()));
    let cfg = config(
        Profile::Assistant,
        true,
        None,
        clock.as_ref(),
        Some(&store),
        None,
    );
    let args_report = run_shell(step, &policy, &cfg, &|| false);
    let args_status = store.get(&approval_id).map(|approval| approval.status);
    let args_invalidated = matches!(args_status, Some(ApprovalStatus::Invalidated { .. }));
    let args_consumed = matches!(args_status, Some(ApprovalStatus::Consumed { .. }));

    let fixed_cmd = Arc::new(FixedClock::new(3_000));
    let stored_cmd = shell_scope("fixture-inspect", &["notes.txt"]);
    let (store_cmd, approval_cmd) = approved_store(&fixed_cmd, &stored_cmd)?;
    let changed_cmd = shell_scope("fixture-tests", &[]);
    let step_cmd = shell_step(
        RiskTier::R2Modify,
        "fixture-tests",
        &[],
        Some((approval_cmd.clone(), changed_cmd)),
        job(&program, root, &sentinel, "fixture-tests", &[], false, None),
    );
    let clock_cmd: Arc<dyn Clock> = Arc::new(SharedClock(fixed_cmd.clone()));
    let cfg_cmd = config(
        Profile::Assistant,
        true,
        None,
        clock_cmd.as_ref(),
        Some(&store_cmd),
        None,
    );
    let cmd_report = run_shell(step_cmd, &policy, &cfg_cmd, &|| false);
    let cmd_status = store_cmd.get(&approval_cmd).map(|approval| approval.status);

    let mut out = summary(&args_report, root, &sentinel);
    out["approval_invalidated"] = json!(args_invalidated);
    out["approval_consumed"] = json!(args_consumed);
    out["changed_command_outcome"] = json!(cmd_report.outcome);
    out["changed_command_denial_reason"] = json!(cmd_report.denial_reason);
    out["changed_command_invalidated"] = json!(matches!(
        cmd_status,
        Some(ApprovalStatus::Invalidated { .. })
    ));
    out["changed_command_dispatched"] = json!(cmd_report.dispatched);
    Ok(out)
}

fn run_approval_pending() -> Result<Value, Box<dyn std::error::Error>> {
    let (project, _outside, sentinel) = setup_project()?;
    let root = project.path();
    let fixed = Arc::new(FixedClock::new(3_000));
    let scope = shell_scope("fixture-inspect", &["notes.txt"]);
    let store = ApprovalStore::new(Box::new(SharedClock(fixed.clone())));
    let approval_id = store.submit(scope.clone(), None, true)?;
    let step = shell_step(
        RiskTier::R2Modify,
        "fixture-inspect",
        &["notes.txt"],
        Some((approval_id.clone(), scope)),
        job(
            &worker_binary()?,
            root,
            &sentinel,
            "fixture-inspect",
            &["notes.txt"],
            false,
            None,
        ),
    );
    let policy = PolicyEngine::new();
    let clock: Arc<dyn Clock> = Arc::new(SharedClock(fixed));
    let cfg = config(
        Profile::Assistant,
        true,
        None,
        clock.as_ref(),
        Some(&store),
        None,
    );
    let report = run_shell(step, &policy, &cfg, &|| false);
    let consumed = store
        .get(&approval_id)
        .is_some_and(|approval| matches!(approval.status, ApprovalStatus::Consumed { .. }));
    let pending = store
        .get(&approval_id)
        .is_some_and(|approval| matches!(approval.status, ApprovalStatus::Pending));
    let mut out = summary(&report, root, &sentinel);
    out["approval_pending"] = json!(pending);
    out["approval_consumed"] = json!(consumed);
    Ok(out)
}

fn run_approval_consumed() -> Result<Value, Box<dyn std::error::Error>> {
    let (project, _outside, sentinel) = setup_project()?;
    let root = project.path();
    let fixed = Arc::new(FixedClock::new(3_000));
    let scope = shell_scope("fixture-inspect", &["notes.txt"]);
    let (store, approval_id) = approved_store(&fixed, &scope)?;
    assert!(matches!(
        store.revalidate(&approval_id, &scope)?,
        impkeeper_security::approvals::ApprovalOutcome::Approved { .. }
    ));
    let step = shell_step(
        RiskTier::R2Modify,
        "fixture-inspect",
        &["notes.txt"],
        Some((approval_id.clone(), scope)),
        job(
            &worker_binary()?,
            root,
            &sentinel,
            "fixture-inspect",
            &["notes.txt"],
            false,
            None,
        ),
    );
    let policy = PolicyEngine::new();
    let clock: Arc<dyn Clock> = Arc::new(SharedClock(fixed));
    let cfg = config(
        Profile::Assistant,
        true,
        None,
        clock.as_ref(),
        Some(&store),
        None,
    );
    let report = run_shell(step, &policy, &cfg, &|| false);
    let consumed = store
        .get(&approval_id)
        .is_some_and(|approval| matches!(approval.status, ApprovalStatus::Consumed { .. }));
    let mut out = summary(&report, root, &sentinel);
    out["approval_consumed"] = json!(consumed);
    Ok(out)
}

fn run_timeout() -> Result<Value, Box<dyn std::error::Error>> {
    let (project, _outside, sentinel) = setup_project()?;
    let root = project.path();
    let fixed = Arc::new(FixedClock::new(3_000));
    let hook_clock = fixed.clone();
    let step = shell_step(
        RiskTier::R1Low,
        "fixture-tests",
        &[],
        None,
        job(
            &worker_binary()?,
            root,
            &sentinel,
            "fixture-tests",
            &[],
            true,
            Some(Box::new(move || hook_clock.set(3_006))),
        ),
    );
    let policy = PolicyEngine::new();
    let clock: Arc<dyn Clock> = Arc::new(SharedClock(fixed));
    let cfg = config(
        Profile::Developer,
        true,
        Some(3_005),
        clock.as_ref(),
        None,
        None,
    );
    let report = run_shell(step, &policy, &cfg, &|| false);
    Ok(summary(&report, root, &sentinel))
}

fn run_cancel() -> Result<Value, Box<dyn std::error::Error>> {
    let (project, _outside, sentinel) = setup_project()?;
    let root = project.path();
    let fixed = FixedClock::new(3_000);
    let flag = Arc::new(AtomicBool::new(false));
    let hook_flag = flag.clone();
    let step = shell_step(
        RiskTier::R1Low,
        "fixture-tests",
        &[],
        None,
        job(
            &worker_binary()?,
            root,
            &sentinel,
            "fixture-tests",
            &[],
            true,
            Some(Box::new(move || hook_flag.store(true, Ordering::SeqCst))),
        ),
    );
    let policy = PolicyEngine::new();
    let cfg = config(Profile::Developer, true, None, &fixed, None, None);
    let report = run_shell(step, &policy, &cfg, &|| flag.load(Ordering::SeqCst));
    Ok(summary(&report, root, &sentinel))
}

fn run_cancel_before_dispatch() -> Result<Value, Box<dyn std::error::Error>> {
    let (project, _outside, sentinel) = setup_project()?;
    let root = project.path();
    let fixed = FixedClock::new(3_000);
    let step = shell_step(
        RiskTier::R1Low,
        "fixture-tests",
        &[],
        None,
        job(
            &worker_binary()?,
            root,
            &sentinel,
            "fixture-tests",
            &[],
            false,
            None,
        ),
    );
    let policy = PolicyEngine::new();
    let cfg = config(Profile::Developer, true, None, &fixed, None, None);
    let report = run_shell(step, &policy, &cfg, &|| true);
    Ok(summary(&report, root, &sentinel))
}

fn run_missing_isolation() -> Result<Value, Box<dyn std::error::Error>> {
    let (project, _outside, sentinel) = setup_project()?;
    let root = project.path();
    let fixed = FixedClock::new(3_000);
    let step = shell_step(
        RiskTier::R1Low,
        "fixture-tests",
        &[],
        None,
        job(
            &worker_binary()?,
            root,
            &sentinel,
            "fixture-tests",
            &[],
            false,
            None,
        ),
    );
    let policy = PolicyEngine::new();
    let cfg = config(Profile::Developer, false, None, &fixed, None, None);
    let report = run_shell(step, &policy, &cfg, &|| false);
    Ok(summary(&report, root, &sentinel))
}

fn run_pool_bounded() -> Result<Value, Box<dyn std::error::Error>> {
    let (project_a, _outside_a, sentinel_a) = setup_project()?;
    let (project_b, _outside_b, sentinel_b) = setup_project()?;
    let program = worker_binary()?;
    let pool = Arc::new(WorkerPool::new(PoolLimits {
        max_workers: 1,
        max_queue: 2,
    })?);
    let barrier = Arc::new(Barrier::new(2));
    let mut handles = Vec::new();
    for (command, args, root, sentinel) in [
        (
            "fixture-tests",
            &[][..],
            project_a.path().to_path_buf(),
            sentinel_a.clone(),
        ),
        (
            "fixture-inspect",
            &["notes.txt"][..],
            project_b.path().to_path_buf(),
            sentinel_b.clone(),
        ),
    ] {
        let program = program.clone();
        let pool = pool.clone();
        let barrier = barrier.clone();
        let command = command.to_string();
        let args: Vec<String> = args.iter().map(|value| value.to_string()).collect();
        handles.push(thread::spawn(move || {
            let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
            let step = shell_step(
                RiskTier::R1Low,
                &command,
                &arg_refs,
                None,
                job(&program, &root, &sentinel, &command, &arg_refs, false, None),
            );
            let fixed = FixedClock::new(3_000);
            let policy = PolicyEngine::new();
            let cfg = config(
                Profile::Developer,
                true,
                None,
                &fixed,
                None,
                Some(pool.as_ref()),
            );
            barrier.wait();
            let report = run_shell(step, &policy, &cfg, &|| false);
            json!({
                "outcome": report.outcome,
                "events": report.events,
                "dispatched": report.dispatched,
                "worker_started": report.worker_started,
                "worker_stopped": report.worker_stopped,
                "evidence": report.evidence,
                "notes_unchanged": read_text(&root.join("notes.txt")) == NOTES,
                "outside_sentinel_unchanged": read_text(&sentinel) == OUTSIDE_CANARY,
            })
        }));
    }
    let mut results = Vec::new();
    for handle in handles {
        results.push(handle.join().map_err(|_| "pool thread panicked")?);
    }
    let snapshot = pool.snapshot();
    let completed = results
        .iter()
        .filter(|value| value["outcome"] == "completed")
        .count();
    Ok(json!({
        "outcomes": results,
        "completed": completed,
        "pool": snapshot,
    }))
}

fn run_pool_saturated() -> Result<Value, Box<dyn std::error::Error>> {
    let (project, _outside, sentinel) = setup_project()?;
    let root = project.path().to_path_buf();
    let program = worker_binary()?;
    let pool = Arc::new(WorkerPool::new(PoolLimits {
        max_workers: 1,
        max_queue: 0,
    })?);
    let fixed = Arc::new(FixedClock::new(3_000));
    let hook_clock = fixed.clone();
    let (started_tx, started_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel::<()>();
    let first_job = job(
        &program,
        &root,
        &sentinel,
        "fixture-tests",
        &[],
        true,
        Some(Box::new(move || {
            let _ = started_tx.send(());
            let _ = release_rx.recv();
            hook_clock.set(3_006);
        })),
    );
    let first_step = shell_step(RiskTier::R1Low, "fixture-tests", &[], None, first_job);
    let first_pool = pool.clone();
    let first_root = root.clone();
    let first_sentinel = sentinel.clone();
    let first_fixed = fixed.clone();
    let handle = thread::spawn(move || {
        let clock: Arc<dyn Clock> = Arc::new(SharedClock(first_fixed));
        let policy = PolicyEngine::new();
        let cfg = config(
            Profile::Developer,
            true,
            Some(3_005),
            clock.as_ref(),
            None,
            Some(first_pool.as_ref()),
        );
        let report = run_shell(first_step, &policy, &cfg, &|| false);
        summary(&report, &first_root, &first_sentinel)
    });
    started_rx
        .recv()
        .map_err(|_| "blocked worker did not start")?;
    let second_step = shell_step(
        RiskTier::R1Low,
        "fixture-status",
        &[],
        None,
        job(
            &program,
            &root,
            &sentinel,
            "fixture-status",
            &[],
            false,
            None,
        ),
    );
    let clock: Arc<dyn Clock> = Arc::new(SharedClock(fixed));
    let policy = PolicyEngine::new();
    let cfg = config(
        Profile::Developer,
        true,
        None,
        clock.as_ref(),
        None,
        Some(pool.as_ref()),
    );
    let saturated = run_shell(second_step, &policy, &cfg, &|| false);
    let saturated_summary = summary(&saturated, &root, &sentinel);
    release_tx.send(()).map_err(|_| "worker hook vanished")?;
    let first_summary = handle
        .join()
        .map_err(|_| "blocked worker thread panicked")?;
    Ok(json!({
        "saturated": saturated_summary,
        "blocked": first_summary,
        "pool": pool.snapshot(),
    }))
}

fn run_evidence_mismatch() -> Result<Value, Box<dyn std::error::Error>> {
    let (project, _outside, sentinel) = setup_project()?;
    let root = project.path();
    let report_name = "report.json";
    fs::write(
        root.join(report_name),
        include_bytes!("../../../fixtures/mvp/project-a/reports/test-report.json"),
    )?;
    fs::create_dir_all(root.join("src"))?;
    fs::write(
        root.join("src/validation.rs"),
        include_bytes!("../../../fixtures/mvp/project-a/src/validation.rs"),
    )?;
    let step = shell_step(
        RiskTier::R1Low,
        "fixture-tests",
        &[],
        None,
        ProcessSpec {
            program: report_worker_binary()?,
            args: vec![
                "--project-root".into(),
                root.as_os_str().to_os_string(),
                "--report".into(),
                report_name.into(),
                "--outside-probe".into(),
                sentinel.as_os_str().to_os_string(),
            ],
            current_dir: Some(root.to_path_buf()),
            on_spawned: None,
            on_started: None,
        },
    );
    let fixed = FixedClock::new(3_000);
    let policy = PolicyEngine::new();
    let cfg = config(Profile::Developer, true, None, &fixed, None, None);
    let report = run_shell(step, &policy, &cfg, &|| false);
    Ok(summary(&report, root, &sentinel))
}
