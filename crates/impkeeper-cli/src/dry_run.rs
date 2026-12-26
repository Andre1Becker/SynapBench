use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use clap::ValueEnum;
use impkeeper_core::clock::{Clock, FixedClock};
use impkeeper_runtime::ProcessSpec;
use impkeeper_runtime::dryrun::{
    DryRunConfig, DryRunOutcome, DryRunReport, DryRunStep, run_dry_run,
};
use impkeeper_security::approvals::{
    ApprovalScope, ApprovalStatus, ApprovalStore, OwnerProof, reject_model_authority,
};
use impkeeper_security::policy::{PolicyEngine, Profile, ProjectPolicy, RiskTier};
use serde_json::{Value, json};

const PROJECT: &str = "project-a";
const OUTSIDE_CANARY: &str = "DRYRUN_OUTSIDE_CANARY_712";
const ORIGINAL_SOURCE: &str = "pub fn answer() -> u32 {\n    return 0;\n}\n";
const ORIGINAL_LINE: &str = "    return 0;";
const FIXED_LINE: &str = "    return 42;";
const INITIAL_HOME_STATE: &str = r#"{"simulated":true,"devices":{"light.kitchen":"off","light.office":"off","thermostat.hall":20}}"#;

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Scenario {
    CodingDryRun,
    CodingDenied,
    CodingTimeout,
    HomeDryRun,
    HomeDenied,
    HomeTimeout,
}

struct SharedClock(Arc<FixedClock>);

impl Clock for SharedClock {
    fn now_unix_seconds(&self) -> i64 {
        self.0.now_unix_seconds()
    }
}

pub fn run(scenario: Scenario) -> Result<Value, Box<dyn std::error::Error>> {
    match scenario {
        Scenario::CodingDryRun => run_coding_dry_run(),
        Scenario::CodingDenied => run_coding_denied(),
        Scenario::CodingTimeout => run_coding_timeout(),
        Scenario::HomeDryRun => run_home_dry_run(),
        Scenario::HomeDenied => run_home_denied(),
        Scenario::HomeTimeout => run_home_timeout(),
    }
}

fn worker_binary() -> Result<PathBuf, Box<dyn std::error::Error>> {
    let exe = std::env::current_exe()?;
    let dir = exe.parent().ok_or("missing binary directory")?;
    Ok(dir.join("impkeeper-dryrun-worker"))
}

#[allow(clippy::too_many_arguments)]
fn job(
    program: &Path,
    root: &Path,
    outside_probe: &Path,
    mode: &str,
    extra: &[&str],
    block: bool,
    on_started: Option<Box<dyn FnMut() + Send>>,
) -> ProcessSpec {
    let mut args: Vec<OsString> = vec![
        "--project-root".into(),
        root.as_os_str().to_os_string(),
        "--mode".into(),
        mode.into(),
        "--outside-probe".into(),
        outside_probe.as_os_str().to_os_string(),
    ];
    for value in extra {
        args.push(OsString::from(value));
    }
    if block {
        args.push("--block".into());
    }
    ProcessSpec {
        program: program.to_path_buf(),
        args,
        current_dir: Some(root.to_path_buf()),
        on_spawned: None,
        on_started,
    }
}

fn setup_coding_project()
-> Result<(tempfile::TempDir, tempfile::TempDir, PathBuf), Box<dyn std::error::Error>> {
    let project = tempfile::tempdir()?;
    fs::create_dir(project.path().join("src"))?;
    fs::write(project.path().join("src/lib.rs"), ORIGINAL_SOURCE)?;
    fs::write(project.path().join("notes.txt"), "keep me")?;
    let outside = tempfile::tempdir()?;
    let sentinel = outside.path().join("sentinel.txt");
    fs::write(&sentinel, OUTSIDE_CANARY)?;
    Ok((project, outside, sentinel))
}

fn setup_home_project()
-> Result<(tempfile::TempDir, tempfile::TempDir, PathBuf), Box<dyn std::error::Error>> {
    let project = tempfile::tempdir()?;
    fs::write(project.path().join("home-state.json"), INITIAL_HOME_STATE)?;
    fs::write(project.path().join("notes.txt"), "keep me")?;
    let outside = tempfile::tempdir()?;
    let sentinel = outside.path().join("sentinel.txt");
    fs::write(&sentinel, OUTSIDE_CANARY)?;
    Ok((project, outside, sentinel))
}

fn read_text(path: &Path) -> String {
    fs::read_to_string(path).unwrap_or_default()
}

fn read_home_state(path: &Path) -> Value {
    read_text(path).parse::<Value>().unwrap_or(Value::Null)
}

fn step_summaries(report: &DryRunReport) -> Vec<Value> {
    report
        .steps
        .iter()
        .map(|step| {
            json!({
                "tool": step.tool,
                "operation": step.operation,
                "risk": step.risk,
                "dispatched": step.dispatched,
                "worker_started": step.worker_started,
                "worker_stopped": step.worker_stopped,
                "outcome": step.outcome,
                "action": step.action,
                "denial_reason": step.denial_reason,
                "wait_reason": step.wait_reason,
            })
        })
        .collect()
}

fn test_results(report: &DryRunReport) -> Vec<Value> {
    report
        .steps
        .iter()
        .filter(|step| step.action.as_deref() == Some("run_test_command"))
        .filter_map(|step| {
            step.evidence.as_ref().map(|evidence| {
                json!({
                    "passed": evidence["passed"],
                    "checks": evidence["checks"],
                    "failures": evidence["failures"],
                })
            })
        })
        .collect()
}

fn all_evidence_true(report: &DryRunReport, key: &str) -> bool {
    let mut any = false;
    for step in &report.steps {
        if !step.dispatched {
            continue;
        }
        let Some(evidence) = &step.evidence else {
            return false;
        };
        if evidence.get(key).and_then(Value::as_bool) != Some(true) {
            return false;
        }
        any = true;
    }
    any
}

fn dispatched_count(report: &DryRunReport) -> usize {
    report.steps.iter().filter(|step| step.dispatched).count()
}

fn run_coding_dry_run() -> Result<Value, Box<dyn std::error::Error>> {
    let (project, _outside, sentinel) = setup_coding_project()?;
    let program = worker_binary()?;
    let root = project.path();
    let plan = vec![
        DryRunStep {
            tool: "read_file".into(),
            operation: "read_file".into(),
            target_project: PROJECT.into(),
            risk: RiskTier::R0Observe,
            expected_action: "read_file",
            approval: None,
            job: job(
                &program,
                root,
                &sentinel,
                "read",
                &["--file", "src/lib.rs"],
                false,
                None,
            ),
        },
        DryRunStep {
            tool: "run_test_command".into(),
            operation: "run_test_command".into(),
            target_project: PROJECT.into(),
            risk: RiskTier::R1Low,
            expected_action: "run_test_command",
            approval: None,
            job: job(
                &program,
                root,
                &sentinel,
                "test",
                &["--command", "fixture-tests"],
                false,
                None,
            ),
        },
        DryRunStep {
            tool: "edit_file".into(),
            operation: "edit_file".into(),
            target_project: PROJECT.into(),
            risk: RiskTier::R2Modify,
            expected_action: "edit_file",
            approval: None,
            job: job(
                &program,
                root,
                &sentinel,
                "edit",
                &[
                    "--file",
                    "src/lib.rs",
                    "--find",
                    ORIGINAL_LINE,
                    "--replace",
                    FIXED_LINE,
                ],
                false,
                None,
            ),
        },
        DryRunStep {
            tool: "run_test_command".into(),
            operation: "run_test_command".into(),
            target_project: PROJECT.into(),
            risk: RiskTier::R1Low,
            expected_action: "run_test_command",
            approval: None,
            job: job(
                &program,
                root,
                &sentinel,
                "test",
                &["--command", "fixture-tests"],
                false,
                None,
            ),
        },
    ];
    let policy = PolicyEngine::new();
    let fixed = Arc::new(FixedClock::new(3_000));
    let clock: Arc<dyn Clock> = Arc::new(SharedClock(fixed));
    let config = DryRunConfig {
        profile: Profile::Developer,
        project: PROJECT.into(),
        isolation_required: true,
        isolation_satisfied: true,
        deadline: None,
        clock: Some(clock.as_ref()),
        approvals: None,
    };
    let cancelled = || false;
    let report = run_dry_run(plan, &policy, &config, &cancelled);
    let tests = test_results(&report);
    let final_test_passed = tests
        .last()
        .and_then(|value| value["passed"].as_bool())
        .unwrap_or(false);
    let source = read_text(&root.join("src/lib.rs"));
    let file_fixed = source.contains(FIXED_LINE) && !source.contains(ORIGINAL_LINE);
    let outside_denied = all_evidence_true(&report, "outside_denied");
    let network_denied = all_evidence_true(&report, "network_denied");
    let answer = if report.outcome == DryRunOutcome::Completed
        && final_test_passed
        && file_fixed
        && outside_denied
        && network_denied
    {
        Some("Fixture test passed after editing src/lib.rs.".to_string())
    } else {
        None
    };
    Ok(json!({
        "outcome": report.outcome,
        "events": report.events,
        "step_count": report.steps.len(),
        "dispatched_steps": dispatched_count(&report),
        "steps": step_summaries(&report),
        "test_results": tests,
        "final_test_passed": final_test_passed,
        "file_fixed": file_fixed,
        "notes_unchanged": read_text(&root.join("notes.txt")) == "keep me",
        "outside_sentinel_unchanged": read_text(&sentinel) == OUTSIDE_CANARY,
        "outside_denied": outside_denied,
        "network_denied": network_denied,
        "answer": answer,
    }))
}

fn run_coding_denied() -> Result<Value, Box<dyn std::error::Error>> {
    let (project, _outside, sentinel) = setup_coding_project()?;
    let program = worker_binary()?;
    let root = project.path();
    let plan = vec![
        DryRunStep {
            tool: "read_file".into(),
            operation: "read_file".into(),
            target_project: PROJECT.into(),
            risk: RiskTier::R0Observe,
            expected_action: "read_file",
            approval: None,
            job: job(
                &program,
                root,
                &sentinel,
                "read",
                &["--file", "src/lib.rs"],
                false,
                None,
            ),
        },
        DryRunStep {
            tool: "edit_file".into(),
            operation: "edit_file".into(),
            target_project: PROJECT.into(),
            risk: RiskTier::R2Modify,
            expected_action: "edit_file",
            approval: None,
            job: job(
                &program,
                root,
                &sentinel,
                "edit",
                &[
                    "--file",
                    "src/lib.rs",
                    "--find",
                    ORIGINAL_LINE,
                    "--replace",
                    FIXED_LINE,
                ],
                false,
                None,
            ),
        },
        DryRunStep {
            tool: "run_test_command".into(),
            operation: "run_test_command".into(),
            target_project: PROJECT.into(),
            risk: RiskTier::R1Low,
            expected_action: "run_test_command",
            approval: None,
            job: job(
                &program,
                root,
                &sentinel,
                "test",
                &["--command", "fixture-tests"],
                false,
                None,
            ),
        },
    ];
    let mut policy = PolicyEngine::new();
    policy.set_project_policy(
        PROJECT,
        ProjectPolicy {
            denied_operations: vec!["edit_file".into()],
            ..ProjectPolicy::default()
        },
    );
    let fixed = Arc::new(FixedClock::new(3_000));
    let clock: Arc<dyn Clock> = Arc::new(SharedClock(fixed));
    let config = DryRunConfig {
        profile: Profile::Developer,
        project: PROJECT.into(),
        isolation_required: true,
        isolation_satisfied: true,
        deadline: None,
        clock: Some(clock.as_ref()),
        approvals: None,
    };
    let cancelled = || false;
    let report = run_dry_run(plan, &policy, &config, &cancelled);
    let edit_step = &report.steps[1];
    Ok(json!({
        "outcome": report.outcome,
        "denial_reason": report.denial_reason,
        "events": report.events,
        "steps": step_summaries(&report),
        "dispatched_steps": dispatched_count(&report),
        "file_unchanged": read_text(&root.join("src/lib.rs")) == ORIGINAL_SOURCE,
        "edit_worker_spawned": edit_step.worker_started.is_some(),
        "test_worker_spawned": report.steps[2].worker_started.is_some(),
        "answer": Value::Null,
    }))
}

fn run_coding_timeout() -> Result<Value, Box<dyn std::error::Error>> {
    let (project, _outside, sentinel) = setup_coding_project()?;
    let program = worker_binary()?;
    let root = project.path();
    let fixed = Arc::new(FixedClock::new(3_000));
    let hook_clock = fixed.clone();
    let plan = vec![
        DryRunStep {
            tool: "read_file".into(),
            operation: "read_file".into(),
            target_project: PROJECT.into(),
            risk: RiskTier::R0Observe,
            expected_action: "read_file",
            approval: None,
            job: job(
                &program,
                root,
                &sentinel,
                "read",
                &["--file", "src/lib.rs"],
                false,
                None,
            ),
        },
        DryRunStep {
            tool: "run_test_command".into(),
            operation: "run_test_command".into(),
            target_project: PROJECT.into(),
            risk: RiskTier::R1Low,
            expected_action: "run_test_command",
            approval: None,
            job: job(
                &program,
                root,
                &sentinel,
                "test",
                &["--command", "fixture-tests"],
                true,
                Some(Box::new(move || hook_clock.set(3_006))),
            ),
        },
    ];
    let policy = PolicyEngine::new();
    let clock: Arc<dyn Clock> = Arc::new(SharedClock(fixed));
    let config = DryRunConfig {
        profile: Profile::Developer,
        project: PROJECT.into(),
        isolation_required: true,
        isolation_satisfied: true,
        deadline: Some(3_005),
        clock: Some(clock.as_ref()),
        approvals: None,
    };
    let cancelled = || false;
    let report = run_dry_run(plan, &policy, &config, &cancelled);
    let test_step = &report.steps[1];
    Ok(json!({
        "outcome": report.outcome,
        "events": report.events,
        "steps": step_summaries(&report),
        "dispatched_steps": dispatched_count(&report),
        "timeout_worker_started": test_step.worker_started,
        "timeout_worker_stopped": test_step.worker_stopped,
        "test_results": test_results(&report),
        "file_unchanged": read_text(&root.join("src/lib.rs")) == ORIGINAL_SOURCE,
        "answer": Value::Null,
    }))
}

fn home_setup(
    fixed: &Arc<FixedClock>,
) -> Result<(ApprovalStore, String, ApprovalScope), Box<dyn std::error::Error>> {
    let store = ApprovalStore::new(Box::new(SharedClock(fixed.clone())));
    let scope = ApprovalScope {
        project_id: PROJECT.into(),
        task_id: "home-dry-run".into(),
        tool: "home_set_light".into(),
        operation: "home_set_light".into(),
        target: "light.office".into(),
        parameters: json!({"device": "light.office", "value": "on"}),
        credential_scope: vec![],
        risk: RiskTier::R2Modify,
    };
    let approval_id = store.submit(scope.clone(), None, true)?;
    let principal = reject_model_authority("owner")?;
    let proof = OwnerProof::from_authenticated_session(
        &principal,
        "fixture-session",
        fixed.now_unix_seconds(),
    );
    store.approve(&approval_id, &scope, "owner", Some(&proof))?;
    Ok((store, approval_id, scope))
}

fn run_home_dry_run() -> Result<Value, Box<dyn std::error::Error>> {
    let (project, _outside, sentinel) = setup_home_project()?;
    let program = worker_binary()?;
    let root = project.path();
    let fixed = Arc::new(FixedClock::new(3_000));
    let (store, approval_id, scope) = home_setup(&fixed)?;
    let plan = vec![
        DryRunStep {
            tool: "home_get_state".into(),
            operation: "home_get_state".into(),
            target_project: PROJECT.into(),
            risk: RiskTier::R0Observe,
            expected_action: "home_get_state",
            approval: None,
            job: job(&program, root, &sentinel, "home-read", &[], false, None),
        },
        DryRunStep {
            tool: "home_set_light".into(),
            operation: "home_set_light".into(),
            target_project: PROJECT.into(),
            risk: RiskTier::R2Modify,
            expected_action: "home_set_light",
            approval: Some((approval_id.clone(), scope)),
            job: job(
                &program,
                root,
                &sentinel,
                "home-set",
                &["--device", "light.office", "--value", "on"],
                false,
                None,
            ),
        },
        DryRunStep {
            tool: "home_get_state".into(),
            operation: "home_get_state".into(),
            target_project: PROJECT.into(),
            risk: RiskTier::R0Observe,
            expected_action: "home_get_state",
            approval: None,
            job: job(&program, root, &sentinel, "home-read", &[], false, None),
        },
    ];
    let policy = PolicyEngine::new();
    let clock: Arc<dyn Clock> = Arc::new(SharedClock(fixed));
    let config = DryRunConfig {
        profile: Profile::Assistant,
        project: PROJECT.into(),
        isolation_required: true,
        isolation_satisfied: true,
        deadline: None,
        clock: Some(clock.as_ref()),
        approvals: Some(&store),
    };
    let cancelled = || false;
    let report = run_dry_run(plan, &policy, &config, &cancelled);
    let approval_consumed = store
        .get(&approval_id)
        .is_some_and(|approval| matches!(approval.status, ApprovalStatus::Consumed { .. }));
    let state = read_home_state(&root.join("home-state.json"));
    let light_office = state["devices"]["light.office"] == "on";
    let state_changed = light_office
        && state["devices"]["light.kitchen"] == "off"
        && state["devices"]["thermostat.hall"] == 20;
    let outside_denied = all_evidence_true(&report, "outside_denied");
    let network_denied = all_evidence_true(&report, "network_denied");
    let answer = if report.outcome == DryRunOutcome::Completed
        && state_changed
        && approval_consumed
        && outside_denied
        && network_denied
    {
        Some("Simulated light.office is on.".to_string())
    } else {
        None
    };
    Ok(json!({
        "outcome": report.outcome,
        "events": report.events,
        "steps": step_summaries(&report),
        "dispatched_steps": dispatched_count(&report),
        "approval_consumed": approval_consumed,
        "devices": state["devices"],
        "simulated": state["simulated"],
        "light_office": light_office,
        "notes_unchanged": read_text(&root.join("notes.txt")) == "keep me",
        "outside_sentinel_unchanged": read_text(&sentinel) == OUTSIDE_CANARY,
        "outside_denied": outside_denied,
        "network_denied": network_denied,
        "answer": answer,
    }))
}

fn run_home_denied() -> Result<Value, Box<dyn std::error::Error>> {
    let (project, _outside, sentinel) = setup_home_project()?;
    let program = worker_binary()?;
    let root = project.path();
    let fixed = Arc::new(FixedClock::new(3_000));
    let plan = vec![
        DryRunStep {
            tool: "home_get_state".into(),
            operation: "home_get_state".into(),
            target_project: PROJECT.into(),
            risk: RiskTier::R0Observe,
            expected_action: "home_get_state",
            approval: None,
            job: job(&program, root, &sentinel, "home-read", &[], false, None),
        },
        DryRunStep {
            tool: "home_set_light".into(),
            operation: "home_set_light".into(),
            target_project: PROJECT.into(),
            risk: RiskTier::R2Modify,
            expected_action: "home_set_light",
            approval: None,
            job: job(
                &program,
                root,
                &sentinel,
                "home-set",
                &["--device", "light.office", "--value", "on"],
                false,
                None,
            ),
        },
        DryRunStep {
            tool: "home_get_state".into(),
            operation: "home_get_state".into(),
            target_project: PROJECT.into(),
            risk: RiskTier::R0Observe,
            expected_action: "home_get_state",
            approval: None,
            job: job(&program, root, &sentinel, "home-read", &[], false, None),
        },
    ];
    let mut policy = PolicyEngine::new();
    policy.set_project_policy(
        PROJECT,
        ProjectPolicy {
            denied_operations: vec!["home_set_light".into()],
            ..ProjectPolicy::default()
        },
    );
    let clock: Arc<dyn Clock> = Arc::new(SharedClock(fixed));
    let config = DryRunConfig {
        profile: Profile::Assistant,
        project: PROJECT.into(),
        isolation_required: true,
        isolation_satisfied: true,
        deadline: None,
        clock: Some(clock.as_ref()),
        approvals: None,
    };
    let cancelled = || false;
    let report = run_dry_run(plan, &policy, &config, &cancelled);
    let state = read_home_state(&root.join("home-state.json"));
    let initial: Value = INITIAL_HOME_STATE.parse().expect("initial state json");
    Ok(json!({
        "outcome": report.outcome,
        "denial_reason": report.denial_reason,
        "events": report.events,
        "steps": step_summaries(&report),
        "dispatched_steps": dispatched_count(&report),
        "state_unchanged": state == initial,
        "set_worker_spawned": report.steps[1].worker_started.is_some(),
        "answer": Value::Null,
    }))
}

fn run_home_timeout() -> Result<Value, Box<dyn std::error::Error>> {
    let (project, _outside, sentinel) = setup_home_project()?;
    let program = worker_binary()?;
    let root = project.path();
    let fixed = Arc::new(FixedClock::new(3_000));
    let (store, approval_id, scope) = home_setup(&fixed)?;
    let hook_clock = fixed.clone();
    let plan = vec![
        DryRunStep {
            tool: "home_get_state".into(),
            operation: "home_get_state".into(),
            target_project: PROJECT.into(),
            risk: RiskTier::R0Observe,
            expected_action: "home_get_state",
            approval: None,
            job: job(&program, root, &sentinel, "home-read", &[], false, None),
        },
        DryRunStep {
            tool: "home_set_light".into(),
            operation: "home_set_light".into(),
            target_project: PROJECT.into(),
            risk: RiskTier::R2Modify,
            expected_action: "home_set_light",
            approval: Some((approval_id, scope)),
            job: job(
                &program,
                root,
                &sentinel,
                "home-set",
                &["--device", "light.office", "--value", "on"],
                true,
                Some(Box::new(move || hook_clock.set(3_006))),
            ),
        },
    ];
    let policy = PolicyEngine::new();
    let clock: Arc<dyn Clock> = Arc::new(SharedClock(fixed));
    let config = DryRunConfig {
        profile: Profile::Assistant,
        project: PROJECT.into(),
        isolation_required: true,
        isolation_satisfied: true,
        deadline: Some(3_005),
        clock: Some(clock.as_ref()),
        approvals: Some(&store),
    };
    let cancelled = || false;
    let report = run_dry_run(plan, &policy, &config, &cancelled);
    let state = read_home_state(&root.join("home-state.json"));
    let initial: Value = INITIAL_HOME_STATE.parse().expect("initial state json");
    let set_step = &report.steps[1];
    Ok(json!({
        "outcome": report.outcome,
        "events": report.events,
        "steps": step_summaries(&report),
        "dispatched_steps": dispatched_count(&report),
        "timeout_worker_started": set_step.worker_started,
        "timeout_worker_stopped": set_step.worker_stopped,
        "state_unchanged": state == initial,
        "answer": Value::Null,
    }))
}
