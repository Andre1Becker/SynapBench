use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};

use impkeeper_core::clock::{Clock, FixedClock};
use impkeeper_core::ids::DeterministicRandom;
use impkeeper_core::redaction::Redactor;
use impkeeper_core::task::{ResumePolicy, TaskStatus, WaitReason};
use impkeeper_orchestrator::runner::{
    RUNNER_CONTRACT_VERSION, RunnerError, RunnerProviderAuth, RunnerRoute,
};
use impkeeper_orchestrator::service::{
    ServeRequest, ServeSeed, ServeSummary, ServeTick, serve_loop, serve_tick,
    validate_serve_request,
};
use impkeeper_orchestrator::{CheckpointDraft, Orchestrator, TaskRevalidation};
use impkeeper_providers::fixture_server::{FixtureResponse, FixtureServer};
use impkeeper_runtime::{MAX_REPORT_BYTES, ToolContext, ToolJob};
use impkeeper_security::approvals::{
    Approval, ApprovalOutcome, ApprovalStatus, ApprovalStore, OwnerProof, reject_model_authority,
};
use impkeeper_storage::{EmergencyTaskRef, JournalState, ReplayOutcome, Task, WaitRequest};
use serde_json::{Value, json};

const PROJECT: &str = "project-a";
const TASK: &str = "task-1";
const REPORT_NAME: &str = "report.json";
const GOAL: &str =
    "Read the current project's report and return a JSON citation (test, file, line).";
const ANSWER: &str = "`rejects_empty_name` failed at `src/validation.rs:27`.";
const REPORT: &[u8] = include_bytes!("../../../fixtures/wp04/test-report.json");
const TOOL_TURN: &[u8] = include_bytes!("../../../fixtures/wp04/tool-turn.sse");
const CITATION_TURN: &[u8] = include_bytes!("../../../fixtures/wp04/citation-turn.sse");

const TICK_KEYS: [&str; 6] = [
    "contract_version",
    "tick",
    "kind",
    "task_id",
    "reason",
    "runner",
];
const SUMMARY_KEYS: [&str; 12] = [
    "contract_version",
    "stop_reason",
    "ticks",
    "completed",
    "waiting",
    "failed",
    "no_eligible_task",
    "idle",
    "busy",
    "skipped",
    "last_task_id",
    "last_reason",
];

fn open_orchestrator(db_path: &Path, clock: &dyn Clock) -> Orchestrator {
    let mut random = DeterministicRandom::new(7);
    Orchestrator::open(db_path, clock, &mut random).expect("open orchestrator")
}

fn project_root(dir: &Path, report: Option<&[u8]>) -> PathBuf {
    let root = dir.join(PROJECT);
    fs::create_dir_all(&root).expect("project root");
    if let Some(bytes) = report {
        fs::write(root.join(REPORT_NAME), bytes).expect("report file");
    }
    root
}

fn file_job(root: &Path, called: Option<Arc<AtomicBool>>) -> ToolJob {
    let path = root.join(REPORT_NAME);
    ToolJob::InProcess(Box::new(move |ctx: ToolContext| -> Option<Vec<u8>> {
        if let Some(flag) = called.as_ref() {
            flag.store(true, Ordering::SeqCst);
        }
        ctx.started();
        let bytes = fs::read(&path).ok()?;
        Some(bytes.into_iter().take(MAX_REPORT_BYTES).collect())
    }))
}

fn service_request<'a>(
    root: &'a Path,
    base_url: &'a str,
    approve_read: bool,
    seed: Option<ServeSeed<'a>>,
) -> ServeRequest<'a> {
    ServeRequest {
        project_id: PROJECT,
        project_root: root,
        report: REPORT_NAME,
        owner: "service-test",
        lease_seconds: 60,
        tool_deadline_seconds: None,
        approve_read,
        route: RunnerRoute {
            base_url,
            model_id: "fixture-model",
            model_version: "1",
            max_output_tokens: Some(256),
        },
        provider_auth: RunnerProviderAuth::LoopbackFixture,
        failover: None,
        seed,
        approvals: None,
        poll_interval_millis: 0,
        max_ticks: None,
        stop_file: None,
        waiting_revalidation: Some(TaskRevalidation::all_clear()),
    }
}

fn create_task(orch: &mut Orchestrator, task: &str, clock: &dyn Clock, redactor: &Redactor) {
    orch.database_mut()
        .create_task(PROJECT, task, clock, redactor)
        .expect("create task");
}

fn save_goal_checkpoint(
    orch: &mut Orchestrator,
    task: &str,
    goal: &str,
    clock: &dyn Clock,
    redactor: &Redactor,
) {
    let draft = CheckpointDraft::minimal(
        1,
        goal,
        "read the bound test report and verify the citation",
    );
    orch.checkpoint(PROJECT, task, &draft, clock, redactor)
        .expect("save goal checkpoint");
}

fn set_waiting(
    orch: &mut Orchestrator,
    task: &str,
    reason: WaitReason,
    policy: ResumePolicy,
    next_eligible_at: Option<i64>,
    clock: &dyn Clock,
    redactor: &Redactor,
) -> Task {
    let current = orch.database().get_task(PROJECT, task).expect("task");
    orch.wait(
        &WaitRequest {
            project_id: PROJECT,
            task_id: task,
            expected_version: current.version,
            reason,
            resume_policy: policy,
            next_eligible_at,
        },
        clock,
        redactor,
    )
    .expect("wait")
}

fn replay_events(orch: &Orchestrator, task: &str) -> Vec<(String, Value)> {
    match orch
        .database()
        .replay(PROJECT, task, None)
        .expect("replay events")
    {
        ReplayOutcome::Events(page) => page
            .events
            .into_iter()
            .map(|event| (event.event_type.as_str().to_string(), event.payload))
            .collect(),
        ReplayOutcome::ResyncRequired { .. } => panic!("unexpected resync"),
    }
}

fn checkpoint_steps(orch: &Orchestrator, task: &str) -> Vec<i64> {
    orch.database()
        .list_checkpoint_history(PROJECT, task)
        .expect("history")
        .into_iter()
        .map(|checkpoint| checkpoint.step)
        .collect()
}

fn assert_exact_keys(value: &Value, expected: &[&str]) {
    let object = value.as_object().expect("JSON object");
    let mut keys: Vec<&str> = object.keys().map(String::as_str).collect();
    keys.sort_unstable();
    let mut sorted_expected = expected.to_vec();
    sorted_expected.sort_unstable();
    assert_eq!(keys, sorted_expected, "fixed key set");
}

struct SwitchClock(AtomicI64);

struct SharedClock(Arc<SwitchClock>);

impl Clock for SharedClock {
    fn now_unix_seconds(&self) -> i64 {
        self.0.now_unix_seconds()
    }
}

impl SwitchClock {
    fn set(&self, now: i64) {
        self.0.store(now, Ordering::SeqCst);
    }
}

impl Clock for SwitchClock {
    fn now_unix_seconds(&self) -> i64 {
        self.0.load(Ordering::SeqCst)
    }
}

/// Drives one fresh runner invocation into a continuation quota wait, then
/// resumes and claims the task with another worker's lease, so the durable
/// state equals a worker killed after the confirmed report read: task
/// `running`, lease active until the clock advances, journal confirmed with
/// the report receipt and the step-2 checkpoint retained.
fn crashed_after_confirmed_read(
    orch: &mut Orchestrator,
    root: &Path,
    switch: &Arc<SwitchClock>,
    redactor: &Redactor,
) {
    use impkeeper_orchestrator::runner::run_next_task;

    let server = FixtureServer::start(vec![
        FixtureResponse::sse(TOOL_TURN.to_vec()),
        FixtureResponse::json(
            429,
            &json!({"error": {"code": "rate_limit_exceeded", "message": "slow down"}}),
        )
        .with_header("Retry-After", "12"),
    ]);
    let base_url = server.base_url();
    let clock: Arc<dyn Clock> = switch.clone();
    let runner_req = impkeeper_orchestrator::runner::RunnerRequest {
        project_id: PROJECT,
        task_id: TASK,
        goal: GOAL,
        project_root: root,
        report: REPORT_NAME,
        owner: "runner-test",
        lease_seconds: 60,
        tool_deadline_seconds: None,
        approve_read: true,
        route: RunnerRoute {
            base_url: &base_url,
            model_id: "fixture-model",
            model_version: "1",
            max_output_tokens: Some(256),
        },
        provider_auth: RunnerProviderAuth::LoopbackFixture,
        failover: None,
    };
    let outcome = run_next_task(
        orch,
        &runner_req,
        file_job(root, None),
        clock.clone(),
        redactor,
    )
    .expect("phase a run");
    assert_eq!(outcome.outcome, "waiting");
    assert_eq!(outcome.journal_state, Some("confirmed"));
    let task = orch.database().get_task(PROJECT, TASK).expect("task");
    orch.resume(PROJECT, TASK, task.version, switch.as_ref(), redactor)
        .expect("resume");
    let claimed = orch
        .claim_next(PROJECT, "crashed-worker", 60, switch.as_ref(), redactor)
        .expect("claim")
        .expect("claimed");
    assert_eq!(claimed.task.status, TaskStatus::Running);
}

fn run_loop(
    orch: &mut Orchestrator,
    request: &ServeRequest<'_>,
    root: &Path,
    clock: Arc<dyn Clock>,
    redactor: &Redactor,
    called: Option<Arc<AtomicBool>>,
) -> (Vec<ServeTick>, ServeSummary) {
    let mut ticks = Vec::new();
    let mut sink = |tick: &ServeTick| ticks.push(tick.clone());
    let mut factory = || file_job(root, called.clone());
    let summary =
        serve_loop(orch, request, &mut factory, clock, redactor, &mut sink).expect("service loop");
    (ticks, summary)
}

#[test]
fn seed_submission_completes_then_idles_until_the_tick_limit() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("service.sqlite");
    let root = project_root(dir.path(), Some(REPORT));
    let fixed = Arc::new(FixedClock::new(1_000));
    let clock: Arc<dyn Clock> = fixed.clone();
    let redactor = Redactor::empty();
    let mut orch = open_orchestrator(&db_path, clock.as_ref());
    let server = FixtureServer::start(vec![
        FixtureResponse::sse(TOOL_TURN.to_vec()),
        FixtureResponse::sse(CITATION_TURN.to_vec()),
    ]);
    let base_url = server.base_url();
    let mut request = service_request(
        &root,
        &base_url,
        true,
        Some(ServeSeed {
            task_id: TASK,
            goal: GOAL,
        }),
    );
    request.max_ticks = Some(3);
    let (ticks, summary) = run_loop(&mut orch, &request, &root, clock.clone(), &redactor, None);

    assert_eq!(ticks.len(), 3);
    let first = &ticks[0];
    assert_eq!(first.tick, 1);
    assert_eq!(first.kind, "ran");
    assert_eq!(first.task_id.as_deref(), Some(TASK));
    assert_eq!(first.reason, None);
    assert_eq!(first.contract_version, RUNNER_CONTRACT_VERSION);
    let outcome = first.runner.as_ref().expect("runner outcome");
    assert_eq!(outcome.outcome, "completed");
    assert_eq!(outcome.answer.as_deref(), Some(ANSWER));
    assert_eq!(outcome.task_version, Some(6));
    assert_eq!(outcome.lease_epoch, Some(1));
    assert_eq!(outcome.checkpoints, 3);
    assert_eq!(outcome.checkpoint_version, Some(3));
    assert_eq!(outcome.provider_turns, 2);
    assert!(outcome.tool_dispatched);
    assert_eq!(outcome.journal_state, Some("confirmed"));
    for idle in &ticks[1..] {
        assert_eq!(idle.kind, "idle");
        assert_eq!(idle.task_id, None);
        assert_eq!(idle.reason, None);
        assert!(idle.runner.is_none());
    }
    assert_eq!(ticks[1].tick, 2);
    assert_eq!(ticks[2].tick, 3);

    assert_eq!(
        summary,
        ServeSummary {
            contract_version: RUNNER_CONTRACT_VERSION,
            stop_reason: "tick_limit",
            ticks: 3,
            completed: 1,
            waiting: 0,
            failed: 0,
            no_eligible_task: 0,
            idle: 2,
            busy: 0,
            skipped: 0,
            last_task_id: None,
            last_reason: None,
        }
    );
    // The seed is submitted once: no second task creation or provider call.
    assert_eq!(server.request_count(), 2);
    let tasks = orch.database().list_tasks(PROJECT).expect("tasks");
    assert_eq!(tasks.len(), 1);
    assert_eq!(tasks[0].status, TaskStatus::Completed);
    assert_eq!(tasks[0].version, 6);
    assert_eq!(checkpoint_steps(&orch, TASK), vec![1, 2, 3]);
    assert!(
        orch.database()
            .get_task(PROJECT, SERVE_SEED_TASK_ABSENT)
            .is_err()
    );
}

const SERVE_SEED_TASK_ABSENT: &str = "no-such-task";

#[test]
fn restart_resumes_a_crashed_worker_without_task_arguments() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("service.sqlite");
    let root = project_root(dir.path(), Some(REPORT));
    let switch = Arc::new(SwitchClock(AtomicI64::new(1_000)));
    let clock: Arc<dyn Clock> = switch.clone();
    let redactor = Redactor::empty();
    let mut orch = open_orchestrator(&db_path, clock.as_ref());
    crashed_after_confirmed_read(&mut orch, &root, &switch, &redactor);
    switch.set(1_100);
    fs::remove_file(root.join(REPORT_NAME)).expect("remove report");

    let server = FixtureServer::start(vec![FixtureResponse::sse(CITATION_TURN.to_vec())]);
    let base_url = server.base_url();
    let mut request = service_request(&root, &base_url, false, None);
    request.max_ticks = Some(2);
    let read = Arc::new(AtomicBool::new(false));
    let (ticks, summary) = run_loop(
        &mut orch,
        &request,
        &root,
        clock.clone(),
        &redactor,
        Some(read.clone()),
    );

    assert_eq!(ticks.len(), 2);
    assert_eq!(ticks[0].kind, "ran");
    assert_eq!(ticks[0].task_id.as_deref(), Some(TASK));
    let outcome = ticks[0].runner.as_ref().expect("runner outcome");
    assert_eq!(outcome.outcome, "completed");
    assert_eq!(outcome.answer.as_deref(), Some(ANSWER));
    assert_eq!(outcome.provider_turns, 1);
    assert!(!outcome.tool_dispatched);
    assert_eq!(outcome.checkpoints, 1);
    assert_eq!(outcome.checkpoint_version, Some(3));
    assert_eq!(outcome.lease_epoch, Some(3));
    assert_eq!(outcome.journal_state, Some("confirmed"));
    assert_eq!(ticks[1].kind, "idle");
    assert_eq!(summary.stop_reason, "tick_limit");
    assert_eq!(summary.completed, 1);
    assert_eq!(summary.idle, 1);
    assert!(!read.load(Ordering::SeqCst), "report was read again");
    assert_eq!(server.request_count(), 1);
    assert_eq!(checkpoint_steps(&orch, TASK), vec![1, 2, 3]);
    let events = replay_events(&orch, TASK);
    assert_eq!(
        events
            .iter()
            .filter(|(kind, _)| kind == "effect_confirmed")
            .count(),
        1
    );
    let journal = orch
        .database()
        .get_journal(&format!("{PROJECT}:{TASK}:attempt1:read_test_report"))
        .expect("journal");
    assert_eq!(journal.state, JournalState::Confirmed);
}

#[test]
fn queued_task_with_a_durable_goal_checkpoint_is_discovered_without_a_seed() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("service.sqlite");
    let root = project_root(dir.path(), Some(REPORT));
    let fixed = Arc::new(FixedClock::new(1_000));
    let clock: Arc<dyn Clock> = fixed.clone();
    let redactor = Redactor::empty();
    let mut orch = open_orchestrator(&db_path, clock.as_ref());
    create_task(&mut orch, TASK, clock.as_ref(), &redactor);
    save_goal_checkpoint(&mut orch, TASK, GOAL, clock.as_ref(), &redactor);

    let server = FixtureServer::start(vec![FixtureResponse::sse(TOOL_TURN.to_vec())]);
    let base_url = server.base_url();
    let mut request = service_request(&root, &base_url, false, None);
    request.max_ticks = Some(2);
    let (ticks, summary) = run_loop(&mut orch, &request, &root, clock.clone(), &redactor, None);

    assert_eq!(ticks.len(), 2);
    assert_eq!(ticks[0].kind, "ran");
    assert_eq!(ticks[0].task_id.as_deref(), Some(TASK));
    let outcome = ticks[0].runner.as_ref().expect("runner outcome");
    assert_eq!(outcome.outcome, "waiting");
    assert_eq!(outcome.wait_reason.as_deref(), Some("approval"));
    assert_eq!(outcome.checkpoints, 1);
    assert_eq!(outcome.provider_turns, 1);
    assert!(!outcome.tool_dispatched);
    assert_eq!(ticks[1].kind, "idle");
    assert_eq!(summary.stop_reason, "tick_limit");
    assert_eq!(summary.waiting, 1);
    assert_eq!(summary.idle, 1);
    assert_eq!(server.request_count(), 1);
    let task = orch.database().get_task(PROJECT, TASK).expect("task");
    assert_eq!(task.status, TaskStatus::Waiting);
}

#[test]
fn two_queued_tasks_with_durable_goals_are_served_in_insertion_order() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("service.sqlite");
    let root = project_root(dir.path(), Some(REPORT));
    let fixed = Arc::new(FixedClock::new(1_000));
    let clock: Arc<dyn Clock> = fixed.clone();
    let redactor = Redactor::empty();
    let mut orch = open_orchestrator(&db_path, clock.as_ref());
    for task in ["task-1", "task-2"] {
        create_task(&mut orch, task, clock.as_ref(), &redactor);
        save_goal_checkpoint(&mut orch, task, GOAL, clock.as_ref(), &redactor);
    }

    let server = FixtureServer::start(vec![
        FixtureResponse::sse(TOOL_TURN.to_vec()),
        FixtureResponse::sse(CITATION_TURN.to_vec()),
        FixtureResponse::sse(TOOL_TURN.to_vec()),
        FixtureResponse::sse(CITATION_TURN.to_vec()),
    ]);
    let base_url = server.base_url();
    let mut request = service_request(&root, &base_url, true, None);
    request.max_ticks = Some(3);
    let (ticks, summary) = run_loop(&mut orch, &request, &root, clock.clone(), &redactor, None);

    assert_eq!(ticks.len(), 3);
    assert_eq!(ticks[0].task_id.as_deref(), Some("task-1"));
    assert_eq!(
        ticks[0].runner.as_ref().expect("outcome").outcome,
        "completed"
    );
    assert_eq!(ticks[1].task_id.as_deref(), Some("task-2"));
    assert_eq!(
        ticks[1].runner.as_ref().expect("outcome").outcome,
        "completed"
    );
    assert_eq!(ticks[2].kind, "idle");
    assert_eq!(summary.completed, 2);
    assert_eq!(summary.idle, 1);
    assert_eq!(summary.stop_reason, "tick_limit");
    assert_eq!(server.request_count(), 4);
}

#[test]
fn paused_head_never_hides_a_later_queued_task_and_goal_missing_stays_busy_without_write() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("service.sqlite");
    let root = project_root(dir.path(), Some(REPORT));
    let fixed = Arc::new(FixedClock::new(1_000));
    let clock: Arc<dyn Clock> = fixed.clone();
    let redactor = Redactor::empty();
    let mut orch = open_orchestrator(&db_path, clock.as_ref());
    create_task(&mut orch, "task-1", clock.as_ref(), &redactor);
    let task = orch.database().get_task(PROJECT, "task-1").expect("task");
    let draft = CheckpointDraft::minimal(1, GOAL, "paused by owner");
    orch.pause(
        PROJECT,
        "task-1",
        task.version,
        &draft,
        clock.as_ref(),
        &redactor,
    )
    .expect("pause");
    create_task(&mut orch, "task-2", clock.as_ref(), &redactor);
    let before_paused = orch.database().get_task(PROJECT, "task-1").expect("task");
    let before_queued = orch.database().get_task(PROJECT, "task-2").expect("task");
    let events_before = replay_events(&orch, "task-2").len();

    let server = FixtureServer::start(Vec::new());
    let base_url = server.base_url();
    let mut request = service_request(&root, &base_url, false, None);
    request.max_ticks = Some(3);
    let (ticks, summary) = run_loop(&mut orch, &request, &root, clock.clone(), &redactor, None);

    // The paused earlier task is not a candidate, so the later queued head is
    // discovered; it has no durable goal and reports non-fatal busy ticks
    // without any write while the loop keeps polling.
    assert_eq!(ticks.len(), 3);
    for tick in &ticks {
        assert_eq!(tick.kind, "busy");
        assert_eq!(tick.task_id.as_deref(), Some("task-2"));
        assert_eq!(tick.reason.as_deref(), Some("goal_missing"));
        assert!(tick.runner.is_none());
    }
    assert_eq!(summary.stop_reason, "tick_limit");
    assert_eq!(summary.busy, 3);
    assert_eq!(summary.skipped, 0);
    assert_eq!(summary.ticks, 3);
    assert_eq!(summary.last_task_id.as_deref(), Some("task-2"));
    assert_eq!(summary.last_reason.as_deref(), Some("goal_missing"));
    assert_eq!(server.request_count(), 0);
    let after_paused = orch.database().get_task(PROJECT, "task-1").expect("task");
    let after_queued = orch.database().get_task(PROJECT, "task-2").expect("task");
    assert_eq!(after_paused.version, before_paused.version);
    assert_eq!(after_paused.status, TaskStatus::Paused);
    assert_eq!(after_queued.version, before_queued.version);
    assert_eq!(after_queued.status, TaskStatus::Queued);
    assert_eq!(replay_events(&orch, "task-2").len(), events_before);
}

#[test]
fn earliest_crashed_worker_is_resumed_before_a_later_queued_task() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("service.sqlite");
    let root = project_root(dir.path(), Some(REPORT));
    let switch = Arc::new(SwitchClock(AtomicI64::new(1_000)));
    let clock: Arc<dyn Clock> = switch.clone();
    let redactor = Redactor::empty();
    let mut orch = open_orchestrator(&db_path, clock.as_ref());
    crashed_after_confirmed_read(&mut orch, &root, &switch, &redactor);
    create_task(&mut orch, "task-2", clock.as_ref(), &redactor);
    switch.set(1_100);
    fs::remove_file(root.join(REPORT_NAME)).expect("remove report");
    let before_later = orch.database().get_task(PROJECT, "task-2").expect("task");

    let server = FixtureServer::start(vec![FixtureResponse::sse(CITATION_TURN.to_vec())]);
    let base_url = server.base_url();
    let mut request = service_request(&root, &base_url, false, None);
    request.max_ticks = Some(3);
    let (ticks, summary) = run_loop(&mut orch, &request, &root, clock.clone(), &redactor, None);

    assert_eq!(ticks[0].kind, "ran");
    assert_eq!(ticks[0].task_id.as_deref(), Some(TASK));
    assert_eq!(
        ticks[0].runner.as_ref().expect("outcome").outcome,
        "completed"
    );
    // After the crashed head completes, the later queued task is discovered
    // without a durable goal and reports non-fatal busy ticks without writes.
    assert_eq!(ticks.len(), 3);
    assert_eq!(ticks[1].kind, "busy");
    assert_eq!(ticks[1].task_id.as_deref(), Some("task-2"));
    assert_eq!(ticks[1].reason.as_deref(), Some("goal_missing"));
    assert_eq!(ticks[2].kind, "busy");
    assert_eq!(ticks[2].reason.as_deref(), Some("goal_missing"));
    assert_eq!(summary.stop_reason, "tick_limit");
    assert_eq!(summary.completed, 1);
    assert_eq!(summary.busy, 2);
    assert_eq!(summary.skipped, 0);
    assert_eq!(server.request_count(), 1);
    let later = orch.database().get_task(PROJECT, "task-2").expect("task");
    assert_eq!(later.version, before_later.version);
    assert_eq!(later.status, TaskStatus::Queued);
}

#[test]
fn active_lease_on_the_only_candidate_reports_busy_without_any_write() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("service.sqlite");
    let root = project_root(dir.path(), Some(REPORT));
    let switch = Arc::new(SwitchClock(AtomicI64::new(1_000)));
    let clock: Arc<dyn Clock> = switch.clone();
    let redactor = Redactor::empty();
    let mut orch = open_orchestrator(&db_path, clock.as_ref());
    crashed_after_confirmed_read(&mut orch, &root, &switch, &redactor);
    let before = orch.database().get_task(PROJECT, TASK).expect("task");
    let events_before = replay_events(&orch, TASK).len();

    let server = FixtureServer::start(Vec::new());
    let base_url = server.base_url();
    let mut request = service_request(
        &root,
        &base_url,
        true,
        Some(ServeSeed {
            task_id: "seed-task",
            goal: GOAL,
        }),
    );
    request.max_ticks = Some(2);
    let (ticks, summary) = run_loop(&mut orch, &request, &root, clock.clone(), &redactor, None);

    assert_eq!(ticks.len(), 2);
    for tick in &ticks {
        assert_eq!(tick.kind, "busy");
        assert_eq!(tick.task_id.as_deref(), Some(TASK));
        assert_eq!(tick.reason.as_deref(), Some("lease_active"));
        assert!(tick.runner.is_none());
    }
    assert_eq!(summary.stop_reason, "tick_limit");
    assert_eq!(summary.busy, 2);
    assert_eq!(summary.ticks, 2);
    assert_eq!(summary.last_reason.as_deref(), Some("lease_active"));
    assert_eq!(server.request_count(), 0);
    // A pending seed is not submitted while an active-leased candidate exists.
    assert!(orch.database().get_task(PROJECT, "seed-task").is_err());
    let after = orch.database().get_task(PROJECT, TASK).expect("task");
    assert_eq!(after.version, before.version);
    assert_eq!(after.status, TaskStatus::Running);
    assert_eq!(after.lease_epoch, before.lease_epoch);
    assert_eq!(replay_events(&orch, TASK).len(), events_before);
}

#[test]
fn due_retrying_head_is_skipped_and_stops_the_loop_fail_closed() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("service.sqlite");
    let root = project_root(dir.path(), Some(REPORT));
    let fixed = Arc::new(FixedClock::new(1_000));
    let clock: Arc<dyn Clock> = fixed.clone();
    let redactor = Redactor::empty();
    let mut orch = open_orchestrator(&db_path, clock.as_ref());
    create_task(&mut orch, TASK, clock.as_ref(), &redactor);
    let task = orch.database().get_task(PROJECT, TASK).expect("task");
    orch.retry_later(PROJECT, TASK, task.version, None, clock.as_ref(), &redactor)
        .expect("retry later");
    let before = orch.database().get_task(PROJECT, TASK).expect("task");
    assert_eq!(before.status, TaskStatus::Retrying);

    let server = FixtureServer::start(Vec::new());
    let base_url = server.base_url();
    let mut request = service_request(&root, &base_url, true, None);
    request.max_ticks = Some(3);
    let (ticks, summary) = run_loop(&mut orch, &request, &root, clock.clone(), &redactor, None);

    assert_eq!(ticks.len(), 1);
    assert_eq!(ticks[0].kind, "skipped");
    assert_eq!(ticks[0].task_id.as_deref(), Some(TASK));
    assert_eq!(ticks[0].reason.as_deref(), Some("retrying_head"));
    assert_eq!(summary.stop_reason, "head_skipped");
    assert_eq!(summary.skipped, 1);
    assert_eq!(server.request_count(), 0);
    let after = orch.database().get_task(PROJECT, TASK).expect("task");
    assert_eq!(after.version, before.version);
    assert_eq!(after.status, TaskStatus::Retrying);
    assert!(
        orch.database()
            .get_lease(PROJECT, TASK)
            .expect("lease")
            .is_none()
    );
}

#[test]
fn fresh_seed_is_not_submitted_while_a_candidate_exists() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("service.sqlite");
    let root = project_root(dir.path(), Some(REPORT));
    let fixed = Arc::new(FixedClock::new(1_000));
    let clock: Arc<dyn Clock> = fixed.clone();
    let redactor = Redactor::empty();
    let mut orch = open_orchestrator(&db_path, clock.as_ref());
    create_task(&mut orch, "task-1", clock.as_ref(), &redactor);

    let server = FixtureServer::start(Vec::new());
    let base_url = server.base_url();
    let mut request = service_request(
        &root,
        &base_url,
        true,
        Some(ServeSeed {
            task_id: "seed-task",
            goal: GOAL,
        }),
    );
    request.max_ticks = Some(3);
    let (ticks, summary) = run_loop(&mut orch, &request, &root, clock.clone(), &redactor, None);

    assert_eq!(ticks.len(), 3);
    for tick in &ticks {
        assert_eq!(tick.kind, "busy");
        assert_eq!(tick.task_id.as_deref(), Some("task-1"));
        assert_eq!(tick.reason.as_deref(), Some("goal_missing"));
    }
    assert_eq!(summary.stop_reason, "tick_limit");
    assert_eq!(summary.busy, 3);
    assert_eq!(summary.skipped, 0);
    assert!(orch.database().get_task(PROJECT, "seed-task").is_err());
    assert_eq!(server.request_count(), 0);
}

#[test]
fn resume_refusal_is_an_error_tick_with_its_fixed_label_and_stops_the_loop() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("service.sqlite");
    let root = project_root(dir.path(), Some(REPORT));
    let switch = Arc::new(SwitchClock(AtomicI64::new(1_000)));
    let clock: Arc<dyn Clock> = switch.clone();
    let redactor = Redactor::empty();
    let mut orch = open_orchestrator(&db_path, clock.as_ref());
    crashed_after_confirmed_read(&mut orch, &root, &switch, &redactor);
    switch.set(1_100);
    let before = orch.database().get_task(PROJECT, TASK).expect("task");

    let server = FixtureServer::start(Vec::new());
    let base_url = server.base_url();
    // The request binds a different report name than the confirmed receipt.
    let mut request = service_request(&root, &base_url, false, None);
    request.report = "other-report.json";
    request.max_ticks = Some(3);
    let (ticks, summary) = run_loop(&mut orch, &request, &root, clock.clone(), &redactor, None);

    assert_eq!(ticks.len(), 1);
    assert_eq!(ticks[0].kind, "error");
    assert_eq!(ticks[0].task_id.as_deref(), Some(TASK));
    assert_eq!(ticks[0].reason.as_deref(), Some("resume_binding_mismatch"));
    assert!(ticks[0].runner.is_none());
    assert_eq!(summary.stop_reason, "runner_error");
    assert_eq!(
        summary.last_reason.as_deref(),
        Some("resume_binding_mismatch")
    );
    assert_eq!(server.request_count(), 0);
    // The runner reclaimed the expired lease before the read-only resume
    // check (queued, version +1, lease released) and then refused the resume
    // before any claim: no lease epoch bump, no lease row and no provider call.
    let after = orch.database().get_task(PROJECT, TASK).expect("task");
    assert_eq!(after.version, before.version + 1);
    assert_eq!(after.status, TaskStatus::Queued);
    assert_eq!(after.lease_epoch, before.lease_epoch);
    assert!(
        orch.database()
            .get_lease(PROJECT, TASK)
            .expect("lease")
            .is_none()
    );
}

#[test]
fn stop_file_before_the_loop_stops_without_any_tick() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("service.sqlite");
    let root = project_root(dir.path(), Some(REPORT));
    let fixed = Arc::new(FixedClock::new(1_000));
    let clock: Arc<dyn Clock> = fixed.clone();
    let redactor = Redactor::empty();
    let mut orch = open_orchestrator(&db_path, clock.as_ref());
    let stop_file = dir.path().join("stop");
    fs::write(&stop_file, b"stop").expect("stop file");
    let server = FixtureServer::start(Vec::new());
    let base_url = server.base_url();
    let mut request = service_request(
        &root,
        &base_url,
        true,
        Some(ServeSeed {
            task_id: TASK,
            goal: GOAL,
        }),
    );
    request.max_ticks = Some(5);
    request.stop_file = Some(&stop_file);
    let (ticks, summary) = run_loop(&mut orch, &request, &root, clock.clone(), &redactor, None);

    assert!(ticks.is_empty());
    assert_eq!(summary.stop_reason, "stop_requested");
    assert_eq!(summary.ticks, 0);
    assert_eq!(summary.last_task_id, None);
    assert!(
        orch.database()
            .list_tasks(PROJECT)
            .expect("tasks")
            .is_empty()
    );
    assert_eq!(server.request_count(), 0);
}

#[test]
fn stop_file_created_during_the_loop_stops_after_the_current_tick() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("service.sqlite");
    let root = project_root(dir.path(), Some(REPORT));
    let fixed = Arc::new(FixedClock::new(1_000));
    let clock: Arc<dyn Clock> = fixed.clone();
    let redactor = Redactor::empty();
    let mut orch = open_orchestrator(&db_path, clock.as_ref());
    let stop_file = dir.path().join("stop");
    let server = FixtureServer::start(vec![
        FixtureResponse::sse(TOOL_TURN.to_vec()),
        FixtureResponse::sse(CITATION_TURN.to_vec()),
    ]);
    let base_url = server.base_url();
    let mut request = service_request(
        &root,
        &base_url,
        true,
        Some(ServeSeed {
            task_id: TASK,
            goal: GOAL,
        }),
    );
    request.stop_file = Some(&stop_file);
    request.poll_interval_millis = 0;
    let mut ticks = Vec::new();
    let mut sink = |tick: &ServeTick| {
        ticks.push(tick.clone());
        fs::write(&stop_file, b"stop").expect("create stop file in loop");
    };
    let mut factory = || file_job(&root, None);
    let summary = serve_loop(
        &mut orch,
        &request,
        &mut factory,
        clock.clone(),
        &redactor,
        &mut sink,
    )
    .expect("service loop");

    assert_eq!(ticks.len(), 1);
    assert_eq!(ticks[0].kind, "ran");
    assert_eq!(
        ticks[0].runner.as_ref().expect("outcome").outcome,
        "completed"
    );
    assert_eq!(summary.stop_reason, "stop_requested");
    assert_eq!(summary.ticks, 1);
    assert_eq!(summary.completed, 1);
    assert_eq!(server.request_count(), 2);
}

#[test]
fn invalid_service_inputs_fail_before_any_task_or_database_write() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("service.sqlite");
    let root = project_root(dir.path(), Some(REPORT));
    let fixed = Arc::new(FixedClock::new(1_000));
    let clock: Arc<dyn Clock> = fixed.clone();
    let redactor = Redactor::empty();
    let mut orch = open_orchestrator(&db_path, clock.as_ref());
    let server = FixtureServer::start(Vec::new());
    let base_url = server.base_url();
    let empty_stop = PathBuf::new();
    let control_stop = PathBuf::from("bad\nstop");

    let mut cases: Vec<(ServeRequest<'_>, &'static str)> = Vec::new();
    let mut long_poll = service_request(&root, &base_url, true, None);
    long_poll.poll_interval_millis = 60_001;
    cases.push((long_poll, "poll_interval_millis"));
    let mut zero_ticks = service_request(&root, &base_url, true, None);
    zero_ticks.max_ticks = Some(0);
    cases.push((zero_ticks, "max_ticks"));
    let mut empty_stop_file = service_request(&root, &base_url, true, None);
    empty_stop_file.stop_file = Some(&empty_stop);
    cases.push((empty_stop_file, "stop_file"));
    let mut control_stop_file = service_request(&root, &base_url, true, None);
    control_stop_file.stop_file = Some(&control_stop);
    cases.push((control_stop_file, "stop_file"));
    let mut empty_seed_task = service_request(
        &root,
        &base_url,
        true,
        Some(ServeSeed {
            task_id: "",
            goal: GOAL,
        }),
    );
    empty_seed_task.max_ticks = None;
    cases.push((empty_seed_task, "seed"));
    let empty_seed_goal = service_request(
        &root,
        &base_url,
        true,
        Some(ServeSeed {
            task_id: TASK,
            goal: "",
        }),
    );
    cases.push((empty_seed_goal, "seed"));
    let bad_model = service_request(&root, &base_url, true, None);
    let mut bad_model = bad_model;
    bad_model.route.model_id = "bad model";
    cases.push((bad_model, "model_id"));

    for (request, label) in &cases {
        let err = validate_serve_request(request).expect_err("validation refusal");
        assert_eq!(err.label(), *label);
        let tick_err = serve_tick(
            &mut orch,
            request,
            file_job(&root, None),
            clock.clone(),
            &redactor,
            1,
        )
        .expect_err("tick validation refusal");
        assert_eq!(tick_err.label(), *label);
        let loop_err = serve_loop(
            &mut orch,
            request,
            &mut || file_job(&root, None),
            clock.clone(),
            &redactor,
            &mut |_tick: &ServeTick| {},
        )
        .expect_err("loop validation refusal");
        assert_eq!(loop_err.label(), *label);
    }
    assert!(
        orch.database()
            .list_tasks(PROJECT)
            .expect("tasks")
            .is_empty()
    );
    assert_eq!(server.request_count(), 0);
}

#[test]
fn tick_and_summary_dtos_serialize_their_exact_contract_keys() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("service.sqlite");
    let root = project_root(dir.path(), Some(REPORT));
    let fixed = Arc::new(FixedClock::new(1_000));
    let clock: Arc<dyn Clock> = fixed.clone();
    let redactor = Redactor::empty();
    let mut orch = open_orchestrator(&db_path, clock.as_ref());
    let server = FixtureServer::start(vec![
        FixtureResponse::sse(TOOL_TURN.to_vec()),
        FixtureResponse::sse(CITATION_TURN.to_vec()),
    ]);
    let base_url = server.base_url();
    let mut request = service_request(
        &root,
        &base_url,
        true,
        Some(ServeSeed {
            task_id: TASK,
            goal: GOAL,
        }),
    );
    request.max_ticks = Some(2);
    let (ticks, summary) = run_loop(&mut orch, &request, &root, clock.clone(), &redactor, None);

    let ran = serde_json::to_value(&ticks[0]).expect("ran tick json");
    assert_exact_keys(&ran, &TICK_KEYS);
    assert_eq!(ran["contract_version"], RUNNER_CONTRACT_VERSION);
    assert_eq!(ran["tick"], 1);
    assert_eq!(ran["kind"], "ran");
    assert!(ran["runner"].is_object());
    let runner_keys: Vec<&str> = ran["runner"]
        .as_object()
        .expect("runner object")
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(runner_keys.len(), 15);
    assert!(runner_keys.contains(&"answer"));
    assert!(runner_keys.contains(&"tool_dispatched"));

    let idle = serde_json::to_string(&ticks[1]).expect("idle tick json");
    assert_eq!(
        idle,
        format!(
            "{{\"contract_version\":{RUNNER_CONTRACT_VERSION},\"tick\":2,\"kind\":\"idle\",\"task_id\":null,\"reason\":null,\"runner\":null}}"
        )
    );
    let summary_json = serde_json::to_value(&summary).expect("summary json");
    assert_exact_keys(&summary_json, &SUMMARY_KEYS);
    let summary_text = serde_json::to_string(&summary).expect("summary text");
    let mut last = 0usize;
    for key in SUMMARY_KEYS {
        let needle = format!("\"{key}\":");
        let position = summary_text.find(&needle).expect("summary key");
        assert!(position >= last, "summary key {key} out of contract order");
        last = position;
    }
    let tick_text = serde_json::to_string(&ticks[1]).expect("tick text");
    let mut last = 0usize;
    for key in TICK_KEYS {
        let needle = format!("\"{key}\":");
        let position = tick_text.find(&needle).expect("tick key");
        assert!(position >= last, "tick key {key} out of contract order");
        last = position;
    }
    // A validation error is an Err with its fixed label, not an error tick.
    let mut bad = service_request(&root, &base_url, true, None);
    bad.poll_interval_millis = 60_001;
    let err: RunnerError = serve_tick(
        &mut orch,
        &bad,
        file_job(&root, None),
        clock.clone(),
        &redactor,
        9,
    )
    .expect_err("validation error");
    assert!(matches!(
        err,
        RunnerError::InvalidInput("poll_interval_millis")
    ));
}

#[test]
fn completed_task_stays_terminal_and_the_next_loop_idles() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("service.sqlite");
    let root = project_root(dir.path(), Some(REPORT));
    let fixed = Arc::new(FixedClock::new(1_000));
    let clock: Arc<dyn Clock> = fixed.clone();
    let redactor = Redactor::empty();
    let mut orch = open_orchestrator(&db_path, clock.as_ref());
    let server = FixtureServer::start(vec![
        FixtureResponse::sse(TOOL_TURN.to_vec()),
        FixtureResponse::sse(CITATION_TURN.to_vec()),
    ]);
    let base_url = server.base_url();
    let mut request = service_request(
        &root,
        &base_url,
        true,
        Some(ServeSeed {
            task_id: TASK,
            goal: GOAL,
        }),
    );
    request.max_ticks = Some(1);
    let (ticks, _summary) = run_loop(&mut orch, &request, &root, clock.clone(), &redactor, None);
    assert_eq!(
        ticks[0].runner.as_ref().expect("outcome").outcome,
        "completed"
    );
    let task: Task = orch.database().get_task(PROJECT, TASK).expect("task");
    assert_eq!(task.status, TaskStatus::Completed);
    assert_eq!(server.request_count(), 2);

    // A terminal seed task is not re-submitted or re-run: the next loop idles.
    let mut second = service_request(
        &root,
        &base_url,
        true,
        Some(ServeSeed {
            task_id: TASK,
            goal: GOAL,
        }),
    );
    second.max_ticks = Some(1);
    let (ticks, summary) = run_loop(&mut orch, &second, &root, clock, &redactor, None);
    assert_eq!(ticks.len(), 1);
    assert_eq!(ticks[0].kind, "idle");
    assert_eq!(summary.idle, 1);
    assert_eq!(server.request_count(), 2);
}

fn mismatch_turn() -> Vec<u8> {
    String::from_utf8_lossy(CITATION_TURN)
        .replace("27}", "28}")
        .into_bytes()
}

#[test]
fn active_lease_candidate_does_not_hide_a_later_runnable_task() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("service.sqlite");
    let root = project_root(dir.path(), Some(REPORT));
    let switch = Arc::new(SwitchClock(AtomicI64::new(1_000)));
    let clock: Arc<dyn Clock> = switch.clone();
    let redactor = Redactor::empty();
    let mut orch = open_orchestrator(&db_path, clock.as_ref());
    crashed_after_confirmed_read(&mut orch, &root, &switch, &redactor);
    create_task(&mut orch, "task-2", clock.as_ref(), &redactor);
    save_goal_checkpoint(&mut orch, "task-2", GOAL, clock.as_ref(), &redactor);
    let before_busy = orch.database().get_task(PROJECT, TASK).expect("task");

    let server = FixtureServer::start(vec![
        FixtureResponse::sse(TOOL_TURN.to_vec()),
        FixtureResponse::sse(CITATION_TURN.to_vec()),
    ]);
    let base_url = server.base_url();
    let mut request = service_request(&root, &base_url, true, None);
    request.max_ticks = Some(2);
    let (ticks, summary) = run_loop(&mut orch, &request, &root, clock.clone(), &redactor, None);

    // The actively leased crashed candidate does not hide the later runnable
    // task; once that task completes, the sole remaining candidate is busy.
    assert_eq!(ticks.len(), 2);
    assert_eq!(ticks[0].kind, "ran");
    assert_eq!(ticks[0].task_id.as_deref(), Some("task-2"));
    assert_eq!(
        ticks[0].runner.as_ref().expect("outcome").outcome,
        "completed"
    );
    assert_eq!(ticks[1].kind, "busy");
    assert_eq!(ticks[1].task_id.as_deref(), Some(TASK));
    assert_eq!(ticks[1].reason.as_deref(), Some("lease_active"));
    assert_eq!(summary.completed, 1);
    assert_eq!(summary.busy, 1);
    assert_eq!(summary.stop_reason, "tick_limit");
    assert_eq!(server.request_count(), 2);
    let after_busy = orch.database().get_task(PROJECT, TASK).expect("task");
    assert_eq!(after_busy.version, before_busy.version);
    assert_eq!(after_busy.status, TaskStatus::Running);
}

#[test]
fn earlier_busy_candidate_wins_over_a_later_due_retrying_head() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("service.sqlite");
    let root = project_root(dir.path(), Some(REPORT));
    let switch = Arc::new(SwitchClock(AtomicI64::new(1_000)));
    let clock: Arc<dyn Clock> = switch.clone();
    let redactor = Redactor::empty();
    let mut orch = open_orchestrator(&db_path, clock.as_ref());
    crashed_after_confirmed_read(&mut orch, &root, &switch, &redactor);
    create_task(&mut orch, "task-2", clock.as_ref(), &redactor);
    let second = orch.database().get_task(PROJECT, "task-2").expect("task");
    orch.retry_later(
        PROJECT,
        "task-2",
        second.version,
        None,
        clock.as_ref(),
        &redactor,
    )
    .expect("retry later");
    assert!(
        orch.database()
            .peek_claimable_task(PROJECT, 1_000)
            .expect("peek")
            .is_some_and(|task| task.task_id == "task-2")
    );

    let server = FixtureServer::start(Vec::new());
    let base_url = server.base_url();
    let mut request = service_request(&root, &base_url, true, None);
    request.max_ticks = Some(2);
    let (ticks, summary) = run_loop(&mut orch, &request, &root, clock.clone(), &redactor, None);

    // The earlier crashed candidate decides the tick as busy; the later due
    // retrying head does not turn it into a head_skipped stop.
    assert_eq!(ticks.len(), 2);
    for tick in &ticks {
        assert_eq!(tick.kind, "busy");
        assert_eq!(tick.task_id.as_deref(), Some(TASK));
        assert_eq!(tick.reason.as_deref(), Some("lease_active"));
    }
    assert_eq!(summary.busy, 2);
    assert_eq!(summary.skipped, 0);
    assert_eq!(summary.stop_reason, "tick_limit");
    assert_eq!(server.request_count(), 0);
}

#[test]
fn existing_seed_task_without_a_checkpoint_uses_the_seed_goal() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("service.sqlite");
    let root = project_root(dir.path(), Some(REPORT));
    let fixed = Arc::new(FixedClock::new(1_000));
    let clock: Arc<dyn Clock> = fixed.clone();
    let redactor = Redactor::empty();
    let mut orch = open_orchestrator(&db_path, clock.as_ref());
    create_task(&mut orch, TASK, clock.as_ref(), &redactor);

    let server = FixtureServer::start(vec![
        FixtureResponse::sse(TOOL_TURN.to_vec()),
        FixtureResponse::sse(CITATION_TURN.to_vec()),
    ]);
    let base_url = server.base_url();
    let mut request = service_request(
        &root,
        &base_url,
        true,
        Some(ServeSeed {
            task_id: TASK,
            goal: GOAL,
        }),
    );
    request.max_ticks = Some(2);
    let (ticks, summary) = run_loop(&mut orch, &request, &root, clock.clone(), &redactor, None);

    assert_eq!(ticks.len(), 2);
    assert_eq!(ticks[0].kind, "ran");
    let outcome = ticks[0].runner.as_ref().expect("outcome");
    assert_eq!(outcome.outcome, "completed");
    assert_eq!(outcome.answer.as_deref(), Some(ANSWER));
    assert_eq!(outcome.checkpoints, 3);
    assert_eq!(outcome.provider_turns, 2);
    assert_eq!(ticks[1].kind, "idle");
    assert_eq!(summary.completed, 1);
    assert_eq!(summary.stop_reason, "tick_limit");
    assert_eq!(checkpoint_steps(&orch, TASK), vec![1, 2, 3]);
    let task = orch.database().get_task(PROJECT, TASK).expect("task");
    assert_eq!(task.status, TaskStatus::Completed);
}

#[test]
fn failed_runner_outcome_continues_the_loop_and_is_counted() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("service.sqlite");
    let root = project_root(dir.path(), Some(REPORT));
    let fixed = Arc::new(FixedClock::new(1_000));
    let clock: Arc<dyn Clock> = fixed.clone();
    let redactor = Redactor::empty();
    let mut orch = open_orchestrator(&db_path, clock.as_ref());
    let server = FixtureServer::start(vec![
        FixtureResponse::sse(TOOL_TURN.to_vec()),
        FixtureResponse::sse(mismatch_turn()),
    ]);
    let base_url = server.base_url();
    let mut request = service_request(
        &root,
        &base_url,
        true,
        Some(ServeSeed {
            task_id: TASK,
            goal: GOAL,
        }),
    );
    request.max_ticks = Some(2);
    let (ticks, summary) = run_loop(&mut orch, &request, &root, clock.clone(), &redactor, None);

    assert_eq!(ticks.len(), 2);
    assert_eq!(ticks[0].kind, "ran");
    let outcome = ticks[0].runner.as_ref().expect("outcome");
    assert_eq!(outcome.outcome, "failed");
    assert_eq!(outcome.reason.as_deref(), Some("citation_mismatch"));
    assert_eq!(outcome.journal_state, Some("confirmed"));
    // A failed ran tick does not stop the loop; the next tick idles.
    assert_eq!(ticks[1].kind, "idle");
    assert_eq!(summary.failed, 1);
    assert_eq!(summary.idle, 1);
    assert_eq!(summary.completed, 0);
    assert_eq!(summary.stop_reason, "tick_limit");
    assert_eq!(server.request_count(), 2);
    let task = orch.database().get_task(PROJECT, TASK).expect("task");
    assert_eq!(task.status, TaskStatus::Failed);
}

#[test]
fn discovery_error_is_an_error_tick_with_fixed_label_and_stops_the_loop() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("service.sqlite");
    let root = project_root(dir.path(), Some(REPORT));
    let fixed = Arc::new(FixedClock::new(1_000));
    let clock: Arc<dyn Clock> = fixed.clone();
    let redactor = Redactor::empty();
    let mut orch = open_orchestrator(&db_path, clock.as_ref());
    create_task(&mut orch, TASK, clock.as_ref(), &redactor);
    // Force a genuine storage error during discovery by renaming the tasks
    // table out from under the orchestrator connection.
    {
        let conn = rusqlite::Connection::open(&db_path).expect("open db");
        conn.execute("ALTER TABLE tasks RENAME TO tasks_archived", [])
            .expect("rename tasks table");
    }
    let server = FixtureServer::start(Vec::new());
    let base_url = server.base_url();
    let mut request = service_request(&root, &base_url, true, None);
    request.max_ticks = Some(3);
    let (ticks, summary) = run_loop(&mut orch, &request, &root, clock.clone(), &redactor, None);

    assert_eq!(ticks.len(), 1);
    assert_eq!(ticks[0].kind, "error");
    assert_eq!(ticks[0].task_id, None);
    assert_eq!(ticks[0].reason.as_deref(), Some("storage_error"));
    assert!(ticks[0].runner.is_none());
    assert_eq!(summary.stop_reason, "runner_error");
    assert_eq!(summary.ticks, 1);
    assert_eq!(summary.last_reason.as_deref(), Some("storage_error"));
    assert_eq!(server.request_count(), 0);
}

#[test]
fn active_emergency_stop_is_a_busy_tick_that_keeps_polling_without_write() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("service.sqlite");
    let root = project_root(dir.path(), Some(REPORT));
    let fixed = Arc::new(FixedClock::new(1_000));
    let clock: Arc<dyn Clock> = fixed.clone();
    let redactor = Redactor::empty();
    let mut orch = open_orchestrator(&db_path, clock.as_ref());
    create_task(&mut orch, TASK, clock.as_ref(), &redactor);
    let before = orch.database().get_task(PROJECT, TASK).expect("task");
    orch.database_mut()
        .activate_emergency_stop("owner", clock.as_ref())
        .expect("activate emergency stop");
    let server = FixtureServer::start(Vec::new());
    let base_url = server.base_url();
    let mut request = service_request(&root, &base_url, true, None);
    request.max_ticks = Some(3);
    let (ticks, summary) = run_loop(&mut orch, &request, &root, clock.clone(), &redactor, None);

    // The active stop is reported as a non-fatal busy tick: no claim, wake,
    // provider call or write, and the loop keeps polling so the owner can
    // release the stop through the product API.
    assert_eq!(ticks.len(), 3);
    for tick in &ticks {
        assert_eq!(tick.kind, "busy");
        assert_eq!(tick.task_id, None);
        assert_eq!(tick.reason.as_deref(), Some("emergency_stop_active"));
        assert!(tick.runner.is_none());
    }
    assert_eq!(summary.stop_reason, "tick_limit");
    assert_eq!(summary.busy, 3);
    assert_eq!(summary.skipped, 0);
    assert_eq!(summary.ticks, 3);
    assert_eq!(summary.last_task_id, None);
    assert_eq!(
        summary.last_reason.as_deref(),
        Some("emergency_stop_active")
    );
    assert_eq!(server.request_count(), 0);
    let after = orch.database().get_task(PROJECT, TASK).expect("task");
    assert_eq!(after.version, before.version);
    assert_eq!(after.status, TaskStatus::Queued);
}

#[test]
fn crashed_candidate_with_a_missing_lease_is_reclaimed_and_resumed() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("service.sqlite");
    let root = project_root(dir.path(), Some(REPORT));
    let switch = Arc::new(SwitchClock(AtomicI64::new(1_000)));
    let clock: Arc<dyn Clock> = switch.clone();
    let redactor = Redactor::empty();
    let mut orch = open_orchestrator(&db_path, clock.as_ref());
    crashed_after_confirmed_read(&mut orch, &root, &switch, &redactor);
    // Remove the lease row without advancing the clock: the candidate is
    // crashed with a missing (not expired) lease.
    {
        let conn = rusqlite::Connection::open(&db_path).expect("open db");
        conn.execute("DELETE FROM task_leases", [])
            .expect("delete lease");
    }
    assert!(
        orch.database()
            .get_lease(PROJECT, TASK)
            .expect("lease")
            .is_none()
    );
    fs::remove_file(root.join(REPORT_NAME)).expect("remove report");

    let server = FixtureServer::start(vec![FixtureResponse::sse(CITATION_TURN.to_vec())]);
    let base_url = server.base_url();
    let mut request = service_request(&root, &base_url, false, None);
    request.max_ticks = Some(2);
    let (ticks, summary) = run_loop(&mut orch, &request, &root, clock.clone(), &redactor, None);

    assert_eq!(ticks.len(), 2);
    assert_eq!(ticks[0].kind, "ran");
    let outcome = ticks[0].runner.as_ref().expect("outcome");
    assert_eq!(outcome.outcome, "completed");
    assert_eq!(outcome.answer.as_deref(), Some(ANSWER));
    assert_eq!(outcome.provider_turns, 1);
    assert!(!outcome.tool_dispatched);
    assert_eq!(outcome.checkpoints, 1);
    assert_eq!(outcome.lease_epoch, Some(3));
    assert_eq!(ticks[1].kind, "idle");
    assert_eq!(summary.completed, 1);
    assert_eq!(server.request_count(), 1);
}

#[test]
fn stopped_blocked_and_waiting_tasks_never_hide_a_later_runnable_task() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("service.sqlite");
    let root = project_root(dir.path(), Some(REPORT));
    let fixed = Arc::new(FixedClock::new(1_000));
    let clock: Arc<dyn Clock> = fixed.clone();
    let redactor = Redactor::empty();
    let mut orch = open_orchestrator(&db_path, clock.as_ref());
    create_task(&mut orch, "task-1", clock.as_ref(), &redactor);
    let first = orch.database().get_task(PROJECT, "task-1").expect("task");
    orch.stop(
        PROJECT,
        "task-1",
        first.version,
        None,
        clock.as_ref(),
        &redactor,
    )
    .expect("stop");
    create_task(&mut orch, "task-2", clock.as_ref(), &redactor);
    let second = orch.database().get_task(PROJECT, "task-2").expect("task");
    orch.block(
        PROJECT,
        "task-2",
        second.version,
        "runner_error",
        clock.as_ref(),
        &redactor,
    )
    .expect("block");
    create_task(&mut orch, "task-3", clock.as_ref(), &redactor);
    let third = orch.database().get_task(PROJECT, "task-3").expect("task");
    orch.wait(
        &WaitRequest {
            project_id: PROJECT,
            task_id: "task-3",
            expected_version: third.version,
            reason: WaitReason::Approval,
            resume_policy: ResumePolicy::Manual,
            next_eligible_at: None,
        },
        clock.as_ref(),
        &redactor,
    )
    .expect("wait");
    create_task(&mut orch, "task-4", clock.as_ref(), &redactor);
    save_goal_checkpoint(&mut orch, "task-4", GOAL, clock.as_ref(), &redactor);

    let server = FixtureServer::start(vec![
        FixtureResponse::sse(TOOL_TURN.to_vec()),
        FixtureResponse::sse(CITATION_TURN.to_vec()),
    ]);
    let base_url = server.base_url();
    let mut request = service_request(&root, &base_url, true, None);
    request.max_ticks = Some(2);
    let (ticks, summary) = run_loop(&mut orch, &request, &root, clock.clone(), &redactor, None);

    assert_eq!(ticks.len(), 2);
    assert_eq!(ticks[0].kind, "ran");
    assert_eq!(ticks[0].task_id.as_deref(), Some("task-4"));
    assert_eq!(
        ticks[0].runner.as_ref().expect("outcome").outcome,
        "completed"
    );
    assert_eq!(ticks[1].kind, "idle");
    assert_eq!(summary.completed, 1);
    assert_eq!(summary.idle, 1);
    assert_eq!(
        orch.database()
            .get_task(PROJECT, "task-1")
            .expect("task")
            .status,
        TaskStatus::Stopped
    );
    assert_eq!(
        orch.database()
            .get_task(PROJECT, "task-2")
            .expect("task")
            .status,
        TaskStatus::Blocked
    );
    assert_eq!(
        orch.database()
            .get_task(PROJECT, "task-3")
            .expect("task")
            .status,
        TaskStatus::Waiting
    );
    assert_eq!(
        orch.database()
            .get_task(PROJECT, "task-4")
            .expect("task")
            .status,
        TaskStatus::Completed
    );
}

#[test]
fn stop_condition_skips_the_poll_sleep() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("service.sqlite");
    let root = project_root(dir.path(), Some(REPORT));
    let fixed = Arc::new(FixedClock::new(1_000));
    let clock: Arc<dyn Clock> = fixed.clone();
    let redactor = Redactor::empty();
    let mut orch = open_orchestrator(&db_path, clock.as_ref());
    let server = FixtureServer::start(Vec::new());
    let base_url = server.base_url();

    // The tick bound is reached after one idle tick: no 60 s poll sleep.
    let mut request = service_request(&root, &base_url, true, None);
    request.max_ticks = Some(1);
    request.poll_interval_millis = 60_000;
    let start = std::time::Instant::now();
    let (ticks, summary) = run_loop(&mut orch, &request, &root, clock.clone(), &redactor, None);
    assert_eq!(ticks.len(), 1);
    assert_eq!(ticks[0].kind, "idle");
    assert_eq!(summary.stop_reason, "tick_limit");
    assert!(
        start.elapsed() < std::time::Duration::from_secs(5),
        "tick limit slept through the poll interval"
    );

    // A stop file created during the tick is observed without sleeping.
    let stop_file = dir.path().join("stop");
    let mut request = service_request(&root, &base_url, true, None);
    request.stop_file = Some(&stop_file);
    request.poll_interval_millis = 60_000;
    let mut sink_ticks = 0u32;
    let mut sink = |_tick: &ServeTick| {
        sink_ticks += 1;
        fs::write(&stop_file, b"stop").expect("create stop file");
    };
    let mut factory = || file_job(&root, None);
    let start = std::time::Instant::now();
    let summary = serve_loop(
        &mut orch,
        &request,
        &mut factory,
        clock.clone(),
        &redactor,
        &mut sink,
    )
    .expect("service loop");
    assert_eq!(sink_ticks, 1);
    assert_eq!(summary.stop_reason, "stop_requested");
    assert_eq!(summary.ticks, 1);
    assert!(
        start.elapsed() < std::time::Duration::from_secs(5),
        "stop request slept through the poll interval"
    );
}

#[test]
fn stop_file_validation_boundaries() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("service.sqlite");
    let root = project_root(dir.path(), Some(REPORT));
    let fixed = Arc::new(FixedClock::new(1_000));
    let clock: Arc<dyn Clock> = fixed.clone();
    let redactor = Redactor::empty();
    let mut orch = open_orchestrator(&db_path, clock.as_ref());
    let server = FixtureServer::start(Vec::new());
    let base_url = server.base_url();

    let max_path = PathBuf::from("a".repeat(1024));
    let mut request = service_request(&root, &base_url, true, None);
    request.stop_file = Some(&max_path);
    assert!(validate_serve_request(&request).is_ok());
    let too_long = PathBuf::from("a".repeat(1025));
    request.stop_file = Some(&too_long);
    assert_eq!(
        validate_serve_request(&request)
            .expect_err("too long")
            .label(),
        "stop_file"
    );
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStringExt;
        let raw = PathBuf::from(std::ffi::OsString::from_vec(vec![b'f', 0xff]));
        let mut non_utf8 = service_request(&root, &base_url, true, None);
        non_utf8.stop_file = Some(&raw);
        assert_eq!(
            validate_serve_request(&non_utf8)
                .expect_err("non utf8")
                .label(),
            "stop_file"
        );
    }
    let mut bad_stop = service_request(&root, &base_url, true, None);
    bad_stop.stop_file = Some(&too_long);
    let err = serve_tick(
        &mut orch,
        &bad_stop,
        file_job(&root, None),
        clock.clone(),
        &redactor,
        1,
    )
    .expect_err("tick validation");
    assert_eq!(err.label(), "stop_file");
    assert!(
        orch.database()
            .list_tasks(PROJECT)
            .expect("tasks")
            .is_empty()
    );
}

#[test]
fn retained_checkpoint_goal_wins_over_the_seed_goal() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("service.sqlite");
    let root = project_root(dir.path(), Some(REPORT));
    let fixed = Arc::new(FixedClock::new(1_000));
    let clock: Arc<dyn Clock> = fixed.clone();
    let redactor = Redactor::empty();
    let mut orch = open_orchestrator(&db_path, clock.as_ref());
    create_task(&mut orch, TASK, clock.as_ref(), &redactor);
    save_goal_checkpoint(&mut orch, TASK, GOAL, clock.as_ref(), &redactor);

    let server = FixtureServer::start(vec![
        FixtureResponse::sse(TOOL_TURN.to_vec()),
        FixtureResponse::sse(CITATION_TURN.to_vec()),
    ]);
    let base_url = server.base_url();
    let seed_goal = "A different seed goal that must lose to the retained goal.";
    let mut request = service_request(
        &root,
        &base_url,
        true,
        Some(ServeSeed {
            task_id: TASK,
            goal: seed_goal,
        }),
    );
    request.max_ticks = Some(1);
    let (ticks, summary) = run_loop(&mut orch, &request, &root, clock.clone(), &redactor, None);
    assert_eq!(ticks.len(), 1);
    assert_eq!(ticks[0].kind, "ran");
    assert_eq!(
        ticks[0].runner.as_ref().expect("outcome").outcome,
        "completed"
    );
    assert_eq!(summary.completed, 1);
    for checkpoint in orch
        .database()
        .list_checkpoint_history(PROJECT, TASK)
        .expect("history")
    {
        assert_eq!(
            checkpoint.state.get("goal").and_then(Value::as_str),
            Some(GOAL),
            "every checkpoint keeps the retained goal, not the seed goal"
        );
    }
}

#[test]
fn earliest_active_lease_candidate_is_reported_when_several_are_active() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("service.sqlite");
    let root = project_root(dir.path(), Some(REPORT));
    let switch = Arc::new(SwitchClock(AtomicI64::new(1_000)));
    let clock: Arc<dyn Clock> = switch.clone();
    let redactor = Redactor::empty();
    let mut orch = open_orchestrator(&db_path, clock.as_ref());
    crashed_after_confirmed_read(&mut orch, &root, &switch, &redactor);
    create_task(&mut orch, "task-2", clock.as_ref(), &redactor);
    let claimed = orch
        .claim_next(PROJECT, "second-worker", 60, clock.as_ref(), &redactor)
        .expect("claim")
        .expect("claimed");
    assert_eq!(claimed.task.task_id, "task-2");
    assert_eq!(claimed.task.status, TaskStatus::Running);

    let server = FixtureServer::start(Vec::new());
    let base_url = server.base_url();
    let mut request = service_request(&root, &base_url, true, None);
    request.max_ticks = Some(1);
    let (ticks, summary) = run_loop(&mut orch, &request, &root, clock.clone(), &redactor, None);
    assert_eq!(ticks.len(), 1);
    assert_eq!(ticks[0].kind, "busy");
    assert_eq!(ticks[0].task_id.as_deref(), Some(TASK));
    assert_eq!(ticks[0].reason.as_deref(), Some("lease_active"));
    assert_eq!(summary.busy, 1);
    assert_eq!(server.request_count(), 0);
}

#[test]
fn mid_loop_runner_input_refusal_is_an_error_tick_with_summary() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("service.sqlite");
    let root = project_root(dir.path(), Some(REPORT));
    let fixed = Arc::new(FixedClock::new(1_000));
    let clock: Arc<dyn Clock> = fixed.clone();
    let redactor = Redactor::empty();
    let mut orch = open_orchestrator(&db_path, clock.as_ref());
    let server = FixtureServer::start(Vec::new());
    let base_url = server.base_url();
    let remove_root = root.clone();
    // The loop validates while the project root exists; the job factory then
    // removes it before the runner call so run_next_task refuses the input.
    let mut factory = move || {
        let _ = fs::remove_dir_all(&remove_root);
        file_job(&remove_root, None)
    };
    let mut request = service_request(
        &root,
        &base_url,
        true,
        Some(ServeSeed {
            task_id: TASK,
            goal: GOAL,
        }),
    );
    request.max_ticks = Some(2);
    let mut ticks = Vec::new();
    let mut sink = |tick: &ServeTick| ticks.push(tick.clone());
    let summary = serve_loop(
        &mut orch,
        &request,
        &mut factory,
        clock.clone(),
        &redactor,
        &mut sink,
    )
    .expect("loop returns a summary");
    assert_eq!(ticks.len(), 1);
    assert_eq!(ticks[0].kind, "error");
    assert_eq!(ticks[0].task_id.as_deref(), Some(TASK));
    assert_eq!(ticks[0].reason.as_deref(), Some("project_root"));
    assert!(ticks[0].runner.is_none());
    assert_eq!(summary.stop_reason, "runner_error");
    assert_eq!(summary.ticks, 1);
    assert_eq!(summary.last_reason.as_deref(), Some("project_root"));
    assert_eq!(server.request_count(), 0);
    assert!(
        orch.database()
            .list_tasks(PROJECT)
            .expect("tasks")
            .is_empty()
    );
}

#[test]
fn quota_wait_with_known_due_time_is_recorded_auto_and_woken_by_serve_tick() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("service.sqlite");
    let root = project_root(dir.path(), Some(REPORT));
    let switch = Arc::new(SwitchClock(AtomicI64::new(1_000)));
    let clock: Arc<dyn Clock> = switch.clone();
    let redactor = Redactor::empty();
    let mut orch = open_orchestrator(&db_path, clock.as_ref());
    create_task(&mut orch, TASK, clock.as_ref(), &redactor);
    save_goal_checkpoint(&mut orch, TASK, GOAL, clock.as_ref(), &redactor);
    let server = FixtureServer::start(vec![
        FixtureResponse::sse(TOOL_TURN.to_vec()),
        FixtureResponse::json(
            429,
            &json!({"error": {"code": "rate_limit_exceeded", "message": "slow down"}}),
        )
        .with_header("Retry-After", "12"),
        FixtureResponse::sse(CITATION_TURN.to_vec()),
    ]);
    let base_url = server.base_url();
    let request = service_request(&root, &base_url, true, None);

    let first = serve_tick(
        &mut orch,
        &request,
        file_job(&root, None),
        clock.clone(),
        &redactor,
        1,
    )
    .expect("tick 1");
    assert_eq!(first.kind, "ran");
    assert_eq!(first.reason, None);
    let waiting = first.runner.as_ref().expect("outcome");
    assert_eq!(waiting.outcome, "waiting");
    assert_eq!(waiting.wait_reason.as_deref(), Some("quota"));
    assert_eq!(waiting.journal_state, Some("confirmed"));
    assert_eq!(waiting.provider_turns, 2);
    assert_eq!(waiting.checkpoints, 2);
    assert!(waiting.tool_dispatched);
    let waited = orch.database().get_task(PROJECT, TASK).expect("task");
    assert_eq!(waited.status, TaskStatus::Waiting);
    assert_eq!(waited.wait_reason.as_deref(), Some("quota"));
    assert_eq!(waited.resume_policy, ResumePolicy::Auto);
    assert_eq!(waited.next_eligible_at, Some(1_012));

    // Before the due time the waiting task is not a candidate.
    let second = serve_tick(
        &mut orch,
        &request,
        file_job(&root, None),
        clock.clone(),
        &redactor,
        2,
    )
    .expect("tick 2");
    assert_eq!(second.kind, "idle");
    assert_eq!(
        orch.database()
            .get_task(PROJECT, TASK)
            .expect("task")
            .version,
        waited.version
    );

    // The continuation path must not repeat the report read.
    fs::remove_file(root.join(REPORT_NAME)).expect("remove report");
    switch.set(1_012);
    let third = serve_tick(
        &mut orch,
        &request,
        file_job(&root, None),
        clock.clone(),
        &redactor,
        3,
    )
    .expect("tick 3");
    assert_eq!(third.kind, "ran");
    assert_eq!(third.reason.as_deref(), Some("waiting_due"));
    assert_eq!(third.task_id.as_deref(), Some(TASK));
    let resumed = third.runner.as_ref().expect("outcome");
    assert_eq!(resumed.outcome, "completed");
    assert_eq!(resumed.answer.as_deref(), Some(ANSWER));
    assert_eq!(resumed.provider_turns, 1);
    assert_eq!(resumed.checkpoints, 1);
    assert_eq!(resumed.checkpoint_version, Some(4));
    assert_eq!(resumed.journal_state, Some("confirmed"));
    assert!(!resumed.tool_dispatched);
    assert_eq!(
        orch.database()
            .get_task(PROJECT, TASK)
            .expect("task")
            .status,
        TaskStatus::Completed
    );
    assert_eq!(server.request_count(), 3);

    let events = replay_events(&orch, TASK);
    assert_eq!(
        events
            .iter()
            .filter(|(kind, _)| kind == "effect_prepared")
            .count(),
        1
    );
    assert_eq!(
        events
            .iter()
            .filter(|(kind, _)| kind == "effect_dispatched")
            .count(),
        1
    );
    assert_eq!(
        events
            .iter()
            .filter(|(kind, _)| kind == "effect_confirmed")
            .count(),
        1
    );
    assert!(events.iter().any(|(kind, payload)| {
        kind == "task_status_changed"
            && payload["to"] == "waiting"
            && payload["reason"] == "quota"
            && payload["resume_policy"] == "auto"
    }));
    assert!(events.iter().any(|(kind, payload)| {
        kind == "task_status_changed"
            && payload["from"] == "waiting"
            && payload["to"] == "queued"
            && payload["reason"] == "waiting_resumed"
    }));
}

#[test]
fn service_loop_wakes_a_due_quota_wait_and_counts_idle_ticks() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("service.sqlite");
    let root = project_root(dir.path(), Some(REPORT));
    let switch = Arc::new(SwitchClock(AtomicI64::new(1_000)));
    let clock: Arc<dyn Clock> = switch.clone();
    let redactor = Redactor::empty();
    let mut orch = open_orchestrator(&db_path, clock.as_ref());
    create_task(&mut orch, TASK, clock.as_ref(), &redactor);
    save_goal_checkpoint(&mut orch, TASK, GOAL, clock.as_ref(), &redactor);
    let server = FixtureServer::start(vec![
        FixtureResponse::sse(TOOL_TURN.to_vec()),
        FixtureResponse::json(
            429,
            &json!({"error": {"code": "rate_limit_exceeded", "message": "slow down"}}),
        )
        .with_header("Retry-After", "12"),
        FixtureResponse::sse(CITATION_TURN.to_vec()),
    ]);
    let base_url = server.base_url();
    let mut request = service_request(&root, &base_url, true, None);
    request.max_ticks = Some(4);
    let mut ticks = Vec::new();
    let sink_clock = switch.clone();
    let sink_root = root.clone();
    let mut on_tick = |current: &ServeTick| {
        ticks.push(current.clone());
        if current.kind == "idle" {
            sink_clock.set(1_012);
            let _ = fs::remove_file(sink_root.join(REPORT_NAME));
        }
    };
    let mut factory = || file_job(&root, None);
    let summary = serve_loop(
        &mut orch,
        &request,
        &mut factory,
        clock.clone(),
        &redactor,
        &mut on_tick,
    )
    .expect("service loop");

    assert_eq!(ticks.len(), 4);
    assert_eq!(ticks[0].kind, "ran");
    assert_eq!(
        ticks[0].runner.as_ref().expect("outcome").outcome,
        "waiting"
    );
    assert_eq!(ticks[1].kind, "idle");
    assert_eq!(ticks[2].kind, "ran");
    assert_eq!(ticks[2].reason.as_deref(), Some("waiting_due"));
    assert_eq!(
        ticks[2].runner.as_ref().expect("outcome").outcome,
        "completed"
    );
    assert_eq!(ticks[3].kind, "idle");
    assert_eq!(summary.ticks, 4);
    assert_eq!(summary.waiting, 1);
    assert_eq!(summary.completed, 1);
    assert_eq!(summary.idle, 2);
    assert_eq!(summary.stop_reason, "tick_limit");
    assert_eq!(server.request_count(), 3);
}

#[test]
fn due_waiting_task_earlier_in_queue_is_woken_before_a_later_queued_task() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("service.sqlite");
    let root = project_root(dir.path(), Some(REPORT));
    let fixed = Arc::new(FixedClock::new(1_000));
    let clock: Arc<dyn Clock> = fixed.clone();
    let redactor = Redactor::empty();
    let mut orch = open_orchestrator(&db_path, clock.as_ref());
    create_task(&mut orch, "task-1", clock.as_ref(), &redactor);
    save_goal_checkpoint(&mut orch, "task-1", GOAL, clock.as_ref(), &redactor);
    set_waiting(
        &mut orch,
        "task-1",
        WaitReason::Quota,
        ResumePolicy::Auto,
        None,
        clock.as_ref(),
        &redactor,
    );
    create_task(&mut orch, "task-2", clock.as_ref(), &redactor);
    save_goal_checkpoint(&mut orch, "task-2", GOAL, clock.as_ref(), &redactor);
    let server = FixtureServer::start(vec![
        FixtureResponse::sse(TOOL_TURN.to_vec()),
        FixtureResponse::sse(CITATION_TURN.to_vec()),
        FixtureResponse::sse(TOOL_TURN.to_vec()),
        FixtureResponse::sse(CITATION_TURN.to_vec()),
    ]);
    let base_url = server.base_url();
    let mut request = service_request(&root, &base_url, true, None);
    request.max_ticks = Some(2);
    let (ticks, summary) = run_loop(&mut orch, &request, &root, clock.clone(), &redactor, None);

    assert_eq!(ticks.len(), 2);
    assert_eq!(ticks[0].task_id.as_deref(), Some("task-1"));
    assert_eq!(ticks[0].reason.as_deref(), Some("waiting_due"));
    assert_eq!(
        ticks[0].runner.as_ref().expect("outcome").outcome,
        "completed"
    );
    assert_eq!(ticks[1].task_id.as_deref(), Some("task-2"));
    assert_eq!(ticks[1].reason, None);
    assert_eq!(
        ticks[1].runner.as_ref().expect("outcome").outcome,
        "completed"
    );
    assert_eq!(summary.completed, 2);
}

#[test]
fn earlier_queued_candidate_runs_before_a_later_due_waiting_task() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("service.sqlite");
    let root = project_root(dir.path(), Some(REPORT));
    let fixed = Arc::new(FixedClock::new(1_000));
    let clock: Arc<dyn Clock> = fixed.clone();
    let redactor = Redactor::empty();
    let mut orch = open_orchestrator(&db_path, clock.as_ref());
    create_task(&mut orch, "task-1", clock.as_ref(), &redactor);
    save_goal_checkpoint(&mut orch, "task-1", GOAL, clock.as_ref(), &redactor);
    create_task(&mut orch, "task-2", clock.as_ref(), &redactor);
    save_goal_checkpoint(&mut orch, "task-2", GOAL, clock.as_ref(), &redactor);
    set_waiting(
        &mut orch,
        "task-2",
        WaitReason::Quota,
        ResumePolicy::Auto,
        None,
        clock.as_ref(),
        &redactor,
    );
    let server = FixtureServer::start(vec![
        FixtureResponse::sse(TOOL_TURN.to_vec()),
        FixtureResponse::sse(CITATION_TURN.to_vec()),
        FixtureResponse::sse(TOOL_TURN.to_vec()),
        FixtureResponse::sse(CITATION_TURN.to_vec()),
    ]);
    let base_url = server.base_url();
    let mut request = service_request(&root, &base_url, true, None);
    request.max_ticks = Some(2);
    let (ticks, _) = run_loop(&mut orch, &request, &root, clock.clone(), &redactor, None);

    assert_eq!(ticks.len(), 2);
    assert_eq!(ticks[0].task_id.as_deref(), Some("task-1"));
    assert_eq!(ticks[0].reason, None);
    assert_eq!(
        ticks[0].runner.as_ref().expect("outcome").outcome,
        "completed"
    );
    assert_eq!(ticks[1].task_id.as_deref(), Some("task-2"));
    assert_eq!(ticks[1].reason.as_deref(), Some("waiting_due"));
    assert_eq!(
        ticks[1].runner.as_ref().expect("outcome").outcome,
        "completed"
    );
}

#[test]
fn future_due_and_manual_waiting_tasks_never_hide_a_later_runnable_task() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("service.sqlite");
    let root = project_root(dir.path(), Some(REPORT));
    let fixed = Arc::new(FixedClock::new(1_000));
    let clock: Arc<dyn Clock> = fixed.clone();
    let redactor = Redactor::empty();
    let mut orch = open_orchestrator(&db_path, clock.as_ref());
    create_task(&mut orch, "task-1", clock.as_ref(), &redactor);
    save_goal_checkpoint(&mut orch, "task-1", GOAL, clock.as_ref(), &redactor);
    let future = set_waiting(
        &mut orch,
        "task-1",
        WaitReason::Quota,
        ResumePolicy::Auto,
        Some(2_000),
        clock.as_ref(),
        &redactor,
    );
    create_task(&mut orch, "task-2", clock.as_ref(), &redactor);
    save_goal_checkpoint(&mut orch, "task-2", GOAL, clock.as_ref(), &redactor);
    let manual = wait_task_manual(&mut orch, "task-2", clock.as_ref(), &redactor);
    create_task(&mut orch, "task-3", clock.as_ref(), &redactor);
    save_goal_checkpoint(&mut orch, "task-3", GOAL, clock.as_ref(), &redactor);
    let server = FixtureServer::start(vec![
        FixtureResponse::sse(TOOL_TURN.to_vec()),
        FixtureResponse::sse(CITATION_TURN.to_vec()),
    ]);
    let base_url = server.base_url();
    let mut request = service_request(&root, &base_url, true, None);
    request.max_ticks = Some(2);
    let (ticks, summary) = run_loop(&mut orch, &request, &root, clock.clone(), &redactor, None);

    assert_eq!(ticks.len(), 2);
    assert_eq!(ticks[0].task_id.as_deref(), Some("task-3"));
    assert_eq!(ticks[0].reason, None);
    assert_eq!(ticks[1].kind, "idle");
    assert_eq!(
        orch.database()
            .get_task(PROJECT, "task-1")
            .expect("task")
            .version,
        future.version
    );
    assert_eq!(
        orch.database()
            .get_task(PROJECT, "task-2")
            .expect("task")
            .version,
        manual.version
    );
    assert_eq!(summary.completed, 1);
}

fn wait_task_manual(
    orch: &mut Orchestrator,
    task: &str,
    clock: &dyn Clock,
    redactor: &Redactor,
) -> Task {
    let current = orch.database().get_task(PROJECT, task).expect("task");
    orch.wait(
        &WaitRequest {
            project_id: PROJECT,
            task_id: task,
            expected_version: current.version,
            reason: WaitReason::Approval,
            resume_policy: ResumePolicy::Manual,
            next_eligible_at: None,
        },
        clock,
        redactor,
    )
    .expect("wait")
}

#[test]
fn due_waiting_candidate_without_a_retained_goal_stays_busy_without_write() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("service.sqlite");
    let root = project_root(dir.path(), Some(REPORT));
    let fixed = Arc::new(FixedClock::new(1_000));
    let clock: Arc<dyn Clock> = fixed.clone();
    let redactor = Redactor::empty();
    let mut orch = open_orchestrator(&db_path, clock.as_ref());
    create_task(&mut orch, "task-1", clock.as_ref(), &redactor);
    let waiting = set_waiting(
        &mut orch,
        "task-1",
        WaitReason::Quota,
        ResumePolicy::Auto,
        None,
        clock.as_ref(),
        &redactor,
    );
    let server = FixtureServer::start(Vec::new());
    let base_url = server.base_url();
    let mut request = service_request(&root, &base_url, true, None);
    request.max_ticks = Some(2);
    let (ticks, summary) = run_loop(&mut orch, &request, &root, clock.clone(), &redactor, None);

    assert_eq!(ticks.len(), 2);
    for tick in &ticks {
        assert_eq!(tick.kind, "busy");
        assert_eq!(tick.task_id.as_deref(), Some("task-1"));
        assert_eq!(tick.reason.as_deref(), Some("goal_missing"));
    }
    assert_eq!(summary.stop_reason, "tick_limit");
    assert_eq!(summary.busy, 2);
    assert_eq!(summary.skipped, 0);
    let stored = orch.database().get_task(PROJECT, "task-1").expect("task");
    assert_eq!(stored.status, TaskStatus::Waiting);
    assert_eq!(stored.version, waiting.version);
    assert_eq!(server.request_count(), 0);
}

#[test]
fn due_waiting_candidate_blocks_seed_submission() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("service.sqlite");
    let root = project_root(dir.path(), Some(REPORT));
    let fixed = Arc::new(FixedClock::new(1_000));
    let clock: Arc<dyn Clock> = fixed.clone();
    let redactor = Redactor::empty();
    let mut orch = open_orchestrator(&db_path, clock.as_ref());
    create_task(&mut orch, "task-1", clock.as_ref(), &redactor);
    save_goal_checkpoint(&mut orch, "task-1", GOAL, clock.as_ref(), &redactor);
    set_waiting(
        &mut orch,
        "task-1",
        WaitReason::Quota,
        ResumePolicy::Auto,
        None,
        clock.as_ref(),
        &redactor,
    );
    let server = FixtureServer::start(vec![
        FixtureResponse::sse(TOOL_TURN.to_vec()),
        FixtureResponse::sse(CITATION_TURN.to_vec()),
    ]);
    let base_url = server.base_url();
    let mut request = service_request(
        &root,
        &base_url,
        true,
        Some(ServeSeed {
            task_id: "seed-task",
            goal: GOAL,
        }),
    );
    request.max_ticks = Some(1);
    let (ticks, _) = run_loop(&mut orch, &request, &root, clock.clone(), &redactor, None);

    assert_eq!(ticks.len(), 1);
    assert_eq!(ticks[0].task_id.as_deref(), Some("task-1"));
    assert_eq!(ticks[0].reason.as_deref(), Some("waiting_due"));
    assert!(
        orch.database().get_task(PROJECT, "seed-task").is_err(),
        "seed was submitted while a due waiting candidate existed"
    );
}

#[test]
fn due_waiting_task_refused_by_trusted_facts_is_skipped_and_blocked() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("service.sqlite");
    let root = project_root(dir.path(), Some(REPORT));
    let fixed = Arc::new(FixedClock::new(1_000));
    let clock: Arc<dyn Clock> = fixed.clone();
    let redactor = Redactor::empty();
    let mut orch = open_orchestrator(&db_path, clock.as_ref());
    create_task(&mut orch, "task-1", clock.as_ref(), &redactor);
    save_goal_checkpoint(&mut orch, "task-1", GOAL, clock.as_ref(), &redactor);
    let waiting = set_waiting(
        &mut orch,
        "task-1",
        WaitReason::Quota,
        ResumePolicy::Auto,
        None,
        clock.as_ref(),
        &redactor,
    );
    let server = FixtureServer::start(Vec::new());
    let base_url = server.base_url();
    let mut request = service_request(&root, &base_url, true, None);
    request.max_ticks = Some(2);
    let mut facts = TaskRevalidation::all_clear();
    facts.provider_available = false;
    request.waiting_revalidation = Some(facts);
    let (ticks, summary) = run_loop(&mut orch, &request, &root, clock.clone(), &redactor, None);

    assert_eq!(ticks.len(), 2);
    assert_eq!(ticks[1].kind, "idle");
    assert_eq!(ticks[0].kind, "skipped");
    assert_eq!(ticks[0].reason.as_deref(), Some("provider_unavailable"));
    assert_eq!(summary.stop_reason, "tick_limit");
    assert_eq!(summary.skipped, 1);
    assert_eq!(summary.idle, 1);
    let stored = orch.database().get_task(PROJECT, "task-1").expect("task");
    assert_eq!(stored.status, TaskStatus::Blocked);
    assert_eq!(stored.wait_reason.as_deref(), Some("provider_unavailable"));
    assert_eq!(stored.version, waiting.version + 1);
    assert_eq!(server.request_count(), 0);
}

#[test]
fn due_waiting_task_without_trusted_facts_is_refused_as_revalidation_missing() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("service.sqlite");
    let root = project_root(dir.path(), Some(REPORT));
    let fixed = Arc::new(FixedClock::new(1_000));
    let clock: Arc<dyn Clock> = fixed.clone();
    let redactor = Redactor::empty();
    let mut orch = open_orchestrator(&db_path, clock.as_ref());
    create_task(&mut orch, "task-1", clock.as_ref(), &redactor);
    save_goal_checkpoint(&mut orch, "task-1", GOAL, clock.as_ref(), &redactor);
    set_waiting(
        &mut orch,
        "task-1",
        WaitReason::Quota,
        ResumePolicy::Auto,
        None,
        clock.as_ref(),
        &redactor,
    );
    let server = FixtureServer::start(Vec::new());
    let base_url = server.base_url();
    let mut request = service_request(&root, &base_url, true, None);
    request.waiting_revalidation = None;
    let tick = serve_tick(
        &mut orch,
        &request,
        file_job(&root, None),
        clock.clone(),
        &redactor,
        1,
    )
    .expect("tick");

    assert_eq!(tick.kind, "skipped");
    assert_eq!(tick.reason.as_deref(), Some("revalidation_missing"));
    let stored = orch.database().get_task(PROJECT, "task-1").expect("task");
    assert_eq!(stored.status, TaskStatus::Blocked);
    assert_eq!(stored.wait_reason.as_deref(), Some("revalidation_missing"));
    assert_eq!(server.request_count(), 0);
}

#[test]
fn active_lease_candidate_does_not_hide_a_later_due_waiting_task() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("service.sqlite");
    let root = project_root(dir.path(), Some(REPORT));
    let fixed = Arc::new(FixedClock::new(1_000));
    let clock: Arc<dyn Clock> = fixed.clone();
    let redactor = Redactor::empty();
    let mut orch = open_orchestrator(&db_path, clock.as_ref());
    create_task(&mut orch, "task-1", clock.as_ref(), &redactor);
    save_goal_checkpoint(&mut orch, "task-1", GOAL, clock.as_ref(), &redactor);
    orch.claim_next(PROJECT, "worker", 30, clock.as_ref(), &redactor)
        .expect("claim")
        .expect("claimed");
    create_task(&mut orch, "task-2", clock.as_ref(), &redactor);
    save_goal_checkpoint(&mut orch, "task-2", GOAL, clock.as_ref(), &redactor);
    set_waiting(
        &mut orch,
        "task-2",
        WaitReason::Quota,
        ResumePolicy::Auto,
        None,
        clock.as_ref(),
        &redactor,
    );
    let server = FixtureServer::start(vec![
        FixtureResponse::sse(TOOL_TURN.to_vec()),
        FixtureResponse::sse(CITATION_TURN.to_vec()),
    ]);
    let base_url = server.base_url();
    let mut request = service_request(&root, &base_url, true, None);
    request.max_ticks = Some(2);
    let (ticks, _) = run_loop(&mut orch, &request, &root, clock.clone(), &redactor, None);

    assert_eq!(ticks.len(), 2);
    assert_eq!(ticks[0].task_id.as_deref(), Some("task-2"));
    assert_eq!(ticks[0].reason.as_deref(), Some("waiting_due"));
    assert_eq!(
        ticks[0].runner.as_ref().expect("outcome").outcome,
        "completed"
    );
    assert_eq!(ticks[1].kind, "busy");
    assert_eq!(ticks[1].task_id.as_deref(), Some("task-1"));
    assert_eq!(ticks[1].reason.as_deref(), Some("lease_active"));
}

#[test]
fn crashed_candidate_with_expired_lease_runs_before_a_later_due_waiting_task() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("service.sqlite");
    let root = project_root(dir.path(), Some(REPORT));
    let switch = Arc::new(SwitchClock(AtomicI64::new(1_000)));
    let clock: Arc<dyn Clock> = switch.clone();
    let redactor = Redactor::empty();
    let mut orch = open_orchestrator(&db_path, clock.as_ref());
    create_task(&mut orch, "task-1", clock.as_ref(), &redactor);
    save_goal_checkpoint(&mut orch, "task-1", GOAL, clock.as_ref(), &redactor);
    orch.claim_next(PROJECT, "worker", 10, clock.as_ref(), &redactor)
        .expect("claim")
        .expect("claimed");
    create_task(&mut orch, "task-2", clock.as_ref(), &redactor);
    save_goal_checkpoint(&mut orch, "task-2", GOAL, clock.as_ref(), &redactor);
    set_waiting(
        &mut orch,
        "task-2",
        WaitReason::Quota,
        ResumePolicy::Auto,
        None,
        clock.as_ref(),
        &redactor,
    );
    switch.set(1_020);
    let server = FixtureServer::start(vec![
        FixtureResponse::sse(TOOL_TURN.to_vec()),
        FixtureResponse::sse(CITATION_TURN.to_vec()),
        FixtureResponse::sse(TOOL_TURN.to_vec()),
        FixtureResponse::sse(CITATION_TURN.to_vec()),
    ]);
    let base_url = server.base_url();
    let mut request = service_request(&root, &base_url, true, None);
    request.max_ticks = Some(2);
    let (ticks, summary) = run_loop(&mut orch, &request, &root, clock.clone(), &redactor, None);

    assert_eq!(ticks.len(), 2);
    assert_eq!(ticks[0].task_id.as_deref(), Some("task-1"));
    assert_eq!(ticks[0].reason, None);
    assert_eq!(
        ticks[0].runner.as_ref().expect("outcome").outcome,
        "completed"
    );
    assert_eq!(ticks[1].task_id.as_deref(), Some("task-2"));
    assert_eq!(ticks[1].reason.as_deref(), Some("waiting_due"));
    assert_eq!(
        ticks[1].runner.as_ref().expect("outcome").outcome,
        "completed"
    );
    assert_eq!(summary.completed, 2);
}

struct StoreClock(Arc<dyn Clock>);

impl Clock for StoreClock {
    fn now_unix_seconds(&self) -> i64 {
        self.0.now_unix_seconds()
    }
}

#[test]
fn shared_approval_store_reuses_the_scope_record_and_consumes_one_decision() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("shared-approval.sqlite");
    let root = project_root(dir.path(), Some(REPORT));
    let fixed = Arc::new(FixedClock::new(1_000));
    let clock: Arc<dyn Clock> = fixed.clone();
    let redactor = Redactor::empty();
    let mut orch = open_orchestrator(&db_path, clock.as_ref());
    create_task(&mut orch, TASK, clock.as_ref(), &redactor);
    save_goal_checkpoint(&mut orch, TASK, GOAL, clock.as_ref(), &redactor);

    let server = FixtureServer::start(vec![
        FixtureResponse::sse(TOOL_TURN.to_vec()),
        FixtureResponse::sse(TOOL_TURN.to_vec()),
        FixtureResponse::sse(TOOL_TURN.to_vec()),
        FixtureResponse::sse(CITATION_TURN.to_vec()),
        FixtureResponse::sse(TOOL_TURN.to_vec()),
        FixtureResponse::sse(TOOL_TURN.to_vec()),
        FixtureResponse::sse(TOOL_TURN.to_vec()),
        FixtureResponse::sse(TOOL_TURN.to_vec()),
    ]);
    let base_url = server.base_url();
    let store = ApprovalStore::new(Box::new(StoreClock(clock.clone())));
    let mut request = service_request(&root, &base_url, false, None);
    request.approvals = Some(&store);
    request.max_ticks = Some(1);

    // First tick reaches the approval gate and waits with one pending request.
    let (ticks, _) = run_loop(&mut orch, &request, &root, clock.clone(), &redactor, None);
    assert_eq!(ticks.len(), 1);
    let outcome = ticks[0].runner.as_ref().expect("runner outcome");
    assert_eq!(outcome.outcome, "waiting");
    assert_eq!(outcome.wait_reason.as_deref(), Some("approval"));
    assert!(!outcome.tool_dispatched);
    let pending = store.list_pending();
    assert_eq!(pending.len(), 1);
    let approval_id = pending[0].id.clone();
    assert_eq!(pending[0].scope.task_id, TASK);
    assert_eq!(pending[0].scope.operation, "read_test_report");

    // Resuming while still pending reuses the same request (no duplicate).
    let task = orch.database().get_task(PROJECT, TASK).expect("task");
    orch.database_mut()
        .resume_task(PROJECT, TASK, task.version, clock.as_ref(), &redactor)
        .expect("resume pending");
    let (ticks, _) = run_loop(&mut orch, &request, &root, clock.clone(), &redactor, None);
    let outcome = ticks[0].runner.as_ref().expect("runner outcome");
    assert_eq!(outcome.outcome, "waiting");
    assert_eq!(outcome.wait_reason.as_deref(), Some("approval"));
    let pending = store.list_pending();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].id, approval_id);

    // Owner approval on the shared record is consumed exactly once on resume.
    let scope = pending[0].scope.clone();
    let principal = reject_model_authority("owner").expect("owner");
    let proof = OwnerProof::from_authenticated_session(&principal, "test-owner", 1_000);
    store
        .approve(&approval_id, &scope, "owner", Some(&proof))
        .expect("approve");
    let task = orch.database().get_task(PROJECT, TASK).expect("task");
    orch.database_mut()
        .resume_task(PROJECT, TASK, task.version, clock.as_ref(), &redactor)
        .expect("resume approved");
    let (ticks, _) = run_loop(&mut orch, &request, &root, clock.clone(), &redactor, None);
    let outcome = ticks[0].runner.as_ref().expect("runner outcome");
    assert_eq!(outcome.outcome, "completed", "outcome: {outcome:?}");
    assert_eq!(outcome.answer.as_deref(), Some(ANSWER));
    assert!(outcome.tool_dispatched);
    assert_eq!(outcome.journal_state, Some("confirmed"));
    assert_eq!(store.list_pending().len(), 0);
    assert!(matches!(
        store.get(&approval_id).unwrap().status,
        ApprovalStatus::Consumed { .. }
    ));
    assert_eq!(
        replay_events(&orch, TASK)
            .iter()
            .filter(|(kind, _)| kind == "effect_confirmed")
            .count(),
        1
    );

    // A second task is denied: resume fails without a new pending request and
    // without dispatching the report read.
    create_task(&mut orch, "task-deny", clock.as_ref(), &redactor);
    save_goal_checkpoint(&mut orch, "task-deny", GOAL, clock.as_ref(), &redactor);
    let (ticks, _) = run_loop(&mut orch, &request, &root, clock.clone(), &redactor, None);
    let outcome = ticks[0].runner.as_ref().expect("runner outcome");
    assert_eq!(outcome.outcome, "waiting");
    let pending = store.list_pending();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].scope.task_id, "task-deny");
    let deny_id = pending[0].id.clone();
    store.deny(&deny_id).expect("deny");
    let task = orch
        .database()
        .get_task(PROJECT, "task-deny")
        .expect("task");
    orch.database_mut()
        .resume_task(
            PROJECT,
            "task-deny",
            task.version,
            clock.as_ref(),
            &redactor,
        )
        .expect("resume denied");
    let (ticks, _) = run_loop(&mut orch, &request, &root, clock.clone(), &redactor, None);
    let outcome = ticks[0].runner.as_ref().expect("runner outcome");
    assert_eq!(outcome.outcome, "failed");
    assert_eq!(outcome.reason.as_deref(), Some("approval_invalid"));
    assert!(!outcome.tool_dispatched);
    assert_eq!(store.list_pending().len(), 0);
    assert!(matches!(
        store.get(&deny_id).unwrap().status,
        ApprovalStatus::Denied { .. }
    ));
    assert_eq!(
        replay_events(&orch, "task-deny")
            .iter()
            .filter(|(kind, _)| kind == "effect_confirmed")
            .count(),
        0
    );
    // A record already consumed by an earlier dispatch fails on resume with
    // approval_consumed, no new pending request and no dispatch.
    create_task(&mut orch, "task-consumed", clock.as_ref(), &redactor);
    save_goal_checkpoint(&mut orch, "task-consumed", GOAL, clock.as_ref(), &redactor);
    let (ticks, _) = run_loop(&mut orch, &request, &root, clock.clone(), &redactor, None);
    let outcome = ticks[0].runner.as_ref().expect("runner outcome");
    assert_eq!(outcome.outcome, "waiting");
    let pending = store.list_pending();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].scope.task_id, "task-consumed");
    let consumed_id = pending[0].id.clone();
    let consumed_scope = pending[0].scope.clone();
    store
        .approve(&consumed_id, &consumed_scope, "owner", Some(&proof))
        .expect("approve consumed fixture");
    assert!(matches!(
        store.revalidate(&consumed_id, &consumed_scope),
        Ok(ApprovalOutcome::Approved { .. })
    ));
    let task = orch
        .database()
        .get_task(PROJECT, "task-consumed")
        .expect("task");
    orch.database_mut()
        .resume_task(
            PROJECT,
            "task-consumed",
            task.version,
            clock.as_ref(),
            &redactor,
        )
        .expect("resume consumed");
    let (ticks, _) = run_loop(&mut orch, &request, &root, clock.clone(), &redactor, None);
    let outcome = ticks[0].runner.as_ref().expect("runner outcome");
    assert_eq!(outcome.outcome, "failed");
    assert_eq!(outcome.reason.as_deref(), Some("approval_consumed"));
    assert!(!outcome.tool_dispatched);
    assert_eq!(store.list_pending().len(), 0);
    assert!(matches!(
        store.get(&consumed_id).unwrap().status,
        ApprovalStatus::Consumed { .. }
    ));
    assert_eq!(
        replay_events(&orch, "task-consumed")
            .iter()
            .filter(|(kind, _)| kind == "effect_confirmed")
            .count(),
        0
    );
    assert_eq!(server.request_count(), 8);
}

/// Runs one opt-out tick so the seed task waits for its read approval in the
/// shared durable store; returns the store and the pending record.
fn waiting_for_read_approval(
    orch: &mut Orchestrator,
    db_path: &Path,
    root: &Path,
    request: &ServeRequest<'_>,
    switch: &Arc<SwitchClock>,
) -> Approval {
    let store = request.approvals.expect("shared approvals");
    store
        .attach_durable(db_path, Redactor::empty())
        .expect("durable approvals");
    let clock: Arc<dyn Clock> = switch.clone();
    let first = serve_tick(
        orch,
        request,
        file_job(root, None),
        clock,
        &Redactor::empty(),
        1,
    )
    .expect("waiting tick");
    assert_eq!(first.runner.expect("runner").outcome, "waiting");
    let mut pending = store.try_list_pending().expect("pending");
    assert_eq!(pending.len(), 1);
    pending.remove(0)
}

fn owner_approves(store: &ApprovalStore, approval: &Approval) {
    store
        .approve(&approval.id, &approval.scope, "owner", None)
        .expect("approve");
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Decision {
    Approve,
    Pending,
    Deny,
    Expired,
    OtherScope,
    ApproveThenStop,
    ApproveThenStopReleasedAndSelected,
    ApproveThenPause,
    ApproveThenCancel,
    /// Another producer's approval wait: its checkpoint is not the runner's.
    ApproveForeignWait,
    ApproveThenBreakStore,
}

/// Returns the second tick and the task afterwards.
fn tick_after_decision(decision: Decision) -> (ServeTick, Task, usize) {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("service.sqlite");
    let root = project_root(dir.path(), Some(REPORT));
    let switch = Arc::new(SwitchClock(AtomicI64::new(1_000)));
    let clock: Arc<dyn Clock> = switch.clone();
    let redactor = Redactor::empty();
    let mut orch = open_orchestrator(&db_path, clock.as_ref());
    let store = ApprovalStore::new(Box::new(SharedClock(switch.clone())));
    let server = FixtureServer::start(vec![
        FixtureResponse::sse(TOOL_TURN.to_vec()),
        FixtureResponse::sse(TOOL_TURN.to_vec()),
        FixtureResponse::sse(CITATION_TURN.to_vec()),
    ]);
    let base_url = server.base_url();
    let mut request = service_request(
        &root,
        &base_url,
        false,
        Some(ServeSeed {
            task_id: TASK,
            goal: GOAL,
        }),
    );
    request.approvals = Some(&store);
    let approval = waiting_for_read_approval(&mut orch, &db_path, &root, &request, &switch);
    switch.set(1_001);
    let version = |orch: &Orchestrator| orch.database().get_task(PROJECT, TASK).unwrap().version;
    match decision {
        Decision::Approve => owner_approves(&store, &approval),
        Decision::Pending => {}
        Decision::Deny => store.deny(&approval.id).expect("deny"),
        Decision::Expired => {
            let id = store
                .submit(approval.scope.clone(), Some(1_010), true)
                .expect("expiring request");
            store
                .approve(&id, &approval.scope, "owner", None)
                .expect("approve");
            switch.set(1_010);
        }
        Decision::OtherScope => {
            let mut scope = approval.scope.clone();
            scope.target.push_str("-other");
            let id = store.submit(scope.clone(), None, true).expect("other");
            store.approve(&id, &scope, "owner", None).expect("approve");
        }
        Decision::ApproveThenStop => {
            owner_approves(&store, &approval);
            orch.database_mut()
                .activate_emergency_stop("owner", clock.as_ref())
                .expect("stop");
        }
        Decision::ApproveThenStopReleasedAndSelected => {
            owner_approves(&store, &approval);
            let state = orch
                .database_mut()
                .activate_emergency_stop("owner", clock.as_ref())
                .expect("stop");
            switch.set(1_002);
            orch.database_mut()
                .release_emergency_stop(
                    "owner",
                    state.state.version,
                    &[EmergencyTaskRef {
                        project_id: PROJECT.into(),
                        task_id: TASK.into(),
                    }],
                    clock.as_ref(),
                )
                .expect("release");
        }
        Decision::ApproveThenPause => {
            owner_approves(&store, &approval);
            let current = version(&orch);
            orch.database_mut()
                .pause_task(PROJECT, TASK, current, clock.as_ref(), &redactor)
                .expect("pause");
        }
        Decision::ApproveThenCancel => {
            owner_approves(&store, &approval);
            let current = version(&orch);
            orch.cancel(PROJECT, TASK, current, clock.as_ref(), &redactor)
                .expect("cancel");
        }
        Decision::ApproveForeignWait => {
            owner_approves(&store, &approval);
            save_goal_checkpoint(&mut orch, TASK, "other work", clock.as_ref(), &redactor);
            let draft = CheckpointDraft::minimal(2, GOAL, "wait for the workflow approval");
            orch.checkpoint(PROJECT, TASK, &draft, clock.as_ref(), &redactor)
                .expect("foreign checkpoint");
        }
        Decision::ApproveThenBreakStore => {
            owner_approves(&store, &approval);
            rusqlite::Connection::open(&db_path)
                .expect("open")
                .execute_batch("DROP TABLE approvals;")
                .expect("break approval store");
        }
    }
    let second = serve_tick(
        &mut orch,
        &request,
        file_job(&root, None),
        clock.clone(),
        &redactor,
        2,
    )
    .expect("second tick");
    let task = orch.database().get_task(PROJECT, TASK).expect("task");
    (second, task, server.request_count())
}

#[test]
fn granted_read_approval_resumes_the_waiting_task_without_a_manual_resume() {
    let (tick, task, requests) = tick_after_decision(Decision::Approve);
    assert_eq!(tick.kind, "ran");
    assert_eq!(tick.reason.as_deref(), Some("approval_granted"));
    assert_eq!(tick.runner.expect("runner").outcome, "completed");
    assert_eq!(task.status, TaskStatus::Completed);
    assert_eq!(requests, 3);
}

#[test]
fn anything_but_a_live_grant_of_the_exact_scope_leaves_the_task_alone() {
    for (decision, status) in [
        (Decision::Pending, TaskStatus::Waiting),
        (Decision::Deny, TaskStatus::Waiting),
        (Decision::Expired, TaskStatus::Waiting),
        (Decision::OtherScope, TaskStatus::Waiting),
        (Decision::ApproveThenStop, TaskStatus::Waiting),
        (
            Decision::ApproveThenStopReleasedAndSelected,
            TaskStatus::Waiting,
        ),
        (Decision::ApproveThenPause, TaskStatus::Paused),
        (Decision::ApproveThenCancel, TaskStatus::Cancelled),
        (Decision::ApproveForeignWait, TaskStatus::Waiting),
        (Decision::ApproveThenBreakStore, TaskStatus::Waiting),
    ] {
        let (tick, task, requests) = tick_after_decision(decision);
        assert!(!matches!(tick.kind, "ran" | "error"), "{decision:?}");
        assert_eq!(task.status, status, "{decision:?}");
        assert_eq!(requests, 1, "{decision:?}");
    }
}
