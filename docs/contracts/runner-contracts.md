# Runner contract — WP05 headless task runner and service loop

| Field | Value |
|---|---|
| Contract | `RUNNER_CONTRACT_VERSION = 34` |
| SQLite schema | 37 |
| Owner | WP05 ([package brief](../packages/WP05-orchestrator.md)) |
| Latest change | Version 33, 2026-12-26, [ADR 0168](../adr/0168-wp05-cancel-in-flight-provider-call.md): cancel an in-flight provider call on a task control or emergency stop |
| History | [Version changelog](changelog/runner-contracts.md), [slice evidence](../packages/evidence/WP05-orchestrator-slices.md#runner-contract-verification-and-version-record) |
| Document format | [ADR 0116](../adr/0116-contract-document-format.md) |

This document and its topic files state the current runner contract only. Per-version history lives in the changelog, the ADRs and the slice evidence; a new slice updates the affected section and adds one changelog row instead of appending a new section. The `contract_version` in the runner outcome, service tick, summary and product API ready line is `RUNNER_CONTRACT_VERSION`.

## Scope

This contract covers the WP05 headless single-task runner (`impkeeper_orchestrator::runner`, `impkeeper run`), the headless service loop (`impkeeper_orchestrator::service`, `impkeeper serve`) and the read-only claim-head peek `Database::peek_claimable_task` in `impkeeper-storage`. It composes the existing [runtime](runtime-contracts.md), [provider](provider-contracts.md), [security](security-contracts.md) and [orchestrator](orchestrator-contracts.md) contracts on one migrated SQLite database.

The runner and service use explicit OpenAI-compatible routes configured by the host.

- Plain HTTP supports synthetic fixture credentials or WP02 broker credentials and explicit WP03 consent on loopback only.
- A host may opt into brokered HTTPS on literal `127.0.0.1` (no failover) or into a configured production HTTPS route (`BrokerHttps`) whose host-supplied route endpoints may use DNS hostnames, IP literals, an optional port and a path prefix; production HTTPS routes may also be failover targets.
- `impkeeper run` and `impkeeper serve` keep their plain loopback fixture mode by default (`--base-url`/`--model`/`--model-version`), and can select the production HTTPS broker route from an operator provider route file (`--provider-route`) with a vault unlock source, durable grants and a capability registry (ADR 0112).
- `impkeeper serve` can optionally expose the WP13 product API over an explicit plain-HTTP loopback boundary: read-only by default, or with the write/control routes behind `--api-write` (see [Product-API exposure](runner-service-contracts.md#product-api-exposure-optional)).
- With `--api-tls-cert` and `--api-tls-key` it binds the same product surface over an explicit LAN TLS WP02 remote boundary instead (ADR 0111), and with `--api-write` the write-capable service attaches its durable SQLite-backed approval store over the same migrated database (ADR 0118).
- A version-2 provider route file adds operator failover routes to `run` and `serve` (ADR 0126, see [CLI operator failover route](runner-failover-contracts.md#cli-operator-failover-route)).
- With `--api-unix-socket <PATH>` it binds the same product surface on the owner-only Unix-domain socket mode, and with `--api-reverse-proxy`, `--api-trusted-proxy <IP>` and `--api-allowed-host <HOST>` on the loopback plain-HTTP reverse-proxy boundary with forwarded headers trusted only from the listed proxy peers (ADR 0129).
- The `impkeeper enrollment` command group issues, retrieves and reissues the same token file format used by `--api-enrollment-token-file` (ADR 0130).
- The `impkeeper certificate generate` self-signed LAN TLS helper and the optional durable service enrollment-token store with its admin status/reissue routes are available (ADR 0131, ADR 0132).
- Operator vault and provider-consent seeding commands for route files are provided (ADR 0139, see [Vault and provider-consent seeding commands](runner-operator-contracts.md#vault-and-provider-consent-seeding-commands)).

## Topic index

| Document | Topics |
|---|---|
| This document | [API and inputs](#api-and-inputs), [Durable execution order](#durable-execution-order), [Outcome mapping](#outcome-mapping), [Service loop](#service-loop), [`impkeeper run` command](#impkeeper-run-command), [`impkeeper serve` command](#impkeeper-serve-command), [Cross-package integration](#cross-package-integration), [Non-goals and carried forward](#non-goals-and-carried-forward) |
| [Provider credentials and routes](runner-provider-contracts.md) | [Provider credential and consent boundary](runner-provider-contracts.md#provider-credential-and-consent-boundary), [Brokered loopback HTTPS](runner-provider-contracts.md#brokered-loopback-https), [Production HTTPS route](runner-provider-contracts.md#production-https-route), [CLI operator provider route file](runner-provider-contracts.md#cli-operator-provider-route-file), [Project isolation and canary proof](runner-provider-contracts.md#project-isolation-and-canary-proof) |
| [Failover, quota wake and quota injection](runner-failover-contracts.md) | [Runner quota-failure failover](runner-failover-contracts.md#runner-quota-failure-failover), [CLI operator failover route](runner-failover-contracts.md#cli-operator-failover-route), [Service quota-wait wake](runner-failover-contracts.md#service-quota-wait-wake), [Quota-wait primary-route retry](runner-failover-contracts.md#quota-wait-primary-route-retry), [Bounded quota-wake retry](runner-failover-contracts.md#bounded-quota-wake-retry), [Documented live quota injection at the adapter boundary](runner-failover-contracts.md#documented-live-quota-injection-at-the-adapter-boundary) |
| [Tool loop, safe points and usage evidence](runner-execution-contracts.md) | [Provider-compatible tool turn](runner-execution-contracts.md#provider-compatible-tool-turn), [Report worker citation verification](runner-execution-contracts.md#report-worker-citation-verification), [Runner dispatch authority safe points](runner-execution-contracts.md#runner-dispatch-authority-safe-points), [Lease-fenced continuation dispatch and wait mutation](runner-execution-contracts.md#lease-fenced-continuation-dispatch-and-wait-mutation), [Task controls during an invocation](runner-execution-contracts.md#task-controls-during-an-invocation), [Provider token usage evidence](runner-execution-contracts.md#provider-token-usage-evidence) |
| [Service product API, transports and web UI](runner-service-contracts.md) | [Product-API exposure (optional)](runner-service-contracts.md#product-api-exposure-optional), [Service write-capable product API](runner-service-contracts.md#service-write-capable-product-api), [Service shared approval source](runner-service-contracts.md#service-shared-approval-source), [Service durable approval store](runner-service-contracts.md#service-durable-approval-store), [Service LAN TLS product API](runner-service-contracts.md#service-lan-tls-product-api), [Service Unix-socket and reverse-proxy modes](runner-service-contracts.md#service-unix-socket-and-reverse-proxy-modes), [Web UI hosting](runner-service-contracts.md#web-ui-hosting) |
| [Operator commands](runner-operator-contracts.md) | [Enrollment-token command](runner-operator-contracts.md#enrollment-token-command), [Certificate-generation command and durable enrollment-token store](runner-operator-contracts.md#certificate-generation-command-and-durable-enrollment-token-store), [Vault and provider-consent seeding commands](runner-operator-contracts.md#vault-and-provider-consent-seeding-commands), [Operator extension commands](runner-operator-contracts.md#operator-extension-commands) |

## API and inputs

- `run_next_task(orch, request, job, clock, redactor)` returns `Result<RunnerOutcome, RunnerError>`. `clock` is an `Arc<dyn Clock>` shared with the approval store; `redactor` is the trusted payload redactor; `job` is a WP04 `ToolJob` supplied by the caller (the CLI supplies a process-isolated `impkeeper-report-worker` job, tests may supply an in-process job). The job is consumed only by a fresh phase-A report read; a resumed invocation never runs it.
- `Orchestrator::resume_waiting_task(project_id, task_id, check: Option<&TaskRevalidation>, authority: Option<&RecoveryAuthority<'_>>, clock, redactor)` returns `Result<WaitingResume, OrchestratorError>` and is the single-task waiting wake-up used by the service loop; it shares the restart-recovery waiting branch through one internal helper.
  - `WaitingResume` is `Requeued(Task)` (task `queued`, `task_status_changed` reason `waiting_resumed`, version +1) or `Refused { task, label }` (the task after any persisted block and the fixed label).
  - Guard order and fixed labels: schema mismatch error (`schema_mismatch`);
  - durable emergency stop active (`emergency_stop_active`, no mutation);
  - halted task not released (`emergency_stop_not_released`, no mutation);
  - an uncertain journal on a non-reconciling task (`require_reconciliation` then `reconciliation_required`);
  - a stagnation recovery block (`stagnation_detected`/`stagnation_escalated`, no mutation);
  - a non-`waiting` task (`not_waiting`, no mutation);
  - `ResumePolicy::Manual` (`waiting_<reason>`, no mutation);
  - a future `next_eligible_at` (`waiting_not_due`, no mutation);
  - required delegation join block (`delegation_interrupted_required`/`delegation_required_failed`, persisted block);
  - an open conflict without a pending promotion (`conflict_review_required`, persisted block);
  - missing trusted facts (`revalidation_missing`, persisted block);
  - an approval or credential wait without an authority context (`authority_missing`, persisted block);
  - trusted-fact refusals `deadline_expired`, `budget_exhausted`, an authority refusal, `provider_unavailable` and `dependency_unmet` (persisted block, in that order);
  - journal reconciliation through a no-read-back receiver that never dispatches (`ReadBack::Unavailable`, so an unconfirmed dispatched read is marked uncertain with `read_back_unavailable` and reported `reconciliation_required`, zero dispatch);
  - a missing checkpoint (`missing_checkpoint`, persisted block);
  - otherwise `requeue_waiting`.
  - Persisted blocks use the existing `block_task` transition and fixed reason.
- Bounded inputs (`RunnerRequest`): `project_id`, `task_id` and `owner` are runner tokens (`[A-Za-z0-9_-]`, non-empty, max 64 bytes; `project_id` also matches the runtime tool-target charset);
  - `goal` is non-empty, at most 512 non-control characters;
  - `project_root` must canonicalize to an existing directory whose basename equals `project_id`, with a UTF-8 path of at most 1024 bytes without control characters;
  - `report` is a relative `/`-separated name (max 160 bytes, no empty, `.` or `..` segment, no leading `/`, bytes `[A-Za-z0-9_.-]`);
  - `lease_seconds` is 1–3600;
  - `tool_deadline_seconds` when set is greater than 0;
  - the plain HTTP route base URL is `http://` with a loopback host (`127.0.0.1`, `localhost` or `[::1]`) and a non-zero port, at most 128 bytes, containing only `[A-Za-z0-9:/._\-\[\]~]` (no userinfo, query, fragment, backslash or whitespace);
  - `model_id` and `model_version` are non-empty, at most 128 bytes, without control characters or whitespace;
  - `max_output_tokens` when set is greater than 0;
  - `provider_auth` is `RunnerProviderAuth::LoopbackFixture`, `RunnerProviderAuth::Broker { broker, gate, account_id, credential_ref }`, `RunnerProviderAuth::BrokerLoopbackTls { broker, gate, account_id, credential_ref, transport }` or `RunnerProviderAuth::BrokerHttps { broker, gate, account_id, credential_ref, transport }`;
  - the brokered modes’ `account_id` and `credential_ref` are runner tokens (`[A-Za-z0-9_-]`, 1..=64 bytes);
  - in `BrokerHttps` mode the route base URL follows the [production HTTPS endpoint rule](runner-provider-contracts.md#production-https-route) instead of the loopback rule;
  - the worst-case journal key length is checked at validation time.
- Validation labels are fixed: `project_id`, `task_id`, `owner`, `goal`, `project_root`, `report`, `lease_seconds`, `tool_deadline_seconds`, `base_url`, `model_id`, `model_version`, `max_output_tokens`, `provider_auth`, `idem_key`. `validate_request` performs all checks without creating, claiming or writing anything; every invalid input fails before any task creation, claim, provider call or tool I/O.
- Resume refusal labels are fixed `RunnerError` labels: `resume_binding_mismatch`, `resume_checkpoint_missing`, `resume_goal_mismatch`. `task_not_queued` remains the label for an existing task in a non-terminal state that is neither claimable nor a crashed-worker state.
- Redaction is fail-closed before any write and before any durable record: a redactor that changes or refuses the goal JSON fails with `redaction_failed` before the task is created; a redactor that changes or refuses the report receipt fails the report-read hook with `redaction_failed` before the checkpoint or confirmation; a redactor that changes or refuses the formatted answer fails the task with `redaction_failed` and emits no answer.

## Durable execution order

1. **Task preparation and targeted recovery (single task, read-only until the claim):**
   - When the task is absent it is created with `Database::create_task` (host submission).
   - A terminal task yields outcome `no_eligible_task` without claiming or calling the provider.
   - A `queued` task proceeds to the phase resolution below.
   - A `running`, `planning` or `verifying` task is treated as a possibly crashed worker: when its lease is still active (`expires_at > now`) the invocation returns outcome `failed` with reason `lease_active`, the observed status, task version and read-effect journal state and writes nothing, claims nothing and calls no provider or tool. Otherwise the expired or missing lease is reclaimed with `reclaim_stale_lease` (the task returns to `queued` on the same attempt, version +1, `task_status_changed` reason `stale_lease_reclaimed`) and the invocation continues.
   - A `reconciling` task returns outcome `failed` with reason `reconciliation_required`, status `reconciling`, the persisted `wait_reason`, task version and journal state and writes nothing. Every other non-terminal state (`draft`, `paused`, `stopped`, `blocked`, `waiting`, `waiting-for-approval`, `waiting-for-quota`, `retrying`) returns the `task_not_queued` error and is never auto-resumed.
2. **Phase resolution** from the read-effect journal row of the task's current attempt (`{project}:{task}:attempt{attempt}:read_test_report`), before any claim:
   - `confirmed` or `reconciled`: resume. The effect payload `project` and `report` must equal the request values and the receipt must carry a `report` object that parses as the validated citation, otherwise `resume_binding_mismatch`. The latest checkpoint must have a `progress` list containing `report_read` and `citation_verified`, otherwise `resume_checkpoint_missing`. Its `goal` must equal the request goal, otherwise `resume_goal_mismatch`. Step 2 resolves to **Continue**, step 3 resolves to **Finalize**; any other step is `resume_checkpoint_missing`.
   - `dispatched`: the unconfirmed effect has no authoritative read-back source. The invocation resolves to **ReconcileUnconfirmed**: it claims the task and then, under that claim, marks the effect uncertain with `mark_effect_uncertain` and the fixed reason `read_back_unavailable`, returning outcome `failed`, reason `reconciliation_required`, status `reconciling`, `wait_reason` `reconciliation_required`, journal state `uncertain`, the claim lease epoch and task version, with no provider turn, tool activity or checkpoint.
   - `uncertain`: the task is persisted `reconciling` through `require_reconciliation` when it is not already, and the same `reconciliation_required` outcome is returned with no claim, provider or tool activity.
   - `rejected` or `compensated`: outcome `failed` with reason `journal_conflict` and the observed state; no writes.
   - `prepared`: the stored payload `project` and `report` must equal the request values, otherwise `resume_binding_mismatch`; a matching prepared row resolves to **Fresh** (the gate reuses it under the same idempotency key). Absent: **Fresh**.
3. **Claim:** `claim_next` claims the project FIFO head with the owner and lease epoch; the attempt is not changed by a reclaim. When no eligible task exists the outcome is `no_eligible_task`. When the claimed head differs from the requested task, the claimed head is blocked with reason `queue_head_mismatch` (releasing its lease) and the invocation returns outcome `failed` with reason `queue_head_mismatch` before any provider or tool call; the requested task is untouched. No claim follows a refused resume (`resume_*` error, `lease_active`); the `dispatched`-unconfirmed path claims before returning `reconciliation_required` and performs no provider turn, tool dispatch or checkpoint. The `queue_head_mismatch` path claims the wrong head and blocks it as described above.
4. **Phase A — durable verified report read (Fresh only):**
   - Save the initial goal checkpoint (`step = 1`, goal, next step `read the bound test report and verify the citation`).
   - Bind one one-time `ApprovalScope` for `read_test_report`: `project_id`, `task_id`, tool and operation `read_test_report`, target `{project}:{report}`, parameters `{"project": project, "project_root": canonical_project_root, "report": report}`, empty credential scope, `R0Observe`. It is submitted pending; only an invocation with `approve_read = true` (the CLI default; `--ask-read` sets it to false) approves it with `reject_model_authority("owner")` and an owner `ReauthProof` from session `headless-owner-session`.
   - Run one provider turn through the `openai_compatible` adapter with the loopback-only `FixtureHttpTransport`, the synthetic fixture credential source (`loopback-fixture-key` / `loopback-fixture-only`), the fixed loopback consent gate and streaming-plus-tools capabilities.
     - Each provider turn is one provider call; a provider error event or client error maps to a fixed label (`credential`, `credential_unavailable`, `consent_required`, `experimental_opt_in_required`, `provider_policy_denied`, `pinned_model_mismatch`, `unsupported_feature`, `invalid_request`, `transport_denied`, `adapter_error`, `credential_denied`) and is never retried or routed elsewhere.
   - The WP04 loop evaluates WP02 policy and the approval binding, then the cancellation check.
     - Immediately before the report worker the dispatch gate renews the lease with `heartbeat` (a stale, missing or expired lease fails with `lease_lost`), prepares the journal effect (`NewEffect` with idempotency key and effect id `{project}:{task}:attempt{attempt}:read_test_report`, payload `{"project": ..., "report": ...}`; failures label `journal_prepare_failed`) and atomically claims dispatch with `try_mark_dispatched` (a non-claiming caller fails with `journal_conflict`; other failures label `journal_dispatch_failed`).
     - A pending approval or policy denial stops before the gate and leaves no journal row.
     - The gate also checks the journal payload `{"project": ..., "report": ...}` against the redactor (`redaction_failed`) before `prepare_effect`, so a rewritten payload never reaches the journal.
     - No report I/O occurs without a valid lease and a claimed journal row.
   - After the sandboxed report worker returns the bound report and the runtime parses it as the validated citation, the `report_read` hook runs once and, in this order: re-fences the lease with `heartbeat` (failure `lease_lost`), checks the exact receipt `{"report": {"test": ..., "file": ..., "line": ...}}` against the redactor (failure `redaction_failed`), saves the step-2 checkpoint (`step = 2`, progress `report_read` and `citation_verified`, verification `citation_verified`, external effect `read_test_report`, next step `answer from the verified report citation`; failure `checkpoint_failed`) and confirms the effect with `confirm_effect` (failure `journal_confirm_failed`).
     - A hook failure writes nothing further and returns outcome `failed` with that fixed label, the observed status, `journal_state = dispatched` and `tool_dispatched = true`; the effect stays unconfirmed for the recovery path.
5. **Phase B — continuation provider turn:**
   - Fresh: the WP04 loop continues in the same invocation with the replayed assistant tool call and the tool message built from the verified citation. Continue: the runner calls `run_report_continuation` with the goal message only and the runtime adds the instructions and the tool exchange from the retained citation; Finalize: no provider turn runs.
   - The continuation answer must be non-empty and cite the same report citation.
     - The runner checks the formatted answer against the redactor (failure `redaction_failed`), re-fences the lease with `heartbeat`, saves the step-3 completion checkpoint (`step = 3`, progress `report_read` and `citation_verified`, verification `citation_verified`, external effect `read_test_report`, next step `complete`) and finishes `completed` with lease proof.
     - Fresh claims, checkpoints and finish produce task versions claim 2, step-1 3, step-2 4, step-3 5 and finish 6.
     - Finalize saves no checkpoint and calls no provider.
   - A Continue or Finalize invocation binds no approval, writes no journal row and performs no report I/O; `tool_dispatched = false` and the job is not run.
   - A resume that is interrupted again follows the same recovery rules on the next invocation: a killed continuation leaves the task `running` with its confirmed receipt and step-2 checkpoint; a killed finish after the step-3 checkpoint leaves the completion checkpoint for Finalize.

## Outcome mapping

`RunnerOutcome` serializes exactly these keys in order: `contract_version`, `project_id`, `task_id`, `outcome`, `status`, `reason`, `wait_reason`, `answer`, `task_version`, `lease_epoch`, `checkpoints`, `checkpoint_version`, `journal_state`, `provider_turns`, `tool_dispatched`.

- `contract_version` is the runner contract version of the field table above.
- When the documented quota injection fires ([quota injection](runner-failover-contracts.md#documented-live-quota-injection-at-the-adapter-boundary)), two additive keys follow `tool_dispatched`: `injected_quota` (`true`) and `injected_quota_request` (`N`); both are absent for every run where no injection fires.
- `outcome` is one of `completed`, `waiting`, `failed`, `no_eligible_task`.
- `checkpoints` and `checkpoint_version` report the checkpoints saved or retained by this invocation.
- Fixed labels never include free-form text.

- **Completed:** `answer` is the verified answer text, `journal_state = confirmed`. A fresh completion reports `checkpoints = 3`, `checkpoint_version = 3`, `provider_turns = 2`, `tool_dispatched = true`, task version 6 and lease epoch 1. A Continue completion reports `checkpoints = 1`, `checkpoint_version = 3`, `provider_turns = 1`, `tool_dispatched = false`. A Finalize completion reports `checkpoints = 0`, `checkpoint_version` = the retained completion checkpoint version, `provider_turns = 0`, `tool_dispatched = false`.
- **Waiting:** runtime `Waiting` on approval or credential becomes `mark_waiting` with `ResumePolicy::Manual`, wait reason `approval` or `credential` (no next eligible time); a provider rate-limit/quota response becomes wait reason `quota` with `next_eligible_at` from the provider reset time or retry-after, and auth expiry/revocation becomes `credential`.
  - A quota wait with a known `next_eligible_at` strictly in the future (`> now`) is recorded with `ResumePolicy::Auto`; a quota wait with no known due time or a due time at or before `now` and every approval, credential or input wait stay `ResumePolicy::Manual`; the service loop requeues an approval wait once its approval is [granted](runner-service-contracts.md#service-shared-approval-source).
  - A wait before dispatch leaves no journal row; a provider wait in the continuation leaves the confirmed effect confirmed and the task `waiting` with its `wait_reason` and the confirmed journal state, so a later resume continues from the confirmed citation.
- **Failed:** policy or approval denials before dispatch (`cross_project`, `project_policy_denied`, `approval_invalid`, `approval_consumed`, `approval_required`), gate failures before dispatch (`lease_lost`, `redaction_failed`, `journal_prepare_failed`, `journal_conflict`, `journal_dispatch_failed`), provider failures, invalid streams, missing evidence, `report_unavailable` and tool timeouts before confirmation finish `failed` with the fixed reason label; a dispatched effect that is not confirmed is marked uncertain through `mark_effect_uncertain`, which sets the task to status `reconciling` with wait reason `reconciliation_required` and journal state `uncertain`, with no failed finish.
  - After a confirmed read, continuation failures (citation mismatch, invalid stream, missing evidence, cancellation, provider failure, answer redaction refusal) finish `failed` with their fixed label and leave the effect confirmed.
  - A resume refusal reports outcome `failed` with reason `lease_active` or `reconciliation_required`, or returns the fixed `resume_*` error label.
- **Finish lease failures:** when `finish` fails with `stale_lease` or `lease_expired` the task is left untouched; outcome is `failed` with that label when no earlier reason exists, `status` reflects the observed task state.
- `RunnerError::label()` returns the fixed error labels (`task_not_queued`, `redaction_failed`, resume refusal labels, `approval_error`, storage labels, or the winning input label). An unexpected error after the claim and before a persisted outcome blocks the claimed task with reason `runner_error` (releasing its lease) instead of leaving it running. A `queue_head_mismatch` block failure propagates as an error instead of reporting the mismatch outcome.

## Service loop

- `serve_tick(orch, request, job, clock, redactor, tick_index)` returns `Result<ServeTick, RunnerError>`; `serve_loop(orch, request, job_factory, clock, redactor, on_tick)` returns `Result<ServeSummary, RunnerError>`; `validate_serve_request(request)` performs all input checks without writing. `clock` is an `Arc<dyn Clock>`; `job_factory` is a `&mut dyn FnMut() -> ToolJob` called once per tick (only a fresh phase-A read consumes the job); `on_tick` is a `&mut dyn FnMut(&ServeTick)` called after every recorded tick.
- Bounded inputs (`ServeRequest`): the `RunnerRequest` fields (`project_id`, `project_root`, `report`, `owner`, `lease_seconds`, `tool_deadline_seconds`, `approve_read` and the `RunnerRoute`), an optional seed `ServeSeed { task_id, goal }`, `poll_interval_millis` 0..=60_000, optional `max_ticks` >= 1, an optional `stop_file` path (valid UTF-8, 1..=1024 bytes, no control characters) and `waiting_revalidation: Option<TaskRevalidation>` (trusted facts for a due waiting wake-up; `None` refuses every wake with `revalidation_missing`).
  - Validation labels are fixed `poll_interval_millis`, `max_ticks`, `stop_file` and `seed` (a seed with an empty task id or empty goal is refused as a pair before the generic runner labels), then the unchanged `RunnerRequest` labels; every invalid input fails before any task creation, claim, provider call, tool I/O or database open in the CLI.
- Read-only queue discovery: the tick reads the claimable head with `Database::peek_claimable_task(project_id, now)` — the same guard SQL (`task_leases`, uncertain journal, required started delegation slots, open write conflicts, halted emergency-stop tasks, escalated stagnation stops), the same emergency-stop refusal, `project_id` token validation and `ORDER BY rowid ASC LIMIT 1` as `claim_next_task`, selected through one shared internal helper — and the project's tasks in insertion order (`Database::list_tasks`).
  - The earliest task in insertion order that is the claimable head, a crashed-worker task (`planning`, `running` or `verifying`) or a due-waiting task decides the tick: a `waiting` or `waiting-for-quota` task with `resume_policy = auto` and `next_eligible_at` absent or `<= now` is a due-waiting candidate; a queued claimable head or a crashed candidate with an expired or missing lease (`expires_at <= now`) is runnable; a due-waiting candidate is runnable and, like a crashed candidate with an expired lease, is not hidden by an earlier busy crashed candidate; a due `retrying` claimable head is not runnable and yields `skipped` with reason `retrying_head` only when it is the earliest candidate; a crashed candidate with an active lease is not runnable, is remembered as the busy candidate and never hides a later runnable candidate.
  - When no later runnable candidate exists the tick is `busy` with reason `lease_active` and writes nothing, and an earlier busy candidate takes precedence over a later due `retrying` head: the tick is `busy`, never `skipped` with reason `retrying_head`.
  - A later candidate (crashed or due waiting) is still not selected when a due `retrying` claimable head precedes it: the earliest-candidate rule stops the tick at that head (`retrying_head`, or `busy` with an earlier busy candidate), because the retrying head is claimable and a later claim would mismatch the queue head.
  - `draft`, `paused`, `stopped`, `blocked`, `waiting` and `waiting-for-quota` tasks that are manual or not yet due, `waiting-for-approval`, `reconciling` and terminal tasks are never candidates and never hide a later runnable candidate.
  - The peek never claims, leases, writes, bumps a version or emits an event.
- Due-waiting wake-up: for a due-waiting candidate the tick first resolves its goal from the latest retained checkpoint (the same seed-goal fallback when the candidate is the seed task without a retained goal; a non-fatal `busy` tick with reason `goal_missing` and no write when none).
  - A `waiting` candidate then calls `Orchestrator::resume_waiting_task` with `waiting_revalidation.as_ref()` and no WP02 authority context; a refusal yields a `skipped` tick carrying the returned fixed label without a claim or provider call, and the loop continues.
  - A `waiting_for_quota` candidate instead calls `Orchestrator::resume_quota_wait` with the request's failover candidates and requirements as recorded in [Service quota-wait wake](runner-failover-contracts.md#service-quota-wait-wake); `quota_revalidation_missing` refuses without a failover configuration and the WP06 refusal labels map as recorded there.
  - A successful requeue of either kind runs the unchanged single-task runner with the checkpoint goal and reports a `ran` tick with `reason = waiting_due` (a `waiting` candidate) or `reason = quota_wait_due` (a `waiting_for_quota` candidate) and the runner outcome (the Continue path resumes from the confirmed receipt with no tool dispatch, no report I/O and one continuation provider turn).
- Goal resolution and seed submission: a runnable candidate takes its goal from the `goal` string of its latest retained checkpoint (`latest_checkpoint_version`); a candidate with no retained goal string is not run and yields a non-fatal `busy` tick with reason `goal_missing` and no write while it keeps blocking the queue head (seed submission does not occur while it is the earliest candidate).
  - A configured seed is submitted once only when the queue has no runnable or active-leased candidate and the seed task does not exist yet: one `run_next_task` invocation with the seed task id and goal creates the task and runs the fresh phase.
  - An existing seed task is handled through the ordinary discovery, using the seed goal only when that task is the runnable candidate and has no retained goal checkpoint yet.
- Tick and summary DTOs: `ServeTick` serializes exactly `contract_version`, `tick`, `kind`, `task_id`, `reason`, `runner` in that order; `kind` is `ran`, `idle`, `busy`, `skipped` or `error`; `reason` is `lease_active` (an actively leased candidate), `goal_missing` (a candidate without a retained goal; non-fatal) or `emergency_stop_active` (the durable global stop is active, task id null) for `busy`, `retrying_head` or a refused wake label for `skipped`, `waiting_due` for a `ran` tick that woke a due `waiting` task, `quota_wait_due` for a `ran` tick that woke a due `waiting_for_quota` task, the fixed `RunnerError` label for `error`, or null; `runner` is null or the unchanged `RunnerOutcome` object.
  - `ServeSummary` serializes exactly `contract_version`, `stop_reason`, `ticks`, `completed`, `waiting`, `failed`, `no_eligible_task`, `idle`, `busy`, `skipped`, `last_task_id`, `last_reason` in that order; `stop_reason` is `tick_limit`, `stop_requested`, `head_skipped` or `runner_error`.
  - Both report the runner `contract_version`.
  - `ran` ticks count their runner outcome (`completed`, `waiting`, `failed`, `no_eligible_task`); `idle`, `busy` and `skipped` count tick kinds; `last_task_id` and `last_reason` mirror the latest tick.
  - `serve_tick` returns a validation error as `Err(RunnerError::InvalidInput(label))`; `serve_loop` validates the request once and then runs the internal unvalidated tick, so a storage error during discovery or a runner error (including a runner input refusal after validation, for example a project root removed mid-loop) is an `error` tick carrying that error's fixed `label()`, writes nothing further from the loop and still ends with a summary.
- Loop order and graceful stop: `serve_loop` validates the request once, then before every tick checks the stop file (`exists()` -> `stop_requested`, no further tick or write) and the tick bound (`ticks == max_ticks` -> `tick_limit`), runs the internal unvalidated tick with `tick = ticks + 1`, records the tick, reports it to the sink and continues: `idle` and `busy` ticks sleep `poll_interval_millis` (no sleep when 0) unless a stop condition is already met (stop file present or tick bound reached), so reaching `max_ticks` or an existing stop file never waits through the poll interval; `ran` ticks continue immediately; a `skipped` tick with reason `retrying_head` stops with `head_skipped`, a `skipped` refused wake sleeps like an `idle` tick and continues, and an `error` tick stops with `runner_error`; `busy` ticks (including `goal_missing` and `emergency_stop_active`) sleep `poll_interval_millis` and keep polling, so a goal-less candidate or an active emergency stop never terminates the loop and the product API stays reachable.
  - A runner `waiting` outcome leaves the task `waiting`; a `Manual` wait (except an approval wait whose [approval is granted](runner-service-contracts.md#service-shared-approval-source)) or a not-yet-due `Auto` wait is never auto-resumed and the loop keeps polling until its stop condition, while a due `Auto` wait is woken by the due-waiting wake-up described above.

## `impkeeper run` command

```
impkeeper run --db <path> --project <id> --task <id> --goal <text>
  --project-root <dir> --report <relative-name>
  (--base-url <loopback-url> --model <id> --model-version <version>
   | --provider-route <path>)
  [--owner <name>] [--lease-seconds <n>] [--tool-timeout-seconds <n>]
  [--max-output-tokens <n>] [--ask-read | --approve-read] [--worker <path>]
  [--inject-quota-at-request <n>]
```

The command canonicalizes the project root and worker path, validates every runner input (including the project-root binding) before opening or migrating the database, resolves an executable `impkeeper-report-worker` beside the current binary unless `--worker` is given, builds one process job (`--project-root <canonical dir> --report <name>`, working directory = canonical project root; the worker applies the WP02 `read` sandbox profile before report I/O and verifies the cited source line as described in [report worker citation verification](runner-execution-contracts.md#report-worker-citation-verification)), runs one invocation and prints only the outcome JSON.

- A second invocation with the same arguments after a killed process performs the targeted recovery and resume; The read is approved by default; `--ask-read` makes a fresh read wait for the owner, and `--approve-read` is accepted for older scripts.
- It exits 0 for every `RunnerOutcome` (including `failed`, `waiting` and `no_eligible_task`) and non-zero for usage, invalid-input, resume refusal, worker-binary or storage errors.
- Defaults: owner `headless-runner`, lease 60 seconds, output tokens 256, tool deadline 30 seconds.
- The CLI redactor is empty without `--provider-route` and holds the vault passphrase with it; no project-B path, canary or raw report body is read, logged or exported outside a same-project verified answer.

## `impkeeper serve` command

```
impkeeper serve --db <path> --project <id> --project-root <dir> --report <relative-name>
  (--base-url <loopback-url> --model <id> --model-version <version>
   | --provider-route <path>)
  [--owner <name>] [--lease-seconds <n>] [--tool-timeout-seconds <n>]
  [--max-output-tokens <n>] [--ask-read | --approve-read] [--worker <path>]
  [--task <id> --goal <text>] [--poll-millis <n>] [--max-ticks <n>] [--stop-file <path>]
  [--api-addr <socket-addr>] [--api-allowed-origin <origin>]...
  [--api-audit-db <path>] [--api-enrollment-token-file <path>]
  [--api-enrollment-token-store <path>]
  [--api-session-store <path>] [--api-write]
  [--api-tls-cert <path> --api-tls-key <path>]
  [--inject-quota-at-request <n>]
```

`--task` and `--goal` must be given together; a half-specified pair is refused with `seed`.

- The command canonicalizes the project root and resolves an executable `impkeeper-report-worker` beside the current binary exactly as `run` does, validates every service input before opening or migrating the database, and prints one JSON line per tick followed by one summary JSON line.
- It exits 0 for `stop_reason = tick_limit` or `stop_requested`, exits 1 after printing the tick lines and the summary for `head_skipped` or `runner_error`, and exits non-zero without tick or summary lines for validation and storage errors (exit 1) or usage errors (clap exit 2).
- Defaults: owner `headless-serve`, lease 60 seconds, output tokens 256, tool deadline 30 seconds, poll interval 1000 ms, no tick bound (runs until the stop file or a fail-closed stop).
- The CLI redactor is empty when no product-API flag and no provider route file are set; the command supplies `TaskRevalidation::all_clear()` as the trusted waiting wake-up facts and opens no durable approval store without `--api-write` and no broker grant store without a provider route file, so only `waiting` tasks with a known due time wake automatically and a due `waiting_for_quota` candidate is refused fail-closed with `skipped`/`quota_revalidation_missing` because the command supplies no failover configuration; with `--provider-route` it unlocks the configured vault and broker credential boundary, with a version-2 route file it also supplies the operator failover configuration so a due `waiting_for_quota` candidate is revalidated, and it exposes no budget admission or live credential of its own.

## Cross-package integration

The package contract owns the records, API shapes, labels and validation order; the runner topic files record only the runner-side surface.

| Package contract | Current package version | Runner side |
|---|---|---|
| [Runtime](runtime-contracts.md) | — | `run_report_continuation`, `DispatchControls::continuation_gate` |
| [Provider](provider-contracts.md) | `PROVIDER_CONTRACT_VERSION = 7` | `openai_compatible` adapter, `LiveHttpsTransport`, WP03 consent gate |
| [Security](security-contracts.md) | — | WP02 broker, vault, `ApprovalStore`, remote boundary |
| [Orchestrator](orchestrator-contracts.md) | `ORCHESTRATOR_CONTRACT_VERSION = 41` | `impkeeper_orchestrator::runner`, `impkeeper_orchestrator::service` |
| [Quota/failover](quota-failover-contracts.md) | `QUOTA_FAILOVER_CONTRACT_VERSION = 8` | `Orchestrator::handle_provider_failure`, `Orchestrator::resume_quota_wait` |
| [Product API](product-api-contracts.md) | `PRODUCT_API_CONTRACT_VERSION = 17`, `API_SCHEMA_VERSION = 1`, `CURSOR_VERSION = 1` | `impkeeper serve` API flag group |
| [Extension](extension-contracts.md) | `EXTENSION_CONTRACT_VERSION = 6` | `impkeeper extension` |

## Non-goals and carried forward

No project-wide recovery pass, no live workspace binding of the subscription plan-quota usage display and no live usage probe, no consent store UI (the consent/catalog and vault-population operator commands exist), no vault credential removal, passphrase change or backup command, no CLI failover flags beyond provider route file version 2, no certificate renewal/rotation command, ACME/CA integration or trust-store installation, no live token-file reload or main-database token storage, no trusted-proxy header trust beyond the accepted WP02 handling, no CLI ingestion of product-API model/effort route scopes, no per-call budget admission, quota reservation, mid-run cancellation/stop/pause enforcement (the runner consults durable steering invalidations and the durable emergency stop at safe points before provider turns, tool dispatch and completion and [cancels an in-flight provider call](runner-execution-contracts.md#cancelling-an-in-flight-provider-call) on a released claim or the emergency stop, not on steering; the product-API pause route commits a caller-supplied safe-point checkpoint through the storage control API and is not a runner pause request), delegation or schedules; the due waiting wake-up and the quota-wait wake apply no WP02 authority context and never dispatch or route a provider call themselves, and a wake of `waiting_for_quota` in the restart-recovery pass stays carried forward.

- The existing report-worker sandbox profile is reused unchanged; the worker runs no compiler or test runner, the receipt carries no source-line digest and an unverified citation reuses the `report_unavailable` label.
- A concurrent external claim between the read-only discovery and the runner's claim can still produce the runner's documented `queue_head_mismatch` block on the claimed head.
- Live evidence, WP05 closure and Gate C remain open.
