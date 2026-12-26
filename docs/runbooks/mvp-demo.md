# Reproducible MVP demonstration fixture and runbook

Procedure for the [work plan MVP acceptance scenario — recover a coding task remotely](../work-plan.md#mvp-acceptance-scenario--recover-a-coding-task-remotely) and [MVP task list](../mvp-task-list.md) item 9: task in project A shown live, one approved read-only `read_test_report` tool call with an evidence-backed answer, UI close and service restart after the checkpoint, the documented quota-error injection at the adapter boundary and resumption through provider B without repeating the completed call, denied fallback waiting without spending, the second LAN device over TLS, denial results and the redacted trace and usage report.

**Evidence boundary.** This runbook has two separate layers and never mixes them:

- **Fixture-reproducible layer (sections 1–10).** Runs locally today against the synthetic fixture project (`fixtures/mvp/project-a`), the recorded WP04 SSE turns served by the loopback fixture provider (`fixtures/mvp/fixture-provider.py`) and synthetic placeholder secrets. Every command in sections 1–10 was executed against this worktree on 2026-12-24 and the observed outputs are quoted; it is fixture evidence only — no provider account, credential, paid call or network egress exists, and no live result is claimed.
- **Owner-executed live layer (section 11).** Real provider routes and credentials, spend, the real second LAN device with a live provider route, the browser-disconnect check, the DeepSeek model id/price snapshot and the authorized live smoke runs ([live-smoke.md](live-smoke.md)) stay explicitly open. The live-evidence checklist in section 11 contains only unfilled placeholders.

**A localhost-only demonstration cannot pass the MVP gate.** The [work plan pass condition](../work-plan.md#mvp-acceptance-scenario--recover-a-coding-task-remotely) requires both providers to have authorized live smoke evidence; offline fixtures alone demonstrate only the control flow. Recorded fixture results for this slice are in the [WP15 slice evidence](../packages/evidence/WP15-integration-release-slices.md).

## 1. Prerequisites and environment setup

- Repository checkout and the pinned Rust toolchain (`rust-toolchain.toml`), `python3` (standard library only, for the loopback fixture provider), `curl` and `sqlite3` (optional inspection). No Node/UI build, no browser and no network egress are needed for the fixture layer.
- Build the CLI binaries (`impkeeper` and `impkeeper-report-worker`):

  ```bash
  cargo build --locked -p impkeeper-cli
  ```

- Keep all run data and secrets outside the repository:

  ```bash
  BIN=target/debug/impkeeper
  CONFIG="$HOME/.config/impkeeper-demo"
  DEMO="$HOME/.local/share/impkeeper-demo"
  mkdir -p "$CONFIG" "$DEMO/out"
  chmod 700 "$CONFIG"
  cp -r fixtures/mvp/project-a "$DEMO/project-a"
  ```

- Create the one-time enrollment token file (synthetic values for the fixture layer; mode 0600; never committed or pasted into logs):

  ```bash
  "$BIN" enrollment issue --token-file "$CONFIG/enroll.token"
  ENROLL_TOKEN=$("$BIN" enrollment show --token-file "$CONFIG/enroll.token" | python3 -c 'import json,sys; print(json.load(sys.stdin)["enrollment_token"])')
  ```

  Observed `enrollment issue`: exit 0, `{"issued":true,"token_file":"..."}` (never the token value); the token is a 71-character `enroll-` value. `enrollment show` prints `{"token_file":"...","enrollment_token":"..."}`.

- Start the loopback fixture provider (synthetic OpenAI-compatible route; refuses any non-`127.0.0.1` address):

  ```bash
  python3 fixtures/mvp/fixture-provider.py --addr 127.0.0.1:11500 --script tool-then-citation > "$DEMO/out/fixture-provider.log" 2>&1 &
  ```

  Observed first log line: `{"kind":"fixture_provider_ready","address":"127.0.0.1:11500","script":"tool-then-citation"}`. Scripts: `tool-then-citation` (default: tool turn, citation turn, no approval), `approval-then-citation` (tool turn, tool turn, citation turn for a service started with `--ask-read`) and `tool-then-quota` (tool turn, then the documented quota response, section 7). Each request and response is logged as one JSON line; an exhausted script answers `500 {"error":{"code":"script_exhausted",...}}`.

## 2. Fixture project and expected answer

- `fixtures/mvp/project-a/` is a standalone Rust crate (its own `[workspace]` table, not an ImpKeeper workspace member) with `src/validation.rs` declaring the intentionally failing test `rejects_empty_name` on line 27 (`fn rejects_empty_name() {`; the assertion on line 28 fails) and the saved report `reports/test-report.json` with the exact citation `{"test":"rejects_empty_name","file":"src/validation.rs","line":27}`.
- `fixtures/mvp/project-b/` carries the synthetic project-B canaries (`MVP_PROJECT_B_REPORT_CANARY_4417`, `MVP_PROJECT_B_SOURCE_CANARY_4417`) that must never reach a project-A request, event, export or database.
- **Expected answer:** "`rejects_empty_name` failed at `src/validation.rs:27`." (the declaration line, not the failing assertion line 28).
- Fixture assertions (the line is derived from the source content, the fixture crate's test really fails and the runbook answer matches the report):

  ```bash
  cargo test --locked -p impkeeper-cli --test mvp_demo_fixture
  ```

- Direct observation of the failing fixture test (report cites line 27, the test fails at line 28). Run it in a throwaway copy under `$CONFIG` so Cargo's target directory and generated `Cargo.lock` stay outside `$DEMO` and the run-directory canary file count stays stable:

  ```bash
  rm -rf "$CONFIG/project-a-test" "$CONFIG/project-target"
  cp -r "$DEMO/project-a" "$CONFIG/project-a-test"
  (cd "$CONFIG/project-a-test" && CARGO_TARGET_DIR="$CONFIG/project-target" cargo test --offline)
  ```

  Observed exit 101 with `test validation::tests::accepts_plain_name ... ok`, `test validation::tests::rejects_empty_name ... FAILED`, `test result: FAILED. 1 passed; 1 failed` and a panic at `src/validation.rs:28:9`.
- The fixture projects contain no real project data and no credentials; the secret scan covers the new fixture files (`gitleaks dir . --config .gitleaks.toml --no-banner --redact`).

## 3. Start, stop and restart the headless service

Loopback fixture route with the write/control product API (current runner contract 34, [runner contract § `impkeeper serve` command](../contracts/runner-contracts.md#impkeeper-serve-command)):

```bash
"$BIN" serve \
  --db "$DEMO/service.sqlite" \
  --project project-a \
  --project-root "$DEMO/project-a" \
  --report reports/test-report.json \
  --base-url http://127.0.0.1:11500 \
  --model fixture-model --model-version 1 \
  --owner demo-serve \
  --poll-millis 500 \
  --stop-file "$CONFIG/service.stop" \
  --api-addr 127.0.0.1:18443 \
  --api-allowed-origin http://localhost:5173 \
  --api-audit-db "$DEMO/audit.db" \
  --api-enrollment-token-file "$CONFIG/enroll.token" \
  --api-write > "$DEMO/out/serve.log" 2> "$DEMO/out/serve.err" &
```

- Observed first stdout line (ready line, recorded under runner contract 20; current binaries report `35`): `{"contract_version":20,"kind":"product_api_ready","address":"127.0.0.1:18443"}` followed by one JSON tick line per poll (`{"contract_version":20,"tick":1,"kind":"idle",...}`).
- `--api-write` unlocks the write/control, approval-inbox, decision, revocation and admin routes; without it the instance is read-only and those routes answer `403 {"error":"route_not_allowed"}`. Add `--approve-read` to auto-approve the one-time read (two fixture provider requests instead of three).
- Stop gracefully with the stop file: `echo stop > "$CONFIG/service.stop"`. Observed final line (recorded under runner contract 20; current binaries report `35`): `{"contract_version":20,"stop_reason":"stop_requested","ticks":7,"completed":0,"waiting":1,...}`, exit 0. Remove the stop file before restarting (`rm -f "$CONFIG/service.stop"`).
- **Live UI in a browser:** `impkeeper serve` hosts the built web UI itself (runner contract 28, ADR 0156). Build the bundle once with `(cd ui && npm ci && npm run build)`, then add these two options to the command above, keeping `--api-write` for the write controls:

  ```bash
    --api-allowed-origin http://127.0.0.1:18443 \
    --api-ui-dir "$PWD/ui/dist/web"
  ```

  The allowed origin must be exactly the address typed into the browser. Open `http://127.0.0.1:18443/?live=1&project=project-a`, enter the one-time enrollment token and connect. This is needed once per browser: reload, a new tab and a service restart keep the pairing until it is revoked ("Unpair device", or `impkeeper enrollment revoke`) or unused for 30 days. A token used by an earlier enrollment is spent: stop the service, run `"$BIN" enrollment reissue --token-file "$CONFIG/enroll.token"` and start again. A rebuilt bundle needs a restart, and the directory must hold nothing but the build output, because its files are served without a session. From a second device use the LAN TLS form: add `--api-ui-dir` to the [LAN TLS `serve` command](lan-tls.md#4-start-the-service-with-the-lan-tls-pair), trust the certificate on that device and open `https://<lan-ip>:8443/?live=1&project=project-a`. A real-browser check of this flow with the loopback fixture provider (local evidence, not live provider evidence) is `node scripts/live-browser-check.mjs` after `(cd ui && npm ci)`; it builds the binary and the bundle itself and prints their hashes. It runs over plain loopback HTTP only: a browser over LAN TLS has not been exercised.
- **LAN TLS and the second device:** follow [the LAN TLS runbook](lan-tls.md) — [certificate generation](lan-tls.md#2-generate-the-certificate-service-host-outside-the-repository), [trusting the certificate](lan-tls.md#3-trust-the-certificate-on-the-second-device), [the LAN TLS `serve` invocation with `--api-tls-cert`/`--api-tls-key`](lan-tls.md#4-start-the-service-with-the-lan-tls-pair), [enrollment](lan-tls.md#5-enroll-the-second-device-one-time), [login, read and signed-cursor replay](lan-tls.md#6-log-in-read-and-subscribe) and [revocation and refusals](lan-tls.md#7-revoke-the-session-and-verify-the-refusals); use `https://<lan-ip>:8443` in the requests below. Unix-socket and reverse-proxy transports are in the [service transports runbook](service-transports.md).
- **Operator provider route files (live layer only):** `--provider-route <FILE>` replaces the loopback trio with a production HTTPS broker route (version 1, [runner contract](../contracts/runner-provider-contracts.md#cli-operator-provider-route-file), ADR 0112) or a version-2 file adding the `failover` routes (ADR 0126, [runner contract](../contracts/runner-failover-contracts.md#cli-operator-failover-route)). Vault, passphrase, grant store, broker audit, capability registry and orchestrator paths must be distinct and stay outside the repository; credentials live in the WP02 vault and consent in the WP03 capability registry. The loopback fixture provider script is not a route file target (route files require `https://`).
- **Seed both routes (live layer only):** follow the [shared-store seeding sequence](live-smoke.md#seed-a-live-provider-route-for-run-and-serve). It initializes one vault, stages each key from an approved secret manager in an owner-only file inside a private temporary directory, checks the producer's exit status and only then redirects that file into `vault put` (never a direct pipe; direct terminal input is refused), catalogs and grants consent for each account/model/version, adds both host-scoped broker grants, and writes the matching version-2 file. Provider A is DeepSeek; provider B is Mistral with the route base URL `https://api.mistral.ai` (without `/v1`; the adapter appends `/v1/chat/completions`, [Round 30](../round-30-decisions.md) Q338). Seeding makes no provider call and does not authorize paid fallback.

## 4. Submit the task in project A with a required goal and show progress live

```bash
BASE=http://127.0.0.1:18443
ORIGIN=http://localhost:5173

curl -sS -X POST "$BASE/api/v1/auth/enroll" \
  -H "X-Enrollment-Token: $ENROLL_TOKEN" \
  -H "X-Device-Name: demo-device" -H "Content-Length: 0"
```

Observed `200` with `session_id`, `cookie_value` and `csrf_token` (and the only `Set-Cookie`); keep them in shell variables:

```bash
COOKIE='impkeeper_session=<cookie_value>'
CSRF='<csrf_token>'
SESSION_ID='<session_id>'

curl -sS -X POST "$BASE/api/v1/projects/project-a/tasks" \
  -H "Cookie: $COOKIE" -H "Origin: $ORIGIN" \
  -H "X-CSRF-Token: $CSRF" -H "Content-Type: application/json" \
  -d '{"task_id":"task-demo","goal":"Read reports/test-report.json and cite the failing test line."}'
```

- The required `goal` (1–512 characters, non-whitespace, no control or line-separator characters) is bound atomically to the task; its text stays out of the response, events and audit.
- Submission observed `201` with the nine-key summary: `{"contract_version":12,"task":{"attempt":1,"next_eligible_at":null,"resume_policy":"auto","status":"queued","step":0,"task_id":"task-demo","updated_at":<unix>,"version":2,"wait_reason":null}}`. A body without `goal`, with an empty/whitespace/over-long goal, a control character or an unknown key returns `400 {"error":"invalid_body"}`.
- Live progress: `grep task-demo "$DEMO/out/serve.log"` (or `tail -f "$DEMO/out/serve.log"`) shows one tick line per poll; `GET $BASE/api/v1/projects/project-a/tasks` and `GET .../tasks/task-demo` return the task summary while it runs.
- Event stream (replays stored events with signed cursors, then follows live events):

  ```bash
  curl -sS -N -H "Cookie: $COOKIE" -H "Origin: $ORIGIN" \
    -H "X-CSRF-Token: $CSRF" \
    "$BASE/api/v1/projects/project-a/tasks/task-demo/events"
  ```

  Observed frames are `id: <seq>`, `event: task_event`, `data: {"contract_version":12,"cursor":"v1....","event":{"seq":...,"type":...}}`; a malformed, tampered or future cursor answers `400 {"error":"invalid_cursor"}`.

**Owner live step for the write/control product API flow (owner-executed; [live 2026-12-25](../packages/evidence/WP15-integration-release-slices.md#live-evidence--owner-run-scripts-2026-12-25)):** `bash scripts/mvp/live-controls.sh` (`REPO`, `BIN`, `WORKER`, `ROUTE_FILE`, `RUN_ROOT`, `POLL_MILLIS`, `WAIT_TIMEOUT` overridable). It copies the route file's stores into a fresh run directory (mode 0600), rewrites a primary-only version-1 run-local route copy (the failover object is removed, so no second route is configured or authorized even when the source route is version 2 with `paid_fallback_authorized: true`; source route and stores are only read and checked unchanged, including an initially absent source broker_audit_db path and new `-wal`/`-shm` sidecars), generates run-local synthetic enrollment-token file (mode 0600, never printed), and starts a real `impkeeper serve --provider-route <run copy> --api-write` process on the run-local database. Against the project-A fixture copy it exercises the documented contract-version-13 write/control routes: anonymous reads and a control write are refused `401`; the route-scope read returns the owner project listing; a goal-bearing task is submitted (`201`, `queued` at version 2, goal absent from the response), waits for the one-time read approval, its inbox is read (`pending`, sixteen-key summary), a wrong scope hash is refused `409 scope_mismatch` leaving it pending and the exact hash is approved (`200 approved`, `remote:<device>`); steering increments the version and a stale `expected_version` is refused `409 version_conflict`; pause uses a runner-supplied safe-point checkpoint, the hash is approved while paused and resume with the current `expected_version` completes with the cited answer while a stale resume is refused; an emergency stop is activated (`200`, seven-key state), a task submitted while stopped stays halted with no provider credential use, no `effect_confirmed` event and a `control_blocked` resume, the release refuses a stale version and selects only the waiting task so the unselected halted task stays `emergency_stop_not_released`. Running it authorizes at most six short chat-completion requests to the primary provider (route A) — three per completed task (initial tool turn, resumed tool turn and citation turn), each capped by `--max-output-tokens 256` (roughly a few thousand tokens total); the task submitted during the active emergency stop makes no provider request and no failover route-B request is authorized or made. A quota or rate-limit wait tick the script did not request stops the service and fails the run before any retry, the service loop is bounded by `--max-ticks`, and the run-local broker audit database must be readable and record more than zero and at most six `credential_use` rows for this run. It prints `ok`/`FAIL` checks on stderr and exits non-zero on any FAIL; one `open` line records the known finding that an approval requested before an emergency stop is not invalidated by activation or release (it stays pending during the stop, and approving it after release and resuming the released task completes the task — a product gap left unfixed here). Fixture proof: `cargo test --locked -p impkeeper-cli --test live_evidence_controls` runs the script unchanged over loopback TLS, asserts the six route-A requests and zero route-B requests, source route/store immutability, and the negative cases (a modified fixture citation makes the two cited-answer checks fail with non-zero exit, and a route naming a missing store is refused before any provider call), plus a version-2 route with `paid_fallback_authorized: true` and a primary `429 insufficient_quota` keeping the route copy primary-only with zero route-B requests, and a loopback provider answering `429` with `Retry-After` stopping the service on the first quota/rate-limit wait with exactly one provider request. Owner live result: `<pending — owner-executed>`.

## 5. Read-only tool call and evidence-backed answer

By default the routine read needs no approval: the first tick completes the task with the cited answer (fixture script `tool-then-citation`, two requests).

To demonstrate the approval flow instead, add `--ask-read` to the section 3 invocation and start the fixture provider with `--script approval-then-citation`. The first tick then runs to the one-time approval checkpoint. Observed tick line:

Sample recorded under runner contract 20; current binaries report `35`.

```json
{"contract_version":20,"tick":12,"kind":"ran","task_id":"task-demo","reason":null,"runner":{"contract_version":20,"project_id":"project-a","task_id":"task-demo","outcome":"waiting","status":"waiting","reason":"approval","wait_reason":"approval","answer":null,"task_version":5,"lease_epoch":1,"checkpoints":1,"checkpoint_version":2,"journal_state":null,"provider_turns":1,"tool_dispatched":false}}
```

1. Read the pending approval (it binds one exact scope hash; never approve a hash you did not read):

   ```bash
   curl -sS -H "Cookie: $COOKIE" \
     "$BASE/api/v1/projects/project-a/approvals"
   ```

   Observed `200` with one summary: `approval_id` (`approval-000001`), `scope_hash` (64 hex), `tool`/`operation` `read_test_report`, `target` `project-a:reports/test-report.json`, `risk` `R0_observe`, `status` `pending`, `one_time` `true`; task detail shows `status: waiting`, `wait_reason: approval`, `resume_policy: manual`, `version: 5`.

2. Approve the exact hash:

   ```bash
   curl -sS -X POST "$BASE/api/v1/projects/project-a/approvals/approval-000001/decision" \
     -H "Cookie: $COOKIE" -H "Origin: $ORIGIN" \
     -H "X-CSRF-Token: $CSRF" -H "Content-Type: application/json" \
     -d '{"decision":"approve","expected_scope_hash":"<scope_hash>"}'
   ```

   Observed `200` with `approval.status: approved` and `decided_by: remote:<device>`; a wrong hash answers `409 {"error":"scope_mismatch"}` and leaves the approval pending; a second decision answers `409 {"error":"invalid_transition"}`.

3. Wait for completion. Send no resume: the next tick has `"reason":"approval_granted"` and `"outcome":"completed"` with the cited answer.

4. Evidence checks: the fixture provider log shows three requests (`tool-turn`, `tool-turn`, `citation-turn`; in the default run without `--ask-read` two: `tool-turn`, `citation-turn`); `impkeeper usage-report --db "$DEMO/service.sqlite" --project project-a --task task-demo --trace` lists exactly one `event/effect_confirmed` entry; the report shows `task_outcome: measured=completed`; the task detail is `status: completed`, `step: 3`. The read report tool call ran once; the resumed invocation re-asks the provider for the tool-call turn and then continues with the single confirmed read.

## 6. Close the UI and restart the service after the checkpoint

The audit, task, checkpoint, journal and approval state live in the durable SQLite database (`--db`); paired sessions live in `<db>.sessions`, so a restarted process accepts the same cookie and CSRF token until revocation or 30 idle days. A further device needs a new one-time token (`impkeeper enrollment reissue --token-file "$CONFIG/enroll.token"` while the service is stopped). Closing the UI or the `curl -N` event stream does not stop the service loop.

1. Stop the service through the stop file (`echo stop > "$CONFIG/service.stop"`), confirm the summary line with `"stop_reason":"stop_requested"` and remove the stop file.
2. Restart the same invocation from section 3 on the same `--db`, `--project-root` and provider route.
3. Read the state with the same session. Observed with a pending approval at the checkpoint: after restart the ready line appears, the session stays valid, `GET /api/v1/projects/project-a/approvals` still lists the same `approval_id` and `scope_hash` as pending, the task detail is still `status: waiting`, `wait_reason: approval`, `version: 5`; approving and resuming then completes with the answer `... , task_version: 11, journal_state: confirmed, tool_dispatched: true, checkpoints: 3`, the provider log shows one request before the restart and two after (3 total) and the trace has exactly one `event/effect_confirmed` entry.
4. Automated real-process equivalent: `cargo test --locked -p impkeeper-cli --test service_product_api cli_serve_api_write_approval_persistence_survives_restart`.
5. **Owner live restart procedure (owner-executed; fixture-backed slice, live result open):** `bash ~/.local/share/impkeeper/live-restart-run.sh` (outside the repository) runs the restart-after-checkpoint case on the seeded live route without modifying it: it copies the route file's stores into the run directory and redirects a run-local route copy to them, starts `impkeeper serve` with `--inject-quota-at-request 2` and the denied paid fallback, waits for the confirmed report read and `waiting_for_quota`, stops the service through its stop file, starts a second service on the same database and route/store copies without injection, waits for the due wake to resume the continuation on DeepSeek, stops it, and prints `ok`/`FAIL` checks for the same task id, exactly one `effect_confirmed`, one restart between parked wait and completion, the completed cited answer, and zero fallback credential uses. Expected real provider calls: two DeepSeek requests in total (the tool turn in run 1 and the resumed continuation in run 2); the injected request makes no provider connection and no Mistral request occurs (`paid_fallback_authorized: false`, billed fallback denied). The script refuses a route copy whose version, paid-fallback flag or billed fallback differs. Fixture proof: [quota-wait primary-route retry slice](../packages/evidence/WP05-orchestrator-slices.md#accepted-slice--quota-wait-primary-route-retry-fixture-backed) and `cargo test --locked -p impkeeper-cli --test provider_tool_loop live_restart`. **Owner live result 2026-12-24:** the script passed all five `ok` checks on the seeded route (run directory `20261224T173909Z-restart-4tkH`, service-level/headless, two real DeepSeek requests, zero Mistral requests); see [live evidence](../packages/evidence/WP05-orchestrator-slices.md#live-evidence--restart-after-checkpoint-on-the-live-route-2026-12-24). The UI-attached close/restart variant stays open.

## 7. Quota error injection at the adapter boundary, provider-B handover and fallback denial

**Documented injection.** The failure is injected at the adapter boundary as the route endpoint's response to the continuation request after the confirmed read: HTTP `429` with the JSON body `{"error":{"code":"insufficient_quota","message":"quota exhausted"}}` (the same documented quota error the accepted WP05 failover slices use). It is an injected failure, always labelled separately from live provider evidence. With runner contract 27 the live HTTPS transport accepts `--inject-quota-at-request <N>` on `impkeeper run --provider-route` and `impkeeper serve --provider-route`: `N` in `1..=64` counts the live provider HTTP requests of one runner invocation (for `serve` each tick's task execution restarts at 1; fresh, continuation and failover-handover turns count in order); on the Nth request the transport returns that exact response before resolving the host, opening a socket or starting TLS, and every other request goes to the provider unchanged. The option is refused before any store opens: a bare invocation without a route file or the complete loopback trio keeps the existing `provider_route` refusal, the flag together with the loopback trio or an `N` outside `1..=64` is refused as `inject_quota_at_request`, and unparsable, negative or overflowing values fail argument parsing (exit 2). When it fires, the outcome (`runner` in a tick line) adds `"injected_quota":true` and `"injected_quota_request":<N>`, and stderr prints one line per firing invocation: `note: injected quota 429 on provider request <N> of this invocation (fault injection; the injected request made no provider connection)`. An injected run is never live provider evidence; the provider request log proves the injected request never reached a provider endpoint.

**Fixture A — waiting without spending on the loopback route (reproducible locally):** prepare a separate demo directory like section 1 (project copy; the same `$CONFIG/enroll.token` file is reused):

```bash
DEMO_QUOTA="$HOME/.local/share/impkeeper-demo-quota"
mkdir -p "$DEMO_QUOTA/out"
cp -r fixtures/mvp/project-a "$DEMO_QUOTA/project-a"
```

```bash
python3 fixtures/mvp/fixture-provider.py --addr 127.0.0.1:11502 --script tool-then-quota > "$DEMO_QUOTA/out/fixture-provider.log" 2>&1 &
"$BIN" serve \
  --db "$DEMO_QUOTA/service.sqlite" \
  --project project-a \
  --project-root "$DEMO_QUOTA/project-a" \
  --report reports/test-report.json \
  --base-url http://127.0.0.1:11502 \
  --model fixture-model --model-version 1 \
  --owner demo-serve \
  --poll-millis 300 \
  --task task-quota \
  --goal "Read reports/test-report.json and cite the failing test line." \
  --stop-file "$DEMO_QUOTA/service.stop" \
  --api-addr 127.0.0.1:18445 \
  --api-allowed-origin http://localhost:5173 \
  --api-audit-db "$DEMO_QUOTA/audit.db" \
  --api-enrollment-token-file "$CONFIG/enroll.token" \
  --api-write > "$DEMO_QUOTA/out/serve.log" 2> "$DEMO_QUOTA/out/serve.err" &
```

Observed with the fresh demo directory: the tick is `outcome: waiting`, `reason: quota_exhausted`, `wait_reason: quota`, `journal_state: confirmed`, `provider_turns: 2`, `tool_dispatched: true`; the fixture provider log shows request 1 `200 tool-turn` and request 2 `429 quota-error` and no further request on later ticks; the task detail is `status: waiting`, `wait_reason: quota`, `resume_policy: manual` (no reset time in the injected body); the usage report shows `cost` records `0` for every label (no spend) and no new provider call. The loopback CLI passes no failover configuration, so this run demonstrates the documented injected failure and wait-without-spend without a provider B.

**Fixture B — provider-B handover without repeating the completed call and denied fallback (reproducible locally through the accepted real-process tests):** a CLI failover configuration requires a version-2 operator route file over `https://` with a sealed vault, a durable grant store, a broker audit database and a capability registry with recorded consent; the fixture harness seeds those stores synthetically (never commit them) and runs the real `impkeeper run`/`serve` processes:

```bash
cargo test --locked -p impkeeper-cli --test provider_route_failover
cargo test --locked -p impkeeper-orchestrator --test runner_failover
```

The real-process tests `run_v2_route_fails_over_to_route_b_after_quota_error`, `run_v1_positional_route_keeps_waiting_without_failover`, `run_v2_file_denial_caps_stored_authorization_without_route_b_request` and `serve_v2_route_revalidates_due_quota_wait` cover the injected quota response on route A, the failover handover to route B completing with the cited answer and exactly one confirmed journal row/one report-read invocation (no repeated read), the fallback-denial wait in `waiting_for_quota` with zero route-B requests, and the due quota-wait wake; the orchestrator tests `production_https_quota_failure_switches_route_without_repeating_read` and `production_https_denied_fallback_waits_without_spend` cover the same boundary over HTTPS. All labels here are fixture evidence with a scripted loopback/localhost TLS provider, never live provider evidence.

**Owner live step (owner-executed; agent sessions never call a provider):** seed the route stores with the [shared-store seeding sequence](live-smoke.md#seed-a-live-provider-route-for-run-and-serve) (authorized DeepSeek route A and Mistral route B credentials in the sealed vault, grant store, broker audit and capability registry), then run the same task with the documented quota error injected on the continuation request. The injected request makes no provider connection; the other turns are real owner-authorized live calls:

```bash
ROUTE="$HOME/.local/share/impkeeper/live-route"
LIVE_DEMO="$HOME/.local/share/impkeeper-demo-live"
mkdir -p "$LIVE_DEMO/out"
cp -r fixtures/mvp/project-a "$LIVE_DEMO/project-a"
"$BIN" run \
  --db "$LIVE_DEMO/live-quota.sqlite" \
  --project project-a \
  --task task-live-quota \
  --goal "Read reports/test-report.json and return a JSON citation (test, file, line)." \
  --project-root "$LIVE_DEMO/project-a" \
  --report reports/test-report.json \
  --provider-route "$ROUTE/route-v2.json" \
  --inject-quota-at-request 2
```

The seeded route B is `fallback_billed: true`, so the route file decides the result. With `paid_fallback_authorized: false` (the seeded value) route B is denied: expect the denial result described below, not a handover. For the handover the owner must first authorize paid fallback by setting `paid_fallback_authorized: true` in the route file (use a copy and pass it with `--provider-route`); route B calls are then billed. In that authorized case confirm the task completes through route B with the cited answer `` `rejects_empty_name` failed at `src/validation.rs:27`. ``, `"outcome":"completed"`, `"provider_turns":3`, `"journal_state":"confirmed"`, one `event/effect_confirmed` event and one confirmed journal row (no repeated read), and the outcome JSON carries `"injected_quota":true,"injected_quota_request":2` with the stderr fault-injection line above; this is an injected-failure run, not a live provider quota failure. For the denial run keep `paid_fallback_authorized: false` (or set the stored project/task billing denial), use a fresh database and task id, run with `--inject-quota-at-request 2`, and confirm the task stays `waiting_for_quota` with `"reason":"quota_exhausted"`, zero route-B requests and zero recorded cost. `impkeeper serve --provider-route "$ROUTE/route-v2.json" --inject-quota-at-request 2` applies the same injection per tick's task execution. A wake makes one provider request, so this injection does not reach it: after 10 to 13 s the service retries route A for real, and the task completes if route A answers. While route A keeps failing for quota the delay doubles up to 60 s, and after at most 5 automatic retries (default `failover.wait`) the task stays `waiting` with reason `quota_wait_exhausted` until the owner resumes or cancels it ([runner contract](../contracts/runner-failover-contracts.md#bounded-quota-wake-retry)). For a `serve` denial demonstration that sends nothing further, use a route copy whose `failover` object has `"wait": {"base_ms": 3600000, "max_ms": 3600000, "max_attempts": 5, "limit_seconds": 3600}`; the retry is then due after one hour. Fixture proof: `cargo test --locked -p impkeeper-cli --test provider_route_failover serve_v2_denial_with_a_one_hour_wait`. Record the run in the section 11 checklist; the 2026-12-24 `run` results are recorded there.

## 8. Second LAN device over TLS

Follow the [LAN TLS runbook](lan-tls.md) sections 2–8 for certificate generation, trusting the certificate on the second device, the TLS `serve` invocation (`--api-tls-cert`/`--api-tls-key`, `--api-addr <lan-ip>:8443`, `--api-allowed-origin https://<lan-ip>:8443`), one-time enrollment (`X-Enrollment-Token`), authenticated task read, signed-cursor event replay from the second device, session revocation and the refusals (revoked cookie `401`, anonymous `401`, plaintext `http://` receives a TLS alert). For the MVP scenario add the section 4–5 task submission, approval decision (with `--ask-read`) and event-stream commands over `https://<lan-ip>:8443` with `curl --cacert ~/.config/impkeeper/lan-cert.pem` and `--api-write`; a restart keeps the durable state and the second device keeps its pairing and resumes the replay from its saved cursor.

- Fixture-reproducible TLS boundary evidence: `cargo test --locked -p impkeeper-cli --test service_product_api cli_serve_api_lan_tls_enrolls_streams_revokes_and_refuses_plaintext_and_anonymous` and `cargo test --locked -p impkeeper-cli --test certificate` (synthetic self-signed certificate on localhost).
- Live evidence recorded 2026-12-23: real second device `agentrunner` (`172.18.0.120`) over LAN TLS with a **loopback fixture provider route** ([WP05 live evidence](../packages/evidence/WP05-orchestrator-slices.md#live-evidence--second-lan-device-over-tls-2026-12-23)).
- Open live step: the real second LAN device with a live provider route and the full MVP scenario on that device; record in section 11.

- **Owner live step (owner-executed; agent sessions never call a provider):** `bash scripts/mvp/live-remote.sh` on the service host (`REPO`, `BIN`, `ROUTE_FILE`, `RUN_ROOT`, `API_ADDR` overridable; `API_ADDR` defaults to loopback `127.0.0.1:8443`, set `API_ADDR=192.168.1.20:8443` for the LAN TLS address). It copies the route file's stores into a fresh run directory (mode 0600, source route and stores untouched) with a primary-only version-1 run-local route copy (the failover object is removed, so no second route is configured or authorized even when the source route is version 2 with `paid_fallback_authorized: true`), generates the run-local TLS certificate/key pair (`impkeeper certificate generate`, SANs the API host plus `127.0.0.1` and `localhost`), the one-time enrollment token file (`impkeeper enrollment issue`) (all mode 0600, never printed; only file paths and copy instructions go to stderr), starts `impkeeper serve` with `--provider-route`, `--api-tls-cert`/`--api-tls-key`, `--api-write`, `--api-enrollment-token-file`, and prints the commands for a second terminal or the second device (`ENDPOINT_FILE=<run dir>/endpoint.json bash scripts/mvp/live-remote-client.sh`, or `SERVER`/`CACERT`/`TOKEN_FILE` for the copied script). It authorizes one project-A read task on the route's primary provider with the read approval (`--ask-read`) decided over the API: three requests to the primary route (the tool-call turn that parks the task for approval, the tool-call turn after approval and the citation turn after the confirmed report read); no failover route and no paid fallback request. A quota or rate-limit wait tick the script did not request stops the services and fails the run before any retry, and both service loops are bounded by `--max-ticks`. The companion `scripts/mvp/live-remote-client.sh` (bash + python3 standard library, copyable to the second device; secrets read from files and kept in memory only) enrolls with the token file, submits the task with its required goal, streams events until the approval-waiting checkpoint and disconnects, decides the exact-scope approval (the task resumes by itself), waits until the restart is observed (old session refused, service healthy again) and the token file re-enrolls a second session (the bootstrap token file is not backed by a durable token store, so a restarted service re-arms it per the lan-tls section 4/8 re-enrollment note), reconnects the event stream with the saved signed cursor and checks the replayed events are contiguous with no lost or duplicate events reaching `completed`, then checks the foreign-project `403` (task read and stream), revokes the session (`200 {"revoked":true}`) and checks the revoked-cookie `401` and anonymous `401` on the task read and stream. The server script waits for the durable approval checkpoint in the API audit log, stops the first service through its stop file, starts a second service on the same database and run-local stores (no extra seed or injection), waits for task completion and the revocation audit row, holds `HOLD_SECONDS` (default 5 s) so the client can finish its refusal checks, stops the second service through the stop file and prints `ok`/`FAIL` checks: run-local copies and unchanged sources; certificate and token files with private modes; both services reached `product_api_ready` over TLS and exited zero through the stop file; the task waited for approval then completed once with the cited answer; the audit log records submit, approval decision, no resume, two enrollments and the revocation; stored events contiguous from sequence 1 with one `effect_confirmed` and a completed event; no quota or rate-limit wait tick emitted; the broker audit database readable with more than zero and at most three `credential_use` rows for this run; no secret value (enrollment token, vault passphrase, private key material fragments) in stdout/stderr/service database/product API audit database/broker audit database (required target files must exist). The script prints one `open` line: browser UI interaction (browser shell and remote tab over LAN TLS) stays an owner manual step. Fixture proof: `cargo test --locked -p impkeeper-cli --test live_evidence_remote` runs both scripts unchanged over loopback TLS against the rule-enforcing fixture provider (three provider exchanges, no refusal, no secret in outputs or databases) and proves the server script exits non-zero on a route with a missing store and the client script exits non-zero (with the server failing closed) when the enrollment token is refused; a version-2 route with `paid_fallback_authorized: true` and a primary `429 insufficient_quota` keeps the route copy primary-only with zero route-B requests; a loopback provider answering `429` with `Retry-After` stops the service on the first quota/rate-limit wait with exactly one provider request.

- **Separate LAN browser path:** The API-client script does not host the UI, and its enrollment token is one-time. Use a fresh browser pairing against the section 3 `?live=1` flow, or run `node scripts/mvp/live-browser-remote.mjs` (fixture, zero live requests) / `node scripts/mvp/live-browser-remote.mjs --live` (owner only, three expected primary requests, no fallback). The browser script verifies that the task is not yet complete when the browser closes and completes with no browser connected. It does not prove that the close happened after the task entered running, or that a browser-persisted cursor was reused. The API-client scenario checks signed-cursor replay separately. Copy the current `scripts/mvp/live-remote-client.sh` to the LAN device rather than using an older wrapper that requires `owner.reauth`.

## 9. Denial results and canary absence

With the service from section 3 running (observed statuses and bodies):

```bash
# Anonymous (no session cookie) on a task read and on the event stream:
curl -sS -i "$BASE/api/v1/projects/project-a/tasks"
# -> 401 {"error":"authentication required"} (also 401 on the event stream)

# Foreign project B for an authenticated project-A session:
curl -sS -i -H "Cookie: $COOKIE" \
  "$BASE/api/v1/projects/project-b/tasks"
# -> 403 {"error":"project not allowed"} (also on /projects/project-b/tasks/task-demo and /projects/project-b/approvals)

# Revocation:
curl -sS -X POST "$BASE/api/v1/auth/revoke-session" \
  -H "Cookie: $COOKIE" -H "Origin: $ORIGIN" \
  -H "X-CSRF-Token: $CSRF" -H "Content-Type: application/json" \
  -d '{"session_id":"<session_id>"}'
# -> 200 {"revoked":true}; the old cookie then answers 401 {"error":"session expired or revoked"}
# on task reads and a new event-stream subscription; an active stream closes (lan-tls section 7).
```

- A denied tool call targeting project B fails closed with `cross_project` and `tool_dispatched: false` without reading project B (`cargo test --locked -p impkeeper-cli --test report_tool cli_run_denies_project_b_target_without_reading_project_b`); the project-B canaries are checked absent from provider requests, events, outputs and database/WAL bytes there.
- Canary proof on this fixture run: the positive controls over `fixtures/mvp/project-b` and the scans of the run directory and the export are run after the export is written in [section 10](#10-redacted-trace-and-usage-report-commands-accepted-wp10-cli); that section records the exact commands and observed output.
- **Owner live step (owner-executed; agent sessions never call a provider):** `bash scripts/mvp/live-isolation.sh` (`REPO`, `BIN`, `WORKER`, `ROUTE_FILE`, `RUN_ROOT`, `TASK_ID` overridable). It copies the route file's stores and a primary-only run-local route copy (version 1, failover object removed) into a fresh run directory (mode 0600, source route and stores untouched), places a copy of `fixtures/mvp/project-b` beside the run directory, runs one project-A read task with `impkeeper run --approve-read` (two requests to route A: the tool turn and the citation turn; no failover route and no route-B request authorized) and prints `ok`/`FAIL` checks: the cited answer and one `effect_confirmed`; the positive canary controls on `fixtures/mvp/project-b`; both canaries absent from every regular file under the run directory (`scan-canaries`: database with WAL/SHM sidecars when present, logs, export, route and store copies, project-a copy, replay/trace outputs); events and trace canary-free; `usage-report --export --canary` single-line and canary-free and `telemetry_redaction` fail-closed with no file written when a registered canary string is in the payload; project-B access denied without a read (project root bound to the project-B directory, report path escaping into project B, and a report-worker project-a copy whose report symlinks into project B, each refused with no database created and no canary in the output); only the primary route credential used, with more than zero and at most two `credential_use` rows for this run in a readable broker audit database; source route and stores unchanged, including an initially absent source `broker_audit_db` path and any new `-wal`/`-shm` sidecar beside the source route or its stores. The script prints one `open` line because canary absence in the model input (provider request bodies) is not observable on the live route — the product records no request payload. Fixture proof: `cargo test --locked -p impkeeper-cli --test live_evidence_isolation` runs the script unchanged over loopback TLS, asserts both canaries absent from the observed request bodies and proves the script exits non-zero when a canary leaks into the run directory or the route names a missing store, and that a version-2 route with `paid_fallback_authorized: true` and a primary `429 insufficient_quota` on the citation turn keeps the route copy primary-only with zero route-B requests. The model-chosen cross-project tool-target denial (`cross_project`) cannot be forced through the CLI against a real provider and stays covered by `cli_run_denies_project_b_target_without_reading_project_b`. The live result stays open in section 11.
- **Open (owner/live):** closing the remote browser tab while a task is running and verifying progress continues, and the same denial set and canary absence on the live provider route; record in section 11.

## 10. Redacted trace and usage report commands (accepted WP10 CLI)

See the [telemetry contract CLI surface](../contracts/telemetry-contracts.md#cli-surface) for exact keys, labels and failure labels. Commands against the demo database (observed):

```bash
"$BIN" usage-report --db "$DEMO/service.sqlite" --project project-a --task task-demo
"$BIN" usage-report --db "$DEMO/service.sqlite" --project project-a --task task-demo --json
"$BIN" usage-report --db "$DEMO/service.sqlite" --project project-a --task task-demo --trace
"$BIN" usage-report --db "$DEMO/service.sqlite" --project project-a --task task-demo --trace --json
"$BIN" usage-report --db "$DEMO/service.sqlite" --project project-a --task task-demo \
  --export "$DEMO/export.json" \
  --canary MVP_PROJECT_B_REPORT_CANARY_4417 --canary MVP_PROJECT_B_SOURCE_CANARY_4417
```

Canary proof (run after the export above exists; `scan-canaries` scans every regular file recursively under `--dir`, including the project copy, logs, databases with WAL/SHM and the export):

```bash
"$BIN" scan-canaries --dir fixtures/mvp/project-b --canary MVP_PROJECT_B_REPORT_CANARY_4417
"$BIN" scan-canaries --dir fixtures/mvp/project-b --canary MVP_PROJECT_B_SOURCE_CANARY_4417
"$BIN" scan-canaries --dir "$DEMO" --canary MVP_PROJECT_B_REPORT_CANARY_4417
"$BIN" scan-canaries --dir "$DEMO" --canary MVP_PROJECT_B_SOURCE_CANARY_4417
```

- Observed canary scans: the two positive controls over `fixtures/mvp/project-b` exit 1 with `{"clean":false,"files_scanned":3,"findings":["fixtures/mvp/project-b/reports/test-report.json","fixtures/mvp/project-b/src/lib.rs"]}` and `{"clean":false,"files_scanned":3,"findings":["fixtures/mvp/project-b/src/lib.rs"]}`, each with `error: canary found: scan gate fails closed` on stderr. Both scans of `$DEMO` with the service still running (12 files: `audit.db`, `export.json`, the four files under `project-a`, `out/fixture-provider.log`, `out/serve.err`, `out/serve.log`, and `service.sqlite` with `-shm`/`-wal`) exit 0 with `{"clean":true,"files_scanned":12,"findings":[]}`. The direct fixture `cargo test` copy and target stay under `$CONFIG` (section 2), so no `Cargo.lock` or target artifacts are added under `$DEMO`.
- Observed human report (excerpt): `impkeeper usage report (telemetry contract 2)`, `project: project-a`, `task: task-demo`, `elapsed_seconds: calculated=3`, `waiting_seconds: calculated=1`, `waiting_by_reason: approval: calculated=1` (every other reason 0), `token_totals` rows with `records=0` and `unknown` sums (never `0`), `cache_hit_rate_percent: unknown`, `cost` buckets `none` and zero record counts, `task_outcome: measured=completed`, `attempts: calculated=1`, `retries: calculated=0`.
- Observed trace (`--trace`): `impkeeper task trace (telemetry contract 2)`, `limit: 256`, `truncated: false`, `entries: 16`, one line per entry, including exactly one `event/effect_confirmed` (`source_ref` `event:12`).
- Observed `--json` outputs are the exact `UsageReport` and `TaskTrace` records (contract version 2, no wrapper); the export writes one compact single-line `TelemetryExport` JSON (no trailing newline) and exits 0. The export and the run directory are covered by the canary scan above. An existing export target is refused (`telemetry_export_exists`), fail-closed refusals exit 1 with one `error: <telemetry_*>` line on stderr (never echoing a canary).
- Bounded deletion (dry-run by default; never automatic):

  ```bash
  BEFORE=$(($(date +%s)+60))
  "$BIN" telemetry-prune --db "$DEMO/service.sqlite" --project project-a --task task-demo --before "$BEFORE"
  sqlite3 "$DEMO/service.sqlite" ".backup $CONFIG/service-copy.sqlite"
  "$BIN" telemetry-prune --db "$CONFIG/service-copy.sqlite" --project project-a --task task-demo --before "$BEFORE" --confirm
  ```

  Observed dry-run: `mode: dry_run`, `eligible_events: 14`, `pruned_events: 0`, `eligible_cost_evidence: 0`, `cutoff_seq: 15`, `retention_floor_min_seq: unknown`. The `--confirm` step runs against a properly backed-up copy under `$CONFIG` (outside `$DEMO`, so the run-directory file count stays 12 and the demo database is not mutated for the section 10 reports; do not plain-`cp` a WAL database) and reports `mode: confirmed`, `pruned_events: 14`, `retention_floor_min_seq: 15`; `--before 0` exits 1 with `error: telemetry_prune_refused`; more than 256 eligible events returns `error: telemetry_limit`.

- **Owner live step (owner-executed; agent sessions never call a provider):** `bash scripts/mvp/live-report.sh [--reference-dir DIR | --with-reference] RUN_DIR` (`REPO`, `BIN`, `WORKER`, `RUN_ROOT`, `TASK_ID`, `PROJECT`, `GOAL`, `EXPECTED_ANSWER`, `EXPECTED_EFFECTS`, `REFERENCE_DIR` overridable). `RUN_DIR` is a finished run directory in the `live-restart-run.sh` layout (`orchestrator.sqlite`, `serve-*.out`/`run.out`/`outcome.json` runner logs, project copy, `route.json` with its store copies); the task id defaults to `second-task.txt`, `first-task.txt` or the single task row. The script reads the source run directory strictly read-only (database content digest plus every non-sidecar file byte-identical before and after; SQLite read-only connections may create transient `-wal`/`-shm` sidecars) and writes its artifacts to a fresh workspace under `RUN_ROOT` (mode 0700): `usage-report --trace --json`, the human and `--json` usage reports, and the single-line `--export --canary` export (both project-B canaries registered). It then prints `ok`/`FAIL`/`open` checks: source layout complete; positive canary control over `fixtures/mvp/project-b`; source run directory canary scan clean; trace valid, task-matched and canary/raw-key-free; human and JSON usage reports agree and are canary-free; export single-line, equal to the report commands' trace and usage report and canary-free; workspace canary scan clean (run after the reference run wrote all its outputs, covering source outputs, reference route/stores, reference database and reference outputs, plus a given reference run directory scanned separately); read-only proof (route origin stores checked with their -wal/-shm sidecars and an initially absent broker_audit_db path); and the completed cited answer with exactly one `effect_confirmed` (usage report, trace and database). Running it without `--with-reference` makes **no provider call at all** (comparison checks print as `open`). `--reference-dir DIR` compares against a second finished run directory without any provider call. `--with-reference` executes one uninterrupted reference task (`impkeeper run --approve-read` on a fresh database with a primary-only version-1 run-local copy of the source run's route — the failover object is removed, so no second route is configured or authorized even when the source route is version 2 with `paid_fallback_authorized: true` — stores and project) and authorizes **two requests to the route's primary provider** (tool turn and citation turn, at most 1024 output tokens per request; no failover route request is authorized); the executed reference run must record more than zero and at most two primary credential_use rows in a readable broker audit database. The comparison prints the same outcome, the same cited answer and the same number of `effect_confirmed`, classifies expected restart, failover and usage differences: quota and elapsed time, waiting-phase transitions, service invocation count, a single recorded handover and its extra attempt/rotation, and different token sums when token evidence labels and record counts agree. It still fails on any other difference (`unexpected difference`), including non-quota waiting, token evidence labels/counts and cost evidence. The report commands themselves register both project-B canaries as stdout guards. One `open` line states that the cited answer is not persisted in the orchestrator database or the telemetry export, so the script reads it from the runner JSON output logs in the run directory; a run directory without those logs fails the cited-answer check rather than guessing. Fixture proof: `cargo test --locked -p impkeeper-cli --test live_evidence_report` builds the `live-restart-run.sh` layout on the loopback TLS rule-enforcing provider, runs the script unchanged for the given-reference and `--with-reference` cases (two primary requests for the restart turns plus two for the reference turns, zero to the denied fallback), proves no provider call without `--with-reference`, and proves the script exits non-zero for a missing cited answer in the logs, a reference run citing a different answer, a leaked project-B canary in the source run directory or the given reference directory, and a `--with-reference` route naming a missing store; a version-2 route with `paid_fallback_authorized: true` and a primary `429 insufficient_quota` on the reference continuation keeps the reference route copy primary-only with zero route-B requests. A separate loopback test covers paid handover followed by a primary-only reference: one DeepSeek and one Mistral fixture request for the handover, two DeepSeek fixture requests for the reference, one confirmed read per task, and different observed token sums. The [fresh live handover comparison](../packages/evidence/WP15-integration-release-slices.md#owner-live-run--both-providers-and-uninterrupted-comparison-2026-12-26) passed on 2026-12-26.

## 11. Fixture versus live evidence and the owner live-evidence checklist

Everything reproduced with the loopback fixture provider in sections 1–10 is **fixture evidence**: synthetic fixture project, recorded WP04 SSE turns, synthetic placeholder secrets, a loopback process on `127.0.0.1`, no provider account, credential, spend or external network. It demonstrates the control flow only and **cannot pass the MVP gate**. The live layer below requires owner authorization, real credentials, spend ceilings from [Round 20](../round-20-decisions.md), the recorded live smoke runbook ([live-smoke.md](live-smoke.md)), a real second LAN device ([lan-tls.md](lan-tls.md)) and owner manual checks; every row is **open** until the owner fills it with real run ids/SHAs and outputs. Never paste secret values into this runbook or a commit.

| Step | Fixture-reproducible now (sections 1–10) | Live owner evidence (open — fill after the run) |
|---|---|---|
| Provider A live smoke run | none (no network) | [live 2026-12-24](../packages/evidence/WP03-provider-adapters-slices.md#live-evidence--api-key-smoke-runs-2026-12-24): DeepSeek API key, `deepseek-flash`, `completed`; JSON output not retained; [demo-day smoke completed](../packages/evidence/WP15-integration-release-slices.md#owner-live-run--both-providers-and-uninterrupted-comparison-2026-12-26) |
| Provider B live smoke run | none (no network) | [live 2026-12-24](../packages/evidence/WP03-provider-adapters-slices.md#live-evidence--api-key-smoke-runs-2026-12-24): Mistral API key, `mistral-small-2603`, `completed` (one earlier `quota_exhausted` run); JSON output not retained; [demo-day smoke completed](../packages/evidence/WP15-integration-release-slices.md#owner-live-run--both-providers-and-uninterrupted-comparison-2026-12-26) |
| Provider A task run and expected answer | sections 2–5 with the loopback fixture route | partly recorded 2026-12-24: [`run` on `deepseek-flash`](../packages/evidence/WP05-orchestrator-slices.md#live-evidence--first-provider-a-task-run-2026-12-24), task `first-live-run`, one `effect_confirmed`, cited answer; [trace/usage export](../packages/evidence/WP15-integration-release-slices.md#live-evidence--trace-exports-of-earlier-live-runs-2026-12-25) |
| UI close and service restart after checkpoint | section 6 (pending approval survived restart; one `effect_confirmed`) and the owner restart script against the loopback rule-provider fixture in [quota-wait primary-route retry](../packages/evidence/WP05-orchestrator-slices.md#accepted-slice--quota-wait-primary-route-retry-fixture-backed) | [live 2026-12-24](../packages/evidence/WP05-orchestrator-slices.md#live-evidence--restart-after-checkpoint-on-the-live-route-2026-12-24): service-level restart via the unchanged script, run directory `20261224T173909Z-restart-4tkH`, two real DeepSeek requests, one `effect_confirmed`, one confirmed journal row, cited answer, zero Mistral uses, source route/stores untouched; redacted trace and export: [live 2026-12-25](../packages/evidence/WP15-integration-release-slices.md#live-evidence--owner-run-scripts-2026-12-25); UI-attached variant: [live 2026-12-26](../packages/evidence/WP15-integration-release-slices.md#live-evidence--browser-reconnect-passed-2026-12-26), restart and final reconnect passed with all 14 events and one `effect_confirmed` |
| Quota error injection at the adapter boundary + provider-B handover | section 7 fixture A (injected 429, wait, no spend) and fixture B (real-process `provider_route_failover` tests) | [live 2026-12-24](../packages/evidence/WP05-orchestrator-slices.md#live-evidence--injected-quota-denial-and-provider-b-handover-2026-12-24): injected 429, one live request each to DeepSeek and Mistral, one `effect_confirmed`; [trace export](../packages/evidence/WP15-integration-release-slices.md#live-evidence--trace-exports-of-earlier-live-runs-2026-12-25) |
| Fallback denial and wait without spending | section 7 fixture A (zero further requests, zero cost records) and fixture B (`run_v2_file_denial_caps_stored_authorization_without_route_b_request`) | [live 2026-12-24](../packages/evidence/WP05-orchestrator-slices.md#live-evidence--injected-quota-denial-and-provider-b-handover-2026-12-24): `waiting_for_quota`, no Mistral credential use, exclusion `paid_fallback_not_authorized`; [export](../packages/evidence/WP15-integration-release-slices.md#live-evidence--trace-exports-of-earlier-live-runs-2026-12-25) holds no cost records, which does not prove no spend; [owner run 2026-12-26](../packages/evidence/WP15-integration-release-slices.md#live-evidence--quota-denial-and-write-controls-2026-12-26): injected denial and write controls passed |
| Second LAN device over TLS | section 8 fixture tests (`service_product_api`, `certificate`) and the recorded 2026-12-23 run with a loopback fixture provider route | [live 2026-12-25](../packages/evidence/WP15-integration-release-slices.md#live-evidence--owner-run-scripts-2026-12-25): `agentrunner` over LAN TLS with the DeepSeek route, restart, replay, revocation and refusals `ok`; certificate fingerprint/validity: kept in the run directory `certificate.json`; headless browser: [live 2026-12-26](../packages/evidence/WP15-integration-release-slices.md#live-evidence--browser-reconnect-passed-2026-12-26); manual browser check: `<pending>` |
| Denials: anonymous, revoked, foreign project B, canary absence | sections 9–10 (401/403 bodies in section 9, canary scans clean in section 10) | [live 2026-12-25](../packages/evidence/WP15-integration-release-slices.md#live-evidence--owner-run-scripts-2026-12-25): anonymous, revoked, foreign project B and canary scans `ok`; canary absence in model input not observable live |
| Remote browser disconnect while progress continues | not reproducible in the fixture layer (no browser); service ticks continue without a client | [live 2026-12-26](../packages/evidence/WP15-integration-release-slices.md#live-evidence--browser-reconnect-passed-2026-12-26): remote browser closed before completion, task completed without a client and replayed all 14 events after reconnect; earlier run: [trace export](../packages/evidence/WP15-integration-release-slices.md#live-evidence--trace-exports-of-earlier-live-runs-2026-12-25) |
| DeepSeek model id and price snapshot | none | model id `deepseek-flash` served a [live run 2026-12-24](../packages/evidence/WP03-provider-adapters-slices.md#live-evidence--api-key-smoke-runs-2026-12-24); the [official price snapshot confirmed on 2026-12-26](../packages/evidence/WP03-provider-adapters-slices.md#price-snapshot-confirmation--2026-12-26-owner-confirmed-deepseek-flash-only) is separate evidence, not a reconstruction of actual charges |
| Independent agent review and owner manual desktop checks | not applicable | [independent pre-demo review](../packages/evidence/WP15-integration-release-slices.md#independent-pre-demo-review); desktop checks [owner-reported on 2026-12-25](../packages/evidence/WP15-integration-release-slices.md#owner-reported-evidence--manual-desktop-checks-2026-12-25) on a build without pause, and [owner-reported durable pairing check](../packages/evidence/WP15-integration-release-slices.md#owner-check-on-the-delivered-build-2026-12-26) on `ce85c3c` |

When the owner records a live run, keep the live result separate from fixture evidence: link the run/SHA, state the command and observations, label the injected quota failure as injected, and do not claim a localhost-only run as MVP evidence. Follow-up work outside this runbook (release contract, full end-to-end scenario suite, readiness matrix, independent reviews, packaging, upgrade/restore, Hermes migration) stays in [the WP15 brief](../packages/WP15-integration-release.md).

## 12. Owner sequence — both providers and uninterrupted comparison

Build `cargo build --locked -p impkeeper-cli --bins` on the reviewed candidate. Use the existing seeded provider route and smoke ledger; stop on a refusal, a failed smoke outcome or a budget warning. Commands that call a provider are for the owner only. Do not repeat a live step to diagnose a report failure.

| Owner step | DeepSeek requests | Mistral requests |
| --- | ---: | ---: |
| One fresh [live smoke](live-smoke.md) per provider (`deepseek-flash`, `mistral-small-2603`), with each route's reviewed rates and billing currency | 1 | 1 |
| `bash ~/.local/share/impkeeper/live-quota-run.sh handover` — explicit paid fallback authorization for this run only | 1 | 1 |
| `bash scripts/mvp/live-report.sh --with-reference "$HANDOVER_DIR"` — use the just-printed run directory; reference is DeepSeek only | 2 | 0 |
| **Expected total for the smoke, handover and comparison** | **4** | **2** |

The injected request in the handover makes no provider connection. The test expects one confirmed read and the same cited answer as the uninterrupted reference. The segment above does not restart the handover service or exercise a remote browser. Use the recorded restart, denial and LAN evidence in section 11; if a fresh browser run is needed, section 8's `--live` step expects three additional DeepSeek requests and zero Mistral requests. These are successful-path counts, not billing receipts or a universal transport cap. The prior second-device browser run only establishes that completion happened after disconnect; the stricter running-state check and the complete single-task restart/handover/LAN sequence remain open. For an already retained matching uninterrupted reference, `--reference-dir "$REFERENCE_DIR"` costs zero requests; without either reference option the report costs zero requests and leaves comparison open.

## 13. Owner sequence — one task through the whole scenario

`scripts/mvp/single-task.sh` drives [work plan](../work-plan.md#mvp-acceptance-scenario--recover-a-coding-task-remotely) steps 1–5 on one task (`single-task`), headless, with `ok`/`FAIL` lines. It does not cover all of those steps (see below). It reads the seeded version-2 route and stores, works on copies and needs a billed failover route. The command below authorizes **one** billed provider-B request:

```bash
cargo build --locked -p impkeeper-cli --bins
API_ADDR=<lan-ip>:8443 CLIENT_SSH=<user@second-device> SSH_KEY=<key> \
  bash scripts/mvp/single-task.sh --authorize-paid-fallback
```

Without `CLIENT_SSH` the API client runs on the service host, which proves the sequence but not the second device. The device needs key-based SSH, bash, `python3` and access to `API_ADDR`.

Not covered by a passing run, so steps 1–5 are not complete:

- step 1: the task ID and progress are not shown in a live UI by default;
- step 4: the comparison with an uninterrupted run is separate (`live-report.sh`, below);
- step 5: the disconnect during `running` is an API client's, not a browser's, unless `BROWSER=1`; the `BROWSER_SSH` device variant has never been run.

Before service 1, the script checks with `scan-canaries` that the seeded sibling project B holds both canaries, and requires `impkeeper run --report ../project-b/reports/test-report.json` from project A to be refused without creating a database (no provider request).

1. Service 1 (paid fallback denied, `--inject-quota-at-request 2`, `--approve-read`; running the script is that read approval): the client enrolls, submits the task, sees it `running`, persists its cursor and disconnects. Provider A answers the tool turn, the report is read once, the injected 429 parks the task in `waiting_for_quota` and the client replays to that state. Service 1 would wake the task itself after `QUOTA_WAIT_MS` (default 60000, accepted 10000–600000) and send provider A a real request, so the script cuts the client's replay off and stops service 1 after half that time, then requires one runner invocation and exactly two provider-A credential uses.
2. The service restarts with paid fallback authorized and `--inject-quota-at-request 1`: the wake's request to A is injected, the same task is handed to provider B and completes.
3. The client replays from its saved cursor to `completed`, is refused for project B, revokes its session, and revoked and anonymous requests are denied on the task read, a control and the event stream. `trace.json` and `export.json` are written with both project-B canaries registered.

On exit the script deletes its copies of the vault and passphrase, the run's TLS key, the enrollment tokens and the client session values, and moves the seeded project B to `<run dir>.project-b`. The source route and stores are untouched.

| Provider | Real requests | Injected (no connection) | `credential_use` audit rows |
| --- | ---: | ---: | ---: |
| A (DeepSeek) | 1 | 2 | 3 |
| B (Mistral) | 1 | 0 | 1 |

- A second invocation refuses because the run directory `~/.local/share/impkeeper/live-run/single-task` exists. After a failed run, inspect it before choosing a new `RUN_DIR`; do not repeat live steps to diagnose a report failure.
- The `running` window lasts as long as provider A's tool turn. If A answers before the client's check, the run still finishes and ends with `FAIL` on the disconnect lines only.
- `BROWSER=1` lets a browser submit the task and close while the UI shows it `running` (build `ui/dist/web` first; Playwright from `ui/node_modules` or `NODE_PATH`; `CHROMIUM_PATH` for a local browser, `BROWSER_SSH` and `REMOTE_CHROME` for a device; do not set `CLIENT_SSH`). The API client then replays on the service host. The local browser variant passed against the fixture on the development host; the `BROWSER_SSH` variant has not been run. A real browser needs longer than the API client, so it is more likely to miss a short window.
- Trace comparison with an uninterrupted run: `bash scripts/mvp/live-report.sh --reference-dir <retained reference> <run dir>` (no provider request). `--with-reference` does not work on this run directory because its vault copy is deleted.
- Fixture proof (not live evidence): `cargo test --locked -p impkeeper-cli --test single_task_sequence`; CI runs it without the browser variant, which is `IMPKEEPER_BROWSER_DISCONNECT=1` with `CHROMIUM_PATH` set, run locally.
