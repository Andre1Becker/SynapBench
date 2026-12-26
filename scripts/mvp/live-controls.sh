#!/usr/bin/env bash
# Owner-run: write/control product API flow on the seeded live route.
#   bash scripts/mvp/live-controls.sh
#
# The script copies the route file's stores into a fresh run directory (mode
# 0600) and writes a primary-only run-local route copy (version 1, the
# failover object removed, so no second route is configured or authorized) to
# those copies; the source route file and every store under its declared paths
# are only read. It starts a real
# `impkeeper serve --provider-route <run copy> --api-write` process on
# the run-local SQLite database, enrolls a run-local synthetic owner session
# and exercises the write/control product API routes with the project-A fixture
# copy:
# - anonymous product API reads and a control write are refused (401);
# - the route-scope read returns the owner project listing;
# - a goal-bearing task is submitted, waits for the one-time read approval,
#   its approval inbox is read, a wrong scope hash is refused (409) and the
#   exact scope hash is approved;
# - steering increments the version and a stale expected_version is refused;
# - pause and resume use expected_version, a stale resume is refused and the
#   resumed task completes with the cited answer;
# - an emergency stop is activated, a task submitted while it is active makes
#   no provider request and no effect, control resume is refused while stopped,
#   and the release keeps every unselected halted task halted;
# - the approval requested before the emergency stop is refused after release
#   with 409 emergency_stop_authority (ADR 0160), stays pending, and a fresh
#   approval requested after the watermark, once granted, lets the released
#   task resume by itself and complete;
# - the source route file and its store files are unchanged, including an
#   initially absent source broker_audit_db path and any new -wal/-shm sidecar
#   beside the source route or its stores;
# - no unexpected quota or rate-limit wait tick occurred;
# - the broker audit log records more than zero and at most seven
#   credential_use rows for this run (the documented request bound), and its
#   database is readable; an unreadable or missing audit database fails;
# - no secret value appears in the service output, observations, service
#   database, product API audit database or broker audit database (required
#   target files must exist).
#
# Running it authorizes the provider calls: at most seven short chat-completion
# requests to the route file's primary provider (route A). The control task
# reaches the one-time read approval (one initial tool turn), is paused,
# approved and resumed (resumed tool turn and citation turn), which is three
# requests. The
# finding task reaches the one-time read approval, resumes once with the refused
# pre-stop approval still pending (one more initial tool turn and wait), then a
# fresh post-stop approval is decided and the task completes (resumed tool turn
# and citation turn), which is four requests; the task submitted during the
# active emergency stop makes no provider request. Each request is bounded by --max-output-tokens 256, so the
# total is roughly a few thousand tokens on route A. No failover route-B
# request is authorized or made: the run-local route copy is primary-only
# (version 1, failover object removed) even when the source route file is a
# version-2 route with `paid_fallback_authorized: true`, and a quota/rate-limit
# wait tick that this script did not request stops the service and fails the
# run before any retry; `--max-ticks` bounds the service loop.
#
# Checks are printed as `ok  ` / `FAIL` lines on stderr; the script exits
# non-zero if any check fails. The run directory stores the copied provider
# stores, the run-local route copy, the run-local synthetic enrollment token
# file (generated in the run directory,
# mode 0600, never printed), the service database, logs and observations.
#
# `fixed` line: the former known finding that approvals created before an
# emergency stop stay usable after release is fixed by the watermark gate
# (ADR 0160): the pre-stop approval is refused 409 emergency_stop_authority.
set -euo pipefail
umask 077
REPO=${REPO:-/mnt/daten-4/Sourcecode/ImpKeeper}
BIN=${BIN:-$REPO/target/debug/impkeeper}
WORKER=${WORKER:-$(dirname "$BIN")/impkeeper-report-worker}
ROUTE_FILE=${ROUTE_FILE:-$HOME/.local/share/impkeeper/live-route/route-v2.json}
RUN_ROOT=${RUN_ROOT:-$HOME/.local/share/impkeeper/live-run}
PROJECT=project-a
GOAL='Read the saved test report and state which test failed and at which file and line.'
EXPECTED_ANSWER='`rejects_empty_name` failed at `src/validation.rs:27`.'
POLL_MILLIS=${POLL_MILLIS:-200}
WAIT_TIMEOUT=${WAIT_TIMEOUT:-120}
if (( POLL_MILLIS > 0 )); then
  MAX_TICKS=${MAX_TICKS:-$(( WAIT_TIMEOUT * 1000 / POLL_MILLIS * 4 + 1000 ))}
else
  MAX_TICKS=${MAX_TICKS:-5000}
fi

help=$("$BIN" serve --help)
for flag in --provider-route --api-write --api-enrollment-token-file --worker; do
  [[ $help == *"$flag"* ]] || {
    echo "rebuild first: cargo build -p impkeeper-cli --bins" >&2
    exit 1
  }
done
[[ -x "$WORKER" ]] || {
  echo "FAIL report worker binary not found beside BIN: $WORKER" >&2
  exit 1
}
[[ -d "$REPO/fixtures/mvp/project-a" ]] || {
  echo "FAIL project-A fixture not found under REPO: $REPO" >&2
  exit 1
}

mkdir -p -- "$RUN_ROOT"
WORKSPACE=$(mktemp -d -- "$RUN_ROOT/$(date -u +%Y%m%dT%H%M%SZ)-controls-XXXX")
RUN="$WORKSPACE/run"
mkdir -m 700 -- "$RUN"
echo "run directory: $RUN" >&2
echo "workspace: $WORKSPACE" >&2
cp -r -- "$REPO/fixtures/mvp/project-a" "$RUN/project-a"

# Copy the route file's stores into the run directory, rewrite the run-local
# route copy to those copies, and record source hashes for the unchanged check.
python3 - "$ROUTE_FILE" "$WORKSPACE" "$RUN" <<'PY'
import hashlib, json, os, pathlib, shutil, sys

source, workspace, run_dir = (pathlib.Path(value) for value in sys.argv[1:4])
with open(source) as handle:
    route = json.load(handle)
if not isinstance(route, dict) or route.get("version") not in (1, 2):
    sys.exit("FAIL: route file is not a version-1 or version-2 operator route")
if route.get("version") == 2 and not isinstance(route.get("failover"), dict):
    sys.exit("FAIL: version-2 route file has no failover object")
stores = run_dir / "stores"
stores.mkdir(mode=0o700)
fields = [
    "vault_file",
    "vault_passphrase_file",
    "grant_store_file",
    "broker_audit_db",
    "capability_db",
    "ca_certificate_file",
]
rewritten = dict(route)
sources = [source]
for field in fields:
    value = route.get(field)
    if value is None:
        continue
    origin = pathlib.Path(value)
    target = stores / origin.name
    if target.exists():
        sys.exit(f"FAIL: store name collision for {origin.name}")
    if not origin.exists():
        if field == "broker_audit_db":
            rewritten[field] = str(target)
            sources.append(origin)
            continue
        sys.exit(f"FAIL: route field {field} path does not exist: {origin}")
    shutil.copy2(origin, target)
    os.chmod(target, 0o600)
    sources.append(origin)
    for suffix in ("-wal", "-shm"):
        sidecar = pathlib.Path(f"{origin}{suffix}")
        if sidecar.exists():
            sidecar_target = stores / f"{origin.name}{suffix}"
            shutil.copy2(sidecar, sidecar_target)
            os.chmod(sidecar_target, 0o600)
            sources.append(sidecar)
    rewritten[field] = str(target)
# Primary-only run-local copy: drop every failover route and downgrade to the
# version-1 loader shape (no failover key) so nothing authorizes a second route.
rewritten["version"] = 1
rewritten.pop("failover", None)
if rewritten.get("version") != 1 or "failover" in rewritten:
    sys.exit("FAIL: run-local route copy is not primary-only version 1")
route_copy = run_dir / "route.json"
with open(route_copy, "w") as handle:
    json.dump(rewritten, handle)
os.chmod(route_copy, 0o600)
hashes = {
    str(path): (hashlib.sha256(path.read_bytes()).hexdigest() if path.exists() else None)
    for path in sources
}
(workspace / "source-hashes.before").write_text(json.dumps(hashes))
(workspace / "source-paths").write_text(json.dumps([str(p) for p in sources]))
PY
echo "route and store copies prepared under $RUN" >&2

# High-water mark of the run-local broker audit copy before the service starts,
# so credential_use rows are counted for this run only.
python3 - "$RUN/route.json" "$WORKSPACE/broker-audit-before" <<'PY'
import contextlib, json, os, sqlite3, sys

with open(sys.argv[1]) as handle:
    route = json.load(handle)
path = route["broker_audit_db"]
before = 0
if os.path.exists(path):
    try:
        with contextlib.closing(
            sqlite3.connect(f"file:{path}?mode=ro", uri=True)
        ) as db:
            before = db.execute(
                "select coalesce(max(seq), 0) from audit_log"
            ).fetchone()[0]
    except sqlite3.Error:
        before = 0
with open(sys.argv[2], "w") as handle:
    handle.write(str(before))
PY

# Run-local synthetic API boundary secrets (never printed, mode 0600).
python3 - "$RUN/enroll.token" <<'PY'
import os, pathlib, secrets, sys

enroll = pathlib.Path(sys.argv[1])
enroll.write_text("enroll-" + secrets.token_hex(32))
os.chmod(enroll, 0o600)
PY

PID=""
process_running() {
  python3 - "$1" <<'PY'
import sys
try:
    with open(f"/proc/{sys.argv[1]}/stat") as handle:
        state = handle.read().split()[2]
except OSError:
    sys.exit(1)
sys.exit(0 if state != "Z" else 1)
PY
}
wait_process_exit() {
  local pid=$1 timeout=$2
  local deadline=$((SECONDS + timeout))
  while process_running "$pid"; do
    if (( SECONDS >= deadline )); then
      return 1
    fi
    sleep 0.1
  done
  return 0
}
cleanup() {
  if [ -n "$PID" ] && process_running "$PID"; then
    touch "$RUN/service.stop" 2>/dev/null || true
    if ! wait_process_exit "$PID" 5; then
      kill -9 "$PID" 2>/dev/null || true
    fi
    wait "$PID" 2>/dev/null || true
  fi
}
trap cleanup EXIT

"$BIN" serve \
  --db "$RUN/orchestrator.sqlite" \
  --project "$PROJECT" \
  --project-root "$RUN/project-a" \
  --report reports/test-report.json \
  --provider-route "$RUN/route.json" \
  --max-output-tokens 256 \
  --owner live-controls-serve \
  --worker "$WORKER" \
  --poll-millis "$POLL_MILLIS" \
  --max-ticks "$MAX_TICKS" \
  --stop-file "$RUN/service.stop" \
  --api-addr 127.0.0.1:0 \
  --api-allowed-origin http://localhost:5173 \
  --api-audit-db "$RUN/audit.db" \
  --api-enrollment-token-file "$RUN/enroll.token" \
  --api-write --ask-read >"$RUN/serve.out" 2>"$RUN/serve.err" &
PID=$!

ADDR=$(python3 - "$RUN/serve.out" "$PID" "$WAIT_TIMEOUT" <<'PY'
import json, sys, time

log, pid, timeout = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])


def alive():
    try:
        with open(f"/proc/{pid}/stat") as handle:
            return handle.read().split()[2] != "Z"
    except OSError:
        return False


deadline = time.time() + timeout
while time.time() < deadline:
    try:
        with open(log) as handle:
            lines = handle.read().splitlines()
    except OSError:
        lines = []
    for line in lines:
        try:
            value = json.loads(line)
        except ValueError:
            continue
        if value.get("kind") == "product_api_ready":
            print(value.get("address"))
            sys.exit(0)
    if not alive():
        sys.exit("service exited before the product API ready line")
    time.sleep(0.05)
sys.exit("timed out waiting for the product API ready line")
PY
)
echo "product API ready at $ADDR" >&2

SEQ_RC=0
python3 - "$ADDR" "$RUN" "$WAIT_TIMEOUT" "$PID" "$PROJECT" "$GOAL" "$WORKSPACE" <<'PY' || SEQ_RC=$?
import contextlib
import http.client
import json
import os
import pathlib
import sqlite3
import sys
import time

addr, run, timeout, pid, project, goal, workspace = sys.argv[1:8]
timeout = int(timeout)
pid = int(pid)
host, port_text = addr.rsplit(":", 1)
port = int(port_text)
origin = "http://localhost:5173"
route = json.loads((pathlib.Path(run) / "route.json").read_text())
broker_audit_db = route["broker_audit_db"]
broker_audit_base = int(
    (pathlib.Path(workspace) / "broker-audit-before").read_text().strip()
)
approval_keys = [
    "approval_id",
    "project_id",
    "task_id",
    "tool",
    "operation",
    "target",
    "parameters",
    "credential_scope",
    "risk",
    "scope_hash",
    "status",
    "created_at",
    "expires_at",
    "one_time",
    "decided_at",
    "decided_by",
]
obs = {}


def alive():
    try:
        with open(f"/proc/{pid}/stat") as handle:
            return handle.read().split()[2] != "Z"
    except OSError:
        return False


def query(db_path, sql, params=()):
    if not os.path.exists(db_path):
        return []
    try:
        with contextlib.closing(
            sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=5)
        ) as db:
            return db.execute(sql, params).fetchall()
    except sqlite3.Error:
        return []


def broker_query(sql, params=()):
    if not os.path.exists(broker_audit_db):
        raise RuntimeError("broker audit database is missing")
    try:
        with contextlib.closing(
            sqlite3.connect(f"file:{broker_audit_db}?mode=ro", uri=True, timeout=5)
        ) as db:
            return db.execute(sql, params).fetchall()
    except sqlite3.Error as error:
        raise RuntimeError(f"broker audit database is unreadable: {error}") from error


def credential_uses():
    rows = broker_query(
        "select count(*) from audit_log where seq > ?1 and action = 'credential_use'",
        (broker_audit_base,),
    )
    if not rows:
        raise RuntimeError("broker audit credential_use count is unavailable")
    return rows[0][0]


def task_status(task_id):
    rows = query(
        os.path.join(run, "orchestrator.sqlite"),
        "select status from tasks where task_id = ?1",
        (task_id,),
    )
    return rows[0][0] if rows else None


def effect_total():
    rows = query(
        os.path.join(run, "orchestrator.sqlite"),
        "select count(*) from events where type = 'effect_confirmed'",
    )
    return rows[0][0] if rows else 0


def task_effects(task_id):
    rows = query(
        os.path.join(run, "orchestrator.sqlite"),
        "select count(*) from events where type = 'effect_confirmed' and task_id = ?1",
        (task_id,),
    )
    return rows[0][0] if rows else 0


def halted_present(task_id, epoch):
    rows = query(
        os.path.join(run, "orchestrator.sqlite"),
        "select 1 from emergency_stop_halted_tasks where stop_epoch = ?1 and task_id = ?2",
        (epoch, task_id),
    )
    return bool(rows)


def approval_db_status(task_id):
    rows = query(
        os.path.join(run, "orchestrator.sqlite"),
        "select status from approvals where task_id = ?1 order by seq desc limit 1",
        (task_id,),
    )
    return rows[0][0] if rows else None


class Client:
    def __init__(self):
        self.cookie = None
        self.csrf = None

    def raw(
        self,
        method,
        path,
        body=None,
        headers=None,
        session=True,
        csrf=True,
    ):
        conn = http.client.HTTPConnection(host, port, timeout=20)
        hdrs = {}
        if isinstance(body, (dict, list)):
            body = json.dumps(body).encode()
        elif isinstance(body, str):
            body = body.encode()
        if session and self.cookie:
            hdrs["Cookie"] = f"impkeeper_session={self.cookie}"
        if method != "GET" and session and csrf:
            hdrs["Origin"] = origin
            if self.csrf:
                hdrs["X-CSRF-Token"] = self.csrf
        if body is not None:
            hdrs["Content-Length"] = str(len(body))
            if body:
                hdrs["Content-Type"] = "application/json"
        if headers:
            hdrs.update(headers)
        conn.request(method, path, body=body, headers=hdrs)
        response = conn.getresponse()
        payload = response.read()
        status = response.status
        set_cookie = response.getheader("Set-Cookie")
        conn.close()
        text = payload.decode("utf-8", errors="replace")
        try:
            parsed = json.loads(text) if text else None
        except ValueError:
            parsed = None
        return status, parsed, text, set_cookie


def is_unexpected_quota_wait(tick):
    if tick.get("kind") != "ran":
        return False
    runner = tick.get("runner") or {}
    return runner.get("outcome") == "waiting" and (
        runner.get("wait_reason") == "quota"
        or runner.get("reason") in ("quota", "quota_exhausted", "rate_limited")
        or runner.get("status") == "waiting_for_quota"
    )


class Ticks:
    def __init__(self, path):
        self.path = path
        self.pos = 0
        self.buffer = ""
        self.lines = []
        self.cursor = 0
        self.unexpected_wait = None

    def poll(self):
        try:
            with open(self.path, encoding="utf-8", errors="replace") as handle:
                handle.seek(self.pos)
                data = handle.read()
                self.pos = handle.tell()
        except OSError:
            return
        self.buffer += data
        while "\n" in self.buffer:
            line, self.buffer = self.buffer.split("\n", 1)
            line = line.strip()
            if not line:
                continue
            try:
                value = json.loads(line)
            except ValueError:
                continue
            self.lines.append(value)
            if self.unexpected_wait is None and is_unexpected_quota_wait(value):
                self.unexpected_wait = ran_summary(value)
                raise RuntimeError(
                    "unexpected quota/rate-limit wait tick: "
                    + json.dumps(self.unexpected_wait, sort_keys=True)
                )

    def mark(self):
        self.poll()
        return len(self.lines)

    def wait_next(self, predicate, description):
        deadline = time.time() + timeout
        while time.time() < deadline:
            self.poll()
            for index in range(self.cursor, len(self.lines)):
                value = self.lines[index]
                if predicate(value):
                    self.cursor = index + 1
                    return value
            if not alive():
                raise RuntimeError(f"service exited while waiting for {description}")
            time.sleep(0.05)
        raise RuntimeError(f"timed out waiting for {description}")

    def wait_count(self, predicate, count, description):
        deadline = time.time() + timeout
        while time.time() < deadline:
            self.poll()
            matches = [
                (index, value)
                for index, value in enumerate(self.lines[self.cursor :], self.cursor)
                if predicate(value)
            ]
            if len(matches) >= count:
                self.cursor = matches[count - 1][0] + 1
                return [value for _, value in matches[:count]]
            if not alive():
                raise RuntimeError(f"service exited while waiting for {description}")
            time.sleep(0.05)
        raise RuntimeError(f"timed out waiting for {description}")


def expect(condition, message):
    if not condition:
        raise RuntimeError(message)


def task_summary(body):
    if isinstance(body, dict):
        task = body.get("task")
        if isinstance(task, dict):
            return task
    return None


def approval_summary(approval):
    if not isinstance(approval, dict):
        return None
    return {
        "project_id": approval.get("project_id"),
        "task_id": approval.get("task_id"),
        "tool": approval.get("tool"),
        "operation": approval.get("operation"),
        "target": approval.get("target"),
        "risk": approval.get("risk"),
        "status": approval.get("status"),
        "one_time": approval.get("one_time"),
        "decided_by": approval.get("decided_by"),
        "keys": sorted(approval.keys()),
    }


def sanitize_decision(body):
    if not isinstance(body, dict):
        return None
    return {
        "contract_version": body.get("contract_version"),
        "approval": approval_summary(body.get("approval")),
    }


def sanitize_inbox(status, body):
    if not isinstance(body, dict):
        return {"status": status}
    approvals = body.get("approvals")
    sanitized = {
        "status": status,
        "contract_version": body.get("contract_version"),
        "project_id": body.get("project_id"),
        "truncated": body.get("truncated"),
        "wrapper_keys": sorted(body.keys()),
        "count": len(approvals) if isinstance(approvals, list) else None,
    }
    if isinstance(approvals, list) and approvals:
        first = approvals[0]
        sanitized["first"] = approval_summary(first)
        hash_value = first.get("scope_hash")
        sanitized["scope_hash_format"] = (
            isinstance(hash_value, str)
            and len(hash_value) == 64
            and all(ch in "0123456789abcdef" for ch in hash_value)
        )
    return sanitized


def runner_subset(runner):
    if not isinstance(runner, dict):
        return {}
    keys = (
        "outcome",
        "status",
        "reason",
        "wait_reason",
        "provider_turns",
        "tool_dispatched",
        "journal_state",
        "answer",
        "injected_quota",
    )
    return {key: runner.get(key) for key in keys}


def ran_summary(tick):
    return {
        "kind": tick.get("kind"),
        "task_id": tick.get("task_id"),
        "reason": tick.get("reason"),
        "runner": runner_subset(tick.get("runner")),
    }


client = Client()
ticks = Ticks(os.path.join(run, "serve.out"))

try:
    # Anonymous refusals before enrollment.
    anonymous = {}
    for name, method, path in (
        ("tasks", "GET", f"/api/v1/projects/{project}/tasks"),
        ("approvals", "GET", f"/api/v1/projects/{project}/approvals"),
        ("control", "POST", f"/api/v1/projects/{project}/tasks/task-control/control"),
    ):
        status, body, _, _ = client.raw(
            method, path, body=b"" if method == "POST" else None, session=False
        )
        anonymous[name] = {
            "status": status,
            "error": body.get("error") if isinstance(body, dict) else None,
        }
    obs["anonymous"] = anonymous

    # Enroll one run-local synthetic device session.
    token = (pathlib.Path(run) / "enroll.token").read_text().strip()
    status, body, _, set_cookie = client.raw(
        "POST",
        "/api/v1/auth/enroll",
        body=b"",
        headers={
            "X-Enrollment-Token": token,
            "X-Device-Name": "live-controls-device",
        },
        session=False,
    )
    expect(status == 200 and isinstance(body, dict), f"enrollment failed: {status}")
    expect(
        isinstance(body.get("cookie_value"), str)
        and isinstance(body.get("csrf_token"), str)
        and isinstance(body.get("session_id"), str),
        "enrollment response missing session fields",
    )
    client.cookie = body["cookie_value"]
    client.csrf = body["csrf_token"]
    obs["enroll"] = {
        "status": status,
        "has_set_cookie": bool(set_cookie),
        "has_session_fields": True,
    }

    # Route-scope read.
    status, body, _, _ = client.raw(
        "GET", f"/api/v1/projects/{project}/route-scope"
    )
    obs["route_scope"] = {"status": status, "body": body}

    control_flow = {}
    obs["control_flow"] = control_flow

    # Submit task-control and wait for the approval checkpoint.
    status, body, raw, _ = client.raw(
        "POST",
        f"/api/v1/projects/{project}/tasks",
        body={"task_id": "task-control", "goal": goal},
    )
    control_flow["submit"] = {
        "status": status,
        "body": task_summary(body),
        "goal_in_response": goal in raw,
    }
    expect(status == 201, f"task-control submit failed: {status}")
    tick = ticks.wait_next(
        lambda value: value.get("kind") == "ran"
        and value.get("task_id") == "task-control"
        and (value.get("runner") or {}).get("outcome") == "waiting",
        "task-control approval wait tick",
    )
    control_flow["waiting_tick"] = ran_summary(tick)
    status, body, _, _ = client.raw(
        "GET", f"/api/v1/projects/{project}/tasks/task-control"
    )
    control_flow["detail"] = {"status": status, "task": task_summary(body)}
    detail_task = task_summary(body) or {}
    version = detail_task.get("version")
    expect(isinstance(version, int), "task-control detail version missing")

    # Approval inbox: exactly one pending approval with the exact scope hash.
    status, body, _, _ = client.raw(
        "GET", f"/api/v1/projects/{project}/approvals"
    )
    control_flow["inbox"] = sanitize_inbox(status, body)
    approvals = body.get("approvals") if isinstance(body, dict) else None
    expect(
        status == 200
        and isinstance(approvals, list)
        and len(approvals) == 1
        and approvals[0].get("task_id") == "task-control",
        "task-control approval inbox mismatch",
    )
    approval_id = approvals[0]["approval_id"]
    scope_hash = approvals[0]["scope_hash"]

    # Wrong scope hash is refused and leaves the approval pending.
    wrong_hash = "0" * 64 if scope_hash != "0" * 64 else "1" * 64
    status, body, _, _ = client.raw(
        "POST",
        f"/api/v1/projects/{project}/approvals/{approval_id}/decision",
        body={"decision": "approve", "expected_scope_hash": wrong_hash},
    )
    control_flow["wrong_hash"] = {
        "status": status,
        "error": body.get("error") if isinstance(body, dict) else None,
    }
    status, body, _, _ = client.raw(
        "GET", f"/api/v1/projects/{project}/approvals"
    )
    control_flow["inbox_after_wrong"] = sanitize_inbox(status, body)

    # Steering with a note; a stale expected_version is refused.
    note = "focus the report citation"
    status, body, raw, _ = client.raw(
        "POST",
        f"/api/v1/projects/{project}/tasks/task-control/steer",
        body={
            "expected_version": version,
            "from_step": 0,
            "invalidated_steps": [],
            "invalidated_approvals": [],
            "note": note,
        },
    )
    steered = task_summary(body)
    control_flow["steer"] = {
        "status": status,
        "task": steered,
        "note_in_response": note in raw,
    }
    expect(status == 200 and steered is not None, f"steer failed: {status}")
    steered_version = steered["version"]
    status, body, _, _ = client.raw(
        "POST",
        f"/api/v1/projects/{project}/tasks/task-control/steer",
        body={
            "expected_version": version,
            "from_step": 0,
            "invalidated_steps": [],
            "invalidated_approvals": [],
            "note": note,
        },
    )
    control_flow["steer_stale"] = {
        "status": status,
        "error": body.get("error") if isinstance(body, dict) else None,
    }

    # Pause at a runner-supplied safe-point checkpoint.
    checkpoint = {
        "step": 2,
        "goal": goal,
        "progress": ["read the saved report"],
        "remaining_work": ["cite the failing line"],
        "decisions": ["stay read-only"],
        "dependencies": [],
        "artifacts": [],
        "verification": ["report fixture checked"],
        "usage": {"estimated_tokens": 12, "estimated_cost_micros_eur": 0},
        "pending_approvals": [],
        "external_effects": [],
        "next_step": "resume the citation step",
    }
    status, body, _, _ = client.raw(
        "POST",
        f"/api/v1/projects/{project}/tasks/task-control/control",
        body={
            "action": "pause",
            "expected_version": steered_version,
            "checkpoint": checkpoint,
        },
    )
    paused = task_summary(body)
    control_flow["pause"] = {"status": status, "task": paused}
    expect(status == 200 and paused is not None, f"pause failed: {status}")
    paused_version = paused["version"]

    # Approve the exact scope hash while paused, so nothing resumes early.
    status, body, _, _ = client.raw(
        "POST",
        f"/api/v1/projects/{project}/approvals/{approval_id}/decision",
        body={"decision": "approve", "expected_scope_hash": scope_hash},
    )
    control_flow["approve"] = sanitize_decision(body)
    control_flow["approve"]["status"] = status
    expect(status == 200, f"approval decision failed: {status}")

    # Stale resume is refused; the exact expected_version resumes and completes.
    status, body, _, _ = client.raw(
        "POST",
        f"/api/v1/projects/{project}/tasks/task-control/control",
        body={"action": "resume", "expected_version": steered_version},
    )
    control_flow["resume_stale"] = {
        "status": status,
        "error": body.get("error") if isinstance(body, dict) else None,
    }
    status, body, _, _ = client.raw(
        "POST",
        f"/api/v1/projects/{project}/tasks/task-control/control",
        body={"action": "resume", "expected_version": paused_version},
    )
    control_flow["resume"] = {"status": status, "task": task_summary(body)}
    expect(status == 200, f"resume failed: {status}")
    tick = ticks.wait_next(
        lambda value: value.get("kind") == "ran"
        and value.get("task_id") == "task-control"
        and (value.get("runner") or {}).get("outcome") == "completed",
        "task-control completion tick",
    )
    control_flow["completed_tick"] = ran_summary(tick)

    # Finding flow: a task waits for approval before the emergency stop.
    finding_flow = {}
    obs["finding_flow"] = finding_flow
    status, body, raw, _ = client.raw(
        "POST",
        f"/api/v1/projects/{project}/tasks",
        body={"task_id": "task-finding", "goal": goal},
    )
    finding_flow["submit"] = {
        "status": status,
        "body": task_summary(body),
        "goal_in_response": goal in raw,
    }
    expect(status == 201, f"task-finding submit failed: {status}")
    tick = ticks.wait_next(
        lambda value: value.get("kind") == "ran"
        and value.get("task_id") == "task-finding"
        and (value.get("runner") or {}).get("outcome") == "waiting",
        "task-finding approval wait tick",
    )
    finding_flow["waiting_tick"] = ran_summary(tick)
    status, body, _, _ = client.raw(
        "GET", f"/api/v1/projects/{project}/tasks/task-finding"
    )
    finding_flow["detail"] = {"status": status, "task": task_summary(body)}
    finding_task = task_summary(body) or {}
    finding_version = finding_task.get("version")
    expect(isinstance(finding_version, int), "task-finding detail version missing")

    status, body, _, _ = client.raw(
        "GET", f"/api/v1/projects/{project}/approvals"
    )
    finding_flow["inbox"] = sanitize_inbox(status, body)
    approvals = body.get("approvals") if isinstance(body, dict) else None
    expect(
        status == 200
        and isinstance(approvals, list)
        and len(approvals) == 1
        and approvals[0].get("task_id") == "task-finding",
        "task-finding approval inbox mismatch",
    )
    finding_approval_id = approvals[0]["approval_id"]
    finding_scope_hash = approvals[0]["scope_hash"]
    finding_flow["inbox"]["first"]["approval_id_is_present"] = bool(
        finding_approval_id
    )

    credential_before = credential_uses()
    expect(
        credential_before > 0,
        "broker audit log recorded no credential_use before the emergency stop",
    )
    effects_before = effect_total()
    finding_flow["before_stop"] = {
        "credential_use": credential_before,
        "effect_confirmed_total": effects_before,
    }

    # Activate the emergency stop.
    status, body, _, _ = client.raw(
        "POST", "/api/v1/emergency-stop", body={}
    )
    finding_flow["stop_activate"] = {
        "status": status,
        "contract_version": body.get("contract_version")
        if isinstance(body, dict)
        else None,
        "emergency_stop": body.get("emergency_stop")
        if isinstance(body, dict)
        else None,
    }
    expect(status == 200, f"emergency stop activate failed: {status}")
    stop_state = body["emergency_stop"]
    stop_version = stop_state["version"]

    stop_mark = ticks.mark()
    ticks.cursor = stop_mark

    # Submit a task while the stop is active.
    status, body, raw, _ = client.raw(
        "POST",
        f"/api/v1/projects/{project}/tasks",
        body={"task_id": "task-stopped", "goal": goal},
    )
    finding_flow["task_stopped_submit"] = {
        "status": status,
        "body": task_summary(body),
        "goal_in_response": goal in raw,
    }

    # Control resume is blocked while the stop is active.
    status, body, _, _ = client.raw(
        "POST",
        f"/api/v1/projects/{project}/tasks/task-finding/control",
        body={"action": "resume", "expected_version": finding_version},
    )
    finding_flow["resume_while_stopped"] = {
        "status": status,
        "error": body.get("error") if isinstance(body, dict) else None,
    }

    # The pre-stop approval is still listed pending during the stop.
    status, body, _, _ = client.raw(
        "GET", f"/api/v1/projects/{project}/approvals"
    )
    finding_flow["inbox_during_stop"] = sanitize_inbox(status, body)

    # Let the loop poll several times while stopped.
    ticks.wait_count(
        lambda value: value.get("kind") == "busy"
        and value.get("reason") == "emergency_stop_active",
        3,
        "halted ticks while emergency stop active",
    )
    ticks.poll()
    window = ticks.lines[stop_mark:]
    finding_flow["ticks_while_stopped"] = {
        "halted": sum(
            1
            for value in window
            if value.get("kind") == "busy"
            and value.get("reason") == "emergency_stop_active"
        ),
        "ran_task_stopped": any(
            value.get("kind") == "ran" and value.get("task_id") == "task-stopped"
            for value in window
        ),
        "ran_any": [
            ran_summary(value) for value in window if value.get("kind") == "ran"
        ],
    }
    credential_during = credential_uses()
    finding_flow["db_while_stopped"] = {
        "credential_use": credential_during,
        "credential_use_unchanged": credential_during == credential_before,
        "effect_confirmed_total": effect_total(),
        "task_stopped_effects": task_effects("task-stopped"),
        "task_stopped_status": task_status("task-stopped"),
        "task_finding_status": task_status("task-finding"),
        "halted_task_stopped": halted_present("task-stopped", 1),
        "halted_task_finding": halted_present("task-finding", 1),
        "approval_status": approval_db_status("task-finding"),
    }

    # Stale release version is refused; the real release selects task-finding.
    status, body, _, _ = client.raw(
        "POST",
        "/api/v1/emergency-stop/release",
        body={
            "expected_version": stop_version + 1,
            "selected": [{"project_id": project, "task_id": "task-finding"}],
        },
    )
    finding_flow["release_stale"] = {
        "status": status,
        "error": body.get("error") if isinstance(body, dict) else None,
    }
    status, body, _, _ = client.raw(
        "POST",
        "/api/v1/emergency-stop/release",
        body={
            "expected_version": stop_version,
            "selected": [{"project_id": project, "task_id": "task-finding"}],
        },
    )
    finding_flow["release"] = {
        "status": status,
        "contract_version": body.get("contract_version")
        if isinstance(body, dict)
        else None,
        "emergency_stop": body.get("emergency_stop")
        if isinstance(body, dict)
        else None,
    }
    expect(status == 200, f"emergency stop release failed: {status}")
    status, body, _, _ = client.raw("GET", "/api/v1/emergency-stop")
    finding_flow["report_after_release"] = {
        "status": status,
        "contract_version": body.get("contract_version")
        if isinstance(body, dict)
        else None,
        "emergency_stop": body.get("emergency_stop")
        if isinstance(body, dict)
        else None,
        "report": body.get("report") if isinstance(body, dict) else None,
    }

    # Let the loop poll after the release: the unselected task-stopped stays
    # halted and no provider call or effect happens.
    release_mark = ticks.mark()
    ticks.cursor = release_mark
    ticks.wait_count(
        lambda value: "tick" in value, 3, "ticks after emergency stop release"
    )
    ticks.poll()
    window_after = ticks.lines[release_mark:]
    credential_after_release = credential_uses()
    finding_flow["ticks_after_release"] = {
        "credential_use": credential_after_release,
        "credential_use_unchanged": credential_after_release
        == credential_before,
        "ran_task_stopped": any(
            value.get("kind") == "ran" and value.get("task_id") == "task-stopped"
            for value in window_after
        ),
        "ran_any": [
            ran_summary(value) for value in window_after if value.get("kind") == "ran"
        ],
        "task_stopped_status": task_status("task-stopped"),
        "task_stopped_effects": task_effects("task-stopped"),
    }

    # Fixed by ADR 0160: the approval requested before the stop is stale
    # against the durable watermark; deciding it after release is refused
    # 409 emergency_stop_authority and changes no state.
    status, body, _, _ = client.raw(
        "POST",
        f"/api/v1/projects/{project}/approvals/{finding_approval_id}/decision",
        body={
            "decision": "approve",
            "expected_scope_hash": finding_scope_hash,
        },
    )
    finding_flow["approve_after_release"] = sanitize_decision(body)
    finding_flow["approve_after_release"]["status"] = status
    finding_flow["approve_after_release"]["error"] = (
        body.get("error") if isinstance(body, dict) else None
    )
    expect(
        status == 409 and finding_flow["approve_after_release"]["error"]
        == "emergency_stop_authority",
        f"post-release pre-stop approval must be refused 409 emergency_stop_authority: {status} {body}",
    )
    # A fresh approval requested after the watermark is decidable; approving
    # it lets the released task resume and complete with one confirmed effect.
    status, body, _, _ = client.raw(
        "GET", f"/api/v1/projects/{project}/approvals"
    )
    still_pending = body.get("approvals") if isinstance(body, dict) else None
    finding_flow["inbox_after_refusal"] = sanitize_inbox(status, body)
    expect(
        status == 200
        and isinstance(still_pending, list)
        and len(still_pending) == 1
        and still_pending[0].get("approval_id") == finding_approval_id
        and still_pending[0].get("status") == "pending",
        "the refused pre-stop approval stays pending and listed",
    )
    finding_flow["resume_while_pending"] = {}
    # The watermark is the activation second on the wall clock and equality is
    # stale: a fresh approval created in the activation second would be refused
    # too. Wait for the next second before the post-stop approval flow.
    activated_at = (stop_state or {}).get("activated_at")
    if isinstance(activated_at, int):
        while int(time.time()) <= activated_at:
            time.sleep(0.05)
    status, body, _, _ = client.raw(
        "POST",
        f"/api/v1/projects/{project}/tasks/task-finding/control",
        body={"action": "resume", "expected_version": finding_version},
    )
    finding_flow["resume_while_pending"]["status"] = status
    finding_flow["resume_while_pending"]["task"] = task_summary(body)
    expect(status == 200, f"post-release resume failed: {status}")
    tick = ticks.wait_next(
        lambda value: value.get("kind") == "ran"
        and value.get("task_id") == "task-finding"
        and (value.get("runner") or {}).get("outcome") == "waiting",
        "task-finding re-wait tick after resume without a valid approval",
    )
    finding_flow["rewait_tick"] = ran_summary(tick)
    status, body, _, _ = client.raw(
        "GET", f"/api/v1/projects/{project}/approvals"
    )
    finding_flow["inbox_after_resume"] = sanitize_inbox(status, body)
    # The task re-submitted its approval request after the resume; the fresh
    # pending record (created after the watermark) replaces the stale one in
    # the flow: decide the newest pending approval for task-finding.
    approvals = body.get("approvals") if isinstance(body, dict) else None
    fresh = None
    if isinstance(approvals, list):
        fresh = next(
            (
                approval
                for approval in approvals
                if approval.get("task_id") == "task-finding"
                and approval.get("approval_id") != finding_approval_id
                and approval.get("status") == "pending"
            ),
            None,
        )
    expect(fresh is not None, "no fresh post-stop approval for task-finding")
    fresh_id = fresh["approval_id"]
    fresh_hash = fresh["scope_hash"]
    status, body, _, _ = client.raw(
        "POST",
        f"/api/v1/projects/{project}/approvals/{fresh_id}/decision",
        body={
            "decision": "approve",
            "expected_scope_hash": fresh_hash,
        },
    )
    finding_flow["approve_fresh"] = sanitize_decision(body)
    finding_flow["approve_fresh"]["status"] = status
    expect(status == 200, f"post-release fresh approval failed: {status}")
    # The granted approval resumes the waiting task; no resume is sent.
    tick = ticks.wait_next(
        lambda value: value.get("kind") == "ran"
        and value.get("task_id") == "task-finding"
        and (value.get("runner") or {}).get("outcome") == "completed",
        "task-finding completion tick",
    )
    finding_flow["completed_tick"] = ran_summary(tick)
except Exception as error:  # noqa: BLE001
    obs["sequence_error"] = str(error)
finally:
    if ticks.unexpected_wait is not None:
        obs["unexpected_quota_wait"] = ticks.unexpected_wait
    observations_path = pathlib.Path(run) / "observations.json"
    observations_path.write_text(json.dumps(obs))
    os.chmod(observations_path, 0o600)
if "sequence_error" in obs:
    sys.exit(1)
PY

# Stop the service gracefully through its stop file.
echo stop >"$RUN/service.stop"
SERVE_RC=0
wait "$PID" || SERVE_RC=$?
PID=""

# Source store hashes after the run.
python3 - "$WORKSPACE" <<'PY'
import hashlib, json, pathlib, sys

workspace = pathlib.Path(sys.argv[1])
paths = json.loads((workspace / "source-paths").read_text())
after = {}
for path in paths:
    target = pathlib.Path(path)
    after[path] = (
        hashlib.sha256(target.read_bytes()).hexdigest() if target.exists() else None
    )
(workspace / "source-hashes.after").write_text(json.dumps(after))
PY

# Verification: ok/FAIL checks printed on stderr, non-zero exit on any FAIL.
python3 - "$RUN" "$WORKSPACE" "$EXPECTED_ANSWER" "$SEQ_RC" "$SERVE_RC" "$PROJECT" "$GOAL" <<'PY'
import contextlib
import json
import os
import pathlib
import sqlite3
import sys

run, workspace, expected_answer, seq_rc, serve_rc, project, goal = sys.argv[1:8]
seq_rc = int(seq_rc)
serve_rc = int(serve_rc)
run_dir = pathlib.Path(run)
workspace_dir = pathlib.Path(workspace)

try:
    obs = json.loads((run_dir / "observations.json").read_text())
except (OSError, ValueError):
    obs = {}


def query(db_path, sql, params=()):
    if not os.path.exists(db_path):
        return []
    try:
        with contextlib.closing(
            sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=5)
        ) as db:
            return db.execute(sql, params).fetchall()
    except sqlite3.Error:
        return []


def strict_audit_query(db_path, sql, params=()):
    target = pathlib.Path(db_path)
    if not target.is_file():
        raise OSError(f"broker audit database is missing: {target}")
    try:
        with contextlib.closing(
            sqlite3.connect(f"file:{target}?mode=ro", uri=True, timeout=5)
        ) as db:
            return db.execute(sql, params).fetchall()
    except sqlite3.Error as error:
        raise OSError(f"broker audit database is unreadable: {error}") from error


def task_status(task_id):
    rows = query(
        run_dir / "orchestrator.sqlite",
        "select status from tasks where task_id = ?1",
        (task_id,),
    )
    return rows[0][0] if rows else None


def effect_total():
    rows = query(
        run_dir / "orchestrator.sqlite",
        "select count(*) from events where type = 'effect_confirmed'",
    )
    return rows[0][0] if rows else None


def task_effects(task_id):
    rows = query(
        run_dir / "orchestrator.sqlite",
        "select count(*) from events where type = 'effect_confirmed' and task_id = ?1",
        (task_id,),
    )
    return rows[0][0] if rows else None


def journal_confirmed(task_id=None):
    if task_id is None:
        rows = query(
            run_dir / "orchestrator.sqlite",
            "select count(*) from journal where state = 'confirmed'",
        )
    else:
        rows = query(
            run_dir / "orchestrator.sqlite",
            "select count(*) from journal where state = 'confirmed' and task_id = ?1",
            (task_id,),
        )
    return rows[0][0] if rows else None


def approval_status(task_id):
    rows = query(
        run_dir / "orchestrator.sqlite",
        "select status from approvals where task_id = ?1 order by seq desc limit 1",
        (task_id,),
    )
    return rows[0][0] if rows else None


def emergency_state():
    rows = query(
        run_dir / "orchestrator.sqlite",
        "select active, version, stop_epoch from emergency_stop_state where id = 1",
    )
    return rows[0] if rows else None


checks = {}
anon = obs.get("anonymous", {})
checks["anonymous requests are refused with 401"] = (
    seq_rc == 0
    and all(
        isinstance(anon.get(name), dict) and anon[name].get("status") == 401
        for name in ("tasks", "approvals", "control")
    )
)

rs = obs.get("route_scope", {})
rb = rs.get("body") if isinstance(rs.get("body"), dict) else {}
checks["route scope read returns the owner project listing"] = (
    seq_rc == 0
    and rs.get("status") == 200
    and sorted(rb.keys()) == ["contract_version", "project_id", "settings", "truncated"]
    and rb.get("contract_version") == 18
    and rb.get("project_id") == project
    and rb.get("settings") == []
    and rb.get("truncated") is False
)

cf = obs.get("control_flow", {})
submit = cf.get("submit", {})
submitted = submit.get("body") or {}
waiting = cf.get("waiting_tick", {})
waiting_runner = waiting.get("runner") or {}
detail = cf.get("detail", {})
detail_task = detail.get("task") or {}
checks["task submission with goal queued and waited for approval"] = (
    seq_rc == 0
    and submit.get("status") == 201
    and submitted.get("status") == "queued"
    and submitted.get("step") == 0
    and submitted.get("version") == 2
    and submit.get("goal_in_response") is False
    and waiting.get("kind") == "ran"
    and waiting.get("task_id") == "task-control"
    and waiting_runner.get("outcome") == "waiting"
    and waiting_runner.get("reason") == "approval"
    and waiting_runner.get("wait_reason") == "approval"
    and waiting_runner.get("tool_dispatched") is False
    and waiting_runner.get("provider_turns") == 1
    and detail.get("status") == 200
    and detail_task.get("status") == "waiting"
    and detail_task.get("wait_reason") == "approval"
    and detail_task.get("resume_policy") == "manual"
)

inbox = cf.get("inbox", {})
first = inbox.get("first") or {}
after_wrong = cf.get("inbox_after_wrong", {})
after_wrong_first = after_wrong.get("first") or {}
wrong = cf.get("wrong_hash", {})
approve = cf.get("approve", {})
approved = approve.get("approval") or {}
checks[
    "approval inbox exact scope hash approved and wrong hash refused"
] = (
    seq_rc == 0
    and inbox.get("status") == 200
    and sorted(inbox.get("wrapper_keys") or [])
    == ["approvals", "contract_version", "project_id", "truncated"]
    and inbox.get("contract_version") == 18
    and inbox.get("project_id") == project
    and inbox.get("truncated") is False
    and inbox.get("count") == 1
    and first.get("task_id") == "task-control"
    and first.get("tool") == "read_test_report"
    and first.get("operation") == "read_test_report"
    and first.get("target") == f"{project}:reports/test-report.json"
    and first.get("risk") == "R0_observe"
    and first.get("status") == "pending"
    and first.get("one_time") is True
    and len(first.get("keys") or []) == 16
    and inbox.get("scope_hash_format") is True
    and wrong.get("status") == 409
    and wrong.get("error") == "scope_mismatch"
    and after_wrong.get("status") == 200
    and after_wrong.get("count") == 1
    and after_wrong_first.get("status") == "pending"
    and approve.get("status") == 200
    and approve.get("contract_version") == 18
    and approved.get("status") == "approved"
    and str(approved.get("decided_by") or "").startswith("remote:")
)

steer = cf.get("steer", {})
steered = steer.get("task") or {}
steer_stale = cf.get("steer_stale", {})
checks["steering increments the version and refuses a stale expected_version"] = (
    seq_rc == 0
    and steer.get("status") == 200
    and steered.get("task_id") == "task-control"
    and steered.get("status") == "waiting"
    and isinstance(detail_task.get("version"), int)
    and steered.get("version") == detail_task["version"] + 1
    and steer.get("note_in_response") is False
    and steer_stale.get("status") == 409
    and steer_stale.get("error") == "version_conflict"
)

pause = cf.get("pause", {})
paused = pause.get("task") or {}
resume = cf.get("resume", {})
resumed = resume.get("task") or {}
resume_stale = cf.get("resume_stale", {})
completed = cf.get("completed_tick", {})
completed_runner = completed.get("runner") or {}
checks[
    "pause and resume with expected_version refuse a stale version and complete"
] = (
    seq_rc == 0
    and pause.get("status") == 200
    and paused.get("status") == "paused"
    and paused.get("step") == 2
    and paused.get("version") == steered.get("version", 0) + 2
    and resume_stale.get("status") == 409
    and resume_stale.get("error") == "version_conflict"
    and resume.get("status") == 200
    and resumed.get("status") == "queued"
    and resumed.get("version") == paused.get("version", 0) + 1
    and completed.get("kind") == "ran"
    and completed.get("task_id") == "task-control"
    and completed_runner.get("outcome") == "completed"
    and completed_runner.get("status") == "completed"
    and completed_runner.get("answer") == expected_answer
    and completed_runner.get("tool_dispatched") is True
    and completed_runner.get("journal_state") == "confirmed"
    and completed_runner.get("provider_turns") == 2
)

ff = obs.get("finding_flow", {})
stop_activate = ff.get("stop_activate", {})
stop_state = stop_activate.get("emergency_stop") or {}
stopped_submit = ff.get("task_stopped_submit", {})
stopped_task = stopped_submit.get("body") or {}
resume_stopped = ff.get("resume_while_stopped", {})
inbox_stop = ff.get("inbox_during_stop", {})
inbox_stop_first = inbox_stop.get("first") or {}
ticks_stop = ff.get("ticks_while_stopped", {})
db_stop = ff.get("db_while_stopped", {})
checks[
    "emergency stop blocks controls and no provider request or effect happens while stopped"
] = (
    seq_rc == 0
    and stop_activate.get("status") == 200
    and stop_activate.get("contract_version") == 18
    and stop_state.get("active") is True
    and stop_state.get("version") == 1
    and stop_state.get("stop_epoch") == 1
    and stop_state.get("released_at") is None
    and str(stop_state.get("last_actor") or "").startswith("remote:")
    and stopped_submit.get("status") == 201
    and stopped_task.get("status") == "queued"
    and stopped_task.get("version") == 2
    and stopped_submit.get("goal_in_response") is False
    and resume_stopped.get("status") == 409
    and resume_stopped.get("error") == "emergency_stop_active"
    and inbox_stop.get("status") == 200
    and inbox_stop.get("count") == 1
    and inbox_stop_first.get("task_id") == "task-finding"
    and inbox_stop_first.get("status") == "pending"
    and (ticks_stop.get("halted") or 0) >= 3
    and ticks_stop.get("ran_task_stopped") is False
    and ticks_stop.get("ran_any") == []
    and db_stop.get("credential_use_unchanged") is True
    and (db_stop.get("credential_use") or 0) > 0
    and (ff.get("before_stop", {}).get("credential_use") or 0) > 0
    and db_stop.get("credential_use") == ff.get("before_stop", {}).get("credential_use")
    and db_stop.get("effect_confirmed_total") == 1
    and db_stop.get("task_stopped_effects") == 0
    and db_stop.get("task_stopped_status") == "queued"
    and db_stop.get("task_finding_status") == "waiting"
    and db_stop.get("halted_task_stopped") is True
    and db_stop.get("halted_task_finding") is True
    and db_stop.get("approval_status") == "pending"
)

release = ff.get("release", {})
release_state = release.get("emergency_stop") or {}
release_stale = ff.get("release_stale", {})
report_after = ff.get("report_after_release", {})
report_body = report_after.get("report") or {}
halted_tasks = report_body.get("halted_tasks") or []
halted_by_task = {
    entry.get("task_id"): entry
    for entry in halted_tasks
    if isinstance(entry, dict)
}
ticks_after = ff.get("ticks_after_release", {})
checks["emergency stop release refuses a stale version and keeps the unselected task halted"] = (
    seq_rc == 0
    and release_stale.get("status") == 409
    and release_stale.get("error") == "version_conflict"
    and release.get("status") == 200
    and release.get("contract_version") == 18
    and release_state.get("active") is False
    and release_state.get("version") == 2
    and release_state.get("stop_epoch") == 1
    and release_state.get("released_at") is not None
    and report_after.get("status") == 200
    and sorted(report_body.keys())
    == ["halted_tasks", "halted_triggers", "truncated", "uncertain_effects"]
    and (halted_by_task.get("task-finding") or {}).get("released") is True
    and (halted_by_task.get("task-stopped") or {}).get("released") is False
    and (halted_by_task.get("task-stopped") or {}).get("status") == "queued"
    and ticks_after.get("credential_use_unchanged") is True
    and (ticks_after.get("credential_use") or 0) > 0
    and ticks_after.get("credential_use") == ff.get("before_stop", {}).get(
        "credential_use"
    )
    and ticks_after.get("ran_task_stopped") is False
    and ticks_after.get("ran_any") == []
    and ticks_after.get("task_stopped_status") == "queued"
    and ticks_after.get("task_stopped_effects") == 0
)

approve_after = ff.get("approve_after_release", {})
approve_after_error = approve_after.get("error")
approved_after = approve_after.get("approval") or {}
approve_fresh = ff.get("approve_fresh", {})
approved_fresh = approve_fresh.get("approval") or {}
completed_finding = ff.get("completed_tick", {})
completed_finding_runner = completed_finding.get("runner") or {}
checks[
    "pre-stop approval is refused after emergency stop release and a fresh approval completes the task (ADR 0160)"
] = (
    seq_rc == 0
    and approve_after.get("status") == 409
    and approve_after_error == "emergency_stop_authority"
    and approve_after.get("approval") is None
    and approve_fresh.get("status") == 200
    and approve_fresh.get("contract_version") == 18
    and approved_fresh.get("status") == "approved"
    and str(approved_fresh.get("decided_by") or "").startswith("remote:")
    and completed_finding.get("kind") == "ran"
    and completed_finding.get("task_id") == "task-finding"
    and completed_finding_runner.get("outcome") == "completed"
    and completed_finding_runner.get("status") == "completed"
    and completed_finding_runner.get("answer") == expected_answer
    and completed_finding_runner.get("tool_dispatched") is True
    and completed_finding_runner.get("journal_state") == "confirmed"
    and completed_finding_runner.get("provider_turns") == 2
)

state = emergency_state()
halted_rows = query(
    run_dir / "orchestrator.sqlite",
    "select task_id from emergency_stop_halted_tasks where stop_epoch = 1 order by task_id",
)
release_rows = query(
    run_dir / "orchestrator.sqlite",
    "select task_id from emergency_stop_release_selections where stop_epoch = 1",
)
checks[
    "database confirms two completed tasks, one halted task and no effect while stopped"
] = (
    seq_rc == 0
    and task_status("task-control") == "completed"
    and task_status("task-finding") == "completed"
    and task_status("task-stopped") == "queued"
    and effect_total() == 2
    and task_effects("task-control") == 1
    and task_effects("task-finding") == 1
    and task_effects("task-stopped") == 0
    and journal_confirmed() == 2
    and journal_confirmed("task-stopped") == 0
    and approval_status("task-control") == "consumed"
    and approval_status("task-finding") == "consumed"
    and state == (0, 2, 1)
    and [row[0] for row in halted_rows] == ["task-finding", "task-stopped"]
    and [row[0] for row in release_rows] == ["task-finding"]
)

serve_lines = []
try:
    for line in (run_dir / "serve.out").read_text().splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            serve_lines.append(json.loads(line))
        except ValueError:
            pass
except OSError:
    pass
summary = next(
    (value for value in serve_lines if isinstance(value, dict) and "stop_reason" in value),
    None,
)
checks["service stopped cleanly through the stop file"] = (
    serve_rc == 0
    and summary is not None
    and summary.get("stop_reason") == "stop_requested"
    and any(
        isinstance(value, dict) and value.get("kind") == "product_api_ready"
        for value in serve_lines
    )
)

checks["no quota or rate-limit wait tick occurred during the flow"] = (
    seq_rc == 0 and obs.get("unexpected_quota_wait") is None
)

try:
    route_doc = json.loads((run_dir / "route.json").read_text())
    broker_db = route_doc["broker_audit_db"]
    audit_base = int((workspace_dir / "broker-audit-before").read_text().strip())
    rows = strict_audit_query(
        broker_db,
        "select count(*) from audit_log where seq > ?1 and action = 'credential_use'",
        (audit_base,),
    )
    credential_total = rows[0][0] if rows else None
    checks[
        "broker audit log is readable and records at most seven credential uses for this run"
    ] = isinstance(credential_total, int) and 0 < credential_total <= 7
except (OSError, ValueError, KeyError, sqlite3.Error):
    checks[
        "broker audit log is readable and records at most seven credential uses for this run"
    ] = False

try:
    before_hashes = json.loads(
        (workspace_dir / "source-hashes.before").read_text()
    )
    after_hashes = json.loads(
        (workspace_dir / "source-hashes.after").read_text()
    )
    paths = json.loads((workspace_dir / "source-paths").read_text())
    sidecars_unchanged = True
    for path in paths:
        for suffix in ("-wal", "-shm"):
            sidecar = f"{path}{suffix}"
            sidecars_unchanged = sidecars_unchanged and (
                (sidecar in before_hashes) == pathlib.Path(sidecar).exists()
            )
    unchanged = (
        before_hashes == after_hashes and sidecars_unchanged and bool(before_hashes)
    )
except (OSError, ValueError):
    unchanged = False
checks["the source route file and its store files are unchanged"] = unchanged

try:
    route_doc = json.loads((run_dir / "route.json").read_text())
    broker_target = pathlib.Path(route_doc["broker_audit_db"])
    secrets = {
        (run_dir / "enroll.token").read_text().strip().encode(),
    }
    required_files = [
        run_dir / "serve.out",
        run_dir / "serve.err",
        run_dir / "observations.json",
        run_dir / "orchestrator.sqlite",
        run_dir / "audit.db",
        broker_target,
    ]
    optional_files = [
        pathlib.Path(f"{base}{suffix}")
        for base in (
            run_dir / "orchestrator.sqlite",
            run_dir / "audit.db",
            broker_target,
        )
        for suffix in ("-wal", "-shm")
    ]
    missing = [path for path in required_files if not path.is_file()]
    clean = all(secrets) and not missing
    for path in [*required_files, *optional_files]:
        if not path.exists():
            continue
        data = path.read_bytes()
        if any(secret and secret in data for secret in secrets):
            clean = False
    checks["run-local API token never appear in logs, observations or databases"] = clean
except (OSError, ValueError, KeyError):
    checks[
        "run-local API token never appear in logs, observations or databases"
    ] = False

for name, ok in checks.items():
    print(f"{'ok  ' if ok else 'FAIL'} {name}", file=sys.stderr)
print(
    "fixed (ADR 0160): an approval requested before an emergency stop is "
    "refused 409 emergency_stop_authority after release; a fresh approval "
    "created after the watermark completes the task with one confirmed effect",
    file=sys.stderr,
)
if not all(checks.values()):
    print(f"\nrun directory: {run_dir}\nworkspace: {workspace_dir}", file=sys.stderr)
    error = obs.get("sequence_error") if isinstance(obs, dict) else None
    if error:
        print(f"sequence error: {error}", file=sys.stderr)
    print(
        f"observations: {json.dumps(obs, sort_keys=True)}",
        file=sys.stderr,
    )
    sys.exit(1)
PY
