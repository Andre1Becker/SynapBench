#!/usr/bin/env bash
# Owner-run: MVP items 2 and 3, the remote/second-device scenario over LAN TLS
# with a restart-after-checkpoint. Run it in one terminal on the service host:
#   bash scripts/mvp/live-remote.sh
# and then either in a second terminal on the same host or on the second
# device:
#   bash scripts/mvp/live-remote-client.sh
#
# The script copies the route file's stores into a fresh run directory (mode
# 0600) and writes a primary-only run-local route copy (version 1, the failover
# object removed, so no second route is configured or authorized) pointing at
# those copies, generates the
# run-local TLS certificate/key pair (`impkeeper certificate generate`) and the
# one-time enrollment token file (`impkeeper enrollment issue`) (all mode 0600,
# never printed) and starts a real `impkeeper serve` process with
# --provider-route over TLS (--api-tls-cert/--api-tls-key), --api-write and
# the enrollment token file. The LAN address is overridable through API_ADDR
# (loopback default 127.0.0.1:8443). The paired device session is stored beside
# the database and stays valid across the restart (lan-tls section 4/8).
#
# After the client enrolls, submits the task and streams the
# events up to the durable approval wait, it decides the one-time read
# approval; the task then resumes by itself. That durable approval checkpoint is
# what this script waits for: it stops the first service through its stop
# file, starts a second service on the same database and run-local stores
# (still no injection or extra seed), waits until the task completed and
# the client revoked its session, holds HOLD_SECONDS (default 5) so the
# client can finish its refusal checks, and stops the second service through
# its stop file. The client keeps its session and reconnects the
# event stream with the saved signed cursor.
#
# Running it authorizes the provider calls: one project-A read task on the
# route's primary provider with the one-time read approval decided over the
# API, that is three requests to the primary route (the tool-call turn that
# parks the task for approval, the tool-call turn after approval and the
# citation turn after the confirmed report read). The run-local route copy is
# primary-only (version 1, failover object removed) even when the source route
# file is a version-2 route with `paid_fallback_authorized: true`, so this
# script authorizes no route-B and no paid fallback request; the cost bound is
# one task, at most three primary-route requests. A quota/rate-limit wait tick
# that this script did not request stops the service and fails the run before
# any retry; `--max-ticks` bounds both service loops.
# The source route file and every store under
# ~/.local/share/impkeeper/live-route are only read and copied into the run
# directory; the copies receive all runtime SQLite writes and the originals
# stay untouched.
#
# Checks (printed as ok/FAIL on stderr; exit non-zero on any FAIL):
# - run-local route and store copies prepared (primary-only version-1 route
#   copy); source route and stores unchanged, including an initially absent
#   source broker_audit_db path and any new -wal/-shm sidecar;
# - TLS certificate and enrollment token files exist with private modes
#   (certificate 0644, key/token 0600, run directory 0700);
# - the first service reached product_api_ready over TLS and parked the task
#   waiting for approval;
# - the first service stopped through the stop file and exited zero;
# - the second service restarted on the same database, reached
#   product_api_ready and stopped through the stop file with exit zero;
# - the task completed with the cited answer in exactly one service run (one
#   waiting tick, one completed tick, one effect_confirmed);
# - the audit log records the submission, the approval decision, no resume,
#   exactly one enrollment (the pairing survives the restart) and the
#   session revocation;
# - the stored events are contiguous from sequence 1 with one effect_confirmed
#   and one completed status event;
# - no quota or rate-limit wait tick was emitted;
# - the broker audit log is readable and records more than zero and at most
#   three credential_use rows for this run (the documented request bound);
# - no secret value (enrollment token, route vault
#   passphrase, private key material fragments) appears in the service stdout,
#   stderr, service database, product API audit database or broker audit
#   database (required target files must exist).
#
# `open` line: browser UI interaction (opening https://<api-addr> in a trusted
# browser on the second device and checking the remote browser tab) is an
# owner manual step and is not driven by this script or the client script.
set -euo pipefail
umask 077
REPO=${REPO:-/mnt/daten-4/Sourcecode/ImpKeeper}
BIN=${BIN:-$REPO/target/debug/impkeeper}
ROUTE_FILE=${ROUTE_FILE:-$HOME/.local/share/impkeeper/live-route/route-v2.json}
RUN_ROOT=${RUN_ROOT:-$HOME/.local/share/impkeeper/live-run}
API_ADDR=${API_ADDR:-127.0.0.1:8443}
PROJECT=${PROJECT:-project-a}
TASK_ID=${TASK_ID:-live-remote}
GOAL=${GOAL:-'Read the saved test report and state which test failed and at which file and line.'}
POLL_MILLIS=${POLL_MILLIS:-100}
WAIT_TIMEOUT=${WAIT_TIMEOUT:-240}
STOP_TIMEOUT=${STOP_TIMEOUT:-20}
HOLD_SECONDS=${HOLD_SECONDS:-5}
EXPECTED_ANSWER='`rejects_empty_name` failed at `src/validation.rs:27`.'
if (( POLL_MILLIS > 0 )); then
  MAX_TICKS=${MAX_TICKS:-$(( WAIT_TIMEOUT * 1000 / POLL_MILLIS * 4 + 1000 ))}
else
  MAX_TICKS=${MAX_TICKS:-5000}
fi

help=$("$BIN" serve --help)
[[ $help == *--provider-route* && $help == *--api-tls-cert* && $help == *--api-write* ]] || {
  echo "rebuild first: cargo build -p impkeeper-cli --bins" >&2
  exit 1
}
"$BIN" certificate generate --help >/dev/null 2>&1 || {
  echo "rebuild first: cargo build -p impkeeper-cli --bins" >&2
  exit 1
}
"$BIN" enrollment issue --help >/dev/null 2>&1 || {
  echo "rebuild first: cargo build -p impkeeper-cli --bins" >&2
  exit 1
}

ADDR_PARTS=$(python3 - "$API_ADDR" <<'PY'
import sys

value = sys.argv[1]
host, sep, port = value.rpartition(":")
if not sep or not host or not port.isdigit() or not 1 <= int(port) <= 65535:
    sys.exit(
        "FAIL: API_ADDR must be host:port with a non-zero port (1..65535); "
        "the allowed origin is derived from it before startup"
    )
print(f"{host} {port}")
PY
)
read -r API_HOST API_PORT <<<"$ADDR_PARTS"
ORIGIN="https://$API_ADDR"

mkdir -p -- "$RUN_ROOT"
DIR=$(mktemp -d -- "$RUN_ROOT/$(date -u +%Y%m%dT%H%M%SZ)-remote-XXXX")
echo "run directory: $DIR" >&2
cp -r -- "$REPO/fixtures/mvp/project-a" "$DIR/project-a"

# Copy the route file's inputs into the run directory, rewrite the run-local
# route copy to those copies and record source hashes for the unchanged check.
python3 - "$ROUTE_FILE" "$DIR" <<'PY'
import hashlib, json, os, pathlib, shutil, sys

source, run_dir = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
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
(run_dir / "source-hashes.before").write_text(json.dumps(hashes))
(run_dir / "source-paths").write_text(json.dumps([str(p) for p in sources]))
PY
echo "route and store copies prepared under $DIR" >&2

# High-water mark of the run-local broker audit copy before the services start.
python3 - "$DIR/route.json" "$DIR/broker-audit-before" <<'PY'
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

# --- Run-local TLS certificate and one-time enrollment token ---
mkdir -m 700 -- "$DIR/tls"
SANS=(--san "$API_HOST")
[[ $API_HOST == localhost ]] || SANS+=(--san localhost)
[[ $API_HOST == 127.0.0.1 ]] || SANS+=(--san 127.0.0.1)
CERT_JSON=$("$BIN" certificate generate \
  --cert-file "$DIR/tls/lan-cert.pem" \
  --key-file "$DIR/tls/lan-key.pem" \
  "${SANS[@]}" --days 30)
printf '%s\n' "$CERT_JSON" >"$DIR/certificate.json"
chmod 600 -- "$DIR/certificate.json"
ISSUE_JSON=$("$BIN" enrollment issue --token-file "$DIR/enroll.token")
printf '%s\n' "$ISSUE_JSON" >"$DIR/enrollment.json"
chmod 600 -- "$DIR/enrollment.json"
echo "TLS certificate and enrollment token files prepared under $DIR" >&2

PID1=""
PID2=""
SERVE_PID=""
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
    sleep 0.05
  done
  return 0
}
cleanup() {
  local pid
  touch "$DIR/service.stop" 2>/dev/null || true
  for pid in "$PID1" "$PID2"; do
    if [ -n "$pid" ] && process_running "$pid"; then
      if ! wait_process_exit "$pid" 5; then
        kill -9 "$pid" 2>/dev/null || true
      fi
    fi
    if [ -n "$pid" ]; then
      wait "$pid" 2>/dev/null || true
    fi
  done
}
trap cleanup EXIT

start_serve() {
  local label=$1
  "$BIN" serve \
    --db "$DIR/orchestrator.sqlite" \
    --project "$PROJECT" \
    --project-root "$DIR/project-a" \
    --report reports/test-report.json \
    --provider-route "$DIR/route.json" \
    --max-output-tokens 1024 \
    --owner live-remote-serve \
    --poll-millis "$POLL_MILLIS" \
    --max-ticks "$MAX_TICKS" \
    --stop-file "$DIR/service.stop" \
    --api-addr "$API_ADDR" \
    --api-allowed-origin "$ORIGIN" \
    --api-audit-db "$DIR/api-audit.db" \
    --api-enrollment-token-file "$DIR/enroll.token" \
    --api-tls-cert "$DIR/tls/lan-cert.pem" \
    --api-tls-key "$DIR/tls/lan-key.pem" \
    --api-write --ask-read >"$DIR/serve-$label.out" 2>"$DIR/serve-$label.err" &
  SERVE_PID=$!
}

wait_ready() {
  local label=$1 pid=$2 out=$3
  python3 - "$out" "$pid" "$WAIT_TIMEOUT" "$label" <<'PY'
import json, os, sys, time

out, pid, timeout, label = sys.argv[1], int(sys.argv[2]), float(sys.argv[3]), sys.argv[4]


def alive(pid):
    try:
        with open(f"/proc/{pid}/stat") as handle:
            return handle.read().split()[2] != "Z"
    except OSError:
        return False


deadline = time.time() + timeout
while time.time() < deadline:
    if os.path.exists(out):
        with open(out) as handle:
            for line in handle:
                line = line.strip()
                if not line:
                    continue
                try:
                    value = json.loads(line)
                except ValueError:
                    continue
                if value.get("kind") == "product_api_ready":
                    print(value.get("address", ""))
                    sys.exit(0)
    if not alive(pid):
        sys.exit(f"FAIL {label} service exited before the product_api_ready line")
    time.sleep(0.05)
sys.exit(f"FAIL timed out after {timeout}s waiting for the {label} product_api_ready line")
PY
}

stop_service() {
  local pid=$1 label=$2 rc=0
  echo stop >"$DIR/service.stop"
  if ! wait_process_exit "$pid" "$STOP_TIMEOUT"; then
    echo "FAIL $label service did not stop within ${STOP_TIMEOUT}s" >&2
    kill -9 "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
    exit 1
  fi
  wait "$pid" || rc=$?
  rm -f -- "$DIR/service.stop"
  return "$rc"
}

check_no_quota_wait() {
  python3 - "$1" <<'PY'
import json, sys

try:
    with open(sys.argv[1]) as handle:
        lines = handle.read().splitlines()
except OSError:
    sys.exit(0)
for line in lines:
    line = line.strip()
    if not line:
        continue
    try:
        value = json.loads(line)
    except ValueError:
        continue
    if value.get("kind") != "ran":
        continue
    runner = value.get("runner") or {}
    if runner.get("outcome") == "waiting" and (
        runner.get("wait_reason") == "quota"
        or runner.get("reason") in ("quota", "quota_exhausted", "rate_limited")
        or runner.get("status") == "waiting_for_quota"
    ):
        print(
            "FAIL unexpected quota/rate-limit wait tick: "
            + json.dumps(value, sort_keys=True),
            file=sys.stderr,
        )
        sys.exit(1)
PY
}

# --- Run 1: TLS service, waiting for the client's approval checkpoint ---
start_serve 1
PID1=$SERVE_PID
ADDRESS1=$(wait_ready "first" "$PID1" "$DIR/serve-1.out")
if [[ $ADDRESS1 != "$API_ADDR" ]]; then
  echo "FAIL first service bound $ADDRESS1 instead of $API_ADDR" >&2
  exit 1
fi

python3 - "$DIR" "$PROJECT" "$TASK_ID" "$GOAL" "$API_ADDR" "$ORIGIN" <<'PY'
import json, os, sys

run_dir, project, task_id, goal, addr, origin = sys.argv[1:7]
endpoint = {
    "server_url": f"https://{addr}",
    "origin": origin,
    "ca_cert": os.path.join(run_dir, "tls", "lan-cert.pem"),
    "token_file": os.path.join(run_dir, "enroll.token"),
    "project": project,
    "task_id": task_id,
    "goal": goal,
}
path = os.path.join(run_dir, "endpoint.json")
fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(fd, "w") as handle:
    json.dump(endpoint, handle)
os.chmod(path, 0o600)
PY

cat >&2 <<EOF

owner instructions (no secret value is printed by this script; only file paths):
  run directory: $DIR
  same host, second terminal:
    ENDPOINT_FILE=$DIR/endpoint.json bash $REPO/scripts/mvp/live-remote-client.sh
  second device (copy the client script and these files, mode 0600, then remove them after the run):
    $DIR/tls/lan-cert.pem  -> ~/.config/impkeeper/lan-cert.pem (trust this certificate on the device)
    $DIR/enroll.token      -> ~/.config/impkeeper/enroll.token
    then on the second device:
    SERVER=https://$API_ADDR CACERT=~/.config/impkeeper/lan-cert.pem TOKEN_FILE=~/.config/impkeeper/enroll.token bash live-remote-client.sh
  browser: this API-client check does not serve the web UI; use the separate LAN browser flow in docs/runbooks/mvp-demo.md section 8
  restart: this script stops the first service after the approval checkpoint and starts a second service on the same database
EOF

python3 - "$DIR/api-audit.db" "$PID1" "$WAIT_TIMEOUT" "$DIR/serve-1.out" "$DIR/service.stop" <<'PY'
import json, os, sqlite3, sys, time

audit_db, pid, timeout, tick_log, stop_file = (
    sys.argv[1],
    int(sys.argv[2]),
    float(sys.argv[3]),
    sys.argv[4],
    sys.argv[5],
)


def alive(pid):
    try:
        with open(f"/proc/{pid}/stat") as handle:
            return handle.read().split()[2] != "Z"
    except OSError:
        return False


def quota_wait_tick():
    try:
        with open(tick_log) as handle:
            lines = handle.read().splitlines()
    except OSError:
        return None
    for line in lines:
        line = line.strip()
        if not line:
            continue
        try:
            value = json.loads(line)
        except ValueError:
            continue
        if value.get("kind") != "ran":
            continue
        runner = value.get("runner") or {}
        if runner.get("outcome") == "waiting" and (
            runner.get("wait_reason") == "quota"
            or runner.get("reason") in ("quota", "quota_exhausted", "rate_limited")
            or runner.get("status") == "waiting_for_quota"
        ):
            return value
    return None


def counts(path):
    counts = {"approval_approve": 0}
    try:
        conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=2)
    except sqlite3.Error:
        return counts
    try:
        for action in counts:
            counts[action] = conn.execute(
                "SELECT COUNT(*) FROM audit_log WHERE action = 'remote_session' "
                "AND outcome = 'allowed' AND detail_json LIKE ?1",
                (f'%"action":"{action}"%',),
            ).fetchone()[0]
    except sqlite3.Error:
        pass
    finally:
        conn.close()
    return counts


deadline = time.time() + timeout
while time.time() < deadline:
    wait_tick = quota_wait_tick()
    if wait_tick is not None:
        with open(stop_file, "w") as handle:
            handle.write("stop\n")
        sys.exit(
            "FAIL unexpected quota/rate-limit wait tick: "
            + json.dumps(wait_tick, sort_keys=True)
        )
    seen = counts(audit_db)
    if seen["approval_approve"] == 1:
        sys.exit(0)
    if not alive(pid):
        sys.exit("FAIL first service exited before the approval checkpoint")
    time.sleep(0.05)
sys.exit(
    f"FAIL timed out after {timeout}s waiting for the approval checkpoint "
    f"(audit rows: {seen})"
)
PY

# --- Stop run 1 through the stop file and restart run 2 on the same database ---
RC1=0
stop_service "$PID1" "first" || RC1=$?
printf '%s\n' "$RC1" >"$DIR/serve-1.rc"
PID1=""
if (( RC1 != 0 )); then
  echo "FAIL first service exited non-zero (see $DIR/serve-1.out and $DIR/serve-1.err)" >&2
  exit 1
fi
check_no_quota_wait "$DIR/serve-1.out"

start_serve 2
PID2=$SERVE_PID
ADDRESS2=$(wait_ready "second" "$PID2" "$DIR/serve-2.out")
if [[ $ADDRESS2 != "$API_ADDR" ]]; then
  echo "FAIL second service bound $ADDRESS2 instead of $API_ADDR" >&2
  exit 1
fi

python3 - "$DIR/orchestrator.sqlite" "$DIR/api-audit.db" "$PID2" "$PROJECT" "$TASK_ID" "$WAIT_TIMEOUT" "$DIR/serve-2.out" "$DIR/service.stop" <<'PY'
import json, sqlite3, sys, time

db, audit_db, pid, project, task_id, timeout, tick_log, stop_file = (
    sys.argv[1],
    sys.argv[2],
    int(sys.argv[3]),
    sys.argv[4],
    sys.argv[5],
    float(sys.argv[6]),
    sys.argv[7],
    sys.argv[8],
)


def alive(pid):
    try:
        with open(f"/proc/{pid}/stat") as handle:
            return handle.read().split()[2] != "Z"
    except OSError:
        return False


def quota_wait_tick():
    try:
        with open(tick_log) as handle:
            lines = handle.read().splitlines()
    except OSError:
        return None
    for line in lines:
        line = line.strip()
        if not line:
            continue
        try:
            value = json.loads(line)
        except ValueError:
            continue
        if value.get("kind") != "ran":
            continue
        runner = value.get("runner") or {}
        if runner.get("outcome") == "waiting" and (
            runner.get("wait_reason") == "quota"
            or runner.get("reason") in ("quota", "quota_exhausted", "rate_limited")
            or runner.get("status") == "waiting_for_quota"
        ):
            return value
    return None


def state():
    status, revoked = None, 0
    try:
        conn = sqlite3.connect(f"file:{db}?mode=ro", uri=True, timeout=2)
        try:
            row = conn.execute(
                "SELECT status FROM tasks WHERE project_id = ?1 AND task_id = ?2",
                (project, task_id),
            ).fetchone()
            status = row[0] if row else None
        finally:
            conn.close()
    except sqlite3.Error:
        pass
    try:
        conn = sqlite3.connect(f"file:{audit_db}?mode=ro", uri=True, timeout=2)
        try:
            revoked = conn.execute(
                "SELECT COUNT(*) FROM audit_log WHERE action = 'session_revoked' "
                "AND outcome = 'allowed' AND detail_json LIKE '%\"target_session\"%'"
            ).fetchone()[0]
        finally:
            conn.close()
    except sqlite3.Error:
        pass
    return status, revoked


deadline = time.time() + timeout
while time.time() < deadline:
    wait_tick = quota_wait_tick()
    if wait_tick is not None:
        with open(stop_file, "w") as handle:
            handle.write("stop\n")
        sys.exit(
            "FAIL unexpected quota/rate-limit wait tick: "
            + json.dumps(wait_tick, sort_keys=True)
        )
    status, revoked = state()
    if status == "completed" and revoked >= 1:
        sys.exit(0)
    if not alive(pid):
        sys.exit("FAIL second service exited before the task completed and the session was revoked")
    time.sleep(0.05)
sys.exit(
    f"FAIL timed out after {timeout}s waiting for task completion and session revocation "
    f"(task status: {status}, revoked sessions: {revoked})"
)
PY

# Keep the service up briefly after the revocation so the client can finish its
# revoked-cookie and anonymous refusal checks; then stop it through the stop file.
sleep "$HOLD_SECONDS"
if ! process_running "$PID2"; then
  echo "FAIL second service exited before the hold period ended" >&2
  exit 1
fi

RC2=0
stop_service "$PID2" "second" || RC2=$?
printf '%s\n' "$RC2" >"$DIR/serve-2.rc"
PID2=""
if (( RC2 != 0 )); then
  echo "FAIL second service exited non-zero (see $DIR/serve-2.out and $DIR/serve-2.err)" >&2
  exit 1
fi
check_no_quota_wait "$DIR/serve-2.out"

# --- Source hashes after the run ---
python3 - "$DIR" <<'PY'
import hashlib, json, pathlib, sys

run_dir = pathlib.Path(sys.argv[1])
paths = json.loads((run_dir / "source-paths").read_text())
after = {}
for path in paths:
    target = pathlib.Path(path)
    after[path] = (
        hashlib.sha256(target.read_bytes()).hexdigest() if target.exists() else None
    )
(run_dir / "source-hashes.after").write_text(json.dumps(after))
PY

# --- Verification: ok/FAIL checks ---
python3 - "$DIR" "$PROJECT" "$TASK_ID" "$EXPECTED_ANSWER" "$API_ADDR" "$API_HOST" <<'PY'
import base64, contextlib, json, os, pathlib, sqlite3, stat, sys

run_dir = pathlib.Path(sys.argv[1])
project = sys.argv[2]
task_id = sys.argv[3]
expected_answer = sys.argv[4]
api_addr = sys.argv[5]
api_host = sys.argv[6]


def read_json_lines(path):
    values = []
    try:
        with open(path) as handle:
            for line in handle:
                line = line.strip()
                if not line:
                    continue
                try:
                    values.append(json.loads(line))
                except ValueError:
                    pass
    except OSError:
        pass
    return values


def mode(path):
    try:
        return stat.S_IMODE(path.stat().st_mode)
    except OSError:
        return None


def sqlite_read(db_path, query, params=()):
    with contextlib.closing(
        sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=2)
    ) as db:
        return db.execute(query, params).fetchall()


def ready_line(lines):
    return next(
        (value for value in lines if value.get("kind") == "product_api_ready"), None
    )


def summary_line(lines):
    return next((value for value in lines if "stop_reason" in value), None)


def ran_ticks(lines):
    return [
        value
        for value in lines
        if value.get("kind") == "ran" and value.get("task_id") == task_id
    ]


checks = {}

route = {}
try:
    with open(run_dir / "route.json") as handle:
        route = json.load(handle)
except (OSError, ValueError):
    route = {}

# 1. Run-local route/store copies; source route and stores unchanged.
try:
    stores = run_dir / "stores"
    store_fields = [
        "vault_file",
        "vault_passphrase_file",
        "grant_store_file",
        "broker_audit_db",
        "capability_db",
        "ca_certificate_file",
    ]
    rewritten = all(
        str(route.get(field, "")).startswith(str(stores) + os.sep)
        for field in store_fields
        if route.get(field) is not None
    )
    primary_only = route.get("version") == 1 and "failover" not in route
    copied = [
        path
        for field in store_fields
        if field != "broker_audit_db" and route.get(field) is not None
        for path in [pathlib.Path(route[field])]
    ]
    copied_ok = bool(copied) and all(path.is_file() for path in copied)
    before = json.loads((run_dir / "source-hashes.before").read_text())
    after = json.loads((run_dir / "source-hashes.after").read_text())
    paths = json.loads((run_dir / "source-paths").read_text())
    sidecars_ok = all(
        (f"{path}{suffix}" in before)
        == pathlib.Path(f"{path}{suffix}").exists()
        for path in paths
        for suffix in ("-wal", "-shm")
    )
    checks["run-local route and store copies prepared; source route and stores unchanged"] = (
        rewritten
        and primary_only
        and copied_ok
        and bool(before)
        and before == after
        and sidecars_ok
    )
except (OSError, ValueError):
    checks["run-local route and store copies prepared; source route and stores unchanged"] = False

# 2. TLS certificate and enrollment token files with private modes.
try:
    with open(run_dir / "certificate.json") as handle:
        certificate = json.load(handle)
    with open(run_dir / "enrollment.json") as handle:
        enrollment = json.load(handle)
    certificate_ok = (
        certificate.get("generated") is True
        and api_host in (certificate.get("san") or [])
        and (run_dir / "tls" / "lan-cert.pem").is_file()
        and mode(run_dir / "tls" / "lan-cert.pem") == 0o644
        and mode(run_dir / "tls" / "lan-key.pem") == 0o600
    )
    secrets_ok = (
        enrollment.get("issued") is True
        and mode(run_dir / "enroll.token") == 0o600
        and mode(run_dir / "endpoint.json") == 0o600
        and mode(run_dir / "route.json") == 0o600
        and mode(run_dir) == 0o700
        and (run_dir / "enroll.token").stat().st_size >= 16
    )
    checks[
        "TLS certificate and enrollment token files exist with private modes"
    ] = certificate_ok and secrets_ok
except (OSError, ValueError):
    checks[
        "TLS certificate and enrollment token files exist with private modes"
    ] = False

lines1 = read_json_lines(run_dir / "serve-1.out")
lines2 = read_json_lines(run_dir / "serve-2.out")
ready1, ready2 = ready_line(lines1), ready_line(lines2)
summary1, summary2 = summary_line(lines1), summary_line(lines2)
ticks1, ticks2 = ran_ticks(lines1), ran_ticks(lines2)
rc1 = int((run_dir / "serve-1.rc").read_text().strip())
rc2 = int((run_dir / "serve-2.rc").read_text().strip())

# 3. First service reached product_api_ready over TLS and parked the task.
waiting1 = [
    tick
    for tick in ticks1
    if (tick.get("runner") or {}).get("outcome") == "waiting"
    and (tick.get("runner") or {}).get("wait_reason") == "approval"
    and (tick.get("runner") or {}).get("tool_dispatched") is False
    and (tick.get("runner") or {}).get("provider_turns") == 1
]
checks[
    "first service reached product_api_ready over TLS and parked the task waiting for approval"
] = (
    ready1 is not None
    and ready1.get("address") == api_addr
    and len(waiting1) == 1
)

# 4. First service stopped through the stop file and exited zero.
checks["first service stopped through the stop file and exited zero"] = (
    summary1 is not None
    and summary1.get("stop_reason") == "stop_requested"
    and rc1 == 0
)

# 5. Second service restarted on the same database and stopped cleanly.
checks[
    "second service restarted on the same database, reached product_api_ready and stopped through the stop file with exit zero"
] = (
    ready2 is not None
    and ready2.get("address") == api_addr
    and summary2 is not None
    and summary2.get("stop_reason") == "stop_requested"
    and rc2 == 0
)

# 6. Task completed with the cited answer in exactly one service run.
completed_ticks = [
    (label, tick)
    for label, ticks in (("run 1", ticks1), ("run 2", ticks2))
    for tick in ticks
    if (tick.get("runner") or {}).get("outcome") == "completed"
]
try:
    task_rows = sqlite_read(
        run_dir / "orchestrator.sqlite",
        "SELECT task_id, status FROM tasks WHERE project_id = ?1",
        (project,),
    )
    effects = sqlite_read(
        run_dir / "orchestrator.sqlite",
        "SELECT COUNT(*) FROM events WHERE type = 'effect_confirmed' AND task_id = ?1",
        (task_id,),
    )[0][0]
    journal_confirmed = sqlite_read(
        run_dir / "orchestrator.sqlite",
        "SELECT COUNT(*) FROM journal WHERE state = 'confirmed'",
    )[0][0]
    runner = completed_ticks[0][1].get("runner") or {} if completed_ticks else {}
    checks["task completed with the cited answer in exactly one service run"] = (
        len(waiting1) == 1
        and len(completed_ticks) == 1
        and runner.get("status") == "completed"
        and runner.get("answer") == expected_answer
        and runner.get("tool_dispatched") is True
        and runner.get("provider_turns") == 2
        and runner.get("journal_state") == "confirmed"
        and task_rows == [(task_id, "completed")]
        and effects == 1
        and journal_confirmed == 1
    )
except (OSError, ValueError, sqlite3.Error):
    checks["task completed with the cited answer in exactly one service run"] = False

# 7. Audit log: submit, approval decision, no resume, one pairing and revocation.
try:
    audit_db = run_dir / "api-audit.db"

    def audit_count(action, outcome, like=None):
        if like is None:
            return sqlite_read(
                audit_db,
                "SELECT COUNT(*) FROM audit_log WHERE action = ?1 AND outcome = ?2",
                (action, outcome),
            )[0][0]
        return sqlite_read(
            audit_db,
            "SELECT COUNT(*) FROM audit_log WHERE action = ?1 AND outcome = ?2 AND detail_json LIKE ?3",
            (action, outcome, like),
        )[0][0]

    enrollments = audit_count("enrollment", "allowed")
    submit = audit_count("remote_session", "allowed", '%"action":"submit"%')
    approve = audit_count("remote_session", "allowed", '%"action":"approval_approve"%')
    resume = audit_count("remote_session", "allowed", '%"action":"resume"%')
    revoked = audit_count("session_revoked", "allowed", '%"target_session"%')
    checks[
        "audit log records submission, approval decision, no resume, one pairing and revocation"
    ] = (
        enrollments == 1
        and submit == 1
        and approve == 1
        and resume == 0
        and revoked == 1
    )
except (OSError, ValueError, sqlite3.Error):
    checks[
        "audit log records submission, approval decision, no resume, one pairing and revocation"
    ] = False

# 8. Stored events contiguous with one effect_confirmed and a completed event.
try:
    rows = sqlite_read(
        run_dir / "orchestrator.sqlite",
        "SELECT seq, type, payload_json FROM events WHERE task_id = ?1 ORDER BY seq ASC",
        (task_id,),
    )
    seqs = [row[0] for row in rows]
    types = [row[1] for row in rows]
    completed_event = any(
        row[1] == "task_status_changed"
        and json.loads(row[2]).get("to") == "completed"
        for row in rows
    )
    checks[
        "stored events are contiguous from sequence 1 with one effect_confirmed and a completed status event"
    ] = (
        bool(rows)
        and seqs == list(range(1, len(rows) + 1))
        and rows[0][1] == "task_created"
        and types.count("effect_confirmed") == 1
        and completed_event
    )
except (OSError, ValueError, sqlite3.Error):
    checks[
        "stored events are contiguous from sequence 1 with one effect_confirmed and a completed status event"
    ] = False

# 9. No quota or rate-limit wait tick was emitted by either service.
def quota_wait_tick(lines):
    for value in lines:
        if value.get("kind") != "ran":
            continue
        runner = value.get("runner") or {}
        if runner.get("outcome") == "waiting" and (
            runner.get("wait_reason") == "quota"
            or runner.get("reason") in ("quota", "quota_exhausted", "rate_limited")
            or runner.get("status") == "waiting_for_quota"
        ):
            return value
    return None


checks["no quota or rate-limit wait tick was emitted by either service"] = (
    bool(lines1)
    and bool(lines2)
    and quota_wait_tick(lines1) is None
    and quota_wait_tick(lines2) is None
)

# 10. Broker audit records a bounded number of credential uses for this run.
try:
    broker_db = pathlib.Path(route["broker_audit_db"])
    if not broker_db.is_file():
        raise OSError("broker audit database is missing")
    audit_base = int((run_dir / "broker-audit-before").read_text().strip())
    rows = sqlite_read(
        broker_db,
        "SELECT COUNT(*) FROM audit_log WHERE seq > ?1 AND action = 'credential_use'",
        (audit_base,),
    )
    credential_total = rows[0][0] if rows else None
    checks[
        "broker audit log is readable and records at most three credential uses for this run"
    ] = isinstance(credential_total, int) and 0 < credential_total <= 3
except (OSError, ValueError, KeyError, sqlite3.Error):
    checks[
        "broker audit log is readable and records at most three credential uses for this run"
    ] = False

# 11. No secret value in service output or databases.
try:
    token = (run_dir / "enroll.token").read_text().strip()
    passphrase = ""
    passphrase_path = route.get("vault_passphrase_file")
    if passphrase_path:
        passphrase = pathlib.Path(passphrase_path).read_text().strip()
    key_pem = (run_dir / "tls" / "lan-key.pem").read_text()
    key_body = "".join(
        line.strip()
        for line in key_pem.splitlines()
        if line.strip() and not line.strip().startswith("-----")
    )
    if len(key_body) < 96:
        raise ValueError("private key body is too short")
    key_fragments = [
        key_body[offset : offset + 16].encode()
        for offset in range(24, len(key_body) - 15, 16)
    ]
    key_der = base64.b64decode(key_body)
    key_fragments.extend(
        [
            key_der[len(key_der) // 2 : len(key_der) // 2 + 16],
            key_der[-16:],
        ]
    )
    secrets = [
        token.encode(),
        passphrase.encode(),
        *key_fragments,
    ]
    secrets = [value for value in secrets if value]
    route_doc = json.loads((run_dir / "route.json").read_text())
    broker_target = pathlib.Path(route_doc["broker_audit_db"])
    required_targets = [
        run_dir / "serve-1.out",
        run_dir / "serve-1.err",
        run_dir / "serve-2.out",
        run_dir / "serve-2.err",
        run_dir / "orchestrator.sqlite",
        run_dir / "api-audit.db",
        broker_target,
    ]
    optional_targets = [
        pathlib.Path(f"{base}{suffix}")
        for base in (run_dir / "orchestrator.sqlite", run_dir / "api-audit.db", broker_target)
        for suffix in ("-wal", "-shm")
    ]
    missing = [target for target in required_targets if not target.is_file()]
    leaked = False
    for target in [*required_targets, *optional_targets]:
        if not target.exists():
            continue
        data = target.read_bytes()
        if any(secret in data for secret in secrets):
            leaked = True
    required_ok = (
        len(token) >= 16
        and bool(passphrase)
        and len(key_fragments) >= 2
    )
    checks[
        "no secret value appears in the service stdout, stderr, service database or audit database"
    ] = required_ok and not missing and not leaked
except (OSError, ValueError, KeyError):
    checks[
        "no secret value appears in the service stdout, stderr, service database or audit database"
    ] = False

for name, ok in checks.items():
    print(f"{'ok  ' if ok else 'FAIL'} {name}", file=sys.stderr)
print(
    "open owner browser UI interaction (browser shell and remote tab over LAN TLS) "
    "is a manual owner step: these scripts drive the API and event-stream path only",
    file=sys.stderr,
)
if not all(checks.values()):
    print(
        f"\nrun directory: {run_dir}\n"
        f"ready lines: {ready1!r} / {ready2!r}\n"
        f"summaries: {summary1!r} / {summary2!r}\n"
        f"rc1={rc1} rc2={rc2}\n"
        f"run 1 ticks: {ticks1!r}\nrun 2 ticks: {ticks2!r}",
        file=sys.stderr,
    )
    sys.exit(1)
PY
