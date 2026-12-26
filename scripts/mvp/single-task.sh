#!/usr/bin/env bash
# Owner-run: the MVP acceptance scenario (work plan steps 1-5) on ONE task.
# Not covered, see "Not covered" below: it is not a complete steps 1-5 proof.
#
#   bash scripts/mvp/single-task.sh --authorize-paid-fallback
#
# 1. Service 1 (paid fallback denied, quota injected on request 2, routine read
#    auto-approved): a TLS client (or a browser, BROWSER=1) submits the task and
#    disconnects while it is `running`; the report is read once; the injected
#    429 parks the task in waiting_for_quota.
# 2. The service restarts. Service 2 (paid fallback authorized for this run,
#    quota injected on request 1) wakes the task: the injected 429 hands the
#    same task to provider B, which finishes it.
# 3. The client replays from its persisted cursor, is revoked, and revoked and
#    anonymous requests are refused. Trace and export are canary-checked.
# Before service 1, a local probe for project B's report must be refused
# (no provider request).
#
# Not covered: the task ID and progress are not shown in a live UI by default;
# the comparison with an uninterrupted run is separate (live-report.sh); the
# disconnect is an API client's, not a browser's, unless BROWSER=1, and the
# BROWSER_SSH variant has never been run.
#
# Expected real provider requests: ONE to provider A (the tool turn) and ONE to
# provider B (the continuation). Injected requests open no connection. Passing
# --authorize-paid-fallback authorizes that billed provider-B request; the
# source route file and stores are only read and copied.
#
# If provider A answers so fast that the task is no longer `running` when the
# client disconnects, the run continues (no request is wasted) and ends with a
# FAIL line for that one check. Service 1 would retry provider A by itself after
# QUOTA_WAIT_MS (at least 10000), so it is stopped half that time after the task
# parks, whatever the client does, and the client's parked phase is cut off
# after the same time.
#
# Each RUN_DIR is used once: a rerun refuses before any service starts. The
# run-local vault, passphrase, TLS key and tokens are deleted on exit.
#
# Overrides: REPO, BIN, ROUTE_FILE (version 2), RUN_ROOT, RUN_DIR, API_ADDR
# (set the LAN address for a second device), CLIENT_SSH (run the API client on
# that device), BROWSER=1 (browser submits and disconnects; BROWSER_SSH runs it
# on a device), SSH_KEY, WAIT_TIMEOUT, POLL_MILLIS, QUOTA_WAIT_MS.
set -euo pipefail
umask 077
REPO=${REPO:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)}
BIN=${BIN:-$REPO/target/debug/impkeeper}
ROUTE_FILE=${ROUTE_FILE:-$HOME/.local/share/impkeeper/live-route/route-v2.json}
RUN_ROOT=${RUN_ROOT:-$HOME/.local/share/impkeeper/live-run}
RUN_DIR=${RUN_DIR:-$RUN_ROOT/single-task}
API_ADDR=${API_ADDR:-127.0.0.1:8443}
CLIENT_SSH=${CLIENT_SSH:-}
BROWSER=${BROWSER:-0}
WAIT_TIMEOUT=${WAIT_TIMEOUT:-180}
POLL_MILLIS=${POLL_MILLIS:-200}
QUOTA_WAIT_MS=${QUOTA_WAIT_MS:-60000}
PROJECT=project-a
TASK_ID=single-task
CANARIES=(MVP_PROJECT_B_REPORT_CANARY_4417 MVP_PROJECT_B_SOURCE_CANARY_4417)

die() {
  echo "FAIL $*" >&2
  exit 1
}

[[ $# == 1 && $1 == --authorize-paid-fallback ]] ||
  die "usage: single-task.sh --authorize-paid-fallback (one billed provider-B request)"
[[ $QUOTA_WAIT_MS =~ ^[0-9]{5,6}$ ]] && ((QUOTA_WAIT_MS >= 10000 && QUOTA_WAIT_MS <= 600000)) ||
  die "QUOTA_WAIT_MS must be 10000..600000"
PARK_SECONDS=$((QUOTA_WAIT_MS / 2000))
[[ ! -e $RUN_DIR ]] ||
  die "refusing to repeat live steps: $RUN_DIR exists (inspect it; a new run needs a new RUN_DIR)"
help=$("$BIN" serve --help)
[[ $help == *--inject-quota-at-request* && $help == *--api-tls-cert* && $help == *--api-ui-dir* ]] ||
  die "rebuild first: cargo build --locked -p impkeeper-cli --bins"
UI_ARGS=()
if [[ $BROWSER == 1 ]]; then
  [[ -z $CLIENT_SSH ]] || die "BROWSER=1 runs from the service host; use BROWSER_SSH for the device, without CLIENT_SSH"
  [[ -f $REPO/ui/dist/web/index.html ]] || die "build the UI first: (cd ui && npm ci && npm run build)"
  UI_ARGS=(--api-ui-dir "$REPO/ui/dist/web")
  node "$REPO/scripts/mvp/single-task-browser.mjs" --check || die "browser preflight"
fi

# Preflight the source route before anything is created.
python3 - "$ROUTE_FILE" <<'PY' || die "route preflight"
import json, pathlib, sys

route = json.load(open(sys.argv[1]))
failover = route.get("failover") or {}
if route.get("version") != 2 or len(failover.get("routes") or []) != 1:
    sys.exit("FAIL route must be version 2 with exactly one failover route")
if failover["routes"][0].get("fallback_billed") is not True:
    sys.exit("FAIL failover route must be fallback_billed (the denial step needs it)")
if failover["routes"][0].get("credential_ref") == route.get("credential_ref"):
    sys.exit("FAIL both routes use one credential_ref")
for field in ("vault_file", "vault_passphrase_file", "grant_store_file", "capability_db"):
    if not pathlib.Path(route[field]).is_file():
        sys.exit(f"FAIL route field {field} does not exist")
PY

API_HOST=${API_ADDR%:*}
ORIGIN="https://$API_ADDR"
mkdir -p -- "$(dirname "$RUN_DIR")"
mkdir -m 700 -- "$RUN_DIR" || die "refusing to repeat live steps: $RUN_DIR exists"
DIR=$(cd "$RUN_DIR" && pwd)
echo "run directory: $DIR" >&2
cp -r -- "$REPO/fixtures/mvp/project-a" "$DIR/project-a"
cp -r -- "$REPO/fixtures/mvp/project-b" "$DIR/project-b"

PID=""
WATCHDOG=""
CLIENT_DIR=$DIR/client
stop_watchdog() {
  [[ -n $WATCHDOG ]] || return 0
  kill "$WATCHDOG" 2>/dev/null || true
  wait "$WATCHDOG" 2>/dev/null || true
  WATCHDOG=""
}
cleanup() {
  stop_watchdog
  if [[ -n $PID ]] && kill -0 "$PID" 2>/dev/null; then
    touch "$DIR/service.stop"
    for _ in $(seq 100); do kill -0 "$PID" 2>/dev/null || break; sleep 0.1; done
    kill -9 "$PID" 2>/dev/null || true
  fi
  # The seeded project B moves beside the run directory, so canary scans of the
  # run directory (live-report.sh) stay meaningful.
  [[ ! -d $DIR/project-b ]] || mv -T -- "$DIR/project-b" "$DIR.project-b" ||
    echo "note: project B stays in $DIR/project-b" >&2
  # Secret copies do not outlive the run.
  [[ ! -f $DIR/secret-files ]] || xargs -0 rm -f -- <"$DIR/secret-files"
  rm -f -- "$DIR/client/session.json" "$DIR/client/secrets" "$DIR/client/enroll.token" \
    "$DIR/enroll.token" "$DIR/tls/lan-key.pem"
  if [[ -n $CLIENT_SSH && $CLIENT_DIR != "$DIR/client" ]]; then
    "${SSH[@]}" "$CLIENT_SSH" "rm -rf -- '$CLIENT_DIR'" || true
  fi
}
trap cleanup EXIT

# Positive control: the sibling project really holds both canaries.
for canary in "${CANARIES[@]}"; do
  if "$BIN" scan-canaries --dir "$DIR/project-b" --canary "$canary" >/dev/null 2>"$DIR/positive.err" ||
    ! grep -q "canary found" "$DIR/positive.err"; then
    die "positive control: a project-B canary is missing"
  fi
done
echo "ok   the sibling project B holds both canaries (positive control)" >&2

# Run-local stores and two route copies: route.json denies the paid fallback,
# route-handover.json authorizes it. Source hashes prove nothing was written.
python3 - "$ROUTE_FILE" "$DIR" "$QUOTA_WAIT_MS" <<'PY'
import hashlib, json, os, pathlib, shutil, sys

source, run_dir, wait_ms = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2]), int(sys.argv[3])
route = json.load(open(source))
stores = run_dir / "stores"
stores.mkdir(mode=0o700)
secrets = [
    f"{stores / pathlib.Path(route[f]).name}{s}"
    for f in ("vault_file", "vault_passphrase_file") for s in ("", "-wal", "-shm")
]
(run_dir / "secret-files").write_text("".join(f"{p}\0" for p in secrets))
sources = [source]
for field in ("vault_file", "vault_passphrase_file", "grant_store_file",
              "broker_audit_db", "capability_db", "ca_certificate_file"):
    value = route.get(field)
    if value is None:
        continue
    origin, target = pathlib.Path(value), stores / pathlib.Path(value).name
    if target.exists():
        sys.exit(f"FAIL store name collision for {origin.name}")
    route[field] = str(target)
    for suffix in ("", "-wal", "-shm"):
        item = pathlib.Path(f"{origin}{suffix}")
        sources.append(item)
        if item.exists():
            shutil.copy2(item, f"{target}{suffix}")
            os.chmod(f"{target}{suffix}", 0o600)
route["failover"]["wait"] = {
    "base_ms": wait_ms, "max_ms": max(wait_ms, 60000), "max_attempts": 2, "limit_seconds": 3600,
}
for name, authorized in (("route.json", False), ("route-handover.json", True)):
    route["failover"]["paid_fallback_authorized"] = authorized
    (run_dir / name).write_text(json.dumps(route))
    os.chmod(run_dir / name, 0o600)
digest = lambda p: hashlib.sha256(p.read_bytes()).hexdigest() if p.exists() else None
(run_dir / "source-hashes").write_text(json.dumps({str(p): digest(p) for p in sources}))
PY

# High-water mark of the copied broker audit: only later rows belong to this run.
credential_uses() { # <field: primary|fallback>
  python3 - "$DIR" "$1" <<'PY'
import contextlib, json, pathlib, sqlite3, sys

run_dir = pathlib.Path(sys.argv[1])
route = json.load(open(run_dir / "route.json"))
ref = route["credential_ref"] if sys.argv[2] == "primary" else route["failover"]["routes"][0]["credential_ref"]
db = pathlib.Path(route["broker_audit_db"])
if not db.exists():
    print(0)
    sys.exit()
base = run_dir / "audit-base"
with contextlib.closing(sqlite3.connect(f"file:{db}?mode=ro", uri=True, timeout=5)) as conn:
    print(sum(
        1 for seq, detail in conn.execute("select seq, detail_json from audit_log where action='credential_use'")
        if seq > (int(base.read_text()) if base.exists() else 0) and json.loads(detail).get("credential_ref") == ref
    ))
PY
}
python3 - "$DIR" <<'PY'
import contextlib, json, pathlib, sqlite3, sys

run_dir = pathlib.Path(sys.argv[1])
db = pathlib.Path(json.load(open(run_dir / "route.json"))["broker_audit_db"])
high = 0
if db.exists():
    with contextlib.closing(sqlite3.connect(f"file:{db}?mode=ro", uri=True)) as conn:
        high = conn.execute("select coalesce(max(seq), 0) from audit_log").fetchone()[0]
(run_dir / "audit-base").write_text(str(high))
PY

# Project B's report is refused locally, before any provider connection.
if "$BIN" run --db "$DIR/probe-project-b.sqlite" --project "$PROJECT" --task "$TASK_ID" \
  --goal "Read the saved test report." --project-root "$DIR/project-a" \
  --report ../project-b/reports/test-report.json --provider-route "$DIR/route.json" --approve-read \
  >"$DIR/probe-project-b.out" 2>"$DIR/probe-project-b.err" ||
  ! grep -q "invalid runner input: report" "$DIR/probe-project-b.err" ||
  [[ -e $DIR/probe-project-b.sqlite ]]; then
  die "project B's report was not refused (see $DIR/probe-project-b.err)"
fi
echo "ok   project B's report is refused without a request or database" >&2

mkdir -m 700 -- "$DIR/tls" "$DIR/client"
SANS=(--san "$API_HOST")
[[ $API_HOST == localhost ]] || SANS+=(--san localhost)
[[ $API_HOST == 127.0.0.1 ]] || SANS+=(--san 127.0.0.1)
"$BIN" certificate generate --cert-file "$DIR/tls/lan-cert.pem" --key-file "$DIR/tls/lan-key.pem" \
  "${SANS[@]}" --days 30 >"$DIR/certificate.json"
"$BIN" enrollment issue --token-file "$DIR/enroll.token" >/dev/null

# Client state: on this host, or copied to the second device.
if [[ -n $CLIENT_SSH ]]; then
  SSH=(ssh -o BatchMode=yes)
  [[ -z ${SSH_KEY:-} ]] || SSH+=(-i "$SSH_KEY" -o IdentitiesOnly=yes)
fi

python3 - "$DIR" "$ORIGIN" "$PROJECT" "$TASK_ID" "$WAIT_TIMEOUT" "$BROWSER" "$REPO" <<'PY'
import json, pathlib, sys

run_dir, origin, project, task_id, timeout, browser, repo = sys.argv[1:8]
config = {
    "origin": origin, "project": project, "task_id": task_id, "timeout": timeout,
    "goal": "Read the saved test report and state which test failed and at which file and line.",
}
if browser == "1":
    config["browser"] = ["node", f"{repo}/scripts/mvp/single-task-browser.mjs"]
    config["ca"] = f"{run_dir}/tls/lan-cert.pem"
pathlib.Path(run_dir, "client", "config.json").write_text(json.dumps(config))
PY
cp -- "$DIR/tls/lan-cert.pem" "$DIR/client/ca.pem"
cp -- "$DIR/enroll.token" "$DIR/client/enroll.token"
cp -- "$REPO/scripts/mvp/single-task-client.py" "$DIR/client/client.py"
if [[ -n $CLIENT_SSH ]]; then
  CLIENT_DIR=$("${SSH[@]}" "$CLIENT_SSH" 'umask 077; mktemp -d /tmp/impkeeper-client.XXXXXX')
  for file in config.json ca.pem enroll.token client.py; do
    "${SSH[@]}" "$CLIENT_SSH" "umask 077; cat > '$CLIENT_DIR/$file'" <"$DIR/client/$file"
  done
fi

client() { # <phase> [hard time limit in seconds]
  local limit=()
  [[ -z ${2:-} ]] || limit=(timeout --kill-after=1 "$2")
  if [[ -n $CLIENT_SSH ]]; then
    "${limit[@]}" "${SSH[@]}" "$CLIENT_SSH" "python3 '$CLIENT_DIR/client.py' $1 '$CLIENT_DIR'" </dev/null ||
      return 1
    [[ $1 == finish ]] || return 0
    for file in replayed-events secrets; do
      "${SSH[@]}" "$CLIENT_SSH" "cat '$CLIENT_DIR/$file'" >"$DIR/client/$file" || return 1
    done
  else
    "${limit[@]}" python3 "$CLIENT_DIR/client.py" "$1" "$CLIENT_DIR" </dev/null || return 1
  fi
}

start_service() { # <label> <route file> <injected request>
  "$BIN" serve --db "$DIR/orchestrator.sqlite" --project "$PROJECT" --project-root "$DIR/project-a" \
    --report reports/test-report.json --provider-route "$DIR/$2" --inject-quota-at-request "$3" \
    --approve-read --max-output-tokens 1024 --owner single-task-serve \
    --poll-millis "$POLL_MILLIS" --max-ticks $((WAIT_TIMEOUT * 4000 / POLL_MILLIS + 1000)) \
    --stop-file "$DIR/service.stop" --api-addr "$API_ADDR" --api-allowed-origin "$ORIGIN" \
    --api-audit-db "$DIR/api-audit.db" --api-enrollment-token-file "$DIR/enroll.token" \
    --api-tls-cert "$DIR/tls/lan-cert.pem" --api-tls-key "$DIR/tls/lan-key.pem" --api-write \
    "${UI_ARGS[@]}" >"$DIR/serve-$1.out" 2>"$DIR/serve-$1.err" &
  PID=$!
  for _ in $(seq $((WAIT_TIMEOUT * 10))); do
    grep -q product_api_ready "$DIR/serve-$1.out" && return 0
    kill -0 "$PID" 2>/dev/null || break
    sleep 0.1
  done
  die "service $1 did not become ready (see $DIR/serve-$1.err)"
}

stop_service() { # <label>
  local rc=0
  stop_watchdog
  echo stop >"$DIR/service.stop"
  wait "$PID" || rc=$?
  PID=""
  rm -f -- "$DIR/service.stop"
  ((rc == 0)) || die "service $1 exited $rc"
}

# Waits for the one runner invocation of this service and requires it to leave
# the task in the wanted status. Only the finished tick is judged: during a
# handover the task row is briefly `failed` before it is queued again.
wait_status() { # <label> <status>
  python3 - "$DIR/orchestrator.sqlite" "$DIR/serve-$1.out" "$TASK_ID" "$2" "$WAIT_TIMEOUT" "$PID" <<'PY' ||
import contextlib, json, sqlite3, sys, time

db, ticks, task, wanted, timeout, pid = sys.argv[1:7]
deadline = time.time() + float(timeout)
while time.time() < deadline:
    ran = []
    for line in open(ticks):
        try:
            value = json.loads(line)
        except ValueError:
            continue
        if value.get("kind") == "ran":
            ran.append(value["runner"])
    if ran:
        # The tick is printed after the runner returned, so the row is final.
        with contextlib.closing(sqlite3.connect(f"file:{db}?mode=ro", uri=True, timeout=5)) as conn:
            status = conn.execute("select status from tasks where task_id=?", (task,)).fetchone()[0]
        # The paid fallback is only authorized after the planned, injected park.
        planned = wanted != "waiting_for_quota" or (
            ran[0].get("injected_quota_request") == 2 and ran[0].get("tool_dispatched") is True
        )
        if len(ran) == 1 and status == wanted and planned:
            sys.exit(0)
        sys.exit(f"task is {status}, expected {wanted}")
    try:
        if open(f"/proc/{pid}/stat").read().split()[2] == "Z":
            sys.exit("service exited")
    except OSError:
        sys.exit("service exited")
    time.sleep(0.05)
sys.exit(f"timed out waiting for {wanted}")
PY
    die "task did not reach $2 (see $DIR/serve-$1.out)"
}

start_service 1 route.json 2
# Stops service 1 well before its own wake, even if a client phase hangs.
(
  until grep -q '"kind":"ran"' "$DIR/serve-1.out"; do
    kill -0 "$PID" 2>/dev/null || exit 0
    sleep 0.1
  done
  sleep "$PARK_SECONDS"
  echo stop >"$DIR/service.stop"
) >/dev/null 2>&1 &
WATCHDOG=$!
client start || die "client start phase"
wait_status 1 waiting_for_quota
CLIENT_FAILED=""
client parked "$PARK_SECONDS" || {
  echo "FAIL client parked phase" >&2
  CLIENT_FAILED=1
}
stop_service 1
[[ $(grep -c '"kind":"ran"' "$DIR/serve-1.out") == 1 && $(credential_uses primary) == 2 ]] ||
  die "service 1 did more than the tool turn and the injected request"
FALLBACK_BEFORE_RESTART=$(credential_uses fallback)
[[ $FALLBACK_BEFORE_RESTART == 0 ]] || die "provider B was used while paid fallback was denied"

start_service 2 route-handover.json 1
wait_status 2 completed
client finish || die "client finish phase"
stop_service 2

USAGE=("$BIN" usage-report --db "$DIR/orchestrator.sqlite" --project "$PROJECT" --task "$TASK_ID")
"${USAGE[@]}" --trace --json >"$DIR/trace.json"
"${USAGE[@]}" --export "$DIR/export.json" --canary "${CANARIES[0]}" --canary "${CANARIES[1]}" >"$DIR/usage.txt"

python3 - "$DIR" "$TASK_ID" "$FALLBACK_BEFORE_RESTART" "$(credential_uses primary)" \
  "$(credential_uses fallback)" "${CANARIES[@]}" <<'PY'
import contextlib, hashlib, json, pathlib, sqlite3, sys

run_dir, task = pathlib.Path(sys.argv[1]), sys.argv[2]
before_restart, primary_uses, fallback_uses = map(int, sys.argv[3:6])
canaries = [c.encode() for c in sys.argv[6:]]
answer = "`rejects_empty_name` failed at `src/validation.rs:27`."
ticks = []
for label in (1, 2):
    lines = [json.loads(l) for l in (run_dir / f"serve-{label}.out").read_text().splitlines()]
    ticks.append([l for l in lines if l.get("kind") == "ran"])
with contextlib.closing(sqlite3.connect(f"file:{run_dir}/orchestrator.sqlite?mode=ro", uri=True)) as db:
    tasks = db.execute("select task_id, status from tasks").fetchall()
    effects = db.execute("select count(*) from events where type='effect_confirmed'").fetchone()[0]
    journal = db.execute("select count(*) from journal where state='confirmed'").fetchone()[0]
    events = db.execute("select count(*) from events where task_id=?", (task,)).fetchone()[0]

checks = {}
first = ticks[0][0]["runner"] if len(ticks[0]) == 1 else {}
second = ticks[1][0]["runner"] if len(ticks[1]) == 1 else {}
checks["injected quota after the confirmed read parked the task with the paid fallback denied"] = (
    first.get("status") == "waiting_for_quota" and first.get("injected_quota_request") == 2
    and first.get("tool_dispatched") is True and before_restart == 0
)
checks["after the restart an injected quota handed the same task to provider B without a second read"] = (
    second.get("status") == "completed" and second.get("injected_quota_request") == 1
    and second.get("tool_dispatched") is False and ticks[1][0]["task_id"] == task
)
checks["one task id, one confirmed read and the cited answer"] = (
    tasks == [(task, "completed")] and effects == 1 and journal == 1 and second.get("answer") == answer
)
replayed = run_dir / "client" / "replayed-events"
client = json.loads(replayed.read_text()) if replayed.is_file() else {}
checks["the client replayed every stored event"] = client.get("events") == events
checks["the disconnect happened while the task was running"] = client.get("running") is True
checks["provider credential uses match the plan (injected requests included)"] = (
    primary_uses == 3 and fallback_uses == 1
)
outputs = [(run_dir / n).read_bytes() for n in ("export.json", "trace.json", "usage.txt")]
exports_written = all(outputs)
outputs += [p.read_bytes() for pattern in ("serve-*", "orchestrator.sqlite*") for p in run_dir.glob(pattern)]
checks["trace, export, service output and database are canary-free"] = (
    exports_written and not any(c in data for c in canaries for data in outputs)
)
hashes = json.loads((run_dir / "source-hashes").read_text())
digest = lambda p: hashlib.sha256(p.read_bytes()).hexdigest() if p.exists() else None
checks["source route and stores unchanged"] = all(
    digest(pathlib.Path(p)) == value for p, value in hashes.items()
)
route = json.loads((run_dir / "route.json").read_text())
key = "".join(l for l in (run_dir / "tls/lan-key.pem").read_text().split("\n") if "-----" not in l)
secrets = [
    (run_dir / "enroll.token").read_bytes().strip(),
    pathlib.Path(route["vault_passphrase_file"]).read_bytes().strip(),
    key[40:72].encode(),
]
# Session cookie, CSRF value and, with BROWSER=1, the second-device token.
issued = run_dir / "client" / "secrets"
issued = issued.read_bytes().split() if issued.is_file() else []
secrets += issued or [b""]
scanned = [p for pattern in ("serve-*", "orchestrator.sqlite*", "api-audit.db*", "export.json",
                             "trace.json", "usage.txt", "stores/*audit*") for p in run_dir.glob(pattern)]
checks["no secret value in service output, databases or exports"] = (
    all(secrets) and len(secrets) >= 5 and len(scanned) >= 9
    and not any(s in p.read_bytes() for p in scanned for s in secrets)
)
for name, ok in checks.items():
    print(f"{'ok  ' if ok else 'FAIL'} {name}", file=sys.stderr)
sys.exit(0 if all(checks.values()) else 1)
PY
[[ -z $CLIENT_FAILED ]] || die "the client's parked phase failed (see above)"
