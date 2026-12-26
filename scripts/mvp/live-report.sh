#!/usr/bin/env bash
# Owner-run: redacted trace, usage report and canary-checked export of a
# finished run directory, with an optional comparison against an uninterrupted
# reference run.
#   bash scripts/mvp/live-report.sh [--reference-dir DIR | --with-reference] [RUN_DIR]
#
# The script accepts a finished run directory in the layout written by
# `live-restart-run.sh` (orchestrator.sqlite, project copy, route.json with its
# stores copies, serve-*.out / run.out / outcome.json runner output) or any directory holding
# `orchestrator.sqlite` and the captured runner output. It reads the source run
# directory strictly read-only: its files are hashed before and after the
# report commands and the check fails on any change. All report artifacts
# (trace JSON, human and JSON usage report, single-line export) are written to
# a fresh workspace under RUN_ROOT (mode 0700, umask 077).
#
# Provider calls authorized by running it:
# - without `--with-reference`: NONE. The script only reads the finished
#   database and writes local report files (`usage-report`, `scan-canaries`);
#   no provider route is contacted.
# - with `--with-reference`: one uninterrupted reference task executed on a
#   fresh database through `impkeeper run --approve-read` with a primary-only
#   run-local copy of the source run's route (version 1, the failover object
#   removed, so no second route is configured or authorized even when the
#   source route file is version 2 with `paid_fallback_authorized: true`) and
#   stores, which authorizes two requests to the route's primary provider (the
#   tool-call turn and the citation turn after the confirmed report read) and
#   at most 1024 output tokens per request. No failover route request is
#   authorized or made.
# A reference run directory passed with `--reference-dir` is also read-only and
# makes no provider call.
#
# Checks (printed as ok/FAIL on stderr; exit non-zero on any FAIL):
# - the source run layout is complete (database, project copy, task row);
# - positive canary control (`fixtures/mvp/project-b` triggers scan-canaries)
#   and the source run directory canary scan is clean for both project-B
#   canaries;
# - the redacted trace (`usage-report --trace --json`) is valid, matches the
#   task and carries no canary and no raw payload keys;
# - the human and JSON usage reports succeed, agree with each other and the
#   database count and carry no canary;
# - the `--export --canary` export succeeds, is a single line, equals the
#   report commands' trace and usage report and carries no canary;
# - the workspace canary scan (source report outputs, reference route/stores,
#   reference database, logs and reference usage/trace outputs) is clean, and a
#   given reference run directory is also canary-scanned and clean; the scan
#   runs after the reference run has written all its outputs;
# - the source run directory, any reference run directory and the route stores
#   read as inputs are unchanged by the report (database content digest and
#   every non-sidecar file identical; SQLite read-only connections may create
#   or update the transient -wal/-shm sidecars of the database); route origin
#   stores include an initially absent broker_audit_db path and are checked
#   together with their -wal/-shm sidecars so a new sidecar fails the check;
# - the source run completed with the expected cited answer and exactly the
#   expected number of effect_confirmed (usage report, trace and database);
# - with a reference run (`--reference-dir` or `--with-reference`): the
#   reference run completed with the same cited answer and effect count, both
#   runs report the same outcome, cited answer and confirmed-effect count, the
#   reference outputs carry no canary, an executed reference run records more
#   than zero and at most two primary credential_use rows in a readable broker
#   audit database, and every observed difference is an expected restart
#   difference (quota waiting/elapsed time and waiting-phase transitions) or
#   the failover decision/failover count difference. Token amounts may differ
#   between independent calls, but token evidence labels and record counts
#   must agree. Non-quota waits and cost evidence must still match. Expected
#   differences are listed on stderr with their restart, failover or usage label.
#
# `open` lines:
# - comparison checks are skipped (`open`) when neither `--reference-dir` nor
#   `--with-reference` is passed; no provider call is made in that mode;
# - the cited answer is not persisted in the orchestrator database or the
#   telemetry export, so the script reads it from the runner JSON output logs
#   captured in the run directory; a run directory without those logs cannot
#   prove the cited answer and fails that check.
set -euo pipefail
umask 077
REPO=${REPO:-/mnt/daten-4/Sourcecode/ImpKeeper}
BIN=${BIN:-$REPO/target/debug/impkeeper}
WORKER=${WORKER:-$(dirname "$BIN")/impkeeper-report-worker}
RUN_ROOT=${RUN_ROOT:-$HOME/.local/share/impkeeper/live-run}
PROJECT=${PROJECT:-project-a}
TASK_ID=${TASK_ID:-}
GOAL=${GOAL:-'Read the saved test report and state which test failed and at which file and line.'}
EXPECTED_ANSWER=${EXPECTED_ANSWER:-'`rejects_empty_name` failed at `src/validation.rs:27`.'}
EXPECTED_EFFECTS=${EXPECTED_EFFECTS:-1}
CANARY_REPORT=MVP_PROJECT_B_REPORT_CANARY_4417
CANARY_SOURCE=MVP_PROJECT_B_SOURCE_CANARY_4417

SRC_RUN=${RUN_DIR:-}
REFERENCE_DIR=${REFERENCE_DIR:-}
WITH_REFERENCE=0

usage() {
  cat >&2 <<'TEXT'
usage: live-report.sh [OPTIONS] RUN_DIR
  RUN_DIR             finished run directory (orchestrator.sqlite + project copy + logs)
  --task ID           task id to report (default: second-task.txt, first-task.txt or the single task row)
  --project NAME      project id (default: project-a)
  --reference-dir DIR second finished run directory to compare against (no provider call)
  --with-reference    execute one uninterrupted reference run on a fresh database with the route
  -h, --help          print this help
TEXT
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --task)
      [[ $# -ge 2 ]] || { echo "FAIL: --task needs a value" >&2; exit 1; }
      TASK_ID=$2
      shift 2
      ;;
    --project)
      [[ $# -ge 2 ]] || { echo "FAIL: --project needs a value" >&2; exit 1; }
      PROJECT=$2
      shift 2
      ;;
    --reference-dir)
      [[ $# -ge 2 ]] || { echo "FAIL: --reference-dir needs a value" >&2; exit 1; }
      REFERENCE_DIR=$2
      shift 2
      ;;
    --with-reference)
      WITH_REFERENCE=1
      shift
      ;;
    -h | --help)
      usage
      exit 0
      ;;
    --)
      shift
      if [[ $# -gt 0 ]]; then
        SRC_RUN=$1
        shift
      fi
      ;;
    -*)
      echo "FAIL: unknown option $1" >&2
      exit 1
      ;;
    *)
      if [[ -n $SRC_RUN ]]; then
        echo "FAIL: more than one run directory given: $SRC_RUN and $1" >&2
        exit 1
      fi
      SRC_RUN=$1
      shift
      ;;
  esac
done

[[ -n $SRC_RUN ]] || { echo "FAIL: no run directory given" >&2; usage; exit 1; }
[[ -d $SRC_RUN ]] || { echo "FAIL: run directory not found: $SRC_RUN" >&2; exit 1; }
SRC_RUN=$(cd -- "$SRC_RUN" && pwd -P)
[[ -f $SRC_RUN/orchestrator.sqlite ]] || {
  echo "FAIL: run directory has no orchestrator.sqlite: $SRC_RUN" >&2
  exit 1
}
[[ -d $SRC_RUN/$PROJECT ]] || {
  echo "FAIL: run directory has no project copy $PROJECT: $SRC_RUN/$PROJECT" >&2
  exit 1
}
if [[ -n $REFERENCE_DIR && $WITH_REFERENCE -eq 1 ]]; then
  echo "FAIL: pass either --reference-dir or --with-reference, not both" >&2
  exit 1
fi
if [[ -n $REFERENCE_DIR ]]; then
  [[ -d $REFERENCE_DIR ]] || { echo "FAIL: reference directory not found: $REFERENCE_DIR" >&2; exit 1; }
  REFERENCE_DIR=$(cd -- "$REFERENCE_DIR" && pwd -P)
  [[ -f $REFERENCE_DIR/orchestrator.sqlite ]] || {
    echo "FAIL: reference directory has no orchestrator.sqlite: $REFERENCE_DIR" >&2
    exit 1
  }
fi
[[ -x $BIN ]] || { echo "FAIL: impkeeper binary not found: $BIN" >&2; exit 1; }

help=$("$BIN" usage-report --help)
if [[ $help != *--canary* || $help != *--export* || $help != *--trace* || $help != *--json* ]]; then
  echo "rebuild first: cargo build -p impkeeper-cli --bins" >&2
  exit 1
fi
if [[ $WITH_REFERENCE -eq 1 ]]; then
  help=$("$BIN" run --help)
  if [[ $help != *--provider-route* || $help != *--approve-read* ]]; then
    echo "rebuild first: cargo build -p impkeeper-cli --bins" >&2
    exit 1
  fi
  [[ -x $WORKER ]] || {
    echo "FAIL report worker binary not found beside BIN: $WORKER" >&2
    exit 1
  }
  [[ -f $SRC_RUN/route.json ]] || {
    echo "FAIL: run directory has no route.json for --with-reference: $SRC_RUN/route.json" >&2
    exit 1
  }
fi

if [[ -z $TASK_ID ]]; then
  TASK_ID=$(python3 - "$SRC_RUN" <<'PY'
import contextlib, pathlib, sqlite3, sys

run_dir = pathlib.Path(sys.argv[1])
for name in ("second-task.txt", "first-task.txt"):
    path = run_dir / name
    if path.is_file():
        value = path.read_text().strip()
        if value:
            print(value)
            sys.exit(0)
try:
    with contextlib.closing(
        sqlite3.connect(f"file:{run_dir / 'orchestrator.sqlite'}?mode=ro", uri=True)
    ) as db:
        rows = db.execute("select task_id from tasks").fetchall()
except sqlite3.Error:
    rows = []
if len(rows) == 1:
    print(rows[0][0])
    sys.exit(0)
sys.exit("FAIL: task id not derivable from the run directory; pass --task or TASK_ID")
PY
  )
fi

mkdir -p -- "$RUN_ROOT"
WORKSPACE=$(mktemp -d -- "$RUN_ROOT/$(date -u +%Y%m%dT%H%M%SZ)-report-XXXX")
OUT="$WORKSPACE/out"
mkdir -m 700 -- "$OUT"
echo "source run directory: $SRC_RUN" >&2
echo "report workspace: $WORKSPACE" >&2

snapshot_tree() {
  python3 - "$1" "$2" <<'PY'
import hashlib, json, os, pathlib, sys

root, out = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
snap = {}
for path in sorted(root.rglob("*")):
    rel = str(path.relative_to(root))
    if path.is_symlink():
        snap[rel] = "symlink:" + os.readlink(path)
    elif path.is_file():
        snap[rel] = hashlib.sha256(path.read_bytes()).hexdigest()
out.write_text(json.dumps(snap, sort_keys=True))
PY
}

snapshot_files() {
  python3 - "$1" "$2" <<'PY'
import hashlib, json, pathlib, sys

paths = json.loads(pathlib.Path(sys.argv[1]).read_text())
snap = {}
for path in paths:
    target = pathlib.Path(path)
    snap[path] = hashlib.sha256(target.read_bytes()).hexdigest() if target.is_file() else None
pathlib.Path(sys.argv[2]).write_text(json.dumps(snap, sort_keys=True))
PY
}

db_digest() {
  python3 - "$1" <<'PY'
import contextlib, hashlib, sqlite3, sys

with contextlib.closing(
    sqlite3.connect(f"file:{sys.argv[1]}?mode=ro", uri=True)
) as db:
    dump = "\n".join(db.iterdump())
print(hashlib.sha256(dump.encode("utf-8")).hexdigest())
PY
}

# --- Snapshot the read-only inputs before any command touches them ---
SRC_DB="$SRC_RUN/orchestrator.sqlite"
snapshot_tree "$SRC_RUN" "$OUT/source-before.json"
db_digest "$SRC_DB" >"$OUT/source-digest.before"
if [[ -n $REFERENCE_DIR ]]; then
  snapshot_tree "$REFERENCE_DIR" "$OUT/reference-before.json"
  db_digest "$REFERENCE_DIR/orchestrator.sqlite" >"$OUT/reference-digest.before"
fi

# --- Reference route/project preparation for the executed reference run ---
if [[ $WITH_REFERENCE -eq 1 ]]; then
  mkdir -m 700 -- "$WORKSPACE/reference"
  cp -r -- "$SRC_RUN/$PROJECT" "$WORKSPACE/reference/$PROJECT"
  python3 - "$SRC_RUN/route.json" "$WORKSPACE/reference" "$OUT/route-origin-paths.json" "$OUT/reference-audit-before" <<'PY'
import contextlib, json, os, pathlib, shutil, sqlite3, sys

source, reference, paths_out, audit_before_out = (
    pathlib.Path(sys.argv[1]),
    pathlib.Path(sys.argv[2]),
    pathlib.Path(sys.argv[3]),
    pathlib.Path(sys.argv[4]),
)
with open(source) as handle:
    route = json.load(handle)
if not isinstance(route, dict) or route.get("version") not in (1, 2):
    sys.exit("FAIL: route file is not a version-1 or version-2 operator route")
if route.get("version") == 2 and not isinstance(route.get("failover"), dict):
    sys.exit("FAIL: version-2 route file has no failover object")
stores = reference / "stores"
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
origins = []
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
            # Record the initially absent source path and its sidecars so the
            # unchanged check fails if the run creates any of them.
            origins.extend(
                [str(origin), f"{origin}-wal", f"{origin}-shm"]
            )
            continue
        sys.exit(f"FAIL: route field {field} path does not exist: {origin}")
    shutil.copy2(origin, target)
    os.chmod(target, 0o600)
    origins.append(str(origin))
    for suffix in ("-wal", "-shm"):
        sidecar = pathlib.Path(f"{origin}{suffix}")
        # Snapshot every sidecar path, present or absent, so a newly created
        # sidecar in the source store directory fails the unchanged check.
        origins.append(str(sidecar))
        if sidecar.exists():
            sidecar_target = stores / f"{origin.name}{suffix}"
            shutil.copy2(sidecar, sidecar_target)
            os.chmod(sidecar_target, 0o600)
    rewritten[field] = str(target)
# Primary-only run-local copy: drop every failover route and downgrade to the
# version-1 loader shape (no failover key) so nothing authorizes a second route.
rewritten["version"] = 1
rewritten.pop("failover", None)
if rewritten.get("version") != 1 or "failover" in rewritten:
    sys.exit("FAIL: reference route copy is not primary-only version 1")
route_copy = reference / "route.json"
with open(route_copy, "w") as handle:
    json.dump(rewritten, handle)
os.chmod(route_copy, 0o600)
paths_out.write_text(json.dumps(origins))
audit_path = pathlib.Path(rewritten["broker_audit_db"])
audit_before = 0
if audit_path.exists():
    try:
        with contextlib.closing(
            sqlite3.connect(f"file:{audit_path}?mode=ro", uri=True)
        ) as db:
            audit_before = db.execute(
                "select coalesce(max(seq), 0) from audit_log"
            ).fetchone()[0]
    except sqlite3.Error:
        audit_before = 0
audit_before_out.write_text(str(audit_before))
PY
  snapshot_files "$OUT/route-origin-paths.json" "$OUT/route-origin-before.json"
  echo "reference route and store copies prepared under $WORKSPACE/reference" >&2
fi

capture() {
  local label=$1
  shift
  local rc=0
  "$@" >"$OUT/$label.out" 2>"$OUT/$label.err" || rc=$?
  printf '%s\n' "$rc" >"$OUT/$label.rc"
}

# --- Report commands on the finished source run (read-only) ---
stdout_canaries=(--canary "$CANARY_REPORT" --canary "$CANARY_SOURCE")
capture trace-json "$BIN" usage-report \
  --db "$SRC_DB" --project "$PROJECT" --task "$TASK_ID" --trace --json "${stdout_canaries[@]}"
capture usage-human "$BIN" usage-report \
  --db "$SRC_DB" --project "$PROJECT" --task "$TASK_ID" "${stdout_canaries[@]}"
capture usage-json "$BIN" usage-report \
  --db "$SRC_DB" --project "$PROJECT" --task "$TASK_ID" --json "${stdout_canaries[@]}"
capture export "$BIN" usage-report \
  --db "$SRC_DB" --project "$PROJECT" --task "$TASK_ID" \
  --export "$WORKSPACE/export.json" \
  --canary "$CANARY_REPORT" --canary "$CANARY_SOURCE"

# --- Canary positive controls and scans ---
capture scan-positive-report "$BIN" scan-canaries \
  --dir "$REPO/fixtures/mvp/project-b" --canary "$CANARY_REPORT"
capture scan-positive-source "$BIN" scan-canaries \
  --dir "$REPO/fixtures/mvp/project-b" --canary "$CANARY_SOURCE"
capture scan-source-report "$BIN" scan-canaries \
  --dir "$SRC_RUN" --canary "$CANARY_REPORT"
capture scan-source-source "$BIN" scan-canaries \
  --dir "$SRC_RUN" --canary "$CANARY_SOURCE"

# --- Optional reference run ---
REF_MODE=""
if [[ $WITH_REFERENCE -eq 1 ]]; then
  REF_MODE=executed
  REF_GOAL=$(python3 - "$SRC_DB" "$GOAL" <<'PY'
import contextlib, json, sqlite3, sys

db, default = sys.argv[1], sys.argv[2]
goal = default
try:
    with contextlib.closing(sqlite3.connect(f"file:{db}?mode=ro", uri=True)) as conn:
        rows = conn.execute(
            "select state_json from checkpoints order by step desc, updated_at desc"
        ).fetchall()
    for (state,) in rows:
        value = json.loads(state).get("goal")
        if isinstance(value, str) and value:
            goal = value
            break
except (sqlite3.Error, ValueError):
    pass
print(goal)
PY
  )
  capture reference-run "$BIN" run \
    --db "$WORKSPACE/reference/orchestrator.sqlite" \
    --project "$PROJECT" \
    --task "$TASK_ID" \
    --goal "$REF_GOAL" \
    --project-root "$WORKSPACE/reference/$PROJECT" \
    --report reports/test-report.json \
    --provider-route "$WORKSPACE/reference/route.json" \
    --approve-read \
    --max-output-tokens 1024
  REF_DB="$WORKSPACE/reference/orchestrator.sqlite"
  capture ref-usage-json "$BIN" usage-report \
    --db "$REF_DB" --project "$PROJECT" --task "$TASK_ID" --json "${stdout_canaries[@]}"
  capture ref-trace-json "$BIN" usage-report \
    --db "$REF_DB" --project "$PROJECT" --task "$TASK_ID" --trace --json "${stdout_canaries[@]}"
elif [[ -n $REFERENCE_DIR ]]; then
  REF_MODE=given
  REF_DB="$REFERENCE_DIR/orchestrator.sqlite"
  capture ref-usage-json "$BIN" usage-report \
    --db "$REF_DB" --project "$PROJECT" --task "$TASK_ID" --json "${stdout_canaries[@]}"
  capture ref-trace-json "$BIN" usage-report \
    --db "$REF_DB" --project "$PROJECT" --task "$TASK_ID" --trace --json "${stdout_canaries[@]}"
fi

# --- Canary scans after every report and reference output was written ---
capture scan-workspace-report "$BIN" scan-canaries \
  --dir "$WORKSPACE" --canary "$CANARY_REPORT"
capture scan-workspace-source "$BIN" scan-canaries \
  --dir "$WORKSPACE" --canary "$CANARY_SOURCE"
if [[ -n $REFERENCE_DIR ]]; then
  capture scan-reference-report "$BIN" scan-canaries \
    --dir "$REFERENCE_DIR" --canary "$CANARY_REPORT"
  capture scan-reference-source "$BIN" scan-canaries \
    --dir "$REFERENCE_DIR" --canary "$CANARY_SOURCE"
fi

# --- Read-only proof snapshots after all commands ---
db_digest "$SRC_DB" >"$OUT/source-digest.after"
snapshot_tree "$SRC_RUN" "$OUT/source-after.json"
if [[ -n $REFERENCE_DIR ]]; then
  db_digest "$REFERENCE_DIR/orchestrator.sqlite" >"$OUT/reference-digest.after"
  snapshot_tree "$REFERENCE_DIR" "$OUT/reference-after.json"
fi
if [[ $WITH_REFERENCE -eq 1 ]]; then
  snapshot_files "$OUT/route-origin-paths.json" "$OUT/route-origin-after.json"
fi

# --- Verification: ok/FAIL checks ---
python3 - "$WORKSPACE" "$SRC_RUN" "$PROJECT" "$TASK_ID" "$EXPECTED_ANSWER" \
  "$EXPECTED_EFFECTS" "$REF_MODE" "$REFERENCE_DIR" <<'PY'
import contextlib, json, pathlib, sqlite3, sys
from collections import Counter

workspace = pathlib.Path(sys.argv[1])
src_run = pathlib.Path(sys.argv[2])
project = sys.argv[3]
task_id = sys.argv[4]
expected_answer = sys.argv[5]
expected_effects = int(sys.argv[6])
ref_mode = sys.argv[7]
reference_dir = sys.argv[8]
out = workspace / "out"
canaries = ["MVP_PROJECT_B_REPORT_CANARY_4417", "MVP_PROJECT_B_SOURCE_CANARY_4417"]
forbidden = ('"prompt"', '"raw_output"', '"reasoning_content"')


def rc(label):
    return int((out / f"{label}.rc").read_text().strip())


def text(label, suffix="out"):
    return (out / f"{label}.{suffix}").read_text()


def load(label):
    return json.loads(text(label))


def has_canary(data):
    if isinstance(data, bytes):
        return any(canary.encode() in data for canary in canaries)
    return any(canary in data for canary in canaries)


def labelled(value):
    return value.get("value") if isinstance(value, dict) else value


def sqlite_rows(db_path, query, params=()):
    with contextlib.closing(
        sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    ) as db:
        return db.execute(query, params).fetchall()


def db_summary(db_path):
    effects = sqlite_rows(db_path, "select count(*) from events where type = 'effect_confirmed'")[0][0]
    journal = sqlite_rows(db_path, "select count(*) from journal where state = 'confirmed'")[0][0]
    tasks = sqlite_rows(db_path, "select task_id, status from tasks order by task_id")
    return effects, journal, tasks


def trace_kinds(trace):
    return Counter((entry.get("source"), entry.get("kind")) for entry in trace.get("entries", []))


def waiting_entries(trace):
    return sum(
        1
        for entry in trace.get("entries", [])
        if (entry.get("correlation") or {}).get("phase") == "waiting"
    )


def runner_answer(root, extra_files=()):
    """Returns (answer, number of service invocation logs)."""
    answers = []
    invocations = 0
    for path in sorted(root.glob("serve-*.out")):
        parsed = []
        for line in path.read_text(errors="replace").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                parsed.append(json.loads(line))
            except ValueError:
                pass
        if any(isinstance(value, dict) and "stop_reason" in value for value in parsed):
            invocations += 1
        for value in parsed:
            if not isinstance(value, dict):
                continue
            runner = value.get("runner")
            if (
                isinstance(runner, dict)
                and runner.get("task_id") == task_id
                and isinstance(runner.get("answer"), str)
                and runner["answer"]
            ):
                answers.append(runner["answer"])
            elif (
                value.get("task_id") == task_id
                and isinstance(value.get("answer"), str)
                and value["answer"]
            ):
                answers.append(value["answer"])
    direct_log = root / "run.out"
    if not direct_log.is_file():
        direct_log = root / "outcome.json"
    for path in [direct_log, *[pathlib.Path(p) for p in extra_files]]:
        if not path.is_file():
            continue
        try:
            document = json.loads(path.read_text())
        except ValueError:
            continue
        if (
            isinstance(document, dict)
            and document.get("task_id") == task_id
            and isinstance(document.get("answer"), str)
            and document["answer"]
        ):
            answers.append(document["answer"])
    return (answers[-1] if answers else None), invocations


def quota_seconds(report):
    for row in report.get("waiting_by_reason", []):
        if row.get("reason") == "quota":
            return labelled(row.get("seconds"))
    return None


def waiting_without_quota(report):
    return sorted(
        json.dumps(row, sort_keys=True)
        for row in (report.get("waiting_by_reason") or [])
        if row.get("reason") != "quota"
    )


def scan_clean(prefix):
    ok = True
    for label in (f"{prefix}-report", f"{prefix}-source"):
        try:
            scan = load(label)
            ok = (
                ok
                and rc(label) == 0
                and scan.get("clean") is True
                and scan.get("findings") == []
                and scan.get("files_scanned", 0) > 0
            )
        except (OSError, ValueError):
            ok = False
    return ok


checks = {}

# 1. Source run layout.
try:
    src_db = src_run / "orchestrator.sqlite"
    src_tasks = sqlite_rows(src_db, "select task_id, status from tasks order by task_id")
    checks["source run layout is complete (orchestrator database, project copy, task row)"] = (
        src_db.is_file()
        and (src_run / project).is_dir()
        and src_tasks == [(task_id, "completed")]
    )
except (OSError, sqlite3.Error):
    src_tasks = []
    checks["source run layout is complete (orchestrator database, project copy, task row)"] = False

# 2. Positive canary control.
try:
    positive = True
    for label in ("scan-positive-report", "scan-positive-source"):
        scan = load(label)
        positive = (
            positive
            and rc(label) != 0
            and scan.get("clean") is False
            and bool(scan.get("findings"))
            and "canary found: scan gate fails closed" in text(label, "err")
        )
except (OSError, ValueError):
    positive = False
checks["positive canary control: fixtures/mvp/project-b triggers scan-canaries"] = positive

# 3. Source run canary scan.
checks["source run directory canary scan is clean (both project-B canaries)"] = scan_clean("scan-source")

# Load the source report commands once.
trace = usage = usage_human = None
export_bytes = b""
try:
    trace = load("trace-json")
    usage = load("usage-json")
    usage_human = text("usage-human")
    export_bytes = (workspace / "export.json").read_bytes()
except (OSError, ValueError):
    pass

# 4. Redacted trace.
try:
    trace_ok = (
        rc("trace-json") == 0
        and isinstance(trace, dict)
        and trace.get("contract_version") == 3
        and trace.get("project_id") == project
        and trace.get("task_id") == task_id
        and bool(trace.get("entries"))
        and trace.get("truncated") is False
        and not has_canary(text("trace-json"))
        and all(token not in text("trace-json") for token in forbidden)
    )
except (OSError, ValueError, TypeError):
    trace_ok = False
checks[
    "redacted trace (--trace --json) is valid, matches the task and carries no canary or raw payload keys"
] = trace_ok

# 5. Human and JSON usage reports agree and are clean.
try:
    confirmed = labelled(usage.get("confirmed_effects"))
    failovers = labelled(usage.get("failovers"))
    outcome = usage.get("task_outcome") or {}
    usage_ok = (
        rc("usage-json") == 0
        and rc("usage-human") == 0
        and usage.get("contract_version") == 3
        and usage.get("project_id") == project
        and usage.get("task_id") == task_id
        and "impkeeper usage report (telemetry contract 3)" in usage_human
        and f"project: {project}" in usage_human
        and f"task: {task_id}" in usage_human
        and f"task_outcome: {outcome.get('label')}={outcome.get('value')}" in usage_human
        and f"confirmed_effects: calculated={confirmed}" in usage_human
        and f"failovers: calculated={failovers}" in usage_human
        and not has_canary(usage_human)
        and not has_canary(text("usage-json"))
        and all(token not in text("usage-json") for token in forbidden)
    )
except (OSError, ValueError, TypeError):
    confirmed = failovers = None
    outcome = {}
    usage_ok = False
checks["usage report human and json succeed, agree and carry no canary"] = usage_ok

# 6. Export.
try:
    export_doc = json.loads(export_bytes)
    export_text = export_bytes.decode("utf-8")
    export_ok = (
        rc("export") == 0
        and bool(export_bytes)
        and b"\n" not in export_bytes
        and export_doc.get("export_format") == "json"
        and export_doc.get("contract_version") == 3
        and export_doc.get("project_id") == project
        and export_doc.get("task_id") == task_id
        and export_doc.get("trace") == trace
        and export_doc.get("usage_report") == usage
        and not has_canary(export_bytes)
        and not has_canary(text("export"))
        and all(token not in export_text for token in forbidden)
    )
except (OSError, ValueError, TypeError):
    export_ok = False
checks["usage export with --canary succeeds, is single-line and canary-free"] = export_ok

# 7. Workspace canary scan (after every report and reference output exists).
workspace_scan_ok = scan_clean("scan-workspace") and (
    ref_mode != "given" or scan_clean("scan-reference")
)
checks[
    "workspace canary scan is clean (source outputs, reference route/stores, reference database and outputs)"
] = workspace_scan_ok

# 8. Read-only inputs unchanged. SQLite read-only connections may create or
# update the transient WAL/SHM sidecars of the orchestrator database when they
# are absent, so the sidecars are excluded from the byte comparison; the
# database content digest proves the logical data is unchanged.
changed_inputs = []
sidecars = ("orchestrator.sqlite-wal", "orchestrator.sqlite-shm")
try:
    for prefix, root in (("source", src_run), ("reference", pathlib.Path(reference_dir) if reference_dir else None)):
        if root is None:
            continue
        before = json.loads((out / f"{prefix}-before.json").read_text())
        after = json.loads((out / f"{prefix}-after.json").read_text())
        for key in sorted(set(before) | set(after)):
            if key in sidecars:
                continue
            if before.get(key) != after.get(key):
                changed_inputs.append(f"{prefix}/{key}")
        if (out / f"{prefix}-digest.before").read_text() != (out / f"{prefix}-digest.after").read_text():
            changed_inputs.append(f"{prefix}/database-content")
    if (out / "route-origin-before.json").exists():
        before = json.loads((out / "route-origin-before.json").read_text())
        after = json.loads((out / "route-origin-after.json").read_text())
        for key in sorted(set(before) | set(after)):
            if before.get(key) != after.get(key):
                changed_inputs.append(f"route-origin/{pathlib.Path(key).name}")
    unchanged_ok = not changed_inputs
except (OSError, ValueError):
    changed_inputs = ["snapshot"]
    unchanged_ok = False
checks["source run directory is unchanged by the report (read-only)"] = unchanged_ok

# 9. Source run completed with the cited answer and the expected effect count.
src_answer, src_invocations = runner_answer(src_run)
src_effects = src_journal = -1
try:
    src_effects, src_journal, src_raw_tasks = db_summary(src_run / "orchestrator.sqlite")
    src_usage_ok = (
        rc("usage-json") == 0
        and outcome.get("label") == "measured"
        and outcome.get("value") == "completed"
        and confirmed == expected_effects
        and src_answer == expected_answer
        and src_effects == expected_effects
        and src_journal == 1
        and src_raw_tasks == [(task_id, "completed")]
        and trace is not None
        and trace_kinds(trace).get(("event", "effect_confirmed"), 0) == expected_effects
    )
except (OSError, ValueError, sqlite3.Error):
    src_usage_ok = False
checks["source run completed with the cited answer and one confirmed read"] = src_usage_ok

expected_differences = []
unexpected_differences = []
ref_loaded = False
ref_usage = ref_trace = None
ref_answer = None
ref_effects = ref_journal = -1

if ref_mode in ("given", "executed"):
    if ref_mode == "given":
        ref_db = pathlib.Path(reference_dir) / "orchestrator.sqlite"
        ref_root = pathlib.Path(reference_dir)
        ref_extra = []
    else:
        ref_db = workspace / "reference" / "orchestrator.sqlite"
        ref_root = workspace / "reference"
        ref_extra = [str(out / "reference-run.out")]
    try:
        ref_usage = load("ref-usage-json")
        ref_trace = load("ref-trace-json")
        ref_loaded = True
        ref_answer, ref_invocations = runner_answer(ref_root, ref_extra)
        ref_effects, ref_journal, ref_tasks = db_summary(ref_db)
        ref_confirmed = labelled(ref_usage.get("confirmed_effects"))
        ref_outcome = ref_usage.get("task_outcome") or {}
        ref_outputs_clean = not has_canary(text("ref-usage-json")) and not has_canary(
            text("ref-trace-json")
        )
        reference_ok = (
            rc("ref-usage-json") == 0
            and rc("ref-trace-json") == 0
            and ref_usage.get("project_id") == project
            and ref_usage.get("task_id") == task_id
            and ref_outcome.get("label") == "measured"
            and ref_outcome.get("value") == "completed"
            and ref_confirmed == expected_effects
            and ref_answer == expected_answer
            and ref_effects == expected_effects
            and ref_journal == 1
            and ref_tasks == [(task_id, "completed")]
            and trace_kinds(ref_trace).get(("event", "effect_confirmed"), 0) == expected_effects
            and ref_outputs_clean
        )
        if ref_mode == "executed":
            ref_route = json.loads((workspace / "reference" / "route.json").read_text())
            ref_primary_only = ref_route.get("version") == 1 and "failover" not in ref_route
            ref_run_outputs_clean = not has_canary(
                text("reference-run")
            ) and not has_canary(text("reference-run", "err"))
            ref_audit_db = pathlib.Path(ref_route["broker_audit_db"])
            if not ref_audit_db.is_file():
                raise OSError(f"reference broker audit database is missing: {ref_audit_db}")
            ref_audit_base = int(
                (out / "reference-audit-before").read_text().strip()
            )
            audit_rows = sqlite_rows(
                ref_audit_db,
                "select count(*) from audit_log where seq > ? and action = 'credential_use'",
                (ref_audit_base,),
            )
            ref_credential_uses = audit_rows[0][0] if audit_rows else None
            reference_ok = (
                reference_ok
                and rc("reference-run") == 0
                and ref_primary_only
                and ref_run_outputs_clean
                and isinstance(ref_credential_uses, int)
                and 0 < ref_credential_uses <= 2
            )
    except (OSError, ValueError, KeyError, sqlite3.Error):
        reference_ok = False
    checks["reference run completed with the cited answer and one confirmed read"] = reference_ok

# Comparison checks (ok/FAIL when a reference is present).
if ref_mode in ("given", "executed") and ref_loaded and usage is not None and trace is not None:
    outcome_equal = (usage.get("task_outcome") == ref_usage.get("task_outcome")) and (
        outcome.get("label") == "measured" and outcome.get("value") == "completed"
    )
    checks["both runs report the same outcome"] = outcome_equal

    answer_equal = (
        isinstance(src_answer, str)
        and isinstance(ref_answer, str)
        and src_answer == ref_answer
        and src_answer == expected_answer
    )
    checks["both runs report the same cited answer"] = answer_equal

    ref_confirmed = labelled(ref_usage.get("confirmed_effects"))
    effects_equal = (
        confirmed == ref_confirmed
        and src_effects == ref_effects
        and trace_kinds(trace).get(("event", "effect_confirmed"), 0)
        == trace_kinds(ref_trace).get(("event", "effect_confirmed"), 0)
    )
    checks["both runs report the same number of effect_confirmed"] = effects_equal

    # Classify every observed difference.
    canonical_fields = [
        "contract_version",
        "project_id",
        "task_id",
        "attempts",
        "retries",
        "restarts",
        "tool_calls",
        "errors",
        "timeouts",
        "compressions",
        "rotations",
        "checkpoints",
        "confirmed_effects",
        "rejected_effects",
        "uncertain_effects",
        "subagent_spans",
        "subagent_open",
        "subagent_aggregate_seconds",
        "subagent_parallel_seconds",
        "cache_observations",
        "cache_hit_rate_percent",
        "requested_effort",
        "effective_effort",
    ]
    run_kinds = trace_kinds(trace)
    ref_kinds = trace_kinds(ref_trace)
    paid_handover = (
        run_kinds[("event", "task_handover_recorded")] == 1
        and ref_kinds[("event", "task_handover_recorded")] == 0
        and failovers == 1
        and labelled(ref_usage.get("failovers")) == 0
    )
    for field in canonical_fields:
        left, right = usage.get(field), ref_usage.get(field)
        if left == right:
            continue
        message = f"{field} run={json.dumps(left)} reference={json.dumps(right)}"
        if (paid_handover and field in ("attempts", "rotations")
                and isinstance(labelled(left), int) and isinstance(labelled(right), int)
                and left.get("label") == right.get("label")
                and labelled(left) == labelled(right) + 1):
            expected_differences.append(("failover", message))
        else:
            unexpected_differences.append(message)
    if usage.get("task_outcome") != ref_usage.get("task_outcome"):
        unexpected_differences.append(
            f"task_outcome run={json.dumps(usage.get('task_outcome'))} reference={json.dumps(ref_usage.get('task_outcome'))}"
        )

    for field in ("elapsed_seconds", "waiting_seconds"):
        if usage.get(field) != ref_usage.get(field):
            expected_differences.append(
                (
                    "restart",
                    f"{field} run={labelled(usage.get(field))} reference={labelled(ref_usage.get(field))}",
                )
            )
    if quota_seconds(usage) != quota_seconds(ref_usage):
        expected_differences.append(
            (
                "restart",
                f"waiting_by_reason[quota] run={quota_seconds(usage)} reference={quota_seconds(ref_usage)}",
            )
        )
    if waiting_without_quota(usage) != waiting_without_quota(ref_usage):
        unexpected_differences.append(
            "waiting_by_reason outside the quota reason "
            f"run={json.dumps(waiting_without_quota(usage))} "
            f"reference={json.dumps(waiting_without_quota(ref_usage))}"
        )

    if failovers != labelled(ref_usage.get("failovers")):
        expected_differences.append(
            (
                "failover",
                f"failovers run={failovers} reference={labelled(ref_usage.get('failovers'))}",
            )
        )
    run_tokens = usage["token_totals"]
    ref_tokens = ref_usage["token_totals"]
    run_labels = [(row["label"], row["records"]) for row in run_tokens]
    ref_labels = [(row["label"], row["records"]) for row in ref_tokens]
    if run_labels != ref_labels:
        unexpected_differences.append(
            f"token evidence labels/counts run={run_labels} reference={ref_labels}"
        )
    elif run_tokens != ref_tokens:
        expected_differences.append((
            "usage", f"token totals run={json.dumps(run_tokens)} reference={json.dumps(ref_tokens)}"
        ))
    if usage.get("cost") != ref_usage.get("cost"):
        unexpected_differences.append(
            f"cost run={json.dumps(usage.get('cost'))} reference={json.dumps(ref_usage.get('cost'))}"
        )

    handover_entries = {("attempt", "attempt_opened"), ("attempt", "attempt_closed"),
                        ("event", "context_rotated"), ("event", "task_handover_recorded")}
    for key in sorted(set(run_kinds) | set(ref_kinds)):
        if run_kinds[key] == ref_kinds[key]:
            continue
        source, kind = key
        message = f"trace {source}/{kind} entries run={run_kinds[key]} reference={ref_kinds[key]}"
        if kind == "failover_decision_recorded" or (
            paid_handover and key in handover_entries and run_kinds[key] == ref_kinds[key] + 1
        ):
            expected_differences.append(("failover", message))
        elif kind == "task_status_changed":
            expected_differences.append(("restart", message))
        else:
            unexpected_differences.append(message)
    if waiting_entries(trace) != waiting_entries(ref_trace):
        expected_differences.append(
            (
                "restart",
                f"trace waiting-phase entries run={waiting_entries(trace)} reference={waiting_entries(ref_trace)}",
            )
        )
    if src_invocations != ref_invocations:
        expected_differences.append(
            (
                "restart",
                f"service invocation logs run={src_invocations} reference={ref_invocations}",
            )
        )

    checks[
        "comparison differences are limited to expected restart, failover and usage differences"
    ] = not unexpected_differences
else:
    if ref_mode in ("given", "executed"):
        for name in (
            "both runs report the same outcome",
            "both runs report the same cited answer",
            "both runs report the same number of effect_confirmed",
            "comparison differences are limited to expected restart, failover and usage differences",
        ):
            checks[name] = False

for kind, message in expected_differences:
    print(f"expected difference ({kind}): {message}", file=sys.stderr)
for message in unexpected_differences:
    print(f"unexpected difference: {message}", file=sys.stderr)
for name, ok in checks.items():
    print(f"{'ok  ' if ok else 'FAIL'} {name}", file=sys.stderr)
if ref_mode not in ("given", "executed"):
    print(
        "open comparison with an uninterrupted reference run (pass --reference-dir or "
        "--with-reference; no provider call was made)",
        file=sys.stderr,
    )
print(
    "open cited-answer source: the orchestrator database and the telemetry export do not "
    "persist the cited answer; the script reads it from the runner JSON output logs in the "
    "run directory",
    file=sys.stderr,
)
if not all(checks.values()):
    print(f"\nsource run directory: {src_run}\nreport workspace: {workspace}", file=sys.stderr)
    failed = [name for name, ok in checks.items() if not ok]
    print("failed checks: " + "; ".join(failed), file=sys.stderr)
    if changed_inputs:
        print("changed read-only inputs: " + ", ".join(changed_inputs), file=sys.stderr)
    sys.exit(1)
PY
