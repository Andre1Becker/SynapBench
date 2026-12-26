#!/usr/bin/env bash
# Owner-run companion client for scripts/mvp/live-remote.sh (MVP items 2 and 3).
# Needs bash and python3 (standard library only); copyable to the second device.
#
#   same host:          ENDPOINT_FILE=<run dir>/endpoint.json bash scripts/mvp/live-remote-client.sh
#   second device:      SERVER=https://<lan-ip>:8443 \
#                       CACERT=~/.config/impkeeper/lan-cert.pem \
#                       TOKEN_FILE=~/.config/impkeeper/enroll.token \
#                       bash live-remote-client.sh
#
# The client never reads a secret from the command line and never prints a
# token, cookie, CSRF value or provider secret: the enrollment token and the
# certificate are read from files and kept in memory only. It makes no direct provider call itself: the one
# task it submits and approves is executed by the service started by
# scripts/mvp/live-remote.sh on the route's primary provider (the three
# requests stated in that script's header: tool-call turn at the approval
# wait, tool-call turn after approval and the citation turn; no failover or
# paid fallback request). It enrolls
# with the one-time token file, submits one task
# with its required goal, streams the task events until the approval-waiting
# checkpoint and disconnects, decides the exact-scope read approval (the
# task resumes by itself), waits for the service restart, keeps its session
# (CSRF token recovered without a new enrollment token) and reconnects the
# event stream with the saved signed cursor, checks the replayed events have
# no gaps or duplicates and reach completed, checks the foreign-project
# refusal, revokes the session and checks the revoked and anonymous refusals.
#
# Checks (printed as ok/FAIL on stderr; exit non-zero on any FAIL):
# - enrollment with the one-time token file succeeds (secure session cookie + CSRF token);
# - task submission with the required goal succeeds (queued at version 2);
# - the event stream replays task_created and the approval-waiting checkpoint with a signed cursor;
# - the owner approval decision of the exact scope hash succeeds;
# - the approved task resumes without a resume control;
# - the restart is observed and the paired session stays valid without a new
#   enrollment token;
# - reconnecting with the saved signed cursor replays the remaining events with
#   no lost or duplicate events and reaches completed;
# - foreign project B is refused with 403 on the task read and the event stream;
# - session revocation succeeds and the revoked cookie answers 401 on the task read and the event stream;
# - anonymous requests answer 401 on the task read and the event stream.
#
# Browser UI interaction (the browser shell and remote browser tab over LAN
# TLS) is an owner manual step and is not performed by this script.
set -euo pipefail
umask 077
TIMEOUT=${TIMEOUT:-180}

python3 - "$TIMEOUT" <<'PY'
import http.client
import json
import os
import socket
import ssl
import sys
import time
import urllib.parse

DEFAULT_GOAL = (
    "Read the saved test report and state which test failed and at which file and line."
)
CONTRACT_VERSION = 18
TIMEOUT = float(sys.argv[1])


class ClientError(Exception):
    pass


def emit(ok, name, detail=""):
    line = f"{'ok  ' if ok else 'FAIL'} {name}"
    if detail and not ok:
        line += f": {detail}"
    print(line, file=sys.stderr)
    return ok


def fatal(name, detail=""):
    emit(False, name, detail)
    sys.exit(1)


endpoint = {}
endpoint_file = os.environ.get("ENDPOINT_FILE")
if endpoint_file:
    try:
        with open(endpoint_file) as handle:
            endpoint = json.load(handle)
    except (OSError, ValueError) as error:
        print(f"FAIL cannot read endpoint file {endpoint_file}: {error}", file=sys.stderr)
        sys.exit(1)
else:
    if not os.environ.get("SERVER"):
        print("FAIL ENDPOINT_FILE or SERVER is required", file=sys.stderr)
        sys.exit(1)

server_url = os.environ.get("SERVER") or endpoint.get("server_url")
origin = os.environ.get("ORIGIN") or endpoint.get("origin") or server_url
cacert = os.environ.get("CACERT") or endpoint.get("ca_cert")
token_file = os.environ.get("TOKEN_FILE") or endpoint.get("token_file")
project = os.environ.get("PROJECT") or endpoint.get("project") or "project-a"
task_id = os.environ.get("TASK_ID") or endpoint.get("task_id") or "live-remote"
goal = os.environ.get("GOAL") or endpoint.get("goal") or DEFAULT_GOAL
device_name = os.environ.get("DEVICE_NAME") or "live-remote-client"

for label, value in (
    ("ENDPOINT_FILE or SERVER", server_url),
    ("CACERT", cacert),
    ("TOKEN_FILE", token_file),
):
    if not value:
        print(f"FAIL missing client input: {label}", file=sys.stderr)
        sys.exit(1)

parsed = urllib.parse.urlsplit(server_url)
if parsed.scheme != "https" or not parsed.hostname or parsed.port is None:
    print(
        "FAIL SERVER must be an https:// URL with an explicit port (for example https://127.0.0.1:8443)",
        file=sys.stderr,
    )
    sys.exit(1)
host, port = parsed.hostname, parsed.port
context = ssl.create_default_context(cafile=cacert)


def read_secret(path):
    try:
        with open(path) as handle:
            return handle.read().strip()
    except OSError as error:
        print(f"FAIL cannot read secret file {path}: {error}", file=sys.stderr)
        sys.exit(1)


token_value = read_secret(token_file)


class Api:
    def __init__(self):
        self.cookie = None
        self.csrf = None
        self.session_id = None

    def headers(self, auth, csrf, extra):
        headers = dict(extra or {})
        if auth and self.cookie:
            headers["Cookie"] = f"impkeeper_session={self.cookie}"
        if csrf:
            headers["Origin"] = origin
            headers["X-CSRF-Token"] = self.csrf or ""
        return headers

    def request(self, method, path, body=None, auth=True, csrf=False, extra=None, timeout=15):
        headers = self.headers(auth, csrf, extra)
        data = None
        if isinstance(body, (bytes, bytearray)):
            data = bytes(body)
        elif body is not None:
            data = json.dumps(body).encode()
            headers.setdefault("Content-Type", "application/json")
        conn = http.client.HTTPSConnection(host, port, timeout=timeout, context=context)
        try:
            conn.request(method, path, body=data, headers=headers)
            response = conn.getresponse()
            raw = response.read()
            status = response.status
            set_cookie = response.getheader("Set-Cookie") or ""
        finally:
            conn.close()
        try:
            payload = json.loads(raw) if raw else None
        except ValueError:
            payload = None
        return status, payload, set_cookie

    def open_stream(self, stream_project, stream_task, cursor=None, auth=True, csrf=True):
        path = f"/api/v1/projects/{stream_project}/tasks/{stream_task}/events"
        if cursor:
            path += "?cursor=" + urllib.parse.quote(cursor, safe=".")
        headers = self.headers(auth, csrf, {"Accept": "text/event-stream"})
        conn = http.client.HTTPSConnection(host, port, timeout=30, context=context)
        conn.request("GET", path, headers=headers)
        response = conn.getresponse()
        if response.status != 200:
            raw = response.read()
            conn.close()
            try:
                payload = json.loads(raw) if raw else None
            except ValueError:
                payload = None
            return None, response.status, payload
        if conn.sock is not None:
            conn.sock.settimeout(1.0)
        return (conn, response), 200, None


def close_stream(stream):
    if not stream:
        return
    conn, response = stream
    try:
        response.close()
    except Exception:
        pass
    try:
        conn.close()
    except Exception:
        pass


def frame_event(frame):
    event = frame.get("event") if isinstance(frame, dict) else None
    return event if isinstance(event, dict) else {}


def frame_seq(frame):
    seq = frame_event(frame).get("seq")
    return seq if isinstance(seq, int) else None


def frame_type(frame):
    return frame_event(frame).get("type")


def frame_payload(frame):
    payload = frame_event(frame).get("payload")
    return payload if isinstance(payload, dict) else {}


def is_waiting_approval(frame):
    return (
        frame_type(frame) == "task_status_changed"
        and frame_payload(frame).get("to") == "waiting"
        and frame_payload(frame).get("reason") == "approval"
    )


def is_completed(frame):
    return (
        frame_type(frame) == "task_status_changed"
        and frame_payload(frame).get("to") == "completed"
    )


def read_frames(stream, deadline, stop_when):
    conn, response = stream
    frames = []
    buffer = b""
    data_lines = []
    event_name = None
    while time.time() < deadline:
        try:
            chunk = response.read1(4096)
        except (socket.timeout, TimeoutError):
            continue
        except (OSError, http.client.HTTPException):
            break
        if not chunk:
            break
        buffer += chunk
        while b"\n" in buffer:
            raw_line, buffer = buffer.split(b"\n", 1)
            text = raw_line.decode("utf-8", "replace").rstrip("\r")
            if text == "":
                if data_lines:
                    payload_text = "\n".join(data_lines)
                    name = event_name or "message"
                    data_lines = []
                    event_name = None
                    try:
                        value = json.loads(payload_text)
                    except ValueError:
                        raise ClientError("stream frame is not JSON")
                    if name == "resync" or (isinstance(value, dict) and "error" in value):
                        raise ClientError("stream answered a resync or error frame")
                    frames.append(value)
                    if stop_when(frames):
                        return frames
                else:
                    event_name = None
                continue
            if text.startswith(":"):
                continue
            field, _, value = text.partition(":")
            if field == "event":
                event_name = value.strip()
            elif field == "data":
                data_lines.append(value[1:] if value.startswith(" ") else value)
    return frames


def frames_valid(frames):
    if not frames:
        return False
    for frame in frames:
        if frame.get("contract_version") != CONTRACT_VERSION:
            return False
        if not isinstance(frame.get("cursor"), str) or not frame["cursor"]:
            return False
        if frame_seq(frame) is None:
            return False
    return True


def contiguous(seqs):
    return bool(seqs) and seqs == list(range(seqs[0], seqs[0] + len(seqs)))


checks = []


def record(ok, name, detail=""):
    emit(ok, name, detail)
    checks.append(ok)
    return ok


# --- 1. One-time enrollment with the token file ---
api = Api()
enroll_name = (
    "enrollment with the one-time token file succeeds (secure session cookie + CSRF token)"
)
status, body, set_cookie = api.request(
    "POST",
    "/api/v1/auth/enroll",
    body=b"",
    auth=False,
    extra={"X-Enrollment-Token": token_value, "X-Device-Name": device_name},
)
enroll_ok = (
    status == 200
    and isinstance(body, dict)
    and bool(body.get("session_id"))
    and bool(body.get("cookie_value"))
    and bool(body.get("csrf_token"))
    and set_cookie.startswith(f"impkeeper_session={body.get('cookie_value')}")
    and "HttpOnly" in set_cookie
    and "Secure" in set_cookie
    and "SameSite=Strict" in set_cookie
)
if not enroll_ok:
    fatal(enroll_name, f"status={status} error={(body or {}).get('error') if isinstance(body, dict) else None}")
api.session_id = body["session_id"]
api.cookie = body["cookie_value"]
api.csrf = body["csrf_token"]
record(True, enroll_name)


# --- 3. Task submission with the required goal ---
submit_name = "task submission with the required goal succeeds (queued at version 2)"
status, body, _ = api.request(
    "POST",
    f"/api/v1/projects/{project}/tasks",
    body={"task_id": task_id, "goal": goal},
    csrf=True,
)
task = body.get("task") if isinstance(body, dict) else None
submit_ok = (
    status == 201
    and isinstance(task, dict)
    and task.get("task_id") == task_id
    and task.get("status") == "queued"
    and task.get("version") == 2
    and goal not in json.dumps(body or {})
)
if not submit_ok:
    fatal(submit_name, f"status={status}")
record(True, submit_name)


# --- 4. Stream events until the approval-waiting checkpoint, then disconnect ---
stream_name = (
    "event stream replays task_created and the approval-waiting checkpoint with a signed cursor"
)
stream, status, error_body = api.open_stream(project, task_id)
if status != 200:
    fatal(stream_name, f"stream status={status}")
frames1 = read_frames(stream, time.time() + 60, lambda fs: is_waiting_approval(fs[-1]))
close_stream(stream)
seqs1 = [frame_seq(frame) for frame in frames1]
checkpoint_cursor = frames1[-1].get("cursor") if frames1 else None
stream1_ok = (
    frames_valid(frames1)
    and frames1[0].get("event", {}).get("type") == "task_created"
    and seqs1 == list(range(1, len(frames1) + 1))
    and is_waiting_approval(frames1[-1])
    and isinstance(checkpoint_cursor, str)
    and bool(checkpoint_cursor)
)
if not stream1_ok:
    fatal(stream_name)
record(True, stream_name)


# --- 5. Admin approval inbox entry and exact-scope approval decision ---
approval_name = "the owner approval decision of the exact scope hash succeeds"
status, inbox, _ = api.request("GET", f"/api/v1/projects/{project}/approvals")
approvals = inbox.get("approvals") if isinstance(inbox, dict) else None
pending = next(
    (
        item
        for item in approvals or []
        if isinstance(item, dict)
        and item.get("task_id") == task_id
        and item.get("status") == "pending"
    ),
    None,
)
if status != 200 or pending is None:
    fatal(approval_name, f"inbox status={status}")
approval_id = pending.get("approval_id")
scope_hash = pending.get("scope_hash")
if not approval_id or not scope_hash:
    fatal(approval_name, "pending approval without id or scope hash")
status, body, _ = api.request(
    "POST",
    f"/api/v1/projects/{project}/approvals/{approval_id}/decision",
    body={"decision": "approve", "expected_scope_hash": scope_hash},
    csrf=True,
)
decided = body.get("approval") if isinstance(body, dict) else None
approval_ok = (
    status == 200
    and isinstance(decided, dict)
    and decided.get("status") == "approved"
    and str(decided.get("decided_by") or "").startswith("remote:")
)
if not approval_ok:
    fatal(approval_name, f"status={status}")
record(True, approval_name)


# --- 6/7. The granted approval resumes the task and the pairing survives the restart ---
# One loop watches both: the service restarts right after the decision, so the
# downtime can fall anywhere while the task is still being resumed.
resume_name = "the approved task resumes without a resume control"
restart_name = (
    "the restart is observed and the paired session stays valid without a new enrollment token"
)
deadline = time.time() + TIMEOUT
saw_down = False
resumed = False
back = False
while time.time() < deadline and not (back and resumed):
    try:
        status, detail, _ = api.request(
            "GET", f"/api/v1/projects/{project}/tasks/{task_id}", timeout=5
        )
    except (OSError, http.client.HTTPException, ssl.SSLError):
        saw_down = True
        time.sleep(0.02)
        continue
    current = detail.get("task") if isinstance(detail, dict) else None
    if status != 200 or not isinstance(current, dict):
        fatal(resume_name, f"task read status={status}")
    back = saw_down
    resumed = current.get("status") != "waiting"
    time.sleep(0.02)
if not resumed:
    fatal(resume_name, "task still waiting after the approval")
record(True, resume_name)
if not back:
    fatal(restart_name, "timed out waiting for the service restart")
status, body, _ = api.request(
    "GET", "/api/v1/auth/session", extra={"Sec-Fetch-Site": "same-origin"}, timeout=5
)
if not (
    status == 200
    and isinstance(body, dict)
    and body.get("session_id") == api.session_id
    and body.get("csrf_token") == api.csrf
):
    fatal(restart_name, f"session recovery status={status}")
api2 = api
record(True, restart_name)


# --- 8. Reconnect with the saved signed cursor and check no lost events ---
reconnect_name = (
    "reconnecting with the saved signed cursor replays the remaining events "
    "with no lost or duplicate events and reaches completed"
)
stream, status, error_body = api2.open_stream(project, task_id, cursor=checkpoint_cursor)
if status != 200:
    fatal(reconnect_name, f"reconnect status={status}")
frames2 = read_frames(stream, time.time() + 60, lambda fs: is_completed(fs[-1]))
close_stream(stream)
seqs2 = [frame_seq(frame) for frame in frames2]
all_seqs = seqs1 + seqs2
all_frames = frames1 + frames2
effect_confirmed = sum(1 for frame in all_frames if frame_type(frame) == "effect_confirmed")
status, detail, _ = api2.request("GET", f"/api/v1/projects/{project}/tasks/{task_id}")
final_task = detail.get("task") if isinstance(detail, dict) else None
reconnect_ok = (
    frames_valid(frames2)
    and bool(seqs2)
    and seqs2[0] == len(seqs1) + 1
    and contiguous(seqs2)
    and all_seqs == list(range(1, len(all_seqs) + 1))
    and len(set(all_seqs)) == len(all_seqs)
    and is_completed(frames2[-1])
    and effect_confirmed == 1
    and status == 200
    and isinstance(final_task, dict)
    and final_task.get("status") == "completed"
)
if not reconnect_ok:
    fatal(
        reconnect_name,
        f"seqs={seqs1[-1] if seqs1 else None}->{seqs2[0] if seqs2 else None} "
        f"count={len(seqs2)} effects={effect_confirmed}",
    )
record(True, reconnect_name)


# --- 9. Foreign project refusal ---
foreign_name = "foreign project B is refused with 403 on the task read and the event stream"
status, body, _ = api2.request("GET", "/api/v1/projects/project-b/tasks")
foreign_list_ok = (
    status == 403
    and isinstance(body, dict)
    and body.get("error") == "project not allowed"
)
stream, stream_status, stream_body = api2.open_stream("project-b", task_id)
close_stream(stream)
foreign_stream_ok = (
    stream_status == 403
    and isinstance(stream_body, dict)
    and stream_body.get("error") == "project not allowed"
)
if not record(
    foreign_list_ok and foreign_stream_ok, foreign_name, f"status={status}/{stream_status}"
):
    pass


# --- 10. Session revocation and revoked-cookie refusals ---
revoke_name = (
    "session revocation succeeds and the revoked cookie answers 401 on the task read and the event stream"
)
status, body, _ = api2.request(
    "POST",
    "/api/v1/auth/revoke-session",
    body={"session_id": api2.session_id},
    csrf=True,
)
revoke_ok = status == 200 and isinstance(body, dict) and body.get("revoked") is True
if not revoke_ok:
    fatal(revoke_name, f"revoke status={status}")
status, body, _ = api2.request("GET", f"/api/v1/projects/{project}/tasks")
revoked_read_ok = (
    status == 401
    and isinstance(body, dict)
    and body.get("error") == "session expired or revoked"
)
stream, stream_status, stream_body = api2.open_stream(project, task_id)
close_stream(stream)
revoked_stream_ok = (
    stream_status == 401
    and isinstance(stream_body, dict)
    and stream_body.get("error") == "session expired or revoked"
)
record(
    revoked_read_ok and revoked_stream_ok,
    revoke_name,
    f"read status={status} stream status={stream_status}",
)


# --- 11. Anonymous refusals ---
anonymous_name = "anonymous requests answer 401 on the task read and the event stream"
anonymous = Api()
status, body, _ = anonymous.request("GET", f"/api/v1/projects/{project}/tasks", auth=False)
anonymous_read_ok = (
    status == 401
    and isinstance(body, dict)
    and body.get("error") == "authentication required"
)
stream, stream_status, stream_body = anonymous.open_stream(
    project, task_id, auth=False, csrf=False
)
close_stream(stream)
anonymous_stream_ok = (
    stream_status == 401
    and isinstance(stream_body, dict)
    and stream_body.get("error") == "authentication required"
)
record(
    anonymous_read_ok and anonymous_stream_ok,
    anonymous_name,
    f"read status={status} stream status={stream_status}",
)

sys.exit(0 if all(checks) and len(checks) == 10 else 1)
PY
