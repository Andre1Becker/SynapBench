"""TLS API client for scripts/mvp/single-task.sh (standard library only).

Usage: python3 single-task-client.py <start|parked|finish> <state dir>

The state dir holds config.json, ca.pem, enroll.token and, between phases,
session.json (mode 0600) with the paired session and the last event cursor;
`finish` leaves the values it was issued in `secrets` (mode 0600) for the
script's leak scan, which deletes it.
A token, cookie or CSRF value is never printed. The client makes no provider
call; the service executes the one task it submits.
"""

import http.client
import json
import os
import socket
import ssl
import subprocess
import sys
import time
import urllib.parse

PHASE, STATE = sys.argv[1], sys.argv[2]


def path_of(name):
    return os.path.join(STATE, name)


with open(path_of("config.json")) as handle:
    CONFIG = json.load(handle)
PROJECT, TASK = CONFIG["project"], CONFIG["task_id"]
TIMEOUT = float(CONFIG["timeout"])
CONTEXT = ssl.create_default_context(cafile=path_of("ca.pem"))
URL = urllib.parse.urlsplit(CONFIG["origin"])
TASK_PATH = f"/api/v1/projects/{PROJECT}/tasks/{TASK}"
session = {"cookie": None, "csrf": None, "id": None, "cursor": None, "seqs": [], "running": False, "device_token": None}


def check(ok, name, detail="", fatal=True):
    print(f"{'ok  ' if ok else 'FAIL'} {name}" + ("" if ok or not detail else f": {detail}"),
          file=sys.stderr, flush=True)
    if not ok and fatal:
        sys.exit(1)


def save():
    fd = os.open(path_of("session.json"), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as handle:
        json.dump(session, handle)


def headers(auth=True, csrf=False, extra=None):
    values = dict(extra or {})
    if auth and session["cookie"]:
        values["Cookie"] = f"impkeeper_session={session['cookie']}"
    if csrf:
        values["Origin"] = CONFIG["origin"]
        values["X-CSRF-Token"] = session["csrf"] or ""
    return values


def connect(timeout):
    return http.client.HTTPSConnection(URL.hostname, URL.port, timeout=timeout, context=CONTEXT)


def request(method, path, body=None, auth=True, csrf=False, extra=None):
    values = headers(auth, csrf, extra)
    if isinstance(body, dict):
        body = json.dumps(body).encode()
        values["Content-Type"] = "application/json"
    conn = connect(15)
    try:
        conn.request(method, path, body=body, headers=values)
        response = conn.getresponse()
        raw, status = response.read(), response.status
        cache = response.getheader("Cache-Control")
    finally:
        conn.close()
    try:
        payload = json.loads(raw) if raw else {}
    except ValueError:
        payload = {}
    return status, payload, cache


def status_of_task():
    status, body, _ = request("GET", TASK_PATH)
    return (body.get("task") or {}).get("status") if status == 200 else None


def stream_status(auth=True):
    conn = connect(15)
    try:
        conn.request("GET", TASK_PATH + "/events", headers=headers(auth, auth))
        return conn.getresponse().status
    finally:
        conn.close()


def replay_until(target):
    """Opens the stream at the persisted cursor, reads until the status event
    `target`, persists the new cursor and closes the connection."""
    path = TASK_PATH + "/events"
    if session["cursor"]:
        path += "?cursor=" + urllib.parse.quote(session["cursor"], safe=".")
    # One deadline for the whole replay: http.client cannot read again after a
    # socket timeout, so a quiet stream must not trip a shorter one.
    deadline = time.time() + TIMEOUT
    conn = connect(TIMEOUT)
    conn.request("GET", path, headers=headers(csrf=True))
    sock = conn.sock
    response = conn.getresponse()
    if response.status != 200:
        conn.close()
        return False
    buffer, found = b"", False
    while not found and time.time() < deadline:
        sock.settimeout(max(deadline - time.time(), 0.1))
        try:
            chunk = response.read1(4096)
        except (socket.timeout, TimeoutError):
            break
        if not chunk:
            break
        buffer += chunk
        while not found and b"\n" in buffer:
            line, buffer = buffer.split(b"\n", 1)
            if not line.startswith(b"data:"):
                continue
            frame = json.loads(line[5:])
            event = frame["event"]
            session["seqs"].append(event["seq"])
            session["cursor"] = frame["cursor"]
            found = event["type"] == "task_status_changed" and event["payload"].get("to") == target
    response.close()
    conn.close()
    save()
    return found


def lossless():
    return session["seqs"] == list(range(1, len(session["seqs"]) + 1))


def start():
    with open(path_of("enroll.token")) as handle:
        token = handle.read().strip()
    status, body, _ = request(
        "POST", "/api/v1/auth/enroll", body=b"", auth=False,
        extra={"X-Enrollment-Token": token, "X-Device-Name": "single-task-client"},
    )
    check(status == 200 and body.get("cookie_value"), "client enrolled over TLS", f"status={status}")
    session.update(cookie=body["cookie_value"], csrf=body["csrf_token"], id=body["session_id"])
    save()
    browser = CONFIG.get("browser")
    if browser:
        status, body, cache = request("POST", "/api/v1/admin/device-enrollments", body={}, csrf=True)
        check(status == 200 and body.get("enrollment_token") and cache == "no-store",
              "second device token issued with no-store", f"status={status}")
        result = subprocess.run(
            browser, input=json.dumps({**CONFIG, "token": body["enrollment_token"]}), text=True,
        )
        session["device_token"] = body["enrollment_token"]
        save()
        browser_saw_running = result.returncode == 0
        check(browser_saw_running, "browser submitted the task and closed while it was running",
              fatal=False)
    else:
        browser_saw_running = True
        status, body, _ = request(
            "POST", f"/api/v1/projects/{PROJECT}/tasks",
            body={"task_id": TASK, "goal": CONFIG["goal"]}, csrf=True,
        )
        check(status == 201, "task submitted with its goal", f"status={status}")
    check(replay_until("running"), "event stream showed the task running")
    observed = status_of_task()
    check(lossless(), "cursor persisted without a gap")
    session["running"] = browser_saw_running and observed == "running"
    save()
    check(session["running"], "client disconnected while the task was observably running",
          f"status={observed}", fatal=False)


def parked():
    before = len(session["seqs"])
    check(replay_until("waiting_for_quota") and len(session["seqs"]) > before and lossless(),
          "reconnect with the persisted cursor replayed the progress made while disconnected")
    check(status_of_task() == "waiting_for_quota", "task waits for quota with the fallback denied")


def finish():
    before = len(session["seqs"])
    check(replay_until("completed") and len(session["seqs"]) > before and lossless(),
          "after the restart the persisted cursor replayed to completed with no lost or duplicate event")
    with open(path_of("replayed-events"), "w") as handle:
        json.dump({"events": len(session["seqs"]), "running": session["running"]}, handle)
    status, _, _ = request("GET", "/api/v1/projects/project-b/tasks")
    check(status == 403, "project B is refused", f"status={status}")
    status, body, _ = request(
        "POST", "/api/v1/auth/revoke-session", body={"session_id": session["id"]}, csrf=True,
    )
    check(status == 200 and body.get("revoked") is True, "session revoked", f"status={status}")
    for label, auth in (("revoked", True), ("anonymous", False)):
        read = request("GET", f"/api/v1/projects/{PROJECT}/tasks", auth=auth)[0]
        control = request("POST", TASK_PATH + "/pause", body={"expected_version": 1},
                          auth=auth, csrf=auth)[0]
        events = stream_status(auth)
        check(read == control == events == 401,
              f"{label} client is denied task read, control and event stream",
              f"{read}/{control}/{events}")
    fd = os.open(path_of("secrets"), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as handle:
        for name in ("cookie", "csrf", "device_token"):
            if session.get(name):
                handle.write(session[name] + "\n")
    os.unlink(path_of("session.json"))


if PHASE != "start":
    with open(path_of("session.json")) as handle:
        session.update(json.load(handle))
try:
    {"start": start, "parked": parked, "finish": finish}[PHASE]()
except (OSError, ValueError, KeyError, http.client.HTTPException) as error:
    check(False, f"client {PHASE} phase", type(error).__name__)
