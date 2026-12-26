# Second-device setup over LAN TLS

Procedure for reaching the `impkeeper serve` product API from a second device on the same LAN over TLS. It uses the accepted WP02 remote boundary in `BindMode::Lan` (introduced in runner contract version 14, current runner contract version 31, [ADR 0111](../adr/0111-wp05-service-lan-tls.md)). Everything below is a host procedure: run it against the real service, keep certificates and secret files outside the repository, and record the outcome separately from fixture evidence.

**Evidence boundary.** The automated slice evidence is loopback TLS with a synthetic self-signed certificate (`crates/impkeeper-cli/tests/service_product_api.rs`). A real second device on the LAN, a real certificate and the MVP scenario are owner-executed live evidence: the real second-device demonstration on 2026-12-23 is recorded in the [WP05 evidence](../packages/evidence/WP05-orchestrator-slices.md#live-evidence--second-lan-device-over-tls-2026-12-23) with a loopback fixture provider route; the live provider route and the full MVP scenario remain open until recorded.

## 1. Prerequisites

- The service host and the second device are on the same LAN; the service host has a stable LAN address (example `192.168.1.20`).
- The service host firewall allows the second device's address/subnet to the chosen TLS port (example `sudo ufw allow from 172.18.0.0/16 to any port 8443 proto tcp`); without that rule ping can work while every TCP connection is dropped.
- A built `impkeeper` binary with the `impkeeper-report-worker` binary beside it (or pass `--worker <path>`) and `curl` on the service host; `serve` resolves the report worker before it starts.
- A prepared project root directory (for example a copy of `fixtures/mvp/project-a`) containing the bound report `reports/test-report.json` and the cited source files; `--project-root` must be an existing directory.
- On the second device: `curl` and the copied certificate; sections 5–7 run there, sections 2–4 on the service host. For sections 6–7 the second device also needs the enrollment token value (for `X-Enrollment-Token`) once: copy the file mode 0600 or enter the value at a prompt, and remove it after the run. Keep the session cookie, CSRF token and token in memory only.
- Secret files outside the repository: the one-time enrollment token file (generate it with `impkeeper enrollment issue --token-file ~/.config/impkeeper/enroll.token`; 16–512 printable characters, mode 0600) and the TLS private key. Restrict them (for example `chmod 600`); keep them outside the repository. Optionally keep a durable token store (`--api-enrollment-token-store`, for example `~/.local/share/impkeeper/enroll-store.sqlite`, mode 0600) outside the repository; it stores only SHA-256 token hashes.
- At least one allowed browser origin, for example `https://192.168.1.20:8443` for the browser shell or API client on the LAN.

## 2. Generate the certificate (service host, outside the repository)

Use the LAN address as the subject alternative name so the second device verifies the host, and keep the certificate/key pair outside the repository:

```bash
install -d -m 700 ~/.config/impkeeper/tls
impkeeper certificate generate \
  --cert-file ~/.config/impkeeper/tls/lan-cert.pem \
  --key-file ~/.config/impkeeper/tls/lan-key.pem \
  --san 192.168.1.20 --san impkeeper.local \
  --days 30
```

`certificate generate` writes a self-signed ECDSA P-256 certificate (mode 0644) and private key (mode 0600), refuses an existing cert/key path, a missing parent, identical paths and invalid SAN/days/common-name input, and prints one JSON line with `cert_file`, `key_file`, `generated` (`true`), `san`, `not_before`, `not_after` (unix seconds) and `sha256_fingerprint` (SHA-256 of the certificate DER). Record the fingerprint and validity window for section 8; the private key is never printed. The validity window runs from the current UTC date to `--days` later (1–365 days; default 30), so renew by regenerating before it expires.

## 3. Trust the certificate on the second device

Copy `lan-cert.pem` to the second device (for example `~/.config/impkeeper/lan-cert.pem`, mode 644) and trust it there:

- `curl` and API clients: pass `--cacert ~/.config/impkeeper/lan-cert.pem`.
- Browser: import the certificate into the device/browser trust store and open `https://192.168.1.20:8443` (the host must also match the certificate SAN).

An expired certificate is refused at service startup (`product API startup failed`), so renew before it expires.

## 4. Start the service with the LAN TLS pair

```bash
mkdir -p ~/.config/impkeeper ~/.local/share/impkeeper
impkeeper enrollment issue --token-file ~/.config/impkeeper/enroll.token
```

`enrollment issue` prints `{"token_file":"...","issued":true}` and never the token value; the file is created mode 0600 and an existing path is refused. Retrieve the token for the `X-Enrollment-Token` header with `impkeeper enrollment show --token-file ~/.config/impkeeper/enroll.token` (prints `{"token_file":"...","enrollment_token":"..."}`). With `--api-enrollment-token-store` the service imports the bootstrap token only if its hash is unknown and records consumption atomically, so a consumed token stays invalid across restarts. To rotate the token after consumption or suspected leakage either stop the service, run `impkeeper enrollment reissue --token-file ~/.config/impkeeper/enroll.token` (atomic replacement, mode 0600) and start the service again, or on a running `--api-write` instance use the admin reissue route in section 5; a running service keeps its startup token file value until restarted.

```bash
impkeeper serve \
  --db ~/.local/share/impkeeper/service.sqlite \
  --project project-a \
  --project-root ~/impkeeper/project-a \
  --report reports/test-report.json \
  --base-url http://127.0.0.1:11500 \
  --model fixture-model --model-version 1 \
  --stop-file ~/.config/impkeeper/service.stop \
  --api-addr 192.168.1.20:8443 \
  --api-allowed-origin https://192.168.1.20:8443 \
  --api-allowed-origin https://impkeeper.local:8443 \
  --api-audit-db ~/.local/share/impkeeper/audit.db \
  --api-enrollment-token-file ~/.config/impkeeper/enroll.token \
  --api-enrollment-token-store ~/.local/share/impkeeper/enroll-store.sqlite \
  --api-tls-cert ~/.config/impkeeper/tls/lan-cert.pem \
  --api-tls-key ~/.config/impkeeper/tls/lan-key.pem \
  --api-write
```

`--api-write` reaches the accepted write/control routes, the approval inbox and decision routes, session revocation and device-enrollment issuance used in sections 6 and 7; without it the instance is read-only over the same TLS boundary and those routes answer `403 {"error":"route_not_allowed"}`. Drop the stop-file flag only if you stop the service another way. The first stdout line is the ready line: `{"contract_version":32,"kind":"product_api_ready","address":"192.168.1.20:8443"}`; because the TLS pair is set, reach it with `https://`.

To use the live web UI from the second device (a [headless browser over LAN TLS](../packages/evidence/WP15-integration-release-slices.md#live-evidence--browser-on-the-second-device-2026-12-25) is recorded; `scripts/mvp/live-browser-remote.mjs` repeats it), add `--api-ui-dir <repository>/ui/dist/web` and open `https://192.168.1.20:8443/?live=1&project=project-a`; see [the live UI step of the MVP runbook](mvp-demo.md#3-start-stop-and-restart-the-headless-service).

`--base-url` (or `--provider-route`) must stay reachable while the task runs. The 2026-12-23 second-device run used a loopback fixture provider on `127.0.0.1:11500` that answered the WP04 tool-call turn for both the initial and the post-approval provider turn, then the citation turn (3 requests); a citation-only second response fails closed with runner outcome `failed`, reason `missing_evidence` and `tool_dispatched: false`.

Refused before startup: only one of `--api-tls-cert`/`--api-tls-key`, a certificate/key path that is unreadable, missing, a directory, a symlink, not a regular file, empty, control-character-bearing or over 1024 bytes (`invalid service input: api_tls`), the wildcard addresses `0.0.0.0`, `::` and the IPv4-mapped IPv6 form `::ffff:0.0.0.0` as well as multicast/broadcast addresses (`invalid service input: api_addr`) and an unparseable certificate, a mismatched certificate/key pair or an expired certificate (`product API startup failed`). A missing or unreadable path is already refused as `api_tls`. The PEM paths must be regular files: symlinked certificate layouts (for example certbot `live/` links or container secret mounts) are refused as `api_tls`, so copy the real files into place (mode 600 for the key).

A host without Node uses the packaged bundle instead. Build it with `(cd ui && npm ci) && python3 scripts/package-ui.py` on a build machine, copy the archive and its `.sha256` file from `target/package/` to the service host, then run:

```sh
sha256sum -c impkeeper-web-ui-0.1.0.tar.gz.sha256
tar -xzf impkeeper-web-ui-0.1.0.tar.gz -C ~/.local/share/impkeeper
```

Pass `--api-ui-dir ~/.local/share/impkeeper/impkeeper-web-ui-0.1.0/web`. The checksum detects a damaged copy; the archive is not signed.

## 5. Enroll the second device (one time)

```bash
curl --cacert ~/.config/impkeeper/lan-cert.pem \
  -X POST https://192.168.1.20:8443/api/v1/auth/enroll \
  -H "X-Enrollment-Token: <enrollment-token>" \
  -H "X-Device-Name: second-device" \
  -H "Content-Length: 0"
```

A successful enrollment returns `200` with `session_id`, `cookie_value` and `csrf_token`, and it is the only response that sets the `Set-Cookie` header (`HttpOnly; Secure; SameSite=Strict; Max-Age=34560000`); later authenticated responses never clear or replace the session cookie. Keep the cookie value and CSRF token in memory only; the enrollment token is consumed by the first enrollment and a second attempt returns `401`. Without `--api-write` there is no token-issuance route: to enroll another device, reissue the token file with `impkeeper enrollment reissue --token-file ~/.config/impkeeper/enroll.token` and restart the service with it. On a `--api-write` instance a newly enrolled owner session can issue one more one-time token with `POST /api/v1/admin/device-enrollments` (body `{}`, headers `Cookie`, `Origin` and `X-CSRF-Token`), which returns `200 {"enrollment_token":"..."}` (CSPRNG `enroll-`-prefixed 71-character token) and is audited metadata-only as `enrollment_issued`. With a configured store the owner session can read the counts with `GET /api/v1/admin/device-enrollments` (`200 {"pending":n,"consumed":m,"revoked":k}`) and revoke every pending token while issuing a fresh one with `POST /api/v1/admin/device-enrollments/reissue` (body `{}`), audited as `enrollment_reissued`; no route returns a stored token value. Without the store the status route answers `503 {"error":"source_unavailable"}`, and the reissue route rotates the in-memory pending token.

## 6. Log in, read and subscribe

All requests carry the session cookie `impkeeper_session=<cookie_value>`; state-changing requests and stream subscriptions also carry `Origin: https://192.168.1.20:8443` and `X-CSRF-Token: <csrf_token>`. A same-origin browser stream subscription may omit `Origin` when it sends `Sec-Fetch-Site: same-origin` and the CSRF token.

```bash
COOKIE='impkeeper_session=<cookie_value>'
CSRF='<csrf_token>'
ORIGIN='https://192.168.1.20:8443'

curl --cacert ~/.config/impkeeper/lan-cert.pem \
  -H "Cookie: $COOKIE" https://192.168.1.20:8443/api/v1/projects/project-a/tasks
```

To replay a task stream, submit a task first (requires `--api-write`):

```bash
curl --cacert ~/.config/impkeeper/lan-cert.pem -X POST \
  -H "Cookie: $COOKIE" -H "Origin: $ORIGIN" -H "X-CSRF-Token: $CSRF" \
  -H "Content-Type: application/json" \
  -d '{"task_id":"task-1","goal":"Read reports/test-report.json and cite the failing check."}' \
  https://192.168.1.20:8443/api/v1/projects/project-a/tasks

curl --cacert ~/.config/impkeeper/lan-cert.pem -N \
  -H "Cookie: $COOKIE" -H "Origin: $ORIGIN" -H "X-CSRF-Token: $CSRF" \
  "https://192.168.1.20:8443/api/v1/projects/project-a/tasks/task-1/events"
```

The submission returns `201` with the nine-key task summary and records a `task_created` event; the required `goal` (1-512 characters, non-whitespace text, no Unicode Cc control characters or U+2028/U+2029 line/paragraph separators) is bound atomically to the task and its retained initial step-0 checkpoint at version 2, and its text stays out of responses, events and audit. A body without `goal`, with `null`, an empty or whitespace-only goal, an over-long goal, a control character or an unknown key returns `400 {"error":"invalid_body"}` with no task or checkpoint written. A submission carrying a valid `goal` is executed by the unchanged runner and needs a reachable provider route (`--base-url`). A legacy trusted-host goal-less stored task created directly through `Database::create_task` stays `queued` at version 1; the service loop reports non-fatal `busy` ticks with reason `goal_missing` without claiming or writing, so it never calls a provider, while its stored events remain replayable on the stream; that goal-less path is not reachable from the API. With `--api-write` the runner's one-time `read_test_report` approval stays pending until decided, so the task waits with wait reason `approval`: list it with `GET /api/v1/projects/project-a/approvals`, decide with `POST /api/v1/projects/project-a/approvals/<approval_id>/decision` and body `{"decision":"approve","expected_scope_hash":"<scope_hash>"}`, then resume with `POST /api/v1/projects/project-a/tasks/task-1/control` and body `{"action":"resume","expected_version":<version>}`; the next tick completes the task with one report read. Starting the service with `--approve-read` approves the fresh pending request automatically instead. The event stream replays stored events with signed cursors, then follows live events until the session is revoked or the service shuts down. A malformed, tampered or future cursor answers `400 {"error":"invalid_cursor"}`, a cursor signed for another project or task answers `403 {"error":"cursor_binding_mismatch"}`; a cursor below the retention floor answers `409 {"error":"resync_required","min_seq":<floor>}` and an open stream emits an `event: resync` frame before closing.

## 7. Revoke the session and verify the refusals

With the same session:

```bash
curl --cacert ~/.config/impkeeper/lan-cert.pem -X POST \
  -H "Cookie: $COOKIE" -H "Origin: $ORIGIN" -H "X-CSRF-Token: $CSRF" \
  -H "Content-Type: application/json" \
  -d '{"session_id":"<session_id>"}' \
  https://192.168.1.20:8443/api/v1/auth/revoke-session
```

Expected results:

- An active event stream of that session closes within its next poll cycle; the audit database records `session_revoked` / `stream_closed` with reason `session_inactive`.
- The revoked cookie is refused with `401` on the next request and a second stream subscription.
- A request without a session cookie (anonymous) is refused with `401`.
- A plaintext `http://` request to the TLS port receives a TLS alert and no HTTP response or data.
- A token never appears in the service database, audit database or stdout/stderr bytes.

## 8. Record the evidence

Record the second-device demonstration separately from fixtures: device, LAN address, certificate fingerprint and validity window, service invocation (without secret values), ready line, enrollment result, framed replay output, revocation closure and each refusal. Stop the service through the stop file (`touch ~/.config/impkeeper/service.stop`, the `--stop-file` path of the invocation above) and record the summary line (`contract_version` `35`). Do not commit the certificate, private key or secret files.

## Paired devices

A paired device stays valid across restarts until it is revoked or unused for 30 days. The store (`--api-session-store`, default `<db>.sessions`, mode 0600) keeps only token hashes. The web UI unpairs the current browser only. The API can revoke another device if its session ID is already known; to list and revoke a lost device, use the service host:

```bash
impkeeper enrollment devices --session-store <db>.sessions
impkeeper enrollment revoke --session-store <db>.sessions --session <session_id> --audit-db <api-audit.db>
```

A single-device revoke does not clear a pending pairing invitation or revoke a different device that has already paired. If you cannot account for all invitations and devices after losing a paired device, **stop the service first** and contain the whole pairing set:

```bash
impkeeper enrollment contain --service-stopped --session-store <db>.sessions \
  --enrollment-token-store <enroll-store.sqlite> --audit-db <api-audit.db>
impkeeper enrollment reissue --token-file ~/.config/impkeeper/enroll.token
```

Use the exact stores from the service invocation; use `--no-enrollment-token-store` instead of `--enrollment-token-store` only if no durable invitation store was configured. `--service-stopped` is an operator assertion, not a process check. The stores are separate, so containment is not atomic; on partial failure, keep the service stopped and inspect the audit and counts before retrying. Rotate any other bootstrap token source before restarting. Restart only after containment and rotation succeed, then re-pair known devices. A single revoke without `--audit-db` still works for compatibility, but does not write an audit record.
