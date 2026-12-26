# Unix-socket and reverse-proxy service transports

Procedure for exposing the `impkeeper serve` product API over the two remaining WP02 remote transport modes: an owner-only Unix-domain socket (`--api-unix-socket`, [runner contract version 31](../contracts/runner-contracts.md), [ADR 0129](../adr/0129-wp05-service-transport-modes.md)) and a loopback plain-HTTP boundary behind a local TLS-terminating reverse proxy (`--api-reverse-proxy` with `--api-trusted-proxy` and `--api-allowed-host`). Everything below is a host procedure: keep secrets and tokens outside the repository and record any live outcome separately from fixture evidence.

**Evidence boundary.** The automated slice evidence is real-process `impkeeper serve` over a temporary Unix socket (mode 0600) and a loopback reverse-proxy fixture with synthetic secrets (`crates/impkeeper-cli/tests/service_product_api.rs`). A real reverse-proxy deployment and a real second device are owner-executed live evidence and stay open until recorded.

## 1. Common prerequisites

- A built `impkeeper` binary with the `impkeeper-report-worker` binary beside it (or `--worker <path>`), a prepared project root (for example a copy of `fixtures/mvp/project-a`) and at least one allowed browser origin.
- A secret file outside the repository: the one-time enrollment token file (generate with `impkeeper enrollment issue --token-file ~/.config/impkeeper/enroll.token`; 16-512 printable characters, mode 600). A device paired with it stays valid until revoked or unused for 30 days (`--api-session-store`, default `<db>.sessions`).
- Exactly one transport is selected per invocation: the plain loopback default (`--api-addr`), the LAN TLS pair (`--api-tls-cert`/`--api-tls-key`), `--api-unix-socket <PATH>` or `--api-reverse-proxy` with `--api-trusted-proxy <IP>` and `--api-allowed-host <HOST>`. Mixing transports is refused before the database is opened as `invalid service input: api_mode`. Without `--api-write` the instance is read-only and every write/control route answers `403 {"error":"route_not_allowed"}`.

```bash
mkdir -p ~/.config/impkeeper ~/.local/share/impkeeper
impkeeper enrollment issue --token-file ~/.config/impkeeper/enroll.token
```

`enrollment issue` creates the token file mode 0600 and prints only `token_file` and `issued`; retrieve it for the `X-Enrollment-Token` header with `impkeeper enrollment show --token-file ~/.config/impkeeper/enroll.token` (prints `enrollment_token`). Rotate it while the service is stopped with `impkeeper enrollment reissue --token-file ~/.config/impkeeper/enroll.token`, then start the service again (a running service keeps its startup token; a running `--api-write` instance offers the admin enrollment routes below). Optionally add `--api-enrollment-token-store ~/.local/share/impkeeper/enroll-store.sqlite` to a `--api-write` invocation: the durable store keeps only SHA-256 token hashes across restarts, and the admin routes `GET /api/v1/admin/device-enrollments` (owner session, counts only) and `POST /api/v1/admin/device-enrollments/reissue` (owner, body `{}`) report the token counts and revoke pending tokens while issuing one fresh one; without the flag the accepted in-memory behavior is unchanged and the status route answers `503 {"error":"source_unavailable"}`.

## 2. Unix-socket mode

```bash
impkeeper serve \
  --db ~/.local/share/impkeeper/service.sqlite \
  --project project-a \
  --project-root ~/impkeeper/project-a \
  --report reports/test-report.json \
  --base-url http://127.0.0.1:11500 \
  --model fixture-model --model-version 1 \
  --stop-file ~/.config/impkeeper/service.stop \
  --api-allowed-origin http://localhost:5173 \
  --api-audit-db ~/.local/share/impkeeper/audit.db \
  --api-enrollment-token-file ~/.config/impkeeper/enroll.token \
  --api-unix-socket ~/.local/share/impkeeper/api.sock
```

- The first stdout line is the ready line: `{"contract_version":32,"kind":"product_api_ready","address":"<socket-path>"}`; in socket mode `address` is the socket path, not a `host:port`.
- The socket file is created owner-only (mode `0600`) and the accepted boundary removes an existing path at startup.
- Example requests (the `Host` header is a plain placeholder; no TCP port is opened):

```bash
curl --unix-socket ~/.local/share/impkeeper/api.sock http://localhost/health

curl --unix-socket ~/.local/share/impkeeper/api.sock \
  -X POST http://localhost/api/v1/auth/enroll \
  -H "X-Enrollment-Token: <enrollment-token>" \
  -H "X-Device-Name: local-device" \
  -H "Content-Length: 0"

curl --unix-socket ~/.local/share/impkeeper/api.sock \
  -H "Cookie: impkeeper_session=<cookie_value>" \
  http://localhost/api/v1/projects/project-a/tasks
```

- The enrollment response returns `session_id`, `cookie_value` and `csrf_token`; over the socket transport the session cookie is `HttpOnly; SameSite=Strict; Path=/` without `Secure` (plain local socket). The one-time token is consumed by the first enrollment; a second attempt answers `401`.
- Refused before startup: a socket path that is not valid UTF-8, control-character-bearing or over 1024 bytes, or that equals another configured path (`--db`, `--api-audit-db`, an API secret file, `--stop-file`, `--worker`/the resolved default worker binary; with `--provider-route` the route file and store paths), as `invalid service input: api_unix_socket` (or `provider_route` for a provider-route path collision); an empty or missing flag value (argument parsing); and `--api-unix-socket` combined with `--api-addr`, the TLS pair or reverse-proxy flags (`invalid service input: api_mode`).

## 3. Reverse-proxy mode

Run the service on a loopback plain-HTTP address behind a local TLS-terminating reverse proxy that forwards `Host`, `X-Forwarded-Proto` and `X-Forwarded-For`:

```bash
impkeeper serve \
  --db ~/.local/share/impkeeper/service.sqlite \
  --project project-a \
  --project-root ~/impkeeper/project-a \
  --report reports/test-report.json \
  --base-url http://127.0.0.1:11500 \
  --model fixture-model --model-version 1 \
  --stop-file ~/.config/impkeeper/service.stop \
  --api-addr 127.0.0.1:8443 \
  --api-allowed-origin https://impkeeper.example \
  --api-audit-db ~/.local/share/impkeeper/audit.db \
  --api-enrollment-token-file ~/.config/impkeeper/enroll.token \
  --api-reverse-proxy \
  --api-trusted-proxy 127.0.0.1 \
  --api-allowed-host impkeeper.example
```

- The ready line reports the bound loopback `host:port` (plain HTTP between the proxy and the service; clients use `https://` through the proxy).
- The proxy must connect from one of the configured `--api-trusted-proxy` addresses, send a `Host` value from the configured `--api-allowed-host` list and forward `X-Forwarded-Proto: https`. Enrollment through the trusted proxy sets the `Secure` session cookie (`HttpOnly; Secure; SameSite=Strict; Path=/`); `X-Forwarded-Proto`/`X-Forwarded-For` from any other peer are ignored.
- An authenticated request from a non-trusted peer or with a non-allowlisted `Host` answers `403 {"error":"host or proxy not allowed"}` with the audited reason `untrusted_proxy_or_host` and no route data. `/health` and `POST /api/v1/auth/enroll` remain the accepted unauthenticated endpoints (enrollment still requires the one-time token).
- Refused before startup: a non-loopback or unparsable `--api-addr` (`invalid service input: api_addr`), `--api-reverse-proxy` without `--api-trusted-proxy` or `--api-allowed-host` or with a non-IP trusted proxy or an empty/whitespace/control/overlong/`/`-bearing allowed host or with a list flag but without the selector (`invalid service input: api_reverse_proxy`), an allowed host containing any character outside printable non-space ASCII or one of `/`, `\`, `?`, `#`, `@`, `,` (`api_reverse_proxy`), and `--api-reverse-proxy` combined with the TLS pair (`invalid service input: api_mode`).
