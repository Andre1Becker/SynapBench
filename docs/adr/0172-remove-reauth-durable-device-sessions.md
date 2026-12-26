# ADR 0172: Remove owner re-authentication and keep paired device sessions

**Status: accepted** (2026-12-26, [Round 32](../round-32-decisions.md) Q347-Q350). Passing CI run [52002129306](https://github.com/Andre1Becker/ImpKeeper/actions/runs/52002129306); [owner check](../packages/evidence/WP15-integration-release-slices.md#owner-check-on-the-delivered-build-2026-12-26) recorded.

## Context

The owner's manual test on a real service found three blockers: every write and the emergency stop asked for a second secret, a tab reload lost the CSRF token and needed a new one-time token the owner did not have, and a service restart dropped every session. [Round 13](../round-13-decisions.md), [ADR 0039](0039-mobile-passkey-reauth.md), [ADR 0097](0097-wp13-product-api-task-controls.md) and later decisions required fresh re-authentication for critical actions.

## Decision

- No route and no view asks for owner re-authentication. `POST /api/v1/auth/reauth`, `--api-owner-reauth-file`, the 120-second window and the refusal labels `fresh_reauth_required` and `pin_approval_reauth` are removed. This includes emergency stop activation and release, approval decisions, route-scope changes, pin approvals, device enrollment, session revocation and interactive grants.
- The explicit confirmation step in the UI stays. The emergency stop needs two actions (open, then confirm) for activation and release.
- Unchanged: session cookie, `X-CSRF-Token`, `Origin` allowlist, TLS rules, one-time enrollment token, auth-failure lockout, owner-role checks, project scope, scope-hash and expected-version checks, and the recorded owner proof for R3/R4 approvals (now "an authenticated owner session decided", without an age limit).
- Pairing is durable. The session store (`--api-session-store`, default `<db>.sessions`, mode 0600, `STRICT` SQLite) keeps only SHA-256 hashes of session tokens and of consumed bootstrap tokens. A session lasts until it is revoked or unused for 30 days; the cookie is set only at pairing with the 400-day browser maximum, so the server-side idle expiry decides.
- The CSRF token is derived from the `HttpOnly` session token, so it is recoverable and never stored. `GET /api/v1/auth/session` returns it only when the browser marks the request `Sec-Fetch-Site: same-origin`, or, without that header, an allowlisted `Origin` is present. No CORS header is sent and the answer is `no-store`. Only requests of the service's own page extend the idle expiry. A request without a cookie gets an empty `204` and is not counted by the lockout.
- A stored session is narrowed to the projects the running service serves. A session store that cannot be read refuses the request.
- Revocation is possible from the UI ("Unpair device"), over the API (also on a read-only service, because it only removes access) and with `impkeeper enrollment devices` / `revoke` on the service host, which also closes open streams.
- `serve` refuses the removed flag, so an old script fails instead of assuming that a secret still protects something.

## Consequences

- **Accepted risk:** anyone with an unlocked paired device, or a copy of its session cookie, can do everything the owner can, including approving critical actions and releasing the emergency stop, for as long as the pairing lives. The mitigation is revocation (from another paired device or on the service host) and the 30-day idle expiry. There is no list of devices in the UI yet.
- A process that can write the session store can create sessions. That process already owns the service database.
- A service on a plain non-loopback listener is still refused; the cookie stays `Secure` under TLS.
- The passkey re-authentication of [ADR 0039](0039-mobile-passkey-reauth.md) is not built. A mobile companion (WP16) would need a new owner decision to add any step-up authentication.
- Contract versions: product API 18, remote boundary 3, runner 35, interface 46.

## Alternatives rejected

- Keep re-authentication only for the emergency-stop release or for R4 approvals: rejected by the owner ("remove it completely").
- Store the CSRF token in browser storage: readable by any script in the page and lost with cleared storage, while derivation needs no storage.
- Persist sessions in the service database: it would add a migration and let database exports carry session hashes.
