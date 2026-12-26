# ADR 0039 — Use platform passkeys for mobile critical-action reauthentication

- Status: accepted 2026-12-17 (owner choice Round 14 Q215; amends the WP02 remote reauthentication contract)
- Decision scope: mobile companion critical-action reauthentication; no implementation, package scope or budget is authorized

## Context

The WP02 remote contract requires fresh reauthentication within 120 seconds for critical actions (R3/R4 decisions such as session revocation, device enrollment issuance and interactive grant management). Round 13 Q212 accepted the existing enrollment and per-device session contract for the mobile companion but rejected re-entering the owner passphrase in the app, leaving the replacement proof open. Q50 already permits passwords, optional TOTP and passkeys where available as owner authentication. In Round 14 Q215 the owner chose a platform passkey/WebAuthn assertion over a custom device-bound signing key and over TOTP.

## Decision

- Mobile critical-action fresh reauthentication uses a WebAuthn platform-authenticator assertion registered to the owner account during pairing and bound to the enrolled per-device session. Android Credential Manager is the initial implementation target because iOS is not supported (Round 14 Q216).
- The server verifies the assertion against the registered passkey credential, the device session, the specific action context and the 120-second freshness window. Missing, stale, wrong-action, wrong-session or replayed assertions fail closed and leave the action blocked.
- Passphrase re-entry is not offered by the mobile app. Local biometric app unlock is only a local convenience and is not accepted as server-side reauthentication proof.
- Implementing this requires a WP02 security-contract amendment and version bump. Until that contract change exists and is implemented, mobile critical actions fail closed.

## Consequences

- Passkeys bind to a relying-party ID/origin, so a self-hosted server reachable via different hostnames (LAN, VPN, reverse proxy) needs a stable, agreed RP ID/origin design; registration or assertion behaviour across those access paths must be tested.
- Whether the credential must be device-bound/non-synced or may be a synced passkey bound only through the per-device session, the user-verification requirement, challenge lifecycle and attestation policy are security-contract details still to be agreed with WP02.
- iOS passkey integration remains unbuilt until iOS support is authorized; the chosen design must not claim iOS verification.
- Failed and successful assertion checks are audited as metadata only; no secret or authentication material enters model context, events or logs.

## Amendments

- Round 15 Q221: platform-synced passkeys are allowed provided user verification is required on every assertion and the assertion stays bound to the enrolled per-device session and action; the credential is not required to be hardware-bound to one phone. The device session and enrollment gates remain the binding authority.
- Round 15 Q222: each server installation has one canonical HTTPS origin used for pairing, the passkey relying-party ID and all API calls; other access hostnames redirect to it or do not support passkey operations, and changing the origin requires re-pairing and re-registering passkeys.

**Amended 2026-12-26:** [ADR 0172](0172-remove-reauth-durable-device-sessions.md) removes re-authentication from the product; nothing decided here is built.
