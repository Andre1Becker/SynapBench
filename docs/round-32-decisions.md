# Round 32 — Manual test findings: no re-authentication, durable pairing

On 2026-12-26 the owner ran the management check on a real `impkeeper serve` process with the web UI and reported findings in German. These are direct owner instructions, not accepted recommendations. See [ADR 0172](adr/0172-remove-reauth-durable-device-sessions.md).

| Question | Source | Decision |
|---|---|---|
| Q347 | Owner instruction (manual test: "Reauth komplett weghaben"; "Emergency Stop: Macht absolut keinen Sinn das ich mich auth muss um den auszufuehren. doppelte sicherheitsabfrage ist ok - aber kein reauth. das kostet im Zweifel zu viel zeit") | **No re-authentication anywhere.** No API route and no view asks for the owner again, including emergency stop, approvals, rights changes and device management. A double confirmation stays. Trade-off: an unlocked paired device can do everything the owner can; revocation is the mitigation. |
| Q348 | Owner instruction (manual test: "Refresh des Tabs muss ich mich neu Authentifizieren, habe aber nur ein OTP Token. - macht so auch keinen sinn") | **Pair once.** A device paired with the one-time token stays paired across reload, new tab and service restart until it is revoked or unused for 30 days. Trade-off: a stolen session cookie stays valid as long. |
| Q349 | Owner instruction (manual test: "Review release ist auch keine gute bezeichnung um den ES aufzuheben") | **Wording.** The release button is "Release emergency stop" and its confirmation "Confirm release". A control refused because of the stop says that the emergency stop is the cause. |
| Q350 | Owner instruction (manual test: "ich will auch nicht jedes kleinste detail testen") | **Owner testing stays short.** Owner-run checks cover whole workflows; detail behaviour is covered by automated tests. |

## Amendments

- Q347 replaces the fresh re-authentication requirement of [Round 13](round-13-decisions.md) (critical R3/R4 actions, Q212), [Round 14](round-14-decisions.md) Q215, [Round 15](round-15-decisions.md) Q221 and Q223 (release of the emergency stop), [ADR 0039](adr/0039-mobile-passkey-reauth.md) and the re-authentication clauses of the later product API decisions.
- Q347 removes the clause "fresh reauthentication for critical actions" from the recorded [Round 31](round-31-decisions.md) Q345. The question put to the owner for Q345 did not contain that clause; the rest of Q345 (owner device, separate worker-node identity without owner rights, one device list with revocation) is unchanged.
- Q348 fixes the session lifetime that the [QR pairing slice](packages/WP02-security-vault.md#next-slice--pair-a-phone-by-qr-code) builds on.

## Planned acceptance checks (not results)

- A paired browser reloads and survives a service restart without a new token; a revoked one is refused after a restart.
- Every write of the live view works without a password field on the page.
