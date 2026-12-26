# WP15 — Integration and release

- Status: In progress. Open remainder: Live MVP demonstration; end-to-end scenario suite; release contract and readiness matrix; independent security/architecture review; packaging, upgrade/restore; Hermes migration (Q135); disaster recovery and degraded modes (Q280). Status history and per-slice evidence are in the [slice evidence](evidence/WP15-integration-release-slices.md#status-history).
- Dependencies: all preceding packages; WP01 doctor command and contract ([ADR 0098](../adr/0098-wp01-doctor-core-checks.md)) and setup/first-run contract (Round 25); WP02 backup, vault recovery, remote access and security controls; WP03–WP09 boundaries; WP10–WP14 evidence, routing and optimization records; Round 22 Q280 (disaster recovery and degraded modes) and Q284 (offline mode, project bundle); Round 23 Q285–Q289 (doctor release checks); Round 8 Q135 (Hermes migration); Round 10 Q185/Q186 (release gates and documentation set). The first slice is fixture-backed and needs no live accounts, providers, paid calls or remote deployment.
- Reviewer: owner for scope and budget; independent security and architecture reviews before Gate E; owner-executed manual checks on the Linux desktop.

## Objective and non-goals

Run coding, smart home, SSH and browser end-to-end scenarios, security review, load and recovery tests; deliver a Linux package, systemd service, backup, optional Hermes import, English README and operations guide (project brief). Demonstrate fresh installation, upgrade, restore, remote access, quota failover, rotation and isolated project work; build packages, sign artifacts, generate SBOM and verify checksums; prove upgrade from the previous release with backup and restore and a refused downgrade without restore (Q185); ship the documentation set from Q186 (quickstart, installation, remote access, vault recovery, backup/restore, operations runbook, user guide, extension author guide, architecture and ADRs, Hermes migration guide, troubleshooting, security policy, third-party notices). Implement consistent encrypted whole backup (database, artifacts, project configuration), restore into an empty installation, defined degraded modes (provider unavailable → wait/failover, vault locked → wait for credentials, storage error → read-only and no new tasks, UI down → service continues) and no backup schedule unless the owner enables it (Round 22 Q280); exercise the offline-mode release scenario and portable project bundle export/import without secrets or active leases (Q284); support guided, non-destructive Hermes migration (Q135).

Non-goals: no new feature scope or engine changes — gaps are reported and fixed in the owning package; no iOS, Windows or cloud build; distributed workers, GPU/VRAM scheduling, portable state beyond the bundle and natural-language configuration stay in the post-1.0 Later phase (Q284); no schedules, monitoring or backup schedule enabled by default; no live calls, credentials, paid spend or remote deployment without explicit owner authorization; no compatibility claim beyond verified results.

## Scope

Allowed files and tools before parallel work:

- A new versioned contract `docs/contracts/release-contracts.md` recording, before parallel work: artifact layout, signing and checksum rules, SBOM format, package and systemd unit expectations, backup/restore and upgrade/downgrade procedures, degraded-mode behaviour, offline-mode definition, project-bundle export/import format, release-gate checklist from Q185, documentation set from Q186 and the Hermes migration report format.
- Release tooling and packaging files, systemd unit, install/upgrade/restore scripts, SBOM and checksum generation, and a release checklist run; documentation updates under `docs/`; CLI additions for bundle export/import and migration preview/report where the contract requires them.
- Recorded fixtures with disposable installations, synthetic projects, canaries and a disposable Hermes fixture; CI workflow additions for packaging, upgrade/restore and migration checks; no default-CI live provider call.
- Edits to this brief, [`docs/packages/README.md`](README.md), the roadmap, work plan, Gate E status and new ADR(s).
- Tools: local Rust/Node/SQLite/Git toolchain, Linux packaging tools, local systemd or user-service test environment, local disposable Hermes fixture, local fixtures, secret-scan and license checks. Live-provider or remote-infrastructure runs need separate owner authorization and cost ceilings.

Scope items, each budgeted separately:

1. **Release contract, fixture-backed end-to-end scenario suite and readiness matrix (first slice).** Deliver `docs/contracts/release-contracts.md`, a fixture-backed scenario suite covering coding, smart home, SSH and browser dry runs plus registration of the remaining live/manual evidence, and a release readiness matrix mapping every Q185 gate and Q186 document to its evidence source. No packaging, no live calls, no independent review sign-off yet.
2. **Packaging, signing, SBOM and fresh installation.** Build the Linux package and systemd service, sign artifacts, generate SBOM and checksums, and prove fresh installation on a Linux host with the documented quickstart.
3. **Upgrade, restore, downgrade refusal and disaster recovery.** Upgrade from the previous release with backup and restore; demonstrate a refused downgrade without restore; create a consistent encrypted whole backup, restore into an empty installation, and simulate the four degraded modes with no backup schedule running unless the owner enables it.
4. **Offline mode and portable project bundle.** Exercise the offline-mode release scenario (local-only policy, no network) and project-bundle export/import without secrets or active leases; verify a fork/replay check has no live side effect.
5. **Hermes migration (Q135).** On a disposable Hermes fixture: read-only inventory, compatibility preview, selective import, validation, gap report, discard and coexistence; no secret transfer, no automatic schedule activation, no project leakage and renewed MCP authorization; preserve origin and migration history without changing the source installation.
6. **Independent reviews, load and recovery tests, manual checks and documentation.** Independent security and architecture review reports before Gate E, load and recovery test results, owner manual checks on the Linux desktop, doctor release/degraded-mode checks (Round 23), the complete Q186 documentation set with changelog and documented accepted risks, and the manual GitHub repository settings check: uploading `Assets/brand/github/social-preview.png` as the social preview (owner action, not automated or verified by CI; the owner reported it done on 2026-12-26).

## Acceptance tests

Every row is exercised on recorded fixtures, a disposable installation or a documented manual step unless labelled build or live; fixture, build and manual evidence stay separate, and nothing here is a result yet.

| Criterion | Observable check |
|---|---|
| End-to-end scenarios (project brief, [work plan](../work-plan.md)) | Coding, smart home, SSH and browser scenarios run end to end; live/manual evidence is recorded separately from fixture evidence; the release readiness matrix names the evidence source for every scenario. |
| Package, SBOM and checksums ([work plan](../work-plan/development-release.md), Q185) | The Linux package and systemd service build; artifacts are signed, SBOM generated and checksums verified; fresh installation follows the documented quickstart. |
| Upgrade, restore and downgrade refusal (Q185) | Upgrade from the previous release with backup and restore succeeds; restore into an empty installation works; downgrade without restore is refused; release gates from Q185 are present. |
| Disaster recovery and degraded modes (Q280) | A consistent encrypted whole backup restores into an empty installation; provider outage, locked vault, storage error and UI-down degraded modes behave as defined; no backup schedule runs unless the owner enables it. |
| Offline mode and project bundle (Q284) | Offline-mode scenario runs with local-only policy and no network; project bundle export/import contains no secrets or active leases; fork/replay has no live side effect; deferred post-1.0 items are not claimed as release checks for 1.0. |
| Hermes migration (Q135, [work plan](../work-plan/extensions-migration.md)) | On a disposable Hermes fixture, source contents are unchanged before and after preview, selective import, discard and completion; no secret transfer, no automatic schedule activation, no project leakage, renewed MCP authorization and a gap report of unsupported items. |
| Reviews, manual checks and documentation (project brief, Q186) | Independent security and architecture review reports exist before Gate E; owner manual checks are recorded (including the manual GitHub social-preview upload from `Assets/brand/github/social-preview.png`, reported done on 2026-12-26); quickstart, installation, remote access, vault recovery, backup/restore, operations runbook, user guide, extension author guide, architecture and ADRs, Hermes migration guide, troubleshooting, security policy and third-party notices are present and link-checked. |
| Contracts and evidence | `docs/contracts/release-contracts.md`, ADR(s), brief result and docs-link checks are updated; every claimed check names the executed command or manual review; default CI makes no live provider call. |

## Budget

- First slice (release contract, fixture-backed end-to-end scenario suite and readiness matrix): proposed cap 10 agent-hours, €0 external spend, local fixtures and pinned package downloads only. Stop for owner review at the cap or if external access, credentials, spending, live providers, remote deployment or a new mandatory runtime dependency would be needed.
- Later slices are budgeted separately before work starts; record actual wall-clock time, token use if the runtime exposes it (otherwise say so, do not estimate), cost and untested checks with each Result.
- No slice is authorized by this brief alone before its scope and budget are recorded in the brief. Independent security/architecture reviews and Gate E stay evidence-gated.

## Proposed batch — MVP live-evidence preparation

Proposed 2026-12-25 under the standing owner approval. Objective: turn the open owner-executed live evidence of the [MVP task list](../mvp-task-list.md) into repository scripts that are proven against the loopback rule-enforcing fixture provider, so that each owner run is one command with printed `ok`/`FAIL` checks.

1. Project isolation and canary proof (item 4): `scripts/mvp/live-isolation.sh`.
2. Redacted trace, usage report and comparison with an uninterrupted run (item 9): `scripts/mvp/live-report.sh`.
3. UI-attached close/restart and second-device TLS access on a provider route (items 2 and 3): `scripts/mvp/live-remote.sh`.
4. Write/control route evidence (item 5): `scripts/mvp/live-controls.sh`.
5. Independent pre-demonstration review of the live path (item 11, review part only).

Allowed paths: `scripts/mvp/`, `crates/impkeeper-cli/tests/`, `docs/runbooks/mvp-demo.md`, this brief and its evidence file, the MVP task list. No production Rust, schema, contract or dependency change; findings that need one are recorded and carried forward. Budget: 4 agent-hours, no live provider call, no real credential. Acceptance: each script runs unchanged in a Rust test over loopback TLS, fails closed in at least one negative case, never prints a secret and never modifies the source route or stores. Fixture results are not live evidence and close no MVP item.

## Current slice — independent pre-demo review

Objective: review the documented MVP path at `4e50dc4` (including the follow-up fixes in `ce85c3c`), resolve demo-relevant findings, stabilize the in-flight pause/resume test and classify existing live evidence without sending a request. Scope: the demo scripts, runbooks, MVP status and owning implementation/tests only where a specific finding requires a fix. Use read-only GitHub CI and live-artifact inspection, local Rust/Node/loopback fixtures and independent reviewers. Budget: one review/fix slice, €0 provider spend, zero agent live provider requests, no credential retrieval; retained owner run directories are read-only.

Acceptance: record the base CI result, independent findings and dispositions; reproduce or explicitly exercise the failing test ordering and run adjacent fixtures; distinguish retained live evidence from local verification; give the owner the bounded two-provider run and comparison commands. The owner executes the demonstration; no package closure or gate exit is in scope.

## Accepted slice — single-task MVP sequence

Proposed 2026-12-26 under the standing owner approval. Objective: one owner command drives one task ([work plan](../work-plan.md#mvp-acceptance-scenario--recover-a-coding-task-remotely) steps 1–5) through the approved read, a client disconnect observed while the task is `running`, the injected quota error after the confirmed read, a service restart, the handover to provider B and a TLS client reconnect that replays from a cursor persisted on disk, then anonymous and revoked denial and a canary-checked export. The fallback denial is a step of the main run (service 1), not a separate variant.

Already covered separately (not rebuilt): the injected 429 with handover and denial in one invocation ([runbook section 7](../runbooks/mvp-demo.md#7-quota-error-injection-at-the-adapter-boundary-provider-b-handover-and-fallback-denial)); restart with primary-route retry after a parked wait; `scripts/mvp/live-remote.sh` and its client (restart and replay, primary route only, approval checkpoint before the read); `scripts/mvp/live-browser-remote.mjs` (browser closed before the task runs). Missing: these on one task, and a disconnect observed during `running`.

Allowed paths: `scripts/mvp/`, `crates/impkeeper-cli/tests/`, `docs/runbooks/mvp-demo.md`, this brief and its evidence file, the MVP task list; `crates/impkeeper-security/src/remote.rs` only for `Cache-Control: no-store` on the administrator enrollment-token issue and reissue responses. No schema, contract or dependency change. Budget: 3 agent-hours, no live provider call, no real credential. Acceptance: the unchanged script passes end to end over loopback TLS against fixture providers (same task id, one confirmed read, cited answer, disconnect during `running`, lossless replay, denials, canary absent from the export and from fixture-observed model input), fails closed on a repeated live step, and the browser disconnect is checked locally outside CI. MVP items 9 and 11 stay open until the owner runs it.

## Slice history

Accepted slice proposals and their results are recorded verbatim in the [WP15 slice evidence](evidence/WP15-integration-release-slices.md). New accepted slices add one line here and their detail there.

- [Accepted slice — reproducible MVP demo fixture and runbook (fixture-backed)](evidence/WP15-integration-release-slices.md#accepted-slice--reproducible-mvp-demo-fixture-and-runbook-fixture-backed)

## Result

Per-slice results are in the [slice evidence](evidence/WP15-integration-release-slices.md#result):

- [Single-task MVP sequence result (fixture-backed; accepted under the standing owner approval)](evidence/WP15-integration-release-slices.md#single-task-mvp-sequence-result-fixture-backed-2026-12-26)
- [Independent pre-demo review](evidence/WP15-integration-release-slices.md#independent-pre-demo-review)
- [MVP live-evidence preparation result (fixture-backed; open live-path findings listed)](evidence/WP15-integration-release-slices.md#mvp-live-evidence-preparation-result-fixture-backed-2026-12-25)
- [Reproducible MVP demo fixture and runbook result (fixture-backed, independently reviewed, accepted under the standing owner approval)](evidence/WP15-integration-release-slices.md#reproducible-mvp-demo-fixture-and-runbook-result-fixture-backed-independently-reviewed-accepted-under-the-standing-owner-approval)
