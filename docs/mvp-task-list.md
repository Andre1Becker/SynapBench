# MVP task list

Current-only working list for the path to the first MVP demonstration. It lists **open points only** for the **MVP demonstration** gate, not full package closures, Gate B–E exits or later items (those stay in the [roadmap](roadmap.md) and [work plan](work-plan.md)). Accepted slice evidence is in the [package briefs](packages/README.md) and their evidence files; removed text, including the completed items 1, 3, 7, 10 and 12, is in the [history archive](archive/mvp-task-list-history.md). Item numbers are stable because other documents cite them. Last updated: 2026-12-26.

**MVP definition:** the work-plan MVP acceptance scenario — recover a coding task remotely: task in project A shown live in the UI, real provider route A with an approved read-only tool call and evidence-backed answer, close UI and restart the service after the checkpoint, inject a documented quota error at the adapter boundary and resume the same task through authorized provider B without repeating the completed call, optionally deny fallback and verify waiting without spending, second LAN device authenticates over TLS, reconnects and replays without lost progress, deny anonymous/revoked clients, disconnect the remote browser while progress continues; recorded reproducible fixture, expected answer, redacted trace, restart procedure, denial results and usage report. Both providers need authorized live smoke evidence. A localhost-only demonstration cannot pass the gate. See [work plan](work-plan.md#mvp-acceptance-scenario--recover-a-coding-task-remotely) and [Round 20](round-20-decisions.md).

**Open: 4 items (4, 6, 9, 11).** Estimate: about 4–6 implementation slices, 5–9 including fix slices from the first end-to-end runs.

## Open implementation

6. **WP12/WP13 live UI binding.** Open: diffs in the live stream (the service run has no producer of diffs). The bundle is [packaged](packages/evidence/WP13-live-ui-dashboards-slices.md#accepted-slice--packaged-web-ui-bundle) as an unsigned archive; installers stay in WP15. The owner's [phone check over LAN TLS](packages/evidence/WP13-live-ui-dashboards-slices.md#owner-check--phone-over-lan-tls-2026-12-26) passed with a fixture provider. Same-origin hosting by `impkeeper serve`, the [live Workbench layout](packages/evidence/WP13-live-ui-dashboards-slices.md#accepted-slice--live-workbench-shell-layout), [anchored scrolling and Jump to latest](packages/evidence/WP13-live-ui-dashboards-slices.md#accepted-slice--anchored-scrolling-in-the-live-task-stream), [grouped effect activity](packages/evidence/WP13-live-ui-dashboards-slices.md#accepted-slice--grouped-effect-activity-in-the-live-task-stream), [confirmed tool results](packages/evidence/WP13-live-ui-dashboards-slices.md#accepted-slice--confirmed-tool-result-in-the-live-task-stream), the [second-device view](packages/evidence/WP13-live-ui-dashboards-slices.md#accepted-slice--second-device-view-ended-session-in-the-live-ui), pause in the live UI ([WP13 evidence](packages/evidence/WP13-live-ui-dashboards-slices.md#accepted-slice--pause-in-the-live-ui)) and [cancelling an in-flight provider call](packages/evidence/WP05-orchestrator-slices.md#accepted-slice--cancel-an-in-flight-provider-call) are accepted.

**Open findings** from the [live-evidence preparation](packages/evidence/WP15-integration-release-slices.md#mvp-live-evidence-preparation-result-fixture-backed-2026-12-25) review:

- Finding 2 (failover target quota wait) did not reproduce and stays open ([investigation](packages/WP05-orchestrator.md#investigation-slice--failover-target-quota-wait)).
- Scoped provider-key redaction still needs evidence for the actual key values and the claimed artifact scope. The usage-report stdout canary guard has [offline replay evidence from a retained live run](packages/evidence/WP15-integration-release-slices.md#offline-usage-report-guard-replay).

Expect 1–3 fix slices from the first end-to-end run with real providers.

## Open live evidence (owner-executed)

No agent session makes a live provider call without explicit owner authorization ([live smoke runbook](runbooks/live-smoke.md)); only the owner enters credentials. Record results in [runbook section 11](runbooks/mvp-demo.md#11-fixture-versus-live-evidence-and-the-owner-live-evidence-checklist).

4. **Project isolation and canary proof**: recorded on the live route and database ([live evidence 2026-12-25](packages/evidence/WP15-integration-release-slices.md#live-evidence--owner-run-scripts-2026-12-25)). Open: canary absence in model input, which a live route cannot show (no request payload is recorded); only the loopback fixture test observes it.
9. **MVP demonstration run.** The [fresh smokes, live handover, uninterrupted reference comparison, redacted trace and usage report](packages/evidence/WP15-integration-release-slices.md#owner-live-run--both-providers-and-uninterrupted-comparison-2026-12-26) passed as a separate segment. The full single-task restart/handover/LAN sequence and a browser disconnect verified during `running` remain open until the owner runs the [single-task script](runbooks/mvp-demo.md#13-owner-sequence--one-task-through-the-whole-scenario), which is verified with fixture providers only.
11. **Acceptance.** The [independent pre-demo review](packages/evidence/WP15-integration-release-slices.md#independent-pre-demo-review) is recorded. Retain the owner-reported desktop checks, run the [single-task owner sequence](runbooks/mvp-demo.md#13-owner-sequence--one-task-through-the-whole-scenario), and record what the live demonstration actually covered.

## After the MVP (not MVP-blocking)

- Item 1 remainder: other WP04 dispatch paths do not consult steering invalidations, and the runner and service tool loop do not admit actions against the per-task impact budget automatically ([orchestrator contracts](contracts/orchestrator-contracts.md#limitations-carry-forward), [runner contract](contracts/runner-contracts.md#non-goals-and-carried-forward)).
- Item 2 remainder: certificate renewal/rotation and trust-store installation.
- Item 6 remainder: live binding, controls, filters, comparison, drill-down and export for the management views.
- Item 8 remainder (WP10): scheduled retention, automatic policy application, deletion of non-event telemetry tables and the remaining analytics.
- Round 22 closure slices Q275 (checkpoint fork), Q278 (data classes and disclosure profiles) and agent arbitration (second Q277 sentence).
- Full WP10 analytics, WP11 adaptive router, WP14 self-optimization, WP15 release and integration.
- Packaged installers, Gate B–E exits, full package closures and the remaining WP16/WP17 work.
