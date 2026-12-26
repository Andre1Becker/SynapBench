# ImpKeeper implementation roadmap

Current-only program view: package state and open work. Slice history, test counts and CI run IDs live in the [package briefs](packages/README.md) and their evidence files; removed text is in the [roadmap history archive](archive/roadmap-history.md). Scope, acceptance checks and gates are in the [work plan](work-plan.md), decisions in the [round records](round-1-decisions.md), open MVP items in the [MVP task list](mvp-task-list.md).

Last reviewed: 2026-12-26. Accepted slices are fixture-backed unless a package records live evidence. The standing owner approval closes no package, gate or live-evidence gate.

## Package status

| Package | State | Open remainder |
|---|---|---|
| [WP00 Discovery](packages/WP00-discovery.md) | Complete | — |
| [WP01 Foundation](packages/WP01-foundation.md) | Complete | Remaining installation doctor checks (Round 23); first-run and `project new`/`profile new` wizards (Round 25) |
| [WP02 Security and vault](packages/WP02-security-vault.md) | Complete | Independent security review (Gate E); data classes and disclosure profiles (Q278, with WP03); emergency-stop follow-ups (live evidence and grant-store binding) |
| [WP03 Provider adapters](packages/WP03-provider-adapters.md) | Complete (fixture scope; live smoke runs recorded) | Live evidence for changed routes; live plan-quota usage probe (Round 29); data classes (Q278, with WP02) |
| [WP04 Runtime and tools](packages/WP04-runtime-tools.md) | Complete (fixture scope) | Real toolchain execution; steering invalidation on dispatch paths other than runner and service loop; live smoke evidence |
| [WP05 Orchestrator](packages/WP05-orchestrator.md) | In progress | Checkpoint fork (Q275); agent arbitration (second Q277 sentence); automatic impact-budget admission in runner and tool loop; ETA (Q252/Q253) and activity-office inspector; closure and Gate C |
| [WP06 Quota and failover](packages/WP06-quota-failover.md) | In progress — all five scope items delivered | Live quota, billing and reset tests with real payloads; separately authorized paid fallback; WP15 review; closure and Gate C |
| [WP07 Context engine](packages/WP07-context-engine.md) | In progress | Live provider, embedding, compression and ranking evidence; compression-compatibility signal (Round 26); WP15 review; closure and Gate C |
| [WP08 Knowledge and memory](packages/WP08-knowledge-memory.md) | In progress | Live embedding and ranking evidence; WP09 integration; `experience` records (Q281); WP15 review; closure and Gate D |
| [WP09 Extension manager](packages/WP09-extension-manager.md) | In progress — all five scope items delivered | real third-party execution, Git/registry fetching and SDKs; WP15 review; closure and Gate D |
| [WP10 Telemetry and analytics](packages/WP10-telemetry-analytics.md) | In progress | Remaining event/trace instrumentation; Model Performance Registry; analytics aggregation; scheduled and automatic retention, deletion of non-event telemetry tables |
| [WP11 Adaptive router](packages/WP11-adaptive-router.md) | Planned — brief drafted | Rule baseline, empirical scoring and benchmarks after WP03/06/07/10; per-task model recommendation (Round 24) |
| [WP12 Interface](packages/WP12-interface.md) | In progress | Live Workbench binding remainder: diffs in the live view; live management-view binding and controls; live vault unlock/lock; manual accessibility, keyboard and zoom checks; packaged installers; interface levels and contextual surfacing (Round 28); closure and Gate D |
| [WP13 Live UI and dashboards](packages/WP13-live-ui-dashboards.md) | In progress | Live streaming/replay UI, management views and dashboards beyond the accepted slices; closure and Gate D |
| [WP14 Self-optimization](packages/WP14-self-optimization.md) | Planned — brief drafted | Proposals, regression detection, rollback; Suggest default |
| [WP15 Integration and release](packages/WP15-integration-release.md) | In progress | Live MVP demonstration; end-to-end scenario suite; release contract and readiness matrix; independent security/architecture review; packaging, upgrade/restore; Hermes migration (Q135); disaster recovery and degraded modes (Q280) |
| [WP16 Mobile companion](packages/WP16-mobile-companion.md) | Proposed — not implemented | Needs the versioned product API/event-stream contract; its planned re-authentication steps are withdrawn (Round 32) |
| [WP17 Activity office and achievements](packages/WP17-activity-office-achievements.md) | In progress — four fixture slices accepted | Live integration and Android parity; later slices proposed |

WP12 also depends on WP10 (historical ETA) and WP13 (live binding).

## Phases

| Phase | Packages | Exit |
|---|---|---|
| Discovery | WP00 | Sourced provider/license matrix, threat model, ADRs, storage/recovery/isolation/provider/UI prototypes; stack confirmed. Blocks WP01. |
| Foundation | WP01, WP10 event schema, WP12 mockups | Build, migration and replay reproducible in CI. Three UI concepts presented for owner choice. |
| Security and runtime | WP02, WP03, WP04 | Policy engine, vault, remote auth, isolated tools; provider adapters; agent loop and MCP. |
| Orchestration | WP05, WP06, WP07 | Persistent tasks, recovery, failover, context engine and rotation. Shared handover contract agreed before parallel WP07 work. |
| MVP demonstration | WP02–WP10, WP12, WP13 slices | Two authorized generative routes; remote second-device recovery scenario in the work plan passes with real evidence. |
| Product completion | WP08–WP11, WP13, WP16, WP17 | Isolated knowledge, extensions, full telemetry, adaptive routing, complete interface, Android mobile companion, activity office and app-wide achievements. |
| Optimization | WP14 | Proposals, regression tests, rollback; Suggest default, no automatic structural changes. |
| Release | WP15 | Packaging, upgrade/restore, security and architecture review, documentation. |
| Later (post-1.0) | Round 22 P2 items: speculative execution opt-in (Q274), distributed workers with own ADR (Q273), hardware awareness beyond CPU/RAM admission, local model benchmarking, offline mode, portable project bundles, natural-language configuration | No 1.0 gate; enter only after release |

## Gates

| Gate | Scope | Status | Exit requirement |
|---|---|---|---|
| A | WP00–01, WP12 design after WP00; WP10 schema starts with WP01 | WP00–01 accepted; WP12 Workbench shell selected and built | Approve discovery findings; reproduce build, migration and replay in CI |
| B | WP02–04 | Fixture scope complete and live smoke evidence recorded; MVP demonstration not run | Vault/sandbox/restore tests, six adapter contracts, authorized live smoke tests, coding and smart-home dry runs; MVP demonstration passes with real evidence |
| C | WP05–07 (WP06 and WP07 after shared contracts) | Open | Full package closures of WP05–07, including checkpoint fork (Q275) and agent arbitration (second Q277 sentence) |
| D | WP08–11 (WP09 after WP08; WP13 incremental as APIs stabilize) | Open | Full package closures of WP08–11, including WP12/WP13 live integration |
| E | WP14–15 | Open | Independent security and architecture review; release packaging, upgrade/restore and documentation, including disaster recovery and degraded modes (Q280, Q284) |

A partial dependency permits integration only against a reviewed contract, never full package sign-off.

## MVP demonstration

Not executed. The scenario is the [remote second-device recovery](work-plan.md#mvp-acceptance-scenario--recover-a-coding-task-remotely); routes, live-test ceilings and review path are in [Round 20](round-20-decisions.md), provider B (Mistral API key) in [Round 30](round-30-decisions.md). Offline fixtures alone never pass the MVP gate.

Open items in the [MVP task list](mvp-task-list.md):

- **4:** canary absence in model input is only observable with the loopback fixture.
- **6:** diffs in the live view.
- **9:** [fresh smokes, live handover and uninterrupted comparison](packages/evidence/WP15-integration-release-slices.md#owner-live-run--both-providers-and-uninterrupted-comparison-2026-12-26) passed as a separate segment; the full one-task restart/handover/LAN sequence and disconnect observed during `running` remain open.
- **11:** [independent pre-demo review](packages/evidence/WP15-integration-release-slices.md#independent-pre-demo-review) recorded; retain the owner-reported manual checks and document the live demonstration.

## Open work (ordered)

1. **MVP demonstration:** the items above.
2. **Gate C:** WP05, WP06 and WP07 remainders and closures.
3. **Gate D:** WP08–WP11 closures, including WP12/WP13 live integration.
4. **Gate E:** WP14 and WP15, including the independent reviews.
5. **WP16/WP17:** WP16 after the product API contract; WP17 live integration and Android parity.

## Decided, not implemented

| Decision | Content | Owning packages |
|---|---|---|
| [Round 22](round-22-decisions.md) | Data classes and disclosure profiles (Q278), checkpoint fork (Q275), agent arbitration (Q277), `experience` records (Q281), registry, estimation and calibration (Q271/Q282), disaster recovery (Q280) | WP02/03, WP05, WP08, WP10/11/14, WP15 |
| [Round 23](round-23-decisions.md) | Remaining installation doctor checks | WP01 and owning packages |
| [Round 24](round-24-decisions.md) | Advisory per-task model and effort recommendation | WP11 ranking; WP12/13 display |
| [Round 25](round-25-decisions.md) | First-run wizard, `impkeeper setup`, project and profile wizards | WP01 and owning packages |
| [Round 26](round-26-decisions.md) | Compression-compatibility detection | WP07; WP10/13 display |
| [Round 28](round-28-decisions.md) | Interface levels, contextual surfacing, habit adaptation (study and visual round first) | WP12 |
| [Round 31](round-31-decisions.md) | Pairing phones (QR) and worker nodes (8-character code); identity only, no remote execution; [QR pairing slice](packages/WP02-security-vault.md#next-slice--pair-a-phone-by-qr-code) proposed | WP02; WP05, WP12/13, WP16 |
| [Round 32](round-32-decisions.md) | Owner's manual test: no re-authentication anywhere, durable device pairing, emergency-stop wording (implemented, [ADR 0172](adr/0172-remove-reauth-durable-device-sessions.md)) | WP02, WP12/13 |

## Highest risks

- Provider authentication, subscription terms and quota behavior are unverified and vary by account; discovery must cite sources and separate experimental routes.
- Cryptography, sandboxing and remote access need independent review before stable.
- Task recovery across uncertain external effects cannot promise exactly-once behavior; reconciliation and owner decisions are required.
- Context optimization savings and routing gains are hypotheses until measured against baselines; no savings are claimed yet.
- Compatibility with Hermes, Claude Code, Codex and other ecosystems is a target, not tested support.

## Maintenance for agents

- Keep this file current-only: package state and open work. When a slice is accepted, change only the affected package row, gate row or open item; record evidence, test counts and CI run IDs in the package brief, never here.
- Source of truth: decisions = [round records](round-1-decisions.md) and `docs/adr/`; acceptance checks = [work plan](work-plan.md); evidence = [package briefs](packages/README.md); MVP items = [MVP task list](mvp-task-list.md).
- Under the standing owner approval, do not write "awaiting owner review" for CI-recorded slices; package closures, Gate exits and live-evidence gates stay evidence-gated.
