# WP09 — Extension manager

- Status: In progress — all five scope items delivered. Open remainder: real third-party execution, Git/registry fetching and SDKs; WP15 review; closure and Gate D. Status history and per-slice evidence are in the [slice evidence](evidence/WP09-extension-manager-slices.md#status-history).
- Dependencies: WP02 project isolation, policy, grants, approval references and credential boundaries ([security contracts](../contracts/security-contracts.md)); WP04 tool registry, process-worker isolation and MCP client boundary ([MCP contract](../contracts/mcp-contract.md), [ADR 0018](../adr/0018-wp04-mcp-client-boundary.md)); WP05 orchestrator for later workflow and hook slices ([WP05 brief](WP05-orchestrator.md)); WP07 context-overhead accounting ([context-engine contracts](../contracts/context-engine-contracts.md)); WP08 project isolation and scope-before-search patterns ([project-knowledge contracts](../contracts/project-knowledge-contracts.md)). The first slice is fixture-backed and needs no live providers, accounts, credentials, registries, network access, package managers or executable extension code.
- Reviewer: owner for scope and budget; independent review of install-versus-activation separation, permission request versus grant, scope narrowing and cross-project isolation, lazy loading and revocation residue, and the no-execution guarantee before slice acceptance.

## Objective and non-goals

Implement the extension lifecycle decided in [Round 8](../round-8-decisions.md) Q116–Q135 and [ADR 0007](../adr/0007-extension-lifecycle.md) with the project-brief acceptance for [WP09](../agent-harness-project-brief.md): manifests, scopes, registry, versioning, lazy loading and compatibility adapters. The acceptance bar is that a global or project skill, MCP integration or plugin can be installed, disabled and rolled back; that permissions are enforced and unused tools stay out of model context; and that the core works with no extensions at all.

Installation records package identity and integrity without running package code and grants no permission (Q119, Q121, Q122). Activation is a separate, authorized step bound to a scope; every invocation stays subject to current runtime policy. A permission request is not a grant, unknown permissions are denied, and an increase needs a fresh review. Narrower scopes cannot weaken broader restrictions and a global installation never implies access to every project (Q126). Metadata is indexed and instructions or tools load only when relevant and active (Q125). Reading instructions never authorizes scripts (Q117).

Non-goals: live registries, Git fetches, network downloads, package managers, signature verification against real publishers, community or private registry services, SDKs and developer mode (later slices; registry, SDK and developer-mode checks stay staged separately); executing any extension code, hook, worker, plugin or MCP server in the first slice; WP10 analytics and telemetry beyond the data contract; WP11 adaptive ranking; WP12/13 extension management views and product API; WP14 optimization of skills; WP15 Hermes migration and independent review; live accounts, providers, credentials, paid calls, remote deployment, schedules or background update checks; claiming compatibility with Hermes, Claude Code, Codex or other ecosystems before per-component assessments exist (an import target is not a verified compatibility claim).

## Scope

Allowed files and tools before parallel work:

- A new versioned contract `docs/contracts/extension-contracts.md` recording, before parallel work: the extension type list (Q116) and which types the first slice may activate; the strict manifest key set (schema version, identity, type, semantic version, runtime and platform compatibility, dependencies, entry points, requested permissions, destinations, credential needs by name only, resource limits, configuration keys without values, persistence, origin, license) and its fixed validation order; the package snapshot shape (manifest, bounded file inventory with path, size and SHA-256, instruction body of `SKILL.md`) and the deterministic package integrity digest; the strict `SKILL.md` frontmatter subset and the guarantee that scripts, references and assets are inventoried but never read for execution; the permission vocabulary, the permission-set digest and the review record; the install states (`installed_disabled`, `disabled`) and activation scopes (global, project, agent, workflow, task, session, request) with the narrower-cannot-weaken rule; the lazy catalog (metadata only, filterable by project, scope, type, language, phase, role and explicit request, with estimated context overhead), the instruction loader and the exposure projection used to keep unused extensions and tools out of model context; revocation semantics (no residual availability) and append-only audit; the project-isolation, redaction and canary rules; the schema gate and fixed labels; and the boundary to later slices.
- Rust workspace changes: a new `impkeeper-extensions` crate for deterministic manifest and `SKILL.md` parsing, package digest, permission-set digest, scope resolution, catalog filtering, exposure projection and validation; `impkeeper-storage` changes with a registered SQLite migration `0026_extensions.sql` for installs, file inventories, permission reviews, activations and the append-only audit; `impkeeper-orchestrator` trusted-host API wrappers and fail-closed schema guards; `impkeeper-core` version constants (`EXTENSION_CONTRACT_VERSION`, orchestrator contract and schema bumps); fixture wiring in `impkeeper-cli` with a new `extension-registry` scenario, synthetic skill packages under `fixtures/extensions/` and CI scenario registration.
- Edits to this brief, [`docs/packages/README.md`](README.md), the roadmap, work plan and new ADR(s) where a decision lands.
- Tools: local Rust/SQLite/Git toolchain, local synthetic fixtures, disposable SQLite databases, injected clocks and secret-scan checks. No new third-party dependency (no YAML parser: the frontmatter subset is parsed strictly in-house, [ADR 0011](../adr/0011-runtime-dependency-budget.md)), no live accounts, credentials, paid calls, runtime network egress, schedules, background watchers or update checks, and no process spawn in any new module (a source gate asserts this).

Scope items, each stopping for owner review:

1. **Fixture-backed contract, manifest validation, install-disabled registry and scoped lazy activation (first slice).** Deliver `docs/contracts/extension-contracts.md`, the pure deterministic manifest, `SKILL.md` frontmatter and package-digest validation, and registered durable registry storage in migration `0026_extensions.sql`: install of a local package snapshot as disabled without running code or granting permissions (all fifteen extension types may be validated and recorded as installed-disabled; only the declarative `skill` type may be activated, executable types are refused activation with a fixed label until the worker slice); permission requests inspectable before activation, an explicit permission review bound to the exact permission-set digest and an approval reference, and fail-closed activation without a matching review; activation, deactivation and revocation per scope with narrower-cannot-weaken resolution and no cross-project access; a metadata-only lazy catalog, an instruction loader that only returns the body of an active, in-scope extension and an exposure projection that lists only active, relevant extensions with their estimated context overhead; global versus project installs where a global install is never active in a project until that project activates it; core operation with no extensions; append-only audit of install, review, activation, deactivation and load decisions without bodies; project deletion integration for project-scoped extension rows; deterministic positive and negative cross-project probes; and fail-closed schema, identity, redaction, integrity and canary checks.
2. **Lockfile, pins, integrity, updates and rollback.** Deliver the project `.impkeeper/extensions.lock` shape, exact-revision pins, integrity hashes and resolved dependencies, reproduction from an offline cache, missing-dependency and tampered-package refusals, blocked versions and revocations, upgrade preview with permission differences, activation blocked until a permission increase is reviewed, rollback that cannot restore revoked access, coexisting versions and update notifications without automatic installation.
3. **Executable workers and MCP integration.** Place executable extensions and MCP integrations behind the WP04 process-worker and MCP client boundaries with limited inputs, environment, files and credentials through the WP02 broker, lazy connection of only needed servers, health, timeout and cancellation, worker-failure handling and isolation of third-party code from the main process.
4. **Hooks, agent templates and declarative workflows.** Add filtered synchronous and asynchronous hooks with ordering, timeout, failure handling, idempotency, recursion prevention, budgets, history and dry runs where hooks may restrict but never expand authority; reusable agent templates that create no persistent workers; and parameterized declarative workflows run through the existing orchestrator with parallel steps, a checkpoint and a required approval and no duplicate dispatch on restart.
5. **Compatibility adapters, provenance, registry staging and telemetry boundary.** Add per-component compatibility assessment for Hermes, Claude Code, Codex, OpenCode, OpenClaw, portable Agent Skills and MCP with the six compatibility labels, provenance and trust classes (built-in, verified, trusted publisher, community, local, modified, quarantined) with revocations and advisories, staged registry, SDK and developer-mode fixtures that work offline, and the telemetry data contract for WP10; Hermes migration and independent review stay carried forward to WP15.

## Acceptance tests

Every row is exercised on recorded fixtures unless labelled build or live; fixture, build and manual evidence stay separate, and nothing here is a result yet.

| Criterion | Observable check |
|---|---|
| Install without execution or grant ([work plan](../work-plan/extensions-migration.md#extension-and-migration-acceptance-checks), Q117, Q119, Q121, Q122) | Install a local skill package snapshot: it is recorded `installed_disabled` with identity, version, integrity digest, file inventory and requested permissions; no script, reference or asset is executed or read for execution (a package script that would write a sentinel never does, and a source gate proves no process spawn in the new modules); no permission, grant or credential access is created; a tampered snapshot, unknown manifest key, unknown permission kind, oversized field or malformed frontmatter fails closed with a fixed label and no partial write. |
| Review, activation and scoping (Q122, Q126) | A permission request is inspectable before activation; activation without a review whose permission-set digest equals the manifest's fails with a fixed label; activate for project A, then confirm project B sees no activation, no loadable instructions and no exposure; narrower scopes (agent, workflow, task, session, request) can restrict but never re-enable what a broader scope denies; a global install is never active in a project until that project activates it; executable types are refused activation with `extension_executable_unsupported`. |
| Lazy loading and revocation (Q125, project brief) | The catalog returns metadata and estimated context overhead only, never bodies; the instruction body loads only when an active, in-scope extension is requested; the exposure projection lists only active, relevant extensions and keeps unused ones out; after deactivation or revocation catalog exposure, load and projection show no residual availability, and the audit records each decision without bodies. |
| Core without extensions and isolation ([work plan](../work-plan/security.md#security-acceptance-checks)) | With empty extension tables the exposure projection is empty and existing orchestrator, knowledge and quota flows behave unchanged; project A's skill canary never appears in project B's catalog, loads, exposure, audit, events, listings, exports or database/WAL bytes; project deletion removes only that project's extension rows and leaves global installs and other projects untouched. |
| Contracts, schema and evidence ([work plan](../work-plan/development-release.md#development-and-release-acceptance-checks)) | `docs/contracts/extension-contracts.md`, ADR(s), brief result, migration `0026_extensions.sql` upgrade tests (schema 25 to 26) and docs-link checks are updated; every table-backed API fails closed with its fixed schema label on older, missing or drifted schemas; a CLI fixture scenario is registered in CI; every claimed check names the executed command or manual review; default CI makes no live provider, registry or network call. |

## Budget

- First slice (fixture-backed contract, manifest validation, install-disabled registry and scoped lazy activation): proposed cap 10 agent-hours, €0 external spend, local fixtures, disposable SQLite databases and pinned package downloads only. Stop for owner review at the cap or if external access, credentials, spending, remote deployment or a new mandatory runtime dependency would be needed.
- Later slices are budgeted separately before work starts; record actual wall-clock time, token use if the runtime exposes it (otherwise say so, do not estimate), cost and untested checks with each Result.
- First slice approved under the standing owner approval on 2026-12-19 (documentation-only proposal CI run [50470595682](https://github.com/Andre1Becker/SynapBench/actions/runs/50470595682) passed on `c4b58d6`); later slices need their own approval and no WP09 closure is implied.

## Carried forward from the operator extension commands

- Emergency stop: apply the [ADR 0041](../adr/0041-wp05-emergency-stop.md) authority watermark (or an equivalent gate) to extension approvals. Today an approval created before a stop stays usable for `activate` during and after it, and no extension call reads the stop state.
- Known limits of [ADR 0154](../adr/0154-wp09-operator-extension-commands.md): pending-request cap shared across projects and not atomic across processes; approvals without expiry from other host code are accepted; approvals are not bound to the package integrity digest; a store read failure reads as `extension_approval_missing` and another project's approval as `extension_approval_denied`.

## Closure readiness review

**Status (2026-12-21): five fixture-backed scope items accepted; full WP09 closure and Gate D remain open.** This evidence refresh does not change the extension, orchestrator or storage contracts.

- **Scope and budget:** review the [Round 8 decisions](../round-8-decisions.md), [extension acceptance checks](../work-plan/extensions-migration.md#extension-and-migration-acceptance-checks), and the five accepted results below. Allowed write paths: this brief, the package index and the roadmap; tools: local pinned Rust/Git, existing synthetic fixtures and documentation checks. Cap: 30 minutes for this audit, €0 external spend; no live services, credentials, dependency changes or third-party packages. Token usage is not exposed and was not estimated.
- **Exit check for this review:** rerun the five registered WP09 scenarios and focused test targets on an identified revision; map each accepted fixture result to its boundary; record missing production evidence without marking the package or gate closed; verify the documentation links.

| Acceptance area | Evidence refreshed on `f9b5491` | Not proved by these checks |
|---|---|---|
| Disabled install, project activation and revocation, lazy loading, empty-core operation | `extension-registry`; includes cross-project and removal checks | An opaque approval reference is not proof of approval in the WP02 store. |
| Pins, lockfile, upgrade and rollback | `extension-lockfile`; offline cache, tamper refusal and revocation-safe rollback | Real Git fetch and registry download. |
| Isolated worker, broker and lazy MCP boundaries | `extension-worker`; controlled fixture binary and local MCP transports | Real third-party code and live MCP interoperability; WP02 verification of stored approval references. |
| Restriction-only hooks, agent templates and durable workflows | `extension-workflow`; fixture dispatch and durable restart checks | Measured wall-clock hook behavior or execution of real tools and agents from workflow nodes. |
| Compatibility, provenance, registry/SDK/dev staging and telemetry | `extension-provenance`; staged metadata and synthetic compatibility records | Compatibility against shipped third-party formats, real SDK distribution, and live registry interactions. |

**Actual local results:** `cargo run --locked -p impkeeper-cli -- orchestrator-fixture --scenario <scenario>` exited zero for each of the five named scenarios. Their JSON returned respectively 13, 13, 22, 11 and 10 top-level boolean fields; none was false. `cargo test --locked -p impkeeper-extensions --tests` passed 43 tests; `cargo test --locked -p impkeeper-orchestrator --test extension_registry --test extension_lockfile --test extension_worker --test extension_workflow --test extension_provenance` passed 58; `cargo test --locked -p impkeeper-cli --test extension_worker` passed 2. These are local results (103 tests, zero failures), not new live or remote evidence. Prior slice CI evidence remains in the results below.

**Post-integration closure check (`68e5755`):** The approval-reference gaps in the historical matrix above are no longer open. The [approval verification result](evidence/WP09-extension-manager-slices.md#approval-verification-result--2026-12-21-accepted-under-the-standing-owner-approval) records the exact WP02 scope checks and refusal tests. The extension crate tests, the six orchestrator extension targets (including `extension_approval_verification`) and the CLI worker target passed again on this revision. The five CLI scenarios above also passed: 13, 13, 22, 11 and 10 top-level boolean checks respectively, none false. [Acceptance-docs CI](https://github.com/Andre1Becker/SynapBench/actions/runs/50786710233) passed on `68e5755`. This is fixture evidence, not a package closure.

### Published-format check: Anthropic brand-guidelines

Tested the unchanged [upstream SKILL.md](https://raw.githubusercontent.com/anthropics/skills/c82f95bc9d46711013adb11f692bcd915f559ce0/skills/brand-guidelines/SKILL.md) with the production `parse_skill_md` from ImpKeeper `bd84fee` (extension contract 6). Input: 2,235 UTF-8 bytes, SHA-256 `1120b3769e2985cefb3d25be981b1f914abeba57ae079b83c20c666c164fa9fe`. Only the public document was downloaded; it was neither vendored nor installed. Budget: one public sample, local offline compilation, no credentials or provider spend.

| Component | Observed result |
|---|---|
| Header | Name `brand-guidelines`, description and license reference matched; absent version and tags remained absent/empty. The license reference was read as text, not resolved. |
| Instruction body | All 1,915 bytes after the closing fence were returned unchanged; instructions were not run. |
| Unsupported metadata (synthetic negative control) | Adding `unsupported: yes` to a copy of the header returned `extension_frontmatter_key`; the original needed no edits. |
| Installation and runtime | Not tested. Parsing this document does not establish package import, activation, visual results, compatibility with other skills, or general YAML support. |

Reproduce from the repository root with the pinned document downloaded to a scratch path (`sample`), `probe` set to a scratch output path, and the default Cargo target directory:

```sh
cargo build --offline --locked -p impkeeper-extensions
rustc --edition=2024 scripts/probes/wp09-brand-guidelines.rs -L dependency=target/debug/deps \
  --extern impkeeper_extensions=target/debug/libimpkeeper_extensions.rlib -o "$probe"
"$probe" "$sample"
```

The [probe](../../scripts/probes/wp09-brand-guidelines.rs) checks the source digest before testing the parser. The follow-up package-boundary check is recorded below.

### Published-directory package check: Anthropic brand-guidelines

Tested the complete pinned upstream directory [`skills/brand-guidelines`](https://github.com/anthropics/skills/tree/c82f95bc9d46711013adb11f692bcd915f559ce0/skills/brand-guidelines) against the production package, install, WP02 review, activation, catalog and load paths from ImpKeeper `1c102af` (extension contract 6, schema 30). The directory holds exactly two files: `SKILL.md` (2,235 bytes, SHA-256 `1120b3769e2985cefb3d25be981b1f914abeba57ae079b83c20c666c164fa9fe`) and `LICENSE.txt` (Apache License 2.0 text, 11,345 bytes, SHA-256 `bc6b3af2f331cbc7fb0da1344efb2cbe5877a31498b4d70dbc7000f3405a1362`). Only these public files were downloaded to a scratch path; they were neither vendored nor executed. The disposable SQLite database lived in scratch, and a fixed clock and an in-memory WP02 approval store with owner re-authentication were used. Budget: two public files, local offline compilation, no credentials, network calls from ImpKeeper or provider spend.

| Component | Observed result |
|---|---|
| Published directory as a package | Not installable as published: the directory has no ImpKeeper manifest, and an installable package needs one. A host adapter must author the manifest. |
| Header to manifest mapping | `name` and `description` map unchanged to manifest `id`/`name`/`description`. Copying the frontmatter `license` sentence (`Complete terms in LICENSE.txt`) into the manifest is refused with `extension_text`; the same manifest with `Apache-2.0` passes, so the license field is the cause. The adapter must also assign a version (upstream declares none; `0.0.0` was used) and a context budget (`max_context_tokens` must be 1–100,000; `2000` was used). The license identifier was read from `LICENSE.txt` by the host, not derived by the parser. |
| Package snapshot and integrity | The unchanged `SKILL.md` and `LICENSE.txt` (inventoried as `other`, never read for execution) passed `validate_package`; integrity digest `69a3caec26c8176989c9efcbb5dc64b411a79f98fc4f45b2df2c74a5a9f0fe1c` for this adapter manifest. Flipping one byte of a copy of `LICENSE.txt` under the original digest returned `extension_integrity_mismatch`. |
| Install, review and activation gates | Project install recorded `installed_disabled` with two inventory rows. Before review, loading returned `extension_not_active`, an activation carrying a valid WP02 activation approval returned `extension_permission_unreviewed`, and the active catalog was empty. After a WP02-approved review of the (empty) permission set, the same activation succeeded. |
| Lazy load | The active catalog listed one entry, and loading returned all 1,915 instruction-body bytes unchanged (479 estimated tokens). The instructions were not followed or run. |
| Not tested | Package import from Git or an archive, other skills in the upstream repository, visual or brand results, model behaviour with the instructions, scripts or assets (this directory has none), global installs, updates, lockfiles and any live registry, MCP or SDK path. |

Reproduce from the repository root with the two pinned files in a scratch directory (`sample_dir`), a fresh scratch directory for the database (`scratch_db`), `probe` set to a scratch output path, and the default Cargo target directory:

```sh
cargo build --offline --locked -p impkeeper-orchestrator -p impkeeper-security
d=target/debug
rustc --edition=2024 -D warnings scripts/probes/wp09-brand-guidelines-package.rs -L dependency=$d/deps \
  --extern impkeeper_extensions=$d/libimpkeeper_extensions.rlib \
  --extern impkeeper_orchestrator=$d/libimpkeeper_orchestrator.rlib \
  --extern impkeeper_security=$d/libimpkeeper_security.rlib \
  --extern impkeeper_core=$d/libimpkeeper_core.rlib -o "$probe"
"$probe" "$sample_dir" "$scratch_db"
```

The [package probe](../../scripts/probes/wp09-brand-guidelines-package.rs) checks both source digests and the exact file list first, and refuses a non-fresh database. This is a manual adapter path for one published declarative skill, not an automated importer and not a general claim of Claude Code or Agent Skills compatibility. The follow-up check with scripts and reference files, together with the recorded manifest-authoring rules, is [below](#published-directory-package-check-anthropic-mcp-builder). Real execution, live MCP, registry and SDK evidence and the independent WP15 review remain separate. Hermes migration (Q135) stays with WP15; WP09 and Gate D remain open.

### Published-directory package check: Anthropic mcp-builder

Tested the complete pinned upstream directory [`skills/mcp-builder`](https://github.com/anthropics/skills/tree/c82f95bc9d46711013adb11f692bcd915f559ce0/skills/mcp-builder) against the production package, install, WP02 review, activation, catalog and load paths. The test used ImpKeeper `74ad3de` (extension contract 6, schema 30) and the host-side [published skill adapter rules](../contracts/extension-contracts.md#published-skill-adapter-rules-host-side-manual) recorded with this check. The directory holds 11 files, 159,159 bytes in total:

- `SKILL.md`: 11,129 bytes, SHA-256 `b483b56d6673134497e45489c317f26ae0f1429c194db0297e43073e17e6748c`.
- Five Markdown files under `reference/`.
- Four files under `scripts/`: two Python files, an XML example and `requirements.txt`.
- `LICENSE.txt`: the same Apache License 2.0 text as brand-guidelines.

The probe pins every path and digest. Only these public files were downloaded to a scratch path; they were neither vendored nor executed. The run used a disposable SQLite database, a fixed clock and an in-memory WP02 approval store with owner re-authentication. Budget: one public directory, local offline compilation, no credentials, no network calls from ImpKeeper and no provider spend.

| Component | Observed result |
|---|---|
| Header to manifest mapping | The frontmatter passed the strict subset unchanged. Copying its license sentence returned `extension_text`. The adapter manifest uses the frontmatter `name` and description. Its license is `Apache-2.0`, because `LICENSE.txt` matched the known digest. It uses version `0.0.0`, one `instructions` entry point (`SKILL.md`), no tools, permissions or credentials, and `max_context_tokens` 2,694, the body estimate. `manifest_activation_kind` returned `Skill`, and there is no worker entry point. |
| Inventory kinds and integrity | Kinds were assigned by first path segment: 5 `reference`, 4 `script`, 1 `other` (`LICENSE.txt`), plus `instructions`. `validate_package` passed with integrity digest `d62353a5a623ef9243d94688c2c8fee157901f7824f0b7d643697ca05231106b`. Controls each returned the expected refusal. One flipped byte in `scripts/evaluation.py` under the original digest returned `extension_integrity_mismatch`. Relabelling that script as `other` changed the digest, and keeping the original digest then returned `extension_integrity_mismatch`. Labelling the script `instructions` returned `extension_file_kind`. |
| Content never stored | The adapter hashed a staging copy and deleted it before install. Install, review, activation and load therefore had no package files on disk. The probe selected 28 distinctive marker lines from the 10 non-`SKILL.md` files; the 29-byte requirements file counted as one whole-file marker. None appeared in the snapshot JSON. None appeared in the 966,656 bytes of the database and any WAL/SHM files after the run. A body line of `SKILL.md`, used as a positive control, was found there. The pinned source tree was byte-identical afterwards. |
| Install, review and activation gates | Project install recorded `installed_disabled` with 11 inventory rows whose paths, sizes, digests and kinds matched the pin. Before review, load returned `extension_not_active`, and an activation carrying a valid WP02 activation approval returned `extension_permission_unreviewed`. After a WP02-approved review of the empty permission set, the same activation succeeded. |
| Lazy load | The active catalog listed one entry. Load returned all 10,773 instruction-body bytes unchanged (2,694 estimated tokens). The instructions were not followed. |
| Source controls | One appended byte in `scripts/evaluation.py` aborted on the digest check. An extra file aborted on the file-list check. A non-fresh scratch directory was refused. All three exited 101 before creating a database. |
| Not tested | Running the Python scripts or any MCP server the skill describes, package import from Git or an archive, other upstream skills, model behaviour with the instructions, global installs, updates, lockfiles, licences other than the recognised Apache-2.0 text, and any live registry, MCP or SDK path. |

Reproduce from the repository root with the 11 pinned files in a scratch directory (`sample_dir`), a scratch path that does not yet exist (`scratch_run`), `probe` set to a scratch output path, and the default Cargo target directory:

```sh
cargo build --offline --locked -p impkeeper-orchestrator -p impkeeper-security
d=target/debug
rustc --edition=2024 -D warnings scripts/probes/wp09-mcp-builder-package.rs -L dependency=$d/deps \
  --extern impkeeper_extensions=$d/libimpkeeper_extensions.rlib \
  --extern impkeeper_orchestrator=$d/libimpkeeper_orchestrator.rlib \
  --extern impkeeper_security=$d/libimpkeeper_security.rlib \
  --extern impkeeper_core=$d/libimpkeeper_core.rlib -o "$probe"
"$probe" "$sample_dir" "$scratch_run"
```

The [mcp-builder probe](../../scripts/probes/wp09-mcp-builder-package.rs) applies the adapter rules in code local to the probe. This is evidence for one manual adapter path; it does not add an importer to ImpKeeper. A published skill's scripts stay inert metadata here. Running them would need ImpKeeper's own WP02-gated shell or worker tools and is outside this check. **Next WP09 closure evidence:** real execution, live MCP, registry and SDK evidence, and the independent WP15 review remain separate. Hermes migration (Q135) stays with WP15; WP09 and Gate D remain open.

## Slice history

Accepted slice proposals and their results are recorded verbatim in the [WP09 slice evidence](evidence/WP09-extension-manager-slices.md). New accepted slices add one line here and their detail there.

- [Accepted slice — WP02-backed extension approval verification](evidence/WP09-extension-manager-slices.md#accepted-slice--wp02-backed-extension-approval-verification)
- [Accepted slice — compatibility adapters, provenance, registry staging and telemetry boundary](evidence/WP09-extension-manager-slices.md#accepted-slice--compatibility-adapters-provenance-registry-staging-and-telemetry-boundary)
- [Accepted slice — hooks, agent templates and declarative workflows](evidence/WP09-extension-manager-slices.md#accepted-slice--hooks-agent-templates-and-declarative-workflows)
- [Accepted slice — executable workers and MCP integration](evidence/WP09-extension-manager-slices.md#accepted-slice--executable-workers-and-mcp-integration)
- [Accepted slice — lockfile, pins, integrity, updates and rollback](evidence/WP09-extension-manager-slices.md#accepted-slice--lockfile-pins-integrity-updates-and-rollback)

## Result

Per-slice results are in the [slice evidence](evidence/WP09-extension-manager-slices.md#result):

- [First-slice result — 2026-12-19 (local fixture and gate evidence, remote CI run 50474907702; owner accepted)](evidence/WP09-extension-manager-slices.md#first-slice-result--2026-12-19-local-fixture-and-gate-evidence-remote-ci-run-50474907702-owner-accepted)
- [Lockfile result — 2026-12-19 (accepted under the standing owner approval)](evidence/WP09-extension-manager-slices.md#lockfile-result--2026-12-19-accepted-under-the-standing-owner-approval)
- [Worker result — 2026-12-19 (accepted under the standing owner approval)](evidence/WP09-extension-manager-slices.md#worker-result--2026-12-19-accepted-under-the-standing-owner-approval)
- [Workflow result — 2026-12-19 (accepted under the standing owner approval)](evidence/WP09-extension-manager-slices.md#workflow-result--2026-12-19-accepted-under-the-standing-owner-approval)
- [Provenance result — 2026-12-19 (local fixture and gate evidence; owner accepted, CI verified)](evidence/WP09-extension-manager-slices.md#provenance-result--2026-12-19-local-fixture-and-gate-evidence-owner-accepted-ci-verified)
- [Approval verification result — 2026-12-21 (accepted under the standing owner approval)](evidence/WP09-extension-manager-slices.md#approval-verification-result--2026-12-21-accepted-under-the-standing-owner-approval)
