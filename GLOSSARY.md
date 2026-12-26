# Agent runtime

The runtime carries out work for a user within a project, even when the user interface is closed.

## Language

**Project**:
A boundary for work, knowledge and access permissions. A task belongs to one project.

**Goal**:
A bounded outcome with success and stop conditions that may require several tasks.

**Task**:
A unit of work tracked through completion, failure or cancellation. It can outlive a conversation, session or provider change.

**Attempt**:
One effort to complete a task. An attempt can span multiple sessions; a retry starts another attempt.

**ETA**:
A derived estimate of when a work unit will finish, labelled with its source. It is a projection, not a deadline, commitment or permission.

**Steering**:
A user instruction that changes ongoing work while preserving progress that remains valid.

**Reconciliation**:
Determining whether an external action took effect before deciding whether it is safe to continue or retry.

**Session**:
A period of agent work with a particular working context. Ending a session does not necessarily end the task.

**Checkpoint**:
A durable record of task progress and outstanding work, including any external action whose outcome is uncertain.

**Session rotation**:
Continuing a task in a fresh session with a structured handover instead of the full previous conversation.

**Failover**:
Continuing a task through a different authorized account or provider when the current route cannot serve it.

**Quota**:
A provider-imposed usage allowance. Its remaining amount or reset time may be unknown.

**Plan quota window**:
A provider-limited usage window of a subscription plan (for example a rolling five-hour window or a weekly limit) with its reported usage and reset. Distinct from an ImpKeeper session.

**Budget**:
A user-defined limit on the resources a task may consume. Available quota does not override a budget.

**Work package**:
A unit of development work with dependencies and acceptance criteria, distinct from a task the product runs.

**System 1 decision model**:
A first-tier model that returns a classification, choice or score to inform routing or escalation rather than generating a task response.

**Model discovery**:
Learning that a model is available to an account. Discovery does not authorize its use.

**Model activation**:
The owner's explicit consent to consider a model for use. Each request must still satisfy project, account and budget constraints.

**Credential reference**:
An identifier for a credential. Possessing the identifier neither reveals the secret nor permits its use.

**Approval**:
An owner's affirmative decision about a specific proposed operation and its material parameters.

**Grant**:
A scoped permission to perform an operation under stated conditions. A grant can expire or be revoked.

**Emergency stop**:
A persistent global halt to new execution and containment of active work. Owner release does not automatically resume interrupted work or reverse completed external actions.

**Protected context**:
Information that must remain intact for the current task, including applicable instructions, confirmed decisions and unresolved external effects.

**Handover**:
A selection of verified task state, evidence and next steps for a new session or provider. Unlike a checkpoint, it is tailored to the recipient and grants no permissions.

**Context pressure**:
The share of usable input capacity occupied after reserving room for generation and other required work.

**Semantic compression**:
A reduction that restates meaning rather than keeping exact source text. It can lose information and is distinct from deterministic filtering.

**Eligible route**:
A provider, account, model and effort combination that meets the task's current requirements, permissions, privacy rules, availability and budget constraints.

**Passive learning**:
Using verified outcomes from already authorized work to inform future choices without running extra experiments.

**Optimization proposal**:
A reviewable change to persistent behavior, with evidence, expected benefits, risks, evaluation criteria and a way to reverse it. A proposal is not permission to apply the change.

**Failure attribution**:
Identifying which factors contributed to an unsuccessful outcome and what remains uncertain.

**Extension**:
A separately managed capability or resource that adds to the runtime without changing its core.

**Skill**:
Reusable instructions for a procedure. Permission to read a skill does not imply permission to execute its supporting scripts.

**Extension activation**:
Making an installed extension available in a defined scope. Individual actions still require authorization.

**Hook**:
A response to a lifecycle event that can impose additional restrictions but cannot grant permissions.

**Workflow template**:
A reusable definition of related steps, dependencies and conditions. It is not a running task or an active schedule.

**Activity stream**:
The ordered record of observable execution events shown in the workspace. It contains provider-supplied summaries and recorded actions, not hidden reasoning.

**Inspector**:
A context-sensitive panel showing details of the selected task, message, file or agent without changing the conversation.

**Approval inbox**:
A central view of pending decisions across tasks. Opening or reading a request does not approve it.

**Workspace preset**:
A saved arrangement of the same interface views (for example Focus, Workbench or Control Center). A preset changes layout, not permissions or behavior.

**Mobile companion**:
A pure-client phone app that observes and controls tasks through the authenticated API. It holds no execution runtime, task authority, provider credentials or secret material.

**Paired device**:
A browser or client that enrolled once with a one-time token and keeps its session until it is revoked or unused for 30 days. Its authenticated owner session is the owner proof for every action; there is no re-authentication (Round 32).
_Avoid_: re-login, biometric unlock

**Achievement**:
A profile-wide goal unlocked by recorded events and verified receipts in the app. Hidden achievements stay masked until unlocked; tool-call counts, token spend, streaks and retry volume never unlock one.

**Activity office**:
A project-scoped view that shows the active project's floor in an office building as a deterministic projection of recorded work. One floor belongs to one project; the view never invents progress or shows hidden reasoning.

**Data class**:
The sensitivity category of a piece of data kept by the runtime: `public`, `internal`, `confidential`, `personal` or `secret`. Unclassified project data counts as `confidential`; `secret` data never reaches model input.

**Disclosure profile**:
A per-provider route statement of data residency, retention, training use and its source and date. Missing statements are `unknown`.

**Stagnation**:
Spending resources without a new fulfilled acceptance criterion, verified evidence or artifact over a configured window. Stagnation leads to a strategy change, escalation or pause.

**Experience record**:
A project-scoped record of a verified solution, failed approach or root cause with its evidence. Unverified records never influence routing; records go `stale` when their source revision changes or after a configured age.

**Speculative execution**:
Starting alternative approaches to the same step within a separate budget, only for side-effect-free steps or in isolated worktrees; losing variants are discarded and never promoted.

**Decision inbox**:
The central view of pending owner decisions across tasks (approvals, clarification questions, fallback and quota decisions, optimization proposals), ordered by blocking impact.

**Installation doctor**:
The read-only `impkeeper doctor` CLI command that checks durable installation state offline (migrations, storage integrity, audit chain, live-call guard, vault and route metadata, extension data, knowledge index, tool registrations, emergency stop, UI version) and reports stable check IDs with severities `ok`, `info`, `warn` or `fail`, non-ok remediation hints, a `--json` report and exit code 1 on failure (or on warnings with `--strict`). It never writes, calls a provider, prints secret values or executes extension-supplied check code.

**Model recommendation**:
The single per-task suggested model and effort shown in the task composer with its short reason and ranked alternates, derived from the WP11 ranking (Q98 rules, optional System 1 assist under a per-scope opt-out, WP10 registry history), labelled with its basis and Q101 evidence class. It is advisory only and never changes pins, routing modes, project policy, budget or consent.

**Agent profile**:
A named, reusable bundle of defaults (agent persona/instructions, autonomy level (default Autonomous), routing mode and preferred models, effort, budgets, project policy preset, workspace preset, enabled extensions) that a project references. The owner can override its security and autonomy level at any time, also permanently, with one high-assurance confirmation at change time. One project uses one active agent profile; one profile can serve several projects. It is neither an isolated instance with its own data directory or vault nor a synonym for project, and it never widens a project's permissions.

**First-run wizard**:
The guided setup (CLI first, UI later over the same step contract) that runs when the durable setup record is missing or incomplete and ends with review, activation and a doctor run. Mandatory steps: deployment mode, owner authentication, vault and unlock mode, first project and first agent profile; other steps are skippable with safe defaults.

**Setup manifest**:
The versioned file passed to `impkeeper setup --manifest` by another harness or provisioning tool to run the same setup steps non-interactively (with `--dry-run` preview). It contains only references to secrets, never secret values, and completes the same setup record so the first-run wizard does not appear.

**Interface level**:
A named bundle of presentation settings — workspace preset, activity density, visual density and panel visibility, and contextual-surfacing mode — selected in one step: Chat, Focus, Workbench (default), Control Center or Custom (any individually changed axis). It changes presentation only, never permissions, autonomy, approvals or behaviour; pending approvals, emergency stop, active project and running/blocked state stay visible on every level. The interface may adapt presentation to the user's habits through confirmed suggestions from local interaction counters (Round 28 Q323, Q328–Q331); manually set values stay pinned.

**Contextual surfacing**:
Showing an interface element only while its backing state exists (for example the session list when two or more sessions are active), in a reserved edge zone that never reflows the reading area, takes focus or opens the inspector; users can pin or mute each element. Appearance uses the "plop" spring motion on real state changes only.

**Worker node**:
A second machine paired with one ImpKeeper server to execute agent and tool runs for it. It holds no task authority, approvals or vault access. Not the same as a local worker process or a paired owner device.

**Pairing**:
Giving a phone or worker node its own revocable identity on a server, started by the owner with a QR code or a pairing code.

**Pairing code**:
A short-lived, single-use, eight-character code typed on the device to be paired.
