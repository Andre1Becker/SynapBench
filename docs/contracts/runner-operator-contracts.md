# Runner contract — operator commands

Operator command groups shipped under the [runner contract](runner-contracts.md) version. The [field table](runner-contracts.md) states the version; history is in the [changelog](changelog/runner-contracts.md).

## Enrollment-token command

- **Command group and flags.** `impkeeper enrollment` adds three operator subcommands over one required `--token-file <PATH>`: `issue` generates a fresh one-time enrollment token file, `show` prints the validated token for the enrollment header and `reissue` rotates an existing token file. Exactly one subcommand per invocation; a missing or unknown subcommand or flag is refused by argument parsing (exit code 2). Path text is valid UTF-8, non-empty, at most 1024 bytes and free of control characters (`invalid enrollment input: enrollment_token_file`); no token value is passed on argv.
- **Token format and randomness.** `issue` and `reissue` generate 32 bytes from `impkeeper_core::ids::SystemRandom` (`/dev/urandom`) encoded as 64 lowercase hex characters prefixed `enroll-` (71 printable ASCII characters, inside the accepted 16..512-byte printable token rule), never from a clock, counter or hash of predictable fields; `reissue` guarantees the new token differs from the replaced one (`enrollment token generation failed` when randomness or distinctness fails).
  - Token files keep the accepted plain UTF-8 single-line format written without a trailing newline; one trailing LF or CRLF is tolerated and stripped on read; every byte is in `0x21..=0x7e` (`invalid enrollment input: enrollment_token_content`), so `impkeeper serve --api-enrollment-token-file` consumes a CLI-issued file unchanged.
- **File rules.** `issue` refuses an existing path of any type (file, symlink or directory), a missing or non-directory parent and invalid path text, creates the file with `create_new` and mode 0600 (no overwrite, no symlink follow, no partial file left on write failure; `enrollment token write failed`).
  - `show` requires a regular non-symlink file within the read bound, opened non-blocking so FIFOs and character devices are refused without blocking (the shared token rule; missing, symlink, directory, special-file and unreadable paths are `enrollment_token_file`).
  - `reissue` requires an existing valid regular non-symlink token file, writes the fresh token to an exclusive same-directory temp file (mode 0600, `sync_all`), renames it atomically over the target and syncs the parent directory; a failure before the rename leaves the previous token file unchanged and removes the temp file, and a post-rename parent-directory sync failure reports `enrollment token write failed` with the new token already in place.
- **Output and secret handling.** Each subcommand prints one JSON line. `issue` prints exactly `token_file` and `issued` (`true`); `reissue` prints exactly `token_file` and `reissued` (`true`); neither ever prints the token value. `show` is the explicit token-retrieval path and prints exactly `token_file` and `enrollment_token` (the validated token). Error output carries only the fixed labels and never token content.
- **Service interaction.** `impkeeper serve` keeps reading `--api-enrollment-token-file` once at startup with the shared token content rule and unchanged `api_enrollment_token_file` label; there is no live reload and no new route.
  - `reissue` is the offline rotation for a stopped or restart-bound service (a running service keeps its startup token until restarted), while a running `--api-write` service keeps the accepted `POST /api/v1/admin/device-enrollments` issuance route.
  - `docs/runbooks/lan-tls.md` and `docs/runbooks/service-transports.md` use the command group for the token file and document the rotation procedure.
- **Compatibility.** No new service route, JSON response shape, event type, migration, schema, crate or dependency.

## Certificate-generation command and durable enrollment-token store

- **Certificate command.** `impkeeper certificate generate --cert-file <PATH> --key-file <PATH> --san <VALUE>... [--days <N>] [--common-name <NAME>]` writes a self-signed ECDSA P-256 certificate (configured CN, SAN entries in input order, CA:FALSE, key usage digitalSignature, extended key usage serverAuth, valid from the current UTC date 00:00 to `days` later 00:00 UTC) and its private key as PEM: certificate mode 0644 and key mode 0600 created with `create_new` after refusing existing paths of any type, missing or non-directory parents, identical cert/key paths and invalid input (`invalid certificate input: certificate_file`, `certificate_san`, `certificate_days`, `certificate_common_name`).
  - `--san` accepts 1..=16 bare IPv4/IPv6 addresses or DNS names (labels 1..=63 bytes, total at most 253 bytes, no wildcard, duplicates, whitespace or control characters); `--days` defaults to 30 in 1..=365; `--common-name` defaults to `impkeeper-lan` with 1..=64 visible non-whitespace ASCII characters (0x21..=0x7e).
  - Write failure removes both created files (`certificate write failed`), generation failure reports `certificate generation failed`, and stdout is one JSON line with exactly `cert_file`, `key_file`, `generated` (`true`), `san`, `not_before`, `not_after` (unix seconds) and `sha256_fingerprint` (lowercase hex SHA-256 of the certificate DER); no key material is printed.
  - The pair is accepted unchanged by `serve --api-tls-cert/--api-tls-key`.
- **Durable enrollment-token store.** Optional `--api-enrollment-token-store <PATH>` in the API flag group (path text valid UTF-8, non-empty, at most 1024 bytes, control-free and distinct from every other configured path: `invalid service input: api_enrollment_token_store`).
  - It is one dedicated SQLite file (mode 0600; existing regular non-symlink file or new file in an existing parent directory; fail-closed schema check; `CREATE TABLE IF NOT EXISTS` STRICT `enrollment_tokens` with `token_hash` TEXT primary key, `state` TEXT `pending`/`consumed`/`revoked`, `created_at` and `state_changed_at` INTEGER; no main database migration).
  - Only lowercase hex SHA-256 token hashes are stored; raw token values never reach the file.
  - Startup imports the configured `--api-enrollment-token-file` token as pending only when its hash is unknown (a consumed or revoked hash stays as recorded across restarts); enrollment atomically updates `pending` to `consumed`, so one token is one-time across restarts and concurrent requests.
  - Store open, schema or I/O failures fail service startup with `product API enrollment token store failed` before the ready line.
  - Without the flag the accepted in-memory enrollment-token behavior stays unchanged.
- **Admin token routes.** Write-enabled product API only; read-only instances keep `403 {"error":"route_not_allowed"}`.
  - The existing `POST /api/v1/admin/device-enrollments` (owner) issues a CSPRNG 71-character `enroll-`-prefixed token from the shared generator, records its hash pending when the store is configured, returns `200 {"enrollment_token":"..."}` and audits metadata-only `{"enrollment_issued":true}`.
  - New `POST /api/v1/admin/device-enrollments/reissue` (owner, empty query and exact `{}` body; otherwise `400 {"error":"invalid_body"}` with an invalid_body blocked audit row) revokes every pending token and issues one fresh pending token returned once as `200 {"enrollment_token":"..."}`, audited metadata-only `{"enrollment_reissued":true}`; it works with or without the store (in-memory clears the pending list first).
  - New `GET /api/v1/admin/device-enrollments` (owner session, empty query) returns `200 {"pending":n,"consumed":m,"revoked":k}` for a configured store and `503 {"error":"source_unavailable"}` without one; a non-empty query returns `400 {"error":"invalid_query"}`; no route returns a stored token value.
- **Runbooks and compatibility.** `docs/runbooks/lan-tls.md` uses `impkeeper certificate generate` and documents the optional store and admin reissue route; `docs/runbooks/service-transports.md` notes the optional store.

## Vault and provider-consent seeding commands

- **Purpose.** A `--provider-route` file names a sealed vault holding the provider credential and a WP03 capability registry whose stored consent for the route's `(openai_compatible, account_id, model, model_version)` is `enabled` (`ProviderRuntimeGate::is_model_enabled`). Two operator command groups create both without test code; `impkeeper broker-grant` stays the grant command. Route files, `run`/`serve` flags, outcomes, ticks, summaries and the ready line are unchanged by these commands (ADR 0139).
- **`impkeeper vault init --vault-file <PATH> --passphrase-file <PATH> --audit-db <PATH> --actor <ID>`.** Builds a sealed vault with production Argon2id defaults and `manual` unlock mode, syncs a private mode-0600 temp file, publishes without replacing any existing path, and syncs the pinned parent directory. Successful JSON keys are exactly `initialized` (`true`), `format_version` (`1`) and `unlock_mode` (`manual`).
- **`impkeeper vault put`** (the `init` flags plus `--project <ID> --credential-ref <REF> [--kind <KIND>] [--label <TEXT>] [--replace]`).
  - Reads only noninteractive stdin to EOF; direct terminal input is refused before reading, without altering the terminal.
  - Prefer a protected file redirection after the producer has been checked: never pipe a producer straight into `put`, because EOF does not report the producer's exit status and a failed producer's valid-looking prefix would be stored (the [runbook](../runbooks/live-smoke.md#seed-a-live-provider-route-for-run-and-serve) stages the key in an owner-only file under a private `mktemp -d`, checks the producer's status, redirects the file and removes it; plain removal is not secure erasure).
  - One trailing LF or CRLF is stripped; the value must be 1..=4096 visible ASCII bytes (`0x21..=0x7e`), else `invalid vault input: credential_value`.
  - No argv, environment or named-file option exists.
  - The stable parent-directory writer lock is held from opening the current snapshot through audit and publication.
  - Without `--replace` an existing `(project, credential_ref)` is refused (`vault credential exists`); with it a missing reference is refused (`vault credential not found`).
  - Replacement keeps kind and label unless given and bumps the version.
  - Default kind is `api_key`.
  - Successful JSON keys are exactly `project_id`, `credential_ref`, `kind`, `label`, `version`, `stored` (`true`) and `replaced`.
- **`impkeeper vault list --vault-file <PATH> --passphrase-file <PATH>`.** Unlocks the vault and prints only `credentials`, each entry exactly `project_id`, `credential_ref`, `kind`, `label`, `version`, `created_at` and `updated_at`; never a value. Writes no audit row.
- **Vault files and unlock.** A vault is opened relative to its pinned owner-controlled immediate parent and verified by descriptor: regular, owned by the operator, no group/other permission bits, no hard-link aliases and at most 4 MiB even during reads.
  - Opens use `O_NOFOLLOW | O_NONBLOCK`.
  - The operator passphrase reader likewise checks the opened regular, owner-only single-link file without following its final symlink and caps reads; it shares the content rule (one LF/CRLF, non-empty, at most 512 bytes, no control bytes) with the route-file passphrase reader.
  - A wrong passphrase is `vault unlock failed`.
  - Publication uses synced private temp files and atomic rename, with the same 4 MiB size cap; `vault write failed` means not published, while `vault publication durability uncertain` means the new file is visible but directory fsync failed.
  - Inspect before retrying.
- **`impkeeper provider-consent catalog|grant|revoke --capability-db <PATH> --audit-db <PATH> --account-id <ID> --model <ID> --model-version <V> --actor <ID> --note <TEXT>`.** Provider is `openai_compatible`.
  - After audit admission, `catalog` may create the registry and atomically registers the official route (`operator_catalogued`, no experimental opt-in) and snapshot (streaming, tools, text, `operator-catalog`).
  - `grant` and `revoke` require an existing registry.
  - `grant` verifies catalog membership in the transaction and sets `enabled`, or refuses with `provider consent model not catalogued`; `revoke` sets `declined`.
  - Successful JSON is the view committed by this invocation, not a second read, with exactly `provider`, `account_id`, `model`, `model_version`, `catalogued` and `consent` (`enabled`, `declined`, `not_now` or `null`).
- **`impkeeper provider-consent list --capability-db <PATH>`.** Opens an existing current-schema registry read-only, without creating or migrating the database. Prints `models`, each entry exactly `provider`, `account_id`, `model`, `model_version`, `catalogued`, `consent` and `decided_at`, ordered by provider, account, model and version. A WAL-mode registry is refused before SQLite can create coordination files; the operator registry uses rollback journaling.
- **Validation, audit and failure.** Bounded CLI metadata is validated before stores open; paths (UTF-8, non-empty, up to 1024 bytes, no controls) must be distinct by name and inode across covered roles, including the SQLite sidecar names, and each path's immediate parent must be an owner-controlled directory; a rejected path reports its own field (`vault_file`, `passphrase_file`, `audit_db` or `capability_db`).
  - Identifiers use `[A-Za-z0-9_-]` (1..=64 bytes); model/version use 1..=128 bytes without whitespace or controls; label and note have at most 128 and 256 characters respectively, without controls; note must be nonblank.
  - A `put` refuses metadata containing the known stdin credential without echoing it.
  - No command echoes a caller path: `init`, `put` and `list` print no `vault_file`, and every echoed value (`list` credential metadata included) is checked against the known passphrase and refused as `invalid vault input: metadata` without echoing the value.
  - Writes must commit a `policy_change` intent to `--audit-db`, admitted only after the whole hash chain verifies inside the same immediate SQLite transaction as the head read and append (`AuditLog::append_verified_excluding`; `put` uses the caller-target variant because its `credential_ref` target is caller-supplied; a broken chain is refused as `vault audit failed` / `provider consent audit failed` with no row appended and the destination unchanged; this detects accidental or partial corruption, not an attacker who can rewrite the whole database, and other appenders keep the head-only path), before changing the vault or creating/migrating/writing the registry.
  - Per-append excluded-value checks cover caller-supplied fields and `detail` (plus the caller-supplied target where applicable), not fixed `action`, `outcome` or fixed-`target` literals, so a passphrase such as `intent` does not block every command; registered forbidden values still fail closed in any field.
  - `outcome: intent` and `detail.change` (`vault_init_requested`, `vault_credential_store_requested`, `vault_credential_replace_requested`, `provider_catalog_requested`, `model_consent_grant_requested`, `model_consent_revoke_requested`) do not claim a mutation occurred.
  - If audit fails the destination is unchanged.
  - If a later registry operation fails, prior schema setup can remain and a write error does not confirm the requested state; reconcile before retrying.
  - The audit DB may be the route file’s `broker_audit_db`.

## Operator extension commands

`impkeeper extension <command>` manages local skills in an existing service database through the accepted [extension contract](extension-contracts.md) APIs (ADR 0154). `serve`, `run` and their outputs are unaffected.

- **Common flags.** Every command takes `--db <PATH>` and `--project <ID>`. Commands on one extension take `--extension <ID>` and `--extension-version <X.Y.Z>` and address only the project's own install. Commands that write an extension row or its audit take `--actor <ID>`.
- **Database.** The file must exist, be a regular file and not a symlink (`extension_database`) and carry exactly the current schema (`extension_schema`). Both checks use a read-only connection before any writable open. No command creates or migrates a database. The service may run on the same database; a writer that cannot get the SQLite lock within five seconds fails with `extension_database_busy`, or with `extension_approval_store` when `request-approval` waits on the approval store.

| Command | Effect | JSON keys |
|---|---|---|
| `install --package-dir <DIR> --manifest <FILE> --actor <ID>` | Read, hash and record a skill as `installed_disabled` | `project_id`, `extension_id`, `version`, `type`, `install_scope`, `state`, `integrity_digest`, `permission_digest`, `file_count`, `already_installed` |
| `list` | Metadata of the visible installs, at most 256 | `project_id`, `extensions`, `truncated`; each entry `extension_id`, `version`, `type`, `name`, `install_scope`, `state`, `reviewed`, `availability` |
| `inspect` | Everything known about one install except its instruction body | `project_id`, `extension_id`, `version`, `type`, `name`, `description`, `license`, `origin`, `install_scope`, `state`, `installed_by`, `installed_at`, `integrity_digest`, `permission_digest`, `permissions` (`kind`, `target`), `credentials`, `tools`, `config_keys`, `files` (`path`, `size`, `sha256`, `kind`), `review` (`null` or `permission_digest`, `approval_id`, `reviewed_by`, `reviewed_at`), `activations` (`scope_kind`, `scope_id`, `state`, `approval_id`, `updated_by`, `updated_at`; taken from the project's first 256 activation rows), `availability` |
| `request-approval --operation review\|activate [--expires-in-seconds <N>]` | Submit or reuse one pending approval | `project_id`, `extension_id`, `version`, `operation`, `approval_id`, `scope_hash`, `status`, `expires_at`, `created` |
| `review --approval <ID> --actor <ID>` | Record the permission review | `project_id`, `extension_id`, `version`, `permission_digest`, `approval_id`, `reviewed_by`, `reviewed_at` |
| `activate --approval <ID> --actor <ID>` | Activate at project scope | `project_id`, `extension_id`, `version`, `scope_kind`, `scope_id`, `state`, `approval_id`, `updated_by`, `updated_at` |
| `deactivate --actor <ID>`, `revoke --actor <ID>` | Withdraw or permanently restrict the project scope | as `activate` |
| `load --actor <ID>` | Print the instruction body of an active skill | `project_id`, `extension_id`, `version`, `estimated_tokens`, `instructions` |

- **Output.** Success is one JSON line and exit code 0. `availability` is `active`, `inactive` or `denied` for the project context. Only `load` prints an instruction body. A refusal prints `error: <label>` on stderr with exit code 1; labels carry no path, body or secret. Malformed command lines are refused by argument parsing with exit code 2.
- **Package reader.** `--package-dir` must be a directory and not a symlink (`extension_package_dir`).
  - Every entry below it must be a regular file or a directory; a symlink, FIFO, socket or device is refused (`extension_package_entry`), an unreadable entry too (`extension_package_read`).
  - Paths must be UTF-8 and pass the package path rule (`extension_path`).
  - The reader stops at the first exceeded limit: 256 files and 256 directories (`extension_file_limit`), 4 MiB per file (`extension_file_size`), 32 MiB in total (`extension_package_size`), 64 KiB for `SKILL.md` (`extension_body_size`); a `SKILL.md` that is not UTF-8 is `extension_body_content`.
  - Empty directories are ignored.
  - The file kind follows the [published skill adapter rules](extension-contracts.md#published-skill-adapter-rules-host-side-manual).
  - No file is executed, and only the `SKILL.md` text is stored.
- **Manifest.** `--manifest` is a regular file and not a symlink (`extension_manifest_file`) of at most 16 KiB, validated by the extension contract. A manifest stored inside the package directory is inventoried like any other file. A type other than `skill` is refused with `extension_type_unsupported`.
- **Approval request.** The scope is the canonical review or activation binding of the extension contract (`tool` and `task_id` `extension`, risk `R3Sensitive`).
  - `--expires-in-seconds` is 60 to 3600, default 900 (`extension_approval_expiry`).
  - `one_time` is `false`, because extension verification is read-only and does not consume an approval; the expiry bounds its use.
  - A pending request with the same scope hash that is valid for at least 60 more seconds and expires no later than the requested time is returned unchanged with `created = false`.
  - At most 64 requests per operation may be pending (`extension_approval_limit`); this cap is shared across all projects.
  - Neither the cap nor the reuse of a pending request is atomic across processes, so concurrent invocations can exceed the cap or submit the same scope twice.
  - An activation request for a revoked project scope (`extension_scope_restricted`) or a quarantined version (`extension_quarantined`) is refused and submits nothing.
  - Other store failures are `extension_approval_store`.
- **Decision.** Only the owner decides, through the [approval inbox and decision routes](product-api-contracts.md) of a service started with `--api-write`. The CLI has no command that approves or denies.
- **Refusals.** `review`, `activate` and `load` return the extension contract labels unchanged, including `extension_approval_*`, `extension_permission_unreviewed`, `extension_scope_restricted` and `extension_not_active`. An extension of another project is `extension_not_found`, like an unknown one. Some refusals add a `refusal` row to the extension audit as defined there; no install, review, activation or approval row changes.
- **Emergency stop.** The extension APIs do not read the emergency-stop state. All commands, including `activate` and `load`, keep working during an active stop. Unlike the [ADR 0041](../adr/0041-wp05-emergency-stop.md) watermark, which rejects authority created at or before the latest activation, extension verification never applies it: an approval created before a stop stays usable for `activate` during and after the stop, until it expires.
- **Known limits.** `review` and `activate` accept an approval without expiry that other host code created; only `request-approval` enforces one. An approval binds identity, version, install scope, permission digest and activation scope, not the package integrity digest. A failed approval store read is reported as `extension_approval_missing`, and an approval of another project as `extension_approval_denied`.
- **Procedure and evidence.** Follow the [local skill management runbook](../runbooks/extension-management.md). The owner's manual run is open.
- **Not included.** The runner does not use active skills in model requests. Global installs, workers, MCP servers, hooks, lockfiles and Git or registry sources have no command.
