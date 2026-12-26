# Local skill management runbook

Install, review, activate, load and disable a local skill on a running service. Command reference: [runner contract](../contracts/runner-operator-contracts.md#operator-extension-commands); decisions: [ADR 0154](../adr/0154-wp09-operator-extension-commands.md).

**Evidence boundary.** Real-process tests over loopback cover this flow (`crates/impkeeper-cli/tests/extension_command.rs`). The owner's manual run is open. An active skill is available to the operator through `load`; the runner does not add it to model requests.

## 1. Prerequisites

- A service started with `--api-write` ([demo runbook, section 3](mvp-demo.md#3-start-stop-and-restart-the-headless-service)) and an enrolled owner session with the variables `BASE`, `ORIGIN`, `COOKIE` and `CSRF` ([section 4](mvp-demo.md#4-submit-the-task-in-project-a-with-a-required-goal-and-show-progress-live)).
- `$DB` is the `--db` file of that service. The commands refuse a missing database and never migrate one; start the service once first.
- A skill directory with a `SKILL.md`, and a manifest that you wrote or checked yourself ([adapter rules](../contracts/extension-contracts.md#published-skill-adapter-rules-host-side-manual)). `fixtures/extensions/local_skill` is a synthetic example.

```bash
BIN=target/debug/impkeeper
DB="$DEMO/service.sqlite"
SKILL="--extension release-notes --extension-version 1.0.0"
```

## 2. Install disabled and inspect

```bash
"$BIN" extension install --db "$DB" --project project-a --actor operator \
  --package-dir fixtures/extensions/local_skill/package \
  --manifest fixtures/extensions/local_skill/manifest.json
"$BIN" extension inspect --db "$DB" --project project-a $SKILL
```

`state` is `installed_disabled`. Before you continue, read `permissions`, `credentials`, `tools` and `files` in the `inspect` output. Installing grants nothing and runs nothing. `load` answers `error: extension_not_active` until step 4 is complete.

## 3. Request and decide the approvals

```bash
"$BIN" extension request-approval --db "$DB" --project project-a $SKILL --operation review
"$BIN" extension request-approval --db "$DB" --project project-a $SKILL --operation activate
```

Each call prints an `approval_id` and a `scope_hash`. A request, and the approval you give it, expires after 900 seconds; `--expires-in-seconds` accepts 60 to 3600. Verification does not consume an approval, so choose the shortest time that is practical.

Decide each request in the service inbox. Compare the scope hash with the command output first:

```bash
curl -sS -H "Cookie: $COOKIE" "$BASE/api/v1/projects/project-a/approvals"

curl -sS -X POST "$BASE/api/v1/projects/project-a/approvals/<approval_id>/decision" \
  -H "Cookie: $COOKIE" -H "Origin: $ORIGIN" \
  -H "X-CSRF-Token: $CSRF" -H "Content-Type: application/json" \
  -d '{"decision":"approve","expected_scope_hash":"<scope_hash>"}'
```

No re-authentication is needed. The CLI cannot approve or deny. A version revoked for the project is already refused at `review` and `request-approval` with `extension_scope_restricted: this extension version is revoked`.

## 4. Review, activate and load

```bash
"$BIN" extension review --db "$DB" --project project-a $SKILL --actor operator --approval <review_approval_id>
"$BIN" extension activate --db "$DB" --project project-a $SKILL --actor operator --approval <activation_approval_id>
"$BIN" extension list --db "$DB" --project project-a
"$BIN" extension load --db "$DB" --project project-a $SKILL --actor operator
```

`list` shows `availability` `active`. Only `load` prints the instructions; each load is recorded in the extension audit without the text.

## 5. Disable or revoke

```bash
"$BIN" extension deactivate --db "$DB" --project project-a $SKILL --actor operator
"$BIN" extension revoke --db "$DB" --project project-a $SKILL --actor operator
```

- `deactivate` withdraws the activation. A new activation needs an approval that is still valid.
- `revoke` is permanent for this installed version in this project. No command undoes it, and an activation approval that is still valid no longer helps.
- An active emergency stop does not block these commands, `activate` and `load` included. An activation approval created before the stop also stays usable during and after it, until it expires (the ADR 0041 watermark is not applied). To disable a skill during an incident, revoke it.

## 6. Refusals

| Label | Meaning |
|---|---|
| `extension_database`, `extension_schema` | The database is missing, not a regular file, or not at the current schema |
| `extension_database_busy`, `extension_approval_store` | Another writer held the database for more than five seconds, or the approval store is unavailable; retry |
| `extension_integrity_conflict` | The package differs from the one installed under this id and version; publish it under a new version |
| `extension_package_entry` | The package contains a symlink or a special file |
| `extension_approval_pending`, `extension_approval_denied`, `extension_approval_expired` | Decide the request, or submit a new one |
| `extension_approval_mismatch` | The approval belongs to another operation or package |
| `extension_scope_restricted` | The project revoked this version |
