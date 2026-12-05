# The audit log: credentials, commands and recovery

<!-- SPDX-License-Identifier: CC-BY-4.0 -->
<!-- Copyright 2026 The Witan Authors -->

The audit log records what admins, people, agents and the system did to the brain: who did what, to which version or scope, when. It is a chain: every record carries a MAC over its own fields and the MAC of the record before it, so a record that is changed, removed or inserted shows up when the log is checked. This page says who can write to the log, which commands exist, and the one way back when the log, its floor or its start marker is damaged or removed. The rules are in `spec/audit-log.md`.

## Who can write to the log (REQ-AUD-024)

Two database roles serve requests, and both are named here so you can check them against your own database grants:

| Role | Where | Rights on the audit log |
|---|---|---|
| `witan_app` | the item store (`audit_records`) | `SELECT` and `INSERT`, nothing else: no `UPDATE`, `DELETE`, `TRUNCATE`, `ALTER`, `DROP` or ownership. The server appends records and reads the log for the check before each append, the start gate and the admin view. A row inserted with a wrong MAC is found when the log is checked; the insert does not refuse it. |
| `witan_app` | the keyring (`audit_epochs`, `audit_start_marker`, `audit_chain_floor`) | `SELECT` on the three tables, and `EXECUTE` on one function that can only raise the chain floor. It cannot insert, update or delete in them, so it cannot create or lower the floor or write the start marker. |
| `witan_indexer` | the item store | nothing on the audit log. |
| `witan_keyring_indexer` | the keyring | nothing on the audit log. |

The owner credentials (the database role that runs migrations) write the start marker, start the log and restore it. They are used by `witan setup`, `witan audit finish-setup` and `witan restore` only, never by the server while it serves.

## What setup does

First-run setup writes the org key, the first audit key epoch and a start marker in one keyring transaction. It then appends `audit.start` as record 1 and replaces the marker with the chain floor at record 1. The floor is the position and MAC of a record the log is known to contain, with a tag only the org key can make. The server raises the floor after each committed record and checks, before every append, that the log still holds the record the floor names.

Setup creates the first admin only after the floor is written, and in the same transaction as its audit record: `account.create`, by the local operator (the host user running the command), naming the new person and the role `admin`. The floor is then raised to that record like after any other. Before it writes anything, setup checks that no user exists, and that the item store holds no audit record, user, organisation record or sealed data without an org key in the keyring (see below).

If setup stops after the floor and before the first admin, run `witan setup` again: it creates the admin and its record and nothing else (no marker, no org key, no new floor). It does so only when the keyring holds the org key and a floor at record 1 whose tag verifies and no start marker, the log verifies and holds `audit.start` alone, and the whole item store (not only what a row-level policy shows) holds no account of any kind (user, agent) and no sealed data. In every other case it refuses and changes nothing. Where the log holds more than `audit.start`, or the item store holds sealed data but no account, the message names `witan restore` as the way back.

The server never creates an org key, a start marker, a floor or `audit.start` while it serves.

**A lost keyring.** If the keyring holds no org key but the item store holds any audit record, user, organisation record or sealed version, or the keyring holds other keys, the server does not report "setup pending". It refuses to start with a message that names `witan restore`, writes an integrity alert (`keyring`, `org_key_lost`), and creates nothing. `witan setup` refuses the same way, and does not reuse the organisation record's ID. `witan audit finish-setup` also refuses once an account or sealed data exists, or when the keyring and the item store name different organisations.

## Commands

| Command | What it does |
|---|---|
| `witan setup` | creates the org key, starts the audit log and creates the first admin (with its `account.create` record). Run it once; run it again only to finish a setup that stopped between the floor and the admin. |
| `witan audit finish-setup` | finishes a setup that stopped part-way. It acts only when the keyring holds a start marker whose tag verifies and no chain floor, and the log is empty or holds `audit.start` alone, and no account or sealed data exists. In every other case it refuses, changes nothing, says which condition failed, and names `witan restore`. |
| `witan audit verify [--json] [--expect-head <file>]...` | reads the whole log and checks the chain (REQ-AUD-040). It only reads. It prints the number of records checked and the newest record's position and MAC, or the first record where a check fails, by `seq`, with the reason. `--json` prints a `VerifyResult` of `schemas/audit-log.schema.json`. Each `--expect-head` file is a chain head you kept earlier (see below). |
| `witan audit head [--json]` | prints the current chain head (`org_id`, `seq`, `epoch`, `mac`, `time`; with `--json` a `ChainHead` of the schema). It prints a head only when the whole chain verifies; otherwise it prints what `verify` prints and exits with the same status, so you never keep the head of a log that was already cut. |
| `witan restore --backup-time <RFC 3339>` | the documented restore procedure, below. It runs with the owner credentials, with the server stopped. |
| `witan audit export [--from <seq>] [--to <seq>] [--open-details]` | writes the records of the log, or of a `seq` range, as JSON Lines on standard output: one `AuditRecord` of `schemas/audit-log.schema.json` per line, in `seq` order. It checks the whole chain first, whatever the range, and writes the `VerifyResult` as the last line of standard error. It still writes every record it can read, and exits with a failure status unless the chain is intact. A sealed detail is written sealed (`detail_sealed`, the stored bytes in base64url) unless you ask for `--open-details`; a detail that cannot be opened is written as `"detail_error": "open_failed"` and raises an integrity alert, and the status is 1 even when the chain is intact. The records hold no content, only handles, IDs and counts. |

The commands are run as `node dist/cli/setup.js`, `node dist/cli/audit.js` and `node dist/cli/restore.js` in the container. `witan audit` accepts no other command and no other option.

**The actor of a command run on the host.** A record of `witan restore` (and of any later command that writes a record) names its actor as `local_operator` and, in this build, the operating system user that ran it (open item OI-34, value A). It is read from the system's user database, never from an environment variable such as `USER` or `SUDO_USER`, so it says who the operating system says ran the command, which is not proof of a person. If the system cannot name the user the command refuses and writes nothing. When OI-34 is ruled the value changes in one place and this paragraph with it.

Exit statuses of `witan audit`: 0 done or intact, 1 refused or failed, 2 the chain is broken, 3 verification could not run (the key service is not serving: the key file is missing or does not belong to this brain), 64 wrong arguments.

## Verifying the log, and keeping heads

Right after setup, run `witan audit head --json`, save the output outside the deployment (another machine, a password manager, a ticket), and do it again now and then. It is the one check that does not depend on anything stored in the deployment.

`verify` and `head` print nothing of any record except `seq` values, reasons, counts and the head. The head holds no record content, so you may keep it anywhere: run `witan audit head --json > head-2026-12-05.json` now and then, and keep the files outside the deployment. A later `witan audit verify --expect-head head-2026-12-05.json` tells you whether the log still holds that record. This is how you notice that the newest records were removed by someone who could also move the chain floor back (REQ-AUD-045):

- the head is found: the log holds that record;
- not found, "explained by the restore at seq N": you restored a backup that is older than the head, and the log says so in a `deployment.restore` record;
- not found with nothing to explain it: `verify` reports the chain `broken`, reason `kept_head_missing`, at the head's `seq`, even when every other check passes.

The server also verifies the whole chain on its own: when it starts, when it picks up the keys that setup created, and about once a day. A broken chain raises an integrity alert that names the first broken `seq` and the reason and nothing else, and writes one log line. This is a second line behind the check before every append.


## If the audit log is damaged or removed

The server checks the log when it starts, when it picks up a key that setup created, every hour, and before every append. If the floor is missing or its tag does not verify, the log is empty, record 1 is not `audit.start`, or the record the floor names is missing or changed, the server **fails closed**: every audited action fails with `unavailable` and nothing is appended. Reading, searching and writing notes continue. The server writes one integrity alert (a position and a reason, no content) and one log line. The check before an append also reads record 1: a log that does not start with a valid `audit.start` of this deployment fails closed as `missing_start` at 1, whatever the floor says. A failure **sticks in the running server**: it refuses every append and raises no floor until its own hourly check (or a restart) finds the log whole again, so a log that is put back for a moment does not let a record through in between.

There is **one way back**: restore the item store and the keyring from a backup that belong together with `witan restore`, or start a new deployment. `witan audit finish-setup` does not help: it finishes an interrupted setup and refuses when a floor, a log or no marker is found, so nobody can start a new log over an old brain without it showing.

The only exception is the log line that says the log "was not started completely". That means setup stopped before the floor was written, and the start marker is still there. Run `witan audit finish-setup`.

## Restoring a backup: `witan restore`

`witan restore --backup-time <RFC 3339>` is the documented restore procedure (REQ-CRYPT-062, REQ-AUD-063). Restore the item store and the keyring first (the keyring backup no older than the item store backup), stop the server, then run `node dist/cli/restore.js --backup-time 2026-12-03T09:00:00Z` with the owner credentials. It refuses, and changes nothing, while a server is running (every running server holds a shared lock on the item store for its life, which the command cannot take, idle or not), while a session of a serving role (`witan_app`, `witan_indexer`) is connected, while the operating system cannot name the user running it, and while the restored log holds no record or was written under a later audit epoch than the keyring holds. It holds its own exclusive lock for its whole run, so a server that starts meanwhile waits. In this order it:

0. starts the write pause (the resume time is the longer of the one stored and now plus the observation window, never earlier) and empties the read log store, whole storage files and never row by row, creating the store if it is missing. The pause comes first: a stop between the two leaves writes paused and the markers unequal, so the next start pauses again and a rerun empties the store;
1. verifies the restored chain and prints the result. The floor's tag is checked and a floor that does not verify is reported as `floor_invalid` (and counted as 0 below); the floor's value is not compared, because the restored keyring can be newer than the restored item store. A broken chain raises the integrity alert and the restore still goes on;
2. appends a `deployment.restore` record (actor kind `local_operator`, `backup_time`, and the counts `restored_head_seq` and `floor_seq_before`) chained to the head of the restored log, in one item-store transaction. The record is written even when nothing was lost: the command cannot tell;
3. then sets the chain floor to that record, in one keyring write. This is the only code that lowers the floor.

If the command stops between 2 and 3, the record still marks the restore. When the restored keyring is newer than the restored log, the floor names a record the log does not hold and the server fails closed; run `witan restore` again, which appends a further record and sets the floor to it. When the keyring is as old as the item store, the server serves and the next append raises the floor past the record. A server that starts over a restored item store without this command (a pause it started because a restore cannot be ruled out) never writes `deployment.restore` and never lowers the floor; the chain check at that start reports `below_floor`.

Exit statuses: 0 done, 1 refused, 2 done but the restored chain is broken, 3 done but the restored chain could not be verified (the key service is not serving), 64 wrong arguments.

**This command does not complete a restore.** It does not replay the erasure log (REQ-SEC-042), does not apply REQ-CRYPT-115 to the brain token signing keys, does not rebuild the search projection, and does not read the observation window in force before the item store was overwritten (REQ-SEC-071 item 5). It prints these as not done and never says the restore is complete. It also cannot yet announce the restore to every admin: no notice channel exists in this build, the command says so, and until it does an admin must be told by other means.

## Changing the observation window

The observation window W (8 hours by default, 1 to 24 hours) is set at setup and afterwards changed only by an admin who signed in with a second factor in the last 10 minutes; the age and the admin status are checked again inside the action's own transaction, and a raise that is not committed together with its `setting.observation_window` record is refused by the database at commit. This build can only **raise** it, to at most 24 hours (86400 seconds). A change is one audited action: the setting changes and `setting.observation_window` is written with `old` and `new` (decimal seconds) in the same transaction, so either both happen or neither does. A write pause in force is lengthened by the same amount, so it ends at its start plus the raised window; nothing ever shortens it. Lowering the window, which waits for a delay, is not built yet: a lowering is refused with `window_lowering_not_built` and nothing is written. The server's database role has no right to update the setting directly; it can only call the one function that raises it, which refuses a lowering and a value above 24 hours itself.

## Actions that must finish, and changes outside the item store

An action whose first record is committed and whose later steps must still run (a personal-data erasure, a version delete) is marked **in progress** in the same transaction as its first record. The server resumes every action in progress from its first unfinished step when it starts, before it serves a request, again when it picks up a key, and every hour while the key service is serving. Every step is idempotent, and a step that fails keeps its row for the next try. A log line names the action ID and the kind, and nothing else. No `action.failed` record is written for these actions: they are completed, not abandoned.

While a personal-data erasure is in progress, the person cannot sign in and every token they hold stops working: the directory reads them as disabled, whatever their account status says. A row counts only when its first audit record (`person.erase` with the same action ID) exists, and a row only moves forward (its step never goes back, a completed row never runs again), so a row written by hand cannot lock anyone out or run an erasure again. The block is kept in one place, by the directory wrapper, and never changes the account status, so re-enabling the account, a recovery code or an administrator cannot lift it. It ends when the erasure is marked complete.

A change outside the item store (a signing key rotation or revocation) commits its audit record first, in its own transaction. If the change was made and only its second record could not be written, the caller gets an error that carries the action ID and the result, and the retry passes both back: it appends the missing record under the same action ID and does not make the change again. If the change then fails and the log can still be written, the server appends an `action.failed` record with the same action ID before it reports the failure. The key lifecycle log entry of the change carries the same action ID. A record of such an action with no key lifecycle log entry and no `action.failed` record means the change did not complete, for example because the server stopped between the two.

## The admin audit view

The data layer of the admin page (the page itself comes later) shows the log to admins only, and only what that admin may read. Every page checks again that the viewer is an active admin, so a demotion or a disabled account gives an empty page on the next request.

An **entry** is all the records that share one action ID. The view shows the time of the entry's first record, each distinct action once (however many records carried it), the references the viewer may read, and the actors. It never shows a record's position in the log, the number of records of an entry, or anything per record. A version or scope the viewer may not read is left out, and one marker ("versions or scopes you cannot see") stands for all of them, whatever their number, IDs or roles. An entry that names anything hidden shows no counts and no `status` of a `version.restore`; the `versions_to_delete` count of an erasure is never shown. Whether a version or scope is readable is decided for this page and this viewer from the decision point, the viewer being the only subject, so a person removed from a group stops seeing its references at once, and a person added later sees them. A withheld, erased or deleted version is hidden from everyone.

Paging is by entry, in order of the time of its first record, then the action ID. The cursor is sealed, bound to the viewer, holds a time and an action ID, and expires after 15 minutes.
