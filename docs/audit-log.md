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

The owner credentials (the database role that runs migrations) write the start marker, start the log and restore it. They are used by `witan setup`, `witan audit finish-setup` and `witan restore` only, never by the server while it serves.

## What setup does

First-run setup writes the org key, the first audit key epoch and a start marker in one keyring transaction. It then appends `audit.start` as record 1 and replaces the marker with the chain floor at record 1. The floor is the position and MAC of a record the log is known to contain, with a tag only the org key can make. The server raises the floor after each committed record and checks, before every append, that the log still holds the record the floor names.

The server never creates an org key, a start marker, a floor or `audit.start` while it serves.

## Commands

| Command | What it does |
|---|---|
| `witan setup` | creates the first admin, the org key, and starts the audit log. Run it once. |
| `witan audit finish-setup` | finishes a setup that stopped part-way. It acts only when the keyring holds a start marker whose tag verifies and no chain floor, and the log is empty or holds `audit.start` alone. In every other case it refuses and changes nothing, and says which condition failed. |

Both are run as `node dist/cli/setup.js` and `node dist/cli/audit.js` in the container. `witan audit` accepts no other command and no option.

## If the audit log is damaged or removed

The server checks the log when it starts, when it picks up a key that setup created, every hour, and before every append. If the floor is missing or its tag does not verify, the log is empty, record 1 is not `audit.start`, or the record the floor names is missing or changed, the server **fails closed**: every audited action fails with `unavailable` and nothing is appended. Reading, searching and writing notes continue. The server writes one integrity alert (a position and a reason, no content) and one log line.

There is **one way back**: restore the item store and the keyring from a backup that belong together with `witan restore`, or start a new deployment. `witan audit finish-setup` does not help: it finishes an interrupted setup and refuses when a floor, a log or no marker is found, so nobody can start a new log over an old brain without it showing.

The only exception is the log line that says the log "was not started completely". That means setup stopped before the floor was written, and the start marker is still there. Run `witan audit finish-setup`.
