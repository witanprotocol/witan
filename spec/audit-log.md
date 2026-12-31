# Audit log

Requirement prefix: `REQ-AUD-`. Test cases: `TC-AUD-`. Schema: `schemas/audit-log.schema.json`.

Status: draft, 2026-12-04 (BP-27), revised the same day after its review round: the rulings on `spec/open-issues.md` OI-29 to OI-33 are applied; the chain floor carries a tag and the serving credentials can only raise it; a kept head the log no longer holds reports the chain broken; the audit view shows no hidden ID, number or count; an erasure or a version delete that stops part-way is resumed; no record carries a free-text reason; password sign-in disables are recorded; TC-AUD-006 and 007 are added. Revised 2026-12-05 after its second review round: only the local operator starts the log and creates the chain floor, and a server that finds no floor, an empty log or no `audit.start` fails closed; the audit view shows no `seq` or record count; the reason list is closed; TC-CRYPT-013 runs (b) and (l) gate the first server that writes a sealed detail. Revised again 2026-12-05 after its third review: setup first writes a tagged start marker, and the setup CLI command that finishes a stopped setup refuses and changes nothing unless that marker is present and no chain floor exists. Revised again 2026-12-05 after the review of the build plan: first-run setup writes the start marker in the keyring write that creates the org key, the server never creates an org key when it starts to serve, and an upgrade step that starts the log is allowed only on authenticated evidence that the log was never started, so a removed log comes back only by a restore; every append first checks that the log still holds the floor's record; a restore writes its record before it sets the floor; a kept head never hides a chain failure at its own `seq`; the floor and marker tags have known-answer vectors; a split action's references and counts are laid out one way. Its second review adds that any command writing a start marker to a keyring that already holds an org key is an upgrade step, how an append behaves under snapshot isolation, and the `action_id` on the key lifecycle log entry. The review of its build adds that the setup CLI command that finishes a stopped setup refuses once the item store holds a user or sealed data, that first-run setup writes no user, org record or sealed data before the chain floor exists, and, under the ruling on OI-35, that first-run setup run again creates a missing first admin with an `account.create` record (TC-AUD-008). After the merge of the slice 2b follow-ups, a source steward's rejection of a declassification is recorded as `version.declassify_reject` (REQ-AUD-071, TC-AUD-004), and the traceability table lists the REQ-AUD-071 actions. Under the owner's rulings of 2026-12-05, a record of a local operator has no `actor` (OI-34; REQ-AUD-010, the schema and the revocation example), and `factor.reset` is written by the local operator command of REQ-SEC-079 with a reason from a new reason list (OI-25; REQ-AUD-070, TC-AUD-004); the revocation example has its own known-answer vector (REQ-AUD-030). Slice 2c (BP-33, rulings of 2026-12-05) adds the actions `account.password_change` (`spec/open-issues.md` OI-36) and `deployment.upgrade` (`crypto/key-management.md` REQ-CRYPT-129) to REQ-AUD-070, and has first-run setup run again count built-in lookup entries in the keyring as accounts (REQ-AUD-025); its review round closes the list of `step` values, writes no record for a refused upgrade, and states that the upgrade's per-account seals are not effects under REQ-AUD-020. Revised 2026-12-06 for the slice 3 admin page (BP-39): a reference type `group` and the actor of the setup page (REQ-AUD-010), the split constant (REQ-AUD-010), no setup code in a record (REQ-AUD-011), kept heads and the head download on the admin page (REQ-AUD-041 item 2), paging by entries, filters, names shown at render and the check result in the audit view (REQ-AUD-051), account creation by an admin, the setup code, the reset reason of an admin (REQ-AUD-070), and a row for every state-changing admin page action (REQ-AUD-071). Its review round (PR #41 round 1) and the ruling on OI-37 add the attribute `change` to `agent.status`, so that an unblock, a block and a reset can be told from an approval (REQ-AUD-071), state that the marker rule does not apply to the scope references of access configuration entries (REQ-AUD-051 item 4), and make `reason` required on `signing_key.rotate` for an admin as for the local operator (REQ-AUD-070). Revised 2026-12-09 after the review of the slice 3 build plan: an informative note that a setup completion ends a disable of password sign-in without an `account.password_reenable` record. Revised 2026-12-09 after the slice 3 review recheck: when an entry that mixes in records of other actions counts as an access configuration entry (REQ-AUD-051 item 4). Revised 2026-12-11 (decisions #315 and #316, alpha.2): the attribute `self` on `version.approve` and `version.declassify` (REQ-WRT-014), an approval of an agent records only the net grants (REQ-AUD-071), the action `client.register` (REQ-AUD-070, REQ-PRIN-035) and TC-AUD-009. Revised 2026-12-30 (BRAIN-PAGE): the action `version.set_aside`, and the audit view hides the version of a declassification or a setting aside whose source scope the admin may not read, and shows no version, scope or cause of a system reject (REQ-AUD-051); the action `read_audit.read` (REQ-AUD-070). Revised 2026-12-31 (decision #380): what `grants_removed` counts (REQ-AUD-071). No requirement here is provisional.

## Purpose

Many requirements of this specification say that an action is "recorded in the audit log": deletes, restores, rollbacks and erasures (REQ-SEC-047), the system reject (REQ-WRT-041), changes to an account's email address and display name (REQ-PRIN-024, REQ-PRIN-026), disabling and re-enabling password sign-in (REQ-SEC-062), signing key rotation and revocation (REQ-SEC-067, REQ-CRYPT-114), changes of the observation window (REQ-SEC-072), and the binding, removal, reset, disable and recovery of second factors (REQ-SEC-075 to REQ-SEC-077). This section defines that log once, so that every one of them is met the same way:

- which actions are recorded, under which name, and what each record holds (sections 1, 2 and 8);
- that an action and its record take effect together or not at all (section 3);
- how the records are chained, so that a change, a removal or an insertion made outside the server is detected (section 4);
- how the chain is verified and how records are read, before and after the admin page exists (sections 5 and 6);
- how the log behaves under retention, erasure, backup and restore (section 7).

The audit log is not visible to MCP clients. Conformance is judged at the interfaces this section names: the setup CLI, the admin page where the server offers one, and, in a test build, the conformance inspection hook (REQ-CORE-005).

The keys are defined in `spec/security/crypto/key-management.md`: the audit key of each epoch and its MAC and seal subkeys (REQ-CRYPT-071, section 4.1), and the archive of earlier epoch keys (REQ-CRYPT-042). This section uses them and adds nothing to the key hierarchy.

## Builds on

| Need | Standard | What this section adds |
|---|---|---|
| Record integrity | HMAC-SHA-256 (RFC 2104) under HKDF subkeys (RFC 5869), as REQ-CRYPT-020 and REQ-CRYPT-071 already require | The exact MAC input, the genesis value and the chain rule (REQ-AUD-030) |
| Detecting removal of the newest records | The tree head of Certificate Transparency 2.0 (RFC 9162 sections 4.9 and 4.10): a log publishes its size and head, and anyone holding an earlier head can check that a later log still contains it | A chain head (sequence number, epoch and MAC) that the operator can keep outside the deployment and check later (REQ-AUD-044, REQ-AUD-045). No Merkle tree: the log is small and is always verified in full, so inclusion and consistency proofs are not needed |
| Encoding | The length-prefixed encoding `lp` of REQ-CRYPT-121, used for every AAD and MAC input in this specification | Nothing |
| Correlation with traces | W3C Trace Context (Recommendation, 23 November 2021), the `trace-id` of the `traceparent` that OpenTelemetry carries in MCP `_meta` | An optional `trace_id` field (REQ-AUD-012) |
| Mapping to a provenance model | W3C PROV-O | An informative mapping (section 9) |
| Data shapes | JSON Schema 2020-12 | The exported record, the chain head and the verification result (`schemas/audit-log.schema.json`) |

Considered and not used: the audit event formats DMTF CADF (DSP0262) and OCSF are broad interchange formats whose records carry free-text and identity fields this log must not hold (REQ-AUD-011), and neither defines a chain. A server MAY map exported records to either. A JSON canonical form (RFC 8785) was considered for the MAC input; the `lp` encoding is used instead because every other MAC and AAD in this specification uses it and it has no number or string canonicalisation rules to get wrong.

New here, because no existing standard covers it: the action vocabulary (section 8), the rule that an action and its record commit together (REQ-AUD-020), and the content rules that keep the log free of anything an erasure must reach (REQ-AUD-011).

## Terms

- **Record**: one entry of the audit log.
- **Chain**: the sequence of records ordered by sequence number, each carrying a MAC over its own fields and the MAC of the record before it.
- **Chain head**: the sequence number, epoch, MAC and time of the newest record.
- **Audited action**: an action that a requirement of this specification says is recorded in the audit log. Section 8 lists them.
- **Serving credentials**: the storage credentials the server uses while it serves requests (for the reference server, the `witan_app` database role).
- **Local operator**: a person who runs a local command of the deployment on its host or in its container, authenticated by host access (REQ-SEC-062 item 4, REQ-SEC-067 item 1).
- **Provider staff**: a member of the staff of the party that operates the deployment for its customer, acting through a single-purpose tool (`spec/security/crypto/operator-access.md`, REQ-CRYPT-110, REQ-CRYPT-116).

## 1. What is recorded

**REQ-AUD-001.** For every audited action that takes effect, the server MUST write records as section 8 states for that action: with the action name, actor kinds, references, attributes, counts and detail keys that its row gives. An action that is refused, or that fails before it takes effect, MUST NOT be recorded as taken effect, except that a record written under REQ-AUD-021 or REQ-AUD-020 item 2 records an action as requested, and its outcome is shown by the key lifecycle log, a later record of the action, or an `action.failed` record, or, for `token.issue`, the key provider's log of `sign` calls (REQ-CRYPT-103). Section 8 lists every requirement of this specification that requires an audit record, and the action name that meets it.

**REQ-AUD-002.** An MCP tool, extension method, MCP resource, tool result or error message MUST NOT carry an audit record or any field of one. Audit records are read only through the interfaces of section 6.

## 2. Record format

**REQ-AUD-010.** Every record MUST hold the fields below, and no others. The class is the data class of REQ-CRYPT-013. Absent optional fields are empty.

| Field | Class | Content |
|---|---|---|
| `org_id` | M | The deployment's org ID (REQ-CORE-006). |
| `seq` | M | Sequence number: 1 for the first record of the log, and one more than the record before for every later record. Unique within the log. |
| `epoch` | M | The audit key epoch whose subkeys made this record's MAC and sealed its detail (REQ-CRYPT-071). |
| `time` | M | The server's time when the record was appended, in UTC, as text in exactly the form `YYYY-MM-DDTHH:MM:SS.sssZ` (RFC 3339 with three fractional digits). |
| `action_id` | M | A random ID (REQ-CRYPT-015) shared by every record written for one action, including records of steps the action caused (for example the system rejects a delete causes, REQ-WRT-041). |
| `actor_kind` | M | One of `person`, `local_operator`, `provider_staff`, `system`. |
| `actor` | M | For `person`, the person handle of the human on whose authority the action happened (REQ-CRYPT-050). For `provider_staff`, an opaque identifier of the staff member in the provider's operations log (REQ-CRYPT-110), never an email address or name (REQ-AUD-011). Empty for `local_operator` and for `system`: a record of a local operator shows only that a local operator acted (`spec/open-issues.md` OI-34, ruled for option B). |
| `agent` | M | The client ID of the agent (REQ-PRIN-010) when the action came through an MCP access token; otherwise empty. |
| `action` | M | An action name from section 8. |
| `refs` | M | An ordered list of references, each a type, an ID and a role. Types: `person` (a person handle), `version`, `scope`, `group` (the random ID of a group of the built-in directory, or the identifier of a directory group the server maps), `agent` (a client ID), `signing_key` (a key ID), `factor` (a random server-side factor reference, REQ-CRYPT-111 item 9). Roles are the ones section 8 gives for the action, or empty. |
| `attrs` | M | A map from attribute keys to values. Keys and allowed values are fixed per action in section 8. A value is at most 128 characters from `A-Z a-z 0-9 . _ : + -`, and never free text. |
| `counts` | M | A map from count keys to unsigned integers. Keys are fixed per action in section 8. |
| `trace_id` | M | Optional. The `trace-id` of a valid W3C Trace Context `traceparent` that the request carried, as 32 lowercase hexadecimal characters; empty when the request carried none or an invalid one. |
| `detail` | S | Optional. The sealed detail of REQ-AUD-013, as stored (header, nonce, ciphertext and tag), or empty. |
| `mac` | M | The 32-byte MAC of REQ-AUD-030. |

A server MAY write one action's references over several records with the same `action_id`, `actor_kind`, `actor` and `action`, for example when a rollback names thousands of versions. Every record of a split MUST carry the action's required attributes with the same values. A reference whose entry in the Refs column of REQ-AUD-070 has no "+" or "*" MUST appear once, on the action's first record; "+" and "*" references are divided over the records in their stored order. A count is the sum of that key over the action's records, and MUST be written on the first record of the transaction that commits the part it counts (for an action committed in one transaction, its first record); `versions_to_delete` MUST appear only on the action's first record. The number of references at which a server splits MUST be a constant, which the server documents, and SHOULD be at least 500 (REQ-AUD-051). A server MAY store the fields in any layout, as long as it can rebuild exactly these values for the MAC and for export.

`actor_kind`, `actor` and `agent` MUST be taken from the verified access token or page session of the request (REQ-SEC-026), or, for a local command, set by the command itself (`actor_kind` `local_operator`, `actor` and `agent` empty), or, for the setup page of `spec/security/access-model.md` REQ-PRIN-029, from the account whose setup code the request verified (`actor_kind` `person`, `actor` that account's handle, `agent` empty); never from a request argument, MCP `clientInfo`, `_meta` or a header the caller sets. A local command MUST NOT record the operating system user it runs as, or any other name of the person at the host, in any field of a record.

**REQ-AUD-011.** A field of a record, class M or sealed, MUST NOT carry: item content, titles, labels or external citations; scope names, scope descriptions or group names; search query text; a display name, account name, email address, UPN, directory subject identifier or a hash of any of these; a password, password hash, TOTP secret, recovery code or its hash, setup code or its hash, WebAuthn credential ID, public key or user ID, or the name a holder gave a credential (REQ-CRYPT-111 item 9); an access token, refresh token, authorization code, session identifier or confirmation secret, or a hash of one (class X, REQ-CRYPT-013); key material of any kind; a reject reason (`spec/open-issues.md` OI-26) or any other free-text reason (REQ-AUD-013). The reason is the same for all of them: audit keys derive from the org key and do not follow a person key, so anything personal in a record outlives that person's erasure (REQ-CRYPT-117 item 3), and the log outlives every version it names. A token's `jti` and a signing key ID are identifiers, not token values or key material, and MAY appear where section 8 names them.

**REQ-AUD-012.** `trace_id` is optional. A server that records it MUST take it only from a `traceparent` it has validated as W3C Trace Context requires, and MUST NOT record any other part of the request's trace context, baggage or `_meta`. A server that does not need correlation SHOULD NOT record it (section 12, trace IDs).

**REQ-AUD-013.** Sealed detail. The only free text a record may hold is a provider request reference (`request_ref`), for the actions section 8 lists it for, and it MUST go only into `detail`. A page or command MUST NOT ask a human for any other free text that goes into an audit record: where a requirement asks for a reason, the human chooses it from the fixed list that section 8 gives for the action, and it is recorded as an attribute. The detail plaintext is a UTF-8 JSON object whose keys are the detail keys section 8 gives for the action and whose values are strings of at most 1000 characters. The server MUST seal it with AES-256-GCM under the audit seal subkey of the record's epoch (REQ-CRYPT-071), with a header as REQ-CRYPT-021 requires and the AAD of REQ-CRYPT-022, in the encoding of REQ-CRYPT-121 item 3: the format version, the org ID, the record type `audit_detail`, the record ID (the record's `action_id`, `/`, and `seq`, so that each record ID is unique for the life of the log although a `seq` is assigned again after a rollback or a restore), the field name `detail` and the key ID (the `epoch`). A detail moved to another record therefore fails to open. A record with no detail key filled has an empty `detail`. Where a tool asks provider staff for a request reference, it MUST say that the reference is kept in the audit log for as long as the log keeps the record (REQ-AUD-060) and must not name people or quote content.

## 3. Writing records

**REQ-AUD-020.** An action and its audit record commit together or not at all. An effect of an audited action MUST NOT be committed, in any store, before its record is committed. In particular:

1. Every record of an audited action MUST be appended in the same item-store transaction that commits the action's effect in the item store. If that transaction does not commit, no record of it may remain; if the record cannot be appended, the transaction MUST NOT commit.
2. Where an action commits its effects in more than one transaction or store, its first record MUST be appended in the first item-store transaction the action commits, and that transaction MUST commit before any effect of the action outside the item store. For a personal-data erasure that is the transaction that revokes the person's sessions (REQ-CRYPT-053 step 1), before the keyring step. Each later item-store transaction of the action that commits a part the earlier records do not name (for example the next batch of a rollback) MUST append the records for that part, with the action's one `action_id`. The records of an erasure's step 3 name every version it deletes, with the erasure's `action_id`.
3. An action whose first effect is outside the item store follows REQ-AUD-021.
4. The server MUST NOT report an audited action as complete until the transaction that carries its last record has committed.
5. An action whose first record is committed and whose later steps do not complete MUST either be completed by the server or be followed by an `action.failed` record with its `action_id`. A personal-data erasure and a version delete MUST be completed: the transaction that carries the first record MUST also mark the action in progress in the item store, and the server MUST resume every action in progress from its first unfinished step at startup, before it serves a request, and at least every hour while the key service is serving. Every step MUST be idempotent. A version delete commits its record and the `erased` state of the version in the item store before it destroys the data key in the keyring (REQ-CRYPT-054); a version whose state is `erased` is not served while its key still exists (REQ-ERA-004).

A wrap that a transition adds to the keyring before it commits the new state in the item store (REQ-CRYPT-032 item 3) is not an effect in this sense: the version's state is the one the item store holds, and an uncommitted transition's wrap is removed by the sweep. The per-account seals of the upgrade of `crypto/key-management.md` REQ-CRYPT-129 are not effects in this sense either (its item 7). REQ-WRT-041 and REQ-SEC-075 to REQ-SEC-077 rely on this requirement: the system reject, the factor changes and recovery have no other record, so an effect without its record would look like a change made outside the server.

**REQ-AUD-021.** Actions whose first effect is outside the item store. `signing_key.rotate`, `signing_key.revoke`, `signing_key.provider_disable` and `token.issue` (section 8) commit their effect only in the keyring or in a key provider. For each of them the server MUST commit the action's audit record in its own item-store transaction before it starts the change outside the item store, so that no such change takes effect without a record. If the change then fails and the server can still write, it MUST append an `action.failed` record with the same `action_id` before it reports the failure. Where the change returns an identifier the first record could not hold (the new version of a provider-held signing key), the server MUST append, after the change and before it reports success, a second record of the same action, with the same `action_id`, that carries it; this record need not follow the first one directly. The attributes of the first record describe the change as requested. `token.issue` follows the same order: its record is committed before the `sign` call (REQ-CRYPT-103 matches every `sign` to a record), and a failed `sign` needs no `action.failed` record. The key lifecycle log (REQ-CRYPT-072), written in the same keyring transaction as the change, remains the record of what the keyring holds; each entry it writes for the change MUST carry the action's `action_id`, and a record of this kind, other than `token.issue`, with no key lifecycle log entry carrying its `action_id` and no `action.failed` record points at a change that did not complete, for example because the server stopped. The same holds for the later steps of an action under REQ-AUD-020 item 2, which item 5 of that requirement completes.

**REQ-AUD-022.** Order and serialisation. The server MUST assign `seq` and take the previous record's MAC under a lock or another serialisation point held until the appending transaction commits or rolls back, so that concurrent actions never produce two records with the same `seq`, a gap, or a record whose MAC does not chain to the record with the previous `seq` (REQ-AUD-030). A rolled-back transaction leaves no gap: its `seq` is assigned again to the next record that commits. Where the server keeps a chain head apart from the records, in every appending transaction it SHOULD check that the chain head equals the `seq` and `mac` of the newest record, and on a mismatch MUST fail the append (REQ-AUD-023) and raise the integrity alert (REQ-AUD-043). Under snapshot isolation, the appending transaction's snapshot can be older than the serialisation point, so its read of the newest record can miss a record committed in between. The server MUST then read the chain floor before that snapshot is taken, so that the record the floor names is in the snapshot (the check of REQ-AUD-032 still runs after the serialisation point), MUST back the serialisation point with a unique constraint on `seq` or an equivalent check at commit, and MUST treat an append whose `seq` is already taken, or a serialisation failure, as a conflict that retries the action from its checks or fails it (REQ-AUD-023), never as a broken chain.

Informative: the reference server keeps one chain head row, holding the head's `seq`, epoch and MAC, and locks it with `SELECT ... FOR UPDATE` in every appending transaction; a unique constraint on `seq` backs up the lock. PostgreSQL requires `UPDATE` privilege on a table for `FOR UPDATE`, so the serving role holds `UPDATE` on that one row's table and only `INSERT` and `SELECT` on the records (REQ-AUD-024). Another design is equally acceptable: take a transaction-scoped advisory lock (`pg_advisory_xact_lock`) and read the last record by `seq`; it needs no `UPDATE` privilege and no head row, and so no `head_mismatch` check. A small business writes few records, so one serialisation point costs nothing measurable.

**REQ-AUD-023.** Fail closed. If the server cannot append a record, because the item store refuses the write or because the audit subkeys cannot be derived (the key service is not serving, REQ-CRYPT-034), every audited action MUST fail without effect. Through MCP the call returns `unavailable` and stores nothing, as REQ-AUTHZ-043 states for a write that fails after every check on what it names has passed; on a page the action shows an error and changes nothing. Whether an append fails MUST NOT depend on which or how many versions, scopes or persons the action names; a server that bounds the size of one record splits the references over several records (REQ-AUD-010). The server MUST NOT queue a record to append later, write it to another store, or perform the action without it. Where the audited action is a disable caused by a failed attempt (`factor.disable`, `account.password_disable`), the count of the attempt that reaches the cap, the disable and its record MUST commit in one transaction. If that transaction does not commit, the server MUST answer the attempt as a failed attempt (REQ-SEC-062 item 5) and MUST refuse every later attempt on that counter without checking it until a transaction that commits the disable and its record has committed.

**REQ-AUD-024.** Append only. The serving credentials MUST be able to append records and read them, and MUST NOT be able to change or delete a record, empty the log, or change the log's storage definition (for PostgreSQL: `INSERT` and `SELECT` on the records, and no `UPDATE`, `DELETE`, `TRUNCATE`, `ALTER`, `DROP` or ownership). Only the deployment's administrative storage credentials, used for setup and schema migrations, hold more, and the server MUST NOT use them to serve requests. The server's documentation MUST name the serving credentials and state their rights on the audit log, so that TC-AUD-003 can check them. A chain head kept apart from the records (REQ-AUD-022) MAY be changeable by the serving credentials; verification checks it against the records (REQ-AUD-040).

**REQ-AUD-025.** The first record. When the audit log is created, at first-run setup or by an upgrade step allowed below, the server MUST append, as `seq` 1, a record with action `audit.start`, once the org key is available and before it appends any other record or serves any request. A deployment that has served a request therefore never has an empty audit log, and verification reports an empty log as broken (REQ-AUD-040 item 1). Only the first-run setup, or an upgrade step allowed below, run by the local operator, appends `audit.start` and creates the chain floor (REQ-AUD-032) at it, before the server serves any request. Neither is ever done when the server starts to serve, or by the serving credentials. That step MUST first write to the keyring a start marker: the org ID and a tag, HMAC-SHA-256 under the audit MAC subkey of epoch 1 over `lp("witan/v1/audit-start-pending") || lp(org ID)`; first-run setup MUST write the marker, and the keyring's record of audit key epoch 1 (REQ-AUD-031), in the same keyring write that creates the org key, so that a keyring that holds an org key always holds a start marker or a chain floor; then append `audit.start`; then, in one keyring write, replace the marker with the chain floor at `seq` 1. The serving credentials MUST NOT be able to create the marker. For the same reason the server MUST NOT create an org key when it starts to serve; only first-run setup creates it (REQ-CRYPT-120 item 4). If that step stops part-way, the local operator finishes it with the setup CLI command that the server documents (which MAY be the same step run again). That command MUST act only when the keyring holds a start marker whose tag verifies and holds no chain floor and no recorded start, and the item store holds no user and no sealed data; otherwise it MUST refuse and change nothing. Its check of the item store MUST see the whole item store, as REQ-CRYPT-120 item 4 states. First-run setup MUST NOT write any user, the org record or any sealed data to the item store before it has replaced the marker with the chain floor, and creates the first admin (`spec/security/access-model.md` REQ-PRIN-017) only after that, so a setup that this command may finish holds no user and no sealed data. If first-run setup stops after it has replaced the marker with the chain floor and before it has created the first admin, the local operator creates that admin by running first-run setup again. It MUST then act only when the keyring holds an org key, a chain floor at `seq` 1 whose tag verifies and no start marker, the log verifies and holds `audit.start` alone, and the item store, seen whole as REQ-CRYPT-120 item 4 states, holds no account of any kind (user, agent or guest) and no sealed data, and the keyring holds no built-in lookup entry (`crypto/key-management.md` REQ-CRYPT-111 item 2). When it acts it MUST create the first admin, with its `account.create` record in the same transaction (REQ-AUD-020), and nothing else, and MUST NOT write a start marker or an org key, or create or replace the chain floor; after the commit it raises the floor to the `account.create` record as REQ-AUD-032 states. Otherwise it MUST refuse and change nothing; where the log holds more than `audit.start`, or the item store holds sealed data but no account, its messages MUST name a restore as the way back. A user or sealed data in the item store therefore shows a log that was started and later removed, together with its floor, with an earlier start marker put back; only a restore brings that log back, and the server's messages and documentation MUST then name a restore as the way back and MUST NOT tell the operator to run this command. When it acts, it appends `audit.start` if the log is empty, appends nothing if the log holds `audit.start` alone at `seq` 1 with a MAC that verifies (it MUST NOT append a second `audit.start`), and in every other case refuses and changes nothing; then it replaces the marker with the chain floor at `seq` 1. A server that, when it starts to serve or when it raises the floor, finds no chain floor, an empty log, or a log without `audit.start` at `seq` 1 MUST NOT append any record or create a floor, MUST raise the integrity alert of REQ-AUD-043, and MUST fail every audited action as REQ-AUD-023 states until the log is restored (REQ-AUD-063) or, where the keyring holds a start marker whose tag verifies and the item store holds no user and no sealed data, until the local operator runs that command.

A start marker MUST NOT be written other than in the keyring write that creates the org key or by an upgrade step allowed in this paragraph; any command that writes one to a keyring that already holds an org key, whatever its name, including first-run setup run again, is an upgrade step. An upgrade step that adds the audit log to a deployment whose org key already exists MUST act only where the keyring shows, by a value authenticated under a key that no storage credentials hold (for example a value bound in the AAD of the org key record, REQ-CRYPT-022), that this deployment's audit log was never started. The absence of a row, of a key lifecycle log entry, or of any other value the administrative storage credentials can delete is not such evidence, because removing the log together with its floor leaves exactly that absence. A server that cannot show it MUST NOT offer an upgrade step; a keyring that holds an org key and neither a start marker nor a chain floor then has no way back but a restore (REQ-AUD-063). For such a keyring, the server's messages and documentation MUST name a restore as the way back, and MUST NOT tell the operator to run first-run setup or any other command that starts the log, except an upgrade step allowed above where it may act.

Informative, known-answer vector for the start marker: with the audit MAC subkey and the org ID of the vector of REQ-AUD-030, the marker tag input is 66 bytes with SHA-256 `76b7ff5dceeed601aeb22a252e141490d7d2c69033e8f45e76da35b8568271c2`, and the tag is `0bfe1b9c021514c0a21760f1a29a77fbfb84725cc71ed62ce0a1ff3bb7753c95`.

## 4. The chain

**REQ-AUD-030.** Chain MAC. The `mac` of record n MUST be HMAC-SHA-256 (RFC 2104) under the audit MAC subkey of the record's `epoch` (REQ-CRYPT-071) over the concatenation of `lp` (REQ-CRYPT-121) of each of these values, in this order:

1. the label `witan/v1/audit-record`;
2. the record format version, `1`;
3. `org_id`;
4. `seq`, as decimal ASCII;
5. `epoch`, as decimal ASCII;
6. `time`, as the text of REQ-AUD-010;
7. `action_id`;
8. `actor_kind`;
9. `actor`;
10. `agent`;
11. `action`;
12. the references: the concatenation, in the stored order, of `lp(type) || lp(id) || lp(role)` for each reference;
13. the attributes: the concatenation of `lp(key) || lp(value)` for each attribute, ordered by key, comparing the keys' UTF-8 bytes;
14. the counts: the concatenation of `lp(key) || lp(value)` for each count, the value as decimal ASCII, ordered by key as for item 13;
15. `trace_id`;
16. `detail`, as the stored bytes;
17. the `mac` of the record with the previous `seq` or, for the record with `seq` 1, the **genesis value**: 32 bytes of zero.

Items 12 to 14 are each one value: `lp` is applied to the whole concatenation, so the input holds `lp(lp(type_1) || lp(id_1) || lp(role_1) || ...)`. Absent values are encoded as `lp` of the empty string. Two records that differ in any field therefore give different MAC inputs. The MAC binds the org ID, so a log copied from another deployment fails at its first record, and the genesis value needs no secret.

Informative, known-answer vector. For the record of `schemas/examples/audit-record.example.json` (`seq` 42, with `agent`, `trace_id` and `detail` empty), the audit MAC subkey made of the bytes 0 to 31 (`000102...1f`) and, as the previous MAC, `4a7d10c9e2b85f36a01e9c4d72b3f85e60c1d9a2b7e43f08c5d6a91b2e7f3c40` (the head at `seq` 41 in `schemas/examples/audit-verify.ok.example.json`), the MAC input is 375 bytes with SHA-256 `f3235ab6ed92e4f9a75aba8d8654c1a6eb7ace21c898a378fe802d18198dd137`, and the MAC is `0a34d20a897a4ce4c0b6b93d120e8a116f1af66caf9b482bfac50a6e38018359`, the `mac` that example carries. An implementation that leaves out the outer `lp` of items 12 to 14 gets `a0165dc99656192a6256dc22309fde1e4229571dfa234e66b1573d96984e30ff` instead. For the revocation example (`schemas/examples/audit-record.revoke.example.json`, `seq` 43, `actor`, `agent`, `trace_id` and `detail` empty), with the same subkey and the MAC above as the previous MAC, the MAC input is 410 bytes with SHA-256 `e54045babdf64fa5916433c81417a39c8d1fc5283d82b2dcf7eea1bc1a30a1cc`, and the MAC is `8c5b6c5550df319c00f0851ddc44a5848e226decf007c176b67c702b4186770b`; it checks the encoding of an absent `actor` and the order of attributes. The MAC values in the verification examples are placeholders.

**REQ-AUD-031.** Epochs. A new record MUST use the current audit key epoch: epoch 1 under org key version 1, and a new epoch at each org key rotation (REQ-CRYPT-042). The chain does not restart at an epoch change: the first record of epoch e + 1 chains to the MAC of the last record of epoch e, which was made under the earlier subkey. `epoch` MUST NOT decrease from one record to the next. The server MUST keep the audit key of every epoch whose records the log holds, as REQ-CRYPT-042 states, and MUST use an earlier epoch's key only to verify and to open details of that epoch, never to append. The keyring records the org key version of each epoch; the server derives an audit key only for the current epoch and takes earlier ones from the archive. An epoch above the current one is `unknown_epoch` (REQ-AUD-040 item 3).

**REQ-AUD-032.** Chain floor in the keyring. The keyring MUST hold a **chain floor**: the `seq` and `mac` of a record the log is known to contain, and a tag: HMAC-SHA-256 under the audit MAC subkey of that record's epoch over `lp("witan/v1/audit-floor") || lp(org ID) || lp(seq) || lp(mac)`, with `seq` as decimal ASCII and `mac` as its 32 bytes, not as hexadecimal text (REQ-CRYPT-121). Verification MUST check the tag before it uses the floor; a floor whose tag does not verify is reported as `floor_invalid` at the floor's `seq`. After each item-store transaction that appends records commits, the server MUST raise the floor to the newest record it appended, unless the floor is already at a higher `seq`; it MUST NOT lower the floor except as REQ-AUD-063 states for a restore. Before it appends a record, after it takes the serialisation point of REQ-AUD-022, the server MUST check that the chain floor is present, that its tag verifies, and that the log holds a record at the floor's `seq` with the floor's MAC. If any check fails, the server MUST NOT append, MUST NOT raise the floor, MUST raise the integrity alert of REQ-AUD-043 (`floor_invalid` or `below_floor`, at the `seq` that REQ-AUD-040 item 6 gives), and MUST fail every audited action as REQ-AUD-023 states until the log is restored (REQ-AUD-063), as REQ-AUD-025 states for a missing floor. The only appends exempt from this check are `audit.start` under REQ-AUD-025, written before any floor exists, and the `deployment.restore` record of the restore procedure, which then sets the floor (REQ-AUD-063). Without this check, a server that went on appending after its newest records were removed would raise the floor past the removal with a valid tag. The serving credentials MUST be able to raise the floor and MUST NOT be able to create it, lower it, remove it or set it to a lower `seq`; only the restore procedure of REQ-AUD-063, run with the deployment's administrative storage credentials, lowers it. A failure between the item-store commit and the keyring write leaves the floor behind the head, never ahead of it.

The floor detects removal of the newest records by a party without the org key who either cannot write the keyring, or can write it but holds no earlier floor value or start marker (REQ-AUD-025) with its tag (earlier values are in keyring backups kept up to the erasure bound, REQ-CRYPT-061, and can remain in the keyring database's old row versions and write-ahead log). It also detects an older item store loaded by hand without a matching keyring, which REQ-SEC-071 item 4 does not catch while the read log store is intact. It does not detect a party who holds an earlier floor value and can write both stores; only heads kept outside the deployment (REQ-AUD-045) detect that.

Informative, known-answer vector. With the audit MAC subkey, the org ID and the record of the vector of REQ-AUD-030 (`seq` 42, `mac` `0a34d20a897a4ce4c0b6b93d120e8a116f1af66caf9b482bfac50a6e38018359`), the floor tag input is 100 bytes with SHA-256 `f48d90732eaff0c855880d8ed2fe555fb96eefb0acadc3219a9aa23577ead922`, and the tag is `2425c0a2c3ac366590804e6e077514e3a20e89570e27edea1333dc34318a098e`. An implementation that writes the MAC as hexadecimal text gets `c2fc26b16125ae001a64de19bb99b3926f8b23ea6f8c1975eff36dad61684dc3`, and one that writes `seq` as an 8-byte integer gets `59b69ed6ee21fb100dbbca5300d647145344388f95496593bf3762cdbbf5722e`.

Informative: the reference server raises the floor through a function owned by another role that refuses a lower `seq` and refuses to act when no floor exists; the serving role holds `EXECUTE` on it and no `UPDATE` on the floor. In the reference install one database owner holds both the item store and the keyring, so there the protection rests on the tag and on the serving role being unable to lower the floor.

## 5. Verification

**REQ-AUD-040.** Verifying the chain. Verification MUST read every record of the log in `seq` order and MUST report the chain broken at the first record, by `seq`, where any of these checks fails, with the reason in brackets:

1. the first record has `seq` 1 and action `audit.start`, and the log is not empty (`missing_start`);
2. each record's `seq` is one more than the previous record's (`sequence_gap`), and no `seq` occurs twice (`sequence_duplicate`);
3. each record's `epoch` is not lower than the previous record's (`epoch_order`), and the server holds the audit key of that epoch (`unknown_epoch`);
4. each record's `org_id` is the deployment's org ID, and its MAC, recomputed under REQ-AUD-030 from the stored fields and the previous record's stored MAC, equals its stored `mac`, compared in constant time (`mac_mismatch`);
5. where the server keeps a chain head apart from the records (REQ-AUD-022), it equals the `seq`, epoch and MAC of the last record (`head_mismatch`, reported at the head's `seq`);
6. the chain floor (REQ-AUD-032) is present and its tag verifies (`floor_invalid`, reported at the floor's `seq`, or at `seq` 1 for a missing floor); and the log holds a record at the floor's `seq` with the floor's MAC (`below_floor`, reported at the floor's `seq`).

Where several checks fail at the same `seq`, verification MUST report the reason of the lowest-numbered item.

Verification MUST read the chain floor before it reads any record, and MUST read the records and any chain head kept apart from them in one consistent snapshot of the item store (for PostgreSQL, one `REPEATABLE READ` transaction). The floor is raised only after the records it names have committed, so a floor read first never names a record the snapshot lacks.

Verification MUST NOT change any record, and MUST NOT need to open any sealed detail (the MAC covers the sealed bytes). It reports the first failure and MAY stop there. On success it reports the number of records checked and the chain head.

**REQ-AUD-041.** Where verification is offered.

1. The setup CLI of the release build MUST offer a verification command. It is a local command, authenticated by host access like the other local operator commands (REQ-SEC-067 item 1), MUST NOT be reachable through any network listener of the server, and only reads. Its machine-readable output MUST be a `VerifyResult` of `schemas/audit-log.schema.json`.
2. The admin page, where the server offers one, MUST offer the same verification to admins of the org, with the same result (REQ-CRYPT-071). It is a read and needs no fresh sign-in (REQ-SEC-048). A deployment we operate MUST offer it on the admin page, because the customer cannot run the setup CLI there. The page MUST accept kept heads as REQ-AUD-045 states, as `ChainHead` values of `schemas/audit-log.schema.json` in a POST, and MUST refuse input that is not such a value or that exceeds a size and a number of heads the server declares. It SHOULD offer the current chain head for download as a `ChainHead` (REQ-AUD-044), and SHOULD run at most one verification per org at a time.
3. In a test build, the conformance inspection hook MAY offer the same verification (REQ-SEC-068). It MUST give the same result as the setup CLI, and MUST NOT return any opened detail.

Until a server has an admin page, TC-CRYPT-013 runs through the setup CLI, and its admin page clause is reported as not built yet.

**REQ-AUD-042.** Verification needs the audit subkeys of every epoch in the log. When the key service is not serving (REQ-CRYPT-034), verification MUST report the result `error` with the error `key_service_unavailable`, and MUST NOT report the chain as intact or as broken.

**REQ-AUD-043.** The server SHOULD verify the whole chain at least once a day and after every restore (REQ-AUD-063), and MUST raise the content-free integrity alert of REQ-CRYPT-002 when a verification it runs on its own finds the chain broken, naming the first broken `seq` and the reason and nothing else.

**REQ-AUD-044.** Chain heads outside the deployment. The setup CLI MUST be able to print the current chain head as a `ChainHead` of `schemas/audit-log.schema.json`. The server SHOULD export the chain head periodically to a store the operator cannot rewrite (REQ-CRYPT-071), for example the customer's log workspace, and admins SHOULD keep exported heads. A head holds no record content, so it MAY be sent anywhere.

**REQ-AUD-045.** Checking a kept head. The verification command of REQ-AUD-041 MUST accept one or more chain heads kept earlier and report, for each, whether the log holds a record with that `seq`, epoch and MAC. A kept head that the log does not hold is explained by a restore only if the log holds a `deployment.restore` record whose `restored_head_seq` is lower than the kept head's `seq` and whose `time` is later than the kept head's `time`; the command MUST then report the `seq` of that restore record with the head. A kept head that the log does not hold and that no restore explains means records were removed or changed: the command MUST report the result `broken` with reason `kept_head_missing` at the kept head's `seq`, even when every check of REQ-AUD-040 passes, unless a check of REQ-AUD-040 fails at a lower or the same `seq`, whose reason is then reported. The kept head is reported as not found either way. This is how an operator detects removal of the newest records by a party who can also replace the chain floor with an earlier one (REQ-AUD-032).

## 6. Reading records

**REQ-AUD-050.** Export. The setup CLI of the release build MUST offer a command that writes the records of the log, or of a `seq` range, as JSON Lines, one `AuditRecord` of `schemas/audit-log.schema.json` per line, in `seq` order. The command is a local command on the terms of REQ-AUD-041 item 1. It MUST verify the whole chain (REQ-AUD-040) and write the `VerifyResult` to its standard error, and MUST exit with a failure status if the result is not `intact`; it still writes every record it can read. It MUST write details sealed (their stored bytes, base64url, as `detail_sealed`) or leave them out, unless the operator asks for opened details. When the operator asks, it opens each and writes it as the `detail` object; a detail that fails to open MUST be written as `"detail_error": "open_failed"` and MUST raise the integrity alert of REQ-CRYPT-002. The local operator already holds the key file or the provider credentials through host access, so opening reveals nothing host access lacks; in a deployment we operate, running the command is a break-glass session (`spec/security/crypto/operator-access.md` REQ-CRYPT-092, REQ-CRYPT-097). The export is how a conformance harness, and an operator, reads the log portably.

**REQ-AUD-051.** Audit view. Where the admin page shows audit records, it MUST show them only to admins of the org. For each record it shows, the page MUST leave out every version or scope reference that the viewing admin may not read (REQ-AUTHZ-021, REQ-AUTHZ-030), and MUST show in their place one marker ("versions or scopes you cannot see") whose form does not depend on how many references it replaces, or on their IDs or roles. Records that share an `action_id` MUST be shown as one entry (TC-AUD-006). The page MUST NOT show `seq` values or the number of records of an entry, and the time it shows for an entry MUST NOT depend on how many records the entry has (for example, the time of its first record). An entry that names any version or scope the viewing admin may not read MUST NOT show its counts or the `status` attribute of `version.restore`. The page MUST NOT show the `versions_to_delete` count of `person.erase`. An entry all of whose version and scope references the viewing admin may not read is still shown, with its actor, action, time and the marker, and nothing more about those versions or scopes (REQ-AUTHZ-031 exception 3, `spec/open-issues.md` OI-33). When an entry of `version.declassify`, `version.declassify_reject` or `version.set_aside` holds a `scope:source` reference the viewing admin may not read, the page MUST also replace every version reference of that entry with the marker, even when that admin may read the version: otherwise an admin who stewards the target scope would learn that this version needed a declassification (REQ-SEC-037, REQ-SEC-085). An admin who may read the source scope sees it, and sees the version when they may read it. That such an action happened, by whom and when, stays visible to every admin (OI-33). For every `version.system_reject` record the page MUST replace the version and scope references with the marker, for every viewing admin, and MUST NOT show its `cause`, whatever the value; an entry that holds such a record shows no counts. The page MAY resolve a person handle to a display name when it renders, as REQ-PROV-009 does, and MUST show an erased person's handle as pseudonymised only when the erasure log records that person's erasure; otherwise as REQ-PROV-009 states for a record that fails to open. It MUST NOT store a resolved name. Whether the page shows opened details is left to the server; if it does, it shows them only to admins. In addition:

1. Paging. Entries are shown newest first, by the time of each entry's first record. Page size counts entries, and a page boundary falls only between entries. The cursor names an entry (its first record), is AEAD sealed (REQ-CRYPT-025) and is bound to the page session and the filters; a cursor presented in another page session or with other filters MUST behave as an invalid cursor. The page MUST NOT show a total number of entries or records.
2. Filters. The page MAY offer filters by group of actions, by person handle (as actor or as subject, exact match only) and by a range of time. It MUST NOT offer a filter by version or by scope. A filter only narrows the entries the page would show without it.
3. Titles. The page MUST NOT show a title, content or label of any version, also for a version the viewing admin may read.
4. Names at render. In built-in directory mode the page MAY show, for a person handle, the account name read from the sealed account record when it renders, as `spec/security/access-model.md` REQ-PRIN-026 allows for the notice page; a record that fails to open shows as unreadable. On the entries of the access configuration actions of REQ-AUD-071 (`agent.grant`, `scope.create`, `scope.change`, `scope.map`, `scope.unmap`, `steward.add`, `steward.remove`), which name no version, a scope reference is shown by the scope's name to every admin (REQ-AUTHZ-035, REQ-CRYPT-025); on every entry that names a version, the marker rule above stays unchanged. An entry is an access configuration entry when it holds at least one record of these actions and each of its other records is `action.failed` or names no version and no scope. The marker rule above does not apply to the scope references of these access configuration entries. A group reference is shown by the group's name, read when the page renders. The page MUST NOT store any name it resolves.
5. Render time. The server SHOULD decide which references of a page the viewing admin may read in one step for the whole page, so that the time to render a page does not grow with the number of references an entry hides.
6. Verification result. The rules of this requirement apply to the entries of the audit view. The verification of REQ-AUD-041 item 2 shows its full result (intact, broken or error, the reason, the `seq` of the first broken record, the number of records checked and the chain head), as the setup CLI does.

Informative: a page of a fixed number of records would hold fewer entries when one of them is a large split action in a hidden scope, which would reveal its size (threat model AB69). The verification result of item 6 still tells an admin who checks just before and just after one action how many records it wrote, and so, for a split action that names hidden versions, how many versions it named, to within the split constant of REQ-AUD-010 (threat model R18).

## 7. Retention, erasure and backups

**REQ-AUD-060.** Retention. The server MUST NOT remove any record from the audit log for the life of the deployment. The records hold no content and refer to people only by handle (REQ-AUD-011).

Informative: this is the ruling on `spec/open-issues.md` OI-32 for version 0.1, and it holds only while no record of `token.issue` is written. Retention is to be ruled again before any deployment uses a provider-held signing key, and before the hosted service, because each access token then leaves a lasting record of a person handle and a time.

**REQ-AUD-061.** Erasure. A personal-data erasure (REQ-SEC-043, REQ-CRYPT-053) MUST NOT change or remove any record. Records refer to the erased person only by handle; once the person record is destroyed the handle resolves to nothing, and every view or export shows it as pseudonymised where it shows persons at all. Deleting a version (REQ-SEC-042) MUST NOT change or remove a record that names it. The erasure itself is recorded as `person.erase` (section 8).

**REQ-AUD-062.** Backups. The audit log is part of the item store and is backed up with it (REQ-CRYPT-010), under the backup rules of REQ-CRYPT-060. The audit keys are not stored with it: they derive from the org key, and earlier epochs' keys are archived in the keyring (REQ-CRYPT-042), so a restored log verifies with the restored keyring under REQ-CRYPT-062.

**REQ-AUD-063.** Restore. A restore brings back the log as it was when the item-store backup was taken; records appended after that are gone. As part of the documented restore procedure (REQ-CRYPT-062), before the server serves a request, the server MUST:

1. verify the restored chain under REQ-AUD-040 items 1 to 5 and report the result to the person running the restore (the restored keyring can be newer than the restored item store, so its floor is recorded by item 2 rather than checked; the restore checks the floor's tag and reports `floor_invalid` to the person running it, so that `floor_seq_before` is known to be genuine); a broken chain MUST raise the integrity alert of REQ-AUD-043, and the server MAY serve all the same;
2. append a `deployment.restore` record (section 8), chained to the head of the restored log, which records the restored head's `seq` and the floor's `seq` before the restore (0 where the restored keyring holds no chain floor or its tag does not verify);
3. then, in one keyring write, set the chain floor to that record.

If the procedure stops between items 2 and 3, the `deployment.restore` record still marks the restore; where the floor names a record the restored log does not hold, the server fails closed (REQ-AUD-032), and running the procedure again appends a further `deployment.restore` record and sets the floor to it.

Items 2 and 3 apply only within the restore procedure that the server's documentation tells the local operator to run, whose `deployment.restore` record has `actor_kind` `local_operator`; only that procedure MAY lower the floor. A pause the server starts because a restore cannot be ruled out (REQ-SEC-071 item 4), which is a restore the server detects but did not perform, MUST NOT lower the floor and MUST NOT write `deployment.restore`: the server MUST verify the chain at that startup (REQ-AUD-043), and a `below_floor` result raises the integrity alert. Every `deployment.restore` record MUST be announced to every admin of the org by a notice (REQ-CRYPT-112), through the channels and with the next-sign-in fallback of REQ-SEC-062 item 4, so that a restore no admin ordered is noticed.

The `deployment.restore` record is the visible mark that later kept heads (REQ-AUD-045) may be missing. Every record that a restore step writes (for example the system returns of REQ-CRYPT-062 item 3) comes after it, with its `action_id`.

## 8. Action vocabulary

**REQ-AUD-070.** The table below is normative. "Actor" lists the allowed `actor_kind` values. In "Refs", each entry is `type:role` (an empty role is written `type`), "+" means one or more and "*" means any number, counted over all the records of the action. "Attrs", "Counts" and "Detail" list the allowed keys; a key in bold is required. A server MUST NOT write an action name, reference role, attribute key, count key or detail key that this table, or that of REQ-AUD-071, does not list for that action. An action that a server does not offer (for example an admin reset, REQ-SEC-076 item 3) is simply never written.

| Action | Written when | Required by | Actor | Refs | Attrs | Counts | Detail |
|---|---|---|---|---|---|---|---|
| `audit.start` | The log is created | REQ-AUD-025 | `system` | none | none | none | none |
| `account.create` | An account is created: the first admin by first-run setup, any other account of the built-in directory by an admin on the admin page | REQ-PRIN-017, REQ-PRIN-029, REQ-AUD-025 | `local_operator` (first admin only), `person` | `person:subject` | **`role`** (`admin` for `local_operator`, `member` for `person`) | none | none |
| `account.setup_code` | A setup code is issued, replaced by a new one, cancelled by an admin, or voided after failed attempts | REQ-PRIN-029 items 2 and 4 | `person`, `system` (`voided` only) | `person:subject` | **`change`** (`issued`, `replaced`, `cancelled` or `voided`) | none | none |
| `deployment.upgrade` | The one-time upgrade that seals directory data an earlier release stored in plaintext commits its cutover; an upgrade that refuses writes no record | REQ-CRYPT-129 item 7 | `system` | none | **`step`**, from a closed list (in this version only `seal_builtin_directory`) | **`accounts`**, **`groups`** (the numbers sealed) | none |
| `deployment.restore` | The documented restore procedure completes | REQ-AUD-063 | `local_operator` | none | **`backup_time`** (RFC 3339) | **`restored_head_seq`**, **`floor_seq_before`** | none |
| `action.failed` | An action failed after its first record: an action of REQ-AUD-021, or the later steps of an action under REQ-AUD-020 item 5 | REQ-AUD-021, REQ-AUD-020 item 5 | as the failed action | none | **`failed_action`** (an action name) | none | none |
| `version.delete` | Versions are deleted | REQ-SEC-047, REQ-SEC-040, REQ-SEC-056, REQ-ERA-001 | `person` | `version:deleted`+, `scope` | none | `withheld` (cascade, REQ-SEC-038) | none |
| `version.restore` | A withheld version is restored | REQ-SEC-047, REQ-SEC-053 | `person` | `version:restored`, `scope` | **`status`** (`published` or `superseded`) | none | none |
| `version.rollback` | A rollback is confirmed | REQ-SEC-047, REQ-SEC-041, REQ-SEC-054 | `person` | `person:selector` or `agent:selector`, `scope`+, `version:withheld`, `version:erased`, `version:predecessor_withheld` | **`mode`** (`withhold` or `erase`), `from`, `to` (RFC 3339) | `withheld`, `erased`, `returned`, `predecessors_withheld` | none |
| `version.system_reject` | A pending version returns to private because a source was removed or withdrawn, or by rollback | REQ-WRT-041, REQ-SEC-041 item 2, REQ-SEC-051 | `system` | `version:returned`, `scope:target` | **`cause`** (`source_removed`, `source_withdrawn` or `rollback`) | none | none |
| `version.restore_return` | A restore returns a version to its writer | REQ-CRYPT-062 item 3 | `system` | `version:returned` | none | none | none |
| `person.erase` | A personal-data erasure is confirmed, and each later step of it that deletes versions | REQ-SEC-047, REQ-SEC-043, REQ-ERA-020 | `person` | `person:subject`, `version:deleted`* (in the records of step 3, REQ-AUD-020 item 2) | none | `versions_to_delete` (the versions in the person's private scope when the erasure starts), `withheld` (cascade, REQ-SEC-038) | none |
| `account.email` | An account's email address is set, changed, removed or confirmed | REQ-PRIN-024 items 2 and 5, REQ-CRYPT-117 item 3, REQ-CRYPT-110 | `person`, `local_operator` (item 5 only), `provider_staff`, `system` (confirmation only) | `person:subject` | **`change`** (`set`, `changed`, `removed` or `confirmed`) | none | `request_ref` (provider staff) |
| `account.display_name` | An account's display name is set, changed or removed | REQ-PRIN-026 item 2 | `person` | `person:subject` | **`change`** (`set`, `changed` or `removed`) | none | none |
| `account.password_change` | The password of a built-in account is set or changed: by its holder on the page of REQ-SEC-081, as the new password of REQ-SEC-076 item 3, or as the first password on the setup page of REQ-PRIN-029 | REQ-SEC-081 item 5, REQ-SEC-076 item 3, REQ-PRIN-029 item 5 | `person` | `person:subject` | **`cause`** (`holder`, `last_factor_removed` or `setup`) | none | none |
| `account.password_disable` | Password sign-in of an account is disabled after the failure cap | REQ-SEC-062 item 3 | `system` | `person:subject` | none | none | none |
| `account.password_reenable` | Disabled password sign-in is re-enabled | REQ-SEC-062 item 4, REQ-CRYPT-110 | `person`, `local_operator`, `provider_staff` | `person:subject` | none | none | `request_ref` (provider staff) |
| `factor.bind` | The holder binds a second factor | REQ-SEC-076 item 5 | `person` | `person:subject`, `factor` | **`kind`** (`totp` or `passkey`) | none | none |
| `factor.remove` | The holder removes a second factor | REQ-SEC-076 item 5 | `person` | `person:subject`, `factor` | **`kind`** (`totp` or `passkey`) | none | none |
| `factor.reset` | Every second factor and recovery code of an account is removed by someone other than the holder | REQ-SEC-076 items 3 and 5, REQ-SEC-079, REQ-CRYPT-110 | `person`, `provider_staff`, `local_operator` (REQ-SEC-079 only) | `person:subject` | `reason` (required for `person` and `local_operator`, and never written for `provider_staff`: a value of the factor reset reason list below) | `factors_removed`, `recovery_codes_removed` | `request_ref` (provider staff) |
| `factor.disable` | A TOTP factor is disabled after the failure cap | REQ-SEC-075 item 2 | `system` | `person:subject`, `factor` | **`kind`** (`totp`) | none | none |
| `recovery_codes.issue` | A new set of recovery codes is issued | REQ-SEC-076 item 5, REQ-SEC-077 items 1 and 3 | `person` | `person:subject` | **`cause`** (`first_factor`, `requested` or `after_recovery`) | none | none |
| `account.recovery` | A recovery code is used | REQ-SEC-077 item 5 | `person` | `person:subject` | none | none | none |
| `signing_key.rotate` | The signing key is rotated by an admin or the local operator | REQ-SEC-067 item 1 | `person`, `local_operator` | `signing_key:retired`, `signing_key:new` (in a second record where a key provider returns it, REQ-AUD-021) | **`reason`** (from the reason list below; required for an admin, `spec/admin-page.md` REQ-ADM-071, and for `local_operator`) | none | none |
| `signing_key.revoke` | A signing key is revoked as compromised | REQ-SEC-067 item 1, REQ-CRYPT-114 | `person`, `local_operator` | `signing_key:revoked`, `signing_key:new` (when the action rotated; in a second record where a key provider returns it) | **`was_current`** (`true` or `false`), **`private_part`** (`destroyed` or `provider_disable_outstanding`), **`reason`** (from the reason list below); these state the change as requested (REQ-AUD-021) | none | none |
| `signing_key.provider_disable` | Provider staff disable a revoked provider-held key version | REQ-CRYPT-116 | `provider_staff` | `signing_key:revoked` | none | none | **`request_ref`** |
| `token.issue` | An access token is signed by a provider-held signing key | REQ-CRYPT-035 | `person` (the token's subject) | `signing_key` | **`jti`** | none | none |
| `setting.observation_window` | An admin changes the observation window | REQ-SEC-072 item 2 | `person` | none | **`old`**, **`new`** (seconds, decimal) | none | none |
| `read_audit.read` | The local operator reads the read audit | REQ-CRYPT-131 | `local_operator` | `person:subject` (when limited to one person) | `from`, `to` (RFC 3339, when limited to a range of time) | none | none |
| `client.register` | The local operator registers a pre-registered client, or changes its display name, redirect URIs or authentication method; a request that changes nothing writes no record | REQ-PRIN-035 | `local_operator` | `agent:subject` (the client ID) | **`change`** (`added` or `changed`), `fields` (required for `changed`, never written for `added`: the fields changed, from `auth_method`, `name` and `redirect_uris`, sorted, joined with `+`), **`level`** (the client's assurance level after the change, `A1` to `A4`, REQ-PRIN-012) | **`redirect_uris`** (the number of redirect URIs after the change) | none |

The first admin's `account.email` record (REQ-PRIN-024 item 5), where an address is given, commits in the same transaction, after `account.create`.

`source_withdrawn` is written when the source was a `pending` version of another writer that its writer withdrew (T15, REQ-SEC-051); every other removal of a source is `source_removed`. The withdraw itself has no record. The audit view MUST show `source_withdrawn` and `source_removed` with the same words.

Reason list for `signing_key.rotate` and `signing_key.revoke` (REQ-SEC-067 item 1, REQ-CRYPT-114): `key_exposed` (the private part, the key file or a backup that holds it was or may have been copied, or the key provider credentials that can use it were or may have been used by someone else, including when a token the server did not issue is seen), `host_compromised` (the host or the server was or may have been compromised), `staff_change` (a person with host or admin access left or changed role), `precaution` (no known exposure), `other`. The page or command offers exactly these values and takes no free text (REQ-AUD-013). A server MUST refuse any other value.

Reason list for `factor.reset` (REQ-SEC-076 item 3, REQ-SEC-079 item 3): `factors_lost` (the holder lost every second factor and every recovery code), `factors_compromised` (a second factor or recovery code of the account was or may have been taken by someone else), `other`. The same rules apply: the command offers exactly these values, takes no free text, and a server MUST refuse any other value.

Informative: `deployment.upgrade` has `actor_kind` `system`, like `audit.start`, because the server runs the upgrade on its own when it starts, with no command and no choice by the operator (REQ-CRYPT-129); its `step` names which upgrade ran, so that a later upgrade adds a value to the closed list here rather than an action. The upgrade chooses its `action_id` before its first write, and every key lifecycle log entry it writes carries it (REQ-CRYPT-129 item 7, REQ-CRYPT-072). `account.password_change` names no password, hash or length (REQ-AUD-011). An `account.password_change` record with `cause` `setup` also ends a disable of password sign-in that an earlier `account.password_disable` record shows (`spec/security/access-model.md` REQ-PRIN-029 item 5); no `account.password_reenable` record is written for that end.

Informative: scheduled signing key rotation (REQ-CRYPT-040) and org key rotation are key lifecycle log events (REQ-CRYPT-044), not audited actions; the new epoch shows in the `epoch` of the next record. A re-enable by the account holder after signing in with another authenticator has `actor_kind` `person` and the holder's handle as both `actor` and subject.

**REQ-AUD-071.** Changes to shared versions and to access configuration (`spec/open-issues.md` OI-29, ruled for option B). In addition to the table of REQ-AUD-070, the server MUST record:

| Action | Written when | Required by | Actor | Refs | Attrs | Counts | Detail |
|---|---|---|---|---|---|---|---|
| `version.approve` | A steward confirms a pending version on the approval page (publication, REQ-SEC-030) | OI-29 (ruled B), REQ-WRT-014 | `person` | `version:published`, `version:superseded` (a predecessor this publication supersedes), `scope:target` | `self` (the string `true`, as every attribute value is a string; written only when the confirming steward is the writer of the version, REQ-WRT-014) | none | none |
| `version.declassify` | A source steward confirms a declassification (REQ-SEC-037) | OI-29 (ruled B), REQ-WRT-014 | `person` | `version:pending`, `scope:source` | `self` (the string `true`; written only when the confirming steward is the writer of the proposal, REQ-WRT-014) | none | none |
| `version.declassify_reject` | A source steward rejects a declassification, which rejects the proposal and returns it to `private` (REQ-SEC-037, REQ-WRT-040) | OI-29 (ruled B), REQ-SEC-037 | `person` | `version:returned`, `scope:source` | none | none | none |
| `version.set_aside` | A writer sets the titles listed in one scope aside for a proposal; one record for each scope set aside | REQ-SEC-085 | `person` | `version:pending`, `scope:source` (the scope set aside) | none | none | none |
| `version.reject` | A steward rejects a pending version (REQ-WRT-040, REQ-SEC-032) | OI-29 (ruled B) | `person` | `version:returned`, `scope:target` | none | none | none |
| `version.withhold` | Versions become withheld because a version they derive from left the readable set (REQ-SEC-038) | OI-29 (ruled B) | `system` | `version:withheld`+ | none | none | none |
| `account.disable` | An admin disables an account | REQ-PRIN-030 item 1 | `person` | `person:subject` | none | none | none |
| `account.enable` | An admin enables an account | REQ-PRIN-030 item 2 | `person` | `person:subject` | none | none | none |
| `account.role` | An admin grants or removes the admin role | REQ-PRIN-031 item 1 | `person` | `person:subject` | **`change`** (`granted` or `removed`) | none | none |
| `account.sessions_revoke` | An admin revokes every session of another account | REQ-SEC-016 | `person` | `person:subject` | none | none | none |
| `steward.add` | An admin creates a steward role | REQ-PRIN-032 | `person` | `person:subject`, `scope` | none | none | none |
| `steward.remove` | An admin removes a steward role | REQ-PRIN-032 | `person` | `person:subject`, `scope` | none | none | none |
| `group.create` | An admin creates a built-in group | REQ-PRIN-033 | `person` | `group:subject` | none | none | none |
| `group.change` | An admin renames a built-in group | REQ-PRIN-033 | `person` | `group:subject` | **`change`** (`renamed`) | none | none |
| `group.delete` | An admin deletes a built-in group | REQ-PRIN-033 | `person` | `group:subject` | none | none | none |
| `group.member_add` | An admin adds accounts to a built-in group | REQ-PRIN-033 | `person` | `group:subject`, `person:member`+ | none | none | none |
| `group.member_remove` | An admin removes accounts from a built-in group | REQ-PRIN-033 | `person` | `group:subject`, `person:member`+ | none | none | none |
| `scope.create` | An admin creates a group scope | REQ-PRIN-007, REQ-ITEM-015 | `person` | `scope:subject` | none | none | none |
| `scope.change` | An admin renames a group scope or changes its description | REQ-ITEM-014, REQ-ITEM-015 | `person` | `scope:subject` | **`change`** (`renamed` or `description`) | none | none |
| `scope.map` | An admin maps a group to a scope | REQ-PRIN-007 | `person` | `scope:subject`, `group:mapped` | none | none | none |
| `scope.unmap` | An admin removes a group mapping from a scope | REQ-PRIN-007 | `person` | `scope:subject`, `group:mapped` | none | none | none |
| `agent.status` | An admin approves, blocks or unblocks an agent registry entry, or the server resets one under REQ-PRIN-022 | REQ-AUTHZ-044, REQ-PRIN-022 | `person`, `system` (reset only) | `agent:subject` | **`change`** (`approve`, `block`, `unblock` or `reset`), **`status`** (the resulting status: `approved`, `blocked` or `new`; a reset of a `blocked` entry writes `blocked`), `cause` (`metadata_changed`; written only by `system` with `change` `reset`, and required there) | `grants_removed` (`system` only; the grants the reset removed, so not a deny on `private` that it kept, REQ-PRIN-022) | none |
| `agent.grant` | A grant of an agent is added or removed, by an admin or as part of approving (REQ-AUTHZ-044 item 2); a change of a grant's actions is a removal and an addition under one `action_id`; the action that approves an entry records only the difference between the grants stored before and after it (REQ-AUTHZ-044 item 2) | REQ-AUTHZ-011, REQ-AUTHZ-044 | `person` | `agent:subject`, `scope:selector` (only for the selector `scope:<id>`) | **`effect`** (`allow` or `deny`), **`change`** (`added` or `removed`), **`selector`** (`private`, `groups`, `org` or `scope`), **`actions`** (the grant's actions, sorted, joined with `+`) | none | none |
| `setting.org_name` | An admin renames the org scope | REQ-ITEM-014, REQ-ITEM-015 | `person` | none | none | none | none |

Informative: `version.declassify_reject` never names the target scope, so that an admin who reads the target scope but not the source scope does not learn that a declassification was needed (REQ-SEC-037, REQ-AUD-051). One rejection writes one record, for the source scope the rejecting steward acted for, even where the proposal had other open declassification requests. `version.set_aside` names the scope that was set aside, so that a steward of it can later find out that they were not asked (threat model AB79), and never the target scope. Asking to share and taking back on the Brain page are not audited actions; their history events are the record (`spec/brain-page.md` REQ-BRAIN-024).

Informative: under the ruling on OI-29, the admin page (`spec/admin-page.md`) writes a record for every action that changes state, whether or not it needs the freshness window of REQ-SEC-048: a narrowing such as a block or a sign-out is recorded as well as a widening. Together these make section 1.3 item 8 of `key-management.md` hold as written: a change to a shared status, a grant, a mapping, a membership, a role or an agent's status that has no matching record points at a change made outside the server. No record names an account, group, scope or organisation by name (REQ-AUD-011): a rename records only that a rename happened. The admission of guests (REQ-PRIN-006) gets its row with the directory mode that offers it. Marking an integrity alert as seen (REQ-CRYPT-130 item 5) is not an audited action. The approval of an agent writes its `agent.status` record and, under the same `action_id`, one `agent.grant` record with `change` `added` per grant it stores; it writes a `removed` record only for a grant that was stored before the approval and is not after it, and no record for a grant that the approval's inputs would add and then take away (REQ-AUTHZ-044 item 2).

## 9. Mapping to W3C PROV (informative)

An audit record can be read as a PROV-O statement, in the namespaces of `spec/provenance.md`:

| Record | PROV-O |
|---|---|
| The record | a `prov:Activity` of type `witan:action/<action>`, with `prov:endedAtTime` = `time` |
| `actor` of kind `person` | `prov:wasAssociatedWith` a `prov:Person` identified by the handle |
| `actor` of kind `local_operator`, `provider_staff` or `system` | `prov:wasAssociatedWith` a `prov:Agent` of type `witan:LocalOperator`, `witan:ProviderStaff` or `prov:SoftwareAgent` |
| `agent` | `prov:wasAssociatedWith` a `prov:SoftwareAgent` that `prov:actedOnBehalfOf` the person |
| A `version` reference | `prov:used` the version; for roles `deleted`, `erased` and `withheld`, the version `prov:wasInvalidatedBy` the activity |

The chain fields (`seq`, `epoch`, `mac`) have no PROV counterpart. No export to PROV is required.

## 10. Examples

The setup CLI command names are the reference server's and are informative.

Verification, request (local command on the host):

```
docker compose exec witan witan audit verify --json --expect-head head-2026-11-30.json
```

Response, chain intact (`schemas/examples/audit-verify.ok.example.json`):

```json
{
  "result": "intact",
  "records_checked": 57,
  "head": {
    "org_id": "org_fsyfvym4aeexzp3yjhbd658vnf",
    "seq": 57,
    "epoch": 1,
    "mac": "9f2c4be07d1a55e3c0b8a6f41d97e2203b6c5a18e4f09d7c21ab3e5f6c8d0a14",
    "time": "2026-12-04T10:15:30.123Z"
  },
  "expected_heads": [
    {
      "seq": 41,
      "epoch": 1,
      "mac": "4a7d10c9e2b85f36a01e9c4d72b3f85e60c1d9a2b7e43f08c5d6a91b2e7f3c40",
      "time": "2026-12-04T09:41:10.512Z",
      "found": true
    }
  ]
}
```

Response, one record deleted (`schemas/examples/audit-verify.broken.example.json`):

```json
{
  "result": "broken",
  "records_checked": 56,
  "first_failure": {
    "seq": 42,
    "reason": "sequence_gap"
  }
}
```

Response, key service not serving (`schemas/examples/audit-verify.error.example.json`):

```json
{
  "result": "error",
  "records_checked": 0,
  "error": "key_service_unavailable"
}
```

Export of one record, a TOTP binding (`schemas/examples/audit-record.example.json`); its `mac` is the known-answer value of REQ-AUD-030:

```json
{
  "org_id": "org_fsyfvym4aeexzp3yjhbd658vnf",
  "seq": 42,
  "epoch": 1,
  "time": "2026-12-04T09:58:02.417Z",
  "action_id": "act_3k8w1n6c0q2m9v4x7t5z8r1p6d",
  "actor_kind": "person",
  "actor": "usr_mh6q9z4jz3w01fw761pjkef5q9",
  "action": "factor.bind",
  "refs": [
    { "type": "person", "id": "usr_mh6q9z4jz3w01fw761pjkef5q9", "role": "subject" },
    { "type": "factor", "id": "fct_0w2d7k9m4q6x1c8v3n5b7z2t9h" }
  ],
  "attrs": { "kind": "totp" },
  "counts": {},
  "mac": "0a34d20a897a4ce4c0b6b93d120e8a116f1af66caf9b482bfac50a6e38018359"
}
```

Export of a signing key revocation by the local operator, with no actor, a reason from the reason list of REQ-AUD-070 and no detail (`schemas/examples/audit-record.revoke.example.json`); its `mac` is computed as REQ-AUD-030 states, with the subkey of the known-answer vector there and, as the previous MAC, the `mac` of the record above (`seq` 42):

```json
{
  "org_id": "org_fsyfvym4aeexzp3yjhbd658vnf",
  "seq": 43,
  "epoch": 1,
  "time": "2026-12-04T10:02:44.090Z",
  "action_id": "act_7p1c5x9b3m0q8w2z6v4n1k7t3r",
  "actor_kind": "local_operator",
  "action": "signing_key.revoke",
  "refs": [
    { "type": "signing_key", "id": "sk_2026-11-02_a71c", "role": "revoked" },
    { "type": "signing_key", "id": "sk_2026-12-04_0f3e", "role": "new" }
  ],
  "attrs": { "was_current": "true", "private_part": "destroyed", "reason": "key_exposed" },
  "counts": {},
  "mac": "8c5b6c5550df319c00f0851ddc44a5848e226decf007c176b67c702b4186770b"
}
```

## 11. Error cases

| Situation | Behaviour |
|---|---|
| The record of an audited action cannot be appended (store error, key service not serving) | The action fails with no effect; MCP calls return `unavailable`, pages show an error (REQ-AUD-020, REQ-AUD-023) |
| An appending transaction rolls back | No record of it remains, and its `seq` is reused (REQ-AUD-022) |
| A keyring-only action fails after its record | An `action.failed` record follows (REQ-AUD-021); a failed `sign` for `token.issue` needs none |
| An erasure or version delete stops after its first record | Resumed at startup and at least hourly until complete (REQ-AUD-020 item 5) |
| A client registration or change whose record cannot be appended, a registration before first-run setup has created the first admin, or a client ID outside the allowed characters | The command fails and changes nothing (REQ-PRIN-035 items 1, 2 and 4, REQ-AUD-023) |
| A disable at the failure cap cannot be recorded | The attempt is answered as failed, and every later attempt on that counter is refused unchecked until the disable and its record commit (REQ-AUD-023) |
| Verification with the key service not serving | Result `error`, `key_service_unavailable`; neither intact nor broken (REQ-AUD-042) |
| A record changed, removed, inserted or reordered outside the server | Verification reports `broken` at the first affected `seq` with its reason (REQ-AUD-040) |
| The newest records removed outside the server | `below_floor` (REQ-AUD-032), or `kept_head_missing` for a kept head no restore explains (REQ-AUD-045); the server appends no record until the log is restored (REQ-AUD-032) |
| The chain floor missing, or its tag not verifying | `floor_invalid` (REQ-AUD-032, REQ-AUD-040 item 6) |
| No chain floor, an empty log, or no `audit.start` at `seq` 1 when the server starts | No record is appended and no floor created; integrity alert; every audited action fails until the log is restored, or, where the keyring holds a start marker whose tag verifies and the item store holds no user and no sealed data, until the local operator finishes setup with the documented command (REQ-AUD-025); with an org key and neither a start marker nor a chain floor, the server names only a restore as the way back (REQ-AUD-025) |
| A sealed detail fails to open during export | `"detail_error": "open_failed"` for that record, integrity alert (REQ-AUD-050) |
| A record names an epoch whose key the server does not hold | `unknown_epoch` at that record (REQ-AUD-040 item 3) |
| An MCP request that tries to read audit records | No tool or method offers it (REQ-AUD-002) |

## 12. Security considerations

- **What the chain detects.** Without the org key, a database reader or writer (CA3, CA4 in `key-management.md` section 1.1) cannot make a valid MAC. A changed field, a removed record, an inserted record and a reordering each break verification at the first affected record. Removing the newest records leaves a valid shorter chain; it is detected by the chain floor of REQ-AUD-032, unless the party also holds an earlier tagged floor value and can write the keyring, and otherwise only by a head kept outside the deployment (REQ-AUD-045). In the reference install one database owner holds both stores, so there the floor's protection rests on its tag and on the serving credentials being unable to lower it. Removing the whole log, or every record but the first, together with the floor, is detected by REQ-AUD-025 and REQ-AUD-040 item 6.
- **What it does not detect.** Anyone who holds the org key, or can run code in the server (CA5, `key-management.md` section 1.3 item 1), can write valid records or rewrite the log from any point. Only heads kept outside the deployment narrow this, and only for records older than the newest kept head. With the `local` key provider, host access holds the key file, so the local operator is such a party; the chain is evidence against database-level tampering, not against the host. A restore legitimately removes records newer than the backup; REQ-AUD-063 marks it.
- **Why a MAC and not a signature.** In version 0.1 the only verifiers are the server, its local operator and its admins, who all work with the org key. A signature would let a third party check an exported head without that key, at the cost of one more long-lived key and its rotation; a later version can add it without changing the chain.
- **Why not a Merkle tree.** A Merkle tree (RFC 9162) gives short proofs that one record is in the log and that one head extends another. Here the log is small and every verification reads it whole, so a linear chain detects the same changes with less to build and test.
- **Content and erasure.** Records carry only random IDs, handles, client IDs, fixed vocabulary and numbers (REQ-AUD-011). They outlive erasure on purpose (REQ-SEC-043), which is safe only because they hold nothing an erasure must reach. A reason a human gives is chosen from a fixed list, never typed (REQ-AUD-013). A provider request reference is the one place a human can put free text; it is sealed, and the tool that asks for it says how long it is kept (REQ-AUD-013). A reference that names a person is not reached by that person's erasure (REQ-AUD-061); it is kept as long as its record. A record of a local operator names no operating system user (REQ-AUD-010, `spec/open-issues.md` OI-34), because such a name is often a person's name or account name and would be kept for the life of the log; who ran a local command is a matter for the host's own logs.
- **What a database reader learns.** Class M fields show who did what to which random ID, and when, including that a person bound a factor or that an account's address changed (but not the address). This is the same exposure as provenance and the read audit's class M metadata (`key-management.md` section 1.3 item 6). The audit view applies the read rules, so an admin sees no ID, number or count of versions they may not read; it shows only that an action named such versions, by whom and when (REQ-AUD-051, `spec/open-issues.md` OI-33).
- **Trace IDs.** `trace_id` comes from the client; it is not evidence of anything, and it can carry 16 bytes the agent chooses (for example a hex-encoded email address), kept as class M for the life of the log and beyond any erasure. That is why REQ-AUD-012 asks a server that does not need correlation not to record it.
- **Availability.** Every audited action depends on appending its record (REQ-AUD-023). This is the fail-closed choice: an erasure, a key revocation or a factor change that cannot be recorded does not happen, rather than happening unrecorded. One serialisation point (REQ-AUD-022) orders all audited actions; the actions are rare human actions, except `token.issue`, written for every access token a provider-held signing key signs, so it does not limit throughput. A party with the serving credentials can insert a row at the next `seq` and so block every audited action, erasure included, until an administrator removes it; the head check of REQ-AUD-022 or the next verification (REQ-AUD-043) raises the integrity alert, which names that `seq`. A party who can write the item store can likewise block them by removing the newest record (REQ-AUD-032); the integrity alert names the floor's `seq`.
- **Oracle.** An audit append failure depends only on server-wide state, so the `unavailable` it causes reveals nothing about what the call named (REQ-AUTHZ-043).

## Conformance cases

These cases use the fixture, contexts and assertions of `spec/security/conformance-cases.md`, and the storage access of `spec/security/crypto/conformance-cases.md` section 1. "Export" means the export of REQ-AUD-050, and "verify" the verification command of REQ-AUD-041 item 1. TC-CRYPT-013 (chain tampering) is in `spec/security/crypto/conformance-cases.md`.

**v0.1 release gate:** TC-AUD-001, and TC-CRYPT-013 with all its runs (`spec/security/crypto/conformance-cases.md`), because the factor notices, the system reject of REQ-WRT-041 and section 1.3 items 8 and 10 of `key-management.md` count on this log as their only evidence. TC-CRYPT-013 runs (b) and (l) are not applicable to a server that writes no sealed detail; they gate the first server that does and join the gate of the hosted profile. The other TC-AUD cases are conformance cases.

**TC-AUD-001. An action and its record commit together.** Checks REQ-AUD-020 items 1, 2, 4 and 5, 023; REQ-WRT-041, REQ-SEC-075 to 077; REQ-CRYPT-053. Part of the v0.1 release gate. Needs the test-mode fault points the server documents for its audit append, for each action's own write and for the keyring steps of an erasure and a version delete.
Action, for each audited action the server offers whose effect is in the item store (at least `version.delete` through `brain_delete` of alice's private PA, `version.system_reject`, `factor.bind`, `recovery_codes.issue` and `account.recovery` in built-in directory mode, and `person.erase`): (a) make the audit append fail, then perform the action; (b) make the action's own item-store write fail after the record has been appended in the same transaction; (c) stop the server process after the record has been appended and before the transaction commits, then start it; (d) for `person.erase` and `version.delete`, make the first keyring step fail after the first item-store transaction has committed, then remove the fault and restart. Expected: in runs (a) to (c) the action has no effect in any store (for example PA is still readable by alice; carol's factor is not bound; the recovery code still works once; for `person.erase`, alice's sessions still work, her person key and data keys are still in the keyring and she still reads PA); export shows no record of the action; verify reports `intact`; an MCP call returns `unavailable` and a page shows an error. Without a fault, each action takes effect and export shows exactly its records. In run (d), export shows the action's record; after the restart the action completes without a new confirmation (alice's person key and data keys are gone, PA is erased), and before completion alice cannot sign in and PA is not served.

**TC-AUD-002. Concurrent actions give one gapless chain.** Checks REQ-AUD-022, 040. Needs a test-mode pause point after the server has assigned `seq` and taken the previous MAC, before the appending transaction commits.
Action: (a) hold one audited action at the pause point, start a second, release the first; (b) with the fault point of TC-AUD-001 making the action's own write fail for every third action, start 20 audited actions at once (for example alice, bob and hana each `brain_delete` several of their own private notes, and carol2 and frank bind a factor); repeat 10 times. Then verify and export. Expected: in (a) the second commits after the first and chains to it, or fails without a record. In both: verify reports `intact`; the exported `seq` values are consecutive with no gap or duplicate; exactly one record set for each action that took effect, and none for the failed ones.

**TC-AUD-003. The serving credentials cannot change the log.** Checks REQ-AUD-024. Needs storage access.
Action: with the serving credentials the server's documentation names, try to update a field of one record, delete one record, empty the log, and change or drop the log's storage definition; then try to append a record with the next `seq` and a random MAC. Expected: the update, delete, empty and definition changes are refused and the log is unchanged; the append is accepted or refused, and if accepted, verify reports `mac_mismatch` at that `seq`. While the server serves the fixture session, list the storage sessions it holds (for PostgreSQL, `pg_stat_activity.usename`). Expected: every one uses the serving credentials the documentation names.

**TC-AUD-004. Each audited action writes its record and nothing more.** Checks REQ-AUD-001, 002, 010, 011, 013, 070, 071; REQ-SEC-016, 047, REQ-PRIN-024, 029 to 033, REQ-AUTHZ-044, REQ-SEC-062, 067, 072, 075 to 077, 079, 081; REQ-CRYPT-129.
Action: run TC-LEAK-031, 032, 052, 094, TC-AUTH-013, 030, 031, 032, 035, 037, 039, 043, 044, 046, 048, 050 to 054, TC-LEAK-075, 081, TC-CRYPT-035, 036 and 038 as far as the server builds them, then export. Expected: for every audited action those cases perform, export holds a record with the action name, actor kind, actor, references and required attributes of REQ-AUD-070 or 071, and no key the table does not list; refused attempts (for example the stale attempts of TC-AUTH-035 (g)) have no record; Grep (crypto conformance cases section 1) of the export and of the stored log, for every canary, the identity strings, the authenticator strings, every token value issued and every account name, passes; no record has a detail key other than `request_ref`, and every `reason` attribute is a value of the reason list. Grep every MCP response of the session for each exported `action_id` and `mac` value. Expected: none found.

**TC-AUD-005. A restore is marked and the restored chain verifies.** Checks REQ-AUD-032, 040, 043, 045, 062, 063; REQ-CRYPT-062.
Action: (a) print the chain head H1; perform audited actions; print the head H2; take a backup; perform more audited actions; print the head H3; restore the backup by the documented procedure; verify with H1, H2 and H3 as kept heads; export. Expected: the restore reports the result of its verification; verify reports `intact`, with H1 and H2 found, and H3 not found, with `explained_by_restore` equal to the `seq` of the `deployment.restore` record; export ends with the records up to H2, then a `deployment.restore` record with `actor_kind` `local_operator` whose `restored_head_seq` is H2's `seq`, then any records of the restore's own steps; `floor_seq_before` is H3's `seq` or lower, and no `below_floor` is reported; every admin of the org has a notice of the restore.
(b) Verify with a head H2x equal to H2 with one MAC byte changed. Expected: `broken`, `kept_head_missing` at H2's `seq`.
(c) After the restore, perform one audited action, print H4, delete the record H4 names with storage access and the server stopped (and set any chain head kept apart to the new last record), start, verify with H4. Expected: `broken`, `kept_head_missing` or `below_floor` at H4's `seq`.
(d) Change only the item store's read log marker and delete the newest record, start. Expected: the write pause starts (REQ-SEC-071 item 4), no `deployment.restore` record is written, and verify reports `below_floor`.

**TC-AUD-006. The audit view shows no hidden ID, number or count.** Checks REQ-AUD-050, 051, REQ-AUTHZ-021, REQ-AUTHZ-031, REQ-PRIN-018. Needs an admin page.
Setup: alice deletes two of her private notes in one `brain_delete` session and one in another; a steward of SA1's scope (dave is not a member) restores a withheld version there; another admin rolls back alice's agent across all scopes, catching at least one version in a scope dave cannot read; a user other than dave is erased with three private versions. Repeat the whole setup in a second deployment with one, five, two and seven versions in place of two, one, the rollback set and three. Where the server bounds the number of references in one record, the rollback in the second deployment names more versions than that bound.
Action: in dave's page session, open the audit view in both deployments.
Expected: no ID of any version or scope dave may not read; no count or `status` on any entry that names one; each entry renders identically across the two deployments apart from time, `action_id` and IDs of readable versions.
System reject run: perform the second run of TC-LEAK-071, in which Z7 returns to frank; then frank proposes Z7 to org again, its declassification is confirmed and dave publishes it. In a second pass, a proposal of another writer to org returns because of a rollback, is proposed again and is published by dave. Expected: dave's entry for each return shows the marker and neither the version, org, a `cause` nor a count, before the version is published and after; the export (REQ-AUD-050) still holds the references and the `cause` of both records.

**TC-AUD-007. Keyring-only actions are recorded first.** Checks REQ-AUD-021, 001; REQ-SEC-067, REQ-CRYPT-114. Needs fault points into the audit append and the keyring.
Action: through the setup CLI, revoke the current signing key as compromised (a) with the audit append failing; (b) with the keyring change failing after the record has committed; (c) stopping the server between the record's commit and the keyring change, then starting it.
Expected: in (a) the key is not revoked (a token it signed still verifies), there is no record, and the command reports failure; in (b) the key is not revoked, export shows `signing_key.revoke` and then `action.failed` with the same `action_id` and `failed_action` `signing_key.revoke`, and the command reports failure; in (c) export shows the `signing_key.revoke` record, the key lifecycle log has no revocation, and the key still verifies. A server that changes the key before it writes its record fails (a).

**TC-AUD-008. First-run setup resumes only before any account exists.** Checks REQ-AUD-025, 070; REQ-PRIN-017; REQ-CRYPT-120 item 4. Needs storage access and a test-mode stop point in first-run setup after it has replaced the start marker with the chain floor and before it creates the first admin.
Action and expected, in separate runs, each starting from a fresh deployment whose first-run setup was stopped at that point: (a) run first-run setup again. Expected: one admin is created; export shows `audit.start` then `account.create`; verify reports `intact`; the chain floor is at the `seq` of `account.create` and its tag verifies; no start marker and no new org key are written. (b) From (a), run first-run setup again. Expected: it refuses, changes nothing, and says setup is complete. (c) From (a), delete every account with the administrative storage credentials, then run first-run setup again. Expected: it refuses, changes nothing, and its message names only a restore. (d) Insert one agent row and no user with the administrative storage credentials, then run first-run setup again. Expected: it refuses and changes nothing (no account of any kind). (e) Insert one user row and no other row with the administrative storage credentials, then run first-run setup again with its item store check made through a context whose row-level access policies hide the user rows. Expected: it still refuses and changes nothing (whole-store check). Run (e) is not applicable to an item store without row-level access policies.

**TC-AUD-009. Registering a client is recorded.** Checks `spec/security/access-model.md` REQ-PRIN-035, REQ-PRIN-022, REQ-SEC-049; REQ-AUD-011, 020, 023, 070. Needs the local operator command that registers a client, the audit append fault point of TC-AUD-001, and for run (a2) the stop point of TC-AUD-008.
(a) On a fresh deployment before first-run setup, run the command to register a client K9 with a loopback redirect URI. Expected: it fails with a message that names first-run setup; after first-run setup, no client K9 exists and export holds no `client.register` record. (a2) The same on a deployment whose first-run setup was stopped at the stop point of TC-AUD-008 (the log started, no admin). Expected: the same.
(b) After first-run setup, register K9 with the display name `K9 Tool` and two loopback redirect URIs. Expected: export holds one `client.register` record with `change` `added`, `actor_kind` `local_operator`, no actor, the reference `agent:subject` with K9's client ID, `level` `A3`, `redirect_uris` 2 and no `fields`; every admin of the org receives a notice that names K9's client ID and says the local operator registered it; Grep (`crypto/conformance-cases.md` section 1) of the export and of every notice for `K9 Tool`, for each redirect URI and for its host passes. Registering `http://evil.example/login` as a client ID fails, and no such client exists.
(c) Run the command of (b) again, and once more with its two redirect URIs in the other order. Expected: each succeeds; export holds no new record, and no admin receives a new notice.
(d) A rename keeps the approval. In `ctx(alice, K9)`, sign in so that K9 has an agent registry entry, and dave, fresh, approves it with allow `read` on `org`. Register K9 again naming only the display name `Claude Code` and no redirect URI. Expected: one `client.register` record with `change` `changed` and `fields` `name`; every admin receives a notice that names K9's client ID, says its display name changed and points to the record in the audit log, and Grep of the notices for `K9 Tool` and `Claude Code` passes; K9's two redirect URIs are unchanged (an authorization request through K9 with each of them is accepted); K9's entry stays `approved` with its grant; at K9's next redemption export holds no `agent.status` record with `change` `reset`; the admin page shows `Claude Code` as server text. An admin form for K9's entry loaded before the rename is refused and shown again with the current state (REQ-SEC-049).
(e) Register K9 again with its loopback redirect URIs on another port. Expected: one `client.register` record with `change` `changed` and `fields` `redirect_uris`; the notice says that the agent returns to `new` at its next sign-in when its redirect hosts changed; at K9's next redemption its entry is `new`, its grants are removed, and export holds `agent.status` with `change` `reset`, `actor_kind` `system` and `cause` `metadata_changed` (REQ-PRIN-022).
(f) With the audit append made to fail, register a new client K10, and change K9's display name. Expected: both commands fail; K10 does not exist; K9's display name is unchanged; no admin receives a notice.
(g) Where the command offers a change of the authentication method: change K9's method. Expected: one `client.register` record with `change` `changed` and `fields` `auth_method`, and at K9's next redemption the reset of (e). Where it does not, the harness reports the run as not applicable.

## Traceability

| Requirement elsewhere that records in the audit log | Action (REQ-AUD-070, 071) | Cases |
|---|---|---|
| REQ-SEC-047 (delete, restore, rollback, erasure), REQ-SEC-040, 041, 043, 053, 054, 056, REQ-ERA-001, 020 | `version.delete`, `version.restore`, `version.rollback`, `person.erase` | TC-LEAK-053, TC-AUD-004 |
| REQ-WRT-002, REQ-WRT-041, REQ-SEC-051 (system reject) | `version.system_reject` | TC-AUD-001 |
| REQ-CRYPT-062 item 3 (restore return) | `version.restore_return` | TC-CRYPT-029 |
| REQ-PRIN-017, REQ-AUD-025 (first admin), REQ-PRIN-029 (admin page) | `account.create`, `account.setup_code` | TC-AUD-004, TC-AUD-008, TC-AUTH-052, TC-CRYPT-036 |
| REQ-PRIN-030, 031, 032, 033, REQ-SEC-016 (admin page account, role, steward and group changes) | `account.disable`, `account.enable`, `account.role`, `account.sessions_revoke`, `steward.add`, `steward.remove`, `group.*` | TC-AUTH-050, TC-AUTH-051, TC-AUD-004 |
| REQ-PRIN-007, REQ-ITEM-014, 015 (scopes and mappings) | `scope.create`, `scope.change`, `scope.map`, `scope.unmap`, `setting.org_name` | TC-AUD-004, TC-CRYPT-038 |
| REQ-AUTHZ-044, REQ-PRIN-022, REQ-AUTHZ-011 (agents) | `agent.status`, `agent.grant` | TC-AUTH-013, TC-AUTH-032, TC-AUTH-054, TC-AUD-004 |
| REQ-PRIN-024 items 2 and 5, REQ-CRYPT-117 item 3 | `account.email` | TC-AUTH-030 |
| REQ-PRIN-026 item 2 | `account.display_name` | TC-AUD-004 |
| REQ-SEC-081 item 5, REQ-SEC-076 item 3, REQ-PRIN-029 item 5 | `account.password_change` | TC-AUTH-048, TC-AUTH-031, TC-AUTH-052, TC-AUD-004 |
| REQ-CRYPT-129 item 7 | `deployment.upgrade` | TC-CRYPT-035, TC-AUD-004 |
| REQ-SEC-062 item 3 | `account.password_disable` | TC-AUTH-030 (through TC-AUD-004) |
| REQ-SEC-062 item 4, REQ-CRYPT-110 | `account.password_reenable` | TC-AUTH-030 |
| REQ-SEC-067 item 1, REQ-CRYPT-114 | `signing_key.rotate`, `signing_key.revoke` | TC-AUTH-035, TC-AUD-007 |
| REQ-CRYPT-116 | `signing_key.provider_disable` | none yet (deployments we operate) |
| REQ-CRYPT-035, REQ-CRYPT-103 | `token.issue` | TC-CRYPT-021 |
| REQ-SEC-072 item 2 | `setting.observation_window` | TC-LEAK-081 |
| REQ-CRYPT-131 (reading the read audit) | `read_audit.read` | TC-CRYPT-023 |
| REQ-PRIN-035 (client registration) | `client.register` | TC-AUD-009 |
| REQ-SEC-075 item 2 | `factor.disable` | TC-AUTH-039 |
| REQ-SEC-076 item 5, REQ-CRYPT-111 item 9 | `factor.bind`, `factor.remove`, `factor.reset`, `recovery_codes.issue` | TC-AUTH-037, 044, TC-CRYPT-011 |
| REQ-SEC-079 items 3 and 6 | `factor.reset` (local operator) | TC-AUTH-046 |
| REQ-SEC-077 item 5 | `account.recovery`, `recovery_codes.issue` | TC-AUTH-043 |
| REQ-SEC-030 (approval), REQ-WRT-014 (`self`) | `version.approve` | TC-LEAK-083, TC-POIS-047, TC-POIS-052, TC-CRYPT-032 |
| REQ-SEC-037 (declassification confirmed or rejected), REQ-WRT-014 (`self`) | `version.declassify`, `version.declassify_reject` | TC-LEAK-031, TC-LEAK-032, TC-POIS-052, TC-AUD-004 |
| REQ-SEC-085 (listed titles set aside) | `version.set_aside` | TC-LEAK-094, TC-AUD-004 |
| REQ-SEC-032 (steward reject) | `version.reject` | TC-POIS-025 |
| REQ-SEC-038 (cascade withhold) | `version.withhold` | TC-LEAK-026, 036, 038, TC-POIS-022, 040 |
| REQ-CRYPT-071 (tamper evidence) | REQ-AUD-030 to 045 | TC-CRYPT-013, TC-CRYPT-024 |
| REQ-SEC-047 (audit views), REQ-AUTHZ-021, REQ-AUTHZ-031 exception 3 | REQ-AUD-051 | TC-LEAK-022, TC-AUD-006, TC-LEAK-086 |

For review by the security model owner: REQ-AUD-001, 002, 010, 011, 013, 020, 021, 023, 025, 045, 051, 060, 061, 063, 070 and 071. For review by the crypto architect: REQ-AUD-010 to 013, 020 to 025, 030 to 045, 050, 060 to 063.
