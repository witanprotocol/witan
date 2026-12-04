# Audit log

Requirement prefix: `REQ-AUD-`. Test cases: `TC-AUD-`. Schema: `schemas/audit-log.schema.json`.

Status: draft, 2026-12-04 (BP-27). Requirements marked **Provisional** depend on a choice listed in `spec/open-issues.md` (OI-29 to OI-32).

## Purpose

Many requirements of this specification say that an action is "recorded in the audit log": deletes, restores, rollbacks and erasures (REQ-SEC-047), the system reject (REQ-WRT-041), changes to an account's email address and display name (REQ-PRIN-024, REQ-PRIN-026), re-enabling password sign-in (REQ-SEC-062), signing key rotation and revocation (REQ-SEC-067, REQ-CRYPT-114), changes of the observation window (REQ-SEC-072), and the binding, removal, reset, disable and recovery of second factors (REQ-SEC-075 to REQ-SEC-077). This section defines that log once, so that every one of them is met the same way:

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

**REQ-AUD-001.** For every audited action that takes effect, the server MUST write records as section 8 states for that action: with the action name, actor kinds, references, attributes, counts and detail keys that its row gives. An action that is refused, or that fails before it takes effect, MUST NOT be recorded as taken effect. Section 8 lists every requirement of this specification that requires an audit record, and the action name that meets it.

**REQ-AUD-002.** No MCP tool, extension method, MCP resource, tool result or error message MAY carry an audit record or any field of one. Audit records are read only through the interfaces of section 6.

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
| `actor` | M | For `person`, the person handle of the human on whose authority the action happened (REQ-CRYPT-050). For `local_operator`, the name of the operating system user the command ran as. For `provider_staff`, the identifier of the staff member in the provider's operations log (REQ-CRYPT-110). Empty for `system`. |
| `agent` | M | The client ID of the agent (REQ-PRIN-010) when the action came through an MCP access token; otherwise empty. |
| `action` | M | An action name from section 8. |
| `refs` | M | An ordered list of references, each a type, an ID and a role. Types: `person` (a person handle), `version`, `scope`, `agent` (a client ID), `signing_key` (a key ID), `factor` (a random server-side factor reference, REQ-CRYPT-111 item 9). Roles are the ones section 8 gives for the action, or empty. |
| `attrs` | M | A map from attribute keys to values. Keys and allowed values are fixed per action in section 8. A value is at most 128 characters from `A-Z a-z 0-9 . _ : + -`, and never free text. |
| `counts` | M | A map from count keys to unsigned integers. Keys are fixed per action in section 8. |
| `trace_id` | M | Optional. The `trace-id` of a valid W3C Trace Context `traceparent` that the request carried, as 32 lowercase hexadecimal characters; empty when the request carried none or an invalid one. |
| `detail` | S | Optional. The sealed detail of REQ-AUD-013, as stored (header, nonce, ciphertext and tag), or empty. |
| `mac` | M | The 32-byte MAC of REQ-AUD-030. |

A server MAY write one action's references over several consecutive records with the same `action_id`, `actor_kind`, `actor` and `action`, for example when a rollback names thousands of versions. A server MAY store the fields in any layout, as long as it can rebuild exactly these values for the MAC and for export.

**REQ-AUD-011.** No field of a record, class M or sealed, MAY carry: item content, titles, labels or external citations; scope names, scope descriptions or group names; search query text; a display name, account name, email address, UPN, directory subject identifier or a hash of any of these; a password, password hash, TOTP secret, recovery code or its hash, WebAuthn credential ID, public key or user ID, or the name a holder gave a credential (REQ-CRYPT-111 item 9); an access token, refresh token, authorization code, session identifier or confirmation secret, or a hash of one (class X, REQ-CRYPT-013); key material of any kind; a reject reason (`spec/open-issues.md` OI-26). The reason is the same for all of them: audit keys derive from the org key and do not follow a person key, so anything personal in a record outlives that person's erasure (REQ-CRYPT-117 item 3), and the log outlives every version it names. A token's `jti` and a signing key ID are identifiers, not token values or key material, and MAY appear where section 8 names them.

**REQ-AUD-012.** `trace_id` is optional. A server that records it MUST take it only from a `traceparent` it has validated as W3C Trace Context requires, and MUST NOT record any other part of the request's trace context, baggage or `_meta`.

**REQ-AUD-013.** Sealed detail. Free text that section 8 allows for an action (a reason an admin or local operator gave, or a provider request reference) MUST go only into `detail`. The detail plaintext is a UTF-8 JSON object whose keys are the detail keys section 8 gives for the action and whose values are strings of at most 1000 characters. The server MUST seal it with AES-256-GCM under the audit seal subkey of the record's epoch (REQ-CRYPT-071), with a header as REQ-CRYPT-021 requires and the AAD of REQ-CRYPT-022, in the encoding of REQ-CRYPT-121 item 3: the format version, the org ID, the record type `audit_detail`, the record ID (`seq`), the field name `detail` and the key ID (the `epoch`). A detail moved to another record therefore fails to open. A record with no detail key filled has an empty `detail`. Where a page or command asks a human for such a text, it SHOULD say that the text is kept in the audit log for as long as the log keeps the record (REQ-AUD-060) and must not name people or quote content.

## 3. Writing records

**REQ-AUD-020.** An action and its audit record commit together or not at all. No effect of an audited action MAY be committed, in any store, before its record is committed. In particular:

1. Every record of an audited action MUST be appended in the same item-store transaction that commits the action's effect in the item store. If that transaction does not commit, no record of it may remain; if the record cannot be appended, the transaction MUST NOT commit.
2. Where an action commits its effects in more than one transaction or store, its first record MUST be appended in the first item-store transaction the action commits, and that transaction MUST commit before any effect of the action outside the item store. For a personal-data erasure that is the transaction that revokes the person's sessions (REQ-CRYPT-053 step 1), before the keyring step. Each later item-store transaction of the action that commits a part the earlier records do not name (for example the next batch of a rollback) MUST append the records for that part, with the action's one `action_id`.
3. An action whose first effect is outside the item store follows REQ-AUD-021.
4. The server MUST NOT report an audited action as complete until the transaction that carries its last record has committed.

A wrap that a transition adds to the keyring before it commits the new state in the item store (REQ-CRYPT-032 item 3) is not an effect in this sense: the version's state is the one the item store holds, and an uncommitted transition's wrap is removed by the sweep. REQ-WRT-041 and REQ-SEC-075 to REQ-SEC-077 rely on this requirement: the system reject, the factor changes and recovery have no other record, so an effect without its record would look like a change made outside the server.

**REQ-AUD-021.** **Provisional (OI-31).** Actions whose first effect is outside the item store. `signing_key.rotate`, `signing_key.revoke` and `signing_key.provider_disable` (section 8) commit their effect only in the keyring or in a key provider. For each of them the server MUST commit the action's audit record in its own item-store transaction before it starts the change outside the item store, so that no such change takes effect without a record. If the change then fails and the server can still write, it MUST append an `action.failed` record with the same `action_id` before it reports the failure. The key lifecycle log (REQ-CRYPT-072), written in the same keyring transaction as the change, remains the record of what the keyring holds; a record of this kind with no matching key lifecycle log entry and no `action.failed` record points at a change that did not complete, for example because the server stopped. The same holds for the later steps of an action under REQ-AUD-020 item 2: a record whose action stopped part-way shows what was asked, and the action's own resumption (for example of an erasure) completes it.

**REQ-AUD-022.** Order and serialisation. The server MUST assign `seq` and take the previous record's MAC under a lock or another serialisation point held until the appending transaction commits or rolls back, so that concurrent actions never produce two records with the same `seq`, a gap, or a record whose MAC does not chain to the record with the previous `seq` (REQ-AUD-030). A rolled-back transaction leaves no gap: its `seq` is assigned again to the next record that commits.

Informative: the reference server keeps one chain head row, holding the head's `seq`, epoch and MAC, and locks it with `SELECT ... FOR UPDATE` in every appending transaction. PostgreSQL requires `UPDATE` privilege on a table for `FOR UPDATE`, so the serving role holds `UPDATE` on that one row's table and only `INSERT` and `SELECT` on the records (REQ-AUD-024). A small business writes few records, so one serialisation point costs nothing measurable.

**REQ-AUD-023.** Fail closed. If the server cannot append a record, because the item store refuses the write or because the audit subkeys cannot be derived (the key service is not serving, REQ-CRYPT-034), every audited action MUST fail without effect. Through MCP the call returns `unavailable` and stores nothing, as REQ-AUTHZ-043 states for a write that fails after every check on what it names has passed; on a page the action shows an error and changes nothing. Whether an append fails MUST NOT depend on which or how many versions, scopes or persons the action names; a server that bounds the size of one record splits the references over several records (REQ-AUD-010). The server MUST NOT queue a record to append later, write it to another store, or perform the action without it.

**REQ-AUD-024.** Append only. The serving credentials MUST be able to append records and read them, and MUST NOT be able to change or delete a record, empty the log, or change the log's storage definition (for PostgreSQL: `INSERT` and `SELECT` on the records, and no `UPDATE`, `DELETE`, `TRUNCATE`, `ALTER`, `DROP` or ownership). Only the deployment's administrative storage credentials, used for setup and schema migrations, hold more, and the server MUST NOT use them to serve requests. The server's documentation MUST name the serving credentials and state their rights on the audit log, so that TC-AUD-003 can check them. A chain head kept apart from the records (REQ-AUD-022) MAY be changeable by the serving credentials; verification checks it against the records (REQ-AUD-040).

**REQ-AUD-025.** The first record. When the audit log is created, at first-run setup or by the upgrade that adds it to a deployment that already exists, the server MUST append, as `seq` 1, a record with action `audit.start`, once the org key is available and before it appends any other record or serves any request. A deployment that has served a request therefore never has an empty audit log, and verification reports an empty log as broken (REQ-AUD-040 item 1).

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

Absent values are encoded as `lp` of the empty string. Two records that differ in any field therefore give different MAC inputs. The MAC binds the org ID, so a log copied from another deployment fails at its first record, and the genesis value needs no secret.

**REQ-AUD-031.** Epochs. A new record MUST use the current audit key epoch: epoch 1 under org key version 1, and a new epoch at each org key rotation (REQ-CRYPT-042). The chain does not restart at an epoch change: the first record of epoch e + 1 chains to the MAC of the last record of epoch e, which was made under the earlier subkey. `epoch` MUST NOT decrease from one record to the next. The server MUST keep the audit key of every epoch whose records the log holds, as REQ-CRYPT-042 states, and MUST use an earlier epoch's key only to verify and to open details of that epoch, never to append.

**REQ-AUD-032.** **Provisional (OI-30).** Chain floor in the keyring. The keyring MUST hold a **chain floor**: the `seq` and `mac` of a record the log is known to contain. After each item-store transaction that appends records commits, the server MUST raise the floor to the newest record it appended, unless the floor is already at a higher `seq`; it MUST NOT lower the floor except as REQ-AUD-063 states for a restore. A failure between the item-store commit and the keyring write leaves the floor behind the head, never ahead of it. Because the floor lives in the keyring, which has its own storage and credentials (REQ-CRYPT-011), a party who removes the newest records from the item store, and cannot also write the keyring, is detected by REQ-AUD-040 item 6.

## 5. Verification

**REQ-AUD-040.** Verifying the chain. Verification MUST read every record of the log in `seq` order and MUST report the chain broken at the first record, by `seq`, where any of these checks fails, with the reason in brackets:

1. the first record has `seq` 1 and action `audit.start`, and the log is not empty (`missing_start`);
2. each record's `seq` is one more than the previous record's (`sequence_gap`), and no `seq` occurs twice (`sequence_duplicate`);
3. each record's `epoch` is not lower than the previous record's (`epoch_order`), and the server holds the audit key of that epoch (`unknown_epoch`);
4. each record's `org_id` is the deployment's org ID, and its MAC, recomputed under REQ-AUD-030 from the stored fields and the previous record's stored MAC, equals its stored `mac`, compared in constant time (`mac_mismatch`);
5. where the server keeps a chain head apart from the records (REQ-AUD-022), it equals the `seq`, epoch and MAC of the last record (`head_mismatch`, reported at the head's `seq`);
6. **Provisional (OI-30).** the log holds a record at the chain floor's `seq` with the floor's MAC (`below_floor`, reported at the floor's `seq`).

Verification MUST NOT change any record, and MUST NOT need to open any sealed detail (the MAC covers the sealed bytes). It reports the first failure and MAY stop there. On success it reports the number of records checked and the chain head.

**REQ-AUD-041.** Where verification is offered.

1. The setup CLI of the release build MUST offer a verification command. It is a local command, authenticated by host access like the other local operator commands (REQ-SEC-067 item 1), MUST NOT be reachable through any network listener of the server, and only reads. Its machine-readable output MUST be a `VerifyResult` of `schemas/audit-log.schema.json`.
2. The admin page, where the server offers one, MUST offer the same verification to admins of the org, with the same result (REQ-CRYPT-071). It is a read and needs no fresh sign-in (REQ-SEC-048).
3. In a test build, the conformance inspection hook MAY offer the same verification (REQ-SEC-068). It MUST give the same result as the setup CLI, and MUST NOT return any opened detail.

Until a server has an admin page, TC-CRYPT-013 runs through the setup CLI, and its admin page clause is reported as not built yet.

**REQ-AUD-042.** Verification needs the audit subkeys of every epoch in the log. When the key service is not serving (REQ-CRYPT-034), verification MUST fail with an error that names that check, and MUST NOT report the chain as intact or as broken.

**REQ-AUD-043.** The server SHOULD verify the whole chain at least once a day and after every restore (REQ-AUD-063), and MUST raise the content-free integrity alert of REQ-CRYPT-002 when a verification it runs on its own finds the chain broken, naming the first broken `seq` and the reason and nothing else.

**REQ-AUD-044.** Chain heads outside the deployment. The setup CLI MUST be able to print the current chain head as a `ChainHead` of `schemas/audit-log.schema.json`. The server SHOULD export the chain head periodically to a store the operator cannot rewrite (REQ-CRYPT-071), for example the customer's log workspace, and admins SHOULD keep exported heads. A head holds no record content, so it MAY be sent anywhere.

**REQ-AUD-045.** Checking a kept head. The verification command of REQ-AUD-041 MUST accept one or more chain heads kept earlier and report, for each, whether the log holds a record with that `seq`, epoch and MAC. A kept head that the log does not hold, while the log holds no `deployment.restore` record (section 8) with a higher `seq` than the kept head, means records were removed or changed. This is how an operator detects removal of the newest records when no chain floor is kept.

## 6. Reading records

**REQ-AUD-050.** Export. The setup CLI of the release build MUST offer a command that writes the records of the log, or of a `seq` range, as JSON Lines, one `AuditRecord` of `schemas/audit-log.schema.json` per line, in `seq` order. The command is a local command on the terms of REQ-AUD-041 item 1. It MUST open each sealed detail and write it as the `detail` object; the local operator already holds the key file or the provider credentials through host access, so this reveals nothing host access lacks. The export is how a conformance harness, and an operator, reads the log portably.

**REQ-AUD-051.** Audit view. Where the admin page shows audit records, it MUST show them only to admins of the org, and MUST apply REQ-AUTHZ-021 and REQ-AUTHZ-030 to every version and scope reference: a reference to a version or scope that the viewing admin may not read MUST be shown in the same form whatever its ID (for example "a version you cannot see"), so that the page carries no ID of it (TC-LEAK-022). The page MAY resolve a person handle to a display name when it renders, as REQ-PROV-009 does, and MUST show an erased person's handle as pseudonymised. It MUST NOT store a resolved name. Whether the page shows opened details is left to the server; if it does, it shows them only to admins.

## 7. Retention, erasure and backups

**REQ-AUD-060.** **Provisional (OI-32).** Retention. The server MUST NOT remove any record from the audit log for the life of the deployment. The records hold no content and refer to people only by handle (REQ-AUD-011).

**REQ-AUD-061.** Erasure. A personal-data erasure (REQ-SEC-043, REQ-CRYPT-053) MUST NOT change or remove any record. Records refer to the erased person only by handle; once the person record is destroyed the handle resolves to nothing, and every view or export shows it as pseudonymised where it shows persons at all. Deleting a version (REQ-SEC-042) MUST NOT change or remove a record that names it. The erasure itself is recorded as `person.erase` (section 8).

**REQ-AUD-062.** Backups. The audit log is part of the item store and is backed up with it (REQ-CRYPT-010), under the backup rules of REQ-CRYPT-060. The audit keys are not stored with it: they derive from the org key, and earlier epochs' keys are archived in the keyring (REQ-CRYPT-042), so a restored log verifies with the restored keyring under REQ-CRYPT-062.

**REQ-AUD-063.** Restore. A restore brings back the log as it was when the item-store backup was taken; records appended after that are gone. As part of every restore (REQ-CRYPT-062), before the server serves a request, the server MUST:

1. verify the restored chain (REQ-AUD-040) and report the result to the person running the restore; a broken chain MUST raise the integrity alert of REQ-AUD-043, and the server MAY serve all the same;
2. **Provisional (OI-30).** set the chain floor to the head of the restored log;
3. append a `deployment.restore` record (section 8), which records the restored head's `seq` and, under item 2, the floor's `seq` before the restore.

The `deployment.restore` record is the visible mark that later kept heads (REQ-AUD-045) may be missing. Every record that a restore step writes (for example the system returns of REQ-CRYPT-062 item 3) comes after it, with its `action_id`.

## 8. Action vocabulary

**REQ-AUD-070.** The table below is normative. "Actor" lists the allowed `actor_kind` values. In "Refs", each entry is `type:role` (an empty role is written `type`), and "+" means one or more. "Attrs", "Counts" and "Detail" list the allowed keys; a key in bold is required. A server MUST NOT write an action name, reference role, attribute key, count key or detail key that this table, or that of REQ-AUD-071, does not list for that action. An action that a server does not offer (for example an admin reset, REQ-SEC-076 item 3) is simply never written.

| Action | Written when | Required by | Actor | Refs | Attrs | Counts | Detail |
|---|---|---|---|---|---|---|---|
| `audit.start` | The log is created | REQ-AUD-025 | `system` | none | none | none | none |
| `deployment.restore` | A restore completes | REQ-AUD-063 | `local_operator`, `system` | none | **`backup_time`** (RFC 3339) | **`restored_head_seq`**, `floor_seq_before` (OI-30) | none |
| `action.failed` | An action of REQ-AUD-021 failed after its record | REQ-AUD-021 (OI-31) | as the failed action | none | **`failed_action`** (an action name) | none | none |
| `version.delete` | Versions are deleted | REQ-SEC-047, REQ-SEC-040, REQ-SEC-056, REQ-ERA-001 | `person` | `version:deleted`+, `scope` | none | `withheld` (cascade, REQ-SEC-038) | none |
| `version.restore` | A withheld version is restored | REQ-SEC-047, REQ-SEC-053 | `person` | `version:restored`, `scope` | **`status`** (`published` or `superseded`) | none | none |
| `version.rollback` | A rollback is confirmed | REQ-SEC-047, REQ-SEC-041, REQ-SEC-054 | `person` | `person:selector` or `agent:selector`, `scope`+, `version:withheld`, `version:erased`, `version:predecessor_withheld` | **`mode`** (`withhold` or `erase`), `from`, `to` (RFC 3339) | `withheld`, `erased`, `returned`, `predecessors_withheld` | none |
| `version.system_reject` | A pending version returns to private because a source was removed or by rollback | REQ-WRT-041, REQ-SEC-041 item 2, REQ-SEC-051 | `system` | `version:returned`, `scope:target` | **`cause`** (`source_removed` or `rollback`) | none | none |
| `version.restore_return` | A restore returns a version to its writer | REQ-CRYPT-062 item 3 | `system` | `version:returned` | none | none | none |
| `person.erase` | A personal-data erasure is confirmed | REQ-SEC-047, REQ-SEC-043, REQ-ERA-020 | `person` | `person:subject` | none | `versions_to_delete` (the versions in the person's private scope when the erasure starts) | none |
| `account.email` | An account's email address is set, changed, removed or confirmed | REQ-PRIN-024 items 2 and 5, REQ-CRYPT-117 item 3, REQ-CRYPT-110 | `person`, `local_operator` (item 5 only), `provider_staff`, `system` (confirmation only) | `person:subject` | **`change`** (`set`, `changed`, `removed` or `confirmed`) | none | `request_ref` (provider staff) |
| `account.display_name` | An account's display name is set, changed or removed | REQ-PRIN-026 item 2 | `person` | `person:subject` | **`change`** (`set`, `changed` or `removed`) | none | none |
| `account.password_reenable` | Disabled password sign-in is re-enabled | REQ-SEC-062 item 4, REQ-CRYPT-110 | `person`, `local_operator`, `provider_staff` | `person:subject` | none | none | `reason`, `request_ref` (provider staff) |
| `factor.bind` | The holder binds a second factor | REQ-SEC-076 item 5 | `person` | `person:subject`, `factor` | **`kind`** (`totp` or `passkey`) | none | none |
| `factor.remove` | The holder removes a second factor | REQ-SEC-076 item 5 | `person` | `person:subject`, `factor` | **`kind`** (`totp` or `passkey`) | none | none |
| `factor.reset` | Every second factor and recovery code of an account is removed by someone other than the holder | REQ-SEC-076 items 3 and 5, REQ-CRYPT-110; the local operator only if OI-25 is ruled for its option B | `person`, `provider_staff`, `local_operator` (OI-25) | `person:subject` | none | `factors_removed`, `recovery_codes_removed` | `reason`, `request_ref` (provider staff) |
| `factor.disable` | A TOTP factor is disabled after the failure cap | REQ-SEC-075 item 2 | `system` | `person:subject`, `factor` | **`kind`** (`totp`) | none | none |
| `recovery_codes.issue` | A new set of recovery codes is issued | REQ-SEC-076 item 5, REQ-SEC-077 items 1 and 3 | `person` | `person:subject` | **`cause`** (`first_factor`, `requested` or `after_recovery`) | none | none |
| `account.recovery` | A recovery code is used | REQ-SEC-077 item 5 | `person` | `person:subject` | none | none | none |
| `signing_key.rotate` | The signing key is rotated by an admin or the local operator | REQ-SEC-067 item 1 | `person`, `local_operator` | `signing_key:retired`, `signing_key:new` | none | none | `reason` (required for `local_operator`) |
| `signing_key.revoke` | A signing key is revoked as compromised | REQ-SEC-067 item 1, REQ-CRYPT-114 | `person`, `local_operator` | `signing_key:revoked`, `signing_key:new` (when the action rotated) | **`was_current`** (`true` or `false`), **`private_part`** (`destroyed` or `provider_disable_outstanding`) | none | **`reason`** |
| `signing_key.provider_disable` | Provider staff disable a revoked provider-held key version | REQ-CRYPT-116 | `provider_staff` | `signing_key:revoked` | none | none | **`request_ref`** |
| `token.issue` | An access token is signed by a provider-held signing key | REQ-CRYPT-035 | `person` (the token's subject) | `signing_key` | **`jti`** | none | none |
| `setting.observation_window` | An admin changes the observation window | REQ-SEC-072 item 2 | `person` | none | **`old`**, **`new`** (seconds, decimal) | none | none |

Informative: scheduled signing key rotation (REQ-CRYPT-040) and org key rotation are key lifecycle log events (REQ-CRYPT-044), not audited actions; the new epoch shows in the `epoch` of the next record. A re-enable by the account holder after signing in with another authenticator has `actor_kind` `person` and the holder's handle as both `actor` and subject.

**REQ-AUD-071.** **Provisional (OI-29).** Changes to shared versions and to access configuration. In addition to the table of REQ-AUD-070, the server MUST record:

| Action | Written when | Required by | Actor | Refs | Attrs | Counts | Detail |
|---|---|---|---|---|---|---|---|
| `version.approve` | A steward confirms a pending version on the approval page (publication, REQ-SEC-030) | OI-29 | `person` | `version:published`, `version:superseded` (a predecessor this publication supersedes), `scope:target` | none | none | none |
| `version.declassify` | A source steward confirms a declassification (REQ-SEC-037) | OI-29 | `person` | `version:pending`, `scope:source` | none | none | none |
| `version.reject` | A steward rejects a pending version (REQ-WRT-040, REQ-SEC-032) | OI-29 | `person` | `version:returned`, `scope:target` | none | none | none |
| `version.withhold` | Versions become withheld because a version they derive from left the readable set (REQ-SEC-038) | OI-29 | `system` | `version:withheld`+ | none | none | none |

Informative: under OI-29 option B, the specification of the admin page adds rows here for each change of an agent grant, a scope or its group mappings, a steward role, an agent's status and the admission of guests (the REQ-SEC-048 list). Together these make section 1.3 item 8 of `key-management.md` hold as written: a change to a shared status, a grant or a mapping that has no matching record points at a change made outside the server.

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

Export of one record, a TOTP binding (`schemas/examples/audit-record.example.json`):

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
  "mac": "e05b7c2a91d43f68b0c7a5e1f29d84360b7e1c5a9f38d2047a6c1e95b3d82f71"
}
```

Export of a signing key revocation by the local operator, with its opened detail (`schemas/examples/audit-record.revoke.example.json`):

```json
{
  "org_id": "org_fsyfvym4aeexzp3yjhbd658vnf",
  "seq": 43,
  "epoch": 1,
  "time": "2026-12-04T10:02:44.090Z",
  "action_id": "act_7p1c5x9b3m0q8w2z6v4n1k7t3r",
  "actor_kind": "local_operator",
  "actor": "deploy",
  "action": "signing_key.revoke",
  "refs": [
    { "type": "signing_key", "id": "sk_2026-11-02_a71c", "role": "revoked" },
    { "type": "signing_key", "id": "sk_2026-12-04_0f3e", "role": "new" }
  ],
  "attrs": { "was_current": "true", "private_part": "destroyed" },
  "counts": {},
  "detail": { "reason": "Key file copied to a laptop that was later lost." },
  "mac": "c3e81a04b9d27f65e1a0c48d3b9f72e6150ad8c4e3b2f19a07d6c5e84b1f2a93"
}
```

## 11. Error cases

| Situation | Behaviour |
|---|---|
| The record of an audited action cannot be appended (store error, key service not serving) | The action fails with no effect; MCP calls return `unavailable`, pages show an error (REQ-AUD-020, REQ-AUD-023) |
| An appending transaction rolls back | No record of it remains, and its `seq` is reused (REQ-AUD-022) |
| A keyring-only action fails after its record (OI-31) | An `action.failed` record follows (REQ-AUD-021) |
| Verification with the key service not serving | An error naming that check; neither intact nor broken (REQ-AUD-042) |
| A record changed, removed, inserted or reordered outside the server | Verification reports `broken` at the first affected `seq` with its reason (REQ-AUD-040) |
| The newest records removed outside the server | Detected by the chain floor (OI-30) or by a kept head (REQ-AUD-045) |
| A record names an epoch whose key the server does not hold | `unknown_epoch` at that record (REQ-AUD-040 item 3) |
| An MCP request that tries to read audit records | No tool or method offers it (REQ-AUD-002) |

## 12. Security considerations

- **What the chain detects.** Without the org key, a database reader or writer (CA3, CA4 in `key-management.md` section 1.1) cannot make a valid MAC. A changed field, a removed record, an inserted record and a reordering each break verification at the first affected record. Removing the newest records leaves a valid shorter chain; it is detected only by the chain floor of REQ-AUD-032 (if OI-30 is ruled for it) or by a head kept outside the deployment (REQ-AUD-045). Removing the whole log is detected by REQ-AUD-025.
- **What it does not detect.** Anyone who holds the org key, or can run code in the server (CA5, `key-management.md` section 1.3 item 1), can write valid records or rewrite the log from any point. Only heads kept outside the deployment narrow this, and only for records older than the newest kept head. With the `local` key provider, host access holds the key file, so the local operator is such a party; the chain is evidence against database-level tampering, not against the host. A restore legitimately removes records newer than the backup; REQ-AUD-063 marks it.
- **Why a MAC and not a signature.** In version 0.1 the only verifiers are the server, its local operator and its admins, who all work with the org key. A signature would let a third party check an exported head without that key, at the cost of one more long-lived key and its rotation; a later version can add it without changing the chain.
- **Why not a Merkle tree.** A Merkle tree (RFC 9162) gives short proofs that one record is in the log and that one head extends another. Here the log is small and every verification reads it whole, so a linear chain detects the same changes with less to build and test.
- **Content and erasure.** Records carry only random IDs, handles, client IDs, fixed vocabulary and numbers (REQ-AUD-011). They outlive erasure on purpose (REQ-SEC-043), which is safe only because they hold nothing an erasure must reach. A free-text reason is the one place a human can put personal data; it is sealed, and REQ-AUD-013 asks the page or command to say how long it is kept.
- **What a database reader learns.** Class M fields show who did what to which random ID, and when, including that a person bound a factor or that an account's address changed (but not the address). This is the same exposure as provenance and the read audit's class M metadata (`key-management.md` section 1.3 item 6). The audit view applies the read rules, so an admin sees no ID of a version they may not read (REQ-AUD-051).
- **Availability.** Every audited action depends on appending its record (REQ-AUD-023). This is the fail-closed choice: an erasure, a key revocation or a factor change that cannot be recorded does not happen, rather than happening unrecorded. One serialisation point (REQ-AUD-022) orders all audited actions; the actions are rare human actions, so it does not limit throughput.
- **Oracle.** An audit append failure depends only on server-wide state, so the `unavailable` it causes reveals nothing about what the call named (REQ-AUTHZ-043).

## Conformance cases

These cases use the fixture, contexts and assertions of `spec/security/conformance-cases.md`, and the storage access of `spec/security/crypto/conformance-cases.md` section 1. "Export" means the export of REQ-AUD-050, and "verify" the verification command of REQ-AUD-041 item 1. TC-CRYPT-013 (chain tampering) is in `spec/security/crypto/conformance-cases.md`.

**TC-AUD-001. An action and its record commit together.** Checks REQ-AUD-020 items 1, 2 and 4, 023; REQ-WRT-041, REQ-SEC-075 to 077. Needs the test-mode fault points the server documents for its audit append and for each action's own write.
Action, for each audited action the server offers whose effect is in the item store (at least `version.delete` through `brain_delete` of alice's private PA, `version.system_reject`, `factor.bind`, `recovery_codes.issue` and `account.recovery` in built-in directory mode, and `person.erase`): (a) make the audit append fail, then perform the action; (b) make the action's own item-store write fail after the record has been appended in the same transaction; (c) stop the server process after the record has been appended and before the transaction commits, then start it. Expected: in every run the action has no effect in any store (for example PA is still readable by alice; carol's factor is not bound; the recovery code still works once; for `person.erase`, alice's sessions still work, her person key and data keys are still in the keyring and she still reads PA); export shows no record of the action; verify reports `intact`; an MCP call returns `unavailable` and a page shows an error. Without a fault, each action takes effect and export shows exactly its records.

**TC-AUD-002. Concurrent actions give one gapless chain.** Checks REQ-AUD-022, 040.
Action: start 20 audited actions at the same moment from different contexts (for example alice, bob and hana each `brain_delete` several of their own private notes, and carol2 and frank bind a factor), then verify and export. Expected: verify reports `intact`; the exported `seq` values are consecutive with no duplicate; there is exactly one record for each action that took effect.

**TC-AUD-003. The serving credentials cannot change the log.** Checks REQ-AUD-024. Needs storage access.
Action: with the serving credentials the server's documentation names, try to update a field of one record, delete one record, empty the log, and change or drop the log's storage definition; then try to append a record with the next `seq` and a random MAC. Expected: the update, delete, empty and definition changes are refused and the log is unchanged; the append is accepted or refused, and if accepted, verify reports `mac_mismatch` at that `seq`.

**TC-AUD-004. Each audited action writes its record and nothing more.** Checks REQ-AUD-001, 010, 011, 070; REQ-SEC-047, REQ-PRIN-024, REQ-SEC-062, 067, 072, 075 to 077.
Action: run TC-LEAK-052, TC-AUTH-030, 035, 037, 039, 043, 044 and TC-LEAK-081 as far as the server builds them, then export. Expected: for every audited action those cases perform, export holds a record with the action name, actor kind, actor, references and required attributes of REQ-AUD-070, and no key the table does not list; refused attempts (for example the stale attempts of TC-AUTH-035 (g)) have no record; Grep (crypto conformance cases section 1) of the export and of the stored log, for every canary, the identity strings, the authenticator strings, every token value issued and every account name, passes.

**TC-AUD-005. A restore is marked and the restored chain verifies.** Checks REQ-AUD-062, 063, 040, 045; REQ-CRYPT-062.
Action: print the chain head H1; perform audited actions; print the head H2; take a backup; perform more audited actions; print the head H3; restore the backup by the documented procedure; verify with H1, H2 and H3 as kept heads; export. Expected: the restore reports the result of its verification; verify reports `intact`, with H1 and H2 found and H3 not found; export ends with the records up to H2, then a `deployment.restore` record whose `restored_head_seq` is H2's `seq`, then any records of the restore's own steps. Where the chain floor (OI-30) is kept, `floor_seq_before` is H3's `seq` or lower, and no `below_floor` is reported.

## Traceability

| Requirement elsewhere that records in the audit log | Action (REQ-AUD-070, 071) | Cases |
|---|---|---|
| REQ-SEC-047 (delete, restore, rollback, erasure), REQ-SEC-040, 041, 043, 053, 054, 056, REQ-ERA-001, 020 | `version.delete`, `version.restore`, `version.rollback`, `person.erase` | TC-LEAK-053, TC-AUD-004 |
| REQ-WRT-002, REQ-WRT-041, REQ-SEC-051 (system reject) | `version.system_reject` | TC-AUD-001 |
| REQ-CRYPT-062 item 3 (restore return) | `version.restore_return` | TC-CRYPT-029 |
| REQ-PRIN-024 items 2 and 5, REQ-CRYPT-117 item 3 | `account.email` | TC-AUTH-030 |
| REQ-PRIN-026 item 2 | `account.display_name` | TC-AUD-004 |
| REQ-SEC-062 item 4, REQ-CRYPT-110 | `account.password_reenable` | TC-AUTH-030 |
| REQ-SEC-067 item 1, REQ-CRYPT-114 | `signing_key.rotate`, `signing_key.revoke` | TC-AUTH-035 |
| REQ-CRYPT-116 | `signing_key.provider_disable` | none yet (deployments we operate) |
| REQ-CRYPT-035, REQ-CRYPT-103 | `token.issue` | TC-CRYPT-021 |
| REQ-SEC-072 item 2 | `setting.observation_window` | TC-LEAK-081 |
| REQ-SEC-075 item 2 | `factor.disable` | TC-AUTH-039 |
| REQ-SEC-076 item 5, REQ-CRYPT-111 item 9 | `factor.bind`, `factor.remove`, `factor.reset`, `recovery_codes.issue` | TC-AUTH-037, 044, TC-CRYPT-011 |
| REQ-SEC-077 item 5 | `account.recovery`, `recovery_codes.issue` | TC-AUTH-043 |
| REQ-CRYPT-071 (tamper evidence) | REQ-AUD-030 to 045 | TC-CRYPT-013, TC-CRYPT-024 |

For review by the security model owner: REQ-AUD-001, 002, 011, 020, 021, 023, 051, 060, 061, 070 and 071. For review by the crypto architect: REQ-AUD-010 to 013, 020 to 025, 030 to 045, 050, 060 to 063.
