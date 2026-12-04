# Open issues

Informative. Choices this draft needs that no ruling has yet settled. Requirements that depend on one are marked **Provisional** and name the issue. Identifiers are stable; resolved issues stay listed with the ruling. Issues OI-01 to OI-17 were resolved on 2026-11-28, and OI-18 to OI-24 on 2026-12-03. OI-25 to OI-32 are open.

## Open

Raised 2026-12-04 (BP-26, slice 2b). OI-25 awaits a ruling by the project owner; slice 2b does not depend on it. OI-26 and OI-27 are recorded for slice 3, where the features they concern are built; the slice 2b server offers no reject reason field and creates no account with an admin-set password, so neither blocks it. OI-28 is recorded for slice 2c, where the account name and password hash move into the sealed person record.

The audit log mechanics that slice 2b relies on are specified in `spec/audit-log.md` (BP-27), on the three conditions set for them: an action and its audit record commit together or not at all (REQ-AUD-020); TC-CRYPT-013 verifies the chain through the setup CLI's verification command, or in a test build the inspection hook, until the admin page exists (REQ-AUD-041); and the audit log is built before any slice 2b task that writes an audit record.

Raised 2026-12-04 (BP-27, audit log). OI-29 to OI-32 await a ruling by the project owner. The audit log build depends on OI-30, OI-31 and OI-32, because each changes what that build writes; OI-29 changes only which slice 2b and slice 3 actions also write records. The requirements that depend on them are marked **Provisional** in `spec/audit-log.md` and written as recommended.

### OI-25. Removing the second factors of the only admin

In built-in directory mode, an admin who loses every second factor and every recovery code has one way back, on a server that offers it: an admin reset by another admin (REQ-SEC-076 item 3). The only admin of an org, the default for a small install, has none. Because a factor is then needed at every sign-in (REQ-SEC-017 item 1), that admin cannot sign in at all, and nobody can again approve, manage, restore or erase. The local operator command of REQ-SEC-062 item 4 cannot help: it MUST NOT bind or remove an authenticator, a limit the rulings on sign-in throttling and on operator commands kept deliberately narrow (AB43).

| Option | What it does | Trade-off |
|---|---|---|
| A | No such path. Document that the only admin must keep their recovery codes safe, and recommend a second admin with a factor. | Keeps every operator command away from authenticators. A lost factor plus lost codes leaves the deployment without an admin for good. |
| B | A local operator command that removes (never binds) every second factor and recovery code of one named account. It runs only when that account is an admin and no other enabled admin of the org has an active second factor, so it is the escape for the only admin and nothing more. Same conditions as the CLI key actions of REQ-SEC-067: a local command, never reachable through a network listener; a reason is required; recorded in the audit log as "local operator" with the OS user; the holder and every admin are notified through the channels of REQ-SEC-062 item 4; every session of the account is revoked. It issues no session, device token or access token and sets no password. In a deployment the provider operates, provider staff need the customer's written approval per event (REQ-CRYPT-110). | With the local key provider, host access already holds the key file and can read every item and account record, so the command grants nothing host access lacks; it turns database surgery into an audited and notified path. It gives host access a power over authenticators that REQ-SEC-062 item 4 withholds today, so it needs the owner's ruling. |

Recommendation (security model owner): B. Requirements that would change: REQ-SEC-062 item 4 (a stated exception) and REQ-SEC-076 item 1, plus a new requirement for the command; TC-AUTH-046 is reserved for its case.

### OI-26. Storing a rejection reason at rest

REQ-WRT-040 lets a steward give a reason, shown only to that steward (REQ-PROV-010). No key or record type is specified for it. The version's data key is used for encryption only at version creation (REQ-CRYPT-040, REQ-CRYPT-125), and the audit log is the wrong place, because its key does not follow the version and the reason would outlive the version's erasure (REQ-CRYPT-071).

| Option | What it does | Trade-off |
|---|---|---|
| A | Seal the reason under the version's data key, with its own record type in the AAD (for example `event_reason`, the version ID and the event ID), and amend the data key row of REQ-CRYPT-040 to allow it. | Cheapest; erased with the version (REQ-CRYPT-054). Changes a stated invariant of the data key. |
| B | A random key per reason, wrapped like the version's data key and deleted with it. | Keeps the invariant; one more keyring record per reason and more code on every delete path. |

Recommendation (crypto architect): A, decided in slice 3 when a reason field is first offered.

### OI-27. An account created with a password the admin chose

Version 0.1 does not yet define how an admin creates a built-in account; slice 2b creates only the first admin, through the setup CLI. Once an admin creates accounts with an initial password, that admin can sign in as the new user before they do, bind a factor (REQ-SEC-076 item 2 allows the first binding with the password alone) and read the user's private items, which breaks REQ-PRIN-018 (admin is not a read override).

| Option | What it does | Trade-off |
|---|---|---|
| A | An account created with an admin-set password MUST set a password of its own at its first sign-in, before any other action, binding a factor included; the holder and every admin are notified of that change. | Small; the admin still knows the password until the first sign-in, so whoever signs in first wins, but the change is announced. |
| B | No initial password: a one-time enrolment code, handed over outside the brain, with which the holder sets the password. | The admin never knows a password; one more single-use secret to specify, store and expire. |

Recommendation (security model owner): A, with B as an alternative; decided in slice 3 with account creation on the admin page.

### OI-28. Rolling back the sealed person record

A database writer (CA4) can put back an earlier sealed copy of a person record, and, while the account name and password hash are kept outside the record, delete the record so that the account looks like one with no second factor (`spec/security/crypto/key-management.md` section 1.3 item 10, `spec/security/threat-model.md` R16). Version 0.1 states the limit and adds no mechanism.

| Option | What it does | Trade-off |
|---|---|---|
| A | No mechanism; the limit stays stated. | No cost. A rollback by a database writer goes undetected except through the audit log. |
| B | A record generation floor in the keyring. The record's plaintext and AAD carry a generation number; the person key row in the keyring holds the lowest generation the server accepts. A change seals generation n+1 in the item store, commits, then raises the floor to n+1, so a failure in between leaves the floor behind, never ahead. A record below the floor fails to open (integrity alert, REQ-CRYPT-111 item 5), and a missing record while the floor is above zero fails closed, which also closes deletion. The restore procedure (REQ-CRYPT-062) lowers the floor to the restored record. | One keyring column, one keyring write per record change, one restore rule and one more TC-CRYPT-033 run. It protects against a database writer who cannot also write the keyring (a separate role), not against one who holds both. It adds nothing while the password hash is outside the record. |

Recommendation (crypto architect): A in slice 2b, B decided with the slice 2c specification that seals the account name and password hash into the record.

### OI-29. Which actions the audit log records

The requirements name today: deletes, restores, rollbacks and erasures, the system reject, changes of an account's email address and display name, password re-enables, signing key rotation and revocation, observation window changes, and the binding, removal, reset, disable and recovery of second factors (REQ-AUD-070). Section 1.3 item 8 of `spec/security/crypto/key-management.md` and residual R16 count on the audit log to show "each lifecycle change the server makes", so that a status a database writer sets (for example `withheld` back to `published`) has no matching record. Approvals, declassifications, steward rejections and cascade withholds are recorded only as provenance events, which sit unchained in the item store, and admin changes to grants, scope mappings, steward roles and agent status are not recorded anywhere.

| Option | What it does | Trade-off |
|---|---|---|
| A | Only the actions named today. Section 1.3 item 8 and R16 are narrowed to what is recorded. | No extra records. A database writer's change of a shared status, a grant or a mapping cannot be told apart from a change the server made. |
| B | A, plus REQ-AUD-071: every change into or out of a shared status (an approval with the predecessor it supersedes, a declassification, a steward reject, a cascade withhold), and in slice 3 every admin change on the REQ-SEC-048 list. | One record per human approval or admin action and one per cascade. Section 1.3 item 8 then holds as written. Slice 2b writes approve, declassify and reject records. |

Recommendation (spec author): B. Requirements that change: REQ-AUD-071 (Provisional now), and under A, section 1.3 item 8 of `key-management.md` and R16.

### OI-30. Detecting removal of the newest audit records

The chain detects a changed, removed, inserted or reordered record anywhere except at the end: a database writer (CA4) who deletes the newest records, and the chain head kept with them, leaves a shorter chain that verifies (REQ-AUD-040). Kept heads catch it only where the operator keeps them outside the deployment (REQ-AUD-044, REQ-AUD-045); a small install usually keeps none.

| Option | What it does | Trade-off |
|---|---|---|
| A | Kept heads only: the setup CLI prints the head, the server SHOULD export it, and verification checks heads given to it. | Nothing more to build. Removal of the newest records goes undetected wherever no head is kept, for example the records of a factor binding by an attacker who also holds item store write access. |
| B | A, plus a chain floor in the keyring (REQ-AUD-032): the `seq` and MAC of the newest appended record, raised after each appending commit, lowered only by a restore (REQ-AUD-063). | One keyring row, one keyring write per appending transaction and one restore step. Detects removal by a party who can write the item store but not the keyring, which has its own storage and credentials (REQ-CRYPT-011); not by a party who can write both. A failure between the two commits leaves the floor behind the head, never ahead. The same pattern as OI-28 option B. |

Recommendation (spec author): B, decided before the audit log build, because the floor is part of every append. Requirements that change: REQ-AUD-032, REQ-AUD-040 item 6 and REQ-AUD-063 item 2 (Provisional now) are removed under A.

### OI-31. Audited actions whose effect is outside the item store

REQ-AUD-020 puts an action and its record in one item-store transaction. Signing key rotation and revocation commit their effect in the keyring or in a key provider, and the provider-staff disable of REQ-CRYPT-116 only in the key provider, so they cannot share a transaction with their record.

| Option | What it does | Trade-off |
|---|---|---|
| A | Record first: commit the audit record, then make the change; on a failure the server reports, append an `action.failed` record (REQ-AUD-021). | No such change takes effect without a record. A stop between the two leaves a record of a change that did not happen, which the key lifecycle log (REQ-CRYPT-072) shows. No reconciliation code, and the serving credentials keep no read access to the key lifecycle log. |
| B | Change first, then record; at startup, append a record for every key lifecycle log entry of an audited action that has none. | Every record matches an effect, eventually. A stop between the two leaves an effect without a record until the next start. The server must read the key lifecycle log (the reference server's serving role cannot today) and link its entries to actions. |

Recommendation (spec author): A. Requirement that changes: REQ-AUD-021 (Provisional now) and the `action.failed` row of REQ-AUD-070.

### OI-32. How long audit records are kept

Records hold no content and refer to people only by handle (REQ-AUD-011), but a free-text reason an admin or local operator gives is kept as long as its record (REQ-AUD-013), and records outlive every erasure (REQ-AUD-061).

| Option | What it does | Trade-off |
|---|---|---|
| A | For the life of the deployment in version 0.1 (REQ-AUD-060). | Nothing to build, no role that may delete records, and audit epoch keys are kept as long. A reason that names a person stays as long; REQ-AUD-013 asks the page or command to warn. |
| B | A retention period the deployment sets, at least 12 months (the retention of break-glass logs, ruling R11), after which the oldest records are removed by credentials other than the serving ones; an in-chain record names the first kept `seq` and the MAC before it, so verification starts there, and an epoch key is destroyed with its last record (REQ-CRYPT-042). | Bounds how long handles and reasons are kept. More to build and test: a second storage role, the expiry record, verification from an anchor, and key destruction. |

Recommendation (spec author): A for version 0.1, with B when a deployment needs a retention limit. Requirement that changes: REQ-AUD-060 (Provisional now).

## Resolved

### Resolved on 2026-12-03

Raised in the slice 2a specification review (BP-21), with the conditions of the security model owner and the crypto architect folded into the recommended option. The project owner chose the recommended option for each.

| Issue | Ruling | Rationale |
|---|---|---|
| OI-18. Reads that a restore loses | Option B, write pause: every call that creates a version returns `unavailable` for one observation window after a restore. The pause starts with the documented restore, and at startup when the read log markers of the item store and the read log store are missing or unequal while versions exist; its resume time is stored and is the longer of the restored and the in-force window; it is checked before any named version or scope is looked up; there is no override (REQ-SEC-071, REQ-CRYPT-062). A restore the server cannot detect stays residual risk R10. | Every write after the pause has a complete read log behind it, and the pause depends only on server-wide state, so it is no oracle. |
| OI-19. How a rate-limited tool call is answered | Option A: HTTP 429 with `Retry-After`, decided after the access token is verified, keyed on the verified request context, the same answer whatever the call names; a refused call does not count against the limit (REQ-TOOL-014). | Reuses HTTP standards with no schema change and keeps `unavailable` meaning "cannot check access"; a client that keeps retrying does not lock out its human and agent. |
| OI-20. Steward reads on the approval page and the read log | Option A: every version whose title or content the approval page shows is recorded in the read log under the signed-in human, with its recorded scope (REQ-SEC-070 item 5). A later ruling the same day extends this to versions the admin page shows, such as withheld versions. | The read log is keyed on the person, not the channel; the steward, who sees the most unpublished material, is observed like every other reader. |
| OI-21. Binding `private` versus `pending` and the target scope in the person-wrap AAD | Option B: a person-wrapped data key binds the writer, the scope ID, the status class and the target scope ID, in AAD layout 2; proposing, withdrawing and every return to `private` rewrap the data key without re-encrypting content (REQ-CRYPT-022, 032, 122, 127). The shared statuses stay unbound, a limit stated in section 1.3 item 8 of `spec/security/crypto/key-management.md`. | Stops a database writer from showing a person's private item to a steward, and fixes the format before data is written in it. |
| OI-22. Key file mode check on Windows | Option A: the refusal stays; the refusal message and the quickstart tell Windows users to keep the deployment in the WSL file system (REQ-CRYPT-119). | A safe default on every platform; a setting to accept a loose mode would be copied into every guide. |
| OI-23. Bounds and change control for the observation window | Option B: at least 1 and at most 24 hours (MUST); changed on the admin page with a fresh sign-in and an audit record of the old and new value; a lowered window is in force only once the earlier window has passed since the change (REQ-SEC-072). | Closes the bypass of a zero window, and bounds the read log's exposure and the restore pause to one day. |
| OI-24. Display name when a person record fails to open | Option B as amended by the security model owner: the version is returned, and the reference has no `display_name` and no `pseudonymised`, as for a person record with no display name; one integrity alert per record per period; a failure on the version itself stays `not_found` and a key service outage stays `unavailable`; the person record never feeds an access decision (REQ-AUTHZ-043, REQ-PROV-009). | One tampered person record cannot hide all of one person's work, and the answer has a normal shape that reveals nothing. |

### Resolved on 2026-11-28

| Issue | Ruling | Rationale |
|---|---|---|
| OI-01. Deleting a shared item | Confirmation link and approval page, never direct (REQ-SEC-040). | A deleted shared item affects everyone in the scope, so a human confirms it outside the agent. |
| OI-02. Derived items when a source is removed | They become `withheld`, never removed automatically (REQ-SEC-038, `REQ-ERA-011`). | Hides possibly tainted knowledge at once without destroying work a steward may want to keep. |
| OI-03. Scope of a successor | Same scope as the predecessor (REQ-AUTHZ-041, `REQ-WRT-030`). | A correction must not move knowledge to a wider or narrower audience. |
| OI-04. Version numbers | Count only versions published in the same scope; private and pending versions carry none (`REQ-ITEM-022`). | Stable for every member of the scope and never reveals drafts or proposals. |
| OI-05. Rejecting through an agent | Allowed for stewards with a reject grant (REQ-SEC-032). | Rejecting only narrows visibility. |
| OI-06. Does removing a published version restore its predecessor? | Rollback moves the predecessor to `withheld` and a steward restores it with one action; a delete never restores (`REQ-ERA-012`, `REQ-ERA-032`). Restoring a version withheld because of a removed source in another scope also needs that scope's steward (`REQ-WRT-061`). | Nothing comes back into view without a steward seeing it. |
| OI-07. Pseudonym mapping | One random person handle from the first sign-in; erasure makes it unresolvable and rewrites nothing (REQ-SEC-046, REQ-CRYPT-050, `REQ-PROV-009`). | Records and backups never hold a name, and rollback by writer keeps working after erasure. |
| OI-08. Project domain for identifiers | `witanprotocol.dev`: extension identifier `dev.witanprotocol/witan`, schema `$id` base `https://witanprotocol.dev/schemas/0.1/`, PROV namespace `https://witanprotocol.dev/ns/0.1#` (`REQ-EXT-001`). | An extension identifier can never change, so it follows the project domain. |
| OI-09. Label vocabulary | Deployment-defined (`REQ-ITEM-031`). | Fits each company's existing scheme; labels carry no access meaning in version 0.1. |
| OI-10. Tool set and names | Keep `brain_list_scopes` and the `brain_` prefix. | Agents need scope ids, and the prefix describes the tools to models independently of the product name. |
| OI-11. URL-mode elicitation for confirmation links | Link in the tool result only in version 0.1 (`REQ-WRT-028`). | Works in every client, and a client's accept can never be mistaken for approval. |
| OI-12. Where extension-only data goes | Optional fields in `structuredContent` (`REQ-EXT-008`). | One output schema; SDKs read one place. |
| OI-13. Proposing an existing private item, and withdrawing a proposal | Eleven tools: `brain_propose` and `brain_withdraw` change the state of the same version (T14, T15). | Proposals keep their recorded sources and withdrawing keeps the writer's copy. |
| OI-14. Size limits | Title 200, content 16384 characters (`REQ-ITEM-041`). | Fixed limits are simple to test; long documents stay in their source system and are cited. |
| OI-15. Confirmation link lifetime | 1 hour by default, 24 hours at most (`REQ-WRT-027`). | Short exposure of a leaked link; the page lists pending items without a link anyway. |
| OI-16. Private versions derived from a source that is later removed | Option B: proposing is allowed, and a removed source is checked against its recorded scope as if it still existed; an incompatible one needs a declassification by a steward of that scope, and without one the proposal does not reach the target stewards (`REQ-WRT-037`). | Fails closed: deliberately removed knowledge never reaches a wider scope without the scope that removed it, and the rule matches restore (REQ-SEC-053). |
| OI-17. Rejection reasons for the writer | Option A: no `reason` in any tool result, including a steward's rejection reason (`REQ-PROV-010`). | One filtering rule to test, and no steward text can reveal a hidden source through a tool. |
| On-behalf-of in version 0.1 | Out of scope; custom apps sign in through the brain (REQ-PRIN-020, `spec/layers.md`). | No token exchange is needed for the first deployments. |
