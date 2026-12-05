# Open issues

Informative. Choices this draft needs that no ruling has yet settled. Requirements that depend on one are marked **Provisional** and name the issue. Identifiers are stable; resolved issues stay listed with the ruling. Issues OI-01 to OI-17 were resolved on 2026-11-28, OI-18 to OI-24 on 2026-12-03, OI-29 to OI-33 on 2026-12-04, and OI-35 on 2026-12-05. OI-25 to OI-28 and OI-34 are open.

## Open

Raised 2026-12-04 (BP-26, slice 2b). OI-25 awaits a ruling by the project owner; slice 2b does not depend on it. OI-26 and OI-27 are recorded for slice 3, where the features they concern are built; the slice 2b server offers no reject reason field and creates no account with an admin-set password, so neither blocks it. OI-28 is recorded for slice 2c, where the account name and password hash move into the sealed person record.

The audit log mechanics that slice 2b relies on are specified in `spec/audit-log.md` (BP-27), on the three conditions set for them: an action and its audit record commit together or not at all (REQ-AUD-020); TC-CRYPT-013 verifies the chain through the setup CLI's verification command, or in a test build the inspection hook, until the admin page exists (REQ-AUD-041); and the audit log is built before any slice 2b task that writes an audit record.

Raised 2026-12-04 (BP-27, audit log review round). OI-34 awaits a ruling by the project owner. The audit log build does not depend on it: only the value written in one field changes.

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

### OI-34. The `actor` of a local operator in audit records

REQ-SEC-067 item 1 and REQ-CRYPT-114 require the audit record of a setup CLI key action to name the operating system user the command ran as, and REQ-AUD-010 records it in `actor` for every local operator action. An operating system user name is often a person's name or account name, which REQ-AUD-011 bans in every other field; it is class M, kept for the life of the log (REQ-AUD-060), and no erasure reaches it. Inside `docker compose exec` it is almost always `root` or `node`, so there it identifies nobody. The `actor` of provider staff is already an opaque identifier, never an email address or name (REQ-AUD-010).

| Option | What it does | Trade-off |
|---|---|---|
| A | Keep the operating system user in `actor` (the text as it stands). | Follows the ruling behind REQ-SEC-067 item 1. A user name that identifies a person outlives that person's erasure; in a container it is usually a fixed user and attributes nothing. |
| B | `actor` empty for `local_operator`, as for `system`; the record shows only that a local operator acted. | No personal data in the audit record of a local command. Amends the ruling behind REQ-SEC-067 item 1; REQ-AUD-010, REQ-SEC-067 item 1, REQ-CRYPT-114, the schema and TC-AUTH-035 (g2) change. |
| C | A fixed value `host` for `local_operator`. | As B, with a field that is never empty. |

Recommendation (security model owner): B. The text follows A until the owner rules, because the earlier ruling names the operating system user.

## Resolved

### Resolved on 2026-12-05

Raised in the review of the audit log build (BP-27). Ruled by the coordinator under the project owner's delegation for this work (#162), pending the owner's confirmation.

| Issue | Ruling | Rationale |
|---|---|---|
| OI-35. Creating the first admin after a first-run setup that stopped after the chain floor | Option A: first-run setup run again creates the missing first admin and nothing else, only when the keyring holds an org key, a chain floor at `seq` 1 whose tag verifies and no start marker, the log verifies and holds `audit.start` alone, and the whole item store holds no account of any kind and no sealed data; the first admin's creation is recorded as `account.create` in the same transaction (REQ-AUD-025, 070, REQ-PRIN-017). | One way back for every interrupted setup. A separate command (option B) adds a name with the same conditions and no security gain; no resume (option C) makes a fresh install wipe its stores. The `account.create` record makes "the log holds `audit.start` alone" mean that no first admin was ever created, so deleting the accounts later does not reopen the path. |

### Resolved on 2026-12-04

Raised in the audit log specification (BP-27), with the conditions of the crypto architect and the security model owner from its review round folded into the ruling. Ruled by the coordinator under the project owner's delegation for this work, and reported to the owner.

| Issue | Ruling | Rationale |
|---|---|---|
| OI-29. Which actions the audit log records | Option B: besides the actions named before, every change into or out of a shared status (an approval with the predecessor it supersedes, a declassification, a steward reject, a cascade withhold), and in slice 3 every admin change on the REQ-SEC-048 list (REQ-AUD-071). | Section 1.3 item 8 of `spec/security/crypto/key-management.md`, residual R16 and REQ-SEC-047 ("the affected version IDs") count on it: a shared status, a grant or a mapping that a database writer sets then has no matching record. The cost is one record per human approval or admin action and one per cascade. |
| OI-30. Detecting removal of the newest audit records | Option B as amended in review: a chain floor in the keyring, tagged under the audit MAC subkey, which the serving credentials can only raise and only the documented restore procedure lowers; the keyring's record that the log was started is the first floor, and a server that then finds the log empty fails closed (REQ-AUD-025, 032, 040 item 6, 063). It detects removal by a party without the org key who cannot write the keyring, or who can but holds no earlier tagged floor value (from a keyring backup or old row versions), and a hand-loaded older item store. Not a party who holds an earlier floor value and writes both stores. In the reference install one database owner holds both stores, so there the protection rests on the tag and on the serving role being unable to lower the floor. | Without it, a small install that keeps no heads never detects removal of the newest records, which are the factor and email records an account takeover wants gone. The cost is one keyring row, one keyring write per appending transaction and one restore step. |
| OI-31. Audited actions whose effect is outside the item store | Option A: the record is committed in its own item-store transaction first, then the change is made, and an `action.failed` record follows a reported failure; a second record of the same action carries a key version that a key provider returns; `token.issue` is recorded before the `sign` call (REQ-AUD-021). | No key change without a record, no reconciliation code, and the serving credentials need no read access to the key lifecycle log. A record of a change that did not complete is visible and explained by `action.failed` or by the key lifecycle log. |
| OI-32. How long audit records are kept | Option A for version 0.1: for the life of the deployment (REQ-AUD-060). This holds only while no record of `token.issue` is written. Retention is to be ruled again before any deployment uses a provider-held signing key, and before the hosted service, because each access token then leaves a lasting record of a person handle and a time. The choices then include option B (a retention the deployment sets, at least 12 months, with an in-chain expiry record and a separate deleting role) and an option C for the crypto architect to assess: seal the subject handle of each `token.issue` record, and any `request_ref`, under a seal key per retention period, and destroy each period's key once its records pass the retention, keeping every record and its MAC, so the chain still verifies and only the sealed values go. | Records hold handles, fixed vocabulary and numbers, and no free-text reason. Option A also keeps for life the operating system user names of local operators (OI-34), the identifiers of provider staff, and, under a provider-held signing key, one `token.issue` record per access token. Option B bounds how long these are kept, at the cost of a second storage role, the expiry record, verification from an anchor and key destruction. |
| OI-33. Whether the audit view shows records whose every version and scope is hidden | Option B: such records are shown with the one count-free marker of REQ-AUD-051 (actor, action and time, nothing about the versions or scopes), as exception 3 of REQ-AUTHZ-031. | The log exists for oversight of destructive and access-changing actions; who deleted or approved something, and when, is the least an admin needs to investigate an incident. The view reveals activity timing, not content or quantity. Option A (leave such records out) would hide a private delete, or an approval in a scope the admin is not in, from every admin; the export would still hold it. |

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
