# Open issues

Informative. Choices this draft needs that no ruling has yet settled. Requirements that depend on one are marked **Provisional** and name the issue. Identifiers are stable; resolved issues stay listed with the ruling. Issues OI-01 to OI-17 were resolved on 2026-11-28.

## Open

Raised 2026-12-03 (BP-21). Each awaits a ruling by the project owner. Where the security model owner and the crypto architect reviewed an issue, their conditions are written in; they are part of the recommendation, not yet requirements.

### OI-18. Reads that a restore loses

The read log is in no logical dump or backup the server makes or documents, and every restore empties it (REQ-SEC-057, REQ-CRYPT-118 item 2), so after a restore it is empty. A person who read a group item in the observation window before the restore, through any agent, can write a summary right after it, and the summary records no observed source: the laundering check (REQ-SEC-035 to 037) does not see the group item. A crash no longer has this effect, because the read log survives a crash (REQ-CRYPT-118 item 1). Today this is residual risk R10 in `spec/security/threat-model.md`, accepted in the threat model but not ruled on.

| Option | What it does | Trade-off |
|---|---|---|
| A | Keep R10 as a known limit. Document it. | No cost to availability. A laundering gap of one observation window (8 hours by default) after every restore. Restores are rare and run by an operator. |
| B | Write pause. Until the observation window has passed since the restore completed, the server answers every tool call that creates a version (`brain_remember`, `brain_supersede`) with `unavailable`, and the admin page shows when writes resume. Reads, proposing existing versions and withdrawing go on as normal. | Closes the gap: every write after the pause has a complete read log behind it. `unavailable` depends only on server-wide state, so it is no oracle. Cost: up to 8 hours without new writes after a restore (less if the admin has set a shorter window). |
| C | Taint marker. Versions written within the window after a restore carry a server-side flag, and proposing such a version, or one that has it in its effective source set, needs a confirmation on the approval page before it reaches the target stewards. | Writes go on. But no steward is the right one to confirm (the lost sources are unknown), so the confirmation is by an admin who cannot see what was lost; a new page flow for a rare event. |
| D | Back up the read log separately, kept no longer than the window. | Contradicts REQ-SEC-057 (the read log is reading-habit data that must not outlive the window); a backup is seldom less than a window old, so it rarely helps. |

Recommendation: B. Proposed wording, to be added to `spec/security/access-model.md` if ruled: "After every restore of the deployment from a backup, until the observation window has passed since the restore completed, the server MUST answer every tool call that creates a version with `unavailable` and store nothing, and the admin page MUST show when writes resume. The pause MUST NOT be shortened by any setting changed after the restore."

Both reviewers agree with B, on these conditions (to be folded into the wording above if B is ruled):

1. **Trigger, fail closed.** The pause starts as part of the same restore step that runs REQ-CRYPT-115 and empties the read log (REQ-CRYPT-118 item 2). It also starts on its own when the server cannot tell that no restore happened: the security model owner proposes a random read log epoch kept in both the item store and the read log store, with the pause started at startup when the two differ, or when the read log store's marker is missing while the item store holds versions; the crypto architect proposes the second test alone (the read log store missing or uninitialised while the item store holds any version). Either catches a logical restore done by hand and a lost read log volume. A volume snapshot of both stores restored outside the documented procedure cannot be detected, as for REQ-CRYPT-115; R10 stays the residual risk for that case only. A fresh install, with no versions, does not pause.
2. **Calls covered.** Every path that creates a version: `brain_remember` (private, and with a target scope, which creates a pending version), `brain_supersede`, and any later import or extension method. Approving proposals made before the restore goes on, because their sources were recorded before the backup.
3. **End time.** Fixed and stored when the pause starts, so a restart during the pause does not end it; measured on the server clock; the longer of the window in the restored configuration and the window in force at the restore.
4. **Order.** The pause is checked while the request context is established, before any named version or scope is looked up (REQ-AUTHZ-043), so a write into a group scope and into the private scope are refused the same way.
5. **No override.** No admin "resume now" in v0.1: an admin cannot know what was read, and an override would recreate option A with a click. If an override is wanted, it needs fresh sign-in (REQ-SEC-048) and an audit record.

If an 8-hour write pause is not acceptable, the crypto architect's fallback (better than C): writes continue, but each version written during the window carries a server-side class M flag, and neither it nor any version whose source set or chain reaches it can be proposed or published. No confirmation is needed; the cost is notes that stay private for good. D stays out. Related: the observation window has no upper limit today, so the pause, and the read log as a reading record, grow with it; the crypto architect suggests a cap (for example 24 hours), which needs its own ruling (OI-23).

### OI-19. How a rate-limited tool call is answered

MCP 2026-07-28 requires servers to rate limit tool invocations but does not say how a limited call is answered. REQ-TOOL-014 fixes what the limit may depend on (the request context only); item 2, the form of the answer, is **Provisional** on this issue.

| Option | What it does | Trade-off |
|---|---|---|
| A | HTTP 429 with `Retry-After` (RFC 6585, RFC 9110), before the JSON-RPC message is processed. | Reuses HTTP standards and needs no schema change; cheap to apply early, before any lookup. Clients surface it as a transport error, so the model may get no actionable text. |
| B | The existing `unavailable` tool error. | No new code. Its meaning ("cannot check access") becomes wrong, and a limit cannot be told from a fail-closed fault. |
| C | A new tool error code `rate_limited` in `schemas/error.schema.json`, with an optional retry hint. | Most useful to an agent, which can wait and retry. Changes the closed error enum, so every client and SDK sees a fifth code. |

Recommendation: A, as written provisionally in REQ-TOOL-014. The security model owner agrees with A on the condition, now written into REQ-TOOL-014 items 1 and 2, that the 429 is decided after the access token is verified, that the limit is keyed on the verified request context, and that its body is the same whatever the call names.

A second question under this issue: does a call refused by the limit count against it? Either answer meets REQ-TOOL-014 item 1, since both depend only on the verified context and treat every call the same, and neither changes the cost of a flood (the 429 is decided after token verification, and unverified requests are limited separately). (i) It counts: a client that keeps retrying keeps the human and agent locked out for as long as it retries. (ii) It does not count: the pair recovers when the limit's period turns, as in a token bucket. Recommendation (security model owner and spec author): (ii), a refused call does not count against the limit, applied the same to every call whatever it names (item 1) and stated in the documented limits (item 4).

### OI-20. Steward reads on the approval page and the read log

From slice 2b, stewards read pending versions on the approval page. REQ-SEC-070 records reads that tool results carry; it says nothing about the approval page. No effect on slice 2a, where only the writer reads a pending version.

| Option | What it does | Trade-off |
|---|---|---|
| A | Record them. Every version whose title or content the approval page shows is recorded in the read log under the steward's person handle, with its recorded scope (for a pending version, its target scope, REQ-SEC-052). | The read log is keyed on the person, not the agent, and REQ-SEC-035's "through any agent" is meant to catch a human who relays between channels; this closes "review on the page, then ask my agent to write it up for the org scope". Cost: a steward's notes in the window carry the reviewed proposals as observed sources; writing into the same scope stays compatible, other scopes need a declassification the steward can usually confirm. |
| B | Do not record them. Treat page reading as human retelling (`spec/security/access-model.md` section 5.1; residual risk R13 in `spec/security/threat-model.md`). | Simpler. Leaves the steward, the person who sees the most unpublished material, as the one reader whose reads are never observed. |

Recommendation (security model owner): A, as a new item of REQ-SEC-070 in the slice 2b spec change.

### OI-21. Binding `private` versus `pending` and the target scope in the person-wrap AAD

The AAD of a data key wrapped under a person key binds the writer, not whether the version is `private` or `pending`, and not its target scope (REQ-CRYPT-022, 122). From slice 2b, when stewards read pending versions, a database writer (CA4) who is or knows a steward of a scope can set a person's private item to `pending` with that scope as target, and the steward's read then opens it. This is one of two class M edits found that can expose another person's private content; the other, moving a private item into another person's private scope while keeping its writer, is below. Section 1.3 item 8 of `spec/security/crypto/key-management.md` states the limit whatever is ruled.

| Option | What it does | Trade-off |
|---|---|---|
| A | Do not bind. Keep the limit stated in section 1.3 item 8. | No cost. The exposure above stays possible from slice 2b. |
| B | Bind the status class (`private` or `pending`) and the `target_scope_id` (empty when private) in the AAD of person-wrapped data keys. Proposing and withdrawing rewrap the data key in the keyring: one unwrap and one wrap under the same person key, no content re-encryption, the same cross-database pattern as publication (REQ-CRYPT-032). Shared-wrap statuses stay unbound, with the same-audience limit stated. | Closes the exposure. Slice 2a fixes the AAD format and already creates pending versions, so adding the fields later means rewrapping every stored key. The informative note under the table in section 3.2 of `key-management.md` ("proposing ... keep the existing wrapping") changes, and TC-CRYPT-006 gets a variant run from slice 2b: PA set to pending with target S-fin, read by an S-fin steward, gives NX-EQ. |
| C | B, and also bind the shared statuses (`published`, `superseded`, `withheld`), rewrapping on every supersede, withhold and restore. | Also stops a database writer from un-withholding a version. Adds a keyring write to each of those transitions, and cascades touch many versions at once, for an exposure within the same audience. |

Every option, A included, also adds the scope ID of the version to the person-wrap AAD; REQ-CRYPT-022 and 122 change with the ruling. This needs no extra rewrap, because the scope of a `private` or `pending` version never changes while its data key is person-wrapped (publication and rejection rewrap anyway). It closes the second edit: a database writer who moves a private item into another person's private scope while keeping its writer. That edit does not pass a `brain_get` (the PDP decides private-scope ownership from its own records, REQ-AUTHZ-018), but it could surface through a path that filters by scope ID rather than by writer, such as the search pre-filter of REQ-AUTHZ-020. With option B the person-wrap AAD binds the writer, the scope ID, the status class and the target scope ID.

Recommendation (crypto architect): B, decided before slice 2a fixes the AAD format.

### OI-22. Key file mode check on Windows

REQ-CRYPT-119 item 4 refuses a key file that users other than its owner can write. Docker Desktop on Windows shows a file bind-mounted from a Windows folder as mode 0777, and `chmod` does not change it; compose file secrets are bind mounts. A small business that clones the repository into a Windows folder and runs `docker compose up` gets a server that refuses to start, and the read-access warning always fires. Write access to the file mostly allows denial of service (a replaced file gives a KEK ID mismatch and a refusal); the confidentiality risk is read access, which is only a warning.

| Option | What it does | Trade-off |
|---|---|---|
| A | Keep the refusal (MUST). The refusal message and the quickstart tell Windows users to keep the deployment folder inside the WSL file system. | Safe default; one more instruction for Windows users. This is the current text, with the hint in the informative note. |
| B | Lower the refusal to a SHOULD warning. | Works everywhere; drops the guard on Linux hosts too. |
| C | Refuse, with a documented setting to accept a loose mode. | A setting that gets copied into every guide, so the guard is off in practice. |

Recommendation (crypto architect): A.

### OI-23. Bounds and change control for the observation window

REQ-SEC-035 sets the observation window to 8 hours by default, "configurable by an admin", with no floor, no cap and no change control. REQ-SEC-048 does not list changing it, no audit record is required, and a lowered window applies at once. Two problems follow. On the short side, an admin (or anyone holding an admin page session) can set the window to 0, have an agent read group items, write a summary with no declared sources and propose it to the org scope: no observed source is recorded, so no declassification is asked (REQ-SEC-036, 037), and setting the window back leaves no trace. On the long side, a window of days or weeks turns the read log into a long who-read-what record (REQ-SEC-057 says it exists only to compute observed sources), lets a volume snapshot or physical copy hold more of it (REQ-CRYPT-118 item 2), and lengthens the OI-18 restore pause by the same amount.

| Option | What it does | Trade-off |
|---|---|---|
| A | No bounds; document the setting. | No cost. Leaves both problems above. |
| B | Bounds and change control, all MUST: the window is at least 1 hour and at most 24 hours; changing it is a REQ-SEC-048 action (fresh sign-in) and is recorded in the audit log with the old and the new value; a lowered window applies to the laundering check only once the previous window has passed since the change, so it never shortens the window for reads already recorded. | Closes the short-side bypass and bounds the read log's privacy exposure, physical copies and the restore pause to one day, which covers a working day plus overnight. Cost: an organisation that wants a longer window cannot have one; a human who waits longer and retells is already residual risk R13. |
| C | Change control only (fresh sign-in, audit record, delayed lowering), without a floor or cap. | Makes a change visible and slows the bypass, but a window of 0 or of weeks stays possible. |

Recommendation (security model owner, with the crypto architect's cap): B. Proposed wording, to be added to REQ-SEC-035 if ruled: "The observation window MUST be at least 1 hour and at most 24 hours. Changing it is a REQ-SEC-048 action and MUST be recorded in the audit log with the old and the new value. A lowered window MUST apply to the laundering check only once the previous window has passed since the change."

### OI-24. Display name when a person record fails to open (slice 2c)

When the server resolves `display_name` (REQ-PROV-009) for a version the caller may read and the person record of that person fails to open (a tampered or swapped record), REQ-AUTHZ-043 row 1 would answer the whole version `not_found`. A database writer (CA4) could then hide every item one person wrote by tampering with one record. No effect before slice 2c, which resolves display names.

| Option | What it does | Trade-off |
|---|---|---|
| A | Keep row 1: `not_found` for the version, plus an integrity alert. | One rule for every cryptographic failure. A whole person's work can be hidden by one edit. |
| B | Answer the version, omit `display_name` exactly as for an erased writer, and raise the content-free integrity alert (REQ-CRYPT-002). The answer MUST be identical in shape to the erased-writer case. | Removes the availability attack. The omitted name is already the normal shape for an erased writer, so the answer gives a permitted reader nothing new and is no oracle. Adds a second rule to row 1 of REQ-AUTHZ-043. |

Recommendation (crypto architect): B. The security model owner owns the REQ-AUTHZ-043 row and has not yet agreed; this stays open until both agree and the user rules.

## Resolved

All resolved on 2026-11-28.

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
