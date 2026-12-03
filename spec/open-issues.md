# Open issues

Informative. Choices this draft needs that no ruling has yet settled. Requirements that depend on one are marked **Provisional** and name the issue. Identifiers are stable; resolved issues stay listed with the ruling. Issues OI-01 to OI-17 were resolved on 2026-11-28, and OI-18 to OI-24 on 2026-12-03.

## Open

None.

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
