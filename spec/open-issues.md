# Open issues

Informative. Choices this draft needs that no ruling has yet settled. Requirements that depend on one are marked **Provisional** and name the issue. Identifiers are stable; resolved issues stay listed with the ruling. Issues OI-01 to OI-17 were resolved on 2026-11-28.

## Open

Raised 2026-12-03 (BP-21). Each awaits a ruling by the project owner.

### OI-18. Reads that a restore loses

The read log is never backed up (REQ-SEC-057, REQ-CRYPT-118), so after a restore it is empty. A person who read a group item in the observation window before the restore, through any agent, can write a summary right after it, and the summary records no observed source: the laundering check (REQ-SEC-035 to 037) does not see the group item. A crash no longer has this effect, because the read log survives a crash (REQ-CRYPT-118 item 1). Today this is residual risk R10 in `spec/security/threat-model.md`, accepted in the threat model but not ruled on.

| Option | What it does | Trade-off |
|---|---|---|
| A | Keep R10 as a known limit. Document it. | No cost to availability. A laundering gap of one observation window (8 hours by default) after every restore. Restores are rare and run by an operator. |
| B | Write pause. Until the observation window has passed since the restore completed, the server answers every tool call that creates a version (`brain_remember`, `brain_supersede`) with `unavailable`, and the admin page shows when writes resume. Reads, proposing existing versions and withdrawing go on as normal. | Closes the gap: every write after the pause has a complete read log behind it. `unavailable` depends only on server-wide state, so it is no oracle. Cost: up to 8 hours without new writes after a restore (less if the admin has set a shorter window). |
| C | Taint marker. Versions written within the window after a restore carry a server-side flag, and proposing such a version, or one that has it in its effective source set, needs a confirmation on the approval page before it reaches the target stewards. | Writes go on. But no steward is the right one to confirm (the lost sources are unknown), so the confirmation is by an admin who cannot see what was lost; a new page flow for a rare event. |
| D | Back up the read log separately, kept no longer than the window. | Contradicts REQ-SEC-057 (the read log is reading-habit data that must not outlive the window); a backup is seldom less than a window old, so it rarely helps. |

Recommendation: B. Proposed wording, to be added to `spec/security/access-model.md` if ruled: "After every restore of the deployment from a backup, until the observation window has passed since the restore completed, the server MUST answer every tool call that creates a version with `unavailable` and store nothing, and the admin page MUST show when writes resume. The pause MUST NOT be shortened by any setting changed after the restore."

### OI-19. How a rate-limited tool call is answered

MCP 2026-07-28 requires servers to rate limit tool invocations but does not say how a limited call is answered. REQ-TOOL-014 fixes what the limit may depend on (the request context only); item 2, the form of the answer, is **Provisional** on this issue.

| Option | What it does | Trade-off |
|---|---|---|
| A | HTTP 429 with `Retry-After` (RFC 6585, RFC 9110), before the JSON-RPC message is processed. | Reuses HTTP standards and needs no schema change; cheap to apply early, before any lookup. Clients surface it as a transport error, so the model may get no actionable text. |
| B | The existing `unavailable` tool error. | No new code. Its meaning ("cannot check access") becomes wrong, and a limit cannot be told from a fail-closed fault. |
| C | A new tool error code `rate_limited` in `schemas/error.schema.json`, with an optional retry hint. | Most useful to an agent, which can wait and retry. Changes the closed error enum, so every client and SDK sees a fifth code. |

Recommendation: A, as written provisionally in REQ-TOOL-014.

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
