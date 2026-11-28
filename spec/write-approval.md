# Write and approval flow

Requirement prefix: `BP-WRT-`.

## Purpose

Defines how knowledge enters the brain and how it becomes shared. Knowledge written through an agent is private to the writer, who can use it at once. It becomes visible in a group or org scope only after a human steward of that scope confirms it on a web page the agent cannot drive. Shared items are never edited in place: a correction is a new version that goes through the same flow. Every step is recorded in provenance.

## Builds on

- MCP 2026-07-28 tools for the agent-side actions (`spec/tools.md`).
- The MCP URL-mode elicitation security rules (2026-07-28, client/elicitation, "Safe URL Handling" and "Phishing") for the confirmation link: the link is not pre-authenticated, carries no personal data, and the server verifies that the human who opens it is the human it was minted for. BrainProtocol applies the same rules to a link returned in a tool result.
- OAuth 2.1 and OpenID Connect sign-in for the approval page, as defined in `spec/security/`.
- New here: the lifecycle state machine and the rule that approval is a human act outside the agent. No existing standard defines a governed publish step for agent-written knowledge.

## Lifecycle state machine

States are the values of `status` (`schemas/common.schema.json#/$defs/Status`).

| State | Meaning | Visible to |
|---|---|---|
| `private` | Held in the writer's private scope, not proposed | The writer |
| `pending` | Held in the writer's private scope, proposed to `target_scope` | The writer; stewards of the target scope (for review only, `BP-WRT-004`) |
| `published` | Shared in a group or org scope | Members of that scope |
| `superseded` | Replaced by a newer published (or private) version; kept as history | Whoever could see it before |
| `withheld` | Hidden from all retrieval because a source was removed or the version was rolled back (BP-SEC-038, BP-SEC-041) | Nobody through any tool; stewards of its scope on the admin page (BP-SEC-039) |
| `erased` | Removed (`spec/erasure.md`) | Nobody, through any tool |

Visibility is always also subject to the agent grant and the rest of the permission model in `spec/security/`.

```mermaid
stateDiagram-v2
    [*] --> private: T1 remember, no target
    [*] --> pending: T2 remember with target, or supersede
    pending --> published: T3 steward confirms on approval page
    pending --> private: T4 steward rejects
    published --> superseded: T5 successor published
    private --> superseded: T6 successor created or published
    private --> erased: T7 writer deletes, or personal-data erasure
    pending --> erased: T7
    published --> erased: T8 confirmed delete, or rollback
    superseded --> erased: T8
    superseded --> published: T9 restore during rollback
    published --> withheld: T10 source removed, or rollback
    withheld --> published: T11 steward restores
    withheld --> erased: T12 steward deletes
    erased --> [*]
```

| # | From | To | Trigger | Who |
|---|---|---|---|---|
| T1 | (new) | `private` | `brain_remember` without `target_scope_id`; `brain_supersede` of a private version without `target_scope_id` | Writer, through an agent |
| T2 | (new) | `pending` | `brain_remember` with `target_scope_id`; `brain_supersede` of a published version, or of a private version with `target_scope_id` | Writer, through an agent |
| T3 | `pending` | `published` | Confirmation on the approval page | A steward of the target scope, in a browser, never through an agent |
| T4 | `pending` | `private` | Rejection on the approval page, or `brain_reject` (BP-SEC-032) | A steward of the target scope |
| T5 | `published` | `superseded` | Its successor reaches `published` (atomic with the successor's T3) | (follows T3) |
| T6 | `private` | `superseded` | Its successor is created as `private` (T1), or its successor reaches `published` | (follows T1 or T3) |
| T7 | `private`, `pending` | `erased` | `brain_delete` by the writer; personal-data erasure | Writer; admin |
| T8 | `published`, `superseded` | `erased` | Delete confirmed on the approval page (BP-SEC-040); rollback with "delete" chosen (BP-SEC-041) | A steward of the item's scope |
| T9 | `superseded` | `published` | Rollback that removes its successor (**Provisional**, OI-06) | A steward of the item's scope |
| T10 | `published` | `withheld` | A declared or observed source is deleted, rolled back or erased (BP-SEC-038); rollback with "withhold" chosen (BP-SEC-041) | (system); a steward of the item's scope |
| T11 | `withheld` | `published` | Restore on the admin page | A steward of the item's scope |
| T12 | `withheld` | `erased` | Delete on the admin page | A steward of the item's scope |

## Normative requirements

### General

**BP-WRT-001.** The server MUST perform only the transitions T1 to T12. A request for any other transition on a version the caller may act on MUST fail with `invalid_state` and leave the version unchanged. Every transition MUST be atomic.

**BP-WRT-002.** Every transition MUST be recorded as an event in the version's provenance (`BP-PROV-003`).

**BP-WRT-003.** A write MUST create a version in `private` or `pending`. No write, by any human in any role (writer, steward or admin), creates a `published` version directly.

**BP-WRT-004.** The writer MUST be able to read their own `private` and `pending` versions through `brain_get`, `brain_search` and `brain_list_pending` immediately after the write returns. A steward of the target scope who may read a `pending` version under BP-AUTHZ-022 (that is, after any source-scope declassification it needs, BP-SEC-037) MUST be able to read it through `brain_get`, `brain_list_pending` and the approval page; before that, it is hidden from them. `pending` versions MUST NOT appear in `brain_search` results for anyone except the writer.

### Approval happens outside the agent

**BP-WRT-010.** Transition T3 MUST happen only as the result of a confirmation submitted on the approval page by a human who, at the moment of confirmation, is a steward of the version's target scope. No tool call, tool argument, MCP message, extension or client capability can cause T3 (BP-SEC-023). This is a protocol rule: a server MUST NOT offer a setting that disables it.

**BP-WRT-011.** `brain_approve` MUST NOT change the state of any version. It only returns a confirmation link (`spec/tools.md`).

**BP-WRT-012.** A steward writing into a scope they steward follows the same flow: the write creates a `pending` version and the steward confirms it on the approval page. `agent_written` is set by `BP-ITEM-040` as for any other write.

**BP-WRT-013.** When a version is published, the server MUST set `provenance.approver` to the confirming steward, `provenance.approved_at` to the time of confirmation and `trust_level` to `reviewed`, and MUST move the version into the target scope.

### The approval page

The security requirements for the page are BP-SEC-026 to BP-SEC-030 in `spec/security/access-model.md`: a browser session from interactive sign-in that is separate from any MCP token, fresh interactive sign-in with a second factor or passkey within the last 10 minutes before approving (BP-SEC-027), POST with anti-CSRF token, no state change on GET, no framing, a confirm bound to the version shown and single-use, and a full re-check at confirm time. The requirements below add only what the core flow needs.

**BP-WRT-020.** The approval page MUST be served by the brain over HTTPS and MUST meet BP-SEC-026, BP-SEC-028 and BP-SEC-029.

**BP-WRT-021.** Before offering confirmation, the page MUST show the steward the version's title, content, target scope, writer, agent (shown as BP-PRIN-013 requires), label, trust level, and those cited sources that are visible to the steward.

**BP-WRT-022.** The page MUST offer reject as well as confirm, and both MUST be recorded as provenance events with `channel: "approval_page"` and `agent: null`.

**BP-WRT-023.** At the moment of confirmation the server MUST perform the checks of BP-SEC-030 and, for a successor, check that `BP-WRT-031` holds. If any check fails the server MUST NOT publish, and the page MUST say that the item is no longer available for confirmation without revealing why.

**BP-WRT-024.** The page MUST list the `pending` versions whose target scopes the signed-in human stewards, so a steward can confirm or reject without a link.

### The confirmation link

**BP-WRT-025.** A confirmation link (BP-SEC-025) MUST be an HTTPS URL on the approval page origin that carries only an opaque, unguessable reference to the pending version (at least 128 bits from a cryptographically secure random source). It MUST NOT contain the item's title or content, personal data, or any credential. Opening it without signing in MUST reveal nothing about the item.

**BP-WRT-026.** A confirmation link MUST be bound to the human who requested it. If a different human signs in and opens it, the page MUST NOT show the item through that link and MUST NOT accept a confirmation through it. (That human may still see the item in their own list under `BP-WRT-024` if they are a steward of its target scope.)

**BP-WRT-027.** A confirmation link MUST expire. The server MUST document the lifetime, which SHOULD NOT exceed 24 hours (OI-15). A link MUST stop working once it has been used, or once the version leaves `pending`.

### Supersede

**BP-WRT-030.** (BP-AUTHZ-041.) A successor of a `published` version MUST be proposed to the predecessor's scope: its `target_scope` is the predecessor's `scope`, and a `target_scope_id` argument is rejected with `invalid_input`. A successor of a `private` version is `private` (T1) unless `target_scope_id` is given (T2).

**BP-WRT-031.** A successor can be published only while its predecessor is still current: `published`, or for a private predecessor, `private`. When a successor is published, the predecessor MUST move to `superseded` in the same atomic step (T5 or T6), and the server MUST set the predecessor's `provenance.superseded_at`. If two successors of one predecessor are pending, at most one can be published; confirming the other MUST fail under `BP-WRT-023`, and it stays `pending` until the writer deletes it.

**BP-WRT-032.** While a successor is `pending`, its predecessor MUST stay in its current state and remain visible as before. A rejected successor (T4) MUST leave its predecessor unchanged.

**BP-WRT-033.** A `pending` or `superseded` version cannot be superseded: `brain_supersede` on it MUST fail with `invalid_state`. Superseding a `published` version is open to any caller who may propose to its scope (`spec/security/`). Superseding a `private` version is open only to its writer.

### Reject

**BP-WRT-040.** A rejection (T4) MUST move the version back to the writer's private scope with status `private`, remove `target_scope`, and record a `reject` event with the steward as actor and the reason, if one was given. The writer keeps the version and may propose it again with `brain_supersede` and a `target_scope_id`.

### Scopes without a steward

**BP-WRT-050.** A version proposed to a scope that has no steward MUST stay `pending`. The server MUST tell the admins, showing only the number of such pending versions per scope, with no title, content or id (BP-AUTHZ-031, BP-AUTHZ-040). The version becomes reviewable once an admin assigns a steward. Admins are stewards of the org scope (BP-PRIN-015), so the org scope always has stewards.

### Withheld versions

**BP-WRT-060.** A `withheld` version MUST be treated by every tool as if it did not exist (`not_found`, never in results or counts). Withholding, restoring and deleting a withheld version happen only on the admin page (BP-SEC-038, BP-SEC-039, BP-SEC-041) and are recorded as `withhold`, `restore` and `delete` events.

## Data shapes

The states and the fields that change on transitions are defined in `schemas/item.schema.json` and `schemas/provenance.schema.json`. The schema enforces `BP-ITEM-012` (pending versions carry a target scope and sit in a private scope) and `BP-WRT-013` (published shared versions carry an approver). The approval page is HTML and has no schema; its observable requirements are `BP-WRT-020` to `BP-WRT-027`.

## Examples

Example flow, all messages shown in full in `spec/tools.md`:

1. Dana's agent calls `brain_remember` with `target_scope_id: "scp_sales_emea"`. The result is a `pending` version in Dana's private scope (T2).
2. Priya, a steward of Sales EMEA, asks her agent what is waiting. It calls `brain_list_pending` with `relation: "steward"` and shows her Dana's item.
3. Priya asks her agent to approve it. The agent calls `brain_approve` and gets back a confirmation link. The item is still `pending`.
4. Priya opens the link in her browser, signs in, reads the item and presses Confirm. The item becomes `published` in Sales EMEA (T3) with Priya as approver. Her agent played no part in that step.

## Error cases

| Situation | Result |
|---|---|
| Any action on a version the caller cannot see or may not act on | `not_found` (`BP-TOOL-008`) |
| Transition not in T1 to T12, for example `brain_reject` on a `published` version by its steward | `invalid_state` |
| Superseding a `pending` or `superseded` version | `invalid_state` (`BP-WRT-033`) |
| `target_scope_id` given when superseding a `published` version | `invalid_input` (`BP-WRT-030`) |
| Confirmation on the page after the version left `pending`, after the predecessor stopped being current, by a human who is no longer a steward, or through an expired or foreign link | No state change; the page says the item is not available for confirmation (`BP-WRT-023`, `BP-WRT-026`, `BP-WRT-027`) |

## Security considerations

- **The agent never approves.** The guarantee rests on the agent having no control over the steward's signed-in browser session. An agent with browser or computer-use control on the steward's machine could drive the page. BP-SEC-027 (fresh sign-in with a second factor or passkey within 10 minutes) raises the cost of that; it does not remove it if the agent controls the browser while the human completes the sign-in.
- **Phishing and confused deputy.** A link sent to another steward does not work for them (`BP-WRT-026`). A link carries no credential, so leaking it reveals nothing (`BP-WRT-025`). The page re-checks everything at confirm time, so a link minted while the human was a steward does not outlive their removal (`BP-WRT-023`).
- **Clickjacking** is blocked by `frame-ancestors 'none'` and `X-Frame-Options: DENY` (BP-SEC-028).
- **Laundering through derived items.** A writer can propose to the org scope a summary of an item from a group the org steward cannot see. `BP-WRT-021` shows the steward only the sources visible to them. The security model handles this with declared plus server-observed sources and a declassification step by a steward of the source scope before the target steward sees the proposal (BP-SEC-035 to BP-SEC-037, BP-AUTHZ-022).
- **Stale stewardship.** Steward checks follow the group freshness rules in `spec/security/`.
- For review by the security model owner: all of `BP-WRT-004`, `BP-WRT-010` to `BP-WRT-027`, `BP-WRT-033` and `BP-WRT-050`.
