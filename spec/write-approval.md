# Write and approval flow

Requirement prefix: `REQ-WRT-`.

## Purpose

Defines how knowledge enters the brain and how it becomes shared. Knowledge written through an agent is private to the writer, who can use it at once. It becomes visible in a group or org scope only after a human steward of that scope confirms it on a web page the agent cannot drive. Shared items are never edited in place: a correction is a new version that goes through the same flow. Every step is recorded in provenance.

## Builds on

- MCP 2026-07-28 tools for the agent-side actions (`spec/tools.md`).
- The MCP URL-mode elicitation security rules (2026-07-28, client/elicitation, "Safe URL Handling" and "Phishing") for the confirmation link: the link is not pre-authenticated, carries no personal data, and the server verifies that the human who opens it is the human it was minted for. Witan Protocol applies the same rules to a link returned in a tool result. Version 0.1 does not use URL-mode elicitation itself (`REQ-WRT-028`).
- OAuth 2.1 and OpenID Connect sign-in for the approval page and the admin page, as defined in `spec/security/`.
- New here: the lifecycle state machine and the rule that approval is a human act outside the agent. No existing standard defines a governed publish step for agent-written knowledge.

## Lifecycle state machine

States are the values of `status` (`schemas/common.schema.json#/$defs/Status`).

| State | Meaning | Visible to |
|---|---|---|
| `private` | Held in the writer's private scope, not proposed | The writer |
| `pending` | Held in the writer's private scope, proposed to `target_scope` | The writer; stewards of the target scope (for review only, `REQ-WRT-004`) |
| `published` | Shared in a group or org scope | Members of that scope |
| `superseded` | Replaced by a newer version; kept as history. A superseded shared version stays in its group or org scope; a superseded private draft stays in the private scope | Whoever could see it before |
| `withheld` | Hidden from all retrieval because a source was removed, the version was rolled back, or rollback removed its successor (REQ-SEC-038, REQ-SEC-041) | Nobody through any tool; stewards of its scope on the admin page (REQ-SEC-039) |
| `erased` | Removed (`spec/erasure.md`) | Nobody, through any tool |

Visibility is always also subject to the agent grant and the rest of the permission model in `spec/security/`.

```mermaid
stateDiagram-v2
    [*] --> private: T1 remember without target, or supersede a private version
    [*] --> pending: T2 remember with target, or supersede a published version
    private --> pending: T14 propose
    pending --> private: T15 withdraw
    pending --> published: T3 steward confirms on approval page
    pending --> private: T4 steward or system rejects
    published --> superseded: T5 successor published
    private --> superseded: T6 private successor created
    private --> erased: T7 writer deletes, or personal-data erasure
    pending --> erased: T7
    superseded --> erased: T7 (private draft) or T8 (shared)
    published --> erased: T8 confirmed delete, or rollback
    published --> withheld: T10 source removed, or rollback
    superseded --> withheld: T13 source removed, or rollback
    withheld --> published: T11 steward restores
    withheld --> superseded: T11 steward restores
    withheld --> erased: T12 steward deletes
    erased --> [*]
```

| # | From | To | Trigger | Who |
|---|---|---|---|---|
| T1 | (new) | `private` | `brain_remember` without `target_scope_id`; `brain_supersede` of a `private` version | Writer, through an agent |
| T2 | (new) | `pending` | `brain_remember` with `target_scope_id`; `brain_supersede` of a `published` version | Writer, through an agent |
| T3 | `pending` | `published` | Confirmation on the approval page | A steward of the target scope, in a browser, never through an agent |
| T4 | `pending` | `private` | Rejection on the approval page, or `brain_reject` (REQ-SEC-032); a source of the version was removed (`REQ-ERA-011`); rollback (`REQ-ERA-031`) | A steward of the target scope; (system) |
| T5 | `published` | `superseded` | Its successor reaches `published` (atomic with the successor's T3), or a later version of its chain is restored to `published` (T11) | (follows T3 or T11) |
| T6 | `private` | `superseded` | Its successor is created as `private` (T1) | (follows T1) |
| T7 | `private`, `pending`, or `superseded` in a private scope | `erased` | `brain_delete` by the writer; personal-data erasure | Writer; admin |
| T8 | `published`, or `superseded` in a group or org scope | `erased` | Delete confirmed on the approval page (REQ-SEC-040); rollback with "delete" chosen (REQ-SEC-041) | A steward of the item's scope |
| T9 | | | Removed. Earlier drafts returned a superseded version to `published` during rollback; rollback now uses T13 and T11 (`REQ-ERA-032`) | |
| T10 | `published` | `withheld` | A source is removed (`REQ-ERA-011`); rollback with "withhold" chosen (REQ-SEC-041) | (system); a steward of the item's scope |
| T11 | `withheld` | `published` or `superseded` | Restore on the admin page (`REQ-WRT-061`) | A steward of the item's scope, and where `REQ-WRT-061` requires it a steward of the removed source's scope |
| T12 | `withheld` | `erased` | Delete on the admin page | A steward of the item's scope |
| T13 | `superseded` in a group or org scope | `withheld` | A source is removed (`REQ-ERA-011`); rollback selected it (REQ-SEC-041); rollback removed its successor (`REQ-ERA-032`) | (system); a steward of the item's scope |
| T14 | `private` | `pending` | `brain_propose`, or asking on the Brain page (`REQ-WRT-035`, `REQ-BRAIN-021`) | Writer, through an agent or on the Brain page |
| T15 | `pending` | `private` | `brain_withdraw`, or taking back on the Brain page (`REQ-WRT-036`, `REQ-BRAIN-022`) | Writer, through an agent or on the Brain page |

T14 and T15 change the state of the same version: its id, content, declared sources and observed sources stay as they are.

## Normative requirements

### General

**REQ-WRT-001.** The server MUST perform only the transitions T1 to T8 and T10 to T15. A request for any other transition on a version the caller may act on MUST fail with `invalid_state` and leave the version unchanged. Every transition MUST be atomic.

**REQ-WRT-002.** Every transition MUST be recorded as an event in the version's provenance (`REQ-PROV-003`), except a system reject (`REQ-WRT-041`) and a rejection after a rejected declassification (`REQ-WRT-040`), which are recorded only in the audit log.

**REQ-WRT-003.** A write MUST create a version in `private` or `pending`. No write, by any human in any role (writer, steward or admin), creates a `published` version directly.

**REQ-WRT-004.** The writer MUST be able to read their own `private` and `pending` versions through `brain_get`, `brain_search` and `brain_list_pending`, and on the Brain pages where the server offers them, immediately after the write returns. A steward of the target scope who may read a `pending` version under REQ-AUTHZ-022 (that is, after any source-scope declassification it needs, REQ-SEC-037) MUST be able to read it through `brain_get`, `brain_list_pending` and the approval page; before that, it is hidden from them. `pending` versions MUST NOT appear in `brain_search` results for anyone except the writer.

### Approval happens outside the agent

**REQ-WRT-010.** Transition T3 MUST happen only as the result of a confirmation submitted on the approval page by a human who, at the moment of confirmation, is a steward of the version's target scope. No tool call, tool argument, MCP message, extension or client capability can cause T3 (REQ-SEC-023). This is a protocol rule: a server MUST NOT offer a setting that disables it.

**REQ-WRT-011.** `brain_approve` MUST NOT change the state of any version. It only returns a confirmation link (`spec/tools.md`).

**REQ-WRT-012.** A steward writing into a scope they steward follows the same flow: the write creates a `pending` version and the steward confirms it on the approval page. `agent_written` is set by `REQ-ITEM-040` as for any other write.

**REQ-WRT-013.** When a version is published, the server MUST set `provenance.approver` to the confirming steward, `provenance.approved_at` to the time of confirmation, `trust_level` to `reviewed` and `version` per `REQ-ITEM-022`, and MUST move the version into the target scope.

**REQ-WRT-014.** Self-confirmation. A steward MAY confirm a version they wrote (`REQ-WRT-012`); the server makes it visible. The writer of a version is the person it was written for (`provenance.writer`, `REQ-PROV-002`), whichever agent wrote it. A confirmation is a self-confirmation when the confirming steward is the writer of the version.

1. Page. When the signed-in steward is the writer of a pending version, the approval page MUST say so in server text in the version's queue entry, and on the version's page before the confirm control, and MUST say there that no other person will review the version before it is published. When the signed-in steward of a source scope is the writer of a proposal that needs that scope's declassification (REQ-SEC-037), the page on which the steward confirms the declassification MUST say so in server text before the confirm control, and MUST say there that no other steward of that scope will review the declassification. The same applies to the page on which a steward of a source scope confirms the restore of a version they wrote.
2. Audit. The server MUST write the attribute `self` with the value `true` on the `version.approve` record of a self-confirmation and on the `version.declassify` record of a declassification confirmed by the writer of the proposal, or of a restore (REQ-SEC-053) confirmed by the writer of the withheld version, and MUST NOT write `self` on any other record (`spec/audit-log.md` REQ-AUD-071).
3. Provenance. Wherever the server returns the provenance of a version, it MUST include `self_approved` with the value `true` when the version's `approver` is its writer, and MUST omit `self_approved` otherwise. The server derives it from the `writer` and `approver` it holds for the version when it builds the result, and stores nothing for it (`spec/provenance.md`, `schemas/provenance.schema.json`).

Informative: `self` and `self_approved` say that no second person reviewed the version, not that it is less trustworthy than another `reviewed` version (REQ-ITEM-043). In a deployment with one steward, every shared version that steward wrote carries them. Example page text: "You wrote this. No one else will review it." This version defines no setting that requires a second steward.

### The approval page and the admin page

The security requirements for both pages are REQ-SEC-026 to REQ-SEC-030 and REQ-SEC-078 in `spec/security/access-model.md`: a browser session from interactive sign-in that is separate from any MCP token, fresh interactive sign-in with a second factor or passkey within the last 10 minutes (REQ-SEC-027; in built-in directory mode a TOTP code or a passkey in the page session, REQ-SEC-073 to REQ-SEC-077), one confirm per version, POST with anti-CSRF token, no state change on GET, no framing, no referrer, every agent-supplied value shown as text under a strict script policy, a confirm bound to the version shown and single-use, and a full re-check at confirm time. The requirements below add only what the core flow needs.

**REQ-WRT-020.** The approval page and the admin page MUST be served by the brain over HTTPS and MUST meet REQ-SEC-026, REQ-SEC-027, REQ-SEC-028 and REQ-SEC-029 (for the admin page, REQ-SEC-049). The exception of REQ-CRYPT-080 for a loopback host covers both pages, under the conditions it states; every other rule for these pages still holds. Every state-changing action on either page MUST require the fresh sign-in of REQ-SEC-027 (REQ-SEC-048): confirm, declassify, confirmed delete, withhold, restore, rollback, personal-data erasure, and changes to stewards, grants and scopes. Reject MAY be accepted without the freshness window, because it only narrows visibility. On the Brain pages (`spec/brain-page.md`), asking to share (T14) and taking back (T15) need no freshness window, because neither publishes anything, and setting listed titles aside (REQ-SEC-085) needs it. A confirm MAY carry the TOTP code that starts the window in the same request (REQ-SEC-083).

**REQ-WRT-021.** Before offering confirmation, the page MUST show the steward the version's title, content, target scope, writer, agent (shown as REQ-PRIN-013 requires), label, trust level, and those cited sources that are visible to the steward. The writer is shown by display name where the person record holds one, and otherwise as REQ-PRIN-026 allows. A display name is not unique, so in built-in directory mode, wherever the page or its queue shows a writer by display name, it MUST also show that writer's account name, labelled as the sign-in name. The agent is the one the version was written through, shown with the name and assurance level recorded at write time (`REQ-PROV-013`, REQ-SEC-021) and with the status its agent registry entry has now. When that entry is now `blocked`, the page MUST say so and MUST NOT offer confirm (REQ-SEC-030); when the writer check of REQ-SEC-030 fails, the page MUST NOT offer confirm and MUST NOT name the cause; when that entry is now `new` after a reset (REQ-PRIN-022), the page MUST show a warning and still offer confirm. When it is now `new`, was never approved and was never reset, which a version whose writer asked on the Brain page can meet, the page MUST show a warning that says so and still offer confirm; the wording MUST differ from that for a reset entry. An entry that was reset before any admin approved it counts as reset. When the assurance level the client has now differs from the recorded one, the page MUST show both, each marked as then or now, and MUST show the warning of REQ-PRIN-013 item 2 when either is A3 or A4, for the weaker of the two. When the server cannot tell the entry's status, the page MUST say that and MUST NOT show it as approved.

"Before offering confirmation" means before the confirm control, and before any field for a code, in the order of the page's source and of its visible text, at every page width. The version's text MAY come before the other facts. Where it does, the server's sentence that says who asks and for which target scope MUST come before the text, and the text MUST be in a visible frame of its own that content cannot take or close (REQ-SEC-078 item 1), so that a text that imitates the facts is seen as text. The page MAY word the assurance level, the registry status and the trust level in plain words instead of their codes, as long as each fact is shown and each value has its own wording. When the current proposal was made on the Brain page, the page MUST say that the writer asked for it on the web, next to the agent the version was written through; the declassification page MUST say the same.

Example (informative), the agent field for an approved A2 client, with no chosen name: "An AI app at notes.example that returns to notes.example. Its identity is tied to its own website. It gave no name. Allowed by your admin." For an A3 client that no admin has approved: "An AI app at claude.ai that returns to localhost, a program on tom's own computer. Warning: another program there could pretend to be it. Your admin has not allowed this app yet. Name chosen by the app: Claude Code".

When a version is a successor of a version in its target scope, and only when the steward may read that predecessor now, the page MUST state, directly after the version's title and before every other fact about it, that this is a correction and which note it replaces. That statement MUST name the predecessor by its title with a link to it. While the predecessor is `published`, it MUST say that confirming replaces that note for every member of the scope, and the control that confirms MUST itself say that it replaces the old note (for example "Confirm and replace the old note"). While the predecessor is `superseded`, it MUST mark that note as an older version and say that this correction cannot be published now, and the page MUST NOT offer confirm; the server refuses a confirmation sent all the same (`REQ-WRT-023`). The page MUST show both labels when they differ, also when only one of the two has a label. A server that cannot offer the link MUST NOT offer confirm for a correction whose predecessor the page names. The link opens the predecessor in full, also when it is `superseded`: on its note page where the server offers the Brain pages (`spec/brain-page.md` REQ-BRAIN-010 and 011), and otherwise on a page that belongs to the pending version, takes no ID of the predecessor, and checks at every request that this person may decide on the pending version now and may read the predecessor now, with the answer for a random ID when either fails. Naming the predecessor is recorded as `listed` and opening it as `read`, before the response is sent (REQ-SEC-070 items 5 and 6). A predecessor the steward may not read, or that is not in the target scope, is not named, and the page gives no sign of it (REQ-AUTHZ-033), with one exception. When the predecessor is in the target scope and is `published` or `superseded`, but its content does not open or the check that the steward may read it cannot be completed, the page MUST NOT show its title, ID or label, and the statement MUST say that the correction replaces a note of that scope that cannot be shown now, with the same words on the control that confirms; while it is `superseded`, the statement MUST say in its place that the correction corrects an older version of such a note and cannot be published now, and the page MUST NOT offer confirm.

**REQ-WRT-022.** The page MUST offer reject as well as confirm, and both MUST be recorded as provenance events with `channel: "approval_page"` and `agent: null`.

**REQ-WRT-023.** At the moment of confirmation the server MUST perform the checks of REQ-SEC-030 and, for a successor, check that `REQ-WRT-031` holds. If any check fails the server MUST NOT publish, and the page MUST say that the item is no longer available for confirmation without revealing why. One exception: when the only check that fails is that of `REQ-WRT-031`, and the page of `REQ-WRT-021` says to this steward that the correction cannot be published now, the answer MAY say so too.

**REQ-WRT-024.** The page MUST list the `pending` versions the signed-in human may review under REQ-AUTHZ-022: those whose target scope they steward and which need no source-scope declassification, or whose declassifications are complete (REQ-SEC-037). It MUST also list the declassification requests offered to the human under REQ-SEC-037. Wherever the server shows this list, a declassification request MUST show only the name of the source scope and the name of the target scope (the exception of REQ-SEC-037), and no title or other data of the version, and nothing is recorded in the read log for it until it is opened. A steward can then confirm or reject without a link. The list MUST mark a version as a correction when the page of that version says under `REQ-WRT-021` that it replaces a note, and MUST add that it cannot be published now when that page says so. It MUST NOT show the title or ID of the predecessor, and MUST NOT mark a version whose page gives no sign of a predecessor.

**REQ-WRT-029.** Paging and filters of the lists of `REQ-WRT-024`.

1. Order of checks. The server MUST apply the permit of REQ-AUTHZ-022 (the human is an effective steward of the target scope under REQ-PRIN-016, and every declassification is complete) and the offer rule of REQ-SEC-037 before any page limit, so that every version and request the human may review is reachable by paging and no other version takes a place on a page.
2. Versions that fail to open. The server MUST fill a page by taking the next permitted versions in the list's order, opening them, leaving out every version that fails to open, and taking more until the page is full or the permitted set ends. A version that fails to open takes no place on a page, raises the content-free integrity alert of REQ-CRYPT-002, and stays withdrawable and deletable by its writer. The server MUST NOT open versions beyond those it needs to fill the page.
3. Read log. The server MUST record in the read log exactly the versions whose title or content the page it sends shows, with the kind `listed` where a list shows only the title (REQ-SEC-070 item 5, REQ-SEC-084), never the versions behind a count or a later page, nor the version of a declassification request, which the list shows without its title (REQ-WRT-024). Because of that, item 2 asks the server to open only versions whose title the list shows.
4. Cursor. A cursor to the next page MUST be AEAD sealed (REQ-CRYPT-025) and bound to the page session and to the filters; a cursor presented in another page session or with other filters MUST behave as an invalid cursor.
5. Counts. The page MAY show the number of versions and requests in the permitted set, computed from the same set as the list (REQ-AUTHZ-031); it MUST NOT count a version that waits for a declassification or a version in a scope the human does not steward effectively. It MAY count a version that fails to open, which the page does not list, and MUST NOT open a version only to compute the count.
6. Filters. The page MAY offer filters by target scope, limited to scopes the human stewards effectively, and by agent, limited to agents of versions in the permitted set, and a choice of order (oldest or newest first). A filter that names a scope or agent outside these MUST get exactly the response for a random reference.
7. Opened on purpose. The address of this list is the same for everyone, so any website could open it in a steward's browser. The server MUST show the list, or a further page of it, only for a request whose `Sec-Fetch-Site` header is `same-origin` or `none`. For any other request it MUST answer with no item data. Where the header has another value, the answer MUST lead to a page from which the person can go on to the list. Where the header is missing, the answer MUST be a page that says that the browser did not say where the request came from, and it MUST NOT depend on who asks, on whether somebody is signed in, or on whether a version waits. When a request does not meet this condition, the server MUST NOT take the list from its address as the place to go to next (for example after sign-in). The server MUST NOT show the list, the page of one version, the declassification page or the delete page (`REQ-TOOL-902`) for a request that carries a `Sec-Purpose` header with the token `prefetch`, or a `Sec-Fetch-Dest` header other than `document`: it answers with an error status or, for the list, as above. The server SHOULD treat `Purpose: prefetch` alike. An answer under this item MUST hold no item data, and nothing is recorded in the read log for it. The page of one version, the declassification page and the delete page stay usable from a link on another site, because their addresses cannot be guessed (REQ-AUTHZ-036).

Informative: without item 1 a page of versions the human may not review, or of versions that fail to open, would hide reviewable ones behind the limit; without item 2's fill loop, a server that opened every pending version to apply the limit would decrypt titles it never shows. Item 5 lets a count include versions that fail to open for the same reason: excluding them would mean opening every permitted version on every render. A gap between the count and the versions listed tells an effective steward of that scope that a version there fails to open, which the integrity alert already tells the admins (REQ-CRYPT-130).

### The confirmation link

**REQ-WRT-025.** A confirmation link (REQ-SEC-025) MUST be an HTTPS URL on the approval page origin that carries only an opaque, unguessable reference to the version (at least 128 bits from a cryptographically secure random source). One exception: when the server's configured public base URL has the scheme `http` and a loopback host (`localhost`, an address in 127.0.0.0/8, or `[::1]`), as in a trial on one computer, the link MAY be an `http` URL on that same origin. The server MUST take the origin from its configuration, never from a request. With an `http` public base URL on any other host it MUST NOT make a link, and the call MUST fail with `unavailable`. It MUST NOT contain the item's title or content, personal data, or any credential. Opening it without signing in MUST reveal nothing about the item.

**REQ-WRT-026.** A confirmation link MUST be bound to the human who requested it and to one proposal: the version in the state it had when the link was minted, for that one proposal (REQ-SEC-025). A link minted for a proposal that was withdrawn, rejected or voided MUST NOT work for a later proposal of the same version. If a different human signs in and opens it, the page MUST NOT show the item through that link and MUST NOT accept a confirmation through it. (That human may still see the item in their own list under `REQ-WRT-024` if they are a steward of its target scope.)

**REQ-WRT-027.** A confirmation link MUST expire. Its lifetime MUST be 1 hour unless an admin configures another value, and the server MUST NOT accept a configured lifetime above 24 hours. Where a page or the message of a tool result names the lifetime of links, it MUST name the one that is set at that moment. The page for a link that does not work MUST NOT show the lifetime or the expiry time of that link. A link MUST stop working once it has been used, or once the version leaves the state it was in when the link was minted (`pending` for an approval link, `published` or `superseded` for a delete link), even if the version later returns to that state.

**REQ-WRT-028.** In version 0.1 the server MUST deliver confirmation links only in the tool result (`spec/tools.md`). It MUST NOT send them through MCP URL-mode elicitation.

### Supersede

**REQ-WRT-030.** (REQ-AUTHZ-041.) A successor of a `published` version MUST be proposed to the predecessor's scope: its `target_scope` is the predecessor's `scope`. A successor of a `private` version is `private` (T1); the writer proposes it with `brain_propose`. `brain_supersede` takes no target scope. A private version whose predecessor is in a group or org scope (a rejected or withdrawn correction) MUST be proposed only to that predecessor's scope; `brain_propose` with any other `target_scope_id` MUST fail with `invalid_input`.

**REQ-WRT-031.** A successor of a version in a group or org scope can be published only while that predecessor is still current: `published`. A successor of a private draft has no such condition: when it is published it replaces no shared version. When a successor of a version in a group or org scope is published, that predecessor MUST move to `superseded` in the same atomic step (T5), and the server MUST set the predecessor's `provenance.superseded_at`. If two successors of one predecessor are pending, at most one can be published; confirming the other MUST fail under `REQ-WRT-023`, and it stays `pending` until the writer withdraws or deletes it. When a private successor is created (T1), its private predecessor moves to `superseded` at once (T6).

**REQ-WRT-032.** While a successor is `pending`, its predecessor MUST stay in its current state and remain visible as before. A rejected or withdrawn successor (T4, T15) MUST leave its predecessor unchanged.

**REQ-WRT-033.** A `pending` or `superseded` version cannot be superseded: `brain_supersede` on it MUST fail with `invalid_state`. Superseding a `published` version is open to any member of its scope through an agent that holds the grants REQ-AUTHZ-042 asks for; the `propose` grant is not one of them. Superseding a `private` version is open only to its writer. A `private` version whose predecessor is in a group or org scope (a rejected or withdrawn correction) cannot be superseded either, whatever has become of that predecessor: `brain_supersede` on it MUST fail with `invalid_state`. Its writer proposes it again (`REQ-WRT-030`) or supersedes the shared version anew.

### Propose and withdraw

**REQ-WRT-035.** Proposing (T14) is open only to the writer of a version, and only while the version is `private`. The server MUST check the target scope as for `brain_remember` (`REQ-TOOL-102`) and apply `REQ-WRT-030`, and MUST refuse a correction whose predecessor has been replaced or removed since, as `REQ-TOOL-111` states. It MUST set `target_scope`, keep the version's id, content, `sources` and `observed_sources` unchanged, and record a `propose` event. The source checks of `spec/security/access-model.md` (REQ-SEC-035 to REQ-SEC-037) apply to the proposed version exactly as to a version written with a target scope. On the Brain page the same rules hold, except that no agent takes part: the check of `REQ-TOOL-102` is made for the human alone, without an agent grant, and the event is recorded as `REQ-BRAIN-024` states.

**REQ-WRT-036.** Withdrawing (T15) is open only to the writer of a version, and only while the version is `pending`. The server MUST move it back to `private` in the writer's private scope, remove `target_scope`, record a `withdraw` event, and void any declassification recorded for that proposal (REQ-SEC-024) and any titles set aside for it (REQ-SEC-085). Confirmation links for the version stop working (`REQ-WRT-027`). The writer keeps the version and may propose it again (T14).

**REQ-WRT-037.** (OI-16, REQ-SEC-036, REQ-SEC-037, REQ-SEC-057, REQ-SEC-059, `REQ-PROV-011`.) When a version is proposed (T2 or T14), the server MUST run the removed-source walk of REQ-SEC-059 (`REQ-PROV-011`): it follows the source chain through removed versions only (erased, deleted or withheld) and stops at a version that is still `published` or `superseded`. The server MUST apply the compatibility rule of REQ-SEC-036 to every version the walk reaches, using its recorded scope from the source snapshot, as if a removed version still existed, as for restore (REQ-SEC-053). For every version reached that is incompatible with the target scope, a steward of its recorded scope MUST confirm declassification on the approval page before the proposal reaches the stewards of the target scope. While that scope has no steward, the proposal MUST stay `pending` without reaching the target stewards; if that scope no longer exists, the server MUST return the proposal to `private` as REQ-SEC-037 requires. A version whose recorded scope is the writer's own private scope is compatible (REQ-SEC-036) and needs no declassification itself; the walk still passes through it if it was removed. Every listed scope (REQ-SEC-084) other than the target scope that is not set aside needs the same confirmation; the walk does not start from it.

### Reject

**REQ-WRT-040.** A rejection (T4) by a steward MUST move the version back to the writer's private scope with status `private`, remove `target_scope`, and record a `reject` event with the steward as actor. The writer keeps the version and may propose it again with `brain_propose` (T14). In version 0.1 a server MUST NOT offer a reason field on the approval page or accept one in any tool (`brain_reject` answers a `reason` argument with `invalid_input`, `spec/tools.md`), and a `reject` event carries no reason: storing a reason at rest is not defined in this version (`spec/open-issues.md` OI-26, resolved as not offered in version 0.1). A later version that offers one shows it only to the steward who gave it, on the approval page (`REQ-PROV-010`). A rejection because a source-scope declassification was rejected (REQ-SEC-037) MUST have the same effect, except that the server MUST NOT record it in the version's history (REQ-AUTHZ-033); it MUST record it in the audit log, naming the steward who rejected the declassification, and shows it to the writer only as the version's return to `private`.

**REQ-WRT-041.** A rejection (T4) by the system, because a source of the pending version was removed (`REQ-ERA-011`), MUST have the same effect as `REQ-WRT-040`, and MUST void every declassification and confirmation link of that proposal (REQ-SEC-051). It MUST NOT erase the version. It MUST NOT be recorded in the version's history, because a later reader of the published version would learn from it that a source they cannot see was removed (REQ-AUTHZ-033); the server records it in the audit log and shows it to the writer only.

### Scopes without a steward

**REQ-WRT-050.** A version proposed to a scope that has no effective steward MUST stay `pending`. A scope has no effective steward when it has no steward role, or when every steward role it has is ineffective (REQ-PRIN-016) or held by an account that is disabled or whose person record fails to open. The server MUST tell the admins, showing only the number of such pending versions per scope, with no title, content or id (REQ-AUTHZ-031, REQ-AUTHZ-040). The version becomes reviewable once the scope has an effective steward. Admins are stewards of the org scope (REQ-PRIN-015), so the org scope always has stewards. A version that waits for a source-scope declassification (`REQ-WRT-037`) is not counted, whatever its target scope (REQ-SEC-037).

### Withheld versions

**REQ-WRT-060.** A `withheld` version MUST be treated by every tool as if it did not exist (`not_found`, never in results or counts), with the one exception of `REQ-ERA-004`. The system withholds under `REQ-ERA-011`; a steward withholds, restores and deletes a withheld version only on the admin page (REQ-SEC-038, REQ-SEC-039, REQ-SEC-041). These steps are recorded as `withhold`, `restore` and `delete` events, which tool results never carry (`REQ-PROV-010`).

**REQ-WRT-061.** A withheld version MUST be restored (T11) only on the admin page, by a steward of its scope. At every restore the server MUST run the removed-source walk of REQ-SEC-059 (`REQ-PROV-011`), which passes through removed versions only and stops at a version that is still `published` or `superseded`. For every removed version the walk reaches whose recorded scope is not compatible with the version's scope under REQ-SEC-036, the restore MUST also be confirmed by a steward of that recorded scope (REQ-SEC-053). A compatible removed version does not end the walk: the versions behind it are checked too. If a required scope has no steward or no longer exists, the version MUST stay withheld. The restored version MUST become `superseded` if a later version of its chain is `published`, and `published` otherwise; when it becomes `published` and an earlier version of its chain is `published`, that earlier version MUST move to `superseded` in the same atomic step (T5). Restoring a version MUST NOT restore any other version that was withheld because of it.

## Data shapes

The states and the fields that change on transitions are defined in `schemas/item.schema.json` and `schemas/provenance.schema.json`. The schema enforces one part of `REQ-ITEM-012` (pending versions sit in a private scope), `REQ-ITEM-022` (only group and org versions carry a version number) and `REQ-WRT-013` (published shared versions carry an approver). It does not require `target_scope` on a pending version, because a tool result leaves it out for a person who is not a member of that scope (`REQ-ITEM-012`, `REQ-ITEM-013`). `provenance.self_approved` (`REQ-WRT-014` item 3) is derived when a result is built and is present only with the value `true`. The approval page and the admin page are HTML and have no schema; their observable requirements are `REQ-WRT-020` to `REQ-WRT-028` and `REQ-WRT-061`.

## Examples

Example flow, all messages shown in full in `spec/tools.md`:

1. Dana's agent calls `brain_remember` with a `target_scope_id` for Sales EMEA. The result is a `pending` version in Dana's private scope (T2).
2. Priya, a steward of Sales EMEA, asks her agent what is waiting. It calls `brain_list_pending` with `relation: "steward"` and shows her Dana's item.
3. Priya asks her agent to approve it. The agent calls `brain_approve` and gets back a confirmation link. The item is still `pending`.
4. Priya opens the link in her browser, signs in (with a second factor, as REQ-SEC-027 requires), reads the item and presses Confirm. The item becomes `published` in Sales EMEA (T3) with Priya as approver and `version` 1. Her agent played no part in that step.

A second flow: Dana wrote a private note yesterday. Today her agent calls `brain_propose` for that note with the Sales EMEA scope, and the same version becomes `pending` (T14). She changes her mind and her agent calls `brain_withdraw`; the version is `private` again and still hers (T15).

A third flow: Priya's own agent writes a note with a `target_scope_id` for Sales EMEA, which she stewards. On the approval page, her queue entry and the version's page say that she wrote it and that no one else will review it. She confirms. The `version.approve` record carries `self` `true`, and every reader's `brain_get` of the item returns `"self_approved": true` in its provenance next to `trust_level` `reviewed` (`REQ-WRT-014`, `spec/provenance.md`).

A fourth flow: Dana reads her private note on the Brain page and asks to share it with Sales EMEA (T14, `REQ-BRAIN-021`). Priya's approval page says that the note was written through Example Chat and that Dana asked to share it on the web. Priya types her code and confirms in one request (REQ-SEC-083).

## Error cases

| Situation | Result |
|---|---|
| Any action on a version the caller cannot see or may not act on | `not_found` (`REQ-TOOL-008`) |
| Transition not in the table, for example `brain_reject` on a `published` version by its steward, or `brain_propose` on a `pending` version | `invalid_state` |
| Superseding a `pending` or `superseded` version, or a correction that was rejected or withdrawn | `invalid_state` (`REQ-WRT-033`) |
| Proposing a rejected correction to a scope other than its predecessor's | `invalid_input` (`REQ-WRT-030`) |
| Confirmation on the page after the version left `pending`, after the predecessor stopped being current, by a human who is no longer a steward, without a fresh sign-in, or through an expired or foreign link | No state change; the page says the item is not available for confirmation (`REQ-WRT-020`, `REQ-WRT-023`, `REQ-WRT-026`, `REQ-WRT-027`) |
| Confirmation while the writer's account is disabled or the agent the version was written through is `blocked` | No state change; the version stays `pending` and can still be rejected (`REQ-WRT-021`, `REQ-WRT-023`, REQ-SEC-030) |
| Confirmation sent with a wrong, used or throttled code | No state change; one fixed message, and the page is shown again with an empty code field (REQ-SEC-083) |
| Restore of a version with a removed source in another scope, without that scope's steward | No state change; the version stays withheld (`REQ-WRT-061`) |
| Proposing a version with an incompatible removed source whose recorded scope has no steward | The version stays `pending` and does not reach the target stewards (`REQ-WRT-037`) |

## Security considerations

- **The agent never approves.** The guarantee rests on the agent having no control over the steward's signed-in browser session. An agent with browser or computer-use control on the steward's machine could drive the page. REQ-SEC-027 (fresh sign-in with a second factor or passkey within 10 minutes), applied to every state-changing page action (`REQ-WRT-020`), raises the cost of that for approvals, shared deletes, restores, rollbacks and erasure alike; it does not remove it if the agent controls the browser while the human completes the sign-in. It also rests on the factor living outside the browser the agent drives: a password manager that fills in TOTP codes, or a software passkey provider that reports user verification while unlocked without a fresh gesture, lets a browser-driving agent complete the step-up. A server cannot detect this (threat model R15); keep the TOTP app on a phone, and prefer a platform or hardware passkey that asks for a gesture. A recovery code never starts the freshness window (REQ-SEC-077), for the same reason, and for a steward or admin a factor bound after a recovery, an admin reset or a removal by the local operator cannot start it for 24 hours (REQ-SEC-077 item 4), so that recovery codes kept next to the password do not give approval power within minutes.
- **Self-confirmation.** A steward can publish their own version alone (`REQ-WRT-012`), so a prompt-injected agent of a steward that writes into the steward's own scope needs only that steward's confirmation, or the steward's fresh browser (R15). The protocol does not require a second steward, because a deployment with one steward could then never publish. `REQ-WRT-014` makes the case visible instead: the page tells the steward that no one else will review the version, the audit record carries `self`, and readers see `self_approved` (threat model AB72).
- **Agent-written content on the page.** Every value an agent wrote is shown as text under a strict script policy (REQ-SEC-078), so a version cannot run script that confirms itself or other items in the steward's queue. The page offers no bulk confirm (REQ-SEC-027 item 4).
- **Phishing and confused deputy.** A link sent to another steward does not work for them (`REQ-WRT-026`). A link carries no credential, so leaking it reveals nothing (`REQ-WRT-025`). The page re-checks everything at confirm time, so a link minted while the human was a steward does not outlive their removal (`REQ-WRT-023`). A short default lifetime (`REQ-WRT-027`) limits how long a leaked link is useful; the page lists pending items without a link anyway (`REQ-WRT-024`).
- **Clickjacking** is blocked by `frame-ancestors 'none'` and `X-Frame-Options: DENY` (REQ-SEC-028).
- **Laundering through derived items.** A writer can propose to the org scope a summary of an item from a group the org steward cannot see, directly or by first writing it into a private note and proposing that note later. `REQ-WRT-021` shows the steward only the sources visible to them. The security model handles this with declared plus server-observed sources, carried through the writer's own private and pending versions (`REQ-PROV-007`), and a declassification step by a steward of the source scope before the target steward sees the proposal (REQ-SEC-035 to REQ-SEC-037, REQ-AUTHZ-022). Propose and withdraw keep the version and its recorded sources (`REQ-WRT-035`, `REQ-WRT-036`), so they cannot be used to shed them.
- **Proposing from a deleted source.** A private version keeps the content it took from a source that was later erased or withheld (`REQ-ERA-011`). Proposing it fails closed: an incompatible removed source still needs its former scope's steward, as if it still existed, so deliberately removed knowledge does not reach any shared scope without someone from the scope that removed it (`REQ-WRT-037`). The source steward sees only the recorded scope and that the source was removed (REQ-SEC-037). The target stewards learn nothing of it.
- **Restores are widening actions.** A restore makes content visible again, so it needs a fresh sign-in, and a version derived from another scope's removed source needs that scope's steward too (`REQ-WRT-061`). Rollback never republishes a version without a steward step (`REQ-ERA-032`).
- **Stale stewardship.** Steward checks follow the group freshness rules in `spec/security/`.
- **A blocked agent's proposals.** Blocking an agent is the incident response for a compromised client (REQ-AUTHZ-014). Its proposals stay in the queues, but none can be confirmed while it is blocked (REQ-SEC-030), so a steward who misses the notice cannot publish them.
- **Queues that hide reviewable versions.** A queue that applied its page limit before the permit, or let a version that fails to open take a place, would let a flood of proposals the steward cannot act on, or one tampered row, push reviewable ones out of sight. `REQ-WRT-029` applies the permit and the open check before the limit, and its counts come from the same permitted set (TC-LEAK-087).
- For review by the security model owner: all of `REQ-WRT-004`, `REQ-WRT-010` to `REQ-WRT-029`, `REQ-WRT-030` to `REQ-WRT-037`, `REQ-WRT-040`, `REQ-WRT-041`, `REQ-WRT-050` and `REQ-WRT-061`.
