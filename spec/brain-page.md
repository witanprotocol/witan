# Brain page

Requirement prefix: `REQ-BRAIN-`. Test cases: `TC-LEAK-` and `TC-POIS-` in `spec/security/conformance-cases.md`. Schemas: `schemas/provenance.schema.json` (the events the page records), `schemas/audit-log.schema.json` (the record of setting titles aside).

Status: draft, 2026-12-30 (decisions #356, #357, #359, #360, #361 and #365), step 1: seeing what is in the brain, asking to share one's own private note, and taking the request back. The design has not been approved yet. Moving a note that is already shared (step 2) is not specified here. Reviewed by the security model owner and the crypto architect the same day; their changes are in.

## Purpose

The Brain page is where a person sees what is in the brain without an agent: everything they are allowed to read, what waits for them, and who can read each note. From there the writer of a private note can ask to share it (T14) and take the request back (T15). A steward still decides on the approval page.

The words "Brain page" and "Brain pages" mean the pages of this file. "Note" in example texts means an item version.

## Builds on

- The page session of REQ-SEC-026 and the page rules of REQ-SEC-028 and REQ-SEC-078: Content Security Policy Level 3, `X-Frame-Options` (RFC 7034) and Referrer Policy.
- HTTP semantics (RFC 9110) and caching (RFC 9111): a state change is a POST; responses are not stored.
- W3C Fetch Metadata Request Headers (`Sec-Fetch-Site`, Working Draft of 2026-09-21) and `Sec-Purpose` (WHATWG Fetch) to tell a page a person opened from one another site or a preload opened.
- The enforcement point (REQ-AUTHZ-021), the retrieval rules (`spec/retrieval.md`) and AuthZEN decisions, evaluated for the human alone.
- W3C PROV through `spec/provenance.md`.

New here: the record of a title that was only listed (REQ-SEC-084), because no standard describes how a title a person saw in a list bears on what they write next; and the rules on what a writer may be told while another scope's steward decides.

## Pages

| Page | Shows | Recorded in the read log as |
|---|---|---|
| Home | Numbers and links, no title | nothing |
| Waiting for you | The list of `REQ-WRT-024`: pending versions by title, and declassification requests by source scope and target scope only | `listed` for each title; nothing for a declassification request |
| Mine | The person's own `private` and `pending` versions, those that came back included | `listed` |
| Shared notes you wrote, one list for each scope | The `published` versions of that scope that the person wrote | `listed` |
| Scope list, one for each group scope and one for the org scope | The `published` versions of that scope | `listed` |
| Search results | Titles of matching versions | `listed` |
| Note page, ask page, set-aside page | One version in full | `read` |

A request opened from Waiting for you is a page of the approval page (`spec/write-approval.md`) and a full read.

## Normative requirements

### Access and responses

**REQ-BRAIN-001.** Offer. A server MAY leave out the Brain pages in version 0.1 (`spec/open-issues.md` OI-47). A server that offers them MUST meet every requirement of this file, for every enabled account of the org and in every directory mode (`REQ-CORE-004`). An admin sees there exactly what the same person would see without the admin role, apart from the requests the role lets them review (REQ-PRIN-018).

**REQ-BRAIN-002.** Session and responses. The Brain pages MUST accept only the browser session of REQ-SEC-026. They MUST refuse a bearer token, a binding session (REQ-SEC-063) and a recovery session (REQ-SEC-077 item 4). Every response MUST meet REQ-SEC-028 items 1 to 3 and 5 and REQ-SEC-078, and MUST carry `Cache-Control: private, no-store` (REQ-AUTHZ-039). Writing a read log entry is not a state change in the sense of REQ-SEC-028 item 1. The server MUST NOT require the freshness window of REQ-SEC-027 to read.

**REQ-BRAIN-003.** Decisions. The server MUST decide access for the human alone, by `user_allows` of REQ-AUTHZ-015, at every request (`REQ-CORE-008`), with directory facts no older than REQ-SEC-013 allows. No agent takes part: the server MUST NOT send an agent subject to the decision point, and an agent's grants or status neither widen nor narrow what the pages show. `REQ-RET-001` to `REQ-RET-005` and `REQ-RET-010` to `REQ-RET-012` apply to every list and to search. When access cannot be decided, the page MUST show no item data and one fixed "unavailable" answer that does not depend on what the request names (REQ-AUTHZ-043).

**REQ-BRAIN-004.** Home. Home MUST show no title, content, extract or ID of any version as text. It shows links to Waiting for you, Mine and one list for each scope the person is a member of, and MAY show a number with each. A number MUST count only versions the person may read, or for Waiting for you the pending versions and declassification requests they may review (`REQ-WRT-029` item 5). The server MUST NOT open a version to compute a number; a number MAY therefore count a version that fails to open. Mine MAY also show how many versions wait and how many were returned.

**REQ-BRAIN-005.** Lists. A list MUST load only after the person asked for that list or that page of it, MUST show at most 25 versions per page, and MUST NOT load a further page on its own. No list may show the versions of more than one shared scope; search and Waiting for you are the only exceptions. Mine MUST list only versions in the person's own private scope with status `private` or `pending`, which includes every version that came back, and MUST NOT show the title of a version in a shared scope. It MUST offer a separate link, "Shared notes you wrote" or the like, that shows the `published` versions the person wrote and may read; the person first chooses one scope they are a member of, and that list is a list of one scope under every rule for lists here. A row MUST NOT show content or an extract of it.

**REQ-BRAIN-006.** Paging. The server MUST apply the access decision before the page limit and MUST fill a page as `REQ-WRT-029` items 1 and 2 state. A cursor MUST be AEAD-sealed (REQ-CRYPT-025), bound to the page session, the list and, for search, the query, MUST stop working at most 15 minutes after it was issued, and MUST carry no permission. An expired, altered or foreign cursor, or one used with another list or query, MUST get one and the same answer. Waiting for you follows `REQ-WRT-029`.

**REQ-BRAIN-007.** Search. Search covers what `REQ-RET-003` allows. The server MUST accept the search text only in the body of a POST with an anti-CSRF token, and MUST NOT put it in an address, a log, a trace or an audit record (REQ-CRYPT-070). Results MUST show titles and no extract, and no total (`REQ-RET-009`). The server SHOULD let the person limit a search to one scope they are a member of, because a search over everything can make later notes wait for the stewards of several scopes.

**REQ-BRAIN-008.** Rate limit. The server MUST limit the rate of searches and of lists and notes opened, per person. Whether a request is limited MUST NOT depend on what it names or finds, as `REQ-TOOL-014` items 1 and 3 state for tool calls.

**REQ-BRAIN-009.** Reads a person meant. Opening a page can bind later notes of the person to a scope (REQ-SEC-035, REQ-SEC-084), so another site or a preload must not be able to do it.

1. A request that carries a `Sec-Purpose` header with the token `prefetch` MUST get an error status and no item data, for every Brain page other than Home, and nothing is recorded. The server SHOULD treat `Purpose: prefetch` alike.
2. A GET of the address of a list, or of a further page of one, MUST get Home in its place, with nothing recorded, unless its `Sec-Fetch-Site` header is `same-origin` or `none`. A request without that header gets Home.
3. The address of one version stays usable from another site, because its ID cannot be guessed (REQ-AUTHZ-036).

**REQ-BRAIN-010.** Addresses. The address of a note page MUST carry no value about the version other than its ID, and the address of a scope list none about the scope other than its ID; the server shows either only to a person who may read the version or is a member of the scope (REQ-CRYPT-025). An address MUST NOT carry a title, a name or search text, and the page's `<title>`, which browsers keep in their history, MUST NOT hold a version's title, a scope name or search text. The answer for a version or scope the person may not or may no longer read MUST be exactly the answer for a random ID (REQ-AUTHZ-032).

**REQ-BRAIN-011.** Note page. It MUST show the version's title and content in full, its status, its scope by name, its target scope while `pending`, its label when set, its trust level, its writer (REQ-PRIN-026), its agent as `REQ-WRT-021` shows it (origin, level when written and now where they differ, warning, registry status, chosen name last, REQ-PRIN-013), its approver and approval date when present, that no second person reviewed it when `REQ-WRT-014` item 3 says so, and those sources and version links the person may read (`REQ-RET-007`). Its history MUST show only events that `REQ-PROV-010` allows in tool results, and MUST NOT show a `reject` event to anyone (`REQ-BRAIN-030`; what tool results show is OI-43). A withheld version is never shown here (REQ-SEC-039).

**REQ-BRAIN-012.** Recording reads. The Brain pages MUST record what they show as REQ-SEC-070 item 6 states: `read` for a version whose content or an extract of it is shown, `listed` for one of which only the title is shown, also where a note page names a source or another version by its title.

**REQ-BRAIN-013.** Read audit. A Brain page request that decrypts a title or content is a request under REQ-CRYPT-073: its record names the person, the page session by its random record ID and every version decrypted, says for each whether its content, only its title or nothing of it was shown, and says that no agent took part. A server MUST NOT offer the Brain pages unless it keeps the read audit of REQ-CRYPT-073 for them (decision #365), because a read that was not audited can never be traced later. Informative: no release of the reference server carries the pages before the audit is built; a preview that holds only made-up data is not a release.

### Asking and taking back

**REQ-BRAIN-020.** State changes. The Brain pages offer exactly three state changes in this version: asking to share (T14), taking back (T15) and setting listed titles aside (REQ-SEC-085). Each MUST be a POST with an anti-CSRF token, for one version. The form MUST work once and MUST be bound to the version in the state shown and, while it is `pending`, to the proposal shown. When that state or proposal has changed, the server MUST change nothing and show the current state. A form that names a version the person may not act on MUST get the answer for a random reference, and MUST change nothing (REQ-SEC-028 item 5).

**REQ-BRAIN-021.** Asking to share. Only the writer of a `private` version may ask.

1. The page MUST show the version in full and say who can read it now.
2. It MUST offer as targets only the group and org scopes the writer is a member of (REQ-AUTHZ-003), and for a version whose predecessor is in a shared scope only that scope (`REQ-WRT-030`). No target may be preselected, also when there is only one.
3. Each target MUST be shown by name, with who can read the version once the writer asks and who can read it if it is approved.
4. The page MUST always show the same sentence that people who approve for other areas may need to agree first, whatever the version's sources are.
5. On submit the server MUST check the target again and MUST refuse a missing or repeated target. A target that was not offered MUST get the answer for a random reference.
6. The page after a successful submit MUST name the target and offer to take the request back.

The transition follows `REQ-WRT-035`. It needs no agent grant and no freshness window (REQ-SEC-048).

Informative: the button need not name the target, because asking publishes nothing, each choice names its scope, and the steward's page names it again. The reference server labels the button "Share" for a private note and keeps "Ask to move" for a note that is already shared, which is step 2 (decision #361).

**REQ-BRAIN-022.** Taking back. Only the writer may take back their own `pending` version, under `REQ-WRT-036`. It needs no freshness window.

**REQ-BRAIN-023.** Setting titles aside. The set-aside page follows REQ-SEC-085. It MUST show the version in full, name the scope whose titles are set aside, state what the person declares and that the statement is recorded, and offer waiting for that scope's steward as the other choice. Neither this page nor the page after it may say that the version now goes straight to its target, because another scope may still have to agree. To a person without an active second factor or passkey the page MUST offer two choices of equal weight: adding one, and waiting for that scope's steward. The Brain pages MUST NOT ask for a second factor anywhere else (decision #365).

**REQ-BRAIN-024.** What is recorded. A T14 or T15 made here MUST be recorded as a `propose` or `withdraw` event with the writer as `actor`, `agent: null` and `channel: "brain_page"` (`REQ-PROV-015`). It MUST NOT change the version's own `agent`, `agent_written` or sources: an agent wrote the text, and a person asked to share it. Neither is an audited action; setting titles aside is (`version.set_aside`, REQ-AUD-071).

### What the writer is told

**REQ-BRAIN-030.** While a proposal waits, and after it comes back:

1. The page MAY say that the proposal waits for the people who approve for a scope S only when all of these hold: the writer is a member of S now; S is not compatible with the target, and is the recorded scope of a member of the version's effective source set or a listed scope that is not set aside (REQ-SEC-084); and the declassification for S is still open. A scope reached only by the removed-source walk (REQ-SEC-059) MUST NOT be named.
2. In every other case, including while the proposal waits at its target, the page MUST show one and the same text, which names no scope but the target.
3. After every return to `private` that the writer did not ask for (T4, whatever its trigger, and the return of `REQ-CRYPT-062` item 3), the page MUST show one and the same text: that the version came back, on which date, and that it is not shared.
4. The page MUST NOT name the person who decides or decided, say that a scope has nobody who can approve, say that a source was removed, give a cause for a return, or say that another scope the writer may not see must agree.
5. Apart from the text of items 1 to 3, the page MAY say what follows from the agent the version was written through, for example that nobody can approve while that agent is blocked (REQ-SEC-030). That text MUST depend on the agent alone.
6. No tool result carries any text or field of this requirement.

To show item 3 the server keeps, as item metadata, the time the version last came back; it MUST clear it when the version is proposed again and MUST NOT keep a cause with it.

## Data shapes

The Brain pages are HTML and define no wire schema of their own. Their events are `Event` of `schemas/provenance.schema.json` with `channel` `brain_page`, and the record of setting titles aside is `AuditRecord` of `schemas/audit-log.schema.json`. The listed scopes (REQ-SEC-084) have no wire form, like the source chain.

## Examples

Informative. Paths, field names and texts are those a server might choose.

Dana asks to share her private note with Sales EMEA:

```http
POST /brain/notes/itm_7t0tk3v9kf56wmq5q5d7d1d4rb/share HTTP/1.1
Host: brain.example.com
Cookie: __Host-witan_session=3Jd8...
Content-Type: application/x-www-form-urlencoded

csrf=Qm7x...&form=frm_5b8n2c7v0t3w6k9m1q4z&target=scp_2d89jyapp79btcgaw8h2v5twdy
```

```http
HTTP/1.1 303 See Other
Location: /brain/notes/itm_7t0tk3v9kf56wmq5q5d7d1d4rb
Cache-Control: private, no-store
Referrer-Policy: no-referrer
```

The event this records, as `provenance.history` returns it after Priya approved (`schemas/examples/brain_get.web-ask.extension.response.json`):

```json
{
  "activity": "propose",
  "at": "2026-11-20T10:15:40Z",
  "actor": {
    "id": "usr_77myd823y1fgdh651n6391xnzs",
    "type": "user",
    "display_name": "Dana Lee"
  },
  "agent": null,
  "channel": "brain_page"
}
```

A page on another site sends Dana's browser to the Sales EMEA list (`REQ-BRAIN-009` item 2). No title is shown and nothing is recorded:

```http
GET /brain/scopes/scp_2d89jyapp79btcgaw8h2v5twdy HTTP/1.1
Host: brain.example.com
Cookie: __Host-witan_session=3Jd8...
Sec-Fetch-Site: cross-site
```

```http
HTTP/1.1 303 See Other
Location: /brain
Cache-Control: private, no-store
```

The audit record of setting titles aside is `schemas/examples/audit-record.set-aside.example.json`.

Texts for `REQ-BRAIN-030`:

| Situation | Text |
|---|---|
| Item 1, a version in Sales was read | "Waiting for someone who approves for Sales. This note was written after you or your AI app read notes from Sales. After that, it goes to the people who approve for Company." |
| Item 1, only titles in Sales were listed | "Waiting for someone who approves for Sales. You wrote this note after you saw titles of notes in Sales, or of your own notes that draw on Sales. After that, it goes to the people who approve for Company." |
| Item 2 | "Waiting for approval." |
| Item 3 | "Returned to you on 30 December. Not shared." |

## Error cases

| Situation | Result |
|---|---|
| No page session, or a bearer token | The sign-in page, or a refusal; no item data (`REQ-BRAIN-002`) |
| A version or scope the person may not read, or no longer may | The answer for a random ID (`REQ-BRAIN-010`) |
| The directory facts of a page session are too old and cannot be renewed; the decision point or the key service does not answer | The fixed "unavailable" answer, no item data (`REQ-BRAIN-003`) |
| The read log or the read audit cannot be written | No title or content of any version; "unavailable" (REQ-SEC-070 item 6, REQ-CRYPT-073). Home still works |
| An expired or foreign cursor | One fixed answer (`REQ-BRAIN-006`) |
| A preload, or a list opened from another site | An error status, or Home; nothing recorded (`REQ-BRAIN-009`) |
| A form used twice, or after the version changed | Nothing changes; the current state is shown (`REQ-BRAIN-020`) |
| No target chosen, or the target sent twice | Nothing changes; the ask page is shown again (`REQ-BRAIN-021` item 5) |
| Setting titles aside without a fresh sign-in | Nothing changes; the person is sent to step up, and the proposal goes on waiting (REQ-SEC-085) |

## Security considerations

- **The page follows the person, not an agent.** An agent that controls the browser reads here with the person's full rights, beyond its own grants, and can ask to share a note although an admin denied it `propose` (threat model R23). Nothing is published without a steward. The read log is no evidence of what it read: it is kept for one observation window, only for the source check (REQ-SEC-057). Tracing reads later needs the read audit, without which the pages are not offered (`REQ-BRAIN-013`).
- **Titles bind lightly, opened notes fully.** A recorded title can make a later note wait and does nothing else, so browsing never hides a note later (REQ-SEC-084). Only the scope of a listed title is kept with a note, never which title, so no lasting record of the titles a person saw arises. An agent in the browser that copies titles into a wider scope still meets the source's steward (AB75).
- **Browsing that was not meant.** Without `REQ-BRAIN-009` any web page could open a list in a member's browser and bind their next notes to it (AB76). A browser that sends no `Sec-Fetch-Site` cannot open a list at all; that fails closed. A link opened from a mail program can look like a typed address (`none`) and does open the list.
- **Consent.** A forged, replayed or changed ask form changes nothing (`REQ-BRAIN-020`, AB77). Asking gives the target's stewards the text, which the page says before the click.
- **What waiting reveals.** Naming a scope only when the writer is a member and read from it reveals nothing new (AB78). Known limits: a writer who last saw "waiting for Sales" can guess where a return came from, and tool results show a `reject` event only for a target steward's rejection (OI-43).
- For review by the security model owner: every requirement of this file. For review by the crypto architect: `REQ-BRAIN-006`, `REQ-BRAIN-010`, `REQ-BRAIN-013` and `REQ-BRAIN-030`.

## Traceability

| Requirement | Security rule it relies on | Cases |
|---|---|---|
| REQ-BRAIN-001 to 003 | REQ-SEC-013, 026, 028, 078, REQ-AUTHZ-002, 015, 021, 043, REQ-PRIN-018 | TC-LEAK-088 to 091, 095, TC-POIS-056 |
| REQ-BRAIN-004 to 008 | REQ-AUTHZ-030, 031, 038, REQ-RET-001 to 005, 009 | TC-LEAK-088, 089, 090, 097, 101 |
| REQ-BRAIN-009, 010 | REQ-AUTHZ-032, 036, REQ-CRYPT-025 | TC-LEAK-089, 091, 096 |
| REQ-BRAIN-011 | REQ-PRIN-013, 026, REQ-PROV-010 | TC-LEAK-098, TC-POIS-054, 056 |
| REQ-BRAIN-012 | REQ-SEC-070 item 6, 084 | TC-LEAK-092, 093, 095, 099 |
| REQ-BRAIN-013 | REQ-CRYPT-073, 074, 131 | TC-CRYPT-023 (a) and (b) |
| REQ-BRAIN-020 to 022, 024 | REQ-SEC-024, 028, 048 | TC-POIS-053 to 055 |
| REQ-BRAIN-023 | REQ-SEC-085 | TC-LEAK-094, TC-POIS-062 |
| REQ-BRAIN-030 | REQ-SEC-037, REQ-AUTHZ-033 | TC-LEAK-098 |
