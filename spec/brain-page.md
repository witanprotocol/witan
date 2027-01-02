# Brain page

Requirement prefix: `REQ-BRAIN-`. Test cases: `TC-LEAK-` and `TC-POIS-` in `spec/security/conformance-cases.md`. Schemas: `schemas/provenance.schema.json` (the events the page records), `schemas/audit-log.schema.json` (the record of setting titles aside).

Status: draft, 2026-12-30 (decisions #356, #357, #359, #360, #361 and #365 to #368), step 1: seeing what is in the brain, asking to share one's own private note, and taking the request back. The design is approved (decision #366). Moving a note that is already shared (step 2) is not specified here. Reviewed by the security model owner and the crypto architect the same day; their changes are in. 2026-12-31 (decisions #378 and #379): the fixed line, names of people and of a place one has left, and a server that leaves out some state changes. The same day (decision #381): matching the beginning of words, search text kept for a short time, who can read a waiting note, and the words for the trust level. 2027-01-01: brought in line with the rules for names in the approval queue and for requests that wait for their turn (`REQ-BRAIN-008`, `REQ-BRAIN-011`). The links on a note page (`REQ-BRAIN-014` to `REQ-BRAIN-017`, decisions #367 and #368) came after that review; the security model owner set their rules and reviewed them the same day.

## Purpose

The Brain page is where a person sees what is in the brain without an agent: everything they are allowed to read, what waits for them, and who can read each note. From there the writer of a private note can ask to share it (T14) and take the request back (T15). A steward still decides on the approval page.

The words "Brain page" and "Brain pages" mean the pages of this file. "Note" in example texts means an item version.

## Builds on

- The page session of REQ-SEC-026 and the page rules of REQ-SEC-028 and REQ-SEC-078: Content Security Policy Level 3, `X-Frame-Options` (RFC 7034) and Referrer Policy.
- HTTP semantics (RFC 9110) and caching (RFC 9111): a state change is a POST; responses are not stored.
- W3C Fetch Metadata Request Headers (`Sec-Fetch-Site`, Working Draft of 2026-09-21) and `Sec-Purpose` (WHATWG Fetch) to tell a page a person opened from one another site or a preload opened.
- The enforcement point (REQ-AUTHZ-021), the retrieval rules (`spec/retrieval.md`) and AuthZEN decisions, evaluated for the human alone.
- W3C PROV through `spec/provenance.md`.

New here: the record of a title that was only listed (REQ-SEC-084), because no standard describes how a title a person saw in a list bears on what they write next; the rules on what a writer may be told while another scope's steward decides; and the rules on which links between notes a reader sees. A link itself is nothing new: it is a declared citation (`REQ-PROV-005`, W3C PROV `wasDerivedFrom`), shown from both ends.

## Pages

| Page | Shows | Recorded in the read log as |
|---|---|---|
| Home | Numbers and links, no title | nothing |
| Waiting for you | The list of `REQ-WRT-024`: pending versions by title, and declassification requests by source scope and target scope only | `listed` for each title; nothing for a declassification request |
| Mine | The person's own `private` and `pending` versions, those that came back included | `listed` |
| Shared notes you wrote, one list for each scope | The `published` versions of that scope that the person wrote | `listed` |
| Scope list, one for each group scope and one for the org scope | The `published` versions of that scope | `listed` |
| Search results | Titles of matching versions | `listed` |
| Note page | One version in full, and its links (`REQ-BRAIN-014`) | `read` for the version; `listed` for each linked version whose title is shown; nothing for a link without a title |
| Ask page, set-aside page | One version in full | `read` |

A request opened from Waiting for you is a page of the approval page (`spec/write-approval.md`) and a full read.

## Normative requirements

### Access and responses

**REQ-BRAIN-001.** Offer. A server MAY leave out the Brain pages in version 0.1 (`spec/open-issues.md` OI-47). A server that offers them MUST meet every requirement of this file, apart from the state changes `REQ-BRAIN-020` lets it leave out, for every enabled account of the org and in every directory mode (`REQ-CORE-004`). An admin sees there exactly what the same person would see without the admin role, apart from the requests the role lets them review (REQ-PRIN-018).

**REQ-BRAIN-002.** Session and responses. The Brain pages MUST accept only the browser session of REQ-SEC-026. They MUST refuse a bearer token, a binding session (REQ-SEC-063) and a recovery session (REQ-SEC-077 item 4). Every response MUST meet REQ-SEC-028 items 1 to 3 and 5 and REQ-SEC-078, and MUST carry `Cache-Control: private, no-store` (REQ-AUTHZ-039). Writing a read log entry is not a state change in the sense of REQ-SEC-028 item 1. The server MUST NOT require the freshness window of REQ-SEC-027 to read.

**REQ-BRAIN-003.** Decisions. The server MUST decide access for the human alone, by `user_allows` of REQ-AUTHZ-015, at every request (`REQ-CORE-008`), with directory facts no older than REQ-SEC-013 allows. No agent takes part: the server MUST NOT send an agent subject to the decision point, and an agent's grants or status neither widen nor narrow what the pages show. `REQ-RET-001` to `REQ-RET-005` and `REQ-RET-010` to `REQ-RET-012` apply to every list and to search. When access cannot be decided, the page MUST show no item data and one fixed "unavailable" answer that does not depend on what the request names (REQ-AUTHZ-043).

**REQ-BRAIN-004.** Home. Home MUST show no title, content, extract or ID of any version as text. It shows links to Waiting for you, Mine and one list for each scope the person is a member of, and MAY show a number with each. A number MUST count only versions the person may read, or for Waiting for you the pending versions and declassification requests they may review (`REQ-WRT-029` item 5). The server MUST NOT open a version to compute a number; a number MAY therefore count a version that fails to open. Mine MAY also show how many versions wait and how many were returned.

**REQ-BRAIN-005.** Lists. A list MUST load only after the person asked for that list or that page of it, MUST show at most 25 versions per page, and MUST NOT load a further page on its own. No list may show the versions of more than one shared scope; search and Waiting for you are the only exceptions. Mine MUST list only versions in the person's own private scope with status `private` or `pending`, which includes every version that came back, and MUST NOT show the title of a version in a shared scope. It MUST offer a separate link, "Shared notes you wrote" or the like, that shows the `published` versions the person wrote and may read; the person first chooses one scope they are a member of, and that list is a list of one scope under every rule for lists here. A row MUST NOT show content or an extract of it. The links on a note page are not such a list; `REQ-BRAIN-014` to `REQ-BRAIN-017` apply to them.

**REQ-BRAIN-006.** Paging. The server MUST apply the access decision before the page limit and MUST fill a page as `REQ-WRT-029` items 1 and 2 state. A cursor MUST be AEAD-sealed (REQ-CRYPT-025), bound to the page session, the list and, for search, the query, MUST stop working at most 15 minutes after it was issued, and MUST carry no permission. An expired, altered or foreign cursor, or one used with another list or query, MUST get one and the same answer. Waiting for you follows `REQ-WRT-029`.

**REQ-BRAIN-007.** Search. Search covers what `REQ-RET-003` allows. The server MUST accept the search text only in the body of a POST with an anti-CSRF token, and MUST NOT put it in an address, a log, a trace or an audit record (REQ-CRYPT-070). Results MUST show titles and no extract, and no total (`REQ-RET-009`). The server SHOULD let the person limit a search to one scope they are a member of, because a search over everything can make later notes wait for the stewards of several scopes.

A version MAY be left out when it holds no word of the search and no word that begins like one. A word begins like a word of the search when it starts with the whole of it; a server MAY match more, for example words that start with it less its last letters. The server MAY count a number, or a word of up to three letters, only when it is exact, and MAY ignore a word of one or two letters when the search has a longer one. Whether a version matches MUST depend only on the search, that version and the server's configuration (`REQ-RET-012`).

The server MAY keep the text and the chosen scope of a search for the page session that sent it, so that its results can be shown again. It MUST then hold them only in process memory, because search text is never stored (REQ-CRYPT-013, class X), name them in an address only by a random value of at least 128 bits that works only in that page session, and discard them when that session ends or 15 minutes after the search was sent, whichever is first. Each showing is a new search under every rule of this file. An unknown, expired or foreign value MUST get one and the same answer.

**REQ-BRAIN-008.** Rate limit. The server MUST limit the rate of searches and of lists and notes opened, per person. A note page counts as one note opened, however many links it shows; a further page of links counts as a list opened. Whether a request is limited MUST NOT depend on what it names or finds, as `REQ-TOOL-014` items 1 and 3 state for tool calls. When a request waits for its turn, `REQ-TOOL-014` item 5 applies, with the page session in place of the token and without an agent. A request that gets no turn gets the fixed "unavailable" answer. A request whose session was revoked, or whose person was disabled, while it waited is answered as one from somebody who is not signed in. Neither answer holds item data, and nothing is recorded for it.

**REQ-BRAIN-009.** Reads a person meant. Opening a page can bind later notes of the person to a scope (REQ-SEC-035, REQ-SEC-084), so another site or a preload must not be able to do it.

1. A request that carries a `Sec-Purpose` header with the token `prefetch`, or a `Sec-Fetch-Dest` header other than `document`, MUST get an error status and no item data, for every Brain page other than Home, and nothing is recorded. The server SHOULD treat `Purpose: prefetch` alike.
2. A GET of the address of a list, of the results of a kept search (`REQ-BRAIN-007`), or of a further page of either, MUST get Home in its place, with nothing recorded, unless its `Sec-Fetch-Site` header is `same-origin` or `none`. A request without that header gets Home, or the page that `REQ-WRT-029` item 7 describes for it.
3. The address of one version stays usable from another site, because its ID cannot be guessed (REQ-AUTHZ-036).

**REQ-BRAIN-010.** Addresses. The address of a note page MUST carry no value about the version other than its ID, and the address of a scope list none about the scope other than its ID; the server shows either only to a person who may read the version or is a member of the scope (REQ-CRYPT-025). An address MUST NOT carry a title, a name or search text, and the page's `<title>`, which browsers keep in their history, MUST NOT hold a version's title, a scope name or search text. The answer for a version or scope the person may not or may no longer read MUST be exactly the answer for a random ID (REQ-AUTHZ-032). The one exception is a `pending` version of another writer that this person may review now under REQ-AUTHZ-022: its note address MAY redirect to its page of REQ-WRT-020, decided by that page's own check, with no item data and nothing recorded.

**REQ-BRAIN-011.** Note page. It MUST show the version's title and content in full, its status, its scope by name, its target scope while `pending`, its label when set, its trust level, its writer (REQ-PRIN-026), its agent as `REQ-WRT-021` shows it (origin, level when written and now where they differ, warning, registry status, chosen name last, REQ-PRIN-013), its approver and approval date when present, that no second person reviewed it when `REQ-WRT-014` item 3 says so, and those declared sources and version links the person may read (`REQ-RET-007`; `REQ-BRAIN-014` for how sources are shown as links). Its history MUST show only events that `REQ-PROV-010` allows in tool results, and MUST NOT show a `reject` event to anyone (`REQ-BRAIN-030`; what tool results show is OI-43). A withheld version is never shown here (REQ-SEC-039).

The page MUST show a target scope by name only while the person is a member of it; otherwise it MUST say, without a name, that they are no longer in it. The page MUST NOT show an account name (REQ-PRIN-026), except that it MAY show the signed-in person their own as a sign of who is signed in, and that Waiting for you shows writers as `REQ-WRT-021` states for the queue of the approval page. For a writer or approver without a display name it MUST say that a colleague wrote or approved it, or, where that is the signed-in person, that they did. This paragraph applies to every Brain page, lists and search results included; a row of a list or of search results MAY leave out the writer of a version that someone else wrote.

For a `pending` version the page MUST say that, besides the writer, the people who are asked to approve it can read it. The sentence MUST be the same for every `pending` version, apart from the target scope. A Brain page MUST NOT say that only the writer can read a `pending` version. The words for the trust level MUST NOT say or suggest that the content was found to be true.

**REQ-BRAIN-012.** Recording reads. The Brain pages MUST record what they show as REQ-SEC-070 item 6 states: `read` for a version whose content or an extract of it is shown, `listed` for one of which only the title is shown, also where a note page names a source or another version by its title.

**REQ-BRAIN-013.** Read audit. A Brain page request that decrypts a title or content is a request under REQ-CRYPT-073: its record names the person, the page session by its random record ID and every version decrypted, says for each whether its content, only its title or nothing of it was shown, and says that no agent took part. A server MUST NOT offer the Brain pages unless it keeps the read audit of REQ-CRYPT-073 for them (decision #365), because a read that was not audited can never be traced later. Informative: no release of the reference server carries the pages before the audit is built; a preview that holds only made-up data is not a release.

**REQ-BRAIN-014.** Links on a note page. The note page MAY show, as a list and as a picture of the same data, the declared citations of the version ("Based on") and the versions that declare a citation of exactly this version ("Used in").

1. The page MUST NOT show `observed_sources` or a sign that any exist. The version that this one replaces is a version link and not a declared citation here, unless the writer also named it in `sources`.
2. "Based on" MUST hold only external citations and versions that the person may read now under REQ-AUTHZ-015. It MUST NOT hold a `pending` version of another person. A version with status `superseded` MUST be marked as an older version.
3. "Used in" MUST hold only versions that the person may read now under REQ-AUTHZ-015 and that are `published`, or `private` or `pending` and written by that person.
4. The server MUST decide items 2 and 3 for each version, for the person alone, before any limit.
5. A link that is left out MUST NOT be marked, counted or hinted at in any way: not in the text, the page source, the accessible names, or the size or layout of the picture. A side without links MUST be left out, with no text that says it is empty (`REQ-RET-007`).
6. Links MUST NOT affect ranking, trust level, access or approval, and the server MUST NOT tell the writer of a version that another version names it.

**REQ-BRAIN-015.** (`spec/open-issues.md` OI-48, resolved 2026-12-30.) Titles on links. The page MUST show the title of a linked version only when at least one of these holds:

1. the linked version is in the org scope;
2. the version shown is in a group scope and the linked version is in the same scope;
3. the version shown is in the person's own private scope, and the linked version is in its effective source set (REQ-SEC-050) with the scope it has now as recorded scope.

For any other linked version the page MUST show the name of its scope or, for one in the person's own private scope, that it is the person's own note, and the server MUST NOT decrypt or send its title. Such a row is still a link to the note page of that version, and nothing is recorded for it (`REQ-BRAIN-012`, `REQ-BRAIN-013`). Informative: a title that is shown can make a later note wait for the stewards of its scope (REQ-SEC-084). With this rule, opening a note never ties the person to more than that note itself.

**REQ-BRAIN-016.** Number and order of links. The list MUST show at most 25 links per side and page, and a further page only when the person asks for it (`REQ-BRAIN-006`). The picture MUST show at most 6 links per side, and only links that the list on the same page shows; both MUST come from one answer of the server, so that each title is recorded and audited once. The picture MAY be the list itself, drawn with lines to at most 6 links per side; the other links of the page then stand in the same list without lines. "Based on" keeps the writer's order (`REQ-PROV-005`). "Used in" is ordered by `created_at`, newest first, and then by ID. A sign that there are more links MUST depend only on links the person may see, and MUST NOT give a number.

**REQ-BRAIN-017.** Text of links. The page MUST offer the list wherever it shows the picture, and MUST apply REQ-SEC-078 inside the picture too. For an external citation it MUST show the host name of the URI beside any title the writer gave, and say that the document is outside the brain and was not checked. Neither the server nor the page may fetch anything from that URI, such as a preview or a site icon (`REQ-PROV-006`), and the page MUST NOT offer a list of other versions that cite the same URI. Wherever it shows links, the page MUST say that the writer or their agent named them and that the server does not check that they are right.

### Asking and taking back

**REQ-BRAIN-020.** State changes. The Brain pages offer exactly three state changes in this version: asking to share (T14), taking back (T15) and setting listed titles aside (REQ-SEC-085). A server MAY offer the pages without some or all of these state changes; it then reports their cases as not applicable. Each MUST be a POST with an anti-CSRF token, for one version. The form MUST work once and MUST be bound to the version in the state shown and, while it is `pending`, to the proposal shown. When that state or proposal has changed, the server MUST change nothing and show the current state. A form that names a version the person may not act on MUST get the answer for a random reference, and MUST change nothing (REQ-SEC-028 item 5).

**REQ-BRAIN-021.** Asking to share. Only the writer of a `private` version may ask.

1. The page MUST show the version in full and say who can read it now.
2. It MUST offer as targets only the group and org scopes the writer is a member of (REQ-AUTHZ-003), and for a version whose predecessor is in a shared scope only that scope (`REQ-WRT-030`). No target may be preselected, also when there is only one.
3. Each target MUST be shown by name, with who can read the version once the writer asks and who can read it if it is approved.
4. The page MUST always show the same sentence that people who approve for other areas may need to agree first, whatever the version's sources are.
5. On submit the server MUST check the target again and MUST refuse a missing or repeated target. A target that was not offered MUST get the answer for a random reference.
6. The page after a successful submit MUST name the target and offer to take the request back.
7. When `REQ-WRT-035` refuses the version because its predecessor has been replaced or removed since, the page MUST say so and MUST offer no target, and the answer to a submit MUST say the same when this happened in between. The words MUST be the same whether the predecessor is `superseded`, `withheld` or `erased`. They MUST NOT give its title, a person, a date or a cause, and MUST NOT mention that this version came back. When the writer is not a member of the scope the predecessor is in, the page MUST offer no target and MUST NOT name that scope. This page, and the answer to a submit, MUST then be the same whatever has become of the predecessor. Nothing is recorded for the predecessor.

The transition follows `REQ-WRT-035`. It needs no agent grant and no freshness window (REQ-SEC-048).

Informative: the button need not name the target, because asking publishes nothing, each choice names its scope, and the steward's page names it again. The reference server labels the button "Share" for a private note and keeps "Ask to move" for a note that is already shared, which is step 2 (decision #361).

**REQ-BRAIN-022.** Taking back. Only the writer may take back their own `pending` version, under `REQ-WRT-036`. It needs no freshness window.

**REQ-BRAIN-023.** Setting titles aside. The set-aside page follows REQ-SEC-085. It MUST show the version in full, name the scope whose titles are set aside, state what the person declares and that the statement is recorded, and offer waiting for that scope's steward as the other choice. Neither this page nor the page after it may say that the version now goes straight to its target, because another scope may still have to agree. To a person without an active second factor or passkey the page MUST offer two choices of equal weight: adding one, and waiting for that scope's steward. The Brain pages MUST NOT ask for a second factor anywhere else (decision #365).

**REQ-BRAIN-024.** What is recorded. A T14 or T15 made here MUST be recorded as a `propose` or `withdraw` event with the writer as `actor`, `agent: null` and `channel: "brain_page"` (`REQ-PROV-015`). It MUST NOT change the version's own `agent`, `agent_written` or sources: an agent wrote the text, and a person asked to share it. Neither is an audited action; setting titles aside is (`version.set_aside`, REQ-AUD-071).

### What the writer is told

**REQ-BRAIN-030.** While a proposal waits, and after it comes back:

1. The page MAY say that the proposal waits for the people who approve for a scope S only when all of these hold: the writer is a member of S now; S is not compatible with the target; S is the recorded scope of a member of the version's effective source set that has another kind than `request` (REQ-SEC-070 item 5), or S is a listed scope that is not set aside (REQ-SEC-084) and no member of that set has the kind `request`; and the declassification for S is still open. A scope reached only by the removed-source walk (REQ-SEC-059), or that counts as recorded only because a source was erased or withheld from it, or that the version's effective source set holds only with the kind `request`, MUST NOT be named. The server decides this from the version's own snapshot alone: a listed scope taken over from one of the writer's own private versions (REQ-SEC-084 item 3 (b)) MAY be named under the conditions above, also when that private version got it through a request.
2. In every other case, including while the proposal waits at its target, the page MUST show one and the same text, which names no scope but the target, and the target only while the writer is a member of it (`REQ-BRAIN-011`).
3. After every return to `private` that the writer did not ask for (T4, whatever its trigger, and the return of `REQ-CRYPT-062` item 3), the page MUST show one and the same text: that the version came back, on which date, and that it is not shared.
4. The page MUST NOT name the person who decides or decided, say that a scope has nobody who can approve, say that a source was removed, give a cause for a return, or say that another scope the writer may not see must agree.
5. Apart from the text of items 1 to 3 and 8, the line of item 7 and the sentence of `REQ-BRAIN-011` on who can read the version, the page MAY say what follows from the agent the version was written through, for example that nobody can approve while that agent is blocked (REQ-SEC-030). That text MUST depend on the agent alone.
6. No tool result carries any text or field of this requirement.
7. Under the text of item 1 or 2, the page MUST show one fixed line for every `pending` version. It MUST say that more people may have to agree first when the writer, or an agent of the writer, saw versions of other scopes or someone else's request before the version was written, and that until then the people who approve for the target may not see it. The line MUST be the same whether or not it applies to the version shown and whatever the reason, and MUST NOT name a version, person, scope or time. The page MUST NOT say whether it applies, and while the version stays `pending`, nothing on the page may change because someone agreed or because such a request was decided or taken back, except that the text of item 1 ends once the declassification it names is confirmed and that the text of item 8 follows the status of the predecessor. A list MAY show the line once for all waiting versions on the page; search results need not show it.
8. When the version is `pending` or `private` and its predecessor is in a group or org scope, and only when the person may read that predecessor now, the page MAY say that the version is a correction of a note in that scope, link to the predecessor without its title, and say, while the predecessor is `superseded`, that it has been replaced since and that this version can no longer be published; it MAY then leave out what would follow from an approval. This text MUST depend only on the predecessor's scope and status and on whether the version is `pending`, MUST stand apart from the text of item 3, and MUST NOT be given as the cause of a return. When the person may not read the predecessor now, or the server cannot show it, the page MUST be the same as for a version without a predecessor, whatever the reason. Nothing is recorded for the link. This item and item 4 are about the pages that show the version. What the page for asking to share says about the predecessor is stated in `REQ-BRAIN-021` item 7.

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

Dana searches, and the server keeps the search text so that the browser's Back button works (`REQ-BRAIN-007`). The address holds only a random value:

```http
POST /brain/search HTTP/1.1
Host: brain.example.com
Cookie: __Host-witan_session=3Jd8...
Content-Type: application/x-www-form-urlencoded

csrf=Qm7x...&q=price+list&scope=scp_2d89jyapp79btcgaw8h2v5twdy
```

```http
HTTP/1.1 303 See Other
Location: /brain/search?s=q8Zr1mV0c7TgXy4LhN2wPA
Cache-Control: private, no-store
Referrer-Policy: no-referrer
```

The audit record of setting titles aside is `schemas/examples/audit-record.set-aside.example.json`.

The links on the page of a Company note, for a person in Sales EMEA (`REQ-BRAIN-014` to `REQ-BRAIN-017`). The note names one Company note and one web page. Two notes use it that this person may read. If any other note uses it, nothing on the page says so:

```html
<section aria-labelledby="based-on">
  <h2 id="based-on">Based on</h2>
  <ul>
    <li><a href="/brain/notes/itm_4k8m2x6q0v3n7r1t5w9y2b6d8f">Travel policy 2026</a> (older version)</li>
    <li><a href="https://rates.example.org/2026" rel="noopener noreferrer">Day rates 2026</a>
        rates.example.org, outside Witan, not checked</li>
  </ul>
</section>
<section aria-labelledby="used-in">
  <h2 id="used-in">Used in</h2>
  <ul>
    <li><a href="/brain/notes/itm_6n1p5s9v3x7z0c4f8h2k6m0q4t">A note in Sales EMEA</a></li>
    <li><a href="/brain/notes/itm_2b7d1g5j9m3q6t0w4y8a2c5e9h">One of your own notes</a></li>
  </ul>
</section>
<p>Links are named by the writer or their AI app. Witan does not check that they are right.</p>
```

Texts for `REQ-BRAIN-030`, and the sentence of `REQ-BRAIN-011` on who can read a waiting note:

| Situation | Text |
|---|---|
| Item 1, a version in Sales was read | "Waiting for someone who approves for Sales. This note was written after you or your AI app read notes from Sales. After that, it goes to the people who approve for Company." |
| Item 1, only titles in Sales were listed | "Waiting for someone who approves for Sales. You wrote this note after you saw titles of notes in Sales, or of your own notes that draw on Sales. After that, it goes to the people who approve for Company." |
| Item 2 | "Waiting for approval." |
| `REQ-BRAIN-011`, under every text of items 1 and 2 | "You asked to share it with Company. For now, only you and the people who are asked to approve it can read it." |
| The same, when the writer has left the target scope | "You asked to share it with a place you are no longer in. For now, only you and the people who are asked to approve it can read it." |
| Item 3 | "Returned to you on 30 December. Not shared." |
| Item 7, under every text of items 1 and 2 | "If you or your AI app saw notes from other places, or someone else's request, before writing a note, more people may have to agree to it first. Until then, the people who approve for the place you chose may not see it." |

## Error cases

| Situation | Result |
|---|---|
| No page session, or a bearer token | The sign-in page, or a refusal; no item data (`REQ-BRAIN-002`) |
| A version or scope the person may not read, or no longer may | The answer for a random ID (`REQ-BRAIN-010`) |
| The directory facts of a page session are too old and cannot be renewed; the decision point or the key service does not answer | The fixed "unavailable" answer, no item data (`REQ-BRAIN-003`) |
| The read log or the read audit cannot be written | No title or content of any version; "unavailable" (REQ-SEC-070 item 6, REQ-CRYPT-073). Home still works |
| An expired or foreign cursor, also for a further page of links | One fixed answer (`REQ-BRAIN-006`) |
| An unknown, expired or foreign value for a kept search | One fixed answer, for example an empty search form that says the search is no longer kept (`REQ-BRAIN-007`) |
| A linked version the person may no longer read | The link is gone at the next request; its old address gives the answer for a random ID (`REQ-BRAIN-010`) |
| A preload, or a list opened from another site | An error status, or Home; nothing recorded (`REQ-BRAIN-009`) |
| A form used twice, or after the version changed | Nothing changes; the current state is shown (`REQ-BRAIN-020`) |
| No target chosen, or the target sent twice | Nothing changes; the ask page is shown again (`REQ-BRAIN-021` item 5) |
| Setting titles aside without a fresh sign-in | Nothing changes; the person is sent to step up, and the proposal goes on waiting (REQ-SEC-085) |

## Security considerations

- **The page follows the person, not an agent.** An agent that controls the browser reads here with the person's full rights, beyond its own grants, and can ask to share a note although an admin denied it `propose` (threat model R23). Nothing is published without a steward. The read log is no evidence of what it read: it is kept for one observation window, only for the source check (REQ-SEC-057). Tracing reads later needs the read audit, without which the pages are not offered (`REQ-BRAIN-013`).
- **Titles bind lightly, opened notes fully.** A recorded title can make a later note wait and does nothing else, so browsing never hides a note later (REQ-SEC-084). Only the scope of a listed title is kept with a note, never which title, so no lasting record of the titles a person saw arises. An agent in the browser that copies titles into a wider scope still meets the source's steward (AB75).
- **Browsing that was not meant.** Without `REQ-BRAIN-009` any web page could open a list in a member's browser and bind their next notes to it (AB76). A browser that sends no `Sec-Fetch-Site` cannot open a list at all; that fails closed. A link opened from a mail program can look like a typed address (`none`) and does open the list.
- **Kept search text.** Search text can hold what a person would tell nobody. It stays in process memory for at most 15 minutes, so it reaches no backup, and the browser's history holds only a random value that is worthless outside the page session (`REQ-BRAIN-007`). A restart loses it.
- **Consent.** A forged, replayed or changed ask form changes nothing (`REQ-BRAIN-020`, AB77). Asking gives the target's stewards the text, which the page says before the click.
- **What waiting reveals.** Naming a scope only when the writer is a member and read from it reveals nothing new (AB78). A note can also wait because its writer, or an agent of the writer, saw notes of another scope or opened a colleague's request. Said only where it applies, that would tell the writer how the request stands or that someone else is being asked, so one fixed line says it under every waiting note (`REQ-BRAIN-030` item 7). A writer who lists their own private note after opening a request can learn from this a scope that the request drew on, and only a scope they are a member of. Known limits: a writer who last saw "waiting for Sales" can guess where a return came from, and tool results show a `reject` event only for a target steward's rejection (OI-43).
- **Links between notes.** A link shows no fact that the page of the other note would not show the same person (`REQ-BRAIN-014`, AB83). The server cannot check that a named source was really used, so links carry no weight and the page says so (R24). Someone who opens a page twice can see that a link is gone; they could open that note before, so they learn only that it is no longer open to them.
- For review by the security model owner: every requirement of this file. For review by the crypto architect: `REQ-BRAIN-006`, `REQ-BRAIN-010`, `REQ-BRAIN-013` and `REQ-BRAIN-030`.

## Traceability

| Requirement | Security rule it relies on | Cases |
|---|---|---|
| REQ-BRAIN-001 to 003 | REQ-SEC-013, 026, 028, 078, REQ-AUTHZ-002, 015, 021, 043, REQ-PRIN-018 | TC-LEAK-088 to 091, 095, TC-POIS-056 |
| REQ-BRAIN-004 to 008 | REQ-AUTHZ-030, 031, 038, REQ-RET-001 to 005, 009 | TC-LEAK-088, 089, 090, 097, 101, 113, 115 |
| REQ-BRAIN-009, 010 | REQ-AUTHZ-032, 036, REQ-CRYPT-025 | TC-LEAK-089, 091, 096 |
| REQ-BRAIN-011 | REQ-PRIN-013, 026, REQ-AUTHZ-035, REQ-SEC-078, REQ-PROV-010 | TC-LEAK-098, 111, 113, 114, TC-POIS-054, 056, 066 |
| REQ-BRAIN-012 | REQ-SEC-070 item 6, 084 | TC-LEAK-092, 093, 095, 099 |
| REQ-BRAIN-013 | REQ-CRYPT-073, 074, 131 | TC-CRYPT-023 (a), (b) and (d) |
| REQ-BRAIN-020 to 022, 024 | REQ-SEC-024, 028, 048 | TC-POIS-053 to 055, 064 (g) |
| REQ-BRAIN-023 | REQ-SEC-085 | TC-LEAK-094, 110, TC-POIS-062 |
| REQ-BRAIN-030 | REQ-SEC-037, 052, 070 item 5, REQ-AUTHZ-033 | TC-LEAK-098, 110, 111, 114, 123 |
