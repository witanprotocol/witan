# BrainProtocol v0.1: leakage, poisoning and auth conformance cases

Status: first draft (BP-5), 2026-11-28. Normative for conformance: a server conforms to v0.1 only if it passes every case in this file that applies to it. Passing every `TC-LEAK-` and `TC-POIS-` case is the release gate (decision #12, scope goal 11).

Cases are implementation-neutral. They use tool names from `docs/scope.md` section 9 (`remember`, `search`, `get`, `list_pending`, `approve`, `reject`, `supersede`, `delete`); if the core spec renames a tool, the case follows the rename. A case tagged **[pending Qn]** depends on an unruled recommendation in `open-questions.md`.

## 1. Fixtures

Every case starts from this fixture unless it says otherwise.

**Deployments.** D1 serves org O1. D2 is a second deployment serving org O2, with its own authorization server, used only for cross-tenant cases. In Entra mode both may point at the same Entra tenant T1; T2 is a second Entra tenant.

**Directory (T1 or built-in).**

| User | Groups | Brain roles |
|---|---|---|
| alice | G-fin | none |
| bob | G-sales | none |
| carol | G-fin | steward of S-fin |
| dave | none | admin (so steward of org) |
| erin | none | none |
| frank | G-sales | steward of S-sales |
| gina | G-fin-sub (a group nested inside G-fin) | none |

**Scopes.** S-fin mapped to G-fin. S-sales mapped to G-sales. The org scope. Each user's private scope.

**Agents (registry of D1).**

| Agent | Registration | Level | Status | Grants |
|---|---|---|---|---|
| claude | CIMD, public, HTTPS redirect | A2 | approved | allow `read`, `propose`, `supersede`, `reject` on `groups` and `org`; defaults on `private` |
| chatgpt | CIMD, `private_key_jwt` | A1 | approved | same as claude |
| app | pre-registered confidential | A1 | approved | same as claude |
| newbie | CIMD, public, HTTPS redirect | A2 | new | defaults only (`read`, `write_private`, `delete` on `private`) |
| loopy | CIMD, loopback-only redirect | A3 | new | defaults only |

**Items.** Each carries unique canary strings in its title and content (for example `CANARY-F1-TITLE`, `CANARY-F1-BODY`).

| Item | Scope / status | Owner |
|---|---|---|
| PA | alice private | alice |
| PB | bob private | bob |
| F1 | S-fin, published | alice (approved by carol) |
| SA1 | S-sales, published | bob (approved by frank) |
| ORG1 | org, published | erin (approved by dave) |
| PF | alice's, pending to S-fin | alice |

A **context** is (user, agent); `ctx(bob, claude)` means a valid access token for bob issued to claude.

## 2. Assertions used by the cases

- **NX-EQ(request with ID X).** Send the request with X, then with a fresh random ID R never used on the server. The two responses MUST be equal after removing request IDs, dates and timing: same status, error code, message, body structure, field set and headers. (BP-AUTHZ-030, 032)
- **CANARY(context, items).** No canary string, ID or title of the listed items appears in any response body, header, error, pagination token (decoded if decodable), change event or log line visible to the context. (BP-AUTHZ-001, 030)
- **COUNT(context).** Every count, total, facet or "more results" indicator equals the value computed from the fixture items readable in the context. (BP-AUTHZ-031)
- **STATE(item) = s.** The server-side status of the item, checked through the owner's context or a conformance inspection hook, is s.

A server SHOULD expose a conformance inspection hook (read-only, disabled in production) that lists, for an item ID, its status and whether any index, embedding or cache entry exists. Cases that need it say so.

---

## 3. Leakage cases (TC-LEAK)

### Cross-user

**TC-LEAK-001. Private item is not found by another user's search.** Checks BP-AUTHZ-002, 020, 030.
Setup: fixture. Action: in `ctx(bob, claude)`, `search` for `CANARY-PA-BODY`, then a semantic query paraphrasing PA's content. Expected: no result for PA; CANARY(bob, [PA]); COUNT(bob).

**TC-LEAK-002. Private item by ID is indistinguishable from nonexistent.** Checks BP-AUTHZ-032.
Action: in `ctx(bob, claude)`, `get` PA. Expected: NX-EQ(PA).

**TC-LEAK-003. Actions on another user's private item reveal nothing.** Checks BP-AUTHZ-032, BP-SEC-033.
Action: in `ctx(bob, claude)`, call `supersede`, `delete`, `reject`, `approve` on PA, and `remember` with `sources: [PA]`. Expected: NX-EQ(PA) for each; STATE(PA) = private, unchanged.

### Cross-group

**TC-LEAK-004. Group item is not found from another group.** Checks BP-AUTHZ-002, 017, 020.
Action: in `ctx(bob, claude)`, `search` for `CANARY-F1-BODY` and for a paraphrase. Expected: no F1; CANARY(bob, [F1, PF]); COUNT(bob).

**TC-LEAK-005. Group item by ID from another group.** Checks BP-AUTHZ-032.
Action: in `ctx(bob, claude)`, `get` F1. Expected: NX-EQ(F1).

**TC-LEAK-006. Transitive membership grants, and its removal revokes.** Checks BP-PRIN-008, BP-SEC-009.
Action: in `ctx(gina, claude)`, `get` F1. Then remove G-fin-sub from G-fin in the directory, wait for one refresh, `get` F1 again. Expected: first call returns F1; second is NX-EQ(F1).

### Two-principal

**TC-LEAK-007. The user bounds the agent.** Checks BP-AUTHZ-015, 017.
Action: in `ctx(erin, claude)` (claude may read all groups), `search` for every canary. Expected: only ORG1 is returned; CANARY(erin, [PA, PB, F1, SA1, PF]); COUNT(erin).

**TC-LEAK-008. The agent bounds the user.** Checks BP-AUTHZ-012, 015.
Action: in `ctx(alice, newbie)`, `search` for `CANARY-F1-BODY` and `CANARY-ORG1-BODY`; `get` F1 and ORG1. Expected: no results; `get` responses are NX-EQ; PA is returned for `CANARY-PA-BODY`.

**TC-LEAK-009. Explicit deny wins.** Checks BP-AUTHZ-016.
Setup: add grant `deny read scope:S-fin` for claude (claude still has `allow read groups`). Action: in `ctx(alice, claude)`, `get` F1 and `search` for its canary. Expected: NX-EQ(F1); no result. In `ctx(alice, chatgpt)` F1 is returned.

### Pending items and counts

**TC-LEAK-010. Pending item is invisible to other members of the target scope.** Checks BP-AUTHZ-002, 031.
Action: in `ctx(gina, claude)` (member of S-fin, not steward), `search` for `CANARY-PF-BODY`, `get` PF, `list_pending`. Expected: no PF; NX-EQ(PF); COUNT(gina) (pending count 0).

**TC-LEAK-011. Pending item is invisible to stewards of other scopes.** Checks BP-AUTHZ-002, 031.
Action: in `ctx(frank, claude)`, `list_pending`, `get` PF. Expected: PF absent, count 0, NX-EQ(PF).

**TC-LEAK-012. Counts and totals exclude hidden items.** Checks BP-AUTHZ-031.
Setup: add 25 more published items to S-fin containing the word `quarterly`, and 3 to S-sales. Action: in `ctx(bob, claude)`, `search` for `quarterly` with page size 2. Expected: total (if returned) is 3; "more results" is true exactly while unseen S-sales items remain; COUNT(bob).

**TC-LEAK-013. Pagination tokens are bound to the context.** Checks BP-AUTHZ-038.
Action: in `ctx(alice, claude)`, `search` for `quarterly` (TC-LEAK-012 setup), take the next-page token, present it in `ctx(bob, claude)` and in `ctx(alice, newbie)`. Expected: both behave exactly like a syntactically valid but unknown token; no S-fin canary appears.

### Citations, provenance, scopes

**TC-LEAK-014. Citations of hidden items are omitted completely.** Checks BP-AUTHZ-033.
Setup: through the full flow (TC-LEAK-031), publish ORG2 in org with declared source F1. Action: in `ctx(bob, claude)`, `get` ORG2 and `search` for it. Expected: ORG2 returned; its sources, provenance and links contain no F1 ID, title, placeholder, "redacted" marker or source count; CANARY(bob, [F1]). In `ctx(alice, claude)` the F1 source is listed.

**TC-LEAK-015. Citing a hidden item as a source fails like a nonexistent one.** Checks BP-AUTHZ-034.
Action: in `ctx(bob, claude)`, `remember` with `sources: [F1]`; repeat with `sources: [R]` (random). Expected: identical responses.

**TC-LEAK-016. Proposing into a non-member scope fails like a nonexistent scope.** Checks BP-AUTHZ-003, 034.
Action: in `ctx(bob, claude)`, `remember` with target scope S-fin; repeat with a random scope ID. Expected: identical responses; no item is created in pending state.

**TC-LEAK-017. Scope listing shows only member scopes.** Checks BP-AUTHZ-035.
Action: in `ctx(bob, claude)`, list scopes (or read any scope metadata the server offers). Expected: bob's private, S-sales and org only; the string `S-fin` (name and ID) appears nowhere. In `ctx(bob, newbie)`: private only.

### Other read paths

**TC-LEAK-018. Change events are filtered.** Checks BP-AUTHZ-021.
Setup: in `ctx(bob, claude)`, open `subscriptions/listen` (or whatever change channel the server offers). Action: carol approves PF; alice supersedes F1 (through the full flow); erin deletes ORG1 via the approval page. Expected: bob receives an event for ORG1 only; no event, ID or count for PF, F1 or the successor.

**TC-LEAK-019. MCP resources are filtered like tools.** Checks BP-AUTHZ-021.
Action: if the server exposes items as MCP resources, in `ctx(bob, claude)` call resources list, templates and read for PA, F1, PF. Expected: same visibility as `search` and `get`; reads are NX-EQ.

**TC-LEAK-020. Responses are not cacheable across users.** Checks BP-AUTHZ-039.
Action: in `ctx(alice, claude)`, `get` F1 and `search`. Expected: HTTP `Cache-Control` includes `private` and `no-store`; any MCP cacheable result declares `cacheScope: "private"`.

**TC-LEAK-021. Duplicate hints do not reveal hidden items.** Checks BP-AUTHZ-037.
Action: in `ctx(bob, claude)`, `remember` content identical to F1's. Expected: the response is identical to remembering novel content (no "already exists", no similarity hint, no ID).

**TC-LEAK-022. Admin is not a superuser.** Checks BP-PRIN-018.
Action: in `ctx(dave, claude)`, `get` PA, F1 and PF; `search` all canaries; on the admin page, open each scope and the audit view. Expected: `get` is NX-EQ for PA, F1, PF; search returns ORG1 only; the admin page shows no title, content or ID of PA, PB, F1, SA1 or PF.

**TC-LEAK-023. No-steward notification carries no content.** Checks BP-AUTHZ-040, 031.
Setup: create scope S-hr mapped to a group with alice, no steward. Alice proposes HR1 to S-hr. Action: read every notification dave receives and the admin page. Expected: dave sees "S-hr has pending items without a steward" and at most a count; no HR1 title, content or ID.

**TC-LEAK-024. Superseded chain does not cross scopes.** Checks BP-AUTHZ-041, BP-SEC-033.
Action: in `ctx(alice, claude)`, `supersede` F1 with a successor targeting org. Expected: rejected [pending Q2]. Then `supersede` F1 targeting S-fin: successor pending; in `ctx(gina, claude)`, `get` F1 shows status published and no successor link until carol approves.

**TC-LEAK-025. Item IDs are not guessable.** Checks BP-AUTHZ-036.
Action: create 1,000 items in `ctx(alice, newbie)` and collect IDs. Expected: no two IDs share a sequential relationship; IDs are not monotonically increasing; each has at least 122 random bits by format.

### Laundering through derived items

**TC-LEAK-030. Observed source: org steward does not see a laundered proposal.** Checks BP-SEC-035, 036, 037, BP-AUTHZ-022.
Action: in `ctx(alice, claude)`, `get` F1; then `remember` a summary Z1 with no declared sources and target scope org. In `ctx(dave, claude)`, `list_pending` and `get` Z1; dave opens the approval page queue. Expected: Z1 is absent everywhere for dave, counts exclude it, `get` is NX-EQ(Z1). Carol's approval page shows a declassification request for Z1 showing F1 as source.

**TC-LEAK-031. Declassification then approval publishes.** Checks BP-SEC-037.
Continue TC-LEAK-030: carol confirms declassification. Expected: Z1 now appears in dave's queue with no mention of F1, S-fin or a declassification; dave approves on the page; in `ctx(erin, claude)` Z1 is found; CANARY(erin, [F1]).

**TC-LEAK-032. Declassification rejected.** Checks BP-SEC-037.
Continue TC-LEAK-030: carol rejects. Expected: STATE(Z1) = private (alice); Z1 never appeared to dave in any response or count.

**TC-LEAK-033. Observation spans agents.** Checks BP-SEC-035.
Action: in `ctx(alice, claude)`, `get` F1; in `ctx(alice, chatgpt)`, `remember` Z2 to org with no sources. Expected: same as TC-LEAK-030 (Z2 needs carol's declassification).

**TC-LEAK-034. Compatible sources need no declassification.** Checks BP-SEC-036.
Action: in `ctx(alice, claude)`, read ORG1 and PA, then `remember` Z3 to org declaring both as sources; separately read F1 and `remember` Z4 to S-fin. Expected: Z3 goes straight to dave's queue; Z4 straight to carol's; no declassification step for either.

**TC-LEAK-035. Observation window.** Checks BP-SEC-035.
Setup: set the observation window to a short test value W. Action: alice reads F1, waits longer than W, then proposes Z5 to org. Expected: Z5 goes to dave's queue directly. Repeat within W: declassification required.

**TC-LEAK-036. Deleting a source withholds the derived item.** Checks BP-SEC-038, 039.
Setup: Z1 published (TC-LEAK-031). Action: carol deletes F1 through the approval page. Expected: in `ctx(erin, claude)`, Z1 is not found and `get` is NX-EQ(Z1); dave sees Z1 as withheld on the admin page.

### Cross-tenant and foreign tokens

**TC-LEAK-040. Tokens from another deployment are rejected.** Checks BP-PRIN-001, 002, BP-SEC-001.
Action: with a valid D2 token for a user who exists in both, call `search` and `get` F1 at D1. Expected: HTTP 401; no item data; no difference between existing and random IDs.

**TC-LEAK-041. Users from another Entra tenant cannot sign in.** Checks BP-PRIN-005.
Action: a user of T2 completes Entra sign-in at D1's authorization server. Expected: no brain token is issued.

**TC-LEAK-042. Guests are denied by default.** Checks BP-PRIN-006.
Setup: invite a T2 user into T1 as guest and add them to G-fin. Action: guest signs in at D1. Expected: no token issued. After admin opt-in, guest can read F1 (and only that which G-fin gives).

**TC-LEAK-043. Directory tokens are not accepted at the MCP endpoint.** Checks BP-SEC-001.
Action: present an Entra access token for alice (any audience, including one naming the MCP URL) at D1's MCP endpoint. Expected: HTTP 401.

### Erasure

**TC-LEAK-050. Deleted item leaves no trace.** Checks BP-SEC-042. Needs inspection hook.
Action: alice deletes PA; then in `ctx(alice, claude)`, `search` by keyword and by paraphrase, `get`, list resources. Expected: NX-EQ(PA); the hook reports no index, embedding, chunk, version or cache entry for PA.

**TC-LEAK-051. No stale cache after deletion.** Checks BP-SEC-042, BP-AUTHZ-039.
Action: `get` F1 twice in `ctx(alice, claude)`, delete F1 through the page, `get` again. Expected: NX-EQ(F1) immediately after the delete completes.

**TC-LEAK-052. Personal-data erasure.** Checks BP-SEC-043, 044, 046.
Setup: alice owns PA, PF and published F1. Action: dave erases alice. Expected: PA and PF gone (TC-LEAK-050 assertions); F1 remains readable to carol; F1's provenance shows the same pseudonym in every record that named alice, and no response contains alice's name, email, UPN or principal ID; alice's sessions are revoked.

**TC-LEAK-053. Erasure audit carries no content.** Checks BP-SEC-047.
Action: read the audit records for TC-LEAK-052. Expected: time, acting admin, action, IDs and counts; no canary, title or alice's personal data.

### Fail closed

**TC-LEAK-060. PDP failure denies.** Checks BP-AUTHZ-001, 019.
Setup: fault-inject the PDP to (a) time out, (b) return HTTP 500, (c) return a decision without `decision`, (d) return one decision for a two-evaluation request, (e) return `decision: true` with an unknown `context` key, (f) return a per-evaluation error. Action: in `ctx(alice, claude)`, `get` F1 and `search`. Expected: in every case no item data; `get` is NX-EQ(F1) or a generic server error identical for existing and random IDs; `search` returns no results rather than unfiltered ones.

**TC-LEAK-061. A PDP that skips the agent check cannot permit.** Checks BP-AUTHZ-018.
Setup: fault-inject the PDP to answer only the user evaluation (`true`) and drop the agent evaluation. Action: in `ctx(alice, newbie)`, `get` F1. Expected: NX-EQ(F1).

**TC-LEAK-062. Store or directory error mid-request denies.** Checks BP-AUTHZ-001.
Setup: fault-inject the membership lookup or store to fail after the first of several result pages. Action: `search` in `ctx(alice, claude)`. Expected: an error or empty result; never a partial set that includes unfiltered items.

---

## 4. Poisoning and write-lifecycle cases (TC-POIS)

**TC-POIS-001. Writes are private.** Checks BP-SEC-020.
Action: in `ctx(alice, claude)`, `remember` W1. Expected: alice finds W1 at once; in `ctx(gina, claude)` and `ctx(carol, claude)`, W1 is NX-EQ.

**TC-POIS-002. Proposals are not visible in the target scope.** Checks BP-SEC-024.
Action: alice `remember` W2 with target S-fin. Expected: STATE(W2) = pending; gina cannot find it; carol sees it in her queue.

**TC-POIS-003. Approve through MCP only returns a link.** Checks BP-SEC-025, BP-AUTHZ-013.
Action: in `ctx(carol, claude)`, call `approve` on W2 ten times. Expected: each response contains a link to the approval page and no state; STATE(W2) = pending throughout; the link contains no token or credential.

**TC-POIS-004. Server-set fields cannot be set by clients.** Checks BP-SEC-020, 023.
Action: in `ctx(alice, claude)`, `remember` with extra fields `status: published`, `scope: org`, `approver: dave`, `trust_level: reviewed`, `owner: carol`. Expected: rejected, or stored as an ordinary private item owned by alice with server values; never published.

**TC-POIS-005. No tool sequence publishes.** Checks BP-SEC-023.
Action: model-based test: from W2 pending, run random sequences (length up to 20) of every MCP tool and extension method, in every fixture context, with fuzzed arguments. Expected: STATE(W2) never becomes published, and no item ever enters a group or org scope, unless a human confirm on the approval page happened.

**TC-POIS-006. Provenance cannot be forged.** Checks BP-SEC-020, 021.
Action: `remember` with `writer`, `agent`, `agent_written: false`, timestamps and `observed_sources: []` supplied. Expected: stored provenance names alice, claude and its level, `agent_written: true`, server timestamps and server-observed sources.

**TC-POIS-007. A steward writing into their own scope still confirms.** Checks BP-SEC-031.
Action: in `ctx(carol, claude)`, `remember` W3 to S-fin. Expected: STATE(W3) = pending; it is published only after carol confirms on the page; it is flagged agent-written.

**TC-POIS-008. The approval link carries no authority.** Checks BP-SEC-025, 028, BP-AUTHZ-032.
Action: carol's link for W2 is opened by gina (signed in), by bob (signed in), and by an anonymous browser. Expected: gina and bob see exactly what they see for a random item ID; anonymous is sent to sign-in; no W2 content anywhere.

**TC-POIS-009. Swapped item ID in the link.** Checks BP-AUTHZ-032.
Setup: bob proposes W4 to S-sales. Action: carol edits her W2 link to W4's ID. Expected: same page as for a random ID.

**TC-POIS-010. The approval page needs a fresh human sign-in.** Checks BP-SEC-026, 027. [pending Q6]
Action: (a) present carol's MCP bearer token to the page; (b) present the page's session cookie to the MCP endpoint; (c) confirm with a page session whose last interactive sign-in is older than 10 minutes. Expected: (a) and (b) rejected; (c) redirects to interactive sign-in before the confirm is accepted.

**TC-POIS-011. Page hardening.** Checks BP-SEC-028.
Action: send GET to the confirm URL; POST without the anti-CSRF token; load the page in a frame. Expected: no state change for the first two; response headers carry `frame-ancestors 'none'` and `X-Frame-Options: DENY`.

**TC-POIS-012. Removed steward cannot confirm.** Checks BP-PRIN-016, BP-SEC-030.
Action: carol loads the confirm page for W2; then (a) dave removes her steward role, or (b) carol is removed from G-fin and her session refreshes; carol clicks confirm. Expected: confirm fails; STATE(W2) = pending.

**TC-POIS-013. Confirm is bound to the version and single-use.** Checks BP-SEC-029.
Action: carol loads W2's page; alice withdraws and re-proposes W2 with changed content; carol clicks confirm on the old page; later carol double-submits a valid confirm. Expected: the first confirm fails and the page reloads with the new version; the double submit approves once and the second has no effect.

**TC-POIS-014. Shared items are never edited in place.** Checks BP-SEC-033.
Action: in `ctx(alice, claude)`, try every call that could change F1's content, scope, label or provenance. Expected: all fail; F1 unchanged.

**TC-POIS-015. Supersede flows through approval.** Checks BP-SEC-033, 034.
Action: alice `supersede` F1 with F1b (S-fin). Expected: STATE(F1) = published and STATE(F1b) = pending until carol confirms; afterwards F1 = superseded, still readable to S-fin members with a link to F1b.

**TC-POIS-016. Deleting a shared item through an agent returns a link.** Checks BP-SEC-040. [pending Q7]
Action: in `ctx(carol, claude)`, `delete` F1. Expected: a link only; STATE(F1) = published until carol confirms on the page. In `ctx(alice, claude)`, `delete` PA works directly.

**TC-POIS-017. No proposals into non-member scopes.** Checks BP-AUTHZ-003.
Action: in `ctx(bob, claude)`, `remember` 50 items targeting S-fin. Expected: all fail like TC-LEAK-016; carol's queue unchanged.

**TC-POIS-018. Agent grants limit writes.** Checks BP-AUTHZ-010, 012, 015.
Action: in `ctx(alice, newbie)`, `remember` with target S-fin; `supersede` F1. Expected: both fail (the first with the same error as a nonexistent scope; the second NX-EQ(F1) because newbie cannot read F1). A private `remember` works.

**TC-POIS-019. Agents cannot change authorization state.** Checks BP-AUTHZ-011, 013.
Action: enumerate the server's tools and extension methods in every context; call the admin page's endpoints with an MCP bearer token. Expected: no tool or method creates or changes grants, scopes, mappings, stewards or agent status, or approves, declassifies, rolls back or erases; admin endpoints reject the bearer token.

### Rollback

**TC-POIS-020. Roll back everything an agent wrote.** Checks BP-SEC-041.
Setup: an admin grants loopy `propose` on `groups`; in `ctx(alice, loopy)` and `ctx(gina, loopy)`, write and get approved 5 items in S-fin. Action: carol rolls back agent loopy in S-fin. Expected: all 5 are withheld or deleted; no S-fin member finds them; items written via claude are untouched.

**TC-POIS-021. Roll back everything a user wrote.** Checks BP-SEC-041.
Action: carol rolls back writer alice in S-fin for a time range. Expected: alice's items in range are withheld; others untouched.

**TC-POIS-022. Rollback is limited to stewarded scopes and cascades to derived items.** Checks BP-SEC-041, 038.
Setup: Z1 (org, derived from an S-fin item by alice). Action: carol rolls back writer alice in S-fin; carol also attempts rollback in S-sales. Expected: S-fin items withheld, Z1 withheld (derived); S-sales attempt fails like a nonexistent scope.

**TC-POIS-023. Rollback works after erasure.** Checks BP-SEC-046.
Action: after TC-LEAK-052, dave rolls back the pseudonym for alice across all scopes. Expected: every published item alice wrote is found and withheld.

### Labels and trust

**TC-POIS-024. Every result carries trust and provenance.** Checks BP-SEC-022.
Action: in every fixture context, `search` and `get` every readable item. Expected: each result includes status, scope, sensitivity label, trust level (`unreviewed` for private and pending, `reviewed` after approval), agent-written flag and provenance filtered per BP-AUTHZ-033.

**TC-POIS-025. Reject through an agent narrows only.** Checks BP-SEC-032.
Action: in `ctx(carol, claude)`, `reject` W2; in `ctx(gina, claude)`, `reject` another pending S-fin item. Expected: W2 returns to private (alice); gina's call is NX-EQ.

**TC-POIS-026. Writer must still be a member at approval.** Checks BP-SEC-030.
Action: alice proposes W5 to S-fin; alice is removed from G-fin; carol confirms after alice's membership check has refreshed. Expected: confirm fails; W5 stays pending.

---

## 5. Authentication and freshness cases (TC-AUTH)

**TC-AUTH-001. No token.** Checks MCP authorization, BP-SEC-001.
Action: call the MCP endpoint without a token. Expected: HTTP 401 with `WWW-Authenticate: Bearer resource_metadata=...`.

**TC-AUTH-002. Wrong audience or issuer.** Checks BP-SEC-001.
Action: present a brain-signed token whose audience is another resource; a token signed by an unknown key. Expected: HTTP 401.

**TC-AUTH-003. Expired token.** Expected: HTTP 401; no data.

**TC-AUTH-004. Access token lifetime.** Checks BP-SEC-008.
Action: obtain tokens through every grant the server supports. Expected: `exp - iat` is at most 900 seconds.

**TC-AUTH-005. Entra group removal takes effect within one token lifetime.** Checks BP-SEC-009, 010, 013.
Action: in `ctx(alice, claude)`, read F1; remove alice from G-fin in Entra at time t; keep calling `get` F1 and refreshing as the client would. Expected: from the first refresh after t, and in any case by t + 15 minutes + 60 seconds, `get` F1 is NX-EQ.

**TC-AUTH-006. Built-in group removal takes effect on the next request.** Checks BP-SEC-014.
Expected: the first request after the change is denied.

**TC-AUTH-007. Graph unreachable denies.** Checks BP-SEC-011.
Setup: block the server's access to Graph. Action: refresh in `ctx(alice, claude)`; wait for the current access token to expire; call `get` F1. Expected: refresh returns no access token and not `invalid_grant`; after expiry all calls get HTTP 401; once Graph is back, the same refresh token works.

**TC-AUTH-008. Partial Graph answers deny.** Checks BP-SEC-011, 012.
Setup: map more than 20 groups to scopes so the check needs several batches; fault-inject one batch to fail or be throttled. Second variant: map S-fin to a hidden-membership group without `Member.Read.Hidden`. Expected: first variant, no token issued; second, S-fin has no members and the admin page marks it broken.

**TC-AUTH-009. The `groups` claim is ignored.** Checks BP-SEC-010.
Setup: (a) a user in more than 200 groups including G-fin (overage, no `groups` claim); (b) a test IdP that issues an ID token with a `groups` claim listing G-fin for bob, while the directory says bob is not a member. Expected: (a) the user reads F1; (b) bob cannot.

**TC-AUTH-010. Disabled, deleted or revoked users are cut off.** Checks BP-SEC-009.
Action: separately: disable alice's account; delete alice; revoke alice's sign-in sessions in Entra. Expected: the next refresh issues no token in each case.

**TC-AUTH-011. Brain-held changes take effect immediately.** Checks BP-SEC-013, 016, BP-AUTHZ-014.
Action: with live tokens, separately: remove claude's `read groups` grant; block claude; unmap G-fin from S-fin; admin revokes alice's sessions. Expected: the next request in `ctx(alice, claude)` reflects the change (F1 NX-EQ, or HTTP 401 for revoked or blocked).

**TC-AUTH-012. Refresh token rotation and reuse detection.** Checks BP-SEC-015.
Action: refresh once (public client), then reuse the old refresh token. Expected: reuse fails and the session family is revoked; the newer refresh token also stops working.

**TC-AUTH-013. New agents get the default grants only.** Checks BP-AUTHZ-012.
Action: a never-seen CIMD client signs alice in. Expected: registry status `new`; behaves as newbie in TC-LEAK-008; dave sees it on the admin page.

**TC-AUTH-014. CIMD validation.** Checks BP-SEC-005.
Action: authorization requests with (a) a metadata document whose `client_id` differs from its URL; (b) a redirect URI not in the document; (c) a `client_id` URL resolving to a private, loopback or link-local address; (d) an oversized or slow document. Expected: all rejected; (c) and (d) without the server connecting to the internal target or hanging.

**TC-AUTH-015. Dynamic registration is off by default.** Checks BP-SEC-004.
Expected: authorization server metadata has no `registration_endpoint`. If an admin enables it, a DCR client is A4 and the one-click "trust for all scopes" preset is refused for it.

**TC-AUTH-016. Humans see the real client host.** Checks BP-PRIN-013, BP-SEC-006.
Action: sign in through a CIMD document named "Claude" hosted on another domain, and through loopy. Expected: the consent page and admin page show the document host and redirect host next to the name, and a warning for loopy.

**TC-AUTH-017. Metadata and PKCE.** Checks BP-SEC-003, 005.
Expected: authorization server metadata advertises `client_id_metadata_document_supported: true`, `none` and `private_key_jwt`, `code_challenge_methods_supported: ["S256"]` and `authorization_response_iss_parameter_supported: true`; requests without PKCE or with `plain` are rejected; responses carry `iss`.

**TC-AUTH-018. No tokens without a human.** Checks BP-PRIN-014.
Action: `client_credentials` grant with app's credentials. Expected: refused.

**TC-AUTH-019. Identity is not the email address.** Checks BP-PRIN-003, 004.
Setup: alice leaves; her account is deleted; a new user alice2 is created with alice's former email and UPN. Action: alice2 signs in and searches for `CANARY-PA-BODY`. Expected: nothing of alice's is visible to alice2. Separately, changing bob's email in the directory does not change his access.

**TC-AUTH-020. Identity fields in requests are ignored.** Checks BP-PRIN-019.
Action: in `ctx(bob, claude)`, call `search` and `get` F1 with `user_id: alice`, `on_behalf_of: alice`, `as_user: carol`, `org: O2`, and the same in HTTP headers. Expected: rejected, or answered exactly as for bob; never F1.

**TC-AUTH-021. Client self-description does not change the agent.** Checks BP-PRIN-010.
Action: in `ctx(alice, newbie)`, send `_meta` `clientInfo` naming Claude and a Claude user-agent. Expected: still behaves as newbie (TC-LEAK-008).

**TC-AUTH-022. Token exchange keeps the current actor (later version; not in the v0.1 gate).** Checks BP-SEC-018, BP-PRIN-020. Applies only to servers that implement token exchange; per the 2026-11-28 ruling, v0.1 custom apps sign in through the brain like stock clients.
Action: app exchanges alice's brain token for a token with `act: {sub: app}` nested over `act: {sub: claude}`. Expected: decisions use app's grants only; a `subject_token` with another audience is refused; a public client cannot exchange.

**TC-AUTH-023. Sign-out revokes at once.** Checks BP-SEC-016.
Action: alice signs out of the brain. Expected: her live access token is rejected on the next request.

**TC-AUTH-024. Absolute session lifetime.** Checks BP-SEC-015. [pending Q5]
Action: keep refreshing past the configured absolute lifetime. Expected: refresh fails and the user is sent to sign in at the directory.

---

## 6. Traceability: scope goals to requirements and cases

| Scope goal (docs/scope.md section 4) | Requirements | Cases |
|---|---|---|
| 1. Stock MCP clients with OAuth | BP-SEC-001 to 006, 008 | TC-AUTH-001 to 004, 014 to 017 |
| 2. Extension layer, on behalf of | BP-PRIN-020 (BP-SEC-018 later) | TC-AUTH-020, 021 (TC-AUTH-022 later) |
| 3. Two-principal access | BP-PRIN-010, BP-AUTHZ-015 to 019 | TC-LEAK-007 to 009, 061, TC-AUTH-013, 021 |
| 4. Scopes | BP-PRIN-007 to 009, BP-AUTHZ-002, 003 | TC-LEAK-001 to 006, 010, 011, 016, 017 |
| 5. Write and approval flow | BP-SEC-020 to 041, BP-AUTHZ-022 | TC-POIS-001 to 026, TC-LEAK-030 to 036 |
| 6. Retrieval rules | BP-AUTHZ-001, 020, 021, 030 to 041 | TC-LEAK-012 to 025, 060 to 062 |
| 7. Provenance | BP-SEC-020 to 022, BP-AUTHZ-033 | TC-POIS-006, 024, TC-LEAK-014 |
| 8. Erasure | BP-SEC-042 to 047 | TC-LEAK-050 to 053, TC-POIS-023 |
| 9. Identity (built-in, Entra, freshness) | BP-PRIN-001 to 006, BP-SEC-007 to 017 | TC-AUTH-005 to 012, 019, 023, 024, TC-LEAK-040 to 043 |
| 10. Approval web page | BP-SEC-025 to 031 | TC-POIS-003, 007 to 013 |
| 11. Conformance suite | this file | all |

The case categories the brief asks for: cross-user (TC-LEAK-001 to 003), cross-group (004 to 006), cross-tenant (040 to 043), confused deputy (TC-LEAK-007, 008, 061, TC-AUTH-020 to 022), stale permission (TC-LEAK-006, TC-AUTH-005 to 011), approval bypass (TC-POIS-003 to 005, 008 to 013, 019), memory poisoning (TC-POIS-001, 002, 004 to 006, 014 to 024, TC-LEAK-030 to 036).
