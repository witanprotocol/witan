# Witan Protocol v0.1: security design questions

Status: draft, 2026-11-28. Informative. Each question gives options, their security trade-offs and a recommendation. A question marked **Resolved** was ruled by the project owner; each gives the date and a one-line rationale, and `access-model.md` is written to it. Requirements in `access-model.md` tagged **[pending Qn]** follow the recommendation of a question still open and change if the ruling differs.

| Question | Status |
|---|---|
| Q1 to Q9 | Resolved 2026-11-28, as recommended |
| Q10 Propose and withdraw | Resolved 2026-11-28: option B |
| Q11 Rollback and the replaced version | Resolved 2026-11-28: option D |
| Q12 Restore across scopes | Resolved 2026-11-28: yes |
| Q13 Person handles | Resolved 2026-11-28: one random handle from day one |
| Q14 OAuth scope | Resolved 2026-11-28: option A |
| Q15 Removed sources withheld by a cascade | Resolved 2026-11-28: option B |

Questions 1 to 4 are the open questions in `docs/scope.md` section 10. Questions 5 to 9 came up while writing the model. Questions 10 to 13 came up in the review of the core specification. Question 14 came up in the second revision. Question 15 came up while mirroring REQ-WRT-037 (ruling on OI-16) in this model.

---

## Q1. Sign-in front door for stock clients

**Resolved 2026-11-28:** option B. The brain runs its own OAuth authorization server (CIMD and pre-registration, DCR off) and hands sign-in to Entra ID or built-in users. Rationale: the only option that gives brain-issued 15-minute tokens with one code path for both audiences. Written as REQ-SEC-001 to 006.

### Verified facts (primary sources, read 2026-11-28)

1. **MCP 2026-07-28 does not require dynamic client registration (DCR).** Authorization servers and clients SHOULD support Client ID Metadata Documents (CIMD) and MAY support DCR, which is deprecated as of 2026-07-28 and kept for backwards compatibility. Clients SHOULD prefer pre-registered credentials, then CIMD, then DCR, then asking the user. [MCP authorization], [MCP client registration]
2. **Claude** (claude.ai, Desktop, mobile, Cowork) supports CIMD, DCR, Anthropic-held pre-registered clients, and client credentials entered by an admin when adding a custom connector. It picks CIMD only when the authorization server advertises `client_id_metadata_document_supported: true` and `none` in `token_endpoint_auth_methods_supported`, and otherwise falls back to DCR. With `private_key_jwt` advertised it can authenticate as a confidential CIMD client. Redirect URI: `https://claude.ai/api/mcp/auth_callback`. It does not support `client_credentials`. It requires S256 PKCE and sends the RFC 8707 `resource` parameter. [Claude connector auth]
3. **ChatGPT** supports CIMD (preferred), DCR and predefined OAuth clients. For CIMD it authenticates with `none` or `private_key_jwt`. It requires S256 PKCE and sends `resource`. [OpenAI Apps SDK auth]
4. **Entra ID does not support DCR.** Microsoft: "Microsoft Entra ID doesn't publish an RFC 7591 registration endpoint." [Microsoft DCR page, 2026-11-10]
5. **Entra ID supports CIMD in public preview only** ("isn't recommended for production workloads"), through a versioned issuer `https://login.microsoftonline.com/<tenant>/oauth21/2026-08`. Microsoft lists Claude and Claude Code as supported and **ChatGPT as not supported** ("Its confidential-client authentication flow isn't supported by the Microsoft Entra preview"). CIMD clients become Entra agent identities; under the default consent policy users can grant them only a very limited set of scopes, so an admin has to add them; Entra offers no tenant domain allowlist for CIMD URLs. Microsoft says to prefer pre-registration when possible. [Entra CIMD, 2026-10-30], [Entra secure MCP server, 2026-11-05]
6. With Entra as the authorization server, Claude's `resource` value must be registered as an Application ID URI or Entra rejects the token request (`AADSTS9010010`). [Claude troubleshooting]
7. Entra omits the `groups` claim when a user is in more than 200 groups (JWT) and points to Graph instead. [Entra ID token claims]

So the premise in `docs/scope.md` is half right: stock clients do not strictly need DCR, and Entra can now be reached by Claude through CIMD or pre-registration. But ChatGPT through CIMD cannot reach Entra today, the CIMD path is preview, and the 15-minute membership freshness rule already requires brain-issued tokens.

### Options

| | Option | Security trade-offs |
|---|---|---|
| A | **Entra (or Okta) is the MCP authorization server.** Claude via pre-registration or Entra CIMD preview; ChatGPT via pre-registration. Built-in users need a second, separate authorization server. | + Entra Conditional Access and agent identity governance apply on every token. - Breaks the 15-minute freshness rule: Entra issues and refreshes the tokens, so the brain cannot do its Graph check on refresh or keep tokens at 15 minutes (it can only re-check on each request, which turns every request into a Graph call or a cache). - Two code paths (Entra and built-in) for the most security-critical part. - CIMD path is preview; ChatGPT CIMD unsupported. - Agent identity depends on per-tenant Entra setup the brain cannot see. |
| B | **The brain runs its own OAuth 2.1 authorization server** (CIMD with `none` and `private_key_jwt`, pre-registration, DCR off) and delegates user sign-in to Entra by OIDC or to the built-in directory. | + Meets the freshness rule directly: brain-issued 15-minute tokens, Graph check on refresh, deny when unreachable. + One path for SMB and enterprise (REQ-PRIN-021). + Works with Claude and ChatGPT CIMD today; no Entra preview dependency. + The brain controls the agent registry, assurance levels and grants. + Entra needs only one ordinary confidential app registration (sign-in plus Graph application permissions). - The brain becomes a security-critical authorization server and must be built carefully (REQ-SEC-005 lists the checks). - Entra Conditional Access applies only when the user signs in to the brain, not on each brain refresh; the absolute session lifetime (Q5) bounds this. |
| C | **B now, plus Enterprise-Managed Authorization (ID-JAG via jwt-bearer) later**, so Entra or Okta policy can decide which agents may reach the brain. | As B, plus central IdP policy when clients and IdPs support it. Claude-issued ID-JAG identifies users by email only, which conflicts with REQ-PRIN-004 and needs its own ruling. [Claude EMA] |

### Recommendation

**B for v0.1, C as a later addition.** It is the only option that meets the 15-minute freshness rule and the leakage release gate together with one code path for both audiences. Keep DCR off by default: it is deprecated, and a DCR client's identity is self-asserted, so agent grants keyed on it mean little.

User ruling 2026-11-28: custom apps sign users in through the brain like a stock client (a pre-registered A1 client), so token exchange stays out of v0.1.

Ask of an enterprise customer: one Entra app registration for the brain (redirect URI on the brain host), application permissions `User.ReadBasic.All` and `GroupMember.Read.All` (least privileged for `checkMemberGroups` on other users [Graph checkMemberGroups]), plus read access to account status and session revocation time. The exact least-privileged Graph permission for `accountEnabled` and `signInSessionsValidFromDateTime` is not verified here; the implementers should confirm this before a customer is asked for admin consent. `Member.Read.Hidden` only if a scope maps to a hidden-membership group.

---

## Q2. Laundering through derived items

**Resolved 2026-11-28:** option C. Declared sources plus server-observed reads by the same user in the last 8 hours; a steward of the source scope confirms first; a successor keeps the predecessor's scope. Rationale: catches stock clients that never declare sources, and only the source scope's steward can let its knowledge out. Written as REQ-SEC-035 to 038, REQ-SEC-050 to 052, REQ-SEC-057, REQ-AUTHZ-041.

The problem: an agent acting for Alice reads an item in group A and proposes a summary to the org. An org steward who is not in A approves it without knowing.

### Options

| | Option | Security trade-offs |
|---|---|---|
| A | **Declared sources with read-time intersection.** A derived item is readable only by users who can read all its sources. | + Simple, automatic. - Stock clients will not declare sources, so the common case is not caught. - Makes a declared org summary readable only by group A, which defeats the purpose; users learn to omit sources. |
| B | **Declared sources, checked at approval.** Approval into T is blocked unless every source is compatible (REQ-SEC-036). | + Stewards cannot approve laundering they can see. - Same blind spot for undeclared sources. - Telling T's steward "blocked because of a source you cannot see" leaks the source's existence. |
| C | **Declared plus server-observed sources, with source-steward declassification.** The server records which items it returned to the same user in a window before the write (any agent), treats them as sources, and routes incompatible sources to a steward of the source scope for a declassification confirmation before T's steward sees the proposal (REQ-SEC-035 to 037). | + Catches the stock-client case without client cooperation, because the server saw the read. + The right person decides: only a steward of A can let A's knowledge out of A. + T's steward learns nothing about A. - Over-taints: anything read in the window counts, so some proposals need an extra confirmation that was not needed. Only group-scope reads count (org and own-private reads are always compatible), which limits this. - Keying on the user (not the agent) means reading in Claude and writing in ChatGPT is still caught, at the cost of more over-taint. - A human retelling from memory is not caught (known limit). |
| D | **C without the window**: only same-session reads count. | Less over-taint, but MCP 2026-07-28 is stateless and a user switching agents escapes it. |

### Recommendation

**C, keyed on the user, with an 8-hour window (a working day), configurable.** Also require that a successor (`supersedes`) has the same scope as its predecessor (REQ-AUTHZ-041), so the supersede chain cannot be used to move content across scopes or reveal a hidden successor. If over-taint proves noisy in the first deployments, shorten the window before weakening the rule.

---

## Q3. Agent grants and the default for a new client

**Resolved 2026-11-28:** option A. Newly seen agents get the private scope only, with warnings for loopback and DCR clients. Rationale: a new or impersonating client cannot read shared knowledge, yet users get personal memory at once. Written as REQ-AUTHZ-012, REQ-PRIN-013.

### Options for the default

| | Default for a newly seen client | Trade-offs |
|---|---|---|
| A | **Private scope only** (`read`, `write_private`, `delete` on the user's own private scope). | + A new or impersonated client cannot read shared knowledge. + Users get immediate value (personal memory) while the admin decides. - Shared knowledge needs an admin step per client; first-day experience at an SMB is weaker. |
| B | Read everything the user can read; no propose. | + Works out of the box. - Any client a user signs in to, including a malicious one posing as a known client from a loopback redirect, gets all shared knowledge the user can see. This is the confused-deputy and exfiltration path the research warns about. |
| C | Nothing until an admin approves. | + Safest. - Users sign in and get nothing, which teaches them the tool is broken. |

### How an admin grants

On the admin page only (REQ-AUTHZ-011): pick an agent from the registry (shown with host, redirect host and assurance level), pick scope selectors and actions, allow or deny. A one-click "trust this client for all scopes" preset is acceptable for SMBs, as long as it is an admin action. `approve`, `declassify`, `rollback`, `erase` and `manage` are never grantable (REQ-AUTHZ-013).

### Recommendation

**A**, as `docs/scope.md` proposed, plus: A3 and A4 clients carry a warning and cannot be covered by the one-click preset. For an enterprise rollout, the admin pre-approves Claude's CIMD URL and the custom app's pre-registered client before rollout, so users never see the private-only state.

---

## Q4. Erasure of derived items when the derivation was not declared

**Resolved 2026-11-28:** option A with B as an optional steward tool. Erasure cascades on recorded links to the withheld state, with optional similarity search for stewards and no automatic removal. Rationale: precise and explainable, and nobody can delete others' items by guesswork. Written as REQ-SEC-038, REQ-SEC-045.

With Q2 option C, most derivations are recorded as observed sources, so the gap is smaller: it is derivations made outside the observation window, or by a human retelling.

### Options

| | Option | Trade-offs |
|---|---|---|
| A | **Cascade on recorded links only** (declared and observed): derived items become withheld for steward review (REQ-SEC-038). Accept the remaining gap as a known limit. | + Precise, explainable, no false removals. - Undeclared, unobserved derivations survive. |
| B | A, plus **similarity search at deletion**: the server lists items whose embeddings or text are close to the deleted item, for steward review only (never automatic removal). | + Finds many unrecorded derivations. - Listing candidates to a steward must respect REQ-AUTHZ-030: the steward sees only candidates in scopes they can read. - Extra work per deletion; false positives. |
| C | Automatic removal of similar items. | - Deletes legitimate knowledge on a guess. - An attacker can delete others' items by writing something similar and then deleting it. Not acceptable. |

### Recommendation

**A for v0.1, with B as an optional steward tool.** For a personal-data erasure, published items are kept as company knowledge, so the main risk is personal data inside shared content; list that as a known limit (REQ-SEC-045) and revisit with Purview or DLP later.

---

## Q5. Absolute session lifetime

**Resolved 2026-11-28:** 24 hours by default, configurable shorter. Rationale: bounds how long Conditional Access can lag without daily friction beyond one sign-in. Written as REQ-SEC-015.

The brain re-checks Graph every 15 minutes, but Entra Conditional Access (device compliance, sign-in frequency, risk) is evaluated only when the user signs in to the brain through Entra.

Options: 8 hours (a working day; more sign-ins), 24 hours, 7 days (fewer prompts; Conditional Access lags by up to a week), or follow the tenant's sign-in frequency setting (needs per-tenant config). **Recommendation: 24 hours default, configurable down, never longer than the tenant's own sign-in frequency when one is set.**

## Q6. Approval page and browser-driving agents

**Resolved 2026-11-28:** option B. Rationale: a browser-driving agent cannot complete a second factor or passkey prompt without the human. Fresh sign-in with a second factor or passkey within 10 minutes, then one click per item. Written as REQ-SEC-027; the review of the core specification extended the same rule to every widening or destructive page action (REQ-SEC-048).

The design says the steward confirms on a page "the agent cannot drive". Browser-driving agents exist (computer-use agents in Claude, ChatGPT agent mode) and can click a button in the steward's signed-in browser. A plain session cookie plus CSRF token does not stop them.

| | Option | Trade-offs |
|---|---|---|
| A | Session cookie plus CSRF, one click | Meets "one click" literally. A browser-driving agent can approve. |
| B | **Fresh interactive sign-in within the last 10 minutes** (OIDC `max_age`/`prompt=login`, so Entra MFA; WebAuthn in built-in mode), then one click per item | A browser agent cannot complete MFA or a passkey prompt without the human acting. One extra sign-in per approval session. |
| C | WebAuthn user verification on every confirm | Strongest; two touches per item instead of one. |

**Recommendation: B** (REQ-SEC-027). It keeps one click per item within a short window and puts a human-only step in front of every approval session.

## Q7. Deleting shared items through an agent

**Resolved 2026-11-28:** as recommended. Rationale: an injected steward's agent must not delete shared knowledge at scale. Deleting a published item through an agent returns a confirmation link. Written as REQ-SEC-040.

`docs/scope.md` lists `delete` as a plain tool. A prompt-injected steward's agent could delete org knowledge.

**Recommendation:** owners delete their own private and pending items through the agent; deleting a published item returns a link and needs confirmation on the approval page, like approval (REQ-SEC-040). Alternative: allow it through the agent and rely on audit and restore; cheaper, but an injected agent can do damage at scale.

## Q8. Writers proposing into scopes they are not in

**Resolved 2026-11-28:** as recommended. Rationale: stops queue flooding and keeps the non-member error identical to the nonexistent-scope error. Users propose only into scopes they belong to. Written as REQ-AUTHZ-003.

**Recommendation:** a user may propose only into scopes they are a member of (REQ-AUTHZ-003). Otherwise anyone can fill any steward's queue (poisoning and noise), and the error for a non-member scope would have to differ from a nonexistent one. Alternative: allow it for an "inbox" use case later, as an explicit per-scope setting.

## Q9. Entra guest users

**Resolved 2026-11-28:** as recommended. Rationale: guests carry nothing over from their home tenant. Guests are denied by default. Written as REQ-PRIN-006.

**Recommendation:** deny by default, admin opt-in per org (REQ-PRIN-006). Microsoft advises treating guests as new users with no carry-over from their home tenant [Entra ID token claims].

---

## Q10. Propose and withdraw: nine tools or eleven

**Resolved 2026-11-28:** option B, eleven tools. Rationale: proposing keeps the same version and its recorded sources, with no orphan drafts. Written as REQ-SEC-024, REQ-AUTHZ-042, TC-POIS-013, TC-POIS-032.

| | Option | Security trade-off |
|---|---|---|
| A | Nine tools: propose by superseding a private version, withdraw by deleting | Every proposal leaves a superseded private draft, which made erasure withhold the writer's published items and left drafts undeletable; withdrawing destroys the item. |
| B | Eleven tools: `brain_propose` (private to pending, same version) and `brain_withdraw` (pending to private) | The version keeps the sources recorded when it was written; no orphan drafts; withdraw keeps the user's copy. Two more transitions to test; confirmations stay bound to the proposal (REQ-SEC-029). |
| C | A plus fixes for its gaps | Closes the holes but keeps a confusing model for agents. |

The closure through the writer's own private versions (REQ-SEC-050) is needed under every option.

## Q11. Rollback and the version it replaced

**Resolved 2026-11-28:** option D. Rationale: nothing comes back into a scope without a steward seeing it. Rollback moves the older version to withheld; a steward restores it with one click; delete never restores. Written as REQ-SEC-054, REQ-SEC-040, TC-POIS-030.

| | Option | Security trade-off |
|---|---|---|
| A | Rollback republishes the predecessor | Republishes content nobody reviewed again, for example a version whose source was removed, or one that held a secret the correction removed. |
| B | Neither rollback nor delete restores | Nothing returns unseen; the steward re-proposes the good text. |
| C | Both restore | An ordinary delete silently brings back old knowledge. |
| D | Rollback moves the predecessor to withheld, listed in the preview; the steward restores it | One extra click; the steward sees what comes back. |

## Q12. Restoring a version withheld because of a source in another scope

**Resolved 2026-11-28:** yes, the source scope's steward must also confirm. Rationale: only that steward may let the source scope's knowledge back out. Written as REQ-SEC-053, TC-POIS-033. Without it, an org steward could put Finance-derived content back into the org after a Finance steward deleted the source. Residual: the restoring steward learns that further confirmations are needed (R11 in `threat-model.md`), accepted on 2026-11-28 as a known limit with no uniform delay.

## Q13. How pseudonyms are made

**Resolved 2026-11-28:** one random person handle from day one, used in every record; erasure destroys the person record, person key and lookup entry and rewrites nothing. Written as REQ-PRIN-003, REQ-SEC-043, REQ-SEC-046, with REQ-CRYPT-050 to 053. Replacing the identity with a new random ID at erasure bought nothing: version IDs already link records from before and after the erasure, and older backups hold the old ID anyway.

## Q14. OAuth scopes in v0.1

**Resolved 2026-11-28:** option A. One fixed OAuth scope value in v0.1; all permissions are decided server side. Rationale: a token can never claim more than the grants allow, and a 403 can never depend on which item or scope a call names. Written as REQ-SEC-007, REQ-SEC-058 and TC-AUTH-025. The value's name is still for the core specification to define (REQ-TOOL-010).

The core specification lets the MCP endpoint answer HTTP 403 `insufficient_scope` (REQ-TOOL-010), but nothing defines which OAuth scope values exist. Clients such as Claude and ChatGPT request the scopes advertised in protected resource metadata.

| | Option | Security trade-off |
|---|---|---|
| A | **One fixed scope value**, carried by every brain token; all permissions stay server-side (REQ-AUTHZ-010, REQ-AUTHZ-042) | + A token can never claim more than the grants allow, and a 403 can never depend on the item. + Nothing for a user to mis-consent. - No way to issue a read-only token to a client; the admin uses agent grants instead. |
| B | Coarse scopes such as `read` and `write` | + A client can ask for less. - Two places that grant access (OAuth scopes and agent grants) must be intersected correctly; consent screens imply the user decides what the admin decided. |
| C | Per-scope or per-action OAuth scopes | - Scope names in tokens and metadata reveal confidential scope names (REQ-AUTHZ-035); tokens grow with the org. Not acceptable. |

**Recommendation: A.** The value's name is for the core specification to define.

## Q15. Removed sources that were themselves withheld by a cascade

**Resolved 2026-11-28:** option B. Each version records its full source chain (IDs and recorded scopes only) at write time; restore and propose walk through removed versions. Rationale: only the stewards whose knowledge was withdrawn are asked, and the rule survives erasure of an intermediate. Written as REQ-SEC-059, REQ-SEC-037, REQ-SEC-053, TC-POIS-040 and TC-POIS-041; the core specification mirrors it in REQ-WRT-037, REQ-WRT-061 and REQ-ERA-011.

**Amended 2026-12-03:** the chain records only shared ancestry. It omits entries for versions already in the effective source set with the same recorded scope, and entries whose recorded scope is a private scope; neither changes what the walk checks. Rationale: the chain grew with the square of a writer's earlier notes on every write, and a private-scope entry could block a restore or proposal for good. Written as REQ-SEC-059 items 1 and 2 and REQ-PROV-011, with TC-POIS-042 and TC-POIS-043.

**Amended 2027-01-01 (decision #420):** a removal reaches every version whose snapshot names the removed one, whatever became of the versions between. The walk also checks a source that can be read when it was approved or restored after the version in front of it was written, because the yes for it was given for its own scope only; and it asks the scope that a source was erased or withheld from. Rationale: Finance's yes for Sales is not a yes for the whole company. Written as REQ-SEC-059, REQ-SEC-038, REQ-SEC-053 and REQ-ERA-011, with TC-POIS-072 and TC-POIS-073.

REQ-SEC-053 (restore) and REQ-WRT-037 with REQ-SEC-037 (proposing a version with a removed source) check each removed source against its recorded scope. They do not look behind a removed source that is withheld only because one of its own sources was removed (REQ-SEC-038). The source snapshot of REQ-SEC-050 carries sources forward only through the writer's own private versions, so the cause of the cascade is not in the dependant's snapshot.

**Abuse path (restore).** Carol declassifies Z1 (org) from F1 (S-fin), as in TC-LEAK-031. Erin reads Z1 and publishes Y in org, citing Z1 (compatible, no declassification). Carol deletes F1: Z1 and Y become withheld. Dave restores Y: its only removed source is Z1, recorded scope org, compatible, so dave restores Y alone. Finance-derived content is back in the org after the Finance steward withdrew it, which is what Q12 was ruled to prevent.

**Abuse path (propose).** Bob reads Z1 while it is published and keeps a private note D. Carol deletes F1; Z1 is withheld; D stays private (REQ-ERA-011 item 3). Bob proposes D to S-sales: Z1 is org, compatible, so frank approves it with nobody from S-fin involved. The same works when Z1 is later erased, because Z1's own snapshot is erased with it.

| | Option | Security trade-off |
|---|---|---|
| A | **Keep the direct check only** (current text) | + Simplest. - Both paths above leak deliberately withdrawn knowledge one hop away from the source. Breaks the overriding rule of decision 11 for derived content. |
| B | **Walk through removed sources.** Record in each version's snapshot, at write time, the full ancestry of its sources (version IDs and recorded scopes only, no content or read times). For restore and for proposing, the set to check is every removed version reached from the version through removed versions only; each one is checked under REQ-SEC-036 against its recorded scope. A live ancestor ends the walk. | + Closes both paths, also after an intermediate is erased, because the ancestry lives in the dependant's own snapshot. + Asks only the stewards whose knowledge was withdrawn; no new confirmations while every intermediate is live. - Larger snapshots; one more rule to test. - The ancestry records that a derivation chain existed, which is metadata kept for the life of the dependant (same class as the existing snapshot). |
| C | **Block instead of walk.** A version with a removed source that is itself withheld by a cascade can be neither restored nor proposed until that source is restored. | + Simple, fails closed. - A restore can be stuck forever when the cause was erased; the writer of a private note cannot propose it at all. - Does not cover the case where the intermediate is erased rather than withheld, unless erasure also blocks, which makes it worse. |

**Recommendation: B.** It is the same rule as today applied to the right versions. Cases TC-POIS-040 and TC-POIS-041 are written to it.

---

## Sources

- [MCP authorization]: https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization
- [MCP client registration]: https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/client-registration
- MCP authorization security considerations: https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/security-considerations
- [Claude connector auth]: https://claude.com/docs/connectors/building/authentication
- [Claude troubleshooting]: https://claude.com/docs/connectors/building/troubleshooting
- [Claude EMA]: https://claude.com/docs/connectors/building/enterprise-managed-auth
- [OpenAI Apps SDK auth]: https://developers.openai.com/apps-sdk/build/auth
- [Microsoft DCR page]: https://learn.microsoft.com/en-us/microsoft-365/copilot/extensibility/plugin-authentication-dynamic-client-registration
- [Entra CIMD]: https://learn.microsoft.com/en-us/entra/agent-id/client-id-metadata-documents
- [Entra secure MCP server]: https://learn.microsoft.com/en-us/entra/agent-id/secure-mcp-server-with-entra-id
- [Entra ID token claims]: https://learn.microsoft.com/en-us/entra/identity-platform/id-token-claims-reference
- [Graph checkMemberGroups]: https://learn.microsoft.com/en-us/graph/api/directoryobject-checkmembergroups
- AuthZEN Authorization API 1.0: https://openid.net/specs/authorization-api-1_0-final.html
- RFC 8693 OAuth 2.0 Token Exchange: https://www.rfc-editor.org/rfc/rfc8693
- MCP caching utility (for REQ-AUTHZ-039): https://modelcontextprotocol.io/specification/2026-07-28/server/utilities/caching
- MCP 2026-07-28 changelog: https://modelcontextprotocol.io/specification/2026-07-28/changelog
