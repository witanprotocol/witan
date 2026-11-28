# BrainProtocol v0.1: security design questions

Status: first draft (BP-5), 2026-11-28. Informative. Each question gives options, their security trade-offs and a recommendation. None is ruled yet. Requirements in `access-model.md` tagged **[pending Qn]** follow the recommendation here and change if the ruling differs.

Questions 1 to 4 are the open questions in `docs/scope.md` section 10. Questions 5 to 9 came up while writing the model. Order is by importance.

---

## Q1. Sign-in front door for stock clients

### Verified facts (primary sources, read 2026-11-28)

1. **MCP 2026-07-28 does not require dynamic client registration (DCR).** Authorization servers and clients SHOULD support Client ID Metadata Documents (CIMD) and MAY support DCR, which is deprecated as of 2026-07-28 and kept for backwards compatibility. Clients SHOULD prefer pre-registered credentials, then CIMD, then DCR, then asking the user. [MCP authorization], [MCP client registration]
2. **Claude** (claude.ai, Desktop, mobile, Cowork) supports CIMD, DCR, Anthropic-held pre-registered clients, and client credentials entered by an admin when adding a custom connector. It picks CIMD only when the authorization server advertises `client_id_metadata_document_supported: true` and `none` in `token_endpoint_auth_methods_supported`, and otherwise falls back to DCR. With `private_key_jwt` advertised it can authenticate as a confidential CIMD client. Redirect URI: `https://claude.ai/api/mcp/auth_callback`. It does not support `client_credentials`. It requires S256 PKCE and sends the RFC 8707 `resource` parameter. [Claude connector auth]
3. **ChatGPT** supports CIMD (preferred), DCR and predefined OAuth clients. For CIMD it authenticates with `none` or `private_key_jwt`. It requires S256 PKCE and sends `resource`. [OpenAI Apps SDK auth]
4. **Entra ID does not support DCR.** Microsoft: "Microsoft Entra ID doesn't publish an RFC 7591 registration endpoint." [Microsoft DCR page, 2026-11-10]
5. **Entra ID supports CIMD in public preview only** ("isn't recommended for production workloads"), through a versioned issuer `https://login.microsoftonline.com/<tenant>/oauth21/2026-08`. Microsoft lists Claude and Claude Code as supported and **ChatGPT as not supported** ("Its confidential-client authentication flow isn't supported by the Microsoft Entra preview"). CIMD clients become Entra agent identities; under the default consent policy users can grant them only a very limited set of scopes, so an admin has to add them; Entra offers no tenant domain allowlist for CIMD URLs. Microsoft says to prefer pre-registration when possible. [Entra CIMD, 2026-10-30], [Entra secure MCP server, 2026-11-05]
6. With Entra as the authorization server, Claude's `resource` value must be registered as an Application ID URI or Entra rejects the token request (`AADSTS9010010`). [Claude troubleshooting]
7. Entra omits the `groups` claim when a user is in more than 200 groups (JWT) and points to Graph instead. [Entra ID token claims]

So the premise in `docs/scope.md` is half right: stock clients do not strictly need DCR, and Entra can now be reached by Claude through CIMD or pre-registration. But ChatGPT through CIMD cannot reach Entra today, the CIMD path is preview, and decision #14 already requires brain-issued tokens.

### Options

| | Option | Security trade-offs |
|---|---|---|
| A | **Entra (or Okta) is the MCP authorization server.** Claude via pre-registration or Entra CIMD preview; ChatGPT via pre-registration. Built-in users need a second, separate authorization server. | + Entra Conditional Access and agent identity governance apply on every token. - Breaks decision #14: Entra issues and refreshes the tokens, so the brain cannot do its Graph check on refresh or keep tokens at 15 minutes (it can only re-check on each request, which turns every request into a Graph call or a cache). - Two code paths (Entra and built-in) for the most security-critical part. - CIMD path is preview; ChatGPT CIMD unsupported. - Agent identity depends on per-tenant Entra setup the brain cannot see. |
| B | **The brain runs its own OAuth 2.1 authorization server** (CIMD with `none` and `private_key_jwt`, pre-registration, DCR off) and delegates user sign-in to Entra by OIDC or to the built-in directory. | + Meets #14 directly: brain-issued 15-minute tokens, Graph check on refresh, deny when unreachable. + One path for SMB and enterprise (BP-PRIN-021). + Works with Claude and ChatGPT CIMD today; no Entra preview dependency. + The brain controls the agent registry, assurance levels and grants. + Entra needs only one ordinary confidential app registration (sign-in plus Graph application permissions). - The brain becomes a security-critical authorization server and must be built carefully (BP-SEC-005 lists the checks). - Entra Conditional Access applies only when the user signs in to the brain, not on each brain refresh; the absolute session lifetime (Q5) bounds this. |
| C | **B now, plus Enterprise-Managed Authorization (ID-JAG via jwt-bearer) later**, so Entra or Okta policy can decide which agents may reach the brain. | As B, plus central IdP policy when clients and IdPs support it. Claude-issued ID-JAG identifies users by email only, which conflicts with BP-PRIN-004 and needs its own ruling. [Claude EMA] |

### Recommendation

**B for v0.1, C as a later addition.** It is the only option that meets decisions #14 and #12 together with one code path for both audiences. Keep DCR off by default: it is deprecated, and a DCR client's identity is self-asserted, so agent grants keyed on it mean little.

User ruling 2026-11-28: the design partner's custom app signs users in through the brain like a stock client (a pre-registered A1 client), so token exchange stays out of v0.1.

Ask of the design partner: one Entra app registration for the brain (redirect URI on the brain host), application permissions `User.ReadBasic.All` and `GroupMember.Read.All` (least privileged for `checkMemberGroups` on other users [Graph checkMemberGroups]), plus read access to account status and session revocation time. The exact least-privileged Graph permission for `accountEnabled` and `signInSessionsValidFromDateTime` is not verified here; Bo or Archie should confirm before the partner asks for admin consent. `Member.Read.Hidden` only if a scope maps to a hidden-membership group.

---

## Q2. Laundering through derived items

The problem: an agent acting for Alice reads an item in group A and proposes a summary to the org. An org steward who is not in A approves it without knowing.

### Options

| | Option | Security trade-offs |
|---|---|---|
| A | **Declared sources with read-time intersection.** A derived item is readable only by users who can read all its sources. | + Simple, automatic. - Stock clients will not declare sources, so the common case is not caught. - Makes a declared org summary readable only by group A, which defeats the purpose; users learn to omit sources. |
| B | **Declared sources, checked at approval.** Approval into T is blocked unless every source is compatible (BP-SEC-036). | + Stewards cannot approve laundering they can see. - Same blind spot for undeclared sources. - Telling T's steward "blocked because of a source you cannot see" leaks the source's existence. |
| C | **Declared plus server-observed sources, with source-steward declassification.** The server records which items it returned to the same user in a window before the write (any agent), treats them as sources, and routes incompatible sources to a steward of the source scope for a declassification confirmation before T's steward sees the proposal (BP-SEC-035 to 037). | + Catches the stock-client case without client cooperation, because the server saw the read. + The right person decides: only a steward of A can let A's knowledge out of A. + T's steward learns nothing about A. - Over-taints: anything read in the window counts, so some proposals need an extra confirmation that was not needed. Only group-scope reads count (org and own-private reads are always compatible), which limits this. - Keying on the user (not the agent) means reading in Claude and writing in ChatGPT is still caught, at the cost of more over-taint. - A human retelling from memory is not caught (known limit). |
| D | **C without the window**: only same-session reads count. | Less over-taint, but MCP 2026-07-28 is stateless and a user switching agents escapes it. |

### Recommendation

**C, keyed on the user, with an 8-hour window (a working day), configurable.** Also require that a successor (`supersedes`) has the same scope as its predecessor (BP-AUTHZ-041), so the supersede chain cannot be used to move content across scopes or reveal a hidden successor. If over-taint proves noisy at the design partner, shorten the window before weakening the rule.

---

## Q3. Agent grants and the default for a new client

### Options for the default

| | Default for a newly seen client | Trade-offs |
|---|---|---|
| A | **Private scope only** (`read`, `write_private`, `delete` on the user's own private scope). | + A new or impersonated client cannot read shared knowledge. + Users get immediate value (personal memory) while the admin decides. - Shared knowledge needs an admin step per client; first-day experience at an SMB is weaker. |
| B | Read everything the user can read; no propose. | + Works out of the box. - Any client a user signs in to, including a malicious one posing as a known client from a loopback redirect, gets all shared knowledge the user can see. This is the confused-deputy and exfiltration path the research warns about. |
| C | Nothing until an admin approves. | + Safest. - Users sign in and get nothing, which teaches them the tool is broken. |

### How an admin grants

On the admin page only (BP-AUTHZ-011): pick an agent from the registry (shown with host, redirect host and assurance level), pick scope selectors and actions, allow or deny. A one-click "trust this client for all scopes" preset is acceptable for SMBs, as long as it is an admin action. `approve`, `declassify`, `rollback`, `erase` and `manage` are never grantable (BP-AUTHZ-013).

### Recommendation

**A**, as `docs/scope.md` proposed, plus: A3 and A4 clients carry a warning and cannot be covered by the one-click preset. For the design partner, the admin pre-approves Claude's CIMD URL and the custom app's pre-registered client before rollout, so users never see the private-only state.

---

## Q4. Erasure of derived items when the derivation was not declared

With Q2 option C, most derivations are recorded as observed sources, so the gap is smaller: it is derivations made outside the observation window, or by a human retelling.

### Options

| | Option | Trade-offs |
|---|---|---|
| A | **Cascade on recorded links only** (declared and observed): derived items become withheld for steward review (BP-SEC-038). Accept the remaining gap as a known limit. | + Precise, explainable, no false removals. - Undeclared, unobserved derivations survive. |
| B | A, plus **similarity search at deletion**: the server lists items whose embeddings or text are close to the deleted item, for steward review only (never automatic removal). | + Finds many unrecorded derivations. - Listing candidates to a steward must respect BP-AUTHZ-030: the steward sees only candidates in scopes they can read. - Extra work per deletion; false positives. |
| C | Automatic removal of similar items. | - Deletes legitimate knowledge on a guess. - An attacker can delete others' items by writing something similar and then deleting it. Not acceptable. |

### Recommendation

**A for v0.1, with B as an optional steward tool.** For a personal-data erasure, decision #15 already keeps published items, so the main risk is personal data inside shared content; list that as a known limit (BP-SEC-045) and revisit with Purview or DLP later.

---

## Q5. Absolute session lifetime

The brain re-checks Graph every 15 minutes, but Entra Conditional Access (device compliance, sign-in frequency, risk) is evaluated only when the user signs in to the brain through Entra.

Options: 8 hours (a working day; more sign-ins), 24 hours, 7 days (fewer prompts; Conditional Access lags by up to a week), or follow the tenant's sign-in frequency setting (needs per-tenant config). **Recommendation: 24 hours default, configurable down, never longer than the tenant's own sign-in frequency when one is set.**

## Q6. Approval page and browser-driving agents

Decision #13 says the steward confirms on a page "the agent cannot drive". Browser-driving agents exist (computer-use agents in Claude, ChatGPT agent mode) and can click a button in the steward's signed-in browser. A plain session cookie plus CSRF token does not stop them.

| | Option | Trade-offs |
|---|---|---|
| A | Session cookie plus CSRF, one click | Meets "one click" literally. A browser-driving agent can approve. |
| B | **Fresh interactive sign-in within the last 10 minutes** (OIDC `max_age`/`prompt=login`, so Entra MFA; WebAuthn in built-in mode), then one click per item | A browser agent cannot complete MFA or a passkey prompt without the human acting. One extra sign-in per approval session. |
| C | WebAuthn user verification on every confirm | Strongest; two touches per item instead of one. |

**Recommendation: B** (BP-SEC-027). It keeps one click per item within a short window and puts a human-only step in front of every approval session.

## Q7. Deleting shared items through an agent

`docs/scope.md` lists `delete` as a plain tool. A prompt-injected steward's agent could delete org knowledge.

**Recommendation:** owners delete their own private and pending items through the agent; deleting a published item returns a link and needs confirmation on the approval page, like approval (BP-SEC-040). Alternative: allow it through the agent and rely on audit and restore; cheaper, but an injected agent can do damage at scale.

## Q8. Writers proposing into scopes they are not in

**Recommendation:** a user may propose only into scopes they are a member of (BP-AUTHZ-003). Otherwise anyone can fill any steward's queue (poisoning and noise), and the error for a non-member scope would have to differ from a nonexistent one. Alternative: allow it for an "inbox" use case later, as an explicit per-scope setting.

## Q9. Entra guest users

**Recommendation:** deny by default, admin opt-in per org (BP-PRIN-006). Microsoft advises treating guests as new users with no carry-over from their home tenant [Entra ID token claims].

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
