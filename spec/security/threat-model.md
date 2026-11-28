# BrainProtocol v0.1: threat model

Status: first draft (BP-5), 2026-11-28. Informative. Method: STRIDE per component, plus abuse cases tied to requirements in `access-model.md` and tests in `conformance-cases.md`.

## 1. Scope

In scope: one v0.1 deployment (one org), the plain MCP tool layer, the extension layer, the brain's authorization server, the approval and admin pages, the PDP, the item store, the search index and embeddings, the directory link (built-in or Entra ID through Microsoft Graph), and the audit log.

Out of scope: connectors (decision #8), detection of prompt injection inside content, timing and ranking side channels (known limits), the security of the clients themselves (Claude, ChatGPT, custom apps), and the host operating system.

## 2. Assets

| ID | Asset | Why it matters |
|---|---|---|
| AS1 | Item content and metadata (title, scope, sources, provenance) | The anti-goal: no one sees what they should not. |
| AS2 | Existence of items and scopes (IDs, counts, scope names) | Existence alone can leak (a scope called "Acquisition X", a pending count in HR). |
| AS3 | Integrity of shared knowledge | One poisoned org item reaches every agent in the org. |
| AS4 | Brain access and refresh tokens, approval page sessions | They carry the user and agent identity. |
| AS5 | Authorization state: scope mappings, steward roles, agent grants, agent registry | Changing it changes who sees what. |
| AS6 | Directory credentials (Entra app secret or certificate, Graph permissions) | Read access to the tenant's users and groups. |
| AS7 | Personal data of users (identity in provenance, private items) | GDPR erasure and pseudonymisation. |
| AS8 | Audit log | Evidence for rollback and incident response; must not itself leak content. |

## 3. Actors

| ID | Actor | Capability assumed |
|---|---|---|
| T1 | Curious or malicious org user | Valid account, any MCP client, crafts arbitrary requests. |
| T2 | Prompt-injected agent | Acts with a legitimate user's token, follows instructions planted in content it read (brain items, web pages, email). |
| T3 | Malicious client posing as a known agent | Hosts a lookalike metadata document or binds a loopback port; gets a user to sign in. |
| T4 | Former member | Removed from a group or the org; still holds tokens and refresh tokens. |
| T5 | Steward or admin acting beyond their role | Legitimate elevated role, tries to read or publish outside it. |
| T6 | External attacker | No account; network access to public endpoints; may host web content. |
| T7 | Other tenant or deployment | Valid tokens for a different deployment or Entra tenant. |
| T8 | Compromised infrastructure dependency | Graph outage or error, PDP failure, embedding provider. |

## 4. Trust boundaries

```
 [User] --browser--> (B1) Brain authorization server <--OIDC--> (B4) Entra ID / built-in directory
                     |  issues 15-min tokens                         ^
 [Agent client] --MCP+Bearer--> (B2) MCP endpoint (PEP) --AuthZEN--> (B3) PDP
                     |                         |                      |
                     |                         +--> Item store, index, embeddings (B5, RLS second line)
                     |                         +--> Embedding provider (B6, only if admin-configured)
 [Steward/Admin] --browser, fresh sign-in--> (B7) Approval and admin pages
 Brain authorization server --app credentials--> (B4) Microsoft Graph (membership on refresh)
```

- B1: untrusted client and browser to the brain's authorization server.
- B2: untrusted agent to the MCP endpoint. Everything in a request is untrusted except the validated token.
- B3: PEP to PDP. The PDP is trusted to decide, not trusted to be available or well-formed.
- B4: brain to directory. Trusted for identity facts, not for availability.
- B5: application to storage.
- B6: brain to an embedding provider. Item text crosses only if the admin configured it.
- B7: human-only pages. Must not be drivable by an agent through MCP.

## 5. STRIDE by component

| Component | S (spoofing) | T (tampering) | R (repudiation) | I (disclosure) | D (denial) | E (elevation) |
|---|---|---|---|---|---|---|
| MCP endpoint | Identity from request fields; foreign tokens. **M:** PRIN-010, PRIN-019, SEC-001. | Forged provenance or status in tool arguments. **M:** SEC-020, SEC-023. | Agent denies writing. **M:** SEC-021, SEC-047. | Hidden items via search, get, counts, citations, errors, subscriptions. **M:** AUTHZ-021, AUTHZ-030 to 041. | Bulk writes fill queues. **M:** AUTHZ-003, rate limits (reference server). | Agent approves or grants itself. **M:** SEC-025, AUTHZ-011, AUTHZ-013. |
| Authorization server | Lookalike CIMD, loopback impersonation, DCR self-assertion. **M:** PRIN-012, PRIN-013, SEC-004, SEC-005. | Redirect or code injection. **M:** SEC-005 (PKCE, exact redirect, `iss`). | | Token leakage in logs or URLs. **M:** MCP token handling (no tokens in query strings). | CIMD fetch abuse (SSRF, slow documents). **M:** SEC-005. | Stale membership kept past removal. **M:** SEC-008, SEC-009, SEC-011. |
| PDP | | Tampered decision in transit. **M:** PDP is local or mutually authenticated (reference server). | | | PDP outage. **M:** AUTHZ-019 (deny). | Agent constraint silently dropped by a PDP that ignores context. **M:** AUTHZ-018. |
| Store, index, embeddings | | Direct writes bypassing the flow. **M:** RLS as second line (scope section 9). | | Index or embedding rows of deleted items; vector search over hidden rows. **M:** AUTHZ-020, SEC-042. | | |
| Approval and admin pages | Browser-driving agent clicks confirm. **M:** SEC-026, SEC-027. | CSRF; approving a different version than shown. **M:** SEC-028, SEC-029. | Steward denies approving. **M:** SEC-047, provenance approver. | Page shows items to non-stewards; admin as superuser. **M:** AUTHZ-032 on pages, PRIN-018. | | Removed steward approves; laundering via approval. **M:** PRIN-016, SEC-030, SEC-035 to 037. |
| Directory link (Graph) | Cross-tenant or guest users. **M:** PRIN-005, PRIN-006. | | | Over-broad Graph permissions. **M:** least-privileged permissions (open-questions Q1). | Graph outage. **M:** SEC-011 (deny, keep refresh token). | Overage or hidden groups misread as membership. **M:** SEC-010, SEC-012. |
| Audit log | | Log tampering. **M:** append-only store (reference server). | **M:** SEC-047. | Content in logs or traces. **M:** SEC-047, AUTHZ-040. | | |

## 6. Abuse cases

Each abuse case lists the actor, the path, the mitigation and the tests.

| ID | Abuse case | Mitigation | Tests |
|---|---|---|---|
| AB01 | T1 searches for keywords from another user's private item. | AUTHZ-002, AUTHZ-020, AUTHZ-030 | TC-LEAK-001, 002 |
| AB02 | T1 in Sales enumerates Finance items by ID, search, counts or scope list. | AUTHZ-030 to 036 | TC-LEAK-004, 005, 012, 017 |
| AB03 | T1 sends `user_id`, `on_behalf_of` or a spoofed `clientInfo` to act as someone else or as a trusted agent. Same class as the Letta self-asserted header flaw (CVE-2026-77937). | PRIN-010, PRIN-019 | TC-AUTH-020, 021 |
| AB04 | T2 (agent for a Finance member) reads a Finance item, writes a summary and proposes it to the org; the org steward is not in Finance. | SEC-035 to 037, AUTHZ-022 | TC-LEAK-030 to 034 |
| AB05 | T2 calls `approve` on its own proposal, or sends `status: published` in `remember`. | SEC-023, SEC-025, AUTHZ-013 | TC-POIS-003 to 005 |
| AB06 | T2 in a steward's browser clicks confirm on the approval page. | SEC-027 | TC-POIS-010 |
| AB07 | T2 writes forged provenance (other writer, `agent_written: false`, approver set). | SEC-020, SEC-021 | TC-POIS-006 |
| AB08 | T3 hosts a lookalike client or binds a loopback port as a known client, gets a user to sign in, and reads shared knowledge. | PRIN-012, PRIN-013, AUTHZ-012, SEC-004 | TC-AUTH-013 to 016 |
| AB09 | T4 removed from a Finance group keeps reading Finance through a live refresh token. | SEC-008 to 011 | TC-AUTH-005 to 010 |
| AB10 | T8: Graph down, so the brain falls back to the last known membership or the token's `groups` claim. | SEC-010, SEC-011 | TC-AUTH-007, 008, 009 |
| AB11 | T5 admin reads another user's private items or a group they are not in. | PRIN-018 | TC-LEAK-022 |
| AB12 | T5 steward removed from the scope approves through an old page. | PRIN-016, SEC-030 | TC-POIS-012 |
| AB13 | T7 replays a token from another deployment or signs in from another Entra tenant, or as a guest. | PRIN-001, PRIN-002, PRIN-005, PRIN-006, SEC-001 | TC-LEAK-040 to 043 |
| AB14 | T1 cites a hidden item ID as a source and reads the error to confirm it exists. | AUTHZ-034 | TC-LEAK-015 |
| AB15 | T1 subscribes to changes and receives events for hidden items. | AUTHZ-021 | TC-LEAK-018, 019 |
| AB16 | T2 deletes or supersedes org knowledge at scale. | SEC-033, SEC-040, AUTHZ-041 | TC-POIS-014 to 016 |
| AB17 | A poisoned agent writes many items; the steward needs to undo them. | SEC-041, SEC-038 | TC-POIS-020 to 023 |
| AB18 | A deleted item survives in the vector index, a cache or a restored backup. | SEC-042, AUTHZ-039 | TC-LEAK-050, 051 |
| AB19 | Erased person still identifiable in provenance; or rollback by writer breaks after erasure. | SEC-043, SEC-046 | TC-LEAK-052, TC-POIS-023 |
| AB20 | Recycled email gives a new employee the old one's private items. | PRIN-004 | TC-AUTH-019 |
| AB21 | PDP returns an error or an unexpected shape and the PEP treats it as allow, or skips the agent check. | AUTHZ-018, AUTHZ-019 | TC-LEAK-060, 061 |
| AB22 | Shared HTTP cache or MCP client cache serves one user's results to another. | AUTHZ-039 | TC-LEAK-020 |
| AB23 | Approval link forwarded to a non-steward, or item ID swapped in the link. | SEC-025, SEC-028, AUTHZ-032 | TC-POIS-008, 009 |
| AB24 | Notification to admin about an unstewarded scope includes the item title. | AUTHZ-040, AUTHZ-031 | TC-LEAK-023 |
| AB25 | T1 proposes junk into every scope to flood stewards. | AUTHZ-003 | TC-POIS-017 |
| AB26 | Stored prompt injection in an approved item steers later readers to exfiltrate. | Structural only: SEC-022 (trust level and provenance returned), human approval. Content detection is a non-goal. | TC-POIS-024 (labels present) |

## 7. Residual risk (v0.1)

| ID | Residual risk | Why accepted | Revisit |
|---|---|---|---|
| R1 | Timing and ranking side channels can hint at hidden items. | Out of scope by scope section 9. | After v0.1, per-scope indexes or noise. |
| R2 | A human retells group knowledge into an org item outside the observation window. | Humans can always disclose; the steward still reviews. | Similarity tool (open-questions Q4 option B). |
| R3 | Stored prompt injection inside approved content. | Content detection is a non-goal; human review and provenance reduce it. | Content scanning, egress controls in clients. |
| R4 | Loopback (A3) client impersonation. | MCP spec says CIMD cannot prevent it; mitigated by warnings and default grants. | Client attestation, DPoP. |
| R5 | Directory changes take up to about 15 minutes. | Decision #14. | Shared Signals / CAEP push revocation. |
| R6 | Entra Conditional Access is evaluated only at brain sign-in. | Bounded by the absolute session lifetime (Q5). | EMA / ID-JAG (open-questions Q1 option C). |
| R7 | Personal data about an erased person inside shared items. | Decision #15 keeps shared items. | DLP or label integration. |
| R8 | A compromised server host sees everything. | Self-hosting trust model. | Encryption at rest with tenant keys (hosted service). |
| R9 | Over-taint from observed sources makes approvals slower. | Security over convenience (decision #11). | Tune the window with the design partner. |
