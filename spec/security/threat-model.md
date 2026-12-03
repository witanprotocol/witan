# Witan Protocol v0.1: threat model

Status: draft, 2026-11-28, revised 2026-12-03 (R10 wording, then R10 narrowed to undetected restores after the OI-18 ruling, and AB47 to AB49). Informative. Method: STRIDE per component, plus abuse cases tied to requirements in `access-model.md` and tests in `conformance-cases.md`. The encryption design adds its own adversaries (CA1 to CA7) in `crypto/key-management.md` section 1.1; this file refers to them where they meet the access model.

Requirement IDs in the tables below are written without the `REQ-` prefix (for example `PRIN-010` is `REQ-PRIN-010`, `CRYPT-054` is `REQ-CRYPT-054`).

## 1. Scope

In scope: one v0.1 deployment (one org), the plain MCP tool layer, the extension layer, the brain's authorization server, the approval and admin pages, the PDP, the item store, the keyring and the search projection with embeddings, the key provider, the directory link (built-in or Entra ID through Microsoft Graph), logs and telemetry, the audit log, and the operator of a deployment run on the org's behalf.

Out of scope: connectors (the brain holds only curated knowledge), detection of prompt injection inside content, timing and ranking side channels (known limits), the security of the clients themselves (Claude, ChatGPT, custom apps), and the host operating system.

## 2. Assets

| ID | Asset | Why it matters |
|---|---|---|
| AS1 | Item content and metadata (title, scope, sources, provenance) | The anti-goal: no one sees what they should not. |
| AS2 | Existence of items and scopes (IDs, counts, scope names) | Existence alone can leak (a scope called "Acquisition X", a pending count in HR). |
| AS3 | Integrity of shared knowledge | One poisoned org item reaches every agent in the org. |
| AS4 | Brain access and refresh tokens, authorization codes, approval and admin page sessions | They carry the user and agent identity. |
| AS5 | Authorization state: scope mappings, steward roles, agent grants, agent registry | Changing it changes who sees what. |
| AS6 | Directory credentials (Entra app secret or certificate, Graph permissions) | Read access to the tenant's users and groups. |
| AS7 | Personal data of users (person records, private items, read log) | GDPR erasure; the person handle is the pseudonym. |
| AS8 | Audit log and content-free read audit | Evidence for rollback and incident response; must not itself leak content. |
| AS9 | Keys and secrets: KEK, org key, person keys, item data keys, lookup key, backup key, recovery escrow, token signing key, page session and CSRF keys | Whoever holds them can read or forge everything above. |

## 3. Actors

| ID | Actor | Capability assumed |
|---|---|---|
| T1 | Curious or malicious org user | Valid account, any MCP client, crafts arbitrary requests. |
| T2 | Prompt-injected agent | Acts with a legitimate user's token, follows instructions planted in content it read (brain items, web pages, email). May also drive the user's browser (computer use). |
| T3 | Malicious client posing as a known agent | Hosts a lookalike metadata document or binds a loopback port; gets a user to sign in. |
| T4 | Former member | Removed from a group or the org; still holds tokens and refresh tokens. |
| T5 | Steward or admin acting beyond their role | Legitimate elevated role, tries to read or publish outside it. |
| T6 | External attacker | No account; network access to public endpoints; may host web content. |
| T7 | Other tenant or deployment | Valid tokens for a different deployment or Entra tenant. |
| T8 | Failing infrastructure dependency | Graph outage or error, PDP failure, key provider outage, embedding provider. |
| T9 | Operator | The party that runs a deployment for the org (for the first enterprise deployment, the project team) and its hosting provider. Has infrastructure access, deploys code, runs backups. In the provider-managed key mode the operator also runs the key service that holds the KEK; with bring your own key the KEK is in the customer's vault. Same party as adversary CA5 in `crypto/key-management.md`. Controls: REQ-CRYPT-090 to 097 (REQ-CRYPT-097 is break-glass in both modes), REQ-CRYPT-110 (support actions on accounts) and, for the provider-managed key mode, REQ-CRYPT-100 to 105. |

## 4. Trust boundaries

```
 [User] --browser--> (B1) Brain authorization server <--OIDC--> (B4) Entra ID / built-in directory
                     |  issues 15-min tokens                         ^
 [Agent client] --MCP+Bearer--> (B2) MCP endpoint (PEP) --AuthZEN--> (B3) PDP
                     |                         |                      |
                     |                         +--> Item store, keyring, search projection (B5, RLS second line)
                     |                         +--> Key provider holding the KEK (B9)
                     |                         +--> Embedding provider (B6, only if admin-configured)
 [Steward/Admin] --browser, fresh sign-in--> (B7) Approval and admin pages
 Brain authorization server --app credentials--> (B4) Microsoft Graph (membership on refresh)
 [Operator] --just-in-time, recorded--> (B8) Hosts, containers, volumes, backups, logs
```

- B1: untrusted client and browser to the brain's authorization server.
- B2: untrusted agent to the MCP endpoint. Everything in a request is untrusted except the validated token.
- B3: PEP to PDP. The PDP is trusted to decide, not trusted to be available or well-formed.
- B4: brain to directory. Trusted for identity facts, not for availability.
- B5: application to storage. Storage is not trusted to keep data confidential or unmodified (CA3, CA4); the application seals class S fields and binds them to their row.
- B6: brain to an embedding provider. Item text crosses only if the admin configured it.
- B7: human-only pages. Must not be drivable by an agent through MCP, and a browser-driving agent must not complete widening actions without the human (REQ-SEC-048).
- B8: operator to infrastructure. The operator is trusted to run the service, not trusted with data: no standing access, every access recorded, and the customer told in writing what the operator can still do.
- B9: brain to key provider. Trusted to hold the KEK and log its use; not trusted to be available (fail closed after the bound in CRYPT-034).

## 5. STRIDE by component

The I (disclosure) column of every component includes its logs, statement logs, traces, error reports and query text, mitigated by CRYPT-070 and SEC-047 unless a row says more.

| Component | S (spoofing) | T (tampering) | R (repudiation) | I (disclosure) | D (denial) | E (elevation) |
|---|---|---|---|---|---|---|
| MCP endpoint | Identity from request fields; foreign tokens. **M:** PRIN-010, PRIN-019, SEC-001. | Forged provenance or status in tool arguments. **M:** SEC-020, SEC-023, TOOL-006. | Agent denies writing. **M:** SEC-021, SEC-047. | Hidden items via search, get, counts, citations, errors, `unavailable` versus `not_found`, subscriptions, extension fields. **M:** AUTHZ-021, AUTHZ-030 to 043. | Bulk writes fill queues. **M:** AUTHZ-003, SEC-041 item 2, rate limits (reference server). | Agent approves, restores or grants itself; agent without a grant acts on steward tools. **M:** SEC-025, AUTHZ-011, AUTHZ-013, AUTHZ-042. |
| Authorization server | Lookalike CIMD, loopback impersonation, DCR self-assertion. **M:** PRIN-012, PRIN-013, SEC-004, SEC-005. | Redirect or code injection. **M:** SEC-005 (PKCE, exact redirect, `iss`). | | Token leakage in logs, URLs or a store dump. **M:** MCP token handling (no tokens in query strings), SEC-015 (hashed at rest), CRYPT-070. | CIMD fetch abuse (SSRF, slow documents). **M:** SEC-005. | Stale membership kept past removal. **M:** SEC-008, SEC-009, SEC-011. |
| PDP | | Tampered decision in transit. **M:** PDP is local or mutually authenticated (reference server). | | Per-item decision failures used as an existence oracle. **M:** AUTHZ-043. | PDP outage. **M:** AUTHZ-019 (deny). | Agent constraint silently dropped by a PDP that ignores context. **M:** AUTHZ-018. |
| Item store, keyring, search projection, embeddings | | Direct writes bypassing the flow; a table owner bypasses RLS (CA4). **M:** RLS as second line; AAD binding of org, record, field, version and key (CRYPT-022) makes moved or edited sealed rows unreadable (TC-CRYPT-006, 007). | | Projection or embedding rows of deleted items; vector search over hidden rows; dumps and backups read by CA2, CA3. **M:** AUTHZ-020, SEC-042, CRYPT-054, CRYPT-062, CRYPT-010 to 012. | Projection rebuilding after a restore. **M:** CRYPT-012 (explicit `unavailable`, never a partial result), AUTHZ-043. | |
| Key provider | Brain identity at the provider stolen. **M:** CRYPT-091 (wrap and unwrap only), CRYPT-082. | KEK policy changed or key deleted. **M:** CRYPT-091, purge protection (`crypto/operator-access.md`). | Key use not attributable. **M:** CRYPT-044, CRYPT-072, provider audit logs. | Operator exports the KEK (provider-managed mode). **M:** CRYPT-101, CRYPT-102 (non-exportable), CRYPT-103 (logged use). | Provider unreachable. **M:** CRYPT-034, CRYPT-002 (deny after the bound). | |
| Approval and admin pages | Browser-driving agent clicks confirm, delete, restore, rollback or erase. **M:** SEC-026, SEC-027, SEC-048, SEC-049. | CSRF; approving a different version, proposal or selection than shown. **M:** SEC-028, SEC-029, SEC-049. | Steward denies approving. **M:** SEC-047, provenance approver. | Page shows items to non-stewards; admin as superuser; withhold reasons naming hidden sources. **M:** AUTHZ-032 on pages, PRIN-018, AUTHZ-033. | | Removed steward approves; laundering via approval; derived-scope steward restores over the source steward. **M:** PRIN-016, SEC-030, SEC-035 to 037, SEC-050, SEC-053. |
| Directory link (Graph) | Cross-tenant or guest users. **M:** PRIN-005, PRIN-006. | | | Over-broad Graph permissions. **M:** least-privileged permissions (open-questions Q1). | Graph outage. **M:** SEC-011 (deny, keep refresh token). | Overage or hidden groups misread as membership. **M:** SEC-010, SEC-012. |
| Logs, telemetry, audit | | Log tampering. **M:** CRYPT-071 (append-only, tamper-evident). | **M:** SEC-047. | Content, query text, tokens or directory identifiers in logs or traces (CA6). **M:** CRYPT-070, SEC-047, AUTHZ-040. Read audit (kept 90 days) as a reading-habits record. **M:** CRYPT-073, CRYPT-074. | | |
| Operator access (T9) | Engineer uses shared or standing credentials. **M:** CRYPT-092 (just-in-time, recorded). | Unreviewed image deployed to read data. **M:** CRYPT-093 (signed CI images, deployment log for the customer). | Access not attributable. **M:** CRYPT-092, CRYPT-072. | Operator reads data while the service runs. **M:** CRYPT-092, CRYPT-094, CRYPT-095, CRYPT-097; residual R8. | | Admin role used as a read path for support. **M:** PRIN-018, CRYPT-094. |

## 6. Abuse cases

Each abuse case lists the actor, the path, the mitigation and the tests.

| ID | Abuse case | Mitigation | Tests |
|---|---|---|---|
| AB01 | T1 searches for keywords from another user's private item. | AUTHZ-002, AUTHZ-020, AUTHZ-030 | TC-LEAK-001, 002 |
| AB02 | T1 in Sales enumerates Finance items by ID, search, counts or scope list. | AUTHZ-030 to 036 | TC-LEAK-004, 005, 012, 017 |
| AB03 | T1 sends `user_id`, `on_behalf_of` or a spoofed `clientInfo` to act as someone else or as a trusted agent. Same class as the Letta self-asserted header flaw (CVE-2026-77937). | PRIN-010, PRIN-019 | TC-AUTH-020, 021 |
| AB04 | T2 (agent for a Finance member) reads a Finance item, writes a summary and proposes it to the org; the org steward is not in Finance. | SEC-035 to 037, AUTHZ-022 | TC-LEAK-030 to 034 |
| AB05 | T2 calls `brain_approve` on its own proposal, or sends `status: published` in `brain_remember`. | SEC-023, SEC-025, AUTHZ-013 | TC-POIS-003 to 005 |
| AB06 | T2 in a steward's browser clicks confirm on the approval page. | SEC-027, SEC-048 | TC-POIS-010, 027 |
| AB07 | T2 writes forged provenance (other writer, `agent_written: false`, approver set). | SEC-020, SEC-021 | TC-POIS-006 |
| AB08 | T3 hosts a lookalike client or binds a loopback port as a known client, gets a user to sign in, and reads shared knowledge. | PRIN-012, PRIN-013, AUTHZ-012, SEC-004, SEC-061 | TC-AUTH-013 to 016, 026 |
| AB09 | T4 removed from a Finance group keeps reading Finance through a live refresh token. | SEC-008 to 011 | TC-AUTH-005 to 010 |
| AB10 | T8: Graph down, so the brain falls back to the last known membership or the token's `groups` claim. | SEC-010, SEC-011 | TC-AUTH-007, 008, 009 |
| AB11 | T5 admin reads another user's private items or a group they are not in. | PRIN-018 | TC-LEAK-022 |
| AB12 | T5 steward removed from the scope approves through an old page. | PRIN-016, SEC-030 | TC-POIS-012 |
| AB13 | T7 replays a token from another deployment or signs in from another Entra tenant, or as a guest. | PRIN-001, PRIN-002, PRIN-005, PRIN-006, SEC-001 | TC-LEAK-040 to 043 |
| AB14 | T1 cites a hidden item ID as a source and reads the error to confirm it exists. | AUTHZ-034 | TC-LEAK-015 |
| AB15 | T1 subscribes to changes and receives events for hidden items. | AUTHZ-021 | TC-LEAK-018, 019 |
| AB16 | T2 deletes or supersedes org knowledge at scale, possibly by driving the steward's browser through the delete link. | SEC-033, SEC-040, SEC-048, AUTHZ-041, AUTHZ-042 | TC-POIS-014 to 016, 027 |
| AB17 | A poisoned agent writes many items; the steward needs to undo them. | SEC-041, SEC-038, SEC-054 | TC-POIS-020 to 023, 029, 030 |
| AB18 | A deleted item survives in the vector index, a cache or a restored backup. | SEC-042, AUTHZ-039, CRYPT-054 (data key destroyed at delete), CRYPT-062 (erasure log replay on restore) | TC-LEAK-050, 051, TC-CRYPT-002, 004, 005, 012 |
| AB19 | Erased person still identifiable in provenance; or rollback by writer breaks after erasure. | SEC-043, SEC-046, CRYPT-050 to 053 | TC-LEAK-052, TC-POIS-023 |
| AB20 | Recycled email gives a new employee the old one's private items. | PRIN-003, PRIN-004 | TC-AUTH-019 |
| AB21 | PDP returns an error or an unexpected shape and the PEP treats it as allow, or skips the agent check. | AUTHZ-018, AUTHZ-019 | TC-LEAK-060, 061 |
| AB22 | Shared HTTP cache or MCP client cache serves one user's results to another. | AUTHZ-039 | TC-LEAK-020 |
| AB23 | Approval link forwarded to another steward or a non-steward, or the reference in the link swapped. | SEC-025, SEC-028, AUTHZ-032 | TC-POIS-008, 009 |
| AB24 | Notification to admin about an unstewarded scope includes the item title. | AUTHZ-040, AUTHZ-031 | TC-LEAK-023 |
| AB25 | T1 proposes junk into every scope to flood stewards. | AUTHZ-003 | TC-POIS-017 |
| AB26 | Stored prompt injection in an approved item steers later readers to exfiltrate. | Structural only: SEC-022 (trust level and provenance returned), human approval. Content detection is a non-goal. | TC-POIS-024 (labels present) |
| AB27 | Two-step laundering: alice reads a Finance item, writes a private note, and after the observation window proposes the note (or an item citing it) to the org. | SEC-050 (closure through own private versions), SEC-057 (snapshot persists) | TC-LEAK-037 |
| AB28 | A superseded org version derived from a Finance item stays readable after the Finance item is deleted, and a rollback could republish it. | SEC-038 (cascade covers superseded and follows `supersedes`), SEC-054 | TC-LEAK-038, TC-POIS-030 |
| AB29 | T2 drives a steward's signed-in browser to confirm a shared delete, declassification, restore, rollback or erasure. | SEC-048, SEC-049 | TC-POIS-027 |
| AB30 | During a PDP fault, T1 calls `brain_get` on candidate IDs; `unavailable` for existing IDs and `not_found` for random ones tells them which exist. | AUTHZ-043 | TC-LEAK-039 |
| AB31 | Rollback of a poisoned correction republishes an older version that held a secret or personal data the correction had removed. | SEC-054 | TC-POIS-030 |
| AB32 | A compromised agent files hundreds of proposals to the org; rollback of the agent leaves them in the stewards' queue. | SEC-041 item 2 | TC-POIS-029 |
| AB33 | A source steward deletes a source to destroy another user's pending proposal, or a proposal with a removed source is approved with a stale declassification. | SEC-051, ERA-001 | TC-LEAK-070 |
| AB34 | A steward reads another writer's unreviewed pending version and launders it into a broader scope, declassifying it themselves. | SEC-052 | TC-LEAK-071 |
| AB35 | An org steward restores a version withheld because its Finance source was deleted, without anyone in Finance agreeing. | SEC-053 | TC-POIS-033 |
| AB36 | A newly seen or impersonating client calls `brain_reject` or `brain_list_pending` for a steward and reads every pending item in the queue. | AUTHZ-042 | TC-POIS-028 |
| AB37 | Item history shows a `withhold` event or a reason text that names a hidden source, or an erasure event that tells readers the writer asked to be forgotten. | AUTHZ-033 | TC-LEAK-073 |
| AB38 | T9 operator reads item content from a host, a dump or a backup, or deploys an image that does. | CRYPT-010, CRYPT-090 to 097, CRYPT-100 to 105 | TC-CRYPT cases in `crypto/conformance-cases.md` |
| AB39 | A writer keeps a private note from a group item, the group steward deletes the item, and the writer proposes the note into the org or another group. | SEC-036, SEC-037; WRT-037 | TC-POIS-036, 037, 039 |
| AB40 | A token or metadata invents extra OAuth scopes (for example a confidential scope name or `admin`) that a client requests to widen access or that leak scope names. | SEC-007, SEC-058, AUTHZ-035 | TC-AUTH-025 |
| AB41 | Content derived from an item that was itself declassified from a group comes back through restore or proposal after the group steward deleted the original, because only the direct (compatible) intermediate is checked. | SEC-037, SEC-053, SEC-059; WRT-037, WRT-061 | TC-POIS-040, 041 |
| AB42 | T6 guesses a built-in password online, or fails 100 times on purpose to lock out the sole admin, possibly rotating `X-Forwarded-For` to evade the per-source limit or timing responses to find valid account names, or asks the operator's support to re-enable the account for another run. | SEC-017, SEC-062, SEC-063, SEC-064, CRYPT-110 | TC-AUTH-030, 031 |
| AB43 | T9, or an attacker holding the operator's support tooling, uses a re-enable or another support action to let someone in: enrols an authenticator on an admin, changes their recovery address, adds a membership or issues a session, then signs in and grants scopes. | SEC-062 item 4, CRYPT-097, CRYPT-110 | TC-AUTH-030 (g); operational parts by operations review (`crypto/operator-access.md` section 5.5) |
| AB44 | The conformance harness's SSRF exemption, test trust anchor or signing hook reaches production: a release build ships with it, an operator deploys a test-build image to production (tag confusion), or an operator, or T9, turns it on in a build where it exists. T3 or T6 can then make the server's CIMD fetch reach the exempted host name, which in a real deployment may be an internal service, or forge tokens through the signing hook. If the harness trust anchor were trusted beyond the CIMD fetch (for example added to the process-wide trust store), anyone holding its private key could impersonate the identity provider (forged sign-ins) or the key provider (an `unwrap` answer that hands over the org key). | SEC-005, SEC-068 (test build only, not enableable by any configuration source, trust anchor generated per run and trusted only for the CIMD fetch to the exempted host name, never process-wide, never for the identity provider or the key provider, signing hook on loopback or behind a harness credential with every use logged), CRYPT-035; harness hosting rule in `conformance-cases.md` (one host name matched as sent) | TC-AUTH-034 (release gate); TC-AUTH-014 (c), (c2), (c3); TC-AUTH-036; TC-AUTH-002 |
| AB45 | T6 forges access tokens with private key material leaked through the published JWK Set; by signing with HS256 keyed with a published public key; with a key the token names in its own header (`jwk`, `jku`, `x5u`, `x5c`); with a signing key that stays accepted after it is known to be compromised, or that a restart or restore brings back; or through a test-build signing hook left in a release image. T6 impersonates a `private_key_jwt` client with a client assertion that names its own key in its header. | SEC-001, SEC-007, SEC-065 (only a new key after a restore), SEC-066, SEC-067 (rotation and revocation actions, revoking the current key rotates at once, CLI actions local only and logged), CRYPT-020 (asymmetric signatures only), CRYPT-031 (signing key a separate root, held in the key provider or wrapped) | TC-AUTH-002, 004, 029, 034, 035 |
| AB46 | T5 (an admin acting beyond their role), or T1 or T2 holding a user's page session, or an agent misled by injected content into calling a change with its user's access token, redirects a built-in account's email address, or the addresses of every admin, to a mailbox they control, so that a re-enable of REQ-SEC-062 item 4 is notified only there and nobody sees it in the brain; or uses the address to sign in or to reset a password; or uses a link in a change notice to undo a change from a recycled old mailbox; or has a mail scanner confirm an address by following its link. | PRIN-024 (only an admin, or the holder for their own account, changes it, in the browser session with fresh sign-in and never with an access or device token; after setup no operator command changes it; every change audited, announced to the previous address with the new address masked, and shown to the holder at next sign-in; a new address used for notices only after its confirmation page is submitted by POST), PRIN-025 (not a sign-in name, no reset or recovery by email, no message link that changes or confirms the address other than the confirmation link), SEC-048 (fresh sign-in for an email change), SEC-069 (admin page lists accounts notices cannot reach, admins first) | TC-AUTH-030 (g), (g1) to (g4), (l) |
| AB47 | T2 (agent for a Finance member) reads a Finance item shortly before an operator restores the deployment, and writes a summary for the org scope right after it, when the read log no longer holds the read; or an admin raises the window during the pause so that the first writes after it look back past the restore. | SEC-071, SEC-057, CRYPT-062, CRYPT-118 | TC-LEAK-080 |
| AB48 | T5 (an admin acting beyond their role), or T1 or T2 holding an admin page session, switches the laundering check off: sets the window to zero or minutes, or lowers it and raises it again to skip the delay, then has an agent read group items and write a summary for the org scope. | SEC-072, SEC-048, CRYPT-118 item 3 | TC-LEAK-081, TC-POIS-027 |
| AB49 | A steward reads another writer's pending version on the approval page, or a withheld version on the admin page, then asks an agent to write it up for a wider scope with no declared source. | SEC-070 item 5, SEC-035 to 037, SEC-052, SEC-059 | TC-LEAK-082 |

## 7. Residual risk (v0.1)

| ID | Residual risk | Why accepted | Revisit |
|---|---|---|---|
| R1 | Timing and ranking side channels can hint at hidden items. | Out of scope by scope section 9. | After v0.1, per-scope indexes or noise. |
| R2 | A human retells group knowledge into an org item outside the observation window and without a recorded source. | Humans can always disclose; the steward still reviews. | Similarity tool for stewards (open-questions Q4 option B). |
| R3 | Stored prompt injection inside approved content. | Content detection is a non-goal; human review and provenance reduce it. | Content scanning, egress controls in clients. |
| R4 | Loopback (A3) client impersonation. | MCP spec says CIMD cannot prevent it; mitigated by warnings and default grants. | Client attestation, DPoP. |
| R5 | Directory changes take up to about 15 minutes. | Token lifetime of 15 minutes with a Graph check on refresh. | Shared Signals / CAEP push revocation. |
| R6 | Entra Conditional Access is evaluated only at brain sign-in. | Bounded by the absolute session lifetime (24 hours by default). | EMA / ID-JAG (open-questions Q1 option C). |
| R7 | Personal data about an erased person inside shared items, and copies outside the server (client history, model provider caches, an admin-configured embedding provider). | Published items stay as company knowledge; outside copies are out of the server's reach (SEC-045, CRYPT-057). | DLP or label integration. |
| R8 | The operator of a deployment run for the org (T9) could read data while the service runs, because the running application holds unwrapped keys. This is a v0.1 risk for the first enterprise deployment, not only a later hosted-service risk. | Controls make access visible, not impossible: no standing access, just-in-time recorded access, signed images, key use logged, and the customer told in writing which mode applies (CRYPT-092 to 097, CRYPT-100 to 105). With bring your own key the customer can also stop the service by disabling the KEK; in the provider-managed mode that kill switch is the operator's, which is part of the written disclosure. | Attested key release (confidential computing), customer-run deployments. |
| R9 | Over-taint from observed sources and the closure through private notes (SEC-050) makes approvals slower; cascades along `supersedes` also withhold good corrections of a removed source. | Security over convenience; a steward restores in one step. | Tune the window with the first deployments. |
| R10 | A restore the server cannot detect brings back a read log store whose marker still matches the item store's (SEC-071 item 4): both stores copied and restored together outside the documented procedure (a volume snapshot, a file system copy, promotion of a lagging replica), or the read log store alone restored from an older copy. No write pause starts, and reads made between the copy and the restore are not observed sources of writes made in the next window. Every other restore pauses version-creating writes for one window (SEC-071, CRYPT-062, TC-LEAK-080). | The server cannot tell a store brought back as it was from one that never left, and the read log is personal data that must not be copied elsewhere to compare (SEC-057, CRYPT-016). Operators restore only through the documented procedure and keep snapshots no longer than the window (CRYPT-118 item 2). | A restore counter held where the operator cannot roll it back (for example in the key provider), compared at startup. |
| R11 | A derived-scope steward who restores a withheld version learns that further confirmations are needed, which hints that the version had a source in a scope they cannot see. | One bit, only to a steward, only after a removal. Accepted by the project owner on 2026-11-28 as a known limit (`access-model.md` section 5.1); no uniform delay in v0.1. | Only if a deployment reports the hint being used to map hidden scopes. |
| R12 | A gap in a chain's `version` numbers shows a scope member that a version published to that same scope was later withheld, deleted or erased. | The removed version was published to the same audience; the number is frozen at publication, so the gap reveals neither the reason nor the time (REQ-ITEM-022, AUTHZ-031). | Drop `version` from results if stewards report gaps as sensitive. |
| R13 | A steward who read another writer's pending version as a steward of its target scope, and kept a private note, can declassify that note elsewhere after the writer withdraws the version; the writer has no say. | Deliberate disclosure by a human steward of the same scope (R2 class), accepted by the project owner on 2026-11-28. | Count withdrawn or rejected pending sources as removed and require a steward other than the proposer. |
| R14 | An admin who controls a mailbox (or a look-alike domain) can change an account's email address to it and use the confirmation link, so later notices of REQ-SEC-062 item 4 for that account reach only that mailbox. | Every change is audit-logged, announced to the previous address and shown to the account holder at next sign-in, which only the holder can dismiss (PRIN-024), so the holder learns of the redirect; an admin can already act against the org in many ways (T5). | Confirmation by the account holder signed in, or a second admin's approval of address changes on admin accounts. |
