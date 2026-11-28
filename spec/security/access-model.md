# BrainProtocol v0.1: principal and permission model

Status: first draft (BP-5), 2026-11-28. Normative unless marked informative.
Owner: authz-architect. Companion files: `threat-model.md`, `conformance-cases.md`, `open-questions.md`.

## 0. Conventions

The key words MUST, MUST NOT, REQUIRED, SHALL, SHALL NOT, SHOULD, SHOULD NOT, RECOMMENDED, MAY and OPTIONAL are to be interpreted as described in RFC 2119 and RFC 8174 when, and only when, they appear in all capitals.

Requirement IDs in this file use three prefixes:

- `BP-PRIN-nnn`: principals and how they are identified.
- `BP-AUTHZ-nnn`: permission model, evaluation and non-disclosure.
- `BP-SEC-nnn`: sign-in, tokens, freshness, write lifecycle security, erasure.

A requirement tagged **[pending Qn]** follows a recommendation in `open-questions.md` that the project owner has not yet ruled on. It is written as recommended so that tests can be drafted, and it changes if the ruling differs.

This file depends on the core specification (item model, write flow, retrieval, erasure sections). Where it names an item field or state (for example `status`, `scope`, `supersedes`, `sources`), the core specification defines the field; this file defines who may see or change it.

### 0.1 The overriding rule

**BP-AUTHZ-001.** A server MUST NOT disclose any item, or any part of an item, to a principal that this model does not permit to read it. When any input to an access decision is missing, unknown, stale, malformed or errors, the decision MUST be deny. No configuration option MAY change this.

Every other requirement in this file is a consequence of BP-AUTHZ-001. When two requirements appear to conflict, the reading that discloses less wins.

## 1. Terms

- **Server**: a BrainProtocol server. It contains a resource server (the MCP endpoint), an authorization server (the brain's own OAuth front door), a policy decision point (PDP), the item store and search index, the approval page and the admin page.
- **Org**: the organisation a deployment serves. v0.1 has one org per deployment.
- **User**: a human with an account in the org's directory (built-in or enterprise identity provider).
- **Group**: a set of users, defined in the directory.
- **Scope**: a visibility container defined in the brain: the `private` scope of each user, zero or more group scopes, and one org scope.
- **Agent**: the OAuth client a request comes through (Claude, ChatGPT, a custom app).
- **Steward**: a user assigned by an admin to approve items into one scope.
- **Admin**: a user who manages scopes, stewards and agent grants.
- **Request context**: the pair (user, agent) plus org, session and token facts, derived only from a verified token.
- **Effective permission**: what the user may do AND what the agent is granted, minus any explicit deny.

## 2. Principals

### 2.1 Org

**BP-PRIN-001.** Every principal, scope, item, grant and token MUST carry the identifier of exactly one org. The server MUST reject any token, item reference or grant whose org identifier differs from the deployment's org.

**BP-PRIN-002.** v0.1 deployments serve one org. A server MUST NOT accept tokens issued by another deployment's authorization server, even if both deployments use the same upstream identity provider tenant.

### 2.2 User

**BP-PRIN-003.** A user principal identifier MUST be stable, immutable and never reassigned. It MUST be derived from the directory's immutable subject identifier:

- Built-in directory: a server-generated random identifier created with the account.
- Entra ID: the pair (`tid`, `oid`) from a validated ID token. `oid` is immutable and never reused, and differs per tenant (Microsoft, ID token claims reference).
- Other OIDC providers: the pair (`iss`, `sub`).

**BP-PRIN-004.** A server MUST NOT identify, match, link or merge user principals by email address, UPN, `preferred_username`, display name or any other mutable attribute. Microsoft states that `email` and `preferred_username` are mutable and must not be used for authorization. A recycled email address MUST NOT give a new person access to a former person's items.

**BP-PRIN-005.** In Entra ID mode the server MUST accept users only from the configured tenant. It MUST validate that the ID token's `tid` equals the configured tenant ID and MUST NOT use the `common` or `organizations` endpoints for sign-in.

**BP-PRIN-006.** Guest accounts (Entra `userType` Guest, or users whose home tenant differs from the configured tenant) MUST be denied by default. An admin MAY admit guests explicitly. An admitted guest is a user like any other and gets no access through their home tenant.

### 2.3 Group and scope

**BP-PRIN-007.** Scopes are brain objects. A group scope MUST be defined by an admin in the brain and mapped to one or more directory groups. A directory group that is not mapped to a scope grants nothing.

**BP-PRIN-008.** A user is a member of a group scope if the directory reports them as a transitive member of at least one of the scope's mapped groups at the most recent successful freshness check (section 4). A user is a member of the org scope if they are an active, admitted user of the org. Each user is the only member of their own private scope.

**BP-PRIN-009.** A scope with no mapped groups, or whose mapped groups the server cannot resolve, MUST have no members.

### 2.4 Agent

**BP-PRIN-010.** The agent principal of a request MUST be the OAuth client identifier recorded in the access token by the brain's authorization server at issuance. It MUST NOT be taken from any request field, header, MCP `_meta` value (including `clientInfo`), tool argument or user-agent string.

**BP-PRIN-011.** The server MUST keep an agent registry. Each entry records: client identifier, registration kind (pre-registered, client ID metadata document, dynamic registration), client authentication method, redirect URI hosts, assurance level, status (`new`, `approved`, `blocked`), first-seen time and grants.

**BP-PRIN-012.** Assurance levels, from strongest to weakest:

| Level | Registration and client authentication | Why |
|---|---|---|
| A1 | Pre-registered confidential client, or client ID metadata document with `private_key_jwt` | The client proves possession of a secret or key. |
| A2 | Client ID metadata document, public client, with only HTTPS redirect URIs on the document's own host | The document URL and redirect host bind the identity to a domain. |
| A3 | Client ID metadata document or pre-registration with loopback-only redirect URIs | Any local process can bind a loopback port and claim the identity (MCP authorization security considerations: "Client ID Metadata Documents cannot prevent localhost URL impersonation by themselves"). |
| A4 | Dynamic client registration | Client metadata is self-asserted at registration. |

**BP-PRIN-013.** Display names in client metadata are self-asserted. Wherever the server shows an agent to a human (consent page, admin page, approval page), it MUST show the client identifier's host and the redirect URI host next to any display name, and MUST show a warning for A3 and A4 clients.

**BP-PRIN-014.** Tokens without a human user (for example the `client_credentials` grant) MUST be rejected in v0.1. Autonomous agents are out of scope. (Claude also does not support `client_credentials` for connectors.)

### 2.5 Steward

**BP-PRIN-015.** A steward role is a binding (user, scope) created by an admin on the admin page. The org scope's stewards are the admins. A private scope has no steward.

**BP-PRIN-016.** A steward role is effective only while the steward is a current member of the stewarded scope. A steward who loses membership loses the role for every purpose, without an admin action.

### 2.6 Admin

**BP-PRIN-017.** Admin is an org-level role assigned in the brain (in enterprise mode it MAY be mapped to a directory group). The first admin is set at installation.

**BP-PRIN-018.** Admin is not a read override. An admin reads items only through the same rules as any user: membership of the item's scope, or ownership of a private item. An admin MAY see scope-level aggregates that this model explicitly allows (BP-AUTHZ-031) but never another user's private items, nor titles or content of items in scopes the admin is not a member of. v0.1 has no break-glass read.

### 2.7 Request context

**BP-PRIN-019.** For every MCP request the server MUST build the request context only from the validated access token and server-side state keyed by it: user principal, agent principal, org, session identifier, token issue and expiry time, and the membership snapshot of the session (section 4). Any request field that names a user, group, scope membership, role, agent or org (for example `user_id`, `on_behalf_of`, `as_user`) MUST NOT change the request context. The server SHOULD reject such a request.

**BP-PRIN-020.** A client acts on behalf of a user only through a token whose subject is that user, issued by the brain's authorization server. In v0.1 that is the sign-in flow of section 3.1, used by stock clients and custom apps alike. RFC 8693 token exchange (section 3.6) is specified for a later version. There is no other on-behalf-of mechanism.

## 3. Sign-in and tokens

### 3.1 The brain's authorization server (front door)

**BP-SEC-001.** [pending Q1] A server MUST act as the OAuth 2.1 authorization server for its own MCP endpoint and issue its own access tokens. The MCP endpoint MUST accept only tokens issued by this authorization server with an audience equal to the endpoint's canonical URI (MCP 2026-07-28 authorization, token handling; RFC 8707). Tokens issued by Entra ID, Okta or any other party MUST be rejected at the MCP endpoint (no token passthrough).

**BP-SEC-002.** The authorization server MUST authenticate users by delegating to the configured directory: OIDC authorization code flow with PKCE to Entra ID (or another OIDC provider), or the built-in directory. In both cases the result is a user principal per BP-PRIN-003.

**BP-SEC-003.** The authorization server MUST support client ID metadata documents (CIMD) for public clients (`token_endpoint_auth_method` `none`) and for `private_key_jwt`, and MUST support pre-registered clients. It MUST advertise `client_id_metadata_document_supported: true`, `none` and `private_key_jwt` in `token_endpoint_auth_methods_supported`, and `code_challenge_methods_supported: ["S256"]`. Claude selects CIMD only when both of the first two are advertised; ChatGPT prefers CIMD and authenticates with `none` or `private_key_jwt`.

**BP-SEC-004.** Dynamic client registration MUST be disabled by default. If an admin enables it, clients registered that way are assurance level A4 and MUST NOT receive any grant beyond the new-agent default (BP-AUTHZ-012) unless an admin grants it explicitly after a warning.

**BP-SEC-005.** The authorization server MUST: require PKCE with S256; validate redirect URIs by exact match against the registration or the fetched metadata document; validate that a CIMD document's `client_id` equals its URL; include `iss` in authorization responses and advertise `authorization_response_iss_parameter_supported: true` (RFC 9207); bind the issued token's audience to the `resource` parameter; guard CIMD fetches against SSRF (no private, loopback or link-local targets; size and time limits); and show the client host and redirect host on the consent page.

**BP-SEC-006.** The consent page MUST state that the agent will act as the signed-in user and list what the agent is granted in this org. Consent MUST NOT widen the agent's grants; grants come only from the admin (BP-AUTHZ-011).

### 3.2 Access token contents

**BP-SEC-007.** An access token MUST carry: issuer (the brain), audience (the MCP endpoint canonical URI), subject (the user principal), client identifier (the agent principal), org identifier, session identifier, issue time, expiry and a unique token identifier. It MUST NOT carry group memberships, scope memberships, roles or grants; these are server-side state evaluated per request.

**BP-SEC-008.** An access token's lifetime MUST NOT exceed 15 minutes (decision #14). An admin MAY configure a shorter lifetime.

### 3.3 Refresh and freshness

**BP-SEC-009.** On every refresh, and at initial sign-in, the authorization server MUST re-establish the user's directory facts before issuing an access token:

1. The account exists, is enabled, and (Entra) its sign-in sessions were not revoked after the brain session began (`signInSessionsValidFromDateTime`).
2. Transitive membership of every directory group mapped to any scope.

Only if all checks complete successfully MAY a new access token be issued, and the result becomes the session's membership snapshot.

**BP-SEC-010.** In Entra ID mode the server MUST resolve membership through Microsoft Graph with its own application credentials (for example `checkMemberGroups`, which is transitive, takes at most 20 group IDs per request, and needs `User.ReadBasic.All` and `GroupMember.Read.All` as application permissions for other users). It MUST NOT use the `groups` claim of the ID token for authorization, so the groups overage case (more than 200 groups in a JWT, where Entra omits the claim and returns `_claim_names` / `_claim_sources` or `hasgroups`) and claim filtering settings cannot change a decision.

**BP-SEC-011.** If Graph (or the built-in directory) is unreachable, times out, throttles, returns an error for any batch, or returns a partial answer, the refresh MUST fail and no access token MAY be issued. The server SHOULD answer with a server error that keeps the refresh token usable for a later retry, rather than `invalid_grant`, so an outage does not force every user to sign in again. Access continues to be denied until a check succeeds.

**BP-SEC-012.** A mapped group whose membership the server's Graph credentials cannot evaluate (for example a hidden-membership group without `Member.Read.Hidden`, for which Graph silently omits the group from the answer) MUST be treated as unresolvable: BP-PRIN-009 applies, and the admin page MUST show the scope as broken. Admin tooling SHOULD refuse to map such a group.

**BP-SEC-013.** Directory facts used for a decision MUST be no older than the access token's lifetime plus a clock skew of at most 60 seconds. Brain-held state (scope definitions and mappings, steward roles, agent grants and status, item state) MUST be evaluated live on every request; a change to it MUST take effect on the next request, not at the next refresh.

**BP-SEC-014.** In built-in directory mode, membership and account status MUST be read live on every request.

**BP-SEC-015.** Refresh tokens issued to public clients MUST be rotated on use (MCP 2026-07-28 authorization security considerations). Reuse of a rotated refresh token MUST revoke the whole session family. A session MUST have an absolute lifetime after which the user signs in to the directory again [pending Q5, recommended default 24 hours].

**BP-SEC-016.** Signing out, an admin "revoke sessions" action, blocking the agent, or disabling the user in the brain MUST revoke the affected sessions; the next request with an existing access token MUST be denied (BP-SEC-013 applies because sessions are brain-held state).

### 3.4 Built-in directory

**BP-SEC-017.** The built-in directory MUST store passwords with a memory-hard hash (Argon2id or scrypt), MUST offer a second factor (TOTP or WebAuthn), and SHOULD require one for admins and stewards. It is the identity provider for the same front door; the rest of this model does not change.

### 3.5 Enterprise-Managed Authorization (informative for v0.1)

Clients that support the MCP Enterprise-Managed Authorization extension present an ID-JAG through the RFC 7523 jwt-bearer grant. v0.1 does not require it. If a server adds it later, the identity in an identity-provider-issued ID-JAG maps to a user principal by (`iss`, `sub`) and BP-PRIN-004 still applies. Claude-issued assertions identify users by email only, which BP-PRIN-004 forbids unless the email is on a domain the org has verified; this needs its own ruling before support is added.

### 3.6 Token exchange (extension layer, specified, not tested in v0.1)

User ruling 2026-11-28: the design partner's custom app signs users in through the brain like a stock client, so token exchange is not needed for v0.1. This section stays as the specification for a later version; v0.1 servers MAY omit it and its case (TC-AUTH-022) is not part of the v0.1 release gate.

**BP-SEC-018.** If a server supports RFC 8693 token exchange, the `subject_token` MUST be a token whose audience is the brain's authorization server, the requesting client MUST be authenticated (A1), and the issued token MUST name the user as subject and the requesting client as current actor (`act`). For access control the server MUST consider only the top-level claims and the current actor; nested `act` claims are informational only (RFC 8693 section 4.1). The current actor is the agent principal.

## 4. Permission model

### 4.1 Actions

| Action | Meaning |
|---|---|
| `read` | Learn anything about an item: existence, ID, content, metadata, provenance, counts that include it. Search, get, list, citations, change notifications. |
| `write_private` | Create an item in the user's own private scope. |
| `propose` | Ask that a private item be published into a group or org scope. |
| `supersede` | Propose a new item that replaces an existing one. |
| `reject` | Decline a pending proposal. |
| `delete` | Remove an item (BP-SEC-040). |
| `approve` | Publish a pending item into its target scope. Human only, on the approval page. |
| `declassify` | Confirm, as steward of a source scope, that content derived from that scope may go to a broader scope (section 6.4). Human only, on the approval page. |
| `rollback` | Withdraw everything a given user or agent wrote in a scope. Human only, on the admin page. |
| `erase` | Personal-data erasure (section 6.6). Admin only, on the admin page. |
| `manage` | Change scopes, mappings, stewards, agent grants and status. Admin only, on the admin page. |

### 4.2 What the user may do

**BP-AUTHZ-002.** User permissions for an item with scope `S`, owner `O` (the human writer) and core status `status`:

| Status | `read` | Other actions |
|---|---|---|
| private | user == O | O: `propose`, `delete`. |
| pending | user == O; or a steward of the target scope, subject to BP-AUTHZ-022 | O: withdraw, `delete`. Steward of target: `reject` (agent or page), `approve` (page only). |
| published | user is a member of S | Member of S: `supersede`. Steward of S: `delete`, `rollback`. |
| superseded | user is a member of S | none |
| withheld (section 6.5) | nobody through retrieval; stewards of S on the admin page | Steward of S: restore or `delete`. |
| erased | nobody | none |

**BP-AUTHZ-003.** A user MAY propose an item only into a scope they are a member of.

### 4.3 What the agent is granted

**BP-AUTHZ-010.** An agent grant is a tuple (agent, scope selector, action set, effect). Scope selectors: `private` (the signed-in user's own private scope), `scope:<id>`, `groups` (every group scope), `org`. Grantable actions: `read`, `write_private`, `propose`, `supersede`, `reject`, `delete`. Effect: `allow` or `deny`.

**BP-AUTHZ-011.** Only an admin MAY create, change or remove agent grants, and only on the admin page. No MCP tool, extension method or token claim MAY create, widen or remove a grant.

**BP-AUTHZ-012.** [pending Q3] A newly seen agent (status `new`) MUST receive exactly: `allow` {`read`, `write_private`, `delete`} on `private`. It MUST NOT read group or org scopes or propose until an admin grants it. The admin is told about the new agent on the admin page.

**BP-AUTHZ-013.** `approve`, `declassify`, `rollback`, `erase` and `manage` are not grantable to any agent. This is a protocol rule, not a setting. A server that offers a way to grant them does not conform.

**BP-AUTHZ-014.** A `blocked` agent has no permissions. Its existing sessions are revoked (BP-SEC-016).

### 4.4 Two-principal evaluation

**BP-AUTHZ-015.** For an action `a` on an item `i` in request context (user `u`, agent `g`):

```
permit(u, g, a, i) =
      context_valid(u, g)                 -- token valid, session live, facts fresh (3.3)
  AND user_allows(u, a, i)                -- section 4.2
  AND agent_allows(g, a, scope_class(i))  -- some allow grant matches
  AND NOT agent_denies(g, a, scope_class(i))
  AND every input above evaluated without error
```

`scope_class(i)` is `private` when the item is in the signed-in user's own private scope, otherwise the item's scope. For a pending item, `scope_class` is `private` for its owner and the target scope for a steward. Any other combination is deny.

**BP-AUTHZ-016.** An explicit `deny` grant MUST override every `allow` grant that matches the same agent, action and scope, regardless of selector specificity.

**BP-AUTHZ-017.** The user's permission MUST NOT be widened by the agent's grant, and the agent's grant MUST NOT be widened by the user's permission. An agent granted `read` on `org` and `groups` sees, for a given user, only the scopes that user is a member of.

### 4.5 Mapping to AuthZEN 1.0

The PDP interface follows the OpenID AuthZEN Authorization API 1.0. The PEP is the server's single enforcement point (BP-AUTHZ-020).

**BP-AUTHZ-018.** Two-principal checks MUST be sent as an Access Evaluations request with two evaluations and `options.evaluations_semantic` = `deny_on_first_deny`: one with `subject` `{type: "user", id: <user principal>}`, one with `subject` `{type: "agent", id: <client identifier>}`, sharing `action` `{name: <action>}`, `resource` `{type: "item", id: <item id>, properties: {scope, status, owner, target_scope}}` and `context` `{org, session, freshness}`. The PEP permits only if the response contains exactly two decisions and both are `true`.

Rationale: AuthZEN defines one subject per evaluation and no standard for evaluating a pair. Putting the agent only in `context` would let a PDP that ignores unknown context permit on the user alone. Two evaluations make the agent check impossible to skip silently.

**BP-AUTHZ-019.** The PEP MUST treat as deny: a transport error, a non-200 response, a missing or non-boolean `decision`, fewer or more decisions than requested, a per-evaluation error in `context`, or a `context` it does not understand (AuthZEN 1.0 sections 5.5, 7.2.1 and 10.1.2).

**BP-AUTHZ-020.** Retrieval pre-filters MUST use the AuthZEN Resource Search API with resource type `scope`, once for the user and once for the agent, and take the intersection. The permitted set for a search is: items with status published or superseded in the intersected scopes, plus the user's own private and pending items if the agent holds `read` on `private`, plus pending items under BP-AUTHZ-022 for a steward. A PDP response `page.total` or `page.count` MUST NOT be passed to a client.

### 4.6 Single enforcement point

**BP-AUTHZ-021.** Every path that returns item data or item metadata MUST pass through the same enforcement point before the data leaves the server: tools, MCP resources (list, read, templates), `subscriptions/listen` change events, extension methods, the approval page, the admin page, export, audit views and error messages. Filtering MUST happen before ranking, snippet generation, counting, deduplication or any model call. Post-retrieval filtering by a client is never sufficient.

## 5. Non-disclosure (the leakage oracle)

This section refines the starting oracle in `docs/scope.md` section 9. An item is **hidden** from a request context when `permit(u, g, read, i)` is false.

**BP-AUTHZ-030.** For every hidden item, the response to any request MUST be identical to the response the server would give if the item had never existed, in: status code, error code, error message, body structure, field presence, result order among visible items, counts, totals, facets, "more results" flags, pagination tokens' behaviour, cache headers and change events. Request IDs, dates and timing are excluded (timing is a known limit, section 5.1).

Consequences, each a MUST:

- **BP-AUTHZ-031.** Counts (search totals, pending counts, scope item counts, "N more") include only items readable in the request context. Exception: on the admin page an admin MAY see, per scope, the number of pending items in a scope with no steward, with no titles, content or IDs.
- **BP-AUTHZ-032.** `get`, `supersede`, `reject`, `approve`, `delete` and any other call naming a hidden item return the same not-found error as for a random unused ID. Not-found and forbidden are one error.
- **BP-AUTHZ-033.** Citations, `sources`, `supersedes` and `superseded_by` links, and provenance of a visible item that refer to a hidden item are omitted entirely: no ID, title, placeholder, "redacted" marker or count.
- **BP-AUTHZ-034.** A write that cites a hidden item as a source, or names a scope the user is not a member of, fails with the same error as for a nonexistent item or scope.
- **BP-AUTHZ-035.** Scope listings return only scopes the user is a member of and the agent may read. Scope names are confidential.
- **BP-AUTHZ-036.** Item IDs are server-generated with at least 122 bits of randomness (for example UUIDv4). Clients cannot choose IDs. IDs MUST NOT be sequential.
- **BP-AUTHZ-037.** Deduplication, conflict detection and "similar item exists" hints consider only readable items.
- **BP-AUTHZ-038.** Pagination tokens are bound to the request context and query; a token presented in a different context behaves as an invalid token for any context.
- **BP-AUTHZ-039.** Responses carrying item data use MCP `cacheScope: "private"` and HTTP `Cache-Control: private, no-store`.
- **BP-AUTHZ-040.** Notifications to admins or stewards (for example "scope has no steward") contain no item content, title or ID unless the recipient can read the item.
- **BP-AUTHZ-041.** Superseded versions follow the scope of the version. An item's visible status MUST NOT reveal a successor the viewer cannot read; the core flow keeps the predecessor's status unchanged until the successor is published, and the successor's scope MUST equal the predecessor's scope [pending Q2].

### 5.1 Known limits (v0.1)

- Response timing may differ between hidden and nonexistent items.
- Ranking statistics (for example inverse document frequency in keyword search, or vector index structure) may be computed over a corpus that includes hidden items. Scores are not returned by default; if returned, they are a side channel.
- A human who can read an item can always retell it. The protocol stops automated and accidental laundering, not deliberate human disclosure.

## 6. Write lifecycle security

### 6.1 Writing

**BP-SEC-020.** Every write through an agent creates an item in the writer's private scope, owned by the user principal from the token. Status, scope, owner, writer, agent, approver, timestamps, trust level and the agent-written flag are set by the server. Any client-supplied value for these fields MUST NOT be stored; the server SHOULD reject the request.

**BP-SEC-021.** Every item written through an MCP token is flagged agent-written and records the agent principal and its assurance level at write time.

**BP-SEC-022.** Every item carries a trust level set by the server: `unreviewed` until a steward approves it, `reviewed` after. Results MUST return status, scope, sensitivity label, trust level, agent-written flag and provenance (filtered per BP-AUTHZ-033) with every item, so a client can treat unreviewed content as untrusted data.

**BP-SEC-023.** No sequence of MCP tool calls or extension methods, with any arguments, MAY change an item's status to published or move it into a group or org scope. Only the approval page can (BP-SEC-030).

### 6.2 Proposing and the approval page

**BP-SEC-024.** `propose` moves the owner's private item to pending with a target scope. The item stays readable only by the owner and, through BP-AUTHZ-022, by stewards of the target scope.

**BP-AUTHZ-022.** A steward of target scope `T` may read a pending item only after every source-scope confirmation required by section 6.4 is complete. Before that, the item is hidden from the steward of `T` (it does not appear in their queue or counts).

**BP-SEC-025.** The `approve` action available through MCP MUST return only a link to the approval page and MUST NOT change any state. The link MUST carry no credential or authority; it identifies the pending item and the item version.

**BP-SEC-026.** The approval page MUST authenticate the human with a browser session established by interactive sign-in at the brain's authorization server, separate from any MCP access token. The page MUST NOT accept bearer tokens, and the MCP endpoint MUST NOT accept the page's session cookie.

**BP-SEC-027.** [pending Q6] Approving MUST require that the steward authenticated interactively within the last 10 minutes (OIDC `max_age` or `prompt=login` with the directory, or a WebAuthn user-verification assertion in built-in mode). Within that window each item needs one click.

**BP-SEC-028.** The approval page MUST: change state only on POST with an anti-CSRF token; never change state on GET; send `Content-Security-Policy: frame-ancestors 'none'` and `X-Frame-Options: DENY`; show the full content, target scope, writer, agent (BP-PRIN-013) and visible sources; and show nothing for an item the signed-in user may not act on (BP-AUTHZ-032 applies to the page).

**BP-SEC-029.** The confirm action MUST be bound to the item version shown. If the item changed after the page loaded, the confirm MUST fail and the page MUST reload. A confirm MUST be single-use.

**BP-SEC-030.** At the moment of confirmation the server MUST re-evaluate: the confirming user is a steward of the target scope (BP-PRIN-016, live), the item is still pending with the same version, every required source-scope confirmation is still valid, and the writer is still a member of the target scope. If any check fails the item stays pending.

**BP-SEC-031.** A steward proposing into a scope they steward still confirms on the approval page (decision #13). The item is flagged agent-written.

**BP-SEC-032.** `reject` MAY be done through an agent with the steward's identity and a `reject` grant, because its effect only narrows visibility. A rejected item returns to private, owned by the writer.

### 6.3 Superseding

**BP-SEC-033.** Shared items are never edited in place. Any MCP or extension call that would change a published item's content, scope or provenance MUST fail. A correction is a new item with `supersedes` set, flowing through propose and approval. The predecessor stays published and unchanged until the successor is approved, and then becomes superseded.

**BP-SEC-034.** A `supersedes` link is a declared source (section 6.4).

### 6.4 Derived items and laundering

Scope question 2: an agent reads an item in group A and writes a summary to the org.

**BP-SEC-035.** Each pending item has a source set: the brain items it declares as sources (including `supersedes`), plus [pending Q2] the items the server returned to the same user, through any agent, within the observation window before the item was written (recommended: 8 hours). The server records observed sources in provenance, visible only to readers of each source (BP-AUTHZ-033).

**BP-SEC-036.** A source `s` is **compatible** with target scope `T` when: `scope(s)` is the org scope, or `scope(s) == T`, or `s` is a private item owned by the writer.

**BP-SEC-037.** For every incompatible source, a steward of the source's scope MUST confirm declassification on the approval page before the proposal reaches the stewards of `T` (BP-AUTHZ-022). The declassification page shows the proposal and the source. If any declassification is rejected, the proposal is rejected. The stewards of `T` never learn that a declassification happened or was needed.

**BP-SEC-038.** When a source is deleted, rolled back or erased, or its own source set later changes, every published item that lists it as a declared or observed source MUST become withheld (section 6.5) until a steward of the derived item's scope restores or deletes it.

### 6.5 Withheld items, rollback and deletion

**BP-SEC-039.** A withheld item is hidden from all retrieval (BP-AUTHZ-030 applies) and shown only to stewards of its scope on the admin page.

**BP-SEC-040.** Deleting a published or superseded item requires a steward of its scope and an out-of-agent confirmation on the approval page [pending Q7]. Through MCP, `delete` on such an item returns a link only. The owner MAY delete their own private or pending item through an agent.

**BP-SEC-041.** A steward MAY roll back, on the admin page, every item in the scopes they steward whose provenance names a given user or a given agent, optionally within a time range. Rolled-back items become withheld or deleted (steward's choice), BP-SEC-038 applies to their derived items, and the action is recorded in the audit log. An admin MAY do the same across all scopes. Rollback MUST still work after the writer's personal data is erased (BP-SEC-046).

### 6.6 Erasure

Decision #15 sets the semantics; this section sets the security requirements.

**BP-SEC-042.** Deleting an item MUST remove its content, every version, every chunk, its search index and embedding entries, cached responses, and any pending proposal or declassification referencing it, from every store the server controls, before the delete is reported complete. A restore from backup MUST replay the erasure log before the restored data is served.

**BP-SEC-043.** A personal-data erasure of a user MUST delete all their private and pending items (BP-SEC-042 applies to each), revoke their sessions, and replace their identity in all provenance, history and audit records with a pseudonym.

**BP-SEC-044.** Items the user wrote that were already published into a group or org scope stay (decision #15). They are not withheld by the erasure.

**BP-SEC-045.** Erasure does not detect personal data about the person inside the content of shared items. This is a known limit for v0.1 (see `open-questions.md` Q4).

**BP-SEC-046.** The pseudonym MUST be random, MUST be the same for every record of the erased person (so rollback by writer still works), and the server MUST NOT keep any mapping from pseudonym to the former identity.

**BP-SEC-047.** Every delete, rollback and erasure MUST write an audit record with time, acting human, action, the affected item IDs and counts, and no content, title or personal data of the erased person.

## 7. One model for small businesses and enterprises

**BP-PRIN-021.** The protocol, the token format, the decision function and every conformance case MUST be identical in built-in and enterprise modes. The modes differ only in where BP-SEC-002 and BP-SEC-009 get directory facts. A client MUST NOT be able to tell which mode a server uses from anything except the sign-in page.

## 8. Requirements this model places on the core specification

Informative list for the spec author. The core spec defines the fields; these are the constraints.

1. Item fields: `owner` (user principal), `agent` (client identifier and assurance level), `status` including a withheld state, `target_scope` for pending items, `sources` (brain item IDs, declared), observed sources (server-set), `trust_level`, `version`, `supersedes`.
2. All of the above except declared `sources`, content, label and target scope are server-set and read-only to clients.
3. The `approve` and shared-item `delete` tools return a link object, not a result state.
4. The error model has one not-found error for missing and forbidden.
5. Successor scope equals predecessor scope (BP-AUTHZ-041).
6. The extension layer's on-behalf-of mechanism is token-based only (BP-PRIN-020).
