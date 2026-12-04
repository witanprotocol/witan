# Witan Protocol v0.1: principal and permission model

Status: draft, 2026-11-28, revised 2026-12-03 (REQ-AUTHZ-018, 020 and 043, REQ-SEC-048, 057, 068 and 070, REQ-PRIN-026; then the rulings on OI-18, OI-20, OI-23 and OI-24: REQ-SEC-035, 048, 057 and 070 item 5, new REQ-SEC-071 and 072, REQ-AUTHZ-043; then their review round and the rulings on the window's source and on admin page reads; then the chain growth ruling: REQ-SEC-059 items 1 and 2; 2026-12-04: the port is part of the host in REQ-PRIN-012 (A2) and REQ-PRIN-022; then its review round: a client that matches no row of REQ-PRIN-012 is A4, the port shown in REQ-PRIN-013 and 022, the residual of a restored signing key record in REQ-SEC-065; then the slice 2b round (BP-26): built-in second factors, step-up and recovery codes (REQ-SEC-016, 017, 027, 048, 062, 063, 068, new REQ-SEC-073 to 077), and the approval and declassification page rules (REQ-AUTHZ-002, REQ-SEC-028, 030, 037, 051, new REQ-SEC-078, REQ-PRIN-026); then its review round: a disabled factor stays bound and never lets the password alone sign in (section 1, REQ-SEC-017, 027, 063, 075, 076), codes are checked only with the correct password and every wait, check and count is one atomic step (REQ-SEC-062, 073, 075), passkey sign-in without a password is optional (REQ-SEC-074 item 8), the script policy allows the validated redirect of an authorization request (REQ-SEC-078), a supplied TOTP secret is never used (REQ-SEC-073), and the wording of REQ-PRIN-026 and REQ-SEC-077). Normative unless marked informative.
Owner: authz-architect. Companion files: `threat-model.md`, `conformance-cases.md`, `open-questions.md`, and the encryption design in `crypto/`.

## 0. Conventions

The key words MUST, MUST NOT, REQUIRED, SHALL, SHALL NOT, SHOULD, SHOULD NOT, RECOMMENDED, MAY and OPTIONAL are to be interpreted as described in RFC 2119 and RFC 8174 when, and only when, they appear in all capitals.

Requirement IDs in this file use three prefixes:

- `REQ-PRIN-nnn`: principals and how they are identified.
- `REQ-AUTHZ-nnn`: permission model, evaluation and non-disclosure.
- `REQ-SEC-nnn`: sign-in, tokens, freshness, write lifecycle security, erasure.

IDs are stable: a requirement keeps its number when text around it changes, so new requirements may appear out of numeric order.

A requirement tagged **[pending Qn]** follows a recommendation in `open-questions.md` that the project owner has not yet ruled on. It is written as recommended so that tests can be drafted, and it changes if the ruling differs. Questions already ruled are marked resolved there.

This file depends on the core specification (`spec/item-model.md`, `spec/write-approval.md`, `spec/tools.md`, `spec/retrieval.md`, `spec/provenance.md`, `spec/erasure.md`). Where it names an item field or state (for example `status`, `scope`, `supersedes`, `sources`, `provenance.writer`), the core specification defines the field; this file defines who may see or change it. Lifecycle states are named, not numbered, so the core specification's transition table stays the single list of transitions.

### 0.1 The overriding rule

**REQ-AUTHZ-001.** A server MUST NOT disclose any item, or any part of an item, to a principal that this model does not permit to read it. When any input to an access decision is missing, unknown, stale, malformed or errors, the decision MUST be deny. No configuration option MAY change this.

Every other requirement in this file is a consequence of REQ-AUTHZ-001. When two requirements appear to conflict, the reading that discloses less wins.

## 1. Terms

- **Server**: a Witan server. It contains a resource server (the MCP endpoint), an authorization server (the brain's own OAuth front door), a policy decision point (PDP), the item store, keyring, search projection and read log store (`crypto/key-management.md`), the approval page and the admin page.
- **Org**: the organisation a deployment serves. v0.1 has one org per deployment.
- **User**: a human with an account in the org's directory (built-in or enterprise identity provider).
- **Person handle**: the random identifier the server assigns to a user at first sign-in and uses for that user in every record (REQ-PRIN-003).
- **Group**: a set of users, defined in the directory. In a directory mode whose directory reports nested groups (in v0.1, Entra ID) a group may also contain other groups. Okta flattens imported nested groups into direct memberships, and the v0.1 built-in directory has no nested groups (REQ-PRIN-008).
- **Scope**: a visibility container defined in the brain: the `private` scope of each user, zero or more group scopes, and one org scope.
- **Version**: one stored version of an item, with its own status. The core specification calls it an item version; this file says "item" where the difference does not matter.
- **Writer**: the human in `provenance.writer` of a version.
- **Owner**: a term only, not a field. The owner of a version in a private scope (status `private`, `pending`, or a `superseded` private draft) is its writer.
- **Agent**: the OAuth client a request comes through (Claude, ChatGPT, a custom app).
- **Steward**: a user assigned by an admin to approve items into one scope.
- **Admin**: a user who manages scopes, stewards and agent grants.
- **Request context**: the pair (user, agent) plus org, session and token facts, derived only from a verified token.
- **Effective permission**: what the user may do AND what the agent is granted, minus any explicit deny.
- **Page session**: the browser session of REQ-SEC-026 that the approval page, the admin page and the enrolment and recovery pages of REQ-SEC-076 and REQ-SEC-077 use. It is held server side; it is not an MCP access token.
- **Second factor**: in built-in directory mode, a TOTP factor (REQ-SEC-073) or a passkey (REQ-SEC-074) bound to an account. A factor is **bound** from its confirmation until it is removed, replaced or reset (REQ-SEC-076, REQ-SEC-077); a bound factor is **active** while it is not disabled (REQ-SEC-075 item 2). A recovery code (REQ-SEC-077) is not a second factor.
- **Readable set**: the versions some principal could read under this model at a given moment. A version **leaves the readable set** when it is erased, withheld, or rolled back.

## 2. Principals

### 2.1 Org

**REQ-PRIN-001.** Every principal, scope, item, grant and token MUST carry the identifier of exactly one org. The server MUST reject any token, item reference or grant whose org identifier differs from the deployment's org.

**REQ-PRIN-002.** v0.1 deployments serve one org. A server MUST NOT accept tokens issued by another deployment's authorization server, even if both deployments use the same upstream identity provider tenant.

### 2.2 User

**REQ-PRIN-003.** A user is recognised by the directory's immutable subject identifier, used only as a lookup key:

- Built-in directory: a server-generated random identifier created with the account.
- Entra ID: the pair (`tid`, `oid`) from a validated ID token. `oid` is immutable and never reused, and differs per tenant (Microsoft, ID token claims reference).
- Other OIDC providers: the pair (`iss`, `sub`).

The server MUST map the lookup key to a random person handle through the keyed lookup index (REQ-CRYPT-050, REQ-CRYPT-052), assigned when the user is first seen. The person handle is the user principal identifier in every record the server keeps and in every token and result it issues: provenance, history, audit, steward roles, sessions, grants and AuthZEN requests. Directory identifiers MUST NOT appear in any of these. A handle is never reassigned. After a personal-data erasure (REQ-SEC-043) the lookup entry is destroyed, so a later sign-in with the same directory subject receives a new handle and nothing of the old one.

**REQ-PRIN-004.** A server MUST NOT identify, match, link or merge user principals by email address, UPN, `preferred_username`, display name or any other mutable attribute. Microsoft states that `email` and `preferred_username` are mutable and must not be used for authorization. A recycled email address MUST NOT give a new person access to a former person's items.

**REQ-PRIN-023.** A built-in directory account MAY have an email address. The email address is optional: the built-in directory MUST accept the creation of an account without one, and MUST allow an account's email address to be set, changed or removed after creation. The email address is a mutable attribute, so REQ-PRIN-003 and REQ-PRIN-004 apply to it: it is never the lookup key, it MUST NOT be used to identify, match, link or merge accounts, and setting, changing or removing it MUST NOT change the account's lookup key, person handle, group memberships, roles or access. Two uses depend on it: the out-of-band channel for sign-in notices (REQ-SEC-062 item 4), once it is confirmed (REQ-PRIN-024), and the context words of the password blocklist (REQ-SEC-064). REQ-PRIN-025 limits what it may be used for.

**REQ-PRIN-024.** Changes to the email address of a built-in directory account (REQ-PRIN-023):

1. Only an admin of the org, for any account of the org, or the account holder, for their own account, MAY set, change or remove the email address of an existing account. A signed-in user who is not an admin MUST NOT be able to set, change or remove the email address of another account. Each of these actions MUST require the browser session of REQ-SEC-026 and the freshness window of REQ-SEC-027, on whatever page offers it (REQ-SEC-048), and the server MUST NOT accept an MCP access token or a device token for any of them. These actions MUST NOT be reachable by an unauthenticated network request. Apart from item 5, the local operator command of REQ-SEC-062 item 4 and the setup CLI MUST NOT set, change or remove an email address. In a deployment the provider operates, a change made by provider staff also needs the customer's written approval per event (REQ-CRYPT-110).
2. Every setting, change or removal MUST be recorded in the audit log with the actor, the account, the kind of change (set, changed or removed) and the time. When the account had an email address before the change and an out-of-band email channel is configured, the server MUST send a notice of the change to that previous address, whether or not it was confirmed. That notice MUST show the new address masked, with its local part hidden except for its first character and its domain shown in full (for example `e***@examp1e.com`), or state that the address was removed. When that domain is an internationalised domain name, the notice SHOULD show it both in its Unicode form and in its ASCII form (the IDNA A-label, for example `xn--exmple-cua.com`), so that a look-alike domain is easier to spot. The notice MUST say whether the account holder or an admin made the change, naming the role and not the person; MUST give the time of the change; and MUST tell the reader to contact an admin of the org if the change was not expected. It MUST NOT carry a link, code or other secret that acts on the account, including one that undoes the change (REQ-PRIN-025). The server MUST also show a notice of the change to the account holder at their next sign-in, whatever authenticator they use, and MUST NOT let anyone but the account holder dismiss it, as for the notices of REQ-SEC-062 item 4.
3. An address given at account creation, set or changed is unconfirmed. When an out-of-band email channel is configured, the server MUST send a confirmation link to that address, and the address becomes confirmed only when that link is used. Opening the link MUST show a page with a button that confirms the address; only submitting that page, as a POST request that carries the secret, MAY confirm the address and use up the link. A GET request alone, such as one a mail scanner makes when it follows the link, MUST NOT confirm the address and MUST NOT use up the link. The link MUST carry a secret of at least 128 bits of entropy, bound to the account and to that exact address; it MUST work only once, MUST expire after a lifetime the server declares, and MUST stop working when the address is changed or removed before it is used. Using the link MUST NOT require or start a sign-in, MUST NOT issue a session, device token or access token, and MUST NOT change anything but the confirmation state of that address. The server MUST let the account holder and an admin request a new link for an unconfirmed address; that request MUST require the browser session of REQ-SEC-026 and MUST NOT require the freshness window of REQ-SEC-027 (REQ-SEC-048).
4. Until its address is confirmed, and after its address is removed, an account is not reachable through the email channel for REQ-SEC-062 item 4, so the next-sign-in notice of that item applies to it.
5. While the setup CLI creates the first admin of the org (REQ-PRIN-017), and only then, it MAY record an email address for that account. The address is unconfirmed and item 3 applies to it. The server MUST record it in the audit log as item 2 requires, with the actor named as "local operator" and the OS user the command runs as. After the first admin exists, the setup CLI and every other local operator command MUST NOT set, change or remove the email address of any account.

**REQ-PRIN-025.** In v0.1 the email address of a built-in directory account is the account's contact address in the sense of REQ-SEC-062 item 4 and REQ-CRYPT-110, and has no role in authentication. The built-in directory MUST NOT accept it as a sign-in name: a sign-in attempt that names an email address that is not itself an account name MUST get the response of an unknown account name (REQ-SEC-062 item 5) and MUST NOT count as a failed attempt on the account that has that address. The server MUST NOT use the email address for password reset or account recovery: apart from the confirmation link of REQ-PRIN-024 item 3, a message sent to it MUST NOT carry a link, code or other secret that sets or resets a password, binds an authenticator, re-enables password sign-in, sets, changes, removes or confirms the email address, signs anyone in, or issues a session, device token or access token. The confirmation link of REQ-PRIN-024 item 3 is the only exception, and it confirms only the address it was sent to.

**REQ-PRIN-026.** Display name of a built-in account. A server MAY let a built-in directory account have a display name; support is optional in v0.1. If a server supports it:

1. The display name is optional and mutable. REQ-PRIN-003 and REQ-PRIN-004 apply to it: it is never a lookup key, it MUST NOT be used to identify, match, link or merge accounts, and it MUST NOT be accepted as a sign-in name.
2. Only an admin of the org MAY set, change or remove it, through the browser session of REQ-SEC-026, never with an MCP access token or a device token, and never through an unauthenticated network request. Every change MUST be recorded in the audit log with the actor, the account, the kind of change (set, changed or removed) and the time. The audit record MUST NOT carry the old or the new name, for the reason REQ-CRYPT-117 item 3 gives for email addresses. Setting, changing or removing it requires fresh sign-in (REQ-SEC-048), because a change relabels every past item of that person in every result at once.
3. It is part of the built-in account record and is sealed with it (REQ-CRYPT-111 item 1).
4. The server resolves `display_name` in results from it (REQ-PROV-009).
5. Before it stores a display name, the server MUST remove every control character (Unicode general category Cc) and every bidirectional formatting character (U+061C, U+200E, U+200F, U+202A to U+202E, U+2066 to U+2069), and MUST normalise the result to Unicode NFC, because the name appears in model-facing text and on the approval page. The server SHOULD warn the admin when the name equals the display name of another account of the org.

In every directory mode, a server MUST NOT fill `display_name` from an account name, a sign-in name or an email address: an account name is half of a password credential (REQ-SEC-062), and an email address is a contact address only (REQ-PRIN-025). Where a person has no display name in their person record, results omit `display_name` for that person.

One exception, in built-in directory mode: the approval page and the declassification page MAY show the writer's account name, labelled as the sign-in name, to a human who may act on the version shown (REQ-WRT-021). The server MUST read it from the sealed account record when it renders the page; if that record fails to open, the page shows the writer as unknown and the server raises the integrity alert of REQ-AUTHZ-043 for that record, at most once per period as stated there. The account name MUST NOT appear in any tool result, log line, audit record, notice or notification payload, or read log entry. Informative: a steward of the target scope and the writer are both its members (REQ-AUTHZ-003), and a qualifying source steward is a member of every recorded scope the proposal draws on (REQ-SEC-037), the page sits behind a fresh second factor, and guessing is throttled (REQ-SEC-062), so showing the sign-in name there exposes little; it does not fill `display_name`.

**REQ-PRIN-005.** In Entra ID mode the server MUST accept users only from the configured tenant. It MUST validate that the ID token's `tid` equals the configured tenant ID and MUST NOT use the `common` or `organizations` endpoints for sign-in.

**REQ-PRIN-006.** Guest accounts (Entra `userType` Guest, or users whose home tenant differs from the configured tenant) MUST be denied by default. An admin MAY admit guests explicitly. An admitted guest is a user like any other and gets no access through their home tenant.

### 2.3 Group and scope

**REQ-PRIN-007.** Scopes are brain objects. A group scope MUST be defined by an admin in the brain and mapped to one or more directory groups. A directory group that is not mapped to a scope grants nothing.

**REQ-PRIN-008.** A user is a member of a group scope if the directory reports them as a transitive member of at least one of the scope's mapped groups at the most recent successful freshness check (section 3.3). A user is a member of the org scope if they are an active, admitted user of the org. Each user is the only member of their own private scope. In v0.1 the built-in directory has no nested groups: its groups have only users as members, and it MUST NOT accept a group as a member of another group on any surface that edits its groups (for example the admin page, the setup CLI or an import), so transitive membership there equals direct membership. Nested groups occur only in a directory mode whose directory reports them; of the v0.1 modes that is Entra ID (OIDC sign-in with SCIM or Graph membership). Okta flattens imported nested groups into direct memberships, so Okta mode has none. Wherever nested groups occur, membership MUST be transitive as stated above (REQ-SEC-009, REQ-SEC-010).

**REQ-PRIN-009.** A scope with no mapped groups, or whose mapped groups the server cannot resolve, MUST have no members.

### 2.4 Agent

**REQ-PRIN-010.** The agent principal of a request MUST be the OAuth client identifier recorded in the access token by the brain's authorization server at issuance. It MUST NOT be taken from any request field, header, MCP `_meta` value (including `clientInfo`), tool argument or user-agent string.

**REQ-PRIN-011.** The server MUST keep an agent registry. Each entry records: client identifier, registration kind (pre-registered, client ID metadata document, dynamic registration), client authentication method, redirect URI hosts, assurance level, status (`new`, `approved`, `blocked`), first-seen time and grants.

**REQ-PRIN-012.** Assurance levels, from strongest to weakest:

| Level | Registration and client authentication | Why |
|---|---|---|
| A1 | Pre-registered confidential client, or client ID metadata document with `private_key_jwt` | The client proves possession of a secret or key. |
| A2 | Client ID metadata document, public client, with only HTTPS redirect URIs on the document's own origin (the same host and port as the document URL; a URI without a port has its scheme's default port) | The document URL and redirect origin bind the identity to a domain. |
| A3 | Client ID metadata document or pre-registration with loopback-only redirect URIs | Any local process can bind a loopback port and claim the identity (MCP authorization security considerations: "Client ID Metadata Documents cannot prevent localhost URL impersonation by themselves"). |
| A4 | Dynamic client registration | Client metadata is self-asserted at registration. |

A client that matches no row has level A4. This includes a client ID metadata document for a public client with an HTTPS redirect URI on another origin than the document URL, for example on another port of the same host, and one that mixes loopback and other redirect URIs.

**REQ-PRIN-022.** An authorization code or refresh token MUST be redeemed only with the client authentication method recorded in the agent registry when it was issued. When a client's registered or declared authentication method differs from the one in its registry entry (for example a later fetch of its metadata document declares `none` where it declared `private_key_jwt`), or the set of its redirect URI hosts differs from the set in its registry entry (REQ-PRIN-011; for this comparison a host is taken with its scheme and port, a URI without a port counting with its scheme's default port, or with no port where the scheme has none, and a redirect URI with no host, such as one with a private-use scheme, counts as its scheme), the server MUST record the new method and hosts, recompute the assurance level (REQ-PRIN-012), and set the entry's status to `new`, so that only the new-agent default grants apply (REQ-AUTHZ-012) until an admin approves the entry again; the entry's earlier grants MUST be removed; approving the entry again MUST NOT restore them, and the admin page SHOULD list them so the admin can grant them again one by one. An entry with status `blocked` MUST stay `blocked`. The admin page MUST show the earlier and the new method, and the earlier and the new redirect URI hosts in the form compared (scheme, host, and the port where it is not the scheme's default), for such an entry. A change of `jwks_uri`, or of the keys it serves, does not by itself change the method or the hosts, so routine key rotation does not reset the entry.

**REQ-PRIN-013.** Display names in client metadata are self-asserted. Wherever the server shows an agent to a human (consent page, admin page, approval page), it MUST show the client identifier's host and the redirect URI host, each with its port where that is not the scheme's default, next to any display name, and MUST show a warning for A3 and A4 clients.

**REQ-PRIN-014.** Tokens without a human user (for example the `client_credentials` grant) MUST be rejected in v0.1. Autonomous agents are out of scope. (Claude also does not support `client_credentials` for connectors.)

### 2.5 Steward

**REQ-PRIN-015.** A steward role is a binding (user, scope) created by an admin on the admin page. The org scope's stewards are the admins. A private scope has no steward.

**REQ-PRIN-016.** A steward role is effective only while the steward is a current member of the stewarded scope. A steward who loses membership loses the role for every purpose, without an admin action.

### 2.6 Admin

**REQ-PRIN-017.** Admin is an org-level role assigned in the brain (in enterprise mode it MAY be mapped to a directory group). The first admin is set at installation.

**REQ-PRIN-018.** Admin is not a read override. An admin reads items only through the same rules as any user: membership of the item's scope, or ownership of a private item. An admin MAY see scope-level aggregates that this model explicitly allows (REQ-AUTHZ-031) but never another user's private items, nor titles or content of items in scopes the admin is not a member of. The protocol offers no break-glass read: no role, setting or page in the product reads items outside this model. Operator access to the infrastructure of a deployment someone else runs for the org (for example an operator's two-person break-glass) is outside this model and is governed by `crypto/operator-access.md` (REQ-CRYPT-092, REQ-CRYPT-094, REQ-CRYPT-097).

### 2.7 Request context

**REQ-PRIN-019.** For every MCP request the server MUST build the request context only from the validated access token and server-side state keyed by it: user principal, agent principal, org, session identifier, token issue and expiry time, and the membership snapshot of the session (section 3.3). Any request field that names a user, group, scope membership, role, agent or org (for example `user_id`, `on_behalf_of`, `as_user`) MUST NOT change the request context. The server MUST reject such a request with `invalid_input` when the field is a tool argument (REQ-TOOL-006), and SHOULD reject it elsewhere.

**REQ-PRIN-020.** A client acts on behalf of a user only through a token whose subject is that user, issued by the brain's authorization server. In v0.1 that is the sign-in flow of section 3.1, used by stock clients and custom apps alike. RFC 8693 token exchange (section 3.6) is specified for a later version. There is no other on-behalf-of mechanism.

## 3. Sign-in and tokens

### 3.1 The brain's authorization server (front door)

**REQ-SEC-001.** A server MUST act as the OAuth 2.1 authorization server for its own MCP endpoint and issue its own access tokens. The MCP endpoint MUST accept only tokens issued by this authorization server with an audience equal to the endpoint's canonical URI (MCP 2026-07-28 authorization, token handling; RFC 8707). Tokens issued by Entra ID, Okta or any other party MUST be rejected at the MCP endpoint (no token passthrough). The MCP endpoint MUST reject a token whose header `typ` is not `at+jwt` or whose `alg` is not one the authorization server uses (RFC 9068 section 4; RFC 8725 section 3.1). The MCP endpoint, and the authorization server wherever it verifies a token it issued, MUST select the verification key only from the authorization server's own JWK Set (REQ-SEC-007), and MUST reject a token whose JOSE header carries any of the parameters `jwk`, `jku`, `x5u` or `x5c` (RFC 7515 sections 4.1.2, 4.1.3, 4.1.5 and 4.1.6; RFC 8725 section 3.10), without fetching any URL the header names. The rejection holds even if the token's signature would verify against a key in that set.

**REQ-SEC-002.** The authorization server MUST authenticate users by delegating to the configured directory: OIDC authorization code flow with PKCE to Entra ID (or another OIDC provider), or the built-in directory. In both cases the result is a user principal per REQ-PRIN-003.

**REQ-SEC-003.** The authorization server MUST support client ID metadata documents (CIMD) for public clients (`token_endpoint_auth_method` `none`) and for `private_key_jwt`, and MUST support pre-registered clients. It MUST advertise `client_id_metadata_document_supported: true`, `none` and `private_key_jwt` in `token_endpoint_auth_methods_supported`, and `code_challenge_methods_supported: ["S256"]`. Claude selects CIMD only when both of the first two are advertised; ChatGPT prefers CIMD and authenticates with `none` or `private_key_jwt`.

**REQ-SEC-060.** Authorization server metadata (RFC 8414) MUST describe only what the server implements. In particular, `token_endpoint_auth_methods_supported` MUST NOT list a client authentication method the token endpoint does not verify. A server that has not yet implemented `private_key_jwt` therefore MUST NOT advertise it, and does not meet REQ-SEC-003 until it does. The token endpoint MUST authenticate every request with the method the client registered or declared in its metadata document (CIMD section 6.2), subject to REQ-PRIN-022 when that method changes; a client whose method the server does not implement MUST be refused with `invalid_client` and MUST NOT be issued a token.

**REQ-SEC-066.** When the token endpoint authenticates a client with `private_key_jwt` (RFC 7523 section 2.2; OpenID Connect Core 1.0 section 9), it MUST verify the client assertion only against the keys in the client's registered `jwks`, or in the JWK Set at the `jwks_uri` of its registration or client ID metadata document, fetched under the guard of REQ-SEC-005. It MUST reject with `invalid_client`, and MUST NOT issue a token for, an assertion whose JOSE header carries any of the parameters `jwk`, `jku`, `x5u` or `x5c` (RFC 7515 sections 4.1.2, 4.1.3, 4.1.5 and 4.1.6; RFC 8725 section 3.10), without fetching any URL the header names. The rejection holds even if a URL in the header equals the client's registered `jwks_uri`, and even if the assertion's signature would verify against one of the client's keys.

**REQ-SEC-004.** Dynamic client registration MUST be disabled by default. If an admin enables it, clients registered that way are assurance level A4 and MUST NOT receive any grant beyond the new-agent default (REQ-AUTHZ-012) unless an admin grants it explicitly after a warning.

**REQ-SEC-005.** The authorization server MUST: require PKCE with S256; validate redirect URIs by exact match against the registration or the fetched metadata document, with only the loopback exception of REQ-SEC-061; validate that a CIMD document's `client_id` equals, character for character, the `client_id` URL the client sent; refuse, before any fetch, a `client_id` URL that does not use `https`, whose path is empty or only `/`, or that contains a single-dot or double-dot path segment (including percent-encoded forms), a fragment, or a username or password (CIMD section 3), judged on the URL as the client sent it and not on a normalised form; include `iss` in authorization responses and advertise `authorization_response_iss_parameter_supported: true` (RFC 9207); bind the issued token's audience to the `resource` parameter; guard CIMD fetches against SSRF (no private, loopback or link-local targets; size and time limits); refuse a CIMD fetch that answers with any redirect (an HTTP 3xx status), whatever its target and including one to the same origin, without following it; and show the client host and redirect host on the consent page.

**REQ-SEC-061.** A registered or documented redirect URI whose scheme is `http` and whose host is exactly `127.0.0.1`, `[::1]` or `localhost` matches a requested redirect URI if both parse as URLs and are equal in every component except the port: same scheme, same host (no mapping between the three names), same path, same query, no userinfo and no fragment in either. The requested URI MUST carry an explicit port. Whether a port is explicit is judged on the redirect URI exactly as the client sent it, not on a parsed or normalised form, as REQ-SEC-005 judges a `client_id` URL: an explicit port is a `:` followed by one or more digits after the host in the authority as sent. So `http://localhost:80/cb` carries an explicit port even though URL parsers drop a default port, `http://localhost:080/cb` carries one, and `http://localhost/cb` and `http://localhost:/cb` (a colon with no digits) do not. Every other redirect URI is matched exactly. The token request MUST present the redirect URI of the authorization request exactly, port included. A client whose redirect URIs are all loopback is A3 (REQ-PRIN-012) and gets the warning of REQ-PRIN-013 on the consent page. This follows OAuth 2.1 section 2.3.1 and RFC 8252 section 7.3, narrowed to the three host names above.

**REQ-SEC-068.** Test-only components. A test-only component is any part of a server that exists so the conformance suite can test behaviour a release server must refuse, or can set up or observe state that a release server offers no way to set up or observe. The test-only components are:

- the SSRF exemption for the conformance harness host (`conformance-cases.md`, section intro);
- the harness trust anchor;
- the signing hook of TC-AUTH-002;
- every other part of the test seam: every route, command or hook that seeds or changes state outside the paths a release build offers (for example directory accounts and groups, the server clock, scopes with their group mappings and stewards, agent status and grants, items in any status including `published`, and the observation window), every fault injector (into the decision point, the directory, the key provider, the stores or the read log), and the conformance inspection hook (`conformance-cases.md` section 2).

The items below apply to each of them.

1. Each test-only component MUST exist only in a test build of the server. It MUST NOT exist in a release build, and MUST NOT be possible to enable there through any configuration source (environment, configuration file, command-line flag, admin page, setup CLI or any other).
2. The server's build documentation MUST name every test-only component and say how its absence from a release image is checked. A test build MUST refuse to start without an explicit test-mode setting, and MUST show on the admin page and on the sign-in page that it is a test build.
3. The harness trust anchor MUST be a certificate authority that the harness generates for each run. A test build MUST trust it only for the CIMD fetch to the exempted host name. It MUST NOT add it to a process-wide or system trust store, and MUST NOT accept a certificate signed by it on any other connection, including connections to the identity provider, the key provider and any other host.
4. Every test-only component that is reached over the network, the signing hook included, MUST accept requests only on a loopback interface or only with a per-run credential the harness holds. Every such component MUST be reached under one path prefix that the build documentation names (the reference server uses `/__test/`), so that one name search of the release image (TC-AUTH-034) covers components not yet listed; release code MUST NOT name that prefix, not even to refuse it. Every use of the signing hook MUST be recorded in the key lifecycle log (REQ-CRYPT-072), like any other use of the signing key.
5. A test-only component that seeds items MUST store each one through the same write path the server uses for `brain_remember` (identifier minting, encryption and keys, search projection, source snapshot), and MAY override only server-set fields (status, scope, writer, approver and timestamps). It MUST NOT write item rows, ciphertext or keys of its own. For a version it seeds as `published` it MUST record an `approve` event that meets REQ-PROV-004. A fixture that bypassed the write path would let a case pass on data a real server never holds.
6. The conformance inspection hook MUST be read-only, and MUST NOT return any title, content, label, key material, display name, scope or group name, account name, email address or query text.
7. No test-only component MAY bind, remove, disable, read or reveal a second factor, a pending enrolment, a recovery code or a WebAuthn credential, or verify a factor on a person's behalf. A harness binds factors only through the server's enrolment page, as a person would (`conformance-cases.md` section 1). A seeding route that wrote authenticators would be an account-takeover path if a test build ever reached production (AB44).

**REQ-SEC-006.** The consent page MUST state that the agent will act as the signed-in user and list what the agent is granted in this org. Consent MUST NOT widen the agent's grants; grants come only from the admin (REQ-AUTHZ-011).

### 3.2 Access token contents

**REQ-SEC-007.** An access token MUST be a JWT access token per RFC 9068: signed (never `alg` `none`), with header `typ` `at+jwt`. The authorization server MUST publish the public keys it signs access tokens with as a JWK Set (RFC 7517) at the `jwks_uri` of its authorization server metadata (RFC 8414 section 2), and every access token it issues MUST verify against a key in that set (RFC 9068 section 4). The set MUST contain only public key parameters, never private key material. Subject to the compromise and restore exceptions of REQ-SEC-065 items 3 and 4, a signing key MUST stay in the set until every access token signed with it has expired. It MUST carry these claims: `iss` (the brain's authorization server issuer identifier), `aud` (the MCP endpoint canonical URI), `sub` (the user's person handle, REQ-PRIN-003), `client_id` (the agent principal's client identifier), `org` (the org identifier), `sid` (the session identifier), `scope`, `jti` (a unique token identifier), `iat` and `exp`. It MUST NOT carry group memberships, scope memberships, roles, grants or directory identifiers, including the RFC 9068 `groups`, `roles` and `entitlements` claims; these are server-side state evaluated per request. Any other claim MUST NOT carry them either. v0.1 defines exactly one OAuth scope value, `witan` (REQ-TOOL-010; open-questions Q14, resolved 2026-11-28), which every brain token carries in `scope`; OAuth scopes never express per-scope or per-action permissions, which stay server-side (REQ-AUTHZ-010). A 403 `insufficient_scope` (REQ-TOOL-010) can therefore occur only for a token that lacks that one value.

**REQ-SEC-065.** Signing-key lifecycle for the JWK Set of REQ-SEC-007 (key-management.md sections 4.1 and 5):

1. The authorization server MUST publish a key in the set before it issues the first access token signed with that key.
2. A retired key (one replaced by rotation) MUST NOT sign any new access token. It stays in the set only to verify tokens it already signed, under the retention rule of REQ-SEC-007.
3. A key the operator revokes on suspicion of compromise MUST be removed from the set at once, whether or not tokens it signed are still unexpired. Its private part MUST be destroyed at once or, for a key held in a key provider, MUST no longer be used by the server and MUST be disabled in the provider by the key holder (key-management.md section 4.2). From then on the MCP endpoint MUST reject every token signed with it, and clients re-authenticate. A revoked key MUST NOT return to the set or sign again after a restart or a restore (key-management.md section 7).
4. After every restore of the deployment from a backup (key-management.md section 7), the JWK Set MUST hold only one signing key, newly generated as part of the restore. The authorization server MUST publish that key before it signs with it (item 1) and MUST sign every new access token with it. It MUST NOT publish, or sign with, any signing key held in the backup or in use before the restore, and the MCP endpoint MUST reject every access token signed with such a key.

Informative: a restored keyring cannot know of a revocation made after the backup was taken. Item 3 also cannot stop a party that holds a revoked key's private part, an earlier sealed copy of its keyring record under the same org key version and write access to the keyring from putting that record back (key-management.md REQ-CRYPT-123); an org key rotation after a signing key compromise closes this. Keeping only the new key honours every such revocation without a revocation record kept outside the backup. The cost is that every client re-authenticates once after a restore, which access tokens of at most 15 minutes (REQ-SEC-008) keep small. Keys created after the backup are not in it, so tokens they signed fail after a restore in any case.

**REQ-SEC-067.** The server MUST provide a signing-key rotation action and a revoke-as-compromised action, each on the admin page and in the setup CLI, and MUST document both.

1. Each use of either action MUST be recorded in the audit log and in the key lifecycle log (REQ-CRYPT-044, REQ-CRYPT-072), with the action, the key IDs and the time.
   - On the admin page, each action MUST require fresh sign-in (REQ-SEC-027, REQ-SEC-048), and both log entries MUST name the acting admin by handle.
   - In the setup CLI, host access authenticates the operator, as for the local operator command of REQ-SEC-062 item 4, and no brain sign-in is needed. The CLI key actions MUST be a local command, run on the host or in the container (for example through `docker exec`), and MUST NOT be reachable through any network listener of the server. They MUST do no more than rotate or revoke: they MUST NOT export or reveal key material, and MUST NOT issue a session, device token or access token. The CLI MUST require the operator to give a reason. Both log entries MUST name the actor as "local operator" and record the OS user the command runs as, the key IDs, the time and the reason. The server MUST notify every admin of the org of each CLI use, through the channels and with the next-sign-in fallback of REQ-SEC-062 item 4.
   - In a deployment the provider operates (`crypto/operator-access.md`), provider staff MUST NOT rotate or revoke a signing key on either surface without the customer's written approval per event, given before the action starts (REQ-CRYPT-110). The customer's own admin revokes on the admin page. Scheduled automatic rotation (REQ-CRYPT-040) is not a staff action and is not affected.
2. The rotation action MUST generate a new signing key, publish it (REQ-SEC-065 item 1) and make it the key for every new access token. The replaced key becomes retired (REQ-SEC-065 item 2).
3. The revocation action MUST accept any key in the set, including the current signing key, and MUST apply REQ-SEC-065 item 3 to it. Revoking the current signing key MUST rotate in the same step: the action generates and publishes a new signing key and makes it current before it reports success. The server MUST NOT issue an access token signed with the revoked key once the action is requested.
4. The effect of either action MUST be in force when the action reports success: a JWK Set fetched, a token presented or a token issued after that point reflects it.

**REQ-SEC-058.** The one OAuth scope value of REQ-SEC-007 is the fixed string `witan`, defined in the core specification (REQ-TOOL-010). It MUST be the same in every deployment and MUST NOT contain or be derived from an org, scope, group, user or agent name or ID. The MCP endpoint MUST list exactly this value in `scopes_supported` of its protected resource metadata and in the `scope` parameter of every `WWW-Authenticate` challenge (MCP 2026-07-28 authorization, scope selection strategy). The authorization server MUST put exactly this value in every access token it issues, whatever `scope` the client requested, including none; any other requested value MUST be ignored and the token response MUST state the issued `scope` (RFC 6749 section 3.3). `offline_access` MAY be accepted at the authorization server as a request for a refresh token; it MUST NOT appear in access tokens or in protected resource metadata, and whether a refresh token is issued stays the authorization server's decision. Holding the scope value grants nothing by itself: every permission is decided per request by the user's permissions and the agent's grants (REQ-AUTHZ-010, REQ-AUTHZ-042). The consent page MUST NOT present the scope value as a permission the user chooses (REQ-SEC-006).

**REQ-SEC-008.** An access token's lifetime MUST NOT exceed 15 minutes. An admin MAY configure a shorter lifetime.

### 3.3 Refresh and freshness

**REQ-SEC-009.** On every refresh, and at initial sign-in, the authorization server MUST re-establish the user's directory facts before issuing an access token:

1. The account exists, is enabled, and (Entra) its sign-in sessions were not revoked after the brain session began (`signInSessionsValidFromDateTime`).
2. Transitive membership of every directory group mapped to any scope.

Only if all checks complete successfully MAY a new access token be issued, and the result becomes the session's membership snapshot.

**REQ-SEC-010.** In Entra ID mode the server MUST resolve membership through Microsoft Graph with its own application credentials (for example `checkMemberGroups`, which is transitive, takes at most 20 group IDs per request, and needs `User.ReadBasic.All` and `GroupMember.Read.All` as application permissions for other users). It MUST NOT use the `groups` claim of the ID token for authorization, so the groups overage case (more than 200 groups in a JWT, where Entra omits the claim and returns `_claim_names` / `_claim_sources` or `hasgroups`) and claim filtering settings cannot change a decision.

**REQ-SEC-011.** If Graph (or the built-in directory) is unreachable, times out, throttles, returns an error for any batch, or returns a partial answer, the refresh MUST fail and no access token MAY be issued. The server SHOULD answer with a server error that keeps the refresh token usable for a later retry, rather than `invalid_grant`, so an outage does not force every user to sign in again. Access continues to be denied until a check succeeds.

**REQ-SEC-012.** A mapped group whose membership the server's Graph credentials cannot evaluate (for example a hidden-membership group without `Member.Read.Hidden`, for which Graph silently omits the group from the answer) MUST be treated as unresolvable: REQ-PRIN-009 applies, and the admin page MUST show the scope as broken. Admin tooling SHOULD refuse to map such a group.

**REQ-SEC-013.** Directory facts used for a decision MUST be no older than the access token's lifetime plus a clock skew of at most 60 seconds. Brain-held state (scope definitions and mappings, steward roles, agent grants and status, item state) MUST be evaluated live on every request; a change to it MUST take effect on the next request, not at the next refresh.

**REQ-SEC-014.** In built-in directory mode, membership and account status MUST be read live on every request.

**REQ-SEC-015.** Refresh tokens issued to public clients MUST be rotated on use (MCP 2026-07-28 authorization security considerations). Reuse of a rotated refresh token MUST revoke the whole session family. A session MUST have an absolute lifetime after which the user signs in to the directory again; the default is 24 hours, an admin MAY configure it shorter, and it SHOULD NOT exceed the tenant's own sign-in frequency when one is set. Refresh tokens, authorization codes and session identifiers MUST be stored only as hashes (or as keyed MACs), so a reader of the store cannot use them.

**REQ-SEC-016.** Signing out, an admin "revoke sessions" action, blocking the agent, or disabling the user in the brain MUST revoke the affected sessions; the next request with an existing access token MUST be denied (REQ-SEC-013 applies because sessions are brain-held state). Removing, resetting or disabling a second factor and a recovery revoke sessions as REQ-SEC-075 to REQ-SEC-077 state.

### 3.4 Built-in directory

**REQ-SEC-017.** The built-in directory MUST store passwords with a memory-hard hash (Argon2id or scrypt), and MUST offer two kinds of second factor: TOTP (REQ-SEC-073) and passkeys (REQ-SEC-074). It is the identity provider for the same front door; the rest of this model does not change. In built-in directory mode:

1. Once an account has a bound second factor, active or disabled, every interactive sign-in of that account MUST verify one of its active second factors (a TOTP code, or a passkey assertion with user verification) in addition to the password, or, where the server offers passkey sign-in (REQ-SEC-074 item 8), MUST be a passkey sign-in with user verification. This includes the sign-in of the OAuth authorization flow that MCP clients use (REQ-SEC-002). No device token, "remember this device" cookie, earlier session or other value the client holds MAY skip this verification; the device token of REQ-SEC-062 item 1 exempts an attempt only from the wait of that item. A recovery code replaces the second factor only to start a recovery session (REQ-SEC-077). When none of the account's bound factors is active, no sign-in with the password alone succeeds: the holder signs in with a recovery code (REQ-SEC-077), or an admin reset (REQ-SEC-076 item 3) removes the factors first.
2. The sign-in page SHOULD ask for the password and the code in one form, or ask for the code whatever the outcome of the password check, so that the code prompt does not confirm that the password was right.
3. Binding a second factor is optional for an account that is neither an admin nor a steward. An account with no active second factor cannot meet the freshness window (REQ-SEC-027 item 3), so an admin or a steward needs one for every REQ-SEC-048 action. While an account that is an admin, or a steward of any scope, has no active second factor, the server MUST prompt it to bind one at every sign-in (REQ-SEC-076).

**REQ-SEC-062.** The built-in directory MUST protect password sign-in against online guessing (NIST SP 800-63B-4 section 3.2.2):

1. Per account, after each failed attempt it MUST impose a wait before the next attempt on that account is checked, growing with the number of consecutive failures (for example from 30 seconds up to one hour). In production configuration the longest of these waits MUST be at least one hour, and the server MUST declare it; only a test configuration MAY use a shorter longest wait. An attempt made during the wait MUST be refused without checking the password and MUST NOT count as a failed attempt. The server MUST check the wait, check the password and count the result as one atomic step per account, so that attempts sent in parallel are not all checked within one wait. The server SHOULD exempt from this wait an attempt that presents a device token issued to that account by an earlier successful sign-in in the same browser; the device token MUST NOT skip the second factor of REQ-SEC-017 item 1, MUST NOT exempt the attempt from the count of item 3, and the server MUST stop exempting attempts that present it once 5 failed attempts have been made with it since its last successful sign-in. A server MAY use a lower number and MUST declare the number it uses.
2. Per source, it MUST limit failed attempts across all accounts. The source is the client address; the server MUST take it from forwarding headers only when the immediate peer is a proxy the operator has configured as trusted.
3. After at most 100 consecutive failed attempts on one account it MUST disable password sign-in for that account. A successful sign-in resets the count. A re-enable under item 4 also restarts the count, but from the re-enable until the next successful sign-in on that account, every wait of item 1 on that account MUST be the server's longest wait (at least one hour in production configuration).
4. Disabled password sign-in MUST be re-enabled only by one of: another admin of the org; a local operator command of the deployment (for example the setup CLI run on the host) that works without signing in to the brain; or the account holder after signing in with another authenticator that was not part of the failed attempts (for example a passkey). Re-enabling MUST be recorded in the audit log, MUST NOT set, change or reveal the password, and MUST NOT be reachable by an unauthenticated network request. The local operator command MUST do no more than clear the disable: it MUST NOT bind or remove an authenticator, change the account's contact or recovery address, create a user, change roles or group membership, or issue a session, device token or access token. The server MUST notify the account holder and every admin of the org of each re-enable. When an out-of-band channel that does not need a brain sign-in is configured (for example email), the server MUST use it for every recipient it can reach through it. In built-in directory mode the email channel reaches a recipient at the confirmed email address of their account (REQ-PRIN-023, REQ-PRIN-024), so it reaches only recipients whose account has one. When no channel is configured, and for each recipient the configured channel cannot reach (in built-in directory mode, an account without a confirmed email address), the server MUST show the notice to that recipient at their next sign-in, whatever authenticator they use, and MUST NOT let anyone but its recipient dismiss it. The admin page and the setup CLI MUST warn when no out-of-band channel is configured, and list the accounts a configured channel cannot reach (REQ-SEC-069).
5. The response to a throttled attempt, a disabled account, an unknown account name and a wrong password MUST be the same, and SHOULD take the same time (for example by hashing a dummy password); the server SHOULD keep counters for unknown account names as for real ones.
6. The admin page SHOULD show accounts with a rising failure count, and the server SHOULD tell the account holder at their next sign-in.

**REQ-SEC-069.** When an out-of-band channel for the notices of REQ-SEC-062 item 4 is configured, the admin page MUST, and the setup CLI SHOULD, list every account of the org that the channel cannot reach, with the reason for each (in built-in directory mode: no email address, or an email address that is not confirmed, REQ-PRIN-024). Admin accounts MUST be listed before all others. The list MUST be updated when an address is set, changed, removed or confirmed.

**REQ-SEC-063.** The built-in directory MUST NOT accept, as the only factor of a sign-in, a password shorter than 15 characters, counted in Unicode code points (NIST SP 800-63B-4 section 3.1.1.2). It MAY accept a password of at least 8 characters for an account that has a bound second factor, because every sign-in of such an account verifies one (REQ-SEC-017 item 1). When an account's last bound second factor is removed (REQ-SEC-076 item 3, REQ-SEC-077 item 4) or reset (REQ-SEC-076 item 3), the account MUST set a password of at least 15 characters before its next password-only sign-in; a holder who removes their own last factor sets it in the same action (REQ-SEC-076 item 3).

**REQ-SEC-064.** The built-in directory MUST refuse a new password that, as a whole, appears on its blocklist, and MUST tell the user that this was the reason (NIST SP 800-63B-4 section 3.1.1.2). The blocklist MUST include a list of commonly used and compromised passwords shipped with the server, and context words: the account name, the local part of its email address, if the account has one (REQ-PRIN-023), the organisation name and the product name. The comparison MUST be case-insensitive and MUST apply the same Unicode normalisation, if any, that the server applies before hashing. The operator MUST be able to add a local list (for example a larger file mounted into the container). The server MUST NOT send any part of a password, or a hash of one, to another party unless the operator has turned that on explicitly, so a fresh install makes no such call.

Informative: the shipped list only needs to cover passwords an attacker would try within the cap of REQ-SEC-062 item 3, so a list of the most common passwords, filtered to the lengths REQ-SEC-063 accepts, is enough. An operator who wants a breach corpus mounts it as the local list; an online range lookup (for example a k-anonymity query) is an outbound call and is used only when the operator turns it on.

### 3.4.1 Second factors in the built-in directory

These requirements apply in built-in directory mode. With an external identity provider, the directory verifies the second factor and REQ-SEC-027 uses its re-authentication. They build on RFC 6238 (TOTP) and RFC 4226 (HOTP), W3C Web Authentication Level 3 (passkeys) and NIST SP 800-63B-4 (sections 3.1.4.2, 3.1.7, 3.2.2, 4.1.2.1, 4.2 and 4.3). New here: which values to use, how a factor binds to an account, how failures are limited, and that a recovery code never approves anything.

**REQ-SEC-073.** TOTP.

1. Parameters: RFC 6238 with HMAC-SHA-1, 6 digits and a time step of 30 seconds counted from the Unix epoch. The server MUST check a code against its own clock and MUST accept only the code of the current time step or of at most one step before or after it.
2. Replay: the server MUST store, for the TOTP factor, the last time step for which it accepted a code, and MUST accept a code only for a time step strictly later than that one. A code of an earlier time step is refused even if no code of that step was ever accepted, so a code seen by a shoulder-surfer or relayed by a phishing page in real time is useless once a later one is accepted (NIST SP 800-63B-4 section 3.1.4.2: an OTP is accepted only once). The check of the time step and the update of the last accepted step MUST be one atomic step, so that two concurrent verifications of one code cannot both succeed.
3. Secret: at least 160 bits from a cryptographically secure random source, generated by the server. The server MUST NOT use a secret supplied in the request, and SHOULD refuse such a request.
4. Enrolment: the server shows the secret once, on the enrolment page, as an `otpauth://` URI and its QR code, and MUST NOT show it again or return it in any later response. The factor becomes active only after the holder enters one correct code for it. Until then the secret is a pending enrolment: it MUST be held only as REQ-CRYPT-111 item 6 states, and MUST expire unconfirmed after a time the server declares (RECOMMENDED: 10 minutes). An expired pending enrolment MUST NOT become active. The enrolment page MUST meet REQ-CRYPT-111 item 6.
5. An account has at most one TOTP factor. Binding a new one replaces the existing one when the new one becomes active, under the rules of REQ-SEC-076.

**REQ-SEC-074.** Passkeys (W3C Web Authentication Level 3).

1. The relying party ID MUST be the host name, without port, of the server's configured public base URL. On every registration and assertion the server MUST check `rpIdHash` against it, and MUST check that the client data `origin` equals the origin of the public base URL exactly (scheme, host and port) and that the client data `type` matches the ceremony.
2. Challenges: each challenge carries at least 128 bits from a cryptographically secure random source, is issued by the server for one ceremony, is bound to the page session (or, before a session exists, to the sign-in attempt) and to one purpose (registration, sign-in or step-up), works once, and expires at most 5 minutes after it was issued. The server MUST refuse a response to a challenge that was used, expired, or issued for another session or purpose.
3. User verification: the server MUST request `userVerification: "required"` and MUST refuse a registration or an assertion whose user verified (UV) flag is not set (NIST SP 800-63B-4 section 3.1.7).
4. The server MUST accept attestation conveyance `none`, MUST accept the ES256 algorithm, SHOULD accept RS256 and EdDSA, and MUST accept backup-eligible (syncable) credentials.
5. Binding: a credential is bound to one account. On step-up the server SHOULD send `allowCredentials` listing only the credentials of the page session's account, and MUST refuse an assertion whose credential is not bound to that account, whatever the client sent. On sign-in the credential MUST belong to an enabled account. A removed credential MUST NOT verify.
6. User handle: the WebAuthn `user.id` of an account MUST be a random value of 32 bytes from a cryptographically secure random source, created once for the account and held only in the sealed account record (REQ-CRYPT-111 item 7). It MUST NOT be, contain or be derived from the account name, an email address, the person handle or any directory identifier. `user.name` and `user.displayName` MAY be the account name, which only the holder's authenticator stores.
7. Signature counter: when the stored and the asserted signature counters are both non-zero and the asserted one is not greater, the server SHOULD refuse the assertion and SHOULD raise a content-free alert to the admins. A counter of zero is accepted, because syncable passkeys report zero.
8. Passkey sign-in, a sign-in with a passkey assertion with user verification and no password, is optional: a server MAY offer it (REQ-SEC-017 item 1, REQ-SEC-062 item 4). A server that offers it MUST give the same response, as REQ-SEC-062 item 5 requires, for an unknown credential, a credential of a disabled account and a failed check, and MUST find the account only as REQ-CRYPT-111 item 2 states. A server that does not offer it verifies a passkey at sign-in only as a second factor, together with the account's correct password (REQ-SEC-017 item 1), and at step-up.
9. The admin page and the setup CLI SHOULD warn, before the host name of the public base URL changes, that every registered passkey stops working.

Informative: the relying party ID ties every passkey to the public host name, so moving a quickstart from `localhost` to another host name makes every passkey unusable, and recovery (REQ-SEC-077) applies. Browsers offer WebAuthn only in a secure context: HTTPS, or `http://localhost`. Item 6 keeps the person handle out of authenticators and cloud passkey stores, where it would outlive an erasure (REQ-CRYPT-051).

**REQ-SEC-075.** Throttling second-factor verification (NIST SP 800-63B-4 sections 3.1.4.2 and 3.2.2).

1. Failed TOTP verifications and failed recovery-code attempts (REQ-SEC-077) of one account MUST count in one counter for that account, separate from the password counter of REQ-SEC-062. The waits of REQ-SEC-062 item 1 apply to this counter, with the same longest wait: an attempt made during a wait MUST be refused without checking the code and MUST NOT count. A successful TOTP verification or recovery resets the counter. The server MUST check the wait, check the code and count the result as one atomic step per account, so that attempts sent in parallel are not all checked within one wait. At sign-in, the server MUST check a code or a recovery code, and count a failure on this counter, only in an attempt whose password is correct. An attempt with a wrong password counts only on the password counter of REQ-SEC-062, and its response is the same whatever code it carried (item 4).
2. After at most 100 consecutive failures on that counter, the server MUST disable the account's TOTP factor: it MUST accept no code for it until the holder binds a new TOTP factor, which replaces it (REQ-SEC-073 item 5, REQ-SEC-076). Recovery codes stay usable, subject to item 1. The disabled factor stays bound: every sign-in still needs a second factor (REQ-SEC-017 item 1), so the account signs in only with another active factor, a passkey sign-in where the server offers one (REQ-SEC-074 item 8) or a recovery code, never with the password alone, and the disabled factor is replaced only under REQ-SEC-076 item 2 or in a recovery session. The server MUST record the disable in the audit log, MUST announce it to the holder through the channels of REQ-SEC-062 item 4, and MUST revoke every session of the account (REQ-SEC-016).
3. Failed passkey assertions MUST NOT count toward any disable: the server MUST NOT disable a passkey or an account because assertions failed. It MUST limit failed assertions per page session or sign-in attempt, and per source as REQ-SEC-062 item 2 defines the source.
4. The responses to a throttled attempt, a disabled factor, a wrong code and a failed assertion MUST follow REQ-SEC-062 item 5.
5. The counters, the last accepted time step and the disabled state MUST survive a restart of the server (REQ-CRYPT-111 item 3).

Informative: an assertion is a signature over a fresh challenge and cannot be guessed, so counting assertion failures adds no protection and would let anyone who can name a credential lock its holder out (AB57).

**REQ-SEC-076.** Binding and removing second factors (NIST SP 800-63B-4 section 4.1.2.1).

1. Only the account holder MAY bind a second factor to an account, and only to their own account, through the browser session of REQ-SEC-026. The server MUST NOT accept an MCP access token, a device token or an unauthenticated request for any binding, removal or reset. No admin, local operator command (including the setup CLI and the command of REQ-SEC-062 item 4), test-only component (REQ-SEC-068 item 7) or member of a provider's staff (REQ-CRYPT-110) MAY bind a second factor to an account.
2. Freshness: binding a factor to an account that has no bound second factor (a TOTP factor disabled under REQ-SEC-075 item 2 is bound) requires that the page session's password sign-in was made within the last 10 minutes, measured as for REQ-SEC-027 item 1. Binding any further factor, replacing the TOTP factor, removing a factor and issuing a new set of recovery codes require the freshness window of REQ-SEC-027 (REQ-SEC-048), except in a recovery session (REQ-SEC-077 item 4).
3. Removing: the holder MAY remove any of their factors. When the holder removes the account's last bound second factor while its password is shorter than 15 code points, the server MUST require a new password of at least 15 code points in the same action, before the removal takes effect (REQ-SEC-063). An admin MAY remove every second factor and recovery code of another account of the org (an admin reset), on the admin page, as a REQ-SEC-048 action; a reset MUST NOT bind a factor, set or reveal a password, or issue a session, device token or access token.
4. Sessions: removing a factor by the holder MUST revoke every other session of the account; an admin reset MUST revoke every session of the account (REQ-SEC-016).
5. Audit and notice: every binding, removal, reset and new set of recovery codes MUST be recorded in the audit log without any secret (REQ-CRYPT-111 item 9), and MUST be announced to the holder through the channels of REQ-SEC-062 item 4, including the next-sign-in notice that only the holder may dismiss. An admin reset MUST also be announced to every admin of the org. The first binding on an account that is, at the time of binding, an admin or a steward of any scope MUST also be announced to every admin of the org.
6. The enrolment, removal and reset pages MUST change state only on POST with an anti-CSRF token, never on GET, MUST NOT be framed (REQ-SEC-028 items 1 and 2), and MUST meet REQ-SEC-078.

Informative: the first binding needs only the password, because the account has nothing stronger yet. An attacker who holds the password of an admin or steward with no factor can bind their own factor and then approve; the notices of item 5 are the detective control (AB50), and the prompt of REQ-SEC-017 item 3 shortens the window. A cooling-off delay is not required, because the first admin must be able to approve on the day of setup. The quickstart tells the first admin to bind a factor right after setup.

**REQ-SEC-077.** Recovery codes (NIST SP 800-63B-4 sections 4.2.1.1, 4.2.2.2 and 4.2.3).

1. When the holder binds their first second factor, the server MUST issue a set of recovery codes and show it once. The holder MAY ask for a new set (REQ-SEC-076 item 2); a new set invalidates the earlier one at once.
2. A set holds 10 codes. Each code carries 80 bits from a cryptographically secure random source and is shown as 16 Crockford base32 characters in four groups of four. The server MUST store only the hashes of REQ-CRYPT-111 item 8, and MUST show a code only on the page that issues it (REQ-CRYPT-111 item 6), never in a URL, a log, an audit record or a notice.
3. A recovery code is accepted only at sign-in, together with the account's correct password, in place of the second factor. Each code works once. After a code is used, the server MUST invalidate every unused code of that set and issue a new set, shown once in the recovery session. Every attempt counts toward the counter of REQ-SEC-075.
4. A successful recovery starts a recovery session. A recovery session MUST allow only removing second factors of its account, binding a new second factor without the freshness window that REQ-SEC-076 item 2 otherwise requires, and showing the new set of recovery codes. It MUST NOT start the freshness window of REQ-SEC-027, MUST NOT be accepted for any other page action, and MUST NOT lead to an authorization code, an access token, a refresh token or a device token. It MUST end at most 10 minutes after it starts. A factor the holder reports lost is removed, not suspended (NIST SP 800-63B-4 section 4.3).
5. A successful recovery MUST revoke every other session of the account (REQ-SEC-016), MUST be recorded in the audit log, and MUST be announced to the holder and to every admin of the org through the channels of REQ-SEC-062 item 4.

Informative: a recovery code together with the password is NIST's "saved recovery code plus a bound single-factor authenticator". Recovery codes often sit in the same password manager a browser-driving agent can reach (R15), so a code only replaces a lost factor and never counts as the fresh factor. When the holder has lost both the factors and the codes, an admin reset (REQ-SEC-076 item 3), on a server that offers one, is the way back; a server that offers none leaves such an account without a way back. For the only admin of an org this draft has none (`spec/open-issues.md` OI-25).

**REQ-SEC-078.** Rendering on human pages. Every page the server serves to a human (sign-in, consent, approval, declassification, admin, enrolment, recovery and email confirmation pages) MUST:

1. render every item field (title, content, label and citations), every agent display name and other client metadata value, every scope and group name, every account and display name, and every other value an agent, a client or a user supplied, as text and never as HTML. A server that renders Markdown MUST use a renderer with raw HTML off, and MUST allow links only with the `https:` and `http:` schemes, each with `rel="noopener noreferrer"`;
2. never place such a value inside a script element, in an attribute value without the encoding that attribute needs, or in a URL;
3. send a `Content-Security-Policy` with at least `default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'`. The `script-src` directive MAY use nonces instead of `'self'`, and MUST NOT allow `'unsafe-inline'` or `'unsafe-eval'`. On a page whose form completes an authorization request (the sign-in and consent pages, REQ-SEC-002), `form-action` MAY also list the exact redirect URI of that request, once it has been validated (REQ-SEC-005), and nothing else. A page MAY add `img-src 'self' data:`. No page MAY relax `script-src`, `object-src`, `base-uri` or `frame-ancestors`.

Informative: without this, an agent that writes `<script>`, an `onerror` attribute or a `javascript:` link into a version's title or content, or into its self-asserted client name, runs script on the page origin when a steward opens the queue inside the freshness window. The script reads the anti-CSRF token and posts confirm for every item in the queue, so the CSRF and framing rules of REQ-SEC-028 do not stop it, and memory poisoning becomes publication with no human decision (AB56).

### 3.5 Enterprise-Managed Authorization (informative for v0.1)

Clients that support the MCP Enterprise-Managed Authorization extension present an ID-JAG through the RFC 7523 jwt-bearer grant. v0.1 does not require it. If a server adds it later, the identity in an identity-provider-issued ID-JAG maps to a user principal by (`iss`, `sub`) and REQ-PRIN-004 still applies. Claude-issued assertions identify users by email only, which REQ-PRIN-004 forbids unless the email is on a domain the org has verified; this needs its own ruling before support is added.

### 3.6 Token exchange (extension layer, specified, not tested in v0.1)

Custom apps sign users in through the brain like a stock client, so token exchange is not needed for v0.1. This section stays as the specification for a later version; v0.1 servers MAY omit it and its case (TC-AUTH-022) is not part of the v0.1 release gate.

**REQ-SEC-018.** If a server supports RFC 8693 token exchange, the `subject_token` MUST be a token whose audience is the brain's authorization server, the requesting client MUST be authenticated (A1), and the issued token MUST name the user as subject and the requesting client as current actor (`act`). For access control the server MUST consider only the top-level claims and the current actor; nested `act` claims are informational only (RFC 8693 section 4.1). The current actor is the agent principal.

## 4. Permission model

### 4.1 Actions

| Action | Meaning |
|---|---|
| `read` | Learn anything about an item: existence, ID, content, metadata, provenance, counts that include it. Search, get, list, citations, change notifications. |
| `write_private` | Create a version in the user's own private scope; withdraw the user's own proposal. |
| `propose` | Ask that a private version be published into a group or org scope. |
| `supersede` | Propose a new version that replaces a published one. |
| `reject` | Decline a pending proposal. |
| `delete` | Remove a version (REQ-SEC-040, REQ-SEC-056). |
| `approve` | Publish a pending version into its target scope. Human only, on the approval page. |
| `declassify` | Confirm, as steward of a source scope, that content derived from that scope may go to a broader scope (section 6.4). Human only, on the approval page. |
| `restore` | Return a withheld version to retrieval (REQ-SEC-053). Human only, on the admin page. |
| `rollback` | Withdraw everything a given user or agent wrote in a scope. Human only, on the admin page. |
| `erase` | Personal-data erasure (section 6.6). Admin only, on the admin page. |
| `manage` | Change scopes, mappings, stewards, agent grants and status. Admin only, on the admin page. |

### 4.2 What the user may do

**REQ-AUTHZ-002.** User permissions for a version with scope `S`, writer `W` (`provenance.writer`) and core status `status`:

| Status | `read` | Other actions |
|---|---|---|
| `private` | user == W | W: `propose` (to a scope W is a member of), `delete`; `supersede` where the core specification allows a private version to be superseded. |
| `pending` | user == W; or a steward of the target scope, subject to REQ-AUTHZ-022; or, on the approval page only and while the declassification request is open, a steward of the recorded scope of an incompatible source of this proposal who qualifies under REQ-SEC-037 | W: withdraw, `delete`. Steward of target: `reject` (agent or page), `approve` (page only). Qualifying steward of a source scope: `declassify` or reject the declassification (page only). |
| `published` | user is a member of S | Member of S: `supersede`. Steward of S: `delete` (confirmed on the page), `rollback` (admin page). |
| `superseded`, S a group or org scope | user is a member of S | Steward of S: `delete` (confirmed on the page), `rollback` (admin page). |
| `superseded`, S the writer's private scope | user == W | W: `delete`. |
| `withheld` (section 6.5) | nobody through any tool; stewards of S on the admin page, within REQ-AUTHZ-033 | Steward of S: `restore` (REQ-SEC-053) or `delete`. |
| `erased` | nobody | none |

**REQ-AUTHZ-003.** A user MAY propose a version only into a scope they are a member of.

### 4.3 What the agent is granted

**REQ-AUTHZ-010.** An agent grant is a tuple (agent, scope selector, action set, effect). Scope selectors: `private` (the signed-in user's own private scope), `scope:<id>`, `groups` (every group scope), `org`. Grantable actions: `read`, `write_private`, `propose`, `supersede`, `reject`, `delete`. Effect: `allow` or `deny`.

**REQ-AUTHZ-011.** Only an admin MAY create, change or remove agent grants, and only on the admin page. No MCP tool, extension method or token claim MAY create, widen or remove a grant.

**REQ-AUTHZ-012.** A newly seen agent (status `new`) MUST receive exactly: `allow` {`read`, `write_private`, `delete`} on `private`. It MUST NOT read group or org scopes or propose until an admin grants it. The admin is told about the new agent on the admin page, with the warnings of REQ-PRIN-013 for A3 and A4 clients.

**REQ-AUTHZ-013.** `approve`, `declassify`, `restore`, `rollback`, `erase` and `manage` are not grantable to any agent. This is a protocol rule, not a setting. A server that offers a way to grant them does not conform.

**REQ-AUTHZ-014.** A `blocked` agent has no permissions. Its existing sessions are revoked (REQ-SEC-016).

**REQ-AUTHZ-042.** Each tool call is permitted only when both the user action and the agent grant in this table hold, evaluated under REQ-AUTHZ-015 for every version and scope the call names. `scope_class` is as defined in REQ-AUTHZ-015. Every call that names a version also needs agent `read` on that version's `scope_class`; without it the call returns `not_found` (REQ-AUTHZ-032). Tool descriptions in the core specification defer to this table rather than restating roles.

| Tool | User action (REQ-AUTHZ-002) | Agent grants needed |
|---|---|---|
| `brain_remember`, no target | create in own private scope | `write_private` on `private` |
| `brain_remember`, with target `T` | create, then `propose` to `T` (member of `T`, REQ-AUTHZ-003) | `write_private` on `private`; `propose` on `T` |
| `brain_propose` | `propose` own private version to `T` | `read` and `write_private` on `private`; `propose` on `T` |
| `brain_withdraw` | withdraw own pending version | `read` and `write_private` on `private` |
| `brain_search`, `brain_get` | `read` | `read` on each version's `scope_class` (REQ-AUTHZ-020) |
| `brain_list_scopes` | member of each listed scope | `read` on each listed scope (REQ-AUTHZ-035) |
| `brain_list_pending`, as writer | `read` own pending versions | `read` on `private` |
| `brain_list_pending`, as steward | steward of `T`, `read` under REQ-AUTHZ-022 | `read` on `T` |
| `brain_approve` | steward of `T`, `read` under REQ-AUTHZ-022; returns a link only | `read` on `T` |
| `brain_reject` | steward of `T`, `read` under REQ-AUTHZ-022 | `read` and `reject` on `T` |
| `brain_supersede` of a published version in `S` | `supersede` (member of `S`) | `read` and `supersede` on `S` |
| `brain_supersede` of an own private version, where allowed | `supersede` own private version | `read` and `write_private` on `private`; `propose` on `T` if a target is given |
| `brain_delete` of an own private-scope version | `delete` (REQ-SEC-056) | `read` and `delete` on `private` |
| `brain_delete` of a published or superseded version in `S`; returns a link only | steward of `S` | `read` and `delete` on `S` |

The approval page and the admin page are not tools and need no agent grant; they are human-only (REQ-SEC-026, REQ-SEC-049).

### 4.4 Two-principal evaluation

**REQ-AUTHZ-015.** For an action `a` on an item `i` in request context (user `u`, agent `g`):

```
permit(u, g, a, i) =
      context_valid(u, g)                 -- token valid, session live, facts fresh (3.3)
  AND user_allows(u, a, i)                -- section 4.2
  AND agent_allows(g, a, scope_class(i))  -- some allow grant matches
  AND NOT agent_denies(g, a, scope_class(i))
  AND every input above evaluated without error
```

`scope_class(i)` is `private` when the version is in the signed-in user's own private scope, otherwise the version's scope. For a pending version, `scope_class` is `private` for its writer and the target scope for a steward. Any other combination is deny.

**REQ-AUTHZ-016.** An explicit `deny` grant MUST override every `allow` grant that matches the same agent, action and scope, regardless of selector specificity.

**REQ-AUTHZ-017.** The user's permission MUST NOT be widened by the agent's grant, and the agent's grant MUST NOT be widened by the user's permission. An agent granted `read` on `org` and `groups` sees, for a given user, only the scopes that user is a member of.

### 4.5 Mapping to AuthZEN 1.0

The PDP interface follows the OpenID AuthZEN Authorization API 1.0. The PEP is the server's single enforcement point (REQ-AUTHZ-021).

**REQ-AUTHZ-018.** Two-principal checks MUST be sent as an Access Evaluations request with two evaluations and `options.evaluations_semantic` = `deny_on_first_deny`: one with `subject` `{type: "user", id: <person handle>}`, one with `subject` `{type: "agent", id: <client identifier>}`, sharing `action` `{name: <action>}`, `resource` `{type: "item", id: <version id>, properties: {scope, status, writer, target_scope}}` and `context` `{org, session, freshness, private_scope}`, where `private_scope` is the ID of the signed-in user's own private scope (REQ-AUTHZ-020). The PEP permits only if the response contains exactly two decisions and both are `true`.

The PEP MUST derive `private_scope` from the person handle of the verified request context, for every request, and MUST NOT reuse it across requests of different contexts. The PDP MUST decide the user's access to a private scope only from its own record of who owns that scope, never from `context`. It MAY use `private_scope` only to resolve the agent selector `private` (REQ-AUTHZ-010), and then only for a scope of type private whose owner, in its own records, is the user of the paired evaluation. A server's own tests SHOULD check that a PEP context carrying another person's `private_scope` yields deny on the user evaluation for a version in that person's private scope.

Rationale: AuthZEN defines one subject per evaluation and no standard for evaluating a pair. Putting the agent only in `context` would let a PDP that ignores unknown context permit on the user alone. Two evaluations make the agent check impossible to skip silently.

**REQ-AUTHZ-019.** The PEP MUST treat as deny: a transport error, a non-200 response, a missing or non-boolean `decision`, fewer or more decisions than requested, a per-evaluation error in `context`, or a `context` it does not understand (AuthZEN 1.0 sections 5.5, 7.2.1 and 10.1.2).

**REQ-AUTHZ-043.** Whether a call returns `unavailable` (REQ-TOOL-009) MUST depend only on the request context and on server-wide state, never on any version or scope the call names. A server MUST establish, before it looks up any named version or scope, that it can decide for this context: the token and session are valid, the membership snapshot is fresh, the PDP and the key provider are reachable (REQ-CRYPT-034), the search projection is not rebuilding (REQ-CRYPT-012, for search only), and writes are not paused after a restore (REQ-SEC-071, for a call that creates a version only). If any of these fails, the call returns `unavailable`. A decision about a named version or scope that fails after that point (REQ-AUTHZ-019) MUST be returned as `not_found`, exactly as for a random unused ID. Otherwise `unavailable` versus `not_found` tells a caller which IDs exist.

After a permit: when the decision for a named version is a permit and a later step that serves that version to the caller fails, the server MUST return no item data of that version, and MUST answer as follows.

| Failure after the permit | `brain_get` and other calls naming the version | `brain_search` |
|---|---|---|
| Authentication tag mismatch, AAD mismatch, unwrap failure, missing data key, a scope name of the version that fails to open (REQ-CRYPT-124), or any other cryptographic failure on that version (REQ-CRYPT-002) | `not_found`, identical to a random unused ID, plus a content-free integrity alert; for a missing data key, the alert only when the version is not known to be erased (REQ-CRYPT-058) | the version is left out of the result (REQ-RET-002); the rest of the result is returned |
| The read log cannot be written (REQ-SEC-070), the key service becomes unavailable, or the embedding service fails | `unavailable` | `unavailable` for the whole call, with no item data |
| Any other failure | `not_found` | `unavailable` for the whole call, with no item data |

A cryptographic failure stays `not_found` so that a tampered or swapped row looks exactly like a missing one (TC-CRYPT-006, 007). The failures in the second row are failures of server-wide services the request depends on; answering them with `unavailable` tells the caller only that it may read the version, which it may learn anyway. The server MUST NOT return `unavailable` for a named version whose decision was not a permit. A write that fails after every check on what it names has passed (for example the store fails while it records the version or its source chain, REQ-PROV-012) returns `unavailable` and stores nothing. Whether such a failure occurs MUST NOT depend on which versions or scopes the write names; in particular the server MUST store a source chain in a form with no size bound of its own (for example one row per entry, REQ-PROV-012).

Display names. A person record that fails to open (REQ-CRYPT-002) while the server resolves the `display_name` of a principal reference (the writer, the approver or any history actor, REQ-PROV-009) of a version whose decision was a permit does not fall under the first row of the table. The server MUST return the version, and MUST return that reference exactly as for a person whose record holds no display name: the same `id`, no `display_name` and no `pseudonymised`. It MUST raise the content-free integrity alert of REQ-CRYPT-002 for that person record at least once, and at most once per server instance, in each period in which the record fails to open, whatever the number of reads; the server documents the length of the period and how it aligns it (RECOMMENDED: one hour, as for failed unwraps in REQ-CRYPT-044). Only a failure to open the person record falls under this rule: a cryptographic failure on the version itself (its content, its data key or a scope name of the version) stays in the first row (`not_found`), and a key service that becomes unavailable stays in the second row (`unavailable`). A person record MUST NOT be an input to any access decision (REQ-AUTHZ-018).

Rationale: answering `not_found` for the version would let a database writer (CA4) hide every item one person wrote by tampering with one record. Answering in the erased shape (`pseudonymised: true`) would tell every reader that a living person was erased, and would let the same writer make any author look erased with one edit. A reference without a display name is a normal shape that a permitted reader sees anyway, so it is no oracle.

**REQ-AUTHZ-020.** Retrieval pre-filters MUST use the AuthZEN Resource Search API with resource type `scope`, once for the user and once for the agent, and take the intersection. The permitted set for `brain_search` is: `published` versions in the intersected scopes, plus the user's own `private` and `pending` versions if the agent holds `read` on `private`. `superseded` versions are never in search results (REQ-RET-003); they are read through `brain_get` and `superseded_by` links under REQ-AUTHZ-002. Pending versions of other writers never appear in search, including for stewards, who read them through `brain_list_pending`, `brain_get` and the approval page (REQ-WRT-004). A PDP response `page.total` or `page.count` MUST NOT be passed to a client. Both Resource Search requests MUST carry the `context` of REQ-AUTHZ-018, including `private_scope`, the ID of the signed-in user's own private scope. That is how the agent search resolves the selector `private` (REQ-AUTHZ-010): it names that one scope and never another user's private scope. Before it takes the intersection, the PEP MUST follow every page of each search to its end. If any page fails, or a search does not end within a server-set bound on the number of pages, the call returns `unavailable` with no item data (REQ-RET-004). The PEP MUST drop from each result every ID that is not a scope of the deployment's org and every private scope other than the caller's own.

### 4.6 Single enforcement point

**REQ-AUTHZ-021.** Every path that returns item data or item metadata MUST pass through the same enforcement point before the data leaves the server: tools, extension-only fields in `structuredContent`, MCP resources (list, read, templates), `subscriptions/listen` change events, extension methods, the approval page, the admin page, export, audit views and error messages. Filtering MUST happen before ranking, snippet generation, counting, deduplication or any model call. Post-retrieval filtering by a client is never sufficient.

## 5. Non-disclosure (the leakage oracle)

This section refines the starting oracle in `docs/scope.md` section 9. An item is **hidden** from a request context when `permit(u, g, read, i)` is false.

**REQ-AUTHZ-030.** For every hidden item, the response to any request MUST be identical to the response the server would give if the item had never existed, in: status code, error code, error message, body structure, field presence, result order among visible items, counts, totals, facets, "more results" flags, pagination tokens' behaviour, cache headers and change events. Request IDs, dates and timing are excluded (timing is a known limit, section 5.1).

Consequences, each a MUST:

- **REQ-AUTHZ-031.** Counts (search totals, pending counts, scope item counts, "N more") include only items readable in the request context. Exceptions: (1) on the admin page an admin MAY see, per scope, the number of pending items in a scope with no steward, with no titles, content or IDs; (2) the `version` number of a published version (REQ-ITEM-022) is fixed once at publication from the versions of its chain published to the same scope, so it MAY reflect versions that have since been withheld, deleted or erased. It MUST NOT count anything that was never published to that scope, and it MUST NOT be recomputed when a counted version later leaves the readable set (a recount would reveal when, and that, a removal happened).
- **REQ-AUTHZ-032.** `brain_get`, `brain_propose`, `brain_withdraw`, `brain_supersede`, `brain_reject`, `brain_approve`, `brain_delete` and any other call naming a hidden item, or an item the context may not act on, return the same `not_found` error as for a random unused ID (REQ-TOOL-008). Not-found and forbidden are one error.
- **REQ-AUTHZ-033.** Citations, `sources`, `supersedes` and `superseded_by` links, and provenance of a visible item that refer to a hidden item are omitted entirely: no ID, title, placeholder, "redacted" marker or count. In addition:
  - `withhold` and `restore` events, and every `reason` text, are shown only to stewards of the version's scope on the admin page, never in a tool result or extension field. A rejection reason is shown only to the steward who gave it, on the approval page (REQ-WRT-040). A server-generated withhold reason names a source only to a steward who may read that source; otherwise it says only that the version was withheld by the system.
  - Personal-data erasure adds no event to any version's history; it is recorded in the audit log only (REQ-SEC-047).
  - Declassification requests, confirmations and rejections by source-scope stewards, and system rejects caused by source removal (REQ-SEC-051), are never recorded in a version's history, so they are never visible to the target scope.
- **REQ-AUTHZ-034.** A write that cites a hidden item as a source, or names a scope the user is not a member of, fails with the same error as for a nonexistent item or scope.
- **REQ-AUTHZ-035.** Scope listings return only scopes the user is a member of and the agent may read. Scope names are confidential.
- **REQ-AUTHZ-036.** Item, version and scope IDs and person handles are server-generated and carry at least 122 bits from a cryptographically secure random source, in addition to any time prefix (REQ-CRYPT-015). A UUIDv7 or ULID alone does not meet this. Clients cannot choose IDs. IDs MUST NOT be sequential and MUST NOT encode names, titles or directory identifiers.
- **REQ-AUTHZ-037.** Deduplication, conflict detection and "similar item exists" hints consider only readable items.
- **REQ-AUTHZ-038.** Pagination tokens are AEAD-sealed (REQ-CRYPT-025), not only signed, and bound to the request context and query; a token presented in a different context behaves as an invalid token for any context.
- **REQ-AUTHZ-039.** Any MCP result that carries caching hints and contains item data MUST declare `cacheScope: "private"` (MCP 2026-07-28 caching utility, which defines `ttlMs` and `cacheScope` for list, read and discovery results). Every HTTP response that contains item data MUST carry `Cache-Control: private, no-store`. Results that carry no item data, such as `tools/list` (REQ-TOOL-002), are not covered.
- **REQ-AUTHZ-040.** Notifications to admins or stewards (for example "scope has no steward") contain no item content, title or ID unless the recipient can read the item.
- **REQ-AUTHZ-041.** Superseded versions follow the scope of the version. An item's visible status MUST NOT reveal a successor the viewer cannot read; the predecessor's status stays unchanged until the successor is published, and the successor's scope MUST equal the predecessor's scope.

### 5.1 Known limits (v0.1)

- Response timing may differ between hidden and nonexistent items.
- Ranking statistics (for example inverse document frequency in keyword search, or vector index structure) may be computed over a corpus that includes hidden items. Scores are not returned by default; if returned, they are a side channel.
- A human who can read an item can always retell it. The protocol stops automated and accidental laundering, not deliberate human disclosure.
- A steward who restores a withheld version learns whether the restore completed at once or waits for other confirmations (REQ-SEC-053), which hints that the version had a source the steward cannot see. Accepted as a known limit by the project owner on 2026-11-28 (threat model R11); v0.1 adds no uniform delay before restores.
- A steward of a group scope who read another writer's pending version there (REQ-AUTHZ-022, REQ-SEC-052) and kept a private note of it can, after the writer withdraws it, propose the note elsewhere and confirm the declassification as a steward of that scope. The writer who withdrew it has no say. Accepted by the project owner on 2026-11-28 as human disclosure (threat model R13).
- A gap in the `version` numbers of a chain (REQ-ITEM-022, REQ-AUTHZ-031 exception 2) shows a member that a version once published to the same scope has since been withheld, deleted or erased, but not which, why, or when.

## 6. Write lifecycle security

### 6.1 Writing

**REQ-SEC-020.** Every write through an agent creates a version in the writer's private scope, with `provenance.writer` set to the user principal from the token. Status, scope, writer, agent, approver, timestamps, trust level, observed sources and the agent-written flag are set by the server. A request that supplies any of these MUST be rejected with `invalid_input` (REQ-TOOL-006); nothing from it is stored.

**REQ-SEC-021.** Every version written through an MCP token is flagged agent-written and records the agent principal and its assurance level at write time.

**REQ-SEC-022.** Every version carries a trust level set by the server: `unreviewed` until a steward approves it, `reviewed` after. Results MUST return status, scope, sensitivity label (labels are defined per deployment), trust level, agent-written flag and provenance (filtered per REQ-AUTHZ-033) with every item, so a client can treat unreviewed content as untrusted data.

**REQ-SEC-023.** No sequence of MCP tool calls or extension methods, with any arguments, MAY change a version's status to `published` or move it into a group or org scope. Only the approval page can (REQ-SEC-030).

### 6.2 Proposing and the approval page

**REQ-SEC-024.** `brain_propose` moves the writer's own `private` version to `pending` with a target scope, without creating a new version: the version keeps the source set recorded when it was written (REQ-SEC-035, REQ-SEC-050). `brain_remember` with a target creates the version directly in `pending`. A pending version stays readable only by its writer and, through REQ-AUTHZ-022, by stewards of the target scope. `brain_withdraw` moves the writer's own `pending` version back to `private`; it voids every confirmation link, open page confirm and declassification of that proposal, and the writer keeps the version.

**REQ-AUTHZ-022.** A steward of target scope `T` may read a pending version only after every source-scope confirmation required by section 6.4 is complete. Before that, the version is hidden from the steward of `T` (it does not appear in their tool results, their approval page queue (REQ-WRT-024) or any count).

**REQ-SEC-025.** `brain_approve` MUST return only a link to the approval page and MUST NOT change any state; the link is returned in the tool result only, never through URL-mode elicitation. The link MUST:

1. carry only an opaque reference with at least 128 bits from a cryptographically secure random source, resolved server-side (or AEAD-sealed, REQ-CRYPT-025), and no credential, authority, title, content or personal data (REQ-WRT-025);
2. be bound to the human who requested it: when another human opens it, the page behaves exactly as for a random reference and accepts no confirmation through it (REQ-WRT-026);
3. identify one proposal of one version; a withdraw, a reject, a new proposal of the same version, or the version leaving `pending` voids it;
4. expire after 1 hour by default, at most 24 hours as configured by an admin, and stop working once used (REQ-WRT-027).

The same rules apply to the link `brain_delete` returns for a published or superseded version (REQ-SEC-040).

**REQ-SEC-026.** The approval page MUST authenticate the human with a browser session established by interactive sign-in at the brain's authorization server, separate from any MCP access token. The page MUST NOT accept bearer tokens, and the MCP endpoint MUST NOT accept the page's session cookie.

**REQ-SEC-027.** Approving MUST require that the steward authenticated interactively, with a second factor or a passkey, within the last 10 minutes. With an external identity provider this is an interactive sign-in at the directory with OIDC `max_age` or `prompt=login`. In built-in directory mode, a successful verification, in the same page session, of a TOTP code (REQ-SEC-073) or of a passkey assertion with user verification (REQ-SEC-074) for the account of that session starts the freshness window, including the verification made at the sign-in that established the page session. A password, a recovery code (REQ-SEC-077), a device token or a session cookie MUST NOT start it.

1. The window is absolute: it ends 10 minutes after the authentication that started it, and activity MUST NOT extend it. The server MUST hold its start time on the server-side page session record, never in a value the client holds.
2. The window belongs to one page session: an authentication in one browser MUST NOT make another session of the same person fresh.
3. In built-in directory mode an account with no active second factor cannot meet the window: every REQ-SEC-048 action MUST be refused and the human sent to bind a factor, or, when a bound factor is disabled, to recovery (REQ-SEC-076, REQ-SEC-077). There is no password-only fallback, for admins included.
4. Within the window each item needs one click. The page MUST NOT offer a single action that confirms more than one version or gives more than one declassification: each confirm is bound to one version shown in full (REQ-SEC-028, REQ-SEC-029). An action that rejects several versions or declassification requests at once MAY be offered, because rejecting only narrows visibility.

REQ-SEC-048 extends this freshness rule to every other widening or destructive page action.

**REQ-SEC-048.** Every state-changing action on the approval page or the admin page MUST require the browser session of REQ-SEC-026 and the freshness window of REQ-SEC-027, except actions that only narrow visibility or access. Fresh sign-in is required for: approve, declassify, confirmed delete, restore, rollback, personal-data erasure, granting or widening an agent grant, removing a deny grant, approving or unblocking an agent, creating or changing scopes, mappings and steward roles, admitting guests, rotating or revoking a signing key (REQ-SEC-067), setting, changing or removing an account's email address (REQ-PRIN-024), setting, changing or removing an account's display name (REQ-PRIN-026), changing the observation window (REQ-SEC-072), and, wherever they are offered, binding a second factor other than the first, replacing or removing a second factor, issuing a new set of recovery codes and an admin reset of another account's second factors (REQ-SEC-076; the first binding and a recovery session follow REQ-SEC-076 item 2 and REQ-SEC-077 item 4). Fresh sign-in is not required for: reject, rejecting a declassification, blocking an agent, revoking sessions, removing an allow grant and adding a deny grant, so incident response is not slowed. Nor is it required for requesting a new email confirmation link (REQ-PRIN-024 item 3), which grants nothing. The rules of this requirement for an email address apply on any page that offers the action, including a page where the account holder changes their own address.

**REQ-SEC-049.** The admin page MUST meet REQ-SEC-026, REQ-SEC-028, REQ-SEC-029 and REQ-SEC-048 as the approval page does. An admin page confirm (rollback, erasure, restore, delete) MUST be bound to the selection the human was shown, MUST fail if that selection changed, and MUST be single-use.

**REQ-SEC-028.** The approval page MUST:

1. change state only on POST with an anti-CSRF token, and never on GET;
2. send `Content-Security-Policy: frame-ancestors 'none'` and `X-Frame-Options: DENY`, and meet REQ-SEC-078;
3. send `Referrer-Policy: no-referrer`, because it shows a version's external citations as links and following one would otherwise send the page URL, with the version ID, to the cited site;
4. show the full content, target scope, writer (REQ-PRIN-026), agent (REQ-PRIN-013, REQ-WRT-021) and visible sources;
5. show nothing for an item the signed-in user may not act on (REQ-AUTHZ-032 applies to the page). A page URL or form that names a version or proposal the signed-in human may not act on MUST get exactly the response for a random reference, and a POST that names it MUST change nothing, even when it carries a valid anti-CSRF token of the human's own session. Page URLs are not bound to one steward: another human who may act on the same version sees it through the same URL (REQ-WRT-024).

**REQ-SEC-029.** The confirm action MUST be bound to the version and the proposal shown. If the version or the proposal changed after the page loaded (including a withdraw and re-propose of the same version), the confirm MUST fail and the page MUST reload. A confirm MUST be single-use.

**REQ-SEC-030.** At the moment of confirmation the server MUST re-evaluate: the confirming user is a steward of the target scope (REQ-PRIN-016, live); the version is still pending under the same proposal; every required source-scope confirmation is still valid (none voided under REQ-SEC-051); the writer is still a member of the target scope and the writer's account is enabled, both from the same directory facts (live in built-in directory mode, REQ-SEC-014); and the agent the version was written through (REQ-SEC-021) does not have status `blocked` in the agent registry (REQ-AUTHZ-014). If any check fails the version stays pending. A version refused only because its agent is blocked becomes confirmable again when the agent is unblocked; reject stays available.

At a declassification confirm (REQ-SEC-037) the server MUST re-evaluate: the confirming user is a steward of the source's recorded scope (live); the user is a member of every other recorded scope of an incompatible source of the same proposal (REQ-SEC-037); the version is still pending under the same proposal; and the recorded scope still exists. If any check fails, nothing is recorded.

The server MUST make these checks and the change they allow as one atomic step, so that no other transition of the same version commits between them (REQ-CRYPT-032).

**REQ-SEC-031.** A steward proposing into a scope they steward still confirms on the approval page. The version is flagged agent-written.

**REQ-SEC-032.** `reject` MAY be done through an agent with the steward's identity and the agent grants of REQ-AUTHZ-042, because its effect only narrows visibility. A rejected version returns to private, written by the same writer.

### 6.3 Superseding

**REQ-SEC-033.** Shared items are never edited in place. Any MCP or extension call that would change a published version's content, scope or provenance MUST fail. A correction is a new version with `supersedes` set, flowing through propose and approval. The predecessor stays published and unchanged until the successor is approved, and then becomes superseded.

**REQ-SEC-034.** A `supersedes` link is a declared source (section 6.4).

### 6.4 Derived items and laundering

Scope question 2: an agent reads an item in group A and writes a summary to the org.

**REQ-SEC-035.** Every version, private ones included, has a source set fixed when it is written: the brain versions it declares as sources (including `supersedes`), plus the versions the server returned to the same user, through any agent, within the observation window before the write (8 hours by default, at least 1 and at most 24 hours, REQ-SEC-072). The server MUST record both in the version's provenance at write time (REQ-PROV-005, REQ-PROV-007) and return each source only to readers of that source (REQ-AUTHZ-033).

**REQ-SEC-057.** The server keeps two different records for REQ-SEC-035, and they MUST NOT be confused (REQ-CRYPT-016):

1. The **read log**: which version was returned to which person handle and when. It exists only to compute observed sources. It lives in the read log store (REQ-CRYPT-118): it MUST survive a crash, MUST expire at the end of the observation window (REQ-CRYPT-118 item 3), MUST NOT be in any logical dump or backup the server makes or documents (physical copies as REQ-CRYPT-118 item 2 states), MUST be empty after a restore (REQ-CRYPT-118 item 2), and MUST be deleted for a person on their erasure. REQ-SEC-070 sets what it records. Because a restore empties it, the server pauses writes for one window after a restore (REQ-SEC-071).
2. The **source snapshot** in each version's provenance: the source version IDs and, for each, the scope it was in at write time. It is item metadata in the item store, persists for the life of the version, and is erased with it. It holds no read times. Compatibility (REQ-SEC-036), declassification (REQ-SEC-037), cascades (REQ-SEC-038) and restore (REQ-SEC-053) all use the snapshot, never the read log, so they work after the window has passed and after the source is removed.

The content-free read audit (REQ-CRYPT-073) is a separate record kept for accountability. It MUST NOT be used to compute observed sources, and the read log MUST NOT be kept longer by reading it back from the audit.

**REQ-SEC-070.** Recording reads in the read log.

1. Before it sends a tool result, the server MUST record in the read log, under the person handle of the request context, every version that the result carries as an item (a WireItem with its title and content): the `item` of `brain_get`, each entry of `results` of `brain_search`, and the item any other tool returns, including the caller's own new version in the result of `brain_remember`. Each entry holds the version ID, its recorded scope (the version's scope at that time, or for a `pending` version of another writer its target scope, REQ-SEC-052) and the time. Recorded means durably written, with the write reported complete (REQ-CRYPT-118 item 1), before the server sends any item data of the result; the server MUST NOT buffer read log writes and send the result first.
2. If the server cannot record every such version, it MUST NOT send the item data of any of them. The call fails as REQ-AUTHZ-043 states for a failure after a permit. For a call that writes a version, such as `brain_remember`, the write is not stored either.
3. The server MUST NOT record a version for a call that returns no item data of it (for example a call that ends in `not_found` or `unavailable`).
4. A version that a result names only as a citation or a link (`sources`, `observed_sources`, `supersedes`, `superseded_by`) is not carried as an item and is not recorded.
5. The approval page and the admin page (`REQ-WRT-020` to `REQ-WRT-024`, REQ-SEC-039) MUST record in the read log, under the person handle of the signed-in human, every version whose title or content they show, including `pending` versions under review and `withheld` versions, with the recorded scope of item 1 (the version's scope, or for a `pending` version of another writer its target scope, REQ-SEC-052). They MUST record them as item 1 requires before they send any response that carries the title or content, and if they cannot record every such version they MUST NOT send the title or content of any of them. A version a page names without its title or content is not recorded.

Informative: item 2 makes the read log fail closed. A read that returned data but was not recorded would be missing from the observed sources of the next write, and the laundering check of REQ-SEC-035 would pass it (TC-LEAK-078). Item 5 applies the same rule to the steward who reviews proposals on the approval page or withheld versions on the admin page: the read log is keyed on the person, not the channel, so reading a version on a page and then asking an agent to write it up for another scope records the version as an observed source. For a withheld version, its source chain (REQ-SEC-059) then carries the removed source into the new version, and the steward of the removed source's scope is asked (REQ-WRT-037) (TC-LEAK-082).

**REQ-SEC-071.** Write pause after a restore. A restore empties the read log (REQ-SEC-057 item 1), so the laundering check (REQ-SEC-035) cannot see reads made in the observation window before it. The server MUST pause writes for one window after every restore, under these rules (TC-LEAK-080):

1. **Paused calls.** While the pause is in force, the server MUST answer every call that creates a version with the `unavailable` tool error (`REQ-TOOL-009`) and MUST store nothing for it: `brain_remember`, with or without a target scope, `brain_supersede`, and every extension method or import that creates a version. Every other call and page action goes on as normal, including reads, `brain_propose` and `brain_withdraw` of existing versions, and confirming proposals held in the restored item store, whose sources were recorded before the backup.
2. **Order.** The server MUST decide whether a call is paused while it establishes the request context, after the access token is verified and before it looks up any named version or scope (REQ-AUTHZ-043). A paused call therefore gets the same answer whatever it names, and a write into a group scope and a write into the private scope are refused alike. The answers to paused calls MUST be identical apart from the JSON-RPC `id`; their message MAY say that writes are paused and when they resume.
3. **Start at a restore.** Every restore that the server performs, or that its documentation tells the operator to perform, MUST start the pause in the same step that empties the read log (REQ-CRYPT-062, REQ-CRYPT-118 item 2), before the server serves a tool call.
4. **Start when a restore cannot be ruled out.** The server MUST keep a read log marker: a random value of at least 128 bits, held in both the item store and the read log store, written to both when the read log store is first initialised and replaced in both whenever a pause starts. At every startup, before it serves a tool call and before it initialises a missing read log store, the server MUST start the pause if the item store holds any version and the two markers are not both present and equal. A deployment whose item store holds no version does not pause. The server MUST NOT create or reinitialise the read log store, or write a read log marker, except at startup after this check or as part of a pause start.
5. **Resume time.** When the pause starts, the server MUST set its resume time to the start of the pause plus the longer of the observation window in force in the restored item store (REQ-SEC-072 item 3) and the window in force before the restore. The documented restore procedure MUST read the window in force before it overwrites the item store of a running deployment; only a restore onto a deployment that is not running (for example onto new hardware after a loss) may lack that value. If the window in force rises while the pause is in force, the server MUST move the resume time to the start of the pause plus the raised window. Time is measured on the server clock. The pause ends only when the server clock reaches the resume time: a restart MUST NOT end or shorten it, no setting changed after the pause started may shorten it, and a pause that starts while another is in force MUST NOT set an earlier resume time than the stored one.
6. **Crash order.** When a pause starts, the server MUST first store the resume time durably in the item store, replacing the item store's read log marker in the same transaction, and only then replace the read log store's marker, all before it serves a tool call. A failure at any point then leaves either the stored resume time in force or the markers unequal, so the next start pauses again.
7. **No override.** The server MUST NOT offer any way to end the pause early or to shorten it, whether on the admin page, in the setup CLI, through configuration or by any other path.
8. **Shown to the admin.** While the pause is in force, the admin page MUST show that writes are paused and the resume time.

Informative: the pause depends only on server-wide state and on whether a call creates a version, never on what the call names, so it is no oracle (REQ-AUTHZ-043). Item 4 catches a logical restore done by hand and a read log store that was lost, replaced or pointed elsewhere. A copy of both stores taken and restored together outside the documented procedure, such as a volume snapshot, carries matching markers and cannot be detected; residual risk R10 in `threat-model.md` covers that case only. With the cap of REQ-SEC-072, the pause lasts at most 24 hours.

**REQ-SEC-072.** Observation window. The observation window of REQ-SEC-035 is 8 hours by default (TC-LEAK-081).

1. It MUST be at least 1 hour and at most 24 hours. The server MUST reject a change to a value outside these bounds, and MUST refuse to start with a configured value outside them.
2. After setup, only an admin changes it, on the admin page. Changing it is a REQ-SEC-048 action, and the server MUST record each change in the audit log with the old value, the new value, the acting admin and the time. A deployment MAY set the window at setup, before the item store holds any version; after that the server MUST read the window only from its own stored setting and MUST NOT take a new value from any other source. A server SHOULD log at startup when a configuration source names a value that differs from the stored one, saying that the configured value is ignored.
3. The window in force is the value the laundering check uses at a given time. A change raises the window when the new value is at least the window in force at the time of the change; any other change lowers it. A raised window is in force at once. A lowered value MUST come into force only once the window in force at the time of the change has passed since the change, and no later change may bring that time forward; until then the earlier window stays in force, for the laundering check and for read log expiry (REQ-CRYPT-118 item 3).

Informative: the floor stops the laundering check from being switched off (a window of 0 records no observed source, so no declassification is asked), and item 3 stops a short-lived lowering from hiding reads already recorded. The cap bounds what the read log holds about who read what (REQ-SEC-057), what a physical copy can hold (REQ-CRYPT-118 item 2) and the length of the write pause (REQ-SEC-071).

**REQ-SEC-059.** (Open-questions Q15, resolved 2026-11-28.) At write time the server MUST also record in the source snapshot the **source chain**: for every version m in the effective source set (REQ-SEC-050), one entry reached through m for every member of m's own effective source set as recorded in m's snapshot, and every entry of m's own source chain as recorded in m's snapshot, each keeping the version through which it was reached there. The chain therefore holds the recorded ancestry of every member, recursively, subject to items 1 and 2 below. Each entry holds only a version ID, its recorded scope and the ID of the version through which it was reached; no title, content, label, person handle or read time. Entries are deduplicated by version ID and edge: a version reached through two different versions keeps one entry for each, unless item 1 or 2 below omits it. The chain records only shared ancestry that the effective source set does not already name, so it MUST NOT hold:

1. an entry for a version that is in the effective source set with the same recorded scope; such a version is a starting point of the walk below;
2. an entry whose recorded scope is a private scope (the private scope of any person, REQ-PRIN-015). A pending version that a steward of its target scope read is recorded with that target scope (REQ-SEC-036), so this item does not omit it.

These omissions apply to chain entries only; the effective source set keeps every member, including the writer's own private versions (REQ-SEC-050). Apart from them the server MUST NOT truncate the chain: if it cannot record the full chain, the write MUST fail. The chain is part of the source snapshot (REQ-SEC-057): it persists for the life of the version, is erased with it, and is never returned in a tool result. Erasing an ancestor erases that ancestor's own snapshot but not the entries naming it in other versions' chains, which hold only its random ID and recorded scope.

The **removed-source walk** of a version V starts from V's effective source set. Every source that is removed (deleted, erased or withheld) is reached, and the walk continues from it to its own sources as recorded in V's chain. The walk does not continue past a source that is still `published` or `superseded` in its scope; such a source is checked only if it is in V's effective source set. The walk uses only V's own snapshot, so it works after an intermediate version is erased. Proposing (REQ-SEC-037, REQ-WRT-037) and restoring (REQ-SEC-053) check every version the walk reaches under REQ-SEC-036, against the target scope or the restored version's scope. Cascades (REQ-SEC-038) are unchanged.

Informative: neither omission changes which versions the walk reaches or how they are checked. An entry of item 1 names a version that the walk starts from anyway, with the same recorded scope, and the entries that continue from that version are kept on their own merits. A version recorded with a private scope could be read only by its writer, so it enters a chain only through a version y of that writer whose effective source set already holds all of its sources (REQ-SEC-050); by the first sentence of REQ-SEC-059 those sources are in V's chain as entries reached through y, or are members of V's own effective source set. This holds only because the chain copies each member's effective source set, not just its declared and observed sources. Neither kind names a shared version whose steward would need to confirm anything, so the omissions are not truncation (REQ-PROV-012). They keep the chain bounded by shared ancestry: without them, a person who writes notes in a row stores a chain that grows with the square of their earlier notes on every write, because the echo of REQ-SEC-070 item 1 folds each earlier note into the next one's effective source set (TC-POIS-042). Item 2 also keeps a restore or a proposal from being blocked for good. Without it, take a published version Z whose writer wrote it from their own private note N: the walk of any version derived from Z reaches N with a private recorded scope once Z is removed; a private scope has no steward (REQ-PRIN-015), so the restore (REQ-SEC-053) or the proposal (REQ-SEC-037) could never complete, although every shared source behind N is in Z's effective source set and is still checked through Z (TC-POIS-043). The chain also copies fewer of other people's private version IDs into each snapshot.

**REQ-SEC-050.** The effective source set of a version is its own source set plus, recursively, the effective source sets of every source that is a version in the writer's own private scope (`private`, `pending` or a `superseded` private draft). The server MUST compute this closure at write time and store it in the source snapshot, so taint picked up by a private note is never lost when that note is proposed, superseded, cited or later deleted. Compatibility and every rule below apply to the effective source set.

**REQ-SEC-036.** A source `s` is **compatible** with target scope `T` when its recorded scope is the org scope, or equals `T`, or is the writer's own private scope. A pending version of another writer that the user read as a steward of its target scope (REQ-AUTHZ-022) has as recorded scope that target scope (REQ-SEC-052). Compatibility always uses the recorded scope from the source snapshot (REQ-SEC-057), whether or not the source is still readable: a source that has since been deleted, erased or withheld (a **removed source**, REQ-WRT-037) is checked as if it still existed.

**REQ-SEC-037.** For every incompatible source, a steward of the source's recorded scope MUST confirm declassification on the approval page before the proposal reaches the stewards of `T` (REQ-AUTHZ-022). The server MUST offer the declassification request for a recorded scope S only to a steward of S who is also a member of every other recorded scope of an incompatible source of the same proposal, counting removed sources and every version reached by the removed-source walk of REQ-SEC-059, because the proposal's content may carry any of them. The server MUST evaluate this when it shows the page and again at confirm (REQ-SEC-030). While no steward of S qualifies, the proposal MUST stay `pending` as for a scope with no steward, and the writer can split the note. A qualifying steward reads the proposal for the declassification on the approval page only (REQ-AUTHZ-002); no tool returns it to them for that reason. The declassification page shows the proposal and the source; a source that has since left the readable set is shown as removed, with its recorded scope only. A proposal that waits for a declassification, for any reason, MUST NOT be counted in any count shown to a steward of `T` or to an admin, including the count of REQ-WRT-050 and REQ-AUTHZ-031 exception 1; only its writer sees it as waiting. If any declassification is rejected, the proposal is rejected. If the recorded scope no longer exists, the proposal cannot be declassified and is returned to `private` (REQ-SEC-051). While the recorded scope exists but has no steward, the proposal MUST stay `pending` and MUST NOT reach the stewards of `T`. This applies in full to removed sources, including when a `private` version whose source was removed after it was written (REQ-ERA-011) is proposed later (REQ-WRT-037); removing a source never waives its declassification. A removed source that is compatible with `T` (its recorded scope is the org scope, `T` itself, or the writer's own private scope) needs no declassification, as for any compatible source. The stewards of `T` never learn that a declassification happened or was needed, nor that a source was removed. The incompatible sources checked here include every version reached by the removed-source walk of REQ-SEC-059, so a source withheld because of its own removed source is looked through.

**REQ-SEC-052.** A `pending` version of another writer counts as being in its target scope when it is an observed source. It MUST NOT be declassified while it is pending: a proposal that depends on it waits until it is published. If it is withdrawn, rejected or erased instead, REQ-SEC-051 applies to the dependent proposal. A declared citation of another writer's pending version MUST fail with `not_found`, as for a nonexistent item.

**REQ-SEC-038.** When a version leaves the readable set (deleted, erased, withheld or rolled back), every `published` or `superseded` version whose effective source set contains it, including its successors through `supersedes`, MUST become `withheld` (section 6.5), and the rule applies again to versions derived from those. The server MUST NOT erase derived versions automatically. Exception: when the version that leaves is in a private scope (status `private`, `pending`, or a `superseded` private draft), nothing cascades from it. Only its writer could read it (or, for a pending version, the target stewards under REQ-SEC-052, who are covered there), its own sources were copied into every dependant's snapshot by REQ-SEC-050, and so cascades from the real shared sources still reach the dependants.

**REQ-SEC-051.** When a version leaves the readable set and a `pending` version has it in its effective source set (subject to the private-scope exception of REQ-SEC-038, which does not cover a `pending` version of another writer recorded under REQ-SEC-052: its rejection (T4), withdrawal (T15) or erasure counts as leaving the readable set), the server MUST void every declassification and link of that proposal and return the pending version to `private` as a system reject. The writer keeps it and may propose it again, which starts declassification afresh from the source snapshot. The reject is visible only to the writer and is not recorded in history (REQ-AUTHZ-033). Removing a source never erases another writer's version (REQ-ERA-001 removes only the erased version's own proposal and declassification records).

### 6.5 Withheld items, restore, rollback and deletion

**REQ-SEC-039.** A withheld version is hidden from all retrieval (REQ-AUTHZ-030 applies) and shown only to stewards of its scope on the admin page. Both `published` and `superseded` versions can become withheld; withholding does not change the version's scope or keys.

**REQ-SEC-053.** A steward of the version's scope restores a withheld version on the admin page. When the version was withheld because a source left the readable set (REQ-SEC-038), restoring it MUST also require, for every such source that is incompatible with the version's scope (REQ-SEC-036), a confirmation by a steward of that source's recorded scope on the approval page, as for declassification. If a required source scope has no steward or no longer exists, the version stays withheld. The sources checked here are every version reached by the removed-source walk of REQ-SEC-059 that is incompatible with the version's scope, so a source withheld because of its own removed source is looked through. The derived scope's steward sees the restore as submitted and learns nothing else about the other confirmations. A restored version returns to `published` if no published successor of it exists in its scope, and otherwise to `superseded`.

**REQ-SEC-040.** Deleting a published or superseded version in a group or org scope requires a steward of its scope and an out-of-agent confirmation on the approval page with fresh sign-in (REQ-SEC-048). Through MCP, `brain_delete` on such a version returns a link only (REQ-SEC-025) and needs the agent grants of REQ-AUTHZ-042. Deleting a version never restores its predecessor: the predecessor stays `superseded`.

**REQ-SEC-056.** The writer MAY delete their own private-scope versions in any status (`private`, `pending`, or a `superseded` private draft) through an agent, at once. Nothing cascades from such a delete (REQ-SEC-038).

**REQ-SEC-041.** A steward MAY roll back, on the admin page, every `published` or `superseded` version in the scopes they steward whose provenance names a given writer or a given agent, optionally within a time range. An admin MAY do the same across all scopes. On confirmation (REQ-SEC-049):

1. each selected version becomes `withheld` or is erased, as the steward chooses, and REQ-SEC-038 applies to its dependants;
2. every `pending` version that targets one of the selected scopes and whose provenance names the same writer or agent returns to `private` as a system reject (REQ-SEC-051 wording applies), so a flood of proposals is cleared in one step;
3. REQ-SEC-054 applies to predecessors;
4. the action is recorded in the audit log (REQ-SEC-047).

Rollback MUST still work after the writer's personal data is erased, by selecting on the person handle (REQ-SEC-046).

**REQ-SEC-054.** When rollback removes a version whose predecessor is `superseded` and not itself selected, the predecessor MUST move from `superseded` to `withheld`, never straight to `published`. The rollback preview MUST list these predecessors, and the steward MAY restore each one in the same session under REQ-SEC-053; it then returns to `published`. Rollback never republishes content without a steward seeing it. Withholding a predecessor under this rule does not cascade (REQ-SEC-038): the predecessor is held for review, not found faulty.

### 6.6 Erasure

The semantics are set in `spec/erasure.md`; this section sets the security requirements.

**REQ-SEC-042.** Deleting a version MUST remove its content, every chunk, its search projection and embedding entries, cached responses, and its own pending proposal and declassification records, from every store the server controls, before the delete is reported complete. The deletion MUST destroy the version's data key in the keyring in the same operation (REQ-CRYPT-054), so every copy in an item-store backup becomes unreadable at once. The erasure log lives in the keyring; a restore from backup MUST replay it before restored data is served (REQ-CRYPT-062), as a second line of defence.

**REQ-SEC-043.** A personal-data erasure of a user MUST delete every version in their private scope, whatever its status (REQ-SEC-042 applies to each), delete their read log entries (REQ-SEC-057), revoke their sessions, and destroy their person record, person key and lookup index entry (REQ-CRYPT-050 to REQ-CRYPT-052). Provenance, history and audit records are not rewritten: they already name the user only by person handle, and once the person record is gone the handle no longer resolves to a name or directory identifier. Keyring backups are kept no longer than the erasure bound (REQ-CRYPT-061), so the erasure reaches every backup within that bound.

**REQ-SEC-044.** Versions the user wrote that were already published into a group or org scope stay, including superseded ones. They are not withheld by the erasure, because no cascade starts from private-scope versions (REQ-SEC-038), whichever tool was used to propose them.

**REQ-SEC-045.** Erasure does not detect personal data about the person inside the content of shared items. This is a known limit for v0.1. Also out of reach, and stated in the erasure confirmation (REQ-CRYPT-057): copies in clients' chat history, model provider caches, and an embedding provider an admin configured.

**REQ-SEC-046.** The pseudonym of an erased person is their person handle. It MUST be random (REQ-AUTHZ-036), assigned at first sign-in and the same in every record of that person (so rollback by writer still works), and after erasure the server MUST NOT keep any mapping from the handle to the former identity. Tool results and pages after erasure MUST NOT contain the person's former display name or directory identifiers (REQ-ERA-021).

**REQ-SEC-047.** Every delete, restore, rollback and erasure MUST write an audit record with time, acting human (by handle), action, the affected version IDs and counts, and no content, title or personal data. Logs, traces and error reports follow REQ-CRYPT-070.

## 7. One model for small businesses and enterprises

**REQ-PRIN-021.** The protocol, the token format, the decision function and every conformance case MUST be identical in built-in and enterprise modes. The modes differ only in where REQ-SEC-002 and REQ-SEC-009 get directory facts. A client MUST NOT be able to tell which mode a server uses from anything except the sign-in page. The same holds for the key mode (bring your own key or provider-managed key, `crypto/`): it changes where the key-encryption key lives (REQ-CRYPT-039), never a decision in this model.

## 8. Requirements this model places on the core specification

Informative list for the spec author. The core spec defines the fields; these are the constraints.

1. Version fields: `provenance.writer` (person handle), `agent` (client identifier and assurance level), `status` including `withheld`, reachable from both `published` and `superseded`, `target_scope` for pending versions, declared `sources`, the source snapshot with recorded scopes and the source chain (server-set, never in tool results, REQ-SEC-050, REQ-SEC-057, REQ-SEC-059), `trust_level`, `version`, `supersedes`.
2. All of the above except declared `sources`, content, label and target scope are server-set; a client that supplies one gets `invalid_input`.
3. `brain_approve` and the shared-version `brain_delete` return a link object, not a result state; the link follows REQ-SEC-025.
4. `brain_propose` and `brain_withdraw` change the status of the same version; they do not create versions.
5. The error model has one `not_found` for missing and forbidden, and `unavailable` depends only on the context (REQ-AUTHZ-043).
6. Successor scope equals predecessor scope (REQ-AUTHZ-041).
7. Cascades cover `published` and `superseded` versions and follow `supersedes`; none start from private-scope versions; pending dependants return to `private` (REQ-SEC-038, REQ-SEC-051).
8. Rollback moves a removed successor's predecessor to `withheld`; restore needs source-scope stewards for incompatible removed sources (REQ-SEC-053, REQ-SEC-054).
9. History never shows `withhold` or `restore` events, reasons, declassification events or erasure events to non-stewards (REQ-AUTHZ-033).
10. Tool descriptions defer to the tool-to-grant table (REQ-AUTHZ-042).
11. The extension layer's on-behalf-of mechanism is token-based only (REQ-PRIN-020).
