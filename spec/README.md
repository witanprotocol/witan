# Witan Protocol Specification

Witan Protocol: the governed company brain.

Version: 0.1 (draft). Date: 2026-11-28. Status: draft for review, not stable.

Licensed Apache-2.0. This covers the specification, including its prose and code samples, and the schemas under `schemas/`.

## Abstract

Witan Protocol is an open protocol, shipped as an extension of the Model Context Protocol (MCP) 2026-07-28, for the governed company brain: one shared store of curated knowledge that many AI agents read and write under the company's own access rules. It defines the knowledge item, the scopes items live in (private, group, org), how knowledge written through an agent becomes shared knowledge only after a human steward confirms it outside the agent, how retrieval is filtered before anything reaches a model, how provenance is recorded, and how items and personal data are erased.

Witan Protocol is not a memory store. Storage, indexing and authorisation engines are pluggable. The protocol specifies observable behaviour only.

## Document map

| File | Section | Requirement prefix |
|---|---|---|
| `spec/README.md` | Overview, conventions, core requirements | `REQ-CORE-` |
| `spec/layers.md` | Plain tool layer and extension layer, negotiation | `REQ-EXT-` |
| `spec/item-model.md` | Item, scope, label, status, version | `REQ-ITEM-` |
| `spec/write-approval.md` | Write and approval flow, lifecycle state machine, approval page | `REQ-WRT-` |
| `spec/tools.md` | Plain MCP tool layer: the eleven tools, errors | `REQ-TOOL-` |
| `spec/retrieval.md` | Retrieval rules | `REQ-RET-` |
| `spec/provenance.md` | Provenance and W3C PROV mapping | `REQ-PROV-` |
| `spec/erasure.md` | Deletion, personal-data erasure, rollback | `REQ-ERA-` |
| `spec/audit-log.md` | Audit log: what is recorded, record format, chain, verification, retention and restore | `REQ-AUD-` |
| `spec/brain-page.md` | Brain page: what a person sees of the brain, asking to share a private note and taking the request back | `REQ-BRAIN-` |
| `spec/admin-page.md` | Admin page: accounts, groups, scopes, agents, alerts, audit view, settings and signing keys | `REQ-ADM-` |
| `spec/open-issues.md` | Choices not yet ruled on | none |
| `spec/security/` | Principal and permission model, threat model, conformance cases; `spec/security/crypto/` for encryption, keys and operator access (separate owners) | `REQ-PRIN-`, `REQ-AUTHZ-`, `REQ-SEC-`, `REQ-CRYPT-` |
| `schemas/` | JSON Schema 2020-12 definitions and validated examples | none |

## Conventions

### Requirement keywords

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 [RFC 2119] [RFC 8174] when, and only when, they appear in all capitals, as shown here.

### Requirement identifiers

Every normative requirement carries a stable identifier of the form `REQ-<AREA>-<NNN>`, for example `REQ-RET-002`. The identifiers carry no project name, so they survive a rename. The conformance suite references requirements by these identifiers; its test cases are numbered `TC-<AREA>-<NNN>`.

- `<AREA>` is one of the prefixes in the document map.
- `<NNN>` is a three-digit number, unique within its area. Numbers are grouped by topic and may leave gaps.
- An identifier is never reused. A removed requirement keeps its identifier with the text "Removed in version X".
- A requirement whose wording changes but whose intent stays the same keeps its identifier. A change of intent gets a new identifier.
- Text without an identifier is informative.

Requirements marked **Provisional** depend on a choice listed in `spec/open-issues.md`. They are written so that the reference server and tests can proceed, and they change if the ruling differs.

### Schemas and examples

Data shapes are defined in JSON Schema 2020-12 under `schemas/`, which is the default dialect of MCP 2026-07-28. Schemas are normative for data shape; the prose is normative for behaviour. Examples are informative. Every example in this specification is also stored under `schemas/examples/` and is validated against the schemas.

Examples show full JSON-RPC messages. Request `_meta` carries the per-request fields MCP 2026-07-28 requires (`io.modelcontextprotocol/protocolVersion`, `io.modelcontextprotocol/clientCapabilities`).

### Placeholders for the security model

The principal and permission model (who may see, propose, steward and administer what, how the human and the agent are identified, agent grants, group freshness, deny rules) is specified in `spec/security/`. Where a section here depends on it, it says "as defined in `spec/security/`" and uses these terms without redefining them.

## Terminology

- **Brain**: one deployment of a Witan server, holding the knowledge of one organisation.
- **Item**: one version of a unit of curated knowledge: a title, Markdown content, metadata and provenance. Item versions are immutable; a correction is a new version.
- **Scope**: the set of principals an item is shared with. One of `private` (one human), `group` (members of a group defined in the brain) or `org` (everyone in the organisation).
- **Human**: a person, identified by the brain from the sign-in. Every record refers to a person by a random **person handle** assigned at first sign-in, or when an admin creates a built-in account (REQ-CRYPT-050, REQ-SEC-046), never by a directory identifier, email or name.
- **Agent**: the software acting for the human, identified by the OAuth client that obtained the access token.
- **Caller**: the human and agent pair behind one request. Effective permission is what the human may do AND what the agent is granted (`spec/security/`).
- **Visible**: an item version is visible to a caller when the caller may read it, as defined in `spec/security/access-model.md` (an item that is not visible is "hidden" there, REQ-AUTHZ-030). Withheld and erased versions are never visible through retrieval.
- **Withheld**: a state in which a published or superseded version is hidden from all retrieval until a steward restores or deletes it (REQ-SEC-038, REQ-SEC-039, `REQ-WRT-060`).
- **Trust level**: `unreviewed` until a steward approves a version, `reviewed` after (REQ-SEC-022).
- **Writer**: the human on whose behalf an item version was written (`provenance.writer`). The writer of a `private` or `pending` version is its owner in `spec/security/`.
- **Steward**: a human assigned by an admin to confirm or reject items proposed to a scope.
- **Admin**: a human who administers the brain. Admins steward the org scope.
- **Approval page**: a web page served by the brain, outside any agent, where stewards confirm or reject (`spec/write-approval.md`).
- **Brain page**: the web pages served by the brain where a person sees what they may read and what waits for them, and where a writer asks to share a private version (`spec/brain-page.md`).
- **Admin page**: the web page served by the brain where admins manage accounts, groups, scopes, agents and settings (`spec/admin-page.md`), and where stewards and admins withhold, restore, roll back and erase (`spec/erasure.md`).
- **Plain tool layer**: the MCP tools every Witan server offers to any MCP client.
- **Extension layer**: the additional behaviour for clients that negotiate the Witan MCP extension.

## Core requirements

**REQ-CORE-001.** A Witan server MUST implement the MCP 2026-07-28 base protocol, versioning and message patterns, including `server/discover`, and MUST declare the `tools` capability.

**REQ-CORE-002.** A server reachable over a network MUST use the MCP Streamable HTTP transport and MUST act as an OAuth 2.1 resource server as specified by MCP 2026-07-28 authorization, including RFC 9728 Protected Resource Metadata and audience validation per RFC 8707.

**REQ-CORE-003.** The server MUST derive the human and the agent of every request only from the validated access token, as defined in `spec/security/access-model.md` (REQ-PRIN-010 for the agent). It MUST NOT use tool arguments, `_meta` values, `clientInfo`, extension settings or any other client-supplied value to establish or change who the caller is.

**REQ-CORE-004.** Every requirement in this specification MUST hold identically whether humans and groups come from the brain's built-in directory or from an external identity provider. No tool, argument, result field, error or state transition differs between the two modes. Principal identifiers in results are person handles (REQ-CRYPT-050), not identity provider claims.

**REQ-CORE-005.** Conformance is judged only on behaviour observable at the interfaces this specification defines (MCP messages, the approval page, the Brain pages, admin operations). A server MAY use any storage, index or authorisation engine that meets these requirements.

**REQ-CORE-006.** A brain holds the knowledge of exactly one organisation in version 0.1. Every item carries the deployment's organisation identifier in `org_id`, and the server MUST NOT return an item whose `org_id` differs from it. The server MUST generate the organisation identifier once per deployment, at first-run setup, from a cryptographically secure random source with the same entropy as item and scope ids (at least 122 random bits, REQ-ITEM-003). It MUST NOT be a constant, a counter or a value derived from a name, and it MUST NOT change for the life of the deployment.

**REQ-CORE-007.** Where this specification requires an access decision and the decision cannot be made (an error, a timeout, an unreachable directory or group check, an unknown result), the server MUST treat the decision as a deny, as `spec/security/access-model.md` also requires of its decision point. Retrieval-specific behaviour is in `REQ-RET-004`.

**REQ-CORE-008.** The server MUST make the access decisions for each request at the time of that request. It MUST NOT reuse an access decision from an earlier request except as `spec/security/` permits.

**REQ-CORE-009.** Every path that returns item data or item metadata MUST go through the single enforcement point of REQ-AUTHZ-021: the tools of this specification, MCP resources, `subscriptions/listen` change events, the approval, Brain and admin pages, exports and error messages. Version 0.1 defines no MCP resources and no change events that carry item data; a server that offers them MUST apply `spec/retrieval.md` to them as to `brain_search`.

## Standards this specification builds on

| Need | Standard | What Witan Protocol adds |
|---|---|---|
| Transport, discovery, tools, extension negotiation | MCP 2026-07-28 and its extensions framework | The eleven tools, their schemas and semantics; the extension settings object |
| Client authorisation | MCP authorization (OAuth 2.1, RFC 9728, RFC 8707, Client ID Metadata Documents) | Nothing at the token layer; `spec/security/` defines how human and agent are read from tokens |
| Encryption at rest, keys, erasure by key destruction | NIST SP 800-57 and the designs in `spec/security/crypto/` | Nothing in the wire protocol; erasure cites the mechanism (`spec/erasure.md`) |
| Permission decisions | OpenID AuthZEN Authorization API 1.0 | Mapping defined in `spec/security/` |
| Users and groups from an enterprise directory | OpenID Connect, SCIM 2.0 (later) | Mode-independence (`REQ-CORE-004`) |
| Provenance | W3C PROV-DM and PROV-O | Compact wire form and a normative mapping (`spec/provenance.md`) |
| Data shapes | JSON Schema 2020-12 | The item, provenance and tool schemas |
| Tamper-evident audit log | HMAC-SHA-256 (RFC 2104) chain; kept chain heads as in Certificate Transparency 2.0 (RFC 9162) | The record format, action vocabulary, chain rule and verification (`spec/audit-log.md`) |
| Trace context in audit | W3C Trace Context `trace-id`, from the `traceparent` OpenTelemetry carries in MCP `_meta` | An optional `trace_id` field in audit records (`spec/audit-log.md`) |
| Import and export bundles | Google Open Knowledge Format (OKF) | Not specified in version 0.1 |

New in Witan Protocol, because no existing standard covers it: the governed item model (scope, label, lifecycle status, provenance on every version), the write and approval lifecycle with confirmation outside the agent, retrieval rules that filter before ranking and fail closed, and erasure semantics that separate item deletion, personal-data erasure and rollback.

## Security considerations

The overriding rule of this specification is that no caller ever learns anything about an item it may not see: not its existence, not its id, not a count that includes it. Each section has its own security considerations. The principal model, permission model and threat model are in `spec/security/`; encryption, key management and operator access are in `spec/security/crypto/`.

## References

- [RFC 2119] Bradner, S., "Key words for use in RFCs to Indicate Requirement Levels", BCP 14, RFC 2119.
- [RFC 8174] Leiba, B., "Ambiguity of Uppercase vs Lowercase in RFC 2119 Key Words", BCP 14, RFC 8174.
- [MCP] Model Context Protocol, revision 2026-07-28. https://modelcontextprotocol.io/specification/2026-07-28
- [MCP-EXT] MCP Extensions Overview. https://modelcontextprotocol.io/extensions/overview
- [PROV-DM] W3C, "PROV-DM: The PROV Data Model", Recommendation, 30 April 2013.
- [PROV-O] W3C, "PROV-O: The PROV Ontology", Recommendation, 30 April 2013. https://www.w3.org/TR/prov-o/
- [AUTHZEN] OpenID Foundation, "Authorization API 1.0", Final Specification, January 2026.
- [JSON-SCHEMA] JSON Schema 2020-12. https://json-schema.org/draft/2020-12
