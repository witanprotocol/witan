# BrainProtocol Specification

Version: 0.1 (draft). Date: 2026-11-28. Status: skeleton for review, not stable.

Spec prose is licensed CC-BY-4.0. Schemas under `schemas/` are licensed Apache-2.0.

## Abstract

BrainProtocol is an open protocol, shipped as an extension of the Model Context Protocol (MCP) 2026-07-28, for a governed company brain: one shared store of curated knowledge that many AI agents read and write under the company's own access rules. It defines the knowledge item, the scopes items live in (private, group, org), how knowledge written through an agent becomes shared knowledge only after a human steward confirms it outside the agent, how retrieval is filtered before anything reaches a model, how provenance is recorded, and how items and personal data are erased.

BrainProtocol is not a memory store. Storage, indexing and authorisation engines are pluggable. The protocol specifies observable behaviour only.

## Document map

| File | Section | Requirement prefix |
|---|---|---|
| `spec/README.md` | Overview, conventions, core requirements | `BP-CORE-` |
| `spec/layers.md` | Plain tool layer and extension layer, negotiation | `BP-EXT-` |
| `spec/item-model.md` | Item, scope, label, status, version | `BP-ITEM-` |
| `spec/write-approval.md` | Write and approval flow, lifecycle state machine, approval page | `BP-WRT-` |
| `spec/tools.md` | Plain MCP tool layer: the nine tools, errors | `BP-TOOL-` |
| `spec/retrieval.md` | Retrieval rules | `BP-RET-` |
| `spec/provenance.md` | Provenance and W3C PROV mapping | `BP-PROV-` |
| `spec/erasure.md` | Deletion, personal-data erasure, rollback | `BP-ERA-` |
| `spec/open-issues.md` | Choices not yet ruled on | none |
| `spec/security/` | Principal and permission model, threat model, conformance cases (separate owner) | `BP-PRIN-`, `BP-AUTHZ-`, `BP-SEC-` |
| `schemas/` | JSON Schema 2020-12 definitions and validated examples | none |

## Conventions

### Requirement keywords

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 [RFC 2119] [RFC 8174] when, and only when, they appear in all capitals, as shown here.

### Requirement identifiers

Every normative requirement carries a stable identifier of the form `BP-<AREA>-<NNN>`, for example `BP-RET-002`. The conformance suite references requirements by these identifiers.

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

- **Brain**: one deployment of a BrainProtocol server, holding the knowledge of one organisation.
- **Item**: one version of a unit of curated knowledge: a title, Markdown content, metadata and provenance. Item versions are immutable; a correction is a new version.
- **Scope**: the set of principals an item is shared with. One of `private` (one human), `group` (members of a group defined in the brain) or `org` (everyone in the organisation).
- **Human**: a person, identified by the brain from the sign-in.
- **Agent**: the software acting for the human, identified by the OAuth client that obtained the access token.
- **Caller**: the human and agent pair behind one request. Effective permission is what the human may do AND what the agent is granted (`spec/security/`).
- **Visible**: an item version is visible to a caller when the caller may read it, as defined in `spec/security/access-model.md` (an item that is not visible is "hidden" there, BP-AUTHZ-030). Withheld and erased versions are never visible through retrieval.
- **Withheld**: a state in which a published version is hidden from all retrieval until a steward restores or deletes it (BP-SEC-038, BP-SEC-039).
- **Trust level**: `unreviewed` until a steward approves a version, `reviewed` after (BP-SEC-022).
- **Writer**: the human on whose behalf an item version was written.
- **Steward**: a human assigned by an admin to confirm or reject items proposed to a scope.
- **Admin**: a human who administers the brain. Admins steward the org scope.
- **Approval page**: a web page served by the brain, outside any agent, where stewards confirm or reject (`spec/write-approval.md`).
- **Plain tool layer**: the MCP tools every BrainProtocol server offers to any MCP client.
- **Extension layer**: the additional behaviour for clients that negotiate the BrainProtocol MCP extension.

## Core requirements

**BP-CORE-001.** A BrainProtocol server MUST implement the MCP 2026-07-28 base protocol, versioning and message patterns, including `server/discover`, and MUST declare the `tools` capability.

**BP-CORE-002.** A server reachable over a network MUST use the MCP Streamable HTTP transport and MUST act as an OAuth 2.1 resource server as specified by MCP 2026-07-28 authorization, including RFC 9728 Protected Resource Metadata and audience validation per RFC 8707.

**BP-CORE-003.** The server MUST derive the human and the agent of every request only from the validated access token, as defined in `spec/security/access-model.md` (BP-PRIN-010 for the agent). It MUST NOT use tool arguments, `_meta` values, `clientInfo`, extension settings or any other client-supplied value to establish or change who the caller is.

**BP-CORE-004.** Every requirement in this specification MUST hold identically whether humans and groups come from the brain's built-in directory or from an external identity provider. No tool, argument, result field, error or state transition differs between the two modes. Principal identifiers in results are the brain's own opaque identifiers, not identity provider claims.

**BP-CORE-005.** Conformance is judged only on behaviour observable at the interfaces this specification defines (MCP messages, the approval page, admin operations). A server MAY use any storage, index or authorisation engine that meets these requirements.

**BP-CORE-006.** A brain holds the knowledge of exactly one organisation in version 0.1. Every item carries the deployment's organisation identifier in `org_id`, and the server MUST NOT return an item whose `org_id` differs from it.

**BP-CORE-007.** Where this specification requires an access decision and the decision cannot be made (an error, a timeout, an unreachable directory or group check, an unknown result), the server MUST treat the decision as a deny, as `spec/security/access-model.md` also requires of its decision point. Retrieval-specific behaviour is in `BP-RET-004`.

**BP-CORE-008.** The server MUST make the access decisions for each request at the time of that request. It MUST NOT reuse an access decision from an earlier request except as `spec/security/` permits.

**BP-CORE-009.** Every path that returns item data or item metadata MUST go through the single enforcement point of BP-AUTHZ-021: the tools of this specification, MCP resources, `subscriptions/listen` change events, the approval and admin pages, exports and error messages. Version 0.1 defines no MCP resources and no change events that carry item data; a server that offers them MUST apply `spec/retrieval.md` to them as to `brain_search`.

## Standards this specification builds on

| Need | Standard | What BrainProtocol adds |
|---|---|---|
| Transport, discovery, tools, extension negotiation | MCP 2026-07-28 and its extensions framework | The nine tools, their schemas and semantics; the extension settings object |
| Client authorisation | MCP authorization (OAuth 2.1, RFC 9728, RFC 8707, Client ID Metadata Documents) | Nothing at the token layer; `spec/security/` defines how human and agent are read from tokens |
| Permission decisions | OpenID AuthZEN Authorization API 1.0 | Mapping defined in `spec/security/` |
| Users and groups from an enterprise directory | OpenID Connect, SCIM 2.0 (later) | Mode-independence (`BP-CORE-004`) |
| Provenance | W3C PROV-DM and PROV-O | Compact wire form and a normative mapping (`spec/provenance.md`) |
| Data shapes | JSON Schema 2020-12 | The item, provenance and tool schemas |
| Trace context in audit | OpenTelemetry via MCP `_meta` (`traceparent`) | Nothing yet |
| Import and export bundles | Google Open Knowledge Format (OKF) | Not specified in version 0.1 |

New in BrainProtocol, because no existing standard covers it: the governed item model (scope, label, lifecycle status, provenance on every version), the write and approval lifecycle with confirmation outside the agent, retrieval rules that filter before ranking and fail closed, and erasure semantics that separate item deletion, personal-data erasure and rollback.

## Security considerations

The overriding rule of this specification is that no caller ever learns anything about an item it may not see: not its existence, not its id, not a count that includes it. Each section has its own security considerations. The principal model, permission model and threat model are in `spec/security/`.

## References

- [RFC 2119] Bradner, S., "Key words for use in RFCs to Indicate Requirement Levels", BCP 14, RFC 2119.
- [RFC 8174] Leiba, B., "Ambiguity of Uppercase vs Lowercase in RFC 2119 Key Words", BCP 14, RFC 8174.
- [MCP] Model Context Protocol, revision 2026-07-28. https://modelcontextprotocol.io/specification/2026-07-28
- [MCP-EXT] MCP Extensions Overview. https://modelcontextprotocol.io/extensions/overview
- [PROV-DM] W3C, "PROV-DM: The PROV Data Model", Recommendation, 30 April 2013.
- [PROV-O] W3C, "PROV-O: The PROV Ontology", Recommendation, 30 April 2013. https://www.w3.org/TR/prov-o/
- [AUTHZEN] OpenID Foundation, "Authorization API 1.0", Final Specification, January 2026.
- [JSON-SCHEMA] JSON Schema 2020-12. https://json-schema.org/draft/2020-12
