# Item model

Requirement prefix: `BP-ITEM-`. Schema: `schemas/item.schema.json`, with shared definitions in `schemas/common.schema.json` and provenance in `schemas/provenance.schema.json`.

## Purpose

Defines the unit of knowledge the brain holds: an immutable **item version** with its content, the scope it is shared in, an optional sensitivity label, its lifecycle status, its place in a version chain and its provenance. Every tool that returns knowledge returns item versions in this shape.

## Builds on

- JSON Schema 2020-12 for the shapes.
- W3C PROV for the meaning of the provenance fields (`spec/provenance.md`).
- Google OKF has a comparable minimal knowledge document (Markdown body, title, timestamp). BrainProtocol adds what OKF does not have: scope, label, lifecycle status, approval and provenance. An OKF import and export mapping is out of scope for version 0.1.

## Fields

| Field | Required | Set by | Meaning |
|---|---|---|---|
| `id` | yes | server | Opaque identifier of this version |
| `org_id` | yes | server | The deployment's organisation (`BP-CORE-006`) |
| `version` | yes | server | Version number as visible to the caller (`BP-ITEM-022`) |
| `supersedes` | no | server | The version this one replaces, if visible to the caller |
| `superseded_by` | no | server | The version that replaced this one, if visible to the caller |
| `status` | yes | server | `private`, `pending`, `published`, `superseded`, `withheld` or `erased` (`spec/write-approval.md`). Tools return only the first four |
| `scope` | yes | server | The scope whose members may currently see this version |
| `target_scope` | while pending | writer | The group or org scope the writer proposed |
| `title` | yes | writer | Up to 200 characters |
| `content` | yes | writer | Markdown (CommonMark), up to 16384 characters |
| `label` | no | writer | Sensitivity label, metadata only |
| `agent_written` | yes | server | Whether the content came in through an agent |
| `trust_level` | yes | server | `unreviewed` or `reviewed` (BP-SEC-022) |
| `provenance` | yes | server, except `sources` | Writer (the item's owner in `spec/security/`), agent with assurance level, approver, timestamps, declared sources, server-observed sources (`spec/provenance.md`) |

The fields a client supplies are exactly `title`, `content`, `label`, `sources` and the target scope. Everything else is server-set and read-only to clients (BP-SEC-020).

## Normative requirements

### Shape and identifiers

**BP-ITEM-001.** Every item a tool returns MUST conform to `schemas/item.schema.json#/$defs/WireItem`.

**BP-ITEM-002.** Item ids MUST be minted by the server. No tool accepts a client-chosen id for a new item. Clients MUST treat ids as opaque.

**BP-ITEM-003.** Item ids MUST NOT reveal anything about other items. The server MUST NOT derive ids from a counter or sequence, and MUST generate each id with at least 122 bits from a cryptographically secure random source (the same rule as BP-AUTHZ-036). (A time prefix, as in UUIDv7 or ULID, is allowed: it reveals only the creation time of the item itself.)

**BP-ITEM-004.** An erased item's id MUST NOT be reused.

### Scope

**BP-ITEM-010.** Every item version is in exactly one scope at a time. The scope types are:

- `private`: one per human. Only that human can see items in it, subject to the agent grant (`spec/security/`).
- `group`: one per group defined in the brain. Which directory groups map to scopes, and who is a member, is defined in `spec/security/`.
- `org`: exactly one per brain. All humans of the organisation are members.

**BP-ITEM-011.** A version in a `private` scope MUST NOT have status `published`. Publication always moves the version into a group or org scope.

**BP-ITEM-012.** A version with status `pending` MUST have its `scope` set to the writer's private scope and MUST have a `target_scope` of type `group` or `org`. Once a version leaves `pending`, the server MUST omit `target_scope`.

**BP-ITEM-013.** Scope names are confidential (BP-AUTHZ-035). A scope reference (`id`, `type`, `name`) MUST be returned only for a scope the caller may see under `spec/security/access-model.md`: the version's own `scope` when the version is visible, the `target_scope` of a pending version to its writer and to the stewards who may read it (BP-AUTHZ-022), and the scopes listed by `brain_list_scopes`.

### Immutability and versions

**BP-ITEM-020.** (Shared items: BP-SEC-033.) The `title`, `content`, `label`, `provenance.sources`, `provenance.writer`, `provenance.agent`, `provenance.created_at` and `agent_written` of a version MUST NOT change after the version is created, except by pseudonymisation (`BP-ERA-020`). Every change of meaning is a new version created with `brain_supersede`. The fields that may change on an existing version are `status`, `scope`, `target_scope`, `superseded_by`, `provenance.approver`, `provenance.approved_at`, `provenance.superseded_at` and `provenance.history`, and only through the transitions in `spec/write-approval.md`.

**BP-ITEM-021.** The server MUST omit `supersedes` when the referenced version is not visible to the caller, and MUST omit `superseded_by` when the referenced version is not visible to the caller.

**BP-ITEM-022.** **Provisional** (OI-04). `version` is 1 plus the number of predecessors in the version's chain that are visible to the caller. It therefore never reveals that an invisible predecessor exists, and two callers may see different numbers for the same version. Callers MUST use `id`, not `version`, to identify a version.

**BP-ITEM-023.** A version has at most one successor that ever leaves the `pending` state. Competing successors are resolved by `BP-WRT-031`.

### Sensitivity label

**BP-ITEM-030.** In version 0.1 a label is metadata only. The server MUST NOT use the label in any access decision. For any caller and query, the set of visible items MUST be the same as if no item had a label.

**BP-ITEM-031.** **Provisional** (OI-09). Each deployment configures an ordered set of label names, each with a `rank` (higher is more sensitive). A label name the writer supplies MUST be one of them; otherwise the server MUST return `invalid_input`. When the server returns a label it MUST include its `rank`.

**BP-ITEM-032.** When a version has a label, the server MUST return it with that version in every result (`BP-RET-006`).

### Content and the agent-written flag

**BP-ITEM-040.** The server MUST set `agent_written` to `true` for every version whose content was submitted through an MCP client, and to `false` only for content a human typed into a user interface served by the brain itself. No tool lets a client set it.

**BP-ITEM-041.** The server MUST accept a `title` of up to 200 characters and `content` of up to 16384 characters, and MUST reject longer values with `invalid_input`. Lengths are counted in Unicode code points, as JSON Schema `maxLength` does.

**BP-ITEM-042.** The server MUST store and return `content` exactly as written. Item content is data: the server MUST NOT interpret it as instructions, templates or commands.

**BP-ITEM-043.** The server MUST set `trust_level` to `unreviewed` when it creates a version and to `reviewed` when a steward confirms it (T3). A version in a group or org scope is always `reviewed`; a version in a private scope is always `unreviewed`. The schema enforces both.

## Example

A published item in a group scope, as returned to a member of that scope (`schemas/examples/item.example.json`):

<!-- include: item.example.json -->
```json
{
  "id": "itm_01JDA1F6H8J3K5L7M9N2P4Q6RS",
  "org_id": "org_7f3k2m",
  "version": 1,
  "status": "published",
  "scope": {
    "id": "scp_sales_emea",
    "type": "group",
    "name": "Sales EMEA"
  },
  "title": "EMEA discount approval threshold",
  "content": "Discounts above 15% on EMEA deals need sign-off from the regional sales lead before the quote is sent.",
  "label": {
    "name": "internal",
    "rank": 1
  },
  "agent_written": true,
  "trust_level": "reviewed",
  "provenance": {
    "writer": {
      "id": "usr_d4n4l33",
      "type": "user",
      "display_name": "Dana Lee"
    },
    "agent": {
      "client_id": "https://chat.example.com/oauth/client-metadata.json",
      "name": "Example Chat",
      "assurance": "A2"
    },
    "created_at": "2026-11-20T09:02:11Z",
    "approver": {
      "id": "usr_pr1y4n4",
      "type": "user",
      "display_name": "Priya Nair"
    },
    "approved_at": "2026-11-20T11:40:03Z",
    "sources": [
      {
        "type": "external",
        "uri": "https://docs.example.com/policies/emea-pricing",
        "title": "EMEA pricing policy",
        "accessed_at": "2026-11-20T08:55:00Z"
      }
    ]
  }
}
```

## Error cases

The item model itself has no operations. Errors raised when tools create or read items are in `spec/tools.md`: `invalid_input` for content, title or label violations (`BP-ITEM-031`, `BP-ITEM-041`), `not_found` for any id that is not visible.

## Security considerations

- **Ids and versions as side channels.** Sequential ids would reveal how many items were created between two of the caller's own writes, including items in scopes the caller cannot see. `BP-ITEM-003` closes that. A version counter that counts invisible predecessors would reveal that they exist; `BP-ITEM-021` and `BP-ITEM-022` close that.
- **Labels are not access control.** A deployment that wants to restrict a "confidential" item must put it in a narrower scope. Treating labels as a filter in version 0.1 would make two servers disagree on visibility, so `BP-ITEM-030` forbids it.
- **Content is untrusted input** written by other people's agents. It can contain text designed to instruct the reading agent. Detecting that is a non-goal of version 0.1; provenance and labels returned with every item (`BP-RET-006`) let the reading agent and the human judge the source. See the poisoning cases in `spec/security/`.
- For review by the security model owner: `BP-ITEM-010`, `BP-ITEM-013` (scope membership), `BP-ITEM-021`, `BP-ITEM-022` (leakage), `BP-ITEM-030` (labels).
