# Item model

Requirement prefix: `REQ-ITEM-`. Schema: `schemas/item.schema.json`, with shared definitions in `schemas/common.schema.json` and provenance in `schemas/provenance.schema.json`.

## Purpose

Defines the unit of knowledge the brain holds: an immutable **item version** with its content, the scope it is shared in, an optional sensitivity label, its lifecycle status, its place in a version chain and its provenance. Every tool that returns knowledge returns item versions in this shape.

## Builds on

- JSON Schema 2020-12 for the shapes.
- W3C PROV for the meaning of the provenance fields (`spec/provenance.md`).
- Unicode Standard Annex #15 (NFKC normalisation), full case folding as defined by the Unicode Character Database (`CaseFolding.txt`), and Unicode Technical Standard #39 (confusable skeletons) for the reserved scope name of `REQ-ITEM-014`.
- Google OKF has a comparable minimal knowledge document (Markdown body, title, timestamp). Witan Protocol adds what OKF does not have: scope, label, lifecycle status, approval and provenance. An OKF import and export mapping is out of scope for version 0.1.

## Fields

| Field | Required | Set by | Meaning |
|---|---|---|---|
| `id` | yes | server | Opaque identifier of this version |
| `org_id` | yes | server | The deployment's organisation (`REQ-CORE-006`) |
| `version` | group and org scopes only | server | Number of this version among the versions of its chain published in its scope (`REQ-ITEM-022`) |
| `supersedes` | no | server | The version this one replaces, if visible to the caller |
| `superseded_by` | no | server | The version that replaced this one, if visible to the caller |
| `status` | yes | server | `private`, `pending`, `published`, `superseded`, `withheld` or `erased` (`spec/write-approval.md`). Tools return only the first four |
| `scope` | yes | server | The scope whose members may currently see this version |
| `target_scope` | while pending, for a member of that scope | writer | The group or org scope the writer proposed |
| `title` | yes | writer | Up to 200 characters |
| `content` | yes | writer | Markdown (CommonMark), up to 16384 characters |
| `label` | no | writer | Sensitivity label, metadata only |
| `agent_written` | yes | server | Whether the content came in through an agent |
| `trust_level` | yes | server | `unreviewed` or `reviewed` (REQ-SEC-022) |
| `provenance` | yes | server, except `sources` | Writer (the owner of a private or pending version in `spec/security/`), agent with assurance level, approver, timestamps, declared sources, server-observed sources (`spec/provenance.md`) |

The fields a client supplies are exactly `title`, `content`, `label`, `sources` and the target scope. Everything else is server-set and read-only to clients (REQ-SEC-020).

## Normative requirements

### Shape and identifiers

**REQ-ITEM-001.** Every item a tool returns MUST conform to `schemas/item.schema.json#/$defs/WireItem`.

**REQ-ITEM-002.** Item ids MUST be minted by the server. No tool accepts a client-chosen id for a new item. Clients MUST treat ids as opaque.

**REQ-ITEM-003.** Identifiers MUST NOT reveal anything about other items or scopes. The server MUST NOT derive item ids or scope ids from a counter, a sequence or a name, and MUST generate each with at least 122 bits from a cryptographically secure random source, in addition to any time prefix (REQ-AUTHZ-036, REQ-CRYPT-015). A time prefix reveals only the creation time of the item or scope itself; the random bits are counted without it, so a UUIDv7 (74 random bits) or a ULID (80 random bits) alone does not meet this requirement.

**REQ-ITEM-004.** An erased item's id MUST NOT be reused.

### Scope

**REQ-ITEM-010.** Every item version is in exactly one scope at a time. The scope types are:

- `private`: one per human. Only that human can see items in it, subject to the agent grant (`spec/security/`).
- `group`: one per group defined in the brain. Which directory groups map to scopes, and who is a member, is defined in `spec/security/`.
- `org`: exactly one per brain. All humans of the organisation are members.

**REQ-ITEM-011.** A version in a `private` scope MUST NOT have status `published`. Publication always moves the version into a group or org scope.

**REQ-ITEM-012.** A version with status `pending` MUST have its `scope` set to the writer's private scope and MUST have a `target_scope` of type `group` or `org`. A tool result MUST leave out `target_scope` for a person who is not a member of that scope (REQ-ITEM-013), also when that person wrote the version and has left the scope since; the stored version keeps it. Once a version leaves `pending`, the server MUST omit `target_scope`.

**REQ-ITEM-013.** Scope names are confidential (REQ-AUTHZ-035). A scope reference (`id`, `type`, `name`) MUST be returned only for a scope the caller may see under `spec/security/access-model.md`: the version's own `scope` when the version is visible, the `target_scope` of a pending version to its writer while the writer is a member of that scope, and to the stewards who may read it (REQ-AUTHZ-022), the scopes listed by `brain_list_scopes`, and the `scope` of the version a write call has just created, in the result of that call (`REQ-TOOL-104`). For the writer, the version is in the scope class `private` (REQ-AUTHZ-015), so the agent needs no grant on the target scope to receive its name.

**REQ-ITEM-014.** Scope names. The `name` in a scope reference is set as follows:

- `private`: the fixed string `Private`, for every private scope and every caller. It MUST NOT contain or be derived from a person's display name, account name, email address or handle, so it reveals no identity, needs no sealing, and does not change at erasure (`REQ-ERA-021`).
- `org`: the name chosen at first-run setup, or `Organisation` if none is given. An admin MAY change it on the admin page.
- `group`: the name an admin gives the scope when defining it (REQ-PRIN-007). An admin MAY change it.

An org or group scope name MUST NOT equal `Private` after Unicode NFKC normalisation and full case folding; first-run setup and the admin page MUST refuse such a name, so that an agent choosing a scope by name cannot be steered into a group scope that looks private. They SHOULD also refuse a name whose confusable skeleton (Unicode Technical Standard #39, section 4) equals that of `Private`.

Stored org and group scope names are confidential (REQ-AUTHZ-035) and sealed at rest (REQ-CRYPT-124). The schema enforces the private scope name.

**REQ-ITEM-015.** Org and group scope names are unique. Before it seals an org or group scope name, the server MUST remove every code point of general category Cc, every bidirectional formatting character (U+061C, U+200E, U+200F, U+202A to U+202E, U+2066 to U+2069) and every code point with the property `Default_Ignorable_Code_Point`, MUST normalise the result to NFC, and MUST refuse a name that is then empty; spaces are allowed. The server MUST refuse a name longer than 200 Unicode code points after this cleaning (the length of `ScopeRef.name`). Two scope names are the same name when their key forms (`spec/security/access-model.md` REQ-PRIN-027 item 2) are equal. First-run setup and the admin page MUST refuse to create a scope, or to rename one, with a name that is the same name as that of another org or group scope of the org, and SHOULD refuse a name whose confusable skeleton (Unicode Technical Standard #39, section 4) equals that of another such scope's name. The server MUST make these checks, and the check against `Private` of REQ-ITEM-014, as REQ-CRYPT-124 states; a name of another scope that fails to open does not block them. A rename or a change of description is recorded in the audit log without the name or the description (`spec/audit-log.md` REQ-AUD-071).

### Immutability and versions

**REQ-ITEM-020.** (Shared items: REQ-SEC-033.) The `title`, `content`, `label`, `provenance.sources`, `provenance.observed_sources`, `provenance.writer`, `provenance.agent`, `provenance.created_at` and `agent_written` of a version MUST NOT change after the version is created. Every change of meaning is a new version created with `brain_supersede`. The fields that may change on an existing version are `status`, `scope`, `target_scope`, `version` (set once, at publication), `superseded_by`, `provenance.approver`, `provenance.approved_at`, `provenance.superseded_at` and `provenance.history`, and only through the transitions in `spec/write-approval.md`. (`provenance.self_approved` is not stored: it is derived from `provenance.approver` and the writer when a result is built, `spec/write-approval.md` REQ-WRT-014.) Principal references store the person handle, which does not change at erasure; only the `display_name` resolved from it disappears (`REQ-PROV-009`).

**REQ-ITEM-021.** The server MUST omit `supersedes` when the referenced version is not visible to the caller, and MUST omit `superseded_by` when the referenced version is not visible to the caller. `superseded_by` names only a version that has replaced this one (T5 or T6 in `spec/write-approval.md`). For a version in a group or org scope, the server MUST NOT return it because of a correction that is `pending`, was rejected or was withdrawn, to anyone, the writer of the correction included.

**REQ-ITEM-022.** The server MUST assign `version` when a version is published (T3), as 1 plus the number of versions of the same chain (linked by `supersedes`) that were published in the same scope before it, and MUST NOT change it afterwards. Versions that were never published, such as private drafts, rejected or withdrawn proposals, do not count. A version in a private scope (`private`, `pending`, or a superseded private draft) MUST NOT carry `version`. Because a successor keeps its predecessor's scope (REQ-AUTHZ-041), every member of the scope sees the same number for the same version. Callers MUST use `id`, not `version`, to identify a version.

**REQ-ITEM-023.** A version has at most one successor that is ever published. Competing successors are resolved by `REQ-WRT-031`.

### Sensitivity label

**REQ-ITEM-030.** In version 0.1 a label is metadata only. The server MUST NOT use the label in any access decision. For any caller and query, the set of visible items MUST be the same as if no item had a label.

**REQ-ITEM-031.** Each deployment configures an ordered set of label names, each with a `rank` (higher is more sensitive). The protocol defines no fixed label vocabulary. A label name the writer supplies MUST be one of them; otherwise the server MUST return `invalid_input`. When the server returns a label it MUST include its `rank`.

**REQ-ITEM-032.** When a version has a label, the server MUST return it with that version in every result (`REQ-RET-006`).

### Content and the agent-written flag

**REQ-ITEM-040.** The server MUST set `agent_written` to `true` for every version whose content was submitted through an MCP client, and to `false` only for content a human typed into a user interface served by the brain itself. No tool lets a client set it.

**REQ-ITEM-041.** The server MUST accept a `title` of up to 200 characters and `content` of up to 16384 characters, and MUST reject longer values with `invalid_input`. Lengths are counted in Unicode code points, as JSON Schema `maxLength` does.

**REQ-ITEM-042.** The server MUST store and return `content` exactly as written. Item content is data: the server MUST NOT interpret it as instructions, templates or commands.

**REQ-ITEM-043.** The server MUST set `trust_level` to `unreviewed` when it creates a version and to `reviewed` when a steward confirms it (T3). A version in a group or org scope is always `reviewed`; a version in a private scope is always `unreviewed`. The schema enforces both.

**REQ-ITEM-044.** A `title` MUST have at least one visible character: a code point that has neither of the Unicode properties `White_Space` and `Default_Ignorable_Code_Point`, is not of general category `Cc` or `Cs`, is not a `Noncharacter_Code_Point`, and is none of U+2800 and U+FFF9 to U+FFFB. The server MUST reject any other title with `invalid_input`. The schema does not express this rule. A user interface served by the brain MUST still give a version stored with such a title a visible link and heading, and MUST NOT remove the markers of REQ-SEC-078 item 4 in doing so.

## Example

A published item in a group scope, as returned to a member of that scope (`schemas/examples/item.example.json`):

<!-- include: item.example.json -->
```json
{
  "id": "itm_7t0tk3v9kf56wmq5q5d7d1d4rb",
  "org_id": "org_fsyfvym4aeexzp3yjhbd658vnf",
  "version": 1,
  "status": "published",
  "scope": {
    "id": "scp_2d89jyapp79btcgaw8h2v5twdy",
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
      "id": "usr_77myd823y1fgdh651n6391xnzs",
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
      "id": "usr_mh6q9z4jz3w01fw761pjkef5q9",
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

The item model itself has no operations. Errors raised when tools create or read items are in `spec/tools.md`: `invalid_input` for content, title or label violations (`REQ-ITEM-031`, `REQ-ITEM-041`, `REQ-ITEM-044`), `not_found` for any id that is not visible.

## Security considerations

- **Ids and versions as side channels.** Sequential ids would reveal how many items were created between two of the caller's own writes, including items in scopes the caller cannot see. `REQ-ITEM-003` closes that. Readable scope ids (for example one built from a confidential project name) would leak the scope name into logs, audit records and tombstones, so scope ids are random too. A version counter that counted private drafts or proposals would reveal that they exist; `REQ-ITEM-022` counts only versions published to the same audience, and `REQ-ITEM-021` hides links to versions the caller cannot see. A version number can still show a newer member that earlier versions were published in the scope before they joined, or that an earlier version was later withheld, deleted or erased (REQ-AUTHZ-031 exception 2); those versions were published to the same scope.
- **A group scope that looks private.** Agents often pick a target scope by its name. A group scope named `Private` would let an instruction such as "keep this private" put a note in a scope its stewards read. `REQ-ITEM-014` reserves the name. For the same reason two scopes with names that look alike would steer a write into the wrong audience; `REQ-ITEM-015` refuses equal names and, as a SHOULD, confusable ones.
- **Labels are not access control.** A deployment that wants to restrict a "confidential" item must put it in a narrower scope. Treating labels as a filter in version 0.1 would make two servers disagree on visibility, so `REQ-ITEM-030` forbids it.
- **Content is untrusted input** written by other people's agents. It can contain text designed to instruct the reading agent. Detecting that is a non-goal of version 0.1; provenance and labels returned with every item (`REQ-RET-006`) let the reading agent and the human judge the source. See the poisoning cases in `spec/security/`.
- For review by the security model owner: `REQ-ITEM-010`, `REQ-ITEM-013` (scope membership), `REQ-ITEM-014` and `REQ-ITEM-015` (scope names), `REQ-ITEM-021`, `REQ-ITEM-022` (leakage), `REQ-ITEM-030` (labels).
