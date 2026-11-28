# Provenance

Requirement prefix: `BP-PROV-`. Schema: `schemas/provenance.schema.json`.

## Purpose

Every item version records who wrote it, through which agent, who approved it, when each step happened, and what it was drawn from. Provenance lets a reader judge an item, lets a steward find and roll back everything a person or agent wrote, and is the basis of the derived-item rules in `spec/security/`. This section defines the wire form and maps it onto W3C PROV.

## Builds on

- **W3C PROV-DM and PROV-O** (Recommendations, 30 April 2013). BrainProtocol uses PROV's model (entities, activities, agents and the relations between them) and gives a normative mapping. It does not put PROV-O JSON-LD on the wire, because stock MCP clients pass tool results to models and a compact, fixed shape is easier to read and to validate.
- **OpenTelemetry trace context** (`traceparent` in MCP `_meta`): a server MAY record the trace id of the request that caused an event, for correlation with its audit log. It is not part of the item.
- New here: the compact wire form, the event list, and the rules on which provenance fields a client may supply.

## Wire form

`provenance` on every item:

| Field | Set by | Meaning |
|---|---|---|
| `writer` | server | The human the version was written for (the owner in `spec/security/`) |
| `agent` | server | The OAuth client, with its assurance level at write time; null only for content typed into a brain user interface |
| `created_at` | server | Time of the write |
| `approver`, `approved_at` | server | The steward who confirmed it on the approval page, and when |
| `superseded_at` | server | When a successor replaced it |
| `sources` | writer | Declared sources: brain items and outside documents |
| `observed_sources` | server | Brain items the server returned to the writer shortly before the write (BP-SEC-035) |
| `history` | server | All events; extension layer only (`BP-EXT-007`) |

Each event in `history`: `activity` (`write`, `propose`, `approve`, `reject`, `supersede`, `withhold`, `restore`, `delete`, `erase`, `rollback`, `pseudonymise`), `at`, `actor` (the human on whose authority it happened), `agent`, `channel` (`mcp`, `approval_page`, `admin`, `system`) and an optional `reason`.

## Normative requirements

**BP-PROV-001.** Every version MUST carry provenance conforming to `schemas/provenance.schema.json#/$defs/Provenance`. All provenance fields except `sources` are server-set; a client cannot supply them (BP-SEC-020, `BP-TOOL-006`).

**BP-PROV-002.** The server MUST set `writer` to the human and `agent` to the OAuth client of the access token of the write (BP-PRIN-010), with the agent's assurance level at write time (BP-SEC-021).

**BP-PROV-003.** The server MUST record every lifecycle transition (`spec/write-approval.md`) as an event. Events are append-only: the server MUST NOT change or remove an event, except to pseudonymise it (`BP-ERA-020`) or to remove it together with an erased version's tombstone (`BP-ERA-003`). Events MUST NOT contain the id, title or content of any other version.

**BP-PROV-004.** An `approve` event MUST have `channel: "approval_page"`, `agent: null` and the confirming steward as `actor`. A server that holds an `approve` event with any agent has broken `BP-WRT-010`. The schema rejects such an event.

**BP-PROV-005.** `sources` are declared by the writer. The server MUST check each item citation for visibility at write time (`BP-TOOL-103`) and MUST store the declared list as given. For a successor, the predecessor named by `supersedes` counts as a declared source even when it is not listed (BP-SEC-034).

**BP-PROV-006.** An external citation is a reference only. The server MUST NOT fetch, dereference, crawl, preview or ingest the cited URI, and MUST NOT copy anything from it into the brain. The source system enforces its own permissions when a person opens the link.

**BP-PROV-007.** The server MUST record observed sources as BP-SEC-035 requires, and MUST return them only as `BP-RET-007` permits.

**BP-PROV-008.** A server that exports provenance in a W3C PROV serialisation (PROV-O as JSON-LD or Turtle) MUST use the mapping below. Export is OPTIONAL in version 0.1, and an export MUST go through the enforcement point like any other read (`BP-CORE-009`).

## Mapping to W3C PROV

Namespace `prov:` is `http://www.w3.org/ns/prov#`. Namespace `bp:` is `https://brainprotocol.org/ns/0.1#` (**Provisional**, OI-08).

| BrainProtocol | PROV |
|---|---|
| Item version | `prov:Entity`, identified by an IRI built from its id |
| Human (writer, approver, actor) | `prov:Person` |
| Agent (OAuth client) | `prov:SoftwareAgent`, `prov:actedOnBehalfOf` the writer |
| Organisation (`org_id`) | `prov:Organization` |
| `write` event | `prov:Activity`; the version `prov:wasGeneratedBy` it; the activity `prov:wasAssociatedWith` the agent and the writer; `prov:generatedAtTime` is `created_at` |
| `writer` | the version `prov:wasAttributedTo` the writer |
| `approve` event | `prov:Activity` that `prov:used` the version and `prov:wasAssociatedWith` the steward, qualified with `prov:hadRole bp:approver` |
| `reject` event | `prov:Activity` that `prov:used` the version |
| `supersedes` | the successor `prov:wasRevisionOf` the predecessor |
| `superseded_at` | the predecessor `prov:wasInvalidatedBy` the successor's approval activity, `prov:invalidatedAtTime` |
| Item citation in `sources` or `observed_sources` | the version `prov:wasDerivedFrom` the cited version (observed ones qualified with `bp:observed`) |
| External citation | the version `prov:wasDerivedFrom` a `prov:Entity` identified by the cited URI |
| `withhold`, `erase` events | the version `prov:wasInvalidatedBy` the activity |

## Examples

Provenance as it appears on the item in `spec/tools.md` (`brain_get`), with the extension negotiated so `history` is present:

<!-- include: brain_get.extension.response.json -->
```json
{
  "jsonrpc": "2.0",
  "id": 12,
  "result": {
    "resultType": "complete",
    "content": [
      {
        "type": "text",
        "text": "{\"item\":{\"id\":\"itm_01JDA1F6H8J3K5L7M9N2P4Q6RS\",\"org_id\":\"org_7f3k2m\",\"version\":1,\"status\":\"published\",\"scope\":{\"id\":\"scp_sales_emea\",\"type\":\"group\",\"name\":\"Sales EMEA\"},\"title\":\"EMEA discount approval threshold\",\"content\":\"Discounts above 15% on EMEA deals need sign-off from the regional sales lead before the quote is sent.\",\"label\":{\"name\":\"internal\",\"rank\":1},\"agent_written\":true,\"trust_level\":\"reviewed\",\"provenance\":{\"writer\":{\"id\":\"usr_d4n4l33\",\"type\":\"user\",\"display_name\":\"Dana Lee\"},\"agent\":{\"client_id\":\"https://chat.example.com/oauth/client-metadata.json\",\"name\":\"Example Chat\",\"assurance\":\"A2\"},\"created_at\":\"2026-11-20T09:02:11Z\",\"approver\":{\"id\":\"usr_pr1y4n4\",\"type\":\"user\",\"display_name\":\"Priya Nair\"},\"approved_at\":\"2026-11-20T11:40:03Z\",\"sources\":[{\"type\":\"external\",\"uri\":\"https://docs.example.com/policies/emea-pricing\",\"title\":\"EMEA pricing policy\",\"accessed_at\":\"2026-11-20T08:55:00Z\"}],\"history\":[{\"activity\":\"write\",\"at\":\"2026-11-20T09:02:11Z\",\"actor\":{\"id\":\"usr_d4n4l33\",\"type\":\"user\",\"display_name\":\"Dana Lee\"},\"agent\":{\"client_id\":\"https://chat.example.com/oauth/client-metadata.json\",\"name\":\"Example Chat\",\"assurance\":\"A2\"},\"channel\":\"mcp\"},{\"activity\":\"propose\",\"at\":\"2026-11-20T09:02:11Z\",\"actor\":{\"id\":\"usr_d4n4l33\",\"type\":\"user\",\"display_name\":\"Dana Lee\"},\"agent\":{\"client_id\":\"https://chat.example.com/oauth/client-metadata.json\",\"name\":\"Example Chat\",\"assurance\":\"A2\"},\"channel\":\"mcp\"},{\"activity\":\"approve\",\"at\":\"2026-11-20T11:40:03Z\",\"actor\":{\"id\":\"usr_pr1y4n4\",\"type\":\"user\",\"display_name\":\"Priya Nair\"},\"agent\":null,\"channel\":\"approval_page\"}]}}}"
      }
    ],
    "structuredContent": {
      "item": {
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
          ],
          "history": [
            {
              "activity": "write",
              "at": "2026-11-20T09:02:11Z",
              "actor": {
                "id": "usr_d4n4l33",
                "type": "user",
                "display_name": "Dana Lee"
              },
              "agent": {
                "client_id": "https://chat.example.com/oauth/client-metadata.json",
                "name": "Example Chat",
                "assurance": "A2"
              },
              "channel": "mcp"
            },
            {
              "activity": "propose",
              "at": "2026-11-20T09:02:11Z",
              "actor": {
                "id": "usr_d4n4l33",
                "type": "user",
                "display_name": "Dana Lee"
              },
              "agent": {
                "client_id": "https://chat.example.com/oauth/client-metadata.json",
                "name": "Example Chat",
                "assurance": "A2"
              },
              "channel": "mcp"
            },
            {
              "activity": "approve",
              "at": "2026-11-20T11:40:03Z",
              "actor": {
                "id": "usr_pr1y4n4",
                "type": "user",
                "display_name": "Priya Nair"
              },
              "agent": null,
              "channel": "approval_page"
            }
          ]
        }
      }
    },
    "isError": false,
    "_meta": {
      "io.modelcontextprotocol/serverInfo": {
        "name": "brainprotocol-reference",
        "version": "0.1.0"
      }
    }
  }
}
```

The same provenance in PROV-O, JSON-LD (informative; no schema):

```json
{
  "@context": { "prov": "http://www.w3.org/ns/prov#", "bp": "https://brainprotocol.org/ns/0.1#" },
  "@graph": [
    { "@id": "bp:item/itm_01JDA1F6H8J3K5L7M9N2P4Q6RS", "@type": "prov:Entity",
      "prov:wasAttributedTo": { "@id": "bp:user/usr_d4n4l33" },
      "prov:wasGeneratedBy": { "@id": "bp:activity/write-itm_01JDA1F6H8J3K5L7M9N2P4Q6RS" },
      "prov:generatedAtTime": "2026-11-20T09:02:11Z",
      "prov:wasDerivedFrom": { "@id": "https://docs.example.com/policies/emea-pricing" } },
    { "@id": "bp:user/usr_d4n4l33", "@type": "prov:Person" },
    { "@id": "bp:user/usr_pr1y4n4", "@type": "prov:Person" },
    { "@id": "https://chat.example.com/oauth/client-metadata.json", "@type": "prov:SoftwareAgent",
      "prov:actedOnBehalfOf": { "@id": "bp:user/usr_d4n4l33" } },
    { "@id": "bp:activity/write-itm_01JDA1F6H8J3K5L7M9N2P4Q6RS", "@type": "prov:Activity",
      "prov:endedAtTime": "2026-11-20T09:02:11Z",
      "prov:wasAssociatedWith": [
        { "@id": "https://chat.example.com/oauth/client-metadata.json" },
        { "@id": "bp:user/usr_d4n4l33" } ] },
    { "@id": "bp:activity/approve-itm_01JDA1F6H8J3K5L7M9N2P4Q6RS", "@type": "prov:Activity",
      "prov:endedAtTime": "2026-11-20T11:40:03Z",
      "prov:used": { "@id": "bp:item/itm_01JDA1F6H8J3K5L7M9N2P4Q6RS" },
      "prov:qualifiedAssociation": { "@type": "prov:Association",
        "prov:agent": { "@id": "bp:user/usr_pr1y4n4" }, "prov:hadRole": { "@id": "bp:approver" } } }
  ]
}
```

## Error cases

| Situation | Result |
|---|---|
| Client supplies any provenance field other than `sources` | `invalid_input` (`BP-TOOL-006`) |
| Item citation names a version the writer cannot see | `not_found`, whole write rejected (`BP-TOOL-103`) |
| External citation is not an `https` URI | `invalid_input` (schema) |

## Security considerations

- **Forged provenance** is excluded structurally: the only client input is `sources`, and item citations are checked (`BP-PROV-001`, `BP-PROV-005`).
- **Provenance as a leak path.** Citations and version links to hidden versions are omitted (`BP-RET-007`), and events never carry other items' ids (`BP-PROV-003`).
- **Self-asserted names.** `agent.name` comes from client metadata and is display only; humans should rely on `client_id` and the assurance level (BP-PRIN-013).
- **Outside documents.** Not fetching cited URIs (`BP-PROV-006`) keeps the brain from becoming a connector and avoids server-side request forgery through citations.
- For review by the security model owner: all requirements in this section.
