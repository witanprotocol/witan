# Provenance

Requirement prefix: `REQ-PROV-`. Schema: `schemas/provenance.schema.json`.

## Purpose

Every item version records who wrote it, through which agent, who approved it, when each step happened, and what it was drawn from. Provenance lets a reader judge an item, lets a steward find and roll back everything a person or agent wrote, and is the basis of the derived-item rules in `spec/security/`. This section defines the wire form and maps it onto W3C PROV.

## Builds on

- **W3C PROV-DM and PROV-O** (Recommendations, 30 April 2013). Witan Protocol uses PROV's model (entities, activities, agents and the relations between them) and gives a normative mapping. It does not put PROV-O JSON-LD on the wire, because stock MCP clients pass tool results to models and a compact, fixed shape is easier to read and to validate.
- **OpenTelemetry trace context** (`traceparent` in MCP `_meta`): a server MAY record the trace id of the request that caused an event, for correlation with its audit log (the `trace_id` of `spec/audit-log.md`, REQ-AUD-012). It is not part of the item.
- New here: the compact wire form, the event list, and the rules on which provenance fields a client may supply.

## Wire form

`provenance` on every item:

| Field | Set by | Meaning |
|---|---|---|
| `writer` | server | The human the version was written for, as a person handle (the owner of a private or pending version in `spec/security/`) |
| `agent` | server | The OAuth client, with its assurance level at write time; null only for content typed into a brain user interface |
| `created_at` | server | Time of the write |
| `approver`, `approved_at` | server | The steward who confirmed it on the approval page, and when |
| `self_approved` | server | `true` when `approver` is the writer: the version was confirmed by the person it was written for, and no second person reviewed it. Derived when the result is built, never stored, and omitted unless `true` (`spec/write-approval.md` REQ-WRT-014) |
| `superseded_at` | server | When a successor replaced it |
| `sources` | writer | Declared sources: brain items and outside documents |
| `observed_sources` | server | Brain items the server returned to the writer within the observation window before the write, plus the sources carried through the writer's own private and pending versions (`REQ-PROV-007`) |
| `history` | server | The events `REQ-PROV-010` permits in tool results; extension layer only (`REQ-EXT-007`) |

Each recorded event: `activity` (`write`, `propose`, `withdraw`, `approve`, `reject`, `supersede`, `withhold`, `restore`, `delete`, `erase`, `rollback`), `at`, `actor` (the human on whose authority it happened, null for system steps), `agent`, `channel` (`mcp`, `approval_page`, `brain_page`, `admin`, `system`) and an optional `reason`. Tool results carry only the subset defined by `REQ-PROV-010` (`schemas/provenance.schema.json#/$defs/WireEvent`).

The source chain (`REQ-PROV-011`) is stored with each version but has no wire form, so the schemas do not define it; `Provenance` does not allow it as a property.

## Normative requirements

**REQ-PROV-001.** Every version MUST carry provenance conforming to `schemas/provenance.schema.json#/$defs/Provenance`. All provenance fields except `sources` are server-set; a client cannot supply them (REQ-SEC-020, `REQ-TOOL-006`).

**REQ-PROV-002.** The server MUST set `writer` to the human and `agent` to the OAuth client of the access token of the write (REQ-PRIN-010), with the agent's assurance level at write time (REQ-SEC-021).

**REQ-PROV-003.** The server MUST record every lifecycle transition (`spec/write-approval.md`) as an event. Events are append-only: the server MUST NOT change or remove an event, except to remove it together with an erased version's tombstone, or to remove the agent `name` from it when its version is erased (`REQ-ERA-003`). Personal-data erasure does not rewrite events (`REQ-PROV-009`) and adds none to the versions it erases; the audit log records it (`REQ-ERA-020` item 4). Events MUST NOT contain the id, title or content of any other version.

**REQ-PROV-004.** An `approve` event MUST have `channel: "approval_page"`, `agent: null` and the confirming steward as `actor`. A server that holds an `approve` event with any agent has broken `REQ-WRT-010`. The schema rejects such an event.

**REQ-PROV-005.** `sources` are declared by the writer. The server MUST check each item citation for visibility at write time (`REQ-TOOL-103`) and MUST store the declared list as given, keeping the declared order across item and external citations. It MUST return `sources` in that order, with hidden item citations removed (`REQ-RET-007`). For a successor, the predecessor named by `supersedes` counts as a declared source even when it is not listed (REQ-SEC-034).

**REQ-PROV-006.** An external citation is a reference only. The server MUST NOT fetch, dereference, crawl, preview or ingest the cited URI, and MUST NOT copy anything from it into the brain. The source system enforces its own permissions when a person opens the link.

**REQ-PROV-007.** The server MUST record `observed_sources` on every write, whatever the target (private, pending or a successor), as REQ-SEC-035 and REQ-SEC-050 require. The recorded set MUST contain the brain items the server returned to the writer, through any agent, within the observation window before the write, and, for every source (declared, observed or the `supersedes` predecessor) that is a version in the writer's own private scope (`private`, `pending` or a superseded private draft), that version's own declared sources and `observed_sources`, recursively, without the drafts that REQ-SEC-050 leaves out. The server MUST copy this set into the version's provenance at write time. It is item metadata: it MUST persist for the life of the version, whether or not the sources still exist, and it is separate from the short-lived read log the server keeps to compute it, which expires at the end of the window (REQ-SEC-035, REQ-CRYPT-016). The server MUST return it only as `REQ-RET-007` permits. An entry of the kind `request` (REQ-SEC-070 item 5) MUST be recorded and MUST NOT be returned. A version that has another entry than one of the kind `request` is returned once, among `sources` when the writer declared it and otherwise among `observed_sources`, without a sign that it has more entries. A version of which the writer saw only the title in a list (REQ-SEC-084) is not an observed source for that reason: the server MUST NOT put it into `observed_sources`. Only its scope is kept, apart from the sources in the source snapshot, and no tool result or export returns it.

**REQ-PROV-008.** A server that exports provenance in a W3C PROV serialisation (PROV-O as JSON-LD or Turtle) MUST use the mapping below. Export is OPTIONAL in version 0.1, and an export MUST go through the enforcement point like any other read (`REQ-CORE-009`), and MUST apply `REQ-RET-007` and `REQ-PROV-010` to what it exports.

**REQ-PROV-009.** Every principal reference in provenance and history MUST store the person's handle (REQ-CRYPT-050) and nothing else that identifies the person. The server MUST resolve `display_name` from the person record when it builds a result, and MUST omit it when the person record holds no display name (REQ-PRIN-026). A `display_name` has at most 200 Unicode code points in every directory mode (`spec/security/access-model.md` REQ-PRIN-034). When the person record fails to open (REQ-CRYPT-002), the server MUST return the reference exactly as for a record that holds no display name, without `pseudonymised`, and still return the version (REQ-AUTHZ-043). The server MUST treat a person as erased only when the erasure log (REQ-SEC-042, REQ-CRYPT-053 step 2) records that person's erasure; a person record or person key that is missing without such an entry is a failure to open. When the person has been erased, the server MUST return each reference to them with the same `id`, `pseudonymised: true` and no `display_name`; it MUST NOT rewrite stored records or replace the handle (REQ-CRYPT-051).

**REQ-PROV-010.** In tool results, `provenance.history` MUST contain only `write`, `propose`, `withdraw`, `approve`, `reject` and `supersede` events, and no event's `reason`. The server MUST NOT return `withhold`, `restore`, `rollback`, `delete` or `erase` events, any `reason` text, or any record of a source-scope declassification in a tool result; the events and reasons among these are shown only to stewards of the version's scope on the admin page (REQ-AUTHZ-033); a source-scope declassification is never recorded in a version's history (REQ-AUTHZ-033), so no page shows it there. This includes the `reason` of a `reject` event: no tool result returns a steward's rejection reason, not even to the writer of the rejected version (OI-17). A rejected version is in the writer's private scope, which has no steward, so a rejection reason is shown only to the steward who gave it, on the approval page (`REQ-WRT-040`). The schema enforces the event subset and the absence of `reason`.

**REQ-PROV-011.** (REQ-SEC-059, REQ-SEC-050, REQ-SEC-057.) At write time the server MUST record with every version its **source chain** as REQ-SEC-059 defines it: for every version m in the effective source set, one entry reached through m for every member of m's own effective source set as recorded in m's snapshot, and every entry of m's own source chain as recorded in m's snapshot, each keeping the version through which it was reached there, with every entry holding only a version id, its recorded scope and the id of the version through which it was reached, one entry per version, edge and recorded scope. The chain MUST NOT hold an entry for a version that is in the effective source set with the same recorded scope, nor an entry whose recorded scope is a private scope: it records only shared ancestry that the effective source set does not already name (REQ-SEC-059 items 1 and 2). The effective source set itself keeps every member (REQ-SEC-050). Apart from these omissions the server MUST NOT truncate the chain; if it cannot record the full chain, the write MUST fail. The chain MUST NOT change after the write, MUST persist for the life of the version whether or not the versions it names still exist, and MUST be erased with the version (`REQ-ERA-001`), except for the copy that REQ-SEC-070 item 7 keeps for a day. It is server-side item metadata: no tool result or export may contain it, and the approval and admin pages show only the recorded scope of a removed source (REQ-SEC-037, REQ-SEC-053). The **removed-source walk** of a version starts at its effective source set and follows the chain through removed versions only (erased, deleted or withheld); it stops at a version that is still `published` or `superseded`. Every version the walk reaches is checked under REQ-SEC-036 when the version is proposed (`REQ-WRT-037`), and every removed one when it is restored (`REQ-WRT-061`), so a source removed by a cascade, or erased after it, still leads to the removed sources behind it.

**REQ-PROV-012.** The server MUST NOT limit the size of a source chain (`REQ-PROV-011`): a limit would make a write fail because of versions the caller cannot see. For the same reason the server MUST store the chain in a form with no size bound of its own (for example one row per entry, not one value of bounded size), and whether recording it fails MUST NOT depend on which versions or scopes the write names. When the chain cannot be recorded because the store fails, the write MUST fail with `unavailable` and MUST store nothing.

Informative: the omissions of `REQ-PROV-011` are not a size limit and not truncation. They depend only on the version's own effective source set and on whether an entry's recorded scope is a private scope, never on how many entries the chain has, and the removed-source walk reaches and checks the same shared versions without the omitted entries (REQ-SEC-059). What they remove is the growth with a writer's own earlier notes: the chain of a version grows with the edges among shared versions in its ancestry, not with how many private notes anyone has written.

**REQ-PROV-013.** `provenance.agent.name`, and the `name` of the agent of every event, MUST be the display name the agent registry held for the client at the time of the write or event, stored with the version; a tombstone holds none (`REQ-ERA-003`). That name has at most 200 Unicode code points; a longer `client_name` is kept in part as `spec/security/access-model.md` REQ-PRIN-034 states. It MUST NOT change when the client's metadata changes later (`REQ-ITEM-020`). Where a page shows it, REQ-PRIN-013 applies.

**REQ-PROV-014.** The server MUST return `observed_sources` ordered by `item_id` (ascending, in code point order), after removing hidden versions (`REQ-RET-007`). When no entry remains, whether none was ever recorded or all are hidden, the server MUST omit `observed_sources`. `sources` is always present, as an empty array when no declared citation remains.

**REQ-PROV-015.** An event with `channel: "brain_page"` MUST have `activity` `propose` or `withdraw`, `agent: null` and the writer as `actor` (`spec/brain-page.md` REQ-BRAIN-024). It changes nothing in the version's own `agent`, `writer` or `agent_written`. The schema rejects any other activity, an agent, or a missing actor with that channel.

## Mapping to W3C PROV

Namespace `prov:` is `http://www.w3.org/ns/prov#`. Namespace `witan:` is `https://witanprotocol.dev/ns/0.1#`.

| Witan Protocol | PROV |
|---|---|
| Item version | `prov:Entity`, identified by an IRI built from its id |
| Human (writer, approver, actor) | `prov:Person` |
| Agent (OAuth client) | `prov:SoftwareAgent`, `prov:actedOnBehalfOf` the writer |
| Organisation (`org_id`) | `prov:Organization` |
| `write` event | `prov:Activity`; the version `prov:wasGeneratedBy` it; the activity `prov:wasAssociatedWith` the agent and the writer; `prov:generatedAtTime` is `created_at` |
| `writer` | the version `prov:wasAttributedTo` the writer |
| `approve` event | `prov:Activity` that `prov:used` the version and `prov:wasAssociatedWith` the steward, qualified with `prov:hadRole witan:approver` |
| `propose`, `withdraw`, `reject`, `restore` events | `prov:Activity` that `prov:used` the version and `prov:wasAssociatedWith` its actor, and the agent where one took part |
| `supersedes` | the successor `prov:wasRevisionOf` the predecessor |
| `superseded_at` | the predecessor `prov:wasInvalidatedBy` the successor's approval activity, `prov:invalidatedAtTime` |
| Item citation in `sources` or `observed_sources` | the version `prov:wasDerivedFrom` the cited version (observed ones qualified with `witan:observed`) |
| External citation | the version `prov:wasDerivedFrom` a `prov:Entity` identified by the cited URI |
| `withhold`, `erase` events | the version `prov:wasInvalidatedBy` the activity |

`self_approved` has no PROV term of its own: an export shows a self-confirmation as the same `prov:Person` in the version's `prov:wasAttributedTo` and in the association of its `approve` activity.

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
        "text": "{\"item\":{\"id\":\"itm_7t0tk3v9kf56wmq5q5d7d1d4rb\",\"org_id\":\"org_fsyfvym4aeexzp3yjhbd658vnf\",\"version\":1,\"status\":\"published\",\"scope\":{\"id\":\"scp_2d89jyapp79btcgaw8h2v5twdy\",\"type\":\"group\",\"name\":\"Sales EMEA\"},\"title\":\"EMEA discount approval threshold\",\"content\":\"Discounts above 15% on EMEA deals need sign-off from the regional sales lead before the quote is sent.\",\"label\":{\"name\":\"internal\",\"rank\":1},\"agent_written\":true,\"trust_level\":\"reviewed\",\"provenance\":{\"writer\":{\"id\":\"usr_77myd823y1fgdh651n6391xnzs\",\"type\":\"user\",\"display_name\":\"Dana Lee\"},\"agent\":{\"client_id\":\"https://chat.example.com/oauth/client-metadata.json\",\"name\":\"Example Chat\",\"assurance\":\"A2\"},\"created_at\":\"2026-11-20T09:02:11Z\",\"approver\":{\"id\":\"usr_mh6q9z4jz3w01fw761pjkef5q9\",\"type\":\"user\",\"display_name\":\"Priya Nair\"},\"approved_at\":\"2026-11-20T11:40:03Z\",\"sources\":[{\"type\":\"external\",\"uri\":\"https://docs.example.com/policies/emea-pricing\",\"title\":\"EMEA pricing policy\",\"accessed_at\":\"2026-11-20T08:55:00Z\"}],\"history\":[{\"activity\":\"write\",\"at\":\"2026-11-20T09:02:11Z\",\"actor\":{\"id\":\"usr_77myd823y1fgdh651n6391xnzs\",\"type\":\"user\",\"display_name\":\"Dana Lee\"},\"agent\":{\"client_id\":\"https://chat.example.com/oauth/client-metadata.json\",\"name\":\"Example Chat\",\"assurance\":\"A2\"},\"channel\":\"mcp\"},{\"activity\":\"propose\",\"at\":\"2026-11-20T09:02:11Z\",\"actor\":{\"id\":\"usr_77myd823y1fgdh651n6391xnzs\",\"type\":\"user\",\"display_name\":\"Dana Lee\"},\"agent\":{\"client_id\":\"https://chat.example.com/oauth/client-metadata.json\",\"name\":\"Example Chat\",\"assurance\":\"A2\"},\"channel\":\"mcp\"},{\"activity\":\"approve\",\"at\":\"2026-11-20T11:40:03Z\",\"actor\":{\"id\":\"usr_mh6q9z4jz3w01fw761pjkef5q9\",\"type\":\"user\",\"display_name\":\"Priya Nair\"},\"agent\":null,\"channel\":\"approval_page\"}]}}}"
      }
    ],
    "structuredContent": {
      "item": {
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
          ],
          "history": [
            {
              "activity": "write",
              "at": "2026-11-20T09:02:11Z",
              "actor": {
                "id": "usr_77myd823y1fgdh651n6391xnzs",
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
                "id": "usr_77myd823y1fgdh651n6391xnzs",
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
                "id": "usr_mh6q9z4jz3w01fw761pjkef5q9",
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
        "name": "witan-reference",
        "version": "0.1.0"
      }
    }
  }
}
```

The same provenance in PROV-O, JSON-LD (informative; no schema):

```json
{
  "@context": { "prov": "http://www.w3.org/ns/prov#", "witan": "https://witanprotocol.dev/ns/0.1#" },
  "@graph": [
    { "@id": "witan:item/itm_7t0tk3v9kf56wmq5q5d7d1d4rb", "@type": "prov:Entity",
      "prov:wasAttributedTo": { "@id": "witan:user/usr_77myd823y1fgdh651n6391xnzs" },
      "prov:wasGeneratedBy": { "@id": "witan:activity/write-itm_7t0tk3v9kf56wmq5q5d7d1d4rb" },
      "prov:generatedAtTime": "2026-11-20T09:02:11Z",
      "prov:wasDerivedFrom": { "@id": "https://docs.example.com/policies/emea-pricing" } },
    { "@id": "witan:user/usr_77myd823y1fgdh651n6391xnzs", "@type": "prov:Person" },
    { "@id": "witan:user/usr_mh6q9z4jz3w01fw761pjkef5q9", "@type": "prov:Person" },
    { "@id": "https://chat.example.com/oauth/client-metadata.json", "@type": "prov:SoftwareAgent",
      "prov:actedOnBehalfOf": { "@id": "witan:user/usr_77myd823y1fgdh651n6391xnzs" } },
    { "@id": "witan:activity/write-itm_7t0tk3v9kf56wmq5q5d7d1d4rb", "@type": "prov:Activity",
      "prov:endedAtTime": "2026-11-20T09:02:11Z",
      "prov:wasAssociatedWith": [
        { "@id": "https://chat.example.com/oauth/client-metadata.json" },
        { "@id": "witan:user/usr_77myd823y1fgdh651n6391xnzs" } ] },
    { "@id": "witan:activity/approve-itm_7t0tk3v9kf56wmq5q5d7d1d4rb", "@type": "prov:Activity",
      "prov:endedAtTime": "2026-11-20T11:40:03Z",
      "prov:used": { "@id": "witan:item/itm_7t0tk3v9kf56wmq5q5d7d1d4rb" },
      "prov:qualifiedAssociation": { "@type": "prov:Association",
        "prov:agent": { "@id": "witan:user/usr_mh6q9z4jz3w01fw761pjkef5q9" }, "prov:hadRole": { "@id": "witan:approver" } } }
  ]
}
```

A version that its writer confirmed as a steward of the target scope (`spec/write-approval.md` REQ-WRT-014). The provenance in a tool result, with the extension not negotiated, so without `history`:

```json
{
  "writer": {
    "id": "usr_mh6q9z4jz3w01fw761pjkef5q9",
    "type": "user",
    "display_name": "Priya Nair"
  },
  "agent": {
    "client_id": "https://chat.example.com/oauth/client-metadata.json",
    "name": "Example Chat",
    "assurance": "A2"
  },
  "created_at": "2026-11-21T08:14:52Z",
  "approver": {
    "id": "usr_mh6q9z4jz3w01fw761pjkef5q9",
    "type": "user",
    "display_name": "Priya Nair"
  },
  "approved_at": "2026-11-21T08:20:07Z",
  "self_approved": true,
  "sources": []
}
```

## Error cases

| Situation | Result |
|---|---|
| Client supplies any provenance field other than `sources` | `invalid_input` (`REQ-TOOL-006`) |
| Item citation names a version the writer cannot see | `not_found`, whole write rejected (`REQ-TOOL-103`) |
| External citation is not an `https` URI | `invalid_input` (schema) |

## Security considerations

- **Forged provenance** is excluded structurally: the only client input is `sources`, and item citations are checked (`REQ-PROV-001`, `REQ-PROV-005`).
- **Provenance as a leak path.** Citations and version links to hidden versions are omitted (`REQ-RET-007`), and events never carry other items' ids (`REQ-PROV-003`). A `withhold` event or a steward's reason would tell readers that a hidden source existed, and an erasure event would tell them the writer asked to be erased, so tool results carry neither (`REQ-PROV-010`).
- **Laundering through removed intermediates.** A version withheld by a cascade, or erased after it, could otherwise hide the source scope behind it, so restore or propose would check only the compatible intermediate. The source chain is copied into each dependant at write time and walked through removed versions (`REQ-PROV-011`, REQ-SEC-059). It records that a derivation existed, which is metadata of the same class as `observed_sources`, and it is never returned by a tool. It leaves out entries that cannot change the walk, the versions already in the effective source set and every version recorded with a private scope (`REQ-PROV-011`), so it holds only shared ancestry; a private scope has no steward, so an entry for it could only block a restore or proposal for good.
- **Laundering through private notes.** Observed sources follow the writer's own private and pending versions (`REQ-PROV-007`), so a group item summarised into a private note and proposed later keeps its origin, and the snapshot survives deletion of the note.
- **Person handles.** Provenance holds only a random handle, so stored records and backups contain no name or directory identifier; erasure removes the means to resolve the handle (`REQ-PROV-009`, `spec/security/crypto/`).
- **Self-asserted names.** `agent.name` comes from client metadata and is display only; humans should rely on `client_id` and the assurance level (REQ-PRIN-013).
- **Outside documents.** Not fetching cited URIs (`REQ-PROV-006`) keeps the brain from becoming a connector and avoids server-side request forgery through citations.
- **Failures that depend on hidden data.** A size limit on the source chain, or an error that only a long chain triggers, would tell the writer that a source has hidden ancestors. `REQ-PROV-012` forbids the limit.
- For review by the security model owner: all requirements in this section.
