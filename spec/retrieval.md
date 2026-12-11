# Retrieval rules

Requirement prefix: `REQ-RET-`.

## Purpose

States what a server must guarantee whenever it returns knowledge: only items the caller may see, filtered before ranking so hidden items influence nothing the caller can observe, failing closed when a check cannot be made, and with labels, trust level and provenance attached to every result. These rules apply to `brain_search`, `brain_get`, `brain_list_pending` and every other path that returns item data (`REQ-CORE-009`).

This section stays at the level settled in the scope document. How the visible set is computed (scopes, agent grants, two-principal evaluation, deny rules, group freshness) is defined in `spec/security/access-model.md`. The non-disclosure oracle is REQ-AUTHZ-030.

## Builds on

- OpenID AuthZEN Authorization API 1.0: the resource search API gives the "which items may this caller read" query that pre-filtering needs. The mapping is in `spec/security/`.
- MCP 2026-07-28 caching hints (`ttlMs`, `cacheScope`). MCP defines them for list, read and discover results, not for `tools/call` results; any result that carries them together with item data is per-caller (`cacheScope: "private"`, `REQ-RET-010`).
- OWASP Authorization guidance: an empty or failed authorisation result never means "no restriction".
- New here: the requirement that search results equal those over the visible set alone, and the fixed list of metadata every result carries.

## Normative requirements

**REQ-RET-001.** Every result that contains item data MUST contain only versions that are visible to the caller at the time of the request, and MUST otherwise be identical to the result the server would give if the hidden versions had never existed (REQ-AUTHZ-030).

**REQ-RET-002.** The server MUST restrict the candidate set to visible versions before any ranking, scoring, re-ranking, deduplication, truncation to `limit`, snippet extraction, counting, pagination or model call (REQ-AUTHZ-021). In particular, when at least `limit` visible versions match a query, `brain_search` MUST return `limit` results, however many hidden versions also match. A visible version that the server leaves out because it fails to decrypt (REQ-CRYPT-002, REQ-AUTHZ-043) MAY leave the result short by that version; this happens only after tampering, key loss, or a transition of that version that commits while the search runs (REQ-CRYPT-032 item 3) and reveals nothing about hidden versions.

**REQ-RET-003.** `brain_search` MUST consider only `published` versions in scopes the caller may read, plus the caller's own `private` and `pending` versions. It MUST NOT return `superseded`, `withheld` or `erased` versions, or `pending` versions written by anyone else.

**REQ-RET-004.** If the server cannot obtain a definite permit for a version, that version MUST be treated as hidden. If the server cannot determine the caller's visible set at all (the decision point, the directory or the group membership check is unavailable, or the token's group data cannot be confirmed as `spec/security/` requires), it MUST return `unavailable` and no item data. It MUST NOT fall back to unfiltered, broader or previously cached results. Whether the server returns `unavailable` MUST depend only on the request context, never on which items exist or match (`REQ-TOOL-009`); this includes a search index that is being rebuilt (REQ-CRYPT-012).

**REQ-RET-005.** Where the permission model yields a deny from any source, that deny wins over any allow (`spec/security/access-model.md`). The retrieval layer MUST NOT add allows of its own: no retrieval option, filter or `scope_ids` value can make a hidden version visible.

**REQ-RET-006.** Every item in every result MUST carry its `status`, `scope`, `label` (when set), `trust_level`, `agent_written` and `provenance` (writer, agent with assurance level, `created_at`, approver and `approved_at` when present, `self_approved` when `true` (`spec/write-approval.md` REQ-WRT-014), and `sources`), filtered per `REQ-RET-007` (REQ-SEC-022).

**REQ-RET-007.** Item citations in `provenance.sources` and `provenance.observed_sources`, and the `supersedes` and `superseded_by` fields, MUST be omitted when they refer to a version hidden from the caller. The omission MUST NOT be marked in any way: no placeholder, count or "redacted" marker (REQ-AUTHZ-033).

**REQ-RET-008.** Pagination cursors MUST be opaque and bound to the caller (human and agent) and to the query (REQ-AUTHZ-038). A cursor presented by another caller or with a different query MUST yield `invalid_input`. Whether `next_cursor` is present MUST depend only on visible versions.

**REQ-RET-009.** Results in version 0.1 MUST NOT carry totals, facet counts or relevance scores. Any count the server shows anywhere counts only versions the viewer may read (REQ-AUTHZ-031).

**REQ-RET-010.** Search index entries, embeddings, caches and any other data derived from a version are subject to the same visibility as the version. A cache or index hit MUST NOT bypass the visibility check. Any MCP result that carries caching hints and item data MUST use `cacheScope: "private"`, and HTTP responses carrying item data MUST carry `Cache-Control: private, no-store` (REQ-AUTHZ-039).

**REQ-RET-011.** Item content and search queries MUST be sent only to embedding, ranking or other model services that the admin has configured. The default configuration of a server MUST NOT send them outside the deployment.

**REQ-RET-012.** Whether a version matches a query MUST depend only on the query, that version and the server's configuration, never on any other version, hidden or visible. A server that ranks by vector similarity alone MAY treat every candidate as a match. The order of matching versions MAY depend on corpus statistics only as `spec/security/access-model.md` section 5.1 allows.

**REQ-RET-013.** Cursor binding and lifetime (REQ-RET-008, REQ-AUTHZ-038):

1. A cursor MUST be bound to the person handle and the agent of the request context, to the query text, and to the set of `scope_ids` given (in any order). `limit` MAY differ from page to page.
2. A cursor MUST stop working at most 15 minutes after it was issued.
3. A cursor that is expired, altered, malformed, presented by another caller, or presented with another query or another set of `scope_ids` MUST yield `invalid_input` with one and the same message for all of these cases.
4. A cursor carries no permission. The server MUST evaluate access afresh for every page (`REQ-CORE-008`), so a change of membership, grants or item state between pages takes effect on the next page.

## Data shapes

No new shapes. Results use `schemas/item.schema.json#/$defs/WireItem` inside the tool output schemas of `spec/tools.md`. `REQ-RET-006` is partly enforced by the schema (`status`, `scope`, `trust_level`, `agent_written` and `provenance` are required).

## Example

Dana, a member of Sales EMEA, searches. The brain also holds a highly relevant item in a Finance group Dana is not in. The result is the same as if that item did not exist: no extra slot, no count, no cursor that points past it.

<!-- include: brain_search.request.json -->
```json
{
  "jsonrpc": "2.0",
  "id": 2,
  "method": "tools/call",
  "params": {
    "name": "brain_search",
    "arguments": {
      "query": "discount sign-off EMEA",
      "limit": 5
    },
    "_meta": {
      "io.modelcontextprotocol/protocolVersion": "2026-07-28",
      "io.modelcontextprotocol/clientInfo": {
        "name": "ExampleChat",
        "version": "1.0.0"
      },
      "io.modelcontextprotocol/clientCapabilities": {}
    }
  }
}
```

<!-- include: brain_search.response.json -->
```json
{
  "jsonrpc": "2.0",
  "id": 2,
  "result": {
    "resultType": "complete",
    "content": [
      {
        "type": "text",
        "text": "{\"results\":[{\"id\":\"itm_7t0tk3v9kf56wmq5q5d7d1d4rb\",\"org_id\":\"org_fsyfvym4aeexzp3yjhbd658vnf\",\"version\":1,\"status\":\"published\",\"scope\":{\"id\":\"scp_2d89jyapp79btcgaw8h2v5twdy\",\"type\":\"group\",\"name\":\"Sales EMEA\"},\"title\":\"EMEA discount approval threshold\",\"content\":\"Discounts above 15% on EMEA deals need sign-off from the regional sales lead before the quote is sent.\",\"label\":{\"name\":\"internal\",\"rank\":1},\"agent_written\":true,\"trust_level\":\"reviewed\",\"provenance\":{\"writer\":{\"id\":\"usr_77myd823y1fgdh651n6391xnzs\",\"type\":\"user\",\"display_name\":\"Dana Lee\"},\"agent\":{\"client_id\":\"https://chat.example.com/oauth/client-metadata.json\",\"name\":\"Example Chat\",\"assurance\":\"A2\"},\"created_at\":\"2026-11-20T09:02:11Z\",\"approver\":{\"id\":\"usr_mh6q9z4jz3w01fw761pjkef5q9\",\"type\":\"user\",\"display_name\":\"Priya Nair\"},\"approved_at\":\"2026-11-20T11:40:03Z\",\"sources\":[{\"type\":\"external\",\"uri\":\"https://docs.example.com/policies/emea-pricing\",\"title\":\"EMEA pricing policy\",\"accessed_at\":\"2026-11-20T08:55:00Z\"}]}}]}"
      }
    ],
    "structuredContent": {
      "results": [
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
      ]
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

The result item's `provenance.sources` lists only sources Dana can see. Had the item also cited a Finance item, that citation would be absent with no trace.

## Error cases

| Situation | Result |
|---|---|
| Decision point, directory or group check unavailable | `unavailable`, no items (`REQ-RET-004`) |
| One item's decision is uncertain | That item is hidden; the rest of the result is returned (`REQ-RET-004`) |
| Cursor from another caller, query or set of `scope_ids`, expired or altered | `invalid_input`, one message for all (`REQ-RET-008`, `REQ-RET-013`) |
| `scope_ids` names a hidden or nonexistent scope | It contributes nothing, as a random unused id would; if no given id names a readable scope, the result is empty (`REQ-TOOL-202`) |

## Security considerations

- **Post-filtering leaks.** Retrieving the top k and then dropping hidden items yields fewer than `limit` results when hidden items rank high, which reveals that they exist. `REQ-RET-002` makes that a conformance failure with a simple test: plant many highly relevant hidden items and count the results.
- **Ranking statistics.** Keyword statistics (such as inverse document frequency) or a shared vector index may still be computed over a corpus that includes hidden items, so the order of visible results can shift slightly. This is a known limit of version 0.1 (`spec/security/access-model.md`, section 5.1). Not returning scores (`REQ-RET-009`) keeps it small.
- **Approximate nearest-neighbour indexes.** An approximate vector index (for example HNSW or IVFFlat) that returns a fixed number of neighbours and applies the visibility filter afterwards returns fewer than `limit` visible versions when hidden versions crowd the neighbourhood, which is the post-filtering leak `REQ-RET-002` forbids. A server that uses one must make sure the filter applies before the result is cut (for example one index per scope, or an exact scan whenever the index returns too few), and TC-LEAK-076 tests it.
- **Timing** differences are a known limit of version 0.1.
- **Fail closed over availability.** A brain whose Graph or directory check is down returns `unavailable` rather than anything that might be stale (the no-leakage rule; `REQ-RET-004`).
- **Results are untrusted data.** `trust_level` and provenance let the reading agent and the human treat `unreviewed` content (the caller's own private and pending items) differently from reviewed knowledge.
- For review by the security model owner: all requirements in this section.
