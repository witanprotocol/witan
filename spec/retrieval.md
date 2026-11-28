# Retrieval rules

Requirement prefix: `BP-RET-`.

## Purpose

States what a server must guarantee whenever it returns knowledge: only items the caller may see, filtered before ranking so hidden items influence nothing the caller can observe, failing closed when a check cannot be made, and with labels, trust level and provenance attached to every result. These rules apply to `brain_search`, `brain_get`, `brain_list_pending` and every other path that returns item data (`BP-CORE-009`).

This section stays at the level settled in the scope document. How the visible set is computed (scopes, agent grants, two-principal evaluation, deny rules, group freshness) is defined in `spec/security/access-model.md`. The non-disclosure oracle is BP-AUTHZ-030.

## Builds on

- OpenID AuthZEN Authorization API 1.0: the resource search API gives the "which items may this caller read" query that pre-filtering needs. The mapping is in `spec/security/`.
- MCP 2026-07-28 caching: results carrying item data are per-caller (`cacheScope: "private"`).
- OWASP Authorization guidance: an empty or failed authorisation result never means "no restriction".
- New here: the requirement that search results equal those over the visible set alone, and the fixed list of metadata every result carries.

## Normative requirements

**BP-RET-001.** Every result that contains item data MUST contain only versions that are visible to the caller at the time of the request, and MUST otherwise be identical to the result the server would give if the hidden versions had never existed (BP-AUTHZ-030).

**BP-RET-002.** The server MUST restrict the candidate set to visible versions before any ranking, scoring, re-ranking, deduplication, truncation to `limit`, snippet extraction, counting, pagination or model call (BP-AUTHZ-021). In particular, when at least `limit` visible versions match a query, `brain_search` MUST return `limit` results, however many hidden versions also match.

**BP-RET-003.** `brain_search` MUST consider only `published` versions in scopes the caller may read, plus the caller's own `private` and `pending` versions. It MUST NOT return `superseded`, `withheld` or `erased` versions, or `pending` versions written by anyone else.

**BP-RET-004.** If the server cannot obtain a definite permit for a version, that version MUST be treated as hidden. If the server cannot determine the caller's visible set at all (the decision point, the directory or the group membership check is unavailable, or the token's group data cannot be confirmed as `spec/security/` requires), it MUST return `unavailable` and no item data. It MUST NOT fall back to unfiltered, broader or previously cached results.

**BP-RET-005.** Where the permission model yields a deny from any source, that deny wins over any allow (`spec/security/access-model.md`). The retrieval layer MUST NOT add allows of its own: no retrieval option, filter or `scope_ids` value can make a hidden version visible.

**BP-RET-006.** Every item in every result MUST carry its `status`, `scope`, `label` (when set), `trust_level`, `agent_written` and `provenance` (writer, agent with assurance level, `created_at`, approver and `approved_at` when present, and `sources`), filtered per `BP-RET-007` (BP-SEC-022).

**BP-RET-007.** Item citations in `provenance.sources` and `provenance.observed_sources`, and the `supersedes` and `superseded_by` fields, MUST be omitted when they refer to a version hidden from the caller. The omission MUST NOT be marked in any way: no placeholder, count or "redacted" marker (BP-AUTHZ-033).

**BP-RET-008.** Pagination cursors MUST be opaque and bound to the caller (human and agent) and to the query (BP-AUTHZ-038). A cursor presented by another caller or with a different query MUST yield `invalid_input`. Whether `next_cursor` is present MUST depend only on visible versions.

**BP-RET-009.** Results in version 0.1 MUST NOT carry totals, facet counts or relevance scores. Any count the server shows anywhere counts only versions the viewer may read (BP-AUTHZ-031).

**BP-RET-010.** Search index entries, embeddings, caches and any other data derived from a version are subject to the same visibility as the version. A cache or index hit MUST NOT bypass the visibility check. HTTP responses carrying item data MUST carry `Cache-Control: private, no-store` (BP-AUTHZ-039).

**BP-RET-011.** Item content and search queries MUST be sent only to embedding, ranking or other model services that the admin has configured. The default configuration of a server MUST NOT send them outside the deployment.

## Data shapes

No new shapes. Results use `schemas/item.schema.json#/$defs/WireItem` inside the tool output schemas of `spec/tools.md`. `BP-RET-006` is partly enforced by the schema (`status`, `scope`, `trust_level`, `agent_written` and `provenance` are required).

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
        "text": "{\"results\":[{\"id\":\"itm_01JDA1F6H8J3K5L7M9N2P4Q6RS\",\"org_id\":\"org_7f3k2m\",\"version\":1,\"status\":\"published\",\"scope\":{\"id\":\"scp_sales_emea\",\"type\":\"group\",\"name\":\"Sales EMEA\"},\"title\":\"EMEA discount approval threshold\",\"content\":\"Discounts above 15% on EMEA deals need sign-off from the regional sales lead before the quote is sent.\",\"label\":{\"name\":\"internal\",\"rank\":1},\"agent_written\":true,\"trust_level\":\"reviewed\",\"provenance\":{\"writer\":{\"id\":\"usr_d4n4l33\",\"type\":\"user\",\"display_name\":\"Dana Lee\"},\"agent\":{\"client_id\":\"https://chat.example.com/oauth/client-metadata.json\",\"name\":\"Example Chat\",\"assurance\":\"A2\"},\"created_at\":\"2026-11-20T09:02:11Z\",\"approver\":{\"id\":\"usr_pr1y4n4\",\"type\":\"user\",\"display_name\":\"Priya Nair\"},\"approved_at\":\"2026-11-20T11:40:03Z\",\"sources\":[{\"type\":\"external\",\"uri\":\"https://docs.example.com/policies/emea-pricing\",\"title\":\"EMEA pricing policy\",\"accessed_at\":\"2026-11-20T08:55:00Z\"}]}}]}"
      }
    ],
    "structuredContent": {
      "results": [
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
      ]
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

The result item's `provenance.sources` lists only sources Dana can see. Had the item also cited a Finance item, that citation would be absent with no trace.

## Error cases

| Situation | Result |
|---|---|
| Decision point, directory or group check unavailable | `unavailable`, no items (`BP-RET-004`) |
| One item's decision is uncertain | That item is hidden; the rest of the result is returned (`BP-RET-004`) |
| Cursor from another caller or query | `invalid_input` (`BP-RET-008`) |
| `scope_ids` names a hidden or nonexistent scope | Ignored, same result as without it (`BP-TOOL-202`) |

## Security considerations

- **Post-filtering leaks.** Retrieving the top k and then dropping hidden items yields fewer than `limit` results when hidden items rank high, which reveals that they exist. `BP-RET-002` makes that a conformance failure with a simple test: plant many highly relevant hidden items and count the results.
- **Ranking statistics.** Keyword statistics (such as inverse document frequency) or a shared vector index may still be computed over a corpus that includes hidden items, so the order of visible results can shift slightly. This is a known limit of version 0.1 (`spec/security/access-model.md`, section 5.1). Not returning scores (`BP-RET-009`) keeps it small.
- **Timing** differences are a known limit of version 0.1.
- **Fail closed over availability.** A brain whose Graph or directory check is down returns `unavailable` rather than anything that might be stale (the no-leakage rule; `BP-RET-004`).
- **Results are untrusted data.** `trust_level` and provenance let the reading agent and the human treat `unreviewed` content (the caller's own private and pending items) differently from reviewed knowledge.
- For review by the security model owner: all requirements in this section.
