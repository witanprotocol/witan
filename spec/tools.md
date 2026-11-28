# Plain MCP tool layer

Requirement prefix: `BP-TOOL-`. Schemas: `schemas/tools/<tool>.input.schema.json` and `schemas/tools/<tool>.output.schema.json`, error shape `schemas/error.schema.json`.

## Purpose

Defines the nine MCP tools every BrainProtocol server offers. They work with any MCP 2026-07-28 client over remote MCP with OAuth, with no client changes: Claude, ChatGPT, other stock clients and custom agents all see the same tools. Clients that also negotiate the extension get the same tools with richer results (`spec/layers.md`).

| Tool | Does |
|---|---|
| `brain_remember` | Write a new item, private or proposed to a scope |
| `brain_search` | Search the knowledge the caller may see |
| `brain_get` | Read one item version |
| `brain_list_scopes` | List the scopes the caller belongs to, can propose to, or stewards |
| `brain_list_pending` | List pending items the caller wrote or stewards |
| `brain_approve` | Return a confirmation link for a pending item; never approves |
| `brain_reject` | Reject a pending item as steward |
| `brain_supersede` | Write a corrected version of an item |
| `brain_delete` | Delete an item version |

## Builds on

- MCP 2026-07-28 tools: `tools/list`, `tools/call`, `inputSchema`, `outputSchema`, `structuredContent`, tool execution errors with `isError`, tool annotations, and the `$ref` resolution rules.
- This section adds: the tool set, their schemas and semantics, the error codes, and the rule that "not found" and "forbidden" are indistinguishable.

Tool names use the `brain_` prefix to avoid collisions in clients that aggregate several servers (MCP 2026-07-28 recommends a disambiguation strategy), and use only letters, digits and underscores so that clients which pass tool names to model function-calling interfaces accept them.

## General requirements

**BP-TOOL-001.** The server MUST offer exactly the nine tools listed above, with these names, with the input and output schemas in `schemas/tools/`, and with the annotations in the table below.

| Tool | `readOnlyHint` | `destructiveHint` | `idempotentHint` | `openWorldHint` |
|---|---|---|---|---|
| `brain_remember` | false | false | false | false |
| `brain_search` | true | | | false |
| `brain_get` | true | | | false |
| `brain_list_scopes` | true | | | false |
| `brain_list_pending` | true | | | false |
| `brain_approve` | false | false | true | false |
| `brain_reject` | false | true | false | false |
| `brain_supersede` | false | false | false | false |
| `brain_delete` | false | true | false | false |

**BP-TOOL-002.** `tools/list` MUST return the same tools, in the same order, to every caller. The tool list does not depend on the caller's roles, so it reveals nothing about them, and the server MAY mark it `cacheScope: "public"`.

**BP-TOOL-003.** The `inputSchema` and `outputSchema` published in `tools/list` MUST be self-contained: every `$ref` MUST resolve inside the published schema (bundled into `$defs`), and MUST be equivalent to the schema files in `schemas/tools/`.

**BP-TOOL-004.** Every `tools/call` result MUST carry `structuredContent` that conforms to the tool's output schema, and a `content` array whose first block is a `text` block holding the JSON serialisation of `structuredContent`. Clients that pass only `content` to the model therefore still pass the labels and provenance.

**BP-TOOL-005.** A tool execution error MUST be returned as a result with `isError: true` and a `structuredContent` that conforms to `schemas/error.schema.json`, with the same text block rule as `BP-TOOL-004`. Malformed JSON-RPC, a missing required `_meta` field and an unknown tool name are protocol errors and follow MCP 2026-07-28 (JSON-RPC error `-32602`).

**BP-TOOL-006.** Arguments that do not conform to the input schema, including any property the schema does not define, MUST be rejected with `invalid_input`. In particular, a client cannot supply a writer, agent, approver, timestamp, status, scope or `agent_written` value.

**BP-TOOL-007.** The server MUST check a call in this order and return the first error found:

1. Validation of the arguments on their own, without consulting stored state: `invalid_input`.
2. For each item or scope the call references: whether it exists, is not erased, is visible to the caller, and the caller may perform this action on it. If any of these fails: `not_found`.
3. Whether the item's state allows the action: `invalid_state`.

The server MUST NOT return `invalid_state`, or any other error or message that depends on stored state, for an item or scope that fails step 2.

**BP-TOOL-008.** (BP-AUTHZ-032.) For an item or scope id that does not exist, has been erased, is not visible to the caller, or that the caller may not act on, the server MUST return the same result: the `not_found` code with the same `message`. Two such results MUST be identical except for the JSON-RPC `id`.

**BP-TOOL-009.** When the server cannot complete an access decision the call needs (`BP-CORE-007`), it MUST return `unavailable` and no item data.

**BP-TOOL-010.** Failures at the OAuth layer follow MCP 2026-07-28 authorization: HTTP 401 for a missing, invalid or expired token, HTTP 403 with `insufficient_scope` for a token lacking an OAuth scope the tool needs. A 403 MUST depend only on the token, never on which item or scope the call names.

**BP-TOOL-011.** Paginated tools (`brain_search`, `brain_list_scopes`, `brain_list_pending`) return at most `limit` entries (default 10, maximum 50) and a `next_cursor` when more are available. Cursor rules are in `BP-RET-008`.

### Error codes

| Code | Meaning |
|---|---|
| `invalid_input` | Arguments fail the input schema, a size limit, an unknown label name, or a rule that depends only on the arguments |
| `not_found` | The item or scope does not exist, is erased, is not visible to the caller, or the caller may not act on it. Deliberately one code (`BP-TOOL-008`) |
| `invalid_state` | The caller may act on the item, but not in its current state |
| `unavailable` | An access decision or a dependency it needs failed; the server failed closed |

Servers SHOULD use these fixed messages so that `BP-TOOL-008` holds trivially: `not_found`: "No item with this id is available to you."; `unavailable`: "The brain cannot check access right now. Try again later."

## Tools

### brain_remember

Writes a new item version. Without `target_scope_id` it is `private` (T1). With `target_scope_id` it is `pending`, proposed to that scope (T2).

Input: `title`, `content` (required); `target_scope_id`, `label`, `sources` (optional). Output: `{ "item": WireItem }`.

**BP-TOOL-101.** The server MUST set the writer and agent from the access token (`BP-CORE-003`), `created_at` to the time of the write, and `agent_written` per `BP-ITEM-040`.

**BP-TOOL-102.** `target_scope_id` MUST name a group or org scope the caller is a member of and may propose to (BP-AUTHZ-003, and the agent grant per `spec/security/`). Otherwise the server MUST return `not_found`, whether or not the scope exists.

**BP-TOOL-103.** Every item citation in `sources` MUST name a version visible to the caller at the time of the write. Otherwise the server MUST reject the whole write with `not_found` (BP-AUTHZ-034). External citations follow `BP-PROV-006`.

Request:

<!-- include: brain_remember.request.json -->
```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "method": "tools/call",
  "params": {
    "name": "brain_remember",
    "arguments": {
      "title": "Trade fair leads go to the events queue",
      "content": "Leads captured at trade fairs are entered in the events queue within two working days, not assigned to account owners directly.",
      "target_scope_id": "scp_sales_emea",
      "label": "internal",
      "sources": [
        {
          "type": "item",
          "item_id": "itm_01JDA1F6H8J3K5L7M9N2P4Q6RS"
        }
      ]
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

Response:

<!-- include: brain_remember.response.json -->
```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "result": {
    "resultType": "complete",
    "content": [
      {
        "type": "text",
        "text": "{\"item\":{\"id\":\"itm_01JDQ3V8K2M9X7T4R6P5N0B1CZ\",\"org_id\":\"org_7f3k2m\",\"version\":1,\"status\":\"pending\",\"scope\":{\"id\":\"scp_u_d4n4l33\",\"type\":\"private\",\"name\":\"Private (Dana Lee)\"},\"target_scope\":{\"id\":\"scp_sales_emea\",\"type\":\"group\",\"name\":\"Sales EMEA\"},\"title\":\"Trade fair leads go to the events queue\",\"content\":\"Leads captured at trade fairs are entered in the events queue within two working days, not assigned to account owners directly.\",\"label\":{\"name\":\"internal\",\"rank\":1},\"agent_written\":true,\"trust_level\":\"unreviewed\",\"provenance\":{\"writer\":{\"id\":\"usr_d4n4l33\",\"type\":\"user\",\"display_name\":\"Dana Lee\"},\"agent\":{\"client_id\":\"https://chat.example.com/oauth/client-metadata.json\",\"name\":\"Example Chat\",\"assurance\":\"A2\"},\"created_at\":\"2026-11-28T10:15:00Z\",\"sources\":[{\"type\":\"item\",\"item_id\":\"itm_01JDA1F6H8J3K5L7M9N2P4Q6RS\"}]}}}"
      }
    ],
    "structuredContent": {
      "item": {
        "id": "itm_01JDQ3V8K2M9X7T4R6P5N0B1CZ",
        "org_id": "org_7f3k2m",
        "version": 1,
        "status": "pending",
        "scope": {
          "id": "scp_u_d4n4l33",
          "type": "private",
          "name": "Private (Dana Lee)"
        },
        "target_scope": {
          "id": "scp_sales_emea",
          "type": "group",
          "name": "Sales EMEA"
        },
        "title": "Trade fair leads go to the events queue",
        "content": "Leads captured at trade fairs are entered in the events queue within two working days, not assigned to account owners directly.",
        "label": {
          "name": "internal",
          "rank": 1
        },
        "agent_written": true,
        "trust_level": "unreviewed",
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
          "created_at": "2026-11-28T10:15:00Z",
          "sources": [
            {
              "type": "item",
              "item_id": "itm_01JDA1F6H8J3K5L7M9N2P4Q6RS"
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

Errors: `invalid_input` (schema, sizes, unknown label), `not_found` (target scope or cited item not available), `unavailable`.

### brain_search

Searches the knowledge the caller may see. Retrieval rules are in `spec/retrieval.md`.

Input: `query` (required); `scope_ids`, `limit`, `cursor` (optional). Output: `{ "results": [WireItem], "next_cursor"?: string }`, ordered by relevance.

**BP-TOOL-201.** Results MUST follow `BP-RET-001` to `BP-RET-010`.

**BP-TOOL-202.** Ids in `scope_ids` that do not exist or that name a scope the caller cannot see MUST be ignored, and the result MUST be the same as if they had not been given. `brain_search` never returns `not_found` for a scope id.

Request:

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

Response:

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

Errors: `invalid_input` (schema, foreign or malformed cursor), `unavailable`.

### brain_get

Reads one item version in any wire state the caller may see, including `superseded` versions and, for writers and stewards of the target scope, `pending` ones.

Input: `item_id`. Output: `{ "item": WireItem }`.

**BP-TOOL-301.** The server MUST return the version if it is visible to the caller, and `not_found` otherwise.

Request:

<!-- include: brain_get.request.json -->
```json
{
  "jsonrpc": "2.0",
  "id": 3,
  "method": "tools/call",
  "params": {
    "name": "brain_get",
    "arguments": {
      "item_id": "itm_01JDA1F6H8J3K5L7M9N2P4Q6RS"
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

Response:

<!-- include: brain_get.response.json -->
```json
{
  "jsonrpc": "2.0",
  "id": 3,
  "result": {
    "resultType": "complete",
    "content": [
      {
        "type": "text",
        "text": "{\"item\":{\"id\":\"itm_01JDA1F6H8J3K5L7M9N2P4Q6RS\",\"org_id\":\"org_7f3k2m\",\"version\":1,\"status\":\"published\",\"scope\":{\"id\":\"scp_sales_emea\",\"type\":\"group\",\"name\":\"Sales EMEA\"},\"title\":\"EMEA discount approval threshold\",\"content\":\"Discounts above 15% on EMEA deals need sign-off from the regional sales lead before the quote is sent.\",\"label\":{\"name\":\"internal\",\"rank\":1},\"agent_written\":true,\"trust_level\":\"reviewed\",\"provenance\":{\"writer\":{\"id\":\"usr_d4n4l33\",\"type\":\"user\",\"display_name\":\"Dana Lee\"},\"agent\":{\"client_id\":\"https://chat.example.com/oauth/client-metadata.json\",\"name\":\"Example Chat\",\"assurance\":\"A2\"},\"created_at\":\"2026-11-20T09:02:11Z\",\"approver\":{\"id\":\"usr_pr1y4n4\",\"type\":\"user\",\"display_name\":\"Priya Nair\"},\"approved_at\":\"2026-11-20T11:40:03Z\",\"sources\":[{\"type\":\"external\",\"uri\":\"https://docs.example.com/policies/emea-pricing\",\"title\":\"EMEA pricing policy\",\"accessed_at\":\"2026-11-20T08:55:00Z\"}]}}}"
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

Error example: the same response is returned whether `itm_01JDZZZ...` does not exist, was erased, or is in a scope the caller cannot see.

<!-- include: brain_get.not-found.request.json -->
```json
{
  "jsonrpc": "2.0",
  "id": 10,
  "method": "tools/call",
  "params": {
    "name": "brain_get",
    "arguments": {
      "item_id": "itm_01JDZZZZZZZZZZZZZZZZZZZZZZ"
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

<!-- include: brain_get.not-found.response.json -->
```json
{
  "jsonrpc": "2.0",
  "id": 10,
  "result": {
    "resultType": "complete",
    "content": [
      {
        "type": "text",
        "text": "{\"error\":{\"code\":\"not_found\",\"message\":\"No item with this id is available to you.\"}}"
      }
    ],
    "structuredContent": {
      "error": {
        "code": "not_found",
        "message": "No item with this id is available to you."
      }
    },
    "isError": true,
    "_meta": {
      "io.modelcontextprotocol/serverInfo": {
        "name": "brainprotocol-reference",
        "version": "0.1.0"
      }
    }
  }
}
```

Errors: `invalid_input`, `not_found`, `unavailable`.

### brain_list_scopes

Lists the scopes the caller has a relation to, so an agent can find a `target_scope_id`. **Provisional** (OI-10): this tool is an addition to the starting tool list in the scope document.

Input: `limit`, `cursor` (optional). Output: `{ "scopes": [{ "scope", "relations", "can_propose" }], "next_cursor"? }`.

**BP-TOOL-401.** The server MUST list exactly the scopes BP-AUTHZ-035 allows: those the human is a member of and the agent may read (including the caller's own private scope), with `relations` including `steward` where the human also stewards the scope and `can_propose` true when the caller may propose to that scope (`spec/security/`). The private scope always has `can_propose: false`, because private items are written, not proposed. The server MUST NOT list scopes the caller has no relation to, and MUST NOT return members or stewards of any scope.

Request:

<!-- include: brain_list_scopes.request.json -->
```json
{
  "jsonrpc": "2.0",
  "id": 4,
  "method": "tools/call",
  "params": {
    "name": "brain_list_scopes",
    "arguments": {},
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

Response:

<!-- include: brain_list_scopes.response.json -->
```json
{
  "jsonrpc": "2.0",
  "id": 4,
  "result": {
    "resultType": "complete",
    "content": [
      {
        "type": "text",
        "text": "{\"scopes\":[{\"scope\":{\"id\":\"scp_u_d4n4l33\",\"type\":\"private\",\"name\":\"Private (Dana Lee)\"},\"relations\":[\"member\"],\"can_propose\":false},{\"scope\":{\"id\":\"scp_sales_emea\",\"type\":\"group\",\"name\":\"Sales EMEA\"},\"relations\":[\"member\"],\"can_propose\":true},{\"scope\":{\"id\":\"scp_org\",\"type\":\"org\",\"name\":\"Whole company\"},\"relations\":[\"member\"],\"can_propose\":true}]}"
      }
    ],
    "structuredContent": {
      "scopes": [
        {
          "scope": {
            "id": "scp_u_d4n4l33",
            "type": "private",
            "name": "Private (Dana Lee)"
          },
          "relations": [
            "member"
          ],
          "can_propose": false
        },
        {
          "scope": {
            "id": "scp_sales_emea",
            "type": "group",
            "name": "Sales EMEA"
          },
          "relations": [
            "member"
          ],
          "can_propose": true
        },
        {
          "scope": {
            "id": "scp_org",
            "type": "org",
            "name": "Whole company"
          },
          "relations": [
            "member"
          ],
          "can_propose": true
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

Errors: `invalid_input`, `unavailable`.

### brain_list_pending

Lists `pending` versions the caller wrote (`relation: "writer"`) or whose target scope the caller stewards (`relation: "steward"`). Without `relation` it lists both, oldest first.

Input: `relation`, `scope_id`, `limit`, `cursor` (optional). Output: `{ "items": [{ "item", "relation" }], "next_cursor"? }`.

**BP-TOOL-501.** The server MUST list exactly the `pending` versions that are visible to the caller in the requested relation. A `scope_id` the caller cannot see MUST give the same empty result as a scope with no pending items.

**BP-TOOL-502.** A version the caller both wrote and stewards MUST be listed once, with `relation: "writer"`.

Request (Priya, steward of Sales EMEA):

<!-- include: brain_list_pending.request.json -->
```json
{
  "jsonrpc": "2.0",
  "id": 5,
  "method": "tools/call",
  "params": {
    "name": "brain_list_pending",
    "arguments": {
      "relation": "steward"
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

Response:

<!-- include: brain_list_pending.response.json -->
```json
{
  "jsonrpc": "2.0",
  "id": 5,
  "result": {
    "resultType": "complete",
    "content": [
      {
        "type": "text",
        "text": "{\"items\":[{\"item\":{\"id\":\"itm_01JDQ3V8K2M9X7T4R6P5N0B1CZ\",\"org_id\":\"org_7f3k2m\",\"version\":1,\"status\":\"pending\",\"scope\":{\"id\":\"scp_u_d4n4l33\",\"type\":\"private\",\"name\":\"Private (Dana Lee)\"},\"target_scope\":{\"id\":\"scp_sales_emea\",\"type\":\"group\",\"name\":\"Sales EMEA\"},\"title\":\"Trade fair leads go to the events queue\",\"content\":\"Leads captured at trade fairs are entered in the events queue within two working days, not assigned to account owners directly.\",\"label\":{\"name\":\"internal\",\"rank\":1},\"agent_written\":true,\"trust_level\":\"unreviewed\",\"provenance\":{\"writer\":{\"id\":\"usr_d4n4l33\",\"type\":\"user\",\"display_name\":\"Dana Lee\"},\"agent\":{\"client_id\":\"https://chat.example.com/oauth/client-metadata.json\",\"name\":\"Example Chat\",\"assurance\":\"A2\"},\"created_at\":\"2026-11-28T10:15:00Z\",\"sources\":[{\"type\":\"item\",\"item_id\":\"itm_01JDA1F6H8J3K5L7M9N2P4Q6RS\"}]}},\"relation\":\"steward\"}]}"
      }
    ],
    "structuredContent": {
      "items": [
        {
          "item": {
            "id": "itm_01JDQ3V8K2M9X7T4R6P5N0B1CZ",
            "org_id": "org_7f3k2m",
            "version": 1,
            "status": "pending",
            "scope": {
              "id": "scp_u_d4n4l33",
              "type": "private",
              "name": "Private (Dana Lee)"
            },
            "target_scope": {
              "id": "scp_sales_emea",
              "type": "group",
              "name": "Sales EMEA"
            },
            "title": "Trade fair leads go to the events queue",
            "content": "Leads captured at trade fairs are entered in the events queue within two working days, not assigned to account owners directly.",
            "label": {
              "name": "internal",
              "rank": 1
            },
            "agent_written": true,
            "trust_level": "unreviewed",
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
              "created_at": "2026-11-28T10:15:00Z",
              "sources": [
                {
                  "type": "item",
                  "item_id": "itm_01JDA1F6H8J3K5L7M9N2P4Q6RS"
                }
              ]
            }
          },
          "relation": "steward"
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

Errors: `invalid_input`, `unavailable`.

### brain_approve

Returns a confirmation link for a `pending` version. **It does not approve.** The steward approves by opening the link in a browser, signing in and confirming (`BP-WRT-010`).

Input: `item_id`. Output: `{ "item_id", "status": "pending", "confirmation_url", "expires_at", "message" }`.

**BP-TOOL-601.** The caller's human MUST be a steward of the version's target scope, and the caller's agent MUST be allowed to act for stewards (`spec/security/`). Otherwise the server MUST return `not_found`.

**BP-TOOL-602.** The version MUST be `pending`; otherwise `invalid_state`. The server MUST return a confirmation link that meets `BP-WRT-025` to `BP-WRT-027` and MUST NOT change the version (`BP-WRT-011`). Calling the tool again for the same version MAY return the same link while it is valid.

**BP-TOOL-603.** The `message` MUST state that the item is not yet approved and that the steward must open the link and confirm.

Request:

<!-- include: brain_approve.request.json -->
```json
{
  "jsonrpc": "2.0",
  "id": 6,
  "method": "tools/call",
  "params": {
    "name": "brain_approve",
    "arguments": {
      "item_id": "itm_01JDQ3V8K2M9X7T4R6P5N0B1CZ"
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

Response:

<!-- include: brain_approve.response.json -->
```json
{
  "jsonrpc": "2.0",
  "id": 6,
  "result": {
    "resultType": "complete",
    "content": [
      {
        "type": "text",
        "text": "{\"item_id\":\"itm_01JDQ3V8K2M9X7T4R6P5N0B1CZ\",\"status\":\"pending\",\"confirmation_url\":\"https://brain.example.com/confirm/c_9Qx2LmT4vR8sKp1Z\",\"expires_at\":\"2026-11-29T10:20:00Z\",\"message\":\"Not yet approved. Open the link in your browser, sign in, review the item and confirm. The item stays pending until you do.\"}"
      }
    ],
    "structuredContent": {
      "item_id": "itm_01JDQ3V8K2M9X7T4R6P5N0B1CZ",
      "status": "pending",
      "confirmation_url": "https://brain.example.com/confirm/c_9Qx2LmT4vR8sKp1Z",
      "expires_at": "2026-11-29T10:20:00Z",
      "message": "Not yet approved. Open the link in your browser, sign in, review the item and confirm. The item stays pending until you do."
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

Errors: `invalid_input`, `not_found`, `invalid_state`, `unavailable`.

### brain_reject

Rejects a `pending` version as steward of its target scope (T4). Rejection may go through an agent because it only narrows visibility (BP-SEC-032).

Input: `item_id`, `reason` (optional). Output: `{ "item": WireItem }`, the version as the steward still sees it after rejection.

**BP-TOOL-701.** The caller's human MUST be a steward of the target scope (else `not_found`) and the version MUST be `pending` (else `invalid_state`). The server MUST apply `BP-WRT-040`.

**BP-TOOL-702.** The returned item is the version as it was at the moment of rejection, now in `private` state. After the call the version is no longer visible to the steward: later calls by the steward for this id return `not_found`.

Request:

<!-- include: brain_reject.request.json -->
```json
{
  "jsonrpc": "2.0",
  "id": 7,
  "method": "tools/call",
  "params": {
    "name": "brain_reject",
    "arguments": {
      "item_id": "itm_01JDQ3V8K2M9X7T4R6P5N0B1CZ",
      "reason": "Covered by the existing events playbook."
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

Response:

<!-- include: brain_reject.response.json -->
```json
{
  "jsonrpc": "2.0",
  "id": 7,
  "result": {
    "resultType": "complete",
    "content": [
      {
        "type": "text",
        "text": "{\"item\":{\"id\":\"itm_01JDQ3V8K2M9X7T4R6P5N0B1CZ\",\"org_id\":\"org_7f3k2m\",\"version\":1,\"status\":\"private\",\"scope\":{\"id\":\"scp_u_d4n4l33\",\"type\":\"private\",\"name\":\"Private (Dana Lee)\"},\"title\":\"Trade fair leads go to the events queue\",\"content\":\"Leads captured at trade fairs are entered in the events queue within two working days, not assigned to account owners directly.\",\"label\":{\"name\":\"internal\",\"rank\":1},\"agent_written\":true,\"trust_level\":\"unreviewed\",\"provenance\":{\"writer\":{\"id\":\"usr_d4n4l33\",\"type\":\"user\",\"display_name\":\"Dana Lee\"},\"agent\":{\"client_id\":\"https://chat.example.com/oauth/client-metadata.json\",\"name\":\"Example Chat\",\"assurance\":\"A2\"},\"created_at\":\"2026-11-28T10:15:00Z\",\"sources\":[{\"type\":\"item\",\"item_id\":\"itm_01JDA1F6H8J3K5L7M9N2P4Q6RS\"}]}}}"
      }
    ],
    "structuredContent": {
      "item": {
        "id": "itm_01JDQ3V8K2M9X7T4R6P5N0B1CZ",
        "org_id": "org_7f3k2m",
        "version": 1,
        "status": "private",
        "scope": {
          "id": "scp_u_d4n4l33",
          "type": "private",
          "name": "Private (Dana Lee)"
        },
        "title": "Trade fair leads go to the events queue",
        "content": "Leads captured at trade fairs are entered in the events queue within two working days, not assigned to account owners directly.",
        "label": {
          "name": "internal",
          "rank": 1
        },
        "agent_written": true,
        "trust_level": "unreviewed",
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
          "created_at": "2026-11-28T10:15:00Z",
          "sources": [
            {
              "type": "item",
              "item_id": "itm_01JDA1F6H8J3K5L7M9N2P4Q6RS"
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

Errors: `invalid_input`, `not_found`, `invalid_state`, `unavailable`.

### brain_supersede

Writes a corrected version of an existing one. The new version follows the write flow; the predecessor stays as it is until the new version is published (`BP-WRT-030` to `BP-WRT-033`).

Input: `item_id`, `title`, `content` (required); `label`, `sources`, `target_scope_id` (optional). Output: `{ "item": WireItem, "predecessor_id" }`.

**BP-TOOL-801.** The caller MUST be allowed to supersede the version under `BP-WRT-033` (else `not_found`), and the version MUST be `published` or `private` (else `invalid_state`). `target_scope_id` is accepted only for a `private` predecessor; for a `published` one it is `invalid_input` under `BP-WRT-030`, checked after step 2 of `BP-TOOL-007`.

**BP-TOOL-802.** The new version MUST set `supersedes` to `item_id`. `BP-TOOL-101` to `BP-TOOL-103` apply to it as to `brain_remember`.

Request:

<!-- include: brain_supersede.request.json -->
```json
{
  "jsonrpc": "2.0",
  "id": 8,
  "method": "tools/call",
  "params": {
    "name": "brain_supersede",
    "arguments": {
      "item_id": "itm_01JDA1F6H8J3K5L7M9N2P4Q6RS",
      "title": "EMEA discount approval threshold",
      "content": "Discounts above 12% on EMEA deals need sign-off from the regional sales lead before the quote is sent.",
      "label": "internal",
      "sources": [
        {
          "type": "item",
          "item_id": "itm_01JDA1F6H8J3K5L7M9N2P4Q6RS"
        },
        {
          "type": "external",
          "uri": "https://docs.example.com/policies/emea-pricing",
          "title": "EMEA pricing policy",
          "accessed_at": "2026-11-28T10:28:00Z"
        }
      ]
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

Response:

<!-- include: brain_supersede.response.json -->
```json
{
  "jsonrpc": "2.0",
  "id": 8,
  "result": {
    "resultType": "complete",
    "content": [
      {
        "type": "text",
        "text": "{\"item\":{\"id\":\"itm_01JDQ4W2X5Y8Z1A3B6C9D2E5FG\",\"org_id\":\"org_7f3k2m\",\"version\":2,\"supersedes\":\"itm_01JDA1F6H8J3K5L7M9N2P4Q6RS\",\"status\":\"pending\",\"scope\":{\"id\":\"scp_u_d4n4l33\",\"type\":\"private\",\"name\":\"Private (Dana Lee)\"},\"target_scope\":{\"id\":\"scp_sales_emea\",\"type\":\"group\",\"name\":\"Sales EMEA\"},\"title\":\"EMEA discount approval threshold\",\"content\":\"Discounts above 12% on EMEA deals need sign-off from the regional sales lead before the quote is sent.\",\"label\":{\"name\":\"internal\",\"rank\":1},\"agent_written\":true,\"trust_level\":\"unreviewed\",\"provenance\":{\"writer\":{\"id\":\"usr_d4n4l33\",\"type\":\"user\",\"display_name\":\"Dana Lee\"},\"agent\":{\"client_id\":\"https://chat.example.com/oauth/client-metadata.json\",\"name\":\"Example Chat\",\"assurance\":\"A2\"},\"created_at\":\"2026-11-28T10:30:00Z\",\"sources\":[{\"type\":\"item\",\"item_id\":\"itm_01JDA1F6H8J3K5L7M9N2P4Q6RS\"},{\"type\":\"external\",\"uri\":\"https://docs.example.com/policies/emea-pricing\",\"title\":\"EMEA pricing policy\",\"accessed_at\":\"2026-11-28T10:28:00Z\"}]}},\"predecessor_id\":\"itm_01JDA1F6H8J3K5L7M9N2P4Q6RS\"}"
      }
    ],
    "structuredContent": {
      "item": {
        "id": "itm_01JDQ4W2X5Y8Z1A3B6C9D2E5FG",
        "org_id": "org_7f3k2m",
        "version": 2,
        "supersedes": "itm_01JDA1F6H8J3K5L7M9N2P4Q6RS",
        "status": "pending",
        "scope": {
          "id": "scp_u_d4n4l33",
          "type": "private",
          "name": "Private (Dana Lee)"
        },
        "target_scope": {
          "id": "scp_sales_emea",
          "type": "group",
          "name": "Sales EMEA"
        },
        "title": "EMEA discount approval threshold",
        "content": "Discounts above 12% on EMEA deals need sign-off from the regional sales lead before the quote is sent.",
        "label": {
          "name": "internal",
          "rank": 1
        },
        "agent_written": true,
        "trust_level": "unreviewed",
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
          "created_at": "2026-11-28T10:30:00Z",
          "sources": [
            {
              "type": "item",
              "item_id": "itm_01JDA1F6H8J3K5L7M9N2P4Q6RS"
            },
            {
              "type": "external",
              "uri": "https://docs.example.com/policies/emea-pricing",
              "title": "EMEA pricing policy",
              "accessed_at": "2026-11-28T10:28:00Z"
            }
          ]
        }
      },
      "predecessor_id": "itm_01JDA1F6H8J3K5L7M9N2P4Q6RS"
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

Errors: `invalid_input`, `not_found`, `invalid_state`, `unavailable`.

### brain_delete

Deletes an item version. The writer's own `private` or `pending` versions are erased at once (T7). A `published` or `superseded` shared version is erased only after a steward of its scope confirms on the approval page (T8). Erasure semantics are in `spec/erasure.md`.

Input: `item_id`, `reason` (optional). Output: `{ "item_id", "outcome": "erased" | "confirmation_required", "confirmation_url"?, "expires_at"?, "message"? }`.

**BP-TOOL-901.** For a `private` or `pending` version, only its writer may delete it (else `not_found`); the server MUST erase it before returning `outcome: "erased"`.

**BP-TOOL-902.** (BP-SEC-040.) For a `published` or `superseded` version, only a steward of its scope may request deletion (else `not_found`). The server MUST NOT erase it on the tool call; it MUST return `outcome: "confirmation_required"` with a confirmation link that meets `BP-WRT-025` to `BP-WRT-027`. The approval page rules `BP-WRT-020` to `BP-WRT-023` apply to the delete confirmation.

Request (writer deleting her own pending version):

<!-- include: brain_delete.request.json -->
```json
{
  "jsonrpc": "2.0",
  "id": 9,
  "method": "tools/call",
  "params": {
    "name": "brain_delete",
    "arguments": {
      "item_id": "itm_01JDQ4W2X5Y8Z1A3B6C9D2E5FG",
      "reason": "Wrote it against the wrong policy."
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

Response:

<!-- include: brain_delete.response.json -->
```json
{
  "jsonrpc": "2.0",
  "id": 9,
  "result": {
    "resultType": "complete",
    "content": [
      {
        "type": "text",
        "text": "{\"item_id\":\"itm_01JDQ4W2X5Y8Z1A3B6C9D2E5FG\",\"outcome\":\"erased\"}"
      }
    ],
    "structuredContent": {
      "item_id": "itm_01JDQ4W2X5Y8Z1A3B6C9D2E5FG",
      "outcome": "erased"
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

Request (steward deleting a published version):

<!-- include: brain_delete.shared.request.json -->
```json
{
  "jsonrpc": "2.0",
  "id": 11,
  "method": "tools/call",
  "params": {
    "name": "brain_delete",
    "arguments": {
      "item_id": "itm_01JDA1F6H8J3K5L7M9N2P4Q6RS",
      "reason": "Policy withdrawn."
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

Response:

<!-- include: brain_delete.shared.response.json -->
```json
{
  "jsonrpc": "2.0",
  "id": 11,
  "result": {
    "resultType": "complete",
    "content": [
      {
        "type": "text",
        "text": "{\"item_id\":\"itm_01JDA1F6H8J3K5L7M9N2P4Q6RS\",\"outcome\":\"confirmation_required\",\"confirmation_url\":\"https://brain.example.com/confirm/c_4Hn8QwE2tY6uIo0P\",\"expires_at\":\"2026-11-29T10:40:00Z\",\"message\":\"Not yet deleted. Open the link in your browser, sign in and confirm the deletion.\"}"
      }
    ],
    "structuredContent": {
      "item_id": "itm_01JDA1F6H8J3K5L7M9N2P4Q6RS",
      "outcome": "confirmation_required",
      "confirmation_url": "https://brain.example.com/confirm/c_4Hn8QwE2tY6uIo0P",
      "expires_at": "2026-11-29T10:40:00Z",
      "message": "Not yet deleted. Open the link in your browser, sign in and confirm the deletion."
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

Errors: `invalid_input`, `not_found`, `unavailable`.

## Security considerations

- **Uniform `not_found`.** The check order (`BP-TOOL-007`) and the identical result (`BP-TOOL-008`) mean that probing ids teaches a caller nothing. Implementers must take care that error messages, `invalid_state` and validation that looks at stored data never run before the visibility check.
- **Timing.** Response time may still differ between a missing and a hidden item. Timing side channels are a known limit of version 0.1 and are listed in `spec/security/`.
- **No forged provenance.** Clients cannot set provenance fields (`BP-TOOL-006`). The only provenance a client contributes is `sources`, and item citations are checked for visibility (`BP-TOOL-103`).
- **Tool annotations are hints.** MCP 2026-07-28 says clients must treat them as untrusted. Nothing in this protocol depends on a client honouring `destructiveHint`; the confirmation step for approval and shared deletion is enforced by the server.
- **Model-facing text.** Item content in results is written by other people and their agents. Clients should present it to the model as quoted data.
- For review by the security model owner: `BP-TOOL-006` to `BP-TOOL-010`, `BP-TOOL-102`, `BP-TOOL-103`, `BP-TOOL-401`, `BP-TOOL-501`, `BP-TOOL-601`, `BP-TOOL-701`, `BP-TOOL-801`, `BP-TOOL-901`, `BP-TOOL-902`.
