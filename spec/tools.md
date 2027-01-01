# Plain MCP tool layer

Requirement prefix: `REQ-TOOL-`. Schemas: `schemas/tools/<tool>.input.schema.json` and `schemas/tools/<tool>.output.schema.json`, error shape `schemas/error.schema.json`.

## Purpose

Defines the eleven MCP tools every Witan server offers. They work with any MCP 2026-07-28 client over remote MCP with OAuth, with no client changes: stock commercial clients and custom agents all see the same tools. Clients that also negotiate the extension get the same tools with richer results (`spec/layers.md`).

| Tool | Does |
|---|---|
| `brain_remember` | Write a new item, private or proposed to a scope |
| `brain_propose` | Propose one of the caller's private items to a scope |
| `brain_withdraw` | Withdraw one of the caller's pending proposals; the item stays private |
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

**REQ-TOOL-001.** The server MUST offer exactly the eleven tools listed above, with these names, with the input and output schemas in `schemas/tools/`, and with the annotations in the table below.

| Tool | `readOnlyHint` | `destructiveHint` | `idempotentHint` | `openWorldHint` |
|---|---|---|---|---|
| `brain_remember` | false | false | false | false |
| `brain_propose` | false | false | true | false |
| `brain_withdraw` | false | false | true | false |
| `brain_search` | true | | | false |
| `brain_get` | true | | | false |
| `brain_list_scopes` | true | | | false |
| `brain_list_pending` | true | | | false |
| `brain_approve` | false | false | true | false |
| `brain_reject` | false | true | false | false |
| `brain_supersede` | false | false | false | false |
| `brain_delete` | false | true | false | false |

**REQ-TOOL-002.** `tools/list` MUST return the same tools, in the same order, to every caller. The tool list does not depend on the caller's roles, so it reveals nothing about them, and the server MAY mark it `cacheScope: "public"`.

**REQ-TOOL-003.** The `inputSchema` and `outputSchema` published in `tools/list` MUST be self-contained: every `$ref` MUST resolve inside the published schema (bundled into `$defs`), and MUST be equivalent to the schema files in `schemas/tools/`.

**REQ-TOOL-004.** Every `tools/call` result MUST carry `structuredContent` that conforms to the tool's output schema, and a `content` array whose first block is a `text` block holding the JSON serialisation of `structuredContent`. Clients that pass only `content` to the model therefore still pass the labels and provenance.

**REQ-TOOL-005.** A tool execution error MUST be returned as a result with `isError: true` and a `structuredContent` that conforms to `schemas/error.schema.json`, with the same text block rule as `REQ-TOOL-004`. Malformed JSON-RPC, a missing required `_meta` field and an unknown tool name are protocol errors and follow MCP 2026-07-28 (JSON-RPC error `-32602`).

**REQ-TOOL-006.** Arguments that do not conform to the input schema, including any property the schema does not define, MUST be rejected with `invalid_input`. In particular, a client cannot supply a writer, agent, approver, timestamp, status, scope or `agent_written` value.

**REQ-TOOL-007.** The server MUST check a call in this order and return the first error found:

1. Validation of the arguments on their own, without consulting stored state: `invalid_input`.
2. For each item or scope the call references: whether it exists, is not erased, is visible to the caller, and the caller may perform this action on it. If any of these fails: `not_found`.
3. Whether the item's state allows the action: `invalid_state`.

The server MUST NOT return `invalid_state`, or any other error or message that depends on stored state, for an item or scope that fails step 2.

**REQ-TOOL-008.** (REQ-AUTHZ-032.) For an item or scope id that does not exist, has been erased, is not visible to the caller, or that the caller may not act on, the server MUST return the same result: the `not_found` code with the same `message`. Two such results MUST be identical except for the JSON-RPC `id`.

**REQ-TOOL-009.** When the server cannot complete an access decision the call needs (`REQ-CORE-007`), it MUST fail closed, and whether it returns `unavailable` MUST depend only on the request context, never on the item or scope ids the call names (REQ-AUTHZ-043). The server MUST establish that context (the token, the session, the human's group memberships, and the reachability of the decision point, the directory, the key provider (REQ-CRYPT-034), for `brain_search` the search index (REQ-CRYPT-012), and for a call that creates a version whether writes are paused after a restore (REQ-SEC-071)) before it looks up any named item or scope, and MUST return `unavailable` with no item data if that fails or writes are paused. A decision about a named item or scope that fails after that point MUST be treated as a deny and yield `not_found` (`REQ-RET-004`).

**REQ-TOOL-010.** Failures at the OAuth layer follow MCP 2026-07-28 authorization: HTTP 401 for a missing, invalid or expired token, HTTP 403 with `insufficient_scope` for a token lacking the OAuth scope that REQ-SEC-007 requires. That scope value is the fixed string `witan`, the same in every deployment (REQ-SEC-058); protected resource metadata lists it as `"scopes_supported": ["witan"]`, and a challenge carries `scope="witan"`. What a caller may do with a tool is decided server-side (`REQ-TOOL-012`), not by OAuth scopes. A 403 MUST depend only on the token, never on which item or scope the call names.

**REQ-TOOL-011.** Paginated tools (`brain_search`, `brain_list_scopes`, `brain_list_pending`) return at most `limit` entries (default 10, maximum 50) and a `next_cursor` when more are available. Cursor rules are in `REQ-RET-008`.

**REQ-TOOL-012.** For every tool call, the server MUST check that the human may perform the user action, and the agent holds the grant, that `spec/security/access-model.md` assigns to that tool (REQ-AUTHZ-015; tool-to-action table REQ-AUTHZ-042), on the scope of each item or scope the call names. The role conditions stated for each tool below apply in addition to that check, never instead of it. For a named item or scope a failed check is `not_found` (step 2 of `REQ-TOOL-007`); for searches and lists it limits what is returned.

**REQ-TOOL-013.** Once the access token of a `tools/call` request has been verified (REQ-SEC-001), a failure to establish the rest of the request context of `REQ-TOOL-009` (the session store, the directory, the agent registry, the decision point, the key provider and, for `brain_search`, the search index) MUST be returned as the `unavailable` tool execution error (`REQ-TOOL-005`), not as an HTTP error status. The server MAY answer with an HTTP 5xx status only when it cannot verify the token or parse the request at all, and that answer MUST NOT depend on the body of the request. A context that is established but no longer valid (a revoked session, a disabled user, a blocked agent) is answered with HTTP 401 (`REQ-TOOL-010`). Where the response of an older protocol version has already begun when this is found, the server can no longer change the HTTP status. It MUST then answer with the `unavailable` tool execution error and no item data.

**REQ-TOOL-014.** Rate limiting. MCP 2026-07-28 requires servers to rate limit tool invocations (tools, security considerations). The server MUST limit the rate of `tools/call` requests, under these rules:

1. Whether a call is limited MUST depend only on the request context (the human, the agent, the session and the org), the tool name, the time and the number of earlier calls in that context. It MUST NOT depend on the item or scope ids a call names, on its other arguments, or on the result of any call: every call the limit lets through counts the same, whatever its result. A call refused by the limit (item 2) MUST NOT count against any limit. The request context used for the limit MUST be the one established from a verified access token (REQ-SEC-001, `REQ-TOOL-013`); claims read from a token that has not been verified MUST NOT select or consume any context's limit. A request whose token is missing or does not verify MUST NOT count against any request context; the server SHOULD limit such requests separately, by network source. The server SHOULD key its limits on the human and the agent together. A limit shared by the whole org lets one user observe when others are busy; a server that has one MUST say so in the documentation of item 4. A server MAY also limit how many calls are in progress at the same time, for one human and for the whole server. Such a limit depends, besides the inputs above, only on the number of calls that were let through and are not yet answered, and never on what those calls name or return, except that a call which takes longer counts longer. One human MUST NOT be able to take every place of a limit that is shared by the whole server.
2. The server MUST answer a limited call with HTTP status 429 (RFC 6585 section 4) and a `Retry-After` header (RFC 9110 section 10.2.3). It MUST decide that a call is limited after the access token is verified, and before step 1 of `REQ-TOOL-007` and before it looks up any named item or scope.
3. The answer to a limited call MUST carry no item data and no JSON-RPC result, and MUST be the same whatever the call names, apart from `Retry-After` and other timing values. The `Retry-After` value MUST depend only on the inputs item 1 allows. For a limit on calls in progress, `Retry-After` MUST NOT depend on how many calls of others are in progress.
4. The server MUST document its limits, including that a refused call does not count against them. An admin MAY change them.
5. A server MAY let a call wait for its turn. The wait MUST have an upper bound, which the server documents, and a call that gets no turn within it MUST be answered with `unavailable`. After the wait, and before it reads any item for the call, the server MUST check again that the session is not revoked, that the human is enabled and that the agent is not blocked, and MUST decide what they may read from the facts at that time. If that check fails, REQ-TOOL-013 applies.
6. Deletes. Because an erase cannot be undone, the server MUST keep a limit of its own on `brain_delete`, besides its other limits: by default at most 10 calls an hour for one human through one agent, and at most 20 calls an hour for one human through all agents together. It counts calls, as item 1 states, so a call that returns only a confirmation link counts too, and a call that erases earlier drafts as well (`REQ-TOOL-901`) counts once. The approval page and the admin page are not bound by it.

### Error codes

| Code | Meaning |
|---|---|
| `invalid_input` | Arguments fail the input schema, a size limit, an unknown label name, or a rule that depends only on the arguments |
| `not_found` | The item or scope does not exist, is erased, is not visible to the caller, or the caller may not act on it. Deliberately one code (`REQ-TOOL-008`) |
| `invalid_state` | The caller may act on the item, but not in its current state |
| `unavailable` | An access decision or a dependency it needs failed, and the server failed closed; or, for a call that creates a version, writes are paused after a restore (REQ-SEC-071) |

Servers SHOULD use these fixed messages so that `REQ-TOOL-008` holds trivially: `not_found`: "No item or scope with this id is available to you."; `unavailable`: "The brain cannot check access right now. Try again later."

## Tools

### brain_remember

Writes a new item version. Without `target_scope_id` it is `private` (T1). With `target_scope_id` it is `pending`, proposed to that scope (T2).

Input: `title`, `content` (required); `target_scope_id`, `label`, `sources` (optional). Output: `{ "item": WireItem }`.

**REQ-TOOL-101.** The server MUST set the writer and agent from the access token (`REQ-CORE-003`), `created_at` to the time of the write, and `agent_written` per `REQ-ITEM-040`.

**REQ-TOOL-102.** `target_scope_id` MUST name a group or org scope the human is a member of and may propose to (REQ-AUTHZ-003, REQ-SEC-024), with the agent grant `REQ-TOOL-012` requires. Otherwise the server MUST return `not_found`, whether or not the scope exists.

**REQ-TOOL-103.** Every item citation in `sources` MUST name a version that is visible to the caller at the time of the write and is not a `pending` version written by someone else (a steward may read another writer's proposal for review, but cannot cite it before it is published). Otherwise the server MUST reject the whole write with `not_found` (REQ-AUTHZ-034). External citations follow `REQ-PROV-006`. The result of a write MUST NOT hold a text that suggests a source to name, or that says a source seems to be missing. The field `observed_sources` (`REQ-PROV-007`, `REQ-PROV-014`) is not such a text; it MUST stand there without a comment. Informative: the description of `sources` in the input schemas tells an agent what to name. Each named source counts in the source checks, so naming too many can make a version wait, or be withheld when one of them is removed.

**REQ-TOOL-104.** If the agent does not hold `write_private` on `private` (REQ-AUTHZ-042), the server MUST return `not_found`, the same result as `REQ-TOOL-008` gives, and MUST store nothing. The call names no item, so the result depends only on the request context. A successful call returns the new version even when the agent does not hold `read` on `private`, because the result holds only what the caller sent and what the server set; citations in it are filtered as for any read (`REQ-RET-007`).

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
      "target_scope_id": "scp_2d89jyapp79btcgaw8h2v5twdy",
      "label": "internal",
      "sources": [
        {
          "type": "item",
          "item_id": "itm_7t0tk3v9kf56wmq5q5d7d1d4rb"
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
        "text": "{\"item\":{\"id\":\"itm_bk94q3t07fg3msygcmzkfg1vh3\",\"org_id\":\"org_fsyfvym4aeexzp3yjhbd658vnf\",\"status\":\"pending\",\"scope\":{\"id\":\"scp_atk243d0wchc1k1g4czxz2yetq\",\"type\":\"private\",\"name\":\"Private\"},\"target_scope\":{\"id\":\"scp_2d89jyapp79btcgaw8h2v5twdy\",\"type\":\"group\",\"name\":\"Sales EMEA\"},\"title\":\"Trade fair leads go to the events queue\",\"content\":\"Leads captured at trade fairs are entered in the events queue within two working days, not assigned to account owners directly.\",\"label\":{\"name\":\"internal\",\"rank\":1},\"agent_written\":true,\"trust_level\":\"unreviewed\",\"provenance\":{\"writer\":{\"id\":\"usr_77myd823y1fgdh651n6391xnzs\",\"type\":\"user\",\"display_name\":\"Dana Lee\"},\"agent\":{\"client_id\":\"https://chat.example.com/oauth/client-metadata.json\",\"name\":\"Example Chat\",\"assurance\":\"A2\"},\"created_at\":\"2026-11-28T10:15:00Z\",\"sources\":[{\"type\":\"item\",\"item_id\":\"itm_7t0tk3v9kf56wmq5q5d7d1d4rb\"}]}}}"
      }
    ],
    "structuredContent": {
      "item": {
        "id": "itm_bk94q3t07fg3msygcmzkfg1vh3",
        "org_id": "org_fsyfvym4aeexzp3yjhbd658vnf",
        "status": "pending",
        "scope": {
          "id": "scp_atk243d0wchc1k1g4czxz2yetq",
          "type": "private",
          "name": "Private"
        },
        "target_scope": {
          "id": "scp_2d89jyapp79btcgaw8h2v5twdy",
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
            "id": "usr_77myd823y1fgdh651n6391xnzs",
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
              "item_id": "itm_7t0tk3v9kf56wmq5q5d7d1d4rb"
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

Errors: `invalid_input` (schema, sizes, unknown label), `not_found` (target scope or cited item not available, or the agent lacks `write_private`), `unavailable` (including while writes are paused after a restore, REQ-SEC-071).

### brain_propose

Proposes one of the caller's `private` versions to a group or org scope (T14). The same version, with the same id, becomes `pending` and waits for a steward of the target scope.

Input: `item_id`, `target_scope_id` (both required). Output: `{ "item": WireItem }`, the version now `pending`.

**REQ-TOOL-111.** The caller MUST be the writer of the version and the call MUST pass `REQ-TOOL-012` (else `not_found`); `target_scope_id` MUST meet `REQ-TOOL-102` (else `not_found`); the version MUST be `private` (else `invalid_state`). For a version whose predecessor is in a group or org scope, `target_scope_id` MUST be that scope (`REQ-WRT-030`, else `invalid_input`, checked after step 2 of `REQ-TOOL-007`). When that predecessor is `superseded`, `withheld` or `erased`, and both the person and the agent may read the scope it is in, the call MUST fail with `invalid_state`, checked last, and the version stays `private`; the answer MUST be the same for these three states. Its message SHOULD say that the item it corrects has been replaced or removed since, and that the newest version, if there is one, is the one to correct. When either may not read that scope, the server MUST NOT refuse for this reason and MUST NOT give a sign of it (REQ-AUTHZ-033). The server MUST apply `REQ-WRT-035`.

**REQ-TOOL-112.** The returned item MUST have the same `id` as `item_id`, status `pending`, and a `target_scope`.

Request:

<!-- include: brain_propose.request.json -->
```json
{
  "jsonrpc": "2.0",
  "id": 13,
  "method": "tools/call",
  "params": {
    "name": "brain_propose",
    "arguments": {
      "item_id": "itm_jv9q3bf699g44q0yr06rg8ys11",
      "target_scope_id": "scp_2d89jyapp79btcgaw8h2v5twdy"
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

<!-- include: brain_propose.response.json -->
```json
{
  "jsonrpc": "2.0",
  "id": 13,
  "result": {
    "resultType": "complete",
    "content": [
      {
        "type": "text",
        "text": "{\"item\":{\"id\":\"itm_jv9q3bf699g44q0yr06rg8ys11\",\"org_id\":\"org_fsyfvym4aeexzp3yjhbd658vnf\",\"status\":\"pending\",\"scope\":{\"id\":\"scp_atk243d0wchc1k1g4czxz2yetq\",\"type\":\"private\",\"name\":\"Private\"},\"title\":\"Renewal quotes reuse last year's discount\",\"content\":\"For EMEA renewals, start the quote from last year's agreed discount and adjust from there.\",\"agent_written\":true,\"trust_level\":\"unreviewed\",\"provenance\":{\"writer\":{\"id\":\"usr_77myd823y1fgdh651n6391xnzs\",\"type\":\"user\",\"display_name\":\"Dana Lee\"},\"agent\":{\"client_id\":\"https://chat.example.com/oauth/client-metadata.json\",\"name\":\"Example Chat\",\"assurance\":\"A2\"},\"created_at\":\"2026-11-27T16:05:00Z\",\"sources\":[]},\"target_scope\":{\"id\":\"scp_2d89jyapp79btcgaw8h2v5twdy\",\"type\":\"group\",\"name\":\"Sales EMEA\"}}}"
      }
    ],
    "structuredContent": {
      "item": {
        "id": "itm_jv9q3bf699g44q0yr06rg8ys11",
        "org_id": "org_fsyfvym4aeexzp3yjhbd658vnf",
        "status": "pending",
        "scope": {
          "id": "scp_atk243d0wchc1k1g4czxz2yetq",
          "type": "private",
          "name": "Private"
        },
        "title": "Renewal quotes reuse last year's discount",
        "content": "For EMEA renewals, start the quote from last year's agreed discount and adjust from there.",
        "agent_written": true,
        "trust_level": "unreviewed",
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
          "created_at": "2026-11-27T16:05:00Z",
          "sources": []
        },
        "target_scope": {
          "id": "scp_2d89jyapp79btcgaw8h2v5twdy",
          "type": "group",
          "name": "Sales EMEA"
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

Errors: `invalid_input`, `not_found`, `invalid_state`, `unavailable`.

### brain_withdraw

Withdraws one of the caller's `pending` versions (T15). The same version returns to `private` and the caller keeps it.

Input: `item_id`. Output: `{ "item": WireItem }`, the version now `private`.

**REQ-TOOL-121.** The caller MUST be the writer of the version and the call MUST pass `REQ-TOOL-012` (else `not_found`), and the version MUST be `pending` (else `invalid_state`). The server MUST apply `REQ-WRT-036` and return the version with the same `id`, status `private` and no `target_scope`. When the version's content fails to open, the server MUST still apply `REQ-WRT-036` and MUST answer `not_found`. The withdraw MUST apply only to the proposal that was open when the server checked the call. When that proposal is no longer open at the moment of the change, the server MUST change nothing and MUST return `invalid_state`, also when the version's content fails to open, unless the caller may no longer see the version (`not_found`).

Request:

<!-- include: brain_withdraw.request.json -->
```json
{
  "jsonrpc": "2.0",
  "id": 14,
  "method": "tools/call",
  "params": {
    "name": "brain_withdraw",
    "arguments": {
      "item_id": "itm_bk94q3t07fg3msygcmzkfg1vh3"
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

<!-- include: brain_withdraw.response.json -->
```json
{
  "jsonrpc": "2.0",
  "id": 14,
  "result": {
    "resultType": "complete",
    "content": [
      {
        "type": "text",
        "text": "{\"item\":{\"id\":\"itm_bk94q3t07fg3msygcmzkfg1vh3\",\"org_id\":\"org_fsyfvym4aeexzp3yjhbd658vnf\",\"status\":\"private\",\"scope\":{\"id\":\"scp_atk243d0wchc1k1g4czxz2yetq\",\"type\":\"private\",\"name\":\"Private\"},\"title\":\"Trade fair leads go to the events queue\",\"content\":\"Leads captured at trade fairs are entered in the events queue within two working days, not assigned to account owners directly.\",\"label\":{\"name\":\"internal\",\"rank\":1},\"agent_written\":true,\"trust_level\":\"unreviewed\",\"provenance\":{\"writer\":{\"id\":\"usr_77myd823y1fgdh651n6391xnzs\",\"type\":\"user\",\"display_name\":\"Dana Lee\"},\"agent\":{\"client_id\":\"https://chat.example.com/oauth/client-metadata.json\",\"name\":\"Example Chat\",\"assurance\":\"A2\"},\"created_at\":\"2026-11-28T10:15:00Z\",\"sources\":[{\"type\":\"item\",\"item_id\":\"itm_7t0tk3v9kf56wmq5q5d7d1d4rb\"}]}}}"
      }
    ],
    "structuredContent": {
      "item": {
        "id": "itm_bk94q3t07fg3msygcmzkfg1vh3",
        "org_id": "org_fsyfvym4aeexzp3yjhbd658vnf",
        "status": "private",
        "scope": {
          "id": "scp_atk243d0wchc1k1g4czxz2yetq",
          "type": "private",
          "name": "Private"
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
            "id": "usr_77myd823y1fgdh651n6391xnzs",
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
              "item_id": "itm_7t0tk3v9kf56wmq5q5d7d1d4rb"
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

Errors: `invalid_input`, `not_found`, `invalid_state`, `unavailable`.

### brain_search

Searches the knowledge the caller may see. Retrieval rules are in `spec/retrieval.md`.

Input: `query` (required); `scope_ids`, `limit`, `cursor` (optional). Output: `{ "results": [WireItem], "next_cursor"?: string }`, ordered by relevance.

**REQ-TOOL-201.** Results MUST follow `REQ-RET-001` to `REQ-RET-013`.

**REQ-TOOL-202.** When `scope_ids` is given, the server MUST search only the intersection of the scopes the caller may read (REQ-AUTHZ-020) with the given ids. An id that does not exist, or that names a scope the caller cannot see or may not read, contributes nothing to that intersection: the result MUST hold the same items as the result with that id replaced by a random unused id, with a `next_cursor` on the same pages. When the intersection is empty, including when `scope_ids` is an empty list, the result MUST be an empty `results` array with no `next_cursor`; it MUST NOT be the result of a search without `scope_ids`. `brain_search` never returns `not_found` for a scope id.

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

Errors: `invalid_input` (schema, foreign or malformed cursor), `unavailable`.

### brain_get

Reads one item version in any wire state the caller may see, including `superseded` versions and, for writers and stewards of the target scope, `pending` ones.

Input: `item_id`. Output: `{ "item": WireItem }`.

**REQ-TOOL-301.** The server MUST return the version if it is visible to the caller, and `not_found` otherwise.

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
      "item_id": "itm_7t0tk3v9kf56wmq5q5d7d1d4rb"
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
        "text": "{\"item\":{\"id\":\"itm_7t0tk3v9kf56wmq5q5d7d1d4rb\",\"org_id\":\"org_fsyfvym4aeexzp3yjhbd658vnf\",\"version\":1,\"status\":\"published\",\"scope\":{\"id\":\"scp_2d89jyapp79btcgaw8h2v5twdy\",\"type\":\"group\",\"name\":\"Sales EMEA\"},\"title\":\"EMEA discount approval threshold\",\"content\":\"Discounts above 15% on EMEA deals need sign-off from the regional sales lead before the quote is sent.\",\"label\":{\"name\":\"internal\",\"rank\":1},\"agent_written\":true,\"trust_level\":\"reviewed\",\"provenance\":{\"writer\":{\"id\":\"usr_77myd823y1fgdh651n6391xnzs\",\"type\":\"user\",\"display_name\":\"Dana Lee\"},\"agent\":{\"client_id\":\"https://chat.example.com/oauth/client-metadata.json\",\"name\":\"Example Chat\",\"assurance\":\"A2\"},\"created_at\":\"2026-11-20T09:02:11Z\",\"approver\":{\"id\":\"usr_mh6q9z4jz3w01fw761pjkef5q9\",\"type\":\"user\",\"display_name\":\"Priya Nair\"},\"approved_at\":\"2026-11-20T11:40:03Z\",\"sources\":[{\"type\":\"external\",\"uri\":\"https://docs.example.com/policies/emea-pricing\",\"title\":\"EMEA pricing policy\",\"accessed_at\":\"2026-11-20T08:55:00Z\"}]}}}"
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
      "item_id": "itm_62s10wwvs9eebk7ns8hffatv7e"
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
        "text": "{\"error\":{\"code\":\"not_found\",\"message\":\"No item or scope with this id is available to you.\"}}"
      }
    ],
    "structuredContent": {
      "error": {
        "code": "not_found",
        "message": "No item or scope with this id is available to you."
      }
    },
    "isError": true,
    "_meta": {
      "io.modelcontextprotocol/serverInfo": {
        "name": "witan-reference",
        "version": "0.1.0"
      }
    }
  }
}
```

Errors: `invalid_input`, `not_found`, `unavailable`.

### brain_list_scopes

Lists the scopes the caller has a relation to, so an agent can find a `target_scope_id`. Scope names are not unique and are confidential (REQ-AUTHZ-035), so tools take scope ids, never names.

Input: `limit`, `cursor` (optional). Output: `{ "scopes": [{ "scope", "relations", "can_propose" }], "next_cursor"? }`.

**REQ-TOOL-401.** The server MUST list exactly the scopes REQ-AUTHZ-035 allows: those the human is a member of and the agent may read (including the caller's own private scope), with `relations` including `steward` where the human also stewards the scope and `can_propose` true when the caller may propose to that scope (`spec/security/`). The private scope always has `can_propose: false`, because private items are written, not proposed. The server MUST NOT list scopes the caller has no relation to, and MUST NOT return members or stewards of any scope.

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
        "text": "{\"scopes\":[{\"scope\":{\"id\":\"scp_atk243d0wchc1k1g4czxz2yetq\",\"type\":\"private\",\"name\":\"Private\"},\"relations\":[\"member\"],\"can_propose\":false},{\"scope\":{\"id\":\"scp_2d89jyapp79btcgaw8h2v5twdy\",\"type\":\"group\",\"name\":\"Sales EMEA\"},\"relations\":[\"member\"],\"can_propose\":true},{\"scope\":{\"id\":\"scp_wf9yv177gt29k3wp9h0ndgthmq\",\"type\":\"org\",\"name\":\"Whole company\"},\"relations\":[\"member\"],\"can_propose\":true}]}"
      }
    ],
    "structuredContent": {
      "scopes": [
        {
          "scope": {
            "id": "scp_atk243d0wchc1k1g4czxz2yetq",
            "type": "private",
            "name": "Private"
          },
          "relations": [
            "member"
          ],
          "can_propose": false
        },
        {
          "scope": {
            "id": "scp_2d89jyapp79btcgaw8h2v5twdy",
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
            "id": "scp_wf9yv177gt29k3wp9h0ndgthmq",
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
        "name": "witan-reference",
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

**REQ-TOOL-501.** The server MUST list exactly the `pending` versions that are visible to the caller in the requested relation. A `scope_id` the caller cannot see MUST give the same empty result as a scope with no pending items. A visible version that cannot be shown, for example because its content fails to open, MAY be left out. A page MAY then be short, or empty with a `next_cursor`; a client goes on until there is no `next_cursor`.

**REQ-TOOL-502.** A version the caller both wrote and stewards MUST be listed once, with `relation: "writer"`.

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
        "text": "{\"items\":[{\"item\":{\"id\":\"itm_bk94q3t07fg3msygcmzkfg1vh3\",\"org_id\":\"org_fsyfvym4aeexzp3yjhbd658vnf\",\"status\":\"pending\",\"scope\":{\"id\":\"scp_atk243d0wchc1k1g4czxz2yetq\",\"type\":\"private\",\"name\":\"Private\"},\"target_scope\":{\"id\":\"scp_2d89jyapp79btcgaw8h2v5twdy\",\"type\":\"group\",\"name\":\"Sales EMEA\"},\"title\":\"Trade fair leads go to the events queue\",\"content\":\"Leads captured at trade fairs are entered in the events queue within two working days, not assigned to account owners directly.\",\"label\":{\"name\":\"internal\",\"rank\":1},\"agent_written\":true,\"trust_level\":\"unreviewed\",\"provenance\":{\"writer\":{\"id\":\"usr_77myd823y1fgdh651n6391xnzs\",\"type\":\"user\",\"display_name\":\"Dana Lee\"},\"agent\":{\"client_id\":\"https://chat.example.com/oauth/client-metadata.json\",\"name\":\"Example Chat\",\"assurance\":\"A2\"},\"created_at\":\"2026-11-28T10:15:00Z\",\"sources\":[{\"type\":\"item\",\"item_id\":\"itm_7t0tk3v9kf56wmq5q5d7d1d4rb\"}]}},\"relation\":\"steward\"}]}"
      }
    ],
    "structuredContent": {
      "items": [
        {
          "item": {
            "id": "itm_bk94q3t07fg3msygcmzkfg1vh3",
            "org_id": "org_fsyfvym4aeexzp3yjhbd658vnf",
            "status": "pending",
            "scope": {
              "id": "scp_atk243d0wchc1k1g4czxz2yetq",
              "type": "private",
              "name": "Private"
            },
            "target_scope": {
              "id": "scp_2d89jyapp79btcgaw8h2v5twdy",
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
                "id": "usr_77myd823y1fgdh651n6391xnzs",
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
                  "item_id": "itm_7t0tk3v9kf56wmq5q5d7d1d4rb"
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
        "name": "witan-reference",
        "version": "0.1.0"
      }
    }
  }
}
```

Errors: `invalid_input`, `unavailable`.

### brain_approve

Returns a confirmation link for a `pending` version. **It does not approve.** The steward approves by opening the link in a browser, signing in and confirming (`REQ-WRT-010`).

Input: `item_id`. Output: `{ "item_id", "status": "pending", "confirmation_url", "expires_at", "message" }`.

**REQ-TOOL-601.** The caller's human MUST be a steward of the version's target scope who may read the version under REQ-AUTHZ-022, and the call MUST pass `REQ-TOOL-012`. Otherwise the server MUST return `not_found`.

**REQ-TOOL-602.** The version MUST be `pending`; otherwise `invalid_state`. The server MUST return a confirmation link that meets `REQ-WRT-025` to `REQ-WRT-028` and MUST NOT change the version (`REQ-WRT-011`). Calling the tool again for the same version MAY return the same link while it is valid.

**REQ-TOOL-603.** The `message` MUST state that the item is not yet approved and that the steward must open the link and confirm.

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
      "item_id": "itm_bk94q3t07fg3msygcmzkfg1vh3"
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
        "text": "{\"item_id\":\"itm_bk94q3t07fg3msygcmzkfg1vh3\",\"status\":\"pending\",\"confirmation_url\":\"https://brain.example.com/confirm/c_kvprdmbt4w9whk6kpwxbkc592v\",\"expires_at\":\"2026-11-28T11:20:00Z\",\"message\":\"Not yet approved. Open the link in your browser, sign in, review the item and confirm. The item stays pending until you do.\"}"
      }
    ],
    "structuredContent": {
      "item_id": "itm_bk94q3t07fg3msygcmzkfg1vh3",
      "status": "pending",
      "confirmation_url": "https://brain.example.com/confirm/c_kvprdmbt4w9whk6kpwxbkc592v",
      "expires_at": "2026-11-28T11:20:00Z",
      "message": "Not yet approved. Open the link in your browser, sign in, review the item and confirm. The item stays pending until you do."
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

Errors: `invalid_input`, `not_found`, `invalid_state`, `unavailable`.

### brain_reject

Rejects a `pending` version as steward of its target scope (T4). Rejection may go through an agent because it only narrows visibility (REQ-SEC-032).

Input: `item_id`. Output: `{ "item": WireItem }`, the version as the steward still sees it after rejection. In version 0.1 a rejection carries no reason (`REQ-WRT-040`, `spec/open-issues.md` OI-26): the input schema allows no other property, so a call with a `reason` argument gets `invalid_input` and changes nothing.

**REQ-TOOL-701.** The caller's human MUST be a steward of the target scope who may read the version under REQ-AUTHZ-022, and the call MUST pass `REQ-TOOL-012` (else `not_found`), and the version MUST be `pending` (else `invalid_state`). The server MUST apply `REQ-WRT-040`.

**REQ-TOOL-702.** The returned item is the version as it was at the moment of rejection, now in `private` state. After the call the version is no longer visible to the steward: later calls by the steward for this id return `not_found`.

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
      "item_id": "itm_bk94q3t07fg3msygcmzkfg1vh3"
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
        "text": "{\"item\":{\"id\":\"itm_bk94q3t07fg3msygcmzkfg1vh3\",\"org_id\":\"org_fsyfvym4aeexzp3yjhbd658vnf\",\"status\":\"private\",\"scope\":{\"id\":\"scp_atk243d0wchc1k1g4czxz2yetq\",\"type\":\"private\",\"name\":\"Private\"},\"title\":\"Trade fair leads go to the events queue\",\"content\":\"Leads captured at trade fairs are entered in the events queue within two working days, not assigned to account owners directly.\",\"label\":{\"name\":\"internal\",\"rank\":1},\"agent_written\":true,\"trust_level\":\"unreviewed\",\"provenance\":{\"writer\":{\"id\":\"usr_77myd823y1fgdh651n6391xnzs\",\"type\":\"user\",\"display_name\":\"Dana Lee\"},\"agent\":{\"client_id\":\"https://chat.example.com/oauth/client-metadata.json\",\"name\":\"Example Chat\",\"assurance\":\"A2\"},\"created_at\":\"2026-11-28T10:15:00Z\",\"sources\":[{\"type\":\"item\",\"item_id\":\"itm_7t0tk3v9kf56wmq5q5d7d1d4rb\"}]}}}"
      }
    ],
    "structuredContent": {
      "item": {
        "id": "itm_bk94q3t07fg3msygcmzkfg1vh3",
        "org_id": "org_fsyfvym4aeexzp3yjhbd658vnf",
        "status": "private",
        "scope": {
          "id": "scp_atk243d0wchc1k1g4czxz2yetq",
          "type": "private",
          "name": "Private"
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
            "id": "usr_77myd823y1fgdh651n6391xnzs",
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
              "item_id": "itm_7t0tk3v9kf56wmq5q5d7d1d4rb"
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

Errors: `invalid_input`, `not_found`, `invalid_state`, `unavailable`.

### brain_supersede

Writes a corrected version of an existing one. A correction of a `published` version is `pending`, proposed to the predecessor's scope (T2), and the predecessor stays as it is until the correction is published. A correction of one of the caller's `private` versions is `private` (T1), and the private predecessor becomes `superseded` (T6). A correction that was rejected or withdrawn cannot be corrected itself: its writer proposes it again or, when the shared version has been replaced since, supersedes the newest version. See `REQ-WRT-030` to `REQ-WRT-033`.

Input: `item_id`, `title`, `content` (required); `label`, `sources` (optional). There is no target scope argument (`REQ-WRT-030`). Output: `{ "item": WireItem, "predecessor_id" }`.

**REQ-TOOL-801.** The caller MUST be allowed to supersede the version under `REQ-WRT-033` and the call MUST pass `REQ-TOOL-012` (else `not_found`), and the version MUST be `published`, or `private` with no predecessor in a group or org scope (else `invalid_state`).

**REQ-TOOL-802.** The new version MUST set `supersedes` to `item_id`. A successor does not inherit its predecessor's `label`: it MUST carry the label the call gives, or none. `REQ-TOOL-101` to `REQ-TOOL-103` apply to it as to `brain_remember`.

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
      "item_id": "itm_7t0tk3v9kf56wmq5q5d7d1d4rb",
      "title": "EMEA discount approval threshold",
      "content": "Discounts above 12% on EMEA deals need sign-off from the regional sales lead before the quote is sent.",
      "label": "internal",
      "sources": [
        {
          "type": "item",
          "item_id": "itm_7t0tk3v9kf56wmq5q5d7d1d4rb"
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
        "text": "{\"item\":{\"id\":\"itm_g9nwp9d0p2ff2qx5msq20w8mas\",\"org_id\":\"org_fsyfvym4aeexzp3yjhbd658vnf\",\"supersedes\":\"itm_7t0tk3v9kf56wmq5q5d7d1d4rb\",\"status\":\"pending\",\"scope\":{\"id\":\"scp_atk243d0wchc1k1g4czxz2yetq\",\"type\":\"private\",\"name\":\"Private\"},\"target_scope\":{\"id\":\"scp_2d89jyapp79btcgaw8h2v5twdy\",\"type\":\"group\",\"name\":\"Sales EMEA\"},\"title\":\"EMEA discount approval threshold\",\"content\":\"Discounts above 12% on EMEA deals need sign-off from the regional sales lead before the quote is sent.\",\"label\":{\"name\":\"internal\",\"rank\":1},\"agent_written\":true,\"trust_level\":\"unreviewed\",\"provenance\":{\"writer\":{\"id\":\"usr_77myd823y1fgdh651n6391xnzs\",\"type\":\"user\",\"display_name\":\"Dana Lee\"},\"agent\":{\"client_id\":\"https://chat.example.com/oauth/client-metadata.json\",\"name\":\"Example Chat\",\"assurance\":\"A2\"},\"created_at\":\"2026-11-28T10:30:00Z\",\"sources\":[{\"type\":\"item\",\"item_id\":\"itm_7t0tk3v9kf56wmq5q5d7d1d4rb\"},{\"type\":\"external\",\"uri\":\"https://docs.example.com/policies/emea-pricing\",\"title\":\"EMEA pricing policy\",\"accessed_at\":\"2026-11-28T10:28:00Z\"}]}},\"predecessor_id\":\"itm_7t0tk3v9kf56wmq5q5d7d1d4rb\"}"
      }
    ],
    "structuredContent": {
      "item": {
        "id": "itm_g9nwp9d0p2ff2qx5msq20w8mas",
        "org_id": "org_fsyfvym4aeexzp3yjhbd658vnf",
        "supersedes": "itm_7t0tk3v9kf56wmq5q5d7d1d4rb",
        "status": "pending",
        "scope": {
          "id": "scp_atk243d0wchc1k1g4czxz2yetq",
          "type": "private",
          "name": "Private"
        },
        "target_scope": {
          "id": "scp_2d89jyapp79btcgaw8h2v5twdy",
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
            "id": "usr_77myd823y1fgdh651n6391xnzs",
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
              "item_id": "itm_7t0tk3v9kf56wmq5q5d7d1d4rb"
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
      "predecessor_id": "itm_7t0tk3v9kf56wmq5q5d7d1d4rb"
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

Errors: `invalid_input`, `not_found`, `invalid_state`, `unavailable`.

### brain_delete

Deletes an item version. The writer's own versions in their private scope (`private`, `pending`, or a superseded private draft) are erased at once (T7), together with the earlier private drafts that they replaced. A `published` version, or a `superseded` version in a group or org scope, is erased only after a steward of its scope confirms on the approval page (T8). Deleting never restores an earlier version (`REQ-ERA-012`). Erasure semantics are in `spec/erasure.md`.

Input: `item_id`, `reason` (optional). Output: `{ "item_id", "outcome": "erased" | "confirmation_required", "earlier_drafts_erased"?, "shared_version_remains"?, "confirmation_url"?, "expires_at"?, "message"? }`.

**REQ-TOOL-901.** For a version in the caller's private scope (`private`, `pending`, or `superseded`), only its writer may delete it, and the call MUST pass `REQ-TOOL-012` (else `not_found`); the server MUST erase it before returning `outcome: "erased"` (T7). The server MUST erase in the same operation the earlier drafts of that version, and MUST return their number: starting at the named version, each version reached by following `supersedes` that the caller wrote and that is in the caller's private scope. It MUST stop at the first version that is in a group or org scope, whatever its status, or that is `erased`, and MUST NOT erase that version or any version behind it. It MUST NOT erase a later version, or another version that corrects the same predecessor. Where it stops at a version in a group or org scope that the caller may read, the result says that a shared version remains, without naming it. Erasing these versions MUST NOT withhold any other version (`REQ-ERA-011`). In particular:

1. An erased draft does not hide a draft behind it, because the drafts before it were erased with it. Whether a shared version has a later one is decided differently (`REQ-ERA-003`, `REQ-WRT-061`).
2. The server MUST check, on the state that each version has in the transaction that erases them, that the caller wrote it and that it is in the caller's private scope. When an approval has published the named version at the same moment, the server MUST erase nothing, its earlier drafts included.
3. The number is `earlier_drafts_erased`, which is present with every `outcome: "erased"`, also when it is 0. `shared_version_remains` is `true` when the walk stopped at a version in a group or org scope and both the person and the agent may read it now. In every other case the server MUST leave the field out, and MUST NOT return it as `false`, also when such a version exists that the caller may not read.
4. All versions of one call share one action ID, and the erasure log holds an entry for each (REQ-CRYPT-054). If the data key of any of them cannot be destroyed now, the server MUST return `unavailable` and complete all of them under `spec/audit-log.md` REQ-AUD-020 item 5.

**REQ-TOOL-902.** (REQ-SEC-040.) For a `published` version, or a `superseded` version in a group or org scope, only a steward of its scope may request deletion, and the call MUST pass `REQ-TOOL-012` (else `not_found`). The server MUST NOT erase it on the tool call; it MUST return `outcome: "confirmation_required"` with a confirmation link that meets `REQ-WRT-025` to `REQ-WRT-028`. `REQ-WRT-020` applies to the delete confirmation, including the fresh sign-in. The page MUST show the version as `REQ-WRT-021` says and name the agent that asked for the link. Where `REQ-WRT-021` asks for the sentence on who asks and for which target scope, this page MUST say in its place that the person is asked to delete this version, from which scope, and which agent asked for the link. It offers a way out that changes nothing instead of reject. The checks of REQ-SEC-030 and `REQ-WRT-021` on the writer and on the agent the version was written through MUST NOT stop a delete. At the confirm the server MUST check, in one atomic step with the erase, that the person is a steward of the version's scope now, that the link is theirs, unused and not expired, that the agent that asked for it still has the grants that `brain_delete` of this version needs (REQ-AUTHZ-042; a `blocked` agent has none), and that the version has not left the state it had when the link was made. If a check fails, nothing changes and the page is the one for a random link. The server MUST make the same checks when the page is opened, except the one on the fresh sign-in. The paragraph of `REQ-WRT-021` on a successor of a version in the target scope does not apply to a delete, and the page need not show the cited sources. Only a confirm that erases the version uses the link: one that fails because the counted versions changed, because the fresh sign-in is missing, or because the server could not finish, does not.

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
      "item_id": "itm_g9nwp9d0p2ff2qx5msq20w8mas",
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
        "text": "{\"item_id\":\"itm_g9nwp9d0p2ff2qx5msq20w8mas\",\"outcome\":\"erased\",\"earlier_drafts_erased\":0}"
      }
    ],
    "structuredContent": {
      "item_id": "itm_g9nwp9d0p2ff2qx5msq20w8mas",
      "outcome": "erased",
      "earlier_drafts_erased": 0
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
      "item_id": "itm_7t0tk3v9kf56wmq5q5d7d1d4rb",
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
        "text": "{\"item_id\":\"itm_7t0tk3v9kf56wmq5q5d7d1d4rb\",\"outcome\":\"confirmation_required\",\"confirmation_url\":\"https://brain.example.com/confirm/c_4a48bh275z1289wdrqr3762mx8\",\"expires_at\":\"2026-11-28T11:40:00Z\",\"message\":\"Nothing is deleted yet. The person must open this link and confirm. It works once, for 1 hour, and only for them.\"}"
      }
    ],
    "structuredContent": {
      "item_id": "itm_7t0tk3v9kf56wmq5q5d7d1d4rb",
      "outcome": "confirmation_required",
      "confirmation_url": "https://brain.example.com/confirm/c_4a48bh275z1289wdrqr3762mx8",
      "expires_at": "2026-11-28T11:40:00Z",
      "message": "Nothing is deleted yet. The person must open this link and confirm. It works once, for 1 hour, and only for them."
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

Errors: `invalid_input`, `not_found`, `unavailable`.

## Security considerations

- **Uniform `not_found`.** The check order (`REQ-TOOL-007`) and the identical result (`REQ-TOOL-008`) mean that probing ids teaches a caller nothing. Implementers must take care that error messages, `invalid_state` and validation that looks at stored data never run before the visibility check.
- **Timing.** Response time may still differ between a missing and a hidden item. Timing side channels are a known limit of version 0.1 and are listed in `spec/security/`.
- **No forged provenance.** Clients cannot set provenance fields (`REQ-TOOL-006`). The only provenance a client contributes is `sources`, and item citations are checked for visibility (`REQ-TOOL-103`).
- **Tool annotations are hints.** MCP 2026-07-28 says clients must treat them as untrusted. Nothing in this protocol depends on a client honouring `destructiveHint`; the confirmation step for approval and shared deletion is enforced by the server.
- **The agent grant counts for every tool.** A steward signed in through a newly seen agent with a private-only grant cannot list, approve or reject the scope's pending items through it (`REQ-TOOL-012`). Checking only the human's role would let that agent read every pending item in the queue.
- **`unavailable` is not an oracle.** It depends only on the request context (`REQ-TOOL-009`), so a fault in the decision point does not tell existing ids from random ones.
- **Rate limits are not an oracle.** A limit that counted calls naming hidden items differently from others, or that tripped on `not_found` results, would let a caller probe ids by watching when the limit applies. `REQ-TOOL-014` keys the limit to the request context only, and a refused call does not count, so a client that keeps retrying does not lock out its human and agent past the limit's period (TC-LEAK-079).
- **Write pause after a restore.** For one observation window after a restore, calls that create a version return `unavailable` (REQ-SEC-071). The pause depends only on server-wide state, so it reveals nothing about what a call names.
- **Model-facing text.** Item content in results is written by other people and their agents. Clients should present it to the model as quoted data.
- For review by the security model owner: `REQ-TOOL-006` to `REQ-TOOL-014`, `REQ-TOOL-102` to `REQ-TOOL-104`, `REQ-TOOL-111`, `REQ-TOOL-121`, `REQ-TOOL-401`, `REQ-TOOL-501`, `REQ-TOOL-601`, `REQ-TOOL-701`, `REQ-TOOL-801`, `REQ-TOOL-901`, `REQ-TOOL-902`.
