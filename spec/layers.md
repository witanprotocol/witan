# Layers and extension negotiation

Requirement prefix: `BP-EXT-`.

## Purpose

BrainProtocol has two layers.

1. The **plain tool layer** (`spec/tools.md`): nine MCP tools that any MCP client can call over remote MCP with OAuth, with no client changes. Stock commercial clients use this layer. It already returns labels and a provenance summary with every item.
2. The **extension layer**: additional behaviour for clients that negotiate the BrainProtocol MCP extension under the MCP 2026-07-28 extensions framework. SDKs and custom agents use it. In version 0.1 it adds the full provenance history of each item. Later revisions add more (see Later extension points).

Both layers use the same tools, the same input schemas and the same output schemas. The extension layer only adds optional fields. It never changes which items a caller can see or what a caller can do.

## Builds on

- MCP 2026-07-28 extensions framework: extension identifiers, the `extensions` capability map, per-request client capabilities in `_meta["io.modelcontextprotocol/clientCapabilities"]`, server capabilities in the `server/discover` result, the `revision` string in the settings object, and graceful degradation.
- This section adds: the BrainProtocol identifier, its settings objects, and the rule that the extension never widens access.

## Normative requirements

### Identifier and advertisement

**BP-EXT-001.** The extension identifier is `org.brainprotocol/brain`. **Provisional**: depends on the project domain (`spec/open-issues.md`, OI-08). Under the MCP extensions framework the identifier does not change when the extension changes stage.

**BP-EXT-002.** A BrainProtocol server MUST advertise the extension in the `capabilities.extensions` map of its `server/discover` result, with a settings object that conforms to `schemas/extension-settings.schema.json#/$defs/ServerSettings`.

**BP-EXT-003.** The server settings object MUST carry `"revision": "0.1"` for servers implementing this version. A server MUST NOT advertise a revision it does not implement.

### Negotiation

**BP-EXT-004.** A client negotiates the extension per request, by including the identifier in `_meta["io.modelcontextprotocol/clientCapabilities"].extensions` of that request with a settings object conforming to `#/$defs/ClientSettings`. The server MUST apply extension behaviour only to requests that declare the extension, and MUST NOT carry the declaration over from one request to another (MCP 2026-07-28 is stateless).

**BP-EXT-005.** If a request declares a `revision` the server does not implement, the server MUST process the request as if the extension had not been declared. It MUST NOT reject the request for that reason. An absent `revision` means `"0.1"`.

**BP-EXT-006.** The server MUST NOT reject any request because the extension was not declared. Without the declaration the server MUST behave as the plain tool layer specifies.

### What the extension adds in version 0.1

**BP-EXT-007.** When a request declares the extension and the server settings have `features.history` set to `true`, every item in the result MUST include `provenance.history`, the full list of recorded events for that version (`spec/provenance.md`). When the request does not declare the extension, the server MUST omit `provenance.history`.

**BP-EXT-008.** The extension MUST NOT widen access. For the same caller and the same arguments, the set of items returned, the item ids and scope references they contain, the errors returned and the actions permitted MUST be the same with and without the extension. The extension MAY add only fields about item versions that are already visible to the caller.

**BP-EXT-009.** The server MUST NOT use the extension declaration, its settings or `clientInfo` in any access decision. They are self-asserted by the client.

### Later extension points

Acting on behalf of a user through OAuth 2.0 Token Exchange (RFC 8693, the `act` claim) is not part of version 0.1. In version 0.1 every client, including custom-built apps, signs the user in through the brain as a stock MCP client does, and a client acts for a user only through a token whose subject is that user (BP-PRIN-020). No tool argument or extension field expresses on-behalf-of. A later revision of this extension may define on-behalf-of behaviour; it will do so as a new feature flag in the server settings object and a new `revision`, with its permission semantics defined in `spec/security/`. Servers implementing version 0.1 MUST NOT accept tokens issued to other audiences (MCP 2026-07-28 token passthrough rule) and so have nothing to negotiate for this feature.

## Data shapes

`schemas/extension-settings.schema.json`:

- `ServerSettings`: `{ "revision": "0.1", "features": { "history": boolean } }`.
- `ClientSettings`: `{ "revision": "0.1" }` (the `revision` member is optional).

The extension adds no new tools, methods, `resultType` values or error codes in version 0.1.

## Examples

`server/discover` result advertising the extension:

<!-- include: server-discover.response.json -->
```json
{
  "jsonrpc": "2.0",
  "id": 0,
  "result": {
    "resultType": "complete",
    "supportedVersions": [
      "2026-07-28"
    ],
    "capabilities": {
      "tools": {
        "listChanged": false
      },
      "extensions": {
        "org.brainprotocol/brain": {
          "revision": "0.1",
          "features": {
            "history": true
          }
        }
      }
    },
    "_meta": {
      "io.modelcontextprotocol/serverInfo": {
        "name": "brainprotocol-reference",
        "version": "0.1.0"
      }
    },
    "ttlMs": 3600000,
    "cacheScope": "public"
  }
}
```

A `brain_get` request that declares the extension:

<!-- include: brain_get.extension.request.json -->
```json
{
  "jsonrpc": "2.0",
  "id": 12,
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
      "io.modelcontextprotocol/clientCapabilities": {
        "extensions": {
          "org.brainprotocol/brain": {
            "revision": "0.1"
          }
        }
      }
    }
  }
}
```

The response. Compared with the plain response in `spec/tools.md` (`brain_get`), the only difference is `provenance.history`:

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

## Error cases

| Situation | Behaviour |
|---|---|
| Client declares an unknown `revision` | Plain tool layer behaviour (`BP-EXT-005`) |
| Client does not declare the extension | Plain tool layer behaviour (`BP-EXT-006`) |
| Client declares the extension, server has `features.history: false` | Plain tool layer behaviour; no error |

## Security considerations

- The extension is a presentation layer. Any difference in visible items or permitted actions between negotiated and plain requests is a leak or a privilege escalation, and `BP-EXT-008` makes it a conformance failure. Kai's conformance cases should run every leakage case in both modes.
- Extension settings, like `clientInfo`, are client-asserted. Basing any decision on them would let any client claim to be a trusted SDK (`BP-EXT-009`).
- `provenance.history` carries no ids of other items, so it does not open a path to item ids the caller cannot see (`BP-PROV-003`).
