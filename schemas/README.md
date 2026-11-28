# Witan Protocol schemas

JSON Schema 2020-12. Licensed Apache-2.0. Version 0.1 (draft). The `$id` base is `https://witanprotocol.dev/schemas/0.1/`.

| File | Defines |
|---|---|
| `common.schema.json` | Shared definitions: ids, timestamps, scope, principal and agent references, label, status, trust level |
| `item.schema.json` | One item version; `$defs/WireItem` is an item as returned by tools |
| `provenance.schema.json` | Provenance, citations, events; `$defs/WireEvent` is an event as tool results may carry it |
| `error.schema.json` | `structuredContent` of a tool execution error |
| `extension-settings.schema.json` | Server and client settings objects for the MCP extension |
| `tools/<tool>.input.schema.json` | `inputSchema` of each tool |
| `tools/<tool>.output.schema.json` | `outputSchema` of each tool (success or error) |
| `examples/` | The examples used in `spec/`, validated against these schemas |

Schemas reference each other by relative `$ref`. A server publishing a tool schema in `tools/list` bundles the references into `$defs` (`REQ-TOOL-003`).
