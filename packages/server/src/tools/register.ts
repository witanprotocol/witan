// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Registers the tools on a per-request MCP server (REQ-TOOL-001 to 005, 013). The SDK is given the published schemas for `tools/list` and a
// pass-through validator for calls: validation, its error shape and its fixed message are ours (REQ-TOOL-006), so the SDK's own argument errors,
// which name properties and values, never reach a caller. Tool order and descriptions are static, so `tools/list` is the same for every caller.
import { readFileSync } from "node:fs";
import { McpServer, type StandardSchemaWithJSON } from "@modelcontextprotocol/server";
import { ContextRejected } from "../authz/context.js";
import type { TokenContext } from "../oauth/tokens.js";
import { brainDelete } from "./delete.js";
import { brainGet } from "./get.js";
import { brainListPending } from "./list-pending.js";
import { brainListScopes } from "./list-scopes.js";
import { brainPropose } from "./propose.js";
import { brainReject } from "./reject.js";
import { brainRemember } from "./remember.js";
import { UNAVAILABLE, toCallToolResult, type ToolOutcome } from "./result.js";
import { brainSearch } from "./search.js";
import { ANNOTATIONS, TOOL_NAMES, descriptionOf, publishedSchemas, validOutput, type ToolName } from "./schemas.js";
import type { ToolDeps } from "./shared.js";
import { brainSupersede } from "./supersede.js";
import { brainWithdraw } from "./withdraw.js";

/** Per request: who is calling, and whether the context turned out to be no longer valid (the endpoint then answers HTTP 401, REQ-TOOL-013). */
export interface RequestState {
  token: TokenContext;
  rejected: boolean;
}

/** The extension of REQ-EXT-002, 003: revision 0.1, no history in this slice. */
export const EXTENSION_ID = "dev.witanprotocol/witan";
export const EXTENSION_SETTINGS = { revision: "0.1", features: { history: false } } as const;

const RUN: Record<ToolName, (d: ToolDeps, t: TokenContext, args: unknown) => Promise<ToolOutcome>> = {
  brain_remember: brainRemember,
  brain_search: brainSearch,
  brain_get: brainGet,
  brain_propose: brainPropose,
  brain_withdraw: brainWithdraw,
  brain_list_scopes: brainListScopes,
  brain_list_pending: brainListPending,
  brain_reject: brainReject,
  brain_supersede: brainSupersede,
  brain_delete: brainDelete,
};

/**
 * A schema the SDK advertises and never rejects with: the arguments reach `validInput`. The root declares `type: object` (MCP requires it of an
 * input and an output schema, and every document here is an object), which the SDK would otherwise add itself.
 */
function published(json: Record<string, unknown>): StandardSchemaWithJSON {
  const doc = { type: "object", ...json };
  return { "~standard": { version: 1, vendor: "witan", validate: (value: unknown) => ({ value }), jsonSchema: { input: () => doc, output: () => doc } } } as unknown as StandardSchemaWithJSON;
}

const isRelease = (): boolean => process.env["NODE_ENV"] === "production";

// The version is the server package's own: `src/tools` and `dist/tools` are both two levels below the package.json (the image keeps it, without its scripts).
const PACKAGE_VERSION = (JSON.parse(readFileSync(new URL("../../package.json", import.meta.url), "utf8")) as { version: string }).version;
export const SERVER_INFO = { name: "witan", version: PACKAGE_VERSION } as const;
export const CAPABILITIES = { tools: {}, extensions: { [EXTENSION_ID]: EXTENSION_SETTINGS } } as const;

/** A fresh server for one request, with the tools bound to this request's caller. */
export function newToolServer(d: ToolDeps, state: RequestState): McpServer {
  const server = new McpServer(SERVER_INFO, { capabilities: CAPABILITIES as never });
  for (const name of TOOL_NAMES) {
    const schemas = publishedSchemas(name);
    server.registerTool(
      name,
      { description: descriptionOf(name), inputSchema: published(schemas.input), outputSchema: published(schemas.output), annotations: ANNOTATIONS[name] },
      async (args: unknown) => {
        let outcome: ToolOutcome;
        try {
          outcome = await RUN[name](d, state.token, args);
        } catch (e) {
          if (e instanceof ContextRejected) state.rejected = true;
          else d.log?.(`tool ${name} failed unexpectedly`);
          outcome = UNAVAILABLE;
        }
        // Every output is checked against its schema outside a release build (REQ-TOOL-004); a release never sends what it cannot stand behind.
        if (!validOutput(name, outcome.structured)) {
          d.log?.(`tool ${name} produced an invalid result`);
          if (!isRelease()) throw new Error(`tool ${name} produced a result that does not match its output schema`);
          outcome = UNAVAILABLE;
        }
        // The tool and the code it answered with; never an argument, an ID or any part of the result.
        d.log?.(`tool ${name} ${outcome.isError ? ((outcome.structured["error"] as { code?: string } | undefined)?.code ?? "error") : "ok"}`);
        return toCallToolResult(outcome);
      },
    );
  }
  return server;
}
