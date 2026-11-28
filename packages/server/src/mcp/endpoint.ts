// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import type { FastifyInstance } from "fastify";
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { ListToolsRequestSchema } from "@modelcontextprotocol/sdk/types.js";
import type { Config } from "../config.js";
import type { Directory } from "../directory/types.js";
import type { OAuthStore } from "../oauth/refresh.js";
import type { TokenService } from "../oauth/tokens.js";
import { requireToken } from "./auth.js";

export interface McpDeps {
  cfg: Config;
  tokens: TokenService;
  directory: Directory;
  store: OAuthStore;
}

/** Stateless Streamable HTTP at /mcp. Slice 1 registers no tools. */
export function mountMcp(app: FastifyInstance, deps: McpDeps): void {
  const guard = requireToken(deps.cfg, deps.tokens, deps.directory, deps.store);

  app.post("/mcp", { onRequest: guard }, async (req, reply) => {
    const server = new Server({ name: "witan", version: "0.0.0" }, { capabilities: { tools: {} } });
    server.setRequestHandler(ListToolsRequestSchema, () => ({ tools: [] }));
    // A fresh transport per request: no session state to leak between principals.
    const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined, enableJsonResponse: true });
    reply.hijack();
    reply.raw.on("close", () => {
      void transport.close();
      void server.close();
    });
    await server.connect(transport);
    await transport.handleRequest(req.raw, reply.raw, req.body);
  });

  const notAllowed = { onRequest: guard };
  const refuse = async (_req: unknown, reply: import("fastify").FastifyReply) =>
    reply.code(405).header("allow", "POST").send({ error: "method_not_allowed" });
  app.get("/mcp", notAllowed, refuse);
  app.delete("/mcp", notAllowed, refuse);
}
