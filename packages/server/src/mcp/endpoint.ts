// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { Readable } from "node:stream";
import type { ReadableStream as NodeReadableStream } from "node:stream/web";
import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import { McpServer, createMcpHandler } from "@modelcontextprotocol/server";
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

/** The web-standard request the SDK handler serves, rebuilt from the already-verified Fastify request. */
function toWebRequest(req: FastifyRequest, cfg: Config): Request {
  const headers = new Headers();
  for (const [k, v] of Object.entries(req.headers)) {
    if (typeof v === "string") headers.set(k, v);
    else if (Array.isArray(v)) for (const item of v) headers.append(k, item);
  }
  return new Request(new URL("/mcp", cfg.publicBaseUrl), { method: "POST", headers, body: JSON.stringify(req.body ?? null) });
}

/**
 * Browsers send `Origin`; non-browser MCP clients do not. A request that carries one must name this server or a
 * configured origin, otherwise a page on another site (or a rebinding hostname) could drive a signed-in browser.
 * A request without `Origin` passes on to the token check. Runs before the protocol split, on every method.
 */
function requireAllowedOrigin(cfg: Config) {
  const allowed = new Set([cfg.publicBaseUrl.origin, ...cfg.allowedOrigins]);
  return async (req: FastifyRequest, reply: FastifyReply): Promise<void> => {
    const origin = req.headers.origin;
    if (origin === undefined) return;
    if (typeof origin !== "string" || !allowed.has(origin)) {
      return void reply.code(403).header("cache-control", "no-store").send({ error: "origin_not_allowed" });
    }
  };
}

/**
 * Stateless MCP at /mcp, served by the official SDK (`@modelcontextprotocol/server`): 2026-07-28 per-request
 * envelope and `server/discover`, with the SDK's stateless legacy fallback for older clients. Slice 1 registers no tools.
 */
export function mountMcp(app: FastifyInstance, deps: McpDeps): void {
  const guard = [requireAllowedOrigin(deps.cfg), requireToken(deps.cfg, deps.tokens, deps.directory, deps.store)];
  // A fresh server instance per request: no session state to leak between principals.
  const handler = createMcpHandler(() => new McpServer({ name: "witan", version: "0.0.0" }, { capabilities: { tools: {} } }));
  app.addHook("onClose", async () => {
    await handler.close();
  });

  app.post("/mcp", { onRequest: guard }, async (req: FastifyRequest, reply: FastifyReply) => {
    const res = await handler.fetch(toWebRequest(req, deps.cfg), { parsedBody: req.body });
    reply.code(res.status);
    res.headers.forEach((value, key) => void reply.header(key, value));
    return reply.send(res.body ? Readable.fromWeb(res.body as NodeReadableStream) : undefined);
  });

  const notAllowed = { onRequest: guard };
  const refuse = async (_req: unknown, reply: FastifyReply) =>
    reply.code(405).header("allow", "POST").send({ error: "method_not_allowed" });
  app.get("/mcp", notAllowed, refuse);
  app.delete("/mcp", notAllowed, refuse);
}
