// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { Readable } from "node:stream";
import type { ReadableStream as NodeReadableStream } from "node:stream/web";
import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import { McpServer, createMcpHandler, type AuthInfo } from "@modelcontextprotocol/server";
import type { Config } from "../config.js";
import type { Directory } from "../directory/types.js";
import type { OAuthStore } from "../oauth/refresh.js";
import type { TokenService } from "../oauth/tokens.js";
import { newToolServer, SERVER_INFO, type RequestState } from "../tools/register.js";
import type { ToolDeps } from "../tools/shared.js";
import { OAUTH_SCOPE } from "../oauth/tokens.js";
import { RETRY_AFTER_SECONDS } from "../search/queue.js";
import { calledTools, type ToolCallLimiter } from "./limits.js";
import { challengeOf, requestContext, requireToken } from "./auth.js";

export interface McpDeps {
  cfg: Config;
  tokens: TokenService;
  directory: Directory;
  store: OAuthStore;
  /** The three tools (Task 7). Absent in tests of the OAuth layer, which then serve an empty tool list as slice 1 did. */
  tools?: ToolDeps;
  limiter: ToolCallLimiter;
}

/** The most JSON-RPC messages in one request. Only older clients send several; the SDK alone would take 100. */
const MAX_MESSAGES = 10;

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
 * envelope and `server/discover`, with the SDK's stateless legacy fallback for older clients. Registers the three tools of slice 2a (Task 7).
 */
export function mountMcp(app: FastifyInstance, deps: McpDeps): void {
  const guard = [requireAllowedOrigin(deps.cfg), requireToken(deps.cfg, deps.tokens, deps.directory, deps.store)];
  // A fresh server instance per request: no session state to leak between principals. The caller's identity reaches it through `authInfo.extra`
  // (the SDK passes it through and verifies nothing); the bearer token itself is never handed over.
  const handler = createMcpHandler((ctx) => {
    const state = ctx.authInfo?.extra?.["witan"] as RequestState | undefined;
    return deps.tools && state ? newToolServer(deps.tools, state) : new McpServer(SERVER_INFO, { capabilities: { tools: {} } });
  });
  app.addHook("onClose", async () => {
    await handler.close();
  });

  app.post("/mcp", { onRequest: guard }, async (req: FastifyRequest, reply: FastifyReply) => {
    const state: RequestState = { token: requestContext(req), rejected: false, calls: [] };
    if (Array.isArray(req.body) && req.body.length > MAX_MESSAGES) {
      return reply.code(400).header("cache-control", "no-store").send({ jsonrpc: "2.0", error: { code: -32600, message: `Invalid Request: at most ${MAX_MESSAGES} messages in one request` }, id: null });
    }
    // REQ-TOOL-014: after the token is verified and before anything of the call is looked at but the tool names. One answer, whatever the call names.
    const called = calledTools(req.body);
    const limited = (seconds: number) => reply.code(429).header("retry-after", String(seconds)).header("cache-control", "no-store").send({ error: "rate_limited" });
    // The places in the search queue first: a call refused for want of one counts on no limit.
    const leave = deps.tools ? deps.tools.searches.take(state.token.handle, called.filter((t) => t === "brain_search").length) : () => undefined;
    if (!leave) return limited(RETRY_AFTER_SECONDS);
    const wait = deps.limiter.take(state.token, called);
    if (wait !== null) {
      leave();
      return limited(wait);
    }
    const authInfo: AuthInfo = { token: "", clientId: state.token.clientId, scopes: [OAUTH_SCOPE], extra: { witan: state } };
    // The places are given back when the response is over and every call has ended: an older client's stream opens before the tool is done, and a search
    // runs on when its client hangs up.
    const done = (): void => void Promise.allSettled(state.calls).then(leave);
    let res: Response;
    try {
      res = await handler.fetch(toWebRequest(req, deps.cfg), { parsedBody: req.body, authInfo });
    } catch (e) {
      done();
      throw e;
    }
    // A context that is established but no longer valid (a blocked agent, another org) is HTTP 401 whatever the call was (REQ-TOOL-013).
    if (state.rejected) {
      await res.body?.cancel().catch(() => undefined);
      done();
      return reply.code(401).header("www-authenticate", challengeOf(deps.cfg)).header("cache-control", "no-store").send({ error: "unauthorized" });
    }
    reply.code(res.status);
    res.headers.forEach((value, key) => void reply.header(key, value));
    // Every response of this endpoint may carry item data (REQ-RET-010, REQ-AUTHZ-039).
    reply.header("cache-control", "private, no-store");
    if (!res.body) {
      done();
      return reply.send(undefined);
    }
    return reply.send(Readable.fromWeb(res.body as NodeReadableStream).once("close", done));
  });

  const notAllowed = { onRequest: guard };
  const refuse = async (_req: unknown, reply: FastifyReply) =>
    reply.code(405).header("allow", "POST").send({ error: "method_not_allowed" });
  app.get("/mcp", notAllowed, refuse);
  app.delete("/mcp", notAllowed, refuse);
}
