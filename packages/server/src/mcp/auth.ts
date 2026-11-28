// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import type { FastifyReply, FastifyRequest } from "fastify";
import type { Config } from "../config.js";
import type { Directory } from "../directory/types.js";
import type { OAuthStore } from "../oauth/refresh.js";
import { InvalidToken, OAUTH_SCOPE, type TokenContext, type TokenService } from "../oauth/tokens.js";

const contexts = new WeakMap<object, TokenContext>();

/** The verified token context of a request; tool handlers in later slices read the principal here. */
export function requestContext(req: FastifyRequest): TokenContext {
  const ctx = contexts.get(req);
  if (!ctx) throw new Error("request has no verified token context");
  return ctx;
}

export function challengeOf(cfg: Config): string {
  const meta = new URL("/.well-known/oauth-protected-resource", cfg.publicBaseUrl).href;
  return `Bearer resource_metadata="${meta}", scope="${OAUTH_SCOPE}"`;
}

/**
 * onRequest hook (runs before body parsing): verifies the bearer token. Every token failure gives the same 401 and body (REQ-SEC-001, 013).
 * Database errors propagate to the app error handler, which answers 503 (fail closed, no partial answer).
 */
export function requireToken(cfg: Config, tokens: TokenService, directory: Directory, store: OAuthStore) {
  return async (req: FastifyRequest, reply: FastifyReply): Promise<void> => {
    const deny = (): FastifyReply =>
      reply.code(401).header("www-authenticate", challengeOf(cfg)).header("cache-control", "no-store").send({ error: "unauthorized" });
    const header = req.headers.authorization;
    const m = typeof header === "string" ? /^Bearer ([A-Za-z0-9._~+/=-]+)$/i.exec(header) : null;
    if (!m?.[1]) return void deny();
    try {
      const ctx = await tokens.verifyAccessToken(m[1]);
      // Live directory status on every request (REQ-SEC-014, 016). An outage fails closed with 503.
      let status: "active" | "disabled";
      try {
        status = (await directory.facts(ctx.handle)).status;
      } catch {
        return void reply.code(503).header("cache-control", "no-store").send({ error: "unavailable" });
      }
      if (status !== "active") {
        await store.revokeFamiliesFor(ctx.handle);
        return void deny();
      }
      contexts.set(req, ctx);
    } catch (e) {
      if (e instanceof InvalidToken) return void deny();
      throw e;
    }
  };
}
