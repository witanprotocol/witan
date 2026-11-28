// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import type { FastifyReply, FastifyRequest } from "fastify";
import type { Config } from "../config.js";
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
export function requireToken(cfg: Config, tokens: TokenService) {
  return async (req: FastifyRequest, reply: FastifyReply): Promise<void> => {
    const deny = (): FastifyReply =>
      reply.code(401).header("www-authenticate", challengeOf(cfg)).header("cache-control", "no-store").send({ error: "unauthorized" });
    const header = req.headers.authorization;
    const m = typeof header === "string" ? /^Bearer ([A-Za-z0-9._~+/=-]+)$/i.exec(header) : null;
    if (!m?.[1]) return void deny();
    try {
      contexts.set(req, await tokens.verifyAccessToken(m[1]));
    } catch (e) {
      if (e instanceof InvalidToken) return void deny();
      throw e;
    }
  };
}
