// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { createHash } from "node:crypto";
import type { FastifyInstance, FastifyReply } from "fastify";
import type { Pool } from "pg";
import { SESSION_LIFETIME_MS } from "../auth/sessions.js";
import type { Clock } from "../clock.js";
import type { Audit } from "../audit/index.js";
import type { Config } from "../config.js";
import type { Directory, PersonHandle } from "../directory/types.js";
import { hashSecret, OAuthError, type OAuthStore } from "./refresh.js";
import { recordRedemption } from "../agents/registry.js";
import type { CimdDeps } from "./cimd.js";
import { resolveClient, UnknownClient } from "./clients.js";
import { matchRedirectUri } from "./redirect.js";
import { getOrgId, OrgNotInitialised } from "../directory/org.js";
import { InvalidToken, OAUTH_SCOPE, type TokenService } from "./tokens.js";

export interface TokenDeps {
  cfg: Config;
  pool: Pool;
  clock: Clock;
  directory: Directory;
  tokens: TokenService;
  store: OAuthStore;
  /** Overrides for the client metadata fetch (tests only), the same as at /authorize. */
  cimd?: CimdDeps;
  /** Records a registry reset (REQ-PRIN-022, REQ-AUD-071); absent in tests that build the endpoint alone. */
  audit?: Pick<Audit, "beginFloor" | "append" | "afterCommit" | "newActionId">;
}

const VERIFIER = /^[A-Za-z0-9._~-]{43,128}$/;

function send(reply: FastifyReply, status: number, body: unknown): FastifyReply {
  return reply.code(status).header("cache-control", "no-store").header("pragma", "no-cache").send(body);
}

/** Live directory facts before any token is issued (REQ-SEC-009); an outage is a retryable server error (REQ-SEC-011). */
async function requireActive(directory: Directory, handle: PersonHandle): Promise<void> {
  let status: "active" | "disabled";
  try {
    status = (await directory.facts(handle)).status;
  } catch {
    throw new OAuthError("temporarily_unavailable", "The directory could not be reached.", 503);
  }
  if (status !== "active") throw new OAuthError("invalid_grant", "The account cannot sign in.");
}

export function registerToken(app: FastifyInstance, deps: TokenDeps): void {
  const { cfg, pool, clock, directory, tokens, store } = deps;
  const cimd = deps.cimd ?? {};

  /** Checked before anything is consumed, so a missing org ID cannot burn a code or a refresh token. */
  async function requireOrg(): Promise<string> {
    try {
      return await getOrgId(pool);
    } catch (e) {
      // An absent row is a setup problem (500); a query error is an outage and goes to the app's 503 handler.
      if (e instanceof OrgNotInitialised) {
        throw new OAuthError("server_error", "The organisation is not initialised: run first-run setup (witan setup).", 500);
      }
      throw e;
    }
  }

  async function respond(handle: PersonHandle, clientId: string, sid: string, refreshToken: string, orgId: string) {
    const accessToken = await tokens.issueAccessToken({ handle, clientId, sid, orgId });
    return {
      access_token: accessToken,
      token_type: "Bearer",
      expires_in: cfg.accessTokenTtlSeconds,
      scope: OAUTH_SCOPE,
      refresh_token: refreshToken,
    };
  }

  async function codeGrant(form: Record<string, string>, presentedMethod: string) {
    const { code, redirect_uri: redirectUri, client_id: clientId, code_verifier: verifier } = form;
    const orgId = await requireOrg();
    if (!code || !redirectUri || !clientId || !verifier) {
      throw new OAuthError("invalid_request", "code, redirect_uri, client_id and code_verifier are required.");
    }
    const { rows } = await pool.query<{
      person_handle: string;
      client_id: string;
      redirect_uri: string;
      code_challenge: string;
      resource: string;
      expires_at: Date;
      used_at: Date | null;
      family_id: string | null;
      auth_method: string;
      page_session_id: string;
      session_created_at: Date;
      session_revoked_at: Date | null;
    }>(
      `select p.person_handle, c.client_id, c.redirect_uri, c.code_challenge, c.resource, c.expires_at, c.used_at, c.family_id,
              c.auth_method, c.page_session_id, ps.created_at as session_created_at, ps.revoked_at as session_revoked_at
         from oauth_codes c join persons p on p.id = c.person_id
         join page_sessions ps on ps.id = c.page_session_id where c.code_hash = $1`,
      [hashSecret(code)],
    );
    const row = rows[0];
    const bad = () => new OAuthError("invalid_grant", "The authorization code is not valid.");
    if (!row) throw bad();
    if (row.used_at !== null) {
      // A replayed code revokes what its first use produced (RFC 6749 section 4.1.2).
      if (row.family_id) await store.revokeFamily(row.family_id);
      throw bad();
    }
    const challenge = createHash("sha256").update(verifier).digest("base64url");
    if (
      row.expires_at.getTime() < clock.now().getTime() ||
      row.client_id !== clientId ||
      row.redirect_uri !== redirectUri ||
      !VERIFIER.test(verifier) ||
      challenge !== row.code_challenge
    ) {
      throw bad();
    }
    // The code is only good while the sign-in that approved it is live, and the family ends with that sign-in (REQ-SEC-015, 016).
    const sessionEnds = row.session_created_at.getTime() + SESSION_LIFETIME_MS;
    if (row.session_revoked_at !== null || clock.now().getTime() > sessionEnds) throw bad();
    // The method bound to the code must be the method presented now; /token never downgrades.
    if (row.auth_method !== presentedMethod) throw new OAuthError("invalid_client", "Client authentication does not match.", 401);
    if (form["resource"] && form["resource"] !== row.resource) throw new OAuthError("invalid_target", "Unknown resource.");
    const handle = row.person_handle as PersonHandle;
    await requireActive(directory, handle);
    // REQ-PRIN-011, 022: every redemption records the client in the agent registry (new entry, or a changed method or host set resets it).
    // Before the code is consumed, so a failure here cannot burn it.
    let client;
    try {
      client = await resolveClient(pool, clientId, cimd);
    } catch (e) {
      if (e instanceof UnknownClient) throw new OAuthError("invalid_client", "The client is not known.", 401);
      throw e;
    }
    // The client as it stands now must still list this address and declare the method the code was issued under.
    if (!matchRedirectUri(client.redirectUris, redirectUri).ok) throw bad();
    if (client.tokenEndpointAuthMethod !== row.auth_method) throw new OAuthError("invalid_client", "Client authentication does not match.", 401);
    await recordRedemption(pool, orgId, client, { now: clock.now(), ...(deps.audit ? { audit: deps.audit } : {}) });
    const consumed =await pool.query("update oauth_codes set used_at = $2 where code_hash = $1 and used_at is null", [
      hashSecret(code),
      clock.now(),
    ]);
    if (consumed.rowCount !== 1) throw bad();
    const { familyId, sid } = await store.startFamily(handle, clientId, {
      expiresAt: new Date(sessionEnds),
      authMethod: row.auth_method,
      pageSessionId: row.page_session_id,
    });
    await pool.query("update oauth_codes set family_id = $2 where code_hash = $1", [hashSecret(code), familyId]);
    return respond(handle, clientId, sid, await store.issueRefreshToken(familyId, sid), orgId);
  }

  async function refreshGrant(form: Record<string, string>, presentedMethod: string) {
    const { refresh_token: token, client_id: clientId } = form;
    if (!token || !clientId) throw new OAuthError("invalid_request", "refresh_token and client_id are required.");
    return store.rotate(
      token,
      clientId,
      (h) => requireActive(directory, h),
      presentedMethod,
      // After the replay check, before the rotation takes its connection: nothing here can stop a replay revoking its family.
      async () => {
        const orgId = await requireOrg();
        await tokens.warm();
        return orgId;
      },
      (r, orgId) => respond(r.handle, clientId, r.sid, r.refreshToken, orgId),
    );
  }

  app.post("/token", async (req, reply) => {
    const form = (req.body ?? {}) as Record<string, string>;
    try {
      // Only public clients (auth method none) are supported in slice 1.
      const method = "none";
      if (req.headers.authorization || form["client_assertion"] || form["client_secret"]) {
        throw new OAuthError("invalid_client", "Only public clients are supported.", 401);
      }
      if (form["grant_type"] === "authorization_code") return send(reply, 200, await codeGrant(form, method));
      if (form["grant_type"] === "refresh_token") return send(reply, 200, await refreshGrant(form, method));
      throw new OAuthError("unsupported_grant_type", "Use authorization_code or refresh_token.");
    } catch (e) {
      if (e instanceof OAuthError) return send(reply, e.status, { error: e.code, error_description: e.message });
      throw e;
    }
  });

  // RFC 7009: always 200, so a caller cannot probe for valid tokens.
  app.post("/revoke", async (req, reply) => {
    const form = (req.body ?? {}) as Record<string, string>;
    const { token, client_id: clientId } = form;
    if (token && clientId) {
      await store.revokeByRefreshToken(token, clientId);
      try {
        const ctx = await tokens.verifyAccessToken(token);
        if (ctx.clientId === clientId) await store.revokeFamily(ctx.sessionId);
      } catch (e) {
        if (!(e instanceof InvalidToken)) throw e;
      }
    }
    return send(reply, 200, {});
  });
}
