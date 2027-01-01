// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { createHash, randomUUID } from "node:crypto";
import { decodeProtectedHeader, jwtVerify, type JWK } from "jose";
import type { Pool } from "pg";
import type { Clock } from "../clock.js";
import { MAX_ACCESS_TOKEN_TTL_SECONDS, type Config } from "../config.js";
import type { PersonHandle } from "../directory/types.js";
import { getOrgId } from "../directory/org.js";
import type { Signer } from "./signer.js";

/** Milestone 1 serves one organisation. */
export const OAUTH_SCOPE = "witan";

export const issuerOf = (cfg: Config): string => cfg.publicBaseUrl.origin;
/** The MCP endpoint's canonical URI: the audience of every access token (REQ-SEC-001). */
export const resourceOf = (cfg: Config): string => new URL("/mcp", cfg.publicBaseUrl).href;

export class InvalidToken extends Error {}

export interface TokenContext {
  handle: PersonHandle;
  clientId: string;
  /** Internal id of the session family (not the secret `sid` the token carries). */
  sessionId: string;
  orgId: string;
  tokenId: string;
}

/** Whether the session behind a token that was verified earlier still stands: not revoked and not past its end. */
export async function sessionLive(db: Pick<Pool, "query">, sessionId: string, now: Date): Promise<boolean> {
  return (await db.query("select 1 from oauth_sessions where id = $1 and revoked_at is null and expires_at >= $2", [sessionId, now])).rowCount === 1;
}

export interface TokenService {
  /** Loads the signing keys now, so a later `issueAccessToken` needs no database connection. */
  warm(): Promise<void>;
  issueAccessToken(ctx: { handle: PersonHandle; clientId: string; sid: string; orgId: string }): Promise<string>;
  /** Throws InvalidToken on any failure; database errors propagate (the caller answers 503). */
  verifyAccessToken(token: string): Promise<TokenContext>;
  /** The JWK Set of REQ-SEC-007: public parameters of every key a live token may still verify against. */
  publicJwks(): Promise<{ keys: JWK[] }>;
}

/** JOSE header parameters that carry or name a verification key. A token with any of them is refused (REQ-SEC-001). */
const FORBIDDEN_HEADER_PARAMS = ["jwk", "jku", "x5u", "x5c"] as const;

const SID = /^[A-Za-z0-9_-]{43}$/;
const sha256 = (v: string): string => createHash("sha256").update(v).digest("hex");

export function createTokenService(deps: { cfg: Config; pool: Pool; clock: Clock; signer: Signer }): TokenService {
  const { cfg, pool, clock, signer } = deps;
  const issuer = issuerOf(cfg);
  const audience = resourceOf(cfg);

  return {
    async warm() {
      signer.currentKid(); // throws until the keys are unlocked and the signing key exists
    },

    async issueAccessToken(ctx) {
      const iat = Math.floor(clock.now().getTime() / 1000);
      return signer.sign(
        {},
        {
          client_id: ctx.clientId,
          org: ctx.orgId,
          sid: ctx.sid,
          scope: OAUTH_SCOPE,
          iss: issuer,
          aud: audience,
          sub: ctx.handle,
          jti: randomUUID(),
          iat,
          exp: iat + cfg.accessTokenTtlSeconds,
        },
      );
    },

    async publicJwks() {
      return { keys: signer.publicJwks() };
    },

    async verifyAccessToken(token) {
      let claims;
      try {
        // Refused before any key is chosen, even if the signature would verify; nothing the header names is fetched.
        const header = decodeProtectedHeader(token);
        if (FORBIDDEN_HEADER_PARAMS.some((p) => p in header)) throw new InvalidToken("forbidden header parameter");
        const res = await jwtVerify(
          token,
          async (header) => {
            // A `kid` this instance does not know makes it re-read the keys at once (Task 12): a key rotated in by another instance verifies.
            const key = header.kid ? (signer.verificationKey(header.kid) ?? (await signer.lookup?.(header.kid))) : undefined;
            if (!key) throw new InvalidToken("unknown key");
            return key;
          },
          {
            issuer,
            audience,
            algorithms: ["ES256"],
            typ: "at+jwt",
            currentDate: clock.now(),
            requiredClaims: ["sub", "exp", "iat", "jti", "sid", "client_id", "org"],
          },
        );
        claims = res.payload;
      } catch {
        throw new InvalidToken("invalid token");
      }
      // REQ-SEC-008: refuse a token whose signed lifetime exceeds the cap, whatever this server would issue.
      const { iat, exp } = claims;
      if (typeof iat !== "number" || typeof exp !== "number" || exp - iat > MAX_ACCESS_TOKEN_TTL_SECONDS) {
        throw new InvalidToken("invalid token");
      }
      const sid = claims["sid"];
      if (claims["scope"] !== OAUTH_SCOPE || typeof sid !== "string" || !SID.test(sid)) throw new InvalidToken("invalid token");
      // The token must name this deployment's organisation, not just carry a valid signature.
      if (claims["org"] !== (await getOrgId(pool))) throw new InvalidToken("invalid token");
      // Sessions are brain-held state: revocation is checked on every request (REQ-SEC-013, 016).
      const { rows } = await pool.query<{
        id: string;
        person_handle: string;
        client_id: string;
        expires_at: Date;
        revoked_at: Date | null;
      }>(
        `select s.id, p.person_handle, s.client_id, s.expires_at, s.revoked_at
           from oauth_sessions s join persons p on p.id = s.person_id where s.sid_hash = $1`,
        [sha256(sid)],
      );
      const s = rows[0];
      if (
        !s ||
        s.revoked_at !== null ||
        s.person_handle !== claims.sub ||
        s.client_id !== claims["client_id"] ||
        clock.now().getTime() > s.expires_at.getTime()
      ) {
        throw new InvalidToken("invalid token");
      }
      return {
        handle: s.person_handle as PersonHandle,
        clientId: s.client_id,
        sessionId: s.id,
        orgId: String(claims["org"]),
        tokenId: String(claims.jti),
      };
    },
  };
}
