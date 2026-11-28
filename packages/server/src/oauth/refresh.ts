// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { createHash, randomBytes } from "node:crypto";
import type { Pool } from "pg";
import { SESSION_LIFETIME_MS } from "../auth/sessions.js";
import type { Clock } from "../clock.js";
import type { PersonHandle } from "../directory/types.js";

export const hashSecret = (s: string): string => createHash("sha256").update(s).digest("hex");
export const newSecret = (): string => randomBytes(32).toString("base64url");

export class OAuthError extends Error {
  constructor(
    readonly code: string,
    description: string,
    readonly status = 400,
  ) {
    super(description);
  }
}

export interface OAuthStore {
  /** Starts a session family (the token `sid`) for a person. */
  startFamily(handle: PersonHandle, clientId: string): Promise<string>;
  revokeFamily(familyId: string): Promise<void>;
  /** Revokes every family of the person: sign-out, admin revoke, disabled user (REQ-SEC-016). */
  revokeFamiliesFor(handle: PersonHandle): Promise<void>;
  /** Issues a refresh token for the family; only its hash is stored. */
  issueRefreshToken(familyId: string): Promise<string>;
  /**
   * Validates a refresh token and returns its family. Reuse of a rotated token revokes the family.
   * `checkFacts` runs before the token is consumed, so a directory outage leaves it usable.
   */
  rotate(
    token: string,
    clientId: string,
    checkFacts: (handle: PersonHandle) => Promise<void>,
  ): Promise<{ familyId: string; handle: PersonHandle; refreshToken: string }>;
  /** Revokes the family a refresh token belongs to, if the client matches. */
  revokeByRefreshToken(token: string, clientId: string): Promise<void>;
}

export function createOAuthStore(pool: Pool, clock: Clock): OAuthStore {
  const revokeFamily = async (familyId: string): Promise<void> => {
    await pool.query("update oauth_sessions set revoked_at = $2 where id = $1 and revoked_at is null", [
      familyId,
      clock.now(),
    ]);
  };
  const issueRefreshToken = async (familyId: string): Promise<string> => {
    const token = newSecret();
    await pool.query("insert into oauth_refresh_tokens (token_hash, family_id, created_at) values ($1, $2, $3)", [
      hashSecret(token),
      familyId,
      clock.now(),
    ]);
    return token;
  };
  const invalid = () => new OAuthError("invalid_grant", "The refresh token is not valid.");

  return {
    async startFamily(handle, clientId) {
      const { rows } = await pool.query<{ id: string }>(
        `insert into oauth_sessions (person_id, client_id, created_at)
         select p.id, $2, $3 from persons p where p.person_handle = $1 returning id`,
        [handle, clientId, clock.now()],
      );
      const row = rows[0];
      if (!row) throw new OAuthError("invalid_grant", "Unknown person.");
      return row.id;
    },
    revokeFamily,
    async revokeFamiliesFor(handle) {
      await pool.query(
        `update oauth_sessions set revoked_at = $2
          where revoked_at is null and person_id = (select id from persons where person_handle = $1)`,
        [handle, clock.now()],
      );
    },
    issueRefreshToken,

    async rotate(token, clientId, checkFacts) {
      const { rows } = await pool.query<{
        family_id: string;
        client_id: string;
        created_at: Date;
        revoked_at: Date | null;
        used_at: Date | null;
        person_handle: string;
      }>(
        `select r.family_id, f.client_id, f.created_at, f.revoked_at, r.used_at, p.person_handle
           from oauth_refresh_tokens r
           join oauth_sessions f on f.id = r.family_id
           join persons p on p.id = f.person_id
          where r.token_hash = $1`,
        [hashSecret(token)],
      );
      const r = rows[0];
      if (!r || r.client_id !== clientId) throw invalid();
      if (r.used_at !== null) {
        // Reuse of a rotated token: the whole family is revoked (REQ-SEC-015).
        await revokeFamily(r.family_id);
        throw invalid();
      }
      if (r.revoked_at !== null) throw invalid();
      // Absolute session lifetime: the user signs in to the directory again (REQ-SEC-015).
      if (clock.now().getTime() - r.created_at.getTime() > SESSION_LIFETIME_MS) {
        await revokeFamily(r.family_id);
        throw invalid();
      }
      const handle = r.person_handle as PersonHandle;
      try {
        await checkFacts(handle);
      } catch (e) {
        if (e instanceof OAuthError && e.code === "invalid_grant") await revokeFamily(r.family_id);
        throw e;
      }
      const used = await pool.query(
        "update oauth_refresh_tokens set used_at = $2 where token_hash = $1 and used_at is null",
        [hashSecret(token), clock.now()],
      );
      if (used.rowCount !== 1) {
        await revokeFamily(r.family_id);
        throw invalid();
      }
      return { familyId: r.family_id, handle, refreshToken: await issueRefreshToken(r.family_id) };
    },

    async revokeByRefreshToken(token, clientId) {
      const { rows } = await pool.query<{ family_id: string; client_id: string }>(
        `select r.family_id, f.client_id from oauth_refresh_tokens r
           join oauth_sessions f on f.id = r.family_id where r.token_hash = $1`,
        [hashSecret(token)],
      );
      const r = rows[0];
      if (r && r.client_id === clientId) await revokeFamily(r.family_id);
    },
  };
}
