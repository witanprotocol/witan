// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { createHash, randomBytes } from "node:crypto";
import type { Pool } from "pg";
import type { Db } from "../auth/sessions.js";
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
  /**
   * Starts a session family for a person. `sid` is the secret the access tokens carry; only its hash is stored (REQ-SEC-015).
   * The family ends at `expiresAt`, the originating sign-in's absolute limit, and keeps the client's authentication method.
   */
  startFamily(
    handle: PersonHandle,
    clientId: string,
    opts: { expiresAt: Date; authMethod: string; pageSessionId: string },
  ): Promise<{ familyId: string; sid: string }>;
  revokeFamily(familyId: string): Promise<void>;
  /** Revokes every family of the person: sign-out, admin revoke, disabled user (REQ-SEC-016). */
  revokeFamiliesFor(handle: PersonHandle, db?: Db): Promise<void>;
  /** Issues a refresh token (`<sid>.<secret>`) for the family; only its hash is stored. */
  issueRefreshToken(familyId: string, sid: string): Promise<string>;
  /**
   * Validates a refresh token and returns its family. Reuse of a rotated token revokes the family.
   * `checkFacts` runs before the token is consumed, so a directory outage leaves it usable.
   * `load` reads what the response needs from the database (org, signing keys). It runs after the reuse, revocation and
   * lifetime checks, so a replay is revoked even when loading fails, and before the rotation takes its connection.
   * `prepare` builds the response before the rotation commits: if it throws, the old token stays usable.
   */
  rotate<T, L>(
    token: string,
    clientId: string,
    checkFacts: (handle: PersonHandle) => Promise<void>,
    authMethod: string,
    load: () => Promise<L>,
    prepare: (issued: { handle: PersonHandle; sid: string; refreshToken: string }, loaded: L) => Promise<T>,
  ): Promise<T>;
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
  const issueRefreshToken = async (familyId: string, sid: string): Promise<string> => {
    const token = `${sid}.${newSecret()}`;
    await pool.query("insert into oauth_refresh_tokens (token_hash, family_id, created_at) values ($1, $2, $3)", [
      hashSecret(token),
      familyId,
      clock.now(),
    ]);
    return token;
  };
  const invalid = () => new OAuthError("invalid_grant", "The refresh token is not valid.");

  return {
    async startFamily(handle, clientId, opts) {
      const sid = newSecret();
      // No session for a blocked agent (REQ-SEC-086). The lock on its registry entry makes a concurrent block wait, then see this family and revoke it, or
      // makes this statement wait and then find the entry blocked.
      const { rows } = await pool.query<{ id: string }>(
        `insert into oauth_sessions (person_id, client_id, created_at, sid_hash, expires_at, auth_method)
         select p.id, $2, $3, $4, $5, $6 from persons p
           join page_sessions ps on ps.person_id = p.id and ps.id = $7 and ps.revoked_at is null
          join agents a on a.client_id = $2 and a.status <> 'blocked'
          where p.person_handle = $1
            for share of a, ps
         returning id`,
        [handle, clientId, clock.now(), hashSecret(sid), opts.expiresAt, opts.authMethod, opts.pageSessionId],
      );
      const row = rows[0];
      // Locking the page session row makes a concurrent sign-out wait, then see this family and revoke it.
      if (!row) throw new OAuthError("invalid_grant", "The sign-in behind this code has ended, or the application may not sign in.");
      return { familyId: row.id, sid };
    },
    revokeFamily,
    async revokeFamiliesFor(handle, db = pool) {
      await db.query(
        `update oauth_sessions set revoked_at = $2
          where revoked_at is null and person_id = (select id from persons where person_handle = $1)`,
        [handle, clock.now()],
      );
    },
    issueRefreshToken,

    async rotate(token, clientId, checkFacts, authMethod, load, prepare) {
      const { rows } = await pool.query<{
        family_id: string;
        client_id: string;
        auth_method: string;
        expires_at: Date;
        revoked_at: Date | null;
        used_at: Date | null;
        person_handle: string;
      }>(
        `select r.family_id, f.client_id, f.auth_method, f.expires_at, f.revoked_at, r.used_at, p.person_handle
           from oauth_refresh_tokens r
           join oauth_sessions f on f.id = r.family_id
           join persons p on p.id = f.person_id
          where r.token_hash = $1`,
        [hashSecret(token)],
      );
      const r = rows[0];
      if (!r || r.client_id !== clientId || r.auth_method !== authMethod) throw invalid();
      if (r.used_at !== null) {
        // Reuse of a rotated token: the whole family is revoked (REQ-SEC-015).
        await revokeFamily(r.family_id);
        throw invalid();
      }
      if (r.revoked_at !== null) throw invalid();
      // Absolute lifetime of the originating sign-in: the user signs in to the directory again (REQ-SEC-015).
      if (clock.now().getTime() > r.expires_at.getTime()) {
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
      const loaded = await load();
      // Consume and replace in one transaction: a failure issuing the replacement leaves the old token unused.
      const sid = token.slice(0, token.indexOf("."));
      const client = await pool.connect();
      let failed = false;
      let prepared: { value: Awaited<ReturnType<typeof prepare>> } | undefined;
      try {
        await client.query("begin");
        const used = await client.query(
          `update oauth_refresh_tokens r set used_at = $2
             from oauth_sessions f
            where r.token_hash = $1 and r.used_at is null and f.id = r.family_id and f.revoked_at is null
              and not exists (select 1 from agents a where a.client_id = f.client_id and a.status = 'blocked')`,
          [hashSecret(token), clock.now()],
        );
        if (used.rowCount === 1) {
          const replacement = `${sid}.${newSecret()}`;
          await client.query(
            "insert into oauth_refresh_tokens (token_hash, family_id, created_at) values ($1, $2, $3)",
            [hashSecret(replacement), r.family_id, clock.now()],
          );
          prepared = { value: await prepare({ handle, sid, refreshToken: replacement }, loaded) };
        }
        await client.query("commit");
      } catch (e) {
        failed = true;
        await client.query("rollback").catch(() => undefined);
        throw e;
      } finally {
        // A client that failed mid-transaction (possibly a stalled one) is destroyed, not reused.
        client.release(failed);
      }
      if (prepared === undefined) {
        // Lost a race: the token was used (or the family revoked) meanwhile. The revocation is committed before we answer.
        await revokeFamily(r.family_id);
        throw invalid();
      }
      return prepared.value;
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
