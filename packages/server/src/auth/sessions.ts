// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { createHash, randomBytes } from "node:crypto";
import type { Pool, QueryResult, QueryResultRow } from "pg";
import type { Clock } from "../clock.js";
import type { PersonHandle } from "../directory/types.js";

export const SESSION_COOKIE = "__Host-witan_session";
/** Absolute page session lifetime (decision #22, REQ-SEC-015). */
export const SESSION_LIFETIME_MS = 24 * 60 * 60 * 1000;

export interface PageSession {
  id: string;
  handle: PersonHandle;
  createdAt: Date;
  secondFactorAt: Date | null;
}

/** A pool or a transaction client. */
export interface Db {
  query<R extends QueryResultRow = QueryResultRow>(text: string, values?: unknown[]): Promise<QueryResult<R>>;
}

/** Runs inside the sign-out transaction, so every kind of session ends together or not at all. */
export type Revoker = (handle: PersonHandle, db: Db) => Promise<void>;

export interface Sessions {
  createPageSession(
    handle: PersonHandle,
    opts: { secondFactorAt?: Date },
  ): Promise<PageSession & { cookie: string }>;
  getPageSession(cookie: string): Promise<PageSession | null>;
  /** Revokes every page session of the person and runs every registered revoker (OAuth families, REQ-SEC-016). */
  revokeSessionsFor(handle: PersonHandle): Promise<void>;
  addRevoker(fn: Revoker): void;
}

const hashToken = (t: string): string => createHash("sha256").update(t).digest("hex");

export function createSessions(pool: Pool, clock: Clock): Sessions {
  const revokers: Revoker[] = [];
  return {
    async createPageSession(handle, opts) {
      const cookie = randomBytes(32).toString("base64url");
      const { rows } = await pool.query<{ id: string }>(
        `insert into page_sessions (token_hash, person_id, created_at, second_factor_at)
         select $1, p.id, $3, $4 from persons p where p.person_handle = $2
         returning id`,
        [hashToken(cookie), handle, clock.now(), opts.secondFactorAt ?? null],
      );
      const row = rows[0];
      if (!row) throw new Error("unknown person");
      return { id: row.id, handle, createdAt: clock.now(), secondFactorAt: opts.secondFactorAt ?? null, cookie };
    },

    async getPageSession(cookie) {
      if (!cookie) return null;
      const { rows } = await pool.query<{
        id: string;
        person_handle: string;
        created_at: Date;
        second_factor_at: Date | null;
      }>(
        `select s.id, p.person_handle, s.created_at, s.second_factor_at
           from page_sessions s join persons p on p.id = s.person_id
          where s.token_hash = $1 and s.revoked_at is null`,
        [hashToken(cookie)],
      );
      const row = rows[0];
      if (!row) return null;
      if (clock.now().getTime() - row.created_at.getTime() > SESSION_LIFETIME_MS) return null;
      return {
        id: row.id,
        handle: row.person_handle as PersonHandle,
        createdAt: row.created_at,
        secondFactorAt: row.second_factor_at,
      };
    },

    async revokeSessionsFor(handle) {
      const db = await pool.connect();
      let failed = false;
      try {
        await db.query("begin");
        await db.query(
          `update page_sessions set revoked_at = $2
            where revoked_at is null and person_id = (select id from persons where person_handle = $1)`,
          [handle, clock.now()],
        );
        for (const fn of revokers) await fn(handle, db);
        await db.query("commit");
      } catch (e) {
        failed = true;
        await db.query("rollback").catch(() => undefined);
        throw e;
      } finally {
        // A client that failed mid-transaction (possibly a stalled one) is destroyed, not reused.
        db.release(failed);
      }
    },

    addRevoker(fn) {
      revokers.push(fn);
    },
  };
}
