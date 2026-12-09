// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { createHash, randomBytes } from "node:crypto";
import type { Pool, PoolClient, QueryResult, QueryResultRow } from "pg";
import type { Clock } from "../clock.js";
import type { PersonHandle } from "../directory/types.js";

export const SESSION_COOKIE = "__Host-witan_session";
/** Absolute page session lifetime (decision #22, REQ-SEC-015). */
export const SESSION_LIFETIME_MS = 24 * 60 * 60 * 1000;

export type FactorKind = "totp" | "passkey" | "recovery_code";

export interface PageSession {
  id: string;
  handle: PersonHandle;
  createdAt: Date;
  /** The start of the freshness window (REQ-SEC-027): set only by a verified TOTP code or passkey assertion. */
  secondFactorAt: Date | null;
  kind: "full" | "recovery";
  /** The factor verified when the session was established; null for a password-only session (an account with no factor then). */
  factorKind: FactorKind | null;
  /** Whether the sign-in, or a later step-up, verified a second factor that was outside its password hold at that time (REQ-SEC-080 item 4). Only ever goes to true. */
  passwordUnheld: boolean;
  /** The binding session of REQ-SEC-063 (below): a full session that ends by itself (`expires_at`) and verified no second factor. Set only by the password-only sign-in of a short password. */
  binding: boolean;
}

/**
 * The binding session of REQ-SEC-063: a password-only session of an account with a password shorter than 15 code points (an account with no second factor).
 * It may bind a first second factor and show that factor's recovery codes, and nothing else: `getPageSession` never returns it, so no page action and no
 * authorization code can rest on it; only `getPageOrBindingSession`, asked by the binding routes and by sign-out, does.
 */
export const isBinding = (s: Pick<PageSession, "binding">): boolean => s.binding;

/** The freshness window is absolute: 10 minutes from `second_factor_at`, never extended by activity (REQ-SEC-027 item 1). */
export const FRESH_WINDOW_MS = 10 * 60 * 1000;

export function isFresh(session: Pick<PageSession, "secondFactorAt">, now: Date): boolean {
  if (!session.secondFactorAt) return false;
  const age = now.getTime() - session.secondFactorAt.getTime();
  return age >= 0 && age <= FRESH_WINDOW_MS;
}

export interface NewSessionOpts {
  secondFactorAt?: Date;
  factorKind?: FactorKind;
  /** The sign-in verified a factor that was outside its password hold (REQ-SEC-080 item 4). */
  passwordUnheld?: boolean;
  kind?: "full" | "recovery";
  expiresAt?: Date;
}

/** A pool or a transaction client. */
export interface Db {
  query<R extends QueryResultRow = QueryResultRow>(text: string, values?: unknown[]): Promise<QueryResult<R>>;
}

/** Runs inside the sign-out transaction, so every kind of session ends together or not at all. */
export type Revoker = (handle: PersonHandle, db: Db) => Promise<void>;

export interface Sessions {
  /** With `db` (a transaction client) the row is written on that transaction, so a session and the check that earned it commit together. */
  createPageSession(handle: PersonHandle, opts: NewSessionOpts, db?: Db): Promise<PageSession & { cookie: string }>;
  /** A full session only. The limited recovery session is never returned here (Kai PI7); only the recovery routes ask `getRecoverySession`. */
  getPageSession(cookie: string): Promise<PageSession | null>;
  /** A full session, binding sessions included (REQ-SEC-063): for the routes that bind a first second factor, the passkey registration and sign-out only. */
  getPageOrBindingSession(cookie: string): Promise<PageSession | null>;
  getRecoverySession(cookie: string): Promise<PageSession | null>;
  /** Revokes the person's page sessions other than `exceptSessionId`, and runs the OAuth family revokers (REQ-SEC-016). */
  revokeOtherSessions(handle: PersonHandle, exceptSessionId: string, db?: Pick<PoolClient, "query">): Promise<void>;
  /** Revokes every page session of the person and runs every registered revoker (OAuth families, REQ-SEC-016). With `db` it runs on the caller's transaction. */
  revokeSessionsFor(handle: PersonHandle, db?: Pick<PoolClient, "query">): Promise<void>;
  /** Revokes this one page session (a binding or recovery session that signs out, REQ-SEC-016), and nothing else of the account. */
  revokeSession(sessionId: string): Promise<void>;
  addRevoker(fn: Revoker): void;
  /** Runs with the IDs of the page sessions each revocation ended (the admin drafts are dropped by page session ID, never by handle, Kai M2). */
  addSessionRevoker(fn: (sessionIds: readonly string[]) => void): void;
}

const hashToken = (t: string): string => createHash("sha256").update(t).digest("hex");

export function createSessions(pool: Pool, clock: Clock): Sessions {
  const revokers: Revoker[] = [];
  const sessionRevokers: Array<(sessionIds: readonly string[]) => void> = [];
  const ended = (rows: ReadonlyArray<{ id: string }>): void => {
    const ids = rows.map((r) => r.id);
    if (ids.length > 0) for (const fn of sessionRevokers) fn(ids);
  };
  async function load(cookie: string, kind: "full" | "recovery"): Promise<PageSession | null> {
    if (!cookie) return null;
    const { rows } = await pool.query<{
      id: string;
      person_handle: string;
      created_at: Date;
      second_factor_at: Date | null;
      factor_kind: FactorKind | null;
      password_unheld: boolean;
      expires_at: Date | null;
    }>(
      `select s.id, p.person_handle, s.created_at, s.second_factor_at, s.factor_kind, s.password_unheld, s.expires_at
         from page_sessions s join persons p on p.id = s.person_id
        where s.token_hash = $1 and s.revoked_at is null and s.session_kind = $2`,
      [hashToken(cookie), kind],
    );
    const row = rows[0];
    if (!row) return null;
    const now = clock.now().getTime();
    if (now - row.created_at.getTime() > SESSION_LIFETIME_MS) return null;
    if (row.expires_at && row.expires_at.getTime() <= now) return null;
    return {
      id: row.id,
      handle: row.person_handle as PersonHandle,
      createdAt: row.created_at,
      secondFactorAt: row.second_factor_at,
      kind,
      factorKind: row.factor_kind,
      passwordUnheld: row.password_unheld,
      binding: kind === "full" && row.expires_at !== null && row.factor_kind === null,
    };
  }
  return {
    async createPageSession(handle, opts, db) {
      const cookie = randomBytes(32).toString("base64url");
      const now = clock.now();
      const kind = opts.kind ?? "full";
      const { rows } = await (db ?? pool).query<{ id: string }>(
        `insert into page_sessions (token_hash, person_id, created_at, second_factor_at, session_kind, factor_kind, expires_at, password_unheld)
         select $1, p.id, $3, $4, $5, $6, $7, $8 from persons p where p.person_handle = $2
         returning id`,
        [hashToken(cookie), handle, now, opts.secondFactorAt ?? null, kind, opts.factorKind ?? null, opts.expiresAt ?? null, opts.passwordUnheld ?? false],
      );
      const row = rows[0];
      if (!row) throw new Error("unknown person");
      return { id: row.id, handle, createdAt: now, secondFactorAt: opts.secondFactorAt ?? null, kind, factorKind: opts.factorKind ?? null, passwordUnheld: opts.passwordUnheld ?? false, binding: kind === "full" && opts.expiresAt !== undefined && !opts.factorKind, cookie };
    },

    async getPageSession(cookie) {
      const s = await load(cookie, "full");
      return s && !isBinding(s) ? s : null;
    },

    async getPageOrBindingSession(cookie) {
      return load(cookie, "full");
    },

    async getRecoverySession(cookie) {
      return load(cookie, "recovery");
    },

    async revokeOtherSessions(handle, exceptSessionId, within) {
      const revoke = async (db: Pick<PoolClient, "query">): Promise<void> => {
        const r = await db.query<{ id: string }>(
          `update page_sessions set revoked_at = $3
            where revoked_at is null and id <> $2 and person_id = (select id from persons where person_handle = $1)
           returning id`,
          [handle, exceptSessionId, clock.now()],
        );
        ended(r.rows);
        for (const fn of revokers) await fn(handle, db);
      };
      // On the caller's transaction (a factor removal, Task 12: the record row first, then the sessions), the revocation commits or rolls back with the change.
      if (within) return revoke(within);
      const db = await pool.connect();
      let failed = false;
      try {
        await db.query("begin");
        await revoke(db);
        await db.query("commit");
      } catch (e) {
        failed = true;
        await db.query("rollback").catch(() => undefined);
        throw e;
      } finally {
        db.release(failed);
      }
    },

    async revokeSession(sessionId) {
      const r = await pool.query<{ id: string }>("update page_sessions set revoked_at = $2 where id = $1 and revoked_at is null returning id", [sessionId, clock.now()]);
      ended(r.rows);
    },

    async revokeSessionsFor(handle, within) {
      const revoke = async (tx: Pick<PoolClient, "query">): Promise<void> => {
        const r = await tx.query<{ id: string }>(
          `update page_sessions set revoked_at = $2
            where revoked_at is null and person_id = (select id from persons where person_handle = $1)
           returning id`,
          [handle, clock.now()],
        );
        ended(r.rows);
        for (const fn of revokers) await fn(handle, tx);
      };
      // On the caller's transaction (the disable of a factor at its cap), the revocation commits or rolls back with the change that causes it.
      if (within) return revoke(within);
      const db = await pool.connect();
      let failed = false;
      try {
        await db.query("begin");
        await revoke(db);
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

    addSessionRevoker(fn) {
      sessionRevokers.push(fn);
    },
  };
}
