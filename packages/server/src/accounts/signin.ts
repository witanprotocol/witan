// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Sign-in orchestration pieces shared by the pages (Task 6): the short-lived step between a correct password and the second factor, what "has a
// factor" means, and the check `/authorize` makes of an existing session.
import type { PersonHandle } from "../directory/types.js";
import { createHash, randomBytes } from "node:crypto";
import type { Pool, PoolClient } from "pg";
import type { Clock } from "../clock.js";
import type { PageSession } from "../auth/sessions.js";
import type { PersonRecord } from "./record.js";
import type { AccountRecordStore } from "./store.js";

export const ATTEMPT_COOKIE = "__Host-witan_attempt";
export const ATTEMPT_LIFETIME_MS = 5 * 60 * 1000;
export const LONG_PASSWORD_CODE_POINTS = 15;

const hash = (t: string): string => createHash("sha256").update(t).digest("hex");

/** Whether a password has at least 15 code points; the answer is stored in the sealed record as `passwordLong` and read from there, never from a session. */
export const passwordLongEnough = (password: string): boolean => [...password].length >= LONG_PASSWORD_CODE_POINTS;

/** An account has a factor to present when its record holds an active TOTP secret or a passkey. Recovery codes alone are never a factor. */
export const hasFactors = (r: PersonRecord): boolean => r.totp !== null || r.passkeys.length > 0;

export interface Attempt {
  id: string;
  handle: PersonHandle;
  returnTo: string;
  /** The password epoch of the record when the password was verified; null (a row from before epochs) answers as a wrong password. */
  passwordEpoch: number | null;
}

/** `signin_attempts`: a 256-bit random cookie token whose SHA-256 is stored, bound to the account and the place to go afterwards, 5 minutes, once. */
export class SigninAttempts {
  constructor(
    private readonly pool: Pool,
    private readonly clock: Clock,
  ) {}

  /** Creates the attempt on `tx` when given: the sign-in page makes it on the transaction that holds the person row, after the epoch check (BP-34, #248). */
  async create(handle: PersonHandle, returnTo: string, passwordEpoch: number, tx: Pick<PoolClient, "query"> = this.pool): Promise<string> {
    const token = randomBytes(32).toString("base64url");
    const now = this.clock.now();
    await tx.query("delete from signin_attempts where expires_at <= $1", [now]);
    await tx.query(
      "insert into signin_attempts (token_hash, person_handle, return_to, password_epoch, created_at, expires_at) values ($1, $2, $3, $4, $5, $6)",
      [hash(token), handle, returnTo, passwordEpoch, now, new Date(now.getTime() + ATTEMPT_LIFETIME_MS)],
    );
    return token;
  }

  async find(token: string): Promise<Attempt | null> {
    if (!token) return null;
    const { rows } = await this.pool.query<{ id: string; person_handle: string; return_to: string; password_epoch: number | null }>(
      "select id, person_handle, return_to, password_epoch from signin_attempts where token_hash = $1 and used_at is null and expires_at > $2",
      [hash(token), this.clock.now()],
    );
    const r = rows[0];
    return r ? { id: r.id, handle: r.person_handle as PersonHandle, returnTo: r.return_to, passwordEpoch: r.password_epoch } : null;
  }

  /** Uses the attempt up on the caller's transaction, so using it and creating the session commit together. False when it was used or expired meanwhile. */
  async consume(tx: Pick<PoolClient, "query">, id: string): Promise<boolean> {
    const r = await tx.query("update signin_attempts set used_at = $2 where id = $1 and used_at is null and expires_at > $2", [id, this.clock.now()]);
    return (r.rowCount ?? 0) === 1;
  }
}

export type FactorState = "none" | "factors" | "unavailable";

/** Reads the record now. `unreadable` and `unavailable` are both "unavailable" and never "none" (R16, REQ-CRYPT-034). */
export async function factorState(accounts: AccountRecordStore, handle: PersonHandle): Promise<FactorState> {
  const r = await accounts.openRecord(handle);
  if (r.kind === "ok") return hasFactors(r.record) ? "factors" : "none";
  return "unavailable";
}

/**
 * `/authorize` accepts an existing page session only if the record opens now (REQ-CRYPT-111 item 5; TC-CRYPT-033 f: a record that is gone or does not open
 * gives no code, whatever the session's factors), and the session was established with a second-factor verification or the account has no bound factor
 * now (a session made password-only before a factor was bound must sign in again with the code, Kai PI6).
 */
export async function authorizeGate(accounts: AccountRecordStore | undefined, session: Pick<PageSession, "handle" | "factorKind">): Promise<"ok" | "reauth" | "unavailable"> {
  if (!accounts) return "ok";
  const state = await factorState(accounts, session.handle);
  if (state === "unavailable") return "unavailable";
  if (session.factorKind !== null) return "ok";
  return state === "none" ? "ok" : "reauth";
}
