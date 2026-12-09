// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The owner of a passkey sign-in challenge (slice 2d; REQ-SEC-074 item 2, REQ-SEC-075 item 3). Before a session exists and with no account name, the
// challenge of a passkey sign-in is bound to one `passkey_signins` row: a 256-bit random cookie token whose SHA-256 is stored, the source it came from and
// the place to go afterwards, five minutes, used once on success and on every refusal (Kai N6). The row names no account. Failed assertions count on it
// and on the source, never on an account.
import { createHash, randomBytes } from "node:crypto";
import type { Pool, PoolClient } from "pg";
import type { Clock } from "../clock.js";

export const PASSKEY_SIGNIN_COOKIE = "__Host-witan_pk";
export const PASSKEY_SIGNIN_LIFETIME_MS = 5 * 60 * 1000;
/** Live owners one source may hold at once (Kai I5): asking for more answers with a wait, and creates no row. */
export const PASSKEY_SIGNINS_PER_SOURCE = 5;

const hash = (t: string): string => createHash("sha256").update(t).digest("hex");

export interface PasskeySignin {
  id: string;
  source: string;
  returnTo: string;
}

export type PasskeyBegin = { ok: true; id: string; token: string } | { ok: false; refused: "wait" };

type Tx = Pick<PoolClient, "query">;

export class PasskeySignins {
  constructor(
    private readonly pool: Pick<Pool, "query">,
    private readonly clock: Clock,
  ) {}

  /**
   * The owner for an options request, on the caller's transaction, which holds the source's `source_guard` row for update (so the count below cannot race):
   * the live owner behind `token` is reused and takes the posted `returnTo` (Uma I2); an expired or used one is replaced, never refused; a source that
   * already holds the cap of live owners is refused with `wait`, and no row is created.
   */
  async begin(tx: Tx, token: string | null, source: string, returnTo: string): Promise<PasskeyBegin> {
    const now = this.clock.now();
    if (token) {
      const live = await tx.query<{ id: string }>(
        "update passkey_signins set return_to = $3 where token_hash = $1 and used_at is null and expires_at > $2 and source = $4 returning id",
        [hash(token), now, returnTo, source],
      );
      const row = live.rows[0];
      if (row) return { ok: true, id: row.id, token };
    }
    const held = await tx.query<{ n: number }>("select count(*)::int as n from passkey_signins where source = $1 and used_at is null and expires_at > $2", [source, now]);
    if ((held.rows[0]?.n ?? 0) >= PASSKEY_SIGNINS_PER_SOURCE) return { ok: false, refused: "wait" };
    const fresh = randomBytes(32).toString("base64url");
    const made = await tx.query<{ id: string }>(
      "insert into passkey_signins (token_hash, source, return_to, created_at, expires_at) values ($1, $2, $3, $4, $5) returning id",
      [hash(fresh), source, returnTo, now, new Date(now.getTime() + PASSKEY_SIGNIN_LIFETIME_MS)],
    );
    return { ok: true, id: (made.rows[0] as { id: string }).id, token: fresh };
  }

  /** The live owner behind a cookie token, or null. */
  async find(token: string): Promise<PasskeySignin | null> {
    if (!token) return null;
    const { rows } = await this.pool.query<{ id: string; source: string; return_to: string }>(
      "select id, source, return_to from passkey_signins where token_hash = $1 and used_at is null and expires_at > $2",
      [hash(token), this.clock.now()],
    );
    const r = rows[0];
    return r ? { id: r.id, source: r.source, returnTo: r.return_to } : null;
  }

  /** Uses the owner up on the caller's transaction: on success, with the session, and on every refusal (Kai N6). False when it was used or expired meanwhile. */
  async consume(tx: Tx, id: string): Promise<boolean> {
    const r = await tx.query("update passkey_signins set used_at = $2 where id = $1 and used_at is null and expires_at > $2", [id, this.clock.now()]);
    return (r.rowCount ?? 0) === 1;
  }

  /** Removes the owners that have expired (their challenges go with them). Run by the timer; returns how many went. */
  async sweep(): Promise<number> {
    const r = await this.pool.query("delete from passkey_signins where expires_at <= $1", [this.clock.now()]);
    return r.rowCount ?? 0;
  }
}
