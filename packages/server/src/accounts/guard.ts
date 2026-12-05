// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Sign-in throttling for built-in accounts (REQ-SEC-062, REQ-CRYPT-111 item 3). One guard row per account, locked for the check and the count.
//
// Password mechanism (plan Task 3, call 16 Q1): RESERVE THEN VERIFY. Under `select ... for update` on the account's guard row (then the source row),
// refuse unchecked if a wait is in force, the password is disabled or the source is over its limit; otherwise count one failure, set the next wait
// from the new count, set the disable at the cap, and commit BEFORE the slow Argon2 check. A correct password then resets the password columns of
// its own reservation in a second short statement. So attempts sent in parallel when a wait ends find the next wait already in force: at most one
// attempt per wait is ever checked, and the lock is held for microseconds, not for an Argon2 run.
//
// Lock order for the whole server: see `src/db/lock-order.ts` (the full order, its rules, and the rule for Task 14). The password counter here takes the
// account row and then the source row, in short transactions of its own, before any record is touched.
//
// No password path writes a `factor_*` or `totp_*` column, and nothing deletes the guard row of a real account (the app role has no delete grant).
import { rollbackAndRelease } from "../db/release.js";
import type { PersonHandle } from "../directory/types.js";
import { createHmac, randomUUID } from "node:crypto";
import type { Pool, PoolClient } from "pg";
import type { Clock } from "../clock.js";
import { lp } from "../crypto/encoding.js";
import type { KeyService } from "../crypto/key-service.js";
import { bumpIntegrityAlert } from "../items/store.js";
import type { PasskeyEntry } from "./record.js";
import type { AccountRecordStore } from "./store.js";
import { advanceStep, matchTotp } from "./totp.js";
import type { ChallengeOwner, ChallengePurpose, Verdict } from "./webauthn.js";
import { ipv6Prefix } from "./source.js";
import { DEFAULT_UNKNOWN_ROW_CAP, waitAfter, type ThrottleConfig } from "./waits.js";

/** The one row that unknown names share once there are too many of them. */
const OVERFLOW_SUBJECT = "unknown-overflow";

export type Subject = { kind: "person" | "unknown"; key: string };

export interface GuardDeps {
  pool: Pool;
  clock: Clock;
  keys: Pick<KeyService, "lookupKey" | "serving">;
  throttle: ThrottleConfig;
  /** Test hook, called at named points inside a verification transaction (`after_factor_verified`). Absent in the release entry point. */
  step?: (name: "after_factor_verified") => Promise<void> | void;
}

/** The outcome of one second-factor attempt. `refused` is a wait in force or a disabled factor: nothing was checked and nothing was counted. */
export type FactorOutcome<T> =
  | { kind: "ok"; value: T }
  | { kind: "wrong" }
  | { kind: "refused" }
  | { kind: "unavailable" }
  | { kind: "nofactor" };

/** What one passkey assertion needs the guard to do under its locks. */
export interface AssertionAttempt<T> {
  accounts: AccountRecordStore;
  owner: ChallengeOwner;
  purpose: ChallengePurpose;
  /** SHA-256 of the challenge found in the signed client data. */
  challengeHash: string;
  /** The `sourceKey` of the requester's address. */
  source: string;
  /** The credential ID the client named (base64url); it must be one of the account's own. */
  credentialId: string;
  verify: (entry: PasskeyEntry, storedCounter: number) => Promise<Verdict>;
  /** Runs on the verification's transaction; null means what it guards is gone and nothing is committed. */
  onSuccess: (tx: PoolClient) => Promise<T | null>;
}

// Owner tables: the row an assertion's failures are counted on, and the condition for it to still be usable. Fixed text, never built from input.
const OWNER_SQL = {
  attempt: { table: "signin_attempts", live: "used_at is null and expires_at > $2" },
  session: { table: "page_sessions", live: "revoked_at is null and session_kind = 'full' and created_at > $2::timestamptz - interval '24 hours' and (expires_at is null or expires_at > $2)" },
} as const;

export type Reservation = { ok: true; id: string; subject: Subject; source: string } | { ok: false };

/** The name as the built-in lookup normalises it (the directory compares `lower()`). */
export const normaliseName = (name: string): string => name.normalize("NFC").trim().toLowerCase();

export class Guard {
  constructor(private readonly d: GuardDeps) {}

  /** A real account's subject is its person handle; a name that matches no account is keyed by an HMAC under the lookup key, never by the name. */
  subjectFor(name: string, handle: PersonHandle | null): Subject {
    if (handle !== null) return { kind: "person", key: handle };
    const mac = createHmac("sha256", this.d.keys.lookupKey()).update(lp("witan/v1/builtin-name")).update(lp(normaliseName(name))).digest("hex");
    return { kind: "unknown", key: mac };
  }

  sourceKey(address: string): string {
    return createHmac("sha256", this.d.keys.lookupKey()).update(lp("witan/v1/signin-source")).update(lp(ipv6Prefix(address))).digest("hex");
  }

  private async tx<T>(fn: (c: PoolClient) => Promise<T>): Promise<T> {
    const c = await this.d.pool.connect();
    try {
      await c.query("begin");
      await c.query("select set_config('witan.guard', '1', true)");
      const r = await fn(c);
      await c.query("commit");
      await rollbackAndRelease(c, true);
      return r;
    } catch (e) {
      await rollbackAndRelease(c);
      throw e;
    }
  }

  /**
   * Whether this source is already over its limit (fix round 3, item 3, Sol I2): a read of the source's own row, nothing else. It tells the caller only
   * what the source did itself, never anything about an account, so the page can refuse such a request before it takes a place in the hash gate and
   * without the dummy hash (REQ-SEC-062 item 5 is about an account's state; no account is looked at here). The same condition `reservePassword` refuses on.
   */
  async sourceBlocked(source: string): Promise<boolean> {
    const now = this.d.clock.now().getTime();
    // Through `tx`: the guard tables are readable only with the guard setting (migration 0019), which `tx` applies.
    const row = await this.tx(async (c) => (await c.query<{ failures: number; window_started: Date }>("select failures, window_started from source_guard where source = $1", [source])).rows[0]);
    return !!row && row.window_started.getTime() + this.d.throttle.counterWindowSeconds * 1000 > now && row.failures >= this.d.throttle.sourceFailureLimit;
  }

  /**
   * The atomic step before a password check. Returns a reservation to verify against, or `{ ok: false }` when the attempt must be refused without
   * checking the password and without counting (a wait in force, a disabled account, a source over its limit).
   */
  async reservePassword(subject: Subject, source: string): Promise<Reservation> {
    const now = this.d.clock.now();
    const windowEnd = (started: Date): number => started.getTime() + this.d.throttle.counterWindowSeconds * 1000;
    return this.tx(async (c) => {
      let key = subject.key;
      if (subject.kind === "unknown") {
        // An unknown name makes a row only if its source is not already over its limit (a peek without a lock: the attempt would be refused anyway), and
        // only while there are fewer than the cap of such rows; past it, new names share one row (fix round 1, item 11, Sol 3).
        const peek = (await c.query<{ failures: number; window_started: Date }>("select failures, window_started from source_guard where source = $1", [source])).rows[0];
        if (peek && windowEnd(peek.window_started) > now.getTime() && peek.failures >= this.d.throttle.sourceFailureLimit) return { ok: false } as const;
        const have = await c.query("select 1 from account_guard where subject = $1", [key]);
        if (have.rowCount === 0) {
          const cap = this.d.throttle.unknownRowCap ?? DEFAULT_UNKNOWN_ROW_CAP;
          const full = await c.query("select 1 from (select 1 from account_guard where kind = 'unknown' limit $1) t offset $2", [cap, cap - 1]);
          if ((full.rowCount ?? 0) > 0) key = OVERFLOW_SUBJECT;
        }
      }
      await c.query("insert into account_guard (subject, kind, window_started) values ($1, $2, $3) on conflict do nothing", [key, subject.kind, now]);
      const acc = (
        await c.query<{ pw_failures: number; pw_wait_until: Date | null; pw_disabled: boolean; pw_longest_wait: boolean; window_started: Date }>(
          "select pw_failures, pw_wait_until, pw_disabled, pw_longest_wait, window_started from account_guard where subject = $1 for update",
          [key],
        )
      ).rows[0];
      if (!acc) throw new Error("guard row missing");
      // A row of an unknown name lives for the counting window and then starts again.
      let failures = acc.pw_failures;
      let waitUntil = acc.pw_wait_until;
      if (subject.kind === "unknown" && windowEnd(acc.window_started) <= now.getTime()) {
        failures = 0;
        waitUntil = null;
      }
      await c.query("insert into source_guard (source, window_started) values ($1, $2) on conflict do nothing", [source, now]);
      const src = (await c.query<{ failures: number; window_started: Date }>("select failures, window_started from source_guard where source = $1 for update", [source])).rows[0];
      if (!src) throw new Error("guard row missing");
      const srcExpired = windowEnd(src.window_started) <= now.getTime();
      const srcFailures = srcExpired ? 0 : src.failures;
      const refused =
        (subject.kind === "person" && acc.pw_disabled) || (waitUntil !== null && waitUntil.getTime() > now.getTime()) || srcFailures >= this.d.throttle.sourceFailureLimit;
      if (refused) return { ok: false } as const;
      const n = failures + 1;
      const id = randomUUID();
      const disable = subject.kind === "person" && n >= this.d.throttle.maxFailures;
      const wait = waitAfter(n, this.d.throttle.waitsSeconds, acc.pw_longest_wait);
      await c.query(
        `update account_guard set pw_failures = $2, pw_wait_until = $3, pw_disabled = pw_disabled or $4, pw_reservation = $5, updated_at = $6,
                window_started = case when $7 then $6 else window_started end
          where subject = $1`,
        [key, n, new Date(now.getTime() + wait * 1000), disable, id, now, subject.kind === "unknown" && windowEnd(acc.window_started) <= now.getTime()],
      );
      await c.query("update source_guard set failures = $2, window_started = case when $3 then $4 else window_started end where source = $1", [source, srcFailures + 1, srcExpired, now]);
      return { ok: true, id, subject, source } as const;
    });
  }

  /**
   * A correct password: resets only the password columns of this reservation's own count (it never touches a `factor_*` or `totp_*` column and never
   * deletes the row), clears the disable only if this reservation set it, and gives back this attempt's count at its source.
   */
  async passwordSucceeded(r: Extract<Reservation, { ok: true }>): Promise<void> {
    await this.tx(async (c) => {
      await c.query(
        `update account_guard set pw_failures = 0, pw_wait_until = null, pw_disabled = false, updated_at = $3
          where subject = $1 and pw_reservation = $2`,
        [r.subject.key, r.id, this.d.clock.now()],
      );
      await c.query("update source_guard set failures = greatest(failures - 1, 0) where source = $1", [r.source]);
    });
  }

  /** The whole sign-in completed (password and, where one is bound, the factor): the longest-wait flag of a re-enable ends (REQ-SEC-062 item 3). */
  async signinCompleted(subject: Subject): Promise<void> {
    await this.tx(async (c) => {
      await c.query("update account_guard set pw_longest_wait = false where subject = $1", [subject.key]);
    });
  }

  /** Removes rows of unknown names and sources whose counting window has ended (through the definer function; nothing else may delete). */
  async expire(): Promise<number> {
    const cutoff = new Date(this.d.clock.now().getTime() - this.d.throttle.counterWindowSeconds * 1000);
    const { rows } = await this.d.pool.query<{ n: number }>("select witan_guard_expire($1) as n", [cutoff]);
    return rows[0]?.n ?? 0;
  }

  /** Whether TOTP is disabled for the account (written by Task 14, read here and by the freshness guard). */
  async totpDisabled(handle: PersonHandle): Promise<boolean> {
    return this.tx(async (c) => {
      const { rows } = await c.query<{ totp_disabled: boolean }>("select totp_disabled from account_guard where subject = $1", [handle]);
      return rows[0]?.totp_disabled ?? false;
    });
  }

  /**
   * One TOTP attempt for an account, in one item-store transaction with the locks taken in the server's order: the person row `for share`, the record
   * row `for share` (opened here), then the guard row `for update` (Kai PI1, Cass PB1, PR3). Under that lock: refuse unchecked while a wait is in force or
   * TOTP is disabled; check the code against the steps after the last accepted one; on a match advance the step in the same statement chain, run
   * `onSuccess` (which creates the session or sets the freshness window, on this transaction) and reset the factor counter; otherwise count the
   * failure and set the next wait. The factor counter is separate from the password counter (REQ-SEC-075 item 1). `onSuccess` returning null means
   * the thing it guards is gone (a used attempt, a revoked session): nothing is committed and the attempt is answered like a wrong code.
   *
   * Seam for Task 14: at the factor cap the disable, its audit record, notice and session revocation are applied here. Until then the factor counter
   * only grows waits; `totp_disabled` is read, never written, by this task. The disable may write only the guard row held here and rows later in the lock
   * order (`src/db/lock-order.ts`, rule 4): never a record change, never the persons row `for update`.
   */
  async attemptTotp<T>(
    handle: PersonHandle,
    code: string,
    deps: { accounts: AccountRecordStore; onSuccess: (tx: PoolClient) => Promise<T | null> },
  ): Promise<FactorOutcome<T>> {
    const now = this.d.clock.now();
    const c = await this.d.pool.connect();
    let committed = false;
    try {
      await c.query("begin");
      await c.query("select set_config('witan.guard', '1', true)");
      await c.query("select 1 from persons where person_handle = $1 for share", [handle]);
      const opened = await deps.accounts.openRecord(handle, { tx: c, lock: "share" });
      if (opened.kind === "none") return { kind: "nofactor" };
      if (opened.kind !== "ok") return { kind: "unavailable" };
      // An account with no TOTP secret can never match, but its attempts are counted like any other so the response and the counters look the same.
      await c.query("insert into account_guard (subject, kind, window_started) values ($1, 'person', $2) on conflict do nothing", [handle, now]);
      const row = (
        await c.query<{ factor_failures: number; factor_wait_until: Date | null; totp_disabled: boolean; totp_last_step: string | null }>(
          "select factor_failures, factor_wait_until, totp_disabled, totp_last_step from account_guard where subject = $1 for update",
          [handle],
        )
      ).rows[0];
      if (!row) throw new Error("guard row missing");
      if (row.totp_disabled || (row.factor_wait_until !== null && row.factor_wait_until.getTime() > now.getTime())) return { kind: "refused" };
      const last = row.totp_last_step === null ? null : Number(row.totp_last_step);
      const step = opened.record.totp ? matchTotp(opened.record.totp.secret, code, now.getTime(), last) : null;
      if (step !== null && (await advanceStep(c, handle, step))) {
        await this.d.step?.("after_factor_verified");
        const value = await deps.onSuccess(c);
        if (value !== null) {
          await c.query("update account_guard set factor_failures = 0, factor_wait_until = null, updated_at = $2 where subject = $1", [handle, now]);
          await c.query("commit");
          committed = true;
          return { kind: "ok", value };
        }
        return { kind: "wrong" };
      }
      const n = row.factor_failures + 1;
      const wait = waitAfter(n, this.d.throttle.waitsSeconds, false);
      await c.query("update account_guard set factor_failures = $2, factor_wait_until = $3, updated_at = $4 where subject = $1", [handle, n, new Date(now.getTime() + wait * 1000), now]);
      await c.query("commit");
      committed = true;
      return { kind: "wrong" };
    } finally {
      await rollbackAndRelease(c, committed);
    }
  }

  /** Whether an assertion ceremony may start now for this owner and source (no wait in force, the source under its limit). Counts nothing. */
  async assertionAllowed(owner: ChallengeOwner, source: string, handle: PersonHandle): Promise<boolean> {
    const now = this.d.clock.now();
    const o = OWNER_SQL[owner.kind];
    return this.tx(async (c) => {
      const { rows } = await c.query<{ assertion_wait_until: Date | null }>(`select assertion_wait_until from ${o.table} where id = $1 and ${o.live}`, [owner.id, now]);
      const row = rows[0];
      if (!row) return false;
      // At sign-in the count and the wait are the account's (they outlast the attempt); at step-up they are the page session's.
      const waitUntil = owner.kind === "attempt" ? ((await c.query<{ w: Date | null }>("select assertion_wait_until as w from account_guard where subject = $1", [handle])).rows[0]?.w ?? null) : row.assertion_wait_until;
      if (waitUntil !== null && waitUntil.getTime() > now.getTime()) return false;
      const src = (await c.query<{ failures: number; window_started: Date }>("select failures, window_started from source_guard where source = $1", [source])).rows[0];
      const expired = !src || src.window_started.getTime() + this.d.throttle.counterWindowSeconds * 1000 <= now.getTime();
      return expired || (src?.failures ?? 0) < this.d.throttle.sourceFailureLimit;
    });
  }

  /**
   * One passkey assertion for an account, in one transaction with the locks in the server's order (person share, record share, then the owner row and the
   * source row for update). The challenge is used up first, whether or not the assertion then verifies; the credential must be one of this account's own
   * whatever the client sent. A failure is counted on the owner (the page session or sign-in attempt that holds the challenge) and on the source as a
   * wait, never towards any disable (REQ-SEC-075 item 3). A regression of the signature counter raises the content-free alert in the same transaction.
   */
  async attemptAssertion<T>(handle: PersonHandle, a: AssertionAttempt<T>): Promise<FactorOutcome<T>> {
    const now = this.d.clock.now();
    const o = OWNER_SQL[a.owner.kind];
    const windowMs = this.d.throttle.counterWindowSeconds * 1000;
    const c = await this.d.pool.connect();
    let committed = false;
    let alert = false;
    let outcome: FactorOutcome<T> = { kind: "wrong" };
    try {
      await c.query("begin");
      await c.query("select set_config('witan.guard', '1', true)");
      await c.query("select 1 from persons where person_handle = $1 for share", [handle]);
      const opened = await a.accounts.openRecord(handle, { tx: c, lock: "share" });
      if (opened.kind === "none") return { kind: "nofactor" };
      if (opened.kind !== "ok") return { kind: "unavailable" };
      // At sign-in the failures are counted on the account's guard row, locked here (the order is persons, record, guard, owner, source), so that a new
      // attempt goes on from them (Sol I6). At step-up they are counted on the page session, as before.
      const onAccount = a.owner.kind === "attempt";
      let account: { assertion_failures: number; assertion_wait_until: Date | null } | undefined;
      if (onAccount) {
        await c.query("insert into account_guard (subject, kind, window_started) values ($1, 'person', $2) on conflict do nothing", [handle, now]);
        account = (await c.query<{ assertion_failures: number; assertion_wait_until: Date | null }>("select assertion_failures, assertion_wait_until from account_guard where subject = $1 for update", [handle])).rows[0];
      }
      const ownerRow = (await c.query<{ assertion_failures: number; assertion_wait_until: Date | null }>(`select assertion_failures, assertion_wait_until from ${o.table} where id = $1 and ${o.live} for update`, [a.owner.id, now])).rows[0];
      if (!ownerRow) return { kind: "refused" };
      const owner = account ?? ownerRow;
      await c.query("insert into source_guard (source, window_started) values ($1, $2) on conflict do nothing", [a.source, now]);
      const src = (await c.query<{ failures: number; window_started: Date }>("select failures, window_started from source_guard where source = $1 for update", [a.source])).rows[0];
      if (!src) throw new Error("guard row missing");
      const srcExpired = src.window_started.getTime() + windowMs <= now.getTime();
      const srcFailures = srcExpired ? 0 : src.failures;
      if ((owner.assertion_wait_until !== null && owner.assertion_wait_until.getTime() > now.getTime()) || srcFailures >= this.d.throttle.sourceFailureLimit) return { kind: "refused" };

      let verified = false;
      const used = await c.query(
        `update webauthn_challenges set used_at = $2
          where challenge_hash = $1 and purpose = $3 and used_at is null and expires_at > $2 and ${a.owner.kind === "session" ? "session_id" : "attempt_id"} = $4`,
        [a.challengeHash, now, a.purpose, a.owner.id],
      );
      const entry = opened.record.passkeys.find((p) => p.credentialId === a.credentialId);
      if ((used.rowCount ?? 0) === 1 && entry) {
        await c.query("insert into passkey_state (credential_ref, person_handle) values ($1, $2) on conflict do nothing", [entry.ref, handle]);
        const st = (await c.query<{ sign_count: string }>("select sign_count from passkey_state where credential_ref = $1 and person_handle = $2 for update", [entry.ref, handle])).rows[0];
        const verdict = st ? await a.verify(entry, Number(st.sign_count)) : ({ kind: "failed" } as const);
        if (verdict.kind === "regression") alert = true;
        if (verdict.kind === "ok") {
          await c.query("update passkey_state set sign_count = $2, flags = $3, last_used = $4 where credential_ref = $1", [entry.ref, verdict.counter, verdict.flags, now]);
          await this.d.step?.("after_factor_verified");
          const value = await a.onSuccess(c);
          if (value === null) return { kind: "wrong" };
          if (onAccount) await c.query("update account_guard set assertion_failures = 0, assertion_wait_until = null where subject = $1", [handle]);
          else await c.query(`update ${o.table} set assertion_failures = 0, assertion_wait_until = null where id = $1`, [a.owner.id]);
          verified = true;
          outcome = { kind: "ok", value };
        }
      }
      if (!verified) {
        const n = owner.assertion_failures + 1;
        const wait = waitAfter(n, this.d.throttle.waitsSeconds, false);
        if (onAccount) await c.query("update account_guard set assertion_failures = $2, assertion_wait_until = $3 where subject = $1", [handle, n, new Date(now.getTime() + wait * 1000)]);
        else await c.query(`update ${o.table} set assertion_failures = $2, assertion_wait_until = $3 where id = $1`, [a.owner.id, n, new Date(now.getTime() + wait * 1000)]);
        await c.query("update source_guard set failures = $2, window_started = case when $3 then $4 else window_started end where source = $1", [a.source, srcFailures + 1, srcExpired, now]);
      }
      // The alert of a regression is content-free and is written on this transaction: it commits with the bookkeeping of the failure, or neither does, so it
      // cannot be lost on its own (a failed write ends the request in an error and the attempt is not kept; fix round 1, item 9, Rex I4).
      if (alert) await bumpIntegrityAlert(c, "passkey_counter", "", now);
      await c.query("commit");
      committed = true;
      return outcome;
    } finally {
      await rollbackAndRelease(c, committed);
    }
  }
}
