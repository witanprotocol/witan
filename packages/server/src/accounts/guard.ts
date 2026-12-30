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
// The cap (Task 3R, REQ-SEC-062 item 3, REQ-AUD-023): the reservation that reaches the cap does not disable. It sets `pw_cap_reservation` and `pw_cap_at`,
// leaves `pw_failures` at L minus 1 and commits before the check. Every attempt on that account is then refused unchecked until the check ends: a correct
// password clears the cap reservation; a wrong one runs the DISABLE TRANSACTION, which sets the disable and appends `account.password_disable` as its last
// statement, in one transaction. If that does not commit, the attempt is answered as failed and the cap reservation stays, so every later attempt is refused
// unchecked, and the next attempt or the hourly tick after 60 seconds runs the disable again. No attempt is checked between the cap and a committed disable
// with its record, and `pw_disabled` is never set without its record. Only the re-enable paths of Task 14 ever set it back to false.
//
// No password path writes a `factor_*` or `totp_*` column, and nothing deletes the guard row of a real account (the app role has no delete grant).
//
// The setup page (REQ-PRIN-029 item 4.3, decisions #315 and #316) runs the same reservation on its own counter, the `su_*` columns: the same waits, its own
// consecutive count and wait, no cap, and for a name that leads to no account a row of its own under the label `witan/v1/builtin-setup-guard`. A setup
// attempt never reads or writes a `pw_*` column and a sign-in never a `su_*` one, so neither page delays the other; the source row stays shared.
import { rollbackAndRelease } from "../db/release.js";
import type { DirectoryFacts, PersonHandle } from "../directory/types.js";
import { createHmac, randomBytes, randomUUID, timingSafeEqual } from "node:crypto";
import type { Pool, PoolClient } from "pg";
import { raiseAlert } from "../alerts/raise.js";
import type { Clock } from "../clock.js";
import { lp } from "../crypto/encoding.js";
import type { KeyService } from "../crypto/key-service.js";
import { actions, AuditUnavailable, factorRefFromStore, newFactorRef, withAuditedTx, withAuditRetries, type Audit, type AuditEntry, type AppendedHead } from "../audit/index.js";
import type { Sessions } from "../auth/sessions.js";
import { failureClass } from "../authz/context.js";
import { freshnessHeldUntil, passwordHeldNow } from "./hold.js";
import { epochHolds } from "./issue.js";
import { notify } from "./notices.js";
import type { PasskeyEntry, PersonRecord } from "./record.js";
import type { PasskeyBegin, PasskeySignins } from "./passkey-signin.js";
import type { AccountRecordStore } from "./store.js";
import { advanceStep, matchTotp } from "./totp.js";
import { counterRegressed, dummyPasskeyEntry, issueChallenge, OWNER_COLUMN, type ChallengeOwner, type ChallengePurpose, type Verdict } from "./webauthn.js";
import { keyForm } from "./name.js";
import { ipv6Prefix } from "./source.js";
import { DEFAULT_UNKNOWN_ROW_CAP, UNKNOWN_RECOUNT_MS, waitAfter, type ThrottleConfig } from "./waits.js";

/** The one row that unknown names share once there are too many of them: one for password sign-in, one for the setup page (REQ-CRYPT-111 item 3). */
const OVERFLOW_SUBJECT = "unknown-overflow";
const SETUP_OVERFLOW_SUBJECT = "unknown-setup-overflow";

export type Subject = { kind: "person" | "unknown"; key: string };

/** The named points of the guard's test hook (the test build's fault seam only). */
export type GuardStep = "after_factor_verified" | "after_status_read";

export interface GuardDeps {
  pool: Pool;
  clock: Clock;
  keys: Pick<KeyService, "lookupKey" | "serving" | "guardMac" | "setupGuardMac">;
  throttle: ThrottleConfig;
  /** The audit log's append path: the cap disable writes its record through it (Task 3R). */
  audit: Pick<Audit, "beginFloor" | "append" | "afterCommit" | "newActionId">;
  /** One content-free line (a fixed phrase and a failure class) when the cap disable does not commit. */
  log?: (message: string) => void;
  /**
   * Test hook, called at named points inside a verification transaction: `after_factor_verified`, and (slice 2d) `after_status_read`, after an assertion
   * read the account's status and erasure block on its transaction and before the owner row is locked. Absent in the release entry point.
   */
  step?: (name: GuardStep) => Promise<void> | void;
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
  /** The erasure-aware directory's facts, read on the verification's transaction (slice 2d, Kai I6): a disabled or erasing account gets no session. */
  facts: (handle: PersonHandle, tx: PoolClient) => Promise<DirectoryFacts>;
  /**
   * Runs on the verification's transaction; null means what it guards is gone and nothing is committed. `ctx.heldUntil` is set when the passkey just
   * verified is held (REQ-SEC-077 item 4): the caller then does not start the freshness window.
   */
  onSuccess: (tx: PoolClient, ctx: VerifiedContext) => Promise<T | null>;
}

/** Slice 2d: a passkey sign-in with no account name. The handle, if any, comes from the credential's `builtin-cred` entry, never from the client. */
export interface PasskeySigninAttempt<T> {
  accounts: AccountRecordStore;
  /** The `passkey_signins` owner of the challenge. */
  owner: ChallengeOwner;
  challengeHash: string;
  source: string;
  credentialId: string;
  /** The assertion's user handle as the client sent it (base64url), or null when it sent none. */
  userHandle: string | null;
  verify: (entry: PasskeyEntry, storedCounter: number) => Promise<Verdict>;
  /** The erasure-aware directory's facts, read on the verification's transaction. */
  facts: (handle: PersonHandle, tx: PoolClient) => Promise<DirectoryFacts>;
  /** Runs on the verification's transaction for the account the credential belongs to; null counts as a failure. */
  onSuccess: (tx: PoolClient, ctx: VerifiedContext, handle: PersonHandle, entry: PasskeyEntry) => Promise<T | null>;
}

type AnyAssertion<T> = Omit<AssertionAttempt<T>, "onSuccess"> & {
  userHandle: string | null;
  onSuccess: (tx: PoolClient, ctx: VerifiedContext, handle: PersonHandle, entry: PasskeyEntry) => Promise<T | null>;
};

/** The assertion's user handle names the record's WebAuthn user ID: present, 32 bytes, and equal in constant time (Kai N4). */
function userHandleMatches(userHandle: string | null, record: PersonRecord | null): boolean {
  const sent = Buffer.from(userHandle ?? "", "base64url");
  const own = Buffer.from(record?.webauthnUserId ?? "", "base64url");
  const a = sent.length === 32 ? sent : Buffer.alloc(32);
  const b = own.length === 32 ? own : Buffer.alloc(32, 1);
  return timingSafeEqual(a, b) && sent.length === 32 && own.length === 32;
}

/** What a verification tells the code that starts a session or a window: whether the factor it used is held, and until when. */
export interface VerifiedContext {
  heldUntil: Date | null;
  /** The factor is held, whatever the role (REQ-SEC-080 item 4): the session or step-up it starts must not authorise a password change. */
  passwordHeld: boolean;
}

// Owner tables: the row an assertion's failures are counted on, and the condition for it to still be usable. Fixed text, never built from input.
const OWNER_SQL = {
  attempt: { table: "signin_attempts", live: "used_at is null and expires_at > $2" },
  // Slice 2d: the owner of a passkey sign-in (REQ-SEC-074 item 2), live as a password sign-in attempt is.
  // An assertion runs only on an owner one verify has claimed (Kai I1): `claimPasskeySignin`.
  passkey: { table: "passkey_signins", live: "claimed_at is not null and used_at is null and expires_at > $2" },
  session: { table: "page_sessions", live: "revoked_at is null and session_kind = 'full' and created_at > $2::timestamptz - interval '24 hours' and (expires_at is null or expires_at > $2)" },
} as const;

/**
 * `cap`: this reservation reached the cap, so a wrong password must run the disable transaction (`passwordFailed`). `setupFailures`: the count of failed
 * setup attempts after this one was counted (REQ-PRIN-029 item 4.3); it moves only for a setup attempt.
 */
export type Reservation =
  | { ok: true; id: string; subject: Subject; source: string; cap: boolean; setupFailures: number }
  | { ok: false };

/** An options request's passkey sign-in owner with its new live challenge, or a refusal with a wait (slice 2d). */
export type PasskeyBegun = (Extract<PasskeyBegin, { ok: true }> & { challenge: Uint8Array<ArrayBuffer> }) | Extract<PasskeyBegin, { ok: false }>;

/** How long a cap reservation may stand before a later attempt or the hourly tick runs its disable again: the check it belongs to has long ended. */
export const CAP_RETRY_AFTER_MS = 60_000;

type Reserved = Reservation | { ok: false; staleCap: { id: string } };

/** What one TOTP attempt needs from its caller. */
export interface TotpAttemptDeps<T> {
  accounts: AccountRecordStore;
  sessions: Pick<Sessions, "revokeSessionsFor">;
  /**
   * The password epoch the sign-in verified (its own, or the one its attempt row holds; null for an attempt from before epochs). When given, it is compared
   * with the opened record before the code is checked or anything is counted: a sign-in whose password was replaced meanwhile is answered as a wrong code
   * and costs the holder's factor counter nothing (BP-34, #248).
   */
  verifiedEpoch?: number | null;
  onSuccess: (tx: PoolClient, ctx: VerifiedContext) => Promise<T | null>;
}

export class Guard {
  constructor(private readonly d: GuardDeps) {}

  /**
   * The rows of unknown names, as this guard last knew them (decision 262): read by every reservation with no statement and no lock, raised by this guard's
   * own new rows as they commit, and set by `recountUnknown`. `admitted` counts this guard's own new rows, so a recount keeps those that commit while it scans.
   * Until a recount succeeds (a failed one at start, or none yet) the count is unknown (null), never zero: every fresh unknown name then shares the overflow
   * row (Sol round 2 Z2, decision 265).
   */
  private unknownRows: number | null = null;
  private admitted = 0;

  private rowCap(): number {
    return this.d.throttle.unknownRowCap ?? DEFAULT_UNKNOWN_ROW_CAP;
  }

  /** The count the cap is checked against (for tests and diagnostics). */
  cachedUnknownRows(): number | null {
    return this.unknownRows;
  }

  /**
   * Recounts the rows of unknown names with a bounded scan (it stops at the cap plus one), off the request path: at start, on a timer and after each
   * expiry. A row this guard adds while the scan runs is kept (it may be counted twice until the next recount, which only reaches the cap sooner).
   */
  async recountUnknown(): Promise<number> {
    const before = this.admitted;
    const n = await this.tx(
      async (c) => (await c.query<{ n: number }>("select count(*)::int as n from (select 1 from account_guard where kind = 'unknown' limit $1) t", [this.rowCap() + 1])).rows[0]?.n ?? 0,
    );
    this.unknownRows = n + (this.admitted - before);
    return this.unknownRows;
  }

  /** Recounts every `intervalMs` until the returned function is called (decision 262); a failed recount is logged and the next one tries again. */
  startRecount(intervalMs: number = UNKNOWN_RECOUNT_MS): () => void {
    const timer = setInterval(() => {
      void this.recountUnknown().catch((e: unknown) => this.d.log?.(`guard recount failed: ${failureClass(e)}`));
    }, intervalMs);
    timer.unref();
    return () => clearInterval(timer);
  }

  private admittedOne(): void {
    if (this.unknownRows !== null) this.unknownRows += 1;
    this.admitted += 1;
  }

  /**
   * A real account's subject is its person handle; a name that matches no account is keyed by an HMAC under the lookup key, never by the name, with the
   * label of the password counter or, for the setup page (`setup`), of the setup counter (REQ-CRYPT-111 item 3).
   */
  subjectFor(name: string, handle: PersonHandle | null, opts: { setup?: boolean } = {}): Subject {
    if (handle !== null) return { kind: "person", key: handle };
    return { kind: "unknown", key: opts.setup === true ? this.d.keys.setupGuardMac(keyForm(name)) : this.d.keys.guardMac(keyForm(name)) };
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

  /** A transaction of the guard whose failure is logged by class and never changes the caller's answer. Returns whether it committed. */
  private async quietly(what: string, fn: (c: PoolClient) => Promise<void>): Promise<boolean> {
    try {
      await this.tx(fn);
      return true;
    } catch (e) {
      this.d.log?.(`${what}: ${failureClass(e)}`);
      return false;
    }
  }

  /**
   * Slice 2d: the passkey sign-in owner of an options request (REQ-SEC-074 item 2). A live owner behind the cookie is reused first, its row locked before
   * any source row, the order the verify takes them in (`LOCK_ORDER`; Kai I2, Remy I-R1): reuse changes no count, so it needs no source lock. Only a new
   * owner takes the source's row for update, held across the limit check, the count and the insert, so that one source holds at most
   * `PASSKEY_SIGNINS_PER_SOURCE` live owners however many requests run at once (Kai I5, N2), and a source at its failure limit gets no new owner
   * (REQ-SEC-074 item 8). The owner's one live challenge is replaced on this transaction, under the owner's row lock, so that concurrent requests on one
   * cookie leave one live challenge (Rex 4, Sol 2). Reads and writes no account's row.
   */
  async beginPasskeySignin(signins: PasskeySignins, token: string | null, source: string, returnTo: string): Promise<PasskeyBegun> {
    const now = this.d.clock.now();
    return this.tx(async (c) => {
      let begun = token ? await signins.reuse(c, token, source, returnTo) : null;
      if (!begun) {
        await c.query("insert into source_guard (source, window_started) values ($1, $2) on conflict do nothing", [source, now]);
        const src = (await c.query<{ failures: number; window_started: Date }>("select failures, window_started from source_guard where source = $1 for update", [source])).rows[0];
        if (src && src.window_started.getTime() + this.d.throttle.counterWindowSeconds * 1000 > now.getTime() && src.failures >= this.d.throttle.sourceFailureLimit) return { ok: false, refused: "wait" };
        begun = await signins.create(c, source, returnTo);
      }
      if (!begun.ok) return begun;
      const { bytes } = await issueChallenge(c, this.d.clock, "signin", { kind: "passkey", id: begun.id });
      return { ...begun, challenge: bytes };
    });
  }

  /**
   * Whether this source is already over its limit (fix round 3, item 3, Sol I2): a read of the source's own row, nothing else. It tells the caller only
   * what the source did itself, never anything about an account, so the page can refuse such a request before it takes a place in the hash gate and
   * without the dummy hash (REQ-SEC-062 item 5 is about an account's state; no account is looked at here). The same condition `reservePassword` refuses on.
   */
  async sourceBlocked(source: string): Promise<boolean> {
    const now = this.d.clock.now().getTime();
    // Through `tx`: the guard tables are readable only with the guard setting (migration 0037), which `tx` applies.
    const row = await this.tx(async (c) => (await c.query<{ failures: number; window_started: Date }>("select failures, window_started from source_guard where source = $1", [source])).rows[0]);
    return !!row && row.window_started.getTime() + this.d.throttle.counterWindowSeconds * 1000 > now && row.failures >= this.d.throttle.sourceFailureLimit;
  }

  /**
   * The atomic step before a password check. Returns a reservation to verify against, or `{ ok: false }` when the attempt must be refused without
   * checking the password and without counting (a wait in force, a disabled account, a source over its limit). `setup`: an attempt of the setup page
   * (REQ-PRIN-029 item 4.3, #277 item 8, #315): the same steps on the setup counter instead of the password counter, with the waits and the source limit of
   * REQ-SEC-062 items 1 and 2, and the setup count. Neither the password counter's wait, the disable of item 3 nor a cap reservation refuses it, and it
   * writes none of them; the subject of an unknown name must be the setup one (`subjectFor` with `setup`).
   */
  async reservePassword(subject: Subject, source: string, opts: { setup?: boolean } = {}): Promise<Reservation> {
    const r = await this.reserve(subject, source, opts.setup === true);
    if ("staleCap" in r) {
      // A cap reservation older than 60 seconds belongs to an attempt whose disable never committed: this attempt is refused as a failed check, and the
      // disable is tried again (an unreachable audit log leaves everything as it was and the next attempt tries once more).
      await this.disableAtCap(subject, r.staleCap.id);
      return { ok: false };
    }
    return r;
  }

  private async reserve(subject: Subject, source: string, setup: boolean): Promise<Reserved> {
    const now = this.d.clock.now();
    const windowEnd = (started: Date): number => started.getTime() + this.d.throttle.counterWindowSeconds * 1000;
    let fresh = false;
    const out = await this.tx(async (c) => {
      let key = subject.key;
      // The same reads for a known and an unknown subject (REQ-SEC-062 item 5: the same storage work up to the password check). A source already over its
      // limit stops both kinds here, after the one read of its row (a peek without a lock: the attempt would be refused anyway), so a source that reached its
      // limit after the page's own check gets the same work for every name, and no guard row is written or locked for it (BP-45, Sol round 2 finding 2).
      // Then only an unknown name acts on the reads: it makes a row only while there are fewer than the cap of such rows; past it, new names share one row
      // (fix round 1, item 11, Sol 3). The cap is checked on the count this guard keeps in memory: no statement, no scan and no lock, the same for every name
      // (BP-45 finding 3; F2, decision 262: the cap is soft, see `DEFAULT_UNKNOWN_ROW_CAP`).
      const peek = (await c.query<{ failures: number; window_started: Date }>("select failures, window_started from source_guard where source = $1", [source])).rows[0];
      if (peek && windowEnd(peek.window_started) > now.getTime() && peek.failures >= this.d.throttle.sourceFailureLimit) return { ok: false } as const;
      const have = await c.query("select 1 from account_guard where subject = $1", [key]);
      if (subject.kind === "unknown" && have.rowCount === 0 && (this.unknownRows === null || this.unknownRows >= this.rowCap())) key = setup ? SETUP_OVERFLOW_SUBJECT : OVERFLOW_SUBJECT;
      const made = await c.query("insert into account_guard (subject, kind, window_started) values ($1, $2, $3) on conflict do nothing", [key, subject.kind, now]);
      fresh = subject.kind === "unknown" && made.rowCount === 1;
      const acc = (
        await c.query<{
          pw_failures: number;
          pw_wait_until: Date | null;
          pw_disabled: boolean;
          pw_longest_wait: boolean;
          window_started: Date;
          pw_cap_reservation: string | null;
          pw_cap_at: Date | null;
          su_failures: number;
          su_wait_until: Date | null;
        }>("select pw_failures, pw_wait_until, pw_disabled, pw_longest_wait, window_started, pw_cap_reservation, pw_cap_at, su_failures, su_wait_until from account_guard where subject = $1 for update", [key])
      ).rows[0];
      if (!acc) throw new Error("guard row missing");
      // A row of an unknown name lives for the counting window and then starts again. A setup attempt reads only the setup counter: the password counter's
      // wait, its disable and its cap reservation are not its business (REQ-PRIN-029 item 4.3).
      let failures = setup ? acc.su_failures : acc.pw_failures;
      let waitUntil = setup ? acc.su_wait_until : acc.pw_wait_until;
      let capReservation = setup ? null : acc.pw_cap_reservation;
      if (subject.kind === "unknown" && windowEnd(acc.window_started) <= now.getTime()) {
        failures = 0;
        waitUntil = null;
        capReservation = null;
      }
      await c.query("insert into source_guard (source, window_started) values ($1, $2) on conflict do nothing", [source, now]);
      const src = (await c.query<{ failures: number; window_started: Date }>("select failures, window_started from source_guard where source = $1 for update", [source])).rows[0];
      if (!src) throw new Error("guard row missing");
      const srcExpired = windowEnd(src.window_started) <= now.getTime();
      const srcFailures = srcExpired ? 0 : src.failures;
      const refused =
        (subject.kind === "person" && acc.pw_disabled && !setup) || (waitUntil !== null && waitUntil.getTime() > now.getTime()) || srcFailures >= this.d.throttle.sourceFailureLimit;
      // While a cap reservation stands, every attempt on the account is refused without checking and without counting.
      if (capReservation !== null && acc.pw_cap_at !== null && now.getTime() - acc.pw_cap_at.getTime() >= CAP_RETRY_AFTER_MS) return { ok: false, staleCap: { id: capReservation } } as const;
      if (refused || capReservation !== null) return { ok: false } as const;
      const n = failures + 1;
      const id = randomUUID();
      const cap = !setup && n >= this.d.throttle.maxFailures;
      const restart = subject.kind === "unknown" && windowEnd(acc.window_started) <= now.getTime();
      if (setup) {
        // The setup counter: its own count and wait, never the longest wait of a re-enable, which belongs to the password (REQ-SEC-062 item 3). The same
        // statement counts on `setup_failures`, for every subject kind, and the counting window never starts that count again (REQ-CRYPT-111 item 12.2).
        const counted = await c.query<{ setup_failures: number }>(
          `update account_guard set su_failures = $2, su_wait_until = $3, su_reservation = $4, updated_at = $5,
                  window_started = case when $6 then $5 else window_started end, setup_failures = setup_failures + 1
            where subject = $1 returning setup_failures`,
          [key, n, new Date(now.getTime() + waitAfter(n, this.d.throttle.waitsSeconds, false) * 1000), id, now, restart],
        );
        await c.query("update source_guard set failures = $2, window_started = case when $3 then $4 else window_started end where source = $1", [source, srcFailures + 1, srcExpired, now]);
        return { ok: true, id, subject: { kind: subject.kind, key }, source, cap: false, setupFailures: counted.rows[0]?.setup_failures ?? 0 } as const;
      }
      const wait = waitAfter(n, this.d.throttle.waitsSeconds, acc.pw_longest_wait);
      // At the cap the count stays at L minus 1 and the cap reservation is set instead of the disable: the disable and its record commit together
      // after the check (`passwordFailed`), never alone.
      await c.query(
        `update account_guard set pw_failures = $2, pw_wait_until = $3, pw_reservation = $4, updated_at = $5,
                pw_cap_reservation = $7, pw_cap_at = $8, window_started = case when $6 then $5 else window_started end
          where subject = $1`,
        [key, cap ? failures : n, new Date(now.getTime() + wait * 1000), id, now, restart, cap ? id : null, cap ? now : null],
      );
      await c.query("update source_guard set failures = $2, window_started = case when $3 then $4 else window_started end where source = $1", [source, srcFailures + 1, srcExpired, now]);
      return { ok: true, id, subject: { kind: subject.kind, key }, source, cap, setupFailures: 0 } as const;
    });
    if (fresh) this.admittedOne();
    return out;
  }

  /**
   * Counts one failure on the typed name's own counter (the `guardMac` row), and nothing else: no `source_guard` increment, no reservation, no disable.
   * Used when a lookup entry led to a record whose name is not the typed one (REQ-CRYPT-111 item 3): the typed name leads to no account, so its own row
   * takes the failure and the reservation on the pointed-at account is given back (`passwordGiveBack`, `setupGiveBack`). `setup`: the typed name's setup
   * counter instead (its own row, under the setup label), for the setup page. Never throws past the caller's answer: a failure is logged and ignored.
   */
  async countNameFailure(name: string, opts: { setup?: boolean } = {}): Promise<void> {
    const setup = opts.setup === true;
    const key = this.subjectFor(name, null, { setup }).key;
    const now = this.d.clock.now();
    let fresh = false;
    const counted = await this.quietly("name failure not counted", async (c) => {
      fresh = (await c.query("insert into account_guard (subject, kind, window_started) values ($1, 'unknown', $2) on conflict do nothing", [key, now])).rowCount === 1;
      const row = (
        await c.query<{ pw_failures: number; su_failures: number; window_started: Date; pw_longest_wait: boolean }>(
          "select pw_failures, su_failures, window_started, pw_longest_wait from account_guard where subject = $1 for update",
          [key],
        )
      ).rows[0];
      if (!row) return;
      const expired = row.window_started.getTime() + this.d.throttle.counterWindowSeconds * 1000 <= now.getTime();
      const n = (expired ? 0 : setup ? row.su_failures : row.pw_failures) + 1;
      const wait = new Date(now.getTime() + waitAfter(n, this.d.throttle.waitsSeconds, !setup && row.pw_longest_wait) * 1000);
      await c.query(
        setup
          ? "update account_guard set su_failures = $2, su_wait_until = $3, updated_at = $4, window_started = case when $5 then $4 else window_started end where subject = $1"
          : "update account_guard set pw_failures = $2, pw_wait_until = $3, updated_at = $4, window_started = case when $5 then $4 else window_started end where subject = $1",
        [key, n, wait, now, expired],
      );
    });
    if (counted && fresh) this.admittedOne();
  }

  /**
   * A correct password: resets only the password columns of this reservation's own count and clears its cap reservation, if it holds one (it never
   * touches a `factor_*` or `totp_*` column, never deletes the row and never sets or clears `pw_disabled`), and gives back this attempt's count at its source.
   */
  async passwordSucceeded(r: Extract<Reservation, { ok: true }>): Promise<void> {
    await this.tx(async (c) => {
      await c.query(
        `update account_guard set pw_failures = 0, pw_wait_until = null, pw_cap_reservation = null, pw_cap_at = null, updated_at = $3
          where subject = $1 and pw_reservation = $2`,
        [r.subject.key, r.id, this.d.clock.now()],
      );
      await c.query("update source_guard set failures = greatest(failures - 1, 0) where source = $1", [r.source]);
    });
  }

  /**
   * Gives back a password reservation whose password was never checked (REQ-CRYPT-111 item 3, #108), for the reasons of `setupGiveBack`: the lookup entry led
   * to a record of another name, or the key service stopped before the record could be read. An outage gives back a known and an unknown name alike, so what
   * follows tells them apart no more than before (REQ-SEC-062 item 5). One failure less, also when a later attempt has counted since; the wait and the cap
   * reservation go only where they are still this reservation's own (a reservation is made only when no wait is in force, so there is no earlier wait to
   * put back). At the cap the count was not raised, and without its cap reservation the disable never runs. The source keeps its count. Never throws, so a
   * lost database changes no answer: a failure is logged and the count stays.
   */
  async passwordGiveBack(r: Extract<Reservation, { ok: true }>): Promise<void> {
    await this.quietly("password reservation not given back", async (c) => {
      await c.query(
        `update account_guard set pw_failures = greatest(pw_failures - $3, 0),
                pw_wait_until = case when pw_reservation = $2 then null else pw_wait_until end,
                pw_cap_at = case when pw_cap_reservation = $2 then null else pw_cap_at end,
                pw_cap_reservation = case when pw_cap_reservation = $2 then null else pw_cap_reservation end, updated_at = $4
          where subject = $1`,
        [r.subject.key, r.id, r.cap ? 0 : 1, this.d.clock.now()],
      );
    });
  }

  /**
   * A setup attempt whose code verified (REQ-PRIN-029 item 4.3: a failed attempt is one whose code is not verified): as `passwordSucceeded` on the setup
   * counter, and the setup count this reservation raised is given back. It never touches the password counter. Completion then starts every count again
   * in its own transaction.
   */
  async setupVerified(r: Extract<Reservation, { ok: true }>): Promise<void> {
    await this.tx(async (c) => {
      await c.query(
        `update account_guard set su_failures = 0, su_wait_until = null, su_reservation = null, setup_failures = greatest(setup_failures - 1, 0), updated_at = $3
          where subject = $1 and su_reservation = $2`,
        [r.subject.key, r.id, this.d.clock.now()],
      );
      await c.query("update source_guard set failures = greatest(failures - 1, 0) where source = $1", [r.source]);
    });
  }

  /**
   * Gives back a setup reservation whose code was never checked: its count on the setup counter and toward voiding, also when a later attempt has counted
   * since, and the wait where it is still this reservation's own. The wait is checked before the record is opened (REQ-CRYPT-111 item 5), so the account has
   * counted before the setup page knows whether the record can be read or holds the typed name. Used when (1) the lookup entry led to a record of another
   * name (items 2 and 3): the name leads to no account, so a stale entry never makes that account wait nor voids its code (Rex round 2), and the caller
   * counts the failure on the typed name (`countNameFailure` with `setup`); and (2) the record could not be read because the key service stopped serving:
   * an outage is not a failed attempt, for a known and an unknown name alike. The source keeps its count, as at sign-in. Never throws, as `passwordGiveBack`.
   */
  async setupGiveBack(r: Extract<Reservation, { ok: true }>): Promise<void> {
    await this.quietly("setup reservation not given back", async (c) => {
      await c.query(
        `update account_guard set su_failures = greatest(su_failures - 1, 0), setup_failures = greatest(setup_failures - 1, 0),
                su_wait_until = case when su_reservation = $2 then null else su_wait_until end, updated_at = $3
          where subject = $1`,
        [r.subject.key, r.id, this.d.clock.now()],
      );
    });
  }

  /**
   * A reservation whose password turned out wrong. At the cap this runs the disable transaction; elsewhere there is nothing to do (the failure was
   * counted when the reservation was made). A disable that does not commit leaves the cap reservation in place and the attempt is answered as failed:
   * it never throws to the caller (REQ-SEC-062 item 3).
   */
  async passwordFailed(r: Extract<Reservation, { ok: true }>): Promise<void> {
    if (r.cap) await this.disableAtCap(r.subject, r.id);
  }

  /**
   * The disable transaction (Task 3R): conditional on the cap reservation `id`, sets the count to L and the disable and clears the reservation, and for a
   * real account appends `account.password_disable` as the last statement; the floor is raised after the commit. A row of an unknown name runs the same
   * transaction without a record. A reservation that is no longer there (a correct password cleared it, another caller disabled first) changes nothing.
   * Any failure is logged by class and swallowed: the cap reservation stays and a later attempt or the hourly tick tries again.
   */
  private async disableAtCap(subject: Subject, id: string): Promise<boolean> {
    try {
      return await withAuditedTx(
        this.d.audit as Audit,
        this.d.pool,
        async (c, tx) => {
          const now = this.d.clock.now();
          const r = await c.query(
            `update account_guard set pw_failures = $3, pw_disabled = true, pw_cap_reservation = null, pw_cap_at = null, updated_at = $4
              where subject = $1 and pw_cap_reservation = $2`,
            [subject.key, id, this.d.throttle.maxFailures, now],
          );
          if ((r.rowCount ?? 0) === 0) return false;
          if (subject.kind === "person") await tx.append(actions.accountPasswordDisable({ subject: subject.key as PersonHandle }));
          return true;
        },
        {
          begin: async (c) => {
            await c.query("begin isolation level repeatable read");
            await c.query("select set_config('witan.guard', '1', true)");
          },
        },
      );
    } catch (e) {
      this.d.log?.(`password cap disable did not commit: ${failureClass(e)}`);
      return false;
    }
  }

  /**
   * The hourly tick: runs the disable again for every cap reservation older than 60 seconds (a process that stopped between the reservation and the
   * check, or an append that was unavailable). Returns how many disables committed.
   */
  async retryStaleCaps(factor?: { accounts: AccountRecordStore; sessions: Pick<Sessions, "revokeSessionsFor"> }): Promise<number> {
    const cutoff = new Date(this.d.clock.now().getTime() - CAP_RETRY_AFTER_MS);
    const rows = await this.tx(
      async (c) =>
        (await c.query<{ subject: string; kind: "person" | "unknown"; pw_cap_reservation: string }>(
          "select subject, kind, pw_cap_reservation from account_guard where pw_cap_reservation is not null and pw_cap_at <= $1 order by pw_cap_at limit 100",
          [cutoff],
        )).rows,
    );
    let n = 0;
    for (const row of rows) if (await this.disableAtCap({ kind: row.kind, key: row.subject }, row.pw_cap_reservation)) n++;
    if (factor) {
      // The same for a factor cap whose disable did not commit (S2): the account's next attempt would do it, the tick does it for one that never comes.
      const pending = await this.tx(
        async (c) =>
          (await c.query<{ subject: string }>("select subject from account_guard where factor_cap_pending_at is not null and factor_cap_pending_at <= $1 and kind = 'person' order by factor_cap_pending_at limit 100", [cutoff])).rows,
      );
      for (const row of pending) if (await this.retryFactorCap(row.subject as PersonHandle, factor)) n++;
    }
    return n;
  }

  /** The whole sign-in completed (password and, where one is bound, the factor): the longest-wait flag of a re-enable ends (REQ-SEC-062 item 3). */
  async signinCompleted(subject: Subject, within?: Pick<PoolClient, "query">): Promise<void> {
    // On a transaction the caller owns (the recovery sign-in, S6) the update commits or rolls back with it.
    if (within) {
      await within.query("select set_config('witan.guard', '1', true)");
      await within.query("update account_guard set pw_longest_wait = false where subject = $1", [subject.key]);
      return;
    }
    await this.tx(async (c) => {
      await c.query("update account_guard set pw_longest_wait = false where subject = $1", [subject.key]);
    });
  }

  /** Removes rows of unknown names and sources whose counting window has ended (through the definer function; nothing else may delete). */
  async expire(): Promise<number> {
    const cutoff = new Date(this.d.clock.now().getTime() - this.d.throttle.counterWindowSeconds * 1000);
    const { rows } = await this.d.pool.query<{ n: number }>("select witan_guard_expire($1) as n", [cutoff]);
    // Right after each expiry the count is taken again (decision 262), so the cap reopens as soon as rows leave.
    await this.recountUnknown().catch((e: unknown) => this.d.log?.(`guard recount failed: ${failureClass(e)}`));
    return rows[0]?.n ?? 0;
  }

  /** Whether password sign-in is disabled for the account at the failure cap (REQ-SEC-062 item 3). Read by the password change page, which refuses while it is. */
  async passwordDisabled(handle: PersonHandle): Promise<boolean> {
    return this.tx(async (c) => {
      const { rows } = await c.query<{ pw_disabled: boolean }>("select pw_disabled from account_guard where subject = $1", [handle]);
      return rows[0]?.pw_disabled ?? false;
    });
  }

  /**
   * The check of the current password before a password change (REQ-SEC-081 item 2): the same reservation as a sign-in, so the same wait, the same count on
   * the person's counter and the same cap, which at 100 disables password sign-in as it does there. A request during a wait or at a cap is `refused` without
   * `check` being called and without counting. A correct password resets the count and gives back its source count, and does not end the longest-wait mode
   * of a re-enable: only a completed sign-in does (REQ-SEC-062 item 3), so `signinCompleted` is not called here. No device token exists, so the exemption
   * clause of REQ-SEC-062 item 1 is a known skip.
   */
  async checkPasswordForChange(handle: PersonHandle, source: string, check: () => Promise<boolean>): Promise<"ok" | "wrong" | "refused"> {
    const r = await this.reservePassword({ kind: "person", key: handle }, source);
    if (!r.ok) return "refused";
    if (!(await check())) {
      await this.passwordFailed(r);
      return "wrong";
    }
    await this.passwordSucceeded(r);
    return "ok";
  }

  /** Whether TOTP is disabled for the account (written by Task 14, read here and by the freshness guard). */
  async totpDisabled(handle: PersonHandle): Promise<boolean> {
    return this.tx(async (c) => {
      const { rows } = await c.query<{ totp_disabled: boolean }>("select totp_disabled from account_guard where subject = $1", [handle]);
      return rows[0]?.totp_disabled ?? false;
    });
  }

  /**
   * The factor counter on a transaction the caller owns, for a recovery code at sign-in (REQ-SEC-075 item 1: failed TOTP codes and failed recovery codes of
   * an account share one counter). The caller already holds the persons row and the record row `for update` (`changeRecord`); this takes the guard row `for
   * update`, the next lock in the order, and says whether an attempt may be checked now. An attempt made during a wait is refused without being checked and
   * without counting. TOTP being disabled does not stop a recovery code (REQ-SEC-017 item 1).
   */
  async factorGate(tx: Pick<PoolClient, "query">, handle: PersonHandle): Promise<{ ok: true; failures: number; totpDisabled: boolean } | { ok: false; pendingCap: boolean }> {
    const now = this.d.clock.now();
    await tx.query("select set_config('witan.guard', '1', true)");
    await tx.query("insert into account_guard (subject, kind, window_started) values ($1, 'person', $2) on conflict do nothing", [handle, now]);
    const row = (
      await tx.query<{ factor_failures: number; factor_wait_until: Date | null; totp_disabled: boolean; factor_cap_pending_at: Date | null }>(
        "select factor_failures, factor_wait_until, totp_disabled, factor_cap_pending_at from account_guard where subject = $1 for update",
        [handle],
      )
    ).rows[0];
    if (!row) throw new Error("guard row missing");
    // A cap whose disable has not committed refuses every attempt unchecked (REQ-AUD-023), whatever the wait.
    if (row.factor_cap_pending_at !== null) return { ok: false, pendingCap: true };
    if (row.factor_wait_until !== null && row.factor_wait_until.getTime() > now.getTime()) return { ok: false, pendingCap: false };
    return { ok: true, failures: row.factor_failures, totpDisabled: row.totp_disabled };
  }

  /**
   * Counts one failed attempt on the factor counter and sets the next wait (the caller's transaction; `factorGate` ran first). The failure that reaches
   * the cap (at most 100 consecutive, REQ-SEC-075 item 2) also disables the TOTP factor, on this same transaction, so that the disable commits with the
   * failure that causes it or not at all: the guard row, then every page session and OAuth family of the account (REQ-SEC-016), then the notice to the holder
   * (the lock order of `src/db/lock-order.ts`). It returns the audit record of the disable for the caller to append as the last statement of the
   * transaction; an empty list means nothing was disabled. An account with no TOTP factor has nothing to disable, and a factor already disabled is not
   * disabled twice.
   */
  async factorFailed(
    tx: Pick<PoolClient, "query">,
    handle: PersonHandle,
    before: { failures: number; totpDisabled: boolean },
    record: Pick<PersonRecord, "totp">,
    sessions: Pick<Sessions, "revokeSessionsFor">,
  ): Promise<AuditEntry[]> {
    const now = this.d.clock.now();
    const n = before.failures + 1;
    const wait = waitAfter(n, this.d.throttle.waitsSeconds, false);
    const cap = this.d.throttle.factorMaxFailures ?? this.d.throttle.maxFailures;
    const totp = record.totp;
    const disable = n >= cap && totp !== null && !before.totpDisabled;
    await tx.query("update account_guard set factor_failures = $2, factor_wait_until = $3, totp_disabled = totp_disabled or $5, factor_cap_pending_at = case when $5 then null else factor_cap_pending_at end, updated_at = $4 where subject = $1", [
      handle,
      n,
      new Date(now.getTime() + wait * 1000),
      now,
      disable,
    ]);
    if (!disable || totp === null) return [];
    await sessions.revokeSessionsFor(handle, tx);
    await notify(tx, { recipients: [handle], subject: handle, kind: "factor_disabled", actorRole: "system", at: now });
    return [actions.factorDisable({ subject: handle, factor: totp.ref ? factorRefFromStore(totp.ref) : newFactorRef(), kind: "totp" })];
  }

  /** True when a wrong code on this counter now would reach the cap and so disable the TOTP factor (the record has one that is not disabled yet). */
  factorWouldDisable(failures: number, totpDisabled: boolean, record: Pick<PersonRecord, "totp">): boolean {
    return failures + 1 >= (this.d.throttle.factorMaxFailures ?? this.d.throttle.maxFailures) && record.totp !== null && !totpDisabled;
  }

  /**
   * Sets the pending cap of the factor counter on the caller's transaction (REQ-AUD-023): the disable and its record did not commit, so every later attempt
   * is refused unchecked until a transaction that commits both has committed. Idempotent.
   */
  async markFactorCapPending(tx: Pick<PoolClient, "query">, handle: PersonHandle): Promise<void> {
    // The setting of the guard's own business may have been undone with the savepoint that this runs after.
    await tx.query("select set_config('witan.guard', '1', true)");
    await tx.query("update account_guard set factor_cap_pending_at = coalesce(factor_cap_pending_at, $2), updated_at = $2 where subject = $1", [handle, this.d.clock.now()]);
  }

  /**
   * Runs the disable of the factor cap, with its record, inside a savepoint of the caller's transaction. The record is the last statement. Anything that
   * goes wrong, the audit log being unreachable or the revocation or the notice failing, undoes the whole disable and gives `null`: the caller then
   * commits a pending cap instead (the logged class is the only trace; the failure never reaches the person who made the attempt).
   */
  private async inCapSavepoint(c: PoolClient, apply: () => Promise<AuditEntry[]>): Promise<{ head: AppendedHead | undefined } | null> {
    await c.query("savepoint factor_cap");
    try {
      const entries = await apply();
      // Only the failure that reaches the cap needs the keyring, so every other wrong code stays free of it (as `changeRecord` reads its floor before its append).
      return { head: entries.length > 0 ? await this.d.audit.append(c, await this.d.audit.beginFloor(), entries) : undefined };
    } catch (e) {
      await c.query("rollback to savepoint factor_cap");
      this.d.log?.(`factor cap disable did not commit: ${failureClass(e)}`);
      return null;
    }
  }

  /** The disable of a TOTP factor that a pending cap waits for: the same effects as `factorFailed` at the cap, with the count at the cap. */
  private async applyFactorDisable(tx: Pick<PoolClient, "query">, handle: PersonHandle, record: Pick<PersonRecord, "totp">, sessions: Pick<Sessions, "revokeSessionsFor">): Promise<AuditEntry[]> {
    const now = this.d.clock.now();
    const totp = record.totp;
    if (totp === null) return [];
    const cap = this.d.throttle.factorMaxFailures ?? this.d.throttle.maxFailures;
    await tx.query("update account_guard set factor_failures = greatest(factor_failures, $2), totp_disabled = true, factor_cap_pending_at = null, updated_at = $3 where subject = $1", [handle, cap, now]);
    await sessions.revokeSessionsFor(handle, tx);
    await notify(tx, { recipients: [handle], subject: handle, kind: "factor_disabled", actorRole: "system", at: now });
    return [actions.factorDisable({ subject: handle, factor: totp.ref ? factorRefFromStore(totp.ref) : newFactorRef(), kind: "totp" })];
  }

  /**
   * Tries again the disable that a pending cap waits for, in a transaction of its own and without checking any code (the next attempt, after a refused
   * recovery code, or the hourly tick). Returns true when the disable and its record committed.
   */
  async retryFactorCap(handle: PersonHandle, deps: { accounts: AccountRecordStore; sessions: Pick<Sessions, "revokeSessionsFor"> }): Promise<boolean> {
    return withAuditRetries(() => this.retryFactorCapOnce(handle, deps)).catch((e: unknown) => {
      if (e instanceof AuditUnavailable) return false;
      throw e;
    });
  }

  private async retryFactorCapOnce(handle: PersonHandle, deps: { accounts: AccountRecordStore; sessions: Pick<Sessions, "revokeSessionsFor"> }): Promise<boolean> {
    const c = await this.d.pool.connect();
    let committed = false;
    try {
      await c.query("begin");
      await c.query("select set_config('witan.guard', '1', true)");
      await c.query("select 1 from persons where person_handle = $1 for share", [handle]);
      const opened = await deps.accounts.openRecord(handle, { tx: c, lock: "share" });
      if (opened.kind !== "ok") return false;
      const row = (await c.query<{ totp_disabled: boolean; factor_cap_pending_at: Date | null }>("select totp_disabled, factor_cap_pending_at from account_guard where subject = $1 for update", [handle])).rows[0];
      if (!row || row.factor_cap_pending_at === null) return false;
      if (opened.record.totp === null || row.totp_disabled) {
        // Nothing is left to disable (the factor was replaced or removed): the pending cap ends.
        await c.query("update account_guard set factor_cap_pending_at = null where subject = $1", [handle]);
        await c.query("commit");
        committed = true;
        return false;
      }
      const done = await this.inCapSavepoint(c, () => this.applyFactorDisable(c, handle, opened.record, deps.sessions));
      await c.query("commit");
      committed = true;
      if (done?.head) await this.d.audit.afterCommit(done.head);
      return done !== null;
    } finally {
      await rollbackAndRelease(c, committed);
      await deps.accounts.settleFloors(c);
    }
  }

  /** A successful recovery resets the factor counter (REQ-SEC-075 item 1). */
  async factorSucceeded(tx: Pick<PoolClient, "query">, handle: PersonHandle): Promise<void> {
    await tx.query("update account_guard set factor_failures = 0, factor_wait_until = null, updated_at = $2 where subject = $1", [handle, this.d.clock.now()]);
  }

  /**
   * One TOTP attempt for an account, in one item-store transaction with the locks taken in the server's order: the person row `for share`, the record
   * row `for share` (opened here), then the guard row `for update` (Kai PI1, Cass PB1, PR3). Under that lock: refuse unchecked while a wait is in force or
   * TOTP is disabled; check the code against the steps after the last accepted one; on a match advance the step in the same statement chain, run
   * `onSuccess` (which creates the session or sets the freshness window, on this transaction) and reset the factor counter; otherwise count the
   * failure and set the next wait. The factor counter is separate from the password counter (REQ-SEC-075 item 1). `onSuccess` returning null means
   * the thing it guards is gone (a used attempt, a revoked session): nothing is committed and the attempt is answered like a wrong code.
   *
   * The failure that reaches the factor cap (Task 14, REQ-SEC-075 item 2) disables the factor in this same transaction (`factorFailed`): the flag, the
   * revocation of every session, the notice to the holder, and `factor.disable` as the last statement, which `withAuditRetries` runs again on a collision of
   * the chain. If the record cannot be appended the whole attempt rolls back, uncounted, and the error reaches the caller. The disable writes only the guard
   * row held here and rows later in the lock order (`src/db/lock-order.ts`, rule 4): never a record change, never the persons row `for update`.
   */
  attemptTotp<T>(handle: PersonHandle, code: string, deps: TotpAttemptDeps<T>): Promise<FactorOutcome<T>> {
    // An audit log that cannot take the disable record leaves the attempt uncounted (rolled back); the callers answer `unavailable` with their 503 page.
    return withAuditRetries(() => this.attemptTotpOnce(handle, code, deps)).catch((e: unknown) => {
      if (e instanceof AuditUnavailable) return { kind: "unavailable" as const };
      throw e;
    });
  }

  private async attemptTotpOnce<T>(handle: PersonHandle, code: string, deps: TotpAttemptDeps<T>): Promise<FactorOutcome<T>> {
    const now = this.d.clock.now();
    const c = await this.d.pool.connect();
    let committed = false;
    try {
      await c.query("begin");
      await c.query("select set_config('witan.guard', '1', true)");
      await c.query("select 1 from persons where person_handle = $1 for share", [handle]);
      const opened = await deps.accounts.openRecord(handle, { tx: c, lock: "share" });
      if (opened.kind !== "ok") return { kind: "unavailable" };
      if (deps.verifiedEpoch !== undefined && !epochHolds(opened.record, deps.verifiedEpoch)) return { kind: "wrong" };
      // An account with no TOTP secret can never match, but its attempts are counted like any other so the response and the counters look the same.
      await c.query("insert into account_guard (subject, kind, window_started) values ($1, 'person', $2) on conflict do nothing", [handle, now]);
      const row = (
        await c.query<{ factor_failures: number; factor_wait_until: Date | null; totp_disabled: boolean; totp_last_step: string | null; factor_cap_pending_at: Date | null }>(
          "select factor_failures, factor_wait_until, totp_disabled, totp_last_step, factor_cap_pending_at from account_guard where subject = $1 for update",
          [handle],
        )
      ).rows[0];
      if (!row) throw new Error("guard row missing");
      if (row.factor_cap_pending_at !== null) {
        if (opened.record.totp !== null && !row.totp_disabled) {
          // A cap whose disable did not commit: this attempt runs the disable again and checks no code (REQ-AUD-023). Whatever comes of it, it is refused.
          const done = await this.inCapSavepoint(c, () => this.applyFactorDisable(c, handle, opened.record, deps.sessions));
          await c.query("commit");
          committed = true;
          if (done?.head) await this.d.audit.afterCommit(done.head);
          return { kind: "refused" };
        }
        // Nothing is left to disable (the factor is gone or already disabled): the pending cap ends and the attempt goes on as any other.
        await c.query("update account_guard set factor_cap_pending_at = null where subject = $1", [handle]);
      }
      if (row.totp_disabled || (row.factor_wait_until !== null && row.factor_wait_until.getTime() > now.getTime())) return { kind: "refused" };
      const last = row.totp_last_step === null ? null : Number(row.totp_last_step);
      const step = opened.record.totp ? matchTotp(opened.record.totp.secret, code, now.getTime(), last) : null;
      if (step !== null && (await advanceStep(c, handle, step))) {
        await this.d.step?.("after_factor_verified");
        const held = opened.record.totp ? await freshnessHeldUntil(c, handle, opened.record, { kind: "totp" }, now) : null;
        const value = await deps.onSuccess(c, { heldUntil: held, passwordHeld: opened.record.totp ? passwordHeldNow(opened.record, { kind: "totp" }, now) : false });
        if (value !== null) {
          await c.query("update account_guard set factor_failures = 0, factor_wait_until = null, updated_at = $2 where subject = $1", [handle, now]);
          await c.query("commit");
          committed = true;
          return { kind: "ok", value };
        }
        return { kind: "wrong" };
      }
      const before = { failures: row.factor_failures, totpDisabled: row.totp_disabled };
      if (!this.factorWouldDisable(before.failures, before.totpDisabled, opened.record)) {
        await this.factorFailed(c, handle, before, opened.record, deps.sessions);
        await c.query("commit");
        committed = true;
        return { kind: "wrong" };
      }
      // The failure that reaches the cap: the count, the disable and `factor.disable` commit in one transaction or not at all. When they cannot, the attempt
      // is answered as a failed one and the cap stays pending, so that nothing is checked until the disable has committed (REQ-AUD-023).
      const done = await this.inCapSavepoint(c, () => this.factorFailed(c, handle, before, opened.record, deps.sessions));
      if (!done) await this.markFactorCapPending(c, handle);
      await c.query("commit");
      committed = true;
      if (done?.head) await this.d.audit.afterCommit(done.head);
      return { kind: "wrong" };
    } finally {
      await rollbackAndRelease(c, committed);
      await deps.accounts.settleFloors(c);
    }
  }

  /** Whether an assertion ceremony may start now for this owner and source (no wait in force, the source under its limit). Counts nothing. */
  async assertionAllowed(owner: ChallengeOwner, source: string): Promise<boolean> {
    const now = this.d.clock.now();
    const o = OWNER_SQL[owner.kind];
    return this.tx(async (c) => {
      const { rows } = await c.query<{ assertion_wait_until: Date | null }>(`select assertion_wait_until from ${o.table} where id = $1 and ${o.live}`, [owner.id, now]);
      const row = rows[0];
      if (!row) return false;
      // The count and the wait are the owner's, the sign-in attempt or the page session, never the account's (REQ-SEC-075 item 3): whoever knows the
      // password must not be able to keep the holder's passkey waiting. A new attempt costs a correct password, which is throttled and source-limited.
      const waitUntil = row.assertion_wait_until;
      if (waitUntil !== null && waitUntil.getTime() > now.getTime()) return false;
      const src = (await c.query<{ failures: number; window_started: Date }>("select failures, window_started from source_guard where source = $1", [source])).rows[0];
      const expired = !src || src.window_started.getTime() + this.d.throttle.counterWindowSeconds * 1000 <= now.getTime();
      return expired || (src?.failures ?? 0) < this.d.throttle.sourceFailureLimit;
    });
  }

  /**
   * Slice 2d: one verify claims a passkey sign-in owner, atomically, before any credential entry is looked up or any record opened (Kai I1,
   * REQ-CRYPT-111 item 5). The owner row is locked and marked in one statement, only while it is live, unclaimed and in no wait, and the source under its
   * limit; every other verify of the same owner is refused here, counted nowhere, and does no lookup. With A = 1 (#286) that is one lookup per owner.
   */
  async claimPasskeySignin(owner: ChallengeOwner, source: string): Promise<boolean> {
    const now = this.d.clock.now();
    return this.tx(async (c) => {
      const src = (await c.query<{ failures: number; window_started: Date }>("select failures, window_started from source_guard where source = $1", [source])).rows[0];
      if (src && src.window_started.getTime() + this.d.throttle.counterWindowSeconds * 1000 > now.getTime() && src.failures >= this.d.throttle.sourceFailureLimit) return false;
      const r = await c.query(
        `update passkey_signins set claimed_at = $2
          where id = $1 and claimed_at is null and used_at is null and expires_at > $2 and (assertion_wait_until is null or assertion_wait_until <= $2)`,
        [owner.id, now],
      );
      return (r.rowCount ?? 0) === 1;
    });
  }

  /**
   * One passkey assertion for an account, in one transaction with the locks in the server's order (person share, record share, users share, then the owner
   * row and the source row for update). The challenge is used up first, whether or not the assertion then verifies; the credential must be one of this
   * account's own whatever the client sent. A failure is counted on the owner (the page session or sign-in attempt that holds the challenge), never on the
   * account, and on the source as a wait, never towards any disable (REQ-SEC-075 item 3). A regression of the signature counter raises an alert, after
   * the transaction, naming the account the credential is bound to. The account must be active and not blocked by an erasure, read on this transaction
   * (slice 2d, Kai I6).
   */
  async attemptAssertion<T>(handle: PersonHandle, a: AssertionAttempt<T>): Promise<FactorOutcome<T>> {
    return this.assertOnce("second_factor", handle, { ...a, userHandle: null, onSuccess: (tx, ctx) => a.onSuccess(tx, ctx) });
  }

  /**
   * Slice 2d: a passkey sign-in with no account name (REQ-SEC-074 item 8). `handle` is the one the credential's `builtin-cred` entry maps to, or null when
   * there is none; either way the transaction issues the same statements in the same order and makes one signature verification (REQ-SEC-062 item 5,
   * TC-AUTH-040 j): for no handle the account reads run on a random handle and the verification against the dummy key. Every failure, whatever its cause,
   * is one answer, counted on the owner and the source and using both up; nothing is read or written for an account on a failure.
   */
  async attemptPasskeySignin<T>(handle: PersonHandle | null, a: PasskeySigninAttempt<T>): Promise<FactorOutcome<T>> {
    return this.assertOnce("passkey_signin", handle, { ...a, purpose: "signin" });
  }

  private async assertOnce<T>(mode: "second_factor" | "passkey_signin", handle: PersonHandle | null, a: AnyAssertion<T>): Promise<FactorOutcome<T>> {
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
      // 1. The account: persons, the record and the user row for share, then its status and erasure block, all on this transaction. With no handle the
      //    same reads run for a random handle nobody has (Kai I4 item 5).
      const subject = handle ?? (randomBytes(16).toString("hex") as PersonHandle);
      await c.query("select 1 from persons where person_handle = $1 for share", [subject]);
      let record: PersonRecord | null = null;
      if (handle) {
        const opened = await a.accounts.openRecord(handle, { tx: c, lock: "share" });
        if (opened.kind === "unavailable") return { kind: "unavailable" };
        // A record that is gone or does not open: at the second factor an outage, as in 2c; at a passkey sign-in a failed check, its open raised the alert.
        if (opened.kind !== "ok" && mode === "second_factor") return { kind: "unavailable" };
        if (opened.kind === "ok") record = opened.record;
      } else if ((await a.accounts.equalWork({ tx: c, handle: subject })) === "unavailable") {
        return { kind: "unavailable" };
      }
      await c.query("select 1 from users u join persons p on p.id = u.person_id where p.person_handle = $1 for share of u", [subject]);
      const active = (await a.facts(subject, c)).status === "active";
      await this.d.step?.("after_status_read");

      // 2. The owner row and the source row for update, and the wait checked again under them.
      const owner = (await c.query<{ assertion_failures: number; assertion_wait_until: Date | null }>(`select assertion_failures, assertion_wait_until from ${o.table} where id = $1 and ${o.live} for update`, [a.owner.id, now])).rows[0];
      if (!owner) return { kind: "refused" };
      await c.query("insert into source_guard (source, window_started) values ($1, $2) on conflict do nothing", [a.source, now]);
      const src = (await c.query<{ failures: number; window_started: Date }>("select failures, window_started from source_guard where source = $1 for update", [a.source])).rows[0];
      if (!src) throw new Error("guard row missing");
      const srcExpired = src.window_started.getTime() + windowMs <= now.getTime();
      const srcFailures = srcExpired ? 0 : src.failures;
      // A wait in force refuses unchecked. Nothing about an account is read to decide it or answered from it: the wait is the owner's and the source's
      // (REQ-SEC-075 item 3), so whoever knows a credential ID cannot keep its holder waiting.
      if ((owner.assertion_wait_until !== null && owner.assertion_wait_until.getTime() > now.getTime()) || srcFailures >= this.d.throttle.sourceFailureLimit) return { kind: "refused" };

      // 3. The challenge is used up, whatever follows.
      const used = await c.query(
        `update webauthn_challenges set used_at = $2
          where challenge_hash = $1 and purpose = $3 and used_at is null and expires_at > $2 and ${OWNER_COLUMN[a.owner.kind]} = $4`,
        [a.challengeHash, now, a.purpose, a.owner.id],
      );
      // 4. The credential's counter row, read without a lock: the record's own reference when it holds the credential, else a random one. Never an insert.
      //    It is locked only once every check passed (below), so a failed assertion never waits on a known credential's row and contention tells nobody
      //    whether an ID is registered (Sol 1).
      const entry = record?.passkeys.find((p) => p.credentialId === a.credentialId);
      const ref = entry?.ref ?? randomBytes(16).toString("base64url");
      const st = (await c.query<{ sign_count: string }>("select sign_count from passkey_state where credential_ref = $1 and person_handle = $2", [ref, subject])).rows[0];
      // 5. One signature verification: the record's key when it holds the credential, else the dummy key.
      const verdict = await a.verify(entry ?? dummyPasskeyEntry(a.credentialId), Number(st?.sign_count ?? 0));
      // The counter alert (REQ-SEC-074 item 7) only for a signature over this owner's live challenge: a replayed old assertion verifies too, and must not
      // let anyone who captured one raise the alert at will (Cass I-A1). Only the key holder can sign a fresh challenge.
      if (entry && (used.rowCount ?? 0) === 1 && verdict.kind === "regression") alert = true;
      // 6. Every check, each evaluated whatever an earlier one gave.
      const checks = [(used.rowCount ?? 0) === 1, record !== null, entry !== undefined, mode === "second_factor" || userHandleMatches(a.userHandle, record), verdict.kind === "ok", active];
      let verified = false;
      // Every check passed: the counter row is locked now and the verified counter is compared with its value under the lock, by the counter rule
      // (REQ-SEC-074 item 7; Sol 1, rounds 1 and 2). A sign-in with the same credential may have committed in between: a counter still greater signs in,
      // one that is not is a regression, and the alert is raised, as every other check passed over this owner's fresh challenge.
      let counterHeld = false;
      if (checks.every(Boolean) && verdict.kind === "ok") {
        const locked = (await c.query<{ sign_count: string }>("select sign_count from passkey_state where credential_ref = $1 and person_handle = $2 for update", [ref, subject])).rows[0];
        counterHeld = !counterRegressed(verdict.counter, Number(locked?.sign_count ?? 0));
        if (!counterHeld) alert = true;
      }
      if (counterHeld && entry && verdict.kind === "ok" && handle) {
        await this.d.step?.("after_factor_verified");
        const value = await a.onSuccess(
          c,
          { heldUntil: await freshnessHeldUntil(c, handle, record as PersonRecord, { kind: "passkey", entry }, now), passwordHeld: passwordHeldNow(record as PersonRecord, { kind: "passkey", entry }, now) },
          handle,
          entry,
        );
        // 7. What the success guards is gone: one challenge is never tried twice, so this is a failure that commits (Kai N7), at a sign-in; at the second
        //    factor nothing is committed, as in 2c.
        if (value === null && mode === "second_factor") return { kind: "wrong" };
        if (value !== null) {
          // 8. On success only: the counter and the owner's failures.
          await c.query(
            `insert into passkey_state (credential_ref, person_handle, sign_count, flags, last_used) values ($1, $2, $3, $4, $5)
               on conflict (credential_ref) do update set sign_count = excluded.sign_count, flags = excluded.flags, last_used = excluded.last_used`,
            [entry.ref, handle, verdict.counter, verdict.flags, now],
          );
          await c.query(`update ${o.table} set assertion_failures = 0, assertion_wait_until = null${mode === "passkey_signin" ? ", used_at = $2" : ""} where id = $1`, mode === "passkey_signin" ? [a.owner.id, now] : [a.owner.id]);
          verified = true;
          outcome = { kind: "ok", value };
        }
      }
      if (!verified) {
        const n = owner.assertion_failures + 1;
        const wait = waitAfter(n, this.d.throttle.waitsSeconds, false);
        // A passkey sign-in's owner is used up by a refusal too (Kai N6): the next try asks for options again.
        await c.query(`update ${o.table} set assertion_failures = $2, assertion_wait_until = $3${mode === "passkey_signin" ? ", used_at = $4" : ""} where id = $1`, [a.owner.id, n, new Date(now.getTime() + wait * 1000), ...(mode === "passkey_signin" ? [now] : [])]);
        await c.query("update source_guard set failures = $2, window_started = case when $3 then $4 else window_started end where source = $1", [a.source, srcFailures + 1, srcExpired, now]);
      }
      await c.query("commit");
      committed = true;
      return outcome;
    } finally {
      await rollbackAndRelease(c, committed);
      await a.accounts.settleFloors(c);
      // The alert of a regression is raised after the transaction, off the request path (REQ-CRYPT-130 item 8; this reverses fix round 1 item 9): its
      // write cannot change the answer, which stays the wrong-assertion one, and a crash before the write can lose it (item 9). It names the account the
      // credential is bound to, the person whose passkey may have been copied (item 2; decision #290(6)), and never the credential ID or the source.
      if (alert) raiseAlert({ pool: this.d.pool, clock: this.d.clock }, { kind: "passkey_counter", subject: { type: "person", handle } });
    }
  }
}
