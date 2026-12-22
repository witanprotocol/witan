// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Binding and removing second factors, and new sets of recovery codes (REQ-SEC-073 items 3 to 5, REQ-SEC-076, REQ-SEC-077 items 1 and 2, REQ-SEC-063,
// REQ-CRYPT-111 items 1, 6, 8, 9; BP-26 Task 12). Every action is ONE `changeRecord` transaction: the persons row, the record row and the guard row (in that
// order), the revocation of other sessions, the passkey state row, the notices, then the audit record as the last statement. A fault anywhere rolls all of it
// back. The record is read again under its own lock inside `mutate` and the access decision is made there (rule 1 of the lock order): nothing the route
// read earlier decides a change.
//
// Who may act (REQ-SEC-076 item 1) is decided by the route (a full page session, POST, anti-CSRF token); what the session has done is decided here, from
// the session's own row, inside the lock:
//   an account with no bound second factor (a TOTP factor disabled at the cap counts as bound): the password sign-in of the session within 10 minutes;
//   every other action: the freshness window of REQ-SEC-027.
// The pending secret of a TOTP enrolment is held in the sealed record only, with its expiry; the secret, a recovery set and every code are handed back to
// the one caller that renders them in the response to this very request, and are in no log, audit record or notice.
import type { PoolClient } from "pg";
import { actions, factorRefFromStore, newFactorRef, pageActor, type AuditEntry } from "../audit/index.js";
import type { Audit } from "../audit/index.js";
import { FRESH_WINDOW_MS, isBinding, SESSION_LIFETIME_MS, type PageSession, type Sessions } from "../auth/sessions.js";
import type { Clock } from "../clock.js";
import type { PersonHandle } from "../directory/types.js";
import { holdEndForNewFactor, isPrivilegedAccount, passwordHoldEndForNewFactor } from "./hold.js";
import { newPasswordAcceptable } from "./blocklist.js";
import { adminHandles, notify } from "./notices.js";
import type { PersonRecord } from "./record.js";
import { newRecoverySet } from "./recovery.js";
import { hasFactors } from "./signin.js";
import { CredentialEntryMissing, type AccountRecordStore, type ChangeOptions } from "./store.js";
import { matchTotp, newSecret } from "./totp.js";

/** A pending TOTP secret expires unconfirmed after this long (REQ-SEC-073 item 4, recommended). */
export const PENDING_TOTP_MS = 10 * 60 * 1000;
/** The password sign-in of the session must be this recent for a first binding (REQ-SEC-076 item 2). */
export const FIRST_BINDING_WINDOW_MS = 10 * 60 * 1000;
export const MAX_PASSKEY_NAME = 64;

export interface EnrolDeps {
  store: AccountRecordStore;
  sessions: Pick<Sessions, "revokeOtherSessions">;
  audit: Pick<Audit, "beginFloor" | "append" | "afterCommit">;
  clock: Clock;
  /** How long a factor bound after a recovery is held (REQ-SEC-077 item 4). Production: 24 hours; only a test configuration, declared by the server, shortens it. */
  holdMs?: number;
  /** How long the hold after the first binding runs (REQ-SEC-080 item 5). Production: 24 hours; only the test build shortens it, and declares it. */
  firstBindingHoldMs?: number;
  /** The organisation name, a context word of every new password (REQ-SEC-064); null when none was set. Absent: no organisation name is known. */
  orgName?: () => Promise<string | null>;
}

export type Why =
  | "first_window" // the session's password sign-in is older than 10 minutes (first binding)
  | "not_fresh" // the freshness window is closed
  | "session_gone" // the session is revoked, expired or not a full one
  | "no_pending" // no pending TOTP secret (none made, or it expired)
  | "wrong_code"
  | "not_found" // no such factor
  | "password_wrong" // the current password of a change did not match
  | "password_wait" // a wait or the cap refuses a check of the current password: nothing was checked or counted
  | "password_disabled" // password sign-in is disabled for the account, so no change is accepted (REQ-SEC-062 item 3)
  | "password_stale" // the password changed after the current one was checked: nothing was changed
  | "password_short" // the new password is shorter than the rule allows for an account that will have no factor
  | "password_blocklisted" // the new password is on the blocklist or is a context word (REQ-SEC-064)
  | "password_needed" // removing the last factor with a short password needs the current password and a new one of at least 15 code points
  | "password_unexpected" // a removal that needs no new password takes no password: one sent with it is refused, unchecked and uncounted (REQ-SEC-076 item 3)
  | "password_mismatch" // the new password and its second entry are not the same: nothing was checked, counted or changed
  | "recovery_password" // a recovery session never sets or changes the password, and may not remove the last factor of a short password (REQ-SEC-080 items 1 and 2)
  | "password_session" // a password change needs a session whose sign-in verified a factor (REQ-SEC-080 item 3)
  | "password_held" // the hold after a recovery refuses every password change but one authorised by a factor that was not held (REQ-SEC-080 item 4)
  | "no_factor" // a new set of recovery codes for an account with no bound factor
  | "duplicate" // the credential is already bound to this account
  | "credential_taken"; // another account's entry holds this credential ID: answered as a stale window, never as `duplicate` (Kai N2)

/** `until` is the time the hold of a refused password change ends (REQ-SEC-080 item 4: the page SHOULD say when). */
export type Outcome<T> = { kind: "ok"; value: T } | { kind: "refused"; why: Why; until?: Date } | { kind: "unavailable" };

export class Refused extends Error {
  constructor(
    readonly why: Why,
    readonly until?: Date,
  ) {
    super(`refused: ${why}`);
  }
}

/** What one attempt of `mutate` returns: the value for the caller and the audit entries of exactly that attempt. */
export interface Done<T> {
  out: T;
  audit: AuditEntry[];
}

export interface LiveSession {
  createdAt: Date;
  secondFactorAt: Date | null;
  /** The factor the sign-in verified; null for a password-only session. */
  factorKind: string | null;
  /** The sign-in or a later step-up verified a factor that was outside its password hold at that time (REQ-SEC-080 item 4). */
  passwordUnheld: boolean;
}

/** The live row of this session, read inside the lock: a revoked, expired or limited session has none. */
async function liveSession(tx: Pick<PoolClient, "query">, id: string, now: Date, kind: "full" | "recovery"): Promise<LiveSession | null> {
  const { rows } = await tx.query<{ created_at: Date; second_factor_at: Date | null; factor_kind: string | null; password_unheld: boolean }>(
    `select created_at, second_factor_at, factor_kind, password_unheld from page_sessions
      where id = $1 and revoked_at is null and session_kind = $4 and created_at > $2 and (expires_at is null or expires_at > $3)`,
    [id, new Date(now.getTime() - SESSION_LIFETIME_MS), now, kind],
  );
  const r = rows[0];
  return r ? { createdAt: r.created_at, secondFactorAt: r.second_factor_at, factorKind: r.factor_kind, passwordUnheld: r.password_unheld } : null;
}

/** REQ-SEC-076 item 2, from the session row and the record, both read under the lock. Throws `Refused`. */
export async function requireGate(tx: Pick<PoolClient, "query">, session: PageSession, record: PersonRecord, now: Date): Promise<LiveSession> {
  const row = await liveSession(tx, session.id, now, session.kind);
  if (!row) throw new Refused("session_gone");
  // A recovery session binds and removes factors without a window or a first-binding rule, for as long as it lives (REQ-SEC-077 item 4).
  if (session.kind === "recovery") return row;
  if (!hasFactors(record)) {
    const age = now.getTime() - row.createdAt.getTime();
    if (age < 0 || age > FIRST_BINDING_WINDOW_MS) throw new Refused("first_window");
    return row;
  }
  const age = row.secondFactorAt ? now.getTime() - row.secondFactorAt.getTime() : null;
  if (age === null || age < 0 || age > FRESH_WINDOW_MS) throw new Refused("not_fresh");
  return row;
}

/**
 * The same decision as `requireGate`, from the session object a route already holds and the record it opened: for a route that must refuse before it does
 * work (a passkey options request). It decides nothing; the action decides again under the lock.
 */
export function preCheck(session: PageSession, record: PersonRecord | null, now: Date): Why | null {
  if (session.kind === "recovery") return null;
  if (record === null || !hasFactors(record)) {
    const age = now.getTime() - session.createdAt.getTime();
    return age < 0 || age > FIRST_BINDING_WINDOW_MS ? "first_window" : null;
  }
  const age = session.secondFactorAt ? now.getTime() - session.secondFactorAt.getTime() : null;
  return age === null || age < 0 || age > FRESH_WINDOW_MS ? "not_fresh" : null;
}

/**
 * A TOTP activation or removal makes the guard row's TOTP state fresh: not disabled, no pending cap (Cass PI7). An activation also starts the factor counter
 * again, because the disable "ends when the holder binds a new TOTP factor" (REQ-SEC-075 item 2; S4), and records the step of the code that confirmed it as
 * the last accepted one, so that the same code cannot sign in afterwards (REQ-SEC-073 item 2; S7). Lock order: after the record row.
 */
async function resetTotpGuard(tx: Pick<PoolClient, "query">, handle: PersonHandle, activated?: { step: number }): Promise<void> {
  // The guard table's policy admits a row change only where the transaction says it is the guard's business (the setting is local to this transaction).
  await tx.query("select set_config('witan.guard', '1', true)");
  if (activated) {
    await tx.query(
      `update account_guard set totp_disabled = false, totp_last_step = $2, factor_failures = 0, factor_wait_until = null, factor_cap_pending_at = null
        where subject = $1`,
      [handle, activated.step],
    );
    return;
  }
  await tx.query("update account_guard set totp_disabled = false, totp_last_step = null, factor_cap_pending_at = null where subject = $1", [handle]);
}

/**
 * Who is told of a binding: the holder; every admin when the binding is made in a binding session (REQ-SEC-063), and every admin when the account is an
 * admin or a steward and the binding is its first (REQ-SEC-076 item 5). A member's binding in an ordinary session tells the holder only (AB60, AB61).
 * One notice per person for one binding (#99): an admin who would read both kinds reads the privileged one, and the holder reads the plain one.
 */
async function announceBinding(tx: PoolClient, handle: PersonHandle, first: boolean, session: Pick<PageSession, "binding">, now: Date): Promise<void> {
  const others = (await adminHandles(tx)).filter((a) => a !== handle);
  const privileged = first && (await isPrivilegedAccount(tx, handle)) ? others : [];
  const plain = [handle, ...(isBinding(session) ? others : [])].filter((r) => !privileged.includes(r));
  await notify(tx, { recipients: plain, subject: handle, kind: "factor_bound", actorRole: "holder", at: now });
  if (privileged.length > 0) await notify(tx, { recipients: privileged, subject: handle, kind: "first_factor_privileged", actorRole: "holder", at: now });
}

export async function run<T>(
  d: EnrolDeps,
  session: PageSession,
  mutate: (record: PersonRecord, tx: PoolClient, now: Date) => Promise<Done<T>>,
  opts: ChangeOptions = {},
): Promise<Outcome<T>> {
  try {
    const r = await d.store.changeRecord(session.handle, (record, tx) => mutate(record, tx, d.clock.now()), { audit: d.audit, entries: (v) => v.audit }, opts);
    return r.kind === "ok" ? { kind: "ok", value: r.value.out } : { kind: "unavailable" };
  } catch (e) {
    if (e instanceof Refused) return { kind: "refused", why: e.why, ...(e.until ? { until: e.until } : {}) };
    throw e;
  }
}

// ---- TOTP -----------------------------------------------------------------------------------------------------------------------------------

export interface TotpStart {
  /** Shown once, in the response to this request. */
  secret: string;
  expiresAt: Date;
}

/**
 * Makes a pending TOTP secret (replacing any pending one) and hands it back to be shown once. Nothing is bound yet, so nothing is announced; the audit log
 * records a binding, not a pending secret.
 */
export async function startTotp(d: EnrolDeps, session: PageSession): Promise<Outcome<TotpStart>> {
  return run<TotpStart>(d, session, async (record, tx, now) => {
    await requireGate(tx, session, record, now);
    const expiresAt = new Date(now.getTime() + PENDING_TOTP_MS);
    const secret = newSecret();
    record.pendingTotp = { secret, expiresAt: expiresAt.toISOString() };
    return { out: { secret, expiresAt }, audit: [] };
  });
}

export interface Bound {
  /** The new set of recovery codes, when this was the first binding: shown once. */
  recoveryCodes: string[] | null;
}

/**
 * Activates the pending TOTP secret after one correct code (REQ-SEC-073 item 4), replacing the active one (item 5; the replaced factor's removal ends the
 * account's other sessions). The first binding of an account issues its recovery codes (REQ-SEC-077 item 1). A wrong code or an expired secret changes
 * nothing at all.
 */
export async function confirmTotp(d: EnrolDeps, session: PageSession, code: string): Promise<Outcome<Bound>> {
  const handle = session.handle;
  return run<Bound>(d, session, async (record, tx, now) => {
    await requireGate(tx, session, record, now);
    const pending = record.pendingTotp;
    if (!pending) throw new Refused("no_pending");
    const step = matchTotp(pending.secret, code, now.getTime(), null);
    if (step === null) throw new Refused("wrong_code");
    const first = !hasFactors(record);
    const replaced = record.totp;
    const ref = newFactorRef();
    const holdEndsAt = holdEndForNewFactor(record, now, d.holdMs);
    const passwordHoldEndsAt = passwordHoldEndForNewFactor(record, now, first, d.holdMs, d.firstBindingHoldMs);
    if (first) record.firstBindingAt = now.toISOString();
    record.totp = { secret: pending.secret, ref, ...(holdEndsAt ? { holdEndsAt } : {}), ...(passwordHoldEndsAt ? { passwordHoldEndsAt } : {}) };
    record.pendingTotp = null;
    // A recovery session already shows the new set that the recovery issued; a first binding there does not issue another.
    const set = first && session.kind === "full" ? newRecoverySet(handle) : null;
    if (set) record.recoveryHashes = set.hashes;
    // Lock order: the guard row after the record row, then the sessions, then the notices.
    await resetTotpGuard(tx, handle, { step });
    if (replaced) await d.sessions.revokeOtherSessions(handle, session.id, tx);
    await announceBinding(tx, handle, first, session, now);
    const actor = pageActor(session);
    const audit: AuditEntry[] = [actions.factorBind({ actor, subject: handle, factor: ref, kind: "totp" })];
    if (replaced) audit.push(actions.factorRemove({ actor, subject: handle, factor: replaced.ref ? factorRefFromStore(replaced.ref) : newFactorRef(), kind: "totp" }));
    if (set) audit.push(actions.recoveryCodesIssue({ actor, subject: handle, cause: "first_factor" }));
    return { out: { recoveryCodes: set ? set.codes : null }, audit };
  });
}

// ---- Passkeys -------------------------------------------------------------------------------------------------------------------------------

export interface RegisteredPasskey {
  credentialId: string;
  publicKey: string;
  alg: number;
  backupEligible: boolean;
  counter: number;
}

/** The name the holder gave a passkey: trimmed, control characters out, at most `MAX_PASSKEY_NAME` code points. Shown as text only. */
export function passkeyName(raw: unknown): string {
  const s = typeof raw === "string" ? raw.replace(/\p{Cc}/gu, "").trim() : "";
  const name = [...s].slice(0, MAX_PASSKEY_NAME).join("");
  return name === "" ? "Passkey" : name;
}

/**
 * Binds a verified registration (the ceremony and its challenge were checked by the route). The first binding issues the recovery codes. The credential's
 * `builtin-cred` entry is inserted first, before the locked change (REQ-CRYPT-111 item 2, Order across the two stores); the store's seal step refuses the
 * change without it.
 */
export async function bindPasskey(d: EnrolDeps, session: PageSession, reg: RegisteredPasskey, name: string): Promise<Outcome<Bound>> {
  const handle = session.handle;
  // A concurrent binding of the same ID for this account that did not commit may remove the entry this call found, between its claim and its locked change;
  // the seal step then refuses with `CredentialEntryMissing`, and the claim is made again. Bounded: a lost race repeats only while the other one does.
  for (let attempt = 1; ; attempt++) {
    const claim = await d.store.claimCredentialEntry(handle, reg.credentialId);
    if (claim === "unavailable") return { kind: "unavailable" };
    // Another account's entry: nothing is written to the item store. Not `duplicate`, which would tell any member that the ID is registered somewhere (Kai N2).
    if (claim === "taken") return { kind: "refused", why: "credential_taken" };
    let out: Outcome<Bound> | undefined;
    try {
      out = await bindLocked(d, session, reg, name);
      return out;
    } catch (e) {
      if (!(e instanceof CredentialEntryMissing) || attempt >= BIND_CLAIM_ATTEMPTS) throw e;
    } finally {
      // Only an entry this call inserted is cleaned up, and only when the record does not hold the ID (Cass N7): a concurrent binding may have committed it.
      if (claim === "inserted" && out?.kind !== "ok") await d.store.removeCredentialEntries(handle, [reg.credentialId], false);
    }
  }
}

/** How many times a binding claims its entry again after a concurrent binding of the same ID removed it. */
const BIND_CLAIM_ATTEMPTS = 3;

function bindLocked(d: EnrolDeps, session: PageSession, reg: RegisteredPasskey, name: string): Promise<Outcome<Bound>> {
  const handle = session.handle;
  // The credential lock of the ID, before the first row lock and through the commit: a cleanup of the same ID cannot delete its entry between this
  // change's seal step and its commit (REQ-CRYPT-111 item 2; Rex 2).
  return run<Bound>(d, session, async (record, tx, now) => {
    await requireGate(tx, session, record, now);
    if (record.passkeys.some((p) => p.credentialId === reg.credentialId)) throw new Refused("duplicate");
    const first = !hasFactors(record);
    const ref = newFactorRef();
    const holdEndsAt = holdEndForNewFactor(record, now, d.holdMs);
    const passwordHoldEndsAt = passwordHoldEndForNewFactor(record, now, first, d.holdMs, d.firstBindingHoldMs);
    if (first) record.firstBindingAt = now.toISOString();
    record.passkeys.push({
      ref,
      credentialId: reg.credentialId,
      publicKey: reg.publicKey,
      alg: reg.alg,
      backupEligible: reg.backupEligible,
      name: passkeyName(name),
      addedAt: now.toISOString(),
      ...(holdEndsAt ? { holdEndsAt } : {}),
      ...(passwordHoldEndsAt ? { passwordHoldEndsAt } : {}),
    });
    const set = first && session.kind === "full" ? newRecoverySet(handle) : null;
    if (set) record.recoveryHashes = set.hashes;
    // Lock order: the guard row (not touched by a passkey), the sessions (none revoked on a binding), the passkey state row, then the notices.
    await tx.query("insert into passkey_state (credential_ref, person_handle, sign_count) values ($1, $2, $3) on conflict do nothing", [ref, handle, reg.counter]);
    await announceBinding(tx, handle, first, session, now);
    const actor = pageActor(session);
    const audit: AuditEntry[] = [actions.factorBind({ actor, subject: handle, factor: ref, kind: "passkey" })];
    if (set) audit.push(actions.recoveryCodesIssue({ actor, subject: handle, cause: "first_factor" }));
    return { out: { recoveryCodes: set ? set.codes : null }, audit };
  }, { binds: [reg.credentialId] });
}

// ---- Removal and new recovery codes ---------------------------------------------------------------------------------------------------------

export interface RemoveInput {
  /** A passkey's reference, or the TOTP factor's reference, or the word `totp`. */
  factor: string;
  /**
   * The new password the holder typed, its hash, and the password epoch of the record at which the current password was verified for this request. The hash is
   * made after that verification and before the transaction (it is slow and holds no lock); the locked step refuses unless the record's epoch is still that one
   * (REQ-SEC-076 item 3: no change of the password has committed since the check).
   */
  newPassword?: { value: string; hash: string; epoch: number };
}

/**
 * Sets the password of an opened record: the hash, the length flag and the epoch move together, so a sign-in that verified the old password is refused at its
 * recheck. The first password of an account awaiting setup gets epoch 1 (REQ-PRIN-029 item 5).
 */
export function setPassword(record: PersonRecord, hash: string, long: boolean): void {
  record.passwordHash = hash;
  record.passwordLong = long;
  record.passwordEpoch = (record.passwordEpoch ?? 0) + 1;
}

/** The latest end of a password hold that still runs on any bound factor of the record, for the page to say when a refused change can be made. */
export function latestPasswordHoldEnd(record: PersonRecord, now: Date): Date | undefined {
  const ends = [record.totp?.passwordHoldEndsAt, ...record.passkeys.map((p) => p.passwordHoldEndsAt)].filter((e): e is string => e !== undefined).map((e) => Date.parse(e)).filter((t) => t > now.getTime());
  return ends.length === 0 ? undefined : new Date(Math.max(...ends));
}

/**
 * The holder removes one of their factors (REQ-SEC-076 items 3 to 5). Removing the account's last bound factor while the password of this sign-in was
 * shorter than 15 code points needs a new password of at least 15 in the same action, before the removal takes effect (REQ-SEC-063). Every other session
 * of the account ends in the same transaction, including OAuth and MCP sessions (REQ-SEC-016); this one stays.
 */
export async function removeFactor(d: EnrolDeps, session: PageSession, input: RemoveInput): Promise<Outcome<{ removed: "totp" | "passkey"; passwordChanged: boolean }>> {
  const handle = session.handle;
  const orgName = (await d.orgName?.()) ?? null;
  return run(d, session, async (record, tx, now) => {
    // A binding session sets no password and removes nothing (REQ-SEC-063): the password change of a removal is refused with it.
    if (isBinding(session)) throw new Refused("session_gone");
    const live = await requireGate(tx, session, record, now);
    let kind: "totp" | "passkey";
    let ref: string | undefined;
    const pk = record.passkeys.find((p) => p.ref === input.factor);
    if (pk) {
      kind = "passkey";
      ref = pk.ref;
    } else if (record.totp && (input.factor === "totp" || (record.totp.ref !== undefined && record.totp.ref === input.factor))) {
      kind = "totp";
      ref = record.totp.ref;
    } else {
      throw new Refused("not_found");
    }
    const remaining = (kind === "totp" ? 0 : record.totp ? 1 : 0) + record.passkeys.length - (kind === "passkey" ? 1 : 0);
    const last = remaining === 0;
    // REQ-SEC-063: the last factor goes only with a password of at least 15 code points, when the record's password is not one. Read from the record in this
    // locked step, with the count above, never from the session (REQ-SEC-063, TC-AUTH-048 j).
    const needsPassword = last && !record.passwordLong;
    // REQ-SEC-080 item 1: a recovery session sets or changes no password, so a request that carries one is refused whole; item 2: and the last factor of a
    // short password is not removed in it at all, because REQ-SEC-076 item 3 would pair the removal with a new password. Counted and removed in this one
    // transaction, under the record's lock (REQ-SEC-076 item 3), so removals sent together cannot together take the last factor.
    if (session.kind === "recovery" && (needsPassword || input.newPassword !== undefined)) throw new Refused("recovery_password");
    // REQ-SEC-076 item 3 (BP-44, Kai B1): the request was decided to need a new password from the record read before this lock. When the locked record no longer
    // needs one (a change to a long password, or a factor bound in another tab, committed in between), the removal is refused and changes nothing: a removal
    // that carried a new password never takes effect without setting it. The other direction is the `password_needed` refusal below.
    if (!needsPassword && input.newPassword !== undefined) throw new Refused("password_unexpected");
    if (needsPassword) {
      // Item 3: only a session whose sign-in verified a factor of the account (a password-only session is one made before the account bound its first).
      if (live.factorKind !== "totp" && live.factorKind !== "passkey") throw new Refused("password_session");
      // Item 4: only a session whose sign-in or step-up verified a factor that was outside its password hold at that time. The bit is decided at every
      // verification, never here, so a verification made while its factor was held does not authorise a change after the hold ends either: the person
      // signs in or steps up again after the end, and that verification sets the bit.
      if (!live.passwordUnheld) throw new Refused("password_held", latestPasswordHoldEnd(record, now));
      if (!input.newPassword) throw new Refused("password_needed");
      // The current password was verified for this request at `epoch`; a change of the password, by the change page or by another removal, that committed since
      // makes the check void (REQ-SEC-076 item 3, REQ-SEC-081 item 5). A rehash of the same password does not move the epoch.
      if (record.passwordEpoch !== input.newPassword.epoch) throw new Refused("password_stale");
      // Item 5 of REQ-SEC-063 and REQ-SEC-064: the account will have no factor after this, so the long rule applies, and the name is the opened record's.
      const verdict = newPasswordAcceptable(input.newPassword.value, { hasFactor: false, accountName: record.name, orgName });
      if (!verdict.ok) throw new Refused(verdict.reason === "too_short" ? "password_short" : "password_blocklisted");
    }
    if (kind === "totp") {
      record.totp = null;
      record.pendingTotp = null;
    } else {
      record.passkeys = record.passkeys.filter((p) => p.ref !== input.factor);
    }
    // Lock order: the guard row, the sessions, the passkey state row, the notices.
    if (kind === "totp") await resetTotpGuard(tx, handle);
    if (needsPassword) {
      // The new hash is part of the sealed record this transaction rewrites (REQ-CRYPT-111 item 1): the record's hash, its length flag (the route checks 15
      // code points before it hashes) and its epoch move together, so a sign-in that verified the old password is refused at its recheck.
      setPassword(record, (input.newPassword as { hash: string }).hash, true);
      // A sign-in attempt that a password made correct before this change ends with it: its code page no longer belongs to the account's password.
      await tx.query("update signin_attempts set used_at = $2 where person_handle = $1 and used_at is null", [handle, now]);
    }
    await d.sessions.revokeOtherSessions(handle, session.id, tx);
    if (kind === "passkey") await tx.query("delete from passkey_state where credential_ref = $1 and person_handle = $2", [input.factor, handle]);
    await notify(tx, { recipients: [handle], subject: handle, kind: "factor_removed", actorRole: "holder", at: now });
    const actor = pageActor(session);
    let factor;
    try {
      factor = ref ? factorRefFromStore(ref) : newFactorRef();
    } catch {
      factor = newFactorRef(); // a reference made before Task 12 does not have the audit shape
    }
    const entries = [actions.factorRemove({ actor, subject: handle, factor, kind })];
    if (needsPassword) {
      // REQ-SEC-076 item 3: the removal paired with a new password is a password change, in the same transaction and its audit record, and the holder is told.
      entries.push(actions.passwordChange({ actor, subject: handle, cause: "last_factor_removed" }));
      await notify(tx, { recipients: [handle], subject: handle, kind: "password_changed", actorRole: "holder", at: now });
    }
    return { out: { removed: kind, passwordChanged: needsPassword }, audit: entries };
  });
}

/** A new set of recovery codes: the earlier set stops working at once (REQ-SEC-077 item 1). Needs a bound factor and the freshness window. */
export async function issueRecoveryCodes(d: EnrolDeps, session: PageSession): Promise<Outcome<{ codes: string[] }>> {
  const handle = session.handle;
  return run(d, session, async (record, tx, now) => {
    if (isBinding(session)) throw new Refused("session_gone"); // a binding session shows the codes of its binding and asks for no other set (REQ-SEC-063)
    await requireGate(tx, session, record, now);
    if (session.kind === "recovery") throw new Refused("session_gone"); // the recovery session shows the set its recovery issued, and asks for no other
    if (!hasFactors(record)) throw new Refused("no_factor");
    const set = newRecoverySet(handle);
    record.recoveryHashes = set.hashes;
    await notify(tx, { recipients: [handle], subject: handle, kind: "recovery_codes_reissued", actorRole: "holder", at: now });
    return { out: { codes: set.codes }, audit: [actions.recoveryCodesIssue({ actor: pageActor(session), subject: handle, cause: "requested" })] };
  });
}

