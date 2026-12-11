// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The holder changes their own password (REQ-SEC-081, REQ-SEC-080 items 1 and 3 to 5, REQ-SEC-016, REQ-SEC-062 item 1, REQ-SEC-063, REQ-SEC-064; BP-33 Task 10).
//
// Order of refusals: first those that need no password (the session kind, the freshness window, a session whose sign-in verified a factor, the hold, a
// disabled password sign-in, the new password's own rules), so that a request refused for them neither checks nor counts the current password; then the
// check of the current password on the person's counter, as a sign-in makes it; then ONE `changeRecord` transaction, which locks `persons` and the record and
// decides everything again from what it reads there: the session is live and inside the window, items 3 and 4 hold, the record's epoch is still the one the
// check saw, and the new password meets the rules for the factors the record holds now. Only then the record is sealed again with the new hash, the flag and
// the epoch plus one, every other session of the account (refresh tokens and MCP sessions included) ends, the open sign-in attempts of the account end, the
// holder's notice is queued and `account.password_change` is the last statement (REQ-AUD-020). The transaction is `changeRecord`'s plain READ COMMITTED
// one, never `withAuditedTx`'s repeatable read, so the revocation sees every session an issuing transaction committed while this one waited for the lock.
// The Argon2id hash of the new password is made before the transaction, outside every lock.
import type { Pool } from "pg";
import { actions, pageActor } from "../audit/index.js";
import { isBinding, type PageSession } from "../auth/sessions.js";
import type { PersonHandle } from "../directory/types.js";
import { newPasswordAcceptable } from "./blocklist.js";
import { latestPasswordHoldEnd, Refused, requireGate, run, setPassword, type EnrolDeps, type Outcome, type Why } from "./enrol.js";
import type { Guard } from "./guard.js";
import { notify } from "./notices.js";
import { hasPassword, type PersonRecord } from "./record.js";
import { hasFactors } from "./signin.js";

export interface PasswordDeps {
  enrol: EnrolDeps;
  /** A read-only handle for the refusals that need no password. */
  pool: Pick<Pool, "query">;
  guard: Pick<Guard, "checkPasswordForChange" | "passwordDisabled">;
  /** Checks a password against a stored hash. */
  /** With `null`, the dummy check (REQ-SEC-062 item 5); its answer is never taken. */
  verify: (hash: string | null, password: string) => Promise<boolean>;
  /** Makes the stored form of the new password (Argon2id). */
  hash: (password: string) => Promise<string>;
  /** A place in the sign-in's hash gate, held around the check and the hash (REQ-SEC-081 item 3, last sentence). Null: no place free. */
  slot: (source: string) => Promise<(() => void) | null>;
  /** Test hook: runs after the current password was checked and before the locked step. */
  step?: (name: "after_current_checked") => Promise<void> | void;
}

const codePoints = (s: string): number => [...s].length;

/** The refusals that need no password, decided from the session row and the record. Throws `Refused`. */
export async function gate(tx: Parameters<typeof requireGate>[0], session: PageSession, record: PersonRecord, now: Date): Promise<void> {
  // A recovery session sets no password (REQ-SEC-080 item 1) and a binding session none either (REQ-SEC-063).
  if (isBinding(session)) throw new Refused("session_gone");
  if (session.kind === "recovery") throw new Refused("recovery_password");
  const live = await requireGate(tx, session, record, now);
  // Item 3: only a session whose sign-in verified a factor of the account. Item 4: whose verification was outside the factor's password hold.
  if (live.factorKind !== "totp" && live.factorKind !== "passkey") throw new Refused("password_session");
  if (!live.passwordUnheld) throw new Refused("password_held", latestPasswordHoldEnd(record, now));
}

/** The new password's rules for the record as it is: 15 code points unless a factor is bound, then 8; the blocklist and the context words. Throws `Refused`. */
function acceptable(record: PersonRecord, next: string, orgName: string | null): void {
  const verdict = newPasswordAcceptable(next, { hasFactor: hasFactors(record), accountName: record.name, orgName });
  if (!verdict.ok) throw new Refused(verdict.reason === "too_short" ? "password_short" : "password_blocklisted");
}

/**
 * Steps 2 and 3 of the order of refusals, shared by the change page and the removal that sets a new password (REQ-SEC-081 item 3): a disabled password
 * sign-in refuses without checking; the current password is checked on the person's counter inside the hash bound; only after it verified is the new
 * password hashed. `epoch` is the password epoch of `before`, the record the current password was checked against.
 */
export async function checkCurrentAndHash(
  d: PasswordDeps,
  handle: PersonHandle,
  before: PersonRecord,
  input: { current: string; next: string; source: string },
): Promise<{ kind: "ok"; nextHash: string; epoch: number } | { kind: "refused"; why: Why }> {
  if (await d.guard.passwordDisabled(handle)) return { kind: "refused", why: "password_disabled" };
  const release = await d.slot(input.source);
  if (!release) return { kind: "refused", why: "password_wait" };
  try {
    // REQ-CRYPT-111 item 12.6: a record with no password answers every current password as wrong, with the work of one.
    const check = (): Promise<boolean> => (hasPassword(before) ? d.verify(before.passwordHash, input.current) : d.verify(null, input.current).then(() => false));
    const checked = await d.guard.checkPasswordForChange(handle, input.source, check);
    if (checked === "refused") return { kind: "refused", why: "password_wait" };
    if (checked === "wrong" || !hasPassword(before)) return { kind: "refused", why: "password_wrong" };
    return { kind: "ok", nextHash: await d.hash(input.next), epoch: before.passwordEpoch };
  } finally {
    release();
  }
}

/** `source` is the caller's source key (the one a sign-in counts on). `current` and `next` are what the holder typed. */
export async function changePassword(d: PasswordDeps, session: PageSession, input: { current: string; next: string; source: string }): Promise<Outcome<void>> {
  const handle: PersonHandle = session.handle;
  // A missing or empty current or new password is refused before anything is read, hashed or counted (REQ-SEC-081 item 3).
  if (!input.current || !input.next) return { kind: "refused", why: "password_wrong" };
  const opened = await d.enrol.store.openRecord(handle);
  if (opened.kind !== "ok") return { kind: "unavailable" };
  const before = opened.record;
  const orgName = (await d.enrol.orgName?.()) ?? null;
  // 1. Everything that needs no password and no hash.
  try {
    await gate(d.pool, session, before, d.enrol.clock.now());
    acceptable(before, input.next, orgName);
  } catch (e) {
    if (e instanceof Refused) return { kind: "refused", why: e.why, ...(e.until ? { until: e.until } : {}) };
    throw e;
  }
  // 2 and 3. The disabled check, the current password on the person's counter, then the new hash.
  const checked = await checkCurrentAndHash(d, handle, before, input);
  if (checked.kind === "refused") return { kind: "refused", why: checked.why };
  const { nextHash, epoch } = checked;
  await d.step?.("after_current_checked");
  // 3. The locked step.
  return run<void>(d.enrol, session, async (record, tx, now) => {
    await gate(tx, session, record, now);
    if (record.passwordEpoch !== epoch) throw new Refused("password_stale");
    acceptable(record, input.next, orgName);
    setPassword(record, nextHash, codePoints(input.next) >= 15);
    // A sign-in attempt that a password made correct before this change ends with it (defence in depth beside the epoch check).
    await tx.query("update signin_attempts set used_at = $2 where person_handle = $1 and used_at is null", [handle, now]);
    await d.enrol.sessions.revokeOtherSessions(handle, session.id, tx);
    await notify(tx, { recipients: [handle], subject: handle, kind: "password_changed", actorRole: "holder", at: now });
    return { out: undefined, audit: [actions.passwordChange({ actor: pageActor(session), subject: handle, cause: "holder" })] };
  });
}
