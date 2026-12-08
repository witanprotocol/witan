// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The holder removes a factor, and when it is the last one of a short password also sets a new password (REQ-SEC-076 item 3, REQ-SEC-081 item 3; BP-33 fix
// round 1, item 11). The new password is a password change, so the request is checked exactly as the change page checks its own, in the same order:
//
//   1. everything that needs no password and no hash: the anti-CSRF token and the session (the route), a recovery or binding session, the freshness window,
//      REQ-SEC-080 items 3 to 5, the presence of both passwords, and the new password's own rules;
//   2. a disabled password sign-in, which refuses without checking;
//   3. the current password, on the person's counter, as a sign-in checks it (a wait refuses unchecked and counts nothing; a wrong one counts), inside the bound
//      the sign-in uses for its hashes;
//   4. only then the new password is hashed;
//   5. ONE locked step (`removeFactor`): the session and the freshness are checked again from the locked state, the epoch must still be the one the current
//      password was verified at, and the factor goes together with the new hash.
//
// A removal that does not need a new password (another factor stays, or the password is already 15 code points) takes no password: a request for it that
// carries a non-empty value in any password field (the current password, the new one or its repeat) is refused (`password_unexpected`) and changes nothing, after the record read that decides it and before any
// password is checked, hashed or counted, so its answer is the same whether the current password is right or wrong (REQ-SEC-076 item 3; BP-44, decision 260
// (1)). An empty field is an absent one. A field the route found present but not as one string (sent twice, or a JSON number, list or object: `malformed`)
// carries a value, in every session kind (decision 263); on a removal that needs a new password it is refused as missing, since it cannot be checked.
import { isBinding, type PageSession } from "../auth/sessions.js";
import { newPasswordAcceptable } from "./blocklist.js";
import { Refused, removeFactor, type Outcome } from "./enrol.js";
import { checkCurrentAndHash, gate, type PasswordDeps } from "./password.js";

/** Whether removing `factor` takes the account's last bound factor away. Pure. */
function isLastFactor(record: { totp: { ref?: string | undefined } | null; passkeys: ReadonlyArray<{ ref: string }> }, factor: string): boolean {
  const isPasskey = record.passkeys.some((p) => p.ref === factor);
  const isTotp = record.totp !== null && (factor === "totp" || (record.totp.ref !== undefined && record.totp.ref === factor));
  if (!isPasskey && !isTotp) return false;
  const remaining = (isTotp ? 0 : record.totp ? 1 : 0) + record.passkeys.length - (isPasskey ? 1 : 0);
  return remaining === 0;
}

export async function removeFactorChecked(
  d: PasswordDeps,
  session: PageSession,
  input: { factor: string; current?: string; next?: string; again?: string; malformed?: boolean; source: string },
): Promise<Outcome<{ removed: "totp" | "passkey"; passwordChanged: boolean }>> {
  const hasCurrent = input.current !== undefined && input.current !== "";
  const hasNext = input.next !== undefined && input.next !== "";
  // The repeat of the new password is a password field too (REQ-SEC-076 item 3): a removal that needs none refuses it as it refuses the other two.
  const hasAgain = input.again !== undefined && input.again !== "";
  const carries = hasCurrent || hasNext || hasAgain || input.malformed === true;
  // A recovery session sets no password and checks none (REQ-SEC-080 item 1): a request that carries one is refused before anything else.
  if (session.kind === "recovery" && carries) return { kind: "refused", why: "recovery_password" };
  const opened = await d.enrol.store.openRecord(session.handle);
  if (opened.kind !== "ok") return { kind: "unavailable" };
  const before = opened.record;
  // A recovery session takes no password and no check: `removeFactor` decides it (REQ-SEC-080 item 2 refuses the last factor of a short password there).
  if (session.kind === "recovery") return removeFactor(d.enrol, session, { factor: input.factor });
  // A removal that needs no new password refuses any password sent with it, before any check, hash or count; without one it goes ahead.
  if (!isLastFactor(before, input.factor) || before.passwordLong) {
    if (carries) return { kind: "refused", why: "password_unexpected" };
    return removeFactor(d.enrol, session, { factor: input.factor });
  }
  // From here the removal sets a new password. One of the two alone is refused before any check or hash, and counts nothing.
  if (!hasCurrent || !hasNext || input.malformed === true) return { kind: "refused", why: "password_needed" };
  const current = input.current as string;
  const next = input.next as string;
  const orgName = (await d.enrol.orgName?.()) ?? null;
  try {
    if (isBinding(session)) throw new Refused("session_gone");
    await gate(d.pool, session, before, d.enrol.clock.now());
    // After this removal the account has no factor: the 15 code point rule applies (REQ-SEC-063), with the opened record's name as a context word.
    const verdict = newPasswordAcceptable(next, { hasFactor: false, accountName: before.name, orgName });
    if (!verdict.ok) throw new Refused(verdict.reason === "too_short" ? "password_short" : "password_blocklisted");
  } catch (e) {
    if (e instanceof Refused) return { kind: "refused", why: e.why, ...(e.until ? { until: e.until } : {}) };
    throw e;
  }
  const checked = await checkCurrentAndHash(d, session.handle, before, { current, next, source: input.source });
  if (checked.kind === "refused") return { kind: "refused", why: checked.why };
  await d.step?.("after_current_checked");
  return removeFactor(d.enrol, session, { factor: input.factor, newPassword: { value: next, hash: checked.nextHash, epoch: checked.epoch } });
}
