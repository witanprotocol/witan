// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The hold after a recovery (REQ-SEC-077 item 4; owner ruling 2026-12-05, option C of Kai's choices). For 24 hours after a successful recovery (and after an
// admin reset or a removal under REQ-SEC-079, which later slices add), a second factor bound after that event does not start the freshness window of
// REQ-SEC-027 while the account is an admin of the org or a steward of any scope; the role is decided when the factor is verified. A held factor still
// counts as the second factor of a sign-in. The time of the event and, for each factor bound while the hold runs, the time its hold ends live in the sealed
// person record, so they survive a restart and change only with the record. A verification made while its factor is held does not start the window when
// the hold ends: the next verification, after the end, does.
import type { PoolClient } from "pg";
import type { PersonHandle } from "../directory/types.js";
import type { PasskeyEntry, PersonRecord } from "./record.js";

/** In production the hold is 24 hours. Only a test configuration may shorten it, and the server declares that (Task 16). */
export const HOLD_MS = 24 * 60 * 60 * 1000;

/** The time a factor bound now would be held until: the end of the running hold, or none when there is no event or it has ended. */
export function holdEndForNewFactor(record: Pick<PersonRecord, "holdEventAt">, now: Date, holdMs: number = HOLD_MS): string | undefined {
  if (!record.holdEventAt) return undefined;
  const end = Date.parse(record.holdEventAt) + holdMs;
  return end > now.getTime() ? new Date(end).toISOString() : undefined;
}

export type VerifiedFactor = { kind: "totp" } | { kind: "passkey"; entry: PasskeyEntry };

/**
 * The time a factor bound now is held back from password changes until (REQ-SEC-080 items 4 and 5): the later of the end of the recovery hold and the end of
 * the first-binding hold, or none when neither runs. `first` says this binding is the account's first, which starts the first-binding hold now. This is a
 * field of its own, apart from the freshness hold above, so that a first binding never holds an admin's or a steward's freshness window (TC-AUTH-048 f2).
 */
export function passwordHoldEndForNewFactor(
  record: Pick<PersonRecord, "holdEventAt" | "firstBindingAt">,
  now: Date,
  first: boolean,
  holdMs: number = HOLD_MS,
  firstBindingMs: number = holdMs,
): string | undefined {
  const events: Array<[string, number]> = [];
  if (record.holdEventAt) events.push([record.holdEventAt, holdMs]);
  const binding = first ? now.toISOString() : record.firstBindingAt;
  if (binding) events.push([binding, firstBindingMs]);
  const ends = events.map(([e, ms]) => Date.parse(e) + ms).filter((end) => end > now.getTime());
  return ends.length === 0 ? undefined : new Date(Math.max(...ends)).toISOString();
}

/**
 * True while the factor's password hold (`passwordHoldEndsAt`) has not passed, whatever the account's role. Decided at every verification, never at change time:
 * the session records `password_unheld` when this is false and the change reads that bit (REQ-SEC-080 item 4).
 */
export function passwordHeldNow(record: PersonRecord, factor: VerifiedFactor, now: Date): boolean {
  const raw = factor.kind === "totp" ? record.totp?.passwordHoldEndsAt : factor.entry.passwordHoldEndsAt;
  return raw !== undefined && new Date(raw).getTime() > now.getTime();
}

/** True when the account is an admin or a steward of any scope, read on the caller's transaction. */
export async function isPrivilegedAccount(tx: Pick<PoolClient, "query">, handle: PersonHandle): Promise<boolean> {
  const { rows } = await tx.query<{ privileged: boolean }>(
    `select (u.is_admin or exists (select 1 from scope_stewards st where st.person_id = p.id)) as privileged
       from persons p join users u on u.person_id = p.id where p.person_handle = $1`,
    [handle],
  );
  return rows[0]?.privileged ?? false;
}

/**
 * When the factor just verified is held back from the freshness window (`holdEndsAt` only), the time its hold ends; otherwise null. A factor is held while its recorded end is in the future and the account
 * is an admin or a steward right now. Nothing here changes anything: the caller leaves the window closed when this is not null.
 */
export async function freshnessHeldUntil(tx: Pick<PoolClient, "query">, handle: PersonHandle, record: PersonRecord, factor: VerifiedFactor, now: Date): Promise<Date | null> {
  const raw = factor.kind === "totp" ? record.totp?.holdEndsAt : factor.entry.holdEndsAt;
  if (raw === undefined) return null;
  const end = new Date(raw);
  if (end.getTime() <= now.getTime()) return null;
  return (await isPrivilegedAccount(tx, handle)) ? end : null;
}
