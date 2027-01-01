// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Group, scope and display names on the admin page (REQ-PRIN-026 item 5, REQ-PRIN-033 item 2, REQ-ITEM-014, 015, REQ-CRYPT-124; #277 item 9). Before sealing, every Cc, bidirectional
// formatting and default-ignorable code point is removed and the rest is normalised to NFC; spaces are allowed. Two names are the same name when their key
// forms are equal. The uniqueness check opens every name of the kind in memory, under `NAMES_LOCK` (the caller runs with `locks.names`), compares key
// forms and stores nothing derived; a name that fails to open is skipped and raises the integrity alert, and never blocks. No look-alike check in slice 3.
import type { PoolClient } from "pg";
import { BIDI, keyForm, trimWhiteSpace } from "../accounts/name.js";
import { raiseAlert, type AlertDeps } from "../alerts/raise.js";
import type { KeyService } from "../crypto/key-service.js";
import { listAccounts, type ListDeps } from "../directory/list.js";
import type { PersonHandle } from "../directory/types.js";
import { assertScopeNameAllowed, MAX_NAME_CHARS, ReservedScopeName } from "../items/scope-names.js";
import { openGroupNames, openScopeNames } from "../items/sealing.js";
import type { FieldErrorKey, NameClash } from "./api.js";
import { scopeNameFailed } from "./refs.js";

const REMOVED = /^[\p{Cc}\p{Default_Ignorable_Code_Point}]$/u;

/** The name as it is sealed: the removed code points gone, white space at the ends trimmed, NFC. */
export function cleanName(raw: string): string {
  const kept = [...raw].filter((c) => !REMOVED.test(c) && !BIDI.has(c.codePointAt(0) as number)).join("");
  return trimWhiteSpace(kept).normalize("NFC");
}

export type NameCheck = { ok: true; name: string } | { ok: false; key: FieldErrorKey };

/**
 * A group name is 1 to 200 code points of the cleaned NFC form (REQ-PRIN-033 item 2), as a scope name is (REQ-ITEM-015): the limit is the wire length of
 * `ScopeRef.name` (`maxLength` 200 in schemas/common.schema.json), and a scope can be created with a new group of its own name (decision #295).
 */
export function checkGroupName(raw: string): NameCheck {
  const name = cleanName(raw);
  if (name === "") return { ok: false, key: "name_empty" };
  return [...name].length > MAX_NAME_CHARS ? { ok: false, key: "name_too_long" } : { ok: true, name };
}

/**
 * A display name follows the same rule (REQ-PRIN-026 item 5, REQ-PRIN-034): 1 to 200 code points once cleaned. Default-ignorable code points go too, as they do
 * from the other names (#107), so two names that look the same are the same.
 */
export const checkDisplayName = checkGroupName;

/** A scope name also follows the one scope name rule of REQ-ITEM-014 (never `Private` or a look-alike of it) and REQ-ITEM-015 (1 to 200 code points). */
export function checkScopeName(raw: string): NameCheck {
  const name = cleanName(raw);
  if (name === "") return { ok: false, key: "name_empty" };
  try {
    assertScopeNameAllowed(name);
  } catch (e) {
    // The rule refuses only `Private` and its look-alikes, and a name of more than 200 code points (the empty name is refused above).
    return { ok: false, key: e instanceof ReservedScopeName ? "name_reserved" : "name_too_long" };
  }
  return { ok: true, name };
}

/** The key form of a display name for telling two of them apart: spaces inside it are ignored too, since people overlook them (Kai M1). */
export const displayForm = (name: string): string => keyForm(name).replace(/\p{White_Space}+/gu, "");

/**
 * What else in the org has this display name (REQ-PRIN-026 item 5, decision #386): the display name of other accounts, and the sign-in name of any account,
 * the person's own included. The admin is asked about it, never refused. Null: nothing, or the account shows this very name already. `who` is the account,
 * or the sign-in name of one that is being created. Every record is opened in memory and nothing derived is stored; one that does not open is skipped (its
 * open raised the alert). It takes connections of its own: never call it inside a transaction.
 */
export async function displayNameClash(d: ListDeps, name: string, who: { handle: PersonHandle } | { signInName: string }): Promise<NameClash | null> {
  const all = (await listAccounts(d)).filter((l) => !l.unreadable);
  const own = "handle" in who ? all.find((l) => l.handle === who.handle) : undefined;
  if (own?.record.displayName === name) return null;
  const others = all.filter((l) => l !== own);
  const [signIn, shown] = [keyForm(name), displayForm(name)];
  const ownName = "signInName" in who ? who.signInName : own?.name;
  const ownSignIn = ownName !== undefined && keyForm(ownName) === signIn;
  const signInOf = others.find((l) => keyForm(l.name) === signIn)?.name;
  const same = others.filter((l) => l.record.displayName !== undefined && displayForm(l.record.displayName) === shown);
  if (!ownSignIn && signInOf === undefined && !same[0]) return null;
  return { ownSignIn, ...(signInOf !== undefined ? { signInOf } : {}), ...(same[0] ? { others: { count: same.length, first: same[0].name } } : {}) };
}

type Db = Pick<PoolClient, "query">;

/** Whether another group of the org has the same name. Runs under `NAMES_LOCK` on the action's transaction. */
export async function groupNameTaken(keys: KeyService, db: Db, alerts: AlertDeps, name: string, except?: string): Promise<boolean> {
  const want = keyForm(name);
  for (const [id, n] of await openGroupNames(keys, db, "all")) {
    // The group being renamed is checked too: its alert is stored before the rename clears the condition (Cass on Quinn Q10).
    if (n === undefined) {
      raiseAlert(alerts, { kind: "group_name", subject: { type: "group", id } });
      continue;
    }
    if (id === except) continue;
    if (keyForm(n) === want) return true;
  }
  return false;
}

/** Whether another group or org scope has the same name (a private scope's name is the fixed `Private`, refused by the scope name rule). */
export async function scopeNameTaken(keys: KeyService, db: Db, alerts: AlertDeps, name: string, except?: string): Promise<boolean> {
  const want = keyForm(name);
  const { rows } = await db.query<{ id: string }>("select id from scopes where kind <> 'private'");
  for (const [id, n] of await openScopeNames(keys, db, rows.map((r) => r.id), scopeNameFailed(alerts))) {
    if (id === except || n === undefined) continue;
    if (keyForm(n) === want) return true;
  }
  return false;
}
