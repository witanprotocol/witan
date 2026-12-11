// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Group and scope names on the admin page (REQ-PRIN-033 item 2, REQ-ITEM-014, 015, REQ-CRYPT-124; #277 item 9). Before sealing, every Cc, bidirectional
// formatting and default-ignorable code point is removed and the rest is normalised to NFC; spaces are allowed. Two names are the same name when their key
// forms are equal. The uniqueness check opens every name of the kind in memory, under `NAMES_LOCK` (the caller runs with `locks.names`), compares key
// forms and stores nothing derived; a name that fails to open is skipped and raises the integrity alert, and never blocks. No look-alike check in slice 3.
import type { PoolClient } from "pg";
import { BIDI, keyForm, trimWhiteSpace } from "../accounts/name.js";
import { raiseAlert, type AlertDeps } from "../alerts/raise.js";
import type { KeyService } from "../crypto/key-service.js";
import { assertScopeNameAllowed, MAX_NAME_CHARS, ReservedScopeName } from "../items/scope-names.js";
import { openGroupNames, openScopeNames } from "../items/sealing.js";
import type { FieldErrorKey } from "./api.js";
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
