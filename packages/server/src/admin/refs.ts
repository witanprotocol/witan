// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// How the admin screens name a group and a scope (REQ-ADM-020, 021, REQ-CRYPT-124): a group by its name opened at render, its short reference and its
// number of members, marked where another group of the org has a name of the same key form; a scope by its name opened at render. Nothing here is stored.
import type { Pool, PoolClient } from "pg";
import { keyForm } from "../accounts/name.js";
import { raiseAlert, type AlertDeps } from "../alerts/raise.js";
import type { KeyService } from "../crypto/key-service.js";
import { openGroupNames, openScopeNames } from "../items/sealing.js";
import type { GroupId, GroupRef, ScopeId, ScopeRef } from "./api.js";
import { shortRefs } from "./short-ref.js";

type Db = Pick<Pool | PoolClient, "query">;

/**
 * Every group of the org as a `GroupRef`, by ID. A name that fails to open is null (shown as an unknown group), and its `group_name` alert is stored
 * through `alerts` (REQ-CRYPT-130 items 1, 4, 7): the live view alone would vanish when an admin renames the group (Cass on Quinn Q10).
 */
export async function groupRefs(keys: KeyService, db: Db, alerts: AlertDeps): Promise<Map<GroupId, GroupRef>> {
  return (await groupSnapshot(keys, db, alerts)).refs;
}

/**
 * As `groupRefs`, with each group's generation from the same statement as its member count. Run on one repeatable read transaction, the names come from
 * the same snapshot too, so a form bound to these generations shows exactly what they stand for (Rex, REQ-SEC-049).
 */
export async function groupSnapshot(keys: KeyService, db: Db, alerts: AlertDeps): Promise<{ refs: Map<GroupId, GroupRef>; generations: Map<GroupId, number> }> {
  const { rows } = await db.query<{ id: string; generation: string; members: string }>(
    "select g.id, g.generation, (select count(*) from group_members m where m.group_id = g.id) as members from groups g",
  );
  const names = await openGroupNames(keys, db, "all");
  for (const [id, n] of names) if (n === undefined) raiseAlert(alerts, { kind: "group_name", subject: { type: "group", id } });
  const shorts = shortRefs(rows.map((r) => r.id));
  const forms = new Map<string, number>();
  for (const n of names.values()) if (n !== undefined) forms.set(keyForm(n), (forms.get(keyForm(n)) ?? 0) + 1);
  const out = new Map<GroupId, GroupRef>();
  for (const r of rows) {
    const name = names.get(r.id) ?? null;
    out.set(r.id as GroupId, { id: r.id as GroupId, name, shortRef: shorts.get(r.id) as string, members: Number(r.members), sameName: name !== null && (forms.get(keyForm(name)) ?? 0) > 1 });
  }
  return { refs: out, generations: new Map(rows.map((r) => [r.id as GroupId, Number(r.generation)])) };
}

/** The scopes as `ScopeRef`s, by ID; a private scope is never one of them. A name that fails to open is null and stores a `scope_name` alert (Q10). */
export async function scopeRefs(keys: KeyService, db: Db, alerts: AlertDeps, ids: readonly string[]): Promise<Map<ScopeId, ScopeRef>> {
  const out = new Map<ScopeId, ScopeRef>();
  if (ids.length === 0) return out;
  const { rows } = await db.query<{ id: string; kind: "org" | "group" }>("select id, kind from scopes where id = any($1::text[]) and kind <> 'private'", [[...ids]]);
  const names = await openScopeNames(keys, db, rows.map((r) => r.id), scopeNameFailed(alerts));
  for (const r of rows) out.set(r.id as ScopeId, { id: r.id as ScopeId, name: names.get(r.id) ?? null, kind: r.kind });
  return out;
}

/** The failure callback of `openScopeNames` on an admin path: a scope name alert carries no subject (REQ-CRYPT-130 item 1). */
export function scopeNameFailed(alerts: AlertDeps): () => void {
  return () => raiseAlert(alerts, { kind: "scope_name", subject: { type: "none" } });
}
