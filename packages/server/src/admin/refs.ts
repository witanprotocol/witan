// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// How the admin screens name a group and a scope (REQ-ADM-020, 021, REQ-CRYPT-124): a group by its name opened at render, its short reference and its
// number of members, marked where another group of the org has a name of the same key form; a scope by its name opened at render. Nothing here is stored.
import type { Pool, PoolClient } from "pg";
import { keyForm } from "../accounts/name.js";
import type { KeyService } from "../crypto/key-service.js";
import { openGroupNames, openScopeNames } from "../items/sealing.js";
import type { GroupId, GroupRef, ScopeId, ScopeRef } from "./api.js";

type Db = Pick<Pool | PoolClient, "query">;
const CROCKFORD = "0123456789abcdefghjkmnpqrstvwxyz";

/** Lower-case Crockford base32 of the random part of a group's ID: the last 48 bits of the UUID, never a time prefix (REQ-ADM-021). */
export function randomPartBase32(id: string): string {
  let value = BigInt(`0x${id.replace(/-/g, "").slice(-12)}`);
  let out = "";
  for (let i = 0; i < 10; i++) {
    out = (CROCKFORD[Number(value & 31n)] as string) + out;
    value >>= 5n;
  }
  return out;
}

/** The short references of the org's groups: 4 characters, more only where needed to tell two groups apart (REQ-ADM-021). */
export function shortRefs(ids: readonly string[]): Map<string, string> {
  const full = new Map(ids.map((id) => [id, randomPartBase32(id)]));
  const out = new Map<string, string>();
  for (const [id, b32] of full) {
    let n = 4;
    while (n < b32.length && [...full].some(([other, o]) => other !== id && o.startsWith(b32.slice(0, n)))) n++;
    out.set(id, b32.slice(0, n));
  }
  return out;
}

/** Every group of the org as a `GroupRef`, by ID. A name that fails to open is null (shown as an unknown group); its alert is raised by the open. */
export async function groupRefs(keys: KeyService, db: Db): Promise<Map<GroupId, GroupRef>> {
  const { rows } = await db.query<{ id: string; members: string }>("select g.id, (select count(*) from group_members m where m.group_id = g.id) as members from groups g");
  const names = await openGroupNames(keys, db, "all");
  const shorts = shortRefs(rows.map((r) => r.id));
  const forms = new Map<string, number>();
  for (const n of names.values()) if (n !== undefined) forms.set(keyForm(n), (forms.get(keyForm(n)) ?? 0) + 1);
  const out = new Map<GroupId, GroupRef>();
  for (const r of rows) {
    const name = names.get(r.id) ?? null;
    out.set(r.id as GroupId, { id: r.id as GroupId, name, shortRef: shorts.get(r.id) as string, members: Number(r.members), sameName: name !== null && (forms.get(keyForm(name)) ?? 0) > 1 });
  }
  return out;
}

/** The scopes as `ScopeRef`s, by ID; a private scope is never one of them. */
export async function scopeRefs(keys: KeyService, db: Db, ids: readonly string[]): Promise<Map<ScopeId, ScopeRef>> {
  const out = new Map<ScopeId, ScopeRef>();
  if (ids.length === 0) return out;
  const { rows } = await db.query<{ id: string; kind: "org" | "group" }>("select id, kind from scopes where id = any($1::text[]) and kind <> 'private'", [[...ids]]);
  const names = await openScopeNames(keys, db, rows.map((r) => r.id));
  for (const r of rows) out.set(r.id as ScopeId, { id: r.id as ScopeId, name: names.get(r.id) ?? null, kind: r.kind });
  return out;
}
