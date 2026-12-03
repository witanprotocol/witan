// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The item store's queries. The only module that reads the item tables (Task 5 and 6 add the version queries).
import type { Pool, PoolClient } from "pg";
import type { KeyService } from "../crypto/key-service.js";
import { ID_PREFIXES, mintId } from "../ids.js";
import { assertScopeNameAllowed } from "./scope-names.js";
import { sealScopeName } from "./sealing.js";

type Db = Pick<Pool | PoolClient, "query">;

/** The org scope of an org, created if absent. Exactly one exists (a unique index), so a race returns the same row. */
export async function ensureOrgScope(db: Db, orgId: string): Promise<string> {
  await db.query("insert into scopes (id, org_id, kind) values ($1, $2, 'org') on conflict do nothing", [mintId(ID_PREFIXES.scope), orgId]);
  const { rows } = await db.query<{ id: string }>("select id from scopes where org_id = $1 and kind = 'org'", [orgId]);
  const id = rows[0]?.id;
  if (!id) throw new Error("org scope missing");
  return id;
}

/** A person's private scope, created on first need. The name is never stored: it is the fixed string `Private`. */
export async function ensurePrivateScope(db: Db, orgId: string, ownerHandle: string): Promise<string> {
  await db.query("insert into scopes (id, org_id, kind, owner_handle) values ($1, $2, 'private', $3) on conflict do nothing", [
    mintId(ID_PREFIXES.scope),
    orgId,
    ownerHandle,
  ]);
  const { rows } = await db.query<{ id: string }>("select id from scopes where owner_handle = $1", [ownerHandle]);
  const id = rows[0]?.id;
  if (!id) throw new Error("private scope missing");
  return id;
}

/** Creates a group scope with a sealed name, mapped to directory groups. The reserved-name check runs on the plaintext in memory (REQ-ITEM-014). */
export async function createGroupScope(db: Db, keys: KeyService, a: { orgId: string; name: string; groupIds: string[] }): Promise<string> {
  assertScopeNameAllowed(a.name);
  const id = mintId(ID_PREFIXES.scope);
  await db.query("insert into scopes (id, org_id, kind, sealed_name) values ($1, $2, 'group', $3)", [id, a.orgId, sealScopeName(keys, id, a.name)]);
  for (const g of a.groupIds) await db.query("insert into scope_groups (scope_id, group_id) values ($1, $2)", [id, g]);
  return id;
}

/** Sets the org scope's name (setup, or the admin page later). Default `Organisation` when never set. */
export async function setOrgScopeName(db: Db, keys: KeyService, orgId: string, name: string): Promise<void> {
  assertScopeNameAllowed(name);
  const { rows } = await db.query<{ id: string }>("select id from scopes where org_id = $1 and kind = 'org'", [orgId]);
  const id = rows[0]?.id;
  if (!id) throw new Error("org scope missing");
  await db.query("update scopes set sealed_name = $2 where id = $1", [id, sealScopeName(keys, id, name)]);
}
