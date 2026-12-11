// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The scopes a person stewards right now (REQ-AUTHZ-022), read live on every call from the directory facts: the scope steward rows of an active
// account, and the org scope of this org for an active admin. A disabled account stewards nothing.
import type { Pool, PoolClient } from "pg";

type Db = Pick<Pool | PoolClient, "query">;

export async function stewardScopesOf(db: Db, handle: string, orgId: string): Promise<string[]> {
  const { rows } = await db.query<{ id: string }>(
    `select s.scope_id as id
       from scope_stewards s
       join persons p on p.id = s.person_id
       join users u on u.person_id = p.id and u.status = 'active'
       join scopes sc on sc.id = s.scope_id and sc.org_id = $2
      where p.person_handle = $1
     union
     select sc.id
       from persons p
       join users u on u.person_id = p.id and u.status = 'active' and u.is_admin
       join scopes sc on sc.org_id = $2 and sc.kind = 'org'
      where p.person_handle = $1
      order by id`,
    [handle, orgId],
  );
  return rows.map((r) => r.id);
}

/** Whether the person is a member of a group mapped to the group scope (REQ-PRIN-016, REQ-PRIN-032 item 1), from identifiers alone (REQ-PRIN-007). */
export async function memberOfScope(db: Db, scopeId: string, personId: string): Promise<boolean> {
  const { rows } = await db.query("select 1 from scope_groups sg join group_members gm on gm.group_id = sg.group_id where sg.scope_id = $1 and gm.person_id = $2 limit 1", [scopeId, personId]);
  return rows.length > 0;
}

export interface StewardFact {
  scopeId: string;
  handle: string;
  active: boolean;
  member: boolean;
}

/** The steward rows of the given scopes with the class M facts the admin page marks an inactive steward by (REQ-PRIN-032 item 3). */
export async function stewardFacts(db: Db, scopeIds: readonly string[]): Promise<StewardFact[]> {
  if (scopeIds.length === 0) return [];
  const { rows } = await db.query<{ scope_id: string; handle: string; active: boolean; member: boolean }>(
    `select s.scope_id, p.person_handle as handle, coalesce(u.status = 'active', false) as active,
            exists (select 1 from scope_groups sg join group_members gm on gm.group_id = sg.group_id where sg.scope_id = s.scope_id and gm.person_id = s.person_id) as member
       from scope_stewards s join persons p on p.id = s.person_id left join users u on u.person_id = p.id
      where s.scope_id = any($1::text[])
      order by s.scope_id, p.person_handle`,
    [[...scopeIds]],
  );
  return rows.map((r) => ({ scopeId: r.scope_id, handle: r.handle, active: r.active, member: r.member }));
}
