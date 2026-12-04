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
