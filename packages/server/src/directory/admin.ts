// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import type { Pool, PoolClient } from "pg";

/**
 * Whether this person is an admin of the org right now, read live (REQ-AUD-051, Kai N8): the audit view calls it on every page request, not only when
 * a session is created, so a demotion takes effect on the next page. Lives here because nothing outside `directory/` reads directory tables
 * (REQ-PRIN-021). A disabled account is never an admin; an unknown handle is not one either.
 */
export async function isOrgAdmin(db: Pick<Pool, "query"> | Pick<PoolClient, "query">, handle: string): Promise<boolean> {
  const { rows } = await db.query<{ is_admin: boolean }>(
    "select u.is_admin from users u join persons p on p.id = u.person_id where p.person_handle = $1 and u.status = 'active'",
    [handle],
  );
  return rows[0]?.is_admin === true;
}
