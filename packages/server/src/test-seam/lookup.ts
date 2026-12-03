// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Directory lookups the seam's routes share (test build only).
import type { Pool } from "pg";

export type Q = Pick<Pool, "query">;

export const personOf = async (db: Q, username: string): Promise<{ id: string; handle: string } | undefined> =>
  (
    await db.query<{ id: string; handle: string }>(
      "select p.id, p.person_handle as handle from users u join persons p on p.id = u.person_id where lower(u.username) = lower($1)",
      [username],
    )
  ).rows[0];

export const groupId = async (db: Q, name: string): Promise<string | undefined> =>
  (await db.query<{ id: string }>("select id from groups where name = $1", [name])).rows[0]?.id;
