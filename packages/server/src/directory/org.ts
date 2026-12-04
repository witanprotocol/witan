// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import type { Pool, PoolClient } from "pg";
import { newPersonHandle } from "./builtin.js";

type Db = Pick<Pool | PoolClient, "query">;

/** Creates the organisation identifier once (same entropy and encoding as a person handle); a later call keeps it. */
export async function ensureOrgId(db: Db, orgId: string = newPersonHandle()): Promise<string> {
  await db.query("insert into org (singleton, org_id) values (true, $1) on conflict do nothing", [orgId]);
  return getOrgId(db);
}

/** No org row: first-run setup has not happened. Distinct from a query failure, which propagates as itself. */
export class OrgNotInitialised extends Error {
  constructor() {
    super("organisation not initialised: run first-run setup");
  }
}

/** The organisation identifier carried in the `org` token claim. Throws OrgNotInitialised if setup has not happened. */
export async function getOrgId(db: Db): Promise<string> {
  const { rows } = await db.query<{ org_id: string }>("select org_id from org");
  const id = rows[0]?.org_id;
  if (!id) throw new OrgNotInitialised();
  return id;
}

/**
 * Upgrade path: a database set up before the org table existed has users but no org row. Gives it one,
 * made by the same generator as at setup. A database with no users is left alone (setup creates the row).
 */
export async function backfillOrgId(db: Db): Promise<void> {
  await db.query(
    "insert into org (singleton, org_id) select true, $1 where exists (select 1 from users) on conflict do nothing",
    [newPersonHandle()],
  );
}
