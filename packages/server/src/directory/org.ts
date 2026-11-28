// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import type { Pool, PoolClient } from "pg";
import { newPersonHandle } from "./builtin.js";

type Db = Pick<Pool | PoolClient, "query">;

/** Creates the organisation identifier once (same entropy and encoding as a person handle); a later call keeps it. */
export async function ensureOrgId(db: Db): Promise<string> {
  await db.query("insert into org (singleton, org_id) values (true, $1) on conflict do nothing", [newPersonHandle()]);
  return getOrgId(db);
}

/** The organisation identifier carried in the `org` token claim. Throws if first-run setup has not happened. */
export async function getOrgId(db: Db): Promise<string> {
  const { rows } = await db.query<{ org_id: string }>("select org_id from org");
  const id = rows[0]?.org_id;
  if (!id) throw new Error("organisation not initialised: run first-run setup");
  return id;
}
