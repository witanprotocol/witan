// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import pg from "pg";
import { SERVING_LOCK } from "../audit/serving-lock.js";
import { BackupError } from "./seal.js";

/** One backup or `witan maintain` at a time: the advisory lock key next to the audit lock (7_340_201) and the serving lock (7_340_202). */
export const BACKUP_LOCK = 7_340_203;

/**
 * Held for the whole run on one connection: no second backup or `witan maintain`, and no `witan restore` or `witan load` (they take the serving lock alone;
 * this shares it with the running server). Ends with the connection. Throws a `BackupError` that says what is running.
 */
export async function takeBackupLock(ownerUrl: string, applicationName: string): Promise<pg.Client> {
  const lock = new pg.Client({ connectionString: ownerUrl, connectionTimeoutMillis: 10_000, application_name: applicationName });
  lock.on("error", () => undefined);
  await lock.connect();
  try {
    const { rows } = await lock.query<{ one: boolean; serving: boolean }>("select pg_try_advisory_lock($1) as one, pg_try_advisory_lock_shared($2) as serving", [BACKUP_LOCK, SERVING_LOCK]);
    if (rows[0]?.one !== true) throw new BackupError("another backup or `witan maintain` is running");
    if (rows[0].serving !== true) throw new BackupError("a restore is running");
    return lock;
  } catch (e) {
    await lock.end().catch(() => undefined);
    throw e;
  }
}
