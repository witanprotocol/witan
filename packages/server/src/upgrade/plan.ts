// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// What the one-time upgrade of an earlier release's directory finds (REQ-CRYPT-129): the plaintext account names and password hashes of `users` and the
// plaintext group names of `groups`, read as the owner role. Nothing here writes. A name, hash or group name read here is never logged or put in a message.
import type { Pool } from "pg";
import { StartupRefusal } from "../crypto/key-service.js";

/** The advisory lock the upgrade holds from its first read to its marker; the first thing it takes (lock order: before every other lock). */
export const UPGRADE_LOCK = 7_340_002;

/** An upgrade that refuses: nothing was written. The message names the failed check and handles, never a name, hash or group name. */
export class UpgradeRefusal extends StartupRefusal {}

export interface Legacy {
  handle: string;
  name: string;
  passwordHash: string;
}
export interface LegacyGroup {
  id: string;
  name: string;
}
export interface UpgradePlan {
  /** Any of the three plaintext columns is present. */
  plaintext: boolean;
  accounts: Legacy[];
  groups: LegacyGroup[];
}

type Db = Pick<Pool, "query">;

async function hasColumn(db: Db, table: string, column: string): Promise<boolean> {
  const { rows } = await db.query("select 1 from information_schema.columns where table_schema = current_schema() and table_name = $1 and column_name = $2", [table, column]);
  return rows.length > 0;
}

/** Whether any of the three plaintext columns exists. Reads column metadata only, never a value (REQ-CRYPT-129 item 9: with the marker no value is read). */
export async function plaintextColumnsPresent(db: Db): Promise<boolean> {
  return (await hasColumn(db, "users", "username")) || (await hasColumn(db, "users", "password_hash")) || (await hasColumn(db, "groups", "name"));
}

export async function planUpgrade(db: Db): Promise<UpgradePlan> {
  const names = await hasColumn(db, "users", "username");
  const hashes = await hasColumn(db, "users", "password_hash");
  const groupNames = await hasColumn(db, "groups", "name");
  const accounts: Legacy[] = [];
  if (names && hashes) {
    const { rows } = await db.query<{ person_handle: string; username: string; password_hash: string }>(
      "select p.person_handle, u.username, u.password_hash from users u join persons p on p.id = u.person_id order by p.person_handle",
    );
    for (const r of rows) accounts.push({ handle: r.person_handle, name: r.username, passwordHash: r.password_hash });
  }
  const groups: LegacyGroup[] = [];
  if (groupNames) {
    const { rows } = await db.query<{ id: string; name: string }>("select id, name from groups order by id");
    for (const r of rows) groups.push({ id: r.id, name: r.name });
  }
  return { plaintext: names || hashes || groupNames, accounts, groups };
}
