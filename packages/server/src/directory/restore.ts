// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The directory half of the restore procedure (REQ-CRYPT-062, REQ-CRYPT-128 item 7.1, REQ-CRYPT-111 item 4; BP-33 Task 13). A restore puts back an item store
// and a keyring taken at different times, so two things in the keyring may disagree with the restored records: the generation floors and the lookup entries.
//
// Everything is computed first and then written in one keyring transaction (floors and entries together).
//
//   floors   every restored record that authenticates and parses has its floor set to its own generation, whatever the floor was (a floor above the
//            record would otherwise lock the account out; one below would let an older copy through). A record that fails to authenticate keeps its floor.
//   entries  recomputed from the restored records that authenticate and parse (the key form of their name); every other entry is deleted, except one
//            whose handle has a restored record that fails to authenticate, which is kept so the name stays taken and the account stays fail closed.
//            Two restored records with one key form keep the entry of the account the name reached before the restore, and an alert is raised.
//
// Nothing here logs or prints a name; handles may appear.
import type { Pool } from "pg";
import { keyForm } from "../accounts/name.js";
import type { KeyService } from "../crypto/key-service.js";
import type { KeyringOwner } from "../keyring/store.js";
import { openRecordPlain } from "../upgrade/precheck.js";

export interface RestoreDirectoryDeps {
  pool: Pick<Pool, "query">;
  ring: KeyringOwner;
  keys: KeyService;
  report: (reason: "bad_person_record", keyId: string) => Promise<void>;
}

export interface RestoreDirectoryResult {
  floorsSet: number;
  /** Handles of restored records that failed to authenticate or parse: their floor and entry were kept, and they stay fail closed. */
  unreadable: string[];
  /** Handles whose name shares a key form with another restored record and whose entry was not kept. */
  collided: string[];
  entriesRemoved: number;
  entriesAdded: number;
}

/**
 * Whether the item store holds any plaintext account name, password hash or group name (REQ-CRYPT-062 as PR #32 words it): the test is on values, not on
 * columns, so a column left behind with only nulls does not refuse. A restore of such a store refuses before anything is written.
 */
export async function plaintextHeld(db: Pick<Pool, "query">): Promise<boolean> {
  // The earlier layout's three columns; the identifiers are these constants, never input.
  for (const [table, column] of [["users", "username"], ["users", "password_hash"], ["groups", "name"]] as const) {
    const there = await db.query("select 1 from information_schema.columns where table_schema = current_schema() and table_name = $1 and column_name = $2", [table, column]);
    if (there.rows.length === 0) continue;
    if ((await db.query(`select 1 from ${table} t where t.${column} is not null limit 1`)).rows.length > 0) return true;
  }
  return false;
}

export async function restoreDirectory(d: RestoreDirectoryDeps): Promise<RestoreDirectoryResult> {
  const handles = (await d.pool.query<{ person_handle: string }>("select person_handle from persons order by person_handle")).rows.map((r) => r.person_handle);
  const unreadable: string[] = [];
  const named = new Map<string, string[]>(); // hex of the entry value -> handles
  const macOf = new Map<string, Buffer>();
  const floors: Array<{ handle: string; generation: number }> = [];
  for (const handle of handles) {
    const r = await openRecordPlain({ owner: d.pool, ring: d.ring, keys: d.keys }, handle);
    if (r.kind === "unavailable") throw new Error("the keys are not available to the restore of the directory");
    if (r.kind !== "ok" || !("passwordEpoch" in r.record)) {
      // No record, a record that does not open, and one still in format 1 (a store from before the upgrade, which the restore refuses earlier) are all
      // fail closed: floor and entry stay as they were.
      unreadable.push(handle);
      continue;
    }
    floors.push({ handle, generation: r.record.generation });
    const mac = d.keys.builtinNameMac(keyForm(r.record.name));
    const hex = mac.toString("hex");
    macOf.set(hex, mac);
    named.set(hex, [...(named.get(hex) ?? []), handle]);
  }
  const wanted: Array<{ mac: Buffer; handle: string }> = [];
  const collided: string[] = [];
  for (const [hex, owners] of named) {
    const mac = macOf.get(hex) as Buffer;
    if (owners.length === 1) {
      wanted.push({ mac, handle: owners[0] as string });
      continue;
    }
    // Two records, one name: the entry the keyring held before the restore decides, else the lowest handle (REQ-CRYPT-111 item 4).
    const before = await d.ring.findLookupEntry(mac);
    const keeper = before !== null && owners.includes(before) ? before : (owners[0] as string);
    wanted.push({ mac, handle: keeper });
    collided.push(...owners.filter((h) => h !== keeper));
  }
  if (unreadable.length > 0 || collided.length > 0) await d.report("bad_person_record", "person-record").catch(() => undefined);
  // The floors and the entries change together, in one keyring transaction: a stop leaves both as they were.
  const changed = await d.ring.replaceDirectoryEntries(wanted, unreadable, floors);
  return { floorsSet: floors.length, unreadable, collided, entriesRemoved: changed.removed, entriesAdded: changed.added };
}
