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
//   credentials  (slice 2d) the `builtin-cred` entry of every credential a restored record holds, under the same rule. One ID that two restored records
//            hold keeps the entry from before the restore only when it maps to one of them; otherwise it gets no entry, so a stale entry (option C, #280
//            item 1) does not survive a restore (Cass N3, R2-N2). An alert is raised either way.
//
// Nothing here logs or prints a name; handles may appear.
import type { Pool } from "pg";
import { credentialMac, CredentialIdInvalid } from "../accounts/credential-mac.js";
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
  /** Credential IDs held by two restored records (counted, never named): the entry from before the restore was kept only when it maps to one of them. */
  sharedCredentials: number;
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
  const held = new Map<string, string[]>(); // hex of a credential's entry value -> handles of the records that hold the credential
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
    for (const p of r.record.passkeys) {
      let cmac: Buffer;
      try {
        cmac = credentialMac(d.keys, p.credentialId);
      } catch (e) {
        if (e instanceof CredentialIdInvalid) continue; // no binding wrote such an ID, so it never had an entry
        throw e;
      }
      const chex = cmac.toString("hex");
      macOf.set(chex, cmac);
      const holders = held.get(chex) ?? [];
      if (!holders.includes(handle)) holders.push(handle);
      held.set(chex, holders);
    }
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
  let sharedCredentials = 0;
  for (const [hex, holders] of held) {
    const mac = macOf.get(hex) as Buffer;
    if (holders.length === 1) {
      wanted.push({ mac, handle: holders[0] as string });
      continue;
    }
    // One credential, two records: the entry from before the restore stays only when it maps to one of them; else none (REQ-CRYPT-111 items 2 and 4).
    sharedCredentials += 1;
    const before = await d.ring.findLookupEntry(mac);
    if (before !== null && holders.includes(before)) wanted.push({ mac, handle: before });
  }
  if (unreadable.length > 0 || collided.length > 0 || sharedCredentials > 0) await d.report("bad_person_record", "person-record").catch(() => undefined);
  // The floors and the entries change together, in one keyring transaction: a stop leaves both as they were.
  const changed = await d.ring.replaceDirectoryEntries(wanted, unreadable, floors);
  return { floorsSet: floors.length, unreadable, collided, sharedCredentials, entriesRemoved: changed.removed, entriesAdded: changed.added };
}
