// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The checks of the one-time upgrade that write nothing (REQ-CRYPT-129 items 2 and 3; Cass I2, B1): two names that share one key form, and every existing
// account record that does not open. They run before any 2c migration (so a refused upgrade leaves a working earlier store, schema included) and again
// under the upgrade lock before the first write. A refusal names handles, never a name, hash or group name.
//
// The records are opened here with their own key and row, not through `AccountRecordStore`: that store reads the generation floor from the keyring, and an
// earlier keyring has no floor table yet. A record of format 1 or 2 is accepted; its floor does not exist before the upgrade.
import type { Pool } from "pg";
import { keyForm } from "../accounts/name.js";
import { parseRecord, parseRecordV1, type PersonRecord, type PersonRecordV1 } from "../accounts/record.js";
import { recordAad, recordKeyId } from "../accounts/store.js";
import { CryptoError, open } from "../crypto/aead.js";
import { KeyServiceUnavailable, personRecordKey, type KeyService } from "../crypto/key-service.js";
import type { PersonHandle } from "../directory/types.js";
import { unwrapPersonKey } from "../items/sealing.js";
import type { KeyringStore } from "../keyring/store.js";
import { UpgradeRefusal, type UpgradePlan } from "./plan.js";

export interface PrecheckDeps {
  owner: Pick<Pool, "query">;
  ring: Pick<KeyringStore, "getPersonKey" | "floorOf">;
  keys: KeyService;
  /** The content-free integrity alert (an unreadable record). */
  report: (reason: "bad_person_record", keyId: string) => Promise<void>;
}

const RESTORE = "The way back is a restore from a backup that holds both stores (witan restore); nothing was changed.";

/** Handles whose names share one key form, grouped. Pure; a name the creation rules would refuse is compared as it is. */
export function collisions(accounts: ReadonlyArray<{ handle: string; name: string }>): string[][] {
  const byForm = new Map<string, string[]>();
  for (const a of accounts) {
    const f = keyForm(a.name);
    byForm.set(f, [...(byForm.get(f) ?? []), a.handle]);
  }
  return [...byForm.values()].filter((g) => g.length > 1);
}

export type PlainRecord = { kind: "ok"; record: PersonRecord | PersonRecordV1 } | { kind: "none" } | { kind: "unreadable" } | { kind: "unavailable" };

/** Opens one account's record row without the generation floor: format 1 or 2, "none" (no row), "unreadable" or "unavailable" (the keys are away). */
export async function openRecordPlain(d: Pick<PrecheckDeps, "owner" | "ring" | "keys">, handle: string): Promise<PlainRecord> {
  const { rows } = await d.owner.query<{ person_key_version: number; generation: string; sealed: Buffer }>(
    "select person_key_version, generation, sealed from account_records where person_handle = $1",
    [handle],
  );
  const row = rows[0];
  if (!row) return { kind: "none" };
  const pk = await d.ring.getPersonKey(handle, row.person_key_version);
  if (!pk) return { kind: "unreadable" };
  try {
    const subkey = personRecordKey(unwrapPersonKey(d.keys, pk));
    const plain = open(subkey, row.sealed, recordAad(d.keys.currentOrgId, handle as PersonHandle, row.person_key_version), recordKeyId(row.person_key_version));
    try {
      const rec = parseRecord(plain) ?? parseRecordV1(plain);
      return rec && rec.generation === Number(row.generation) ? { kind: "ok", record: rec } : { kind: "unreadable" };
    } finally {
      plain.fill(0);
    }
  } catch (e) {
    if (e instanceof CryptoError) return { kind: "unreadable" };
    if (e instanceof KeyServiceUnavailable) return { kind: "unavailable" };
    throw e;
  }
}

/** The floor of a handle; a keyring that has not run the migration that creates the floors yet has none (0). */
async function floorOrZero(ring: Pick<KeyringStore, "floorOf">, handle: string): Promise<number> {
  try {
    return await ring.floorOf(handle);
  } catch (e) {
    if ((e as { code?: string }).code === "42P01") return 0;
    throw e;
  }
}

/** Throws `UpgradeRefusal` on a collision, an unreadable record or an outage. Writes nothing but the integrity alert of an unreadable record. */
export async function precheckUpgrade(d: PrecheckDeps, plan: UpgradePlan): Promise<void> {
  const clashes = collisions(plan.accounts);
  if (clashes.length > 0) {
    throw new UpgradeRefusal(
      "directory_collision",
      `witan: cannot start. The upgrade of the account directory found accounts whose names are the same once case and letter forms are ignored. The handles of each group: ${clashes.map((g) => g.join(" and ")).join("; ")}. ` +
        "Keep one account of each group and rename the others, as the database owner, with this statement for each (the handle is the one listed, the new name is yours): " +
        "UPDATE users SET username = '<new name>' WHERE person_id = (SELECT id FROM persons WHERE person_handle = '<handle>'); " +
        "then start this release again. Nothing was changed.",
    );
  }
  const unreadable: string[] = [];
  for (const a of plan.accounts) {
    const r = (await openRecordPlain(d, a.handle)).kind;
    if (r === "unavailable") {
      throw new UpgradeRefusal("keys_unavailable", "witan: cannot start. The upgrade of the account directory cannot open the account records: the keys are not available (check the key file and the keyring). Nothing was changed.");
    }
    // A missing row of an account whose floor is above 0 had a record once (the seal phase raised it): a row removed since is a record that fails to open
    // (Sol S1). Only an account that never had a floor keeps the earlier release's "no factor" meaning of a missing row.
    if (r === "unreadable" || (r === "none" && (await floorOrZero(d.ring, a.handle)) > 0)) unreadable.push(a.handle);
  }
  if (unreadable.length > 0) {
    await d.report("bad_person_record", "person-record").catch(() => undefined);
    throw new UpgradeRefusal(
      "directory_unreadable_record",
      `witan: cannot start. The upgrade of the account directory found account records that do not open (altered, missing their key, or swapped): ${unreadable.join(", ")}. ${RESTORE}`,
    );
  }
}
