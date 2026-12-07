// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The seal phase of the one-time upgrade of an earlier release's directory (REQ-CRYPT-129 items 2 to 6, 10, 12; BP-33 Task 11). The plaintext columns stay
// authoritative the whole time: this phase only adds the sealed form (the record with the name and hash, the lookup entry, the sealed group name), so a stop
// at any point leaves a store that the earlier layout still describes and the next start resumes from. The cutover (Task 12) drops the plaintext.
//
// Every write is made as the owner role, through the same code that seals every other record (`AccountRecordStore.upgradeRecord`, `sealGroupName`). The
// keyring is written before the item store, and never while an item-store row lock is held. No log line, message or progress row carries a name, hash or
// group name; the person handle may appear.
import type { Pool } from "pg";
import { newActionId } from "../audit/action-id.js";
import { keyForm } from "../accounts/name.js";
import { RECORD_FORMAT, type PersonRecord, type PersonRecordV1 } from "../accounts/record.js";
import type { AccountRecordStore } from "../accounts/store.js";
import type { Clock } from "../clock.js";
import type { KeyService } from "../crypto/key-service.js";
import type { PersonHandle } from "../directory/types.js";
import { openGroupNames, personKeyFor, sealGroupName } from "../items/sealing.js";
import type { KeyringOwner } from "../keyring/store.js";
import { planUpgrade, UpgradeRefusal, type Legacy, type UpgradePlan } from "./plan.js";
import { precheckUpgrade } from "./precheck.js";

export interface SealDeps {
  owner: Pool;
  ring: KeyringOwner;
  keys: KeyService;
  /** Built over the owner pool and the owner keyring, so the record is sealed by the code the server uses. */
  store: AccountRecordStore;
  clock: Clock;
  log: (msg: string) => void;
  report: (reason: "bad_person_record", keyId: string) => Promise<void>;
  /** Test build only: called after each account is sealed in this run, with the number sealed so far in this run; it may throw to stop the run. */
  afterAccount?: (sealedInThisRun: number) => void | Promise<void>;
}

export interface SealResult {
  actionId: string;
  accounts: number;
  groups: number;
}

/** The format 2 record of an account that had a format 1 record (or none): the name in NFC, the hash with the flag unset, the epoch 1, no first binding. */
function toV2(legacy: Legacy, v1: PersonRecordV1 | null): PersonRecord {
  const both = (f: { holdEndsAt?: string }): { passwordHoldEndsAt?: string } => (f.holdEndsAt === undefined ? {} : { passwordHoldEndsAt: f.holdEndsAt });
  return {
    format: RECORD_FORMAT,
    generation: 0,
    name: legacy.name.normalize("NFC"),
    passwordHash: legacy.passwordHash,
    passwordLong: false,
    passwordEpoch: 1,
    firstBindingAt: null,
    // A REQ-SEC-077 item 4 event starts both holds, so each factor's freshness hold is copied as its password hold too (Cass I3).
    totp: v1?.totp ? { ...v1.totp, ...both(v1.totp) } : null,
    pendingTotp: v1?.pendingTotp ?? null,
    passkeys: (v1?.passkeys ?? []).map((p) => ({ ...p, ...both(p) })),
    webauthnUserId: v1?.webauthnUserId ?? null,
    recoveryHashes: v1?.recoveryHashes ?? [],
    holdEventAt: v1?.holdEventAt ?? null,
  };
}

/** The action ID: chosen once, before the first write, and read back by a resumed run. */
async function actionIdOf(d: SealDeps): Promise<string> {
  const made = await d.owner.query<{ action_id: string }>(
    "insert into directory_upgrade (action_id, step, started_at) values ($1, 'sealing', $2) on conflict (singleton) do nothing returning action_id",
    [newActionId(), d.clock.now()],
  );
  if (made.rows[0]) return made.rows[0].action_id;
  const { rows } = await d.owner.query<{ action_id: string }>("select action_id from directory_upgrade");
  return (rows[0] as { action_id: string }).action_id;
}

/** Person key (with a key log entry carrying the action ID) and lookup entry of one account: the keyring half, before the item store is touched. */
async function keyringHalf(d: SealDeps, a: Legacy, actionId: string): Promise<void> {
  if ((await d.ring.getPersonKey(a.handle)) === null) {
    // The key and its `created` entry, with the upgrade's action ID, in one keyring transaction (Rex R5).
    await personKeyFor(d.keys, d.ring, a.handle, { trigger: "upgrade", at: d.clock.now(), actionId });
  }
  const mac = d.keys.builtinNameMac(keyForm(a.name));
  if ((await d.ring.insertLookupEntry(mac, a.handle)) === "exists" && (await d.ring.findLookupEntry(mac)) !== a.handle) {
    throw new UpgradeRefusal(
      "directory_collision",
      `witan: cannot start. The upgrade found a lookup entry for the name of account ${a.handle} that belongs to another account. Nothing more was written; restore the keyring from a backup (witan restore).`,
    );
  }
}

/** Seals one account. Returns what happened; a conflict or an unreadable record stops the whole phase. */
async function sealAccount(d: SealDeps, a: Legacy, actionId: string): Promise<"written" | "same"> {
  await keyringHalf(d, a, actionId);
  const out = await d.store.upgradeRecord(a.handle as PersonHandle, (found) => {
    if (found.kind === "v2") return keyForm(found.record.name) === keyForm(a.name) && found.record.passwordHash === a.passwordHash ? "same" : "conflict";
    return toV2(a, found.kind === "v1" ? found.record : null);
  });
  if (out.kind === "conflict") {
    await d.report("bad_person_record", "person-record").catch(() => undefined);
    throw new UpgradeRefusal(
      "directory_conflict",
      `witan: cannot start. The sealed record of account ${a.handle} already holds another name or password than the earlier layout. The upgrade stopped without changing it; restore from a backup (witan restore).`,
    );
  }
  if (out.kind === "unreadable") {
    throw new UpgradeRefusal("directory_unreadable_record", `witan: cannot start. The account record of ${a.handle} does not open. Restore from a backup (witan restore); nothing more was changed.`);
  }
  if (out.kind === "unavailable") {
    throw new UpgradeRefusal("keys_unavailable", "witan: cannot start. The keys became unavailable during the upgrade of the account directory (check the key file). Start again to resume.");
  }
  return out.kind;
}

/** Seals every group name that does not already open to its plaintext, each in its own statement. Returns how many groups there are. */
async function sealGroups(d: SealDeps, plan: UpgradePlan): Promise<number> {
  const opened = await openGroupNames(d.keys, d.owner, "all").catch(() => new Map<string, string | undefined>());
  for (const g of plan.groups) {
    if (opened.get(g.id) === g.name) continue;
    await d.owner.query("update groups set sealed_name = $2 where id = $1", [g.id, sealGroupName(d.keys, g.id, g.name)]);
  }
  return plan.groups.length;
}

/**
 * Runs the seal phase under the caller's hold of the upgrade lock. Throws `UpgradeRefusal` (nothing written, or the point it stopped at) or whatever the
 * test hook throws. Safe to run again after any stop.
 */
export async function runSealPhase(d: SealDeps): Promise<SealResult> {
  const plan = await planUpgrade(d.owner);
  await precheckUpgrade({ owner: d.owner, ring: d.ring, keys: d.keys, report: d.report }, plan);
  const actionId = await actionIdOf(d);
  let sealed = 0;
  for (const a of plan.accounts) {
    await sealAccount(d, a, actionId);
    sealed += 1;
    await d.owner.query("update directory_upgrade set accounts = $1", [sealed]);
    await d.afterAccount?.(sealed);
  }
  const groups = await sealGroups(d, plan);
  await d.owner.query("update directory_upgrade set step = 'sealed', accounts = $1, groups = $2 where step = 'sealing'", [plan.accounts.length, groups]);
  d.log(`directory upgrade: sealed ${plan.accounts.length} accounts and ${groups} groups`);
  return { actionId, accounts: plan.accounts.length, groups };
}
