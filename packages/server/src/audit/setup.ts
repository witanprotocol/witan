// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import type { Pool } from "pg";
import type { Clock } from "../clock.js";
import type { Config } from "../config.js";
import { accountExists, ownerAuditKeys, sealedRowsExist, type OwnerAuditKeys } from "../crypto/key-service.js";
import type { KeyProvider } from "../crypto/provider.js";
import { ownerUrls, refuseOrdinaryOwner } from "../db/owner-role.js";
import { createPool } from "../db/pool.js";
import { runtimeConfig } from "../db/roles.js";
import { createKeyringOwner, createKeyringStore, type AuditFloorRow, type KeyringOwner } from "../keyring/store.js";
import { newActionId } from "./action-id.js";
import { AUDIT_LOCK, createAudit, type Audit } from "./append.js";
import { AuditUnavailable, UnknownAuditEpoch } from "./errors.js";
import { computeMac, floorTag, GENESIS, macEquals, startMarkerTag } from "./mac.js";
import { formatTime, recordMacInput, type AuditRecord } from "./record.js";
import { rowMacValid, type AuditRow } from "./rows.js";

/** A refusal that changes nothing. The message names the failed condition and nothing else (REQ-AUD-025). */
export class AuditSetupRefused extends Error {}

/** What a refusal says where the state cannot be repaired by setup: the one way back (REQ-AUD-025, REQ-CRYPT-120 item 4). It names no other command. */
export const RESTORE_HINT = "the way back is a restore from backup (witan restore); see docs/audit-log.md";
const needsRestore = (why: string): AuditSetupRefused => new AuditSetupRefused(`${why}; ${RESTORE_HINT}`);

export interface AuditSetupDeps {
  cfg: Config;
  clock: Clock;
  log: (message: string) => void;
  /** The item store as its owner (setup and the setup CLI only). */
  pool: Pool;
  provider?: KeyProvider;
  /** Test hooks: run between the steps, to stop a setup half way. */
  afterStart?: () => void | Promise<void>;
  afterFloor?: () => void | Promise<void>;
}

/** `resumed`: the floor was already at seq 1 and every condition for creating the first admin held (OI-35). */
export type AuditSetupOutcome = "started" | "completed" | "resumed";

/**
 * Writes `audit.start` at seq 1, or checks the one already there, under the audit lock. This and `witan restore` are the only writers of
 * `audit_records` besides `append`; both take `AUDIT_LOCK` before they read the head (call 20).
 */
async function ensureStartRecord(d: AuditSetupDeps, keys: OwnerAuditKeys): Promise<{ mac: Buffer; appended: boolean }> {
  const client = await d.pool.connect();
  try {
    await client.query("begin");
    await client.query("select pg_advisory_xact_lock($1)", [AUDIT_LOCK]);
    const rows = (await client.query<AuditRow>("select * from audit_records order by seq limit 2")).rows;
    if (rows.length > 1) throw needsRestore("the log holds more than the start record");
    const existing = rows[0];
    if (existing) {
      const ok = Number(existing.seq) === 1 && existing.action === "audit.start" && existing.org_id === keys.orgId && rowMacValid(keys.macKey, existing, GENESIS);
      if (!ok) throw needsRestore("the first record of the log is not a valid audit.start");
      await client.query("rollback");
      return { mac: existing.mac, appended: false };
    }
    const record: AuditRecord = {
      org_id: keys.orgId,
      seq: 1,
      epoch: keys.epoch,
      time: formatTime(d.clock.now()),
      action_id: newActionId(),
      actor_kind: "system",
      actor: "",
      agent: "",
      action: "audit.start",
      refs: [],
      attrs: {},
      counts: {},
      trace_id: "",
      detail: null,
    };
    const mac = computeMac(keys.macKey, recordMacInput(record, GENESIS));
    await client.query(
      `insert into audit_records (seq, org_id, epoch, time_text, action_id, actor_kind, actor, agent, action, refs, attrs, counts, trace_id, detail, mac)
       values (1, $1, $2, $3, $4, 'system', '', '', 'audit.start', '[]'::jsonb, '{}'::jsonb, '{}'::jsonb, '', null, $5)`,
      [record.org_id, record.epoch, record.time, record.action_id, mac],
    );
    await client.query("commit");
    return { mac, appended: true };
  } catch (e) {
    await client.query("rollback").catch(() => undefined);
    throw e;
  } finally {
    client.release();
  }
}

/** The checks that apply to a log that is to be finished or resumed: the item store, seen whole (an owner connection, no row-level filter), must hold nothing a fresh start would sit under. */
async function assertNoAccountsOrSealedData(d: AuditSetupDeps, keys: OwnerAuditKeys, mode: "finish" | "resume"): Promise<void> {
  const org = (await d.pool.query<{ org_id: string }>("select org_id from org")).rows[0]?.org_id;
  if (org !== undefined && org !== keys.orgId) throw needsRestore("the keyring belongs to another organisation than this database");
  // A stopped setup has written no org row (it is written with the first admin), so one here shows a first admin was created and removed (fix round 3, Kai R2-3).
  if (org !== undefined && mode === "resume") throw needsRestore("an organisation record exists, so the first admin was created and removed");
  if (await accountExists(d.pool)) {
    throw mode === "finish"
      ? needsRestore("an account already exists, so setup is complete or the keyring was reset")
      : new AuditSetupRefused("an account already exists: setup is already complete");
  }
  if (await sealedRowsExist(d.pool)) throw needsRestore("the item store holds sealed data but no account");
}

/**
 * The conditions of OI-35 for creating the first admin of a setup that stopped after the floor: an org key (the caller has it), a chain floor at seq 1
 * whose tag verifies, no start marker, a log that verifies and holds `audit.start` alone, and no account of any kind and no sealed data in the whole
 * store. Reads only; throws `AuditSetupRefused` (naming a restore where the log holds more, or where there is sealed data without an account).
 */
async function assertResumable(d: AuditSetupDeps, keys: OwnerAuditKeys, owner: KeyringOwner, floor: AuditFloorRow): Promise<void> {
  if ((await owner.auditStartMarker()) !== null) throw needsRestore("a start marker and a chain floor both exist");
  if (floor.orgId !== keys.orgId || floor.seq !== 1 || !floor.tag.equals(floorTag(keys.macKey, keys.orgId, 1, floor.mac))) {
    throw needsRestore("the chain floor is not the one a stopped setup leaves");
  }
  const rows = (await d.pool.query<AuditRow>("select * from audit_records order by seq limit 2")).rows;
  const first = rows[0];
  if (rows.length !== 1 || !first) throw needsRestore(rows.length === 0 ? "the audit log is empty" : "the audit log holds more than the start record");
  const ok = Number(first.seq) === 1 && first.action === "audit.start" && first.org_id === keys.orgId && rowMacValid(keys.macKey, first, GENESIS) && first.mac.equals(floor.mac);
  if (!ok) throw needsRestore("the first record of the log is not the valid audit.start the floor names");
  await assertNoAccountsOrSealedData(d, keys, "resume");
}

async function complete(d: AuditSetupDeps, onFloor: "refuse" | "resume"): Promise<{ outcome: AuditSetupOutcome; keys: OwnerAuditKeys }> {
  const keys = await ownerAuditKeys(d.cfg, d.clock, { log: d.log, ...(d.provider ? { provider: d.provider } : {}) }).catch((e: unknown) => {
    // An org key with no audit key epoch: a deployment that never had the audit log. Setup cannot make one over it.
    if (e instanceof AuditUnavailable) throw needsRestore("the keyring holds an org key but no audit key epoch");
    throw e;
  });
  if (!keys) throw new AuditSetupRefused("the keyring holds no org key");
  const owner = await createKeyringOwner(d.cfg);
  try {
    const floor = await owner.auditFloor();
    if (floor !== null) {
      if (onFloor === "refuse") throw new AuditSetupRefused("a chain floor already exists: there is nothing to finish");
      await assertResumable(d, keys, owner, floor);
      return { outcome: "resumed", keys };
    }
    const marker = await owner.auditStartMarker();
    if (marker === null) throw needsRestore("there is no start marker and no chain floor");
    if (marker.orgId !== keys.orgId || !macEquals(marker.tag, startMarkerTag(keys.macKey, keys.orgId))) throw needsRestore("the start marker does not verify");
    // Before anything is written: a keyring that was wiped and given a marker back (a replay) must not start a log over accounts or sealed data.
    await assertNoAccountsOrSealedData(d, keys, "finish");
    const start = await ensureStartRecord(d, keys);
    await d.afterStart?.();
    await owner.replaceMarkerWithFloor({ orgId: keys.orgId, epoch: keys.epoch, seq: 1, mac: start.mac, tag: floorTag(keys.macKey, keys.orgId, 1, start.mac) });
    await d.afterFloor?.();
    return { outcome: start.appended ? "started" : "completed", keys };
  } finally {
    await owner.close();
  }
}

/**
 * First-run setup of the audit log (REQ-AUD-025), called by `runSetup` after the org key, epoch 1 and the start marker were written in one keyring
 * transaction: appends `audit.start` at seq 1 and replaces the marker by the chain floor at seq 1. A floor already there is a setup that stopped
 * before the first admin: setup may go on only under the conditions of OI-35 (`resumed`), otherwise it refuses and changes nothing. With no marker
 * and no floor it refuses and changes nothing: a log is never started over an org key without a marker. Returns the audit keys it derived, so the
 * caller does not unwrap the org key a second time.
 */
export function startAuditAtSetup(d: AuditSetupDeps): Promise<{ outcome: AuditSetupOutcome; keys: OwnerAuditKeys }> {
  return complete(d, "resume");
}

/**
 * `witan audit finish-setup`, the recovery command of REQ-AUD-025. Acts only when the keyring holds a start marker whose tag verifies and no chain
 * floor, the item store (seen whole) holds no account, no sealed data and no organisation record of another organisation, and the log is empty or
 * holds `audit.start` alone with a valid MAC. In every other case it refuses and changes nothing, and names a restore.
 */
export async function finishSetup(d: AuditSetupDeps): Promise<"started" | "completed"> {
  await refuseOrdinaryOwner(ownerUrls(d.cfg)); // the whole-store checks need an owner that row-level security does not filter (fix round 3, Kai R2-2)
  const { outcome } = await complete(d, "refuse");
  return outcome as "started" | "completed";
}

/**
 * The audit append path for the first admin's records (OI-35), built from the keys setup already derived (no second unwrap of the org key) and the
 * serving role's connections, as the server builds it. `close` ends them.
 */
export function openSetupAudit(d: Pick<AuditSetupDeps, "cfg" | "clock" | "log" | "pool">, keys: OwnerAuditKeys): { audit: Audit; close: () => Promise<void> } {
  const runtime = runtimeConfig(d.cfg);
  const ring = createKeyringStore(runtime);
  const headPool = createPool(runtime, { max: 1 });
  const epochKey = (key: Buffer | OwnerAuditKeys["macKey"], epoch: number) => {
    if (epoch !== keys.epoch) throw new UnknownAuditEpoch();
    return key;
  };
  const audit = createAudit({
    keys: {
      get currentOrgId() {
        return keys.orgId;
      },
      auditEpoch: () => keys.epoch,
      auditMacKey: (epoch: number) => epochKey(keys.macKey, epoch) as OwnerAuditKeys["macKey"],
      auditSealKey: (epoch: number) => epochKey(keys.sealKey, epoch) as OwnerAuditKeys["sealKey"],
    },
    ring,
    headPool,
    alerts: d.pool,
    clock: d.clock,
    log: d.log,
  });
  return {
    audit,
    close: async () => {
      await headPool.end().catch(() => undefined);
      await ring.close();
    },
  };
}
