// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import type { KeyObject } from "node:crypto";
import type { Pool, PoolClient } from "pg";
import { raiseAlert, type AlertDeps } from "../alerts/raise.js";
import { KeyServiceUnavailable, type KeyService, type OwnerAuditKeys } from "../crypto/key-service.js";
import type { AuditFloorRow, KeyringStore } from "../keyring/store.js";
import { UnknownAuditEpoch } from "./errors.js";
import { floorTag, GENESIS, macEquals } from "./mac.js";
import { rowMacValid, safeSeq, type AuditRow } from "./rows.js";
import type { ChainHead, ExpectedHeadResult, VerifyReason, VerifyResult } from "./schema-types.js";

/** What verification needs of the key service: whether it serves, the deployment's org ID, and the audit MAC subkey of an epoch. */
export interface VerifyKeys {
  serving(): boolean;
  readonly orgId: string;
  /** Throws `UnknownAuditEpoch` for an epoch it holds no key for, and `KeyServiceUnavailable` when it cannot serve. */
  macKey(epoch: number): KeyObject;
}

/** The records as one consistent snapshot gives them (REQ-AUD-040). */
export interface RowSource {
  /** Up to `limit` records with `seq` greater than `after`, in `seq` order. */
  after(after: number, limit: number): Promise<AuditRow[]>;
  /** The stored `seq`, epoch and MAC of the records at these `seq` values. */
  at(seqs: number[]): Promise<Array<{ seq: number; epoch: number; mac: Buffer }>>;
}

export interface VerifyContext {
  keys: VerifyKeys;
  /** The chain floor, read before the snapshot of the records was taken. */
  floor: AuditFloorRow | null;
  keptHeads: readonly ChainHead[];
  /** Restore only (REQ-AUD-063 item 1): the floor's tag is checked and reported as `floor_invalid`, but the record it names is not required (`below_floor` is never reported). */
  floorTagOnly?: boolean;
  /** Records read per query (default 1000), so a large log never sits in memory. */
  batchSize?: number;
}

interface Failure {
  seq: number;
  reason: VerifyReason;
}

/** The item number of REQ-AUD-040 each reason belongs to; at one `seq` the lowest wins. A floor that fails its tag comes before a missing record. */
const ITEM: Record<VerifyReason, number> = {
  missing_start: 1,
  sequence_gap: 2,
  sequence_duplicate: 2,
  epoch_order: 3,
  unknown_epoch: 3,
  mac_mismatch: 4,
  head_mismatch: 5,
  floor_invalid: 6,
  below_floor: 6.5,
  kept_head_missing: 7,
};

const earlier = (a: Failure, b: Failure): boolean => a.seq < b.seq || (a.seq === b.seq && ITEM[a.reason] < ITEM[b.reason]);

function lowest(list: Array<Failure | undefined>): Failure | undefined {
  let best: Failure | undefined;
  for (const f of list) if (f && (!best || earlier(f, best))) best = f;
  return best;
}

const unavailable = (): VerifyResult => ({ result: "error", records_checked: 0, error: "key_service_unavailable" });

function floorTagOk(keys: VerifyKeys, orgId: string, floor: AuditFloorRow): boolean {
  if (floor.orgId !== orgId) return false;
  try {
    return macEquals(floorTag(keys.macKey(floor.epoch), orgId, floor.seq, floor.mac), floor.tag);
  } catch (e) {
    if (e instanceof UnknownAuditEpoch || e instanceof RangeError) return false;
    throw e;
  }
}

/**
 * The checks of REQ-AUD-040 over records read in `seq` order, with the floor (item 6) and kept heads (REQ-AUD-045). Reports the failure with the
 * lowest `seq`, and at one `seq` the lowest item; stops reading at the first record failure but still evaluates the floor, because a floor failure
 * at a lower `seq` is the first failure. Never changes anything and never opens a detail (the MAC covers the sealed bytes).
 */
export async function verifyRows(src: RowSource, ctx: VerifyContext): Promise<VerifyResult> {
  if (!ctx.keys.serving()) return unavailable();
  try {
    return await scan(src, ctx);
  } catch (e) {
    if (e instanceof KeyServiceUnavailable) return unavailable();
    throw e;
  }
}

async function scan(src: RowSource, ctx: VerifyContext): Promise<VerifyResult> {
  const { keys, floor, keptHeads } = ctx;
  const size = ctx.batchSize ?? 1000;
  const orgId = keys.orgId;
  let prevMac: Buffer = GENESIS;
  let prevEpoch = 0;
  let expectSeq = 1;
  let checked = 0;
  let first = true;
  let last: AuditRow | undefined;
  let recordFail: Failure | undefined;
  let floorMac: Buffer | undefined;
  const restores: Array<{ seq: number; time: string; restoredHeadSeq: number }> = [];
  let cursor = 0;

  read: for (;;) {
    const batch = await src.after(cursor, size);
    for (const r of batch) {
      const stored = safeSeq(r.seq);
      if (stored === undefined) {
        // A `seq` the column's own bounds should have refused (migration 0031): reported where the record belongs, as a MAC failure.
        recordFail = { seq: expectSeq, reason: "mac_mismatch" };
        break read;
      }
      const seq = stored;
      cursor = Math.max(cursor, seq);
      if (first) {
        first = false;
        if (seq !== 1 || r.action !== "audit.start") {
          recordFail = { seq: 1, reason: "missing_start" };
          break read;
        }
      }
      if (seq !== expectSeq) {
        recordFail = seq > expectSeq ? { seq: expectSeq, reason: "sequence_gap" } : { seq, reason: "sequence_duplicate" };
        break read;
      }
      if (r.epoch < prevEpoch) {
        recordFail = { seq, reason: "epoch_order" };
        break read;
      }
      let key: KeyObject;
      try {
        if (!Number.isInteger(r.epoch)) throw new UnknownAuditEpoch();
        key = keys.macKey(r.epoch);
      } catch (e) {
        if (!(e instanceof UnknownAuditEpoch)) throw e;
        recordFail = { seq, reason: "unknown_epoch" };
        break read;
      }
      if (r.org_id !== orgId || !rowMacValid(key, r, prevMac)) {
        recordFail = { seq, reason: "mac_mismatch" };
        break read;
      }
      prevMac = r.mac;
      prevEpoch = r.epoch;
      expectSeq = seq + 1;
      checked += 1;
      last = r;
      if (floor && seq === floor.seq) floorMac = r.mac;
      const restored = r.counts?.restored_head_seq;
      if (r.action === "deployment.restore" && typeof restored === "number") restores.push({ seq, time: r.time_text, restoredHeadSeq: restored });
    }
    if (batch.length < size) break;
  }
  if (first) recordFail = { seq: 1, reason: "missing_start" }; // an empty log

  // Item 6. A missing floor is reported at seq 1; the record the floor names must be in the log with the floor's MAC. When the scan stopped at a
  // record failure at or below the floor's seq, that failure is the lower seq or the lower item, so a check that could not be made loses by `lowest`.
  let floorFail: Failure | undefined;
  if (floor === null) floorFail = { seq: 1, reason: "floor_invalid" };
  else if (!floorTagOk(keys, orgId, floor)) floorFail = { seq: floor.seq, reason: "floor_invalid" };
  else if (ctx.floorTagOnly !== true && (floorMac === undefined || !macEquals(floorMac, floor.mac))) floorFail = { seq: floor.seq, reason: "below_floor" };

  // REQ-AUD-045: each kept head is looked up in the same snapshot, whatever the scan found.
  const keptFails: Failure[] = [];
  const expected: ExpectedHeadResult[] = [];
  if (keptHeads.length > 0) {
    const held = await src.at([...new Set(keptHeads.map((h) => h.seq))]);
    for (const h of keptHeads) {
      const row = held.find((x) => x.seq === h.seq);
      const found = row !== undefined && row.epoch === h.epoch && macEquals(row.mac, Buffer.from(h.mac, "hex"));
      const entry: ExpectedHeadResult = { seq: h.seq, epoch: h.epoch, mac: h.mac, time: h.time, found };
      if (!found) {
        const restore = restores.find((x) => x.restoredHeadSeq < h.seq && x.time > h.time);
        if (restore) entry.explained_by_restore = restore.seq;
        else keptFails.push({ seq: h.seq, reason: "kept_head_missing" });
      }
      expected.push(entry);
    }
  }

  const base = { records_checked: checked, ...(keptHeads.length > 0 ? { expected_heads: expected } : {}) };
  const failure = lowest([recordFail, floorFail, ...keptFails]);
  if (failure) return { result: "broken", ...base, first_failure: failure };
  const r = last as AuditRow;
  return { result: "intact", ...base, head: { org_id: orgId, seq: Number(r.seq), epoch: r.epoch, mac: r.mac.toString("hex"), time: r.time_text } };
}

export interface VerifyDeps {
  keys: VerifyKeys;
  /** The keyring as a role that may read the chain floor. */
  ring: Pick<KeyringStore, "auditFloor">;
  /** The item store as a role that may read `audit_records`. */
  pool: Pick<Pool, "connect">;
  batchSize?: number;
}

/**
 * Verifies the whole chain (REQ-AUD-040): reads the floor from the keyring first, then every record in one `REPEATABLE READ READ ONLY` transaction,
 * so a floor read first never names a record the snapshot lacks. Not serving gives `error` (REQ-AUD-042). Creates and changes nothing.
 */
/** The records as one open snapshot (a client inside a `REPEATABLE READ READ ONLY` transaction) gives them. */
export function snapshotSource(client: Pick<PoolClient, "query">): RowSource {
  return {
    after: async (after, limit) => (await client.query<AuditRow>("select * from audit_records where seq > $1 order by seq limit $2", [after, limit])).rows,
    at: async (seqs) =>
      (await client.query<{ seq: string; epoch: number; mac: Buffer }>("select seq, epoch, mac from audit_records where seq = any($1::bigint[])", [seqs])).rows.map((x) => ({
        seq: Number(x.seq),
        epoch: x.epoch,
        mac: x.mac,
      })),
  };
}

export async function verifyChain(d: VerifyDeps, opts: { keptHeads?: readonly ChainHead[]; floorTagOnly?: boolean } = {}): Promise<VerifyResult> {
  if (!d.keys.serving()) return unavailable();
  const floor = await d.ring.auditFloor();
  const client = await d.pool.connect();
  let broken = false;
  try {
    await client.query("begin transaction isolation level repeatable read read only");
    const source = snapshotSource(client);
    try {
      return await verifyRows(source, { keys: d.keys, floor, keptHeads: opts.keptHeads ?? [], ...(opts.floorTagOnly ? { floorTagOnly: true } : {}), ...(d.batchSize ? { batchSize: d.batchSize } : {}) });
    } finally {
      await client.query("rollback").catch(() => {
        broken = true;
      });
    }
  } catch (e) {
    broken = true;
    throw e;
  } finally {
    client.release(broken);
  }
}

/** Another check from the admin page is running for this org (REQ-ADM-061; refused as `check_running`). */
export class CheckRunning extends Error {}

/**
 * The check of the admin page (REQ-AUD-041 item 2, REQ-ADM-061): the same verification as `witan audit verify`, returning its `VerifyResult` field for
 * field, with the kept heads posted. One check runs per org at a time, across server instances, under a session advisory lock held on a connection of
 * its own; a second throws `CheckRunning`. A broken chain raises the `audit_chain` alert with the first broken `seq`, as the scheduled check does
 * (REQ-AUD-043), raised and never awaited (REQ-CRYPT-130 item 8).
 */
export async function verifyForPage(d: VerifyDeps & { pool: Pick<Pool, "connect">; alerts: AlertDeps }, keptHeads: readonly ChainHead[]): Promise<VerifyResult> {
  const lock = await d.pool.connect();
  const key = `witan.audit_check:${d.keys.orgId}`;
  let held = false;
  let broken = false;
  try {
    held = (await lock.query<{ ok: boolean }>("select pg_try_advisory_lock(hashtext($1)) as ok", [key])).rows[0]?.ok === true;
    if (!held) throw new CheckRunning();
    const result = await verifyChain(d, { keptHeads });
    if (result.result === "broken") raiseAlert(d.alerts, { kind: "audit_chain", subject: { type: "audit_seq", seq: result.first_failure.seq } });
    return result;
  } finally {
    if (held) await lock.query("select pg_advisory_unlock(hashtext($1))", [key]).catch(() => (broken = true));
    lock.release(broken);
  }
}

/** The verification keys of a running server. */
export function verifyKeysFromService(ks: Pick<KeyService, "serving" | "currentOrgId" | "auditMacKey">): VerifyKeys {
  return {
    serving: () => ks.serving(),
    get orgId() {
      return ks.currentOrgId;
    },
    macKey: (epoch) => ks.auditMacKey(epoch),
  };
}

/** The verification keys of the setup CLI: only the current epoch is derived (earlier epochs belong to org key rotation, which is not built). */
export function verifyKeysFromOwner(k: OwnerAuditKeys): VerifyKeys {
  return {
    serving: () => true,
    orgId: k.orgId,
    macKey(epoch) {
      if (epoch !== k.epoch) throw new UnknownAuditEpoch();
      return k.macKey;
    },
  };
}
