// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import pg from "pg";
import type { Pool } from "pg";
import type { Clock } from "../clock.js";
import type { Config } from "../config.js";
import type { OwnerAuditKeys } from "../crypto/key-service.js";
import { APP_ROLE, INDEXER_ROLE, KEYRING_INDEXER_ROLE } from "../db/roles.js";
import { writeAlertNow } from "../alerts/raise.js";
import type { KeyringOwner } from "../keyring/store.js";
import type { ActionId } from "./action-id.js";
import type { AuditActor } from "./actor.js";
import { AUDIT_LOCK } from "./append.js";
import { computeMac, floorTag, macEquals } from "./mac.js";
import { formatTime, recordMacInput, type AuditRecord } from "./record.js";
import type { RestoreNotifier } from "./restore-notice.js";
import type { AuditRow } from "./rows.js";
import type { VerifyResult } from "./schema-types.js";
import { verifyChain, verifyKeysFromOwner } from "./verify.js";
import { validateEntry, type AuditEntry } from "./vocabulary.js";

/** A refusal that changes nothing. The message names the failed condition and nothing else (REQ-AUD-025). */
export class RestoreRefused extends Error {}

export interface RestoreAuditHooks {
  /** After the restored chain was verified and before the restore record is written. */
  afterVerify?: () => void | Promise<void>;
  /** After the restore record is committed and before the floor is set to it (REQ-AUD-063: the procedure may stop here). */
  afterRecord?: () => void | Promise<void>;
}

export interface RestoreAuditDeps {
  /** The item store as its owner. */
  pool: Pool;
  /** The keyring as its owner. */
  owner: Pick<KeyringOwner, "auditFloor" | "lowerAuditFloor">;
  keys: OwnerAuditKeys;
  clock: Clock;
  /** RFC 3339, the time of the backup the operator restored from. */
  backupTime: string;
  /** The operator stated that the copy of the erasure log, or a part of it, is lost (REQ-CRYPT-062). */
  erasureLogLost: boolean;
  /** The number of entries of a late copy that the operator repeated (REQ-CRYPT-132 item 8), or null without one. */
  lateEntries: number | null;
  /** Also in the entries of kind `lost` that this restore wrote. */
  actionId: ActionId;
  notifier: RestoreNotifier;
  /** The local operator, resolved by the caller before anything changed (a host user the system cannot name refuses the restore up front). */
  actor: AuditActor;
  hooks?: RestoreAuditHooks;
}

export interface RestoreAuditResult {
  verify: VerifyResult;
  /** 0 where the restored keyring held no floor or its tag did not verify. */
  floorSeqBefore: number;
  restoredHeadSeq: number;
  recordSeq: number;
}

/**
 * Sessions of the serving roles on the item store and the keyring (REQ-AUD-063: the restore runs before the server serves a request, so a connected
 * serving role means a server is, or may be, running). Read with the owner credentials from the activity view.
 */
export async function countServingSessions(cfg: Config): Promise<number> {
  let n = 0;
  for (const [url, roles] of [
    [cfg.databaseUrl, [APP_ROLE, INDEXER_ROLE]],
    [cfg.keyringDatabaseUrl, [APP_ROLE, KEYRING_INDEXER_ROLE]],
  ] as const) {
    const c = new pg.Client({ connectionString: url });
    await c.connect();
    try {
      const r = await c.query<{ n: number }>(
        "select count(*)::int as n from pg_stat_activity a join pg_roles r on r.oid = a.usesysid where r.rolname = any($1::text[]) and a.datname = current_database() and a.pid <> pg_backend_pid()",
        [roles],
      );
      n += r.rows[0]?.n ?? 0;
    } finally {
      await c.end().catch(() => undefined);
    }
  }
  return n;
}

/**
 * The audit steps of the restore procedure (REQ-AUD-063 items 1 to 3; REQ-CRYPT-062), in this order and no other:
 * 1. verify the restored chain under REQ-AUD-040 items 1 to 5, the floor's tag checked but its value not compared, raising the integrity alert for a
 *    broken chain (the restore goes on);
 * 2. append `deployment.restore` chained to the head of the restored log, under the audit lock, in one item-store transaction in which the notifier runs;
 * 3. then set the chain floor to that record, in one keyring write.
 * The only caller of `lowerAuditFloor` in the repository (import scan). A stop between 2 and 3 leaves the record in place and the floor where it was.
 */
export async function restoreAuditStep(d: RestoreAuditDeps): Promise<RestoreAuditResult> {
  const { keys } = d;
  const floor = await d.owner.auditFloor();
  const floorValid =
    floor !== null && floor.orgId === keys.orgId && floor.epoch === keys.epoch && macEquals(floorTag(keys.macKey, keys.orgId, floor.seq, floor.mac), floor.tag);
  const floorSeqBefore = floorValid ? (floor as { seq: number }).seq : 0;

  const verify = await verifyChain({ keys: verifyKeysFromOwner(keys), ring: d.owner, pool: d.pool }, { floorTagOnly: true });
  if (verify.result === "broken") {
    await writeAlertNow(d.pool, { kind: "audit_chain", subject: { type: "audit_seq", seq: verify.first_failure.seq } }, d.clock.now()).catch(() => false);
  }
  await d.hooks?.afterVerify?.();

  const client = await d.pool.connect();
  let head: { epoch: number; seq: number; mac: Buffer; restoredHeadSeq: number };
  try {
    await client.query("begin");
    await client.query("select pg_advisory_xact_lock($1)", [AUDIT_LOCK]);
    const last = (await client.query<AuditRow>("select * from audit_records order by seq desc limit 1")).rows[0];
    if (!last) throw new RestoreRefused("the restored log holds no record to chain to");
    if (last.epoch > keys.epoch) throw new RestoreRefused("the restored log was written under a later audit epoch than the keyring holds");
    const restoredHeadSeq = Number(last.seq);
    const entry: AuditEntry = {
      action: "deployment.restore",
      actor: d.actor,
      attrs: { backup_time: d.backupTime, ...(d.erasureLogLost ? { erasure_log_copy: "lost" } : {}) },
      counts: { restored_head_seq: restoredHeadSeq, floor_seq_before: floorSeqBefore, ...(d.lateEntries === null ? {} : { late_entries: d.lateEntries }) },
    };
    validateEntry(entry);
    const actionId = d.actionId;
    const record: AuditRecord = {
      org_id: keys.orgId,
      seq: restoredHeadSeq + 1,
      epoch: keys.epoch,
      time: formatTime(d.clock.now()),
      action_id: actionId,
      actor_kind: entry.actor.kind,
      actor: entry.actor.actor,
      agent: entry.actor.agent,
      action: entry.action,
      refs: [],
      attrs: { ...entry.attrs },
      counts: { ...entry.counts },
      trace_id: "",
      detail: null,
    };
    const mac = computeMac(keys.macKey, recordMacInput(record, last.mac));
    await client.query(
      `insert into audit_records (seq, org_id, epoch, time_text, action_id, actor_kind, actor, agent, action, refs, attrs, counts, trace_id, detail, mac)
       values ($1, $2, $3, $4, $5, $6, $7, $8, $9, '[]'::jsonb, $10::jsonb, $11::jsonb, '', null, $12)`,
      [record.seq, record.org_id, record.epoch, record.time, actionId, record.actor_kind, record.actor, record.agent, record.action, JSON.stringify(record.attrs), JSON.stringify(record.counts), mac],
    );
    // Inside the transaction (Kai Q8): a throwing notifier rolls the record back, so a record never exists without its notice.
    await d.notifier.notify(client, { actionId, seq: record.seq });
    await client.query("commit");
    head = { epoch: record.epoch, seq: record.seq, mac, restoredHeadSeq };
  } catch (e) {
    await client.query("rollback").catch(() => undefined);
    throw e;
  } finally {
    client.release();
  }

  await d.hooks?.afterRecord?.();
  await d.owner.lowerAuditFloor({ orgId: keys.orgId, epoch: head.epoch, seq: head.seq, mac: head.mac, tag: floorTag(keys.macKey, keys.orgId, head.seq, head.mac) });
  return { verify, floorSeqBefore, restoredHeadSeq: head.restoredHeadSeq, recordSeq: head.seq };
}
