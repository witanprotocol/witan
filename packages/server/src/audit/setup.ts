// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import type { Pool } from "pg";
import type { Clock } from "../clock.js";
import type { Config } from "../config.js";
import { ownerAuditKeys, type OwnerAuditKeys } from "../crypto/key-service.js";
import type { KeyProvider } from "../crypto/provider.js";
import { createKeyringOwner } from "../keyring/store.js";
import { newActionId } from "./action-id.js";
import { AUDIT_LOCK } from "./append.js";
import { computeMac, floorTag, GENESIS, macEquals, startMarkerTag } from "./mac.js";
import { formatTime, recordMacInput, type AuditRecord } from "./record.js";
import { rowMacValid, type AuditRow } from "./rows.js";

/** A refusal that changes nothing. The message names the failed condition and nothing else (REQ-AUD-025). */
export class AuditSetupRefused extends Error {}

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

export type AuditSetupOutcome = "started" | "completed" | "already";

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
    if (rows.length > 1) throw new AuditSetupRefused("the log holds more than the start record");
    const existing = rows[0];
    if (existing) {
      const ok = Number(existing.seq) === 1 && existing.action === "audit.start" && existing.org_id === keys.orgId && rowMacValid(keys.macKey, existing, GENESIS);
      if (!ok) throw new AuditSetupRefused("the first record of the log is not a valid audit.start");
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

async function complete(d: AuditSetupDeps, onFloor: "refuse" | "noop"): Promise<AuditSetupOutcome> {
  const keys = await ownerAuditKeys(d.cfg, d.clock, { log: d.log, ...(d.provider ? { provider: d.provider } : {}) });
  if (!keys) throw new AuditSetupRefused("the keyring holds no org key");
  const owner = await createKeyringOwner(d.cfg);
  try {
    if ((await owner.auditFloor()) !== null) {
      if (onFloor === "noop") return "already";
      throw new AuditSetupRefused("a chain floor already exists: there is nothing to finish");
    }
    const marker = await owner.auditStartMarker();
    if (marker === null) throw new AuditSetupRefused("there is no start marker and no chain floor");
    if (marker.orgId !== keys.orgId || !macEquals(marker.tag, startMarkerTag(keys.macKey, keys.orgId))) throw new AuditSetupRefused("the start marker does not verify");
    const start = await ensureStartRecord(d, keys);
    await d.afterStart?.();
    await owner.replaceMarkerWithFloor({ orgId: keys.orgId, epoch: keys.epoch, seq: 1, mac: start.mac, tag: floorTag(keys.macKey, keys.orgId, 1, start.mac) });
    await d.afterFloor?.();
    return start.appended ? "started" : "completed";
  } finally {
    await owner.close();
  }
}

/**
 * First-run setup of the audit log (REQ-AUD-025), called by `runSetup` after the org key, epoch 1 and the start marker were written in one keyring
 * transaction: appends `audit.start` at seq 1 and replaces the marker by the chain floor at seq 1. A floor already there means setup finished
 * before: nothing to do. With no marker and no floor it refuses and changes nothing: a log is never started over an org key without a marker.
 */
export function startAuditAtSetup(d: AuditSetupDeps): Promise<AuditSetupOutcome> {
  return complete(d, "noop");
}

/**
 * `witan audit finish-setup`, the recovery command of REQ-AUD-025. Acts only when the keyring holds a start marker whose tag verifies and no chain
 * floor, and the log is empty or holds `audit.start` alone with a valid MAC. In every other case it refuses and changes nothing.
 */
export function finishSetup(d: AuditSetupDeps): Promise<"started" | "completed"> {
  return complete(d, "refuse") as Promise<"started" | "completed">;
}
