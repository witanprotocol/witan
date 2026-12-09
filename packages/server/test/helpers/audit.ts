// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { settleAlerts } from "../../src/alerts/raise.js";
import type { Pool } from "pg";
import { createAudit, type Audit, type AuditControl } from "../../src/audit/append.js";
import type { AuditHooks } from "../../src/audit/hooks.js";
import { computeMac, floorTag, GENESIS } from "../../src/audit/mac.js";
import { formatTime, recordMacInput, type AuditRecord } from "../../src/audit/record.js";
import { systemActor } from "../../src/audit/actor.js";
import type { AuditEntry } from "../../src/audit/vocabulary.js";
import { createPool } from "../../src/db/pool.js";
import { runtimeConfig } from "../../src/db/roles.js";
import { createKeyringOwner, createKeyringStore, type KeyringOwner, type KeyringStore } from "../../src/keyring/store.js";
import type { Keyed } from "./keys.js";

export interface AuditHarness {
  audit: Audit & AuditControl;
  hooks: AuditHooks;
  /** The keyring as the serving role sees it. */
  appRing: KeyringStore;
  /** The dedicated head pool (max 1, the serving role). */
  headPool: Pool;
  /** The keyring as the owner (setup, restore and tests that damage it). */
  owner: KeyringOwner;
  logs: string[];
  /** The `audit_chain` integrity alert rows, as the owner reads them, after the alert queues have written (REQ-CRYPT-130 item 8): `seq` is the subject. */
  alerts(): Promise<Array<{ seq: string; occurrences: number }>>;
  stop(): Promise<void>;
}

/** Rebuilds `audit.start` at seq 1 and the chain floor at 1 with the owner credentials, for tests that cut or emptied the log (the real path is `startAuditAtSetup`). */
export async function startAuditRecords(k: Keyed, owner: KeyringOwner): Promise<void> {
  const orgId = k.keys.currentOrgId;
  const rec: AuditRecord = {
    org_id: orgId,
    seq: 1,
    epoch: k.keys.auditEpoch(),
    time: formatTime(k.clock.now()),
    action_id: "act_" + "0".repeat(26),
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
  const macKey = k.keys.auditMacKey(rec.epoch);
  const mac = computeMac(macKey, recordMacInput(rec, GENESIS));
  await k.db.pool.query(
    `insert into audit_records (seq, org_id, epoch, time_text, action_id, actor_kind, actor, agent, action, refs, attrs, counts, trace_id, detail, mac)
     values ($1, $2, $3, $4, $5, 'system', '', '', 'audit.start', '[]', '{}', '{}', '', null, $6)`,
    [1, orgId, rec.epoch, rec.time, rec.action_id, mac],
  );
  const floor = { orgId, epoch: rec.epoch, seq: 1, mac, tag: floorTag(macKey, orgId, 1, mac) };
  // First start: the marker is replaced by the floor. A later call (a test rebuilding a log it cut) finds no marker and sets the floor directly.
  if (await owner.auditStartMarker()) await owner.replaceMarkerWithFloor(floor);
  else await owner.lowerAuditFloor(floor);
}

export async function startAuditForTest(k: Keyed, extra: { hooks?: AuditHooks } = {}): Promise<AuditHarness> {
  // `startKeyed` ran the real setup, which started the log (audit.start at seq 1, the floor at 1).
  const owner = await createKeyringOwner(k.db.cfg);
  const appRing = createKeyringStore(runtimeConfig(k.db.cfg));
  const headPool = createPool(runtimeConfig(k.db.cfg), { max: 1 });
  const hooks: AuditHooks = extra.hooks ?? {};
  const logs: string[] = [];
  const audit = createAudit({
    keys: k.keys,
    ring: appRing,
    headPool,
    alerts: k.db.app,
    clock: k.clock,
    log: (m) => logs.push(m),
    hooks,
  });
  return {
    audit,
    hooks,
    appRing,
    headPool,
    owner,
    logs,
    async alerts() {
      await settleAlerts(k.db.app);
      await settleAlerts(k.db.pool);
      const r = await k.db.pool.query<{ seq: string; occurrences: number }>("select subject as seq, occurrences from integrity_alerts where kind = 'audit_chain' order by subject::bigint");
      return r.rows;
    },
    async stop() {
      await headPool.end().catch(() => undefined);
      await appRing.close();
      await owner.close();
    },
  };
}

/** A valid, minimal audited action for tests: a system `account.password_disable` of one person. */
export function sampleEntry(subject = "alice"): AuditEntry {
  return { action: "account.password_disable", actor: systemActor(), refs: [{ type: "person", id: subject, role: "subject" }] };
}

export interface StoredRow {
  seq: number;
  org_id: string;
  epoch: number;
  time_text: string;
  action_id: string;
  actor_kind: AuditRecord["actor_kind"];
  actor: string;
  agent: string;
  action: string;
  refs: Array<[AuditRecord["refs"][number]["type"], string, string]>;
  attrs: Record<string, string>;
  counts: Record<string, number>;
  trace_id: string;
  detail: Buffer | null;
  mac: Buffer;
}

type Queryable = { query: (sql: string, args?: unknown[]) => Promise<{ rows: unknown[] }> };

export async function allRows(db: Queryable): Promise<StoredRow[]> {
  const r = await db.query("select * from audit_records order by seq");
  return (r.rows as Array<Record<string, unknown>>).map((x) => ({ ...(x as unknown as StoredRow), seq: Number(x.seq) }));
}

/** A small independent chain check for tests (the real one is `verifyChain`, Task 5): returns the first seq whose MAC or link fails, or null. */
export function firstBadSeq(rows: readonly StoredRow[], k: Keyed): number | null {
  let prev: Buffer = GENESIS;
  let expectSeq = 1;
  for (const r of rows) {
    if (r.seq !== expectSeq) return r.seq;
    const rec: AuditRecord = {
      org_id: r.org_id,
      seq: r.seq,
      epoch: r.epoch,
      time: r.time_text,
      action_id: r.action_id,
      actor_kind: r.actor_kind,
      actor: r.actor,
      agent: r.agent,
      action: r.action,
      refs: r.refs.map(([type, id, role]) => ({ type, id, role })),
      attrs: r.attrs,
      counts: r.counts,
      trace_id: r.trace_id,
      detail: r.detail,
    };
    const mac = computeMac(k.keys.auditMacKey(r.epoch), recordMacInput(rec, prev));
    if (!mac.equals(r.mac)) return r.seq;
    prev = r.mac;
    expectSeq++;
  }
  return null;
}
