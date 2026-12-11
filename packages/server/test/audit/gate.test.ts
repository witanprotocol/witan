// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { settleAllAlerts } from "../../src/alerts/raise.js";
import pg from "pg";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { AuditUnavailable } from "../../src/audit/errors.js";
import { createGate, type AuditGate } from "../../src/audit/gate.js";
import { createAudit } from "../../src/audit/append.js";
import { startMarkerTag } from "../../src/audit/mac.js";
import { withAuditedTx } from "../../src/audit/tx.js";
import { runSetup } from "../../src/cli/setup.js";
import { unlockKeys } from "../../src/crypto/key-service.js";
import { createPool } from "../../src/db/pool.js";
import { runtimeConfig } from "../../src/db/roles.js";
import { createKeyringStore } from "../../src/keyring/store.js";
import { allRows, sampleEntry, startAuditForTest, startAuditRecords, type AuditHarness } from "../helpers/audit.js";
import { makeKeyFile, ManualClock, startKeyed, type Keyed } from "../helpers/keys.js";
import { startTestDb } from "../helpers/testdb.js";
import { safeLine } from "../../src/log.js";

async function ringSql(k: Keyed, sql: string): Promise<void> {
  const c = new pg.Client({ connectionString: k.db.cfg.keyringDatabaseUrl });
  await c.connect();
  try {
    await c.query(sql);
  } finally {
    await c.end();
  }
}

describe("the audit start gate (REQ-AUD-025, 032)", () => {
  let k: Keyed;
  let h: AuditHarness;
  let gate: AuditGate;
  let logs: string[];

  beforeAll(async () => {
    k = await startKeyed();
    h = await startAuditForTest(k);
  });
  afterAll(async () => {
    await h.stop();
    await k.stop();
  });
  beforeEach(async () => {
    // Back to the state setup leaves: seq 1 and a floor at 1 (owner credentials), no alerts.
    await k.db.pool.query("truncate audit_records");
    await ringSql(k, "delete from audit_start_marker");
    await startAuditRecords(k, h.owner);
    await settleAllAlerts();
    await k.db.pool.query("delete from integrity_alerts where kind = 'audit_chain'");
    h.audit.markWhole(); // the log was rebuilt: the start gate would have found it whole
    logs = [];
    gate = createGate({ keys: k.keys, ring: h.appRing, pool: k.db.app, clock: k.clock, log: (m) => logs.push(m) });
  });

  const counts = async () => ({
    records: (await allRows(k.db.pool)).length,
    floor: (await h.owner.auditFloor())?.seq ?? null,
    marker: (await h.owner.auditStartMarker()) !== null,
    epochs: (await h.owner.auditEpochs()).length,
  });
  const alerts = () => h.alerts().then((a) => a.map((x) => x.seq));

  it("is ready for a log that setup started, and creates nothing", async () => {
    const before = await counts();
    expect(await gate.evaluate()).toEqual({ state: "ready" });
    expect(gate.state()).toEqual({ state: "ready" });
    expect(await counts()).toEqual(before);
    expect(await alerts()).toEqual([]);
  });

  it("an emptied log with the floor kept: failed closed, alert missing_start at 1, no append, nothing created", async () => {
    await k.db.pool.query("truncate audit_records");
    const before = await counts();
    expect(await gate.evaluate()).toEqual({ state: "failed_closed", reason: "log_empty" });
    expect(await alerts()).toEqual(["1"]);
    expect(await counts()).toEqual(before);
    await expect(withAuditedTx(h.audit, k.db.app, async (_c, tx) => void (await tx.append(sampleEntry())))).rejects.toBeInstanceOf(AuditUnavailable);
    expect(await counts()).toEqual(before);
  });

  it("seq 1 replaced by another action: failed closed as start_missing, alert missing_start at 1", async () => {
    await k.db.pool.query("update audit_records set action = 'account.password_disable' where seq = 1");
    expect(await gate.evaluate()).toEqual({ state: "failed_closed", reason: "start_missing" });
    expect(await alerts()).toEqual(["1"]);
  });

  it("a floor whose tag was changed: failed closed as floor_invalid, alert floor_invalid at the floor's seq", async () => {
    await ringSql(k, "update audit_chain_floor set tag = decode(repeat('00', 32), 'hex')");
    expect(await gate.evaluate()).toEqual({ state: "failed_closed", reason: "floor_invalid" });
    expect(await alerts()).toEqual(["1"]);
  });

  it("a missing floor with seq 1 present: failed closed as floor_missing, alert floor_invalid at 1; the line names restore, not a command that starts a log", async () => {
    await ringSql(k, "delete from audit_chain_floor");
    expect(await gate.evaluate()).toEqual({ state: "failed_closed", reason: "floor_missing" });
    expect(await alerts()).toEqual(["1"]);
    const text = logs.join("\n");
    expect(text).toMatch(/witan restore/);
    expect(text).toMatch(/docs\/audit-log\.md/);
    // What the operator reads is the line as the operational log prints it: the path to the docs is still in it after the length cap (Quinn B3).
    expect(safeLine(logs[0] as string)).toMatch(/docs\/audit-log\.md$/);
    expect(text).not.toMatch(/finish-setup|witan setup|audit init/);
  });

  it("a missing floor with a marker that verifies: the line names finish-setup", async () => {
    await ringSql(k, "delete from audit_chain_floor");
    const tag = startMarkerTag(k.keys.auditMacKey(1), k.keys.currentOrgId).toString("hex");
    await ringSql(k, `insert into audit_start_marker (org_id, tag) values ('${k.keys.currentOrgId}', decode('${tag}', 'hex'))`);
    expect(await gate.evaluate()).toEqual({ state: "failed_closed", reason: "floor_missing" });
    expect(logs.join("\n")).toMatch(/witan audit finish-setup/);
  });

  it("the newest records deleted below the floor: failed closed as below_floor at the floor's seq, and the line names restore", async () => {
    for (let i = 0; i < 4; i++) await withAuditedTx(h.audit, k.db.app, async (_c, tx) => void (await tx.append(sampleEntry(`p${i}`))));
    const floor = (await h.owner.auditFloor())!.seq;
    await k.db.pool.query("delete from audit_records where seq > $1", [floor - 3]);
    const before = await counts();
    expect(await gate.evaluate()).toEqual({ state: "failed_closed", reason: "below_floor" });
    expect(await alerts()).toEqual([`${floor}`]);
    expect(logs.join("\n")).toMatch(/witan restore/);
    expect(await counts()).toEqual(before);
    for (let i = 0; i < 4; i++) {
      await expect(withAuditedTx(h.audit, k.db.app, async (_c, tx) => void (await tx.append(sampleEntry())))).rejects.toBeInstanceOf(AuditUnavailable);
    }
    expect(await counts()).toEqual(before); // the floor is unchanged and no record was added
  });

  it("a failed append check tells the gate", async () => {
    const audit = createAudit({ keys: k.keys, ring: h.appRing, headPool: h.headPool, alerts: k.db.app, clock: k.clock, gate });
    await k.db.pool.query("update audit_records set mac = decode(repeat('00', 32), 'hex') where seq = 1");
    await expect(withAuditedTx(audit, k.db.app, async (_c, tx) => void (await tx.append(sampleEntry())))).rejects.toBeInstanceOf(AuditUnavailable);
    // Record 1 is not a valid audit.start (REQ-AUD-040 item 1 comes before the floor, item 6): fix round 1 item 2.
    expect(gate.state()).toMatchObject({ state: "failed_closed", reason: "missing_start" });
  });

  it("recovers by itself when the log is put back (re-evaluation)", async () => {
    await k.db.pool.query("update audit_records set action = 'account.password_disable' where seq = 1");
    expect((await gate.evaluate()).state).toBe("failed_closed");
    await k.db.pool.query("truncate audit_records");
    await startAuditRecords(k, h.owner);
    expect(await gate.evaluate()).toEqual({ state: "ready" });
  });
});

describe("the start gate before and after setup", () => {
  it("a server started before setup is setup_pending, and ready after setup without a restart (pickup)", async () => {
    const kf = makeKeyFile();
    const db = await startTestDb({ WITAN_KEK_FILE: kf.path });
    const clock = new ManualClock();
    try {
      const keys = await unlockKeys(db.cfg, clock, { log: () => undefined });
      const pool = createPool(runtimeConfig(db.cfg));
      const ring = createKeyringStore(runtimeConfig(db.cfg));
      const gate = createGate({ keys, ring, pool, clock, log: () => undefined });
      expect(await gate.evaluate()).toEqual({ state: "setup_pending" });
      await runSetup(db.pool, { admin: "admin", password: "correct horse battery" }, { cfg: db.cfg, clock, log: () => undefined });
      await keys.tick(); // the pickup path
      expect(await gate.evaluate()).toEqual({ state: "ready" });
      await keys.close();
      await ring.close();
      await pool.end();
    } finally {
      await db.stop();
      kf.cleanup();
    }
  });

  it("a server never creates an org key or any audit state at startup", async () => {
    const kf = makeKeyFile();
    const db = await startTestDb({ WITAN_KEK_FILE: kf.path });
    try {
      const keys = await unlockKeys(db.cfg, new ManualClock(), { log: () => undefined });
      expect(keys.setupPending()).toBe(true);
      expect((await db.pool.query("select count(*)::int as n from audit_records")).rows[0].n).toBe(0);
      expect((await db.pool.query("select count(*)::int as n from org")).rows[0].n).toBe(0);
      await keys.close();
    } finally {
      await db.stop();
      kf.cleanup();
    }
  });
});
