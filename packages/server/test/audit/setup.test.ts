// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import pg from "pg";
import { afterEach, describe, expect, it } from "vitest";
import { AuditSetupRefused, finishSetup, startAuditAtSetup } from "../../src/audit/setup.js";
import { floorTag, GENESIS, startMarkerTag } from "../../src/audit/mac.js";
import { rowMacValid, type AuditRow } from "../../src/audit/rows.js";
import { runSetup, SetupRefused } from "../../src/cli/setup.js";
import { ownerAuditKeys } from "../../src/crypto/key-service.js";
import { createKeyringOwner, type KeyringOwner } from "../../src/keyring/store.js";
import { makeKeyFile, ManualClock, type TempKeyFile } from "../helpers/keys.js";
import { startTestDb, type TestDb } from "../helpers/testdb.js";

const PW = "correct horse battery";
const quiet = () => undefined;

interface Rig {
  db: TestDb;
  kf: TempKeyFile;
  clock: ManualClock;
  owner: KeyringOwner;
  deps: { cfg: TestDb["cfg"]; clock: ManualClock; log: () => void; pool: TestDb["pool"] };
}
const rigs: Rig[] = [];

async function rig(): Promise<Rig> {
  const kf = makeKeyFile();
  const db = await startTestDb({ WITAN_KEK_FILE: kf.path });
  const clock = new ManualClock();
  const owner = await createKeyringOwner(db.cfg);
  const r = { db, kf, clock, owner, deps: { cfg: db.cfg, clock, log: quiet, pool: db.pool } };
  rigs.push(r);
  return r;
}

afterEach(async () => {
  while (rigs.length > 0) {
    const r = rigs.pop() as Rig;
    await r.owner.close();
    await r.db.stop();
    r.kf.cleanup();
  }
});

const setupKeys = (r: Rig, extra: Record<string, unknown> = {}) => ({ cfg: r.db.cfg, clock: r.clock, log: quiet, ...extra });
const full = (r: Rig) => runSetup(r.db.pool, { admin: "admin", password: PW }, setupKeys(r));
const stopAfterKeyring = (r: Rig) =>
  runSetup(r.db.pool, { admin: "admin", password: PW }, setupKeys(r, { afterKeyring: () => { throw new Error("stop"); } })).catch(() => undefined);
const records = async (r: Rig) => (await r.db.pool.query<AuditRow>("select * from audit_records order by seq")).rows;
const snapshot = async (r: Rig) => ({
  records: (await records(r)).length,
  marker: await r.owner.auditStartMarker(),
  floor: await r.owner.auditFloor(),
  users: (await r.db.pool.query("select count(*)::int as n from users")).rows[0].n as number,
});
async function ringSql(r: Rig, sql: string): Promise<void> {
  const c = new pg.Client({ connectionString: r.db.cfg.keyringDatabaseUrl });
  await c.connect();
  try {
    await c.query(sql);
  } finally {
    await c.end();
  }
}

describe("first-run setup of the audit log (REQ-AUD-025)", () => {
  it("a fresh runSetup leaves org key, epoch 1, audit.start at seq 1 and a floor at 1 with a valid tag, and no marker", async () => {
    const r = await rig();
    await full(r);
    const rows = await records(r);
    expect(rows).toHaveLength(1);
    expect(rows[0]).toMatchObject({ action: "audit.start", actor_kind: "system", actor: "", agent: "", refs: [], attrs: {}, counts: {}, epoch: 1 });
    expect(Number(rows[0]?.seq)).toBe(1);
    const keys = (await ownerAuditKeys(r.db.cfg, r.clock, { log: quiet }))!;
    expect(rowMacValid(keys.macKey, rows[0] as AuditRow, GENESIS)).toBe(true);
    const floor = (await r.owner.auditFloor())!;
    expect([floor.seq, floor.epoch, floor.orgId]).toEqual([1, 1, keys.orgId]);
    expect(floor.mac.equals((rows[0] as AuditRow).mac)).toBe(true);
    expect(floor.tag.equals(floorTag(keys.macKey, keys.orgId, 1, floor.mac))).toBe(true);
    expect(await r.owner.auditStartMarker()).toBeNull();
  });

  it("runSetup run twice refuses the second time and changes nothing", async () => {
    const r = await rig();
    await full(r);
    const before = await snapshot(r);
    await expect(full(r)).rejects.toBeInstanceOf(SetupRefused);
    expect(await snapshot(r)).toEqual(before);
  });

  it("a setup that stopped after the org key and marker is completed by finishSetup, which appends audit.start once", async () => {
    const r = await rig();
    await stopAfterKeyring(r);
    expect(await records(r)).toHaveLength(0);
    expect(await r.owner.auditStartMarker()).not.toBeNull();
    await expect(finishSetup(r.deps)).resolves.toBe("started");
    expect(await records(r)).toHaveLength(1);
    expect(await r.owner.auditStartMarker()).toBeNull();
    expect((await r.owner.auditFloor())?.seq).toBe(1);
    await expect(finishSetup(r.deps)).rejects.toBeInstanceOf(AuditSetupRefused); // nothing left to finish
    expect(await records(r)).toHaveLength(1);
  });

  it("a setup that stopped after audit.start is completed by finishSetup, which never appends a second audit.start", async () => {
    const r = await rig();
    await runSetup(r.db.pool, { admin: "admin", password: PW }, setupKeys(r, { afterAuditStart: () => { throw new Error("stop"); } })).catch(() => undefined);
    expect(await records(r)).toHaveLength(1);
    expect(await r.owner.auditFloor()).toBeNull();
    await expect(finishSetup(r.deps)).resolves.toBe("completed");
    expect(await records(r)).toHaveLength(1);
    expect((await r.owner.auditFloor())?.seq).toBe(1);
    expect(await r.owner.auditStartMarker()).toBeNull();
  });

  it("a setup that stopped after the floor write has nothing left: finishSetup refuses, and a re-run of setup creates the admin", async () => {
    const r = await rig();
    await runSetup(r.db.pool, { admin: "admin", password: PW }, setupKeys(r, { afterAuditFloor: () => { throw new Error("stop"); } })).catch(() => undefined);
    expect((await r.owner.auditFloor())?.seq).toBe(1);
    await expect(finishSetup(r.deps)).rejects.toBeInstanceOf(AuditSetupRefused);
    await full(r);
    expect((await snapshot(r)).users).toBe(1);
    expect(await records(r)).toHaveLength(1);
  });

  describe("finishSetup refuses and changes nothing unless the start marker is there and verifies", () => {
    const keyringCases: Array<[string, string]> = [
      ["with no marker and no floor (a wiped keyring)", "delete from audit_start_marker"],
      ["with a marker whose tag fails", "update audit_start_marker set tag = decode(repeat('00', 32), 'hex')"],
      ["with a marker of another organisation", "update audit_start_marker set org_id = 'org_other'"],
    ];
    for (const [name, sql] of keyringCases) {
      it(name, async () => {
        const r = await rig();
        await stopAfterKeyring(r);
        await ringSql(r, sql);
        const before = await snapshot(r);
        await expect(finishSetup(r.deps)).rejects.toBeInstanceOf(AuditSetupRefused);
        expect(await snapshot(r)).toEqual(before);
      });
    }

    // States with a log: the setup ran to its end, then the floor is removed and the marker put back, as an interrupted setup would leave it.
    const logCases: Array<[string, string]> = [
      [
        "with a log of two records",
        `insert into audit_records (seq, org_id, epoch, time_text, action_id, actor_kind, actor, agent, action, refs, attrs, counts, trace_id, detail, mac)
         select seq + 1, org_id, epoch, time_text, 'act_two', actor_kind, actor, agent, action, refs, attrs, counts, trace_id, detail, mac from audit_records`,
      ],
      ["with a log whose seq 1 MAC fails", "update audit_records set mac = decode(repeat('00', 32), 'hex') where seq = 1"],
      ["with a log whose seq 1 is another action", "update audit_records set action = 'account.password_disable' where seq = 1"],
    ];
    for (const [name, sql] of logCases) {
      it(name, async () => {
        const r = await rig();
        await runSetup(r.db.pool, { admin: "admin", password: PW }, setupKeys(r, { afterAuditStart: () => { throw new Error("stop"); } })).catch(() => undefined);
        await r.db.pool.query(sql);
        const before = await snapshot(r);
        await expect(finishSetup(r.deps)).rejects.toBeInstanceOf(AuditSetupRefused);
        expect(await snapshot(r)).toEqual(before);
      });
    }
  });

  it("the wiped state (org key, no marker, no floor, users): finishSetup and runSetup both refuse and change nothing", async () => {
    const r = await rig();
    await full(r);
    await r.db.pool.query("truncate audit_records");
    await ringSql(r, "delete from audit_chain_floor");
    const before = await snapshot(r);
    await expect(finishSetup(r.deps)).rejects.toBeInstanceOf(AuditSetupRefused);
    await expect(full(r)).rejects.toBeInstanceOf(Error);
    await expect(startAuditAtSetup(r.deps)).rejects.toBeInstanceOf(AuditSetupRefused);
    expect(await snapshot(r)).toEqual(before);
  });

  it("the marker tag a verifying marker carries is the one the key service derives (a forged one is refused)", async () => {
    const r = await rig();
    await stopAfterKeyring(r);
    const keys = (await ownerAuditKeys(r.db.cfg, r.clock, { log: quiet }))!;
    expect((await r.owner.auditStartMarker())?.tag.equals(startMarkerTag(keys.macKey, keys.orgId))).toBe(true);
  });

  it("no module on the serving path imports the setup, the owner keyring or the audit CLI", () => {
    const root = join(__dirname, "..", "..", "src");
    const files: string[] = [join(root, "bootstrap.ts")];
    const walk = (d: string) => {
      for (const f of readdirSync(d)) {
        const p = join(d, f);
        if (statSync(p).isDirectory()) walk(p);
        else if (p.endsWith(".ts")) files.push(p);
      }
    };
    for (const dir of ["http", "mcp", "tools"]) walk(join(root, dir));
    const forbidden = /from "[^"]*(audit\/setup|cli\/setup|cli\/audit|cli\/restore|audit\/restore)\.js"|createKeyringOwner|KeyringOwner/;
    for (const f of files) expect(forbidden.test(readFileSync(f, "utf8")), f).toBe(false);
  });
});
