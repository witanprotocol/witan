// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import pg from "pg";
import { afterEach, describe, expect, it } from "vitest";
import { AuditSetupRefused, finishSetup, startAuditAtSetup } from "../../src/audit/setup.js";
import { floorTag, GENESIS, startMarkerTag } from "../../src/audit/mac.js";
import { rowMacValid, type AuditRow } from "../../src/audit/rows.js";
import { runAuditCli } from "../../src/cli/audit.js";
import { runSetup, SetupRefused } from "../../src/cli/setup.js";
import { ownerAuditKeys } from "../../src/crypto/key-service.js";
import { createKeyringOwner, type KeyringOwner } from "../../src/keyring/store.js";
import { makeKeyFile, ManualClock, type TempKeyFile } from "../helpers/keys.js";
import { startTestDb, type TestDb } from "../helpers/testdb.js";
import { insertBareUser } from "../helpers/accounts.js";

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
async function cliVerify(r: Rig): Promise<{ result: string }> {
  const out: string[] = [];
  await runAuditCli(["verify", "--json"], { cfg: r.db.cfg, clock: r.clock, out: (m) => out.push(m), err: quiet });
  return JSON.parse(out.join("\n") || "{}") as { result: string };
}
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
  it("a fresh runSetup leaves org key, epoch 1, audit.start at seq 1, the first admin's account.create at seq 2, and a floor at 2 with a valid tag, and no marker (fix round 1 item 16)", async () => {
    const r = await rig();
    const handle = await full(r);
    const rows = await records(r);
    expect(rows).toHaveLength(2);
    expect(rows[0]).toMatchObject({ action: "audit.start", actor_kind: "system", actor: "", agent: "", refs: [], attrs: {}, counts: {}, epoch: 1 });
    expect(Number(rows[0]?.seq)).toBe(1);
    expect(rows[1]).toMatchObject({ action: "account.create", actor_kind: "local_operator", actor: "", agent: "", refs: [["person", handle, "subject"]], attrs: { role: "admin" }, counts: {}, epoch: 1 });
    expect(Number(rows[1]?.seq)).toBe(2);
    const keys = (await ownerAuditKeys(r.db.cfg, r.clock, { log: quiet }))!;
    expect(rowMacValid(keys.macKey, rows[0] as AuditRow, GENESIS)).toBe(true);
    expect(rowMacValid(keys.macKey, rows[1] as AuditRow, (rows[0] as AuditRow).mac)).toBe(true);
    const floor = (await r.owner.auditFloor())!;
    expect([floor.seq, floor.epoch, floor.orgId]).toEqual([2, 1, keys.orgId]);
    expect(floor.mac.equals((rows[1] as AuditRow).mac)).toBe(true);
    expect(floor.tag.equals(floorTag(keys.macKey, keys.orgId, 2, floor.mac))).toBe(true);
    expect(await r.owner.auditStartMarker()).toBeNull();
    expect((await cliVerify(r)).result).toBe("intact");
  });

  it("the first admin is created only after the floor is written: a stop after audit.start, or after the floor, leaves no user, person, organisation record or scope (fix round 1 item 6, OI-35)", async () => {
    for (const hook of ["afterAuditStart", "afterAuditFloor"]) {
      const r = await rig();
      await runSetup(r.db.pool, { admin: "admin", password: PW }, setupKeys(r, { [hook]: () => { throw new Error("stop"); } })).catch(() => undefined);
      for (const t of ["users", "persons", "org", "scopes", "item_versions"]) expect((await r.db.pool.query(`select count(*)::int as n from ${t}`)).rows[0].n, `${hook} ${t}`).toBe(0);
    }
  });

  it("first-run setup runs before the server has ever started, when the serving role cannot log in yet: it provisions the role and creates the first admin (D8 finding)", async () => {
    const r = await rig();
    await r.db.pool.query("alter role witan_app nologin password null");
    await expect(runSetup(r.db.pool, { admin: "admin", password: PW }, setupKeys(r))).resolves.toBeDefined();
    expect((await records(r)).map((x) => x.action)).toEqual(["audit.start", "account.create"]);
    expect((await r.db.app.query("select 1")).rowCount).toBe(1); // the serving role now logs in with the configured password
  });

  it("without the serving role's password setup refuses before it writes the first admin", async () => {
    const r = await rig();
    const noPw = { ...setupKeys(r), cfg: { ...r.db.cfg, appDbPassword: undefined } };
    const err = await runSetup(r.db.pool, { admin: "admin", password: PW }, noPw).then(() => undefined, (e: unknown) => e as Error);
    expect(err).toBeInstanceOf(SetupRefused);
    expect(err?.message).toMatch(/WITAN_APP_DB_PASSWORD/);
    expect(await r.db.pool.query("select 1 from users")).toHaveProperty("rowCount", 0);
    expect(await r.owner.getOrgKey(), "no org key was written").toBeNull();
    expect(await r.owner.auditStartMarker()).toBeNull();
    expect(await r.owner.auditFloor()).toBeNull();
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

  describe("a setup that stopped after the floor and before the first admin (OI-35, TC-AUD-008)", () => {
    const stopAfterFloor = (r: Rig) =>
      runSetup(r.db.pool, { admin: "admin", password: PW }, setupKeys(r, { afterAuditFloor: () => { throw new Error("stop"); } })).catch(() => undefined);
    const keyLogEvents = async (r: Rig) => (await r.owner.allKeyLog()).map((e) => e.event);

    it("(a) finishSetup refuses (nothing to finish); running setup again creates the one admin with its account.create record, writes no marker, org key or new floor, raises the floor to account.create, and verify is intact", async () => {
      const r = await rig();
      await stopAfterFloor(r);
      const floor1 = (await r.owner.auditFloor())!;
      expect(floor1.seq).toBe(1);
      const logBefore = await keyLogEvents(r);
      await expect(finishSetup(r.deps)).rejects.toBeInstanceOf(AuditSetupRefused);
      const handle = await full(r);
      expect((await snapshot(r)).users).toBe(1);
      const rows = await records(r);
      expect(rows.map((x) => x.action)).toEqual(["audit.start", "account.create"]);
      expect(rows[1]).toMatchObject({ actor_kind: "local_operator", refs: [["person", handle, "subject"]], attrs: { role: "admin" } });
      const keys = (await ownerAuditKeys(r.db.cfg, r.clock, { log: quiet }))!;
      const floor = (await r.owner.auditFloor())!;
      expect(floor.seq).toBe(2);
      expect(floor.mac.equals((rows[1] as AuditRow).mac)).toBe(true);
      expect(floor.tag.equals(floorTag(keys.macKey, keys.orgId, 2, floor.mac))).toBe(true);
      expect(await r.owner.auditStartMarker()).toBeNull();
      // No new org key, but the admin it creates has a person key, and that key has exactly one `created` entry (REQ-CRYPT-044).
      const entries = await r.owner.allKeyLog();
      const orgKeyEntries = (es: readonly { event: string; keyId?: string | undefined }[]) => es.filter((e) => e.event === "created" && !e.keyId?.startsWith("person-key_"));
      expect(orgKeyEntries(entries)).toHaveLength(logBefore.filter((e) => e === "created").length);
      expect(entries.filter((e) => e.event === "created" && e.keyId?.startsWith("person-key_")).map((e) => e.trigger)).toEqual(["account_create"]);
      expect((await cliVerify(r)).result).toBe("intact");
    });

    it("(b) running setup again refuses, changes nothing, and says setup is complete", async () => {
      const r = await rig();
      await stopAfterFloor(r);
      await full(r);
      const before = await snapshot(r);
      await expect(full(r)).rejects.toThrow(/already complete|already exists/);
      expect(await snapshot(r)).toEqual(before);
    });

    it("(c) with every account deleted by the administrative credentials, setup refuses and changes nothing, and the message names only a restore", async () => {
      const r = await rig();
      await stopAfterFloor(r);
      await full(r);
      await r.db.pool.query("truncate users, persons cascade");
      const before = await snapshot(r);
      const err = await full(r).then(() => undefined, (e: unknown) => e as Error);
      expect(err).toBeInstanceOf(SetupRefused);
      expect(err?.message).toMatch(/witan restore/);
      expect(err?.message).not.toMatch(/finish-setup|witan audit|run witan setup/);
      expect(await snapshot(r)).toEqual(before);
    });

    it("an org row of the same organisation, with the log at audit.start alone: setup refuses naming a restore and changes nothing (fix round 3, Kai R2-3)", async () => {
      const r = await rig();
      await stopAfterFloor(r);
      const keys = (await ownerAuditKeys(r.db.cfg, r.clock, { log: quiet }))!;
      await r.db.pool.query("insert into org (singleton, org_id) values (true, $1)", [keys.orgId]);
      const before = await snapshot(r);
      const err = await full(r).then(() => undefined, (e: unknown) => e as Error);
      expect(err).toBeInstanceOf(SetupRefused);
      expect(err?.message).toMatch(/witan restore/);
      expect(await snapshot(r)).toEqual(before);
    });

    it("(d) one agent row and no user: setup refuses and changes nothing (an account of any kind)", async () => {
      const r = await rig();
      await stopAfterFloor(r);
      await r.db.pool.query(
        "insert into agents (client_id, org_id, registration, auth_method, redirect_hosts, level) values ('c1', 'o', 'pre_registered', 'none', '{}', 'A1')",
      );
      const before = await snapshot(r);
      await expect(full(r)).rejects.toBeInstanceOf(SetupRefused);
      expect(await snapshot(r)).toEqual(before);
    });

    it("(e) one user row and no other, hidden from the serving role by row-level security: setup still refuses (the check sees the whole store)", async () => {
      const r = await rig();
      await stopAfterFloor(r);
      await insertBareUser(r.db.pool, "hndl_hidden");
      await r.db.pool.query("alter table users enable row level security");
      await r.db.pool.query("create policy hide_all on users for select to witan_app using (false)");
      try {
        expect((await r.db.app.query("select 1 from users")).rowCount).toBe(0); // the serving role sees nothing
        const before = await snapshot(r);
        await expect(full(r)).rejects.toBeInstanceOf(SetupRefused);
        expect(await snapshot(r)).toEqual(before);
      } finally {
        await r.db.pool.query("drop policy hide_all on users");
        await r.db.pool.query("alter table users disable row level security");
      }
    });

    it("sealed data and no account: setup refuses and names a restore; a log with more than audit.start refuses; a marker beside the floor refuses", async () => {
      for (const [name, sql, re] of [
        [
          "sealed data",
          "insert into scopes (id, org_id, kind, owner_handle) values ('sc_x', 'o', 'private', 'ph_x'); insert into item_versions (id, item_id, org_id, scope_id, scope_kind, status, writer_handle, agent_written, trust_level, dek_id, body) values ('iv_x', 'it_x', 'o', 'sc_x', 'private', 'private', 'ph_x', false, 'unreviewed', 'dk_x', '\\x00')",
          /witan restore/,
        ],
        [
          "a second record",
          `insert into audit_records (seq, org_id, epoch, time_text, action_id, actor_kind, actor, agent, action, refs, attrs, counts, trace_id, detail, mac)
           select seq + 1, org_id, epoch, time_text, 'act_two', actor_kind, actor, agent, action, refs, attrs, counts, trace_id, detail, mac from audit_records`,
          /witan restore/,
        ],
      ] as Array<[string, string, RegExp]>) {
        const r = await rig();
        await stopAfterFloor(r);
        await r.db.pool.query(sql);
        const before = await snapshot(r);
        const err = await full(r).then(() => undefined, (e: unknown) => e as Error);
        expect(err?.message, name).toMatch(re);
        expect(await snapshot(r), name).toEqual(before);
      }
      const r = await rig();
      await stopAfterFloor(r);
      const keys = (await ownerAuditKeys(r.db.cfg, r.clock, { log: quiet }))!;
      await ringSql(r, `insert into audit_start_marker (org_id, tag) values ('${keys.orgId}', '\\x${startMarkerTag(keys.macKey, keys.orgId).toString("hex")}')`);
      const before = await snapshot(r);
      await expect(full(r)).rejects.toThrow(/witan restore/);
      expect(await snapshot(r)).toEqual(before);
    });

    it("a floor whose tag fails or that sits above seq 1 is not a stopped setup: refuses naming a restore", async () => {
      const r = await rig();
      await stopAfterFloor(r);
      await ringSql(r, "update audit_chain_floor set tag = decode(repeat('00', 32), 'hex')");
      await expect(full(r)).rejects.toThrow(/witan restore/);
    });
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

  describe("TC-CRYPT-013 (n), sixth run: a marker captured at setup is put back after the setup finished (fix round 1 item 6)", () => {
    async function replay(r: Rig, usersKept: boolean): Promise<void> {
      let captured: Awaited<ReturnType<KeyringOwner["auditStartMarker"]>> = null;
      await runSetup(r.db.pool, { admin: "admin", password: PW }, setupKeys(r, { afterKeyring: async () => { captured = await r.owner.auditStartMarker(); } }));
      expect(captured).not.toBeNull();
      const m = captured as unknown as { orgId: string; tag: Buffer };
      await ringSql(r, "delete from audit_chain_floor");
      await ringSql(r, `insert into audit_start_marker (org_id, tag) values ('${m.orgId}', '\\x${m.tag.toString("hex")}')`);
      if (!usersKept) await r.db.pool.query("truncate users, persons cascade");
    }
    for (const kept of [true, false]) {
      it(`users ${kept ? "kept" : "deleted"}: finish-setup refuses, changes nothing, names a restore; the log is not started over`, async () => {
        const r = await rig();
        await replay(r, kept);
        const before = await snapshot(r);
        const err = await finishSetup(r.deps).then(() => undefined, (e: unknown) => e as Error);
        expect(err).toBeInstanceOf(AuditSetupRefused);
        expect(err?.message).toMatch(/witan restore/);
        expect(err?.message).not.toMatch(/witan setup|run finish-setup/);
        expect(await snapshot(r)).toEqual(before);
        expect((await cliVerify(r)).result).not.toBe("intact");
      });
    }

    it("finish-setup refuses sealed data and an org record of another organisation, before it writes anything", async () => {
      for (const sql of [
        "insert into scopes (id, org_id, kind, owner_handle) values ('sc_x', 'o', 'private', 'ph_x'); insert into item_versions (id, item_id, org_id, scope_id, scope_kind, status, writer_handle, agent_written, trust_level, dek_id, body) values ('iv_x', 'it_x', 'o', 'sc_x', 'private', 'private', 'ph_x', false, 'unreviewed', 'dk_x', '\\x00')",
        "insert into org (singleton, org_id) values (true, 'org_foreign')",
      ]) {
        const r = await rig();
        await stopAfterKeyring(r);
        await r.db.pool.query(sql);
        const before = await snapshot(r);
        await expect(finishSetup(r.deps)).rejects.toThrow(/witan restore/);
        expect(await snapshot(r)).toEqual(before);
      }
    });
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
