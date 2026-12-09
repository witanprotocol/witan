// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import pg from "pg";
import { afterEach, describe, expect, it } from "vitest";
import { AccountRecordStore } from "../src/accounts/store.js";
import { keyForm } from "../src/accounts/name.js";
import { MIN_PASSWORD_LENGTH, runSetup, SetupRefused, setupKeyringHalf, type SetupKeys } from "../src/cli/setup.js";
import { unlockKeys } from "../src/crypto/key-service.js";
import { createKeyringOwner } from "../src/keyring/store.js";
import { makeKeyFile, ManualClock, type TempKeyFile } from "./helpers/keys.js";
import { startTestDb, type TestDb } from "./helpers/testdb.js";

const PW = "a long enough passphrase";

interface Rig {
  db: TestDb;
  kf: TempKeyFile;
  keys: SetupKeys;
  setup(opts?: { admin?: string; password?: string }, over?: Partial<SetupKeys>): Promise<string>;
}
const rigs: Rig[] = [];

async function rig(): Promise<Rig> {
  const kf = makeKeyFile();
  const db = await startTestDb({ WITAN_KEK_FILE: kf.path });
  const keys: SetupKeys = { cfg: db.cfg, clock: new ManualClock(), log: () => undefined };
  const r: Rig = { db, kf, keys, setup: (o = {}, over = {}) => runSetup(db.pool, { admin: o.admin ?? "ana", password: o.password ?? PW }, { ...keys, ...over }) };
  rigs.push(r);
  return r;
}
afterEach(async () => {
  for (const r of rigs.splice(0)) {
    await r.db.stop();
    r.kf.cleanup();
  }
});

async function keyring(db: TestDb): Promise<pg.Client> {
  const c = new pg.Client({ connectionString: db.cfg.keyringDatabaseUrl });
  await c.connect();
  return c;
}

describe("first-run setup (sealed directory)", () => {
  it("makes the first admin with a sealed record at generation 1, a floor of 1, a lookup entry, the marker and an account.create record", async () => {
    const r = await rig();
    const handle = await r.setup();
    const service = await unlockKeys(r.db.cfg, r.keys.clock, { log: () => undefined });
    const owner = await createKeyringOwner(r.db.cfg);
    try {
      const store = new AccountRecordStore({ pool: r.db.pool, keys: service, ring: owner, clock: r.keys.clock, report: async () => undefined });
      const opened = await store.openRecord(handle as never);
      expect(opened.kind).toBe("ok");
      if (opened.kind === "ok") {
        expect(opened.record).toMatchObject({ format: 2, generation: 1, name: "ana", passwordEpoch: 1, passwordLong: true, totp: null });
        expect(opened.record.passwordHash).toMatch(/^\$argon2id\$/);
      }
      expect(await owner.floorOf(handle)).toBe(1);
      expect(await owner.findLookupEntry(service.builtinNameMac(keyForm("ana")))).toBe(handle);
      expect(await owner.lookupEntryCount()).toBe(1);
      expect(await owner.marker()).toBe(true);
      const records = (await r.db.pool.query<{ n: number }>("select count(*)::int as n from audit_records")).rows[0];
      expect(records?.n).toBeGreaterThanOrEqual(2); // audit.start and account.create
      const admin = await r.db.pool.query<{ is_admin: boolean }>("select is_admin from users");
      expect(admin.rows).toEqual([{ is_admin: true }]);
    } finally {
      await owner.close();
      await service.close();
    }
  });

  it("leaves no name and no hash anywhere: the columns do not exist, and no table of either store holds them in any form", async () => {
    const r = await rig();
    await r.setup({ admin: "CanaryName-Zed" });
    const cols = await r.db.pool.query<{ column_name: string }>("select column_name from information_schema.columns where table_name = 'users'");
    expect(cols.rows.map((c) => c.column_name).sort()).toEqual(["created_at", "generation", "is_admin", "person_id", "status"]);
    const kr = await keyring(r.db);
    try {
      const forms = (s: string) => [s, s.toLowerCase(), Buffer.from(s).toString("hex"), Buffer.from(s).toString("base64"), Buffer.from(s).toString("base64url"), "$argon2id"];
      const needles = forms("CanaryName-Zed");
      for (const [pool, label] of [[r.db.pool, "item store"], [kr, "keyring"]] as const) {
        const tables = (await pool.query<{ t: string }>("select quote_ident(schemaname) || '.' || quote_ident(tablename) as t from pg_tables where schemaname not in ('pg_catalog', 'information_schema')")).rows;
        for (const { t } of tables) {
          const text = (await pool.query<{ x: string }>(`select x::text as x from ${t} x`)).rows.map((row) => row.x).join("\n");
          for (const n of needles) expect(text.includes(n), `${label} ${t} ${n}`).toBe(false);
        }
      }
    } finally {
      await kr.end();
    }
  });

  it("setup refuses when an account exists, and when only a record or a claimed entry does", async () => {
    const r = await rig();
    await r.setup();
    await expect(r.setup({ admin: "eve", password: "another long passphrase" })).rejects.toBeInstanceOf(SetupRefused);
    // The user row is gone but the person, the record and the entry are not (a database writer deleted the row): still complete.
    await r.db.pool.query("delete from users");
    await expect(r.setup({ admin: "eve", password: "another long passphrase" })).rejects.toBeInstanceOf(SetupRefused);
    expect((await r.db.pool.query("select 1 from account_records")).rowCount).toBe(1);
  });

  it("two concurrent setups create exactly one admin", async () => {
    const r = await rig();
    const results = await Promise.allSettled([r.setup({ admin: "a" }), r.setup({ admin: "b" })]);
    expect(results.filter((x) => x.status === "fulfilled")).toHaveLength(1);
    expect((await r.db.pool.query("select 1 from users")).rowCount).toBe(1);
    expect((await r.db.pool.query("select 1 from account_records")).rowCount).toBe(1);
  });

  it("a second setup waits while the first is between its entry insert and its commit, removes nothing of it, and the first admin keeps its lookup entry (Rex R1, Sol S5)", async () => {
    const r = await rig();
    let release: () => void = () => undefined;
    let reached: () => void = () => undefined;
    const atEntry = new Promise<void>((res) => (reached = res));
    const held = new Promise<void>((res) => (release = res));
    const first = r.setup({ admin: "first" }, { afterEntry: async () => { reached(); await held; } });
    await atEntry;
    const second = r.setup({ admin: "second", password: "another long passphrase" });
    const settled = second.then(() => "done", () => "refused");
    // The second setup is queued on the setup lock, and has not touched the entry the first one made.
    let waiting = false;
    for (let i = 0; i < 100 && !waiting; i++) {
      waiting = ((await r.db.pool.query("select 1 from pg_stat_activity where wait_event_type = 'Lock' and wait_event = 'advisory'")).rowCount ?? 0) > 0;
      if (!waiting) await new Promise((res) => setTimeout(res, 25));
    }
    const owner = await createKeyringOwner(r.db.cfg);
    try {
      expect(waiting, "the second setup waits on the lock").toBe(true);
      expect(await owner.lookupEntryCount(), "the first admin's entry is still there").toBe(1);
      release();
      const handle = await first;
      await expect(second).rejects.toBeInstanceOf(SetupRefused);
      expect(await settled).toBe("refused");
      const service = await unlockKeys(r.db.cfg, r.keys.clock, { log: () => undefined });
      try {
        expect(await owner.findLookupEntry(service.builtinNameMac(keyForm("first")))).toBe(handle);
      } finally {
        await service.close();
      }
      expect(await owner.lookupEntryCount()).toBe(1);
    } finally {
      release();
      await owner.close();
    }
  });

  it("setup applies the operator's password list (WITAN_PASSWORD_BLOCKLIST_FILE) before it checks the first password (Rex R4, Remy M2)", async () => {
    const r = await rig();
    const dir = mkdtempSync(join(tmpdir(), "witan-bl-"));
    const file = join(dir, "operator-list.txt");
    writeFileSync(file, "AcmeCorpSpring2026\n");
    try {
      await expect(r.setup({ password: "AcmeCorpSpring2026" }, { cfg: { ...r.keys.cfg, passwordBlocklistFile: file } })).rejects.toThrow(/too easy to guess/);
      expect((await r.db.pool.query("select 1 from users")).rowCount, "nothing was written").toBe(0);
      // Without the file the same password is acceptable, so the refusal above came from the list.
      await r.setup({ password: "AcmeCorpSpring2026" });
      expect((await r.db.pool.query("select 1 from users")).rowCount).toBe(1);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("on a store whose org key an earlier release made (no marker), setup rewrites the storage and then writes the marker (Remy M6, Cass N6)", async () => {
    const r = await rig();
    await setupKeyringHalf(r.db.pool, r.keys);
    const kr = await keyring(r.db);
    try {
      await kr.query("delete from sealed_directory_marker");
      const fileOf = async (): Promise<string> => String((await r.db.pool.query("select pg_relation_filenode('public.users') as f")).rows[0]?.f);
      const before = await fileOf();
      await r.setup();
      expect(await fileOf(), "users was rewritten into a new file").not.toBe(before);
      expect((await kr.query("select 1 from sealed_directory_marker")).rowCount, "the marker is written").toBe(1);
    } finally {
      await kr.end();
    }
  });

  it("a fault after the entry insert leaves an orphan entry, and running setup again removes it and completes with one entry (Cass I6)", async () => {
    const r = await rig();
    await expect(
      r.setup({}, {
        afterEntry: () => {
          throw new Error("injected");
        },
      }),
    ).rejects.toThrow(/injected/);
    const owner = await createKeyringOwner(r.db.cfg);
    try {
      expect(await owner.lookupEntryCount()).toBe(1);
      expect((await r.db.pool.query("select 1 from persons")).rowCount).toBe(0);
      const handle = await r.setup();
      expect(await owner.lookupEntryCount()).toBe(1);
      expect(await owner.floorOf(handle)).toBe(1);
    } finally {
      await owner.close();
    }
  });

  it("refuses a short password, counting code points (15), and a blocklisted one", async () => {
    const r = await rig();
    await expect(r.setup({ password: "short" })).rejects.toBeInstanceOf(SetupRefused);
    await expect(r.setup({ password: "😀".repeat(14) })).rejects.toBeInstanceOf(SetupRefused);
    await expect(r.setup({ password: "a".repeat(14) })).rejects.toBeInstanceOf(SetupRefused);
    await expect(r.setup({ admin: "averylongaccountname", password: "averylongaccountname" })).rejects.toBeInstanceOf(SetupRefused);
    expect(MIN_PASSWORD_LENGTH).toBe(15);
    await r.setup({ password: "😀".repeat(15) });
    expect((await r.db.pool.query("select 1 from users")).rowCount).toBe(1);
  });

  it("refuses a name the creation rule refuses, before anything is written", async () => {
    const r = await rig();
    for (const bad of ["two words", "ａｄｍｉｎ", "a‮b", "x\u0000y"]) await expect(r.setup({ admin: bad })).rejects.toBeInstanceOf(SetupRefused);
    const kr = await keyring(r.db);
    try {
      expect((await kr.query("select 1 from org_keys")).rowCount).toBe(0);
    } finally {
      await kr.end();
    }
  });
});
