// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The cutover, the physical removal and the marker of the one-time directory upgrade (BP-33 Task 12): REQ-CRYPT-129 items 7 to 9 and 11, REQ-CRYPT-128 item 9,
// REQ-CRYPT-120 item 8, section 1.3 items 10 and 11, REQ-AUD-020 and 070. TC-CRYPT-035 (a), (b), (e), (g), (h), TC-CRYPT-033 (i) (marker rights).
import { hash } from "@node-rs/argon2";
import pg from "pg";
import { afterEach, describe, expect, it } from "vitest";
import { surviveLostConnections } from "../../src/db/lost-connection.js";
import { AccountRecordStore } from "../../src/accounts/store.js";
import { openSetupAudit } from "../../src/audit/setup.js";
import { ownerAuditKeys, unlockKeys, type KeyService } from "../../src/crypto/key-service.js";
import { runMigrations } from "../../src/db/migrate.js";
import { provisionAppRole, runtimeConfig } from "../../src/db/roles.js";
import { BuiltinDirectory } from "../../src/directory/builtin.js";
import { createKeyringOwner } from "../../src/keyring/store.js";
import { runCutover } from "../../src/upgrade/cutover.js";
import { checkBeforeMigrations, directoryGate } from "../../src/upgrade/gate.js";
import { rewriteRightsMissing, rewriteStorage } from "../../src/upgrade/physical.js";
import { UpgradeRefusal } from "../../src/upgrade/plan.js";
import { startLegacy2b, type Legacy2b, type LegacyAccount } from "../helpers/legacy-2b.js";

const log = () => undefined;

describe("the cutover, the storage rewrite and the marker", () => {
  let l: Legacy2b | undefined;
  afterEach(async () => {
    await l?.stop();
    l = undefined;
  });

  async function prepare(x: Legacy2b): Promise<KeyService> {
    await checkBeforeMigrations({ cfg: x.cfg, clock: x.clock, log, unlock: () => unlockKeys(x.cfg, x.clock, { log }) });
    await runMigrations(x.cfg);
    await provisionAppRole(x.cfg);
    return unlockKeys(x.cfg, x.clock, { log });
  }
  const count = async (x: Legacy2b, sql: string): Promise<number> => (await x.owner.query(sql)).rows[0].n as number;
  const upgrades = (x: Legacy2b) => count(x, "select count(*)::int as n from audit_records where action = 'deployment.upgrade'");
  const columns = async (x: Legacy2b, table: string): Promise<string[]> =>
    (await x.owner.query("select column_name from information_schema.columns where table_schema = 'public' and table_name = $1", [table])).rows.map((r) => r.column_name as string);
  const marker = async (x: Legacy2b): Promise<boolean> => (await x.ringPool.query("select exists (select 1 from sealed_directory_marker) as p")).rows[0].p as boolean;
  const few: LegacyAccount[] = [
    { name: "ana", password: "one", admin: true },
    { name: "ben", password: "two" },
  ];

  it("one deployment.upgrade record with the upgrade's action ID, the columns gone, the marker written, and the account signs in by its name (TC-CRYPT-035 a)", async () => {
    const real = await hash("a long passphrase for ana");
    l = await startLegacy2b({ accounts: [{ name: "ana", hash: real, admin: true }, { name: "ben", password: "two" }], groups: [{ name: "Finance", members: ["ana"] }] });
    await l.owner.query("insert into account_guard (subject, kind) values ('unknownsubject', 'unknown')");
    const keys = await prepare(l);
    const lines: string[] = [];
    await directoryGate({ cfg: l.cfg, clock: l.clock, log: (m) => lines.push(m), keys });
    // One line when the upgrade starts and one when it ends, with a count and no name (item 22).
    expect(lines.filter((m) => /upgrading the account directory \(2 accounts\)/.test(m))).toHaveLength(1);
    expect(lines.filter((m) => /account directory upgrade is finished/.test(m))).toHaveLength(1);
    expect(lines.join("\n")).not.toMatch(/ana|ben|Finance/);
    expect(await upgrades(l)).toBe(1);
    const rec = (await l.owner.query("select action_id, actor_kind, attrs, counts from audit_records where action = 'deployment.upgrade'")).rows[0];
    const progress = (await l.owner.query("select action_id, step from directory_upgrade")).rows[0];
    expect(rec.action_id).toBe(progress.action_id);
    expect(progress.step).toBe("cut_over");
    expect(rec.actor_kind).toBe("system");
    expect(rec.attrs).toEqual({ step: "seal_builtin_directory" });
    expect(rec.counts).toEqual({ accounts: 2, groups: 1 });
    expect(await columns(l, "users")).not.toContain("username");
    expect(await columns(l, "users")).not.toContain("password_hash");
    expect(await columns(l, "groups")).not.toContain("name");
    expect(await count(l, "select count(*)::int as n from account_guard where kind = 'unknown'")).toBe(0);
    expect(await marker(l)).toBe(true);
    // The account signs in by its name with the same password, through the sealed record and the entry.
    const ring = await createKeyringOwner(l.cfg);
    const accounts = new AccountRecordStore({ pool: l.owner, keys, ring, clock: l.clock, report: async () => undefined });
    const dir = new BuiltinDirectory(l.owner, { keys, ring, accounts });
    expect(await dir.authenticate("ana", "a long passphrase for ana")).toBe(l.handles.get("ana"));
    expect(await dir.authenticate("ana", "wrong")).toBeNull();
    await ring.close();
    // A second start does nothing more.
    await directoryGate({ cfg: l.cfg, clock: l.clock, log, keys });
    expect(await upgrades(l)).toBe(1);
  });

  it("after the upgrade no account name, group name or hash is left in the files of users, groups or the statistics; a negative control finds them before (TC-CRYPT-035 b)", async () => {
    const accounts: LegacyAccount[] = Array.from({ length: 60 }, (_, i) => ({ name: `quokka-person-${String(i).padStart(2, "0")}`, password: `pw-${i}` }));
    l = await startLegacy2b({ accounts, groups: ["Zebra-crossing", "Giraffe-team", "Walrus-club", "Ocelot-board", "Dingo-unit"].map((name) => ({ name })), analyze: true });
    const fileHas = async (rel: string, needle: string): Promise<boolean> => {
      await l!.owner.query("checkpoint");
      const bytes = (await l!.owner.query("select pg_read_binary_file(pg_relation_filepath($1::regclass)) as b", [rel])).rows[0].b as Buffer;
      return bytes.includes(Buffer.from(needle));
    };
    // The negative control: the values are in the files before the upgrade.
    expect(await fileHas("users", "quokka-person-07")).toBe(true);
    expect(await fileHas("users", "h:pw-7")).toBe(true);
    expect(await fileHas("groups", "Zebra-crossing")).toBe(true);
    expect(await fileHas("pg_statistic", "quokka-person-")).toBe(true);
    const keys = await prepare(l);
    const started = Date.now();
    await directoryGate({ cfg: l.cfg, clock: l.clock, log, keys });
    expect(Date.now() - started).toBeLessThan(120_000);
    for (const [rel, needle] of [
      ["users", "quokka-person-07"],
      ["users", "h:pw-7"],
      ["users", "quokka"],
      ["groups", "Zebra-crossing"],
      ["groups", "Giraffe"],
      ["pg_statistic", "quokka-person-"],
      ["pg_statistic", "Zebra"],
    ] as const) {
      expect(await fileHas(rel, needle), `${rel} ${needle}`).toBe(false);
    }
  });

  it("after the upgrade no file of the database, the TOAST table of the statistics included, holds an account name, group name or hash; a negative control finds them before (TC-CRYPT-034 c)", async () => {
    const accounts: LegacyAccount[] = Array.from({ length: 60 }, (_, i) => ({ name: `quokka-person-${String(i).padStart(2, "0")}`, password: `pw-${i}` }));
    l = await startLegacy2b({ accounts, groups: ["Zebra-crossing", "Giraffe-team", "Walrus-club"].map((name) => ({ name })), analyze: true });
    const needles = ["quokka-person-", "Zebra-crossing", "Giraffe-team", "h:pw-"].map((n) => Buffer.from(n));
    /** The relation files of the whole database directory (every relation, fork and segment), not only the ones the upgrade rewrites. */
    const filesHolding = async (): Promise<string[]> => {
      await l!.owner.query("checkpoint");
      const dir = `base/${(await l!.owner.query("select oid::text as o from pg_database where datname = current_database()")).rows[0].o as string}`;
      const names = (await l!.owner.query("select f from pg_ls_dir($1) f", [dir])).rows.map((r) => r.f as string).filter((f) => /^\d+(\.\d+)?$/.test(f));
      const hits: string[] = [];
      for (const f of names) {
        const b = (await l!.owner.query("select pg_read_binary_file($1, 0, 1073741000, true) as b", [`${dir}/${f}`])).rows[0].b as Buffer | null;
        if (b && needles.some((n) => b.includes(n))) hits.push(f);
      }
      return hits;
    };
    const keys = await prepare(l);
    expect((await filesHolding()).length, "the control: the values are in the files before the upgrade").toBeGreaterThan(0);
    await directoryGate({ cfg: l.cfg, clock: l.clock, log, keys });
    expect(await filesHolding()).toEqual([]);
  });

  it("a record changed after the seal phase refuses the cutover and leaves the columns as they were; a fault before the audit append rolls the whole cutover back", async () => {
    l = await startLegacy2b({ accounts: few, groups: [{ name: "Finance" }] });
    const keys = await prepare(l);
    await directoryGate({ cfg: l.cfg, clock: l.clock, log, keys, sealOnly: true });
    const ring = await createKeyringOwner(l.cfg);
    const accounts = new AccountRecordStore({ pool: l.owner, keys, ring, clock: l.clock, report: async () => undefined });
    const auditKeys = await ownerAuditKeys(l.cfg, l.clock, { log });
    const opened = openSetupAudit({ cfg: l.cfg, clock: l.clock, log, pool: l.owner }, auditKeys as NonNullable<typeof auditKeys>);
    const deps = { owner: l.owner, keys, store: accounts, audit: opened.audit, actionId: "act_x", log };
    // A fault between the drop and the append: nothing is dropped and no record is written.
    await expect(runCutover({ ...deps, beforeAppend: () => Promise.reject(new Error("fault")) })).rejects.toThrow("fault");
    expect(await columns(l, "users")).toContain("username");
    expect(await upgrades(l)).toBe(0);
    // A record that no longer matches the plaintext.
    await accounts.changeRecord(l.handles.get("ben") as never, (r) => void (r.name = "someone-else"));
    const err = await runCutover(deps).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(UpgradeRefusal);
    expect((err as Error).message).toContain(l.handles.get("ben") as string);
    expect(await columns(l, "users")).toContain("username");
    expect(await columns(l, "groups")).toContain("name");
    expect(await upgrades(l)).toBe(0);
    await opened.close();
    await ring.close();
  });

  it("the marker is written only after the rewrite; a skipped rewrite leaves no marker and the gate closed; the next start finishes it without a second record (TC-CRYPT-035 h)", async () => {
    l = await startLegacy2b({ accounts: few });
    const keys = await prepare(l);
    const steps: string[] = [];
    const err = await directoryGate({ cfg: l.cfg, clock: l.clock, log, keys, onStep: (s) => steps.push(s), rewriteRun: async () => undefined }).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(UpgradeRefusal);
    expect((err as Error).message).toContain("did not happen");
    expect(steps).toEqual(["cutover", "rewrite"]);
    expect(await marker(l)).toBe(false);
    expect(await upgrades(l)).toBe(1);
    // The next start resumes at the rewrite.
    const resumed: string[] = [];
    await directoryGate({ cfg: l.cfg, clock: l.clock, log, keys, onStep: (s) => resumed.push(s) });
    expect(resumed).toEqual(["rewrite", "marker"]);
    expect(await marker(l)).toBe(true);
    expect(await upgrades(l)).toBe(1);
  });

  it("an owner role that is neither superuser nor database owner nor holds the privileges of pg_checkpoint (a member WITH INHERIT FALSE does not) gets the preflight refusal (TC-CRYPT-035 h)", async () => {
    l = await startLegacy2b({ accounts: few });
    expect(await rewriteRightsMissing(l.owner)).toBeNull();
    await l.owner.query("create role limited_owner login password 'x' bypassrls");
    const limited = new pg.Pool({ connectionString: l.cfg.databaseUrl.replace(/\/\/[^@]*@/, "//limited_owner:x@"), max: 1 });
    surviveLostConnections(limited);
    try {
      expect(await rewriteRightsMissing(limited)).toMatch(/pg_checkpoint/);
      // A member without INHERIT cannot run CHECKPOINT, so the rewrite would fail after it had begun (Rex X3, BP-41).
      await l.owner.query("grant pg_checkpoint to limited_owner with inherit false");
      expect(await rewriteRightsMissing(limited)).toMatch(/pg_checkpoint/);
    } finally {
      await limited.end();
    }
  });

  it("the directory rewrite refuses while a transaction can still see the dropped values, naming it, and once the lock wait times out on a table an open transaction read, naming the table and the session (Cass N2, Sol T2)", async () => {
    l = await startLegacy2b({ accounts: few });
    await prepare(l);
    const holder = new pg.Client({ connectionString: l.cfg.databaseUrl, application_name: "bp41-2c-holder" });
    await holder.connect();
    try {
      await holder.query("begin isolation level repeatable read");
      await holder.query("select 1");
      // The default path of the directory upgrade: the removal point is a transaction ID taken at the start of the rewrite.
      const held = await rewriteStorage({ owner: l.owner, waitMs: 1_500, pollMs: 250 }).catch((e: unknown) => e);
      expect(held).toBeInstanceOf(UpgradeRefusal);
      expect((held as UpgradeRefusal).check).toBe("rewrite_held");
      expect((held as Error).message).toContain("bp41-2c-holder");
      await holder.query("commit");
      await holder.query("begin");
      await holder.query("select count(*) from users");
      const locked = await rewriteStorage({ owner: l.owner, waitMs: 1_500, pollMs: 250, lockTimeoutMs: 500 }).catch((e: unknown) => e);
      expect(locked).toBeInstanceOf(UpgradeRefusal);
      expect((locked as UpgradeRefusal).check).toBe("rewrite_locked");
      expect((locked as Error).message).toContain("public.users");
      expect((locked as Error).message).toContain("bp41-2c-holder");
      await holder.query("commit");
    } finally {
      await holder.end();
    }
  });

  it("the serving role can neither create nor delete the marker (TC-CRYPT-033 i)", async () => {
    l = await startLegacy2b({ accounts: few });
    const keys = await prepare(l);
    await directoryGate({ cfg: l.cfg, clock: l.clock, log, keys });
    const app = new pg.Pool({ connectionString: runtimeConfig(l.cfg).keyringDatabaseUrl, max: 1 });
    surviveLostConnections(app);
    try {
      await expect(app.query("delete from sealed_directory_marker")).rejects.toThrow(/permission denied/);
      await expect(app.query("insert into sealed_directory_marker default values")).rejects.toThrow(/permission denied/);
    } finally {
      await app.end();
    }
    expect(await marker(l)).toBe(true);
  });

  it("plaintext columns put back after the upgrade sign no one in and create nothing: no second record, one alert, the server serves (TC-CRYPT-035 g)", async () => {
    l = await startLegacy2b({ accounts: few });
    const keys = await prepare(l);
    await directoryGate({ cfg: l.cfg, clock: l.clock, log, keys });
    await l.owner.query("alter table users add column username text, add column password_hash text");
    await l.owner.query("update users set username = 'intruder', password_hash = 'h:x'");
    const before = await count(l, "select count(*)::int as n from account_records");
    const res = await directoryGate({ cfg: l.cfg, clock: l.clock, log, keys });
    expect(res.kind).toBe("serve");
    expect(await upgrades(l)).toBe(1);
    expect(await count(l, "select count(*)::int as n from account_records")).toBe(before);
    expect(await count(l, "select count(*)::int as n from integrity_alerts where kind = 'directory_plaintext'")).toBe(1);
    const ring = await createKeyringOwner(l.cfg);
    expect(await ring.findLookupEntry(keys.builtinNameMac("intruder"))).toBeNull();
    await ring.close();
  });

  it("a record row copied before the upgrade and put back after it fails to open (TC-CRYPT-035 e)", async () => {
    l = await startLegacy2b({ accounts: few });
    const ana = l.handles.get("ana") as string;
    const old = (await l.owner.query("select person_key_version, generation, sealed from account_records where person_handle = $1", [ana])).rows[0];
    const keys = await prepare(l);
    await directoryGate({ cfg: l.cfg, clock: l.clock, log, keys });
    await l.owner.query("update account_records set person_key_version = $2, generation = $3, sealed = $4 where person_handle = $1", [ana, old.person_key_version, old.generation, old.sealed]);
    const ring = await createKeyringOwner(l.cfg);
    const accounts = new AccountRecordStore({ pool: l.owner, keys, ring, clock: l.clock, report: async () => undefined });
    expect((await accounts.openRecord(ana as never)).kind).toBe("unreadable");
    await ring.close();
  });
});
