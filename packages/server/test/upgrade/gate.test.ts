// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The start gate around the upgrade (BP-33 Task 11): local operator commands before the sealed directory marker, a store with plaintext columns and no org key,
// and a store that needs no upgrade. REQ-CRYPT-129 item 1, REQ-CRYPT-120 item 4, Cass I5.
import pg from "pg";
import { afterEach, describe, expect, it, vi } from "vitest";
import { runReenable } from "../../src/cli/reenable.js";
import { StartupRefusal, unlockKeys } from "../../src/crypto/key-service.js";
import { runMigrations } from "../../src/db/migrate.js";
import { provisionAppRole } from "../../src/db/roles.js";
import { checkBeforeMigrations, directoryGate } from "../../src/upgrade/gate.js";
import { UpgradeRefusal } from "../../src/upgrade/plan.js";
import { startLegacy2b, type Legacy2b } from "../helpers/legacy-2b.js";

describe("the directory gate", () => {
  let l: Legacy2b | undefined;
  afterEach(async () => {
    await l?.stop();
    l = undefined;
  });
  const log = () => undefined;

  it("`witan reenable` before the marker refuses and writes nothing, and says to start the server once (Cass I5)", async () => {
    l = await startLegacy2b({ accounts: [{ name: "ana", password: "a passphrase", admin: true }] });
    await runMigrations(l.cfg);
    await provisionAppRole(l.cfg);
    await l.owner.query("insert into account_guard (subject, kind, pw_disabled) values ($1, 'person', true) on conflict (subject) do update set pw_disabled = true", [l.handles.get("ana")]).catch(() => undefined);
    const before = await l.dump();
    const err: string[] = [];
    const code = await runReenable(["--user", "ana"], { cfg: l.cfg, clock: l.clock, out: () => undefined, err: (m) => err.push(m) });
    expect(code).not.toBe(0);
    expect(err.join("\n")).toMatch(/start the server once/);
    expect(await l.dump()).toBe(before);
  });

  it("a store with plaintext columns and no org key is refused with the restore message (REQ-CRYPT-120 item 4)", async () => {
    l = await startLegacy2b({ accounts: [{ name: "ana", password: "a passphrase" }] });
    await l.ringPool.query("truncate org_keys cascade");
    const x = l;
    const refused = await checkBeforeMigrations({ cfg: x.cfg, clock: x.clock, log, unlock: () => unlockKeys(x.cfg, x.clock, { log }) }).catch((e: unknown) => e);
    expect(refused).toBeInstanceOf(StartupRefusal);
    expect((refused as Error).message).toMatch(/witan restore/);
    // Only the content-free integrity alert of a lost keyring is written; the plaintext and the schema are as they were.
    expect((await l.owner.query("select count(*)::int as n from users where username = 'ana'")).rows[0].n).toBe(1);
    expect((await l.owner.query("select to_regclass('public.directory_upgrade') as t")).rows[0].t).toBeNull();
  });

  it("a store with an org key, no marker and no plaintext column reaches the marker without sealing anything (REQ-CRYPT-129 item 1)", async () => {
    l = await startLegacy2b({ accounts: [] });
    await runMigrations(l.cfg); // the migrations drop the columns of an empty store
    const keys = await unlockKeys(l.cfg, l.clock, { log });
    const steps: string[] = [];
    await checkBeforeMigrations({ cfg: l.cfg, clock: l.clock, log, unlock: async () => keys });
    const res = await directoryGate({ cfg: l.cfg, clock: l.clock, log, keys, onStep: (s) => steps.push(s) });
    expect(res.sealed).toBeUndefined();
    expect(steps).toEqual(["rewrite", "marker"]);
    expect((await l.ringPool.query("select exists (select 1 from sealed_directory_marker) as p")).rows[0].p).toBe(true);
    expect((await l.owner.query("select count(*)::int as n from audit_records where action = 'deployment.upgrade'")).rows[0].n).toBe(0);
    expect((await l.owner.query("select count(*)::int as n from directory_upgrade")).rows[0].n).toBe(0);
  });

  it("with the marker present, plaintext columns put back are not read: only column metadata is queried, and the gate serves (REQ-CRYPT-129 item 9, Rex R3)", async () => {
    l = await startLegacy2b({ accounts: [{ name: "ana", password: "a passphrase" }] });
    await runMigrations(l.cfg); // the keyring's tables; the plaintext columns of a store with accounts stay
    await l.ringPool.query("insert into sealed_directory_marker default values on conflict do nothing");
    const x = l;
    expect((await x.owner.query("select 1 from information_schema.columns where table_name = 'users' and column_name = 'username'")).rowCount, "the plaintext column is there").toBe(1);
    const keys = await unlockKeys(x.cfg, x.clock, { log });
    const seen: string[] = [];
    const original = pg.Client.prototype.query;
    const spy = vi.spyOn(pg.Client.prototype, "query").mockImplementation(function (this: pg.Client, ...args: unknown[]) {
      const first = args[0] as string | { text?: string };
      seen.push((typeof first === "string" ? first : (first.text ?? "")).replace(/\s+/g, " "));
      return (original as (...a: unknown[]) => unknown).apply(this, args);
    } as never);
    try {
      await checkBeforeMigrations({ cfg: x.cfg, clock: x.clock, log, unlock: async () => keys });
      const res = await directoryGate({ cfg: x.cfg, clock: x.clock, log, keys });
      expect(res.kind).toBe("serve");
    } finally {
      spy.mockRestore();
    }
    expect(seen.filter((q) => /u\.username|u\.password_hash|select id, name from groups/.test(q))).toEqual([]);
    expect(seen.some((q) => /information_schema\.columns/.test(q)), "the columns are looked up").toBe(true);
  });

  it("with no marker, plaintext columns and keys that are not ready, the gate refuses instead of serving (REQ-CRYPT-129 item 1, Cass N-F1)", async () => {
    l = await startLegacy2b({ accounts: [{ name: "ana", password: "a passphrase" }] });
    const x = l;
    const keys = await unlockKeys(x.cfg, x.clock, { log });
    const notReady = Object.create(keys) as typeof keys;
    notReady.serving = () => false;
    const err = await directoryGate({ cfg: x.cfg, clock: x.clock, log, keys: notReady }).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(UpgradeRefusal);
    expect((await x.owner.query("select count(*)::int as n from users where username = 'ana'")).rows[0].n).toBe(1);
  });
});
