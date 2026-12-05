// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import pg from "pg";
import { describe, expect, it } from "vitest";
import { AuditCliUsage, parseAuditArgs, runAuditCli } from "../../src/cli/audit.js";
import { runSetup } from "../../src/cli/setup.js";
import { createKeyringOwner } from "../../src/keyring/store.js";
import { makeKeyFile, ManualClock } from "../helpers/keys.js";
import { startTestDb } from "../helpers/testdb.js";

describe("witan audit (the command group)", () => {
  it("accepts only finish-setup and refuses unknown commands, options and stray arguments", () => {
    expect(parseAuditArgs(["finish-setup"])).toEqual({ name: "finish-setup" });
    for (const bad of [[], ["init"], ["finish-setup", "--reason", "x"], ["finish-setup", "extra"], ["--help"], ["verify", "--reason"]]) {
      expect(() => parseAuditArgs(bad)).toThrow(AuditCliUsage);
    }
  });

  it("exits 64 on a usage error, 1 with the failed condition when it refuses, and prints nothing else", async () => {
    const kf = makeKeyFile();
    const db = await startTestDb({ WITAN_KEK_FILE: kf.path });
    const clock = new ManualClock();
    const out: string[] = [];
    const err: string[] = [];
    const deps = { cfg: db.cfg, clock, out: (m: string) => out.push(m), err: (m: string) => err.push(m) };
    try {
      expect(await runAuditCli(["init"], deps)).toBe(64);
      expect(await runAuditCli(["finish-setup"], deps)).toBe(1); // no org key yet
      expect(err.join("\n")).toMatch(/finish-setup refused: the keyring holds no org key$/);
      await runSetup(db.pool, { admin: "admin", password: "correct horse battery" }, { cfg: db.cfg, clock, log: () => undefined });
      err.length = 0;
      expect(await runAuditCli(["finish-setup"], deps)).toBe(1); // already complete
      expect(err.join("\n")).toMatch(/chain floor already exists/);
      const owner = await createKeyringOwner(db.cfg);
      expect((await owner.auditFloor())?.seq).toBe(2); // audit.start, then the first admin's account.create
      await owner.close();
      expect(out).toEqual([]);
    } finally {
      await db.stop();
      kf.cleanup();
    }
  });

  it("verify, head and export read as the owner: they work with the serving role's login revoked, before any server has started (final set item 2)", async () => {
    const kf = makeKeyFile();
    const db = await startTestDb({ WITAN_KEK_FILE: kf.path });
    const clock = new ManualClock();
    const out: string[] = [];
    const err: string[] = [];
    const deps = { cfg: db.cfg, clock, out: (m: string) => out.push(m), err: (m: string) => err.push(m) };
    try {
      await runSetup(db.pool, { admin: "admin", password: "correct horse battery" }, { cfg: db.cfg, clock, log: () => undefined });
      await db.pool.query("alter role witan_app nologin password null"); // revoked, as during an incident
      out.length = 0;
      expect(await runAuditCli(["verify", "--json"], deps), err.join("\n")).toBe(0);
      expect(JSON.parse(out.at(-1) ?? "{}")).toMatchObject({ result: "intact" });
      out.length = 0;
      expect(await runAuditCli(["head", "--json"], deps), err.join("\n")).toBe(0);
      out.length = 0;
      expect(await runAuditCli(["export"], deps), err.join("\n")).toBe(0);
      expect(out.filter((l) => l.startsWith("{")).length).toBeGreaterThanOrEqual(2);
    } finally {
      await db.stop();
      kf.cleanup();
    }
  });

  it("on a volume with an org key but no audit key epoch (a deployment of an earlier build), every command names witan restore and uses the documented exit codes (Quinn O1)", async () => {
    const kf = makeKeyFile();
    const db = await startTestDb({ WITAN_KEK_FILE: kf.path });
    const clock = new ManualClock();
    const out: string[] = [];
    const err: string[] = [];
    const deps = { cfg: db.cfg, clock, out: (m: string) => out.push(m), err: (m: string) => err.push(m) };
    try {
      await runSetup(db.pool, { admin: "admin", password: "correct horse battery" }, { cfg: db.cfg, clock, log: () => undefined });
      const ring = new pg.Client({ connectionString: db.cfg.keyringDatabaseUrl });
      await ring.connect();
      await ring.query("delete from audit_epochs");
      await ring.end();
      for (const cmd of [["verify"], ["head"], ["export"]]) {
        out.length = 0;
        err.length = 0;
        expect(await runAuditCli(cmd, deps), cmd.join(" ")).toBe(3); // verification could not run
        expect(err.join("\n"), cmd.join(" ")).toMatch(/witan restore/);
      }
      err.length = 0;
      expect(await runAuditCli(["finish-setup"], deps)).toBe(1);
      expect(err.join("\n")).toMatch(/witan restore/);
      await expect(runSetup(db.pool, { admin: "second", password: "correct horse battery" }, { cfg: db.cfg, clock, log: () => undefined })).rejects.toThrow(/witan restore/);
    } finally {
      await db.stop();
      kf.cleanup();
    }
  });
});
