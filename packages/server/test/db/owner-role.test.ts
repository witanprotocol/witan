// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { finishSetup } from "../../src/audit/setup.js";
import { runRestoreCli } from "../../src/cli/restore.js";
import { runSetup } from "../../src/cli/setup.js";
import { loadConfig, type Config } from "../../src/config.js";
import { StartupRefusal } from "../../src/crypto/key-service.js";
import { ownerUrls, refuseOrdinaryOwner } from "../../src/db/owner-role.js";
import { ManualClock } from "../helpers/keys.js";
import { startTestDb, type TestDb } from "../helpers/testdb.js";

// Fix round 3 (Kai R2-2): the whole-store checks of setup, finish-setup and restore need an owner that row-level security does not filter, so each
// command refuses an ordinary owner role before it reads or writes anything, as the server does at start.
describe("the owner role check of the commands", () => {
  let db: TestDb;
  let plain: Config;

  beforeAll(async () => {
    db = await startTestDb();
    await db.pool.query("create role plain_owner login password 'plain-pw' nosuperuser nobypassrls");
    const as = (uri: string): string => {
      const u = new URL(uri);
      u.username = "plain_owner";
      u.password = "plain-pw";
      return u.toString();
    };
    plain = loadConfig({
      WITAN_PUBLIC_BASE_URL: "http://localhost:3000",
      DATABASE_URL: as(db.cfg.databaseUrl),
      WITAN_KEYRING_DATABASE_URL: as(db.cfg.keyringDatabaseUrl),
      WITAN_APP_DB_PASSWORD: "app-pw-123456",
    });
  }, 120_000);
  afterAll(async () => {
    await db.stop();
  });

  it("a superuser passes, an ordinary role is refused", async () => {
    await expect(refuseOrdinaryOwner(ownerUrls(db.cfg))).resolves.toBeUndefined();
    await expect(refuseOrdinaryOwner(ownerUrls(plain))).rejects.toBeInstanceOf(StartupRefusal);
  });

  it("finish-setup refuses before it reads the store", async () => {
    const clock = new ManualClock();
    await expect(finishSetup({ cfg: plain, clock, log: () => undefined, pool: db.pool })).rejects.toBeInstanceOf(StartupRefusal);
  });

  it("first-run setup refuses before it writes anything", async () => {
    const clock = new ManualClock();
    await expect(runSetup(db.pool, { admin: "admin", password: "a-long-enough-password" }, { cfg: plain, clock, log: () => undefined })).rejects.toBeInstanceOf(StartupRefusal);
    expect((await db.pool.query("select count(*)::int as n from users")).rows[0]).toEqual({ n: 0 });
  });

  it("restore refuses before it takes the lock", async () => {
    const errs: string[] = [];
    const code = await runRestoreCli(["--backup-time", "2026-12-03T09:00:00Z", "--keep-keyring"], { cfg: plain, clock: new ManualClock(), out: () => undefined, err: (m) => errs.push(m) });
    expect(code).not.toBe(0);
    expect(errs.join("\n")).toMatch(/neither SUPERUSER nor BYPASSRLS/);
  });
});
