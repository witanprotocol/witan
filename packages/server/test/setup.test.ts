// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { MIN_PASSWORD_LENGTH, runSetup, SetupRefused } from "../src/cli/setup.js";
import { BuiltinDirectory } from "../src/directory/builtin.js";
import { startTestDb, type TestDb } from "./helpers/testdb.js";

describe("first-run setup", () => {
  let db: TestDb;
  beforeAll(async () => {
    db = await startTestDb();
  });
  afterAll(async () => {
    await db.stop();
  });
  beforeEach(async () => {
    await db.pool.query("truncate users, persons cascade");
  });

  it("creates the first admin who can then authenticate", async () => {
    const handle = await runSetup(db.pool, { admin: "ana", password: "a long enough passphrase" });
    const dir = new BuiltinDirectory(db.pool);
    expect(await dir.authenticate("ana", "a long enough passphrase")).toBe(handle);
    const { rows } = await db.pool.query<{ is_admin: boolean }>("select is_admin from users");
    expect(rows[0]?.is_admin).toBe(true);
  });

  it("setup refuses when a user exists", async () => {
    await runSetup(db.pool, { admin: "ana", password: "a long enough passphrase" });
    await expect(
      runSetup(db.pool, { admin: "eve", password: "another long passphrase" }),
    ).rejects.toBeInstanceOf(SetupRefused);
    const { rowCount } = await db.pool.query("select 1 from users");
    expect(rowCount).toBe(1);
  });

  it("two concurrent setups create exactly one admin", async () => {
    const results = await Promise.allSettled([
      runSetup(db.pool, { admin: "a", password: "a long enough passphrase" }),
      runSetup(db.pool, { admin: "b", password: "a long enough passphrase" }),
    ]);
    expect(results.filter((r) => r.status === "fulfilled")).toHaveLength(1);
  });

  it("refuses a short password", async () => {
    await expect(runSetup(db.pool, { admin: "ana", password: "short" })).rejects.toBeInstanceOf(SetupRefused);
  });

  it("counts the minimum length in Unicode code points, not UTF-16 units (15)", async () => {
    // 14 emoji are 14 code points but 28 UTF-16 units: refused.
    await expect(runSetup(db.pool, { admin: "ana", password: "😀".repeat(14) })).rejects.toBeInstanceOf(SetupRefused);
    await expect(runSetup(db.pool, { admin: "ana", password: "a".repeat(14) })).rejects.toBeInstanceOf(SetupRefused);
    expect(MIN_PASSWORD_LENGTH).toBe(15);
    await runSetup(db.pool, { admin: "ana", password: "😀".repeat(15) });
    const { rowCount } = await db.pool.query("select 1 from users");
    expect(rowCount).toBe(1);
  });
});
