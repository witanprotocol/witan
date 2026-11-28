// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import Fastify from "fastify";
import { OffsetClock } from "../src/clock.js";
import { BuiltinDirectory } from "../src/directory/builtin.js";
import { registerTestSeam, SeamRefused } from "../src/test-seam/index.js";
import { startTestDb, type TestDb } from "./helpers/testdb.js";

describe("test seam", () => {
  let db: TestDb;
  beforeAll(async () => {
    db = await startTestDb();
  });
  afterAll(async () => {
    await db.stop();
  });

  const body = {
    groups: [{ name: "G-fin" }, { name: "G-fin-sub" }],
    users: [
      { username: "alice", password: "alice-test-password", groups: ["G-fin"] },
      { username: "dave", password: "dave-test-password", groups: [], admin: true },
    ],
  };

  function build(env: string | undefined) {
    const app = Fastify();
    const clock = new OffsetClock();
    registerTestSeam(app, { pool: db.pool, clock, env });
    return { app, clock };
  }

  it("refuses to register unless WITAN_ENV=test", () => {
    expect(() => build(undefined)).toThrow(SeamRefused);
    expect(() => build("production")).toThrow(SeamRefused);
  });

  it("seed-directory creates users, groups and the pre-registered client, and replaces earlier state", async () => {
    const { app } = build("test");
    const post = () => app.inject({ method: "POST", url: "/__test/seed-directory", payload: body });
    expect((await post()).statusCode).toBe(204);
    expect((await post()).statusCode).toBe(204);
    const dir = new BuiltinDirectory(db.pool);
    const alice = await dir.authenticate("alice", "alice-test-password");
    expect(alice).not.toBeNull();
    expect(await dir.authenticate("alice", "wrong-password-here")).toBeNull();
    const facts = await dir.facts(alice!);
    expect(facts.groupIds).toHaveLength(1);
    const { rows } = await db.pool.query("select count(*)::int as n from users");
    expect(rows[0].n).toBe(2);
    const c = await db.pool.query("select redirect_uris from oauth_clients where client_id = 'conformance-client'");
    expect(c.rows[0].redirect_uris).toEqual(["http://localhost:8080/cb"]);
  });

  it("seed-directory refuses a group with a parent until nested groups exist, and changes nothing", async () => {
    const { app } = build("test");
    await app.inject({ method: "POST", url: "/__test/seed-directory", payload: body });
    const res = await app.inject({
      method: "POST",
      url: "/__test/seed-directory",
      payload: { ...body, groups: [{ name: "G-fin" }, { name: "G-fin-sub", parent: "G-fin" }] },
    });
    expect(res.statusCode).toBe(400);
    expect(res.json()).toMatchObject({ error: "nested_groups_unsupported" });
    const { rows } = await db.pool.query("select count(*)::int as n from users");
    expect(rows[0].n).toBe(2);
  });

  it("seed-directory rejects a malformed body", async () => {
    const { app } = build("test");
    const res = await app.inject({ method: "POST", url: "/__test/seed-directory", payload: { users: "x" } });
    expect(res.statusCode).toBe(400);
  });

  it("clock moves the shared clock", async () => {
    const { app, clock } = build("test");
    const at = new Date(Date.now() + 3600_000);
    const res = await app.inject({ method: "POST", url: "/__test/clock", payload: { at: at.toISOString() } });
    expect(res.statusCode).toBe(204);
    expect(Math.abs(clock.now().getTime() - at.getTime())).toBeLessThan(2000);
    const bad = await app.inject({ method: "POST", url: "/__test/clock", payload: { at: "yesterday-ish" } });
    expect(bad.statusCode).toBe(400);
  });
});
