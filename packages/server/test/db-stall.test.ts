// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { createPool } from "../src/db/pool.js";
import { buildApp, isDbUnavailable } from "../src/http/app.js";
import { startTestDb, type TestDb } from "./helpers/testdb.js";

describe("item 7: stalled database queries", () => {
  let t: TestDb;
  beforeAll(async () => {
    t = await startTestDb();
  });
  afterAll(async () => {
    await t.stop();
  });

  it("a stalled query is cut off client-side and its connection is discarded", async () => {
    // Server-side timeout is far away, so only the client-side deadline can end this query.
    const pool = createPool(t.cfg, { queryTimeoutMs: 300, statementTimeoutMs: 60_000 });
    try {
      const started = Date.now();
      const err = await pool.query("select pg_sleep(30)").then(
        () => undefined,
        (e: unknown) => e,
      );
      expect(err).toBeDefined();
      expect(Date.now() - started).toBeLessThan(5000);
      expect(isDbUnavailable(err)).toBe(true);
      expect(pool.totalCount).toBe(0); // the stalled connection was destroyed, not returned to the pool
    } finally {
      await pool.end().catch(() => undefined);
    }
  });

  it("the HTTP layer answers 503, not 500, for a stalled query", async () => {
    const pool = createPool(t.cfg, { queryTimeoutMs: 300, statementTimeoutMs: 60_000 });
    try {
      const app = buildApp({ cfg: t.cfg, pool });
      app.get("/__stall", async () => (await pool.query("select pg_sleep(30)")).rows);
      const res = await app.inject({ method: "GET", url: "/__stall" });
      expect(res.statusCode).toBe(503);
      expect(res.json()).toEqual({ error: "unavailable" });
    } finally {
      await pool.end().catch(() => undefined);
    }
  });

  it("server-side statement timeout (57014) maps to 503", () => {
    expect(isDbUnavailable({ code: "57014", message: "canceling statement due to statement timeout" })).toBe(true);
  });
});
