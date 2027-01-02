// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import pg from "pg";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { surviveLostConnections } from "../../src/db/lost-connection.js";
import { createServer } from "../../src/bootstrap.js";
import { OffsetClock } from "../../src/clock.js";
import { readLogStartup } from "../../src/items/read-log.js";
import { guardedSweep } from "../../src/items/wrap-sweep.js";
import { makeWorld, type World } from "../helpers/authz.js";
import { seedVersion } from "../helpers/items.js";
import { startKeyed, type Keyed } from "../helpers/keys.js";
import { APP_TEST_PASSWORD } from "../helpers/testdb.js";

// Final review round 1 (Sol-3, Cora's addition, Kai and Cass on REQ-CRYPT-032 item 4): the stale-wrap sweep runs only while no write pause is in force,
// and at startup its first pass comes after the read log checks of REQ-SEC-071 item 4, so a pause that this very start begins is already in force.
describe("the stale-wrap sweep and the write pause", () => {
  it("a pass is skipped, and says so, while writes are paused", async () => {
    const log: string[] = [];
    let queried = false;
    const n = await guardedSweep({
      ring: { wrapsOlderThan: async () => ((queried = true), []), wrapsOf: async () => [], deleteStaleWraps: async () => 0, removeErasedWraps: async () => ((queried = true), 0) },
      db: { query: async () => ({ rows: [{ org_id: "org_1" }] }) },
      keys: { serving: () => true, currentOrgId: "org_1" },
      writesPaused: async () => true,
      log: (m) => log.push(m),
    });
    expect(n).toBe(0);
    expect(queried).toBe(false);
    expect(log.join("\n")).toMatch(/skipped .*writes are paused/);
  });

  describe("the first pass at startup", () => {
    let k: Keyed;
    let w: World;
    let kr: pg.Pool;
    beforeAll(async () => {
      k = await startKeyed();
      w = await makeWorld(k.db.pool);
      kr = new pg.Pool({ connectionString: k.db.cfg.keyringDatabaseUrl, max: 2 });
      surviveLostConnections(kr);
    });
    afterAll(async () => {
      await kr.end().catch(() => undefined);
      await k.stop();
    });

    it("an item row deleted and the read log store removed while stopped: the start begins a pause and the first pass removes no wrap", async () => {
      // A server that has run before: both read log markers exist and are equal.
      await readLogStartup(k.db.cfg, k.clock, () => undefined);
      const env = { keys: k.keys, ring: k.ring, pool: k.db.pool };
      const seed = () => seedVersion(env, { orgId: w.orgId, scopeId: w.scopes.priv.alice, scopeKind: "private", status: "private", writer: w.alice });
      const kept = await seed();
      const lost = await seed();
      await kr.query("update item_data_keys set created_at = now() - interval '1 hour'");
      const wraps = async () => Number((await kr.query<{ n: string }>("select count(*) as n from item_data_keys where dek_id = any ($1::text[])", [[kept.dekId, lost.dekId]])).rows[0]?.n);
      expect(await wraps()).toBe(2);
      // While the server was stopped: a version's row is gone (its wrap now matches no row), and the read log store is gone.
      await k.db.pool.query("delete from item_versions where id = $1", [lost.id]);
      await k.db.pool.query("drop schema readlog cascade");

      const logs: string[] = [];
      const srv = await createServer(
        { WITAN_PUBLIC_BASE_URL: "http://localhost:3000", DATABASE_URL: k.db.cfg.databaseUrl, WITAN_KEYRING_DATABASE_URL: k.db.cfg.keyringDatabaseUrl, WITAN_KEK_FILE: k.kf.path, WITAN_APP_DB_PASSWORD: APP_TEST_PASSWORD, PORT: "0" },
        new OffsetClock(),
        { log: (m) => logs.push(m) },
      );
      try {
        expect((await k.db.pool.query("select resume_at from read_log_state")).rows[0]?.resume_at).not.toBeNull();
        expect(logs.join("\n")).toMatch(/stale wrap sweep was skipped .*writes are paused/);
        expect(await wraps()).toBe(2);
      } finally {
        await srv.app.close();
      }
    });
  });
});
