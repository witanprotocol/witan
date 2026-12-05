// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import pg from "pg";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { SERVING_LOCK, startServingLock, takeRestoreLock } from "../../src/audit/serving-lock.js";
import { runtimeConfig } from "../../src/db/roles.js";
import { startKeyed, type Keyed } from "../helpers/keys.js";

describe("the serving lock (BP-27 call 26, fix round 1 item 3)", () => {
  let k: Keyed;
  beforeAll(async () => {
    k = await startKeyed();
  });
  afterAll(async () => {
    await k.stop();
  });

  const url = () => runtimeConfig(k.db.cfg).databaseUrl;
  const sharedHolders = async () =>
    Number((await k.db.pool.query("select count(*) as n from pg_locks where locktype = 'advisory' and mode = 'ShareLock' and objid = $1 and granted", [SERVING_LOCK])).rows[0].n);

  it("a server holds one shared lock for its life, and it is the serving role that holds it", async () => {
    const s = await startServingLock({ connectionString: url(), log: () => undefined });
    expect(await sharedHolders()).toBe(1);
    const who = await k.db.pool.query("select a.usename from pg_locks l join pg_stat_activity a on a.pid = l.pid where l.locktype = 'advisory' and l.objid = $1", [SERVING_LOCK]);
    expect(who.rows.map((r) => r.usename)).toEqual(["witan_app"]);
    await s.close();
    expect(await sharedHolders()).toBe(0);
  });

  it("an idle running server (no request, nothing else connected) makes the restore lock unavailable, with no session count involved", async () => {
    const s = await startServingLock({ connectionString: url(), log: () => undefined });
    expect(await takeRestoreLock(k.db.cfg.databaseUrl)).toBeNull();
    await s.close();
    const lock = await takeRestoreLock(k.db.cfg.databaseUrl);
    expect(lock).not.toBeNull();
    // Held for the restore's whole run: a server that starts meanwhile holds nothing it can serve on, and a second restore is refused too.
    expect(await takeRestoreLock(k.db.cfg.databaseUrl)).toBeNull();
    await lock?.release();
    const third = await takeRestoreLock(k.db.cfg.databaseUrl);
    expect(third).not.toBeNull();
    await third?.release();
  });

  it("a server whose connection is cut takes the lock again", async () => {
    const s = await startServingLock({ connectionString: url(), log: () => undefined, retryMs: 50 });
    await k.db.pool.query("select pg_terminate_backend(pid) from pg_locks where locktype = 'advisory' and objid = $1 and mode = 'ShareLock'", [SERVING_LOCK]);
    for (let i = 0; i < 100 && (await sharedHolders()) === 0; i++) await new Promise((r) => setTimeout(r, 50));
    expect(await sharedHolders()).toBe(1);
    await s.close();
  });

  it("the restore lock is a session lock on its own connection: it ends with that connection", async () => {
    const lock = await takeRestoreLock(k.db.cfg.databaseUrl);
    expect(lock).not.toBeNull();
    await k.db.pool.query("select pg_terminate_backend(pid) from pg_locks where locktype = 'advisory' and objid = $1 and mode = 'ExclusiveLock'", [SERVING_LOCK]);
    await new Promise((r) => setTimeout(r, 200));
    const c = new pg.Client({ connectionString: k.db.cfg.databaseUrl });
    await c.connect();
    expect((await c.query("select pg_try_advisory_lock($1) as ok", [SERVING_LOCK])).rows[0].ok).toBe(true);
    await c.end();
  });
});
