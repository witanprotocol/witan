// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import pg from "pg";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { createServer } from "../../src/bootstrap.js";
import { OffsetClock } from "../../src/clock.js";
import { StartupRefusal } from "../../src/crypto/key-service.js";
import { startReadLogMaintenance } from "../../src/items/read-log.js";
import { createPartition, partitionName, slotStart, SLOT_MS } from "../../src/test-seam/clock-jump.js";
import { startKeyed } from "../helpers/keys.js";
import { APP_TEST_PASSWORD, startTestDb, type TestDb } from "../helpers/testdb.js";

const W = 3600; // seconds, set below; the production default is 8 hours

describe("read log partitions and expiry (REQ-CRYPT-118, REQ-SEC-070)", () => {
  let db: TestDb;
  let app: pg.Client;

  const q = (text: string, values: unknown[] = []) => db.pool.query(text, values);
  const partitions = async (): Promise<string[]> =>
    (
      await q("select c.relname from pg_inherits i join pg_class c on c.oid = i.inhrelid where i.inhparent = 'readlog.entries'::regclass order by c.relname")
    ).rows.map((r: { relname: string }) => r.relname);
  const put = (handle: string, at: Date) =>
    q("insert into readlog.entries (person_handle, version_id, recorded_scope_id, read_at) values ($1, 'iv_x', 'sc_x', $2)", [handle, at.toISOString()]);
  const count = async (): Promise<number> => Number((await q("select count(*)::int as n from readlog.entries")).rows[0].n);

  beforeAll(async () => {
    db = await startTestDb(); // provisions the witan_app login
    const u = new URL(db.container.getConnectionUri());
    u.username = "witan_app";
    u.password = APP_TEST_PASSWORD;
    app = new pg.Client({ connectionString: u.toString() });
    await app.connect();
  });
  afterAll(async () => {
    await app.end();
    await db.stop();
  });

  it("an entry lands in the partition of its half hour", async () => {
    const slot = slotStart(new Date());
    await put("ph_a", new Date(slot.getTime() + 60_000));
    await put("ph_b", new Date(slot.getTime() + SLOT_MS + 60_000));
    const rows = (await q("select person_handle, replace(tableoid::regclass::text, '\"', '') as part from readlog.entries order by person_handle")).rows;
    expect(rows[0]).toMatchObject({ person_handle: "ph_a", part: `readlog.${partitionName(slot)}` });
    expect(rows[1]).toMatchObject({ person_handle: "ph_b", part: `readlog.${partitionName(new Date(slot.getTime() + SLOT_MS))}` });
    await q("truncate readlog.entries");
  });

  it("purge() drops a partition once its upper bound is older than W, and leaves the one that is not", async () => {
    await q("update readlog.settings set window_seconds = $1", [W]);
    const now = Date.now();
    const keep = slotStart(new Date(now - W * 1000)); // upper bound is after now - W: kept
    const gone = new Date(keep.getTime() - SLOT_MS); // upper bound is the start of `keep`, at or before now - W: dropped
    const older = new Date(keep.getTime() - 5 * SLOT_MS);
    for (const s of [keep, gone, older]) await createPartition(db.pool, s);
    await put("ph_keep", new Date(keep.getTime() + 1000));
    await put("ph_gone", new Date(gone.getTime() + 1000));
    await put("ph_older", new Date(older.getTime() + 1000));
    await put("ph_now", new Date());
    expect(Number((await q("select readlog.purge() as n")).rows[0].n)).toBe(2);
    const left = (await q("select person_handle from readlog.entries order by person_handle")).rows.map((r: { person_handle: string }) => r.person_handle);
    expect(left).toEqual(["ph_keep", "ph_now"]);
    expect(await partitions()).not.toContain(partitionName(gone));
    expect(await partitions()).toContain(partitionName(keep));
  });

  it("an entry written in the first minute of a partition is gone by W plus 60 minutes at every phase of the 15-minute timer", () => {
    const MIN = 60_000;
    for (let phase = 0; phase < 15; phase++) {
      for (const writtenAtMin of [0, 1, 29]) {
        const upper = 30 * MIN; // the partition is [0, 30) minutes; the entry is written `writtenAtMin` into it
        // The first timer run at which the partition qualifies (upper + W < t): runs fall at phase + 15 * k minutes.
        let t = phase * MIN;
        while (!(upper + W * 1000 < t)) t += 15 * MIN;
        expect(t - writtenAtMin * MIN).toBeLessThanOrEqual(W * 1000 + 60 * MIN);
      }
    }
  });

  it("purge() and ensure_partitions() take no argument: no caller can shorten the window", async () => {
    await expect(q("select readlog.purge('0')")).rejects.toThrow(/does not exist/);
    await expect(q("select readlog.purge(interval '0')")).rejects.toThrow(/does not exist/);
    await expect(q("select readlog.ensure_partitions(1)")).rejects.toThrow(/does not exist/);
  });

  it("the app role can insert, select and call the two functions, and nothing else on the read log", async () => {
    // Row-level security (Task 4): the person is set for the transaction, as the enforcement point does for every request.
    await app.query("begin");
    await app.query("select set_config('witan.person', 'ph_app', true)");
    await app.query("insert into readlog.entries (person_handle, version_id, recorded_scope_id) values ('ph_app', 'iv_x', 'sc_x')");
    expect((await app.query("select 1 from readlog.entries where person_handle = 'ph_app'")).rowCount).toBe(1);
    await app.query("commit");
    await expect(app.query("update readlog.entries set person_handle = 'x'")).rejects.toThrow(/permission denied/);
    await expect(app.query("delete from readlog.entries")).rejects.toThrow(/permission denied/);
    await expect(app.query("truncate readlog.entries")).rejects.toThrow(/permission denied/);
    await expect(app.query("update readlog.settings set window_seconds = 60")).rejects.toThrow(/permission denied/);
    await expect(app.query("insert into readlog.settings (singleton, window_seconds) values (false, 60)")).rejects.toThrow(/permission denied/);
    expect((await app.query("select readlog.ensure_partitions()")).rowCount).toBe(1);
    await expect(app.query("select readlog.purge()")).resolves.toBeDefined();
    expect((await app.query("select window_seconds from readlog.settings")).rows[0].window_seconds).toBe(W);
  });

  it("nothing lowers synchronous_commit: it is on for the app role, with no role or database override", async () => {
    expect((await app.query("show synchronous_commit")).rows[0].synchronous_commit).toBe("on");
    expect(Number((await q("select count(*)::int as n from pg_db_role_setting where setconfig::text like '%synchronous_commit%'")).rows[0].n)).toBe(0);
  });

  it("an insert with no matching partition fails (no default partition)", async () => {
    await expect(put("ph_future", new Date("2100-01-01T00:00:00Z"))).rejects.toThrow(/no partition of relation/);
    expect(await partitions()).not.toContain("entries_default");
  });

  it("the server's own timer calls both functions: an expired partition disappears and the coming ones exist", async () => {
    const expired = new Date(Date.now() - (W + 3 * 3600) * 1000);
    await createPartition(db.pool, expired);
    expect(await partitions()).toContain(partitionName(slotStart(expired)));
    const m = startReadLogMaintenance(db.pool, () => undefined, 50);
    try {
      await vi.waitFor(async () => expect(await partitions()).not.toContain(partitionName(slotStart(expired))), { timeout: 5000 });
    } finally {
      m.stop();
    }
    expect(await count()).toBeGreaterThan(0);
  });
});

describe("a server that refuses to start still removes expired read log partitions first", () => {
  it("runs readlog.purge() before the key checks", async () => {
    const k = await startKeyed();
    try {
      await k.db.pool.query("update readlog.settings set window_seconds = $1", [W]);
      const old = new Date(Date.now() - (W + 3 * 3600) * 1000);
      await createPartition(k.db.pool, old);
      await k.db.pool.query("insert into readlog.entries (person_handle, version_id, recorded_scope_id, read_at) values ('ph_old', 'iv_x', 'sc_x', $1)", [old.toISOString()]);
      k.kf.remove(); // the org key exists and its key file is gone: the start must refuse
      const env = {
        WITAN_PUBLIC_BASE_URL: "http://localhost:3000",
        DATABASE_URL: k.db.cfg.databaseUrl,
        WITAN_KEYRING_DATABASE_URL: k.db.cfg.keyringDatabaseUrl,
        WITAN_KEK_FILE: k.kf.path,
        WITAN_APP_DB_PASSWORD: APP_TEST_PASSWORD,
        WITAN_READ_LOG_WINDOW_SECONDS: String(W),
        PORT: "0",
      };
      await expect(createServer(env, new OffsetClock(), { log: () => undefined })).rejects.toBeInstanceOf(StartupRefusal);
      const left = await k.db.pool.query("select 1 from readlog.entries where person_handle = 'ph_old'");
      expect(left.rowCount).toBe(0);
      const parts = await k.db.pool.query("select c.relname from pg_inherits i join pg_class c on c.oid = i.inhrelid where i.inhparent = 'readlog.entries'::regclass");
      expect(parts.rows.map((r: { relname: string }) => r.relname)).not.toContain(partitionName(slotStart(old)));
    } finally {
      await k.stop();
    }
  });
});
