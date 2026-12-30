// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { randomBytes } from "node:crypto";
import Fastify from "fastify";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { createSessions } from "../../src/auth/sessions.js";
import { OffsetClock } from "../../src/clock.js";
import type { KeyService } from "../../src/crypto/key-service.js";
import { createKeyringStore, type KeyringStore } from "../../src/keyring/store.js";
import { registerTestSeam } from "../../src/test-seam/index.js";
import { memorySigner } from "../helpers/signer.js";
import { startTestDb, type TestDb } from "../helpers/testdb.js";

const W = 3600;
const HOUR = 3600_000;

// The seam's forward clock jump (Task 3, Cora's call on C12 option b): the database clock stays the only clock for the read log, so a jump
// re-times entries by whole partitions. TC-CRYPT-017's physical-copy search must then find nothing.
describe("test seam clock jump and the read log", () => {
  let db: TestDb;
  let ring: KeyringStore;
  let clock: OffsetClock;
  let tick: ReturnType<typeof vi.fn>;
  let app: ReturnType<typeof Fastify>;

  const q = (text: string, values: unknown[] = []) => db.pool.query(text, values);
  const setClock = (at: Date) => app.inject({ method: "POST", url: "/__test/clock", remoteAddress: "127.0.0.1", payload: { at: at.toISOString() } });
  const entries = async () => (await q("select person_handle, version_id, read_at, kind from readlog.entries order by read_at")).rows as { person_handle: string; version_id: string; read_at: Date; kind: string }[];
  const newHandle = () => `ph_${randomBytes(12).toString("hex")}`;
  /** `pg_basebackup` without WAL (REQ-CRYPT-118 item 2), searched for the text; resolves true when found. */
  async function physicalCopyHolds(needle: string): Promise<boolean> {
    const run = await db.container.exec([
      "sh", "-c",
      `rm -rf /tmp/bb && PGPASSWORD=test pg_basebackup -U test -D /tmp/bb -X none -c fast >/dev/null 2>&1 && (grep -rla -e '${needle}' /tmp/bb | head -1)`,
    ]);
    if (run.exitCode !== 0 && run.output.trim() !== "") throw new Error("pg_basebackup failed");
    return run.output.trim() !== "";
  }

  beforeAll(async () => {
    db = await startTestDb();
    ring = createKeyringStore(db.cfg);
    clock = new OffsetClock();
    tick = vi.fn(async () => undefined);
    app = Fastify();
    registerTestSeam(app, {
      pool: db.pool,
      clock,
      env: "test",
      sessions: createSessions(db.pool, clock),
      signer: await memorySigner(),
      ring,
      keys: { tick } as unknown as KeyService,
    });
    await q("update read_log_state set window_seconds = $1", [W]);
  });
  afterAll(async () => {
    await ring.close();
    await db.stop();
  });

  it("a forward jump past W plus one hour leaves no entry, and neither the readlog files nor a physical copy hold its handle or version id", async () => {
    const handle = newHandle();
    const version = `iv_${randomBytes(13).toString("hex")}`;
    await q("insert into readlog.entries (person_handle, version_id, recorded_scope_id) values ($1, $2, 'sc_x')", [handle, version]);
    // Control: the search finds the entry before the jump, so an empty result afterwards means something.
    expect(await physicalCopyHolds(handle)).toBe(true);

    const res = await setClock(new Date(Date.now() + W * 1000 + HOUR + 60_000));
    expect(res.statusCode).toBe(204);

    expect(await entries()).toEqual([]);
    expect(await physicalCopyHolds(handle)).toBe(false);
    expect(await physicalCopyHolds(version)).toBe(false);
    const files = await db.container.exec(["sh", "-c", `grep -rla -e '${handle}' "$PGDATA"/base | head -1`]);
    expect(files.output.trim()).toBe("");
  });

  it("a jump shorter than W re-times the entry (older, by the jump) and keeps it, in a partition of its new time", async () => {
    await setClock(new Date()); // back to the present: moves nothing
    const handle = newHandle();
    await q("insert into readlog.entries (person_handle, version_id, recorded_scope_id) values ($1, 'iv_y', 'sc_x')", [handle]);
    await q("insert into readlog.entries (person_handle, version_id, recorded_scope_id, kind) values ($1, 'iv_y', 'sc_x', 'request')", [`${handle}_r`]);
    const before = (await entries()).find((e) => e.person_handle === handle)?.read_at.getTime() ?? 0;
    const jump = 20 * 60_000;
    await setClock(new Date(Date.now() + jump));
    const after = (await entries()).find((e) => e.person_handle === handle);
    expect(after).toBeDefined();
    expect(before - (after?.read_at.getTime() ?? 0)).toBeGreaterThanOrEqual(jump - 2000);
    expect(before - (after?.read_at.getTime() ?? 0)).toBeLessThanOrEqual(jump + 2000);
    expect([after?.kind, (await entries()).find((e) => e.person_handle === `${handle}_r`)?.kind]).toEqual(["read", "request"]);
  });

  it("two jumps in a row both work (the temporary copy is dropped at commit each time)", async () => {
    await q("truncate readlog.entries");
    const handle = newHandle();
    await q("insert into readlog.entries (person_handle, version_id, recorded_scope_id) values ($1, 'iv_z', 'sc_x')", [handle]);
    const t0 = (await entries())[0]?.read_at.getTime() ?? 0;
    clock.setTo(new Date());
    await setClock(new Date(Date.now() + 10 * 60_000));
    await setClock(new Date(Date.now() + 25 * 60_000));
    const t2 = (await entries())[0]?.read_at.getTime() ?? 0;
    expect(t0 - t2).toBeGreaterThanOrEqual(10 * 60_000 + 15 * 60_000 - 4000);
    expect((await q("select count(*)::int as n from pg_class where relname = 'readlog_retime'")).rows[0].n).toBe(0);
  });

  it("setting the clock back moves no rows", async () => {
    await setClock(new Date());
    const handle = newHandle();
    await q("insert into readlog.entries (person_handle, version_id, recorded_scope_id) values ($1, 'iv_b', 'sc_x')", [handle]);
    const before = (await entries()).find((e) => e.person_handle === handle)?.read_at.getTime();
    await setClock(new Date(Date.now() - 3 * HOUR));
    expect((await entries()).find((e) => e.person_handle === handle)?.read_at.getTime()).toBe(before);
  });

  it("every clock move runs the key refresh that falls due", async () => {
    tick.mockClear();
    await setClock(new Date(Date.now() + 20 * 60_000));
    expect(tick).toHaveBeenCalledTimes(1);
    await setClock(new Date(Date.now() - HOUR));
    expect(tick).toHaveBeenCalledTimes(2);
  });

  it("refuses a malformed time", async () => {
    expect((await app.inject({ method: "POST", url: "/__test/clock", remoteAddress: "127.0.0.1", payload: { at: "yesterday" } })).statusCode).toBe(400);
  });
});
