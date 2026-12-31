// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import type pg from "pg";
import { afterAll, beforeAll, expect, it } from "vitest";
import { createPool, createTransitionPool } from "../../src/db/pool.js";
import { createKeyringStore } from "../../src/keyring/store.js";
import { startTestDb, type TestDb } from "../helpers/testdb.js";

let db: TestDb;
beforeAll(async () => {
  db = await startTestDb();
});
afterAll(() => db.stop());

const POOLS: Record<string, () => pg.Pool> = {
  "the requests": () => createPool(db.cfg),
  "the version transitions": () => createTransitionPool(db.cfg),
  "the keyring": () => (createKeyringStore(db.cfg) as unknown as { pool: pg.Pool }).pool,
};

// Without a listener on the client, Node would end the process when the connection closes, so the listener is checked first.
it.each(Object.keys(POOLS))("a connection that the database closes inside a transaction of %s fails that request only", async (name) => {
  const pool = POOLS[name]!();
  try {
    const held = await pool.connect();
    let answer: unknown;
    try {
      await held.query("begin");
      const { rows } = await held.query<{ pid: number }>("select pg_backend_pid() as pid");
      expect(held.listenerCount("error")).toBeGreaterThan(0);
      const closed = new Promise<void>((resolve) => held.once("end", resolve));
      const killer = await pool.connect();
      try {
        await killer.query("select pg_terminate_backend($1)", [rows[0]!.pid]);
      } finally {
        killer.release();
      }
      await closed;
      answer = await held.query("select 1").catch((e: unknown) => e);
    } finally {
      held.release();
    }
    expect(answer).toBeInstanceOf(Error);
    // The lost connection is not handed out again.
    expect((await pool.query("select 1 as one")).rows).toEqual([{ one: 1 }]);
  } finally {
    await pool.end();
  }
});
