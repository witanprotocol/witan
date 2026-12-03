// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { execFileSync } from "node:child_process";
import { createServer, type AddressInfo } from "node:net";
import type { Pool } from "pg";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { search, SearchUnavailable } from "../../src/search/query.js";
import { startSearchEnv, type SearchEnv } from "../helpers/search.js";

// A crashed database empties the projection (Task 6; REQ-CRYPT-012, REQ-CRYPT-118 item 1). The container is killed, not truncated by hand:
// `UNLOGGED` tables are emptied by crash recovery, `search.state` among them, and the read log in its own logged schema survives.
const freePort = (): Promise<number> =>
  new Promise((resolve) => {
    const s = createServer();
    s.listen(0, () => {
      const port = (s.address() as AddressInfo).port;
      s.close(() => resolve(port));
    });
  });

/** The database answers again, on this pool. Bounded: 60 tries half a second apart. */
async function settle(pool: Pool): Promise<void> {
  for (let i = 0; i < 60; i++) {
    try {
      await pool.query("select 1");
      return;
    } catch {
      await new Promise((r) => setTimeout(r, 500));
    }
  }
  throw new Error("the database did not come back");
}

describe("search after a Postgres crash", () => {
  let e: SearchEnv;
  beforeAll(async () => {
    e = await startSearchEnv({ hostPort: await freePort() });
  });
  afterAll(async () => {
    await e.stop();
  });

  const count = async (sql: string) => Number((await e.k.db.pool.query<{ n: string }>(sql)).rows[0]?.n);
  const searchIds = async () => {
    const ctx = await e.ctxFor(e.w.alice);
    try {
      return (await search(ctx, e.deps, { query: "car", limit: 10, scopeIds: null, after: null })).permits.map((p) => p.id).sort();
    } finally {
      await ctx.abort();
    }
  };

  it("docker kill: the running server answers unavailable at the next search, then correctly after the rebuild, and the read log is intact", async () => {
    const ids = [
      await e.put({ scope: e.w.scopes.org, kind: "org", writer: e.w.carol, title: "car policy", content: "for everyone" }),
      await e.put({ scope: e.w.scopes.fin, kind: "group", writer: e.w.carol, title: "car budget", content: "finance only" }),
      await e.put({ scope: e.w.scopes.priv.alice, kind: "private", writer: e.w.alice, title: "car note", content: "alice's own" }),
    ].sort();
    expect((await e.projection.rebuild()).ready).toBe(true);
    expect(await searchIds()).toEqual(ids);
    await e.k.db.pool.query("insert into readlog.entries (person_handle, version_id, recorded_scope_id) values ($1, $2, $3)", [e.w.alice, ids[0], e.w.scopes.org]);
    const reads = await count("select count(*) as n from readlog.entries");
    expect(await count("select count(*) as n from search.state")).toBe(1);

    const id = e.k.db.container.getId();
    execFileSync("docker", ["kill", id]);
    execFileSync("docker", ["start", id]);
    await settle(e.k.db.pool);
    await settle(e.k.db.app);
    await settle(e.k.db.indexer);

    // Crash recovery emptied both unlogged tables; the logged data is there.
    expect(await count("select count(*) as n from search.entries")).toBe(0);
    expect(await count("select count(*) as n from search.state")).toBe(0);
    expect(await count("select count(*) as n from item_versions")).toBe(3);
    expect(await count("select count(*) as n from readlog.entries")).toBe(reads);

    expect(await e.projection.ready()).toBe(false);
    const ctx = await e.ctxFor(e.w.alice);
    try {
      await expect(search(ctx, e.deps, { query: "car", limit: 10, scopeIds: null, after: null })).rejects.toBeInstanceOf(SearchUnavailable);
    } finally {
      await ctx.abort();
    }

    expect((await e.projection.rebuild()).ready).toBe(true);
    expect(await searchIds()).toEqual(ids);
    expect(await count("select count(*) as n from readlog.entries")).toBe(reads);
  }, 240_000);
});
