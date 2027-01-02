// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import type { Pool } from "pg";
import { settleAllAlerts } from "../../src/alerts/raise.js";
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { search, SearchUnavailable } from "../../src/search/query.js";
import { createProjection, type Projection } from "../../src/search/projection.js";
import { createServer } from "../../src/bootstrap.js";
import { FakeEmbedder, startSearchEnv, type SearchEnv } from "../helpers/search.js";
import { APP_TEST_PASSWORD, INDEXER_TEST_PASSWORD } from "../helpers/testdb.js";

// The projection rebuild (Task 6; REQ-CRYPT-012, 126, REQ-AUTHZ-043; Cass round 5).
describe("projection rebuild", () => {
  let e: SearchEnv;

  beforeAll(async () => {
    e = await startSearchEnv();
  });
  afterAll(async () => {
    await e.stop();
  });
  beforeEach(async () => {
    const o = e.k.db.pool;
    await o.query("delete from search.state");
    await o.query("delete from search.entries");
    await o.query("delete from item_versions");
    await settleAllAlerts();
    await o.query("delete from integrity_alerts");
    await e.kr.query("delete from key_log where event in ('rebuild_start', 'rebuild_end', 'unwrap_failed')");
  });

  const seed = async () => ({
    org: await e.put({ scope: e.w.scopes.org, kind: "org", writer: e.w.carol, title: "car policy", content: "for everyone" }),
    fin: await e.put({ scope: e.w.scopes.fin, kind: "group", writer: e.w.carol, title: "car budget", content: "finance only" }),
    note: await e.put({ scope: e.w.scopes.priv.alice, kind: "private", writer: e.w.alice, title: "car note", content: "alice's own" }),
  });
  const isReady = () => e.projection.ready();
  // The failed-unwrap entry is written off the request path, after the alert write (REQ-CRYPT-130 item 8): settle the alerts before reading it.
  const keyLog = async (event: string) => (await settleAllAlerts(), await e.kr.query<{ key_id: string | null; reason: string | null; trigger: string | null; count: number | null; detail: unknown }>(
    "select key_id, reason, trigger, count, detail from key_log where event = $1 order by id",
    [event],
  )).rows;
  const alertCount = async (kind: string) => Number((await settleAllAlerts(), await e.k.db.pool.query<{ n: string }>("select coalesce(sum(occurrences), 0) as n from integrity_alerts where kind = $1", [kind])).rows[0]?.n);

  it("indexes every live version, becomes ready, writes no read log entry, and logs start and end with counts and no version IDs", async () => {
    const ids = await seed();
    await e.k.db.pool.query("delete from search.entries"); // as after a restore that emptied the projection
    expect(await isReady()).toBe(false);
    const reads = Number((await e.k.db.pool.query<{ n: string }>("select count(*) as n from readlog.entries")).rows[0]?.n);

    const r = await e.projection.rebuild();
    expect(r).toMatchObject({ ready: true, indexed: 3, reported: 0, expected: 3 });
    expect(await isReady()).toBe(true);
    expect((await e.k.db.pool.query("select version_id from search.entries order by 1")).rows.map((x) => x.version_id)).toEqual(Object.values(ids).sort());
    expect(Number((await e.k.db.pool.query<{ n: string }>("select count(*) as n from readlog.entries")).rows[0]?.n)).toBe(reads);

    const start = await keyLog("rebuild_start");
    const end = await keyLog("rebuild_end");
    expect(start).toHaveLength(1);
    expect(end).toHaveLength(1);
    expect(end[0]).toMatchObject({ count: 3 });
    const text = JSON.stringify([start, end]);
    for (const id of Object.values(ids)) expect(text).not.toContain(id);

    // And search works on the rebuilt projection.
    const ctx = await e.ctxFor(e.w.alice);
    try {
      expect((await search(ctx, e.deps, { query: "car", limit: 10, scopeIds: null, after: null })).permits).toHaveLength(3);
    } finally {
      await ctx.abort();
    }
  });

  it("gives every version its own words and its own vector, as they were when it was written", async () => {
    await seed();
    const rows = async () => (await e.k.db.pool.query("select version_id, tsv::text as words, embedding::text as vector from search.entries order by 1")).rows as { words: string; vector: string }[];
    const written = await rows();
    for (const what of ["words", "vector"] as const) expect(new Set(written.map((r) => r[what])).size, `control: each has its own ${what}`).toBe(3);
    await e.projection.rebuild();
    expect(await rows()).toEqual(written);
  });

  it("a rebuild that sees zero rows of an item store that has rows is not ready: the test breaks the indexer's policy, not just the table", async () => {
    await seed();
    await e.k.db.pool.query("alter policy item_versions_indexer_select on item_versions using (false)");
    try {
      const r = await e.projection.rebuild();
      expect(r).toMatchObject({ ready: false, indexed: 0, expected: 3 });
      expect(await isReady()).toBe(false);
    } finally {
      await e.k.db.pool.query("alter policy item_versions_indexer_select on item_versions using (true)");
    }
    expect((await e.projection.rebuild()).ready).toBe(true);
  });

  it("a version that is erased while its batch is being embedded is not put back into the index (REQ-ERA-002)", async () => {
    const ids = await seed();
    await e.k.db.pool.query("delete from search.entries");
    const embed = e.embedder.embed.bind(e.embedder);
    e.embedder.embed = async (texts) => {
      const out = await embed(texts);
      await e.k.db.pool.query(
        "update item_versions set status = 'erased', body = null, trust_level = null, agent_written = null, agent_client_id = null, agent_level = null, agent_name = null, erased_at = now(), erase_action_id = 'act_x' where id = $1",
        [ids.note],
      );
      return out;
    };
    let added: string[];
    try {
      await e.k.db.pool.query("create table seen_entries (version_id text)");
      await e.k.db.pool.query("create function seen_entry() returns trigger language plpgsql security definer as $$ begin insert into public.seen_entries values (new.version_id); return null; end $$");
      await e.k.db.pool.query("create trigger seen_entry after insert on search.entries for each row execute function seen_entry()");
      expect(await e.projection.rebuild()).toMatchObject({ ready: true, indexed: 2, expected: 2 });
      added = (await e.k.db.pool.query("select version_id from seen_entries order by 1")).rows.map((r) => r.version_id);
    } finally {
      e.embedder.embed = embed;
      await e.k.db.pool.query("drop trigger if exists seen_entry on search.entries");
      await e.k.db.pool.query("drop function if exists seen_entry()");
      await e.k.db.pool.query("drop table if exists seen_entries");
    }
    expect(added).toEqual([ids.org, ids.fin].sort()); // not even for a moment
  });

  it.each([
    ["one of three", 2, "rebuild"],
    ["the only one", 0, "rebuild"],
    ["at the check of a start", 2, "start"],
  ] as const)("a version that is erased before its key is looked up is no failure: %s (REQ-CRYPT-032 item 3)", async (_, indexed, by) => {
    const ids = await seed();
    if (by === "start") {
      await e.projection.rebuild();
      await e.kr.query("delete from key_log where event = 'rebuild_start'");
      await e.k.db.pool.query("delete from search.entries where version_id = $1", [ids.note]);
    }
    if (indexed === 0) await e.k.db.pool.query("delete from search.entries; delete from item_versions where id <> '" + ids.note + "'");
    const { dek_id: dek } = (await e.k.db.pool.query("select dek_id from item_versions where id = $1", [ids.note])).rows[0];
    const lookup = e.idxRing.getDataKey.bind(e.idxRing);
    e.idxRing.getDataKey = async (id, ...rest) => {
      if (id === dek) {
        await e.k.db.pool.query(
          "update item_versions set status = 'erased', body = null, dek_id = null, trust_level = null, agent_written = null, agent_client_id = null, agent_level = null, agent_name = null, erased_at = now(), erase_action_id = 'act_x' where id = $1",
          [ids.note],
        );
        await e.kr.query("delete from item_data_keys where dek_id = $1", [dek]);
      }
      return lookup(id, ...rest);
    };
    try {
      if (by === "start") {
        await e.projection.start();
        expect([await e.projection.healthy(), (await keyLog("rebuild_start")).length]).toEqual([true, 0]);
      } else expect(await e.projection.rebuild()).toEqual({ ready: true, indexed, reported: 0, expected: indexed });
    } finally {
      e.idxRing.getDataKey = lookup;
    }
    expect(await alertCount("item_missing_data_key")).toBe(0);
    expect(await keyLog("unwrap_failed")).toEqual([]);
  });

  it("the rows of a batch hold their versions, so a delete waits, and a batch that PostgreSQL ended as the victim of a deadlock is stored again", async () => {
    const ids = await seed();
    const query = e.k.db.indexer.query.bind(e.k.db.indexer) as (...a: unknown[]) => unknown;
    let first = true;
    const spy = vi.spyOn(e.k.db.indexer, "query").mockImplementation(((sql: unknown, ...rest: unknown[]) => {
      if (first && String(sql).includes("search.add_entries")) {
        first = false;
        return Promise.reject(Object.assign(new Error("deadlock detected"), { code: "40P01" }));
      }
      return query(sql, ...rest);
    }) as never);
    try {
      expect(await e.projection.rebuild()).toMatchObject({ ready: true, indexed: 3 });
      expect(first).toBe(false);
    } finally {
      spy.mockRestore();
    }
    const [batch, other] = [await e.k.db.indexer.connect(), await e.k.db.pool.connect()];
    try {
      await batch.query("begin");
      await batch.query("select search.add_entries(array[$1], array['x'::tsvector], array['[1]'])", [ids.note]);
      await other.query("begin");
      await other.query("set local lock_timeout = '500ms'");
      await expect(other.query("select 1 from item_versions where id = $1 for update", [ids.note])).rejects.toMatchObject({ code: "55P03" });
    } finally {
      for (const c of [batch, other]) {
        await c.query("rollback").catch(() => undefined);
        c.release();
      }
    }
  });

  it("one tampered version: the rebuild becomes ready, leaves it out, and writes one failed-unwrap entry and one integrity alert", async () => {
    const ids = await seed();
    await e.k.db.pool.query("update item_versions set body = set_byte(body, length(body) - 1, get_byte(body, length(body) - 1) # 1) where id = $1", [ids.fin]);
    const r = await e.projection.rebuild();
    expect(r).toMatchObject({ ready: true, indexed: 2, reported: 1, expected: 3 });
    expect((await e.k.db.pool.query("select version_id from search.entries order by 1")).rows.map((x) => x.version_id)).toEqual([ids.org, ids.note].sort());
    const failed = await keyLog("unwrap_failed");
    expect(failed).toHaveLength(1);
    expect(failed[0]).toMatchObject({ reason: "auth_failed", trigger: "read" });
    expect(await alertCount("item_auth_failed")).toBe(1);
    expect(JSON.stringify(failed)).not.toContain(e.w.alice);
  });

  it("a keyring read that returns nothing is not silently ready: every version raises an alert and a failed-unwrap entry, and the projection stays unavailable", async () => {
    await seed();
    await e.kr.query("create table dk_backup as table item_data_keys");
    await e.kr.query("delete from item_data_keys");
    try {
      const r = await e.projection.rebuild();
      expect(r).toMatchObject({ ready: false, indexed: 0, reported: 3, expected: 3, reason: "no_data_keys" });
      expect(await isReady()).toBe(false);
      expect(await alertCount("item_missing_data_key")).toBe(3);
      expect(await keyLog("unwrap_failed")).toHaveLength(3);
    } finally {
      await e.kr.query("insert into item_data_keys overriding system value select * from dk_backup");
      await e.kr.query("drop table dk_backup");
    }
    expect((await e.projection.rebuild()).ready).toBe(true);
  });

  it("a keyring query error fails the rebuild and leaves search unavailable", async () => {
    await seed();
    await e.kr.query("revoke select on item_data_keys from witan_keyring_indexer");
    try {
      await expect(e.projection.rebuild()).rejects.toThrow();
      expect(await isReady()).toBe(false);
      expect(await keyLog("rebuild_end")).toMatchObject([{ reason: "failed" }]);
    } finally {
      await e.kr.query("grant select on item_data_keys to witan_keyring_indexer");
    }
    expect((await e.projection.rebuild()).ready).toBe(true);
  });

  it("a failed embedder fails the rebuild and leaves search unavailable", async () => {
    await seed();
    e.embedder.fail = true;
    try {
      await expect(e.projection.rebuild()).rejects.toThrow();
      expect(await isReady()).toBe(false);
    } finally {
      e.embedder.fail = false;
    }
  });

  it("search answers unavailable while the projection is not ready, whatever exists", async () => {
    await seed();
    const ctx = await e.ctxFor(e.w.bob);
    try {
      await expect(search(ctx, e.deps, { query: "car", limit: 10, scopeIds: null, after: null })).rejects.toBeInstanceOf(SearchUnavailable);
    } finally {
      await ctx.abort();
    }
  });

  it("a projection built by another model is not ready, and `ensure` starts one background rebuild at a time", async () => {
    await seed();
    await e.projection.rebuild();
    await e.k.db.pool.query("update search.state set model_id = 'old-model'");
    expect(await isReady()).toBe(false);
    e.projection.ensure();
    e.projection.ensure();
    await e.projection.idle();
    expect(await isReady()).toBe(true);
    expect(await keyLog("rebuild_start")).toHaveLength(2); // the first rebuild and one background rebuild, not two
  });

  // #190: an installation that exists gets the new keyword index by itself. Its readiness row names the model alone, as earlier releases wrote it.
  it("a projection an earlier release built is not ready: one rebuild indexes the words joined by a sign", async () => {
    const id = await e.put({ scope: e.w.scopes.org, kind: "org", writer: e.w.carol, title: "Check brakes/gears", content: "weekly" });
    await e.k.db.pool.query("update search.entries set tsv = to_tsvector('simple', 'Check brakes/gears weekly')");
    await e.k.db.pool.query("insert into search.state (built_at, model_id, row_count) values (now(), $1, 1)", [e.embedder.modelId]);
    const gears = async () => (await e.k.db.pool.query("select 1 from search.entries where version_id = $1 and tsv @@ to_tsquery('simple', 'gears')", [id])).rowCount;
    expect(await gears()).toBe(0);
    expect(await isReady()).toBe(false);
    e.k.clock.advanceMinutes(1); // past the pause between two background rebuilds
    expect(await e.projection.healthy()).toBe(false); // search answers unavailable, and the rebuild starts
    await e.projection.idle();
    expect(await isReady()).toBe(true);
    expect(await gears()).toBe(1);
    expect(await keyLog("rebuild_start")).toHaveLength(1);
    // What an earlier release asks for when it starts again on this index: a row under the model ID alone. There is none, so it rebuilds.
    expect((await e.k.db.pool.query("select 1 from search.state where model_id = $1", [e.embedder.modelId])).rowCount).toBe(0);
  });

  // #192: a start keeps an index that is ready. What the rebuild at every start used to repair is found by a comparison of IDs that opens no note.
  describe("a start of the server", () => {
    /** A server that starts on this database: its own projection and embedder, so that what reaches the provider is counted from zero. */
    const server = (indexer: Pool = e.k.db.indexer): { p: Projection; embedder: FakeEmbedder } => {
      const embedder = new FakeEmbedder();
      return { p: createProjection({ indexer, app: e.k.db.app, keys: e.k.keys, ring: e.idxRing, embedder, clock: e.k.clock }), embedder };
    };
    const indexed = async () => (await e.k.db.pool.query<{ version_id: string }>("select version_id from search.entries order by 1")).rows.map((r) => r.version_id);
    const builtAt = async () => (await e.k.db.pool.query<{ t: string }>("select built_at::text as t from search.state")).rows[0]?.t;
    const found = async (person: string) => {
      const ctx = await e.ctxFor(person);
      try {
        return (await search(ctx, e.deps, { query: "car", limit: 10, scopeIds: null, after: null })).permits.map((x) => x.id).sort();
      } finally {
        await ctx.abort();
      }
    };

    it("the whole server: with a ready index it answers at once and the embedding provider gets no text; with none it builds one", async () => {
      await seed();
      const { cfg, kf, clock } = { cfg: e.k.db.cfg, kf: e.k.kf, clock: e.k.clock };
      const env = {
        WITAN_PUBLIC_BASE_URL: "http://localhost:3000",
        DATABASE_URL: cfg.databaseUrl,
        WITAN_KEYRING_DATABASE_URL: cfg.keyringDatabaseUrl,
        WITAN_KEK_FILE: kf.path,
        WITAN_APP_DB_PASSWORD: APP_TEST_PASSWORD,
        WITAN_INDEXER_DB_PASSWORD: INDEXER_TEST_PASSWORD,
        PORT: "0",
      };
      for (const [rebuilds, calls] of [[1, 1], [0, 0]] as const) {
        await e.kr.query("delete from key_log where event = 'rebuild_start'");
        const embedder = new FakeEmbedder();
        const srv = await createServer(env, clock, { log: () => undefined, embedder });
        try {
          if (rebuilds === 0) expect(await srv.projection?.healthy()).toBe(true); // at once: nothing waited for
          await srv.projection?.idle();
          expect(await srv.projection?.ready()).toBe(true);
          expect(embedder.calls).toBe(calls);
          expect(await keyLog("rebuild_start")).toHaveLength(rebuilds);
        } finally {
          await srv.app.close();
          await srv.pool.end();
        }
      }
    });

    it.each([
      ["a rebuild that stopped half way", "delete from search.state"],
      ["another model", "update search.state set model_id = 'another-model#words-2'"],
      ["another form of the index", "update search.state set model_id = 'fake-embed-1#words-1'"],
    ])("after %s: one rebuild, by itself", async (_name, sql) => {
      const ids = await seed();
      await e.projection.rebuild();
      await e.k.db.pool.query(sql);
      await e.kr.query("delete from key_log where event = 'rebuild_start'");
      const { p, embedder } = server();
      await p.start();
      await p.idle();
      expect(await p.healthy()).toBe(true);
      expect(embedder.calls).toBe(1);
      expect(await keyLog("rebuild_start")).toHaveLength(1);
      expect(await indexed()).toEqual(Object.values(ids).sort());
    });

    it("a version that lost its row (a restore of one database, a row removed by hand) is found: search is unavailable until the rebuild has it back", async () => {
      const ids = await seed();
      await e.projection.rebuild();
      await e.k.db.pool.query("delete from search.entries where version_id = $1", [ids.fin]);
      const { p } = server();
      await p.start();
      expect(await p.healthy()).toBe(false);
      await p.idle();
      expect(await p.healthy()).toBe(true);
      expect(await indexed()).toEqual(Object.values(ids).sort());
    });

    it("a version that did not open and still does not is reported again and starts no rebuild; once it opens, it is indexed", async () => {
      const ids = await seed();
      const flip = () => e.k.db.pool.query("update item_versions set body = set_byte(body, length(body) - 1, get_byte(body, length(body) - 1) # 1) where id = $1", [ids.fin]);
      await flip();
      await e.projection.rebuild();
      expect(await alertCount("item_auth_failed")).toBe(1);
      const damaged = server();
      await damaged.p.start();
      expect(await damaged.p.healthy()).toBe(true);
      expect(damaged.embedder.calls).toBe(0);
      expect(await alertCount("item_auth_failed")).toBe(2);
      await flip();
      const repaired = server();
      await repaired.p.start();
      await repaired.p.idle();
      expect(await indexed()).toEqual(Object.values(ids).sort());
    });

    it("rows left behind by a version that was replaced, withdrawn or removed are never found, and the start deletes them without a rebuild", async () => {
      const ids = await seed();
      const more = {
        superseded: await e.put({ scope: e.w.scopes.org, kind: "org", writer: e.w.carol, title: "car old", content: "x" }),
        withheld: await e.put({ scope: e.w.scopes.org, kind: "org", writer: e.w.carol, title: "car held", content: "x" }),
        moved: await e.put({ scope: e.w.scopes.org, kind: "org", writer: e.w.carol, title: "car moved", content: "x" }),
      };
      await e.projection.rebuild();
      const o = e.k.db.pool;
      await o.query("update item_versions set status = 'superseded' where id = $1", [more.superseded]);
      await o.query("update item_versions set status = 'withheld' where id = $1", [more.withheld]);
      await o.query("update item_versions set scope_id = $2, scope_kind = 'group' where id = $1", [more.moved, e.w.scopes.fin]);
      await o.query("insert into search.entries select 'iv_gone', tsv, embedding from search.entries where version_id = $1", [ids.org]);
      // The query reads status and scope from the item store, so no row left behind is found, before any start. Bob is not in finance.
      expect(await found(e.w.bob)).toEqual([ids.org]);
      expect(await found(e.w.alice)).toEqual([ids.org, ids.fin, ids.note, more.moved].sort());
      const { p, embedder } = server();
      await p.start();
      expect(await p.healthy()).toBe(true);
      expect(embedder.calls).toBe(0);
      expect(await indexed()).toEqual([ids.org, ids.fin, ids.note, more.moved].sort());
    });

    it("a check that cannot be made leaves search unavailable, and the next request makes it again", async () => {
      await seed();
      await e.projection.rebuild();
      const { p, embedder } = server();
      await e.k.db.pool.query("revoke execute on function search.indexable_count() from witan_indexer");
      try {
        await p.start();
        expect(await p.healthy()).toBe(false);
      } finally {
        await e.k.db.pool.query("grant execute on function search.indexable_count() to witan_indexer");
      }
      await p.idle();
      await p.healthy();
      await p.idle();
      expect(await p.healthy()).toBe(true);
      expect(embedder.calls).toBe(0);
    });

    it("a check in which the indexer's policy hides the versions is not taken for a complete index", async () => {
      await seed();
      await e.projection.rebuild();
      const { p } = server();
      await e.k.db.pool.query("alter policy item_versions_indexer_select on item_versions using (false)");
      try {
        await p.start();
        await p.idle();
        expect(await p.healthy()).toBe(false);
      } finally {
        await p.idle();
        await e.k.db.pool.query("alter policy item_versions_indexer_select on item_versions using (true)");
      }
    });

    it("an embedding model that cannot run leaves the index as it is", async () => {
      await seed();
      await e.projection.rebuild();
      const before = await builtAt();
      const { p, embedder } = server();
      embedder.modelId = "not-loaded";
      embedder.down = true;
      await p.start();
      await p.idle();
      expect(await p.healthy()).toBe(false);
      await p.idle();
      expect(await builtAt()).toBe(before);
      expect(await indexed()).toHaveLength(3);
      // Nor does a rebuild that is asked for empty it.
      await expect(p.rebuild()).rejects.toThrow("the embedder is not ready");
      expect(await builtAt()).toBe(before);
    });

    it("a start whose model is not loaded has checked nothing: once the model runs, the check is made before a search is answered", async () => {
      const ids = await seed();
      await e.projection.rebuild();
      await e.k.db.pool.query("delete from search.entries where version_id = $1", [ids.fin]);
      const { p, embedder } = server();
      const { modelId } = embedder;
      embedder.modelId = "not-loaded";
      embedder.down = true;
      await p.start();
      embedder.modelId = modelId;
      embedder.down = false;
      expect(await p.healthy()).toBe(false);
      await p.idle();
      expect(await indexed()).toEqual(Object.values(ids).sort());
    });

    it("two servers that start on an index that is not ready build it once between them", async () => {
      const ids = await seed();
      const [a, b] = [server(), server()];
      await Promise.all([a.p.start(), b.p.start()]);
      await Promise.all([a.p.idle(), b.p.idle()]);
      expect(await keyLog("rebuild_start")).toHaveLength(1);
      expect(a.embedder.calls + b.embedder.calls).toBe(1);
      expect(await a.p.healthy()).toBe(true);
      expect(await b.p.healthy()).toBe(true);
      expect(await indexed()).toEqual(Object.values(ids).sort());
    });

    it("a server that gets its turn just after another one finished keeps the new index and sends no text", async () => {
      await seed();
      const first = server();
      const real = e.k.db.indexer;
      // Found not ready, and then the other server builds the whole index before this one asks for the lock.
      const late = server({
        query: real.query.bind(real),
        connect: async () => {
          await first.p.rebuild();
          return real.connect();
        },
      } as unknown as Pool);
      await late.p.start();
      await late.p.idle();
      expect(first.embedder.calls).toBe(1);
      expect(late.embedder.calls).toBe(0);
      expect(await keyLog("rebuild_start")).toHaveLength(1);
      expect(await isReady()).toBe(true);
    });

    it("a build that loses the lock on its way is not marked ready", async () => {
      await seed();
      const { p, embedder } = server();
      const embed = embedder.embed.bind(embedder);
      let ended = 0;
      embedder.embed = async (texts) => {
        ended = (await e.k.db.pool.query("select pg_terminate_backend(pid) from pg_locks where locktype = 'advisory' and objid = 7340203 and granted")).rowCount ?? 0;
        return embed(texts);
      };
      await expect(p.rebuild()).rejects.toThrow();
      expect(ended).toBe(1);
      expect(await isReady()).toBe(false);
      embedder.embed = embed;
      expect((await p.rebuild()).ready).toBe(true);
    });
  });

  it("the rebuild roles have exactly their listed grants", async () => {
    const grants = async (role: string) =>
      (
        await e.k.db.pool.query<{ g: string }>(
          `select n.nspname || '.' || c.relname || ' ' || a.privilege_type as g
             from pg_class c join pg_namespace n on n.oid = c.relnamespace, aclexplode(c.relacl) a
            where c.relkind in ('r', 'p') and n.nspname not in ('pg_catalog', 'information_schema') and a.grantee = (select oid from pg_roles where rolname = $1)`,
          [role],
        )
      ).rows
        .map((r) => r.g)
        .sort();
    expect(await grants("witan_indexer")).toEqual(
      ["public.item_versions SELECT", "search.entries SELECT", "search.entries INSERT", "search.entries DELETE", "search.state SELECT", "search.state INSERT", "search.state DELETE"].sort(),
    );
    const app = await grants("witan_app");
    expect(app).toContain("search.entries SELECT");
    expect(app).toContain("search.entries INSERT");
    expect(app).toContain("search.state SELECT");
    expect(app).not.toContain("search.entries DELETE");
    expect(app).not.toContain("search.state INSERT");
    await expect(e.k.db.indexer.query("select 1 from readlog.entries")).rejects.toThrow(/permission denied/);
    await expect(e.k.db.indexer.query("select 1 from scopes")).rejects.toThrow(/permission denied/);
  });
});
