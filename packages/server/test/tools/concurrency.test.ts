// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { createHash, randomBytes } from "node:crypto";
import { connect } from "node:net";
import { request } from "node:http";
import pg from "pg";
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { surviveLostConnections } from "../../src/db/lost-connection.js";
import { BuiltinDirectory, newPersonHandle } from "../../src/directory/builtin.js";
import { runtimeConfig } from "../../src/db/roles.js";
import { createTokenService } from "../../src/oauth/tokens.js";
import { SEARCHES_AT_ONCE, SearchQueue, UNREAD_ANSWER_MS } from "../../src/search/queue.js";
import { brainGet } from "../../src/tools/get.js";
import { brainRemember } from "../../src/tools/remember.js";
import { brainSearch } from "../../src/tools/search.js";
import { insertBareUser } from "../helpers/accounts.js";
import { memorySigner } from "../helpers/signer.js";
import { SESSION, startToolEnv, type Http, type ToolEnv } from "../helpers/tools.js";

// Final review round 1 (Rex-2): a request that holds a pool connection must never wait for a second one from the same pool. At the pool's maximum
// every request would hold its connection while waiting for another, and all of them would wait for the connect timeout and answer `unavailable`.
// A pool of 2 connections and 12 calls at once makes that certain instead of a matter of timing.
describe("many calls at once on a small pool", () => {
  let e: ToolEnv;
  let small: pg.Pool;
  beforeAll(async () => {
    e = await startToolEnv();
    small = new pg.Pool({ connectionString: runtimeConfig(e.k.db.cfg).databaseUrl, max: 2, connectionTimeoutMillis: 4000 });
    surviveLostConnections(small);
  });
  afterAll(async () => {
    await small.end().catch(() => undefined);
    await e.stop();
  });
  beforeEach(async () => {
    await e.reset();
  });

  it("every call is answered, none with a pool timeout", async () => {
    const id = await e.put({ scope: e.w.scopes.org, kind: "org", writer: e.w.carol, title: "Handbook", content: "Use the paper forms" });
    const deps = e.depsFor();
    // As in the running server, the directory reads through the same pool as the request.
    const tight = { ...deps, context: { ...deps.context, pool: small, directory: new BuiltinDirectory(small) } };
    const token = e.token(e.w.bob);
    const answers = await Promise.all(Array.from({ length: 12 }, (_, i) => (i % 2 === 0 ? brainGet(tight, token, { item_id: id }) : brainSearch(tight, token, { query: "paper forms" }))));
    expect(answers.filter((a) => a.isError).map((a) => a.structured)).toEqual([]);
    expect(e.logs.filter((l) => l.startsWith("context unavailable"))).toEqual([]);
  });

  it("the server ends a transaction that sits idle for 30 seconds", async () => {
    const r = await e.k.db.app.query<{ idle_in_transaction_session_timeout: string }>("show idle_in_transaction_session_timeout");
    expect(r.rows[0]?.idle_in_transaction_session_timeout).toBe("30s");
  });

  // Final review round 1 (Rex-3): a call waiting for the embedder (a rebuild queued ahead of it, a slow provider) holds no connection and no open
  // transaction, so the pool stays free for every other request.
  it("holds no connection while it waits for the embedder, for a search and for a write", async () => {
    await e.put({ scope: e.w.scopes.org, kind: "org", writer: e.w.carol, title: "Handbook", content: "Use the paper forms" });
    const deps = e.depsFor();
    let open!: () => void;
    const gate = new Promise<void>((r) => (open = r));
    let waiting = 0;
    const slow = {
      get modelId() {
        return deps.embedder.modelId;
      },
      healthy: () => deps.embedder.healthy?.() ?? true,
      async embed(texts: string[]) {
        waiting += 1;
        await gate;
        return deps.embedder.embed(texts);
      },
    };
    const tight = { ...deps, embedder: slow, context: { ...deps.context, pool: small, directory: new BuiltinDirectory(small) } };
    const token = e.token(e.w.bob);
    const calls = [brainSearch(tight, token, { query: "paper forms" }), brainRemember(tight, token, { title: "Note", content: "A note" })];
    try {
      const until = Date.now() + 10_000;
      while (waiting < 2 && Date.now() < until) await new Promise((r) => setTimeout(r, 20));
      expect(waiting, "both calls reached the embedder").toBe(2);
      expect(small.totalCount - small.idleCount, "no connection is checked out while they wait").toBe(0);
    } finally {
      open();
    }
    const answers = await Promise.all(calls);
    expect(answers.filter((a) => a.isError).map((a) => a.structured)).toEqual([]);
  });
});

// #194: a burst of searches took every connection, and whoever waited for one longer than 2 seconds got `unavailable`. The searches that run are held here
// for longer than that wait, so the test does not depend on how fast the machine is.
describe("200 searches at once on one server", () => {
  let e: ToolEnv;
  beforeAll(async () => {
    e = await startToolEnv();
    await e.reset();
  });
  afterAll(async () => {
    await e.stop();
  });
  const LIMITS = { callsPerMinute: 1000, callsPerDay: 1000, writesPerMinute: 1000, writesPerDay: 1000, rejectsPerHour: 1000, deletesPerHour: 1000 };

  it("answers every search, and a write and a read that arrive in between do not wait for them", async () => {
    await e.put({ scope: e.w.scopes.org, kind: "org", writer: e.w.carol, title: "Handbook", content: "Use the paper forms" });
    let open!: () => void;
    const gate = new Promise<void>((r) => (open = r));
    const searches = new SearchQueue();
    const h = await e.http(LIMITS, { searches, readStep: () => gate });
    const dora = newPersonHandle();
    await insertBareUser(e.k.db.pool, dora);
    const people = [e.w.alice, e.w.bob, e.w.carol, dora].map((p) => h.bearer(p));
    const burst = Promise.all(Array.from({ length: 200 }, (_, i) => h.call("brain_search", { query: "paper forms" }, people[i % 4] as string)));
    try {
      await new Promise((r) => setTimeout(r, 2_500));
      const others = await Promise.all([h.call("brain_remember", { title: "Note", content: "A note" }, people[1] as string), h.call("brain_list_scopes", {}, people[1] as string)]);
      expect(others.map((o) => o.result?.isError ?? false)).toEqual([false, false]);
      expect(searches.take(dora, 11), "every search holds its place until it is answered").toBeNull();
    } finally {
      open();
    }
    const answers = await burst;
    expect(answers.filter((a) => a.status !== 200 || a.result.isError).map((a) => a.raw)).toEqual([]);
  }, 60_000);

  it("a search without a place is told when to try again, counts nowhere and reads nothing; other tools go on", async () => {
    const searches = new SearchQueue();
    const h = await e.http({ ...LIMITS, callsPerMinute: 2 }, { searches });
    const bob = h.bearer(e.w.bob);
    const leave = searches.take(e.w.bob, 60);
    const before = e.embedder.calls;
    for (const args of [{ query: "paper forms" }, { nonsense: 1 }, { query: "paper forms", cursor: "x" }]) {
      const r = await h.call("brain_search", args, bob);
      expect([r.status, r.headers["retry-after"], r.headers["cache-control"], r.raw]).toEqual([429, "5", "no-store", '{"error":"rate_limited"}']);
    }
    expect(e.embedder.calls).toBe(before);
    expect((await h.call("brain_list_scopes", {}, bob)).status).toBe(200);
    leave?.();
    expect((await h.call("brain_search", { query: "paper forms" }, bob)).result.isError ?? false).toBe(false);
    // The limit of two calls is now used up: a refusal by it gives the place back.
    expect((await h.call("brain_search", { query: "paper forms" }, bob)).status).toBe(429);
    expect(searches.take(e.w.bob, 60)).not.toBeNull();
  });

  // An older client gets its response as a stream that opens before the tool is done.
  it("a request of an older client holds its places until its searches are done", async () => {
    let open!: () => void;
    const gate = new Promise<void>((r) => (open = r));
    let reading!: () => void;
    const started = new Promise<void>((r) => (reading = r));
    const searches = new SearchQueue();
    const h = await e.http(LIMITS, { searches, readStep: () => (reading(), gate) });
    const message = (id: number) => ({ jsonrpc: "2.0", id, method: "tools/call", params: { name: "brain_search", arguments: { query: "paper forms" } } });
    const answer = h.app.inject({ method: "POST", url: "/mcp", headers: { "content-type": "application/json", accept: "application/json, text/event-stream", authorization: `Bearer ${h.bearer(e.w.bob)}` }, payload: JSON.stringify([message(1), message(2)]) });
    try {
      await started;
      expect(searches.take(e.w.bob, 59)).toBeNull();
    } finally {
      open();
    }
    expect((await answer).body.match(/Handbook/g)?.length ?? 0).toBeGreaterThanOrEqual(2);
    await expect.poll(() => searches.take(e.w.bob, 60) !== null).toBe(true);
  });

  it("a search that fails gives its turn and its place back", async () => {
    const searches = new SearchQueue();
    const h = await e.http(LIMITS, { searches });
    const bob = h.bearer(e.w.bob);
    e.embedder.fail = true;
    try {
      for (let i = 0; i < 8; i++) expect((await h.call("brain_search", { query: "paper forms" }, bob)).result.isError).toBe(true);
    } finally {
      e.embedder.fail = false;
    }
    const broken = await e.http(LIMITS, { searches, readStep: () => Promise.reject(new Error("read failed")) });
    for (let i = 0; i < 8; i++) expect((await broken.call("brain_search", { query: "paper forms" }, broken.bearer(e.w.bob))).result.isError).toBe(true);
    expect((await h.call("brain_search", { query: "paper forms" }, bob)).result.isError ?? false).toBe(false);
    expect(searches.take(e.w.bob, 60)).not.toBeNull();
  });

  /** Every place of this person is free. A place that is lost once is lost until a restart. */
  const allFree = (q: SearchQueue, person: string) =>
    expect.poll(() => {
      const leave = q.take(person, 60);
      leave?.();
      return leave !== null;
    }).toBe(true);
  const held = () => {
    let open!: () => void;
    const gate = new Promise<void>((r) => (open = r));
    let arrived = 0;
    return { open, wait: () => ((arrived += 1), gate), arrivals: (n: number) => expect.poll(() => arrived).toBe(n) };
  };
  const body = JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "brain_search", arguments: { query: "paper forms" } } });
  const older = (bearer: string) => ({ "content-type": "application/json", accept: "application/json, text/event-stream", authorization: `Bearer ${bearer}` });
  /** The public base URL's host, which a request over the real socket names (REQ-CRYPT-080). */
  const own = "localhost:3000";
  /** One POST to `/mcp` on the listening server, answered with its body. `fetch` drops a `host` header, so this goes through `node:http`. */
  const post = (url: string, headers: Record<string, string>, signal?: AbortSignal): Promise<string> =>
    new Promise((resolve, reject) => {
      const req = request(`${url}/mcp`, { method: "POST", headers: { ...headers, host: own }, agent: false, ...(signal ? { signal } : {}) }, (res) => {
        let text = "";
        res.setEncoding("utf8").on("data", (d: string) => (text += d)).on("end", () => resolve(text)).on("error", reject);
      });
      req.on("error", reject).end(body);
    });

  it("a request without an answer, one that cannot be served and a client that hangs up give their place back", async () => {
    const searches = new SearchQueue();
    const search = held();
    const h = await e.http(LIMITS, { searches, readStep: search.wait });
    const headers = older(h.bearer(e.w.bob));
    try {
      const url = await h.app.listen({ port: 0, host: "127.0.0.1" });
      const client = new AbortController();
      const answer = post(url, headers, client.signal);
      await search.arrivals(1);
      const gone = expect(answer).rejects.toThrow();
      client.abort();
      await gone;
      await new Promise((r) => setTimeout(r, 200));
      expect(searches.take(e.w.bob, 60), "its search still runs").toBeNull();
    } finally {
      search.open();
    }
    await allFree(searches, e.w.bob);
    const noId = await h.app.inject({ method: "POST", url: "/mcp", headers, payload: JSON.stringify({ ...JSON.parse(body), id: undefined }) });
    expect([noId.statusCode, noId.body]).toEqual([202, ""]);
    await allFree(searches, e.w.bob);
    expect((await h.app.inject({ method: "POST", url: "/mcp", headers: { ...headers, "not a header": "x" }, payload: body })).statusCode).toBe(500);
    await allFree(searches, e.w.bob);
  });

  it("a search that waits for the embedding model takes no turn from others", async () => {
    const searches = new SearchQueue();
    const model = held();
    const h = await e.http(LIMITS, { searches, embedder: { modelId: e.embedder.modelId, healthy: () => true, embed: async (texts) => (await model.wait(), e.embedder.embed(texts)) } });
    const bob = h.bearer(e.w.bob);
    const waiting = Array.from({ length: SEARCHES_AT_ONCE }, () => h.call("brain_search", { query: "paper forms" }, bob));
    try {
      await model.arrivals(SEARCHES_AT_ONCE);
      const turns = Array.from({ length: SEARCHES_AT_ONCE }, () => searches.turn(e.w.alice));
      for (const end of await Promise.all(turns)) end();
    } finally {
      model.open();
    }
    expect((await Promise.all(waiting)).every((a) => a.status === 200 && !a.result.isError)).toBe(true);
  });

  it("a shutdown does not wait for the searches that have no turn yet: they answer unavailable", async () => {
    const search = held();
    const h = await e.http(LIMITS, { searches: new SearchQueue(), readStep: search.wait });
    const url = await h.app.listen({ port: 0, host: "127.0.0.1" });
    const headers = older(h.bearer(e.w.bob));
    const calls = Array.from({ length: SEARCHES_AT_ONCE + 3 }, () => post(url, headers));
    let closed: Promise<unknown> | undefined;
    try {
      await search.arrivals(SEARCHES_AT_ONCE);
      closed = h.app.close();
      const early: boolean[] = [];
      for (const c of calls) void c.then((a) => early.push(a.includes("unavailable")));
      await expect.poll(() => early).toEqual([true, true, true]);
    } finally {
      search.open();
    }
    expect((await Promise.all(calls)).filter((a) => a.includes("Handbook"))).toHaveLength(SEARCHES_AT_ONCE);
    await closed;
  });

  it("a client that does not read its answer has its place for 60 seconds after the search", async () => {
    const searches = new SearchQueue();
    const h = await e.http(LIMITS, { searches });
    // Six requests with ten searches each: more than the sockets hold, so answers stay open until somebody reads them.
    for (let i = 0; i < 30; i += 1) await e.put({ scope: e.w.scopes.org, kind: "org", writer: e.w.carol, title: `Manual ${i} ${"long title ".repeat(12)}`, content: `paper forms ${"and more words ".repeat(300)}` });
    const waits: Array<() => void> = [];
    const real = globalThis.setTimeout;
    const spy = vi.spyOn(globalThis, "setTimeout").mockImplementation(((run: () => void, ms?: number, ...rest: unknown[]) => {
      if (ms === UNREAD_ANSWER_MS) waits.push(run);
      return real(run, ms, ...rest);
    }) as typeof setTimeout);
    const calls = JSON.stringify(Array.from({ length: 10 }, (_, id) => ({ jsonrpc: "2.0", id, method: "tools/call", params: { name: "brain_search", arguments: { query: "paper forms", limit: 50 } } })));
    const url = new URL(await h.app.listen({ port: 0, host: "127.0.0.1" }));
    const client = connect(Number(url.port), url.hostname).pause();
    try {
      const headers = Object.entries({ host: own, "content-length": String(Buffer.byteLength(calls)), ...older(h.bearer(e.w.bob)) });
      client.write(`POST /mcp HTTP/1.1\r\n${headers.map(([k, v]) => `${k}: ${v}\r\n`).join("")}\r\n${calls}`.repeat(6));
      await expect.poll(() => waits.length, { timeout: 15_000 }).toBe(6);
      await new Promise((r) => real(r, 1000));
      expect(searches.take(e.w.bob, 60), "nobody reads the answer").toBeNull();
      for (const run of waits) run();
      await allFree(searches, e.w.bob);
    } finally {
      client.destroy();
      spy.mockRestore();
    }
  });
});

// A call that waits decides again after the wait, from the facts at that time (REQ-TOOL-013, 014).
describe("what changes while a call waits", () => {
  let e: ToolEnv;
  beforeAll(async () => {
    e = await startToolEnv();
    await e.reset();
    await e.put({ scope: e.w.scopes.org, kind: "org", writer: e.w.carol, title: "Handbook", content: "Use the paper forms" });
    await e.put({ scope: e.w.scopes.fin, kind: "group", writer: e.w.carol, title: "Budget", content: "The paper budget" });
  });
  afterAll(async () => {
    await e.stop();
  });

  /** A search whose turn comes only after `change`; every turn is taken until then. */
  async function changed(change: () => Promise<unknown>, o: { http?: Http; searches?: SearchQueue; bearer?: string; older?: boolean } = {}) {
    const searches = o.searches ?? new SearchQueue();
    const ends = await Promise.all(Array.from({ length: SEARCHES_AT_ONCE }, () => searches.turn("others")));
    const h = o.http ?? (await e.http(undefined, { searches }));
    const bearer = o.bearer ?? h.bearer(e.w.alice);
    const before = e.embedder.calls;
    const answer = o.older
      ? h.app
          .inject({ method: "POST", url: "/mcp", headers: { "content-type": "application/json", accept: "application/json, text/event-stream", authorization: `Bearer ${bearer}` }, payload: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "brain_search", arguments: { query: "paper" } } }) })
          .then((r) => ({ status: r.statusCode, raw: r.body }))
      : h.call("brain_search", { query: "paper" }, bearer);
    await expect.poll(() => e.embedder.calls).toBe(before + 1);
    await change();
    ends.forEach((end) => end());
    const a = await answer;
    // Whatever the answer was, its place is free again.
    await expect.poll(() => searches.take(e.w.alice, 60) !== null).toBe(true);
    return { status: a.status, titles: ["Budget", "Handbook"].filter((t) => a.raw.includes(t)), unavailable: a.raw.includes("unavailable") };
  }
  const all = { status: 200, titles: ["Budget", "Handbook"], unavailable: false };
  const refused = { status: 401, titles: [], unavailable: false };
  const during = async (change: string, undo: string, values: unknown[], older = false) => {
    try {
      return await changed(() => e.k.db.pool.query(change, values), { older });
    } finally {
      await e.k.db.pool.query(undo, values);
    }
  };

  it("nothing: both notes", async () => {
    expect(await changed(async () => undefined)).toEqual(all);
  });

  it("the person leaves the group: the note of that group is gone", async () => {
    const { rows } = await e.k.db.pool.query<{ group_id: string; person_id: string }>("select group_id, person_id from group_members where person_id = (select id from persons where person_handle = $1)", [e.w.alice]);
    const m = rows[0] as { group_id: string; person_id: string };
    const leave = "delete from group_members where group_id = $1 and person_id = $2";
    expect(await during(leave, "insert into group_members (group_id, person_id) values ($1, $2)", [m.group_id, m.person_id])).toEqual({ ...all, titles: ["Handbook"] });
  });

  const CHANGES: Array<[string, string, string, (e: ToolEnv) => string]> = [
    ["the agent is blocked", "update agents set status = 'blocked', return_status = 'approved' where client_id = $1", "update agents set status = 'approved', return_status = null where client_id = $1", () => "ag-all"],
    ["the person is disabled", "update users set status = 'disabled' where person_id = (select id from persons where person_handle = $1)", "update users set status = 'active' where person_id = (select id from persons where person_handle = $1)", (x) => x.w.alice],
    ["the session is ended", "update oauth_sessions set revoked_at = now() where id = $1", "update oauth_sessions set revoked_at = null where id = $1", () => SESSION],
    ["the session runs out", "update oauth_sessions set expires_at = '2000-01-01' where id = $1", "update oauth_sessions set expires_at = 'infinity' where id = $1", () => SESSION],
  ];
  it.each(CHANGES)("%s: 401 and no note; an older client, whose answer has begun, reads unavailable", async (_what, change, undo, value) => {
    expect(await during(change, undo, [value(e)])).toEqual(refused);
    expect(await during(change, undo, [value(e)], true)).toEqual({ status: 200, titles: [], unavailable: true });
  });

  it("the session behind a real token is ended: 401 and no note", async () => {
    const pool = e.k.db.pool;
    const tokens = createTokenService({ cfg: e.k.db.cfg, pool: e.k.db.app, clock: e.k.clock, signer: await memorySigner() });
    const searches = new SearchQueue();
    const http = await e.http(undefined, { searches }, tokens);
    const sid = randomBytes(32).toString("base64url");
    await pool.query("insert into oauth_sessions (person_id, client_id, created_at, sid_hash, expires_at) select id, 'ag-all', now(), $2, $3 from persons where person_handle = $1", [e.w.alice, createHash("sha256").update(sid).digest("hex"), new Date(e.k.clock.now().getTime() + 86_400_000)]);
    const bearer = await tokens.issueAccessToken({ handle: e.token(e.w.alice).handle, clientId: "ag-all", sid, orgId: e.w.orgId });
    expect(await changed(() => pool.query("update oauth_sessions set revoked_at = now() where sid_hash = $1", [createHash("sha256").update(sid).digest("hex")]), { http, searches, bearer })).toEqual(refused);
  });

  it("a note is not written either", async () => {
    let write!: () => void;
    const gate = new Promise<void>((r) => (write = r));
    let asked = false;
    const h = await e.http(undefined, { embedder: { modelId: e.embedder.modelId, healthy: () => true, embed: async (texts) => ((asked = true), await gate, e.embedder.embed(texts)) } });
    const count = async () => (await e.k.db.pool.query("select 1 from item_versions")).rowCount;
    const before = await count();
    const answer = h.call("brain_remember", { title: "Late", content: "A late note" }, h.bearer(e.w.alice));
    try {
      await expect.poll(() => asked).toBe(true);
      await e.k.db.pool.query("update oauth_sessions set revoked_at = now() where id = $1", [SESSION]);
      write();
      expect((await answer).status).toBe(401);
      expect(await count()).toBe(before);
    } finally {
      write();
      await e.k.db.pool.query("update oauth_sessions set revoked_at = null where id = $1", [SESSION]);
    }
  });
});
