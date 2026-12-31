// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import pg from "pg";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { BuiltinDirectory, newPersonHandle } from "../../src/directory/builtin.js";
import { runtimeConfig } from "../../src/db/roles.js";
import { SearchQueue } from "../../src/search/queue.js";
import { brainGet } from "../../src/tools/get.js";
import { brainRemember } from "../../src/tools/remember.js";
import { brainSearch } from "../../src/tools/search.js";
import { insertBareUser } from "../helpers/accounts.js";
import { startToolEnv, type ToolEnv } from "../helpers/tools.js";

// Final review round 1 (Rex-2): a request that holds a pool connection must never wait for a second one from the same pool. At the pool's maximum
// every request would hold its connection while waiting for another, and all of them would wait for the connect timeout and answer `unavailable`.
// A pool of 2 connections and 12 calls at once makes that certain instead of a matter of timing.
describe("many calls at once on a small pool", () => {
  let e: ToolEnv;
  let small: pg.Pool;
  beforeAll(async () => {
    e = await startToolEnv();
    small = new pg.Pool({ connectionString: runtimeConfig(e.k.db.cfg).databaseUrl, max: 2, connectionTimeoutMillis: 4000 });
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
  const LIMITS = { callsPerMinute: 1000, callsPerDay: 1000, writesPerMinute: 1000, writesPerDay: 1000, rejectsPerHour: 1000 };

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
});
