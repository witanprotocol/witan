// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import pg from "pg";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { BuiltinDirectory } from "../../src/directory/builtin.js";
import { runtimeConfig } from "../../src/db/roles.js";
import { brainGet } from "../../src/tools/get.js";
import { brainRemember } from "../../src/tools/remember.js";
import { brainSearch } from "../../src/tools/search.js";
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
