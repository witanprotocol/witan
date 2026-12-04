// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import pg from "pg";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { BuiltinDirectory } from "../../src/directory/builtin.js";
import { runtimeConfig } from "../../src/db/roles.js";
import { brainGet } from "../../src/tools/get.js";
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
    small = new pg.Pool({ connectionString: runtimeConfig(e.k.db.cfg).databaseUrl, max: 2, connectionTimeoutMillis: 1500 });
  });
  afterAll(async () => {
    await small.end().catch(() => undefined);
    await e.stop();
  });
  beforeEach(async () => {
    await e.reset();
  });

  it("every call is answered and none waits for the connect timeout", async () => {
    const id = await e.put({ scope: e.w.scopes.org, kind: "org", writer: e.w.carol, title: "Handbook", content: "Use the paper forms" });
    const deps = e.depsFor();
    // As in the running server, the directory reads through the same pool as the request.
    const tight = { ...deps, context: { ...deps.context, pool: small, directory: new BuiltinDirectory(small) } };
    const token = e.token(e.w.bob);
    const started = Date.now();
    const answers = await Promise.all(Array.from({ length: 12 }, (_, i) => (i % 2 === 0 ? brainGet(tight, token, { item_id: id }) : brainSearch(tight, token, { query: "paper forms" }))));
    expect(answers.filter((a) => a.isError).map((a) => a.structured)).toEqual([]);
    expect(e.logs.filter((l) => l.startsWith("context unavailable"))).toEqual([]);
    expect(Date.now() - started, "no call waited for the connect timeout").toBeLessThan(1500);
  });
});
