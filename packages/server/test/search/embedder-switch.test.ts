// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { settleAllAlerts } from "../../src/alerts/raise.js";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import type { Embedder } from "../../src/search/embedder.js";
import { createOpenAiEmbedder } from "../../src/search/openai-embedder.js";
import { createProjection, projectionId, type Projection } from "../../src/search/projection.js";
import { search, SearchUnavailable } from "../../src/search/query.js";
import { startSearchEnv, vectorOf, type SearchEnv } from "../helpers/search.js";

// A change of provider, model ID or vector size marks the projection not ready and rebuilds it (ruling #152; REQ-CRYPT-126).
describe("changing the embedding model", () => {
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
  });

  /** An embedder of `modelId` whose vectors have `dims` numbers (the first `dims` of the test vector, scaled to unit length). */
  class Sized implements Embedder {
    calls = 0;
    constructor(public modelId: string, public dims: number) {}
    healthy = () => true;
    async embed(texts: readonly string[]): Promise<number[][]> {
      this.calls++;
      return texts.map((t) => {
        const v = Array.from({ length: this.dims }, (_, i) => (vectorOf(t)[i % 48] as number) + 0.001);
        const n = Math.hypot(...v);
        return v.map((x) => x / n);
      });
    }
  }
  const projectionOf = (embedder: Embedder): Projection => createProjection({ indexer: e.k.db.indexer, app: e.k.db.app, keys: e.k.keys, ring: e.idxRing, embedder, clock: e.k.clock });
  const state = async () => (await e.k.db.pool.query<{ model_id: string; dimension: number | null; row_count: number }>("select model_id, dimension, row_count from search.state")).rows;
  const dims = async () => (await e.k.db.pool.query<{ d: number }>("select distinct vector_dims(embedding) as d from search.entries")).rows.map((r) => r.d);
  const seed = async () => {
    await e.put({ scope: e.w.scopes.org, kind: "org", writer: e.w.carol, title: "car policy", content: "for everyone" });
    await e.put({ scope: e.w.scopes.org, kind: "org", writer: e.w.carol, title: "travel policy", content: "book early" });
  };

  it("stores the dimension of the vectors with the model ID when a rebuild finishes (null for an empty projection)", async () => {
    const empty = projectionOf(new Sized("model-a", 8));
    expect((await empty.rebuild()).ready).toBe(true);
    expect(await state()).toEqual([{ model_id: projectionId("model-a"), dimension: null, row_count: 0 }]);
    await seed();
    expect((await empty.rebuild()).ready).toBe(true);
    expect(await state()).toEqual([{ model_id: projectionId("model-a"), dimension: 8, row_count: 2 }]);
    expect(await dims()).toEqual([8]);
  });

  it("another model ID is not ready on the existing projection, and the next health check starts a rebuild that makes it ready with the new vectors", async () => {
    await seed();
    const a = projectionOf(new Sized("model-a", 8));
    await a.rebuild();
    expect(await a.ready()).toBe(true);

    const b = projectionOf(new Sized("model-b", 12));
    expect(await b.ready()).toBe(false);
    expect(await b.healthy()).toBe(false); // not ready, and a rebuild starts in the background
    await b.idle();
    expect(await b.ready()).toBe(true);
    expect(await state()).toEqual([{ model_id: projectionId("model-b"), dimension: 12, row_count: 2 }]);
    expect(await dims()).toEqual([12]);
    // The old model is not ready any more: its vectors are gone.
    expect(await a.ready()).toBe(false);
  });

  it("a search after the change answers with the new model, from the rebuilt projection", async () => {
    await seed();
    const b = new Sized("model-b", 12);
    await projectionOf(new Sized("model-a", 8)).rebuild();
    const pb = projectionOf(b);
    await pb.healthy();
    await pb.idle();
    const ctx = await e.ctxFor(e.w.alice);
    try {
      const page = await search(ctx, { embedder: b, alarm: () => undefined }, { query: "car policy", limit: 5, scopeIds: null, after: null });
      expect(page.permits).toHaveLength(2);
    } finally {
      await ctx.abort();
    }
  });

  it("while it is not ready, a search is unavailable and does not call the new embedder", async () => {
    await seed();
    await projectionOf(new Sized("model-a", 8)).rebuild();
    const b = new Sized("model-b", 12);
    const ctx = await e.ctxFor(e.w.alice);
    try {
      await expect(search(ctx, { embedder: b, alarm: () => undefined }, { query: "car", limit: 5, scopeIds: null, after: null })).rejects.toBeInstanceOf(SearchUnavailable);
      expect(b.calls).toBe(0);
    } finally {
      await ctx.abort();
    }
  });

  it("a provider that answers with another vector size under the same model ID makes search unavailable and asks for a rebuild, which then makes it ready", async () => {
    await seed();
    const c = new Sized("model-c", 8);
    const p = projectionOf(c);
    await p.rebuild();
    const ctx = await e.ctxFor(e.w.alice);
    let rebuilds = 0;
    try {
      const ask = () => search(ctx, { embedder: c, alarm: () => undefined, stale: () => { rebuilds++; p.ensure(); } }, { query: "car", limit: 5, scopeIds: null, after: null });
      expect((await ask()).permits.length).toBeGreaterThan(0);
      c.dims = 20; // the endpoint was reconfigured behind the same model name
      await expect(ask()).rejects.toBeInstanceOf(SearchUnavailable);
      expect(rebuilds).toBe(1);
    } finally {
      await ctx.abort();
    }
    await p.idle();
    expect(await state()).toEqual([{ model_id: projectionId("model-c"), dimension: 20, row_count: 2 }]);
    const ctx2 = await e.ctxFor(e.w.alice);
    try {
      expect((await search(ctx2, { embedder: c, alarm: () => undefined }, { query: "car", limit: 5, scopeIds: null, after: null })).permits.length).toBeGreaterThan(0);
    } finally {
      await ctx2.abort();
    }
  });

  // Remy-2: the same scenario against the real openai-compatible embedder (a stub fetch in place of the network). Its size used to be locked at the
  // first response, so after the endpoint changed size every call threw "changed the size" and the rebuild that was asked for could never run.
  it("an openai-compatible embedder whose endpoint changes its vector size makes search unavailable, rebuilds, and then answers again", async () => {
    await seed();
    const dir = await mkdtemp(join(tmpdir(), "witan-switch-"));
    try {
      const apiKeyFile = join(dir, "key");
      await writeFile(apiKeyFile, "sk-test-switch\n");
      const upstream = new Sized("upstream", 8);
      const stub = (async (_url: unknown, init?: { body?: unknown }) => {
        const input = (JSON.parse(String(init?.body)) as { input: string[] }).input;
        const vectors = await upstream.embed(input);
        return new Response(JSON.stringify({ data: vectors.map((embedding, index) => ({ index, embedding })) }), { status: 200, headers: { "content-type": "application/json" } });
      }) as unknown as typeof fetch;
      const c = createOpenAiEmbedder({ baseUrl: "https://embed.example/v1", model: "m", apiKeyFile }, { fetch: stub });
      const p = projectionOf(c);
      await p.rebuild();
      const ctx = await e.ctxFor(e.w.alice);
      let rebuilds = 0;
      try {
        const ask = () => search(ctx, { embedder: c, alarm: () => undefined, stale: () => { rebuilds++; p.ensure(); } }, { query: "car", limit: 5, scopeIds: null, after: null });
        expect((await ask()).permits.length).toBeGreaterThan(0);
        upstream.dims = 20;
        await expect(ask()).rejects.toBeInstanceOf(SearchUnavailable);
        expect(rebuilds).toBe(1);
      } finally {
        await ctx.abort();
      }
      await p.idle();
      expect(await state()).toEqual([{ model_id: projectionId(c.modelId), dimension: 20, row_count: 2 }]);
      const ctx2 = await e.ctxFor(e.w.alice);
      try {
        expect((await search(ctx2, { embedder: c, alarm: () => undefined }, { query: "car", limit: 5, scopeIds: null, after: null })).permits.length).toBeGreaterThan(0);
      } finally {
        await ctx2.abort();
      }
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  // Remy-2 residual, scenario A: the vector column has no fixed size, so a projection that was empty at its last rebuild (dimension null) can later hold
  // vectors of another size than the query's. The SQL then fails with pgvector's "different vector dimensions", and that must start a rebuild.
  it("(A) a projection empty at its last rebuild that later holds vectors of another size: search is unavailable, asks for a rebuild, and the rebuild makes it ready", async () => {
    const c = new Sized("model-g", 20);
    const p = projectionOf(c);
    await p.rebuild();
    expect(await state()).toEqual([{ model_id: projectionId("model-g"), dimension: null, row_count: 0 }]);
    await seed(); // written with the test environment's embedder: another size than c answers
    expect(await dims()).not.toEqual([20]);
    const ctx = await e.ctxFor(e.w.alice);
    let rebuilds = 0;
    try {
      await expect(search(ctx, { embedder: c, alarm: () => undefined, stale: () => { rebuilds++; p.ensure(); } }, { query: "car", limit: 5, scopeIds: null, after: null })).rejects.toBeInstanceOf(SearchUnavailable);
      expect(rebuilds).toBe(1);
    } finally {
      await ctx.abort();
    }
    await p.idle();
    expect(await state()).toEqual([{ model_id: projectionId("model-g"), dimension: 20, row_count: 2 }]);
    const ctx2 = await e.ctxFor(e.w.alice);
    try {
      expect((await search(ctx2, { embedder: c, alarm: () => undefined }, { query: "car", limit: 5, scopeIds: null, after: null })).permits.length).toBeGreaterThan(0);
    } finally {
      await ctx2.abort();
    }
  });

  it("a search that fails for another reason than a vector size mismatch does not start a rebuild", async () => {
    const c = new Sized("model-h", 8);
    const p = projectionOf(c);
    await seed();
    await p.rebuild();
    const ctx = await e.ctxFor(e.w.alice);
    let rebuilds = 0;
    try {
      // The readiness query goes to the real client; the search statement after it times out. A timeout is not a size mismatch.
      const real = ctx.client;
      let first = true;
      const client = {
        query: (...a: unknown[]) => {
          if (first) {
            first = false;
            return (real.query as (...x: unknown[]) => unknown)(...a);
          }
          return Promise.reject(Object.assign(new Error("canceling statement due to statement timeout"), { code: "57014" }));
        },
      };
      const failing = { ...ctx, client } as unknown as typeof ctx;
      await expect(search(failing, { embedder: c, alarm: () => undefined, stale: () => { rebuilds++; } }, { query: "car", limit: 5, scopeIds: null, after: null })).rejects.toBeInstanceOf(SearchUnavailable);
      expect(rebuilds).toBe(0);
    } finally {
      await ctx.abort();
    }
  });

  // Remy-2 residual, scenario B: the endpoint changes size while a rebuild runs (replicas mid-rollout), so the batches of one rebuild differ in size.
  // The rebuild must not mark itself ready on a mixed set.
  it("(B) a rebuild whose batches come back in two sizes ends not ready with a logged reason, and the next rebuild on a steady endpoint is ready", async () => {
    await seed();
    const flaky = new Sized("model-i", 8);
    const steady = flaky.embed.bind(flaky);
    let calls = 0;
    flaky.embed = async (texts) => {
      flaky.dims = calls++ === 0 ? 8 : 12;
      return steady(texts);
    };
    const p = createProjection({ indexer: e.k.db.indexer, app: e.k.db.app, keys: e.k.keys, ring: e.idxRing, embedder: flaky, clock: e.k.clock, batchSize: 1 });
    const r = await p.rebuild();
    expect(r.ready).toBe(false);
    expect(r.reason).toBe("mixed_vector_sizes");
    expect(await state()).toEqual([]);
    expect(await p.ready()).toBe(false);
    flaky.embed = steady;
    flaky.dims = 12;
    const again = await p.rebuild();
    expect(again.ready).toBe(true);
    expect(await state()).toEqual([{ model_id: projectionId("model-i"), dimension: 12, row_count: 2 }]);
    expect(await dims()).toEqual([12]);
  });

  it("an embedder that cannot be reached during the rebuild leaves the projection not ready, never half built", async () => {
    await seed();
    const down = new Sized("model-d", 8);
    down.embed = () => Promise.reject(new Error("the embedding endpoint could not be reached"));
    const p = projectionOf(down);
    await expect(p.rebuild()).rejects.toThrow(/could not be reached/);
    expect(await state()).toEqual([]);
    expect(await p.ready()).toBe(false);
  });
});
