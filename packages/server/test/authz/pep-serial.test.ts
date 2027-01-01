// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { checkVersions, readableScopes } from "../../src/authz/pep.js";
import type { VersionRef } from "../../src/authz/permit.js";
import { snapshotForWrite } from "../../src/items/provenance.js";
import { startSearchEnv, type SearchEnv } from "../helpers/search.js";

// The request's database client runs one query at a time (Task 7 fix; `pg` 9 removes the queue that 8 deprecates). The enforcement point and the
// provenance snapshot share that one client, so they must never have two queries in flight on it.
describe("one query at a time on the request's client", () => {
  let e: SearchEnv;
  beforeAll(async () => {
    e = await startSearchEnv();
  });
  afterAll(async () => {
    await e.stop();
  });

  /** Counts the queries in flight on the client; the decision point holds the same client object, so its queries are counted too. */
  function watch(client: { query: unknown }): { max: () => number; total: () => number; stop: () => void } {
    let inFlight = 0;
    let max = 0;
    let total = 0;
    const original = client.query;
    const real = (original as (...a: unknown[]) => Promise<unknown>).bind(client);
    client.query = (...a: unknown[]) => {
      inFlight++;
      total++;
      max = Math.max(max, inFlight);
      const done = () => void inFlight--;
      const p = real(...a);
      p.then(done, done);
      return p;
    };
    // The client goes back to the pool: it must not keep the counting wrapper.
    return { max: () => max, total: () => total, stop: () => void (client.query = original) };
  }

  it("concurrent enforcement point calls queue instead of overlapping", async () => {
    const ids = await e.bulk(20, { scope: e.w.scopes.org, kind: "org", writer: e.w.carol, text: (i) => `item ${i}` });
    const ctx = await e.ctxFor(e.w.alice);
    let w: ReturnType<typeof watch> | undefined;
    try {
      const refs = await ctx.versionRefs(ids);
      w = watch(ctx.client);
      const [a, b, permits] = await Promise.all([readableScopes(ctx), readableScopes(ctx), checkVersions(ctx, refs)]);
      expect(a).toEqual(b);
      expect(permits).toHaveLength(20);
      expect(w!.total()).toBeGreaterThan(10); // the searches and the check really queried
      expect(w!.max()).toBe(1);
    } finally {
      w?.stop();
      await ctx.abort();
    }
  });

  it("a list of versions takes as many queries for 1,000 as for 10", async () => {
    const { alice, scopes } = e.w;
    await e.k.db.pool.query("insert into scope_stewards (scope_id, person_id) select $1, id from persons where person_handle = $2", [scopes.fin, alice]);
    // Own, group, org and another writer's proposal that names a scope alice stewards (not ready: no such proposal is stored), in turn.
    const list = (n: number): VersionRef[] =>
      Array.from({ length: n }, (_, i): VersionRef => {
        const of = (scopeId: string, status: string, writerHandle = alice, targetScopeId: string | null = null): VersionRef => ({ id: `iv_${i}`, scopeId, status, writerHandle, targetScopeId });
        return [of(scopes.priv.alice, "private"), of(scopes.fin, "published"), of(scopes.org, "published"), of(scopes.priv.carol, "pending", e.w.carol, scopes.fin)][i % 4] as VersionRef;
      });
    const ctx = await e.ctxFor(alice);
    const w = watch(ctx.client);
    try {
      const queries: number[] = [];
      for (const n of [12, 1000]) {
        const before = w.total();
        expect(await checkVersions(ctx, list(n))).toHaveLength((n * 3) / 4);
        queries.push(w.total() - before);
      }
      expect(queries[0]).toBeGreaterThan(0);
      expect(queries[1]).toBe(queries[0]);
    } finally {
      w.stop();
      await ctx.abort();
    }
  });

  it("a decision that timed out still finishes before the next one starts", async () => {
    const ids = await e.bulk(3, { scope: e.w.scopes.org, kind: "org", writer: e.w.carol, text: (i) => `slow ${i}` });
    const ctx = await e.ctxFor(e.w.alice);
    let w: ReturnType<typeof watch> | undefined;
    try {
      const refs = await ctx.versionRefs(ids);
      w = watch(ctx.client);
      const permits = await checkVersions({ ...ctx, timeoutMs: 1 }, refs); // the timeout fires before the query returns: a deny, never an overlap
      expect(permits.length).toBeLessThanOrEqual(3);
      await new Promise((r) => setTimeout(r, 200)); // the abandoned queries finish
      expect(w!.max()).toBe(1);
    } finally {
      w?.stop();
      await ctx.abort();
    }
  });

  it("the provenance snapshot reads its two source tables one after the other", async () => {
    const ctx = await e.ctxFor(e.w.alice);
    let w: ReturnType<typeof watch> | undefined;
    try {
      w = watch(ctx.client);
      await snapshotForWrite(ctx.client, { person: ctx.person, privateScopeId: ctx.privateScopeId, declared: [{ versionId: "iv_none", recordedScopeId: ctx.privateScopeId }] });
      expect(w!.total()).toBeGreaterThan(2);
      expect(w!.max()).toBe(1);
    } finally {
      w?.stop();
      await ctx.abort();
    }
  });
});
