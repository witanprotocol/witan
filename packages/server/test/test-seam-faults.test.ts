// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import Fastify, { type FastifyInstance } from "fastify";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import type { Pdp } from "../src/authz/pdp.js";
import type { KeyProvider } from "../src/crypto/provider.js";
import type { Directory, PersonHandle } from "../src/directory/types.js";
import type { Embedder } from "../src/search/embedder.js";
import { Faults, registerFaults, wrapDirectory, wrapEmbedder, wrapHealth, wrapPdp, wrapProvider } from "../src/test-seam/faults.js";
import { UNAVAILABLE } from "../src/tools/result.js";
import { startToolEnv, type ToolEnv } from "./helpers/tools.js";

const evaluation = (id: string) => ({ evaluations: [{ subject: { type: "user", id: "p" }, action: { name: "read" }, resource: { type: "item", id, properties: { scope: "s", status: "published", writer: "w" } }, context: {} }], options: { evaluations_semantic: "deny_on_first_deny" } }) as never;
const search = (type: "user" | "agent") => ({ subject: { type, id: "x" }, action: { name: "read" }, resource: { type: "scope" }, context: {} }) as never;

describe("test seam: fault wrappers", () => {
  const faults = new Faults();
  afterEach(() => {
    faults.clear();
    vi.useRealTimers();
  });

  /** A decision point that answers fine and records what it was asked. */
  const inner = () => {
    const asked: unknown[] = [];
    const pdp: Pdp = {
      evaluations: async (r) => (asked.push(r), { evaluations: [{ decision: true }, { decision: true }] }),
      searchResources: async (r) => (asked.push(r), { results: [], page: {} }),
      health: async () => true,
    };
    return { pdp, asked };
  };
  const fault = (f: Parameters<Faults["set"]>[0]) => faults.set(f);

  it("decision point, error and http_500: every call fails, the health check too", async () => {
    for (const mode of ["error", "http_500"] as const) {
      fault({ target: "decision_point", mode });
      const p = wrapPdp(faults)(inner().pdp);
      await expect(p.evaluations(evaluation("ver_a"))).rejects.toThrow(/injected fault/);
      await expect(p.searchResources(search("user"))).rejects.toThrow(/injected fault/);
      await expect(p.health()).rejects.toThrow(/injected fault/);
    }
  });

  it("decision point, timeout: answers after the caller's bound, then fails", async () => {
    vi.useFakeTimers();
    fault({ target: "decision_point", mode: "timeout" });
    const p = wrapPdp(faults)(inner().pdp);
    const r = expect(p.evaluations(evaluation("ver_a"))).rejects.toThrow(/injected fault/);
    await vi.advanceTimersByTimeAsync(2_000);
    let settled = false;
    void r.then(() => (settled = true));
    await vi.advanceTimersByTimeAsync(0);
    expect(settled).toBe(false);
    await vi.advanceTimersByTimeAsync(1_000);
    await r;
  });

  it("failFromCall counts Resource Search calls only, per subject, and leaves evaluations and health alone", async () => {
    fault({ target: "decision_point", mode: "error", failFromCall: 2 });
    const p = wrapPdp(faults)(inner().pdp);
    await expect(p.evaluations(evaluation("ver_a"))).resolves.toBeDefined();
    await expect(p.health()).resolves.toBe(true);
    await expect(p.searchResources(search("user"))).resolves.toBeDefined(); // user page 1
    await expect(p.searchResources(search("agent"))).resolves.toBeDefined(); // agent page 1
    await expect(p.searchResources(search("user"))).rejects.toThrow(/injected fault/); // user page 2
    await expect(p.searchResources(search("agent"))).rejects.toThrow(/injected fault/); // agent page 2
    // The count is per request: a new wrapped decision point starts again.
    await expect(wrapPdp(faults)(inner().pdp).searchResources(search("user"))).resolves.toBeDefined();
  });

  it("appliesTo item_evaluations: only evaluations that name an item fail, not the write-target checks, the searches or the health check", async () => {
    fault({ target: "decision_point", mode: "error", appliesTo: "item_evaluations" });
    const p = wrapPdp(faults)(inner().pdp);
    await expect(p.evaluations(evaluation("new"))).resolves.toBeDefined();
    await expect(p.evaluations(evaluation("ver_a"))).rejects.toThrow(/injected fault/);
    await expect(p.searchResources(search("user"))).resolves.toBeDefined();
    await expect(p.health()).resolves.toBe(true);
  });

  it("respond: the decision point answers every call with the body, a Resource Search too, unless appliesTo limits it to item evaluations", async () => {
    const body = { evaluations: [{ decision: true }, { decision: true }, { decision: true }] };
    fault({ target: "decision_point", mode: "respond", response: body });
    const p = wrapPdp(faults)(inner().pdp);
    await expect(p.evaluations(evaluation("ver_a"))).resolves.toEqual(body);
    await expect(p.searchResources(search("user"))).resolves.toEqual(body); // a wrong-shaped answer to a search: the server must treat it as a failure
    await expect(p.health()).resolves.toBe(true);
    fault({ target: "decision_point", mode: "respond", response: body, appliesTo: "item_evaluations" });
    await expect(p.evaluations(evaluation("ver_a"))).resolves.toEqual(body);
    await expect(p.evaluations(evaluation("new"))).resolves.toEqual({ evaluations: [{ decision: true }, { decision: true }] });
    await expect(p.searchResources(search("user"))).resolves.toEqual({ results: [], page: {} });
  });

  it("the page size setting reaches Resource Search as the page limit, and null takes it away", async () => {
    const { pdp, asked } = inner();
    const p = wrapPdp(faults)(pdp);
    faults.pageSize = 1;
    await p.searchResources(search("user"));
    expect(asked.at(-1)).toMatchObject({ page: { limit: 1 } });
    faults.pageSize = null;
    await p.searchResources(search("user"));
    expect((asked.at(-1) as { page?: unknown }).page).toBeUndefined();
  });

  it("directory: fails from the call named, or answers with the given facts; sign-in is left alone", async () => {
    const real: Directory = { authenticate: async () => "ph_x" as PersonHandle, lookupAccount: async () => null, verifyPassword: async () => false, facts: async () => ({ status: "active", groupIds: [] }) };
    const d = wrapDirectory(faults)(real);
    fault({ target: "directory", mode: "error", failFromCall: 2 });
    await expect(d.facts("ph_a" as PersonHandle)).resolves.toEqual({ status: "active", groupIds: [] });
    await expect(d.facts("ph_a" as PersonHandle)).rejects.toThrow(/injected fault/);
    await expect(d.authenticate("a", "b")).resolves.toBe("ph_x");
    fault({ target: "directory", mode: "respond", response: { status: "disabled", groupIds: [] } });
    await expect(d.facts("ph_a" as PersonHandle)).resolves.toEqual({ status: "disabled", groupIds: [] });
    faults.clear();
    await expect(d.facts("ph_a" as PersonHandle)).resolves.toEqual({ status: "active", groupIds: [] });
  });

  it("embedder: unhealthy and failing while the fault is on, the model ID unchanged", async () => {
    const real: Embedder = { modelId: "m1", healthy: () => true, embed: async (t) => t.map(() => [1]) };
    const e = wrapEmbedder(faults)(real);
    expect(e.modelId).toBe("m1");
    expect(await e.healthy?.()).toBe(true);
    fault({ target: "embedder", mode: "error" });
    expect(await e.healthy?.()).toBe(false);
    await expect(e.embed(["x"])).rejects.toThrow(/injected fault/);
    faults.clear();
    await expect(e.embed(["x"])).resolves.toEqual([[1]]);
  });

  it("key provider: every call fails while the fault is on", () => {
    const real = { type: "local", currentKekId: () => "k1", wrap: () => ({ blob: Buffer.alloc(0), kekId: "k1", kekVersion: 1 }), unwrap: () => ({}) as never, describe: () => ({}) as never } as KeyProvider;
    const p = wrapProvider(faults)(real);
    expect(p.currentKekId()).toBe("k1");
    fault({ target: "key_provider", mode: "error" });
    expect(() => p.currentKekId()).toThrow(/injected fault/);
    expect(() => p.wrap(Buffer.alloc(32), { orgId: "o", orgKeyVersion: 1 })).toThrow(/injected fault/);
    expect(() => p.unwrap("k1", 1, Buffer.alloc(0), { orgId: "o", orgKeyVersion: 1 })).toThrow(/injected fault/);
    expect(p.describe()).toBeDefined();
  });

  it("projection: reads as not ready while the fault is on", async () => {
    const h = wrapHealth(faults)({ embedder: () => true, projection: () => true });
    expect(await h.projection()).toBe(true);
    fault({ target: "projection", mode: "error" });
    expect(await h.projection()).toBe(false);
    expect(h.embedder()).toBe(true);
  });
});

describe("test seam: fault routes and the tools", () => {
  let e: ToolEnv;
  let app: FastifyInstance;
  const faults = new Faults();

  beforeAll(async () => {
    e = await startToolEnv();
    app = Fastify();
    registerFaults(app, { pool: e.k.db.pool, faults });
  });
  afterAll(async () => {
    await app.close();
    await e.stop();
  });
  beforeEach(async () => {
    await e.reset();
  });
  afterEach(async () => {
    await app.inject({ method: "DELETE", url: "/__test/faults" });
  });

  const post = async (payload: unknown) => (await app.inject({ method: "POST", url: "/__test/faults", payload: payload as object })).statusCode;
  const bob = (tool: "brain_search" | "brain_get", args: unknown) => e.call(tool, args, { person: e.w.bob, wrapPdp: wrapPdp(faults) });
  const org = (title: string, content: string) => e.put({ scope: e.w.scopes.org, kind: "org", writer: e.w.carol, title, content });

  it("accepts a fault, the page size setting and a clear; refuses what it does not know", async () => {
    expect(await post({ target: "decision_point", mode: "error", failFromCall: 2 })).toBe(204);
    expect(faults.get("decision_point")).toMatchObject({ mode: "error", failFromCall: 2 });
    expect(await post({ setting: "resource_search_page_size", value: 1 })).toBe(204);
    expect(faults.pageSize).toBe(1);
    expect(await post({ setting: "resource_search_page_size", value: null })).toBe(204);
    expect(faults.pageSize).toBeNull();
    expect(await post({ setting: "resource_search_page_size", value: 0 })).toBe(400);
    expect(await post({ target: "bogus", mode: "error" })).toBe(400);
    expect(await post({ target: "directory", mode: "melt" })).toBe(400);
    expect(await post({ target: "decision_point", mode: "respond" })).toBe(400); // respond needs a response
    expect(await post({ target: "embedder", mode: "error", failFromCall: 2 })).toBe(400); // counted calls: decision point and directory only
    expect(await post({ target: "directory", mode: "error", appliesTo: "item_evaluations" })).toBe(400);
    expect(await post({ target: "decision_point", mode: "error", failFromCall: 0 })).toBe(400);
    expect((await app.inject({ method: "DELETE", url: "/__test/faults" })).statusCode).toBe(204);
    expect(faults.get("decision_point")).toBeUndefined();
  });

  it("TC-LEAK-062 shape: with page size 1, page 1 succeeds and page 2 fails, and brain_search is unavailable with no data", async () => {
    await org("Expense policy", "Receipts above fifty euro need approval");
    expect(await post({ setting: "resource_search_page_size", value: 1 })).toBe(204);
    const paged = await bob("brain_search", { query: "expense receipts" });
    expect(paged.isError).toBe(false); // several pages, all answered: the result is the same as without the setting
    expect(JSON.stringify(paged.structured)).toContain("Expense policy");
    expect(await post({ target: "decision_point", mode: "error", failFromCall: 2 })).toBe(204);
    expect(await bob("brain_search", { query: "expense receipts" })).toBe(UNAVAILABLE);
  });

  it("a decision point that fails only item evaluations lets the context check pass and still returns nothing for a named item", async () => {
    const id = await org("Holiday calendar", "Closed on the first of May");
    expect(await post({ target: "decision_point", mode: "error", appliesTo: "item_evaluations" })).toBe(204);
    const got = await bob("brain_get", { item_id: id });
    expect(got).not.toBe(UNAVAILABLE); // the context check succeeded
    expect(JSON.stringify(got.structured)).not.toContain("Holiday calendar");
  });

  it("TC-LEAK-039 shape: a decision point that answers a malformed body fails the context check (unavailable); limited to item evaluations it denies (not found)", async () => {
    const id = await org("Fire drill plan", "Meet at the north car park");
    for (const response of [{ evaluations: [{}, {}] }, { evaluations: [{ decision: true }] }, { evaluations: [{ decision: true, context: { unexpected: 1 } }, { decision: true, context: { unexpected: 1 } }] }]) {
      expect(await post({ target: "decision_point", mode: "respond", response })).toBe(204);
      expect(await bob("brain_get", { item_id: id }), JSON.stringify(response)).toBe(UNAVAILABLE);
      expect(await post({ target: "decision_point", mode: "respond", response, appliesTo: "item_evaluations" })).toBe(204);
      const got = await bob("brain_get", { item_id: id });
      expect(got, JSON.stringify(response)).not.toBe(UNAVAILABLE);
      expect(JSON.stringify(got.structured)).not.toContain("Fire drill plan");
    }
  });

  it.each(["read_log_write", "read_audit_write"])("%s: the version is not returned when that record of the read cannot be written, and a clear lets it through", async (target) => {
    await org("Travel policy", "Book trains first");
    expect(await post({ target, mode: "error" })).toBe(204);
    expect(await bob("brain_search", { query: "travel trains" })).toBe(UNAVAILABLE);
    expect((await e.k.db.pool.query("select 1 from pg_trigger where tgname = 'witan_seam_fault'")).rowCount).toBeGreaterThan(0); // on the table and every partition
    await app.inject({ method: "DELETE", url: "/__test/faults" });
    expect(await e.k.db.pool.query("select 1 from pg_trigger where tgname = 'witan_seam_fault'")).toMatchObject({ rowCount: 0 });
    expect((await bob("brain_search", { query: "travel trains" })).isError).toBe(false);
  });

  it("projection: the projection store refuses inserts while the fault is on, so a write is unavailable and stores nothing", async () => {
    const before = (await e.k.db.pool.query("select count(*)::int as n from item_versions")).rows[0].n;
    expect(await post({ target: "projection", mode: "error" })).toBe(204);
    expect(await e.call("brain_remember", { title: "Security policy", content: "Lock your screen" }, { person: e.w.bob })).toBe(UNAVAILABLE);
    expect((await e.k.db.pool.query("select count(*)::int as n from item_versions")).rows[0].n).toBe(before);
    await app.inject({ method: "DELETE", url: "/__test/faults" });
    expect((await e.call("brain_remember", { title: "Security policy", content: "Lock your screen" }, { person: e.w.bob })).isError).toBe(false);
  });
});
