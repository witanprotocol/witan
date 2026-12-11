// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { settleAllAlerts } from "../../src/alerts/raise.js";
import Fastify from "fastify";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import type { Pdp } from "../../src/authz/pdp.js";
import { NOT_FOUND } from "../../src/tools/result.js";
import type { ToolDeps } from "../../src/tools/shared.js";
import { registerTamper } from "../../src/test-seam/tamper.js";
import { startToolEnv, type ToolEnv } from "../helpers/tools.js";

// BP-26 fix round 1, item 6 (Cass I1; REQ-CRYPT-032 item 3): a request that started before a transition committed keeps its old snapshot of the item store
// while the keyring shows the present, so the wrap it looks for may be gone. That is not tampering and must not raise an integrity alert; a wrap that is
// missing while the row has not changed still does.
describe("a read that overlaps a transition raises no false integrity alert", () => {
  let e: ToolEnv;
  beforeAll(async () => {
    e = await startToolEnv();
  });
  afterAll(async () => {
    await e.stop();
  });
  beforeEach(async () => {
    await e.reset();
    e.transitionStep.current = undefined;
    await settleAllAlerts();
    await e.k.db.pool.query("delete from integrity_alerts");
  });

  const alerts = async () => (await settleAllAlerts(), await e.k.db.pool.query<{ kind: string }>("select kind from integrity_alerts order by kind")).rows.map((r) => r.kind);

  /** A decision point that holds the first item check until `release()`, after the request has read its row under its snapshot. */
  function gated() {
    let release!: () => void;
    const gate = new Promise<void>((r) => (release = r));
    let reached!: () => void;
    const at = new Promise<void>((r) => (reached = r));
    const wrapPdp = (inner: Pdp): Pdp => ({
      ...inner,
      evaluations: async (req) => {
        reached();
        await gate;
        return inner.evaluations(req);
      },
    });
    return { wrapPdp, at, release };
  }

  it("brain_get of a version proposed while the request was running: no alert", async () => {
    const id = await e.put({ scope: e.w.scopes.priv.alice, kind: "private", status: "private", writer: e.w.alice, title: "Overlap", content: "c" });
    const g = gated();
    const reading = e.call("brain_get", { item_id: id }, { person: e.w.alice, wrapPdp: g.wrapPdp });
    await g.at;
    const proposed = await e.call("brain_propose", { item_id: id, target_scope_id: e.w.scopes.fin }, { person: e.w.alice });
    expect(proposed.isError, JSON.stringify(proposed.structured)).toBe(false);
    g.release();
    // The version is not served (the wrap it was read under is gone), and no alert is filed. It is exactly what a version that does not exist gives.
    expect(await reading).toEqual(NOT_FOUND);
    expect(await alerts()).toEqual([]);
  });

  // Cass R3-1: the change check asks on its own pool, so a request that holds a connection of the main pool never waits for a second one of it.
  it("the change check runs on its own pool, and while the main pool has no free connection it still gets its answer", async () => {
    const id = await e.put({ scope: e.w.scopes.priv.alice, kind: "private", status: "private", writer: e.w.alice, title: "Pool", content: "c" });
    e.changeQueries.length = 0;
    const g = gated();
    const reading = e.call("brain_get", { item_id: id }, { person: e.w.alice, wrapPdp: g.wrapPdp });
    await g.at;
    expect((await e.call("brain_propose", { item_id: id, target_scope_id: e.w.scopes.fin }, { person: e.w.alice })).isError).toBe(false);
    // Every other connection of the main pool is taken while the reader is held: a second connection of it would wait for the pool's 2 s timeout.
    const taken: Array<{ release: () => void }> = [];
    const free = e.k.db.app.options.max ?? 10;
    for (let i = 0; i < free; i++) {
      if (e.k.db.app.idleCount === 0 && e.k.db.app.totalCount >= free) break;
      taken.push(await e.k.db.app.connect());
    }
    const started = Date.now();
    g.release();
    const out = await reading;
    const took = Date.now() - started;
    for (const c of taken) c.release();
    expect(out).toEqual(NOT_FOUND);
    expect(took).toBeLessThan(1500);
    expect(e.changeQueries.filter((q) => q.includes("witan_version_unchanged"))).toHaveLength(1);
    expect(await alerts()).toEqual([]);
  });

  // Fix round 3, item 2 (Cass I1 rest; REQ-CRYPT-032 item 3): when the row is unchanged the server looks up the wrap once more and uses it if it is there.
  it("a wrap that was gone at the first lookup and is back at the second (propose then withdraw): the version is served, and no alert", async () => {
    const id = await e.put({ scope: e.w.scopes.priv.alice, kind: "private", status: "private", writer: e.w.alice, title: "ABA", content: "c" });
    let misses = 1;
    const missOnce = (ring: ToolDeps["ring"]): ToolDeps["ring"] =>
      new Proxy(ring, {
        get(target, prop, receiver) {
          const member: unknown = Reflect.get(target, prop, receiver);
          if (prop !== "getDataKey" || typeof member !== "function") return member;
          return async (...args: unknown[]) => (misses-- > 0 ? null : (member as (...a: unknown[]) => unknown).apply(target, args));
        },
      });
    const got = await e.call("brain_get", { item_id: id }, { person: e.w.alice, wrapRing: missOnce });
    expect(got.isError, JSON.stringify(got.structured)).toBe(false);
    expect(misses).toBe(-1); // the second lookup happened
    expect(await alerts()).toEqual([]);
  });

  // Cass nit 2 of round 3: `renderItems` (the versions a result links to) does the same second lookup.
  it("a linked version whose wrap was gone at the first lookup and is back at the second is still shown, and no alert", async () => {
    const linked = await e.put({ scope: e.w.scopes.org, kind: "org", status: "published", writer: e.w.alice, title: "Linked", content: "l" });
    const id = await e.put({ scope: e.w.scopes.priv.alice, kind: "private", status: "private", writer: e.w.alice, title: "Linking", content: "c" });
    await e.cite(id, [linked]);
    await e.source(id, linked, "declared", e.w.scopes.org);
    let batches = 0;
    const missFirstBatch = (ring: ToolDeps["ring"]): ToolDeps["ring"] =>
      new Proxy(ring, {
        get(target, prop, receiver) {
          const member: unknown = Reflect.get(target, prop, receiver);
          if (prop !== "getDataKeys" || typeof member !== "function") return member;
          return async (reqs: unknown[]) => {
            batches++;
            return batches === 1 ? reqs.map(() => null) : (member as (...a: unknown[]) => Promise<unknown>).apply(target, [reqs]);
          };
        },
      });
    const got = await e.call("brain_get", { item_id: id }, { person: e.w.alice, wrapRing: missFirstBatch });
    expect(got.isError, JSON.stringify(got.structured)).toBe(false);
    expect(batches).toBeGreaterThanOrEqual(2); // the second lookup happened
    expect(JSON.stringify(got.structured)).toContain(linked);
    expect(await alerts()).toEqual([]);
  });

  it("the check compares the data key ID as well as the row's values", async () => {
    const id = await e.put({ scope: e.w.scopes.priv.alice, kind: "private", status: "private", writer: e.w.alice, title: "Key", content: "c" });
    const row = (await e.k.db.pool.query<{ dek_id: string }>("select dek_id from item_versions where id = $1", [id])).rows[0];
    const ask = async (dek: string) =>
      (await e.k.db.app.query<{ u: boolean }>("select witan_version_unchanged($1, 'private', $2, $3, null, $4) as u", [id, e.w.scopes.priv.alice, e.w.alice, dek])).rows[0]?.u;
    expect(await ask(row?.dek_id ?? "")).toBe(true);
    expect(await ask("another-key-id")).toBe(false);
  });

  it("a wrap that is missing while the row is unchanged is still an alert", async () => {
    const id = await e.put({ scope: e.w.scopes.priv.alice, kind: "private", status: "private", writer: e.w.alice, title: "Gone", content: "c" });
    const app = Fastify();
    registerTamper(app, { pool: e.k.db.pool, keyring: e.kr });
    await app.ready();
    // The wrap now claims another writer than the row: the reader finds no wrap for the row's own values.
    const t = await app.inject({ method: "POST", url: "/__test/tamper", payload: { store: "keyring", versionId: id, set: { writerHandle: e.w.bob } } });
    expect(t.statusCode).toBe(204);
    const got = await e.call("brain_get", { item_id: id }, { person: e.w.alice });
    expect(got.isError).toBe(true);
    expect(await alerts()).toEqual(["item_missing_data_key"]);
    await app.close();
  });
});
