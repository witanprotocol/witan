// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import Fastify from "fastify";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import type { Pdp } from "../../src/authz/pdp.js";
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
    await e.k.db.pool.query("delete from integrity_alerts");
  });

  const alerts = async () => (await e.k.db.pool.query<{ kind: string }>("select kind from integrity_alerts order by kind")).rows.map((r) => r.kind);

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
    await reading;
    expect(await alerts()).toEqual([]);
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
    expect(await alerts()).toEqual(["missing_data_key"]);
    await app.close();
  });
});
