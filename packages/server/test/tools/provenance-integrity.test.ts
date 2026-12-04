// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import Fastify, { type FastifyInstance } from "fastify";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { registerTamper } from "../../src/test-seam/tamper.js";
import { startToolEnv, type ToolEnv } from "../helpers/tools.js";

// REQ-RET-007, REQ-CRYPT-122, TC-CRYPT-006: a source version appears in a wire item's provenance only if the reader may read it AND its wrap matches its
// row. A row that a database writer changed so that it looks readable counts as not visible: the source is left out with no marker, so the answer
// is the same as for a source the reader genuinely may not read.
describe("wire provenance leaves out sources whose wrap does not match their row", () => {
  let e: ToolEnv;
  let tamper: FastifyInstance;
  beforeAll(async () => {
    e = await startToolEnv();
    tamper = Fastify();
    registerTamper(tamper, { pool: e.k.db.pool, keyring: e.kr });
  });
  afterAll(async () => {
    await tamper.close();
    await e.stop();
  });
  beforeEach(async () => {
    await e.reset();
  });

  const org = (title: string) => e.put({ scope: e.w.scopes.org, kind: "org", writer: e.w.carol, title, content: `${title} body` });
  const change = async (store: "item" | "keyring", versionId: string, set: Record<string, unknown>) =>
    expect((await tamper.inject({ method: "POST", url: "/__test/tamper", payload: { store, versionId, set } })).statusCode).toBe(204);

  /** Bob's view of the provenance of a published item that cites and observed exactly these versions. */
  const provenanceOf = async (sources: string[]) => {
    const p = await org(`Report ${Math.random().toString(36).slice(2, 8)}`);
    await e.cite(p, sources);
    for (const s of sources) await e.source(p, s, "observed", e.w.scopes.org);
    const got = await e.call("brain_get", { item_id: p }, { person: e.w.bob });
    expect(got.isError).toBe(false);
    const item = (got.structured as { item: { provenance: { sources: Array<{ item_id: string }>; observed_sources?: Array<{ item_id: string }> } } }).item;
    return { cited: item.provenance.sources.map((s) => s.item_id), observed: (item.provenance.observed_sources ?? []).map((s) => s.item_id) };
  };

  it("baseline: a readable source is listed, a genuinely hidden one is not (and leaves no marker)", async () => {
    const readable = await org("Readable source");
    const hidden = await e.put({ scope: e.w.scopes.priv.carol, kind: "private", writer: e.w.carol, title: "Hidden source", content: "private" });
    const seen = await provenanceOf([readable, hidden]);
    expect(seen).toEqual({ cited: [readable], observed: [readable] });
  });

  const cases: Array<[string, (id: string) => Promise<void>]> = [
    ["the wrap's scope changed", (id) => change("keyring", id, { scopeId: "sc_elsewhere_0000000000000000" })],
    ["the wrap's writer value changed", (id) => change("keyring", id, { writerHandle: "ph_someone_else" })],
    ["the wrap's layout is one the server does not know", (id) => change("keyring", id, { layout: 99 })],
  ];
  for (const [name, tamperIt] of cases) {
    it(`omits a readable-looking source when ${name}, like a hidden one`, async () => {
      const keep = await org("Keep");
      const bad = await org("Tampered source");
      const before = await provenanceOf([keep, bad]);
      expect(before.cited, "control: before the change both are listed").toEqual([keep, bad]);
      expect([...before.observed].sort()).toEqual([keep, bad].sort());
      await tamperIt(bad);
      const hidden = await e.put({ scope: e.w.scopes.priv.carol, kind: "private", writer: e.w.carol, title: "Genuinely hidden", content: "private" });
      const tampered = await provenanceOf([keep, bad]);
      const genuine = await provenanceOf([keep, hidden]);
      expect(tampered).toEqual({ cited: [keep], observed: [keep] });
      expect(tampered).toEqual(genuine);
    });
  }

  it("omits a private version whose row was changed to look published in the org scope", async () => {
    const keep = await org("Keep");
    const priv = await e.put({ scope: e.w.scopes.priv.alice, kind: "private", writer: e.w.alice, title: "Alice private", content: "mine" });
    await change("item", priv, { scopeId: e.w.scopes.org, status: "published" });
    const tampered = await provenanceOf([keep, priv]);
    expect(tampered).toEqual({ cited: [keep], observed: [keep] });
  });

  // TC-CRYPT-006 matching runs (run 6): the database writer changes the row AND the wrap's bound values to agree. The values match, but the wrap was
  // sealed with the old ones in its AAD, so it does not authenticate (REQ-CRYPT-122): the source is left out like a hidden one.
  it("omits a source whose row and wrap were changed together, because the wrap no longer authenticates", async () => {
    const keep = await org("Keep");
    const fin = () => e.put({ scope: e.w.scopes.fin, kind: "group", writer: e.w.carol, title: "Finance only", content: "finance body" });
    const hidden = await fin();
    const genuine = await provenanceOf([keep, hidden]);
    expect(genuine, "control: bob is not in G-fin, so the source is hidden").toEqual({ cited: [keep], observed: [keep] });
    const moved = await fin();
    await change("item", moved, { scopeId: e.w.scopes.org });
    await change("keyring", moved, { scopeId: e.w.scopes.org });
    const tampered = await provenanceOf([keep, moved]);
    expect(tampered).toEqual({ cited: [keep], observed: [keep] });
    expect(tampered).toEqual(genuine);
  });

  it("an intact source stays listed after an unrelated version is tampered", async () => {
    const a = await org("A");
    const b = await org("B");
    await change("keyring", b, { layout: 99 });
    expect(await provenanceOf([a])).toEqual({ cited: [a], observed: [a] });
  });
});
