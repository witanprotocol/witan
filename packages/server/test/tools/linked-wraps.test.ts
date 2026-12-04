// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import type { Pool } from "pg";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { startToolEnv, type ToolEnv } from "../helpers/tools.js";

// Final review round 1 (Cass I-F3, Sol-1): the wrap check of the versions a result links to costs a fixed number of keyring queries, however many
// versions it links to. Until then it was one query per version (two for a person-wrapped one), all at once on the shared keyring pool, so a note
// with a few thousand observed sources starved every other request of keyring connections.
describe("the wrap check of linked versions is batched", () => {
  let e: ToolEnv;
  beforeAll(async () => {
    e = await startToolEnv();
  });
  afterAll(async () => {
    await e.stop();
  });
  beforeEach(async () => {
    await e.reset();
  });
  afterEach(() => {
    vi.restoreAllMocks();
  });

  const SOURCES = 120;

  it("reads a note with many observed sources, shared and person-wrapped, with a handful of keyring queries", async () => {
    const shared: string[] = [];
    const own: string[] = [];
    for (let i = 0; i < SOURCES / 2; i += 1) shared.push(await e.put({ scope: e.w.scopes.org, kind: "org", writer: e.w.carol, title: `Shared ${i}`, content: "s" }));
    for (let i = 0; i < SOURCES / 2; i += 1) own.push(await e.put({ scope: e.w.scopes.priv.alice, kind: "private", writer: e.w.alice, title: `Own ${i}`, content: "o" }));
    const note = await e.put({ scope: e.w.scopes.priv.alice, kind: "private", writer: e.w.alice, title: "Report", content: "r" });
    for (const s of shared) await e.source(note, s, "observed", e.w.scopes.org);
    for (const s of own) await e.source(note, s, "observed", e.w.scopes.priv.alice);

    const ringPool = (e.ring as unknown as { pool: Pool }).pool;
    const queries = vi.spyOn(ringPool, "query");
    const got = await e.call("brain_get", { item_id: note }, { person: e.w.alice });
    expect(got.isError, JSON.stringify(got.structured)).toBe(false);
    const item = (got.structured as { item: { provenance: { observed_sources?: Array<{ item_id: string }> } } }).item;
    expect(item.provenance.observed_sources ?? []).toHaveLength(SOURCES);
    expect(queries.mock.calls.length, "keyring queries for the whole call").toBeLessThanOrEqual(8);
  });
});
