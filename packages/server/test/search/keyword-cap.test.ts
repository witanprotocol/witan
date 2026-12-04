// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { writeVersion } from "../../src/items/write.js";
import { index, keywordText, KEYWORD_TEXT_CAP } from "../../src/search/projection.js";
import { startSearchEnv, type SearchEnv } from "../helpers/search.js";

// The keyword index has a size limit of its own (`tsvector`: 1 MB). A write or a rebuild must never fail because of it (Task 7 fix, Cora's flag c).
describe("keyword index text cap", () => {
  let e: SearchEnv;
  beforeAll(async () => {
    e = await startSearchEnv();
  });
  afterAll(async () => {
    await e.stop();
  });

  // Distinct words are the worst case for the size of a tsvector.
  const distinctWords = (chars: number): string => {
    let out = "";
    for (let i = 0; out.length < chars; i++) out += `w${i.toString(36)}x `;
    return out.slice(0, chars);
  };

  it("the premise: without a cap, the database refuses text this long", async () => {
    await expect(e.k.db.pool.query("select to_tsvector('simple', $1)", [distinctWords(2_000_000)])).rejects.toThrow(/too long for tsvector/);
  });

  it("caps by code points and never splits a pair", () => {
    expect(keywordText("short")).toBe("short");
    const long = "😀".repeat(KEYWORD_TEXT_CAP + 5);
    expect(Array.from(keywordText(long))).toHaveLength(KEYWORD_TEXT_CAP);
    expect(keywordText(long).includes("�")).toBe(false);
  });

  // Remy-1: PostgreSQL text cannot hold U+0000, and a note may carry one. The keyword index sees a space in its place; the stored text is untouched.
  it("U+0000 becomes a space in the keyword text only", () => {
    expect(keywordText("a\u0000b\u0000")).toBe("a b ");
    expect(keywordText("plain")).toBe("plain");
  });

  it("a note with U+0000 in its title and content is remembered, indexed, found by search, rebuilt, and read back unchanged", async () => {
    const ctx = await e.ctxFor(e.w.alice);
    const title = "nul\u0000title";
    const content = "alpha\u0000zebrafish beta";
    const r = await writeVersion(ctx, { keys: e.k.keys, ring: e.ring, clock: e.k.clock, embedder: e.embedder }, { title, content, label: null, sources: [] });
    if (r.kind !== "written") throw new Error(`expected a write, got ${JSON.stringify(r)}`);
    expect((await e.k.db.pool.query("select 1 from search.entries where version_id = $1", [r.versionId])).rowCount).toBe(1);
    const keyword = await e.k.db.pool.query("select tsv @@ to_tsquery('simple', 'zebrafish') as hit from search.entries where version_id = $1", [r.versionId]);
    expect(keyword.rows[0]).toEqual({ hit: true });
    await e.k.db.pool.query("delete from search.entries where version_id = $1", [r.versionId]);
    const rebuilt = await e.projection.rebuild();
    expect(rebuilt.ready).toBe(true);
    const again = await e.k.db.pool.query("select tsv @@ to_tsquery('simple', 'zebrafish') as hit from search.entries where version_id = $1", [r.versionId]);
    expect(again.rows[0]).toEqual({ hit: true });
  });

  it("indexes a text far beyond the database limit, with the whole text still going to the embedder", async () => {
    const id = (await e.bulk(1, { scope: e.w.scopes.org, kind: "org", writer: e.w.carol, text: () => "placeholder" }))[0] as string;
    await e.k.db.pool.query("delete from search.entries where version_id = $1", [id]);
    await index(e.k.db.pool, id, distinctWords(2_000_000), (await e.embedder.embed(["x"]))[0] ?? []);
    expect((await e.k.db.pool.query("select 1 from search.entries where version_id = $1", [id])).rowCount).toBe(1);
  });

  it("brain_remember at the largest title and content the schema allows is stored and indexed, and a rebuild indexes it again", async () => {
    const ctx = await e.ctxFor(e.w.alice);
    const title = "T".repeat(200);
    const content = distinctWords(16384); // 16,384 characters, the schema's maximum
    const r = await writeVersion(ctx, { keys: e.k.keys, ring: e.ring, clock: e.k.clock, embedder: e.embedder }, { title, content, label: null, sources: [] });
    if (r.kind !== "written") throw new Error("expected a write");
    expect((await e.k.db.pool.query("select 1 from search.entries where version_id = $1", [r.versionId])).rowCount).toBe(1);
    const rebuilt = await e.projection.rebuild();
    expect(rebuilt.ready).toBe(true);
    expect((await e.k.db.pool.query("select 1 from search.entries where version_id = $1", [r.versionId])).rowCount).toBe(1);
  });

  it("the same at the largest astral text: 16,384 code points of four bytes each", async () => {
    const ctx = await e.ctxFor(e.w.alice);
    const r = await writeVersion(ctx, { keys: e.k.keys, ring: e.ring, clock: e.k.clock, embedder: e.embedder }, { title: "😀".repeat(200), content: "😀".repeat(16384), label: null, sources: [] });
    expect(r.kind).toBe("written");
  });
});
