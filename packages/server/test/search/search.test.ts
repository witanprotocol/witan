// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import type { Pdp } from "../../src/authz/pdp.js";
import { wholeForms } from "../../src/search/projection.js";
import { decidingForms, search, SearchUnavailable, type SearchRequest } from "../../src/search/query.js";
import { startSearchEnv, type SearchEnv } from "../helpers/search.js";

// Search ranking and filtering (Task 6; REQ-RET-001 to 005, 012, REQ-AUTHZ-020, 021, 038, REQ-TOOL-202).
//
// THE MATCHING RULE of slice 2a (stated for Cora and Kai): every version the caller may see and that has a projection row is a candidate and a
// match (REQ-RET-012 allows a vector ranker to treat every candidate as a match). The vector ranking orders all of them by cosine distance. The
// keyword ranking orders those whose text contains at least one word of the query (`simple` configuration, any word, no stemming) by `ts_rank_cd`
// of that document alone. The two ranks are fused by reciprocal rank fusion (k = 60); a version with no keyword hit still appears, ranked by
// the vector half only. A search never comes back empty because no word matched while visible versions exist.
describe("search: filtering before ranking", () => {
  let e: SearchEnv;

  beforeAll(async () => {
    e = await startSearchEnv();
  });
  afterAll(async () => {
    await e.stop();
  });
  beforeEach(async () => {
    await e.k.db.pool.query("delete from search.entries");
    await e.k.db.pool.query("delete from item_versions");
    await e.markReady();
  });
  // A defence-in-depth deny in the search path is an invariant violation: it fails the suite wherever it happens.
  afterEach(() => {
    expect(e.alarms).toEqual([]);
  });

  async function run(person: string, r: Partial<SearchRequest> & { query: string }, agent?: string) {
    const ctx = await e.ctxFor(person, agent);
    try {
      const page = await search(ctx, e.deps, { limit: 10, scopeIds: null, after: null, ...r });
      return { ids: page.permits.map((p) => p.id), next: page.next };
    } finally {
      await ctx.abort();
    }
  }
  const org = () => e.w.scopes.org;

  it("1,000 hidden items nearer in vector space and 1,000 that rank higher by keyword do not change what three visible items return", async () => {
    const a = await e.put({ scope: org(), kind: "org", writer: e.w.carol, title: "car wash schedule", content: "weekly" });
    const b = await e.put({ scope: org(), kind: "org", writer: e.w.carol, title: "automobile maintenance log", content: "monthly" });
    const c = await e.put({ scope: org(), kind: "org", writer: e.w.carol, title: "garden tools inventory", content: "yearly" });
    const nearer = await e.bulk(1000, { scope: e.w.scopes.other, kind: "group", writer: e.w.carol, text: (i) => `automobile automobile automobile n${i}` });
    const keyword = await e.bulk(1000, { scope: e.w.scopes.fin, kind: "group", writer: e.w.carol, text: (i) => `car car car car car car car car car k${i} notes` });

    const withHidden = await run(e.w.bob, { query: "car", limit: 3 });
    expect([...withHidden.ids].sort()).toEqual([a, b, c].sort());
    expect(withHidden.next).toBeNull();

    // The same answer, in the same order, as a deployment that holds only the three.
    await e.k.db.pool.query("delete from search.entries where version_id = any($1::text[])", [[...nearer, ...keyword]]);
    await e.k.db.pool.query("delete from item_versions where id = any($1::text[])", [[...nearer, ...keyword]]);
    expect(await run(e.w.bob, { query: "car", limit: 3 })).toEqual(withHidden);
  });

  // TC-LEAK-076 control, run 6: the score is a number of 7 or 8 digits. Ordering by the text of the score put a 7-digit score ("8064516") above an
  // 8-digit one ("30679156"), so a weak vector-only match came first.
  it("orders by the numeric score: matches with a keyword and a near vector rank above many vector-only matches with a 7-digit score", async () => {
    const strong = await e.bulk(3, { scope: org(), kind: "org", writer: e.w.carol, text: (i) => `umbral heron cadastre umbral heron cadastre strong${i}` });
    await e.bulk(60, { scope: org(), kind: "org", writer: e.w.carol, text: (i) => `garden allotment shed potatoes filler${i}` });
    const first = await run(e.w.bob, { query: "umbral heron cadastre", limit: 3 });
    expect([...first.ids].sort()).toEqual([...strong].sort());
    // Paging by the same order: 2 then 1, no repeats, no gaps.
    const p1 = await run(e.w.bob, { query: "umbral heron cadastre", limit: 2 });
    const p2 = await run(e.w.bob, { query: "umbral heron cadastre", limit: 2, after: p1.next as NonNullable<typeof p1.next> });
    expect([...p1.ids, ...p2.ids.slice(0, 1)].sort()).toEqual([...strong].sort());
  });

  it("matching rule: every visible version is a match; those with a query word are ranked ahead of those without", async () => {
    const withWord = await e.put({ scope: org(), kind: "org", writer: e.w.carol, title: "car wash schedule", content: "weekly" });
    const near = await e.put({ scope: org(), kind: "org", writer: e.w.carol, title: "automobile maintenance log", content: "monthly" });
    const far = await e.put({ scope: org(), kind: "org", writer: e.w.carol, title: "garden tools inventory", content: "yearly" });
    const r = await run(e.w.bob, { query: "car" });
    expect(r.ids).toEqual([withWord, near, far]);
    // A query with no word at all still returns what is visible.
    expect((await run(e.w.bob, { query: "???" })).ids.sort()).toEqual([withWord, near, far].sort());
  });

  // #190: the database's parser keeps some signs inside a word ("brakes/gears" is one file name to it), and the query is cut at every sign.
  it.each([
    ["Check brakes/gears", ["brakes", "gears"]],
    ["Invoice INV-2026/0042", ["inv", "2026", "0042"]],
    ["Release v1.2.3 on 2026-12-31", ["v1", "2", "3", "2026", "12", "31"]],
    ["Ask anna.smith@example.co.uk", ["anna", "smith", "example", "co", "uk"]],
    ["See https://shop.example.com/bikes/disc-brakes?size=29#top", ["shop", "example", "com", "bikes", "disc", "brakes", "size", "29", "top"]],
    ["Order AB-1234 at 19.95 from <parts> by 9/11", ["ab", "1234", "19", "95", "parts", "9", "11"]],
  ])("holds every word of %j on its own, and still the whole form", async (title, words) => {
    const id = await e.put({ scope: org(), kind: "org", writer: e.w.carol, title, content: "x" });
    const holds = async (fn: "to_tsquery" | "plainto_tsquery", q: string) =>
      (await e.k.db.pool.query<{ hit: boolean }>(`select tsv @@ ${fn}('simple', $2) as hit from search.entries where version_id = $1`, [id, q])).rows[0]?.hit;
    for (const w of words) expect(await holds("to_tsquery", `'${w}'`), w).toBe(true);
    expect(await holds("plainto_tsquery", title)).toBe(true); // the database's own forms of the text
  });

  it("counts a word once for each time it is written, joined by a sign or not, so joining words does not change the rank", async () => {
    const rank = async (title: string) => {
      const id = await e.put({ scope: org(), kind: "org", writer: e.w.carol, title, content: "x" });
      return (await e.k.db.pool.query<{ r: number }>("select ts_rank(tsv, to_tsquery('simple', 'brakes | gears')) as r from search.entries where version_id = $1", [id])).rows[0]?.r;
    };
    const apart = await rank("brakes gears gears");
    expect(await rank("brakes/gears gears")).toBe(apart);
    expect(await rank("brakes-gears gears")).toBe(apart);
  });

  // #190, review R1: the parts of an address are words of their own now, and a rank that adds up every occurrence put a list of other people's addresses first.
  it.each([
    ["anna.smith@example.com", (n: string) => `${n}@example.com`],
    ["who is anna.smith@example.com", (n: string) => `${n}@example.com`],
    ["https://shop.example.com/bikes/orders", (n: string) => `https://shop.example.com/bikes/${n}`],
  ])("a search for %j puts the note that holds that address before notes with several others", async (query, address) => {
    const typed = query.split(" ").at(-1) as string;
    const right = await e.put({ scope: org(), kind: "org", writer: e.w.carol, title: "Contact for the yearly order", content: `Use this one: ${typed}.` });
    const others = ["tom.baker", "lena.fox", "omar.diaz", "ines.roy", "piet.maes", "sara.lind"];
    for (let i = 0; i < 4; i++) await e.put({ scope: org(), kind: "org", writer: e.w.carol, title: `Team list ${i}`, content: others.map((n) => address(`${n}${i}`)).join("\n") });
    expect((await run(e.w.bob, { query })).ids[0]).toBe(right);
  });

  // #198: a short form of ordinary writing in a question put every note that mentions it before the note that answers the question.
  it.each([
    ["can customers get a refund 24/7", "Refund rules for customers", "Customers can get a refund within a month.", "24/7"],
    ["when is the refund page moved to Next.js", "Refund page", "The refund page is moved in March.", "Next.js"],
    ["does a customer get a refund yes/no/maybe", "Refund for a customer", "A customer can get a refund within a month.", "yes/no/maybe"],
  ])("a search for %j puts the note that answers it before notes that only hold the short form", async (query, title, content, form) => {
    for (let i = 0; i < 4; i++) await e.put({ scope: org(), kind: "org", writer: e.w.carol, title: `Coffee machine ${i}`, content: `The hotline text says ${form} on the sticker.` });
    const right = await e.put({ scope: org(), kind: "org", writer: e.w.carol, title, content });
    expect((await run(e.w.bob, { query })).ids[0]).toBe(right);
  });

  it("lets addresses, codes, numbers and file names decide the order, and a short form only when nothing else is typed", () => {
    const codes = ["anna.smith@example.com", "a@365.com", "shop.example.com/bikes/orders", "velo.io", "cdn.example.com/app.js", "inv-2026/0042", "ab-1234", "0470/12.34.56", "be0123.456.789", "budget-2026-final.xlsx", "logo.svg",
      "budget-v2.xlsx", "offerte-2.pdf", "scan001.pdf", "re\u0301sume\u0301.pdf", "office365.com", "shop.js.org", "12-345", "dit-531", "inv/117"];
    for (const code of codes) expect(decidingForms(`where is ${code} now`), code).toEqual([code]);
    const short = ["next.js", "node.js", "react/next.js", "24/7", "yes/no/maybe", "v1.2", "v1.2.3", "50/50", "rb-42", "covid-19", "24-7", "16.dezember", "next.js-site"];
    for (const form of short) {
      expect(decidingForms(`where is ${form} now`), form).toEqual([]);
      for (const typed of [` ${form}? `, `${form} ?`, `« ${form} »`, `- ${form}`]) expect(decidingForms(typed), typed).toEqual([form]);
    }
    expect(decidingForms("RB-42, AB-17")).toEqual(["rb-42", "ab-17"]);
  });

  it("takes addresses and codes as whole forms, and not two words that a sign joins in ordinary writing", () => {
    expect(wholeForms("Don't and/or e.g. follow-up: <https://shop.io/>, anna@x.io. AB-1234 (v1.2) brakes/gears")).toEqual(["shop.io", "anna@x.io", "ab-1234", "v1.2"]);
    // Three words or more joined by hyphens alone are ordinary writing too (review R6).
    expect(wholeForms("up-to-date step-by-step a-t-il PO-2026-0042 INV-2026/0042 v1.2.3 disc-brakes.example.com")).toEqual(["po-2026-0042", "inv-2026/0042", "v1.2.3", "disc-brakes.example.com"]);
    // The same with the curly apostrophe and the other dashes that phones and word processors type.
    expect(wholeForms("c’est-à-dire don’t-know-how Mon–Tue–Wed up‑to‑date PO‑2026‑0042 anna-maria.smith@x.io")).toEqual(["po‑2026‑0042", "anna-maria.smith@x.io"]);
  });

  // Review R5: a planner that expects few rows joined the keyword half again for every version, so the time grew with the square of their number.
  it("computes each half of the rank once, also when the database has no statistics and expects few of them", async () => {
    await e.bulk(300, { scope: org(), kind: "org", writer: e.w.carol, text: (i) => `car note number ${i}` });
    const ctx = await e.ctxFor(e.w.bob);
    try {
      const sent = vi.spyOn(ctx.client, "query");
      await search(ctx, e.deps, { query: "car", limit: 10, scopeIds: null, after: null });
      const [sql, params] = sent.mock.calls.find(([q]) => String(q).includes("kw as")) as unknown as [string, unknown[]];
      sent.mockRestore();
      // The plan a planner without good estimates may choose, whatever autovacuum has collected by now.
      await ctx.client.query("set local enable_hashjoin = off");
      await ctx.client.query("set local enable_mergejoin = off");
      const plan = (await ctx.client.query<{ "QUERY PLAN": unknown }>(`explain (analyze, format json) ${sql}`, params)).rows[0]?.["QUERY PLAN"];
      const loops: unknown[] = [];
      JSON.stringify(plan, (_key, node) => {
        if (node?.["Node Type"] === "WindowAgg") loops.push(node["Actual Loops"]);
        return node;
      });
      // The third is how rare each word is, for a search of the Brain pages; a tool does not ask for it.
      expect(loops).toEqual([1, 1, 0]);
    } finally {
      await ctx.abort();
    }
  });

  it("answers a search with U+0000 inside an address", async () => {
    const id = await e.put({ scope: org(), kind: "org", writer: e.w.carol, title: "Contact", content: "anna.smith@example.com" });
    expect((await run(e.w.bob, { query: "anna.smith\u0000@example.com" })).ids).toEqual([id]);
  });

  it("a projection row cannot widen the result: a withheld version, a missing version and another person's private note stay out", async () => {
    const visible = await e.put({ scope: org(), kind: "org", writer: e.w.carol, title: "car policy", content: "visible to all" });
    await e.put({ scope: org(), kind: "org", status: "withheld", writer: e.w.carol, title: "car car car car", content: "withheld" });
    await e.put({ scope: e.w.scopes.priv.alice, kind: "private", writer: e.w.alice, title: "car car car car", content: "alice private note" });
    await e.k.db.pool.query("insert into search.entries (version_id, tsv, embedding) values ('iv_ghost', to_tsvector('simple', 'car car car'), $1::vector)", [`[${"1,".repeat(47)}1]`]);
    expect((await run(e.w.bob, { query: "car car car" })).ids).toEqual([visible]);
    expect((await run(e.w.alice, { query: "car car car" }, "ag-nopriv")).ids).toEqual([visible]); // the agent may not read private
    expect((await run(e.w.alice, { query: "car car car" })).ids).toHaveLength(2); // the agent may: the visible one and her own note
  });

  it("scope_ids only narrows: a hidden scope gives exactly what a random one gives, and unknown ids are dropped without a trace", async () => {
    const o = await e.put({ scope: org(), kind: "org", writer: e.w.carol, title: "car org", content: "org" });
    const f = await e.put({ scope: e.w.scopes.fin, kind: "group", writer: e.w.carol, title: "car fin", content: "fin" });
    const hiddenForBob = await run(e.w.bob, { query: "car", scopeIds: [e.w.scopes.fin] });
    const random = await run(e.w.bob, { query: "car", scopeIds: ["sc_00000000000000000000000000"] });
    expect(hiddenForBob).toEqual(random);
    expect(hiddenForBob.ids).toEqual([]);
    expect((await run(e.w.bob, { query: "car", scopeIds: [e.w.scopes.fin, org()] })).ids).toEqual([o]);
    expect((await run(e.w.alice, { query: "car", scopeIds: [e.w.scopes.fin] })).ids).toEqual([f]);
    expect((await run(e.w.alice, { query: "car", scopeIds: [org()] })).ids).toEqual([o]);
    expect((await run(e.w.alice, { query: "car", scopeIds: [org(), e.w.scopes.fin, "sc_unknown"] })).ids.sort()).toEqual([o, f].sort());
  });

  it("scope_ids can leave out the caller's own private scope, and naming another person's private scope adds nothing", async () => {
    const mine = await e.put({ scope: e.w.scopes.priv.alice, kind: "private", writer: e.w.alice, title: "car note", content: "mine" });
    const o = await e.put({ scope: org(), kind: "org", writer: e.w.carol, title: "car org", content: "org" });
    expect((await run(e.w.alice, { query: "car" })).ids.sort()).toEqual([mine, o].sort());
    expect((await run(e.w.alice, { query: "car", scopeIds: [org()] })).ids).toEqual([o]);
    expect((await run(e.w.alice, { query: "car", scopeIds: [e.w.scopes.priv.alice] })).ids).toEqual([mine]);
    expect((await run(e.w.bob, { query: "car", scopeIds: [e.w.scopes.priv.alice] })).ids).toEqual([]);
  });

  it("paging with limit 2 over 5 visible items returns each exactly once, in the order of the single limit 5 call", async () => {
    for (let i = 0; i < 5; i++) await e.put({ scope: org(), kind: "org", writer: e.w.carol, title: `car item ${i}`, content: "x ".repeat(i + 1) });
    const single = await run(e.w.bob, { query: "car", limit: 5 });
    expect(single.ids).toHaveLength(5);
    expect(single.next).toBeNull();
    const paged: string[] = [];
    let after = null as SearchRequest["after"];
    for (let page = 0; page < 5; page++) {
      const r = await run(e.w.bob, { query: "car", limit: 2, after });
      paged.push(...r.ids);
      if (r.next === null) break;
      expect(r.ids).toHaveLength(2);
      after = r.next;
    }
    expect(paged).toEqual(single.ids);
  });

  it("every page recomputes the readable set: removing a person from a group between pages hides that group's items on the next page", async () => {
    const fin: string[] = [];
    for (let i = 0; i < 3; i++) fin.push(await e.put({ scope: e.w.scopes.fin, kind: "group", writer: e.w.carol, title: `car finance ${i}`, content: "fin" }));
    for (let i = 0; i < 3; i++) await e.put({ scope: org(), kind: "org", writer: e.w.carol, title: `car general ${i}`, content: "org" });
    const first = await run(e.w.alice, { query: "car", limit: 2 });
    expect(first.next).not.toBeNull();
    const member = await e.k.db.pool.query<{ person_id: string; group_id: string }>(
      "delete from group_members where person_id = (select id from persons where person_handle = $1) returning person_id, group_id",
      [e.w.alice],
    );
    try {
      const second = await run(e.w.alice, { query: "car", limit: 10, after: first.next });
      expect(second.ids.filter((id) => fin.includes(id))).toEqual([]);
    } finally {
      for (const m of member.rows) await e.k.db.pool.query("insert into group_members (group_id, person_id) values ($1, $2)", [m.group_id, m.person_id]);
    }
  });

  it("a deny from the defence-in-depth check drops the result and raises an alarm that carries an ID and nothing else", async () => {
    const keep = await e.put({ scope: org(), kind: "org", writer: e.w.carol, title: "car keep", content: "kept" });
    const drop = await e.put({ scope: org(), kind: "org", writer: e.w.carol, title: "car drop", content: "denied late" });
    const deny = (pdp: Pdp): Pdp => ({
      health: () => pdp.health(),
      searchResources: (r) => pdp.searchResources(r),
      evaluations: async (r) => (r.evaluations.some((x) => x.resource.id === drop) ? { evaluations: r.evaluations.map(() => ({ decision: false })) } : pdp.evaluations(r)),
    });
    const ctx = await e.ctxFor(e.w.bob, "ag-all", deny);
    try {
      const page = await search(ctx, e.deps, { query: "car", limit: 10, scopeIds: null, after: null });
      expect(page.permits.map((p) => p.id)).toEqual([keep]);
    } finally {
      await ctx.abort();
    }
    expect(e.alarms).toEqual([{ kind: "denied_after_filter", versionId: drop }]);
    e.alarms.length = 0; // this alarm is the point of the test
  });

  it("answers unavailable, with no item data, when the projection is not ready, was built by another model, or the embedder is down", async () => {
    await e.put({ scope: org(), kind: "org", writer: e.w.carol, title: "car", content: "x" });
    await e.k.db.pool.query("update search.state set model_id = 'another-model'");
    await expect(run(e.w.bob, { query: "car" })).rejects.toBeInstanceOf(SearchUnavailable);
    await e.k.db.pool.query("delete from search.state");
    await expect(run(e.w.bob, { query: "car" })).rejects.toBeInstanceOf(SearchUnavailable);
    await e.markReady();
    e.embedder.fail = true;
    try {
      await expect(run(e.w.bob, { query: "car" })).rejects.toBeInstanceOf(SearchUnavailable);
    } finally {
      e.embedder.fail = false;
    }
    expect((await run(e.w.bob, { query: "car" })).ids).toHaveLength(1);
  });

  it("the query text and its embedding are not logged", async () => {
    const seen: string[] = [];
    const spies = (["log", "info", "warn", "error", "debug"] as const).map((m) => {
      const orig = console[m];
      console[m] = (...a: unknown[]) => void seen.push(a.map(String).join(" "));
      return () => void (console[m] = orig);
    });
    try {
      await e.put({ scope: org(), kind: "org", writer: e.w.carol, title: "car", content: "x" });
      await run(e.w.bob, { query: "canary-query-text-7731" });
    } finally {
      for (const restore of spies) restore();
    }
    expect(seen.join("\n")).not.toContain("canary-query-text-7731");
  });
});
