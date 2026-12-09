// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Task 7 structure and the "no decrypt before a permit" behaviour at the tool layer (REQ-AUTHZ-043, REQ-TOOL-008, REQ-CRYPT-126).
import { settleAllAlerts } from "../../src/alerts/raise.js";
import { readdirSync, readFileSync } from "node:fs";
import { join, relative } from "node:path";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { NOT_FOUND } from "../../src/tools/result.js";
import { startToolEnv, type ToolEnv } from "../helpers/tools.js";

const SRC = new URL("../../src", import.meta.url).pathname;
const files = (dir: string): string[] => readdirSync(dir, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? files(join(dir, e.name)) : e.name.endsWith(".ts") ? [join(dir, e.name)] : []));
const ALL = files(SRC).map((f) => ({ path: relative(SRC, f), text: readFileSync(f, "utf8") }));
const TOOLS = ALL.filter((f) => f.path.startsWith("tools/") && f.path !== "tools/bundled-schemas.ts");

describe("tools/ structure", () => {
  it("only tools/result.ts writes the code `not_found` among the tool modules; the generated schema bundle only describes it", () => {
    const writers = TOOLS.concat(ALL.filter((f) => f.path === "tools/bundled-schemas.ts")).filter((f) => /["'`]not_found["'`]/.test(f.text)).map((f) => f.path);
    expect(writers.sort()).toEqual(["tools/bundled-schemas.ts", "tools/result.ts"]);
  });

  it("the tool modules decrypt only through openVersions, read rows only through loadSealedRows, and never reach a primitive", () => {
    for (const f of TOOLS) {
      expect(f.text, `${f.path} names the index-only open`).not.toMatch(/openForIndex|IndexText/);
      expect(f.text, `${f.path} names an AEAD primitive`).not.toMatch(/crypto\/aead|crypto\/derive|\bopenBody\b|\bdecrypt\w*\(/);
      expect(f.text, `${f.path} names the write-time source rows`).not.toContain("witan_source_rows");
      expect(f.text, `${f.path} reads sealed data directly`).not.toMatch(/select[^"`']*\bbody\b[^"`']*from item_versions/i);
      expect(f.text, `${f.path} mints a permit`).not.toMatch(/issuePermit/);
    }
  });

  it("no tool module reaches the read log's table or the projection by name; the read log is written through record()", () => {
    for (const f of TOOLS) {
      expect(f.text, `${f.path} names readlog.entries`).not.toContain("readlog.");
      expect(f.text, `${f.path} names search.entries`).not.toContain("search.entries");
    }
  });
});

describe("no data key is fetched, and nothing is decrypted, for a version the caller may not read", () => {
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

  const tamper = (id: string) => e.k.db.pool.query("update item_versions set body = set_byte(body, 20, get_byte(body, 20) # 255) where id = $1", [id]);
  const alerts = async () => (await settleAllAlerts(), await e.k.db.pool.query("select 1 from integrity_alerts")).rowCount;

  it("brain_get on a hidden, tampered version is NOT_FOUND, fetches no key and raises no alert: it was never opened", async () => {
    const hidden = await e.put({ scope: e.w.scopes.fin, kind: "group", writer: e.w.carol, title: "Finance", content: "secret" });
    await tamper(hidden);
    const spy = vi.spyOn(e.ring, "getDataKey");
    expect(await e.call("brain_get", { item_id: hidden }, { person: e.w.bob })).toBe(NOT_FOUND);
    expect(spy).not.toHaveBeenCalled();
    expect(await alerts()).toBe(0);
    // The same version for someone who may read it is opened, fails, and does alert: the test has teeth.
    expect(await e.call("brain_get", { item_id: hidden }, { person: e.w.alice })).toBe(NOT_FOUND);
    expect(spy).toHaveBeenCalled();
    expect(await alerts()).toBeGreaterThan(0);
  });

  it("brain_search never fetches the data key of a version outside the caller's scopes, whatever it ranks", async () => {
    const hidden = await e.put({ scope: e.w.scopes.fin, kind: "group", writer: e.w.carol, title: "Policy", content: "policy policy policy" });
    const mine = await e.put({ scope: e.w.scopes.org, kind: "org", writer: e.w.carol, title: "Policy", content: "policy" });
    await tamper(hidden);
    const spy = vi.spyOn(e.ring, "getDataKey");
    const r = await e.call("brain_search", { query: "policy" }, { person: e.w.bob });
    expect((r.structured as { results: Array<{ id: string }> }).results.map((x) => x.id)).toEqual([mine]);
    expect(spy).toHaveBeenCalledTimes(1);
    expect(await alerts()).toBe(0);
  });

  it("brain_remember citing a hidden version fetches no key for it", async () => {
    const hidden = await e.put({ scope: e.w.scopes.fin, kind: "group", writer: e.w.carol, title: "Finance", content: "secret" });
    await tamper(hidden);
    const spy = vi.spyOn(e.ring, "getDataKey");
    expect(await e.call("brain_remember", { title: "t", content: "c", sources: [{ type: "item", item_id: hidden }] }, { person: e.w.bob })).toBe(NOT_FOUND);
    expect(spy).not.toHaveBeenCalled();
    expect(await alerts()).toBe(0);
  });
});
