// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { operationalLog, safeLine } from "../../src/log.js";
import { startToolEnv, type Http, type ToolEnv } from "../helpers/tools.js";

// REQ-CRYPT-070, TC-CRYPT-011: the server writes operational log lines (so an operator can see what it does and that it is up), and none of them carries
// content, a title, a query, a token, a scope name or an address.
describe("operational logs (REQ-CRYPT-070)", () => {
  let e: ToolEnv;
  let h: Http;
  beforeAll(async () => {
    e = await startToolEnv();
    h = await e.http();
  });
  afterAll(async () => {
    await e.stop();
  });
  beforeEach(async () => {
    await e.reset();
    e.logs.length = 0;
  });

  it("logs a line for every request and tool call, and never what the caller sent or got", async () => {
    const tag = "CANARY-LOG-7f3a9c";
    const bearer = h.bearer(e.w.alice);
    const made = await h.call("brain_remember", { title: `${tag}-TITLE`, content: `${tag}-BODY` }, bearer);
    const id = made.result.structuredContent.item.id as string;
    await h.call("brain_get", { item_id: id }, bearer);
    await h.call("brain_get", { item_id: id }, h.bearer(e.w.bob));
    await h.call("brain_search", { query: `${tag}-QUERY` }, bearer);
    await h.call("brain_search", { query: 5 }, bearer);
    await h.call("brain_remember", { title: `${tag}-BIG`, content: "x".repeat(2_000_000) }, bearer);
    await h.rpc("tools/list", {}, "not-a-token");

    expect(e.logs.length, "control: the run produced log lines").toBeGreaterThan(6);
    const all = e.logs.join("\n");
    for (const secret of [tag, id, bearer, h.bearer(e.w.bob), "not-a-token", e.w.alice, e.w.bob, "Authorization"]) expect(all, secret).not.toContain(secret);
    expect(e.logs).toContainEqual(expect.stringMatching(/^request POST \/mcp 200 \d+ms$/));
    expect(e.logs).toContainEqual(expect.stringMatching(/^request POST \/mcp 401 \d+ms$/));
    expect(e.logs).toContain("tool brain_remember ok");
    expect(e.logs).toContain("tool brain_get ok");
    expect(e.logs).toContain("tool brain_get not_found");
    expect(e.logs).toContain("tool brain_search invalid_input");
    for (const line of e.logs) expect(line, line).toMatch(/^[\x20-\x7e]{1,400}$/); // one printable ASCII line, bounded
  });

  it("does not log the health probe, and names no path of a request that matched no route", async () => {
    await h.app.inject({ method: "GET", url: "/healthz" });
    await h.app.inject({ method: "GET", url: "/some/path/with/CANARY-PATH-91c2?q=CANARY-QUERY-91c2" });
    expect(e.logs.join("\n")).not.toContain("healthz");
    expect(e.logs.join("\n")).not.toContain("CANARY");
    expect(e.logs).toContainEqual(expect.stringMatching(/^request GET unmatched 404 \d+ms$/));
  });

  it("safeLine keeps one printable line, and operationalLog stamps it", () => {
    expect(safeLine("a\nb\r\tc \u0000 dé")).toBe("a?b??c ? d?");
    expect(safeLine("x".repeat(500))).toHaveLength(400);
    const lines: string[] = [];
    const orig = console.log;
    console.log = (m: string) => void lines.push(m);
    try {
      operationalLog("hello");
    } finally {
      console.log = orig;
    }
    expect(lines[0]).toMatch(/^\d{4}-\d\d-\d\dT[\d:.]+Z hello$/);
  });
});
