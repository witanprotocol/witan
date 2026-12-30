// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { publishedSchemas, TOOL_NAMES } from "../../src/tools/schemas.js";
import { startToolEnv, type Http, type ToolEnv } from "../helpers/tools.js";

describe("the MCP surface (REQ-TOOL-001 to 005, 013; REQ-EXT-002, 003)", () => {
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
  });

  const listOf = async (bearer: string) => {
    const r = await h.rpc("tools/list", {}, bearer);
    expect(r.status).toBe(200);
    return r.json().result as { tools: Array<{ name: string; description: string; inputSchema: unknown; outputSchema: unknown; annotations: Record<string, unknown> }> };
  };

  it("lists the tools in a fixed order with the published schemas and annotations", async () => {
    const { tools } = await listOf(h.bearer(e.w.alice));
    expect(tools.map((t) => t.name)).toEqual([...TOOL_NAMES]);
    for (const t of tools) {
      const p = publishedSchemas(t.name as (typeof TOOL_NAMES)[number]);
      // The root says `type: object` (MCP requires it); the rest is the published document.
      expect(t.inputSchema).toEqual({ type: "object", ...p.input });
      expect(t.outputSchema).toEqual({ type: "object", ...p.output });
      expect(t.description.length).toBeGreaterThan(20);
    }
    expect(tools.find((t) => t.name === "brain_search")?.annotations).toMatchObject({ readOnlyHint: true, openWorldHint: false });
    expect(tools.find((t) => t.name === "brain_remember")?.annotations).toMatchObject({ readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false });
  });

  it("REQ-TOOL-001: the list is the same for every caller, a blocked-from-nothing agent or one with no grants at all", async () => {
    const a = JSON.stringify(await listOf(h.bearer(e.w.alice, "ag-all")));
    expect(JSON.stringify(await listOf(h.bearer(e.w.bob, "ag-nopriv")))).toBe(a);
    expect(JSON.stringify(await listOf(h.bearer(e.w.carol, "ag-nowrite")))).toBe(a);
  });

  it("REQ-EXT-002: the extension is advertised on discovery with its revision", async () => {
    const r = await h.rpc("server/discover", {}, h.bearer(e.w.alice));
    expect(r.status).toBe(200);
    expect(JSON.stringify(r.json().result)).toContain("dev.witanprotocol/witan");
    expect(r.json().result.capabilities.extensions["dev.witanprotocol/witan"]).toEqual({ revision: "0.1", features: { history: false } });
  });

  it("REQ-TOOL-004: remember then get over HTTP gives structuredContent and a text block with the same JSON; the response is never cached", async () => {
    const bearer = h.bearer(e.w.alice);
    const made = await h.call("brain_remember", { title: "Over HTTP", content: "through the wire" }, bearer);
    expect(made.status).toBe(200);
    expect(made.headers["cache-control"]).toBe("private, no-store");
    expect(made.result.isError).toBeUndefined();
    const id = made.result.structuredContent.item.id as string;
    expect(JSON.parse(made.result.content[0].text)).toEqual(made.result.structuredContent);
    const got = await h.call("brain_get", { item_id: id }, bearer);
    expect(got.result.structuredContent.item).toMatchObject({ id, title: "Over HTTP", content: "through the wire" });
    const found = await h.call("brain_search", { query: "wire" }, bearer);
    expect(found.result.structuredContent.results.map((r: { id: string }) => r.id)).toEqual([id]);
  });

  it("brain_list_scopes needs no arguments: a call that leaves `arguments` out is answered like one with none", async () => {
    const bearer = h.bearer(e.w.alice);
    const r = await h.rpc("tools/call", { name: "brain_list_scopes" }, bearer);
    expect(r.json().result.structuredContent).toEqual((await h.call("brain_list_scopes", {}, bearer)).result.structuredContent);
    expect(r.json().result.structuredContent.scopes).toHaveLength(3);
  });

  it("REQ-TOOL-005, 006, 008: an error is an isError result with the fixed shape; invalid input and not found name nothing of the call", async () => {
    const bearer = h.bearer(e.w.bob);
    const bad = await h.call("brain_get", { item_id: "iv_1", canary_property_7: "canary_value_7" }, bearer);
    expect(bad.status).toBe(200);
    expect(bad.result.isError).toBe(true);
    expect(bad.result.structuredContent).toEqual({ error: { code: "invalid_input", message: "The arguments do not match the input schema of this tool." } });
    expect(bad.raw).not.toContain("canary");
    const missing = await h.call("brain_get", { item_id: "iv_00000000000000000000000000" }, bearer);
    expect(missing.result.isError).toBe(true);
    expect(missing.result.structuredContent.error.code).toBe("not_found");
    expect(missing.raw).not.toContain("iv_00000000000000000000000000");
    const wrongType = await h.call("brain_search", { query: 5 }, bearer);
    expect(wrongType.result.structuredContent.error.code).toBe("invalid_input");
  });

  it("REQ-TOOL-013: no token, a token that does not verify, and a blocked agent are HTTP 401 with a challenge, and run no tool", async () => {
    const none = await h.rpc("tools/call", { name: "brain_remember", arguments: { title: "t", content: "c" } });
    expect(none.status).toBe(401);
    const unknown = await h.rpc("tools/call", { name: "brain_remember", arguments: { title: "t", content: "c" } }, "not-a-token");
    expect(unknown.status).toBe(401);
    const blocked = await h.call("brain_remember", { title: "t", content: "c" }, h.bearer(e.w.alice, "ag-blocked"));
    expect(blocked.status).toBe(401);
    expect(String((await h.rpc("tools/call", { name: "brain_remember", arguments: { title: "t", content: "c" } }, h.bearer(e.w.alice, "ag-blocked"))).headers["www-authenticate"])).toContain("Bearer");
    expect((await e.k.db.pool.query("select 1 from item_versions")).rowCount).toBe(0);
  });

  it("a person who is blocked on the directory is turned away before any tool runs", async () => {
    const blocked = await h.call("brain_get", { item_id: "iv_00000000000000000000000000" }, h.bearer(e.w.alice, "ag-blocked"));
    expect(blocked.status).toBe(401);
    expect(blocked.raw).not.toContain("not_found");
  });

  it("REQ-TOOL-014: past the limit every call gets the one HTTP 429, whatever it names, and no tool runs; other people and other methods go on", async () => {
    const strict = await e.http({ callsPerMinute: 3, callsPerDay: 100, writesPerMinute: 1, writesPerDay: 100, rejectsPerHour: 1, deletesPerHour: 1 });
    const bearer = strict.bearer(e.w.alice);
    expect((await strict.call("brain_remember", { title: "t", content: "c" }, bearer)).status).toBe(200);
    expect((await strict.call("brain_get", { item_id: "iv_00000000000000000000000000" }, bearer)).result.structuredContent.error.code).toBe("not_found");
    // Over the writing limit, not yet over the limit on all calls; the refused call is not counted.
    const write = await strict.rpc("tools/call", { name: "brain_remember", arguments: { title: "t2", content: "c" } }, bearer);
    expect(write.status).toBe(429);
    expect((await strict.call("brain_search", { query: "t" }, bearer)).status).toBe(200);
    const refused = [write];
    for (const params of [{ name: "brain_get", arguments: { item_id: "iv_1" } }, { name: "brain_search", arguments: { bad: 1 } }, { name: "no_such_tool", arguments: {} }]) refused.push(await strict.rpc("tools/call", params, bearer));
    for (const r of refused) {
      expect(r.status).toBe(429);
      expect(r.body).toBe('{"error":"rate_limited"}');
      expect(Number(r.headers["retry-after"])).toBeGreaterThan(0);
      expect(r.headers["cache-control"]).toBe("no-store");
    }
    expect((await e.k.db.pool.query("select 1 from item_versions")).rowCount).toBe(1);
    expect((await strict.rpc("tools/list", {}, bearer)).status).toBe(200);
    expect((await strict.call("brain_search", { query: "t" }, strict.bearer(e.w.bob))).status).toBe(200);
    // A token that does not verify is refused as such and counts on nobody.
    expect((await strict.rpc("tools/call", { name: "brain_get", arguments: {} }, "not-a-token")).status).toBe(401);
  });

  it("a request holds at most ten messages of any kind, and a refused one counts on no limit", async () => {
    const strict = await e.http({ callsPerMinute: 10, callsPerDay: 100, writesPerMinute: 1, writesPerDay: 100, rejectsPerHour: 1, deletesPerHour: 1 });
    const headers = { authorization: `Bearer ${strict.bearer(e.w.alice)}`, "content-type": "application/json", accept: "application/json, text/event-stream" };
    const send = (n: number, method: string, params: object) =>
      strict.app.inject({ method: "POST", url: "/mcp", headers, payload: JSON.stringify(Array.from({ length: n }, (_, id) => ({ jsonrpc: "2.0", id, method, params }))) });
    for (const [method, params] of [["tools/list", {}], ["tools/call", { name: "brain_list_scopes", arguments: {} }]] as const) {
      const r = await send(11, method, params);
      expect(r.statusCode).toBe(400);
      expect(r.json()).toEqual({ jsonrpc: "2.0", error: { code: -32600, message: "Invalid Request: at most 10 messages in one request" }, id: null });
      expect((await send(10, method, params)).statusCode).toBe(200);
    }
    expect((await send(1, "tools/call", { name: "brain_list_scopes", arguments: {} })).statusCode).toBe(429);
  });

  it("an unknown tool is the SDK's own protocol error, not a tool result", async () => {
    const r = await h.rpc("tools/call", { name: "brain_approve", arguments: {} }, h.bearer(e.w.alice));
    expect(JSON.stringify(r.json())).toMatch(/error/);
    expect(r.json().result?.structuredContent).toBeUndefined();
  });
});
