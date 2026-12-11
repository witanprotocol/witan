// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { readFileSync } from "node:fs";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { fullFlow, setupOAuth, type OAuthEnv } from "./helpers/oauth.js";
import { startTestDb, type TestDb } from "./helpers/testdb.js";

/** Fix round 1, item 16: the endpoint speaks MCP 2026-07-28 (per-request envelope, `server/discover`). */
const VERSION = "2026-07-28";
const META = {
  "io.modelcontextprotocol/protocolVersion": VERSION,
  "io.modelcontextprotocol/clientInfo": { name: "t", version: "0" },
  "io.modelcontextprotocol/clientCapabilities": {},
};

describe("MCP 2026-07-28", () => {
  let db: TestDb;
  let env: OAuthEnv;
  let token: string;

  beforeAll(async () => {
    db = await startTestDb();
  });
  afterAll(async () => {
    await env?.app.close();
    await db.stop();
  });
  beforeEach(async () => {
    await env?.app.close();
    env = await setupOAuth(db);
    token = (await fullFlow(env)).access_token;
  });

  const modern = (method: string, authorization: string | null = `Bearer ${token}`) =>
    env.app.inject({
      method: "POST",
      url: "/mcp",
      headers: {
        "content-type": "application/json",
        accept: "application/json, text/event-stream",
        "mcp-protocol-version": VERSION,
        "mcp-method": method,
        ...(authorization ? { authorization } : {}),
      },
      payload: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params: { _meta: META } }),
    });

  it("server/discover lists 2026-07-28 among the supported versions", async () => {
    const res = await modern("server/discover");
    expect(res.statusCode).toBe(200);
    expect(JSON.stringify(res.json())).toContain(VERSION);
  });

  it("server/discover names the version of the server package, which is the alpha release version", async () => {
    const pkg = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8")) as { version: string };
    expect(pkg.version).toBe("0.1.0-alpha.1");
    const res = await modern("server/discover");
    const info = res.json<{ result: { _meta: Record<string, unknown> } }>().result._meta["io.modelcontextprotocol/serverInfo"];
    expect(info).toEqual({ name: "witan", version: pkg.version });
  });

  it("tools/list answers on 2026-07-28 with an empty list", async () => {
    const res = await modern("tools/list");
    expect(res.statusCode).toBe(200);
    expect(res.json<{ result: { tools: unknown[] } }>().result.tools).toEqual([]);
  });

  it("a 2026-07-28 request without a token is still refused with the challenge", async () => {
    const res = await modern("tools/list", null);
    expect(res.statusCode).toBe(401);
    expect(res.headers["www-authenticate"]).toContain("resource_metadata=");
  });
});
