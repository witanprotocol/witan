// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { fullFlow, setupOAuth, type OAuthEnv } from "./helpers/oauth.js";
import { startTestDb, type TestDb } from "./helpers/testdb.js";

/** Fix round 2, item 4: one Origin check on /mcp before the protocol split (DNS rebinding and cross-site browsers). */
const MODERN = "2026-07-28";
const META = {
  "io.modelcontextprotocol/protocolVersion": MODERN,
  "io.modelcontextprotocol/clientInfo": { name: "t", version: "0" },
  "io.modelcontextprotocol/clientCapabilities": {},
};
type Variant = "modern" | "legacy";
const VARIANTS: Variant[] = ["modern", "legacy"];

describe("Origin header on /mcp", () => {
  let db: TestDb;
  let env: OAuthEnv;
  beforeAll(async () => {
    db = await startTestDb({ WITAN_ALLOWED_ORIGINS: "https://app.example, https://other.example" });
  });
  afterAll(async () => {
    await env?.app.close();
    await db.stop();
  });
  beforeEach(async () => {
    await env?.app.close();
    env = await setupOAuth(db);
  });

  function call(v: Variant, token: string | null, origin?: string) {
    const headers: Record<string, string> = {
      "content-type": "application/json",
      accept: "application/json, text/event-stream",
      ...(token ? { authorization: `Bearer ${token}` } : {}),
      ...(origin !== undefined ? { origin } : {}),
    };
    if (v === "modern") {
      return env.app.inject({
        method: "POST",
        url: "/mcp",
        headers: { ...headers, "mcp-protocol-version": MODERN, "mcp-method": "tools/list" },
        payload: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list", params: { _meta: META } }),
      });
    }
    return env.app.inject({
      method: "POST",
      url: "/mcp",
      headers,
      payload: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "initialize",
        params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "t", version: "0" } },
      }),
    });
  }

  for (const v of VARIANTS) {
    it(`${v}: a foreign Origin gets 403 even with a valid token`, async () => {
      const tok = (await fullFlow(env)).access_token;
      expect((await call(v, tok, "https://evil.example")).statusCode).toBe(403);
    });
    it(`${v}: a foreign Origin gets 403 before the token check (no token)`, async () => {
      expect((await call(v, null, "https://evil.example")).statusCode).toBe(403);
    });
    it(`${v}: the server's own origin and a configured origin pass`, async () => {
      const tok = (await fullFlow(env)).access_token;
      expect((await call(v, tok, "http://localhost:3000")).statusCode).toBe(200);
      expect((await call(v, tok, "https://app.example")).statusCode).toBe(200);
    });
    it(`${v}: no Origin header passes to the token check (401 without a token, 200 with)`, async () => {
      expect((await call(v, null)).statusCode).toBe(401);
      const tok = (await fullFlow(env)).access_token;
      expect((await call(v, tok)).statusCode).toBe(200);
    });
    it(`${v}: "null" and look-alike origins are refused`, async () => {
      const tok = (await fullFlow(env)).access_token;
      for (const o of ["null", "http://localhost:3000.evil.example", "http://localhost:3001", "https://app.example:444"]) {
        expect((await call(v, tok, o)).statusCode, o).toBe(403);
      }
    });
  }

  it("GET and DELETE on /mcp are also behind the Origin check", async () => {
    for (const method of ["GET", "DELETE"] as const) {
      const res = await env.app.inject({ method, url: "/mcp", headers: { origin: "https://evil.example" } });
      expect(res.statusCode, method).toBe(403);
    }
  });
});
