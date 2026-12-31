// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { connect } from "node:net";
import { describe, expect, it } from "vitest";
import { OffsetClock } from "../src/clock.js";
import { createSessions } from "../src/auth/sessions.js";
import { loadConfig } from "../src/config.js";
import { createPool } from "../src/db/pool.js";
import { BuiltinDirectory } from "../src/directory/builtin.js";
import { buildApp } from "../src/http/app.js";

// Metadata is static: the pool is created lazily and never queried, so no database is needed.
const cfg = loadConfig({ WITAN_PUBLIC_BASE_URL: "https://brain.example.com", DATABASE_URL: "postgres://x:x@127.0.0.1:1/x", WITAN_KEYRING_DATABASE_URL: "postgres://x:x@127.0.0.1:1/k" });
const pool = createPool(cfg);
const app = buildApp({ cfg, pool, directory: new BuiltinDirectory(pool), sessions: createSessions(pool, new OffsetClock()) });

describe("authorization server metadata", () => {
  it("advertises S256 only, CIMD, iss in responses and no registration endpoint (TC-AUTH-015, 017)", async () => {
    const res = await app.inject({ method: "GET", url: "/.well-known/oauth-authorization-server" });
    expect(res.statusCode).toBe(200);
    const m = res.json<Record<string, unknown>>();
    expect(m["issuer"]).toBe("https://brain.example.com");
    expect(m["authorization_endpoint"]).toBe("https://brain.example.com/authorize");
    expect(m["token_endpoint"]).toBe("https://brain.example.com/token");
    expect(m["code_challenge_methods_supported"]).toEqual(["S256"]);
    expect(m["client_id_metadata_document_supported"]).toBe(true);
    expect(m["authorization_response_iss_parameter_supported"]).toBe(true);
    expect(m["token_endpoint_auth_methods_supported"]).toEqual(["none"]);
    expect(m["grant_types_supported"]).toEqual(["authorization_code", "refresh_token"]);
    expect(m).not.toHaveProperty("registration_endpoint");
  });

  it("offers exactly the one scope `witan`, never offline_access (TC-AUTH-025)", async () => {
    const m = (await app.inject({ method: "GET", url: "/.well-known/oauth-authorization-server" })).json<
      Record<string, unknown>
    >();
    expect(m["scopes_supported"]).toEqual(["witan"]);
  });

  it("has no registration route", async () => {
    expect((await app.inject({ method: "POST", url: "/register", payload: {} })).statusCode).toBe(404);
  });
});

describe("protected resource metadata", () => {
  it.each(["/.well-known/oauth-protected-resource", "/.well-known/oauth-protected-resource/mcp"])(
    "%s lists exactly [witan] and this server as authorization server (TC-AUTH-025)",
    async (url) => {
      const res = await app.inject({ method: "GET", url });
      expect(res.statusCode).toBe(200);
      const m = res.json<Record<string, unknown>>();
      expect(m["resource"]).toBe("https://brain.example.com/mcp");
      expect(m["authorization_servers"]).toEqual(["https://brain.example.com"]);
      expect(m["scopes_supported"]).toEqual(["witan"]);
    },
  );
});

describe("the host of a request, with an http public base URL on a loopback host (REQ-CRYPT-080)", () => {
  // The pool leads nowhere: a request that got as far as a session or a token lookup would answer 503.
  const appFor = (base: string, log?: (m: string) => void): ReturnType<typeof buildApp> => {
    const c = { ...cfg, publicBaseUrl: new URL(base) };
    return buildApp({ cfg: c, pool, directory: new BuiltinDirectory(pool), sessions: createSessions(pool, new OffsetClock()), ...(log ? { log } : {}) });
  };
  const ask = (base: string, host: string, method: "GET" | "POST", url: string, headers: Record<string, string> = {}) =>
    appFor(base).inject({ method, url, headers: { ...headers, host } });

  it.each([
    ["GET", "/signin"],
    ["POST", "/signin"],
    ["POST", "/mcp"],
    ["GET", "/.well-known/oauth-authorization-server"],
    ["GET", "/no-such-page"],
  ] as const)("%s %s is refused for another host, with no cookie and no data, whatever credential it carries", async (method, url) => {
    for (const host of ["brain.example", "brain.example:3000", "localhost", "localhost:3001", "127.0.0.1:3000", "localhost:3000.brain.example"]) {
      const res = await ask("http://localhost:3000", host, method, url, { cookie: "__Host-session=abc", authorization: "Bearer abc" });
      expect(res.statusCode, host).toBe(403);
      expect(res.json(), host).toEqual({ error: "host_not_allowed" });
      expect(res.headers["set-cookie"], host).toBeUndefined();
      expect(res.headers["www-authenticate"], host).toBeUndefined();
      expect(res.headers["cache-control"], host).toBe("no-store");
    }
  });

  it("a request that names no host is refused", async () => {
    const own = appFor("http://localhost:3000");
    const address = new URL(await own.listen({ port: 0, host: "127.0.0.1" }));
    try {
      const answer = await new Promise<string>((resolve, reject) => {
        let text = "";
        const socket = connect(Number(address.port), "127.0.0.1", () => socket.write("GET /signin HTTP/1.0\r\n\r\n"));
        socket.on("data", (d: Buffer) => (text += d.toString()));
        socket.on("end", () => resolve(text));
        socket.on("error", reject);
      });
      expect(answer).toMatch(/^HTTP\/1\.[01] 403 /);
      expect(answer).toContain("host_not_allowed");
    } finally {
      await own.close();
    }
  });

  it.each([
    ["http://localhost:3000", "localhost:3000"],
    ["http://localhost:3000", "LOCALHOST:3000"],
    ["http://localhost", "localhost"],
    ["http://localhost", "localhost:80"],
    ["http://127.0.0.1:3000", "127.0.0.1:3000"],
    ["http://[::1]:3000", "[::1]:3000"],
  ])("%s answers a request for %s", async (base, host) => {
    expect((await ask(base, host, "GET", "/signin")).statusCode).toBe(200);
    expect((await ask(base, host, "POST", "/mcp")).statusCode).toBe(401);
  });

  it("the health check answers for any host", async () => {
    expect((await ask("http://localhost:3000", "127.0.0.1:3000", "GET", "/healthz")).json()).toEqual({ status: "unavailable" });
  });

  it.each(["https://brain.example.com", "https://localhost", "http://brain.example.com"])("%s: the host of a request is not looked at, and the log says nothing of it", async (base) => {
    const lines: string[] = [];
    appFor(base, (m) => lines.push(m));
    expect(lines).toEqual([]);
    expect((await ask(base, "other.example", "GET", "/signin")).statusCode).toBe(200);
  });
});
