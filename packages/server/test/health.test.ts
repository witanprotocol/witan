// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { StartedPostgreSqlContainer } from "@testcontainers/postgresql";
import type { Pool } from "pg";
import { loadConfig, type Config } from "../src/config.js";
import { issuerOf, resourceOf } from "../src/oauth/tokens.js";
import { createPool } from "../src/db/pool.js";
import { runMigrations } from "../src/db/migrate.js";
import { buildApp } from "../src/http/app.js";
import { startPostgres } from "./helpers/db.js";

describe("health", () => {
  let pg: StartedPostgreSqlContainer;
  let cfg: Config;
  let pool: Pool;

  beforeAll(async () => {
    pg = await startPostgres();
    cfg = loadConfig({
      WITAN_PUBLIC_BASE_URL: "http://localhost:3000",
      DATABASE_URL: pg.getConnectionUri(),
      WITAN_KEYRING_DATABASE_URL: pg.getConnectionUri().replace(/\/[^/]*$/, "/witan_keyring"),
    });
    pool = createPool(cfg);
  });

  afterAll(async () => {
    await pool.end().catch(() => undefined);
    await pg.stop().catch(() => undefined);
  });

  it("migrations run and enable vector and pgcrypto", async () => {
    await runMigrations(cfg);
    const { rows } = await pool.query("select extname from pg_extension where extname in ('vector','pgcrypto') order by 1");
    expect(rows.map((r: { extname: string }) => r.extname)).toEqual(["pgcrypto", "vector"]);
  });

  it("healthz returns 200 when db is up", async () => {
    const app = buildApp({ cfg, pool });
    const res = await app.inject({ method: "GET", url: "/healthz" });
    expect(res.statusCode).toBe(200);
    expect(res.json()).toEqual({ status: "ok" });
  });

  it("a request that matches no route answers 404 with the headers of every page and does not echo the path", async () => {
    const app = buildApp({ cfg, pool });
    for (const [method, url] of [["GET", "/no-such-page-CANARY-PATH"], ["POST", "/no-such-page-CANARY-PATH?x=1"]] as const) {
      const res = await app.inject({ method, url });
      expect(res.statusCode).toBe(404);
      expect(res.headers["content-security-policy"]).toMatch(/default-src 'self'.*frame-ancestors 'none'/);
      expect(res.headers["x-frame-options"]).toBe("DENY");
      expect(res.headers["x-content-type-options"]).toBe("nosniff");
      expect(res.headers["referrer-policy"]).toBe("no-referrer");
      expect(res.headers["cache-control"]).toBe("no-store");
      expect(res.body).not.toContain("CANARY-PATH");
    }
  });

  it("healthz returns 503 when db is stopped", async () => {
    const app = buildApp({ cfg, pool });
    await pg.stop();
    const res = await app.inject({ method: "GET", url: "/healthz" });
    expect(res.statusCode).toBe(503);
    expect(res.json()).toEqual({ status: "unavailable" });
  });
});

describe("loadConfig", () => {
  const base = { WITAN_PUBLIC_BASE_URL: "http://localhost:3000", DATABASE_URL: "postgres://x/y", WITAN_KEYRING_DATABASE_URL: "postgres://x/z" };

  it("rejects accessTokenTtlSeconds 901", () => {
    expect(() => loadConfig({ ...base, WITAN_ACCESS_TOKEN_TTL_SECONDS: "901" })).toThrow(/900/);
  });

  it("defaults the access token lifetime to 900 seconds", () => {
    const cfg = loadConfig(base);
    expect(cfg.accessTokenTtlSeconds).toBe(900);
    expect(cfg.port).toBe(3000);
    expect(cfg.publicBaseUrl.href).toBe("http://localhost:3000/");
  });

  // Sol-2: the compose file's fallback passwords are for a local try-out. A server that is reachable under another name must not run on them.
  describe("a database password still at its compose default (Sol-2)", () => {
    const remote = { WITAN_PUBLIC_BASE_URL: "https://brain.example.com" };
    const withPassword = (url: string, password: string) => url.replace("//x/", `//witan:${password}@x/`);
    const cases: Array<[string, Record<string, string>]> = [
      ["POSTGRES_PASSWORD", { DATABASE_URL: withPassword("postgres://x/y", "witan-local-dev") }],
      ["POSTGRES_PASSWORD", { WITAN_KEYRING_DATABASE_URL: withPassword("postgres://x/z", "witan-local-dev") }],
      ["WITAN_APP_DB_PASSWORD", { WITAN_APP_DB_PASSWORD: "witan-app-local-dev" }],
      ["WITAN_INDEXER_DB_PASSWORD", { WITAN_INDEXER_DB_PASSWORD: "witan-indexer-local-dev" }],
    ];
    it.each(cases)("refuses to start on a non-localhost address and names %s, never its value", (name, env) => {
      let message = "";
      try {
        loadConfig({ ...base, ...remote, ...env });
      } catch (e) {
        message = (e as Error).message;
      }
      expect(message).toContain(name);
      expect(message).not.toMatch(/local-dev/);
    });

    it.each(["http://localhost:3000", "http://127.0.0.1:3000", "http://[::1]:3000"])("starts on %s with the defaults", (url) => {
      const env = { ...base, WITAN_PUBLIC_BASE_URL: url, DATABASE_URL: withPassword("postgres://x/y", "witan-local-dev"), WITAN_APP_DB_PASSWORD: "witan-app-local-dev", WITAN_INDEXER_DB_PASSWORD: "witan-indexer-local-dev" };
      expect(() => loadConfig(env)).not.toThrow();
    });

    it("starts on another address when the passwords are not the defaults", () => {
      const env = { ...base, ...remote, DATABASE_URL: withPassword("postgres://x/y", "a-real-secret-1"), WITAN_APP_DB_PASSWORD: "another-secret-2" };
      expect(() => loadConfig(env)).not.toThrow();
    });
  });

  // REQ-CRYPT-080: plain HTTP is for this computer only. The URL parser normalises case, short forms of an address and the dot after one.
  describe("a public base URL on plain http", () => {
    it.each([
      "https://brain.example.com",
      "https://localhost:8443",
      "https://192.168.1.10",
      "https://localhost.example.com",
      "http://localhost",
      "http://localhost:3000",
      "HTTP://LocalHost:3000",
      "http://127.0.0.1:3000",
      "http://127.255.0.9:3000",
      "http://127.1:3000",
      "http://127.0.0.1.:3000",
      "http://[::1]:3000",
      "http://[0:0:0:0:0:0:0:1]:3000",
    ])("starts on %s", (url) => {
      expect(() => loadConfig({ ...base, WITAN_PUBLIC_BASE_URL: url })).not.toThrow();
    });

    it.each([
      "http://brain.example.com",
      "HTTP://Brain.Example.com",
      "http://192.168.1.10:3000",
      "http://0.0.0.0:3000",
      "http://128.0.0.1",
      "http://witan:3000",
      "http://localhost.:3000",
      "http://localhost.example.com",
      "http://127.0.0.1.example.com",
      "http://localhost@brain.example.com",
      "http://[::ffff:127.0.0.1]:3000",
      // Every scheme but `https` and `http` on this computer.
      "ftp://brain.example.com",
      "wss://brain.example.com",
      "htp://localhost:3000",
    ])("does not start on %s, and names the setting and a right value", (url) => {
      expect(() => loadConfig({ ...base, WITAN_PUBLIC_BASE_URL: url })).toThrow(/^WITAN_PUBLIC_BASE_URL .*https:\/\/brain\.example\.com.*http:\/\/localhost:3000/);
    });
  });

  // compose.caddy.yaml writes the HTTPS port into the address when one is set, also 443.
  it("leaves a written out default port out of the issuer and the resource", () => {
    const cfg = loadConfig({ ...base, WITAN_PUBLIC_BASE_URL: "https://brain.example.com:443" });
    expect([issuerOf(cfg), resourceOf(cfg)]).toEqual(["https://brain.example.com", "https://brain.example.com/mcp"]);
  });

  it("requires a public base URL and a database URL", () => {
    expect(() => loadConfig({ DATABASE_URL: "postgres://x/y" })).toThrow(/WITAN_PUBLIC_BASE_URL/);
    expect(() => loadConfig({ WITAN_PUBLIC_BASE_URL: "http://localhost" })).toThrow(/DATABASE_URL/);
  });
});
