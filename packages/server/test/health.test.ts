// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { StartedPostgreSqlContainer } from "@testcontainers/postgresql";
import type { Pool } from "pg";
import { loadConfig, type Config } from "../src/config.js";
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

  it("requires a public base URL and a database URL", () => {
    expect(() => loadConfig({ DATABASE_URL: "postgres://x/y" })).toThrow(/WITAN_PUBLIC_BASE_URL/);
    expect(() => loadConfig({ WITAN_PUBLIC_BASE_URL: "http://localhost" })).toThrow(/DATABASE_URL/);
  });
});
