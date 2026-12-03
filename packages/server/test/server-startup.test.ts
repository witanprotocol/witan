// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import pg from "pg";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { createServer } from "../src/bootstrap.js";
import { OffsetClock } from "../src/clock.js";
import { runSetup } from "../src/cli/setup.js";
import { KeyServiceUnavailable, StartupRefusal } from "../src/crypto/key-service.js";
import { makeKeyFile, type TempKeyFile } from "./helpers/keys.js";
import { startPostgres } from "./helpers/db.js";
import type { StartedPostgreSqlContainer } from "@testcontainers/postgresql";

/** The whole startup order through `createServer`. */
describe("createServer startup", () => {
  let container: StartedPostgreSqlContainer;
  let kf: TempKeyFile;
  const env = (url: string): NodeJS.ProcessEnv => {
    const keyring = new URL(url);
    keyring.pathname = "/witan_keyring";
    return { WITAN_PUBLIC_BASE_URL: "http://localhost:3000", DATABASE_URL: url, WITAN_KEYRING_DATABASE_URL: keyring.toString(), WITAN_KEK_FILE: kf.path, PORT: "0" };
  };

  beforeAll(async () => {
    kf = makeKeyFile();
    container = await startPostgres();
  });
  afterAll(async () => {
    await container.stop();
    kf.cleanup();
  });

  it("starts on a fresh database in setup pending, with both databases migrated", async () => {
    const srv = await createServer(env(container.getConnectionUri()), new OffsetClock(), { log: () => undefined });
    expect(srv.keys.setupPending()).toBe(true);
    const res = await srv.app.inject({ method: "GET", url: "/healthz" });
    expect(res.statusCode).toBe(200);
    await srv.app.close();
    await srv.pool.end();
  });

  it("refuses to start when the migration role is ordinary: forced RLS would hide rows from the startup key-state checks", async () => {
    const admin = new pg.Client({ connectionString: container.getConnectionUri() });
    await admin.connect();
    await admin.query("create role ordinary login password 'ordinary' createdb");
    await admin.end();
    const u = new URL(container.getConnectionUri());
    u.username = "ordinary";
    u.password = "ordinary";
    const err = await createServer(env(u.toString()), new OffsetClock(), { log: () => undefined }).then(
      () => undefined,
      (e: unknown) => e,
    );
    expect(err).toBeInstanceOf(StartupRefusal);
    expect((err as Error).message).toMatch(/neither SUPERUSER nor BYPASSRLS/);
  });

  it("refuses to start with a debugger option in production", async () => {
    const prod = { ...env(container.getConnectionUri()), NODE_ENV: "production", NODE_OPTIONS: "--inspect" };
    await expect(createServer(prod, new OffsetClock(), { log: () => undefined })).rejects.toBeInstanceOf(StartupRefusal);
  });

  it("a running server picks up the keys that setup creates and signs a token without a restart", async () => {
    const clock = new OffsetClock();
    const srv = await createServer(env(container.getConnectionUri()), clock, { log: () => undefined });
    expect(srv.keys.setupPending()).toBe(true);
    expect(() => srv.signer.currentKid()).toThrow(KeyServiceUnavailable);
    expect((await srv.app.inject({ method: "GET", url: "/.well-known/jwks.json" })).statusCode).toBe(503);
    await runSetup(srv.pool, { admin: "ana", password: "a long enough passphrase" }, { cfg: srv.cfg, clock, log: () => undefined });
    await srv.keys.tick();
    expect(srv.keys.setupPending()).toBe(false);
    const jws = await srv.signer.sign({}, { sub: "x" });
    expect(jws.split(".")).toHaveLength(3);
    const jwks = (await srv.app.inject({ method: "GET", url: "/.well-known/jwks.json" })).json<{ keys: { kid: string; d?: string }[] }>();
    expect(jwks.keys.map((k) => k.kid)).toEqual([srv.signer.currentKid()]);
    expect(jwks.keys[0]).not.toHaveProperty("d");
    await srv.app.close();
    await srv.pool.end();
  });
});
