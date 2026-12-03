// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { existsSync, mkdirSync, readFileSync, readdirSync, rmSync, statSync } from "node:fs";
import { join } from "node:path";
import pg from "pg";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { KekInitRefused, createKeyFileExclusive, runKekInit } from "../../src/cli/kek-init.js";
import { readKeyFile } from "../../src/crypto/local-provider.js";
import { runSetup } from "../../src/cli/setup.js";
import { makeKeyFile, ManualClock, type TempKeyFile } from "../helpers/keys.js";
import { startPostgres } from "../helpers/db.js";
import { loadConfig } from "../../src/config.js";
import { runItemMigrations, runKeyringMigrations } from "../../src/db/migrate.js";
import { createPool } from "../../src/db/pool.js";
import type { StartedPostgreSqlContainer } from "@testcontainers/postgresql";

/** REQ-CRYPT-119 item 5: the init step creates the file only when no file exists and the keyring holds no org key; it fails closed. */
describe("kek-init", () => {
  let container: StartedPostgreSqlContainer;
  let scratch: TempKeyFile;
  let path: string;
  const logs: string[] = [];
  const log = (m: string) => logs.push(m);
  const keyringUrl = () => {
    const u = new URL(container.getConnectionUri());
    u.pathname = "/witan_keyring";
    return u.toString();
  };

  beforeAll(async () => {
    container = await startPostgres();
    scratch = makeKeyFile();
  });
  afterAll(async () => {
    await container.stop();
    scratch.cleanup();
  });
  beforeEach(() => {
    logs.length = 0;
    path = join(scratch.dir, "secrets", "witan-kek");
    mkdirSync(join(scratch.dir, "secrets"), { recursive: true });
  });

  async function withNoKeyFile(fn: () => Promise<void>) {
    rmSync(path, { force: true });
    await fn();
  }

  it("creates the key file when the keyring database does not exist yet: a regular file, mode 0400, one valid line, no temporary file left", async () => {
    await withNoKeyFile(async () => {
      expect(await runKekInit({ keyFilePath: path, keyringUrl: keyringUrl(), log })).toBe("created");
      const st = statSync(path);
      expect(st.isFile()).toBe(true);
      expect(st.mode & 0o777).toBe(0o400);
      expect(readKeyFile(path)).toHaveLength(32);
      expect(readdirSync(join(scratch.dir, "secrets"))).toEqual(["witan-kek"]);
    });
  });

  it("a second run reuses the file and never overwrites it", async () => {
    const before = readFileSync(path, "utf8");
    expect(await runKekInit({ keyFilePath: path, keyringUrl: keyringUrl(), log })).toBe("exists");
    expect(readFileSync(path, "utf8")).toBe(before);
  });

  it("createKeyFileExclusive never replaces an existing file", () => {
    const before = readFileSync(path, "utf8");
    expect(createKeyFileExclusive(path, {})).toBe(false);
    expect(readFileSync(path, "utf8")).toBe(before);
  });

  it("refuses when the key path is a directory (Docker makes a missing secret file a directory)", async () => {
    rmSync(path, { force: true });
    mkdirSync(path);
    await expect(runKekInit({ keyFilePath: path, keyringUrl: keyringUrl(), log })).rejects.toThrow(KekInitRefused);
    rmSync(path, { recursive: true, force: true });
  });

  it("with an org key in the keyring and no file it refuses with 'restore your key file' and creates nothing", async () => {
    const key = makeKeyFile();
    const cfg = loadConfig({
      WITAN_PUBLIC_BASE_URL: "http://localhost:3000",
      DATABASE_URL: container.getConnectionUri(),
      WITAN_KEYRING_DATABASE_URL: keyringUrl(),
      WITAN_KEK_FILE: key.path,
    });
    await runItemMigrations(cfg);
    await runKeyringMigrations(cfg);
    const pool = createPool(cfg);
    await runSetup(pool, { admin: "alice", password: "correct horse battery" }, { cfg, clock: new ManualClock(), log });
    await pool.end();
    rmSync(path, { force: true });
    const err = await runKekInit({ keyFilePath: path, keyringUrl: keyringUrl(), log }).then(() => undefined, (e: unknown) => e);
    expect(err).toBeInstanceOf(KekInitRefused);
    expect((err as Error).message).toMatch(/your key file is missing, and this brain already has a key/);
    expect((err as Error).message).toMatch(/Restore your key file from your backup/);
    expect(existsSync(path)).toBe(false);
    key.cleanup();
  });

  it("with the database unreachable it stops with an error and creates nothing", async () => {
    rmSync(path, { force: true });
    const dead = new URL(keyringUrl());
    dead.port = "1";
    const err = await runKekInit({ keyFilePath: path, keyringUrl: dead.toString(), log }).then(() => undefined, (e: unknown) => e);
    expect(err).toBeInstanceOf(KekInitRefused);
    expect((err as Error).message).toMatch(/could not check whether this brain already has a key, so it created nothing/);
    expect(existsSync(path)).toBe(false);
  });

  it("any other keyring error (here: a role that cannot read the table) also creates nothing", async () => {
    rmSync(path, { force: true });
    const admin = new pg.Client({ connectionString: keyringUrl() });
    await admin.connect();
    await admin.query("create role nosee login password 'nosee'");
    await admin.end();
    const u = new URL(keyringUrl());
    u.username = "nosee";
    u.password = "nosee";
    const err = await runKekInit({ keyFilePath: path, keyringUrl: u.toString(), log }).then(() => undefined, (e: unknown) => e);
    expect(err).toBeInstanceOf(KekInitRefused);
    expect(existsSync(path)).toBe(false);
  });

  it("creates the file when the keyring database exists with its tables but holds no org key", async () => {
    rmSync(path, { force: true });
    const admin = new pg.Client({ connectionString: keyringUrl() });
    await admin.connect();
    await admin.query("truncate org_keys, shared_epochs, key_log cascade");
    await admin.end();
    expect(await runKekInit({ keyFilePath: path, keyringUrl: keyringUrl(), log })).toBe("created");
  });
});
