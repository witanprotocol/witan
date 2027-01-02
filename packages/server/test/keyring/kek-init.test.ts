// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { chmodSync, existsSync, mkdirSync, readFileSync, readdirSync, rmSync, statSync } from "node:fs";
import { join } from "node:path";
import pg from "pg";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { KekInitRefused, createKeyFileExclusive, giveErasureLogFolder, makeFolderTraversable, runKekInit } from "../../src/cli/kek-init.js";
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

  // GitHub CI (Linux), compose-persistence: the key folder came from `mktemp -d` (mode 0700, owned by the runner's uid 1001), so the service user (uid 1000)
  // could not get to the key file inside it, whatever the file's own mode and owner: "the key file cannot be read". A real Linux user with umask 077
  // gets the same folder. kek-init runs as root for exactly this folder, so it makes the folder traversable for the service user (the file stays 0400).
  describe("the key folder can be entered by the service user", () => {
    const dir = () => join(scratch.dir, "secrets");
    const other = () => (process.getuid?.() ?? 1000) + 1;

    it("adds search permission for others to a folder of mode 0700 that another user owns, and nothing more", () => {
      chmodSync(dir(), 0o700);
      expect(makeFolderTraversable(dir(), other())).toBe(true);
      expect(statSync(dir()).mode & 0o777).toBe(0o701);
    });

    it("leaves a folder alone that the service user owns, or that others can already enter", () => {
      chmodSync(dir(), 0o700);
      expect(makeFolderTraversable(dir(), process.getuid?.() ?? 1000)).toBe(false);
      expect(statSync(dir()).mode & 0o777).toBe(0o700);
      chmodSync(dir(), 0o755);
      expect(makeFolderTraversable(dir(), other())).toBe(false);
      expect(statSync(dir()).mode & 0o777).toBe(0o755);
    });

    it("the folder of the erasure log that it cannot give away is said and does not stop the start; one that the service user owns or that is not there is left alone (REQ-CRYPT-132)", () => {
      logs.length = 0;
      giveErasureLogFolder(dir(), process.getuid?.() ?? 1000, log);
      giveErasureLogFolder(join(dir(), "none"), other(), log);
      expect(logs).toEqual([]);
      if (process.getuid?.() === 0) return; // root can give it away; scripts/check-compose-backup.sh covers that
      giveErasureLogFolder(dir(), other(), log);
      expect(logs).toEqual([expect.stringContaining("WITAN_ERASURE_LOG_DIR_HOST")]);
    });

    it("runKekInit does it when it creates the file and when the file is already there, and says so without a path or a byte of the key", async () => {
      await withNoKeyFile(async () => {
        chmodSync(dir(), 0o700);
        const own = process.getuid?.() ?? 1000;
        // Create as the current user (a chown to another uid needs root); the folder is judged against the service user's uid below.
        expect(await runKekInit({ keyFilePath: path, keyringUrl: keyringUrl(), uid: own, gid: process.getgid?.() ?? own, log })).toBe("created");
        chmodSync(dir(), 0o700);
        logs.length = 0;
        expect(await runKekInit({ keyFilePath: path, keyringUrl: keyringUrl(), uid: other(), log })).toBe("exists");
        expect(statSync(dir()).mode & 0o777).toBe(0o701);
        expect(logs.join("\n")).toMatch(/folder/);
        expect(logs.join("\n")).not.toContain(scratch.dir);
        expect(statSync(path).mode & 0o777).toBe(0o400);
      });
    });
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
      WITAN_APP_DB_PASSWORD: "app-pw-123456", // setup gives the serving role its login before it writes the first admin's record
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
    await admin.query("truncate org_keys, shared_epochs, audit_epochs, audit_start_marker, audit_chain_floor, key_log cascade");
    await admin.end();
    expect(await runKekInit({ keyFilePath: path, keyringUrl: keyringUrl(), log })).toBe("created");
  });
});
