// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { settleAllAlerts } from "../src/alerts/raise.js";
import { randomBytes } from "node:crypto";
import { chmodSync, writeFileSync } from "node:fs";
import pg from "pg";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { createKeyringOwner } from "../src/keyring/store.js";
import { StartupRefusal, refuseDebugOptions, unlockKeys } from "../src/crypto/key-service.js";
import { runSetup } from "../src/cli/setup.js";
import { loadConfig } from "../src/config.js";
import { ensureOrgId } from "../src/directory/org.js";
import { makeKeyFile, ManualClock, type TempKeyFile } from "./helpers/keys.js";
import { startTestDb, type TestDb } from "./helpers/testdb.js";

/** TC-CRYPT-026 (a) to (f), REQ-CRYPT-120 items 1 to 6, and the first-start creation path. */
describe("startup key state", () => {
  let db: TestDb;
  let kf: TempKeyFile;
  const clock = new ManualClock();
  const logs: string[] = [];
  const log = (m: string) => logs.push(m);
  let spyOut: ReturnType<typeof vi.spyOn>;
  let spyErr: ReturnType<typeof vi.spyOn>;
  const written: string[] = [];

  beforeAll(async () => {
    kf = makeKeyFile();
    db = await startTestDb({ WITAN_KEK_FILE: kf.path });
  });
  afterAll(async () => {
    await db.stop();
    kf.cleanup();
  });
  beforeEach(async () => {
    written.length = 0;
    logs.length = 0;
    kf.restore();
    // A clean slate in both databases for every case.
    await db.pool.query("truncate org, users, persons, audit_records cascade");
    await db.pool.query("delete from item_versions");
    await db.pool.query("delete from scopes");
    const ring = new pg.Client({ connectionString: db.cfg.keyringDatabaseUrl });
    await ring.connect();
    await ring.query("truncate org_keys, shared_epochs, audit_epochs, audit_start_marker, audit_chain_floor, builtin_lookup, record_floors, sealed_directory_marker, person_keys, item_data_keys, signing_keys, key_log cascade");
    await ring.end();
    spyOut = vi.spyOn(process.stdout, "write").mockImplementation((c: string | Uint8Array) => (written.push(String(c)), true));
    spyErr = vi.spyOn(process.stderr, "write").mockImplementation((c: string | Uint8Array) => (written.push(String(c)), true));
  });
  afterEach(() => {
    spyOut.mockRestore();
    spyErr.mockRestore();
  });

  const keyLog = async () => {
    const owner = await createKeyringOwner(db.cfg);
    try {
      return await owner.allKeyLog();
    } finally {
      await owner.close();
    }
  };
  const orgKeyCount = async () => {
    const owner = await createKeyringOwner(db.cfg);
    try {
      return (await owner.getOrgKey()) === null ? 0 : 1;
    } finally {
      await owner.close();
    }
  };
  const setup = () => runSetup(db.pool, { admin: "alice", password: "correct horse battery" }, { cfg: db.cfg, clock, log });
  const refuses = async (re: RegExp) => {
    const err = await unlockKeys(db.cfg, clock, { log }).then(
      () => undefined,
      (e: unknown) => e,
    );
    expect(err).toBeInstanceOf(StartupRefusal);
    expect((err as Error).message).toMatch(re);
    return (err as Error).message;
  };
  const noKeyBytes = (extra: string[] = []) => {
    const all = [...written, ...logs, ...extra].join("\n");
    const b64 = kf.secret.toString("base64url");
    expect(all).not.toContain(b64);
    expect(all).not.toContain(b64.slice(0, 10));
    expect(all).not.toContain(kf.secret.toString("hex"));
  };

  it("a fresh install (no org row, no org key) starts in setup pending and needs no key file", async () => {
    kf.remove();
    const ks = await unlockKeys(db.cfg, clock, { log });
    expect(ks.setupPending()).toBe(true);
    expect(ks.serving()).toBe(false);
    expect(ks.healthy()).toBe(true);
  });

  it("setup creates the org row, org key v1 and shared epoch 1 together and logs `created`; the next start unlocks", async () => {
    await setup();
    expect(await orgKeyCount()).toBe(1);
    const rows = await keyLog();
    // The org key's `created` entry, the two setup unwraps (once to derive the audit keys, once for the first account, Task 3A), then exactly one `created`
    // for the first admin's person key (REQ-CRYPT-044, BP-33 item 10: the key and its entry commit together).
    expect(rows.map((r) => r.event)).toEqual(["created", "unwrap", "unwrap", "created"]);
    expect(rows[0]?.kekId).toMatch(/^lk_/);
    expect(rows[3]).toMatchObject({ keyId: "person-key_1", trigger: "account_create" });
    expect(rows.filter((r) => r.keyId?.startsWith("person-key_"))).toHaveLength(1); // one admin, one person key, one entry
    const ks = await unlockKeys(db.cfg, clock, { log });
    expect(ks.serving()).toBe(true);
    expect((await keyLog()).map((r) => r.event)).toEqual(["created", "unwrap", "unwrap", "created", "unwrap"]);
    noKeyBytes([JSON.stringify(await keyLog())]);
  });

  it("(a) a removed key file while an org key exists refuses, naming the path", async () => {
    await setup();
    kf.remove();
    const msg = await refuses(/cannot start\. The key file is missing/);
    expect(msg).toContain(kf.path);
    expect(msg).toMatch(/will not create a new one/);
    noKeyBytes([msg]);
  });

  it("(b) a foreign key file refuses without an unwrap attempt", async () => {
    await setup();
    kf.replaceWithAnother();
    const msg = await refuses(/does not belong to this brain/);
    expect(msg).toContain(kf.path);
    expect((await keyLog()).map((r) => r.event)).toEqual(["created", "unwrap", "unwrap", "created"]);
  });

  it("(c) a malformed key file refuses", async () => {
    await setup();
    chmodSync(kf.path, 0o600);
    writeFileSync(kf.path, "witan-local-kek-v1 not-a-key\n");
    chmodSync(kf.path, 0o400);
    const msg = await refuses(/not a valid key file/);
    expect(msg).not.toContain("not-a-key");
  });

  it("(d) a group-writable key file refuses, with the Windows note", async () => {
    await setup();
    chmodSync(kf.path, 0o620);
    const msg = await refuses(/can be written by/);
    expect(msg).toMatch(/WSL/);
  });

  it("(e) an empty keyring while sealed rows exist refuses and never creates an org key", async () => {
    await ensureOrgId(db.pool);
    // One sealed row in the real item table (a private scope for a person, and a version in it).
    await db.pool.query("insert into scopes (id, org_id, kind, owner_handle) values ('sc_lost', 'org_lost', 'private', 'ph_lost')");
    await db.pool.query(
      `insert into item_versions (id, item_id, org_id, scope_id, scope_kind, status, writer_handle, agent_written, trust_level, dek_id, body)
       values ('iv_lost', 'it_lost', 'org_lost', 'sc_lost', 'private', 'private', 'ph_lost', false, 'unreviewed', 'dk_lost', '\\x00')`,
    );
    await refuses(/no org key/);
    expect(await orgKeyCount()).toBe(0);
    // A setup re-run against the lost keyring refuses the same way and creates nothing.
    await expect(setup()).rejects.toThrow(/witan restore/);
    expect(await orgKeyCount()).toBe(0);
  });

  it("(f) a second deployment's keyring and key file fail the org check and accept no write", async () => {
    await setup();
    const orgA = (await db.pool.query<{ org_id: string }>("select org_id from org")).rows[0]!.org_id;
    // The keyring and key file of another deployment, against this item store: the org rows differ.
    await db.pool.query("update org set org_id = 'org_other'");
    const msg = await refuses(/another organisation/);
    expect(msg).not.toContain(orgA);
    await db.pool.query("update org set org_id = $1", [orgA]);
  });

  it("a keyring with an org key and no org row is setup pending and never verifies the KCV against the keyring's org ID", async () => {
    await setup();
    await db.pool.query("truncate org, audit_records cascade");
    const ks = await unlockKeys(db.cfg, clock, { log });
    expect(ks.setupPending()).toBe(true);
    expect(ks.serving()).toBe(false);
    expect((await keyLog()).map((r) => r.event)).toEqual(["created", "unwrap", "unwrap", "created"]);
  });

  const ringSql = async (sql: string) => {
    const ring = new pg.Client({ connectionString: db.cfg.keyringDatabaseUrl });
    await ring.connect();
    try {
      await ring.query(sql);
    } finally {
      await ring.end();
    }
  };
  const alerts = async () => (await settleAllAlerts(), await db.pool.query<{ kind: string; subject_type: string }>("select kind, subject_type from integrity_alerts where kind = 'keyring'")).rows;

  it("an org row with no org key is existing data: the server refuses as for a lost keyring and names a restore, and creates nothing (fix round 1 item 6)", async () => {
    await ensureOrgId(db.pool);
    const msg = await refuses(/no org key/);
    expect(msg).toMatch(/witan restore/);
    expect(await orgKeyCount()).toBe(0);
    expect(await keyLog()).toEqual([]);
    expect(await alerts()).toEqual([{ kind: "keyring", subject_type: "none" }]);
    // Setup refuses the same way, before it creates an org key, and does not reuse the org row's ID.
    await expect(setup()).rejects.toThrow(/witan restore/);
    expect(await orgKeyCount()).toBe(0);
    expect(await keyLog()).toEqual([]);
  });

  it("with no key file, an org row and no org key still refuses and creates nothing", async () => {
    await ensureOrgId(db.pool);
    kf.remove();
    await refuses(/no org key/);
    expect(await orgKeyCount()).toBe(0);
  });

  it("TC-CRYPT-013 (n), fifth run: the keyring's keys, floor and every audit record deleted, users kept: the server refuses, setup refuses, nothing is created", async () => {
    await setup();
    await ringSql("truncate org_keys, shared_epochs, audit_epochs, audit_start_marker, audit_chain_floor, builtin_lookup, record_floors, sealed_directory_marker, person_keys, item_data_keys, signing_keys, key_log cascade");
    await db.pool.query("truncate audit_records");
    const users = Number((await db.pool.query("select count(*) as n from users")).rows[0]?.n);
    expect(users).toBe(1);
    const msg = await refuses(/no org key/);
    expect(msg).toMatch(/witan restore/);
    expect(msg).not.toMatch(/setup pending|finish-setup|witan setup/);
    expect(await alerts()).toEqual([{ kind: "keyring", subject_type: "none" }]);
    await expect(setup()).rejects.toThrow(/witan restore|already complete/);
    expect(await orgKeyCount()).toBe(0);
    expect(await keyLog()).toEqual([]);
    expect(Number((await db.pool.query("select count(*) as n from audit_records")).rows[0]?.n)).toBe(0);
    const owner = await createKeyringOwner(db.cfg);
    try {
      expect(await owner.auditStartMarker()).toBeNull();
      expect(await owner.auditFloor()).toBeNull();
    } finally {
      await owner.close();
    }
  });

  it("REQ-CRYPT-120 item 4 (BP-33 Task 11): a lookup entry, a floor or the sealed directory marker without an org key is a lost keyring, each alone", async () => {
    for (const insert of [
      "insert into builtin_lookup (mac, person_handle) values (decode(repeat('ab', 32), 'hex'), 'p')",
      "insert into record_floors (person_handle, floor) values ('p', 1)",
      "insert into sealed_directory_marker default values",
    ]) {
      await ringSql("truncate org_keys, shared_epochs, audit_epochs, audit_start_marker, audit_chain_floor, builtin_lookup, record_floors, sealed_directory_marker, person_keys, item_data_keys, signing_keys, key_log cascade");
      await db.pool.query("truncate org, users, persons, audit_records cascade");
      await ringSql(insert);
      expect(await refuses(/no org key/), insert).toMatch(/witan restore/);
    }
  });

  it("an audit record alone (no org row, no user, no sealed data) is existing data too", async () => {
    await setup();
    await ringSql("truncate org_keys, shared_epochs, audit_epochs, audit_start_marker, audit_chain_floor, builtin_lookup, record_floors, sealed_directory_marker, person_keys, item_data_keys, signing_keys, key_log cascade");
    await db.pool.query("truncate org, users, persons cascade"); // leaves audit.start and the account.create record
    expect(Number((await db.pool.query("select count(*) as n from audit_records")).rows[0]?.n)).toBeGreaterThan(0);
    await refuses(/no org key/);
    await expect(setup()).rejects.toThrow(/witan restore/);
    expect(await orgKeyCount()).toBe(0);
  });

  it("a failed unwrap or key-check value refuses and is recorded in the key lifecycle log", async () => {
    await setup();
    const ring = new pg.Client({ connectionString: db.cfg.keyringDatabaseUrl });
    await ring.connect();
    await ring.query("update org_keys set kcv = $1", [randomBytes(32)]);
    await ring.end();
    await refuses(/key check/);
    expect((await keyLog()).map((r) => r.event)).toContain("unwrap_failed");
    expect(JSON.stringify(await keyLog())).not.toContain(kf.secret.toString("base64url"));
  });

  it("setup interrupted between its halves and re-run gives one org key and a working install", async () => {
    await expect(
      runSetup(
        db.pool,
        { admin: "alice", password: "correct horse battery" },
        {
          cfg: db.cfg,
          clock,
          log,
          afterKeyring: () => {
            throw new Error("injected");
          },
        },
      ),
    ).rejects.toThrow("injected");
    expect(await orgKeyCount()).toBe(1);
    const mid = await unlockKeys(db.cfg, clock, { log });
    expect(mid.setupPending()).toBe(true);
    await setup();
    expect(await orgKeyCount()).toBe(1);
    expect((await unlockKeys(db.cfg, clock, { log })).serving()).toBe(true);
    const owner = await createKeyringOwner(db.cfg);
    const orgIds = new Set((await owner.allOrgKeyRows()).map((r) => r.orgId));
    await owner.close();
    expect(orgIds.size).toBe(1);
  });

  it("the keyring's org ID is the org row's ID after setup", async () => {
    await setup();
    const row = (await db.pool.query<{ org_id: string }>("select org_id from org")).rows[0]!.org_id;
    const owner = await createKeyringOwner(db.cfg);
    expect((await owner.getOrgKey())?.orgId).toBe(row);
    await owner.close();
  });

  it("refuses debugger and heap snapshot options with NODE_ENV=production", () => {
    const prod = { NODE_ENV: "production" };
    expect(() => refuseDebugOptions(prod, ["--inspect=0.0.0.0:9229"])).toThrow(StartupRefusal);
    expect(() => refuseDebugOptions(prod, ["--inspect-brk"])).toThrow(StartupRefusal);
    expect(() => refuseDebugOptions(prod, ["--heapsnapshot-signal=SIGUSR2"])).toThrow(StartupRefusal);
    expect(() => refuseDebugOptions(prod, ["--heapsnapshot-near-heap-limit=3"])).toThrow(StartupRefusal);
    expect(() => refuseDebugOptions({ ...prod, NODE_OPTIONS: "--max-old-space-size=100 --inspect" }, [])).toThrow(StartupRefusal);
    expect(() => refuseDebugOptions({ NODE_ENV: "development", NODE_OPTIONS: "--inspect" }, ["--inspect"])).not.toThrow();
    expect(() => refuseDebugOptions(prod, ["--max-old-space-size=100"])).not.toThrow();
  });
});

describe("config", () => {
  it("needs the keyring URL, defaults the key file path and accepts only the local provider", () => {
    const base = { WITAN_PUBLIC_BASE_URL: "http://localhost", DATABASE_URL: "postgres://x/y", WITAN_KEYRING_DATABASE_URL: "postgres://x/z" };
    expect(() => loadConfig({ WITAN_PUBLIC_BASE_URL: "http://localhost", DATABASE_URL: "postgres://x/y" })).toThrow(/WITAN_KEYRING_DATABASE_URL/);
    expect(loadConfig(base).kekFile).toBe("/run/secrets/witan_kek");
    expect(loadConfig({ ...base, WITAN_KEK_FILE: "/k" }).kekFile).toBe("/k");
    expect(() => loadConfig({ ...base, WITAN_KEY_PROVIDER: "aws-kms" })).toThrow(/WITAN_KEY_PROVIDER/);
    expect(loadConfig({ ...base, WITAN_KEY_PROVIDER: "local" }).keyProvider).toBe("local");
    // There is no environment-variable form of the key (REQ-CRYPT-119 item 3).
    expect(Object.keys(loadConfig(base))).not.toContain("kek");
  });
});
