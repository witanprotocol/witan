// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// For the tests that start a plain `startTestDb()` and rebuild their accounts between cases (the OAuth, sign-in and MCP tests): the key hierarchy is made
// once per database through the real first-run setup, and each case then creates its accounts through the real creation path.
import pg, { type Pool } from "pg";
import { runSetup } from "../../src/cli/setup.js";
import { unlockKeys, type KeyService } from "../../src/crypto/key-service.js";
import { BuiltinDirectory, hashPassword, type BuiltinDirectoryOptions } from "../../src/directory/builtin.js";
import { AccountRecordStore } from "../../src/accounts/store.js";
import type { PersonHandle } from "../../src/directory/types.js";
import { createKeyringStore, type KeyringStore } from "../../src/keyring/store.js";
import { createTestAccount, type AccountWorld } from "./accounts.js";
import { makeKeyFile, ManualClock } from "./keys.js";
import type { TestDb } from "./testdb.js";

export interface KeyedOrg {
  keys: KeyService;
  ring: KeyringStore;
  clock: ManualClock;
  /** What `createTestAccount` needs. */
  world(over?: Partial<AccountWorld>): AccountWorld;
  /** A built-in directory that can sign in: it finds accounts through the lookup entry and opens their sealed records. */
  directory(pool?: Pool, opts?: Pick<BuiltinDirectoryOptions, "verify">): BuiltinDirectory;
}

const made = new WeakMap<TestDb, Promise<KeyedOrg>>();

/** Makes the org key and the audit log once for this database (real setup, with a throw-away first admin), and returns the key service. */
export function keyedOrg(db: TestDb): Promise<KeyedOrg> {
  let p = made.get(db);
  if (!p) {
    p = (async () => {
      const kf = makeKeyFile();
      const cfg = { ...db.cfg, kekFile: kf.path };
      const clock = new ManualClock();
      await runSetup(db.pool, { admin: "setup-admin", password: "correct horse battery staple" }, { cfg, clock, log: () => undefined });
      const keys = await unlockKeys(cfg, clock, { log: () => undefined });
      const ring = createKeyringStore(cfg);
      const stop = db.stop.bind(db);
      db.stop = async () => {
        await keys.close();
        await ring.close();
        kf.cleanup();
        await stop();
      };
      const accountsFor = (pool: Pool): AccountRecordStore => new AccountRecordStore({ pool, keys, ring, clock, report: async () => undefined });
      return {
        keys,
        ring,
        clock,
        world: (over = {}) => ({ pool: db.pool, ring, keys, clock, ...over }),
        directory: (pool = db.pool, opts = {}) => new BuiltinDirectory(pool, { keys, ring, accounts: accountsFor(pool), ...opts }),
      };
    })();
    made.set(db, p);
  }
  return p;
}

/** Empties the accounts of this database and of its keyring (entries, floors), keeping the org key, so a case starts from no account. */
export async function wipeAccounts(db: TestDb): Promise<void> {
  await db.pool.query("truncate page_sessions, users, persons cascade");
  const c = new pg.Client({ connectionString: db.cfg.keyringDatabaseUrl });
  await c.connect();
  try {
    await c.query("truncate builtin_lookup, record_floors");
  } finally {
    await c.end();
  }
}

/** A real Argon2id account, for the tests that sign in through the real form. */
export async function createSignInAccount(db: TestDb, a: { name: string; password: string; isAdmin?: boolean }): Promise<PersonHandle> {
  const org = await keyedOrg(db);
  return createTestAccount(org.world({ hash: hashPassword }), { name: a.name, password: a.password, isAdmin: a.isAdmin ?? false });
}
