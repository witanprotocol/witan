// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { randomBytes } from "node:crypto";
import { chmodSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { formatKeyFile } from "../../src/crypto/local-provider.js";
import type { Clock } from "../../src/clock.js";

export interface TempKeyFile {
  dir: string;
  path: string;
  secret: Buffer;
  text: string;
  /** Writes a different valid key file at the same path (a replacement, not a restore). */
  replaceWithAnother(): Buffer;
  remove(): void;
  restore(): void;
  cleanup(): void;
}

export function makeKeyFile(mode = 0o400): TempKeyFile {
  const dir = mkdtempSync(join(tmpdir(), "witan-key-"));
  const path = join(dir, "witan-kek");
  const secret = randomBytes(32);
  const text = formatKeyFile(secret);
  const put = (t: string) => {
    rmSync(path, { force: true });
    writeFileSync(path, t, { mode });
    chmodSync(path, mode);
  };
  put(text);
  return {
    dir,
    path,
    secret,
    text,
    replaceWithAnother() {
      const other = randomBytes(32);
      put(formatKeyFile(other));
      return other;
    },
    remove: () => rmSync(path, { force: true }),
    restore: () => put(text),
    cleanup: () => rmSync(dir, { recursive: true, force: true }),
  };
}

/** A clock the test moves by hand. */
export class ManualClock implements Clock {
  constructor(private at = new Date("2026-12-03T10:00:00Z")) {}
  now(): Date {
    return new Date(this.at);
  }
  advanceMinutes(m: number): void {
    this.at = new Date(this.at.getTime() + m * 60_000);
  }
}

import { runSetup } from "../../src/cli/setup.js";
import { unlockKeys, type KeyService } from "../../src/crypto/key-service.js";
import { floorTag } from "../../src/audit/mac.js";
import { createKeyringOwner, createKeyringStore, type KeyringStore } from "../../src/keyring/store.js";
import { startTestDb, type TestDb } from "./testdb.js";

export interface Keyed {
  db: TestDb;
  kf: TempKeyFile;
  clock: ManualClock;
  keys: KeyService;
  ring: KeyringStore;
  stop(): Promise<void>;
}

/**
 * The log fixture most tests were written against: `audit.start` alone, the floor at seq 1. Setup now also writes the first admin's `account.create`
 * record (OI-35), so the helper takes that one record back as the owner would, with the floor, to keep those tests about what they test. The real
 * setup is covered by `test/audit/setup.test.ts`, which does not use this helper.
 */
async function rewindToAuditStart(db: TestDb, keys: KeyService): Promise<void> {
  const start = (await db.pool.query<{ org_id: string; epoch: number; mac: Buffer }>("select org_id, epoch, mac from audit_records where seq = 1")).rows[0];
  if (!start) return;
  await db.pool.query("delete from audit_records where seq > 1");
  const owner = await createKeyringOwner(db.cfg);
  try {
    await owner.lowerAuditFloor({ orgId: start.org_id, epoch: start.epoch, seq: 1, mac: start.mac, tag: floorTag(keys.auditMacKey(start.epoch), start.org_id, 1, start.mac) });
  } finally {
    await owner.close();
  }
}

/** A migrated database with setup done and the keys unlocked: the starting point for every test that needs the real key hierarchy. */
export async function startKeyed(extraEnv: Record<string, string> = {}, setup: { orgName?: string } = {}, dbOpts: { hostPort?: number; verboseLog?: boolean } = {}): Promise<Keyed> {
  const kf = makeKeyFile();
  const db = await startTestDb({ WITAN_KEK_FILE: kf.path, ...extraEnv }, dbOpts);
  const clock = new ManualClock();
  await runSetup(db.pool, { admin: "admin", password: "correct horse battery", ...setup }, { cfg: db.cfg, clock, log: () => undefined });
  const keys = await unlockKeys(db.cfg, clock, { log: () => undefined });
  await rewindToAuditStart(db, keys);
  const ring = createKeyringStore(db.cfg);
  return {
    db,
    kf,
    clock,
    keys,
    ring,
    async stop() {
      await keys.close();
      await ring.close();
      await db.stop();
      kf.cleanup();
    },
  };
}
