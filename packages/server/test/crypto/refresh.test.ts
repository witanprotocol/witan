// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import pg from "pg";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { runSetup } from "../../src/cli/setup.js";
import { KeyService, unlockKeys } from "../../src/crypto/key-service.js";
import { createKeyringOwner } from "../../src/keyring/store.js";
import { buildApp } from "../../src/http/app.js";
import { makeKeyFile, ManualClock, type TempKeyFile } from "../helpers/keys.js";
import { startTestDb, type TestDb } from "../helpers/testdb.js";

/** REQ-CRYPT-034, REQ-CRYPT-120 item 7: the 15-minute refresh on the injected clock. */
describe("key refresh", () => {
  let db: TestDb;
  let kf: TempKeyFile;
  let clock: ManualClock;
  const logs: string[] = [];
  const log = (m: string) => logs.push(m);

  beforeAll(async () => {
    kf = makeKeyFile();
    db = await startTestDb({ WITAN_KEK_FILE: kf.path });
  });
  afterAll(async () => {
    await db.stop();
    kf.cleanup();
  });
  beforeEach(async () => {
    kf.restore();
    clock = new ManualClock();
    logs.length = 0;
    await db.pool.query("truncate org, users, persons, audit_records cascade");
    const ring = new pg.Client({ connectionString: db.cfg.keyringDatabaseUrl });
    await ring.connect();
    await ring.query("truncate org_keys, shared_epochs, audit_epochs, audit_start_marker, audit_chain_floor, builtin_lookup, record_floors, sealed_directory_marker, person_keys, item_data_keys, signing_keys, key_log cascade");
    await ring.end();
  });

  const setup = () => runSetup(db.pool, { admin: "alice", password: "correct horse battery" }, { cfg: db.cfg, clock, log });
  const events = async () => {
    const o = await createKeyringOwner(db.cfg);
    try {
      return (await o.allKeyLog()).map((r) => `${r.event}:${r.trigger ?? ""}`);
    } finally {
      await o.close();
    }
  };
  const started = async (): Promise<KeyService> => {
    await setup();
    return unlockKeys(db.cfg, clock, { log });
  };
  const health = async (ks: KeyService) => {
    const app = buildApp({ cfg: db.cfg, pool: db.pool, keys: ks });
    const res = await app.inject({ method: "GET", url: "/healthz" });
    await app.close();
    return res.statusCode;
  };

  it("a missing key file keeps serving at 14 minutes, makes the key service unavailable at 16, and serving returns once the file is back", async () => {
    const ks = await started();
    expect(ks.serving()).toBe(true);
    kf.remove();
    clock.advanceMinutes(14);
    await ks.tick();
    expect(ks.serving()).toBe(true);
    expect(await health(ks)).toBe(200);
    clock.advanceMinutes(2);
    await ks.tick();
    expect(ks.serving()).toBe(false);
    expect(await health(ks)).toBe(503);
    kf.restore();
    clock.advanceMinutes(1);
    await ks.tick();
    expect(ks.serving()).toBe(true);
    expect(await health(ks)).toBe(200);
    expect(await events()).toContain("unwrap_failed:periodic");
  });

  it("a file replaced by another valid key mid-run is never adopted: unwrap_failed is logged and serving stops after 15 minutes", async () => {
    const ks = await started();
    kf.replaceWithAnother();
    clock.advanceMinutes(15);
    await ks.tick();
    expect(ks.serving()).toBe(true); // the cached key is kept until 15 minutes after the last success
    expect(await events()).toContain("unwrap_failed:periodic");
    clock.advanceMinutes(1);
    expect(ks.serving()).toBe(false);
    await ks.tick();
    expect(ks.serving()).toBe(false);
  });

  it("REQ-CRYPT-034: with the key file intact, requests that arrive between timer ticks never find the key service unavailable (BP-20 run4 item 7)", async () => {
    // The refresh must happen before the 15-minute bound, not at it: a request that lands between the bound and the next 30-second tick would answer
    // `unavailable` although the key provider is fine. Steps of 24 s keep the ticks off the 15-minute mark, as the real timer is.
    const ks = await started();
    const lapses: number[] = [];
    for (let s = 24; s <= 3 * 3600; s += 24) {
      clock.advanceMinutes(0.4);
      if (!ks.serving()) lapses.push(s);
      await ks.tick();
    }
    expect(lapses, "seconds after startup at which a request would have found the key service unavailable").toEqual([]);
    expect(ks.serving()).toBe(true);
  });

  it("a clock jump flips availability on the next request without waiting for the timer", async () => {
    const ks = await started();
    clock.advanceMinutes(16);
    expect(ks.serving()).toBe(false);
    expect(ks.healthy()).toBe(false);
  });

  it("TC-CRYPT-008 run 8: after the clock moved forward and back, the bound counts from the last unwrap on the restored clock", async () => {
    const ks = await started();
    clock.advanceMinutes(9 * 60); // a forward jump: the refresh that falls due unwraps at the jumped time
    await ks.tick();
    clock.advanceMinutes(-9 * 60); // the case ends and the clock returns to real time
    await ks.tick(); // the seam ticks on every clock move
    expect(ks.serving(), "positive control: the key unwrapped fine, so it serves").toBe(true);
    kf.remove(); // the provider cannot be reached
    clock.advanceMinutes(14);
    await ks.tick();
    expect(ks.serving(), "inside the bound the cached key serves").toBe(true);
    clock.advanceMinutes(2); // 16 minutes after the last successful unwrap
    await ks.tick();
    expect(ks.serving(), "16 minutes after the last successful unwrap every request that needs decryption is denied").toBe(false);
    kf.restore();
    clock.advanceMinutes(1);
    await ks.tick();
    expect(ks.serving(), "after the provider returns and the next refresh").toBe(true);
  });

  it("a clock that went back never gives the key a negative age: it counts as unchecked until the next unwrap", async () => {
    const ks = await started();
    clock.advanceMinutes(60);
    await ks.tick();
    clock.advanceMinutes(-60);
    kf.remove();
    expect(ks.serving(), "the last unwrap lies in the future of this clock, so the bound cannot be shown to hold").toBe(false);
  });

  it("a good refresh logs `unwrap` with trigger periodic and extends the window", async () => {
    const ks = await started();
    clock.advanceMinutes(15);
    await ks.tick();
    clock.advanceMinutes(10);
    expect(ks.serving()).toBe(true);
    // Setup now unlocks the keys itself, with the org ID it is about to commit (Task 3A), so the log holds a startup unwrap for that and one for the server, and the first admin's person key has its one `created` entry (REQ-CRYPT-044).
    expect(await events()).toEqual(["created:setup", "unwrap:cli", "unwrap:startup", "created:account_create", "unwrap:startup", "unwrap:periodic"]);
  });

  it("a server started before setup picks the key up after setup, and two later refreshes check the KCV with the bound org ID", async () => {
    const ks = await unlockKeys(db.cfg, clock, { log });
    expect(ks.setupPending()).toBe(true);
    expect(await health(ks)).toBe(200);
    await setup();
    await ks.tick();
    expect(ks.serving()).toBe(true);
    clock.advanceMinutes(15);
    await ks.tick();
    clock.advanceMinutes(15);
    await ks.tick();
    expect(ks.serving()).toBe(true);
    expect((await events()).filter((e) => e === "unwrap_failed:periodic")).toHaveLength(0);
  });

  // Rex-4: a ready hook that fails after the pickup adopted the key must not be forgotten (the signer would stay unavailable until a restart).
  it("a ready hook that fails at pickup is logged, and retried by each tick until it succeeds", async () => {
    const ks = await unlockKeys(db.cfg, clock, { log });
    let calls = 0;
    ks.onReady(() => {
      calls += 1;
      if (calls === 1) throw new Error("the signing key could not be loaded");
    });
    await setup();
    await ks.tick(); // the pickup adopts the key and the hook fails
    expect(ks.serving()).toBe(true);
    expect(calls).toBe(1);
    expect(logs.some((l) => /start-up step/.test(l) && !l.includes("could not be loaded"))).toBe(true);
    await ks.tick(); // retried
    expect(calls).toBe(2);
    await ks.tick(); // succeeded: not run again
    expect(calls).toBe(2);
  });

  it("with setup interrupted between its halves no refresh computes a KCV with the keyring's org ID", async () => {
    await expect(
      runSetup(db.pool, { admin: "alice", password: "correct horse battery" }, { cfg: db.cfg, clock, log, afterKeyring: () => { throw new Error("injected"); } }),
    ).rejects.toThrow("injected");
    const ks = await unlockKeys(db.cfg, clock, { log });
    expect(ks.setupPending()).toBe(true);
    for (let i = 0; i < 3; i++) {
      clock.advanceMinutes(15);
      await ks.tick();
    }
    expect(ks.setupPending()).toBe(true);
    expect(ks.serving()).toBe(false);
    expect(await events()).toEqual(["created:setup"]);
    expect(await health(ks)).toBe(200);
  });
});
