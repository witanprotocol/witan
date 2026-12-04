// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import pg from "pg";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { floorTag, startMarkerTag } from "../../src/audit/mac.js";
import { runSetup } from "../../src/cli/setup.js";
import { unlockKeys } from "../../src/crypto/key-service.js";
import { runtimeConfig } from "../../src/db/roles.js";
import { ensureOrgId } from "../../src/directory/org.js";
import { createKeyringOwner, createKeyringStore, type KeyringOwner, type KeyringStore } from "../../src/keyring/store.js";
import { startKeyed, makeKeyFile, ManualClock, type Keyed } from "../helpers/keys.js";
import { startTestDb } from "../helpers/testdb.js";

const FN = "public.witan_audit_raise_floor";
const FN_SIG = `${FN}(int,bigint,bytea,bytea)`;
const ZERO32 = "decode(repeat('00', 32), 'hex')";

async function client(url: string): Promise<pg.Client> {
  const c = new pg.Client({ connectionString: url });
  await c.connect();
  return c;
}

describe("audit keyring tables, the marker written with the org key, and the floor-raise function", () => {
  let k: Keyed;
  let owner: KeyringOwner;
  let app: pg.Client;
  let appStore: KeyringStore;
  let orgId: string;

  beforeAll(async () => {
    k = await startKeyed();
    owner = await createKeyringOwner(k.db.cfg);
    app = await client(runtimeConfig(k.db.cfg).keyringDatabaseUrl);
    appStore = createKeyringStore(runtimeConfig(k.db.cfg));
    orgId = (await owner.getOrgKey())!.orgId;
  });
  afterAll(async () => {
    await app.end();
    await appStore.close();
    await owner.close();
    await k.stop();
  });

  const floorSeq = async () => (await owner.auditFloor())?.seq ?? null;

  it("first-run setup left org key 1, audit epoch 1 and, the log being started, a floor at seq 1 whose tag verifies and no start marker", async () => {
    expect(await owner.auditEpochs()).toEqual([{ epoch: 1, orgKeyVersion: 1 }]);
    // `startKeyed` ran the whole setup: the marker written with the org key was replaced by the floor when `audit.start` was appended (Task 4).
    expect(await owner.auditStartMarker()).toBeNull();
    const floor = await owner.auditFloor();
    expect([floor?.orgId, floor?.epoch, floor?.seq]).toEqual([orgId, 1, 1]);
    expect(floor?.tag.equals(floorTag(k.keys.auditMacKey(1), orgId, 1, floor!.mac))).toBe(true);
    expect(k.keys.auditEpoch()).toBe(1);
  });

  it("the marker written with the org key carries a tag under the audit MAC subkey (the step before the log starts)", () => {
    // The marker is replaced at setup, so only its tag derivation is checked here; the transaction that writes it is covered by test/audit/setup.test.ts.
    expect(startMarkerTag(k.keys.auditMacKey(1), orgId)).toHaveLength(32);
  });

  it("the app role has select on the three tables, execute on the function and nothing else on them", async () => {
    const c = await client(k.db.cfg.keyringDatabaseUrl);
    try {
      const t = await c.query<{ g: string }>(
        `select c.relname || ' ' || a.privilege_type as g from pg_class c, aclexplode(c.relacl) a
          where c.relnamespace = 'public'::regnamespace and c.relname in ('audit_epochs','audit_start_marker','audit_chain_floor')
            and a.grantee = (select oid from pg_roles where rolname = 'witan_app')`,
      );
      expect(t.rows.map((r) => r.g).sort()).toEqual(["audit_chain_floor SELECT", "audit_epochs SELECT", "audit_start_marker SELECT"]);
      const cols = await c.query(
        `select 1 from pg_class c join pg_attribute t on t.attrelid = c.oid, aclexplode(t.attacl) a
          where c.relname in ('audit_epochs','audit_start_marker','audit_chain_floor') and a.grantee = (select oid from pg_roles where rolname = 'witan_app')`,
      );
      expect(cols.rowCount).toBe(0);
      const none = await c.query<{ any: boolean }>(
        `select has_table_privilege('witan_keyring_indexer', t, 'select') or has_table_privilege('witan_keyring_indexer', t, 'insert') as any
           from unnest(array['audit_epochs','audit_start_marker','audit_chain_floor']) t`,
      );
      expect(none.rows.every((r) => r.any === false)).toBe(true);
      expect((await c.query<{ x: boolean }>(`select has_function_privilege('witan_app', '${FN_SIG}', 'execute') as x`)).rows[0]?.x).toBe(true);
      expect((await c.query<{ x: boolean }>(`select has_function_privilege('witan_keyring_indexer', '${FN_SIG}', 'execute') as x`)).rows[0]?.x).toBe(false);
      const acl = await c.query<{ grantee: string }>(`select a.grantee::text from pg_proc p, aclexplode(p.proacl) a where p.oid = '${FN_SIG}'::regprocedure`);
      expect(acl.rows.some((r) => r.grantee === "0")).toBe(false); // PUBLIC has no execute
    } finally {
      await c.end();
    }
  });

  it("the app role cannot insert, update, delete or truncate any of the three tables", async () => {
    const attempts = [
      "insert into audit_epochs (epoch, org_key_version) values (9, 9)",
      "update audit_epochs set org_key_version = 9",
      "delete from audit_epochs",
      "insert into audit_start_marker (org_id, tag) values ('x', '\\x00')",
      "update audit_start_marker set org_id = 'x'",
      "delete from audit_start_marker",
      `insert into audit_chain_floor (org_id, epoch, seq, mac, tag, raised_at) values ('x', 1, 1, ${ZERO32}, ${ZERO32}, now())`,
      "update audit_chain_floor set seq = 1",
      "delete from audit_chain_floor",
      "truncate audit_chain_floor",
    ];
    for (const sql of attempts) await expect(app.query(sql), sql).rejects.toMatchObject({ code: "42501" });
  });

  it("the function raises a floor that exists, and never to a lower or equal seq", async () => {
    const macKey = k.keys.auditMacKey(1);
    const mac = (n: number) => Buffer.alloc(32, n);
    // The floor is created by setup (Task 4) or a restore, never by the serving role: here the owner sets it, as a restore does.
    await owner.lowerAuditFloor({ orgId, epoch: 1, seq: 5, mac: mac(5), tag: floorTag(macKey, orgId, 5, mac(5)) });
    expect(await owner.auditStartMarker()).toBeNull();
    expect(await floorSeq()).toBe(5);
    expect(await appStore.raiseAuditFloor(1, 4, mac(4), floorTag(macKey, orgId, 4, mac(4)))).toBe(false);
    expect(await appStore.raiseAuditFloor(1, 5, mac(6), floorTag(macKey, orgId, 5, mac(6)))).toBe(false);
    expect(await floorSeq()).toBe(5);
    expect((await owner.auditFloor())!.mac.equals(mac(5))).toBe(true);
    expect(await appStore.raiseAuditFloor(1, 9, mac(9), floorTag(macKey, orgId, 9, mac(9)))).toBe(true);
    const f = (await owner.auditFloor())!;
    expect([f.seq, f.epoch, f.orgId]).toEqual([9, 1, orgId]);
    expect(f.mac.equals(mac(9))).toBe(true);
    expect(f.tag.equals(floorTag(macKey, orgId, 9, mac(9)))).toBe(true);
  });

  it("a hostile argument cannot lower the floor, and a MAC or tag of the wrong length is refused", async () => {
    const before = (await floorSeq())!;
    expect((await app.query<{ m: boolean }>(`select ${FN}(1, 0, ${ZERO32}, ${ZERO32}) as m`)).rows[0]?.m).toBe(false);
    expect((await app.query<{ m: boolean }>(`select ${FN}(1, -4, ${ZERO32}, ${ZERO32}) as m`)).rows[0]?.m).toBe(false);
    await expect(app.query(`select ${FN}(1, 99, decode('00', 'hex'), ${ZERO32})`)).rejects.toThrow();
    await expect(app.query(`select ${FN}(1, 99, ${ZERO32}, decode('00', 'hex'))`)).rejects.toThrow();
    expect(await floorSeq()).toBe(before);
  });

  it("a temporary table named audit_chain_floor in the caller's session is not used (the search path is pinned)", async () => {
    const c = await client(runtimeConfig(k.db.cfg).keyringDatabaseUrl);
    try {
      await c.query("create temp table audit_chain_floor (like public.audit_chain_floor)");
      await c.query("insert into pg_temp.audit_chain_floor select * from public.audit_chain_floor");
      await c.query("update pg_temp.audit_chain_floor set seq = 0");
      const m = Buffer.alloc(32, 1);
      const before = (await floorSeq())!;
      const r = await c.query<{ moved: boolean }>(`select ${FN}(1, $1, $2, $2) as moved`, [before + 1, m]);
      expect(r.rows[0]?.moved).toBe(true);
      expect(await floorSeq()).toBe(before + 1);
      expect((await c.query<{ seq: string }>("select seq from pg_temp.audit_chain_floor")).rows[0]?.seq).toBe("0");
    } finally {
      await c.end();
    }
  });

  it("the function raises when no floor row exists and creates nothing", async () => {
    const c = await client(k.db.cfg.keyringDatabaseUrl);
    try {
      await c.query("begin");
      await c.query("delete from audit_chain_floor");
      await expect(c.query(`select ${FN}(1, 1, ${ZERO32}, ${ZERO32})`)).rejects.toThrow();
      await c.query("rollback");
    } finally {
      await c.end();
    }
    expect(await owner.auditFloor()).not.toBeNull();
  });
});

describe("creating the org key writes the marker in the same transaction; the server never creates one", () => {
  it("a fault between the org key and the marker rolls everything back", async () => {
    const kf = makeKeyFile();
    const db = await startTestDb({ WITAN_KEK_FILE: kf.path });
    const owner = await createKeyringOwner(db.cfg);
    try {
      // A marker that is already there makes the marker insert fail: org key, shared epoch, audit epoch and key log must all roll back.
      const c = await client(db.cfg.keyringDatabaseUrl);
      await c.query(`insert into audit_start_marker (org_id, tag) values ('stale', ${ZERO32})`);
      await c.end();
      await expect(runSetup(db.pool, { admin: "a", password: "correct horse battery" }, { cfg: db.cfg, clock: new ManualClock(), log: () => undefined })).rejects.toThrow();
      expect(await owner.getOrgKey()).toBeNull();
      expect(await owner.auditEpochs()).toEqual([]);
      expect(await owner.currentSharedEpoch()).toBeNull();
      expect(await owner.allKeyLog()).toEqual([]);
    } finally {
      await owner.close();
      await db.stop();
      kf.cleanup();
    }
  });

  it("unlockKeys on a server path never creates an org key: an org row and no org key stays without one", async () => {
    const kf = makeKeyFile();
    const db = await startTestDb({ WITAN_KEK_FILE: kf.path });
    const owner = await createKeyringOwner(db.cfg);
    try {
      await ensureOrgId(db.pool);
      const keys = await unlockKeys(db.cfg, new ManualClock(), { log: () => undefined });
      expect(keys.setupPending()).toBe(true);
      expect(await owner.getOrgKey()).toBeNull();
      expect(await owner.auditEpochs()).toEqual([]);
      expect(await owner.auditStartMarker()).toBeNull();
      await keys.close();
    } finally {
      await owner.close();
      await db.stop();
      kf.cleanup();
    }
  });
});
