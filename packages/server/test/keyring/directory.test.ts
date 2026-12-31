// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The keyring half of the sealed directory (BP-33 Task 2): lookup entries, record floors, the sealed directory marker (REQ-CRYPT-111 item 2,
// REQ-CRYPT-128 items 2, 3, 5, 7, REQ-CRYPT-129 item 7).
import { randomBytes } from "node:crypto";
import { readdirSync } from "node:fs";
import { runner } from "node-pg-migrate";
import pg from "pg";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { credentialMac } from "../../src/accounts/credential-mac.js";
import { runtimeConfig } from "../../src/db/roles.js";
import { createKeyringOwner, createKeyringStore, type KeyringOwner, type KeyringStore } from "../../src/keyring/store.js";
import { containerLogText } from "../helpers/db.js";
import { startKeyed, type Keyed } from "../helpers/keys.js";

async function client(url: string): Promise<pg.Client> {
  const c = new pg.Client({ connectionString: url });
  await c.connect();
  return c;
}

describe("lookup entries, floors and the marker", () => {
  let k: Keyed;
  let owner: KeyringOwner;
  let app: KeyringStore;
  let appSql: pg.Client;
  let ownerSql: pg.Client;

  beforeAll(async () => {
    // Postgres's own default logging, so the log check sees what a deployment without the safe flags would print.
    k = await startKeyed({}, {}, { verboseLog: true });
    owner = await createKeyringOwner(k.db.cfg);
    app = createKeyringStore(runtimeConfig(k.db.cfg));
    appSql = await client(runtimeConfig(k.db.cfg).keyringDatabaseUrl);
    ownerSql = await client(k.db.cfg.keyringDatabaseUrl);
  });
  afterAll(async () => {
    await appSql.end();
    await ownerSql.end();
    await app.close();
    await owner.close();
    await k.stop();
  });

  const mac = (): Buffer => randomBytes(32);

  describe("lookup entries", () => {
    it("two concurrent inserts of one value give one inserted and one exists, no exception, and one row", async () => {
      const m = mac();
      const r = await Promise.all([app.insertLookupEntry(m, "per_a"), app.insertLookupEntry(m, "per_b")]);
      expect(r.slice().sort()).toEqual(["exists", "inserted"]);
      expect((await ownerSql.query("select count(*)::int as n from builtin_lookup where mac = $1", [m])).rows[0].n).toBe(1);
      expect(await app.findLookupEntry(m)).toBe(r[0] === "inserted" ? "per_a" : "per_b");
    });

    it("a missing entry finds nothing; removal needs the handle it maps to, and the revision when one is given (Rex 2, round 3)", async () => {
      const m = mac();
      expect(await app.findLookupEntry(m)).toBeNull();
      expect(await app.lookupEntryRevision(m, "per_x")).toBeNull();
      await app.insertLookupEntry(m, "per_x");
      expect(await app.removeLookupEntry(m, "per_other")).toBe(false);
      expect(await app.findLookupEntry(m)).toBe("per_x");
      // A renewal, by the serving role, keeps the mapping and the age and changes the revision; a removal at the old revision removes nothing.
      const before = await app.lookupEntryRevision(m, "per_x");
      const age = async () => (await ownerSql.query("select created_at from builtin_lookup where mac = $1", [m])).rows[0]?.created_at;
      const created = await age();
      expect(await app.renewLookupEntry(m, "per_other")).toBe(false);
      expect(await app.renewLookupEntry(m, "per_x")).toBe(true);
      expect(await app.findLookupEntry(m)).toBe("per_x");
      expect(await age()).toEqual(created);
      const after = await app.lookupEntryRevision(m, "per_x");
      expect(after).not.toBeNull();
      expect(after).not.toBe(before);
      expect(await app.removeLookupEntry(m, "per_x", before as string)).toBe(false);
      expect(await app.findLookupEntry(m)).toBe("per_x");
      expect(await app.removeLookupEntry(m, "per_x", after as string)).toBe(true);
      expect(await app.findLookupEntry(m)).toBeNull();
      await app.insertLookupEntry(m, "per_x");
      expect(await app.removeLookupEntry(m, "per_x")).toBe(true);
      expect(await app.findLookupEntry(m)).toBeNull();
    });

    it("the revision is a random UUID column: every insert makes one, a rolled back insert's is not used again, and nothing rests on the row version (#63)", async () => {
      const m = mac();
      const insert = "insert into builtin_lookup (mac, person_handle) values ($1, 'per_rev') returning revision";
      await ownerSql.query("begin");
      const rolledBack = (await ownerSql.query(insert, [m])).rows[0]?.revision as string;
      await ownerSql.query("rollback");
      const seen = [rolledBack];
      for (let i = 0; i < 2; i++) {
        expect(await app.insertLookupEntry(m, "per_rev")).toBe("inserted");
        seen.push((await app.lookupEntryRevision(m, "per_rev")) as string);
        expect(await app.removeLookupEntry(m, "per_rev", seen.at(-2) as string)).toBe(false);
        expect(await app.removeLookupEntry(m, "per_rev", seen.at(-1) as string)).toBe(true);
      }
      expect(new Set(seen).size).toBe(3);
      for (const r of seen) expect(r).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
      // The row version changes and the revision does not: the removal at that revision still finds the entry, so it compares the column alone.
      await app.insertLookupEntry(m, "per_rev");
      const rev = (await app.lookupEntryRevision(m, "per_rev")) as string;
      await ownerSql.query("update builtin_lookup set created_at = created_at where mac = $1", [m]);
      expect(await app.lookupEntryRevision(m, "per_rev")).toBe(rev);
      expect(await app.removeLookupEntry(m, "per_rev", rev)).toBe(true);
    });

    it("the migration gives every entry that exists a revision of its own and keeps its mapping and age (#63)", async () => {
      const dir = new URL("../../migrations-keyring", import.meta.url).pathname;
      const migrate = (direction: "up" | "down", count: number) =>
        runner({ databaseUrl: k.db.cfg.keyringDatabaseUrl, dir, direction, count, migrationsTable: "pgmigrations_keyring", log: () => undefined });
      const files = readdirSync(dir).filter((f) => f.endsWith(".sql")).sort();
      const undone = files.length - files.findIndex((f) => f.endsWith("_lookup_revision.sql"));
      const macs = [mac(), mac()];
      const rows = async () => (await ownerSql.query("select mac, person_handle, created_at from builtin_lookup where mac = any($1) order by mac", [macs])).rows;
      await migrate("down", undone);
      let before: unknown;
      try {
        for (const m of macs) await ownerSql.query("insert into builtin_lookup (mac, person_handle, created_at) values ($1, 'per_mig', now() - interval '1 hour')", [m]);
        before = await rows();
      } finally {
        await migrate("up", undone);
      }
      expect(await rows()).toEqual(before);
      const all = (await ownerSql.query("select revision from builtin_lookup")).rows.map((x) => x.revision as string);
      expect(all).not.toContain(null);
      expect(new Set(all).size).toBe(all.length);
      expect(all.length).toBeGreaterThanOrEqual(2);
    });

    it("an erasure log with an entry stops the way back: it is kept for the life of the deployment (REQ-CRYPT-132)", async () => {
      const dir = new URL("../../migrations-keyring", import.meta.url).pathname;
      const files = readdirSync(dir).filter((f) => f.endsWith(".sql")).sort();
      const count = files.length - files.findIndex((f) => f.endsWith("_erasure_log.sql"));
      const down = () => runner({ databaseUrl: k.db.cfg.keyringDatabaseUrl, dir, direction: "down", count, migrationsTable: "pgmigrations_keyring", log: () => undefined });
      await ownerSql.query("insert into erasure_log (entry, kind, version_id, dek_id, at, action_id) values (1, 'version', 'iv_x', 'dk_x', now(), 'act_x')");
      try {
        await expect(down()).rejects.toThrow(/erasure log/);
        expect((await ownerSql.query("select dek_id from erasure_log")).rows).toEqual([{ dek_id: "dk_x" }]);
      } finally {
        await ownerSql.query("delete from erasure_log");
      }
    });

    it("asserts the value in code before any statement: a short, long or missing MAC never reaches the database", async () => {
      await expect(app.insertLookupEntry(Buffer.alloc(31), "per_x")).rejects.toThrow(TypeError);
      await expect(app.insertLookupEntry(Buffer.alloc(33), "per_x")).rejects.toThrow(TypeError);
      await expect(app.insertLookupEntry(null as unknown as Buffer, "per_x")).rejects.toThrow(TypeError);
      await expect(app.insertLookupEntry(mac(), "")).rejects.toThrow(TypeError);
    });

    it("the database log holds no entry value and no row after 50 duplicate inserts", async () => {
      const m = mac();
      await app.insertLookupEntry(m, "per_dup");
      for (let i = 0; i < 50; i++) expect(await app.insertLookupEntry(m, "per_dup")).toBe("exists");
      // A raw violation, as a database writer would cause, prints the value: the control that proves the check below can see it.
      const control = mac();
      await ownerSql.query("insert into builtin_lookup (mac, person_handle) values ($1, 'per_ctl')", [control]);
      await ownerSql.query("insert into builtin_lookup (mac, person_handle) values ($1, 'per_ctl')", [control]).catch(() => undefined);
      const log = containerLogText(k.db.container);
      expect(log).toContain(control.toString("hex"));
      expect(log).not.toContain(m.toString("hex"));
      const afterControl = log.slice(log.indexOf(control.toString("hex")) + 64);
      expect(afterControl).not.toContain(m.toString("hex"));
      // None of the 50 duplicates produced a `Key (` line: the only one in the log is the control's.
      expect(log.match(/Key \(/g)?.length ?? 0).toBe(1);
      expect(log).not.toContain("Failing row contains");
    });

    it("the entries older than the age are found on the database clock, in MAC order, at most the limit", async () => {
      const old = mac();
      const fresh = mac();
      await ownerSql.query("insert into builtin_lookup (mac, person_handle, created_at) values ($1, 'per_old', now() - interval '1000 seconds')", [old]);
      await app.insertLookupEntry(fresh, "per_fresh");
      const found = await app.lookupEntriesOlderThan(900, 100);
      expect(found.some((e) => e.mac.equals(old) && e.handle === "per_old" && e.ageSeconds >= 1000)).toBe(true);
      expect(found.some((e) => e.mac.equals(fresh))).toBe(false);
      expect(await app.lookupEntriesOlderThan(900, 1)).toHaveLength(1);
      expect(await app.lookupEntryCount()).toBeGreaterThan(0);
    });

    it("an insert that would violate the constraint is not reachable through the store: a raw one is refused by the database", async () => {
      await expect(appSql.query("insert into builtin_lookup (mac, person_handle) values ($1, 'per_short')", [Buffer.alloc(5)])).rejects.toThrow();
      await expect(appSql.query("insert into builtin_lookup (mac, person_handle) values (null, 'per_null')")).rejects.toThrow();
    });
  });

  describe("builtin-cred entries (slice 2d, REQ-CRYPT-111 item 2)", () => {
    it("a credential entry and a name entry for one handle both insert and both resolve to the handle", async () => {
      const cred = credentialMac(k.keys, randomBytes(16).toString("base64url"));
      const name = k.keys.builtinNameMac(`cred-owner-${randomBytes(4).toString("hex")}`);
      expect(await app.insertLookupEntry(name, "per_both")).toBe("inserted");
      expect(await app.insertLookupEntry(cred, "per_both")).toBe("inserted");
      expect(await app.findLookupEntry(name)).toBe("per_both");
      expect(await app.findLookupEntry(cred)).toBe("per_both");
    });

    it("20 parallel inserts of one credential entry give one inserted, and the database log has no Key ( line for it", async () => {
      const cred = credentialMac(k.keys, randomBytes(32).toString("base64url"));
      const before = containerLogText(k.db.container).match(/Key \(/g)?.length ?? 0;
      const r = await Promise.all(Array.from({ length: 20 }, (_, i) => app.insertLookupEntry(cred, `per_par_${i % 3}`)));
      expect(r.filter((x) => x === "inserted")).toHaveLength(1);
      expect(r.filter((x) => x === "exists")).toHaveLength(19);
      const log = containerLogText(k.db.container);
      expect(log.match(/Key \(/g)?.length ?? 0).toBe(before);
      expect(log).not.toContain(cred.toString("hex"));
    });
  });

  describe("the credential entries readiness row (REQ-CRYPT-111 item 2, REQ-CRYPT-129)", () => {
    it("is absent on a new keyring, the owner marks it once, and marking is idempotent", async () => {
      expect(await owner.credentialEntriesReady()).toBe(false);
      await owner.markCredentialEntriesReady();
      await owner.markCredentialEntriesReady();
      expect(await owner.credentialEntriesReady()).toBe(true);
      expect((await ownerSql.query("select count(*)::int as n from credential_entries_ready")).rows[0].n).toBe(1);
    });

    it("the serving role can neither read, create nor remove it", async () => {
      await expect(appSql.query("select * from credential_entries_ready")).rejects.toThrow(/permission denied/);
      await expect(appSql.query("insert into credential_entries_ready default values")).rejects.toThrow(/permission denied/);
      await expect(appSql.query("delete from credential_entries_ready")).rejects.toThrow(/permission denied/);
    });

    it("the serving KeyringStore has no method for it", () => {
      expect((app as unknown as Record<string, unknown>).credentialEntriesReady).toBeUndefined();
      expect((app as unknown as Record<string, unknown>).markCredentialEntriesReady).toBeUndefined();
    });
  });

  describe("record floors", () => {
    it("a missing floor reads 0 and the function creates it", async () => {
      expect(await app.floorOf("per_new")).toBe(0);
      expect(await app.raiseFloor("per_new", 3)).toBe(3);
      expect(await app.floorOf("per_new")).toBe(3);
    });

    it("never lowers: a second raise below the held value is a no-op that returns the held value", async () => {
      await app.raiseFloor("per_hold", 9);
      expect(await app.raiseFloor("per_hold", 4)).toBe(9);
      expect(await app.raiseFloor("per_hold", 9)).toBe(9);
      expect(await app.floorOf("per_hold")).toBe(9);
    });

    it("20 parallel raises with shuffled values end at the highest and return it", async () => {
      const values = Array.from({ length: 20 }, (_, i) => i + 1).sort(() => Math.random() - 0.5);
      const returned = await Promise.all(values.map((v) => app.raiseFloor("per_race", v)));
      expect(await app.floorOf("per_race")).toBe(20);
      for (const r of returned) expect(r).toBeGreaterThanOrEqual(1);
      expect(returned).toContain(20);
    });

    it("the function pins its search path: a temporary table of the caller does not stand in for record_floors", async () => {
      await appSql.query("create temporary table record_floors (person_handle text, floor bigint)");
      try {
        await appSql.query("select public.witan_record_floor_raise('per_temp', 5)");
        expect((await appSql.query("select count(*)::int as n from pg_temp.record_floors")).rows[0].n).toBe(0);
      } finally {
        await appSql.query("drop table pg_temp.record_floors");
      }
      expect(await app.floorOf("per_temp")).toBe(5);
      const cfg = (await ownerSql.query("select proconfig from pg_proc where proname = 'witan_record_floor_raise'")).rows[0].proconfig as string[];
      expect(cfg).toContain("search_path=pg_catalog, pg_temp");
    });

    it("rejects a negative generation", async () => {
      await expect(app.raiseFloor("per_neg", -1)).rejects.toThrow();
    });

    it("the owner's lowerFloor sets the value exactly, which only the restore procedure does", async () => {
      await app.raiseFloor("per_restore", 7);
      await owner.lowerFloor("per_restore", 4);
      expect(await app.floorOf("per_restore")).toBe(4);
      await owner.lowerFloor("per_restore_new", 2);
      expect(await app.floorOf("per_restore_new")).toBe(2);
    });
  });

  describe("person key and floor in one statement (F3)", () => {
    it("returns the key and the floor, or null for a person with no key, and issues one query", async () => {
      const handle = "per_pkf";
      await app.insertPersonKey({ handle, version: 1, wrapped: Buffer.from("wrapped"), orgKeyVersion: 1 });
      await app.raiseFloor(handle, 6);
      let queries = 0;
      const pool = (app as unknown as { pool: pg.Pool }).pool;
      const original = pool.query.bind(pool);
      (pool as unknown as { query: unknown }).query = (...a: unknown[]) => {
        queries++;
        return (original as (...x: unknown[]) => unknown)(...a);
      };
      try {
        const got = await app.personKeyAndFloor(handle);
        expect(got?.floor).toBe(6);
        expect(got?.key).toMatchObject({ handle, version: 1, orgKeyVersion: 1 });
        expect(queries).toBe(1);
        expect(await app.personKeyAndFloor("per_none")).toBeNull();
        expect((await app.personKeyAndFloor(handle, 2))).toBeNull();
      } finally {
        (pool as unknown as { query: unknown }).query = original;
      }
    });

    it("a person with a key and no floor row has floor 0", async () => {
      await app.insertPersonKey({ handle: "per_nofloor", version: 1, wrapped: Buffer.from("w"), orgKeyVersion: 1 });
      expect((await app.personKeyAndFloor("per_nofloor"))?.floor).toBe(0);
    });
  });

  describe("the sealed directory marker and the rights of the serving role", () => {
    it("first-run setup wrote the marker in the transaction that created the org key", async () => {
      expect(await app.marker()).toBe(true);
      expect(await owner.getOrgKey()).not.toBeNull();
    });

    it("the serving role can neither create nor remove the marker, and cannot change a floor or an entry's value", async () => {
      await expect(appSql.query("insert into sealed_directory_marker default values")).rejects.toThrow(/permission denied/);
      await expect(appSql.query("delete from sealed_directory_marker")).rejects.toThrow(/permission denied/);
      await expect(appSql.query("update sealed_directory_marker set created_at = now()")).rejects.toThrow(/permission denied/);
      await expect(appSql.query("update record_floors set floor = 0")).rejects.toThrow(/permission denied/);
      await expect(appSql.query("delete from record_floors")).rejects.toThrow(/permission denied/);
      await expect(appSql.query("insert into record_floors (person_handle, floor) values ('per_direct', 1)")).rejects.toThrow(/permission denied/);
      await expect(appSql.query("update builtin_lookup set person_handle = 'per_other'")).rejects.toThrow(/permission denied/);
      await expect(appSql.query("truncate builtin_lookup")).rejects.toThrow(/permission denied/);
      expect(await app.marker()).toBe(true);
    });

    it("the owner's writeMarker is idempotent", async () => {
      await owner.writeMarker();
      await owner.writeMarker();
      expect((await ownerSql.query("select count(*)::int as n from sealed_directory_marker")).rows[0].n).toBe(1);
    });

    it("createOrgKey takes no option to skip the marker", () => {
      // The org key is created by first-run setup only, and every org key is created with its marker in one transaction.
      expect(owner.createOrgKey.length).toBe(3);
    });
  });
});
