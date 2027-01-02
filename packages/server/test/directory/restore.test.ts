// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// `witan restore` and the sealed directory (BP-33 Task 13): REQ-CRYPT-062, REQ-CRYPT-128 item 7.1, REQ-CRYPT-111 item 4, TC-CRYPT-036 (restore of floors and entries).
import { randomBytes } from "node:crypto";
import { readdirSync } from "node:fs";
import { runner } from "node-pg-migrate";
import { settleAllAlerts } from "../../src/alerts/raise.js";
import { hash } from "@node-rs/argon2";
import { afterEach, describe, expect, it } from "vitest";
import { credentialMac } from "../../src/accounts/credential-mac.js";
import { keyForm } from "../../src/accounts/name.js";
import { AccountRecordStore } from "../../src/accounts/store.js";
import { relyingParty, verifyAssertion } from "../../src/accounts/webauthn.js";
import { newFactorRef } from "../../src/audit/index.js";
import { runRestoreCli } from "../../src/cli/restore.js";
import { unlockKeys, type KeyService } from "../../src/crypto/key-service.js";
import { runMigrations } from "../../src/db/migrate.js";
import { provisionAppRole } from "../../src/db/roles.js";
import { BuiltinDirectory } from "../../src/directory/builtin.js";
import { plaintextHeld } from "../../src/directory/restore.js";
import { createKeyringOwner } from "../../src/keyring/store.js";
import { checkBeforeMigrations, directoryGate } from "../../src/upgrade/gate.js";
import { SoftAuthenticator } from "../helpers/authenticator.js";
import { startLegacy2b, type Legacy2b } from "../helpers/legacy-2b.js";

const log = () => undefined;

describe("witan restore and the sealed directory", () => {
  let l: Legacy2b | undefined;
  afterEach(async () => {
    await l?.stop();
    l = undefined;
  });

  async function upgraded(upgrade = true): Promise<{ x: Legacy2b; keys: KeyService; ben: string }> {
    const real = await hash("a long passphrase for ben");
    const x = await startLegacy2b({ accounts: [{ name: "ana", password: "one", admin: true }, { name: "ben", hash: real }, { name: "cat", password: "three" }] });
    l = x;
    await checkBeforeMigrations({ cfg: x.cfg, clock: x.clock, log, unlock: () => unlockKeys(x.cfg, x.clock, { log }) });
    await runMigrations(x.cfg);
    await provisionAppRole(x.cfg);
    const keys = await unlockKeys(x.cfg, x.clock, { log });
    if (upgrade) await directoryGate({ cfg: x.cfg, clock: x.clock, log, keys });
    return { x, keys, ben: x.handles.get("ben") as string };
  }
  async function restore(x: Legacy2b): Promise<{ code: number; out: string[]; err: string[] }> {
    const out: string[] = [];
    const err: string[] = [];
    const code = await runRestoreCli(["--backup-time", "2026-12-03T09:00:00Z", "--keep-keyring"], {
      cfg: x.cfg,
      clock: x.clock,
      out: (m) => out.push(m),
      err: (m) => err.push(m),
      userInfo: () => ({ username: "operator" }),
      hooks: { servingSessions: async () => 0 },
    });
    return { code, out, err };
  }
  const floors = async (x: Legacy2b): Promise<Map<string, number>> =>
    new Map((await x.ringPool.query("select person_handle, floor from record_floors")).rows.map((r) => [r.person_handle as string, Number(r.floor)]));
  const generations = async (x: Legacy2b): Promise<Map<string, number>> =>
    new Map((await x.owner.query("select person_handle, generation from account_records")).rows.map((r) => [r.person_handle as string, Number(r.generation)]));
  const entries = async (x: Legacy2b): Promise<Map<string, string>> =>
    new Map((await x.ringPool.query("select encode(mac, 'hex') as mac, person_handle from builtin_lookup")).rows.map((r) => [r.mac as string, r.person_handle as string]));

  it("refuses a store that still holds a plaintext name or hash when the restored keyring holds the sealed marker, before any write; a column left with only nulls does not refuse (REQ-CRYPT-062)", async () => {
    const { x, keys } = await upgraded(false);
    expect(await plaintextHeld(x.owner)).toBe(true);
    await x.ringPool.query("insert into sealed_directory_marker default values on conflict do nothing");
    const before = await x.dump();
    const r = await restore(x);
    expect(r.code).toBe(1);
    expect(r.err.join("\n")).toMatch(/plaintext account names/);
    expect(r.err.join("\n"), "it names the mixed pair and the way out").toMatch(/keyring backup from before the upgrade together with this item store/);
    expect(r.err.join("\n"), "it never tells the operator to start the earlier release").not.toMatch(/start the earlier release on it and let/);
    expect(await x.dump()).toBe(before);
    await x.ringPool.query("delete from sealed_directory_marker");
    // After the upgrade the columns are gone; put one back with only nulls: the test is on values, not on columns.
    await directoryGate({ cfg: x.cfg, clock: x.clock, log, keys });
    await x.owner.query("alter table users add column username text");
    expect(await plaintextHeld(x.owner)).toBe(false);
    await x.owner.query("update users set username = 'back'");
    expect(await plaintextHeld(x.owner)).toBe(true);
  });

  it("a store from before the upgrade with a keyring from before it (no marker) is a consistent pair: the restore goes on, leaves the directory alone and says the next start upgrades (REQ-CRYPT-062)", async () => {
    const { x } = await upgraded(false);
    const floorsBefore = await floors(x);
    const entriesBefore = await entries(x);
    const r = await restore(x);
    expect(r.code).not.toBe(1);
    expect(r.out.join("\n")).toMatch(/directory: not changed/);
    expect(await floors(x)).toEqual(floorsBefore);
    expect(await entries(x)).toEqual(entriesBefore);
    expect((await x.owner.query("select count(*)::int as n from audit_records where action = 'deployment.restore'")).rows[0].n).toBe(1);
    // No integrity alert for the records of the earlier format.
    expect(Number((await settleAllAlerts(), await x.owner.query("select count(*)::int as n from integrity_alerts where kind = 'person_record'")).rows[0].n)).toBe(0);
  });

  it("the restore record is appended before the keyring's directory changes: a stop before it leaves floors and entries as they were (Sol S4)", async () => {
    const { x, ben } = await upgraded();
    await x.ringPool.query("update record_floors set floor = 99 where person_handle = $1", [ben]);
    const floorsBefore = await floors(x);
    const entriesBefore = await entries(x);
    const stopped = await runRestoreCli(["--backup-time", "2026-12-03T09:00:00Z", "--keep-keyring"], {
      cfg: x.cfg,
      clock: x.clock,
      out: () => undefined,
      err: () => undefined,
      userInfo: () => ({ username: "operator" }),
      hooks: {
        servingSessions: async () => 0,
        afterVerify: () => {
          throw new Error("stop before the restore record");
        },
      },
    }).catch((e: unknown) => e);
    expect(stopped).toBeInstanceOf(Error);
    expect(await floors(x), "the lowered floor was not touched").toEqual(floorsBefore);
    expect(await entries(x)).toEqual(entriesBefore);
    expect((await x.owner.query("select count(*)::int as n from audit_records where action = 'deployment.restore'")).rows[0].n).toBe(0);
    // A complete run then sets the floors, after the record.
    const r = await restore(x);
    expect(r.code).not.toBe(1);
    expect((await floors(x)).get(ben)).toBe((await generations(x)).get(ben));
  });

  it("sets every floor to its record, whatever it was, and recomputes the entries; the account signs in afterwards (TC-CRYPT-036)", async () => {
    const { x, keys, ben } = await upgraded();
    const ana = x.handles.get("ana") as string;
    const gens = await generations(x);
    // A floor above the record (a lockout), a floor that is missing, a stray entry, and a missing entry.
    await x.ringPool.query("update record_floors set floor = 99 where person_handle = $1", [ben]);
    await x.ringPool.query("delete from record_floors where person_handle = $1", [ana]);
    const macOf = (name: string): Buffer => keys.builtinNameMac(keyForm(name));
    await x.ringPool.query("insert into builtin_lookup (mac, person_handle) values ($1, $2)", [macOf("ghost"), ana]);
    await x.ringPool.query("delete from builtin_lookup where mac = $1", [macOf("ben")]);
    const r = await restore(x);
    expect(r.code).not.toBe(1);
    expect((await floors(x)).get(ben)).toBe(gens.get(ben));
    expect((await floors(x)).get(ana)).toBe(gens.get(ana));
    const e = await entries(x);
    expect(e.get(macOf("ben").toString("hex"))).toBe(ben);
    expect(e.get(macOf("ana").toString("hex"))).toBe(ana);
    expect(e.has(macOf("ghost").toString("hex"))).toBe(false);
    expect(e.size).toBe(3);
    const ring = await createKeyringOwner(x.cfg);
    const accounts = new AccountRecordStore({ pool: x.owner, keys, ring, clock: x.clock, report: async () => undefined });
    const dir = new BuiltinDirectory(x.owner, { keys, ring, accounts });
    expect(await dir.authenticate("ben", "a long passphrase for ben")).toBe(ben);
    await ring.close();
  });

  it("restores a keyring from a backup taken before the entries had a revision, and the next start's migration gives them one (#63)", async () => {
    const { x, ben } = await upgraded();
    const dir = new URL("../../migrations-keyring", import.meta.url).pathname;
    const files = readdirSync(dir).filter((f) => f.endsWith(".sql")).sort();
    const count = files.length - files.findIndex((f) => f.endsWith("_lookup_revision.sql"));
    await runner({ databaseUrl: x.cfg.keyringDatabaseUrl, dir, direction: "down", count, migrationsTable: "pgmigrations_keyring", log: () => undefined });
    await x.ringPool.query("update record_floors set floor = 99 where person_handle = $1", [ben]);
    const before = await entries(x);
    const r = await restore(x);
    expect(r.code, r.err.join("\n")).not.toBe(1);
    expect(await floors(x)).toEqual(await generations(x));
    expect(await entries(x)).toEqual(before);
    await runMigrations(x.cfg);
    const revisions = (await x.ringPool.query("select revision from builtin_lookup")).rows.map((row) => row.revision as string);
    expect(new Set(revisions).size).toBe(before.size);
  });

  it("a record that fails to authenticate keeps its floor and its entry and stays fail closed; the others are restored (REQ-CRYPT-111 item 4)", async () => {
    const { x, keys } = await upgraded();
    const cat = x.handles.get("cat") as string;
    const before = await floors(x);
    await x.owner.query("update account_records set sealed = sealed || '\\x00'::bytea where person_handle = $1", [cat]);
    await x.ringPool.query("update record_floors set floor = 7 where person_handle = $1", [x.handles.get("ana")]);
    const r = await restore(x);
    expect(r.code).not.toBe(1);
    expect(r.out.join("\n")).toContain(cat);
    expect((await floors(x)).get(cat)).toBe(before.get(cat));
    expect((await entries(x)).get(keys.builtinNameMac(keyForm("cat")).toString("hex"))).toBe(cat);
    expect((await floors(x)).get(x.handles.get("ana") as string)).toBe((await generations(x)).get(x.handles.get("ana") as string));
    expect(Number((await settleAllAlerts(), await x.owner.query("select count(*)::int as n from integrity_alerts where kind = 'person_record'")).rows[0].n)).toBeGreaterThan(0);
  });

  it("two restored records with one name: the entry the keyring held keeps its account, the other is named and loses its entry, one alert", async () => {
    const { x, keys, ben } = await upgraded();
    const ana = x.handles.get("ana") as string;
    const ring = await createKeyringOwner(x.cfg);
    const accounts = new AccountRecordStore({ pool: x.owner, keys, ring, clock: x.clock, report: async () => undefined });
    // ben's record, as a backup of another day might hold it, carries ana's name.
    await accounts.changeRecord(ben as never, (rec) => void (rec.name = "ANA"));
    await ring.close();
    const r = await restore(x);
    expect(r.code).not.toBe(1);
    expect(r.out.join("\n")).toContain(`entry not kept): ${ben}`);
    const e = await entries(x);
    expect(e.get(keys.builtinNameMac(keyForm("ana")).toString("hex"))).toBe(ana);
    expect([...e.values()].filter((h) => h === ben)).toHaveLength(0);
    expect(Number((await settleAllAlerts(), await x.owner.query("select count(*)::int as n from integrity_alerts where kind = 'person_record'")).rows[0].n)).toBeGreaterThan(0);
  });

  describe("credential entries (slice 2d, REQ-CRYPT-062, REQ-CRYPT-111 items 2 and 4)", () => {
    /** Seals a credential into `handle`'s record, its entry pointed at `handle` for the change (as a binding does) and then set to `entry` (null: none). */
    async function holdCredential(x: Legacy2b, keys: KeyService, handle: string, id: string, entry: string | null = handle, publicKey = "AA"): Promise<void> {
      const ring = await createKeyringOwner(x.cfg);
      try {
        const mac = credentialMac(keys, id);
        await x.ringPool.query("delete from builtin_lookup where mac = $1", [mac]);
        await ring.insertLookupEntry(mac, handle);
        const accounts = new AccountRecordStore({ pool: x.owner, keys, ring, clock: x.clock, report: async () => undefined });
        const r = await accounts.changeRecord(handle as never, (rec) => {
          rec.passkeys.push({ ref: newFactorRef(), credentialId: id, publicKey, alg: -7, backupEligible: false, name: "key", addedAt: x.clock.now().toISOString() });
        });
        if (r.kind !== "ok") throw new Error(`could not seal: ${r.kind}`);
        await x.ringPool.query("delete from builtin_lookup where mac = $1", [mac]);
        if (entry !== null) await ring.insertLookupEntry(mac, entry);
      } finally {
        await ring.close();
      }
    }
    const credId = (): string => randomBytes(16).toString("base64url");
    const alerts = async (x: Legacy2b): Promise<number> => Number((await settleAllAlerts(), await x.owner.query("select count(*)::int as n from integrity_alerts where kind = 'person_record'")).rows[0].n);

    it("keeps the credential entries of the restored records and deletes the entry of a credential bound after the item store's backup", async () => {
      const { x, keys, ben } = await upgraded();
      const auth = new SoftAuthenticator();
      const kept = auth.id;
      await holdCredential(x, keys, ben, kept, ben, auth.publicKey);
      // Bound after the backup: the keyring has its entry, the restored record does not hold it.
      const later = credId();
      await x.ringPool.query("insert into builtin_lookup (mac, person_handle) values ($1, $2)", [credentialMac(keys, later), ben]);
      const revisions = async (): Promise<string[]> => (await x.ringPool.query("select revision from builtin_lookup")).rows.map((row) => row.revision as string);
      const before = await revisions();
      const r = await restore(x);
      expect(r.code).not.toBe(1);
      // A restored keyring brings back the revisions of its backup, so the restore gives every entry it keeps a new one (#63).
      const after = await revisions();
      expect(new Set(after).size).toBe(4);
      expect(after.filter((v) => before.includes(v))).toEqual([]);
      const e = await entries(x);
      expect(e.get(credentialMac(keys, kept).toString("hex"))).toBe(ben);
      expect(e.has(credentialMac(keys, later).toString("hex"))).toBe(false);
      expect(await alerts(x)).toBe(0);
      // After the restore ben's passkey resolves to him with no name, and his restored record verifies its assertion (Cass I4). The guard's own part
      // of a sign-in is the same for any handle the entry gives; the routes are covered in passkey-signin.test.ts.
      const ring = await createKeyringOwner(x.cfg);
      try {
        const accounts = new AccountRecordStore({ pool: x.owner, keys, ring, clock: x.clock, report: async () => undefined });
        expect(await accounts.credentialHolder(kept)).toBe(ben);
        const rec = await accounts.openRecord(ben as never);
        if (rec.kind !== "ok") throw new Error(`record ${rec.kind}`);
        const entry = rec.record.passkeys.find((p) => p.credentialId === kept);
        if (!entry) throw new Error("not held");
        const challenge = randomBytes(32).toString("base64url");
        const verdict = await verifyAssertion(relyingParty(x.cfg.publicBaseUrl), auth.assert(challenge, { userHandle: "u" }), challenge, entry, 0);
        expect(verdict.kind).toBe("ok");
      } finally {
        await ring.close();
      }
    });

    it("a restored record that fails to authenticate keeps every entry of its handle, its credentials' included", async () => {
      const { x, keys } = await upgraded();
      const cat = x.handles.get("cat") as string;
      const ids = [credId(), credId()];
      for (const id of ids) await holdCredential(x, keys, cat, id);
      await x.owner.query("update account_records set sealed = sealed || '\\x00'::bytea where person_handle = $1", [cat]);
      const r = await restore(x);
      expect(r.code).not.toBe(1);
      const e = await entries(x);
      for (const id of ids) expect(e.get(credentialMac(keys, id).toString("hex"))).toBe(cat);
      expect(e.get(keys.builtinNameMac(keyForm("cat")).toString("hex"))).toBe(cat);
    });

    it("one credential ID that two restored records hold keeps the entry from before the restore when it maps to one of them, with an alert", async () => {
      const { x, keys, ben } = await upgraded();
      const ana = x.handles.get("ana") as string;
      const id = credId();
      await holdCredential(x, keys, ana, id);
      await holdCredential(x, keys, ben, id, ana);
      const r = await restore(x);
      expect(r.code).not.toBe(1);
      expect(r.out.join("\n")).toMatch(/passkeys that two records hold \(no new entry, alert raised\): 1/);
      expect((await entries(x)).get(credentialMac(keys, id).toString("hex"))).toBe(ana);
      expect(await alerts(x)).toBeGreaterThan(0);
    });

    it("one credential ID that two restored records hold, whose entry before the restore maps to a third handle, gets no entry (Cass R2-N2)", async () => {
      const { x, keys, ben } = await upgraded();
      const ana = x.handles.get("ana") as string;
      const cat = x.handles.get("cat") as string;
      const id = credId();
      await holdCredential(x, keys, ana, id);
      await holdCredential(x, keys, ben, id, cat);
      const r = await restore(x);
      expect(r.code).not.toBe(1);
      expect((await entries(x)).has(credentialMac(keys, id).toString("hex"))).toBe(false);
      expect(await alerts(x)).toBeGreaterThan(0);
    });
  });
});
