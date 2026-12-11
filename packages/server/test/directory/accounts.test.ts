// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import pg from "pg";
import { credentialMac } from "../../src/accounts/credential-mac.js";
import { keyForm } from "../../src/accounts/name.js";
import { ENTRY_GRACE_SECONDS, CreationStalled, createBuiltinAccount, type AccountDeps } from "../../src/directory/accounts.js";
import { sweepOrphanEntries } from "../../src/directory/entry-sweep.js";
import { createKeyringOwner, type KeyringOwner } from "../../src/keyring/store.js";
import { containerLogText } from "../helpers/db.js";
import { accountDeps, fakeHash } from "../helpers/accounts.js";
import { startKeyed, type Keyed } from "../helpers/keys.js";

const PW = "correct horse battery staple";

describe("creating a built-in account (REQ-CRYPT-111 items 1 and 2, REQ-CRYPT-129 item 10, TC-CRYPT-034)", () => {
  let k: Keyed;
  let owner: KeyringOwner;
  let deps: AccountDeps;
  const rowCounts = async () => {
    const q = async (t: string) => Number((await k.db.pool.query<{ n: string }>(`select count(*) as n from ${t}`)).rows[0]?.n);
    return { persons: await q("persons"), users: await q("users"), records: await q("account_records"), scopes: await q("scopes") };
  };

  beforeAll(async () => {
    k = await startKeyed({}, {}, { verboseLog: true });
    owner = await createKeyringOwner(k.db.cfg);
    deps = accountDeps({ pool: k.db.pool, ring: k.ring, keys: k.keys, clock: k.clock, hash: fakeHash });
  });
  afterAll(async () => {
    await owner.close();
    await k.stop();
  });

  it("a name whose key form is taken is refused before anything is written to the item store, whatever its spelling (TC-CRYPT-034 a)", async () => {
    const first = await createBuiltinAccount(deps, { name: "Erin", password: PW, isAdmin: false });
    expect("handle" in first).toBe(true);
    const after = await rowCounts();
    const entries = await owner.lookupEntryCount();
    for (const again of ["ERIN", "erin", "Erin"]) {
      expect(await createBuiltinAccount(deps, { name: again, password: PW, isAdmin: false }), again).toEqual({ refused: "name_taken" });
    }
    // A compatibility form is refused by the creation rule itself, before any entry is looked at.
    expect(await createBuiltinAccount(deps, { name: "ｅｒｉｎ", password: PW, isAdmin: false })).toEqual({ refused: "compat_variant" });
    expect(await createBuiltinAccount(deps, { name: "josé", password: PW, isAdmin: false })).toHaveProperty("handle");
    const afterJose = await rowCounts();
    expect(await createBuiltinAccount(deps, { name: "josé", password: PW, isAdmin: false })).toEqual({ refused: "name_taken" });
    expect(await rowCounts()).toEqual(afterJose);
    expect(afterJose.users).toBe(after.users + 1);
    expect(await owner.lookupEntryCount()).toBe(entries + 1);
  });

  it("every refusal reason of the name rule refuses, and writes nothing", async () => {
    const before = await rowCounts();
    const entries = await owner.lookupEntryCount();
    const bad: Array<[string, string]> = [
      ["", "empty"],
      ["two words", "space"],
      ["a‮b", "bidi"],
      ["x\u0000y", "control"],
      ["a".repeat(300), "too_long"],
    ];
    for (const [name, reason] of bad) expect(await createBuiltinAccount(deps, { name, password: PW, isAdmin: false }), reason).toEqual({ refused: reason });
    expect(await rowCounts()).toEqual(before);
    expect(await owner.lookupEntryCount()).toBe(entries);
  });

  it("the account has a record at generation 1, a floor of 1, a private scope and a user row with no name", async () => {
    const made = await createBuiltinAccount(deps, { name: "carol", password: PW, isAdmin: true });
    if (!("handle" in made)) throw new Error("refused");
    const opened = await deps.accounts.openRecord(made.handle);
    expect(opened.kind === "ok" && opened.record.name).toBe("carol");
    expect(opened.kind === "ok" && opened.record.passwordLong).toBe(true);
    expect(await owner.floorOf(made.handle)).toBe(1);
    expect(await owner.findLookupEntry(k.keys.builtinNameMac(keyForm("carol")))).toBe(made.handle);
    expect((await k.db.pool.query("select 1 from scopes where owner_handle = $1 and kind = 'private'", [made.handle])).rowCount).toBe(1);
    expect((await k.db.pool.query<{ is_admin: boolean }>("select is_admin from users u join persons p on p.id = u.person_id where p.person_handle = $1", [made.handle])).rows[0]?.is_admin).toBe(true);
  });

  it("a fault after the entry insert leaves an entry and nothing else; the name is blocked until the sweep removes the entry after the grace (TC-CRYPT-034 d)", async () => {
    const before = await rowCounts();
    const faulty: AccountDeps = {
      ...deps,
      step: (n) => {
        if (n === "after_entry") throw new Error("injected");
      },
    };
    await expect(createBuiltinAccount(faulty, { name: "frank", password: PW, isAdmin: false })).rejects.toThrow(/injected/);
    expect(await rowCounts()).toEqual(before);
    expect(await createBuiltinAccount(deps, { name: "frank", password: PW, isAdmin: false })).toEqual({ refused: "name_taken" });
    const sweepDeps = { pool: k.db.app, ring: k.ring, keys: k.keys, writesPaused: async () => false };
    expect(await sweepOrphanEntries(sweepDeps, { graceSeconds: ENTRY_GRACE_SECONDS })).toBe(0); // within the grace
    const kr = new pg.Client({ connectionString: k.db.cfg.keyringDatabaseUrl });
    await kr.connect();
    try {
      await kr.query("update builtin_lookup set created_at = now() - interval '1000 seconds' where mac = $1", [k.keys.builtinNameMac(keyForm("frank"))]);
    } finally {
      await kr.end();
    }
    expect(await sweepOrphanEntries(sweepDeps)).toBe(1);
    expect(await createBuiltinAccount(deps, { name: "frank", password: PW, isAdmin: false })).toHaveProperty("handle");
  });

  it("the sweep never removes an entry whose handle has a record, never more than the limit, never while paused, and reaches an orphan behind real accounts", async () => {
    const sweepDeps = (paused = false) => ({ pool: k.db.app, ring: k.ring, keys: k.keys, writesPaused: async () => paused });
    const kr = new pg.Client({ connectionString: k.db.cfg.keyringDatabaseUrl });
    await kr.connect();
    try {
      await kr.query("update builtin_lookup set created_at = now() - interval '5000 seconds'");
      const real = await owner.lookupEntryCount();
      expect(await sweepOrphanEntries(sweepDeps())).toBe(0); // all real
      expect(await owner.lookupEntryCount()).toBe(real);
      for (let i = 0; i < 3; i++) {
        await kr.query("insert into builtin_lookup (mac, person_handle, created_at) values (decode(md5($1) || md5($1 || 'x'), 'hex'), $2, now() - interval '2000 seconds')", [`orphan${i}`, `orphan_handle_${i}`]);
      }
      expect(await sweepOrphanEntries(sweepDeps(true))).toBe(0); // paused
      expect(await sweepOrphanEntries(sweepDeps(), { limit: 2 })).toBe(2);
      expect(await sweepOrphanEntries(sweepDeps(), { limit: 2 })).toBe(1);
      expect(await owner.lookupEntryCount()).toBe(real);
    } finally {
      await kr.end();
    }
  });

  it("a creation stalled past half the grace is abandoned, and the sweep does not remove the entry of a creation that can still commit", async () => {
    const before = await rowCounts();
    const slow: AccountDeps = {
      ...deps,
      step: (n) => {
        if (n === "before_commit") k.clock.advanceMinutes(8); // 480 s, over half of 900 s
      },
    };
    await expect(createBuiltinAccount(slow, { name: "gina", password: PW, isAdmin: false })).rejects.toBeInstanceOf(CreationStalled);
    expect(await rowCounts()).toEqual(before);
    await k.keys.refresh();
    // The entry is fresh on the keyring's own clock, inside the grace: not swept while a creation could still be committing.
    expect(await sweepOrphanEntries({ pool: k.db.app, ring: k.ring, keys: k.keys, writesPaused: async () => false })).toBe(0);
  });

  it("20 parallel creations of one name end with one account, and the database log holds no key value or failing row", async () => {
    const results = await Promise.all(Array.from({ length: 20 }, () => createBuiltinAccount(deps, { name: "Parallel", password: PW, isAdmin: false })));
    expect(results.filter((r) => "handle" in r)).toHaveLength(1);
    expect(results.filter((r) => "refused" in r && r.refused === "name_taken")).toHaveLength(19);
    const log = containerLogText(k.db.container);
    expect(log).not.toContain("Key (");
    expect(log).not.toContain("Failing row contains");
  });

  it("the sweep removes a credential entry whose handle has no person and no record after the grace, and not before (slice 2d, REQ-CRYPT-111 item 2)", async () => {
    const sweepDeps = { pool: k.db.app, ring: k.ring, keys: k.keys, writesPaused: async () => false };
    const kr = new pg.Client({ connectionString: k.db.cfg.keyringDatabaseUrl });
    await kr.connect();
    try {
      // Every entry so far is old and real; then one credential entry of no account, inside the grace.
      await kr.query("update builtin_lookup set created_at = now() - interval '5000 seconds'");
      await sweepOrphanEntries(sweepDeps, { limit: 1000 }); // what earlier cases left behind (the stalled creation's entry)
      const id = randomBytes(16).toString("base64url");
      expect(await k.ring.insertLookupEntry(credentialMac(k.keys, id), "orphan_cred_handle")).toBe("inserted");
      expect(await sweepOrphanEntries(sweepDeps, { graceSeconds: ENTRY_GRACE_SECONDS })).toBe(0);
      expect(await k.ring.findLookupEntry(credentialMac(k.keys, id))).toBe("orphan_cred_handle");
      await kr.query("update builtin_lookup set created_at = now() - interval '1000 seconds' where mac = $1", [credentialMac(k.keys, id)]);
      expect(await sweepOrphanEntries(sweepDeps)).toBe(1);
      expect(await k.ring.findLookupEntry(credentialMac(k.keys, id))).toBeNull();
    } finally {
      await kr.end();
    }
  });

  it("a pass checks each handle once, whatever its number of entries (a name and three credentials), and keeps them all (Cass N5)", async () => {
    const made = await createBuiltinAccount(deps, { name: "hana", password: PW, isAdmin: false });
    if (!("handle" in made)) throw new Error("not created");
    for (let i = 0; i < 3; i++) await k.ring.insertLookupEntry(credentialMac(k.keys, randomBytes(16).toString("base64url")), made.handle);
    const kr = new pg.Client({ connectionString: k.db.cfg.keyringDatabaseUrl });
    await kr.connect();
    try {
      await kr.query("update builtin_lookup set created_at = now() - interval '5000 seconds'");
      await sweepOrphanEntries({ pool: k.db.app, ring: k.ring, keys: k.keys, writesPaused: async () => false }, { limit: 1000 }); // what earlier cases left behind
      const handles = Number((await kr.query<{ n: string }>("select count(distinct person_handle) as n from builtin_lookup")).rows[0]?.n);
      const mine = Number((await kr.query<{ n: string }>("select count(*) as n from builtin_lookup where person_handle = $1", [made.handle])).rows[0]?.n);
      expect(mine).toBe(4);
      let checks = 0;
      const counted = { connect: () => ((checks += 1), k.db.app.connect()) };
      expect(await sweepOrphanEntries({ pool: counted, ring: k.ring, keys: k.keys, writesPaused: async () => false })).toBe(0);
      expect(checks).toBe(handles);
      expect(Number((await kr.query<{ n: string }>("select count(*) as n from builtin_lookup where person_handle = $1", [made.handle])).rows[0]?.n)).toBe(4);
    } finally {
      await kr.end();
    }
  });
});

describe("migration 0057: the name and hash columns leave `users` only when it is empty", () => {
  it("an empty 2b layout drops them; a layout with accounts is byte for byte unchanged", async () => {
    const k = await startKeyed();
    try {
      const sql = readFileSync(new URL("../../migrations/0057_sealed_directory.sql", import.meta.url), "utf8");
      const up = sql.split("-- Down Migration")[0]?.replace(/^.*-- Up Migration/s, "") ?? "";
      const dump = async () =>
        JSON.stringify({
          cols: (await k.db.pool.query("select column_name, data_type, is_nullable from information_schema.columns where table_name = 'users' order by column_name")).rows,
          idx: (await k.db.pool.query("select indexname, indexdef from pg_indexes where tablename = 'users' order by indexname")).rows,
        });
      // Put the 2b layout back; the first admin of the fixture is a user, so the table is not empty.
      await k.db.pool.query("alter table users add column username text not null default 'x', add column password_hash text not null default 'x'");
      await k.db.pool.query("create unique index users_username_lower on users (lower(username))");
      const before = await dump();
      await k.db.pool.query(up);
      expect(await dump()).toBe(before);
      await k.db.pool.query("truncate users, persons cascade");
      await k.db.pool.query(up);
      const after = JSON.parse(await dump()) as { cols: Array<{ column_name: string }>; idx: Array<{ indexname: string }> };
      expect(after.cols.map((c) => c.column_name).sort()).toEqual(["created_at", "generation", "is_admin", "person_id", "status"]);
      expect(after.idx.some((i) => i.indexname === "users_username_lower")).toBe(false);
    } finally {
      await k.stop();
    }
  });
});
