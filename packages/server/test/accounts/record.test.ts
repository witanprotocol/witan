// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { readdirSync, readFileSync } from "node:fs";
import pg from "pg";
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { AccountRecordStore } from "../../src/accounts/store.js";
import type { PersonRecord } from "../../src/accounts/record.js";
import { seal } from "../../src/crypto/aead.js";
import { aad } from "../../src/crypto/encoding.js";
import { KeyServiceUnavailable, personRecordKey } from "../../src/crypto/key-service.js";
import { runtimeConfig } from "../../src/db/roles.js";
import { newPersonHandle } from "../../src/directory/builtin.js";
import type { PersonHandle } from "../../src/directory/types.js";
import { makeIntegrityReporter } from "../../src/items/integrity.js";
import { personKeyFor } from "../../src/items/sealing.js";
import { createKeyringStore, type KeyringStore } from "../../src/keyring/store.js";
import { startKeyed, type Keyed } from "../helpers/keys.js";

// The sealed person record (BP-26 Task 2; REQ-CRYPT-111 items 1 and 5, REQ-CRYPT-013, 022).
describe("the sealed person record", () => {
  let k: Keyed;
  let ring: KeyringStore;
  let kr: pg.Pool;
  let store: AccountRecordStore;
  const CANARY = "CANARY-SECRET-0123456789abcdef";
  const CANARY_ID = "CANARY-CREDENTIAL-ID-fedcba9876";

  beforeAll(async () => {
    k = await startKeyed();
    ring = createKeyringStore(runtimeConfig(k.db.cfg));
    kr = new pg.Pool({ connectionString: k.db.cfg.keyringDatabaseUrl, max: 2 });
    store = new AccountRecordStore({ pool: k.db.app, keys: k.keys, ring, clock: k.clock, report: makeIntegrityReporter({ pool: k.db.app, ring, clock: k.clock }) });
  });
  afterAll(async () => {
    await kr.end().catch(() => undefined);
    await ring.close();
    await k.stop();
  });
  afterEach(() => vi.restoreAllMocks());

  async function newPerson(): Promise<PersonHandle> {
    const h = newPersonHandle();
    await k.db.pool.query("insert into persons (person_handle) values ($1)", [h]);
    return h;
  }
  const passkey = (ref: string, over: Partial<PersonRecord["passkeys"][number]> = {}) => ({
    ref, credentialId: `${CANARY_ID}-${ref}`, publicKey: "cHVibGljLWtleQ", alg: -7, backupEligible: false, name: "laptop", addedAt: "2026-12-05T10:00:00.000Z", ...over,
  });
  const add = (h: PersonHandle, ref: string) => store.changeRecord(h, (r) => void r.passkeys.push(passkey(ref)));
  const refs = async (h: PersonHandle) => {
    const o = await store.openRecord(h);
    return o.kind === "ok" ? o.record.passkeys.map((p) => p.ref).sort() : o.kind;
  };
  const alerts = async () => Number((await k.db.pool.query<{ n: string }>("select coalesce(sum(occurrences), 0) as n from integrity_alerts where key_id = 'person-record'")).rows[0]?.n);
  const rowOf = async (h: string) => (await k.db.pool.query("select * from account_records where person_handle = $1", [h])).rows[0];
  /** Captures everything written to stdout and stderr and the console while `fn` runs. */
  async function captured(fn: () => Promise<void>): Promise<string> {
    const out: string[] = [];
    const grab = (c: unknown) => (out.push(typeof c === "string" ? c : Buffer.from(c as Uint8Array).toString()), true);
    vi.spyOn(process.stdout, "write").mockImplementation(grab as never);
    vi.spyOn(process.stderr, "write").mockImplementation(grab as never);
    for (const m of ["log", "info", "warn", "error", "debug"] as const) vi.spyOn(console, m).mockImplementation((...a: unknown[]) => void out.push(a.map(String).join(" ")));
    try {
      await fn();
    } finally {
      vi.restoreAllMocks();
    }
    return out.join("\n");
  }
  /** Seals an arbitrary plaintext as the record of `h` under the real person key, as a database writer with the keys could. */
  async function sealRaw(h: string, plain: unknown, o: { generation?: number } = {}): Promise<void> {
    const pk = await personKeyFor(k.keys, ring, h);
    const sealed = seal(personRecordKey(pk.key), `person-record_${pk.version}`, Buffer.from(JSON.stringify(plain)), aad("person_record", { org_id: k.keys.currentOrgId, person_handle: h, field: "account", person_key_version: pk.version }));
    await k.db.pool.query(
      "insert into account_records (person_handle, person_key_version, generation, sealed) values ($1, $2, $3, $4) on conflict (person_handle) do update set sealed = $4, generation = $3, person_key_version = $2",
      [h, pk.version, o.generation ?? 1, sealed],
    );
  }

  it("seals and opens round trip; no row is `none`, and the row holds none of the plaintext", async () => {
    const h = await newPerson();
    expect(await store.openRecord(h)).toEqual({ kind: "none" });
    const r = await store.changeRecord(h, (rec) => void (rec.pendingTotp = { secret: CANARY, expiresAt: "2999-01-01T00:00:00.000Z" }));
    expect(r.kind).toBe("ok");
    const o = await store.openRecord(h);
    expect(o.kind === "ok" && o.record.pendingTotp?.secret).toBe(CANARY);
    expect(o.kind === "ok" && o.record.generation).toBe(1);
    const row = await rowOf(h);
    expect(Number(row.generation)).toBe(1);
    expect((row.sealed as Buffer).includes(Buffer.from(CANARY))).toBe(false);
  });

  it("a record copied to another handle's row does not open", async () => {
    const a = await newPerson();
    const b = await newPerson();
    await add(a, "pa");
    await add(b, "pb");
    await k.db.pool.query("update account_records set sealed = (select sealed from account_records where person_handle = $1) where person_handle = $2", [b, a]);
    expect(await store.openRecord(a)).toEqual({ kind: "unreadable" });
    expect(await refs(b)).toEqual(["pb"]);
  });

  it("a flipped byte, a cut tag, an unknown format and a changed generation do not open", async () => {
    const tampers = [
      "update account_records set sealed = set_byte(sealed, length(sealed) - 1, get_byte(sealed, length(sealed) - 1) # 1) where person_handle = $1",
      "update account_records set sealed = substring(sealed from 1 for length(sealed) - 1) where person_handle = $1",
      "update account_records set sealed = set_byte(sealed, 0, 9) where person_handle = $1",
      "update account_records set generation = generation + 7 where person_handle = $1",
    ];
    for (const sql of tampers) {
      const h = await newPerson();
      await add(h, "p0");
      expect(await refs(h)).toEqual(["p0"]);
      await k.db.pool.query(sql, [h]);
      expect((await store.openRecord(h)).kind, sql).toBe("unreadable");
      expect((await store.changeRecord(h, () => undefined)).kind, sql).toBe("unreadable");
    }
  });

  // Fix round 3, item 2 (Cass N2 nit): a person key wrap that does not open is tampering in the keyring. The change path alerts on it as the read path does.
  it("a person key that does not open: the change is unreadable with an alert, as on the read path", async () => {
    const h = await newPerson();
    await add(h, "p0");
    await kr.query("update person_keys set wrapped = set_byte(wrapped, length(wrapped) - 1, get_byte(wrapped, length(wrapped) - 1) # 1) where person_handle = $1", [h]);
    const before = await alerts();
    expect((await store.changeRecord(h, () => undefined)).kind).toBe("unreadable");
    expect((await alerts()) - before).toBe(1);
    expect((await store.openRecord(h)).kind).toBe("unreadable");
  });

  it("the AAD binds the person key version: a record moved to another key version row does not open", async () => {
    const h = await newPerson();
    await add(h, "p1");
    // A second person key version exists (a replacement, REQ-CRYPT-045, is 2c work); the row is pointed at it.
    const v1 = await kr.query<{ wrapped: Buffer; org_key_version: number }>("select wrapped, org_key_version from person_keys where person_handle = $1 and version = 1", [h]);
    await kr.query("insert into person_keys (person_handle, version, wrapped, org_key_version) values ($1, 2, $2, $3)", [h, v1.rows[0]?.wrapped, v1.rows[0]?.org_key_version]);
    await k.db.pool.query("update account_records set person_key_version = 2 where person_handle = $1", [h]);
    expect((await store.openRecord(h)).kind).toBe("unreadable");
  });

  it("20 parallel first bindings for a person with no person key and no record leave one key, one record and all 20 changes", async () => {
    const h = await newPerson();
    expect((await ring.getPersonKey(h)) === null).toBe(true);
    const results = await Promise.all(Array.from({ length: 20 }, (_, i) => add(h, `p${i}`)));
    expect(results.every((r) => r.kind === "ok")).toBe(true);
    expect((await refs(h)) as string[]).toHaveLength(20);
    expect(Number((await kr.query<{ n: string }>("select count(*) as n from person_keys where person_handle = $1", [h])).rows[0]?.n)).toBe(1);
    expect(Number((await k.db.pool.query<{ n: string }>("select count(*) as n from account_records where person_handle = $1", [h])).rows[0]?.n)).toBe(1);
    expect(Number((await rowOf(h)).generation)).toBe(20);
  });

  it("the person key is created when absent and not replaced when present", async () => {
    const h = await newPerson();
    await add(h, "p0");
    const first = await ring.getPersonKey(h);
    await add(h, "p1");
    const second = await ring.getPersonKey(h);
    expect(second?.version).toBe(1);
    expect(second?.wrapped.equals((first as NonNullable<typeof first>).wrapped)).toBe(true);
  });

  it("a removal racing an addition loses neither (20 repetitions)", async () => {
    for (let i = 0; i < 20; i++) {
      const h = await newPerson();
      await add(h, "old");
      const [a, b] = await Promise.all([
        store.changeRecord(h, (r) => void (r.passkeys = r.passkeys.filter((p) => p.ref !== "old"))),
        add(h, "new"),
      ]);
      expect([a.kind, b.kind]).toEqual(["ok", "ok"]);
      expect(await refs(h)).toEqual(["new"]);
    }
  });

  it("a mutation that throws rolls back the whole change", async () => {
    const h = await newPerson();
    await add(h, "p0");
    await expect(
      store.changeRecord(h, (r) => {
        r.passkeys.length = 0;
        throw new Error("boom");
      }),
    ).rejects.toThrow(/boom/);
    expect(await refs(h)).toEqual(["p0"]);
  });

  it("an expired pending TOTP secret is dropped by the next change", async () => {
    const h = await newPerson();
    await store.changeRecord(h, (r) => void (r.pendingTotp = { secret: CANARY, expiresAt: new Date(k.clock.now().getTime() + 600_000).toISOString() }));
    k.clock.advanceMinutes(11);
    await k.keys.refresh();
    await add(h, "p0");
    const o = await store.openRecord(h);
    expect(o.kind === "ok" && o.record.pendingTotp).toBeNull();
  });

  it("a record that fails shape validation, with a canary secret, is unreadable; the canary is in no error, log or alert, and the alert is raised once per instance and period", async () => {
    const h = await newPerson();
    await sealRaw(h, { format: 1, generation: 1, totp: { secret: CANARY }, extraField: true, passkeys: [], pendingTotp: null, webauthnUserId: null, recoveryHashes: [] });
    const before = await alerts();
    let errors = "";
    const log = await captured(async () => {
      for (let i = 0; i < 3; i++) {
        errors += JSON.stringify(await store.openRecord(h));
        errors += JSON.stringify(await store.changeRecord(h, () => undefined));
      }
    });
    expect(errors).toContain("unreadable");
    for (const text of [errors, log, JSON.stringify((await k.db.pool.query("select * from integrity_alerts")).rows), JSON.stringify(await k.ring.allKeyLog())]) {
      expect(text).not.toContain(CANARY);
      expect(text).not.toContain(h);
    }
    expect((await alerts()) - before).toBe(1);
  });

  it("a key service that is not serving gives unavailable: both refuse, no alert, no change", async () => {
    const h = await newPerson();
    await add(h, "p0");
    const before = await alerts();
    k.clock.advanceMinutes(20);
    expect(k.keys.serving()).toBe(false);
    expect(await store.openRecord(h)).toEqual({ kind: "unavailable" });
    expect(await store.changeRecord(h, () => undefined)).toEqual({ kind: "unavailable" });
    await k.keys.refresh();
    expect(k.keys.serving()).toBe(true);
    expect(await refs(h)).toEqual(["p0"]);
    expect(await alerts()).toBe(before);
  });

  // BP-26 fix round 1, item 9 (Rex I3, Cass N2): only an outage is "unavailable"; a defect propagates, and both leave a content-free line.
  describe("what an open that fails maps to", () => {
    const logs: string[] = [];
    const storeWith = (over: Partial<KeyringStore>) => new AccountRecordStore({ pool: k.db.app, keys: k.keys, ring: { ...ring, ...over } as KeyringStore, clock: k.clock, report: async () => undefined, log: (m) => logs.push(m) });

    it("a key service outage is unavailable, and is logged by class", async () => {
      const h = await newPerson();
      await add(h, "p0");
      logs.length = 0;
      const s = storeWith({ getPersonKey: async () => { throw new KeyServiceUnavailable(); } });
      expect(await s.openRecord(h)).toEqual({ kind: "unavailable" });
      expect(logs).toEqual(["account record unavailable: key_service_unavailable"]);
    });

    it("a keyring connection failure is unavailable", async () => {
      const h = await newPerson();
      await add(h, "p0");
      const s = storeWith({ getPersonKey: async () => { throw Object.assign(new Error("Connection terminated"), { code: "ECONNRESET" }); } });
      expect(await s.openRecord(h)).toEqual({ kind: "unavailable" });
    });

    it("a programming error is logged by class and propagates, instead of looking like an outage", async () => {
      const h = await newPerson();
      await add(h, "p0");
      logs.length = 0;
      const s = storeWith({ getPersonKey: async () => { throw new TypeError("secret detail that must not be logged"); } });
      await expect(s.openRecord(h)).rejects.toThrow(TypeError);
      expect(logs).toEqual(["account record failed: error"]);
      expect(logs.join(" ")).not.toContain("secret detail");
      await expect(s.changeRecord(h, () => undefined)).rejects.toThrow(TypeError);
    });
  });

  it("takes the persons row before the record row (the lock order)", async () => {
    const h = await newPerson();
    await add(h, "p0");
    const holder = await k.db.pool.connect();
    try {
      await holder.query("begin");
      await holder.query("select 1 from account_records where person_handle = $1 for update", [h]);
      let done = false;
      const change = add(h, "p1").then(() => (done = true));
      await new Promise((r) => setTimeout(r, 500));
      expect(done).toBe(false);
      // The waiting change already holds the persons row: it was taken first.
      const probe = await k.db.pool.query("select 1 from persons where person_handle = $1 for update skip locked", [h]);
      expect(probe.rows).toHaveLength(0);
      await holder.query("commit");
      await change;
    } finally {
      holder.release();
    }
  });

  it("grants and policies: the app role has select, insert and update and no delete; without witan.account it sees and writes nothing", async () => {
    const h = await newPerson();
    await add(h, "p0");
    const g = await k.db.pool.query<{ p: string }>(
      "select privilege_type as p from information_schema.role_table_grants where table_name = 'account_records' and grantee = 'witan_app' order by 1",
    );
    expect(g.rows.map((r) => r.p)).toEqual(["INSERT", "SELECT", "UPDATE"]);
    const pol = await k.db.pool.query<{ policyname: string; roles: string[] }>("select policyname, roles::text[] as roles from pg_policies where tablename = 'account_records'");
    expect(pol.rows).toHaveLength(3);
    for (const p of pol.rows) expect(p.roles).toEqual(["witan_app"]);
    expect((await k.db.app.query("select * from account_records")).rows).toHaveLength(0);
    await expect(k.db.app.query("insert into account_records (person_handle, person_key_version, generation, sealed) values ($1, 1, 1, '\\x00')", [h])).rejects.toThrow(/row-level security|violates|duplicate/);
    const c = await k.db.app.connect();
    try {
      await c.query("begin");
      await c.query("select set_config('witan.account', $1, true)", [h]);
      expect((await c.query("select * from account_records")).rows).toHaveLength(1);
      await expect(c.query("delete from account_records")).rejects.toThrow(/permission denied/);
    } finally {
      await c.query("rollback").catch(() => undefined);
      c.release();
    }
  });

  it("no table of the item store or the keyring holds a canary secret or credential ID in any form", async () => {
    const h = await newPerson();
    await store.changeRecord(h, (r) => {
      r.totp = { secret: CANARY };
      r.passkeys.push(passkey("pz"));
      r.webauthnUserId = "CANARY-USER-ID-abc";
    });
    const forms = (s: string) => [s, Buffer.from(s).toString("hex"), Buffer.from(s).toString("base64"), Buffer.from(s).toString("base64url")];
    const needles = [CANARY, `${CANARY_ID}-pz`, "CANARY-USER-ID-abc"].flatMap(forms);
    for (const [pool, label] of [[k.db.pool, "item store"], [kr, "keyring"]] as const) {
      const tables = (await pool.query<{ t: string }>("select quote_ident(schemaname) || '.' || quote_ident(tablename) as t from pg_tables where schemaname not in ('pg_catalog', 'information_schema')")).rows;
      for (const { t } of tables) {
        const text = (await pool.query<{ x: string }>(`select x::text as x from ${t} x`)).rows.map((r) => r.x).join("\n");
        for (const n of needles) expect(text.includes(n), `${label} ${t}`).toBe(false);
      }
    }
  });

  it("no code under accounts/ treats an unreadable or unavailable record as none", () => {
    for (const f of readdirSync("src/accounts")) {
      const text = readFileSync(`src/accounts/${f}`, "utf8");
      for (const line of text.split("\n")) {
        if (/^\s*(\/\/|\*|\/\*|export type )/.test(line)) continue;
        expect(line, `${f}: ${line}`).not.toMatch(/(unreadable|unavailable).*kind: "none"|kind: "none".*(unreadable|unavailable)/);
      }
    }
  });
});
