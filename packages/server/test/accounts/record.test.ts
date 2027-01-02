// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { surviveLostConnections } from "../../src/db/lost-connection.js";
import { settleAllAlerts } from "../../src/alerts/raise.js";
import { readdirSync, readFileSync } from "node:fs";
import pg from "pg";
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { AccountRecordStore } from "../../src/accounts/store.js";
import { credentialMac } from "../../src/accounts/credential-mac.js";
import { newRecord, parseRecord, type PersonRecord } from "../../src/accounts/record.js";
import type { PoolClient } from "pg";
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
  let stepHook: ((name: string) => Promise<void> | void) | undefined;
  const logs0: string[] = [];
  const CANARY = "CANARY-SECRET-0123456789abcdef";
  const CANARY_ID = "CANARY-CREDENTIAL-ID-fedcba9876";

  beforeAll(async () => {
    k = await startKeyed();
    ring = createKeyringStore(runtimeConfig(k.db.cfg));
    kr = new pg.Pool({ connectionString: k.db.cfg.keyringDatabaseUrl, max: 2 });
    surviveLostConnections(kr);
    store = new AccountRecordStore({
      pool: k.db.app, keys: k.keys, ring, clock: k.clock, report: makeIntegrityReporter({ pool: k.db.app, ring, clock: k.clock }),
      log: (m) => logs0.push(m), step: async (n) => void (await stepHook?.(n)),
    });
  });
  afterAll(async () => {
    await kr.end().catch(() => undefined);
    await ring.close();
    await k.stop();
  });
  afterEach(() => {
    vi.restoreAllMocks();
    stepHook = undefined;
  });

  let seq = 0;
  /** A person with a person key, a record at generation 1 and a floor of 1: what account creation leaves (Task 5 does it through `createBuiltinAccount`). */
  async function newPerson(): Promise<PersonHandle> {
    const h = newPersonHandle();
    await k.db.pool.query("insert into persons (person_handle) values ($1)", [h]);
    await personKeyFor(k.keys, ring, h);
    const tx = await k.db.pool.connect();
    try {
      await tx.query("begin");
      await store.createRecord(h, { name: `Person ${++seq}`, passwordHash: "$argon2id$v=19$m=19456,t=2,p=1$c2FsdA$aGFzaA", passwordLong: false }, tx as PoolClient);
      await tx.query("commit");
    } finally {
      tx.release();
    }
    await store.raiseFloorAfterCommit(h, 1);
    return h;
  }
  /** The plaintext of the current record of `h` (for a test that seals a variation of it). */
  async function currentPlain(h: string): Promise<Record<string, unknown>> {
    const o = await store.openRecord(h as PersonHandle);
    if (o.kind !== "ok") throw new Error(`no record: ${o.kind}`);
    return { ...o.record } as unknown as Record<string, unknown>;
  }
  const passkey = (ref: string, over: Partial<PersonRecord["passkeys"][number]> = {}) => ({
    ref, credentialId: credId(ref), publicKey: "cHVibGljLWtleQ", alg: -7, backupEligible: false, name: "laptop", addedAt: "2026-12-05T10:00:00.000Z", ...over,
  });
  /** A canonical base64url credential ID that carries the canary text, so every form of the canary also finds the ID. */
  const credId = (ref: string): string => Buffer.from(`${CANARY_ID}-${ref}`).toString("base64url");
  /**
   * As a binding does first (slice 2d, REQ-CRYPT-111 item 2): the credential's entry, so the store's seal step accepts the change that adds it. These tests
   * reuse one ID across accounts, so the entry is pointed at the account in hand.
   */
  const entry = (h: PersonHandle, ...refs: string[]) =>
    Promise.all(
      refs.map(async (ref) => {
        const mac = credentialMac(k.keys, credId(ref));
        await kr.query("delete from builtin_lookup where mac = $1 and person_handle <> $2", [mac, h]);
        await ring.insertLookupEntry(mac, h);
      }),
    );
  const add = async (h: PersonHandle, ref: string) => {
    await entry(h, ref);
    return store.changeRecord(h, (r) => void r.passkeys.push(passkey(ref)));
  };
  const refs = async (h: PersonHandle) => {
    const o = await store.openRecord(h);
    return o.kind === "ok" ? o.record.passkeys.map((p) => p.ref).sort() : o.kind;
  };
  const alerts = async () => Number((await settleAllAlerts(), await k.db.pool.query<{ n: string }>("select coalesce(sum(occurrences), 0) as n from integrity_alerts where kind = 'person_record'")).rows[0]?.n);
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
    await k.db.pool.query("delete from account_records where person_handle = $1", [h]);
    const pk = await personKeyFor(k.keys, ring, h);
    const sealed = seal(personRecordKey(pk.key), `person-record_${pk.version}`, Buffer.from(JSON.stringify(plain)), aad("person_record", { org_id: k.keys.currentOrgId, person_handle: h, field: "account", person_key_version: pk.version }));
    await k.db.pool.query(
      "insert into account_records (person_handle, person_key_version, generation, sealed) values ($1, $2, $3, $4) on conflict (person_handle) do update set sealed = $4, generation = $3, person_key_version = $2",
      [h, pk.version, o.generation ?? 1, sealed],
    );
  }

  it("seals and opens round trip; the row holds none of the plaintext", async () => {
    const h = await newPerson();
    const first = await store.openRecord(h);
    expect(first.kind === "ok" && first.record.generation).toBe(1);
    const r = await store.changeRecord(h, (rec) => void (rec.pendingTotp = { secret: CANARY, expiresAt: "2999-01-01T00:00:00.000Z" }));
    expect(r.kind).toBe("ok");
    const o = await store.openRecord(h);
    expect(o.kind === "ok" && o.record.pendingTotp?.secret).toBe(CANARY);
    expect(o.kind === "ok" && o.record.generation).toBe(2);
    const row = await rowOf(h);
    expect(Number(row.generation)).toBe(2);
    expect((row.sealed as Buffer).includes(Buffer.from(CANARY))).toBe(false);
    expect((row.sealed as Buffer).includes(Buffer.from("argon2id"))).toBe(false);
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

  it("20 parallel changes commit at n+1 each, leave one record, and the floor ends at the last generation", async () => {
    const h = await newPerson();
    const results = await Promise.all(Array.from({ length: 20 }, (_, i) => add(h, `p${i}`)));
    expect(results.every((r) => r.kind === "ok")).toBe(true);
    expect((await refs(h)) as string[]).toHaveLength(20);
    expect(Number((await kr.query<{ n: string }>("select count(*) as n from person_keys where person_handle = $1", [h])).rows[0]?.n)).toBe(1);
    expect(Number((await k.db.pool.query<{ n: string }>("select count(*) as n from account_records where person_handle = $1", [h])).rows[0]?.n)).toBe(1);
    expect(Number((await rowOf(h)).generation)).toBe(21);
    expect(await ring.floorOf(h)).toBe(21);
  });

  it("the person key is not replaced by a change", async () => {
    const h = await newPerson();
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
    await sealRaw(h, { format: 2, generation: 1, totp: { secret: CANARY }, extraField: true, passkeys: [], pendingTotp: null, webauthnUserId: null, recoveryHashes: [] });
    const before = await alerts();
    let errors = "";
    const log = await captured(async () => {
      for (let i = 0; i < 3; i++) {
        errors += JSON.stringify(await store.openRecord(h));
        errors += JSON.stringify(await store.changeRecord(h, () => undefined));
      }
    });
    expect(errors).toContain("unreadable");
    const alertRows = (await settleAllAlerts(), await k.db.pool.query<{ subject_type: string; subject: string | null }>("select * from integrity_alerts")).rows;
    for (const text of [errors, log, JSON.stringify(alertRows), JSON.stringify(await k.ring.allKeyLog())]) expect(text).not.toContain(CANARY);
    // The alert names the account whose record failed as its subject (REQ-CRYPT-130 items 1 and 2, Cass I1); the key lifecycle log, which is not purged at
    // erasure, never holds the handle; nor do the errors or the log.
    for (const text of [errors, log, JSON.stringify(await k.ring.allKeyLog())]) expect(text).not.toContain(h);
    expect(alertRows.filter((r) => r.subject === h).map((r) => r.subject_type)).toEqual(["person"]);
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

  it("many records are opened with one keyring read and one connection, whatever changes in between; one that does not open is decided by openRecord, with its alert", async () => {
    const [a, b, none] = [await newPerson(), await newPerson(), newPersonHandle()];
    const before = await alerts();
    const connect = vi.spyOn(k.db.app, "connect");
    const [one, read] = [vi.spyOn(ring, "personKeyAndFloor"), vi.spyOn(ring, "personKeysAndFloors")];
    expect([...(await store.openRecords([a, b, a]))].map(([h, o]) => [h, o.kind])).toEqual([[a, "ok"], [b, "ok"]]);
    expect([connect.mock.calls.length, read.mock.calls.length, one.mock.calls.length]).toEqual([1, 1, 0]);
    // A change that commits between the keyring read and the rows opens, with its new content and no alert.
    const real = ring.personKeysAndFloors.bind(ring);
    read.mockImplementationOnce(async (hs) => {
      const got = await real(hs);
      await add(a, "between");
      return got;
    });
    const moved = (await store.openRecords([a, b])).get(a);
    expect(moved?.kind === "ok" && moved.record.passkeys.map((p) => p.ref)).toEqual(["between"]);
    expect(await alerts()).toBe(before);
    // A person with no record, and a record below its floor.
    await ring.raiseFloor(b, 9);
    expect([...(await store.openRecords([a, none, b])).values()].map((o) => o.kind)).toEqual(["ok", "unreadable", "unreadable"]);
    expect((await alerts()) - before).toBe(2);
    k.clock.advanceMinutes(20);
    expect([...(await store.openRecords([a, b])).values()]).toEqual([{ kind: "unavailable" }, { kind: "unavailable" }]);
    await k.keys.refresh();
    expect(await store.openRecords([])).toEqual(new Map());
  });

  // BP-26 fix round 1, item 9 (Rex I3, Cass N2): only an outage is "unavailable"; a defect propagates, and both leave a content-free line.
  describe("what an open that fails maps to", () => {
    const logs: string[] = [];
    const storeWith = (over: Partial<KeyringStore>) => new AccountRecordStore({ pool: k.db.app, keys: k.keys, ring: { ...ring, ...over } as KeyringStore, clock: k.clock, report: async () => undefined, log: (m) => logs.push(m) });

    it("a key service outage is unavailable, and is logged by class", async () => {
      const h = await newPerson();
      await add(h, "p0");
      logs.length = 0;
      const s = storeWith({ personKeyAndFloor: async () => { throw new KeyServiceUnavailable(); } });
      expect(await s.openRecord(h)).toEqual({ kind: "unavailable" });
      expect(logs).toEqual(["account record unavailable: key_service_unavailable"]);
    });

    it("a keyring connection failure is unavailable", async () => {
      const h = await newPerson();
      await add(h, "p0");
      const s = storeWith({ personKeyAndFloor: async () => { throw Object.assign(new Error("Connection terminated"), { code: "ECONNRESET" }); } });
      expect(await s.openRecord(h)).toEqual({ kind: "unavailable" });
    });

    it("a programming error is logged by class and propagates, instead of looking like an outage", async () => {
      const h = await newPerson();
      await add(h, "p0");
      logs.length = 0;
      const s = storeWith({ personKeyAndFloor: async () => { throw new TypeError("secret detail that must not be logged"); } });
      await expect(s.openRecord(h)).rejects.toThrow(TypeError);
      expect(logs).toEqual(["account record failed: error"]);
      expect(logs.join(" ")).not.toContain("secret detail");
      await expect(s.changeRecord(h, () => undefined)).rejects.toThrow(TypeError);
    });
  });

  describe("the generation floor (REQ-CRYPT-128)", () => {
    it("a record below the floor does not open: one alert, and nothing lowers the floor", async () => {
      const h = await newPerson();
      await add(h, "p0");
      // Keep the generation 2 record, as a database writer with an earlier copy could, then let the account move on.
      const old = await k.db.pool.query<{ sealed: Buffer }>("select sealed from account_records where person_handle = $1", [h]);
      await add(h, "p1");
      expect(await ring.floorOf(h)).toBe(3);
      await k.db.pool.query("update account_records set sealed = $2, generation = 2 where person_handle = $1", [h, old.rows[0]?.sealed]);
      const before = await alerts();
      for (let i = 0; i < 3; i++) expect((await store.openRecord(h)).kind).toBe("unreadable");
      expect((await store.changeRecord(h, () => undefined)).kind).toBe("unreadable");
      expect((await alerts()) - before).toBe(1);
      expect(await ring.floorOf(h)).toBe(3);
      await ring.raiseFloor(h, 1);
      expect(await ring.floorOf(h)).toBe(3);
    });

    it("a record above the floor opens and raises the floor before the answer; a raise that throws does not fail the open and logs no content", async () => {
      const h = await newPerson();
      await add(h, "p0");
      const spy = vi.spyOn(ring, "raiseFloor");
      await k.db.pool.query("select 1");
      // Make the floor lag: the keyring is told nothing of a change made behind the store's back.
      await sealRaw(h, { ...(await currentPlain(h)), generation: 7 }, { generation: 7 });
      expect(await ring.floorOf(h)).toBe(2);
      const o = await store.openRecord(h);
      expect(o.kind).toBe("ok");
      expect(spy).toHaveBeenCalledWith(h, 7);
      expect(await ring.floorOf(h)).toBe(7);
      // The raise throws: the open still succeeds, and the log line names a class, not the handle or a value.
      await sealRaw(h, { ...(await currentPlain(h)), generation: 9 }, { generation: 9 });
      logs0.length = 0;
      spy.mockRejectedValueOnce(Object.assign(new Error(`could not raise for ${h}`), { code: "ECONNRESET" }));
      expect((await store.openRecord(h)).kind).toBe("ok");
      expect(logs0).toHaveLength(1);
      expect(logs0[0]).toMatch(/^account record floor not raised: /);
      expect(logs0.join(" ")).not.toContain(h);
      expect(await ring.floorOf(h)).toBe(7);
      expect((await store.openRecord(h)).kind).toBe("ok");
      expect(await ring.floorOf(h)).toBe(9);
    });

    it("the person key and the floor are read in one keyring statement", async () => {
      const h = await newPerson();
      const kf = vi.spyOn(ring, "personKeyAndFloor");
      const gk = vi.spyOn(ring, "getPersonKey");
      const fo = vi.spyOn(ring, "floorOf");
      expect((await store.openRecord(h)).kind).toBe("ok");
      expect(kf).toHaveBeenCalledTimes(1);
      expect(gk).not.toHaveBeenCalled();
      expect(fo).not.toHaveBeenCalled();
    });

    it("the floor race: a change that starts between the row read and the keyring read waits for the share lock, and the open succeeds with no alert (Cass I1)", async () => {
      const h = await newPerson();
      const before = await alerts();
      let changed: Promise<unknown> | undefined;
      let changeDone = false;
      stepHook = (name) => {
        if (name !== "after_row_read") return;
        stepHook = undefined;
        changed = add(h, "late").then((r) => ((changeDone = true), r));
        return new Promise((r) => setTimeout(r, 400)).then(() => expect(changeDone).toBe(false));
      };
      const o = await store.openRecord(h);
      expect(o.kind).toBe("ok");
      await changed;
      expect(await alerts()).toBe(before);
      expect(await ring.floorOf(h)).toBe(2);
      expect(await refs(h)).toEqual(["late"]);
    });

    it("a failure between the commit and the raise leaves the floor at n, and the next open raises it to n+1", async () => {
      const h = await newPerson();
      await add(h, "p0");
      expect(await ring.floorOf(h)).toBe(2);
      stepHook = (name) => {
        if (name === "after_commit_before_floor") throw new Error(`injected for ${h}`);
      };
      logs0.length = 0;
      expect((await add(h, "p1")).kind).toBe("ok");
      stepHook = undefined;
      expect(await ring.floorOf(h)).toBe(2);
      expect(logs0.some((l) => l.startsWith("account record floor not raised: "))).toBe(true);
      expect(logs0.join(" ")).not.toContain(h);
      expect((await store.openRecord(h)).kind).toBe("ok");
      expect(await ring.floorOf(h)).toBe(3);
    });

    it("a person with no record row is unreadable with one alert, never none", async () => {
      const h = newPersonHandle();
      await k.db.pool.query("insert into persons (person_handle) values ($1)", [h]);
      await personKeyFor(k.keys, ring, h);
      const before = await alerts();
      expect(await store.openRecord(h)).toEqual({ kind: "unreadable" });
      expect(await store.openRecord(h)).toEqual({ kind: "unreadable" });
      expect((await store.changeRecord(h, () => undefined)).kind).toBe("unreadable");
      expect((await alerts()) - before).toBe(1);
      // A record that was there and is deleted reads the same.
      const g = await newPerson();
      await k.db.pool.query("delete from account_records where person_handle = $1", [g]);
      expect(await store.openRecord(g)).toEqual({ kind: "unreadable" });
      expect(await store.openForUpgrade(g)).toEqual({ kind: "none" });
    });

    it("a record of format 1 is unreadable to the serving store; only openForUpgrade parses it", async () => {
      const h = await newPerson();
      await sealRaw(h, { format: 1, generation: 4, totp: null, pendingTotp: null, passkeys: [], webauthnUserId: null, recoveryHashes: [], holdEventAt: null }, { generation: 4 });
      await ring.raiseFloor(h, 4);
      expect((await store.openRecord(h)).kind).toBe("unreadable");
      expect((await store.changeRecord(h, () => undefined)).kind).toBe("unreadable");
      const up = await store.openForUpgrade(h);
      expect(up.kind).toBe("v1");
      expect(up.kind === "v1" && up.generation).toBe(4);
    });

    it("passwordHoldEndsAt and holdEndsAt are separate fields; a record with only holdEndsAt is valid", async () => {
      const h = await newPerson();
      await entry(h, "a", "b");
      await store.changeRecord(h, (r) => void r.passkeys.push(passkey("a", { holdEndsAt: "2026-12-07T10:00:00.000Z" })));
      await store.changeRecord(h, (r) => void r.passkeys.push(passkey("b", { passwordHoldEndsAt: "2026-12-08T10:00:00.000Z" })));
      const o = await store.openRecord(h);
      const ps = o.kind === "ok" ? o.record.passkeys : [];
      expect(ps.find((p) => p.ref === "a")).toMatchObject({ holdEndsAt: "2026-12-07T10:00:00.000Z" });
      expect(ps.find((p) => p.ref === "a")?.passwordHoldEndsAt).toBeUndefined();
      expect(ps.find((p) => p.ref === "b")?.holdEndsAt).toBeUndefined();
      expect(ps.find((p) => p.ref === "b")?.passwordHoldEndsAt).toBe("2026-12-08T10:00:00.000Z");
    });

    it("a record with an unknown factor key or a name that is empty does not parse", async () => {
      const h = await newPerson();
      const base = { ...(await currentPlain(h)) };
      await sealRaw(h, { ...base, name: "" });
      expect((await store.openRecord(h)).kind).toBe("unreadable");
      await sealRaw(h, { ...base, passkeys: [{ ...passkey("x"), extra: 1 }] });
      expect((await store.openRecord(h)).kind).toBe("unreadable");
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

  it("no table of the item store or the keyring holds a canary secret, credential ID or display name in any form", async () => {
    const h = await newPerson();
    await entry(h, "pz");
    await store.changeRecord(h, (r) => {
      r.totp = { secret: CANARY };
      r.passkeys.push(passkey("pz"));
      r.webauthnUserId = "CANARY-USER-ID-abc";
      r.displayName = "CANARY-SHOWN-NAME-abc";
    });
    const forms = (s: string) => [s, Buffer.from(s).toString("hex"), Buffer.from(s).toString("base64"), Buffer.from(s).toString("base64url")];
    const needles = [CANARY, `${CANARY_ID}-pz`, "CANARY-USER-ID-abc", "CANARY-SHOWN-NAME-abc"].flatMap(forms);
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

// Record format 2 as amended for accounts awaiting setup (BP-39 Task 6; REQ-CRYPT-111 items 1 and 12, REQ-CRYPT-128 items 3 and 9, Cass I3).
describe("record format 2: the password fields and the setup code", () => {
  const HASH = "$argon2id$v=19$m=19456,t=2,p=1$c2FsdA$aGFzaA";
  const CODE_HASH = "a".repeat(64);
  const withPassword = { format: 2, generation: 3, name: "Dana", passwordHash: HASH, passwordLong: true, passwordEpoch: 2, firstBindingAt: null, totp: null, pendingTotp: null, passkeys: [], webauthnUserId: null, recoveryHashes: [], holdEventAt: null };
  const { passwordHash: _h, passwordLong: _l, passwordEpoch: _e, ...noPassword } = withPassword;
  const awaiting = { ...noPassword, setupCodeHash: CODE_HASH, setupCodeExpiry: "2026-12-12T10:00:00.000Z" };
  const opens = (v: unknown): boolean => parseRecord(Buffer.from(JSON.stringify(v))) !== null;
  const drop = (v: Record<string, unknown>, ...keys: string[]) => Object.fromEntries(Object.entries(v).filter(([k]) => !keys.includes(k)));
  const passkeyEntry = { ref: "pk", credentialId: "Y3JlZA", publicKey: "cHVi", alg: -7, backupEligible: false, name: "laptop", addedAt: "2026-12-05T10:00:00.000Z" };

  it("a 2c record (no setup code fields) opens unchanged", () => {
    const r = parseRecord(Buffer.from(JSON.stringify(withPassword)));
    expect(r).toEqual(withPassword);
  });

  it("a record awaiting setup opens with the code, and without it (cancelled, voided or never issued)", () => {
    expect(opens(awaiting)).toBe(true);
    expect(opens(noPassword)).toBe(true);
  });

  it("a display name opens on either shape and only as 1 to 200 code points (REQ-PRIN-026 item 3)", () => {
    for (const base of [withPassword, awaiting, noPassword]) expect(opens({ ...base, displayName: "\u{1F600}".repeat(200) })).toBe(true);
    for (const bad of ["", "\u{1F600}".repeat(201), null, 7]) expect(opens({ ...withPassword, displayName: bad })).toBe(false);
    expect(newRecord({ name: "Dana", displayName: "Dana Scully", setupCode: { hash: CODE_HASH, expiresAt: "2026-12-12T10:00:00.000Z" } }).displayName).toBe("Dana Scully");
  });

  it.each([
    ["the hash alone", ["passwordLong", "passwordEpoch"]],
    ["the flag alone", ["passwordHash", "passwordEpoch"]],
    ["the epoch alone", ["passwordHash", "passwordLong"]],
    ["no hash", ["passwordHash"]],
    ["no flag", ["passwordLong"]],
    ["no epoch", ["passwordEpoch"]],
  ])("the password fields present together or absent together: %s fails to open", (_n, gone) => {
    expect(opens(drop(withPassword, ...gone))).toBe(false);
  });

  it.each([
    ["an active TOTP secret", { totp: { secret: "c2VjcmV0c2VjcmV0c2VjcmV0" } }],
    ["a pending TOTP secret", { pendingTotp: { secret: "c2VjcmV0", expiresAt: "2026-12-09T10:10:00.000Z" } }],
    ["a passkey", { passkeys: [passkeyEntry] }],
    ["a WebAuthn user ID", { webauthnUserId: "dXNlcg" }],
    ["a recovery code hash", { recoveryHashes: ["b".repeat(64)] }],
    ["a hold event", { holdEventAt: "2026-12-09T10:00:00.000Z" }],
    ["a first binding time", { firstBindingAt: "2026-12-09T10:00:00.000Z" }],
  ])("a record without the password fields that holds %s fails to open", (_n, extra) => {
    expect(opens({ ...noPassword, ...extra })).toBe(false);
    expect(opens({ ...awaiting, ...extra })).toBe(false);
  });

  it("a record with the password fields and a setup code fails to open", () => {
    expect(opens({ ...withPassword, setupCodeHash: CODE_HASH, setupCodeExpiry: "2026-12-12T10:00:00.000Z" })).toBe(false);
  });

  it.each([
    ["the hash without the expiry", drop(awaiting, "setupCodeExpiry")],
    ["the expiry without the hash", drop(awaiting, "setupCodeHash")],
    ["a hash that is not 64 hex digits", { ...awaiting, setupCodeHash: "A".repeat(64) }],
    ["an expiry that is not a time", { ...awaiting, setupCodeExpiry: "soon" }],
    ["a null hash", { ...awaiting, setupCodeHash: null }],
  ])("a setup code with %s fails to open", (_n, v) => {
    expect(opens(v)).toBe(false);
  });

  it("newRecord makes either shape: with a password, or awaiting setup with no password and the code", () => {
    expect(opens(newRecord({ name: "Dana", passwordHash: HASH, passwordLong: false }))).toBe(true);
    const fresh = newRecord({ name: "Dana", setupCode: { hash: CODE_HASH, expiresAt: "2026-12-12T10:00:00.000Z" } });
    expect(fresh).not.toHaveProperty("passwordHash");
    expect(fresh).toMatchObject({ setupCodeHash: CODE_HASH, setupCodeExpiry: "2026-12-12T10:00:00.000Z" });
    expect(opens(fresh)).toBe(true);
  });
});
