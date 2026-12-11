// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The setup code store (BP-39 Task 6): REQ-CRYPT-111 item 12, REQ-PRIN-029 items 2 to 5, Cass I3 and I4. TC-CRYPT-036 (b), (c), (f).
import { randomUUID } from "node:crypto";
import pg from "pg";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { keyForm } from "../../src/accounts/name.js";
import { CROCKFORD } from "../../src/accounts/recovery.js";
import type { PersonRecord } from "../../src/accounts/record.js";
import {
  SETUP_CODE_LIFETIME_MS,
  SETUP_CODE_MAX_LIFETIME_MS,
  SETUP_VOID_AFTER,
  cancelSetupCode,
  issueSetupCode,
  newSetupCode,
  pendingSetupCode,
  setupCodeHash,
  setupCodeMatches,
  voidSetupCode,
} from "../../src/accounts/setup-code.js";
import type { PersonHandle } from "../../src/directory/types.js";
import { NO_WAIT, startFactorWorld, type FactorWorld } from "../helpers/factors.js";

const uniq = (p: string): string => `${p}${randomUUID().slice(0, 8)}`;

describe("setup code values (REQ-CRYPT-111 items 12.1 and 12.2)", () => {
  it("80 bits shown as 16 Crockford base32 characters in four groups of four", () => {
    const seen = new Set<string>();
    for (let i = 0; i < 500; i++) {
      const c = newSetupCode();
      expect(c.display).toMatch(new RegExp(`^[${CROCKFORD}]{4}(-[${CROCKFORD}]{4}){3}$`));
      expect(c.code).toBe(c.display.replace(/-/g, ""));
      seen.add(c.code);
    }
    expect(seen.size).toBe(500);
  });

  it("the hash is SHA-256 over the label, the handle and the normalised code (known answer), and binds the handle", () => {
    const handle = "ph_0123456789abcdefghijkl" as PersonHandle;
    const want = "6c6af7e31914c8663b53ad8f227f68b3f6390a4bfc1ccbc201701135e27c6f4b";
    expect(setupCodeHash(handle, "0123456789ABCDEF")).toBe(want);
    // Normalised as a recovery code is: separators, spaces and case, O read as 0, I and L as 1.
    expect(setupCodeHash(handle, "o123-4567 89ab-cdef")).toBe(want);
    expect(setupCodeHash(handle, "0l23456789ABCDEF")).toBe(setupCodeHash(handle, "0123456789ABCDEF"));
    expect(setupCodeHash("ph_zyxwvutsrqponmlkjihgfe" as PersonHandle, "0123456789ABCDEF")).not.toBe(want);
  });

  it("the lifetime is 72 hours, within the declared maximum of 7 days", () => {
    expect(SETUP_CODE_LIFETIME_MS).toBe(72 * 3600 * 1000);
    expect(SETUP_CODE_MAX_LIFETIME_MS).toBe(7 * 24 * 3600 * 1000);
    expect(SETUP_VOID_AFTER).toBeLessThanOrEqual(10);
  });

  it("a code matches only the record's pending hash, and an expired code counts as absent", () => {
    const handle = "ph_0123456789abcdefghijkl" as PersonHandle;
    const c = newSetupCode();
    const now = new Date("2026-12-09T10:00:00Z");
    const record = { setupCodeHash: setupCodeHash(handle, c.code), setupCodeExpiry: new Date(now.getTime() + 1000).toISOString() } as PersonRecord;
    expect(setupCodeMatches(record, handle, c.display, now)).toBe(true);
    expect(setupCodeMatches(record, handle, newSetupCode().display, now)).toBe(false);
    expect(setupCodeMatches(record, handle, "not a code", now)).toBe(false);
    expect(setupCodeMatches(record, "ph_zyxwvutsrqponmlkjihgfe" as PersonHandle, c.display, now)).toBe(false);
    const later = new Date(now.getTime() + 1000);
    expect(pendingSetupCode(record, later)).toBeNull();
    expect(setupCodeMatches(record, handle, c.display, later)).toBe(false);
    expect(setupCodeMatches({} as PersonRecord, handle, c.display, now)).toBe(false);
  });
});

describe("the setup code in the sealed record and the setup failure count", () => {
  let w: FactorWorld;
  let kr: pg.Client;

  beforeAll(async () => {
    w = await startFactorWorld();
    await w.boot({ throttle: NO_WAIT });
    kr = new pg.Client({ connectionString: w.k.db.cfg.keyringDatabaseUrl });
    await kr.connect();
  });
  afterAll(async () => {
    await kr.end();
    await w.stop();
  });

  /** An account as creation will leave it (Task 7): a record with no password fields. */
  async function awaiting(): Promise<{ handle: PersonHandle; name: string }> {
    const name = uniq("Setup");
    const handle = await w.mkUser(name);
    const r = await w.store.changeRecord(handle, (rec) => {
      delete rec.passwordHash;
      delete rec.passwordLong;
      delete rec.passwordEpoch;
    });
    expect(r.kind).toBe("ok");
    return { handle, name };
  }
  const open = async (h: PersonHandle): Promise<PersonRecord> => {
    const o = await w.store.openRecord(h);
    if (o.kind !== "ok") throw new Error(o.kind);
    return o.record;
  };
  const setupFailures = async (key: string): Promise<number> => Number((await w.guardRow(key))?.["setup_failures"] ?? -1);
  const ensureRow = (key: string) => w.k.db.pool.query("insert into account_guard (subject, kind) values ($1, 'person') on conflict do nothing", [key]);
  /** The void count, and as many consecutive failures with a wait in force on the setup counter and on the password counter. */
  const LATER = new Date(Date.UTC(2100, 0, 1));
  const setCount = async (key: string, n: number) => {
    await ensureRow(key);
    await w.k.db.pool.query("update account_guard set setup_failures = $2, su_failures = $2, su_wait_until = $3, pw_failures = $2, pw_wait_until = $3 where subject = $1", [key, n, LATER]);
  };
  /** Issuing, replacing and cancelling a code start the void count and the setup counter with its wait again, never the password counter (#316). */
  const expectReset = async (key: string, passwordFailures: number) => {
    expect(await setupFailures(key)).toBe(0);
    expect(await w.guardRow(key)).toMatchObject({ su_failures: 0, su_wait_until: null, pw_failures: passwordFailures, pw_wait_until: LATER });
  };
  const issue = (h: PersonHandle) => w.store.changeRecord(h, (rec, tx) => issueSetupCode(rec, tx, h, w.clock.now()));

  it("issues for an account awaiting setup: the record holds the hash and the expiry from the sealed record only, and the counts start again in the same transaction", async () => {
    const { handle } = await awaiting();
    await ensureRow(handle);
    await setCount(handle, 4);
    const out = await issue(handle);
    expect(out.kind).toBe("ok");
    const issued = out.kind === "ok" ? out.value : null;
    expect(issued).toMatchObject({ change: "issued" });
    const rec = await open(handle);
    expect(rec.setupCodeHash).toBe(setupCodeHash(handle, issued?.display ?? ""));
    expect(Date.parse(rec.setupCodeExpiry ?? "")).toBe(w.clock.now().getTime() + SETUP_CODE_LIFETIME_MS);
    await expectReset(handle, 4);
    // Nothing outside the sealed record holds a code, its hash or its expiry: the only setup column of either store is the class M count.
    const cols = async (c: { query: pg.Client["query"] }) =>
      (await c.query<{ c: string }>("select table_name || '.' || column_name as c from information_schema.columns where table_schema = 'public' and column_name ilike '%setup%' order by 1")).rows.map((r) => r.c);
    expect(await cols(w.k.db.pool as never)).toEqual(["account_guard.setup_failures"]);
    expect(await cols(kr as never)).toEqual([]);
  });

  it("a rolled back change leaves the old code and the old count: the reset runs on the record's transaction, never as its own statement", async () => {
    const { handle } = await awaiting();
    const first = await issue(handle);
    const before = (await open(handle)).setupCodeHash;
    await setCount(handle, 3);
    const out = await w.store.changeRecord(handle, async (rec, tx) => {
      await issueSetupCode(rec, tx, handle, w.clock.now());
      throw new Error("rolled back");
    }).catch((e: Error) => e.message);
    expect(out).toBe("rolled back");
    expect((await open(handle)).setupCodeHash).toBe(before);
    expect(await setupFailures(handle)).toBe(3);
    expect(await w.guardRow(handle)).toMatchObject({ su_failures: 3, su_wait_until: LATER });
    expect(first.kind).toBe("ok");
  });

  it("replacing removes the old hash in the same locked change and resets the count; the old code no longer matches", async () => {
    const { handle } = await awaiting();
    const a = await issue(handle);
    await setCount(handle, 5);
    const b = await issue(handle);
    const first = a.kind === "ok" ? a.value.display : "";
    const second = b.kind === "ok" ? b.value : null;
    expect(second).toMatchObject({ change: "replaced" });
    const rec = await open(handle);
    expect(setupCodeMatches(rec, handle, first, w.clock.now())).toBe(false);
    expect(setupCodeMatches(rec, handle, second?.display ?? "", w.clock.now())).toBe(true);
    await expectReset(handle, 5);
  });

  it("cancelling removes the code and resets the count; cancelling with no code changes nothing", async () => {
    const { handle } = await awaiting();
    const a = await issue(handle);
    await setCount(handle, 2);
    const c = await w.store.changeRecord(handle, (rec, tx) => cancelSetupCode(rec, tx, handle));
    expect(c.kind === "ok" && c.value).toBe(true);
    const rec = await open(handle);
    expect(rec.setupCodeHash).toBeUndefined();
    expect(rec.setupCodeExpiry).toBeUndefined();
    expect(setupCodeMatches(rec, handle, a.kind === "ok" ? a.value.display : "", w.clock.now())).toBe(false);
    await expectReset(handle, 2);
    const again = await w.store.changeRecord(handle, (r, tx) => cancelSetupCode(r, tx, handle));
    expect(again.kind === "ok" && again.value).toBe(false);
  });

  it("an expired code counts as absent", async () => {
    const { handle } = await awaiting();
    const a = await issue(handle);
    w.clock.advance(SETUP_CODE_LIFETIME_MS / 1000);
    const rec = await open(handle);
    expect(pendingSetupCode(rec, w.clock.now())).toBeNull();
    expect(setupCodeMatches(rec, handle, a.kind === "ok" ? a.value.display : "", w.clock.now())).toBe(false);
  });

  it("issuing for an account whose record holds a password hash is refused within the locked change, and nothing changes (REQ-PRIN-029 item 3)", async () => {
    const handle = await w.mkUser(uniq("Set"));
    const before = await open(handle);
    const out = await issue(handle).catch((e: Error) => e.message);
    expect(out).toBe("refused: has_password");
    const after = await open(handle);
    expect(after.generation).toBe(before.generation);
    expect(after.setupCodeHash).toBeUndefined();
  });

  it("the deferred void removes a code whose count reached the number, also when found later; below it, nothing changes", async () => {
    const { handle } = await awaiting();
    await issue(handle);
    await setCount(handle, SETUP_VOID_AFTER - 1);
    const below = await w.store.changeRecord(handle, (rec, tx) => voidSetupCode(rec, tx, handle));
    expect(below.kind === "ok" && below.value).toBe(false);
    expect((await open(handle)).setupCodeHash).toBeDefined();
    await setCount(handle, SETUP_VOID_AFTER + 3);
    const at = await w.store.changeRecord(handle, (rec, tx) => voidSetupCode(rec, tx, handle));
    expect(at.kind === "ok" && at.value).toBe(true);
    expect((await open(handle)).setupCodeHash).toBeUndefined();
    // The void does not start the count again: only an issue, a replace or a cancel does (REQ-CRYPT-111 item 12.2).
    expect(await setupFailures(handle)).toBe(SETUP_VOID_AFTER + 3);
  });

  it("a setup attempt counts on the setup count in the counting update; a sign-in does not; the counting window never resets it", async () => {
    const { handle } = await awaiting();
    await issue(handle);
    const unknown = w.k.keys.guardMac(keyForm(uniq("nobody")));
    for (const subject of [{ kind: "person" as const, key: handle }, { kind: "unknown" as const, key: unknown }]) {
      const a = await w.guard.reservePassword(subject, "src-a", { setup: true });
      expect(a.ok && a.setupFailures).toBe(1);
      // The setup counter is apart from the password counter (REQ-PRIN-029 item 4.3, #315): a setup attempt counts on `su_*` only, a sign-in on `pw_*` only.
      expect(await w.guardRow(subject.key)).toMatchObject({ su_failures: 1, pw_failures: 0, pw_wait_until: null });
      const b = await w.guard.reservePassword(subject, "src-a");
      expect(b.ok).toBe(true);
      expect(await w.guardRow(subject.key)).toMatchObject({ su_failures: 1, pw_failures: 1 });
      expect(await setupFailures(subject.key)).toBe(1);
      w.clock.advance(86_400 + 1);
      const c = await w.guard.reservePassword(subject, "src-a", { setup: true });
      expect(c.ok && c.setupFailures).toBe(2);
      expect(await setupFailures(subject.key)).toBe(2);
    }
  });

  it("a known and an unknown name run the same counting statements for a setup attempt", async () => {
    const { handle } = await awaiting();
    await ensureRow(handle);
    const unknown = w.k.keys.guardMac(keyForm(uniq("nobody")));
    await w.k.db.pool.query("insert into account_guard (subject, kind) values ($1, 'unknown') on conflict do nothing", [unknown]);
    const traced = async (subject: { kind: "person" | "unknown"; key: string }): Promise<string[]> => {
      const seen: string[] = [];
      const original = pg.Client.prototype.query;
      const spy = vi.spyOn(pg.Client.prototype, "query").mockImplementation(function (this: pg.Client, ...args: unknown[]) {
        const first = args[0] as string | { text?: string };
        seen.push((typeof first === "string" ? first : (first.text ?? "")).replace(/\s+/g, " ").trim());
        return (original as (...a: unknown[]) => unknown).apply(this, args);
      } as never);
      try {
        expect((await w.guard.reservePassword(subject, `src-${randomUUID()}`, { setup: true })).ok).toBe(true);
      } finally {
        spy.mockRestore();
      }
      return seen;
    };
    const known = await traced({ kind: "person", key: handle });
    expect(known.some((s) => /^update account_guard set su_failures = \$2.*setup_failures = setup_failures \+ 1/.test(s))).toBe(true);
    expect(known.some((s) => /^update account_guard set pw_failures/.test(s)), "a setup attempt writes no password column").toBe(false);
    expect(await traced({ kind: "unknown", key: unknown })).toEqual(known);
  });

  it("sign-in for an account with no password hash, with an empty and with any password, answers as a wrong password and runs the dummy hash (REQ-CRYPT-111 item 12.6)", async () => {
    const { name } = await awaiting();
    const wrong = await w.browser("10.39.6.1").signin(uniq("unknown"), "a long enough passphrase");
    for (const [i, password] of ["", "a long enough passphrase", "h:"].entries()) {
      const verified = w.verified.length;
      const real = w.realVerified.length;
      const res = await w.browser(`10.39.6.${i + 2}`).signin(name, password);
      expect(res.statusCode, JSON.stringify(password)).toBe(wrong.statusCode);
      expect(res.headers["set-cookie"] ?? []).not.toEqual(expect.arrayContaining([expect.stringContaining("witan_session")]));
      if (password !== "") {
        expect(w.verified.length, "one hash run").toBe(verified + 1);
        expect(w.realVerified.length, "against no stored hash").toBe(real);
      }
    }
  });
});
