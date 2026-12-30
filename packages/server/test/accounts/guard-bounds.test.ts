// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import pg from "pg";
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { Guard } from "../../src/accounts/guard.js";
import { ipv6Prefix, normaliseAddress } from "../../src/accounts/source.js";
import type { PersonHandle } from "../../src/directory/types.js";
import type { ThrottleConfig } from "../../src/accounts/waits.js";
import { startAuditForTest, type AuditHarness } from "../helpers/audit.js";
import { ManualClock, startKeyed, type Keyed } from "../helpers/keys.js";

const BASE: ThrottleConfig = { waitsSeconds: [0], maxFailures: 100, sourceFailureLimit: 1000, counterWindowSeconds: 86_400, trustedProxies: [] };

describe("the source of a request (BP-26 fix round 1, item 11, Sol 3)", () => {
  it("an IPv6 address is keyed on its /64, so a host cannot dodge the limit by moving inside its prefix", () => {
    expect(ipv6Prefix("2001:db8:1:2::1")).toBe("2001:db8:1:2::/64");
    expect(ipv6Prefix("2001:0DB8:0001:0002:ffff:ffff:ffff:ffff")).toBe("2001:db8:1:2::/64");
    expect(ipv6Prefix("2001:db8:1:3::1")).toBe("2001:db8:1:3::/64");
    expect(ipv6Prefix("::1")).toBe("0:0:0:0::/64");
    expect(ipv6Prefix("fe80::1%eth0")).toBe("fe80:0:0:0::/64");
    expect(ipv6Prefix("64:ff9b::192.0.2.1")).toBe("64:ff9b:0:0::/64");
  });
  it("an IPv4 address, an IPv4-mapped IPv6 address and anything that is not an address are left as they are", () => {
    expect(ipv6Prefix("10.1.2.3")).toBe("10.1.2.3");
    expect(ipv6Prefix(normaliseAddress("::ffff:10.1.2.3"))).toBe("10.1.2.3");
    expect(ipv6Prefix("unknown")).toBe("unknown");
  });
});

describe("the guard's rows are bounded (BP-26 fix round 1, item 11, Sol 3)", () => {
  let k: Keyed;
  let audit: AuditHarness;
  beforeAll(async () => {
    k = await startKeyed();
    audit = await startAuditForTest(k);
  });
  afterAll(async () => {
    await audit.stop();
    await k.stop();
  });
  beforeEach(async () => {
    await k.db.pool.query("truncate account_guard, source_guard cascade");
  });

  /** A guard that has taken its first count, as the server's does before it serves (decision 265: until then the count is unknown). */
  const guardWith = async (over: Partial<ThrottleConfig>): Promise<Guard> => {
    const g = new Guard({ pool: k.db.app, clock: k.clock, keys: k.keys, throttle: { ...BASE, ...over }, audit: audit.audit });
    await g.recountUnknown();
    return g;
  };
  const unknownRows = async () => Number((await k.db.pool.query<{ n: string }>("select count(*) as n from account_guard where kind = 'unknown'")).rows[0]?.n);

  /** A guard on a clock of its own, one source per reservation, and the row of a subject. */
  const giveBackWorld = async (over: Partial<ThrottleConfig>) => {
    const clock = new ManualClock(k.clock.now());
    const g = new Guard({ pool: k.db.app, clock, keys: k.keys, throttle: { ...BASE, ...over }, audit: audit.audit });
    await g.recountUnknown();
    let n = 0;
    const reserve = async (subject: ReturnType<Guard["subjectFor"]>, setup: boolean) => {
      const r = await g.reservePassword(subject, g.sourceKey(`10.6.0.${++n}`), { setup });
      if (!r.ok) throw new Error("refused");
      return r;
    };
    const row = async (key: string) => (await k.db.pool.query("select * from account_guard where subject = $1", [key])).rows[0] as Record<string, unknown>;
    return { clock, g, reserve, row };
  };
  const person = async (h: string): Promise<PersonHandle> => {
    await k.db.pool.query("insert into persons (person_handle) values ($1) on conflict do nothing", [h]);
    return h as PersonHandle;
  };

  it.each([
    ["password", false],
    ["setup", true],
  ] as const)("a %s give-back takes its own count and never the wait of a later attempt, for a known and an unknown name alike (REQ-CRYPT-111 item 3, #108)", async (_, setup) => {
    const { clock, g, reserve, row } = await giveBackWorld({ waitsSeconds: [30, 60, 3600] });
    const giveBack = (r: Parameters<Guard["passwordGiveBack"]>[0]) => (setup ? g.setupGiveBack(r) : g.passwordGiveBack(r));
    const [failures, wait] = setup ? ["su_failures", "su_wait_until"] : ["pw_failures", "pw_wait_until"];
    for (const subject of [g.subjectFor("", await person("ph_giveback")), g.subjectFor("nobody-here", null, { setup })]) {
      const a = await reserve(subject, setup);
      clock.advanceMinutes(1);
      const b = await reserve(subject, setup);
      const during = await row(subject.key);
      expect(during[failures]).toBe(2);
      await giveBack(a);
      const after = await row(subject.key);
      expect([after[failures], after[wait], after["setup_failures"]], subject.kind).toEqual([1, during[wait], setup ? 1 : 0]);
      expect((await g.reservePassword(subject, g.sourceKey("10.6.1.1"), { setup })).ok, "the later attempt's wait is in force").toBe(false);
      await giveBack(b);
      const end = await row(subject.key);
      expect([end[failures], end[wait], end["setup_failures"]], subject.kind).toEqual([0, null, 0]);
    }
  });

  it("a give-back leaves the cap reservation of a later attempt, whose wrong password still disables password sign-in (REQ-SEC-062 item 3, #108)", async () => {
    const { g, reserve, row } = await giveBackWorld({ maxFailures: 2 });
    const subject = g.subjectFor("", await person("ph_capgiveback"));
    const a = await reserve(subject, false);
    const b = await reserve(subject, false);
    expect(b.cap).toBe(true);
    const at = (await row(subject.key))["pw_cap_at"];
    await g.passwordGiveBack(a);
    expect(await row(subject.key)).toMatchObject({ pw_cap_reservation: b.id, pw_cap_at: at });
    await g.passwordFailed(b);
    expect(await row(subject.key)).toMatchObject({ pw_disabled: true, pw_cap_reservation: null });
  });

  it("addresses in one IPv6 /64 share one source row", async () => {
    const g = await guardWith({});
    expect(g.sourceKey("2001:db8:1:2::1")).toBe(g.sourceKey("2001:db8:1:2:aaaa:bbbb:cccc:dddd"));
    expect(g.sourceKey("2001:db8:1:2::1")).not.toBe(g.sourceKey("2001:db8:1:3::1"));
    expect(g.sourceKey("10.0.0.1")).not.toBe(g.sourceKey("10.0.0.2"));
    for (let i = 0; i < 5; i++) await g.reservePassword(g.subjectFor(`n${i}`, null), g.sourceKey(`2001:db8:9:9:${i}::1`));
    expect(Number((await k.db.pool.query<{ n: string }>("select count(*) as n from source_guard")).rows[0]?.n)).toBe(1);
  });

  it("a source over its limit makes no row for the names it tries", async () => {
    const g = await guardWith({ sourceFailureLimit: 2 });
    const source = g.sourceKey("10.7.7.7");
    expect((await g.reservePassword(g.subjectFor("a", null), source)).ok).toBe(true);
    expect((await g.reservePassword(g.subjectFor("b", null), source)).ok).toBe(true);
    expect(await unknownRows()).toBe(2);
    for (const name of ["c", "d", "e", "f"]) expect((await g.reservePassword(g.subjectFor(name, null), source)).ok).toBe(false);
    expect(await unknownRows()).toBe(2);
  });

  it("past the cap, new unknown names share one row, and the answers are the same as before", async () => {
    const g = await guardWith({ unknownRowCap: 3 });
    const results: boolean[] = [];
    for (let i = 0; i < 10; i++) results.push((await g.reservePassword(g.subjectFor(`name-${i}`, null), g.sourceKey(`10.5.0.${i}`))).ok);
    expect(results.every(Boolean)).toBe(true);
    expect(await unknownRows()).toBeLessThanOrEqual(4); // the cap, and the one shared row
    // A name that already has a row keeps its own row.
    const again = await g.reservePassword(g.subjectFor("name-0", null), g.sourceKey("10.5.0.200"));
    expect(again.ok).toBe(true);
    expect(await unknownRows()).toBeLessThanOrEqual(4);
  });

  it("the cap check reads a cached count: with 100,000 unknown rows a known name and a repeat unknown name send no scan of them, and the cap still holds (BP-45)", async () => {
    const g = await guardWith({});
    const h = "ph_scancheck" as PersonHandle;
    await k.db.pool.query("insert into persons (person_handle) values ($1) on conflict do nothing", [h]);
    // The repeat unknown name makes its row first; then the table fills up to the default cap of 100,000 rows.
    expect((await g.reservePassword(g.subjectFor("repeat", null), g.sourceKey("10.8.0.1"))).ok).toBe(true);
    await k.db.pool.query("insert into account_guard (subject, kind) select 'bulk-' || i, 'unknown' from generate_series(1, 99999) i");
    expect(await unknownRows()).toBe(100_000);
    // The periodic recount (decision 262) learns the rows the bulk insert made behind the guard's back; it runs off the request path.
    expect(await g.recountUnknown()).toBe(100_000);
    const seen: string[] = [];
    const original = pg.Client.prototype.query;
    const spy = vi.spyOn(pg.Client.prototype, "query").mockImplementation(function (this: pg.Client, ...args: unknown[]) {
      const first = args[0] as string | { text?: string };
      seen.push((typeof first === "string" ? first : (first.text ?? "")).replace(/\s+/g, " ").trim());
      return (original as (...a: unknown[]) => unknown).apply(this, args);
    } as never);
    try {
      expect((await g.reservePassword(g.subjectFor("someone", h), g.sourceKey("10.8.0.2"))).ok).toBe(true);
      expect((await g.reservePassword(g.subjectFor("repeat", null), g.sourceKey("10.8.0.3"))).ok).toBe(true);
    } finally {
      spy.mockRestore();
    }
    expect(seen.filter((x) => /from account_guard where kind = 'unknown'/.test(x)), "no statement reads the unknown rows").toEqual([]);
    // Past the cap, new names still share one row.
    const before = await unknownRows();
    for (const name of ["new-1", "new-2", "new-3"]) expect((await g.reservePassword(g.subjectFor(name, null), g.sourceKey("10.8.0.4"))).ok).toBe(true);
    expect(await unknownRows()).toBe(before + 1);
  });

  it("the cached count follows the rows: its own new rows, repeat names, expiry, and a recount after rows change behind its back (BP-45 F2, decision 262)", async () => {
    // The guard's own clock, so the counting window can pass without the key service's clock moving.
    const clock = new ManualClock(k.clock.now());
    const g = new Guard({ pool: k.db.app, clock, keys: k.keys, throttle: BASE, audit: audit.audit });
    expect(await g.recountUnknown()).toBe(0);
    for (const name of ["c-1", "c-2", "c-1"]) await g.reservePassword(g.subjectFor(name, null), g.sourceKey("10.9.0.1"));
    await g.countNameFailure("c-3");
    expect([g.cachedUnknownRows(), await unknownRows()]).toEqual([3, 3]);
    // The expiry recounts right after it deletes.
    clock.advanceMinutes(24 * 60 + 1);
    await g.expire();
    expect([g.cachedUnknownRows(), await unknownRows()]).toEqual([0, 0]);
    // Rows made or removed behind the guard's back are learned at the next recount, and the scan stops at the cap plus one.
    await k.db.pool.query("insert into account_guard (subject, kind) select 'side-' || i, 'unknown' from generate_series(1, 7) i");
    expect(g.cachedUnknownRows()).toBe(0);
    expect(await g.recountUnknown()).toBe(7);
    const capped = new Guard({ pool: k.db.app, clock, keys: k.keys, throttle: { ...BASE, unknownRowCap: 4 }, audit: audit.audit });
    expect(await capped.recountUnknown()).toBe(5);
    await k.db.pool.query("truncate account_guard, source_guard cascade");
    expect(await g.recountUnknown()).toBe(0);
  });

  // One transaction held open: it adds a fresh unknown row (as a reservation of another fresh name does) or removes unknown rows (as the expiry does).
  it.each([
    { held: "another fresh name's reservation", sql: "insert into account_guard (subject, kind) values ('held-new', 'unknown')" },
    { held: "an expiry", sql: "delete from account_guard where subject = 'old-1'" },
  ])("a fresh unknown name takes no lock a known name does not take: $held held open does not hold it up (BP-45 F2, Sol S1, Cass C1)", async ({ sql }) => {
    const g = await guardWith({});
    const h = "ph_nolock" as PersonHandle;
    await k.db.pool.query("insert into persons (person_handle) values ($1) on conflict do nothing", [h]);
    await g.recountUnknown();
    await k.db.pool.query("insert into account_guard (subject, kind) values ('old-1', 'unknown')");
    const held = await k.db.pool.connect();
    try {
      await held.query("begin");
      await held.query(sql);
      const within = <T>(p: Promise<T>): Promise<T | "held up"> => Promise.race([p, new Promise<"held up">((r) => setTimeout(() => r("held up"), 3000))]);
      const known = await within(g.reservePassword(g.subjectFor("someone", h), g.sourceKey("10.4.0.2")));
      const fresh = await within(g.reservePassword(g.subjectFor("fresh-name", null), g.sourceKey("10.4.0.1")));
      expect(known, "a known name goes through").not.toBe("held up");
      expect(fresh, "and so does a fresh unknown name").not.toBe("held up");
    } finally {
      await held.query("rollback");
      held.release();
    }
  });

  it("the cap is soft: reservations of fresh names in flight together pass it by at most their number, and later ones share the overflow row (decision 262)", async () => {
    const cap = 5;
    const inFlight = 8; // the most places the hash gate runs at once (defaultHashGate)
    const g = await guardWith({ unknownRowCap: cap });
    await k.db.pool.query("insert into account_guard (subject, kind) select 'pre-' || i, 'unknown' from generate_series(1, $1::int) i", [cap - 1]);
    await g.recountUnknown();
    const out = await Promise.all(Array.from({ length: inFlight }, (_, i) => g.reservePassword(g.subjectFor(`rush-${i}`, null), g.sourceKey(`10.3.0.${i}`))));
    expect(out.every((r) => r.ok)).toBe(true);
    const after = await unknownRows();
    expect(after, "at most the cap, the overflow row and the reservations in flight").toBeLessThanOrEqual(cap + 1 + inFlight);
    for (const name of ["late-1", "late-2", "late-3"]) expect((await g.reservePassword(g.subjectFor(name, null), g.sourceKey("10.3.1.1"))).ok).toBe(true);
    expect(await unknownRows(), "past the cap, later new names add at most the overflow row").toBeLessThanOrEqual(Math.max(after, cap) + 1);
    expect((await k.db.pool.query("select 1 from account_guard where subject = 'unknown-overflow'")).rowCount).toBe(1);
  });

  it("a failed first recount leaves the count unknown, not zero: fresh names share the overflow row until a recount succeeds (Sol round 2 Z2, decision 265)", async () => {
    const cap = 3;
    const g = new Guard({ pool: k.db.app, clock: k.clock, keys: k.keys, throttle: { ...BASE, unknownRowCap: cap }, audit: audit.audit });
    await k.db.pool.query("insert into account_guard (subject, kind) select 'full-' || i, 'unknown' from generate_series(1, $1::int) i", [cap]);
    const connect = vi.spyOn(k.db.app, "connect").mockImplementationOnce(() => Promise.reject(new Error("the database is not reachable")));
    await expect(g.recountUnknown()).rejects.toThrow("not reachable");
    connect.mockRestore();
    for (const name of ["z-1", "z-2", "z-3"]) expect((await g.reservePassword(g.subjectFor(name, null), g.sourceKey("10.2.0.1"))).ok).toBe(true);
    expect(await unknownRows(), "the full table gains only the overflow row").toBe(cap + 1);
    // Once a recount succeeds the count is known again: below the cap, a fresh name has its own row.
    await k.db.pool.query("delete from account_guard where subject like 'full-%'");
    expect(await g.recountUnknown()).toBe(1);
    expect((await g.reservePassword(g.subjectFor("z-4", null), g.sourceKey("10.2.0.1"))).ok).toBe(true);
    expect(await unknownRows()).toBe(2);
  });

  it("a person's row is never capped", async () => {
    const g = await guardWith({ unknownRowCap: 1 });
    for (let i = 0; i < 4; i++) await g.reservePassword(g.subjectFor(`x${i}`, null), g.sourceKey(`10.6.0.${i}`));
    const h = "ph_capcheck" as PersonHandle;
    await k.db.pool.query("insert into persons (person_handle) values ($1)", [h]);
    const r = await g.reservePassword(g.subjectFor("someone", h), g.sourceKey("10.6.1.1"));
    expect(r.ok).toBe(true);
    expect((await k.db.pool.query("select 1 from account_guard where subject = $1 and kind = 'person'", [h])).rowCount).toBe(1);
  });
});
