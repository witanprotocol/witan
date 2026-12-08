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

  const guardWith = (over: Partial<ThrottleConfig>) => new Guard({ pool: k.db.app, clock: k.clock, keys: k.keys, throttle: { ...BASE, ...over }, audit: audit.audit });
  const unknownRows = async () => Number((await k.db.pool.query<{ n: string }>("select count(*) as n from account_guard where kind = 'unknown'")).rows[0]?.n);

  it("addresses in one IPv6 /64 share one source row", async () => {
    const g = guardWith({});
    expect(g.sourceKey("2001:db8:1:2::1")).toBe(g.sourceKey("2001:db8:1:2:aaaa:bbbb:cccc:dddd"));
    expect(g.sourceKey("2001:db8:1:2::1")).not.toBe(g.sourceKey("2001:db8:1:3::1"));
    expect(g.sourceKey("10.0.0.1")).not.toBe(g.sourceKey("10.0.0.2"));
    for (let i = 0; i < 5; i++) await g.reservePassword(g.subjectFor(`n${i}`, null), g.sourceKey(`2001:db8:9:9:${i}::1`));
    expect(Number((await k.db.pool.query<{ n: string }>("select count(*) as n from source_guard")).rows[0]?.n)).toBe(1);
  });

  it("a source over its limit makes no row for the names it tries", async () => {
    const g = guardWith({ sourceFailureLimit: 2 });
    const source = g.sourceKey("10.7.7.7");
    expect((await g.reservePassword(g.subjectFor("a", null), source)).ok).toBe(true);
    expect((await g.reservePassword(g.subjectFor("b", null), source)).ok).toBe(true);
    expect(await unknownRows()).toBe(2);
    for (const name of ["c", "d", "e", "f"]) expect((await g.reservePassword(g.subjectFor(name, null), source)).ok).toBe(false);
    expect(await unknownRows()).toBe(2);
  });

  it("past the cap, new unknown names share one row, and the answers are the same as before", async () => {
    const g = guardWith({ unknownRowCap: 3 });
    const results: boolean[] = [];
    for (let i = 0; i < 10; i++) results.push((await g.reservePassword(g.subjectFor(`name-${i}`, null), g.sourceKey(`10.5.0.${i}`))).ok);
    expect(results.every(Boolean)).toBe(true);
    expect(await unknownRows()).toBeLessThanOrEqual(4); // the cap, and the one shared row
    // A name that already has a row keeps its own row.
    const again = await g.reservePassword(g.subjectFor("name-0", null), g.sourceKey("10.5.0.200"));
    expect(again.ok).toBe(true);
    expect(await unknownRows()).toBeLessThanOrEqual(4);
  });

  it("the cap check reads one counter: with 100,000 unknown rows a known name and a repeat unknown name send no scan of them, and the cap still holds (BP-45)", async () => {
    const g = guardWith({});
    const h = "ph_scancheck" as PersonHandle;
    await k.db.pool.query("insert into persons (person_handle) values ($1) on conflict do nothing", [h]);
    // The repeat unknown name makes its row first; then the table fills up to the default cap of 100,000 rows.
    expect((await g.reservePassword(g.subjectFor("repeat", null), g.sourceKey("10.8.0.1"))).ok).toBe(true);
    await k.db.pool.query("insert into account_guard (subject, kind) select 'bulk-' || i, 'unknown' from generate_series(1, 99999) i");
    expect(await unknownRows()).toBe(100_000);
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

  it("the count of unknown rows follows them in and out: new rows, repeat names, expiry and truncation (BP-45)", async () => {
    const counted = async () => Number((await k.db.pool.query<{ n: string }>("select n from account_guard_unknown_count")).rows[0]?.n);
    // The guard's own clock, so the counting window can pass without the key service's clock moving.
    const clock = new ManualClock(k.clock.now());
    const g = new Guard({ pool: k.db.app, clock, keys: k.keys, throttle: BASE, audit: audit.audit });
    for (const name of ["c-1", "c-2", "c-1"]) await g.reservePassword(g.subjectFor(name, null), g.sourceKey("10.9.0.1"));
    await g.countNameFailure("c-3");
    expect([await counted(), await unknownRows()]).toEqual([3, 3]);
    clock.advanceMinutes(24 * 60 + 1);
    await g.expire();
    expect([await counted(), await unknownRows()]).toEqual([0, 0]);
    await g.reservePassword(g.subjectFor("c-4", null), g.sourceKey("10.9.0.2"));
    await k.db.pool.query("truncate account_guard, source_guard cascade");
    expect(await counted()).toBe(0);
  });

  it("a person's row is never capped", async () => {
    const g = guardWith({ unknownRowCap: 1 });
    for (let i = 0; i < 4; i++) await g.reservePassword(g.subjectFor(`x${i}`, null), g.sourceKey(`10.6.0.${i}`));
    const h = "ph_capcheck" as PersonHandle;
    await k.db.pool.query("insert into persons (person_handle) values ($1)", [h]);
    const r = await g.reservePassword(g.subjectFor("someone", h), g.sourceKey("10.6.1.1"));
    expect(r.ok).toBe(true);
    expect((await k.db.pool.query("select 1 from account_guard where subject = $1 and kind = 'person'", [h])).rowCount).toBe(1);
  });
});
