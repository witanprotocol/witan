// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { Guard } from "../../src/accounts/guard.js";
import { ipv6Prefix, normaliseAddress } from "../../src/accounts/source.js";
import type { PersonHandle } from "../../src/directory/types.js";
import type { ThrottleConfig } from "../../src/accounts/waits.js";
import { startAuditForTest, type AuditHarness } from "../helpers/audit.js";
import { startKeyed, type Keyed } from "../helpers/keys.js";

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
