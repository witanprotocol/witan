// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Task 3R (REQ-SEC-062 item 3, REQ-AUD-023): the password cap and its audit record. The reservation that reaches the cap sets a cap reservation and commits
// before the password is checked; the disable and its record commit together afterwards. No attempt is checked between the two.
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { randomUUID } from "node:crypto";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import type { ThrottleConfig } from "../../src/accounts/waits.js";
import { allRows } from "../helpers/audit.js";
import { NO_WAIT, PASSWORD, startFactorWorld, type FactorWorld } from "../helpers/factors.js";

const CAP: ThrottleConfig = { ...NO_WAIT, maxFailures: 5 };
const uniq = (p: string): string => `${p}-${randomUUID().slice(0, 8)}`;

describe("the password cap and its record (Task 3R)", () => {
  let w: FactorWorld;
  beforeAll(async () => {
    w = await startFactorWorld();
    await w.boot({ throttle: CAP });
  });
  afterAll(async () => {
    await w.stop();
  });
  beforeEach(() => {
    w.audit.hooks.afterAppend = undefined;
    w.realVerified.length = 0;
  });

  const records = async (subject: string) => (await allRows(w.k.db.pool)).filter((r) => r.action === "account.password_disable" && r.refs.some((x) => x[1] === subject));
  const wrong = (name: string) => w.browser().signin(name, "not the password");
  const right = (name: string) => w.browser().signin(name, PASSWORD);

  it("the attempt that reaches the cap commits the disable with exactly one record (actor system, the person as subject), and a correct password is then refused unchecked", async () => {
    const name = uniq("cap");
    const h = await w.mkUser(name);
    for (let i = 0; i < 5; i++) expect((await wrong(name)).statusCode).toBe(401);
    const row = await w.guardRow(h);
    expect(row).toMatchObject({ pw_disabled: true, pw_failures: 5, pw_cap_reservation: null, pw_cap_at: null });
    const recs = await records(h);
    expect(recs).toHaveLength(1);
    expect(recs[0]).toMatchObject({ actor_kind: "system", actor: "" });
    w.realVerified.length = 0;
    expect((await right(name)).statusCode).toBe(401);
    expect(w.realVerified).toHaveLength(0);
    expect(await records(h)).toHaveLength(1);
  });

  it("L minus 1 failures, then the correct password as the L-th attempt, signs in and writes no record", async () => {
    const name = uniq("ok");
    const h = await w.mkUser(name);
    for (let i = 0; i < 4; i++) await wrong(name);
    expect((await right(name)).statusCode).toBe(303);
    expect(await w.guardRow(h)).toMatchObject({ pw_disabled: false, pw_failures: 0, pw_cap_reservation: null, pw_cap_at: null });
    expect(await records(h)).toHaveLength(0);
  });

  it("with the append failing at the cap the attempt fails, every later attempt is refused unchecked, nothing is disabled without its record, and the disable commits once the append works", async () => {
    const name = uniq("fault");
    const h = await w.mkUser(name);
    for (let i = 0; i < 4; i++) await wrong(name);
    w.audit.hooks.afterAppend = () => {
      throw new Error("injected");
    };
    expect((await wrong(name)).statusCode).toBe(401);
    const afterCap = await w.guardRow(h);
    expect(afterCap).toMatchObject({ pw_disabled: false, pw_failures: 4 });
    expect(afterCap?.["pw_cap_reservation"]).not.toBeNull();
    w.realVerified.length = 0;
    for (let i = 0; i < 20; i++) {
      expect((await (i === 9 ? right(name) : wrong(name))).statusCode).toBe(401);
      expect(await w.guardRow(h)).toMatchObject({ pw_disabled: false, pw_failures: 4 });
      expect(await records(h)).toHaveLength(0);
    }
    expect(w.realVerified).toHaveLength(0);
    // The fault is gone, but the reservation is younger than 60 seconds: the check that is in flight may still finish, so nothing is retried yet.
    w.audit.hooks.afterAppend = undefined;
    w.clock.advance(30);
    await wrong(name);
    expect(await records(h)).toHaveLength(0);
    w.clock.advance(31);
    expect((await right(name)).statusCode).toBe(401);
    expect(await w.guardRow(h)).toMatchObject({ pw_disabled: true, pw_failures: 5, pw_cap_reservation: null });
    expect(await records(h)).toHaveLength(1);
    expect(w.realVerified).toHaveLength(0);
  });

  it("a process that stopped between the reservation and the check: after 60 seconds the next attempt commits the disable and its record", async () => {
    const name = uniq("stop");
    const h = await w.mkUser(name);
    for (let i = 0; i < 4; i++) await wrong(name);
    const r = await w.guard.reservePassword(w.guard.subjectFor(name, h), w.guard.sourceKey("10.1.1.1"));
    expect(r).toMatchObject({ ok: true, cap: true }); // the process stops here: no check, no failure, no disable
    expect(await w.guardRow(h)).toMatchObject({ pw_disabled: false, pw_failures: 4 });
    w.clock.advance(59);
    expect((await right(name)).statusCode).toBe(401);
    expect(await records(h)).toHaveLength(0);
    w.clock.advance(2);
    expect((await right(name)).statusCode).toBe(401);
    expect(await w.guardRow(h)).toMatchObject({ pw_disabled: true, pw_cap_reservation: null });
    expect(await records(h)).toHaveLength(1);
  });

  it("the hourly tick does the same without any attempt, and two ticks at once write one record", async () => {
    const name = uniq("tick");
    const h = await w.mkUser(name);
    for (let i = 0; i < 4; i++) await wrong(name);
    await w.guard.reservePassword(w.guard.subjectFor(name, h), w.guard.sourceKey("10.1.1.2"));
    expect(await w.guard.retryStaleCaps()).toBe(0); // too young
    w.clock.advance(61);
    await Promise.all([w.guard.retryStaleCaps(), w.guard.retryStaleCaps()]);
    expect(await w.guardRow(h)).toMatchObject({ pw_disabled: true, pw_cap_reservation: null });
    expect(await records(h)).toHaveLength(1);
  });

  it("a correct password clears only its own cap reservation: a stale one cannot clear a newer reservation's flags", async () => {
    const name = uniq("own");
    const h = await w.mkUser(name);
    for (let i = 0; i < 4; i++) await wrong(name);
    const stale = await w.guard.reservePassword(w.guard.subjectFor(name, h), w.guard.sourceKey("10.1.1.3"));
    if (!stale.ok) throw new Error("expected a reservation");
    await w.k.db.pool.query("update account_guard set pw_reservation = $2 where subject = $1", [h, randomUUID()]);
    await w.guard.passwordSucceeded(stale);
    expect((await w.guardRow(h))?.["pw_cap_reservation"]).not.toBeNull();
  });

  it("an unknown name at the cap writes no record and never makes a difference to the answer", async () => {
    const name = uniq("nobody");
    const before = (await allRows(w.k.db.pool)).length;
    const answers: number[] = [];
    for (let i = 0; i < 8; i++) answers.push((await wrong(name)).statusCode);
    expect(new Set(answers)).toEqual(new Set([401]));
    expect((await allRows(w.k.db.pool)).length).toBe(before);
    const rows = await w.k.db.pool.query("select pw_cap_reservation from account_guard where kind = 'unknown' and pw_cap_reservation is not null");
    expect(rows.rowCount).toBe(0);
  });

  it("nothing but the re-enable core of Task 14 (the command and the admin page) and the setup completion (REQ-PRIN-029 item 5) writes pw_disabled = false (import scan)", () => {
    const SRC = new URL("../../src", import.meta.url).pathname;
    const walk = (d: string): string[] => readdirSync(d).flatMap((n) => (statSync(join(d, n)).isDirectory() ? walk(join(d, n)) : n.endsWith(".ts") ? [join(d, n)] : []));
    // The completed setup clears the item 3 disable in its one transaction (#277 item 8).
    const allowed = new Set(["accounts/reenable.ts", "accounts/setup-code.ts"]);
    const hits = walk(SRC)
      .filter((f) => /pw_disabled\s*=\s*(false|\$)/.test(readFileSync(f, "utf8").replace(/pw_disabled\s*=\s*true/g, "")))
      .map((f) => f.slice(SRC.length + 1))
      .filter((f) => !allowed.has(f));
    expect(hits).toEqual([]);
  });
});
