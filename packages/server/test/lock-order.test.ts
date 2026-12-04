// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { randomUUID } from "node:crypto";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { rlsSettingsOf } from "../src/authz/context.js";
import { LOCK_ORDER, lockRank } from "../src/db/lock-order.js";
import { createTransitionPool } from "../src/db/pool.js";
import { runtimeConfig } from "../src/db/roles.js";
import { transitionVersion } from "../src/items/transition.js";
import { SoftAuthenticator } from "./helpers/authenticator.js";
import { NO_WAIT, PASSWORD, startFactorWorld, type FactorWorld } from "./helpers/factors.js";
import { firstLocks, lockedTable, outOfOrder, traced } from "./helpers/lock-trace.js";
import { startToolEnv, type ToolEnv } from "./helpers/tools.js";
import { proposeSpec } from "./helpers/transitions.js";

const uniq = (p: string): string => `${p}-${randomUUID().slice(0, 8)}`;

// BP-26 fix round 1, item 5 (Cass I3, Remy 4; plan global constraints "one lock order everywhere"): the order is written once in `src/db/lock-order.ts`,
// and these tests trace the statements of the paths of Tasks 1, 6 and 7 and fail if one takes a lock out of it. Tasks 11 to 15 add theirs when built.
describe("the lock order", () => {
  it("is the order Cass wrote: persons, record, guard, versions, attempts, sessions, source, challenges, passkey state, notices, audit head", () => {
    expect(LOCK_ORDER.filter((t) => !["proposals", "declassifications"].includes(t))).toEqual([
      "persons",
      "account_records",
      "account_guard",
      "item_versions",
      "signin_attempts",
      "page_sessions",
      "source_guard",
      "webauthn_challenges",
      "passkey_state",
      "notices",
      "audit_chain_head",
    ]);
    expect(lockRank("persons")).toBeLessThan(lockRank("account_records"));
    expect(lockRank("no_such_table")).toBe(-1);
  });

  it("the tracer reads locks and writes, not plain reads or plain inserts", () => {
    expect(lockedTable("select 1 from persons where person_handle = $1 for share")).toBe("persons");
    expect(lockedTable("select a, b\n from account_guard where subject = $1 for update")).toBe("account_guard");
    expect(lockedTable("update page_sessions set second_factor_at = $2 where id = $1")).toBe("page_sessions");
    expect(lockedTable("insert into source_guard (source) values ($1) on conflict do nothing")).toBe("source_guard");
    expect(lockedTable("insert into page_sessions (id) values ($1)")).toBeNull();
    expect(lockedTable("select 1 from persons where person_handle = $1")).toBeNull();
    expect(outOfOrder(["persons", "account_records", "account_guard"])).toEqual([]);
    expect(outOfOrder(["account_guard", "persons"])).toEqual(["persons"]);
  });
});

describe("Task 1: a version transition locks its version row first, and takes the rest after it", () => {
  let e: ToolEnv;
  beforeAll(async () => {
    e = await startToolEnv();
  });
  afterAll(async () => {
    await e.stop();
  });

  it("a propose locks item_versions, then proposals and declassifications, in the order", async () => {
    await e.reset();
    const id = await e.put({ scope: e.w.scopes.priv.alice, kind: "private", status: "private", writer: e.w.alice, title: "T", content: "c" });
    const real = createTransitionPool(runtimeConfig(e.k.db.cfg));
    const t = traced(real);
    try {
      const spec = { ...proposeSpec(id, e.w.scopes.fin), settings: rlsSettingsOf({ person: e.w.alice, ownScope: e.w.scopes.priv.alice, readScopes: [], privateReadable: true }) };
      expect(await transitionVersion({ keys: e.k.keys, ring: e.ring, pool: t.pool, bounds: e.k.db.cfg.transition }, spec)).toEqual({ kind: "done" });
    } finally {
      await real.end();
    }
    expect(t.trace.transactions).toHaveLength(1);
    const locks = firstLocks(t.trace.transactions[0] ?? []);
    expect(locks[0]).toBe("item_versions");
    expect(outOfOrder(locks)).toEqual([]);
  });
});

describe("Tasks 6 and 7: second-factor attempts lock persons, the record, then the guard or owner row, then the source row", () => {
  let w: FactorWorld;
  beforeAll(async () => {
    w = await startFactorWorld();
  });
  afterAll(async () => {
    await w.stop();
  });

  /** The lock sequences of the transactions that locked a person row `for share` (the verification transactions). */
  const verifications = (t: ReturnType<typeof traced>["trace"]) => t.transactions.map((s) => firstLocks(s)).filter((l) => l[0] === "persons" && l.length > 1);

  it("Task 6: a TOTP at sign-in and at step-up take persons, account_records, account_guard in that order", async () => {
    const t = traced(w.k.db.app);
    await w.boot({ throttle: NO_WAIT, guardPool: t.pool });
    const name = uniq("totp");
    const h = await w.mkUser(name);
    const secret = await w.bindTotp(h);
    const b = w.browser();
    expect((await b.signin(name, PASSWORD, { code: w.code(secret) })).statusCode).toBe(303);
    w.clock.advance(11 * 60);
    await b.req("GET", "/stepup");
    expect((await b.req("POST", "/stepup", { code: w.code(secret, 1) })).statusCode).toBe(303);
    expect((await b.req("POST", "/stepup", { code: "000000" })).statusCode).toBe(401); // a failure takes the same locks
    const runs = verifications(t.trace);
    expect(runs.length).toBeGreaterThanOrEqual(3);
    for (const locks of runs) {
      expect(locks.slice(0, 3)).toEqual(["persons", "account_records", "account_guard"]);
      expect(outOfOrder(locks)).toEqual([]);
    }
  });

  it("Task 7: a passkey at sign-in, a refused one, and one at step-up take persons, account_records, the guard or owner row, source_guard, then the challenge and passkey state", async () => {
    const t = traced(w.k.db.app);
    await w.boot({ throttle: NO_WAIT, guardPool: t.pool });
    const name = uniq("pk");
    const h = await w.mkUser(name);
    const auth = new SoftAuthenticator();
    await w.bindPasskey(h, auth);
    const ask = async (b: ReturnType<FactorWorld["browser"]>, purpose: "signin" | "stepup") => {
      const r = await b.json("/webauthn/options", { purpose });
      expect(r.statusCode).toBe(200);
      return r.json<{ challenge: string }>().challenge;
    };
    // A refused assertion at sign-in, then a right one.
    const refused = w.browser();
    expect((await refused.signin(name, PASSWORD)).statusCode).toBe(200);
    const bad = await ask(refused, "signin");
    expect((await refused.json("/webauthn/verify", { purpose: "signin", response: auth.assert(bad, { badSignature: true }) })).statusCode).toBe(401);
    const b = w.browser();
    expect((await b.signin(name, PASSWORD)).statusCode).toBe(200);
    const ok = await ask(b, "signin");
    expect((await b.json("/webauthn/verify", { purpose: "signin", response: auth.assert(ok, { counter: 0 }) })).statusCode).toBe(200);
    // At step-up, on the page session.
    w.clock.advance(11 * 60);
    await b.req("GET", "/stepup");
    const step = await ask(b, "stepup");
    expect((await b.json("/webauthn/verify", { purpose: "stepup", response: auth.assert(step) })).statusCode).toBe(200);
    const runs = verifications(t.trace);
    expect(runs.length).toBeGreaterThanOrEqual(3);
    for (const locks of runs) {
      expect(locks.slice(0, 2)).toEqual(["persons", "account_records"]);
      expect(["account_guard", "page_sessions"]).toContain(locks[2]); // sign-in counts on the account row, step-up on the page session
      if (locks[2] === "account_guard") expect(locks[3]).toBe("signin_attempts");
      expect(locks).toContain("source_guard");
      expect(locks.indexOf("source_guard")).toBeLessThan(locks.indexOf("webauthn_challenges"));
      expect(outOfOrder(locks)).toEqual([]);
    }
  });
});
