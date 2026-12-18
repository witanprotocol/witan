// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { randomUUID } from "node:crypto";
import cookie from "@fastify/cookie";
import formbody from "@fastify/formbody";
import Fastify from "fastify";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { BuiltinDirectory } from "../../src/directory/builtin.js";
import { Gate } from "../../src/util/gate.js";
import { defaultHashGate, registerSignin } from "../../src/web/signin.js";
import { NO_WAIT, PASSWORD, startFactorWorld, type FactorWorld } from "../helpers/factors.js";
import { setTestPassword } from "../helpers/accounts.js";

const uniq = (p: string): string => `${p}-${randomUUID().slice(0, 8)}`;

describe("the gate", () => {
  it("lets `running` holders in, queues `waiting` more in order, turns the rest away, and passes a slot on when one is given back", async () => {
    const g = new Gate(1, 1);
    const first = await g.acquire();
    expect(first).not.toBeNull();
    let second: (() => void) | null | undefined;
    const waiting = g.acquire().then((r) => (second = r));
    await Promise.resolve();
    expect(second).toBeUndefined();
    expect(await g.acquire()).toBeNull(); // the queue is full
    first?.();
    await waiting;
    expect(second).not.toBeNull();
    const third = g.acquire(); // the second holds the only slot, and the queue has room again
    second?.();
    second?.(); // giving a slot back twice gives back one
    const t3 = await third;
    expect(t3).not.toBeNull();
    const fourth = g.acquire(); // waits: the double release freed no second slot
    expect(await Promise.race([fourth.then(() => "got"), new Promise((r) => setTimeout(() => r("pending"), 50))])).toBe("pending");
    expect(await g.acquire()).toBeNull(); // the queue holds the fourth
    t3?.();
    expect(await fourth).not.toBeNull();
  });

  // Fix round 3, item 3 (Sol I2 rest): one source holds at most `perKey` places, running or waiting, so it cannot fill the gate for everyone.
  it("gives one key at most its share of the places, and frees them as they are given back", async () => {
    const g = new Gate(4, 4, 2);
    const a1 = await g.acquire("a");
    const a2 = await g.acquire("a");
    expect([a1, a2].every(Boolean)).toBe(true);
    expect(await g.acquire("a")).toBeNull(); // a third place for the same key, though the gate has room
    const b1 = await g.acquire("b");
    expect(b1).not.toBeNull(); // another key is not affected
    a1?.();
    const a3 = await g.acquire("a");
    expect(a3).not.toBeNull();
    expect(await g.acquire("a")).toBeNull();
    for (const r of [a2, a3, b1]) r?.();
    for (let i = 0; i < 2; i++) expect(await g.acquire("a")).not.toBeNull(); // all freed
  });

  it("counts a waiting caller against its key as well as a running one", async () => {
    const g = new Gate(1, 3, 2);
    const first = await g.acquire("a"); // running
    const waiting = g.acquire("a"); // waits: the second place of "a"
    await Promise.resolve();
    expect(await g.acquire("a")).toBeNull(); // the third is refused though the queue has room
    first?.();
    expect(await waiting).not.toBeNull();
  });

  it("refuses limits that cannot work", () => {
    expect(() => new Gate(0, 1)).toThrow();
    expect(() => new Gate(1, -1)).toThrow();
    expect(() => new Gate(1, 1, 0)).toThrow();
  });
});

// BP-26 fix round 1, item 7 (Sol 2, Rex 2): the work of the sign-in page is bounded in size and in number.
describe("sign-in is bounded", () => {
  let w: FactorWorld;
  beforeAll(async () => {
    w = await startFactorWorld();
  });
  afterAll(async () => {
    await w.stop();
  });
  beforeEach(async () => {
    w.verifyHook.current = undefined;
    w.verified.length = 0;
    await w.boot({ throttle: NO_WAIT, hashGate: new Gate(1, 1) });
  });

  it("a username or password over the cap is the page of a wrong password, and no work is done on its length, the dummy check included", async () => {
    const name = uniq("cap");
    await w.mkUser(name);
    const wrong = await w.browser().signin(name, "not the password");
    const huge = "x".repeat(400_000);
    const before = w.verified.length;
    const stripped = (b: string) => b.replace(/value="[^"]*"/g, "");
    for (const [u, p] of [
      [name, huge],
      [huge, PASSWORD],
      [huge, huge],
      [name, "p".repeat(1025)],
      ["n".repeat(257), PASSWORD],
    ] as const) {
      const r = await w.browser().signin(u, p);
      expect([r.statusCode, stripped(r.body)]).toEqual([wrong.statusCode, stripped(wrong.body)]);
    }
    // Each of the five did one verification (the dummy), on a password that is not longer than the cap.
    expect(w.verified.slice(before)).toHaveLength(5);
    expect(Math.max(...w.verified.slice(before))).toBeLessThanOrEqual(1024);
  });

  it("a password at the cap still signs in", async () => {
    const name = uniq("atcap");
    const h = await w.mkUser(name);
    const pw = "q".repeat(1024);
    await setTestPassword(w.store, h, pw);
    expect((await w.browser().signin(name, pw)).statusCode).toBe(303);
  });

  it("too many at once: one is checked, one waits, the rest get 429 with a Retry-After, and the two that were let in finish", async () => {
    const name = uniq("many");
    await w.mkUser(name);
    let release!: () => void;
    const held = new Promise<void>((r) => (release = r));
    let entered!: () => void;
    const inside = new Promise<void>((r) => (entered = r));
    w.verifyHook.current = async () => {
      entered();
      await held;
    };
    const attempt = () => w.browser().signin(name, PASSWORD);
    const a = attempt();
    await inside; // the first holds the slot
    const b = attempt(); // the second waits
    await new Promise((r) => setTimeout(r, 100));
    const c = await attempt();
    const d = await attempt();
    for (const r of [c, d]) {
      expect(r.statusCode).toBe(429);
      expect(r.headers["retry-after"]).toBeDefined();
      expect(r.body).not.toContain(name);
      // The throttled answer is the sign-in layout too (panel and block), not the plain column, so the flow does not jump.
      expect(r.body).toContain("Too many sign-in attempts");
      expect(r.body).toContain('<body class="signin">');
    }
    release();
    expect([(await a).statusCode, (await b).statusCode]).toEqual([303, 303]);
    w.verifyHook.current = undefined;
    expect((await attempt()).statusCode).toBe(303); // the gate is open again
  });

  it("a request turned away counts nothing against the account or the source", async () => {
    const name = uniq("nocount");
    const h = await w.mkUser(name);
    let release!: () => void;
    const held = new Promise<void>((r) => (release = r));
    let entered!: () => void;
    const inside = new Promise<void>((r) => (entered = r));
    w.verifyHook.current = async () => {
      entered();
      await held;
    };
    const a = w.browser().signin(name, PASSWORD);
    await inside;
    const b = w.browser().signin(name, PASSWORD);
    await new Promise((r) => setTimeout(r, 100));
    expect((await w.browser().signin(name, "wrong")).statusCode).toBe(429);
    release();
    await Promise.all([a, b]);
    const row = await w.guardRow(h);
    expect(Number(row?.["failures"] ?? 0)).toBe(0);
  });
});

// BP-26 fix round 1, item 9 (Rex I5): a directory failure on the second step still answers 503, and now leaves one content-free line with its class.
describe("a directory failure at the second step is logged by class", () => {
  let w: FactorWorld;
  beforeAll(async () => {
    w = await startFactorWorld();
    await w.boot({ throttle: NO_WAIT });
  });
  afterAll(async () => {
    await w.stop();
  });

  it("the code step", async () => {
    const name = uniq("facts");
    const h = await w.mkUser(name);
    await w.bindTotp(h);
    const b = w.browser();
    expect((await b.signin(name, PASSWORD)).statusCode).toBe(200);
    w.logs.length = 0;
    w.factsFail.current = Object.assign(new Error("secret text of the failure"), { code: "57P01" });
    try {
      expect((await b.req("POST", "/signin/code", { code: "000000" })).statusCode).toBe(503);
    } finally {
      w.factsFail.current = undefined;
    }
    expect(w.logs).toContain("sign-in code step: directory unavailable: db_57P01");
    expect(w.logs.join("\n")).not.toContain("secret text");
  });
});

// Kai N1 (fix round 1 nits): an account with a factor never gets a password-only session, not even where the store of sign-in attempts is missing.
describe("a factor without the attempts store fails closed", () => {
  let w: FactorWorld;
  beforeAll(async () => {
    w = await startFactorWorld();
    await w.boot({ throttle: NO_WAIT });
  });
  afterAll(async () => {
    await w.stop();
  });

  it("answers the unavailable page and makes no session", async () => {
    const app = Fastify({ logger: false });
    await app.register(cookie);
    await app.register(formbody);
    const inner = new BuiltinDirectory(w.k.db.app, { keys: w.k.keys, ring: w.ring, accounts: w.store, verify: async (h, p) => h === `h:${p}` });
    registerSignin(app, {
      cfg: w.k.db.cfg,
      directory: inner,
      sessions: w.sessions,
      clock: w.clock,
      accounts: w.store,
      throttle: { guard: w.guard, keysServing: () => true, isTrusted: () => false },
      hashGate: defaultHashGate(),
    });
    await app.ready();
    const name = uniq("noattempts");
    const h = await w.mkUser(name);
    await w.bindTotp(h);
    const page = await app.inject({ method: "GET", url: "/signin" });
    const token = /name="csrf" value="([^"]+)"/.exec(page.body)?.[1] ?? "";
    const cookieValue = page.cookies.find((c) => c.name === "__Host-witan_csrf")?.value ?? "";
    const res = await app.inject({
      method: "POST",
      url: "/signin",
      headers: { "content-type": "application/x-www-form-urlencoded", cookie: `__Host-witan_csrf=${cookieValue}` },
      payload: new URLSearchParams({ csrf: token, username: name, password: PASSWORD }).toString(),
    });
    expect(res.statusCode).toBe(503);
    expect(res.body).toContain('<body class="signin">');
    expect(res.headers["set-cookie"]).toBeUndefined();
    expect(await w.liveSessions(h)).toBe(0);
    await app.close();
  });
});

// Cass N5 (fix round 1 nits): the revocation can join the transaction of the change that needs it.
describe("revokeOtherSessions on the caller's transaction", () => {
  let w: FactorWorld;
  beforeAll(async () => {
    w = await startFactorWorld();
    await w.boot({ throttle: NO_WAIT });
  });
  afterAll(async () => {
    await w.stop();
  });

  async function twoSessions() {
    const name = uniq("revoke");
    const h = await w.mkUser(name);
    const a = w.browser();
    const b = w.browser();
    await a.signin(name, PASSWORD);
    await b.signin(name, PASSWORD);
    const keep = await w.sessions.getPageSession(a.session() ?? "");
    return { h, keep };
  }

  it("rolls back with the caller's transaction, and commits with it", async () => {
    const { h, keep } = await twoSessions();
    expect(await w.liveSessions(h)).toBe(2);
    const c = await w.k.db.app.connect();
    try {
      await c.query("begin");
      await w.sessions.revokeOtherSessions(h, keep?.id ?? "", c);
      await c.query("rollback");
    } finally {
      c.release();
    }
    expect(await w.liveSessions(h)).toBe(2);
    const d = await w.k.db.app.connect();
    try {
      await d.query("begin");
      await w.sessions.revokeOtherSessions(h, keep?.id ?? "", d);
      await d.query("commit");
    } finally {
      d.release();
    }
    expect(await w.liveSessions(h)).toBe(1);
  });

  it("still works on its own", async () => {
    const { h, keep } = await twoSessions();
    await w.sessions.revokeOtherSessions(h, keep?.id ?? "");
    expect(await w.liveSessions(h)).toBe(1);
  });
});

// BP-26 fix round 3, item 3 (Sol I2 rest): a source already over its limit is refused before it takes a place in the gate and without the dummy hash; one
// source cannot fill the gate.
describe("a source over its limit, and a source's share of the gate", () => {
  let w: FactorWorld;
  beforeAll(async () => {
    w = await startFactorWorld();
  });
  afterAll(async () => {
    await w.stop();
  });
  beforeEach(async () => {
    w.verifyHook.current = undefined;
    w.verified.length = 0;
    await w.k.db.pool.query("truncate account_guard, source_guard cascade");
  });

  it("is refused with the page of a wrong password, no hash and no place in the gate", async () => {
    class CountingGate extends Gate {
      calls = 0;
      override acquire(key?: string) {
        this.calls++;
        return super.acquire(key);
      }
    }
    const gate = new CountingGate(2, 2);
    await w.boot({ throttle: { ...NO_WAIT, sourceFailureLimit: 2 }, hashGate: gate });
    const name = uniq("over");
    await w.mkUser(name);
    const wrong = await w.browser().signin(name, "not the password");
    await w.browser().signin(name, "not the password"); // the source is now at its limit
    const placesBefore = gate.calls;
    const hashesBefore = w.verified.length;
    const blocked = await w.browser().signin(name, PASSWORD); // even the right password: refused unchecked
    const stripped = (b: string) => b.replace(/value="[^"]*"/g, "");
    expect([blocked.statusCode, stripped(blocked.body)]).toEqual([wrong.statusCode, stripped(wrong.body)]);
    expect(gate.calls).toBe(placesBefore);
    expect(w.verified.length).toBe(hashesBefore); // not even the dummy hash
  });

  it("one source cannot fill the gate: its second request at once is 429, the first still finishes", async () => {
    await w.boot({ throttle: NO_WAIT, hashGate: new Gate(2, 2, 1) });
    const name = uniq("share");
    await w.mkUser(name);
    let release!: () => void;
    const held = new Promise<void>((r) => (release = r));
    let entered!: () => void;
    const inside = new Promise<void>((r) => (entered = r));
    w.verifyHook.current = async () => {
      entered();
      await held;
    };
    const first = w.browser().signin(name, PASSWORD);
    await inside; // the first request of this source holds its one place
    const second = await w.browser().signin(name, PASSWORD);
    expect(second.statusCode).toBe(429);
    expect(second.headers["retry-after"]).toBeDefined();
    release();
    expect((await first).statusCode).toBe(303);
  });
});
