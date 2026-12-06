// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import type { FastifyInstance } from "fastify";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import type { PersonHandle } from "../../src/directory/types.js";
import { Guard } from "../../src/accounts/guard.js";
import { AccountRecordStore } from "../../src/accounts/store.js";
import { clientAddress, trustedMatcher } from "../../src/accounts/source.js";
import { waitAfter, type ThrottleConfig } from "../../src/accounts/waits.js";
import { createSessions } from "../../src/auth/sessions.js";
import type { Clock } from "../../src/clock.js";
import { describeLimits } from "../../src/cli/setup.js";
import { loadConfig } from "../../src/config.js";
import { BuiltinDirectory, newPersonHandle } from "../../src/directory/builtin.js";
import type { Directory } from "../../src/directory/types.js";
import { buildApp } from "../../src/http/app.js";
import { Gate } from "../../src/util/gate.js";
import { startAuditForTest, type AuditHarness } from "../helpers/audit.js";
import { startKeyed, type Keyed } from "../helpers/keys.js";
import { createTestAccount } from "../helpers/accounts.js";
import { wipeAccounts } from "../helpers/keyed-org.js";

class SecClock implements Clock {
  private t = new Date("2026-12-05T10:00:00Z").getTime();
  now(): Date {
    return new Date(this.t);
  }
  advance(seconds: number): void {
    this.t += seconds * 1000;
  }
}

const BASE: ThrottleConfig = { waitsSeconds: [30, 60, 3600], maxFailures: 5, sourceFailureLimit: 1000, counterWindowSeconds: 86_400, trustedProxies: [] };

// Password sign-in throttling (BP-26 Task 3; REQ-SEC-062).
describe("sign-in throttling", () => {
  let k: Keyed;
  let audit: AuditHarness;
  let clock: SecClock;
  let app: FastifyInstance;
  let realVerifies: string[];
  let guard: Guard;
  let alice = "" as PersonHandle;
  let bob = "";

  beforeAll(async () => {
    k = await startKeyed();
    audit = await startAuditForTest(k);
  });
  afterAll(async () => {
    await app?.close();
    await audit.stop();
    await k.stop();
  });

  async function mkUser(name: string, pw: string, status = "active"): Promise<PersonHandle> {
    return createTestAccount({ pool: k.db.pool, ring: k.ring, keys: k.keys, clock: k.clock }, { name, password: pw, status: status as "active" | "disabled" });
  }

  /** Builds the app with a given throttle; the directory spies on every verification against a real hash. */
  async function boot(throttle: ThrottleConfig): Promise<void> {
    await app?.close();
    realVerifies = [];
    const inner = new BuiltinDirectory(k.db.app, { keys: k.keys, ring: k.ring, accounts: new AccountRecordStore({ pool: k.db.app, keys: k.keys, ring: k.ring, clock, report: async () => undefined }), verify: async (h, p) => {
        if (h.startsWith("h:")) realVerifies.push(h);
        return h === `h:${p}`;
      } });
    const directory: Directory = {
      authenticate: (u, p) => inner.authenticate(u, p),
      lookupAccount: (u) => inner.lookupAccount(u),
      verifyAccount: (hd, n, p) => inner.verifyAccount(hd, n, p),
      credentialUnchanged: (h, e, tx) => inner.credentialUnchanged(h, e, tx),
      verifyPassword: (h, p) => inner.verifyPassword(h, p),
      facts: (h, w) => inner.facts(h, w),
    };
    const sessions = createSessions(k.db.app, clock);
    // The gate is wide here: the tests send up to 50 sign-ins at once and look at the guard, not at the gate (`signin-bounds.test.ts` has the gate).
    guard = new Guard({ pool: k.db.app, clock, keys: k.keys, throttle, audit: audit.audit });
    app = buildApp({ cfg: k.db.cfg, pool: k.db.app, keys: k.keys, directory, sessions, clock, throttle, guard, hashGate: new Gate(8, 200) });
    await app.ready();
    csrfPair = undefined;
  }

  beforeEach(async () => {
    clock = new SecClock();
    await wipeAccounts(k.db);
    await k.db.pool.query("truncate account_guard, source_guard");
    alice = await mkUser("alice", "alice-pass");
    bob = await mkUser("bob", "bob-pass");
    await boot(BASE);
  });
  afterEach(() => vi.restoreAllMocks());

  let csrfPair: { cookie: string; token: string } | undefined;
  async function csrf(): Promise<{ cookie: string; token: string }> {
    const res = await app.inject({ method: "GET", url: "/signin" });
    const token = /name="csrf" value="([^"]+)"/.exec(res.body)?.[1] ?? "";
    csrfPair = { cookie: `__Host-witan_csrf=${res.cookies.find((c) => c.name === "__Host-witan_csrf")?.value ?? ""}`, token };
    return csrfPair;
  }
  async function signin(name: string, password: string, over: { remoteAddress?: string; headers?: Record<string, string> } = {}) {
    const c = csrfPair ?? (await csrf());
    return app.inject({
      method: "POST",
      url: "/signin",
      remoteAddress: over.remoteAddress ?? "10.9.9.9",
      headers: { "content-type": "application/x-www-form-urlencoded", cookie: c.cookie, ...(over.headers ?? {}) },
      payload: new URLSearchParams({ csrf: c.token, username: name, password }).toString(),
    });
  }
  const guardRow = async (h: string) => (await k.db.pool.query("select * from account_guard where subject = $1", [h])).rows[0];
  const sessionCount = async () => Number((await k.db.pool.query<{ n: string }>("select count(*) as n from page_sessions")).rows[0]?.n);

  it("waits grow, the longest is at least an hour in production configuration, and the loader refuses less", () => {
    expect([1, 2, 3, 4, 9].map((n) => waitAfter(n, [30, 60, 3600], false))).toEqual([30, 60, 3600, 3600, 3600]);
    expect(waitAfter(1, [30, 60, 3600], true)).toBe(3600);
    const env = { WITAN_PUBLIC_BASE_URL: "http://localhost:3000", DATABASE_URL: "postgres://x/y", WITAN_KEYRING_DATABASE_URL: "postgres://x/z" };
    const cfg = loadConfig(env);
    expect(cfg.signin.waitsSeconds[0]).toBe(30);
    expect(cfg.signin.waitsSeconds.at(-1)).toBeGreaterThanOrEqual(3600);
    expect(cfg.signin.maxFailures).toBe(100);
    for (const bad of [{ WITAN_SIGNIN_WAITS_SECONDS: "30,60" }, { WITAN_SIGNIN_WAITS_SECONDS: "60,30,3600" }, { WITAN_SIGNIN_WAITS_SECONDS: "0,3600" }, { WITAN_SIGNIN_MAX_FAILURES: "101" }, { WITAN_TRUSTED_PROXIES: "not-an-ip" }]) {
      expect(() => loadConfig({ ...env, ...bad })).toThrow();
    }
    expect(loadConfig({ ...env, WITAN_SIGNIN_WAITS_SECONDS: "10,3600", WITAN_TRUSTED_PROXIES: "10.0.0.0/8, ::1" }).signin.trustedProxies).toEqual(["10.0.0.0/8", "::1"]);
    const out = describeLimits(cfg).join("\n");
    expect(out).toMatch(/first failed password attempt.*30 seconds/);
    expect(out).toMatch(/longest wait: 3600 seconds/);
    expect(out).toMatch(/device token failures: not applicable, no device token is issued/);
    expect(out).toMatch(/wrong second-factor codes after which the account's TOTP factor is disabled: 100/);
    expect(out).toMatch(/witan reenable --user <name>/);
  });

  it("an attempt during a wait is refused without calling verify and does not count", async () => {
    expect((await signin("alice", "wrong")).statusCode).toBe(401);
    expect(realVerifies).toHaveLength(1);
    for (let i = 0; i < 5; i++) expect((await signin("alice", "alice-pass")).statusCode).toBe(401); // right password, but during the wait
    expect(realVerifies).toHaveLength(1);
    expect((await guardRow(alice)).pw_failures).toBe(1);
    expect(await sessionCount()).toBe(0);
    clock.advance(31);
    expect((await signin("alice", "alice-pass")).statusCode).toBe(303);
    expect(await sessionCount()).toBe(1);
  });

  it("50 parallel attempts at the instant a wait ends call verify at most once (TC-AUTH-030 m)", async () => {
    await signin("alice", "wrong");
    clock.advance(31);
    realVerifies.length = 0;
    const res = await Promise.all(Array.from({ length: 50 }, () => signin("alice", "wrong-again")));
    expect(res.every((r) => r.statusCode === 401)).toBe(true);
    expect(realVerifies).toHaveLength(1);
    expect((await guardRow(alice)).pw_failures).toBe(2);
    // The same through the guard directly: one reservation among 50.
    clock.advance(61);
    const s = guard.subjectFor("alice", alice);
    const rs = await Promise.all(Array.from({ length: 50 }, () => guard.reservePassword(s, guard.sourceKey("10.1.1.1"))));
    expect(rs.filter((r) => r.ok)).toHaveLength(1);
  });

  it("the cap disables password sign-in, and a correct password is then refused; refused attempts do not count towards it", async () => {
    await boot({ ...BASE, waitsSeconds: [0] });
    for (let i = 0; i < 5; i++) await signin("alice", "wrong");
    expect((await guardRow(alice)).pw_disabled).toBe(true);
    realVerifies.length = 0;
    expect((await signin("alice", "alice-pass")).statusCode).toBe(401);
    expect(realVerifies).toHaveLength(0);
    expect((await guardRow(alice)).pw_failures).toBe(5);
    for (let i = 0; i < 10; i++) await signin("alice", "alice-pass");
    expect((await guardRow(alice)).pw_failures).toBe(5);
  });

  it("L minus 1 failures, a success, then L minus 1 again does not disable", async () => {
    await boot({ ...BASE, waitsSeconds: [0] });
    for (let i = 0; i < 4; i++) await signin("alice", "wrong");
    expect((await signin("alice", "alice-pass")).statusCode).toBe(303);
    expect((await guardRow(alice)).pw_failures).toBe(0);
    for (let i = 0; i < 4; i++) await signin("alice", "wrong");
    expect((await guardRow(alice)).pw_disabled).toBe(false);
    expect((await signin("alice", "alice-pass")).statusCode).toBe(303);
  });

  it("after a re-enable flag the longest wait applies until the next success", async () => {
    await k.db.pool.query("insert into account_guard (subject, kind, pw_longest_wait) values ($1, 'person', true) on conflict (subject) do update set pw_longest_wait = true", [alice]);
    await signin("alice", "wrong");
    const row = await guardRow(alice);
    expect(Math.round((new Date(row.pw_wait_until).getTime() - clock.now().getTime()) / 1000)).toBe(3600);
    clock.advance(3601);
    expect((await signin("alice", "alice-pass")).statusCode).toBe(303);
    expect((await guardRow(alice)).pw_longest_wait).toBe(false);
  });

  it("the per-source limit counts across names and refuses unchecked once over", async () => {
    await boot({ ...BASE, waitsSeconds: [0], sourceFailureLimit: 3 });
    for (const n of ["alice", "bob", "nobody"]) await signin(n, "wrong", { remoteAddress: "10.1.1.1" });
    realVerifies.length = 0;
    expect((await signin("alice", "alice-pass", { remoteAddress: "10.1.1.1" })).statusCode).toBe(401);
    expect(realVerifies).toHaveLength(0);
    expect((await signin("alice", "alice-pass", { remoteAddress: "10.2.2.2" })).statusCode).toBe(303); // another source
  });

  it("forwarding headers: an untrusted peer's change nothing, a trusted peer's client-set values change nothing, the right-most untrusted hop is the source", () => {
    const trusted = trustedMatcher(["10.0.0.0/8", "::1"]);
    expect(clientAddress("9.9.9.9", "1.2.3.4", trusted)).toBe("9.9.9.9");
    expect(clientAddress("::ffff:9.9.9.9", undefined, trusted)).toBe("9.9.9.9");
    expect(clientAddress("10.0.0.2", "6.6.6.6, 3.3.3.3", trusted)).toBe("3.3.3.3");
    expect(clientAddress("10.0.0.2", "7.7.7.7, 3.3.3.3", trusted)).toBe("3.3.3.3"); // the left-most, client-set entry changes nothing
    expect(clientAddress("10.0.0.2", "3.3.3.3, 10.0.0.7", trusted)).toBe("3.3.3.3");
    expect(clientAddress("10.0.0.2", ["8.8.8.8", "3.3.3.3, 10.0.0.7"], trusted)).toBe("3.3.3.3");
    expect(clientAddress("10.0.0.2", "10.0.0.5, 10.0.0.7", trusted)).toBe("10.0.0.2");
    expect(clientAddress("10.0.0.2", "garbage", trusted)).toBe("10.0.0.2");
    expect(clientAddress("::1", "3.3.3.3", trusted)).toBe("3.3.3.3");
    expect(clientAddress("11.0.0.2", "3.3.3.3", trusted)).toBe("11.0.0.2");
  });

  it("end to end: a header from an untrusted peer does not move a source; Forwarded and X-Real-IP are ignored even from a trusted peer", async () => {
    await boot({ ...BASE, waitsSeconds: [0], trustedProxies: ["10.5.5.5"] });
    await signin("alice", "wrong", { remoteAddress: "10.9.9.9", headers: { "x-forwarded-for": "1.1.1.1" } });
    await signin("alice", "wrong", { remoteAddress: "10.9.9.9", headers: { "x-forwarded-for": "2.2.2.2" } });
    await signin("alice", "wrong", { remoteAddress: "10.5.5.5", headers: { forwarded: "for=7.7.7.7", "x-real-ip": "8.8.8.8" } });
    await signin("alice", "wrong", { remoteAddress: "10.5.5.5", headers: { forwarded: "for=6.6.6.6", "x-real-ip": "5.5.5.5" } });
    const rows = (await k.db.pool.query<{ failures: number }>("select failures from source_guard order by failures")).rows.map((r) => r.failures);
    expect(rows).toEqual([2, 2]); // two sources only: 10.9.9.9 and 10.5.5.5
  });

  it("a successful password step leaves factor_failures, factor_wait_until, totp_disabled and totp_last_step unchanged, and the row stays (Kai PB2)", async () => {
    const until = new Date(clock.now().getTime() + 600_000);
    await k.db.pool.query(
      "insert into account_guard (subject, kind, factor_failures, factor_wait_until, totp_disabled, totp_last_step) values ($1, 'person', 7, $2, true, 42) on conflict (subject) do update set factor_failures = 7, factor_wait_until = $2, totp_disabled = true, totp_last_step = 42",
      [alice, until],
    );
    await signin("alice", "wrong");
    clock.advance(31);
    expect((await signin("alice", "alice-pass")).statusCode).toBe(303);
    const row = await guardRow(alice);
    expect([row.factor_failures, new Date(row.factor_wait_until).getTime(), row.totp_disabled, Number(row.totp_last_step)]).toEqual([7, until.getTime(), true, 42]);
  });

  it("with the key service not serving, an unknown name and a known name get the same unavailable page", async () => {
    const a = await signin("alice", "alice-pass");
    clock.advance(1);
    k.clock.advanceMinutes(20);
    expect(k.keys.serving()).toBe(false);
    const known = await signin("alice", "alice-pass");
    const unknown = await signin("nobody", "x");
    await k.keys.refresh();
    expect(a.statusCode).toBe(303);
    expect([known.statusCode, unknown.statusCode]).toEqual([503, 503]);
    expect(known.body).toBe(unknown.body);
    expect(known.cookies.map((c) => c.name)).toEqual(unknown.cookies.map((c) => c.name));
  });

  it("a wrong password, an unknown name, a throttled attempt and a disabled account get the same response and create no session", async () => {
    await k.db.pool.query("insert into account_guard (subject, kind, pw_disabled) values ($1, 'person', true) on conflict (subject) do update set pw_disabled = true", [bob]);
    await boot({ ...BASE, waitsSeconds: [60] });
    await signin("alice", "wrong"); // starts a wait for alice
    const shape = (r: Awaited<ReturnType<typeof signin>>) => {
      const { date: _d, "set-cookie": _c, ...headers } = r.headers;
      void _d;
      void _c;
      return { status: r.statusCode, body: r.body.replace(/value="[^"]+"/g, 'value="X"'), headers, cookies: r.cookies.map((c) => c.name) };
    };
    const cases = [await signin("carol", "x"), await signin("alice", "alice-pass") /* throttled */, await signin("bob", "bob-pass") /* disabled */, await signin("dave", "y")];
    const wrong = await signin("zed", "wrong");
    for (const c of cases) expect(shape(c)).toEqual(shape(wrong));
    expect(await sessionCount()).toBe(0);
  });

  it("counters survive a restart and an unknown name is keyed by an HMAC, never by the name", async () => {
    await signin("alice", "wrong");
    await signin("a-secret-unknown-name", "wrong", { remoteAddress: "10.4.4.4" });
    await boot(BASE); // a new server instance on the same database
    expect((await signin("alice", "alice-pass")).statusCode).toBe(401); // the wait is still in force
    const dump = JSON.stringify((await k.db.pool.query("select * from account_guard")).rows) + JSON.stringify((await k.db.pool.query("select * from source_guard")).rows);
    expect(dump).not.toContain("a-secret-unknown-name");
    expect(dump).not.toContain("10.4.4.4");
    expect((await k.db.pool.query("select 1 from account_guard where kind = 'unknown'")).rowCount).toBe(1);
  });

  it("logs carry no password, name or address", async () => {
    const out: string[] = [];
    const grab = (c: unknown) => (out.push(typeof c === "string" ? c : Buffer.from(c as Uint8Array).toString()), true);
    vi.spyOn(process.stdout, "write").mockImplementation(grab as never);
    vi.spyOn(process.stderr, "write").mockImplementation(grab as never);
    for (const m of ["log", "info", "warn", "error"] as const) vi.spyOn(console, m).mockImplementation((...a: unknown[]) => void out.push(a.map(String).join(" ")));
    await signin("canary-name-77", "canary-password-88", { remoteAddress: "10.77.77.77" });
    await signin("alice", "canary-password-88", { remoteAddress: "10.77.77.77" });
    vi.restoreAllMocks();
    const all = out.join("\n");
    for (const c of ["canary-name-77", "canary-password-88", "10.77.77.77"]) expect(all).not.toContain(c);
  });

  it("only the definer function expires rows: unknown names and sources go, real accounts stay, and the app role cannot remove rows itself", async () => {
    await signin("alice", "wrong");
    await signin("nobody", "wrong");
    clock.advance(86_400 + 10);
    expect(await guard.expire()).toBe(2); // the unknown name's row and the source row
    expect(await guardRow(alice)).toBeDefined();
    const c = await k.db.app.connect();
    try {
      await c.query("begin");
      await c.query("select set_config('witan.guard', '1', true)");
      await expect(c.query("delete from account_guard")).rejects.toThrow(/permission denied/);
    } finally {
      await c.query("rollback").catch(() => undefined);
      c.release();
    }
    expect((await k.db.app.query("select * from account_guard")).rows).toHaveLength(0); // no setting, no rows
  });
});
