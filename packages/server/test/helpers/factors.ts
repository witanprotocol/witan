// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// A world for the second-factor tests (BP-26 Task 6): a keyed database, the app with the sealed person records and a guard, a browser that keeps cookies,
// and a way to bind a TOTP factor from test code only (never through a route).
import { randomUUID } from "node:crypto";
import { newFactorRef } from "../../src/audit/index.js";
import type { FastifyInstance, LightMyRequestResponse } from "fastify";
import type { Pool } from "pg";
import { Guard, type GuardStep } from "../../src/accounts/guard.js";
import type { Gate } from "../../src/util/gate.js";
import type { PersonRecord } from "../../src/accounts/record.js";
import { AccountRecordStore } from "../../src/accounts/store.js";
import { codeFor, newSecret, stepAt } from "../../src/accounts/totp.js";
import type { ThrottleConfig } from "../../src/accounts/waits.js";
import { createSessions, type Sessions } from "../../src/auth/sessions.js";
import type { Clock } from "../../src/clock.js";
import { runtimeConfig } from "../../src/db/roles.js";
import { BuiltinDirectory } from "../../src/directory/builtin.js";
import { withErasureBlock } from "../../src/directory/erasure-block.js";
import type { Directory, PersonHandle } from "../../src/directory/types.js";
import { buildApp } from "../../src/http/app.js";
import { makeIntegrityReporter } from "../../src/items/integrity.js";
import { createKeyringStore, type KeyringStore } from "../../src/keyring/store.js";
import { ensureUserId, relyingParty, verifyRegistration } from "../../src/accounts/webauthn.js";
import { credentialMac } from "../../src/accounts/credential-mac.js";
import type { SoftAuthenticator } from "./authenticator.js";
import { startAuditForTest, type AuditHarness } from "./audit.js";
import { startKeyed, type Keyed } from "./keys.js";
import { createTestAccount } from "./accounts.js";

export class SecClock implements Clock {
  private t = new Date("2026-12-05T10:00:00Z").getTime();
  now(): Date {
    return new Date(this.t);
  }
  advance(seconds: number): void {
    this.t += seconds * 1000;
  }
}

export const BASE_THROTTLE: ThrottleConfig = { waitsSeconds: [30, 60, 3600], maxFailures: 100, sourceFailureLimit: 100000, counterWindowSeconds: 86_400, trustedProxies: [] };
export const NO_WAIT: ThrottleConfig = { ...BASE_THROTTLE, waitsSeconds: [0] };
export const PASSWORD = "a long enough passphrase";

export class Browser {
  readonly jar = new Map<string, string>();
  readonly seenCookies: string[] = [];
  private csrf = "";
  constructor(
    private readonly getApp: () => FastifyInstance,
    private readonly remoteAddress = "10.9.9.9",
  ) {}
  cookieHeader(): string {
    return [...this.jar].map(([k, v]) => `${k}=${v}`).join("; ");
  }
  /** `headers` stand for what a browser adds by itself; when left out, those of a person who follows a link or sends a form of this server. */
  async req(method: "GET" | "POST", url: string, form?: Record<string, string>, headers: Record<string, string> = { "sec-fetch-site": "same-origin" }): Promise<LightMyRequestResponse> {
    const res = await this.getApp().inject({
      method,
      url,
      remoteAddress: this.remoteAddress,
      headers: { cookie: this.cookieHeader(), ...(form ? { "content-type": "application/x-www-form-urlencoded" } : {}), ...headers },
      ...(form ? { payload: new URLSearchParams({ csrf: this.csrf, ...form }).toString() } : {}),
    });
    return this.absorb(res);
  }
  /**
   * A POST whose body a browser form would not make (BP-44 F1): a form with a field sent more than once (`pairs`), or a JSON body with values of any type.
   * The anti-CSRF token from the last page goes in the body, as `csrfOk` reads it there. `raw` is JSON text as sent (BP-44 G1: a member named twice), made
   * from the token.
   */
  async send(url: string, body: { pairs: [string, string][] } | { json: Record<string, unknown> } | { raw: (csrf: string) => string }): Promise<LightMyRequestResponse> {
    const form = "pairs" in body;
    const res = await this.getApp().inject({
      method: "POST",
      url,
      remoteAddress: this.remoteAddress,
      headers: { cookie: this.cookieHeader(), "content-type": form ? "application/x-www-form-urlencoded" : "application/json" },
      payload: form ? new URLSearchParams([["csrf", this.csrf], ...body.pairs]).toString() : "raw" in body ? body.raw(this.csrf) : JSON.stringify({ csrf: this.csrf, ...body.json }),
    });
    return this.absorb(res);
  }
  private absorb(res: LightMyRequestResponse): LightMyRequestResponse {
    for (const c of res.cookies) {
      this.seenCookies.push(c.name);
      if (c.value === "") this.jar.delete(c.name);
      else this.jar.set(c.name, c.value);
    }
    const token = /name="csrf" value="([^"]+)"/.exec(res.body)?.[1];
    if (token) this.csrf = token;
    return res;
  }
  /** A JSON POST as the page script makes it: the anti-CSRF token from the cookie in a header. */
  async json(url: string, body: unknown, over: { csrf?: string } = {}): Promise<LightMyRequestResponse> {
    const res = await this.getApp().inject({
      method: "POST",
      url,
      remoteAddress: this.remoteAddress,
      headers: { cookie: this.cookieHeader(), "content-type": "application/json", "x-csrf-token": over.csrf ?? this.jar.get("__Host-witan_csrf") ?? "" },
      payload: JSON.stringify(body),
    });
    return this.absorb(res);
  }
  /** Loads the sign-in page (for the anti-CSRF pair), then posts the form. */
  async signin(username: string, password: string, extra: Record<string, string> = {}): Promise<LightMyRequestResponse> {
    await this.req("GET", `/signin${extra["return_to"] ? `?return_to=${encodeURIComponent(extra["return_to"])}` : ""}`);
    return this.req("POST", "/signin", { username, password, ...extra });
  }
  session(): string | undefined {
    return this.jar.get("__Host-witan_session");
  }
}

/**
 * Slice 2d: a passkey sign-in with no account name through the routes, as the page script makes it: the sign-in page, the options, then the assertion
 * with the record's WebAuthn user ID as its user handle. Returns the verify response.
 */
export async function passkeySignin(b: Browser, auth: SoftAuthenticator, userHandle: string, returnTo = "/"): Promise<LightMyRequestResponse> {
  await b.req("GET", `/signin?return_to=${encodeURIComponent(returnTo)}`);
  const o = await b.json("/webauthn/options", { purpose: "passkey", return_to: returnTo });
  if (o.statusCode !== 200) return o;
  return b.json("/webauthn/verify", { purpose: "passkey", response: auth.assert(o.json<{ challenge: string }>().challenge, { userHandle }) });
}

export interface FactorWorld {
  k: Keyed;
  /** The audit log's append path on the serving role (Task 3R and later: the cap disable and the factor actions write their records through it). */
  audit: AuditHarness;
  store: AccountRecordStore;
  ring: KeyringStore;
  clock: SecClock;
  sessions: Sessions;
  app: FastifyInstance;
  guard: Guard;
  /** The length of every password the directory was asked to verify (the dummy hash of an unknown name included). */
  verified: number[];
  /** The length of every password checked against a real stored hash (the dummy hash of an unknown or refused attempt is not counted). */
  realVerified: number[];
  /** An error that `directory.facts` rejects with while set. */
  factsFail: { current: Error | undefined };
  /** The operator log lines of the app. */
  logs: string[];
  /** Runs inside each password verification, to hold it. */
  verifyHook: { current: ((password: string) => Promise<void>) | undefined };
  boot(over?: { throttle?: ThrottleConfig; guardPool?: Pool; hashGate?: Gate; step?: (name: GuardStep) => Promise<void> | void; stepNames?: GuardStep[]; wrapAccounts?: (a: AccountRecordStore) => AccountRecordStore; failRecount?: boolean }): Promise<void>;
  mkUser(name: string, opts?: { admin?: boolean; status?: string }): Promise<PersonHandle>;
  bindTotp(handle: PersonHandle): Promise<string>;
  bindPasskey(handle: PersonHandle, auth: SoftAuthenticator, name?: string): Promise<void>;
  code(secret: string, offsetSteps?: number): string;
  browser(address?: string): Browser;
  guardRow(handle: string): Promise<Record<string, unknown> | undefined>;
  liveSessions(handle: string): Promise<number>;
  stop(): Promise<void>;
}

export async function startFactorWorld(): Promise<FactorWorld> {
  const k = await startKeyed();
  const audit = await startAuditForTest(k);
  const ring = createKeyringStore(runtimeConfig(k.db.cfg));
  const clock = new SecClock();
  const store = new AccountRecordStore({ pool: k.db.app, keys: k.keys, ring, clock, report: makeIntegrityReporter({ pool: k.db.app, ring, clock }) });
  const w = {
    k,
    audit,
    store,
    ring,
    clock,
    sessions: createSessions(k.db.app, clock),
    app: undefined as unknown as FastifyInstance,
    guard: undefined as unknown as Guard,
    verified: [] as number[],
    realVerified: [] as number[],
    factsFail: { current: undefined as Error | undefined },
    logs: [] as string[],
    verifyHook: { current: undefined as ((password: string) => Promise<void>) | undefined },
    async boot(over: { throttle?: ThrottleConfig; guardPool?: Pool; hashGate?: Gate; step?: (name: GuardStep) => Promise<void> | void; stepNames?: GuardStep[]; wrapAccounts?: (a: AccountRecordStore) => AccountRecordStore; failRecount?: boolean } = {}) {
      await w.app?.close();
      const throttle = over.throttle ?? BASE_THROTTLE;
      const inner = new BuiltinDirectory(k.db.app, {
        keys: k.keys,
        ring,
        accounts: store,
        verify: async (h, p) => {
          w.verified.push(p.length);
          if (h.startsWith("h:")) w.realVerified.push(p.length);
          await w.verifyHook.current?.(p);
          return h === `h:${p}`;
        },
      });
      // The production composition (bootstrap.ts): the erasure block wraps the built-in directory.
      const unwrapped: Directory = {
        authenticate: (u, p) => inner.authenticate(u, p),
        lookupAccount: (u) => inner.lookupAccount(u),
        verifyPassword: (h, p) => inner.verifyPassword(h, p),
        verifyAccount: (hd, n, p) => inner.verifyAccount(hd, n, p),
        openForSetup: (hd, n) => inner.openForSetup(hd, n),
        credentialUnchanged: (h, epoch, tx) => inner.credentialUnchanged(h, epoch, tx),
        facts: (h, within) => {
          if (w.factsFail.current) return Promise.reject(w.factsFail.current);
          return inner.facts(h, within);
        },
      };
      const directory = withErasureBlock(unwrapped, k.db.app);
      let guardPool = over.guardPool ?? k.db.app;
      if (over.failRecount) {
        // The boot recount cannot reach the database (its first connection fails), so the count of unknown-name rows stays unknown (decision 265); later connections work.
        const reachable = guardPool;
        let first = true;
        guardPool = new Proxy(reachable, {
          get(target, prop) {
            if (prop !== "connect") return Reflect.get(target, prop, target) as unknown;
            return (...a: unknown[]) => {
              if (!first) return (target.connect as (...x: unknown[]) => unknown)(...a);
              first = false;
              return Promise.reject(new Error("the database is not reachable"));
            };
          },
        });
      }
      // The hook fires at the named points only (default: after_factor_verified, the point the 2c race tests hold at).
      const names = over.stepNames ?? ["after_factor_verified"];
      const step = over.step;
      w.guard = new Guard({ pool: guardPool, clock, keys: k.keys, throttle, audit: audit.audit, ...(step ? { step: (n: GuardStep) => (names.includes(n) ? step(n) : undefined) } : {}) });
      // as the server does before it serves (decision 265: until a recount succeeds the count is unknown)
      await w.guard.recountUnknown().catch((e: unknown) => {
        if (!over.failRecount) throw e;
      });
      w.sessions = createSessions(k.db.app, clock);
      w.app = buildApp({ cfg: k.db.cfg, pool: k.db.app, keys: k.keys, ring, accounts: over.wrapAccounts ? over.wrapAccounts(store) : store, guard: w.guard, directory, sessions: w.sessions, clock, throttle, audit: audit.audit, hash: async (p: string) => `h:${p}`, ...(over.hashGate ? { hashGate: over.hashGate } : {}), log: (m: string) => w.logs.push(m) });
      await w.app.ready();
    },
    async mkUser(name: string, opts: { admin?: boolean; status?: string } = {}) {
      return createTestAccount({ pool: k.db.pool, ring, keys: k.keys, clock }, { name, password: PASSWORD, isAdmin: opts.admin ?? false, status: (opts.status ?? "active") as "active" | "disabled" });
    },
    async bindTotp(handle: PersonHandle) {
      const secret = newSecret();
      const r = await store.changeRecord(handle, (rec: PersonRecord) => void (rec.totp = { secret }));
      if (r.kind !== "ok") throw new Error(`could not bind: ${r.kind}`);
      return secret;
    },
    async bindPasskey(handle: PersonHandle, auth: SoftAuthenticator, name = "key") {
      const userId = await ensureUserId(store, handle);
      if (!userId) throw new Error("no user id");
      const challenge = "bind-" + randomUUID();
      const reg = await verifyRegistration(relyingParty(k.db.cfg.publicBaseUrl), auth.register(challenge), challenge);
      if (!reg.ok) throw new Error("registration refused");
      // As the binding does (REQ-CRYPT-111 item 2, Order across the two stores): the credential's entry first, then the change that seals the record.
      await ring.insertLookupEntry(credentialMac(k.keys, reg.credentialId), handle);
      const r = await store.changeRecord(handle, (rec) => {
        rec.passkeys.push({ ref: newFactorRef(), credentialId: reg.credentialId, publicKey: reg.publicKey, alg: reg.alg, backupEligible: reg.backupEligible, name, addedAt: clock.now().toISOString() });
      });
      if (r.kind !== "ok") throw new Error(`could not bind: ${r.kind}`);
    },
    code(secret: string, offsetSteps = 0) {
      return codeFor(Buffer.from(secret, "base64url"), stepAt(clock.now().getTime()) + offsetSteps);
    },
    browser: (address?: string) => new Browser(() => w.app, address),
    async guardRow(handle: string) {
      return (await k.db.pool.query("select * from account_guard where subject = $1", [handle])).rows[0];
    },
    async liveSessions(handle: string) {
      const r = await k.db.pool.query<{ n: string }>(
        "select count(*) as n from page_sessions s join persons p on p.id = s.person_id where p.person_handle = $1 and s.revoked_at is null",
        [handle],
      );
      return Number(r.rows[0]?.n);
    },
    async stop() {
      await w.app?.close();
      await ring.close();
      await audit.stop();
      await k.stop();
    },
  };
  await w.boot();
  return w as FactorWorld;
}

