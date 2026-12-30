// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { randomUUID } from "node:crypto";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { confirmTotp, removeFactor, startTotp, type EnrolDeps } from "../../src/accounts/enrol.js";
import type { PersonRecord } from "../../src/accounts/record.js";
import { normaliseRecoveryCode } from "../../src/accounts/recovery.js";
import type { PageSession } from "../../src/auth/sessions.js";
import type { PersonHandle } from "../../src/directory/types.js";
import { SoftAuthenticator } from "../helpers/authenticator.js";
import { Browser, NO_WAIT, PASSWORD, startFactorWorld, type FactorWorld } from "../helpers/factors.js";
import { setTestPassword } from "../helpers/accounts.js";

const uniq = (p: string): string => `${p}-${randomUUID().slice(0, 8)}`;
const FACTORS = "/account/factors";

const B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
function fromBase32(s: string): Buffer {
  let bits = 0;
  let value = 0;
  const out: number[] = [];
  for (const ch of s) {
    value = (value << 5) | B32.indexOf(ch);
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 255);
      bits -= 8;
      value &= (1 << bits) - 1;
    }
  }
  return Buffer.from(out);
}
const toBase32 = (b: Buffer): string => {
  let bits = 0;
  let value = 0;
  let out = "";
  for (const x of b) {
    value = (value << 8) | x;
    bits += 8;
    while (bits >= 5) {
      out += B32[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
    value &= (1 << bits) - 1;
  }
  return bits > 0 ? out + B32[(value << (5 - bits)) & 31] : out;
};
/** Every way a secret's bytes could be written down: hex, base64 (padded or not), base64url, base32 (padded or not), each in both cases. */
function encodings(b: Buffer): string[] {
  const b32 = toBase32(b);
  const padded = b32 + "=".repeat((8 - (b32.length % 8)) % 8);
  const all = [b.toString("hex"), b.toString("base64"), b.toString("base64").replace(/=+$/, ""), b.toString("base64url"), b32, padded];
  return [...new Set(all.flatMap((s) => [s, s.toLowerCase(), s.toUpperCase()]))];
}
const secretOf = (body: string): Buffer => fromBase32(/secret=([A-Z2-7]+)/.exec(body)?.[1] ?? "");
/** The mark and the word are there, and are not a way off the page (a page that shows something once, or an unfinished step). */
function expectUnlinkedMark(body: string): void {
  expect(body).toMatch(/<(p|span) class="brand"><svg class="mark"/);
  expect(body).not.toContain('<a class="brand"');
}
const codesOf = (body: string): string[] => [...body.matchAll(/\b[0-9A-HJKMNP-TV-Z]{4}(?:-[0-9A-HJKMNP-TV-Z]{4}){3}\b/g)].map((m) => m[0]);

describe("enrolment of second factors and recovery codes (BP-26 Task 12)", () => {
  let w: FactorWorld;
  const pool = () => w.k.db.pool;
  const deps = (over: Partial<EnrolDeps> = {}): EnrolDeps => ({ store: w.store, sessions: w.sessions, audit: w.audit.audit, clock: w.clock, ...over });
  const rec = async (h: PersonHandle): Promise<PersonRecord | null> => {
    const r = await w.store.openRecord(h);
    return r.kind === "ok" ? r.record : null;
  };

  beforeAll(async () => {
    w = await startFactorWorld();
    await w.boot({ throttle: NO_WAIT });
  });
  afterAll(async () => {
    await w.stop();
  });

  /** A person with no second factor, signed in by password, with the factor page loaded (for the anti-CSRF pair). */
  async function fresh(over: { admin?: boolean } = {}) {
    const name = uniq("en");
    const h = await w.mkUser(name, over);
    const b = w.browser();
    expect((await b.signin(name, PASSWORD)).statusCode).toBe(303);
    expect((await b.req("GET", FACTORS)).statusCode).toBe(200);
    return { name, h, b };
  }
  /** A person with a bound TOTP factor (no recovery codes), signed in with it: a fresh session. */
  async function withTotp() {
    const name = uniq("tp");
    const h = await w.mkUser(name);
    const secret = await w.bindTotp(h);
    const b = w.browser();
    expect((await b.signin(name, PASSWORD, { code: w.code(secret) })).statusCode).toBe(303);
    expect((await b.req("GET", FACTORS)).statusCode).toBe(200);
    return { name, h, b, secret };
  }
  async function bindWithPage(b: Browser) {
    const start = await b.req("POST", `${FACTORS}/totp/start`, {});
    expect(start.statusCode).toBe(200);
    const secret = secretOf(start.body);
    expect(secret.length).toBeGreaterThanOrEqual(20);
    const done = await b.req("POST", `${FACTORS}/totp/confirm`, { code: w.code(secret.toString("base64url")) });
    return { start, done, secret };
  }
  const sessionRow = async (b: Browser): Promise<PageSession> => {
    const s = await w.sessions.getPageSession(b.session() ?? "");
    if (!s) throw new Error("no session");
    return s;
  };

  describe("who may reach it", () => {
    it("a session sent here from an admin address by key is told why, and an unknown key says nothing (REQ-SEC-082 item 3, Uma I1)", async () => {
      const { b } = await fresh();
      expect((await b.req("GET", `${FACTORS}?notice=admin`)).body).toContain("Administration opens after you sign in normally.");
      expect((await b.req("GET", `${FACTORS}?notice=other`)).body).not.toContain("Administration opens after you sign in normally.");
    });

    it("a request with no session is sent to sign in; a POST with no session, a session but no token, or a bearer token only changes nothing", async () => {
      const { h, b } = await fresh();
      const anon = w.browser();
      const get = await anon.req("GET", FACTORS);
      expect(get.statusCode).toBe(302);
      expect(get.headers["location"]).toMatch(/^\/signin\?return_to=/);
      for (const url of [`${FACTORS}/totp/start`, `${FACTORS}/totp/confirm`, "/account/recovery-codes", `${FACTORS}/totp/remove`]) {
        expect((await anon.req("POST", url, {})).statusCode, url).toBe(403);
        const bearer = await w.app.inject({ method: "POST", url, headers: { authorization: "Bearer abc", "content-type": "application/x-www-form-urlencoded" }, payload: "csrf=x" });
        expect(bearer.statusCode, url).toBe(403);
      }
      // A session but no anti-CSRF token in the body.
      const noToken = await w.app.inject({ method: "POST", url: `${FACTORS}/totp/start`, headers: { cookie: b.cookieHeader(), "content-type": "application/x-www-form-urlencoded" }, payload: "" });
      expect(noToken.statusCode).toBe(403);
      // A GET of an action's path does nothing and shows nothing.
      expect((await b.req("GET", `${FACTORS}/totp/start`)).statusCode).toBe(404);
      expect((await rec(h))?.pendingTotp ?? null).toBeNull();
    });

    it("a secret in the request is ignored: the server makes its own and never uses one it was given (TC-AUTH-038 c)", async () => {
      const { h, b } = await fresh();
      const mine = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";
      const res = await b.req("POST", `${FACTORS}/totp/start`, { secret: mine, otpauth: `otpauth://totp/x?secret=${mine}`, totp_secret: mine });
      expect(res.statusCode).toBe(200);
      expect(secretOf(res.body).equals(fromBase32(mine))).toBe(false);
      expect(res.body).not.toContain(mine);
      const pending = (await rec(h))?.pendingTotp?.secret ?? "";
      expect(pending).not.toBe("");
      expect(Buffer.from(pending, "base64url").equals(fromBase32(mine))).toBe(false);
    });

    it("a session acts only on its own account: another person's record is untouched", async () => {
      const a = await fresh();
      const other = await fresh();
      await bindWithPage(other.b);
      expect((await rec(a.h))?.totp ?? null).toBeNull();
      expect((await rec(other.h))?.totp?.ref).toMatch(/^fac_[A-Za-z0-9_-]{22}$/);
      expect((await a.b.req("GET", FACTORS)).body).toContain("No second factor is added.");
      // Recovery codes can appear on this page after a first passkey: the way back at the foot goes then, as the other stale lines do (#157).
      expect((await a.b.req("GET", FACTORS)).body).toContain('<p data-stale><a href="/">Back</a></p>');
    });

    it("the limited recovery session reaches nothing", async () => {
      const name = uniq("rs");
      const h = await w.mkUser(name);
      const rs = await w.sessions.createPageSession(h, { kind: "recovery" });
      const b = w.browser();
      b.jar.set("__Host-witan_session", rs.cookie);
      expect((await b.req("GET", FACTORS)).statusCode).toBe(302);
    });
  });

  describe("an authenticator app (TOTP)", () => {
    it("shows the secret, its otpauth address and its QR in the creating response only; it binds only after one correct code; nothing is announced before", async () => {
      const { name, h, b } = await fresh();
      const start = await b.req("POST", `${FACTORS}/totp/start`, {});
      expect(start.statusCode).toBe(200);
      expect(start.headers["cache-control"]).toBe("no-store");
      expect(start.headers["referrer-policy"]).toBe("no-referrer");
      expect(start.headers["content-security-policy"]).toContain("default-src 'self'");
      expect(start.body).toContain("<svg");
      expectUnlinkedMark(start.body); // the setup key is on this page only
      // Before a first factor the factors page can print recovery codes into itself (a first passkey), so its band does not link either.
      expectUnlinkedMark((await b.req("GET", FACTORS)).body);
      expect(start.body).not.toMatch(/data:|https?:\/\/(?!www\.w3\.org)/);
      // The address has the issuer and the account name only: no person handle.
      expect(start.body).toContain(`otpauth://totp/Witan:${name}?secret=`);
      expect(start.body).not.toContain(h);
      const secret = secretOf(start.body);
      expect(secret.length).toBeGreaterThanOrEqual(20);
      // Not active: no factor in the record, another sign-in needs no code, no notice and no audit record yet.
      expect((await rec(h))?.totp ?? null).toBeNull();
      expect((await w.browser().signin(name, PASSWORD)).statusCode).toBe(303);
      expect((await pool().query("select count(*)::int as n from notices where subject_handle = $1", [h])).rows[0].n).toBe(0);
      expect((await pool().query("select count(*)::int as n from audit_records where actor = $1", [h])).rows[0].n).toBe(0);
      // A wrong code binds nothing and shows no secret; the pending secret stays for a right code.
      const wrong = await b.req("POST", `${FACTORS}/totp/confirm`, { code: "000000" });
      expect(wrong.statusCode).toBe(401);
      expect(wrong.body).toContain('<button type="submit" class="secondary">Start again</button>');
      expect(encodings(secret).some((e) => wrong.body.includes(e))).toBe(false);
      expect((await rec(h))?.totp ?? null).toBeNull();
      const ok = await b.req("POST", `${FACTORS}/totp/confirm`, { code: w.code(secret.toString("base64url")) });
      expect(ok.statusCode).toBe(200);
      expect(ok.headers["cache-control"]).toBe("no-store");
      // The first binding issues the recovery set, shown once.
      expectUnlinkedMark(ok.body);
      // With a factor bound, nothing on the factors page is shown once: the band links to the start again.
      expect((await b.req("GET", FACTORS)).body).toContain('<a class="brand" href="/">');
      // With a factor bound the page has other work to offer, and no one button of it leads (#157).
      const bound = (await b.req("GET", FACTORS)).body;
      for (const label of ["Replace your authenticator app", "Make a new set of recovery codes"]) expect(bound).toContain(`<button type="submit" class="secondary">${label}</button>`);
      const codes = codesOf(ok.body);
      expect(codes).toHaveLength(10);
      expect(new Set(codes).size).toBe(10);
      const r = await rec(h);
      expect(r?.totp?.secret).toBe(secret.toString("base64url"));
      expect(r?.totp?.ref).toMatch(/^fac_[A-Za-z0-9_-]{22}$/);
      expect(r?.pendingTotp).toBeNull();
      expect(r?.recoveryHashes).toHaveLength(10);
      // The account now asks for the code at sign-in.
      expect((await w.browser().signin(name, PASSWORD)).statusCode).toBe(200);
      // The holder was told; the audit log holds the binding and the issue, by the holder's page session.
      expect((await pool().query("select count(*)::int as n from notices where person_handle = $1 and kind = 'factor_bound'", [h])).rows[0].n).toBe(1);
      const rows = (await pool().query("select action, actor_kind, actor, attrs from audit_records where actor = $1 order by seq", [h])).rows;
      expect(rows.map((x) => x.action)).toEqual(["factor.bind", "recovery_codes.issue"]);
      expect(rows[0].attrs).toEqual({ kind: "totp" });
      expect(rows[1].attrs).toEqual({ cause: "first_factor" });
    });

    it("the secret, the codes and every spelling of them are in no log, audit record, notice, cookie, URL or later response", async () => {
      const { h, b } = await fresh();
      const bodies: string[] = [];
      const urls: string[] = [];
      const { start, done, secret } = await bindWithPage(b);
      const codes = codesOf(done.body);
      expect(codes).toHaveLength(10);
      for (const url of [FACTORS, "/", `${FACTORS}?prompt=1`]) {
        const r = await b.req("GET", url);
        bodies.push(r.body);
        urls.push(r.headers["location"] ?? "", url);
      }
      expect(bodies[0]).toContain("10 recovery codes unused.");
      const secretForms = encodings(secret);
      const codeForms = codes.flatMap((c) => [c, c.toLowerCase(), normaliseRecoveryCode(c) ?? c]);
      const haystacks = {
        logs: w.logs.join("\n"),
        audit: JSON.stringify((await pool().query("select * from audit_records")).rows),
        notices: JSON.stringify((await pool().query("select * from notices")).rows),
        guard: JSON.stringify((await pool().query("select * from account_guard where subject = $1", [h])).rows),
        sessions: JSON.stringify((await pool().query("select * from page_sessions")).rows),
        cookies: b.cookieHeader() + b.seenCookies.join(","),
        urls: urls.join("\n"),
        bodies: bodies.join("\n"),
      };
      for (const [where, text] of Object.entries(haystacks)) {
        for (const s of [...secretForms, ...codeForms]) expect(text.includes(s), `${where} holds ${s.slice(0, 4)}...`).toBe(false);
      }
      // The creating responses do hold them.
      expect(start.body).toContain(toBase32(secret));
    });

    it("a restart replaces the pending secret: the old one no longer confirms", async () => {
      const { h, b } = await fresh();
      const first = secretOf((await b.req("POST", `${FACTORS}/totp/start`, {})).body);
      const second = secretOf((await b.req("POST", `${FACTORS}/totp/start`, {})).body);
      expect(second.equals(first)).toBe(false);
      expect((await b.req("POST", `${FACTORS}/totp/confirm`, { code: w.code(first.toString("base64url")) })).statusCode).toBe(401);
      expect((await rec(h))?.totp ?? null).toBeNull();
      expect((await b.req("POST", `${FACTORS}/totp/confirm`, { code: w.code(second.toString("base64url")) })).statusCode).toBe(200);
    });

    it("a first binding needs the password sign-in of this session within 10 minutes: allowed at 10 minutes, refused one second later", async () => {
      const a = await fresh();
      w.clock.advance(10 * 60);
      expect((await a.b.req("POST", `${FACTORS}/totp/start`, {})).statusCode).toBe(200);
      const b2 = await fresh();
      w.clock.advance(10 * 60 + 1);
      const refused = await b2.b.req("POST", `${FACTORS}/totp/start`, {});
      expect(refused.statusCode).toBe(400);
      expect(refused.body).toContain("too old");
      expect((await rec(b2.h))?.pendingTotp ?? null).toBeNull();
    });

    it("a pending secret expires after 10 minutes", async () => {
      const { h, b } = await fresh();
      const secret = secretOf((await b.req("POST", `${FACTORS}/totp/start`, {})).body);
      const s = await sessionRow(b);
      // A session of the same person that is still inside its own first-binding window (made just now).
      const later = await w.sessions.createPageSession(h, {});
      w.clock.advance(10 * 60 + 1);
      void s;
      const fresher = await w.sessions.createPageSession(h, {});
      void later;
      const b2 = w.browser();
      b2.jar.set("__Host-witan_session", fresher.cookie);
      await b2.req("GET", FACTORS);
      const out = await b2.req("POST", `${FACTORS}/totp/confirm`, { code: w.code(secret.toString("base64url")) });
      expect(out.statusCode).toBe(400);
      expect(out.body).toContain("no enrolment waiting");
      expect((await rec(h))?.totp ?? null).toBeNull();
    });

    it("a further binding needs the freshness window: a stale session is sent to step up and changes nothing", async () => {
      const { h, b } = await withTotp();
      expect((await b.req("POST", `${FACTORS}/totp/start`, {})).statusCode).toBe(200);
      w.clock.advance(10 * 60 + 1);
      const stale = await b.req("POST", `${FACTORS}/totp/start`, {});
      expect(stale.statusCode).toBe(303);
      expect(stale.headers["location"]).toBe(`/stepup?return_to=${encodeURIComponent(FACTORS)}`);
      expect((await rec(h))?.pendingTotp).not.toBeNull(); // the first start's, untouched by the refused second
    });

    it("replacing the active TOTP ends the account's other sessions and keeps this one; both the removal and the binding are audited", async () => {
      const { name, h, b, secret } = await withTotp();
      const other = w.browser();
      expect((await other.signin(name, PASSWORD, { code: w.code(secret, 1) })).statusCode).toBe(303); // the step before is used up by the first sign-in
      expect(await w.liveSessions(h)).toBe(2);
      const out = await bindWithPage(b);
      expect(out.done.statusCode).toBe(200);
      expect(codesOf(out.done.body)).toHaveLength(0); // not a first binding
      expect(await w.liveSessions(h)).toBe(1);
      expect((await other.req("GET", FACTORS)).statusCode).toBe(302);
      expect((await b.req("GET", FACTORS)).statusCode).toBe(200);
      const actions = (await pool().query("select action from audit_records where actor = $1 order by seq", [h])).rows.map((x) => x.action);
      expect(actions).toEqual(["factor.bind", "factor.remove"]);
      // The old secret no longer signs in; the new one does.
      expect((await w.browser().signin(name, PASSWORD, { code: w.code(secret) })).statusCode).toBe(401);
      // The code that confirmed the binding is used up (final review S7): the next step's code signs in.
      expect((await w.browser().signin(name, PASSWORD, { code: w.code(out.secret.toString("base64url")) })).statusCode).toBe(401);
      expect((await w.browser().signin(name, PASSWORD, { code: w.code(out.secret.toString("base64url"), 1) })).statusCode).toBe(303);
    });

    it("a new TOTP bound after the cap disabled the old one is not disabled, starts its counter and wait again, and takes the step of its confirming code as the last one (Cass PI7; final review S4, S7)", async () => {
      const { name, h } = await withTotp();
      await pool().query(
        "update account_guard set totp_disabled = true, totp_last_step = 12345, factor_failures = 100, factor_wait_until = $2, factor_cap_pending_at = $3 where subject = $1",
        [h, new Date(w.clock.now().getTime() + 3600_000), w.clock.now()],
      );
      const s = await w.sessions.createPageSession(h, { secondFactorAt: w.clock.now(), factorKind: "totp" });
      const b = w.browser();
      b.jar.set("__Host-witan_session", s.cookie);
      expect((await b.req("GET", FACTORS)).statusCode).toBe(200);
      const out = await bindWithPage(b);
      expect(out.done.statusCode).toBe(200);
      const g = await w.guardRow(h);
      expect(g?.["totp_disabled"]).toBe(false);
      // The new factor is not under the old one's counter or wait (S4).
      expect(g?.["factor_failures"]).toBe(0);
      expect(g?.["factor_wait_until"]).toBeNull();
      expect(g?.["factor_cap_pending_at"]).toBeNull();
      // The code that confirmed the binding is the last one accepted: the same code does not sign in (S7), the next step's does.
      expect(Number(g?.["totp_last_step"])).toBe(Math.floor(w.clock.now().getTime() / 1000 / 30));
      const secret = out.secret.toString("base64url");
      expect((await w.browser().signin(name, PASSWORD, { code: w.code(secret) })).statusCode).toBe(401);
      expect((await w.browser().signin(name, PASSWORD, { code: w.code(secret, 1) })).statusCode).toBe(303);
    });
  });

  describe("a passkey", () => {
    async function register(b: Browser, auth: SoftAuthenticator, name = "Laptop") {
      const opts = await b.json("/webauthn/options", { purpose: "register" });
      expect(opts.statusCode).toBe(200);
      const o = opts.json<{ challenge: string; user: { name: string }; excludeCredentials: unknown[] }>();
      return { o, res: await b.json("/webauthn/verify", { purpose: "register", response: auth.register(o.challenge), name }) };
    }

    it("registers through the options and verify routes, binds a first passkey with its recovery codes, and is listed by name", async () => {
      const { name, h, b } = await fresh();
      const auth = new SoftAuthenticator();
      const { o, res } = await register(b, auth, "Work laptop");
      expect(o.user.name).toBe(name);
      expect(res.statusCode).toBe(200);
      const body = res.json<{ ok: boolean; next: string; recoveryCodes?: string[] }>();
      expect(body.ok).toBe(true);
      expect(body.recoveryCodes).toHaveLength(10);
      const r = await rec(h);
      expect(r?.passkeys).toHaveLength(1);
      expect(r?.passkeys[0]?.name).toBe("Work laptop");
      expect(r?.passkeys[0]?.ref).toMatch(/^fac_[A-Za-z0-9_-]{22}$/);
      expect(r?.recoveryHashes).toHaveLength(10);
      const state = (await pool().query("select credential_ref from passkey_state where person_handle = $1", [h])).rows;
      expect(state.map((x) => x.credential_ref)).toEqual([r?.passkeys[0]?.ref]);
      expect((await b.req("GET", FACTORS)).body).toContain("Work laptop");
      expect((await w.browser().signin(name, PASSWORD)).statusCode).toBe(200); // the code page, with the passkey button
      const actions = (await pool().query("select action from audit_records where actor = $1 order by seq", [h])).rows.map((x) => x.action);
      expect(actions).toEqual(["factor.bind", "recovery_codes.issue"]);
      // The recovery codes are in the response that created them and nowhere else.
      const later = (await b.req("GET", FACTORS)).body + JSON.stringify((await pool().query("select * from audit_records")).rows) + w.logs.join("\n");
      for (const c of body.recoveryCodes ?? []) expect(later.includes(c)).toBe(false);
    });

    it("a challenge works once, only for the session and purpose it was made for, and a replay or another person's session binds nothing", async () => {
      const a = await fresh();
      const b = await fresh();
      const auth = new SoftAuthenticator();
      const opts = (await a.b.json("/webauthn/options", { purpose: "register" })).json<{ challenge: string }>();
      // Another person's session cannot use A's challenge.
      expect((await b.b.json("/webauthn/verify", { purpose: "register", response: auth.register(opts.challenge), name: "x" })).statusCode).not.toBe(200);
      expect((await rec(b.h))?.passkeys ?? []).toHaveLength(0);
      // A's own session, once.
      expect((await a.b.json("/webauthn/verify", { purpose: "register", response: auth.register(opts.challenge), name: "x" })).statusCode).toBe(200);
      const again = await a.b.json("/webauthn/verify", { purpose: "register", response: auth.register(opts.challenge), name: "y" });
      expect(again.statusCode).not.toBe(200);
      expect((await rec(a.h))?.passkeys).toHaveLength(1);
      // A response for a challenge never issued, and one with the wrong ceremony type, bind nothing.
      const c = await fresh();
      const issued = (await c.b.json("/webauthn/options", { purpose: "register" })).json<{ challenge: string }>();
      expect((await c.b.json("/webauthn/verify", { purpose: "register", response: auth.register("never-issued"), name: "x" })).statusCode).not.toBe(200);
      expect((await c.b.json("/webauthn/verify", { purpose: "register", response: new SoftAuthenticator().register(issued.challenge, { type: "webauthn.get" }), name: "x" })).statusCode).not.toBe(200);
      expect((await rec(c.h))?.passkeys ?? []).toHaveLength(0);
    });

    it("a request with no session, or with no anti-CSRF header, is refused; a first binding past 10 minutes gets no options", async () => {
      const anon = w.browser();
      await anon.req("GET", "/signin");
      expect((await anon.json("/webauthn/options", { purpose: "register" })).statusCode).not.toBe(200);
      const { b } = await fresh();
      expect((await b.json("/webauthn/options", { purpose: "register" }, { csrf: "wrong" })).statusCode).toBe(403);
      w.clock.advance(10 * 60 + 1);
      expect((await b.json("/webauthn/options", { purpose: "register" })).statusCode).toBe(409);
    });

    it("the same authenticator cannot be bound twice, and a session with no factor use since the first binding gets no options", async () => {
      const { h, b } = await fresh();
      const auth = new SoftAuthenticator();
      expect((await register(b, auth)).res.statusCode).toBe(200);
      // The account now has a factor, and this session has not used one: the freshness window is closed.
      expect((await b.json("/webauthn/options", { purpose: "register" })).statusCode).toBe(409);
      const s = await w.sessions.createPageSession(h, { secondFactorAt: w.clock.now(), factorKind: "passkey" });
      const f = w.browser();
      f.jar.set("__Host-witan_session", s.cookie);
      await f.req("GET", FACTORS);
      const { o, res } = await register(f, auth);
      expect(o.excludeCredentials).toHaveLength(1);
      expect(res.statusCode).toBe(409);
      expect(res.json<{ error: string }>().error).toBe("duplicate");
      expect((await rec(h))?.passkeys).toHaveLength(1);
      // A different authenticator binds, without a new recovery set.
      const other = await register(f, new SoftAuthenticator(), "Phone");
      expect(other.res.statusCode).toBe(200);
      expect(other.res.json<{ recoveryCodes?: string[] }>().recoveryCodes).toBeUndefined();
      expect((await rec(h))?.passkeys).toHaveLength(2);
    });
  });

  describe("removing a factor", () => {
    it("removes a passkey: its state row goes, it no longer signs in, other sessions end, and the holder is told", async () => {
      const { name, h } = await withTotp();
      const auth = new SoftAuthenticator();
      await w.bindPasskey(h, auth, "old key");
      const ref = (await rec(h))?.passkeys[0]?.ref ?? "";
      await pool().query("insert into passkey_state (credential_ref, person_handle, sign_count) values ($1, $2, 0) on conflict do nothing", [ref, h]);
      const s = await w.sessions.createPageSession(h, { secondFactorAt: w.clock.now(), factorKind: "totp" });
      const other = await w.sessions.createPageSession(h, { secondFactorAt: w.clock.now(), factorKind: "totp" });
      const b = w.browser();
      b.jar.set("__Host-witan_session", s.cookie);
      expect((await b.req("GET", FACTORS)).body).toContain("old key");
      const res = await b.req("POST", `${FACTORS}/${ref}/remove`, {});
      expect(res.statusCode).toBe(303);
      expect((await rec(h))?.passkeys).toHaveLength(0);
      expect((await pool().query("select count(*)::int as n from passkey_state where person_handle = $1", [h])).rows[0].n).toBe(0);
      expect(await w.sessions.getPageSession(other.cookie)).toBeNull();
      expect(await w.sessions.getPageSession(s.cookie)).not.toBeNull();
      expect((await pool().query("select count(*)::int as n from notices where person_handle = $1 and kind = 'factor_removed'", [h])).rows[0].n).toBe(1);
      const a = (await pool().query("select action, attrs from audit_records where actor = $1 order by seq", [h])).rows;
      expect(a.map((x) => x.action)).toEqual(["factor.remove"]);
      expect(a[0].attrs).toEqual({ kind: "passkey" });
      // The removed passkey does not sign in.
      const t = w.browser();
      expect((await t.signin(name, PASSWORD)).statusCode).toBe(200);
      const o = (await t.json("/webauthn/options", { purpose: "signin" })).json<{ challenge: string }>();
      expect((await t.json("/webauthn/verify", { purpose: "signin", response: auth.assert(o.challenge) })).statusCode).not.toBe(200);
    });

    it("an unknown or malformed reference is a 404 and changes nothing; removal needs a fresh session", async () => {
      const { h, b } = await withTotp();
      expect((await b.req("POST", `${FACTORS}/${"fac_" + "A".repeat(22)}/remove`, {})).statusCode).toBe(404);
      expect((await b.req("POST", `${FACTORS}/${encodeURIComponent("x y")}/remove`, {})).statusCode).toBe(404);
      w.clock.advance(10 * 60 + 1);
      const stale = await b.req("POST", `${FACTORS}/totp/remove`, {});
      expect(stale.statusCode).toBe(303);
      expect(stale.headers["location"]).toContain("/stepup");
      expect((await rec(h))?.totp).not.toBeNull();
    });

    it("removing the last factor after a short password needs a new password of at least 15 characters; the old one stops working (Kai PI13)", async () => {
      const name = uniq("sh");
      const h = await w.mkUser(name);
      await setTestPassword(w.store, h, "short-pw");
      const secret = await w.bindTotp(h);
      const b = w.browser();
      expect((await b.signin(name, "short-pw", { code: w.code(secret) })).statusCode).toBe(303);
      const page = await b.req("GET", `${FACTORS}/totp/remove`);
      expect((await rec(h))?.passwordLong).toBe(false);
      expect(page.body).toContain("New password, at least 15 characters");
      expect(page.body).toContain("Current password");
      expect(page.body).toContain("New password again");
      expect(page.body).toContain("This is your last second factor");
      const noPassword = await b.req("POST", `${FACTORS}/totp/remove`, {});
      expect(noPassword.statusCode).toBe(400);
      expect(noPassword.body).toContain("new password of at least 15");
      expect((await b.req("POST", `${FACTORS}/totp/remove`, { current_password: "short-pw", new_password: "too short", new_password_again: "too short" })).statusCode).toBe(400);
      expect((await rec(h))?.totp).not.toBeNull();
      const done = await b.req("POST", `${FACTORS}/totp/remove`, { current_password: "short-pw", new_password: "a brand new long passphrase", new_password_again: "a brand new long passphrase" });
      expect(done.statusCode).toBe(303);
      expect((await rec(h))?.totp ?? null).toBeNull();
      expect((await w.browser().signin(name, "short-pw")).statusCode).toBe(401);
      expect((await w.browser().signin(name, "a brand new long passphrase")).statusCode).toBe(303);
    });

    it("the last factor goes without a new password when the sign-in password was long enough", async () => {
      const { h, b } = await withTotp();
      expect((await rec(h))?.passwordLong).toBe(true);
      expect((await b.req("POST", `${FACTORS}/totp/remove`, {})).statusCode).toBe(303);
      expect((await rec(h))?.totp ?? null).toBeNull();
    });

    it("20 times, a removal racing the start of another binding leaves a removed passkey dead (TC-CRYPT-033 d)", async () => {
      for (let i = 0; i < 20; i++) {
        const h = await w.mkUser(uniq("race"));
        await w.bindPasskey(h, new SoftAuthenticator(), "k");
        const ref = (await rec(h))?.passkeys[0]?.ref ?? "";
        const s = await w.sessions.createPageSession(h, { secondFactorAt: w.clock.now(), factorKind: "totp" });
        const session = (await w.sessions.getPageSession(s.cookie)) as PageSession;
        await Promise.all([removeFactor(deps(), session, { factor: ref }), startTotp(deps(), session), startTotp(deps(), session)]);
        const r = await rec(h);
        expect(r?.passkeys.map((p) => p.ref), `round ${i}`).toEqual([]);
      }
    });
  });

  describe("recovery codes", () => {
    it("a new set needs a bound factor and a fresh session, ends the earlier set at once, and is shown once", async () => {
      const { h, b } = await withTotp();
      const before = (await rec(h))?.recoveryHashes ?? [];
      const res = await b.req("POST", "/account/recovery-codes", {});
      expect(res.statusCode).toBe(200);
      expect(res.headers["cache-control"]).toBe("no-store");
      const codes = codesOf(res.body);
      expect(codes).toHaveLength(10);
      expectUnlinkedMark(res.body);
      const after = (await rec(h))?.recoveryHashes ?? [];
      expect(after).toHaveLength(10);
      expect(after.some((x) => before.includes(x))).toBe(false);
      expect((await pool().query("select count(*)::int as n from notices where person_handle = $1 and kind = 'recovery_codes_reissued'", [h])).rows[0].n).toBe(1);
      const a = (await pool().query("select action, attrs from audit_records where actor = $1 order by seq desc limit 1", [h])).rows[0];
      expect(a.action).toBe("recovery_codes.issue");
      expect(a.attrs).toEqual({ cause: "requested" });
      expect((await b.req("GET", FACTORS)).body).not.toContain(codes[0]);
      expect(JSON.stringify((await pool().query("select * from audit_records")).rows)).not.toContain(codes[0]);
      // Stale: sent to step up, nothing changes.
      w.clock.advance(10 * 60 + 1);
      expect((await b.req("POST", "/account/recovery-codes", {})).statusCode).toBe(303);
      expect((await rec(h))?.recoveryHashes).toEqual(after);
    });

    it("an account with no factor gets no codes", async () => {
      const { h, b } = await fresh();
      const res = await b.req("POST", "/account/recovery-codes", {});
      expect(res.statusCode).toBe(400);
      expect(res.body).toContain("need a second factor");
      expect((await rec(h))?.recoveryHashes ?? []).toHaveLength(0);
    });
  });

  describe("who is told and who is prompted", () => {
    it("the first factor of an admin is announced to every admin; a plain member's is not", async () => {
      const boss = await w.mkUser(uniq("boss"), { admin: true });
      const adm = await fresh({ admin: true });
      await bindWithPage(adm.b);
      const toBoss = (await pool().query("select count(*)::int as n from notices where person_handle = $1 and subject_handle = $2 and kind = 'first_factor_privileged'", [boss, adm.h])).rows[0].n;
      expect(toBoss).toBe(1);
      const member = await fresh();
      await bindWithPage(member.b);
      expect((await pool().query("select count(*)::int as n from notices where subject_handle = $1 and kind = 'first_factor_privileged'", [member.h])).rows[0].n).toBe(0);
    });

    it("an admin with no active factor is asked to add one at every sign-in, and may skip; a member is not asked", async () => {
      const name = uniq("ask");
      await w.mkUser(name, { admin: true });
      for (let i = 0; i < 2; i++) {
        const res = await w.browser().signin(name, PASSWORD, { return_to: "/approvals" });
        expect(res.statusCode).toBe(303);
        expect(res.headers["location"]).toBe(`${FACTORS}?prompt=1&return_to=${encodeURIComponent("/approvals")}`);
      }
      const b = w.browser();
      await b.signin(name, PASSWORD, { return_to: "/approvals" });
      const page = await b.req("GET", `${FACTORS}?prompt=1&return_to=${encodeURIComponent("/approvals")}`);
      expect(page.body).toContain("has no second factor yet");
      expect(page.body).toContain('href="/approvals"');
      const member = uniq("mem");
      await w.mkUser(member);
      expect((await w.browser().signin(member, PASSWORD)).headers["location"]).toBe("/");
    });
  });

  describe("one action, one transaction", () => {
    it("a fault between the record change and the audit append leaves neither: no new factor, no notice, no record, no used code (BP-27 gate)", async () => {
      const { h, b } = await fresh();
      const session = await sessionRow(b);
      const started = await startTotp(deps(), session);
      expect(started.kind).toBe("ok");
      const secret = started.kind === "ok" ? started.value.secret : "";
      let calls = 0;
      const faulty = deps({
        audit: {
          beginFloor: (...a) => w.audit.audit.beginFloor(...a),
          afterCommit: (...a) => w.audit.audit.afterCommit(...a),
          append: () => {
            calls++;
            return Promise.reject(new Error("injected fault at the audit append"));
          },
        },
      });
      const auditBefore = (await pool().query("select count(*)::int as n from audit_records")).rows[0].n;
      await expect(confirmTotp(faulty, session, w.code(secret))).rejects.toThrow("injected fault");
      expect(calls).toBe(1);
      const r = await rec(h);
      expect(r?.totp ?? null).toBeNull();
      expect(r?.pendingTotp?.secret).toBe(secret);
      expect(r?.recoveryHashes).toEqual([]);
      expect((await pool().query("select count(*)::int as n from notices where subject_handle = $1", [h])).rows[0].n).toBe(0);
      expect((await pool().query("select count(*)::int as n from audit_records")).rows[0].n).toBe(auditBefore);
      // The same code, with a working audit path, then binds: the fault used nothing up.
      const ok = await confirmTotp(deps(), session, w.code(secret));
      expect(ok.kind).toBe("ok");
      expect((await rec(h))?.totp?.secret).toBe(secret);
    });

    it("a session revoked between the page and the action is refused under the lock, and the record is untouched", async () => {
      const { h, b } = await fresh();
      const session = await sessionRow(b);
      await w.sessions.revokeSessionsFor(h);
      const out = await startTotp(deps(), session);
      expect(out).toEqual({ kind: "refused", why: "session_gone" });
      expect((await rec(h))?.pendingTotp ?? null).toBeNull();
    });
  });
});
