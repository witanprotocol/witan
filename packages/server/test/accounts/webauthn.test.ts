// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { execFileSync } from "node:child_process";
import { settleAllAlerts } from "../../src/alerts/raise.js";
import { randomUUID } from "node:crypto";
import { copyFileSync, cpSync, mkdirSync, readFileSync, rmSync, symlinkSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { runInNewContext } from "node:vm";
import Fastify from "fastify";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { ensureUserId, registrationOptions, relyingParty, sweepChallenges, verifyRegistration } from "../../src/accounts/webauthn.js";
import { SESSION_COOKIE, SESSION_LIFETIME_MS } from "../../src/auth/sessions.js";
import { SoftAuthenticator } from "../helpers/authenticator.js";
import { BASE_THROTTLE, NO_WAIT, PASSWORD, startFactorWorld, type Browser, type FactorWorld } from "../helpers/factors.js";
import { assetUrl } from "../../src/web/assets.js";

const uniq = (p: string): string => `${p}-${randomUUID().slice(0, 8)}`;
type Opts = { challenge: string; allowCredentials?: { id: string }[]; userVerification: string; rpId: string };

// Passkeys as a second factor (BP-26 Task 7; REQ-SEC-074, REQ-SEC-075 item 3, TC-AUTH-040, TC-AUTH-039 e).
describe("passkeys", () => {
  let w: FactorWorld;
  beforeAll(async () => {
    w = await startFactorWorld();
    await w.boot({ throttle: NO_WAIT });
  });
  afterAll(async () => {
    await w.stop();
  });

  const rp = () => relyingParty(w.k.db.cfg.publicBaseUrl);
  const sessionCount = async (handle: string) =>
    Number((await w.k.db.pool.query<{ n: string }>("select count(*) as n from page_sessions s join persons p on p.id = s.person_id where p.person_handle = $1", [handle])).rows[0]?.n);

  /** An account with one passkey, at the code page after its right password. */
  async function atCodePage(prefix: string, auth = new SoftAuthenticator(), address?: string) {
    const name = uniq(prefix);
    const h = await w.mkUser(name);
    await w.bindPasskey(h, auth);
    const b = w.browser(address);
    const page = await b.signin(name, PASSWORD);
    expect(page.statusCode).toBe(200);
    return { name, h, auth, b };
  }
  /** An account with a passkey and a TOTP factor, signed in with the code; a live session at the step-up page. */
  async function signedIn(prefix: string, auth = new SoftAuthenticator()) {
    const name = uniq(prefix);
    const h = await w.mkUser(name);
    await w.bindPasskey(h, auth);
    const secret = await w.bindTotp(h);
    const b = w.browser();
    expect((await b.signin(name, PASSWORD, { code: w.code(secret) })).statusCode).toBe(303);
    w.clock.advance(11 * 60); // out of the sign-in window
    await b.req("GET", "/stepup");
    return { name, h, auth, b, secret };
  }
  const options = async (b: Browser, purpose: "signin" | "stepup"): Promise<Opts> => {
    const r = await b.json("/webauthn/options", { purpose });
    expect(r.statusCode).toBe(200);
    return r.json<Opts>();
  };
  const verify = (b: Browser, purpose: "signin" | "stepup", response: unknown) => b.json("/webauthn/verify", { purpose, response, return_to: "/after" });
  const windowAt = async (h: string) =>
    (await w.k.db.pool.query("select s.second_factor_at from page_sessions s join persons p on p.id = s.person_id where p.person_handle = $1 order by s.created_at desc limit 1", [h])).rows[0]?.second_factor_at as Date | null;

  it("the control: a right assertion after the right password signs in, binds the session to the passkey and starts the window", async () => {
    const { h, auth, b } = await atCodePage("control");
    const o = await options(b, "signin");
    expect(o.userVerification).toBe("required");
    expect(o.rpId).toBe("localhost");
    expect(o.challenge.length).toBeGreaterThanOrEqual(43); // 256 bits
    expect(o.allowCredentials?.map((c) => c.id)).toEqual([auth.id]);
    // The stored form of the challenge is its hash.
    const rows = await w.k.db.pool.query<{ challenge_hash: string }>("select challenge_hash from webauthn_challenges");
    expect(rows.rows.some((r) => r.challenge_hash === o.challenge)).toBe(false);
    const res = await verify(b, "signin", auth.assert(o.challenge, { counter: 0 }));
    expect(res.statusCode).toBe(200);
    expect(res.json()).toEqual({ ok: true, next: "/" });
    expect(b.session()).toBeDefined();
    expect(b.jar.has("__Host-witan_attempt")).toBe(false);
    const row = (await w.k.db.pool.query("select s.factor_kind, s.second_factor_at from page_sessions s join persons p on p.id = s.person_id where p.person_handle = $1", [h])).rows[0];
    expect(row.factor_kind).toBe("passkey");
    expect(new Date(row.second_factor_at).getTime()).toBe(w.clock.now().getTime());
    const home = (await b.req("GET", "/")).body;
    expect(home).toContain("You are signed in");
    expect(home).toContain("<title>Home - Witan</title>");
  });

  it("the sign-in pages (the form, slice 2d, and the code step) and the step-up page load the one script; the other pages do not", async () => {
    const { b } = await atCodePage("script");
    const code = await b.signin(uniq("x"), "y").catch(() => null);
    void code;
    const page = await w.browser().signin((await atCodePage("script2")).name, PASSWORD);
    expect(page.body).toContain(`<script src="${assetUrl("webauthn.js")}" defer></script>`);
    expect(page.body).toContain('data-passkey="signin"');
    expect((page.body.match(/<script/g) ?? []).length).toBe(1);
    expect(page.headers["content-security-policy"]).toContain("script-src 'self'");
    const { b: s } = await signedIn("script3");
    const step = await s.req("GET", "/stepup");
    expect(step.body).toContain(`<script src="${assetUrl("webauthn.js")}" defer></script>`);
    // Final review U1: a script in <head> runs before the body exists and finds no button. Every script tag of every page is deferred.
    for (const res of [page, step]) for (const tag of res.body.match(/<script[^>]*>/g) ?? []) expect(tag).toMatch(/\sdefer[\s>]/);
    for (const path of ["/", "/notices"]) expect((await s.req("GET", path)).body, path).not.toContain("<script");
    // Slice 2d: the sign-in form offers passkey sign-in, so it loads the same one script.
    const form = await w.browser().req("GET", "/signin");
    expect((form.body.match(/<script[^>]*>/g) ?? [])).toEqual([`<script src="${assetUrl("webauthn.js")}" defer>`]);
    const js = await w.browser().req("GET", "/assets/webauthn.js");
    expect(js.statusCode).toBe(200);
    expect(js.headers["content-type"]).toBe("text/javascript; charset=utf-8");
  });

  it("the page script uses no innerHTML, insertAdjacentHTML, eval, Function or document.write, and no import (Kai PN10)", () => {
    const src = readFileSync(new URL("../../src/web/assets/webauthn.js", import.meta.url), "utf8");
    for (const bad of [/innerHTML/, /outerHTML/, /insertAdjacentHTML/, /\beval\s*\(/, /\bnew\s+Function\b/, /\bFunction\s*\(/, /document\.write/, /\bimport\b/, /setTimeout\s*\(\s*["'`]/]) expect(src).not.toMatch(bad);
    expect(src).toContain("textContent");
  });

  /**
   * Runs the page script as served in a stub page: one button of `purpose`, the code field when `code`, the options and verify answers given (a number is
   * a status with an empty body, "network" a failed fetch) and a passkey prompt that is cancelled or answered. Returns what the person reads.
   */
  async function scriptSays(js: string, purpose: "passkey" | "signin" | "stepup", code: boolean, steps: { options: number | "network" | { status: number; next: string }; prompt?: "cancel" | "ok"; verify?: number | "network" | { status: number; next: string } }) {
    const el = () => ({ textContent: "", hidden: true, attrs: new Map<string, string>() });
    const nodes: Record<string, ReturnType<typeof el>> = { "passkey-status": el(), "passkey-wait": el(), "passkey-help": el(), "passkey-or": el() };
    let click: (() => Promise<void>) | undefined;
    const waited: string[] = [];
    const button = {
      hidden: true,
      getAttribute: (n: string) => (n === "data-passkey" ? purpose : null),
      setAttribute: () => undefined,
      removeAttribute: () => undefined,
      addEventListener: (_: string, fn: () => Promise<void>) => void (click = fn),
    };
    const inputs: Record<string, { value: string } | null> = { csrf: { value: "t" }, return_to: { value: "/back" }, code: code ? { value: "" } : null };
    const posted: Array<[string, unknown]> = [];
    let assigned: string | undefined;
    const answer = (a: number | "network" | { status: number; next: string }, body: unknown) =>
      a === "network" ? Promise.reject(new Error("offline")) : typeof a === "number" ? Promise.resolve({ ok: a === 200, status: a, json: async () => body }) : Promise.resolve({ ok: false, status: a.status, json: async () => ({ error: "failed", next: a.next }) });
    const credential = { id: "AQ", rawId: new Uint8Array([1]).buffer, type: "public-key", getClientExtensionResults: () => ({}), response: { clientDataJSON: new Uint8Array([1]).buffer, authenticatorData: new Uint8Array([1]).buffer, signature: new Uint8Array([1]).buffer, userHandle: null } };
    runInNewContext(js, {
      document: {
        querySelector: (q: string) => (q === "[data-passkey]" ? button : (inputs[/name="(\w+)"/.exec(q)?.[1] ?? ""] ?? null)),
        getElementById: (id: string) => {
          const n = nodes[id];
          if (n && id === "passkey-wait") return new Proxy(n, { set: (t, k, v) => (k === "textContent" && v && waited.push(String(v)), Reflect.set(t, k, v)) });
          return n ?? null;
        },
      },
      window: { PublicKeyCredential: {}, location: { assign: (u: string) => void (assigned = u) } },
      navigator: { credentials: { get: () => (steps.prompt === "ok" ? Promise.resolve(credential) : Promise.reject(new Error("NotAllowedError"))) } },
      fetch: (path: string, init: { body: string }) => (posted.push([path, JSON.parse(init.body)]), path === "/webauthn/options" ? answer(steps.options, { challenge: "AQ", rpId: "localhost", timeout: 1, userVerification: "required" }) : answer(steps.verify ?? 200, steps.verify === undefined || steps.verify === 200 ? { ok: true, next: "/after" } : { error: "failed" })),
      atob: (b: string) => Buffer.from(b, "base64").toString("binary"),
      btoa: (b: string) => Buffer.from(b, "binary").toString("base64"),
    });
    await click?.();
    return { line: nodes["passkey-status"]?.textContent ?? "", waited, assigned, posted, shown: [button.hidden, nodes["passkey-help"]?.hidden, nodes["passkey-or"]?.hidden] };
  }

  /**
   * The page script as the release build serves it (Remy N-R3, Rex 5): the package's own `build` script, run verbatim on a scratch copy of the package (so the
   * worktree's `dist` is not touched), then the compiled `registerAssets` answering `GET /assets/webauthn.js`.
   */
  async function builtScript(): Promise<string> {
    const pkgDir = fileURLToPath(new URL("../..", import.meta.url));
    const scratch = join(pkgDir, "node_modules", ".cache", `asset-build-${String(process.pid)}`);
    const copy = join(scratch, "packages", "server");
    rmSync(scratch, { recursive: true, force: true });
    try {
      mkdirSync(copy, { recursive: true });
      copyFileSync(join(pkgDir, "..", "..", "tsconfig.base.json"), join(scratch, "tsconfig.base.json"));
      for (const f of ["package.json", "tsconfig.build.json", "tsconfig.seam.json"]) copyFileSync(join(pkgDir, f), join(copy, f));
      cpSync(join(pkgDir, "src"), join(copy, "src"), { recursive: true });
      symlinkSync(join(pkgDir, "node_modules"), join(copy, "node_modules"), "dir");
      const pkg = JSON.parse(readFileSync(join(pkgDir, "package.json"), "utf8")) as { scripts: { build: string } };
      const bin = join(pkgDir, "..", "..", "node_modules", ".bin");
      const env: NodeJS.ProcessEnv = { ...process.env, PATH: `${bin}:${process.env["PATH"] ?? ""}` };
      delete env["WITAN_TEST_SEAM"];
      execFileSync("sh", ["-c", pkg.scripts.build], { cwd: copy, env, stdio: "pipe" });
      const built = (await import(pathToFileURL(join(copy, "dist", "web", "assets.js")).href)) as { registerAssets: (app: ReturnType<typeof Fastify>) => void };
      const app = Fastify();
      built.registerAssets(app);
      const res = await app.inject({ method: "GET", url: "/assets/webauthn.js" });
      await app.close();
      expect(res.statusCode).toBe(200);
      return res.body;
    } finally {
      rmSync(scratch, { recursive: true, force: true });
    }
  }

  it("the page script as the release build serves it says the line of its page for every state: the sign-in page, the code page and step-up with and without the code field (slice 2d, Uma B2, U1, U2, U5)", { timeout: 180_000 }, async () => {
    const js = await builtScript();
    // Uma's table (ux.md U2) and the I-R2 lines (U1), verbatim. `refused` is a verify answered 401 with no `next`.
    const TABLE: Record<string, Record<"cancelled" | "start" | "refused" | "unavailable" | "wait", string | null>> = {
      passkey: {
        cancelled: "No passkey was used. Try again, or sign in with your username and password.",
        start: "Passkey sign-in could not start. Try again, or sign in with your username and password.",
        refused: null,
        unavailable: "Sign-in is unavailable. Try again in a few minutes.",
        wait: "Too many sign-in attempts. Try again in a few seconds.",
      },
      signin: {
        cancelled: "No passkey was used. Try again, or enter a code from your authenticator app or a recovery code.",
        start: "Your passkey could not be checked. Try again, or enter a code from your authenticator app or a recovery code.",
        refused: null,
        unavailable: "Sign-in is unavailable. Try again in a few minutes.",
        wait: "Too many sign-in attempts. Try again in a few seconds.",
      },
      "stepup+code": {
        cancelled: "No passkey was used. Try again, or enter the code from your authenticator app.",
        start: "Your passkey could not be checked. Try again, or enter the code from your authenticator app.",
        refused: "That passkey could not confirm it is you. Try again, choose another passkey that you added to your Witan account, or enter the code from your authenticator app.",
        unavailable: "Witan cannot check your passkey right now. Try again in a few minutes.",
        wait: "Too many attempts. Try again in a few seconds.",
      },
      stepup: {
        cancelled: "No passkey was used. Try again.",
        start: "Your passkey could not be checked. Try again.",
        refused: "That passkey could not confirm it is you. Try again, or choose another passkey that you added to your Witan account.",
        unavailable: "Witan cannot check your passkey right now. Try again in a few minutes.",
        wait: "Too many attempts. Try again in a few seconds.",
      },
    };
    for (const [page, lines] of Object.entries(TABLE)) {
      const purpose = page.startsWith("stepup") ? "stepup" : (page as "passkey" | "signin");
      const code = page !== "passkey" && page !== "stepup";
      const run = (steps: Parameters<typeof scriptSays>[3]) => scriptSays(js, purpose, code, steps);
      const states: Array<[keyof typeof lines, Parameters<typeof scriptSays>[3]]> = [
        ["cancelled", { options: 200, prompt: "cancel" }],
        ["start", { options: 403 }],
        ["start", { options: 400 }],
        ["start", { options: "network" }],
        ["start", { options: 200, prompt: "ok", verify: "network" }],
        ["start", { options: 200, prompt: "ok", verify: 400 }],
        ["refused", { options: 200, prompt: "ok", verify: 401 }],
        ["unavailable", { options: 503 }],
        ["unavailable", { options: 200, prompt: "ok", verify: 503 }],
        ["wait", { options: 429 }],
        ["wait", { options: 200, prompt: "ok", verify: 429 }],
      ];
      for (const [state, steps] of states) {
        const expected = lines[state];
        if (expected === null) continue;
        const said = await run(steps);
        expect(said.line, `${page} ${state} ${JSON.stringify(steps)}`).toBe(expected);
        expect(js).toContain(expected);
        // Only the sign-in page, which has the password form, sends the person to their username and password (U2).
        if (purpose !== "passkey") expect(said.line.toLowerCase(), `${page} ${state}`).not.toContain("username and password");
      }
      // A refusal that names a next page goes there, whatever the page: at verify, and at options (a step-up whose session ended, Uma U4).
      expect((await run({ options: 200, prompt: "ok", verify: { status: 401, next: "/signin/refused" } })).assigned).toBe("/signin/refused");
      const sent = await run({ options: { status: 401, next: "/signin?return_to=%2Fback" } });
      expect([sent.assigned, sent.line]).toEqual(["/signin?return_to=%2Fback", ""]);
      // The step-up's options carry its return address, as its verify does.
      expect(sent.posted[0]).toEqual(["/webauthn/options", purpose === "signin" ? { purpose } : { purpose, return_to: "/back" }]);
      // The waiting line goes to its own polite region, never the alert (U5); the button, its help line and the "or" line show only with the script (U3).
      const ok = await run({ options: 200, prompt: "ok", verify: 200 });
      expect(ok.waited).toEqual(["Waiting for your passkey…"]);
      expect([ok.line, ok.assigned]).toEqual(["", "/after"]);
      expect(ok.shown).toEqual([false, false, false]);
    }
    expect(js).toContain('setAttribute("aria-disabled", "true")');
    expect(js).not.toMatch(/innerHTML|\.disabled\s*=/);
  });

  // Every refusal gives the one answer and binds nothing.
  const REFUSALS: [string, (a: SoftAuthenticator, challenge: string) => ReturnType<SoftAuthenticator["assert"]>][] = [
    ["user verification clear", (a, c) => a.assert(c, { flags: { uv: false } })],
    ["another port", (a, c) => a.assert(c, { origin: "http://localhost:3001" })],
    ["another host", (a, c) => a.assert(c, { origin: "http://evil.example:3000" })],
    ["another scheme", (a, c) => a.assert(c, { origin: "https://localhost:3000" })],
    ["another rpId hash", (a, c) => a.assert(c, { rpId: "evil.example" })],
    ["a create ceremony's type", (a, c) => a.assert(c, { type: "webauthn.create" })],
    ["a bad signature", (a, c) => a.assert(c, { badSignature: true })],
    ["the wrong challenge", (a) => a.assert("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")],
  ];
  /** The page with the anti-CSRF token taken out: two pages are the same page when only the token differs. */
  const noToken = (html: string): string => html.replace(/(name="csrf" value=")[^"]*"/g, '$1"');
  it.each(REFUSALS)("sign-in refused with %s: the attempt ends, and the page shown next is the page of a wrong password (REQ-SEC-074 item 5)", async (_name, make) => {
    const { name, h, auth, b } = await atCodePage("refuse");
    const o = await options(b, "signin");
    const res = await verify(b, "signin", make(auth, o.challenge));
    expect(res.statusCode).toBe(401);
    expect(res.json()).toEqual({ error: "failed", next: "/signin/refused" });
    expect(b.session()).toBeUndefined();
    expect(await sessionCount(h)).toBe(0);
    // The page the script goes to equals the page a wrong password shows, status included.
    const next = await b.req("GET", "/signin/refused");
    const wrong = await w.browser().signin(name, "not-the-password");
    expect(next.statusCode).toBe(wrong.statusCode);
    expect(noToken(next.body)).toBe(noToken(wrong.body));
    // And the cookies it sets: the same as a wrong password's, no more (the attempt cookie was cleared by the refusal itself, not again here).
    expect(next.cookies.map((c) => c.name)).toEqual(wrong.cookies.map((c) => c.name));
    expect({ ...next.headers, "set-cookie": 0, date: 0, "content-length": 0 }).toEqual({ ...wrong.headers, "set-cookie": 0, date: 0, "content-length": 0 });
    // The attempt is over: a right assertion after it is refused the same way, and the code page is not reachable again without the password.
    const again = await b.json("/webauthn/options", { purpose: "signin" });
    expect(again.statusCode).toBe(401);
  });

  it("every cause of a refused sign-in passkey gives one answer: an unknown credential, another account's credential and a disabled account's valid assertion", async () => {
    const { name, h, auth, b } = await atCodePage("same");
    const other = await atCodePage("other");
    const stranger = new SoftAuthenticator();
    const answers: unknown[] = [];
    {
      const o = await options(b, "signin");
      const r = await verify(b, "signin", stranger.assert(o.challenge)); // unknown credential
      answers.push([r.statusCode, r.json()]);
    }
    {
      const c = await atCodePage("same2");
      const o = await options(c.b, "signin");
      const r = await verify(c.b, "signin", other.auth.assert(o.challenge)); // another account's credential
      answers.push([r.statusCode, r.json()]);
    }
    {
      const d = await atCodePage("same3");
      const o = await options(d.b, "signin");
      await w.k.db.pool.query("update users set status = 'disabled' where person_id = (select id from persons where person_handle = $1)", [d.h]);
      const r = await verify(d.b, "signin", d.auth.assert(o.challenge, { counter: 0 })); // a disabled account's valid assertion
      answers.push([r.statusCode, r.json()]);
    }
    for (const a of answers) expect(a).toEqual([401, { error: "failed", next: "/signin/refused" }]);
    void name; void h; void auth;
  });

  it("the refused page keeps the return address of the attempt, and an unsafe one is dropped", async () => {
    const good = (await w.browser().req("GET", "/signin/refused?return_to=/approvals")).body;
    expect(good).toContain('value="/approvals"');
    const bad = (await w.browser().req("GET", "/signin/refused?return_to=https://evil.example/")).body;
    expect(bad).not.toContain("evil.example");
  });

  it.each(REFUSALS)("step-up refused with %s: no window starts", async (_name, make) => {
    const { h, auth, b } = await signedIn("refusestep");
    const before = await windowAt(h);
    const o = await options(b, "stepup");
    const res = await verify(b, "stepup", make(auth, o.challenge));
    expect(res.statusCode).toBe(401);
    expect(res.json()).toEqual({ error: "failed" });
    expect(await windowAt(h)).toEqual(before);
  });

  // TC-AUTH-057 (d) through the passkey: the same allow-list and draft key as the TOTP step-up (#277 item 1, REQ-ADM-005).
  it.each([
    ["https://evil.example/admin", undefined, "/"],
    ["//evil.example/admin", undefined, "/"],
    ["/\\evil.example", undefined, "/"],
    ["/%2F%2Fevil.example", undefined, "/"],
    ["javascript:alert(1)", undefined, "/"],
    ["/administrator", undefined, "/"],
    ["/admin/agents/r1", "0123456789abcdefghjkmnpqrs", "/admin/agents/r1?stepped=1&draft=0123456789abcdefghjkmnpqrs"],
    ["/account/factors", undefined, "/account/factors?stepped=1"],
  ])("a passkey step-up with return_to %s returns to %s", async (returnTo, draft, next) => {
    const { auth, b } = await signedIn("passret");
    const o = await options(b, "stepup");
    const res = await b.json("/webauthn/verify", { purpose: "stepup", response: auth.assert(o.challenge), return_to: returnTo, ...(draft ? { draft } : {}) });
    expect(res.statusCode).toBe(200);
    expect(res.json()).toEqual({ ok: true, next });
  });

  it("a used challenge is refused the second time, even with a correct assertion", async () => {
    const { auth, b } = await signedIn("used");
    const o = await options(b, "stepup");
    const good = auth.assert(o.challenge);
    expect((await verify(b, "stepup", good)).statusCode).toBe(200);
    w.clock.advance(11 * 60);
    expect((await verify(b, "stepup", auth.assert(o.challenge))).statusCode).toBe(401);
  });

  it("an expired challenge is refused (the clock moved past five minutes)", async () => {
    const { h, auth, b } = await signedIn("expired");
    const before = await windowAt(h);
    const o = await options(b, "stepup");
    w.clock.advance(5 * 60 + 1);
    expect((await verify(b, "stepup", auth.assert(o.challenge))).statusCode).toBe(401);
    expect(await windowAt(h)).toEqual(before);
  });

  it("a challenge of another session, and a sign-in challenge at step-up and the reverse, are refused", async () => {
    const a = await signedIn("owner-a");
    const c = await signedIn("owner-c");
    const oa = await options(a.b, "stepup");
    // Account A's challenge presented in account C's session (C's own passkey signs it).
    expect((await verify(c.b, "stepup", c.auth.assert(oa.challenge))).statusCode).toBe(401);
    // A sign-in challenge presented at step-up, and a step-up challenge presented at sign-in.
    const si = await atCodePage("purpose");
    const osi = await options(si.b, "signin");
    const step = await signedIn("purpose2");
    expect((await verify(step.b, "stepup", step.auth.assert(osi.challenge))).statusCode).toBe(401);
    const ostep = await options(step.b, "stepup");
    expect((await verify(si.b, "signin", si.auth.assert(ostep.challenge, { counter: 0 }))).statusCode).toBe(401);
    expect(await sessionCount(si.h)).toBe(0);
  });

  it("after carol's right password, frank's valid assertion is refused whatever the options said; carol's options list only her credential (SF1, Kai PI5)", async () => {
    const carol = await atCodePage("carol");
    const frank = await atCodePage("frank");
    const oc = await options(carol.b, "signin");
    const of = await options(frank.b, "signin");
    expect(oc.allowCredentials?.map((c) => c.id)).toEqual([carol.auth.id]);
    expect(JSON.stringify(oc)).not.toContain(frank.auth.id);
    // Not honoured: frank's key signs carol's challenge.
    const r1 = await verify(carol.b, "signin", frank.auth.assert(oc.challenge, { counter: 0 }));
    expect([r1.statusCode, r1.json()]).toEqual([401, { error: "failed", next: "/signin/refused" }]);
    // Frank's own challenge, frank's key, in carol's attempt (which the refusal above ended: the same answer).
    // (the refusal above ended carol's attempt)
    const r2 = await verify(carol.b, "signin", frank.auth.assert(of.challenge, { counter: 0 }));
    expect(r2.statusCode).toBe(401);
    expect(await sessionCount(carol.h)).toBe(0);
    expect(await sessionCount(frank.h)).toBe(0);
    // Frank's passkey did not sign carol in, and carol's own still works after her password again.
    expect((await carol.b.signin(carol.name, PASSWORD)).statusCode).toBe(200);
    expect((await verify(carol.b, "signin", carol.auth.assert((await options(carol.b, "signin")).challenge, { counter: 0 }))).statusCode).toBe(200);
  });

  it("a removed credential is refused at sign-in and at step-up", async () => {
    const t = await atCodePage("removed");
    const o = await options(t.b, "signin");
    await w.store.changeRecord(t.h, (r) => void (r.passkeys = []));
    expect((await verify(t.b, "signin", t.auth.assert(o.challenge, { counter: 0 }))).statusCode).toBe(401);
    expect(await sessionCount(t.h)).toBe(0);
    const s = await signedIn("removed2");
    const os = await options(s.b, "stepup");
    await w.store.changeRecord(s.h, (r) => void (r.passkeys = []));
    const before = await windowAt(s.h);
    expect((await verify(s.b, "stepup", s.auth.assert(os.challenge))).statusCode).toBe(401);
    expect(await windowAt(s.h)).toEqual(before);
  });

  it("a passkey removed through the removal page no longer steps up, though its challenge was issued before; the one left still does (TC-CRYPT-033 e)", async () => {
    const name = uniq("removed-page");
    const h = await w.mkUser(name);
    const kept = new SoftAuthenticator();
    const gone = new SoftAuthenticator();
    await w.bindPasskey(h, kept, "kept");
    await w.bindPasskey(h, gone, "gone");
    const secret = await w.bindTotp(h);
    const b = w.browser();
    expect((await b.signin(name, PASSWORD, { code: w.code(secret) })).statusCode).toBe(303);
    const rec = await w.store.openRecord(h);
    if (rec.kind !== "ok") throw new Error("record");
    const ref = rec.record.passkeys.find((p) => p.name === "gone")?.ref ?? "";
    // The challenge is issued while the passkey is still there; the record is read again at the verification, not at the options.
    await b.req("GET", "/stepup");
    const o = await options(b, "stepup");
    const page = await b.req("GET", `/account/factors/${ref}/remove`);
    expect(page.statusCode).toBe(200);
    expect((await b.req("POST", `/account/factors/${ref}/remove`, {})).statusCode).toBe(303);
    const after = await w.store.openRecord(h);
    expect(after.kind === "ok" && after.record.passkeys.map((p) => p.name)).toEqual(["kept"]);
    const before = await windowAt(h);
    w.clock.advance(60);
    expect((await verify(b, "stepup", gone.assert(o.challenge, { counter: 1 }))).statusCode).toBe(401);
    // A fresh challenge for the removed credential: the options no longer list it and the verification still refuses it.
    const o2 = await options(b, "stepup");
    expect(o2.allowCredentials?.length).toBe(1);
    expect((await verify(b, "stepup", gone.assert(o2.challenge, { counter: 2 }))).statusCode).toBe(401);
    expect(await windowAt(h)).toEqual(before);
    const o3 = await options(b, "stepup");
    expect((await verify(b, "stepup", kept.assert(o3.challenge, { counter: 1 }))).statusCode).toBe(200);
  });

  it("a disabled account's valid assertion gets the answer of a wrong password and no session", async () => {
    const t = await atCodePage("disabled");
    const o = await options(t.b, "signin");
    await w.k.db.pool.query("update users set status = 'disabled' where person_id = (select id from persons where person_handle = $1)", [t.h]);
    const res = await verify(t.b, "signin", t.auth.assert(o.challenge, { counter: 0 }));
    expect([res.statusCode, res.json()]).toEqual([401, { error: "failed", next: "/signin/refused" }]);
    expect(await sessionCount(t.h)).toBe(0);
  });

  // Uma U4 with Kai's three conditions (review-kai.md, Part A round 1): a step-up page left open past the session's end is sent to sign-in, which comes back
  // to the page the step-up was for. One answer for every cause, the return address validated as the step-up validates it, and validated again by /signin.
  it("a step-up with no full session answers next: /signin with the validated return address, byte for byte the same for every cause", async () => {
    const h = await w.mkUser(uniq("nosession"));
    const auth = new SoftAuthenticator();
    await w.bindPasskey(h, auth);
    const expired = await w.sessions.createPageSession(h, { secondFactorAt: w.clock.now(), factorKind: "passkey" });
    w.clock.advance(SESSION_LIFETIME_MS / 1000 + 1);
    const revoked = await w.sessions.createPageSession(h, { secondFactorAt: w.clock.now(), factorKind: "passkey" });
    await w.k.db.pool.query("update page_sessions set revoked_at = now() where id = $1", [revoked.id]);
    const binding = await w.sessions.createPageSession(h, { expiresAt: new Date(w.clock.now().getTime() + 600_000) });
    const recovery = await w.sessions.createPageSession(h, { kind: "recovery", expiresAt: new Date(w.clock.now().getTime() + 600_000) });
    const causes: Array<[string, string | null]> = [
      ["no cookie", null],
      ["an unknown cookie", "x".repeat(43)],
      ["an expired session", expired.cookie],
      ["a revoked session", revoked.cookie],
      ["a binding session", binding.cookie],
      ["a recovery session", recovery.cookie],
    ];
    const strip = (r: Awaited<ReturnType<Browser["json"]>>) => {
      const { date: _date, ...headers } = r.headers;
      return { status: r.statusCode, headers, body: r.body };
    };
    const answers = (returnTo: string) =>
      Promise.all(
        causes.map(async ([, cookie]) => {
          const b = w.browser();
          await b.req("GET", "/signin");
          if (cookie) b.jar.set(SESSION_COOKIE, cookie);
          const o = await b.json("/webauthn/options", { purpose: "stepup", return_to: returnTo });
          const v = await b.json("/webauthn/verify", { purpose: "stepup", response: auth.assert("AAAA"), return_to: returnTo });
          return [strip(o), strip(v)];
        }),
      );
    const all = await answers("/account/password");
    for (const [i, [name]] of causes.entries()) expect(all[i], name).toEqual(all[0]);
    const [opt, ver] = all[0] ?? [];
    expect([opt?.status, opt?.body]).toEqual([401, JSON.stringify({ error: "failed", next: "/signin?return_to=%2Faccount%2Fpassword" })]);
    expect(ver).toEqual(opt);
    // An address from elsewhere is not passed on, and /signin validates what it is given again (Kai conditions 2 and 3).
    const away = (await answers("https://evil.example/x"))[0]?.[0];
    expect(JSON.parse(away?.body ?? "{}")).toEqual({ error: "failed", next: "/signin" });
    expect((await w.browser().req("GET", "/signin?return_to=%2Faccount%2Fpassword")).body).toContain('name="return_to" value="/account/password"');
    expect((await w.browser().req("GET", "/signin?return_to=https%3A%2F%2Fevil.example%2Fx")).body).toContain('name="return_to" value="/"');
    // With a live session, a refused step-up is still the plain refusal, with no next page (Uma U1).
    const { b } = await signedIn("nosession-live");
    const refused = await b.json("/webauthn/verify", { purpose: "stepup", response: auth.assert((await options(b, "stepup")).challenge), return_to: "/account/password" });
    expect([refused.statusCode, refused.json()]).toEqual([401, { error: "failed" }]);
  });

  it("without the anti-CSRF header, or with another token, both routes are refused", async () => {
    const t = await atCodePage("csrf");
    for (const csrf of ["", "not-the-token"]) {
      expect((await t.b.json("/webauthn/options", { purpose: "signin" }, { csrf })).statusCode).toBe(403);
      expect((await t.b.json("/webauthn/verify", { purpose: "signin", response: {} }, { csrf })).statusCode).toBe(403);
    }
    // And with nothing to bind to: no attempt, no session, a purpose of `register` or another value.
    expect((await w.browser().json("/webauthn/options", { purpose: "signin" })).statusCode).toBe(403);
    expect((await t.b.json("/webauthn/options", { purpose: "register" })).statusCode).toBe(401);
    expect((await t.b.json("/webauthn/options", { purpose: "other" })).statusCode).toBe(401);
  });

  it("an account with only TOTP gets options with no credentials, and no assertion signs it in", async () => {
    const name = uniq("totponly");
    const h = await w.mkUser(name);
    await w.bindTotp(h);
    const b = w.browser();
    await b.signin(name, PASSWORD);
    const o = await options(b, "signin");
    expect(o.allowCredentials ?? []).toEqual([]);
    const stranger = new SoftAuthenticator();
    expect((await verify(b, "signin", stranger.assert(o.challenge, { counter: 0 }))).statusCode).toBe(401);
    expect(await sessionCount(h)).toBe(0);
  });

  describe("the signature counter (REQ-SEC-074 item 7)", () => {
    it("zero is accepted, repeatedly; a rising counter is stored", async () => {
      const { h, auth, b } = await signedIn("counter0");
      for (let i = 0; i < 2; i++) {
        expect((await verify(b, "stepup", auth.assert((await options(b, "stepup")).challenge, { counter: 0 }))).statusCode).toBe(200);
      }
      expect((await verify(b, "stepup", auth.assert((await options(b, "stepup")).challenge, { counter: 7 }))).statusCode).toBe(200);
      const st = await w.k.db.pool.query("select sign_count from passkey_state where person_handle = $1", [h]);
      expect(Number(st.rows[0]?.sign_count)).toBe(7);
    });

    it("an equal non-zero counter and a lower one are refused, with an alert row naming only the account the credential is bound to (#290(6))", async () => {
      const { h, auth, b } = await signedIn("counterEq");
      expect((await verify(b, "stepup", auth.assert((await options(b, "stepup")).challenge, { counter: 5 }))).statusCode).toBe(200);
      w.clock.advance(11 * 60);
      const before = await windowAt(h);
      for (const counter of [5, 3]) {
        const res = await verify(b, "stepup", auth.assert((await options(b, "stepup")).challenge, { counter }));
        expect([res.statusCode, res.json()]).toEqual([401, { error: "failed" }]);
      }
      expect(await windowAt(h)).toEqual(before);
      await settleAllAlerts();
      const alerts = await w.k.db.pool.query("select * from integrity_alerts where kind = 'passkey_counter' and subject = $1", [h]);
      expect(alerts.rowCount).toBe(1);
      expect(alerts.rows[0]).toMatchObject({ subject_type: "person", subject: h });
      expect(JSON.stringify(alerts.rows)).not.toContain(auth.id);
      expect(JSON.stringify(alerts.rows)).not.toMatch(/127\.0\.0\.1|::1|::ffff/);
      // The stored counter did not move.
      const st = await w.k.db.pool.query("select sign_count from passkey_state where person_handle = $1", [h]);
      expect(Number(st.rows[0]?.sign_count)).toBe(5);
    });

    it("a replayed assertion, whose challenge is used, is refused at step-up and at the code page and raises no counter alert (Cass I-A1)", async () => {
      const counterAlerts = async () => Number((await w.k.db.pool.query<{ n: string }>("select coalesce(sum(occurrences), 0) as n from integrity_alerts where kind = 'passkey_counter'")).rows[0]?.n);
      const s = await signedIn("replayStep");
      const stepAssertion = s.auth.assert((await options(s.b, "stepup")).challenge, { counter: 5 });
      expect((await verify(s.b, "stepup", stepAssertion)).statusCode).toBe(200);
      const c = await atCodePage("replaySignin");
      const signinAssertion = c.auth.assert((await options(c.b, "signin")).challenge, { counter: 5 });
      expect((await verify(c.b, "signin", signinAssertion)).statusCode).toBe(200);
      const base = await counterAlerts();
      w.clock.advance(11 * 60);
      await options(s.b, "stepup");
      expect((await verify(s.b, "stepup", stepAssertion)).statusCode).toBe(401);
      const again = w.browser();
      expect((await again.signin(c.name, PASSWORD)).statusCode).toBe(200);
      await options(again, "signin");
      expect((await verify(again, "signin", signinAssertion)).statusCode).toBe(401);
      expect(await counterAlerts()).toBe(base);
    });
  });

  describe("the shape of the verify body is checked before any lock (fix round 1, item 13, Rex I7)", () => {
    const good = (auth: SoftAuthenticator, challenge: string) => auth.assert(challenge, { counter: 0 }) as unknown as Record<string, unknown>;
    const bad: [string, (r: Record<string, unknown>) => unknown][] = [
      ["no response part", (r) => ({ id: r["id"] })],
      ["a response part that is not an object", (r) => ({ ...r, response: "text" })],
      ["a signature that is not a string", (r) => ({ ...r, response: { ...(r["response"] as object), signature: 7 } })],
      ["a type other than public-key", (r) => ({ ...r, type: "password" })],
      ["a raw id that is not text", (r) => ({ ...r, rawId: { a: 1 } })],
      ["an id of absurd length", (r) => ({ ...r, id: "A".repeat(5000) })],
      ["client data of absurd length", (r) => ({ ...r, response: { ...(r["response"] as object), clientDataJSON: "A".repeat(20000) } })],
      ["extension results that are not an object", (r) => ({ ...r, clientExtensionResults: "x" })],
    ];
    it.each(bad)("%s: 400, nothing counted on the account, the owner or the source, and the attempt is still usable", async (_name, mutate) => {
      await w.boot({ throttle: BASE_THROTTLE });
      const { h, auth, b } = await atCodePage("shape");
      const o = await options(b, "signin");
      const sourceFailures = async () => Number((await w.k.db.pool.query<{ n: string }>("select coalesce(sum(failures), 0) as n from source_guard")).rows[0]?.n);
      const before = await sourceFailures();
      const res = await verify(b, "signin", mutate(good(auth, o.challenge)));
      expect([res.statusCode, res.json()]).toEqual([400, { error: "bad_request" }]);
      const row = await w.guardRow(h);
      expect(Number(row?.["assertion_failures"] ?? 0)).toBe(0);
      expect(row?.["assertion_wait_until"] ?? null).toBeNull();
      expect(await sourceFailures()).toBe(before);
      // The same attempt, and the same challenge, still sign in.
      expect((await verify(b, "signin", good(auth, o.challenge))).statusCode).toBe(200);
      await w.boot({ throttle: NO_WAIT });
    });
  });

  describe("options rows and the failure count across attempts (fix round 1, item 12, Sol I5, I6)", () => {
    it("every answer of the passkey routes, the options, a verified assertion and a refused one, carries no-store and Referrer-Policy no-referrer (final review, Cass N4)", async () => {
      await w.boot({ throttle: NO_WAIT });
      const { auth, b } = await atCodePage("headers");
      const o = await b.json("/webauthn/options", { purpose: "signin" });
      expect(o.statusCode).toBe(200);
      const refused = await verify(b, "signin", auth.assert(o.json<Opts>().challenge, { badSignature: true }));
      expect(refused.statusCode).toBe(401);
      for (const res of [o, refused]) {
        expect(res.headers["cache-control"]).toBe("no-store");
        expect(res.headers["referrer-policy"]).toBe("no-referrer");
      }
    });

    it("a second options call replaces the first: one live challenge per owner, and the old one is refused", async () => {
      await w.boot({ throttle: NO_WAIT });
      const { h, auth, b } = await atCodePage("onelive");
      const first = await options(b, "signin");
      let latest = first;
      for (let i = 0; i < 4; i++) latest = await options(b, "signin");
      const live = await w.k.db.pool.query<{ n: string }>(
        "select count(*) as n from webauthn_challenges c join signin_attempts a on a.id = c.attempt_id where a.person_handle = $1 and c.used_at is null",
        [h],
      );
      expect(Number(live.rows[0]?.n)).toBe(1);
      expect((await verify(b, "signin", auth.assert(first.challenge, { counter: 0 }))).statusCode).toBe(401);
      void latest;
    });

    it("the options call no longer deletes other owners' expired rows; the sweep does", async () => {
      await w.boot({ throttle: NO_WAIT });
      const a = await atCodePage("sweepa");
      await options(a.b, "signin");
      w.clock.advance(6 * 60); // past the five minutes of a challenge
      const c = await atCodePage("sweepb");
      await options(c.b, "signin"); // does not touch a's expired row
      const rows = async () => Number((await w.k.db.pool.query<{ n: string }>("select count(*) as n from webauthn_challenges where expires_at <= $1", [w.clock.now()])).rows[0]?.n);
      expect(await rows()).toBeGreaterThanOrEqual(1);
      expect(await sweepChallenges(w.k.db.app, w.clock)).toBeGreaterThanOrEqual(1);
      expect(await rows()).toBe(0);
    });

    it("the failures of a sign-in passkey are counted on the sign-in attempt, never on the account: a new attempt starts from none (REQ-SEC-075 item 3)", async () => {
      await w.boot({ throttle: BASE_THROTTLE });
      const { name, h, auth, b } = await atCodePage("carry");
      const accountCount = async () =>
        (await w.k.db.pool.query<{ f: number; w: Date | null }>("select assertion_failures as f, assertion_wait_until as w from account_guard where subject = $1", [h])).rows[0];
      const o = await options(b, "signin");
      expect((await verify(b, "signin", auth.assert(o.challenge, { badSignature: true }))).statusCode).toBe(401);
      // Nothing about the failure is on the account: whoever knows the password cannot keep the holder's passkey path waiting.
      expect(Number((await accountCount())?.f ?? 0)).toBe(0);
      expect((await accountCount())?.w ?? null).toBeNull();
      // The holder signs in with the password: a new attempt, whose passkey is not refused by the wait of the attacker's failed assertion.
      const b2 = w.browser();
      expect((await b2.signin(name, PASSWORD)).statusCode).toBe(200);
      const o2 = await options(b2, "signin");
      expect((await verify(b2, "signin", auth.assert(o2.challenge, { counter: 1 }))).statusCode).toBe(200);
      await w.boot({ throttle: NO_WAIT });
    });

    it("the failures on one sign-in attempt still wait on that attempt (REQ-SEC-075 item 3: per attempt)", async () => {
      await w.boot({ throttle: BASE_THROTTLE });
      const { h, auth, b } = await atCodePage("perattempt");
      const o = await options(b, "signin");
      expect((await verify(b, "signin", auth.assert(o.challenge, { badSignature: true }))).statusCode).toBe(401);
      const row = (await w.k.db.pool.query<{ f: number; w: Date | null }>("select assertion_failures as f, assertion_wait_until as w from signin_attempts where person_handle = $1 order by created_at desc limit 1", [h])).rows[0];
      expect(row?.f).toBe(1);
      expect(row?.w).not.toBeNull();
      await w.boot({ throttle: NO_WAIT });
    });
  });

  describe("the counter regression alert is raised off the request path (REQ-CRYPT-130 item 8, reversing fix round 1 item 9)", () => {
    it("if the alert cannot be written the answer is still the wrong-assertion one: the failure is counted and the counter does not move", async () => {
      const { h, auth, b } = await signedIn("alertfail");
      expect((await verify(b, "stepup", auth.assert((await options(b, "stepup")).challenge, { counter: 5 }))).statusCode).toBe(200);
      w.clock.advance(11 * 60);
      await w.k.db.pool.query("create function witan_test_no_alert() returns trigger language plpgsql as $$ begin raise exception 'alert write refused'; end $$");
      await w.k.db.pool.query("create trigger witan_test_no_alert before insert or update on integrity_alerts for each row execute function witan_test_no_alert()");
      try {
        const o = await options(b, "stepup");
        const res = await verify(b, "stepup", auth.assert(o.challenge, { counter: 3 }));
        expect([res.statusCode, res.json()]).toEqual([401, { error: "failed" }]);
        await settleAllAlerts();
        const owner = await w.k.db.pool.query("select assertion_failures from page_sessions where person_id = (select id from persons where person_handle = $1) order by created_at desc limit 1", [h]);
        expect(Number(owner.rows[0]?.assertion_failures)).toBe(1); // the failure is counted as any wrong assertion is
        const st = await w.k.db.pool.query("select sign_count from passkey_state where person_handle = $1", [h]);
        expect(Number(st.rows[0]?.sign_count)).toBe(5);
      } finally {
        await w.k.db.pool.query("drop trigger witan_test_no_alert on integrity_alerts");
        await w.k.db.pool.query("drop function witan_test_no_alert()");
      }
    });
  });

  describe("registration verification (called as a function; the route is Task 12)", () => {
    it("accepts the right ceremony, records an allowed algorithm, and refuses UV clear, another origin and rpId, another challenge and a create type", async () => {
      const ok = await verifyRegistration(rp(), new SoftAuthenticator().register("chal-1"), "chal-1");
      expect(ok).toMatchObject({ ok: true, alg: -7 });
      const bad: Record<string, Parameters<SoftAuthenticator["register"]>[1]> = {
        uv: { flags: { uv: false } },
        origin: { origin: "http://localhost:3001" },
        host: { origin: "http://evil.example:3000" },
        rpId: { rpId: "evil.example" },
        type: { type: "webauthn.get" },
      };
      for (const [name, over] of Object.entries(bad)) expect((await verifyRegistration(rp(), new SoftAuthenticator().register("chal-2", over), "chal-2")).ok, name).toBe(false);
      expect((await verifyRegistration(rp(), new SoftAuthenticator().register("chal-3"), "another")).ok).toBe(false);
    });

    it("two registrations of one account send the same user.id: 32 bytes, made once, equal to no other value the server returns", async () => {
      const name = uniq("uid");
      const h = await w.mkUser(name);
      const id1 = await ensureUserId(w.store, h);
      const id2 = await ensureUserId(w.store, h);
      expect(id1).toBe(id2);
      expect(Buffer.from(id1 as string, "base64url")).toHaveLength(32);
      const o1 = await registrationOptions(rp(), { userId: id1 as string, accountName: name }, [], new Uint8Array(32));
      const o2 = await registrationOptions(rp(), { userId: id2 as string, accountName: name }, [], new Uint8Array(32).fill(1));
      expect(o1.user.id).toBe(o2.user.id);
      expect(o1.user.id).toBe(id1);
      expect([o1.user.name, o1.user.displayName]).toEqual([name, name]);
      expect(o1.attestation).toBe("none");
      expect(o1.authenticatorSelection?.userVerification).toBe("required");
      expect(o1.pubKeyCredParams.map((p) => p.alg).sort((x, y) => x - y)).toEqual([-257, -8, -7]);
      for (const other of [h, name, o1.challenge]) expect(o1.user.id).not.toBe(other);
      const other = await ensureUserId(w.store, await w.mkUser(uniq("uid2")));
      expect(other).not.toBe(id1);
    });
  });

  describe("failures are rate limited and never disable the passkey (REQ-SEC-075 item 3, TC-AUTH-039 e)", () => {
    it("100 failed assertions leave the passkey working (each ends its sign-in attempt, so each starts from the password)", async () => {
      await w.boot({ throttle: NO_WAIT });
      const { name, auth, b, h } = await atCodePage("hundred");
      let browser = b;
      for (let i = 0; i < 100; i++) {
        if (i > 0) {
          browser = w.browser();
          expect((await browser.signin(name, PASSWORD)).statusCode).toBe(200);
        }
        const o = await options(browser, "signin");
        expect((await verify(browser, "signin", auth.assert(o.challenge, { badSignature: true }))).statusCode).toBe(401);
      }
      browser = w.browser();
      expect((await browser.signin(name, PASSWORD)).statusCode).toBe(200);
      const o = await options(browser, "signin");
      expect((await verify(browser, "signin", auth.assert(o.challenge, { counter: 0 }))).statusCode).toBe(200);
      expect(await sessionCount(h)).toBe(1);
      expect((await w.guardRow(h))?.["totp_disabled"] ?? false).toBe(false);
    });

    it("at sign-in a refusal ends the attempt: options and verify answer as for no attempt, and the next password starts a new one", async () => {
      await w.boot({ throttle: NO_WAIT });
      const { name, auth, b } = await atCodePage("ended");
      const o = await options(b, "signin");
      expect((await verify(b, "signin", auth.assert(o.challenge, { badSignature: true }))).statusCode).toBe(401);
      expect((await b.json("/webauthn/options", { purpose: "signin" })).statusCode).toBe(401);
      expect((await b.json("/webauthn/verify", { purpose: "signin", response: auth.assert(o.challenge, { counter: 0 }) })).statusCode).toBe(401);
      expect((await b.signin(name, PASSWORD)).statusCode).toBe(200);
      const o2 = await options(b, "signin");
      expect((await verify(b, "signin", auth.assert(o2.challenge, { counter: 0 }))).statusCode).toBe(200);
    });

    it("a failure at step-up puts a wait on that ceremony owner: options and verify are refused unchecked until it ends", async () => {
      await w.boot({ throttle: BASE_THROTTLE });
      const { auth, b } = await signedIn("wait");
      const o = await options(b, "stepup");
      expect((await verify(b, "stepup", auth.assert(o.challenge, { badSignature: true }))).statusCode).toBe(401);
      expect((await b.json("/webauthn/options", { purpose: "stepup" })).statusCode).toBe(429);
      w.clock.advance(31);
      const o2 = await options(b, "stepup");
      expect((await verify(b, "stepup", auth.assert(o2.challenge))).statusCode).toBe(200);
      await w.boot({ throttle: NO_WAIT });
    });

    it("failures from one source across accounts reach the source limit and are refused, another source is not", async () => {
      await w.boot({ throttle: { ...NO_WAIT, sourceFailureLimit: 3 } });
      // All the password steps come first (they give their count back); the ceremonies follow.
      const addr = "10.2.2.2";
      // One after the other: four at once all hold a counted password step at the same time, and with a limit of 3 the fourth is refused before the ceremonies start.
      const ready: Awaited<ReturnType<typeof atCodePage>>[] = [];
      for (let i = 0; i < 4; i++) ready.push(await atCodePage(`srcb${i}`, new SoftAuthenticator(), addr));
      const name = uniq("srcother");
      const h = await w.mkUser(name);
      const auth = new SoftAuthenticator();
      await w.bindPasskey(h, auth);
      const other = w.browser("10.1.1.1");
      await other.signin(name, PASSWORD);
      for (const t of ready.slice(0, 3)) {
        const o = await options(t.b, "signin");
        expect((await verify(t.b, "signin", t.auth.assert(o.challenge, { badSignature: true }))).statusCode).toBe(401);
      }
      expect((await ready[3]?.b.json("/webauthn/options", { purpose: "signin" }))?.statusCode).toBe(429);
      const o = await options(other, "signin");
      expect((await verify(other, "signin", auth.assert(o.challenge, { counter: 0 }))).statusCode).toBe(200);
      await w.boot({ throttle: NO_WAIT });
    });
  });

  describe("a sign-in or step-up held after its assertion verified, while the passkey is removed (Cass PB1, R3)", () => {
    it("sign-in ends with no live session, 20 times", async () => {
      for (let i = 0; i < 20; i++) {
        const name = uniq(`race${i}`);
        const h = await w.mkUser(name);
        const auth = new SoftAuthenticator();
        await w.bindPasskey(h, auth);
        let release: () => void = () => undefined;
        let reached: () => void = () => undefined;
        const held = new Promise<void>((r) => (release = r));
        const arrived = new Promise<void>((r) => (reached = r));
        await w.boot({ throttle: NO_WAIT, step: async () => { reached(); await held; } });
        const b = w.browser();
        await b.signin(name, PASSWORD);
        const o = await options(b, "signin");
        const signing = verify(b, "signin", auth.assert(o.challenge, { counter: 0 }));
        await arrived;
        const removal = w.store.changeRecord(h, async (rec, tx) => {
          rec.passkeys = [];
          await tx.query("update page_sessions set revoked_at = $2 where revoked_at is null and person_id = (select id from persons where person_handle = $1)", [h, new Date()]);
        });
        await new Promise((r) => setTimeout(r, 50));
        release();
        await signing;
        expect((await removal).kind).toBe("ok");
        expect(await w.liveSessions(h), `repetition ${i}`).toBe(0);
      }
      await w.boot({ throttle: NO_WAIT });
    });

    it("step-up leaves no window on a live session, 20 times", async () => {
      for (let i = 0; i < 20; i++) {
        await w.boot({ throttle: NO_WAIT });
        const { h, auth, b } = await signedIn(`stepheld${i}`);
        let release: () => void = () => undefined;
        let reached: () => void = () => undefined;
        const held = new Promise<void>((r) => (release = r));
        const arrived = new Promise<void>((r) => (reached = r));
        const o = await options(b, "stepup");
        await w.boot({ throttle: NO_WAIT, step: async () => { reached(); await held; } });
        // The same browser, now against the new app (the database is shared; the cookies carry over).
        const stepping = verify(b, "stepup", auth.assert(o.challenge));
        await arrived;
        const removal = w.store.changeRecord(h, async (rec, tx) => {
          rec.passkeys = [];
          await tx.query("update page_sessions set revoked_at = $2 where revoked_at is null and person_id = (select id from persons where person_handle = $1)", [h, new Date()]);
        });
        await new Promise((r) => setTimeout(r, 50));
        release();
        await stepping;
        expect((await removal).kind).toBe("ok");
        const live = await w.k.db.pool.query("select 1 from page_sessions s join persons p on p.id = s.person_id where p.person_handle = $1 and s.revoked_at is null and s.second_factor_at > $2", [
          h,
          new Date(w.clock.now().getTime() - 60_000),
        ]);
        expect(live.rowCount, `repetition ${i}`).toBe(0);
      }
      await w.boot({ throttle: NO_WAIT });
    });
  });

  it("an assertion cookie is never needed to be trusted: the session cookie is not the attempt cookie", async () => {
    const { b } = await atCodePage("cookies");
    expect(b.jar.has(SESSION_COOKIE)).toBe(false);
    expect(b.jar.has("__Host-witan_attempt")).toBe(true);
  });
});
