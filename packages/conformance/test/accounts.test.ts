// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The account driver against a small double of the page contract at the top of src/pages.ts. The double is not the
// server: it only checks that the driver follows the contract (secret from the URI, a code per step, a step is not
// reused, the second step of sign-in, recovery codes read from the page).
import { createServer, type Server } from "node:http";
import { afterEach, describe, expect, it } from "vitest";
import { AccountDriver, recoveryCodesIn } from "../src/accounts.js";
import { SoftwareAuthenticator, verifyAssertion } from "../src/authenticator.js";
import { base32Encode, stepOf, totpAt } from "../src/totp.js";

let server: Server | undefined;
afterEach(() => new Promise<void>((r) => (server ? server.close(() => r()) : r())));
const SECRET = Buffer.from("12345678901234567890");
/** The page shows a code in four groups of four (REQ-SEC-077 item 2). */
const CODES = Array.from({ length: 10 }, (_, i) => `${String(i)}ABC-DEFG-HJJJ-JJJJ`);

const start = async (clock: { now: Date }): Promise<{ d: AccountDriver; accepted: string[] }> => {
  const accepted: string[] = [];
  let bound = false;
  const pw = new Map([["carol", "carol-pw"]]);
  server = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => {
      const f = new URLSearchParams(Buffer.concat(chunks).toString());
      const html = (s: string, code = 200, h: Record<string, string> = {}): void => void res.writeHead(code, { "content-type": "text/html", ...h }).end(s);
      const url = req.url ?? "";
      const signedIn = (req.headers.cookie ?? "").includes("sid=1");
      if (url === "/signin" && req.method === "GET") return html(`<form action="/signin" method="post"><input type="hidden" name="csrf" value="T"><input name="username"><input name="password"></form>`);
      if (url === "/signin" && req.method === "POST") {
        if (pw.get(f.get("username") ?? "") !== f.get("password")) return html("<p>Wrong name or password</p>", 401);
        if (!bound) return html("<p>ok</p>", 200, { "set-cookie": "sid=1; Path=/" });
        return html(`<form action="/signin/code" method="post"><input type="hidden" name="csrf" value="T"><input name="code"></form>`);
      }
      if (url === "/signin/code") {
        const code = f.get("code") ?? "";
        const ok = code === totpAt(SECRET, clock.now) && !accepted.includes(code);
        if (ok) accepted.push(code);
        return ok ? html("<p>ok</p>", 200, { "set-cookie": "sid=1; Path=/" }) : html("<p>Wrong name or password</p>", 401);
      }
      if (url === "/account/factors" && req.method === "GET") return signedIn ? html(`<form action="/account/factors/totp/start" method="post"><input type="hidden" name="csrf" value="T"></form>`) : html("<p>sign in</p>", 302, { location: "/signin" });
      if (url === "/account/factors/totp/start") return html(`<p>otpauth://totp/Witan:carol?secret=${base32Encode(SECRET, false)}&amp;issuer=Witan</p><form action="/account/factors/totp/confirm" method="post"><input type="hidden" name="csrf" value="T"><input name="code"></form>`);
      if (url === "/account/factors/totp/confirm") {
        accepted.push(f.get("code") ?? "");
        bound = f.get("code") === totpAt(SECRET, clock.now);
        return html(`<p>${CODES.join(" ")}</p>`);
      }
      return html("", 404);
    });
  }).listen(0);
  await new Promise((r) => server?.once("listening", r));
  const base = new URL(`http://127.0.0.1:${(server?.address() as { port: number }).port}`);
  return { d: new AccountDriver(base, () => clock.now, async (s) => void (clock.now = new Date(clock.now.getTime() + s * 1000)), (u) => pw.get(u) ?? "", base.origin), accepted };
};

describe("account driver against the page contract", () => {
  it("binds TOTP from the URI, reads the ten recovery codes, then signs in with a fresh code per step", async () => {
    const clock = { now: new Date("2026-12-05T10:00:05Z") };
    const { d, accepted } = await start(clock);
    const b = d.newBrowser();
    expect((await d.signIn("carol", { browser: b })).askedForCode).toBe(false);
    expect(await d.signedIn(b)).toBe(true);
    const e = await d.enrolTotp(b, "carol");
    expect(e.secret).toEqual(SECRET);
    expect(e.uri).toMatchObject({ issuer: "Witan", account: "carol" });
    expect(e.recoveryCodes).toEqual(CODES);
    // The enrolment used step t; the sign-in needs another step, so the driver moves the clock one step forward.
    const t0 = stepOf(clock.now);
    const r = await d.signIn("carol");
    expect(r.askedForCode).toBe(true);
    expect(await d.signedIn(r.browser)).toBe(true);
    expect(stepOf(clock.now)).toBe(t0 + 1);
    expect(new Set(accepted).size).toBe(accepted.length);
  });
  it("sends a wrong code when asked and keeps the password step separate", async () => {
    const clock = { now: new Date("2026-12-05T10:00:05Z") };
    const { d } = await start(clock);
    await d.enrolTotp(await d.pageSession("carol").then((s) => s.browser), "carol");
    const wrong = await d.signIn("carol", { factor: "typed", code: "000000" });
    expect(wrong.page.status).toBe(401);
    expect(await d.signedIn(wrong.browser)).toBe(false);
    const noCode = await d.signIn("carol", { factor: "none" });
    expect(noCode.askedForCode).toBe(true);
    expect(await d.signedIn(noCode.browser)).toBe(false);
    const badPw = await d.signIn("carol", { password: "nope" });
    expect(badPw.page.status).toBe(401);
    expect(badPw.askedForCode).toBe(false);
  });
});

/**
 * A double of the passkey sign-in routes (REQ-SEC-074 item 8; the contract at the top of src/pages.ts): options with purpose `passkey` and no account name, then a
 * verify that signs the browser in when the assertion verifies against the registered credential and its user handle is the account's. It also records, per
 * source, what it saw, so the test can check the driver sends one challenge per attempt and names no account.
 */
const startPasskeyDouble = async (authenticator: SoftwareAuthenticator, userId: Buffer): Promise<{ d: AccountDriver; seen: { purpose: string; source: string | undefined; named: boolean }[]; verifies: { source: string | undefined; ok: boolean }[] }> => {
  const seen: { purpose: string; source: string | undefined; named: boolean }[] = [];
  const verifies: { source: string | undefined; ok: boolean }[] = [];
  let issued = 0;
  const challenges = new Map<string, string>();
  server = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => {
      const body = Buffer.concat(chunks).toString();
      const json = (o: unknown, code = 200, h: Record<string, string> = {}): void => void res.writeHead(code, { "content-type": "application/json", ...h }).end(JSON.stringify(o));
      const html = (s: string, code = 200): void => void res.writeHead(code, { "content-type": "text/html" }).end(s);
      const url = req.url ?? "";
      const source = req.headers["x-forwarded-for"] as string | undefined;
      const signedIn = (req.headers.cookie ?? "").includes("sid=1");
      if (url === "/signin" && req.method === "GET") return html(`<meta name="csrf-token" content="T"><form action="/signin" method="post"><input type="hidden" name="csrf" value="T"><input name="username"><input name="password"></form>`);
      if (url === "/account/factors") return signedIn ? html("<p>factors</p>") : html("<p>sign in</p>", 302);
      if (url === "/webauthn/options") {
        const b = JSON.parse(body) as { purpose: string };
        seen.push({ purpose: b.purpose, source, named: /username|name/.test(body) });
        const challenge = Buffer.from(`challenge-${String(++issued)}`).toString("base64url");
        challenges.set(challenge, source ?? "");
        return json({ options: { challenge, rpId: "127.0.0.1", allowCredentials: [], userVerification: "required" } });
      }
      if (url === "/webauthn/verify") {
        const b = JSON.parse(body) as { purpose: string; response: ReturnType<SoftwareAuthenticator["assert"]> };
        const cred = authenticator.credentials()[0];
        const cd = JSON.parse(Buffer.from(b.response.response.clientDataJSON, "base64url").toString()) as { challenge: string };
        const handle = b.response.response.userHandle === undefined ? undefined : Buffer.from(b.response.response.userHandle, "base64url");
        const ok = b.purpose === "passkey" && cred !== undefined && b.response.id === cred.id && challenges.has(cd.challenge) && handle?.equals(userId) === true
          && verifyAssertion(b.response, cred.cosePublicKey, { origin: authenticator.origin, rpId: "127.0.0.1", challenge: cd.challenge, requireUv: true }).ok;
        verifies.push({ source, ok });
        return ok ? json({ ok: true }, 200, { "set-cookie": "sid=1; Path=/" }) : json({ error: "wrong" }, 401);
      }
      return html("", 404);
    });
  }).listen(0);
  await new Promise((r) => server?.once("listening", r));
  const base = new URL(`http://127.0.0.1:${(server?.address() as { port: number }).port}`);
  return { d: new AccountDriver(base, () => new Date("2026-12-09T10:00:00Z"), async () => undefined, () => "", base.origin), seen, verifies };
};

describe("passkey sign-in driver (REQ-SEC-074 item 8)", () => {
  const registered = (origin: string): { authenticator: SoftwareAuthenticator; userId: Buffer } => {
    const authenticator = new SoftwareAuthenticator(origin);
    const userId = Buffer.alloc(32, 3);
    authenticator.register({ challenge: "Y2g", rp: { id: "127.0.0.1" }, user: { id: userId.toString("base64url"), name: "frank" } });
    return { authenticator, userId };
  };
  const boot = async (): Promise<{ d: AccountDriver; seen: { purpose: string; source: string | undefined; named: boolean }[]; verifies: { source: string | undefined; ok: boolean }[]; authenticator: SoftwareAuthenticator }> => {
    const probe = createServer().listen(0);
    await new Promise((r) => probe.once("listening", r));
    const origin = `http://127.0.0.1:${(probe.address() as { port: number }).port}`;
    await new Promise((r) => probe.close(r));
    // The origin is only the string the authenticator signs; the double reads it back from the authenticator, so any consistent value serves.
    const { authenticator, userId } = registered(origin);
    return { ...(await startPasskeyDouble(authenticator, userId)), authenticator };
  };

  it("asks for options with purpose passkey and no account name, and signs in on a correct assertion with the user handle", async () => {
    const { d, seen, authenticator } = await boot();
    d.holder("frank").authenticator = authenticator;
    const r = await d.signInWithPasskey({ as: "frank" });
    expect(r.refused).toBe(false);
    expect(r.signedIn).toBe(true);
    expect(await d.signedIn(r.browser)).toBe(true);
    expect(seen).toEqual([{ purpose: "passkey", source: expect.any(String), named: false }]);
  });

  it("refuses a missing user handle, another user handle and an unknown credential, each with no session", async () => {
    const { d, authenticator } = await boot();
    d.holder("frank").authenticator = authenticator;
    for (const bend of [{ userHandle: "omit" as const }, { userHandle: Buffer.alloc(32, 9) }, { unknownCredential: true }, { corruptSignature: true }, { uv: false }]) {
      const r = await d.signInWithPasskey({ as: "frank", bend });
      expect(r.refused, JSON.stringify(bend)).toBe(true);
      expect(r.signedIn, JSON.stringify(bend)).toBe(false);
    }
  });

  it("posts several assertions in one attempt (one challenge) and from a named source", async () => {
    const { d, seen, verifies, authenticator } = await boot();
    d.holder("frank").authenticator = authenticator;
    const b = d.browserFrom("198.18.7.7");
    const attempt = await d.passkeyAttempt({ browser: b });
    for (let i = 0; i < 3; i++) expect((await d.passkeyAssert(attempt, { as: "frank", bend: { corruptSignature: true } })).refused).toBe(true);
    expect((await d.passkeyAssert(attempt, { as: "frank" })).refused, "the same attempt accepts the correct assertion").toBe(false);
    expect(seen, "one challenge was issued for the four assertions").toHaveLength(1);
    expect(verifies.map((v) => v.source)).toEqual(Array(4).fill("198.18.7.7"));
    expect(verifies.map((v) => v.ok)).toEqual([false, false, false, true]);
  });
});

describe("recoveryCodesIn", () => {
  it("finds distinct 16-character Crockford codes in four groups of four and nothing else", () => {
    expect(recoveryCodesIn("a 7GQZ-0M2V-X9HT-4KD8 b 7gqz-0m2v-x9ht-4kd8 c 1234-5678-9012-3456 d ILOU 7GQZ0M2VX9HT4KD8")).toEqual(["7GQZ-0M2V-X9HT-4KD8", "1234-5678-9012-3456"]);
  });
});
