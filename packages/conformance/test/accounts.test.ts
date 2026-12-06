// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The account driver against a small double of the page contract at the top of src/pages.ts. The double is not the
// server: it only checks that the driver follows the contract (secret from the URI, a code per step, a step is not
// reused, the second step of sign-in, recovery codes read from the page).
import { createServer, type Server } from "node:http";
import { afterEach, describe, expect, it } from "vitest";
import { AccountDriver, recoveryCodesIn } from "../src/accounts.js";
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

describe("recoveryCodesIn", () => {
  it("finds distinct 16-character Crockford codes in four groups of four and nothing else", () => {
    expect(recoveryCodesIn("a 7GQZ-0M2V-X9HT-4KD8 b 7gqz-0m2v-x9ht-4kd8 c 1234-5678-9012-3456 d ILOU 7GQZ0M2VX9HT4KD8")).toEqual(["7GQZ-0M2V-X9HT-4KD8", "1234-5678-9012-3456"]);
  });
});
