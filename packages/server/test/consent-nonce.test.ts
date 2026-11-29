// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { CLIENT_ID, REDIRECT_URI, decide, openConsent, pkce, setupOAuth, signIn, type OAuthEnv } from "./helpers/oauth.js";
import { startTestDb, type TestDb } from "./helpers/testdb.js";

describe("item 13: consent is a single-use nonce bound to the page session and the request shown", () => {
  let db: TestDb;
  let env: OAuthEnv;
  beforeAll(async () => {
    db = await startTestDb();
  });
  afterAll(async () => {
    await env?.app.close();
    await db.stop();
  });
  beforeEach(async () => {
    await env?.app.close();
    env = await setupOAuth(db);
  });

  const params = () => ({
    client_id: CLIENT_ID,
    redirect_uri: REDIRECT_URI,
    code_challenge: pkce().challenge,
    code_challenge_method: "S256",
    state: "s1",
  });
  const codesIssued = async () => (await db.pool.query("select count(*)::int as n from oauth_codes")).rows[0].n as number;
  const refused = (status: number, loc: unknown) => status >= 400 || (typeof loc === "string" && !loc.includes("code="));

  it("the consent form carries a nonce, and approving with it works once", async () => {
    const cookie = await signIn(env.app);
    const consent = await openConsent(env.app, cookie, params());
    expect(consent.fields["consent"]).toBeTruthy();
    const ok = await decide(env.app, cookie, consent);
    expect(ok.statusCode).toBe(303);
    expect(String(ok.headers["location"])).toContain("code=");
  });

  it("replaying the same consent form does not issue a second code", async () => {
    const cookie = await signIn(env.app);
    const consent = await openConsent(env.app, cookie, params());
    await decide(env.app, cookie, consent);
    const again = await decide(env.app, cookie, consent);
    expect(refused(again.statusCode, again.headers["location"])).toBe(true);
    expect(await codesIssued()).toBe(1);
  });

  it("a consent form opened under one page session cannot be approved from another (account change)", async () => {
    const first = await signIn(env.app);
    const consent = await openConsent(env.app, first, params());
    const second = await signIn(env.app); // a different page session in the same browser
    const res = await decide(env.app, second, consent);
    expect(refused(res.statusCode, res.headers["location"])).toBe(true);
    expect(await codesIssued()).toBe(0);
  });

  it.each([
    ["redirect_uri", "http://localhost:8080/other"],
    ["state", "changed"],
    ["code_challenge", pkce().challenge],
    ["resource", "https://localhost:3000/elsewhere"],
  ])("a changed %s is not what the user was shown", async (field, value) => {
    const cookie = await signIn(env.app);
    const consent = await openConsent(env.app, cookie, params());
    consent.fields[field] = value;
    const res = await decide(env.app, cookie, consent);
    expect(refused(res.statusCode, res.headers["location"])).toBe(true);
    expect(await codesIssued()).toBe(0);
  });

  it("a missing or invented nonce is refused", async () => {
    const cookie = await signIn(env.app);
    const consent = await openConsent(env.app, cookie, params());
    delete consent.fields["consent"];
    const res = await decide(env.app, cookie, consent);
    expect(refused(res.statusCode, res.headers["location"])).toBe(true);
    consent.fields["consent"] = "x".repeat(43);
    const res2 = await decide(env.app, cookie, consent);
    expect(refused(res2.statusCode, res2.headers["location"])).toBe(true);
    expect(await codesIssued()).toBe(0);
  });

  it("an expired nonce is refused", async () => {
    const cookie = await signIn(env.app);
    const consent = await openConsent(env.app, cookie, params());
    env.clock.setTo(new Date(Date.now() + 11 * 60_000));
    const res = await decide(env.app, cookie, consent);
    expect(refused(res.statusCode, res.headers["location"])).toBe(true);
    expect(await codesIssued()).toBe(0);
  });

  it("denying needs a valid nonce too but never issues a code", async () => {
    const cookie = await signIn(env.app);
    const consent = await openConsent(env.app, cookie, params());
    const res = await decide(env.app, cookie, consent, "deny");
    expect(String(res.headers["location"])).toContain("error=access_denied");
    expect(await codesIssued()).toBe(0);
  });

  it("expired consent rows are pruned, and an expired nonce is refused (fix round 2, item 12)", async () => {
    const cookie = await signIn(env.app);
    const stale = await openConsent(env.app, cookie, params());
    const count = async () => (await db.pool.query("select count(*)::int as n from oauth_consents")).rows[0].n as number;
    expect(await count()).toBe(1);
    env.clock.setTo(new Date(Date.now() + 11 * 60_000));
    const fresh = await openConsent(env.app, cookie, params());
    expect(await count()).toBe(1);
    const res = await decide(env.app, cookie, stale);
    expect(refused(res.statusCode, res.headers["location"])).toBe(true);
    expect(await codesIssued()).toBe(0);
    expect(String((await decide(env.app, cookie, fresh)).headers["location"])).toContain("code=");
  });
});
