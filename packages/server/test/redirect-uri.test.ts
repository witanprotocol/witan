// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { matchRedirectUri } from "../src/oauth/redirect.js";
import {
  CLIENT_ID,
  decide,
  openConsent,
  pkce,
  setupOAuth,
  signIn,
  tokenRequest,
  authorizeUrl,
  type OAuthEnv,
} from "./helpers/oauth.js";
import { startTestDb, type TestDb } from "./helpers/testdb.js";
import { registerClient } from "../src/oauth/clients.js";

const REG = ["http://127.0.0.1/cb", "http://localhost/cb", "https://client.example/cb"];

describe("item 11: redirect URI matching (ruling #61)", () => {
  it.each([
    ["http://127.0.0.1:49152/cb", true],
    ["http://localhost:61000/cb", true],
    ["http://127.0.0.1/cb", false], // loopback needs an explicit port, even when listed
    ["http://localhost/cb", false],
    ["http://127.0.0.1:49152/cb2", false], // other path
    ["http://127.0.0.1:49152/cb?x=1", false], // other query
    ["https://127.0.0.1:49152/cb", false], // https is not flexible
    ["http://127.0.0.1.nip.io:49152/cb", false], // look-alike host
    ["http://[::1]:49152/cb", false], // [::1] not registered
    ["http://user@127.0.0.1:49152/cb", false], // userinfo
    ["http://127.0.0.1:49152/cb#f", false], // fragment
    ["http://localhost.:49152/cb", false],
    ["https://client.example:8443/cb", false], // non-loopback: exact only
    ["https://client.example/cb", true],
  ])("%s -> %s", (uri, ok) => {
    expect(matchRedirectUri(REG, uri).ok).toBe(ok);
  });

  it("matches [::1] when registered, with any port", () => {
    expect(matchRedirectUri(["http://[::1]/cb"], "http://[::1]:5000/cb").ok).toBe(true);
  });

  it("marks loopback matches, and only those", () => {
    expect(matchRedirectUri(REG, "http://127.0.0.1:49152/cb").loopback).toBe(true);
    expect(matchRedirectUri(REG, "http://localhost:3000/cb").loopback).toBe(true);
    expect(matchRedirectUri(REG, "https://client.example/cb").loopback).toBe(false);
  });

  it("a registered URI with userinfo or fragment never gets port flexibility", () => {
    expect(matchRedirectUri(["http://u@127.0.0.1/cb"], "http://u@127.0.0.1:9/cb").ok).toBe(false);
  });
});

describe("fix round 2, item 6: loopback shape rules apply before the exact match", () => {
  const listed = (u: string) => matchRedirectUri([u], u);

  it.each([
    "http://127.0.0.1/cb",
    "http://localhost/cb",
    "http://[::1]/cb",
    "http://127.0.0.1:5000/cb#frag",
    "http://u@127.0.0.1:5000/cb",
    "http://u:p@localhost:5000/cb",
    "http://127.0.0.1:0/cb",
    "http://127.0.0.1:99999/cb",
    "http://127.0.0.1:/cb",
  ])("a listed loopback URI %s is refused", (u) => {
    expect(listed(u).ok).toBe(false);
  });

  it("a listed, well-formed loopback URI is accepted and gets the A3 flag", () => {
    expect(listed("http://127.0.0.1:5000/cb")).toEqual({ ok: true, loopback: true });
    expect(listed("http://[::1]:5000/cb")).toEqual({ ok: true, loopback: true });
    expect(listed("http://localhost:80/cb")).toEqual({ ok: true, loopback: true }); // :80 is an explicit port until ruled otherwise
  });

  it("a refused loopback URI is still flagged as loopback", () => {
    expect(listed("http://127.0.0.1/cb").loopback).toBe(true);
  });

  it("the port exception compares path and query as sent: URIs that normalise to the same value are different", () => {
    const reg = ["http://127.0.0.1:5000/cb"];
    for (const p of ["/./cb", "/a/../cb", "/cb/", "/CB", "/%63b", "//cb"]) {
      expect(matchRedirectUri(reg, `http://127.0.0.1:6000${p}`).ok, p).toBe(false);
    }
    expect(matchRedirectUri(["http://127.0.0.1:5000/cb?a=1"], "http://127.0.0.1:6000/cb?a=1").ok).toBe(true);
    expect(matchRedirectUri(["http://127.0.0.1:5000/cb?a=1"], "http://127.0.0.1:6000/cb?a=%31").ok).toBe(false);
  });

  it("host is compared as sent: an upper-case or look-alike host does not borrow another entry's port exception", () => {
    expect(matchRedirectUri(["http://127.0.0.1:5000/cb"], "http://LOCALHOST:6000/cb").ok).toBe(false);
    expect(matchRedirectUri(["http://localhost:5000/cb"], "http://LOCALHOST:6000/cb").ok).toBe(false);
  });

  it("userinfo cannot smuggle a loopback host in front of another one", () => {
    const m = matchRedirectUri(["http://127.0.0.1:5000/cb"], "http://127.0.0.1@evil.example:6000/cb");
    expect(m).toEqual({ ok: false, loopback: false });
  });

  it("an explicit default port is a port: http://localhost:80/cb matches itself and other ports of the same path", () => {
    expect(matchRedirectUri(["http://localhost:80/cb"], "http://localhost:80/cb").ok).toBe(true);
    expect(matchRedirectUri(["http://localhost:80/cb"], "http://localhost:6000/cb").ok).toBe(true);
  });
});

describe("fix round 3, item 3: loopback is decided by destination, not by spelling", () => {
  it.each([
    "http://[0:0:0:0:0:0:0:1]:8080/cb",
    "http://[0000:0000:0000:0000:0000:0000:0000:0001]:8080/cb",
    "http://[::ffff:127.0.0.1]:8080/cb",
    "http://2130706433:8080/cb",
    "http://0x7f000001:8080/cb",
    "http://0x7f.0.0.1:8080/cb",
    "http://0177.0.0.1:8080/cb",
    "http://127.1:8080/cb",
    "http://127.0.0.2:8080/cb",
    "http://127.255.255.254:8080/cb",
    "http://foo.localhost:8080/cb",
    "http://localhost.:8080/cb",
    "http:127.0.0.1:8080/cb",
    "http://127.0.0.1\\@evil.example:8080/cb",
  ])("%s is refused, flagged loopback, listed or not, and gets no port exception", (u) => {
    expect(matchRedirectUri([], u)).toEqual({ ok: false, loopback: true });
    expect(matchRedirectUri([u], u)).toEqual({ ok: false, loopback: true });
    expect(matchRedirectUri(["http://127.0.0.1/cb", "http://localhost/cb", "http://[::1]/cb"], u).ok).toBe(false);
  });

  it("the three accepted spellings still work, with the port exception", () => {
    expect(matchRedirectUri(["http://127.0.0.1/cb"], "http://127.0.0.1:5000/cb")).toEqual({ ok: true, loopback: true });
    expect(matchRedirectUri(["http://localhost/cb"], "http://localhost:5000/cb")).toEqual({ ok: true, loopback: true });
    expect(matchRedirectUri(["http://[::1]/cb"], "http://[::1]:5000/cb")).toEqual({ ok: true, loopback: true });
  });

  it("a non-loopback host is not touched", () => {
    expect(matchRedirectUri(["http://example.com:8080/cb"], "http://example.com:8080/cb")).toEqual({
      ok: true,
      loopback: false,
    });
    expect(matchRedirectUri([], "http://128.0.0.1:8080/cb")).toEqual({ ok: false, loopback: false });
  });
});

describe("item 11: loopback clients through /authorize and /token", () => {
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
    await registerClient(db.pool, { clientId: "loopy", name: "Loopy", redirectUris: ["http://127.0.0.1/cb"] });
  });

  const params = (redirect_uri: string, challenge: string) => ({
    client_id: "loopy",
    redirect_uri,
    code_challenge: challenge,
    code_challenge_method: "S256",
  });

  it("accepts another port, shows the A3 warning, and a different port at /token is invalid_grant", async () => {
    const cookie = await signIn(env.app);
    const { verifier, challenge } = pkce();
    const uri = "http://127.0.0.1:49152/cb";
    const consent = await openConsent(env.app, cookie, params(uri, challenge));
    expect(consent.res.statusCode).toBe(200);
    expect(consent.res.body).toContain("data-warning=\"a3\"");
    expect(consent.res.body).toMatch(/another program on this computer/i);
    const res = await decide(env.app, cookie, consent);
    const code = new URL(String(res.headers["location"])).searchParams.get("code") as string;
    const form = { grant_type: "authorization_code", code, client_id: "loopy", code_verifier: verifier };
    // (j) a different port at /token is refused
    const bad = await tokenRequest(env.app, { ...form, redirect_uri: "http://127.0.0.1:49153/cb" });
    expect(bad.statusCode).toBe(400);
    expect(bad.json().error).toBe("invalid_grant");
  });

  it("redeems with the exact URI", async () => {
    const cookie = await signIn(env.app);
    const { verifier, challenge } = pkce();
    const uri = "http://127.0.0.1:49152/cb";
    const code = new URL(
      String((await decide(env.app, cookie, await openConsent(env.app, cookie, params(uri, challenge)))).headers["location"]),
    ).searchParams.get("code") as string;
    const res = await tokenRequest(env.app, {
      grant_type: "authorization_code", code, client_id: "loopy", code_verifier: verifier, redirect_uri: uri,
    });
    expect(res.statusCode).toBe(200);
  });

  it.each(["http://127.0.0.1:49152/cb2", "https://127.0.0.1:49152/cb", "http://user@127.0.0.1:49152/cb"])(
    "refuses %s without redirecting to it",
    async (uri) => {
      const cookie = await signIn(env.app);
      const res = await env.app.inject({
        method: "GET",
        url: authorizeUrl(params(uri, pkce().challenge)),
        headers: { cookie },
      });
      expect(res.statusCode).toBe(400);
      expect(res.headers["location"]).toBeUndefined();
    },
  );

  it("a pre-registered public client with only a non-loopback redirect gets no A3 warning (it is A4, and says so, Kai I-F1)", async () => {
    await registerClient(db.pool, { clientId: "web", name: "Web", redirectUris: ["https://client.example/cb"] });
    const cookie = await signIn(env.app);
    const consent = await openConsent(env.app, cookie, {
      client_id: "web",
      redirect_uri: "https://client.example/cb",
      code_challenge: pkce().challenge,
      code_challenge_method: "S256",
    });
    expect(consent.res.statusCode).toBe(200);
    expect(consent.res.body).not.toContain('data-warning="a3"');
    expect(consent.res.body).toContain('data-warning="a4"');
    // #119: the address and the return address are on the same site here, so the warning must not say they differ.
    const text = consent.res.body.replace(/<[^>]*>/g, "").replace(/&#39;/g, "'");
    expect(text).toContain("This application's identity cannot be confirmed. Approve only if you started this sign-in yourself and trust it.");
    expect(text).not.toContain("different sites");
  });

  it("a pre-registered localhost client is A3 too", async () => {
    const cookie = await signIn(env.app);
    const consent = await openConsent(env.app, cookie, {
      client_id: CLIENT_ID,
      redirect_uri: "http://localhost:8080/cb",
      code_challenge: pkce().challenge,
      code_challenge_method: "S256",
    });
    expect(consent.res.body).toContain('data-warning="a3"');
  });
});
