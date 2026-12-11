// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Final review round 1 (Kai I-F1): the consent page warns for every client whose level is A3 or A4 (REQ-PRIN-012, 013), computed at authorize time.
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { Transport } from "../src/oauth/cimd.js";
import { openConsent, pkce, setupOAuth, signIn, type OAuthEnv } from "./helpers/oauth.js";
import { startTestDb, type TestDb } from "./helpers/testdb.js";

const DOC_URL = "https://client.example/metadata.json";
const A4_WORDING = "This application's address and its sign-in return address are on different sites. Approve only if you trust it.";

describe("the consent page warns for A3 and A4 (Kai I-F1)", () => {
  let db: TestDb;
  let env: OAuthEnv;
  let doc: Record<string, unknown> = {};
  const transport: Transport = async () => ({ status: 200, body: Buffer.from(JSON.stringify(doc)) });

  beforeAll(async () => {
    db = await startTestDb();
    env = await setupOAuth(db, undefined, { lookup: async () => ["93.184.216.34"], transport });
  });
  afterAll(async () => {
    await env?.app.close();
    await db.stop();
  });

  const consentFor = async (redirect_uri: string, client_id = DOC_URL) => {
    const cookie = await signIn(env.app);
    return openConsent(env.app, cookie, { client_id, redirect_uri, code_challenge: pkce().challenge, code_challenge_method: "S256" });
  };
  const plain = (body: string): string => body.replace(/<[^>]*>/g, "").replace(/&#39;/g, "'");

  it("a document whose redirect URI is on another port of its own host is A4: the warning names the different sites", async () => {
    doc = { client_id: DOC_URL, client_name: "Other port", redirect_uris: ["https://client.example:8443/cb"] };
    const consent = await consentFor("https://client.example:8443/cb");
    expect(consent.res.statusCode).toBe(200);
    expect(consent.res.body).toContain('data-warning="a4"');
    expect(plain(consent.res.body)).toContain(A4_WORDING);
    expect(consent.res.body).not.toContain('data-warning="a3"');
  });

  it("a document that mixes a loopback and an https redirect URI is A4 even when the loopback one is used", async () => {
    doc = { client_id: DOC_URL, client_name: "Mixed", redirect_uris: ["http://localhost/cb", "https://client.example/cb"] };
    for (const uri of ["http://localhost:4000/cb", "https://client.example/cb"]) {
      const consent = await consentFor(uri);
      expect(consent.res.statusCode, uri).toBe(200);
      expect(consent.res.body, uri).toContain('data-warning="a4"');
      expect(consent.res.body, uri).not.toContain('data-warning="a3"');
    }
  });

  it("a document with only https redirect URIs on its own origin is A2 and gets no warning", async () => {
    doc = { client_id: DOC_URL, client_name: "Own origin", redirect_uris: ["https://client.example/cb"] };
    const consent = await consentFor("https://client.example/cb");
    expect(consent.res.statusCode).toBe(200);
    expect(consent.res.body).not.toContain("data-warning");
  });

  it("a document with only loopback redirect URIs is A3 and keeps its warning", async () => {
    doc = { client_id: DOC_URL, client_name: "Local", redirect_uris: ["http://localhost/cb"] };
    const consent = await consentFor("http://localhost:4000/cb");
    expect(consent.res.body).toContain('data-warning="a3"');
  });

  it("TC-AUTH-058 (b3): a document with no name on a host over 200 code points is named by no part of its host, and the host is still shown as its address", async () => {
    const host = `c.${"a".repeat(63)}.${"a".repeat(63)}.${"a".repeat(63)}.example`;
    const url = `https://${host}/metadata.json`;
    doc = { client_id: url, client_name: " ", redirect_uris: [`https://${host}/cb`] };
    const consent = await consentFor(`https://${host}/cb`, url);
    expect(consent.res.statusCode).toBe(200);
    expect(consent.res.body).toContain("<h1>Allow this application?</h1>");
    expect(plain(consent.res.body)).toContain(`This application (client document at ${host}) asks to connect`);
  });
});
