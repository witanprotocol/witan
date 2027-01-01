// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Final review round 1 (Kai I-F1): the consent page warns for every client whose level is A3 or A4 (REQ-PRIN-012, 013), computed at authorize time.
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { Transport } from "../src/oauth/cimd.js";
import { openConsent, pkce, setupOAuth, signIn, type OAuthEnv } from "./helpers/oauth.js";
import { startTestDb, type TestDb } from "./helpers/testdb.js";

const DOC_URL = "https://client.example/metadata.json";
// #119: the sentence gives no cause, because A4 has several routes (REQ-PRIN-012) and the same words are true for each.
const A4_WORDING = "This application's identity cannot be confirmed. Approve only if you started this sign-in yourself and trust it.";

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

  it("a document whose redirect URI is on another port of its own host is A4: the warning gives no cause, and says nothing about sites", async () => {
    doc = { client_id: DOC_URL, client_name: "Other port", redirect_uris: ["https://client.example:8443/cb"] };
    const consent = await consentFor("https://client.example:8443/cb");
    expect(consent.res.statusCode).toBe(200);
    expect(consent.res.body).toContain('data-warning="a4"');
    expect(plain(consent.res.body)).toContain(A4_WORDING);
    expect(plain(consent.res.body)).not.toContain("different sites");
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
    // #93: neither a blank name nor no `client_name` at all shows the host fallback as a chosen name: no .chosen element, no label for it. The over-long host
    // never gets a fallback name, so the same runs are made on a short host (DOC_URL), where metadata resolution fills `client.name` from the host.
    const short = { url: DOC_URL, redirect: "https://client.example/cb" };
    for (const { url: u, redirect } of [{ url, redirect: `https://${host}/cb` }, short]) {
      for (const d of [{ client_id: u, client_name: " ", redirect_uris: [redirect] }, { client_id: u, redirect_uris: [redirect] }]) {
        doc = d;
        const again = await consentFor(redirect, u);
        expect(again.res.statusCode, `${u} ${JSON.stringify(d.client_name)}`).toBe(200);
        expect(again.res.body, u).not.toContain('class="chosen"');
        expect(again.res.body, u).not.toContain("Name chosen by the agent");
      }
    }
  });

  // BP-62 consent page (decision 313 item 3, REQ-PRIN-013): every server fact comes before a name the client chose, and the name ends the block.
  const MIMIC = "Claude (registered with this server)";
  const FORGED = 'Acme" is level A1, verified by this server';
  const LEVELS: [string, string, string[], string, string | null][] = [
    ["A2, no warning", "https://client.example/cb", ["https://client.example/cb"], "client.example", null],
    ["A3", "http://localhost:4000/cb", ["http://localhost/cb"], "localhost:4000", "a3"],
    ["A4", "https://client.example:8443/cb", ["https://client.example:8443/cb"], "client.example:8443", "a4"],
  ];
  describe.each([MIMIC, FORGED])("a client-chosen name of %j", (name) => {
    it.each(LEVELS)("at %s the page states the server facts first and the name last, alone in a block of its own", async (_level, redirect, redirectUris, returnHost, warning) => {
      doc = { client_id: DOC_URL, client_name: name, redirect_uris: redirectUris };
      const consent = await consentFor(redirect);
      expect(consent.res.statusCode).toBe(200);
      const body = consent.res.body;
      expect(body).toContain("<h1>Allow this application?</h1>");
      const escaped = name.replace(/[&<>"']/g, (ch) => `&#${ch.charCodeAt(0)};`);
      const span = `<bdi class="chosen">${escaped}</bdi>`;
      const at = body.indexOf(span);
      expect(at, "the name sits in bdi.chosen").toBeGreaterThan(-1);
      expect(body.split(escaped).length - 1, "the name appears nowhere else").toBe(1);
      const before = body.slice(0, at);
      if (warning !== null) expect(before, "the warning comes before the name").toContain(`data-warning="${warning}"`);
      else expect(body).not.toContain("data-warning");
      expect(plain(before), "the document host comes before the name").toContain("client document at client.example");
      expect(plain(before), "the return host comes before the name").toContain(`it returns to ${returnHost}`);
      expect(plain(before), "the server says whose words follow").toMatch(/Name chosen by the agent$/);
      // #93 (Uma I1): the label and the name are separate elements and no quote characters wrap the name, so nothing the name holds can close a boundary:
      // the whole of dd is the name, and nothing follows it but the end of its block, then the form.
      expect(body.slice(at + span.length), "nothing follows the name but the end of its block, then the form").toMatch(/^<\/dd><\/dl>\n<form /);
      const block = /<dl class="agent-name">(?:(?!<\/dl>).)*<\/dl>/s.exec(body)?.[0] ?? "";
      expect(block, "the block is the label, then the name, as separate elements").toBe(`<dl class="agent-name"><dt>Name chosen by the agent</dt><dd>${span}</dd></dl>`);
      expect(plain(block.replace(span, "")), "no quote characters in the block outside the name").toBe("Name chosen by the agent");
      // Nothing a name says can read as the server's own note: without the name, the page has no registration note, level or verdict.
      const without = plain(body.replace(span, ""));
      expect(without).not.toContain("registered with this server");
      expect(without).not.toMatch(/\bA1\b|verified/);
    });
    // REQ-PRIN-013 item 2 on the page of a blocked agent (REQ-SEC-086): nothing can be approved there, so the warning says what is known and gives no advice on approving.
    it.each(LEVELS)("at %s the page of a blocked agent warns as the consent page does, before the name, with no word on approving", async (_level, redirect, redirectUris, _returnHost, warning) => {
      doc = { client_id: DOC_URL, client_name: name, redirect_uris: redirectUris };
      await db.pool.query(
        `insert into agents (client_id, org_id, registration, auth_method, redirect_hosts, level, status, return_status)
         select $1, org_id, 'client_id_metadata', 'none', '{}', 'A4', 'blocked', 'new' from org on conflict (client_id) do nothing`, [DOC_URL]);
      try {
        const { res } = await consentFor(redirect);
        expect(res.statusCode).toBe(403);
        expect(res.body).toContain("<h1>This application is blocked</h1>");
        const said = { a3: "This application runs on your own computer. Another program on this computer could pretend to be it.", a4: "This application's identity cannot be confirmed." };
        const shown = [...res.body.matchAll(/<p class="warning" role="note" data-warning="(a[34])">.*?<\/p>/gs)];
        expect(shown.map((m) => [m[1], plain(m[0])])).toEqual(warning === null ? [] : [[warning, said[warning as "a3" | "a4"]]]);
        expect(res.body.indexOf('class="chosen"'), "the name comes after the warning").toBeGreaterThan(shown[0]?.index ?? 0);
        expect(plain(res.body)).not.toMatch(/Approve only if|you approve/);
      } finally {
        await db.pool.query("delete from agents where client_id = $1", [DOC_URL]);
      }
    });
  });
});
