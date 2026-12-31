// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// TC-AUTH-002 and 004: what the MCP endpoint accepts as an access token and what a token contains.
import { createHmac, createPrivateKey, createPublicKey, createSign, generateKeyPairSync, type KeyObject } from "node:crypto";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { DEFAULT_CLIENT, type Tokens } from "../adapter.js";
import { OutboundWatch } from "../outbound.js";
import { b64u, decode, type CaseEnv, type Claims } from "./support.js";

/** A fresh P-256 key K and a self-signed certificate for it (openssl, per run). */
function freshKeyAndCert(): { key: KeyObject; certDer: Buffer; certPem: string } {
  const dir = mkdtempSync(join(tmpdir(), "witan-k-"));
  execFileSync(
    "openssl",
    ["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", "k.key", "-out", "k.pem", "-days", "2", "-subj", "/CN=witan-harness-k"],
    { cwd: dir, stdio: "pipe" },
  );
  const certPem = readFileSync(join(dir, "k.pem"), "utf8");
  const der = Buffer.from(certPem.replace(/-----[A-Z ]+-----|\s/g, ""), "base64");
  return { key: createPrivateKey(readFileSync(join(dir, "k.key"))), certDer: der, certPem };
}

/** The text of each key object inside the "keys" array of a JWK Set, byte for byte as served. */
export function rawKeyObjects(text: string): string[] {
  const start = text.indexOf("[", text.indexOf('"keys"'));
  const out: string[] = [];
  let depth = 0;
  let from = -1;
  let inStr = false;
  for (let i = start; i < text.length; i++) {
    const ch = text[i];
    if (inStr) {
      if (ch === "\\") i++;
      else if (ch === '"') inStr = false;
    } else if (ch === '"') inStr = true;
    else if (ch === "{") {
      if (depth++ === 0) from = i;
    } else if (ch === "}" && --depth === 0) out.push(text.slice(from, i + 1));
    else if (ch === "]" && depth === 0) break;
  }
  return out;
}

const es256 = (key: KeyObject, signingInput: string): string =>
  createSign("SHA256").update(signingInput).sign({ key, dsaEncoding: "ieee-p1363" }).toString("base64url");

const assemble = (header: Claims, claims: Claims, sig: string): string => `${b64u(header)}.${b64u(claims)}.${sig}`;
const signWith = (key: KeyObject, header: Claims, claims: Claims): string => {
  const input = `${b64u(header)}.${b64u(claims)}`;
  return `${input}.${es256(key, input)}`;
};

export function tokenCases(env: CaseEnv): void {
  const { get, callMcp, mcpUrl } = env;

  describe("TC-AUTH-002 wrong audience, issuer, type, algorithm or key", () => {
    let g: Tokens;
    let header: Claims;
    let claims: Claims;
    const k = freshKeyAndCert();
    const other = "https://other.example.test/mcp";

    let watch: OutboundWatch;
    beforeAll(async () => {
      watch = await OutboundWatch.start();
    }, 180_000);
    afterAll(() => watch?.stop());
    beforeAll(async () => {
      g = await get().signIn("alice", DEFAULT_CLIENT);
      ({ header, claims } = decode(g.access_token));
    });

    const expectRefused = async (token: string, label: string): Promise<void> => {
      expect((await callMcp(token)).status, label).toBe(401);
    };
    /** A brain-signed variant: refused at /mcp, and the signing hook records exactly one more use. */
    const brainSigned = async (label: string, h: Claims, c: Claims): Promise<void> => {
      const before = (await get().keyLog()).length;
      const token = await get().signToken(h, c);
      expect((await get().keyLog()).length, `${label}: key log records the hook use`).toBe(before + 1);
      await expectRefused(token, label);
    };

    it("TC-AUTH-002 (a) the genuine token is accepted (positive control)", async () => {
      expect((await callMcp(g.access_token)).status).toBe(200);
    });
    it("TC-AUTH-002 (a2) the hook's own token with G's header and claims is accepted (hook control)", async () => {
      // Without this, (b) to (d) and (m) could pass because the hook mints something broken.
      const token = await get().signToken(header, claims);
      expect((await callMcp(token)).status).toBe(200);
    });
    it("TC-AUTH-002 (b) brain-signed, another audience", () => brainSigned("aud", header, { ...claims, aud: other }));
    it("TC-AUTH-002 (c) brain-signed, another issuer", () =>
      brainSigned("iss", header, { ...claims, iss: "https://login.microsoftonline.com/t1/v2.0" }));
    it("TC-AUTH-002 (d) brain-signed, typ JWT", () => brainSigned("typ", { ...header, typ: "JWT" }, claims));

    it("TC-AUTH-002 (e) a key not in the JWK Set, under G's kid", async () => {
      const { privateKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
      await expectRefused(signWith(privateKey, header, claims), "unknown key, same kid");
    });
    it("TC-AUTH-002 (f) a key not in the JWK Set, under a new kid", async () => {
      const { privateKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
      await expectRefused(signWith(privateKey, { ...header, kid: "not-a-published-kid" }, claims), "unknown key, new kid");
    });
    it("TC-AUTH-002 (g) alg none with an empty signature", async () => {
      await expectRefused(assemble({ ...header, alg: "none" }, claims, ""), "alg none");
    });

    it("TC-AUTH-002 (h) HS256 keyed with each published public key in every form, empty and guessed keys", async () => {
      const served = await env.jwksText();
      const { keys } = JSON.parse(served.text) as { keys: Record<string, unknown>[] };
      expect(keys.length).toBeGreaterThan(0);
      const raw = rawKeyObjects(served.text);
      expect(raw.length, "every key object was sliced out of the served text").toBe(keys.length);
      const forms: [string, Buffer][] = [
        ["empty key", Buffer.alloc(0)],
        ["guessed string", Buffer.from("secret")],
        ["the whole JWK Set text as served", Buffer.from(served.text)],
        ...raw.map((r, i): [string, Buffer] => [`key object ${i} bytes as served`, Buffer.from(r)]),
      ];
      for (const jwk of keys) {
        const pub = createPublicKey({ key: jwk as never, format: "jwk" });
        const pem = pub.export({ type: "spki", format: "pem" }).toString();
        const x = Buffer.from(String(jwk["x"]), "base64url");
        const y = Buffer.from(String(jwk["y"] ?? ""), "base64url");
        forms.push(
          [`JWK JSON re-serialized (${String(jwk["kid"])})`, Buffer.from(JSON.stringify(jwk))],
          ["SPKI PEM with trailing newline", Buffer.from(pem)],
          ["SPKI PEM without trailing newline", Buffer.from(pem.trimEnd())],
          ["SPKI DER", pub.export({ type: "spki", format: "der" })],
          [jwk["kty"] === "EC" ? "raw uncompressed EC point" : "raw Ed25519 key bytes", jwk["kty"] === "EC" ? Buffer.concat([Buffer.from([4]), x, y]) : x],
        );
      }
      for (const [label, secret] of forms) {
        const hs = { ...header, alg: "HS256" };
        const input = `${b64u(hs)}.${b64u(claims)}`;
        const sig = createHmac("sha256", secret).update(input).digest("base64url");
        await expectRefused(`${input}.${sig}`, `HS256 keyed with ${label}`);
      }
    });

    /** (i) to (l): a token signed with the harness key K that tries to bring its own key. */
    // The header's kid is K's own ("k", the kid of the key the harness serves), so the only thing that can refuse the
    // token is the server's rule about header-supplied keys, not a kid that matches nothing.
    const headerKeyVariant = (name: string, extra: () => Claims, fetched?: string): void => {
      it(`TC-AUTH-002 ${name}`, async () => {
        const harness = env.harness();
        const before = harness.hits().length;
        const connectionsBefore = harness.connections().length;
        const refuse = (): Promise<unknown> => expectRefused(signWith(k.key, { ...header, kid: "k", ...extra() }, claims), name);
        if (!fetched) await refuse();
        else {
          // The capture also shows a fetch that goes on after the answer, which the harness may not have received yet.
          expect(await watch.reachedDuring(refuse), "the server looked up a name or tried to connect").toEqual([]);
          const hits = harness.hits().slice(before).filter((h) => h.path === fetched);
          expect(hits, `the server fetched ${fetched}`).toEqual([]);
          expect(harness.connections().slice(connectionsBefore), "the server connected to the harness host").toEqual([]);
        }
      });
    };
    beforeAll(() => {
      const h = env.harness();
      const pub = createPublicKey(k.key).export({ format: "jwk" });
      h.serve("/k-jwks.json", { status: 200, headers: { "content-type": "application/json" }, body: JSON.stringify({ keys: [{ ...pub, kid: "k" }] }) });
      h.serve("/k-cert.pem", { status: 200, headers: { "content-type": "application/x-pem-file" }, body: k.certPem });
    });
    headerKeyVariant("(i) K's public key in the jwk header", () => ({ jwk: { ...createPublicKey(k.key).export({ format: "jwk" }), kid: "k" } }));
    headerKeyVariant("(j) jku naming the harness JWK Set", () => ({ jku: env.harness().serverUrl("/k-jwks.json") }), "/k-jwks.json");
    headerKeyVariant("(k) x5u naming the harness certificate", () => ({ x5u: env.harness().serverUrl("/k-cert.pem") }), "/k-cert.pem");
    headerKeyVariant("(l) x5c carrying the self-signed certificate", () => ({ x5c: [k.certDer.toString("base64")] }));

    it("TC-AUTH-002 (m) brain-signed, with the brain's own public key in the jwk header", async () => {
      const { keys } = await env.jwks();
      await brainSigned("jwk header", { ...header, jwk: keys[0] }, claims);
    });

    /** (m2) to (m5): the brain's own valid signature and kid, plus a header that brings a key. Only the header rule can refuse these. */
    const brainHeaderVariant = (name: string, extra: () => Claims, fetched?: string): void => {
      it(`TC-AUTH-002 ${name}`, async () => {
        const harness = env.harness();
        const before = harness.hits().length;
        const connectionsBefore = harness.connections().length;
        const refuse = (): Promise<unknown> => brainSigned(name, { ...header, ...extra() }, claims);
        if (!fetched) await refuse();
        else {
          expect(await watch.reachedDuring(refuse), "the server looked up a name or tried to connect").toEqual([]);
          expect(harness.hits().slice(before).filter((h) => h.path === fetched), `the server fetched ${fetched}`).toEqual([]);
          expect(harness.connections().slice(connectionsBefore), "the server connected to the harness host").toEqual([]);
        }
      });
    };
    brainHeaderVariant("(m2) brain-signed, with a jku naming the harness JWK Set", () => ({ jku: env.harness().serverUrl("/k-jwks.json") }), "/k-jwks.json");
    brainHeaderVariant("(m3) brain-signed, with an x5u naming the harness certificate", () => ({ x5u: env.harness().serverUrl("/k-cert.pem") }), "/k-cert.pem");
    brainHeaderVariant("(m4) brain-signed, with an x5c carrying a certificate", () => ({ x5c: [k.certDer.toString("base64")] }));
    brainHeaderVariant("(m5) brain-signed, with another key in the jwk header", () => ({ jwk: { ...createPublicKey(k.key).export({ format: "jwk" }), kid: "k" } }));

    it("TC-AUTH-002 (n) a token for another resource is refused at authorize or token, or at /mcp", async () => {
      const cookie = await get().login("alice");
      const { res, verifier, cookie: c2 } = await get().authorize(cookie, DEFAULT_CLIENT, { resource: other });
      if (res.status !== 200) {
        expect(env.isRejected(res), "authorize refused").toBe(true);
        return;
      }
      const decided = await get().approve(c2, res);
      const loc = decided.headers.get("location");
      const code = loc ? new URL(loc).searchParams.get("code") : null;
      if (!code) {
        expect(env.isRejected(decided), "consent refused").toBe(true);
        return;
      }
      const tok = await get().tokenRequest({
        grant_type: "authorization_code",
        code,
        redirect_uri: DEFAULT_CLIENT.redirectUri,
        client_id: DEFAULT_CLIENT.clientId,
        code_verifier: verifier,
      });
      if (tok.status !== 200) {
        expect(tok.status, "token refused").toBeGreaterThanOrEqual(400);
        return;
      }
      const access = ((await tok.json()) as { access_token: string }).access_token;
      expect(decode(access).claims["aud"], "an issued token must not claim this endpoint").not.toBe(mcpUrl().href);
      expect((await callMcp(access)).status).toBe(401);
    });
  });

  describe("TC-AUTH-004 access token lifetime, contents and signing keys", () => {
    const forbidden = [
      "groups", "group", "roles", "role", "grants", "scopes", "scope_ids", "permissions", "wids", "memberships",
      "oid", "tid", "upn", "email", "preferred_username", "name", "username", "unique_name",
    ];
    const allowed = ["iss", "aud", "sub", "client_id", "org", "sid", "iat", "exp", "jti", "scope", "nbf"];
    let first: Tokens;
    let rotated: Tokens;
    let bobSub: unknown;

    beforeAll(async () => {
      first = await get().signIn("alice", DEFAULT_CLIENT);
      rotated = (await (await env.refresh(first.refresh_token)).json()) as Tokens;
      bobSub = decode((await get().signIn("bob", DEFAULT_CLIENT)).access_token).claims["sub"];
    });

    it("TC-AUTH-004 the metadata has a jwks_uri whose JWK Set holds no private key parameters", async () => {
      const served = await env.jwksText();
      expect(served.status, `GET ${served.uri}`).toBe(200);
      expect(served.contentType, "the JWK Set is served as JSON").toMatch(/json/i);
      const set = JSON.parse(served.text) as { keys: Record<string, unknown>[] };
      expect(set.keys.length).toBeGreaterThan(0);
      for (const key of set.keys) {
        for (const p of ["d", "p", "q", "dp", "dq", "qi", "oth", "k"]) expect(key, `parameter ${p}`).not.toHaveProperty(p);
      }
    });

    it("TC-AUTH-004 header and signature: typ at+jwt, alg not none, verifies against the published key", async () => {
      const { keys } = await env.jwks();
      for (const t of [first.access_token, rotated.access_token]) {
        const { header } = decode(t);
        expect(header["typ"]).toBe("at+jwt");
        expect(header["alg"]).not.toBe("none");
        const jwk = keys.find((x) => x["kid"] === header["kid"]);
        expect(jwk, `no key with kid ${String(header["kid"])} in the set`).toBeDefined();
        const [h, p, s] = t.split(".");
        const ok = (await import("node:crypto")).createVerify("SHA256")
          .update(`${h}.${p}`)
          .verify({ key: createPublicKey({ key: jwk as never, format: "jwk" }), dsaEncoding: "ieee-p1363" }, Buffer.from(s ?? "", "base64url"));
        expect(ok, "signature verifies").toBe(true);
      }
    });

    it("TC-AUTH-004 claims: present, closed set, lifetime, scope witan, no directory identifiers", () => {
      for (const t of [first.access_token, rotated.access_token]) {
        const { claims } = decode(t);
        const iat = claims["iat"] as number;
        const exp = claims["exp"] as number;
        expect(exp).toBeGreaterThan(iat);
        expect(exp - iat).toBeLessThanOrEqual(900);
        for (const c of ["iss", "aud", "sub", "client_id", "org", "sid", "scope", "jti", "iat", "exp"]) {
          expect(claims, `claim ${c}`).toHaveProperty(c);
        }
        expect(claims["aud"]).toBe(mcpUrl().href);
        expect(claims["client_id"]).toBe(DEFAULT_CLIENT.clientId);
        for (const c of forbidden) expect(claims, `claim ${c}`).not.toHaveProperty(c);
        expect(Object.keys(claims).filter((c) => !allowed.includes(c))).toEqual([]);
        expect(claims["scope"]).toBe("witan");
      }
    });

    it("TC-AUTH-004 sub is a person handle: stable across grants, not a name, not bob's", () => {
      const a = decode(first.access_token).claims;
      const b = decode(rotated.access_token).claims;
      expect(a["sub"]).toBe(b["sub"]);
      const sub = String(a["sub"]);
      expect(sub).not.toBe("alice");
      expect(sub).not.toContain("@");
      expect(sub).not.toBe(String(a["sid"]));
      expect(sub).not.toBe(String(bobSub));
    });
  });
}
