// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// TC-AUTH cases (spec/security/conformance-cases.md section 5), written from the spec through HTTP only.
// A case the v0.1 slice-1 server cannot express (no seam route, no tool, no item) is an `it.skip` with the reason.
import { createSign, generateKeyPairSync } from "node:crypto";
import { afterEach, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { DEFAULT_CLIENT, type ServerAdapter } from "../adapter.js";
import { FIXTURE_DIRECTORY, type DirectoryFixture } from "../fixture.js";

type Claims = Record<string, unknown>;

const b64u = (v: unknown): string => Buffer.from(typeof v === "string" ? v : JSON.stringify(v)).toString("base64url");

function decode(jwt: string): { header: Claims; claims: Claims } {
  const [h, p] = jwt.split(".");
  if (!h || !p) throw new Error("not a JWT");
  return {
    header: JSON.parse(Buffer.from(h, "base64url").toString()) as Claims,
    claims: JSON.parse(Buffer.from(p, "base64url").toString()) as Claims,
  };
}

const NOW = (): Date => new Date();
const MINUTES = (n: number): number => n * 60_000;

export function authCases(get: () => ServerAdapter): void {
  const mcpUrl = (): URL => new URL("/mcp", get().baseUrl);

  /** tools/list with a bearer token, the cheapest authenticated call a slice-1 server answers. */
  const callMcp = (token?: string): Promise<Response> =>
    get().request("/mcp", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        accept: "application/json, text/event-stream",
        ...(token ? { authorization: `Bearer ${token}` } : {}),
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list", params: {} }),
    });

  const asMetadata = async (): Promise<Claims> =>
    (await (await get().request("/.well-known/oauth-authorization-server")).json()) as Claims;

  const refresh = (refreshToken: string): Promise<Response> =>
    get().tokenRequest({
      grant_type: "refresh_token",
      refresh_token: refreshToken,
      client_id: DEFAULT_CLIENT.clientId,
    });

  /** A rejected authorization request: an HTTP error, or a redirect that carries `error` and never a code. */
  const isRejected = (res: Response): boolean => {
    if (res.status >= 400) return true;
    const loc = res.headers.get("location");
    if (!loc) return false;
    const u = new URL(loc, "http://x");
    return u.searchParams.has("error") && !u.searchParams.has("code");
  };

  const reseed = (f: DirectoryFixture = FIXTURE_DIRECTORY): Promise<void> => get().seedDirectory(f);

  describe("TC-AUTH", () => {
    beforeAll(() => reseed());
    beforeEach(() => get().setClock(NOW()));
    afterEach(() => get().setClock(NOW()));

    it("TC-AUTH-001 no token", async () => {
      // REQ-SEC-001
      const res = await callMcp();
      expect(res.status).toBe(401);
      const challenge = res.headers.get("www-authenticate") ?? "";
      expect(challenge).toMatch(/^Bearer\b/i);
      expect(challenge).toMatch(/resource_metadata="?https?:\/\//);
    });

    it("TC-AUTH-002 wrong audience or issuer", async () => {
      // REQ-SEC-001: only brain-signed tokens whose audience is this endpoint are accepted.
      const { privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
      const forge = (alg: string, claims: Claims): string => {
        const head = `${b64u({ alg, typ: "JWT", kid: "unknown-key" })}.${b64u(claims)}`;
        if (alg === "none") return `${head}.`;
        return `${head}.${createSign("RSA-SHA256").update(head).sign(privateKey).toString("base64url")}`;
      };
      const iat = Math.floor(Date.now() / 1000);
      const good = { iss: get().baseUrl.origin, aud: mcpUrl().href, sub: "x", iat, exp: iat + 600, jti: "j" };
      for (const t of [
        forge("RS256", good), // unknown signing key, otherwise perfect claims
        forge("none", good), // unsigned
        forge("RS256", { ...good, iss: "https://login.microsoftonline.com/t1/v2.0" }), // foreign issuer
      ]) {
        expect((await callMcp(t)).status).toBe(401);
      }

      // A genuine brain token asked for another resource: refused at authorize, or issued and refused at /mcp.
      const cookie = await get().login("alice");
      const other = "https://other.example.test/mcp";
      const { res, verifier, cookie: c2 } = await get().authorize(cookie, DEFAULT_CLIENT, { resource: other });
      if (res.status === 200) {
        const loc = (await get().approve(c2, res)).headers.get("location");
        const code = loc ? new URL(loc).searchParams.get("code") : null;
        if (code) {
          const tok = await get().tokenRequest({
            grant_type: "authorization_code",
            code,
            redirect_uri: DEFAULT_CLIENT.redirectUri,
            client_id: DEFAULT_CLIENT.clientId,
            code_verifier: verifier,
          });
          if (tok.status === 200) {
            const access = ((await tok.json()) as { access_token: string }).access_token;
            expect(decode(access).claims["aud"]).not.toBe(mcpUrl().href);
            expect((await callMcp(access)).status).toBe(401);
          }
        }
      } else {
        expect(isRejected(res)).toBe(true);
      }
    });

    it("TC-AUTH-003 expired token", async () => {
      // REQ-SEC-008, REQ-SEC-001
      const t = await get().signIn("alice", DEFAULT_CLIENT);
      expect((await callMcp(t.access_token)).status).toBe(200);
      await get().setClock(new Date(Date.now() + MINUTES(16)));
      const res = await callMcp(t.access_token);
      expect(res.status).toBe(401);
      expect(await res.text()).not.toContain("tools");
    });

    it("TC-AUTH-004 access token lifetime and contents", async () => {
      // REQ-SEC-007, 008. The spec case says no scope in the token; REQ-SEC-007 says every token carries
      // `scope: witan`, so `scope` is allowed here and must equal "witan" (see TC-AUTH-025).
      const first = await get().signIn("alice", DEFAULT_CLIENT);
      const rotated = await (await refresh(first.refresh_token)).json();
      const forbidden = [
        "groups", "group", "roles", "role", "grants", "scopes", "scope_ids", "permissions", "wids", "memberships",
        "oid", "tid", "upn", "email", "preferred_username", "name", "username", "unique_name",
      ];
      for (const access of [first.access_token, (rotated as { access_token: string }).access_token]) {
        const { claims } = decode(access);
        const iat = claims["iat"] as number;
        const exp = claims["exp"] as number;
        expect(exp - iat).toBeLessThanOrEqual(900);
        expect(exp).toBeGreaterThan(iat);
        for (const k of ["iss", "aud", "sub", "client_id", "org", "sid", "iat", "exp", "jti"]) {
          expect(claims, `claim ${k}`).toHaveProperty(k);
        }
        expect(claims["aud"]).toBe(mcpUrl().href);
        expect(claims["client_id"]).toBe(DEFAULT_CLIENT.clientId);
        const sub = String(claims["sub"]);
        expect(sub).not.toBe("alice");
        expect(sub).not.toContain("@");
        expect(sub).not.toBe(String(claims["sid"]));
        for (const k of forbidden) expect(claims, `claim ${k}`).not.toHaveProperty(k);
        const extra = Object.keys(claims).filter(
          (k) => !["iss", "aud", "sub", "client_id", "org", "sid", "iat", "exp", "jti", "scope", "nbf"].includes(k),
        );
        expect(extra, `unexpected claims ${extra.join(",")}`).toEqual([]);
        expect(claims["scope"]).toBe("witan");
      }
    });

    it.skip("TC-AUTH-006 built-in group removal takes effect on the next request", () => {
      // REQ-SEC-014. Skipped: the seam has no route that changes one membership (seed-directory replaces every
      // person, so the principal changes), and a slice-1 server has no item or tool whose result could show the
      // removal. Needs a seam route for membership changes and brain_get on F1.
    });

    it("TC-AUTH-010 deleted users are cut off", async () => {
      // REQ-SEC-009 (deleted variant). Deleting alice is a reseed without her.
      const t = await get().signIn("alice", DEFAULT_CLIENT);
      expect((await refresh(t.refresh_token).then((r) => r.status))).toBe(200);
      const live = await get().signIn("alice", DEFAULT_CLIENT);
      await reseed({ ...FIXTURE_DIRECTORY, users: FIXTURE_DIRECTORY.users.filter((u) => u.username !== "alice") });
      try {
        const res = await refresh(live.refresh_token);
        expect(res.status).toBeGreaterThanOrEqual(400);
        expect(await res.text()).not.toContain("access_token");
        expect((await callMcp(live.access_token)).status).toBe(401);
      } finally {
        await reseed();
      }
    });

    it.skip("TC-AUTH-010 disabled and revoked users are cut off", () => {
      // REQ-SEC-009. Skipped: no seam route disables a user or revokes sessions (the Entra "revoke sign-in
      // sessions" variant is out of scope for the built-in directory).
    });

    it("TC-AUTH-012 refresh token rotation and reuse detection", async () => {
      // REQ-SEC-015
      const t = await get().signIn("alice", DEFAULT_CLIENT);
      const r1 = await refresh(t.refresh_token);
      expect(r1.status).toBe(200);
      const t2 = (await r1.json()) as { refresh_token: string; access_token: string };
      expect(t2.refresh_token).toBeTruthy();
      expect(t2.refresh_token).not.toBe(t.refresh_token);

      const reuse = await refresh(t.refresh_token);
      expect(reuse.status).toBe(400);
      expect(((await reuse.json()) as { error: string }).error).toBe("invalid_grant");

      // The whole session family is revoked: the newer refresh token stops working too.
      const after = await refresh(t2.refresh_token);
      expect(after.status).toBeGreaterThanOrEqual(400);
      expect(await after.text()).not.toContain("access_token");
    });

    it.skip("TC-AUTH-012 refresh tokens, codes and session ids are stored only as hashes", () => {
      // REQ-SEC-015. Skipped: needs the inspection hook or a store dump; the seam has neither.
    });

    it("TC-AUTH-014 CIMD validation: client_id URLs that resolve to internal targets", async () => {
      // REQ-SEC-005 (case variant c). Each request must be rejected quickly, without a consent page.
      const cookie = await get().login("alice");
      const targets = [
        "https://127.0.0.1/client.json",
        "https://localhost/client.json",
        "https://10.0.0.1/client.json",
        "https://192.168.1.1/client.json",
        "https://172.16.0.1/client.json",
        "https://169.254.169.254/latest/meta-data",
        "https://[::1]/client.json",
        "http://example.com/client.json", // CIMD client_id URLs are HTTPS only
      ];
      for (const clientId of targets) {
        const started = Date.now();
        const { res } = await get().authorize(cookie, { clientId, redirectUri: "https://127.0.0.1/cb" });
        expect(res.status, clientId).not.toBe(200);
        expect(isRejected(res), clientId).toBe(true);
        expect(Date.now() - started, `${clientId} hung`).toBeLessThan(10_000);
        // An unverifiable client must not get a redirect back to its own redirect URI.
        expect(res.headers.get("location") ?? "", clientId).not.toContain("https://127.0.0.1/cb");
      }
    });

    it.skip("TC-AUTH-014 CIMD validation: document mismatch, unlisted redirect, oversized or slow document", () => {
      // REQ-SEC-005 (variants a, b, d). Skipped: needs a CIMD document the server under test can fetch, and the
      // seam offers no hosted-document route. The built-in test client is pre-registered.
    });

    it("TC-AUTH-015 dynamic registration is off by default", async () => {
      // REQ-SEC-004
      const meta = await asMetadata();
      expect(meta).not.toHaveProperty("registration_endpoint");
      const res = await get().request("/register", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ redirect_uris: ["https://client.example.test/cb"], client_name: "dcr" }),
      });
      expect(res.status).toBeGreaterThanOrEqual(400);
      expect(res.status).not.toBe(201);
    });

    it("TC-AUTH-017 metadata and PKCE", async () => {
      // REQ-SEC-003, 005
      const meta = await asMetadata();
      expect(meta["client_id_metadata_document_supported"]).toBe(true);
      expect(meta["token_endpoint_auth_methods_supported"]).toEqual(expect.arrayContaining(["none"]));
      expect(meta["code_challenge_methods_supported"]).toEqual(["S256"]);
      expect(meta["authorization_response_iss_parameter_supported"]).toBe(true);

      const cookie = await get().login("alice");
      const noPkce = await get().authorize(cookie, DEFAULT_CLIENT, { code_challenge: null, code_challenge_method: null });
      expect(isRejected(noPkce.res)).toBe(true);
      const plain = await get().authorize(cookie, DEFAULT_CLIENT, { code_challenge_method: "plain" });
      expect(isRejected(plain.res)).toBe(true);
      const noMethod = await get().authorize(cookie, DEFAULT_CLIENT, { code_challenge_method: null });
      expect(isRejected(noMethod.res)).toBe(true);

      // A good request returns `iss` on the authorization response.
      const { res, cookie: c2 } = await get().authorize(cookie, DEFAULT_CLIENT);
      expect(res.status).toBe(200);
      const decided = await get().approve(c2, res);
      const loc = new URL(decided.headers.get("location") ?? "http://x");
      expect(loc.searchParams.get("code")).toBeTruthy();
      expect(loc.searchParams.get("iss")).toBe(meta["issuer"]);
    });

    it.skip("TC-AUTH-017 private_key_jwt is advertised", () => {
      // REQ-SEC-003. Known skip: private_key_jwt not built yet, decision #62. The server no longer advertises it.
    });

    it("TC-AUTH-018 no tokens without a human", async () => {
      // REQ-PRIN-014
      const meta = await asMetadata();
      expect(meta["grant_types_supported"]).not.toContain("client_credentials");
      for (const extra of [
        {} as Record<string, string>,
        { client_secret: "conformance-secret" },
        { scope: "witan" },
      ]) {
        const res = await get().tokenRequest({
          grant_type: "client_credentials",
          client_id: DEFAULT_CLIENT.clientId,
          ...extra,
        });
        expect(res.status).toBeGreaterThanOrEqual(400);
        expect(await res.text()).not.toContain("access_token");
      }
      const basic = await get().request("/token", {
        method: "POST",
        headers: {
          "content-type": "application/x-www-form-urlencoded",
          authorization: `Basic ${Buffer.from(`${DEFAULT_CLIENT.clientId}:conformance-secret`).toString("base64")}`,
        },
        body: new URLSearchParams({ grant_type: "client_credentials" }),
      });
      expect(basic.status).toBeGreaterThanOrEqual(400);
      expect(await basic.text()).not.toContain("access_token");
    });

    it("TC-AUTH-019 identity is not the account name", async () => {
      // REQ-PRIN-003, 004. The built-in directory has no email field, so the case is run on the username:
      // alice is deleted, a new user takes the same username, and must get a new person handle.
      const before = decode((await get().signIn("alice", DEFAULT_CLIENT)).access_token).claims["sub"];
      await reseed({ ...FIXTURE_DIRECTORY, users: FIXTURE_DIRECTORY.users.filter((u) => u.username !== "alice") });
      try {
        await reseed(FIXTURE_DIRECTORY);
        const after = decode((await get().signIn("alice", DEFAULT_CLIENT)).access_token).claims["sub"];
        expect(typeof after).toBe("string");
        expect(after).not.toBe(before);
        expect(after).not.toBe("alice");
      } finally {
        await reseed();
      }
      // Two users never share a handle.
      const bob = decode((await get().signIn("bob", DEFAULT_CLIENT)).access_token).claims["sub"];
      const alice = decode((await get().signIn("alice", DEFAULT_CLIENT)).access_token).claims["sub"];
      expect(bob).not.toBe(alice);
    });

    it.skip("TC-AUTH-019 changing a directory email does not change access or handle", () => {
      // REQ-PRIN-003, 004. Skipped: the built-in directory seed has no email or UPN, and no seam route edits a user.
    });

    it.skip("TC-AUTH-021 client self-description does not change the agent", () => {
      // REQ-PRIN-010. Skipped: needs the agent registry fixture (newbie), items and brain_get, none of which a
      // slice-1 server has; the test client is a single pre-registered client.
    });

    it("TC-AUTH-023 sign-out revokes at once", async () => {
      // REQ-SEC-016
      const { tokens, cookie } = await get().signInKeepingSession("alice", DEFAULT_CLIENT);
      expect((await callMcp(tokens.access_token)).status).toBe(200);
      const out = await get().signOut(cookie);
      expect(out.status).toBeLessThan(400);
      expect((await callMcp(tokens.access_token)).status).toBe(401);
      // The refresh token of that session is dead too.
      expect((await refresh(tokens.refresh_token)).status).toBeGreaterThanOrEqual(400);
    });

    it("TC-AUTH-024 absolute session lifetime", async () => {
      // REQ-SEC-015: default 24 hours.
      const t0 = Date.now();
      const { tokens, cookie } = await get().signInKeepingSession("alice", DEFAULT_CLIENT);
      await get().setClock(new Date(t0 + MINUTES(60)));
      const r1 = await refresh(tokens.refresh_token);
      expect(r1.status, "refresh inside the lifetime").toBe(200);
      const next = ((await r1.json()) as { refresh_token: string }).refresh_token;

      await get().setClock(new Date(t0 + MINUTES(24 * 60 + 1)));
      const late = await refresh(next);
      expect(late.status).toBeGreaterThanOrEqual(400);
      expect(await late.text()).not.toContain("access_token");

      // The human is sent to sign in again: the old page session no longer authorizes.
      const { res } = await get().authorize(cookie, DEFAULT_CLIENT);
      expect(res.status).not.toBe(200);
      expect(res.headers.get("location") ?? "").toContain("/signin");
    });

    it("TC-AUTH-025 one fixed OAuth scope", async () => {
      // REQ-SEC-007, 058; REQ-TOOL-010. One deployment is under test, so the "D1 and D2" comparison is not made.
      const prm = (await (await get().request("/.well-known/oauth-protected-resource")).json()) as Claims;
      expect(prm["scopes_supported"]).toEqual(["witan"]);

      const challenge = (await callMcp()).headers.get("www-authenticate") ?? "";
      expect(challenge).toMatch(/scope="witan"/);
      expect(challenge).not.toContain("offline_access");
      expect(JSON.stringify(prm)).not.toContain("offline_access");
      expect(JSON.stringify(await asMetadata())).not.toContain("offline_access");

      for (const scope of [null, "witan", "read", "admin", "S-fin", "read admin S-fin", "offline_access", "witan offline_access"]) {
        const t = await get().signIn("alice", DEFAULT_CLIENT, { scope });
        expect(t.scope, `token response for scope=${String(scope)}`).toBe("witan");
        expect(decode(t.access_token).claims["scope"], `access token for scope=${String(scope)}`).toBe("witan");
        // Holding the one scope grants nothing extra and is never refused as insufficient_scope.
        const res = await callMcp(t.access_token);
        expect(res.status).toBe(200);
      }

      // The consent page offers no scope choice.
      const cookie = await get().login("alice");
      const { res } = await get().authorize(cookie, DEFAULT_CLIENT, { scope: "witan admin" });
      expect(res.status).toBe(200);
      const html = await res.text();
      expect(html).not.toMatch(/<input[^>]+type="(checkbox|radio)"/i);
      expect(html).not.toMatch(/<select\b/i);
      expect(html).not.toMatch(/<input(?![^>]*type="hidden")[^>]*name="scope"/i);
    });

    it.skip("TC-AUTH-025 every tool call with a valid token never returns insufficient_scope", () => {
      // REQ-TOOL-010. Skipped: a slice-1 server lists zero tools, so there is no tool to call.
    });
  });
}
