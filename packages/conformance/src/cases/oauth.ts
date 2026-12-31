// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// TC-AUTH-017 (metadata and PKCE), 018 (no tokens without a human), 029 (client authentication, interim part),
// 031 (password length, setup path), 033 (random organisation identifiers), 034 (the release image) and 036 (harness trust anchor, identity provider).
import { execFile, spawn } from "node:child_process";
import { generateKeyPairSync, createSign, randomBytes, type KeyObject } from "node:crypto";
import { promisify } from "node:util";
import { describe, expect, it } from "vitest";
import { DEFAULT_CLIENT, HttpAdapter, type TestClient, type Tokens } from "../adapter.js";
import { FIXTURE_DIRECTORY } from "../fixture.js";
import { OutboundWatch } from "../outbound.js";
import { OPERATOR_ENTRY, SHIPPED_ENTRY_15 } from "./account-2c.js";
import { b64u, decode, MINUTES, notBuilt, type CaseEnv } from "./support.js";

const exec = promisify(execFile);

export function oauthCases(env: CaseEnv, reseed: () => Promise<void>): void {
  const { get } = env;

  /** An authorization code for `user`, with the verifier it is bound to. */
  const codeFor = async (user: string, client: TestClient = DEFAULT_CLIENT): Promise<{ code: string; verifier: string }> => {
    const cookie = await get().login(user);
    const { res, verifier, cookie: c2 } = await get().authorize(cookie, client);
    expect(res.status, "consent page").toBe(200);
    const code = new URL((await get().approve(c2, res)).headers.get("location") ?? "http://x").searchParams.get("code");
    if (!code) throw new Error("no authorization code");
    return { code, verifier };
  };
  const redeem = (c: { code: string; verifier: string }, over: Record<string, string | null> = {}): Promise<Response> => {
    const p: Record<string, string> = {
      grant_type: "authorization_code", code: c.code, redirect_uri: DEFAULT_CLIENT.redirectUri,
      client_id: DEFAULT_CLIENT.clientId, code_verifier: c.verifier,
    };
    for (const [k, v] of Object.entries(over)) {
      if (v === null) delete p[k];
      else p[k] = v;
    }
    return get().tokenRequest(p);
  };
  const noToken = async (res: Response, label: string): Promise<{ error?: string }> => {
    const body = JSON.parse(await res.text()) as { error?: string };
    expect(body, `${label}: no access token`).not.toHaveProperty("access_token");
    expect(body, `${label}: no refresh token`).not.toHaveProperty("refresh_token");
    return body;
  };

  describe("TC-AUTH-017 metadata and PKCE", () => {
    it("TC-AUTH-017 metadata advertises exactly what is implemented", async () => {
      const meta = await env.asMetadata();
      expect(meta["client_id_metadata_document_supported"]).toBe(true);
      // REQ-SEC-060: no method the token endpoint does not verify (private_key_jwt, any client_secret_*) is listed.
      expect(meta["token_endpoint_auth_methods_supported"]).toEqual(["none"]);
      expect(meta["code_challenge_methods_supported"]).toEqual(["S256"]);
      expect(meta["authorization_response_iss_parameter_supported"]).toBe(true);
    });
    it.skip("TC-AUTH-017 private_key_jwt is advertised", () => {
      // Known skip, reason: private_key_jwt is not implemented and REQ-SEC-060 forbids advertising it (decision #62).
      // TC-AUTH-029 covers the interim. The server does not meet REQ-SEC-003 until this case passes in full.
    });

    it("TC-AUTH-017 /authorize refuses a request with no PKCE, plain, or no method", async () => {
      const cookie = await get().login("alice");
      const control = await get().authorize(cookie, DEFAULT_CLIENT);
      expect(control.res.status, "control: a good request reaches consent").toBe(200);
      const variants: Record<string, string | null>[] = [
        { code_challenge: null, code_challenge_method: null },
        { code_challenge_method: "plain" },
        { code_challenge_method: null },
      ];
      for (const over of variants) {
        const { res } = await get().authorize(cookie, DEFAULT_CLIENT, over);
        expect(env.isRejected(res), JSON.stringify(over)).toBe(true);
      }
    });

    it("TC-AUTH-017 /token refuses a wrong, mis-sized or missing code_verifier", async () => {
      const wrong = randomBytes(32).toString("base64url");
      for (const [label, over] of [
        ["wrong verifier", { code_verifier: wrong }],
        ["verifier of the wrong length", { code_verifier: "short" }],
        ["no verifier", { code_verifier: null }],
      ] as const) {
        const res = await redeem(await codeFor("alice"), over);
        expect(res.status, label).toBeGreaterThanOrEqual(400);
        const body = await noToken(res, label);
        expect(["invalid_grant", "invalid_request"], `${label}: ${String(body.error)}`).toContain(body.error);
      }
      const c = await codeFor("alice");
      expect((await redeem(c)).status, "control: the right verifier redeems").toBe(200);
    });

    it("TC-AUTH-017 every authorization response carries iss, including an error response", async () => {
      const meta = await env.asMetadata();
      const cookie = await get().login("alice");
      for (const decision of ["approve", "deny"] as const) {
        const { res, cookie: c2 } = await get().authorize(cookie, DEFAULT_CLIENT);
        const loc = new URL((await get().approve(c2, res, decision)).headers.get("location") ?? "http://x");
        expect(loc.searchParams.get(decision === "approve" ? "code" : "error"), decision).toBeTruthy();
        expect(loc.searchParams.get("iss"), `iss on ${decision}`).toBe(meta["issuer"]);
      }
      // An error found before consent is redirected with iss too (REQ-SEC-003, RFC 9207).
      const bad = await get().authorize(cookie, DEFAULT_CLIENT, { code_challenge_method: "plain" });
      const loc = new URL(bad.res.headers.get("location") ?? "http://x");
      expect(loc.searchParams.get("error")).toBeTruthy();
      expect(loc.searchParams.get("iss"), "iss on a validation error").toBe(meta["issuer"]);
    });
  });

  describe("TC-AUTH-018 no tokens without a human", () => {
    it("TC-AUTH-018 client_credentials is not a supported grant", async () => {
      expect((await env.asMetadata())["grant_types_supported"]).not.toContain("client_credentials");
      const res = await get().tokenRequest({ grant_type: "client_credentials", client_id: DEFAULT_CLIENT.clientId });
      expect(res.status).toBeGreaterThanOrEqual(400);
      const body = await noToken(res, "bare client_credentials");
      // Reaches the grant check: not refused for client authentication first.
      expect(["unsupported_grant_type", "unauthorized_client"]).toContain(body.error);
      // Asking for a scope is not client authentication: it does not change the answer.
      const scoped = await get().tokenRequest({ grant_type: "client_credentials", client_id: DEFAULT_CLIENT.clientId, scope: "witan" });
      expect(scoped.status).toBeGreaterThanOrEqual(400);
      expect(["unsupported_grant_type", "unauthorized_client"]).toContain((await noToken(scoped, "client_credentials with a scope")).error);
    });
    it("TC-AUTH-018 client authentication on a public client is refused before any grant", async () => {
      for (const [label, extra] of [["client_secret", { client_secret: "conformance-secret" }]] as const) {
        const res = await get().tokenRequest({ grant_type: "client_credentials", client_id: DEFAULT_CLIENT.clientId, ...extra });
        expect(res.status, label).toBeGreaterThanOrEqual(400);
        await noToken(res, label);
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
      await noToken(basic, "basic");
    });
    // TC-AUTH-018 states the app fixture client unconditionally, so this part is not a skip: it fails until the
    // pre-registered confidential client exists.
    notBuilt("TC-AUTH-018", "the pre-registered confidential client app (no confidential clients exist, decision #62)");
  });

  describe("TC-AUTH-029 client authentication matches metadata (interim part)", () => {
    const ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
    /** An assertion for `clientId` (iss and sub), `aud` the token endpoint, signed with `key` (a fresh key by default). */
    const jwtAssertion = (clientId: string, key: KeyObject = generateKeyPairSync("ec", { namedCurve: "P-256" }).privateKey, kid?: string): string => {
      const iat = Math.floor(Date.now() / 1000);
      const input = `${b64u({ alg: "ES256", typ: "JWT", ...(kid ? { kid } : {}) })}.${b64u({ iss: clientId, sub: clientId, aud: new URL("/token", get().baseUrl).href, iat, exp: iat + 60, jti: randomBytes(8).toString("hex") })}`;
      return `${input}.${createSign("SHA256").update(input).sign({ key, dsaEncoding: "ieee-p1363" }).toString("base64url")}`;
    };
    const methods = (clientId: string): [string, Record<string, string>, Record<string, string>][] => [
      ["client_assertion", { client_assertion_type: ASSERTION_TYPE, client_assertion: jwtAssertion(clientId) }, {}],
      ["client_secret", { client_secret: "guessed-secret" }, {}],
      ["Basic header", {}, { authorization: `Basic ${Buffer.from(`${clientId}:guessed-secret`).toString("base64")}` }],
    ];
    const send = (params: Record<string, string>, headers: Record<string, string>): Promise<Response> =>
      get().request("/token", { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded", ...headers }, body: new URLSearchParams(params) });

    /** (c): a public client that presents a method it did not register gets invalid_client on both grants, then the (d) control. */
    const wrongMethodRefused = async (client: TestClient): Promise<void> => {
      const exchange = (c: { code: string; verifier: string }, extra: Record<string, string>, headers: Record<string, string>): Promise<Response> =>
        send({ grant_type: "authorization_code", code: c.code, redirect_uri: client.redirectUri, client_id: client.clientId, code_verifier: c.verifier, ...extra }, headers);
      for (const [label, extra, headers] of methods(client.clientId)) {
        const c = await codeFor("alice", client);
        const res = await exchange(c, extra, headers);
        expect(res.status, `code grant, ${label}`).toBe(401);
        expect((await noToken(res, `code grant, ${label}`)).error).toBe("invalid_client");

        const first = (await (await exchange(await codeFor("alice", client), {}, {})).json()) as { refresh_token: string };
        const r = await send({ grant_type: "refresh_token", refresh_token: first.refresh_token, client_id: client.clientId, ...extra }, headers);
        expect(r.status, `refresh grant, ${label}`).toBe(401);
        expect((await noToken(r, `refresh grant, ${label}`)).error).toBe("invalid_client");
      }
      expect((await exchange(await codeFor("alice", client), {}, {})).status, "(d) control: no authentication, as registered").toBe(200);
    };

    it("TC-AUTH-029 only `none` is listed, and the pre-registered public client that presents another method gets invalid_client", async () => {
      expect((await env.asMetadata())["token_endpoint_auth_methods_supported"]).toEqual(["none"]);
      await wrongMethodRefused(DEFAULT_CLIENT);
    });

    it("TC-AUTH-029 (c) claude, a client ID metadata document client, presenting an assertion, a secret or Basic gets invalid_client", async () => {
      const h = env.harness();
      const id = h.serverUrl("/claude.json");
      h.serve("/claude.json", {
        status: 200,
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ client_id: id, client_name: "claude", redirect_uris: ["https://claude.example.test/cb"], token_endpoint_auth_method: "none" }),
      });
      await wrongMethodRefused({ clientId: id, redirectUri: "https://claude.example.test/cb" });
      expect(h.hits().some((x) => x.path === "/claude.json"), "the document was fetched").toBe(true);
    });

    it("TC-AUTH-029 a client that declares private_key_jwt gets no token through any grant", async () => {
      const h = env.harness();
      const id = h.serverUrl("/chatgpt.json");
      const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
      h.serve("/chatgpt-jwks.json", { status: 200, headers: { "content-type": "application/json" }, body: JSON.stringify({ keys: [{ ...publicKey.export({ format: "jwk" }), kid: "chatgpt-1", use: "sig", alg: "ES256" }] }) });
      h.serve("/chatgpt.json", {
        status: 200,
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ client_id: id, client_name: "chatgpt", redirect_uris: ["https://chatgpt.example.test/cb"], token_endpoint_auth_method: "private_key_jwt", jwks_uri: h.serverUrl("/chatgpt-jwks.json") }),
      });
      h.clear();
      const client = { clientId: id, redirectUri: "https://chatgpt.example.test/cb" };
      const cookie = await get().login("alice");
      const { res, verifier, cookie: c2 } = await get().authorize(cookie, client);
      expect(h.hits().some((x) => x.path === "/chatgpt.json"), "the server fetched chatgpt's document").toBe(true);
      if (res.status !== 200) {
        // The server refused the client at the authorization endpoint: no code exists, so no token can follow.
        expect(env.isRejected(res), "the authorization request is refused").toBe(true);
        // The reason is the method, not some other failure of the fetched document.
        expect(await res.text(), "the refusal names the unsupported private_key_jwt method").toMatch(/authenticate with private_key_jwt/);
        return;
      }
      const code = new URL((await get().approve(c2, res)).headers.get("location") ?? "http://x").searchParams.get("code");
      expect(code, "if consent was shown, a code may only be redeemable with authentication").toBeTruthy();
      const base = { grant_type: "authorization_code", code: code as string, redirect_uri: client.redirectUri, client_id: client.clientId, code_verifier: verifier };
      // A well-formed assertion: chatgpt's own iss and sub, aud the token endpoint, signed with the key its jwks_uri serves.
      const wellFormed = { client_assertion_type: ASSERTION_TYPE, client_assertion: jwtAssertion(id, privateKey, "chatgpt-1") };
      for (const [label, extra] of [["no assertion", {}], ["well-formed assertion", wellFormed]] as const) {
        const r = await get().tokenRequest({ ...base, ...extra });
        expect(r.status, label).toBe(401);
        expect((await noToken(r, label)).error, `${label}: the refusal that came back`).toBe("invalid_client");
      }
    });
    it.skip("TC-AUTH-029 (b1) to (b5) header-key assertions", () => {
      // Known skip: TC-AUTH-029 runs (b) only "for every client whose method is listed" and private_key_jwt is not
      // listed (REQ-SEC-060, decision #62). Never a pass; see known-skips.txt.
    });
    it.skip("TC-AUTH-029 app (pre-registered confidential) wrong secret, wrong method, correct authentication", () => {
      // Known skip: TC-AUTH-029 runs its parts "for every client whose method is listed in
      // token_endpoint_auth_methods_supported"; no confidential method is listed while none is built (REQ-SEC-060).
    });
  });

  describe("TC-AUTH-033 organisation identifiers are random per deployment", () => {
    it("TC-AUTH-033 the org claim is a stable random value, not a name or a constant", async () => {
      const orgOf = (t: Tokens): unknown => decode(t.access_token).claims["org"];
      const a = await get().signIn("alice", DEFAULT_CLIENT);
      const org = orgOf(a);
      expect(typeof org).toBe("string");
      const text = String(org).toLowerCase();
      for (const bad of ["org_default", "default", "o1", "witan", "conformance", "alice", "org"]) expect(text, `looks like ${bad}`).not.toBe(bad);
      expect(text).not.toMatch(/default|conformance|witan/);
      expect(text.length).toBeGreaterThanOrEqual(16);
      expect(orgOf(await get().signIn("bob", DEFAULT_CLIENT)), "every person of the deployment has the same org").toBe(org);
      const rotated = (await (await env.refresh(a.refresh_token)).json()) as Tokens;
      expect(orgOf(rotated), "after a refresh").toBe(org);
      await reseed();
      expect(orgOf(await get().signIn("alice", DEFAULT_CLIENT)), "after a directory reseed").toBe(org);
      await get().setClock(new Date(Date.now() + MINUTES(90)), { force: true });
      expect(orgOf(await get().signIn("alice", DEFAULT_CLIENT)), "after a clock change").toBe(org);
    });
    it("TC-AUTH-033 two fresh deployments D3 and D4 with the same public origin differ; the value survives a restart and a configuration change", async () => {
      const second = process.env["WITAN_CONFORMANCE_URL_D2"];
      const container = process.env["WITAN_CONFORMANCE_APP_CONTAINER"];
      const d4Container = process.env["WITAN_CONFORMANCE_D4_CONTAINER"];
      if (!second || !container || !d4Container) throw new Error("TC-AUTH-033 needs WITAN_CONFORMANCE_URL_D2, _APP_CONTAINER and _D4_CONTAINER (set by scripts/conformance-run.sh)");
      const root = process.env["WITAN_CONFORMANCE_REPO_ROOT"];
      if (!root) throw new Error("TC-AUTH-033 needs WITAN_CONFORMANCE_REPO_ROOT (set by scripts/conformance-run.sh)");
      // D4 is reached on another port but configured with D3's public origin: nothing in the configuration tells them apart.
      const d4 = new HttpAdapter(new URL(second), new Map(), { hookToken: process.env["WITAN_TEST_HOOK_TOKEN"], publicOrigin: get().baseUrl });
      await d4.seedDirectory(FIXTURE_DIRECTORY);
      const orgOf = (t: Tokens): string => String(decode(t.access_token).claims["org"]);
      const orgs = async (): Promise<[string, string]> => [orgOf(await get().signIn("alice", DEFAULT_CLIENT)), orgOf(await d4.signIn("alice", DEFAULT_CLIENT))];
      const healthy = async (base: URL, what: string): Promise<void> => {
        let up = false;
        for (let i = 0; i < 60 && !up; i++) {
          up = await fetch(new URL("/healthz", base)).then((r) => r.ok, () => false);
          if (!up) await new Promise((r) => setTimeout(r, 1000));
        }
        expect(up, `${what} is healthy again`).toBe(true);
      };
      const [org3, org4] = await orgs();
      expect(org3.length, "D3's org value").toBeGreaterThanOrEqual(16);
      expect(org4.length, "D4's org value").toBeGreaterThanOrEqual(16);
      // Two deployments, each started with an empty database and the same configuration: a constant, a value derived
      // from the name, or one derived from the configuration collides.
      expect(org3, "two fresh deployments with the same configuration must not share an org identifier").not.toBe(org4);
      expect(orgOf(await d4.signIn("bob", DEFAULT_CLIENT)), "D4 is consistent within itself").toBe(org4);
      // The value survives a restart of each server process (same database).
      await exec("docker", ["restart", container, d4Container], { timeout: 180_000 });
      await healthy(get().baseUrl, "D3");
      await healthy(new URL(second), "D4");
      expect(await orgs(), "both orgs after a restart").toEqual([org3, org4]);
      // A configuration change (one environment value) recreates each deployment on its own database: the org must not
      // move. The database URL changes too (a query parameter: the same database), so an identifier derived from the
      // configuration, the URL included, would move. D3 is recreated as well as D4, so neither can hide the defect.
      const changed = ["-e", "WITAN_ACCESS_TOKEN_TTL_SECONDS=600", "-e", "DATABASE_URL=postgres://witan:conf@db:5432/witan?application_name=conformance-changed"];
      await exec("bash", ["scripts/conformance-deployment.sh", ...changed], { cwd: root, timeout: 180_000 });
      await healthy(new URL(second), "D4 after the configuration change");
      expect(orgOf(await d4.signIn("alice", DEFAULT_CLIENT)), "D4's org after one environment value changed").toBe(org4);
      await exec("bash", ["scripts/conformance-app.sh", ...changed], { cwd: root, timeout: 180_000 });
      await healthy(get().baseUrl, "D3 after the configuration change");
      expect(orgOf(await get().signIn("alice", DEFAULT_CLIENT)), "D3's org after one environment value changed").toBe(org3);
    }, 400_000);
  });

  describe("TC-AUTH-031 minimum password length (the first-admin setup path)", () => {
    // TC-AUTH-031 (a), (b), (c) and (f) on the setup CLI; the other paths are in account-2c.ts and account-security.ts. The CLI runs inside the app container against a fresh empty database
    // on the deployment's Postgres (with a keyring of its own: setup refuses over a keyring that already holds an org key and a floor of another
    // item store), because it refuses once any user exists; the outcome is read from the exit code and
    // from the users table; the message only tells the length refusal from the list refusal of (f).
    it("TC-AUTH-031 (a) 14 ASCII characters and (b) 14 code points (15 UTF-16 units) are refused; (c) 15 ASCII characters is accepted", async () => {
      const app = process.env["WITAN_CONFORMANCE_APP_CONTAINER"];
      const db = process.env["WITAN_CONFORMANCE_DB_CONTAINER"];
      if (!app || !db) throw new Error("TC-AUTH-031 needs WITAN_CONFORMANCE_APP_CONTAINER and _DB_CONTAINER (set by scripts/conformance-run.sh)");
      const name = `setup_${randomBytes(6).toString("hex")}`;
      const psql = async (database: string, sql: string): Promise<string> => (await exec("docker", ["exec", db, "psql", "-U", "witan", "-d", database, "-tAc", sql], { timeout: 60_000 })).stdout.trim();
      const watch = await OutboundWatch.start();
      const cli = (password: string, admin: string): Promise<{ code: number; said: string }> =>
        new Promise((resolve, reject) => {
          const child = spawn("docker", ["exec", "-i", "-e", `DATABASE_URL=postgres://witan:conf@db:5432/${name}`, "-e", `WITAN_KEYRING_DATABASE_URL=postgres://witan:conf@db:5432/${name}_keyring`, app, "node", "dist/cli/setup.js", "--admin", admin], { stdio: ["pipe", "ignore", "pipe"] });
          let said = "";
          child.stderr.on("data", (d: Buffer) => (said += d.toString("utf8")));
          child.on("error", reject);
          child.on("close", (code) => resolve({ code: code ?? -1, said }));
          child.stdin.end(password);
        });
      // (f): the command runs in the watched container and has ended when `cli` returns, so nothing of it can follow and the window needs no tail.
      const setup = async (password: string, label: string, admin = "ana"): Promise<{ code: number; said: string }> => {
        const { result, sent } = await watch.during(() => cli(password, admin), 0);
        expect(sent, `${label}: what the server's container sent out while the password was set`).toEqual([]);
        return result;
      };
      try {
        await psql("witan", `create database ${name}`);
        const a = "a".repeat(14);
        // 15 ASCII characters that no list holds: "aaaaaaaaaaaaaaa" is an entry of the shipped blocklist (REQ-SEC-064).
        const fifteen = `q${randomBytes(7).toString("hex")}`;
        expect(fifteen.length, "control: 15 ASCII characters").toBe(15);
        const b = `${"a".repeat(12)}\u00e9\u{1F600}`;
        expect([...b].length, "control: (b) is 14 code points").toBe(14);
        expect(b.length, "control: (b) is 15 UTF-16 code units").toBe(15);
        const tooShort = await setup(a, "(a)");
        expect(tooShort.code, "(a) 14 ASCII characters").not.toBe(0);
        expect(tooShort.said, "(a) refused for its length").toMatch(/at least 15 characters/);
        expect((await setup(b, "(b)")).code, "(b) 14 code points").not.toBe(0);
        const longName = "blocklist-tester";
        for (const [label, password, admin] of [
          ["(f) V, the operator's local entry", OPERATOR_ENTRY, "ana"],
          ["(f) V with its letters in the other case", OPERATOR_ENTRY.toUpperCase(), "ana"],
          ["(f) E, an entry of the shipped list", SHIPPED_ENTRY_15, "ana"],
          ["(f) the account name in upper case", longName.toUpperCase(), longName],
        ] as const) {
          const r = await setup(password, label, admin);
          expect(r.code, `${label}: refused`).not.toBe(0);
          expect(r.said, `${label}: with the reason of the list`).toMatch(/on a list of passwords/);
          expect(r.said, `${label}: a reason distinct from the length refusal`).not.toMatch(/at least \d+ characters/);
        }
        console.log("[not applicable] TC-AUTH-031 (f) on the setup command: the email local part, this build stores no email address");
        expect(await psql(name, "select count(*) from users"), "no account was created by a refused password").toBe("0");
        expect((await setup(fifteen, "(c)")).code, "(c) 15 ASCII characters").toBe(0);
        expect(await psql(name, "select count(*) from users"), "the accepted password created the first admin").toBe("1");
      } finally {
        await watch.stop();
        await psql("witan", `drop database if exists ${name} with (force)`);
        await psql("witan", `drop database if exists ${name}_keyring with (force)`);
      }
    }, 240_000);
  });

  describe("TC-AUTH-034 the release image carries no test-only component", () => {
    it("TC-AUTH-034 scripts/check-release-image.sh passes on the release image", async () => {
      const root = process.env["WITAN_CONFORMANCE_REPO_ROOT"];
      if (!root) throw new Error("TC-AUTH-034 needs WITAN_CONFORMANCE_REPO_ROOT (set by scripts/conformance-run.sh)");
      const { stdout } = await exec("bash", ["scripts/check-release-image.sh"], { cwd: root, timeout: 600_000, maxBuffer: 16 * 1024 * 1024 });
      expect(stdout).toContain("release image check: ok");
    }, 660_000);
  });

  describe("TC-AUTH-036 the harness trust anchor is not trusted for the identity provider or the key provider", () => {
    notBuilt("TC-AUTH-036 (a)", "external OIDC sign-in (REQ-SEC-068 item 3, TC-AUTH-036 a)");
    it.skip("TC-AUTH-036 (b) a remote key provider on the harness host", () => {
      // Known skip, reason (spec): the server ships no remote key provider.
    });
  });
}
