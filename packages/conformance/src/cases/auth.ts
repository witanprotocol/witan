// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// TC-AUTH cases (spec/security/conformance-cases.md section 5), written from the spec through HTTP only.
// A case the v0.1 slice-1 server cannot express (no seam route, no tool, no item) is an `it.skip` with the reason.
import { afterEach, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { DEFAULT_CLIENT, type ServerAdapter } from "../adapter.js";
import { FIXTURE_DIRECTORY, type DirectoryFixture } from "../fixture.js";
import type { HarnessListener } from "../harness.js";
import { decode, makeEnv, MINUTES, NOW, type Claims } from "./support.js";
import { cimdCases } from "./cimd.js";
import { notBuiltCases } from "./notbuilt.js";
import { oauthCases } from "./oauth.js";
import { sessionCases } from "./session.js";
import { tokenCases } from "./tokens.js";


export function authCases(get: () => ServerAdapter, harness: () => HarnessListener | undefined = () => undefined): void {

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

  const reseed = (f: DirectoryFixture = FIXTURE_DIRECTORY): Promise<void> => get().seedDirectory(f);

  describe("TC-AUTH", () => {
    beforeAll(() => reseed());
    beforeEach(() => get().setClock(NOW()));
    afterEach(() => get().setClock(NOW()));

    const env = makeEnv(get, harness);
    tokenCases(env);
    cimdCases(env);
    sessionCases(env, () => reseed());
    oauthCases(env, () => reseed());
    notBuiltCases();

    it("TC-AUTH-001 no token", async () => {
      // REQ-SEC-001
      const res = await callMcp();
      expect(res.status).toBe(401);
      const challenge = res.headers.get("www-authenticate") ?? "";
      expect(challenge).toMatch(/^Bearer\b/i);
      expect(challenge).toMatch(/resource_metadata="?https?:\/\//);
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

    it.skip("TC-AUTH-006 built-in group removal takes effect on the next request", () => {
      // REQ-SEC-014. Skipped: the seam has no route that changes one membership (seed-directory replaces every
      // person, so the principal changes), and a slice-1 server has no item or tool whose result could show the
      // removal. Needs a seam route for membership changes and brain_get on F1.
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
