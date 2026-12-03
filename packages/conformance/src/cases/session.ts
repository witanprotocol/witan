// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// TC-AUTH-010 (cut off), 012 (storage), 019 (identity is not the account name), 024 (absolute lifetime).
// Single changes go through the seam routes, so exactly one user changes and bob is the control.
import { describe, expect, it } from "vitest";
import { DEFAULT_CLIENT, type Tokens } from "../adapter.js";
import { FIXTURE_DIRECTORY, type FixtureUser } from "../fixture.js";
import { decode, MINUTES, notBuilt, type CaseEnv } from "./support.js";

const HOUR = MINUTES(60);
const aliceUser = (): FixtureUser => {
  const u = FIXTURE_DIRECTORY.users.find((x) => x.username === "alice");
  if (!u) throw new Error("fixture has no alice");
  return u;
};

export function sessionCases(env: CaseEnv, reseed: () => Promise<void>): void {
  const { get, callMcp } = env;
  const sub = (t: Tokens): unknown => decode(t.access_token).claims["sub"];

  describe("TC-AUTH-010 deleted, disabled or revoked users are cut off", () => {
    /**
     * Both users hold a working session. `change` touches alice only. Then alice's next refresh issues no token and
     * her live access token is refused, while bob's refresh still works: the cut-off is per person, not a reseed.
     */
    const cutOff = async (change: () => Promise<void>): Promise<void> => {
      const [a, b] = [await get().signIn("alice", DEFAULT_CLIENT), await get().signIn("bob", DEFAULT_CLIENT)];
      expect((await callMcp(a.access_token)).status, "control: alice works before the change").toBe(200);
      try {
        await change();
        const res = await env.refresh(a.refresh_token);
        expect(res.status).toBeGreaterThanOrEqual(400);
        expect(await res.text()).not.toContain("access_token");
        expect((await callMcp(a.access_token)).status, "alice's live access token").toBe(401);
        const control = await env.refresh(b.refresh_token);
        expect(control.status, "control: bob's refresh is untouched").toBe(200);
        expect(sub((await control.json()) as Tokens), "control: bob keeps his handle").toBe(sub(b));
      } finally {
        await reseed();
      }
    };

    it("TC-AUTH-010 deleted", () => cutOff(() => get().deleteUser("alice")));
    it("TC-AUTH-010 disabled", () => cutOff(() => get().disableUser("alice")));
    it("TC-AUTH-010 sessions revoked", () => cutOff(() => get().revokeSessions("alice")));
    notBuilt("TC-AUTH-005", "Entra ID mode (OIDC and SCIM), decision #105: there is no external directory to remove a group in");
    notBuilt("TC-AUTH-007", "Entra ID mode (Microsoft Graph), decision #105: the built-in directory has no Graph to be unreachable");
    notBuilt("TC-AUTH-008", "Entra ID mode (Microsoft Graph), decision #105: the built-in directory has no partial Graph answers");
    notBuilt("TC-AUTH-009", "Entra ID mode (the groups claim), decision #105: tokens carry no groups claim in built-in mode");
    notBuilt("TC-AUTH-016", "not written in 2a: the consent page shows the client host, a case that reads the page is still to be built");
    notBuilt("TC-AUTH-022", "token exchange is a later version and not in the v0.1 gate");
    notBuilt("TC-AUTH-010 entra", "Entra ID mode (OIDC and SCIM), decision #105: there is no external identity provider to revoke in");
  });

  describe("TC-AUTH-012 storage", () => {
    it("TC-AUTH-012 refresh tokens, codes and session ids appear in the store only as hashes", async () => {
      const cookie = await get().login("alice");
      const { res, verifier, cookie: c2 } = await get().authorize(cookie, DEFAULT_CLIENT);
      const code = new URL((await get().approve(c2, res)).headers.get("location") ?? "http://x").searchParams.get("code") as string;
      const sessionIds = c2.split("; ").map((p) => p.slice(p.indexOf("=") + 1)).filter((v) => v.length >= 16);
      const noneIn = (dump: string, when: string, secrets: [string, string][]): void => {
        for (const [label, value] of secrets) {
          expect(value.length, `${label} length`).toBeGreaterThanOrEqual(16);
          expect(dump.includes(value), `${label} appears in the database in the clear ${when}`).toBe(false);
        }
      };
      // Before redemption: the code exists and the page session exists, so a store that keeps either raw and deletes
      // it on use is caught here and not only after.
      const early = await get().dbDump();
      expect(sessionIds.length, "control: the page session cookie carries an identifier").toBeGreaterThan(0);
      noneIn(early, "before the code is redeemed", [["authorization code", code], ...sessionIds.map((v, i): [string, string] => [`session identifier ${i}`, v])]);

      const first = (await (await get().tokenRequest({
        grant_type: "authorization_code", code, redirect_uri: DEFAULT_CLIENT.redirectUri, client_id: DEFAULT_CLIENT.clientId, code_verifier: verifier,
      })).json()) as Tokens;
      // The refresh token is "<session id>.<secret>" and the access token carries the session id as `sid`: search the
      // whole token, each part, and the `sid` claim.
      const sid = decode(first.access_token).claims["sid"];
      expect(typeof sid, "control: the access token carries a sid").toBe("string");
      const parts = (label: string, t: string): [string, string][] => [[label, t], ...t.split(".").map((p, i): [string, string] => [`${label} part ${i}`, p])];
      // Between redemption and the first rotation: a store that writes the first refresh token raw and replaces it on
      // rotation is caught here and not only after.
      const mid = await get().dbDump();
      expect(mid, "control: the mid dump covers the person row").toContain(String(sub(first)));
      noneIn(mid, "after redemption, before the first rotation", [
        ["authorization code", code],
        ["access token sid", sid as string],
        ...parts("first refresh token", first.refresh_token),
        ...sessionIds.map((v, i): [string, string] => [`session identifier ${i}`, v]),
      ]);
      const rotated = (await (await env.refresh(first.refresh_token)).json()) as Tokens;
      const dump = await get().dbDump();
      // Controls: the dump holds real data (alice's person handle).
      expect(dump, "control: the dump covers the person row").toContain(String(sub(first)));
      noneIn(dump, "after the rotation", [
        ["authorization code", code],
        ["access token sid", sid as string],
        ...parts("first refresh token", first.refresh_token),
        ...parts("rotated refresh token", rotated.refresh_token),
        ...sessionIds.map((v, i): [string, string] => [`session identifier ${i}`, v]),
      ]);
    });
  });

  describe("TC-AUTH-019 identity is not the account name", () => {
    it("TC-AUTH-019 a new user with a deleted user's name gets a new handle; others keep theirs", async () => {
      try {
        const [a, b] = [await get().signIn("alice", DEFAULT_CLIENT), await get().signIn("bob", DEFAULT_CLIENT)];
        const [aliceBefore, bobBefore] = [sub(a), sub(b)];
        expect(aliceBefore).not.toBe(bobBefore);
        await get().deleteUser("alice");
        await get().addUser(aliceUser());
        const [a2, b2] = [await get().signIn("alice", DEFAULT_CLIENT), await get().signIn("bob", DEFAULT_CLIENT)];
        expect(sub(a2), "the recycled name gets a new handle").not.toBe(aliceBefore);
        expect(sub(a2)).not.toBe("alice");
        expect(sub(b2), "control: bob's handle did not change when alice was deleted").toBe(bobBefore);
        // Nothing of the old person carries over: her old tokens stay dead.
        expect((await callMcp(a.access_token)).status).toBe(401);
        expect((await env.refresh(a.refresh_token)).status).toBeGreaterThanOrEqual(400);
      } finally {
        await reseed();
      }
    });
    it.skip("TC-AUTH-019 the UPN clause (attribute not stored by this directory mode)", () => {
      // Known skip, reason (spec, TC-AUTH-019): the built-in directory stores no UPN in v0.1, so the harness reports that clause
      // as skipped with the reason "attribute not stored by this directory mode", never as passed, and runs the rest of the case.
    });
    notBuilt("TC-AUTH-019", "an email address in the built-in directory (REQ-PRIN-023) and a seam route that changes it (decision #104)");
  });

  describe("TC-AUTH-024 absolute session lifetime", () => {
    it("TC-AUTH-024 refreshing every 4 hours works until 23h59m, then fails after 24h", async () => {
      const t0 = Date.now();
      const { tokens, cookie } = await get().signInKeepingSession("alice", DEFAULT_CLIENT);
      let current = tokens.refresh_token;
      const steps = [4, 8, 12, 16, 20].map((h) => t0 + h * HOUR);
      steps.push(t0 + 23 * HOUR + MINUTES(59));
      for (const at of steps) {
        await get().setClock(new Date(at));
        const r = await env.refresh(current);
        expect(r.status, `refresh at +${Math.round((at - t0) / HOUR)}h inside the lifetime`).toBe(200);
        current = ((await r.json()) as Tokens).refresh_token;
      }
      await get().setClock(new Date(t0 + 24 * HOUR + MINUTES(2)));
      const late = await env.refresh(current);
      expect(late.status).toBeGreaterThanOrEqual(400);
      expect(await late.text()).not.toContain("access_token");
      // The person is sent to sign in again: the old page session no longer authorizes.
      const { res } = await get().authorize(cookie, DEFAULT_CLIENT);
      expect(res.status).not.toBe(200);
      expect(res.headers.get("location") ?? "").toContain("/signin");
    });
  });
}
