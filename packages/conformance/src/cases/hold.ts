// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// TC-AUTH-043 (h1), (h2), (h4) and (h5): the hold after a recovery (spec/security/conformance-cases.md; REQ-SEC-077 item 4, REQ-SEC-080 item 4). For H after a
// recovery, a factor bound after it does not start the freshness window of an account that is an admin or a steward (the role is decided when the factor is
// verified). The server's hold is 24 hours in this build, so each run moves the seam clock: r is the time of the recovery. Each run is fresh (its own account).
// (h3) uses an admin and a steward made for the run in place of dave and frank: a recovery holds its account for 24 hours, and the later cases of this deployment
// need dave and frank as the fixture made them. Declared not built below: (h6) and TC-AUTH-046 with the reasons given there.
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { Browser, Pg } from "../pages.js";
import { outcomeOf } from "../admin-driver.js";
import { confirmAttempt, expectConfirmSucceeds, registerSteward, stepUpAccepted, uniq } from "./approval-support.js";
import { adminSupport } from "./admin-support.js";
import { fixtureSanity } from "./leak.js";
import { decode, notBuilt } from "./support.js";
import type { World } from "./world.js";

const H_MS = 24 * 3600 * 1000;
const RECOVERY_CODE_SHOWN = /[0-9A-Z]{4}-[0-9A-Z]{4}-[0-9A-Z]{4}-[0-9A-Z]{4}/;

export function holdCases(w: World): void {
  const a = w.adapter;
  const acc = a.accounts;
  const pwOf = (u: string): string => `${u}-conformance-pw`;
  const onlyExists = (e: unknown): void => {
    if (!/409|exist|already/i.test(String(e))) throw e;
  };
  const moveTo = async (at: number): Promise<void> => {
    await a.setClock(new Date(at));
    w.forget();
  };
  /** A member of G-sales who has read nothing yet: what bob read in earlier cases would make his proposals ask another group first. */
  const writer = async (): Promise<string> => {
    const user = uniq("hw");
    await a.addUser({ username: user, password: pwOf(user), groups: ["G-sales"] });
    return user;
  };
  /** A fresh account with a bound TOTP factor and its recovery codes; a steward of S-sales when asked (the role the hold matters for). */
  const actor = async (prefix: string, o: { steward: boolean }): Promise<string> => {
    const user = uniq(prefix);
    // A steward of S-sales, not S-fin: the queue lists the oldest 100 pending versions of a scope, and the cases before these leave S-fin with more than that.
    await a.addUser({ username: user, password: pwOf(user), groups: [o.steward ? "G-sales" : "G-fin"] });
    if (o.steward) {
      await a.addSteward(w.scope("S-sales"), user).catch(onlyExists);
      registerSteward(user, "S-sales", await writer());
    }
    await acc.enrolTotp((await acc.pageSession(user)).browser, user);
    await acc.settle(user);
    return user;
  };
  /** The account recovers with a recovery code and binds a new TOTP factor in the recovery session; returns r, the time of the recovery as the server's clock shows it. */
  const recoverAndBind = async (user: string): Promise<number> => {
    const rec = await acc.signIn(user, { factor: "recovery" });
    expect(await acc.recoveryLive(rec.browser), "a recovery session starts").toBe(true);
    const r = a.serverNow().getTime();
    await acc.enrolTotp(rec.browser, user, { base: "/recover" });
    return r;
  };
  const signedIn = async (user: string): Promise<Browser> => {
    const s = await acc.signIn(user, { factor: "totp" });
    expect(await acc.signedIn(s.browser), `${user} signs in with her password and a code of the new factor`).toBe(true);
    return s.browser;
  };

  describe("TC-AUTH-043 (h) hold after a recovery", () => {
    notBuilt("TC-AUTH-043 (h6)", "setting every class M time value of an account and of its factors through the test seam needs a seam route the server does not have (REQ-SEC-068; the sealed hold times are class M, REQ-CRYPT-111 item 11)");
    notBuilt("TC-AUTH-046", "the local operator command of REQ-SEC-079 (removing the factors of an admin no other admin can reset) is not built in 2b (BP-30)");

    beforeAll(async () => {
      await w.ensure();
      await a.resetTime();
      w.forget();
      await fixtureSanity(w, "start");
    }, 240_000);
    afterAll(async () => {
      await a.resetTime(); // the runs moved the clock past 24 hours
      w.forget();
      await fixtureSanity(w, "end");
    }, 120_000);

    it("TC-AUTH-043 (h1) steward: the new factor does not start the window before r + H, also after a restart; the sign-in after r + H does", async () => {
      // REQ-SEC-077 item 4, 075 item 1
      const user = await actor("h1", { steward: true });
      const r = await recoverAndBind(user);
      const s = await signedIn(user);
      expect((await confirmAttempt(w, s, user)).state, "a confirm of W2 is not applied").toBe("pending");
      expect(stepUpAccepted(await acc.stepUpTotp(s, user)), "a later code of the new factor is accepted").toBe(true);
      expect((await confirmAttempt(w, s, user)).state, "and a confirm of W2 is still not applied").toBe("pending");
      const fresh = await s.submit(await s.get("/account/factors"), { action: /recovery/ });
      expect(RECOVERY_CODE_SHOWN.test(fresh.text), "a request for a new set of recovery codes is not applied").toBe(false);
      const key = await acc.enrolPasskey(s, user).then((x) => x.status, () => 403);
      expect(key >= 400, "the binding of a passkey is not applied").toBe(true);
      await a.restartClean();
      await moveTo(r + H_MS - 60_000);
      const s2 = await signedIn(user);
      expect(stepUpAccepted(await acc.stepUpTotp(s2, user)), "at r + H minus 1 minute carol steps up with the new factor").toBe(true);
      expect((await confirmAttempt(w, s2, user)).state, "a confirm of W2 is still not applied").toBe("pending");
      await moveTo(r + H_MS + 1000);
      expect((await confirmAttempt(w, s2, user)).state, "at r + H plus 1 second, in the same session and with no further verification, it is not applied").toBe("pending");
      await expectConfirmSucceeds(w, await signedIn(user), user, "a sign-in with a code of the new factor after r + H: a confirm of W2 succeeds without a further step-up");
    }, 600_000);

    it("TC-AUTH-043 (h2) binding after the recovery session: held before r + H, accepted after", async () => {
      // REQ-SEC-077 item 4, REQ-SEC-076 item 2, REQ-SEC-080 item 2. The password is 20 code points, so the removal needs no new password.
      const user = await actor("h2", { steward: true });
      const rec = await acc.signIn(user, { factor: "recovery" });
      expect(await acc.recoveryLive(rec.browser), "a recovery session starts").toBe(true);
      const r = a.serverNow().getTime();
      const removed = await rec.browser.submit((await acc.removalPage(rec.browser, await rec.browser.get("/recover"))) as Pg, { action: /remove/ });
      expect(removed.status, "the TOTP factor is removed in the recovery session, no new one bound").toBeLessThan(400);
      // The recovery session ends (a new browser signs in with the password alone), the factor is bound within 10 minutes and used.
      const b = (await acc.pageSession(user)).browser;
      await acc.enrolTotp(b, user);
      expect(stepUpAccepted(await acc.stepUpTotp(b, user)), "she steps up with the new factor").toBe(true);
      expect((await confirmAttempt(w, b, user)).state, "before r + H a confirm of W2 is not applied").toBe("pending");
      await moveTo(r + H_MS + 60_000);
      await expectConfirmSucceeds(w, await signedIn(user), user, "after r + H a step-up with that factor makes the confirm succeed");
    }, 600_000);

    it("TC-AUTH-043 (h3) admin, and a factor bound before the recovery: before H the admin's confirm and key rotation are not applied and a session revocation is; the steward's confirm is applied only after a passkey step-up", async () => {
      // REQ-SEC-077 item 4, REQ-SEC-048 (a revocation needs no freshness), REQ-SEC-067.
      const S = adminSupport(w);
      const dave2 = await actor("h3a", { steward: false });
      const dave2Handle = await S.makeAdmin(await S.fresh("dave"), dave2);
      registerSteward(dave2, "org", "alice"); // an admin is a steward of the org scope
      const frank2 = await actor("h3f", { steward: true });
      expect((await acc.enrolPasskey((await acc.pageSession(frank2)).browser, frank2)).status, "setup: the steward binds a passkey before the recovery").toBe(200);
      const erin = uniq("h3e");
      await a.addUser({ username: erin, password: pwOf(erin), groups: [] });
      const erinToken = await w.token(erin, "claude");
      try {
        await recoverAndBind(dave2);
        // frank's double: recovers, removes his TOTP factor, binds a new one and keeps his passkey.
        const rec = await acc.signIn(frank2, { factor: "recovery" });
        expect(await acc.recoveryLive(rec.browser), "the steward's recovery session starts").toBe(true);
        const removal = (await acc.removalPage(rec.browser, await rec.browser.get("/recover"), "totp")) as Pg;
        expect((await rec.browser.submit(removal, { action: /remove/ })).status, "his TOTP factor is removed in the recovery session").toBeLessThan(400);
        await acc.enrolTotp(rec.browser, frank2, { base: "/recover" });
        // The writers' reads of other scopes age out first, so the proposals reach the stewards' queues without a declassification.
        await w.quiesceReads(600);
        w.forget();
        const kid = (): Promise<unknown> => w.token("alice", "claude").then((t) => decode(t).header["kid"]);
        const kid0 = await kid();
        const d = await signedIn(dave2);
        expect(stepUpAccepted(await acc.stepUpTotp(d, dave2)), "the admin steps up with the new factor").toBe(true);
        expect((await confirmAttempt(w, d, dave2)).state, "the admin's confirm of a version proposed to org is not applied").toBe("pending");
        const rotated = await a.admin.rotateKey(d);
        expect(outcomeOf(rotated.out), "the rotation of the signing key on the admin page is not applied").not.toBe("ok");
        w.forget();
        expect(await kid(), "the current kid is unchanged").toBe(kid0);
        const revoke = await a.admin.accountAction(d, await w.handle(erin), "signout");
        expect(outcomeOf(revoke.out), "the revocation of erin's sessions is applied (it needs no freshness)").toBe("ok");
        expect((await w.callWith(erinToken, "brain_search", { query: "x" })).http, "erin's session is refused at its next use").toBe(401);
        const f = await signedIn(frank2);
        expect(stepUpAccepted(await acc.stepUpTotp(f, frank2)), "the steward steps up with the new TOTP factor").toBe(true);
        expect((await confirmAttempt(w, f, frank2)).state, "his confirm is not applied").toBe("pending");
        expect((await acc.stepUpPasskey(f, frank2)).refused, "he steps up with his passkey in the same session").toBe(false);
        await expectConfirmSucceeds(w, f, frank2, "after the passkey step-up his confirm succeeds");
      } finally {
        await S.unmakeAdmin("dave", [dave2Handle]);
      }
    }, 900_000);

    it("TC-AUTH-043 (h4) ordinary member: a new set of recovery codes is issued at once", async () => {
      // REQ-SEC-077 item 4 (the hold applies to an admin or a steward only)
      const user = await actor("h4", { steward: false });
      await recoverAndBind(user);
      const s = await signedIn(user);
      expect(stepUpAccepted(await acc.stepUpTotp(s, user)), "she steps up with the new factor").toBe(true);
      const fresh = await s.submit(await s.get("/account/factors"), { action: /recovery/ });
      expect(fresh.status).toBeLessThan(400);
      expect(RECOVERY_CODE_SHOWN.test(fresh.text), "the new set is issued at once").toBe(true);
    }, 300_000);

    it("TC-AUTH-043 (h5) promotion during the hold: the new factor stays held until r + H", async () => {
      // REQ-SEC-077 item 4 ("the role is decided when the factor is verified"), REQ-SEC-080 item 4
      const user = await actor("h5", { steward: false });
      const r = await recoverAndBind(user);
      await a.addMember("G-sales", user).catch(onlyExists);
      await a.addSteward(w.scope("S-sales"), user).catch(onlyExists);
      registerSteward(user, "S-sales", await writer());
      try {
        const s = await signedIn(user);
        expect(stepUpAccepted(await acc.stepUpTotp(s, user)), "she steps up with the new factor").toBe(true);
        expect((await confirmAttempt(w, s, user)).state, "a confirm of a version proposed to S-sales is not applied").toBe("pending");
        await moveTo(r + H_MS + 60_000);
        await expectConfirmSucceeds(w, await signedIn(user), user, "after r + H a step-up with that factor makes the confirm succeed");
      } finally {
        await a.removeSteward(w.scope("S-sales"), user).catch(() => undefined);
        await a.removeMember("G-sales", user).catch(() => undefined);
      }
    }, 600_000);
  });
}
