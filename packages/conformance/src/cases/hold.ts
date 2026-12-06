// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// TC-AUTH-043 (h1), (h2), (h4) and (h5): the hold after a recovery (spec/security/conformance-cases.md; REQ-SEC-077 item 4, REQ-SEC-080 item 4). For H after a
// recovery, a factor bound after it does not start the freshness window of an account that is an admin or a steward (the role is decided when the factor is
// verified). The server's hold is 24 hours in this build, so each run moves the seam clock: r is the time of the recovery. Each run is fresh (its own account).
// Declared not built below: (h3) and (h6) and TC-AUTH-046 and 047 with the reasons given there.
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { Browser, Pg } from "../pages.js";
import { confirmAttempt, expectConfirmSucceeds, registerSteward, stepUpAccepted, uniq } from "./approval-support.js";
import { fixtureSanity } from "./leak.js";
import { notBuilt } from "./support.js";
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
  /** A fresh account with a bound TOTP factor and its recovery codes; a steward of S-sales when asked (the role the hold matters for). */
  const actor = async (prefix: string, o: { steward: boolean }): Promise<string> => {
    const user = uniq(prefix);
    // A steward of S-sales, not S-fin: the queue lists the oldest 100 pending versions of a scope, and the cases before these leave S-fin with more than that.
    await a.addUser({ username: user, password: pwOf(user), groups: [o.steward ? "G-sales" : "G-fin"] });
    if (o.steward) {
      await a.addSteward(w.scope("S-sales"), user).catch(onlyExists);
      registerSteward(user, "S-sales", "bob");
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
    notBuilt("TC-AUTH-043 (h3)", "dave's rotation of the brain token signing key and the revocation of erin's sessions happen on the admin page (slice 3); the run's steward half is covered by (h1)");
    notBuilt("TC-AUTH-043 (h6)", "setting every class M time value of an account and of its factors through the test seam needs a seam route the server does not have (REQ-SEC-068; the sealed hold times are class M, REQ-CRYPT-111 item 11)");
    notBuilt("TC-AUTH-046", "the local operator command of REQ-SEC-079 (removing the factors of an admin no other admin can reset) is not built in 2b (BP-30)");
    notBuilt("TC-AUTH-047", "every run needs the server's declaration of its password requests (REQ-SEC-080 item 1: no route or document the harness can read in 2b) and a 10-character password set through the test seam on an account that already has factors (the seam has no such route); (d1) and (g) need the admin reset or the REQ-SEC-079 command; (c3) and (f) apply to a server with a second way to change a password, which 2b has not");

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
      registerSteward(user, "S-sales", "bob");
      try {
        const s = await signedIn(user);
        expect(stepUpAccepted(await acc.stepUpTotp(s, user)), "she steps up with the new factor").toBe(true);
        expect((await confirmAttempt(w, s, user)).state, "a confirm of a version bob proposed to S-sales is not applied").toBe("pending");
        await moveTo(r + H_MS + 60_000);
        await expectConfirmSucceeds(w, await signedIn(user), user, "after r + H a step-up with that factor makes the confirm succeed");
      } finally {
        await a.removeSteward(w.scope("S-sales"), user).catch(() => undefined);
        await a.removeMember("G-sales", user).catch(() => undefined);
      }
    }, 600_000);
  });
}
