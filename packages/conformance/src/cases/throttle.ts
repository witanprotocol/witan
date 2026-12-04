// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// TC-AUTH-030 (spec/security/conformance-cases.md section 5; REQ-SEC-062, 069, 048, REQ-PRIN-024, 025; plan Task 17): sign-in throttling. Built-in directory mode.
// Built here: (a) to (f), (i) with the trusted proxy, (j) with the operator command, (k) and (m), and the operator-command tail of (c). The values N, M, L and the
// waits come from the server's declaration (`GET /__test/limits`). "Waiting out" a wait moves the seam clock past the longest wait. Each part makes its own account
// and uses its own sources, so no part starts with recorded failures. The sources S1, S2, S3 are client addresses as the server determines them: the harness's
// requests reach the server through a proxy the test deployment trusts and name the address in `X-Forwarded-For` (REQ-SEC-062 item 6; the right-most untrusted
// entry is the source). Left for the merge with the server branch: (i) first half (no trusted proxy; it needs a deployment without one), (h) which is a known skip,
// and the parts that need the admin page, the out-of-band channel, passkey sign-in or the email address, which stay `notBuilt` by their exact qualifiers.
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { Limits } from "../adapter.js";
import { shape, uniq } from "./approval-support.js";
import { fixtureSanity } from "./leak.js";
import type { World } from "./world.js";
import { notBuilt } from "./support.js";

let sourceCounter = 0;
/** A client address no other part of the run has used. */
const source = (): string => {
  sourceCounter++;
  return `10.${200 + (Math.floor(sourceCounter / 65025) % 50)}.${Math.floor(sourceCounter / 255) % 255}.${(sourceCounter % 254) + 1}`;
};

export function throttleCases(w: World): void {
  const a = w.adapter;
  const acc = a.accounts;
  let lim: Limits;
  const jump = async (seconds: number): Promise<void> => {
    await a.setClock(new Date(a.serverNow().getTime() + seconds * 1000));
    w.forget();
  };
  const waitOut = (): Promise<void> => jump(lim.longestWaitSeconds + 1);
  const pwOf = (u: string): string => `${u}-conformance-pw`;
  const account = async (prefix: string): Promise<string> => {
    const user = uniq(prefix);
    await a.addUser({ username: user, password: pwOf(user), groups: [] });
    return user;
  };
  const via = (from: string): Record<string, string> => ({ "x-forwarded-for": from });
  const attempt = (user: string, password: string, from: string, username?: string) =>
    acc.signIn(user, { password, factor: "none", headers: via(from), ...(username === undefined ? {} : { username }) });
  const ok = async (user: string, password: string, from: string): Promise<boolean> => acc.signedIn((await attempt(user, password, from)).browser);
  const wrong = async (user: string, from: string, n: number, waitBetween = false): Promise<void> => {
    for (let i = 0; i < n; i++) {
      await attempt(user, `wrong-${i}-${uniq("p")}`, from);
      if (waitBetween) await waitOut();
    }
  };

  describe("TC-AUTH-030 sign-in throttling", () => {
    notBuilt("TC-AUTH-030 admin re-enable", "the admin's re-enable (dave's page), the (g) admin page warning and the first run of (j) need the admin page (slice 3)");
    notBuilt("TC-AUTH-030 (g) out-of-band channel", "the out-of-band notice channel is not built (slice 3)");
    notBuilt("TC-AUTH-030 passkey re-enable", "waits for spec follow-up SF5 (TC-AUTH-030 (g) wording) and the out-of-band channel");
    notBuilt("TC-AUTH-030 email address", "the email address safeguards (REQ-PRIN-024, 025) are not built");
    notBuilt("TC-AUTH-030 (i) no trusted proxy", "the first half of (i) needs a deployment with no trusted proxy; the run's deployment trusts the harness's proxy");
    it.skip("TC-AUTH-030 (h) device token", () => undefined);
    it.skip("TC-AUTH-030 (g) passkey path", () => undefined);
    beforeAll(async () => {
      await w.ensure();
      lim = await a.limits();
      await fixtureSanity(w, "start");
    }, 240_000);
    afterAll(async () => {
      await fixtureSanity(w, "end");
    }, 120_000);

    it("TC-AUTH-030 (a) per account: N wrong passwords from S1 refuse the correct one from S2 until the wait passes", async () => {
      // REQ-SEC-062 item 1
      const user = await account("tha");
      await wrong(user, source(), lim.N);
      expect(await ok(user, pwOf(user), source()), "refused during the wait").toBe(false);
      await waitOut();
      expect(await ok(user, pwOf(user), source()), "succeeds after the wait").toBe(true);
    });

    it("TC-AUTH-030 (b) per source: M failures from S1 refuse S1 and not S3", async () => {
      // REQ-SEC-062 item 2
      const user = await account("thb");
      const s1 = source();
      for (let i = 0; i < lim.M; i++) await attempt(`nobody-${uniq("u")}`, "wrong-password-0000", s1);
      expect(await ok(user, pwOf(user), s1), "from S1 refused").toBe(false);
      expect(await ok(user, pwOf(user), source()), "from S3 succeeds").toBe(true);
    });

    it("TC-AUTH-030 (c) cap: L consecutive wrong passwords disable password sign-in; the operator command re-enables it", async () => {
      // REQ-SEC-062 item 3, 4
      const user = await account("thc");
      for (let i = 0; i < lim.L; i++) {
        await attempt(user, `wrong-${i}-${uniq("p")}`, source());
        await waitOut();
      }
      expect(await ok(user, pwOf(user), source()), "after every wait has passed the correct password is refused").toBe(false);
      const r = await a.operator("reenable", ["--user", user]);
      expect(r.code, `the operator command succeeds: ${r.stderr.slice(0, 200)}`).toBe(0);
      expect(r.stdout + r.stderr, "it neither takes, prints nor sets a password").not.toContain(pwOf(user));
      expect(await ok(user, pwOf(user), source()), "the previous password succeeds again").toBe(true);
      expect(await ok(user, "some-other-password-0000", source()), "no other password does").toBe(false);
    });

    it("TC-AUTH-030 (d) reset: L-1 failures, a success, L-1 failures, a success", async () => {
      // REQ-SEC-062 item 3
      const user = await account("thd");
      for (let round = 0; round < 2; round++) {
        await wrong(user, source(), lim.L - 1, true);
        expect(await ok(user, pwOf(user), source()), `round ${round + 1}: the correct password succeeds`).toBe(true);
      }
    });

    it("TC-AUTH-030 (e) identical responses: wrong password, unknown name, a correct password during a throttle, a disabled account", async () => {
      // REQ-SEC-062 item 5, REQ-SEC-048
      const a1 = await account("the");
      const e1 = await account("thf");
      const wrongPw = await attempt(a1, "not-the-password-0000", source());
      const unknown = await attempt(`nobody-${uniq("u")}`, "not-the-password-0000", source(), `nobody-${uniq("u")}`);
      await wrong(a1, source(), lim.N);
      const during = await attempt(a1, pwOf(a1), source());
      for (let i = 0; i < lim.L; i++) {
        await attempt(e1, `wrong-${i}-${uniq("p")}`, source());
        await waitOut();
      }
      const disabled = await attempt(e1, pwOf(e1), source());
      for (const [label, r] of [["an unknown name", unknown], ["a correct password during the throttle", during], ["a correct password while disabled", disabled]] as const)
        expect(shape(r.page), `${label} answers like a wrong password`).toBe(shape(wrongPw.page));
      for (const r of [wrongPw, unknown, during, disabled]) expect(await acc.signedIn(r.browser), "none creates a page session").toBe(false);
    });

    it("TC-AUTH-030 (f) refused attempts do not count", async () => {
      // REQ-SEC-062 item 3
      const user = await account("thg");
      await wrong(user, source(), lim.L - 1, true);
      await wrong(user, source(), 20);
      await waitOut();
      expect(await ok(user, pwOf(user), source()), "the 20 refused attempts were not counted toward L").toBe(true);
    });

    it("TC-AUTH-030 (i) with the proxy trusted the right-most untrusted entry is the source", async () => {
      // REQ-SEC-062 item 6 (the first half, with no trusted proxy, runs on a deployment without one: see builder-conf.md)
      const user = await account("thi");
      const s1 = source();
      for (let i = 0; i < lim.M; i++) await attempt(`nobody-${uniq("u")}`, "wrong-password-0000", s1);
      // A client-set left-most entry changes nothing: the proxy appends the real source on the right.
      const forged = await acc.signIn(user, { password: pwOf(user), factor: "none", headers: { "x-forwarded-for": `${source()}, ${s1}` } });
      expect(await acc.signedIn(forged.browser), "the forged left-most entry did not change the source").toBe(false);
      expect(await ok(user, pwOf(user), source()), "from S3 it succeeds").toBe(true);
    });

    it("TC-AUTH-030 (j) after an operator re-enable the longest wait applies to the next failure", async () => {
      // REQ-SEC-062 item 3 (the operator-command run; the run ending with dave's re-enable is `TC-AUTH-030 admin re-enable`)
      const user = await account("thj");
      for (let i = 0; i < lim.L; i++) {
        await attempt(user, `wrong-${i}-${uniq("p")}`, source());
        await waitOut();
      }
      expect((await a.operator("reenable", ["--user", user])).code).toBe(0);
      await attempt(user, "one-wrong-password-0000", source());
      await jump(Math.floor(lim.longestWaitSeconds / 2));
      expect(await ok(user, pwOf(user), source()), "at half the longest wait the correct password is refused").toBe(false);
      await jump(Math.ceil(lim.longestWaitSeconds / 2) + 1);
      expect(await ok(user, pwOf(user), source()), "at the longest wait it succeeds").toBe(true);
    });

    it("TC-AUTH-030 (k) the production longest wait is at least one hour", () => {
      // REQ-SEC-062 item 1
      expect(lim.productionLongestWaitSeconds).toBeGreaterThanOrEqual(3600);
    });

    it("TC-AUTH-030 (m) parallel attempts at the moment a wait ends: at most one is checked", async () => {
      // REQ-SEC-062 item 3
      expect(lim.L, "test values with L > N + 1").toBeGreaterThan(lim.N + 1);
      expect(lim.L, "and L <= N + 50").toBeLessThanOrEqual(lim.N + 50);
      const user = await account("thm");
      await wrong(user, source(), lim.N);
      await jump(lim.firstWaitSeconds + 1);
      await Promise.all(Array.from({ length: 50 }, () => attempt(user, `wrong-${uniq("p")}`, source())));
      expect(await ok(user, pwOf(user), source()), "the correct password before the next wait has passed is refused").toBe(false);
      await waitOut();
      expect(await ok(user, pwOf(user), source()), "after that wait it succeeds: sign-in was not disabled").toBe(true);
    });
  });
}
