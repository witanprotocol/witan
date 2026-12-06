// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// TC-AUTH-030 (spec/security/conformance-cases.md section 5; REQ-SEC-062, 069, 048, REQ-PRIN-024, 025; plan Task 17): sign-in throttling. Built-in directory mode.
// Built here: (a) to (f), (i) with the trusted proxy, (j) with the operator command, (k) and (m), and the operator-command tail of (c). The values N, M, L and the
// waits come from the server's declaration (`GET /__test/limits`). "Waiting out" a wait moves the seam clock past the longest wait. Each part makes its own account
// and uses its own sources, so no part starts with recorded failures. The sources S1, S2, S3 are client addresses as the server determines them: the harness's
// requests reach the server through a proxy the test deployment trusts and name the address in `X-Forwarded-For` (REQ-SEC-062 item 6; the right-most untrusted
// entry is the source). Left for the merge with the server branch: (i) first half (no trusted proxy; it needs a deployment without one), (h) which is a known skip,
// and the parts that need the admin page, the out-of-band channel, passkey sign-in or the email address, which stay `notBuilt` by their exact qualifiers.
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from "vitest";
import type { Limits } from "../adapter.js";
import { nextSource } from "../accounts.js";
import { shape, uniq } from "./approval-support.js";
import { auditReader } from "./audit-read.js";
import { dirSupport } from "./dir-support.js";
import { fixtureSanity } from "./leak.js";
import { grep } from "../grep.js";
import type { World } from "./world.js";
import { notBuilt } from "./support.js";

/** A client address no other part of the run has used. */
const source = (): string => nextSource();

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
    notBuilt("TC-AUTH-030 (c), (g) account comparison and audit", "the comparison of erin's account before and after the re-enable (authenticators, groups, no user created, no session issued) needs the account read seam of slice 3, and the notice of the re-enable needs the out-of-band channel (slice 3)");
    notBuilt("TC-AUTH-030 (h) run 3", "the third run needs the server's declared number of device-token failures, which the limits declaration does not carry yet");
    it.skip("TC-AUTH-030 (g) passkey path", () => undefined);
    // These cases test the waits themselves: the driver must not wait them out between attempts.
    beforeEach(() => {
      w.adapter.accounts.waitsOut = false;
    });
    afterEach(() => {
      w.adapter.accounts.waitsOut = true;
    });
    beforeAll(async () => {
      await w.ensure();
      await a.resetTime(); // the earlier cases moved the clock forward for TOTP steps and waits: start from real time
      w.forget();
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
      const nobody = `nobody-${uniq("u")}`;
      const wrongPw = await attempt(a1, "not-the-password-0000", source());
      const unknown = await attempt(a1, "not-the-password-0000", source(), nobody);
      await wrong(a1, source(), lim.N);
      const during = await attempt(a1, pwOf(a1), source());
      for (let i = 0; i < lim.L; i++) {
        await attempt(e1, `wrong-${i}-${uniq("p")}`, source());
        await waitOut();
      }
      const disabled = await attempt(e1, pwOf(e1), source());
      // The account name the client typed may be echoed back in the form: that is no oracle, so each page is compared with its own typed name scrubbed.
      for (const [label, r, typed] of [["an unknown name", unknown, nobody], ["a correct password during the throttle", during, a1], ["a correct password while disabled", disabled, e1]] as const)
        expect(shape(r.page, [typed]), `${label} answers like a wrong password`).toBe(shape(wrongPw.page, [a1]));
      for (const r of [wrongPw, unknown, during, disabled]) expect(await acc.signedIn(r.browser), "none creates a page session").toBe(false);
    });

    for (const damage of ["one byte of her record changed", "her record row deleted"] as const) {
      it(`TC-AUTH-030 (e) a record that fails to open (${damage}): the correct password gets the response for a wrong password, each attempt counts, L of them disable the account`, { timeout: 900_000 }, async () => {
        // REQ-SEC-062 item 5 with the C4 ruling (REQ-CRYPT-111 item 5, REQ-CRYPT-128 item 4): never "unavailable", and the attempt is counted on the account.
        const D = dirSupport(w);
        // A restart puts the server clock back to real time. The waits of this case are set on the clock before the restart, so the case starts on real time: a wait set by an
        // earlier case's clock jumps would otherwise lie ahead of the clock after the restart and refuse (uncounted) every attempt.
        await a.resetTime();
        w.forget();
        const { mark, since } = auditReader(a);
        const user = await account("the2");
        const handle = await w.handle(user);
        const wrongRef = await attempt(user, "not-the-password-0000", source());
        const unknownRef = await attempt(user, "not-the-password-0000", source(), `nobody-${uniq("u")}`);
        const alertCount = async (): Promise<number> => Number((await a.sql("item", "select coalesce(sum(occurrences), 0) from integrity_alerts")).trim());
        const alertsBefore = await alertCount();
        const copy = await D.copyRow(handle);
        await D.stopped();
        try {
          if (damage === "her record row deleted") await D.deleteRow(handle);
          else await D.flipByte(handle);
        } finally {
          await D.started();
        }
        const m = await mark();
        try {
          const trail: string[] = [];
          for (let i = 0; i < lim.L; i++) {
            const r = await attempt(user, pwOf(user), source());
            trail.push(`#${i + 1}: ${r.page.status}; ${(await a.guardState()).replace(/^.*?now\): /, "")}`);
            expect(await acc.signedIn(r.browser), `attempt ${i + 1}: no page session`).toBe(false);
            expect(shape(r.page, [user]), `attempt ${i + 1}: the response is the response for a wrong password, not "unavailable"`).toBe(shape(wrongRef.page, [user]));
            expect(shape(r.page, [user]), `attempt ${i + 1}: and for an unknown account name`).toBe(shape(unknownRef.page, [user]));
            await waitOut();
          }
          const disabled = (await since(m)).filter((x) => x.action === "account.password_disable" && x.refs.some(([t, id]) => t === "person" && id === handle));
          expect(disabled, `after L such attempts password sign-in is disabled: one account.password_disable record (each attempt counted on her account); her handle is ${handle}; the records of the run: ${(await since(m)).map((x) => x.action).join(", ")}; per attempt: ${trail.join(" || ")}; ${await a.guardState()}`).toHaveLength(1);
          expect((await alertCount()) - alertsBefore, "the integrity alert is raised").toBeGreaterThanOrEqual(1);
          expect(grep(Buffer.from(await a.sql("item", "select row_to_json(r)::text from integrity_alerts r"), "utf8"), [user, handle]), "and is content-free").toEqual([]);
        } finally {
          await D.stopped();
          await D.putBack(handle, copy);
          await D.started();
          await D.dropCopy(copy);
        }
      });
    }

    it("TC-AUTH-030 (f) refused attempts do not count", async () => {
      // REQ-SEC-062 item 3
      const user = await account("thg");
      for (let i = 0; i < lim.L - 1; i++) {
        await attempt(user, `wrong-${i}-${uniq("p")}`, source());
        // no wait after the last of the L - 1 failures: a wait is then in force, and the 20 attempts below are refused by it
        if (i < lim.L - 2) await waitOut();
      }
      expect(await ok(user, pwOf(user), source()), "control: a wait is in force after L - 1 failures, so the correct password is refused at once").toBe(false);
      await wrong(user, source(), 20);
      await waitOut();
      expect(await ok(user, pwOf(user), source()), "the 20 refused attempts were not counted toward L").toBe(true);
    });

    it("TC-AUTH-030 (h) run 2: failures from a browser with a device token count toward L", async () => {
      // REQ-SEC-062 item 3 (applies to every server: without the device-token exemption the token changes nothing)
      const user = await account("thh");
      const b1 = acc.newBrowser();
      const first = await acc.signIn(user, { browser: b1, factor: "none", headers: via(source()) });
      expect(await acc.signedIn(first.browser), "alice signs in from B1, which receives a device token").toBe(true);
      await a.signOut(b1.jar.header());
      for (let i = 0; i < lim.L - 2; i++) {
        await attempt(user, `wrong-${i}-${uniq("p")}`, source());
        await waitOut();
      }
      for (let i = 0; i < 2; i++) {
        await acc.signIn(user, { browser: b1, password: `wrong-b1-${i}-${uniq("p")}`, factor: "none", headers: via(source()) });
        await waitOut();
      }
      const last = await acc.signIn(user, { browser: b1, factor: "none", headers: via(source()) });
      expect(await acc.signedIn(last.browser), "after every wait has passed the correct password from B1 is refused: the failures counted toward L").toBe(false);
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
      expect(lim.firstWaitSeconds, "test values: the first wait is under half of the longest wait").toBeLessThan(lim.longestWaitSeconds / 2);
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
      expect(lim.secondWaitSeconds, "the run declares the wait after N + 1 failures").toBeDefined();
      expect(lim.secondWaitSeconds as number, "test values: it is shorter than the longest wait").toBeLessThan(lim.longestWaitSeconds);
      if (lim.thirdWaitSeconds !== undefined) expect(lim.thirdWaitSeconds, "test values: the wait after N + 2 failures is longer").toBeGreaterThan(lim.secondWaitSeconds as number);
      const user = await account("thm");
      await wrong(user, source(), lim.N);
      await jump(lim.firstWaitSeconds + 1);
      await Promise.all(Array.from({ length: 50 }, () => attempt(user, `wrong-${uniq("p")}`, source())));
      expect(await ok(user, pwOf(user), source()), "the correct password before the next wait has passed is refused").toBe(false);
      // At most one of the 50 was checked, so the wait that follows is the one after N + 1 failures (if k were checked it would be the longer wait after N + k).
      await jump((lim.secondWaitSeconds as number) + 1);
      expect(await ok(user, pwOf(user), source()), "after the wait following N + 1 failures it succeeds: at most one was checked").toBe(true);
    });
  });
}
