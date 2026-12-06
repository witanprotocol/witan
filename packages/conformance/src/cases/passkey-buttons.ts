// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The passkey buttons work in a real browser (BP-26 final review U1; REQ-SEC-074, REQ-SEC-078 item 3). A page's first-party script queries its button when it
// runs: loaded in the head without `defer` it finds no button, leaves it hidden, and no passkey step ever works, which no request-level case can see. Headless
// Chromium with a virtual authenticator (the DevTools WebAuthn domain) clicks each visible passkey button of the pages: register on /account/factors, sign in on
// the code page that follows the password, and step up on /stepup. Where Playwright's Chromium is not installed the case fails, never skips (the run script installs it).
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { chromium, type Browser as PwBrowser, type Page } from "playwright";
import { uniq } from "./approval-support.js";
import { fixtureSanity } from "./leak.js";
import { signedInContext } from "./playwright-support.js";
import type { World } from "./world.js";

export function passkeyButtonCases(w: World): void {
  const a = w.adapter;
  const acc = a.accounts;
  const pub = new URL(acc.origin);
  let pw: PwBrowser | undefined;
  /** Waits for the button to be shown and clicks it. */
  const press = async (page: Page, selector: string, what: string): Promise<void> => {
    const button = page.locator(selector);
    await button.waitFor({ state: "visible", timeout: 10_000 }).catch(() => {
      throw new Error(`${what}: the passkey button ${selector} is not visible on ${page.url()} (its script ran before the button existed, or did not run)`);
    });
    await button.click();
  };

  describe("TC-POIS-046 passkey buttons in a real browser", () => {
    beforeAll(async () => {
      await w.ensure();
      await fixtureSanity(w, "start");
    }, 240_000);
    afterAll(async () => {
      await pw?.close();
      await fixtureSanity(w, "end");
    }, 120_000);

    it("TC-POIS-046 passkey buttons: register, sign in and step up each work with a click", { timeout: 300_000 }, async () => {
      pw = await chromium.launch();
      const user = uniq("pk");
      await a.addUser({ username: user, password: `${user}-conformance-pw`, groups: [] });
      const ctx = await signedInContext(pw, pub, (await acc.pageSession(user)).browser);
      const page = await ctx.newPage();
      const cdp = await ctx.newCDPSession(page);
      await cdp.send("WebAuthn.enable");
      await cdp.send("WebAuthn.addVirtualAuthenticator", {
        options: { protocol: "ctap2", transport: "internal", hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true },
      });
      const failures: string[] = [];
      page.on("pageerror", (e) => failures.push(String(e)));
      // Register (the first factor of the account: no step-up is asked).
      await page.goto(new URL("/account/factors", pub).href, { waitUntil: "load" });
      await press(page, "[data-register]", "register");
      await page.waitForFunction(() => (document.getElementById("register-status")?.textContent ?? "") !== "" || location.pathname !== "/account/factors", undefined, { timeout: 15_000 });
      const shown = await page.evaluate(() => document.getElementById("register-status")?.textContent ?? "");
      expect(shown, `registering: the page says the passkey was added (${shown})`).not.toMatch(/could not|confirm it is you/i);
      const codes = await page.evaluate(() => document.getElementById("register-codes")?.textContent ?? "");
      expect(codes.split("\n").filter((c) => c.trim() !== ""), "the first binding shows its 10 recovery codes on the page").toHaveLength(10);
      // Sign in: the password, then the passkey button of the code page.
      await ctx.clearCookies();
      await page.goto(new URL("/signin", pub).href, { waitUntil: "load" });
      await page.fill('input[name="username"]', user);
      await page.fill('input[name="password"]', `${user}-conformance-pw`);
      await page.press('input[name="password"]', "Enter");
      await press(page, "[data-passkey]", "sign in");
      await page.waitForURL((u) => !/^\/(signin|webauthn)/.test(u.pathname), { timeout: 15_000 });
      expect((await page.context().cookies()).some((c) => /session/i.test(c.name)), "after the passkey the browser holds a page session").toBe(true);
      // Step up.
      await page.goto(new URL("/stepup", pub).href, { waitUntil: "load" });
      await press(page, "[data-passkey]", "step up");
      await page.waitForURL((u) => u.pathname !== "/stepup", { timeout: 15_000 });
      expect(await page.evaluate(() => document.getElementById("passkey-status")?.textContent ?? ""), "the step-up page reports no failure").not.toMatch(/failed|wait/i);
      expect(failures, "no script error on any of the pages").toEqual([]);
      await ctx.close();
    });
  });
}
