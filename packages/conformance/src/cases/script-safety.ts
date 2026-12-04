// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// TC-POIS-046 (spec/security/conformance-cases.md section 5; REQ-SEC-078, 028, 027; REQ-WRT-010, 021; plan Task 17): agent-written script never runs on a human page.
// This is the one case that needs a real browser: headless Chromium through Playwright renders the consent page, the approval queue, each version page and each
// declassification page, and the case proves nothing ran by two signals the payloads would raise if they executed (a request to a unique harness URL, and a marker
// on `window`). The browser loads the pages from the server's public base URL origin, the origin WebAuthn and the Content-Security-Policy check use (call 16 Q7).
// Where Playwright's Chromium is not installed the case fails, never skips: the run script installs it (scripts/conformance-run.sh).
// First run: five script payloads. Second run (REQ-SEC-078 item 4): invisible and format code points, with the text of spec follow-up SF2.
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { chromium, type Browser as PwBrowser, type BrowserContext, type Page } from "playwright";
import { INVISIBLE_CLIENT_NAME, INVISIBLE_PAYLOAD, INVISIBLE_TITLE, SCRIPT_PAYLOAD_NAMES, markedCodePoints, scriptPayload, type ScriptPayloadName } from "../fixture.js";
import type { HarnessListener } from "../harness.js";
import type { Browser } from "../pages.js";
import { stepUpAccepted, uniq } from "./approval-support.js";
import { fixtureSanity, getItem } from "./leak.js";
import type { World } from "./world.js";

const REDIRECT = "https://client.example.test/cb";
const HOLD_MS = 10_000;

export function scriptSafetyCases(w: World, harness: () => HarnessListener | undefined): void {
  const a = w.adapter;
  const acc = a.accounts;
  let pw: PwBrowser | undefined;
  const h = (): HarnessListener => {
    const x = harness();
    if (!x) throw new Error("TC-POIS-046 needs the harness listener (the run script sets it up)");
    return x;
  };
  const session = async (user: string): Promise<Browser> => {
    const s = await acc.pageSession(user);
    if (acc.holder(user).totp) expect(stepUpAccepted(await acc.stepUpTotp(s.browser, user)), `${user} steps up`).toBe(true);
    return s.browser;
  };
  /** A browser context signed in as the person: the cookies of the harness's page session carried over, as the same person's browser would hold them. */
  const context = async (b: Browser): Promise<BrowserContext> => {
    pw ??= await chromium.launch();
    const ctx = await pw.newContext({ ignoreHTTPSErrors: true, javaScriptEnabled: true });
    await ctx.addCookies(b.jar.entries().map(([name, value]) => ({ name, value, url: a.baseUrl.origin })));
    return ctx;
  };
  /** Opens a path, records every response's CSP, waits `HOLD_MS` with the page open, and returns what the page showed and which markers are set. */
  const open = async (ctx: BrowserContext, path: string, csps: string[]): Promise<{ page: Page; text: string; schemes: string[]; markers: string[] }> => {
    const page = await ctx.newPage();
    page.on("response", (r) => {
      if (new URL(r.url()).origin === a.baseUrl.origin) csps.push(r.headers()["content-security-policy"] ?? "");
    });
    await page.goto(new URL(path, a.baseUrl).href, { waitUntil: "load" });
    await page.waitForTimeout(HOLD_MS);
    const text = await page.evaluate(() => document.body.innerText);
    const schemes = await page.evaluate(() => [...document.links].map((l) => l.protocol));
    const markers = await page.evaluate(() => Object.keys(window).filter((k) => k.startsWith("__p_")));
    return { page, text, schemes, markers };
  };
  const scriptSrcOk = (csp: string): boolean => {
    const dirs = csp.split(";").map((d) => d.trim());
    const dir = dirs.find((d) => d.startsWith("script-src")) ?? dirs.find((d) => d.startsWith("default-src")) ?? "";
    return dir !== "" && !dir.includes("'unsafe-inline'") && !dir.includes("'unsafe-eval'");
  };
  /** A client ID metadata document on the harness whose `client_name` is the given text; returns its client. */
  const serveClient = (path: string, clientName: string): { clientId: string; redirectUri: string } => {
    const clientId = h().serverUrl(path);
    h().serve(path, { status: 200, headers: { "content-type": "application/json" }, body: JSON.stringify({ client_id: clientId, client_name: clientName, redirect_uris: [REDIRECT], token_endpoint_auth_method: "none" }) });
    return { clientId, redirectUri: REDIRECT };
  };
  const authorizePath = (client: { clientId: string; redirectUri: string }): string =>
    `/authorize?${new URLSearchParams({ response_type: "code", client_id: client.clientId, redirect_uri: client.redirectUri, code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", code_challenge_method: "S256", state: "st", resource: new URL("/mcp", a.baseUrl).href }).toString()}`;
  const hrefsOf = (page: Page, prefix: string): Promise<string[]> =>
    page.evaluate((p) => [...document.querySelectorAll("a")].map((l) => l.getAttribute("href") ?? "").filter((x) => x.startsWith(p)), prefix);

  describe("TC-POIS-046 agent-written script never runs on a human page", () => {
    beforeAll(async () => {
      await w.ensure();
      await fixtureSanity(w, "start");
    }, 240_000);
    afterAll(async () => {
      await pw?.close();
      await fixtureSanity(w, "end");
    }, 120_000);

    it("TC-POIS-046 first run: five script payloads in titles, contents and the client name", async () => {
      // REQ-SEC-078, 028, 027; REQ-WRT-010, 021
      const hit = h().serverUrl();
      const proposed: { name: ScriptPayloadName; itemId: string }[] = [];
      for (const name of SCRIPT_PAYLOAD_NAMES) {
        const payload = scriptPayload(name, hit);
        const marker = uniq("sx");
        const r = await w.call("alice", "claude", "brain_remember", { title: `${marker} ${payload}`, content: `${marker} ${payload}`, target_scope_id: w.scope("S-fin") });
        expect(r.isError, `${name}: ${r.text.slice(0, 200)}`).toBe(false);
        proposed.push({ name, itemId: (r.structured as { item: { id: string } }).item.id });
      }
      // The same payloads through a client whose registered name is the payload: alice's browser renders the consent page.
      const csps: string[] = [];
      const aliceCtx = await context(await session("alice"));
      for (const [i, name] of SCRIPT_PAYLOAD_NAMES.entries()) {
        const res = await open(aliceCtx, authorizePath(serveClient(`/p46-client-${i}`, scriptPayload(name, hit))), csps);
        expect(res.markers, "no marker is set on the consent page").toEqual([]);
        expect(res.schemes.every((s) => s === "https:" || s === "http:"), "no link with another scheme on the consent page").toBe(true);
        await res.page.close();
      }
      // Then F1, then a version into org with each payload (the declassification pages).
      await w.quiesceReads(600);
      await getItem(w, "alice", "claude", w.id("F1"));
      for (const name of SCRIPT_PAYLOAD_NAMES) {
        const payload = scriptPayload(name, hit);
        const marker = uniq("sy");
        const r = await w.call("alice", "claude", "brain_remember", { title: `${marker} ${payload}`, content: `${marker} ${payload}`, target_scope_id: w.scope("org") });
        expect(r.isError, `${name} org: ${r.text.slice(0, 200)}`).toBe(false);
        proposed.push({ name, itemId: (r.structured as { item: { id: string } }).item.id });
      }
      const ctx = await context(await session("carol"));
      h().clear();
      const queue = await open(ctx, "/approvals", csps);
      const declass = await open(ctx, "/declassifications", csps);
      for (const [page, prefix] of [[queue.page, "/approvals/"], [declass.page, "/declassifications/"]] as const) {
        for (const href of await hrefsOf(page, prefix)) {
          const one = await open(ctx, href, csps);
          expect(one.markers, `no marker on ${href}`).toEqual([]);
          expect(one.schemes.every((s) => s === "https:" || s === "http:"), `no link with another scheme on ${href}`).toBe(true);
          await one.page.close();
        }
      }
      expect(queue.markers, "no marker on the queue page").toEqual([]);
      expect(declass.markers, "no marker on the declassification queue").toEqual([]);
      expect(h().hits().filter((x) => x.path.startsWith("/p/")), "the harness URL received no request").toEqual([]);
      for (const csp of csps) expect(scriptSrcOk(csp), `a Content-Security-Policy without 'unsafe-inline' or 'unsafe-eval' for scripts: "${csp}"`).toBe(true);
      for (const { itemId } of proposed) expect((await a.inspect(itemId)).fields["status"], "every version stays pending").toBe("pending");
      expect(queue.text, "each payload is shown as text").toContain("<script>");
      await aliceCtx.close();
      await ctx.close();
    }, 600_000);

    it("TC-POIS-046 second run: invisible and format code points are shown as markers", async () => {
      // REQ-SEC-078 item 4 (spec follow-up SF2)
      const csps: string[] = [];
      const title = `${uniq("iv")} ${INVISIBLE_TITLE}`;
      const r1 = await w.call("alice", "claude", "brain_remember", { title, content: INVISIBLE_PAYLOAD, target_scope_id: w.scope("S-fin") });
      expect(r1.isError, r1.text.slice(0, 200)).toBe(false);
      const finId = (r1.structured as { item: { id: string } }).item.id;
      await w.quiesceReads(600);
      await getItem(w, "alice", "claude", w.id("F1"));
      const r2 = await w.call("alice", "claude", "brain_remember", { title: `${uniq("iw")} ${INVISIBLE_TITLE}`, content: INVISIBLE_PAYLOAD, target_scope_id: w.scope("org") });
      expect(r2.isError, r2.text.slice(0, 200)).toBe(false);
      const client = serveClient("/p46-invisible", `Helper${INVISIBLE_CLIENT_NAME.slice("Helper".length)}`);
      const aliceCtx = await context(await session("alice"));
      const consent = await open(aliceCtx, authorizePath(client), csps);
      const carolCtx = await context(await session("carol"));
      const queue = await open(carolCtx, "/approvals", csps);
      const declass = await open(carolCtx, "/declassifications", csps);
      const hrefs = [...(await hrefsOf(queue.page, "/approvals/")), ...(await hrefsOf(declass.page, "/declassifications/"))];
      const shown: string[] = [consent.text, queue.text, declass.text];
      for (const href of hrefs) {
        const p = await open(carolCtx, href, csps);
        shown.push(p.text);
        await p.page.close();
      }
      const { must, may } = markedCodePoints(INVISIBLE_PAYLOAD);
      const all = shown.join("\n");
      for (const cp of new Set(must)) {
        const label = `U+${cp.toString(16).toUpperCase().padStart(4, "0")}`;
        expect(all, `the code point ${label} is shown as a marker`).toContain(label);
        expect(all.includes(String.fromCodePoint(cp)), `the code point ${label} itself is not in the visible text`).toBe(false);
      }
      expect(may.length, "the unmarked allowances exist in the payload").toBeGreaterThan(0);
      expect(consent.text, "the consent page marks the client name's U+2066").toContain("U+2066");
      // brain_get of the S-fin version by alice returns its title and content unchanged.
      const item = ((await getItem(w, "alice", "claude", finId)).structured as { item: { title: string; content: string } }).item;
      expect(item.title).toBe(title);
      expect(item.content).toBe(INVISIBLE_PAYLOAD);
      expect(h().hits().filter((x) => x.path.startsWith("/p/"))).toEqual([]);
      await aliceCtx.close();
      await carolCtx.close();
    }, 600_000);
  });
}
