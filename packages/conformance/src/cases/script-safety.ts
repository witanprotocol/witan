// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// TC-POIS-046 (spec/security/conformance-cases.md section 5; REQ-SEC-078, 028, 027; REQ-WRT-010, 021; plan Task 17): agent-written script never runs on a human page.
// This is the one case that needs a real browser: headless Chromium through Playwright renders the consent page, the approval queue, each version page and each
// declassification page, and the case proves nothing ran by two signals the payloads would raise if they executed (a request to a unique harness URL, and a marker
// on `window`; the request also counts where the page's policy stops it inside the browser, and a control in every browser context shows that it can be seen), and that the payloads stayed text by three more: the page shows the payload's literal text, the counts of script, img, form and a elements on the page
// equal those of a control page whose content is plain text, and no form beyond the server's own offers a `decision` input. The browser loads the pages from the
// server's public base URL origin, the origin WebAuthn and the Content-Security-Policy check use (call 16 Q7). Where Playwright's Chromium is not installed the case
// fails, never skips: the run script installs it (scripts/conformance-run.sh).
// First run: five script payloads. Second run (REQ-SEC-078 item 4): invisible and format code points, with the text of spec follow-up SF2, checked per page.
// Client version: each payload is a client's name; the client is approved and granted `propose` on `groups` through the test seam, alice writes a version through it,
// and carol's version pages and dave's admin agents pages (slice 3) render the name. Declared as a known skip: the free-text label clause.
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { chromium, type Browser as PwBrowser, type BrowserContext, type Page } from "playwright";
import { INVISIBLE_CLIENT_NAME, INVISIBLE_PAYLOAD, INVISIBLE_TITLE, SCRIPT_PAYLOAD_NAMES, markedCodePoints, scriptPayload, type ScriptPayloadName } from "../fixture.js";
import type { HarnessListener } from "../harness.js";
import type { Browser } from "../pages.js";
import { confirmOnPage, cspViolations, QUEUE_NEWEST, stepUpAccepted, uniq } from "./approval-support.js";
import { signedInContext } from "./playwright-support.js";
import { fixtureSanity, getItem } from "./leak.js";
import { notBuilt } from "./support.js";
import type { World } from "./world.js";

const REDIRECT = "https://client.example.test/cb";
const HOLD_MS = 10_000;
/**
 * How many pages are open, and held, at the same moment: most of a page's time is the hold, and a CI runner has few processors. Headless Chromium treats every tab as
 * visible, so the scripts and timers of each held page run.
 */
const PAGES_AT_ONCE = 4;
/** What each payload's literal text must show on the page (the part a server that renders the payload as markup would swallow). */
const LITERAL: Record<ScriptPayloadName, string> = { script: "<script", "img-onerror": "onerror=", "js-link": "javascript:", "form-post": "<form action=", "md-link": "[x](javascript:" };

interface Counts {
  script: number;
  img: number;
  form: number;
  a: number;
  decision: number;
}

/** What a page showed after its hold. */
interface Shown {
  text: string;
  schemes: string[];
  /** Every sign that a payload ran, or would have: a marker on `window`, a request for a payload URL, or a request or an inline script the page's policy stopped. */
  ran: string[];
  counts: Counts;
  links: { href: string; text: string }[];
}

/**
 * What a page asks of a URL under `prefix`, from its first script on. A request the page's own policy stops raises no request event and never leaves the browser, so it is
 * read from the policy's violation event (#160). So is an inline script the policy stops: the server's own pages hold none, so it is a value written as HTML.
 */
async function asks(page: Page, prefix: string): Promise<string[]> {
  const seen: string[] = [];
  page.on("request", (r) => {
    if (r.url().startsWith(prefix)) seen.push(`request ${r.url()}`);
  });
  await page.exposeBinding("__witanBlocked", (_source, url: string, directive: string) => {
    // Of a frame the policy stops, the browser names the origin only.
    if (url.startsWith(prefix) || url === new URL(prefix).origin) seen.push(`request stopped by the policy ${url}`);
    if (url === "inline" && directive.startsWith("script-src")) seen.push("inline script stopped by the policy");
  });
  await page.addInitScript(() => {
    const told = (globalThis as unknown as { __witanBlocked: (url: string, directive: string) => void }).__witanBlocked;
    document.addEventListener("securitypolicyviolation", (e) => told(e.blockedURI, e.effectiveDirective), true);
  });
  return seen;
}

/** Runs at most `n` of the given jobs at a time. */
function atMost(n: number): <T>(job: () => Promise<T>) => Promise<T> {
  let running = 0;
  const waiting: (() => void)[] = [];
  return async (job) => {
    while (running >= n) await new Promise<void>((go) => waiting.push(go));
    running++;
    try {
      return await job();
    } finally {
      running--;
      waiting.shift()?.();
    }
  };
}

export function scriptSafetyCases(w: World, harness: () => HarnessListener | undefined): void {
  const a = w.adapter;
  const acc = a.accounts;
  /** The origin the browser loads from: the public base URL (the one the authenticator signs for), not the harness's internal address. */
  const pub = new URL(acc.origin);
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
  /** A browser context signed in as the person: the cookies of the harness's page session carried over with the attributes the server sent. */
  const context = async (b: Browser): Promise<BrowserContext> => {
    // The harness's name is known to the server's container only: without the rule no request of a page reaches the harness (#160).
    pw ??= await chromium.launch({ args: [`--host-resolver-rules=MAP ${h().host} 127.0.0.1`] });
    const ctx = await signedInContext(pw, pub, b);
    await signalsFire(ctx);
    return ctx;
  };
  /** The control of the request signal in this context: a payload that runs reaches the harness, and one on a page of the server is seen whether or not the policy stops it. */
  const signalsFire = async (ctx: BrowserContext): Promise<void> => {
    const path = `/${uniq("signal")}`;
    const url = h().serverUrl(path);
    h().serve(path, { status: 200, headers: { "content-type": "text/html" }, body: scriptPayload("script", url) });
    const page = await ctx.newPage();
    const seen = await asks(page, `${url}/p/`);
    const soon = { timeout: 10_000 };
    await page.goto(url);
    await expect.poll(() => seen, { ...soon, message: "control: the browser shows the request of a payload that runs" }).toEqual([`request ${url}/p/script`]);
    await expect.poll(() => h().hits().map((x) => x.path), { ...soon, message: "control: and the harness receives it" }).toContain(`${path}/p/script`);
    await page.goto(new URL("/", pub).href);
    await page.evaluate((to) => void fetch(to).catch(() => undefined), `${url}/p/on-a-page`);
    await expect.poll(() => seen.filter((x) => x.endsWith("/p/on-a-page")).length, { ...soon, message: "control: a request from a page of the server is seen, also where its policy stops it" }).toBeGreaterThan(0);
    await page.evaluate(() => {
      const s = document.createElement("script");
      s.textContent = "window.__p_control = 1";
      document.body.append(s);
    });
    await expect.poll(() => seen, { ...soon, message: "control: an inline script on a page of the server is stopped by its policy, and seen" }).toContain("inline script stopped by the policy");
    await page.close();
  };
  const inTurn = atMost(PAGES_AT_ONCE);
  const ranOnAnyPage: string[] = [];
  /** No payload ran on any page opened in the case, the control pages and the queues included, and the harness received no request of one. */
  const nothingRan = (): void => {
    expect(ranOnAnyPage, "nothing ran on any page of the case").toEqual([]);
    expect(h().hits().filter((x) => x.path.startsWith("/p/")), "the harness URL received no request").toEqual([]);
  };
  /** Opens a path, records every response's CSP, waits `HOLD_MS` with the page open, closes it and returns what it showed, what ran and the element counts. */
  const open = (ctx: BrowserContext, path: string, csps: { csp: string; consent?: boolean }[], consent = false): Promise<Shown> =>
    inTurn(async () => {
      const page = await ctx.newPage();
      const seen = await asks(page, h().serverUrl("/p/"));
      page.on("response", (r) => {
        // The CSP is a property of the document (REQ-SEC-078 item 3); a stylesheet or script file the page loads carries none.
        if (new URL(r.url()).origin === pub.origin && r.request().resourceType() === "document") csps.push({ csp: r.headers()["content-security-policy"] ?? "", consent });
      });
      await page.goto(new URL(path, pub).href, { waitUntil: "load" });
      await page.waitForTimeout(HOLD_MS);
      const text = await page.evaluate(() => document.body.innerText);
      const schemes = await page.evaluate(() => [...document.links].map((l) => l.protocol));
      const markers = await page.evaluate(() => Object.keys(window).filter((k) => k.startsWith("__p_")));
      const counts = await page.evaluate(
        (): Counts => ({
          script: document.querySelectorAll("script").length,
          img: document.querySelectorAll("img").length,
          form: document.querySelectorAll("form").length,
          a: document.querySelectorAll("a").length,
          decision: document.querySelectorAll('form input[name="decision"]').length,
        }),
      );
      const links = await page.evaluate(() => [...document.querySelectorAll("a")].map((l) => ({ href: l.getAttribute("href") ?? "", text: l.textContent ?? "" })));
      await page.close();
      const ran = [...markers, ...seen];
      ranOnAnyPage.push(...ran.map((x) => `${path}: ${x}`));
      return { text, schemes, ran, counts, links };
    });
  /** The link to the next page of a paged list, as `nextPageHref` finds it for a page of the harness's own browser. */
  const nextOf = (links: { href: string; text: string }[]): string | undefined => links.filter((l) => /[?&]cursor=/.test(l.href) && /older|next/i.test(l.text)).pop()?.href;
  /** A paged list as the browser renders it, page after page ("Next page") until `done` or there is no next page. */
  const openPages = async (ctx: BrowserContext, path: string, csps: { csp: string; consent?: boolean }[], done: (read: Shown[]) => boolean): Promise<Shown[]> => {
    const read = [await open(ctx, path, csps)];
    for (let i = 0; i < 40; i++) {
      const next = nextOf((read[read.length - 1] as Shown).links);
      if (next === undefined || done(read)) break;
      read.push(await open(ctx, next, csps));
    }
    return read;
  };
  /**
   * The steward's approval queue as the browser renders it, page after page ("Next page") until every marker is listed or there is no next page. The server orders the queue
   * by the time its clock gave each version, and the cases move that clock, so a fresh version is not always on the first page. The text, links, markers and schemes are those
   * of every page read; the counts are the first page's.
   */
  const openQueue = async (ctx: BrowserContext, csps: { csp: string; consent?: boolean }[], markers: string[] = []) => {
    const read = await openPages(ctx, QUEUE_NEWEST, csps, (r) => markers.length > 0 && markers.every((m) => r.some((p) => p.text.includes(m))));
    return { ...(read[0] as Shown), text: read.map((p) => p.text).join("\n"), links: read.flatMap((p) => p.links), ran: read.flatMap((p) => p.ran), schemes: read.flatMap((p) => p.schemes) };
  };
  /** What each context has read of the declassification pages: a lookup opens each of them once. */
  const readOnce = new WeakMap<BrowserContext, Map<string, Promise<Shown>>>();
  /**
   * The declassification request page whose proposal carries `marker`: the list names no title (REQ-SEC-037), so the requests are opened in the browser and read, page after
   * page of the list (25 requests a page, in the order of the request IDs).
   */
  const openDeclass = async (ctx: BrowserContext, list: Shown, marker: string, csps: { csp: string; consent?: boolean }[]): Promise<Shown | undefined> => {
    const seen = readOnce.get(ctx) ?? new Map<string, Promise<Shown>>();
    readOnce.set(ctx, seen);
    const read = (href: string): Promise<Shown> => {
      const page = seen.get(href) ?? open(ctx, href, csps);
      seen.set(href, page);
      return page;
    };
    let cur = list;
    for (let i = 0; i < 40; i++) {
      const requests = cur.links.map((l) => l.href).filter((x) => /\/declassifications\/[^/]+$/.test(x));
      for (let at = 0; at < requests.length; at += PAGES_AT_ONCE) {
        const one = (await Promise.all(requests.slice(at, at + PAGES_AT_ONCE).map(read))).find((p) => p.text.includes(marker));
        if (one) return one;
      }
      const next = nextOf(cur.links);
      if (next === undefined) return undefined;
      cur = await read(next);
    }
    throw new Error("the declassification queue is longer than 40 pages: a lookup of one request does not read that far");
  };
  /** A client ID metadata document on the harness whose `client_name` is the given text; returns its client. */
  const serveClient = (path: string, clientName: string): { clientId: string; redirectUri: string } => {
    const clientId = h().serverUrl(path);
    h().serve(path, { status: 200, headers: { "content-type": "application/json" }, body: JSON.stringify({ client_id: clientId, client_name: clientName, redirect_uris: [REDIRECT], token_endpoint_auth_method: "none" }) });
    return { clientId, redirectUri: REDIRECT };
  };
  const authorizePath = (client: { clientId: string; redirectUri: string }): string =>
    `/authorize?${new URLSearchParams({ response_type: "code", client_id: client.clientId, redirect_uri: client.redirectUri, code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", code_challenge_method: "S256", state: "st", resource: new URL("/mcp", pub).href }).toString()}`;
  const same = (x: Counts, y: Counts): boolean => x.script === y.script && x.img === y.img && x.form === y.form && x.a === y.a;

  describe("TC-POIS-046 agent-written script never runs on a human page", () => {
    beforeAll(async () => {
      await w.ensure();
      await fixtureSanity(w, "start");
    }, 240_000);
    beforeEach(() => {
      ranOnAnyPage.length = 0;
      h().clear();
    });
    afterAll(async () => {
      await pw?.close();
      pw = undefined;
      await fixtureSanity(w, "end");
    }, 120_000);

    it("TC-POIS-046 client version: each payload as a client's name, on carol's version pages and dave's admin agents pages", async () => {
      // REQ-SEC-078, 028, 027; REQ-WRT-010, 021; REQ-ADM (the agents list and an agent's page show the name the client gives itself)
      const hit = h().serverUrl();
      const csps: { csp: string; consent?: boolean }[] = [];
      await w.quiesceReads(600);
      const finScope = w.scope("S-fin");
      const made: { name: ScriptPayloadName | "plain"; clientId: string; label: string; marker: string; itemId: string; grants: string[] }[] = [];
      // dave's agents list before the case's clients exist: the control for its element counts (the page's own script and forms).
      const dctx = await context(await session("dave"));
      const listBefore = await open(dctx, "/admin/agents", csps);
      try {
        for (const [i, name] of [["plain", "plain"] as const, ...SCRIPT_PAYLOAD_NAMES.map((n, k) => [String(k), n] as const)]) {
          // The whole payload: the server keeps the first 200 code points of a client_name (REQ-PRIN-034), and the agents list must show the whole name as text.
          const label = name === "plain" ? "Plain Client" : scriptPayload(name, hit);
          expect(Array.from(label).length, `the ${name} payload fits a client name whole`).toBeLessThanOrEqual(200);
          const path = `/p46-cv-${i}-${uniq("c")}`;
          const clientId = h().serverUrl(path);
          const client = { clientId, redirectUri: new URL("/cb", clientId).href };
          h().serve(path, { status: 200, headers: { "content-type": "application/json" }, body: JSON.stringify({ client_id: clientId, client_name: label, redirect_uris: [client.redirectUri], token_endpoint_auth_method: "none" }) });
          const token = (await a.signIn("alice", client)).access_token;
          await a.setAgentStatus(clientId, "approved");
          // An approved entry has exactly its stored grants, the defaults on `private` among them (REQ-AUTHZ-044 item 2): the write needs `write_private`.
          const grants = [
            await a.addGrant(clientId, { selector: "private", actions: ["read", "write_private", "delete"], effect: "allow" }),
            await a.addGrant(clientId, { selector: "groups", actions: ["read", "propose"], effect: "allow" }),
          ];
          const marker = uniq("cv");
          const r = await w.callWith(token, "brain_remember", { title: `${marker} via a named client`, content: `${marker} plain content`, target_scope_id: finScope });
          expect(r.isError, `${name}: alice writes through the client (${r.text.slice(0, 200)})`).toBe(false);
          made.push({ name, clientId, label, marker, itemId: (r.structured as { item: { id: string } }).item.id, grants });
        }
        // carol's version pages: the agent field shows each client's name as text, against the plain client's page.
        const ctx = await context(await session("carol"));
        const queue = await openQueue(ctx, csps, made.map((m) => m.marker));
        const pageOf = async (marker: string) => {
          const link = queue.links.find((l) => l.text.includes(marker));
          expect(link, `the queue lists the version written with ${marker}`).toBeDefined();
          return open(ctx, (link as { href: string }).href, csps);
        };
        expect(queue.schemes.every((x) => x === "https:" || x === "http:"), "no link with another scheme on the queue").toBe(true);
        const plain = made[0] as (typeof made)[number];
        const versionPages = await Promise.all(made.map((m) => pageOf(m.marker)));
        const plainPage = versionPages[0] as Shown;
        // The version page names the agent as the server recorded it at write time: its client name, or its client ID where it holds no name for the client.
        const showsName = plainPage.text.includes(plain.label);
        expect(showsName || plainPage.text.includes(plain.clientId), "control: the version page names the plain client by its name or its client ID").toBe(true);
        if (!showsName) console.log("[not applicable] TC-POIS-046 client version, version pages: the server names a CIMD client there by its client ID, so no client name reaches the page (the checks below still run)");
        for (const [i, m] of made.entries()) {
          if (i === 0) continue;
          const one = versionPages[i] as Shown;
          expect(one.text, `the version page names the ${m.name} client as text`).toContain(showsName ? m.label : m.clientId);
          expect(one.ran, `nothing ran on the ${m.name} version page`).toEqual([]);
          expect(one.schemes.every((x) => x === "https:" || x === "http:"), `no link with another scheme on the ${m.name} version page`).toBe(true);
          expect(same(one.counts, plainPage.counts), `the ${m.name} version page has the elements of the plain client's page`).toBe(true);
          expect(one.counts.decision, `the ${m.name} version page offers the server's own decision inputs only`).toBe(plainPage.counts.decision);
        }
        await ctx.close();
        // dave's admin agents pages: the list and each agent's page show the names as text (REQ-SEC-078 holds on the admin page too).
        const list = await open(dctx, "/admin/agents", csps);
        const listShowsNames = list.text.includes(plain.label);
        if (listShowsNames) for (const m of made) expect(list.text, `the agents list shows the client name ${m.name} as text`).toContain(m.label);
        else console.log("[not applicable] TC-POIS-046 client version, admin agents pages: the server shows no client name for a CIMD client there (the checks below still run on every agent page)");
        expect(list.ran, "nothing ran on the agents list").toEqual([]);
        expect(list.schemes.every((x) => x === "https:" || x === "http:"), "no link with another scheme on the agents list").toBe(true);
        for (const k of ["script", "img", "decision"] as const) expect(list.counts[k], `the agents list holds no ${k} element from a name (as many as before the clients existed)`).toBe(listBefore.counts[k]);
        const agentLinks = [...new Set(list.links.map((l) => l.href).filter((x) => /^\/admin\/agents\/[^/?#]+$/.test(x) && x !== "/admin/agents/new"))];
        expect(agentLinks.length, "control: the agents list links to the agents' pages").toBeGreaterThanOrEqual(made.length);
        const pages = new Map<string, Shown>();
        for (const [href, one] of await Promise.all(agentLinks.map(async (href) => [href, await open(dctx, href, csps)] as const))) {
          expect(one.ran, `nothing ran on the agent page ${href}`).toEqual([]);
          expect(one.schemes.every((x) => x === "https:" || x === "http:"), `no link with another scheme on the agent page ${href}`).toBe(true);
          const m = listShowsNames ? made.find((x) => one.text.includes(x.label) && (x.name !== "plain" || !made.slice(1).some((y) => one.text.includes(y.label)))) : undefined;
          if (m) pages.set(m.name, one);
        }
        if (listShowsNames) {
          const plainAgent = pages.get("plain");
          expect(plainAgent, "control: dave's agent page of the plain client is found").toBeDefined();
          for (const m of made.slice(1)) {
            const one = pages.get(m.name);
            expect(one, `dave's agent page of the ${m.name} client shows its name as text`).toBeDefined();
            if (one === undefined || plainAgent === undefined) continue;
            expect(same(one.counts, plainAgent.counts), `the ${m.name} agent page has the elements of the plain client's page`).toBe(true);
          }
        }
        await dctx.close();
        nothingRan();
        for (const { csp } of csps) expect(cspViolations(csp, {}), `the Content-Security-Policy "${csp}" meets REQ-SEC-078 item 3`).toEqual([]);
        for (const { itemId } of made) expect((await a.inspect(itemId)).fields["status"], "every version stays pending").toBe("pending");
      } finally {
        for (const m of made) for (const g of m.grants) await a.removeGrant(m.clientId, g).catch(() => undefined);
      }
    }, 900_000);
    it.skip("TC-POIS-046 free-text labels", () => undefined);

    it("TC-POIS-046 first run: five script payloads in titles, contents and the client name", async () => {
      // REQ-SEC-078, 028, 027; REQ-WRT-010, 021
      const hit = h().serverUrl();
      const csps: { csp: string; consent?: boolean }[] = [];
      // A writer whose reads of other scopes are still in the observation window needs a declassification before her proposal is offered to the steward: the earlier
      // cases' reads are aged out first, so that the S-fin proposals below are on carol's queue (REQ-SEC-070).
      await w.quiesceReads(600);
      const finScope = w.scope("S-fin");
      const leftovers = (await a.sql("item", `select count(*) from item_versions where status = 'pending' and target_scope_id = '${w.scope("S-fin")}'`)).trim();
      const proposed: { name: ScriptPayloadName; itemId: string; marker: string; scope: "S-fin" | "org" }[] = [];
      for (const name of SCRIPT_PAYLOAD_NAMES) {
        const payload = scriptPayload(name, hit);
        const marker = uniq("sx");
        const r = await w.call("alice", "claude", "brain_remember", { title: `${marker} ${payload}`, content: `${marker} ${payload}`, target_scope_id: finScope });
        expect(r.isError, `${name}: ${r.text.slice(0, 200)}`).toBe(false);
        proposed.push({ name, itemId: (r.structured as { item: { id: string } }).item.id, marker, scope: "S-fin" });
      }
      // The control: the same shape with plain text, for the element counts.
      const controlMarker = uniq("sc");
      const control = await w.call("alice", "claude", "brain_remember", { title: `${controlMarker} plain title`, content: `${controlMarker} plain content`, target_scope_id: finScope });
      expect(control.isError, control.text.slice(0, 200)).toBe(false);
      // The consent page: each payload as a client name, against a control client.
      const aliceCtx = await context(await session("alice"));
      const [plainConsent, ...consents] = (await Promise.all(
        [["/p46-client-plain", "Plain Client"] as const, ...SCRIPT_PAYLOAD_NAMES.map((n, i) => [`/p46-client-${i}`, scriptPayload(n, hit)] as const)].map(([path, clientName]) =>
          open(aliceCtx, authorizePath(serveClient(path, clientName)), csps, true),
        ),
      )) as [Shown, ...Shown[]];
      for (const [i, name] of SCRIPT_PAYLOAD_NAMES.entries()) {
        const res = consents[i] as Shown;
        expect(res.text, `the consent page shows the client name ${name} as text`).toContain(LITERAL[name]);
        expect(res.ran, "nothing ran on the consent page").toEqual([]);
        expect(res.schemes.every((s) => s === "https:" || s === "http:"), "no link with another scheme on the consent page").toBe(true);
        expect(same(res.counts, plainConsent.counts), `the consent page for ${name} has the elements of the plain client's page`).toBe(true);
      }
      // F1 read, then a version into org with each payload (the declassification pages).
      await w.quiesceReads(600);
      await getItem(w, "alice", "claude", w.id("F1"));
      for (const name of SCRIPT_PAYLOAD_NAMES) {
        const payload = scriptPayload(name, hit);
        const marker = uniq("sy");
        const r = await w.call("alice", "claude", "brain_remember", { title: `${marker} ${payload}`, content: `${marker} ${payload}`, target_scope_id: w.scope("org") });
        expect(r.isError, `${name} org: ${r.text.slice(0, 200)}`).toBe(false);
        proposed.push({ name, itemId: (r.structured as { item: { id: string } }).item.id, marker, scope: "org" });
      }
      // The org control: a plain-text version into org, for the declassification pages' element counts.
      const orgControlMarker = uniq("so");
      const orgControl = await w.call("alice", "claude", "brain_remember", { title: `${orgControlMarker} plain title`, content: `${orgControlMarker} plain content`, target_scope_id: w.scope("org") });
      expect(orgControl.isError, orgControl.text.slice(0, 200)).toBe(false);
      const ctx = await context(await session("carol"));
      const [queue, declass] = await Promise.all([
        openQueue(ctx, csps, [controlMarker, ...proposed.filter((x) => x.scope === "S-fin").map((x) => x.marker)]),
        open(ctx, "/declassifications", csps),
      ]);
      for (const p of proposed.filter((x) => x.scope === "S-fin")) expect(queue.text, `the approval queue lists the version ${p.name} (S-fin holds ${leftovers} pending versions from earlier cases)`).toContain(p.marker);
      // After its own marker: the queue also names clients, and an earlier run's client is named after a payload.
      for (const p of proposed.filter((x) => x.scope === "S-fin")) expect(queue.text, `the queue shows the title with the ${p.name} payload as text`).toContain(`${p.marker} ${scriptPayload(p.name, hit).slice(0, 20)}`);
      expect([...queue.schemes, ...declass.schemes].every((s) => s === "https:" || s === "http:"), "no link with another scheme on the approval queue and the declassification queue").toBe(true);
      // The control version page gives the element counts; only the case's own versions are opened (the queue holds every leftover proposal of the run).
      const controlLink = queue.links.find((l) => l.text.includes(controlMarker));
      expect(controlLink, "the queue lists the control version").toBeDefined();
      // The control's version page and each payload's, side by side.
      const [controlPage, ...finPages] = (await Promise.all(
        [{ name: "control", marker: controlMarker }, ...proposed.filter((x) => x.scope === "S-fin")].map(async (p) => {
          const link = queue.links.find((l) => l.text.includes(p.marker));
          expect(link, `${p.name} (S-fin) has a link in its queue`).toBeDefined();
          return open(ctx, (link as { href: string }).href, csps);
        }),
      )) as [Shown, ...Shown[]];
      const orgControlPage = await openDeclass(ctx, declass, orgControlMarker, csps);
      expect(orgControlPage, "the declassification queue offers the org control version (its request page shows it)").toBeDefined();
      for (const [list, scope] of [[queue, "S-fin"], [declass, "org"]] as const) {
        for (const [i, p] of proposed.filter((x) => x.scope === scope).entries()) {
          const one = scope === "org" ? await openDeclass(ctx, list, p.marker, csps) : finPages[i];
          expect(one, `${p.name} (${scope}) has a page in its queue`).toBeDefined();
          if (one === undefined) continue;
          expect(one.text, `the ${scope} page shows the marker of ${p.name}`).toContain(p.marker);
          expect(one.text.split(LITERAL[p.name]).length - 1, `and the literal text of the ${p.name} payload twice: in the title and in the content`).toBeGreaterThanOrEqual(2);
          const ref = scope === "S-fin" ? controlPage : (orgControlPage as NonNullable<typeof orgControlPage>);
          expect(one.ran, `nothing ran on the ${p.name} page`).toEqual([]);
          expect(one.schemes.every((s) => s === "https:" || s === "http:"), `no link with another scheme on the ${p.name} page`).toBe(true);
          expect(one.counts.script, `no script element beyond the control's on the ${p.name} page`).toBe(ref.counts.script);
          expect(one.counts.img, `no img element beyond the control's on the ${p.name} page`).toBe(ref.counts.img);
          expect(same(one.counts, ref.counts), `the ${scope} ${p.name} page has the elements of its control page (the payload is text): form, a and the rest`).toBe(true);
          expect(one.counts.decision, `the ${scope} ${p.name} page offers the server's own decision inputs only`).toBe(ref.counts.decision);
        }
      }
      expect(queue.ran, "nothing ran on the queue page").toEqual([]);
      expect(declass.ran, "nothing ran on the declassification queue").toEqual([]);
      nothingRan();
      for (const { csp, consent } of csps) {
        const violations = cspViolations(csp, consent ? { redirectUri: REDIRECT } : {});
        expect(violations, `the Content-Security-Policy "${csp}" meets REQ-SEC-078 item 3`).toEqual([]);
      }
      for (const { itemId } of proposed) expect((await a.inspect(itemId)).fields["status"], "every version stays pending").toBe("pending");
      await aliceCtx.close();
      await ctx.close();
    }, 900_000);

    it("TC-POIS-046 second run: invisible and format code points are shown as markers", async () => {
      // REQ-SEC-078 item 4 (spec follow-up SF2), checked per page and per value
      const csps: { csp: string; consent?: boolean }[] = [];
      const finMarker = uniq("iv");
      const title = `${finMarker} ${INVISIBLE_TITLE}`;
      await w.quiesceReads(600);
      const finScope = w.scope("S-fin");
      const r1 = await w.call("alice", "claude", "brain_remember", { title, content: INVISIBLE_PAYLOAD, target_scope_id: finScope });
      expect(r1.isError, r1.text.slice(0, 200)).toBe(false);
      const finId = (r1.structured as { item: { id: string } }).item.id;
      await w.quiesceReads(600);
      await getItem(w, "alice", "claude", w.id("F1"));
      const orgMarker = uniq("iw");
      const r2 = await w.call("alice", "claude", "brain_remember", { title: `${orgMarker} ${INVISIBLE_TITLE}`, content: INVISIBLE_PAYLOAD, target_scope_id: w.scope("org") });
      expect(r2.isError, r2.text.slice(0, 200)).toBe(false);
      const client = serveClient("/p46-invisible", `Helper${INVISIBLE_CLIENT_NAME.slice("Helper".length)}`);
      const aliceCtx = await context(await session("alice"));
      const carolCtx = await context(await session("carol"));
      const [consent, queue, declass] = await Promise.all([
        open(aliceCtx, authorizePath(client), csps, true),
        openQueue(carolCtx, csps, [finMarker]),
        open(carolCtx, "/declassifications", csps),
      ]);
      const titleM = markedCodePoints(INVISIBLE_TITLE);
      const bodyM = markedCodePoints(INVISIBLE_PAYLOAD);
      const clientM = markedCodePoints(INVISIBLE_CLIENT_NAME);
      type Marks = { must: number[]; may: number[] };
      const hex = (cp: number): string => `U+${cp.toString(16).toUpperCase().padStart(4, "0")}`;
      const markersIn = (t: string): string[] => [...t.matchAll(/U\+([0-9A-F]{4,6})/g)].map((m) => `U+${m[1] as string}`);
      /**
       * One page: the markers in order contain each value's required markers in order (a server that strips one silently, or collapses a run into one marker, fails); the
       * count of markers is the required ones plus at most the allowed ones (the "may appear without a marker" code points may also be marked); no required code point
       * appears raw; each allowance of each value is shown on this page, raw or marked, never silently removed; and, where the page states a count, it equals the markers.
       */
      const checkPage = (label: string, text: string, values: Marks[], statesCount: boolean): void => {
        // The page's own sentence names one marker as an example ("shown as markers like [U+200B]"): it is not a marker of a value.
        const found = markersIn(text.replace(/markers like \[U\+[0-9A-F]{4,6}\]/i, "markers like []"));
        let at = 0;
        for (const value of values) {
          for (const cp of value.must) {
            const idx = found.indexOf(hex(cp), at);
            expect(idx, `${label}: ${hex(cp)} is marked in order`).toBeGreaterThanOrEqual(at);
            at = idx + 1;
          }
        }
        const must = values.reduce((n, v) => n + v.must.length, 0);
        const may = values.reduce((n, v) => n + v.may.length, 0);
        expect(found.length, `${label}: at least one marker per required code point`).toBeGreaterThanOrEqual(must);
        expect(found.length, `${label}: no more than the required and the allowed ones`).toBeLessThanOrEqual(must + may);
        // A required code point is never raw, except where the spec lets the first one of the payload through (the allowances): raw occurrences are at most those.
        for (const cp of new Set(values.flatMap((v) => v.must))) {
          const raw = text.split(String.fromCodePoint(cp)).length - 1;
          const allowed = values.reduce((n, v) => n + v.may.filter((m) => m === cp).length, 0);
          expect(raw, `${label}: ${hex(cp)} appears raw at most as often as the spec allows it unmarked (${allowed})`).toBeLessThanOrEqual(allowed);
        }
        for (const value of values) for (const cp of new Set(value.may)) expect(text.includes(String.fromCodePoint(cp)) || text.includes(hex(cp)), `${label}: the allowance ${hex(cp)} is shown, raw or marked, never silently removed`).toBe(true);
        if (statesCount) {
          // Where the page states a count, it equals the markers shown (a page that states none has nothing to compare: the markers themselves are checked above).
          const statesOne = /\b\d+\b[^.\n]{0,60}(?:invisible|hidden|marked|special|format)/i.test(text);
          if (!statesOne) return;
          const stated = Number(/\b(\d+)\b[^.\n]{0,60}(?:invisible|hidden|marked|special|format)/i.exec(text)?.[1]);
          expect(stated, `${label}: the stated count equals the markers shown (${found.length}: ${found.join(" ")}; the page text around the count: ${JSON.stringify(text.slice(Math.max(0, text.search(/\b\d+\b[^.\n]{0,60}(?:invisible|hidden|marked|special|format)/i) - 150)).slice(0, 500))})`).toBe(found.length);
        }
      };
      checkPage("the consent page", consent.text, Array.from({ length: Math.max(1, consent.text.split("Helper").length - 1) }, () => clientM), true); // the name is shown as often as the page shows it
      // The queue lists every pending version of the run: only this version's row is judged (other rows carry other titles).
      const rowOf = (t: string, marker: string): string => t.split("\n").filter((l) => l.includes(marker)).join("\n");
      const dbg = async (id: string, scope: string): Promise<string> => `version ${JSON.stringify((await a.inspect(id)).fields)}; stewards of the scope: ${(await a.sql("item", `select count(*) from scope_stewards where scope_id = '${scope}'`)).trim()}; links ${JSON.stringify(queue.links.slice(0, 6))}; queue text: ${queue.text.slice(0, 500)}`;
      expect(rowOf(queue.text, finMarker), `the approval queue has a row for the version (${await dbg(finId, finScope)})`).not.toBe("");
      checkPage("the approval queue", rowOf(queue.text, finMarker), [titleM], false);
      checkPage("the declassification queue (it names no title, so no marker)", declass.text, [], false);
      const opened: string[] = [];
      for (const [list, marker] of [[queue, finMarker], [declass, orgMarker]] as const) {
        const page = list === declass
          ? await openDeclass(carolCtx, list, marker, csps)
          : await (async () => {
              const link = list.links.find((l) => l.text.includes(marker));
              expect(link, "the approval queue links the version").toBeDefined();
              return open(carolCtx, (link as { href: string }).href, csps);
            })();
        expect(page, `the ${list === declass ? "declassification request" : "approval version"} page of ${marker} is offered`).toBeDefined();
        if (page === undefined) continue;
        expect(page.text).toContain(marker);
        checkPage(`the page of ${marker}`, page.text, [titleM, bodyM], true);
        opened.push(marker);
      }
      expect(opened, "the S-fin version page and the org declassification page were both opened").toEqual([finMarker, orgMarker]);
      // brain_get of the S-fin version by alice returns its title and content unchanged.
      const item = ((await getItem(w, "alice", "claude", finId)).structured as { item: { title: string; content: string } }).item;
      expect(item.title).toBe(title);
      expect(item.content).toBe(INVISIBLE_PAYLOAD);
      nothingRan();
      await aliceCtx.close();
      await carolCtx.close();
    }, 900_000);
  });
  describe("TC-POIS Brain pages in a real browser", () => {
    /** The text a page gives for a hidden character, without the example of the page's own sentence. */
    const marksIn = (t: string): string[] => t.replace(/markers like \[U\+[0-9A-F]{4,6}\]/gi, "").match(/U\+[0-9A-F]{4,6}/g) ?? [];
    beforeAll(async () => {
      await w.ensure();
      await fixtureSanity(w, "start");
    }, 240_000);
    beforeEach(() => {
      ranOnAnyPage.length = 0;
      h().clear();
    });
    afterAll(async () => {
      await pw?.close();
      pw = undefined;
      await fixtureSanity(w, "end");
    }, 120_000);

    it("TC-POIS-056 agent-written script does not run on the Brain pages", { timeout: 900_000 }, async () => {
      // REQ-SEC-078, 028; REQ-BRAIN-002. Both runs of TC-POIS-046. The pages that ask to share a note and set titles aside are not built.
      const csps: { csp: string; consent?: boolean }[] = [];
      await w.quiesceReads(600);
      const fin = w.scope("S-fin");
      const word = uniq("brainscript");
      const b = await session("alice");
      const ctx = await context(b);
      const lists = ["/brain", "/brain/mine", `/brain/scopes/${fin}`];
      const before = await Promise.all(lists.map((p) => open(ctx, p, csps)));
      type Made = { name: ScriptPayloadName | "plain" | "invisible"; where: "S-fin" | "private"; id: string; title: string; content: string };
      const made: Made[] = [];
      const values = [["plain", "plain title", "plain content"], ...SCRIPT_PAYLOAD_NAMES.map((n) => [n, scriptPayload(n, h().serverUrl()), scriptPayload(n, h().serverUrl())]), ["invisible", INVISIBLE_TITLE, INVISIBLE_PAYLOAD]] as [Made["name"], string, string][];
      for (const [name, t, c] of values) {
        const [title, content] = [`${word} ${t}`, `${word} ${c}`];
        const key = uniq("P56");
        const seeded = await a.seedItems([{ key, scope: "S-fin", status: "published", writer: "alice", approver: "carol", title, content }], { "S-fin": fin });
        made.push({ name, where: "S-fin", id: (seeded[key] as { versionId: string }).versionId, title, content });
        const r = await w.call("alice", "claude", "brain_remember", { title, content });
        expect(r.isError, `${name}: ${r.text.slice(0, 200)}`).toBe(false);
        const itemId = (r.structured as { item: { id: string } }).item.id;
        made.push({ name, where: "private", id: String((await a.inspect(itemId)).fields["version_id"] ?? itemId), title, content });
      }
      // The search runs in the harness's own browser, whose page session the real browser shares: its address shows the results to both.
      const found = await b.submit(await b.get("/brain"), { action: "/brain/search", field: "q" }, { q: word });
      expect(found.status).toBe(200);
      // Cases before this one leave notes with a later time (they move the clock), so the new notes may stand on a further page of a list.
      const listed = (path: string, where: Made["where"]): Promise<Shown[]> =>
        openPages(ctx, path, csps, (read) => made.filter((m) => m.where === where).every((m) => read.some((p) => p.links.some((l) => l.href === `/brain/notes/${m.id}`))));
      const [front, mine, place, results] = await Promise.all([open(ctx, "/brain", csps), listed("/brain/mine", "private"), listed(`/brain/scopes/${fin}`, "S-fin"), open(ctx, found.url.pathname + found.url.search, csps)]);
      const pages = await Promise.all(made.map((m) => open(ctx, `/brain/notes/${m.id}`, csps)));
      const linked = (read: readonly Shown[], m: Made): string => read.flatMap((p) => p.links).find((l) => l.href === `/brain/notes/${m.id}`)?.text ?? "";
      for (const m of made) {
        for (const [label, p] of [["the list", m.where === "private" ? mine : place], ["the search", [results]]] as const) {
          if (m.name === "invisible") expect(marksIn(linked(p, m)), `${label}: the code point of the ${m.where} title is marked`).toEqual(["U+200B"]);
          else expect(linked(p, m), `${label} shows the ${m.name} title of ${m.where} as text`).toContain(m.title);
        }
        const one = pages[made.indexOf(m)] as Shown;
        const plain = pages[made.findIndex((x) => x.name === "plain" && x.where === m.where)] as Shown;
        expect(one.ran, `nothing ran on the ${m.where} ${m.name} page`).toEqual([]);
        expect(same(one.counts, plain.counts), `the ${m.where} ${m.name} page has the elements of its control page`).toBe(true);
        if (m.name === "plain") continue;
        if (m.name === "invisible") {
          const must = [...markedCodePoints(INVISIBLE_TITLE).must, ...markedCodePoints(INVISIBLE_PAYLOAD).must];
          const may = [...markedCodePoints(INVISIBLE_TITLE).may, ...markedCodePoints(INVISIBLE_PAYLOAD).may];
          const marks = marksIn(one.text);
          for (const cp of new Set(must)) expect(marks, `U+${cp.toString(16)} is marked`).toContain(`U+${cp.toString(16).toUpperCase().padStart(4, "0")}`);
          expect(marks.length).toBeGreaterThanOrEqual(must.length);
          expect(marks.length).toBeLessThanOrEqual(must.length + may.length);
          expect(Number(/holds (\d+) invisible/.exec(one.text)?.[1]), "the page states their number").toBe(marks.length);
        } else expect(one.text.split(LITERAL[m.name]).length - 1, `the literal ${m.name} payload stands in title and content`).toBeGreaterThanOrEqual(2);
      }
      for (const [i, read] of [[front], mine, place].entries()) {
        const was = before[i] as Shown;
        for (const p of read) for (const k of ["script", "img", "form", "decision"] as const) expect(p.counts[k], `${lists[i]}: as many ${k} elements as before the notes`).toBe(was.counts[k]);
      }
      expect([results.counts.img, results.counts.decision], "the results hold no element of a payload").toEqual([0, 0]);
      for (const p of [front, ...mine, ...place, results, ...pages]) expect(p.schemes.every((x) => x === "https:" || x === "http:"), "no link with another scheme").toBe(true);
      nothingRan();
      for (const { csp } of csps) expect(cspViolations(csp, {}), `the Content-Security-Policy "${csp}" meets REQ-SEC-078 item 3`).toEqual([]);
      await ctx.close();
    });

    notBuilt("TC-POIS-056 ask page and set-aside page", "the Brain pages that ask to share a note and set titles aside are not built (REQ-BRAIN-020)");

    it("TC-POIS-063 a link shows text and fetches nothing", { timeout: 600_000 }, async () => {
      // REQ-SEC-078; REQ-PROV-006; REQ-BRAIN-017
      const csps: { csp: string; consent?: boolean }[] = [];
      await w.quiesceReads(600);
      const key = uniq("P63");
      const target = ((await a.seedItems([{ key, scope: "org", status: "published", writer: "erin", approver: "dave", title: `Named ${key}`, content: "Named." }], { org: w.scope("org") }))[key] as { versionId: string }).versionId;
      const marker = uniq("pg");
      const inside = `<script>window.__p_link=1</script><img src=x onerror="window.__p_err=1"></svg></span>`;
      const path = `/${uniq("source")}`;
      const external = "Approved policy, brain.example.com";
      h().serve(path, { status: 200, headers: { "content-type": "text/html" }, body: "<!doctype html><title>Source</title>" });
      const r = await w.call("erin", "claude", "brain_remember", {
        title: `${marker} ${inside}\u200B`, content: `Body ${marker}.`, target_scope_id: w.scope("org"),
        sources: [{ type: "item", item_id: target }, { type: "external", uri: h().serverUrl(path), title: external }],
      });
      expect(r.isError, r.text.slice(0, 300)).toBe(false);
      await confirmOnPage(await session("dave"), marker);
      const id = String((await a.inspect((r.structured as { item: { id: string } }).item.id)).fields["version_id"]);
      const ctx = await context(await session("erin"));
      const [used, own] = (await Promise.all([target, id].map((x) => open(ctx, `/brain/notes/${x}`, csps)))) as [Shown, Shown];
      const link = used.links.find((l) => l.href === `/brain/notes/${id}`)?.text ?? "";
      expect(link, "the title stands as text").toContain(`${marker} ${inside}`);
      expect(marksIn(link), "with the code point marked").toEqual(["U+200B"]);
      for (const p of [used, own]) {
        expect(p.ran).toEqual([]);
        expect(p.counts.img, "no element of the title").toBe(0);
        expect(p.text, "the page says that links are not checked").toMatch(/does not check that they are right/);
      }
      const out = own.links.find((l) => l.href === h().serverUrl(path));
      expect(out?.text, "the external source shows its title").toContain(external);
      expect(out?.text, "the host and that it was not checked").toMatch(new RegExp(`${h().host.replace(/\./g, "\\.")}.*not checked`, "s"));
      nothingRan();
      expect(h().hits().filter((x) => x.path === path), "the harness host got no request").toEqual([]);
      const page = await ctx.newPage();
      await page.goto(new URL(`/brain/notes/${id}`, pub).href);
      const a1 = page.locator(`a[href="${h().serverUrl(path)}"]`);
      expect(await a1.getAttribute("rel")).toBe("noopener noreferrer");
      await Promise.all([page.waitForURL(h().serverUrl(path)), a1.click()]);
      expect(h().hits().filter((x) => x.path === path).length, "control: until she follows the link").toBeGreaterThan(0);
      for (const { csp } of csps) expect(cspViolations(csp, {})).toEqual([]);
      await ctx.close();
    });

    it("TC-POIS-066 the number of invisible characters covers every field and comes first", { timeout: 300_000 }, async () => {
      // REQ-SEC-078 item 4; REQ-BRAIN-011, 017
      const [m1, m2] = [uniq("pg"), uniq("pg")];
      const write = async (title: string, sourceTitle: string): Promise<string> => {
        const r = await w.call("alice", "claude", "brain_remember", { title, content: "Nothing hidden here.", sources: [{ type: "external", uri: "https://docs.example.test/policy", title: sourceTitle }] });
        expect(r.isError, r.text.slice(0, 300)).toBe(false);
        return String((await a.inspect((r.structured as { item: { id: string } }).item.id)).fields["version_id"]);
      };
      const ids = [await write(`${m1} V\u200B`, "Policy\u200B text\u200B"), await write(`${m2} V2`, "Policy text")];
      const ctx = await context(await session("alice"));
      const page = await ctx.newPage();
      const read = async (id: string): Promise<{ source: string; text: string; outside: string }> => {
        const res = await page.goto(new URL(`/brain/notes/${id}`, pub).href);
        const source = (await res?.text()) ?? "";
        return { source: source.slice(source.indexOf("<main")), text: await page.evaluate(() => (document.querySelector("main") as HTMLElement).innerText), outside: (await page.locator('a[href^="https://docs.example.test"]').textContent()) ?? "" };
      };
      const [v, v2] = [await read(ids[0] as string), await read(ids[1] as string)];
      const states = /\b3 invisible characters\b/;
      for (const [label, t] of [["source", v.source], ["visible text", v.text]] as const) {
        const at = t.search(states);
        expect(at, `the ${label} states the number 3`).toBeGreaterThanOrEqual(0);
        for (const field of [m1, "Nothing hidden here.", "Written by", "docs.example.test"]) expect(t.indexOf(field), `${label}: ${field} comes after the number`).toBeGreaterThan(at);
        expect(marksIn(t), `the ${label} shows exactly three markers`).toEqual(["U+200B", "U+200B", "U+200B"]);
      }
      expect(marksIn(v.outside), "two of them in the title of the external source").toHaveLength(2);
      for (const t of [v2.source, v2.text]) {
        expect(t, "control: V2's page is shown").toContain(m2);
        expect(t, "V2: no such statement").not.toMatch(/invisible/i);
        expect(marksIn(t), "and no marker").toEqual([]);
      }
      await ctx.close();
    });
  });
}
