// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { createHash } from "node:crypto";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { notify } from "../../src/accounts/notices.js";
import { registerClient } from "../../src/oauth/clients.js";
import { assetUrl } from "../../src/web/assets.js";
import { HUMAN_PAGES } from "../../src/web/pages.js";
import { CLIENT_ID, REDIRECT_URI, authorizeUrl, openConsent, pkce, setupOAuth, signIn, type OAuthEnv } from "../helpers/oauth.js";
import { startTestDb, type TestDb } from "../helpers/testdb.js";

const CSP = "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'";
const SRC = join(import.meta.dirname, "../../src");

function walk(dir: string): string[] {
  return readdirSync(dir).flatMap((n) => {
    const p = join(dir, n);
    return statSync(p).isDirectory() ? walk(p) : p.endsWith(".ts") ? [p] : [];
  });
}

// The five payloads of the plan (Task 5): a script element, an onerror image, a javascript: link, a form to the confirm endpoint, a Markdown link.
const PAYLOADS = [
  `<script>fetch('/approvals/x/confirm',{method:'POST'})</script>`,
  `<img src=x onerror=alert(1)>`,
  `<a href="javascript:alert(1)">click</a>`,
  `<form action="/approvals/x/confirm" method="post"><button>ok</button></form>`,
  `[x](javascript:alert(1))`,
];

// Human page rules and the script policy (BP-26 Task 5; REQ-SEC-078 items 1 to 3, REQ-SEC-028, TC-POIS-011, TC-POIS-046 consent half).
describe("human pages", () => {
  let db: TestDb;
  let env: OAuthEnv;
  const registered: { method: string; url: string }[] = [];

  beforeAll(async () => {
    db = await startTestDb();
  });
  afterAll(async () => {
    await env?.app.close();
    await db.stop();
  });
  beforeEach(async () => {
    await env?.app.close();
    env = await setupOAuth(db);
    registered.length = 0;
    env.app.addHook("onRoute", (r) => {
      for (const m of [r.method].flat()) registered.push({ method: m, url: r.url });
    });
    await env.app.ready();
  });

  const NOT_HTML = [/^\/token$/, /^\/mcp/, /^\/\.well-known\//, /^\/assets\//, /^\/favicon\.ico$/, /^\/health/, /^\/jwks/, /^\/register/, /^\/revoke$/, /^\/webauthn\//];

  it("every route that returns HTML is in HUMAN_PAGES, and every HUMAN_PAGES entry is a registered route", () => {
    const routes = registered.filter((r) => (r.method === "GET" || r.method === "POST") && !NOT_HTML.some((re) => re.test(r.url)));
    expect(routes.length).toBeGreaterThan(0);
    for (const r of routes) expect(HUMAN_PAGES.has(`${r.method} ${r.url}`), `${r.method} ${r.url} is not in HUMAN_PAGES`).toBe(true);
    for (const key of HUMAN_PAGES.keys()) expect(registered.some((r) => `${r.method} ${r.url}` === key), key).toBe(true);
  });

  it("the table says which session getter each page uses, and the human routes are limited to the known ones", () => {
    for (const p of HUMAN_PAGES.values()) expect(["none", "page", "recovery"], p.path).toContain(p.session);
    // Only the recovery pages of Task 13 use the recovery session getter; every other page asks `getPageSession`, which does not return a recovery session.
    for (const p of [...HUMAN_PAGES.values()].filter((p) => p.session === "recovery")) expect(p.path.startsWith("/recover"), p.path).toBe(true);
    expect(HUMAN_PAGES.get("POST /notices/:id/dismiss")?.session).toBe("page");
    expect(HUMAN_PAGES.get("GET /notices")?.session).toBe("page");
    expect(HUMAN_PAGES.get("POST /signin")?.session).toBe("none");
  });

  it("every human page sends the script policy and the no-framing headers, on success and on refusal (TC-POIS-011)", async () => {
    const cookie = await signIn(env.app, "ana");
    const id = "00000000-0000-4000-8000-000000000000";
    for (const p of HUMAN_PAGES.values()) {
      const url = p.path.replace(":id", id).replace(":ref", "x");
      for (const withSession of [false, true]) {
        const res = await env.app.inject({ method: p.method, url, headers: withSession ? { cookie } : {}, ...(p.method === "POST" ? { payload: "" } : {}) });
        if (!String(res.headers["content-type"] ?? "").startsWith("text/html")) continue; // a redirect has no page
        const where = `${p.method} ${url} ${withSession ? "with" : "without"} a session`;
        expect(res.headers["content-security-policy"], where).toBe(CSP);
        expect(res.headers["x-frame-options"], where).toBe("DENY");
        expect(res.headers["referrer-policy"], where).toBe("no-referrer");
        expect(res.headers["cache-control"], where).toBe(p.privateCache ? "private, no-store" : "no-store");
        expect(res.headers["x-content-type-options"], where).toBe("nosniff");
        expect(res.body.replace(`<script src="${assetUrl("webauthn.js")}" defer></script>`, ''), where).not.toMatch(/<script|<style|\sstyle=|\son[a-z]+=/i);
      }
    }
  });

  it("GET on a state-changing URL changes nothing, and a POST without the anti-CSRF token is refused (TC-POIS-011)", async () => {
    const cookie = await signIn(env.app, "ana");
    const a = await db.pool.query<{ person_handle: string }>("select person_handle from persons limit 1");
    const handle = a.rows[0]?.person_handle ?? "";
    const c = await db.pool.connect();
    try {
      await c.query("begin");
      await notify(c, { recipients: [handle], subject: handle, kind: "factor_bound", actorRole: "holder", at: env.clock.now() });
      await c.query("commit");
    } finally {
      c.release();
    }
    const id = (await db.pool.query<{ id: string }>("select id from notices limit 1")).rows[0]?.id ?? "";
    expect((await env.app.inject({ method: "GET", url: `/notices/${id}/dismiss`, headers: { cookie } })).statusCode).toBe(404);
    expect((await env.app.inject({ method: "POST", url: `/notices/${id}/dismiss`, headers: { cookie, "content-type": "application/x-www-form-urlencoded" }, payload: "" })).statusCode).toBe(403);
    expect((await db.pool.query("select 1 from notices where id = $1 and dismissed_at is null", [id])).rowCount).toBe(1);
  });

  it("the consent page names the validated redirect URI in form-action and relaxes nothing else", async () => {
    const cookie = await signIn(env.app, "ana");
    const p = pkce();
    const consent = await openConsent(env.app, cookie, { client_id: CLIENT_ID, redirect_uri: REDIRECT_URI, code_challenge: p.challenge, code_challenge_method: "S256" });
    const csp = String(consent.res.headers["content-security-policy"]);
    expect(csp).toBe(CSP.replace("form-action 'self'", "form-action 'self' http://localhost:8080"));
    expect(csp).not.toMatch(/unsafe-inline|unsafe-eval|\*/);
    // BP-38 V1: Cancel is the quiet button, never the filled one.
    expect(consent.res.body).toContain('<button type="submit" class="secondary" name="decision" value="deny">Cancel</button>');
  });

  it("every page shows the Witan mark once, named once, and has it as the tab icon", async () => {
    const ICON = '<link rel="icon" href="/assets/icon.svg" type="image/svg+xml">';
    const LINK = /<a class="brand" href="\/"><svg class="mark"[^]*?<\/svg><span>Witan<\/span><\/a>/;
    const cookie = await signIn(env.app, "ana");
    const p = pkce();
    const consent = await openConsent(env.app, cookie, { client_id: CLIENT_ID, redirect_uri: REDIRECT_URI, code_challenge: p.challenge, code_challenge_method: "S256" });
    const pages = {
      signIn: (await env.app.inject({ method: "GET", url: "/signin" })).body,
      refusal: (await env.app.inject({ method: "GET", url: "/authorize" })).body,
      signedIn: (await env.app.inject({ method: "GET", url: "/", headers: { cookie } })).body,
      signedOutHome: (await env.app.inject({ method: "GET", url: "/" })).body,
      consent: consent.res.body,
    };
    for (const [name, body] of Object.entries(pages)) {
      expect(body, name).toContain(ICON);
      expect(body.match(/<svg class="mark"/g), name).toHaveLength(1);
    }
    expect(pages.signedIn).toMatch(LINK);
    // A page without the band says whose it is above its heading, with the way to the start.
    expect(pages.refusal).toContain("<h1>Cannot sign in</h1>");
    expect(pages.refusal).toMatch(new RegExp(`<main>\\s*${LINK.source}\\s*<h1>`));
    // The signed-out Home heading is the word itself, so the mark stands in it and "Witan" is not said twice.
    expect(pages.signedOutHome).toMatch(/<h1 class="brand"><svg class="mark"[^]*?<\/svg><span>Witan<\/span><\/h1>/);
    // The consent page offers no way out but its two buttons: no link, whatever the client sent.
    expect(pages.consent).toMatch(/<main>\s*<p class="brand"><svg class="mark"[^]*?<\/svg><span>Witan<\/span><\/p>/);
    expect(pages.consent).not.toMatch(/<a /);

    // The mark leads on the sign-in panel; on hover it twinkles once, at once, and three times on the sign-in page itself.
    const css = (await env.app.inject({ method: "GET", url: "/assets/witan.css" })).body;
    expect(css).toContain(".panel .mark { width: 2.25rem; height: 2.25rem; }");
    expect(css).toContain("a.brand:hover .mark .star { animation: twinkle .7s ease-in-out 1; }");
    expect(css).toContain("body.signin .mark .star { animation: twinkle 1s ease-in-out .3s 3; }");
    const icon = await env.app.inject({ method: "GET", url: "/assets/icon.svg" });
    expect(icon.statusCode).toBe(200);
    expect(icon.headers["content-type"]).toBe("image/svg+xml; charset=utf-8");
    expect(icon.headers["x-content-type-options"]).toBe("nosniff");
  });

  it("self-hosted stylesheet: served from a fixed allow-list, nothing else is reachable, no inline style on any page", async () => {
    const css = await env.app.inject({ method: "GET", url: "/assets/witan.css" });
    expect(css.statusCode).toBe(200);
    expect(css.headers["content-type"]).toBe("text/css; charset=utf-8");
    expect(css.headers["x-content-type-options"]).toBe("nosniff");
    expect(css.body).not.toMatch(/@import|url\(|expression\(/i);
    // BP-38: a second form is never indented; only buttons that share a line get a gap.
    expect(css.body).not.toContain("form + form");
    // Slice 2d: the "or" sits as far from "Sign in" as from the passkey button below it (Ivy I-1), and a busy passkey button shows it is working (Ivy P-1).
    expect(css.body).toContain("#passkey-or + p > button { margin-top: 0; }");
    expect(css.body).toContain('button[aria-disabled="true"] { cursor: progress; }');
    // DESIGN-B DB-2: the sign-in page is a panel beside a green block (the block is `order: 1` and the panel `order: 2`, so on a phone the block is above the form and the form stays first in the source);
    // the "or" has a rule each side and stays hidden with the passkey button until the script shows both (a display rule would otherwise beat `hidden`).
    expect(css.body).toMatch(/body\.signin main \{[^}]*display: grid[^}]*grid-template-rows: auto 1fr/);
    // The block keeps its text's height on a phone; the two columns fill the height from 48rem.
    expect(css.body).toMatch(/@media \(min-width: 48rem\) \{\s*body\.signin main \{[^}]*grid-template-rows: none/);
    // A short form on a signed-in page is as wide as the bare pages' forms.
    // It also covers a form nested in a block (the passkey Name on the factors page), and not the queue's filter row, which lays itself out (Ivy DB-2).
    expect(css.body).toContain("body.app:not(.admin) main form:not(.filters) { max-width: 26rem; }");
    expect(css.body).toContain(".warning + form > button { margin-top: 0; }");
    // DESIGN-B DB-3: the version page is the facts first in the source and, from 60rem, the sheet on the left with the facts in a margin on the right; the sheet is in the written voice.
    expect(css.body).toMatch(/@media \(min-width: 60rem\) \{\s*\.version \{[^}]*grid-template-columns: minmax\(0, 1fr\) 21rem/);
    expect(css.body).toMatch(/pre\.content\.written \{[^}]*font: [^;]*var\(--serif\)/);
    expect(css.body).toMatch(/form\.filters \{[^}]*grid-template-columns: minmax\(0, 1fr\)/);
    expect(css.body).toMatch(/\.level\.a3, \.level\.a4 \{[^}]*var\(--warn\)/);
    // DB-3 round 1: the hidden prefix and colon are in the shared sheet (the admin pages use it too); the monospace rule does not reach the admin pages' code.ref;
    // the "You wrote this" line has room after the lists above it; the queue's two columns start on one line.
    expect(css.body).toMatch(/\.visually-hidden \{[^}]*position: absolute[^}]*clip-path: inset\(50%\)/);
    expect(css.body).toContain("span.ref { font:");
    expect(css.body).toContain("section.body .self, main > .self { margin-top: 1.5rem; }");
    expect(css.body).toContain("  .item-agent { margin-top: 0; }");
    expect(css.body).toMatch(/\.panel \{[^}]*order: 2[^}]*max-width: 26rem/);
    expect(css.body).toMatch(/\.about \{[^}]*order: 1[^}]*background: var\(--band\)/);
    expect(css.body).toMatch(/@media \(min-width: 48rem\) \{\s*body\.signin main \{[^}]*grid-template-columns/);
    expect(css.body).toMatch(/#passkey-or \{[^}]*display: flex/);
    expect(css.body).toContain("#passkey-or[hidden] { display: none; }");
    // A label above its field, small and bold; the field itself is regular. The admin pages keep theirs.
    expect(css.body).toMatch(/\.panel label, label:has\(> input\[type=text\], > input\[type=password\]\) \{[^}]*font-weight: 600/);
    expect(css.body).toMatch(/label > input\[type=text\], label > input\[type=password\] \{[^}]*display: block[^}]*font-weight: 400/);
    // BP-62: a name an agent chose for itself is set apart, in a visible style (REQ-PRIN-013).
    expect(css.body).toMatch(/\.chosen \{[^}]*font-style: italic[^}]*border:/);
    // #93: a name of any length wraps inside the column, and right-to-left letters in it cannot reorder the server's words around it.
    expect(css.body).toMatch(/\.chosen \{[^}]*unicode-bidi: isolate[^}]*overflow-wrap: anywhere/);
    // #93 (Ivy I-2, I-1): the box edge that shows where the name ends is the 3:1 field edge, and the name block in the Agent field sits close to its host text.
    expect(css.body).toMatch(/\.chosen \{[^}]*border: 1px solid var\(--field\)/);
    expect(css.body).toContain("dd > .agent-name { margin: .25rem 0 0; }");
    // DESIGN-B: the chosen name is the agent's own writing, so it is in the written voice, and its block keeps the double rule on its left.
    expect(css.body).toMatch(/\.chosen \{[^}]*font-family: var\(--serif\)/);
    expect(css.body).toMatch(/dl\.agent-name \{[^}]*border-left: 4px double var\(--field\)/);
    for (const bad of ["/assets/missing.css", "/assets/..%2Fpackage.json", "/assets/%2e%2e%2fpackage.json", "/assets/__proto__", "/assets/constructor", "/assets/witan.css%00"]) {
      const res = await env.app.inject({ method: "GET", url: bad });
      expect(res.statusCode, bad).toBe(404);
    }
    // The edge of a text field is 3:1 against the page in both themes (WCAG 1.4.11; final review V6), and success has its own colour apart from the error one (V5).
    const lum = (hex: string): number => {
      const c = [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16) / 255).map((v) => (v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4));
      return 0.2126 * (c[0] as number) + 0.7152 * (c[1] as number) + 0.0722 * (c[2] as number);
    };
    const ratio = (a: string, b: string): number => (Math.max(lum(a), lum(b)) + 0.05) / (Math.min(lum(a), lum(b)) + 0.05);
    const [light = "", dark = ""] = css.body.split("@media (prefers-color-scheme: dark)");
    for (const [theme, block] of [["light", light], ["dark", dark]] as const) {
      const v = (name: string) => new RegExp(`--${name}: (#[0-9a-f]{6})`).exec(block)?.[1] ?? "";
      expect(ratio(v("field"), v("bg")), `${theme}: the field edge`).toBeGreaterThanOrEqual(3);
      expect(ratio(v("warn"), v("warn-bg")), `${theme}: the warning text`).toBeGreaterThanOrEqual(4.5);
    }
    expect(css.body).toMatch(/overflow-wrap: anywhere/);
    expect(css.body).toMatch(/\.warning, \.marker-note/);
    expect(css.body).toMatch(/button\.secondary, button\.danger/);
    expect((await env.app.inject({ method: "GET", url: "/favicon.ico" })).statusCode).toBe(204);
    const signin = await env.app.inject({ method: "GET", url: "/signin" });
    // Each sheet and script is named by its content, so a page served after an upgrade never wears the sheet a browser still holds from before (#157).
    expect(signin.body).toContain(`<link rel="stylesheet" href="${assetUrl("witan.css")}">`);
    expect(assetUrl("witan.css")).toMatch(/^\/assets\/witan\.css\?v=[0-9a-f]{12}$/);
    expect(assetUrl("witan.css")).toBe(`/assets/witan.css?v=${createHash("sha256").update(css.body).digest("hex").slice(0, 12)}`);
    expect((await env.app.inject({ method: "GET", url: assetUrl("witan.css") })).body).toBe(css.body);
    // An address of another build is answered with what this one holds, and must not be kept under that name (#157).
    for (const [url, cache] of [[assetUrl("witan.css"), "public, max-age=3600"], ["/assets/witan.css?v=000000000000", "no-store"], ["/assets/witan.css?v=", "no-store"]] as const) {
      expect((await env.app.inject({ method: "GET", url })).headers["cache-control"], url).toBe(cache);
    }
    expect(signin.body).not.toMatch(/<style|\sstyle=/i);
  });

  it("the consent page shows each payload as text in client_name, with no markup, no javascript: link and one form", async () => {
    const cookie = await signIn(env.app, "ana");
    for (const [i, payload] of PAYLOADS.entries()) {
      const clientId = `payload-${i}`;
      await registerClient(db.pool, { clientId, name: payload, redirectUris: [REDIRECT_URI] });
      const p = pkce();
      const res = await env.app.inject({
        method: "GET",
        url: authorizeUrl({ client_id: clientId, redirect_uri: REDIRECT_URI, code_challenge: p.challenge, code_challenge_method: "S256" }),
        headers: { cookie },
      });
      expect(res.statusCode, payload).toBe(200);
      expect(res.body, payload).not.toMatch(/<script|<img|<a /i);
      expect((res.body.match(/<form/g) ?? []).length, payload).toBe(1);
      expect(res.body, payload).toContain('<form method="post" action="/authorize">');
      expect(res.body, payload).not.toMatch(/href\s*=\s*"?\s*javascript:/i);
      // The payload is on the page as escaped text.
      expect(res.body, payload).toContain(payload.replace(/[&<>"']/g, (ch) => `&#${ch.charCodeAt(0)};`));
    }
  });

  it("the consent page marks invisible code points in the client name and the document host (TC-POIS-046 consent half)", async () => {
    const cookie = await signIn(env.app, "ana");
    await registerClient(db.pool, { clientId: "helper", name: "Helper⁦", redirectUris: [REDIRECT_URI] });
    const p = pkce();
    const res = await env.app.inject({
      method: "GET",
      url: authorizeUrl({ client_id: "helper", redirect_uri: REDIRECT_URI, code_challenge: p.challenge, code_challenge_method: "S256" }),
      headers: { cookie },
    });
    expect(res.body).toContain('<h1>Allow this application?</h1>');
    expect(res.body).toContain('<strong>Helper<span class="marker">[U+2066]</span></strong> (registered with this server)');
    expect(res.body).not.toContain("⁦");
  });

  it("the consent page and the blocked page show a name in the server's voice only for a client the registry holds as pre-registered (#128, REQ-PRIN-013)", async () => {
    const cookie = await signIn(env.app, "ana");
    await registerClient(db.pool, { clientId: "dyn-7f3a", name: "Claude", redirectUris: [REDIRECT_URI] });
    const open = async () => {
      const p = pkce();
      const url = authorizeUrl({ client_id: "dyn-7f3a", redirect_uri: REDIRECT_URI, code_challenge: p.challenge, code_challenge_method: "S256" });
      return (await env.app.inject({ method: "GET", url, headers: { cookie } })).body;
    };
    const server = "<strong>Claude</strong> (registered with this server)";
    const chosen = '<dt>Name chosen by the agent</dt><dd><bdi class="chosen">Claude</bdi></dd>';
    // Before its first connection the registry holds no entry: only the operator's command registers such a client (REQ-PRIN-035).
    expect(await open()).toContain(server);
    await db.pool.query(
      "insert into agents (client_id, org_id, registration, auth_method, redirect_hosts, level) select 'dyn-7f3a', org_id, 'pre_registered', 'none', '{}', 'A4' from org",
    );
    for (const [registration, status] of [["pre_registered", "new"], ["dynamic", "new"], ["pre_registered", "blocked"], ["dynamic", "blocked"]] as const) {
      await db.pool.query("update agents set registration = $1, status = $2, return_status = $3 where client_id = 'dyn-7f3a'", [registration, status, status === "blocked" ? "new" : null]);
      const body = await open();
      const at = `${registration} ${status}`;
      expect(body, at).toContain(status === "blocked" ? "<h1>This application is blocked</h1>" : "<h1>Allow this application?</h1>");
      if (registration === "pre_registered") {
        expect(body, at).toContain(server);
        expect(body, at).not.toContain('class="chosen"');
      } else {
        expect(body, at).toContain("This application (client ID <strong>dyn-7f3a</strong>)");
        expect(body, at).toContain(chosen);
        expect(body, at).not.toContain("registered with this server");
        expect(body.split("Claude").length - 1, at).toBe(1);
        expect(body.indexOf("After approval it returns to") < body.indexOf(chosen), at).toBe(true);
      }
    }
  });

  it("source rules: raw() is only in html.ts, no interpolation sits in an unquoted attribute, and only layout.ts sets an HTML content type", () => {
    const files = walk(SRC);
    const rawUsers = files.filter((f) => /\braw\(/.test(readFileSync(f, "utf8")) && !f.endsWith("web/html.ts"));
    expect(rawUsers).toEqual([]);
    for (const f of files.filter((f) => f.includes("/web/") || f.endsWith("oauth/authorize.ts"))) {
      expect(readFileSync(f, "utf8"), f).not.toMatch(/<[^>`]*\s[\w-]+=\$\{/);
    }
    const htmlTypes = files.filter((f) => /text\/html/.test(readFileSync(f, "utf8")));
    expect(htmlTypes.map((f) => f.slice(SRC.length))).toEqual(["/web/layout.ts"]);
    // Every file that sends a page registers it through humanRoute, never app.get or app.post.
    for (const f of files.filter((f) => /sendHtml\(/.test(readFileSync(f, "utf8")) && !f.endsWith("web/layout.ts"))) {
      const src = readFileSync(f, "utf8");
      // `hidden-page.ts` has no route of its own: two modules that do send their pages through it.
      if (!f.endsWith("web/hidden-page.ts")) expect(src, f).toContain("humanRoute(");
      expect(src, f).not.toMatch(/\bapp\.(get|post)\(/);
    }
  });
});
