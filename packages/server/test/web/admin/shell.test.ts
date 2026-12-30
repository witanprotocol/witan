// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Task 1: the shell (REQ-ADM-006; Uma 3.2, 3.3, 9, N2). Skip link first, banners, the five change states, the section navigation with no script.
import { readFileSync } from "node:fs";
import cookie from "@fastify/cookie";
import Fastify from "fastify";
import { describe, expect, it, vi } from "vitest";
import type { ChangeStatus } from "../../../src/admin/api.js";
import { html } from "../../../src/web/html.js";
import { page, type ShellInfo } from "../../../src/web/layout.js";
import { adminPage } from "../../../src/web/admin/shell.js";
import { registerShellSource } from "../../../src/web/shell.js";
import { registerSignin } from "../../../src/web/signin.js";
import { textOf } from "./harness.js";

const base = { h1: "Accounts", section: "accounts" as const, body: html`<p>Body</p>`, banners: { testBuild: false }, status: { state: "fresh", until: "2026-12-07T14:32:00.000Z" } as ChangeStatus, signedInAs: "sam", csrf: "C", path: "/admin/accounts" };

describe("admin shell", () => {
  it("the skip link is the first focusable element, and its target is main", () => {
    const out = adminPage(base);
    const firstFocusable = /<(a|button|input|select|textarea|summary)\b/.exec(out.slice(out.indexOf("<body")));
    expect(firstFocusable?.[0]).toBe("<a");
    expect(out).toContain('<a class="skip" href="#main">Skip to main content</a>');
    expect(out).toContain('<main id="main"');
  });

  it("<title> is the heading and the shell name; there is one h1", () => {
    const out = adminPage(base);
    expect(out).toContain("<title>Accounts - Witan administration</title>");
    expect(out.match(/<h1\b/g)).toHaveLength(1);
  });

  it("aria-current is on the current section only, and the narrow menu is a details with no script", () => {
    const out = adminPage(base);
    // The band marks Administration; the section row marks one page of it.
    const sections = out.slice(out.indexOf('<nav class="sections"'), out.indexOf("</nav>", out.indexOf('<nav class="sections"')));
    // The list is there twice, a "Menu:" disclosure for a phone and a row from 48rem, so the stylesheet needs no `::details-content`.
    expect(sections.match(/aria-current="page"/g)).toHaveLength(2);
    expect(sections).toContain('<ul class="row">');
    expect(out).toContain('<a href="/admin/accounts" aria-current="page">Accounts</a>');
    expect(out).toContain('<details class="menu"><summary>Menu: Accounts</summary>');
    // No script rewrites a time to the browser's zone (#98): every time on an admin page stays in UTC, with the zone written.
    expect(out).not.toMatch(/<script\b/);
    expect(out).not.toMatch(/\sstyle=|\son[a-z]+=/);
  });

  it("shows the test build banner and the write pause banner with its resume time, bold lead first", () => {
    const out = adminPage({ ...base, banners: { testBuild: true, writePauseUntil: "2026-12-07T17:00:00.000Z" } });
    expect(out).toContain("<strong>Test build.</strong> Parts that exist only for testing are switched on.");
    expect(out).toContain("<strong>Agents cannot save notes until 7 December 2026 at 17:00\u00a0UTC.</strong> Witan was restored from a backup.");
    expect(out.indexOf("Test build.")).toBeLessThan(out.indexOf("Agents cannot save notes"));
    expect(out.indexOf("Agents cannot save notes")).toBeLessThan(out.indexOf('<header class="top">'));
    expect(adminPage(base)).not.toContain("Test build.");
  });

  it("renders each of the five change states, and 'Confirm it is you' is always a plain link to /stepup", () => {
    const states: [ChangeStatus, RegExp][] = [
      [{ state: "fresh", until: "2026-12-07T14:32:00.000Z" }, /You can make changes until 14:32 UTC\./],
      [{ state: "not_fresh" }, /To make most changes, first confirm it is you\. This lasts 10 minutes\./],
      [{ state: "held", until: "2026-12-07T09:10:00.000Z" }, /You cannot make most changes until 7 December 2026 at 09:10 UTC, because your second factor was added after a recovery or a reset\./],
      [{ state: "no_factor" }, /You need a second factor before you can make most changes\./],
      [{ state: "factor_off" }, /Your authenticator app is turned off after too many wrong codes\./],
    ];
    for (const [status, re] of states) expect(textOf(adminPage({ ...base, status })), status.state).toMatch(re);
    const notFresh = adminPage({ ...base, status: { state: "not_fresh" } });
    expect(notFresh).toContain('<a href="/stepup?return_to=%2Fadmin%2Faccounts">Confirm it is you</a>');
    expect(notFresh).not.toMatch(/<(button|a class="button")[^>]*>\s*Confirm it is you/);
    expect(adminPage({ ...base, status: { state: "held", until: "2026-12-07T09:10:00.000Z" } })).toContain('href="/admin#why-changes"');
    expect(adminPage({ ...base, status: { state: "no_factor" } })).toContain('href="/account/factors"');
  });

  it("puts the lines of the last action inside main right after the heading, focused after a step-up; shows the name of the admin; narrows a form page (Uma S5)", () => {
    const out = adminPage({ ...base, lines: html`<p class="success" role="status">Roles saved.</p>`, narrow: true, focusH1: true });
    // The skip link lands on main, so a line before it would be skipped (WCAG 2.4.3, 4.1.3).
    expect(out.indexOf("<main")).toBeLessThan(out.indexOf("<h1"));
    expect(out.indexOf("</h1>")).toBeLessThan(out.indexOf("Roles saved."));
    expect(out).toMatch(/<div class="lines focus-target" tabindex="-1" autofocus><p class="success" role="status">Roles saved\.<\/p>/);
    expect(out).toMatch(/<h1 class="focus-target" tabindex="-1">Accounts<\/h1>/);
    expect(out).toContain("Signed in as <bdi>sam</bdi>");
    expect(out).toContain('<div class="narrow">');
    // With no line, the heading takes the focus.
    expect(adminPage({ ...base, focusH1: true })).toMatch(/<h1 class="focus-target" tabindex="-1" autofocus>Accounts<\/h1>/);
    expect(adminPage(base)).not.toContain('class="lines');
  });

  it("shows the mark without a link on a page that shows something once", () => {
    const out = adminPage({ ...base, showsOnce: true });
    expect(out).toContain('<header class="top"><span class="brand"><svg class="mark"');
    expect(out).not.toContain('<a class="brand"');
  });

  it("loads nothing from another origin", () => {
    const out = adminPage(base);
    for (const m of out.matchAll(/(?:href|src|action)="([^"]*)"/g)) expect(m[1], m[0]).not.toMatch(/^(https?:)?\/\//);
  });
});

// DESIGN-B DB-1: the one band every signed-in page wears (layout.ts `page()` and the admin shell share it); sign-in, refusal and error pages stay bare.
describe("the signed-in band", () => {
  const shell: ShellInfo = { signedInAs: "uma", csrf: "C", current: "approvals", steward: true, admin: true, approvals: 5 };
  const withBand = (s: Partial<ShellInfo> = {}) => page("Approvals", html`<h1>Waiting for approval: 5</h1>`, { shell: { ...shell, ...s } });

  it("a page with a shell has the skip link first, the band, then main with the id the skip link points at", () => {
    const out = withBand();
    expect(out).toContain('<a class="skip" href="#main">Skip to main content</a>');
    expect(out.indexOf('class="skip"')).toBeLessThan(out.indexOf('<header class="top">'));
    expect(out.indexOf('<header class="top">')).toBeLessThan(out.indexOf('<main id="main" tabindex="-1">'));
    expect(out).toMatch(/<a class="brand" href="\/"><svg class="mark"[^]*?<\/svg><span>Witan<\/span><\/a>/);
    expect(out).toContain("Signed in as <bdi>uma</bdi>");
    expect(out).toMatch(/<form method="post" action="\/signout"><input type="hidden" name="csrf" value="C"><button type="submit" class="secondary quiet">Sign out<\/button><\/form>/);
  });

  it("marks the current place with aria-current and shows the count on Approvals; each place only to those who may use it", () => {
    const out = withBand();
    expect(out.match(/aria-current="page"/g)).toHaveLength(1);
    expect(out).toContain('<a href="/approvals" aria-current="page">Approvals <span class="count">5</span></a>');
    expect(out).toContain('<a href="/admin">Administration</a>');
    expect(out).toContain('<a href="/account/factors">Your account</a>');
    expect(withBand({ approvals: undefined })).toContain('<a href="/approvals" aria-current="page">Approvals</a>');
    expect(withBand({ current: "account" })).toContain('<a href="/account/factors" aria-current="page">Your account</a>');
    const plain = withBand({ steward: false, admin: false, current: "account" });
    expect(plain).not.toContain('href="/approvals"');
    expect(plain).not.toContain('href="/admin"');
    expect(plain).toContain('<a href="/account/factors" aria-current="page">Your account</a>');
  });

  it("escapes the name, and a page without a shell stays bare: no band, no skip link", () => {
    expect(withBand({ signedInAs: '<b>"x"</b>' })).not.toContain("<b>");
    const bare = page("Sign in", html`<h1>Sign in</h1>`);
    expect(bare).not.toContain("<header");
    expect(bare).not.toContain('class="skip"');
    expect(bare).toContain("<main>");
  });

  it("the admin shell wears the same band, with Administration current, and keeps nav.sections beneath it", () => {
    const out = adminPage(base);
    expect(out).toContain('<header class="top">');
    expect(out).toContain('<link rel="icon" href="/assets/icon.svg" type="image/svg+xml">');
    expect(out.match(/<svg class="mark"/g)).toHaveLength(1);
    expect(out).toContain('<a href="/admin" aria-current="page">Administration</a>');
    expect(out).toContain('<nav class="sections"');
    expect(out.indexOf('<header class="top">')).toBeLessThan(out.indexOf('<nav class="sections"'));
    // The band's one current place and the section's one current page.
    expect(out.match(/aria-current="page"/g)).toHaveLength(3);
  });

  it("the signed-in name is its own bdi (a long unbroken name wraps inside the band), and the stylesheet lets it wrap", () => {
    const long = "n".repeat(256);
    expect(withBand({ signedInAs: long })).toContain(`Signed in as <bdi>${long}</bdi>`);
    const css = readFileSync(new URL("../../../src/web/assets/witan.css", import.meta.url), "utf8");
    expect(css).toMatch(/\.who \{[^}]*min-width: 0[^}]*overflow-wrap: anywhere/);
    expect(css).toMatch(/header\.top \{[^}]*border-bottom: 1px solid var\(--line\)/);
    // The banners sit on bare admin refusals too, which load only witan.css: the rules are there, not only in admin.css, and a banner on a page without the band has a column.
    const adminCss = readFileSync(new URL("../../../src/web/assets/admin.css", import.meta.url), "utf8");
    expect(css).toMatch(/\.banner \{[^}]*border-left-width: 4px/);
    expect(css).toMatch(/\.banner\.warning \{[^}]*background: var\(--warn-bg\)[^}]*color: var\(--warn\)/);
    expect(css).toMatch(/\.banner\.info \{/);
    expect(css).toMatch(/body:not\(\.app\) > \.banner \{[^}]*margin: 1rem auto 0/);
    expect(css).toMatch(/forced-colors: active\) \{ \.banner \{/);
    expect(adminCss).not.toMatch(/^\.banner(\.warning|\.info)? \{/m);
    expect(css).not.toContain("details-content");
    // A long name an administrator or an agent supplied wraps inside its cell instead of widening the page (DB-1, Ivy); the notice count is capped with room under it (DB-3, Ivy P-1).
    expect(adminCss).toMatch(/body\.admin th, body\.admin td \{ overflow-wrap: anywhere; \}/);
    expect(css).toMatch(/\.marker-note \{ margin: 0 0 1\.5rem; \}/);
    // The matrix select wears its value: Allow green, Deny red, Not set dashed and muted (the word stays in the select).
    expect(adminCss).toMatch(/table\.data\.matrix select:has\(option\[value=allow\]:checked\) \{[^}]*var\(--ok\)/);
    expect(adminCss).toMatch(/table\.data\.matrix select:has\(option\[value=deny\]:checked\) \{[^}]*var\(--err\)/);
    // Dashed and muted only while Not set is selected: a browser without :has() shows every select plain (Opus N-1).
    expect(adminCss).toMatch(/table\.data\.matrix select:has\(option\[value=unset\]:checked\) \{[^}]*border-style: dashed[^}]*var\(--muted\)/);
    expect(adminCss).not.toMatch(/table\.data\.matrix select \{[^}]*(border-style: dashed|var\(--muted\))/);
  });
});

// DESIGN-B, Kai's rule (decision #342): the serif face is a second signal that a person or an agent wrote the words, so no server sentence may take it.
describe("the serif stack", () => {
  const SERIF = /var\(--serif\)|\b(Charter|Bitstream Charter|Sitka Text|Cambria|Iowan Old Style|Georgia)\b|(?<!sans-)\bserif\b/;
  it("is used only by .written, .chosen and the wordmark (.brand), in every stylesheet", () => {
    for (const file of ["witan.css", "admin.css"]) {
      const css = readFileSync(new URL(`../../../src/web/assets/${file}`, import.meta.url), "utf8").replace(/\/\*[\s\S]*?\*\//g, "");
      for (const [, selector = "", body = ""] of css.matchAll(/([^{}]+)\{([^{}]*)\}/g)) {
        const uses = body.split(";").filter((d) => SERIF.test(d) && !/^\s*--serif\s*:/.test(d) && !/^\s*font-family\s*:\s*var\(--sans\)/.test(d));
        if (uses.length === 0) continue;
        for (const one of selector.split(",")) expect(one.trim(), `${file}: ${one.trim()} sets ${uses.join(";")}`).toMatch(/\.(written|chosen|brand)$/);
      }
    }
  });
});

// Rex round 1, nit 2: Home offers places in its body and in its band from one read, so a person demoted between two reads is not offered a place by one and
// refused it by the other. The sources below disagree: the band's says "not an admin, not a steward", Home's own deps say the opposite.
describe("Home with a band", () => {
  it("takes the places of its body from the band's read; a Home built with no shell source reads them itself", async () => {
    const own = { isPrivileged: vi.fn(async () => true), isAdmin: vi.fn(async () => true) };
    const build = async (withShell: boolean) => {
      const app = Fastify();
      await app.register(cookie);
      if (withShell) registerShellSource(app, { accounts: { openRecord: vi.fn(async () => ({ kind: "ok", record: { name: "uma" } })) } as never, isPrivileged: async () => false, isAdmin: async () => false });
      registerSignin(app, { ...own, cfg: {}, directory: {}, sessions: { getPageSession: async () => ({ handle: "h:uma" }) }, hashGate: {} } as never);
      return app;
    };
    const banded = await build(true);
    const home = await banded.inject({ method: "GET", url: "/", cookies: { "__Host-witan_session": "s" } });
    expect(home.statusCode).toBe(200);
    expect(home.body).toContain('<header class="top">');
    for (const place of ['href="/admin"', 'href="/approvals"', 'href="/declassifications"']) expect(home.body, place).not.toContain(place);
    expect(home.body).toContain('href="/account/factors"');
    expect(own.isAdmin).not.toHaveBeenCalled();
    expect(own.isPrivileged).not.toHaveBeenCalled();
    await banded.close();
    const bare = await build(false);
    const plain = await bare.inject({ method: "GET", url: "/", cookies: { "__Host-witan_session": "s" } });
    expect(plain.body).not.toContain('<header class="top">');
    expect(plain.body).toContain('href="/admin"');
    expect(plain.body).toContain('href="/approvals"');
    await bare.close();
  });
});
