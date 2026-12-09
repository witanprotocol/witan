// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Task 1: the shell (REQ-ADM-006; Uma 3.2, 3.3, 9, N2). Skip link first, banners, the five change states, the section navigation with no script.
import { describe, expect, it } from "vitest";
import type { ChangeStatus } from "../../../src/admin/api.js";
import { html } from "../../../src/web/html.js";
import { adminPage } from "../../../src/web/admin/shell.js";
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
    expect(out.match(/aria-current="page"/g)).toHaveLength(1);
    expect(out).toContain('<a href="/admin/accounts" aria-current="page">Accounts</a>');
    expect(out).toContain("<details><summary>Menu: Accounts</summary>");
    expect(out.match(/<script\b/g)).toHaveLength(1);
    expect(out).toContain('<script src="/assets/admin-time.js" defer></script>');
    expect(out).not.toMatch(/\sstyle=|\son[a-z]+=/);
  });

  it("shows the test build banner and the write pause banner with its resume time, bold lead first", () => {
    const out = adminPage({ ...base, banners: { testBuild: true, writePauseUntil: "2026-12-07T17:00:00.000Z" } });
    expect(out).toContain("<strong>Test build.</strong> Parts that exist only for testing are switched on.");
    expect(out).toContain("<strong>Agents cannot save notes until 7 December 2026 at 17:00 UTC.</strong> Witan was restored from a backup.");
    expect(out.indexOf("Test build.")).toBeLessThan(out.indexOf("Agents cannot save notes"));
    expect(out.indexOf("Agents cannot save notes")).toBeLessThan(out.indexOf('<header class="bar">'));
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
    expect(out).toContain("Signed in as sam");
    expect(out).toContain('<div class="narrow">');
    // With no line, the heading takes the focus.
    expect(adminPage({ ...base, focusH1: true })).toMatch(/<h1 class="focus-target" tabindex="-1" autofocus>Accounts<\/h1>/);
    expect(adminPage(base)).not.toContain('class="lines');
  });

  it("loads nothing from another origin", () => {
    const out = adminPage(base);
    for (const m of out.matchAll(/(?:href|src|action)="([^"]*)"/g)) expect(m[1], m[0]).not.toMatch(/^(https?:)?\/\//);
  });
});
