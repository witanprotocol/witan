// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The shell of every admin page (REQ-ADM-006; Uma 3.2, Ivy 5): skip link, banners, header bar, section navigation and the change status, then `<main>` with
// the one `<h1>` and right after it the lines of the last action, so the skip link and a screen reader reach them (Uma S5; WCAG 2.4.3, 4.1.3). Everything comes through the `html` tag. The page loads only first-party files (REQ-ADM-002).
import type { Banners, ChangeStatus } from "../../admin/api.js";
import { html, type Html } from "../html.js";
import { BAND, ICON_LINK, topBand } from "../layout.js";
import { whenText } from "../time.js";
import { banner, link } from "./components.js";
import { NAV, SHELL, STATUS, type NavKey } from "./copy.js";
import { assetUrl } from "../assets.js";

export interface ShellOptions {
  /** The `<h1>` text; the document title is derived from it. */
  h1: string;
  section: NavKey;
  body: Html;
  /** Forms, confirmations and refusals keep the 26rem column inside the wide shell (Ivy 5.1). */
  narrow?: boolean;
  banners: Banners;
  status: ChangeStatus;
  signedInAs: string;
  csrf: string;
  /** The page path, without a query: where "Confirm it is you" returns to. */
  path: string;
  /** The done line, the step-up line and the like: the first content of `<main>` after the heading. */
  lines?: Html;
  /** The page's opening takes focus on load (after a step-up, Uma 3.4): the lines when there are any, so the one that says the change was not saved yet is read first (Uma S5), else the heading. */
  focusH1?: boolean;
  /** The page shows something once (a setup code): the mark is not a link. */
  showsOnce?: boolean;
  /** A page script of the assets folder (the audit page loads `admin-heads.js`); no other admin page loads a script. */
  script?: string;
}

/**
 * The sections, twice: a "Menu:" disclosure for a phone and a plain row from 48rem, one of them hidden by the stylesheet at each width. A single list would need
 * `::details-content` to show the row on a desktop, which Safari and Firefox do not all have yet.
 */
export const navSections = (current: NavKey): Html => {
  const label = NAV.find(([k]) => k === current)?.[1] ?? "";
  const items = NAV.map(([k, l, href]) => html`<li${k === "home" ? html` class="home"` : ""}><a href="${href}"${k === current ? html` aria-current="page"` : ""}>${l}</a></li>`);
  return html`<nav class="sections" aria-label="${SHELL.navLabel}"><details class="menu"><summary>${SHELL.menu(label)}</summary><ul>${items}</ul></details><ul class="row">${items}</ul></nav>`;
};

/** The one-line state of the REQ-SEC-048 window (Uma 3.3). "Confirm it is you" is always a plain link, never a button. */
export function changeStatus(s: ChangeStatus, path: string): Html {
  const returnTo = `/stepup?return_to=${encodeURIComponent(path)}`;
  switch (s.state) {
    case "fresh":
      return html`<p class="change-status prose">${STATUS.fresh(whenText(new Date(s.until)).replace(/^.* at /, ""))}</p>`;
    case "not_fresh":
      return html`<p class="change-status banner info prose">${STATUS.notFresh} ${link(returnTo, STATUS.confirmLink)}</p>`;
    case "held":
      return html`<p class="change-status banner warning prose">${STATUS.held(whenText(new Date(s.until)))} ${link("/admin#why-changes", STATUS.whyLink)}</p>`;
    case "no_factor":
      return html`<p class="change-status banner warning prose">${STATUS.noFactor} ${link("/account/factors", STATUS.addFactorLink)}</p>`;
    case "factor_off":
      return html`<p class="change-status banner warning prose">${STATUS.factorOff}</p>`;
  }
}

/** The test-build and write-pause banners (REQ-ADM-006): on every admin screen, a bare refusal included. */
export function adminBanners(b: Banners): Html {
  return html`${b.testBuild ? banner("warning", SHELL.testBuildLead, SHELL.testBuild) : ""}${b.writePauseUntil ? banner("info", SHELL.pauseLead(whenText(new Date(b.writePauseUntil))), SHELL.pause) : ""}`;
}

/** The whole admin document. Its `<title>` is the heading and the shell name, so the two never differ (BP-26 N1). */
export function adminPage(o: ShellOptions): string {
  const hasLines = o.lines !== undefined && o.lines.value.trim() !== "";
  const focus = (here: boolean): Html | string => (o.focusH1 && here ? html` autofocus` : "");
  return html`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${SHELL.title(o.h1)}</title>
<link rel="stylesheet" href="${assetUrl("witan.css")}">
<link rel="stylesheet" href="${assetUrl("admin.css")}">
${ICON_LINK}
${o.script ? html`<script src="${assetUrl(o.script)}" defer></script>
` : ""}</head>
<body class="admin app">
<a class="skip" href="#main">${BAND.skip}</a>
${adminBanners(o.banners)}${topBand({ signedInAs: o.signedInAs, csrf: o.csrf, current: "admin", steward: true, admin: true }, o.showsOnce ? "plain" : undefined)}
${navSections(o.section)}
${changeStatus(o.status, o.path)}
<main id="main" class="wide" tabindex="-1">${o.narrow ? html`<div class="narrow">` : ""}<h1 class="focus-target" tabindex="-1"${focus(!hasLines)}>${o.h1}</h1>
${hasLines ? html`<div class="lines focus-target" tabindex="-1"${focus(true)}>${o.lines}</div>
` : ""}${o.body}${o.narrow ? html`</div>` : ""}</main>
</body>
</html>`.value;
}
