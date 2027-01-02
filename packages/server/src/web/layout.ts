// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import type { FastifyReply } from "fastify";
import { html, type Html } from "./html.js";
import { assetUrl } from "./assets.js";
import { mark } from "./mark.js";

/**
 * The one first-party script: only the pages that offer a passkey load it (REQ-SEC-078 item 3). It is deferred: it looks for its button at once, and in `<head>` the body
 * has not been parsed, so without `defer` it finds nothing and no passkey button ever shows (final review U1).
 */
const PASSKEY_SCRIPT = html`<script src="${assetUrl("webauthn.js")}" defer></script>\n`;
/** The registration step of the enrolment page (its own first-party file, loaded by that page only). */
const REGISTER_SCRIPT = html`<script src="${assetUrl("passkey-register.js")}" defer></script>\n`;

/** The words of the band every signed-in page wears (also the admin shell's). */
export const BAND = {
  skip: "Skip to main content",
  brand: "Witan",
  brain: "Brain",
  navLabel: "Witan",
  approvals: "Approvals",
  administration: "Administration",
  account: "Your account",
  signedInAs: "Signed in as",
} as const;

/** The tab icon, on every page. */
export const ICON_LINK = html`<link rel="icon" href="/assets/icon.svg" type="image/svg+xml">`;

/** The mark and the word, as one; the word alone is the accessible name. */
const LOCKUP = html`${mark()}<span>${BAND.brand}</span>`;
/** The same as a link to the start: in the band, and above the heading of a page that has none. */
const HOME_LINK = html`<a class="brand" href="/">${LOCKUP}</a>`;

/** What the sign-in page says about Witan, in the green block beside (above, on a phone) the form: the server's own sentences, in the server's voice. */
const SIGNIN_ABOUT = html`<p class="lead">The governed company brain.</p>
<p>One place your AI apps share what your company knows. Access rules set by your administrators decide who can find what.</p>`;

export type ShellPlace = "brain" | "approvals" | "admin" | "account";

/** What the band needs: who is signed in, the anti-CSRF value of the sign-out form, which place is current, and which places this person may use. */
export interface ShellInfo {
  signedInAs: string;
  csrf: string;
  current?: ShellPlace | undefined;
  /** The Brain pages are offered to everyone, where the server has them. */
  brain?: boolean;
  /** Approvals is offered to an admin or a steward only, as Home offers it (final review U4). */
  steward: boolean;
  /** Administration is offered to an enabled admin only (Uma I2). */
  admin: boolean;
  /** The number waiting, where the page already knows it. Never looked up for the band alone. */
  approvals?: number | undefined;
}

/**
 * The green band: Witan, the places this person may go (with the current one marked), who is signed in, and Sign out. With `brand: "plain"` the mark is not a
 * link (a page that shows something once).
 */
export function topBand(s: ShellInfo, brand?: "plain"): Html {
  const place = (key: ShellPlace, href: string, label: string, count?: number): Html =>
    html`<li><a href="${href}"${s.current === key ? html` aria-current="page"` : ""}>${label}${count === undefined ? "" : html` <span class="count">${count}</span>`}</a></li>`;
  return html`<header class="top">${brand === "plain" ? html`<span class="brand">${LOCKUP}</span>` : HOME_LINK}
<nav class="primary" aria-label="${BAND.navLabel}"><ul>${s.brain ? place("brain", "/brain", BAND.brain) : ""}${s.steward ? place("approvals", "/approvals", BAND.approvals, s.approvals) : ""}${s.admin ? place("admin", "/admin", BAND.administration) : ""}${place("account", "/account/factors", BAND.account)}</ul></nav>
<div class="who"><span>${BAND.signedInAs} <bdi>${s.signedInAs}</bdi></span> ${signOutForm(s.csrf, "secondary quiet")}</div></header>`;
}

/**
 * A page shell. The body must be built with `html` (REQ-SEC-078); the stylesheet is a self-hosted file, never an inline style. A signed-in page passes `shell`
 * and gets the skip link and the band; sign-in, refusal and error pages pass none and stay bare. The sign-in page (`signin`) is bare too: its form sits in a panel
 * (first in the source) beside the block that says what Witan is. A bare page shows the mark above its heading, as a link to the start, and so does
 * the band. `brand: "plain"` shows it without the link: on the consent page, which offers no way out but its buttons, and on a page that shows something once
 * (recovery codes, a setup key) or belongs to an unfinished step, where one press must not leave it. `brand: "none"` leaves the mark to the body.
 */
export function page(
  title: string,
  body: Html,
  opts: { passkeyScript?: boolean; registerScript?: boolean; shell?: ShellInfo | undefined; before?: Html; signin?: true; fullTitle?: string; brand?: "plain" | "none"; brainSheet?: true } = {},
): string {
  const bareBrand = opts.brand === "none" ? "" : opts.brand === "plain" ? html`<p class="brand">${LOCKUP}</p>\n` : html`${HOME_LINK}\n`;
  return html`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${opts.fullTitle ?? `${title} - Witan`}</title>
<link rel="stylesheet" href="${assetUrl("witan.css")}">
${opts.brainSheet ? html`<link rel="stylesheet" href="${assetUrl("brain.css")}">\n` : ""}${ICON_LINK}
${opts.passkeyScript ? PASSKEY_SCRIPT : ""}${opts.registerScript ? REGISTER_SCRIPT : ""}</head>
<body${opts.shell ? html` class="app"` : opts.signin ? html` class="signin"` : ""}>${opts.before ?? ""}${opts.shell ? html`<a class="skip" href="#main">${BAND.skip}</a>
${topBand(opts.shell, opts.brand === "plain" ? "plain" : undefined)}
<main id="main" tabindex="-1">` : html`<main>\n`}
${opts.signin ? html`<div class="panel"><p class="brand" aria-hidden="true">${LOCKUP}</p>
${body}
</div>
<aside class="about">${SIGNIN_ABOUT}</aside>` : html`${opts.shell ? "" : bareBrand}${body}`}
</main></body>
</html>`.value;
}

/**
 * The policy of every human page (REQ-SEC-078 item 3, REQ-SEC-028). `form-action` also names the validated redirect URI on the pages whose form ends in a
 * redirect to a client (the browser applies form-action to that redirect too). Nothing here may be relaxed per page except that one value.
 */
export const CSP_BASE = "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'";

/**
 * Sends a server-rendered page with the script policy, the no-framing headers and no caching. `adminHeaders` marks an admin page response: its
 * `no-store` and `no-referrer` are required by REQ-ADM-002 and are set after everything else, so no later change of the defaults can drop them.
 */
export function sendHtml(reply: FastifyReply, status: number, body: string, opts: { formAction?: string; adminHeaders?: true } = {}): FastifyReply {
  // The value goes into a header with other directives: one that could end its own directive (`;`) or start another source list (`,`) is refused.
  if (opts.formAction !== undefined && /[;,\s]/.test(opts.formAction)) throw new Error("form-action value is not a single source");
  const formAction = opts.formAction ? `'self' ${opts.formAction}` : "'self'";
  return reply
    .code(status)
    .header("content-type", "text/html; charset=utf-8")
    .header("cache-control", "no-store")
    .header("content-security-policy", `${CSP_BASE}; form-action ${formAction}; frame-ancestors 'none'`)
    .header("x-frame-options", "DENY")
    .header("x-content-type-options", "nosniff")
    .header("referrer-policy", "no-referrer")
    .headers(opts.adminHeaders ? { "cache-control": "no-store", "referrer-policy": "no-referrer" } : {})
    .send(body);
}

/** What every refusal page ends with: where to go next (final review N7). */
const WAY_BACK = html`<p><a href="/">Back to the start</a></p>`;

/** A form from an older tab, a session that ended, or a request this person may not make: it says what happened and that nothing changed (final review U2). */
export const forbiddenPage = (reply: FastifyReply): FastifyReply =>
  sendHtml(reply, 403, page("Forbidden", html`<h1>This page was out of date</h1><p>Nothing was changed. Go back, reload the page and try again. If it keeps happening, sign in again.</p>${WAY_BACK}`));
/** A POST to a form-only page that a browser form did not send (BP-44 G1): refused before its body is read. */
export const notAFormPage = (reply: FastifyReply): FastifyReply =>
  sendHtml(reply, 415, page("Not a form", html`<h1>This request was not sent from the page</h1><p>Nothing was changed. Go back, reload the page and use its form.</p>${WAY_BACK}`));
export const notFoundPage = (reply: FastifyReply): FastifyReply =>
  sendHtml(reply, 404, page("Not found", html`<h1>Not found</h1><p>There is nothing at this address, or you may not see it.</p>${WAY_BACK}`));

/** The answer to a request for a page that no person asked for (`opened-by.ts`): nothing of the page. */
export const notOpenedPage = (reply: FastifyReply): FastifyReply =>
  sendHtml(reply, 403, page("Not opened", html`<h1>Not opened</h1><p>Your browser asked for this page before you did. Open it yourself to see it.</p>`));

/** The approval queue for a browser that does not say where the request came from (REQ-WRT-029 item 7): the same page for everyone, with what a decision just did. */
export const queueNotOpenedPage = (reply: FastifyReply, query: unknown): FastifyReply =>
  sendHtml(reply, 403, page("Approval queue not opened", html`<h1>This browser cannot open the approval queue</h1>${doneLine(query)}<p>Your browser did not say where this request came from, and Witan needs that to open the queue. Update your browser or use another one. If that does not help, ask an administrator. A link to a single request still opens in this browser.</p>${WAY_BACK}`));

/** A list of notes or the results of a search for such a browser (REQ-BRAIN-009): one page for both, the same for everyone. */
export const listNotOpenedPage = (reply: FastifyReply): FastifyReply =>
  sendHtml(reply, 403, page("Notes not opened", html`<h1>This browser cannot open lists of notes or search results</h1><p>Your browser did not say where this request came from, and Witan needs that to show a list of notes or search results. Update your browser or use another one. If that does not help, ask an administrator. A link to a single note still opens in this browser.</p>${WAY_BACK}`));

/** The list of hidden notes for such a browser (REQ-SEC-082): the same for everyone. */
export const hiddenNotOpenedPage = (reply: FastifyReply): FastifyReply =>
  sendHtml(reply, 403, page("Hidden notes not opened", html`<h1>This browser cannot open the list of hidden notes</h1><p>Your browser did not say where this request came from, and Witan needs that to show this list. Update your browser or use another one. If that does not help, ask an administrator. A link to a single note still opens in this browser.</p>${WAY_BACK}`));

/** For the end of every page that shows a day without a time: the server knows no time zone of the person. */
export const DATES_LINE = html`<p class="fine">Dates follow world time (UTC), so a date can be one day off from yours.</p>`;

/** The sign-out form of a signed-in page (it needs the anti-CSRF token of the page). */
export const signOutForm = (csrf: string, cls = "secondary"): Html => html`<form method="post" action="/signout"><input type="hidden" name="csrf" value="${csrf}"><button type="submit" class="${cls}">Sign out</button></form>`;

/**
 * What happened, shown on the page a person lands on after an action (final review U3). The key travels in the query and only picks one of these fixed texts:
 * no name, title or free text is ever carried in a URL.
 */
const DONE: Record<string, string> = {
  published: "Published. The version is now readable in its target scope.",
  replaced: "Published. It has replaced the old note.",
  returned: "Returned to the writer. Nothing was published.",
  declassified: "Declassification confirmed. The proposal can now be reviewed for its target scope.",
  declass_returned: "Returned to the writer. Nothing was declassified.",
  factor_removed: "The second factor was removed. Your other sessions ended and the AI apps connected to your account are disconnected: connect them again.",
  passkey_added: "Passkey added.",
  password_changed: "Your password was changed. Every other session of yours has ended.",
};

/** The status line for `?done=<key>`, or nothing for a key this server did not make. */
export function doneLine(query: unknown): Html {
  const key = (query as Record<string, unknown> | undefined)?.["done"];
  const text = typeof key === "string" && Object.hasOwn(DONE, key) ? DONE[key] : undefined;
  return text ? html`<p class="success" role="status">${text}</p>\n` : html``;
}

/** After a step-up the person lands back on the pending action: a line says that they did confirm and what is left to do (final review U3). */
export function steppedLine(query: unknown, what: string): Html {
  return (query as Record<string, unknown> | undefined)?.["stepped"] === "1" ? html`<p class="success" role="status">You confirmed it is you. ${what}</p>\n` : html``;
}

/** The page of an unexpected failure of a human page: the same status as the JSON answer would have had, and no detail of the failure (final review Q2). */
export function failurePage(reply: FastifyReply, status: number, unavailable: boolean): FastifyReply {
  const body = unavailable
    ? html`<h1>Unavailable</h1><p>Try again in a few minutes.</p>`
    : html`<h1>That did not work</h1><p>The action could not be completed. Go back, check the page and try again. If it keeps happening, tell an administrator.</p>`;
  return sendHtml(reply, status, page(unavailable ? "Unavailable" : "Something went wrong", html`${body}${WAY_BACK}`));
}
