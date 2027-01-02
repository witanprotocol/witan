// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The integrity alerts page (plan Task 19; REQ-ADM-051, REQ-CRYPT-130; Uma F10, wireframe 17). A subject appears only where the closed list allows one (a person's
// handle, a group's reference, a signing key ID, an audit record number); an alert about a note shows no reference at all. "Mark as seen" is a POST with
// CSRF, no freshness and no audit, and it moves the alert for the one administrator only.
import type { FastifyInstance } from "fastify";
import type { AlertId, AlertSubject, AlertView } from "../../admin/api.js";
import { html, type Html } from "../html.js";
import { forbiddenPage } from "../layout.js";
import { actions, postForm, hidden } from "./components.js";
import { time } from "./components.js";
import { ALERTS, ALERT_KIND } from "./copy.js";
import type { AdminDeps } from "./index.js";
import { P } from "./paths.js";
import { adminRoute, type AdminCtx } from "./route.js";

const SECTION = "alerts" as const;
type Drafted = Awaited<ReturnType<AdminCtx["draft"]>>;

const grouped = (ref: string): string => (ref.replace(/\s+/g, "").match(/.{1,4}/g) ?? []).join(" ");

/** The kind, as the closed list spells it with either separator, mapped to its text family (any item kind is "item"). */
export function familyOf(kind: string): string {
  const k = kind.replace(/-/g, "_");
  if (k === "item_row_mismatch") return k; // Its own text: the note may be deleted, and then it does not come back.
  if (k === "item" || k.startsWith("item_")) return "item";
  if (k === "keyring" || k === "org_key_lost") return "keyring";
  return k;
}

/** The phrase naming the subject in a sentence, and the bare reference used inside another phrase. */
function subjectText(s: AlertSubject | undefined): { phrase: string; inner: string } {
  if (s === undefined) return { phrase: "", inner: "" };
  switch (s.type) {
    case "person":
      return s.account === null ? { phrase: "", inner: "" } : { phrase: ` (reference ${grouped(s.account.handle)})`, inner: grouped(s.account.handle) };
    case "group":
      return { phrase: ` (group ref ${s.group.shortRef})`, inner: s.group.shortRef };
    case "signing_key":
      return { phrase: ` (signing key ${s.keyId})`, inner: s.keyId };
    case "audit_seq":
      return { phrase: ` at record ${s.seq}`, inner: String(s.seq) };
  }
}

function openLink(s: AlertSubject | undefined, kind: string): Html {
  // A scope name alert names no scope (REQ-CRYPT-130 item 1): it leads to the Scopes page, where the scope is listed as unknown (Uma S2).
  if (kind === "scope_name") return html`<a href="${P.scopes}">${ALERTS.openScopes}</a>`;
  if (s === undefined) return html``;
  switch (s.type) {
    case "person":
      return s.account === null ? html`` : html`<a href="${P.account(s.account.handle)}">${ALERTS.openAccount}</a>`;
    case "group":
      return html`<a href="${P.group(s.group.id)}">${ALERTS.openGroup}</a>`;
    case "signing_key":
      return html`<a href="${P.settings}">${ALERTS.openSettings}</a>`;
    case "audit_seq":
      return html`<a href="${P.audit}">${ALERTS.openAudit}</a>`;
  }
}

function countLine(a: AlertView): Html {
  const live = a.live === "holds" ? ALERTS.stillCase : a.live === "cleared" ? ALERTS.noLonger : "";
  const times =
    a.count <= 1 ? html`${ALERTS.once} ${time(a.firstAt)}.` : html`${ALERTS.times(a.count)} ${ALERTS.first} ${time(a.firstAt)}, ${ALERTS.last} ${time(a.lastAt)}.`;
  return html`<p>${live === "" ? "" : html`${live} `}${times}</p>`;
}

function card(ctx: AdminCtx, a: AlertView): Html {
  const fam = ALERT_KIND[familyOf(a.kind)];
  const { phrase, inner } = subjectText(a.subject);
  const text = fam ? fam.text(phrase, inner) : ALERTS.unknown;
  const short = fam?.short ?? ALERTS.unknownShort;
  const button = a.seen
    ? html``
    : postForm({ action: `${P.alerts}/seen`, csrf: ctx.csrf, inline: true, children: html`${hidden("alert", a.id)}<button type="submit" class="secondary" aria-label="${ALERTS.markLabel(short)}">${ALERTS.markSeen}</button>` });
  return html`<div class="block"><p>${text}</p>${countLine(a)}${actions(openLink(a.subject, a.kind), button)}</div>`;
}

const byLast = (x: AlertView, y: AlertView): number => Date.parse(y.lastAt) - Date.parse(x.lastAt);

export function registerAlerts(app: FastifyInstance, deps: AdminDeps): void {
  const show = async (ctx: AdminCtx, status?: number) => {
    // No form of this page keeps a draft: only the `stepped` line can come back here; any draft key shows as expired.
    const drafted: Drafted = ctx.form === null ? await ctx.draft() : {};
    const all = (await ctx.services.alerts.list(ctx.actor)).slice().sort(byLast);
    const unseen = all.filter((a) => !a.seen);
    const seen = all.filter((a) => a.seen);
    const body =
      all.length === 0
        ? html`<p class="notice">${ALERTS.empty}</p>`
        : html`<p class="muted">${ALERTS.intro}</p><h2>${ALERTS.unseenH}</h2>${unseen.length === 0 ? html`<p>${ALERTS.noneUnseen}</p>` : unseen.map((a) => card(ctx, a))}${seen.length === 0 ? "" : html`<h2>${ALERTS.seenH}</h2>${seen.map((a) => card(ctx, a))}`}<p class="muted">${ALERTS.footer}</p>`;
    return ctx.page({ h1: ALERTS.h1, section: SECTION, line: drafted.line, ...(status ? { status } : {}), body });
  };

  adminRoute(app, deps, { method: "GET", path: "/admin/alerts" }, (ctx) => show(ctx));

  adminRoute(app, deps, { method: "POST", path: "/admin/alerts/seen", form: { fields: ["alert"] } }, async (ctx) => {
    const id = ctx.form?.get("alert");
    if (!id) return forbiddenPage(ctx.reply);
    const r = await ctx.services.alerts.markSeen(ctx.actor, id as AlertId);
    return ctx.result(r, { done: (line) => ctx.redirect(P.alerts, line), formPath: P.alerts, rerender: () => show(ctx, 400), names: {}, subject: ALERTS.h1, back: { href: P.alerts, label: ALERTS.h1 } });
  });
}
