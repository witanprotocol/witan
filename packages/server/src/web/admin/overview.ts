// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The overview (plan Task 15; REQ-ADM-006, 007, 016; Uma section 4, wireframes 00, 01, 22): what needs attention, most urgent first, one sentence and one link each.
// It never shows a title, content, label or ID of a version (REQ-ADM-007). Counts only where Uma 8.4 allows them.
import type { FastifyInstance } from "fastify";
import type { Overview, OverviewEntry } from "../../admin/api.js";
import { html, text, type Html } from "../html.js";
import { whenText } from "../time.js";
import { link, reference, statusChip } from "./components.js";
import { OVERVIEW } from "./copy.js";
import { acctText, P } from "./paths.js";
import { adminRoute } from "./route.js";
import type { AdminDeps } from "./index.js";

/** Uma's order, 1 to 15 (entry 10 is not built: no channel exists). */
const ORDER: OverviewEntry["kind"][] = [
  "unseen_alerts", "unreadable_account", "broken_scope", "revoked_key_waiting", "new_agents", "reset_agents", "no_steward_pending", "no_factor",
  "no_channel", "sole_admin", "password_disabled", "failures", "setup_code_ended", "window_pending",
];

function entryLine(e: OverviewEntry): Html {
  const C = OVERVIEW;
  switch (e.kind) {
    case "unseen_alerts":
      return html`<p>${C.unseenAlerts(e.count)}</p><p>${link(P.alerts, C.unseenAlertsLink)}</p>`;
    case "unreadable_account":
      return html`<p>An account cannot be opened (reference ${reference(e.handle)}). It cannot sign in. Restoring from a backup is the way back.</p><p>${link(P.account(e.handle), C.openAccount)}</p>`;
    case "broken_scope":
      return html`<p>${C.brokenScope(e.scope.name ?? "a scope")}</p><p>${link(P.scope(e.scope.id), C.openScope(e.scope.name ?? "the scope"))}</p>`;
    case "revoked_key_waiting":
      return html`<p>${C.revokedKey(e.keyId)}</p><p>${link(P.settings, C.openSettings)}</p>`;
    case "new_agents":
      return html`<p>${C.newAgents(e.count)}</p><p>${link(P.agents, C.reviewAgents)}</p>`;
    case "reset_agents":
      return html`<p>${C.resetAgents(e.count)}</p><p>${link(P.agents, C.reviewAgents)}</p>`;
    case "no_steward_pending":
      return html`<p>${C.noSteward(e.scope.name ?? "A scope", e.count)}</p><p>${link(P.scope(e.scope.id), C.chooseSteward)}</p>`;
    case "no_factor":
      return html`<p>${e.role === "steward" ? C.noFactorSteward(acctText(e.account)) : C.noFactorAdmin(acctText(e.account))}</p><p>${link(P.account(e.account.handle), C.openAccountOf(acctText(e.account)))}</p>`;
    case "no_channel":
      return html`<p>${C.noChannel}</p><p>${link(P.settings, C.whatThisMeans)}</p>`;
    case "sole_admin":
      return html`<p>${C.soleAdmin}${e.operatorCommand ? ` ${C.soleAdminCommand}` : ""}</p><p>${link(P.accounts, C.makeAdmin)}</p>`;
    case "password_disabled":
      return html`<p>${C.passwordOff(acctText(e.account))}</p><p>${link(P.account(e.account.handle), C.openAccountOf(acctText(e.account)))}</p>`;
    case "failures":
      return html`<p>${C.failures(acctText(e.account), e.count)}</p><p>${link(P.account(e.account.handle), C.openAccountOf(acctText(e.account)))}</p>`;
    case "setup_code_ended":
      return html`<p>${C.setupEnded(acctText(e.account))}</p><p>${link(P.account(e.account.handle), C.newSetupCode)}</p>`;
    case "window_pending":
      return html`<p>${C.windowPending(e.hours, whenText(new Date(e.at)))}</p><p>${link(P.settings, C.openSettings)}</p>`;
  }
}

function checklist(o: NonNullable<Overview["checklist"]>): Html {
  return html`<h2>${OVERVIEW.checklistTitle}</h2><ol class="stack">${o.map((s) => {
    const [label, href] = OVERVIEW.checklist[s.step];
    return html`<li>${link(href, label)} ${s.done ? statusChip("default", OVERVIEW.checklistDone) : statusChip("off", OVERVIEW.checklistTodo)}</li>`;
  })}</ol>`;
}

export function registerOverview(app: FastifyInstance, deps: AdminDeps): void {
  adminRoute(app, deps, { method: "GET", path: "/admin" }, async (ctx) => {
    const o = await ctx.services.overview(ctx.actor);
    const entries = [...o.entries].sort((a, b) => ORDER.indexOf(a.kind) - ORDER.indexOf(b.kind));
    const shortcuts = html`<p class="row-actions">${OVERVIEW.shortcuts.map(([label, href]) => link(href, label))}</p>`;
    const list = entries.length === 0 ? html`<p class="notice">${OVERVIEW.empty}</p>` : html`<ul class="stack">${entries.map((e) => html`<li>${entryLine(e)}</li>`)}</ul>`;
    return ctx.page({
      h1: OVERVIEW.h1,
      section: "overview",
      body: html`<p class="muted">${OVERVIEW.intro}</p>${o.checklist ? checklist(o.checklist) : ""}${list}${shortcuts}<section class="block" id="why-changes"><h2>${OVERVIEW.whyTitle}</h2><p>${text(OVERVIEW.why)}</p></section>`,
    });
  });
}
