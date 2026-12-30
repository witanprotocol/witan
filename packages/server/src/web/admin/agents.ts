// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The agent pages (plan Task 18; REQ-ADM-040 to 043, REQ-AUTHZ-044, REQ-PRIN-012, 013, 022; Uma F9, wireframes 12 to 15). An agent is named by what the server knows (`agentRef`:
// the name an administrator gave it, else its website, else its client ID), never by the name it chose, which has its own labelled block after the facts
// (decision #348, Kai F1, Uma M1); the path carries the registry entry's own reference. A website, a return address and the client ID are shown as text and never inside an attribute
// (REQ-ADM-002 item 4) other than an accessible name, which the `html` tag escapes. An agent of identity level A3 or A4 carries the reason in a warning box, and a save that would widen it to
// every shared scope goes through a warning page first (REQ-ADM-042).
import type { FastifyInstance } from "fastify";
import { grantId, isDefaultCell, sameSelector, startBasis, startingEffect } from "../../admin/prefill.js";
import { ACCESS_OPTIONS, GRANT_ACTIONS, type AccessOption, type AgentDetail, type AgentRef, type AgentSummary, type FormToken, type GrantCell } from "../../admin/api.js";
import { html, nameBlock, text, type Html } from "../html.js";
import { forbiddenPage, notFoundPage } from "../layout.js";
import { accessSummary, cellName, cellText, deniedPart, giveAgainField, matrixTable, parseCells, reachOf, rowKey, type CellNote } from "./access-matrix.js";
import { actions, cancelLink, choice, confirmBody, factsList, focusBox, hidden, postForm } from "./components.js";
import { AGENTS, REFUSAL, STALE, WARNING } from "./copy.js";
import type { AdminDeps } from "./index.js";
import { P } from "./paths.js";
import { adminRoute, type AdminCtx, type PageExtra, type ResultHandlers } from "./route.js";

const SECTION = "agents" as const;
type Drafted = Awaited<ReturnType<AdminCtx["draft"]>>;
const NONE: Drafted = {};
const sameList = (a: readonly string[] | null, b: readonly string[]): boolean => a !== null && a.length === b.length && a.every((x, i) => x === b[i]);

/** Whether an administrator gave the name when registering the client, so it is not the agent's own claim (Uma N1). */
const nameGiven = (a: AgentSummary): boolean => a.registration === "preregistered" && a.displayName !== undefined;
/**
 * How a sentence, a heading or a title names the agent: by what the server knows, never by the name the agent chose (decision #348, REQ-ADM-040, REQ-PRIN-013).
 * The name an administrator gave when registering the client; "the agent at HOST" for a metadata document client; else "the agent CLIENT-ID". `start`: the
 * first words of a sentence.
 */
export function agentRef(a: AgentSummary, start = false): string {
  if (nameGiven(a)) return a.displayName ?? "";
  const r = a.registration === "cimd" ? `the agent at ${a.clientHost}` : `the agent ${a.address}`;
  return start ? `T${r.slice(1)}` : r;
}
/** The heading of the agent's own page: "Agent at HOST", "Agent CLIENT-ID", or the name an administrator gave it. */
const agentHeading = (a: AgentSummary): string => (nameGiven(a) ? (a.displayName ?? "") : a.registration === "cimd" ? `Agent at ${a.clientHost}` : `Agent ${a.address}`);
/**
 * The accessible name of a button about the agent: what the server knows, as the card heading has it ("the agent at HOST (CLIENT-ID)"), then the name it chose
 * last (Uma M1, Kai L1). A name an administrator gave keeps its qualifier and the client ID.
 */
const agentLabel = (a: AgentSummary): string => AGENTS.labelOf(a.displayName, a.address, nameGiven(a), a.registration === "cimd" ? `${agentRef(a)} (${a.address})` : agentRef(a));
/**
 * The agent's heading line on a card, as `agentHeading` words it. A name an administrator gave when registering the client is the server's own and joined to its
 * note; a metadata document client also shows its full client ID, so two agents of one host differ (Opus N-2). The name the agent chose is never in a heading:
 * it follows the facts in its own labelled block (`chosenBlock`, Kai, DESIGN-B).
 */
const headingOf = (a: AgentSummary): Html =>
  nameGiven(a)
    ? html`<bdi>${text(a.displayName ?? "")}</bdi> <span class="muted">${AGENTS.nameGivenNote}</span>`
    : a.registration === "cimd"
      ? html`Agent at <bdi>${text(a.clientHost)}</bdi> <span class="muted">(<bdi>${text(a.address)}</bdi>)</span>`
      : html`Agent <bdi>${text(a.address)}</bdi>`;
/** The name the agent chose, behind its label, or nothing when it gave none or an administrator gave the name. */
const chosenBlock = (a: AgentSummary): Html => (a.displayName === undefined || nameGiven(a) ? html`` : nameBlock(text(a.displayName)));
/** The agent's state in the server's words. */
const statusLine = (a: AgentSummary): string => (a.status === "new" ? AGENTS.statusNew : a.status === "approved" ? AGENTS.statusApproved : AGENTS.statusBlocked);
/**
 * Where the agent comes from: its website and description for a metadata document client, its client ID otherwise (never labelled a website). A field that shows
 * the whole client ID URL has its host on its own before it, in the same field (REQ-PRIN-013 item 5; TC-AUTH-016 reads each field as one place).
 */
const origin = (a: AgentSummary): [string, string][] =>
  a.registration === "cimd"
    ? [
        [AGENTS.website, a.clientHost],
        [AGENTS.description, `${a.clientHost} (${a.address})`],
      ]
    : [[AGENTS.clientId, a.address]];
/** The identity check as a chip, then the server's words; the colon after the code stays in the text for a listener (as on the version page of an approval). */
function levelValue(level: AgentSummary["level"]): Html {
  const words = AGENTS.level[level];
  const rest = words.slice(level.length + 1).trim();
  const chip = html`<strong class="level ${level.toLowerCase()}">${level}</strong>`;
  return rest === "" ? chip : html`${chip}<span class="visually-hidden">:</span> <span>${rest}</span>`;
}
const btn = (href: string, label: string, aria: string, danger = false): Html => html`<a class="button${danger ? " danger" : " secondary"}" href="${href}" aria-label="${aria}">${label}</a>`;

function levelWarning(a: AgentSummary): Html {
  const r = a.levelReason;
  if (r === undefined) return html``;
  const returns = a.redirectHosts.join(", ");
  const text =
    r === "loopback_only" ? AGENTS.reason.loopback_only(returns) : r === "redirect_other_origin" ? (a.registration === "cimd" ? AGENTS.reason.redirect_other_origin(returns, a.clientHost) : AGENTS.reason.redirect_other_registered(returns)) : r === "loopback_and_other" ? AGENTS.reason.loopback_and_other : AGENTS.reason.dynamic_registration;
  return html`<div class="warning"><strong>${AGENTS.warningLead}</strong> ${text}</div>`;
}

/** The agent's buttons; `details` is left out on the agent's own page, which would link to itself (Ivy). */
function actionsOf(a: AgentSummary, details = true): Html {
  const n = agentLabel(a);
  return actions(
    a.status === "new" ? btn(P.agent(a.ref, "/approve"), AGENTS.approve, AGENTS.approveLabel(n)) : "",
    a.status === "approved" ? btn(P.agent(a.ref, "/access"), AGENTS.changeAccess, AGENTS.changeAccessLabel(n)) : "",
    a.status === "blocked" ? btn(P.agent(a.ref, "/unblock"), AGENTS.unblock, AGENTS.unblockLabel(n)) : btn(P.agent(a.ref, "/block"), AGENTS.block, AGENTS.blockLabel(n), true),
    details ? btn(P.agent(a.ref), AGENTS.details, AGENTS.detailsLabel(n)) : "",
  );
}

function agentCard(a: AgentSummary): Html {
  // The name the agent chose comes after every fact the server knows about it, the warning and the reset note included (Kai F2, Uma M2).
  return html`<div class="block"><h3>${headingOf(a)}</h3>${factsList([
    ...origin(a),
    [AGENTS.returnsTo, a.redirectHosts.join(", ")],
    [AGENTS.identityCheck, levelValue(a.level)],
  ])}${levelWarning(a)}${a.reset ? html`<p>${AGENTS.resetNote} <a href="${P.agent(a.ref)}">${AGENTS.seeChanged}</a></p>` : ""}${chosenBlock(a)}${actionsOf(a)}</div>`;
}

// ---- One agent -----------------------------------------------------------------------------------------------------------------------------------

const methodOf = (m: AgentDetail["method"]): string => AGENTS.method[m];
const hostsOf = (h: string[]): string => h.join(", ");
/** Where the agent comes from and returns to: its website (a metadata document) or its client ID, then its redirect hosts. */
const hostFacts = (a: AgentSummary): [string, string][] => [
  a.registration === "cimd" ? [AGENTS.website, a.clientHost] : [AGENTS.clientId, a.address],
  [AGENTS.returnsTo, hostsOf(a.redirectHosts)],
];

function detailBody(ctx: AdminCtx, d: AgentDetail, extra: PageExtra): Html {
  const a = d.agent;
  const n = agentRef(a);
  const reg = d.registration === "cimd" ? AGENTS.published(a.clientHost, d.metadataUrl ?? "") : d.registration === "dcr" ? AGENTS.dcr : AGENTS.preregistered;
  const identity = html`<section class="block"><h2>${AGENTS.identityH}</h2>${factsList([
    ...hostFacts(a),
    [AGENTS.signInMethod, methodOf(d.method)],
    [AGENTS.registration, reg],
    [AGENTS.identityCheck, levelValue(a.level)],
    // The status is a fact the server knows, so it comes before the name the agent chose (REQ-PRIN-013 item 4 (a), decision #350); the Status section below keeps the buttons.
    [AGENTS.statusH, statusLine(a)],
  ])}${levelWarning(a)}${chosenBlock(a)}</section>`;
  // Only what differs is listed, and each value names its column: below 40rem a row is a card with no head (#149).
  const changedRows =
    d.before && d.now
      ? [
          [AGENTS.signInMethod, methodOf(d.before.method), methodOf(d.now.method)],
          [AGENTS.returnsTo, hostsOf(d.before.redirectHosts), hostsOf(d.now.redirectHosts)],
        ].filter(([, before, now]) => before !== now)
      : [];
  const earlier = (cells: readonly GrantCell[], lead: string, hint?: string): Html | string =>
    cells.length === 0 ? "" : html`<p>${lead}</p><ul class="stack">${cells.map((g) => html`<li>${cellText(d, g)}${deniedPart(g, d.earlierGrants) === "limited" ? ` ${AGENTS.limitedMark}` : ""}</li>`)}</ul>${hint === undefined ? "" : html`<p class="muted">${hint}</p>`}`;
  // A right a deny took away is never listed as access the agent had, and allows given back without the denies can reach further than before (#165).
  const allows = d.earlierGrants.filter((g) => g.effect === "allow");
  const denies = d.earlierGrants.filter((g) => g.effect === "deny");
  const changed =
    d.before && d.now
      ? html`<section class="block" id="changed"><h2>${AGENTS.changedH}</h2><table class="data"><caption class="visually-hidden">${AGENTS.changedH}</caption><thead><tr><th scope="col"></th><th scope="col">${AGENTS.before}</th><th scope="col">${AGENTS.now}</th></tr></thead><tbody>${changedRows.map(
          ([what, before, now]) => html`<tr><th scope="row" class="rowhead" data-label="">${what}</th><td data-label="${AGENTS.before}">${before}</td><td data-label="${AGENTS.now}">${now}</td></tr>`,
        )}</tbody></table><p>${AGENTS.becauseReset}</p>${earlier(allows.filter((g) => deniedPart(g, denies) !== "overridden"), AGENTS.earlierAccess, AGENTS.giveBackHint)}${earlier(allows.filter((g) => deniedPart(g, denies) === "overridden"), AGENTS.earlierOverridden)}${earlier(denies, AGENTS.earlierDenied, AGENTS.denyBackHint)}${allows.length > 0 && denies.length > 0 ? html`<p class="muted">${AGENTS.withoutDenies}</p>` : ""}</section>`
      : "";
  // The status sentence is read once, in the Identity row; this section keeps the buttons, and for a blocked agent the note on what unblocking does.
  const status = a.status === "blocked" ? html`<p class="muted">${d.returnsTo === "new" ? AGENTS.blockedNewNote : AGENTS.blockedNarrow(n)}</p>` : "";
  const access = accessSummary(d).map((s) => html`<p>${s}</p>`);
  // The heading is what the server knows of the agent; an administrator's name carries its note right below, and a metadata document client its full client ID,
  // as its card does, so two agents of one host differ (Uma R1-2). The name the agent chose is last in the Identity section, after the facts and the warning
  // (REQ-PRIN-013 item 4, Kai F2, Uma M2).
  const named = nameGiven(a)
    ? html`<p class="muted name-note">${AGENTS.nameGivenNote}</p>`
    : a.registration === "cimd"
      ? html`<p class="muted name-note">${AGENTS.clientId}: <bdi>${text(a.clientHost)}</bdi> (<bdi>${text(a.address)}</bdi>)</p>`
      : "";
  return html`${named}${extra.box ? focusBox(extra.box) : ""}${identity}${changed}<section class="block"><h2>${AGENTS.statusH}</h2>${status}${actionsOf(a, false)}</section><section class="block"><h2>${AGENTS.accessH}</h2>${access}${
    a.status === "blocked" && d.forms["agent.grants"] ? actions(btn(P.agent(a.ref, "/access"), AGENTS.changeAccess, AGENTS.changeAccessLabel(agentLabel(a)))) : ""
  }</section>`;
}

/** The done lines of an approval and of a save of access. */
const ACCESS_DONE: readonly unknown[] = ["agent_approved", "access_saved", "access_unchanged"];

/** After an approval or a save, what an approved agent can now do, with the way to change it when something keeps it from proposing (#153). */
function reachNote(ctx: AdminCtx, d: AgentDetail): Html | undefined {
  if (d.agent.status !== "approved" || !ACCESS_DONE.includes(ctx.query["done"])) return undefined;
  const reach = reachOf(d);
  return html`${AGENTS.reach(reach)}${reach.propose && reach.write && reach.read ? "" : html` <a href="${P.agent(d.agent.ref, "/access")}">${AGENTS.reachChange}</a>`}`;
}

async function detailPage(ctx: AdminCtx, d: AgentDetail, extra: PageExtra = {}) {
  // No agent form keeps a draft: a draft key here is only ever another form's, so it shows as expired.
  const drafted: Drafted = extra.line === undefined && ctx.form === null ? await ctx.draft({ kind: d.agent.status === "blocked" ? "agent.unblock" : "agent.block", objectRef: d.agent.ref }) : NONE;
  const line = extra.line ?? drafted.line;
  return ctx.page({ h1: agentHeading(d.agent), section: SECTION, line, doneNote: reachNote(ctx, d), ...(extra.status ? { status: extra.status } : {}), body: detailBody(ctx, d, extra) });
}

// ---- Approve and change access ---------------------------------------------------------------------------------------------------------------------

type Mode = "approve" | "access";

async function accessPage(ctx: AdminCtx, d: AgentDetail, mode: Mode, extra: PageExtra = {}) {
  const a = d.agent;
  const n = agentRef(a);
  const back = { href: P.agent(a.ref), label: AGENTS.back(n) };
  const h1 = mode === "approve" ? AGENTS.approveH1(n) : AGENTS.changeH1(n);
  const token = d.forms[mode === "approve" ? "agent.approve" : "agent.grants"];
  const action = P.agent(a.ref, mode === "approve" ? "/approve" : "/access");

  // The warning step before a widening save (REQ-ADM-042): everything posted is carried, with the new single-use token.
  if (extra.confirm) {
    const w = WARNING[extra.confirm.warning](n);
    const carried = Object.entries(ctx.form?.fields ?? {}).map(([k, v]) => hidden(k, v));
    return ctx.page({
      h1: w.h1,
      section: SECTION,
      narrow: true,
      body: html`${levelWarning(a)}<div class="warning"><strong>${w.lead}</strong> ${w.text}</div>${postForm({ action, csrf: ctx.csrf, token: extra.confirm.token, children: html`${carried}${actions(html`<button type="submit">${w.save}</button>`, cancelLink(action, w.back))}` })}`,
    });
  }
  if (token === undefined) return ctx.fixed(409, h1, AGENTS.notOffered, back);

  const sameCell = (x: GrantCell, y: GrantCell): boolean => rowKey(x.selector) === rowKey(y.selector) && x.action === y.action && x.effect === y.effect;
  // A stale answer shows the current state from its starting values, never the option, cells or ticks of the stale submission (REQ-AUTHZ-044 item 6.3, Kai I-1).
  const form = extra.stale === true ? null : ctx.form;
  const fetched: Drafted = extra.line === undefined && ctx.form === null ? await ctx.draft({ kind: mode === "approve" ? "agent.approve" : "agent.grants", objectRef: d.agent.ref }) : NONE;
  // An approval draft keeps only the cells that differ from their starting value, so it is shown again only while the entry is in the state the submitted form
  // was bound to (its generation and the earlier grants offered, as the new form is bound to them) and every kept tick is still offered. Otherwise the page shows
  // the current state and says it changed, never a changed page as the admin's own entries (REQ-ADM-005 item 6).
  const moved =
    mode === "approve" &&
    fetched.kept !== undefined &&
    (!sameList(fetched.kept.basis ?? null, startBasis(d.generation, d.earlierGrants.map(grantId))) || !(fetched.kept.giveAgain ?? []).every((k) => d.earlierGrants.some((g) => sameCell(k, g))));
  const drafted: Drafted = moved ? NONE : fetched;
  const box = extra.box ?? (moved ? STALE.changed(agentRef(a, true)) : undefined);
  const line = extra.line ?? drafted.line;
  // The choices as posted, or as a step-up kept them (Quinn Q1), else as stored.
  const kept = form === null ? drafted.kept : undefined;
  const posted = form ? form.withPrefix("c__") : null;
  const postedCells = posted
    ? Object.fromEntries(Object.entries(posted).map(([k, v]) => [`c__${k}`, v]))
    : kept?.cells
      ? Object.fromEntries(kept.cells.map((c) => [cellName(rowKey(c.selector), c.action), c.effect]))
      : null;
  // The private cells that start at Not set because an earlier grant offered again is a deny (item 6.2): a stored grant on the cell gives its own value instead.
  const state = { status: a.status, grants: d.grants, earlierGrants: d.earlierGrants };
  const deniedBefore =
    mode === "approve"
      ? d.earlierGrants.filter((g) => g.effect === "deny" && isDefaultCell(g) && startingEffect(state, g.selector, g.action) === "unset").sort((x, y) => GRANT_ACTIONS.indexOf(x.action) - GRANT_ACTIONS.indexOf(y.action))
      : [];
  const isDeniedBefore = (selector: GrantCell["selector"], action: GrantCell["action"]): boolean => deniedBefore.some((g) => g.action === action && sameSelector(g.selector, selector));
  // A form shown again after a refusal keeps the option the admin chose, and a submission that names none is one by one (REQ-AUTHZ-044 item 6.6). Shown from
  // its starting values, it opens on one by one where a cell starts at Not set because of an earlier deny, as the other options would give it Allow (item 6.8).
  const modeNow = form ? (form.get("access") ?? "choose") : (kept?.access ?? (deniedBefore.length > 0 ? "choose" : "personal"));
  const gaPosted = new Set(form ? Object.keys(form.withPrefix("ga__")) : d.earlierGrants.filter((g) => (kept?.giveAgain ?? []).some((k) => sameCell(k, g))).map((g) => giveAgainField(g).slice("ga__".length)));
  const modes =
    mode === "approve"
      ? html`<fieldset><legend>${AGENTS.howMuch}</legend>${choice({ id: "access", type: "radio", name: "access", value: "personal", label: AGENTS.modePersonal, help: AGENTS.modePersonalHelp(d.earlierGrants.some((g) => g.effect === "allow")), checked: modeNow === "personal" })}${choice({
          id: "access-preset",
          type: "radio",
          name: "access",
          value: "preset",
          label: AGENTS.modePreset,
          help: d.presetAllowed ? AGENTS.modePresetHelp : AGENTS.modePresetOff,
          checked: modeNow === "preset",
          // Not offered at A3 or A4: natively disabled, so it cannot be picked with the arrow keys (Uma U-5).
          unavailable: !d.presetAllowed,
        })}${choice({ id: "access-choose", type: "radio", name: "access", value: "choose", label: AGENTS.modeChoose, help: AGENTS.modeChooseHelp, checked: modeNow === "choose" })}</fieldset>${
          d.earlierGrants.length > 0 ? html`<fieldset><legend>${AGENTS.earlierH}</legend>${
            d.earlierGrants.some((g) => g.effect === "allow") && d.earlierGrants.some((g) => g.effect === "deny") ? html`<p class="muted">${AGENTS.withoutDenies}</p>` : ""
          }${d.earlierGrants.map((g, i) => {
            const part = deniedPart(g, d.earlierGrants);
            return choice({ id: `ga-${i}`, type: "checkbox", name: giveAgainField(g), value: "1", label: AGENTS.giveAgain(g.effect, cellText(d, g)), ...(part ? { help: AGENTS.deniedPartHelp[part] } : {}), checked: gaPosted.has(giveAgainField(g).slice("ga__".length)) });
          })}</fieldset>` : ""
        }${
          // Between the choice of option and the table, so it is read under every option; a cell denied before is named in the table's words, with what the
          // options offered do to it, and its control points at the note (REQ-ADM-042, Uma U-1).
          a.status === "new" ? html`<p id="prefill-note">${AGENTS.prefillNote}</p>` : ""
        }${
          deniedBefore.length > 0
            ? html`<p id="earlier-deny-note">${AGENTS.deniedBeforeNote(deniedBefore.map((g) => cellText(d, g)))}</p>`
            : ""
        }`
      : "";
  // A cell denied before points at the note that names it and carries a short mark under its control (Uma U-1, Ivy round 5); the other cells of the defaults
  // point at the note on the prefill (Uma round 5).
  const prefilled = mode === "approve" && a.status === "new";
  const notes = (selector: GrantCell["selector"], action: GrantCell["action"]): CellNote | undefined =>
    isDeniedBefore(selector, action) ? { id: "earlier-deny-note", mark: AGENTS.deniedBeforeMark } : prefilled && isDefaultCell({ selector, action }) ? { id: "prefill-note" } : undefined;
  return ctx.page({
    h1,
    section: SECTION,
    line,
    ...(extra.status ? { status: extra.status } : {}),
    // The facts the server knows come first, then the warning, then the name the agent chose (REQ-PRIN-013 item 4); the form follows (Ivy 4).
    body: html`${box ? focusBox(box) : ""}${factsList([...origin(a), [AGENTS.returnsTo, hostsOf(a.redirectHosts)], [AGENTS.identityCheck, levelValue(a.level)], [AGENTS.statusH, statusLine(a)]])}${levelWarning(a)}${chosenBlock(a)}${postForm({
      action,
      csrf: ctx.csrf,
      token,
      children: html`${modes}${matrixTable(d, postedCells, notes)}<p class="muted">${AGENTS.denyWins}</p>${mode === "access" ? html`<p class="muted">${AGENTS.changeNote}</p>` : ""}${actions(html`<button type="submit">${mode === "approve" ? AGENTS.approveButton : AGENTS.saveAccess}</button>`, cancelLink(P.agent(a.ref), AGENTS.cancel))}`,
    })}`,
  });
}

// ---- Registration --------------------------------------------------------------------------------------------------------------------------------

export function registerAgents(app: FastifyInstance, deps: AdminDeps): void {
  const ref = (ctx: AdminCtx): AgentRef => ctx.params["entryRef"] as AgentRef;
  const load = (ctx: AdminCtx): Promise<AgentDetail | null> => ctx.services.agents.detail(ctx.actor, ref(ctx));

  adminRoute(app, deps, { method: "GET", path: "/admin/agents" }, async (ctx) => {
    const list = await ctx.services.agents.list(ctx.actor);
    const section = (status: AgentSummary["status"]): Html => {
      const rows = list.filter((a) => a.status === status);
      return rows.length === 0 ? html`` : html`<h2>${AGENTS.sections[status]} (${rows.length})</h2>${rows.map(agentCard)}`;
    };
    return ctx.page({
      h1: AGENTS.h1,
      section: SECTION,
      body: list.length === 0 ? html`<p class="notice">${AGENTS.empty}</p>` : html`<p class="muted">${AGENTS.intro}</p>${section("new")}${section("approved")}${section("blocked")}`,
    });
  });

  adminRoute(app, deps, { method: "GET", path: "/admin/agents/:entryRef" }, async (ctx) => {
    const d = await load(ctx);
    return d === null ? notFoundPage(ctx.reply) : detailPage(ctx, d);
  });

  /** One action of an agent that comes back to its page. */
  const shared = (d: AgentDetail) => ({ names: { agent: agentRef(d.agent, true) }, subject: agentRef(d.agent, true), back: { href: P.agent(d.agent.ref), label: AGENTS.back(agentRef(d.agent)) } });

  for (const mode of ["approve", "access"] as const) {
    adminRoute(app, deps, { method: "GET", path: `/admin/agents/:entryRef/${mode}` }, async (ctx) => {
      const d = await load(ctx);
      return d === null ? notFoundPage(ctx.reply) : accessPage(ctx, d, mode);
    });
    adminRoute(app, deps, { method: "POST", path: `/admin/agents/:entryRef/${mode}`, form: { fields: ["access"], prefixes: ["c__", "ga__"] } }, async (ctx) => {
      const token = ctx.form?.token;
      if (!token) return forbiddenPage(ctx.reply);
      const d = await load(ctx);
      if (d === null) return notFoundPage(ctx.reply);
      const parsed = parseCells(d, Object.fromEntries(Object.entries(ctx.form?.withPrefix("c__") ?? {})));
      const answer: ResultHandlers<unknown> = {
        done: (line) => ctx.redirect(P.agent(ref(ctx)), line),
        formPath: P.agent(ref(ctx), `/${mode}`),
        rerender: async (extra) => {
          const fresh = await load(ctx);
          return fresh === null ? notFoundPage(ctx.reply) : accessPage(ctx, fresh, mode, extra);
        },
        ...shared(d),
      };
      // A cell the form did not show, or a value it does not offer, ends the post as stale first: before any write, before the freshness check (so it is never
      // kept as a trimmed draft across a step-up) and never dropped while the rest is saved (REQ-AUTHZ-044 item 6.7, Kai N-2). Both agent forms (decision #340).
      if (parsed === null) return ctx.result({ kind: "stale", why: "changed" }, answer);
      const cells = parsed;
      let r;
      if (mode === "access") r = await ctx.services.agents.saveGrants(ctx.actor, token as FormToken, ref(ctx), { cells });
      else {
        // A ticked grant is found by what it gives; one that is no longer offered (it expired since the form was shown) ends the action as stale, never dropped,
        // and before the option is looked at: every stale check comes before a refusal (item 6.7, Rex round 5 issue 2).
        const ticked = Object.keys(ctx.form?.withPrefix("ga__") ?? {});
        const giveAgain: GrantCell[] = ticked.flatMap((id) => d.earlierGrants.filter((g) => giveAgainField(g) === `ga__${id}`));
        if (giveAgain.length !== ticked.length) r = { kind: "stale", why: "changed" } as const;
        else {
          // A submission that names no option sets the cells one by one; one that names an option the page does not offer goes as none, and the server refuses it
          // after its own stale checks, changing nothing (REQ-AUTHZ-044 item 6.6).
          const named = ctx.form?.get("access") ?? "choose";
          const access = (ACCESS_OPTIONS as readonly string[]).includes(named) ? (named as AccessOption) : null;
          // Every cell goes along under every option, with the option named: the server reads each value against the cell's starting value, computed from the state
          // the token is bound to, so an untouched cell is no input and a changed one is (REQ-AUTHZ-044 item 6.6, TC-AUTH-054 (i5), (i9g)).
          r = await ctx.services.agents.approve(ctx.actor, token as FormToken, ref(ctx), { access, cells, giveAgain });
          // Two choices for one cell disagree: the approval form again, bound to the entry's current state, with every choice kept (spec row 198, Remy I2).
          if (r.kind === "refused" && r.reason === "conflicting_choices") {
            const fresh = await load(ctx);
            return fresh === null ? notFoundPage(ctx.reply) : accessPage(ctx, fresh, mode, { box: REFUSAL.conflicting_choices({}).text, status: 409 });
          }
        }
      }
      return ctx.result(r, answer);
    });
  }

  for (const kind of ["block", "unblock"] as const) {
    const page = async (ctx: AdminCtx, d: AgentDetail, extra: PageExtra = {}) => {
      const n = agentRef(d.agent);
      const token = d.forms[kind === "block" ? "agent.block" : "agent.unblock"];
      const h1 = kind === "block" ? AGENTS.blockH1(n) : AGENTS.unblockH1(n);
      const back = { href: P.agent(d.agent.ref), label: AGENTS.back(n) };
      if (token === undefined) return ctx.fixed(409, h1, AGENTS.notOffered, back);
      // Both show the address that tells two agents of one name apart: its own description, or its client ID (REQ-PRIN-013, Uma N2). Unblocking also
      // shows the redirect hosts and, at A3 or A4, the warning of REQ-ADM-040 (REQ-ADM-043, Quinn Q4).
      const a = d.agent;
      const hosts =
        kind === "unblock"
          ? html`${factsList([...origin(a), [AGENTS.returnsTo, hostsOf(a.redirectHosts)]])}${levelWarning(a)}`
          : factsList(origin(a));
      // The name the agent chose follows the facts and the warning, as on its page.
      const chosen = chosenBlock(a);
      const body =
        kind === "block"
          ? [AGENTS.blockBody(agentRef(d.agent, true))]
          : [d.returnsTo === "approved" ? AGENTS.unblockApproved(agentRef(d.agent, true)) : AGENTS.unblockNew(agentRef(d.agent, true)), ...(d.returnsTo === "approved" ? accessSummary(d) : [])];
      return ctx.page({
        h1,
        section: SECTION,
        narrow: true,
        ...(extra.status ? { status: extra.status } : {}),
        body: html`${extra.box ? focusBox(extra.box) : ""}${hosts}${chosen}${confirmBody({ consequences: body, form: { action: P.agent(d.agent.ref, `/${kind}`), csrf: ctx.csrf, token, label: kind === "block" ? AGENTS.blockButton : AGENTS.unblockButton, ...(kind === "block" ? { danger: true } : {}) }, cancelHref: back.href, cancelLabel: AGENTS.cancel })}`,
      });
    };
    adminRoute(app, deps, { method: "GET", path: `/admin/agents/:entryRef/${kind}` }, async (ctx) => {
      const d = await load(ctx);
      return d === null ? notFoundPage(ctx.reply) : page(ctx, d);
    });
    adminRoute(app, deps, { method: "POST", path: `/admin/agents/:entryRef/${kind}` }, async (ctx) => {
      const token = ctx.form?.token;
      if (!token) return forbiddenPage(ctx.reply);
      const d = await load(ctx);
      if (d === null) return notFoundPage(ctx.reply);
      const r = kind === "block" ? await ctx.services.agents.block(ctx.actor, token as FormToken, ref(ctx)) : await ctx.services.agents.unblock(ctx.actor, token as FormToken, ref(ctx));
      return ctx.result(r, {
        done: (line) => ctx.redirect(P.agent(ref(ctx)), line),
        formPath: P.agent(ref(ctx), `/${kind}`),
        rerender: async (extra) => {
          const fresh = await load(ctx);
          return fresh === null ? notFoundPage(ctx.reply) : page(ctx, fresh, extra);
        },
        ...shared(d),
      });
    });
  }
}
