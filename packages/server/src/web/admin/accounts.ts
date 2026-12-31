// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The account pages (plan Task 16; REQ-ADM-010 to 016, REQ-PRIN-029 to 032; Uma F1 to F6, wireframes 02, 03, 04, 07). The list and one account, search by name and
// find by reference (both POST: the term and the reference never go in a URL, REQ-ADM-004), the create form and the one-time setup code page, and the roles page.
// An account whose record does not open is named by its reference, and only the narrowing actions are offered (REQ-ADM-013). No email column or section (Uma N6).
import type { FastifyInstance, FastifyReply } from "fastify";
import type { AccountDetail, AccountSummary, FormToken, GroupId, NameClash, PersonHandle, ScopeId, SetupCodeIssued } from "../../admin/api.js";
import { CREATE_FORM_REF } from "../../admin/accounts-create.js";
import { cleanName } from "../../admin/names.js";
import { isLoopbackHostname } from "../../config.js";
import { html, type Html } from "../html.js";
import { notFoundPage, forbiddenPage } from "../layout.js";
import { whenText } from "../time.js";
import { actions, cancelLink, choice, dataTable, errorSummary, factsList, field, focusBox, hidden, link, pager, postForm, reference, setupCode, statusChip, textControl, type Column } from "./components.js";
import { ACCOUNTS, AGENTS, COMMON, NAME_WARNING, PAGER, STALE, WARNING, fieldError } from "./copy.js";
import type { AdminDeps } from "./index.js";
import { P } from "./paths.js";
import { adminRoute, type AdminCtx, type PageExtra } from "./route.js";

const SECTION = "accounts" as const;

/** The name an account is shown by in a sentence or a heading: its name, or its reference when the record does not open (capital-safe at a sentence start). */
export const displayName = (a: AccountSummary): string => (a.readable ? a.name : `Account ${a.handle}`);

const scopeNames = (a: AccountSummary): string => a.stewardOf.map((s) => s.name ?? COMMON.unknown).join(", ");

// ---- The list --------------------------------------------------------------------------------------------------------------------------------------

function nameCell(a: AccountSummary, own: boolean): Html {
  if (!a.readable) return html`<a href="${P.account(a.handle)}"><strong>${ACCOUNTS.unreadableName}</strong></a> ${reference(a.handle)}`;
  return html`<a href="${P.account(a.handle)}">${a.name}</a>${own ? html` <span class="muted">${COMMON.you}</span>` : ""}`;
}

function rolesCell(a: AccountSummary): Html {
  const base = a.admin ? ACCOUNTS.roleAdmin : ACCOUNTS.roleMember;
  return a.stewardOf.length > 0 ? html`${base}<br>${ACCOUNTS.steward(scopeNames(a))}` : html`${base}`;
}

function statusCell(a: AccountSummary): Html {
  if (!a.readable) return statusChip("attn", COMMON.unknown);
  const chip = a.status === "disabled" ? statusChip("off", ACCOUNTS.statusOff) : a.awaitingSetup ? statusChip("attn", ACCOUNTS.statusWaiting) : statusChip("default", ACCOUNTS.statusActive);
  return html`${chip}${a.passwordDisabled ? html`<br>${ACCOUNTS.passwordOff}` : ""}${a.failures !== undefined ? html`<br>${ACCOUNTS.failures(a.failures)}` : ""}`;
}

function factorsText(a: Extract<AccountSummary, { readable: true }>): string[] {
  const out: string[] = [];
  if (a.factors.totp > 0) out.push(a.totpDisabled ? ACCOUNTS.factorAppOff : ACCOUNTS.factorApp);
  if (a.factors.passkey > 0) out.push(ACCOUNTS.passkeys(a.factors.passkey));
  return out;
}

function factorsCell(a: AccountSummary): Html {
  if (!a.readable) return html`${COMMON.unknown}`;
  const parts = factorsText(a);
  const base = parts.length === 0 ? ACCOUNTS.factorNone : parts.join(", ");
  return html`${base}${a.holdUntil ? html`<br>${ACCOUNTS.holdFrom(whenText(new Date(a.holdUntil)))}` : ""}`;
}

export function accountTable(rows: readonly AccountSummary[], caption: string, ownHandle: string): Html {
  const cols: Column<AccountSummary>[] = [
    { header: ACCOUNTS.cols.name, rowHeader: true, cell: (a) => nameCell(a, a.handle === ownHandle) },
    { header: ACCOUNTS.cols.roles, cell: rolesCell },
    { header: ACCOUNTS.cols.status, cell: statusCell },
    { header: ACCOUNTS.cols.factors, cell: factorsCell },
  ];
  return dataTable({ caption, columns: cols, rows });
}

function searchForms(ctx: AdminCtx, term = ""): Html {
  return html`<div class="filters">${postForm({
    action: `${P.accounts}/search`,
    csrf: ctx.csrf,
    inline: true,
    children: html`${field({ id: "term", label: ACCOUNTS.searchLabel, control: textControl("term", term, html` autocomplete="off"`) })}<button type="submit" class="secondary">${ACCOUNTS.searchButton}</button>`,
  })}${postForm({
    action: `${P.accounts}/find`,
    csrf: ctx.csrf,
    inline: true,
    children: html`${field({ id: "reference", label: ACCOUNTS.findLabel, help: ACCOUNTS.findHelp, control: textControl("reference", "", html` autocomplete="off"`) })}<button type="submit" class="secondary">${ACCOUNTS.findButton}</button>`,
  })}</div>`;
}

const pageNumber = (q: unknown): number => {
  const n = typeof q === "string" ? Number.parseInt(q, 10) : 1;
  return Number.isFinite(n) && n >= 1 ? n : 1;
};

// ---- The one-time setup code page -------------------------------------------------------------------------------------------------------------------

/** The warning of #155: an address of this computer only is no address to send a colleague to. */
function localOnly(ctx: AdminCtx): Html {
  const url = ctx.deps.cfg.publicBaseUrl;
  return isLoopbackHostname(url.hostname) ? html`<div class="warning"><strong>${AGENTS.warningLead}</strong> ${ACCOUNTS.localOnly(url.origin)}</div>` : html``;
}

/** The response to the POST that made the code: shown once, never through a redirect, no done line (REQ-ADM-014; REQ-CRYPT-111 item 6 headers come from `sendHtml`). */
export function setupCodePage(ctx: AdminCtx, name: string, issued: SetupCodeIssued, again: boolean): Promise<FastifyReply> {
  const address = new URL("/setup-account", ctx.deps.cfg.publicBaseUrl).toString();
  return ctx.page({
    showsOnce: true,
    h1: again ? ACCOUNTS.newCodeH1(name) : ACCOUNTS.codeH1(name),
    section: SECTION,
    narrow: true,
    body: html`${again ? html`<p>${ACCOUNTS.earlierStopped}</p>` : ""}${localOnly(ctx)}${setupCode(issued.code)}<p>${ACCOUNTS.giveCode(name)}</p><p>${ACCOUNTS.worksOnce(whenText(new Date(issued.expires)))}</p><p>${ACCOUNTS.goesTo(name, address)}</p><p>${ACCOUNTS.onlyOnce}</p><p class="muted">${ACCOUNTS.print}</p>${actions(link(P.account(issued.handle), ACCOUNTS.handedOver))}`,
  });
}

// ---- Create --------------------------------------------------------------------------------------------------------------------------------------

/** The step before a name that is taken or a sign-in name (REQ-PRIN-026 item 5): the same entries in hidden fields, with the new single-use token. */
function nameWarningPage(ctx: AdminCtx, confirm: { clash: NameClash; token: FormToken; draftKey: string }, o: { formPath: string; person: string; carried: Html }) {
  const w = NAME_WARNING;
  const shown = ctx.form?.get("display_name") ?? "";
  return ctx.page({
    h1: w.h1(cleanName(shown), o.person),
    section: SECTION,
    narrow: true,
    body: html`<div class="warning"><strong>${w.lead}</strong> ${w.text}<ul>${w.reasons(confirm.clash, o.person).map((r) => html`<li>${r}</li>`)}</ul></div>${postForm({ action: o.formPath, csrf: ctx.csrf, token: confirm.token, children: html`${o.carried}${hidden("display_name", shown)}${actions(html`<button type="submit">${w.save}</button>`, cancelLink(`${o.formPath}?draft=${confirm.draftKey}`, w.back))}` })}`,
  });
}

async function createPage(ctx: AdminCtx, extra: PageExtra = {}) {
  if (extra.confirm?.warning === "display_name_shared") {
    const name = ctx.form?.get("name") ?? "";
    const ticked = Object.keys(ctx.form?.withPrefix("g__") ?? {});
    return nameWarningPage(ctx, extra.confirm, { formPath: P.accountNew, person: name.trim(), carried: html`${hidden("name", name)}${ticked.map((id) => hidden(`g__${id}`, "1"))}` });
  }
  const [list, groups] = await Promise.all([ctx.services.accounts.list(ctx.actor, { page: 1 }), ctx.services.groups.list(ctx.actor)]);
  const token = list.forms["account.create"];
  const drafted = await ctx.draft({ kind: "account.create", objectRef: CREATE_FORM_REF, token, subject: ACCOUNTS.createH1 });
  const kept = extra.kept ?? drafted.kept;
  const line = extra.line ?? drafted.line;
  const box = extra.box ?? drafted.box;
  // The groups ticked in the post, or kept across a step-up (Quinn Q1).
  const posted = ctx.form?.withPrefix("g__") ?? Object.fromEntries((kept?.groups ?? []).map((g) => [g, "1"]));
  const nameValue = ctx.form?.get("name") ?? kept?.name ?? "";
  const nameError = extra.errors?.name ? fieldError(extra.errors.name, "account") : undefined;
  const displayValue = ctx.form?.get("display_name") ?? kept?.display_name ?? "";
  const displayError = extra.errors?.display_name ? fieldError(extra.errors.display_name, "display") : undefined;
  // A ticked group that was removed since, during a step-up too: said, and the others stay ticked (#186).
  const gone = extra.errors?.group_name ?? (Object.keys(posted).some((id) => !groups.groups.some((g) => g.id === id)) ? "group_gone" : undefined);
  const groupError = gone ? fieldError(gone, "account") : undefined;
  const errors = [...(nameError ? [{ id: "name", text: nameError }] : []), ...(displayError ? [{ id: "display_name", text: displayError }] : []), ...(groupError ? [{ id: "groups", text: groupError }] : [])];
  const groupChoices = groups.groups.map((g) =>
    choice({ id: `g-${g.id}`, type: "checkbox", name: `g__${g.id}`, value: "1", label: ACCOUNTS.groupChoice(g.name ?? COMMON.unknown, g.shortRef, g.members), checked: posted[g.id] !== undefined }),
  );
  return ctx.page({
    h1: ACCOUNTS.createH1,
    section: SECTION,
    narrow: true,
    line,
    ...(extra.status ? { status: extra.status } : {}),
    body: html`${box ? focusBox(box === STALE.used ? html`${STALE.created.before}<a href="${P.accounts}">${STALE.created.link}</a>${STALE.created.after}` : box) : ""}${localOnly(ctx)}${errors.length > 0 ? errorSummary(errors) : ""}${postForm({
      action: `${P.accountNew}`,
      csrf: ctx.csrf,
      ...(token ? { token } : {}),
      children: html`${field({ id: "name", label: ACCOUNTS.nameLabel, help: ACCOUNTS.nameHelp, ...(nameError ? { error: nameError } : {}), control: textControl("name", nameValue, html` autocomplete="off" autocapitalize="none" spellcheck="false"`) })}${field({ id: "display_name", label: ACCOUNTS.displayLabel, help: ACCOUNTS.displayCreateHelp, ...(displayError ? { error: displayError } : {}), control: textControl("display_name", displayValue, html` autocomplete="off" spellcheck="false"`) })}<fieldset id="groups"${groupError ? html` class="invalid focus-target" tabindex="-1" aria-describedby="groups-error"` : ""}><legend>${ACCOUNTS.groupsLegend}</legend>${groupError ? html`<p class="field-error" id="groups-error"><span>${COMMON.errorLead}</span> ${groupError}</p>` : ""}${groupChoices.length === 0 ? html`<p class="muted">${ACCOUNTS.noGroupsYet}</p>` : groupChoices}</fieldset><p class="muted">${ACCOUNTS.startsAsMember}</p>${actions(html`<button type="submit">${ACCOUNTS.createButton}</button>`, cancelLink(P.accounts, COMMON.cancel))}`,
    })}`,
  });
}

// ---- One account ---------------------------------------------------------------------------------------------------------------------------------

const offered = (d: AccountDetail, kind: keyof AccountDetail["forms"]): boolean => d.forms[kind] !== undefined;
const btn = (href: string, label: string, danger = false): Html => html`<a class="button${danger ? " danger" : " secondary"}" href="${href}">${label}</a>`;

function detailBody(ctx: AdminCtx, d: AccountDetail): Html {
  const a = d.account;
  if (!a.readable) return unreadableBody(ctx, d, a);
  const name = a.name;
  const adminTarget = a.admin && !d.own ? html`<p class="muted">${ACCOUNTS.adminTarget(name)}</p>` : "";
  const waiting = a.awaitingSetup;

  // The off state comes first: an account turned off while waiting for setup is shown as off, with Turn back on (Quinn Q3).
  const account = a.status === "disabled"
    ? html`<p>${ACCOUNTS.offText(name)}</p>${actions(offered(d, "account.enable") ? btn(P.account(a.handle, "/turn-on"), ACCOUNTS.turnOn) : "")}`
    : waiting
    ? html`<p>${d.setup?.code === "live" ? ACCOUNTS.setupLive(name, whenText(new Date(d.setup.expires))) : ACCOUNTS.setupNone(name)}</p>${actions(
        offered(d, "account.setup_code") ? btn(P.account(a.handle, "/setup-code"), ACCOUNTS.newCode) : "",
        offered(d, "account.setup_code_cancel") ? postForm({ action: P.account(a.handle, "/setup-code/cancel"), csrf: ctx.csrf, token: d.forms["account.setup_code_cancel"] as string, inline: true, children: html`<button type="submit" class="secondary">${ACCOUNTS.cancelCode}</button>` }) : "",
        offered(d, "account.disable") ? btn(P.account(a.handle, "/turn-off"), ACCOUNTS.turnOff, true) : "",
      )}`
    : html`<p>${ACCOUNTS.activeText}</p>${offered(d, "account.disable") ? html`${adminTarget}${actions(btn(P.account(a.handle, "/turn-off"), ACCOUNTS.turnOff, true))}` : d.own ? html`<p class="muted">${ACCOUNTS.ownOff}</p>` : d.lastAdmin ? html`<p class="muted">${ACCOUNTS.lastAdminOff(name)}</p>` : ""}`;

  const roles = waiting
    ? html`<p>${ACCOUNTS.rolesValue(false)}. ${ACCOUNTS.rolesAfterSetup(name)}</p>`
    : html`<p>${ACCOUNTS.rolesValue(a.admin)}.${a.stewardOf.length > 0 ? html` ${ACCOUNTS.stewardOfLabel}: ${scopeNames(a)}.` : ""}</p>${offered(d, "account.roles") ? actions(btn(P.account(a.handle, "/roles"), ACCOUNTS.changeRoles)) : ""}`;

  const groups = d.groups.length === 0 ? html`<p>${ACCOUNTS.noGroups}</p>` : html`<ul class="stack">${d.groups.map((g) => html`<li>${link(P.group(g.id), ACCOUNTS.groupRef(g.name ?? COMMON.unknown, g.shortRef))}</li>`)}</ul>`;

  const factors = factorsText(a);
  const signin = waiting
    ? html`<p>${ACCOUNTS.signinWaiting(name)}</p>`
    : html`<p>${ACCOUNTS.passwordLabel}: ${a.passwordDisabled ? ACCOUNTS.passwordOffLong : `${ACCOUNTS.passwordNormal}.`}${a.failures !== undefined ? html` ${ACCOUNTS.failuresLine(a.failures)}` : ""}</p>${
        a.passwordDisabled ? (offered(d, "account.password_reenable") ? actions(btn(P.account(a.handle, "/reenable"), ACCOUNTS.reenable)) : d.own ? html`<p class="muted">${ACCOUNTS.ownPasswordOff}</p>` : "") : ""
      }<p>${ACCOUNTS.factorsLabel}: ${factors.length === 0 ? ACCOUNTS.factorNone : factors.join(" and ")}.${a.holdUntil ? html` ${ACCOUNTS.holdLine(whenText(new Date(a.holdUntil)))}` : ""}${d.own ? html` ${link("/account/factors", ACCOUNTS.manageOwnFactors)}` : ""}</p>${
        d.own
          ? html`<p class="muted">${ACCOUNTS.ownReset}${d.operatorCommand ? ` ${ACCOUNTS.ownResetCommand}` : ""}</p>`
          : html`${actions(offered(d, "account.reset") ? btn(P.account(a.handle, "/reset"), ACCOUNTS.reset) : "", offered(d, "account.sessions_revoke") ? btn(P.account(a.handle, "/signout"), ACCOUNTS.signOutEverywhere) : "")}${adminTarget}`
      }`;

  return html`${factsList([[ACCOUNTS.reference, reference(a.handle)]])}<section class="block"><h2>${ACCOUNTS.accountSection}</h2>${account}</section><section class="block"><h2>${ACCOUNTS.displaySection}</h2><p>${a.displayName === undefined ? ACCOUNTS.displayNone : html`<bdi>${a.displayName}</bdi>`}</p>${offered(d, "account.display_name") ? actions(btn(P.account(a.handle, "/display-name"), a.displayName === undefined ? ACCOUNTS.displayAdd : ACCOUNTS.displayChange)) : ""}</section><section class="block"><h2>${ACCOUNTS.rolesSection}</h2>${roles}</section><section class="block"><h2>${ACCOUNTS.groupsSection}</h2>${groups}<p class="muted">${ACCOUNTS.groupsHelp}</p></section><section class="block"><h2>${ACCOUNTS.signinSection}</h2>${signin}</section><section class="block"><h2>${ACCOUNTS.activitySection}</h2><p>${link(`${P.audit}?handle=${encodeURIComponent(a.handle)}`, ACCOUNTS.activityLink)}</p></section>`;
}

function unreadableBody(ctx: AdminCtx, d: AccountDetail, a: Extract<AccountSummary, { readable: false }>): Html {
  const adminLine = a.admin ? html`<p class="muted">${ACCOUNTS.adminTarget(displayName(a))}</p>` : "";
  const roleActions = [
    a.admin && offered(d, "account.roles") ? btn(P.account(a.handle, "/roles"), ACCOUNTS.removeAdmin) : "",
    ...(offered(d, "account.roles") ? a.stewardOf.map((s) => btn(P.account(a.handle, "/roles"), ACCOUNTS.removeStewardRole(s.name ?? COMMON.unknown))) : []),
  ];
  return html`<p>${ACCOUNTS.unreadableBody}</p>${factsList([[ACCOUNTS.reference, reference(a.handle)], [ACCOUNTS.rolesSection, `${a.admin ? ACCOUNTS.roleAdmin : ACCOUNTS.roleMember}${a.stewardOf.length > 0 ? `, ${ACCOUNTS.steward(scopeNames(a)).toLowerCase()}` : ""}`]])}${actions(...roleActions)}${
    d.groups.length > 0 ? html`<h2>${ACCOUNTS.groupsSection}</h2><ul class="stack">${d.groups.map((g) => html`<li>${link(P.group(g.id), ACCOUNTS.groupRef(g.name ?? COMMON.unknown, g.shortRef))} ${btn(P.group(g.id), ACCOUNTS.removeFromGroup(g.name ?? COMMON.unknown))}</li>`)}</ul>` : ""
  }${actions(offered(d, "account.sessions_revoke") ? btn(P.account(a.handle, "/signout"), ACCOUNTS.signOutEverywhere) : "", offered(d, "account.disable") ? btn(P.account(a.handle, "/turn-off"), ACCOUNTS.turnOff, true) : "")}${adminLine}<p class="muted">${ACCOUNTS.unreadableNot}</p>`;
}

// ---- The name shown to colleagues (REQ-PRIN-026) ---------------------------------------------------------------------------------------------------

async function displayNamePage(ctx: AdminCtx, d: AccountDetail, extra: PageExtra = {}) {
  const a = d.account;
  const name = displayName(a);
  const back = P.account(a.handle);
  const formPath = P.account(a.handle, "/display-name");
  const token = d.forms["account.display_name"];
  if (extra.confirm?.warning === "display_name_shared") return nameWarningPage(ctx, extra.confirm, { formPath, person: name, carried: html`` });
  if (!a.readable || token === undefined) return ctx.fixed(409, ACCOUNTS.displayH1(name), ACCOUNTS.notOffered, { href: back, label: ACCOUNTS.backTo(name) });
  const drafted = await ctx.draft({ kind: "account.display_name", objectRef: a.handle, token, subject: ACCOUNTS.displayH1(name) });
  const kept = extra.kept ?? drafted.kept;
  const box = extra.box ?? drafted.box;
  const errorKey = extra.errors?.display_name;
  const error = errorKey === "name_empty" && a.displayName !== undefined ? ACCOUNTS.displayEmpty : errorKey ? fieldError(errorKey, "display") : undefined;
  return ctx.page({
    h1: ACCOUNTS.displayH1(name),
    section: SECTION,
    narrow: true,
    line: extra.line ?? drafted.line,
    ...(extra.status ? { status: extra.status } : {}),
    body: html`${box ? focusBox(box) : ""}${error ? errorSummary([{ id: "display_name", text: error }]) : ""}<p>${ACCOUNTS.displayEverywhere(name)}</p>${postForm({
      action: formPath,
      csrf: ctx.csrf,
      token,
      children: html`${field({ id: "display_name", label: ACCOUNTS.displaySection, help: ACCOUNTS.displayHelp, ...(error ? { error } : {}), control: textControl("display_name", ctx.form?.get("display_name") ?? kept?.display_name ?? a.displayName ?? "", html` autocomplete="off" spellcheck="false"`) })}${actions(html`<button type="submit">${ACCOUNTS.displaySave}</button>`, cancelLink(back, COMMON.cancel))}`,
    })}${a.displayName === undefined ? "" : html`<h2>${ACCOUNTS.displayRemove}</h2><p>${ACCOUNTS.displayRemoveHelp}</p>${postForm({ action: `${formPath}/remove`, csrf: ctx.csrf, token, children: html`<button type="submit" class="secondary">${ACCOUNTS.displayRemove}</button>` })}`}`,
  });
}

// ---- Roles (F6, wireframe 07) ----------------------------------------------------------------------------------------------------------------------

async function rolesPage(ctx: AdminCtx, d: AccountDetail, extra: PageExtra = {}) {
  const a = d.account;
  const name = displayName(a);
  const back = P.account(a.handle);
  if (a.readable && a.awaitingSetup) return ctx.fixed(409, ACCOUNTS.rolesH1(name), ACCOUNTS.rolesAfterSetup(name), { href: back, label: ACCOUNTS.backTo(name) });
  const token = extra.confirm?.token ?? d.forms["account.roles"];
  if (token === undefined) return ctx.fixed(409, ACCOUNTS.rolesH1(name), ACCOUNTS.rolesNotOffered, { href: back, label: ACCOUNTS.backTo(name) });

  const scopes = await ctx.services.scopes.list(ctx.actor);
  const groupScopes = scopes.scopes.filter((s) => s.scope.kind === "group");
  const heldIds = new Set(a.stewardOf.map((s) => s.id));
  // The boxes as posted, or as a step-up kept them (Quinn Q1), else as stored.
  const drafted = extra.line === undefined && ctx.form === null && !extra.confirm ? await ctx.draft({ kind: "account.roles", objectRef: a.handle, token, subject: ACCOUNTS.rolesWarningFor(name) }) : {};
  const box = extra.box ?? drafted.box;
  const kept = drafted.kept?.admin !== undefined ? drafted.kept : undefined;
  const posted = ctx.form !== null || kept !== undefined;
  const postedAdmin = ctx.form ? ctx.form.get("admin") !== undefined : kept?.admin === true;
  const postedStewards = new Set(ctx.form ? Object.keys(ctx.form.withPrefix("s__")) : (kept?.stewardOf ?? []));
  const isAdmin = posted ? postedAdmin : a.admin;
  const isSteward = (id: string): boolean => (posted ? postedStewards.has(id) : heldIds.has(id as ScopeId));
  const noFactor = a.readable && a.factors.totp + a.factors.passkey === 0;
  const readable = a.readable;

  // The warning step: the same choices carried in hidden fields, with the new single-use token (REQ-PRIN-031 item 4).
  if (extra.confirm?.warning === "no_admin_factor") {
    const w = WARNING.no_admin_factor(name);
    const carried = html`${isAdmin ? hidden("admin", "1") : ""}${[...postedStewards].map((id) => hidden(`s__${id}`, "1"))}`;
    return ctx.page({
      h1: w.h1,
      section: SECTION,
      narrow: true,
      body: html`<div class="warning"><strong>${w.lead}</strong> ${w.text}</div>${postForm({ action: P.account(a.handle, "/roles"), csrf: ctx.csrf, token: extra.confirm.token, children: html`${carried}${actions(html`<button type="submit">${w.save}</button>`, cancelLink(P.account(a.handle, "/roles"), w.back))}` })}`,
    });
  }

  const adminChoice = !readable && !a.admin
    ? ""
    : choice({
        id: "admin",
        type: "checkbox",
        name: "admin",
        value: "1",
        label: ACCOUNTS.adminLabel,
        help: d.lastAdmin && a.admin ? ACCOUNTS.lastAdminReason(name) : noFactor ? `${ACCOUNTS.adminHelp(name)} ${ACCOUNTS.noFactorHelper(name)}` : ACCOUNTS.adminHelp(name),
        checked: isAdmin,
        disabled: d.lastAdmin && a.admin,
      });
  // Only scopes the person is a member of, or already steward of (an inactive role stays so it can be removed); the server refuses the rest (#97).
  const memberGroups = new Set(d.groups.map((g) => g.id));
  const visibleScopes = groupScopes.filter((s) => heldIds.has(s.scope.id) || (readable && s.groups.some((g) => memberGroups.has(g.id))));
  const stewardChoices = visibleScopes.map((s) => {
    const inactive = s.stewards.find((st) => st.account.handle === a.handle)?.inactive;
    return choice({
      id: `s-${s.scope.id}`,
      type: "checkbox",
      name: `s__${s.scope.id}`,
      value: "1",
      label: s.scope.name ?? COMMON.unknown,
      ...(inactive ? { help: ACCOUNTS.stewardInactive2(name, s.scope.name ?? COMMON.unknown) } : {}),
      checked: isSteward(s.scope.id),
    });
  });
  // Why there is no box: the org has no group scope, or (a record that opens) the person reads none of them. An unreadable record says nothing more than its note.
  const stewardEmpty = groupScopes.length === 0 ? html`<p class="muted">${ACCOUNTS.stewardNoScopes}</p>` : readable ? html`<p class="muted">${ACCOUNTS.stewardNotMember(name)}</p>` : "";
  return ctx.page({
    h1: ACCOUNTS.rolesH1(name),
    section: SECTION,
    narrow: true,
    line: extra.line ?? drafted.line,
    ...(extra.status ? { status: extra.status } : {}),
    body: html`${box ? focusBox(box) : ""}${!readable ? html`<p>${ACCOUNTS.unreadableRolesOnly}</p>` : ""}${postForm({
      action: P.account(a.handle, "/roles"),
      csrf: ctx.csrf,
      token,
      children: html`${adminChoice}<fieldset><legend>${ACCOUNTS.stewardLegend}</legend><p class="muted">${ACCOUNTS.orgSteward}</p>${stewardChoices.length === 0 ? stewardEmpty : stewardChoices}</fieldset>${actions(html`<button type="submit">${ACCOUNTS.saveRoles}</button>`, cancelLink(back, COMMON.cancel))}`,
    })}`,
  });
}

// ---- Registration ----------------------------------------------------------------------------------------------------------------------------------

export function registerAccounts(app: FastifyInstance, deps: AdminDeps): void {
  const own = (ctx: AdminCtx): string => ctx.actor.handle;

  adminRoute(app, deps, { method: "GET", path: "/admin/accounts" }, async (ctx) => {
    const list = await ctx.services.accounts.list(ctx.actor, { page: pageNumber(ctx.query["page"]) });
    const onlyYou = list.accounts.length === 1 && list.accounts[0]?.handle === own(ctx);
    const base = P.accounts;
    return ctx.page({
      h1: ACCOUNTS.h1,
      section: SECTION,
      body: html`<p class="muted">${ACCOUNTS.intro}</p><p>${btn(P.accountNew, ACCOUNTS.create)}</p>${searchForms(ctx)}${onlyYou ? html`<p class="notice">${ACCOUNTS.onlyOne}</p>` : ""}${accountTable(list.accounts, ACCOUNTS.captionList, own(ctx))}${pager({
        ...(list.page > 1 ? { prev: `${base}?page=${list.page - 1}` } : {}),
        ...(list.page < list.pages ? { next: `${base}?page=${list.page + 1}` } : {}),
        position: PAGER.page(list.page, list.pages),
        end: PAGER.last,
      })}`,
    });
  });

  adminRoute(app, deps, { method: "POST", path: "/admin/accounts/search", form: { fields: ["term"] } }, async (ctx) => {
    const term = (ctx.form?.get("term") ?? "").trim();
    if (term === "") return ctx.redirect(P.accounts);
    const r = await ctx.services.accounts.search(ctx.actor, term);
    const clear = html`<p>${link(P.accounts, ACCOUNTS.clearSearch)}</p>`;
    return ctx.page({
      h1: ACCOUNTS.h1,
      section: SECTION,
      body: html`${searchForms(ctx, term)}${
        r.matches.length === 0
          ? html`<p class="notice">${ACCOUNTS.noMatch(term)}</p>${clear}`
          : html`${accountTable(r.matches, ACCOUNTS.resultsCaption(term, r.matches.length), own(ctx))}${r.more ? html`<p class="notice">${ACCOUNTS.firstMatches}</p>` : ""}${clear}`
      }`,
    });
  });

  adminRoute(app, deps, { method: "POST", path: "/admin/accounts/find", form: { fields: ["reference"] } }, async (ctx) => {
    const handle = await ctx.services.accounts.byHandle(ctx.actor, ctx.form?.get("reference") ?? "");
    if (handle !== null) return ctx.redirect(P.account(handle));
    return ctx.page({ h1: ACCOUNTS.h1, section: SECTION, body: html`${searchForms(ctx)}<p class="notice" role="status">${ACCOUNTS.findNone}</p>` });
  });

  adminRoute(app, deps, { method: "GET", path: "/admin/accounts/new" }, (ctx) => createPage(ctx));

  adminRoute(app, deps, { method: "POST", path: "/admin/accounts/new", form: { fields: ["name", "display_name"], prefixes: ["g__"] } }, async (ctx) => {
    const token = ctx.form?.token;
    if (!token) return forbiddenPage(ctx.reply);
    const name = ctx.form?.get("name") ?? "";
    // Only a field left empty is no name: one of spaces or invisible characters is an error, never quietly dropped (REQ-PRIN-026 item 5).
    const shown = ctx.form?.get("display_name") ?? "";
    const groups = Object.keys(ctx.form?.withPrefix("g__") ?? {}) as GroupId[];
    const r = await ctx.services.accounts.create(ctx.actor, token as FormToken, { name, ...(shown !== "" ? { displayName: shown } : {}), groups });
    return ctx.result(r, {
      done: (_line, issued) => (issued ? setupCodePage(ctx, name, issued, false) : ctx.redirect(P.accounts)),
      formPath: P.accountNew,
      rerender: (extra) => createPage(ctx, extra),
      subject: ACCOUNTS.createH1,
      back: { href: P.accounts, label: ACCOUNTS.h1 },
    });
  });

  adminRoute(app, deps, { method: "GET", path: "/admin/accounts/:handle" }, async (ctx) => {
    const d = await ctx.services.accounts.detail(ctx.actor, ctx.params["handle"] as PersonHandle);
    if (d === null) return notFoundPage(ctx.reply);
    return ctx.page({ h1: d.account.readable ? d.account.name : ACCOUNTS.unreadableH1, section: SECTION, body: detailBody(ctx, d) });
  });

  adminRoute(app, deps, { method: "GET", path: "/admin/accounts/:handle/display-name" }, async (ctx) => {
    const d = await ctx.services.accounts.detail(ctx.actor, ctx.params["handle"] as PersonHandle);
    return d === null ? notFoundPage(ctx.reply) : displayNamePage(ctx, d);
  });

  for (const remove of [false, true]) {
    adminRoute(app, deps, { method: "POST", path: `/admin/accounts/:handle/display-name${remove ? "/remove" : ""}`, form: { fields: remove ? [] : ["display_name"] } }, async (ctx) => {
      const handle = ctx.params["handle"] as PersonHandle;
      const token = ctx.form?.token as FormToken | undefined;
      if (!token) return forbiddenPage(ctx.reply);
      const d = await ctx.services.accounts.detail(ctx.actor, handle);
      if (d === null) return notFoundPage(ctx.reply);
      const name = displayName(d.account);
      const r = remove
        ? await ctx.services.accounts.removeDisplayName(ctx.actor, token, handle)
        : await ctx.services.accounts.setDisplayName(ctx.actor, token, handle, { name: ctx.form?.get("display_name") ?? "" });
      return ctx.result(r, {
        done: (line) => ctx.redirect(P.account(handle), line),
        formPath: P.account(handle, "/display-name"),
        rerender: async (extra) => {
          const now = await ctx.services.accounts.detail(ctx.actor, handle);
          return now === null ? notFoundPage(ctx.reply) : displayNamePage(ctx, now, extra);
        },
        names: { name },
        subject: ACCOUNTS.displayH1(name),
        back: { href: P.account(handle), label: ACCOUNTS.backTo(name) },
      });
    });
  }

  adminRoute(app, deps, { method: "GET", path: "/admin/accounts/:handle/roles" }, async (ctx) => {
    const d = await ctx.services.accounts.detail(ctx.actor, ctx.params["handle"] as PersonHandle);
    if (d === null) return notFoundPage(ctx.reply);
    return rolesPage(ctx, d);
  });

  adminRoute(app, deps, { method: "POST", path: "/admin/accounts/:handle/roles", form: { fields: ["admin"], prefixes: ["s__"] } }, async (ctx) => {
    const handle = ctx.params["handle"] as PersonHandle;
    const token = ctx.form?.token;
    if (!token) return forbiddenPage(ctx.reply);
    const d = await ctx.services.accounts.detail(ctx.actor, handle);
    if (d === null) return notFoundPage(ctx.reply);
    const name = displayName(d.account);
    const stewardOf = Object.keys(ctx.form?.withPrefix("s__") ?? {}) as ScopeId[];
    const r = await ctx.services.accounts.saveRoles(ctx.actor, token as FormToken, handle, { admin: ctx.form?.get("admin") !== undefined, stewardOf });
    return ctx.result(r, {
      done: (line) => ctx.redirect(P.account(handle), line),
      formPath: P.account(handle, "/roles"),
      rerender: async (extra) => {
        const fresh = await ctx.services.accounts.detail(ctx.actor, handle);
        return fresh === null ? notFoundPage(ctx.reply) : rolesPage(ctx, fresh, extra);
      },
      names: { name },
      subject: ACCOUNTS.rolesWarningFor(name),
      back: { href: P.account(handle), label: ACCOUNTS.backTo(name) },
    });
  });
}
