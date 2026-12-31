// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The group pages (plan Task 17; REQ-ADM-020 to 022, REQ-PRIN-033; Uma F7, wireframes 08, 09). A group is a list of people and gives no access by itself. Every name
// is shown with its short reference and member count (REQ-ADM-021); a name that does not open is shown as unknown, never left out. Removing a person acts at once and
// needs no freshness; adding people, renaming and deleting do. The person search is a POST: the term never goes in a URL (REQ-ADM-004).
import type { FastifyInstance } from "fastify";
import type { AccountSummary, AccountRef, FormToken, GroupDetail, GroupId, KeptInput, PersonHandle } from "../../admin/api.js";
import { NEW_GROUP_REF } from "../../admin/groups.js";
import { html, type Html } from "../html.js";
import { forbiddenPage, notFoundPage } from "../layout.js";
import { reference, actions, cancelLink, choice, confirmBody, dataTable, errorSummary, field, focusBox, link, postForm, textControl, type Column } from "./components.js";
import { ACCOUNTS, COMMON, GROUPS, fieldError } from "./copy.js";
import type { AdminDeps } from "./index.js";
import { P } from "./paths.js";
import { adminRoute, type AdminCtx, type PageExtra, type ResultHandlers } from "./route.js";

const SECTION = "groups" as const;

type Drafted = Awaited<ReturnType<AdminCtx["draft"]>>;
const NONE: Drafted = {};

export const groupName = (name: string | null): string => name ?? GROUPS.unknownName;

const scopeList = (scopes: readonly { id: string; name: string | null }[]): string => scopes.map((s) => s.name ?? COMMON.unknown).join(", ");
const personName = (a: AccountRef): Html => (a.unreadable ? html`<strong>${ACCOUNTS.unreadableName}</strong> ${reference(a.handle)}` : html`${a.name}`);
const btn = (href: string, label: string): Html => html`<a class="button secondary" href="${href}">${label}</a>`;

// ---- The list ------------------------------------------------------------------------------------------------------------------------------------

function nameCell(g: { id: GroupId; name: string | null; shortRef: string; sameName: boolean }): Html {
  return html`${link(P.group(g.id), groupName(g.name))}${g.sameName ? html`<br><span class="muted">${GROUPS.sameName(g.shortRef)}</span>` : ""}`;
}

// ---- One group -----------------------------------------------------------------------------------------------------------------------------------

interface GroupExtra extends PageExtra {
  /** The result of the person search, shown in the add-people section. */
  search?: { term: string; found: AccountSummary[] };
}

/** The people the term finds who can be added: readable accounts that are not in the group yet. */
async function findPeople(ctx: AdminCtx, d: GroupDetail, term: string): Promise<NonNullable<GroupExtra["search"]>> {
  const r = await ctx.services.accounts.search(ctx.actor, term);
  const inGroup = new Set<string>(d.members.map((m) => m.handle));
  return { term, found: r.matches.filter((a) => a.readable && !inGroup.has(a.handle)) };
}

function groupBody(ctx: AdminCtx, d: GroupDetail, extra: GroupExtra, kept?: KeptInput): Html {
  const g = d.group;
  const name = groupName(g.name);
  const used = d.mappedTo.length > 0;
  const memberCols: Column<AccountRef>[] = [
    { header: GROUPS.personCols.name, rowHeader: true, cell: (m) => link(P.account(m.handle), personName(m)) },
    {
      header: GROUPS.personCols.action,
      cell: (m) => {
        const t = d.removeForms[m.handle];
        return t === undefined
          ? ""
          : postForm({
              action: P.group(g.id, "/members/remove"),
              csrf: ctx.csrf,
              token: t,
              inline: true,
              children: html`<input type="hidden" name="handle" value="${m.handle}"><button type="submit" class="secondary" aria-label="${GROUPS.removeLabel(m.unreadable ? ACCOUNTS.unreadableName : m.name, name)}">${GROUPS.remove}</button>`,
            });
      },
    },
  ];
  const found = extra.search?.found ?? [];
  const add = d.forms["group.member_add"];
  const ticked = new Set(kept?.members ?? []);
  const peopleError = extra.errors?.people ? fieldError(extra.errors.people) : undefined;
  const addSection = html`<section class="block"><h2>${GROUPS.addH}</h2>${postForm({
    action: P.group(g.id, "/search"),
    csrf: ctx.csrf,
    inline: true,
    children: html`${field({ id: "term", label: GROUPS.searchLabel, control: textControl("term", extra.search?.term ?? "", html` autocomplete="off"`) })}<button type="submit" class="secondary">${GROUPS.searchButton}</button>`,
  })}${
    extra.search === undefined
      ? ""
      : found.length === 0
        ? html`<p class="notice">${GROUPS.noResults(extra.search.term)}</p>`
        : postForm({
            action: P.group(g.id, "/members"),
            csrf: ctx.csrf,
            ...(add !== undefined ? { token: add } : {}),
            children: html`<input type="hidden" name="term" value="${extra.search.term}"><fieldset id="people"${peopleError ? html` class="invalid focus-target" tabindex="-1" aria-describedby="people-error"` : ""}><legend>${GROUPS.membersLabel}</legend>${
              peopleError ? html`<p class="field-error" id="people-error"><span>${COMMON.errorLead}</span> ${peopleError}</p>` : ""
            }${found.map((a) => (a.readable ? choice({ id: `p-${a.handle}`, type: "checkbox", name: `p__${a.handle}`, value: "1", label: a.name, checked: ticked.has(a.handle) }) : ""))}</fieldset>${actions(html`<button type="submit">${GROUPS.addButton}</button>`)}`,
          })
  }</section>`;

  const unreadable = g.name === null ? html`<p>${GROUPS.unknownBody}</p>` : "";
  const lead = html`<p>${GROUPS.refUsed(g.shortRef)}${used ? ` ${GROUPS.usedBy(scopeList(d.mappedTo))}` : ""} ${d.forms["group.rename"] ? btn(P.group(g.id, "/rename"), GROUPS.rename) : ""}</p>`;
  const del = used
    ? html`<p class="muted">${GROUPS.deleteLead(scopeList(d.mappedTo))} ${d.mappedTo.map((s, i) => html`${i > 0 ? ", " : ""}${link(P.scope(s.id), s.name ?? COMMON.unknown)}`)}</p>`
    : d.forms["group.delete"]
      ? html`<p class="separated">${btn(P.group(g.id, "/delete"), GROUPS.delete)}</p>`
      : "";
  return html`${extra.box ? focusBox(extra.box) : ""}${peopleError ? errorSummary([{ id: found.length > 0 ? "people" : "term", text: peopleError }]) : ""}${unreadable}${lead}<section class="block"><h2>${GROUPS.people(g.members)}</h2>${d.members.length === 0 ? html`<p class="muted">${GROUPS.noPeople}</p>` : dataTable({ caption: GROUPS.peopleCaption(name), columns: memberCols, rows: d.members })}</section>${addSection}${del}`;
}

async function groupPage(ctx: AdminCtx, d: GroupDetail, extra: GroupExtra = {}) {
  const drafted: Drafted = await ctx.draft({ kind: "group.member_add", objectRef: d.group.id, token: d.forms["group.member_add"], subject: groupName(d.group.name) });
  const line = extra.line ?? drafted.line;
  // The search and the ticks come back after a step-up, or after a submit with nobody ticked: the term is searched again, not kept as results (REQ-ADM-005).
  const kept = extra.kept ?? drafted.kept;
  const search = extra.search ?? (kept?.term ? await findPeople(ctx, d, kept.term) : undefined);
  // A step-up that cannot show what was kept (no search term, or a ticked person who is not in the search any more) must not say "check your entries".
  const shown = new Set<string>((search?.found ?? []).map((a) => a.handle));
  const lost = line === "stepped" && kept !== undefined && (!kept.term || (kept.members ?? []).some((h) => !shown.has(h)));
  return ctx.page({ h1: groupName(d.group.name), section: SECTION, line: lost ? "draft_expired" : line, ...(extra.status ? { status: extra.status } : {}), body: groupBody(ctx, d, { ...extra, ...(drafted.box ? { box: drafted.box } : {}), ...(search ? { search } : {}) }, kept) });
}

// ---- Registration --------------------------------------------------------------------------------------------------------------------------------

export function registerGroups(app: FastifyInstance, deps: AdminDeps): void {
  const load = async (ctx: AdminCtx): Promise<GroupDetail | null> => ctx.services.groups.detail(ctx.actor, ctx.params["groupId"] as GroupId);
  const id = (ctx: AdminCtx): GroupId => ctx.params["groupId"] as GroupId;
  const back = (d: GroupDetail): { href: string; label: string } => ({ href: P.group(d.group.id), label: GROUPS.back(groupName(d.group.name)) });
  const names = (d: GroupDetail) => ({ group: groupName(d.group.name), scope: scopeList(d.mappedTo) || undefined });

  adminRoute(app, deps, { method: "GET", path: "/admin/groups" }, async (ctx) => {
    const list = await ctx.services.groups.list(ctx.actor);
    const cols: Column<(typeof list.groups)[number]>[] = [
      { header: GROUPS.cols.name, rowHeader: true, cell: nameCell },
      { header: GROUPS.cols.ref, cell: (g) => html`<code>${g.shortRef}</code>` },
      { header: GROUPS.cols.people, cell: (g) => String(g.members) },
      { header: GROUPS.cols.usedBy, cell: (g) => (g.mappedTo.length === 0 ? GROUPS.notUsed : html`${g.mappedTo.map((s, i) => html`${i > 0 ? ", " : ""}${link(P.scope(s.id), s.name ?? COMMON.unknown)}`)}`) },
    ];
    return ctx.page({
      h1: GROUPS.h1,
      section: SECTION,
      body:
        list.groups.length === 0
          ? html`<p class="notice">${GROUPS.empty}</p><p>${btn(`${P.groups}/new`, GROUPS.create)}</p>`
          : html`<p class="muted">${GROUPS.intro}</p><p>${btn(`${P.groups}/new`, GROUPS.create)}</p>${dataTable({ caption: GROUPS.caption, columns: cols, rows: list.groups })}`,
    });
  });

  const createPage = async (ctx: AdminCtx, extra: PageExtra = {}) => {
    const list = await ctx.services.groups.list(ctx.actor);
    const drafted: Drafted = await ctx.draft({ kind: "group.create", objectRef: NEW_GROUP_REF, token: list.forms["group.create"], subject: GROUPS.createH1 });
    const token = list.forms["group.create"];
    const box = extra.box ?? drafted.box;
    const kept = extra.kept ?? drafted.kept;
    const line = extra.line ?? drafted.line;
    const err = extra.errors?.name ? fieldError(extra.errors.name, "group") : undefined;
    return ctx.page({
      h1: GROUPS.createH1,
      section: SECTION,
      narrow: true,
      line,
      ...(extra.status ? { status: extra.status } : {}),
      body: html`${box ? focusBox(box) : ""}${err ? errorSummary([{ id: "name", text: err }]) : ""}${postForm({
        action: `${P.groups}/new`,
        csrf: ctx.csrf,
        ...(token ? { token } : {}),
        children: html`${field({ id: "name", label: GROUPS.nameLabel, help: GROUPS.nameHelp, ...(err ? { error: err } : {}), control: textControl("name", ctx.form?.get("name") ?? kept?.name ?? "", html` autocomplete="off"`) })}${actions(html`<button type="submit">${GROUPS.createButton}</button>`, cancelLink(P.groups, COMMON.cancel))}`,
      })}`,
    });
  };
  adminRoute(app, deps, { method: "GET", path: "/admin/groups/new" }, (ctx) => createPage(ctx));
  adminRoute(app, deps, { method: "POST", path: "/admin/groups/new", form: { fields: ["name"] } }, async (ctx) => {
    const token = ctx.form?.token;
    if (!token) return forbiddenPage(ctx.reply);
    const r = await ctx.services.groups.create(ctx.actor, token as FormToken, { name: ctx.form?.get("name") ?? "" });
    return ctx.result(r, {
      done: (line, v) => ctx.redirect(v ? P.group(v.id) : P.groups, line),
      formPath: `${P.groups}/new`,
      rerender: (extra) => createPage(ctx, extra),
      subject: GROUPS.createH1,
      back: { href: P.groups, label: GROUPS.h1 },
    });
  });

  adminRoute(app, deps, { method: "GET", path: "/admin/groups/:groupId" }, async (ctx) => {
    const d = await load(ctx);
    return d === null ? notFoundPage(ctx.reply) : groupPage(ctx, d);
  });

  adminRoute(app, deps, { method: "POST", path: "/admin/groups/:groupId/search", form: { fields: ["term"] } }, async (ctx) => {
    const d = await load(ctx);
    if (d === null) return notFoundPage(ctx.reply);
    const term = (ctx.form?.get("term") ?? "").trim();
    // A search is not the form that adds people: there is no submitted form to check.
    ctx.form = null;
    if (term === "") return groupPage(ctx, d);
    return groupPage(ctx, d, { search: await findPeople(ctx, d, term) });
  });

  adminRoute(app, deps, { method: "POST", path: "/admin/groups/:groupId/members", form: { fields: ["term"], prefixes: ["p__"] } }, async (ctx) => {
    const token = ctx.form?.token;
    if (!token) return forbiddenPage(ctx.reply);
    const d = await load(ctx);
    if (d === null) return notFoundPage(ctx.reply);
    const handles = Object.keys(ctx.form?.withPrefix("p__") ?? {}) as PersonHandle[];
    const term = (ctx.form?.get("term") ?? "").trim();
    const answer: ResultHandlers<unknown> = {
      done: (line) => ctx.redirect(P.group(id(ctx)), line),
      formPath: P.group(id(ctx)),
      rerender: async (extra) => {
        const fresh = await load(ctx);
        // A changed group shows its current state: the search again, never the ticks of the stale submission (REQ-SEC-049).
        return fresh === null ? notFoundPage(ctx.reply) : groupPage(ctx, fresh, { kept: { term }, ...extra });
      },
      names: names(d),
      subject: groupName(d.group.name),
      back: back(d),
    };
    // Nobody ticked is not a change that happened while the admin looked: say what to do, and keep the search results.
    if (handles.length === 0) return ctx.again({ errors: { people: "people_none" }, kept: { term, members: [] }, status: 400 }, answer);
    return ctx.result(await ctx.services.groups.addMembers(ctx.actor, token as FormToken, id(ctx), { handles, term }), answer);
  });

  adminRoute(app, deps, { method: "POST", path: "/admin/groups/:groupId/members/remove", form: { fields: ["handle"] } }, async (ctx) => {
    const handle = ctx.form?.get("handle") as PersonHandle | undefined;
    if (!handle) return forbiddenPage(ctx.reply);
    const d = await load(ctx);
    if (d === null) return notFoundPage(ctx.reply);
    // The removal acts at once: its token is the one the page showed for this person (REQ-ADM-022; Uma 8.3).
    const token = ctx.form?.token;
    if (!token) return forbiddenPage(ctx.reply);
    const r = await ctx.services.groups.removeMember(ctx.actor, token as FormToken, id(ctx), handle);
    return ctx.result(r, {
      done: (line) => ctx.redirect(P.group(id(ctx)), line),
      formPath: P.group(id(ctx)),
      rerender: async (extra) => {
        const fresh = await load(ctx);
        return fresh === null ? notFoundPage(ctx.reply) : groupPage(ctx, fresh, extra);
      },
      names: names(d),
      subject: groupName(d.group.name),
      back: back(d),
    });
  });

  const renamePage = async (ctx: AdminCtx, d: GroupDetail, extra: PageExtra = {}) => {
    const token = d.forms["group.rename"];
    const name = groupName(d.group.name);
    if (token === undefined) return ctx.fixed(409, GROUPS.renameH1(name), ACCOUNTS.notOffered, back(d));
    const drafted: Drafted = await ctx.draft({ kind: "group.rename", objectRef: d.group.id, token, subject: name });
    const box = extra.box ?? drafted.box;
    const kept = extra.kept ?? drafted.kept;
    const line = extra.line ?? drafted.line;
    const err = extra.errors?.name ? fieldError(extra.errors.name, "group") : undefined;
    return ctx.page({
      h1: GROUPS.renameH1(name),
      section: SECTION,
      narrow: true,
      line,
      ...(extra.status ? { status: extra.status } : {}),
      body: html`${box ? focusBox(box) : ""}${err ? errorSummary([{ id: "name", text: err }]) : ""}${d.mappedTo.length > 0 ? html`<p class="notice">${GROUPS.renameUsed(scopeList(d.mappedTo))}</p>` : ""}${postForm({
        action: P.group(d.group.id, "/rename"),
        csrf: ctx.csrf,
        token,
        children: html`${field({ id: "name", label: GROUPS.nameLabel, help: GROUPS.nameHelp, ...(err ? { error: err } : {}), control: textControl("name", ctx.form?.get("name") ?? kept?.name ?? d.group.name ?? "", html` autocomplete="off"`) })}${actions(html`<button type="submit">${GROUPS.renameButton}</button>`, cancelLink(P.group(d.group.id), COMMON.cancel))}`,
      })}`,
    });
  };
  adminRoute(app, deps, { method: "GET", path: "/admin/groups/:groupId/rename" }, async (ctx) => {
    const d = await load(ctx);
    return d === null ? notFoundPage(ctx.reply) : renamePage(ctx, d);
  });
  adminRoute(app, deps, { method: "POST", path: "/admin/groups/:groupId/rename", form: { fields: ["name"] } }, async (ctx) => {
    const token = ctx.form?.token;
    if (!token) return forbiddenPage(ctx.reply);
    const d = await load(ctx);
    if (d === null) return notFoundPage(ctx.reply);
    const r = await ctx.services.groups.rename(ctx.actor, token as FormToken, id(ctx), { name: ctx.form?.get("name") ?? "" });
    return ctx.result(r, {
      done: (line) => ctx.redirect(P.group(id(ctx)), line),
      formPath: P.group(id(ctx), "/rename"),
      rerender: async (extra) => {
        const fresh = await load(ctx);
        return fresh === null ? notFoundPage(ctx.reply) : renamePage(ctx, fresh, extra);
      },
      names: names(d),
      subject: groupName(d.group.name),
      back: back(d),
    });
  });

  const deletePage = async (ctx: AdminCtx, d: GroupDetail, extra: PageExtra = {}) => {
    const name = groupName(d.group.name);
    if (d.mappedTo.length > 0) return ctx.fixed(409, GROUPS.deleteH1(name), GROUPS.deleteLead(scopeList(d.mappedTo)), back(d));
    const token = d.forms["group.delete"];
    if (token === undefined) return ctx.fixed(409, GROUPS.deleteH1(name), ACCOUNTS.notOffered, back(d));
    const drafted: Drafted = extra.line === undefined && ctx.form === null ? await ctx.draft() : NONE;
    const line = extra.line ?? drafted.line;
    return ctx.page({
      h1: GROUPS.deleteH1(name),
      section: SECTION,
      narrow: true,
      line,
      ...(extra.status ? { status: extra.status } : {}),
      body: html`${extra.box ? focusBox(extra.box) : ""}${confirmBody({ consequences: [GROUPS.deleteBody(d.group.members)], form: { action: P.group(d.group.id, "/delete"), csrf: ctx.csrf, token, label: GROUPS.delete, danger: true }, cancelHref: P.group(d.group.id), cancelLabel: GROUPS.deleteCancel })}`,
    });
  };
  adminRoute(app, deps, { method: "GET", path: "/admin/groups/:groupId/delete" }, async (ctx) => {
    const d = await load(ctx);
    return d === null ? notFoundPage(ctx.reply) : deletePage(ctx, d);
  });
  adminRoute(app, deps, { method: "POST", path: "/admin/groups/:groupId/delete" }, async (ctx) => {
    const token = ctx.form?.token;
    if (!token) return forbiddenPage(ctx.reply);
    const d = await load(ctx);
    if (d === null) return notFoundPage(ctx.reply);
    const r = await ctx.services.groups.delete(ctx.actor, token as FormToken, id(ctx));
    return ctx.result(r, {
      done: (line) => ctx.redirect(P.groups, line),
      formPath: P.group(id(ctx), "/delete"),
      rerender: async (extra) => {
        const fresh = await load(ctx);
        return fresh === null ? notFoundPage(ctx.reply) : deletePage(ctx, fresh, extra);
      },
      names: names(d),
      subject: groupName(d.group.name),
      back: back(d),
    });
  });
}
