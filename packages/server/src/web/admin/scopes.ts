// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The scope pages (plan Task 17; REQ-ADM-030, 031, REQ-ADM-022; Uma F8, wireframes 10, 11). The list shows no item count, title or ID of any version, only the number
// of proposals waiting where no steward can approve them. There is no delete-scope control (REQ-ADM-031). Stewards are added on the scope page, never in the
// combined create form. The last-group and last-steward warnings stand next to the act-at-once removal, before it, not after.
import type { FastifyInstance } from "fastify";
import type { FormToken, GroupId, PersonHandle, ScopeDetail, ScopeId, StewardView } from "../../admin/api.js";
import { NEW_SCOPE_REF } from "../../admin/scopes.js";
import { html, text, written, type Html } from "../html.js";
import { forbiddenPage, notFoundPage } from "../layout.js";
import { actions, cancelLink, dataTable, errorSummary, field, focusBox, link, postForm, selectControl, statusChip, textControl, type Column } from "./components.js";
import { ACCOUNTS, COMMON, SCOPES, fieldError } from "./copy.js";
import type { AdminDeps } from "./index.js";
import { P } from "./paths.js";
import { adminRoute, type AdminCtx, type PageExtra } from "./route.js";

const SECTION = "scopes" as const;
type Drafted = Awaited<ReturnType<AdminCtx["draft"]>>;
const NONE: Drafted = {};

const scopeName = (s: { name: string | null }): string => s.name ?? SCOPES.unknownScope;
const btn = (href: string, label: string): Html => html`<a class="button secondary" href="${href}">${label}</a>`;
const groupLine = (g: { name: string | null; shortRef: string; members: number }): string => ACCOUNTS.groupChoice(g.name ?? COMMON.unknown, g.shortRef, g.members);
const stewardText = (s: StewardView): string => `${s.account.unreadable ? `Account ${s.account.handle}` : s.account.name}${s.inactive ? ` (${SCOPES.inactive[s.inactive]})` : ""}`;
/** The new-group choice of the create form: a value no group ID can have (IDs have no colon). */
const NEW_GROUP = "new:same-name";

// ---- One scope -----------------------------------------------------------------------------------------------------------------------------------

async function scopeBody(ctx: AdminCtx, d: ScopeDetail, extra: PageExtra): Promise<Html> {
  const s = d.scope;
  const name = scopeName(s);
  const box = extra.box ? focusBox(extra.box) : "";
  if (s.kind === "org") {
    return html`${box}<p>${SCOPES.orgBody}</p><p>${SCOPES.orgStewards}</p><p>${link(P.settings, SCOPES.orgName)}</p>`;
  }
  // Candidate stewards: members of the mapped groups who are not stewards already; candidate groups: those that do not read this scope yet, as the
  // service read them with the generations the map form is bound to (Rex).
  const mappedDetails = await Promise.all(d.groups.map((g) => ctx.services.groups.detail(ctx.actor, g.id)));
  const stewardHandles = new Set<string>(d.stewards.map((st) => st.account.handle));
  const candidates = new Map<string, string>();
  for (const gd of mappedDetails) for (const m of gd?.members ?? []) if (!m.unreadable && !stewardHandles.has(m.handle)) candidates.set(m.handle, m.name);
  const addableGroups = d.mapChoices;

  const groupRows = d.groups.map((g) => {
    const t = d.unmapForms[g.id];
    return html`<li>${link(P.group(g.id), groupLine(g))}${
      t === undefined
        ? ""
        : html` ${postForm({ action: P.scope(s.id, "/groups/remove"), csrf: ctx.csrf, token: t, inline: true, children: html`<input type="hidden" name="group" value="${g.id}"><button type="submit" class="secondary" aria-label="${SCOPES.removeGroupLabel(g.name ?? COMMON.unknown, name)}">Remove</button>`, })}${d.groups.length === 1 ? html`<p class="muted">${SCOPES.lastGroupWarn(name)}</p>` : ""}`
    }</li>`;
  });
  const mapToken = d.forms["scope.map"];
  const stewardRows = d.stewards.map((st) => {
    const t = d.stewardRemoveForms[st.account.handle];
    const label = st.account.unreadable ? `Account ${st.account.handle}` : st.account.name;
    return html`<li>${link(P.account(st.account.handle), label)}${st.inactive === "not_member" ? html` <span class="muted">${SCOPES.inactiveNotMember(name)}</span>` : st.inactive ? html` <span class="muted">(${SCOPES.inactive[st.inactive]})</span>` : ""}${
      t === undefined
        ? ""
        : html` ${d.stewards.length === 1 ? html`<span class="muted">${SCOPES.lastStewardWarn(name)}</span> ` : ""}${postForm({ action: P.scope(s.id, "/stewards/remove"), csrf: ctx.csrf, token: t, inline: true, children: html`<input type="hidden" name="handle" value="${st.account.handle}"><button type="submit" class="secondary" aria-label="${SCOPES.removeStewardLabel(label, name)}">Remove</button>`, })}`
    }</li>`;
  });
  const stewardToken = d.forms["steward.add"];
  // A name that fails to open is fixed here by giving it its name again, as on the group page (Uma S2).
  const unreadable = s.name === null ? html`<p>${SCOPES.unknownBody}</p>` : "";
  return html`${box}${unreadable}<p>${d.description ? html`${SCOPES.descriptionLabel} ${written(text(d.description))}` : SCOPES.noDescription} ${d.forms["scope.rename"] ? btn(P.scope(s.id, "/rename"), SCOPES.rename) : ""} ${d.forms["scope.describe"] ? btn(P.scope(s.id, "/describe"), SCOPES.changeDescription) : ""}</p>${
    d.broken ? html`<p class="notice" role="note">${SCOPES.broken(name)}</p>` : ""
  }<section class="block"><h2>${SCOPES.groupsH(name)}</h2>${d.groups.length === 0 ? html`<p class="notice">${SCOPES.noGroupsHere(name)}</p>` : html`<ul class="stack">${groupRows}</ul>`}${
    mapToken === undefined
      ? ""
      : addableGroups.length === 0
        ? html`<p class="muted">${SCOPES.noGroupsToAdd}</p>`
        : postForm({ action: P.scope(s.id, "/groups"), csrf: ctx.csrf, token: mapToken, children: html`<label for="group">${SCOPES.addGroupLabel}</label>${selectControl({ id: "group", name: "group", label: SCOPES.addGroupLabel, options: addableGroups.map((g) => [g.id, groupLine(g)] as const) })} <button type="submit">${SCOPES.addGroup}</button>` })
  }</section><section class="block"><h2>${SCOPES.stewardsH}</h2>${d.pendingWithoutSteward ? html`<p class="notice" role="note">${SCOPES.pendingLine(d.pendingWithoutSteward)}</p>` : ""}${d.stewards.length === 0 ? html`<p class="muted">${SCOPES.noStewards}</p>` : html`<ul class="stack">${stewardRows}</ul>`}${
    stewardToken === undefined
      ? ""
      : candidates.size === 0
        ? html`<p class="muted">${SCOPES.noStewardCandidates}</p>`
        : postForm({ action: P.scope(s.id, "/stewards"), csrf: ctx.csrf, token: stewardToken, children: html`<label for="handle">${SCOPES.addStewardLabel}</label>${selectControl({ id: "handle", name: "handle", label: SCOPES.addStewardLabel, options: [...candidates].map(([h, n]) => [h, n] as const) })} <button type="submit">${SCOPES.addSteward}</button>` })
  }<p class="muted">${SCOPES.stewardFresh}</p></section>`;
}

async function scopePage(ctx: AdminCtx, d: ScopeDetail, extra: PageExtra = {}) {
  const drafted: Drafted = extra.line === undefined && ctx.form === null ? await ctx.draft() : NONE;
  const line = extra.line ?? drafted.line;
  const body = await scopeBody(ctx, d, extra);
  return ctx.page({ h1: scopeName(d.scope), section: SECTION, line, ...(extra.status ? { status: extra.status } : {}), body });
}

// ---- Registration --------------------------------------------------------------------------------------------------------------------------------

export function registerScopes(app: FastifyInstance, deps: AdminDeps): void {
  const id = (ctx: AdminCtx): ScopeId => ctx.params["scopeId"] as ScopeId;
  const load = (ctx: AdminCtx): Promise<ScopeDetail | null> => ctx.services.scopes.detail(ctx.actor, id(ctx));
  const back = (d: ScopeDetail): { href: string; label: string } => ({ href: P.scope(d.scope.id), label: SCOPES.back(scopeName(d.scope)) });
  const reload = async (ctx: AdminCtx, extra: PageExtra) => {
    const fresh = await load(ctx);
    return fresh === null ? notFoundPage(ctx.reply) : scopePage(ctx, fresh, extra);
  };

  adminRoute(app, deps, { method: "GET", path: "/admin/scopes" }, async (ctx) => {
    const list = await ctx.services.scopes.list(ctx.actor);
    const org = list.scopes.find((s) => s.scope.kind === "org");
    const rows = list.scopes.filter((s) => s.scope.kind === "group");
    const cols: Column<(typeof rows)[number]>[] = [
      { header: SCOPES.cols.scope, rowHeader: true, cell: (r) => html`${link(P.scope(r.scope.id), scopeName(r.scope))}${r.broken ? html`<br>${statusChip("attn", "Warning")} ${SCOPES.broken(scopeName(r.scope))}` : ""}` },
      {
        header: SCOPES.cols.groups,
        cell: (r) => (r.groups.length === 0 ? html`${SCOPES.none}<br>${statusChip("attn", "Warning")} ${SCOPES.withoutGroup(scopeName(r.scope))}` : html`${r.groups.map((g, i) => html`${i > 0 ? html`<br>` : ""}${groupLine(g)}`)}`),
      },
      {
        header: SCOPES.cols.stewards,
        cell: (r) => html`${r.stewards.length === 0 ? SCOPES.none : r.stewards.map((st, i) => html`${i > 0 ? html`<br>` : ""}${stewardText(st)}`)}${r.pendingWithoutSteward ? html`<br>${statusChip("attn", "Warning")} ${SCOPES.pending(r.pendingWithoutSteward)}` : ""}`,
      },
    ];
    return ctx.page({
      h1: SCOPES.h1,
      section: SECTION,
      body: html`<p class="muted">${SCOPES.intro}</p><p>${btn(`${P.scopes}/new`, SCOPES.create)}</p>${org ? html`<h2>${scopeName(org.scope)}</h2><p>${link(P.scope(org.scope.id), SCOPES.orgLine)}</p>` : ""}<h2>${SCOPES.groupScopesH}</h2>${
        rows.length === 0 ? html`<p class="notice">${SCOPES.empty}</p>` : dataTable({ caption: SCOPES.caption, columns: cols, rows })
      }`,
    });
  });

  const createPage = async (ctx: AdminCtx, extra: PageExtra = {}) => {
    const [list, groups] = await Promise.all([ctx.services.scopes.list(ctx.actor), ctx.services.groups.list(ctx.actor)]);
    const drafted: Drafted = await ctx.draft({ kind: "scope.create", objectRef: NEW_SCOPE_REF, token: list.forms["scope.create"], subject: SCOPES.createH1 });
    const token = list.forms["scope.create"];
    const box = extra.box ?? drafted.box;
    const kept = extra.kept ?? drafted.kept;
    const line = extra.line ?? drafted.line;
    const errs = extra.errors ?? {};
    const nameErr = errs.name ? fieldError(errs.name, "scope") : undefined;
    // After a step-up the choice comes from the draft: a group by its ID, or the new group by its name (#180).
    const chosen = ctx.form?.get("group") ?? kept?.groups?.[0] ?? (kept?.group_name !== undefined ? NEW_GROUP : "");
    const gone = chosen !== "" && chosen !== NEW_GROUP && !groups.groups.some((g) => g.id === chosen);
    const groupKey = errs.group_name ?? (gone ? "group_gone" : undefined);
    const groupErr = groupKey ? fieldError(groupKey, "group") : undefined;
    const problems = [...(nameErr ? [{ id: "name", text: nameErr }] : []), ...(groupErr ? [{ id: "group", text: groupErr }] : [])];
    return ctx.page({
      h1: SCOPES.createH1,
      section: SECTION,
      narrow: true,
      line,
      ...(extra.status ? { status: extra.status } : {}),
      body: html`${box ? focusBox(box) : ""}${errorSummary(problems)}${postForm({
        action: `${P.scopes}/new`,
        csrf: ctx.csrf,
        ...(token ? { token } : {}),
        children: html`${field({ id: "name", label: SCOPES.nameLabel, help: SCOPES.nameHelp, ...(nameErr ? { error: nameErr } : {}), control: textControl("name", ctx.form?.get("name") ?? kept?.name ?? "", html` autocomplete="off"`) })}${field({
          id: "description",
          label: SCOPES.descLabel,
          help: SCOPES.descHelp,
          control: textControl("description", ctx.form?.get("description") ?? kept?.description ?? "", html` autocomplete="off"`),
        })}${field({
          id: "group",
          label: SCOPES.groupLabel,
          help: SCOPES.groupHelp,
          ...(groupErr ? { error: groupErr } : {}),
          control: (attrs) => html`<select name="group" ${attrs}><option value="">${SCOPES.noGroupOption}</option>${groups.groups.map((g) => html`<option value="${g.id}"${chosen === g.id ? html` selected` : ""}>${groupLine(g)}</option>`)}<option value="${NEW_GROUP}"${chosen === NEW_GROUP ? html` selected` : ""}>${SCOPES.newGroupOption}</option></select>`,
        })}${actions(html`<button type="submit">${SCOPES.createButton}</button>`, cancelLink(P.scopes, COMMON.cancel))}`,
      })}`,
    });
  };
  adminRoute(app, deps, { method: "GET", path: "/admin/scopes/new" }, (ctx) => createPage(ctx));
  adminRoute(app, deps, { method: "POST", path: "/admin/scopes/new", form: { fields: ["name", "description", "group"] } }, async (ctx) => {
    const token = ctx.form?.token;
    if (!token) return forbiddenPage(ctx.reply);
    const name = ctx.form?.get("name") ?? "";
    const description = ctx.form?.get("description") ?? "";
    const g = ctx.form?.get("group") ?? "";
    const group = g === NEW_GROUP ? { newName: name } : g !== "" ? { existing: g as GroupId } : undefined;
    const r = await ctx.services.scopes.create(ctx.actor, token as FormToken, { name, ...(description !== "" ? { description } : {}), ...(group ? { group } : {}) });
    return ctx.result(r, {
      done: (line, v) => ctx.redirect(v ? P.scope(v.id) : P.scopes, line),
      formPath: `${P.scopes}/new`,
      rerender: (extra) => createPage(ctx, extra),
      subject: SCOPES.createH1,
      back: { href: P.scopes, label: SCOPES.h1 },
    });
  });

  adminRoute(app, deps, { method: "GET", path: "/admin/scopes/:scopeId" }, async (ctx) => {
    const d = await load(ctx);
    return d === null ? notFoundPage(ctx.reply) : scopePage(ctx, d);
  });

  /** A form of the scope page that acts and comes back to it. */
  const act = (path: string, fields: string[], run: (ctx: AdminCtx, token: FormToken, d: ScopeDetail) => ReturnType<AdminCtx["services"]["scopes"]["map"]>): void => {
    adminRoute(app, deps, { method: "POST", path, form: { fields } }, async (ctx) => {
      const token = ctx.form?.token;
      if (!token) return forbiddenPage(ctx.reply);
      const d = await load(ctx);
      if (d === null) return notFoundPage(ctx.reply);
      const r = await run(ctx, token as FormToken, d);
      return ctx.result(r, {
        done: (line) => ctx.redirect(P.scope(id(ctx)), line),
        formPath: P.scope(id(ctx)),
        rerender: (extra) => reload(ctx, extra),
        names: { scope: scopeName(d.scope) },
        subject: scopeName(d.scope),
        back: back(d),
      });
    });
  };
  const field1 = (ctx: AdminCtx, name: string): string => ctx.form?.get(name) ?? "";
  act("/admin/scopes/:scopeId/groups", ["group"], (c, t) => c.services.scopes.map(c.actor, t, id(c), field1(c, "group") as GroupId));
  act("/admin/scopes/:scopeId/groups/remove", ["group"], (c, t) => c.services.scopes.unmap(c.actor, t, id(c), field1(c, "group") as GroupId));
  act("/admin/scopes/:scopeId/stewards", ["handle"], (c, t) => c.services.scopes.addSteward(c.actor, t, id(c), field1(c, "handle") as PersonHandle));
  act("/admin/scopes/:scopeId/stewards/remove", ["handle"], (c, t) => c.services.scopes.removeSteward(c.actor, t, id(c), field1(c, "handle") as PersonHandle));

  // Rename and describe: a page with one field each.
  const textPage = (kind: "rename" | "describe") => async (ctx: AdminCtx, d: ScopeDetail, extra: PageExtra = {}) => {
    const token = d.forms[kind === "rename" ? "scope.rename" : "scope.describe"];
    const name = scopeName(d.scope);
    const h1 = kind === "rename" ? SCOPES.renameH1(name) : SCOPES.describeH1(name);
    if (token === undefined) return ctx.fixed(409, h1, ACCOUNTS.notOffered, back(d));
    const drafted: Drafted = await ctx.draft({ kind: kind === "rename" ? "scope.rename" : "scope.describe", objectRef: d.scope.id, token, subject: name });
    const box = extra.box ?? drafted.box;
    const kept = extra.kept ?? drafted.kept;
    const line = extra.line ?? drafted.line;
    const key = kind === "rename" ? "name" : "description";
    const errKey = extra.errors?.[key];
    const err = errKey ? fieldError(errKey, "scope") : undefined;
    const value = ctx.form?.get(key) ?? kept?.[key] ?? (kind === "rename" ? (d.scope.name ?? "") : (d.description ?? ""));
    return ctx.page({
      h1,
      section: SECTION,
      narrow: true,
      line,
      ...(extra.status ? { status: extra.status } : {}),
      body: html`${box ? focusBox(box) : ""}${err ? errorSummary([{ id: key, text: err }]) : ""}${postForm({
        action: P.scope(d.scope.id, `/${kind === "rename" ? "rename" : "describe"}`),
        csrf: ctx.csrf,
        token,
        children: html`${field({ id: key, label: kind === "rename" ? SCOPES.nameLabel : SCOPES.descLabel, help: kind === "rename" ? SCOPES.nameHelp : SCOPES.descHelp, ...(err ? { error: err } : {}), control: textControl(key, value, html` autocomplete="off"`) })}${actions(html`<button type="submit">${kind === "rename" ? SCOPES.renameButton : SCOPES.describeButton}</button>`, cancelLink(P.scope(d.scope.id), COMMON.cancel))}`,
      })}`,
    });
  };
  for (const kind of ["rename", "describe"] as const) {
    const page = textPage(kind);
    const key = kind === "rename" ? "name" : "description";
    adminRoute(app, deps, { method: "GET", path: `/admin/scopes/:scopeId/${kind}` }, async (ctx) => {
      const d = await load(ctx);
      return d === null ? notFoundPage(ctx.reply) : page(ctx, d);
    });
    adminRoute(app, deps, { method: "POST", path: `/admin/scopes/:scopeId/${kind}`, form: { fields: [key] } }, async (ctx) => {
      const token = ctx.form?.token;
      if (!token) return forbiddenPage(ctx.reply);
      const d = await load(ctx);
      if (d === null) return notFoundPage(ctx.reply);
      const value = ctx.form?.get(key) ?? "";
      const r = kind === "rename" ? await ctx.services.scopes.rename(ctx.actor, token as FormToken, id(ctx), { name: value }) : await ctx.services.scopes.describe(ctx.actor, token as FormToken, id(ctx), { description: value });
      return ctx.result(r, {
        done: (line) => ctx.redirect(P.scope(id(ctx)), line),
        formPath: P.scope(id(ctx), `/${kind}`),
        rerender: async (extra) => {
          const fresh = await load(ctx);
          return fresh === null ? notFoundPage(ctx.reply) : page(ctx, fresh, extra);
        },
        names: { scope: scopeName(d.scope) },
        subject: scopeName(d.scope),
        back: back(d),
      });
    });
  }
}

