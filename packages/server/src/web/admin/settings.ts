// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The settings page and the signing keys (plan Task 20; REQ-ADM-070, 071; Uma wireframe 21, Cass I8 and M2). Two settings can be changed here: the organisation name and
// the observation window. Everything else is shown as read-only facts in words, with the honest erasure-bound and key-ownership copy; dynamic registration,
// lifetimes and email are not editable. Replace and revoke are confirmation pages with a reason from the closed list, no free text (REQ-AUD-070).
import type { FastifyInstance } from "fastify";
import { SIGNING_KEY_REASONS, type FormToken, type KeyList, type SettingsView, type SigningKeyId, type SigningKeyReason } from "../../admin/api.js";
import { ROTATE_REF } from "../../admin/keys.js";
import { ORG_NAME_REF, WINDOW_REF } from "../../admin/settings.js";
import { html, type Html } from "../html.js";
import { forbiddenPage, notFoundPage } from "../layout.js";
import { whenText } from "../time.js";
import { actions, cancelLink, choice, confirmBody, dataTable, errorSummary, factsList, field, focusBox, link, postForm, textControl } from "./components.js";
import { COMMON, SETTINGS, fieldError } from "./copy.js";
import type { AdminDeps } from "./index.js";
import { P } from "./paths.js";
import { adminRoute, type AdminCtx, type PageExtra } from "./route.js";

const SECTION = "settings" as const;
type Drafted = Awaited<ReturnType<AdminCtx["draft"]>>;
const NONE: Drafted = {};
const BACK = { href: P.settings, label: SETTINGS.back };
/** A signing key ID is shown whole, never in groups, so it can be pasted into `witan keys revoke` (Uma S9, Ivy). */
const keyRef = (id: string): Html => html`<code class="ref">${id}</code>`;

/** Where the main key is held, in words. The service names the mode; anything else is said as not known rather than guessed. */
function keyOwnership(v: string): string {
  const s = v.toLowerCase();
  if (s.includes("provider")) return SETTINGS.keyProvider;
  if (s.includes("byok") || s.includes("customer") || s.includes("own")) return SETTINGS.keyByok;
  if (s.includes("file") || s.includes("local") || s.includes("operator")) return SETTINGS.keyFile;
  return SETTINGS.keyUnknown;
}
const erasure = (v: string): string => {
  const days = Number.parseInt(v, 10);
  return Number.isFinite(days) && days > 0 ? SETTINGS.erasureText(days) : SETTINGS.erasureUnknown;
};

function facts(v: SettingsView): Html {
  const f = v.facts;
  return html`<section class="block"><h2>${SETTINGS.factsH}</h2><p class="muted">${SETTINGS.factsIntro}</p>${factsList([
    [SETTINGS.keyOwnership, keyOwnership(f.keyOwnership)],
    [SETTINGS.erasure, erasure(f.erasureBound)],
    [SETTINGS.notices, f.outOfBandChannel ? html`${SETTINGS.channel} ${link(P.accounts, SETTINGS.channelLink)}` : SETTINGS.noChannel],
  ])}<p>${SETTINGS.lifetimes(f.accessTokenMinutes, f.sessionHours, f.confirmationLinkMinutes)}</p><p>${SETTINGS.dcr(f.dynamicRegistration)}</p>${f.keyServiceServing ? "" : html`<p class="warning">${SETTINGS.keyServiceDown}</p>`}</section>`;
}

function keysSection(ctx: AdminCtx, k: KeyList): Html {
  const table = dataTable({
    caption: SETTINGS.keysCaption,
    empty: SETTINGS.noKeys,
    columns: [
      { header: SETTINGS.colKey, rowHeader: true, cell: (key) => keyRef(key.keyId) },
      { header: SETTINGS.colState, cell: (key) => (key.state === "current" ? SETTINGS.stateCurrent : SETTINGS.stateRetired) },
      { header: "", cell: (key) => (k.revokeForms[key.keyId] ? html`<a class="button secondary" href="${P.keyRevoke(key.keyId)}" aria-label="${SETTINGS.revokeLabel(key.keyId)}">${SETTINGS.revoke}</a>` : "") },
    ],
    rows: k.keys,
  });
  
  return html`<section class="block"><h2>${SETTINGS.keysH}</h2><p class="muted">${SETTINGS.keysIntro}</p>${table}${k.forms["key.rotate"] ? actions(html`<a class="button secondary" href="${P.keyRotate}">${SETTINGS.rotate}</a>`) : ""}</section>`;
}

export function registerSettings(app: FastifyInstance, deps: AdminDeps): void {
  const main = async (ctx: AdminCtx, extra: PageExtra = {}) => {
    const [v, k] = await Promise.all([ctx.services.settings.view(ctx.actor), ctx.services.keys.list(ctx.actor)]);
    const drafted: Drafted = extra.kept || ctx.form ? NONE : await ctx.draft({ kind: "setting.window", objectRef: WINDOW_REF, token: v.forms["setting.window"], subject: SETTINGS.windowH });
    const box = extra.box ?? drafted.box;
    const kept = extra.kept ?? drafted.kept;
    const err = extra.errors?.window_hours ? fieldError(extra.errors.window_hours) : undefined;
    const hours = ctx.form?.get("window_hours") ?? kept?.window_hours ?? String(v.window.hours);
    const wtoken = v.forms["setting.window"];
    const otoken = v.forms["setting.org_name"];
    const body = html`${box ? focusBox(box) : ""}${err ? errorSummary([{ id: "window_hours", text: err }]) : ""}<section class="block"><h2>${SETTINGS.orgH}</h2><p>${v.orgName ?? SETTINGS.orgUnset}</p>${otoken ? actions(html`<a class="button secondary" href="${P.settings}/name">${SETTINGS.orgChange}</a>`) : ""}</section><section class="block"><h2>${SETTINGS.windowH}</h2><p>${SETTINGS.windowText(v.window.hours)}</p>${
      v.window.pending ? html`<p class="notice">${SETTINGS.windowPending(v.window.pending.hours, whenText(new Date(v.window.pending.at)), v.window.hours)}</p>` : ""
    }${
      wtoken
        ? postForm({
            action: `${P.settings}/window`,
            csrf: ctx.csrf,
            token: wtoken,
            children: html`${field({ id: "window_hours", label: `${SETTINGS.windowLabel} (${SETTINGS.windowRange})`, help: SETTINGS.windowNote, ...(err ? { error: err } : {}), control: textControl("window_hours", hours, html` inputmode="numeric" autocomplete="off"`) })}${actions(html`<button type="submit">${SETTINGS.windowSave}</button>`)}`,
          })
        : html`<p class="muted">${SETTINGS.windowNote}</p>`
    }</section>${facts(v)}${keysSection(ctx, k)}`;
    return ctx.page({ h1: SETTINGS.h1, section: SECTION, line: extra.line ?? drafted.line, ...(extra.status ? { status: extra.status } : {}), body });
  };

  adminRoute(app, deps, { method: "GET", path: "/admin/settings" }, (ctx) => main(ctx));

  adminRoute(app, deps, { method: "POST", path: "/admin/settings/window", form: { fields: ["window_hours"] } }, async (ctx) => {
    const token = ctx.form?.token;
    if (!token) return forbiddenPage(ctx.reply);
    const r = await ctx.services.settings.setWindow(ctx.actor, token as FormToken, { hours: ctx.form?.get("window_hours") ?? "" });
    return ctx.result(r, { done: (line) => ctx.redirect(P.settings, line), formPath: P.settings, rerender: (extra) => main(ctx, extra), subject: SETTINGS.windowH, back: BACK });
  });

  // ---- The organisation name --------------------------------------------------------------------------------------------------------------------
  const namePage = async (ctx: AdminCtx, extra: PageExtra = {}) => {
    const v = await ctx.services.settings.view(ctx.actor);
    const token = v.forms["setting.org_name"];
    if (!token) return ctx.fixed(409, SETTINGS.orgH1, SETTINGS.notOffered, BACK);
    const drafted: Drafted = extra.kept || ctx.form ? NONE : await ctx.draft({ kind: "setting.org_name", objectRef: ORG_NAME_REF, token, subject: SETTINGS.orgH });
    const box = extra.box ?? drafted.box;
    const kept = extra.kept ?? drafted.kept;
    const err = extra.errors?.name ? fieldError(extra.errors.name, "org") : undefined;
    return ctx.page({
      h1: SETTINGS.orgH1,
      section: SECTION,
      narrow: true,
      line: extra.line ?? drafted.line,
      ...(extra.status ? { status: extra.status } : {}),
      body: html`${box ? focusBox(box) : ""}${err ? errorSummary([{ id: "name", text: err }]) : ""}${postForm({
        action: `${P.settings}/name`,
        csrf: ctx.csrf,
        token,
        children: html`${field({ id: "name", label: SETTINGS.orgLabel, help: SETTINGS.orgHelp, ...(err ? { error: err } : {}), control: textControl("name", ctx.form?.get("name") ?? kept?.name ?? v.orgName ?? "", html` autocomplete="off"`) })}${actions(html`<button type="submit">${SETTINGS.orgSave}</button>`, cancelLink(P.settings, SETTINGS.cancel))}`,
      })}`,
    });
  };
  adminRoute(app, deps, { method: "GET", path: "/admin/settings/name" }, (ctx) => namePage(ctx));
  adminRoute(app, deps, { method: "POST", path: "/admin/settings/name", form: { fields: ["name"] } }, async (ctx) => {
    const token = ctx.form?.token;
    if (!token) return forbiddenPage(ctx.reply);
    const r = await ctx.services.settings.setOrgName(ctx.actor, token as FormToken, { name: ctx.form?.get("name") ?? "" });
    return ctx.result(r, { done: (line) => ctx.redirect(P.settings, line), formPath: `${P.settings}/name`, rerender: (extra) => namePage(ctx, extra), subject: SETTINGS.orgH, back: BACK });
  });

  // ---- Replace and revoke a signing key ---------------------------------------------------------------------------------------------------------
  const reasons = (ctx: AdminCtx, extra: PageExtra): Html => {
    const chosen = ctx.form?.get("reason") ?? extra.kept?.reason;
    const err = extra.errors?.reason ? fieldError(extra.errors.reason) : undefined;
    return html`<fieldset><legend>${SETTINGS.why}</legend>${err ? html`<p class="field-error" id="reason-error"><span>${COMMON.errorLead}</span> ${err}</p>` : ""}${SIGNING_KEY_REASONS.map((r, i) =>
      choice({ id: i === 0 ? "reason" : `reason-${r}`, type: "radio", name: "reason", value: r, label: SETTINGS.reasons[r].label, ...(SETTINGS.reasons[r].advice ? { help: SETTINGS.orgKeyAdvice } : {}), checked: chosen === r }),
    )}</fieldset>`;
  };
  const reasonOf = (ctx: AdminCtx): SigningKeyReason | null => {
    const r = ctx.form?.get("reason") ?? "";
    return (SIGNING_KEY_REASONS as readonly string[]).includes(r) ? (r as SigningKeyReason) : null;
  };
  const summary = (extra: PageExtra): Html => (extra.errors?.reason ? errorSummary([{ id: "reason", text: fieldError(extra.errors.reason) }]) : html``);

  const rotatePage = async (ctx: AdminCtx, extra: PageExtra = {}) => {
    const token = (await ctx.services.keys.list(ctx.actor)).forms["key.rotate"];
    if (!token) return ctx.fixed(409, SETTINGS.rotateH1, SETTINGS.notOffered, BACK);
    // REQ-ADM-005 item 3 (Remy R1-2): the reason kept across a step-up comes back, with the line that says the step-up worked.
    const drafted: Drafted = extra.kept || ctx.form ? NONE : await ctx.draft({ kind: "key.rotate", objectRef: ROTATE_REF, token, subject: SETTINGS.keysH });
    const box = extra.box ?? drafted.box;
    const refill: PageExtra = { ...extra, ...((extra.kept ?? drafted.kept) ? { kept: extra.kept ?? drafted.kept } : {}) };
    return ctx.page({
      h1: SETTINGS.rotateH1,
      section: SECTION,
      narrow: true,
      line: extra.line ?? drafted.line,
      ...(extra.status ? { status: extra.status } : {}),
      body: html`${box ? focusBox(box) : ""}${summary(extra)}${confirmBody({ consequences: [SETTINGS.rotateBody], form: { action: P.keyRotate, csrf: ctx.csrf, token, fields: html`${reasons(ctx, refill)}<p class="notice">${SETTINGS.rotateExposed}</p>`, label: SETTINGS.rotateButton }, cancelHref: P.settings, cancelLabel: SETTINGS.cancel })}`,
    });
  };
  adminRoute(app, deps, { method: "GET", path: P.keyRotate }, (ctx) => rotatePage(ctx));
  adminRoute(app, deps, { method: "POST", path: P.keyRotate, form: { fields: ["reason"] } }, async (ctx) => {
    const token = ctx.form?.token;
    if (!token) return forbiddenPage(ctx.reply);
    const r = await ctx.services.keys.rotate(ctx.actor, token as FormToken, { reason: reasonOf(ctx) });
    return ctx.result(r, { done: (line) => ctx.redirect(P.settings, line), formPath: P.keyRotate, rerender: (extra) => rotatePage(ctx, extra), subject: SETTINGS.keysH, back: BACK });
  });

  const revokePage = async (ctx: AdminCtx, extra: PageExtra = {}) => {
    const id = ctx.params["keyId"] as SigningKeyId;
    const k = await ctx.services.keys.list(ctx.actor);
    const key = k.keys.find((x) => x.keyId === id);
    if (!key) return notFoundPage(ctx.reply);
    const shown = id;
    const token = k.revokeForms[id];
    if (!token) return ctx.fixed(409, SETTINGS.revokeH1(shown), SETTINGS.notOffered, BACK);
    const drafted: Drafted = extra.kept || ctx.form ? NONE : await ctx.draft({ kind: "key.revoke", objectRef: id, token, subject: SETTINGS.keysH });
    const box = extra.box ?? drafted.box;
    const refill: PageExtra = { ...extra, ...((extra.kept ?? drafted.kept) ? { kept: extra.kept ?? drafted.kept } : {}) };
    return ctx.page({
      h1: SETTINGS.revokeH1(shown),
      section: SECTION,
      narrow: true,
      line: extra.line ?? drafted.line,
      ...(extra.status ? { status: extra.status } : {}),
      body: html`${box ? focusBox(box) : ""}${summary(extra)}${confirmBody({
        consequences: [key.state === "current" ? SETTINGS.revokeCurrent : SETTINGS.revokeRetired],
        form: { action: P.keyRevoke(id), csrf: ctx.csrf, token, fields: reasons(ctx, refill), label: SETTINGS.revokeButton, danger: true },
        cancelHref: P.settings,
        cancelLabel: SETTINGS.cancel,
      })}`,
    });
  };
  adminRoute(app, deps, { method: "GET", path: "/admin/settings/keys/:keyId/revoke" }, (ctx) => revokePage(ctx));
  adminRoute(app, deps, { method: "POST", path: "/admin/settings/keys/:keyId/revoke", form: { fields: ["reason"] } }, async (ctx) => {
    const token = ctx.form?.token;
    if (!token) return forbiddenPage(ctx.reply);
    const id = ctx.params["keyId"] as SigningKeyId;
    const r = await ctx.services.keys.revoke(ctx.actor, token as FormToken, id, { reason: reasonOf(ctx) });
    return ctx.result(r, { done: (line) => ctx.redirect(P.settings, line), formPath: P.keyRevoke(id), rerender: (extra) => revokePage(ctx, extra), subject: SETTINGS.keysH, back: BACK });
  });
}
