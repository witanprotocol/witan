// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The confirmation pages of one account (plan Task 16; REQ-ADM-013, 015; Uma F2 to F5, wireframes 05, 06, 24): turn off, turn on, sign out everywhere, turn password
// sign-in back on, reset second factors, and make a new setup code. Each is a GET that names the person and the consequence, and a POST that carries the
// single-use form token of the page. The page only shows what the account detail offers; the server refuses the rest. The reset tick is never refilled (REQ-ADM-005).
import type { FastifyInstance } from "fastify";
import type { AccountActionKind, AccountDetail, AdminResult, FactorResetReason, FormToken, PersonHandle } from "../../admin/api.js";
import { FACTOR_RESET_REASONS } from "../../admin/api.js";
import { html, type Html } from "../html.js";
import { forbiddenPage, notFoundPage } from "../layout.js";
import { actions, choice, confirmBody, errorSummary, focusBox } from "./components.js";
import { ACCOUNTS, COMMON, REFUSAL, fieldError } from "./copy.js";
import type { AdminDeps } from "./index.js";
import { P } from "./paths.js";
import { adminRoute, type AdminCtx, type PageExtra } from "./route.js";
import { displayName, setupCodePage } from "./accounts.js";

const SECTION = "accounts" as const;

interface ConfirmSpec {
  slug: string;
  kind: AccountActionKind;
  h1: (name: string) => string;
  /** The paragraphs of consequence. */
  body: (name: string, d: AccountDetail) => string[];
  button: string;
  danger?: boolean;
  cancel?: string;
  /** Extra fields inside the form (the reset reason and tick). */
  fields?: (ctx: AdminCtx, d: AccountDetail, extra: PageExtra) => Html;
  formFields?: readonly string[];
  run: (ctx: AdminCtx, token: FormToken, handle: PersonHandle) => Promise<AdminResult<unknown>>;
  /** What the form's fixed answers say before it is shown, when the page is not offered for a reason the admin should read. */
  notShown?: (name: string, d: AccountDetail) => string | undefined;
}

const adminTargetLine = (name: string, d: AccountDetail): string[] => (d.account.admin && !d.own ? [ACCOUNTS.adminTarget(name)] : []);

const isReadable = (d: AccountDetail): boolean => d.account.readable;
const noFactors = (d: AccountDetail): boolean => d.account.readable && d.account.factors.totp + d.account.factors.passkey === 0;

function resetNext(name: string, d: AccountDetail): string {
  const privileged = d.account.admin || d.account.stewardOf.length > 0;
  return [ACCOUNTS.resetNext, ACCOUNTS.resetNextSignedOut(name), ACCOUNTS.resetNextNotice(name), privileged ? ACCOUNTS.resetNextPrivileged(name) : ACCOUNTS.resetNextMember(name)].join(" ");
}

function resetFields(ctx: AdminCtx, d: AccountDetail, extra: PageExtra): Html {
  const name = displayName(d.account);
  const chosen = ctx.form?.get("reason") ?? extra.kept?.reason;
  const reasonError = extra.errors?.reason ? fieldError(extra.errors.reason, "account", name) : undefined;
  const tickError = extra.errors?.reset_tick ? fieldError(extra.errors.reset_tick, "account", name) : undefined;
  return html`<fieldset><legend>${ACCOUNTS.resetWhy}</legend>${reasonError ? html`<p class="field-error" id="reason-error"><span>${COMMON.errorLead}</span> ${reasonError}</p>` : ""}${FACTOR_RESET_REASONS.map((r, i) =>
    choice({ id: i === 0 ? "reason" : `reason-${r}`, type: "radio", name: "reason", value: r, label: ACCOUNTS.resetReasons[r](name), checked: chosen === r }),
  )}</fieldset>${choice({ id: "reset_tick", type: "checkbox", name: "tick", value: "1", label: ACCOUNTS.resetTick(name) })}${tickError ? html`<p class="field-error" id="reset_tick-error"><span>${COMMON.errorLead}</span> ${tickError}</p>` : ""}`;
}

const SPECS: ConfirmSpec[] = [
  {
    slug: "turn-off",
    kind: "account.disable",
    h1: ACCOUNTS.turnOffH1,
    body: (n, d) => [ACCOUNTS.turnOffBody(n), ACCOUNTS.turnOffStays(n), ...adminTargetLine(n, d)],
    button: ACCOUNTS.turnOff,
    danger: true,
    cancel: ACCOUNTS.turnOffCancel,
    run: (c, t, h) => c.services.accounts.disable(c.actor, t, h),
  },
  {
    slug: "turn-on",
    kind: "account.enable",
    h1: ACCOUNTS.turnOnH1,
    body: (n) => [ACCOUNTS.turnOnBody(n)],
    button: ACCOUNTS.turnOnButton,
    cancel: COMMON.cancel,
    run: (c, t, h) => c.services.accounts.enable(c.actor, t, h),
  },
  {
    slug: "signout",
    kind: "account.sessions_revoke",
    h1: ACCOUNTS.signOutH1,
    body: (n, d) => [ACCOUNTS.signOutBody(n), ...adminTargetLine(n, d)],
    button: ACCOUNTS.signOutEverywhere,
    cancel: COMMON.cancel,
    run: (c, t, h) => c.services.accounts.revokeSessions(c.actor, t, h),
  },
  {
    slug: "reenable",
    kind: "account.password_reenable",
    h1: ACCOUNTS.reenableH1,
    body: (n) => [ACCOUNTS.reenableBody(n), ACCOUNTS.reenableBody2(n), ACCOUNTS.reenableTold(n), ACCOUNTS.reenableAdvice(n)],
    button: ACCOUNTS.reenable,
    cancel: COMMON.cancel,
    run: (c, t, h) => c.services.accounts.reenablePassword(c.actor, t, h),
  },
  {
    slug: "reset",
    kind: "account.reset",
    h1: ACCOUNTS.resetH1,
    body: (n, d) => [ACCOUNTS.resetBody(n), ACCOUNTS.resetTaken(n), resetNext(n, d), ACCOUNTS.resetHold],
    button: ACCOUNTS.resetButton,
    danger: true,
    cancel: ACCOUNTS.resetCancel,
    fields: resetFields,
    formFields: ["reason", "tick"],
    notShown: (n, d) => (d.own ? `${ACCOUNTS.ownReset}${d.operatorCommand ? ` ${ACCOUNTS.ownResetCommand}` : ""}` : d.account.readable && d.account.awaitingSetup ? ACCOUNTS.noReset : noFactors(d) ? ACCOUNTS.resetNone(n) : undefined),
    run: (c, t, h) => {
      const reason = c.form?.get("reason");
      const known = (FACTOR_RESET_REASONS as readonly string[]).includes(reason ?? "");
      return c.services.accounts.reset(c.actor, t, h, { reason: known ? (reason as FactorResetReason) : null, tick: c.form?.get("tick") !== undefined });
    },
  },
  {
    slug: "setup-code",
    kind: "account.setup_code",
    h1: ACCOUNTS.newCodeConfirmH1,
    body: () => [ACCOUNTS.newCodeConfirmBody],
    button: ACCOUNTS.newCode,
    cancel: COMMON.cancel,
    run: (c, t, h) => c.services.accounts.issueSetupCode(c.actor, t, h),
  },
];

/** What "changed while you were looking at it" is said of: the heading without its question mark. */
const subjectOf = (spec: ConfirmSpec, name: string): string => spec.h1(name).replace(/\?$/, "");

async function confirmPage(ctx: AdminCtx, spec: ConfirmSpec, d: AccountDetail, extra: PageExtra = {}) {
  const a = d.account;
  const name = displayName(a);
  const back = { href: P.account(a.handle), label: ACCOUNTS.backTo(name) };
  if (!isReadable(d) && (spec.kind === "account.reset" || spec.kind === "account.password_reenable" || spec.kind === "account.enable")) {
    const f = REFUSAL.not_readable({});
    return ctx.fixed(409, f.h1, f.text, back);
  }
  const shown = spec.notShown?.(name, d);
  if (shown !== undefined) return ctx.fixed(409, spec.h1(name), shown, back);
  const token = d.forms[spec.kind];
  if (token === undefined) return ctx.fixed(409, spec.h1(name), ACCOUNTS.notOffered, back);

  const drafted: Awaited<ReturnType<AdminCtx["draft"]>> = extra.kept || ctx.form ? {} : await ctx.draft({ kind: spec.kind, objectRef: a.handle, token, subject: subjectOf(spec, name) });
  const box = extra.box ?? drafted.box;
  const kept = extra.kept ?? drafted.kept;
  const line = extra.line ?? drafted.line;
  const problems = [
    ...(extra.errors?.reason ? [{ id: "reason", text: fieldError(extra.errors.reason, "account", name) }] : []),
    ...(extra.errors?.reset_tick ? [{ id: "reset_tick", text: fieldError(extra.errors.reset_tick, "account", name) }] : []),
  ];
  const withKept: PageExtra = { ...extra, ...(kept ? { kept } : {}) };
  return ctx.page({
    h1: spec.h1(name),
    section: SECTION,
    narrow: true,
    line,
    ...(extra.status ? { status: extra.status } : {}),
    body: html`${box ? focusBox(box) : ""}${errorSummary(problems)}${confirmBody({
      consequences: spec.body(name, d),
      form: { action: P.account(a.handle, `/${spec.slug}`), csrf: ctx.csrf, token, label: spec.button, ...(spec.danger ? { danger: true } : {}), ...(spec.fields ? { fields: spec.fields(ctx, d, withKept) } : {}) },
      cancelHref: back.href,
      ...(spec.cancel ? { cancelLabel: spec.cancel } : {}),
    })}`,
  });
}

export function registerAccountConfirm(app: FastifyInstance, deps: AdminDeps): void {
  for (const spec of SPECS) {
    const path = `/admin/accounts/:handle/${spec.slug}`;
    adminRoute(app, deps, { method: "GET", path }, async (ctx) => {
      const d = await ctx.services.accounts.detail(ctx.actor, ctx.params["handle"] as PersonHandle);
      if (d === null) return notFoundPage(ctx.reply);
      return confirmPage(ctx, spec, d);
    });

    adminRoute(app, deps, { method: "POST", path, form: { fields: spec.formFields ?? [] } }, async (ctx) => {
      const handle = ctx.params["handle"] as PersonHandle;
      const token = ctx.form?.token;
      if (!token) return forbiddenPage(ctx.reply);
      const d = await ctx.services.accounts.detail(ctx.actor, handle);
      if (d === null) return notFoundPage(ctx.reply);
      const name = displayName(d.account);
      const r = await spec.run(ctx, token as FormToken, handle);
      return ctx.result(r, {
        done: (line, value) => (spec.slug === "setup-code" && value ? setupCodePage(ctx, name, value as Parameters<typeof setupCodePage>[2], true) : ctx.redirect(P.account(handle), line)),
        formPath: P.account(handle, `/${spec.slug}`),
        rerender: async (extra) => {
          const fresh = await ctx.services.accounts.detail(ctx.actor, handle);
          return fresh === null ? notFoundPage(ctx.reply) : confirmPage(ctx, spec, fresh, extra);
        },
        names: { name },
        subject: subjectOf(spec, name),
        back: { href: P.account(handle), label: ACCOUNTS.backTo(name) },
      });
    });
  }

  // Cancelling a setup code acts at once: no confirmation page and no freshness (wireframe 03).
  adminRoute(app, deps, { method: "POST", path: "/admin/accounts/:handle/setup-code/cancel" }, async (ctx) => {
    const handle = ctx.params["handle"] as PersonHandle;
    const token = ctx.form?.token;
    if (!token) return forbiddenPage(ctx.reply);
    const d = await ctx.services.accounts.detail(ctx.actor, handle);
    if (d === null) return notFoundPage(ctx.reply);
    const name = displayName(d.account);
    const r = await ctx.services.accounts.cancelSetupCode(ctx.actor, token as FormToken, handle);
    return ctx.result(r, {
      done: (line) => ctx.redirect(P.account(handle), line),
      formPath: P.account(handle),
      rerender: (extra) => ctx.page({ h1: name, section: SECTION, narrow: true, ...(extra.status ? { status: extra.status } : {}), body: html`${extra.box ? focusBox(extra.box) : ""}${actions(html`<a class="button secondary" href="${P.account(handle)}">${ACCOUNTS.backTo(name)}</a>`)}` }),
      names: { name },
      subject: name,
      back: { href: P.account(handle), label: ACCOUNTS.backTo(name) },
    });
  });
}
