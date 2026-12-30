// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The admin route wrapper (plan Task 1; REQ-ADM-001, 002, 004, REQ-SEC-082 items 1 to 4). Every admin route is registered through `adminRoute`, which sorts the
// request into one class BEFORE it looks at the path's identifier, and answers every class that is not an admin with one fixed answer (Uma I1):
//   signed out + GET   302 to /signin?return_to=<path>          signed out + POST   the existing forbiddenPage
//   binding / recovery redirect to that session's own page       signed in, not an enabled admin   the one fixed page
// An admin's POST is checked for its anti-CSRF value and parsed once (`parseForm`) before the handler, and so before any form token is looked up.
import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import {
  type AdminActor,
  type AdminResult,
  type AdminServices,
  type DoneKey,
  type DraftKey,
  type FieldErrorKey,
  type FieldName,
  type FormKind,
  type FormToken,
  type KeptInput,
  type Warned,
  DONE_KEYS,
} from "../../admin/api.js";
import { AdminAbort } from "../../admin/commit.js";
import { KeyServiceUnavailable } from "../../crypto/key-service.js";
import { ListUnavailable } from "../../directory/list.js";
import { SESSION_COOKIE } from "../../auth/sessions.js";
import { html, type Html } from "../html.js";
import { failurePage, forbiddenPage, notFoundPage, page, sendHtml } from "../layout.js";
import { humanRoute } from "../pages.js";
import { csrfOk, issueCsrf } from "../signin.js";
import { whenText } from "../time.js";
import type { AdminDeps } from "./index.js";
import { refusalBody } from "./components.js";
import { COMMON, DONE, FIXED, FORM_LINE, REFUSAL, SHELL, STALE, type NavKey, type RefusalNames } from "./copy.js";
import { parseForm, type FormSpec, type ParsedForm } from "./form-body.js";
import { adminBanners, adminPage } from "./shell.js";

/** The only identifiers a path may carry (REQ-ADM-004): a person handle, a group ID, a scope ID, an agent registry entry's reference and a signing key ID. */
export const ADMIN_PATH_PARAMS = ["handle", "groupId", "scopeId", "entryRef", "keyId"] as const;
/** The shape every such identifier must have; anything else is the same not-found response as an unknown one (REQ-SEC-082 item 4). */
const ID_SHAPE = /^[A-Za-z0-9_-]{1,80}$/;

/** Refuses at registration a path that is not under /admin or carries a parameter other than the five above. */
export function checkAdminPath(path: string): void {
  if (path !== "/admin" && !path.startsWith("/admin/")) throw new Error(`not an admin path: ${path}`);
  for (const m of path.matchAll(/:([A-Za-z]+)/g)) {
    if (!(ADMIN_PATH_PARAMS as readonly string[]).includes(m[1] as string)) throw new Error(`admin path parameter not allowed (REQ-ADM-004): ${path}`);
  }
}

/** What a page renders again after a refused or changed post, or for a warning step. */
export interface PageExtra {
  /** The "changed while you were looking" or "already sent" box that takes focus. */
  box?: string;
  errors?: Partial<Record<FieldName, FieldErrorKey>>;
  kept?: KeptInput;
  confirm?: Warned & { token: FormToken; draftKey: DraftKey };
  /** The line above the form after a step-up round trip. */
  line?: FormLine;
  status?: number;
}

export type FormLine = "stepped" | "draft_expired";

export interface PageOptions {
  h1: string;
  section: NavKey;
  body: Html;
  narrow?: boolean;
  status?: number;
  /** A line before the page (a form line, never a result). */
  line?: FormLine | undefined;
  /** More about the result, after the done line; shown only with one. */
  doneNote?: Html | undefined;
  /** A page script of the assets folder. */
  script?: string;
  /** The page shows something once: the mark is not a link. */
  showsOnce?: boolean;
}

export interface AdminCtx {
  req: FastifyRequest;
  reply: FastifyReply;
  actor: AdminActor;
  services: AdminServices;
  deps: AdminDeps;
  params: Record<string, string>;
  /** The request path without its query. */
  path: string;
  query: Record<string, unknown>;
  /** The parsed body of a POST (null for a GET, and for the page a stale answer shows, which never holds the values of the stale submission). */
  form: ParsedForm | null;
  /** The anti-CSRF value for the forms of this response. */
  csrf: string;
  /** Renders a page in the shell. */
  page(o: PageOptions): Promise<FastifyReply>;
  /** A page that holds only a heading, a sentence and one way on. It is bare (no band): it is a refusal. */
  fixed(status: number, h1: string, message: string, next: { href: string; label: string }): Promise<FastifyReply>;
  /** 303 to a path, with the done key as the only query when there is one. */
  redirect(to: string, done?: DoneKey): FastifyReply;
  /**
   * The draft a step-up kept for this form, its kind and object: the kept values, and the line to show (`stepped`, or `draft_expired` when `?draft=`
   * names none for this form). When the object changed since the draft was submitted, by what `token` (the one the page shows) is bound to, there are no
   * values and no line, only the box that says `subject` changed: every page shows it as its own (REQ-ADM-005 item 6). No form: the page takes no draft.
   * On a POST there is no draft, but the same check on the submitted form: when the object changed since, this throws, and `again` answers as stale.
   */
  draft(form?: { kind: FormKind; objectRef: string; token: FormToken | undefined; subject: string }): Promise<{ kept?: KeptInput; line?: FormLine; box?: string }>;
  /**
   * Shows a submitted form again with the admin's own entries, for them to correct; answers as stale at once when the object changed since the form was
   * shown, so that no page asks for a correction to a form that can no longer be saved (REQ-SEC-049).
   */
  again<T>(extra: PageExtra, h: ResultHandlers<T>): Promise<FastifyReply>;
  /** Maps an `AdminResult` to its page (Uma 7.3). */
  result<T>(r: AdminResult<T>, h: ResultHandlers<T>): Promise<FastifyReply>;
}

export interface ResultHandlers<T> {
  done: (line: DoneKey, value: T | undefined) => FastifyReply | Promise<FastifyReply>;
  /** The GET path of the form, where a step-up returns to. */
  formPath: string;
  /** Renders the object's own page (or the form) again. */
  rerender: (extra: PageExtra) => Promise<FastifyReply>;
  /** What a refusal names, and the subject of "changed while you were looking". */
  names?: RefusalNames;
  subject?: string;
  /** Where a refusal page leads. */
  back?: { href: string; label: string };
}

export interface AdminRouteSpec {
  method: "GET" | "POST";
  path: string;
  /** The fields of a POST (every POST is form-only, BP-44). */
  form?: FormSpec;
}

export type AdminHandler = (ctx: AdminCtx) => FastifyReply | Promise<FastifyReply>;

// By class: KeyServiceUnavailable sets no name of its own, so a check by name never matched it; a read model that meets a record it cannot open in an
// outage ends with the unavailable abort, which only runAdminAction catches, and the account list (the last-admin count) with ListUnavailable (REQ-CRYPT-034).
const isUnavailable = (e: unknown): boolean =>
  e instanceof KeyServiceUnavailable ||
  e instanceof ListUnavailable ||
  (e instanceof AdminAbort && e.result.kind === "unavailable") ||
  (e instanceof Error && e.name === "Unavailable");

const pathOf = (req: FastifyRequest): string => req.url.split("?")[0] ?? "/admin";

/** Thrown by `ctx.draft` on a POST when the object of the submitted form changed; only `ctx.again` catches it. */
class FormMoved extends Error {}

/** Where to sign in and come back to: only the path, never a query (it could carry a draft key). */
const signinFor = (path: string): string => `/signin?return_to=${encodeURIComponent(path)}`;

export function adminRoute(app: FastifyInstance, deps: AdminDeps, spec: AdminRouteSpec, handler: AdminHandler): void {
  checkAdminPath(spec.path);
  if (deps.fakeResolver && !deps.testBuild) throw new Error("a fake admin resolver is allowed only in the test build");
  const post = spec.method === "POST";
  humanRoute(app, { method: spec.method, path: spec.path, session: "page", ...(post ? { formOnly: true as const } : {}) }, async (req, reply) => {
    const path = pathOf(req);
    const noCache = (r: FastifyReply): FastifyReply => r.header("cache-control", "no-store").header("referrer-policy", "no-referrer");
    try {
      // Class first, before the identifier of the path is looked at (REQ-SEC-082 items 2 and 3).
      const cookie = req.cookies[SESSION_COOKIE] ?? "";
      const access = cookie === "" ? ({ kind: "signed_out" } as const) : await deps.services.access(cookie);
      switch (access.kind) {
        case "signed_out":
          return post ? forbiddenPage(reply) : noCache(reply.code(302).header("location", signinFor(path))).send();
        case "binding":
          return noCache(reply.code(302).header("location", "/account/factors?notice=admin")).send();
        case "recovery":
          return noCache(reply.code(302).header("location", "/recover?notice=admin")).send();
        case "not_admin":
          return notAdminPage(reply);
        case "unavailable":
          return unavailablePage(reply);
        case "admin":
          break;
      }
      // REQ-ADM-002: every response to an admin from here on, a download and a redirect included, is no-store and no-referrer (Rex, Cass M1).
      noCache(reply);
      const params = (req.params ?? {}) as Record<string, string>;
      if (Object.values(params).some((v) => !ID_SHAPE.test(v))) return notFoundPage(reply);
      let form: ParsedForm | null = null;
      if (post) {
        if (!csrfOk(req)) return forbiddenPage(reply);
        form = parseForm(req.body, spec.form ?? {});
        if (form === null) {
          const f = FIXED.unreadableForm;
          return sendHtml(reply, 400, page(f.h1, html`<h1>${f.h1}</h1><p>${f.text}</p><p><a href="/admin">${COMMON.backToOverview}</a></p>`), { adminHeaders: true });
        }
      }
      return await handler(makeCtx(req, reply, deps, access.actor, params, path, form));
    } catch (e) {
      if (isUnavailable(e)) return unavailablePage(reply);
      req.log.error({ err: e instanceof Error ? e.name : "error" }, "admin page failed");
      return failurePage(reply, 500, false);
    }
  });
}

/** The one fixed answer for a person who is signed in and is not an enabled admin (REQ-SEC-082 item 2). */
export function notAdminPage(reply: FastifyReply): FastifyReply {
  const f = FIXED.notAdmin;
  return sendHtml(reply, 403, page(f.h1, html`<h1>${f.h1}</h1><p>${f.text}</p><p><a href="/">${COMMON.back}</a></p>`), { adminHeaders: true });
}

export function unavailablePage(reply: FastifyReply): FastifyReply {
  const f = FIXED.unavailable;
  return sendHtml(reply, 503, page(f.h1, html`<h1>${f.h1}</h1><p>${f.text}</p><p><a href="/">${COMMON.back}</a></p>`), { adminHeaders: true });
}

function makeCtx(req: FastifyRequest, reply: FastifyReply, deps: AdminDeps, actor: AdminActor, params: Record<string, string>, path: string, form: ParsedForm | null): AdminCtx {
  const services = deps.services;
  const query = (req.query ?? {}) as Record<string, unknown>;
  const csrf = issueCsrf(reply);

  const doneLine = (note: Html | undefined): Html => {
    const k = query["done"];
    return typeof k === "string" && (DONE_KEYS as readonly string[]).includes(k) ? html`<p class="success" role="status">${DONE[k as DoneKey]}${note ? html` ${note}` : ""}</p>\n` : html``;
  };
  const formLine = (key: FormLine | undefined): Html =>
    key ? html`<p class="${key === "stepped" ? "success" : "notice"}" role="status">${FORM_LINE[key]}</p>\n` : html``;

  const ctx: AdminCtx = {
    req,
    reply,
    actor,
    services,
    deps,
    params,
    path,
    query,
    form,
    csrf,
    async page(o) {
      const [banners, shell] = await Promise.all([services.banners(), services.changeStatus(actor)]);
      const body = adminPage({
        h1: o.h1,
        section: o.section,
        body: o.body,
        ...(o.narrow ? { narrow: true } : {}),
        ...(o.script ? { script: o.script } : {}),
        ...(o.showsOnce ? { showsOnce: true } : {}),
        banners,
        status: shell.status,
        signedInAs: shell.name,
        csrf,
        path,
        lines: html`${doneLine(o.doneNote)}${formLine(o.line)}`,
        ...(o.line === "stepped" ? { focusH1: true } : {}),
      });
      return sendHtml(reply, o.status ?? 200, body, { adminHeaders: true });
    },
    async fixed(status, h1, message, next) {
      // A refusal is a bare page, like every other refusal: no band, no section row, and the admin page's headers. It still carries the test-build and
      // write-pause banners, which every admin screen must (REQ-ADM-006), and its title is an admin page's, like the page it answers (Uma).
      const banners = await services.banners();
      return sendHtml(reply, status, page(h1, html`<h1>${h1}</h1>${refusalBody(message, next)}`, { before: adminBanners(banners), fullTitle: SHELL.title(h1) }), { adminHeaders: true });
    },
    redirect(to, done) {
      return reply.code(303).header("location", done ? `${to}?done=${done}` : to).header("cache-control", "no-store").send();
    },
    async draft(target) {
      // A POST answers with its own page: a draft is only ever refilled by the GET after a step-up.
      if (req.method === "POST") {
        const posted = ctx.form?.token as FormToken | undefined;
        if (!target?.token || !posted) return {};
        const { subject: _subject, ...shown } = target;
        if (await services.moved(actor, { ...shown, token: target.token, posted })) throw new FormMoved();
        return {};
      }
      const key = query["draft"];
      const stepped = query["stepped"] === "1";
      if (typeof key !== "string" || key === "") return stepped ? { line: "stepped" } : {};
      // A page with no form of its own takes no draft: a key on it is another form's.
      const kept = target ? await services.draft(actor, key as DraftKey, { kind: target.kind, objectRef: target.objectRef, token: target.token }) : null;
      if (kept === null) return { line: "draft_expired" };
      if (kept === "changed") return target ? { box: STALE.changed(target.subject) } : {};
      return stepped ? { kept, line: "stepped" } : { kept };
    },
    async again(extra, h) {
      try {
        return await h.rerender(extra);
      } catch (e) {
        if (!(e instanceof FormMoved)) throw e;
        return ctx.result({ kind: "stale", why: "changed" }, h);
      }
    },
    async result(r, h) {
      const back = h.back ?? { href: "/admin", label: COMMON.backToOverview };
      switch (r.kind) {
        case "done":
          return h.done(r.line, r.value);
        case "stepup":
          return reply
            .code(303)
            .header("location", `/stepup?return_to=${encodeURIComponent(h.formPath)}&draft=${encodeURIComponent(r.draftKey)}`)
            .header("cache-control", "no-store")
            .send();
        case "held": {
          const f = FIXED.held(whenText(new Date(r.until)));
          return ctx.fixed(403, f.h1, f.text, back);
        }
        case "no_factor":
          return ctx.fixed(403, FIXED.noFactor.h1, FIXED.noFactor.text, { href: "/account/factors", label: "Add a second factor" });
        case "confirm":
          return h.rerender({ confirm: r });
        case "invalid":
          return ctx.again({ errors: r.fields, kept: r.input, status: 400 }, h);
        case "stale":
          // The page shows the current state, never the values of the stale submission (REQ-SEC-049, REQ-AUTHZ-044 item 6.3).
          ctx.form = null;
          return h.rerender({ box: r.why === "used" ? STALE.used : STALE.changed(h.subject ?? "This page"), status: 409 });
        case "forbidden":
          return forbiddenPage(reply);
        case "not_admin":
          return notAdminPage(reply);
        case "refused": {
          const f = REFUSAL[r.reason](h.names ?? {});
          return ctx.fixed(409, f.h1, f.text, back);
        }
        case "unavailable":
          return unavailablePage(reply);
      }
    },
  };
  return ctx;
}
