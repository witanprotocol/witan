// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// What every Brain page shares (spec/brain-page.md): the checks before a request may name anything, the page request of the person alone, and how a page is sent.
import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import { SESSION_COOKIE, type PageSession, type Sessions } from "../auth/sessions.js";
import { ContextRejected, ContextUnavailable } from "../authz/context.js";
import { establishPageContext, type PageCtx } from "../authz/page.js";
import type { Clock } from "../clock.js";
import { makeIntegrityReporter } from "../items/integrity.js";
import { openScopeNames } from "../items/sealing.js";
import { overtaken, type ToolDeps } from "../tools/shared.js";
import { html, showText, type Html } from "./html.js";
import { forbiddenPage, listNotOpenedPage, notFoundPage, notOpenedPage, page, sendHtml } from "./layout.js";
import { pageOpener, type PageOpener } from "./page-open.js";
import { humanRoute } from "./pages.js";
import { HOME, isBackground, isOwnNavigation, isPreload, saysNoSite } from "./opened-by.js";
import { PersonRate } from "./person-rate.js";
import { shellFor } from "./shell.js";
import { csrfOk, issueCsrf } from "./signin.js";

export interface BrainDeps {
  sessions: Sessions;
  clock: Clock;
  tools: ToolDeps;
  /** The address of this server, so a link a writer gave cannot pass for one that leads outside. */
  publicBaseUrl: URL;
  log?: (m: string) => void;
}

/** `home` shows numbers only. `list` is a list, a search or a further page of links; `note` is the address of one version. */
export type BrainKind = "home" | "list" | "note";

/** What a page shows once the request's own connection is back in the pool. */
export interface BrainView {
  title: string;
  body: (csrf: string) => Html;
  status?: number;
}

/** An address of this server to go to instead. */
export interface BrainGoTo {
  goTo: string;
}
type Answer = BrainView | BrainGoTo | null;
type Prepare = (req: FastifyRequest, session: PageSession) => Promise<(() => void) | undefined>;

export interface BrainRequest {
  ctx: PageCtx;
  session: PageSession;
  /** Work for after the page's connection went back: the records of integrity failures. */
  laters: Array<() => Promise<void>>;
}

/** Home, after a search that sign-in stopped: the only form of these pages. The text is not kept, so Home says that the search did not run (REQ-BRAIN-007). */
const SEARCH_STOPPED = `${HOME}?search=stopped`;
/** Whether Home was reached that way; a link of another site does not show the line. */
export const searchStopped = (req: FastifyRequest): boolean => req.url === SEARCH_STOPPED && isOwnNavigation(req);

export class BrainPages {
  readonly open: PageOpener;
  readonly report: ReturnType<typeof makeIntegrityReporter>;
  readonly #rate: PersonRate;
  /** Home records nothing and is the way back from everything, so it has an allowance of its own, twice as large. */
  readonly #homeRate: PersonRate;

  constructor(readonly deps: BrainDeps) {
    this.report = makeIntegrityReporter({ pool: deps.tools.context.pool, ring: deps.tools.ring, clock: deps.clock });
    this.open = pageOpener(deps.tools, this.report);
    this.#rate = new PersonRate(deps.clock);
    this.#homeRate = new PersonRate(deps.clock, 2);
  }

  /**
   * Registers one Brain page. Every one goes through `#serve`, and every answer says `private, no-store`. `prepare` does slow work before the page takes a
   * database connection, the wait for a turn last; what it returns ends that turn.
   */
  route(app: FastifyInstance, method: "GET" | "POST", path: string, kind: BrainKind, view: (r: BrainRequest, req: FastifyRequest) => Promise<Answer>, prepare?: Prepare): void {
    humanRoute(app, { method, path, session: "page", privateCache: true }, async (req, reply) => this.#serve(req, reply, kind, (r) => view(r, req), prepare));
  }

  /**
   * Answers one request: the checks that do not depend on what it names, then `view` with the person's own page request. `view` returns null for what the person
   * may not see, whatever the reason: one answer, the same as for a random ID (REQ-BRAIN-010). Any failure is the one "unavailable" page.
   */
  async #serve(req: FastifyRequest, reply: FastifyReply, kind: BrainKind, view: (r: BrainRequest) => Promise<Answer>, prepare?: Prepare): Promise<FastifyReply> {
    if (kind !== "home" && isPreload(req)) return notOpenedPage(reply);
    if (kind === "list" && req.method === "GET" && saysNoSite(req)) return listNotOpenedPage(reply);
    if (kind === "list" && req.method === "GET" && !isOwnNavigation(req)) return reply.code(303).header("location", HOME).send();
    if (kind !== "home" && isBackground(req)) return notOpenedPage(reply);
    const signedIn = (): Promise<PageSession | null> => this.deps.sessions.getPageSession(req.cookies[SESSION_COOKIE] ?? "");
    const toSignin = (): FastifyReply => reply.code(303).header("location", `/signin?return_to=${encodeURIComponent(req.method === "GET" ? req.url : SEARCH_STOPPED)}`).send();
    const session = await signedIn();
    if (!session) return toSignin();
    if (req.method === "POST" && !csrfOk(req)) return forbiddenPage(reply);
    // Sending a search shows nothing yet: the page of its results counts.
    if (!(kind === "home" || req.method === "POST" ? this.#homeRate : this.#rate).take(session.handle)) {
      reply.header("retry-after", "10");
      return this.#send(reply, session, {
        title: "Too many pages",
        status: 429,
        body: () => html`<h1>Too many pages at once</h1><p>You opened many pages in a short time. Wait a few seconds, then try again.</p><p><a href="/brain">Back to Brain</a></p>`,
      });
    }
    const laters: Array<() => Promise<void>> = [];
    let ctx: PageCtx | undefined;
    let endTurn: (() => void) | undefined;
    try {
      if (prepare) {
        endTurn = await prepare(req, session);
        // That took time: a session that ended meanwhile gets no page (REQ-BRAIN-008). The page request below decides everything else from the facts of now.
        if (!(await signedIn())) return toSignin();
      }
      let shown: Answer;
      for (let again = false; ; again = true) {
        ctx = await establishPageContext(this.deps.tools.context, session.handle, session.id, { brain: kind === "home" ? "home" : "notes" });
        try {
          shown = await view({ ctx, session, laters });
          break;
        } catch (e) {
          if (!overtaken(e) || again) throw e;
          await ctx.abort();
          // As after `prepare`: the first try may have waited.
          if (!(await signedIn())) return toSignin();
        }
      }
      // The band takes connections of its own: the page's connection goes back to the pool first.
      await ctx.abort();
      if (shown !== null && "goTo" in shown) return reply.code(303).header("location", shown.goTo).send();
      return shown === null ? notFoundPage(reply) : await this.#send(reply, session, shown);
    } catch (e) {
      // A person who was disabled while the request waited is answered as somebody who is not signed in (REQ-BRAIN-008).
      if (e instanceof ContextRejected) return endTurn ? toSignin() : notFoundPage(reply);
      this.deps.log?.(`brain page unavailable: ${e instanceof ContextUnavailable ? "context" : e instanceof Error ? e.constructor.name : "unexpected"}`);
      return sendHtml(reply, 503, page("Unavailable", html`<h1>Unavailable</h1><p>Try again in a few minutes.</p><p><a href="/brain">Back to Brain</a></p>`));
    } finally {
      await ctx?.abort().catch(() => undefined);
      endTurn?.();
      for (const later of laters) await later().catch(() => undefined);
    }
  }

  async #send(reply: FastifyReply, session: PageSession, v: BrainView): Promise<FastifyReply> {
    const csrf = issueCsrf(reply);
    const shell = await shellFor(reply, session.handle, "brain", csrf);
    return sendHtml(reply, v.status ?? 200, page(v.title, v.body(csrf), { shell, brainSheet: true }));
  }
}

// --- Places -----------------------------------------------------------------------------------------------------------------------------------

/** A shared scope the person is a member of, by name. */
export interface Place {
  id: string;
  name: string;
  isOrg: boolean;
}

/** The person's places: the groups by name, then the org. */
export async function placesOf(b: BrainPages, ctx: PageCtx): Promise<Place[]> {
  const info = await ctx.scopeInfo(ctx.readScopes);
  const names = await openScopeNames(b.deps.tools.keys, ctx.client, ctx.readScopes);
  const order = new Intl.Collator("en");
  return ctx.readScopes
    .map((id): Place => ({ id, name: names.get(id) ?? "A place whose name does not open", isOrg: info.get(id)?.kind === "org" }))
    .sort((x, y) => Number(x.isOrg) - Number(y.isOrg) || order.compare(x.name, y.name) || (x.id < y.id ? -1 : 1));
}

export const placePath = (scopeId: string): string => `/brain/scopes/${scopeId}`;
export const wrotePath = (scopeId: string): string => `/brain/wrote/${scopeId}`;

/** A name or title as a page shows it, bidi isolated. */
export const nameOf = (s: string): Html => html`<bdi>${showText(s).html}</bdi>`;
/**
 * How these pages name the writer or the approver of a note: the one place that decides it. A sign-in name is never shown here (REQ-BRAIN-011, REQ-PRIN-026).
 * `names` holds the display names; whoever has none is `other`.
 */
export const personName = (handle: string, viewer: string, names: ReadonlyMap<string, string>, other = "A colleague"): Html | string => {
  const name = names.get(handle);
  return handle === viewer ? "You" : name === undefined ? other : nameOf(name);
};
/** Who can read a place, as the start of a sentence. */
export const readersOf = (p: Place): Html => (p.isOrg ? html`Everyone at ${nameOf(p.name)}` : html`Everyone in ${nameOf(p.name)}`);

// --- Shared markup ----------------------------------------------------------------------------------------------------------------------------

const icon = (paths: Html, cls = "i"): Html => html`<svg class="${cls}" viewBox="0 0 24 24" aria-hidden="true">${paths}</svg>`;
export const ICONS = {
  go: icon(html`<path d="m9 5 7 7-7 7"/>`, "i go"),
  search: icon(html`<circle cx="11" cy="11" r="7"/><path d="m20 20-4-4"/>`),
  waiting: icon(html`<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>`),
  only: icon(html`<rect x="5" y="11" width="14" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/>`),
  returned: icon(html`<path d="M9 14 4 9l5-5M4 9h10a6 6 0 0 1 0 12h-3"/>`),
  external: icon(html`<path d="M14 4h6v6M20 4l-9 9M18 14v6H4V6h6"/>`),
  warning: icon(html`<path d="M12 4 2.5 20h19ZM12 10v4M12 17v.01"/>`),
};

/** One row of a list of places: its name, a number (of notes, or of what `unit` says) and who can read it. */
export const partRow = (href: string, name: Html, n: number, about: Html, strong = false, unit = "note"): Html =>
  html`<li><a href="${href}"><strong>${name}</strong> <span class="num${strong ? " strong" : ""}"><b>${n}</b><span class="visually-hidden"> ${unit}${n === 1 ? "" : "s"}.</span></span> <span class="about-part">${about}</span>${ICONS.go}</a></li>`;

/** The places beside a list, with the current one marked. */
export function placesNav(places: readonly Place[], current: string | null): Html {
  const entry = (href: string, name: Html): Html => html`<li><a href="${href}"${href === current ? html` aria-current="page"` : ""}>${name}</a></li>`;
  return html`<nav class="places" aria-label="Parts of the brain"><ul role="list">${entry("/brain/mine", html`Mine`)}${places.map((p) => entry(placePath(p.id), nameOf(p.name)))}</ul></nav>`;
}

export const backTo = (href: string, name: Html | string): Html => html`<p class="back"><a href="${href}"><span>Back to ${name}</span></a></p>`;

/**
 * The search text travels in the body of a form only (REQ-BRAIN-007). With `places`, one of them can be chosen to look in; with `within`, the search is in that
 * place. `error` stands before the form and is tied to its field.
 */
export function searchForm(csrf: string, o: { q?: string; scope?: string; places?: readonly Place[]; within?: Place; error?: string } = {}): Html {
  const option = (value: string, label: Html | string): Html => html`<option value="${value}"${value === (o.scope ?? "") ? html` selected` : ""}>${label}</option>`;
  const label = o.within ? html`Search the notes in ${nameOf(o.within.name)}` : "Search the notes you can see";
  const where = o.within
    ? html`<input type="hidden" name="scope" value="${o.within.id}">`
    : o.places
      ? html`<div class="field in"><label for="in">Look in</label><select id="in" name="scope">${option("", "Everything you can see")}${option("mine", "Mine")}${o.places.map((p) => option(p.id, showText(p.name).html))}</select></div>`
      : "";
  return html`${o.error === undefined ? "" : html`<p class="error" role="alert" id="q-error">${o.error}</p>\n`}<form class="search" role="search" action="/brain/search" method="post"><input type="hidden" name="csrf" value="${csrf}"><div class="field"><label for="q">${label}</label><input type="search" id="q" name="q" value="${o.q ?? ""}" maxlength="1000" autocomplete="off" required${o.error === undefined ? "" : html` aria-invalid="true" aria-describedby="q-error"`}></div>${where}<button type="submit" class="find">${ICONS.search}<span>Search</span></button></form>`;
}
