// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// What the pages for hidden notes share (REQ-SEC-082): `hidden.ts` for the stewards of a note's place, `restore-requests.ts` for the stewards of the places it was built on.
// Whoever may not see one gets the page of a random reference, also for a form and before a code is asked.
import type { FastifyReply, FastifyRequest } from "fastify";
import { requireFresh } from "../accounts/fresh.js";
import { SESSION_COOKIE, type PageSession } from "../auth/sessions.js";
import { ContextRejected, failureClass } from "../authz/context.js";
import { establishPageContext, type PageCtx } from "../authz/page.js";
import { makeIntegrityReporter } from "../items/integrity.js";
import type { OfferedRestore } from "../items/restore.js";
import type { ItemBody } from "../items/sealing.js";
import { overtaken } from "../tools/shared.js";
import type { ApprovalDeps } from "./approval.js";
import { externalLink, html, showText, titleHtml, written, type Html } from "./html.js";
import { forbiddenPage, notFoundPage, page, sendHtml } from "./layout.js";
import { pageOpener, type PageOpener } from "./page-open.js";
import { restoreRequestPath } from "./refs.js";
import { shellFor } from "./shell.js";
import { csrfOk, issueCsrf } from "./signin.js";
import { dateText } from "./time.js";

export interface HiddenView {
  title: string;
  status?: number;
  body: (csrf: string) => Html;
}

/** One request with its own connection. */
export interface HiddenRequest {
  ctx: PageCtx;
  session: PageSession;
  /** Work for after the connection went back: the records of integrity failures. */
  laters: Array<() => Promise<void>>;
}

/** What a page shows of a note's text, and how many markers stand in it. */
export class Shown {
  markers = 0;
  readonly text = (s: string): Html => {
    const r = showText(s);
    this.markers += r.markers;
    return r.html;
  };
  /** The name of a place, or `other` when it does not open. */
  place(names: ReadonlyMap<string, string | undefined>, id: string, other = "a scope"): Html {
    return html`<bdi>${this.text(names.get(id) ?? other)}</bdi>`;
  }
  source(body: ItemBody): Html {
    return html`<li><strong>${titleHtml(this.text, body.title)}</strong>${written(this.text(body.content), "pre")}</li>`;
  }
  externals(body: ItemBody, base: URL): Html {
    if (body.external.length === 0) return html``;
    return html`<h2>External citations</h2>
<ul class="links">
${body.external.map((c) => html`<li>${written(externalLink(c.uri, base))}${c.title ? html` <span class="muted">${written(this.text(c.title))}</span>` : ""}</li>`)}
</ul>
`;
  }
}

/** One row of a list of requests: the two places, the day of the latest request, and nothing of the note. */
export const restoreRow = (r: OfferedRestore, now: Date, place: (id: string) => Html): Html =>
  html`<li><a href="${restoreRequestPath(r.id)}">A note for ${place(r.place)}, built on content of ${place(r.sourcePlace)}, asked for on ${dateText(r.askedAt, now)}</a></li>`;

const unavailablePage = (reply: FastifyReply): FastifyReply => sendHtml(reply, 503, page("Unavailable", html`<h1>Unavailable</h1><p>Try again in a few minutes.</p>`));
/** A change that did not finish. `again` says how the person finds out whether it did. */
const failedPage = (reply: FastifyReply, again: string): FastifyReply =>
  sendHtml(reply, 503, page("Not finished", html`<h1>Witan could not finish this</h1><p>${again} If this happens again, tell the person who runs Witan.</p><p><a href="/">Back to the start</a></p>`));
const noFactorPage = (reply: FastifyReply, what: string): FastifyReply =>
  sendHtml(reply, 403, page("Second factor needed", html`<h1>A second factor is needed</h1><p>${what} needs a second factor. Add one in your account settings, or recover your account.</p>`));

/** The answer to a form that changed something, so that no address says it to a person who did nothing. */
export const resultPage = (reply: FastifyReply, title: string, heading: string, text: Html, back: { href: string; name: string }): FastifyReply =>
  sendHtml(reply, 200, page(title, html`<h1>${heading}</h1>${text}<p><a href="${back.href}">Back to ${back.name}</a></p>`));

export class HiddenPages {
  readonly open: PageOpener;
  readonly #sessionOf: (req: FastifyRequest) => Promise<PageSession | null>;

  constructor(readonly deps: ApprovalDeps) {
    const { tools, clock, sessions } = deps;
    this.open = pageOpener(tools, makeIntegrityReporter({ pool: tools.context.pool, ring: tools.ring, clock }));
    this.#sessionOf = (req) => sessions.getPageSession(req.cookies[SESSION_COOKIE] ?? "");
  }

  /** One request on a connection of its own, which is back in the pool when this returns. */
  async #with<T>(session: PageSession, run: (r: HiddenRequest) => Promise<T>): Promise<T> {
    const laters: Array<() => Promise<void>> = [];
    let ctx: PageCtx | undefined;
    try {
      ctx = await establishPageContext(this.deps.tools.context, session.handle, session.id);
      return await run({ ctx, session, laters });
    } finally {
      await ctx?.abort().catch(() => undefined);
      for (const later of laters) await later().catch(() => undefined);
    }
  }

  /** Shows a page. `view` gives null for what the person may not see, whatever the reason. A read that another change overtook is made once more, with the session looked at again. */
  async show(req: FastifyRequest, reply: FastifyReply, view: (r: HiddenRequest) => Promise<HiddenView | null>, again = false): Promise<FastifyReply> {
    try {
      const session = await this.#sessionOf(req);
      if (!session) return reply.code(302).header("location", `/signin?return_to=${encodeURIComponent(req.url)}`).send();
      const v = await this.#with(session, view);
      if (!v) return notFoundPage(reply);
      // The band takes connections of its own.
      const csrf = issueCsrf(reply);
      return sendHtml(reply, v.status ?? 200, page(v.title, v.body(csrf), { shell: await shellFor(reply, session.handle, "approvals", csrf) }));
    } catch (e) {
      if (e instanceof ContextRejected) return notFoundPage(reply);
      if (overtaken(e) && !again) return this.show(req, reply, view, true);
      this.deps.log?.(`hidden note page unavailable: ${failureClass(e)}`);
      return unavailablePage(reply);
    }
  }

  /**
   * Answers a form. `find` says whether the person may do this now, and its null is the page of a random reference (or what `missing` gives). `act` starts when that connection is
   * back. With `code` the second factor has to be fresh first; a stale one goes to step-up and back to that address, and the form is never sent again by the server.
   */
  async act<F>(
    req: FastifyRequest,
    reply: FastifyReply,
    o: { find: (r: HiddenRequest) => Promise<F | null>; missing?: () => Promise<FastifyReply>; code?: { back: string; what: string }; act: (found: F, session: PageSession, toStepup: () => FastifyReply) => Promise<FastifyReply>; failed: string },
  ): Promise<FastifyReply> {
    if (!csrfOk(req)) return forbiddenPage(reply);
    try {
      const session = await this.#sessionOf(req);
      if (!session) return forbiddenPage(reply);
      const found = await this.#with(session, o.find);
      if (!found) return o.missing ? await o.missing() : notFoundPage(reply);
      const toStepup = (): FastifyReply => reply.code(303).header("location", `/stepup?return_to=${encodeURIComponent(o.code?.back ?? "/")}`).send();
      if (o.code) {
        const fresh = await requireFresh(session, { accounts: this.deps.accounts, guard: this.deps.guard, clock: this.deps.clock });
        if (fresh === "needs_stepup") return toStepup();
        if (fresh === "unavailable") return failedPage(reply, o.failed);
        if (fresh !== "fresh") return noFactorPage(reply, o.code.what);
      }
      return await o.act(found, session, toStepup);
    } catch (e) {
      if (e instanceof ContextRejected) return notFoundPage(reply);
      this.deps.log?.(`hidden note change unavailable: ${failureClass(e)}`);
      return failedPage(reply, o.failed);
    }
  }
}
