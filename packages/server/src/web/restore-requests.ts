// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The pages on which a steward of a place that a hidden note was built on answers whether it may come back (REQ-SEC-053, 082):
//   GET  /restore-requests                the requests that this person may answer now (no title or content: nothing is read, nothing is recorded)
//   GET  /restore-requests/:ref           one of them: the note in full, and the sources recorded in this person's place
//   POST /restore-requests/:ref/confirm   agrees for that place
//   POST /restore-requests/:ref/refuse    says no; no fresh factor, because that adds no exposure
// `:ref` is the random ID of the question. Both answers give the same page, which says nothing of what happens next.
import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import { checkSourceForPage, commitPageReads } from "../authz/page.js";
import type { PagePermit } from "../authz/permit.js";
import { allowRestore, offeredRestores, questionForPage, refuseRestore, type AnswerResult, type OfferedRestore } from "../items/restore.js";
import { openScopeNames } from "../items/sealing.js";
import { SELF_TEXT, type ApprovalDeps } from "./approval.js";
import { inFocus } from "./delete.js";
import { HiddenPages, restoreRow, resultPage, Shown, type HiddenRequest, type HiddenView } from "./hidden-page.js";
import { restoreDepsOf } from "./hidden.js";
import { html, markerNote, titleHtml, written, type Html } from "./html.js";
import { DATES_LINE, notFoundPage, notOpenedPage, steppedLine } from "./layout.js";
import { isBackground, isPreload } from "./opened-by.js";
import { fillPage, InvalidCursor, openPageCursor, sealPageCursor, type PageCursor } from "./page-cursor.js";
import { humanRoute } from "./pages.js";
import { isQuestionRef, oneValue, restoreRequestPath } from "./refs.js";

const PAGE = 25;
/** The most sources one page shows, as on the declassification page. */
const SOURCE_LIMIT = 20;
const TITLE = "Requests to bring back a note";
const CHANGED = inFocus(html`<p class="warning" role="status"><strong>Something changed since you opened this page.</strong> Your answer was not recorded. Read the page again and decide.</p>`);
const FAILED = "Open the request again. If you still see it, you can answer once more.";

export function registerRestoreRequests(app: FastifyInstance, deps: ApprovalDeps): void {
  const { tools, clock } = deps;
  const pages = new HiddenPages(deps);

  async function listView({ ctx, session }: HiddenRequest, cursorText: string | undefined): Promise<HiddenView> {
    const binding = { kind: "page:restore" as const, viewer: session.handle, sessionId: session.id, filters: {} };
    let from: PageCursor | null = null;
    if (cursorText) {
      try {
        from = openPageCursor(tools.keys, clock, binding, cursorText);
      } catch (e) {
        if (!(e instanceof InvalidCursor)) throw e;
        return { title: TITLE, body: () => html`<h1>${TITLE}</h1>
<p role="status">This page of the list is out of date. Start again from the first page.</p>
<p><a href="/restore-requests">First page</a></p>` };
      }
    }
    const all = await offeredRestores(ctx);
    const { shown, earlier, later } = await fillPage<OfferedRestore>({
      size: PAGE,
      from,
      posOf: (r) => [r.id],
      next: async (dir, pos, n) => {
        const at = pos?.[0] as string;
        const rest = pos === null ? all : dir === "after" ? all.filter((r) => r.id > at) : all.filter((r) => r.id < at).reverse();
        return rest.slice(0, n);
      },
      // Nothing of a note is opened for this list.
      open: async (rows) => new Set(rows.map((r) => r.id)),
    });
    const names = await openScopeNames(tools.keys, ctx.client, [...new Set(shown.flatMap((r) => [r.place, r.sourcePlace]))]);
    const s = new Shown();
    const items = shown.map((r) => restoreRow(r, clock.now(), (id) => s.place(names, id)));
    const link = (dir: PageCursor["dir"], r: OfferedRestore | undefined, name: string): Html => (r ? html`<a href="/restore-requests?cursor=${sealPageCursor(tools.keys, clock, binding, { dir, pos: [r.id] })}">${name}</a> ` : html``);
    return {
      title: TITLE,
      body: () => html`<h1>${TITLE}: ${String(all.length)}</h1>
${markerNote(s.markers)}${
        items.length === 0
          ? html`<p>Nothing is waiting for you.</p>`
          : html`<ul class="links">
${items}
</ul>
<p class="pager">${earlier ? link("before", shown[0], "Previous page") : ""}${later ? link("after", shown.at(-1), "Next page") : html`<span>This is the last page.</span>`}</p>
${DATES_LINE}`
      }`,
    };
  }

  humanRoute(app, { method: "GET", path: "/restore-requests", session: "page" }, async (req, reply) => {
    const cursor = (req.query as Record<string, unknown> | undefined)?.["cursor"];
    if (cursor !== undefined && typeof cursor !== "string") return notFoundPage(reply);
    return pages.show(req, reply, (r) => listView(r, cursor));
  });

  // ---- One request ---------------------------------------------------------------------------------------------------------------------------------

  async function requestView(r: HiddenRequest, id: string, notice: Html): Promise<HiddenView | null> {
    const { ctx } = r;
    const found = await questionForPage(ctx, id);
    if (!found) return null;
    const { permit, place, check, seen } = found;
    const opened = await pages.open(ctx, [permit]);
    r.laters.push(opened.later);
    const body = opened.bodies.get(permit.id);
    const ref = (await ctx.versionRefs([permit.id]))[0];
    // A damaged note cannot be answered for. The request stays.
    if (!body || !ref) return null;
    // What this answer covers: the sources to look at that are recorded in this person's place.
    const covered = check.checked.map((c) => c.split(" ") as [string, string]).filter(([, p]) => p === place).map(([v]) => v);
    const ids = covered.slice(0, SOURCE_LIMIT);
    const more = covered.length - ids.length;
    const refs = await ctx.versionRefs(ids);
    const permits = (await Promise.all(refs.map((v) => checkSourceForPage(ctx, v)))).filter((p): p is PagePermit => p !== null);
    const sources = await pages.open(ctx, permits);
    r.laters.push(sources.later);
    const names = await openScopeNames(tools.keys, ctx.client, [ref.scopeId, place]);
    const toOrg = (await ctx.scopeInfo([ref.scopeId])).get(ref.scopeId)?.kind === "org";
    // Recorded and committed before the first byte: the note under its own place with every source it draws on, shown here or not (REQ-SEC-070 item 5).
    await commitPageReads(ctx, [ref, ...refs.filter((v) => sources.bodies.has(v.id))], "content", ref);
    const s = new Shown();
    const target = s.place(names, ref.scopeId);
    const source = s.place(names, place);
    const title = titleHtml(s.text, body.title);
    const content = html`${written(s.text(body.content), "pre")}
${s.externals(body, deps.cfg.publicBaseUrl)}`;
    const items = ids.map((v) => {
      const b = sources.bodies.get(v);
      return b ? s.source(b) : html`<li>A source recorded in ${source} that is removed or that you cannot read. Its content is not shown.</li>`;
    });
    const form = (action: string, name: Html, secondary: boolean) => (csrf: string): Html => html`<form method="post" action="${restoreRequestPath(id)}/${action}">
<input type="hidden" name="csrf" value="${csrf}">
<input type="hidden" name="seen" value="${seen}">
<button type="submit"${secondary ? html` class="secondary"` : ""}>${name}</button>
</form>`;
    const allow = form("confirm", html`<span>Allow it in ${target}</span>`, false);
    const refuse = form("refuse", html`Keep it hidden`, true);
    return {
      title: "Request to bring back a note",
      ...(notice === CHANGED ? { status: 409 } : {}),
      body: (csrf) => html`${notice}<h1>Allow this note in ${target} again?</h1>
${markerNote(s.markers)}<ul>
<li>This note is hidden. It was built on content of ${source}, so a steward of ${source} is asked.</li>
<li>If you allow it, everybody in ${target} may read the text below again.${toOrg ? "" : html` ${target} then decides about this text: it can go further, even to everyone, without ${source} being asked again.`}</li>
<li>Other people may have to agree too.</li>
<li>If you say no, the note stays hidden. The steward who asked is not told.</li>
</ul>
<h2>${title}</h2>
${content}<h2>Sources recorded in ${source}</h2>
<ul class="links sources">
${items}
</ul>
${more === 0 ? "" : html`<p>${more} more ${more === 1 ? "source" : "sources"} recorded in ${source} ${more === 1 ? "is" : "are"} not in this list. If you allow the note, your answer counts for every source, also for ${more === 1 ? "this one" : "these"}.</p>\n`}${ref.writerHandle === ctx.person ? html`<p role="note" class="self"><strong>${SELF_TEXT}</strong></p>\n` : ""}<div class="decision">
${allow(csrf)}
${refuse(csrf)}
</div>
<p><a href="/approvals">Back to Approvals</a></p>`,
    };
  }

  humanRoute(app, { method: "GET", path: "/restore-requests/:ref", session: "page" }, async (req, reply) => {
    if (isPreload(req) || isBackground(req)) return notOpenedPage(reply);
    const id = (req.params as { ref: string }).ref;
    return pages.show(req, reply, async (r) => (isQuestionRef(id) ? requestView(r, id, inFocus(steppedLine(req.query, "Now choose Allow it, or Keep it hidden."))) : null));
  });

  /** The same checks for both answers: who still may answer, and that the note opens. Everybody else gets the page of a random reference before a code is asked. */
  const find = async (r: HiddenRequest, id: string): Promise<true | null> => {
    const found = isQuestionRef(id) ? await questionForPage(r.ctx, id) : null;
    if (!found) return null;
    const opened = await pages.open(r.ctx, [found.permit]);
    r.laters.push(opened.later);
    return opened.bodies.has(found.permit.id) || null;
  };

  const answered = (req: FastifyRequest, reply: FastifyReply, id: string, out: AnswerResult, toStepup: () => FastifyReply): FastifyReply | Promise<FastifyReply> => {
    if (out.kind === "recorded") return resultPage(reply, "Answer recorded", "Your answer is recorded", html`<p>Witan does not say what happens next.</p>`, { href: "/approvals", name: "Approvals" });
    if (out.why === "not_fresh") return toStepup();
    if (out.why === "changed") return pages.show(req, reply, (r) => requestView(r, id, CHANGED));
    return notFoundPage(reply);
  };

  humanRoute(app, { method: "POST", path: "/restore-requests/:ref/confirm", session: "page" }, async (req, reply) => {
    const id = (req.params as { ref: string }).ref;
    const seen = oneValue(req.body, "seen");
    const restore = restoreDepsOf(deps, pages);
    return pages.act(req, reply, {
      find: async (r) => (seen === null ? null : find(r, id)),
      code: { back: restoreRequestPath(id), what: "Allowing a hidden note again" },
      failed: FAILED,
      act: async (_found, session, toStepup) => {
        if (!restore || seen === null) throw new Error("this server has no transitions");
        return answered(req, reply, id, await allowRestore(restore, { questionId: id, seen, session }), toStepup);
      },
    });
  });

  humanRoute(app, { method: "POST", path: "/restore-requests/:ref/refuse", session: "page" }, async (req, reply) => {
    const id = (req.params as { ref: string }).ref;
    const restore = restoreDepsOf(deps, pages);
    return pages.act(req, reply, {
      find: (r) => find(r, id),
      failed: FAILED,
      act: async (_found, session, toStepup) => {
        if (!restore) throw new Error("this server has no transitions");
        return answered(req, reply, id, await refuseRestore(restore, { questionId: id, session }), toStepup);
      },
    });
  });
}
