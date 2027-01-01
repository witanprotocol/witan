// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The declassification page (REQ-SEC-037, 030, 027 item 4, 028 item 5, 029, 048, REQ-AUTHZ-002, 022, REQ-CRYPT-025): a steward of a recorded scope reads a
// proposal that carries content of that scope and confirms that it may reach the target scope.
//   GET  /declassifications          the requests offered to this person now (no title or content: nothing is read, nothing is recorded)
//   GET  /declassifications/:ref     one request: the proposal in full, the target scope's name, the sources recorded in this scope
//   POST /declassifications/:ref/confirm   confirms that one requirement (`items/declassify.ts`)
//   POST /declassifications/:ref/reject    rejects it, which rejects the proposal (`items/reject.ts`); no reason, no fresh window (REQ-SEC-048)
// `:ref` is the request's own random ID. The version ID and the proposal reference are on no URL; the proposal reference travels in the form only, to bind the
// confirm to the proposal as it was shown (REQ-SEC-029). A person to whom the request is not offered (not a qualifying steward, or no such request) gets the
// response of a random reference, byte for byte, on the page and on the confirm (REQ-SEC-028 item 5). The read of a proposal is recorded under its target
// scope, with all its sources, and committed before the first byte (Kai PI12, REQ-SEC-070 item 5); no tool returns it to the source steward (REQ-AUTHZ-002). The target's name is shown here, also to a
// steward who is not its member, because the decision means nothing without it (REQ-SEC-037; it is shown to no tool).
import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import type { Audit } from "../audit/index.js";
import { requireFresh } from "../accounts/fresh.js";
import type { Guard } from "../accounts/guard.js";
import type { AccountRecordStore } from "../accounts/store.js";
import { SESSION_COOKIE, type PageSession, type Sessions } from "../auth/sessions.js";
import { checkSourceForPage, checkVersionForPage, commitPageReads, establishPageContext, type PageCtx } from "../authz/page.js";
import { ContextRejected, ContextUnavailable } from "../authz/context.js";
import type { PagePermit, VersionRef } from "../authz/permit.js";
import type { Clock } from "../clock.js";
import type { Config } from "../config.js";
import { isOwnProposal, offeredTo, removedAmong, removedSourceWalk, storedSnapshot, type OfferedRequest } from "../items/declass.js";
import { confirmDeclassification } from "../items/declassify.js";
import { storedListedScopes } from "../items/listed.js";
import { rejectDeclassification } from "../items/reject.js";
import { makeIntegrityReporter } from "../items/integrity.js";
import { openScopeNames, type ItemBody } from "../items/sealing.js";
import { overtaken, type ToolDeps } from "../tools/shared.js";
import { externalLink, html, markerNote, showText, titleHtml, written, type Html } from "./html.js";
import { doneLine, forbiddenPage, notFoundPage, notOpenedPage, page, sendHtml, steppedLine } from "./layout.js";
import { fillPage, InvalidCursor, openPageCursor, sealPageCursor, type PageCursor } from "./page-cursor.js";
import { pageOpener } from "./page-open.js";
import { shellFor } from "./shell.js";
import { isBackground, isPreload } from "./opened-by.js";
import { humanRoute } from "./pages.js";
import { declassPath, isProposalRef, isRequirementRef, oneValue } from "./refs.js";
import { csrfOk, issueCsrf } from "./signin.js";

export interface DeclassifyPageDeps {
  cfg: Config;
  sessions: Sessions;
  accounts: AccountRecordStore;
  guard: Guard;
  clock: Clock;
  tools: ToolDeps;
  audit: Pick<Audit, "beginFloor" | "append" | "afterCommit" | "newActionId">;
  log?: (m: string) => void;
}

/** The most sources one page shows (a proposal can have many; the page is a decision, not an index). */
const SOURCE_LIMIT = 20;
/** One page of the request list (Uma F11). */
const PAGE = 25;

const unavailablePage = (reply: FastifyReply): FastifyReply => sendHtml(reply, 503, page("Unavailable", html`<h1>Unavailable</h1><p>Try again in a few minutes.</p>`));
const noLongerPage = (reply: FastifyReply): FastifyReply =>
  sendHtml(reply, 409, page("No longer available", html`<h1>No longer available</h1><p>This request can no longer be confirmed from this page. Nothing was changed.</p><p><a href="/declassifications">Back to the requests</a></p>`));

interface SourceLine {
  /** The opened source, or `null` for one that is removed or that the human cannot read: then only the recorded scope is shown. */
  body: ItemBody | null;
}

/** Why a scope is asked when it is a listed one (REQ-SEC-084 item 6): the writer saw titles there, or, with a source of the kind `request`, may have. */
type Titles = "seen" | "or request" | null;

export function registerDeclassifications(app: FastifyInstance, deps: DeclassifyPageDeps): void {
  const { sessions, tools, clock } = deps;
  const sessionOf = (req: FastifyRequest): Promise<PageSession | null> => sessions.getPageSession(req.cookies[SESSION_COOKIE] ?? "");
  const toSignin = (req: FastifyRequest, reply: FastifyReply): FastifyReply => reply.code(302).header("location", `/signin?return_to=${encodeURIComponent(req.url)}`).send();
  const reportIntegrity = makeIntegrityReporter({ pool: tools.context.pool, ring: tools.ring, clock });
  const open = pageOpener(tools, reportIntegrity);

  async function contextFor(reply: FastifyReply, session: PageSession): Promise<PageCtx | null> {
    try {
      return await establishPageContext(tools.context, session.handle, session.id);
    } catch (e) {
      if (e instanceof ContextRejected) notFoundPage(reply);
      else {
        deps.log?.(`declassification page unavailable: ${e instanceof ContextUnavailable ? "context" : "unexpected"}`);
        unavailablePage(reply);
      }
      return null;
    }
  }

  // ---- The requests offered ----------------------------------------------------------------------------------------------------------------------

  humanRoute(app, { method: "GET", path: "/declassifications", session: "page" }, async (req, reply) => {
    const session = await sessionOf(req);
    if (!session) return toSignin(req, reply);
    const cursorText = (req.query as Record<string, unknown> | undefined)?.["cursor"];
    if (cursorText !== undefined && typeof cursorText !== "string") return notFoundPage(reply);
    const ctx = await contextFor(reply, session);
    if (!ctx) return reply;
    try {
      // REQ-WRT-029: the offer rule first, then 25 a page in the order of the request IDs, with a sealed cursor bound to the page session; no filters.
      const binding = { kind: "page:declassify" as const, viewer: session.handle, sessionId: session.id, filters: {} };
      let from: PageCursor | null = null;
      if (cursorText) {
        try {
          from = openPageCursor(tools.keys, clock, binding, cursorText);
        } catch (e) {
          if (!(e instanceof InvalidCursor)) throw e;
          // The band takes connections of its own: the page's connection goes back to the pool first.
          await ctx.abort().catch(() => undefined);
          return sendHtml(reply, 200, page("Declassification requests", html`<h1>Requests to declassify</h1>
<p role="status">This page of the list is out of date. Start again from the first page.</p>
<p><a href="/declassifications">First page</a></p>`, { shell: await shellFor(reply, session.handle, "approvals", issueCsrf(reply)) }));
        }
      }
      const all = (await offeredTo(ctx.client, session.handle)).sort((x, y) => (x.id < y.id ? -1 : x.id > y.id ? 1 : 0));
      const filled = await fillPage<OfferedRequest>({
        size: PAGE,
        from,
        posOf: (r) => [r.id],
        next: async (dir, pos, n) => {
          const rest = pos === null ? all : dir === "after" ? all.filter((r) => r.id > (pos[0] as string)) : all.filter((r) => r.id < (pos[0] as string)).reverse();
          return rest.slice(0, n);
        },
        // Nothing of a version is opened for this list.
        open: async (rows) => new Set(rows.map((r) => r.id)),
      });
      const offered = filled.shown;
      const first = offered[0];
      const last = offered[offered.length - 1];
      const prev = filled.earlier && first ? html`<a href="/declassifications?cursor=${sealPageCursor(tools.keys, clock, binding, { dir: "before", pos: [first.id] })}">Previous page</a> ` : "";
      const next = filled.later && last ? html`<a href="/declassifications?cursor=${sealPageCursor(tools.keys, clock, binding, { dir: "after", pos: [last.id] })}">Next page</a>` : html`<span>This is the last page.</span>`;
      const names = await openScopeNames(tools.keys, ctx.client, [...new Set(offered.flatMap((r) => [r.recordedScopeId, r.targetScopeId]))]);
      let markers = 0;
      const show = (s: string): Html => {
        const r = showText(s);
        markers += r.markers;
        return r.html;
      };
      const items = offered.map(
        (r) => html`<li><a href="${declassPath(r.id)}">Content of <bdi>${show(names.get(r.recordedScopeId) ?? "a scope")}</bdi>, proposed for <bdi>${show(names.get(r.targetScopeId) ?? "another scope")}</bdi></a></li>`,
      );
      // Nothing of a version is read here, so nothing is recorded.
      await ctx.abort().catch(() => undefined);
      const shell = await shellFor(reply, session.handle, "approvals", issueCsrf(reply));
      sendHtml(reply, 200, page("Declassification requests", html`<h1>Requests to declassify: ${String(all.length)}</h1>
${doneLine(req.query)}${markerNote(markers)}${items.length === 0 ? html`<p>Nothing is waiting for you.</p>` : html`<ul class="links">
${items}
</ul>
<p class="pager">${prev}${next}</p>`}`, { shell }));
    } catch (e) {
      deps.log?.(`declassification list unavailable: ${e instanceof Error ? e.constructor.name : "unexpected"}`);
      unavailablePage(reply);
    } finally {
      await ctx.abort().catch(() => undefined);
    }
    return reply;
  });

  // ---- One request -------------------------------------------------------------------------------------------------------------------------------

  /** The request of this ID if it is offered to this person now, and the setting that makes its proposal readable to this connection and no other. */
  async function offeredRequest(ctx: PageCtx, id: string): Promise<OfferedRequest | null> {
    const found = (await offeredTo(ctx.client, ctx.person)).find((r) => r.id === id);
    if (!found) return null;
    // Set only now, after the qualification check above (Kai PI11): the connection may read the proposal of this one recorded scope.
    await ctx.client.query("select set_config('witan.declass_scope', $1, true)", [found.recordedScopeId]);
    return found;
  }

  /**
   * The sources this confirmation covers (REQ-SEC-037, 059), recorded in this steward's scope: the effective source set and what the removed-source walk reaches,
   * and no other entry of the chain. The ones the human may read are shown in full, the others as removed.
   */
  async function sourcesOf(ctx: PageCtx, offered: OfferedRequest): Promise<{ items: SourceLine[]; refs: VersionRef[]; titles: Titles; later: () => Promise<void> }> {
    const rows = await storedSnapshot(ctx.client, offered.versionId);
    const reached = removedSourceWalk(rows, await removedAmong(ctx.client, rows.map((r) => r.versionId)));
    const ids = reached.filter((r) => r.recordedScopeId === offered.recordedScopeId).map((r) => r.versionId).sort().slice(0, SOURCE_LIMIT);
    const isListed = (await storedListedScopes(ctx.client, offered.versionId)).includes(offered.recordedScopeId);
    const titles: Titles = !isListed ? null : rows.some((r) => r.kind === "request") ? "or request" : "seen";
    const refs = await ctx.versionRefs(ids);
    const permits = (await Promise.all(refs.map((r) => checkSourceForPage(ctx, r)))).filter((p): p is PagePermit => p !== null);
    const opened = await open(ctx, permits);
    return {
      items: ids.map((id) => ({ body: opened.bodies.get(id) ?? null })),
      refs: refs.filter((r) => opened.bodies.has(r.id)),
      titles,
      later: opened.later,
    };
  }

  function view(body: ItemBody, names: Map<string, string | undefined>, offered: OfferedRequest, sources: SourceLine[], csrf: string, own: boolean, toOrg: boolean, titles: Titles): Html {
    let markers = 0;
    const show = (s: string): Html => {
      const r = showText(s);
      markers += r.markers;
      return r.html;
    };
    const title = titleHtml(show, body.title);
    const content = written(show(body.content), "pre");
    const target = html`<bdi>${show(names.get(offered.targetScopeId) ?? "another scope")}</bdi>`;
    const recorded = html`<bdi>${show(names.get(offered.recordedScopeId) ?? "a scope")}</bdi>`;
    const external = body.external.map((c) => html`<li>${written(externalLink(c.uri, deps.cfg.publicBaseUrl))}${c.title ? html` <span class="muted">${written(show(c.title))}</span>` : ""}</li>`);
    const sourceItems = sources.map((s) =>
      s.body
        ? html`<li><strong>${titleHtml(show, s.body.title)}</strong>${written(show(s.body.content), "pre")}</li>`
        : html`<li>A source recorded in ${recorded} that is removed or that you cannot read. Its content is not shown.</li>`,
    );
    const why =
      titles === null
        ? html`This note was written with content from <strong>${recorded}</strong>.`
        : html`The writer saw titles of notes in <strong>${recorded}</strong>, or of their own notes that draw on ${recorded}, ${titles === "or request" ? "or was shown a request of someone else whose text may carry them, " : ""}before they wrote this note. Which titles is not kept.`;
    const note = markerNote(markers);
    // What the confirm leads to, and who decides about the text from then on (REQ-SEC-037, REQ-SEC-070 item 5).
    const next = toOrg
      ? html`If you confirm, the admins must still approve it. After that, everyone in <strong>${target}</strong> can read it.`
      : html`If you confirm, the stewards of <strong>${target}</strong> must still approve it. After that, people who cannot read ${recorded} can read it. Once you confirm, ${target} decides about this text: it can go further, even to everyone, without ${recorded} being asked again.`;
    return html`<h1>Allow content of ${recorded} into ${target}?</h1>
${note}<p>${why} ${next}</p>
<h2>${title}</h2>
${content}
${external.length > 0 ? html`<h3>External citations</h3>\n<ul class="links">\n${external}\n</ul>\n` : ""}${titles !== null && sourceItems.length === 0 ? "" : html`<h2>Sources recorded in ${recorded}</h2>
${sourceItems.length === 0 ? html`<p>None are shown.</p>` : html`<ul class="links sources">\n${sourceItems}\n</ul>`}
`}${own ? html`<p role="note" class="self"><strong>You wrote this proposal. No other steward of ${recorded} will review this declassification.</strong></p>\n` : ""}<div class="decision">
<form method="post" action="${declassPath(offered.id)}/confirm">
<input type="hidden" name="csrf" value="${csrf}">
<input type="hidden" name="requirement" value="${offered.id}">
<input type="hidden" name="proposal" value="${offered.proposalRef}">
<button type="submit">Confirm declassification</button>
</form>
<form method="post" action="${declassPath(offered.id)}/reject">
<input type="hidden" name="csrf" value="${csrf}">
<input type="hidden" name="requirement" value="${offered.id}">
<input type="hidden" name="proposal" value="${offered.proposalRef}">
<button type="submit" class="secondary">Reject and return to the writer</button>
</form>
</div>
<p><a href="/declassifications">Back to the requests</a></p>`;
  }

  const requestPage = async (req: FastifyRequest, reply: FastifyReply, again = false): Promise<FastifyReply> => {
    if (isPreload(req) || isBackground(req)) return notOpenedPage(reply);
    const session = await sessionOf(req);
    if (!session) return toSignin(req, reply);
    const id = (req.params as { ref: string }).ref;
    if (!isRequirementRef(id)) return notFoundPage(reply);
    const ctx = await contextFor(reply, session);
    if (!ctx) return reply;
    const laters: Array<() => Promise<void>> = [];
    try {
      const offered = await offeredRequest(ctx, id);
      const ref = offered ? (await ctx.versionRefs([offered.versionId]))[0] : undefined;
      const permit = offered && ref ? await checkVersionForPage(ctx, ref, "declassify", offered.recordedScopeId) : null;
      if (!offered || !ref || !permit) return notFoundPage(reply);
      // Asked while the page's own settings are still on the connection: `commitPageReads` below ends the transaction that holds them (REQ-WRT-014 item 1).
      const own = await isOwnProposal(ctx.client, offered.versionId, offered.recordedScopeId);
      const opened = await open(ctx, [permit]);
      laters.push(opened.later);
      const body = opened.bodies.get(ref.id);
      if (!body) return notFoundPage(reply);
      const sources = await sourcesOf(ctx, offered);
      laters.push(sources.later);
      const names = await openScopeNames(tools.keys, ctx.client, [offered.targetScopeId, offered.recordedScopeId]);
      const toOrg = (await ctx.scopeInfo([offered.targetScopeId])).get(offered.targetScopeId)?.kind === "org";
      // Recorded and committed before the first byte: the proposal under its target scope with every source it draws on, shown here or not (REQ-SEC-070 item 5).
      await commitPageReads(ctx, [ref, ...sources.refs], "content");
      const csrf = issueCsrf(reply);
      await ctx.abort().catch(() => undefined);
      return sendHtml(reply, 200, page("Declassification", html`${steppedLine(req.query, "Now choose Confirm declassification, or Reject.")}${view(body, names, offered, sources.items, csrf, own, toOrg, sources.titles)}`, { shell: await shellFor(reply, session.handle, "approvals", csrf) }));
    } catch (e) {
      if (overtaken(e) && !again) {
        await ctx.abort().catch(() => undefined);
        return await requestPage(req, reply, true);
      }
      deps.log?.(`declassification page unavailable: ${e instanceof Error ? e.constructor.name : "unexpected"}`);
      return unavailablePage(reply);
    } finally {
      await ctx.abort().catch(() => undefined);
      for (const later of laters) await later();
    }
  };
  humanRoute(app, { method: "GET", path: "/declassifications/:ref", session: "page" }, (req, reply) => requestPage(req, reply));

  // ---- Reject ------------------------------------------------------------------------------------------------------------------------------------

  humanRoute(app, { method: "POST", path: "/declassifications/:ref/reject", session: "page" }, async (req, reply) => {
    if (!csrfOk(req)) return forbiddenPage(reply);
    const session = await sessionOf(req);
    if (!session) return forbiddenPage(reply);
    const id = (req.params as { ref: string }).ref;
    const formRequirement = oneValue(req.body, "requirement");
    const formRef = oneValue(req.body, "proposal");
    if (!isRequirementRef(id) || formRequirement !== id || !isProposalRef(formRef)) return notFoundPage(reply);
    const ctx = await contextFor(reply, session);
    if (!ctx) return reply;
    let privateScopeId: string;
    try {
      const offered = await offeredRequest(ctx, id);
      if (!offered || offered.proposalRef !== formRef) return notFoundPage(reply);
      privateScopeId = ctx.privateScopeId;
    } catch {
      return unavailablePage(reply);
    } finally {
      await ctx.abort().catch(() => undefined);
    }
    // No freshness window (REQ-SEC-048): a reject adds no exposure. A write pause does not stop it either.
    if (!tools.transition) return unavailablePage(reply);
    try {
      const out = await rejectDeclassification(
        { keys: tools.keys, ring: tools.ring, transition: tools.transition, directory: tools.context.directory, clock, audit: deps.audit },
        { requirementId: id, proposalRef: formRef, session, privateScopeId },
      );
      if (out.kind === "rejected") return reply.code(303).header("location", "/declassifications?done=declass_returned").send();
      return noLongerPage(reply);
    } catch (e) {
      deps.log?.(`declassification reject unavailable: ${e instanceof Error ? e.constructor.name : "unexpected"}`);
      return unavailablePage(reply);
    }
  });

  // ---- Confirm -----------------------------------------------------------------------------------------------------------------------------------

  humanRoute(app, { method: "POST", path: "/declassifications/:ref/confirm", session: "page" }, async (req, reply) => {
    if (!csrfOk(req)) return forbiddenPage(reply);
    const session = await sessionOf(req);
    if (!session) return forbiddenPage(reply);
    const id = (req.params as { ref: string }).ref;
    // One request, named by the path and by the form, each exactly once; a repeated field or another request's ID is a reference the human may not act on.
    const formRequirement = oneValue(req.body, "requirement");
    const formRef = oneValue(req.body, "proposal");
    if (!isRequirementRef(id) || formRequirement !== id || !isProposalRef(formRef)) return notFoundPage(reply);

    // The access check, before anything else, so that a human to whom it is not offered gets the response of a random reference.
    const ctx = await contextFor(reply, session);
    if (!ctx) return reply;
    let privateScopeId: string;
    try {
      const offered = await offeredRequest(ctx, id);
      if (!offered || offered.proposalRef !== formRef) return notFoundPage(reply);
      privateScopeId = ctx.privateScopeId;
    } catch {
      return unavailablePage(reply);
    } finally {
      await ctx.abort().catch(() => undefined);
    }

    // The window, before the lock (and again inside it). A closed window goes to step-up and back; the confirm is never replayed. A write pause does not
    // stop a confirm: it reads and records nothing of the read log.
    const fresh = await requireFresh(session, { accounts: deps.accounts, guard: deps.guard, clock });
    if (fresh === "needs_stepup") return reply.code(303).header("location", `/stepup?return_to=${encodeURIComponent(declassPath(id))}`).send();
    if (fresh === "unavailable") return unavailablePage(reply);
    if (fresh !== "fresh") {
      return sendHtml(reply, 403, page("Second factor needed", html`<h1>A second factor is needed</h1><p>Confirming needs a second factor. Add one in your account settings, or recover your account.</p>`));
    }

    if (!tools.transition) return unavailablePage(reply);
    try {
      const out = await confirmDeclassification({ transition: tools.transition, clock, audit: deps.audit }, { requirementId: id, proposalRef: formRef, session, privateScopeId });
      if (out.kind === "confirmed") return reply.code(303).header("location", "/declassifications?done=declassified").send();
      if (out.why === "not_fresh") return reply.code(303).header("location", `/stepup?return_to=${encodeURIComponent(declassPath(id))}`).send();
      return noLongerPage(reply);
    } catch (e) {
      deps.log?.(`declassification confirm unavailable: ${e instanceof Error ? e.constructor.name : "unexpected"}`);
      return unavailablePage(reply);
    }
  });
}
