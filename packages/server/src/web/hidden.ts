// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The pages for the stewards of the place of a hidden note (REQ-SEC-053, 082):
//   GET  /hidden                the hidden notes of their places, by title (recorded as listed)
//   GET  /hidden/:id            one of them in full, and what bringing it back does
//   GET  /hidden/:id/delete     asks whether to delete it for good, and POST does so (`items/withhold.ts`)
//   POST /hidden/:id/restore    brings it back, or asks the stewards of the places it was built on (`items/restore.ts`)
// A note whose data key opens and whose content does not is shown without its title, content and sources: it cannot come back, and its steward is told whom to ask. They can delete it.
import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import { checkSourceForPage, checkWithheldForList, checkWithheldForPage, commitPageReads, type PageCtx } from "../authz/page.js";
import { ListRecords } from "../authz/pdp.js";
import type { PagePermit, VersionRef } from "../authz/permit.js";
import type { PersonHandle } from "../directory/types.js";
import { storedSnapshot } from "../items/declass.js";
import { bringBack, restoreOutcome, withheldDays, type RestoreDeps, type RestoreOutcome } from "../items/restore.js";
import { openScopeNames, type ItemBody } from "../items/sealing.js";
import { loadVersionMeta, type VersionMeta } from "../items/store.js";
import { eraseWithheldVersion } from "../items/withhold.js";
import { authentic } from "../tools/shared.js";
import type { ApprovalDeps } from "./approval.js";
import { agentsNamed, backupsLine, inFocus, writtenFacts } from "./delete.js";
import { HiddenPages, resultPage, Shown, type HiddenRequest, type HiddenView } from "./hidden-page.js";
import { html, markerNote, titleHtml, written, type Html } from "./html.js";
import { DATES_LINE, hiddenNotOpenedPage, notFoundPage, notOpenedPage, steppedLine } from "./layout.js";
import { FROM_HIDDEN_LINK, HOME, isBackground, isOwnNavigation, isPreload, saysNoSite } from "./opened-by.js";
import { fillPage, InvalidCursor, openPageCursor, sealPageCursor, type PageCursor } from "./page-cursor.js";
import { humanRoute } from "./pages.js";
import { hiddenDeletePath, hiddenPath, isVersionId, oneValue } from "./refs.js";
import { dateText } from "./time.js";

const PAGE = 25;
/** The most sources one page shows, as on the declassification page. */
const SOURCE_LIMIT = 20;
const LIST = { href: "/hidden", name: "Hidden notes" } as const;
const TITLE = "Hidden note";
const CHANGED = inFocus(html`<p class="warning" role="status"><strong>Something changed since you opened this page.</strong> Nothing was done. Read what happens and decide again.</p>`);
const FAILED = "Open the note again. If it is still hidden, you can try once more.";
const CANNOT = "A note that cannot be shown now";
const REPAIR = "The person who runs Witan may be able to repair it from a backup. Once you delete it, nobody can.";

/** Leads to the question. Nothing is deleted by it. */
const DELETE_LINK = (id: string): Html => html`<section class="block" aria-labelledby="delete-note">
<h2 id="delete-note">Delete this note</h2>
<p><a class="button danger" href="${hiddenDeletePath(id)}">Delete for good</a></p>
</section>`;

interface ListRow {
  id: string;
  scope_id: string;
  status: string;
  writer_handle: string;
  created_at: Date;
  t: string;
  hidden_at: Date | null;
}

/** What the forms of this module and of the requests give `items/restore.ts`. Null when this server has no transitions. */
export const restoreDepsOf = (deps: ApprovalDeps, pages: HiddenPages): RestoreDeps | null => {
  const { tools, clock, audit } = deps;
  return tools.transition ? { context: tools.context, open: pages.open, embedder: tools.embedder, keys: tools.keys, ring: tools.ring, transition: tools.transition, clock, audit } : null;
};

export function registerHidden(app: FastifyInstance, deps: ApprovalDeps): void {
  const { tools, clock } = deps;
  const pages = new HiddenPages(deps);
  const day = (d: Date): string => dateText(d, clock.now());
  /** So that a narrow row does not end in the middle of a day. */
  const unbroken = (s: string): string => s.replaceAll(" ", "\u00a0");

  /** Opens hidden notes. `broken`: those whose data key opens and whose content does not. One whose key does not open is in neither, and an outage of the keys ends the whole answer. */
  async function openHidden(r: HiddenRequest, permits: readonly PagePermit[]): Promise<{ bodies: Map<string, ItemBody>; broken: Set<string> }> {
    const opened = await pages.open(r.ctx, permits);
    r.laters.push(opened.later);
    const shut = permits.map((p) => p.id).filter((id) => !opened.bodies.has(id));
    // The failure is reported by the opener already.
    return { bodies: opened.bodies, broken: await authentic(tools, r.ctx.client, shut, async () => undefined) };
  }

  // ---- The list ------------------------------------------------------------------------------------------------------------------------------------

  async function listView(r: HiddenRequest, cursorText: string | undefined): Promise<HiddenView> {
    const { ctx, session } = r;
    const binding = { kind: "page:hidden" as const, viewer: session.handle, sessionId: session.id, filters: {} };
    let from: PageCursor | null = null;
    if (cursorText) {
      try {
        from = openPageCursor(tools.keys, clock, binding, cursorText);
      } catch (e) {
        if (!(e instanceof InvalidCursor)) throw e;
        return {
          title: "Hidden notes",
          body: () => html`<h1>Hidden notes</h1>
<p role="status">This page of the list is out of date. Start again from the first page.</p>
<p><a href="/hidden">First page</a></p>`,
        };
      }
    }
    const records = new ListRecords([]);
    const bodies = new Map<string, ItemBody>();
    const refOf = (row: ListRow): VersionRef => ({ id: row.id, scopeId: row.scope_id, status: row.status, writerHandle: row.writer_handle, targetScopeId: null });
    const { shown, later, earlier } = await fillPage<ListRow>({
      size: PAGE,
      from,
      posOf: (row) => [row.t, row.id],
      next: async (dir, pos, n) =>
        (await ctx.client.query<ListRow>("select * from witan_withheld_list($1, $2::timestamp at time zone 'UTC', $3, $4)", [dir === "before", pos?.[0] ?? null, pos?.[1] ?? null, n])).rows,
      open: async (rows) => {
        const opened = await openHidden(r, await checkWithheldForList(ctx, rows.map(refOf), records));
        for (const [id, b] of opened.bodies) bodies.set(id, b);
        return new Set([...opened.bodies.keys(), ...opened.broken]);
      },
    });
    const names = await openScopeNames(tools.keys, ctx.client, [...new Set(shown.map((row) => row.scope_id))]);
    // The titles are recorded as listed (REQ-SEC-084). A note that does not open shows none.
    await commitPageReads(ctx, shown.filter((row) => bodies.has(row.id)).map(refOf), "title");
    const s = new Shown();
    const items = shown.map((row) => {
      const body = bodies.get(row.id);
      return html`<li class="item"><div class="item-main"><h3><a href="${hiddenPath(row.id)}">${body ? titleHtml(s.text, body.title) : CANNOT}</a></h3><p class="item-meta">${s.place(names, row.scope_id)}, written ${unbroken(day(row.created_at))}${row.hidden_at ? `, hidden ${unbroken(day(row.hidden_at))}` : ""}</p></div></li>`;
    });
    const link = (dir: PageCursor["dir"], row: ListRow | undefined, name: string): Html => (row ? html`<a href="/hidden?cursor=${sealPageCursor(tools.keys, clock, binding, { dir, pos: [row.t, row.id] })}">${name}</a> ` : html``);
    return {
      title: "Hidden notes",
      body: () => html`<h1>Hidden notes</h1>
${markerNote(s.markers)}<p>Notes of the places where you are a steward. Nobody finds or reads them until a steward brings them back.</p>
${
        items.length === 0
          ? html`<p>No note of your places is hidden.</p>`
          : html`<p>The note that was written first is at the top. If you want to bring back more than one, start there: fewer people may have to agree.</p>
<ul class="queue">
${items}
</ul>
<p class="pager">${earlier ? link("before", shown[0], "Previous page") : ""}${later ? link("after", shown.at(-1), "Next page") : html`<span>This is the last page.</span>`}</p>
${DATES_LINE}`
      }`,
    };
  }

  humanRoute(app, { method: "GET", path: "/hidden", session: "page" }, async (req, reply) => {
    // The titles are recorded, so only the person may open it, as the approval queue (REQ-WRT-029 item 7).
    if (isPreload(req)) return notOpenedPage(reply);
    if (saysNoSite(req)) return hiddenNotOpenedPage(reply);
    if (!isOwnNavigation(req)) return reply.code(303).header("location", `${HOME}?from=${FROM_HIDDEN_LINK}`).send();
    if (isBackground(req)) return notOpenedPage(reply);
    const cursor = (req.query as Record<string, unknown> | undefined)?.["cursor"];
    if (cursor !== undefined && typeof cursor !== "string") return notFoundPage(reply);
    return pages.show(req, reply, (r) => listView(r, cursor));
  });

  // ---- One note ------------------------------------------------------------------------------------------------------------------------------------

  /** Only for a steward of its place; for everybody else there is no such page. */
  async function noLongerHidden(ctx: PageCtx, id: string): Promise<HiddenView | null> {
    if ((await ctx.client.query<{ gone: boolean }>("select witan_no_longer_withheld($1) as gone", [id])).rows[0]?.gone !== true) return null;
    return { title: "No longer hidden", status: 404, body: () => html`<h1>This note is no longer hidden here</h1><p>It is back, or it was deleted.</p><p><a href="${LIST.href}">Back to ${LIST.name}</a></p>` };
  }

  /** The sources of the note that this steward may read as a member. */
  async function sourcesOf(r: HiddenRequest, id: string): Promise<{ refs: VersionRef[]; bodies: ItemBody[] }> {
    const direct = (await storedSnapshot(r.ctx.client, id)).filter((x) => x.kind !== "chain").map((x) => x.versionId);
    const refs = await r.ctx.versionRefs([...new Set(direct)].sort());
    const permits = (await Promise.all(refs.map((v) => checkSourceForPage(r.ctx, v)))).filter((p): p is PagePermit => p !== null).slice(0, SOURCE_LIMIT);
    const opened = await pages.open(r.ctx, permits);
    r.laters.push(opened.later);
    const shown = refs.filter((v) => opened.bodies.has(v.id));
    return { refs: shown, bodies: shown.map((v) => opened.bodies.get(v.id) as ItemBody) };
  }

  const OUTCOMES: Record<RestoreOutcome, (place: Html) => Html> = {
    current: (place) => html`As things are now, people in ${place} will find it again.`,
    older: () => html`As things are now, it comes back as an older version, and the newer one stays the current version.`,
    replaces: () => html`As things are now, it becomes the current version again and replaces the one that people read now.`,
  };

  /** The facts that the page of every hidden note shows, also of one that does not open. */
  async function whenAndWhere(ctx: PageCtx, meta: VersionMeta, s: Shown): Promise<{ place: Html; askedAt: Date | null; days: Html }> {
    const place = s.place(await openScopeNames(tools.keys, ctx.client, [meta.scopeId]), meta.scopeId);
    const { hiddenAt, askedAt } = await withheldDays(ctx.client, meta.id);
    const days = html`<dt>Scope</dt><dd>${place}</dd>
<dt>Written</dt><dd>${day(meta.createdAt)}</dd>
${hiddenAt ? html`<dt>Hidden</dt><dd>${day(hiddenAt)}</dd>\n` : ""}`;
    return { place, askedAt, days };
  }

  async function noteView(r: HiddenRequest, id: string, notice: Html): Promise<HiddenView | null> {
    const { ctx } = r;
    const permit = await checkWithheldForPage(ctx, id);
    if (!permit) return noLongerHidden(ctx, id);
    const opened = await openHidden(r, [permit]);
    const body = opened.bodies.get(id);
    const meta = (await loadVersionMeta(ctx.client, [id]))[0];
    if (!meta || (!body && !opened.broken.has(id))) return null;
    const s = new Shown();
    const { place, askedAt, days } = await whenAndWhere(ctx, meta, s);
    const status = notice === CHANGED ? { status: 409 } : {};
    if (!body) {
      // Nothing of the note is shown, so nothing is recorded.
      return {
        title: TITLE,
        ...status,
        body: () => html`${notice}<h1>This note cannot be shown now</h1>
<p>So it cannot be brought back here. Tell the person who runs Witan. You can still delete it for good.</p>
<p>${REPAIR}</p>
<dl class="facts">
${days}</dl>
${DELETE_LINK(id)}
${DATES_LINE}`,
      };
    }
    const outcome = (await restoreOutcome(ctx.client, id)) as RestoreOutcome;
    const agents = await agentsNamed(ctx, [meta.agentClientId]);
    const sources = await sourcesOf(r, id);
    const ref: VersionRef = { id, scopeId: meta.scopeId, status: meta.status, writerHandle: meta.writerHandle, targetScopeId: null };
    // Recorded and committed before the first byte (REQ-SEC-070 item 5).
    await commitPageReads(ctx, [ref, ...sources.refs], "content");
    // It takes a connection of its own, so it waits until the page has given its connection back.
    const writer = await deps.accounts.openRecord(meta.writerHandle as PersonHandle);
    const toOrg = meta.scopeKind === "org";
    const title = titleHtml(s.text, body.title);
    const text = html`${written(s.text(body.content), "pre")}
${s.externals(body, deps.cfg.publicBaseUrl)}`;
    const facts = html`${days}${writtenFacts(s.text, { meta, body, writer, agents })}`;
    const read = sources.bodies.map((b) => s.source(b));
    return {
      title: TITLE,
      ...status,
      body: (csrf) => html`${notice}${markerNote(s.markers)}<h1>Bring this note back?</h1>
<dl class="facts"><dt>The note</dt><dd class="doomed">${title}</dd></dl>
<section class="notice consequences" aria-labelledby="what-happens">
<h2 id="what-happens">What happens</h2>
<ul>
<li><strong>This note is hidden.</strong> Only stewards of ${place} can open this page.</li>
<li>A note is hidden when something it was built on was deleted or hidden. Witan does not say what it was. Check that the text below is still right.</li>
<li>${OUTCOMES[outcome](place)} If it has to wait, this can change: it then comes back as the current version or as an older one.</li>
<li>It comes back at once, or after other people have agreed. They can read this note to decide${toOrg ? "" : html`, also when they are not in ${place}`}. You see which when you have pressed the button.</li>
<li>Notes built on this one stay hidden. Each is brought back on its own.</li>
</ul>
</section>
${askedAt ? html`<div class="notice" role="note"><p><strong>A steward asked for this note on ${day(askedAt)}.</strong> It is still hidden. Witan does not say why. If you are a steward of another place too, look under <a href="/approvals">Approvals</a>: your own answer may be needed.</p>
<p>You can ask again. Who has to agree can change, so asking again can help. Or have a new note written about this.</p></div>\n` : ""}<div class="version">
<section class="about-version" aria-label="About this version">
<dl class="facts">
${facts}
</dl>
</section>
<section class="body">
<h2>Content</h2>
${text}${read.length === 0 ? "" : html`<h2>Sources you can read</h2>
<ul class="links sources">
${read}
</ul>
`}<div class="decision">
<form method="post" action="${hiddenPath(id)}/restore">
<input type="hidden" name="csrf" value="${csrf}">
<input type="hidden" name="seen" value="${outcome}">
<button type="submit">Bring it back</button>
</form>
<a class="cancel" href="/hidden">Leave it hidden</a>
</div>
</section>
</div>
${DELETE_LINK(id)}
${DATES_LINE}`,
    };
  }
  const show = (req: FastifyRequest, reply: FastifyReply, id: string, notice: Html): Promise<FastifyReply> => pages.show(req, reply, (r) => noteView(r, id, notice));

  humanRoute(app, { method: "GET", path: "/hidden/:id", session: "page" }, async (req, reply) => {
    if (isPreload(req) || isBackground(req)) return notOpenedPage(reply);
    const id = (req.params as { id: string }).id;
    return pages.show(req, reply, async (r) => (isVersionId(id) ? noteView(r, id, inFocus(steppedLine(req.query, "Now choose what to do with this note."))) : null));
  });

  /** May this steward act on the note now? One whose data key does not open is not there, before a code is asked. Gives the name of its place. */
  const find = async (r: HiddenRequest, id: string): Promise<{ place: string } | null> => {
    const permit = isVersionId(id) ? await checkWithheldForPage(r.ctx, id) : null;
    if (!permit || !(await authentic(tools, r.ctx.client, [id], async () => undefined)).has(id)) return null;
    return { place: (await openScopeNames(tools.keys, r.ctx.client, [permit.scopeId])).get(permit.scopeId) ?? "a scope" };
  };

  humanRoute(app, { method: "POST", path: "/hidden/:id/restore", session: "page" }, async (req, reply) => {
    const id = (req.params as { id: string }).id;
    const seen = oneValue(req.body, "seen");
    const gone = (): Promise<FastifyReply> => show(req, reply, id, html``);
    const restore = restoreDepsOf(deps, pages);
    return pages.act(req, reply, {
      find: async (r) => (seen !== null && Object.hasOwn(OUTCOMES, seen) ? find(r, id) : null),
      missing: async () => (isVersionId(id) ? gone() : notFoundPage(reply)),
      code: { back: hiddenPath(id), what: "Bringing back a hidden note" },
      failed: FAILED,
      act: async ({ place }, session, toStepup) => {
        if (!restore) throw new Error("this server has no transitions");
        const out = await bringBack(restore, { versionId: id, seen: seen as RestoreOutcome, session });
        if (out.kind === "back") {
          return seen === "older"
            ? resultPage(reply, "Note is back", "The note is back as an older version", html``, LIST)
            : resultPage(reply, "Note is back", "The note is back", html`<p>People in ${new Shown().place(new Map([["", place]]), "")} can find it again.</p>`, LIST);
        }
        if (out.kind === "sent") {
          return resultPage(
            reply,
            "Request sent",
            "Your request was sent",
            html`<p>The note stays hidden until everybody who has to agree has done so. Witan does not tell you who that is, or whether somebody said no. When the note is back, it is no longer under Hidden notes. It is then the current version or an older one, depending on how things are at that moment. You do not have to wait: you can also have a new note written about this.</p><p>You may be one of them: if you are a steward of another place too, look under <a href="/approvals">Approvals</a>.</p>`,
            LIST,
          );
        }
        if (out.why === "not_fresh") return toStepup();
        // `damaged` and `stale`: what its page shows now.
        return show(req, reply, id, out.why === "changed" ? CHANGED : html``);
      },
    });
  });

  // ---- Delete for good -----------------------------------------------------------------------------------------------------------------------------

  /** The question. It shows nothing that the page of the note did not, and no word of a note that does not open. */
  async function deleteView(r: HiddenRequest, id: string): Promise<HiddenView | null> {
    const { ctx } = r;
    const permit = await checkWithheldForPage(ctx, id);
    if (!permit) return noLongerHidden(ctx, id);
    const opened = await openHidden(r, [permit]);
    const body = opened.bodies.get(id);
    const ref = (await ctx.versionRefs([id]))[0];
    const meta = (await loadVersionMeta(ctx.client, [id]))[0];
    if (!ref || !meta || (!body && !opened.broken.has(id))) return null;
    const s = new Shown();
    // Without a title these say which note it is.
    const facts = body ? null : (await whenAndWhere(ctx, meta, s)).days;
    if (body) await commitPageReads(ctx, [ref], "content");
    const title = body ? titleHtml(s.text, body.title) : null;
    return {
      title: "Delete a hidden note",
      body: (csrf) => html`${markerNote(s.markers)}<h1>Delete this note?</h1>
${title ? html`<dl class="facts"><dt>The note</dt><dd class="doomed">${title}</dd></dl>\n` : html`<dl class="facts">
${facts}</dl>\n`}<p>Nobody can read it or bring it back after this. Notes built on it do not change. Private notes that people wrote with the help of it stay with their writers. It cannot be undone.</p>
${facts === null ? "" : html`<p>${REPAIR}</p>\n`}<p>${backupsLine(deps.cfg.erasureBoundDays)}</p>
<div class="decision">
<form method="post" action="${hiddenDeletePath(id)}">
<input type="hidden" name="csrf" value="${csrf}">
<button type="submit" class="danger">Delete for good</button>
</form>
<a class="cancel" href="${hiddenPath(id)}">Leave it hidden</a>
</div>${facts === null ? "" : html`\n${DATES_LINE}`}`,
    };
  }

  humanRoute(app, { method: "GET", path: "/hidden/:id/delete", session: "page" }, async (req, reply) => {
    if (isPreload(req) || isBackground(req)) return notOpenedPage(reply);
    const id = (req.params as { id: string }).id;
    return pages.show(req, reply, async (r) => (isVersionId(id) ? deleteView(r, id) : null));
  });

  humanRoute(app, { method: "POST", path: "/hidden/:id/delete", session: "page" }, async (req, reply) => {
    const id = (req.params as { id: string }).id;
    const gone = async (): Promise<FastifyReply> => (isVersionId(id) ? show(req, reply, id, html``) : notFoundPage(reply));
    return pages.act(req, reply, {
      find: async (r) => ((await find(r, id)) ? r.ctx : null),
      missing: gone,
      code: { back: hiddenPath(id), what: "Deleting a hidden note" },
      failed: FAILED,
      act: async (caller, session, toStepup) => {
        if (!tools.transition) throw new Error("this server has no transitions");
        const out = await eraseWithheldVersion(
          { keys: tools.keys, ring: tools.ring, transition: tools.transition, directory: tools.context.directory, clock, audit: deps.audit, ...(deps.log ? { log: deps.log } : {}) },
          { versionId: id, session, caller },
        );
        if (out.kind === "refused") return out.why === "not_fresh" ? toStepup() : gone();
        const rest = out.finished ? "" : html`<p>Witan is still clearing the last of it and keeps trying by itself. You do not have to do anything.</p>`;
        return resultPage(reply, "Note deleted", "The note is deleted", html`<p>Nobody can read it or bring it back.</p>${rest}`, LIST);
      },
    });
  });
}
