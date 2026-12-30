// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The lists of the Brain pages (REQ-BRAIN-005 to 007): one place, Mine, the shared notes a person wrote in one place, and search. A list shows titles alone; every
// title it opens is recorded as listed before the page is sent.
import type { FastifyInstance } from "fastify";
import { checkVersionsForBrain, commitBrainReads, type PageCtx } from "../authz/page.js";
import type { VersionRef } from "../authz/permit.js";
import { openScopeNames, type ItemBody } from "../items/sealing.js";
import { backTo, ICONS, nameOf, notePath, partRow, placePath, placesNav, placesOf, readersOf, wrotePath, type BrainPages, type BrainRequest, type BrainView, type Place } from "./brain-page.js";
import { html, showText, written, type Html } from "./html.js";
import { fillPage, InvalidCursor, openPageCursor, sealPageCursor, type PageBinding, type PageCursor } from "./page-cursor.js";
import { dateText } from "./time.js";

/** The one line under every waiting note, whether or not it applies to it (REQ-BRAIN-030 item 7, decision #378). */
export const MAY_WAIT_LONGER =
  "If you opened someone else's request before you wrote this note, your note may have to wait until that request is decided or taken back, and more people may then have to agree.";

/** At most this many titles on one page (REQ-BRAIN-005). */
export const PAGE = 25;

export type NoteRow = VersionRef & {
  /** What the row's date is: the approval of a shared note, the request of a waiting one, the return of one that came back, else the writing. */
  at: Date;
  returned: boolean;
  /** The place in the order, newest first: what waits comes before the rest. */
  pos: [string, string, string];
};

const SELECT = `
select v.id, v.scope_id, v.status, v.writer_handle, v.target_scope_id, k.returned, k.at, k.rank::text as rank, to_char(k.at at time zone 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US') as t
  from item_versions v
  left join proposals p on p.version_id = v.id
  cross join lateral (
    select v.status = 'private' and coalesce(p.state = 'rejected', false) as returned, case when v.status = 'pending' then 1 else 0 end as rank,
           case when v.status = 'published' then coalesce(v.approved_at, v.created_at)
                when v.status = 'pending' then coalesce(p.requirements_computed_at, v.created_at)
                when p.state = 'rejected' then coalesce(p.decided_at, v.created_at)
                else v.created_at end as at
  ) k`;

/** The rows of a list after a position (or before it, nearest first). `where` is about `v`, with its parameters from $1. */
async function noteRows(ctx: PageCtx, where: string, params: readonly unknown[], dir: PageCursor["dir"], pos: readonly string[] | null, n: number): Promise<NoteRow[]> {
  const all = [...params];
  let w = where;
  if (pos !== null) {
    all.push(...pos);
    w += ` and (k.rank, k.at, v.id) ${dir === "after" ? "<" : ">"} ($${all.length - 2}::int, $${all.length - 1}::timestamp at time zone 'UTC', $${all.length}::text)`;
  }
  all.push(n);
  const order = dir === "after" ? "desc" : "asc";
  const { rows } = await ctx.client.query<{ id: string; scope_id: string; status: string; writer_handle: string; target_scope_id: string | null; returned: boolean; at: Date; rank: string; t: string }>(
    `${SELECT} where ${w} order by k.rank ${order}, k.at ${order}, v.id ${order} limit $${all.length}`,
    all,
  );
  return rows.map((r) => ({ id: r.id, scopeId: r.scope_id, status: r.status, writerHandle: r.writer_handle, targetScopeId: r.target_scope_id, returned: r.returned, at: r.at, pos: [r.rank, r.t, r.id] }));
}

/** Decides and opens these rows: the bodies of the ones the person may read and that open. */
export async function openTitles(b: BrainPages, { ctx, laters }: BrainRequest, refs: readonly VersionRef[]): Promise<Map<string, ItemBody>> {
  const opened = await b.open(ctx, await checkVersionsForBrain(ctx, refs));
  laters.push(opened.later);
  return opened.bodies;
}

/** The page of a cursor, or `stale` for one that does not open for this list, person, session and time: one answer whatever the reason (REQ-BRAIN-006). */
export function cursorOf(b: BrainPages, binding: PageBinding, raw: unknown): PageCursor | null | "stale" {
  if (raw === undefined || raw === null || raw === "") return null;
  if (typeof raw !== "string") return "stale";
  try {
    return openPageCursor(b.deps.tools.keys, b.deps.clock, binding, raw);
  } catch (e) {
    if (e instanceof InvalidCursor) return "stale";
    throw e;
  }
}
export const staleView: BrainView = {
  title: "Out of date",
  body: () => html`<h1>This page of the list is out of date</h1><p role="status">Start again from the first page.</p><p><a href="/brain">Back to Brain</a></p>`,
};

export const bindingOf = (r: BrainRequest, filters: Record<string, string | null>): PageBinding => ({ kind: "page:brain", viewer: r.session.handle, sessionId: r.session.id, filters });

/** "Previous page" and "Next page" of a list. */
export function pager(b: BrainPages, binding: PageBinding, href: string, page: { earlier: boolean; later: boolean }, first: readonly string[] | undefined, last: readonly string[] | undefined): Html {
  const link = (dir: PageCursor["dir"], pos: readonly string[], label: string): Html =>
    html`<a href="${href}?cursor=${sealPageCursor(b.deps.tools.keys, b.deps.clock, binding, { dir, pos })}">${label}</a> `;
  if (!page.earlier && !page.later) return html``;
  return html`<p class="pager">${page.earlier && first ? link("before", first, "Previous page") : ""}${page.later && last ? link("after", last, "Next page") : html`<span>This is the last page.</span>`}</p>`;
}

export function registerLists(app: FastifyInstance, b: BrainPages): void {
  const today = (): Date => b.deps.clock.now();
  const titleLink = (id: string, body: ItemBody): Html => html`<a href="${notePath(id)}">${written(showText(body.title).html)}</a>`;
  const by = (r: VersionRef, person: string, writers: ReadonlyMap<string, string>): Html => (r.writerHandle === person ? html`by you` : html`by ${nameOf(writers.get(r.writerHandle) ?? "unknown")}`);
  const list = (rows: readonly Html[]): Html => html`<ul class="notes">
${rows.map((r) => html`${r}\n`)}</ul>`;
  const row = (r: NoteRow, bodies: ReadonlyMap<string, ItemBody>, level: "h2" | "h3", facts: Html): Html => {
    const link = titleLink(r.id, bodies.get(r.id) as ItemBody);
    return html`<li>${level === "h2" ? html`<h2>${link}</h2>` : html`<h3>${link}</h3>`}<p>${facts}</p>${ICONS.go}</li>`;
  };

  /** One page of a list, opened and recorded; `stale` for a cursor that does not open. */
  async function listOf(r: BrainRequest, a: { where: string; params: readonly unknown[]; filters: Record<string, string | null>; href: string; cursor: unknown }) {
    const binding = bindingOf(r, a.filters);
    const from = cursorOf(b, binding, a.cursor);
    if (from === "stale") return from;
    const bodies = new Map<string, ItemBody>();
    const page = await fillPage<NoteRow>({
      size: PAGE,
      from,
      posOf: (x) => x.pos,
      next: (dir, pos, n) => noteRows(r.ctx, a.where, a.params, dir, pos, n),
      open: async (rows) => {
        const opened = await openTitles(b, r, rows);
        for (const [id, body] of opened) bodies.set(id, body);
        return new Set(opened.keys());
      },
    });
    await commitBrainReads(r.ctx, { titles: page.shown });
    return { rows: page.shown, bodies, pager: pager(b, binding, a.href, page, page.shown[0]?.pos, page.shown[page.shown.length - 1]?.pos) };
  }
  const cursorIn = (query: unknown): unknown => (query as Record<string, unknown>)["cursor"];
  /** The place an address names, when the person is a member of it now. */
  const placeIn = (places: readonly Place[], params: unknown): Place | undefined => places.find((p) => p.id === (params as { id: string }).id);

  // ---- One place -------------------------------------------------------------------------------------------------------------------------------

  b.route(app, "GET", "/brain/scopes/:id", "list", async (r, req) => {
    const places = await placesOf(b, r.ctx);
    const place = placeIn(places, req.params);
    if (!place) return null;
    const found = await listOf(r, { where: "v.org_id = $1 and v.status = 'published' and v.scope_id = $2", params: [r.ctx.org, place.id], filters: { list: "place", place: place.id }, href: placePath(place.id), cursor: cursorIn(req.query) });
    if (found === "stale") return staleView;
    const writers = await b.peopleNames(found.rows.map((x) => x.writerHandle));
    return {
      title: "Notes in one place",
      body: () => html`${backTo("/brain", "Brain")}
<h1>${nameOf(place.name)}</h1>
<p class="lede">${readersOf(place)} can read these notes. Newest first.</p>
<div class="brain">
${placesNav(places, placePath(place.id))}
<div>
${found.rows.length === 0 ? html`<p>No notes here yet.</p>` : list(found.rows.map((x) => row(x, found.bodies, "h2", html`${by(x, r.ctx.person, writers)}, ${dateText(x.at, today())}`)))}
${found.pager}</div>
</div>`,
    };
  });

  // ---- Mine ------------------------------------------------------------------------------------------------------------------------------------

  b.route(app, "GET", "/brain/mine", "list", async (r, req) => {
    const places = await placesOf(b, r.ctx);
    // The place a note is offered to is named to its writer, also when they have left it since (REQ-BRAIN-030 item 2).
    const targets = (await r.ctx.client.query<{ id: string }>("select distinct target_scope_id as id from item_versions where scope_id = $1 and writer_handle = $2 and status = 'pending'", [r.ctx.privateScopeId, r.ctx.person])).rows;
    const names = await openScopeNames(b.deps.tools.keys, r.ctx.client, targets.map((t) => t.id));
    const found = await listOf(r, {
      where: "v.org_id = $1 and v.scope_id = $2 and v.writer_handle = $3 and v.status in ('private', 'pending')",
      params: [r.ctx.org, r.ctx.privateScopeId, r.ctx.person],
      filters: { list: "mine" },
      href: "/brain/mine",
      cursor: cursorIn(req.query),
    });
    if (found === "stale") return staleView;
    const day = (x: NoteRow): string => dateText(x.at, today());
    const waiting = found.rows.filter((x) => x.status === "pending");
    const rest = found.rows.filter((x) => x.status !== "pending");
    const restRow = (x: NoteRow): Html =>
      row(x, found.bodies, "h3", x.returned ? html`<span class="tag">${ICONS.returned}Returned to you</span> on ${day(x)}. Not shared.` : html`<span class="tag">${ICONS.only}Only you</span> saved ${day(x)}`);
    return {
      title: "Mine",
      body: () => html`${backTo("/brain", "Brain")}
<h1>Mine</h1>
<p class="lede">Notes you wrote that are not shared.</p>
<div class="brain">
${placesNav(places, "/brain/mine")}
<div>
<p class="more"><a href="/brain/wrote">Shared notes you wrote</a></p>
${waiting.length === 0 ? "" : html`<h2>Waiting for approval</h2>
<p class="muted">${MAY_WAIT_LONGER}</p>
${list(waiting.map((x) => row(x, found.bodies, "h3", html`<span class="tag waiting">${ICONS.waiting}Waiting</span> you asked to share it with ${nameOf(names.get(x.targetScopeId ?? "") ?? "a place")}, ${day(x)}`)))}
`}${rest.length === 0 ? "" : html`<h2>Only you can see these</h2>
${list(rest.map(restRow))}
`}${found.rows.length === 0 ? html`<p>You have no notes of your own here. Notes your AI app saves for you alone appear on this page.</p>` : ""}${found.pager}</div>
</div>`,
    };
  });

  // ---- Shared notes you wrote ------------------------------------------------------------------------------------------------------------------

  const WROTE = "v.org_id = $1 and v.status = 'published' and v.writer_handle = $2";

  b.route(app, "GET", "/brain/wrote", "list", async (r) => {
    const places = await placesOf(b, r.ctx);
    const { rows } = await r.ctx.client.query<{ id: string; n: number }>(`select v.scope_id as id, count(*)::int as n from item_versions v where ${WROTE} group by v.scope_id`, [r.ctx.org, r.ctx.person]);
    const count = new Map(rows.map((x) => [x.id, x.n]));
    const wrote = places.filter((p) => count.has(p.id));
    return {
      title: "Shared notes you wrote",
      body: () => html`${backTo("/brain/mine", "Mine")}
<h1>Shared notes you wrote</h1>
${wrote.length === 0 ? html`<p class="lede">No note you wrote is shared yet.</p>` : html`<p class="lede">Choose a place to see your notes there.</p>`}
<div class="brain">
${placesNav(places, null)}
<div>
${wrote.length === 0 ? "" : html`<ul class="parts">
${wrote.map((p) => html`${partRow(wrotePath(p.id), nameOf(p.name), count.get(p.id) ?? 0, html`${readersOf(p)} can read these`)}\n`)}</ul>`}
</div>
</div>`,
    };
  });

  b.route(app, "GET", "/brain/wrote/:id", "list", async (r, req) => {
    const places = await placesOf(b, r.ctx);
    const place = placeIn(places, req.params);
    if (!place) return null;
    const found = await listOf(r, { where: `${WROTE} and v.scope_id = $3`, params: [r.ctx.org, r.ctx.person, place.id], filters: { list: "wrote", place: place.id }, href: wrotePath(place.id), cursor: cursorIn(req.query) });
    if (found === "stale") return staleView;
    return {
      title: "Shared notes you wrote",
      body: () => html`${backTo("/brain/wrote", "Shared notes you wrote")}
<h1>Shared notes you wrote in ${nameOf(place.name)}</h1>
<p class="lede">${readersOf(place)} can read these notes. Newest first.</p>
<div class="brain">
${placesNav(places, null)}
<div>
${found.rows.length === 0 ? html`<p>No note you wrote is shared here.</p>` : list(found.rows.map((x) => row(x, found.bodies, "h2", html`shared ${dateText(x.at, today())}`)))}
${found.pager}</div>
</div>`,
    };
  });
}
