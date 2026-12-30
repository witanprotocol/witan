// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The lists of the Brain pages (REQ-BRAIN-005, 006): one place, Mine, and the shared notes a person wrote in one place. A list shows titles alone; every title it
// opens is recorded as listed before the page is sent.
import type { FastifyInstance } from "fastify";
import { commitBrainReads } from "../authz/page.js";
import type { ItemBody } from "../items/sealing.js";
import { backTo, ICONS, nameOf, partRow, placePath, placesNav, placesOf, readersOf, searchForm, wrotePath, type BrainPages, type BrainRequest, type Place } from "./brain-page.js";
import { bindingOf, cursorOf, MAY_WAIT_LONGER, noteList, noteRow, noteRows, openTitles, PAGE, pager, staleView, waitingFacts, type NoteRow } from "./brain-rows.js";
import { html, type Html } from "./html.js";
import { DATES_LINE } from "./layout.js";
import { fillPage } from "./page-cursor.js";
import { dateText } from "./time.js";

export function registerLists(app: FastifyInstance, b: BrainPages): void {
  const day = (x: NoteRow): string => dateText(x.at, b.deps.clock.now());

  /** One page of a list, opened and recorded; `stale` for a cursor that does not open. `none` is what the page says when it has no row. */
  async function listOf(r: BrainRequest, a: { where: string; params: readonly unknown[]; filters: Record<string, string | null>; href: string; cursor: unknown; empty: Html }) {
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
    const rows = page.shown;
    if (rows.length === 0 && from !== null) return { rows, bodies, none: html`<p>There are no more notes.</p>\n<p><a href="${a.href}">Back to the first page</a></p>`, pager: "" };
    return { rows, bodies, none: rows.length === 0 ? a.empty : null, pager: pager(b, binding, a.href, page, rows[0]?.pos, rows[rows.length - 1]?.pos) };
  }
  const datesLine = (rows: readonly NoteRow[]): Html | "" => (rows.length > 0 ? DATES_LINE : "");
  const cursorIn = (query: unknown): unknown => (query as Record<string, unknown>)["cursor"];
  /** The place an address names, when the person is a member of it now. */
  const placeIn = (places: readonly Place[], params: unknown): Place | undefined => places.find((p) => p.id === (params as { id: string }).id);

  // ---- One place -------------------------------------------------------------------------------------------------------------------------------

  b.route(app, "GET", "/brain/scopes/:id", "list", async (r, req) => {
    const places = await placesOf(b, r.ctx);
    const place = placeIn(places, req.params);
    if (!place) return null;
    const found = await listOf(r, {
      where: "v.org_id = $1 and v.status = 'published' and v.scope_id = $2",
      params: [r.ctx.org, place.id],
      filters: { list: "place", place: place.id },
      href: placePath(place.id),
      cursor: cursorIn(req.query),
      empty: html`<p>No notes here yet. A note appears here when someone shares it through their AI app and it is approved.</p>`,
    });
    if (found === "stale") return staleView;
    // Only the person's own notes say who wrote them: "by a colleague" on every other row would tell nothing (decision #381).
    const facts = (x: NoteRow): Html => html`${x.writerHandle === r.ctx.person ? "by you, " : ""}${day(x)}`;
    return {
      title: "Notes in one place",
      body: (csrf) => html`${backTo("/brain", "Brain")}
<h1>${nameOf(place.name)}</h1>
<p class="lede">${readersOf(place)} can read these notes. Newest first.</p>
${searchForm(csrf, { within: place })}
<div class="brain">
${placesNav(places, placePath(place.id))}
<div>
${found.none ?? noteList(found.rows.map((x) => noteRow(x, found.bodies, "h2", facts(x))))}
${found.pager}${datesLine(found.rows)}</div>
</div>`,
    };
  });

  // ---- Mine ------------------------------------------------------------------------------------------------------------------------------------

  b.route(app, "GET", "/brain/mine", "list", async (r, req) => {
    const places = await placesOf(b, r.ctx);
    const found = await listOf(r, {
      where: "v.org_id = $1 and v.scope_id = $2 and v.writer_handle = $3 and v.status in ('private', 'pending')",
      params: [r.ctx.org, r.ctx.privateScopeId, r.ctx.person],
      filters: { list: "mine" },
      href: "/brain/mine",
      cursor: cursorIn(req.query),
      empty: html`<p>You have no unshared notes. When your AI app saves a note for you alone, it appears here.</p>`,
    });
    if (found === "stale") return staleView;
    const waiting = found.rows.filter((x) => x.status === "pending");
    const rest = found.rows.filter((x) => x.status !== "pending");
    const restRow = (x: NoteRow): Html =>
      noteRow(x, found.bodies, "h3", x.returned ? html`<span class="tag">${ICONS.returned}Returned to you</span> on ${day(x)}. Not shared.` : html`<span class="tag">${ICONS.only}Only you</span> saved ${day(x)}`);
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
${noteList(waiting.map((x) => noteRow(x, found.bodies, "h3", waitingFacts(places, x, day(x)))))}
<p class="muted after">${MAY_WAIT_LONGER}</p>
`}${rest.length === 0 ? "" : html`<h2>Only you can see these</h2>
${noteList(rest.map(restRow))}
`}${found.none ?? ""}${found.pager}${datesLine(found.rows)}</div>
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
<p class="lede">${wrote.length === 0 ? "There are no shared notes of yours in the places you are in. Your AI app can ask to share a note for you." : "Choose a place to see your notes there."}</p>
<div class="brain">
${placesNav(places, null)}
<div>
${wrote.length === 0 ? "" : html`<ul class="parts" role="list">
${wrote.map((p) => html`${partRow(wrotePath(p.id), nameOf(p.name), count.get(p.id) ?? 0, html`${readersOf(p)} can read these`)}\n`)}</ul>`}
</div>
</div>`,
    };
  });

  b.route(app, "GET", "/brain/wrote/:id", "list", async (r, req) => {
    const places = await placesOf(b, r.ctx);
    const place = placeIn(places, req.params);
    if (!place) return null;
    const found = await listOf(r, {
      where: `${WROTE} and v.scope_id = $3`,
      params: [r.ctx.org, r.ctx.person, place.id],
      filters: { list: "wrote", place: place.id },
      href: wrotePath(place.id),
      cursor: cursorIn(req.query),
      empty: html`<p>No note you wrote is shared here.</p>`,
    });
    if (found === "stale") return staleView;
    return {
      title: "Shared notes you wrote",
      body: () => html`${backTo("/brain/wrote", "Shared notes you wrote")}
<h1>Shared notes you wrote in ${nameOf(place.name)}</h1>
<p class="lede">${readersOf(place)} can read these notes. Newest first.</p>
<div class="brain">
${placesNav(places, null)}
<div>
${found.none ?? noteList(found.rows.map((x) => noteRow(x, found.bodies, "h2", html`shared ${day(x)}`)))}
${found.pager}${datesLine(found.rows)}</div>
</div>`,
    };
  });
}
