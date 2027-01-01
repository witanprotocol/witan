// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// What the lists, the search and the links of the Brain pages share: the rows of notes in a list's order, the opening of their titles, how a row reads, and the
// sealed cursors of the pages (REQ-BRAIN-005, 006).
import { checkVersionsForBrain, type PageCtx } from "../authz/page.js";
import type { VersionRef } from "../authz/permit.js";
import type { ItemBody } from "../items/sealing.js";
import { ICONS, nameOf, type BrainPages, type BrainRequest, type BrainView, type Place } from "./brain-page.js";
import { html, showText, titleHtml, type Html } from "./html.js";
import { InvalidCursor, openPageCursor, sealPageCursor, type PageBinding, type PageCursor } from "./page-cursor.js";
import { notePath } from "./refs.js";

/** The one line under every waiting note, whether or not it applies to it (REQ-BRAIN-030 item 7, decision #392). */
export const MAY_WAIT_LONGER =
  "If you or your AI app saw notes from other places, or someone else's request, before writing a note, more people may have to agree to it first. Until then, the people who approve for the place you chose may not see it.";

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
export async function noteRows(ctx: PageCtx, where: string, params: readonly unknown[], dir: PageCursor["dir"], pos: readonly string[] | null, n: number): Promise<NoteRow[]> {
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

// --- How a row reads --------------------------------------------------------------------------------------------------------------------------------

/** Notes as one card. */
export const noteList = (rows: readonly Html[]): Html => html`<ul class="notes" role="list">
${rows.map((r) => html`${r}\n`)}</ul>`;

/** One note: its title as the link, and what the server knows. */
export function noteRow(r: NoteRow, bodies: ReadonlyMap<string, ItemBody>, level: "h2" | "h3", facts: Html): Html {
  const link = html`<a href="${notePath(r.id)}">${titleHtml((s) => showText(s).html, (bodies.get(r.id) as ItemBody).title)}</a>`;
  return html`<li>${level === "h2" ? html`<h2>${link}</h2>` : html`<h3>${link}</h3>`}<p>${facts}</p>${ICONS.go}</li>`;
}

/** The place a waiting note is offered to. Its name is for a member only: the name can change after the person has left (REQ-BRAIN-011). */
export function targetOf(places: readonly Place[], v: { targetScopeId: string | null }): Html {
  const p = places.find((x) => x.id === v.targetScopeId);
  return p ? nameOf(p.name) : html`a place you are no longer in`;
}

/** What a row of a waiting note says. */
export const waitingFacts = (places: readonly Place[], r: NoteRow, day: string): Html =>
  html`<span class="tag waiting">${ICONS.waiting}Waiting</span> you asked to share it with ${targetOf(places, r)}, ${day}`;

// --- Paging ---------------------------------------------------------------------------------------------------------------------------------------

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
