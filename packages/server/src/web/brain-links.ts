// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The links of a note (REQ-BRAIN-014 to 017): "Based on", what its writer cited, and "Used in", the notes that cite exactly this one. The server decides access
// for every note first; only what is left is ordered, limited, numbered and drawn, so nothing on the page depends on a link that is left out. A title is opened only
// where opening this note already tied the person to the place of the linked note (REQ-BRAIN-015); of any other link the page says where it is.
import type { FastifyInstance } from "fastify";
import { checkVersionsForBrain, commitBrainReads } from "../authz/page.js";
import type { VersionRef } from "../authz/permit.js";
import { directRows } from "../items/provenance.js";
import { openScopeNames, type IntegrityReason, type ItemBody } from "../items/sealing.js";
import { authentic } from "../tools/shared.js";
import { backTo, ICONS, nameOf, type BrainPages, type BrainRequest } from "./brain-page.js";
import { bindingOf, cursorOf, openTitles, PAGE, pager, staleView } from "./brain-rows.js";
import { externalHref, html, isOwnAddress, markerNote, OWN_ADDRESS, showText, titleHtml, written, type Html } from "./html.js";
import { fillPage, sealPageCursor, type PageCursor } from "./page-cursor.js";
import { isVersionId, notePath } from "./refs.js";

/** At most this many links of a side are drawn (REQ-BRAIN-016). */
const DRAWN = 6;

export type LinkSide = "based" | "used";
const HEADING: Record<LinkSide, string> = { based: "Based on", used: "Used in" };
const ABOUT: Record<LinkSide, string> = { based: "What this note was made from.", used: "Notes that were made with this one." };
const aboutSide = (side: LinkSide): Html => html`<p class="about-side">${ABOUT[side]}</p>`;
const linksPath = (id: string, side: LinkSide): string => `${notePath(id)}/${side}`;

type Row = { id: string; pos: string[]; ref: VersionRef | null; external?: { uri: string; title?: string } };
/** One link of a page: a note with its title, or null for one whose title is not shown; or an address outside the brain. `own`: in the person's own private scope. */
interface Link {
  ref: VersionRef | null;
  own: boolean;
  title: string | null;
  external?: { uri: string; title?: string };
}
export interface Links {
  side: LinkSide;
  links: Link[];
  earlier: boolean;
  later: boolean;
  first?: string[];
  last?: string[];
  /** The names of the places the rows say. */
  places: ReadonlyMap<string, string | undefined>;
}

/** The notes on these links whose titles a page shows. */
export const titlesOf = (sides: readonly Links[]): VersionRef[] => [...new Map(sides.flatMap((s) => s.links).flatMap((l) => (l.ref !== null && l.title !== null ? [[l.ref.id, l.ref] as const] : []))).values()];
export const hasExternal = (s: Links): boolean => s.links.some((l) => l.external !== undefined);

/** Whether the page of `shown` may say the title of a linked note (REQ-BRAIN-015 items 1 to 3). */
async function titleRule({ ctx }: BrainRequest, shown: VersionRef): Promise<(v: VersionRef) => boolean> {
  const org = new Set([...(await ctx.scopeInfo(ctx.readScopes))].filter(([, s]) => s.kind === "org").map(([id]) => id));
  if (shown.scopeId !== ctx.privateScopeId) return (v) => org.has(v.scopeId) || v.scopeId === shown.scopeId;
  const sources = new Set((await directRows(ctx.client, [shown.id])).map((s) => `${s.source_version_id} ${s.recorded_scope_id}`));
  return (v) => org.has(v.scopeId) || sources.has(`${v.id} ${v.scopeId}`);
}

type RefRow = { id: string; scope_id: string; status: string; writer_handle: string; target_scope_id: string | null };
const REF = "v.id, v.scope_id, v.status, v.writer_handle, v.target_scope_id";
const refOf = (r: RefRow): VersionRef => ({ id: r.id, scopeId: r.scope_id, status: r.status, writerHandle: r.writer_handle, targetScopeId: r.target_scope_id });

/** What the writer cited, in the writer's order, each note once: the notes the person may read, and the addresses outside the brain. */
async function basedOn({ ctx }: BrainRequest, shown: VersionRef, body: ItemBody): Promise<Row[]> {
  const { rows } = await ctx.client.query<RefRow & { position: number }>(
    `select min(c.position)::int as position, ${REF} from version_citations c join item_versions v on v.id = c.cited_version_id where c.version_id = $1 and c.kind = 'item' group by v.id`,
    [shown.id],
  );
  const permitted = new Set((await checkVersionsForBrain(ctx, rows.map(refOf))).map((p) => p.id));
  return [
    ...rows.filter((r) => permitted.has(r.id)).map((r): Row & { at: number } => ({ id: r.id, at: r.position, pos: [String(r.position), r.id], ref: refOf(r) })),
    ...body.external.map((e): Row & { at: number } => ({ id: `external ${e.position}`, at: e.position, pos: [String(e.position), ""], ref: null, external: { uri: e.uri, ...(e.title !== undefined ? { title: e.title } : {}) } })),
  ].sort((x, y) => x.at - y.at);
}

/** The next notes that cite this one, newest first: shared ones the person may read, and their own. */
async function usedIn({ ctx }: BrainRequest, shown: VersionRef, dir: PageCursor["dir"], pos: readonly string[] | null, n: number): Promise<Row[]> {
  const [cmp, order] = dir === "after" ? ["<", "desc"] : [">", "asc"];
  const { rows } = await ctx.client.query<RefRow & { t: string }>(
    `select ${REF}, to_char(v.created_at at time zone 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US') as t from item_versions v
      where exists (select 1 from version_citations c where c.cited_version_id = $1 and c.version_id = v.id)
        and ((v.status = 'published' and v.scope_id = any ($2::text[])) or (v.scope_id = $3 and v.writer_handle = $4 and v.status in ('private', 'pending')))
        and ($5::text is null or (v.created_at, v.id) ${cmp} ($5::timestamp at time zone 'UTC', $6::text))
      order by v.created_at ${order}, v.id ${order} limit $7`,
    [shown.id, ctx.readScopes, ctx.privateScopeId, ctx.person, pos?.[0] ?? null, pos?.[1] ?? null, n],
  );
  return rows.map((r) => ({ id: r.id, pos: [r.t, r.id], ref: refOf(r) }));
}

/**
 * The notes among these that the person may read, opening none: that the wrap of each matches its row is still checked, as for a link in a tool result
 * (REQ-CRYPT-122).
 */
export async function readableUnopened(b: BrainPages, r: BrainRequest, refs: readonly VersionRef[]): Promise<Set<string>> {
  const failures: Array<[IntegrityReason, string]> = [];
  const permitted = (await checkVersionsForBrain(r.ctx, refs)).map((p) => p.id);
  const sound = await authentic(b.deps.tools, r.ctx.client, permitted, async (reason, keyId) => void failures.push([reason, keyId]));
  r.laters.push(async () => void (await Promise.all(failures.map(([reason, keyId]) => b.report(reason, keyId)))));
  return sound;
}

/** One page of the links of a side. `body` is the shown note's own, for what it cites outside the brain. */
export async function loadLinks(b: BrainPages, r: BrainRequest, shown: VersionRef, side: LinkSide, body: ItemBody | null, from: PageCursor | null): Promise<Links> {
  const mayTitle = await titleRule(r, shown);
  const cited = side === "based" && body !== null ? await basedOn(r, shown, body) : [];
  const titles = new Map<string, string>();
  const page = await fillPage<Row>({
    size: PAGE,
    from,
    posOf: (x) => x.pos,
    next: async (dir, pos, n) => {
      if (side === "used") return usedIn(r, shown, dir, pos, n);
      const at = pos === null ? -1 : Number(pos[0]);
      return dir === "after" ? cited.filter((x) => Number(x.pos[0]) > at).slice(0, n) : cited.filter((x) => Number(x.pos[0]) < at).reverse().slice(0, n);
    },
    open: async (rows) => {
      const refs = rows.flatMap((x) => x.ref ?? []);
      for (const [id, x] of await openTitles(b, r, refs.filter(mayTitle))) titles.set(id, x.title);
      const sound = await readableUnopened(b, r, refs.filter((v) => !mayTitle(v)));
      return new Set([...rows.filter((x) => x.ref === null).map((x) => x.id), ...refs.filter((v) => titles.has(v.id) || sound.has(v.id)).map((v) => v.id)]);
    },
  });
  const links = page.shown.map((x): Link => ({ ref: x.ref, own: x.ref?.scopeId === r.ctx.privateScopeId, title: titles.get(x.id) ?? null, ...(x.external ? { external: x.external } : {}) }));
  const scopes = links.flatMap((l) => (l.ref !== null && !l.own ? [l.ref.scopeId] : []));
  const [first, last] = [page.shown[0]?.pos, page.shown[page.shown.length - 1]?.pos];
  return { side, links, earlier: page.earlier, later: page.later, ...(first ? { first } : {}), ...(last ? { last } : {}), places: await openScopeNames(b.deps.tools.keys, r.ctx.client, [...new Set(scopes)]) };
}

// --- Markup -----------------------------------------------------------------------------------------------------------------------------------

/** The rows of the sides of one page. Links that would read the same get a number, counted over what this page shows and nothing else. */
function rowsOf(b: BrainPages, sides: readonly Links[], show: (s: string) => Html): Html[][] {
  const names = new Map(sides.flatMap((s) => [...s.places]));
  const place = (scopeId: string): Html => nameOf(names.get(scopeId) ?? "a place");
  const keyOf = (l: Link): string | null => (l.ref === null || l.title !== null ? null : l.own ? "own" : l.ref.scopeId);
  const total = new Map<string, number>();
  for (const k of sides.flatMap((s) => s.links.map(keyOf))) if (k !== null) total.set(k, (total.get(k) ?? 0) + 1);
  const seen = new Map<string, number>();
  const item = (href: string | null, what: Html, where: Html, icon: Html | "" = "", outside = false): Html =>
    html`<li><a${href === null ? "" : html` href="${href}"`}${outside ? html` rel="noopener noreferrer"` : ""}><span class="what">${what}</span><span class="wh">${icon}<span>${where}</span></span></a></li>`;
  return sides.map((s) =>
    s.links.map((l) => {
      if (l.external) {
        const { uri, title } = l.external;
        const href = externalHref(uri);
        const own = href !== null && isOwnAddress(href, b.deps.publicBaseUrl);
        // An address with an invisible character is shown whole, so that the character is seen and counted, and is no link.
        const link = own || showText(uri).markers > 0 ? null : href;
        const what = title === undefined ? written(show(uri)) : titleHtml(show, title);
        const address = title === undefined ? "" : html`${show(uri)}, `;
        return item(link, what, own ? html`${address}${OWN_ADDRESS}` : html`${link === null ? address : html`${showText(new URL(link).host).html}, `}outside Witan, not checked`, ICONS.external, true);
      }
      const ref = l.ref as VersionRef;
      const { own } = l;
      const older = ref.status === "superseded"; // REQ-BRAIN-014 item 2
      const at = html`${own ? "Not shared" : html`In ${place(ref.scopeId)}`}${older ? ", older version" : ""}`;
      if (l.title !== null) return item(notePath(ref.id), titleHtml((x) => showText(x).html, l.title), at, own ? ICONS.only : "");
      const key = keyOf(l) as string;
      const n = (seen.get(key) ?? 0) + 1;
      seen.set(key, n);
      const number = (total.get(key) ?? 0) > 1 ? ` (${n})` : "";
      return own ? item(notePath(ref.id), html`One of your own notes${number}`, at, ICONS.only) : item(notePath(ref.id), html`A note in ${place(ref.scopeId)}${number}`, html`${older ? "Older version. " : ""}Open it to see its title`);
    }),
  );
}

const FINE = html`<p class="fine">The writer or their AI app named these links. Witan does not check that they are right.</p>`;

/** The lines of a side: from the middle of each of its rows, all equally high, to the middle of the note. */
function lines(side: LinkSide, n: number): Html {
  const y = (i: number): string => String(Math.round(((i + 0.5) * 10_000) / n) / 100);
  const path = (i: number): Html => html`<path d="${side === "based" ? `M0 ${y(i)}C60 ${y(i)} 40 50 100 50` : `M0 50C60 50 40 ${y(i)} 100 ${y(i)}`}" vector-effect="non-scaling-stroke"/>`;
  return html`<span class="lines ${side}"><svg viewBox="0 0 100 100" preserveAspectRatio="none" focusable="false">${Array.from({ length: n }, (_, i) => path(i))}</svg></span>`;
}

/**
 * The links under a note: two lists that are also the picture. A side without links is left out, and so is everything when there is none. `show` gets what the
 * writer gave with the note itself, the addresses outside the brain and their titles, so the page can count its invisible characters.
 */
export function linksHtml(b: BrainPages, r: BrainRequest, noteId: string, sides: readonly Links[], show: (s: string) => Html): Html {
  const shown = sides.filter((s) => s.links.length > 0);
  if (shown.length === 0) return html``;
  const rows = rowsOf(b, shown, show);
  const sideHtml = (s: Links, i: number): Html => {
    const all = rows[i] as Html[];
    const more = s.later && s.last ? html`<p class="rest"><a href="${linksPath(noteId, s.side)}?cursor=${sealPageCursor(b.deps.tools.keys, b.deps.clock, bindingOf(r, { list: s.side, note: noteId }), { dir: "after", pos: s.last })}">Show more<span class="visually-hidden"> links under ${HEADING[s.side]}</span></a></p>` : "";
    return html`<div class="side ${s.side}"><h2>${HEADING[s.side]}</h2>
${aboutSide(s.side)}
<ul class="near" role="list">${all.slice(0, DRAWN)}</ul>${all.length > DRAWN ? html`
<ul class="far" role="list">${all.slice(DRAWN)}</ul>` : ""}${more}</div>`;
  };
  const drawn = (side: LinkSide): Html | "" => {
    const s = shown.find((x) => x.side === side);
    return s ? lines(side, Math.min(s.links.length, DRAWN)) : "";
  };
  const [based, used] = [shown.findIndex((s) => s.side === "based"), shown.findIndex((s) => s.side === "used")];
  return html`<div class="links">
<div class="net${based >= 0 ? " has-based" : ""}${used >= 0 ? " has-used" : ""}">
${based >= 0 ? sideHtml(shown[based] as Links, based) : ""}
<span class="draw" aria-hidden="true">${drawn("based")}<span class="this">This note</span>${drawn("used")}</span>
${used >= 0 ? sideHtml(shown[used] as Links, used) : ""}
</div>
${FINE}
</div>`;
}

/** The further pages of one side. They do not say the title of the note they belong to. */
export function registerLinks(app: FastifyInstance, b: BrainPages): void {
  for (const side of ["based", "used"] as const) {
    b.route(app, "GET", `/brain/notes/:id/${side}`, "list", async (r, req) => {
      const { ctx } = r;
      const id = (req.params as { id: string }).id;
      const ref = isVersionId(id) ? (await ctx.versionRefs([id]))[0] : undefined;
      if (!ref || (await checkVersionsForBrain(ctx, [ref])).length === 0) return null;
      const binding = bindingOf(r, { list: side, note: id });
      const from = cursorOf(b, binding, (req.query as Record<string, unknown>)["cursor"]);
      if (from === "stale") return staleView;
      const body = side === "based" ? ((await openTitles(b, r, [ref])).get(id) ?? null) : null;
      if (side === "based" && body === null) return null;
      const found = await loadLinks(b, r, ref, side, body, from);
      // A cited address is a part of the note itself: a page that shows one is a read of the note (REQ-BRAIN-012).
      await commitBrainReads(ctx, { content: hasExternal(found) ? [ref] : [], titles: titlesOf([found]) });
      let markers = 0;
      const [rows] = rowsOf(b, [found], (x) => {
        const shown = showText(x);
        markers += shown.markers;
        return shown.html;
      });
      return {
        title: "Links of a note",
        body: () => html`${backTo(notePath(id), "the note")}
${markerNote(markers)}<h1>${HEADING[side]}</h1>
${aboutSide(side)}
<div class="links">
<div class="net list">${rows && rows.length > 0 ? html`<ul role="list">${rows}</ul>` : html`<p>There are no more links.</p>`}</div>
${pager(b, binding, linksPath(id, side), found, found.first, found.last)}
${FINE}
</div>`,
      };
    });
  }
}
