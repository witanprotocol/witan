// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Search on the Brain pages (REQ-BRAIN-007). The form posts the text; the server keeps it for the page session (`kept-searches.ts`) and sends the browser on to an
// address that holds a random key only, so Back and a reload show the results again. Each showing is a new search: access is decided again, and its titles are
// recorded as listed again.
import type { FastifyInstance, FastifyRequest } from "fastify";
import type { PageSession } from "../auth/sessions.js";
import { ContextUnavailable } from "../authz/context.js";
import { commitBrainReads } from "../authz/page.js";
import type { ItemBody } from "../items/sealing.js";
import { ranked } from "../search/query.js";
import { backTo, ICONS, nameOf, placesOf, searchForm, type BrainPages, type Place } from "./brain-page.js";
import { bindingOf, cursorOf, noteList, noteRow, noteRows, openTitles, PAGE, staleView, waitingFacts, type NoteRow } from "./brain-rows.js";
import { html, type Html } from "./html.js";
import { KeptSearches, type KeptSearch } from "./kept-searches.js";
import { DATES_LINE } from "./layout.js";
import { fillPage, sealPageCursor } from "./page-cursor.js";
import { oneValue } from "./refs.js";
import { dateText } from "./time.js";

/** The longest search text, as the tool takes it. */
const MAX_QUERY = 1000;
/** Longer than any scope ID: nothing longer is kept. */
const MAX_SCOPE = 64;
const PRUNE_EVERY_MS = 60_000;

const NOTHING = html`<p>Check the spelling, or try another word for the same thing. If a colleague told you about a note, ask them about it: you may not be able to read it.</p>`;

export function registerSearch(app: FastifyInstance, b: BrainPages): void {
  const kept = new KeptSearches(b.deps.clock);
  b.deps.sessions.addSessionRevoker((ids) => kept.dropSessions(ids));
  const timer = setInterval(() => kept.prune(), PRUNE_EVERY_MS);
  timer.unref();
  app.addHook("onClose", async () => clearInterval(timer));

  const form = (places: readonly Place[], csrf: string, o: Partial<KeptSearch> & { note?: Html; error?: string } = {}): Html => html`${backTo("/brain", "Brain")}
<h1>Search</h1>
${o.note ?? ""}${searchForm(csrf, { q: o.q ?? "", scope: o.scope ?? "", places, ...(o.error !== undefined ? { error: o.error } : {}) })}`;

  b.route(app, "POST", "/brain/search", "list", async (r, req) => {
    const q = (oneValue(req.body, "q") ?? "").trim();
    const scope = oneValue(req.body, "scope") ?? "";
    if (scope.length > MAX_SCOPE) return null;
    if (q === "" || q.length > MAX_QUERY) {
      const places = await placesOf(b, r.ctx);
      return { title: "Search", status: 400, body: (csrf) => form(places, csrf, { q: q.slice(0, MAX_QUERY), scope, error: `Type what you want to find, in at most ${MAX_QUERY} characters.` }) };
    }
    return { goTo: `/brain/search?s=${kept.keep(r.session.id, { q, scope })}` };
  });

  /** What a request to show results needs, found before the page takes a database connection: the kept search and its vector. */
  const ready = new WeakMap<FastifyRequest, { search: KeptSearch; vector: number[] }>();
  const prepare = async (req: FastifyRequest, session: PageSession): Promise<(() => void) | undefined> => {
    const key = (req.query as Record<string, unknown>)["s"];
    const search = typeof key === "string" ? kept.get(session.id, key) : null;
    if (search === null) return undefined;
    // As `brain_search` asks: no answer before the index has passed the check of a start, and asking starts a rebuild where one is missing (#192).
    if (!((await b.deps.tools.context.health?.projection?.()) ?? true)) throw new ContextUnavailable("projection");
    const vector = (await b.deps.tools.embedder.embed([search.q]))[0];
    if (!vector) throw new Error("the embedder returned no vector");
    ready.set(req, { search, vector });
    // The queue of `brain_search` (#194), last: who waits for a turn holds no connection, and who waits for the embedder keeps no turn from others.
    const end = await b.deps.tools.searches.enter(session.handle);
    if (end === null) throw new ContextUnavailable("search_queue");
    return end;
  };

  b.route(
    app,
    "GET",
    "/brain/search",
    "list",
    async (r, req) => {
      const { ctx } = r;
      const query = req.query as Record<string, unknown>;
      const places = await placesOf(b, ctx);
      const now = ready.get(req);
      if (!now) {
        const gone = query["s"] === undefined ? undefined : html`<p role="status">This search is no longer kept. Type it again.</p>\n`;
        return { title: "Search", body: (csrf) => form(places, csrf, gone ? { note: gone } : {}) };
      }
      const { q, scope } = now.search;
      if (scope !== "" && scope !== "mine" && !ctx.readScopes.includes(scope)) return null;
      const binding = bindingOf(r, { list: "search", q, scope });
      const from = cursorOf(b, binding, query["cursor"]);
      if (from === "stale") return staleView;

      type Found = NoteRow & { place: string[] };
      const bodies = new Map<string, ItemBody>();
      /** The rows after the last one of an answer, by that one's ID: each answer holds one row more than was asked, so the end is known without asking again. */
      const beyond = new Map<string, Found[]>();
      const page = await fillPage<Found>({
        size: PAGE,
        from,
        posOf: (x) => x.place,
        next: async (_dir, pos, n) => {
          const known = pos === null ? undefined : beyond.get(pos[2] ?? "");
          if (known && (n === 1 || known.length === 0)) return known;
          const found = await ranked(
            ctx.client,
            { embedder: b.deps.tools.embedder, ...(b.deps.tools.rebuild ? { stale: b.deps.tools.rebuild } : {}) },
            { org: ctx.org, person: ctx.person, shared: scope === "" ? ctx.readScopes : scope === "mine" ? [] : [scope], own: scope === "" || scope === "mine" ? ctx.privateScopeId : "" },
            { query: q, limit: n, after: pos === null ? null : { key: pos[0] ?? "0", score: pos[1] ?? "", versionId: pos[2] ?? "" }, vector: now.vector },
            true,
          );
          const byId = new Map((await noteRows(ctx, "v.id = any ($1::text[])", [found.map((x) => x.version_id)], "after", null, found.length)).map((x) => [x.id, x]));
          const rows = found.flatMap((x): Found[] => {
            const row = byId.get(x.version_id);
            return row ? [{ ...row, place: [x.key, x.score, x.version_id] }] : [];
          });
          const last = rows[Math.min(n, rows.length) - 1];
          if (last) beyond.set(last.id, rows.slice(n));
          return rows.slice(0, n);
        },
        open: async (rows) => {
          const opened = await openTitles(b, r, rows);
          for (const [id, body] of opened) bodies.set(id, body);
          return new Set(opened.keys());
        },
      });
      const shown = page.shown;
      await commitBrainReads(ctx, { titles: shown });

      const here = `/brain/search?s=${String(query["s"])}`;
      const last = shown[shown.length - 1];
      const next = page.later && last ? html`<p class="pager"><a href="${here}&cursor=${sealPageCursor(b.deps.tools.keys, b.deps.clock, binding, { dir: "after", pos: last.place })}">Next page</a></p>` : "";
      const placeNames = new Map(places.map((p) => [p.id, p.name]));
      const facts = (x: NoteRow): Html => {
        const day = dateText(x.at, b.deps.clock.now());
        if (x.status === "pending") return waitingFacts(places, x, day);
        if (x.status === "private") return html`<span class="tag">${ICONS.only}Only you</span> ${day}`;
        return html`${nameOf(placeNames.get(x.scopeId) ?? "A place")}, ${x.writerHandle === ctx.person ? "by you, " : ""}${day}`;
      };
      const results =
        shown.length > 0
          ? html`<p role="status">Notes that match "${nameOf(q)}"</p>
${noteList(shown.map((x) => noteRow(x, bodies, "h2", facts(x))))}`
          : from !== null
            ? html`<p role="status">There are no more notes.</p>
<p><a href="${here}">Back to the first page</a></p>`
            : html`<p role="status">No note you can see matches "${nameOf(q)}".</p>
${NOTHING}`;
      return {
        title: shown.length > 0 || from !== null ? "Search results" : "Nothing found",
        body: (csrf) => html`${form(places, csrf, { q, scope })}
<div class="results">
${results}
${next}${shown.length > 0 ? DATES_LINE : ""}</div>`,
      };
    },
    prepare,
  );
}
