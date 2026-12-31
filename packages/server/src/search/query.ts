// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// `brain_search` ranking (REQ-RET-001 to 005, 010, 012; REQ-AUTHZ-020, 021, 038). Filtering comes before ranking, in one SQL statement:
//  - a first CTE applies the whole access and scope filter on `item_versions` (status and scope are read from there, never from the projection) and
//    joins `search.entries`;
//  - both the vector ranking and the keyword ranking are computed over that one filtered set, with no LIMIT on either half, so no hidden version
//    can sit in either half's top ranks, change a rank, or fill a page;
//  - reciprocal rank fusion of the two ranks orders the result, ties by version ID in code point order;
//  - the keyword half is materialized: a planner that expects few rows would otherwise compute it again for every version (#190);
//  - the cursor's keyset applies only in the outer query, after fusion, so every page ranks the same filtered set; only the outer query has a LIMIT.
// No approximate vector index and no corpus-wide statistics: whether a version matches is a function of the query and that version alone.
//
// THE MATCHING RULE of slice 2a: every version the caller may see that has a projection row is a candidate and a match (REQ-RET-012 lets a vector
// ranker treat every candidate as a match). The keyword half ranks those whose text holds at least one word of the query; the rest are ranked by
// the vector half alone. Nothing is dropped for lacking a keyword.
// A version that holds an address or a code of the query as written ("anna.smith@example.com", "AB-1234"; `decidingForms`) comes before every version that
// does not: its score is above anything the two ranks can add up to. The keyword rank is `ts_rank`, in which a word counts for less each time it is
// repeated, so the parts that many addresses share do not outweigh the words a version lacks (#190).
import type { RequestCtx } from "../authz/context.js";
import { checkVersions } from "../authz/pep.js";
import type { Permit } from "../authz/permit.js";
import type { Position } from "./cursor.js";
import { canonicalScopeIds } from "./cursor.js";
import type { Embedder } from "./embedder.js";
import { keywordText, readiness, vectorLiteral, wholeForms, wordsIn } from "./projection.js";

/** The search cannot answer for reasons that depend on the request context only: the projection, the embedder or the database (REQ-RET-004). */
export class SearchUnavailable extends Error {
  constructor() {
    super("search unavailable");
  }
}

/** A result the defence-in-depth check refused after the filter admitted it: an invariant violation. Carries an ID and nothing else. */
export type SearchAlarm = { kind: "denied_after_filter"; versionId: string };

export interface SearchDeps {
  embedder: Embedder;
  alarm(a: SearchAlarm): void;
  /** Called when the embedder's vectors have a size the projection does not hold under the same model ID: a rebuild is due. */
  stale?: () => void;
}

export interface SearchRequest {
  query: string;
  /** 1 to 50; validated by the tool. */
  limit: number;
  /** The `scope_ids` the call gave, or null. Only narrows (REQ-TOOL-202). */
  scopeIds: readonly string[] | null;
  /** The position a valid cursor named, or null for the first page. */
  after: Position | null;
  /** The query's vector, when the caller embedded it before taking a connection (a request holds none while it waits for the embedder). */
  vector?: number[];
}

export interface SearchPage {
  /** In rank order. At most `limit`; fewer only when the defence-in-depth check dropped a result. */
  permits: Permit[];
  /** The position of the last result of this page when row `limit + 1` exists, so `next_cursor` depends only on visible versions. */
  next: Position | null;
}

/** The words of the query as quoted `tsquery` lexemes joined by OR. Letters and digits only, so nothing in the text reaches the query syntax. */
function tsqueryOf(query: string): string | null {
  const words = [...new Set(wordsIn(query.toLowerCase()).map((w) => w.slice(0, 64)))].slice(0, 32);
  return words.length === 0 ? null : words.map((w) => `'${w}'`).join(" | ");
}

/**
 * The addresses and codes of the query that decide the order: an e-mail or web address, a file name, a number such as "DIT-531", or a form with four digits or
 * more (five without a letter: "50/50" is no code). Any other whole form is ordinary writing ("Next.js", "24/7", "yes/no/maybe", "v1.2", "covid-19"): in a
 * question its words count like the other words and no more (#198), and it decides only when nothing but such forms was typed. A name that ends in ".js" is
 * taken for a product, so a script's file name in a question does not decide either.
 */
export function decidingForms(query: string): string[] {
  const text = keywordText(query);
  const alone = text.split(/\s+/u).every((piece) => wordsIn(piece).length === 0 || wholeForms(piece).length > 0);
  const decides = (form: string): boolean =>
    alone ||
    form.includes("@") ||
    (form.match(/\p{N}/gu)?.length ?? 0) >= (/\p{L}/u.test(form) ? 4 : 5) ||
    /\p{L}{2}[-/]\p{N}{3}/u.test(form) ||
    // A letter somewhere before the dot: "scan001.pdf" is a file, "16.dezember" is a day.
    /\p{L}[^./]+\.\p{L}{2}/u.test(form.replace(/[^./]+\.js(?![^/-])/gu, ""));
  return wholeForms(text).filter(decides).slice(0, 32);
}

const SQL = `
with candidates as (
  select v.id as version_id, e.embedding, e.tsv
    from item_versions v
    join search.entries e on e.version_id = v.id
   where v.org_id = $1
     and ((v.status = 'published' and v.scope_id = any ($2::text[]))
       or ($3::text <> '' and v.scope_id = $3 and v.writer_handle = $4 and v.status in ('private', 'pending')))
), vec as (
  select version_id, row_number() over (order by embedding <=> $5::vector, version_id collate "C") as r from candidates
), kw as materialized (
  select c.version_id, row_number() over (order by ts_rank(c.tsv, q.tsq) desc, c.version_id collate "C") as r,
         tsvector_to_array(c.tsv) && $10::text[] as whole
    from candidates c, (select to_tsquery('simple', $6::text) as tsq) q
   where $6::text is not null and c.tsv @@ q.tsq
), fused as (
  select vec.version_id, (1000000000 / (60 + vec.r)) + coalesce(1000000000 / (60 + kw.r), 0) + case when kw.whole then 1000000000 else 0 end as score
    from vec left join kw using (version_id)
)
select version_id, score::text as score from fused
 where $7::bigint is null or score < $7::bigint or (score = $7::bigint and version_id collate "C" > $8::text)
 order by fused.score desc, version_id collate "C"
 limit $9`;

/** pgvector's error for two vectors of different sizes: SQLSTATE 22000 (data_exception) with the message `different vector dimensions`. */
function isVectorSizeMismatch(e: unknown): boolean {
  const err = e as { code?: unknown; message?: unknown } | null;
  return err?.code === "22000" && typeof err.message === "string" && err.message.includes("different vector dimensions");
}

export async function search(ctx: RequestCtx, deps: SearchDeps, req: SearchRequest): Promise<SearchPage> {
  let queryVector: number[];
  try {
    const state = await readiness(ctx.client, deps.embedder.modelId);
    if (state === null) throw new SearchUnavailable();
    queryVector = req.vector ?? (await deps.embedder.embed([req.query]))[0] ?? [];
    // A provider that answers with another vector size under the same model ID cannot be compared with the stored vectors: not ready until rebuilt.
    if (queryVector.length === 0 || (state.dimension !== null && queryVector.length !== state.dimension)) {
      deps.stale?.();
      throw new SearchUnavailable();
    }
  } catch {
    throw new SearchUnavailable();
  }

  // The scope set: what the caller and the agent may both read, narrowed by `scope_ids`. An id that is not in it is dropped and never looked up.
  const narrow = req.scopeIds === null ? null : new Set(canonicalScopeIds(req.scopeIds));
  const shared = narrow === null ? ctx.readable.scopeIds : ctx.readable.scopeIds.filter((id) => narrow.has(id));
  const own = ctx.readable.privateReadable && (narrow === null || narrow.has(ctx.privateScopeId)) ? ctx.privateScopeId : "";

  let rows: Array<{ version_id: string; score: string }>;
  try {
    ({ rows } = await ctx.client.query<{ version_id: string; score: string }>(SQL, [
      ctx.org,
      shared,
      own,
      ctx.person,
      vectorLiteral(queryVector),
      tsqueryOf(req.query),
      req.after?.score ?? null,
      req.after?.versionId ?? null,
      req.limit + 1,
      decidingForms(req.query),
    ]));
  } catch (e) {
    // pgvector refuses to compare vectors of two sizes. The projection then holds a size other than the query's (the column has no fixed size, and the
    // readiness row can be null or name another row's size), so a rebuild is asked for. Any other failure, a statement timeout for one, is not a reason.
    if (isVectorSizeMismatch(e)) deps.stale?.();
    throw new SearchUnavailable();
  }
  const page = rows.slice(0, req.limit);
  const last = page[page.length - 1];
  const next = rows.length > req.limit && last ? { score: last.score, versionId: last.version_id } : null;

  // Defence in depth, never the filter: the same two-principal check on the results, in one batch. A deny here is an invariant violation.
  let refs;
  try {
    refs = await ctx.versionRefs(page.map((r) => r.version_id));
  } catch {
    throw new SearchUnavailable();
  }
  const byId = new Map(refs.map((r) => [r.id, r]));
  const ordered = page.flatMap((r) => {
    const ref = byId.get(r.version_id);
    if (!ref) deps.alarm({ kind: "denied_after_filter", versionId: r.version_id });
    return ref ? [ref] : [];
  });
  const permits = await checkVersions(ctx, ordered);
  const permitted = new Set(permits.map((p) => p.id));
  for (const ref of ordered) if (!permitted.has(ref.id)) deps.alarm({ kind: "denied_after_filter", versionId: ref.id });
  return { permits, next };
}
