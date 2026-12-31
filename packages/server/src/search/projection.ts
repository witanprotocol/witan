// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The search projection (REQ-CRYPT-012, 126; REQ-RET-010). A derived index of `search.entries` (a tsvector and an embedding per version), outside every
// backup, rebuildable from the item store and the keyring, and never a source of truth: status and scope always come from `item_versions`.
//
// The rebuild is the one place item plaintext is opened without an access decision. It runs on its own database roles (`witan_indexer` for the item
// store, `witan_keyring_indexer` for the keyring), opens each body only through `openForIndex`, writes nothing to the read log, and logs only counts.
import type { Pool, PoolClient } from "pg";
import type { Clock } from "../clock.js";
import type { KeyService } from "../crypto/key-service.js";
import { makeIntegrityReporter } from "../items/integrity.js";
import { retryOnDeadlock } from "../items/reject.js";
import { openForIndex, type IndexOpen } from "../items/sealing.js";
import { loadSealedRows, scanSealedRows, type SealedRow } from "../items/store.js";
import type { KeyringStore } from "../keyring/store.js";
import type { Embedder } from "./embedder.js";

type Db = Pick<Pool | PoolClient, "query">;

/** The pgvector text form of a vector. Rejects anything that is not a finite number, so a bad model output never reaches the database as NaN. */
export function vectorLiteral(v: readonly number[]): string {
  if (v.length === 0 || !v.every(Number.isFinite)) throw new Error("embedding is not a vector of finite numbers");
  return `[${v.join(",")}]`;
}

/**
 * The most code points of one version's text that feed the keyword index. `to_tsvector` fails above 1 MB of lexemes and positions, and a write or a
 * rebuild must never fail because of it. The cap is far above the longest title and content `brain_remember` accepts (16,384 code points), so today
 * it changes nothing; it holds if that limit is raised. The embedder always gets the whole text.
 */
export const KEYWORD_TEXT_CAP = 50_000;
/**
 * PostgreSQL text cannot hold U+0000, and a note may carry one (the schema allows any code point), so the keyword index sees a space in its place.
 * Every path that feeds the keyword index goes through here: the write and the rebuild. The stored text is not touched.
 */
export const keywordText = (text: string): string => {
  const capped = text.length <= KEYWORD_TEXT_CAP ? text : Array.from(text).slice(0, KEYWORD_TEXT_CAP).join("");
  return capped.replaceAll("\u0000", " ");
};

/** The one cut into words, for the text of a note and for a search: every run of letters and digits. */
export const wordsIn = (text: string): string[] => text.match(/[\p{L}\p{N}]+/gu) ?? [];

/**
 * The addresses and codes of a text or a search, as written: a piece of three words or more, one of two or more with a digit ("AB-1234"), or a domain
 * name. So "don't", "and/or" and "e.g." are not among them, nor is a piece of letters and dashes alone ("up-to-date", "a-t-il"). Signs at its ends and
 * the scheme of an address are left out, so the full stop after a web address does not make it another one (the database's parser keeps that stop).
 */
export const wholeForms = (text: string): string[] => {
  const forms = text
    .toLowerCase()
    .split(/[\s<>()[\]{}"'’`|,;*]+/u)
    .map((piece) => (/[\p{L}\p{N}](?:.*[\p{L}\p{N}])?/su.exec(piece)?.[0] ?? "").replace(/^(?:[a-z][a-z0-9+.-]*:\/\/|mailto:)/, ""))
    .filter((form) => {
      const words = wordsIn(form).length;
      const marked = (words > 2 && /[^\p{L}\p{M}\p{Pd}]/u.test(form)) || (words === 2 && (/\p{N}/u.test(form) || /\p{L}{2}\.\p{L}{2}/u.test(form)));
      // The database refuses a longer word in a tsvector.
      return marked && Buffer.byteLength(form) <= 2000;
    });
  return [...new Set(forms)];
};

/**
 * The keyword index of one version, from the parameters of `tsvParams` (#190). PostgreSQL's parser keeps some signs inside a word ("brakes/gears" is one file
 * name to it), so the words are cut first, and each one counts as often as it is written. Added without positions, to be matched and not counted: the
 * parser's own forms of the whole text, and the pieces of `wholeForms`, by which a search for a whole address finds the version that holds it.
 */
export const tsvSql = (words: string, text: string, forms: string): string =>
  `to_tsvector('simple', ${words}) || strip(to_tsvector('simple', ${text})) || array_to_tsvector(string_to_array(${forms}, ' '))`;
export const tsvParams = (text: string): [words: string, text: string, forms: string] => {
  const kept = keywordText(text);
  return [wordsIn(kept).join(" "), kept, wholeForms(kept).join(" ")];
};

/**
 * What the readiness row names: the model, and the form of the keyword index. A change of that form gets a new suffix, so an index built in another form is not
 * ready and is rebuilt. An earlier release looks for the model ID alone, so it rebuilds too when it starts on this index.
 */
export const projectionId = (modelId: string): string => `${modelId}#words-2`;

/** Adds the projection row of one version: on the request's transaction at write time, so the item and its row commit or roll back together. */
export async function index(db: Db, versionId: string, text: string, vector: readonly number[]): Promise<void> {
  await db.query(`insert into search.entries (version_id, tsv, embedding) values ($1, ${tsvSql("$2", "$3", "$4")}, $5::vector)`, [versionId, ...tsvParams(text), vectorLiteral(vector)]);
}

/** Removes the projection row of one version (the indexer role or the owner; the app role cannot). */
export async function remove(db: Db, versionId: string): Promise<void> {
  await db.query("delete from search.entries where version_id = $1", [versionId]);
}

/** Whether a finished rebuild by this model, in this form of the keyword index, is on record. `search.state` is unlogged: a crash empties it, which is what makes search unavailable. */
export async function ready(db: Db, modelId: string): Promise<boolean> {
  return (await readiness(db, modelId)) !== null;
}

/** The readiness row for this model ID: the size of the vectors the projection holds (null while it holds none), or null when it is not ready. */
export async function readiness(db: Db, modelId: string): Promise<{ dimension: number | null } | null> {
  const { rows } = await db.query<{ dimension: number | null }>("select dimension from search.state where model_id = $1", [projectionId(modelId)]);
  return rows.length === 1 ? { dimension: (rows[0] as { dimension: number | null }).dimension } : null;
}

export interface RebuildResult {
  ready: boolean;
  /** Rows in the projection when the rebuild ended. */
  indexed: number;
  /** Versions that failed to open and were reported (REQ-CRYPT-126 item 5), and are still to be indexed when the rebuild ends. */
  reported: number;
  /** `search.indexable_count()`: the versions eligible for search, counted by a function no indexer policy can hide rows from. */
  expected: number;
  /** Why the projection is not ready, when it is not. */
  reason?: "count_mismatch" | "no_data_keys" | "mixed_vector_sizes";
}

export interface ProjectionDeps {
  /** The `witan_indexer` pool on the item store. */
  indexer: Pool;
  /** The request role's pool: reads the readiness row and writes integrity alerts, which the indexer role may not. */
  app: Pool;
  keys: KeyService;
  /** The keyring store on `witan_keyring_indexer`. */
  ring: KeyringStore;
  embedder: Embedder;
  clock: Clock;
  batchSize?: number;
  /** The least time between two background rebuild attempts. */
  retryMs?: number;
}

export interface Projection {
  ready(db?: Db): Promise<boolean>;
  /** Rebuilds from the item store and the keyring. Rejects on a keyring, database or embedder error and leaves search unavailable. One at a time. */
  rebuild(): Promise<RebuildResult>;
  /** Starts a background rebuild unless one is running or one started a moment ago. */
  ensure(): void;
  /** Resolves when no background rebuild is running. */
  idle(): Promise<void>;
  /** For the request context: ready, or false (starting a background rebuild) when it is not. Never throws. */
  healthy(): Promise<boolean>;
}

export function createProjection(d: ProjectionDeps): Projection {
  const batchSize = d.batchSize ?? 64;
  const retryMs = d.retryMs ?? 10_000;
  const report = makeIntegrityReporter({ pool: d.app, ring: d.ring, clock: d.clock });
  let running: Promise<RebuildResult> | null = null;
  let lastStart = Number.NEGATIVE_INFINITY;

  const count = async (db: Db, sql: string): Promise<number> => Number(((await db.query<{ n: number }>(sql)).rows[0] as { n: number }).n);

  /**
   * Opens a version for the index, or null when it is no longer one to index. A missing data key is a failure only when the row still names it (REQ-CRYPT-032
   * item 3): a delete ends the row before it destroys the key, and a transition moves the row before it removes the old wrap.
   */
  async function open(row: SealedRow): Promise<IndexOpen | null> {
    let r = await openForIndex(row, { keys: d.keys, ring: d.ring });
    for (let again = 0; again < 2 && !r.ok && r.reason === "missing_data_key"; again++) {
      const now = (await loadSealedRows(d.indexer, [row.id]))[0];
      if (!now || !["private", "pending", "published"].includes(now.status)) return null;
      r = await openForIndex(now, { keys: d.keys, ring: d.ring });
    }
    return r;
  }

  async function run(): Promise<RebuildResult> {
    const expectedAtStart = await count(d.indexer, "select search.indexable_count() as n");
    await d.ring.log({ event: "rebuild_start", at: d.clock.now(), count: expectedAtStart, trigger: "rebuild" });
    try {
      // Unavailable first: from here until the last check passes, no search is answered.
      await d.indexer.query("delete from search.state");
      await d.indexer.query("delete from search.entries");
      let after = "";
      let scanned = 0;
      const unopened: string[] = [];
      let missingKeys = 0;
      for (;;) {
        const rows = await scanSealedRows(d.indexer, after, batchSize);
        if (rows.length === 0) break;
        after = (rows[rows.length - 1] as { id: string }).id;
        const ok: Array<{ id: string; text: string }> = [];
        for (const row of rows) {
          const r = await open(row);
          if (r === null) continue;
          scanned++;
          if (r.ok) ok.push({ id: row.id, text: r.text.text });
          else {
            unopened.push(row.id);
            if (r.reason === "missing_data_key") missingKeys++;
            await report(r.reason, r.keyId);
          }
        }
        if (ok.length > 0) {
          const vectors = await d.embedder.embed(ok.map((o) => o.text));
          if (vectors.length !== ok.length) throw new Error("the embedder returned a different number of vectors");
          // Only what is still to be indexed: a version that was deleted or replaced while its batch was embedded is left out (migration 0088).
          const params = ok.map((o) => tsvParams(o.text));
          await retryOnDeadlock(() =>
            d.indexer.query("select search.add_entries($1::text[], $2::text[], $3::text[], $4::text[], $5::text[])", [ok.map((o) => o.id), params.map((p) => p[0]), params.map((p) => p[1]), params.map((p) => p[2]), vectors.map(vectorLiteral)]),
          );
        }
      }
      // A row for a version that is not to be indexed goes, whatever wrote it. The three counts are read in one statement, so
      // a replacement between them cannot make them differ, and a version that did not open counts only while it is still one to index.
      const live = "v.status in ('private', 'pending', 'published')";
      await d.indexer.query(`delete from search.entries e where not exists (select 1 from item_versions v where v.id = e.version_id and ${live})`);
      const { indexed, reported, expected } = (
        await d.indexer.query<{ indexed: number; reported: number; expected: number }>(
          `select (select count(*)::int from search.entries) as indexed,
                  (select count(*)::int from item_versions v where v.id = any ($1::text[]) and ${live}) as reported,
                  search.indexable_count() as expected`,
          [unopened],
        )
      ).rows[0] as { indexed: number; reported: number; expected: number };
      // Cass round 5: a keyring that holds no data key for any version while the item store holds versions is a broken read, not a finished rebuild,
      // even though every version counted as reported.
      // The vector column has no fixed size and the embedder checks one call at a time, so nothing above refuses a mixed set (an endpoint that changes size
      // while the rebuild runs gives batches of two sizes). More than one size is not a finished rebuild: not ready, and the next request retries.
      const sizes = indexed === 0 ? 0 : await count(d.indexer, "select count(distinct vector_dims(embedding))::int as n from search.entries");
      const reason =
        scanned > 0 && missingKeys === scanned ? "no_data_keys" : indexed + reported !== expected ? "count_mismatch" : sizes > 1 ? "mixed_vector_sizes" : undefined;
      if (reason === undefined) {
        // Every stored vector has one size (checked just above), and the dimension is read back from the table.
        const dimension = indexed === 0 ? null : await count(d.indexer, "select vector_dims(embedding) as n from search.entries limit 1");
        await d.indexer.query("insert into search.state (built_at, model_id, row_count, dimension) values (now(), $1, $2, $3)", [projectionId(d.embedder.modelId), indexed, dimension]);
      }
      await d.ring.log({
        event: "rebuild_end",
        at: d.clock.now(),
        count: indexed,
        ...(reason !== undefined ? { reason } : {}),
        detail: { reported, expected, ready: reason === undefined },
      });
      return { ready: reason === undefined, indexed, reported, expected, ...(reason !== undefined ? { reason } : {}) };
    } catch (e) {
      await d.ring.log({ event: "rebuild_end", at: d.clock.now(), reason: "failed", detail: { ready: false } }).catch(() => undefined);
      throw e;
    }
  }

  const self: Projection = {
    ready: (db = d.app) => ready(db, d.embedder.modelId),
    rebuild() {
      running ??= run().finally(() => {
        running = null;
      });
      return running;
    },
    ensure() {
      const now = d.clock.now().getTime();
      if (running || now - lastStart < retryMs) return;
      lastStart = now;
      self.rebuild().catch(() => undefined);
    },
    async idle() {
      await running?.catch(() => undefined);
    },
    async healthy() {
      try {
        if (await self.ready()) return true;
        self.ensure();
      } catch {
        // The database cannot be asked: unavailable, and the next request asks again.
      }
      return false;
    },
  };
  return self;
}
