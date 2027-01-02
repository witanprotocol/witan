// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The search test environment (Task 6): a keyed database, the world, a deterministic embedder, the projection on its own roles, and a way to put
// versions into the item store and the projection. The fake embedder is a hashed bag of words with synonym classes, so a test can plant items
// that are near a query in vector space without sharing a word with it, or share words without being near.
import pg from "pg";
import { establishContext, type ContextDeps, type RequestCtx } from "../../src/authz/context.js";
import type { Pdp } from "../../src/authz/pdp.js";
import { surviveLostConnections } from "../../src/db/lost-connection.js";
import { runtimeConfig } from "../../src/db/roles.js";
import type { PersonHandle } from "../../src/directory/types.js";
import { ID_PREFIXES, mintId } from "../../src/ids.js";
import { indexTextOf } from "../../src/items/sealing.js";
import { createKeyringStore, type KeyringStore } from "../../src/keyring/store.js";
import type { TokenContext } from "../../src/oauth/tokens.js";
import type { Embedder } from "../../src/search/embedder.js";
import { createProjection, index, projectionId, tsvParams, tsvSql, vectorLiteral, type Projection } from "../../src/search/projection.js";
import type { SearchAlarm, SearchDeps } from "../../src/search/query.js";
import { addAgent, addGrant, makeWorld, type World } from "./authz.js";
import type { ExternalCitation } from "../../src/items/sealing.js";
import { bodyOf, noReadAudit, seedVersion, type SeedOptions } from "./items.js";
import { startKeyed, type Keyed } from "./keys.js";

const DIMS = 48;
const SYNONYMS: Record<string, string> = { automobile: "car", vehicle: "car", cars: "car", sedan: "car" };

function hash(s: string): number {
  let h = 2166136261;
  for (const c of s) h = Math.imul(h ^ c.codePointAt(0)!, 16777619) >>> 0;
  return h;
}

/** A hashed bag of words with synonym classes, L2-normalised. Deterministic and offline. */
export function vectorOf(text: string): number[] {
  const v = new Array<number>(DIMS).fill(0);
  for (const t of text.toLowerCase().match(/[\p{L}\p{N}]+/gu) ?? []) {
    const d = hash(SYNONYMS[t] ?? t) % DIMS;
    v[d] = (v[d] ?? 0) + 1;
  }
  v[DIMS - 1] = (v[DIMS - 1] ?? 0) + 0.001; // never the zero vector
  const n = Math.sqrt(v.reduce((a, x) => a + x * x, 0));
  return v.map((x) => x / n);
}

export class FakeEmbedder implements Embedder {
  modelId = "fake-embed-1";
  fail = false;
  /** The model is not available (the request context's embedder check), as opposed to failing a call. */
  down = false;
  calls = 0;
  healthy(): boolean {
    return !this.down;
  }
  async embed(texts: readonly string[]): Promise<number[][]> {
    this.calls++;
    if (this.fail) throw new Error("embedder down");
    return texts.map(vectorOf);
  }
}

export interface SearchEnv {
  k: Keyed;
  w: World;
  embedder: FakeEmbedder;
  /** The app role's keyring store (writes). */
  ring: KeyringStore;
  /** The rebuild's keyring store: `witan_keyring_indexer`. */
  idxRing: KeyringStore;
  /** A superuser connection to the keyring database. */
  kr: pg.Pool;
  projection: Projection;
  alarms: SearchAlarm[];
  deps: SearchDeps;
  ctxFor(person: string, agent?: string, wrapPdp?: (pdp: Pdp) => Pdp): Promise<RequestCtx>;
  /** A sealed version in the item store and its projection row (owner pool). */
  put(o: {
    scope: string;
    kind: "private" | "group" | "org";
    status?: "private" | "pending" | "published" | "superseded" | "withheld";
    writer: string;
    title: string;
    content: string;
    label?: string;
    external?: ExternalCitation[];
    target?: { id: string; kind: "group" | "org" };
    supersedes?: string;
    agent?: SeedOptions["agent"];
  }): Promise<string>;
  /** `n` placeholder versions with projection rows, in one statement each (no real sealing: for ranking and filtering tests). */
  bulk(n: number, o: { scope: string; kind: "group" | "org"; writer: string; text: (i: number) => string }): Promise<string[]>;
  /** Writes the readiness row for the fake model, as a finished rebuild would (the ranking tests do not rebuild). */
  markReady(): Promise<void>;
  stop(): Promise<void>;
}

export async function startSearchEnv(dbOpts: { hostPort?: number } = {}): Promise<SearchEnv> {
  const k = await startKeyed({}, {}, dbOpts);
  const embedder = new FakeEmbedder();
  const ring = createKeyringStore(runtimeConfig(k.db.cfg));
  const w = await makeWorld(k.db.pool, { pool: k.db.pool, ring: k.ring, keys: k.keys, clock: k.clock });
  const idxRing = createKeyringStore(k.db.indexerCfg);
  const kr = new pg.Pool({ connectionString: k.db.cfg.keyringDatabaseUrl, max: 2 });
  surviveLostConnections(kr);
  const alarms: SearchAlarm[] = [];
  const projection = createProjection({ indexer: k.db.indexer, app: k.db.app, keys: k.keys, ring: idxRing, embedder, clock: k.clock });

  await addAgent(k.db.pool, w.orgId, "ag-all", "approved");
  for (const selector of ["groups", "org", "private"] as const) await addGrant(k.db.pool, "ag-all", { selector, actions: ["read", "write_private", "propose", "supersede"], effect: "allow" });
  await addAgent(k.db.pool, w.orgId, "ag-nopriv", "approved");
  for (const selector of ["groups", "org"] as const) await addGrant(k.db.pool, "ag-nopriv", { selector, actions: ["read"], effect: "allow" });
  await addGrant(k.db.pool, "ag-nopriv", { selector: "private", actions: ["read"], effect: "deny" });

  const token = (handle: string, clientId: string): TokenContext => ({ handle: handle as PersonHandle, clientId, sessionId: "sess-1", orgId: w.orgId, tokenId: "jti" });
  const cdeps = (wrapPdp?: (pdp: Pdp) => Pdp): ContextDeps => ({ pool: k.db.app, directory: w.directory, keys: k.keys, clock: k.clock, readAudit: noReadAudit, ...(wrapPdp ? { wrapPdp } : {}) });
  const seedOpts = { keys: k.keys, ring, pool: k.db.pool };

  return {
    k,
    w,
    embedder,
    ring,
    idxRing,
    kr,
    projection,
    alarms,
    deps: { embedder, alarm: (a) => alarms.push(a) },
    ctxFor: (person, agent = "ag-all", wrapPdp) => establishContext(cdeps(wrapPdp), token(person, agent)),
    async put(o) {
      const status = o.status ?? (o.kind === "private" ? "private" : "published");
      const s = await seedVersion(seedOpts, {
        orgId: w.orgId,
        scopeId: o.scope,
        scopeKind: o.kind,
        status,
        writer: o.writer,
        body: bodyOf({ title: o.title, content: o.content, label: o.label ?? null, external: o.external ?? [] }),
        ...(o.target ? { targetScopeId: o.target.id, targetScopeKind: o.target.kind } : {}),
        ...(o.supersedes ? { supersedes: o.supersedes } : {}),
        ...(o.agent !== undefined ? { agent: o.agent } : {}),
        ...(o.kind === "private" ? {} : { versionNumber: 1 }),
      });
      const text = indexTextOf({ title: o.title, content: o.content });
      await index(k.db.pool, s.id, text, (await embedder.embed([text]))[0] ?? []);
      return s.id;
    },
    async bulk(n, o) {
      const ids = Array.from({ length: n }, () => mintId(ID_PREFIXES.version));
      const texts = ids.map((_, i) => o.text(i));
      const vectors = await embedder.embed(texts);
      await k.db.pool.query(
        `insert into item_versions (id, item_id, org_id, scope_id, scope_kind, status, writer_handle, agent_written, trust_level, version_number, dek_id, body)
         select id, 'it_' || id, $2, $3, $4, 'published', $5, true, 'unreviewed', 1, 'dk_' || id, '\\x00' from unnest($1::text[]) as t(id)`,
        [ids, w.orgId, o.scope, o.kind, o.writer],
      );
      const params = texts.map(tsvParams);
      await k.db.pool.query(
        `insert into search.entries (version_id, tsv, embedding) select id, ${tsvSql("w", "t", "f")}, v::vector from unnest($1::text[], $2::text[], $3::text[], $4::text[], $5::text[]) as x(id, w, t, f, v)`,
        [ids, params.map((p) => p[0]), params.map((p) => p[1]), params.map((p) => p[2]), vectors.map(vectorLiteral)],
      );
      return ids;
    },
    async markReady() {
      await k.db.pool.query("delete from search.state");
      await k.db.pool.query("insert into search.state (built_at, model_id, row_count) values (now(), $1, 0)", [projectionId(embedder.modelId)]);
    },
    async stop() {
      await kr.end().catch(() => undefined);
      await idxRing.close().catch(() => undefined);
      await ring.close().catch(() => undefined);
      await k.stop();
    },
  };
}
