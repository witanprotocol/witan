// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Bringing back a hidden version (REQ-SEC-053, 059, 082). Its text was opened and its search vector made before the transaction, which takes the locks, decides everything again on
// the locked rows and holds the whole change: the version, the one it replaces, both histories, the search index and the audit record. Its key and its number do not change.
import type { Pool, PoolClient } from "pg";
import { actions, pageActor, withAuditRetries, type Audit, type AppendedHead } from "../audit/index.js";
import type { PageSession } from "../auth/sessions.js";
import { rlsSettingsOf, showWithheld, type ContextDeps } from "../authz/context.js";
import { checkWithheldForPage, establishPageContext, userMay, type PageCtx } from "../authz/page.js";
import { createPdp } from "../authz/pdp.js";
import type { PagePermit } from "../authz/permit.js";
import type { Clock } from "../clock.js";
import { stewardScopesOf } from "../directory/stewards.js";
import type { Embedder } from "../search/embedder.js";
import { tsvParams, tsvSql, vectorLiteral } from "../search/projection.js";
import { windowOpen } from "./approve.js";
import { removedSourceWalk, sourceFacts, storedSnapshot } from "./declass.js";
import { storedListedScopes } from "./listed.js";
import { retryOnDeadlock, sealedRow, type LockedRow } from "./reject.js";
import { indexTextOf, type ItemBody } from "./sealing.js";
import { transitionVersion, type TransitionDeps } from "./transition.js";

type Db = Pick<Pool | PoolClient, "query">;

/** What a restore asks for now. Each list is sorted, so the same state always gives the same lists. */
export interface RestoreCheck {
  /** The sources that somebody has to look at, each as its version and a place. */
  checked: string[];
  /** The places whose steward has to agree. */
  asks: string[];
  /** The places that each of those stewards has to be a member of, because the text may carry content of any of them (REQ-SEC-037). */
  counted: string[];
  /** False when the server does not know a place that it would have to ask: then nobody can agree, and the version stays hidden. */
  known: boolean;
}

/**
 * Who has to agree before this hidden version comes back to its scope (REQ-SEC-053). The one place that decides it: at the press, on the pages and at every answer. The
 * connection must see the version (`showWithheld`); it throws when it does not, because without its sources nobody would be asked.
 */
export async function restoreCheck(db: Db, versionId: string): Promise<RestoreCheck> {
  const own = (await db.query<{ scope_id: string; writer_handle: string }>("select scope_id, writer_handle from item_versions where id = $1 and status = 'withheld'", [versionId])).rows[0];
  if (!own) throw new Error("restore: the hidden version is not open to this connection");
  const rows = await storedSnapshot(db, versionId);
  const listed = await storedListedScopes(db, versionId);
  const facts = await sourceFacts(db, [...rows, { versionId, recordedScopeId: own.scope_id }]);
  const reached = removedSourceWalk(rows, facts, versionId);
  const direct = rows.filter((r) => r.kind !== "chain");
  const directPlaces = direct.flatMap((r) => [r.recordedScopeId, facts.get(r.versionId)?.goneFrom ?? r.recordedScopeId]);
  const places = [...new Set([...reached.map((r) => r.recordedScopeId), ...directPlaces, ...listed])];
  const found = await db.query<{ id: string; kind: string; owner_handle: string | null }>("select id, kind, owner_handle from scopes where id = any ($1::text[])", [places]);
  const scopes = new Map(found.rows.map((s) => [s.id, s]));
  const fits = (id: string): boolean => id === own.scope_id || scopes.get(id)?.kind === "org" || (scopes.get(id)?.kind === "private" && scopes.get(id)?.owner_handle === own.writer_handle);
  const asks = new Set(reached.map((r) => r.recordedScopeId).filter((id) => !fits(id)));
  const counted = new Set(places.filter((id) => !fits(id)));
  if (direct.some((r) => r.kind === "request")) for (const id of [...directPlaces.filter((p) => scopes.get(p)?.kind === "group"), ...listed]) counted.add(id);
  return {
    checked: reached.map((r) => `${r.versionId} ${r.recordedScopeId}`).sort(),
    asks: [...asks].sort(),
    counted: [...counted].sort(),
    known: [...asks].every((id) => scopes.has(id)) && reached.every((r) => facts.get(r.versionId)?.known === true),
  };
}

/** Who may agree for this place, as this check has it. */
export async function mayAgree(db: Db, check: RestoreCheck, place: string): Promise<string[]> {
  if (!check.known || !check.asks.includes(place)) return [];
  const { rows } = await db.query<{ h: string }>("select witan_restore_qualifying as h from witan_restore_qualifying($1, $2::text[])", [place, check.counted]);
  return rows.map((r) => r.h);
}

/** How it comes back: as the current version, as one that `replaces` the version people see now, or as an `older` one. */
export type RestoreOutcome = "current" | "replaces" | "older";

/** Null when the person of the connection does not steward its scope, or it is not hidden. */
export async function restoreOutcome(db: Db, versionId: string): Promise<RestoreOutcome | null> {
  return (await db.query<{ o: RestoreOutcome | null }>("select witan_restore_outcome($1) as o", [versionId])).rows[0]?.o ?? null;
}

/** `keys` and `ring` are only handed to the transition. */
export interface RestoreDeps extends Pick<TransitionDeps, "keys" | "ring"> {
  context: ContextDeps;
  /** Opens permitted versions on a page's connection (`web/page-open.ts`). `later` is for after the page gave its connection back. */
  open: (ctx: PageCtx, permits: readonly PagePermit[]) => Promise<{ bodies: Map<string, ItemBody>; later: () => Promise<void> }>;
  embedder: Embedder;
  transition: Pick<TransitionDeps, "pool" | "bounds" | "step" | "monotonicMs" | "report">;
  clock: Clock;
  audit: Pick<Audit, "beginFloor" | "append" | "afterCommit" | "newActionId">;
}

/** The row of the search index, ready to be stored. */
interface IndexRow {
  words: ReturnType<typeof tsvParams>;
  vector: string;
}

/**
 * Opens the hidden version that `permitOf` allows and makes its index row, before anything is locked. The connection is given back before the vector is made. Every press and
 * every answer comes through here, also when the version will not come back: a failure or a longer wait must not tell that an answer was the last one.
 */
async function prepare<P extends { permit: PagePermit }>(deps: RestoreDeps, session: PageSession, permitOf: (ctx: PageCtx) => Promise<P | null>): Promise<{ caller: PageCtx; found: P; index: IndexRow } | "stale" | "damaged"> {
  const caller = await establishPageContext(deps.context, session.handle, session.id);
  let found: P | null;
  let body: ItemBody | undefined;
  let later = async (): Promise<void> => undefined;
  try {
    found = await permitOf(caller);
    if (!found) return "stale";
    const opened = await deps.open(caller, [found.permit]);
    later = opened.later;
    body = opened.bodies.get(found.permit.id);
  } finally {
    await caller.abort();
    await later();
  }
  if (!body) return "damaged";
  const text = indexTextOf(body);
  const vector = (await deps.embedder.embed([text]))[0];
  if (!vector) throw new Error("the embedder returned no vector");
  return { caller, found, index: { words: tsvParams(text), vector: vectorLiteral(vector) } };
}

/** Brings the version back on this transaction. Only after every check. */
async function apply(tx: PoolClient, versionId: string, at: Date, index: IndexRow): Promise<"published" | "superseded"> {
  const { rows } = await tx.query<{ now: "published" | "superseded" }>(`select witan_restore_apply($1, $2, ${tsvSql("$3::text", "$4::text", "$5::text")}, $6) as now`, [versionId, at, ...index.words, index.vector]);
  return (rows[0] as { now: "published" | "superseded" }).now;
}

export interface BringBackInput {
  versionId: string;
  /** What the page said about how it comes back. The steward is asked again when that is another way by now. */
  seen: RestoreOutcome;
  session: PageSession;
}

/**
 * `sent`: somebody else has to agree, and the version stays hidden. Nothing changed when it is `refused`. `stale` is for the page of a random reference: the person may not act on
 * it, or it is not hidden any more. `damaged`: its text does not open, so it cannot come back.
 */
export type BringBackResult = { kind: "back" } | { kind: "sent" } | { kind: "refused"; why: "stale" | "not_fresh" | "changed" | "damaged" };

/** A steward of its scope asks for a hidden version back (REQ-SEC-053). */
export async function bringBack(deps: RestoreDeps, input: BringBackInput): Promise<BringBackResult> {
  const ready = await prepare(deps, input.session, async (ctx) => {
    const permit = await checkWithheldForPage(ctx, input.versionId);
    return permit && { permit };
  });
  if (typeof ready === "string") return { kind: "refused", why: ready };
  return retryOnDeadlock(() => withAuditRetries(() => press(deps, input, ready.caller, ready.index)));
}

async function press(deps: RestoreDeps, input: BringBackInput, caller: PageCtx, index: IndexRow): Promise<BringBackResult> {
  const { session, versionId } = input;
  const person = session.handle;
  const floorRead = await deps.audit.beginFloor();
  let head: AppendedHead | undefined;
  let why: "stale" | "not_fresh" | "changed" = "stale";
  let sent = false;
  const result = await transitionVersion(
    { keys: deps.keys, ring: deps.ring, ...deps.transition },
    {
      versionId,
      rewrap: false,
      settings: rlsSettingsOf({ person, ownScope: caller.privateScopeId, readScopes: [], privateReadable: false, stewardScopes: await stewardScopesOf(deps.transition.pool, person, caller.org) }),
      lockAndLoad: async (tx) => {
        const r = (await tx.query<LockedRow>("select * from witan_restore_lock($1)", [versionId])).rows[0];
        return r ? sealedRow(r) : null;
      },
      decide: async (tx, row) => {
        // The steward of this moment, and only then the row.
        const now = { ...caller, pdp: createPdp({ db: tx, directory: deps.context.directory, orgId: caller.org }) };
        if (row.orgId !== caller.org || !(await userMay(now, row, "withheld_manage"))) return null;
        if (!(await windowOpen(tx, session.id, deps.clock.now()))) return (why = "not_fresh"), null;
        if ((await restoreOutcome(tx, versionId)) !== input.seen) return (why = "changed"), null;
        await showWithheld(tx, [versionId]);
        const check = await restoreCheck(tx, versionId);
        sent = !check.known || check.asks.length > 0;
        return sent ? null : row;
      },
      apply: async (tx, row) => {
        const status = await apply(tx, versionId, deps.clock.now(), index);
        // The last statement on the client (the interface refuses any other after it, but the commit).
        head = await deps.audit.append(tx, floorRead, actions.versionRestore({ actor: pageActor(session), restored: versionId, scope: row.scopeId, status }));
      },
    },
  );
  if (sent) return { kind: "sent" };
  if (result.kind === "stale" || !head) return { kind: "refused", why };
  await deps.audit.afterCommit(head);
  return { kind: "back" };
}
