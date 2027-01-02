// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Bringing back a hidden version (REQ-SEC-053, 059, 082). Its text was opened and its search vector made before the transaction, which takes the locks, decides everything again on
// the locked rows and holds the whole change: the version, the one it replaces, both histories, the search index and the audit record. Its key and its number do not change.
import { createHash } from "node:crypto";
import type { Pool, PoolClient } from "pg";
import { actions, pageActor, systemActor, withAuditRetries, type ActionId, type Audit, type AuditEntry, type AppendedHead } from "../audit/index.js";
import type { PageSession } from "../auth/sessions.js";
import { rlsSettingsOf, showWithheld, type ContextDeps } from "../authz/context.js";
import { checkRestoreAnswerForPage, checkWithheldForPage, establishPageContext, userMay, type PageCtx } from "../authz/page.js";
import { createPdp } from "../authz/pdp.js";
import type { PepContext } from "../authz/pep.js";
import type { PagePermit, VersionRef } from "../authz/permit.js";
import type { Clock } from "../clock.js";
import { stewardScopesOf } from "../directory/stewards.js";
import type { Embedder } from "../search/embedder.js";
import { tsvParams, tsvSql, vectorLiteral } from "../search/projection.js";
import { windowOpen } from "./approve.js";
import { removedSourceWalk, sourceFacts, storedSnapshot, type Reached, type SourceFact } from "./declass.js";
import { storedListedScopes } from "./listed.js";
import type { SnapshotRow } from "./provenance.js";
import { retryOnDeadlock, sealedRow, type LockedRow } from "./reject.js";
import type { SealedRow } from "./store.js";
import { indexTextOf, type ItemBody } from "./sealing.js";
import { transitionVersion, type TransitionDeps } from "./transition.js";

type Db = Pick<Pool | PoolClient, "query">;

/** What a restore asks for now. Each list is sorted, so the same state always gives the same lists. */
export interface RestoreCheck {
  /** The sources that somebody has to look at, each as its version and a place. */
  checked: string[];
  /** The same, and once more for each that is gone, with when it left: the state that an open page was made for. */
  compared: string[];
  /** What an answer is given for (`storedSources`). */
  stored: string[];
  /** The places whose steward has to agree. */
  asks: string[];
  /** The places that each of those stewards has to be a member of, because the text may carry content of any of them (REQ-SEC-037). */
  counted: string[];
  /** False when the server does not know a place that it would have to ask: then nobody can agree, and the version stays hidden. */
  known: boolean;
}

const pair = (r: Reached): string => `${r.versionId} ${r.recordedScopeId}`;

/**
 * What an answer is given for: the sources that somebody has to look at, and every recorded source that is gone, with when it left. One that leaves adds an entry, and that
 * ends the answers given before it; one that comes back adds none. Also for a source that the walk does not reach: one before it can be back and end the walk there.
 */
export function storedSources(rows: readonly SnapshotRow[], facts: ReadonlyMap<string, SourceFact>, reached: readonly Reached[]): string[] {
  const left = rows.flatMap((r) => {
    const fact = facts.get(r.versionId);
    return fact?.goneFrom ? [`${r.versionId} gone ${fact.goneAt ?? "?"}`] : [];
  });
  return [...new Set([...reached.map(pair), ...left])].sort();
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
  const compared = reached.flatMap((r) => {
    const fact = facts.get(r.versionId);
    return [pair(r), ...(fact?.goneFrom ? [`${pair(r)} gone ${fact.goneAt ?? "?"}`] : [])];
  });
  return {
    checked: reached.map(pair).sort(),
    compared: compared.sort(),
    stored: storedSources(rows, facts, reached),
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

/** The days that the page of one hidden version shows to its steward. `askedAt`: somebody last asked for it back, whatever became of that. */
export async function withheldDays(db: Db, versionId: string): Promise<{ hiddenAt: Date | null; askedAt: Date | null }> {
  const r = (await db.query<{ hidden_at: Date | null; asked_at: Date | null }>("select hidden_at, asked_at from witan_withheld_days($1)", [versionId])).rows[0];
  return { hiddenAt: r?.hidden_at ?? null, askedAt: r?.asked_at ?? null };
}

/** A question that the person of the connection may answer, without anything of the hidden version: for `place`, built on content of `sourcePlace`. */
export interface OfferedRestore {
  id: string;
  sourcePlace: string;
  place: string;
  /** The latest request. */
  askedAt: Date;
}

/** In the order of their random IDs. Read live every time, each decided as on its own page, and no hidden version stays open to the connection after it. */
export async function offeredRestores(c: PageCtx): Promise<OfferedRestore[]> {
  const { rows } = await c.client.query<{ id: string; source_place: string; place: string; asked_at: Date }>("select id, source_place, place, asked_at from witan_restore_offered()");
  const offered: OfferedRestore[] = [];
  for (const r of rows) if (await questionForPage(c, r.id)) offered.push({ id: r.id, sourcePlace: r.source_place, place: r.place, askedAt: r.asked_at });
  await showWithheld(c.client, []);
  return offered;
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

/** Brings the version back on this transaction, by its steward or, when it is the last answer of a request, by the server. Only after every check. */
async function apply(tx: PoolClient, versionId: string, by: "steward" | "answer", at: Date, index: IndexRow): Promise<"published" | "superseded"> {
  const { rows } = await tx.query<{ now: "published" | "superseded" }>(
    `select witan_restore_apply($1, $2, $3, ${tsvSql("$4::text", "$5::text", "$6::text")}, $7) as now`,
    [versionId, by === "answer", at, ...index.words, index.vector],
  );
  return (rows[0] as { now: "published" | "superseded" }).now;
}

type Why = "stale" | "not_fresh" | "changed";

interface Change {
  versionId: string;
  session: PageSession;
  caller: PageCtx;
  /** Locks the version and what goes with it, and answers only when the person may do this now. */
  lock: { sql: string; param: string };
  /** On the locked rows, with the decision point of this transaction: the reason to do nothing, or null. */
  check(tx: PoolClient, row: SealedRow, now: PageCtx): Promise<Why | null>;
  /** Makes the change and gives its audit records. */
  make(tx: PoolClient, row: SealedRow): Promise<AuditEntry[]>;
}

/** One change about a hidden version in one transaction. Null when it was made, and otherwise nothing changed. */
async function change(deps: RestoreDeps, c: Change): Promise<Why | null> {
  const person = c.session.handle;
  const floorRead = await deps.audit.beginFloor();
  let head: AppendedHead | undefined;
  let why: Why | null = null;
  await transitionVersion(
    { keys: deps.keys, ring: deps.ring, ...deps.transition },
    {
      versionId: c.versionId,
      rewrap: false,
      settings: rlsSettingsOf({ person, ownScope: c.caller.privateScopeId, readScopes: [], privateReadable: false, stewardScopes: await stewardScopesOf(deps.transition.pool, person, c.caller.org) }),
      lockAndLoad: async (tx) => {
        const r = (await tx.query<LockedRow>(c.lock.sql, [c.lock.param])).rows[0];
        return r ? sealedRow(r) : null;
      },
      decide: async (tx, row) => {
        why = row.orgId === c.caller.org && row.id === c.versionId ? await c.check(tx, row, { ...c.caller, pdp: createPdp({ db: tx, directory: deps.context.directory, orgId: c.caller.org }) }) : "stale";
        return why ? null : row;
      },
      apply: async (tx, row) => {
        const entries = await c.make(tx, row);
        // The last statement on the client (the interface refuses any other after it, but the commit).
        head = await deps.audit.append(tx, floorRead, entries);
      },
    },
  );
  if (!head) return why ?? "stale";
  await deps.audit.afterCommit(head);
  return null;
}

const again = <T>(run: () => Promise<T>): Promise<T> => retryOnDeadlock(() => withAuditRetries(run));

/** The check of this moment, on the locked rows: a new statement, so it sees what was committed while the locks were waited for. */
async function freshCheck(tx: PoolClient, versionId: string): Promise<RestoreCheck> {
  await showWithheld(tx, [versionId]);
  return restoreCheck(tx, versionId);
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
export type BringBackResult = { kind: "back" } | { kind: "sent" } | { kind: "refused"; why: Why | "damaged" };

/**
 * A steward of its scope asks for a hidden version back (REQ-SEC-053). It comes back at once when nobody else has to agree, or everybody has; otherwise the request waits for them.
 * With an open request of somebody else, this steward is the one who asks from now on.
 */
export async function bringBack(deps: RestoreDeps, input: BringBackInput): Promise<BringBackResult> {
  const { versionId, session } = input;
  const ready = await prepare(deps, session, async (ctx) => {
    const permit = await checkWithheldForPage(ctx, versionId);
    return permit && { permit };
  });
  if (typeof ready === "string") return { kind: "refused", why: ready };
  let back = false;
  let check: RestoreCheck;
  const why = await again(() =>
    change(deps, {
      versionId,
      session,
      caller: ready.caller,
      lock: { sql: "select * from witan_restore_lock($1)", param: versionId },
      check: async (tx, row, now) => {
        if (!(await userMay(now, row, "withheld_manage"))) return "stale";
        if (!(await windowOpen(tx, session.id, deps.clock.now()))) return "not_fresh";
        if ((await restoreOutcome(tx, versionId)) !== input.seen) return "changed";
        check = await freshCheck(tx, versionId);
        return null;
      },
      make: async (tx, row) => {
        const actionId = deps.audit.newActionId();
        // With a place that is not known the request is kept and offered to nobody.
        const asked = [versionId, actionId, deps.clock.now(), check.stored, check.counted, check.known ? check.asks : []];
        const { rows } = await tx.query<{ complete: boolean }>("select witan_restore_ask($1, $2, $3, $4, $5, $6) as complete", asked);
        back = check.known && rows[0]?.complete === true;
        const common = { actionId, actor: pageActor(session), scope: row.scopeId };
        if (!back) return [actions.versionRestoreRequest({ ...common, withheld: versionId })];
        return [actions.versionRestore({ ...common, restored: versionId, status: await apply(tx, versionId, "steward", deps.clock.now(), ready.index) })];
      },
    }),
  );
  return why ? { kind: "refused", why } : { kind: back ? "back" : "sent" };
}

/** The question whether a hidden version may come back, as the steward of one source place may answer it now. */
export interface RestoreQuestion {
  permit: PagePermit;
  /** The source place that this answer is for. */
  place: string;
  check: RestoreCheck;
  /** What the form of the page carries: an answer counts only for the sources that the page told about. */
  seen: string;
}

const digestOf = (check: RestoreCheck): string => createHash("sha256").update(JSON.stringify(check.compared)).digest("hex");

/** May this person answer for the place, as the request has it and as everything is now? */
async function mayAnswer(db: Db, ctx: PepContext, row: VersionRef, place: string, check: RestoreCheck): Promise<boolean> {
  return (await userMay(ctx, row, "restore_answer", place)) && (await mayAgree(db, check, place)).includes(ctx.person);
}

/** Null for every reason the person may not answer it, a question that does not exist included. Otherwise the page's transaction sees the hidden version from now on. */
export async function questionForPage(c: PageCtx, questionId: string): Promise<RestoreQuestion | null> {
  let check: RestoreCheck | undefined;
  const found = await checkRestoreAnswerForPage(c, questionId, async (versionId, place) => {
    check = await restoreCheck(c.client, versionId);
    return (await mayAgree(c.client, check, place)).includes(c.person);
  });
  return found && check ? { ...found, check, seen: digestOf(check) } : null;
}

export interface AnswerInput {
  /** The random ID of the question, its address. */
  questionId: string;
  session: PageSession;
}

/** `recorded` is the answer whether or not it was the last one. */
export type AnswerResult = { kind: "recorded" } | { kind: "refused"; why: Why | "damaged" };

/** The steward of a source place agrees, for the sources that the page told about (`seen`). With the last answer the server brings the version back (REQ-SEC-053). */
export async function allowRestore(deps: RestoreDeps, input: AnswerInput & { seen: string }): Promise<AnswerResult> {
  const { questionId, session } = input;
  const ready = await prepare(deps, session, (ctx) => questionForPage(ctx, questionId));
  if (typeof ready === "string") return { kind: "refused", why: ready };
  const { place, permit } = ready.found;
  let check: RestoreCheck;
  const why = await again(() =>
    change(deps, {
      versionId: permit.id,
      session,
      caller: ready.caller,
      lock: { sql: "select * from witan_restore_answer_lock($1)", param: questionId },
      check: async (tx, row, now) => {
        check = await freshCheck(tx, row.id);
        if (!(await mayAnswer(tx, now, row, place, check))) return "stale";
        if (!(await windowOpen(tx, session.id, deps.clock.now()))) return "not_fresh";
        return digestOf(check) === input.seen ? null : "changed";
      },
      make: async (tx, row) => {
        const at = deps.clock.now();
        const { rows } = await tx.query<{ action_id: ActionId; complete: boolean }>("select action_id, complete from witan_restore_agree($1, $2, $3, $4, $5)", [questionId, at, check.stored, check.counted, check.asks]);
        const asked = rows[0] as { action_id: ActionId; complete: boolean };
        const agreed = actions.versionDeclassify({ actor: pageActor(session), withheld: row.id, sourceScope: place, self: row.writerHandle === session.handle });
        if (!asked.complete) return [agreed];
        const status = await apply(tx, row.id, "answer", at, ready.index);
        return [agreed, actions.versionRestore({ actionId: asked.action_id, actor: systemActor(), restored: row.id, scope: row.scopeId, status })];
      },
    }),
  );
  return why ? { kind: "refused", why } : { kind: "recorded" };
}

/** The steward of a source place keeps it hidden. That ends the request and every answer to it. Nothing becomes readable, so it asks for no new second factor. */
export async function refuseRestore(deps: RestoreDeps, input: AnswerInput): Promise<AnswerResult> {
  const { questionId, session } = input;
  const caller = await establishPageContext(deps.context, session.handle, session.id);
  let question: RestoreQuestion | null;
  try {
    question = await questionForPage(caller, questionId);
  } finally {
    await caller.abort();
  }
  if (!question) return { kind: "refused", why: "stale" };
  const { place, permit } = question;
  const why = await again(() =>
    change(deps, {
      versionId: permit.id,
      session,
      caller,
      lock: { sql: "select * from witan_restore_answer_lock($1)", param: questionId },
      check: async (tx, row, now) => ((await mayAnswer(tx, now, row, place, await freshCheck(tx, row.id))) ? null : "stale"),
      make: async (tx, row) => {
        await tx.query("select witan_restore_refuse($1)", [questionId]);
        return [actions.versionDeclassifyReject({ actor: pageActor(session), withheld: row.id, sourceScope: place })];
      },
    }),
  );
  return why ? { kind: "refused", why } : { kind: "recorded" };
}
