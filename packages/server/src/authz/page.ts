// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The read path of the human pages (REQ-AUTHZ-002 table, REQ-SEC-037, REQ-SEC-052, REQ-SEC-070 item 5). A page asks about the human only: no agent is
// involved and none can be, because the page actions are evaluated for the user subject alone. Three purposes: `approve` (a steward of the target scope
// reads a ready proposal), `declassify` (a qualifying steward of a recorded scope reads the proposal while a requirement for that scope is open) and
// `brain` (a person reads what is shared with them and what they wrote, `web/brain.ts`).
// The answer is a `PagePermit`, a second brand that only this module makes; `openVersions` accepts it, no tool function does.
//
// A page response that carries a title or content of a version records every such version in the read log, on the page's own transaction, and commits
// before the first byte is sent (`commitPageReads`). If that fails the page carries no title or content of any version (Kai PI12).
import type { PoolClient } from "pg";
import { raiseAlert } from "../alerts/raise.js";
import { getOrgId } from "../directory/org.js";
import { stewardScopesOf } from "../directory/stewards.js";
import { sourceFacts, removedAmong, removedSourceWalk, storedSnapshot } from "../items/declass.js";
import { storedListedScopes } from "../items/listed.js";
import { ReadAudit, type Displayed, type ShownVersions } from "../items/read-audit.js";
import { record, recordedScope, type ReadEntry } from "../items/read-log.js";
import type { PersonHandle } from "../directory/types.js";
import { privateScopeOf, applyRlsSettings, endRequest, showWithheld, ContextRejected, ContextUnavailable, failureClass, type ContextDeps } from "./context.js";
import { createPdp, type ListRecords, type PageActionName, type Pdp } from "./pdp.js";
import { guarded, requestContextOf, searchAll, strictDecisions, type PepContext, type ScopeInfo } from "./pep.js";
import { issuePagePermit, type PagePermit, type VersionRef } from "./permit.js";

export type PagePurpose = "approve" | "declassify";

/** One human page request: a transaction with the human's settings and nothing of an agent. */
export interface PageCtx extends PepContext {
  client: PoolClient;
  /** The scopes this person stewards now, from live facts (not narrowed by any agent). */
  stewardScopes: string[];
  /** The shared scopes this person may read now: their groups' scopes and the org scope. */
  readScopes: string[];
  /** As on `RequestCtx`: the read audit record is written by `commit` and by `abort`. */
  audit: ReadAudit;
  commit(shown: ShownVersions): Promise<void>;
  abort(): Promise<void>;
}

/**
 * Opens a page request for a signed-in human: live facts (a disabled person is rejected), the key service serving, one REPEATABLE READ transaction
 * with `witan.steward_scopes` set from the live steward rows and `witan.declass_scope` set to `declassScope` only when the caller has already checked
 * the REQ-SEC-037 qualification for it. The agent field is empty and is never evaluated. `sessionId` is the record ID of the page session.
 *
 * `brain` is for the Brain pages: the person's own private notes are readable too. `"notes"`, for every page that shows a title, leaves the steward setting out,
 * so the database itself hides another person's pending version from it; `"home"` keeps it, to count what waits.
 */
export async function establishPageContext(deps: ContextDeps, handle: PersonHandle, sessionId: string, opts: { declassScope?: string; brain?: "home" | "notes" } = {}): Promise<PageCtx> {
  const { pool, directory, keys, clock } = deps;
  let orgId: string;
  let privateScopeId: string;
  try {
    orgId = await getOrgId(pool);
    if ((await directory.facts(handle)).status !== "active") throw new ContextRejected();
    if (!keys.serving()) throw new ContextUnavailable("key_service");
    privateScopeId = await privateScopeOf(pool, orgId, handle);
  } catch (e) {
    if (e instanceof ContextRejected || e instanceof ContextUnavailable) throw e;
    throw new ContextUnavailable(failureClass(e));
  }
  let client: PoolClient;
  try {
    client = await pool.connect();
  } catch (e) {
    throw new ContextUnavailable(failureClass(e));
  }
  let open = true;
  const audit = new ReadAudit(deps.readAudit, { person: handle, agent: null, session: sessionId });
  const finish = async (sql: "commit" | "rollback", shown: ShownVersions = null): Promise<void> => {
    if (!open) return;
    open = false;
    await endRequest(client, sql, audit, shown);
  };
  try {
    await client.query("begin isolation level repeatable read");
    const basePdp = createPdp({ db: client, directory, orgId, onBadState: (id) => raiseAlert({ pool: deps.pool, clock: deps.clock }, { kind: "status_scope", subject: { type: "item", operatorRef: id } }) });
    const pdp: Pdp = deps.wrapPdp ? deps.wrapPdp(basePdp) : basePdp;
    if (!(await pdp.health())) throw new ContextUnavailable("decision_point");
    const ctx: PepContext = {
      pdp,
      org: orgId,
      person: handle,
      agent: "",
      session: sessionId,
      privateScopeId,
      snapshotAt: clock.now(),
      async scopeInfo(ids) {
        const out = new Map<string, ScopeInfo>();
        if (ids.length === 0) return out;
        const { rows } = await client.query<{ id: string; org_id: string; kind: ScopeInfo["kind"] }>("select id, org_id, kind from scopes where id = any ($1::text[])", [ids]);
        for (const r of rows) out.set(r.id, { orgId: r.org_id, kind: r.kind });
        return out;
      },
      async versionRefs(ids) {
        if (ids.length === 0) return [];
        const { rows } = await client.query<{ id: string; scope_id: string; status: string; writer_handle: string; target_scope_id: string | null }>(
          "select id, scope_id, status, writer_handle, target_scope_id from item_versions where id = any ($1::text[])",
          [ids],
        );
        return rows.map((r): VersionRef => ({ id: r.id, scopeId: r.scope_id, status: r.status, writerHandle: r.writer_handle, targetScopeId: r.target_scope_id }));
      },
    };
    const readable = await searchAll(ctx, { type: "user", id: handle });
    const info = await ctx.scopeInfo(readable);
    const readScopes = readable.filter((id) => {
      const s = info.get(id);
      return s !== undefined && s.orgId === orgId && s.kind !== "private";
    });
    const stewardScopes = await stewardScopesOf(client, handle, orgId);
    await applyRlsSettings(client, {
      person: handle,
      ownScope: privateScopeId,
      readScopes,
      privateReadable: opts.brain !== undefined,
      stewardScopes: opts.brain === "notes" ? [] : stewardScopes,
      ...(opts.declassScope !== undefined ? { declassScope: opts.declassScope } : {}),
    });
    return { ...ctx, client, stewardScopes, readScopes, audit, commit: (shown) => finish("commit", shown), abort: () => finish("rollback") };
  } catch (e) {
    await finish("rollback").catch(() => undefined);
    if (e instanceof ContextRejected || e instanceof ContextUnavailable) throw e;
    throw new ContextUnavailable(failureClass(e));
  }
}

/**
 * May this human read this version on a page, for this purpose? The user evaluation alone, as one Access Evaluations request with one decision. Any
 * failure of the decision point is a deny. For `declassify`, `recordedScope` names the recorded scope the page was opened for.
 */
export async function checkVersionForPage(c: PageCtx, v: VersionRef, purpose: PagePurpose, recordedScopeId?: string): Promise<PagePermit | null> {
  if (v.status !== "pending") return null;
  const action: PageActionName = purpose === "approve" ? "approve_read" : "declassify_read";
  const props = {
    scope: v.scopeId,
    status: v.status,
    writer: v.writerHandle,
    ...(v.targetScopeId !== null ? { target_scope: v.targetScopeId } : {}),
    ...(recordedScopeId !== undefined ? { recorded_scope: recordedScopeId } : {}),
  };
  const context = requestContextOf(c);
  try {
    const resp = await guarded(c, () =>
      c.pdp.evaluations({
        evaluations: [{ subject: { type: "user", id: c.person }, action: { name: action }, resource: { type: "item", id: v.id, properties: props }, context }],
        options: { evaluations_semantic: "deny_on_first_deny" },
      }),
    );
    const d = strictDecisions(resp, 1);
    return d !== null && d[0] === true ? issuePagePermit(v, { personHandle: c.person, purpose }) : null;
  } catch {
    return null;
  }
}

/**
 * May this human read a source of a proposal on the declassification page? The user evaluation alone (no agent takes part in a page): a published or
 * superseded version of a scope the human is a member of. A source that is removed, or of a scope they cannot read, gets no permit and the page shows it as removed.
 */
export async function checkSourceForPage(c: PageCtx, v: VersionRef): Promise<PagePermit | null> {
  return isShown(v) ? userMayRead(c, v, "declassify") : null;
}

/**
 * May this steward read the version that a proposal of their scope corrects (REQ-WRT-021)? The user evaluation alone, as for any member who opens the version.
 * A version that is neither `published` nor `superseded` gets no permit.
 */
export async function checkPredecessorForPage(c: PageCtx, v: VersionRef): Promise<PagePermit | null> {
  return isShown(v) ? userMayRead(c, v, "approve") : null;
}

/** May this steward delete this shared version on the delete page (REQ-TOOL-902)? The user evaluation alone: they read it as any member does, and `delete` holds. */
export async function checkDeleteForPage(c: PageCtx, v: VersionRef): Promise<PagePermit | null> {
  return isShown(v) && (await userMay(c, v, "delete")) && (await userMay(c, v, "read")) ? issuePagePermit(v, { personHandle: c.person, purpose: "delete" }) : null;
}

/**
 * May this steward act on this hidden version of their scope (REQ-SEC-082)? The user evaluation alone. With the permit the page's transaction sees the row, and no other
 * hidden one. Null for every reason it may not, a version that does not exist included.
 */
export async function checkWithheldForPage(c: PageCtx, versionId: string): Promise<PagePermit | null> {
  const r = (await c.client.query<{ id: string; scope_id: string; status: string; writer_handle: string }>("select id, scope_id, status, writer_handle from witan_withheld_ref($1)", [versionId])).rows[0];
  const v: VersionRef | undefined = r && { id: r.id, scopeId: r.scope_id, status: r.status, writerHandle: r.writer_handle, targetScopeId: null };
  if (!v || !(await userMay(c, v, "withheld_manage"))) return null;
  await showWithheld(c.client, [v.id]);
  return issuePagePermit(v, { personHandle: c.person, purpose: "withheld" });
}

/** The same for the rows of the list of hidden versions. The decision point reads each record it needs once for the list (`records`). The transaction sees those rows from now on, and not the ones of an earlier call. */
export async function checkWithheldForList(c: PageCtx, vs: readonly VersionRef[], records: ListRecords): Promise<PagePermit[]> {
  const allowed: VersionRef[] = [];
  for (const v of vs) if (await userMay(c, v, "withheld_manage", undefined, records)) allowed.push(v);
  await showWithheld(c.client, allowed.map((v) => v.id));
  return allowed.map((v) => issuePagePermit(v, { personHandle: c.person, purpose: "withheld" }));
}

/**
 * May this person answer this question of a request to bring back a hidden version (REQ-SEC-053)? `stillAsked` is the check of this moment (`items/restore.ts`), which needs the
 * hidden row: the transaction sees it from the decision on, and no longer when that check says no. Null for every reason, a question that does not exist included.
 */
export async function checkRestoreAnswerForPage(c: PageCtx, questionId: string, stillAsked: (versionId: string, place: string) => Promise<boolean>): Promise<{ permit: PagePermit; place: string } | null> {
  const r = (
    await c.client.query<{ id: string; scope_id: string; status: string; writer_handle: string; place: string }>("select id, scope_id, status, writer_handle, place from witan_restore_question($1)", [questionId])
  ).rows[0];
  if (!r) return null;
  const v: VersionRef = { id: r.id, scopeId: r.scope_id, status: r.status, writerHandle: r.writer_handle, targetScopeId: null };
  if (!(await userMay(c, v, "restore_answer", r.place))) return null;
  await showWithheld(c.client, [v.id]);
  if (!(await stillAsked(v.id, r.place))) {
    await showWithheld(c.client, []);
    return null;
  }
  return { permit: issuePagePermit(v, { personHandle: c.person, purpose: "withheld" }), place: r.place };
}

const isShown = (v: VersionRef): boolean => v.status === "published" || v.status === "superseded";

/**
 * Which of these versions may this person read on a Brain page (REQ-BRAIN-003)? The user evaluation alone, for the published and superseded versions and for the
 * person's own private and pending ones; every other version is a deny before the decision point is asked, a pending version of someone else too, also for the person who may
 * approve it (they read it on the approval page).
 */
export async function checkVersionsForBrain(c: PageCtx, vs: readonly VersionRef[]): Promise<PagePermit[]> {
  const own = (v: VersionRef): boolean => (v.status === "private" || v.status === "pending") && v.writerHandle === c.person && v.scopeId === c.privateScopeId;
  const permits = await Promise.all(vs.filter((v) => isShown(v) || own(v)).map((v) => userMayRead(c, v, "brain")));
  return permits.filter((p): p is PagePermit => p !== null);
}

async function userMayRead(c: PageCtx, v: VersionRef, purpose: PagePermit["purpose"]): Promise<PagePermit | null> {
  return (await userMay(c, v, "read")) ? issuePagePermit(v, { personHandle: c.person, purpose }) : null;
}

/** The user evaluation of one action on one version: a failure of the decision point is a deny. */
export async function userMay(c: PepContext, v: VersionRef, action: "read" | "delete" | "withheld_manage" | "restore_answer", recordedScopeId?: string, records?: ListRecords): Promise<boolean> {
  const context = requestContextOf(c);
  try {
    const resp = await guarded(c, () =>
      c.pdp.evaluations({
        evaluations: [{ subject: { type: "user", id: c.person }, action: { name: action }, resource: { type: "item", id: v.id, properties: { scope: v.scopeId, status: v.status, writer: v.writerHandle, ...(recordedScopeId !== undefined ? { recorded_scope: recordedScopeId } : {}) } }, context }],
        options: { evaluations_semantic: "deny_on_first_deny" },
      }, records),
    );
    return strictDecisions(resp, 1)?.[0] === true;
  } catch {
    return false;
  }
}

/**
 * Records every version a page response carries (each under the scope where its content is or will be visible: a proposal under its target scope)
 * and commits, all before the page is sent. A failure throws: the page then carries no title or content of any version (Kai PI12).
 *
 * A proposal of another writer whose declassification is still open may carry any of its sources (REQ-SEC-070 item 5), so it is recorded together with all
 * of them, with the kind `request`, whatever the page is and whichever sources it shows. A source the page shows is recorded as read too when the scope it
 * has now is another one than the snapshot of the proposal holds.
 *
 * `as` is what the page shows of the versions, for the read audit record that the commit writes (REQ-CRYPT-073) and for the read log, which records a version
 * shown by its title alone as `listed` (REQ-SEC-084): one word for all, or a function that says it for each when a page shows the text of one and the title of
 * another.
 *
 * `restore` is the hidden version of a page on which a steward of a source's place answers whether it may come back. For anybody but its writer it is recorded like such a
 * proposal, under its own scope (REQ-SEC-070 item 5).
 */
export async function commitPageReads(c: PageCtx, versions: readonly VersionRef[], as: Displayed | ((v: VersionRef) => Displayed), restore?: VersionRef): Promise<void> {
  const requests: ReadEntry[] = [];
  if (restore && restore.writerHandle !== c.person) requests.push({ versionId: restore.id, recordedScopeId: restore.scopeId, kind: "request" }, ...(await requestSources(c, restore.id, restore.scopeId)));
  for (const v of await notReady(c, versions.filter((x) => x.status === "pending" && x.writerHandle !== c.person))) {
    requests.push({ versionId: v.id, recordedScopeId: recordedScope(v, c.person), kind: "request" }, ...(await requestSources(c, v.id)));
  }
  const pair = (e: ReadEntry): string => `${e.versionId} ${e.recordedScopeId}`;
  const requested = new Set(requests.map(pair));
  const shownAs = (v: VersionRef): Displayed => (typeof as === "function" ? as(v) : as);
  const reads = versions.map((v): ReadEntry => ({ versionId: v.id, recordedScopeId: recordedScope(v, c.person), kind: shownAs(v) === "title" ? "listed" : "read" })).filter((e) => !requested.has(pair(e)));
  await record(c.client, c.person, [...reads, ...requests]);
  await c.commit(new Map(versions.map((v) => [v.id, shownAs(v)])));
}

/**
 * The same for a Brain page (REQ-BRAIN-012, 013): `content` are the versions it shows in full or in part, recorded as read; `titles` those it shows by title alone,
 * recorded as listed (REQ-SEC-084). The one place where the Brain pages record. A page never shows another person's pending version, so no request is opened here.
 */
export async function commitBrainReads(c: PageCtx, shown: { content?: readonly VersionRef[]; titles?: readonly VersionRef[] }): Promise<void> {
  const { content = [], titles = [] } = shown;
  const entry = (kind: "read" | "listed") => (v: VersionRef): ReadEntry => ({ versionId: v.id, recordedScopeId: recordedScope(v, c.person), kind });
  await record(c.client, c.person, [...content.map(entry("read")), ...titles.map(entry("listed"))]);
  // The content last: a version shown both ways counts as shown in full.
  await c.commit(new Map([...titles.map((v) => [v.id, "title"] as const), ...content.map((v) => [v.id, "content"] as const)]));
}

const uniquePairs = (rows: ReadonlyArray<{ versionId: string; recordedScopeId: string }>): Array<{ versionId: string; recordedScopeId: string }> => [
  ...new Map(rows.map(({ versionId, recordedScopeId }) => [`${versionId} ${recordedScopeId}`, { versionId, recordedScopeId }])).values(),
];

/** The proposals among these that are not ready for the stewards of their target: a declassification is still open. One definition (migration 0041). */
async function notReady(c: PageCtx, proposals: readonly VersionRef[]): Promise<VersionRef[]> {
  if (proposals.length === 0) return [];
  const { rows } = await c.client.query<{ id: string }>("select id from unnest($1::text[], $2::text[]) as t(id, target) where witan_proposal_ready(id, target)", [
    proposals.map((v) => v.id),
    proposals.map((v) => v.targetScopeId),
  ]);
  const ready = new Set(rows.map((r) => r.id));
  return proposals.filter((v) => !ready.has(v.id));
}

/**
 * Every version of a proposal's effective source set and every version the removed-source walk reaches from it (REQ-SEC-050, 059), each under the scope the
 * proposal's snapshot recorded; none recorded with a private scope. For each listed scope of the proposal, the proposal itself as `listed` under that scope
 * (REQ-SEC-070 item 5). A proposal that waits for a declassification has a source or a listed scope: neither is a failure, and the page is not sent. It runs
 * before the commit, while the page's connection can still read the proposal.
 *
 * For a hidden version that may come back to `place` the walk leaves out the direct sources that nobody is asked for, and these are added.
 */
async function requestSources(c: PageCtx, versionId: string, place?: string): Promise<ReadEntry[]> {
  const rows = await storedSnapshot(c.client, versionId);
  const listed = await storedListedScopes(c.client, versionId);
  if (rows.length === 0 && listed.length === 0) throw new Error("a proposal with an open declassification has no recorded source");
  const removed = await removedAmong(c.client, rows.map((r) => r.versionId));
  const walked = place === undefined ? removedSourceWalk(rows, await sourceFacts(c.client, rows)) : removedSourceWalk(rows, await sourceFacts(c.client, [...rows, { versionId, recordedScopeId: place }]), versionId);
  const reached = place === undefined ? walked : uniquePairs([...rows.filter((r) => r.kind !== "chain"), ...walked]);
  const scopes = await c.scopeInfo([...new Set(reached.map((r) => r.recordedScopeId))]);
  return [
    ...reached.filter((r) => scopes.get(r.recordedScopeId)?.kind !== "private").map((r): ReadEntry => ({ ...r, kind: "request", removed: removed.has(r.versionId) })),
    ...listed.map((s): ReadEntry => ({ versionId, recordedScopeId: s, kind: "listed" })),
  ];
}
