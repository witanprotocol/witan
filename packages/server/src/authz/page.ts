// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The read path of the human pages (REQ-AUTHZ-002 table, REQ-SEC-037, REQ-SEC-052, REQ-SEC-070 item 5). A page asks about the human only: no agent is
// involved and none can be, because the page actions are evaluated for the user subject alone. Two purposes: `approve` (a steward of the target scope
// reads a ready proposal) and `declassify` (a qualifying steward of a recorded scope reads the proposal while a requirement for that scope is open).
// The answer is a `PagePermit`, a second brand that only this module makes; `openVersions` accepts it, no tool function does.
//
// A page response that carries a title or content of a version records every such version in the read log, on the page's own transaction, and commits
// before the first byte is sent (`commitPageReads`). If that fails the page carries no title or content of any version (Kai PI12).
import type { PoolClient } from "pg";
import { raiseAlert } from "../alerts/raise.js";
import { getOrgId } from "../directory/org.js";
import { stewardScopesOf } from "../directory/stewards.js";
import { record, recordedScope } from "../items/read-log.js";
import type { PersonHandle } from "../directory/types.js";
import { privateScopeOf, applyRlsSettings, ContextRejected, ContextUnavailable, failureClass, type ContextDeps } from "./context.js";
import { createPdp, type PageActionName, type Pdp } from "./pdp.js";
import { guarded, requestContextOf, searchAll, strictDecisions, type PepContext, type ScopeInfo } from "./pep.js";
import { issuePagePermit, type PagePermit, type VersionRef } from "./permit.js";

export type PagePurpose = "approve" | "declassify";

/** One human page request: a transaction with the human's settings and nothing of an agent. */
export interface PageCtx extends PepContext {
  client: PoolClient;
  /** The scopes this person stewards now, from live facts (not narrowed by any agent). */
  stewardScopes: string[];
  commit(): Promise<void>;
  abort(): Promise<void>;
}

/**
 * Opens a page request for a signed-in human: live facts (a disabled person is rejected), the key service serving, one REPEATABLE READ transaction
 * with `witan.steward_scopes` set from the live steward rows and `witan.declass_scope` set to `declassScope` only when the caller has already checked
 * the REQ-SEC-037 qualification for it. The agent field is empty and is never evaluated.
 */
export async function establishPageContext(deps: ContextDeps, handle: PersonHandle, opts: { declassScope?: string } = {}): Promise<PageCtx> {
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
  const finish = async (sql: "commit" | "rollback"): Promise<void> => {
    if (!open) return;
    open = false;
    let unsound: Error | undefined;
    try {
      await client.query(sql);
    } catch (e) {
      unsound = e instanceof Error ? e : new Error("query failed");
      throw e;
    } finally {
      client.release(unsound);
    }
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
      session: "page",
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
      privateReadable: false,
      stewardScopes,
      ...(opts.declassScope !== undefined ? { declassScope: opts.declassScope } : {}),
    });
    return { ...ctx, client, stewardScopes, commit: () => finish("commit"), abort: () => finish("rollback") };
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
 * May this human read a source of a proposal on the declassification page? The user evaluation alone (no agent takes part in a page): a published version
 * of a scope the human is a member of. A source that is removed, or of a scope they cannot read, gets no permit and the page shows it as removed.
 */
export async function checkSourceForPage(c: PageCtx, v: VersionRef): Promise<PagePermit | null> {
  if (v.status !== "published") return null;
  const context = requestContextOf(c);
  try {
    const resp = await guarded(c, () =>
      c.pdp.evaluations({
        evaluations: [{ subject: { type: "user", id: c.person }, action: { name: "read" }, resource: { type: "item", id: v.id, properties: { scope: v.scopeId, status: v.status, writer: v.writerHandle } }, context }],
        options: { evaluations_semantic: "deny_on_first_deny" },
      }),
    );
    const d = strictDecisions(resp, 1);
    return d !== null && d[0] === true ? issuePagePermit(v, { personHandle: c.person, purpose: "declassify" }) : null;
  } catch {
    return null;
  }
}

/**
 * Records every version a page response carries (each under the scope where its content is or will be visible: a proposal under its target scope)
 * and commits, all before the page is sent. A failure throws: the page then carries no title or content of any version (Kai PI12).
 */
export async function commitPageReads(c: PageCtx, versions: readonly VersionRef[]): Promise<void> {
  await record(
    c.client,
    c.person,
    versions.map((v) => ({ versionId: v.id, recordedScopeId: recordedScope(v, c.person) })),
  );
  await c.commit();
}
