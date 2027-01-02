// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The decision point (REQ-AUTHZ-002, 010, 015 to 018, 020): an in-process, AuthZEN 1.0 shaped Access Evaluations and Resource Search API. It decides
// from its own records only (scopes, group mapping, agent registry, grants, directory facts) and never from `context`, except that `private_scope`
// may name the one scope the agent selector `private` resolves to, and only when the PDP's own record says that scope is private and owned by the
// user of the paired evaluation. Its answers are `unknown` to callers: the enforcement point validates them and treats anything odd as deny.
import type { Pool, PoolClient } from "pg";
import { stewardScopesOf } from "../directory/stewards.js";
import type { Directory, DirectoryFacts, PersonHandle } from "../directory/types.js";
import { qualifyingStewards } from "../items/declass.js";

type Db = Pick<Pool | PoolClient, "query">;

export type ActionName = "read" | "write_private" | "propose" | "supersede" | "reject" | "delete";
/** Actions of the human pages: evaluated for the user only, so a tool can never obtain them (REQ-AUTHZ-002 table). */
export type PageActionName = "approve_read" | "declassify_read" | "withheld_manage" | "restore_answer";

export interface RequestContext {
  org: string;
  session: string;
  freshness: string;
  private_scope: string;
}

export interface EvaluationRequest {
  subject: { type: "user" | "agent"; id: string };
  action: { name: string };
  resource: {
    type: "item";
    id: string;
    properties: { scope: string; status: string; writer: string; target_scope?: string; recorded_scope?: string };
  };
  context: RequestContext;
}

export interface AccessEvaluationsRequest {
  evaluations: EvaluationRequest[];
  options: { evaluations_semantic: "deny_on_first_deny" };
}

export interface ResourceSearchRequest {
  subject: { type: "user" | "agent"; id: string };
  action: { name: string };
  resource: { type: "scope" };
  context: RequestContext;
  page?: { token?: string; limit?: number };
}

/** How many proposals one query asks the readiness of. */
const READY_CHUNK = 500;

/**
 * The records the decision point reads while it decides one list of versions: each scope, membership, agent entry and steward list once for the list. It holds
 * what was read, never a decision: every version is still decided on its own. The enforcement point makes one for one list and drops it with the list, so
 * nothing is kept for a later check. A read that failed is not kept either: the version that asked is denied and the next one reads again.
 */
export class ListRecords {
  private readonly reads = new Map<string, Promise<unknown>>();
  private readonly chunks: Array<Array<{ id: string; target: string }>> = [];
  private readonly chunkOf = new Map<string, number>();

  /** `proposals`: the pending versions of the list that are not the caller's own, with the target each names. */
  constructor(proposals: ReadonlyArray<{ id: string; target: string }>) {
    for (let from = 0; from < proposals.length; from += READY_CHUNK) {
      const chunk = proposals.slice(from, from + READY_CHUNK);
      for (const p of chunk) this.chunkOf.set(pairKey(p.id, p.target), this.chunks.length);
      this.chunks.push(chunk);
    }
  }

  once<T>(key: string, read: () => Promise<T>): Promise<T> {
    const known = this.reads.get(key);
    if (known) return known as Promise<T>;
    const p = read();
    this.reads.set(key, p);
    p.catch(() => this.reads.delete(key));
    return p;
  }

  /** Whether this proposal is ready for this target, asked for its whole chunk at once; null for one that the list does not name. */
  async ready(db: Db, id: string, target: string): Promise<boolean | null> {
    const n = this.chunkOf.get(pairKey(id, target));
    const chunk = n === undefined ? undefined : this.chunks[n];
    if (!chunk) return null;
    const ready = await this.once(`ready ${n}`, async () => {
      const { rows } = await db.query<{ id: string; target: string }>("select id, target from unnest($1::text[], $2::text[]) as t(id, target) where witan_proposal_ready(id, target)", [
        chunk.map((p) => p.id),
        chunk.map((p) => p.target),
      ]);
      return new Set(rows.map((r) => pairKey(r.id, r.target)));
    });
    return ready.has(pairKey(id, target));
  }
}
const pairKey = (a: string, b: string): string => `${a}\u0000${b}`;

/** What the enforcement point talks to. A seam in the test build can wrap it to inject faults (Task 9). */
export interface Pdp {
  /** `records` is given when the request is one of a list; without it every record is read for this request alone. The decision is the same. */
  evaluations(req: AccessEvaluationsRequest, records?: ListRecords): Promise<unknown>;
  searchResources(req: ResourceSearchRequest): Promise<unknown>;
  /** Whether the decision point can decide at all (REQ-AUTHZ-043). */
  health(): Promise<boolean>;
}

interface ScopeRecord {
  id: string;
  orgId: string;
  kind: "private" | "group" | "org";
  ownerHandle: string | null;
}

interface GrantRecord {
  selector: "private" | "scope" | "groups" | "org";
  scopeId: string | null;
  actions: string[];
  effect: "allow" | "deny";
}

const PAGE_SIZE = 100;
/** The statuses a version may have in a private scope and in a shared one (REQ-AUTHZ-015, REQ-CRYPT-122; the wraps of `items/wrap-spec.ts`). */
const PRIVATE_STATUSES = new Set(["private", "superseded", "pending"]);
const SHARED_STATUSES = new Set(["published", "superseded", "withheld"]);
const asRecord = (v: unknown): Record<string, unknown> | null => (typeof v === "object" && v !== null && !Array.isArray(v) ? (v as Record<string, unknown>) : null);
const str = (v: unknown): string | null => (typeof v === "string" && v !== "" ? v : null);

/**
 * Whether a person with these directory facts is a member of this scope now: an active person is a member of the org scope, of a group scope through one
 * of their groups, and of no private scope. The one definition: the access check and the confirm of an approval (the writer, REQ-SEC-030) both use it.
 */
export async function memberOfScope(db: Db, scope: { id: string; kind: "private" | "group" | "org" }, f: DirectoryFacts): Promise<boolean> {
  if (f.status !== "active") return false;
  if (scope.kind === "org") return true;
  if (scope.kind === "private") return false;
  if (f.groupIds.length === 0) return false;
  const { rows } = await db.query("select 1 from scope_groups where scope_id = $1 and group_id = any ($2::uuid[]) limit 1", [scope.id, f.groupIds]);
  return rows.length > 0;
}

export function createPdp(deps: { db: Db; directory: Directory; orgId: string; onBadState?: (versionId: string) => void }): Pdp {
  const { db, directory, orgId } = deps;
  const facts = new Map<string, Promise<DirectoryFacts>>();
  const factsOf = (handle: string): Promise<DirectoryFacts> => {
    let f = facts.get(handle);
    if (!f) {
      f = directory.facts(handle as PersonHandle, db);
      facts.set(handle, f);
    }
    return f;
  };

  const once = <T>(records: ListRecords | undefined, key: string, read: () => Promise<T>): Promise<T> => (records ? records.once(key, read) : read());

  const scopeRecord = (id: string, records?: ListRecords): Promise<ScopeRecord | null> => once(records, `scope ${id}`, () => readScope(id));
  async function readScope(id: string): Promise<ScopeRecord | null> {
    const { rows } = await db.query<{ id: string; org_id: string; kind: ScopeRecord["kind"]; owner_handle: string | null }>(
      "select id, org_id, kind, owner_handle from scopes where id = $1",
      [id],
    );
    const r = rows[0];
    return r && r.org_id === orgId ? { id: r.id, orgId: r.org_id, kind: r.kind, ownerHandle: r.owner_handle } : null;
  }

  const memberOf = (handle: string, scope: ScopeRecord, f: DirectoryFacts, records?: ListRecords): Promise<boolean> => once(records, `member ${pairKey(handle, scope.id)}`, () => memberOfScope(db, scope, f));
  const stewards = (handle: string, records?: ListRecords): Promise<string[]> => once(records, `steward ${handle}`, () => stewardScopesOf(db, handle, orgId));

  interface AgentRecord {
    status: string;
    grants: GrantRecord[];
  }
  const agentGrants = (clientId: string, records?: ListRecords): Promise<AgentRecord | null> => once(records, `agent ${clientId}`, () => readAgent(clientId));
  async function readAgent(clientId: string): Promise<AgentRecord | null> {
    const a = await db.query<{ status: string }>("select status from agents where client_id = $1 and org_id = $2", [clientId, orgId]);
    const status = a.rows[0]?.status;
    if (!status) return null;
    const g = await db.query<{ selector: GrantRecord["selector"]; scope_id: string | null; actions: string[]; effect: GrantRecord["effect"] }>(
      "select selector, scope_id, actions, effect from agent_grants where client_id = $1",
      [clientId],
    );
    return { status, grants: g.rows.map((r) => ({ selector: r.selector, scopeId: r.scope_id, actions: r.actions, effect: r.effect })) };
  }

  /**
   * A steward may read a pending version of someone else when: it sits in a private scope; the target is a group or org scope of this org that the
   * person is a member of and stewards now; and the proposal is ready now (live, never stored: Kai PB1, REQ-AUTHZ-022). The database function checks
   * that the version is pending for exactly this target, so the `target_scope` property is never trusted.
   */
  async function stewardMayRead(handle: string, f: DirectoryFacts, id: string, props: EvaluationRequest["resource"]["properties"], records?: ListRecords): Promise<boolean> {
    const target = str(props.target_scope);
    if (!target) return false;
    const [scope, targetScope] = await Promise.all([scopeRecord(props.scope, records), scopeRecord(target, records)]);
    if (!scope || scope.kind !== "private" || !targetScope || targetScope.kind === "private") return false;
    if (!(await memberOf(handle, targetScope, f, records))) return false;
    if (!(await stewards(handle, records)).includes(target)) return false;
    const listed = await records?.ready(db, id, target);
    if (typeof listed === "boolean") return listed;
    const { rows } = await db.query<{ ready: boolean }>("select witan_proposal_ready($1, $2) as ready", [id, target]);
    return rows[0]?.ready === true;
  }

  /** The declassification page: a qualifying steward of the recorded scope, while a requirement for it is open (REQ-SEC-037). Never a tool. */
  async function sourceStewardMayRead(handle: string, id: string, props: EvaluationRequest["resource"]["properties"]): Promise<boolean> {
    const recorded = str(props.recorded_scope);
    if (!recorded || props.status !== "pending") return false;
    const { rows } = await db.query<{ open: boolean }>("select witan_declass_open($1, $2) as open", [id, recorded]);
    if (rows[0]?.open !== true) return false;
    return (await qualifyingStewards(db, id, recorded)).includes(handle);
  }

  /** The page of a request to bring back a hidden version: a steward of a source's place who may answer it now (REQ-SEC-053). Never a tool. */
  async function restoreStewardMayAnswer(handle: string, id: string, props: EvaluationRequest["resource"]["properties"]): Promise<boolean> {
    const recorded = str(props.recorded_scope);
    if (!recorded || props.status !== "withheld") return false;
    const { rows } = await db.query<{ h: string }>("select witan_restore_may_answer as h from witan_restore_may_answer($1, $2)", [id, recorded]);
    return rows.some((r) => r.h === handle);
  }

  /**
   * REQ-CRYPT-130 item 9, REQ-AUTHZ-015 (#154 option B): a version whose status and scope type form a combination no wrap fits is denied, as a hidden
   * version is, and raises a `bad_state` alert off the path. Erased versions are refused elsewhere and raise nothing.
   */
  function allowedState(props: EvaluationRequest["resource"]["properties"], scope: ScopeRecord, id: string): boolean {
    if (props.status === "erased") return true;
    const fits = (scope.kind === "private" ? PRIVATE_STATUSES : SHARED_STATUSES).has(props.status);
    if (!fits) deps.onBadState?.(id);
    return fits;
  }

  /** REQ-AUTHZ-002: the user half. The scope record decides; the `writer` property and every other context key are ignored. */
  async function decideUser(handle: string, action: string, props: EvaluationRequest["resource"]["properties"], id: string, records?: ListRecords): Promise<boolean> {
    const f = await factsOf(handle);
    if (f.status !== "active") return false;
    const scope = await scopeRecord(props.scope, records);
    if (!scope) return false;
    if ((action === "read" || action === "approve_read" || action === "withheld_manage") && !allowedState(props, scope, id)) return false;
    switch (action) {
      case "approve_read":
        return props.status === "pending" && (await stewardMayRead(handle, f, id, props, records));
      case "declassify_read":
        return sourceStewardMayRead(handle, id, props);
      case "withheld_manage":
        // A steward and member of the scope sees a hidden version, asks for it back and deletes it (REQ-SEC-082). Apart from `read` and `delete`, which the tools use.
        if (props.status !== "withheld" || scope.kind === "private") return false;
        return (await memberOf(handle, scope, f, records)) && (await stewards(handle, records)).includes(scope.id);
      case "restore_answer":
        return restoreStewardMayAnswer(handle, id, props);
      case "read":
        if (props.status === "private") return scope.kind === "private" && scope.ownerHandle === handle;
        if (props.status === "pending") return (scope.kind === "private" && scope.ownerHandle === handle) || (await stewardMayRead(handle, f, id, props, records));
        if (props.status === "published") return memberOf(handle, scope, f, records);
        // A replaced version is read by whoever could read it before: its owner for a private draft, the members for a shared version.
        if (props.status === "superseded") return scope.kind === "private" ? scope.ownerHandle === handle : memberOf(handle, scope, f, records);
        return false; // withheld, erased: nobody
      case "write_private":
        return scope.kind === "private" && scope.ownerHandle === handle;
      case "delete":
        // The owner in their own scope (T7); a steward of the scope, who is a member of it now, for a shared version that members can read (T8, REQ-TOOL-902).
        if (scope.kind === "private") return scope.ownerHandle === handle;
        if (props.status !== "published" && props.status !== "superseded") return false;
        return (await memberOf(handle, scope, f, records)) && (await stewards(handle, records)).includes(scope.id);
      case "propose":
      case "supersede": // a shared version; the caller's own draft is `write_private` (REQ-AUTHZ-042)
        return scope.kind !== "private" && (await memberOf(handle, scope, f, records));
      case "reject":
        // A steward of the target, for a proposal they may read as its steward (REQ-AUTHZ-022, 042), whoever wrote it; or a steward of the scope the version
        // is already in, so that the tool can answer that its state does not allow it.
        if (props.status === "pending") return stewardMayRead(handle, f, id, props, records);
        return scope.kind !== "private" && (await memberOf(handle, scope, f, records)) && (await stewards(handle, records)).includes(scope.id);
      default:
        return false;
    }
  }

  /** REQ-AUTHZ-010, 012, 014 to 016: the agent half. `person` is the user of the paired evaluation, used only to resolve the `private` selector. */
  async function decideAgent(clientId: string, person: string | null, action: string, props: EvaluationRequest["resource"]["properties"], ctx: RequestContext, records?: ListRecords): Promise<boolean> {
    const agent = await agentGrants(clientId, records);
    if (!agent || agent.status === "blocked") return false;
    let scope = await scopeRecord(props.scope, records);
    if (!scope) return false;
    // A pending version in someone else's private scope is read where its content will be visible if it is published: the agent needs `read` on the
    // target scope, as for a published version there (Kai PI9: an agent with `read` on `private` only reads nothing of it).
    // A rejection always needs its grant on the target, also for a steward who wrote the version (REQ-AUTHZ-042).
    if (props.status === "pending" && (action === "reject" || (action === "read" && scope.kind === "private" && scope.ownerHandle !== person))) {
      const target = str(props.target_scope);
      scope = target ? await scopeRecord(target, records) : null;
      if (!scope || scope.kind === "private") return false;
    }
    const isOwnPrivate = person !== null && scope.kind === "private" && scope.id === ctx.private_scope && scope.ownerHandle === person;
    const matches = (g: GrantRecord): boolean => {
      switch (g.selector) {
        case "private":
          return isOwnPrivate;
        case "scope":
          return g.scopeId === scope.id;
        case "groups":
          return scope.kind === "group";
        case "org":
          return scope.kind === "org";
      }
    };
    // A `new` agent gets exactly the private defaults (every other allow ignored, REQ-AUTHZ-012). An `approved` agent has exactly its stored grants: the
    // approval stored the defaults as explicit grants, and an admin may remove them like any other (REQ-AUTHZ-044 item 2). A matching deny always wins.
    const defaults: GrantRecord = { selector: "private", scopeId: null, actions: ["read", "write_private", "delete"], effect: "allow" };
    // Fail closed: only `new` gets the defaults and only `approved` its stored allows; any other status (blocked returns earlier) gets no allow.
    const allows = agent.status === "new" ? [defaults] : agent.status === "approved" ? agent.grants.filter((g) => g.effect === "allow") : [];
    if (agent.grants.some((g) => g.effect === "deny" && g.actions.includes(action) && matches(g))) return false;
    return allows.some((g) => g.actions.includes(action) && matches(g));
  }

  function contextOk(c: unknown): RequestContext | null {
    const r = asRecord(c);
    if (!r || r["org"] !== orgId) return null;
    const keys = Object.keys(r).sort().join(",");
    if (keys !== "freshness,org,private_scope,session") return null;
    return { org: orgId, session: String(r["session"]), freshness: String(r["freshness"]), private_scope: String(r["private_scope"]) };
  }

  return {
    async health() {
      await db.query("select 1");
      return true;
    },

    async evaluations(req, records) {
      const out: { decision: boolean }[] = [];
      const list = Array.isArray((req as { evaluations?: unknown }).evaluations) ? req.evaluations : [];
      const person = list.find((e) => e.subject?.type === "user")?.subject.id ?? null;
      for (const e of list) {
        const ctx = contextOk(e.context);
        const props = e.resource?.properties;
        let decision = false;
        if (ctx && props && str(props.scope) && str(e.subject?.id)) {
          decision =
            e.subject.type === "user"
              ? await decideUser(e.subject.id, e.action.name, props, str(e.resource.id) ?? "", records)
              : e.subject.type === "agent"
                ? await decideAgent(e.subject.id, person, e.action.name, props, ctx, records)
                : false;
        }
        out.push({ decision });
        if (!decision && req.options?.evaluations_semantic === "deny_on_first_deny") break;
      }
      return { evaluations: out };
    },

    async searchResources(req) {
      const ctx = contextOk(req.context);
      const empty = { results: [], page: {} };
      if (!ctx || req.action?.name !== "read" || req.resource?.type !== "scope" || !str(req.subject?.id)) return empty;
      const ids = new Set<string>();
      if (req.subject.type === "user") {
        const f = await factsOf(req.subject.id);
        if (f.status !== "active") return empty;
        const own = await db.query<{ id: string }>("select id from scopes where org_id = $1 and kind = 'private' and owner_handle = $2", [orgId, req.subject.id]);
        for (const r of own.rows) ids.add(r.id);
        const org = await db.query<{ id: string }>("select id from scopes where org_id = $1 and kind = 'org'", [orgId]);
        for (const r of org.rows) ids.add(r.id);
        if (f.groupIds.length > 0) {
          const groups = await db.query<{ scope_id: string }>(
            "select distinct sg.scope_id from scope_groups sg join scopes s on s.id = sg.scope_id where s.org_id = $1 and sg.group_id = any ($2::uuid[])",
            [orgId, f.groupIds],
          );
          for (const r of groups.rows) ids.add(r.scope_id);
        }
      } else if (req.subject.type === "agent") {
        const agent = await agentGrants(req.subject.id);
        if (!agent || agent.status === "blocked") return empty;
        const kindOf = async (kind: "group" | "org"): Promise<string[]> =>
          (await db.query<{ id: string }>("select id from scopes where org_id = $1 and kind = $2", [orgId, kind])).rows.map((r) => r.id);
        const priv = await scopeRecord(ctx.private_scope);
        const privateId = priv?.kind === "private" ? priv.id : null;
        const allowed = new Set<string>();
        if (privateId && agent.status === "new") allowed.add(privateId); // the new-agent default: `private` read (an approved agent's is stored, REQ-AUTHZ-044 item 2)
        const allowRows = agent.status === "approved" ? agent.grants.filter((x) => x.effect === "allow" && x.actions.includes("read")) : [];
        for (const g of allowRows) {
          if (g.selector === "private" && privateId) allowed.add(privateId);
          else if (g.selector === "scope" && g.scopeId) allowed.add(g.scopeId);
          else if (g.selector === "groups") for (const id of await kindOf("group")) allowed.add(id);
          else if (g.selector === "org") for (const id of await kindOf("org")) allowed.add(id);
        }
        for (const g of agent.grants.filter((x) => x.effect === "deny" && x.actions.includes("read"))) {
          if (g.selector === "private" && privateId) allowed.delete(privateId);
          else if (g.selector === "scope" && g.scopeId) allowed.delete(g.scopeId);
          else if (g.selector === "groups") for (const id of await kindOf("group")) allowed.delete(id);
          else if (g.selector === "org") for (const id of await kindOf("org")) allowed.delete(id);
        }
        for (const id of allowed) ids.add(id);
      } else {
        return empty;
      }
      const sorted = [...ids].sort();
      const offset = req.page?.token !== undefined && /^\d{1,9}$/.test(req.page.token) ? Number(req.page.token) : 0;
      const limit = Math.min(Math.max(req.page?.limit ?? PAGE_SIZE, 1), PAGE_SIZE);
      const slice = sorted.slice(offset, offset + limit);
      const next = offset + limit < sorted.length ? String(offset + limit) : undefined;
      // Never a count or a total (REQ-AUTHZ-020).
      return { results: slice.map((id) => ({ type: "scope", id })), page: next ? { next_token: next } : {} };
    },
  };
}
