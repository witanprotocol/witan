// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The single enforcement point (REQ-AUTHZ-018, 019, 020, 021, 043). Every read of item data, every write target and every scope prefilter goes
// through here, and only this module can make a `Permit`. It sends the two-principal check as one Access Evaluations request with two evaluations
// (user and agent, `deny_on_first_deny`), permits only on exactly two decisions that are both the boolean `true`, and treats anything else as deny.
import { ListRecords, type AccessEvaluationsRequest, type ActionName, type EvaluationRequest, type Pdp, type RequestContext, type ResourceSearchRequest } from "./pdp.js";
import { issuePermit, type Permit, type VersionRef } from "./permit.js";

/** A request that cannot be decided at all: the caller answers `unavailable` with no item data (REQ-AUTHZ-020, 043). */
export class AccessUnavailable extends Error {
  constructor(message = "access decision unavailable") {
    super(message);
  }
}

export const PDP_TIMEOUT_MS = 2000;
/** More Resource Search pages than this is a failure, not a long result (REQ-AUTHZ-020). */
export const MAX_SEARCH_PAGES = 100;

export interface ScopeInfo {
  orgId: string;
  kind: "private" | "group" | "org";
}

/** What the enforcement point needs about one request. Built once per MCP request by `establishContext`. */
export interface PepContext {
  pdp: Pdp;
  org: string;
  person: string;
  agent: string;
  session: string;
  /** The caller's own private scope, derived from the verified person handle for this request. */
  privateScopeId: string;
  snapshotAt: Date;
  /** The scope records of these IDs (the deployment's own records, not the PDP's answer). Unknown IDs are absent from the map. */
  scopeInfo(ids: readonly string[]): Promise<Map<string, ScopeInfo>>;
  /** The plaintext metadata of these versions, as the caller's database session may see them. Hidden or absent versions are absent. */
  versionRefs(ids: readonly string[]): Promise<VersionRef[]>;
  timeoutMs?: number;
}

const asRecord = (v: unknown): Record<string, unknown> | null => (typeof v === "object" && v !== null && !Array.isArray(v) ? (v as Record<string, unknown>) : null);

function withTimeout<T>(p: Promise<T>, ms: number): Promise<T> {
  let t: NodeJS.Timeout | undefined;
  const timeout = new Promise<never>((_, reject) => {
    t = setTimeout(() => reject(new Error("pdp timeout")), ms);
  });
  return Promise.race([p, timeout]).finally(() => clearTimeout(t));
}

/**
 * One request's decision-point calls run one at a time. They share the request's single database client, and a client runs one query at a time
 * (running two at once is deprecated in `pg` 8 and removed in 9). The lock is held until a call has really finished, also after it timed out, so a
 * timed-out query cannot overlap the next. The timeout starts when a call starts, not while it waits.
 */
const pdpLocks = new WeakMap<object, Promise<void>>();
export function guarded<T>(c: PepContext, call: () => Promise<T>, timed = true): Promise<T> {
  const prev = pdpLocks.get(c) ?? Promise.resolve();
  let release!: () => void;
  pdpLocks.set(c, new Promise<void>((r) => (release = r)));
  return prev.then(() => {
    const inner = Promise.resolve().then(call);
    inner.then(release, release);
    return timed ? withTimeout(inner, c.timeoutMs ?? PDP_TIMEOUT_MS) : inner;
  });
}

export function requestContextOf(c: PepContext): RequestContext {
  return { org: c.org, session: c.session, freshness: c.snapshotAt.toISOString(), private_scope: c.privateScopeId };
}

const EXPLANATION_KEYS = new Set(["id", "reason_admin", "reason_user"]);

/**
 * REQ-AUTHZ-019: the answer is acceptable only when it holds exactly `n` evaluations, each an object with the boolean `decision` and nothing else
 * except an explanation-only `context`. Returns the decisions, or null (deny) for anything else.
 */
export function strictDecisions(resp: unknown, n: number): boolean[] | null {
  const r = asRecord(resp);
  const list = r?.["evaluations"];
  if (!Array.isArray(list) || list.length !== n) return null;
  const out: boolean[] = [];
  for (const item of list) {
    const e = asRecord(item);
    if (!e) return null;
    for (const k of Object.keys(e)) if (k !== "decision" && k !== "context") return null;
    if (typeof e["decision"] !== "boolean") return null;
    if ("context" in e) {
      const c = asRecord(e["context"]);
      if (!c) return null;
      for (const k of Object.keys(c)) if (!EXPLANATION_KEYS.has(k)) return null; // an `error` key, or any context it does not understand
    }
    out.push(e["decision"]);
  }
  return out;
}

function pair(c: PepContext, action: ActionName, id: string, props: EvaluationRequest["resource"]["properties"]): AccessEvaluationsRequest {
  const resource = { type: "item" as const, id, properties: props };
  const context = requestContextOf(c);
  return {
    evaluations: [
      { subject: { type: "user", id: c.person }, action: { name: action }, resource, context },
      { subject: { type: "agent", id: c.agent }, action: { name: action }, resource, context },
    ],
    options: { evaluations_semantic: "deny_on_first_deny" },
  };
}

/** One two-principal check. Permits only when the answer holds exactly two decisions and both are `true`. Any failure is deny. */
async function bothPermit(c: PepContext, req: AccessEvaluationsRequest, records?: ListRecords): Promise<boolean> {
  try {
    const d = strictDecisions(await guarded(c, () => c.pdp.evaluations(req, records)), 2);
    return d !== null && d[0] === true && d[1] === true;
  } catch {
    return false;
  }
}

/** Follows every page of one Resource Search to its end. A failed page, or more pages than the bound, is `unavailable`. */
export async function searchAll(c: PepContext, subject: { type: "user" | "agent"; id: string }): Promise<string[]> {
  const ids: string[] = [];
  let token: string | undefined;
  for (let page = 0; page < MAX_SEARCH_PAGES; page++) {
    const req: ResourceSearchRequest = {
      subject,
      action: { name: "read" },
      resource: { type: "scope" },
      context: requestContextOf(c),
      ...(token !== undefined ? { page: { token } } : {}),
    };
    let resp: unknown;
    try {
      resp = await guarded(c, () => c.pdp.searchResources(req));
    } catch {
      throw new AccessUnavailable();
    }
    const r = asRecord(resp);
    const results = r?.["results"];
    const pageInfo = asRecord(r?.["page"]);
    if (!Array.isArray(results) || !pageInfo) throw new AccessUnavailable();
    for (const item of results) {
      const o = asRecord(item);
      if (!o || o["type"] !== "scope" || typeof o["id"] !== "string") throw new AccessUnavailable();
      ids.push(o["id"]);
    }
    const next = pageInfo["next_token"];
    if (next === undefined || next === null || next === "") return ids;
    if (typeof next !== "string") throw new AccessUnavailable();
    token = next;
  }
  throw new AccessUnavailable("resource search did not end within the page bound");
}

export interface ReadableScopes {
  /** Group and org scopes in (user readable) AND (agent readable): the scope set for published versions. */
  scopeIds: string[];
  /** The caller's private scope is in the intersection, so the agent may read the caller's own private and pending versions. */
  privateReadable: boolean;
  /** The user's half of the search alone: the places the person is in, whatever the agent may read (REQ-ITEM-013). */
  memberScopeIds: ReadonlySet<string>;
}

/** REQ-AUTHZ-020: two Resource Searches, the intersection, and nothing else. Never passes counts on. */
export async function readableScopes(c: PepContext): Promise<ReadableScopes> {
  const [user, agent] = await Promise.all([searchAll(c, { type: "user", id: c.person }), searchAll(c, { type: "agent", id: c.agent })]);
  const agentSet = new Set(agent);
  const both = [...new Set(user)].filter((id) => agentSet.has(id));
  const info = await guarded(c, () => c.scopeInfo(both), false);
  const scopeIds: string[] = [];
  let privateReadable = false;
  for (const id of both) {
    const s = info.get(id);
    if (!s || s.orgId !== c.org) continue; // not a scope of this deployment's org
    if (s.kind === "private") {
      if (id === c.privateScopeId) privateReadable = true; // every other person's private scope is dropped
      continue;
    }
    scopeIds.push(id);
  }
  return { scopeIds: scopeIds.sort(), privateReadable, memberScopeIds: new Set(user) };
}

const propsOf = (v: VersionRef): EvaluationRequest["resource"]["properties"] => ({
  scope: v.scopeId,
  status: v.status,
  writer: v.writerHandle,
  ...(v.targetScopeId !== null ? { target_scope: v.targetScopeId } : {}),
});

/** The user and agent evaluations for reading one version, or null (deny). */
export async function checkVersion(c: PepContext, v: VersionRef, records?: ListRecords): Promise<Permit | null> {
  return (await bothPermit(c, pair(c, "read", v.id, propsOf(v)), records)) ? issuePermit(v, { personHandle: c.person, agentClientId: c.agent }) : null;
}

/**
 * `checkVersion` for a list. Each version has its own request and its own decision; the decision point reads the scope, the agent and the other records it needs
 * once for the list. A version is in the result only when it was permitted; the order of the input is kept.
 * The caller's transaction must be REPEATABLE READ, because the rights are read once for the list.
 */
export async function checkVersions(c: PepContext, vs: readonly VersionRef[]): Promise<Permit[]> {
  const records = new ListRecords(vs.flatMap((v) => (v.status === "pending" && v.targetScopeId !== null && v.scopeId !== c.privateScopeId ? [{ id: v.id, target: v.targetScopeId }] : [])));
  const out = await Promise.all(vs.map((v) => checkVersion(c, v, records)));
  return out.filter((p): p is Permit => p !== null);
}

/** May this caller, as a steward, reject this version through this agent (REQ-TOOL-701, REQ-AUTHZ-042)? The caller of this checks `read` as well. */
export async function checkReject(c: PepContext, v: VersionRef): Promise<boolean> {
  return bothPermit(c, pair(c, "reject", v.id, propsOf(v)));
}

/** May this caller delete this version of their own private scope through this agent (REQ-TOOL-901, REQ-AUTHZ-042)? The caller of this checks `read` as well. */
export async function checkDelete(c: PepContext, v: VersionRef): Promise<boolean> {
  return bothPermit(c, pair(c, "delete", v.id, propsOf(v)));
}

/**
 * May this caller correct this version through this agent (REQ-WRT-033, REQ-AUTHZ-042)? A version in the caller's own private scope asks for `write_private`
 * there, any other for membership of its scope and the `supersede` grant on it. The caller of this checks `read` as well.
 */
export async function checkSupersede(c: PepContext, v: VersionRef): Promise<boolean> {
  if (v.scopeId === c.privateScopeId) return v.writerHandle === c.person && (await checkPrivateWrite(c));
  return bothPermit(c, pair(c, "supersede", v.id, propsOf(v)));
}

/** REQ-TOOL-007: may this caller and agent write into the caller's own private scope (the agent holds `write_private` on `private`)? */
export async function checkPrivateWrite(c: PepContext): Promise<boolean> {
  return bothPermit(c, pair(c, "write_private", "new", { scope: c.privateScopeId, status: "private", writer: c.person }));
}

/** May this caller propose into this scope: a group or org scope the person is a member of and the agent holds `propose` on (REQ-AUTHZ-003). */
export async function checkTargetScope(c: PepContext, scopeId: string): Promise<boolean> {
  return bothPermit(c, pair(c, "propose", "new", { scope: scopeId, status: "pending", writer: c.person, target_scope: scopeId }));
}

/**
 * Citations of a new version (REQ-TOOL-104): every cited version must be visible to this caller now (the database session hides what RLS hides, and
 * the two-principal check decides the rest). A cited version that is absent, hidden, or another writer's pending version fails the whole set.
 */
export async function checkCitations(c: PepContext, citedIds: readonly string[]): Promise<boolean> {
  if (citedIds.length === 0) return true;
  const unique = [...new Set(citedIds)];
  const refs = await guarded(c, () => c.versionRefs(unique), false);
  if (refs.length !== unique.length) return false;
  const permits = await checkVersions(c, refs);
  return permits.length === unique.length;
}
