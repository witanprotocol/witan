// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import type { Pool } from "pg";
import type { AuditActionGroup } from "../admin/api.js";
import type { Clock } from "../clock.js";
import type { KeyService } from "../crypto/key-service.js";
import { isOrgAdmin } from "../directory/admin.js";
import type { Directory } from "../directory/types.js";
import { fillPage, openPageCursor, sealPageCursor, type PageBinding, type PageCursor } from "../web/page-cursor.js";
import type { FullPageSession } from "./actor.js";
import { createReadabilityOracle, ReadabilityUnavailable, type ReadabilityOracle } from "./readable.js";
import type { ActorKind, RefType } from "./record.js";
import { safeAttrs, safeCounts, safeRefs, type AuditRow } from "./rows.js";

/**
 * The admin audit view, data layer (REQ-AUD-051, REQ-AUTHZ-021, 030, 031 exception 3, REQ-PRIN-018): what the admin page shows, with no `seq`, no number
 * of records, no version or scope the viewing admin may not read and no count that could reveal one.
 */

/** The viewing admin, produced only by `adminViewerFor` from a full page session. It holds a handle and nothing that grants anything: every page is checked again. */
declare const adminViewerBrand: unique symbol;
export interface AdminViewer {
  readonly [adminViewerBrand]: true;
  readonly handle: string;
}

export class AuditViewUnavailable extends Error {
  constructor() {
    super("the audit view is unavailable");
  }
}

export interface AuditViewDeps {
  /** The serving role: it reads `audit_records`, and the item store under the row-level security settings the oracle applies. */
  pool: Pool;
  directory: Directory;
  keys: Pick<KeyService, "paginationKey" | "currentOrgId">;
  clock: Clock;
}

/** One reference the viewer may read. Hidden versions and scopes are not here at all; `hasHidden` stands for all of them. */
export interface ViewRef {
  type: RefType;
  id: string;
  role: string;
}

/** What one action of the entry was, shown once however many records carried it; the changes of an action that concern another person or scope are apart (`subjectKey`). */
export interface ViewAction {
  action: string;
  actorKind: ActorKind;
  actor: string;
  agent: string;
  /** The distinct values of each attribute, in order of first appearance. A `version.restore` `status` is left out when the entry names anything hidden. */
  attrs: Record<string, string[]>;
  /** The scope an `agent.grant` is about, when its selector is a scope: the grants of one action are told apart by place, effect and change (Quinn Q2). */
  scope?: string;
  /** The references of this action's own records, of those in `ViewEntry.refs`: a sentence about the action names these and no other action's. */
  refs: ViewRef[];
}

/** An entry: every record with one `action_id`. It carries no `seq`, no count of records and nothing per record. */
export interface ViewEntry {
  /** The time of the entry's first record, whatever the number of records. */
  time: string;
  actionId: string;
  actions: ViewAction[];
  refs: ViewRef[];
  /** True when any version or scope reference of the entry is hidden from the viewer: shown as the single marker "versions or scopes you cannot see". */
  hasHidden: boolean;
  /** Summed per key over the entry's records; present only when nothing in the entry is hidden, and never `versions_to_delete`. */
  counts?: Record<string, number>;
}

/** The filters of REQ-AUD-051 item 2. Each narrows only; a value that is not one of the allowed forms matches no entry. */
export interface AuditViewFilters {
  /** One of `AUDIT_ACTION_GROUPS`: an entry with a record of an action of the group. */
  group?: string;
  /** An exact person handle, as the actor of a record or a person it names (REQ-ADM-011). */
  handle?: string;
  /** `YYYY-MM-DD`, UTC, inclusive: the time of the entry's first record. */
  from?: string;
  to?: string;
}

export interface AuditPageRequest {
  /** The page session's stored row ID: the cursor is bound to it and to the filters (REQ-AUD-051 item 1). */
  sessionId: string;
  filters?: AuditViewFilters;
  /** 1 to 100, default 50. */
  limit?: number;
  cursor?: string;
}

/** `older` continues newest first (Next page); `newer` is the page before this one. Neither is present where there is nothing more that way. */
export interface AuditPageResult {
  entries: ViewEntry[];
  newer?: string;
  older?: string;
}

/** The groups of actions of the filter (REQ-AUD-051 item 2): every action of the vocabulary is in exactly one. */
export const AUDIT_GROUP_ACTIONS: Readonly<Record<AuditActionGroup, readonly string[]>> = {
  accounts: [
    "account.create", "account.setup_code", "account.email", "account.display_name", "account.password_change", "account.password_disable",
    "account.password_reenable", "account.recovery", "account.disable", "account.enable", "account.role", "account.sessions_revoke", "person.erase",
  ],
  factors: ["factor.bind", "factor.remove", "factor.reset", "factor.disable", "recovery_codes.issue"],
  groups_scopes: ["group.create", "group.change", "group.delete", "group.member_add", "group.member_remove", "scope.create", "scope.change", "scope.map", "scope.unmap", "steward.add", "steward.remove"],
  agents: ["agent.status", "agent.grant", "token.issue", "client.register"],
  versions: [
    "version.delete", "version.restore", "version.restore_request", "version.rollback", "version.system_reject", "version.restore_return", "version.approve", "version.declassify",
    "version.reject", "version.declassify_reject", "version.withhold",
  ],
  settings_keys: ["setting.observation_window", "setting.org_name", "signing_key.rotate", "signing_key.revoke", "signing_key.provider_disable"],
  server: ["audit.start", "deployment.upgrade", "deployment.restore", "action.failed", "read_audit.read"],
};

/**
 * The access configuration actions of REQ-AUD-051 item 4: they name no version, and on their entries a scope reference is shown to every admin, so the
 * marker rule does not apply to their scope references. `action.failed` shares the `action_id` of the action that failed and names nothing.
 */
const ACCESS_CONFIGURATION = new Set(["agent.grant", "scope.create", "scope.change", "scope.map", "scope.unmap", "steward.add", "steward.remove"]);

const DEFAULT_LIMIT = 50;
const MAX_LIMIT = 100;

const makeViewer = (handle: string): AdminViewer => ({ handle }) as AdminViewer;

/** Fails closed: a directory that cannot answer is an unavailable view, not a non-admin. */
async function stillAdmin(deps: Pick<AuditViewDeps, "pool" | "directory">, handle: string): Promise<boolean> {
  try {
    if ((await deps.directory.facts(handle as never)).status !== "active") return false;
    return await isOrgAdmin(deps.pool, handle);
  } catch {
    throw new AuditViewUnavailable();
  }
}

/** The one constructor of an `AdminViewer`: a full page session of an active person who is an admin now, else null. */
export async function adminViewerFor(deps: Pick<AuditViewDeps, "pool" | "directory">, session: FullPageSession): Promise<AdminViewer | null> {
  // A recovery session is limited to recovering the account and never views the log (REQ-SEC-077): the kind is checked here as well as by the type.
  if (session.kind !== "full") return null;
  return (await stillAdmin(deps, session.handle)) ? makeViewer(session.handle) : null;
}

/**
 * What the records of one action must share to be shown as one, for the actions that pair two things: the person of a steward role, the scope of a mapping,
 * the members added to or removed from a group. Merged across them, "gave A and B access to C and D" would claim pairs that no record holds. A scope is
 * used only on an access configuration entry: elsewhere the split would show how many hidden scopes there are (Kai N2). Null for a later part of a split
 * record, which carries no group (REQ-AUD-010) and belongs to the action before it.
 */
function subjectKey(r: AuditRow, configuration: boolean): string[] | null {
  const ids = (type: RefType): string[] => safeRefs(r).filter(([t]) => t === type).map(([, id]) => id);
  switch (r.action) {
    case "steward.add":
    case "steward.remove":
      return ids("person");
    case "scope.map":
    case "scope.unmap":
      return configuration ? ids("scope") : [];
    case "group.member_add":
    case "group.member_remove":
      return ids("group").length === 0 ? null : ids("person");
    default:
      return [];
  }
}

/** The actions of a person that can send notes of others back. */
const SENDS_BACK = new Set(["version.reject", "version.declassify_reject", "version.delete"]);

/** One entry from all the records of one action, in `seq` order. `oracle` is the viewer's readability of versions and scopes, decided for this page. */
function buildEntry(all: readonly AuditRow[], oracle: Pick<ReadabilityOracle, "canRead" | "isOwn" | "inReadableScope">): ViewEntry {
  const { canRead, isOwn, inReadableScope } = oracle;
  const first = all[0] as AuditRow;
  // On a rejection or a delete, the record of a returned note that the viewer did not write is left out whole, with its references and its marker: it would tell that a
  // hidden note was built on that one, also once that note is published (REQ-AUD-051, owner rulings #410, #418). The export has every record. A withdrawal has no other record and stays.
  const sendsBack = all.some((r) => SENDS_BACK.has(r.action));
  // What a delete hid is left out the same way, as one action and not record by record, unless the viewer may read one of those notes or the place of one.
  const isDelete = all.some((r) => r.action === "version.delete");
  const names = (r: AuditRow, test: (id: string) => boolean): boolean => safeRefs(r).some(([type, id]) => type === "version" && test(id));
  const showsHidden = all.some((r) => r.action === "version.withhold" && names(r, (id) => canRead({ type: "version", id }) || inReadableScope(id)));
  const rows = all.filter((r) => (r.action === "version.system_reject" ? !sendsBack || names(r, isOwn) : r.action === "version.withhold" ? !isDelete || showsHidden : true));
  const actions = new Map<string, Omit<ViewAction, "attrs" | "refs"> & { attrMap: Map<string, string[]>; refMap: Map<string, ViewRef> }>();
  const lastKey = new Map<string, string>();
  const refs = new Map<string, ViewRef>();
  const counts: Record<string, number> = {};
  let hasHidden = false;
  // A record that names no version or scope (the `agent.approve` of an approval with its grants) leaves the entry one of access configuration (Quinn Q2).
  const namesNone = (r: AuditRow): boolean => safeRefs(r).every(([type]) => type !== "version" && type !== "scope");
  const configuration = rows.some((r) => ACCESS_CONFIGURATION.has(r.action)) && rows.every((r) => ACCESS_CONFIGURATION.has(r.action) || r.action === "action.failed" || namesNone(r));
  for (const r of rows) {
    // The grants of one action are kept apart by place, scope, effect and change, else an approval would show only its first permission (Quinn Q2).
    // An access configuration entry names its scope to every admin (REQ-AUD-051 item 4), so this shows nothing the entry's references do not.
    const grantScope = r.action === "agent.grant" ? safeRefs(r).find(([type]) => type === "scope")?.[1] : undefined;
    // Only there: elsewhere a split by a scope the viewer may not read would show how many hidden scopes there are (Kai N2).
    const grantKey = r.action === "agent.grant" ? ["selector", "effect", "change"].map((n) => safeAttrs(r)[n] ?? "").concat(configuration ? (grantScope ?? "") : "") : [];
    const base = [r.action, r.actor_kind, r.actor, r.agent, ...grantKey].join("\u0000");
    const subject = subjectKey(r, configuration);
    const key = subject === null ? (lastKey.get(base) ?? base) : [base, ...subject].join("\u0000");
    lastKey.set(base, key);
    let a = actions.get(key);
    if (!a) {
      a = { action: r.action, actorKind: r.actor_kind, actor: r.actor, agent: r.agent, attrMap: new Map(), refMap: new Map(), ...(grantScope !== undefined && configuration ? { scope: grantScope } : {}) };
      actions.set(key, a);
    }
    for (const [name, value] of Object.entries(safeAttrs(r))) {
      const list = a.attrMap.get(name) ?? [];
      if (!list.includes(value)) list.push(value);
      a.attrMap.set(name, list);
    }
    for (const [type, id, role] of safeRefs(r)) {
      if ((type === "version" || (type === "scope" && !configuration)) && !canRead({ type, id })) {
        hasHidden = true;
        continue;
      }
      const refKey = `${type}\u0000${id}\u0000${role}`;
      if (!refs.has(refKey)) refs.set(refKey, { type, id, role });
      a.refMap.set(refKey, { type, id, role });
    }
    for (const [name, n] of Object.entries(safeCounts(r))) if (name !== "versions_to_delete" && !(name === "withheld" && r.action === "version.delete") && typeof n === "number") counts[name] = (counts[name] ?? 0) + n;
  }
  const out: ViewEntry = {
    time: first.time_text,
    actionId: first.action_id,
    actions: [...actions.values()].map(({ attrMap, refMap, ...a }) => {
      const attrs: Record<string, string[]> = {};
      for (const [name, values] of attrMap) {
        if (hasHidden && a.action === "version.restore" && name === "status") continue;
        attrs[name] = values;
      }
      return { ...a, attrs, refs: [...refMap.values()] };
    }),
    refs: [...refs.values()],
    hasHidden,
  };
  if (!hasHidden && Object.keys(counts).length > 0) out.counts = counts;
  return out;
}

const DATE = /^(\d{4})-(\d{2})-(\d{2})$/;
const DAY_MS = 86_400_000;

/** A calendar date as `YYYY-MM-DD`, or null. */
function dateOf(text: string | undefined): number | null {
  const m = text === undefined ? null : DATE.exec(text);
  if (!m) return null;
  const ms = Date.UTC(Number(m[1]), Number(m[2]) - 1, Number(m[3]));
  return new Date(ms).toISOString().slice(0, 10) === text ? ms : null;
}

interface Head {
  id: string;
  time: string;
}

/**
 * The SQL condition of the filters on an entry `f` (its `action_id` and the time of its first record), or null where a filter value can match nothing.
 * Every condition only narrows (REQ-AUD-051 item 2); no filter by version or scope exists.
 */
function filterSql(f: AuditViewFilters, params: unknown[]): string | null {
  const where: string[] = [];
  if (f.group !== undefined) {
    const actions = Object.hasOwn(AUDIT_GROUP_ACTIONS, f.group) ? AUDIT_GROUP_ACTIONS[f.group as AuditActionGroup] : null;
    if (!actions) return null;
    params.push(actions);
    where.push(`exists (select 1 from audit_records r where r.action_id = f.action_id and r.action = any($${params.length}::text[]))`);
  }
  if (f.handle !== undefined) {
    params.push(f.handle);
    const h = `$${params.length}`;
    where.push(
      `exists (select 1 from audit_records r where r.action_id = f.action_id and ((r.actor_kind = 'person' and r.actor = ${h})
         or exists (select 1 from jsonb_array_elements(r.refs) e where e->>0 = 'person' and e->>1 = ${h})))`,
    );
  }
  if (f.from !== undefined) {
    if (dateOf(f.from) === null) return null;
    params.push(f.from);
    where.push(`f.time_text collate "C" >= $${params.length}::text collate "C"`);
  }
  if (f.to !== undefined) {
    const to = dateOf(f.to);
    if (to === null) return null;
    params.push(new Date(to + DAY_MS).toISOString().slice(0, 10));
    where.push(`f.time_text collate "C" < $${params.length}::text collate "C"`);
  }
  return where.length === 0 ? "true" : where.join(" and ");
}

/**
 * One page of the audit view for an admin (REQ-AUD-051, REQ-ADM-060). The admin check runs again for every page (a demotion or a disabled account
 * gives an empty page), the readable versions and scopes are decided for this page and this viewer alone, in one step for the page (item 5), and paging
 * is by entry, newest first by the time of its first record, then `action_id`, so a page boundary does not depend on how many records an entry has. The
 * cursor is the page cursor of kind `page:audit`, bound to the page session and the filters; one that does not open throws `InvalidCursor`. A decision
 * point that cannot decide gives `AuditViewUnavailable`.
 */
export async function auditEntriesFor(deps: AuditViewDeps, viewer: AdminViewer, page: AuditPageRequest): Promise<AuditPageResult> {
  const limit = page.limit ?? DEFAULT_LIMIT;
  if (!Number.isInteger(limit) || limit < 1 || limit > MAX_LIMIT) throw new RangeError("limit must be 1 to 100");
  const f = page.filters ?? {};
  const binding: PageBinding = {
    kind: "page:audit",
    viewer: viewer.handle,
    sessionId: page.sessionId,
    filters: { group: f.group ?? null, handle: f.handle ?? null, from: f.from ?? null, to: f.to ?? null },
  };
  const from: PageCursor | null = page.cursor === undefined ? null : openPageCursor(deps.keys, deps.clock, binding, page.cursor);
  if (!(await stillAdmin(deps, viewer.handle))) return { entries: [] };
  const base: unknown[] = [];
  const cond = filterSql(f, base);
  if (cond === null) return { entries: [] };

  const filled = await fillPage<Head>({
    size: limit,
    from,
    posOf: (r) => [r.time, r.id],
    // Every entry is shown (a hidden reference is the marker), so nothing is left out of a page.
    open: async (rows) => new Set(rows.map((r) => r.id)),
    next: async (dir, pos, n) => {
      const params = [...base];
      let at = "true";
      if (pos !== null) {
        params.push(pos[0], pos[1]);
        const op = dir === "after" ? "<" : ">";
        at = `(f.time_text collate "C", f.action_id collate "C") ${op} ($${params.length - 1}::text collate "C", $${params.length}::text collate "C")`;
      }
      params.push(n);
      const order = dir === "after" ? "desc" : "asc";
      return (
        await deps.pool.query<{ action_id: string; time_text: string }>(
          `select f.action_id, f.time_text from (select distinct on (action_id) action_id, time_text from audit_records order by action_id, seq) f
            where ${cond} and ${at}
            order by f.time_text collate "C" ${order}, f.action_id collate "C" ${order}
            limit $${params.length}`,
          params,
        )
      ).rows.map((r) => ({ id: r.action_id, time: r.time_text }));
    },
  });
  const shown = filled.shown;
  if (shown.length === 0) return { entries: [] };

  const rows = (await deps.pool.query<AuditRow>("select * from audit_records where action_id = any($1::text[]) order by seq", [shown.map((h) => h.id)])).rows;
  const byAction = new Map<string, AuditRow[]>();
  for (const r of rows) byAction.set(r.action_id, [...(byAction.get(r.action_id) ?? []), r]);

  const oracle = createReadabilityOracle({ pool: deps.pool, directory: deps.directory, orgId: deps.keys.currentOrgId, clock: deps.clock }, viewer.handle);
  try {
    await oracle.prepare(rows.flatMap((r) => safeRefs(r).filter(([type]) => type === "version" || type === "scope").map(([type, id]) => ({ type, id }))));
  } catch (e) {
    if (e instanceof ReadabilityUnavailable) throw new AuditViewUnavailable();
    throw e;
  }
  const entries = shown.flatMap((h) => {
    const its = byAction.get(h.id);
    return its && its.length > 0 ? [buildEntry(its, oracle)] : [];
  });
  const first = shown[0] as Head;
  const last = shown[shown.length - 1] as Head;
  const out: AuditPageResult = { entries };
  if (filled.earlier) out.newer = sealPageCursor(deps.keys, deps.clock, binding, { dir: "before", pos: [first.time, first.id] });
  if (filled.later) out.older = sealPageCursor(deps.keys, deps.clock, binding, { dir: "after", pos: [last.time, last.id] });
  return out;
}
