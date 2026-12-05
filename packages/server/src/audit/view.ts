// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { createHash } from "node:crypto";
import type { Pool } from "pg";
import type { Clock } from "../clock.js";
import { CryptoError, open, seal, sealedKeyId } from "../crypto/aead.js";
import { aad, UnknownLayout } from "../crypto/encoding.js";
import type { KeyService } from "../crypto/key-service.js";
import { isOrgAdmin } from "../directory/admin.js";
import type { Directory } from "../directory/types.js";
import { CURSOR_TTL_MS, InvalidCursor } from "../search/cursor.js";
import type { FullPageSession } from "./actor.js";
import { createReadabilityOracle, ReadabilityUnavailable } from "./readable.js";
import type { ActorKind, RefType } from "./record.js";
import { safeAttrs, safeCounts, safeRefs, type AuditRow } from "./rows.js";
import { TIME_PATTERN } from "./schema-types.js";

/**
 * The admin audit view, data layer (REQ-AUD-051, REQ-AUTHZ-021, 030, 031 exception 3, REQ-PRIN-018): what the admin page shows, with no `seq`, no number
 * of records, no version or scope the viewing admin may not read and no count that could reveal one. The page itself is slice 3.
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

/** What one action of the entry was, shown once however many records carried it. */
export interface ViewAction {
  action: string;
  actorKind: ActorKind;
  actor: string;
  agent: string;
  /** The distinct values of each attribute, in order of first appearance. A `version.restore` `status` is left out when the entry names anything hidden. */
  attrs: Record<string, string[]>;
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

export interface AuditPageRequest {
  /** 1 to 100, default 50. */
  limit?: number;
  cursor?: string;
}

export interface AuditPageResult {
  entries: ViewEntry[];
  next?: string;
}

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
  if ("kind" in session && session.kind !== "full") return null;
  return (await stillAdmin(deps, session.handle)) ? makeViewer(session.handle) : null;
}

// The cursor: sealed under the day's pagination key like a search cursor (REQ-AUTHZ-038), bound to the viewer, holding the last entry's time and
// `action_id` and an expiry, never a `seq`. It carries no permission: every page re-checks the admin and recomputes what is readable.
const AUDIT_VIEW = "audit_view";
const DAY_MS = 86_400_000;
const dayOf = (ms: number): number => Math.floor(ms / DAY_MS);
const ACTION_ID = /^act_[0-9A-Za-z]{1,64}$/;

export interface AuditCursorPosition {
  time: string;
  actionId: string;
}

const aadOf = (keys: Pick<KeyService, "currentOrgId">, handle: string, day: number): Buffer =>
  aad("cursor", { org_id: keys.currentOrgId, person_handle: handle, agent_id: AUDIT_VIEW, query_hash: createHash("sha256").update(AUDIT_VIEW).digest("hex"), day });

export function sealAuditCursor(keys: Pick<KeyService, "paginationKey" | "currentOrgId">, clock: Pick<Clock, "now">, handle: string, pos: AuditCursorPosition, ttlMs = CURSOR_TTL_MS): string {
  const now = clock.now().getTime();
  const day = dayOf(now);
  const payload = Buffer.from(JSON.stringify({ t: pos.time, a: pos.actionId, x: now + ttlMs }), "utf8");
  return seal(keys.paginationKey(day), `page_${day}`, payload, aadOf(keys, handle, day)).toString("base64url");
}

/** Opens a cursor for this viewer, or throws `InvalidCursor` (never anything more specific). */
export function openAuditCursor(keys: Pick<KeyService, "paginationKey" | "currentOrgId">, clock: Pick<Clock, "now">, handle: string, token: string): AuditCursorPosition {
  const now = clock.now().getTime();
  let sealed: Buffer;
  let keyId: string;
  let day: number;
  try {
    if (!/^[A-Za-z0-9_-]+$/.test(token)) throw new InvalidCursor();
    sealed = Buffer.from(token, "base64url");
    keyId = sealedKeyId(sealed);
    const m = /^page_(\d+)$/.exec(keyId);
    if (!m) throw new InvalidCursor();
    day = Number(m[1]);
    if (day !== dayOf(now) && day !== dayOf(now) - 1) throw new InvalidCursor();
  } catch {
    throw new InvalidCursor();
  }
  const key = keys.paginationKey(day); // a key service problem is not a bad cursor and propagates
  try {
    const v: unknown = JSON.parse(open(key, sealed, aadOf(keys, handle, day), keyId).toString("utf8"));
    const o = typeof v === "object" && v !== null ? (v as Record<string, unknown>) : null;
    if (!o || typeof o["t"] !== "string" || !TIME_PATTERN.test(o["t"]) || typeof o["a"] !== "string" || !ACTION_ID.test(o["a"]) || typeof o["x"] !== "number") throw new InvalidCursor();
    if (now >= o["x"]) throw new InvalidCursor();
    return { time: o["t"], actionId: o["a"] };
  } catch (e) {
    if (e instanceof InvalidCursor || e instanceof CryptoError || e instanceof UnknownLayout || e instanceof SyntaxError) throw new InvalidCursor();
    throw e;
  }
}

/** One entry from all the records of one action, in `seq` order. `canRead` is the viewer's readability of versions and scopes, decided for this page. */
function buildEntry(rows: readonly AuditRow[], canRead: (ref: { type: "version" | "scope"; id: string }) => boolean): ViewEntry {
  const first = rows[0] as AuditRow;
  const actions = new Map<string, ViewAction & { attrMap: Map<string, string[]> }>();
  const refs = new Map<string, ViewRef>();
  const counts: Record<string, number> = {};
  let hasHidden = false;
  for (const r of rows) {
    const key = [r.action, r.actor_kind, r.actor, r.agent].join("\u0000");
    let a = actions.get(key);
    if (!a) {
      a = { action: r.action, actorKind: r.actor_kind, actor: r.actor, agent: r.agent, attrs: {}, attrMap: new Map() };
      actions.set(key, a);
    }
    for (const [name, value] of Object.entries(safeAttrs(r))) {
      const list = a.attrMap.get(name) ?? [];
      if (!list.includes(value)) list.push(value);
      a.attrMap.set(name, list);
    }
    for (const [type, id, role] of safeRefs(r)) {
      if ((type === "version" || type === "scope") && !canRead({ type, id })) {
        hasHidden = true;
        continue;
      }
      const refKey = `${type}\u0000${id}\u0000${role}`;
      if (!refs.has(refKey)) refs.set(refKey, { type, id, role });
    }
    for (const [name, n] of Object.entries(safeCounts(r))) if (name !== "versions_to_delete" && typeof n === "number") counts[name] = (counts[name] ?? 0) + n;
  }
  const out: ViewEntry = {
    time: first.time_text,
    actionId: first.action_id,
    actions: [...actions.values()].map(({ attrMap, ...a }) => {
      const attrs: Record<string, string[]> = {};
      for (const [name, values] of attrMap) {
        if (hasHidden && a.action === "version.restore" && name === "status") continue;
        attrs[name] = values;
      }
      return { ...a, attrs };
    }),
    refs: [...refs.values()],
    hasHidden,
  };
  if (!hasHidden && Object.keys(counts).length > 0) out.counts = counts;
  return out;
}

/**
 * One page of the audit view for an admin. The admin check runs again for every page (a demotion or a disabled account gives an empty page), the
 * readable versions and scopes are decided for this page and this viewer alone, and paging is by entry in order of the time of its first record, then
 * `action_id`, so a page boundary does not depend on how many records an entry has. A decision point that cannot decide gives `AuditViewUnavailable`.
 */
export async function auditEntriesFor(deps: AuditViewDeps, viewer: AdminViewer, page: AuditPageRequest = {}): Promise<AuditPageResult> {
  const limit = page.limit ?? DEFAULT_LIMIT;
  if (!Number.isInteger(limit) || limit < 1 || limit > MAX_LIMIT) throw new RangeError("limit must be 1 to 100");
  if (!(await stillAdmin(deps, viewer.handle))) return { entries: [] };
  const after = page.cursor === undefined ? null : openAuditCursor(deps.keys, deps.clock, viewer.handle, page.cursor);

  const heads = (
    await deps.pool.query<{ action_id: string; time_text: string }>(
      `select action_id, time_text from (select distinct on (action_id) action_id, time_text from audit_records order by action_id, seq) f
        where $1::text is null or (f.time_text collate "C", f.action_id collate "C") > ($1::text collate "C", $2::text collate "C")
        order by f.time_text collate "C", f.action_id collate "C"
        limit $3`,
      [after?.time ?? null, after?.actionId ?? null, limit + 1],
    )
  ).rows;
  const shown = heads.slice(0, limit);
  if (shown.length === 0) return { entries: [] };

  const rows = (await deps.pool.query<AuditRow>("select * from audit_records where action_id = any($1::text[]) order by seq", [shown.map((h) => h.action_id)])).rows;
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
    const its = byAction.get(h.action_id);
    return its && its.length > 0 ? [buildEntry(its, (ref) => oracle.canRead(ref))] : [];
  });
  const last = shown[shown.length - 1] as { action_id: string; time_text: string };
  const next = heads.length > limit ? sealAuditCursor(deps.keys, deps.clock, viewer.handle, { time: last.time_text, actionId: last.action_id }) : undefined;
  return next === undefined ? { entries } : { entries, next };
}
