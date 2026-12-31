// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Pagination cursors for `brain_search`, `brain_list_scopes` and `brain_list_pending` (REQ-RET-008, 013; REQ-AUTHZ-038; REQ-CRYPT-025). A cursor is an AEAD-sealed record under the day's pagination
// key. It holds only the last (score, version ID) and an expiry, and carries no permission: every page recomputes what the caller may read.
// The person, the agent, the query text and the set of scope_ids are bound through the AAD, so another caller or another query fails to open it.
import { createHash } from "node:crypto";
import type { Clock } from "../clock.js";
import { CryptoError, open, seal, sealedKeyId } from "../crypto/aead.js";
import { aad, UnknownLayout } from "../crypto/encoding.js";
import type { KeyService } from "../crypto/key-service.js";

/** The last result of a page: the next page starts after it. `score` is an integer as a decimal string (reciprocal rank fusion, see query.ts; the place of the scope's kind in a scope list; microseconds since 1970 in the pending list). */
export interface Position {
  score: string;
  versionId: string;
}

export interface CursorBinding {
  person: string;
  agent: string;
  query: string;
  /** The `scope_ids` the call gave, or null when it gave none. Order and repeats do not matter. */
  scopeIds: readonly string[] | null;
}

/** What a cursor of `brain_list_scopes` is bound to: the tool takes no query, and a search for any text can never have the same binding. */
export interface ScopeListBinding {
  person: string;
  agent: string;
  list: "scopes";
}
/** What a cursor of `brain_list_pending` is bound to: the arguments that choose the list, `null` for one the call left out. */
export interface PendingListBinding {
  person: string;
  agent: string;
  list: "pending";
  relation: "writer" | "steward" | null;
  scopeId: string | null;
}
type AnyBinding = CursorBinding | ScopeListBinding | PendingListBinding;

/** One error and one message for every kind of bad cursor, so the refusal tells nothing about why (REQ-RET-013 item 3). */
export class InvalidCursor extends Error {
  constructor() {
    super("invalid cursor");
  }
}

export const CURSOR_TTL_MS = 15 * 60_000;
const DAY_MS = 86_400_000;
const dayOf = (ms: number): number => Math.floor(ms / DAY_MS);

/** Sorted and without repeats, so `[B, A, A]` and `[A, B]` are the same set (REQ-RET-013 item 1). */
export const canonicalScopeIds = (ids: readonly string[]): string[] => [...new Set(ids)].sort();

function queryHash(b: AnyBinding): string {
  return createHash("sha256")
    .update(JSON.stringify("list" in b ? (b.list === "scopes" ? { list: b.list } : { list: b.list, relation: b.relation, scope_id: b.scopeId }) : [b.query, b.scopeIds === null ? null : canonicalScopeIds(b.scopeIds)]))
    .digest("hex");
}

const aadOf = (keys: KeyService, b: AnyBinding, day: number): Buffer =>
  aad("cursor", { org_id: keys.currentOrgId, person_handle: b.person, agent_id: b.agent, query_hash: queryHash(b), day });

/** Seals the cursor for the next page. `ttlMs` is for tests; callers use the default of 15 minutes. */
export function sealCursor(keys: KeyService, clock: Pick<Clock, "now">, b: AnyBinding, pos: Position, ttlMs = CURSOR_TTL_MS): string {
  const now = clock.now().getTime();
  const day = dayOf(now);
  const payload = Buffer.from(JSON.stringify({ s: pos.score, i: pos.versionId, x: now + ttlMs }), "utf8");
  return seal(keys.paginationKey(day), `page_${day}`, payload, aadOf(keys, b, day)).toString("base64url");
}

/**
 * Opens a cursor for this binding, or throws `InvalidCursor` (never anything more specific). The day comes from the sealed header's key ID, and
 * only today and yesterday are accepted, so a cursor issued at 23:55 still works at 00:05 and the 15 minutes govern.
 */
export function openCursor(keys: KeyService, clock: Pick<Clock, "now">, b: AnyBinding, token: string): Position {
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
    const v: unknown = JSON.parse(open(key, sealed, aadOf(keys, b, day), keyId).toString("utf8"));
    const o = typeof v === "object" && v !== null ? (v as Record<string, unknown>) : null;
    if (!o || typeof o["s"] !== "string" || !/^\d+$/.test(o["s"]) || typeof o["i"] !== "string" || typeof o["x"] !== "number") throw new InvalidCursor();
    if (now >= o["x"]) throw new InvalidCursor();
    return { score: o["s"], versionId: o["i"] };
  } catch (e) {
    if (e instanceof InvalidCursor || e instanceof CryptoError || e instanceof UnknownLayout || e instanceof SyntaxError) throw new InvalidCursor();
    throw e;
  }
}
