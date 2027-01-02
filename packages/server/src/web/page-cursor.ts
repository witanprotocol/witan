// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The page cursors of the approval queues and the audit view (plan Task 13; REQ-WRT-029 item 4, REQ-AUD-051, REQ-CRYPT-025, REQ-AUTHZ-038). Sealed under the
// day's pagination key on the search cursor's pattern: AAD type `cursor` layout 1, `person_handle` the viewer, `agent_id` the page kind (`page:...`, which
// no agent ID equals: client IDs are URLs or registered IDs without that prefix), and `query_hash` the SHA-256 of a canonical JSON of the kind, the page
// session's stored row ID (never the cookie value) and the filters. The payload holds only a direction, one row's position and the expiry: a cursor
// carries no permission, and every page recomputes what the viewer may see. Every failure is the one `InvalidCursor`.
import { createHash } from "node:crypto";
import type { Clock } from "../clock.js";
import { CryptoError, open, seal, sealedKeyId } from "../crypto/aead.js";
import { aad, UnknownLayout } from "../crypto/encoding.js";
import type { KeyService } from "../crypto/key-service.js";
import { CURSOR_TTL_MS, InvalidCursor } from "../search/cursor.js";

export { InvalidCursor };

export type PageKind = "page:approval" | "page:declassify" | "page:audit" | "page:brain" | "page:hidden" | "page:restore";

export interface PageBinding {
  kind: PageKind;
  /** The viewer's person handle. */
  viewer: string;
  /** The page session's stored row ID. */
  sessionId: string;
  /** The filters of the page, each a string or null when not set. */
  filters: Readonly<Record<string, string | null>>;
}

/** A row's place in the list's order, as the list's own strings (for example a time and an ID). */
export type PagePosition = readonly string[];

/** `after`: the page after this row (Next page); `before`: the page that ends before this row (Previous page). */
export interface PageCursor {
  dir: "after" | "before";
  pos: PagePosition;
}

const DAY_MS = 86_400_000;
const dayOf = (ms: number): number => Math.floor(ms / DAY_MS);
/** A position is a few short strings: at most four, each at most 200 characters. */
const MAX_PARTS = 4;
const MAX_PART = 200;

function queryHash(b: PageBinding): string {
  const filters = Object.keys(b.filters)
    .sort()
    .map((k) => [k, b.filters[k] ?? null]);
  return createHash("sha256").update(JSON.stringify([b.kind, b.sessionId, filters])).digest("hex");
}

const aadOf = (keys: Pick<KeyService, "currentOrgId">, b: PageBinding, day: number): Buffer =>
  aad("cursor", { org_id: keys.currentOrgId, person_handle: b.viewer, agent_id: b.kind, query_hash: queryHash(b), day });

export function sealPageCursor(keys: Pick<KeyService, "paginationKey" | "currentOrgId">, clock: Pick<Clock, "now">, b: PageBinding, c: PageCursor, ttlMs = CURSOR_TTL_MS): string {
  if (c.pos.length === 0 || c.pos.length > MAX_PARTS || c.pos.some((p) => p.length > MAX_PART)) throw new TypeError("page cursor: position out of bounds");
  const now = clock.now().getTime();
  const day = dayOf(now);
  const payload = Buffer.from(JSON.stringify({ d: c.dir, p: c.pos, x: now + ttlMs }), "utf8");
  return seal(keys.paginationKey(day), `page_${day}`, payload, aadOf(keys, b, day)).toString("base64url");
}

/** Opens a cursor for this binding, or throws `InvalidCursor` (never anything more specific). Only today's and yesterday's keys are tried. */
export function openPageCursor(keys: Pick<KeyService, "paginationKey" | "currentOrgId">, clock: Pick<Clock, "now">, b: PageBinding, token: string): PageCursor {
  const now = clock.now().getTime();
  let sealed: Buffer;
  let keyId: string;
  let day: number;
  try {
    if (!/^[A-Za-z0-9_-]{1,2048}$/.test(token)) throw new InvalidCursor();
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
    const pos = o?.["p"];
    if (!o || (o["d"] !== "after" && o["d"] !== "before") || typeof o["x"] !== "number") throw new InvalidCursor();
    if (!Array.isArray(pos) || pos.length === 0 || pos.length > MAX_PARTS || !pos.every((p) => typeof p === "string" && p.length <= MAX_PART)) throw new InvalidCursor();
    if (now >= o["x"]) throw new InvalidCursor();
    return { dir: o["d"], pos: pos as string[] };
  } catch (e) {
    if (e instanceof InvalidCursor || e instanceof CryptoError || e instanceof UnknownLayout || e instanceof SyntaxError) throw new InvalidCursor();
    throw e;
  }
}

/**
 * Fills one page in the list's order (REQ-WRT-029 items 1 and 2): `next` gives the next permitted rows after a position (or before it, walking back,
 * nearest first), and `open` opens exactly the rows it is given and returns the IDs that opened. Each round asks for as many rows as the page still
 * needs, so no row is opened beyond what the page needs, and a row that fails to open takes no place. Whether a permitted row lies beyond the page is
 * asked without opening it.
 */
export async function fillPage<R extends { id: string }>(o: {
  size: number;
  from: PageCursor | null;
  next: (dir: "after" | "before", pos: PagePosition | null, n: number) => Promise<R[]>;
  open: (rows: readonly R[]) => Promise<ReadonlySet<string>>;
  posOf: (r: R) => PagePosition;
}): Promise<{ shown: R[]; later: boolean; earlier: boolean }> {
  const dir = o.from?.dir ?? "after";
  let pos: PagePosition | null = o.from?.pos ?? null;
  const shown: R[] = [];
  while (shown.length < o.size) {
    const rows = await o.next(dir, pos, o.size - shown.length);
    if (rows.length === 0) break;
    const opened = await o.open(rows);
    for (const r of rows) if (opened.has(r.id)) shown.push(r);
    pos = o.posOf(rows[rows.length - 1] as R);
  }
  const beyond = pos !== null && (await o.next(dir, pos, 1)).length > 0;
  if (dir === "before") {
    shown.reverse();
    // Walking back: what lies beyond is earlier, and the page came from a later one.
    return { shown, later: true, earlier: beyond };
  }
  return { shown, later: beyond, earlier: o.from !== null };
}
