// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Bringing back a hidden version (REQ-SEC-053, 059, 082).
import type { Pool, PoolClient } from "pg";
import { removedSourceWalk, sourceFacts, storedSnapshot } from "./declass.js";
import { storedListedScopes } from "./listed.js";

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
