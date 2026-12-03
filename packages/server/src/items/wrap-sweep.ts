// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The stale-wrap sweep (REQ-CRYPT-032 item 4). A transition adds its new wrap to the keyring, commits the new state, then removes the old wrap, and
// the two stores are separate, so a crash or a rolled-back transaction can leave a wrap that matches no committed state of its version. At startup and
// every hour the server removes such a wrap once the item store shows the outcome, and keeps it while the outcome may still be unknown.
//
// "Shows the outcome" is: the wrap is older than `graceSeconds` (longer than any request transaction, so a transition in flight has finished one way
// or the other), and either the version's row is absent (a write that rolled back) or another wrap of the same data key matches the row's state (a
// transition that committed leaves the old wrap stale, and one that rolled back leaves the new one stale). A data key with no matching wrap at all is
// never touched: that is an integrity problem for an operator, not a leftover. Nothing here reads item content or opens a key.
import { sameValues, wrapSpecOf, type WrapState, type WrapValues } from "./wrap-spec.js";

/** A stored wrap as the sweep sees it (the keyring store's `StoredWrap` fits; this module does not import the store). */
export interface SweepWrap {
  wrapId: number;
  dekId: string;
  wrapKind: "person" | "shared";
  aadLayout: number;
  values: WrapValues;
  ageSeconds: number;
}

/** The keyring operations the sweep uses (the app role's connection). */
export interface SweepRing {
  wrapsOlderThan(minAgeSeconds: number, afterWrapId: number, limit: number): Promise<SweepWrap[]>;
  wrapsOf(dekIds: readonly string[]): Promise<SweepWrap[]>;
  deleteWraps(wrapIds: readonly number[]): Promise<void>;
}

/** The committed state of the version that holds a data key, or nothing when no item row holds it. */
export type ResolveStates = (dekIds: readonly string[]) => Promise<Map<string, WrapState>>;

/** Longer than any request transaction (the pool's statement and query timeouts are 10 and 12 seconds). */
export const STALE_WRAP_GRACE_SECONDS = 900;
export const SWEEP_INTERVAL_MS = 3_600_000;
const BATCH = 500;

export async function sweepStaleWraps(ring: SweepRing, resolve: ResolveStates, graceSeconds = STALE_WRAP_GRACE_SECONDS): Promise<number> {
  let removed = 0;
  let after = 0;
  for (;;) {
    const batch = await ring.wrapsOlderThan(graceSeconds, after, BATCH);
    if (batch.length === 0) return removed;
    after = Math.max(...batch.map((w) => w.wrapId));
    const deks = [...new Set(batch.map((w) => w.dekId))];
    const states = await resolve(deks);
    const all = await ring.wrapsOf(deks);
    const doomed: number[] = [];
    for (const dek of deks) {
      const wraps = all.filter((w) => w.dekId === dek);
      const state = states.get(dek);
      if (!state) {
        doomed.push(...wraps.filter((w) => w.ageSeconds > graceSeconds).map((w) => w.wrapId));
        continue;
      }
      const spec = wrapSpecOf(state);
      if (!spec) continue;
      const matches = (w: SweepWrap): boolean => w.aadLayout === 2 && w.wrapKind === spec.kind && sameValues(w.values, spec.values);
      if (!wraps.some(matches)) continue;
      doomed.push(...wraps.filter((w) => !matches(w) && w.ageSeconds > graceSeconds).map((w) => w.wrapId));
    }
    await ring.deleteWraps(doomed);
    removed += doomed.length;
  }
}

/** The item-store side of the sweep: `witan_dek_states` returns the bound columns of the versions that hold these data keys, whatever row-level security says. */
export function resolveStatesFrom(db: { query: (sql: string, params: unknown[]) => Promise<{ rows: Array<Record<string, unknown>> }> }): ResolveStates {
  return async (dekIds) => {
    const { rows } = await db.query("select dek_id, scope_id, scope_kind, status, writer_handle, target_scope_id from witan_dek_states($1::text[])", [[...dekIds]]);
    return new Map(
      rows.map((r) => [
        r["dek_id"] as string,
        { status: r["status"] as string, scopeKind: r["scope_kind"] as string, scopeId: r["scope_id"] as string, writerHandle: r["writer_handle"] as string, targetScopeId: (r["target_scope_id"] as string | null) ?? null },
      ]),
    );
  };
}
