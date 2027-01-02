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
//
// The wraps of an erased version go by the erasure log alone, whatever the item row says: the log is in the keyring, and an item row that says `erased` proves
// nothing. A pass counts the wraps of such rows and leaves them: a delete that stopped half way is finished by its resumer (REQ-AUD-020 item 5).
//
// Two guards (Cass B-9b-1). The sweep runs only against an item store whose organisation the server has verified (`guardedSweep`): an empty, new or
// restored-later item store would make every wrap look orphaned. And "no item row holds this data key" never removes more than `MAX_ORPHANS` wraps in
// one pass: a rolled-back write leaves one orphan and the sweep runs hourly, so many mean a wrong store, which is for an operator or the restore
// procedure, not for the sweep. When a pass finds more, it removes none of them and says so.
import { getOrgId } from "../directory/org.js";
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
  /** Removes the wraps that are still older than the grace period at the moment of the delete (the age is re-checked in the same statement). */
  deleteStaleWraps(wrapIds: readonly number[], graceSeconds: number): Promise<number>;
  /** Removes the wraps, older than the grace period, of every data key that the erasure log names. */
  removeErasedWraps(graceSeconds: number): Promise<number>;
}

/** The committed state of the version that holds a data key, or nothing when no item row holds it. */
export type ResolveStates = (dekIds: readonly string[]) => Promise<Map<string, WrapState>>;

/** Longer than any request transaction (the pool's statement and query timeouts are 10 and 12 seconds). */
export const STALE_WRAP_GRACE_SECONDS = 900;
export const SWEEP_INTERVAL_MS = 3_600_000;
/** The most wraps of a data key that no item row holds that one pass removes; more than this and it removes none of them. */
export const MAX_ORPHANS = 50;
const BATCH = 500;

export interface SweepOptions {
  graceSeconds?: number;
  maxOrphans?: number;
  /** Called once when a pass found more orphans than it may remove: the count, and nothing else. */
  onOrphansHeld?: (count: number) => void;
  /** Called once when a pass left wraps of rows that say `erased` while the erasure log does not name their data key: the count, and nothing else. */
  onErasedHeld?: (count: number) => void;
  /** Test hook, undefined in the release entry point: called after a batch's wraps and states were read and before anything is deleted. */
  step?: (name: "sweep_after_read") => void | Promise<void>;
}

export async function sweepStaleWraps(ring: SweepRing, resolve: ResolveStates, opts: SweepOptions = {}): Promise<number> {
  const graceSeconds = opts.graceSeconds ?? STALE_WRAP_GRACE_SECONDS;
  const maxOrphans = opts.maxOrphans ?? MAX_ORPHANS;
  let removed = await ring.removeErasedWraps(graceSeconds);
  let after = 0;
  let orphanCount = 0;
  let erasedHeld = 0;
  const orphans: number[] = [];
  for (;;) {
    const batch = await ring.wrapsOlderThan(graceSeconds, after, BATCH);
    if (batch.length === 0) {
      if (orphanCount > maxOrphans) opts.onOrphansHeld?.(orphanCount);
      else {
        removed += await ring.deleteStaleWraps(orphans, graceSeconds);
      }
      if (erasedHeld > 0) opts.onErasedHeld?.(erasedHeld);
      return removed;
    }
    after = Math.max(...batch.map((w) => w.wrapId));
    const deks = [...new Set(batch.map((w) => w.dekId))];
    const states = await resolve(deks);
    const all = await ring.wrapsOf(deks);
    await opts.step?.("sweep_after_read");
    const doomed: number[] = [];
    for (const dek of deks) {
      const wraps = all.filter((w) => w.dekId === dek);
      const state = states.get(dek);
      if (!state) {
        for (const w of wraps) {
          if (w.ageSeconds <= graceSeconds) continue;
          orphanCount++;
          if (orphans.length <= maxOrphans) orphans.push(w.wrapId);
        }
        continue;
      }
      if (state.status === "erased") {
        erasedHeld += wraps.filter((w) => w.ageSeconds > graceSeconds).length;
        continue;
      }
      const spec = wrapSpecOf(state);
      if (!spec) continue;
      const matches = (w: SweepWrap): boolean => w.aadLayout === 2 && w.wrapKind === spec.kind && sameValues(w.values, spec.values);
      if (!wraps.some(matches)) continue;
      doomed.push(...wraps.filter((w) => !matches(w) && w.ageSeconds > graceSeconds).map((w) => w.wrapId));
    }
    removed += await ring.deleteStaleWraps(doomed, graceSeconds);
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

export interface GuardedSweepDeps {
  ring: SweepRing;
  /** The app role's item-store connection. */
  db: { query: (sql: string, params: unknown[]) => Promise<{ rows: Array<Record<string, unknown>> }> };
  keys: { serving(): boolean; readonly currentOrgId: string };
  /** Whether a write pause of REQ-SEC-071 is in force now. Required: a pass must never run without asking (REQ-CRYPT-032 item 4). */
  writesPaused: () => Promise<boolean>;
  log: (m: string) => void;
}

/**
 * One sweep pass, only when the key service is serving and the item store's organisation is the one the verified org key belongs to. Otherwise nothing
 * is removed and the pass says why. Never throws: a failure is logged without detail and the next pass tries again.
 */
export async function guardedSweep(d: GuardedSweepDeps, opts: SweepOptions = {}): Promise<number> {
  try {
    if (!d.keys.serving()) {
      d.log("keyring: the stale wrap sweep was skipped (the key service is not serving)");
      return 0;
    }
    let itemOrg: string | null;
    try {
      itemOrg = await getOrgId(d.db as never);
    } catch {
      itemOrg = null;
    }
    if (itemOrg === null || itemOrg !== d.keys.currentOrgId) {
      d.log("keyring: the stale wrap sweep was skipped (the item store is not the organisation of the verified org key)");
      return 0;
    }
    // While writes are paused after a restore, wraps of versions that the restored item store lacks are the operator's way back (REQ-SEC-071,
    // REQ-CRYPT-062): the sweep must not remove them. A pause that cannot be read counts as in force (the catch below skips the pass).
    if (await d.writesPaused()) {
      d.log("keyring: the stale wrap sweep was skipped (writes are paused after a restore)");
      return 0;
    }
    const n = await sweepStaleWraps(d.ring, resolveStatesFrom(d.db), {
      ...opts,
      onOrphansHeld: (count) => {
        d.log(`keyring: ALERT the stale wrap sweep found ${count} data key wraps that no item row holds and removed none of them; check that the item store is the right one`);
        opts.onOrphansHeld?.(count);
      },
      onErasedHeld: (count) => {
        d.log(`keyring: the stale wrap sweep left ${count} data key wrap${count === 1 ? "" : "s"} of erased versions that the erasure log does not name`);
        opts.onErasedHeld?.(count);
      },
    });
    if (n > 0) d.log(`keyring: removed ${n} stale data key wrap${n === 1 ? "" : "s"}`);
    return n;
  } catch {
    d.log("keyring: the stale wrap sweep failed; will retry");
    return 0;
  }
}
