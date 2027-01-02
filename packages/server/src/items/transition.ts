// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The one place a version changes state and wrap (REQ-CRYPT-032 items 1 to 4, REQ-SEC-029, 030): propose, approve and reject all run through
// `transitionVersion`. Order, fixed by Cass C1 to C3 and I4:
//   1. begin the item-store transaction on the transition pool and lock the version row (`for update`), so the access re-check, the "still in this
//      state" compare and the commit see one state; the wait for the lock counts toward the bound;
//   2. the caller's `decide` re-checks everything it needs against the locked row and names the state the version moves to (or declines);
//   3. the data key is opened through the wrap of the locked row's values and wrapped for the new state (`ensureWrap`: added or refreshed);
//   4. the caller's `apply` makes the item-store change (state, events, projection, read log, audit, notices) on the same transaction;
//   5. commit; then `removeWrapIfUntouched` for the old wrap. An erase gets that step back to run itself, after the key of the erased version is destroyed.
// A failure at any step removes nothing: a rolled-back or half-finished transition leaves a wrap that the stale-wrap sweep resolves once the item
// store shows the outcome. The word for deleting by data key is deliberately absent from this file (an import-scan test checks).
import type { Pool, PoolClient } from "pg";
import type { KeyService } from "../crypto/key-service.js";
import type { KeyringStore } from "../keyring/store.js";
import type { IntegrityReason } from "./sealing.js";
import { IntegrityFailure, rewrapForState, type Rewrapped } from "./sealing.js";
import { loadSealedRows, type SealedRow } from "./store.js";
import { STALE_WRAP_GRACE_SECONDS } from "./wrap-sweep.js";
import type { WrapState } from "./wrap-spec.js";

/** The named points at which a test may stop or fail a transition. `undefined` in the release entry point; only the test entry passes one. */
export type TransitionStep = "after_new_wrap" | "after_state_commit" | "before_old_wrap_removal";

export interface TransitionBounds {
  /** The server-side `transaction_timeout` of the transition connection, seconds. */
  transactionTimeoutSeconds: number;
  /** The monotonic elapsed limit from before the lock to just before the commit, seconds. */
  elapsedSeconds: number;
}

/** A bound is "well under" the grace when it is at most half of it. Used by the loader and by the entry points that build bounds themselves. */
export function assertBoundsUnderGrace(b: TransitionBounds, graceSeconds = STALE_WRAP_GRACE_SECONDS): TransitionBounds {
  for (const v of [b.transactionTimeoutSeconds, b.elapsedSeconds]) {
    if (!(v > 0) || v > graceSeconds / 2) throw new Error("a transition bound must be positive and at most half of the stale wrap grace");
  }
  return b;
}

export interface TransitionDeps {
  keys: KeyService;
  ring: KeyringStore;
  /** The transition pool (`createTransitionPool`). */
  pool: Pool;
  bounds: TransitionBounds;
  step?: (name: TransitionStep) => void | Promise<void>;
  /**
   * Reports a wrap that is missing or does not open, found during a transition (of the version or of a dependant of a system reject), as the read path does:
   * an integrity alert with the data key ID, never content (final review, Cass N3). The transition still fails closed with the error, unless the version
   * returns to its writer's private scope.
   */
  report?: (reason: IntegrityReason, keyId: string) => Promise<void>;
  /** Milliseconds on a monotonic clock. Default: `performance.now`. A test passes its own to cross the bound without waiting. */
  monotonicMs?: () => number;
}

export interface TransitionSpec {
  versionId: string;
  /**
   * `false` for an erase: the version gets no wrap for its new state, and its data key is never opened. What destroys the key runs after the commit (`erase.ts`), and
   * before the old wraps of the other versions go, of which there can be thousands: the caller runs `removeOldWraps` of the result for those.
   * Also for a hidden version that comes back: its wrap is the one of a published version (`wrapSpecOf`).
   */
  rewrap?: false;
  /** Transaction-local settings (`set_config(name, value, true)`), for the row-level security of the acting person. */
  settings?: Readonly<Record<string, string>>;
  /** Re-checks against the locked row. Returns the state the version moves to, or `null` to leave it as it is (the outcome is `stale`). */
  decide(tx: PoolClient, row: SealedRow): Promise<WrapState | null>;
  /**
   * Replaces the lock and the read of the version row, for a caller that cannot read the row itself (a source steward, who reaches it through a function that
   * answers only for a request they may act on). It must lock the row `for update` on `tx` and return its sealed metadata, or `null` for "no such request".
   */
  lockAndLoad?(tx: PoolClient): Promise<SealedRow | null>;
  /**
   * Makes the item-store change on the same transaction, after the new wrap exists. `ctx.rewrapOther` wraps ANOTHER version's data key for a state it moves to
   * in this same transaction (the system reject of a dependant): its old wrap is removed after the commit, like the first one's, and the same rule holds
   * for a failure (nothing is removed; the sweep resolves a wrap that was added).
   */
  apply(tx: PoolClient, row: SealedRow, to: WrapState, ctx: TransitionApplyCtx): Promise<void>;
}

export interface TransitionApplyCtx {
  rewrapOther(row: SealedRow, to: WrapState): Promise<void>;
}

/** `stale`: no such row, or the caller's re-check declined. Nothing changed in either database. */
export type TransitionResult = { kind: "done"; removeOldWraps?: () => Promise<void> } | { kind: "stale" };

/** The transition ran past its bound and was rolled back. The version is unchanged; a wrap it added is resolved by the sweep. */
export class TransitionTimedOut extends Error {
  constructor() {
    super("the transition ran past its bound");
  }
}

export async function transitionVersion(deps: TransitionDeps, spec: TransitionSpec): Promise<TransitionResult> {
  const mono = deps.monotonicMs ?? (() => performance.now());
  const limitMs = deps.bounds.elapsedSeconds * 1000;
  const client = await deps.pool.connect();
  let committed = false;
  let commitSent = false;
  let toDestroy = false;
  try {
    const started = mono();
    const overBound = (): boolean => mono() - started > limitMs;
    await client.query("begin");
    for (const [name, value] of Object.entries(spec.settings ?? {})) await client.query("select set_config($1, $2, true)", [name, value]);
    // The lock first: `loadSealedRows` is a plain select, so the row is locked by a separate statement and then read.
    let row: SealedRow | null | undefined;
    if (spec.lockAndLoad) {
      row = await spec.lockAndLoad(client);
    } else {
      const locked = await client.query("select 1 from item_versions where id = $1 for update", [spec.versionId]);
      if (locked.rows.length === 0) {
        await client.query("rollback");
        return { kind: "stale" };
      }
      row = (await loadSealedRows(client, [spec.versionId]))[0];
    }
    if (!row) {
      await client.query("rollback");
      return { kind: "stale" };
    }
    const to = await spec.decide(client, row);
    if (to === null) {
      await client.query("rollback");
      return { kind: "stale" };
    }
    const rewrap = async (r: SealedRow, state: WrapState): Promise<Rewrapped | null> => {
      try {
        return await rewrapForState(deps.keys, deps.ring, r, state);
      } catch (e) {
        if (!(e instanceof IntegrityFailure)) throw e; // the keyring or the key service cannot be reached: nothing changes
        await deps.report?.(e.reason, r.dekId);
        // A version without a usable wrap still returns to its writer (REQ-CRYPT-032 item 2): without a new wrap, and the ones it has stay. It never goes anywhere else.
        if (state.status === "private" && r.status === "pending") return null;
        throw e;
      }
    };
    const rewrapped = spec.rewrap === false ? null : await rewrap(row, to);
    await deps.step?.("after_new_wrap");
    const others: Array<Rewrapped | null> = [];
    let awake: Promise<unknown> = Promise.resolve();
    await spec.apply(client, row, to, {
      async rewrapOther(other, otherTo) {
        others.push(await rewrap(other, otherTo));
        // The wraps are written in the keyring. With many of them this connection would stand still past `idle_in_transaction_session_timeout`.
        // One after the other, because several wraps are made at the same time.
        await (awake = awake.then(() => client.query("select 1")));
      },
    });
    if (overBound()) throw new TransitionTimedOut();
    commitSent = true;
    await client.query("commit");
    committed = true;
    await deps.step?.("after_state_commit");
    const removeOldWraps = async (): Promise<void> => {
      await deps.step?.("before_old_wrap_removal");
      // Removal is best effort: a failure, or a wrap touched since this transition read it, is left to the sweep.
      for (const o of [rewrapped, ...others]) if (o) await deps.ring.removeWrapIfUntouched(o.old.wrapId, o.old.createdAtText).catch(() => false);
    };
    if (spec.rewrap === false) return { kind: "done", removeOldWraps };
    await removeOldWraps();
    return { kind: "done" };
  } catch (e) {
    if (!committed) {
      // Before COMMIT was sent: a rollback. After it was sent with no answer, the outcome is unknown and the connection is not trusted again.
      if (commitSent) toDestroy = true;
      else await client.query("rollback").catch(() => undefined);
    }
    throw e;
  } finally {
    client.release(toDestroy ? true : undefined);
  }
}
