// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The orphan sweep of the lookup entries (REQ-CRYPT-111 item 2, plan decision 3, Cass I2). An account is created entry first, then the item-store
// transaction; a failure between them leaves an entry that maps to no account. This removes such an entry once it is older than the grace (compared in
// SQL on the keyring's clock), so the name can be used again. It never removes an entry whose handle has a person row or a record: that entry is an
// account, or a record that was deleted behind the server's back, and the sign-in path alerts on it (Task 6).
import type { Pool } from "pg";
import type { KeyService } from "../crypto/key-service.js";
import type { KeyringStore } from "../keyring/store.js";
import { ENTRY_GRACE_SECONDS } from "./accounts.js";

export interface SweepDeps {
  /** The item store, to see whether a handle has a person or a record. The serving role cannot read `account_records` without its row setting, so this is a count through `persons` and the record table on the owner or the serving pool with `witan.account` set per handle. */
  pool: Pick<Pool, "connect">;
  ring: KeyringStore;
  keys: Pick<KeyService, "serving">;
  /** Whether writes are paused after a restore (REQ-SEC-071): the sweep removes nothing then. */
  writesPaused: () => Promise<boolean>;
  log?: (m: string) => void;
}

/** Whether the handle has a person row or a record row. */
async function claimed(pool: SweepDeps["pool"], handle: string): Promise<boolean> {
  const c = await pool.connect();
  try {
    await c.query("begin");
    await c.query("select set_config('witan.account', $1, true)", [handle]);
    const r = await c.query<{ claimed: boolean }>(
      "select exists (select 1 from persons where person_handle = $1) or exists (select 1 from account_records where person_handle = $1) as claimed",
      [handle],
    );
    await c.query("rollback");
    return r.rows[0]?.claimed === true;
  } finally {
    c.release();
  }
}

const PAGE = 200;

/**
 * One pass: removes at most `limit` entries that nothing claims and that are older than the grace, reading the keyring in pages of 200 so that the old
 * entries of real accounts (most of them) never hide an orphan behind them. Returns how many it removed. Never throws.
 */
export async function sweepOrphanEntries(deps: SweepDeps, o: { graceSeconds?: number; limit?: number } = {}): Promise<number> {
  const limit = o.limit ?? 50;
  try {
    if (!deps.keys.serving() || (await deps.writesPaused())) return 0;
    let removed = 0;
    let after: Buffer | undefined;
    // One check per handle per pass: with the `builtin-cred` entries (slice 2d) a handle has one entry per passkey besides its name (Cass N5).
    const seen = new Map<string, boolean>();
    for (;;) {
      const page = await deps.ring.lookupEntriesOlderThan(o.graceSeconds ?? ENTRY_GRACE_SECONDS, PAGE, after);
      if (page.length === 0) return removed;
      for (const e of page) {
        if (removed >= limit) return removed;
        let isClaimed = seen.get(e.handle);
        if (isClaimed === undefined) {
          isClaimed = await claimed(deps.pool, e.handle);
          seen.set(e.handle, isClaimed);
        }
        if (isClaimed) continue;
        if (await deps.ring.removeLookupEntry(e.mac, e.handle)) removed += 1;
      }
      after = page[page.length - 1]?.mac;
    }
  } catch (e) {
    deps.log?.(`lookup entry sweep failed: ${(e as { code?: string }).code ?? "error"}`);
    return 0;
  }
}
