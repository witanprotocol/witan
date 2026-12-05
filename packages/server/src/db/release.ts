// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import type { PoolClient } from "pg";

/**
 * Ends a transaction that did not commit, and gives the connection back. If the rollback itself fails the connection may still be inside the transaction,
 * so it is destroyed instead of returned to the pool (fix round 1 nits, Rex N2). Pass `committed` true to give back a connection with nothing to roll back.
 */
export async function rollbackAndRelease(c: PoolClient, committed = false): Promise<void> {
  let broken = false;
  if (!committed) {
    try {
      await c.query("rollback");
    } catch {
      broken = true;
    }
  }
  c.release(broken);
}
