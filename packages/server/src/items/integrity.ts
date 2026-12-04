// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The content-free record of a failed unwrap or AEAD check on a permitted version (REQ-AUTHZ-043, REQ-CRYPT-044, 058).
import type { Pool } from "pg";
import type { Clock } from "../clock.js";
import type { KeyringStore } from "../keyring/store.js";
import type { IntegrityReason } from "./sealing.js";
import { bumpIntegrityAlert } from "./store.js";

/**
 * One alert row per failure kind, key and hour with a count, and one `unwrap_failed` entry in the key lifecycle log for the first of them. Neither
 * holds the reader's handle or agent: the key lifecycle log is not purged, and would otherwise become a partial record of who read what.
 * It runs on the pool, outside the request's transaction, so the record survives the request ending in a rollback. It never throws: a failure
 * to record must not turn a `not_found` into another answer.
 */
export function makeIntegrityReporter(d: { pool: Pick<Pool, "query">; ring: KeyringStore; clock: Clock }): (reason: IntegrityReason, keyId: string) => Promise<void> {
  return async (reason, keyId) => {
    try {
      const at = d.clock.now();
      if (await bumpIntegrityAlert(d.pool, reason, keyId, at)) await d.ring.log({ event: "unwrap_failed", at, keyId, reason, trigger: "read" });
    } catch {
      // Deliberately silent: the caller already answers as for a hidden item.
    }
  };
}
