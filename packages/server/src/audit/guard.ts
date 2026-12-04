// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import type { PoolClient } from "pg";
import { AuditOrderViolation } from "./errors.js";

const restore = new WeakMap<PoolClient, () => void>();
const ENDS_TRANSACTION = /^\s*(commit|rollback)\s*;?\s*$/i;

/**
 * Marks a transaction client after `append` ran: any later statement other than `COMMIT` or `ROLLBACK` is refused with `AuditOrderViolation`
 * (REQ-AUD-020, the lock order of 2b ends with the audit chain). The refusal is a rejected promise and no SQL reaches the database.
 */
export function guardAfterAppend(client: PoolClient): void {
  if (restore.has(client)) return;
  const own = Object.prototype.hasOwnProperty.call(client, "query");
  const original = client.query;
  const guarded = function (this: PoolClient, ...args: unknown[]): unknown {
    const first = args[0];
    const text = typeof first === "string" ? first : (first as { text?: unknown } | null)?.text;
    if (typeof text !== "string" || !ENDS_TRANSACTION.test(text)) return Promise.reject(new AuditOrderViolation());
    return (original as (...a: unknown[]) => unknown).apply(this, args);
  };
  client.query = guarded as unknown as PoolClient["query"];
  restore.set(client, () => {
    if (own) client.query = original;
    else Reflect.deleteProperty(client, "query");
  });
}

/** Lifts the guard. `withAuditedTx` calls it before it releases the client, so a client back in the pool is never left guarded. */
export function unguard(client: PoolClient): void {
  restore.get(client)?.();
  restore.delete(client);
}
