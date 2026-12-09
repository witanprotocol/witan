// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import type { Pool, PoolClient } from "pg";
import type { ActionId } from "./action-id.js";
import type { AppendedHead, Audit } from "./append.js";
import { AuditUnavailable } from "./errors.js";
import { unguard } from "./guard.js";
import type { AuditEntry } from "./vocabulary.js";

/** The audit calls `work` may make: bound to this transaction's client and to the floor read before its snapshot. */
export interface TxAudit {
  /** The transaction's client: `markInProgress` must use this one. */
  readonly client: PoolClient;
  /** The last statement of the action's effect: no statement other than `COMMIT` or `ROLLBACK` may follow it on the client. */
  append(entries: AuditEntry | readonly AuditEntry[]): Promise<AppendedHead>;
  newActionId(): ActionId;
}

export interface AuditedTxOptions {
  /** Starts the transaction. A caller that must keep its own settings (row-level security settings of an authorisation context) passes it. Default: REPEATABLE READ. */
  begin?: (client: PoolClient) => Promise<void>;
  /** The most times `work` runs on a retryable collision. Default 3. */
  maxAttempts?: number;
}

const retryable = (e: unknown): boolean => {
  const err = e as { code?: string; constraint?: string };
  return err?.code === "40001" || (err?.code === "23505" && err.constraint === "audit_records_pkey");
};

/**
 * One transaction at `REPEATABLE READ` for an action's effect and its audit records (REQ-AUD-020, REQ-AUD-022). The chain floor is read before the
 * snapshot, the floor is raised after the commit, and on SQLSTATE `23505` on `audit_records_pkey` or `40001` the whole `work` runs again from its
 * access checks, at most 3 times, then `AuditUnavailable`. `work` is therefore re-runnable by contract.
 */
export async function withAuditedTx<T>(
  audit: Pick<Audit, "beginFloor" | "append" | "afterCommit" | "newActionId">,
  pool: Pick<Pool, "connect">,
  work: (client: PoolClient, tx: TxAudit) => Promise<T>,
  opts: AuditedTxOptions = {},
): Promise<T> {
  const max = opts.maxAttempts ?? 3;
  for (let attempt = 1; ; attempt++) {
    const floorRead = await audit.beginFloor();
    // A pool that cannot give a client is the store being unavailable, not an error of the driver for the caller to guess at (Remy N3).
    const client = await pool.connect().catch((e: unknown) => {
      throw new AuditUnavailable("store", { cause: e });
    });
    const heads: AppendedHead[] = [];
    let broken = false;
    try {
      await (opts.begin ? opts.begin(client) : client.query("begin isolation level repeatable read").then(() => undefined));
      const tx: TxAudit = {
        client,
        append: async (entries) => {
          const head = await audit.append(client, floorRead, entries);
          heads.push(head);
          return head;
        },
        newActionId: audit.newActionId,
      };
      const result = await work(client, tx);
      await client.query("commit");
      const head = heads.at(-1);
      if (head) await audit.afterCommit(head);
      return result;
    } catch (err) {
      await client.query("rollback").catch(() => {
        broken = true;
      });
      if (retryable(err)) {
        if (attempt < max) continue;
        throw new AuditUnavailable("conflict");
      }
      throw err;
    } finally {
      unguard(client);
      client.release(broken ? true : undefined);
    }
  }
}
