// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Traces the row locks one connection takes in a transaction, to check them against the lock order (`src/db/lock-order.ts`).
import type { Pool, PoolClient } from "pg";
import { CREDENTIAL_LOCK_CLASS } from "../../src/accounts/store.js";
import { lockRank } from "../../src/db/lock-order.js";

/**
 * The table whose existing rows a statement locks, if any: `for update` and `for share`, `update` and `delete`, and an insert that says `on conflict` (it
 * can wait for another transaction's insert of the same key). Plain reads take no row lock, and a plain insert makes a new row nobody can be waiting on.
 * A credential lock (an advisory lock of `CREDENTIAL_LOCK_CLASS`) is `credential_locks`.
 */
export function lockedTable(sql: string): string | null {
  const s = sql.replace(/\s+/g, " ").trim().toLowerCase();
  // A row lock covers the outer query's tables, never a subquery's; `for update of x` names the alias it locks.
  if (/ for (?:update|share)\b/.test(s)) {
    let outer = s;
    for (let prev = ""; prev !== outer; ) [prev, outer] = [outer, outer.replace(/\((?:select|with) [^()]*\)/g, "()")];
    const alias = / for (?:update|share) of (\w+)/.exec(outer)?.[1];
    const aliased = alias ? new RegExp(`\\b(?:from|join) (?:public\\.)?(\\w+)(?: as)? ${alias}\\b`).exec(outer) : null;
    const t = aliased?.[1] ?? (alias && /\bfrom (?:public\.)?(\w+)/.exec(outer)?.[1] === alias ? alias : null) ?? /\bfrom (?:public\.)?(\w+)/.exec(outer)?.[1];
    if (t && !/^(?:update|delete|insert)/.test(s)) return t;
  }
  // The credential locks (lock order rule 8), named by their class.
  if (s.startsWith(`select pg_advisory_xact_lock(${CREDENTIAL_LOCK_CLASS}, `)) return "credential_locks";
  const m =
    /^update (?:only )?(?:public\.)?(\w+) /.exec(s) ??
    (/ on conflict /.test(s) ? /^insert into (?:public\.)?(\w+)/.exec(s) : null) ??
    /^delete from (?:public\.)?(\w+)/.exec(s) ??
    (/ for (?:update|share)\b/.test(s) ? /\bfrom (?:public\.)?(\w+)/.exec(s) : null);
  return m?.[1] ?? null;
}

export interface Trace {
  /** One list of statements per transaction (per connection taken from the pool), in the order they ran. */
  transactions: string[][];
}

/**
 * A pool whose connections record every statement. Everything else behaves as the pool it wraps. The statement function of each client it hands out is
 * wrapped once, in place, so that anything that wraps it later (the audit interface's guard, which watches for COMMIT) sees every statement and the
 * wrappers do not call back into each other.
 */
export function traced(pool: Pool): { pool: Pool; trace: Trace } {
  const trace: Trace = { transactions: [] };
  // A pooled client's `query` is patched once, but it logs only between a traced `connect` and its `release`: the same client, later taken from the pool without the
  // tracer (the store and the sessions use the pool directly), must not add its statements to a traced transaction's log.
  const holders = new WeakMap<object, { log: string[] | null }>();
  const wrapped = new Proxy(pool, {
    get(target, prop) {
      // Everything but `connect` runs on the pool itself: `pool.query` takes a client with the callback form of `connect`, which the traced one does not
      // offer, and a single statement outside a transaction is not part of any traced transaction.
      if (prop !== "connect") {
        const v = Reflect.get(target, prop, target) as unknown;
        return typeof v === "function" ? (v as (...a: unknown[]) => unknown).bind(target) : v;
      }
      return async (): Promise<PoolClient> => {
        const client = await target.connect();
        const log: string[] = [];
        trace.transactions.push(log);
        let holder = holders.get(client);
        if (holder) holder.log = log;
        else {
          const h: { log: string[] | null } = { log };
          holder = h;
          holders.set(client, h);
          const original = client.query.bind(client) as (...a: unknown[]) => unknown;
          (client as unknown as { query: (...a: unknown[]) => unknown }).query = (text: unknown, ...rest: unknown[]) => {
            h.log?.push(typeof text === "string" ? text : ((text as { text?: string }).text ?? ""));
            return original(text, ...rest);
          };
        }
        // pg-pool installs a new `release` on every checkout, so it is wrapped on every traced checkout, not only the first.
        const leased = holder;
        const release = client.release.bind(client);
        client.release = (err?: Error | boolean) => {
          leased.log = null;
          return release(err);
        };
        return client;
      };
    },
  });
  return { pool: wrapped, trace };
}

/** The tables of the order that a transaction locked, each once, in the order it first locked them. */
export function firstLocks(statements: readonly string[]): string[] {
  const seen: string[] = [];
  for (const sql of statements) {
    const t = lockedTable(sql);
    if (t && lockRank(t) >= 0 && !seen.includes(t)) seen.push(t);
  }
  return seen;
}

/** The tables out of order in `locks`: each one whose rank is lower than a table locked before it. */
export function outOfOrder(locks: readonly string[]): string[] {
  const bad: string[] = [];
  let top = -1;
  for (const t of locks) {
    const r = lockRank(t);
    if (r < top) bad.push(t);
    top = Math.max(top, r);
  }
  return bad;
}
