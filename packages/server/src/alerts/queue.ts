// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The in-memory side of the integrity alert store (REQ-CRYPT-130 item 8): the first occurrence of an alert in a period is written at once, on the pool and
// outside any request transaction, and never awaited by the caller; later occurrences in the same period are only counted here, and written at the end of
// the period, at shutdown, or when the table of this period is full. A crash between the response and the write can lose one alert (item 9, accepted).
import type { Pool } from "pg";
import type { Clock } from "../clock.js";

/** The queue's cap on one write's count, and the database function's (`witan_alert_raise`). */
export const ALERT_COUNT_MAX = 1_000_000;
/** The deduplication period (REQ-CRYPT-130 item 8): one hour, as the alerts were counted before. */
export const ALERT_PERIOD_MS = 3_600_000;
/** The most alerts one period keeps in memory; past it the counted ones are written and the table starts again. */
const MAX_ENTRIES = 10_000;

export type StoredSubjectType = "person" | "group" | "signing_key" | "audit_seq" | "item" | "none";

/** One alert as `witan_alert_raise` takes it. */
export interface AlertRow {
  kind: string;
  subjectType: StoredSubjectType;
  subject: string | null;
  operatorRef: string | null;
}

/**
 * A named point between an alert's queueing and its write, for the test build's fault seam only (plan Task 23): it shows that no answer waits for the
 * write (REQ-CRYPT-130 item 8). Only the test entry point sets it; the release build never does.
 */
let beforeWrite: (() => Promise<void> | void) | undefined;
export function setAlertWriteStep(step: (() => Promise<void> | void) | undefined): void {
  beforeWrite = step;
}

interface Entry {
  row: AlertRow;
  pending: number;
}

export class AlertQueue {
  private period = -1;
  private readonly entries = new Map<string, Entry>();
  private readonly inflight = new Set<Promise<unknown>>();
  private readonly timer: NodeJS.Timeout;

  constructor(
    private readonly pool: Pick<Pool, "query">,
    private readonly clock: Clock,
  ) {
    this.timer = setInterval(() => this.flush(), ALERT_PERIOD_MS);
    this.timer.unref();
  }

  /**
   * Counts one occurrence. The first of its period starts its write now, and `onFirst` runs once that write has been tried, whether it made a new row,
   * found one, or failed (REQ-CRYPT-044: a row written beforehand, by the serving role or an earlier period, must not suppress it). Never throws.
   */
  raise(row: AlertRow, onFirst?: () => unknown): void {
    try {
      const now = this.clock.now();
      const period = Math.floor(now.getTime() / ALERT_PERIOD_MS);
      if (period !== this.period || this.entries.size >= MAX_ENTRIES) {
        this.flush();
        this.period = period;
      }
      const key = JSON.stringify([row.kind, row.subjectType, row.subject, row.operatorRef]);
      const entry = this.entries.get(key);
      if (entry) {
        entry.pending = Math.min(entry.pending + 1, ALERT_COUNT_MAX);
        return;
      }
      this.entries.set(key, { row, pending: 0 });
      this.write(row, 1, now, onFirst);
    } catch {
      // Deliberately silent: raising an alert never changes the caller's answer (REQ-CRYPT-130 item 8).
    }
  }

  /** Writes every counted occurrence and forgets the period's table. */
  flush(): void {
    const now = this.clock.now();
    for (const e of this.entries.values()) if (e.pending > 0) this.write(e.row, e.pending, now);
    this.entries.clear();
  }

  /** Writes what is counted, forgets the period's table and waits for every write started so far (shutdown, and tests). */
  async settle(): Promise<void> {
    this.flush();
    while (this.inflight.size > 0) await Promise.allSettled([...this.inflight]);
  }

  async close(): Promise<void> {
    clearInterval(this.timer);
    await this.settle();
  }

  private write(row: AlertRow, count: number, at: Date, onFirst?: () => unknown): void {
    const query = () => this.pool.query("select witan_alert_raise($1, $2, $3, $4, $5, $6)", [row.kind, row.subjectType, row.subject, row.operatorRef, count, at]);
    const step = beforeWrite;
    const p: Promise<unknown> = (step ? Promise.resolve().then(step).then(query) : query())
      .catch(() => undefined)
      .then(async () => {
        if (onFirst) await onFirst();
      })
      .catch(() => undefined)
      .finally(() => this.inflight.delete(p));
    this.inflight.add(p);
  }
}
