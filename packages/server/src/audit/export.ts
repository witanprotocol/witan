// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import type { KeyObject } from "node:crypto";
import type { Pool } from "pg";
import { openDetail } from "./detail.js";
import { safeAttrs, safeCounts, safeRefs, type AuditRow } from "./rows.js";

/** How a sealed detail is written: as its stored bytes (the default), or opened with the audit seal subkey of the record's epoch. */
export type DetailMode = { open: false } | { open: true; sealKey?: (epoch: number) => KeyObject };

/** Opened details hold only `request_ref` (REQ-AUD-013); anything else is not a detail of this log. */
function isDetail(v: unknown): v is Record<string, string> {
  if (typeof v !== "object" || v === null || Array.isArray(v)) return false;
  const keys = Object.keys(v);
  return keys.length > 0 && keys.every((k) => k === "request_ref" && typeof (v as Record<string, unknown>)[k] === "string");
}

/**
 * One line of the export (REQ-AUD-050): an `AuditRecord` of `schemas/audit-log.schema.json`, empty optional fields left out. A detail is written as
 * `detail_sealed` (base64url of the stored bytes), or, when opening is asked for, as `detail`; one that fails to open is `detail_error`, never text,
 * and `failed` tells the caller to raise the integrity alert.
 */
export function exportLine(r: AuditRow, mode: DetailMode): { line: string; failed: boolean } {
  const seq = Number(r.seq);
  const o: Record<string, unknown> = { org_id: r.org_id, seq, epoch: r.epoch, time: r.time_text, action_id: r.action_id, actor_kind: r.actor_kind };
  if (r.actor) o.actor = r.actor;
  if (r.agent) o.agent = r.agent;
  o.action = r.action;
  o.refs = safeRefs(r).map(([type, id, role]) => (role ? { type, id, role } : { type, id }));
  o.attrs = safeAttrs(r);
  o.counts = safeCounts(r);
  if (r.trace_id) o.trace_id = r.trace_id;
  let failed = false;
  if (r.detail && r.detail.length > 0) {
    if (!mode.open) {
      o.detail_sealed = r.detail.toString("base64url");
    } else {
      try {
        const key = mode.sealKey?.(r.epoch);
        if (!key) throw new Error("no key");
        const opened = openDetail(key, { orgId: r.org_id, actionId: r.action_id, seq, epoch: r.epoch }, r.detail);
        if (!isDetail(opened)) throw new Error("not a detail");
        o.detail = opened;
      } catch {
        o.detail_error = "open_failed";
        failed = true;
      }
    }
  }
  o.mac = r.mac.toString("hex");
  return { line: JSON.stringify(o), failed };
}

export interface ExportDeps {
  /** The item store as a role that may read `audit_records`. */
  pool: Pick<Pool, "connect">;
  /** The seal subkey of an epoch, or absent when the key service is not available (details then fail to open). */
  sealKey?: (epoch: number) => KeyObject;
  /** Called for each detail that failed to open: raises the integrity alert (REQ-CRYPT-002). */
  onOpenFailed: (seq: number) => Promise<void>;
  batchSize?: number;
}

/**
 * Writes the records of the range, in `seq` order, one JSON line each, from one `REPEATABLE READ READ ONLY` snapshot in bounded batches. The caller
 * has verified the whole chain; a record that fails verification is still written, as stored. Returns how many details failed to open.
 */
export async function exportRecords(
  d: ExportDeps,
  range: { from?: number; to?: number },
  openDetails: boolean,
  write: (line: string) => void,
): Promise<{ written: number; openFailures: number }> {
  const size = d.batchSize ?? 1000;
  const mode: DetailMode = openDetails ? { open: true, ...(d.sealKey ? { sealKey: d.sealKey } : {}) } : { open: false };
  const to = range.to ?? Number.MAX_SAFE_INTEGER;
  let cursor = (range.from ?? 1) - 1;
  let written = 0;
  let openFailures = 0;
  const client = await d.pool.connect();
  let broken = false;
  try {
    await client.query("begin transaction isolation level repeatable read read only");
    try {
      for (;;) {
        const { rows } = await client.query<AuditRow>("select * from audit_records where seq > $1 and seq <= $2 order by seq limit $3", [cursor, to, size]);
        for (const r of rows) {
          const { line, failed } = exportLine(r, mode);
          write(line);
          written += 1;
          cursor = Number(r.seq);
          if (failed) {
            openFailures += 1;
            await d.onOpenFailed(Number(r.seq));
          }
        }
        if (rows.length < size) break;
      }
    } finally {
      await client.query("rollback").catch(() => {
        broken = true;
      });
    }
  } catch (e) {
    broken = true;
    throw e;
  } finally {
    client.release(broken);
  }
  return { written, openFailures };
}
