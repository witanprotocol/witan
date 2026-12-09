// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { lp } from "../crypto/encoding.js";

export type ActorKind = "person" | "local_operator" | "provider_staff" | "system";
export type RefType = "person" | "version" | "scope" | "group" | "agent" | "signing_key" | "factor";

export interface AuditRef {
  type: RefType;
  id: string;
  /** Empty where the action's row gives no role. */
  role: string;
}

/** One record of the audit log, in the shape the MAC covers (REQ-AUD-010). Absent optional fields are empty strings, a missing detail is `null`. */
export interface AuditRecord {
  org_id: string;
  seq: number;
  epoch: number;
  /** The exact text the MAC covers: `YYYY-MM-DDTHH:MM:SS.sssZ`. */
  time: string;
  action_id: string;
  actor_kind: ActorKind;
  actor: string;
  agent: string;
  action: string;
  refs: AuditRef[];
  attrs: Record<string, string>;
  counts: Record<string, number>;
  trace_id: string;
  /** The sealed detail as stored, or `null`; `null` and an empty buffer enter the MAC the same way (Cass N8). */
  detail: Buffer | null;
}

export const RECORD_FORMAT_VERSION = 1;
export const RECORD_LABEL = "witan/v1/audit-record";

/** UTC with exactly three fractional digits (REQ-AUD-010). */
export function formatTime(d: Date): string {
  if (!Number.isFinite(d.getTime())) throw new RangeError("audit time is not a valid date");
  return d.toISOString();
}

/** Comparison of two keys by their UTF-8 bytes (REQ-AUD-030 items 13 and 14). */
function byBytes(a: string, b: string): number {
  return Buffer.compare(Buffer.from(a, "utf8"), Buffer.from(b, "utf8"));
}

/**
 * The MAC input of REQ-AUD-030: `lp` of each of the 17 items in order. Items 12 to 14 are each one value (`lp` of the whole concatenation).
 * `prevMac` is the stored MAC of the record with the previous `seq`, or the genesis value for `seq` 1.
 */
export function recordMacInput(r: AuditRecord, prevMac: Uint8Array): Buffer {
  if (prevMac.length !== 32) throw new RangeError("previous MAC must be 32 bytes");
  const refs = Buffer.concat(r.refs.map((x) => Buffer.concat([lp(x.type), lp(x.id), lp(x.role)])));
  const attrs = Buffer.concat(
    Object.keys(r.attrs)
      .sort(byBytes)
      .map((k) => Buffer.concat([lp(k), lp(r.attrs[k] as string)])),
  );
  const counts = Buffer.concat(
    Object.keys(r.counts)
      .sort(byBytes)
      .map((k) => Buffer.concat([lp(k), lp(r.counts[k] as number)])),
  );
  return Buffer.concat([
    lp(RECORD_LABEL),
    lp(RECORD_FORMAT_VERSION),
    lp(r.org_id),
    lp(r.seq),
    lp(r.epoch),
    lp(r.time),
    lp(r.action_id),
    lp(r.actor_kind),
    lp(r.actor),
    lp(r.agent),
    lp(r.action),
    lp(refs),
    lp(attrs),
    lp(counts),
    lp(r.trace_id),
    lp(r.detail ?? Buffer.alloc(0)),
    lp(prevMac),
  ]);
}
