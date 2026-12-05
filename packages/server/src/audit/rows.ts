// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import type { KeyObject } from "node:crypto";
import { computeMac, macEquals } from "./mac.js";
import { recordMacInput, type ActorKind, type AuditRecord, type RefType } from "./record.js";

/** A row of `audit_records` as `select *` returns it (`seq` is a bigint, so the driver gives text). */
export interface AuditRow {
  seq: string | number;
  org_id: string;
  epoch: number;
  time_text: string;
  action_id: string;
  actor_kind: ActorKind;
  actor: string;
  agent: string;
  action: string;
  refs: Array<[RefType, string, string]>;
  attrs: Record<string, string>;
  counts: Record<string, number>;
  trace_id: string;
  detail: Buffer | null;
  mac: Buffer;
}

const isObject = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);
const isText = (v: unknown): v is string => typeof v === "string";

/** `seq` as a number when it is a positive safe integer (the column is a `bigint`, so the driver gives text); otherwise `undefined`. */
export function safeSeq(v: unknown): number | undefined {
  const n = typeof v === "number" ? v : typeof v === "string" && /^[0-9]{1,16}$/.test(v) ? Number(v) : NaN;
  return Number.isSafeInteger(n) && n >= 1 ? n : undefined;
}

/**
 * The one shape check of a stored row (REQ-AUD-040 item 4): a row whose fields cannot be rebuilt into the record the MAC covers is a row that was not
 * written by the server, so verification reports it as a MAC failure at its `seq` instead of throwing. Verify, the export, the view, the start gate and
 * setup all read rows through this check or the safe accessors below, and none of them throws on a row somebody wrote by hand.
 */
export function rowShapeOk(r: AuditRow): boolean {
  if (safeSeq(r.seq) === undefined) return false;
  if (!Number.isInteger(r.epoch) || r.epoch < 1) return false;
  if (![r.org_id, r.time_text, r.action_id, r.actor_kind, r.actor, r.agent, r.action, r.trace_id].every(isText)) return false;
  if (!Array.isArray(r.refs) || !r.refs.every((x) => Array.isArray(x) && x.length === 3 && x.every(isText))) return false;
  if (!isObject(r.attrs) || !Object.values(r.attrs).every(isText)) return false;
  if (!isObject(r.counts) || !Object.values(r.counts).every((v) => typeof v === "number" && Number.isSafeInteger(v) && v >= 0)) return false;
  if (r.detail !== null && !Buffer.isBuffer(r.detail)) return false;
  return Buffer.isBuffer(r.mac) && r.mac.length === 32;
}

/** The references of a row as triples, leaving out anything that is not one: for readers that show a row and must not throw on a bad one. */
export function safeRefs(r: Pick<AuditRow, "refs">): Array<[RefType, string, string]> {
  return Array.isArray(r.refs) ? r.refs.filter((x): x is [RefType, string, string] => Array.isArray(x) && x.length === 3 && x.every(isText)) : [];
}
export const safeAttrs = (r: Pick<AuditRow, "attrs">): Record<string, string> => (isObject(r.attrs) ? (r.attrs as Record<string, string>) : {});
export const safeCounts = (r: Pick<AuditRow, "counts">): Record<string, number> => (isObject(r.counts) ? (r.counts as Record<string, number>) : {});

/** The record the MAC covers, rebuilt from the stored fields (REQ-AUD-010: any layout is allowed as long as these values can be rebuilt exactly). */
export function rowToRecord(r: AuditRow): AuditRecord {
  return {
    org_id: r.org_id,
    seq: Number(r.seq),
    epoch: r.epoch,
    time: r.time_text,
    action_id: r.action_id,
    actor_kind: r.actor_kind,
    actor: r.actor,
    agent: r.agent,
    action: r.action,
    refs: r.refs.map(([type, id, role]) => ({ type, id, role })),
    attrs: r.attrs,
    counts: r.counts,
    trace_id: r.trace_id,
    detail: r.detail,
  };
}

/** True when the stored MAC is the MAC of the row under `macKey` and the stored MAC of the previous record (constant time). */
export function rowMacValid(macKey: KeyObject, r: AuditRow, prevMac: Uint8Array): boolean {
  if (!rowShapeOk(r)) return false;
  try {
    return macEquals(computeMac(macKey, recordMacInput(rowToRecord(r), prevMac)), r.mac);
  } catch {
    return false;
  }
}
