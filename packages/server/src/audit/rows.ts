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
  return macEquals(computeMac(macKey, recordMacInput(rowToRecord(r), prevMac)), r.mac);
}
