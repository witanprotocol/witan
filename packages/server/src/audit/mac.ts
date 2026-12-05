// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { createHmac, timingSafeEqual, type KeyObject } from "node:crypto";
import { lp } from "../crypto/encoding.js";

/** The genesis value: the MAC "before" `seq` 1 (REQ-AUD-030 item 17). It needs no secret. */
export const GENESIS: Buffer = Buffer.alloc(32);

export const FLOOR_LABEL = "witan/v1/audit-floor";
export const START_MARKER_LABEL = "witan/v1/audit-start-pending";

type MacKey = KeyObject | Uint8Array;

/** HMAC-SHA-256 under the audit MAC subkey of the record's epoch (REQ-AUD-030). The audit key itself is never a MAC key (REQ-CRYPT-071). */
export function computeMac(macKey: MacKey, input: Uint8Array): Buffer {
  return createHmac("sha256", macKey).update(input).digest();
}

/** `lp("witan/v1/audit-floor") || lp(org ID) || lp(seq as decimal ASCII) || lp(mac as 32 raw bytes)` (REQ-AUD-032, REQ-CRYPT-121). */
export function floorTagInput(orgId: string, seq: number, mac: Uint8Array): Buffer {
  if (mac.length !== 32) throw new RangeError("floor MAC must be 32 bytes");
  if (!Number.isSafeInteger(seq) || seq < 1) throw new RangeError("floor seq must be at least 1");
  return Buffer.concat([lp(FLOOR_LABEL), lp(orgId), lp(seq), lp(mac)]);
}

export function floorTag(macKey: MacKey, orgId: string, seq: number, mac: Uint8Array): Buffer {
  return computeMac(macKey, floorTagInput(orgId, seq, mac));
}

/** `lp("witan/v1/audit-start-pending") || lp(org ID)` (REQ-AUD-025). */
export function startMarkerTagInput(orgId: string): Buffer {
  return Buffer.concat([lp(START_MARKER_LABEL), lp(orgId)]);
}

export function startMarkerTag(macKey: MacKey, orgId: string): Buffer {
  return computeMac(macKey, startMarkerTagInput(orgId));
}

/** Constant-time comparison; values of different lengths are unequal. */
export function macEquals(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && timingSafeEqual(a, b);
}
