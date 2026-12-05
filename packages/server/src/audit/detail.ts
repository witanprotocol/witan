// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import type { KeyObject } from "node:crypto";
import { aad } from "../crypto/encoding.js";
import { open, seal } from "../crypto/aead.js";

/** What the AAD of a sealed detail binds (REQ-AUD-013): the org, the record (`action_id/seq`, unique for the life of the log), the field and the epoch. */
export interface DetailContext {
  orgId: string;
  actionId: string;
  seq: number;
  epoch: number;
}

const detailAad = (c: DetailContext): Buffer => aad("audit_detail", { org_id: c.orgId, record_id: `${c.actionId}/${c.seq}`, field: "detail", epoch: c.epoch });

/**
 * Seals the detail object under the audit seal subkey of the record's epoch. The plaintext is a UTF-8 JSON object, the key ID in the header is the
 * epoch, and a detail moved to another record fails to open because the AAD binds the record ID. No action of this build fills a detail.
 */
export function sealDetail(sealKey: KeyObject, c: DetailContext, detail: Readonly<Record<string, string>>): Buffer {
  return seal(sealKey, String(c.epoch), Buffer.from(JSON.stringify(detail), "utf8"), detailAad(c));
}

/** Throws a `CryptoError` for a detail that does not belong to this record, this epoch or this key. */
export function openDetail(sealKey: KeyObject, c: DetailContext, sealed: Uint8Array): Record<string, string> {
  const plain = open(sealKey, sealed, detailAad(c), String(c.epoch));
  return JSON.parse(plain.toString("utf8")) as Record<string, string>;
}
