// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors

/**
 * The key lifecycle log (REQ-CRYPT-044, 072). Key IDs, kinds, reasons and counts only: never key material, never an item content, never
 * the reader's person handle or agent on a failed unwrap during a read (the log is not purged and would become a record of who read what).
 * It is not written for every item data key wrap or read.
 */
export type KeyEvent =
  | "created"
  | "destroyed"
  | "unwrap"
  | "unwrap_failed"
  | "signing_key_created"
  | "signing_key_destroyed"
  | "signing_key_retired"
  | "signing_key_revoked"
  | "signing_hook_use"
  | "rebuild_start"
  | "rebuild_end";

export interface KeyLogEntry {
  event: KeyEvent;
  at: Date;
  keyId?: string | undefined;
  kekId?: string | undefined;
  orgId?: string | undefined;
  /** `startup`, `periodic`, `setup`, `pickup` or `read`. */
  trigger?: string | undefined;
  /** A fixed reason code such as `auth_failed` or `kcv_mismatch`, never a message built from data. */
  reason?: string | undefined;
  count?: number | undefined;
  detail?: Record<string, string | number | boolean> | undefined;
  /** The `action_id` of the audited action this change belongs to (REQ-AUD-021): an opaque ID, matched exactly against the audit record. */
  actionId?: string | undefined;
}

export interface KeyLogRow extends KeyLogEntry {
  id: number;
}

type Queryable = { query(text: string, values?: unknown[]): Promise<{ rows: unknown[] }> };

/** Insert-only: the app role has no select, update or delete on `key_log` (no RETURNING either). */
export async function writeKeyLog(db: Queryable, e: KeyLogEntry): Promise<void> {
  await db.query(
    "insert into key_log (at, event, key_id, kek_id, org_id, trigger, reason, count, detail, action_id) values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
    [e.at, e.event, e.keyId ?? null, e.kekId ?? null, e.orgId ?? null, e.trigger ?? null, e.reason ?? null, e.count ?? null, e.detail ? JSON.stringify(e.detail) : null, e.actionId ?? null],
  );
}
