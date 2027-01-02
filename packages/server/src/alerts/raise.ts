// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The one entry point for integrity alerts (REQ-CRYPT-130). Serving paths call `raiseAlert`: it hands the alert to the queue of its pool and returns at
// once, never throwing and never waiting for the write (item 8). Owner-run paths that are not request paths (start-up, the command line, a restore) call
// `writeAlertNow`, which waits. Nothing in `src/` writes the table any other way: both go through `witan_alert_raise` (item 3).
import type { Pool } from "pg";
import type { Clock } from "../clock.js";
import type { PersonHandle } from "../directory/types.js";
import { AlertQueue, type AlertRow } from "./queue.js";

/** The failures of one item version (REQ-CRYPT-002, REQ-AUTHZ-043): the AEAD failures, a missing data or person key, an unknown layout, a row that does
 * not match, a body that does not parse. */
export const ITEM_FAILURES = [
  "unknown_format",
  "unknown_algorithm",
  "truncated",
  "key_id_mismatch",
  "auth_failed",
  "missing_data_key",
  "missing_person_key",
  "unknown_layout",
  "row_mismatch",
  "bad_body",
] as const;
export type ItemFailure = (typeof ITEM_FAILURES)[number];

/**
 * The closed list of alert kinds (REQ-CRYPT-130 item 1), named as the admin page's text families are: a person record that fails to open (below its
 * floor, missing, under another name, or not authentic), a group name that fails to open, a scope name that fails to open (no subject), an item version's failure (`item_` and the failure), a status
 * and scope combination that is not allowed (item 9), a break of the audit chain at a `seq`, a passkey counter that went back, the org key lost from the
 * keyring, directory columns still in plaintext after the upgrade (REQ-CRYPT-129), and a read audit
 * record or its period key that does not open (no subject: it never says whose record), and the file copy of the erasure log that is missing entries for over an
 * hour, that knows a delete the keyring does not, or that was damaged or another brain's and is replaced (REQ-CRYPT-132 item 3).
 */
export const ALERT_KINDS = [
  "person_record",
  "group_name",
  "scope_name",
  ...ITEM_FAILURES.map((f) => `item_${f}` as const),
  "status_scope",
  "audit_chain",
  "passkey_counter",
  "keyring",
  "directory_plaintext",
  "read_audit",
  "erasure_log_behind",
  "erasure_log_ahead",
  "erasure_log_replaced",
] as const;
export type AlertKind = "person_record" | "group_name" | "scope_name" | `item_${ItemFailure}` | "status_scope" | "audit_chain" | "passkey_counter" | "keyring" | "directory_plaintext" | "read_audit" | "erasure_log_behind" | "erasure_log_ahead" | "erasure_log_replaced";

/**
 * What an alert is about. Only `person` (the account whose record failed, never a reader), `group`, `signing_key` and `audit_seq` are shown on the admin
 * page; an item version is `item`, with its data key ID or version ID kept for the local command only (`operatorRef`).
 */
export type AlertSubjectRef =
  | { type: "person"; handle: PersonHandle | null }
  | { type: "group"; id: string | null }
  | { type: "signing_key"; keyId: string }
  | { type: "audit_seq"; seq: number }
  | { type: "item"; operatorRef: string | null }
  | { type: "none" };

export interface AlertInput {
  kind: AlertKind;
  subject: AlertSubjectRef;
}

export interface AlertDeps {
  pool: Pick<Pool, "query">;
  clock: Clock;
}

function rowOf(a: AlertInput): AlertRow {
  const s = a.subject;
  switch (s.type) {
    case "person":
      return { kind: a.kind, subjectType: "person", subject: s.handle, operatorRef: null };
    case "group":
      return { kind: a.kind, subjectType: "group", subject: s.id, operatorRef: null };
    case "signing_key":
      return { kind: a.kind, subjectType: "signing_key", subject: s.keyId, operatorRef: null };
    case "audit_seq":
      return { kind: a.kind, subjectType: "audit_seq", subject: String(s.seq), operatorRef: null };
    case "item":
      return { kind: a.kind, subjectType: "item", subject: null, operatorRef: s.operatorRef };
    case "none":
      return { kind: a.kind, subjectType: "none", subject: null, operatorRef: null };
  }
}

const queues = new WeakMap<object, AlertQueue>();
/** Every queue of this process, held weakly, so a test can wait for all of them without knowing which pool a server used. */
const every = new Set<WeakRef<AlertQueue>>();
function queueOf(d: AlertDeps): AlertQueue {
  let q = queues.get(d.pool);
  if (!q) {
    q = new AlertQueue(d.pool, d.clock);
    queues.set(d.pool, q);
    every.add(new WeakRef(q));
  }
  return q;
}

/**
 * Raises an alert from a serving path: returns at once and never throws. `onFirst` runs after the write is tried, once for the first occurrence of this
 * kind and subject in the queue's period, whatever the write did: the key lifecycle log entry of a failed unwrap (REQ-CRYPT-044), which a row the serving
 * role wrote beforehand must not suppress.
 */
export function raiseAlert(d: AlertDeps, a: AlertInput, onFirst?: () => unknown): void {
  try {
    queueOf(d).raise(rowOf(a), onFirst);
  } catch {
    // Never changes the caller's answer (REQ-CRYPT-130 item 8).
  }
}

/** Writes an alert and waits, for an owner-run path that is not a request path. Returns whether the row is new. Throws on a failed write. */
export async function writeAlertNow(db: Pick<Pool, "query">, a: AlertInput, at: Date): Promise<boolean> {
  const r = rowOf(a);
  const { rows } = await db.query<{ inserted: boolean }>("select witan_alert_raise($1, $2, $3, $4, 1, $5) as inserted", [r.kind, r.subjectType, r.subject, r.operatorRef, at]);
  return rows[0]?.inserted === true;
}

/** Writes what the pool's queue has counted and waits for its writes: at shutdown, and in tests that read the table. */
export async function settleAlerts(pool: object): Promise<void> {
  await queues.get(pool)?.settle();
}

/** Writes what every queue of this process has counted and waits for their writes (tests that read the table after a request). */
export async function settleAllAlerts(): Promise<void> {
  for (const ref of [...every]) {
    const q = ref.deref();
    if (q) await q.settle();
    else every.delete(ref);
  }
}

/** Stops the pool's queue at shutdown, after writing what it counted. */
export async function closeAlerts(pool: object): Promise<void> {
  const q = queues.get(pool);
  queues.delete(pool);
  await q?.close();
}

/** The maintenance step of REQ-CRYPT-130 item 4: removes alerts whose last occurrence is more than 90 days old. Returns how many. */
export async function expireAlerts(db: Pick<Pool, "query">): Promise<number> {
  const { rows } = await db.query<{ n: number }>("select witan_alert_expire() as n");
  return rows[0]?.n ?? 0;
}
