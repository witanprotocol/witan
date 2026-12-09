// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The content-free record of a failed unwrap or AEAD check on a permitted version (REQ-AUTHZ-043, REQ-CRYPT-044, 058), through the one alert entry point
// (REQ-CRYPT-130).
import type { Pool } from "pg";
import { ITEM_FAILURES, raiseAlert, writeAlertNow, type AlertKind, type AlertSubjectRef, type ItemFailure } from "../alerts/raise.js";
import type { Clock } from "../clock.js";
import type { PersonHandle } from "../directory/types.js";
import type { KeyringStore } from "../keyring/store.js";
import type { IntegrityReason } from "./sealing.js";

/** The constant key IDs of the failures that are not about one data key: a person record, and plaintext directory columns found at an upgrade. */
const PERSON_RECORD = "person-record";
const DIRECTORY_PLAINTEXT = "directory-plaintext";

/** What an alert of this key ID is about. A person record names its account when the caller knows it (the account, never a reader: item 2). */
function subjectOf(keyId: string | undefined, person: PersonHandle | undefined): AlertSubjectRef {
  if (keyId === undefined) return { type: "group", id: null };
  if (keyId === PERSON_RECORD) return { type: "person", handle: person ?? null };
  if (keyId === DIRECTORY_PLAINTEXT) return { type: "none" };
  return { type: "item", operatorRef: keyId === "" ? null : keyId };
}

/** The alert kind of a failure about this subject (the closed list of `alerts/raise.ts`). */
function kindOf(reason: IntegrityReason, subject: AlertSubjectRef): AlertKind {
  if (subject.type === "person") return "person_record";
  if (subject.type === "group") return "group_name";
  if (subject.type === "none") return "directory_plaintext";
  if (reason === "bad_state") return "status_scope";
  return (ITEM_FAILURES as readonly string[]).includes(reason) ? `item_${reason as ItemFailure}` : "item_auth_failed";
}

/**
 * One alert per failure kind and subject, raised through `raiseAlert` (REQ-CRYPT-130 item 8: never awaited, written outside the request's transaction,
 * so it survives a rollback and cannot delay the answer), and one `unwrap_failed` entry in the key lifecycle log for the first occurrence in the queue's
 * period, whether or not the alert row already existed (REQ-CRYPT-044; an owner path with `wait` logs every occurrence). Neither the
 * alert's data key ID nor the key log entry holds the reader's handle or agent, and the key log entry never holds a person handle: the key lifecycle log
 * is not purged, and would otherwise become a partial record of who read what. It never throws: a failure to record must not turn a `not_found` into
 * another answer. `wait` is for an owner-run path that is not a request path (an upgrade, a restore): it writes at once and resolves after the write,
 * so the alert is not lost when that path closes its pool.
 */
export function makeIntegrityReporter(d: { pool: Pick<Pool, "query">; ring: KeyringStore; clock: Clock; wait?: boolean }): (reason: IntegrityReason, keyId?: string, about?: object) => Promise<void> {
  return (reason, keyId, about) => {
    // Only the account store says whose record failed (`{ person }`); the sealing path passes its row here, which names no subject.
    const person = about && "person" in about && typeof about.person === "string" ? (about.person as PersonHandle) : undefined;
    const at = d.clock.now();
    // A group name (no key ID) has no key log entry, as before.
    const keyLog = keyId === undefined ? undefined : () => d.ring.log({ event: "unwrap_failed", at, keyId, reason, trigger: "read" }).catch(() => undefined);
    const subject = subjectOf(keyId, person);
    const alert = { kind: kindOf(reason, subject), subject };
    if (d.wait) return writeAlertNow(d.pool, alert, at).catch(() => undefined).then(async () => void (keyLog ? await keyLog() : undefined)).catch(() => undefined);
    raiseAlert({ pool: d.pool, clock: d.clock }, alert, keyLog);
    return Promise.resolve();
  };
}
