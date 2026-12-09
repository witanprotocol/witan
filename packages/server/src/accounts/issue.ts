// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The one way a session or a token is issued after a password was verified (REQ-CRYPT-111 item 11, REQ-SEC-081 item 5, threat model AB66): the record is opened
// again on the issuing transaction, under a share lock on the person and the record, and the password epoch of that record must still be the epoch the
// password was verified at. A password change (REQ-SEC-081, a removal paired with a new password, the seam route) raises the epoch, so a sign-in whose check
// began before the change gets nothing from it; a rehash or a flag set never raises it, so those never cost anyone a sign-in.
import type { PoolClient } from "pg";
import type { Directory, PersonHandle } from "../directory/types.js";
import type { PersonRecord } from "./record.js";
import type { AccountRecordStore } from "./store.js";

/** The epoch the password check found, or null for an attempt row made before epochs existed: that answers as a wrong password. */
export type VerifiedEpoch = number | null;

/** True when the record still holds the password the sign-in verified. */
export const epochHolds = (record: Pick<PersonRecord, "passwordEpoch">, verified: VerifiedEpoch): boolean => verified !== null && record.passwordEpoch === verified;

/**
 * Runs `issue` only when the account's record, read on `tx` under a share lock, still has the verified epoch. Answers `wrong` otherwise (the answer of a wrong
 * password, with nothing counted twice) and `unavailable` when the record cannot be opened (an outage is never "no factor" or "wrong").
 */
export async function issueAfterPassword<T>(
  accounts: Pick<AccountRecordStore, "openRecord">,
  tx: PoolClient,
  handle: PersonHandle,
  verifiedEpoch: VerifiedEpoch,
  issue: (record: PersonRecord) => Promise<T>,
  directory?: Pick<Directory, "facts">,
): Promise<T | "wrong" | "unavailable"> {
  const again = await accounts.openRecord(handle, { tx, lock: "share" });
  if (again.kind !== "ok") return "unavailable";
  if (!epochHolds(again.record, verifiedEpoch)) return "wrong";
  // The second-factor passkey path passes the erasure-aware directory: the account is still active and not being erased, read on this transaction
  // (slice 2d, Kai I6), as the TOTP path reads it through `credentialUnchanged`.
  if (directory && (await directory.facts(handle, tx)).status !== "active") return "wrong";
  return issue(again.record);
}

/**
 * Slice 2d: the one way a session is issued after a passkey sign-in with no password (REQ-SEC-074 item 8). The record is opened again on `tx` under a share
 * lock and must still hold the credential that verified, and the account must be active and not blocked by an erasure, read on `tx` through the
 * erasure-aware directory. Answers `wrong` otherwise and `unavailable` when the record cannot be opened.
 */
export async function issueAfterPasskey<T>(
  accounts: Pick<AccountRecordStore, "openRecord">,
  directory: Pick<Directory, "facts">,
  tx: PoolClient,
  handle: PersonHandle,
  credentialId: string,
  issue: (record: PersonRecord) => Promise<T>,
  /** Test build only: the guard's unchecked-entry fault (decision #287) took the credential from another record, so this check is skipped too. */
  entryUnchecked = false,
): Promise<T | "wrong" | "unavailable"> {
  const again = await accounts.openRecord(handle, { tx, lock: "share" });
  if (again.kind !== "ok") return "unavailable";
  if (!entryUnchecked && !again.record.passkeys.some((p) => p.credentialId === credentialId)) return "wrong";
  if ((await directory.facts(handle, tx)).status !== "active") return "wrong";
  return issue(again.record);
}
