// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The one way a session or a token is issued after a password was verified (REQ-CRYPT-111 item 11, REQ-SEC-081 item 5, threat model AB66): the record is opened
// again on the issuing transaction, under a share lock on the person and the record, and the password epoch of that record must still be the epoch the
// password was verified at. A password change (REQ-SEC-081, a removal paired with a new password, the seam route) raises the epoch, so a sign-in whose check
// began before the change gets nothing from it; a rehash or a flag set never raises it, so those never cost anyone a sign-in.
import type { PoolClient } from "pg";
import type { PersonHandle } from "../directory/types.js";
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
): Promise<T | "wrong" | "unavailable"> {
  const again = await accounts.openRecord(handle, { tx, lock: "share" });
  if (again.kind !== "ok") return "unavailable";
  if (!epochHolds(again.record, verifiedEpoch)) return "wrong";
  return issue(again.record);
}
