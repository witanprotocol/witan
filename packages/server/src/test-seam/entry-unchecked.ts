// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Test build only: the lookup behind the fault `sign_in_entry_handle_unchecked` (slice 2d, decision #287). With the fault on, a passkey sign-in whose record
// does not hold the asserted credential verifies against the record that does hold it, and the user-handle check is skipped, so the account the credential's
// lookup entry names gets a session. It exists so that the TC-CRYPT-033 (b) passkey clause can be shown to fail on the record check (its negative control).
// The release entry point never builds it; docs/test-only-components.md declares it.
import type { Pool } from "pg";
import type { PasskeyEntry } from "../accounts/record.js";
import type { AccountRecordStore } from "../accounts/store.js";
import type { PersonHandle } from "../directory/types.js";

/** The entry of the first record, in handle order, that holds `credentialId`, or null. Opens every record: a test store is small. */
export function holderEntryLookup(d: { pool: Pool; store: Pick<AccountRecordStore, "openRecord"> }): (credentialId: string) => Promise<PasskeyEntry | null> {
  return async (credentialId) => {
    const handles = (await d.pool.query<{ person_handle: string }>("select person_handle from account_records order by person_handle")).rows;
    for (const { person_handle } of handles) {
      const r = await d.store.openRecord(person_handle as PersonHandle);
      const entry = r.kind === "ok" ? r.record.passkeys.find((p) => p.credentialId === credentialId) : undefined;
      if (entry) return entry;
    }
    return null;
  };
}
