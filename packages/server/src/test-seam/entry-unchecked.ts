// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Test build only: the fault `sign_in_entry_handle_unchecked` (slice 2d, decision #287). While it is on, a record read through this store also holds every
// credential whose lookup entry names its handle but that another record holds, and takes that record's WebAuthn user ID, so a passkey sign-in whose entry
// points at the wrong account passes the guard's checks against the record that holds the credential and the account the entry names gets a session. It
// exists so that the TC-CRYPT-034 (e) negative control can be shown to fail on the record check (#288). The release code has no branch for it: the test
// entry point hands this store to the routes through `createServer`'s `wrapAccounts` (Rex 3, Kai N4, Cass N-A5); docs/test-only-components.md declares it.
import type { Pool } from "pg";
import type { PersonRecord } from "../accounts/record.js";
import type { AccountRecordStore } from "../accounts/store.js";
import type { PersonHandle } from "../directory/types.js";

/**
 * Wraps `store` so that `openRecord` adds the credentials described above while `on()` is true. Every other call goes to `store` unchanged. `scan` opens
 * the other records (every record, in handle order: a test store is small), and is read on each call, so the seam can set it once its own connections
 * exist.
 */
export function uncheckedEntryRecords(store: AccountRecordStore, on: () => boolean, scan: () => { pool: Pool; store: Pick<AccountRecordStore, "openRecord"> } | undefined): AccountRecordStore {
  const foreign = async (handle: PersonHandle, record: PersonRecord): Promise<PersonRecord> => {
    const s = scan();
    if (!s) return record;
    const handles = (await s.pool.query<{ person_handle: string }>("select person_handle from account_records where person_handle <> $1 order by person_handle", [handle])).rows;
    for (const { person_handle } of handles) {
      const other = await s.store.openRecord(person_handle as PersonHandle);
      if (other.kind !== "ok") continue;
      for (const p of other.record.passkeys) {
        if (record.passkeys.some((q) => q.credentialId === p.credentialId)) continue;
        if ((await store.credentialHolder(p.credentialId)) === handle) return { ...record, passkeys: [...record.passkeys, p], webauthnUserId: other.record.webauthnUserId };
      }
    }
    return record;
  };
  return new Proxy(store, {
    get(target, prop) {
      if (prop !== "openRecord") return Reflect.get(target, prop, target) as unknown;
      return async (...args: Parameters<AccountRecordStore["openRecord"]>) => {
        const r = await target.openRecord(...args);
        if (!on() || r.kind !== "ok") return r;
        return { ...r, record: await foreign(args[0], r.record) };
      };
    },
  });
}
