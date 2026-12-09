// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The list of built-in accounts, for the admin page of slice 3 (REQ-SEC-069, REQ-PRIN-028): every person row, admins first, each with its name from its
// opened record. A record that does not open is listed as unreadable with its handle (class M, so the admin can match the row to the alert and to audit
// records), its role flag and its steward scopes, and never with a name; the alert is raised by the open, once per record per period. Nothing here reads a
// name column (none exists) or a prefix index. The rows are `persons` left-joined to `users`, so an account whose `users` row a database writer deleted is
// still listed (as `unreadable` or by its record's name, with `status: "unknown"` and no admin flag).
import type { Pool } from "pg";
import type { PersonRecord } from "../accounts/record.js";
import type { AccountRecordStore } from "../accounts/store.js";
import type { PersonHandle } from "./types.js";

export type AccountListing =
  /** `record` is the opened record the name came from: the admin page reads its facts from it, never from a second open (REQ-ADM-010). */
  | { handle: PersonHandle; name: string; record: PersonRecord; admin: boolean; status: "active" | "disabled" | "unknown"; stewardOf: string[]; unreadable?: undefined }
  | { handle: PersonHandle; admin: boolean; status: "active" | "disabled" | "unknown"; stewardOf: string[]; unreadable: true };

export interface ListDeps {
  pool: Pick<Pool, "query">;
  accounts: Pick<AccountRecordStore, "openRecord">;
}

export class ListUnavailable extends Error {
  constructor() {
    super("the account list is unavailable");
  }
}

/** Every account, or with `only` the one account of that handle (the account's own screen). */
export async function listAccounts(deps: ListDeps, only?: PersonHandle): Promise<AccountListing[]> {
  const { rows } = await deps.pool.query<{ handle: string; is_admin: boolean | null; status: string | null; scopes: string[] | null }>(
    `select p.person_handle as handle, u.is_admin, u.status,
            (select array_agg(s.scope_id order by s.scope_id) from scope_stewards s where s.person_id = p.id) as scopes
       from persons p left join users u on u.person_id = p.id
      where $1::text is null or p.person_handle = $1
      order by coalesce(u.is_admin, false) desc, p.person_handle`,
    [only ?? null],
  );
  const out: AccountListing[] = [];
  for (const r of rows) {
    const handle = r.handle as PersonHandle;
    const common = { handle, admin: r.is_admin === true, status: r.status === "active" ? ("active" as const) : r.status === "disabled" ? ("disabled" as const) : ("unknown" as const), stewardOf: r.scopes ?? [] };
    const opened = await deps.accounts.openRecord(handle);
    // An outage is not an unreadable record: the page is unavailable, it does not call every account tampered.
    if (opened.kind === "unavailable") throw new ListUnavailable();
    out.push(opened.kind === "ok" ? { ...common, name: opened.record.name, record: opened.record } : { ...common, unreadable: true });
  }
  return out;
}
