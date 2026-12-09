// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The one order in which the server takes row locks in the item store (Kai PI2, Cass PI1 and I3). Every path that holds more than one of these locks takes
// them in this order, so two paths can never wait for each other. The lock-order tests (`test/lock-order.test.ts`) trace the statements of the paths of
// Tasks 1, 6 and 7 and fail if one takes a lock out of order; each later task that takes locks adds its path there.
//
// Rules that go with the order:
//  1. A path never uses a copy of a record it opened before its lock to decide a change: it reopens the record under its own lock.
//  2. A lock a path already holds is not a new acquisition: re-updating a row it holds, later, is fine.
//  3. A path that needs the record changed (a recovery code removes a hash, an enrolment or a removal changes a factor) runs as one `changeRecord`: the
//     `persons` row `for update`, then the record `for update`, then the guard row. It never goes through the `for share` path of `attemptTotp` or
//     `attemptAssertion`: holding `for share` and then asking for `for update` on the same rows deadlocks two concurrent callers.
//  4. TASK 14 (factor disable at the cap): the disable runs inside `attemptTotp`, which holds the persons row and the record `for share` and the guard row
//     `for update`. It may write only the guard row it already holds and rows later in this order (the disabling audit entry, the notice, the revocation of
//     page sessions), and never changes the record or takes the persons row `for update`.
//  5. The password counter (Task 3) locks only the guard row, then the source row, in short transactions of its own, before any record is touched.
//     The cap disable (Task 3R) is one more such transaction: the guard row, then the audit append as its last statement (the audit lock comes last of all).
//  6. The key lifecycle log and the keyring are other stores on other connections; no item-store lock is held while one of them is waited for.
//  7. (Slice 2c) No keyring WRITE is issued while an item-store row lock is held: the person key and the lookup entry are written before the item-store
//     transaction begins, and the generation floor is raised after it commits (a raise that fails is retried by the next open or change). A keyring READ
//     (the person key and the floor in one statement) may be made while the record row is held `for share` or `for update`: that read is what the lock
//     exists for (Cass I1). The upgrade's advisory lock comes before everything in this list.
//  8. (Slice 3) Before every row below: the transaction-scoped advisory lock `NAMES_LOCK(org)` (group and scope name uniqueness, `src/admin/names.ts`),
//     then the `org` row (`for share` by every admin action, `for update` by those that grant or remove the admin role or disable or enable an account:
//     the last-admin lock, REQ-PRIN-031 item 3), then the `admin_forms` row `for update` (single use, REQ-SEC-049). `runAdminAction` takes all three
//     itself, in this order, before its body (Cass I5). A child row's generation trigger updates its parent row, which comes earlier in the order and which
//     every path has locked already.

/** Tables in the order their rows are locked. Version rows are locked in ascending version ID when a path locks several. */
export const LOCK_ORDER = [
  // Slice 3: the last-admin lock and the single-use form row (rule 8). The names advisory lock comes before both.
  "org",
  "admin_forms",
  "persons",
  "account_records",
  "account_guard",
  // Slice 3: the directory and authorisation rows an admin action changes.
  "groups",
  "users",
  "group_members",
  "scopes",
  "scope_groups",
  "scope_stewards",
  "agents",
  "agent_grants",
  "agent_grants_before_reset",
  "item_versions",
  // The rows that hang off a version come right after it.
  "proposals",
  "declassifications",
  "signin_attempts",
  "page_sessions",
  // Slice 3: the OAuth session families and refresh tokens an admin revocation or a block ends (REQ-SEC-016).
  "oauth_sessions",
  "oauth_refresh_tokens",
  "source_guard",
  "webauthn_challenges",
  "passkey_state",
  "notices",
  // The BP-27 audit chain head comes last; it has no table yet.
  "audit_chain_head",
] as const;

export type LockedTable = (typeof LOCK_ORDER)[number];

/** The position of a table in the order, or -1 for a table whose rows are not part of it. */
export function lockRank(table: string): number {
  return LOCK_ORDER.indexOf(table as LockedTable);
}
