// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { randomUUID } from "node:crypto";
import type { SetupOpen, VerifyResult } from "../accounts/credentials.js";
import type { Pool, PoolClient } from "pg";
import type { AccountLookup, Directory, DirectoryFacts, PersonHandle } from "./types.js";

type Queryable = Pick<PoolClient, "query"> | Pick<Pool, "query">;

/**
 * Whether an erasure of the person is running (REQ-CRYPT-053): an `actions_in_progress` row of kind `person.erase` in state `running` names the
 * handle, and the erasure's first audit record exists for its action ID (fix round 1 item 9): the serving role may insert rows, and a row without the
 * record the server writes in the same transaction is one nobody wrote with the erasure path, so it locks nobody out. The one reader of that fact, for
 * the sign-in block below and the admin page's refusal of an account action during an erasure.
 */
export async function erasureRunning(db: Queryable, handle: string): Promise<boolean> {
  const { rows } = await db.query(
    `select 1 from actions_in_progress p
      where p.subject_handle = $1 and p.kind = 'person.erase' and p.state = 'running'
        and exists (select 1 from audit_records a where a.action_id = p.action_id and a.action = 'person.erase')
      limit 1`,
    [handle],
  );
  return rows.length > 0;
}

/**
 * The erasure sign-in block (REQ-CRYPT-053), in one place: it wraps every `Directory`. While an `actions_in_progress` row of kind `person.erase` in
 * state `running` names the person, `facts` reads as disabled with no groups, and the sign-in lookup returns what a wrong password returns, after the
 * inner directory has done the same password work it does for any account. `directory.facts` is what the token endpoint, the refresh grant, the MCP
 * token check and the authorisation context already consult, so each of them is covered without a change of its own.
 *
 * It never changes `users.status`, so nothing that sets that column (a re-enable, a recovery, a factor reset, an admin action) can lift the block;
 * the block ends only when the erasure's row is marked `complete`. A row counts only with the erasure's first audit record. A lookup that fails fails the call: an account is never read as active because the
 * check could not be made.
 */
export function withErasureBlock(inner: Directory, pool: Pick<Pool, "query">): Directory {
  const blocked = (handle: string, db: Queryable): Promise<boolean> => erasureRunning(db, handle);
  return {
    async authenticate(username: string, password: string): Promise<PersonHandle | null> {
      const handle = await inner.authenticate(username, password);
      if (handle === null) return null;
      return (await blocked(handle, pool)) ? null : handle;
    },
    async lookupAccount(username: string): Promise<AccountLookup | null> {
      const account = await inner.lookupAccount(username);
      if (account === null) {
        // An unknown name does the same erasure read as a known one, on a handle nobody has, so the two cost the same storage work (REQ-SEC-062 item 5).
        await blocked(`none-${randomUUID()}`, pool);
        return null;
      }
      // The sign-in does the same password work for a disabled account and answers as it does for a wrong password.
      return (await blocked(account.handle, pool)) ? { ...account, status: "disabled" } : account;
    },
    verifyPassword: (passwordHash: string | null, password: string): Promise<boolean> => inner.verifyPassword(passwordHash, password),
    ...(inner.openForSetup ? { openForSetup: (handle: PersonHandle | null, typedName: string) => inner.openForSetup?.(handle, typedName) as Promise<SetupOpen> } : {}),
    ...(inner.verifyAccount ? { verifyAccount: (handle: PersonHandle | null, typedName: string, password: string) => inner.verifyAccount?.(handle, typedName, password) as Promise<VerifyResult> } : {}),
    async credentialUnchanged(handle: PersonHandle, passwordEpoch: number, within: Pick<PoolClient, "query">): Promise<boolean> {
      if (await blocked(handle, within)) return false;
      return inner.credentialUnchanged ? inner.credentialUnchanged(handle, passwordEpoch, within) : true;
    },
    async facts(handle: PersonHandle, within?: Pick<PoolClient, "query">): Promise<DirectoryFacts> {
      if (await blocked(handle, within ?? pool)) return { status: "disabled", groupIds: [] };
      return inner.facts(handle, within);
    },
  };
}
