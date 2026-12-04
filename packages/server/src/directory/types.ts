// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import type { PoolClient } from "pg";

/** Opaque, random person identifier (REQ-PRIN-003). Never a username or email address. */
export type PersonHandle = string & { readonly __brand: "PersonHandle" };

/** What a sign-in needs from an account before its password is checked. `passwordHash` is for `verifyPassword` only and never leaves the sign-in code. */
export interface AccountLookup {
  handle: PersonHandle;
  status: "active" | "disabled";
  passwordHash: string;
}

export interface DirectoryFacts {
  status: "active" | "disabled";
  groupIds: string[];
}

/** The plug point for external directories (REQ-PRIN-021). Nothing outside directory/ reads directory tables. */
export interface Directory {
  /** Returns the person handle for a right password of an active user, else null. */
  authenticate(username: string, password: string): Promise<PersonHandle | null>;
  /** The account of a name, or null (REQ-SEC-062: sign-in splits the lookup from the check so the throttle sits between them). */
  lookupAccount(username: string): Promise<AccountLookup | null>;
  /** Checks a password against a hash; with `null` it does the same work against a dummy hash and returns false (same time for an unknown name). */
  verifyPassword(passwordHash: string | null, password: string): Promise<boolean>;
  /**
   * Live facts, read on every call (REQ-SEC-014). An unknown handle reads as disabled with no groups. A request that already holds a database
   * connection passes it as `within`, so a directory that reads the local database does not take a second one while the request holds the first.
   */
  facts(handle: PersonHandle, within?: Pick<PoolClient, "query">): Promise<DirectoryFacts>;
}
