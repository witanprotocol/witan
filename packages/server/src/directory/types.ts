// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import type { PoolClient } from "pg";
import type { SetupOpen, VerifyResult } from "../accounts/credentials.js";

/** Opaque, random person identifier (REQ-PRIN-003). Never a username or email address. */
export type PersonHandle = string & { readonly __brand: "PersonHandle" };

/** What a sign-in needs from an account before its password is checked: its handle and whether it may sign in. Class M; no hash, no name. */
export interface AccountLookup {
  handle: PersonHandle;
  status: "active" | "disabled";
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
   * Opens the sealed record of the account `handle` names (or, for `null`, does the same reads of a random one), compares the name in it with the typed
   * name, and checks the password (REQ-CRYPT-111 items 2 and 5). A directory that keeps no sealed record does not have it.
   */
  verifyAccount?(handle: PersonHandle | null, typedName: string, password: string): Promise<VerifyResult>;
  /** The reads of `verifyAccount` for the setup page, without the hash (REQ-PRIN-029 item 4.1). A directory that keeps no sealed record does not have it. */
  openForSetup?(handle: PersonHandle | null, typedName: string): Promise<SetupOpen>;
  /**
   * Whether the account still has the password epoch that was verified and is still active, read on the caller's transaction (which holds the person
   * row), so that a sign-in that verified a password read earlier is refused when a password change or a disable committed in between (final review
   * S1). A directory with no local password does not have it.
   */
  credentialUnchanged?(handle: PersonHandle, passwordEpoch: number, within: Pick<PoolClient, "query">): Promise<boolean>;
  /**
   * Live facts, read on every call (REQ-SEC-014). An unknown handle reads as disabled with no groups. A request that already holds a database
   * connection passes it as `within`, so a directory that reads the local database does not take a second one while the request holds the first.
   */
  facts(handle: PersonHandle, within?: Pick<PoolClient, "query">): Promise<DirectoryFacts>;
}
