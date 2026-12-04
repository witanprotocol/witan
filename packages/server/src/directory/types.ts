// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import type { PoolClient } from "pg";

/** Opaque, random person identifier (REQ-PRIN-003). Never a username or email address. */
export type PersonHandle = string & { readonly __brand: "PersonHandle" };

export interface DirectoryFacts {
  status: "active" | "disabled";
  groupIds: string[];
}

/** The plug point for external directories (REQ-PRIN-021). Nothing outside directory/ reads directory tables. */
export interface Directory {
  /** Returns the person handle for a right password of an active user, else null. */
  authenticate(username: string, password: string): Promise<PersonHandle | null>;
  /**
   * Live facts, read on every call (REQ-SEC-014). An unknown handle reads as disabled with no groups. A request that already holds a database
   * connection passes it as `within`, so a directory that reads the local database does not take a second one while the request holds the first.
   */
  facts(handle: PersonHandle, within?: Pick<PoolClient, "query">): Promise<DirectoryFacts>;
}
