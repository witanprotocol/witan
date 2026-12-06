// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Directory lookups the seam's routes share (test build only).
import type { Pool } from "pg";
import { keyForm } from "../accounts/name.js";

export type Q = Pick<Pool, "query">;

/** What an account lookup needs: the item store, the key service (for the lookup MAC) and the keyring (for the entry). */
export interface Identity {
  pool: Q;
  keys: { builtinNameMac(keyForm: string): Buffer } | undefined;
  ring: { findLookupEntry(mac: Buffer): Promise<string | null> };
}

/**
 * The account of a name, found as sign-in finds it: the key form of the name, its lookup entry in the keyring, then the person row. No plaintext name
 * is stored anywhere to compare with (REQ-PRIN-027 item 1: one rule for creation, sign-in and test-only components).
 */
export const personOf = async (d: Identity, username: string): Promise<{ id: string; handle: string } | undefined> => {
  if (!d.keys) return undefined;
  const handle = await d.ring.findLookupEntry(d.keys.builtinNameMac(keyForm(username)));
  if (!handle) return undefined;
  return (await d.pool.query<{ id: string; handle: string }>("select id, person_handle as handle from persons where person_handle = $1", [handle])).rows[0];
};

export const groupId = async (db: Q, name: string): Promise<string | undefined> =>
  (await db.query<{ id: string }>("select id from groups where name = $1", [name])).rows[0]?.id;
