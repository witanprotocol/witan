// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The one way a test makes an account: the real creation path (`createBuiltinAccount`), so every test account has a sealed record, a lookup entry, a
// person key and a floor, exactly as a real one has. No test inserts a name or a hash into a table.
import type { Pool } from "pg";
import { AccountRecordStore } from "../../src/accounts/store.js";
import type { Clock } from "../../src/clock.js";
import type { KeyService } from "../../src/crypto/key-service.js";
import { createBuiltinAccount, type AccountDeps } from "../../src/directory/accounts.js";
import type { PersonHandle } from "../../src/directory/types.js";
import type { KeyringStore } from "../../src/keyring/store.js";
import { keyForm } from "../../src/accounts/name.js";

export interface AccountWorld {
  /** The owner pool (or any pool that can write the item store). */
  pool: Pool;
  ring: KeyringStore;
  keys: KeyService;
  clock: Clock;
  /** The hash function. Default: a cheap fake (`h:` plus the password) that the test directories verify; pass `realHash` for Argon2id. */
  hash?: (password: string) => Promise<string>;
}

/** The fake the tests share: `h:<password>`, verified by the test directories with `h === "h:" + p`. */
export const fakeHash = async (password: string): Promise<string> => `h:${password}`;

export function accountDeps(w: AccountWorld): AccountDeps {
  return {
    pool: w.pool,
    ring: w.ring,
    keys: w.keys,
    clock: w.clock,
    accounts: new AccountRecordStore({ pool: w.pool, keys: w.keys, ring: w.ring, clock: w.clock, report: async () => undefined }),
    hash: w.hash ?? fakeHash,
  };
}

/** Creates an account through the real path and returns its handle. Throws when the name is refused. `status` is set afterwards when it is not `active`. */
export async function createTestAccount(
  w: AccountWorld,
  a: { name: string; password?: string; isAdmin?: boolean; status?: "active" | "disabled" },
): Promise<PersonHandle> {
  const made = await createBuiltinAccount(accountDeps(w), { name: a.name, password: a.password ?? "correct horse battery staple", isAdmin: a.isAdmin ?? false });
  if ("refused" in made) throw new Error(`test account refused: ${made.refused}`);
  if (a.status && a.status !== "active") await w.pool.query("update users set status = $2 where person_id = (select id from persons where person_handle = $1)", [made.handle, a.status]);
  return made.handle;
}

/**
 * A person and a user row with no name, no hash and no record: for a test of access rules in a world with no key service, which never signs in and never
 * reads a name. Anything that opens the account's record needs `createTestAccount`.
 */
export async function insertBareUser(db: Pick<Pool, "query">, handle: string, o: { status?: string; isAdmin?: boolean } = {}): Promise<string> {
  const p = await db.query<{ id: string }>("insert into persons (person_handle) values ($1) returning id", [handle]);
  const id = p.rows[0]?.id as string;
  await db.query("insert into users (person_id, status, is_admin) values ($1, $2, $3)", [id, o.status ?? "active", o.isAdmin ?? false]);
  return id;
}

/** The handle of the account a name leads to, found as sign-in finds it: the key form, the lookup entry. Undefined when there is none. */
export async function handleOfName(w: Pick<AccountWorld, "ring" | "keys">, name: string): Promise<PersonHandle | undefined> {
  return ((await w.ring.findLookupEntry(w.keys.builtinNameMac(keyForm(name)))) ?? undefined) as PersonHandle | undefined;
}

/**
 * Sets the password of an account in its sealed record, as a test needs it staged: `h:<password>` (the fake the test directories verify) unless a hash
 * is given, the length flag from the password, and the epoch raised, as a real change does. The one place a test writes a hash.
 */
export async function setTestPassword(store: Pick<AccountRecordStore, "changeRecord">, handle: string, password: string, hash?: string): Promise<void> {
  const r = await store.changeRecord(handle as PersonHandle, (rec) => {
    rec.passwordHash = hash ?? `h:${password}`;
    rec.passwordLong = [...password].length >= 15;
    rec.passwordEpoch = (rec.passwordEpoch ?? 0) + 1;
  });
  if (r.kind !== "ok") throw new Error(`could not set the password: ${r.kind}`);
}

/** The hash in an account's sealed record. */
export async function hashOf(store: Pick<AccountRecordStore, "openRecord">, handle: string): Promise<string> {
  const o = await store.openRecord(handle as PersonHandle);
  if (o.kind !== "ok") throw new Error(`no readable record: ${o.kind}`);
  if (o.record.passwordHash === undefined) throw new Error("no password");
  return o.record.passwordHash;
}

/**
 * A group for a test that never opens group names (access rules, membership): its ID is `md5(name)::uuid`, so a test finds it by `groups.id = md5($1)::uuid`
 * and nothing reads a name column (there is none). The sealed name is a placeholder that does not open; a test of the names themselves uses the seam's seed,
 * which seals them for real.
 */
export async function insertGroup(db: Pick<Pool, "query">, name: string): Promise<string> {
  return (await db.query<{ id: string }>("insert into groups (id, sealed_name) values (md5($1)::uuid, decode('00', 'hex')) returning id", [name])).rows[0]?.id ?? "";
}
