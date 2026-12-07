// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The only way a built-in account is created (REQ-CRYPT-111 items 1 and 2, REQ-CRYPT-129 item 10, REQ-PRIN-027 items 1 and 4). The account name and the
// password hash go into the sealed person record, never into a column; the name is found through the keyring's lookup entry only.
//
// Order across the two stores (decided in the plan, Cass I2): (1) `checkCreatable` on the plaintext name; (2) the Argon2id hash; (3) the person key in
// the keyring; (4) the lookup entry in the keyring, `on conflict do nothing`: an entry that exists refuses with `name_taken` before anything is written to
// the item store; (5) ONE item-store transaction with the person, the user row (no name, no hash), the sealed record at generation 1 and the private
// scope, and the audit record the caller has; (6) after the commit, the floor is raised to 1. A failure after (4) leaves the entry in the keyring and
// writes nothing else: the orphan sweep (`entry-sweep.ts`) removes it after its grace, and the name is blocked until then. No keyring write is made while
// an item-store row lock is held (`src/db/lock-order.ts`, rule 7).
import type { Pool, PoolClient } from "pg";
import type { Clock } from "../clock.js";
import type { AccountRecordStore } from "../accounts/store.js";
import { checkCreatable, keyForm, type NameRefusal } from "../accounts/name.js";
import type { KeyService } from "../crypto/key-service.js";
import { ensurePrivateScope } from "../items/store.js";
import { personKeyFor } from "../items/sealing.js";
import type { KeyringStore } from "../keyring/store.js";
import type { Audit, AuditEntry } from "../audit/index.js";
import { hashPassword, newPersonHandle } from "./builtin.js";
import type { PersonHandle } from "./types.js";

/** An entry that nothing claims is removed this long after it was made (15 minutes, compared on the keyring's own clock). Fixed: a creation never takes close to it. */
export const ENTRY_GRACE_SECONDS = 900;

export type CreateRefusal = NameRefusal | "name_taken";

export interface AccountDeps {
  pool: Pool;
  ring: KeyringStore;
  keys: KeyService;
  accounts: AccountRecordStore;
  clock: Clock;
  /** Test hook: runs at named points of the creation. Absent in the release entry point. */
  step?: (name: "after_entry" | "before_commit") => Promise<void> | void;
  /** Replaces the Argon2id hash (a test with a cheap fake). Absent in the release entry point. */
  hash?: (password: string) => Promise<string>;
  /** The grace the half-grace rule is measured against; the sweep's own setting must be the same value. */
  graceSeconds?: number;
}

/** A creation that ran long enough that its entry could be swept before it commits: it aborts, and the sweep removes the entry (decision 3). */
export class CreationStalled extends Error {
  constructor() {
    super("account creation took too long and was abandoned");
  }
}

/** What the first three steps leave: the handle, the entry and the hash, ready for the item-store transaction. */
export interface PreparedAccount {
  handle: PersonHandle;
  name: string;
  mac: Buffer;
  passwordHash: string;
  passwordLong: boolean;
  /** The server's clock at the entry insert, for the half-grace rule. */
  entryAt: number;
}

const codePoints = (s: string): number => [...s].length;

/** Steps 1 to 4. Never writes to the item store. */
export async function prepareAccount(deps: AccountDeps, input: { name: string; password: string }): Promise<{ prepared: PreparedAccount } | { refused: CreateRefusal }> {
  const checked = checkCreatable(input.name);
  if (!checked.ok) return { refused: checked.reason };
  const passwordHash = await (deps.hash ?? hashPassword)(input.password);
  const handle = newPersonHandle();
  await personKeyFor(deps.keys, deps.ring, handle, { trigger: "account_create", at: deps.clock.now() });
  const mac = deps.keys.builtinNameMac(keyForm(checked.stored));
  const entryAt = deps.clock.now().getTime();
  if ((await deps.ring.insertLookupEntry(mac, handle)) === "exists") return { refused: "name_taken" };
  await deps.step?.("after_entry");
  return { prepared: { handle, name: checked.stored, mac, passwordHash, passwordLong: codePoints(input.password) >= 15, entryAt } };
}

/** Throws `CreationStalled` when half the grace has passed since the entry insert: the caller aborts its transaction instead of committing. */
export function assertNotStalled(deps: AccountDeps, p: PreparedAccount): void {
  const grace = deps.graceSeconds ?? ENTRY_GRACE_SECONDS;
  if (deps.clock.now().getTime() - p.entryAt > (grace * 1000) / 2) throw new CreationStalled();
}

/** Step 5, the rows: the person, the user row without a name or hash, the sealed record at generation 1 and the private scope. On the caller's transaction. */
export async function writeAccountRows(deps: AccountDeps, p: PreparedAccount, tx: PoolClient, o: { isAdmin: boolean; orgId?: string }): Promise<void> {
  const person = await tx.query<{ id: string }>("insert into persons (person_handle) values ($1) returning id", [p.handle]);
  await tx.query("insert into users (person_id, is_admin) values ($1, $2)", [person.rows[0]?.id, o.isAdmin]);
  await deps.accounts.createRecord(p.handle, { name: p.name, passwordHash: p.passwordHash, passwordLong: p.passwordLong }, tx);
  await ensurePrivateScope(tx, o.orgId ?? deps.keys.currentOrgId, p.handle);
}

/** Step 6: the floor of the new record, after the commit. A failure leaves it at 0 and the first open raises it. */
export async function finishAccount(deps: AccountDeps, p: PreparedAccount): Promise<void> {
  await deps.accounts.raiseFloorAfterCommit(p.handle, 1);
}

export interface CreateInput {
  name: string;
  password: string;
  isAdmin: boolean;
  /** The audit record of the creation, appended as the last statement before the commit (REQ-AUD-020). Without it, none is written. */
  audit?: { audit: Pick<Audit, "beginFloor" | "append" | "afterCommit">; entries: (handle: PersonHandle) => AuditEntry | readonly AuditEntry[] };
}

export async function createBuiltinAccount(deps: AccountDeps, input: CreateInput): Promise<{ handle: PersonHandle } | { refused: CreateRefusal }> {
  const made = await prepareAccount(deps, input);
  if ("refused" in made) return made;
  const p = made.prepared;
  const floorRead = input.audit ? await input.audit.audit.beginFloor() : undefined;
  const tx = await deps.pool.connect();
  let done = false;
  try {
    await tx.query("begin");
    await writeAccountRows(deps, p, tx, { isAdmin: input.isAdmin });
    await deps.step?.("before_commit");
    assertNotStalled(deps, p);
    let head;
    if (input.audit && floorRead) head = await input.audit.audit.append(tx, floorRead, ([] as AuditEntry[]).concat(input.audit.entries(p.handle)));
    await tx.query("commit");
    done = true;
    await finishAccount(deps, p);
    if (head && input.audit) await input.audit.audit.afterCommit(head);
    return { handle: p.handle };
  } finally {
    if (!done) await tx.query("rollback").catch(() => undefined);
    tx.release();
  }
}
