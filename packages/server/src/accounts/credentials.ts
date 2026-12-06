// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The built-in sign-in service (REQ-CRYPT-111 items 2, 3 and 5, REQ-SEC-062 item 5, REQ-SEC-016). A typed name becomes an account only through its key
// form, the lookup entry in the keyring and the person row; the password is checked against the hash in the account's sealed record, after the record
// opened and its own name was compared with the typed one. Nothing here reads a plaintext name or hash column, and nothing falls back to one.
//
// Equal work (REQ-SEC-062 item 5): a name that leads nowhere does the same reads as one that does (`find` then `verify`), so no storage read, answer
// or counter row tells the two apart: the keyring entry read and the `users.status` read in `find`, then the person key and floor read and the record
// row read in `verify`, then one Argon2id check (a dummy hash when there is nothing to check against).
import { randomBytes } from "node:crypto";
import type { Pool } from "pg";
import type { KeyService } from "../crypto/key-service.js";
import type { PersonHandle } from "../directory/types.js";
import type { KeyringStore } from "../keyring/store.js";
import { keyForm } from "./name.js";
import type { AccountRecordStore } from "./store.js";

export interface CredentialDeps {
  pool: Pick<Pool, "query">;
  keys: Pick<KeyService, "builtinNameMac" | "serving">;
  ring: Pick<KeyringStore, "findLookupEntry">;
  accounts: AccountRecordStore;
  /** Checks a password against a hash, or against a dummy hash when `hash` is null (the same work, `false`). */
  verifyPassword: (hash: string | null, password: string) => Promise<boolean>;
}

export type VerifyResult =
  /** `epoch` is the record's password epoch, for the in-flight check of a password change (Task 9). `long` is the record's flag. */
  | { kind: "ok"; epoch: number; long: boolean }
  /** `mismatch` is set when the record opened but is not the one the typed name leads to: the caller counts it on the typed name's counter as well. */
  | { kind: "wrong"; mismatch?: true }
  | { kind: "unavailable" };

export class Credentials {
  constructor(private readonly d: CredentialDeps) {}

  /**
   * The account a typed name leads to: its key form, the lookup entry (keyring), then `users.status` (class M). A miss still does the status read, for a
   * random handle. Returns null for no entry. Throws only on a database failure.
   */
  async find(typedName: string): Promise<{ handle: PersonHandle; status: "active" | "disabled" } | null> {
    const handle = await this.d.ring.findLookupEntry(this.d.keys.builtinNameMac(keyForm(typedName)));
    const probe = handle ?? randomBytes(16).toString("hex");
    const { rows } = await this.d.pool.query<{ status: string }>(
      "select u.status from users u join persons p on p.id = u.person_id where p.person_handle = $1",
      [probe],
    );
    if (handle === null) return null;
    // An entry whose person has no user row leads nowhere either: the answer is the answer of an unknown name.
    const status = rows[0]?.status;
    if (status === undefined) return null;
    return { handle: handle as PersonHandle, status: status === "active" ? "active" : "disabled" };
  }

  /**
   * Opens the record of `handle` (no lock), compares its name with the typed one, and checks the password against its hash. With `handle` null it does the
   * equal-work reads and a dummy check. An unreadable record, and a record whose name is not the typed name's key form, both run the dummy check and answer
   * `wrong` (the open raised its alert; a mismatch raises its own).
   */
  async verify(handle: PersonHandle | null, typedName: string, password: string): Promise<VerifyResult> {
    if (handle === null) {
      if ((await this.d.accounts.equalWork()) === "unavailable") return { kind: "unavailable" };
      await this.d.verifyPassword(null, password);
      return { kind: "wrong" };
    }
    const opened = await this.d.accounts.openRecord(handle);
    if (opened.kind === "unavailable") return { kind: "unavailable" };
    if (opened.kind === "unreadable") {
      await this.d.verifyPassword(null, password);
      return { kind: "wrong" };
    }
    if (keyForm(opened.record.name) !== keyForm(typedName)) {
      await this.d.accounts.reportNameMismatch(handle);
      await this.d.verifyPassword(null, password);
      return { kind: "wrong", mismatch: true };
    }
    const ok = await this.d.verifyPassword(opened.record.passwordHash, password);
    return ok ? { kind: "ok", epoch: opened.record.passwordEpoch, long: opened.record.passwordLong } : { kind: "wrong" };
  }
}
