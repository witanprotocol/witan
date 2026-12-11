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
import { phcParams, sameParams } from "./phc.js";
import { hasPassword, type PersonRecord } from "./record.js";
import type { AccountRecordStore } from "./store.js";

export interface CredentialDeps {
  pool: Pick<Pool, "query">;
  keys: Pick<KeyService, "builtinNameMac" | "serving">;
  ring: Pick<KeyringStore, "findLookupEntry">;
  accounts: AccountRecordStore;
  /** Checks a password against a hash, or against a dummy hash when `hash` is null (the same work, `false`). */
  verifyPassword: (hash: string | null, password: string) => Promise<boolean>;
  /** Hashes a password with the parameters the server uses now (for the rehash after a sign-in). */
  hashPassword: (password: string) => Promise<string>;
  /** A test hook between the password check and the re-seal write, where a password change may land. */
  step?: (name: "before_reseal") => Promise<void>;
}

const codePoints = (s: string): number => [...s].length;

/** Dropped by the re-seal when the record no longer holds the hash that was verified. */
class Dropped extends Error {}

/** What the setup page reads before it compares a code (REQ-CRYPT-111 items 2, 5 and 12.5): the opened record, or the answer of a name that leads nowhere. */
export type SetupOpen = { kind: "ok"; record: PersonRecord } | { kind: "wrong"; mismatch?: true } | { kind: "unavailable" };

export type VerifyResult =
  /** `epoch` is the record's password epoch, for the in-flight check of a password change (Task 9). `long` is the record's flag. */
  | { kind: "ok"; epoch: number; long: boolean }
  /** `mismatch` is set when the record opened but is not the one the typed name leads to: the caller counts it on the typed name's counter as well. */
  | { kind: "wrong"; mismatch?: true }
  | { kind: "unavailable" };

export class Credentials {
  private currentSample: Promise<string> | undefined;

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
    // REQ-CRYPT-111 item 12.6: an account awaiting setup has no password; every password is wrong, with the work of one.
    if (!hasPassword(opened.record)) {
      await this.d.verifyPassword(null, password);
      return { kind: "wrong" };
    }
    const ok = await this.d.verifyPassword(opened.record.passwordHash, password);
    if (!ok) return { kind: "wrong" };
    await this.reSealAfterVerify(handle, opened.record.passwordHash, opened.record.passwordLong, password);
    return { kind: "ok", epoch: opened.record.passwordEpoch, long: opened.record.passwordLong };
  }

  /**
   * The reads of `verify` for the setup page, without the hash: the caller compares the code and runs one hash on every path. With `handle` null, the
   * equal-work reads; an unreadable record and a record of another name answer `wrong` (the open raised its alert; a mismatch raises its own).
   */
  async openForSetup(handle: PersonHandle | null, typedName: string): Promise<SetupOpen> {
    if (handle === null) return (await this.d.accounts.equalWork()) === "unavailable" ? { kind: "unavailable" } : { kind: "wrong" };
    const opened = await this.d.accounts.openRecord(handle);
    if (opened.kind === "unavailable") return { kind: "unavailable" };
    if (opened.kind === "unreadable") return { kind: "wrong" };
    if (keyForm(opened.record.name) !== keyForm(typedName)) {
      await this.d.accounts.reportNameMismatch(handle);
      return { kind: "wrong", mismatch: true };
    }
    return { kind: "ok", record: opened.record };
  }

  /**
   * After a password verified (REQ-CRYPT-129 item 5, decision 4): when the record's length flag is unset and the password has 15 code points, or its hash was
   * made with other parameters than the ones in use, the flag and any new hash are computed here, outside every lock, and one change seals them. The change
   * checks under the record lock that the record still holds the exact hash that was verified, and drops the write when it does not (a password change
   * landed in between). It never changes the epoch, never fails the sign-in and is skipped when the record cannot be written. An unparseable hash is left alone.
   */
  private async reSealAfterVerify(handle: PersonHandle, verifiedHash: string, flagSet: boolean, password: string): Promise<void> {
    try {
      const long = codePoints(password) >= 15;
      const needsFlag = long && !flagSet;
      const stale = phcParams(verifiedHash) !== null && !sameParams(verifiedHash, await this.sample());
      if (!needsFlag && !stale) return;
      const fresh = stale ? await this.d.hashPassword(password) : undefined;
      await this.d.step?.("before_reseal");
      await this.d.accounts.changeRecord(handle, (record) => {
        if (record.passwordHash !== verifiedHash) throw new Dropped();
        if (fresh) record.passwordHash = fresh;
        if (long) record.passwordLong = true;
      });
    } catch {
      // A dropped write, a paused or failed write: the sign-in goes on, and the flag stays as it was.
    }
  }

  /** A hash made now, for its parameters. */
  private sample(): Promise<string> {
    this.currentSample ??= this.d.hashPassword("parameters");
    return this.currentSample;
  }
}
