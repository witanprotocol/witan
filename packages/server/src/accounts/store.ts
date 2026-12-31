// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The sealed person record store (REQ-CRYPT-111 items 1 and 5, REQ-CRYPT-013, 022, 121). The only code that opens or seals the record.
//
// Every change reads, changes and seals the record again in one item-store transaction with the record row locked, so no change is lost. Lock order
// (one for the whole server, plan Task 2): the `persons` row, then the `account_records` row, then whatever the caller's own writes lock.
//
// A result is tagged, and every caller handles every tag:
//   ok          the record opened (or, for `changeRecord`, was changed)
//   unavailable the key service is not serving or the keyring did not answer: an outage, no integrity alert (REQ-CRYPT-034)
//   unreadable  it failed to open, is missing, is below its generation floor, has an unknown format, a wrong generation or a bad shape: a content-free
//               integrity alert, once per instance and period
// There is no "none" and no public "missing": a person with no record row is `unreadable`, because the row holds the account's name and password hash and
// the factors, and a deleted row must never read as "no password" or "no factor" (REQ-CRYPT-111 item 5, F4). `unavailable` and `unreadable` both refuse;
// no code under accounts/ may map either to a "no factor" answer (a test greps for it). Only `openForUpgrade` tells "no row" apart, for the one-time upgrade.
//
// The generation floor (REQ-CRYPT-128, OI-28 option B): the keyring holds, per person, the lowest generation of the record that may still be accepted,
// raised after every commit. A record below its floor, whether put back from a copy or restored, does not open. The floor is read in the same keyring
// statement as the person key (F3). A read that does not already hold its row `for update` holds it `for share` in a short transaction and reads the
// key and the floor before releasing it (Cass I1), so a commit and its floor raise cannot fall between the row read and the floor read.
import { randomBytes } from "node:crypto";
import { rollbackAndRelease } from "../db/release.js";
import type { PersonHandle } from "../directory/types.js";
import type { Pool, PoolClient } from "pg";
import type { Clock } from "../clock.js";
import { CryptoError, open, seal } from "../crypto/aead.js";
import { aad } from "../crypto/encoding.js";
import { failureClass } from "../authz/context.js";
import { KeyServiceUnavailable, personRecordKey, type KeyService } from "../crypto/key-service.js";
import { isDbUnavailable } from "../db/unavailable.js";
import type { IntegrityReason } from "../items/sealing.js";
import { unwrapPersonKey } from "../items/sealing.js";
import type { KeyringStore, PersonKeyRecord } from "../keyring/store.js";
import { withAuditRetries, type AuditEntry } from "../audit/index.js";
import type { Audit, AppendedHead } from "../audit/index.js";
import { encodeRecord, newRecord, parseRecord, parseRecordV1, type NewRecordInit, type PersonRecord, type PersonRecordV1 } from "./record.js";
import { credentialMac, CredentialIdInvalid } from "./credential-mac.js";

export type OpenOutcome = { kind: "ok"; record: PersonRecord } | { kind: "unavailable" } | { kind: "unreadable" };
/** What the one-time upgrade sees of a row: no row at all, a record of format 1 or 2, one that does not open, or an outage. Used only by `src/upgrade/`. */
export type UpgradeOpenOutcome =
  | { kind: "none" }
  | { kind: "v1"; record: PersonRecordV1; generation: number }
  | { kind: "v2"; record: PersonRecord }
  | { kind: "unavailable" }
  | { kind: "unreadable" };
export type ChangeOutcome<T> =
  | { kind: "ok"; record: PersonRecord; value: T }
  /** The record could not be appended and `deferOnRefusal` named what to commit instead: the change itself was not made (REQ-AUD-023). */
  | { kind: "deferred"; value: T }
  | { kind: "unavailable" }
  | { kind: "unreadable" };

/**
 * The audit record of a change (REQ-AUD-020, REQ-AUD-022): read-the-floor, change, seal, append as the last statement, commit, raise the floor, all in
 * the one transaction of `changeRecord`. `entries` is given the value `mutate` returned and the changed record (to name a factor by its reference); it
 * runs once per attempt and must carry no secret. `mutate` is therefore run again on a collision of the chain position, so it must be re-runnable.
 */
export interface ChangeAudit<T> {
  audit: Pick<Audit, "beginFloor" | "append" | "afterCommit">;
  entries(value: T, record: PersonRecord): AuditEntry | readonly AuditEntry[];
  /**
   * Called when the append of this attempt's records does not succeed. A function answers that the change is not made but this write is committed in its
   * place, on the same transaction after the change was undone (the pending cap of the factor counter, REQ-AUD-023); null lets the failure end the
   * attempt as before.
   */
  deferOnRefusal?(value: T): ((tx: PoolClient) => Promise<void>) | null;
}

export interface ChangeOptions {
  /** The credential IDs this change may add (a binding): their credential locks are taken before the first row lock and held through the commit (Rex 2). */
  binds?: readonly string[];
}

export interface AccountRecordDeps {
  /** The app role's item-store pool. */
  pool: Pool;
  keys: KeyService;
  ring: KeyringStore;
  clock: Clock;
  /** Records an integrity failure content-free (`makeIntegrityReporter`). Never throws. */
  report: (reason: IntegrityReason, keyId: string, about?: { person: PersonHandle }) => Promise<void>;
  /** The operator log: one content-free line (a fixed phrase and a failure class) when an open fails for a reason that is not the record. */
  log?: (message: string) => void;
  /** Test hook, called at named points. Absent in the release entry point. */
  step?: (name: StoreStep) => Promise<void> | void;
}

/**
 * `after_row_read`: the row was read `for share` and the keyring is not yet read. `after_commit_before_floor`: a change committed and its floor raise has not run.
 * `after_cred_entry_insert`: a binding inserted its credential entry and its locked change has not started. `after_commit_before_entry_removal`: a change
 * that removed a credential committed and the credential's entry is not yet removed.
 */
export type StoreStep = "after_row_read" | "after_commit_before_floor" | "after_cred_entry_insert" | "after_commit_before_entry_removal";

/**
 * The class of the credential locks: transaction advisory locks of the item store, one per credential entry, keyed by the first 32 bits of the entry's MAC
 * (a collision only serialises two credentials). The binding's change holds the lock of the ID it binds from before its first row lock through its commit,
 * and the cleanup of a removed ID holds it from its re-read of the record through its delete (REQ-CRYPT-111 item 2; Rex 2). Under it, the binding renews
 * the entry's revision and the cleanup deletes only at the revision it read, so a delete that lands after its lock was lost removes nothing (Rex 2, round
 * 3). First of all item-store locks
 * (`src/db/lock-order.ts`). The two-key form is used by nothing else, and its key space does not overlap the one-key locks.
 */
export const CREDENTIAL_LOCK_CLASS = 7_340_301;

/**
 * A change added a credential whose `builtin-cred` entry the keyring does not hold for this handle (REQ-CRYPT-111 item 2, Order across the two stores).
 * Always an error, never an outcome: nothing committed, and no caller may read it as "no factor".
 */
export class CredentialEntryMissing extends Error {
  constructor() {
    super("credential entry missing");
    this.name = "CredentialEntryMissing";
  }
}

/** What a binding found when it inserted its credential's entry before its locked change. */
export type CredentialClaim = "inserted" | "held" | "taken" | "unavailable";

/** How many times a claim inserts its entry again after finding one that was gone before it could read it. */
const CLAIM_INSERT_ATTEMPTS = 3;
const credentialIds = (record: PersonRecord): string[] => record.passkeys.map((p) => p.credentialId);

export const recordKeyId = (v: number): string => `person-record_${v}`;
export const recordAad = (orgId: string, handle: PersonHandle, personKeyVersion: number): Buffer =>
  aad("person_record", { org_id: orgId, person_handle: handle, field: "account", person_key_version: personKeyVersion });

interface RecordRow {
  person_key_version: number;
  generation: string;
  sealed: Buffer;
}

/** What one keyring statement answered about a person: the key record of the row's version and the floor. Null: the person has no such key. */
type KeyAndFloor = { key: PersonKeyRecord; floor: number } | null;

/** A failure that is the key service or keyring being away, not a record that is wrong. */
class Away extends Error {}

type Opened<R> = { record: R } | { reason: IntegrityReason };

export class AccountRecordStore {
  /** Handles whose unreadable record this instance has already reported, with the hour they were reported in. */
  private readonly reported = new Map<string, number>();

  constructor(private readonly d: AccountRecordDeps) {}

  /** Raises the integrity alert at most once per instance, per record and per hour (REQ-CRYPT-111 item 5). */
  private async alert(handle: PersonHandle, reason: IntegrityReason): Promise<void> {
    const hour = Math.floor(this.d.clock.now().getTime() / 3_600_000);
    for (const [h, at] of this.reported) if (at < hour) this.reported.delete(h);
    if (this.reported.get(handle) === hour) return;
    this.reported.set(handle, hour);
    // The alert names the account as its subject (REQ-CRYPT-130 items 1 and 2: the account whose record failed, never a reader); the key log keeps the
    // constant key ID and never the handle (it is not purged at erasure).
    await this.d.report(reason, "person-record", { person: handle });
  }

  /** The key of the row's version and the floor, in one keyring statement (F3). Throws `Away` for an outage. */
  private async keyAndFloor(handle: PersonHandle, version?: number): Promise<KeyAndFloor> {
    try {
      if (!this.d.keys.serving()) throw new Away();
      return await this.d.ring.personKeyAndFloor(handle, version);
    } catch (e) {
      throw this.outage(e);
    }
  }

  /** The key of every version and the floor of several people, in one keyring statement, by handle and version. Throws `Away` for an outage. */
  private async keysAndFloors(handles: readonly PersonHandle[]): Promise<Map<string, NonNullable<KeyAndFloor>>> {
    try {
      if (!this.d.keys.serving()) throw new Away();
      return new Map((await this.d.ring.personKeysAndFloors(handles)).map((kf) => [`${kf.key.handle} ${kf.key.version}`, kf]));
    } catch (e) {
      throw this.outage(e);
    }
  }

  /**
   * Opens the sealed value of one row against the key and floor read in the same window. Throws `Away` for an outage; a record that does not open comes
   * back as a reason (the caller alerts). A generation below the floor does not open (REQ-CRYPT-128 item 3).
   */
  private openRow<R extends { generation: number }>(handle: PersonHandle, row: RecordRow, kf: KeyAndFloor, parse: (plain: Buffer) => R | null): Opened<R> {
    if (!kf) return { reason: "missing_person_key" };
    const generation = Number(row.generation);
    if (generation < kf.floor) return { reason: "below_floor" };
    try {
      const subkey = personRecordKey(unwrapPersonKey(this.d.keys, kf.key));
      const plain = open(subkey, row.sealed, recordAad(this.d.keys.currentOrgId, handle, row.person_key_version), recordKeyId(row.person_key_version));
      const rec = parse(plain);
      plain.fill(0);
      if (!rec || rec.generation !== generation) return { reason: "bad_person_record" };
      return { record: rec };
    } catch (e) {
      if (e instanceof CryptoError) return { reason: e.reason };
      // The key service may have gone away between the check and the derivation: an outage, not a bad record. Anything else is a defect.
      throw this.outage(e);
    }
  }

  /**
   * What a failure of an open is: `Away` (the answer is "unavailable") for an outage of the key service or of a database, and the error itself for
   * anything else, so a defect is not mistaken for an outage that never ends (Rex I3, Cass N2). Both are logged by class, never by message.
   */
  private outage(e: unknown): unknown {
    if (e instanceof Away) return e;
    if (e instanceof KeyServiceUnavailable || isDbUnavailable(e)) {
      this.d.log?.(`account record unavailable: ${failureClass(e)}`);
      return new Away();
    }
    this.d.log?.(`account record failed: ${failureClass(e)}`);
    return e;
  }

  private lockedRow(tx: PoolClient, handle: PersonHandle, lock: "share" | "update"): Promise<RecordRow | null> {
    return this.selectRow(tx, handle, lock === "share" ? " for share" : " for update");
  }

  private async selectRow(tx: PoolClient, handle: PersonHandle, suffix: "" | " for share" | " for update"): Promise<RecordRow | null> {
    await tx.query("select set_config('witan.account', $1, true)", [handle]);
    const { rows } = await tx.query<RecordRow>(`select person_key_version, generation, sealed from account_records where person_handle = $1${suffix}`, [handle]);
    return rows[0] ?? null;
  }

  /**
   * Raises the floor to a generation, after the item-store transaction that wrote it has ended (the lock order: no keyring write while a row lock is
   * held). Best effort: a failure leaves the floor behind, is logged content-free, and the next open or change raises it (F6). Never throws.
   */
  async raiseFloorAfterCommit(handle: PersonHandle, generation: number, hook?: StoreStep): Promise<void> {
    try {
      if (hook) await this.d.step?.(hook);
      await this.d.ring.raiseFloor(handle, generation);
    } catch (e) {
      this.d.log?.(`account record floor not raised: ${failureClass(e)}`);
    }
  }

  /** Raises the floors that opens on this transaction found behind their record (REQ-CRYPT-128 item 6). */
  private readonly pendingFloors = new WeakMap<object, Map<string, number>>();

  private deferFloor(tx: PoolClient, handle: PersonHandle, generation: number): void {
    const m = this.pendingFloors.get(tx) ?? new Map<string, number>();
    m.set(handle, Math.max(m.get(handle) ?? 0, generation));
    this.pendingFloors.set(tx, m);
  }

  /**
   * To be called by whoever opened records on its own transaction, after that transaction has ended (committed or rolled back) and before it answers: every
   * record that opened above its floor gets its floor raised, best effort, never lowering. Does nothing when no open found a record behind its floor.
   */
  async settleFloors(tx: object): Promise<void> {
    const m = this.pendingFloors.get(tx);
    if (!m) return;
    this.pendingFloors.delete(tx);
    for (const [handle, generation] of m) await this.raiseFloorAfterCommit(handle as PersonHandle, generation);
  }

  /**
   * A row, the key and the floor, read in one window (the row held `for share`, or `for update` by the caller). `null` for no row, after the same keyring
   * read `equalWork` does, so a handle whose row was deleted issues the statements of an unknown one (REQ-SEC-062 item 5, Cass N-A1).
   */
  private async readWindow(tx: PoolClient, handle: PersonHandle, lock: "share" | "update"): Promise<{ row: RecordRow; kf: KeyAndFloor } | null> {
    const row = await this.lockedRow(tx, handle, lock);
    if (!row) {
      await this.keyAndFloor(handle, 1);
      return null;
    }
    if (lock === "share") await this.d.step?.("after_row_read");
    return { row, kf: await this.keyAndFloor(handle, row.person_key_version) };
  }

  /**
   * Opens the record of one account. Every open reads the row `for share` and the person key and floor before the lock is released (Cass I1). With `tx` it
   * runs on the caller's transaction, which keeps the share lock until it ends (the sign-in second step and step-up pass one, so a removal that holds the
   * row `for update` is serialised against the verification, Cass PB1); without, it uses its own short one, and a record above its floor then raises the
   * floor before the answer (F6). A person with no row, a key that does not exist and a record below its floor are all `unreadable`.
   */
  async openRecord(handle: PersonHandle, opts: { tx?: PoolClient; lock?: "none" | "share" | "update" } = {}): Promise<OpenOutcome> {
    const lock = opts.lock === "update" ? "update" : "share";
    const own = opts.tx === undefined ? await this.d.pool.connect() : null;
    const tx = opts.tx ?? own;
    if (!tx) throw new Error("no connection");
    let window: { row: RecordRow; kf: KeyAndFloor } | null;
    try {
      if (own) await own.query("begin");
      window = await this.readWindow(tx, handle, lock);
    } catch (e) {
      if (e instanceof Away) return { kind: "unavailable" };
      throw e;
    } finally {
      if (own) await rollbackAndRelease(own);
    }
    if (!window) {
      await this.alert(handle, "missing_record");
      return { kind: "unreadable" };
    }
    try {
      const res = this.openRow(handle, window.row, window.kf, parseRecord);
      if (!("record" in res)) {
        await this.alert(handle, res.reason);
        return { kind: "unreadable" };
      }
      // A record above its floor: a raise after a commit failed or has not run yet. The floor catches up before the answer, never lowering and never failing the open
      // (REQ-CRYPT-128 item 6). On the caller's transaction the raise waits for the end of that transaction (no keyring write under a row lock): the caller then
      // runs `settleFloors` before it answers.
      if (window.kf && res.record.generation > window.kf.floor) {
        if (own) await this.raiseFloorAfterCommit(handle, res.record.generation);
        else this.deferFloor(opts.tx as PoolClient, handle, res.record.generation);
      }
      return { kind: "ok", record: res.record };
    } catch (e) {
      if (e instanceof Away) return { kind: "unavailable" };
      throw e;
    }
  }

  /**
   * Opens the records of several accounts for a page that names many people: one keyring read for all their keys and floors, then every row on one
   * connection, with no row lock. The floors are read before the rows, so a change that commits in between leaves a record above its floor, never below it.
   * Whatever does not open here is opened again by `openRecord`, which decides and alerts. An item store failure is thrown.
   * For names only: never for a sign-in or a factor check, which need the row lock of `openRecord`.
   */
  async openRecords(handles: readonly PersonHandle[]): Promise<Map<PersonHandle, OpenOutcome>> {
    const people = [...new Set(handles)];
    const out = new Map<PersonHandle, OpenOutcome>();
    if (people.length === 0) return out;
    try {
      const keys = await this.keysAndFloors(people);
      const rows = new Map<PersonHandle, RecordRow>();
      const tx = await this.d.pool.connect();
      try {
        await tx.query("begin");
        for (const handle of people) {
          const row = await this.selectRow(tx, handle, "");
          if (row) rows.set(handle, row);
        }
      } finally {
        await rollbackAndRelease(tx);
      }
      for (const handle of people) {
        const row = rows.get(handle);
        const kf = row && keys.get(`${handle} ${row.person_key_version}`);
        const res = row && kf ? this.openRow(handle, row, kf, parseRecord) : null;
        if (!kf || !res || !("record" in res)) {
          out.set(handle, await this.openRecord(handle));
          continue;
        }
        if (res.record.generation > kf.floor) await this.raiseFloorAfterCommit(handle, res.record.generation);
        out.set(handle, { kind: "ok", record: res.record });
      }
    } catch (e) {
      if (e instanceof Away) return new Map(people.map((h) => [h, { kind: "unavailable" }]));
      throw e;
    }
    return out;
  }

  /**
   * Slice 2d: the handle the `builtin-cred` entry of a credential maps to, or null (REQ-CRYPT-111 item 2). A keyring read only, made before any item-store
   * lock. Throws `CredentialIdInvalid` for an ID that is not one canonical base64url text, and the key service's or the keyring's error on an outage.
   */
  async credentialHolder(credentialId: string): Promise<PersonHandle | null> {
    if (!this.d.keys.serving()) throw new KeyServiceUnavailable();
    return (await this.d.ring.findLookupEntry(credentialMac(this.d.keys, credentialId))) as PersonHandle | null;
  }

  /** Raises the content-free alert for a record whose name is not the one its lookup entry was found by (sign-in, REQ-CRYPT-111 item 5). Never throws. */
  async reportNameMismatch(handle: PersonHandle): Promise<void> {
    await this.alert(handle, "name_mismatch");
  }

  /**
   * The reads a sign-in of an unknown name does in place of opening a record: the keyring read of a person key and floor, and the select of a record
   * row, both for a random handle, in the same short transaction shape as `openRecord` (REQ-SEC-062 item 5: the same storage work for an unknown name as
   * for a known one). Raises nothing and returns nothing; a failure of either is an outage and is reported as `unavailable`. A known name's open checks that the
   * key service still serves when it unwraps the person key, after its transaction has ended; this has no key to unwrap, so it checks once its own
   * transaction has ended, and the two answer the same when the service stops serving during the read.
   */
  async equalWork(on?: { tx: PoolClient; handle: PersonHandle }): Promise<"ok" | "unavailable"> {
    // Slice 2d (Kai I4 item 5, Cass I1): with `on`, the reads run on the caller's transaction for the caller's random handle, in the order an open on that
    // transaction runs them (record row for share, then the key and floor), so a passkey sign-in of an unknown credential issues the statements of a known one.
    const handle = on?.handle ?? (randomBytes(16).toString("hex") as PersonHandle);
    const tx = on?.tx ?? (await this.d.pool.connect());
    try {
      if (!on) await tx.query("begin");
      await this.lockedRow(tx, handle, "share");
      await this.keyAndFloor(handle, 1);
    } catch (e) {
      if (e instanceof Away) return "unavailable";
      throw e;
    } finally {
      if (!on) await rollbackAndRelease(tx);
    }
    return this.d.keys.serving() ? "ok" : "unavailable";
  }

  /**
   * The one-time upgrade's view of a row: no row, a record of format 1 (the 2b shape) or 2, one that does not open, or an outage. Only `src/upgrade/` calls
   * this; the serving store never accepts format 1 (the gate guarantees the sealed directory marker before anything serves).
   */
  async openForUpgrade(handle: PersonHandle, opts: { tx?: PoolClient } = {}): Promise<UpgradeOpenOutcome> {
    const own = opts.tx === undefined ? await this.d.pool.connect() : null;
    const tx = opts.tx ?? own;
    if (!tx) throw new Error("no connection");
    let window: { row: RecordRow; kf: KeyAndFloor } | null;
    try {
      if (own) await own.query("begin");
      window = await this.readWindow(tx, handle, "share");
    } catch (e) {
      if (e instanceof Away) return { kind: "unavailable" };
      throw e;
    } finally {
      if (own) await rollbackAndRelease(own);
    }
    if (!window) return { kind: "none" };
    try {
      const v2 = this.openRow(handle, window.row, window.kf, parseRecord);
      if ("record" in v2) return { kind: "v2", record: v2.record };
      if (v2.reason !== "bad_person_record") {
        await this.alert(handle, v2.reason);
        return { kind: "unreadable" };
      }
      // Not a format 2 shape that matches its row: it may be format 1, which opens under the same key and AAD.
      const v1 = this.openRow(handle, window.row, window.kf, parseRecordV1);
      if ("record" in v1) return { kind: "v1", record: v1.record, generation: v1.record.generation };
      await this.alert(handle, v1.reason);
      return { kind: "unreadable" };
    } catch (e) {
      if (e instanceof Away) return { kind: "unavailable" };
      throw e;
    }
  }

  /**
   * The one-time upgrade's write of one account's record (REQ-CRYPT-129 item 4), through the code that seals every other record: the person and record rows
   * are locked, the existing value (no row, format 1 or format 2) is opened, `decide` returns the format 2 record to write, `"same"` (already as wanted) or
   * `"conflict"` (a format 2 record with another name or hash: never changed). The new generation is the old one plus one (1 for no row), the floor is
   * raised after the commit, also for `"same"`. Only `src/upgrade/` calls this.
   */
  async upgradeRecord(
    handle: PersonHandle,
    decide: (found: { kind: "none" } | { kind: "v1"; record: PersonRecordV1 } | { kind: "v2"; record: PersonRecord }) => PersonRecord | "same" | "conflict",
  ): Promise<{ kind: "written" | "same"; generation: number } | { kind: "conflict" } | { kind: "unavailable" } | { kind: "unreadable" }> {
    if (!this.d.keys.serving()) return { kind: "unavailable" };
    const tx = await this.d.pool.connect();
    let done = false;
    try {
      await tx.query("begin");
      const person = await tx.query("select 1 from persons where person_handle = $1 for update", [handle]);
      if (person.rows.length === 0) throw new Error("no such person");
      const row = await this.lockedRow(tx, handle, "update");
      let found: { kind: "none" } | { kind: "v1"; record: PersonRecordV1 } | { kind: "v2"; record: PersonRecord } = { kind: "none" };
      if (!row && (await this.d.ring.floorOf(handle)) > 0) {
        // No row, but a floor above 0: the record existed and was removed. That is a record that fails to open, never an account that had none (Sol S1).
        await tx.query("rollback");
        done = true;
        await this.alert(handle, "bad_person_record");
        return { kind: "unreadable" };
      }
      if (row) {
        const kf = await this.keyAndFloor(handle, row.person_key_version);
        const v2 = this.openRow(handle, row, kf, parseRecord);
        if ("record" in v2) found = { kind: "v2", record: v2.record };
        else {
          const v1 = v2.reason === "bad_person_record" ? this.openRow(handle, row, kf, parseRecordV1) : v2;
          if (!("record" in v1)) {
            await tx.query("rollback");
            done = true;
            await this.alert(handle, v1.reason);
            return { kind: "unreadable" };
          }
          found = { kind: "v1", record: v1.record };
        }
      }
      const out = decide(found);
      if (out === "conflict") {
        await tx.query("rollback");
        done = true;
        return { kind: "conflict" };
      }
      if (out === "same") {
        await tx.query("rollback");
        done = true;
        const g = found.kind === "none" ? 0 : found.record.generation;
        await this.raiseFloorAfterCommit(handle, g);
        return { kind: "same", generation: g };
      }
      const current = await this.keyAndFloor(handle);
      if (!current) throw new Error("no person key for the upgrade of a record");
      const sealKey = personRecordKey(unwrapPersonKey(this.d.keys, current.key));
      const next = row ? Number(row.generation) + 1 : 1;
      out.generation = next;
      const plain = encodeRecord(out);
      let sealed: Buffer;
      try {
        sealed = seal(sealKey, recordKeyId(current.key.version), plain, recordAad(this.d.keys.currentOrgId, handle, current.key.version));
      } finally {
        plain.fill(0);
      }
      if (row) await tx.query("update account_records set person_key_version = $2, generation = $3, sealed = $4, updated_at = now() where person_handle = $1", [handle, current.key.version, next, sealed]);
      else await tx.query("insert into account_records (person_handle, person_key_version, generation, sealed) values ($1, $2, $3, $4)", [handle, current.key.version, next, sealed]);
      await tx.query("commit");
      done = true;
      await this.raiseFloorAfterCommit(handle, next, "after_commit_before_floor");
      return { kind: "written", generation: next };
    } catch (e) {
      if (e instanceof Away) return { kind: "unavailable" };
      throw e;
    } finally {
      await rollbackAndRelease(tx, done);
    }
  }

  /**
   * Runs `fn` on a transaction that holds the person row `for share`, the lock that a factor removal and a password change (`changeRecord`, `for update`)
   * cannot be taken against: what `fn` reads of the account is as it stands while it runs (the lock order of `src/db/lock-order.ts`: persons first).
   * It commits when `fn` returns and rolls back when it throws.
   */
  async withPersonShare<T>(handle: PersonHandle, fn: (tx: PoolClient) => Promise<T>): Promise<T> {
    const tx = await this.d.pool.connect();
    let done = false;
    try {
      await tx.query("begin");
      await tx.query("select 1 from persons where person_handle = $1 for share", [handle]);
      const out = await fn(tx);
      await tx.query("commit");
      done = true;
      return out;
    } finally {
      await rollbackAndRelease(tx, done);
      await this.settleFloors(tx);
    }
  }

  /**
   * Writes the record of a new account at generation 1, on the caller's transaction (REQ-CRYPT-129 item 10). The person key already exists (the caller made
   * it first, keyring before item store, so this issues no keyring write under a lock). The caller raises the floor to 1 after it commits, with
   * `raiseFloorAfterCommit`. A second record for one person is a primary key violation.
   */
  async createRecord(handle: PersonHandle, init: NewRecordInit, tx: PoolClient): Promise<void> {
    const pk = await this.d.ring.getPersonKey(handle);
    if (!pk) throw new Error("no person key for a new record");
    const key = personRecordKey(unwrapPersonKey(this.d.keys, pk));
    const plain = encodeRecord(newRecord(init, 1));
    let sealed: Buffer;
    try {
      sealed = seal(key, recordKeyId(pk.version), plain, recordAad(this.d.keys.currentOrgId, handle, pk.version));
    } finally {
      plain.fill(0);
    }
    await tx.query("select set_config('witan.account', $1, true)", [handle]);
    await tx.query("insert into account_records (person_handle, person_key_version, generation, sealed) values ($1, $2, 1, $3)", [handle, pk.version, sealed]);
  }

  /**
   * The seal step's check (REQ-CRYPT-111 item 2): each added credential's entry maps to this handle. A keyring read under the row lock, which the lock order
   * allows. Throws `CredentialEntryMissing` (the change rolls back) or, for an outage, `Away`.
   */
  private async requireCredentialEntries(handle: PersonHandle, added: readonly string[]): Promise<void> {
    for (const id of added) {
      let found: string | null;
      try {
        found = await this.d.ring.findLookupEntry(credentialMac(this.d.keys, id));
      } catch (e) {
        if (e instanceof CredentialIdInvalid) throw new CredentialEntryMissing();
        throw this.outage(e);
      }
      if (found !== handle) throw new CredentialEntryMissing();
    }
  }

  /**
   * A binding's first step (REQ-CRYPT-111 item 2, Order across the two stores): inserts the credential's entry before the locked change that seals it.
   * `inserted` and `held` (the entry already maps to this handle: a retried registration) go on; `taken` (it maps to another handle, or the ID is not one
   * canonical ID) refuses before anything is written to the item store. An entry that is gone again between the insert that found it and the read (a
   * concurrent binding of the same ID that did not commit removed its own) is not another handle's: the insert is tried again, a bounded number of times,
   * and an entry that keeps vanishing refuses as `taken` (fails closed).
   */
  async claimCredentialEntry(handle: PersonHandle, credentialId: string): Promise<CredentialClaim> {
    let mac: Buffer;
    try {
      if (!this.d.keys.serving()) return "unavailable";
      mac = credentialMac(this.d.keys, credentialId);
      for (let attempt = 1; ; attempt++) {
        if ((await this.d.ring.insertLookupEntry(mac, handle)) === "inserted") break;
        const found = await this.d.ring.findLookupEntry(mac);
        if (found !== null || attempt >= CLAIM_INSERT_ATTEMPTS) return found === handle ? "held" : "taken";
      }
    } catch (e) {
      if (e instanceof CredentialIdInvalid) return "taken";
      if (this.outage(e) instanceof Away) return "unavailable";
      throw e;
    }
    try {
      await this.d.step?.("after_cred_entry_insert");
    } catch (e) {
      await this.removeCredentialEntries(handle, [credentialId], false);
      throw e;
    }
    return "inserted";
  }

  /**
   * Takes the credential locks of `ids` on `tx`, in ascending key order so two paths that take several never wait for each other. Throws
   * `CredentialIdInvalid` for an ID that is not one canonical ID, and the key service's error on an outage.
   */
  private async lockCredentials(tx: PoolClient, ids: readonly string[]): Promise<void> {
    const keys = [...new Set(ids.map((id) => credentialMac(this.d.keys, id).readInt32BE(0)))].sort((a, b) => a - b);
    for (const key of keys) await tx.query(`select pg_advisory_xact_lock(${CREDENTIAL_LOCK_CLASS}, $1)`, [key]);
  }

  /**
   * Removes the entries of credentials the record no longer holds, after the transaction that removed them has committed (REQ-CRYPT-111 item 2), or after
   * a binding whose entry this call inserted did not commit (Cass N7). The record is opened again first and an ID it holds again keeps its entry (Kai N3); a
   * record that does not open keeps every entry (a stale entry answers as an unknown credential, #280 item 1). The re-read and the delete run under the
   * credential locks (Rex 2): a binding of one of these IDs either committed before the re-read, which then sees it, or waits for the delete and its seal
   * step finds no entry (`CredentialEntryMissing`, so it claims the entry again). The delete removes an entry only at the revision read under the locks
   * before the re-read: if this connection dies while the delete is in flight, the lock goes with it, and a binding that then takes the lock renews the
   * revision before it seals, so the late delete removes nothing (Rex 2, round 3). Best effort: a failure is logged with a fixed phrase and a failure class,
   * and never thrown. The only remover of credential entries outside `src/directory/` (a scan test pins it).
   */
  async removeCredentialEntries(handle: PersonHandle, ids: readonly string[], hook = true): Promise<void> {
    if (ids.length === 0) return;
    let tx: PoolClient | undefined;
    let done = false;
    try {
      if (hook) await this.d.step?.("after_commit_before_entry_removal");
      tx = await this.d.pool.connect();
      await tx.query("begin");
      await this.lockCredentials(tx, ids);
      const revisions = new Map<string, string | null>();
      for (const id of ids) revisions.set(id, await this.d.ring.lookupEntryRevision(credentialMac(this.d.keys, id), handle));
      // The re-read holds the record row for share; rolling back to the savepoint releases that row lock before the keyring writes below (lock order rule
      // 7), and keeps the credential locks.
      await tx.query("savepoint entry_recheck");
      const now = await this.openRecord(handle, { tx });
      await tx.query("rollback to savepoint entry_recheck");
      if (now.kind !== "ok") {
        this.d.log?.(`credential entry not removed: record ${now.kind}`);
        return;
      }
      const held = new Set(credentialIds(now.record));
      for (const id of ids) {
        const revision = revisions.get(id);
        if (!held.has(id) && revision) await this.d.ring.removeLookupEntry(credentialMac(this.d.keys, id), handle, revision);
      }
      await tx.query("commit");
      done = true;
    } catch (e) {
      this.d.log?.(`credential entry not removed: ${failureClass(e)}`);
    } finally {
      if (tx) {
        await rollbackAndRelease(tx, done);
        await this.settleFloors(tx);
      }
    }
  }

  /**
   * Reads, changes and seals the record again in one transaction with the person and record rows locked (REQ-CRYPT-111 item 1, 5). `mutate` receives the
   * plaintext to change in place and the transaction, so the caller's own writes (audit record, notice, session revocation) commit or roll back with the
   * change; a throw rolls everything back. A person with no record row is `unreadable`: the row holds the name and the password hash, and a deleted row
   * is never read as an account with nothing in it. The floor is raised after the commit.
   */
  async changeRecord<T>(
    handle: PersonHandle,
    mutate: (record: PersonRecord, tx: PoolClient) => Promise<T> | T,
    audited?: ChangeAudit<T>,
    opts: ChangeOptions = {},
  ): Promise<ChangeOutcome<T>> {
    if (!audited) return this.changeOnce(handle, mutate, undefined, opts);
    return withAuditRetries(() => this.changeOnce(handle, mutate, audited, opts));
  }

  /**
   * The locked read, change and seal of one person record on the caller's transaction (REQ-CRYPT-111 item 1, REQ-CRYPT-128 item 1): the `persons` row and
   * the record row `for update`, open, `mutate`, seal at generation n + 1. The caller commits or rolls back. Floors go to `collector`, never to the
   * keyring under the row locks: the opened generation n, when above its floor, to `catchUps` (raised on every exit, REQ-CRYPT-128 item 6); the sealed
   * n + 1 to `sealed` (raised only after a commit, item 5). A record that fails to open is alerted and answered `unreadable`; an outage `unavailable`;
   * in both cases nothing was written, and the caller ends its transaction. A throw of `mutate` passes through. Slice 2d: a credential the change adds
   * must already have its entry for this handle (`CredentialEntryMissing` otherwise, thrown); the entries of credentials it removes go after the commit,
   * through `collector.afterCommit` (REQ-CRYPT-111 item 2). A change that binds a credential takes its credential lock before this, through `changeRecord`.
   */
  async changeWithin<T>(
    tx: PoolClient,
    handle: PersonHandle,
    mutate: (record: PersonRecord, tx: PoolClient) => Promise<T> | T,
    collector: FloorCollector,
    opts: { savepoint?: string } = {},
  ): Promise<{ kind: "ok"; record: PersonRecord; value: T } | { kind: "unavailable" } | { kind: "unreadable" }> {
    try {
      if (!this.d.keys.serving()) return { kind: "unavailable" };
      // Lock order: persons, then account_records.
      const person = await tx.query("select 1 from persons where person_handle = $1 for update", [handle]);
      if (person.rows.length === 0) throw new Error("no such person");
      const row = await this.lockedRow(tx, handle, "update");
      if (!row) {
        await this.alert(handle, "missing_record");
        return { kind: "unreadable" };
      }
      // The current person key (the highest version) seals the new value; the row's own version opens the old one. One statement in the usual case.
      const current = await this.keyAndFloor(handle);
      const kf = current && current.key.version === row.person_key_version ? current : await this.keyAndFloor(handle, row.person_key_version);
      const res = this.openRow(handle, row, kf, parseRecord);
      if (!("record" in res)) {
        await this.alert(handle, res.reason);
        return { kind: "unreadable" };
      }
      const record = res.record;
      if (kf && record.generation > kf.floor) collector.catchUp(handle, record.generation);
      let sealKey;
      try {
        // `current` is non-null: `kf` was read for the same person and found a key.
        sealKey = personRecordKey(unwrapPersonKey(this.d.keys, (current as NonNullable<KeyAndFloor>).key));
      } catch (e) {
        // A person key wrap that does not open is tampering in the keyring: the same alert and answer as the read path, not a server error.
        if (e instanceof CryptoError) {
          await this.alert(handle, e.reason);
          return { kind: "unreadable" };
        }
        throw this.outage(e);
      }
      const sealVersion = (current as NonNullable<KeyAndFloor>).key.version;
      // A pending secret that has expired is dropped by the next change (Cass PN4).
      if (record.pendingTotp && Date.parse(record.pendingTotp.expiresAt) <= this.d.clock.now().getTime()) record.pendingTotp = null;
      if (opts.savepoint) await tx.query(`savepoint ${opts.savepoint}`);
      // Snapshot before `mutate`, which changes the record in place (Cass N1): entries follow the credentials by ID, not by reference.
      const idsBefore = new Set(credentialIds(record));
      const value = await mutate(record, tx);
      const idsAfter = new Set(credentialIds(record));
      // REQ-CRYPT-111 item 2 (Order across the two stores): a credential this change adds commits only when its entry already maps to this handle.
      await this.requireCredentialEntries(handle, [...idsAfter].filter((id) => !idsBefore.has(id)));
      const removedIds = [...idsBefore].filter((id) => !idsAfter.has(id));
      const next = Number(row.generation) + 1;
      record.generation = next;
      // The encoded record holds every secret of the record in plaintext: it is cleared as soon as it is sealed (Cass N1). The strings of the opened
      // record cannot be cleared; see `record.ts`.
      const plain = encodeRecord(record);
      let sealed: Buffer;
      try {
        sealed = seal(sealKey, recordKeyId(sealVersion), plain, recordAad(this.d.keys.currentOrgId, handle, sealVersion));
      } finally {
        plain.fill(0);
      }
      await tx.query("update account_records set person_key_version = $2, generation = $3, sealed = $4, updated_at = now() where person_handle = $1", [handle, sealVersion, next, sealed]);
      collector.sealed.set(handle, next);
      // The entries of removed credentials go once the commit is known to have succeeded and the row locks are released (Cass N1, N2; rule 7).
      if (removedIds.length > 0) collector.afterCommit.push(() => this.removeCredentialEntries(handle, removedIds));
      return { kind: "ok", record, value };
    } catch (e) {
      if (e instanceof Away) return { kind: "unavailable" };
      throw e;
    }
  }

  /** Raises every catch-up floor of a collector (REQ-CRYPT-128 item 6), on any exit, after the transaction ended. Never throws. */
  async raiseCatchUps(collector: FloorCollector): Promise<void> {
    for (const [handle, generation] of collector.catchUps) await this.raiseFloorAfterCommit(handle, generation);
    collector.catchUps.clear();
  }

  /** Raises the floor of every newly sealed generation (REQ-CRYPT-128 item 5). Only after a commit; never on a rollback or an unknown outcome. */
  async raiseSealed(collector: FloorCollector): Promise<void> {
    for (const [handle, generation] of collector.sealed) {
      await this.raiseFloorAfterCommit(handle, generation, "after_commit_before_floor");
      // The committed n + 1 is above the opened n: no catch-up is left to do for this record.
      collector.catchUps.delete(handle);
    }
  }

  private async changeOnce<T>(
    handle: PersonHandle,
    mutate: (record: PersonRecord, tx: PoolClient) => Promise<T> | T,
    audited: ChangeAudit<T> | undefined,
    opts: ChangeOptions,
  ): Promise<ChangeOutcome<T>> {
    if (!this.d.keys.serving()) return { kind: "unavailable" };
    // Read before the transaction takes any snapshot of its own; `AuditUnavailable` here means the change failed with no effect.
    const floorRead = audited ? await audited.audit.beginFloor() : undefined;
    const tx = await this.d.pool.connect();
    let done = false;
    let head: AppendedHead | undefined;
    // Whatever the exit (a commit, a rollback by `mutate`, a throw), the opened generation's floor catches up after the transaction ends and before the
    // caller answers (REQ-CRYPT-128 item 6; BP-43); the sealed generation is raised only after the commit.
    const collector = new FloorCollector();
    // The steps only a commit known to have succeeded with the `ok` outcome may run (the entries of removed credentials): run once the connection is
    // back in the pool (Cass N1, N2). A `deferred` exit committed something else, and a commit that threw may not have happened.
    let afterRelease: Array<() => Promise<void>> = [];
    try {
      await tx.query("begin");
      // Lock order: the credential locks of the IDs this change binds (Rex 2), then persons, then account_records. Under the locks and before any row
      // lock (rule 7), each bound entry gets a new revision, so a cleanup's delete in flight from before the lock was ours removes nothing (Rex 2, round 3).
      if (opts.binds && opts.binds.length > 0) {
        try {
          await this.lockCredentials(tx, opts.binds);
          for (const id of opts.binds) await this.d.ring.renewLookupEntry(credentialMac(this.d.keys, id), handle);
        } catch (e) {
          throw this.outage(e);
        }
      }
      const changed = await this.changeWithin(tx, handle, mutate, collector, audited?.deferOnRefusal ? { savepoint: "change_record" } : {});
      if (changed.kind !== "ok") return changed;
      const { record, value } = changed;
      // The last statement of the change on the client: nothing but the commit may follow (the interface refuses it).
      // An action that has nothing to record (a pending secret is not a binding) commits without an audit record.
      const entries = audited && floorRead ? ([] as AuditEntry[]).concat(audited.entries(value, record)) : [];
      if (audited && floorRead && entries.length > 0) {
        try {
          head = await audited.audit.append(tx, floorRead, entries);
        } catch (e) {
          const instead = audited.deferOnRefusal?.(value);
          if (!instead) throw e;
          await tx.query("rollback to savepoint change_record");
          collector.sealed.clear();
          await instead(tx);
          await tx.query("commit");
          done = true;
          return { kind: "deferred", value };
        }
      }
      await tx.query("commit");
      done = true;
      // The locks are released by the commit; the floor raise is its own short keyring statement after it, never inside the transaction.
      await this.raiseSealed(collector);
      afterRelease = collector.afterCommit.splice(0);
      if (head && audited) await audited.audit.afterCommit(head);
      return { kind: "ok", record, value };
    } catch (e) {
      if (e instanceof Away) return { kind: "unavailable" };
      throw e;
    } finally {
      await rollbackAndRelease(tx, done);
      await this.raiseCatchUps(collector);
      for (const step of afterRelease) await step();
    }
  }
}

/**
 * The floors of the records one transaction opened or sealed, and the steps only its commit may run (Cass R2-I1). `catchUps`: generations opened and
 * authenticated above their floor, raised on every exit. `sealed`: the new generations n + 1, raised only after a successful commit. `afterCommit`: steps
 * that must not run under the transaction's row locks or on a rollback (a keyring statement, a lookup entry removal); they run after the sealed raises.
 */
export class FloorCollector {
  readonly catchUps = new Map<PersonHandle, number>();
  readonly sealed = new Map<PersonHandle, number>();
  readonly afterCommit: Array<() => Promise<void>> = [];

  catchUp(handle: PersonHandle, generation: number): void {
    this.catchUps.set(handle, Math.max(this.catchUps.get(handle) ?? 0, generation));
  }
}
