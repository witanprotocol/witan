// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The sealed person record store (REQ-CRYPT-111 items 1 and 5, REQ-CRYPT-013, 022, 121). The only code that opens or seals the record.
//
// Every change reads, changes and seals the record again in one item-store transaction with the record row locked, so no change is lost. Lock order
// (one for the whole server, plan Task 2): the `persons` row, then the `account_records` row, then whatever the caller's own writes lock.
//
// A result is tagged, and every caller handles every tag:
//   ok          the record opened (or, for `changeRecord`, was changed)
//   none        no row at all: the person has no factors (the only "no record" that means "no factor", R16 and OI-28)
//   unavailable the key service is not serving or the keyring did not answer: an outage, no integrity alert (REQ-CRYPT-034)
//   unreadable  it failed to open, has an unknown format, a wrong generation or a bad shape: a content-free integrity alert, once per instance and period
// `unavailable` and `unreadable` both refuse. Neither is ever read as `none`; no code under accounts/ may map one to the other (a test greps for it).
//
// No rollback or deletion detection in 2b: a database writer who puts back an earlier sealed copy of the record, or deletes the row, is not detected
// (residual risk R16, section 1.3 item 10, OI-28 option B). The `generation` that the plaintext and the row both carry is what the 2c floor will
// compare in the keyring; until then it only detects a half-copied record.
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
import { personKeyFor, unwrapPersonKey } from "../items/sealing.js";
import type { KeyringStore } from "../keyring/store.js";
import { withAuditRetries, type AuditEntry } from "../audit/index.js";
import type { Audit, AppendedHead } from "../audit/index.js";
import { emptyRecord, encodeRecord, parseRecord, type PersonRecord } from "./record.js";

export type OpenOutcome = { kind: "ok"; record: PersonRecord } | { kind: "none" } | { kind: "unavailable" } | { kind: "unreadable" };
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

export interface AccountRecordDeps {
  /** The app role's item-store pool. */
  pool: Pool;
  keys: KeyService;
  ring: KeyringStore;
  clock: Clock;
  /** Records an integrity failure content-free (`makeIntegrityReporter`). Never throws. */
  report: (reason: IntegrityReason, keyId: string) => Promise<void>;
  /** The operator log: one content-free line (a fixed phrase and a failure class) when an open fails for a reason that is not the record. */
  log?: (message: string) => void;
}

const recordKeyId = (v: number): string => `person-record_${v}`;
const recordAad = (orgId: string, handle: PersonHandle, personKeyVersion: number): Buffer =>
  aad("person_record", { org_id: orgId, person_handle: handle, field: "account", person_key_version: personKeyVersion });

interface RecordRow {
  person_key_version: number;
  generation: string;
  sealed: Buffer;
}

/** A failure that is the key service or keyring being away, not a record that is wrong. */
class Away extends Error {}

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
    // The key ID is constant: neither the alert row nor the key log may carry the person handle (they are not purged at erasure).
    await this.d.report(reason, "person-record");
  }

  /** Opens the sealed value of one row. Throws `Away` for an outage; a record that does not open comes back as a reason (the caller alerts). */
  private async openRow(handle: PersonHandle, row: RecordRow): Promise<{ record: PersonRecord } | { reason: IntegrityReason }> {
    let personKey;
    try {
      if (!this.d.keys.serving()) throw new Away();
      const rec = await this.d.ring.getPersonKey(handle, row.person_key_version);
      if (!rec) return { reason: "missing_person_key" };
      personKey = rec;
    } catch (e) {
      throw this.outage(e);
    }
    try {
      const subkey = personRecordKey(unwrapPersonKey(this.d.keys, personKey));
      const plain = open(subkey, row.sealed, recordAad(this.d.keys.currentOrgId, handle, row.person_key_version), recordKeyId(row.person_key_version));
      const rec = parseRecord(plain);
      plain.fill(0);
      if (!rec || rec.generation !== Number(row.generation)) return { reason: "bad_person_record" };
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

  private async lockedRow(tx: PoolClient, handle: PersonHandle, lock: "none" | "share" | "update"): Promise<RecordRow | null> {
    await tx.query("select set_config('witan.account', $1, true)", [handle]);
    const suffix = lock === "none" ? "" : lock === "share" ? " for share" : " for update";
    const { rows } = await tx.query<RecordRow>(`select person_key_version, generation, sealed from account_records where person_handle = $1${suffix}`, [handle]);
    return rows[0] ?? null;
  }

  /**
   * Opens the record of one account. With `tx` it runs on the caller's transaction (the sign-in second step and step-up pass one, with the row
   * `for share`, so a removal that holds it `for update` is serialised against the verification, Cass PB1); without, it uses its own short one.
   */
  async openRecord(handle: PersonHandle, opts: { tx?: PoolClient; lock?: "none" | "share" | "update" } = {}): Promise<OpenOutcome> {
    const lock = opts.lock ?? "none";
    const own = opts.tx === undefined ? await this.d.pool.connect() : null;
    const tx = opts.tx ?? own;
    if (!tx) throw new Error("no connection");
    try {
      if (own) await own.query("begin");
      const row = await this.lockedRow(tx, handle, lock);
      if (!row) return { kind: "none" };
      const res = await this.openRow(handle, row);
      if ("record" in res) return { kind: "ok", record: res.record };
      await this.alert(handle, res.reason);
      return { kind: "unreadable" };
    } catch (e) {
      if (e instanceof Away) return { kind: "unavailable" };
      throw e;
    } finally {
      if (own) await rollbackAndRelease(own);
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
    }
  }

  /**
   * Reads, changes and seals the record again in one transaction with the person and record rows locked (REQ-CRYPT-111 item 1, 5). The person key
   * is created first, in the keyring, if the person never wrote (keyring first, then item store). `mutate` receives the plaintext to change in
   * place and the transaction, so the caller's own writes (audit record, notice, session revocation) commit or roll back with the change; a throw
   * rolls everything back. A record that does not yet exist is created from an empty one: that is a first binding (no row means no factors).
   */
  async changeRecord<T>(handle: PersonHandle, mutate: (record: PersonRecord, tx: PoolClient) => Promise<T> | T, audited?: ChangeAudit<T>): Promise<ChangeOutcome<T>> {
    if (!audited) return this.changeOnce(handle, mutate);
    return withAuditRetries(() => this.changeOnce(handle, mutate, audited));
  }

  private async changeOnce<T>(handle: PersonHandle, mutate: (record: PersonRecord, tx: PoolClient) => Promise<T> | T, audited?: ChangeAudit<T>): Promise<ChangeOutcome<T>> {
    let pk;
    try {
      if (!this.d.keys.serving()) return { kind: "unavailable" };
      pk = await personKeyFor(this.d.keys, this.d.ring, handle);
    } catch (e) {
      // A person key wrap that does not open is tampering in the keyring: the same alert and answer as the read path (`openRow`), not a server error.
      if (e instanceof CryptoError) {
        await this.alert(handle, e.reason);
        return { kind: "unreadable" };
      }
      const o = this.outage(e);
      if (o instanceof Away) return { kind: "unavailable" };
      throw o;
    }
    // Read before the transaction takes any snapshot of its own; `AuditUnavailable` here means the change failed with no effect.
    const floorRead = audited ? await audited.audit.beginFloor() : undefined;
    const tx = await this.d.pool.connect();
    let done = false;
    let head: AppendedHead | undefined;
    try {
      await tx.query("begin");
      // Lock order: persons, then account_records.
      const person = await tx.query("select 1 from persons where person_handle = $1 for update", [handle]);
      if (person.rows.length === 0) throw new Error("no such person");
      const row = await this.lockedRow(tx, handle, "update");
      let record: PersonRecord;
      if (row) {
        const res = await this.openRow(handle, row);
        if (!("record" in res)) {
          await tx.query("rollback");
          done = true;
          await this.alert(handle, res.reason);
          return { kind: "unreadable" };
        }
        record = res.record;
      } else {
        record = emptyRecord(0);
      }
      // A pending secret that has expired is dropped by the next change (Cass PN4).
      if (record.pendingTotp && Date.parse(record.pendingTotp.expiresAt) <= this.d.clock.now().getTime()) record.pendingTotp = null;
      if (audited?.deferOnRefusal) await tx.query("savepoint change_record");
      const value = await mutate(record, tx);
      const next = row ? Number(row.generation) + 1 : 1;
      record.generation = next;
      // The encoded record holds every secret of the record in plaintext: it is cleared as soon as it is sealed (Cass N1). The strings of the opened
      // record cannot be cleared; see `record.ts`.
      const plain = encodeRecord(record);
      let sealed: Buffer;
      try {
        sealed = seal(personRecordKey(pk.key), recordKeyId(pk.version), plain, recordAad(this.d.keys.currentOrgId, handle, pk.version));
      } finally {
        plain.fill(0);
      }
      if (row) {
        await tx.query("update account_records set person_key_version = $2, generation = $3, sealed = $4, updated_at = now() where person_handle = $1", [handle, pk.version, next, sealed]);
      } else {
        await tx.query("insert into account_records (person_handle, person_key_version, generation, sealed) values ($1, $2, $3, $4)", [handle, pk.version, next, sealed]);
      }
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
          await instead(tx);
          await tx.query("commit");
          done = true;
          return { kind: "deferred", value };
        }
      }
      await tx.query("commit");
      done = true;
      if (head && audited) await audited.audit.afterCommit(head);
      return { kind: "ok", record, value };
    } catch (e) {
      if (e instanceof Away) return { kind: "unavailable" };
      throw e;
    } finally {
      await rollbackAndRelease(tx, done);
    }
  }
}
