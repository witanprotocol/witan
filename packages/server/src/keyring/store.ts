// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import pg, { type PoolClient } from "pg";
import type { Config } from "../config.js";
import { surviveLostConnections } from "../db/lost-connection.js";
import type { WrapValues } from "../items/wrap-spec.js";
import type { ErasureEntry } from "./erasure-log.js";
import { writeKeyLog, type KeyLogEntry, type KeyLogRow } from "./key-log.js";

/** The only module that holds a keyring connection. */
export interface OrgKeyRecord {
  version: number;
  orgId: string;
  kekId: string;
  kekVersion: number;
  wrapped: Buffer;
  kcv: Buffer;
  createdAt: Date;
}

interface OrgKeyDbRow {
  version: number;
  org_id: string;
  kek_id: string;
  kek_version: number;
  wrapped: Buffer;
  kcv: Buffer;
  created_at: Date;
}

const toRecord = (r: OrgKeyDbRow): OrgKeyRecord => ({
  version: r.version,
  orgId: r.org_id,
  kekId: r.kek_id,
  kekVersion: r.kek_version,
  wrapped: r.wrapped,
  kcv: r.kcv,
  createdAt: r.created_at,
});

export interface SigningKeyRecord {
  kid: string;
  alg: string;
  publicJwk: Record<string, unknown>;
  /** Null once the private part is destroyed (REQ-CRYPT-123 item 2). */
  sealedPrivate: Buffer | null;
  orgKeyVersion: number;
  state: "current" | "retired" | "destroyed";
  createdAt: Date;
  /** When it left `current` (the database clock, R3-N1); null while current. */
  retiredAt?: Date | null;
  /**
   * Whether it may verify and be published (Cass R2-I2): `current`, or `retired` with its private part present and `retired_at` within the token lifetime
   * plus skew (20 minutes) by the database clock. Computed by the read, so no instance's own clock decides it.
   */
  usable?: boolean;
}

/** How long a retired signing key still verifies: the access token lifetime of REQ-SEC-008 and the clock skew (#277 item 4). */
export const RETIRED_KEY_SECONDS = 20 * 60;

/** Who changed a signing key, for the key log entry (REQ-CRYPT-114): an admin's handle or the local operator. */
export interface SigningKeyChange {
  actionId: string;
  actor: string;
  at: Date;
}

interface SigningKeyDbRow {
  kid: string;
  alg: string;
  public_jwk: Record<string, unknown>;
  sealed_private: Buffer | null;
  org_key_version: number;
  state: SigningKeyRecord["state"];
  created_at: Date;
  retired_at: Date | null;
  usable: boolean;
}

/** One person key, wrapped under the person key-wrapping key of `orgKeyVersion` (REQ-CRYPT-030). */
export interface PersonKeyRecord {
  handle: string;
  version: number;
  wrapped: Buffer;
  orgKeyVersion: number;
  wrapCount: number;
}

/**
 * One item data key wrap. `keyRef` is the person key version or the shared epoch; it is itself bound in the AAD (REQ-CRYPT-122). `values` are the
 * values the AAD binds, stored next to the bytes: used only to select among coexisting wraps and by the sweep, never to build an AAD.
 */
export interface DataKeyRecord {
  dekId: string;
  wrapKind: "person" | "shared";
  wrapped: Buffer;
  keyRef: number;
  aadLayout: number;
  values: WrapValues;
}

/** A stored wrap as the sweep sees it. */
export interface StoredWrap extends DataKeyRecord {
  wrapId: number;
  /** Seconds since the wrap was stored, on the database clock. */
  ageSeconds: number;
  /**
   * `created_at` as the database prints it, microseconds and zone included. A conditional removal compares this text back with `::timestamptz`: a JS
   * Date has only milliseconds, so the equality would never hold (Cass PI5).
   */
  createdAtText: string;
}

interface WrapDbRow {
  wrap_id: string;
  dek_id: string;
  wrap_kind: DataKeyRecord["wrapKind"];
  wrapped: Buffer;
  key_ref: number;
  aad_layout: number;
  writer_handle: string | null;
  scope_id: string | null;
  status_class: WrapValues["statusClass"];
  target_scope_id: string | null;
  age: string;
  created_at_text: string;
}

const WRAP_COLUMNS =
  "wrap_id, dek_id, wrap_kind, wrapped, key_ref, aad_layout, writer_handle, scope_id, status_class, target_scope_id, extract(epoch from now() - created_at) as age, created_at::text as created_at_text";

const toWrap = (r: WrapDbRow): StoredWrap => ({
  wrapId: Number(r.wrap_id),
  dekId: r.dek_id,
  wrapKind: r.wrap_kind,
  wrapped: r.wrapped,
  keyRef: r.key_ref,
  aadLayout: r.aad_layout,
  values: { writerHandle: r.writer_handle, scopeId: r.scope_id ?? "", statusClass: r.status_class, targetScopeId: r.target_scope_id },
  ageSeconds: Number(r.age),
  createdAtText: r.created_at_text,
});

export interface AuditEpochRow {
  epoch: number;
  orgKeyVersion: number;
}
export interface AuditFloorRow {
  orgId: string;
  epoch: number;
  seq: number;
  mac: Buffer;
  tag: Buffer;
  raisedAt: Date;
}
export interface AuditStartMarker {
  orgId: string;
  tag: Buffer;
}

/** A read audit period key, wrapped by the shared key of `epoch` (REQ-CRYPT-074). `week` is its Monday, `YYYY-MM-DD`. */
export interface ReadAuditKeyRecord {
  keyId: string;
  week: string;
  wrapped: Buffer;
  epoch: number;
}

/** Which wrapping key a new data key wrap is counted against (REQ-CRYPT-023). */
export type WrapCounter = { person: { handle: string; version: number } } | { epoch: number };

const KEYRING_LOCK = 7_340_002;
const SIGNING_KEY_LOCK = 7_340_003;
const READ_AUDIT_KEY_LOCK = 7_340_004;
const ERASURE_LOG_LOCK = 7_340_005;
/** A wrapping key is replaced before this many uses (REQ-CRYPT-023). */
const MAX_KEY_USES = 2 ** 31;

async function erasureEntries(db: Pick<PoolClient, "query">, form: "current" | "earlier" = "current"): Promise<ErasureEntry[]> {
  // A column that an earlier form does not have reads as "".
  const more = ["person", "admin", "counts", "history", "scope"].map((c) => `coalesce(${form === "current" ? c : `to_jsonb(l) ->> '${c}'`}, '') as ${c}`).join(", ");
  const { rows } = await db.query<Omit<ErasureEntry, "entry" | "time"> & { entry: string; at: Date }>(
    `select entry, kind, coalesce(version_id, '') as version_id, coalesce(dek_id, '') as dek_id, at, action_id, ${more} from erasure_log l order by entry`,
  );
  return rows.map(({ entry, at, ...r }) => ({ ...r, entry: Number(entry), time: at.toISOString() }));
}

export class KeyringStore {
  /** Called after a data key was destroyed and its entry in the erasure log is committed. It must return at once. */
  onErased: (() => void) | undefined;

  protected constructor(protected readonly pool: pg.Pool) {}

  static connect(url: string, opts: { max?: number } = {}): KeyringStore {
    const pool = new pg.Pool({ connectionString: url, max: opts.max ?? 4, connectionTimeoutMillis: 2000, statement_timeout: 10_000, query_timeout: 12_000 });
    surviveLostConnections(pool);
    return new KeyringStore(pool);
  }

  async close(): Promise<void> {
    await this.pool.end().catch(() => undefined);
  }

  /** The current (highest) org key record, or null when the keyring holds none. A query failure propagates as itself. */
  async getOrgKey(): Promise<OrgKeyRecord | null> {
    const { rows } = await this.pool.query<OrgKeyDbRow>("select * from org_keys order by version desc limit 1");
    return rows[0] ? toRecord(rows[0]) : null;
  }

  async allOrgKeyRows(): Promise<OrgKeyRecord[]> {
    const { rows } = await this.pool.query<OrgKeyDbRow>("select * from org_keys order by version");
    return rows.map(toRecord);
  }

  /** Any key besides the org key and its epoch registry: if one exists with no org key, the keyring is damaged (REQ-CRYPT-120 item 4). */
  async otherKeysExist(): Promise<boolean> {
    const { rows } = await this.pool.query<{ any: boolean }>(
      `select (exists (select 1 from person_keys) or exists (select 1 from item_data_keys) or exists (select 1 from signing_keys)) as any`,
    );
    if (rows[0]?.any === true) return true;
    // REQ-CRYPT-120 item 4: a lookup entry, a floor, the sealed directory marker or a read audit key without an org key is a lost keyring too. A keyring that has not run its
    // migration for them yet (the one-time upgrade checks a slice 2b keyring before any 2c migration) holds none.
    for (const table of ["builtin_lookup", "record_floors", "sealed_directory_marker", "read_audit_period_keys"]) {
      const present = await this.pool.query<{ t: string | null }>("select to_regclass($1) as t", [`public.${table}`]);
      if (present.rows[0]?.t && (await this.pool.query(`select 1 from ${table} limit 1`)).rowCount !== 0) return true;
    }
    return false;
  }

  /** The audit key epochs the keyring registers (REQ-AUD-031). */
  async auditEpochs(): Promise<AuditEpochRow[]> {
    const { rows } = await this.pool.query<{ epoch: number; org_key_version: number }>("select epoch, org_key_version from audit_epochs order by epoch");
    return rows.map((r) => ({ epoch: r.epoch, orgKeyVersion: r.org_key_version }));
  }

  /** The chain floor (REQ-AUD-032), or null when the keyring holds none. The tag is not checked here: the caller holds the key. */
  async auditFloor(): Promise<AuditFloorRow | null> {
    const { rows } = await this.pool.query<{ org_id: string; epoch: number; seq: string; mac: Buffer; tag: Buffer; raised_at: Date }>(
      "select org_id, epoch, seq, mac, tag, raised_at from audit_chain_floor",
    );
    const r = rows[0];
    return r ? { orgId: r.org_id, epoch: r.epoch, seq: Number(r.seq), mac: r.mac, tag: r.tag, raisedAt: r.raised_at } : null;
  }

  /** The start marker (REQ-AUD-025), or null. */
  async auditStartMarker(): Promise<AuditStartMarker | null> {
    const { rows } = await this.pool.query<{ org_id: string; tag: Buffer }>("select org_id, tag from audit_start_marker");
    const r = rows[0];
    return r ? { orgId: r.org_id, tag: r.tag } : null;
  }

  /**
   * Raises the chain floor through the definer function, which refuses a lower or equal `seq` and a missing floor (REQ-AUD-032). Returns whether it
   * moved. The only floor write the serving role holds.
   */
  async raiseAuditFloor(epoch: number, seq: number, mac: Uint8Array, tag: Uint8Array): Promise<boolean> {
    const { rows } = await this.pool.query<{ moved: boolean }>("select public.witan_audit_raise_floor($1, $2, $3, $4) as moved", [epoch, seq, Buffer.from(mac), Buffer.from(tag)]);
    return rows[0]?.moved === true;
  }

  /** Every signing key row, oldest first. The running server reads it through the app role's select grant. */
  async signingKeyRows(): Promise<SigningKeyRecord[]> {
    const { rows } = await this.pool.query<SigningKeyDbRow>(
      `select kid, alg, public_jwk, sealed_private, org_key_version, state, created_at, retired_at,
              coalesce(state = 'current' or (state = 'retired' and sealed_private is not null and retired_at > now() - make_interval(secs => $1)), false) as usable
         from signing_keys order by created_at, kid`,
      [RETIRED_KEY_SECONDS],
    );
    return rows.map((r) => ({
      kid: r.kid, alg: r.alg, publicJwk: r.public_jwk, sealedPrivate: r.sealed_private,
      orgKeyVersion: r.org_key_version, state: r.state, createdAt: r.created_at, retiredAt: r.retired_at, usable: r.usable,
    }));
  }

  /**
   * Rotates (REQ-ADM-071): in one transaction, the current key `expected` becomes `retired` (its time from the database clock) and `next` becomes current,
   * with the key log entries carrying the actor and the `action_id` (REQ-CRYPT-114). Throws when `expected` is no longer the current key.
   */
  async rotateSigningKey(expected: string, next: Omit<SigningKeyRecord, "createdAt" | "state">, change: SigningKeyChange): Promise<void> {
    await this.signingKeyTx(async (c) => {
      const cur = await c.query<{ kid: string }>("select kid from signing_keys where state = 'current' for update");
      if (cur.rows.length !== 1 || cur.rows[0]?.kid !== expected) throw new Error("the current signing key changed");
      await c.query("update signing_keys set state = 'retired', retired_at = now() where kid = $1", [expected]);
      await this.insertCurrent(c, next);
      const detail = { actor: change.actor };
      await writeKeyLog(c, { event: "signing_key_retired", at: change.at, keyId: expected, trigger: "rotate", actionId: change.actionId, detail });
      await writeKeyLog(c, { event: "signing_key_created", at: change.at, keyId: next.kid, trigger: "rotate", actionId: change.actionId, detail });
    });
  }

  /**
   * Revokes (REQ-ADM-071, REQ-SEC-065 item 2): in one transaction, `kid` becomes `destroyed` with its private part null, and when it was the current key
   * `next` becomes current. The key log entry holds the actor, the `action_id` and, for a revocation that rotated, the replacing key ID (REQ-CRYPT-114).
   * Throws when the key is gone or destroyed, or when it is current and no `next` is given.
   */
  async revokeSigningKey(kid: string, next: Omit<SigningKeyRecord, "createdAt" | "state"> | null, change: SigningKeyChange): Promise<{ wasCurrent: boolean }> {
    return this.signingKeyTx(async (c) => {
      const row = (await c.query<{ state: string }>("select state from signing_keys where kid = $1 for update", [kid])).rows[0];
      if (!row || row.state === "destroyed") throw new Error("the signing key is not live");
      const wasCurrent = row.state === "current";
      if (wasCurrent && !next) throw new Error("revoking the current signing key needs its replacement");
      await c.query("update signing_keys set state = 'destroyed', sealed_private = null, private_destroyed_at = $2 where kid = $1", [kid, change.at]);
      if (wasCurrent && next) await this.insertCurrent(c, next);
      const detail = { actor: change.actor, ...(wasCurrent && next ? { replacing_key_id: next.kid } : {}) };
      await writeKeyLog(c, { event: "signing_key_revoked", at: change.at, keyId: kid, trigger: "revoke", actionId: change.actionId, detail });
      if (wasCurrent && next) await writeKeyLog(c, { event: "signing_key_created", at: change.at, keyId: next.kid, trigger: "revoke", actionId: change.actionId, detail: { actor: change.actor } });
      return { wasCurrent };
    });
  }

  /** The scheduled destroy (#277 item 4): a retired key past its 20 minutes by the database clock loses its private part and leaves the set. */
  async destroyExpiredSigningKeys(at: Date): Promise<string[]> {
    return this.signingKeyTx(async (c) => {
      const { rows } = await c.query<{ kid: string }>(
        `update signing_keys set state = 'destroyed', sealed_private = null, private_destroyed_at = $2
          where state = 'retired' and retired_at <= now() - make_interval(secs => $1) returning kid`,
        [RETIRED_KEY_SECONDS, at],
      );
      for (const r of rows) await writeKeyLog(c, { event: "signing_key_destroyed", at, keyId: r.kid, trigger: "periodic", reason: "retired_expired" });
      return rows.map((r) => r.kid);
    });
  }

  private async insertCurrent(c: PoolClient, next: Omit<SigningKeyRecord, "createdAt" | "state">): Promise<void> {
    await c.query("insert into signing_keys (kid, alg, public_jwk, sealed_private, org_key_version, state) values ($1, $2, $3, $4, $5, 'current')", [
      next.kid,
      next.alg,
      JSON.stringify(next.publicJwk),
      next.sealedPrivate,
      next.orgKeyVersion,
    ]);
  }

  private async signingKeyTx<T>(work: (c: PoolClient) => Promise<T>): Promise<T> {
    const c = await this.pool.connect();
    let broken = false;
    try {
      await c.query("begin");
      await c.query("select pg_advisory_xact_lock($1)", [SIGNING_KEY_LOCK]);
      const out = await work(c);
      await c.query("commit");
      return out;
    } catch (err) {
      await c.query("rollback").catch(() => {
        broken = true;
      });
      throw err;
    } finally {
      c.release(broken);
    }
  }

  /** Inserts a current signing key unless one exists (two servers starting together create one). Returns whether this call created it. */
  async createSigningKeyIfNone(rec: Omit<SigningKeyRecord, "createdAt" | "state">, entries: KeyLogEntry[]): Promise<boolean> {
    const c = await this.pool.connect();
    try {
      await c.query("begin");
      await c.query("select pg_advisory_xact_lock($1)", [SIGNING_KEY_LOCK]);
      const { rows } = await c.query("select 1 from signing_keys where state = 'current' limit 1");
      if (rows.length > 0) {
        await c.query("rollback");
        return false;
      }
      await c.query(
        "insert into signing_keys (kid, alg, public_jwk, sealed_private, org_key_version, state) values ($1, $2, $3, $4, $5, 'current')",
        [rec.kid, rec.alg, JSON.stringify(rec.publicJwk), rec.sealedPrivate, rec.orgKeyVersion],
      );
      for (const e of entries) await writeKeyLog(c, e);
      await c.query("commit");
      return true;
    } catch (err) {
      await c.query("rollback").catch(() => undefined);
      throw err;
    } finally {
      c.release();
    }
  }

  /** The person's current (highest version) key record, or the given version; null when the person has none. */
  async getPersonKey(handle: string, version?: number): Promise<PersonKeyRecord | null> {
    const { rows } = await this.pool.query<{ person_handle: string; version: number; wrapped: Buffer; org_key_version: number; wrap_count: string }>(
      version === undefined
        ? "select person_handle, version, wrapped, org_key_version, wrap_count from person_keys where person_handle = $1 order by version desc limit 1"
        : "select person_handle, version, wrapped, org_key_version, wrap_count from person_keys where person_handle = $1 and version = $2",
      version === undefined ? [handle] : [handle, version],
    );
    const r = rows[0];
    return r ? { handle: r.person_handle, version: r.version, wrapped: r.wrapped, orgKeyVersion: r.org_key_version, wrapCount: Number(r.wrap_count) } : null;
  }

  /** Inserts a person key unless that version exists: two first writes at once leave one key, and the caller reads back the winner. */
  async insertPersonKey(
    rec: Pick<PersonKeyRecord, "handle" | "version" | "wrapped" | "orgKeyVersion">,
    created?: { at: Date; orgId: string; trigger: string; actionId?: string | undefined },
  ): Promise<void> {
    const sql = "insert into person_keys (person_handle, version, wrapped, org_key_version) values ($1, $2, $3, $4) on conflict do nothing";
    const values = [rec.handle, rec.version, rec.wrapped, rec.orgKeyVersion];
    if (!created) {
      await this.pool.query(sql, values);
      return;
    }
    // The key and its `created` entry commit together or not at all (REQ-CRYPT-044): a stop between them cannot leave a key that nothing records. A key that
    // already existed (the other of two first uses) writes no second entry.
    const c = await this.pool.connect();
    try {
      await c.query("begin");
      const made = await c.query(sql, values);
      if ((made.rowCount ?? 0) === 1) {
        await writeKeyLog(c, { event: "created", at: created.at, keyId: `person-key_${rec.version}`, orgId: created.orgId, trigger: created.trigger, actionId: created.actionId });
      }
      await c.query("commit");
    } catch (e) {
      await c.query("rollback").catch(() => undefined);
      throw e;
    } finally {
      c.release();
    }
  }

  /** The current shared key epoch, or null when the keyring registers none. */
  async currentSharedEpoch(): Promise<number | null> {
    const { rows } = await this.pool.query<{ epoch: number }>("select epoch from shared_epochs order by epoch desc limit 1");
    return rows[0]?.epoch ?? null;
  }

  /**
   * The wrap of this kind whose stored values equal `values` (REQ-CRYPT-122: the values come from the item row, and a value changed in the keyring
   * selects no wrap, or a wrap that then fails to open). Without `values`: any wrap of that kind, newest first (tests and tools, never an open).
   */
  async getDataKey(dekId: string, wrapKind: DataKeyRecord["wrapKind"], values?: WrapValues): Promise<StoredWrap | null> {
    const { rows } =
      values === undefined
        ? await this.pool.query<WrapDbRow>(`select ${WRAP_COLUMNS} from item_data_keys where dek_id = $1 and wrap_kind = $2 order by wrap_id desc limit 1`, [dekId, wrapKind])
        : await this.pool.query<WrapDbRow>(
            `select ${WRAP_COLUMNS} from item_data_keys where dek_id = $1 and wrap_kind = $2 and scope_id is not distinct from $3 and writer_handle is not distinct from $4
               and status_class is not distinct from $5 and target_scope_id is not distinct from $6 order by wrap_id desc limit 1`,
            [dekId, wrapKind, values.scopeId, values.writerHandle, values.statusClass, values.targetScopeId],
          );
    return rows[0] ? toWrap(rows[0]) : null;
  }

  /**
   * `getDataKey` for many versions in a few queries (final review, Cass I-F3): for each request, in order, the wrap of that kind whose stored values
   * equal the request's, newest first, or null. The same equality as `getDataKey`, evaluated by the database, so the AAD of an open still comes from
   * the item row alone.
   */
  async getDataKeys(requests: ReadonlyArray<{ dekId: string; wrapKind: DataKeyRecord["wrapKind"]; values: WrapValues }>): Promise<Array<StoredWrap | null>> {
    const out: Array<StoredWrap | null> = requests.map(() => null);
    const CHUNK = 500;
    for (let from = 0; from < requests.length; from += CHUNK) {
      const part = requests.slice(from, from + CHUNK);
      const { rows } = await this.pool.query<WrapDbRow & { idx: string }>(
        `select distinct on (r.idx) r.idx, k.wrap_id, k.dek_id, k.wrap_kind, k.wrapped, k.key_ref, k.aad_layout, k.writer_handle, k.scope_id, k.status_class,
                k.target_scope_id, extract(epoch from now() - k.created_at) as age, k.created_at::text as created_at_text
           from unnest($1::text[], $2::text[], $3::text[], $4::text[], $5::text[], $6::text[]) with ordinality as r(dek_id, wrap_kind, scope_id, writer_handle, status_class, target_scope_id, idx)
           join item_data_keys k on k.dek_id = r.dek_id and k.wrap_kind = r.wrap_kind and k.scope_id is not distinct from r.scope_id
            and k.writer_handle is not distinct from r.writer_handle and k.status_class is not distinct from r.status_class
            and k.target_scope_id is not distinct from r.target_scope_id
          order by r.idx, k.wrap_id desc`,
        [
          part.map((r) => r.dekId),
          part.map((r) => r.wrapKind),
          part.map((r) => r.values.scopeId),
          part.map((r) => r.values.writerHandle),
          part.map((r) => r.values.statusClass),
          part.map((r) => r.values.targetScopeId),
        ],
      );
      for (const row of rows) out[from + Number(row.idx) - 1] = toWrap(row);
    }
    return out;
  }

  /** Every key record (any version) of these persons in one query, for the wrap check of many versions. */
  async personKeysOf(handles: readonly string[]): Promise<PersonKeyRecord[]> {
    if (handles.length === 0) return [];
    const { rows } = await this.pool.query<{ person_handle: string; version: number; wrapped: Buffer; org_key_version: number; wrap_count: string }>(
      "select person_handle, version, wrapped, org_key_version, wrap_count from person_keys where person_handle = any($1::text[])",
      [[...handles]],
    );
    return rows.map((r) => ({ handle: r.person_handle, version: r.version, wrapped: r.wrapped, orgKeyVersion: r.org_key_version, wrapCount: Number(r.wrap_count) }));
  }

  /** Stores a data key wrap and counts it on its wrapping key in one transaction. The same wrap twice is a unique violation. */
  async insertDataKey(rec: DataKeyRecord, counter: WrapCounter): Promise<void> {
    const c = await this.pool.connect();
    try {
      await c.query("begin");
      await c.query(
        `insert into item_data_keys (dek_id, wrap_kind, wrapped, key_ref, aad_layout, writer_handle, scope_id, status_class, target_scope_id)
         values ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
        [rec.dekId, rec.wrapKind, rec.wrapped, rec.keyRef, rec.aadLayout, rec.values.writerHandle, rec.values.scopeId, rec.values.statusClass, rec.values.targetScopeId],
      );
      if ("person" in counter) {
        await c.query("update person_keys set wrap_count = wrap_count + 1 where person_handle = $1 and version = $2", [counter.person.handle, counter.person.version]);
      } else {
        await c.query("update shared_epochs set wrap_count = wrap_count + 1 where epoch = $1", [counter.epoch]);
      }
      await c.query("commit");
    } catch (err) {
      await c.query("rollback").catch(() => undefined);
      throw err;
    } finally {
      c.release();
    }
  }

  /** The next batch of wraps older than `minAgeSeconds` (database clock), after `afterWrapId`, for the stale-wrap sweep. */
  async wrapsOlderThan(minAgeSeconds: number, afterWrapId: number, limit: number): Promise<StoredWrap[]> {
    const { rows } = await this.pool.query<WrapDbRow>(
      `select ${WRAP_COLUMNS} from item_data_keys where wrap_id > $1 and created_at < now() - make_interval(secs => $2) order by wrap_id limit $3`,
      [afterWrapId, minAgeSeconds, limit],
    );
    return rows.map(toWrap);
  }

  /** Every wrap, of any age, of these data keys. */
  async wrapsOf(dekIds: readonly string[]): Promise<StoredWrap[]> {
    if (dekIds.length === 0) return [];
    const { rows } = await this.pool.query<WrapDbRow>(`select ${WRAP_COLUMNS} from item_data_keys where dek_id = any($1::text[]) order by wrap_id`, [[...dekIds]]);
    return rows.map(toWrap);
  }

  /**
   * Adds a wrap for a transition, or refreshes the identical one that already exists (REQ-CRYPT-032 items 3 and 4, Cass C2): one atomic
   * `insert ... on conflict do update set created_at`, so the sweep's age check sees a reused wrap as new. Every wrap the server computes is counted
   * on its wrapping key, whether the row is new or reused (Cass PN1, SP 800-38D 8.3), in the same transaction. Nothing is removed here.
   */
  async ensureWrap(rec: DataKeyRecord, counter: WrapCounter): Promise<{ wrapId: number; createdAtText: string; reused: boolean }> {
    const c = await this.pool.connect();
    try {
      await c.query("begin");
      const { rows } = await c.query<{ wrap_id: string; created_at_text: string; reused: boolean }>(
        `insert into item_data_keys (dek_id, wrap_kind, wrapped, key_ref, aad_layout, writer_handle, scope_id, status_class, target_scope_id, created_at)
         values ($1, $2, $3, $4, $5, $6, $7, $8, $9, clock_timestamp())
         on conflict (dek_id, wrap_kind, writer_handle, scope_id, status_class, target_scope_id) do update set created_at = clock_timestamp()
         returning wrap_id, created_at::text as created_at_text, (xmax <> 0) as reused`,
        [rec.dekId, rec.wrapKind, rec.wrapped, rec.keyRef, rec.aadLayout, rec.values.writerHandle, rec.values.scopeId, rec.values.statusClass, rec.values.targetScopeId],
      );
      if ("person" in counter) {
        await c.query("update person_keys set wrap_count = wrap_count + 1 where person_handle = $1 and version = $2", [counter.person.handle, counter.person.version]);
      } else {
        await c.query("update shared_epochs set wrap_count = wrap_count + 1 where epoch = $1", [counter.epoch]);
      }
      await c.query("commit");
      const r = rows[0];
      if (!r) throw new Error("wrap not stored");
      return { wrapId: Number(r.wrap_id), createdAtText: r.created_at_text, reused: r.reused };
    } catch (err) {
      await c.query("rollback").catch(() => undefined);
      throw err;
    } finally {
      c.release();
    }
  }

  /**
   * Removes the old wrap after a transition committed, only if nobody added or reused it since this transition read it: `readCreatedAt` is the
   * `created_at::text` that was read, compared back as a timestamp (Cass PI5, C3). Returns whether a row was removed; false leaves it to the sweep.
   */
  async removeWrapIfUntouched(wrapId: number, readCreatedAt: string): Promise<boolean> {
    const r = await this.pool.query("delete from item_data_keys where wrap_id = $1 and created_at = $2::timestamptz", [wrapId, readCreatedAt]);
    return (r.rowCount ?? 0) > 0;
  }

  /** The sweep's one delete: the age is checked again in the same statement, so a wrap reused since the sweep read it survives (Cass C2). */
  async deleteStaleWraps(wrapIds: readonly number[], graceSeconds: number): Promise<number> {
    if (wrapIds.length === 0) return 0;
    const r = await this.pool.query("delete from item_data_keys where wrap_id = any($1::bigint[]) and created_at < clock_timestamp() - make_interval(secs => $2)", [[...wrapIds], graceSeconds]);
    return r.rowCount ?? 0;
  }

  /** Removes every wrap of a data key: only for a version that was never stored. Never from a transition (Cass C1). An erasure uses `eraseDataKey`. */
  async deleteDataKey(dekId: string): Promise<void> {
    await this.pool.query("delete from item_data_keys where dek_id = $1", [dekId]);
  }

  /** The sweep's other delete: wraps of the data keys that the erasure log names, with the age checked in the same statement (REQ-CRYPT-032 item 4). */
  async removeErasedWraps(graceSeconds: number): Promise<number> {
    const { rows } = await this.pool.query<{ n: number }>("select witan_sweep_erased_keys($1) as n", [graceSeconds]);
    return rows[0]?.n ?? 0;
  }

  /**
   * Destroys the data key of an erased version and adds its entry to the erasure log, in one transaction (REQ-CRYPT-054). A second call for the key adds no entry.
   * False: the key is not shown to belong to the version, and nothing changed. `scopeId` is the scope that the audit record of the delete names;
   * `goneFrom` is the same scope for a version in a group or org scope, and is left out for one in a private scope.
   */
  async eraseDataKey(e: { versionId: string; dekId: string; scopeId: string; at: Date; actionId: string; goneFrom?: string }): Promise<boolean> {
    const { rows } = await this.pool.query<{ ok: boolean }>("select witan_erase_data_key($1, $2, $3, $4, $5, $6) as ok", [e.versionId, e.dekId, e.scopeId, e.at, e.actionId, e.goneFrom ?? ""]);
    const done = rows[0]?.ok === true;
    if (done) this.onErased?.();
    return done;
  }

  /** The erasure log as it is now, without waiting for a server that is writing the file. */
  async erasureLogNow(): Promise<ErasureEntry[]> {
    return erasureEntries(this.pool);
  }

  /** Gives the whole erasure log to `use`, and keeps every other caller waiting until that ends (REQ-CRYPT-132 item 3). Nothing changes in the keyring. */
  async withErasureLog<T>(use: (entries: ErasureEntry[]) => Promise<T>): Promise<T> {
    const client = await this.pool.connect();
    // A connection that is lost while `use` works on a file has no query to tell.
    let lost: Error | undefined;
    const onLost = (e: Error): void => void (lost = e);
    client.on("error", onLost);
    try {
      await client.query("begin");
      await client.query("select pg_advisory_xact_lock($1)", [ERASURE_LOG_LOCK]);
      const result = await use(await erasureEntries(client));
      await client.query("commit");
      return result;
    } catch (e) {
      await client.query("rollback").catch(() => undefined);
      throw e;
    } finally {
      client.off("error", onLost);
      client.release(lost);
    }
  }

  /**
   * Reserves `uses` seals under a period key of this week and returns the key (REQ-CRYPT-023, 074). A key of `except` (one that did not open) is passed over. With none that has room, `make` gives a new one for the
   * current shared epoch, stored with its `created` entry in one transaction under a lock: of two first requests of a week, the second finds the key of the first.
   */
  async reserveReadAuditKey(week: string, uses: number, make: (epoch: number) => ReadAuditKeyRecord, created: { at: Date; orgId: string }, except: readonly string[] = []): Promise<ReadAuditKeyRecord> {
    const reserve = async (db: Pick<PoolClient, "query">): Promise<ReadAuditKeyRecord | null> => {
      const { rows } = await db.query<{ key_id: string; week: string; wrapped: Buffer; epoch: number }>(
        `update read_audit_period_keys set use_count = use_count + $2
          where key_id = (select key_id from read_audit_period_keys where week = $1::date and use_count + $2 < $3 and key_id <> all($4::text[]) order by key_id limit 1) and use_count + $2 < $3
          returning key_id, week::text, wrapped, epoch`,
        [week, uses, MAX_KEY_USES, except],
      );
      const r = rows[0];
      return r ? { keyId: r.key_id, week: r.week, wrapped: r.wrapped, epoch: r.epoch } : null;
    };
    const there = await reserve(this.pool);
    if (there) return there;
    const c = await this.pool.connect();
    let broken = false;
    try {
      await c.query("begin");
      await c.query("select pg_advisory_xact_lock($1)", [READ_AUDIT_KEY_LOCK]);
      let key = await reserve(c);
      if (!key) {
        const epoch = (await c.query<{ epoch: number }>("select epoch from shared_epochs order by epoch desc limit 1")).rows[0]?.epoch;
        if (epoch === undefined) throw new Error("no shared key epoch");
        key = make(epoch);
        await c.query("insert into read_audit_period_keys (key_id, week, wrapped, epoch, use_count) values ($1, $2::date, $3, $4, $5)", [key.keyId, key.week, key.wrapped, key.epoch, uses]);
        await c.query("update shared_epochs set wrap_count = wrap_count + 1 where epoch = $1", [epoch]);
        await writeKeyLog(c, { event: "created", at: created.at, keyId: key.keyId, orgId: created.orgId, trigger: "read" });
      }
      await c.query("commit");
      return key;
    } catch (e) {
      await c.query("rollback").catch(() => {
        broken = true;
      });
      throw e;
    } finally {
      c.release(broken);
    }
  }

  /** The period key of this ID, or null when the keyring holds none. */
  async readAuditKey(keyId: string): Promise<ReadAuditKeyRecord | null> {
    const { rows } = await this.pool.query<{ key_id: string; week: string; wrapped: Buffer; epoch: number }>("select key_id, week::text, wrapped, epoch from read_audit_period_keys where key_id = $1", [keyId]);
    const r = rows[0];
    return r ? { keyId: r.key_id, week: r.week, wrapped: r.wrapped, epoch: r.epoch } : null;
  }

  /** Destroys the period keys whose records have all passed their retention, with one key log entry for each (REQ-CRYPT-044, 074). The database decides which. */
  async destroyExpiredReadAuditKeys(at: Date): Promise<number> {
    const c = await this.pool.connect();
    let broken = false;
    try {
      await c.query("begin");
      const { rows } = await c.query<{ key_id: string }>("select witan_read_audit_destroy_keys() as key_id");
      for (const r of rows) await writeKeyLog(c, { event: "destroyed", at, keyId: r.key_id, trigger: "periodic", reason: "retention" });
      await c.query("commit");
      return rows.length;
    } catch (e) {
      await c.query("rollback").catch(() => {
        broken = true;
      });
      throw e;
    } finally {
      c.release(broken);
    }
  }

  // The sealed directory (REQ-CRYPT-111, 128, 129). Every statement below is parameterised and returns no value of a lookup entry in an error.

  /**
   * Inserts the lookup entry of an account name. `on conflict do nothing` and the row count decide the answer: a unique violation would make the
   * database server log, and return to the client, `Key (...)=(\x...)` with the entry's value (Cass N4). The MAC is checked here, because a check
   * or NOT NULL violation would print `Failing row contains (...)` with it (Cass N10); the constraint stays as a backstop.
   */
  async insertLookupEntry(mac: Buffer, handle: string): Promise<"inserted" | "exists"> {
    if (!Buffer.isBuffer(mac) || mac.length !== 32) throw new TypeError("a lookup entry is 32 bytes");
    if (typeof handle !== "string" || handle === "") throw new TypeError("a lookup entry names a person handle");
    const r = await this.pool.query("insert into builtin_lookup (mac, person_handle) values ($1, $2) on conflict do nothing", [mac, handle]);
    return (r.rowCount ?? 0) === 1 ? "inserted" : "exists";
  }

  /** The person handle an entry maps to, or null when the keyring holds no such entry. */
  async findLookupEntry(mac: Buffer): Promise<string | null> {
    const { rows } = await this.pool.query<{ person_handle: string }>("select person_handle from builtin_lookup where mac = $1", [mac]);
    return rows[0]?.person_handle ?? null;
  }

  /**
   * The revision of the entry that maps `mac` to `handle`: a random UUID the database makes for every inserted row, so a renewal (or a removal and a new
   * entry) changes it and no value comes back (#63); null when the keyring holds no such entry. The credential-entry cleanup reads it under the credential lock and
   * deletes at it (Rex 2, round 3).
   */
  async lookupEntryRevision(mac: Buffer, handle: string): Promise<string | null> {
    const { rows } = await this.pool.query<{ rev: string }>("select revision as rev from builtin_lookup where mac = $1 and person_handle = $2", [mac, handle]);
    return rows[0]?.rev ?? null;
  }

  /**
   * Gives the entry that maps `mac` to `handle` a new revision, with its mapping and its age unchanged: the row is removed and written again in one
   * statement, since the serving role holds no update privilege on the table. Returns whether the entry was there.
   */
  async renewLookupEntry(mac: Buffer, handle: string): Promise<boolean> {
    const r = await this.pool.query(
      `with old as (delete from builtin_lookup where mac = $1 and person_handle = $2 returning mac, person_handle, created_at)
       insert into builtin_lookup (mac, person_handle, created_at) select mac, person_handle, created_at from old`,
      [mac, handle],
    );
    return (r.rowCount ?? 0) > 0;
  }

  /** Removes one entry, only when it still maps to that handle and, when `revision` is given, is still at that revision. Returns whether a row was removed. */
  async removeLookupEntry(mac: Buffer, handle: string, revision?: string): Promise<boolean> {
    const r = await this.pool.query("delete from builtin_lookup where mac = $1 and person_handle = $2 and ($3::uuid is null or revision = $3::uuid)", [
      mac,
      handle,
      revision ?? null,
    ]);
    return (r.rowCount ?? 0) > 0;
  }

  /**
   * The entries older than `ageSeconds`, in MAC order, at most `limit`, after `afterMac` when given: the orphan sweep's candidates, read page by page
   * so a sweep reaches every entry however many accounts there are. The age is compared in SQL on this database's clock, never the server's clock
   * against a database timestamp. `ageSeconds` of each row is returned for the caller's own checks.
   */
  async lookupEntriesOlderThan(ageSeconds: number, limit: number, afterMac?: Buffer): Promise<Array<{ mac: Buffer; handle: string; ageSeconds: number }>> {
    const { rows } = await this.pool.query<{ mac: Buffer; person_handle: string; age: string }>(
      `select mac, person_handle, extract(epoch from clock_timestamp() - created_at) as age from builtin_lookup
        where created_at < clock_timestamp() - make_interval(secs => $1) and ($3::bytea is null or mac > $3) order by mac limit $2`,
      [ageSeconds, limit, afterMac ?? null],
    );
    return rows.map((r) => ({ mac: r.mac, handle: r.person_handle, ageSeconds: Number(r.age) }));
  }

  /** How many entries the keyring holds (a count, never a value). */
  async lookupEntryCount(): Promise<number> {
    const { rows } = await this.pool.query<{ n: string }>("select count(*) as n from builtin_lookup");
    return Number(rows[0]?.n ?? 0);
  }

  /** The generation floor of a person's record; a person with no floor row has floor 0. */
  async floorOf(handle: string): Promise<number> {
    const { rows } = await this.pool.query<{ floor: string }>("select floor from record_floors where person_handle = $1", [handle]);
    return Number(rows[0]?.floor ?? 0);
  }

  /** Raises the floor through the definer function (it creates a missing floor and never lowers one) and returns the floor after. */
  async raiseFloor(handle: string, generation: number): Promise<number> {
    const { rows } = await this.pool.query<{ floor: string }>("select public.witan_record_floor_raise($1, $2) as floor", [handle, generation]);
    return Number(rows[0]?.floor);
  }

  /**
   * The person key and the floor in one statement (F3): a floor read apart from the key read could fall on the other side of a commit and its floor
   * raise. Null when the person has no key.
   */
  async personKeyAndFloor(handle: string, version?: number): Promise<{ key: PersonKeyRecord; floor: number } | null> {
    const { rows } = await this.pool.query<{ person_handle: string; version: number; wrapped: Buffer; org_key_version: number; wrap_count: string; floor: string }>(
      `select k.person_handle, k.version, k.wrapped, k.org_key_version, k.wrap_count,
              coalesce((select f.floor from record_floors f where f.person_handle = k.person_handle), 0) as floor
         from person_keys k where k.person_handle = $1 ${version === undefined ? "" : "and k.version = $2"} order by k.version desc limit 1`,
      version === undefined ? [handle] : [handle, version],
    );
    const r = rows[0];
    if (!r) return null;
    return {
      key: { handle: r.person_handle, version: r.version, wrapped: r.wrapped, orgKeyVersion: r.org_key_version, wrapCount: Number(r.wrap_count) },
      floor: Number(r.floor),
    };
  }

  /** Every key version of these people, each with the person's floor, in one statement (F3): `personKeyAndFloor` for a page of people. */
  async personKeysAndFloors(handles: readonly string[]): Promise<{ key: PersonKeyRecord; floor: number }[]> {
    const { rows } = await this.pool.query<{ person_handle: string; version: number; wrapped: Buffer; org_key_version: number; wrap_count: string; floor: string }>(
      `select k.person_handle, k.version, k.wrapped, k.org_key_version, k.wrap_count, coalesce(f.floor, 0) as floor
         from person_keys k left join record_floors f on f.person_handle = k.person_handle where k.person_handle = any($1::text[])`,
      [[...handles]],
    );
    return rows.map((r) => ({
      key: { handle: r.person_handle, version: r.version, wrapped: r.wrapped, orgKeyVersion: r.org_key_version, wrapCount: Number(r.wrap_count) },
      floor: Number(r.floor),
    }));
  }

  /** Whether the sealed directory marker is present (REQ-CRYPT-129 item 7). */
  async marker(): Promise<boolean> {
    const { rows } = await this.pool.query<{ present: boolean }>("select exists (select 1 from sealed_directory_marker) as present");
    return rows[0]?.present === true;
  }

  async log(entry: KeyLogEntry): Promise<void> {
    await writeKeyLog(this.pool, entry);
  }

  /** Reads the whole log: for the owner connection of the tests and the test seam only; the app role cannot select from it. */
  async allKeyLog(): Promise<KeyLogRow[]> {
    const { rows } = await this.pool.query<{
      id: string; at: Date; event: KeyLogRow["event"]; key_id: string | null; kek_id: string | null; org_id: string | null;
      trigger: string | null; reason: string | null; count: number | null; detail: Record<string, string | number | boolean> | null; action_id: string | null;
    }>("select * from key_log order by id");
    return rows.map((r) => ({
      id: Number(r.id), at: r.at, event: r.event, keyId: r.key_id ?? undefined, kekId: r.kek_id ?? undefined, orgId: r.org_id ?? undefined,
      trigger: r.trigger ?? undefined, reason: r.reason ?? undefined, count: r.count ?? undefined, detail: r.detail ?? undefined,
      actionId: r.action_id ?? undefined,
    }));
  }

  async ownerRoleBypassesRls(): Promise<boolean> {
    const { rows } = await this.pool.query<{ ok: boolean }>("select (rolsuper or rolbypassrls) as ok from pg_roles where rolname = current_user");
    return rows[0]?.ok === true;
  }
}

/** The command that finishes a load or a restore, wherever it stopped. */
export const FINISH_RESTORE = "witan restore --continue";

/**
 * The keyring as the deployment's owner role: the writes only setup, `witan audit finish-setup` and `witan restore` make (REQ-AUD-025, 063). The
 * serving role holds no privilege for any of them, and the server's modules never import this class (an import scan pins it, Task 4).
 */
export class KeyringOwner extends KeyringStore {
  static connectOwner(url: string, opts: { max?: number } = {}): KeyringOwner {
    const pool = new pg.Pool({ connectionString: url, max: opts.max ?? 4, connectionTimeoutMillis: 2000, statement_timeout: 10_000, query_timeout: 12_000 });
    surviveLostConnections(pool);
    return new KeyringOwner(pool);
  }

  /**
   * Creates org key v1 with shared epoch 1, audit key epoch 1, the start marker and the `created` log entry in one transaction, so a keyring that
   * holds an org key always holds a marker or a floor (REQ-AUD-025). Never a second org key: under the lock, an existing record is returned
   * instead (`created: false`).
   */
  async createOrgKey(
    rec: Omit<OrgKeyRecord, "createdAt">,
    entry: KeyLogEntry,
    marker: { tag: Uint8Array },
  ): Promise<{ created: boolean; record: OrgKeyRecord }> {
    const client = await this.pool.connect();
    try {
      await client.query("begin");
      await client.query("select pg_advisory_xact_lock($1)", [KEYRING_LOCK]);
      const existing = await client.query<OrgKeyDbRow>("select * from org_keys order by version desc limit 1");
      if (existing.rows[0]) {
        await client.query("rollback");
        return { created: false, record: toRecord(existing.rows[0]) };
      }
      const ins = await client.query<OrgKeyDbRow>(
        "insert into org_keys (version, org_id, kek_id, kek_version, wrapped, kcv, created_at) values ($1, $2, $3, $4, $5, $6, $7) returning *",
        [rec.version, rec.orgId, rec.kekId, rec.kekVersion, rec.wrapped, rec.kcv, entry.at],
      );
      await client.query("insert into shared_epochs (epoch, org_key_version, created_at) values (1, $1, $2)", [rec.version, entry.at]);
      await client.query("insert into audit_epochs (epoch, org_key_version, created_at) values (1, $1, $2)", [rec.version, entry.at]);
      await client.query("insert into audit_start_marker (org_id, tag, created_at) values ($1, $2, $3)", [rec.orgId, Buffer.from(marker.tag), entry.at]);
      // The directory sealed marker (REQ-CRYPT-129 item 7): a store whose org key is created here has never held plaintext directory columns that a
      // later start could find, so the marker is written in the same transaction and no org key exists without it. No option skips it.
      await client.query("insert into sealed_directory_marker (created_at) values ($1)", [entry.at]);
      await writeKeyLog(client, entry);
      await client.query("commit");
      return { created: true, record: toRecord(ins.rows[0] as OrgKeyDbRow) };
    } catch (err) {
      await client.query("rollback").catch(() => undefined);
      throw err;
    } finally {
      client.release();
    }
  }

  /** Replaces the start marker with the chain floor in one transaction (REQ-AUD-025): refuses when there is no marker or a floor already exists. */
  async replaceMarkerWithFloor(f: { orgId: string; epoch: number; seq: number; mac: Uint8Array; tag: Uint8Array }): Promise<void> {
    const client = await this.pool.connect();
    try {
      await client.query("begin");
      const gone = await client.query("delete from audit_start_marker");
      if (gone.rowCount !== 1) throw new Error("no start marker to replace");
      await client.query("insert into audit_chain_floor (org_id, epoch, seq, mac, tag, raised_at) values ($1, $2, $3, $4, $5, now())", [
        f.orgId, f.epoch, f.seq, Buffer.from(f.mac), Buffer.from(f.tag),
      ]);
      await client.query("commit");
    } catch (err) {
      await client.query("rollback").catch(() => undefined);
      throw err;
    } finally {
      client.release();
    }
  }

  /** Writes the sealed directory marker (REQ-CRYPT-129 item 7), once. Only first-run setup and the upgrade call it, after the storage rewrite. */
  async writeMarker(): Promise<void> {
    await this.pool.query("insert into sealed_directory_marker default values on conflict do nothing");
  }

  /** Whether the start-time step that adds the entries of credentials bound before 2d has completed (REQ-CRYPT-111 item 2, REQ-CRYPT-129). */
  async credentialEntriesReady(): Promise<boolean> {
    const { rows } = await this.pool.query<{ present: boolean }>("select exists (select 1 from credential_entries_ready) as present");
    return rows[0]?.present === true;
  }

  /** Records that step as complete, once: its last write. The serving role cannot create or remove this row (#280 item 2). */
  async markCredentialEntriesReady(): Promise<void> {
    await this.pool.query("insert into credential_entries_ready default values on conflict do nothing");
  }

  /** Sets a record floor to exactly `generation`, lowering it or creating it. Only the restore procedure calls it (REQ-CRYPT-128 item 7). */
  async lowerFloor(handle: string, generation: number): Promise<void> {
    await this.pool.query(
      `insert into record_floors (person_handle, floor) values ($1, $2) on conflict (person_handle) do update set floor = excluded.floor`,
      [handle, generation],
    );
  }

  /**
   * The restore's last step for the directory (REQ-CRYPT-062, BP-33 Task 13), in one transaction: afterwards the `builtin-name` entries are exactly the
   * `wanted` pairs (mac, handle), plus every entry of a handle in `keep` (a restored record that failed to authenticate keeps its entry). Returns how many
   * entries were removed and how many added. `floors` are set to exactly their generation in the same transaction (a restore changes the keyring's directory
   * all together or not at all, Sol S4). Every entry that stays gets a new revision: a restored keyring holds those of its backup, and no revision may
   * come back (#63).
   */
  async replaceDirectoryEntries(
    wanted: ReadonlyArray<{ mac: Buffer; handle: string }>,
    keep: readonly string[],
    floors: ReadonlyArray<{ handle: string; generation: number }> = [],
  ): Promise<{ removed: number; added: number }> {
    const client = await this.pool.connect();
    try {
      await client.query("begin");
      for (const f of floors) {
        await client.query(`insert into record_floors (person_handle, floor) values ($1, $2) on conflict (person_handle) do update set floor = excluded.floor`, [f.handle, f.generation]);
      }
      const macs = wanted.map((w) => w.mac);
      const handles = wanted.map((w) => w.handle);
      const removed = await client.query(
        `delete from builtin_lookup b
          where not exists (select 1 from unnest($1::bytea[], $2::text[]) w(mac, h) where w.mac = b.mac and w.h = b.person_handle)
            and b.person_handle <> all($3::text[])`,
        [macs, handles, [...keep]],
      );
      // The restore runs no migration: a keyring from before the column gets its revisions from the migration at the next start.
      const column = await client.query("select 1 from pg_attribute where attrelid = 'public.builtin_lookup'::regclass and attname = 'revision' and not attisdropped");
      if (column.rowCount === 1) await client.query("update builtin_lookup set revision = gen_random_uuid()");
      const added = await client.query("insert into builtin_lookup (mac, person_handle) select mac, h from unnest($1::bytea[], $2::text[]) w(mac, h) on conflict do nothing", [macs, handles]);
      await client.query("commit");
      return { removed: removed.rowCount ?? 0, added: added.rowCount ?? 0 };
    } catch (e) {
      await client.query("rollback").catch(() => undefined);
      throw e;
    } finally {
      client.release();
    }
  }

  /** The form of the erasure log in a restored keyring: a keyring from an earlier release has none, or one without the history and the scope of its entries. */
  async erasureLogForm(): Promise<"none" | "earlier" | "current"> {
    const { rows } = await this.pool.query<{ n: number }>(
      "select count(*)::int as n from pg_attribute where attrelid = to_regclass('public.erasure_log') and attname in ('entry', 'scope') and not attisdropped",
    );
    return (["none", "earlier", "current"] as const)[rows[0]?.n ?? 0] ?? "none";
  }

  async erasureLog(): Promise<ErasureEntry[]> {
    const form = await this.erasureLogForm();
    return form === "none" ? [] : erasureEntries(this.pool, form);
  }

  /** The action IDs of the restores that this keyring went through, the oldest first (REQ-CRYPT-132 item 6). */
  async restoresKnown(): Promise<Set<string>> {
    if ((await this.erasureLogForm()) !== "current") return new Set();
    const { rows } = await this.pool.query<{ action_id: string }>("select action_id from keyring_restores order by number");
    return new Set(rows.map((r) => r.action_id));
  }

  /** The load or restore that has begun here and is not finished, or null. `FINISH_RESTORE` finishes it. */
  async restoreOpen(): Promise<{ at: Date; backupTime: string; loadCommand: string | null } | null> {
    if ((await this.pool.query("select 1 where to_regclass('public.restore_open') is not null")).rowCount === 0) return null;
    const row = (await this.pool.query<{ at: Date; backup_time: string; load_command: string | null }>("select at, backup_time, load_command from restore_open")).rows[0];
    return row ? { at: row.at, backupTime: row.backup_time, loadCommand: row.load_command } : null;
  }

  /** The last step of a restore. */
  async closeRestore(): Promise<void> {
    await this.pool.query("delete from restore_open");
  }

  /** Which of these data keys still have a wrap here. */
  async dataKeysHeld(dekIds: readonly string[]): Promise<Set<string>> {
    const { rows } = await this.pool.query<{ dek_id: string }>("select distinct dek_id from item_data_keys where dek_id = any($1::text[])", [dekIds]);
    return new Set(rows.map((r) => r.dek_id));
  }

  /**
   * The restore's step for the erasure log (REQ-CRYPT-132 items 4, 6, 7), in one transaction: this restore gets its row, after those of `accepted`, so that it stays
   * the newest; `add` goes in under its own numbers, in the place of a `lost` entry where there is one, each number of `lost` becomes such an entry, and every wrap
   * of a data key that the log names goes. Run again it adds only the row of that run. The same transaction sets the mark `restore_open`, and stores what the audit record has to say of this run
   * (`lateEntries` is null when it adds no late copy, `copyLost`), and returns it together with that of every earlier run that stopped before its record.
   */
  async replayErasureLog(p: {
    add: readonly ErasureEntry[];
    lost: readonly number[];
    accepted: readonly string[];
    at: Date;
    actionId: string;
    lateEntries: number | null;
    copyLost: boolean;
    /** The mark that keeps the server off until `closeRestore`. */
    open: { backupTime: string; loadCommand: string | null };
  }): Promise<{ keysDestroyed: number; lateEntries: number | null; copyLost: boolean }> {
    const client = await this.pool.connect();
    try {
      await client.query("begin");
      await client.query("lock table erasure_log in exclusive mode");
      await client.query(
        `insert into keyring_restores (number, action_id, at)
           select (select coalesce(max(number), 0) from keyring_restores) + n, id, $2 from unnest($1::text[]) with ordinality u(id, n)`,
        [[...p.accepted, p.actionId], p.at],
      );
      await client.query("update keyring_restores set late_entries = $2, copy_lost = $3, told = false where action_id = $1", [p.actionId, p.lateEntries, p.copyLost]);
      const of = (f: (e: ErasureEntry) => unknown): unknown[] => p.add.map(f);
      if (p.add.length > 0) {
        await client.query(
          `insert into erasure_log (entry, kind, version_id, dek_id, at, action_id, history, scope)
             select * from unnest($1::bigint[], $2::text[], $3::text[], $4::text[], $5::timestamptz[], $6::text[], $7::text[], $8::text[])
           on conflict (entry) do update set kind = excluded.kind, version_id = excluded.version_id, dek_id = excluded.dek_id, at = excluded.at, action_id = excluded.action_id, history = excluded.history, scope = excluded.scope
             where erasure_log.kind = 'lost'`,
          [of((e) => e.entry), of((e) => e.kind), of((e) => e.version_id || null), of((e) => e.dek_id || null), of((e) => e.time), of((e) => e.action_id), of((e) => e.history), of((e) => e.scope)],
        );
      }
      if (p.lost.length > 0) {
        await client.query("insert into erasure_log (entry, kind, at, action_id, history) select n, 'lost', $2, $3, $3 from unnest($1::bigint[]) n on conflict do nothing", [p.lost, p.at, p.actionId]);
      }
      const { rows } = await client.query<{ n: number }>(
        `with gone as (delete from item_data_keys where dek_id in (select dek_id from erasure_log where dek_id is not null) returning dek_id)
         select count(distinct dek_id)::int as n from gone`,
      );
      await client.query("insert into restore_open (at, backup_time, load_command) values ($1, $2, $3) on conflict (only_one) do update set at = excluded.at, backup_time = excluded.backup_time, load_command = excluded.load_command", [p.at, p.open.backupTime, p.open.loadCommand]);
      const untold = (await client.query<{ late: number | null; lost: boolean }>("select sum(late_entries)::int as late, bool_or(copy_lost) as lost from keyring_restores where not told")).rows[0]!;
      await client.query("commit");
      return { keysDestroyed: rows[0]?.n ?? 0, lateEntries: untold.late, copyLost: untold.lost };
    } catch (e) {
      await client.query("rollback").catch(() => undefined);
      throw e;
    } finally {
      client.release();
    }
  }

  /**
   * Sets the chain floor to a record, possibly lower than the one held, or creating it. Only the restore procedure calls it (REQ-AUD-063). That record names what the
   * restores so far did, so the same statement marks them as told: a stop before it repeats a fact in the next record and never drops one.
   */
  async lowerAuditFloor(f: { orgId: string; epoch: number; seq: number; mac: Uint8Array; tag: Uint8Array }): Promise<void> {
    await this.pool.query(
      `with told as (update keyring_restores set told = true where not told)
       insert into audit_chain_floor (org_id, epoch, seq, mac, tag, raised_at) values ($1, $2, $3, $4, $5, now())
       on conflict (singleton) do update set org_id = excluded.org_id, epoch = excluded.epoch, seq = excluded.seq, mac = excluded.mac, tag = excluded.tag, raised_at = excluded.raised_at`,
      [f.orgId, f.epoch, f.seq, Buffer.from(f.mac), Buffer.from(f.tag)],
    );
  }
}

/** A short-lived keyring connection as the owner role, for startup checks and setup. The caller closes it. */
export async function createKeyringOwner(cfg: Config): Promise<KeyringOwner> {
  return KeyringOwner.connectOwner(cfg.keyringDatabaseUrl, { max: 2 });
}

/** The long-lived keyring connection of the running server. */
export function createKeyringStore(cfg: Config): KeyringStore {
  return KeyringStore.connect(cfg.keyringDatabaseUrl);
}
