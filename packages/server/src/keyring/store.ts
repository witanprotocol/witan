// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import pg from "pg";
import type { Config } from "../config.js";
import type { WrapValues } from "../items/wrap-spec.js";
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
}

interface SigningKeyDbRow {
  kid: string;
  alg: string;
  public_jwk: Record<string, unknown>;
  sealed_private: Buffer | null;
  org_key_version: number;
  state: SigningKeyRecord["state"];
  created_at: Date;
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
}

const WRAP_COLUMNS = "wrap_id, dek_id, wrap_kind, wrapped, key_ref, aad_layout, writer_handle, scope_id, status_class, target_scope_id, extract(epoch from now() - created_at) as age";

const toWrap = (r: WrapDbRow): StoredWrap => ({
  wrapId: Number(r.wrap_id),
  dekId: r.dek_id,
  wrapKind: r.wrap_kind,
  wrapped: r.wrapped,
  keyRef: r.key_ref,
  aadLayout: r.aad_layout,
  values: { writerHandle: r.writer_handle, scopeId: r.scope_id ?? "", statusClass: r.status_class, targetScopeId: r.target_scope_id },
  ageSeconds: Number(r.age),
});

/** Which wrapping key a new data key wrap is counted against (REQ-CRYPT-023). */
export type WrapCounter = { person: { handle: string; version: number } } | { epoch: number };

const KEYRING_LOCK = 7_340_002;
const SIGNING_KEY_LOCK = 7_340_003;

export class KeyringStore {
  private constructor(private readonly pool: pg.Pool) {}

  static connect(url: string, opts: { max?: number } = {}): KeyringStore {
    const pool = new pg.Pool({ connectionString: url, max: opts.max ?? 4, connectionTimeoutMillis: 2000, statement_timeout: 10_000, query_timeout: 12_000 });
    pool.on("error", () => undefined);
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
    return rows[0]?.any === true;
  }

  /**
   * Creates org key v1 with shared epoch 1 and the `created` log entry in one transaction. Never a second org key: under the lock, an
   * existing record is returned instead (`created: false`).
   */
  async createOrgKey(rec: Omit<OrgKeyRecord, "createdAt">, entry: KeyLogEntry): Promise<{ created: boolean; record: OrgKeyRecord }> {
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

  /** Every signing key row, oldest first. The running server reads it through the app role's select grant. */
  async signingKeyRows(): Promise<SigningKeyRecord[]> {
    const { rows } = await this.pool.query<SigningKeyDbRow>(
      "select kid, alg, public_jwk, sealed_private, org_key_version, state, created_at from signing_keys order by created_at, kid",
    );
    return rows.map((r) => ({
      kid: r.kid, alg: r.alg, publicJwk: r.public_jwk, sealedPrivate: r.sealed_private,
      orgKeyVersion: r.org_key_version, state: r.state, createdAt: r.created_at,
    }));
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
  async insertPersonKey(rec: Pick<PersonKeyRecord, "handle" | "version" | "wrapped" | "orgKeyVersion">): Promise<void> {
    await this.pool.query("insert into person_keys (person_handle, version, wrapped, org_key_version) values ($1, $2, $3, $4) on conflict do nothing", [
      rec.handle,
      rec.version,
      rec.wrapped,
      rec.orgKeyVersion,
    ]);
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

  async deleteWraps(wrapIds: readonly number[]): Promise<void> {
    if (wrapIds.length > 0) await this.pool.query("delete from item_data_keys where wrap_id = any($1::bigint[])", [[...wrapIds]]);
  }

  /** Removes every wrap of a data key (a version that was never stored, or an erasure). */
  async deleteDataKey(dekId: string): Promise<void> {
    await this.pool.query("delete from item_data_keys where dek_id = $1", [dekId]);
  }

  async log(entry: KeyLogEntry): Promise<void> {
    await writeKeyLog(this.pool, entry);
  }

  /** Reads the whole log: for the owner connection of the tests and the test seam only; the app role cannot select from it. */
  async allKeyLog(): Promise<KeyLogRow[]> {
    const { rows } = await this.pool.query<{
      id: string; at: Date; event: KeyLogRow["event"]; key_id: string | null; kek_id: string | null; org_id: string | null;
      trigger: string | null; reason: string | null; count: number | null; detail: Record<string, string | number | boolean> | null;
    }>("select * from key_log order by id");
    return rows.map((r) => ({
      id: Number(r.id), at: r.at, event: r.event, keyId: r.key_id ?? undefined, kekId: r.kek_id ?? undefined, orgId: r.org_id ?? undefined,
      trigger: r.trigger ?? undefined, reason: r.reason ?? undefined, count: r.count ?? undefined, detail: r.detail ?? undefined,
    }));
  }

  /**
   * For the test seam only (the owner connection): sets stored columns of the wrap of one data key, as a database writer (CA4) would. Changes the row
   * only when exactly one wrap matches, and returns how many did. The column names are checked against a fixed list here, never taken from the caller.
   */
  async tamperWrap(dekId: string, cols: Partial<Record<"wrap_kind" | "scope_id" | "writer_handle" | "status_class" | "target_scope_id" | "aad_layout", string | number | null>>): Promise<number> {
    const allowed = ["wrap_kind", "scope_id", "writer_handle", "status_class", "target_scope_id", "aad_layout"];
    const names = Object.keys(cols);
    if (names.length === 0 || names.some((n) => !allowed.includes(n))) throw new Error("tamperWrap: unknown column");
    const c = await this.pool.connect();
    try {
      await c.query("begin");
      const set = names.map((n, i) => `${n} = $${i + 2}`).join(", ");
      const r = await c.query(`update item_data_keys set ${set} where dek_id = $1`, [dekId, ...names.map((n) => (cols as Record<string, unknown>)[n])]);
      if (r.rowCount !== 1) {
        await c.query("rollback");
        return r.rowCount ?? 0;
      }
      await c.query("commit");
      return 1;
    } catch (e) {
      await c.query("rollback").catch(() => undefined);
      throw e;
    } finally {
      c.release();
    }
  }

  async ownerRoleBypassesRls(): Promise<boolean> {
    const { rows } = await this.pool.query<{ ok: boolean }>("select (rolsuper or rolbypassrls) as ok from pg_roles where rolname = current_user");
    return rows[0]?.ok === true;
  }
}

/** A short-lived keyring connection as the owner role, for startup checks and setup. The caller closes it. */
export async function createKeyringOwner(cfg: Config): Promise<KeyringStore> {
  return KeyringStore.connect(cfg.keyringDatabaseUrl, { max: 2 });
}

/** The long-lived keyring connection of the running server. */
export function createKeyringStore(cfg: Config): KeyringStore {
  return KeyringStore.connect(cfg.keyringDatabaseUrl);
}
