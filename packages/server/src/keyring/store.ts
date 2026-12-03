// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import pg from "pg";
import type { Config } from "../config.js";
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

const KEYRING_LOCK = 7_340_002;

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
