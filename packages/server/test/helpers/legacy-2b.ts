// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// A store in the layout slice 2b shipped (BP-33 Task 11, plan decision 7): the real earlier migrations (item store up to 0054, keyring up to 0006), plaintext
// `users.username` and `users.password_hash`, plaintext `groups.name`, and account records of format 1 sealed by a test-only sealer (the serving code no
// longer writes format 1). The schema comes from the migrations; the data rows are the minimum the earlier release's own code would have made.
import { randomUUID } from "node:crypto";
import { readdirSync } from "node:fs";
import type { StartedPostgreSqlContainer } from "@testcontainers/postgresql";
import { runner } from "node-pg-migrate";
import pg from "pg";
import { recordAad, recordKeyId } from "../../src/accounts/store.js";
import { startAuditAtSetup } from "../../src/audit/setup.js";
import { seal } from "../../src/crypto/aead.js";
import { createOrgKey, personRecordKey, unlockKeys, type KeyService } from "../../src/crypto/key-service.js";
import { LocalKeyProvider } from "../../src/crypto/local-provider.js";
import { loadConfig, type Config } from "../../src/config.js";
import { surviveLostConnections } from "../../src/db/lost-connection.js";
import { provisionAppRole } from "../../src/db/roles.js";
import { newPersonHandle } from "../../src/directory/builtin.js";
import { ensureOrgId } from "../../src/directory/org.js";
import { personKeyFor } from "../../src/items/sealing.js";
import { ensureOrgScope, ensurePrivateScope } from "../../src/items/store.js";
import { createKeyringOwner } from "../../src/keyring/store.js";
import { startPostgres } from "./db.js";
import { makeKeyFile, ManualClock, type TempKeyFile } from "./keys.js";
import { APP_TEST_PASSWORD } from "./testdb.js";

const ITEM_DIR = new URL("../../migrations", import.meta.url).pathname;
const RING_DIR = new URL("../../migrations-keyring", import.meta.url).pathname;
const upTo = (dir: string, last: string): number => readdirSync(dir).filter((f) => f.endsWith(".sql") && f.slice(0, 4) <= last).length;

export interface LegacyAccount {
  name: string;
  /** The plaintext password the fixture's fake hash `h:<password>` stands for. */
  password?: string;
  /** A stored hash used as it is (a real Argon2id string for an account that signs in after the upgrade). */
  hash?: string;
  admin?: boolean;
  disabled?: boolean;
  /** A bound TOTP secret in the format 1 record. `holdEndsAt` is that factor's hold (REQ-SEC-077 item 4). */
  totp?: { secret: string; holdEndsAt?: string };
  holdEventAt?: string;
  /** No record row at all: 2b's "no factors" (REQ-CRYPT-129 item 3). */
  noRecord?: boolean;
}

export interface Legacy2b {
  env: Record<string, string>;
  cfg: Config;
  kf: TempKeyFile;
  clock: ManualClock;
  container: StartedPostgreSqlContainer;
  owner: pg.Pool;
  ringPool: pg.Pool;
  keys: KeyService;
  orgId: string;
  /** Account name to person handle, and group name to ID. */
  handles: Map<string, string>;
  groups: Map<string, string>;
  /** Every row of both databases, the column list of every table and the index names, as one string: two equal dumps mean nothing changed. */
  dump(): Promise<string>;
  stop(): Promise<void>;
}

async function dumpOf(pool: pg.Pool): Promise<string> {
  const tables = (await pool.query<{ table_name: string }>("select table_name from information_schema.tables where table_schema = 'public' and table_type = 'BASE TABLE' order by 1")).rows;
  const out: string[] = [];
  out.push(JSON.stringify((await pool.query("select table_name, column_name, data_type, is_nullable from information_schema.columns where table_schema = 'public' order by 1, 2")).rows));
  for (const t of tables) {
    if (t.table_name.startsWith("pgmigrations") || t.table_name === "key_log") continue;
    const rows = await pool.query<{ j: string }>(`select to_jsonb(x)::text as j from "${t.table_name}" x order by 1`);
    out.push(`${t.table_name}:${rows.rows.map((r) => r.j).join("|")}`);
  }
  out.push(JSON.stringify((await pool.query("select indexname from pg_indexes where schemaname = 'public' order by 1")).rows));
  return out.join("\n");
}

export async function startLegacy2b(opts: { accounts: LegacyAccount[]; groups?: Array<{ name: string; members?: string[] }>; analyze?: boolean }): Promise<Legacy2b> {
  const kf = makeKeyFile();
  const container = await startPostgres();
  const keyring = new URL(container.getConnectionUri());
  keyring.pathname = "/witan_keyring";
  const env = {
    WITAN_PUBLIC_BASE_URL: "http://localhost:3000",
    DATABASE_URL: container.getConnectionUri(),
    WITAN_KEYRING_DATABASE_URL: keyring.toString(),
    WITAN_APP_DB_PASSWORD: APP_TEST_PASSWORD,
    WITAN_KEK_FILE: kf.path,
  };
  const cfg = loadConfig(env);
  const clock = new ManualClock();
  // The earlier release's schema, from its own migrations.
  await runner({ databaseUrl: cfg.databaseUrl, dir: ITEM_DIR, direction: "up", migrationsTable: "pgmigrations", count: upTo(ITEM_DIR, "0054"), log: () => undefined });
  const admin = new pg.Client({ connectionString: container.getConnectionUri() });
  await admin.connect();
  await admin.query('create database "witan_keyring"');
  await admin.end();
  await runner({ databaseUrl: cfg.keyringDatabaseUrl, dir: RING_DIR, direction: "up", migrationsTable: "pgmigrations_keyring", count: upTo(RING_DIR, "0006"), log: () => undefined });
  await provisionAppRole(cfg);
  const owner = new pg.Pool({ connectionString: cfg.databaseUrl, max: 4 });
  const ringPool = new pg.Pool({ connectionString: cfg.keyringDatabaseUrl, max: 2 });
  for (const pool of [owner, ringPool]) surviveLostConnections(pool);
  // The organisation's key, audit start and org row, as the earlier setup made them.
  const ring = await createKeyringOwner(cfg);
  const orgId = newPersonHandle();
  // The org key is made by the current code, which also writes the sealed marker; the earlier release wrote none. A scratch table takes the marker row and
  // is dropped again, so the keyring is exactly the earlier one (no marker table, no lookup entries, no floors).
  await ringPool.query("create table sealed_directory_marker (created_at timestamptz not null default now())");
  await createOrgKey({ ring, provider: new LocalKeyProvider(cfg.kekFile, () => undefined), orgId, clock, trigger: "setup" });
  await ringPool.query("drop table sealed_directory_marker");
  await startAuditAtSetup({ cfg, clock, log: () => undefined, pool: owner });
  await ensureOrgId(owner, orgId);
  await ensureOrgScope(owner, orgId);
  const keys = await unlockKeys(cfg, clock, { log: () => undefined });
  const handles = new Map<string, string>();
  const personIds = new Map<string, string>();
  for (const a of opts.accounts) {
    const handle = newPersonHandle();
    handles.set(a.name, handle);
    const person = await owner.query<{ id: string }>("insert into persons (person_handle) values ($1) returning id", [handle]);
    personIds.set(a.name, (person.rows[0] as { id: string }).id);
    await owner.query("insert into users (person_id, username, password_hash, status, is_admin) values ($1, $2, $3, $4, $5)", [
      person.rows[0]?.id,
      a.name,
      a.hash ?? `h:${a.password ?? "a fixture password"}`,
      a.disabled ? "disabled" : "active",
      a.admin === true,
    ]);
    await ensurePrivateScope(owner, orgId, handle);
    if (a.noRecord) continue;
    // A format 1 record, sealed under the person key with the account AAD of slice 2b.
    const pk = await personKeyFor(keys, ring, handle);
    const v1 = {
      format: 1,
      generation: 3,
      totp: a.totp ? { secret: a.totp.secret, ref: `fac_${randomUUID().replace(/-/g, "").slice(0, 22).padEnd(22, "a")}`, ...(a.totp.holdEndsAt ? { holdEndsAt: a.totp.holdEndsAt } : {}) } : null,
      pendingTotp: null,
      passkeys: [],
      webauthnUserId: null,
      recoveryHashes: [],
      holdEventAt: a.holdEventAt ?? null,
    };
    const sealed = seal(personRecordKey(pk.key), recordKeyId(pk.version), Buffer.from(JSON.stringify(v1), "utf8"), recordAad(orgId, handle as never, pk.version));
    await owner.query("insert into account_records (person_handle, person_key_version, generation, sealed) values ($1, $2, 3, $3)", [handle, pk.version, sealed]);
  }
  const groups = new Map<string, string>();
  for (const g of opts.groups ?? []) {
    const row = await owner.query<{ id: string }>("insert into groups (name) values ($1) returning id", [g.name]);
    const id = (row.rows[0] as { id: string }).id;
    groups.set(g.name, id);
    for (const m of g.members ?? []) await owner.query("insert into group_members (group_id, person_id) values ($1, $2)", [id, personIds.get(m)]);
  }
  if (opts.analyze) {
    await owner.query("analyze users");
    await owner.query("analyze groups");
  }
  await ring.close();
  return {
    env,
    cfg,
    kf,
    clock,
    container,
    owner,
    ringPool,
    keys,
    orgId,
    handles,
    groups,
    async dump() {
      return `${await dumpOf(owner)}\n--keyring--\n${await dumpOf(ringPool)}`;
    },
    async stop() {
      await keys.close().catch(() => undefined);
      await owner.end().catch(() => undefined);
      await ringPool.end().catch(() => undefined);
      await container.stop().catch(() => undefined);
      kf.cleanup();
    },
  };
}
