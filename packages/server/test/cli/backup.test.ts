// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// `witan backup` and `witan load` against real databases (STAGE5 S5-5; REQ-CRYPT-012, 060 to 063, 118; TC-CRYPT-002, 016, 017).
import { execFileSync, spawn } from "node:child_process";
import { createHash, createHmac, createSecretKey, hkdfSync, randomBytes, type KeyObject } from "node:crypto";
import { chmodSync, copyFileSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, renameSync, rmSync, symlinkSync, truncateSync, utimesSync, writeFileSync } from "node:fs";
import { createConnection, createServer as createTcpServer, type AddressInfo, type Socket } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { getCACertificates, setDefaultCACertificates } from "node:tls";
import { gzipSync } from "node:zlib";
import type { StartedPostgreSqlContainer } from "@testcontainers/postgresql";
import { Encrypter, generateIdentity, generateX25519Identity, identityToRecipient } from "age-encryption";
import { runner } from "node-pg-migrate";
import pg from "pg";
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { surviveLostConnections } from "../../src/db/lost-connection.js";
import { SERVING_LOCK, takeRestoreLock } from "../../src/audit/serving-lock.js";
import type { StartTool } from "../../src/backup/pg-tools.js";
import { readBackupKey, sealToFile, verifyBackup, type BackupHeader } from "../../src/backup/seal.js";
import { createServer } from "../../src/bootstrap.js";
import { runBackupCli } from "../../src/cli/backup.js";
import { runLoadCli } from "../../src/cli/load.js";
import { runReadAudit } from "../../src/cli/read-audit.js";
import { runRestoreCli, type RestoreHooks } from "../../src/cli/restore.js";
import { loadConfig, type Config } from "../../src/config.js";
import { unlockKeys } from "../../src/crypto/key-service.js";
import { openVersions } from "../../src/items/sealing.js";
import { createReadAuditSink, readAuditOpener } from "../../src/items/read-audit.js";
import { writesPausedUntil } from "../../src/items/read-log.js";
import { ErasureCopy } from "../../src/keyring/erasure-copy.js";
import { ERASURE_LOG_FILE, formatLog, parseLog } from "../../src/keyring/erasure-log.js";
import { createKeyringStore, KeyringStore } from "../../src/keyring/store.js";
import { makeWorld, type World } from "../helpers/authz.js";
import { containerTool, dumpAsSql, schemaOf, type ToolCall } from "../helpers/backup.js";
import { startPostgres } from "../helpers/db.js";
import { openContext, permitFor, seedVersion, type Seeded } from "../helpers/items.js";
import { makeKeyFile, startKeyed, type Keyed } from "../helpers/keys.js";
import { APP_TEST_PASSWORD, INDEXER_TEST_PASSWORD } from "../helpers/testdb.js";

const CANARY = "CANARY-backup-7f3a";
const HOUR = 60;
const DAY = 24 * HOUR;

describe("witan backup and witan load", () => {
  let k: Keyed;
  let w: World;
  let note: Seeded;
  let shared: Seeded;
  let target: StartedPostgreSqlContainer;
  let identity: string;
  let recipient: string;
  let macKey: KeyObject;
  let dir: string;

  beforeAll(async () => {
    k = await startKeyed();
    w = await makeWorld(k.db.pool, { pool: k.db.pool, ring: k.ring, keys: k.keys, clock: k.clock });
    const env = { keys: k.keys, ring: k.ring, pool: k.db.pool };
    const body = { title: `${CANARY} title`, content: `${CANARY} body` };
    note = await seedVersion(env, { orgId: w.orgId, scopeId: w.scopes.priv.alice, scopeKind: "private", status: "private", writer: w.alice, body });
    shared = await seedVersion(env, { orgId: w.orgId, scopeId: w.scopes.fin, scopeKind: "group", status: "published", writer: w.alice, versionNumber: 1, body });
    for (const e of ["write", "approve"]) await k.db.pool.query("insert into version_events (version_id, event) values ($1, $2)", [shared.id, e]);
    await k.db.pool.query("select readlog.ensure_partitions()");
    await k.db.pool.query("insert into readlog.entries (person_handle, version_id, recorded_scope_id) values ($1, 'readlog-canary', $2)", [w.bob, w.scopes.fin]);
    await k.db.pool.query("insert into erased_sources (version_id, source_version_id, recorded_scope_id, kind) values ('iv_deleted_canary', 'iv_source', $1, 'observed')", [w.scopes.fin]);
    await k.db.pool.query("insert into search.entries (version_id, tsv, embedding) values ($1, to_tsvector('searchcanary'), '[1,2,3]')", [note.id]);
    // Two records of the read audit: one of now, and one long past its 90 days, as in an old backup.
    for (const clock of [k.clock, { now: () => new Date("2020-01-01T00:00:00Z") }]) {
      await createReadAuditSink({ pool: k.db.app, ring: k.ring, keys: k.keys, clock }).write({ person: w.bob, agent: null, session: "s", versions: [{ id: shared.id, shown: "content" }] });
    }
    target = await startPostgres();
    identity = await generateIdentity();
    recipient = await identityToRecipient(identity);
    macKey = readBackupKey(k.kf.path).macKey;
  });
  afterAll(async () => {
    await target?.stop();
    await k?.stop();
  });
  beforeEach(async () => {
    await k.keys.tick();
    if (dir) rmSync(dir, { recursive: true, force: true });
    dir = mkdtempSync(join(tmpdir(), "witan-backup-"));
    return () => rmSync(dir, { recursive: true, force: true });
  });

  async function backup(o: { args?: string[]; env?: Record<string, string>; tool?: StartTool; cfg?: Config; wait?: (ms: number) => Promise<void> } = {}) {
    const out: string[] = [];
    const calls: ToolCall[] = [];
    const code = await runBackupCli(o.args ?? [], {
      env: { WITAN_BACKUP_DIR: dir, WITAN_BACKUP_RECIPIENT: recipient, ...o.env },
      cfg: () => o.cfg ?? k.db.cfg,
      clock: k.clock,
      out: (m) => out.push(m),
      err: (m) => out.push(m),
      startTool: o.tool ?? containerTool(k.db.container, calls),
      wait: o.wait ?? (async () => undefined),
    });
    return { code, text: out.join("\n"), calls };
  }
  const files = (kind: "items" | "keyring"): string[] => readdirSync(dir).filter((f) => f.startsWith(`witan-${kind}-`));
  const file = (kind: "items" | "keyring"): string => join(dir, files(kind).at(-1) as string);
  const content = async (path: string): Promise<{ header: BackupHeader; dump: Buffer }> => {
    const { header, dump } = await verifyBackup(path, { identity, macKey });
    const chunks: Uint8Array[] = [];
    for await (const c of dump()) chunks.push(c);
    return { header, dump: Buffer.concat(chunks) };
  };

  const envOf = (c: StartedPostgreSqlContainer): Record<string, string> => {
    const keyring = new URL(c.getConnectionUri());
    keyring.pathname = "/witan_keyring";
    return {
      WITAN_PUBLIC_BASE_URL: "http://localhost:3000",
      DATABASE_URL: c.getConnectionUri(),
      WITAN_KEYRING_DATABASE_URL: keyring.toString(),
      WITAN_APP_DB_PASSWORD: APP_TEST_PASSWORD,
      WITAN_INDEXER_DB_PASSWORD: INDEXER_TEST_PASSWORD,
      WITAN_KEK_FILE: k.kf.path,
    };
  };
  /** Without a word about the erasure log, a load of a keyring states here that its copy is lost. */
  const stated = (args: string[]): string[] => (args.includes("--keyring") && !args.some((x) => x.startsWith("--erasure-log")) ? [...args, "--erasure-log-lost"] : args);
  async function load(args: string[], o: { key?: string; tool?: StartTool; env?: Record<string, string>; hooks?: RestoreHooks } = {}) {
    const out: string[] = [];
    const code = await runLoadCli(stated(args), {
      cfg: loadConfig({ ...envOf(target), ...o.env }),
      clock: k.clock,
      identity: async () => o.key ?? `# created: today\n# public key: ${recipient}\n${identity}\n`,
      out: (m) => out.push(m),
      err: (m) => out.push(m),
      startTool: o.tool ?? containerTool(target),
      ...(o.hooks ? { restoreHooks: o.hooks } : {}),
    });
    return { code, text: out.join("\n") };
  }
  const pair = (): string[] => ["--items", file("items"), "--keyring", file("keyring")];
  const databases = async (c: StartedPostgreSqlContainer): Promise<string[]> => {
    const admin = new pg.Client({ connectionString: c.getConnectionUri() });
    await admin.connect();
    try {
      return (await admin.query<{ datname: string }>("select datname from pg_database where not datistemplate order by datname")).rows.map((r) => r.datname);
    } finally {
      await admin.end();
    }
  };
  /** Loses the item store database and makes it again, empty; the keyring stays. */
  async function loseItemStore(): Promise<void> {
    const admin = new pg.Client({ connectionString: envOf(target)["DATABASE_URL"]!.replace(/\/[^/]*$/, "/postgres") });
    await admin.connect();
    await admin.query(`drop database "${target.getDatabase()}" with (force)`);
    await admin.query(`create database "${target.getDatabase()}"`);
    await admin.end();
  }
  /** Makes the target volume new and empty again. */
  async function emptyTarget(): Promise<void> {
    const u = new URL(target.getConnectionUri());
    const db = u.pathname.slice(1);
    u.pathname = "/postgres";
    const c = new pg.Client({ connectionString: u.toString() });
    await c.connect();
    try {
      for (const d of ["witan_keyring", "witan_keyring_loading"]) await c.query(`drop database if exists ${d} with (force)`);
      await c.query(`drop database if exists "${db}" with (force)`);
      await c.query(`create database "${db}"`);
      for (const r of ["witan_app", "witan_indexer", "witan_keyring_indexer"]) await c.query(`drop role if exists ${r}`);
    } finally {
      await c.end();
    }
  }
  const targetTables = async (): Promise<number> => {
    const c = new pg.Client({ connectionString: target.getConnectionUri() });
    await c.connect();
    try {
      const keyring = (await c.query("select 1 from pg_database where datname like 'witan_keyring%'")).rowCount ?? 0;
      return keyring + (await c.query<{ n: number }>("select count(*)::int as n from pg_tables where schemaname not in ('pg_catalog', 'information_schema')")).rows[0]!.n;
    } finally {
      await c.end();
    }
  };

  describe("the round trip", () => {
    it("backs up, loads into a new empty volume, restores, starts, and a note opens with the copied key file", async () => {
      await emptyTarget();
      const b = await backup();
      for (const f of [file("items"), file("keyring")]) expect(b.text).toContain(createHash("sha256").update(readFileSync(f)).digest("hex"));
      expect(b.text).toContain(`Made by release ${(await content(file("items"))).header.release}.`);
      expect(b.code).toBe(0);
      const l = await load(["--items", file("items"), "--keyring", file("keyring")]);
      expect(l.text).toContain("deployment.restore written");
      expect(l.code).toBe(0);

      // Same tables, rights, policies and functions as the source, before any start of the server could repair them.
      expect(schemaOf(target, target.getDatabase())).toBe(schemaOf(k.db.container, k.db.container.getDatabase()));
      expect(schemaOf(target, "witan_keyring")).toBe(schemaOf(k.db.container, "witan_keyring"));

      const srv = await createServer(envOf(target), k.clock, { log: () => undefined });
      const cfg = loadConfig(envOf(target));
      const pool = new pg.Pool({ connectionString: cfg.databaseUrl });
      surviveLostConnections(pool);
      const keys = await unlockKeys(cfg, k.clock, { log: () => undefined });
      const ring = createKeyringStore(cfg);
      try {
        const ctx = openContext({ keys, ring, pool, app: srv.pool, clock: k.clock });
        const opened = await openVersions([permitFor(note.ref, w.alice), permitFor(shared.ref, w.bob)], ctx);
        expect(opened.opened.get(note.id)?.content).toBe(`${CANARY} body`);
        expect(opened.opened.get(shared.id)?.content).toBe(`${CANARY} body`);
        // The order of the events decides who is asked about a source (REQ-SEC-059): their numbers came along, the next ones are higher, and the counter sets none aside.
        const events = async (p: typeof pool) => (await p.query<{ id: string; event: string }>("select id, event from version_events order by id")).rows;
        const before = await events(k.db.pool);
        expect(before.map((e) => e.event)).toEqual(["write", "approve"]);
        expect(await events(pool)).toEqual(before);
        await pool.query("insert into version_events (version_id, event) values ($1, 'restore')", [shared.id]);
        expect(BigInt((await events(pool)).find((e) => e.event === "restore")?.id ?? 0)).toBeGreaterThan(BigInt(before[1]?.id ?? 0));
        expect((await pool.query("select cache_size::int as n from pg_sequences where sequencename = 'version_events_id_seq'")).rows).toEqual([{ n: 1 }]);
        const rec = (await pool.query("select attrs from audit_records where action = 'deployment.restore'")).rows;
        expect(rec, "the restore record names the start of the item store dump").toEqual([{ attrs: { backup_time: (await content(file("items"))).header.items_started_at, erasure_log_copy: "lost" } }]);
        expect(await writesPausedUntil(srv.pool, k.clock)).not.toBeNull();
        expect((await pool.query("select 1 from readlog.entries")).rowCount).toBe(0);
        expect((await pool.query("select window_seconds from read_log_state")).rows).toEqual([{ window_seconds: 28800 }]);
        // The read audit came with its keys, and what had expired went again before the server served (REQ-CRYPT-073, 074).
        expect((await pool.query("select count(*)::int as n from read_audit")).rows).toEqual([{ n: 1 }]);
        const lines: string[] = [];
        expect(await runReadAudit([], { cfg, clock: k.clock, out: (m) => lines.push(m), err: () => undefined })).toBe(0);
        expect(lines.map((x) => JSON.parse(x) as unknown)).toMatchObject([{ person: w.bob, versions: [{ id: shared.id, shown: "content" }] }]);
      } finally {
        await ring.close();
        await keys.close();
        await srv.app.close();
        await srv.pool.end();
        await pool.end();
      }

      // The volume is not empty any more: neither store is overwritten.
      const again = await load(["--items", file("items"), "--keyring", file("keyring")]);
      expect(again.code).toBe(1);
      expect(again.text).toContain("not empty");
    });

    it("keeps a live keyring: only the item store is loaded, and a second keyring is refused", async () => {
      await emptyTarget();
      await backup();
      expect((await load(["--items", file("items"), "--keyring", file("keyring")])).code).toBe(0);
      // The live keyring destroys the period key of an expired record; the item store backup still holds the record.
      const cfg = loadConfig(envOf(target));
      const keyring = new pg.Pool({ connectionString: cfg.keyringDatabaseUrl });
      surviveLostConnections(keyring);
      expect((await keyring.query("select witan_read_audit_destroy_keys()")).rowCount).toBe(1);
      await keyring.end();
      await loseItemStore();
      const refused = await load(["--items", file("items"), "--keyring", file("keyring")]);
      expect(refused.code).toBe(1);
      expect(refused.text).toContain("--keep-keyring");
      const kept = await load(["--items", file("items"), "--keep-keyring"]);
      expect(kept.text).toContain("deployment.restore written");
      expect(kept.code).toBe(0);
      const pool = new pg.Pool({ connectionString: cfg.databaseUrl });
      surviveLostConnections(pool);
      const ring = createKeyringStore(cfg);
      try {
        const rows = (await pool.query<{ record_id: string; person_handle: string; day: string; key_id: string; sealed: Buffer }>("select record_id, person_handle, day::text, key_id, sealed from read_audit order by day")).rows;
        const open = readAuditOpener({ ring, keys: k.keys, onBadKey: async () => undefined });
        const opened = await Promise.all(rows.map((x) => open({ recordId: x.record_id, person: x.person_handle, day: x.day, keyId: x.key_id, sealed: x.sealed })));
        expect(opened, "the expired record stays unreadable (TC-CRYPT-023 (c)), the other one opens").toMatchObject([{ ok: false, reason: "missing_key" }, { ok: true }]);
      } finally {
        await ring.close();
        await pool.end();
      }
    });

    it("counts the notes without a data key: a live keyring older than the item store is loaded with an error, and not restored", async () => {
      await emptyTarget();
      await backup();
      const first = await load(pair());
      expect(first.text).toContain("the data key of every note version is there (2 checked)");
      await loseItemStore();
      const late = await seedVersion({ keys: k.keys, ring: k.ring, pool: k.db.pool }, { orgId: w.orgId, scopeId: w.scopes.priv.alice, scopeKind: "private", status: "private", writer: w.alice, body: { title: "late", content: "late" } });
      try {
        k.clock.advanceMinutes(1);
        await backup();
      } finally {
        await k.db.pool.query("delete from item_versions where id = $1", [late.id]);
        await k.ring.deleteDataKey(late.dekId);
      }
      const r = await load(["--items", file("items"), "--keep-keyring"]);
      expect(r.text).toContain("1 of 3 note versions have no data key");
      expect(r.text).toContain("If the number is what you expect, finish with: witan restore --continue");
      expect(r.text).not.toContain("deployment.restore written");
      expect(r.code).toBe(1);
    });

    it("the keyring server is asked about the keyring: another deployment's keyring on the item store server is not touched, whether the load works or fails", async () => {
      await emptyTarget();
      await backup();
      // The item store goes to a new database on the server that also holds this test's own witan_keyring; the keyring goes to the target server.
      const item = new URL(k.db.cfg.databaseUrl);
      item.pathname = "/other_items";
      const env = { DATABASE_URL: item.toString() };
      const byPort = (args: string[] = []): StartTool => (tool, a, e) => (e["PGPORT"] === item.port ? containerTool(k.db.container)(tool, [...a, ...args], e) : containerTool(target)(tool, a, e));
      await k.db.pool.query("create database other_items");
      const before = await databases(k.db.container);
      try {
        const failed = await load(pair(), { env, tool: byPort(["--no-such-option"]) });
        expect([failed.code, failed.text.includes("Nothing was loaded")]).toEqual([1, true]);
        expect(await databases(k.db.container)).toEqual(before);
        expect(await targetTables()).toBe(0);
        const r = await load(pair(), { env, tool: byPort() });
        expect(r.text).toContain("deployment.restore written");
        expect(r.code).toBe(0);
        expect(await databases(k.db.container)).toEqual(before);
        expect(await databases(target)).toContain("witan_keyring");
      } finally {
        await k.db.pool.query("drop database other_items with (force)");
      }
    });

    it("the database goes away while the item store loads: the message does not say that nothing was loaded, no keyring looks live, and the next load cleans up", async () => {
      await emptyTarget();
      await backup();
      const direct = new URL(target.getConnectionUri());
      const sockets = new Set<Socket>();
      const proxy = createTcpServer((s) => {
        const up = createConnection(Number(direct.port), direct.hostname);
        for (const x of [s, up]) sockets.add(x.on("error", () => undefined));
        s.pipe(up).pipe(s);
      });
      await new Promise<void>((ok) => proxy.listen(0, "127.0.0.1", ok));
      const through = (u: string): string => u.replace(`:${direct.port}/`, `:${String((proxy.address() as AddressInfo).port)}/`);
      const e = envOf(target);
      let n = 0;
      const tool: StartTool = (t, a, env) => {
        if (++n < 2) return containerTool(target)(t, a, env);
        proxy.close();
        for (const s of sockets) s.destroy();
        return spawn("sh", ["-c", "echo 'connection to server lost' >&2; exit 1"], { stdio: "pipe" });
      };
      const r = await load(pair(), { tool, env: { DATABASE_URL: through(e["DATABASE_URL"]!), WITAN_KEYRING_DATABASE_URL: through(e["WITAN_KEYRING_DATABASE_URL"]!) } });
      expect(n).toBe(2);
      expect(r.code).toBe(1);
      expect(r.text).toContain("load failed: pg_restore: the database could not be reached");
      expect(r.text).toContain("Part of the backup may still be in the database");
      expect(r.text).not.toContain("Nothing was loaded");
      const left = await databases(target);
      expect([left.includes("witan_keyring"), left.includes("witan_keyring_loading")]).toEqual([false, true]);
      const again = await load(pair());
      expect(again.text).toContain("removed the part of a keyring that a stopped load had left");
      expect(again.code).toBe(0);
      expect(await databases(target)).not.toContain("witan_keyring_loading");
      // Stopped one step later, the item store is complete and the keyring has its temporary name: no server starts on that.
      const admin = new pg.Client({ connectionString: target.getConnectionUri() });
      await admin.connect();
      await admin.query("alter database witan_keyring rename to witan_keyring_loading").finally(() => admin.end());
      await expect(createServer(envOf(target), k.clock, { log: () => undefined })).rejects.toThrow("witan: cannot start");
    });

    it("a restore step that breaks off says that the backup is loaded and how to finish; the load's lock is held until then", async () => {
      await emptyTarget();
      await backup();
      const holders: number[] = [];
      const holder = async (): Promise<void> => {
        const c = new pg.Client({ connectionString: target.getConnectionUri() });
        await c.connect();
        holders.push(...(await c.query<{ pid: number }>("select pid from pg_locks where locktype = 'advisory' and objid = $1 and granted", [SERVING_LOCK])).rows.map((x) => x.pid));
        await c.end();
      };
      let asked: Promise<void> | undefined;
      const tool: StartTool = (t, a, env) => {
        asked ??= holder();
        return containerTool(target)(t, a, env);
      };
      const hooks: RestoreHooks = {
        afterReadLog: async () => {
          await holder();
          throw Object.assign(new Error("terminating connection"), { code: "57P01" });
        },
      };
      const r = await load(pair(), { tool, hooks });
      await asked;
      expect(holders).toHaveLength(2);
      expect(holders[1]).toBe(holders[0]);
      expect(r.text).toContain("restore failed: it stopped (db_57P01)");
      expect(r.text).toContain("The backup is loaded, but the restore is not done, and the server does not start before that.");
      expect(r.code).toBe(1);
      const lock = await takeRestoreLock(target.getConnectionUri());
      expect(lock, "the lock is free again").not.toBeNull();
      await lock?.release();
    });

    it("a load that fails half way leaves both databases empty, so it can be run again", async () => {
      await emptyTarget();
      await backup();
      const real = containerTool(target);
      let n = 0;
      const failing: StartTool = (tool, args, env) => (++n === 2 ? real(tool, [...args, "--no-such-option"], env) : real(tool, args, env));
      const r = await load(["--items", file("items"), "--keyring", file("keyring")], { tool: failing });
      expect(n).toBe(2);
      expect(r.code).toBe(1);
      expect(await targetTables()).toBe(0);
      expect((await load(["--items", file("items"), "--keyring", file("keyring")])).code).toBe(0);
    });
  });

  describe("the erasure log outside the database (REQ-CRYPT-132, REQ-CRYPT-062)", () => {
    let logDir: string;
    let source: pg.Client;
    let gone: Seeded;
    const logFile = (): string => join(logDir, ERASURE_LOG_FILE);
    const withDir = (): Record<string, string> => ({ WITAN_ERASURE_LOG_DIR: logDir });
    const writeCopy = (): Promise<void> => new ErasureCopy({ dir: logDir, ring: k.ring, keys: k.keys, alerts: { pool: k.db.pool, clock: k.clock }, log: () => undefined }).run();
    const erase = (v: Seeded): Promise<boolean> => k.ring.eraseDataKey({ versionId: v.id, dekId: v.dekId, scopeId: w.scopes.priv.alice, at: k.clock.now(), actionId: `act_${v.id}` });
    const seed = (): Promise<Seeded> =>
      seedVersion({ keys: k.keys, ring: k.ring, pool: k.db.pool }, { orgId: w.orgId, scopeId: w.scopes.priv.alice, scopeKind: "private", status: "private", writer: w.alice, body: { title: "gone", content: "gone" } });
    /** The file of a log without a delete. */
    const emptyLog = (): string => formatLog([], { key: k.keys.erasureLogKey(), orgId: w.orgId, orgKeyVersion: k.keys.orgKeyVersion });
    /** The file with the end of line `n` cut off. */
    const hurt = (text: string, n: number): string => text.split("\n").map((l, i) => (i === n - 1 ? l.slice(0, -40) : l)).join("\n");
    /** The file with one more line, before the last one, which nobody can read. */
    const oneMore = (text: string): string => text.replace(/(?=\{"end")/, '{"entry":2\n');
    const saved = (o: Parameters<typeof backup>[0] = {}) => backup({ ...o, cfg: { ...k.db.cfg, erasureLogDir: logDir } });
    /** In the restored keyring: the log, and whether the key of the deleted note is there. */
    async function restored(): Promise<{ log: Array<{ entry: number; kind: string; version_id: string | null }>; key: boolean }> {
      const c = new pg.Client({ connectionString: envOf(target)["WITAN_KEYRING_DATABASE_URL"] });
      await c.connect();
      try {
        const log = (await c.query("select entry::int, kind, version_id from erasure_log order by entry")).rows;
        return { log, key: (await c.query("select 1 from item_data_keys where dek_id = $1", [gone.dekId])).rowCount !== 0 };
      } finally {
        await c.end();
      }
    }
    /** The restores that the target's keyring went through, the newest last. */
    async function restores(): Promise<string[]> {
      const c = new pg.Client({ connectionString: envOf(target)["WITAN_KEYRING_DATABASE_URL"] });
      await c.connect();
      try {
        return (await c.query<{ action_id: string }>("select action_id from keyring_restores order by number")).rows.map((r) => r.action_id);
      } finally {
        await c.end();
      }
    }
    /** Deletes a version in the restored brain, as its server does. */
    async function eraseThere(v: Seeded, actionId = `act_${v.id}`): Promise<void> {
      const ring = createKeyringStore(loadConfig(envOf(target)));
      try {
        expect(await ring.eraseDataKey({ versionId: v.id, dekId: v.dekId, scopeId: w.scopes.priv.alice, at: k.clock.now(), actionId })).toBe(true);
      } finally {
        await ring.close();
      }
    }
    const restore = (...args: string[]) => restoreWith({}, ...args);
    const stopped = () => Promise.reject(new Error("stopped"));
    const goOn = (hooks: RestoreHooks = {}) => runRestore(hooks, ["--continue"]);
    const restoreWith = (hooks: RestoreHooks, ...args: string[]) => runRestore(hooks, ["--backup-time", k.clock.now().toISOString(), ...args]);
    /** With a hook that throws the command stops there, as after a power cut: `code` is then null. */
    async function runRestore(hooks: RestoreHooks, args: string[]) {
      const out: string[] = [];
      const say = (m: string) => out.push(m);
      const code = await runRestoreCli(args, { cfg: loadConfig({ ...envOf(target), ...withDir() }), clock: k.clock, out: say, err: say, hooks }).catch((e: Error) => {
        if (e.message !== "stopped") throw e;
        return null;
      });
      return { code, text: out.join("\n") };
    }
    /** What each restore record in the target's audit log says: the number of late entries, and whether the copy was lost. */
    async function recorded(): Promise<unknown[][]> {
      const c = new pg.Client({ connectionString: target.getConnectionUri() });
      await c.connect();
      try {
        const { rows } = await c.query<{ n: unknown; copy: unknown }>("select counts->'late_entries' as n, attrs->>'erasure_log_copy' as copy from audit_records where action = 'deployment.restore' order by seq");
        return rows.map((r) => [r.n, r.copy]);
      } finally {
        await c.end();
      }
    }
    async function forgetAlerts(): Promise<void> {
      const c = new pg.Client({ connectionString: target.getConnectionUri() });
      await c.connect();
      await c.query("delete from integrity_alerts");
      await c.end();
    }
    /** Two more notes that are in the backup, for the tests that need deletes on both sides. */
    async function withTwoMore(use: (b: Seeded, c: Seeded) => Promise<void>): Promise<void> {
      const more = [await seed(), await seed()] as const;
      try {
        await use(...more);
      } finally {
        await k.db.pool.query("delete from item_versions where id = any($1::text[])", [more.map((v) => v.id)]);
        await source.query("delete from item_data_keys where dek_id = any($1::text[])", [more.map((v) => v.dekId)]);
      }
    }
    /** Starts the server on the restored stores and stops it again: the alerts it raised, and the file it left. */
    async function startServer(): Promise<{ alerts: string[]; kinds: Array<string | undefined>; text: string }> {
      const srv = await createServer({ ...envOf(target), ...withDir() }, k.clock, { log: () => undefined });
      await srv.app.close();
      await srv.pool.end();
      const c = new pg.Client({ connectionString: target.getConnectionUri() });
      await c.connect();
      try {
        const text = readFileSync(logFile(), "utf8");
        return { alerts: (await c.query<{ kind: string }>("select kind from integrity_alerts where kind like 'erasure%'")).rows.map((r) => r.kind), kinds: parseLog(text).map((l) => l.entry?.kind), text };
      } finally {
        await c.end();
      }
    }

    beforeEach(async () => {
      logDir = mkdtempSync(join(tmpdir(), "witan-erasure-log-"));
      source = new pg.Client({ connectionString: k.db.cfg.keyringDatabaseUrl });
      await source.connect();
      await source.query("truncate erasure_log");
      gone = await seed();
      await emptyTarget();
      return async () => {
        chmodSync(logDir, 0o700);
        rmSync(logDir, { recursive: true, force: true });
        await k.db.pool.query("delete from item_versions where id = $1", [gone.id]);
        await source.query("delete from item_data_keys where dek_id = $1", [gone.dekId]);
        await source.query("truncate erasure_log");
        await source.end();
      };
    });

    it("a note deleted after the backup stays unreadable: the load needs the copy, and destroys the key again", async () => {
      await writeCopy();
      expect((await saved()).code).toBe(0);
      await erase(gone);
      await writeCopy();
      const copy = readFileSync(logFile(), "utf8");
      const files = ["--items", file("items"), "--keyring", file("keyring")];

      const silent = await runLoadCli(files, { cfg: loadConfig(envOf(target)), clock: k.clock, identity: async () => identity, out: () => undefined, err: () => undefined, startTool: containerTool(target) });
      expect([silent, await targetTables()], "nothing is loaded without a word about the copy").toEqual([64, 0]);
      writeFileSync(join(dir, "damaged.jsonl"), copy.replace(gone.id, "iv_other"));
      const damaged = await load([...files, "--erasure-log", join(dir, "damaged.jsonl")]);
      expect(damaged.text).toContain(`${join(dir, "damaged.jsonl")} has no line that this brain can read`);
      expect(damaged.text).toContain("Nothing was loaded");
      expect([damaged.code, await targetTables()]).toEqual([1, 0]);

      const r = await load([...files, "--erasure-log", logFile()], { env: withDir() });
      expect(r.text).toContain(`the erasure log goes up to number 1, and the latest time in it is ${k.clock.now().toISOString()}. Deletes after this time are not known here`);
      expect(r.text).toContain("erasure log: 1 entries added from the files, 0 numbers recorded as lost, the keys of 1 notes destroyed again");
      expect(r.code).toBe(0);
      expect(await restored()).toEqual({ log: [{ entry: 1, kind: "version", version_id: gone.id }], key: false });

      // Once more changes nothing.
      const again = await restore("--erasure-log", logFile());
      expect(again.text).toContain("erasure log: 0 entries added from the files, 0 numbers recorded as lost, the keys of 0 notes destroyed again");
      expect(again.code).toBe(0);
      expect(await startServer()).toEqual({ alerts: [], kinds: ["version"], text: copy });
    });

    it("the log of a test copy: a live restore refuses it until its restore is named, and a load uses it with a warning (REQ-CRYPT-132 items 6, 7)", async () => {
      await saved();
      // The test copy: the backup is loaded, and a note is deleted there.
      expect((await load(pair())).code).toBe(0);
      const [test] = await restores();
      expect((await restored()).log).toEqual([]);
      await eraseThere(gone);
      await startServer();
      const copy = join(dir, "test-copy.jsonl");
      renameSync(logFile(), copy);
      expect(parseLog(readFileSync(copy, "utf8"))[0]?.entry).toMatchObject({ version_id: gone.id, history: test });

      // The real brain: another load of the same backup.
      await emptyTarget();
      expect((await load(pair())).code).toBe(0);
      expect((await restore("--keep-keyring")).code).toBe(0);
      const own = await restores();
      expect([own.length, own.includes(test!)], "every restore has a row, also with the live keyring").toEqual([2, false]);
      for (const args of [[], ["--erasure-log-lost"], ["--accept-history", "act_other"]]) {
        const r = await restore("--erasure-log", copy, ...args);
        expect(r.text, args.join(" ")).toContain(`1 entry of the files you gave is from after a restore that this keyring never went through: action ID ${test!}, the first of ${k.clock.now().toISOString()}`);
        expect(r.text).toContain(`add --accept-history ${test!}`);
        expect(r.text, "both ways (adversarial C2)").toContain(`add --leave-history ${test!}`);
        expect([r.code, (await restored()).key, await restores()]).toEqual([1, true, own]);
      }
      // A load that keeps the live keyring asks as a restore does.
      await loseItemStore();
      const kept = ["--items", file("items"), "--keep-keyring", "--erasure-log", copy];
      const asked = await load(kept);
      expect(asked.text).toContain(`--accept-history ${test!}`);
      expect(asked.text).toContain("Nothing was loaded");
      expect([asked.code, await targetTables()], "only the live keyring is there").toEqual([1, 1]);
      expect((await load([...kept, "--accept-history", test!])).code).toBe(0);
      expect(await restored()).toEqual({ log: [{ entry: 1, kind: "version", version_id: gone.id }], key: false });
      const after = await restores();
      expect([after.slice(0, 3), after.length], "known now, and not the newest").toEqual([[...own, test], 4]);
      expect((await restore("--erasure-log", copy)).code).toBe(0);

      // A load brings its own keyring, so a wrong choice can be put right.
      await emptyTarget();
      const stopped = await load([...pair(), "--erasure-log", copy], { hooks: { afterReadLog: () => Promise.reject(new Error("stopped")) } });
      expect(stopped.text).toContain(`ATTENTION: 1 entry of the files you gave is from after a restore that the keyring of this backup never went through: action ID ${test!}`);
      expect(stopped.text).toContain(`start again with a new, empty volume and add --leave-history ${test!}`);
      expect(stopped.text).toContain("People erased in that history are erased here too. Their notes that are shared in this backup stay");
      expect(stopped.text).toMatch(/the server does not start before that\. Remove the cause and run: witan restore --continue$/);
      expect([stopped.code, (await restored()).key, (await restores())[0], (await restores()).length]).toEqual([1, false, test, 2]);
      expect((await goOn()).code).toBe(0);
    });

    it("a copy that turns up after a new delete is added at the end, once the operator has seen what it does; and a second one after it (REQ-CRYPT-132 item 8, adversarial A1)", () =>
      withTwoMore(async (here, third) => {
        await saved();
        await erase(gone);
        const copyEnds = `the copy goes up to number 1, and the latest delete in it is of ${k.clock.now().toISOString()}. Deletes made after that time and before the database was put back are not known here, and those notes can still be read. If you expect a later one, look for a newer copy`;
        k.clock.advanceMinutes(1);
        await writeCopy();
        const [first, second] = [join(dir, "first.jsonl"), join(dir, "second.jsonl")];
        copyFileSync(logFile(), first);
        await erase(third);
        await writeCopy();
        renameSync(logFile(), second);
        expect((await load(pair(), { env: withDir() })).code).toBe(0);
        await eraseThere(here);
        await startServer();
        const before = [await restored(), await restores()];

        for (const args of [[], ["--late-copy", "2"], ["--late-copy", "0"]]) {
          const r = await restore("--erasure-log", first, ...args);
          expect(r.text, args.join(" ")).toMatch(new RegExp(`nothing was changed[^]*1 delete of these files has a number that holds another delete in the log[^]*this destroys the keys of these versions for good: ${gone.id}:\n  - 1 from before the first restore of this keyring\n[^]*\n  If that is what you want, add --late-copy 1`));
          expect(r.text, "how far the copy goes, before he confirms (Remy R6)").toContain(`\n  - ${first}: the copy goes up to number 1, and the latest delete in it is of ${(parseLog(readFileSync(first, "utf8"))[0]!.entry as { time: string }).time}. Deletes made after that time`);
          expect([r.code, [await restored(), await restores()]]).toEqual([1, before]);
        }
        const done = await restore("--erasure-log", first, "--late-copy", "1");
        expect(done.text).toContain("the keys of 1 notes destroyed again");
        expect(done.text).toContain(copyEnds);
        expect(done.text).not.toContain("the erasure log goes up to");
        expect(done.code).toBe(0);
        expect(await restored()).toEqual({ log: [{ entry: 1, kind: "version", version_id: here.id }, { entry: 2, kind: "version", version_id: gone.id }], key: false });

        expect((await restore("--erasure-log", second, "--late-copy", "1")).code).toBe(0);
        expect((await restored()).log.map((e) => e.version_id)).toEqual([here.id, gone.id, third.id]);
        expect(await recorded()).toEqual([[null, "lost"], [1, null], [1, null]]);
        const { alerts, text } = await startServer();
        const entries = parseLog(text).map((l) => l.entry);
        expect([alerts, entries.map((e) => e?.entry)]).toEqual([[], [1, 2, 3]]);
        expect(entries[1], "time, action and history are those of the delete").toEqual({ ...parseLog(readFileSync(first, "utf8"))[0]!.entry, entry: 2 });
        expect(readdirSync(logDir), "the server's own file was no late copy, so it stayed").toEqual([ERASURE_LOG_FILE]);
      }));

    it("the server's own file as the late copy: a stop at each step can be finished, the server starts only then, and it sets the file aside", () =>
      withTwoMore(async (here) => {
        await saved();
        expect((await load(pair())).code).toBe(0);
        await erase(gone);
        await writeCopy();
        const file = readFileSync(logFile(), "utf8");
        await eraseThere(here);
        expect((await startServer()).alerts).toEqual(["erasure_log_ahead"]);
        const args = ["--erasure-log", logFile(), "--late-copy", "1"];
        // The service of the guide may only read that folder.
        chmodSync(logDir, 0o500);
        const state = async () => [(await restored()).log.length, (await restored()).key];
        // Before the first change a stop has done nothing, and the server still says what is wrong.
        expect([(await restoreWith({ beforeReplay: stopped }, ...args)).code, await state()]).toEqual([null, [1, true]]);
        expect((await startServer()).alerts).toEqual(["erasure_log_ahead"]);
        // After it the deletes are in, and one command finishes the rest, wherever it stopped.
        expect([(await restoreWith({ afterPause: stopped }, ...args)).code, await state()]).toEqual([null, [2, false]]);
        for (const step of ["afterReadLog", "afterVerify", "afterRecord"] as const) {
          await expect(startServer(), step).rejects.toThrow(/Finish it with the server stopped, in the service backup: witan restore --continue$/);
          expect((await goOn({ [step]: stopped })).code, step).toBeNull();
        }
        expect((await goOn()).code).toBe(0);
        expect([await state(), readdirSync(logDir), readFileSync(logFile(), "utf8")]).toEqual([[2, false], [ERASURE_LOG_FILE], file]);
        chmodSync(logDir, 0o700);
        await forgetAlerts();
        expect(await startServer()).toMatchObject({ alerts: [], kinds: ["version", "version"] });
        expect(readdirSync(logDir)).toEqual([expect.stringMatching(/^witan-erasure-log-replaced-/), ERASURE_LOG_FILE]);
        // The old file has other entries under the same numbers, but the log names all its keys: it stops no later restore.
        expect((await restore("--keep-keyring")).code).toBe(0);
        // The runs that stopped before the record have none. The next one has their number, and so has the one after it, because the first stopped before the floor.
        expect(await recorded()).toEqual([[null, "lost"], [1, null], [1, null], [null, null]]);
      }));

    it("a late copy that stopped after the keyring part: the next record has the number, whatever finishes it (REQ-AUD-063, TC-CRYPT-044 (l), Kai)", () =>
      withTwoMore(async (here) => {
        await saved();
        await erase(gone);
        await writeCopy();
        const copy = join(dir, "copy.jsonl");
        renameSync(logFile(), copy);
        for (const finish of [goOn, () => restore("--keep-keyring"), () => restore("--erasure-log", copy)]) {
          await emptyTarget();
          expect((await load(pair())).code).toBe(0);
          await eraseThere(here);
          expect((await restoreWith({ afterVerify: stopped }, "--erasure-log", copy, "--late-copy", "1")).code).toBeNull();
          expect([(await restored()).key, await recorded()], "the key is gone, and no record says so yet").toEqual([false, [[null, "lost"]]]);
          expect((await finish()).code).toBe(0);
          expect((await restore("--keep-keyring")).code).toBe(0);
          expect(await recorded(), "told once").toEqual([[null, "lost"], [1, null], [null, null]]);
        }
      }));

    it("a stop after the record: the next record repeats the number, and the one after it does not", () =>
      withTwoMore(async (here) => {
        await saved();
        await erase(gone);
        await writeCopy();
        const copy = join(dir, "copy.jsonl");
        renameSync(logFile(), copy);
        expect((await load(pair())).code).toBe(0);
        await eraseThere(here);
        expect((await restoreWith({ afterRecord: stopped }, "--erasure-log", copy, "--late-copy", "1")).code).toBeNull();
        for (let n = 0; n < 2; n++) expect((await restore("--keep-keyring")).code).toBe(0);
        expect(await recorded()).toEqual([[null, "lost"], [1, null], [1, null], [null, null]]);
      }));

    it("a stated loss that stopped after the keyring part is recorded, also when the next run does not state it", async () => {
      await saved();
      const r = await load(pair(), { hooks: { afterVerify: stopped } });
      expect([r.code, await recorded()]).toEqual([1, []]);
      for (let n = 0; n < 2; n++) expect((await restore("--keep-keyring")).code).toBe(0);
      expect(await recorded()).toEqual([[null, "lost"], [null, null]]);
    });

    it("a newer file in the server's own folder is never passed over with a late copy either (REQ-CRYPT-132 item 4, Remy R1)", () =>
      withTwoMore(async (here, third) => {
        await saved();
        expect((await load(pair())).code).toBe(0);
        await erase(gone);
        await writeCopy();
        const older = join(dir, "older.jsonl");
        copyFileSync(logFile(), older);
        await erase(third);
        await writeCopy();
        const live = readFileSync(logFile(), "utf8");
        await eraseThere(here);
        const before = [await restored(), await restores()];
        for (const args of [["1"], ["1", "--erasure-log-lost"]]) {
          const r = await restore("--erasure-log", older, "--late-copy", ...args);
          expect(r.text, args.join(" ")).toContain(`${logFile()} knows 1 delete that is not used yet, up to number 2, the latest of ${k.clock.now().toISOString()}: add --erasure-log ${logFile()}`);
          expect(r.text, "the number is that of both files (Remy R3)").toContain("add --late-copy 2");
          expect([r.code, [await restored(), await restores()], readdirSync(logDir), readFileSync(logFile(), "utf8")]).toEqual([1, before, [ERASURE_LOG_FILE], live]);
        }
        expect((await restore("--erasure-log", older, "--erasure-log", logFile(), "--late-copy", "2")).code).toBe(0);
        expect((await restored()).log.map((e) => e.version_id)).toEqual([here.id, gone.id, third.id]);
      }));

    it("a damaged line in the server's own file stops a late copy until the copy settles it or the loss is stated, also under a number that the log holds (adversarial A2, Cass)", () =>
      withTwoMore(async (here, third) => {
        await saved();
        await erase(gone);
        await writeCopy();
        const [older, better] = [join(dir, "older.jsonl"), join(dir, "better.jsonl")];
        copyFileSync(logFile(), older);
        await erase(third);
        await writeCopy();
        copyFileSync(logFile(), better);
        const damaged = hurt(readFileSync(better, "utf8"), 2);
        const thirdHeld = async () => {
          const ring = new pg.Client({ connectionString: envOf(target)["WITAN_KEYRING_DATABASE_URL"] });
          await ring.connect();
          const { rowCount } = await ring.query("select 1 from item_data_keys where dek_id = $1", [third.dekId]);
          await ring.end();
          return rowCount !== 0;
        };
        const back = async () => {
          await emptyTarget();
          expect((await load(pair())).code).toBe(0);
          await eraseThere(here);
          for (const f of readdirSync(logDir)) rmSync(join(logDir, f));
          writeFileSync(logFile(), damaged);
        };

        await back();
        const before = [await restored(), await restores()];
        const late = ["--erasure-log", older, "--late-copy", "1"];
        const says = `${logFile()} has damaged lines (number 2). Notes deleted under them can be read.`;
        const r = await restore(...late);
        expect(r.text).toContain(`${says} Look for a better copy and add it with --erasure-log. If there is none, add --erasure-log-lost: `);
        expect([r.code, [await restored(), await restores()], readFileSync(logFile(), "utf8")]).toEqual([1, before, damaged]);
        const done = await restore(...late, "--erasure-log-lost");
        expect(done.text).toContain(`${says} The audit log records the copy as lost`);
        expect([done.code, (await restored()).key, await thirdHeld()]).toEqual([0, false, true]);
        expect(await recorded()).toEqual([[null, "lost"], [1, "lost"]]);
        expect((await startServer()).alerts).toEqual([]);
        expect(readdirSync(logDir)).toEqual([expect.stringMatching(/^witan-erasure-log-replaced-/), ERASURE_LOG_FILE]);
        // The better copy turns up after that.
        expect((await restore("--erasure-log", better, "--late-copy", "1")).code).toBe(0);
        expect([await thirdHeld(), (await recorded()).at(-1)]).toEqual([false, [1, null]]);

        // The better copy at once: it shows what the damaged line said, so nothing is lost.
        await back();
        const settled = await restore("--erasure-log", better, "--late-copy", "2");
        expect(settled.text).toContain(`${logFile()} has damaged lines for number 2. Nobody can read what was there. It is taken for what the log has: 2 deleted`);
        expect([settled.code, (await restored()).key, await thirdHeld(), await recorded()]).toEqual([0, false, false, [[null, "lost"], [2, null]]]);
      }));

    it("a number that is missing in the copy itself is never passed over, also when the log holds it (REQ-CRYPT-132 items 4, 8, Cass G1)", () =>
      withTwoMore(async (here, third) => {
        await saved();
        expect((await load(pair())).code).toBe(0);
        await erase(gone);
        await erase(third);
        await writeCopy();
        const copy = join(dir, "copy.jsonl");
        const lines = readFileSync(logFile(), "utf8").split("\n");
        rmSync(logFile());
        await eraseThere(here);
        writeFileSync(copy, hurt(lines.join("\n"), 1));
        const damaged = await restore("--erasure-log", copy);
        expect(damaged.text).toContain(`${copy} has damaged lines (number 1)`);
        expect(damaged.text).toContain("add --erasure-log-lost: the other lines are still used, and the audit log records the loss");
        // The operator cuts the damaged line out.
        writeFileSync(copy, lines.slice(1).join("\n"));
        const before = [await restored(), await restores()];
        const silent = await restore("--erasure-log", copy);
        expect(silent.text).toContain(`${copy} has no line for number 1. Notes deleted under them can be read`);
        expect(silent.text).toContain("add --erasure-log-lost");
        expect([silent.code, [await restored(), await restores()]]).toEqual([1, before]);
        expect((await restore("--erasure-log", copy, "--erasure-log-lost")).code).toBe(0);
        expect(await restored(), "number 1 is another delete, so it does not become `lost`").toEqual({ log: [here, third].map((v, i) => ({ entry: i + 1, kind: "version", version_id: v.id })), key: true });
        expect(await recorded()).toEqual([[null, "lost"], [null, "lost"]]);
      }));

    it("a late copy with a gap is refused until the loss is stated, and its record says that the copy is lost (Cass G1)", () =>
      withTwoMore(async (here, third) => {
        await saved();
        await erase(third);
        await erase(gone);
        await writeCopy();
        const copy = join(dir, "copy.jsonl");
        writeFileSync(copy, readFileSync(logFile(), "utf8").split("\n").slice(1).join("\n"));
        rmSync(logFile());
        expect((await load(pair())).code).toBe(0);
        await eraseThere(here);
        await eraseThere(third);
        const late = ["--erasure-log", copy, "--late-copy", "1"];
        const shown = await restore(...late);
        expect(shown.text).toMatch(/nothing was changed[^]*has no line for number 1\. /);
        expect([shown.code, (await restored()).key]).toEqual([1, true]);
        expect((await restore(...late, "--erasure-log-lost")).code).toBe(0);
        expect((await restored()).key).toBe(false);
        expect(await recorded()).toEqual([[null, "lost"], [1, "lost"]]);
      }));

    it("a copy that is refused after a new delete: each command takes it as a late copy, and ends with the key gone (Cass choice 2, adversarial A4, B3)", () =>
      withTwoMore(async (here) => {
        // The keyring of the backup knows a delete that the copy does not, and the other way round.
        await erase(here);
        await saved();
        await source.query("truncate erasure_log");
        await erase(gone);
        await writeCopy();
        const copy = join(dir, "copy.jsonl");
        renameSync(logFile(), copy);
        const how = "add --late-copy 1";
        const kept = ["--items", file("items"), "--keep-keyring"];
        const late = [...pair(), "--erasure-log", copy];
        const asked = await load(late, { env: withDir() });
        expect(asked.text).toContain(how);
        expect([asked.code, await targetTables()]).toEqual([1, 0]);
        expect((await load([...late, "--late-copy", "1"], { env: withDir() })).code).toBe(0);
        expect([(await restored()).key, await recorded()]).toEqual([false, [[1, null]]]);

        await emptyTarget();
        expect((await load([...pair(), "--erasure-log-lost"], { env: withDir() })).code).toBe(0);
        expect((await restore("--erasure-log", copy)).text).toContain(how);
        await loseItemStore();
        const live = await load([...kept, "--erasure-log", copy], { env: withDir() });
        expect(live.text).toContain(how);
        // A live keyring has no loss to state: refused before the item store is written.
        const stating = await load([...kept, "--erasure-log-lost"], { env: withDir() });
        expect(stating.text).toContain("--keep-keyring keeps the keyring that knows every delete, so there is no loss to state");
        expect([live.code, stating.code, await targetTables()], "only the live keyring is there").toEqual([1, 64, 1]);
        expect((await load([...kept, "--erasure-log", copy, "--late-copy", "1"], { env: withDir() })).code).toBe(0);
        expect((await restored()).key).toBe(false);
        expect(await recorded()).toEqual([[1, null]]);
      }));

    it("the late copy of a test load needs its restore named as well as the number", () =>
      withTwoMore(async (here) => {
        await saved();
        expect((await load(pair())).code).toBe(0);
        const [test] = await restores();
        await eraseThere(gone);
        await startServer();
        const copy = join(dir, "test-copy.jsonl");
        renameSync(logFile(), copy);
        await emptyTarget();
        expect((await load(pair())).code).toBe(0);
        await eraseThere(here);
        for (const [more, asked] of [[[], [true, true]], [["--late-copy", "1"], [true, false]], [["--accept-history", test!], [false, true]]] as const) {
          const r = await restore("--erasure-log", copy, ...more);
          expect([r.text.includes(`add --accept-history ${test!}`), r.text.includes("add --late-copy 1")], more.join(" ")).toEqual(asked);
          expect([r.code, (await restored()).key]).toEqual([1, true]);
        }
        expect((await restore("--erasure-log", copy, "--late-copy", "1", "--accept-history", test!)).code).toBe(0);
        expect((await restored()).key).toBe(false);
        expect((await restores()).indexOf(test!)).toBe(1);
      }));

    it("a newer file in the server's folder that comes from a test copy gives the two cases, the real one first (adversarial A3, B2)", () =>
      withTwoMore(async (here) => {
        await saved();
        expect((await load(pair())).code).toBe(0);
        const [test] = await restores();
        await eraseThere(here);
        const at = k.clock.now().toISOString();
        await startServer();
        await erase(gone);
        const right = join(dir, "right.jsonl");
        writeFileSync(right, formatLog(await k.ring.erasureLogNow(), { key: k.keys.erasureLogKey(), orgId: w.orgId, orgKeyVersion: k.keys.orgKeyVersion }));
        await emptyTarget();
        const r = await load([...pair(), "--erasure-log", right], { env: withDir() });
        expect(r.text).toContain(
          `- ${logFile()} knows 1 delete that is not used yet, up to number 1, the latest of ${at}; 1 of them from after a restore that this keyring never went through, action ID ${test!}. There are two ways to get this:
  - An older backup of this brain was put back before that time. Then these are real deletes: add --erasure-log ${logFile()} --accept-history ${test!}
  - It is the file of a test copy. Then these deletes must not be used, because that destroys the keys of notes for good: add --leave-history ${test!}`,
        );
        expect([r.code, await targetTables()]).toEqual([1, 0]);
        // The second way: nothing of the file is used, and that is on record.
        const left = await load([...pair(), "--erasure-log", right, "--leave-history", test!], { env: { ...withDir(), WITAN_BACKUP_DIR: dir } });
        expect(left.text).toContain(`left out, as you stated: 1 delete of a test copy. If they are from this brain after all, these versions can still be read: ${here.id}. The audit log records the copy as lost`);
        expect(left.text).toContain(`This restore needs ${logFile()} no more. Move it out of the folder on the host before you start the server`);
        expect(left.text.match(/This restore needs/g), "a file that only holds deletes of this brain stays").toHaveLength(1);
        expect([left.code, (await restored()).log.map((e) => e.version_id), await recorded()]).toEqual([0, [gone.id], [[null, "lost"]]]);
        expect((await startServer()).alerts, "the operator stopped before the move").toEqual(["erasure_log_ahead"]);
        const [own] = await restores();
        const mine = await restore("--keep-keyring", "--leave-history", own!);
        expect(mine.text).toContain(`--leave-history ${own!}: this keyring went through that restore itself`);
        expect(mine.code).toBe(1);
      }));

    it("the count of notes without a key leaves out those that the erasure log names", async () => {
      await saved();
      const items = file("items");
      await erase(gone);
      k.clock.advanceMinutes(1);
      await writeCopy();
      await saved();
      const r = await load(["--items", items, "--keyring", file("keyring"), "--erasure-log", logFile()]);
      expect(r.text).toContain("the data key of every note version is there (3 checked)");
      expect(r.code).toBe(0);
    });

    it("a stated loss is on the record and in the log, the server sets its file aside, and a better copy found later still destroys the key", async () => {
      const other = await seed();
      try {
        await saved();
        await erase(gone);
        await erase(other);
        await writeCopy();
        const whole = readFileSync(logFile(), "utf8");
        const cut = whole.split("\n").slice(1).join("\n"); // the first entry is missing
        const better = join(dir, "better.jsonl");
        writeFileSync(better, whole);
        writeFileSync(logFile(), cut);
        const r = await load([...pair(), "--erasure-log", logFile(), "--erasure-log-lost"], { env: withDir() });
        expect(r.text).toContain(`${logFile()} has no line for number 1`);
        expect(r.code).toBe(0);
        expect((await restored()).log.map((e) => e.kind)).toEqual(["lost", "version"]);
        expect((await restored()).key).toBe(true);
        const [thisRestore] = await restores();
        const started = await startServer();
        expect(started).toMatchObject({ alerts: [], kinds: ["lost", "version"] });
        expect(parseLog(started.text)[0]?.entry, "a lost entry belongs to the restore that wrote it (REQ-CRYPT-132 items 1, 6)").toMatchObject({ action_id: thisRestore, history: thisRestore });
        const records = async () => {
          const c = new pg.Client({ connectionString: target.getConnectionUri() });
          await c.connect();
          const { rows } = await c.query<{ a: string | null }>("select attrs->>'erasure_log_copy' as a from audit_records where action = 'deployment.restore' order by seq");
          await c.end();
          return rows.map((x) => x.a);
        };
        expect(await records()).toEqual(["lost"]);

        // The loss is stated once.
        expect((await restore("--erasure-log", logFile())).code).toBe(0);
        // The copy that has the entry after all.
        const found = await restore("--erasure-log", better);
        expect(found.text).toContain("1 entries added from the files, 0 numbers recorded as lost, the keys of 1 notes destroyed again");
        expect(await restored()).toEqual({ log: [{ entry: 1, kind: "version", version_id: gone.id }, { entry: 2, kind: "version", version_id: other.id }], key: false });
        expect(await records()).toEqual(["lost", null, null]);
        expect(await startServer()).toEqual({ alerts: [], kinds: ["version", "version"], text: whole });
      } finally {
        await k.db.pool.query("delete from item_versions where id = $1", [other.id]);
      }
    });

    it("the same when the note came back and was deleted again meanwhile: the log then names it twice", async () => {
      await saved();
      await erase(gone);
      await writeCopy();
      const better = join(dir, "better.jsonl");
      writeFileSync(better, readFileSync(logFile()));
      writeFileSync(logFile(), "{\n");
      expect((await load([...pair(), "--erasure-log", logFile(), "--erasure-log-lost"], { env: withDir() })).code).toBe(0);
      const ring = createKeyringStore(loadConfig(envOf(target)));
      expect(await ring.eraseDataKey({ versionId: gone.id, dekId: gone.dekId, scopeId: w.scopes.priv.alice, at: k.clock.now(), actionId: "act_again" })).toBe(true);
      await ring.close();
      // The server's file is still the damaged one, so the loss is stated again.
      expect((await restore("--erasure-log", better)).text).toContain(`${logFile()} has no line that this brain can read`);
      expect((await restore("--erasure-log", better, "--erasure-log-lost")).code).toBe(0);
      expect(await restored()).toEqual({ log: [1, 2].map((entry) => ({ entry, kind: "version", version_id: gone.id })), key: false });
    });

    it.each([["cut off after its first line", (t: string) => t.split("\n").slice(0, 1).join("\n")], ["0 bytes", () => ""]])(
      "a loss that was stated once does not excuse a later file that is damaged at the same place: %s (adversarial O1)",
      (_name, damage) =>
        withTwoMore(async (b) => {
          await saved();
          await erase(b);
          await writeCopy();
          writeFileSync(logFile(), damage(readFileSync(logFile(), "utf8")));
          expect((await load([...pair(), "--erasure-log", logFile(), "--erasure-log-lost"], { env: withDir() })).code).toBe(0);
          await startServer();
          // The next loss: these stores are put back once more. The newest file has a later delete, and is damaged at the same place.
          const k2 = { key: k.keys.erasureLogKey(), orgId: w.orgId, orgKeyVersion: k.keys.orgKeyVersion };
          const now = parseLog(readFileSync(logFile(), "utf8")).flatMap((l) => (l.entry ? [l.entry] : []));
          expect(now.at(-1)?.kind).toBe("lost");
          const later = { ...now.at(-1)!, entry: now.length + 1, kind: "version" as const, version_id: gone.id, dek_id: gone.dekId, action_id: "act_later", history: (await restores()).at(-1)! };
          writeFileSync(logFile(), damage(formatLog([...now, later], k2)));
          for (const args of [["--erasure-log", logFile()], ["--keep-keyring"]]) expect.soft((await restore(...args)).text).toMatch(/restore refused: nothing was changed[^]*(no end that can be read|no line that this brain can read)[^]*--erasure-log-lost/);
          const done = await restore("--erasure-log", logFile(), "--erasure-log-lost");
          expect(done.code, done.text).toBe(0);
          expect((await recorded()).at(-1)?.[1]).toBe("lost");
        }),
    );

    it("after a stated loss the command leaves a folder that it may not write to as it is, and the server sets the damaged file aside", async () => {
      await saved();
      await erase(gone);
      await writeCopy();
      const good = readFileSync(logFile(), "utf8");
      writeFileSync(logFile(), `${good}{"entry":2`);
      chmodSync(logDir, 0o500);
      expect((await load([...pair(), "--erasure-log", logFile(), "--erasure-log-lost"], { env: withDir() })).code).toBe(0);
      expect([(await restored()).key, readdirSync(logDir)]).toEqual([false, [ERASURE_LOG_FILE]]);
      chmodSync(logDir, 0o700);
      // The server cannot tell either whether this is the file whose loss was stated.
      expect(await startServer()).toMatchObject({ alerts: ["erasure_log_replaced"], kinds: ["version", "lost"] });
      const aside = readdirSync(logDir).filter((f) => f !== ERASURE_LOG_FILE);
      expect([aside, readFileSync(join(logDir, aside[0]!), "utf8")]).toEqual([[expect.stringMatching(/^witan-erasure-log-replaced-\d{8}T\d{6}Z\.jsonl$/)], `${good}{"entry":2`]);
    });

    it("a copy with another delete under a number of the log is refused until its number is repeated, whatever is stated; and a restored keyring of an earlier release takes the entries", async () => {
      await saved();
      expect((await load(pair())).code).toBe(0);
      await erase(gone);
      await writeCopy();
      const c = new pg.Client({ connectionString: envOf(target)["WITAN_KEYRING_DATABASE_URL"] });
      await c.connect();
      try {
        await c.query("insert into erasure_log (entry, kind, version_id, dek_id, at, action_id) values (1, 'version', 'iv_x', 'dk_x', now(), 'act_x')");
        const refused = await restore("--erasure-log", logFile(), "--erasure-log-lost");
        expect(refused.text).toMatch(new RegExp(`^restore refused: nothing was changed[^]*1 delete of these files has a number that holds another delete in the log[^]*for good: ${gone.id}:`));
        await c.query("delete from item_data_keys where dek_id = $1", [gone.dekId]);
        expect((await restore("--erasure-log", logFile())).text).toContain("The keys of these versions are gone already");
        expect(refused.code).toBe(1);
        expect((await restored()).log).toEqual([{ entry: 1, kind: "version", version_id: "iv_x" }]);
        await c.query("delete from erasure_log");
        await c.query("delete from keyring_restores");
        const migrations = new URL("../../migrations-keyring", import.meta.url).pathname;
        const count = readdirSync(migrations).filter((f) => f >= "0014").length;
        await runner({ databaseUrl: envOf(target)["WITAN_KEYRING_DATABASE_URL"]!, dir: migrations, direction: "down", count, migrationsTable: "pgmigrations_keyring", log: () => undefined });
      } finally {
        await c.end();
      }
      expect((await restore("--erasure-log", logFile())).code).toBe(0);
      expect(await restored()).toEqual({ log: [{ entry: 1, kind: "version", version_id: gone.id }], key: false });
    });

    it("a newer log in the server's own folder is never passed over, whatever the operator states (Cass I1)", async () => {
      await saved();
      const older = join(dir, "older.jsonl");
      writeFileSync(older, emptyLog());
      await erase(gone);
      await writeCopy();
      const live = readFileSync(logFile(), "utf8");
      const newer = `${logFile()} knows 1 delete that is not used yet, up to number 1, the latest of ${k.clock.now().toISOString()}: add --erasure-log ${logFile()}\n`;
      for (const args of [["--erasure-log", older], ["--erasure-log", older, "--erasure-log-lost"], ["--erasure-log-lost"]]) {
        const r = await load([...pair(), ...args], { env: withDir() });
        expect(r.text, args.join(" ")).toContain(newer);
        expect(r.text).toContain("Nothing was loaded");
        expect([r.code, await targetTables(), readdirSync(logDir), readFileSync(logFile(), "utf8")]).toEqual([1, 0, [ERASURE_LOG_FILE], live]);
      }
      // A keyring that is there already, and is the older one.
      expect((await load(pair())).code).toBe(0);
      for (const args of [["--keep-keyring"], ["--erasure-log-lost"], ["--erasure-log", older]]) {
        const r = await restore(...args);
        expect(r.text, args.join(" ")).toContain(newer);
        expect([r.code, (await restored()).key, readdirSync(logDir)]).toEqual([1, true, [ERASURE_LOG_FILE]]);
      }
      expect((await restore("--erasure-log", logFile())).code).toBe(0);
      expect((await restored()).key).toBe(false);
      // The file of another brain says nothing, and looks like a damaged one. So the loss has to be stated.
      writeFileSync(logFile(), formatLog([{ ...parseLog(live)[0]!.entry!, version_id: "iv_other" }], { key: createSecretKey(randomBytes(32)), orgId: "or_other", orgKeyVersion: 1 }));
      const other = await restore("--keep-keyring");
      expect(other.text).toContain(`${logFile()} has no line that this brain can read: it is damaged, or of another brain. Notes deleted under them can be read. Look for a better copy and add it with --erasure-log. Another copy gives back the deletes that it has, but it cannot show whether this file had more. If there is none, add --erasure-log ${logFile()} --erasure-log-lost: `);
      expect([other.code, (await restore("--keep-keyring", "--erasure-log", logFile(), "--erasure-log-lost")).code]).toEqual([1, 0]);
    });

    it("a right file that a server set aside in its folder is never passed over either: the load names it (adversarial B1)", async () => {
      await saved();
      await erase(gone);
      await writeCopy();
      const live = readFileSync(logFile(), "utf8");
      // Another brain started once on the same folder.
      const other = { setupPending: () => false, currentOrgId: "or_other", orgKeyVersion: 1, erasureLogKey: () => createSecretKey(Buffer.alloc(32, 7)) };
      const noDeletes = { withErasureLog: (use: (e: []) => Promise<void>) => use([]), erasureLogNow: () => Promise.resolve([]) };
      await new ErasureCopy({ dir: logDir, ring: noDeletes as never, keys: other, alerts: { pool: k.db.pool, clock: k.clock }, log: () => undefined }).run();
      const aside = join(logDir, readdirSync(logDir).find((f) => f !== ERASURE_LOG_FILE)!);
      expect([readFileSync(logFile(), "utf8"), readFileSync(aside, "utf8")]).toEqual([formatLog([], { key: other.erasureLogKey(), orgId: "or_other", orgKeyVersion: 1 }), live]);
      for (const args of [["--erasure-log", logFile()], ["--erasure-log", logFile(), "--erasure-log-lost"], ["--erasure-log-lost"]]) {
        const r = await load([...pair(), ...args], { env: withDir() });
        expect(r.text, args.join(" ")).toContain(`${aside} knows 1 delete that is not used yet`);
        expect(r.text).toContain(`: add --erasure-log ${aside}\n`);
        expect([r.code, await targetTables()]).toEqual([1, 0]);
      }
      // Also when no file has the normal name.
      rmSync(logFile());
      expect((await load([...pair(), "--erasure-log-lost"], { env: withDir() })).text).toContain(`: add --erasure-log ${aside}\n`);
      expect((await load([...pair(), "--erasure-log", aside], { env: withDir() })).code).toBe(0);
      expect((await restored()).key).toBe(false);
      // Its entries are in the keyring now, so it stops nothing any more.
      expect((await restore("--keep-keyring")).code).toBe(0);
    });

    it("a damaged line in the server's file, for a number that nothing else has, is not passed over (adversarial B2)", async () => {
      const other = await seed();
      try {
        await saved();
        await erase(other);
        await writeCopy();
        const older = join(dir, "older.jsonl");
        writeFileSync(older, readFileSync(logFile()));
        await erase(gone);
        await writeCopy();
        const whole = join(dir, "whole.jsonl");
        writeFileSync(whole, readFileSync(logFile()));
        const damaged = hurt(readFileSync(logFile(), "utf8"), 2);
        writeFileSync(logFile(), damaged);
        const r = await load([...pair(), "--erasure-log", older], { env: withDir() });
        expect(r.text).toContain(`${logFile()} has damaged lines (number 2). Notes deleted under them can be read. Look for a better copy and add it with --erasure-log. If there is none, add --erasure-log-lost: `);
        expect([r.code, await targetTables(), readFileSync(logFile(), "utf8")]).toEqual([1, 0, damaged]);
        // What the message advises: the loss stated, with that file or with the older copy, or a better copy.
        expect((await load([...pair(), "--erasure-log", logFile(), "--erasure-log-lost"], { env: withDir() })).code).toBe(0);
        expect((await restored()).log.map((e) => e.kind)).toEqual(["version", "lost"]);
        await emptyTarget();
        expect((await load([...pair(), "--erasure-log", older, "--erasure-log-lost"], { env: withDir() })).code).toBe(0);
        expect([(await restored()).key, await recorded()]).toEqual([true, [[null, "lost"]]]);
        expect((await restore("--keep-keyring")).text, "the same in a later restore").toContain(`add --erasure-log ${logFile()} --erasure-log-lost: `);
        expect((await restore("--erasure-log", whole)).code).toBe(0);
        expect((await restored()).key).toBe(false);
      } finally {
        await k.db.pool.query("delete from item_versions where id = $1", [other.id]);
      }
    });

    it("a restore that fails in the replay has changed nothing and keeps no server off, and the same command does it again", async () => {
      const other = await seed();
      try {
        await saved();
        await erase(other);
        await erase(gone);
        await writeCopy();
        const cut = `${readFileSync(logFile(), "utf8").split("\n")[1] as string}\n`;
        writeFileSync(logFile(), cut);
        const onLog = async (q: string) => {
          const c = new pg.Client({ connectionString: envOf(target)["WITAN_KEYRING_DATABASE_URL"] });
          await c.connect();
          await c.query(q);
          await c.end();
        };
        const args = ["--erasure-log", logFile(), "--erasure-log-lost"];
        expect((await load(pair())).code).toBe(0);
        const before = [await restored(), await restores()];
        await expect(restoreWith({ beforeReplay: () => onLog("alter table erasure_log add constraint stop_here check (entry < 0)") }, ...args)).rejects.toThrow(/stop_here/);
        expect([await restored(), await restores(), readdirSync(logDir), readFileSync(logFile(), "utf8")]).toEqual([...before, [ERASURE_LOG_FILE], cut]);
        expect((await startServer()).alerts).toEqual(["erasure_log_ahead"]);
        await onLog("alter table erasure_log drop constraint stop_here");
        expect((await restore(...args)).code).toBe(0);
        expect([readdirSync(logDir), readFileSync(logFile(), "utf8")]).toEqual([[ERASURE_LOG_FILE], cut]);
        expect((await restored()).key).toBe(false);
      } finally {
        await k.db.pool.query("delete from item_versions where id = $1", [other.id]);
      }
    });

    it("the server does not start while a load or a restore is open, and shows the one command that finishes it, which needs no file (#422)", async () => {
      // The backup holds an old mark: it was made while another restore was open.
      await source.query("insert into restore_open (at, backup_time, load_command) values ('2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z', 'an old one')");
      await writeCopy();
      const half = await saved();
      expect([half.code, files("keyring").length], "the pair is written all the same (Remy R8)").toEqual([1, 1]);
      expect(half.text).toContain("ATTENTION: a load or a restore of 2026-01-01T00:00:00.000Z is not finished");
      await source.query("delete from restore_open");
      expect((await saved()).code, "only the mark made it a failure").toBe(0);
      await erase(gone);
      await writeCopy();
      const copy = join(dir, "the copy.jsonl");
      renameSync(logFile(), copy);
      const at = k.clock.now().toISOString();
      const r = await load([...pair(), "--erasure-log", copy], { hooks: { afterPause: stopped } });
      expect(r.text).toContain("Remove the cause and run: witan restore --continue");
      await expect(startServer()).rejects.toThrow(`witan: cannot start. A backup was put back at ${at}, and that is not finished.\nFinish it with the server stopped, in the service backup: witan restore --continue`);
      // The file is not needed any more.
      const text = readFileSync(copy, "utf8");
      rmSync(copy);
      expect((await restored()).key).toBe(false);
      const { items_started_at: time } = (await content(file("items"))).header;
      const ended = await goOn();
      expect(ended.code).toBe(0);
      expect(ended.text, "the folder of the default (adversarial D5)").toContain("the folder /backups is not there, so no erasure log in it was read. With Docker Compose, run this command in the service backup");
      const c = new pg.Client({ connectionString: target.getConnectionUri() });
      await c.connect();
      const { rows } = await c.query("select attrs->>'backup_time' as at from audit_records where action = 'deployment.restore'").finally(() => c.end());
      expect(rows, "the time is that of the load").toEqual([{ at: time }]);
      expect((await startServer()).kinds).toEqual(["version"]);
      const none = await goOn();
      expect([none.code, none.text]).toEqual([1, "restore refused: there is no restore to continue"]);
      // A refused run leaves nothing that stops the server.
      expect((await restore("--erasure-log", join(dir, "none.jsonl"))).code).toBe(1);
      await startServer();

      // A server that was starting already waits for the lock. When the restore stops, it looks again (adversarial C4).
      writeFileSync(copy, text);
      let starting: Promise<unknown> | undefined;
      const hooks: RestoreHooks = {
        beforeReplay: async () => {
          starting = startServer().then(() => "started", (e: Error) => e.message);
          const p = new pg.Client({ connectionString: target.getConnectionUri() });
          await p.connect();
          await vi.waitFor(async () => expect((await p.query("select 1 from pg_locks where locktype = 'advisory' and objid = $1 and not granted", [SERVING_LOCK])).rowCount).toBe(1), 20_000).finally(() => p.end());
        },
        afterPause: stopped,
      };
      expect((await restoreWith(hooks, "--erasure-log", copy)).code).toBeNull();
      expect(await starting).toContain("witan: cannot start. A backup was put back at");
    });

    it("a load that keeps the keyring: nothing changes while a server uses it, and the mark goes when nothing was loaded (adversarial C5)", async () => {
      await saved();
      expect((await load(pair())).code).toBe(0);
      await loseItemStore();
      const args = ["--items", file("items"), "--keep-keyring"];
      const mark = async () => {
        const c = new pg.Client({ connectionString: envOf(target)["WITAN_KEYRING_DATABASE_URL"] });
        await c.connect();
        return (await c.query("select load_command from restore_open").finally(() => c.end())).rows;
      };
      const broken: StartTool = () => spawn("sh", ["-c", "echo 'no space left' >&2; exit 1"], { stdio: "pipe" });
      expect(await load(args, { tool: broken })).toMatchObject({ code: 1, text: expect.stringContaining("Nothing was loaded") as string });
      expect(await mark()).toEqual([]);
      const live = await load(args, { hooks: { servingSessions: async () => 1 } });
      expect([live.code, live.text.includes("stop the server first"), await mark()]).toEqual([1, true, []]);
      const none = await load([...args, "--continue"]);
      expect([none.code, none.text.includes("there is no load to continue")]).toEqual([1, true]);
      expect((await load([...args, "--continue", "--erasure-log-lost"])).code).toBe(64);
      expect((await load(args, { hooks: { afterPause: stopped } })).code).toBe(1);
      await expect(startServer()).rejects.toThrow(/Finish it with the server stopped, in the service backup: witan restore --continue$/);
      // The item store goes away again before that: both commands show the load (adversarial D6).
      await loseItemStore();
      const unloaded = await goOn();
      expect([unloaded.code, unloaded.text]).toEqual([1, `restore refused: the item store is not loaded. Load it, which also finishes this restore: witan load --items ${file("items")} --keep-keyring --continue < witan-backup.key`]);
      // A file that turned up since is named (Remy R13).
      await erase(gone);
      await writeCopy();
      const ended = await load([...args, "--continue"], { env: withDir() });
      expect([ended.code, ended.text.includes(`add --erasure-log ${logFile()}`)]).toEqual([0, true]);
      await startServer();
    });

    it("a server that was started on the empty item store: every command says so, and how to go on without the loss of the keyring (adversarial D4, D6)", async () => {
      await saved();
      const nowhere = await goOn();
      expect([nowhere.code, nowhere.text]).toEqual([1, "restore refused: there is no keyring database. When a load stopped before the keyring was in place, start again with a new, empty volume and the same load"]);
      expect((await load(pair())).code).toBe(0);
      const args = ["--items", file("items"), "--keep-keyring"];
      const onKeyring = async (q: string) => {
        const c = new pg.Client({ connectionString: envOf(target)["WITAN_KEYRING_DATABASE_URL"] });
        await c.connect();
        await c.query(q).finally(() => c.end());
      };
      const started = async () => {
        await loseItemStore();
        await startServer().catch(() => undefined);
      };
      const says = "a server was started on this empty item store, so it has tables but no brain. Make only the item store database empty, as the guide shows, and leave the keyring";
      await started();
      const r = await load(args);
      expect([r.code, r.text]).toEqual([1, expect.stringContaining(`${says}. Then run the same load again`)]);
      // No restore is open. A restore on such an item store, or on an empty one, names the load (adversarial N4).
      const which = "which also does this restore: witan load --items <file> --keep-keyring < witan-backup.key";
      const early = await restore("--keep-keyring");
      expect([early.code, early.text]).toEqual([1, `restore refused: ${says}, and load it again, ${which}`]);
      await loseItemStore();
      const none = await restore("--keep-keyring");
      expect([none.code, none.text]).toEqual([1, `restore refused: the item store is not loaded. Load it, ${which}`]);
      await started();
      await onKeyring("insert into restore_open (at, backup_time) values (now(), now()::text)");
      expect((await load([...args, "--continue"])).text).toContain(`${says}. Then run the same load with --keep-keyring --continue and no other option`);
      const g = await goOn();
      expect([g.code, g.text]).toEqual([1, `restore refused: ${says}, and load it again, which also finishes this restore: witan load --items <file> --keep-keyring --continue < witan-backup.key`]);
      await loseItemStore();
      expect((await load([...args, "--continue"])).code).toBe(0);
      await startServer();
      await emptyTarget();
      await startServer().catch(() => undefined);
      expect((await load(pair())).text).toContain("so it has tables but no brain. Start again with a new, empty volume and the same load");
    });

    it.each(["late", "lost", "ordinary"] as const)("a load that keeps the keyring and fails: the server starts again only when the audit log has nothing to say of it (Kai K1, Cass); the deletes of the file are %s", (kind) =>
      withTwoMore(async (here) => {
        await saved();
        await erase(gone);
        await writeCopy();
        const copy = join(dir, "copy.jsonl");
        renameSync(logFile(), copy);
        expect((await load(pair())).code).toBe(0);
        if (kind === "late") await eraseThere(here);
        if (kind === "lost") writeFileSync(copy, `${readFileSync(copy, "utf8")}{\n`);
        await loseItemStore();
        const args = ["--items", file("items"), "--keep-keyring"];
        const broken: StartTool = () => spawn("sh", ["-c", "echo 'no space left' >&2; exit 1"], { stdio: "pipe" });
        const r = await load([...args, "--erasure-log", copy, ...(kind === "late" ? ["--late-copy", "1"] : kind === "lost" ? ["--erasure-log-lost"] : [])], { tool: broken });
        expect([r.code, (await restored()).key]).toEqual([1, false]);
        const stays = "The item store is not loaded, but the deletes are in the keyring, and the audit log does not say so yet. The server does not start before that. Remove the cause and run the same load with --keep-keyring --continue and no other option. If the item store was never lost, run witan restore --continue on it";
        if (kind === "ordinary") {
          expect(r.text).toContain("Nothing was loaded. The deletes of the files you gave are in the keyring");
          expect((await load(args)).code).toBe(0);
          expect(await recorded()).toEqual([[null, null]]);
        } else {
          expect(r.text).toContain(stays);
          // It changes nothing either: the load below still finds an empty item store (Remy R13).
          await expect(startServer()).rejects.toThrow("that is not finished");
          // Another failure says the same, although this run did not set the mark.
          expect((await load([...args, "--continue"], { tool: broken })).text).toContain(stays);
          expect((await load([...args, "--continue"])).code).toBe(0);
          const told = kind === "late" ? [1, null] : [null, "lost"];
          expect(await recorded()).toEqual([told]);
          expect((await restore("--keep-keyring")).code).toBe(0);
          expect(await recorded(), "told once").toEqual([told, [null, null]]);
        }
        await startServer();
      }));

    it("a copy with an entry under the damaged number settles nothing when it lacks a right line of the server's own file (Cass)", () =>
      withTwoMore(async (here, third) => {
        await saved();
        await erase(gone);
        await erase(third);
        await writeCopy();
        const copy = join(dir, "copy.jsonl");
        renameSync(logFile(), copy);
        expect((await load(pair())).code).toBe(0);
        // The server's own file is from after the load: number 1 is another delete, and line 2 is damaged.
        await eraseThere(here);
        await startServer();
        writeFileSync(logFile(), oneMore(readFileSync(logFile(), "utf8")));
        const silent = await restore("--erasure-log", copy, "--late-copy", "2");
        expect(silent.text).toContain(`${logFile()} has damaged lines (number 2)`);
        expect([silent.code, (await restored()).key]).toEqual([1, true]);
        expect((await restore("--erasure-log", copy, "--erasure-log-lost", "--late-copy", "2")).code).toBe(0);
        expect([(await restored()).key, await recorded()]).toEqual([false, [[null, "lost"], [2, "lost"]]]);
        expect((await startServer()).alerts).toEqual([]);
        expect(readdirSync(logDir), "set aside, although its right line is in the log").toEqual([expect.stringMatching(/^witan-erasure-log-replaced-/), ERASURE_LOG_FILE]);
      }));

    it("a path that is not there is explained: it is the one inside the container", async () => {
      await saved();
      const r = await load([...pair(), "--erasure-log", "deploy/compose/backups/witan-erasure-log.jsonl"]);
      expect(r.text).toContain("cannot be read (ENOENT)");
      expect(r.text).toContain("the path is the one inside the container, for example /backups/witan-erasure-log.jsonl");
      expect(r.code).toBe(1);
    });

    it("the server itself writes the file after a delete, and tries again every hour", async () => {
      await saved();
      expect((await load(pair())).code).toBe(0);
      const intervals = vi.spyOn(globalThis, "setInterval");
      const reads = vi.spyOn(KeyringStore.prototype, "withErasureLog");
      const srv = await createServer({ ...envOf(target), ...withDir() }, k.clock, { log: () => undefined });
      try {
        await vi.waitFor(() => expect(readFileSync(logFile(), "utf8")).toBe(emptyLog()));
        const ring = reads.mock.contexts[0] as KeyringStore;
        const names = (): unknown[] => parseLog(readFileSync(logFile(), "utf8")).map((l) => l.entry?.version_id);
        const wipe = (v: Seeded) => ring.eraseDataKey({ versionId: v.id, dekId: v.dekId, scopeId: w.scopes.priv.alice, at: k.clock.now(), actionId: `act_${v.id}` });
        expect(await wipe(gone)).toBe(true);
        await vi.waitFor(() => expect(names()).toEqual([gone.id]));
        // Lost behind the server's back: nothing but the hourly run brings it back.
        rmSync(logFile());
        for (const [run, ms] of intervals.mock.calls) if (ms === 3_600_000) (run as () => void)();
        await vi.waitFor(() => expect(names()).toEqual([gone.id]));
      } finally {
        intervals.mockRestore();
        reads.mockRestore();
        await srv.app.close();
        await srv.pool.end();
      }
    });

    describe("the copy in the backup folder", () => {
      const held = (): string => readFileSync(join(dir, ERASURE_LOG_FILE), "utf8");
      /** The file of another brain. */
      const foreign = formatLog([1, 2, 3].map((entry) => ({ entry, kind: "version" as const, version_id: `iv_${String(entry)}`, dek_id: `dk_${String(entry)}`, person: "", time: "2026-12-31T04:30:43.123Z", admin: "", counts: "", action_id: "act_x", history: "", scope: "" })), { key: createSecretKey(randomBytes(32)), orgId: "or_other", orgKeyVersion: 1 });
      const logs = (): string[] => readdirSync(dir).filter((f) => f.startsWith("witan-erasure-log"));

      it("is the server's file as it is, and follows it", async () => {
        await writeCopy();
        const first = await saved();
        expect([first.code, held()]).toEqual([0, emptyLog()]);
        await erase(gone);
        await writeCopy();
        const r = await saved();
        expect(r.text).toContain("written: witan-erasure-log.jsonl, the notes deleted so far (1)");
        expect([r.code, held(), logs()]).toEqual([0, readFileSync(logFile(), "utf8"), [ERASURE_LOG_FILE]]);
      });

      it("waits for a server that has just been set up and has not written its file yet; without one the run is no success, also when nothing was deleted", async () => {
        let waited = 0;
        const late = await saved({ wait: async (ms) => ((waited += ms) >= 4000 && !existsSync(logFile()) ? writeCopy() : undefined) });
        expect([late.code, held(), waited]).toEqual([0, emptyLog(), 4000]);
        rmSync(logFile());
        rmSync(join(dir, ERASURE_LOG_FILE));
        waited = 0;
        const never = await saved({ wait: async (ms) => void (waited += ms) });
        expect(never.text).toContain(`ATTENTION: the server has not written its erasure log file (${logFile()}), so there is none in the backup folder. Nothing was deleted so far`);
        expect([never.code, waited, logs(), files("keyring").length]).toEqual([1, 10_000, [], 2]);
        // The folder still has the file of an earlier brain: the server sets it aside when it has its keys (adversarial A5).
        writeFileSync(logFile(), foreign);
        waited = 0;
        const replaced = await saved({ wait: async (ms) => ((waited += ms) === 4000 ? writeCopy() : undefined) });
        expect([replaced.code, held(), waited, logs()]).toEqual([0, emptyLog(), 4000, [ERASURE_LOG_FILE]]);
      });

      it("is never overwritten by one that knows less, also when that one is longer: it is written beside it, with a failure", async () => {
        await erase(gone);
        await writeCopy();
        await saved();
        const known = held();
        // A restore with a stated loss, and two deletes since.
        await source.query("update erasure_log set kind = 'lost', version_id = null, dek_id = null");
        for (const n of [2, 3]) await source.query("insert into erasure_log (entry, kind, version_id, dek_id, at, action_id) values ($1, 'version', $2, $3, now(), 'act_x')", [n, `iv_${n}`, `dk_${n}`]);
        rmSync(logFile());
        await writeCopy();
        const r = await saved();
        expect(r.text).toMatch(
          /ATTENTION: witan-erasure-log\.jsonl in the backup folder has deletes that the server's file does not have, so it is left as it is, and the server's file is copied as witan-erasure-log-\d{8}T\d{6}Z\.jsonl\. This is so after a restore without a copy\. Leave both where they are\. The two backup files are written/,
        );
        expect(r.text).toContain("ATTENTION: not every erasure log is used, so deleted notes may be readable. Leave the files where they are, stop the server and run witan restore with what is named here. The time of the backup is in the name of its files:\n");
        expect(r.text).toContain(`- ${join(dir, ERASURE_LOG_FILE)} knows 1 delete that is not used yet, up to number 1, the latest of ${k.clock.now().toISOString()}: add --erasure-log ${join(dir, ERASURE_LOG_FILE)}`);
        expect([r.code, held()]).toEqual([1, known]);
        const beside = logs().filter((f) => f !== ERASURE_LOG_FILE);
        expect(beside).toEqual([expect.stringMatching(/^witan-erasure-log-\d{8}T\d{6}Z\.jsonl$/)]);
        expect(readFileSync(join(dir, beside[0]!), "utf8")).toBe(readFileSync(logFile(), "utf8"));
        expect([files("items").length, files("keyring").length], "the pair is written all the same").toEqual([2, 2]);
      });

      it("the copy whose entries were added later under other numbers is set aside: the log names all its keys", async () => {
        await erase(gone);
        await writeCopy();
        await saved();
        const known = held();
        await source.query("update erasure_log set entry = 2");
        await source.query("insert into erasure_log (entry, kind, version_id, dek_id, at, action_id) values (1, 'version', 'iv_x', 'dk_x', now(), 'act_x')");
        rmSync(logFile());
        await writeCopy();
        const r = await saved();
        const aside = logs().filter((f) => f !== ERASURE_LOG_FILE);
        expect(aside).toEqual([expect.stringMatching(/^witan-erasure-log-replaced-/)]);
        expect([r.code, held(), readFileSync(join(dir, aside[0]!), "utf8")]).toEqual([0, readFileSync(logFile(), "utf8"), known]);
        // With a damaged line nobody can say that the log names all its keys. The run is a failure, for the copy and for a file with any other name (adversarial D1).
        const damaged = oneMore(known);
        for (const f of [ERASURE_LOG_FILE, "from a stick.jsonl", aside[0]!]) writeFileSync(join(dir, f), damaged);
        k.clock.advanceMinutes(1);
        const kept = await saved();
        for (const f of [ERASURE_LOG_FILE, "from a stick.jsonl", aside[0]!]) expect(kept.text).toContain(`ATTENTION: ${join(dir, f)} has damaged lines (number 2). Nothing shows what was deleted there`);
        expect([kept.code, held()]).toEqual([1, readFileSync(logFile(), "utf8")]);
        const named = logs().filter((f) => f !== ERASURE_LOG_FILE);
        expect(named.map((f) => [f.startsWith("witan-erasure-log-damaged-"), readFileSync(join(dir, f), "utf8")])).toEqual([1, 2, 3].map(() => [true, damaged]));
        expect(readdirSync(dir).filter((f) => f.includes("stick"))).toEqual([]);
        expect((await saved()).code, "said once").toBe(0);
      });

      it("a file in either folder that knows more is named each day, whatever its name is, but not a delete that is made during the run", async () => {
        await writeCopy();
        await saved();
        await erase(gone);
        await writeCopy();
        for (const path of [join(dir, "found on a stick.jsonl"), join(logDir, "old.jsonl.bak")]) {
          copyFileSync(logFile(), path);
          await source.query("truncate erasure_log");
          rmSync(logFile());
          await writeCopy();
          rmSync(join(dir, ERASURE_LOG_FILE));
          const r = await saved();
          expect(r.text).toContain(`- ${path} knows 1 delete that is not used yet`);
          expect(r.text).toContain(`: add --erasure-log ${path.includes(" ") ? `'${path}'` : path}`);
          expect(r.code).toBe(1);
          rmSync(path);
          await erase(gone);
          await writeCopy();
        }
        // The server writes its file while the command looks at it.
        rmSync(logFile());
        const during = await saved({ wait: async () => void (existsSync(logFile()) || ((await source.query("truncate erasure_log")), (await erase(gone)), await writeCopy())) });
        expect([during.code, during.text.includes("not used yet")]).toEqual([0, false]);
      });

      it("a file that lacks a delete of the keyring is copied, and the run is a failure", async () => {
        await erase(gone);
        await writeCopy();
        await source.query("insert into erasure_log (entry, kind, version_id, dek_id, at, action_id) values (2, 'version', 'iv_2', 'dk_2', now(), 'act_x')");
        const r = await saved();
        expect(r.text).toContain("ATTENTION: the server's erasure log file lacks 1 of the 2 deletes that the keyring has");
        expect([r.code, held()]).toEqual([1, readFileSync(logFile(), "utf8")]);
        // The server writes just after a delete, so the run looks again for a moment.
        let waited = 0;
        const soon = await saved({ wait: async (ms) => ((waited += ms) === 2000 ? writeCopy() : undefined) });
        expect([soon.code, parseLog(held()).length, waited]).toEqual([0, 2, 2000]);
      });

      it.each(["damaged", "missing"])("the old copy with a %s line is kept under another name, also when the log explains the line", async (kind) => {
        await erase(gone);
        await source.query("insert into erasure_log (entry, kind, version_id, dek_id, at, action_id) values (2, 'version', 'iv_2', 'dk_2', now(), 'act_x')");
        await writeCopy();
        const whole = readFileSync(logFile(), "utf8");
        const cut = kind === "damaged" ? hurt(whole, 2) : whole.split("\n").slice(1).join("\n");
        writeFileSync(join(dir, ERASURE_LOG_FILE), cut);
        const r = await saved();
        expect([r.code, parseLog(held()).length]).toEqual([0, 2]);
        expect(r.text).toContain("has damaged or missing lines, and the log has all that can be read in it");
        expect(logs().filter((f) => f !== ERASURE_LOG_FILE).map((f) => readFileSync(join(dir, f), "utf8"))).toEqual([cut]);
      });

      it("a damaged file whose name does not end in .jsonl keeps its name and is named every day: it can be one that only has to be unpacked (adversarial N3)", async () => {
        await erase(gone);
        await writeCopy();
        await source.query("insert into keyring_restores (number, action_id, at) values (1, 'act_r1', now())");
        try {
          const packed = join(dir, `${ERASURE_LOG_FILE}.gz`);
          const bytes = gzipSync(readFileSync(logFile()));
          writeFileSync(packed, bytes);
          for (const day of [1, 2]) {
            const r = await saved();
            expect(r.text, String(day)).toMatch(new RegExp(`ATTENTION: ${packed} has no line that this brain can read[^\n]*\nIt can hold deletes\\. Unpack it, or give it a name that ends in \\.jsonl\n`));
            expect([r.code, readFileSync(packed).equals(bytes)]).toEqual([1, true]);
            k.clock.advanceMinutes(1);
          }
          rmSync(packed);
          expect((await saved()).code).toBe(0);
        } finally {
          await source.query("delete from keyring_restores");
        }
      });

      it("when nobody can tell whether a restore is open, the pair is written and the run says so and fails (adversarial N5)", async () => {
        try {
          // The keyring goes wrong after the two files are made.
          const r = await saved({ wait: async () => void (existsSync(logFile()) || ((await writeCopy()), await source.query("alter table restore_open rename column backup_time to gone"))) });
          expect(r.text).toMatch(/ATTENTION: nobody could tell whether a load or a restore is unfinished: [^\n]+\. The two backup files are written/);
          expect([r.code, files("items").length, files("keyring").length]).toEqual([1, 1, 1]);
        } finally {
          await source.query("alter table restore_open rename column gone to backup_time");
        }
      });

      it("the copy of another brain in the backup folder is set aside, not deleted, and does not block this one", async () => {
        writeFileSync(join(dir, ERASURE_LOG_FILE), foreign);
        await erase(gone);
        await writeCopy();
        const r = await saved();
        const aside = logs().filter((f) => f !== ERASURE_LOG_FILE);
        expect(aside).toEqual([expect.stringMatching(/^witan-erasure-log-replaced-/)]);
        expect(r.text).toContain(`belongs to another brain or is damaged. It is now called ${aside[0]!}`);
        expect([r.code, held(), readFileSync(join(dir, aside[0]!), "utf8")]).toEqual([0, readFileSync(logFile(), "utf8"), foreign]);
        // The server's own file is the foreign one, because the server did not run yet.
        writeFileSync(logFile(), foreign);
        const early = await saved();
        expect([early.code, parseLog(held()).map((l) => l.entry?.version_id)]).toEqual([1, [gone.id]]);
      });

      it("a missing or damaged file, or no folder in the configuration, is a failure once something was deleted, and the pair is still written", async () => {
        expect((await backup()).code, "nothing was deleted yet").toBe(0);
        await erase(gone);
        for (const run of [() => backup(), () => saved()]) {
          const r = await run();
          expect(r.text).toContain("ATTENTION: notes were deleted, but the server has no erasure log file to copy");
          expect(r.code).toBe(1);
        }
        await writeCopy();
        writeFileSync(logFile(), readFileSync(logFile(), "utf8").slice(0, -9));
        const r = await saved();
        expect(r.text).toContain("has a damaged line");
        expect(r.code).toBe(1);
        expect(logs()).toEqual([expect.stringMatching(/^witan-erasure-log-\d/)]);
        expect(files("keyring")).toHaveLength(4);
      });
    });
  });

  describe("what the files hold (TC-CRYPT-002, 016, 017)", () => {
    it("no canary, name or key bytes in either file, sealed or opened, and no search or read log data, no copy of a deleted note's sources, no delete link and no request to bring a note back", async () => {
      await k.db.pool.query("insert into erased_sources (version_id, source_version_id, recorded_scope_id, kind) values ('iv_deleted_canary', 'iv_source', 'sc_x', 'observed')");
      await k.db.pool.query("insert into delete_links values (sha256('x'), $1, 'ph_x', 'link-canary', now(), now() + interval '1 hour')", [note.id]);
      await k.db.pool.query("insert into restore_requests values ($1, true, 'request-canary', 'act_x', now(), '{}', '{}')", [note.id]);
      await k.db.pool.query("insert into restore_confirmations (version_id, scope_id, confirmed_by, confirmed_at) values ($1, 'sc_x', 'answer-canary', now())", [note.id]);
      expect((await backup()).code).toBe(0);
      const kek = readFileSync(k.kf.path);
      const forbidden = [CANARY, "alice", "G-fin", "G-hr", k.kf.secret, k.kf.secret.toString("base64"), k.kf.secret.toString("base64url"), k.kf.secret.toString("hex"), kek.toString("utf8").trim()];
      for (const kind of ["items", "keyring"] as const) {
        const raw = readFileSync(file(kind));
        expect(raw.subarray(0, 22).toString()).toBe("age-encryption.org/v1\n");
        const { dump } = await content(file(kind));
        const sql = dumpAsSql(k.db.container, dump);
        // Positive control: the opened text is the real dump.
        expect(sql).toContain(kind === "items" ? note.id : note.dekId);
        expect(raw.includes(note.id)).toBe(false);
        for (const s of forbidden) {
          expect(raw.includes(s), `${kind} sealed`).toBe(false);
          expect(dump.includes(s), `${kind} opened`).toBe(false);
          expect(sql.includes(typeof s === "string" ? s : s.toString("hex")), `${kind} as SQL`).toBe(false);
        }
        expect(sql).not.toMatch(/searchcanary|readlog-canary|iv_deleted_canary|link-canary|request-canary|answer-canary/);
        expect(sql).not.toMatch(/COPY (readlog|search)\.|CREATE TABLE readlog\./);
      }
    });

    it("both files name the same run, both start times and the bound; the keyring is never the older one", async () => {
      const tool: StartTool = (t, a, e) => {
        k.clock.advanceMinutes(1);
        return containerTool(k.db.container)(t, a, e);
      };
      expect((await backup({ tool })).code).toBe(0);
      const i = (await content(file("items"))).header;
      const r = (await content(file("keyring"))).header;
      expect(r).toEqual({ ...i, kind: "keyring", keyring_started_at: r.keyring_started_at });
      expect(Date.parse(r.keyring_started_at as string) - Date.parse(i.items_started_at)).toBe(60_000);
      expect(i.erasure_bound_days).toBe(30);
    });

    it("the password is in no argument and no message, also when the sign-in fails", async () => {
      const secret = "pw-canary-91";
      const url = (u: string): string => u.replace(/\/\/([^:]+):[^@]+@/, `//$1:${secret}@`);
      const good = await backup();
      const password = new URL(k.db.cfg.databaseUrl).password;
      expect(good.calls.map((c) => c.tool)).toContain("pg_dump");
      for (const c of good.calls) for (const a of c.args) expect(a === password || a.includes("postgres://") || a.startsWith("PGPASSWORD=")).toBe(false);
      const bad = await backup({ cfg: { ...k.db.cfg, databaseUrl: url(k.db.cfg.databaseUrl), keyringDatabaseUrl: url(k.db.cfg.keyringDatabaseUrl) } });
      expect(bad.code).toBe(1);
      expect(bad.text).not.toContain(secret);
      // The tool's own message is sorted into a class and never repeated.
      const noisy = await backup({ tool: () => spawn("sh", ["-c", `echo "password authentication failed for ${secret}" >&2; exit 1`], { stdio: "pipe" }) });
      expect(noisy.code).toBe(1);
      expect(noisy.text).toContain("auth_failed");
      expect(noisy.text).not.toContain(secret);
    });
  });

  describe("a failed run", () => {
    it.each([
      ["the item store dump", 1],
      ["the keyring dump", 2],
    ])("%s fails after it has written data: no file is left, and the exit status is 1", async (_name, which) => {
      let n = 0;
      const tool: StartTool = (t, a, e) =>
        ++n === which ? spawn("sh", ["-c", "head -c 300000 /dev/zero; exit 1"], { stdio: "pipe" }) : containerTool(k.db.container)(t, a, e);
      const r = await backup({ tool });
      expect(n).toBe(which);
      expect(r.code).toBe(1);
      expect(r.text).toContain("No backup was written");
      expect(r.text).toContain("no keyring backup is left");
      expect(readdirSync(dir)).toEqual([]);
    });

    it("a missing pg_dump, a missing folder, a deployment without setup and a clock set back are failures with a reason", async () => {
      expect((await backup({ tool: () => spawn("/nonexistent/pg_dump", { stdio: "pipe" }) })).text).toContain("tool_missing");
      const gone = await backup({ env: { WITAN_BACKUP_DIR: join(dir, "nope") } });
      expect([gone.code, gone.text.includes("ENOENT")]).toEqual([1, true]);
      const other = await backup({ cfg: { ...k.db.cfg, keyringDatabaseUrl: k.db.cfg.databaseUrl } });
      expect([other.code, other.text.includes("setup has not run")]).toEqual([1, true]);
      const back: StartTool = (t, a, e) => {
        k.clock.advanceMinutes(-1);
        return containerTool(k.db.container)(t, a, e);
      };
      const stepped = await backup({ tool: back });
      expect([stepped.code, stepped.text.includes("clock of this host was set back"), readdirSync(dir)]).toEqual([1, true, []]);
    });

    it("refuses while a restore runs, and a restore or load cannot start while a backup runs", async () => {
      const lock = await takeRestoreLock(k.db.cfg.databaseUrl);
      try {
        const r = await backup();
        expect([r.code, r.text.includes("a restore is running")]).toEqual([1, true]);
      } finally {
        await lock?.release();
      }
      let during: ReturnType<typeof takeRestoreLock> | undefined;
      const tool: StartTool = (t, a, e) => {
        during ??= takeRestoreLock(k.db.cfg.databaseUrl);
        return containerTool(k.db.container)(t, a, e);
      };
      expect((await backup({ tool })).code).toBe(0);
      expect(during).toBeDefined();
      expect(await during).toBeNull();
    });
  });

  it("a database over TLS: the tools trust what the server trusts, and a refused certificate is named as such", async () => {
    const c = k.db.container;
    const sh = (user: string, cmd: string): string => execFileSync("docker", ["exec", "-u", user, c.getId(), "sh", "-ec", cmd], { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] });
    sh("postgres", `mkdir -p /tmp/tls && cd /tmp/tls && openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.crt -subj /CN=test-ca -days 2 &&
      openssl req -newkey rsa:2048 -nodes -keyout srv.key -out srv.csr -subj /CN=localhost && printf 'subjectAltName=DNS:localhost,IP:127.0.0.1' > san &&
      openssl x509 -req -in srv.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 2 -extfile san -out srv.crt && chmod 600 srv.key`);
    const ca = sh("postgres", "cat /tmp/tls/ca.crt");
    for (const [name, v] of [["ssl_cert_file", "/tmp/tls/srv.crt"], ["ssl_key_file", "/tmp/tls/srv.key"], ["ssl", "on"]]) await k.db.pool.query(`alter system set ${String(name)} = '${String(v)}'`);
    await k.db.pool.query("select pg_reload_conf()");
    const roots = getCACertificates("default");
    const lists: string[] = [];
    // The tool runs in the container, so the certificate list this process wrote goes there too.
    const tool: StartTool = (t, a, env) => {
      const list = String(env["PGSSLROOTCERT"]);
      lists.push(list);
      execFileSync("docker", ["exec", "-i", c.getId(), "sh", "-c", "cat > /tmp/roots.pem"], { input: readFileSync(list) });
      return containerTool(c)(t, a, { ...env, PGSSLROOTCERT: "/tmp/roots.pem" });
    };
    const url = (u: string): string => `${u}?sslmode=require`;
    const plain = k.db.cfg;
    try {
      setDefaultCACertificates([...roots, ca]);
      const cfg = { ...plain, databaseUrl: url(plain.databaseUrl), keyringDatabaseUrl: url(plain.keyringDatabaseUrl) };
      const good = await backup({ cfg, tool });
      expect(good.text).toContain("written: witan-items-");
      expect(good.code).toBe(0);
      expect(lists).toHaveLength(2);
      expect(lists.some((l) => existsSync(l)), "the certificate lists are removed again").toBe(false);
      // pg_dump alone refuses: the certificate list lacks the authority, while the command's own connection still has it.
      const untrusted: StartTool = (t, a, env) => {
        execFileSync("docker", ["exec", "-i", c.getId(), "sh", "-c", "cat > /tmp/roots.pem"], { input: roots.join("\n") });
        return containerTool(c)(t, a, { ...env, PGSSLROOTCERT: "/tmp/roots.pem" });
      };
      expect((await backup({ cfg, tool: untrusted })).text).toContain("pg_dump: the TLS certificate of the database was not accepted (certificate)");
      setDefaultCACertificates(roots);
      const refused = await backup({ cfg, tool });
      expect([refused.code, refused.text.includes("the TLS certificate of the database was not accepted (certificate)")]).toEqual([1, true]);
    } finally {
      setDefaultCACertificates(roots);
      await k.db.pool.query("alter system reset ssl");
      await k.db.pool.query("select pg_reload_conf()");
    }
  });

  it("a key file that does not open this keyring, or none, is refused at the backup and not first at the load", async () => {
    const other = makeKeyFile();
    try {
      const r = await backup({ cfg: { ...k.db.cfg, kekFile: other.path } });
      expect([r.code, r.text.includes("the key file is not the one that opens this brain's keyring")]).toEqual([1, true]);
      other.remove();
      expect((await backup({ cfg: { ...k.db.cfg, kekFile: other.path } })).text).toContain("the key file is missing");
      expect(files("items")).toEqual([]);
    } finally {
      other.cleanup();
    }
  });

  describe("the erasure bound (REQ-CRYPT-061)", () => {
    it("judges a keyring file by its start time, not its file date, and keeps the item file", async () => {
      await backup();
      const [oldItems, oldKeyring] = [files("items")[0] as string, files("keyring")[0] as string];
      utimesSync(join(dir, oldKeyring), new Date("2030-01-01"), new Date("2030-01-01"));
      k.clock.advanceMinutes(28 * DAY); // day 28: the next run, a day and an hour later at most, is still inside the bound
      expect((await backup()).code).toBe(0);
      expect(files("keyring")).toHaveLength(2);
      k.clock.advanceMinutes(DAY); // day 29: past the bound before the next run could delete it
      const r = await backup();
      expect(r.text).toContain(`deleted ${oldKeyring}`);
      expect(files("keyring")).toHaveLength(2);
      expect(files("keyring")).not.toContain(oldKeyring);
      expect(files("items")).toContain(oldItems);
    });

    it.each<[string, Parameters<typeof backup>[0]]>([
      ["the dump fails", { tool: () => spawn("false", { stdio: "pipe" }) }],
      ["the bound is not valid", { env: { WITAN_ERASURE_BOUND_DAYS: "91" } }],
      ["the recipient is missing", { env: { WITAN_BACKUP_RECIPIENT: "" } }],
      ["the database cannot be reached", { cfg: undefined }],
    ])("an expired keyring file is deleted although %s, and the run fails loudly", async (name, o) => {
      await backup();
      const old = files("keyring")[0] as string;
      writeFileSync(join(dir, `${old}.partial`), "left by a stopped run");
      k.clock.advanceMinutes(30 * DAY);
      const r = await backup(name.startsWith("the database") ? { cfg: { ...k.db.cfg, databaseUrl: "postgres://u:p@127.0.0.1:1/x" } } : o);
      expect(r.code).toBe(1);
      expect(files("keyring")).toEqual([]);
      expect(r.text).toMatch(/no keyring backup is left|backup refused/);
    });

    it("a raised bound keeps no earlier file longer; a lowered one applies at once", async () => {
      await backup({ env: { WITAN_ERASURE_BOUND_DAYS: "10" } });
      const ten = files("keyring")[0] as string;
      k.clock.advanceMinutes(10 * DAY);
      await backup({ env: { WITAN_ERASURE_BOUND_DAYS: "90" } });
      expect(files("keyring")).not.toContain(ten);
      expect(files("keyring")).toHaveLength(1);
      k.clock.advanceMinutes(5 * DAY);
      await backup({ env: { WITAN_ERASURE_BOUND_DAYS: "5" } });
      expect(files("keyring").filter((f) => f.includes("-90d-"))).toEqual([]);
    });

    it("refuses more than 90 days, less than one, and an interval the bound does not cover", async () => {
      for (const bound of ["91", "0", "1.5", "-1", "x"]) {
        const r = await backup({ env: { WITAN_ERASURE_BOUND_DAYS: bound } });
        expect([r.code, r.text.includes("from 1 to 90")], bound).toEqual([1, true]);
      }
      expect((await backup({ env: { WITAN_ERASURE_BOUND_DAYS: "1" } })).code).toBe(1);
      expect((await backup({ env: { WITAN_ERASURE_BOUND_DAYS: "1" }, args: ["--every-hours", "12"] })).code).toBe(0);
      expect((await backup({ args: ["--every-hours", "0"] })).code).toBe(64);
      expect((await backup({ args: ["--force"] })).code).toBe(64);
    });

    it.each<[string, string, (path: string) => void]>([
      ["a keyring file whose age cannot be told", "witan-keyring-old.age", (p) => renameSync(file("keyring"), p)],
      ["a copy with something in front of its name", "old-witan-keyring-20261203T100000Z-30d-00.age", (p) => copyFileSync(file("keyring"), p)],
      ["a link, of which only the link would go", "witan-keyring-20260101T000000Z-30d-00.age", (p) => symlinkSync(file("keyring"), p)],
      ["an unfinished file that is a folder", "witan-items-x.age.partial", (p) => mkdirSync(p)],
    ])("%s is named and makes the run fail, although the backup is written", async (_what, name, make) => {
      await backup();
      make(join(dir, name));
      const r = await backup();
      expect(r.code).toBe(1);
      expect(r.text).toContain(`ATTENTION: ${name}`);
      expect(r.text).not.toContain(`deleted ${name}`);
      expect(files("items").filter((f) => f.endsWith(".age"))).toHaveLength(2);
    });

    it("says when a run was missed, and fails loudly when every keyring file was long past its bound: missed runs or a wrong clock", async () => {
      await backup();
      k.clock.advanceMinutes(DAY + HOUR);
      expect((await backup()).text).not.toContain("ATTENTION");
      k.clock.advanceMinutes(7 * DAY);
      const late = await backup();
      expect(late.text).toContain("more than 24 hours ago");
      expect(late.code).toBe(0);
      k.clock.advanceMinutes(365 * DAY);
      const jumped = await backup();
      expect(jumped.text).toContain("ATTENTION: every keyring backup here was past its bound. Either runs were missed or the clock of this host is wrong.");
      expect(jumped.code).toBe(1);
      expect(files("keyring"), "the new backup is there").toHaveLength(1);
      k.clock.advanceMinutes(-(365 + 8) * DAY); // the source's own keys and tokens go on from here
    });
  });

  describe("the recipient", () => {
    it("refuses none, a private key (without repeating it) and anything that is not a public age key", async () => {
      const x25519 = await generateX25519Identity();
      for (const bad of [identity, x25519, x25519.toLowerCase(), "age1notakey", "ssh-ed25519 AAAA", ""]) {
        const r = await backup({ env: { WITAN_BACKUP_RECIPIENT: bad } });
        expect(r.code, bad.slice(0, 12)).toBe(1);
        expect(r.text).toContain("WITAN_BACKUP_RECIPIENT");
        if (bad !== "") expect(r.text).not.toContain(bad);
        expect(readdirSync(dir)).toEqual([]);
      }
      expect((await backup({ env: { WITAN_BACKUP_RECIPIENT: await identityToRecipient(x25519) } })).code).toBe(0);
    });
  });

  describe("what the load refuses, with nothing changed", () => {
    beforeEach(() => emptyTarget());

    /** What anyone with the public key can make: any header and dump in a file that opens with the private key. */
    const forge = async (name: string, header: object, ...rest: Uint8Array[]): Promise<string> => {
      const e = new Encrypter();
      e.addRecipient(recipient);
      const to = join(dir, name);
      writeFileSync(to, await e.encrypt(Buffer.concat([Buffer.from(`${JSON.stringify(header)}\n`), ...rest])));
      return to;
    };
    const refused = async (args: string[], reason: string, key?: string): Promise<void> => {
      const r = await load(args, key === undefined ? {} : { key });
      expect(r.text).toContain(reason);
      expect(r.code).toBe(1);
      expect(await targetTables()).toBe(0);
    };

    it("a keyring dump older than its item dump; a newer one from another run is accepted", async () => {
      await backup();
      const olderKeyring = file("keyring");
      const olderItems = file("items");
      k.clock.advanceMinutes(60);
      await backup();
      const newer = files("items").find((f) => !olderItems.endsWith(f)) as string;
      await refused(["--items", join(dir, newer), "--keyring", olderKeyring], "older than the item store backup");
      const newerKeyring = files("keyring").find((f) => !olderKeyring.endsWith(f)) as string;
      const r = await load(["--items", olderItems, "--keyring", join(dir, newerKeyring)]);
      expect(r.text).toContain("from different runs");
      expect(r.code).toBe(0);
    });

    /** A genuine file, made with the key file, with a changed header: only for what the load refuses after the tag. */
    const remake = async (path: string, change: Partial<BackupHeader>, name = "remade.age"): Promise<string> => {
      const { header, dump } = await content(path);
      await sealToFile(join(dir, name), { recipient, macKey }, { ...header, ...change }, (async function* () { yield dump; })());
      return join(dir, name);
    };

    it("a forged pair, sealed with the public key alone: refused before any tool starts and before any SQL runs", async () => {
      await backup();
      const [i, r] = [await content(file("items")), await content(file("keyring"))];
      const calls: ToolCall[] = [];
      const l = await load(["--items", await forge("i.age", i.header, i.dump), "--keyring", await forge("r.age", r.header, r.dump)], { tool: containerTool(target, calls) });
      expect(l.text).toContain("not made by this deployment, or the wrong key file");
      expect(l.code).toBe(1);
      expect(calls).toEqual([]);
      expect(await targetTables()).toBe(0);
    });

    it("a genuine file with one header field changed and sealed again, one without its tag, one with too long a header, and any file with another key file", async () => {
      await backup();
      const [i, r] = [file("items"), file("keyring")];
      const { header, dump } = await content(i);
      const opened = Buffer.concat([Buffer.from(`${JSON.stringify(header)}\n`), dump]);
      const tag = await (async () => {
        const chunks: Buffer[] = [];
        const { Decrypter } = await import("age-encryption");
        const d = new Decrypter();
        d.addIdentity(identity);
        chunks.push(Buffer.from(await d.decrypt(readFileSync(i))));
        const all = Buffer.concat(chunks);
        expect(all.subarray(0, -32).equals(opened), "header line, line feed, dump, then the 32-byte tag").toBe(true);
        return all.subarray(-32);
      })();
      // The construction, written out here on its own: HKDF of the file secret, then an HMAC over the label, the header line and the dump.
      const len = (n: number): Buffer => Buffer.from([0, 0, n >> 8, n & 255]);
      const line = Buffer.from(JSON.stringify(header));
      const key = Buffer.from(hkdfSync("sha256", k.kf.secret, "", Buffer.concat([len(19), Buffer.from("witan/v1/backup-mac")]), 32));
      expect(tag.equals(createHmac("sha256", key).update(Buffer.concat([len(15), Buffer.from("witan/v1/backup"), len(line.length), line, dump])).digest())).toBe(true);
      const notOurs = "not made by this deployment, or the wrong key file";
      await refused(["--items", await forge("i1.age", { ...header, items_started_at: "2026-12-03T10:00:01.000Z" }, dump, tag), "--keyring", r], notOurs);
      await refused(["--items", await forge("i2.age", header, dump), "--keyring", r], notOurs);
      await refused(["--items", await forge("i3.age", { x: "x".repeat(5000) }), "--keyring", r], notOurs);
      const other = makeKeyFile();
      try {
        const l = await load(["--items", i, "--keyring", r], { env: { WITAN_KEK_FILE: other.path } });
        expect([l.code, l.text.includes(notOurs)]).toEqual([1, true]);
        other.remove();
        expect((await load(["--items", i, "--keyring", r], { env: { WITAN_KEK_FILE: other.path } })).text).toContain("the key file is missing");
      } finally {
        other.cleanup();
      }
      expect(await targetTables()).toBe(0);
      expect((await load(["--items", i, "--keyring", r])).code, "control: the genuine pair loads").toBe(0);
    });

    it("the last piece of a dump is held back until the whole file is checked again, so the load tool cannot commit on a file changed at its very end", async () => {
      await backup();
      const { header } = await content(file("items"));
      // Exactly three full blocks, so that the changed last block holds the tag alone and no byte of the dump.
      const dump = Buffer.alloc(3 * 65_536 - Buffer.byteLength(`${JSON.stringify(header)}\n`), 7);
      const at = join(dir, "long.age");
      await sealToFile(at, { recipient, macKey }, header, (async function* () { yield dump; })());
      const read = async (b: Awaited<ReturnType<typeof verifyBackup>>): Promise<number> => {
        let n = 0;
        try {
          for await (const c of b.dump()) n += c.length;
        } catch (e) {
          expect((e as Error).message).toContain("changed while it was being loaded");
          return -n;
        }
        return n;
      };
      const checked = await verifyBackup(at, { identity, macKey });
      expect(await read(checked)).toBe(dump.length);
      rmSync(at);
      await forge("long.age", header, dump, Buffer.alloc(32));
      const got = -(await read(checked));
      expect(got).toBeGreaterThan(0);
      expect(got).toBeLessThan(dump.length);
    });

    it.each(["items", "keyring"] as const)("the %s file swapped for another genuine one between the check and the load: nothing is committed", async (kind) => {
      await backup();
      const args = pair();
      const swapped = file(kind);
      k.clock.advanceMinutes(1);
      const other = mkdtempSync(join(tmpdir(), "witan-backup-"));
      try {
        await backup({ env: { WITAN_BACKUP_DIR: other } });
        let n = 0;
        const tool: StartTool = (t, a, e) => {
          if (++n === 1) copyFileSync(join(other, readdirSync(other).find((f) => f.includes(kind)) as string), swapped);
          return containerTool(target)(t, a, e);
        };
        const l = await load(args, { tool });
        expect(l.text).toContain("a backup file changed while it was being loaded");
        expect(l.text).toContain("Nothing was loaded");
        expect(l.code).toBe(1);
        expect(await targetTables()).toBe(0);
      } finally {
        rmSync(other, { recursive: true, force: true });
      }
    });

    it("another release, a renamed file, a named pipe and a file this user cannot read, each with its own reason", async () => {
      await backup();
      const [i, r] = [file("items"), file("keyring")];
      await refused(["--items", await remake(i, { release: "9.9.9" }), "--keyring", r], "check out release 9.9.9, build it (--build)");
      const later = join(dir, files("keyring")[0]!.replace(/\d{8}T/, "20990101T"));
      copyFileSync(r, later);
      await refused(["--items", i, "--keyring", later], "was renamed: it was made as witan-keyring-");
      execFileSync("mkfifo", [join(dir, "pipe.age")]);
      await refused(["--items", join(dir, "pipe.age"), "--keyring", r], "is not a regular file");
      if (process.getuid?.() !== 0) {
        chmodSync(i, 0);
        await refused(["--items", i, "--keyring", r], "cannot be read by the user this command runs as (EACCES)");
      }
    });

    it("swapped files, another deployment, a cut or changed file, the wrong key, no key", async () => {
      await backup();
      const [i, r] = [file("items"), file("keyring")];
      await refused(["--items", r, "--keyring", i], "is not an item store backup");
      await refused(["--items", i, "--keyring", await remake(r, { org_id: "org_other" })], "different deployments");
      await refused(["--items", i, "--keyring", r], "does not open", await generateIdentity());
      await refused(["--items", i, "--keyring", r], "standard input", recipient);
      await refused(["--items", i, "--keep-keyring"], "no keyring");
      await refused(["--items", join(dir, "absent.age"), "--keyring", r], "is not there (ENOENT)");
      const bytes = readFileSync(i);
      truncateSync(i, bytes.length - 100);
      await refused(["--items", i, "--keyring", r], "damaged or cut short");
      const flipped = Buffer.from(bytes);
      flipped[flipped.length - 50]! ^= 1;
      writeFileSync(i, flipped);
      await refused(["--items", i, "--keyring", r], "damaged or cut short");
      expect((await load(["--items", i])).code).toBe(64);
    });

    it("warns when the keyring file is past its bound", async () => {
      await backup();
      k.clock.advanceMinutes(31 * DAY);
      const r = await load(["--items", file("items"), "--keyring", file("keyring")]);
      expect(r.text).toContain("past its erasure bound");
      expect(r.code).toBe(0);
    });
  });
});
