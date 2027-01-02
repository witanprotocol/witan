// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// `witan backup` and `witan load` against real databases (STAGE5 S5-5; REQ-CRYPT-012, 060 to 063, 118; TC-CRYPT-002, 016, 017).
import { execFileSync, spawn } from "node:child_process";
import { createHash, createHmac, hkdfSync, type KeyObject } from "node:crypto";
import { chmodSync, copyFileSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, renameSync, rmSync, symlinkSync, truncateSync, utimesSync, writeFileSync } from "node:fs";
import { createConnection, createServer as createTcpServer, type AddressInfo, type Socket } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { getCACertificates, setDefaultCACertificates } from "node:tls";
import type { StartedPostgreSqlContainer } from "@testcontainers/postgresql";
import { Encrypter, generateIdentity, generateX25519Identity, identityToRecipient } from "age-encryption";
import pg from "pg";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { surviveLostConnections } from "../../src/db/lost-connection.js";
import { SERVING_LOCK, takeRestoreLock } from "../../src/audit/serving-lock.js";
import type { StartTool } from "../../src/backup/pg-tools.js";
import { readBackupKey, sealToFile, verifyBackup, type BackupHeader } from "../../src/backup/seal.js";
import { createServer } from "../../src/bootstrap.js";
import { runBackupCli } from "../../src/cli/backup.js";
import { runLoadCli } from "../../src/cli/load.js";
import { runReadAudit } from "../../src/cli/read-audit.js";
import type { RestoreHooks } from "../../src/cli/restore.js";
import { loadConfig, type Config } from "../../src/config.js";
import { unlockKeys } from "../../src/crypto/key-service.js";
import { openVersions } from "../../src/items/sealing.js";
import { createReadAuditSink, readAuditOpener } from "../../src/items/read-audit.js";
import { writesPausedUntil } from "../../src/items/read-log.js";
import { createKeyringStore } from "../../src/keyring/store.js";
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

  async function backup(o: { args?: string[]; env?: Record<string, string>; tool?: StartTool; cfg?: Config } = {}) {
    const out: string[] = [];
    const calls: ToolCall[] = [];
    const code = await runBackupCli(o.args ?? [], {
      env: { WITAN_BACKUP_DIR: dir, WITAN_BACKUP_RECIPIENT: recipient, ...o.env },
      cfg: () => o.cfg ?? k.db.cfg,
      clock: k.clock,
      out: (m) => out.push(m),
      err: (m) => out.push(m),
      startTool: o.tool ?? containerTool(k.db.container, calls),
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
  async function load(args: string[], o: { key?: string; tool?: StartTool; env?: Record<string, string>; hooks?: RestoreHooks } = {}) {
    const out: string[] = [];
    const code = await runLoadCli(args, {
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
        expect(rec, "the restore record names the start of the item store dump").toEqual([{ attrs: { backup_time: (await content(file("items"))).header.items_started_at } }]);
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
      expect(r.text).toContain("If the number is what you expect, finish with: witan restore --backup-time");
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
      expect(r.text).toContain("The backup is loaded, but the restore is not done. Do not start the server.");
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
