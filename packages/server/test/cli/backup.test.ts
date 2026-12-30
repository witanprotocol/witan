// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// `witan backup` and `witan load` against real databases (STAGE5 S5-5; REQ-CRYPT-012, 060 to 063, 118; TC-CRYPT-002, 016, 017).
import { spawn } from "node:child_process";
import { mkdtempSync, readdirSync, readFileSync, renameSync, rmSync, truncateSync, utimesSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { StartedPostgreSqlContainer } from "@testcontainers/postgresql";
import { generateIdentity, generateX25519Identity, identityToRecipient } from "age-encryption";
import pg from "pg";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { takeRestoreLock } from "../../src/audit/serving-lock.js";
import type { StartTool } from "../../src/backup/pg-tools.js";
import { openSealed, sealToFile, type BackupHeader } from "../../src/backup/seal.js";
import { createServer } from "../../src/bootstrap.js";
import { runBackupCli } from "../../src/cli/backup.js";
import { runLoadCli } from "../../src/cli/load.js";
import { loadConfig, type Config } from "../../src/config.js";
import { unlockKeys } from "../../src/crypto/key-service.js";
import { openVersions } from "../../src/items/sealing.js";
import { writesPausedUntil } from "../../src/items/read-log.js";
import { createKeyringStore } from "../../src/keyring/store.js";
import { makeWorld, type World } from "../helpers/authz.js";
import { containerTool, dumpAsSql, schemaOf, type ToolCall } from "../helpers/backup.js";
import { startPostgres } from "../helpers/db.js";
import { openContext, permitFor, seedVersion, type Seeded } from "../helpers/items.js";
import { startKeyed, type Keyed } from "../helpers/keys.js";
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
  let dir: string;

  beforeAll(async () => {
    k = await startKeyed();
    w = await makeWorld(k.db.pool, { pool: k.db.pool, ring: k.ring, keys: k.keys, clock: k.clock });
    const env = { keys: k.keys, ring: k.ring, pool: k.db.pool };
    const body = { title: `${CANARY} title`, content: `${CANARY} body` };
    note = await seedVersion(env, { orgId: w.orgId, scopeId: w.scopes.priv.alice, scopeKind: "private", status: "private", writer: w.alice, body });
    shared = await seedVersion(env, { orgId: w.orgId, scopeId: w.scopes.fin, scopeKind: "group", status: "published", writer: w.alice, versionNumber: 1, body });
    await k.db.pool.query("select readlog.ensure_partitions()");
    await k.db.pool.query("insert into readlog.entries (person_handle, version_id, recorded_scope_id) values ($1, 'readlog-canary', $2)", [w.bob, w.scopes.fin]);
    await k.db.pool.query("insert into search.entries (version_id, tsv, embedding) values ($1, to_tsvector('searchcanary'), '[1,2,3]')", [note.id]);
    target = await startPostgres();
    identity = await generateIdentity();
    recipient = await identityToRecipient(identity);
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
    const { header, body } = await openSealed(path, identity);
    const chunks: Uint8Array[] = [];
    for await (const c of body) chunks.push(c);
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
  async function load(args: string[], o: { key?: string; tool?: StartTool } = {}) {
    const out: string[] = [];
    const code = await runLoadCli(args, {
      cfg: loadConfig(envOf(target)),
      clock: k.clock,
      identity: async () => o.key ?? `# created: today\n# public key: ${recipient}\n${identity}\n`,
      out: (m) => out.push(m),
      err: (m) => out.push(m),
      startTool: o.tool ?? containerTool(target),
    });
    return { code, text: out.join("\n") };
  }
  /** Makes the target volume new and empty again. */
  async function emptyTarget(): Promise<void> {
    const u = new URL(target.getConnectionUri());
    const db = u.pathname.slice(1);
    u.pathname = "/postgres";
    const c = new pg.Client({ connectionString: u.toString() });
    await c.connect();
    try {
      await c.query("drop database if exists witan_keyring with (force)");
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
      const keyring = (await c.query("select 1 from pg_database where datname = 'witan_keyring'")).rowCount ?? 0;
      return keyring + (await c.query<{ n: number }>("select count(*)::int as n from pg_tables where schemaname not in ('pg_catalog', 'information_schema')")).rows[0]!.n;
    } finally {
      await c.end();
    }
  };

  describe("the round trip", () => {
    it("backs up, loads into a new empty volume, restores, starts, and a note opens with the copied key file", async () => {
      await emptyTarget();
      const b = await backup();
      expect(b.text).toContain("written: witan-items-");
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
      const keys = await unlockKeys(cfg, k.clock, { log: () => undefined });
      const ring = createKeyringStore(cfg);
      try {
        const ctx = openContext({ keys, ring, pool, app: srv.pool, clock: k.clock });
        const opened = await openVersions([permitFor(note.ref, w.alice), permitFor(shared.ref, w.bob)], ctx);
        expect(opened.opened.get(note.id)?.content).toBe(`${CANARY} body`);
        expect(opened.opened.get(shared.id)?.content).toBe(`${CANARY} body`);
        const rec = (await pool.query("select attrs from audit_records where action = 'deployment.restore'")).rows;
        expect(rec, "the restore record names the start of the item store dump").toEqual([{ attrs: { backup_time: (await content(file("items"))).header.items_started_at } }]);
        expect(await writesPausedUntil(srv.pool, k.clock)).not.toBeNull();
        expect((await pool.query("select 1 from readlog.entries")).rowCount).toBe(0);
        expect((await pool.query("select window_seconds from read_log_state")).rows).toEqual([{ window_seconds: 28800 }]);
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
      const admin = new pg.Client({ connectionString: envOf(target)["DATABASE_URL"]!.replace(/\/[^/]*$/, "/postgres") });
      await admin.connect();
      await admin.query(`drop database "${target.getDatabase()}" with (force)`);
      await admin.query(`create database "${target.getDatabase()}"`);
      await admin.end();
      const refused = await load(["--items", file("items"), "--keyring", file("keyring")]);
      expect(refused.code).toBe(1);
      expect(refused.text).toContain("--keep-keyring");
      const kept = await load(["--items", file("items"), "--keep-keyring"]);
      expect(kept.text).toContain("deployment.restore written");
      expect(kept.code).toBe(0);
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
    it("no canary, name or key bytes in either file, sealed or opened, and no search or read log data", async () => {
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
        expect(sql).not.toMatch(/searchcanary|readlog-canary/);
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

    it("a keyring file whose age cannot be told is named and makes the run fail, although the backup is written", async () => {
      await backup();
      renameSync(file("keyring"), join(dir, "witan-keyring-old.age"));
      const r = await backup();
      expect(r.code).toBe(1);
      expect(r.text).toContain("ATTENTION: witan-keyring-old.age");
      expect(files("items")).toHaveLength(2);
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

    const reseal = async (path: string, change: Partial<BackupHeader>): Promise<string> => {
      const { header, dump } = await content(path);
      const to = join(dir, `resealed-${Math.random().toString(36).slice(2)}.age`);
      await sealToFile(to, recipient, { ...header, ...change }, (async function* () { yield dump; })());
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

    it("swapped files, another deployment, a cut or changed file, the wrong key, no key", async () => {
      await backup();
      const [i, r] = [file("items"), file("keyring")];
      await refused(["--items", r, "--keyring", i], "is not an item store backup");
      await refused(["--items", i, "--keyring", await reseal(r, { org_id: "org_other" })], "different deployments");
      await refused(["--items", i, "--keyring", r], "does not open", await generateIdentity());
      await refused(["--items", i, "--keyring", r], "standard input", recipient);
      await refused(["--items", i, "--keep-keyring"], "no keyring");
      await refused(["--items", join(dir, "absent.age"), "--keyring", r], "does not open");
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
