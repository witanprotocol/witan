// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The procedures of docs/operators.md that put deletes back (REQ-CRYPT-062, REQ-CRYPT-132). An operator can stop after any step, and run any other command next. None
// of these may say that all is well while a deleted note can be read and a file, or a damaged line, still points to it. Each `walk` runs one procedure, and after each
// step every other command on a copy of the state.
import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { once } from "node:events";
import { chmodSync, copyFileSync, cpSync, existsSync, mkdtempSync, readdirSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import type { StartedPostgreSqlContainer } from "@testcontainers/postgresql";
import { generateIdentity, identityToRecipient } from "age-encryption";
import pg from "pg";
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { createServer } from "../../src/bootstrap.js";
import { runBackupCli } from "../../src/cli/backup.js";
import { runLoadCli } from "../../src/cli/load.js";
import { runRestoreCli, type RestoreHooks } from "../../src/cli/restore.js";
import { loadConfig } from "../../src/config.js";
import { ErasureCopy } from "../../src/keyring/erasure-copy.js";
import { ERASURE_LOG_FILE, formatLog, parseLog } from "../../src/keyring/erasure-log.js";
import { createKeyringStore } from "../../src/keyring/store.js";
import { makeWorld, type World } from "../helpers/authz.js";
import { containerTool } from "../helpers/backup.js";
import { startPostgres } from "../helpers/db.js";
import { seedVersion, type Seeded } from "../helpers/items.js";
import { startKeyed, type Keyed } from "../helpers/keys.js";
import { APP_TEST_PASSWORD, INDEXER_TEST_PASSWORD } from "../helpers/testdb.js";

const PACKAGE_DIR = fileURLToPath(new URL("../..", import.meta.url));
/** The parts run side by side, because they mostly wait for PostgreSQL. Each has its own containers, and its cases run one after another. */
const ONE = { concurrent: false, timeout: 600_000 };

interface Said {
  code: number | null;
  text: string;
}
/** `code`: what the command has to answer. A step without an answer is something that the operator does by hand. */
type Step = [name: string, run: () => Promise<Said | void>, code?: number | null];

// The other commands run in one half only, which is in four parts: each command works on a copy of the state, which takes most of the time of this file.
describe.concurrent.each([[false, 0], [true, 0], [true, 1], [true, 2], [true, 3]] as const)("a stop after every step of every procedure of the guide: no other command says that all is well while a deleted note can be read; with a delete before the backup: %s, part %i", (earlier, part) => {
  let turn = 0;
  /** The cases of this part: every fourth one, and in the half without the other commands all. */
  const mine = <C>(cases: readonly C[]): C[] => cases.filter(() => !earlier || turn++ % 4 === part);
  let k: Keyed;
  let w: World;
  let target: StartedPostgreSqlContainer;
  let source: pg.Client;
  let identity: string;
  let recipient: string;
  /** The backup folder and the folder of the server. */
  let dir: string;
  let logDir: string;
  /** For files that are in neither folder. */
  let outside: string;
  /** Three notes that are in every backup. */
  let gone: Seeded;
  let here: Seeded;
  let third: Seeded;
  let pre: Seeded;
  let silent: string[];

  const sql = async (url: string, q: string, v: unknown[] = []): Promise<Array<Record<string, unknown>>> => {
    const c = new pg.Client({ connectionString: url });
    await c.connect();
    try {
      return (await c.query(q, v)).rows;
    } finally {
      await c.end();
    }
  };
  const itemsUrl = (): string => target.getConnectionUri();
  const other = (db: string): string => itemsUrl().replace(/\/[^/]*$/, `/${db}`);
  const keyringUrl = (): string => other("witan_keyring");
  const admin = (q: string, v: unknown[] = []) => sql(other("postgres"), q, v);
  const cfg = () =>
    loadConfig({
      WITAN_PUBLIC_BASE_URL: "http://localhost:3000",
      DATABASE_URL: itemsUrl(),
      WITAN_KEYRING_DATABASE_URL: keyringUrl(),
      WITAN_KEK_FILE: k.kf.path,
      WITAN_ERASURE_LOG_DIR: logDir,
      WITAN_BACKUP_DIR: dir,
    });

  beforeAll(async () => {
    k = await startKeyed();
    w = await makeWorld(k.db.pool, { pool: k.db.pool, ring: k.ring, keys: k.keys, clock: k.clock });
    const seed = () =>
      seedVersion({ keys: k.keys, ring: k.ring, pool: k.db.pool }, { orgId: w.orgId, scopeId: w.scopes.priv.alice, scopeKind: "private", status: "private", writer: w.alice, body: { title: "gone", content: "gone" } });
    [gone, here, third, pre] = [await seed(), await seed(), await seed(), await seed()];
    source = new pg.Client({ connectionString: k.db.cfg.keyringDatabaseUrl });
    await source.connect();
    await source.query("create temporary table kept_keys as select * from item_data_keys");
    target = await startPostgres();
    await admin("alter system set fsync = off"); // many copies of databases
    await admin("select pg_reload_conf()");
    identity = await generateIdentity();
    recipient = await identityToRecipient(identity);
  }, 180_000);
  afterAll(async () => {
    await source?.end();
    await target?.stop();
    await k?.stop();
  });
  beforeEach(async () => {
    await k.keys.tick();
    silent = [];
    dir = mkdtempSync(join(tmpdir(), "witan-backup-"));
    logDir = mkdtempSync(join(tmpdir(), "witan-erasure-log-"));
    outside = mkdtempSync(join(tmpdir(), "witan-elsewhere-"));
    moved = [];
    await source.query("truncate erasure_log");
    await source.query("insert into item_data_keys overriding system value select * from kept_keys on conflict do nothing");
    await newVolume();
    return async () => {
      for (const d of await databases("snap\\_%")) await admin(`drop database "${d}" with (force)`);
      for (const d of [dir, logDir, outside]) rmSync(d, { recursive: true, force: true });
    };
  });

  // The source brain.
  const writeCopy = (): Promise<void> => new ErasureCopy({ dir: logDir, ring: k.ring, keys: k.keys, alerts: { pool: k.db.pool, clock: k.clock }, log: () => undefined }).run();
  const erase = (v: Seeded): Promise<boolean> => k.ring.eraseDataKey({ versionId: v.id, dekId: v.dekId, scopeId: w.scopes.priv.alice, at: k.clock.now(), actionId: `act_${v.id}` });
  const backupOf = async (o: Partial<Parameters<typeof runBackupCli>[1]>): Promise<Said> => {
    const out: string[] = [];
    const say = (m: string) => out.push(m);
    const code = await runBackupCli([], { env: { WITAN_BACKUP_DIR: dir, WITAN_BACKUP_RECIPIENT: recipient }, cfg, clock: k.clock, out: say, err: say, wait: async () => undefined, ...o });
    return { code, text: out.join("\n") };
  };
  /** Both files of one run, with an empty erasure log beside them. */
  const base = async (): Promise<void> => {
    if (earlier) await erase(pre);
    await writeCopy();
    expect(await backupOf({ cfg: () => ({ ...k.db.cfg, erasureLogDir: logDir }), startTool: containerTool(k.db.container) })).toMatchObject({ code: 0 });
  };

  // The paths and files that the procedures use.
  const own = (): string => join(logDir, ERASURE_LOG_FILE);
  const inBackups = (name = ERASURE_LOG_FILE): string => join(dir, name);
  const read = (f: string): string => readFileSync(f, "utf8");
  const copyTo = async (name?: string): Promise<void> => {
    await writeCopy();
    copyFileSync(own(), inBackups(name));
  };
  const elsewhere = (): string => join(mkdtempSync(join(outside, "x")), "log");
  const clearLogDir = (): void => {
    for (const f of readdirSync(logDir)) rmSync(join(logDir, f));
  };
  const cutLine = (text: string, n: number): string => text.split("\n").map((l, i) => (i === n + (earlier ? 1 : 0) ? l.slice(0, -40) : l)).join("\n");
  const sealed = (): { items: string; keyring: string } | null => {
    const [items, keyring] = ["items", "keyring"].map((kind) => readdirSync(dir).findLast((f) => f.startsWith(`witan-${kind}-`)));
    return items && keyring ? { items: join(dir, items), keyring: join(dir, keyring) } : null;
  };
  const pair = (): string[] => ["--items", sealed()!.items, "--keyring", sealed()!.keyring];

  // The commands, as the guide runs them: in a service that may only read the folder of the server.
  const readOnly = async (f: (say: (m: string) => void) => Promise<number>): Promise<Said> => {
    const out: string[] = [];
    chmodSync(logDir, 0o500);
    try {
      const code = await f((m) => out.push(m)).catch((e: Error) => {
        out.push(`threw: ${e.message}`);
        return null;
      });
      return { code, text: out.join("\n") };
    } finally {
      chmodSync(logDir, 0o700);
    }
  };
  const restore = (args: string[], hooks: RestoreHooks = {}): Promise<Said> =>
    readOnly((say) => runRestoreCli(["--backup-time", k.clock.now().toISOString(), ...args], { cfg: cfg(), clock: k.clock, out: say, err: say, hooks }));
  const restoreRaw = (args: string[], hooks: RestoreHooks = {}): Promise<Said> => readOnly((say) => runRestoreCli(args, { cfg: cfg(), clock: k.clock, out: say, err: say, hooks }));
  const load = (args: string[], hooks?: RestoreHooks): Promise<Said> =>
    readOnly((say) => runLoadCli(args, { cfg: cfg(), clock: k.clock, identity: async () => `${identity}\n`, out: say, err: say, startTool: containerTool(target), ...(hooks ? { restoreHooks: hooks } : {}) }));
  const start = async (): Promise<Said> => {
    try {
      await sql(itemsUrl(), "delete from integrity_alerts").catch(() => undefined);
      const c = cfg();
      const srv = await createServer(
        { WITAN_PUBLIC_BASE_URL: c.publicBaseUrl.href, DATABASE_URL: c.databaseUrl, WITAN_KEYRING_DATABASE_URL: c.keyringDatabaseUrl, WITAN_KEK_FILE: k.kf.path, WITAN_ERASURE_LOG_DIR: logDir, WITAN_APP_DB_PASSWORD: APP_TEST_PASSWORD, WITAN_INDEXER_DB_PASSWORD: INDEXER_TEST_PASSWORD },
        k.clock,
        { log: () => undefined },
      );
      await srv.app.close();
      await srv.pool.end();
      const alerts = (await sql(itemsUrl(), "select kind from integrity_alerts where kind like 'erasure%'")).map((r) => r["kind"]);
      return { code: 0, text: alerts.length > 0 ? `ATTENTION ${alerts.join(" ")}` : "started, no alert" };
    } catch (e) {
      return { code: 1, text: `no start: ${(e as Error).message}` };
    }
  };
  /** Deletes a note in the restored brain, as its server does. */
  const eraseThere = async (v: Seeded): Promise<void> => {
    const ring = createKeyringStore(cfg());
    try {
      expect(await ring.eraseDataKey({ versionId: v.id, dekId: v.dekId, scopeId: w.scopes.priv.alice, at: k.clock.now(), actionId: `act_${v.id}` })).toBe(true);
    } finally {
      await ring.close();
    }
  };

  // The state, and copies of it.
  const databases = async (like?: string): Promise<string[]> =>
    (await admin(`select datname from pg_database where not datistemplate and datname <> 'postgres' and ${like === undefined ? "datname not like 'snap\\_%'" : `datname like '${like}'`}`)).map((r) => r["datname"] as string);
  /** The connections of the last command are closed, or a drop would end them and count as an error of the test. */
  const quiet = async (): Promise<void> => {
    for (let n = 0; n < 200; n++) {
      if ((await admin("select 1 from pg_stat_activity where datname <> 'postgres'")).length === 0) return;
      await new Promise((r) => setTimeout(r, 25));
    }
  };
  /** The roles stay, because the copies need them. */
  const newVolume = async (): Promise<void> => {
    await quiet();
    for (const d of await databases()) await admin(`drop database "${d}" with (force)`);
    await admin(`create database "${target.getDatabase()}"`);
  };
  const loseItemStore = async (): Promise<void> => {
    await quiet();
    await admin(`drop database "${target.getDatabase()}" with (force)`);
    await admin(`create database "${target.getDatabase()}"`);
  };
  const keep = async (): Promise<() => Promise<void>> => {
    await quiet();
    const names = await databases();
    for (const n of names) {
      await admin(`drop database if exists "snap_${n}" with (force)`);
      await admin(`create database "snap_${n}" template "${n}"`);
    }
    const files = mkdtempSync(join(outside, "snap"));
    for (const [d, s] of [[dir, "b"], [logDir, "l"]] as const) cpSync(d, join(files, s), { recursive: true, preserveTimestamps: true });
    return async () => {
      await quiet();
      for (const d of await databases()) await admin(`drop database "${d}" with (force)`);
      for (const n of names) await admin(`create database "${n}" template "snap_${n}"`);
      for (const [d, s] of [[dir, "b"], [logDir, "l"]] as const) {
        for (const f of readdirSync(d)) rmSync(join(d, f), { recursive: true, force: true });
        cpSync(join(files, s), d, { recursive: true, preserveTimestamps: true });
      }
    };
  };
  const logs = (): string[] => [dir, logDir].flatMap((d) => readdirSync(d).map((f) => join(d, f))).filter((f) => f.includes(".jsonl"));
  /** What the answers of the other commands depend on. */
  const stateOf = async (): Promise<string> => {
    const inKeyring = await Promise.all(
      ["select entry, kind, dek_id from erasure_log order by 1", "select distinct dek_id from item_data_keys order by 1", "select action_id, told, copy_lost from keyring_restores order by number", "select backup_time, load_command from restore_open"].map((q) => sql(keyringUrl(), q).catch(() => null)),
    );
    const notes = await sql(itemsUrl(), "select count(*)::int as n from item_versions").catch(() => null);
    return createHash("sha256").update(JSON.stringify([inKeyring, notes, await lossOnRecord(), logs().map((f) => [f, read(f)])])).digest("hex");
  };

  // The judgement.
  /** The deleted notes that can be read now: the row is there, and so is its key. */
  const readable = async (notes: Seeded[]): Promise<string[]> => {
    if (!(await databases()).includes("witan_keyring")) return [];
    const rows = await sql(itemsUrl(), "select dek_id from item_versions where dek_id = any($1::text[])", [notes.map((n) => n.dekId)]).catch(() => []);
    return (await sql(keyringUrl(), "select distinct dek_id from item_data_keys where dek_id = any($1::text[])", [rows.map((r) => r["dek_id"])])).map((r) => r["dek_id"] as string);
  };
  const lossOnRecord = async (): Promise<boolean> =>
    (await sql(itemsUrl(), "select 1 from audit_records where action = 'deployment.restore' and attrs->>'erasure_log_copy' = 'lost'").catch(() => [])).length > 0;
  /**
   * A delete that no file shows, and that no damaged line can stand for, is known to nobody. A loss on record excuses a damaged line, and the deletes that the operator
   * said belong to a test copy. It never excuses a delete that a file shows.
   */
  async function judge(where: string, said: Said, deleted: Seeded[], left: Seeded[], lostBefore: boolean): Promise<void> {
    if (said.code !== 0 || /ATTENTION/.test(said.text)) return;
    const lines = [...logs(), ...moved].flatMap((f) => parseLog(read(f)));
    const shown = new Set(lines.flatMap((l) => (l.entry ? [l.entry.dek_id] : [])));
    const damaged = lines.some((l) => !l.entry);
    const lost = lostBefore || (await lossOnRecord());
    const open = (await readable(deleted)).filter((d) => (shown.has(d) ? !(lost && left.some((l) => l.dekId === d)) : damaged && !lost));
    if (open.length > 0) silent.push(where);
  }
  /** Files that a step moved out of both folders. */
  let moved: string[] = [];
  /** Everything else that an operator can run now. */
  function others(): Array<[string, () => Promise<Said>]> {
    /** A refusal that asks for a number has changed nothing, so the run with that number comes right after it. */
    const late = async (f: string): Promise<Said> => {
      const asked = await restore(["--erasure-log", f]);
      const n = /--late-copy (\d+)/.exec(asked.text)?.[1];
      return asked.code !== 1 || n === undefined ? asked : restore(["--erasure-log", f, "--late-copy", n]);
    };
    const short = (f: string): string => `${f.startsWith(dir) ? "backups" : "own"}/${f.split("/").at(-1)!.replace(/\d{8}T\d{6}Z/, "T")}`;
    const files = sealed();
    return [
      ["start", start],
      ["restore --continue", () => restoreRaw(["--continue"])],
      ["restore --keep-keyring", () => restore(["--keep-keyring"])],
      ["restore --lost", () => restore(["--erasure-log-lost"])],
      ["backup", () => backupOf({ startTool: containerTool(target) })],
      ...logs().flatMap((f): Array<[string, () => Promise<Said>]> => [
        [`restore ${short(f)}`, () => late(f)],
        ...(files === null ? [] : [[`load ${short(f)}`, async () => (await newVolume(), load([...pair(), "--erasure-log", f]))] as [string, () => Promise<Said>]]),
      ]),
      ...(files === null
        ? []
        : ([
            ["load --keep-keyring", async () => (await loseItemStore(), load(["--items", files.items, "--keep-keyring"]))],
            ["load --lost", async () => (await newVolume(), load([...pair(), "--erasure-log-lost"]))],
          ] as Array<[string, () => Promise<Said>]>)),
    ];
  }
  async function walk(name: string, deleted: Seeded[], steps: Step[], o: { left?: Seeded[]; stays?: Seeded[] } = {}): Promise<void> {
    const left = o.left ?? [];
    let stated = false; // a loss that was on record in this walk, also when a later load took the audit log back
    let last = "";
    for (const [i, [what, run, code]] of steps.entries()) {
      const before: boolean = stated || (await lossOnRecord());
      const said = await run();
      const where = `${name} ${String(i)} ${what}`;
      if (said) {
        await judge(where, said, deleted, left, before);
        expect(said.code, `${where}: ${said.text}`).toBe(code);
      }
      stated = before || (await lossOnRecord());
      const state = await stateOf();
      if (!earlier || state === last) continue;
      last = state;
      const back = await keep();
      for (const [next, go] of others()) {
        const answer = await go();
        await judge(`${where} >> ${next}`, answer, deleted, left, stated);
        if (answer.code !== 1 || next.startsWith("load") || (await stateOf()) !== state) await back();
      }
    }
    expect(await readable(deleted), `${name}: every key gone, but for what was lost`).toEqual((o.stays ?? []).map((v) => v.dekId));
  }
  const L = (...a: string[]) => () => load([...pair(), ...a]);
  const R = (...a: string[]) => () => restore(a);
  const stopAt = (step: keyof RestoreHooks): RestoreHooks => ({ [step]: () => Promise.reject(new Error("stopped")) });
  /** An older keyring is back, and nobody was told that a file is newer. */
  const olderKeyring = async (log = formatLog([], { key: k.keys.erasureLogKey(), orgId: w.orgId, orgKeyVersion: k.keys.orgKeyVersion })): Promise<void> => {
    const [f, at] = [elsewhere(), logDir];
    writeFileSync(f, log);
    logDir = mkdtempSync(join(outside, "unseen"));
    const there = readdirSync(dir).filter((x) => x.includes(".jsonl")).map((x) => [join(dir, x), read(join(dir, x))] as const);
    for (const [x] of there) rmSync(x);
    expect(await load([...pair(), "--erasure-log", f])).toMatchObject({ code: 0 });
    for (const [x, text] of there) writeFileSync(x, text);
    logDir = at;
  };
  /** `known`: the places that stay silent, by name, each with its reason where it is given. The ones with `>>` come from the other commands. */
  const check = (...known: string[]): void => expect(silent).toEqual(known.filter((n) => earlier || !n.includes(">>")));

  const O = (f: string) => ["--erasure-log", f];
  const go: Step = ["continue", () => restoreRaw(["--continue"]), 0];
  const stops = ["afterPause", "afterReadLog", "afterVerify", "afterRecord"] as const;

  it.runIf(mine([0]).length > 0)("the newest file, on the same host", ONE, async () => {
    await base(); await erase(gone); await writeCopy();
    await walk("same host", [gone], [["load older", L(...O(inBackups())), 1], ["load own", L(...O(own())), 0], ["start", start, 0]]);
    check();
  });

  it.each(mine(stops))("a load that is stopped, new machine: %s", ONE, async (h) => {
    await base(); await erase(gone); await copyTo(); rmSync(own());
    await walk("stopped load", [gone], [[h, async () => (await newVolume(), load([...pair(), ...O(inBackups())], stopAt(h))), 1], ["no start", start, 1], go, ["start", start, 0]]);
    check();
  });

  it.each(mine([false, true]))("no copy, and one turns up; with a new delete: %s", ONE, async (more) => {
    await base(); await erase(gone); await writeCopy();
    const [nowhere, f] = [elsewhere(), inBackups("found.jsonl")];
    renameSync(own(), nowhere); rmSync(inBackups());
    const steps: Step[] = [["load lost", L("--erasure-log-lost"), 0], ["start", start, 0], ...(more ? [["delete", () => eraseThere(here)], ["start", start, 0]] as Step[] : []), ["found", async () => renameSync(nowhere, f)],
      ...(more ? [["restore found", R(...O(f)), 1], ["late", R(...O(f), "--late-copy", "1"), 0]] as Step[] : [["restore found", R(...O(f)), 0]] as Step[]), ["start", start, 0]];
    await walk("no copy", more ? [gone, here] : [gone], steps);
    // The server reads only its own folder. The next backup says it.
    check(`no copy ${more ? 4 : 2} found >> start`);
  });

  it.runIf(mine([0]).length > 0)("a damaged copy, with an older good one beside it", ONE, async () => {
    await base(); await erase(gone); await copyTo("older.jsonl"); await erase(third); await copyTo(); rmSync(own());
    writeFileSync(inBackups(), cutLine(read(inBackups()), 1));
    await walk("damaged copy", [gone, third], [["load", L(...O(inBackups())), 1], ["load both", L(...O(inBackups()), ...O(inBackups("older.jsonl"))), 1], ["load lost", L(...O(inBackups()), "--erasure-log-lost"), 0], ["start", start, 0]], { stays: [third] });
    check();
  });

  it.runIf(mine([0]).length > 0)("a damaged copy, and a better one: no loss", ONE, async () => {
    await base(); await erase(gone); await erase(third); await copyTo(); await copyTo("better.jsonl"); rmSync(own());
    writeFileSync(inBackups(), cutLine(read(inBackups()), 1));
    await walk("better", [gone, third], [["load", L(...O(inBackups())), 1], ["load both", L(...O(inBackups()), ...O(inBackups("better.jsonl"))), 0], ["start", start, 0]]);
    expect(await lossOnRecord()).toBe(false);
    check();
  });

  it.each(mine([false, true]))("the alert: an older keyring is back; with a new delete: %s", ONE, async (more) => {
    await base(); await erase(gone); await erase(third); await writeCopy(); await olderKeyring();
    if (!more) await walk("alert", [gone, third], [["start", start, 0], ["restore own", R(...O(own())), 0], ["start", start, 0]]);
    else {
      await eraseThere(here);
      await walk("alert, new delete", [gone, third, here], [["start", start, 0], ["restore own", R(...O(own())), 1],
        ["late, stop", () => restore([...O(own()), "--late-copy", "2"], stopAt("afterReadLog")), null], ["late, stop", () => restoreRaw(["--continue"], stopAt("afterVerify")), null], go, ["start", start, 0]]);
    }
    check();
  });

  it.each(mine(["late", "keep"] as const))("damage in the server's own file: %s", ONE, async (kind) => {
    await base(); await erase(gone); await copyTo("older.jsonl"); await erase(third); await writeCopy();
    writeFileSync(own(), cutLine(read(own()), 1));
    if (kind === "late") {
      await olderKeyring(); await eraseThere(here);
      const f = O(inBackups("older.jsonl"));
      await walk("own damaged, late", [gone, here, third], [["late", R(...f, "--late-copy", "1"), 1], ["late lost", R(...f, ...O(own()), "--late-copy", "1", "--erasure-log-lost"), 0], ["start", start, 0]], { stays: [third] });
    } else {
      await olderKeyring(read(inBackups("older.jsonl")));
      await walk("own damaged, keep", [gone, third], [["keep", R("--keep-keyring"), 1], ["own lost", R(...O(own()), "--erasure-log-lost"), 0], ["start", start, 0]], { stays: [third] });
    }
    check();
  });

  it.each(mine(["backups", "own"] as const))("only the item store is lost, and the file clashes: in %s", ONE, async (place) => {
    await base(); await erase(gone); await writeCopy();
    const text = read(own()); clearLogDir(); await olderKeyring(); await eraseThere(here); await loseItemStore();
    const f = place === "own" ? own() : inBackups("found.jsonl");
    writeFileSync(f, text);
    const again = (...a: string[]) => () => load(["--items", sealed()!.items, "--keep-keyring", ...O(f), ...a]);
    await walk(`item store lost, ${place}`, [gone, here], [["load", again(), 1], ["late", again("--late-copy", "1"), 0], ["start", start, 0]]);
    check();
  });

  it.each(mine(["right", "wrong"] as const))("the real file after an earlier restore: the %s choice", ONE, async (choice) => {
    await base(); await erase(gone); await copyTo("older.jsonl"); rmSync(own());
    const older = O(inBackups("older.jsonl"));
    expect(await load([...pair(), ...older])).toMatchObject({ code: 0 });
    const [earlier] = (await sql(keyringUrl(), "select action_id from keyring_restores order by number")).map((r) => r["action_id"] as string);
    await eraseThere(third);
    expect(await start()).toMatchObject({ code: 0 });
    await newVolume();
    const first: Step = ["load older", L(...older), 1];
    if (choice === "right") await walk("earlier restore, right", [gone, third], [first, ["load own", L(...O(own())), 0], ["start", start, 0]]);
    else {
      const out = elsewhere(); moved = [out]; writeFileSync(out, "");
      await walk("earlier restore, wrong", [gone, third], [first, ["leave", L(...older, "--leave-history", earlier!), 0], ["move out", async () => renameSync(own(), out)], ["start", start, 0]], { left: [third], stays: [third] });
      moved = [];
    }
    check();
  });

  it.each(mine(["backups", "own"] as const))("two files that each know something: the second in %s", ONE, async (place) => {
    await base();
    const before = read(own());
    await erase(third); await writeCopy();
    const second = read(own());
    await source.query("delete from erasure_log where dek_id = $1", [third.dekId]);
    writeFileSync(own(), before);
    await erase(gone); await writeCopy();
    const f = place === "own" ? join(logDir, "witan-erasure-log-replaced-20261231T000000Z.jsonl") : inBackups("other.jsonl");
    writeFileSync(f, second);
    await walk(`two files, ${place}`, [gone, third], [["load other", L(...O(f)), 1], ["load own", L(...O(own())), 1], ["load both", L(...O(own()), ...O(f)), 1], ["load both, late", L(...O(own()), ...O(f), "--late-copy", "1"), 0], ["start", start, 0]]);
    check();
  });

  it.each(mine([false, true]))("the line of a delete made after a restore is damaged, and a file that turned up has another delete under its number; that file was used before: %s (Cass T1, T2)", ONE, async (used) => {
    await base(); await erase(here); await copyTo("older.jsonl"); await erase(gone); await writeCopy();
    const [nowhere, f] = [elsewhere(), inBackups("found.jsonl")];
    renameSync(own(), nowhere); rmSync(inBackups());
    expect(await load([...pair(), ...O(inBackups("older.jsonl"))])).toMatchObject({ code: 0 });
    await eraseThere(third);
    expect(await start()).toMatchObject({ code: 0 });
    renameSync(nowhere, f);
    if (used) {
      expect(await restore([...O(f), "--late-copy", "1"])).toMatchObject({ code: 0 });
      expect(await start()).toMatchObject({ code: 0 });
    }
    writeFileSync(own(), cutLine(read(own()), 1));
    await newVolume();
    const both = [...O(own()), ...O(f)];
    await walk(`better copy that is none, used ${String(used)}`, [here, gone, third], [["load own", L(...O(own())), 1], ["load both", async () => {
      const said = await load([...pair(), ...both]);
      expect(said.text).toContain(`${own()} has damaged lines (number ${earlier ? 3 : 2})`);
      return said;
    }, 1], ["both, lost", L(...both, "--erasure-log-lost"), 0], ["start", start, 0]], { stays: [third] });
    expect(await lossOnRecord()).toBe(true);
    check();
  });

  // New states.
  it.each(mine(["stop", "damaged", "gone"] as const))("C1: a file outside both folders, or a second file that changes: %s", ONE, async (kind) => {
    await base(); await erase(gone); await writeCopy();
    const out = elsewhere();
    if (kind === "stop") {
      copyFileSync(own(), out); clearLogDir(); await olderKeyring();
      moved = [out];
      await walk("C1 stop", [gone], [["restore, stop", () => restore(O(out), stopAt("afterPause")), null], ["no start", start, 1], ["keep", R("--keep-keyring"), 0], ["start", start, 0]]);
      // Nobody can know of a file outside both folders. A stated loss is on record.
      check(...["0 restore, stop", "2 keep"].flatMap((at) => [`C1 stop ${at} >> load backups/${ERASURE_LOG_FILE}`, `C1 stop ${at} >> load --lost`]));
    } else {
      const text = read(own());
      await source.query("delete from erasure_log where dek_id = $1", [gone.dekId]); rmSync(own());
      await erase(third); await writeCopy();
      const f = inBackups("other.jsonl"); writeFileSync(f, text);
      // The load names both files before it changes anything, so nothing is open when one of them changes.
      await walk(`C1 ${kind}`, [gone, third], [["load own", L(...O(own())), 1], ["both", L(...O(own()), ...O(f), "--late-copy", "1"), 0], ["change", async () => (kind === "gone" ? rmSync(f) : writeFileSync(f, read(f).slice(0, -40)))], ["keep", R("--keep-keyring"), 0], ["start", start, 0]]);
      check();
    }
  });

  it.each(mine(["older copy", "stated loss, as TC-CRYPT-044 (m)"]))("C2: a test copy's file in the backup folder; the test load had: %s", ONE, async (how) => {
    await base();
    if (how === "older copy") await erase(gone);
    await copyTo("older.jsonl");
    const real = logDir;
    logDir = mkdtempSync(join(outside, "test"));
    expect(await load([...pair(), ...(how === "older copy" ? O(inBackups("older.jsonl")) : ["--erasure-log-lost"])])).toMatchObject({ code: 0 });
    const [test] = (await sql(keyringUrl(), "select action_id from keyring_restores order by number")).map((r) => r["action_id"] as string);
    await eraseThere(here);
    expect(await start()).toMatchObject({ code: 0 });
    writeFileSync(inBackups("test.jsonl"), read(own()));
    logDir = real;
    rmSync(inBackups("older.jsonl"));
    if (how !== "older copy") await erase(gone);
    await erase(third); await writeCopy(); await newVolume();
    const first = await load([...pair(), ...O(own())]);
    expect([first.code, await databases()], "nothing was loaded").toEqual([1, [target.getDatabase()]]);
    expect(first.text).toContain("two ways");
    for (const way of ["--accept-history", "--leave-history"]) expect(first.text).toContain(`${way} ${test!}`);
    await walk("C2", [gone, third], [["leave", L(...O(own()), "--leave-history", test!), 0], ["start", start, 0], ["keep", R("--keep-keyring", "--leave-history", test!), 0], ["start", start, 0]]);
    expect([await readable([here]), await lossOnRecord()]).toEqual([[here.dekId], true]);
    check();
  });

  it.runIf(mine([0]).length > 0)("a file that turns up after a run that stopped: the command that finishes names it", ONE, async () => {
    await base(); await erase(gone); await copyTo("older.jsonl"); await erase(third); await writeCopy();
    const [nowhere, f] = [elsewhere(), inBackups("found.jsonl")];
    renameSync(own(), nowhere); rmSync(inBackups());
    await walk("found later", [gone, third], [["stop", async () => (await newVolume(), load([...pair(), ...O(inBackups("older.jsonl"))], stopAt("afterPause"))), 1], ["found", async () => renameSync(nowhere, f)],
      ["continue", async () => {
        const said = await restoreRaw(["--continue"]);
        expect(said.text).toContain(`ATTENTION: not every erasure log is used`);
        expect(said.text).toContain(`add --erasure-log ${f}`);
        return said;
      }, 0], ["restore found", R(...O(f)), 0], ["start", start, 0]]);
    // As above: the command before it said it.
    check("found later 2 continue >> start");
  });

  // A real process and SIGKILL: no `finally` and no rollback of ours runs.
  it.each(mine([
    ["restore", "in the transaction of the deletes"],
    ["restore", "after the deletes are in"],
    ["load", "before the item store is in"],
    ["load", "after the item store is in"],
  ] as const))("a %s that is killed %s", ONE, async (command, when) => {
    await base(); await erase(gone); await writeCopy(); await olderKeyring();
    const items = sealed()!.items;
    const marker = elsewhere();
    const shim = mkdtempSync(join(outside, "bin"));
    if (command === "load") {
      await loseItemStore();
      const real = `HOME='${process.env["HOME"] ?? ""}' PGHOST=127.0.0.1 PGPORT=5432 docker exec -i ${["PGHOST", "PGPORT", "PGUSER", "PGDATABASE", "PGPASSWORD"].map((n) => `-e ${n}`).join(" ")} ${target.getId()} pg_restore "$@" || exit 1`;
      writeFileSync(join(shim, "pg_restore"), `#!/bin/sh\n${when.startsWith("after") ? real : ""}\necho > '${marker}'\nwhile kill -0 $PPID 2>/dev/null; do sleep 0.1; done\nexit 1\n`, { mode: 0o700 });
    }
    const kill = async (): Promise<void> => {
      const [db, table] = when.startsWith("in") ? [keyringUrl(), "erasure_log"] : [itemsUrl(), "readlog.entries"];
      const holder = new pg.Client({ connectionString: db });
      await holder.connect();
      // The process waits for this lock, or in the tool.
      if (command === "restore") await holder.query(`begin; lock table ${table} in exclusive mode`);
      const c = cfg();
      const child = spawn(process.execPath, ["--import", "tsx", `src/cli/${command}.ts`, ...(command === "restore" ? ["--backup-time", k.clock.now().toISOString()] : ["--items", items, "--keep-keyring"]), ...O(own())], {
        cwd: PACKAGE_DIR,
        env: { PATH: `${shim}:${process.env["PATH"] ?? ""}`, WITAN_PUBLIC_BASE_URL: c.publicBaseUrl.href, DATABASE_URL: c.databaseUrl, WITAN_KEYRING_DATABASE_URL: c.keyringDatabaseUrl, WITAN_KEK_FILE: k.kf.path, WITAN_ERASURE_LOG_DIR: logDir, WITAN_BACKUP_DIR: dir },
        stdio: ["pipe", "ignore", "pipe"],
      });
      let errors = "";
      child.stderr.on("data", (d: Buffer) => (errors += d.toString()));
      const ended = once(child, "exit");
      child.stdin.end(`${identity}\n`);
      try {
        await vi.waitFor(async () => {
          expect(child.exitCode, errors).toBeNull();
          expect(command === "load" ? existsSync(marker) && read(marker) !== "" : (await admin("select 1 from pg_locks where not granted")).length > 0).toBe(true);
        }, { timeout: 60_000, interval: 100 });
      } finally {
        child.kill("SIGKILL");
        await ended;
        await holder.end();
      }
      await quiet();
    };
    const name = `killed ${command} ${when}`;
    const out = elsewhere();
    const away: Step = ["the file is gone", async () => renameSync(own(), out)];
    moved = [];
    if (when.startsWith("in")) await walk(name, [gone], [["kill", kill], ["start", start, 0], ["again", R(...O(own())), 0], ["start", start, 0]]);
    else {
      const then: Step[] = when.startsWith("before")
        ? [["restore", async () => {
            const said = await restoreRaw(["--continue"]);
            expect(said.text).toContain(`Load it, which also finishes this restore: witan load --items ${items} --keep-keyring --continue < witan-backup.key`);
            return said;
          }, 1], ["load", () => load(["--items", items, "--keep-keyring", "--continue"]), 0]]
        : [go];
      await walk(name, [gone], [["kill", kill], ["no start", start, 1], away, ...then, ["start", start, 0]]);
    }
    check();
  });

  it.each(mine([false, true]))("C3: a damaged line in the backup folder, then a new delete: %s", ONE, async (more) => {
    await base(); await erase(gone);
    await writeCopy();
    const older = elsewhere(); copyFileSync(own(), older);
    await erase(third); await copyTo(); rmSync(own());
    writeFileSync(inBackups(), cutLine(read(inBackups()), 1));
    const text = read(inBackups());
    await walk("C3", [gone, third, ...(more ? [here] : [])], [["load older", L(...O(older)), 0], ["start", start, 0], ...(more ? [["delete", () => eraseThere(here)], ["start", start, 0]] as Step[] : []), ["keep", R("--keep-keyring"), 0], ["backup", () => backupOf({ startTool: containerTool(target) }), 1], ["backup again", () => backupOf({ startTool: containerTool(target) }), 0]], { stays: [third] });
    expect(logs().some((f) => read(f) === text)).toBe(true);
    const last = more ? 6 : 4;
    check(
      // The server reads only its own folder, so it does not see a damaged line in the backup folder. The load, the restore and the next backup say it.
      "C3 0 load older >> start", "C3 1 start", "C3 1 start >> start", ...(more ? ["C3 2 delete >> start", "C3 3 start", "C3 3 start >> start"] : []),
      `C3 ${String(last - 2)} keep >> start`, `C3 ${String(last - 1)} backup >> start`,
      // The first backup said it, ended with 1 and kept the file under another name. It says so once.
      `C3 ${String(last - 1)} backup >> backup`, `C3 ${String(last)} backup again`,
    );
  });

  it.runIf(mine([0]).length > 0)("C5: a load into a wrong, empty item store leaves the live brain able to start", ONE, async () => {
    await base(); await erase(gone); await writeCopy();
    expect(await load([...pair(), ...O(own())])).toMatchObject({ code: 0 });
    expect(await start()).toMatchObject({ code: 0 });
    await admin('create database "wrong"');
    const out: string[] = [];
    const say = (m: string) => out.push(m);
    const code = await runLoadCli(["--items", sealed()!.items, "--keep-keyring"], { cfg: { ...cfg(), databaseUrl: other("wrong") }, clock: k.clock, identity: async () => `${identity}\n`, out: say, err: say, startTool: (() => { throw Object.assign(new Error("x"), { code: "ENOENT" }); }) as never });
    expect([code, out.join("\n")]).toEqual([1, expect.stringContaining("Nothing was loaded")]);
    expect(await start()).toMatchObject({ code: 0 });
    await admin('drop database "wrong" with (force)');
  });
});
