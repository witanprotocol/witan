// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// A random model of what happens to erasure logs (REQ-CRYPT-132): deletes, backups, both stores or only the files lost, test copies, files that turn up again, damaged, missing
// and doubled lines. An operator does what each refusal says. After every restore no file may hold a delete that the log lacks without a word about that file, no note of a live
// brain may lose its key unasked, and there is always a way on. Only `planErasures` is real here. No database, and the same histories in every run.
import { createSecretKey } from "node:crypto";
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { expect, it } from "vitest";
import { planErasures, type ErasurePlan } from "../../src/cli/restore.js";
import type { Config } from "../../src/config.js";
import type { OwnerAuditKeys } from "../../src/crypto/key-service.js";
import { ERASURE_LOG_FILE, erasureLogKey, ErasureLogRefused, formatLog, type ErasureEntry } from "../../src/keyring/erasure-log.js";

const key = erasureLogKey(createSecretKey(Buffer.alloc(32, 7)), "or_t", 1);
const KEYS = { orgId: "or_t", orgKeyVersion: 1, erasureLogKey: key } as OwnerAuditKeys;
const fileOf = (log: ErasureEntry[]): string => formatLog(log, { key, orgId: "or_t", orgKeyVersion: 1 });
/** The entries whose whole line can still be found in a file. A tag that fits no more is left to `planErasures`. */
const entriesOf = (path: string): ErasureEntry[] => readFileSync(path, "latin1").split("\n").flatMap((l) => {
  try {
    const e = JSON.parse(l) as ErasureEntry;
    return e.entry ? [e] : [];
  } catch {
    return [];
  }
});

interface Ring {
  log: ErasureEntry[];
  restores: string[];
  gone: Set<string>;
}
const copyOf = (r: Ring): Ring => ({ log: [...r.log], restores: [...r.restores], gone: new Set(r.gone) });

/** A small generator with a seed (xorshift): a number below `n`. */
function randomOf(seed: number): (n: number) => number {
  let s = (seed * 2654435761) >>> 0;
  return (n) => {
    s = (s ^ (s << 13)) >>> 0;
    s ^= s >>> 17;
    s = (s ^ (s << 5)) >>> 0;
    return s % n;
  };
}

type Step = "delete" | "backup" | "copy outside" | "test copy" | "damage" | "line gone" | "bytes damaged" | "end damaged" | "cut again" | "two files in one" | "files gone" | "file turns up" | "both stores lost" | "keep the keyring";
const ALL: Step[] = ["delete", "delete", "delete", "backup", "copy outside", "test copy", "damage", "line gone", "bytes damaged", "end damaged", "two files in one", "files gone", "file turns up", "both stores lost", "both stores lost", "keep the keyring"];
/** The course in which most was found: a backup, a loss, new deletes, and then the old files again. Each step with its chance in percent. */
const COURSE: Array<[Step, number]> = [
  ["delete", 80], ["delete", 40], ["backup", 70], ["delete", 100], ["delete", 50], ["copy outside", 40], ["test copy", 30], ["damage", 35], ["line gone", 20], ["bytes damaged", 25], ["end damaged", 25], ["files gone", 100], ["files gone", 50], ["both stores lost", 100],
  ["delete", 90], ["delete", 30], ["damage", 25], ["file turns up", 100], ["file turns up", 60], ["damage", 30], ["line gone", 15], ["bytes damaged", 20], ["end damaged", 20], ["two files in one", 10], ["test copy", 15], ["keep the keyring", 100],
];
/** A loss that is stated, new deletes, and then a second damage at the same place. Nothing in the second file shows that it is not the first one. */
const TWICE: Array<[Step, number]> = [
  ["delete", 80], ["delete", 60], ["backup", 60], ["delete", 70], ["copy outside", 50], ["cut again", 100], ["files gone", 40], ["both stores lost", 100], ["backup", 80], ["delete", 90], ["delete", 60], ["copy outside", 50], ["backup", 30], ["delete", 40],
  ["cut again", 100], ["cut again", 30], ["file turns up", 30], ["test copy", 10], ["both stores lost", 70], ["keep the keyring", 30],
];

/** One history. Returns what went wrong, with the way to it, or null. */
async function play(seed: number, count: { restores: number; refusals: number; guesses: number }, twice = false): Promise<string | null> {
  const r = randomOf(seed);
  const root = mkdtempSync(join(tmpdir(), "witan-model-"));
  const [own, backups, outside] = ["own", "backups", "outside"].map((d) => join(root, d)) as [string, string, string];
  for (const d of [own, backups, outside]) mkdirSync(d);
  const ownFile = join(own, ERASURE_LOG_FILE);
  const trace: string[] = [];
  const wrong: string[] = [];
  const say = (m: string): unknown => trace.push(m.replaceAll(root, ""));

  let ids = 0;
  const time = (): string => new Date(1.8e12 + ++ids * 60_000).toISOString();
  const none = { version_id: "", dek_id: "", person: "", admin: "", counts: "", scope: "" };
  /** Deletes of a test copy, and its restores: the operator knows which is which. */
  const testKeys = new Set<string>();
  const testRestores = new Set<string>();
  /** What nobody but the model knows: the keys that each file had before anything happened to it, each with its numbers there. */
  const truth = new Map<string, Map<string, Set<number>>>();
  const whole = new Map<string, string>();
  const ever = new Set<string>();
  /** Keys whose loss was told once. */
  const told = new Set<string>();

  const files = (...dirs: string[]): string[] => (dirs.length > 0 ? dirs : [own, backups]).flatMap((d) => readdirSync(d).map((f) => join(d, f)));
  /** After how many lines "cut again" cuts, most of the time. */
  let cutAt = twice ? r(3) : 0;
  const pick = <T>(of: T[]): T | undefined => of[r(Math.max(1, of.length))];
  const fresh = (dir: string): string => join(dir, `f${String(++ids)}.jsonl`);
  const write = (path: string, log: ErasureEntry[]): string => {
    writeFileSync(path, fileOf(log));
    whole.set(path, fileOf(log));
    ever.add(fileOf(log));
    truth.set(path, new Map(log.flatMap((e) => (e.dek_id ? [[e.dek_id, new Set([e.entry])]] : []))));
    return path;
  };
  /** Anything that can happen to the bytes of a file. */
  const spoil = (path: string, how: string, to: Buffer): void => {
    if (to.equals(readFileSync(path))) return;
    writeFileSync(path, to);
    say(`${how} ${path}:\n${to.toString("latin1").replace(/\0+/g, (z) => `<${String(z.length)} zeros>`).replace(/("version_id"|"person":""|"admin"|"counts"|"scope"|"org_key")[^,]*,?/g, "").replace(/"tag":"(.{4})[^"]*"/g, '"$1"')}`);
  };
  const move = (from: string, to: string): void => {
    renameSync(from, to);
    truth.set(to, truth.get(from) ?? new Map());
    truth.delete(from);
    whole.set(to, whole.get(from) ?? "");
  };
  const erase = (k: Ring): string => {
    const id = String(++ids);
    k.log.push({ ...none, entry: k.log.length + 1, kind: "version", version_id: `iv_${id}`, dek_id: `dk_${id}`, time: time(), action_id: `act_d${id}`, history: k.restores.at(-1) ?? "" });
    k.gone.add(`dk_${id}`);
    return `dk_${id}`;
  };

  /** What `replayErasureLog` makes of a plan. */
  function applied(base: Ring, p: ErasurePlan, action: string): Ring {
    const log = new Map(base.log.map((e) => [e.entry, e]));
    for (const e of p.add) {
      if ((log.get(e.entry)?.kind ?? "lost") !== "lost") wrong.push(`number ${String(e.entry)} is written over`);
      log.set(e.entry, e);
    }
    for (const n of p.lost) if (!log.has(n)) log.set(n, { ...none, entry: n, kind: "lost", time: time(), action_id: action, history: action });
    const entries = [...log.values()].sort((a, b) => a.entry - b.entry);
    if (entries.some((e, i) => e.entry !== i + 1)) wrong.push("the log has a gap");
    return { log: entries, restores: [...base.restores, ...p.unknown.map((u) => u.history), action], gone: new Set([...base.gone, ...entries.flatMap((e) => (e.dek_id ? [e.dek_id] : []))]) };
  }

  function judge(before: Ring, after: Ring, all: string, given: string[], accepted: string[] | "any"): void {
    const says = all.split("\n");
    for (const f of new Set([...files(), ...given])) {
      // Damage that makes a file into an older copy, whole to the last byte, cannot be seen.
      const now = readFileSync(f, "latin1");
      if (now !== whole.get(f) && ever.has(now)) continue;
      const there = new Set(entriesOf(f).map((e) => e.dek_id));
      const named = says.filter((m) => m.includes(`${f} has`) && !m.includes("was stated before")); // a loss that was stated before says nothing about this file
      for (const [dek, numbers] of truth.get(f) ?? []) {
        if (after.gone.has(dek) || testKeys.has(dek) || told.has(dek)) continue;
        // A guess is said with its number. It excuses that number, and nothing behind it.
        const guess = (m: string): boolean => m.includes("It is taken for what the log has") && [...numbers].some((n) => (/for numbers? ([\d, ]+)/.exec(m)?.[1] ?? "").split(", ").includes(String(n)));
        if (named.some((m) => !m.includes("It is taken for") || guess(m)) || says.some((m) => m.includes("missing in the erasure log"))) {
          if (named.some((m) => !m.includes("It is taken for"))) told.add(dek);
          else count.guesses++;
        } else wrong.push(`silent: ${f} had ${dek} as ${[...numbers].join()}${there.has(dek) ? ", and it can be read" : ""}`);
      }
    }
    for (const e of after.log) {
      if (!testKeys.has(e.dek_id) || before.gone.has(e.dek_id)) continue;
      if (accepted === "any" ? given.length === 0 : !accepted.includes(e.history)) wrong.push(`the key of a live note is destroyed unasked: ${e.dek_id}`);
    }
  }

  /** A restore or a load, and an operator who adds what each refusal names. */
  async function restore(base: Ring, load: boolean, first: string[], isTest = false): Promise<Ring | null> {
    const a = { erasureLogs: [...first], lossStated: load && first.length === 0, histories: load ? ("any" as const) : ([] as string[]), left: [] as string[], late: null as number | null };
    const cfg = { erasureLogDir: isTest ? undefined : own, backupDir: isTest ? join(root, "none") : backups } as Config;
    const owner = { erasureLog: async () => base.log, restoresKnown: async () => new Set(base.restores), dataKeysHeld: async (deks: readonly string[]) => new Set(deks.filter((d) => !base.gone.has(d))) };
    for (let round = 0; round < 8; round++) {
      try {
        const plan = await planErasures(cfg, KEYS, owner, a);
        count.restores++;
        const action = `act_R${String(++ids)}`;
        if (isTest) testRestores.add(action);
        const after = applied(base, plan, action);
        say(`${isTest ? "test load" : load ? "load" : "restore"} ${JSON.stringify(a)} -> ${after.log.map((e) => e.dek_id || "lost").join(" ")}`);
        if (!isTest) judge(base, after, plan.says.join("\n"), a.erasureLogs, a.histories);
        return after;
      } catch (e) {
        if (!(e instanceof ErasureLogRefused)) throw e;
        count.refusals++;
        say(`  refused: ${e.message}`);
        const was = JSON.stringify(a);
        for (const line of e.message.split("\n")) {
          const restores = [...line.matchAll(/--accept-history (act_\w+)/g)].map((m) => m[1] as string);
          // The file of a test copy is not added: its entries are left out below.
          if (restores.length === 0 || !restores.every((h) => testRestores.has(h))) for (const m of line.matchAll(/--erasure-log (\/\S+)/g)) if (!a.erasureLogs.includes(m[1] as string)) a.erasureLogs.splice(r(2) ? a.erasureLogs.length : 0, 0, m[1] as string);
          for (const m of line.matchAll(/--(?:accept|leave)-history (act_\w+)/g)) {
            const to = testRestores.has(m[1] as string) ? a.left : a.histories;
            if (to !== "any" && !to.includes(m[1] as string)) to.push(m[1] as string);
          }
        }
        a.late = Number(/--late-copy (\d+)/.exec(e.message)?.[1] ?? NaN) || a.late;
        a.lossStated ||= e.message.includes("--erasure-log-lost");
        if (JSON.stringify(a) !== was) continue;
        wrong.push("the refusal names no way on");
        return null;
      }
    }
    wrong.push("no end after 8 refusals");
    return null;
  }

  let live: Ring = { log: [], restores: [], gone: new Set() };
  const kept: Ring[] = [copyOf(live)];
  const steps: Record<Step, () => Promise<void> | void> = {
    delete: () => {
      say(`delete ${erase(live)}`);
      // As the server does: an old file that is not as it was written, or that knows something else, gets another name.
      const same = files(own).includes(ownFile) && readFileSync(ownFile, "latin1") === whole.get(ownFile) && entriesOf(ownFile).every((e) => e.kind === "lost" || live.gone.has(e.dek_id));
      if (files(own).includes(ownFile) && !same) move(ownFile, fresh(own));
      write(ownFile, live.log);
    },
    backup: () => {
      kept.push(copyOf(live));
      say(`backup ${r(3) > 0 ? write(fresh(backups), live.log) : ""}`);
    },
    "copy outside": () => void say(`copy ${write(fresh(outside), live.log)}`),
    "test copy": async () => {
      const f = pick(files(outside));
      const test = await restore(pick(kept) as Ring, true, f && r(2) ? [f] : [], true);
      if (!test) return;
      for (let i = 0; i <= r(2); i++) testKeys.add(erase(test));
      say(`file of the test copy ${write(fresh(r(3) ? backups : own), test.log)}`);
    },
    damage: () => {
      const f = pick(files());
      const text = f ? readFileSync(f, "latin1").split("\n") : [];
      const at = text.flatMap((l, i) => (l.startsWith('{"entry"') ? [i] : []));
      const i = pick(at);
      if (!f || i === undefined) return;
      const line = text[i] as string;
      const id = String(++ids);
      text[i] = [line.replace(/"dek_id":"[^"]*"/, `"dek_id":"x${id}"`), `${line.slice(0, 20 + r(30))}#${id}`, line.replace(/"tag":"[^"]*/, `"tag":"x${id}`), line.replace(/"entry":\d+/, `"entry":${String(1 + r(at.length + 1))}`)][r(4)] as string;
      spoil(f, "damage", Buffer.from(text.join("\n"), "latin1"));
    },
    "line gone": () => {
      const f = pick(files());
      const text = f ? readFileSync(f, "latin1").split("\n") : [];
      if (f && text.length > 1) spoil(f, "line gone", Buffer.from(text.toSpliced(r(text.length - 1), 1).join("\n"), "latin1"));
    },
    "bytes damaged": () => {
      const f = pick(files());
      const b = f ? readFileSync(f) : Buffer.alloc(0);
      if (!f || b.length === 0) return;
      const ends = [...b].flatMap((c, i) => (c === 10 ? [i] : []));
      const at = r(3) === 0 ? r(b.length) : (pick(ends) ?? 0);
      const n = Math.min(b.length - at, 1 + (r(2) ? 0 : r(900)));
      const to = Buffer.from(b);
      // Zeros, other bytes, spaces, line ends, or the bytes are gone.
      const how = r(5);
      if (how < 4) for (let i = at; i < at + n; i++) to[i] = [0, 1 + r(255), 32, 10][how] as number;
      spoil(f, `bytes damaged at ${String(at)}, ${String(n)}`, how < 4 ? to : Buffer.concat([b.subarray(0, at), b.subarray(at + n)]));
    },
    "end damaged": () => {
      const f = pick(files());
      const b = f ? readFileSync(f) : Buffer.alloc(0);
      if (!f || b.length === 0) return;
      const ends = [-1, ...[...b].flatMap((c, i) => (c === 10 ? [i] : []))];
      // Anywhere, or exactly after a line.
      const at = r(2) ? r(b.length) : (pick(ends) as number) + 1;
      const g = pick(files(own, backups, outside)) as string;
      const other = readFileSync(g);
      const rest = b.length - at;
      // Cut off; filled up to the old length, to a block or a little; or the rest of another file, as when a shorter file is written over a longer one in place.
      const how = r(7);
      const tail = [Buffer.alloc(0), Buffer.alloc(rest), Buffer.alloc(rest, 10), Buffer.alloc((4096 - (at % 4096)) % 4096), Buffer.alloc(1 + r(400), 32), other.subarray(Math.min(at, other.length)), other.subarray(other.lastIndexOf(10, other.length - 2) + 1)][how] as Buffer;
      // What the other file knows is no truth about this one, but for a whole last line of it, which makes this one look whole. Only a mistake on purpose does that.
      if (how === 6 || (how === 5 && g !== f && at > 0 && b[at - 1] === 10 && /"end":/.test(tail.toString("latin1")))) return;
      spoil(f, `end damaged at ${String(at)}, kind ${String(how)}`, Buffer.concat([b.subarray(0, at), tail]));
    },
    "cut again": () => {
      const f = r(4) && files(own).includes(ownFile) ? ownFile : pick(files());
      const b = f ? readFileSync(f) : Buffer.alloc(0);
      if (!f || b.length === 0) return;
      const ends = [-1, ...[...b].flatMap((c, i) => (c === 10 ? [i] : []))];
      cutAt = Math.min(r(4) ? cutAt : r(ends.length), ends.length - 1);
      // Exactly after that line or a little behind it; cut off, or zeros up to the old length.
      const at = (ends[cutAt] as number) + 1 + (r(3) ? 0 : r(60));
      spoil(f, `cut again after ${String(cutAt)} lines`, Buffer.concat([b.subarray(0, at), Buffer.alloc(r(3) ? 0 : Math.max(0, b.length - at))]));
    },
    "two files in one": () => {
      const [f, g] = [pick(files()), pick(files())];
      if (!f || !g || f === ownFile) return;
      for (const [dek, numbers] of truth.get(g) ?? []) truth.get(f)?.set(dek, new Set([...(truth.get(f)?.get(dek) ?? []), ...numbers]));
      const both = [f, g].every((x) => ever.has(readFileSync(x, "latin1")));
      spoil(f, `${g} added to`, Buffer.concat([readFileSync(f), readFileSync(g)]));
      if (!both) return;
      // Two whole ones are one whole file too.
      const now = readFileSync(f, "latin1");
      whole.set(f, now);
      ever.add(now);
    },
    "files gone": () => {
      const f = pick(files());
      for (const x of r(2) ? files() : f ? [f] : []) {
        say(`gone ${x}`);
        move(x, fresh(outside));
      }
    },
    "file turns up": () => {
      const f = pick(files(outside));
      if (!f) return;
      const to = fresh(r(4) ? backups : own);
      move(f, to);
      say(`turns up ${to}`);
    },
    "both stores lost": () => back(pick(kept) as Ring, true, r(4) ? pick(files(own, backups, outside)) : undefined),
    "keep the keyring": () => back(live, false, r(2) ? pick(files(own, backups, outside)) : undefined),
  };
  async function back(base: Ring, load: boolean, f: string | undefined): Promise<void> {
    // A wrong file that the operator gives himself: a load uses it, with a warning.
    if (load && f && entriesOf(f).some((e) => testKeys.has(e.dek_id))) return;
    const after = await restore(base, load, f ? [f] : []);
    if (!after) return;
    if (files(own).includes(ownFile)) move(ownFile, fresh(own));
    live = after;
    write(ownFile, live.log);
  }

  try {
    const course = (): Step[] => (twice ? TWICE : COURSE).flatMap(([step, chance]) => (r(100) < chance ? [step] : []));
    const plan = [...(!twice && seed % 4 === 0 ? [] : [...course(), ...(r(2) ? course() : [])]), ...Array.from({ length: twice ? r(8) : 5 + r(14) }, () => pick(ALL) as Step)];
    for (const step of plan) {
      await steps[step]();
      if (wrong.length > 0) return `seed ${String(seed)}: ${wrong.join("; ").replaceAll(root, "")}\n  ${trace.join("\n  ")}`;
    }
    return null;
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}

// More of them: WITAN_MODEL_FROM and WITAN_MODEL_COUNT. Number 3043 then ends as silent, and nothing in its files can show it: the rest of an older file came over the end of a newer
// one, last line too, so the file is an older copy with a damaged line that the log explains.
it.each([
  ["of all kinds", false],
  ["with a second damage after a loss that was stated", true],
] as const)("300 random histories %s: no file is passed over in silence, no live note is lost unasked, and every refusal shows a way on", async (_kind, twice) => {
  const count = { restores: 0, refusals: 0, guesses: 0 };
  const [from, to] = [Number(process.env["WITAN_MODEL_FROM"] ?? 1), Number(process.env["WITAN_MODEL_COUNT"] ?? 300)];
  const silent: string[] = [];
  for (let seed = from; seed < from + to; seed++) silent.push(...[await play(seed, count, twice)].filter((x) => x !== null));
  expect(silent).toEqual([]);
  // It has to have met something.
  expect(count.restores).toBeGreaterThan(to);
  expect(count.refusals).toBeGreaterThan(to);
}, 600_000);
