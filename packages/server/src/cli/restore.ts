// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { existsSync, lstatSync, readdirSync, readFileSync, realpathSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import pg from "pg";
import { newActionId } from "../audit/action-id.js";
import { createActors, LocalOperatorUnavailable, OI34 } from "../audit/actor.js";
import { countServingSessions, RestoreRefused, restoreAuditStep, type RestoreAuditHooks } from "../audit/restore.js";
import { takeRestoreLock, type RestoreLock } from "../audit/serving-lock.js";
import { noNoticeChannel, type RestoreNotifier } from "../audit/restore-notice.js";
import type { VerifyResult } from "../audit/schema-types.js";
import { isRfc3339 } from "../audit/vocabulary.js";
import { systemClock, type Clock } from "../clock.js";
import { loadConfig, type Config } from "../config.js";
import { ownerAuditKeys, StartupRefusal, unlockKeys, type OwnerAuditKeys } from "../crypto/key-service.js";
import { runKeyringMigrations } from "../db/migrate.js";
import { ownerUrls, refuseOrdinaryOwner } from "../db/owner-role.js";
import { createPool } from "../db/pool.js";
import { plaintextHeld, restoreDirectory } from "../directory/restore.js";
import { makeIntegrityReporter } from "../items/integrity.js";
import { startPause } from "../items/read-log.js";
import { readLogStoreExists, recreateReadLogStore } from "../items/read-log-store.js";
import { readIfThere } from "../keyring/erasure-copy.js";
import { absentIn, copyEnds, doubtsIn, ERASURE_LOG_FILE, ErasureLogRefused, NO_END, planFiles, readLog, saysNothing, shortList, unknownIn, unnamedIn, upTo, type CopyLine, type Doubts, type ErasureEntry, type UnknownHistory } from "../keyring/erasure-log.js";
import { createKeyringOwner, type KeyringOwner } from "../keyring/store.js";
import { markerPresent } from "../upgrade/gate.js";
import { exitAfterFlush } from "../util/exit.js";
import { EXIT } from "./audit.js";

const USAGE = "usage: witan restore (--continue | --backup-time <RFC 3339> (--keep-keyring | --erasure-log <file>... | --erasure-log-lost) [--late-copy <number>] [--accept-history <action ID>]... [--leave-history <action ID>]...)";

export class RestoreCliUsage extends Error {}

/** What the operator said about the deletes made since the backup (REQ-CRYPT-062, REQ-CRYPT-132). */
export interface ErasureArgs {
  /** Every copy of the erasure log that knows something. */
  erasureLogs: readonly string[];
  /** There is no copy, or a part of it is gone. */
  lossStated: boolean;
  /** The restores that this keyring never went through and whose entries are used all the same (REQ-CRYPT-132 item 7). "any": the keyring comes from the backup too. */
  histories: readonly string[] | "any";
  /** The restores of a test copy, as the operator states: entries written after them are not used, and the record says that the copy is lost. */
  left: readonly string[];
  /** The number of deletes that would go to the end of the log, as the operator repeats it. */
  late: number | null;
}

export const NEEDS_ERASURE_LOG =
  "a keyring from a backup does not know the notes that were deleted since. Give the newest copy of the erasure log: --erasure-log <file> (witan-erasure-log.jsonl). If there is no copy, say so with --erasure-log-lost: those notes can then be read again";

/** Both commands refuse this before they change anything: the audit log would record a loss that never was. */
export const NOTHING_LOST = "--keep-keyring keeps the keyring that knows every delete, so there is no loss to state. Leave --erasure-log-lost out, or give the damaged file with --erasure-log as well";

/** Strict: a time, and what is known of the deletes since the backup. There is no flag that skips a step. */
export function parseRestoreArgs(argv: readonly string[]): { backupTime: string; keepKeyring: boolean } & ErasureArgs | "continue" {
  const usage = (m: string): never => {
    throw new RestoreCliUsage(`${m}\n${USAGE}`);
  };
  if (argv.length === 1 && argv[0] === "--continue") return "continue";
  const given = new Map<string, string>();
  const many: Record<string, string[]> = { "--accept-history": [], "--leave-history": [], "--erasure-log": [] };
  for (let i = 0; i < argv.length; i++) {
    const flag = argv[i] as string;
    const list = many[flag];
    if (list) {
      const v = argv[++i];
      if (!v) return usage(`${flag} needs ${flag === "--erasure-log" ? "a file" : "the action ID of a restore"}`);
      list.push(v);
      continue;
    }
    const takesValue = flag === "--backup-time" || flag === "--late-copy";
    if (!takesValue && flag !== "--erasure-log-lost" && flag !== "--keep-keyring") return usage(flag.startsWith("-") ? `unknown option: ${flag}` : `unexpected argument: ${flag}`);
    if (given.has(flag)) return usage(`unexpected argument: ${flag}`);
    const value = takesValue ? argv[++i] : "";
    if (value === undefined || (takesValue && value === "")) return usage(`${flag} needs ${flag === "--backup-time" ? "a time" : "a number"}`);
    given.set(flag, value);
  }
  const backupTime = given.get("--backup-time");
  if (backupTime === undefined) return usage("--backup-time is required");
  if (!isRfc3339(backupTime)) return usage("--backup-time is not an RFC 3339 time");
  const late = given.get("--late-copy");
  if (late !== undefined && !/^\d{1,9}$/.test(late)) return usage("--late-copy needs a number");
  const erasureLogs = many["--erasure-log"] as string[];
  if (given.has("--keep-keyring") && given.has("--erasure-log-lost") && erasureLogs.length === 0) return usage(NOTHING_LOST);
  const args = { backupTime, erasureLogs, lossStated: given.has("--erasure-log-lost"), keepKeyring: given.has("--keep-keyring"), histories: many["--accept-history"] as string[], left: many["--leave-history"] as string[], late: late === undefined ? null : Number(late) };
  if (erasureLogs.length === 0 && !args.lossStated && !args.keepKeyring) return usage(`${NEEDS_ERASURE_LOG}. If the keyring is the one that was in use, and not one from a backup, add --keep-keyring`);
  return args;
}

/** Test pause points between the steps (the release entry point passes none), and the one seam for the serving-session count. */
export interface RestoreHooks extends RestoreAuditHooks {
  /** Nothing is changed yet. */
  beforeReplay?: () => void | Promise<void>;
  /** After the pause's resume time and the item store marker are stored, before the read log store's marker is replaced. */
  afterPause?: () => void | Promise<void>;
  /** After the read log store was emptied, before the audit steps. */
  afterReadLog?: () => void | Promise<void>;
  /** The number of connected serving-role sessions; the default reads it from the activity views. */
  servingSessions?: () => Promise<number>;
  /** The exclusive serving lock of the item store (BP-27 call 26); the default takes the real advisory lock. A test passes `null` for a running server. */
  restoreLock?: (ownerUrl: string) => Promise<RestoreLock | null>;
}

export interface RestoreCliDeps {
  cfg: Config;
  clock: Clock;
  out: (m: string) => void;
  err: (m: string) => void;
  notifier?: RestoreNotifier;
  hooks?: RestoreHooks;
  /** Injected for tests: the operating system user lookup. */
  userInfo?: () => { username: string };
}

const NOT_BUILT = [
  "removing the rows of deleted notes that the backup brought back (nobody can read them: their keys are gone)",
  "hiding again the shared notes that were built on a deleted note (they can be read and found again: a steward has to delete them)",
  "REQ-CRYPT-115 for the brain token signing keys",
  "projection rebuild (only from items whose data key is present)",
  "reading the window in force before the overwrite (REQ-SEC-071 item 5)",
];

const chainLine = (r: VerifyResult): string =>
  r.result === "intact"
    ? `chain: intact, ${r.records_checked} records checked, head at seq ${r.head.seq}`
    : r.result === "broken"
      ? `chain: broken at seq ${r.first_failure.seq} (${r.first_failure.reason}), ${r.records_checked} records checked; the integrity alert is raised and the restore goes on`
      : `chain: verification could not run (${r.error})`;

const codeOf = (e: unknown): string => String((e as { code?: string }).code);

/** A command as the operator can paste it: a path that a shell would read in another way is quoted. */
export const commandLine = (...words: readonly string[]): string => words.map((x) => (/^[\w@%+=:,./-]+$/.test(x) ? x : `'${x.replaceAll("'", "'\\''")}'`)).join(" ");

interface JudgedFile {
  path: string;
  lines: CopyLine[];
  /** The numbers that it has no line for, also when lines were left out since. */
  absent: number[];
}

interface SeenFile extends JudgedFile {
  /** The one that the server writes. */
  own: boolean;
}

type Folders = Pick<Config, "erasureLogDir" | "backupDir">;

const isErasureLog = (name: string): boolean => name.includes(".jsonl");

/** Every erasure log in the two folders that Witan writes to, whatever its name is. A file that cannot be read stops the command: it can be the only one that knows a delete. */
async function filesSeen(cfg: Folders, read: (text: string) => CopyLine[]): Promise<{ files: SeenFile[]; missing: string[] }> {
  const seen: SeenFile[] = [];
  const missing: string[] = [];
  for (const dir of [cfg.erasureLogDir, cfg.backupDir]) {
    if (dir === undefined) continue;
    let names: string[];
    try {
      names = readdirSync(dir).filter(isErasureLog).sort();
    } catch (e) {
      if (codeOf(e) === "ENOENT") {
        missing.push(dir);
        continue;
      }
      throw new ErasureLogRefused(`the folder ${dir} cannot be read (${codeOf(e)}), so nobody can tell which deletes the files in it know. Make it readable for this command`);
    }
    for (const name of names) {
      const path = join(dir, name);
      const unreadable = (code: string): ErasureLogRefused => new ErasureLogRefused(`the erasure log ${path} cannot be read (${code}), so nobody can tell which deletes it knows. Make it readable for this command`);
      const text = await readIfThere(path).catch((e: unknown) => {
        if (codeOf(e) === "EINVAL") return null; // a folder or a pipe
        throw unreadable(codeOf(e));
      });
      if (text === null) {
        // A file can have another name by now. A link that leads nowhere can be one to the only file that knows a delete.
        if (lstatSync(path, { throwIfNoEntry: false })?.isSymbolicLink() && !existsSync(path)) throw unreadable("a link that leads nowhere");
        continue;
      }
      const lines = read(text);
      seen.push({ path, own: dir === cfg.erasureLogDir && name === ERASURE_LOG_FILE, lines, absent: absentIn(lines) });
    }
  }
  return { files: seen.sort((a, b) => Number(b.own) - Number(a.own)), missing };
}

/** No refusal: a stack without compose can have no such folder. */
const notRead = (dir: string): string => `the folder ${dir} is not there, so no erasure log in it was read. With Docker Compose, run this command in the service backup`;

/** What the replay does, settled before the first change. */
export interface ErasurePlan {
  add: ErasureEntry[];
  lost: number[];
  unknown: UnknownHistory[];
  late: number | null;
  copyLost: boolean;
  says: string[];
  leftIn: string[];
}

/** What `planErasures` needs of a keyring. */
type PlanKeyring = Pick<KeyringOwner, "erasureLog" | "dataKeysHeld" | "restoresKnown">;

/** A reader for the text of an erasure log that keeps only the entries with a right tag. */
export const taggedReader =
  (keys: OwnerAuditKeys) =>
  (text: string): CopyLine[] =>
    readLog(text, keys.orgId, (v) => (v === keys.orgKeyVersion ? keys.erasureLogKey : null));

const entriesIn = (lines: readonly CopyLine[]): ErasureEntry[] => lines.flatMap((l) => (l.entry ? [l.entry] : []));
/** The same without the losses that it states. */
const realIn = (lines: readonly CopyLine[]): ErasureEntry[] => entriesIn(lines).filter((e) => e.kind !== "lost");
const canBeRead = "Notes deleted under them can be read";

const noEnd = (f: JudgedFile): string => `has no end that can be read after number ${String(upTo(entriesIn(f.lines)).number)}`;

/** What is wrong with a file and explained by nothing, or null. */
function faults(f: JudgedFile, d: Doubts, orgKeyVersion: number): string | null {
  const newer = f.lines.some((l) => !l.entry && l.orgKeyVersion > orgKeyVersion) ? ". They can also be from after an org key rotation: then use a newer keyring backup" : "";
  if (d.damaged.length > 0 && !f.lines.some((l) => l.entry)) return `has no line that this brain can read: it is damaged, or of another brain${newer}`;
  const numbers = d.damaged.filter((n) => n !== NO_END);
  const what = [numbers.length > 0 ? `has damaged lines (${shortList(numbers)})` : "", numbers.length < d.damaged.length ? `${noEnd(f)}, so nobody can tell which deletes came after that` : "", d.absent.length > 0 ? `has no line for ${shortList(d.absent)}` : ""].filter(Boolean);
  return what.length > 0 ? `${what.join(", and ")}${newer}` : null;
}

const notShown = (path: string, what: string): string => `${path} ${what}. Nothing shows what was deleted there. Those notes can be read, unless you stated this loss before`;

/**
 * Settles every erasure log before the first change: those that were given and those in the folders of Witan. The plan, or an `ErasureLogRefused` that names everything that
 * is still open at once: a file with deletes that nobody gave, entries of a history that the keyring does not know, a damaged line that nothing explains, and deletes that
 * have to go to the end of the log.
 */
export async function planErasures(cfg: Config, keys: OwnerAuditKeys, owner: PlanKeyring, a: ErasureArgs): Promise<ErasurePlan> {
  const table = await owner.erasureLog();
  const known = await owner.restoresKnown();
  const mine = a.left.find((h) => known.has(h));
  if (mine !== undefined) throw new ErasureLogRefused(`--leave-history ${mine}: this keyring went through that restore itself, so its deletes are not those of a test copy`);
  const tagged = taggedReader(keys);
  const leftOut = new Map<string, ErasureEntry>();
  const met = new Set<string>();
  const kept = (lines: readonly CopyLine[]): CopyLine[] =>
    lines.filter((l) => {
      if (l.entry) met.add(l.entry.history);
      if (!l.entry || !a.left.includes(l.entry.history)) return true;
      if (l.entry.kind !== "lost") leftOut.set(l.entry.dek_id || l.entry.action_id, l.entry);
      return false;
    });
  const { files: all, missing } = await filesSeen(cfg, tagged);
  const ownPath = all.find((f) => f.own)?.path;
  const given = a.erasureLogs.map((path) => {
    try {
      const real = realpathSync(path);
      const lines = tagged(readFileSync(path, "utf8"));
      return { path, real, own: ownPath !== undefined && real === realpathSync(ownPath), lines: kept(lines), absent: absentIn(lines) };
    } catch (e) {
      const where = codeOf(e) === "ENOENT" ? ": the path is the one inside the container, for example /backups/witan-erasure-log.jsonl" : "";
      throw new ErasureLogRefused(`the file ${path}, given with --erasure-log, cannot be read (${codeOf(e)})${where}`);
    }
  });
  const seen = all.filter((f) => !given.some((g) => g.real === realpathSync(f.path))).map((f) => ({ ...f, lines: kept(f.lines) }));
  const open: string[] = [];
  const says: string[] = missing.map(notRead);
  /** Nothing to decide, but shown before any change too. */
  const noted: string[] = [];
  for (const h of a.left) if (!met.has(h)) open.push(`--leave-history ${h}: no file has entries from after that restore. Correct the action ID, or leave this option out`);

  // 1. Files that know more. Those that the operator can only add count as given from here on, so that the same refusal says what else they need.
  const { log: first } = planFiles({ files: given, table, known: new Set() });
  const undecided = (es: readonly ErasureEntry[]): UnknownHistory[] => unknownIn(es, known).filter((u) => a.histories === "any" || !a.histories.includes(u.history));
  const more = moreIn(seen, [...first, ...given.flatMap((f) => entriesIn(f.lines))]);
  for (const f of more) open.push(knowsMore(f.path, f.entries, undecided(f.entries)));
  const sure = more.filter((f) => undecided(f.entries).length === 0);
  const used = [...given, ...sure];
  const plan = planFiles({ files: used, table, known });

  // 2. Entries of a history that the keyring does not know. A copy that is given to a load is used: the keyring comes from the backup too.
  if (a.histories !== "any") for (const u of undecided([...plan.add, ...plan.late])) open.push(twoWays(`${foreign(u)} that this keyring never went through: action ID ${u.history}, the first of ${u.first}`, [u], ""));

  // 3. Damaged lines that nothing explains. Another file explains them as well, because its own deletes are in the log by then. But a loss that only such a file states is not on record here.
  const by = [plan.log, table, ...used.map((f) => entriesIn(f.lines)), ...seen.map((f) => realIn(f.lines))];
  const doubts = (f: JudgedFile): Doubts => {
    const d = doubtsIn(f.lines, f.absent, by, known);
    const taken = (what: string, numbers: readonly number[]): void => {
      const es = d.taken.filter((e) => numbers.includes(e.entry));
      if (es.length > 0) says.push(`${f.path} ${what} ${shortList(es.map((e) => e.entry))}. Nobody can read what was there. It is taken for what the log has: ${es.slice(0, 10).map((e) => `${String(e.entry)} ${e.kind === "lost" ? "lost, as stated" : "deleted"} ${e.time}`).join(", ")}`);
    };
    taken("has damaged lines for", f.lines.filter((l) => !l.entry).map((l) => l.number));
    taken("has no line for", f.absent);
    return d;
  };
  const log = [...table, ...plan.add.filter((e) => e.kind !== "lost")];
  let copyLost = leftOut.size > 0 || a.lossStated;
  let lossAsked = false;
  const loss = (m: string, d?: Doubts, add = ""): void => {
    if (a.lossStated) says.push(`${m}. ${canBeRead}. The audit log records the copy as lost`);
    else {
      lossAsked = true;
      open.push(`${m}. ${canBeRead}. Look for a better copy and add it with --erasure-log${d?.damaged.includes(NO_END) ? ". Another copy gives back the deletes that it has, but it cannot show whether this file had more" : ""}. If there is none, add ${add}--erasure-log-lost: the other lines are still used, and the audit log records the loss`);
    }
  };
  const real = by.map((b) => b.filter((e) => e.kind !== "lost"));
  const stated = new Set(log.map((e) => `${String(e.entry)} ${e.action_id}`));
  for (const f of used) {
    const d = doubts(f);
    const what = faults(f, d, keys.orgKeyVersion);
    if (what !== null) loss(`${f.path} ${what}`, d);
  }
  // Also a file that nobody gave: it can be the only one that still says that something was lost.
  const found = seen.filter((f) => !sure.some((u) => u.path === f.path));
  for (const f of [...used, ...found]) {
    // A loss that this keyring does not have yet: the record has to say it. A real entry under that number stands for it only as it would for a damaged line, because it can be
    // another delete, from after a later restore.
    const lost = entriesIn(f.lines).filter((e) => e.kind === "lost" && !stated.has(`${String(e.entry)} ${e.action_id}`));
    const unfound = new Set(doubtsIn(f.lines.filter((l) => l.entry?.kind !== "lost"), lost.map((e) => e.entry), real, known, entriesIn(f.lines).map((e) => e.history)).absent);
    const states = lost.filter((e) => unfound.has(e.entry));
    if (states.length > 0) {
      copyLost = true;
      noted.push(`${f.path} says that ${shortList(states.map((e) => e.entry))} of it was lost in an earlier restore. ${canBeRead}. The audit log records the copy as lost`);
    }
  }
  for (const f of found) {
    const d = doubts(f);
    const what = faults(f, d, keys.orgKeyVersion);
    if (what === null) continue;
    // The loss can be stated only for a file: a keyring that is kept knows every delete by itself.
    if (f.own) loss(`${f.path} ${what}`, d, used.length > 0 || a.lossStated ? "" : `${commandLine("--erasure-log", f.path)} `);
    else says.push(`ATTENTION: ${notShown(f.path, what)}`);
  }
  if (plan.lost.length > 0 && !a.lossStated && !lossAsked) loss(`missing in the erasure log: ${shortList(plan.lost)}`);

  // 4. Deletes whose number holds another delete in the log.
  const held = await owner.dataKeysHeld([...plan.late, ...leftOut.values()].map((e) => e.dek_id));
  const versions = (es: readonly ErasureEntry[]): string => [...new Set(es.filter((e) => held.has(e.dek_id)).map((e) => e.version_id))].join(", ");
  if (plan.late.length > 0) {
    const what = `${deletes(plan.late.length)} of these files ${plan.late.length === 1 ? "has" : "have"} a number that holds another delete in the log: a note was deleted here after the database was put back. ${versions(plan.late) ? `At the end of the log this destroys the keys of these versions for good: ${versions(plan.late)}` : "The keys of these versions are gone already"}`;
    const of = (h: string): string =>
      h === "" ? "from before the first restore of this keyring"
      : known.has(h) ? `from after its restore with action ID ${h}`
      : `from after a restore that this keyring never went through, action ID ${h}. The file of a test copy looks like this: then add --leave-history ${h} and not the number`;
    const from = [...new Set(plan.late.map((e) => e.history))].map((h) => `\n  - ${String(plan.late.filter((e) => e.history === h).length)} ${of(h)}`).join("");
    if (a.late === plan.late.length) says.push(`${what}:${from}`);
    else open.push(`${what}:${from}${used.filter((f) => f.lines.some((l) => l.entry)).map((f) => `\n  - ${f.path}: ${copyEnds(entriesIn(f.lines))}`).join("")}\n  If that is what you want, add --late-copy ${String(plan.late.length)}`);
  }
  says.push(...noted);
  if (open.length > 0) throw new ErasureLogRefused(`nothing was changed. Before this can go on:\n${[...open.map((m) => `- ${m}`), ...noted.map((m) => `Note: ${m}`)].join("\n")}\nRun the same command again with what is to be added. Leave every file where it is`);

  if (leftOut.size > 0) {
    const out = [...leftOut.values()];
    says.push(`left out, as you stated: ${deletes(out.length)} of a test copy. ${versions(out) ? `If they are from this brain after all, these versions can still be read: ${versions(out)}. ` : ""}The audit log records the copy as lost`);
  }
  const end = upTo(plan.log);
  // Not with late entries: the log then holds a delete that came after them, which would hide that the files are too old.
  if (plan.late.length === 0) says.push(end.number > 0 ? `the erasure log goes up to number ${String(end.number)}, and the latest time in it is ${end.time}. Deletes after this time are not known here` : "the erasure log has no entry. Deletes that were made are not known here");
  for (const f of given) if (f.lines.some((l) => l.entry)) says.push(`${f.path}: ${copyEnds(entriesIn(f.lines))}`);
  const leftIn = all.filter((f) => f.lines.some((l) => l.entry && a.left.includes(l.entry.history))).map((f) => f.path);
  return { add: [...plan.add, ...plan.late], lost: plan.lost, unknown: plan.unknown, late: plan.late.length > 0 ? plan.late.length : null, copyLost, says, leftIn };
}

const deletes = (n: number): string => `${String(n)} ${n === 1 ? "delete" : "deletes"}`;

/** The files with deletes that `log` does not name. */
const moreIn = <F extends { lines: CopyLine[] }>(files: readonly F[], log: readonly ErasureEntry[]): Array<F & { entries: ErasureEntry[] }> =>
  files.map((f) => ({ ...f, entries: unnamedIn(f.lines, log) })).filter((f) => f.entries.length > 0);

/** An entry of an unknown history is a question that only the operator can answer, never a delete that is simply still to be added. */
const twoWays = (start: string, unknown: readonly UnknownHistory[], use: string): string =>
  `${start}. There are two ways to get this:
  - An older backup of this brain was put back before that time. Then these are real deletes: add ${[use, ...unknown.map((u) => `--accept-history ${u.history}`)].filter(Boolean).join(" ")}
  - It is the file of a test copy. Then these deletes must not be used, because that destroys the keys of notes for good: add ${unknown.map((u) => `--leave-history ${u.history}`).join(" ")}`;

function knowsMore(path: string, more: readonly ErasureEntry[], unknown: readonly UnknownHistory[]): string {
  const last = upTo(more);
  const start = `${path} knows ${deletes(more.length)} that ${more.length === 1 ? "is" : "are"} not used yet, up to number ${String(last.number)}, the latest of ${last.time}`;
  const use = commandLine("--erasure-log", path);
  return unknown.length === 0 ? `${start}: add ${use}` : twoWays(`${start}; ${unknown.map((u) => `${String(u.entries)} of them from after a restore that this keyring never went through, action ID ${u.history}`).join("; ")}`, unknown, use);
}

/** What to tell the operator about the files in the two folders that know a delete which this keyring does not, or null. The keyring is read after the files, because a delete can come in between. */
export async function filesToUse(cfg: Folders, keys: OwnerAuditKeys, owner: Pick<KeyringOwner, "erasureLog" | "restoresKnown">): Promise<string | null> {
  const { files: seen } = await filesSeen(cfg, taggedReader(keys));
  const known = await owner.restoresKnown();
  const more = moreIn(seen, await owner.erasureLog());
  if (more.length === 0) return null;
  return `not every erasure log is used, so deleted notes may be readable. Leave the files where they are, stop the server and run witan restore with what is named here. The time of the backup is in the name of its files:\n${more.map((f) => `- ${knowsMore(f.path, f.entries, unknownIn(f.entries, known))}`).join("\n")}`;
}

/**
 * The files in the two folders with a damaged or missing line that nothing explains, judged as a restore judges them, and what to say of each. A file without one right line counts
 * only when the keyring has gone through a restore: before that it is the file of a brain that was here earlier.
 */
export async function damagedFiles(cfg: Folders, keys: OwnerAuditKeys, owner: Pick<KeyringOwner, "erasureLog" | "restoresKnown">): Promise<Array<{ path: string; says: string }>> {
  const { files } = await filesSeen(cfg, taggedReader(keys));
  const known = await owner.restoresKnown();
  const by = [await owner.erasureLog(), ...files.map((f) => realIn(f.lines))];
  return files.flatMap((f) => {
    const what = known.size === 0 && saysNothing(f.lines) ? null : faults(f, doubtsIn(f.lines, f.absent, by, known), keys.orgKeyVersion);
    return what === null ? [] : [{ path: f.path, says: `ATTENTION: ${notShown(f.path, what)}. If you have a better copy, stop the server and run witan restore with it` }];
  });
}

/** For a run that finishes another one: that one settled the files of its time, and a file that turned up since is only named here. */
export async function saysOfFiles(cfg: Folders, keys: OwnerAuditKeys, owner: Pick<KeyringOwner, "erasureLog" | "restoresKnown">): Promise<string[]> {
  const left = await filesToUse(cfg, keys, owner);
  return [...(await filesSeen(cfg, taggedReader(keys))).missing.map(notRead), ...(left === null ? [] : [`ATTENTION: ${left}`]), ...(await damagedFiles(cfg, keys, owner)).map((f) => f.says)];
}

/** The start of what the operator is told about entries of a history that the keyring does not know. */
export const foreign = (u: UnknownHistory): string => `${String(u.entries)} ${u.entries === 1 ? "entry" : "entries"} of the files you gave ${u.entries === 1 ? "is" : "are"} from after a restore`;

/**
 * `witan restore --backup-time <RFC 3339>` (REQ-CRYPT-062, REQ-AUD-063): the one documented restore procedure, run on owner credentials before the
 * server serves a request. Steps, in this order: refuse while a serving role is connected; (0) start the write pause and empty the read log store
 * (REQ-SEC-071 items 3, 5, 6; REQ-CRYPT-118 items 2, 3); then the erasure log is replayed (REQ-CRYPT-132 item 4), which destroys the data keys of the notes that
 * were deleted since the backup; then the audit steps: verify the restored chain, append `deployment.restore`, set the chain
 * floor to it. Steps that are not built are printed, and the restore is never called complete. Exit status as `witan audit`: 0 done, 1 refused,
 * 2 done but the restored chain is broken, 64 usage.
 */
export async function runRestoreCli(argv: readonly string[], deps: RestoreCliDeps, replayed?: Replayed): Promise<number> {
  let args: ReturnType<typeof parseRestoreArgs>;
  try {
    args = parseRestoreArgs(argv);
  } catch (e) {
    if (!(e instanceof RestoreCliUsage)) throw e;
    deps.err(e.message);
    return EXIT.usage;
  }
  const hooks = deps.hooks ?? {};
  const refuse = (m: string): number => {
    deps.err(`restore refused: ${m}`);
    return EXIT.failed;
  };
  try {
    await refuseOrdinaryOwner(ownerUrls(deps.cfg));
  } catch (e) {
    if (e instanceof StartupRefusal) return refuse(e.message);
    throw e;
  }

  // Two guards, both before anything changes (BP-27 call 26): the exclusive serving lock a running server's shared lock excludes, held for the whole run,
  // and the count of serving-role sessions.
  const lock = await (hooks.restoreLock ?? takeRestoreLock)(deps.cfg.databaseUrl);
  if (!lock) return refuse("a server is running, or a backup, `witan maintain` or another restore (one of them holds the serving lock); stop the server, or wait for the other to end");
  try {
    return await restoreWithLock(args, deps, hooks, refuse, replayed);
  } catch (e) {
    // The item store answered already, so it is the keyring. A load gives it its name last.
    if (codeOf(e) !== "3D000") throw e;
    return refuse("there is no keyring database. When a load stopped before the keyring was in place, start again with a new, empty volume and the same load");
  } finally {
    await lock.release();
  }
}

/**
 * What an item store holds: nothing, only the tables that a server makes when it starts on an empty one, or a brain. A store with a person or a note in it is never `started`,
 * because the operator is then told to make it empty.
 */
export async function itemStoreState(db: Pick<pg.Client | pg.Pool, "query">): Promise<"empty" | "started" | "loaded"> {
  const { rows } = await db.query<{ name: string }>("select c.relname as name from pg_class c join pg_namespace n on n.oid = c.relnamespace where n.nspname !~ '^pg_' and n.nspname <> 'information_schema'");
  if (rows.length === 0) return "empty";
  const names = new Set(rows.map((r) => r.name));
  for (const table of ["audit_records", "persons", "item_versions"]) {
    if (names.has(table) && ((await db.query(`select 1 from public.${table} limit 1`)).rowCount ?? 0) > 0) return "loaded";
  }
  return names.has("audit_records") ? "started" : "loaded";
}

export const STARTED_ON_EMPTY = "a server was started on this empty item store, so it has tables but no brain";
export const EMPTY_IT = "Make only the item store database empty, as the guide shows, and leave the keyring";

/** The replay of a load, which it did before this. */
export interface Replayed {
  actionId: ReturnType<typeof newActionId>;
  lateEntries: number | null;
  copyLost: boolean;
  leftIn: string[];
}

/** The deletes go in first, together with the mark that keeps the server off: one transaction, so no stop leaves a restore that still needs a file. */
export async function replay(owner: KeyringOwner, plan: ErasurePlan, at: Date, open: { backupTime: string; loadCommand: string | null }, out: (m: string) => void): Promise<Replayed> {
  const actionId = newActionId();
  for (const line of plan.says) out(line);
  const { keysDestroyed, lateEntries, copyLost } = await owner.replayErasureLog({ add: plan.add, lost: plan.lost, accepted: plan.unknown.map((u) => u.history), at, actionId, lateEntries: plan.late, copyLost: plan.copyLost, open });
  out(`erasure log: ${String(plan.add.length)} entries added from the files, ${String(plan.lost.length)} numbers recorded as lost, the keys of ${String(keysDestroyed)} notes destroyed again`);
  return { actionId, lateEntries, copyLost, leftIn: plan.leftIn };
}

/** A run that finishes another one: the deletes are in the keyring already. */
export const NOTHING_TO_ADD: ErasurePlan = { add: [], lost: [], unknown: [], late: null, copyLost: false, says: [], leftIn: [] };

async function restoreWithLock(given: ReturnType<typeof parseRestoreArgs>, deps: RestoreCliDeps, hooks: RestoreHooks, refuse: (m: string) => number, before?: Replayed): Promise<number> {
  if ((await (hooks.servingSessions ?? (() => countServingSessions(deps.cfg)))()) > 0) {
    return refuse("a session of a serving role (witan_app or witan_indexer) is connected; stop the server first");
  }
  // The actor of the record is resolved now, before anything changes: a host user the system cannot name refuses here, not after the pause started.
  let actor;
  try {
    actor = createActors({ oi34: OI34, ...(deps.userInfo ? { userInfo: deps.userInfo } : {}) }).localOperatorActor();
  } catch (e) {
    if (e instanceof LocalOperatorUnavailable) return refuse("the operating system user running this command cannot be named");
    throw e;
  }
  let keys;
  try {
    keys = await ownerAuditKeys(deps.cfg, deps.clock, { log: deps.err });
  } catch (e) {
    if (!(e instanceof StartupRefusal)) throw e;
    keys = null;
  }
  if (!keys) return refuse("the keyring holds no org key, or it cannot be unlocked");

  const pool = createPool(deps.cfg);
  const owner = await createKeyringOwner(deps.cfg);
  try {
    const begun = before ? null : await owner.restoreOpen();
    if (given === "continue" && !before && !begun) return refuse("there is no restore to continue");
    const store = before ? "loaded" : await itemStoreState(pool);
    if (store !== "loaded") {
      const command = `witan load --items <file> --keep-keyring${begun ? " --continue" : ""} < witan-backup.key`;
      return refuse(`${store === "empty" ? "the item store is not loaded. Load it" : `${STARTED_ON_EMPTY}. ${EMPTY_IT}, and load it again`}, which also ${begun ? "finishes" : "does"} this restore: ${begun?.loadCommand ?? command}`);
    }
    // REQ-CRYPT-062: a restored item store that holds a plaintext account name, password hash or group name while the restored keyring holds the sealed
    // directory marker is a mixed pair; it is refused before anything is written (no pause, no floor, no entry). Both from before the upgrade, with no marker,
    // is a consistent pair: the restore goes on and the next start upgrades.
    const plaintext = await plaintextHeld(pool);
    if (plaintext && (await markerPresent(owner))) {
      return refuse(
        "the restored item store still holds plaintext account names, password hashes or group names (it is from before the upgrade of the account directory), but the restored keyring says the directory was sealed. Restore a keyring backup from before the upgrade together with this item store, or an item store backup from after the upgrade together with this keyring. Do not start the earlier release on it",
      );
    }
    const tail = (await pool.query<{ epoch: number }>("select epoch from audit_records order by seq desc limit 1")).rows[0];
    if (!tail) return refuse("the restored log holds no record to chain to");
    if (tail.epoch > keys.epoch) return refuse("the restored log was written under a later audit epoch than the keyring holds");
    let done = before;
    let backupTime: string;
    if (given === "continue") {
      const open = begun ?? (await owner.restoreOpen());
      if (!open) return refuse("there is no restore to continue");
      backupTime = open.backupTime;
      done ??= await replay(owner, NOTHING_TO_ADD, deps.clock.now(), open, deps.out);
    } else {
      backupTime = given.backupTime;
      let plan: ErasurePlan;
      try {
        plan = await planErasures(deps.cfg, keys, owner, given);
      } catch (e) {
        if (e instanceof ErasureLogRefused) return refuse(e.message);
        throw e;
      }
      // A keyring from an earlier release has no place for the entries and the rows of this restore yet. Its migrations run at the next start anyway.
      if ((await owner.erasureLogForm()) !== "current") await runKeyringMigrations(deps.cfg);
      await hooks.beforeReplay?.();
      done = await replay(owner, plan, deps.clock.now(), { backupTime, loadCommand: null }, deps.out);
    }
    // Step (0): pause first, then empty, so that no order of stops leaves an emptied read log with writes allowed (Cass). A failure in a later step
    // leaves the pause in force.
    const c = new pg.Client({ connectionString: deps.cfg.databaseUrl });
    await c.connect();
    try {
      // The store is emptied between the two halves of the pause start (after the resume time, before the read log store's marker is written), so the
      // marker a later start compares is never in a store that is then emptied or recreated (fix round 1 item 3).
      const empty = async (): Promise<void> => {
        await hooks.afterPause?.();
        if (!(await readLogStoreExists(c))) await recreateReadLogStore(c);
        await c.query("begin");
        try {
          await c.query("truncate readlog.entries"); // whole storage units, never a row DELETE (REQ-CRYPT-118 items 2, 3)
          await c.query("commit");
        } catch (e) {
          await c.query("rollback").catch(() => undefined);
          throw e;
        }
      };
      const resume = await startPause(c, deps.clock, deps.out, { afterResumeStored: empty });
      deps.out(`read log emptied; writes are paused until ${resume.toISOString()}`);
      // REQ-CRYPT-062: an index that was there before the restore is not the one of the restored items, and a server keeps an index that is ready (#192).
      if ((await c.query<{ there: boolean }>("select to_regclass('search.state') is not null as there")).rows[0]?.there) await c.query("delete from search.state");
      deps.out("search index: marked not ready; the next start of the server builds it again from the restored items");
    } finally {
      await c.end().catch(() => undefined);
    }
    await hooks.afterReadLog?.();

    const { actionId, lateEntries, copyLost, leftIn } = done;
    const notifier = deps.notifier ?? noNoticeChannel;
    let result;
    try {
      result = await restoreAuditStep({
        pool,
        owner,
        keys,
        clock: deps.clock,
        backupTime,
        erasureLogLost: copyLost,
        lateEntries,
        actionId,
        notifier,
        actor,
        ...(hooks.afterVerify || hooks.afterRecord ? { hooks: { ...(hooks.afterVerify ? { afterVerify: hooks.afterVerify } : {}), ...(hooks.afterRecord ? { afterRecord: hooks.afterRecord } : {}) } } : {}),
      });
    } catch (e) {
      if (!(e instanceof RestoreRefused)) throw e;
      return refuse(e.message);
    }
    deps.out(chainLine(result.verify));
    // The directory (REQ-CRYPT-062, REQ-CRYPT-128 item 7.1, REQ-CRYPT-111 item 4), after the restore record is appended: floors set to the restored records and
    // entries recomputed from them, in one keyring transaction. A store from before the upgrade (plaintext, and no marker in the restored keyring) has no sealed
    // records yet: nothing is set here, and the next start upgrades it.
    if (plaintext) {
      deps.out("directory: not changed. The restored item store is from before the upgrade of the account directory; the next start of the server upgrades it.");
    } else {
      const unlocked = await unlockKeys(deps.cfg, deps.clock, { log: deps.err });
      try {
        const dir = await restoreDirectory({ pool, ring: owner, keys: unlocked, report: makeIntegrityReporter({ pool, ring: owner, clock: deps.clock, wait: true }) });
        deps.out(
          `directory: ${dir.floorsSet} record floors set, ${dir.entriesAdded} lookup entries (names and passkeys) added, ${dir.entriesRemoved} removed` +
            (dir.unreadable.length > 0 ? `; records that do not open (kept fail closed): ${dir.unreadable.join(", ")}` : "") +
            (dir.collided.length > 0 ? `; accounts whose name another account holds (entry not kept): ${dir.collided.join(", ")}` : "") +
            (dir.sharedCredentials > 0 ? `; passkeys that two records hold (no new entry, alert raised): ${String(dir.sharedCredentials)}` : ""),
        );
      } finally {
        await unlocked.close();
      }
    }
    deps.out(`deployment.restore written at seq ${result.recordSeq} (restored head seq ${result.restoredHeadSeq}, floor seq before ${result.floorSeqBefore}); the chain floor is set to it`);
    deps.out(
      notifier.channel
        ? "every admin of the org was notified"
        : "no notice channel exists in this build: no admin was notified of this restore, and the notice clause of TC-AUD-005 is not built",
    );
    await owner.closeRestore();
    if (given === "continue" && !before) {
      const says = await saysOfFiles(deps.cfg, keys, owner).catch((e: unknown) => [`ATTENTION: the erasure logs in the two folders could not be compared with the keyring: ${e instanceof ErasureLogRefused ? e.message : codeOf(e)}`]);
      for (const m of says) deps.err(m);
    }
    for (const path of leftIn) {
      const own = deps.cfg.erasureLogDir !== undefined && path === join(deps.cfg.erasureLogDir, ERASURE_LOG_FILE);
      deps.out(
        `This restore needs ${path} no more. Move it out of the folder on the host ${own ? "before you start the server: with the deletes of a test copy in it, the server leaves it as it is and raises an alert" : "before the next backup: as long as it is there, witan backup and witan restore name it as a file that knows more deletes"}`,
      );
    }
    deps.out(`not done by this command: ${NOT_BUILT.join("; ")}. This restore is not complete until they are done.`);
    return result.verify.result === "intact" ? EXIT.ok : result.verify.result === "broken" ? EXIT.broken : EXIT.error;
  } finally {
    await owner.close();
    await pool.end().catch(() => undefined);
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  runRestoreCli(process.argv.slice(2), { cfg: loadConfig(process.env), clock: systemClock, out: (m) => console.log(m), err: (m) => console.error(m) })
    .then((code) => exitAfterFlush(code))
    .catch((err: unknown) => {
      console.error(err instanceof Error ? err.message : err);
      exitAfterFlush(1);
    });
}
