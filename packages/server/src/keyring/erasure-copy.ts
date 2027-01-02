// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Keeps the erasure log as a file outside the database (REQ-CRYPT-132 item 3), so that the loss of the database does not lose it. The delete does not wait for the
// file and never fails because of it.
import { access, open, readFile, rename, rm, stat } from "node:fs/promises";
import { join } from "node:path";
import { raiseAlert, type AlertDeps, type AlertKind } from "../alerts/raise.js";
import { failureClass } from "../authz/context.js";
import { stamp } from "../backup/retain.js";
import type { KeyService } from "../crypto/key-service.js";
import { ERASURE_LOG_FILE, formatLog, lostBy, missingIn, parseLog, readLog, saysNothing, uncovered, unnamedIn, type CopyLine, type ErasureEntry } from "./erasure-log.js";
import type { KeyringStore } from "./store.js";

/** How long an entry may be missing from the file before an admin is told. */
const LATE_MS = 3_600_000;
/** How long the server waits for the folder, which can be a network share that hangs. It holds the keyring lock meanwhile. */
const LIMIT_MS = 10_000;
/** The largest file that the server reads while the log itself is small, about 90,000 entries: the whole file is held in memory. */
const MAX_BYTES = 32 * 1024 * 1024;

export interface ErasureCopyDeps {
  /** WITAN_ERASURE_LOG_DIR. Without it there is no file, and the alert is raised as soon as the log has an entry. */
  dir: string | undefined;
  ring: Pick<KeyringStore, "withErasureLog" | "erasureLogNow">;
  keys: Pick<KeyService, "setupPending" | "currentOrgId" | "orgKeyVersion" | "erasureLogKey">;
  alerts: AlertDeps;
  log: (m: string) => void;
  /** Tests: called just before each rename: of the file that is set aside, and of the new one once it is written and synced. */
  beforeRename?: () => Promise<void> | void;
  /** Tests: instead of `LIMIT_MS`. */
  limitMs?: number;
}

const failure = (code: string): Error => Object.assign(new Error(code), { code });

/** The text of a file, or null when it does not exist. Something that is no file, or is larger than `maxBytes`, is not read. */
export async function readIfThere(path: string, maxBytes = Infinity): Promise<string | null> {
  try {
    const st = await stat(path);
    if (!st.isFile()) throw failure("EINVAL");
    if (st.size > maxBytes) throw failure("EFBIG");
    return await readFile(path, "utf8");
  } catch (e) {
    if ((e as { code?: string }).code === "ENOENT") return null;
    throw e;
  }
}

async function syncFolder(dir: string): Promise<void> {
  const d = await open(dir, "r");
  try {
    await d.sync();
  } finally {
    await d.close();
  }
}

/** The start of the name of a damaged file that `witan backup` has named once. */
export const DAMAGED = "witan-erasure-log-damaged-";

/** Gives the erasure log in this folder, or another `file` of it, another name, and never deletes one (REQ-CRYPT-132 item 3). Returns the new name. */
export async function setAside(dir: string, at: Date, beforeRename?: () => Promise<void> | void, file = ERASURE_LOG_FILE, start = "witan-erasure-log-replaced-"): Promise<string> {
  for (let n = 1; ; n++) {
    const name = `${start}${stamp(at)}${n === 1 ? "" : `-${String(n)}`}.jsonl`;
    const free = await access(join(dir, name)).then(
      () => false,
      (e: unknown) => (e as { code?: string }).code === "ENOENT",
    );
    if (!free) {
      if (n < 100) continue;
      throw failure("EEXIST");
    }
    await beforeRename?.();
    await rename(join(dir, file), join(dir, name));
    await syncFolder(dir);
    return name;
  }
}

/** Puts a whole file in place of another: a stop at any moment leaves the old one or the new one. One writer at a time. */
export async function replaceFile(dir: string, name: string, text: string, beforeRename?: () => Promise<void> | void): Promise<void> {
  const temporary = join(dir, `${name}.partial`);
  await rm(temporary, { force: true });
  const f = await open(temporary, "wx", 0o600);
  try {
    await f.writeFile(text);
    await f.sync();
  } finally {
    await f.close();
  }
  await beforeRename?.();
  await rename(temporary, join(dir, name));
  await syncFolder(dir);
}

/** The class of a failure, with the code of the operating system for one of the file. */
function fileFailure(e: unknown): string {
  const code = (e as { code?: unknown } | null)?.code;
  return typeof code === "string" && /^E[A-Z]{3,}$/.test(code) ? code : failureClass(e);
}

export class ErasureCopy {
  private running: Promise<void> | undefined;
  private again = false;
  /** File work that did not end in time and may still be under way. Nothing new starts before it ends: each such call keeps a thread of the process. */
  private stuck = false;

  constructor(private readonly d: ErasureCopyDeps) {
    if (d.dir === undefined) {
      d.log("WITAN_ERASURE_LOG_DIR is not set: no copy of the erasure log is kept outside the database. When the database is lost and a backup is restored, notes deleted since that backup can be read again");
    }
  }

  /** Brings the file up to date. Never throws. A call during a run leads to one more run, and resolves after it. */
  run(): Promise<void> {
    if (this.running) {
      this.again = true;
      return this.running;
    }
    this.running = (async () => {
      do {
        this.again = false;
        await this.once();
      } while (this.again);
    })().finally(() => {
      this.running = undefined;
    });
    return this.running;
  }

  /** Resolves when no run is under way. */
  async idle(): Promise<void> {
    await this.running;
  }

  private alert(kind: AlertKind): void {
    raiseAlert(this.d.alerts, { kind, subject: { type: "none" } });
  }

  private async once(): Promise<void> {
    if (this.d.keys.setupPending()) return;
    try {
      // The lock is held until the file is written, so two servers never write together and none writes an older state over a newer one.
      await this.d.ring.withErasureLog((entries) => this.write(entries));
    } catch (e) {
      this.d.log(`erasure log: the copy could not be compared with the keyring; will retry: ${failureClass(e)}`);
      await this.judgeUnlocked().catch(() => undefined); // the keyring itself cannot be read: that has its own signs
    }
  }

  /** The file as it is, up to `maxBytes`. */
  private read(maxBytes: number): Promise<string | null> {
    return this.inTime(() => readIfThere(join(this.d.dir as string, ERASURE_LOG_FILE), maxBytes));
  }

  /** Waits for file work, and no longer than the limit. Work that goes on after that must look at `over` before it changes the file. */
  private async inTime<T>(work: (over: () => boolean) => Promise<T>): Promise<T> {
    if (this.stuck) throw failure("ETIMEDOUT");
    let over = false;
    let timer: NodeJS.Timeout | undefined;
    const done = work(() => over);
    const limit = new Promise<never>((_, no) => {
      timer = setTimeout(() => {
        over = this.stuck = true;
        const free = (): void => void (this.stuck = false);
        done.then(free, free);
        no(failure("ETIMEDOUT"));
      }, this.d.limitMs ?? LIMIT_MS);
    });
    try {
      return await Promise.race([done, limit]);
    } finally {
      clearTimeout(timer);
    }
  }

  /** Tells an admin when an entry has been missing from the file for more than an hour. From the log and the file, never from memory, so that a restart does not start the hour again. */
  private judge(lines: readonly CopyLine[], entries: readonly ErasureEntry[]): void {
    const now = this.d.alerts.clock.now().getTime();
    if (missingIn(lines, entries).some((e) => now - Date.parse(e.time) > LATE_MS)) this.alert("erasure_log_behind");
  }

  /** The same when the lock or the keys could not be had: another server may have been holding it for hours. */
  private async judgeUnlocked(): Promise<void> {
    const entries = await this.d.ring.erasureLogNow();
    if (this.d.dir === undefined) return;
    this.judge(parseLog((await this.read(MAX_BYTES).catch(() => null)) ?? ""), entries);
  }

  private async write(entries: readonly ErasureEntry[]): Promise<void> {
    const { dir, keys, log } = this.d;
    if (dir === undefined) {
      if (entries.length > 0) this.alert("erasure_log_behind");
      return;
    }
    const k = { key: keys.erasureLogKey(), orgId: keys.currentOrgId, orgKeyVersion: keys.orgKeyVersion };
    // The whole file every time: there is never half a line, and an org key rotation needs nothing more. An entry is about 350 bytes. Append instead when a file
    // passes about 100,000 entries.
    const next = formatLog(entries, k);
    let lines: CopyLine[] = [];
    try {
      const now = await this.read(Math.max(MAX_BYTES, 2 * next.length));
      if (next === now) return;
      lines = now === null ? [] : readLog(now, k.orgId, (v) => (v === k.orgKeyVersion ? k.key : null));
      if (unnamedIn(lines, entries).length > 0) {
        log("erasure log: the copy holds a delete that the keyring does not know, so the keyring is older than the copy. The copy is left as it is. Stop the server and restore with the copy (witan restore --erasure-log). If it comes from a test copy, that command shows how to leave it out");
        this.alert("erasure_log_ahead");
        return;
      }
      // What is left has no right tag: the file of a brain that was here before, or damage. It is no reason to keep this brain's deletes out, and it is kept.
      const useless = saysNothing(lines) || uncovered(lines, entries);
      // Before the rename, so that a stop between the two does not lose the alert. With an empty log it is the file of the brain that was here before.
      if (useless && entries.length > 0) this.alert("erasure_log_replaced");
      // After a restore the file can hold the same deletes under other numbers, or lines whose loss was stated. The restore writes nothing here, so this is done now.
      const old = lines.some((l) => !l.entry) || lostBy(lines, entries).length > 0;
      await this.inTime(async (over) => {
        const unlessOver = async (): Promise<void> => {
          await this.d.beforeRename?.();
          if (over()) throw failure("ETIMEDOUT");
        };
        if (old) {
          const name = await setAside(dir, this.d.alerts.clock.now(), unlessOver);
          log(`erasure log: the file has damaged lines or no right end, lines of another brain, or the same deletes under other numbers. It is now called ${name}, and a new one is written`);
        }
        await replaceFile(dir, ERASURE_LOG_FILE, next, unlessOver);
      });
    } catch (e) {
      const why = fileFailure(e);
      log(`erasure log: the copy could not be written; will retry: ${why}${why === "EFBIG" ? `. ${ERASURE_LOG_FILE} is far larger than this log. Give it another name` : ""}`);
      this.judge(lines, entries);
    }
  }
}
