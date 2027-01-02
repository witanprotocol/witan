// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { randomBytes } from "node:crypto";
import { chmodSync, chownSync, closeSync, statSync, fsyncSync, lchownSync, linkSync, lstatSync, openSync, unlinkSync, writeSync } from "node:fs";
import { dirname, join } from "node:path";
import { pathToFileURL } from "node:url";
import pg from "pg";
import { formatKeyFile } from "../crypto/local-provider.js";
import { ERASURE_LOG_FILE } from "../keyring/erasure-log.js";
import { exitAfterFlush } from "../util/exit.js";

/**
 * The `kek-init` compose service (ruling #133, REQ-CRYPT-119 item 5). Creates the key file only when no file exists at the path and the
 * keyring holds no org key, and fails closed: only "the keyring database does not exist" or "no org key row" allows a new key. Any other
 * answer, or no answer, creates nothing. Nothing here overwrites a file.
 */
export class KekInitRefused extends Error {}

// The container cannot see which host folder is mounted at /secrets (WITAN_SECRETS_DIR), so the text names the folder by its variable.
const HOST_PATH = "witan-kek in your secrets folder (WITAN_SECRETS_DIR; default deploy/compose/secrets)";

const restoreMessage = () =>
  [
    "kek-init: your key file is missing, and this brain already has a key.",
    "",
    `  Expected file: ${HOST_PATH}`,
    "",
    "Restore your key file from your backup to that path, then run",
    '"docker compose up" again.',
    "",
    "No new key was created. A new key could not open your existing data.",
    'If the file was deleted by "git clean -x" or a cleanup script, restore it from your backup.',
    "If you have no backup, the data cannot be recovered.",
  ].join("\n");

const unreachableMessage = () =>
  [
    "kek-init: could not check whether this brain already has a key, so it created nothing.",
    "",
    'Check that the database is running and reachable, then run "docker compose up" again.',
  ].join("\n");

type Verdict = "no_org_key" | "has_org_key";

/** Asks the keyring. Only a missing database, a missing table or an empty table answers "no org key"; every other outcome throws. */
async function orgKeyVerdict(keyringUrl: string): Promise<Verdict> {
  const client = new pg.Client({ connectionString: keyringUrl, connectionTimeoutMillis: 5000, query_timeout: 5000 });
  client.on("error", () => undefined);
  try {
    await client.connect();
  } catch (err) {
    if ((err as { code?: string }).code === "3D000") return "no_org_key"; // database "witan_keyring" does not exist
    throw new KekInitRefused(unreachableMessage());
  }
  try {
    const r = await client.query("select 1 from org_keys limit 1");
    return (r.rowCount ?? 0) > 0 ? "has_org_key" : "no_org_key";
  } catch (err) {
    if ((err as { code?: string }).code === "42P01") return "no_org_key"; // migrations have not run: no table, so no org key
    throw new KekInitRefused(unreachableMessage());
  } finally {
    await client.end().catch(() => undefined);
  }
}

/**
 * Writes the file atomically and durably: a temporary name, fsync, `link` to the final name (fails if it exists), then fsync the folder, so
 * a power loss cannot leave a zero-length key file under a live org key. Returns false if the final name already exists.
 */
export function createKeyFileExclusive(path: string, owner: { uid?: number; gid?: number }): boolean {
  const tmp = `${path}.tmp-${process.pid}-${randomBytes(4).toString("hex")}`;
  const fd = openSync(tmp, "wx", 0o400);
  try {
    writeSync(fd, formatKeyFile(randomBytes(32)));
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
  try {
    if (owner.uid !== undefined) chownSync(tmp, owner.uid, owner.gid ?? owner.uid);
    linkSync(tmp, path);
  } catch (err) {
    if ((err as { code?: string }).code === "EEXIST") return false;
    throw err;
  } finally {
    unlinkSync(tmp);
  }
  const dirFd = openSync(dirname(path), "r");
  try {
    fsyncSync(dirFd);
  } finally {
    closeSync(dirFd);
  }
  return true;
}

/**
 * The service user can only read the key file if it can get into the folder that holds it. A folder of mode 0700 that another user owns (`mktemp -d` on
 * a CI runner, or any folder made under umask 077) keeps it out whatever the file's own mode and owner, and the server then reports that the key file
 * cannot be read. This adds search (x) permission for others to such a folder, which lists nothing and lets nobody read the file (0400, owned by the
 * service user). A folder the service user owns, or that others can already enter, is left alone. Returns whether it changed the folder.
 */
export function makeFolderTraversable(dir: string, serviceUid: number): boolean {
  const st = statSync(dir);
  if (st.uid === serviceUid || (st.mode & 0o001) !== 0) return false;
  chmodSync(dir, (st.mode & 0o7777) | 0o001);
  return true;
}

/**
 * Gives the folder of the erasure log's file, and the file, to the service user (REQ-CRYPT-132): Docker makes a missing folder as root, and the server could then not
 * write there. It never stops the start, because the server works without the file and tells an admin.
 */
export function giveErasureLogFolder(dir: string, uid: number, log: (m: string) => void): void {
  try {
    for (const path of [dir, join(dir, ERASURE_LOG_FILE)]) {
      const st = lstatSync(path, { throwIfNoEntry: false });
      if (st && !st.isSymbolicLink() && st.uid !== uid) lchownSync(path, uid, st.gid);
    }
  } catch {
    log("kek-init: the folder of the erasure log could not be given to the service user. If the server says that it cannot write the copy of the erasure log, make that folder (WITAN_ERASURE_LOG_DIR_HOST) writable for it.");
  }
}

export interface KekInitOptions {
  keyFilePath: string;
  keyringUrl: string;
  uid?: number;
  gid?: number;
  log: (msg: string) => void;
}

/** Makes the key folder enterable for the service user, when its uid is configured, and says so (no path, nothing of the key). */
function enterable(opts: KekInitOptions): void {
  if (opts.uid === undefined) return;
  let changed: boolean;
  try {
    changed = makeFolderTraversable(dirname(opts.keyFilePath), opts.uid);
  } catch {
    throw new KekInitRefused("kek-init: cannot make the key folder enterable for the service user. Give the folder mode 0711 (chmod o+x) and run \"docker compose up\" again.");
  }
  if (changed) opts.log("kek-init: the key folder now lets the service user enter it (search permission for others). The key file stays readable by that user only.");
}

export async function runKekInit(opts: KekInitOptions): Promise<"created" | "exists"> {
  let st;
  try {
    st = lstatSync(opts.keyFilePath);
  } catch (err) {
    if ((err as { code?: string }).code !== "ENOENT") throw new KekInitRefused(`kek-init: cannot look at ${opts.keyFilePath}`);
  }
  if (st) {
    if (st.isDirectory()) {
      throw new KekInitRefused(
        `kek-init: ${opts.keyFilePath} is a directory, not a file. Docker makes a missing secret file a directory.\nRemove the directory and run "docker compose up" again.`,
      );
    }
    enterable(opts);
    opts.log("kek-init: a key file is already in place. Nothing to do.");
    return "exists";
  }
  if ((await orgKeyVerdict(opts.keyringUrl)) === "has_org_key") throw new KekInitRefused(restoreMessage());
  const made = createKeyFileExclusive(opts.keyFilePath, { ...(opts.uid !== undefined ? { uid: opts.uid } : {}), ...(opts.gid !== undefined ? { gid: opts.gid } : {}) });
  enterable(opts);
  opts.log(made ? `kek-init: key file created: ${HOST_PATH}. Back it up after setup.` : "kek-init: a key file appeared meanwhile. Nothing to do.");
  return made ? "created" : "exists";
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const env = process.env;
  const path = env["WITAN_KEK_FILE"];
  const url = env["WITAN_KEYRING_DATABASE_URL"];
  if (!path || !url) {
    console.error("kek-init: WITAN_KEK_FILE and WITAN_KEYRING_DATABASE_URL are required");
    exitAfterFlush(1);
  } else {
    const uid = env["WITAN_KEK_OWNER_UID"] ? Number(env["WITAN_KEK_OWNER_UID"]) : undefined;
    const erasureLogDir = env["WITAN_ERASURE_LOG_DIR"];
    if (erasureLogDir && uid !== undefined) giveErasureLogFolder(erasureLogDir, uid, (m) => console.log(m));
    runKekInit({ keyFilePath: path, keyringUrl: url, ...(uid !== undefined ? { uid } : {}), log: (m) => console.log(m) }).catch((err: unknown) => {
      console.error(err instanceof KekInitRefused ? err.message : "kek-init: failed");
      exitAfterFlush(1);
    });
  }
}
