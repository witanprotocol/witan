// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The sealed backup file (REQ-CRYPT-060): the age format, sealed as a whole to one public recipient key, through the `age-encryption` library. Inside the
// seal: a JSON header line, a line feed, the dump, and a 32-byte tag. The seal hides the content but proves no sender, because anyone with the public key can
// make one; the tag, an HMAC under a key only a holder of the key file has, proves that this deployment made the file.
import { createHash, createHmac, timingSafeEqual, type Hmac, type KeyObject } from "node:crypto";
import { constants, createWriteStream } from "node:fs";
import { open, type FileHandle } from "node:fs/promises";
import { Readable, Transform } from "node:stream";
import { pipeline } from "node:stream/promises";
import { Decrypter, Encrypter } from "age-encryption";
import { isRfc3339 } from "../audit/vocabulary.js";
import { lp } from "../crypto/encoding.js";
import { deriveBackupMacKey, deriveLocalKek, KeyFileError, readKeyFile } from "../crypto/local-provider.js";
import { RELEASE } from "../version.js";

/** A refusal or failure whose text is safe to print: it never holds a key, a password, or a database's or library's own message. */
export class BackupError extends Error {}

export interface BackupHeader {
  format: "witan-backup/1";
  /** The release that made the file; only the same one loads it. */
  release: string;
  kind: "items" | "keyring";
  /** The same random value in both files of one run. */
  pair: string;
  org_id: string;
  /** When the item store dump started. */
  items_started_at: string;
  /** When the keyring dump started; in the keyring file only, because the item file is closed before that. */
  keyring_started_at?: string;
  erasure_bound_days: number;
}

const PRIVATE_KEY = /AGE-SECRET-KEY-/i;

/** The recipient of WITAN_BACKUP_RECIPIENT: `age1pq1...` or `age1...`. A private key is refused before any library sees it, and never echoed. */
export function parseRecipient(raw: string | undefined): string {
  const s = (raw ?? "").trim();
  if (s === "") throw new BackupError("WITAN_BACKUP_RECIPIENT is not set: set it to the public key (age1...) the backup is sealed to");
  if (PRIVATE_KEY.test(s)) {
    throw new BackupError("WITAN_BACKUP_RECIPIENT holds a private key. Only the public key (age1...) belongs on the server. Treat that private key as exposed: make a new key pair and keep its private key away from this host and from the backups");
  }
  const wrong = new BackupError("WITAN_BACKUP_RECIPIENT is not one age public key (age1...)");
  // Recipients of hardware plugins (age1tag1..., age1yubikey1...) are left out: `witan load` could not open such a file.
  if (!/^age1(pq1)?[02-9ac-hj-np-z]+$/.test(s)) throw wrong;
  try {
    new Encrypter().addRecipient(s);
  } catch {
    throw wrong;
  }
  return s;
}

/** The private key as `age-keygen` writes its file: comment lines and one key. */
export function parseIdentity(text: string): string {
  const lines = text.split(/\r?\n/).map((l) => l.trim()).filter((l) => l !== "" && !l.startsWith("#"));
  const wrong = new BackupError("standard input does not hold one age private key (AGE-SECRET-KEY-...); give it the file age-keygen wrote");
  if (lines.length !== 1) throw wrong;
  try {
    new Decrypter().addIdentity(lines[0] as string);
  } catch {
    throw wrong;
  }
  return lines[0] as string;
}

/** What the key file gives a backup: the key of the tags, and the ID of the key it holds, to compare with the keyring. */
export function readBackupKey(path: string): { macKey: KeyObject; kekId: string } {
  let secret: Buffer;
  try {
    secret = readKeyFile(path);
  } catch (e) {
    throw e instanceof KeyFileError ? new BackupError(e.message) : e;
  }
  try {
    return { macKey: deriveBackupMacKey(secret), kekId: deriveLocalKek(secret).kekId };
  } finally {
    secret.fill(0);
  }
}

const TAG_BYTES = 32;
/** The tag over the header line and the dump. The dump comes last, so it needs no length. */
const startTag = (macKey: KeyObject, headerLine: Uint8Array): Hmac => createHmac("sha256", macKey).update(lp("witan/v1/backup")).update(lp(headerLine));

/**
 * Seals the header, `body` and the tag into a new file readable by its owner only, on disk when this returns, and gives the SHA-256 of that file. Nothing but
 * the sealed bytes is ever written.
 */
export async function sealToFile(path: string, keys: { recipient: string; macKey: KeyObject }, header: BackupHeader, body: AsyncIterable<Uint8Array>): Promise<string> {
  async function* plain(): AsyncGenerator<Uint8Array> {
    const line = Buffer.from(JSON.stringify(header));
    const tag = startTag(keys.macKey, line);
    yield Buffer.concat([line, Buffer.from("\n")]);
    for await (const c of body) {
      tag.update(c);
      yield c;
    }
    yield tag.digest();
  }
  const e = new Encrypter();
  e.addRecipient(keys.recipient);
  const sealed = await e.encrypt(Readable.toWeb(Readable.from(plain())) as unknown as ReadableStream<Uint8Array>);
  const sum = createHash("sha256");
  const summed = new Transform({
    transform(c: Buffer, _enc, done) {
      sum.update(c);
      done(null, c);
    },
  });
  await pipeline(Readable.fromWeb(sealed as Parameters<typeof Readable.fromWeb>[0]), summed, createWriteStream(path, { flags: "wx", mode: 0o600, flush: true }));
  return sum.digest("hex");
}

const MAX_HEADER_BYTES = 4096;

/** The header of a file whose tag is already checked. */
function parseHeader(line: string): BackupHeader {
  const unknown = new BackupError("a backup file has no header this release understands");
  let h: Partial<BackupHeader> | null;
  try {
    h = JSON.parse(line) as Partial<BackupHeader> | null;
  } catch {
    throw unknown;
  }
  if (typeof h !== "object" || h === null) throw unknown;
  if (typeof h.release === "string" && h.release !== RELEASE) {
    throw new BackupError(`release ${h.release} made this backup and this is release ${RELEASE}: check out release ${h.release}, build it (--build), and load the backup with that`);
  }
  const time = (v: unknown): boolean => typeof v === "string" && isRfc3339(v);
  const ok =
    h.format === "witan-backup/1" &&
    h.release === RELEASE &&
    typeof h.pair === "string" &&
    typeof h.org_id === "string" &&
    Number.isInteger(h.erasure_bound_days) &&
    time(h.items_started_at) &&
    ((h.kind === "items" && h.keyring_started_at === undefined) || (h.kind === "keyring" && time(h.keyring_started_at)));
  if (!ok) throw unknown;
  return h as BackupHeader;
}

/** Opens a file for reading, or says why not. Not blocking, so that a named pipe is refused instead of waited for. */
async function openRegular(path: string): Promise<FileHandle> {
  let f: FileHandle;
  try {
    f = await open(path, constants.O_RDONLY | constants.O_NONBLOCK);
  } catch (e) {
    const code = (e as { code?: string }).code;
    if (code === "ENOENT") throw new BackupError("a backup file is not there (ENOENT): give its path as this command sees it, such as /backups/<name>");
    if (code === "EACCES" || code === "EPERM") throw new BackupError(`a backup file cannot be read by the user this command runs as (${code}): give that user the file, for example with chown`);
    throw new BackupError("a backup file cannot be read");
  }
  if ((await f.stat()).isFile()) return f;
  await f.close();
  throw new BackupError("a backup file is not a regular file");
}

/** The opened content in the blocks of the age format (64 KiB, the last one shorter). Each is authentic for the seal when it is handed out; only the end of the stream proves that the file is whole. */
async function* openedBlocks(path: string, identity: string): AsyncGenerator<Uint8Array> {
  const d = new Decrypter();
  d.addIdentity(identity);
  const file = (await openRegular(path)).createReadStream();
  try {
    let opened: AsyncIterator<Uint8Array>;
    try {
      opened = (await d.decrypt(Readable.toWeb(file) as unknown as ReadableStream<Uint8Array>))[Symbol.asyncIterator]();
    } catch {
      throw new BackupError("a backup file does not open: it is not a sealed Witan backup, or it was sealed to another key");
    }
    for (;;) {
      let r: IteratorResult<Uint8Array>;
      try {
        r = await opened.next();
      } catch {
        throw new BackupError("a backup file is damaged or cut short");
      }
      if (r.done === true) return;
      yield r.value;
    }
  } finally {
    file.destroy();
  }
}

export interface VerifiedBackup {
  header: BackupHeader;
  /** The dump, read from the file a second time. It ends with an error, before the last piece is handed out, unless every block is the one that was checked. */
  dump(): AsyncGenerator<Uint8Array>;
}

/**
 * Reads a sealed file to its end and checks its tag; nothing of it is used before that. The file can be swapped between this check and the load, so the check
 * keeps the SHA-256 of every block (32 bytes for each 64 KiB) and `dump` hands out only blocks that match.
 */
export async function verifyBackup(path: string, keys: { identity: string; macKey: KeyObject }): Promise<VerifiedBackup> {
  const notOurs = new BackupError("a backup file was not made by this deployment, or the wrong key file is in place: nothing in it is used");
  const digest = (block: Uint8Array): Buffer => createHash("sha256").update(block).digest();
  let digests = Buffer.alloc(32 * 1024);
  let blocks = 0;
  let total = 0;
  let head = Buffer.alloc(0);
  let tail = Buffer.alloc(0);
  let lineEnd = -1;
  let tag: Hmac | undefined;
  for await (const block of openedBlocks(path, keys.identity)) {
    if ((blocks + 1) * 32 > digests.length) digests = Buffer.concat([digests, Buffer.alloc(digests.length)]);
    digest(block).copy(digests, blocks++ * 32);
    total += block.length;
    let rest = block;
    if (!tag) {
      head = Buffer.concat([head, block]);
      lineEnd = head.indexOf(10);
      if (lineEnd > MAX_HEADER_BYTES || (lineEnd < 0 && head.length > MAX_HEADER_BYTES)) throw notOurs;
      if (lineEnd < 0) continue;
      tag = startTag(keys.macKey, head.subarray(0, lineEnd));
      rest = head.subarray(lineEnd + 1);
    }
    tail = Buffer.concat([tail, rest]);
    const covered = Math.max(0, tail.length - TAG_BYTES);
    tag.update(tail.subarray(0, covered));
    tail = tail.subarray(covered);
  }
  if (!tag || tail.length !== TAG_BYTES || !timingSafeEqual(tag.digest(), tail)) throw notOurs;
  const header = parseHeader(head.toString("utf8", 0, lineEnd));
  const [from, to] = [lineEnd + 1, total - TAG_BYTES];

  async function* dump(): AsyncGenerator<Uint8Array> {
    const changed = new BackupError("a backup file changed while it was being loaded");
    let n = 0;
    let at = 0;
    let held: Uint8Array | null = null;
    for await (const block of openedBlocks(path, keys.identity)) {
      if (n >= blocks || !digest(block).equals(digests.subarray(n * 32, (n + 1) * 32))) throw changed;
      const part = block.subarray(Math.max(0, from - at), Math.max(0, to - at));
      n++;
      at += block.length;
      if (part.length === 0) continue;
      if (held) yield held;
      held = part;
    }
    if (n !== blocks) throw changed;
    if (held) yield held;
  }
  return { header, dump };
}
