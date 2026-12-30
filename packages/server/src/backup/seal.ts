// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The sealed backup file (REQ-CRYPT-060): the age format, sealed as a whole to one public recipient key, through the `age-encryption` library. No
// cryptography of our own. Inside the seal the first line is a JSON header and the rest is the dump, so the times and the pair ID are authenticated with it.
import { createReadStream, createWriteStream } from "node:fs";
import { Readable } from "node:stream";
import { pipeline } from "node:stream/promises";
import { Decrypter, Encrypter } from "age-encryption";
import { isRfc3339 } from "../audit/vocabulary.js";

/** A refusal or failure whose text is safe to print: it never holds a key, a password, or a database's or library's own message. */
export class BackupError extends Error {}

export interface BackupHeader {
  format: "witan-backup/1";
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

/** Seals the header and `body` into a new file readable by its owner only, on disk when this returns. Nothing but the sealed bytes is ever written. */
export async function sealToFile(path: string, recipient: string, header: BackupHeader, body: AsyncIterable<Uint8Array>): Promise<void> {
  async function* plain(): AsyncGenerator<Uint8Array> {
    yield Buffer.from(`${JSON.stringify(header)}\n`);
    yield* body;
  }
  const e = new Encrypter();
  e.addRecipient(recipient);
  const sealed = await e.encrypt(Readable.toWeb(Readable.from(plain())) as unknown as ReadableStream<Uint8Array>);
  await pipeline(Readable.fromWeb(sealed as Parameters<typeof Readable.fromWeb>[0]), createWriteStream(path, { flags: "wx", mode: 0o600, flush: true }));
}

const MAX_HEADER_BYTES = 4096;

function parseHeader(line: string): BackupHeader | null {
  let h: Partial<BackupHeader> | null;
  try {
    h = JSON.parse(line) as Partial<BackupHeader> | null;
  } catch {
    return null;
  }
  if (typeof h !== "object" || h === null || h.format !== "witan-backup/1") return null;
  const time = (v: unknown): boolean => typeof v === "string" && isRfc3339(v);
  const ok =
    typeof h.pair === "string" &&
    typeof h.org_id === "string" &&
    Number.isInteger(h.erasure_bound_days) &&
    time(h.items_started_at) &&
    ((h.kind === "items" && h.keyring_started_at === undefined) || (h.kind === "keyring" && time(h.keyring_started_at)));
  return ok ? (h as BackupHeader) : null;
}

/**
 * Opens a sealed file: its header, and the dump as a stream that throws when the file is damaged or cut short. Each block is authenticated before it is
 * handed out, but only the end of the stream proves that the file is whole.
 */
export async function openSealed(path: string, identity: string): Promise<{ header: BackupHeader; body: AsyncGenerator<Uint8Array> }> {
  const d = new Decrypter();
  d.addIdentity(identity);
  const file = createReadStream(path);
  let opened: AsyncIterator<Uint8Array>;
  try {
    opened = (await d.decrypt(Readable.toWeb(file) as unknown as ReadableStream<Uint8Array>))[Symbol.asyncIterator]();
  } catch {
    file.destroy();
    throw new BackupError("a backup file does not open: it cannot be read, it is not a sealed Witan backup, or it was sealed to another key");
  }
  const next = async (): Promise<Uint8Array | null> => {
    try {
      const r = await opened.next();
      return r.done === true ? null : r.value;
    } catch {
      throw new BackupError("a backup file is damaged or cut short");
    }
  };
  let head = Buffer.alloc(0);
  let end = -1;
  while (end < 0 && head.length <= MAX_HEADER_BYTES) {
    const chunk = await next();
    if (chunk === null) break;
    head = Buffer.concat([head, chunk]);
    end = head.indexOf(10);
  }
  const header = end >= 0 && end <= MAX_HEADER_BYTES ? parseHeader(head.toString("utf8", 0, end)) : null;
  if (!header) {
    file.destroy();
    throw new BackupError("a backup file has no header this release understands");
  }
  async function* body(): AsyncGenerator<Uint8Array> {
    try {
      if (head.length > end + 1) yield head.subarray(end + 1);
      for (let c = await next(); c !== null; c = await next()) yield c;
    } finally {
      file.destroy();
    }
  }
  return { header, body: body() };
}
