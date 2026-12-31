// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { createSecretKey, type KeyObject } from "node:crypto";
import { readFileSync, statSync } from "node:fs";
import { open as aeadOpen, seal } from "./aead.js";
import { aad, info } from "./encoding.js";
import { hkdf } from "./kdf.js";
import type { KeyProvider, WrapContext, WrappedKey } from "./provider.js";

/** One line: `witan-local-kek-v1`, a space, 43 base64url characters, and at most one line feed (REQ-CRYPT-119 item 1). */
const KEY_FILE_LINE = /^witan-local-kek-v1 ([A-Za-z0-9_-]{43})\n?$/;
const WINDOWS_NOTE = " On Windows, keep the deployment folder inside the WSL file system, where file modes work.";

/** A key file that fails REQ-CRYPT-119. Names the path and the check; never a byte of the file (item 6). */
export class KeyFileError extends Error {
  constructor(
    readonly check: "missing" | "unreadable" | "not_regular" | "writable_by_others" | "malformed",
    readonly path: string,
  ) {
    super(KeyFileError.describe(check, path));
  }

  private static describe(check: string, path: string): string {
    switch (check) {
      case "missing":
        return `the key file is missing: ${path}`;
      case "unreadable":
        return `the key file cannot be read: ${path}`;
      case "not_regular":
        return `the key file at ${path} is not a regular file`;
      case "writable_by_others":
        return `the key file at ${path} can be written by users other than its owner.${WINDOWS_NOTE}`;
      default:
        return `the key file at ${path} is not a valid key file`;
    }
  }
}

export function parseKeyFile(text: string, path: string): Buffer {
  const m = KEY_FILE_LINE.exec(text);
  const encoded = m?.[1];
  if (encoded === undefined) throw new KeyFileError("malformed", path);
  const secret = Buffer.from(encoded, "base64url");
  // Node's decoder skips invalid characters and ignores non-zero unused bits, so require the round trip (REQ-CRYPT-119 item 1).
  if (secret.length !== 32 || secret.toString("base64url") !== encoded) throw new KeyFileError("malformed", path);
  return secret;
}

export function formatKeyFile(secret: Uint8Array): string {
  return `witan-local-kek-v1 ${Buffer.from(secret).toString("base64url")}\n`;
}

/** Reads the file secret. `stat` follows symbolic links, so a Kubernetes-style link chain is judged by its target (REQ-CRYPT-119 item 4). */
export function readKeyFile(path: string, warn: (msg: string) => void = () => undefined): Buffer {
  let st;
  try {
    st = statSync(path);
  } catch (err) {
    throw new KeyFileError((err as NodeJS.ErrnoException).code === "ENOENT" ? "missing" : "unreadable", path);
  }
  if (!st.isFile()) throw new KeyFileError("not_regular", path);
  if ((st.mode & 0o022) !== 0) throw new KeyFileError("writable_by_others", path);
  if ((st.mode & 0o044) !== 0) warn(`the key file at ${path} can be read by users other than its owner`);
  let text: string;
  try {
    text = readFileSync(path, "utf8");
  } catch {
    throw new KeyFileError("unreadable", path);
  }
  return parseKeyFile(text, path);
}

const BASE32 = "abcdefghijklmnopqrstuvwxyz234567";

/** RFC 4648 base32, lowercase, no padding. */
export function base32(bytes: Uint8Array): string {
  let bits = 0;
  let value = 0;
  let out = "";
  for (const byte of bytes) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      out += BASE32[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += BASE32[(value << (5 - bits)) & 31];
  return out;
}

/** The local KEK and its ID, both derived from the file secret by separate HKDF labels (REQ-CRYPT-119 item 2). The secret is never a key. */
export function deriveLocalKek(secret: Uint8Array): { kek: KeyObject; kekId: string } {
  const kek = createSecretKey(hkdf(secret, info("witan/v1/local-kek")));
  const kekId = `lk_${base32(hkdf(secret, info("witan/v1/local-kek-id")).subarray(0, 16))}`;
  return { kek, kekId };
}

/** The key of the tag in every backup file, under its own label and used for nothing else. */
export const deriveBackupMacKey = (secret: Uint8Array): KeyObject => createSecretKey(hkdf(secret, info("witan/v1/backup-mac")));

export const LOCAL_KEK_VERSION = 1;

export class KekIdMismatch extends Error {
  constructor() {
    super("the key file does not belong to this brain");
  }
}

export class LocalKeyProvider implements KeyProvider {
  readonly type = "local" as const;

  constructor(
    private readonly path: string,
    private readonly warn: (msg: string) => void = () => undefined,
  ) {}

  /** Every call re-reads the file: a file replaced while the server runs must never be adopted by caching its secret. */
  private load(): { kek: KeyObject; kekId: string } {
    const secret = readKeyFile(this.path, this.warn);
    try {
      return deriveLocalKek(secret);
    } finally {
      secret.fill(0);
    }
  }

  currentKekId(): string {
    return this.load().kekId;
  }

  wrap(plainKey: KeyObject | Uint8Array, ctx: WrapContext): WrappedKey {
    const { kek, kekId } = this.load();
    const raw = plainKey instanceof Uint8Array ? plainKey : plainKey.export();
    const blob = seal(
      kek,
      kekId,
      raw,
      aad("org_key", { org_id: ctx.orgId, kek_id: kekId, kek_version: LOCAL_KEK_VERSION, org_key_version: ctx.orgKeyVersion }),
    );
    return { blob, kekId, kekVersion: LOCAL_KEK_VERSION };
  }

  unwrap(kekId: string, kekVersion: number, blob: Uint8Array, ctx: WrapContext): KeyObject {
    const { kek, kekId: current } = this.load();
    // The KEK ID is checked first, without any unwrap attempt (REQ-CRYPT-120 item 2).
    if (current !== kekId) throw new KekIdMismatch();
    const raw = aeadOpen(
      kek,
      blob,
      aad("org_key", { org_id: ctx.orgId, kek_id: kekId, kek_version: kekVersion, org_key_version: ctx.orgKeyVersion }),
      kekId,
    );
    try {
      return createSecretKey(raw);
    } finally {
      raw.fill(0);
    }
  }

  describe() {
    return { type: "local" as const, ownership: "customer" as const, kekVersions: [LOCAL_KEK_VERSION], bindsContext: true as const, nonExportable: false as const };
  }
}
