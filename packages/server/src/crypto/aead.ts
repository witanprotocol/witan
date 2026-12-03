// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { createCipheriv, createDecipheriv, randomBytes, type KeyObject } from "node:crypto";
import { ALG_AES256GCM, FORMAT_V1 } from "./encoding.js";

/**
 * AES-256-GCM with a 96-bit random nonce and a 128-bit tag (REQ-CRYPT-020). A sealed value is
 * `format(1) alg(1) keyIdLen(2, BE) keyId nonce(12) ciphertext tag(16)` (REQ-CRYPT-021). The header is not secret, and the caller's AAD
 * binds the key ID and the record, so a changed header byte, a moved value or a changed bound field all fail the same way.
 */
export const NONCE_BYTES = 12;
export const TAG_BYTES = 16;
const FIXED_HEADER = 4;

export type CryptoFailure = "unknown_format" | "unknown_algorithm" | "truncated" | "key_id_mismatch" | "auth_failed";

/** Carries only a reason code, never a value, a key or a fragment of either. */
export class CryptoError extends Error {
  constructor(readonly reason: CryptoFailure) {
    super(`crypto failure: ${reason}`);
  }
}

export function seal(key: KeyObject, keyId: string, plaintext: Uint8Array, aadBytes: Uint8Array): Buffer {
  const id = Buffer.from(keyId, "utf8");
  if (id.length > 0xffff) throw new RangeError("key ID too long");
  const nonce = randomBytes(NONCE_BYTES);
  const cipher = createCipheriv("aes-256-gcm", key, nonce, { authTagLength: TAG_BYTES });
  cipher.setAAD(aadBytes);
  const ct = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const head = Buffer.alloc(FIXED_HEADER);
  head[0] = FORMAT_V1;
  head[1] = ALG_AES256GCM;
  head.writeUInt16BE(id.length, 2);
  return Buffer.concat([head, id, nonce, ct, cipher.getAuthTag()]);
}

/** The key ID in the header, after the format and algorithm checks. Throws `CryptoError` for a value too short or of an unknown kind. */
export function sealedKeyId(sealed: Uint8Array): string {
  const b = Buffer.from(sealed.buffer, sealed.byteOffset, sealed.byteLength);
  if (b.length < FIXED_HEADER) throw new CryptoError("truncated");
  if (b[0] !== FORMAT_V1) throw new CryptoError("unknown_format");
  if (b[1] !== ALG_AES256GCM) throw new CryptoError("unknown_algorithm");
  const idLen = b.readUInt16BE(2);
  if (b.length < FIXED_HEADER + idLen + NONCE_BYTES + TAG_BYTES) throw new CryptoError("truncated");
  return b.subarray(FIXED_HEADER, FIXED_HEADER + idLen).toString("utf8");
}

export function open(key: KeyObject, sealed: Uint8Array, aadBytes: Uint8Array, expectedKeyId: string): Buffer {
  const keyId = sealedKeyId(sealed);
  if (keyId !== expectedKeyId) throw new CryptoError("key_id_mismatch");
  const b = Buffer.from(sealed.buffer, sealed.byteOffset, sealed.byteLength);
  const idLen = b.readUInt16BE(2);
  const nonceAt = FIXED_HEADER + idLen;
  const nonce = b.subarray(nonceAt, nonceAt + NONCE_BYTES);
  const ct = b.subarray(nonceAt + NONCE_BYTES, b.length - TAG_BYTES);
  const tag = b.subarray(b.length - TAG_BYTES);
  try {
    const decipher = createDecipheriv("aes-256-gcm", key, nonce, { authTagLength: TAG_BYTES });
    decipher.setAAD(aadBytes);
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(ct), decipher.final()]);
  } catch {
    throw new CryptoError("auth_failed");
  }
}
