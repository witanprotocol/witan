// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { createSecretKey, hkdfSync, type KeyObject } from "node:crypto";

/** HKDF-SHA-256 with an empty salt and a 32-byte output unless told otherwise (REQ-CRYPT-121 item 2). `salt` exists for the RFC 5869 vectors. */
export function hkdf(ikm: KeyObject | Uint8Array, infoBytes: Uint8Array, length = 32, salt: Uint8Array = new Uint8Array(0)): Buffer {
  const key = ikm instanceof Uint8Array ? createSecretKey(ikm) : ikm;
  return Buffer.from(hkdfSync("sha256", key, salt, infoBytes, length));
}

/** Derives a subkey as an opaque key object, never a string. */
export function deriveKey(parent: KeyObject | Uint8Array, infoBytes: Uint8Array): KeyObject {
  return createSecretKey(hkdf(parent, infoBytes));
}
