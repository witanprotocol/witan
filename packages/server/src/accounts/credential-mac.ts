// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The one function from a WebAuthn credential ID, as the browser and the sealed record carry it (base64url text), to its `builtin-cred` lookup entry
// (REQ-CRYPT-111 item 2). Binding, the store's seal step, the start-time backfill, the restore and the sign-in route call only this, so one credential
// ID has one entry: Node's base64url decoder is lenient, and two texts of one ID would give two entries.

/** The longest credential ID WebAuthn Level 3 allows, in bytes. */
export const MAX_CREDENTIAL_ID_BYTES = 1023;

// The longest base64url text of MAX_CREDENTIAL_ID_BYTES, checked before decoding so a huge input is not decoded at all.
const MAX_TEXT = Math.ceil((MAX_CREDENTIAL_ID_BYTES * 4) / 3);

/** A text that is not one canonical credential ID. One error for every cause, and it never carries the text. */
export class CredentialIdInvalid extends Error {
  constructor() {
    super("not a credential ID");
    this.name = "CredentialIdInvalid";
  }
}

/** The bytes of a credential ID given as canonical base64url (no padding, only the URL alphabet, zero trailing bits), 1 to 1023 bytes. */
export function credentialIdBytes(id: string): Buffer {
  if (typeof id !== "string" || id.length === 0 || id.length > MAX_TEXT) throw new CredentialIdInvalid();
  const bytes = Buffer.from(id, "base64url");
  // Re-encoding must give the input back exactly: this refuses padding, characters outside the alphabet and non-zero trailing bits (REQ-CRYPT-111 item 2).
  if (bytes.length === 0 || bytes.length > MAX_CREDENTIAL_ID_BYTES || bytes.toString("base64url") !== id) throw new CredentialIdInvalid();
  return bytes;
}

/** The `builtin-cred` entry of a credential ID (REQ-CRYPT-111 item 2). Throws `CredentialIdInvalid` for a text that is not a canonical ID. */
export function credentialMac(keys: { builtinCredMac(credentialId: Buffer): Buffer }, id: string): Buffer {
  return keys.builtinCredMac(credentialIdBytes(id));
}
