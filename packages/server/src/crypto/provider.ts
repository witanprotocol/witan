// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import type { KeyObject } from "node:crypto";

/**
 * The only way the server reaches the KEK (REQ-CRYPT-035). Slice 2a has the `local` provider only. `sign`, `public-key` and
 * `rotate-signing-key` are required only of a provider that holds the signing key (REQ-CRYPT-113); the local provider does not, because
 * the signing key is sealed in the keyring (REQ-CRYPT-123).
 */
export interface WrapContext {
  orgId: string;
  orgKeyVersion: number;
}

export interface WrappedKey {
  blob: Buffer;
  kekId: string;
  kekVersion: number;
}

export interface KeyProvider {
  readonly type: "local";
  /** The KEK ID the provider would use now. Reads the key file; throws a `KeyFileError` when the file fails REQ-CRYPT-119. */
  currentKekId(): string;
  wrap(plainKey: KeyObject | Uint8Array, ctx: WrapContext): WrappedKey;
  /** Throws when the KEK ID differs from `kekId` (without unwrapping), or when the blob does not open. */
  unwrap(kekId: string, kekVersion: number, blob: Uint8Array, ctx: WrapContext): KeyObject;
  describe(): { type: "local"; ownership: "customer"; kekVersions: number[]; bindsContext: true; nonExportable: false };
}
