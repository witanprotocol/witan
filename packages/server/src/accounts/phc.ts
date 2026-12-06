// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The parameters of an Argon2 hash in PHC form, so a sign-in can see that a stored hash was made with other parameters than the ones the server uses now and
// replace it (REQ-CRYPT-129 item 5). A string that does not parse gives null, and the caller leaves such a hash alone: it fails to verify, as it always did.

export interface PhcParams {
  algorithm: string;
  version: string;
  m: string;
  t: string;
  p: string;
}

const PHC = /^\$(argon2(?:id|i|d))\$v=(\d+)\$m=(\d+),t=(\d+),p=(\d+)\$/;

export function phcParams(hash: string): PhcParams | null {
  const m = PHC.exec(hash);
  if (!m) return null;
  return { algorithm: m[1] as string, version: m[2] as string, m: m[3] as string, t: m[4] as string, p: m[5] as string };
}

/** True when both hashes parse and carry the same algorithm, version and cost parameters. */
export function sameParams(a: string, b: string): boolean {
  const x = phcParams(a);
  const y = phcParams(b);
  return x !== null && y !== null && x.algorithm === y.algorithm && x.version === y.version && x.m === y.m && x.t === y.t && x.p === y.p;
}
