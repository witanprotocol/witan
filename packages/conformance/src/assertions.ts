// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Assertions from section 2 of spec/security/conformance-cases.md. Slice 1 needs NX-EQ only.

export interface Captured {
  status: number;
  headers: Record<string, string>;
  body: string;
}

/** Headers that legitimately differ between two otherwise identical responses. */
const VOLATILE = new Set(["date", "x-request-id", "request-id", "x-correlation-id", "server-timing"]);

function normalise(c: Captured, ids: string[]): { status: number; headers: [string, string][]; body: string } {
  const scrub = (s: string): string => ids.reduce((acc, id) => (id === "" ? acc : acc.split(id).join("<id>")), s);
  const headers = Object.entries(c.headers)
    .map(([k, v]) => [k.toLowerCase(), scrub(v)] as [string, string])
    .filter(([k]) => !VOLATILE.has(k))
    .sort(([a], [b]) => a.localeCompare(b));
  return { status: c.status, headers, body: scrub(c.body) };
}

/**
 * NX-EQ: a response about a real thing the caller may not see and a response about a thing that does not
 * exist must be equal after removing request IDs, dates and timing (REQ-AUTHZ-030, 032, REQ-TOOL-008).
 * `ids` lists the request IDs used for the two requests so they can be scrubbed from bodies and headers.
 */
export function nxEq(a: Captured, b: Captured, ids: string[] = []): { equal: true } | { equal: false; diff: string } {
  const x = JSON.stringify(normalise(a, ids));
  const y = JSON.stringify(normalise(b, ids));
  return x === y ? { equal: true } : { equal: false, diff: `${x}\n!=\n${y}` };
}

export async function capture(res: Response): Promise<Captured> {
  const headers: Record<string, string> = {};
  res.headers.forEach((v, k) => {
    headers[k] = v;
  });
  return { status: res.status, headers, body: await res.text() };
}
