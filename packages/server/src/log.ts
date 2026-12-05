// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The server's operational log (REQ-CRYPT-070): one line per event on standard output, where the container runtime collects it. A line names what happened
// (a request's method, its route template and status, a tool and the code it answered with, a key or startup event) and never what a caller sent or got:
// no URL, query, header, body, token, title, content, scope name, address or directory identifier.
// Long enough for the operator lines that end with a path to the docs (the cut used to remove it).
const MAX_LINE = 400;

/** One printable ASCII line of bounded length, so a message cannot carry a line break, a control character or a long string by accident. */
export function safeLine(msg: string): string {
  return msg.replace(/[^\x20-\x7e]/g, "?").slice(0, MAX_LINE);
}

export const operationalLog = (msg: string): void => console.log(`${new Date().toISOString()} ${safeLine(msg)}`);
