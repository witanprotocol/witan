// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The operator's own password blocklist (REQ-SEC-064): a file the operator mounts and names in WITAN_PASSWORD_BLOCKLIST_FILE, one entry per line.
import { readFileSync } from "node:fs";

export const BLOCKLIST_FILE_VARIABLE = "WITAN_PASSWORD_BLOCKLIST_FILE";

/** The operator's file could not be read. The message names the file and the variable, never an entry. */
export class BlocklistFileError extends Error {
  constructor(path: string) {
    super(`${BLOCKLIST_FILE_VARIABLE} names a file that cannot be read: ${path}`);
    this.name = "BlocklistFileError";
  }
}

/** The entries of a blocklist text: each non-empty line is one entry, a trailing carriage return removed, nothing trimmed or normalised. */
export function entriesOf(text: string): string[] {
  return text.split("\n").map((l) => (l.endsWith("\r") ? l.slice(0, -1) : l)).filter((l) => l !== "");
}

export function readOperatorList(path: string): string[] {
  let text: string;
  try {
    text = readFileSync(path, "utf8");
  } catch {
    throw new BlocklistFileError(path);
  }
  return entriesOf(text);
}
