// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { randomBytes } from "node:crypto";
import { chmodSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { formatKeyFile } from "../../src/crypto/local-provider.js";
import type { Clock } from "../../src/clock.js";

export interface TempKeyFile {
  dir: string;
  path: string;
  secret: Buffer;
  text: string;
  /** Writes a different valid key file at the same path (a replacement, not a restore). */
  replaceWithAnother(): Buffer;
  remove(): void;
  restore(): void;
  cleanup(): void;
}

export function makeKeyFile(mode = 0o400): TempKeyFile {
  const dir = mkdtempSync(join(tmpdir(), "witan-key-"));
  const path = join(dir, "witan-kek");
  const secret = randomBytes(32);
  const text = formatKeyFile(secret);
  const put = (t: string) => {
    rmSync(path, { force: true });
    writeFileSync(path, t, { mode });
    chmodSync(path, mode);
  };
  put(text);
  return {
    dir,
    path,
    secret,
    text,
    replaceWithAnother() {
      const other = randomBytes(32);
      put(formatKeyFile(other));
      return other;
    },
    remove: () => rmSync(path, { force: true }),
    restore: () => put(text),
    cleanup: () => rmSync(dir, { recursive: true, force: true }),
  };
}

/** A clock the test moves by hand. */
export class ManualClock implements Clock {
  constructor(private at = new Date("2026-12-03T10:00:00Z")) {}
  now(): Date {
    return new Date(this.at);
  }
  advanceMinutes(m: number): void {
    this.at = new Date(this.at.getTime() + m * 60_000);
  }
}
