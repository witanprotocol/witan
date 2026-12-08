// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { parseRestoreArgs } from "../../src/cli/restore.js";
import { parseClientArgs } from "../../src/cli/setup.js";
import { usage } from "../../src/cli/witan.js";

const PACKAGE_DIR = fileURLToPath(new URL("../..", import.meta.url));
const CLI = (name: string): string => fileURLToPath(new URL(`../../src/cli/${name}.ts`, import.meta.url));
/** One argument of this size is more than the 64 KiB a pipe holds and under the 128 KiB Linux allows for one argument. */
const LONG = "a".repeat(120_000);

/**
 * Runs the real CLI (as `node --import tsx <file>`, the way it starts as a main file) with standard error on a pipe that nobody reads for one second, the
 * way a slow `docker exec`, `tee` or supervisor reads it. The shell, not this process, holds the read end, so the pipe has no more room than its own
 * 64 KiB. Returns the exit status of the CLI itself and everything the reader finally received from standard error.
 */
function runWithHeldStderr(file: string, args: string[], env: Record<string, string> = {}): Promise<{ code: number | null; stderr: string }> {
  const script = '"$@" 2>&1 >/dev/null | { sleep 1; cat; }; exit "${PIPESTATUS[0]}"';
  const full = { ...process.env, WITAN_PUBLIC_BASE_URL: "http://localhost:3000", DATABASE_URL: "postgres://u:p@127.0.0.1:1/d", WITAN_KEYRING_DATABASE_URL: "postgres://u:p@127.0.0.1:1/d", ...env };
  return new Promise((resolve, reject) => {
    const child = spawn("bash", ["-c", script, "_", process.execPath, "--import", "tsx", file, ...args], { cwd: PACKAGE_DIR, env: full, stdio: ["ignore", "pipe", "ignore"] });
    const chunks: Buffer[] = [];
    child.stdout.on("data", (d: Buffer) => chunks.push(d));
    child.on("error", reject);
    child.on("close", (code) => resolve({ code, stderr: Buffer.concat(chunks).toString("utf8") }));
  });
}

/** Compares without handing a 120 KB string to the assertion diff. */
function expectWhole(got: string, want: string): void {
  expect(got.length).toBe(want.length);
  expect(got === want).toBe(true);
}

const messageOf = (f: () => unknown): string => {
  try {
    f();
  } catch (e) {
    return (e as Error).message;
  }
  throw new Error("expected a throw");
};

describe("the CLIs keep the whole of a long message and their exit code on a full pipe (BP-54)", () => {
  it("witan: an unknown command with a long name, the usage error of the dispatcher (64)", async () => {
    const r = await runWithHeldStderr(CLI("witan"), [LONG]);
    expectWhole(r.stderr, `witan: unknown command: ${LONG}\n${usage()}\n`);
    expect(r.code).toBe(64);
  }, 30_000);

  it("restore: a long unexpected argument, the usage error of the success path (64)", async () => {
    const r = await runWithHeldStderr(CLI("restore"), [LONG]);
    expectWhole(r.stderr, `${messageOf(() => parseRestoreArgs([LONG]))}\n`);
    expect(r.code).toBe(64);
  }, 30_000);

  it("restore: a long error from the database host, the catch handler (1)", async () => {
    const host = "h".repeat(100_000);
    const r = await runWithHeldStderr(CLI("restore"), ["--backup-time", "2026-01-01T00:00:00Z"], { DATABASE_URL: `postgres://u:p@${host}.invalid:5432/d` });
    expect(r.stderr.endsWith(`${host}.invalid\n`)).toBe(true);
    expect(r.code).toBe(1);
  }, 30_000);

  it("setup: a long unknown argument, the catch handler (1)", async () => {
    const r = await runWithHeldStderr(CLI("setup"), ["client", LONG]);
    expectWhole(r.stderr, `${messageOf(() => parseClientArgs([LONG]))}\n`);
    expect(r.code).toBe(1);
  }, 30_000);
});
