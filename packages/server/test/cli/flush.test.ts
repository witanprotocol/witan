// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { execFileSync, spawn } from "node:child_process";
import { mkdirSync, rmSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { parseReenableArgs } from "../../src/cli/reenable.js";
import { parseRestoreArgs } from "../../src/cli/restore.js";
import { parseClientArgs } from "../../src/cli/setup.js";
import { usage } from "../../src/cli/witan.js";

const PACKAGE_DIR = fileURLToPath(new URL("../..", import.meta.url));
/** The compiled CLIs, as the image ships them. Under node_modules (ignored by git) so that `pg` and the other packages resolve from here. */
const BUILD_DIR = join(PACKAGE_DIR, "node_modules", ".cache", `flush-test-${String(process.pid)}`);
const PIPE_BYTES = 65_536;
/** One argument of this size is more than the 64 KiB a pipe holds and under the 128 KiB Linux allows for one argument or one environment string. */
const LONG = "a".repeat(120_000);

beforeAll(() => {
  mkdirSync(BUILD_DIR, { recursive: true });
  // Not through tsx: tsx starts an esbuild child that shares standard error and makes it blocking, so a `process.exit` would lose nothing there.
  execFileSync(join(PACKAGE_DIR, "..", "..", "node_modules", ".bin", "tsc"),["-p", "tsconfig.build.json", "--outDir", BUILD_DIR], { cwd: PACKAGE_DIR, stdio: "pipe" });
}, 120_000);

afterAll(() => rmSync(BUILD_DIR, { recursive: true, force: true }));

/**
 * Runs a compiled CLI with standard error on a pipe whose reader takes the first byte, then waits half a second before it reads on, the way a slow
 * `docker exec`, `tee` or supervisor reads. The shell holds the read end, so the pipe has no room beyond its own 64 KiB. The first byte is the milestone:
 * the CLI has started writing a message that is larger than the pipe, so what happens next is its exit path, not its start-up time. A CLI that ends with
 * `process.exit` is gone within that half second and the rest of the message with it; one that flushes waits for the reader. The environment holds only
 * what the CLIs need, plus the overrides of the case. Returns the exit status of the CLI itself and what the reader received from standard error.
 */
function runWithHeldStderr(module: string, args: string[], env: Record<string, string> = {}): Promise<{ code: number | null; stderr: string }> {
  const script = '"$@" 2>&1 >/dev/null | { IFS= read -r -n 1 -d "" first; sleep 0.5; printf %s "$first"; cat; }; exit "${PIPESTATUS[0]}"';
  const full = {
    PATH: process.env["PATH"] ?? "",
    WITAN_PUBLIC_BASE_URL: "http://localhost:3000",
    DATABASE_URL: "postgres://u:p@127.0.0.1:1/d",
    WITAN_KEYRING_DATABASE_URL: "postgres://u:p@127.0.0.1:1/d",
    ...env,
  };
  return new Promise((resolve, reject) => {
    const child = spawn("bash", ["-c", script, "_", process.execPath, join(BUILD_DIR, "cli", `${module}.js`), ...args], { env: full, stdio: ["ignore", "pipe", "ignore"] });
    const chunks: Buffer[] = [];
    const giveUp = setTimeout(() => child.kill("SIGKILL"), 25_000); // a CLI that never ends must not leave a process behind
    child.stdout.on("data", (d: Buffer) => chunks.push(d));
    child.on("error", reject);
    child.on("close", (code) => {
      clearTimeout(giveUp);
      resolve({ code, stderr: Buffer.concat(chunks).toString("utf8") });
    });
  });
}

/** The whole message must have arrived. Compares without handing a 120 KB string to the assertion diff. */
function expectWhole(got: string, want: string): void {
  expect(want.length, "the case writes more than a pipe holds").toBeGreaterThan(PIPE_BYTES);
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
    const r = await runWithHeldStderr("witan", [LONG]);
    expectWhole(r.stderr, `witan: unknown command: ${LONG}\n${usage()}\n`);
    expect(r.code).toBe(64);
  }, 30_000);

  it("witan: a module whose start-up throws a long message, the catch handler of the dispatcher (1)", async () => {
    const origin = `http://x.example/${"o".repeat(110_000)}`;
    const r = await runWithHeldStderr("witan", ["restore", "--backup-time", "2026-01-01T00:00:00Z"], { WITAN_ALLOWED_ORIGINS: origin });
    expectWhole(r.stderr, `WITAN_ALLOWED_ORIGINS entry "${origin}" must be a bare origin\n`);
    expect(r.code).toBe(1);
  }, 30_000);

  it("restore: a long unexpected argument, the usage error of the success path (64)", async () => {
    const r = await runWithHeldStderr("restore", [LONG]);
    expectWhole(r.stderr, `${messageOf(() => parseRestoreArgs([LONG]))}\n`);
    expect(r.code).toBe(64);
  }, 30_000);

  it("restore: a long error from the database host, the catch handler (1)", async () => {
    const host = "h".repeat(100_000);
    const r = await runWithHeldStderr("restore", ["--backup-time", "2026-01-01T00:00:00Z"], { DATABASE_URL: `postgres://u:p@${host}.invalid:5432/d` });
    expect(r.stderr.length).toBeGreaterThan(PIPE_BYTES);
    expect(r.stderr.endsWith(`${host}.invalid\n`)).toBe(true);
    expect(r.code).toBe(1);
  }, 30_000);

  it("setup: a long unknown argument, the catch handler (1)", async () => {
    const r = await runWithHeldStderr("setup", ["client", LONG]);
    expectWhole(r.stderr, `${messageOf(() => parseClientArgs([LONG]))}\n`);
    expect(r.code).toBe(1);
  }, 30_000);

  it("reenable: a long malformed option, the usage error (64)", async () => {
    const r = await runWithHeldStderr("reenable", [`--${LONG}`]);
    expectWhole(r.stderr, `${messageOf(() => parseReenableArgs([`--${LONG}`]))}\n`);
    expect(r.code).toBe(64);
  }, 30_000);

  it("kek-init: a long key file path it cannot look at, the refusal (1)", async () => {
    const path = `/${"k".repeat(120_000)}`;
    const r = await runWithHeldStderr("kek-init", [], { WITAN_KEK_FILE: path });
    expectWhole(r.stderr, `kek-init: cannot look at ${path}\n`);
    expect(r.code).toBe(1);
  }, 30_000);
});
