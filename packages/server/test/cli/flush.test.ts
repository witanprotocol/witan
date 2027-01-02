// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { execFileSync, spawn } from "node:child_process";
import { mkdirSync, rmSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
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

const HOLD_SCRIPT = '"$@" 2>&1 >/dev/null | { IFS= read -r -n 1 -d "" first; sleep 0.5; printf %s "$first"; cat; }; exit "${PIPESTATUS[0]}"';

interface Held {
  code: number | null;
  stderr: string;
  /** The timer fired and the whole process group was killed. */
  timedOut: boolean;
  /** Process group of the pipeline: the shell, the command and the reader. */
  group: number | undefined;
}

/**
 * Runs a command with standard error on a pipe whose reader takes the first byte, then waits half a second before it reads on, the way a slow
 * `docker exec`, `tee` or supervisor reads. The shell holds the read end, so the pipe has no room beyond its own 64 KiB. The first byte is the milestone:
 * the command has started writing a message that is larger than the pipe, so what happens next is its exit path, not its start-up time. A CLI that ends
 * with `process.exit` is gone within that half second and the rest of the message with it; one that flushes waits for the reader. The pipeline runs in
 * its own process group (`detached`), so that the timeout kills the shell, the command and the reader together: killing the shell alone would leave
 * the command and the reader holding the pipe. Returns the exit status of the command itself and what the reader received from standard error.
 */
function runHeld(argv: string[], env: Record<string, string>, timeoutMs: number, shell = "bash"): Promise<Held> {
  return new Promise((resolve, reject) => {
    const child = spawn(shell, ["-c", HOLD_SCRIPT, "_", ...argv], { env, stdio: ["ignore", "pipe", "ignore"], detached: true });
    const group = child.pid; // undefined when the shell could not be started
    const killGroup = (): void => {
      // Only a real group: kill(-0) would be the group of the test runner itself.
      if (group === undefined || group <= 0) return;
      try {
        process.kill(-group, "SIGKILL");
      } catch {
        // the group is already gone
      }
    };
    const chunks: Buffer[] = [];
    let timedOut = false;
    const giveUp = setTimeout(() => {
      timedOut = true;
      killGroup();
    }, timeoutMs);
    child.stdout.on("data", (d: Buffer) => chunks.push(d));
    let failed: Error | undefined;
    child.on("error", (e) => {
      failed = e;
      killGroup();
    });
    // Settles on close, which also follows a failed spawn, so that no handler of the case runs after it.
    child.on("close", (code) => {
      clearTimeout(giveUp);
      killGroup(); // no straggler may outlive the case
      if (failed) reject(failed);
      else resolve({ code, stderr: Buffer.concat(chunks).toString("utf8"), timedOut, group });
    });
  });
}

/** A compiled CLI of this package on the held pipe, in an environment that holds only what the CLIs need plus the overrides of the case. */
function runWithHeldStderr(module: string, args: string[], env: Record<string, string> = {}): Promise<Held> {
  const full = {
    PATH: process.env["PATH"] ?? "",
    WITAN_PUBLIC_BASE_URL: "http://localhost:3000",
    DATABASE_URL: "postgres://u:p@127.0.0.1:1/d",
    WITAN_KEYRING_DATABASE_URL: "postgres://u:p@127.0.0.1:1/d",
    ...env,
  };
  return runHeld([process.execPath, join(BUILD_DIR, "cli", `${module}.js`), ...args], full, 25_000);
}

const groupExists = (group: number | undefined): boolean => {
  if (group === undefined || group <= 0) return false;
  try {
    process.kill(-group, 0);
    return true;
  } catch {
    return false;
  }
};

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

describe("the held pipe cleans up after itself (BP-54)", () => {
  it("a command that writes and then hangs is killed with the shell and the reader, and no process of the group is left", async () => {
    const hang = 'process.stderr.write("x"); setInterval(() => {}, 1000);';
    const r = await runHeld([process.execPath, "-e", hang], { PATH: process.env["PATH"] ?? "" }, 1500);
    expect(r.timedOut).toBe(true);
    expect(r.stderr).toBe("x");
    expect(r.group).toBeGreaterThan(0);
    for (let i = 0; i < 40 && groupExists(r.group); i += 1) await new Promise((done) => setTimeout(done, 50)); // zombies go once init reaps them
    expect(groupExists(r.group)).toBe(false);
  }, 15_000);

  it("a shell that cannot start fails the case with the spawn error and signals no process group, least of all the runner's own", async () => {
    const kill = vi.spyOn(process, "kill").mockImplementation(() => true); // a kill(-0) would take the test runner down with it
    try {
      await expect(runHeld(["true"], { PATH: process.env["PATH"] ?? "" }, 1500, "/nonexistent/bash")).rejects.toThrow(/ENOENT/);
      expect(kill).not.toHaveBeenCalled();
    } finally {
      kill.mockRestore();
    }
  }, 15_000);
});

describe("the CLIs keep the whole of a long message and their exit code on a full pipe (BP-54)", () => {
  it("witan: an unknown command with a long name, the usage error of the dispatcher (64)", async () => {
    const r = await runWithHeldStderr("witan", [LONG]);
    expectWhole(r.stderr, `witan: unknown command: ${LONG}\n${usage()}\n`);
    expect(r.code).toBe(64);
  }, 30_000);

  it("witan: a module whose start-up throws a long message, the catch handler of the dispatcher (1)", async () => {
    const origin = `http://x.example/${"o".repeat(110_000)}`;
    const r = await runWithHeldStderr("witan", ["restore", "--backup-time", "2026-01-01T00:00:00Z", "--keep-keyring"], { WITAN_ALLOWED_ORIGINS: origin });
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
    const r = await runWithHeldStderr("restore", ["--backup-time", "2026-01-01T00:00:00Z", "--keep-keyring"], { DATABASE_URL: `postgres://u:p@${host}.invalid:5432/d` });
    expect(r.stderr.length).toBeGreaterThan(PIPE_BYTES);
    expect(r.stderr.endsWith(`${host}.invalid\n`)).toBe(true);
    expect(r.code).toBe(1);
  }, 30_000);

  it("setup: a long unknown argument, the usage error (64)", async () => {
    const r = await runWithHeldStderr("setup", ["client", LONG]);
    expectWhole(r.stderr, `${messageOf(() => parseClientArgs([LONG]))}\n`);
    expect(r.code).toBe(64);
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
