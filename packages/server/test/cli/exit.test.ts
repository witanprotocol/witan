// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

const EXIT_MODULE = fileURLToPath(new URL("../../src/cli/exit.ts", import.meta.url));
const PACKAGE_DIR = fileURLToPath(new URL("../..", import.meta.url));
const LINES = 3000; // about 650 KB: ten pipe buffers

/** Runs a child that writes LINES JSON lines to a pipe and ends through `exitAfterFlush`, read by a reader that stalls after every chunk. */
function runWriter(): Promise<{ code: number | null; stdout: string }> {
  const script = `
    import { exitAfterFlush } from ${JSON.stringify(EXIT_MODULE)};
    for (let i = 0; i < ${String(LINES)}; i++) console.log(JSON.stringify({ i, pad: "x".repeat(200) }));
    console.error("result line");
    exitAfterFlush(3);
  `;
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, ["--import", "tsx", "--input-type=module", "-e", script], { stdio: ["ignore", "pipe", "pipe"], cwd: PACKAGE_DIR });
    let stdout = "";
    child.stdout.on("data", (d: Buffer) => {
      stdout += d.toString("utf8");
      child.stdout.pause(); // a slow reader: the pipe fills up and the child's writes queue
      setTimeout(() => child.stdout.resume(), 2);
    });
    child.stderr.resume();
    child.on("error", reject);
    child.on("close", (code) => resolve({ code, stdout }));
  });
}

describe("exitAfterFlush (BP-53: the audit export arrived cut off)", () => {
  it("delivers every line of a large output to a slow pipe reader before the process ends, with the given exit code", async () => {
    const r = await runWriter();
    const lines = r.stdout.split("\n").filter((l) => l !== "");
    expect(lines).toHaveLength(LINES);
    expect(() => lines.forEach((l) => JSON.parse(l) as unknown)).not.toThrow();
    expect(r.code).toBe(3);
  }, 60_000);
});
