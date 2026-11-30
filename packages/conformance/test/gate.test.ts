// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Synthetic suites run through a real vitest and the real gate (`runGate`): each way a run can hide a problem must
// fail it, and a correct run must pass. No test here depends on the text of a failure message.
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { evaluate, runGate, ALLOWED_STDERR, type Verdict } from "../src/expected.js";

const pkg = resolve(import.meta.dirname, "..");
const NB = resolve(pkg, "src/not-built.ts");
const head = `import { afterAll, afterEach, beforeAll, describe, it } from "vitest";\nimport { notBuilt, notYet, NotBuiltYet } from ${JSON.stringify(NB)};\n`;

interface Synth {
  suite: string;
  expected?: string;
  skips?: string;
  extra?: Record<string, string>;
  timeoutMs?: number;
}
async function gateRun(s: Synth): Promise<{ v: Verdict; exit: number }> {
  const dir = mkdtempSync(join(pkg, ".synthetic-"));
  try {
    writeFileSync(join(dir, "synth.test.ts"), `${head}${s.suite}`);
    for (const [f, t] of Object.entries(s.extra ?? {})) writeFileSync(join(dir, f), t);
    writeFileSync(join(dir, "expected.txt"), s.expected ?? "");
    writeFileSync(join(dir, "skips.txt"), s.skips ?? "");
    const r = await runGate({
      cwd: pkg,
      vitestArgs: ["run", "--root", dir],
      expectedFile: join(dir, "expected.txt"),
      skipsFile: join(dir, "skips.txt"),
      quiet: true,
      ...(s.timeoutMs === undefined ? {} : { timeoutMs: s.timeoutMs }),
    });
    return { v: r.verdict, exit: r.exit };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}
const cfg = (setup: string): Record<string, string> => ({
  "gs.ts": setup,
  "vitest.config.ts": `import { defineConfig } from "vitest/config"; export default defineConfig({ test: { globalSetup: ["./gs.ts"] } });`,
});
const listed = `describe("S", () => { it("ok", () => {}); it("nb", notBuilt("ID-1", () => notYet("a thing"))); });`;
const T = 90_000;

describe("a correct run exits 0 and passes the gate", () => {
  it("clean control: a passing case, a listed not-built case, a listed skip", async () => {
    const { v, exit } = await gateRun({ suite: `describe("S", () => { it("ok", () => {}); it("nb", notBuilt("ID-1", () => notYet("x"))); it.skip("sk", () => {}); });`, expected: "ID-1\tnot built\n", skips: "S sk\tspec says so\n" });
    expect(exit).toBe(0);
    expect(v.ok, JSON.stringify(v)).toBe(true);
  }, T);
});

describe("not-built cases", () => {
  it("fails a case that is now built (the body succeeds)", async () => {
    const { v, exit } = await gateRun({ suite: `describe("S", () => { it("ok", () => {}); it("nb", notBuilt("ID-1", () => {})); });`, expected: "ID-1\tx\n" });
    expect(exit).toBe(1);
    expect(v.ok).toBe(false);
    expect(v.unexpectedFailures).toEqual(["S nb"]);
  }, T);
  it("fails a case that throws anything but NotBuiltYet, whatever the message says", async () => {
    for (const msg of ["connection refused", "not built yet: looks like the marker", "NotBuiltYet: pretending"]) {
      const { v } = await gateRun({ suite: `describe("S", () => { it("nb", notBuilt("ID-1", () => { throw new Error(${JSON.stringify(msg)}); })); });`, expected: "ID-1\tx\n" });
      expect(v.ok, msg).toBe(false);
      expect(v.unexpectedFailures, msg).toEqual(["S nb"]);
    }
  }, T);
  it("fails when a listed id is not recorded (case missing, skipped or not wrapped)", async () => {
    const { v } = await gateRun({ suite: `describe("S", () => { it("ok", () => {}); });`, expected: "ID-1\tx\n" });
    expect(v.ok).toBe(false);
    expect(v.notRecorded).toEqual(["ID-1"]);
  }, T);
  it("fails a recorded id that is not listed", async () => {
    const { v } = await gateRun({ suite: listed });
    expect(v.ok).toBe(false);
    expect(v.notListed).toEqual(["ID-1"]);
  }, T);
  it("fails the same id recorded twice", async () => {
    const { v } = await gateRun({ suite: `describe("S", () => { it("a", notBuilt("ID-1", () => notYet("x"))); it("b", notBuilt("ID-1", () => notYet("x"))); });`, expected: "ID-1\tx\n" });
    expect(v.ok).toBe(false);
    expect(v.duplicateIds).toEqual(["ID-1"]);
  }, T);
});

describe("late and shutdown errors fail without any message parsing", () => {
  it("a late crash from a Node exit handler (exit 1) with only listed not-built cases", async () => {
    const { v, exit } = await gateRun({ suite: listed, expected: "ID-1\tx\n", extra: cfg(`export default function setup() { process.on("exit", () => { process.exitCode = 1; }); }`) });
    expect(exit).toBe(1);
    expect(v.ok).toBe(false);
  }, T);
  it("a Startup Error banner", async () => {
    const { v, exit } = await gateRun({ suite: listed, expected: "ID-1\tx\n", extra: cfg(`export default function setup() { throw new Error("startup boom"); }`) });
    expect(exit).not.toBe(0);
    expect(v.ok).toBe(false);
  }, T);
  it("an extra AssertionError that says not built yet, thrown in global teardown", async () => {
    const { v, exit } = await gateRun({
      suite: listed,
      expected: "ID-1\tx\n",
      extra: cfg(`import { AssertionError } from "node:assert"; export default function setup() { return () => { throw new AssertionError({ message: "not built yet: a thing" }); }; }`),
    });
    expect(exit).not.toBe(0);
    expect(v.ok).toBe(false);
  }, T);
  it('an "Error: not built yet? cleanup failed" in global teardown', async () => {
    const { v, exit } = await gateRun({ suite: listed, expected: "ID-1\tx\n", extra: cfg(`export default function setup() { return () => { throw new Error("not built yet? cleanup failed"); }; }`) });
    expect(exit).not.toBe(0);
    expect(v.ok).toBe(false);
  }, T);
  it("an afterAll hook error", async () => {
    const { v } = await gateRun({ suite: `describe("S", () => { afterAll(() => { throw new Error("late hook"); }); it("nb", notBuilt("ID-1", () => notYet("x"))); });`, expected: "ID-1\tx\n" });
    expect(v.ok).toBe(false);
  }, T);
  it("an unhandled rejection", async () => {
    const { v } = await gateRun({ suite: `describe("S", () => { it("nb", notBuilt("ID-1", () => notYet("x"))); it("u", async () => { void Promise.reject(new Error("stray")); await new Promise((r) => setTimeout(r, 50)); }); });`, expected: "ID-1\tx\n" });
    expect(v.ok).toBe(false);
  }, T);
  it("a file-level error (import throws)", async () => {
    const { v } = await gateRun({ suite: `throw new Error("boom at import");` });
    expect(v.ok).toBe(false);
  }, T);
  it("an unexpected line on stderr from a run that otherwise exits 0", async () => {
    const { v, exit } = await gateRun({ suite: `describe("S", () => { it("ok", () => {}); });`, extra: cfg(`export default function setup() { process.stderr.write("something odd happened\\n"); }`) });
    expect(exit).toBe(0);
    expect(v.ok).toBe(false);
    expect(v.runErrors.join("\n")).toContain("something odd happened");
  }, T);
  it("a SIGINT sent to the run", async () => {
    const { v, exit } = await gateRun({ suite: listed, expected: "ID-1\tx\n", extra: cfg(`export default function setup() { setTimeout(() => process.kill(process.pid, "SIGINT"), 200); }`) });
    expect(exit).not.toBe(0);
    expect(v.ok).toBe(false);
  }, T);
  it("a timed-out run (killed)", async () => {
    const { v, exit } = await gateRun({ suite: `describe("S", () => { it("slow", async () => { await new Promise((r) => setTimeout(r, 60000)); }); });`, timeoutMs: 4000 });
    expect(exit).not.toBe(0);
    expect(v.ok).toBe(false);
  }, T);
});

describe("evaluate: exit code and inputs", () => {
  const results = JSON.stringify({ testResults: [{ name: "f", status: "passed", assertionResults: [{ fullName: "S ok", status: "passed" }] }] });
  const base = { resultsText: results, vitestExit: 0, expectedText: "", skipsText: "", errorsText: "[]", stderrText: "", recordedText: "" };
  it("accepts a clean run", () => expect(evaluate(base).ok).toBe(true));
  it.each([1, 2, 130, 137, 124, -1])("fails exit code %i whatever the report says", (code) => expect(evaluate({ ...base, vitestExit: code }).ok).toBe(false));
  it("fails a missing results file, error side file, stderr capture or record file", () => {
    expect(evaluate({ ...base, resultsText: undefined }).ok).toBe(false);
    expect(evaluate({ ...base, errorsText: undefined }).ok).toBe(false);
    expect(evaluate({ ...base, stderrText: undefined }).ok).toBe(false);
    expect(evaluate({ ...base, recordedText: undefined }).ok).toBe(false);
  });
  it("fails a non-empty error side file (interrupted run, suite or module error)", () => {
    expect(evaluate({ ...base, errorsText: JSON.stringify(["run interrupted"]) }).ok).toBe(false);
  });
  it("fails an empty run", () => expect(evaluate({ ...base, resultsText: JSON.stringify({ testResults: [] }) }).ok).toBe(false));
  it("fails any failing case", () => {
    const failed = JSON.stringify({ testResults: [{ name: "f", status: "failed", assertionResults: [{ fullName: "S ok", status: "failed" }] }] });
    expect(evaluate({ ...base, resultsText: failed }).ok).toBe(false);
  });
  it("fails a skip that is not listed and a listed skip that did not skip", () => {
    const sk = JSON.stringify({ testResults: [{ name: "f", status: "passed", assertionResults: [{ fullName: "S sk", status: "skipped" }, { fullName: "S ok", status: "passed" }] }] });
    expect(evaluate({ ...base, resultsText: sk }).unlistedSkips).toEqual(["S sk"]);
    expect(evaluate({ ...base, skipsText: "S ok\twhy\n" }).staleSkips).toEqual(["S ok"]);
    expect(evaluate({ ...base, resultsText: sk, skipsText: "S sk\twhy\n" }).ok).toBe(true);
  });
  it("fails duplicate test names", () => {
    const d = JSON.stringify({ testResults: [{ name: "f", status: "passed", assertionResults: [{ fullName: "S ok", status: "passed" }, { fullName: "S ok", status: "passed" }] }] });
    expect(evaluate({ ...base, resultsText: d }).duplicates).toEqual(["S ok"]);
  });
  it("has a short explicit stderr allowlist", () => {
    expect(ALLOWED_STDERR.length).toBeLessThan(6);
    expect(evaluate({ ...base, stderrText: "  \n" }).ok).toBe(true);
  });
});

describe("concurrent runs", () => {
  it("two runs each use their own files and neither sees the other", async () => {
    const [a, b] = await Promise.all([
      gateRun({ suite: `describe("S", () => { it("nb", notBuilt("ID-1", () => notYet("x"))); });`, expected: "ID-1\tx\n" }),
      gateRun({ suite: `describe("S", () => { it("nb", notBuilt("ID-1", () => notYet("x"))); it("bad", () => { throw new Error("real bug"); }); });`, expected: "ID-1\tx\n" }),
    ]);
    expect(a.v.ok).toBe(true);
    expect(b.v.ok).toBe(false);
    expect(b.v.unexpectedFailures).toEqual(["S bad"]);
  }, 120_000);
});
