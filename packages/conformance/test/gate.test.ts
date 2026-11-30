// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Synthetic suites run through a real vitest and the real gate (`runGate`): each way a run can hide a problem must
// fail it, and a correct run must pass. No test here depends on the text of a failure message.
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { evaluate, runGate, ALLOWED_STDERR, type Verdict } from "../src/expected.js";

const pkg = resolve(import.meta.dirname, "..");
const NB = resolve(pkg, "src/not-built.ts");
const head = `import { afterAll, afterEach, beforeAll, describe, it } from "vitest";\nimport { notBuilt } from ${JSON.stringify(NB)};\n`;

interface Synth {
  suite: string;
  expected?: string;
  skips?: string;
  /** cases.txt; default: every case the suite collects (so a test only states it when it tests the manifest). */
  cases?: string;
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
    let cases = s.cases;
    if (cases === undefined) {
      try {
        const out = execFileSync(join(pkg, "node_modules/.bin/vitest"), ["list", "--root", dir, "--json"], { cwd: pkg, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] });
        cases = (JSON.parse(out) as { name: string; file: string }[]).map((t) => t.name.replaceAll(" > ", " ")).join("\n");
      } catch {
        cases = "";
      }
    }
    writeFileSync(join(dir, "cases.txt"), cases);
    const r = await runGate({
      cwd: pkg,
      vitestArgs: ["run", "--root", dir],
      expectedFile: join(dir, "expected.txt"),
      skipsFile: join(dir, "skips.txt"),
      casesFile: join(dir, "cases.txt"),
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
const listed = `describe("S", () => { it("ok", () => {}); it("nb", notBuilt("TC-T-001", "a thing")); });`;
const T = 90_000;

describe("a correct run exits 0 and passes the gate", () => {
  it("clean control: a passing case, a listed not-built case, a listed skip", async () => {
    const { v, exit } = await gateRun({ suite: `describe("S", () => { it("ok", () => {}); it("nb", notBuilt("TC-T-001", "x")); it.skip("sk", () => {}); });`, expected: "TC-T-001\tS nb\tnot built\n", skips: "S sk\tspec says so\n", cases: "S ok\nS nb\nS sk" });
    expect(exit).toBe(0);
    expect(v.ok, JSON.stringify(v)).toBe(true);
  }, T);
});

describe("not-built cases", () => {
  const rec = (o: object): string => `${JSON.stringify(o)}\n`;
  it("fails when a listed pair is not recorded (case missing, skipped or turned into a real test)", async () => {
    const { v } = await gateRun({ suite: `describe("S", () => { it("nb", () => {}); });`, expected: "TC-T-001\tS nb\tx\n" });
    expect(v.ok).toBe(false);
    expect(v.notRecorded).toEqual(["TC-T-001 | S nb"]);
  }, T);
  it("fails a recorded pair that is not listed", async () => {
    const { v } = await gateRun({ suite: `describe("S", () => { it("nb", notBuilt("TC-T-001", "x")); });` });
    expect(v.ok).toBe(false);
    expect(v.notListed).toEqual(["TC-T-001 | S nb"]);
  }, T);
  it("fails an id recorded by the wrong test (the list names another test)", async () => {
    const { v } = await gateRun({ suite: `describe("S", () => { it("nb", notBuilt("TC-T-001", "x")); it("other", () => {}); });`, expected: "TC-T-001\tS other\tx\n" });
    expect(v.ok).toBe(false);
    expect(v.notRecorded).toEqual(["TC-T-001 | S other"]);
    expect(v.notListed).toEqual(["TC-T-001 | S nb"]);
  }, T);
  it("fails the same test name recorded twice", async () => {
    const { v } = await gateRun({ suite: `describe("S", () => { it("nb", notBuilt("TC-T-001", "x")); }); describe("S", () => { it("nb", notBuilt("TC-T-001", "x")); });`, expected: "TC-T-001\tS nb\tx\n" });
    expect(v.ok).toBe(false);
  }, T);
  it("fails an id with a newline: the declaration is refused, so the file errors", async () => {
    const { v, exit } = await gateRun({ suite: `describe("S", () => { it("nb", notBuilt("TC-T-001\\nTC-T-002", "x")); });` });
    expect(exit).not.toBe(0);
    expect(v.ok).toBe(false);
  }, T);
  it("rejects a forged record: bad id, newline in the id, unknown fields, record naming no case", () => {
    const results = JSON.stringify({ testResults: [{ name: "f", status: "passed", assertionResults: [{ fullName: "S ok", status: "skipped" }] }] });
    const base = { resultsText: results, vitestExit: 0, expectedText: "TC-T-001\tS ok\tx\n", skipsText: "", errorsText: "[]", stderrText: "", casesText: "S ok\n" };
    expect(evaluate({ ...base, recordedText: rec({ id: "TC-T-001", name: "S ok" }) }).ok).toBe(true);
    for (const bad of [rec({ id: "ID-1", name: "S ok" }), rec({ id: "TC-T-001\nTC-T-002", name: "S ok" }), rec({ id: "TC-T-001", name: "S gone" }), "not json\n", rec({ id: 1, name: "S ok" })]) {
      const v = evaluate({ ...base, recordedText: bad });
      expect(v.ok, bad).toBe(false);
    }
    expect(evaluate({ ...base, expectedText: "ID-1\tS ok\tx\n", recordedText: "" }).badRecords).toHaveLength(1);
  });
});

describe("a not-built case reads as not built, never as passed", () => {
  it("ends skipped with the note in the raw vitest output, and the gate counts it", async () => {
    const dir = mkdtempSync(join(pkg, ".synthetic-"));
    try {
      writeFileSync(join(dir, "synth.test.ts"), `${head}describe("S", () => { it("nb", notBuilt("TC-T-001", "sign-in throttling")); });`);
      const rf = join(dir, "rec.txt");
      writeFileSync(rf, "");
      execFileSync(join(pkg, "node_modules/.bin/vitest"), ["run", "--root", dir, "--reporter=json", `--outputFile.json=${join(dir, "out.json")}`], { cwd: pkg, encoding: "utf8", env: { ...process.env, WITAN_NOTBUILT_FILE: rf }, stdio: ["ignore", "ignore", "ignore"] });
      const text = readFileSync(join(dir, "out.json"), "utf8");
      const j = JSON.parse(text) as { numPassedTests: number; numPendingTests: number; testResults: { assertionResults: { status: string; meta: { notBuilt?: string } }[] }[] };
      expect(j.numPassedTests).toBe(0);
      expect(j.numPendingTests).toBe(1);
      expect(j.testResults[0]?.assertionResults[0]?.status).toBe("skipped");
      expect(j.testResults[0]?.assertionResults[0]?.meta.notBuilt).toBe("not built yet: sign-in throttling");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }, T);
  it("fails a recorded pair whose case ended passed (a recorder that did not skip)", () => {
    const results = JSON.stringify({ testResults: [{ name: "f", status: "passed", assertionResults: [{ fullName: "S ok", status: "passed" }] }] });
    const v = evaluate({ resultsText: results, vitestExit: 0, expectedText: "TC-T-001\tS ok\tx\n", skipsText: "", errorsText: "[]", stderrText: "", casesText: "S ok\n", recordedText: `${JSON.stringify({ id: "TC-T-001", name: "S ok" })}\n` });
    expect(v.ok).toBe(false);
    expect(v.badRecords).toHaveLength(1);
  });
  it("fails a skip that no notBuilt recorded and no list allows", () => {
    const results = JSON.stringify({ testResults: [{ name: "f", status: "passed", assertionResults: [{ fullName: "S ok", status: "skipped" }] }] });
    const v = evaluate({ resultsText: results, vitestExit: 0, expectedText: "", skipsText: "", errorsText: "[]", stderrText: "", casesText: "S ok\n", recordedText: "" });
    expect(v.unlistedSkips).toEqual(["S ok"]);
    expect(v.ok).toBe(false);
  });
});

describe("cases.txt manifest", () => {
  it("fails a listed case that was not collected, and a collected case that is not listed", async () => {
    const { v } = await gateRun({ suite: `describe("S", () => { it("ok", () => {}); it("extra", () => {}); });`, cases: "S ok\nS gone" });
    expect(v.ok).toBe(false);
    expect(v.missingCases).toEqual(["S gone"]);
    expect(v.unlistedCases).toEqual(["S extra"]);
  }, T);
});

describe("late and shutdown errors fail without any message parsing", () => {
  it("a late crash from a Node exit handler (exit 1) with only listed not-built cases", async () => {
    const { v, exit } = await gateRun({ suite: listed, expected: "TC-T-001\tS nb\tx\n", extra: cfg(`export default function setup() { process.on("exit", () => { process.exitCode = 1; }); }`) });
    expect(exit).toBe(1);
    expect(v.ok).toBe(false);
  }, T);
  it("a Startup Error banner", async () => {
    const { v, exit } = await gateRun({ suite: listed, expected: "TC-T-001\tS nb\tx\n", extra: cfg(`export default function setup() { throw new Error("startup boom"); }`) });
    expect(exit).not.toBe(0);
    expect(v.ok).toBe(false);
  }, T);
  it("an extra AssertionError that says not built yet, thrown in global teardown", async () => {
    const { v, exit } = await gateRun({
      suite: listed,
      expected: "TC-T-001\tS nb\tx\n",
      extra: cfg(`import { AssertionError } from "node:assert"; export default function setup() { return () => { throw new AssertionError({ message: "not built yet: a thing" }); }; }`),
    });
    expect(exit).not.toBe(0);
    expect(v.ok).toBe(false);
  }, T);
  it('an "Error: not built yet? cleanup failed" in global teardown', async () => {
    const { v, exit } = await gateRun({ suite: listed, expected: "TC-T-001\tS nb\tx\n", extra: cfg(`export default function setup() { return () => { throw new Error("not built yet? cleanup failed"); }; }`) });
    expect(exit).not.toBe(0);
    expect(v.ok).toBe(false);
  }, T);
  it("an afterAll hook error", async () => {
    const { v } = await gateRun({ suite: `describe("S", () => { afterAll(() => { throw new Error("late hook"); }); it("nb", notBuilt("TC-T-001", "x")); });`, expected: "TC-T-001\tS nb\tx\n" });
    expect(v.ok).toBe(false);
  }, T);
  it("an unhandled rejection", async () => {
    const { v } = await gateRun({ suite: `describe("S", () => { it("nb", notBuilt("TC-T-001", "x")); it("u", async () => { void Promise.reject(new Error("stray")); await new Promise((r) => setTimeout(r, 50)); }); });`, expected: "TC-T-001\tS nb\tx\n" });
    expect(v.ok).toBe(false);
  }, T);
  it("a file-level error (import throws)", async () => {
    const { v } = await gateRun({ suite: `throw new Error("boom at import");`, cases: "" });
    expect(v.ok).toBe(false);
  }, T);
  it("an unexpected line on stderr from a run that otherwise exits 0", async () => {
    const { v, exit } = await gateRun({ suite: `describe("S", () => { it("ok", () => {}); });`, extra: cfg(`export default function setup() { process.stderr.write("something odd happened\\n"); }`) });
    expect(exit).toBe(0);
    expect(v.ok).toBe(false);
    expect(v.runErrors.join("\n")).toContain("something odd happened");
  }, T);
  it("a SIGINT sent to the run", async () => {
    const { v, exit } = await gateRun({ suite: listed, expected: "TC-T-001\tS nb\tx\n", extra: cfg(`export default function setup() { setTimeout(() => process.kill(process.pid, "SIGINT"), 200); }`) });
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
  const base = { resultsText: results, vitestExit: 0, expectedText: "", skipsText: "", errorsText: "[]", stderrText: "", recordedText: "", casesText: "S ok\n" };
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
    const base2 = { ...base, casesText: "S ok\nS sk\n" };
    expect(evaluate({ ...base2, resultsText: sk }).unlistedSkips).toEqual(["S sk"]);
    expect(evaluate({ ...base, skipsText: "S ok\twhy\n" }).staleSkips).toEqual(["S ok"]);
    expect(evaluate({ ...base2, resultsText: sk, skipsText: "S sk\twhy\n" }).ok).toBe(true);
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
      gateRun({ suite: `describe("S", () => { it("nb", notBuilt("TC-T-001", "x")); });`, expected: "TC-T-001\tS nb\tx\n" }),
      gateRun({ suite: `describe("S", () => { it("nb", notBuilt("TC-T-001", "x")); it("bad", () => { throw new Error("real bug"); }); });`, expected: "TC-T-001\tS nb\tx\n" }),
    ]);
    expect(a.v.ok).toBe(true);
    expect(b.v.ok).toBe(false);
    expect(b.v.unexpectedFailures).toEqual(["S bad"]);
  }, 120_000);
});
