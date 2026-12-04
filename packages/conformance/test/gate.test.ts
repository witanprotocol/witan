// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Synthetic suites run through a real vitest and the real gate (`runGate`): each way a run can hide a problem must
// fail it, and a correct run must pass. No test here depends on the text of a failure message.
import { execFileSync, spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { evaluate, parseVitestJson, runGate, ALLOWED_STDERR, type Verdict } from "../src/expected.js";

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
      // a throwaway run to learn the case names (`vitest list` leaves todo cases out)
      spawnSync(join(pkg, "node_modules/.bin/vitest"), ["run", "--root", dir, "--reporter=json", `--outputFile.json=${join(dir, "names.json")}`], { cwd: pkg, encoding: "utf8", env: { ...process.env, WITAN_NOTBUILT_FILE: join(dir, "list-records.txt") }, stdio: "ignore", timeout: 30_000 });
      try {
        cases = parseVitestJson(readFileSync(join(dir, "names.json"), "utf8")).results.map((r) => r.fullName).join("\n");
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
const listed = `describe("S", () => { it("ok", () => {}); notBuilt("TC-T-001", "a thing"); });`;
const T = 90_000;

describe("a correct run exits 0 and passes the gate", () => {
  it("clean control: a passing case, a listed not-built case, a listed skip", async () => {
    const { v, exit } = await gateRun({ suite: `describe("S", () => { it("ok", () => {}); notBuilt("TC-T-001", "x"); it.skip("sk", () => {}); });`, expected: "TC-T-001\tS TC-T-001 [not built yet: x]\tnot built\n", skips: "S sk\tspec says so\n", cases: "S ok\nS TC-T-001 [not built yet: x]\nS sk" });
    expect(exit).toBe(0);
    expect(v.ok, JSON.stringify(v)).toBe(true);
  }, T);
});

describe("not-built cases", () => {
  const rec = (o: object): string => `${JSON.stringify(o)}\n`;
  it("fails when a listed pair is not recorded (case missing, skipped or turned into a real test)", async () => {
    const { v } = await gateRun({ suite: `describe("S", () => { it("nb", () => {}); });`, expected: "TC-T-001\tS TC-T-001 [not built yet: x]\tx\n" });
    expect(v.ok).toBe(false);
    expect(v.notRecorded).toEqual(["TC-T-001 | S TC-T-001 [not built yet: x]"]);
  }, T);
  it("fails a recorded pair that is not listed", async () => {
    const { v } = await gateRun({ suite: `describe("S", () => { notBuilt("TC-T-001", "x"); });` });
    expect(v.ok).toBe(false);
    expect(v.notListed).toEqual(["TC-T-001 | S TC-T-001 [not built yet: x]"]);
  }, T);
  it("fails an id listed against another test's name", async () => {
    const { v } = await gateRun({ suite: `describe("S", () => { notBuilt("TC-T-001", "x"); it("other", () => {}); });`, expected: "TC-T-001\tS other\tx\n" });
    expect(v.ok).toBe(false);
    expect(v.notRecorded).toEqual(["TC-T-001 | S other"]);
    expect(v.notListed).toEqual(["TC-T-001 | S TC-T-001 [not built yet: x]"]);
  }, T);
  it("fails the same test name recorded twice", async () => {
    const { v } = await gateRun({ suite: `describe("S", () => { notBuilt("TC-T-001", "x"); }); describe("S", () => { notBuilt("TC-T-001", "x"); });`, expected: "TC-T-001\tS TC-T-001 [not built yet: x]\tx\n" });
    expect(v.ok).toBe(false);
  }, T);
  it("fails an id with a newline: the declaration is refused, so the file errors", async () => {
    const { v, exit } = await gateRun({ suite: `describe("S", () => { notBuilt("TC-T-001\\nTC-T-002", "x"); });` });
    expect(exit).not.toBe(0);
    expect(v.ok).toBe(false);
  }, T);
  it("rejects a forged record: bad id, newline in the id or title, unknown case, a case that did not end todo", () => {
    const todo = JSON.stringify({ testResults: [{ name: "f", status: "passed", assertionResults: [{ fullName: "S TC-T-001 [not built yet: x]", status: "todo" }] }] });
    const base = { resultsText: todo, vitestExit: 0, expectedText: "TC-T-001\tS TC-T-001 [not built yet: x]\tx\n", skipsText: "", errorsText: "[]", stderrText: "", casesText: "S TC-T-001 [not built yet: x]\n" };
    const good = { id: "TC-T-001", title: "TC-T-001 [not built yet: x]" };
    expect(evaluate({ ...base, recordedText: rec(good) }).ok).toBe(true);
    for (const bad of [rec({ ...good, id: "ID-1" }), rec({ ...good, id: "TC-T-001\nTC-T-002" }), rec({ ...good, title: "gone" }), rec({ ...good, title: "a\nb" }), "not json\n", rec({ id: 1, title: "x" })]) {
      const v = evaluate({ ...base, recordedText: bad });
      expect(v.ok, bad).toBe(false);
    }
    for (const status of ["passed", "failed", "skipped"]) {
      const r = JSON.stringify({ testResults: [{ name: "f", status: "passed", assertionResults: [{ fullName: "S TC-T-001 [not built yet: x]", status }] }] });
      const v = evaluate({ ...base, resultsText: r, recordedText: rec(good) });
      expect(v.ok, status).toBe(false);
      expect(v.badRecords, status).toHaveLength(1);
    }
    expect(evaluate({ ...base, expectedText: "ID-1\tS ok\tx\n", recordedText: "" }).badRecords).toHaveLength(1);
  });
});

describe("a not-built case reads as not built, never as passed", () => {
  it("is a todo in the raw vitest output and the results, with the note in its name; the gate counts it", async () => {
    const dir = mkdtempSync(join(pkg, ".synthetic-"));
    try {
      writeFileSync(join(dir, "synth.test.ts"), `${head}describe("S", () => { notBuilt("TC-T-001", "sign-in throttling"); });`);
      const rf = join(dir, "rec.txt");
      writeFileSync(rf, "");
      const run = (args: string[]): string => execFileSync(join(pkg, "node_modules/.bin/vitest"), ["run", "--root", dir, ...args], { cwd: pkg, encoding: "utf8", env: { ...process.env, WITAN_NOTBUILT_FILE: rf }, stdio: ["ignore", "pipe", "ignore"] });
      const verbose = run(["--reporter=verbose"]);
      expect(verbose).toContain("TC-T-001 [not built yet: sign-in throttling]");
      expect(verbose).toMatch(/1 todo/);
      expect(verbose).not.toMatch(/1 passed/);
      run(["--reporter=json", `--outputFile.json=${join(dir, "out.json")}`]);
      const j = JSON.parse(readFileSync(join(dir, "out.json"), "utf8")) as { numPassedTests: number; numTodoTests: number; testResults: { assertionResults: { status: string; fullName: string }[] }[] };
      expect(j.numPassedTests).toBe(0);
      expect(j.numTodoTests).toBe(1);
      expect(j.testResults[0]?.assertionResults[0]).toMatchObject({ status: "todo", fullName: "S TC-T-001 [not built yet: sign-in throttling]" });
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }, T);
  it("fails a recorded case whose name ended passed (a real test under that name)", () => {
    const results = JSON.stringify({ testResults: [{ name: "f", status: "passed", assertionResults: [{ fullName: "S TC-T-001 [not built yet: x]", status: "passed" }] }] });
    const v = evaluate({ resultsText: results, vitestExit: 0, expectedText: "TC-T-001\tS TC-T-001 [not built yet: x]\tx\n", skipsText: "", errorsText: "[]", stderrText: "", casesText: "S TC-T-001 [not built yet: x]\n", recordedText: `${JSON.stringify({ id: "TC-T-001", title: "TC-T-001 [not built yet: x]" })}\n` });
    expect(v.ok).toBe(false);
    expect(v.badRecords).toHaveLength(1);
  });
  it("fails a todo that no notBuilt recorded (an it.todo written by hand)", async () => {
    const { v } = await gateRun({ suite: `describe("S", () => { it("ok", () => {}); it.todo("sneaky"); });` });
    expect(v.ok).toBe(false);
    expect(v.unlistedSkips).toEqual(["S sneaky"]);
  }, T);
  it("fails a known skip that is a todo", () => {
    const r = JSON.stringify({ testResults: [{ name: "f", status: "passed", assertionResults: [{ fullName: "S ok", status: "todo" }] }] });
    expect(evaluate({ resultsText: r, vitestExit: 0, expectedText: "", skipsText: "S ok\twhy\n", errorsText: "[]", stderrText: "", casesText: "S ok\n", recordedText: "" }).staleSkips).toEqual(["S ok"]);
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

describe("cases that must run exactly once", () => {
  const ran = (names: string[]): string => JSON.stringify({ numTotalTests: names.length, testResults: [{ name: "f.ts", status: "passed", assertionResults: names.map((n) => ({ fullName: n, status: "passed", title: n })) }] });
  const verdict = (names: string[]): Verdict => evaluate({ resultsText: ran(names), vitestExit: 0, expectedText: "", skipsText: "", errorsText: "[]", stderrText: "", casesText: names.join("\n"), recordedText: "", exactlyOnce: ["TC-LEAK-012"] });
  it("passes one run, fails none and fails two", () => {
    expect(verdict(["D5 TC-LEAK-012 counts"]).notOnce).toEqual([]);
    expect(verdict(["D1 other"]).notOnce).toHaveLength(1);
    expect(verdict(["D5 TC-LEAK-012 counts", "D1 TC-LEAK-012 again"]).notOnce).toHaveLength(1);
    expect(verdict(["D5 TC-LEAK-012 counts", "D1 TC-LEAK-012 again"]).ok).toBe(false);
  });
});

describe("late and shutdown errors fail without any message parsing", () => {
  it("a late crash from a Node exit handler (exit 1) with only listed not-built cases", async () => {
    const { v, exit } = await gateRun({ suite: listed, expected: "TC-T-001\tS TC-T-001 [not built yet: x]\tx\n", extra: cfg(`export default function setup() { process.on("exit", () => { process.exitCode = 1; }); }`) });
    expect(exit).toBe(1);
    expect(v.ok).toBe(false);
  }, T);
  it("a Startup Error banner", async () => {
    const { v, exit } = await gateRun({ suite: listed, expected: "TC-T-001\tS TC-T-001 [not built yet: x]\tx\n", extra: cfg(`export default function setup() { throw new Error("startup boom"); }`) });
    expect(exit).not.toBe(0);
    expect(v.ok).toBe(false);
  }, T);
  it("an extra AssertionError that says not built yet, thrown in global teardown", async () => {
    const { v, exit } = await gateRun({
      suite: listed,
      expected: "TC-T-001\tS TC-T-001 [not built yet: x]\tx\n",
      extra: cfg(`import { AssertionError } from "node:assert"; export default function setup() { return () => { throw new AssertionError({ message: "not built yet: a thing" }); }; }`),
    });
    expect(exit).not.toBe(0);
    expect(v.ok).toBe(false);
  }, T);
  it('an "Error: not built yet? cleanup failed" in global teardown', async () => {
    const { v, exit } = await gateRun({ suite: listed, expected: "TC-T-001\tS TC-T-001 [not built yet: x]\tx\n", extra: cfg(`export default function setup() { return () => { throw new Error("not built yet? cleanup failed"); }; }`) });
    expect(exit).not.toBe(0);
    expect(v.ok).toBe(false);
  }, T);
  it("an afterAll hook error", async () => {
    const { v } = await gateRun({ suite: `describe("S", () => { afterAll(() => { throw new Error("late hook"); }); it("ok", () => {}); notBuilt("TC-T-001", "x"); });`, expected: "TC-T-001\tS TC-T-001 [not built yet: x]\tx\n" });
    expect(v.ok).toBe(false);
  }, T);
  it("an unhandled rejection", async () => {
    const { v } = await gateRun({ suite: `describe("S", () => { notBuilt("TC-T-001", "x"); it("u", async () => { void Promise.reject(new Error("stray")); await new Promise((r) => setTimeout(r, 50)); }); });`, expected: "TC-T-001\tS TC-T-001 [not built yet: x]\tx\n" });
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
    const { v, exit } = await gateRun({ suite: listed, expected: "TC-T-001\tS TC-T-001 [not built yet: x]\tx\n", extra: cfg(`export default function setup() { setTimeout(() => process.kill(process.pid, "SIGINT"), 200); }`) });
    expect(exit).not.toBe(0);
    expect(v.ok).toBe(false);
  }, T);
  it("a timed-out run (killed)", async () => {
    const { v, exit } = await gateRun({ suite: `describe("S", () => { it("slow", async () => { await new Promise((r) => setTimeout(r, 60000)); }); });`, cases: "S slow", timeoutMs: 4000 });
    expect(exit).not.toBe(0);
    expect(v.ok).toBe(false);
  }, T);
});

describe("no test body can hide behind a not-built name", () => {
  const exp = "TC-T-001\tS TC-T-001 [not built yet: x]\tx\n";
  const forms: [string, string][] = [
    ["expect.soft then notBuilt (Remy)", `import { expect } from "vitest"; describe("S", () => { it("a", () => { expect.soft(1).toBe(2); notBuilt("TC-T-001", "x"); }); });`],
    ["try/catch around notBuilt (Remy)", `describe("S", () => { it("a", () => { try { notBuilt("TC-T-001", "x"); } catch { /* swallowed */ } throw new Error("real failure"); }); });`],
    ["a passing assertion then notBuilt (Remy)", `import { expect } from "vitest"; describe("S", () => { it("a", () => { expect(1).toBe(1); notBuilt("TC-T-001", "x"); }); });`],
    ["finally (Rex, Sol)", `describe("S", () => { it("a", () => { try { throw new Error("real failure"); } finally { notBuilt("TC-T-001", "x"); } }); });`],
  ];
  it.each(forms)("notBuilt inside a running test throws and the gate fails: %s", async (_n, suite) => {
    const { v, exit } = await gateRun({ suite });
    expect(exit).not.toBe(0);
    expect(v.ok).toBe(false);
  }, T);
  it("a failing afterEach next to a not-built case fails the run and the case stays todo", async () => {
    const { v, exit } = await gateRun({ suite: `describe("S", () => { afterEach(() => { throw new Error("hook bug"); }); it("real", () => {}); notBuilt("TC-T-001", "x"); });`, expected: exp });
    expect(exit).not.toBe(0);
    expect(v.ok).toBe(false);
    expect(v.unexpectedFailures).toEqual(["S real"]);
    expect(v.outstanding).toHaveLength(1);
  }, T);
  it("a retried test that passed on its second attempt is reported", async () => {
    const { v, exit } = await gateRun({
      suite: `let n = 0; describe("S", () => { it("flaky", () => { n += 1; if (n === 1) throw new Error("first attempt failed"); }); notBuilt("TC-T-001", "x"); });`,
      expected: exp,
      extra: { "vitest.config.ts": `import { defineConfig } from "vitest/config"; export default defineConfig({ test: { retry: 1 } });` },
    });
    expect(exit).toBe(0);
    expect(v.ok).toBe(false);
    expect(v.runErrors.join("\n")).toMatch(/flaky/);
  }, T);
  it("a soft assertion failure on a test that otherwise ends passed is reported", async () => {
    const { v } = await gateRun({ suite: `import { expect } from "vitest"; describe("S", () => { it("soft", () => { expect.soft(1).toBe(2); }); notBuilt("TC-T-001", "x"); });`, expected: exp });
    expect(v.ok).toBe(false);
  }, T);
});

describe("modifiers that invert or waive a result fail the gate (Rex, Sol)", () => {
  it("it.fails on a body that throws: reads passed, the reporter fails the run", async () => {
    const { v } = await gateRun({ suite: `describe("S", () => { it.fails("inv", () => { throw new Error("real failure"); }); });` });
    expect(v.ok).toBe(false);
    expect(v.runErrors.join("\n")).toMatch(/fails/);
  }, T);
  it("it.only: the other cases would be silently skipped, the run refuses it", async () => {
    const { v } = await gateRun({ suite: `describe("S", () => { it.only("a", () => {}); it("b", () => {}); });`, cases: "S a\nS b" });
    expect(v.ok).toBe(false);
    expect(v.fileErrors.length + v.runErrors.length).toBeGreaterThan(0);
  }, T);
  it("a known skip with a failing afterEach: the hook error sits in the attempts, the gate fails", async () => {
    const { v } = await gateRun({ suite: `describe("S", () => { afterEach(() => { throw new Error("hook bug"); }); it("sk", (ctx) => { ctx.skip(); }); });`, skips: "S sk\twhy\n" });
    expect(v.ok).toBe(false);
    expect(v.runErrors.join("\n")).toMatch(/hook bug/);
  }, T);
});

describe("a skip that no declaration made fails the gate (Rex)", () => {
  it("ctx.skip() in a finally erases a failed assertion: the reporter fails the run", async () => {
    const { v } = await gateRun({ suite: `import { expect } from "vitest"; describe("S", () => { it("sk", (ctx) => { try { expect(1).toBe(2); } finally { ctx.skip(); } }); });`, skips: "S sk\twhy\n" });
    expect(v.ok).toBe(false);
    expect(v.runErrors.join("\n")).toMatch(/skipped/);
  }, T);
  it("a declared it.skip is still clean", async () => {
    const { v } = await gateRun({ suite: `describe("S", () => { it.skip("sk", () => {}); });`, skips: "S sk\twhy\n" });
    expect(v.runErrors).toEqual([]);
    expect(v.ok).toBe(true);
  }, T);
});

describe("fails is read like vitest does: any truthy value (Rex, Sol)", () => {
  it.each([["1", "1"], ['"false"', '"false"'], ["an object", "{}"], ["a computed key", "true"]])("it with fails: %s fails the run", async (n, val) => {
    const opt = n === "a computed key" ? `{ ["fa" + "ils"]: true }` : `{ fails: ${val} }`;
    const { v } = await gateRun({ suite: `describe("S", () => { it("inv", ${opt}, () => { throw new Error("real failure"); }); });` });
    expect(v.ok).toBe(false);
    expect(v.runErrors.join("\n")).toMatch(/fails/);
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
      gateRun({ suite: `describe("S", () => { notBuilt("TC-T-001", "x"); });`, expected: "TC-T-001\tS TC-T-001 [not built yet: x]\tx\n" }),
      gateRun({ suite: `describe("S", () => { notBuilt("TC-T-001", "x"); it("bad", () => { throw new Error("real bug"); }); });`, expected: "TC-T-001\tS TC-T-001 [not built yet: x]\tx\n" }),
    ]);
    expect(a.v.ok).toBe(true);
    expect(b.v.ok).toBe(false);
    expect(b.v.unexpectedFailures).toEqual(["S bad"]);
  }, 120_000);
});
