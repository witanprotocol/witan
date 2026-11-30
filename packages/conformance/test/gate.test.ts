// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Synthetic suites run through a real vitest, then through the gate: each way a run can hide a problem must fail it.
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { evaluate, report, runGate } from "../src/expected.js";
import ErrorReporter from "../src/error-reporter.js";

const pkg = resolve(import.meta.dirname, "..");

function runSynthetic(source: string, extra: Record<string, string> = {}): { json: string | undefined; exit: number; errors: string | undefined; stderr: string } {
  const dir = mkdtempSync(join(pkg, ".synthetic-"));
  try {
    writeFileSync(join(dir, "synth.test.ts"), source);
    for (const [f, t] of Object.entries(extra)) writeFileSync(join(dir, f), t);
    const out = join(dir, "results.json");
    const errs = join(dir, "errors.json");
    const r = spawnSync(join(pkg, "node_modules/.bin/vitest"), ["run", "--root", dir, "--reporter=json", `--reporter=${join(pkg, "src/error-reporter.ts")}`, `--outputFile.json=${out}`], {
      cwd: dir,
      encoding: "utf8",
      env: { ...process.env, WITAN_ERRORS_FILE: errs },
    });
    return { json: existsSync(out) ? readFileSync(out, "utf8") : undefined, exit: r.status ?? -1, errors: existsSync(errs) ? readFileSync(errs, "utf8") : undefined, stderr: r.stderr };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

const head = `import { afterAll, afterEach, beforeAll, describe, it } from "vitest";\n`;
const gate = (s: { json: string | undefined; exit: number; errors?: string | undefined; stderr?: string }, expected = "", skips = "") =>
  evaluate({ resultsText: s.json, vitestExit: s.exit, expectedText: expected, skipsText: skips, errorsText: s.errors, stderrText: s.stderr ?? "" });
const NB = "not built yet: a thing";

describe("gate over synthetic runs", () => {
  it("passes a clean run with a listed not-built failure and a listed skip", () => {
    const s = runSynthetic(`${head}describe("S", () => { it("ok", () => {}); it("nb", () => { throw new Error("${NB}"); }); it.skip("sk", () => {}); });`);
    const v = gate(s, "S nb\tnot built\n", "S sk\tspec says so\n");
    expect(s.errors).toBe("[]");
    expect(report(v)).toContain("gate: ok");
    expect(v.ok).toBe(true);
  }, 60_000);
  it("fails a file-level error (import throws)", () => {
    const s = runSynthetic(`${head}throw new Error("boom at import");\ndescribe("S", () => { it("ok", () => {}); });`);
    expect(gate(s).ok).toBe(false);
  }, 60_000);
  it("fails a beforeAll error", () => {
    const s = runSynthetic(`${head}describe("S", () => { beforeAll(() => { throw new Error("hook"); }); it("ok", () => {}); });`);
    expect(gate(s).ok).toBe(false);
  }, 60_000);
  it("fails an afterAll error", () => {
    const s = runSynthetic(`${head}describe("S", () => { afterAll(() => { throw new Error("hook"); }); it("ok", () => {}); });`);
    expect(gate(s).ok).toBe(false);
  }, 60_000);
  const withListed = (body: string): string => `${head}describe("S", () => { it("nb", () => { throw new Error("${NB}"); }); ${body} });`;
  it("fails an afterAll error next to a listed failure", () => {
    const s = runSynthetic(withListed(`afterAll(() => { throw new Error("late hook"); });`));
    expect(gate(s, "S nb\tnot built\n").ok).toBe(false);
  }, 60_000);
  it("fails an afterEach error next to a listed failure", () => {
    const s = runSynthetic(withListed(`afterEach(() => { throw new Error("each hook"); });`));
    expect(gate(s, "S nb\tnot built\n").ok).toBe(false);
  }, 60_000);
  it("fails a nested describe hook error next to a listed failure", () => {
    const s = runSynthetic(`${head}describe("S", () => { it("nb", () => { throw new Error("${NB}"); }); describe("inner", () => { afterAll(() => { throw new Error("inner hook"); }); it("x", () => {}); }); });`);
    expect(gate(s, "S nb\tnot built\n").ok).toBe(false);
  }, 60_000);
  it("fails an unhandled rejection next to a listed failure", () => {
    const s = runSynthetic(`${head}describe("S", () => { it("nb", () => { throw new Error("${NB}"); }); it("u", async () => { void Promise.reject(new Error("stray")); await new Promise((r) => setTimeout(r, 50)); }); });`);
    expect(gate(s, "S nb\tnot built\n").ok).toBe(false);
  }, 60_000);
  it("fails when the error side file is missing", () => {
    const s = runSynthetic(`${head}describe("S", () => { it("ok", () => {}); });`);
    expect(gate({ ...s, errors: undefined }).ok).toBe(false);
  }, 60_000);
  it("fails a skip that is not in known-skips", () => {
    const s = runSynthetic(`${head}describe("S", () => { it("ok", () => {}); it.skip("sk", () => {}); });`);
    const v = gate(s);
    expect(v.ok).toBe(false);
    expect(v.unlistedSkips).toEqual(["S sk"]);
  }, 60_000);
  it("fails a listed skip that no longer skips", () => {
    const s = runSynthetic(`${head}describe("S", () => { it("ok", () => {}); it("sk", () => {}); });`);
    expect(gate(s, "", "S sk\twhy\n").ok).toBe(false);
  }, 60_000);
  it("fails duplicate test names", () => {
    const s = runSynthetic(`${head}describe("S", () => { it("same", () => {}); it("same", () => {}); });`);
    const v = gate(s);
    expect(v.ok).toBe(false);
    expect(v.duplicates).toEqual(["S same"]);
  }, 60_000);
  it("fails a listed failure whose message does not say not built yet", () => {
    const s = runSynthetic(`${head}describe("S", () => { it("nb", () => { throw new Error("connection refused"); }); });`);
    const v = gate(s, "S nb\tnot built\n");
    expect(v.ok).toBe(false);
    expect(v.wrongReason).toEqual(["S nb"]);
  }, 60_000);
  it("fails a missing or stale results file", () => {
    expect(gate({ json: undefined, exit: 0 }).ok).toBe(false);
    expect(gate({ json: undefined, exit: 1 }).ok).toBe(false);
  });
  it("fails when vitest exits non-zero without any failing case", () => {
    const s = runSynthetic(`${head}describe("S", () => { it("ok", () => {}); });`);
    expect(gate({ json: s.json, exit: 1 }).ok).toBe(false);
  }, 60_000);
  it("fails when vitest exits 0 although a case failed", () => {
    const s = runSynthetic(`${head}describe("S", () => { it("nb", () => { throw new Error("${NB}"); }); });`);
    expect(gate({ ...s, exit: 0 }, "S nb\tnot built\n").ok).toBe(false);
  }, 60_000);
});

describe("gate: exit code, shutdown, markers, concurrency", () => {
  const listed = `${head}describe("S", () => { it("nb", () => { throw new Error("${NB}"); }); });`;
  it("accepts exit 1 when the only failures are the listed ones", () => {
    const s = runSynthetic(listed);
    expect(s.exit).toBe(1);
    expect(gate(s, "S nb\tnot built\n").ok).toBe(true);
  }, 60_000);
  it.each([2, 130, 137, 124, -1])("fails exit code %i even with a listed failure and a clean report", (code) => {
    const s = runSynthetic(listed);
    expect(gate({ ...s, exit: code }, "S nb\tnot built\n").ok).toBe(false);
  }, 60_000);
  it("fails a global teardown error that only reaches stderr (the reporter has already written)", () => {
    const s = runSynthetic(listed, {
      "gs.ts": `export default function setup() { return () => { throw new Error("teardown boom"); }; }`,
      "vitest.config.ts": `import { defineConfig } from "vitest/config"; export default defineConfig({ test: { globalSetup: ["./gs.ts"] } });`,
    });
    expect(s.errors).toBe("[]");
    expect(s.exit).toBe(1);
    expect(s.stderr).toContain("teardown boom");
    expect(gate(s, "S nb\tnot built\n").ok).toBe(false);
  }, 60_000);
  it("fails when the stderr capture is missing", () => {
    const s = runSynthetic(listed);
    expect(evaluate({ resultsText: s.json, vitestExit: s.exit, expectedText: "S nb\tnot built\n", skipsText: "", errorsText: s.errors, stderrText: undefined }).ok).toBe(false);
  }, 60_000);
  it("fails an interrupted run", () => {
    const f = join(mkdtempSync(join(pkg, ".synthetic-")), "e.json");
    process.env.WITAN_ERRORS_FILE = f;
    try {
      new ErrorReporter().onTestRunEnd([], [], "interrupted");
      expect(JSON.parse(readFileSync(f, "utf8")).join(" ")).toMatch(/interrupted/);
    } finally {
      delete process.env.WITAN_ERRORS_FILE;
      rmSync(join(f, ".."), { recursive: true, force: true });
    }
    const s = runSynthetic(listed);
    expect(gate({ ...s, errors: JSON.stringify(["run interrupted"]) }, "S nb\tnot built\n").ok).toBe(false);
  }, 60_000);
  it("does not count an unrelated error that merely contains the marker", () => {
    for (const msg of ["connection refused while not built yet", "AssertionError: expected not built yet to be true", "x\nnot built yet: second line"]) {
      const s = runSynthetic(`${head}describe("S", () => { it("nb", () => { throw new Error(${JSON.stringify(msg)}); }); });`);
      const v = gate(s, "S nb\tnot built\n");
      expect(v.ok, msg).toBe(false);
      expect(v.wrongReason, msg).toEqual(["S nb"]);
    }
  }, 60_000);
  it("counts only a message that starts with the marker (after the error class)", () => {
    const s = runSynthetic(`${head}describe("S", () => { it("nb", () => { throw new Error("not built yet: x\\nmore detail"); }); });`);
    expect(gate(s, "S nb\tnot built\n").ok).toBe(true);
  }, 60_000);
  it("two concurrent runs each use their own files and neither sees the other", async () => {
    const mk = (body: string): string => {
      const d = mkdtempSync(join(pkg, ".synthetic-"));
      writeFileSync(join(d, "synth.test.ts"), `${head}describe("S", () => { ${body} });`);
      return d;
    };
    const a = mk(`it("nb", () => { throw new Error("${NB}"); });`); // listed failure: ok
    const b = mk(`it("nb", () => { throw new Error("${NB}"); }); it("bad", () => { throw new Error("real bug"); });`); // unlisted failure: not ok
    try {
      const exp = join(a, "exp.txt");
      writeFileSync(exp, "S nb\tnot built\n");
      writeFileSync(join(a, "skips.txt"), "");
      const args = (root: string) => ({ cwd: pkg, vitestArgs: ["run", "--root", root], expectedFile: exp, skipsFile: join(a, "skips.txt"), quiet: true });
      const [ra, rb] = await Promise.all([runGate(args(a)), runGate(args(b))]);
      expect(ra.runDir).not.toBe(rb.runDir);
      expect(ra.verdict.ok).toBe(true);
      expect(rb.verdict.ok).toBe(false);
      expect(rb.verdict.unexpectedFailures).toEqual(["S bad"]);
    } finally {
      rmSync(a, { recursive: true, force: true });
      rmSync(b, { recursive: true, force: true });
    }
  }, 120_000);
  it("a signal-killed or timed-out vitest is a failed run", async () => {
    const d = mkdtempSync(join(pkg, ".synthetic-"));
    try {
      writeFileSync(join(d, "synth.test.ts"), `${head}describe("S", () => { it("slow", async () => { await new Promise((r) => setTimeout(r, 60000)); }); });`);
      writeFileSync(join(d, "e.txt"), "");
      const r = await runGate({ cwd: pkg, vitestArgs: ["run", "--root", d], expectedFile: join(d, "e.txt"), skipsFile: join(d, "e.txt"), quiet: true, timeoutMs: 4000 });
      expect(r.verdict.ok).toBe(false);
      expect(r.exit).not.toBe(0);
    } finally {
      rmSync(d, { recursive: true, force: true });
    }
  }, 60_000);
});
