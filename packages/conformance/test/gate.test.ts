// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Synthetic suites run through a real vitest, then through the gate: each way a run can hide a problem must fail it.
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { evaluate, report } from "../src/expected.js";

const pkg = resolve(import.meta.dirname, "..");

function runSynthetic(source: string): { json: string | undefined; exit: number; errors: string | undefined } {
  const dir = mkdtempSync(join(pkg, ".synthetic-"));
  try {
    writeFileSync(join(dir, "synth.test.ts"), source);
    const out = join(dir, "results.json");
    const errs = join(dir, "errors.json");
    const r = spawnSync(join(pkg, "node_modules/.bin/vitest"), ["run", "--root", dir, "--reporter=json", `--reporter=${join(pkg, "src/error-reporter.ts")}`, `--outputFile.json=${out}`], {
      cwd: dir,
      encoding: "utf8",
      env: { ...process.env, WITAN_ERRORS_FILE: errs },
    });
    return { json: existsSync(out) ? readFileSync(out, "utf8") : undefined, exit: r.status ?? -1, errors: existsSync(errs) ? readFileSync(errs, "utf8") : undefined };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

const head = `import { afterAll, afterEach, beforeAll, describe, it } from "vitest";\n`;
const gate = (s: { json: string | undefined; exit: number; errors?: string | undefined }, expected = "", skips = "") =>
  evaluate({ resultsText: s.json, vitestExit: s.exit, expectedText: expected, skipsText: skips, errorsText: s.errors });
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
});
