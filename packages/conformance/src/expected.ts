// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The conformance gate. `expected-failures.txt` lists, as `<full test name><TAB><reason>`, every case that fails
// because the server does not build its requirement yet; `known-skips.txt` lists, in the same form, every case a
// spec sentence or a ruling allows to skip (the reason names it). The run fails on:
//  - a failing case that is not listed, or a listed failure whose message does not say "not built yet";
//  - a listed failure that passes, is skipped or is missing; a skip that is not listed, or a listed skip that ran;
//  - any file-level, hook or suite error; duplicate test names; an empty run;
//  - a missing results file, an interrupted run, or any vitest exit code but 0 (all passed) and 1 (a case failed);
//    exit 1 needs a failed case and a failed case needs exit 1;
//  - anything vitest says on stderr about a shutdown error (global teardown, pool close, unhandled errors), which the
//    reporters cannot see because it happens after they have written.
// A listed failure counts only when every failure message starts with the marker "not built yet" (after the error class).
// The decision is made after vitest has exited, from files unique to this run (see `runGate`).
// Run as: node src/expected.ts (from packages/conformance).
import { spawn } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { constants, tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

/** The marker a not-built case fails with (`throw new Error("not built yet: ...")`), at the start of the message. */
const NOT_BUILT = /^(?:[A-Za-z]*Error: )?not built yet\b/;
/** What vitest prints on stderr when something goes wrong after the reporters have written. */
const STDERR_ERRORS = /error during close|Unhandled (?:Source )?Errors?\b|Vitest caught \d+ unhandled|close timed out|Failed to terminate|something prevents the main process from exiting/i;

export interface Result {
  fullName: string;
  status: string;
  message?: string;
  /** Every failure message of the case: all of them must say "not built yet" for a listed failure. */
  messages?: string[];
}
export interface FileResult {
  name: string;
  status: string;
  message: string;
  failedCases: number;
}
export interface Verdict {
  unexpectedFailures: string[];
  unexpectedPasses: string[];
  missing: string[];
  skippedExpected: string[];
  unlistedSkips: string[];
  staleSkips: string[];
  wrongReason: string[];
  duplicates: string[];
  fileErrors: string[];
  runErrors: string[];
  outstanding: [string, string][];
  total: number;
  ok: boolean;
}

export function parseExpected(text: string): Map<string, string> {
  const m = new Map<string, string>();
  for (const raw of text.split("\n")) {
    const line = raw.trimEnd();
    if (line === "" || line.startsWith("#")) continue;
    const [name, ...rest] = line.split("\t");
    if (!name) continue;
    m.set(name, rest.join("\t").trim());
  }
  return m;
}

export interface Parsed {
  results: Result[];
  files: FileResult[];
}

export function parseVitestJson(text: string): Parsed {
  const j = JSON.parse(text) as {
    testResults?: { name?: string; status?: string; message?: string; assertionResults?: { fullName: string; status: string; failureMessages?: string[] }[] }[];
  };
  const files: FileResult[] = [];
  const results: Result[] = [];
  for (const f of j.testResults ?? []) {
    const cases = (f.assertionResults ?? []).map((a) => ({ fullName: a.fullName, status: a.status, message: (a.failureMessages ?? []).join("\n"), messages: a.failureMessages ?? [] }));
    results.push(...cases);
    files.push({ name: f.name ?? "?", status: f.status ?? "", message: f.message ?? "", failedCases: cases.filter((c) => c.status === "failed").length });
  }
  return { results, files };
}

export const resultsFromVitestJson = (text: string): Result[] => parseVitestJson(text).results.map(({ fullName, status }) => ({ fullName, status }));

export function judge(results: Result[], expected: Map<string, string>, skips: Map<string, string> = new Map(), files: FileResult[] = [], vitestExit = 0): Verdict {
  const by = new Map(results.map((r) => [r.fullName, r]));
  const v: Verdict = {
    unexpectedFailures: [], unexpectedPasses: [], missing: [], skippedExpected: [], unlistedSkips: [], staleSkips: [], wrongReason: [],
    duplicates: [], fileErrors: [], runErrors: [], outstanding: [], total: results.length, ok: false,
  };
  const seen = new Set<string>();
  for (const r of results) {
    if (seen.has(r.fullName) && !v.duplicates.includes(r.fullName)) v.duplicates.push(r.fullName);
    seen.add(r.fullName);
    if (r.status === "failed" && !expected.has(r.fullName)) v.unexpectedFailures.push(r.fullName);
    if (r.status === "skipped" || r.status === "pending" || r.status === "todo" || r.status === "disabled") {
      if (!skips.has(r.fullName) && !expected.has(r.fullName)) v.unlistedSkips.push(r.fullName);
    }
  }
  for (const [name, reason] of expected) {
    const r = by.get(name);
    if (r === undefined) v.missing.push(name);
    else if (r.status === "passed") v.unexpectedPasses.push(name);
    else if (r.status === "failed") {
      v.outstanding.push([name, reason]);
      const msgs = r.messages ?? [r.message ?? ""];
      if (msgs.length === 0 || msgs.some((m) => !NOT_BUILT.test(m.trim()))) v.wrongReason.push(name);
    } else v.skippedExpected.push(name);
  }
  for (const name of skips.keys()) {
    const r = by.get(name);
    if (r === undefined || r.status === "passed" || r.status === "failed") v.staleSkips.push(name);
  }
  for (const f of files) if (f.status === "failed" && (f.failedCases === 0 || f.message.trim() !== "")) v.fileErrors.push(`${f.name}: ${f.message.trim().split("\n")[0] ?? "failed with no failing case"}`);
  const failed = results.filter((r) => r.status === "failed").length;
  if (vitestExit !== 0 && vitestExit !== 1) v.runErrors.push(`vitest exited ${vitestExit}; only 0 (all passed) or 1 (a case failed) is a finished run`);
  else if (vitestExit === 1 && failed === 0) v.runErrors.push("vitest exited 1 while no case failed");
  else if (vitestExit === 0 && failed > 0) v.runErrors.push(`vitest exited 0 while ${failed} case(s) failed`);
  v.ok =
    v.total > 0 && ![v.unexpectedFailures, v.unexpectedPasses, v.missing, v.skippedExpected, v.unlistedSkips, v.staleSkips, v.wrongReason, v.duplicates, v.fileErrors, v.runErrors].some((x) => x.length);
  return v;
}

export interface EvaluateInput {
  resultsText: string | undefined;
  vitestExit: number;
  expectedText: string;
  skipsText: string;
  /** The side file written by src/error-reporter.ts: a JSON list of hook, suite, module and unhandled errors. */
  errorsText: string | undefined;
  /** What vitest wrote to stderr during the whole process lifetime, shutdown included. */
  stderrText: string | undefined;
}

/** The whole gate over raw inputs. A missing or unreadable results file is a failed run, never an empty pass. */
export function evaluate(i: EvaluateInput): Verdict {
  let parsed: Parsed | undefined;
  try {
    parsed = i.resultsText === undefined ? undefined : parseVitestJson(i.resultsText);
  } catch {
    parsed = undefined;
  }
  const v = judge(parsed?.results ?? [], parseExpected(i.expectedText), parseExpected(i.skipsText), parsed?.files ?? [], i.vitestExit);
  if (parsed === undefined) v.runErrors.push("no readable results file (missing, stale or not written by this run)");
  let errs: string[] | undefined;
  try {
    const x: unknown = i.errorsText === undefined ? undefined : JSON.parse(i.errorsText);
    errs = Array.isArray(x) ? x.map(String) : undefined;
  } catch {
    errs = undefined;
  }
  if (errs === undefined) v.runErrors.push("no readable error side file (the error reporter did not run)");
  else v.runErrors.push(...errs.map((e) => `reported error: ${e}`));
  if (i.stderrText === undefined) v.runErrors.push("no stderr capture (the run was not made through runGate)");
  else {
    const hit = i.stderrText.split("\n").find((l) => STDERR_ERRORS.test(l));
    if (hit !== undefined) v.runErrors.push(`vitest reported on stderr: ${hit.trim()}`);
  }
  if (v.runErrors.length) v.ok = false;
  return v;
}

export function report(v: Verdict): string {
  const out: string[] = [];
  const list = (title: string, xs: string[]): void => void (xs.length && out.push(`${title}:`, ...xs.map((x) => `  ${x}`)));
  list("FAILED and not in expected-failures.txt", v.unexpectedFailures);
  list("PASSES but is listed in expected-failures.txt (remove the line)", v.unexpectedPasses);
  list("listed in expected-failures.txt but not run (renamed or removed)", v.missing);
  list("listed in expected-failures.txt but SKIPPED (a not-built case must fail, never skip)", v.skippedExpected);
  list("listed in expected-failures.txt but the failure does not say \"not built yet\"", v.wrongReason);
  list("SKIPPED and not in known-skips.txt (a skip needs a spec sentence or ruling)", v.unlistedSkips);
  list("listed in known-skips.txt but did not skip or was not run", v.staleSkips);
  list("duplicate test names", v.duplicates);
  list("file-level, hook or suite error", v.fileErrors);
  list("run error", v.runErrors);
  if (v.total === 0) out.push("no test results: the run produced nothing");
  out.push(`${v.total} cases; ${v.outstanding.length} expected failures outstanding:`, ...v.outstanding.map(([n, r]) => `  ${n}  [${r}]`));
  out.push(v.ok ? "conformance gate: ok" : "conformance gate: FAILED");
  return out.join("\n");
}

export interface RunGateOptions {
  /** The conformance package directory (where node_modules/.bin/vitest is). */
  cwd: string;
  /** Vitest arguments; the JSON and error reporters and their output files are added here. */
  vitestArgs: string[];
  expectedFile: string;
  skipsFile: string;
  quiet?: boolean;
  timeoutMs?: number;
}

/**
 * Runs vitest with its own run directory (results file and error side file are unique to this run, so two runs on one
 * host cannot read each other's), captures its exit code and stderr until the process has exited, then judges.
 * A signal, a timeout or a spawn failure is a failed run whatever the report says.
 */
export async function runGate(o: RunGateOptions): Promise<{ verdict: Verdict; exit: number; runDir: string }> {
  const runDir = mkdtempSync(join(tmpdir(), "witan-conformance-run-"));
  const resultsFile = join(runDir, "results.json");
  const errorsFile = join(runDir, "errors.json");
  const reporter = fileURLToPath(new URL("./error-reporter.ts", import.meta.url));
  const args = [...o.vitestArgs, "--reporter=json", `--reporter=${reporter}`, `--outputFile.json=${resultsFile}`];
  let stderr = "";
  let timedOut = false;
  try {
    const exit = await new Promise<number>((resolve) => {
      const child = spawn(join(o.cwd, "node_modules/.bin/vitest"), args, {
        cwd: o.cwd,
        env: { ...process.env, WITAN_ERRORS_FILE: errorsFile },
        stdio: ["ignore", o.quiet ? "ignore" : "inherit", "pipe"],
      });
      child.stderr?.on("data", (d: Buffer) => {
        stderr += d.toString();
        if (!o.quiet) process.stderr.write(d);
      });
      const timer = setTimeout(() => {
        timedOut = true;
        child.kill("SIGTERM");
        setTimeout(() => child.kill("SIGKILL"), 5000).unref();
      }, o.timeoutMs ?? 30 * 60_000);
      const forward = (sig: NodeJS.Signals) => () => void child.kill(sig);
      const onInt = forward("SIGINT");
      const onTerm = forward("SIGTERM");
      process.on("SIGINT", onInt);
      process.on("SIGTERM", onTerm);
      const done = (code: number): void => {
        clearTimeout(timer);
        process.off("SIGINT", onInt);
        process.off("SIGTERM", onTerm);
        resolve(code);
      };
      child.on("error", () => done(-1));
      child.on("close", (code, signal) => done(timedOut ? 124 : code ?? (signal ? 128 + (constants.signals[signal] ?? 0) : -1)));
    });
    const tryRead = (f: string): string | undefined => {
      try {
        return readFileSync(f, "utf8");
      } catch {
        return undefined;
      }
    };
    const verdict = evaluate({
      resultsText: tryRead(resultsFile),
      errorsText: tryRead(errorsFile),
      stderrText: stderr,
      vitestExit: exit,
      expectedText: readFileSync(o.expectedFile, "utf8"),
      skipsText: readFileSync(o.skipsFile, "utf8"),
    });
    return { verdict, exit, runDir };
  } finally {
    rmSync(runDir, { recursive: true, force: true });
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const cwd = fileURLToPath(new URL("..", import.meta.url));
  const { verdict } = await runGate({
    cwd,
    vitestArgs: ["run", "--config", "vitest.run.config.ts", "--reporter=default"],
    expectedFile: join(cwd, "expected-failures.txt"),
    skipsFile: join(cwd, "known-skips.txt"),
  });
  console.log(report(verdict));
  process.exit(verdict.ok ? 0 : 1);
}
