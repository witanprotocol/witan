// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The conformance gate. A correct run exits 0: a case for a requirement the server does not build yet PASSES inside
// vitest (see src/not-built.ts) and records its id in a per-run file. `expected-failures.txt` lists, as
// `<id><TAB><reason>`, those ids; `known-skips.txt` lists, as `<full test name><TAB><reason>`, every case a spec
// sentence or a ruling allows to skip. The run fails on:
//  - any vitest exit code but 0, whatever the report says (a crash, a teardown or pool error, a signal, a timeout);
//  - any failing case (a real failure, a not-built case that is now built, or one that threw anything else);
//  - a recorded id that is not listed, a listed id that was not recorded, an id recorded twice;
//  - a skip that is not listed, or a listed skip that ran or is missing;
//  - any file-level, hook or suite error; duplicate test names; an empty run; a missing results, error or record file;
//  - any line on stderr outside the short allowlist below.
// Nothing parses a failure message. The decision is made after vitest has exited, from files unique to this run.
// Run as: node src/expected.ts (from packages/conformance).
import { spawn } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { constants, tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

/** The only stderr lines a correct run may print (matched per line). Anything else fails the gate. */
export const ALLOWED_STDERR: RegExp[] = [/^\s*$/];

export interface Result {
  fullName: string;
  status: string;
}
export interface FileResult {
  name: string;
  status: string;
  message: string;
  failedCases: number;
}
export interface Verdict {
  unexpectedFailures: string[];
  notRecorded: string[];
  notListed: string[];
  duplicateIds: string[];
  unlistedSkips: string[];
  staleSkips: string[];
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
    testResults?: { name?: string; status?: string; message?: string; assertionResults?: { fullName: string; status: string }[] }[];
  };
  const files: FileResult[] = [];
  const results: Result[] = [];
  for (const f of j.testResults ?? []) {
    const cases = (f.assertionResults ?? []).map((a) => ({ fullName: a.fullName, status: a.status }));
    results.push(...cases);
    files.push({ name: f.name ?? "?", status: f.status ?? "", message: f.message ?? "", failedCases: cases.filter((c) => c.status === "failed").length });
  }
  return { results, files };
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
  /** The ids that `notBuilt` recorded during this run, one per line (empty when none). */
  recordedText: string | undefined;
}

/** The whole gate over raw inputs. A missing or unreadable input is a failed run, never an empty pass. */
export function evaluate(i: EvaluateInput): Verdict {
  const v: Verdict = {
    unexpectedFailures: [], notRecorded: [], notListed: [], duplicateIds: [], unlistedSkips: [], staleSkips: [], duplicates: [],
    fileErrors: [], runErrors: [], outstanding: [], total: 0, ok: false,
  };
  let parsed: Parsed | undefined;
  try {
    parsed = i.resultsText === undefined ? undefined : parseVitestJson(i.resultsText);
  } catch {
    parsed = undefined;
  }
  if (parsed === undefined) v.runErrors.push("no readable results file (missing, stale or not written by this run)");
  const results = parsed?.results ?? [];
  v.total = results.length;
  const skips = parseExpected(i.skipsText);
  const seen = new Set<string>();
  for (const r of results) {
    if (seen.has(r.fullName) && !v.duplicates.includes(r.fullName)) v.duplicates.push(r.fullName);
    seen.add(r.fullName);
    if (r.status === "failed") v.unexpectedFailures.push(r.fullName);
    if ((r.status === "skipped" || r.status === "pending" || r.status === "todo" || r.status === "disabled") && !skips.has(r.fullName)) v.unlistedSkips.push(r.fullName);
  }
  const by = new Map(results.map((r) => [r.fullName, r]));
  for (const name of skips.keys()) {
    const r = by.get(name);
    if (r === undefined || r.status === "passed" || r.status === "failed") v.staleSkips.push(name);
  }
  for (const f of parsed?.files ?? []) if (f.status === "failed" && (f.failedCases === 0 || f.message.trim() !== "")) v.fileErrors.push(`${f.name}: ${f.message.trim().split("\n")[0] ?? "failed with no failing case"}`);

  const expected = parseExpected(i.expectedText);
  if (i.recordedText === undefined) v.runErrors.push("no record file for not-built cases (the run was not made through runGate)");
  else {
    const recorded = i.recordedText.split("\n").filter((l) => l !== "");
    const once = new Set<string>();
    for (const id of recorded) {
      if (once.has(id) && !v.duplicateIds.includes(id)) v.duplicateIds.push(id);
      once.add(id);
    }
    for (const id of once) if (!expected.has(id)) v.notListed.push(id);
    for (const [id, reason] of expected) {
      if (once.has(id)) v.outstanding.push([id, reason]);
      else v.notRecorded.push(id);
    }
  }

  if (i.vitestExit !== 0) v.runErrors.push(`vitest exited ${i.vitestExit}; a correct run exits 0`);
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
    const hit = i.stderrText.split("\n").find((l) => !ALLOWED_STDERR.some((a) => a.test(l)));
    if (hit !== undefined) v.runErrors.push(`vitest wrote to stderr: ${hit.trim()}`);
  }
  v.ok = v.total > 0 && ![v.unexpectedFailures, v.notRecorded, v.notListed, v.duplicateIds, v.unlistedSkips, v.staleSkips, v.duplicates, v.fileErrors, v.runErrors].some((x) => x.length);
  return v;
}

export function report(v: Verdict): string {
  const out: string[] = [];
  const list = (title: string, xs: string[]): void => void (xs.length && out.push(`${title}:`, ...xs.map((x) => `  ${x}`)));
  list("FAILED (a real failure, or a not-built case that is now built: remove its line from expected-failures.txt)", v.unexpectedFailures);
  list("listed in expected-failures.txt but not recorded as not built (missing, skipped or built)", v.notRecorded);
  list("recorded as not built but not in expected-failures.txt", v.notListed);
  list("recorded by more than one case", v.duplicateIds);
  list("SKIPPED and not in known-skips.txt (a skip needs a spec sentence or ruling)", v.unlistedSkips);
  list("listed in known-skips.txt but did not skip or was not run", v.staleSkips);
  list("duplicate test names", v.duplicates);
  list("file-level, hook or suite error", v.fileErrors);
  list("run error", v.runErrors);
  if (v.total === 0) out.push("no test results: the run produced nothing");
  out.push(`${v.total} cases; ${v.outstanding.length} not built yet:`, ...v.outstanding.map(([n, r]) => `  ${n}  [${r}]`));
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
  const recordFile = join(runDir, "not-built.txt");
  writeFileSync(recordFile, "");
  const reporter = fileURLToPath(new URL("./error-reporter.ts", import.meta.url));
  const args = [...o.vitestArgs, "--reporter=json", `--reporter=${reporter}`, `--outputFile.json=${resultsFile}`];
  let stderr = "";
  let timedOut = false;
  try {
    const exit = await new Promise<number>((resolve) => {
      const child = spawn(join(o.cwd, "node_modules/.bin/vitest"), args, {
        cwd: o.cwd,
        env: { ...process.env, WITAN_ERRORS_FILE: errorsFile, WITAN_NOTBUILT_FILE: recordFile },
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
      recordedText: tryRead(recordFile),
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
