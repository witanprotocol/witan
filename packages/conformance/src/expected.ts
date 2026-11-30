// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The conformance gate. `expected-failures.txt` lists, as `<full test name><TAB><reason>`, every case that fails
// because the server does not build its requirement yet; `known-skips.txt` lists, in the same form, every case a
// spec sentence or a ruling allows to skip (the reason names it). The run fails on:
//  - a failing case that is not listed, or a listed failure whose message does not say "not built yet";
//  - a listed failure that passes, is skipped or is missing; a skip that is not listed, or a listed skip that ran;
//  - any file-level, hook or suite error; duplicate test names; an empty run;
//  - a missing results file, or vitest exiting non-zero while no case failed.
// Run as: node src/expected.ts <vitest-json> <expected-file> <skips-file> <vitest-exit-code> <errors-file>.
import { readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";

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
      if (msgs.length === 0 || msgs.some((m) => !/not built yet/i.test(m))) v.wrongReason.push(name);
    } else v.skippedExpected.push(name);
  }
  for (const name of skips.keys()) {
    const r = by.get(name);
    if (r === undefined || r.status === "passed" || r.status === "failed") v.staleSkips.push(name);
  }
  for (const f of files) if (f.status === "failed" && (f.failedCases === 0 || f.message.trim() !== "")) v.fileErrors.push(`${f.name}: ${f.message.trim().split("\n")[0] ?? "failed with no failing case"}`);
  const failed = results.filter((r) => r.status === "failed").length;
  if (vitestExit !== 0 && failed === 0) v.runErrors.push(`vitest exited ${vitestExit} while no case failed`);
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

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const [resultsFile, expectedFile, skipsFile, exitCode, errorsFile] = process.argv.slice(2);
  if (!resultsFile || !expectedFile || !skipsFile || exitCode === undefined || !errorsFile) throw new Error("usage: node src/expected.ts <vitest-json> <expected-file> <skips-file> <vitest-exit-code> <errors-file>");
  const tryRead = (f: string): string | undefined => {
    try {
      return readFileSync(f, "utf8");
    } catch {
      return undefined;
    }
  };
  const v = evaluate({ resultsText: tryRead(resultsFile), errorsText: tryRead(errorsFile), vitestExit: Number(exitCode), expectedText: readFileSync(expectedFile, "utf8"), skipsText: readFileSync(skipsFile, "utf8") });
  console.log(report(v));
  process.exit(v.ok ? 0 : 1);
}
