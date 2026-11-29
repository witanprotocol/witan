// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The expected-failures gate. `expected-failures.txt` lists, one per line as `<full test name><TAB><reason>`, every
// case that fails because the server does not build its requirement yet. The run fails on a failing case that is
// not listed, on a listed case that passes (delete the line), on a listed case that is missing or skipped (a
// not-built case never skips), and on an empty run. Run as: node src/expected.ts <vitest-json> <expected-file>.
import { readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";

export interface Result {
  fullName: string;
  status: string;
}
export interface Verdict {
  unexpectedFailures: string[];
  unexpectedPasses: string[];
  missing: string[];
  skippedExpected: string[];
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

export function judge(results: Result[], expected: Map<string, string>): Verdict {
  const by = new Map(results.map((r) => [r.fullName, r.status]));
  const v: Verdict = { unexpectedFailures: [], unexpectedPasses: [], missing: [], skippedExpected: [], outstanding: [], total: results.length, ok: false };
  for (const r of results) if (r.status === "failed" && !expected.has(r.fullName)) v.unexpectedFailures.push(r.fullName);
  for (const [name, reason] of expected) {
    const s = by.get(name);
    if (s === undefined) v.missing.push(name);
    else if (s === "passed") v.unexpectedPasses.push(name);
    else if (s === "failed") v.outstanding.push([name, reason]);
    else v.skippedExpected.push(name);
  }
  v.ok = v.total > 0 && !v.unexpectedFailures.length && !v.unexpectedPasses.length && !v.missing.length && !v.skippedExpected.length;
  return v;
}

export function resultsFromVitestJson(text: string): Result[] {
  const j = JSON.parse(text) as { testResults?: { assertionResults?: { fullName: string; status: string }[] }[] };
  return (j.testResults ?? []).flatMap((f) => (f.assertionResults ?? []).map((a) => ({ fullName: a.fullName, status: a.status })));
}

export function report(v: Verdict): string {
  const out: string[] = [];
  const list = (title: string, xs: string[]): void => void (xs.length && out.push(`${title}:`, ...xs.map((x) => `  ${x}`)));
  list("FAILED and not in expected-failures.txt", v.unexpectedFailures);
  list("PASSES but is listed in expected-failures.txt (remove the line)", v.unexpectedPasses);
  list("listed in expected-failures.txt but not run (renamed or removed)", v.missing);
  list("listed in expected-failures.txt but SKIPPED (a not-built case must fail, never skip)", v.skippedExpected);
  if (v.total === 0) out.push("no test results: the run produced nothing");
  out.push(`${v.total} cases; ${v.outstanding.length} expected failures outstanding:`, ...v.outstanding.map(([n, r]) => `  ${n}  [${r}]`));
  out.push(v.ok ? "expected-failures gate: ok" : "expected-failures gate: FAILED");
  return out.join("\n");
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const [resultsFile, expectedFile] = process.argv.slice(2);
  if (!resultsFile || !expectedFile) throw new Error("usage: node src/expected.ts <vitest-json> <expected-file>");
  let results: Result[] = [];
  try {
    results = resultsFromVitestJson(readFileSync(resultsFile, "utf8"));
  } catch {
    // No readable results is reported as an empty run below.
  }
  const v = judge(results, parseExpected(readFileSync(expectedFile, "utf8")));
  console.log(report(v));
  process.exit(v.ok ? 0 : 1);
}
