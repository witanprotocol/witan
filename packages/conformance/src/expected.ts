// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The conformance gate. A correct run exits 0: a case for a requirement the server does not build yet is declared with
// `notBuilt` (src/not-built.ts), an `it.todo` named "<id> [not built yet: <reason>]" with no body and no hooks, and records
// its id and title in a per-run file when collected; it must end as todo, never passed, failed or skipped. `expected-failures.txt` lists, as
// `<id><TAB><full test name><TAB><reason>`, those cases; `known-skips.txt` lists, as `<full test name><TAB><reason>`, every case a spec
// sentence or a ruling allows to skip. The run fails on:
//  - any vitest exit code but 0, whatever the report says (a crash, a teardown or pool error, a signal, a timeout);
//  - any failing case (a real failure, a not-built case that is now built, or one that threw anything else);
//  - a recorded (id, full test name) pair that is not listed, a listed pair that was not recorded, a pair recorded
//    twice, a malformed id or record (the pair must be recorded by the test that bears that full name);
//  - a case missing from `cases.txt` (every case's full name) or not listed in it, so a case cannot vanish silently;
//  - a skip or todo that is neither recorded by notBuilt nor listed in known-skips.txt, or a listed skip that ran, is a todo or is missing;
//  - any file-level, hook or suite error; duplicate test names; an empty run; a missing results, error or record file;
//  - any line on stderr outside the short allowlist below.
// Nothing parses a failure message. The decision is made after vitest has exited, from files unique to this run.
// Run as: node src/expected.ts (from packages/conformance).
import { spawn } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { constants, tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

/** Same pattern as NOT_BUILT_ID in src/not-built.ts (a test pins them equal); node runs this file directly, without a .js to .ts mapping. */
export const ID_PATTERN = /^(TC|REQ)-[A-Z]+-[0-9]{3}[a-z0-9 (),-]*$/;

const CASES_HEADER = `# Every conformance case, by full test name (the names the vitest JSON report prints). The gate fails when a listed
# case was not collected or a collected case is not listed, so a case cannot disappear or appear unreviewed.
# Regenerate after adding or removing a case, from a full run: node src/expected.ts --write-cases (then review the diff).
`;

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
  badRecords: string[];
  missingCases: string[];
  unlistedCases: string[];
  /** Ids that had to run exactly once (a case that runs on one deployment only) and did not. */
  notOnce: string[];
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

/** expected-failures.txt: `<id><TAB><full test name><TAB><reason>`; the key of a pair is `id<TAB>full name`. */
export function parseNotBuilt(text: string): { pairs: Map<string, string>; bad: string[] } {
  const pairs = new Map<string, string>();
  const bad: string[] = [];
  for (const raw of text.split("\n")) {
    const line = raw.trimEnd();
    if (line === "" || line.startsWith("#")) continue;
    const [id = "", name = "", ...rest] = line.split("\t");
    if (!ID_PATTERN.test(id) || name === "") bad.push(`expected-failures.txt: ${JSON.stringify(line)}`);
    else pairs.set(`${id}\t${name}`, rest.join("\t").trim());
  }
  return { pairs, bad };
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
  /** What `notBuilt` recorded during this run: one JSON object {id, title, reason} per line (empty when none). */
  recordedText: string | undefined;
  /** cases.txt: the full name of every case, one per line. */
  casesText: string;
  /** Case ids (the `TC-...-nnn` word in a full name) that must each match exactly one case, and that case must pass. */
  exactlyOnce?: string[];
}

/** The whole gate over raw inputs. A missing or unreadable input is a failed run, never an empty pass. */
export function evaluate(i: EvaluateInput): Verdict {
  const v: Verdict = {
    unexpectedFailures: [], notRecorded: [], notListed: [], badRecords: [], missingCases: [], unlistedCases: [], notOnce: [], duplicateIds: [], unlistedSkips: [], staleSkips: [], duplicates: [],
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
  const skippedNames: string[] = [];
  for (const r of results) {
    if (seen.has(r.fullName) && !v.duplicates.includes(r.fullName)) v.duplicates.push(r.fullName);
    seen.add(r.fullName);
    if (r.status === "failed") v.unexpectedFailures.push(r.fullName);
    if ((r.status === "skipped" || r.status === "pending" || r.status === "todo" || r.status === "disabled") && !skips.has(r.fullName)) skippedNames.push(r.fullName);
  }
  const by = new Map(results.map((r) => [r.fullName, r]));
  const recordedNames = new Set<string>();
  for (const name of skips.keys()) {
    const r = by.get(name);
    if (r === undefined || r.status === "passed" || r.status === "failed" || r.status === "todo") v.staleSkips.push(name);
  }
  for (const f of parsed?.files ?? []) if (f.status === "failed" && (f.failedCases === 0 || f.message.trim() !== "")) v.fileErrors.push(`${f.name}: ${f.message.trim().split("\n")[0] ?? "failed with no failing case"}`);

  const manifest = new Set(i.casesText.split("\n").map((l) => l.trimEnd()).filter((l) => l !== "" && !l.startsWith("#")));
  for (const n of manifest) if (!seen.has(n)) v.missingCases.push(n);
  for (const n of seen) if (!manifest.has(n)) v.unlistedCases.push(n);
  // A case id that must run exactly once, and pass (TC-LEAK-012, 013, 076, 077 run on D5 only; no other file may run or skip them).
  for (const id of i.exactlyOnce ?? []) {
    const hits = results.filter((r) => r.fullName.split(" ").includes(id));
    if (hits.length !== 1 || hits[0]?.status !== "passed") v.notOnce.push(`${id}: ${String(hits.length)} case(s), statuses ${hits.map((h) => h.status).join(",") || "none"}`);
  }

  const expected = parseNotBuilt(i.expectedText);
  v.badRecords.push(...expected.bad);
  if (i.recordedText === undefined) v.runErrors.push("no record file for not-built cases (the run was not made through runGate)");
  else {
    const once = new Set<string>();
    for (const line of i.recordedText.split("\n")) {
      if (line === "") continue;
      let rec: { id: string; title: string } | undefined;
      try {
        const r = JSON.parse(line) as { id?: unknown; title?: unknown };
        if (typeof r.id === "string" && ID_PATTERN.test(r.id) && typeof r.title === "string" && r.title !== "" && !/[\t\r\n]/.test(r.title)) rec = { id: r.id, title: r.title };
      } catch {
        rec = undefined;
      }
      if (rec === undefined) {
        v.badRecords.push(`record: ${line.slice(0, 200)}`);
        continue;
      }
      // the record names the todo case it declared; the case itself must be in the results, exactly once, and end as todo
      const { id, title } = rec;
      const hits = results.filter((r) => r.fullName === title || r.fullName.endsWith(` ${title}`));
      const hit = hits[0];
      if (hits.length !== 1 || hit === undefined || hit.status !== "todo") {
        v.badRecords.push(`record names no single case that ended todo (not built yet): ${id} | ${title}`);
        continue;
      }
      const key = `${id}\t${hit.fullName}`;
      if (once.has(key) && !v.duplicateIds.includes(key)) v.duplicateIds.push(key);
      once.add(key);
      recordedNames.add(hit.fullName);
    }
    for (const key of once) if (!expected.pairs.has(key)) v.notListed.push(key.replace("\t", " | "));
    for (const [key, reason] of expected.pairs) {
      const label = key.replace("\t", " | ");
      if (once.has(key)) v.outstanding.push([label, reason]);
      else v.notRecorded.push(label);
    }
  }

  for (const n of skippedNames) if (!recordedNames.has(n)) v.unlistedSkips.push(n);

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
  v.ok = v.total > 0 && ![v.unexpectedFailures, v.notRecorded, v.notListed, v.badRecords, v.missingCases, v.unlistedCases, v.notOnce, v.duplicateIds, v.unlistedSkips, v.staleSkips, v.duplicates, v.fileErrors, v.runErrors].some((x) => x.length);
  return v;
}

export function report(v: Verdict): string {
  const out: string[] = [];
  const list = (title: string, xs: string[]): void => void (xs.length && out.push(`${title}:`, ...xs.map((x) => `  ${x}`)));
  list("FAILED (a real failure, or a not-built case that is now built: remove its line from expected-failures.txt)", v.unexpectedFailures);
  list("listed in expected-failures.txt but not recorded as not built (missing, skipped or built)", v.notRecorded);
  list("recorded as not built but not in expected-failures.txt", v.notListed);
  list("malformed or misplaced not-built record (bad id, or recorded by a test other than the listed one)", v.badRecords);
  list("listed in cases.txt but not collected (a case disappeared)", v.missingCases);
  list("collected but not listed in cases.txt (add it, or it is a new case nobody reviewed)", v.unlistedCases);
  list("must run exactly once and pass (a case that runs on one deployment only)", v.notOnce);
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
  casesFile: string;
  /** See EvaluateInput.exactlyOnce. */
  exactlyOnce?: string[];
  quiet?: boolean;
  timeoutMs?: number;
}

/**
 * Runs vitest with its own run directory (results file and error side file are unique to this run, so two runs on one
 * host cannot read each other's), captures its exit code and stderr until the process has exited, then judges.
 * A signal, a timeout or a spawn failure is a failed run whatever the report says.
 */
export async function runGate(o: RunGateOptions): Promise<{ verdict: Verdict; exit: number; runDir: string; names: string[] }> {
  const runDir = mkdtempSync(join(tmpdir(), "witan-conformance-run-"));
  const resultsFile = join(runDir, "results.json");
  const errorsFile = join(runDir, "errors.json");
  const recordFile = join(runDir, "not-built.txt");
  writeFileSync(recordFile, "");
  const reporter = fileURLToPath(new URL("./error-reporter.ts", import.meta.url));
  const args = [...o.vitestArgs, "--reporter=json", `--reporter=${reporter}`, `--outputFile.json=${resultsFile}`, "--allowOnly=false"]; // .only would run one case and skip the rest: vitest then fails the file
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
      }, o.timeoutMs ?? 60 * 60_000);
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
      casesText: readFileSync(o.casesFile, "utf8"),
      ...(o.exactlyOnce ? { exactlyOnce: o.exactlyOnce } : {}),
    });
    let names: string[] = [];
    try {
      names = parseVitestJson(tryRead(resultsFile) ?? "").results.map((r) => r.fullName);
    } catch {
      names = [];
    }
    return { verdict, exit, runDir, names };
  } finally {
    rmSync(runDir, { recursive: true, force: true });
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const cwd = fileURLToPath(new URL("..", import.meta.url));
  const { verdict, names } = await runGate({
    cwd,
    vitestArgs: ["run", "--config", "vitest.run.config.ts", "--reporter=verbose", ...(process.env["WITAN_CONFORMANCE_TESTS"] ? ["-t", process.env["WITAN_CONFORMANCE_TESTS"]] : [])], // WITAN_CONFORMANCE_TESTS narrows a diagnostic run to the cases whose name matches; the gate verdict is then meaningless
    expectedFile: join(cwd, "expected-failures.txt"),
    skipsFile: join(cwd, "known-skips.txt"),
    casesFile: join(cwd, "cases.txt"),
    // These four run on deployment D5 only (src/run-d5.ts); a second or missing run would mean a file touched the S-nn extension or skipped them.
    exactlyOnce: ["TC-LEAK-012", "TC-LEAK-013", "TC-LEAK-076", "TC-LEAK-077"],
    timeoutMs: 3 * 60 * 60_000, // the slice 2c cases (throttling, holds, the upgrade) take the run past the one hour a run of slice 2b took
  });
  // `node src/expected.ts --write-cases` rewrites cases.txt from this run (review the diff: it is the list of cases).
  if (process.argv.includes("--write-cases")) {
    writeFileSync(join(cwd, "cases.txt"), `${CASES_HEADER}${[...names].sort().join("\n")}\n`);
    console.log(`cases.txt written: ${names.length} cases`);
  }
  console.log(report(verdict));
  process.exit(verdict.ok ? 0 : 1);
}
