// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// A vitest reporter that records every error the JSON reporter can lose: module, suite (hook) and unhandled errors.
// It always writes the side file named by WITAN_ERRORS_FILE at the end of the run, an empty list when clean, so the
// gate can tell "no errors" from "the reporter never ran".
import { writeFileSync } from "node:fs";

interface Errorish {
  message?: string;
  stack?: string;
}
interface Testish {
  fullName?: string;
  result(): { state?: string; errors?: readonly Errorish[] };
  options?: { fails?: unknown; mode?: string };
  attempts?(): readonly { errors?: readonly Errorish[]; retryIndex?: number; repeatIndex?: number }[];
  diagnostic(): { retryCount?: number; repeatCount?: number; flaky?: boolean } | undefined;
}
interface Suiteish {
  errors(): readonly Errorish[];
  children?: { allSuites(): Iterable<Suiteish>; allTests(): Iterable<Testish> };
  name?: string;
  moduleId?: string;
}
const text = (e: Errorish): string => (e.message ?? e.stack ?? String(e)).split("\n")[0] ?? "error";

export default class ErrorReporter {
  onTestRunEnd(modules: readonly Suiteish[], unhandled: readonly Errorish[], reason?: string): void {
    const out: string[] = [];
    if (reason === "interrupted") out.push("run interrupted");
    for (const m of modules) {
      // every test's own error list (a failing afterEach or a soft assertion can sit on a test that reads passed) and any retry
      for (const t of m.children?.allTests() ?? []) {
        const name = t.fullName ?? "?";
        for (const e of t.result().errors ?? []) out.push(`test ${name} (${t.result().state ?? "?"}): ${text(e)}`);
        // every attempt, whatever the final state: a hook error on a skipped or passed test lives only here
        for (const a of t.attempts?.() ?? []) for (const e of a.errors ?? []) out.push(`test ${name} attempt ${a.retryIndex ?? 0}/${a.repeatIndex ?? 0}: ${text(e)}`);
        // a modifier that inverts or waives a result
        // vitest itself reads `!!options.fails`, so any truthy value (1, "false", {}) inverts the result
        if (t.options?.fails) out.push(`test ${name} uses fails: a failing case would read as passed`);
        // a test that ended skipped without being declared skip or todo skipped itself at run time (ctx.skip(), even in a finally
        // that hid a failed assertion); only a static it.skip never runs
        const mode = t.options?.mode;
        if (t.result().state === "skipped" && mode !== "skip" && mode !== "todo") out.push(`test ${name} ended skipped but was not declared skip or todo (mode ${mode ?? "?"}): a dynamic skip can hide a failure`);
        const d = t.diagnostic();
        if (d !== undefined && ((d.retryCount ?? 0) > 0 || (d.repeatCount ?? 0) > 0 || d.flaky === true)) out.push(`test ${t.fullName ?? "?"} was retried or repeated (retry ${d.retryCount ?? 0}, repeat ${d.repeatCount ?? 0}): a case must pass on its first run`);
      }
      for (const e of m.errors()) out.push(`module ${m.moduleId ?? "?"}: ${text(e)}`);
      for (const s of m.children?.allSuites() ?? []) for (const e of s.errors()) out.push(`suite ${s.name ?? "?"}: ${text(e)}`);
    }
    for (const e of unhandled) out.push(`unhandled: ${text(e)}`);
    const file = process.env.WITAN_ERRORS_FILE;
    if (file) writeFileSync(file, JSON.stringify(out));
  }
}
