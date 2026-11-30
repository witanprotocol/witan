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
interface Suiteish {
  errors(): readonly Errorish[];
  children?: { allSuites(): Iterable<Suiteish> };
  name?: string;
  moduleId?: string;
}
const text = (e: Errorish): string => (e.message ?? e.stack ?? String(e)).split("\n")[0] ?? "error";

export default class ErrorReporter {
  onTestRunEnd(modules: readonly Suiteish[], unhandled: readonly Errorish[], reason?: string): void {
    const out: string[] = [];
    if (reason === "interrupted") out.push("run interrupted");
    for (const m of modules) {
      for (const e of m.errors()) out.push(`module ${m.moduleId ?? "?"}: ${text(e)}`);
      for (const s of m.children?.allSuites() ?? []) for (const e of s.errors()) out.push(`suite ${s.name ?? "?"}: ${text(e)}`);
    }
    for (const e of unhandled) out.push(`unhandled: ${text(e)}`);
    const file = process.env.WITAN_ERRORS_FILE;
    if (file) writeFileSync(file, JSON.stringify(out));
  }
}
