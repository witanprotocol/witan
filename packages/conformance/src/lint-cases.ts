// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// A source check for the case files: `notBuilt(id, reason)` is the only way to declare a not-built case, and it takes
// two string literals. Anything else (a callback, a variable, a leftover `notYet` or `NotBuiltYet`) could let a case
// run code under a pass, so the check fails it. Run by test/case-usage.test.ts over src/cases/*.ts.
const CALL = /\bnotBuilt\s*\(/g;
const GOOD = /\bnotBuilt\(\s*"[^"\\\n]*"\s*,\s*"(?:[^"\\\n]|\\.)*"\s*\)/g;

export function checkCaseSource(file: string, text: string): string[] {
  const problems: string[] = [];
  const calls = (text.match(CALL) ?? []).length;
  const good = (text.match(GOOD) ?? []).length;
  if (calls !== good) problems.push(`${file}: ${calls - good} notBuilt call(s) are not notBuilt("<id>", "<reason>") with two string literals`);
  if (/\bnotYet\b|\bNotBuiltYet\b/.test(text)) problems.push(`${file}: notYet/NotBuiltYet must not be used in case files`);
  if (/\bnot-built(\.js)?["']/.test(text)) problems.push(`${file}: import notBuilt from ./support.js only`);
  return problems;
}
