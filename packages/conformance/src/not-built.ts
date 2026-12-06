// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Cases for requirements the server does not build yet. `notBuilt(id, reason)` is called at describe level only. It
// declares the case with `it.todo("<id> [not built yet: <reason>]")`: there is no test body and there are no hooks, so
// no code runs for the case and nothing can mask a failure (a dynamic skip inside a running test could). It also
// records {id, title, reason} in this run's file (WITAN_NOTBUILT_FILE, made by the gate) when the case is collected.
// The gate compares the records with expected-failures.txt and requires each case to end as todo, never passed,
// failed or skipped. When the requirement is built, replace the `notBuilt` call with a real `it(...)` and remove the
// line from the list (the gate fails on a listed case that did not record).
import { appendFileSync } from "node:fs";
import { expect, it } from "vitest";

/** An id: a test or requirement id and optionally a short lowercase qualifier. No newline can match. */
export const NOT_BUILT_ID = /^(TC|REQ)-[A-Z]+-[0-9]{3}[a-z0-9 (),-]*$/;

/** The name of the todo case (the last part of its full test name). */
export const notBuiltTitle = (id: string, reason: string): string => `${id} [not built yet: ${reason}]`;

export function notBuilt(id: string, reason: string): void {
  if (!NOT_BUILT_ID.test(id)) throw new Error(`notBuilt: bad id ${JSON.stringify(id)} (must match ${String(NOT_BUILT_ID)})`);
  if (/[\t\r\n]/.test(reason) || reason === "") throw new Error(`notBuilt: ${id}: the reason must be one non-empty line without tabs`);
  if (expect.getState().currentTestName !== undefined) throw new Error(`notBuilt: ${id}: call notBuilt at describe level, never inside a running test`);
  const file = process.env["WITAN_NOTBUILT_FILE"];
  if (file === undefined || file === "") throw new Error(`${id}: WITAN_NOTBUILT_FILE is not set; run the conformance suite through the gate (node src/expected.ts)`);
  const title = notBuiltTitle(id, reason);
  appendFileSync(file, `${JSON.stringify({ id, title, reason })}\n`);
  it.todo(title);
}
