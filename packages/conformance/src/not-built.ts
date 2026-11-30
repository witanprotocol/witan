// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Cases for requirements the server does not build yet. `notBuilt(id, reason)` DECLARES the case: it takes no
// callback, so no case code can run inside it and nothing can mask a real assertion. The returned test function only
// records the pair (full test name, id) in this run's file (WITAN_NOTBUILT_FILE, made by the gate) and then SKIPS
// with the note "not built yet: <reason>", so vitest and the results file say "skipped, not built yet", never "passed".
// The gate compares the recorded pairs with expected-failures.txt. When the requirement is built, replace the
// `notBuilt` call with a real test body and remove the line from the list (the gate fails on a listed case that did
// not record).
import { appendFileSync } from "node:fs";
import type { TestContext } from "vitest";

/** An id: a test or requirement id and optionally a short lowercase qualifier. No newline can match. */
export const NOT_BUILT_ID = /^(TC|REQ)-[A-Z]+-[0-9]{3}[a-z0-9 ()-]*$/;

/** The vitest full name of a test (suite titles and test title joined by a space), as the JSON reporter prints it. */
export function fullNameOf(ctx: TestContext): string {
  const names: string[] = [ctx.task.name];
  for (let s = ctx.task.suite; s !== undefined; s = s.suite) if (s.name !== "") names.unshift(s.name);
  return names.join(" ");
}

export function notBuilt(id: string, reason: string): (ctx: TestContext) => Promise<void> {
  if (!NOT_BUILT_ID.test(id)) throw new Error(`notBuilt: bad id ${JSON.stringify(id)} (must match ${String(NOT_BUILT_ID)})`);
  return async (ctx) => {
    const file = process.env["WITAN_NOTBUILT_FILE"];
    if (file === undefined || file === "") throw new Error(`${id}: WITAN_NOTBUILT_FILE is not set; run the conformance suite through the gate (node src/expected.ts)`);
    appendFileSync(file, `${JSON.stringify({ id, name: fullNameOf(ctx), reason })}\n`);
    // The JSON results file carries test meta, so it says why this case is skipped (status "skipped", meta.notBuilt).
    (ctx.task.meta as Record<string, unknown>)["notBuilt"] = `not built yet: ${reason}`;
    ctx.skip(`not built yet: ${reason}`);
  };
}
