// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Cases for requirements the server does not build yet. `notBuilt(id, fn)` makes the test PASS when `fn` throws the
// dedicated `NotBuiltYet` error (an instance check, never message text) and records `id` in this run's file
// (WITAN_NOTBUILT_FILE, made by the gate). Any other throw fails the test; so does `fn` succeeding ("now built").
// The gate compares the recorded ids with expected-failures.txt, so nothing here depends on parsing a failure.
import { appendFileSync } from "node:fs";

export class NotBuiltYet extends Error {
  override name = "NotBuiltYet";
}

/** Throws `NotBuiltYet`: the body of a case whose requirement does not exist yet. */
export function notYet(reason: string): never {
  throw new NotBuiltYet(reason);
}

export function notBuilt(id: string, fn: () => unknown): () => Promise<void> {
  return async () => {
    const file = process.env["WITAN_NOTBUILT_FILE"];
    if (file === undefined || file === "") throw new Error(`${id}: WITAN_NOTBUILT_FILE is not set; run the conformance suite through the gate (node src/expected.ts)`);
    try {
      await fn();
    } catch (e) {
      if (e instanceof NotBuiltYet) {
        appendFileSync(file, `${id}\n`);
        return;
      }
      throw e;
    }
    throw new Error(`now built: remove ${id} from expected-failures.txt`);
  };
}
