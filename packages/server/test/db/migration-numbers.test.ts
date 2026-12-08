// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { readdirSync } from "node:fs";
import { describe, expect, it } from "vitest";

// A database that already ran the migrations of main must be able to run the ones a later branch adds: each number is used once, so a new migration
// always sorts after every applied one (a runner may skip or refuse one that would sort in among applied migrations).
describe("migration prefixes are unique", () => {
  for (const dir of ["migrations", "migrations-keyring"]) {
    it(dir, () => {
      // A migration that cannot run in a transaction (VACUUM) is a JavaScript file; it shares the numbering.
      const names = readdirSync(new URL(`../../${dir}/`, import.meta.url)).filter((n) => n.endsWith(".sql") || n.endsWith(".js"));
      expect(names.every((n) => /^\d{4}_[a-z0-9_]+\.(sql|js)$/.test(n))).toBe(true);
      const prefixes = names.map((n) => n.slice(0, 4));
      const duplicates = prefixes.filter((p, i) => prefixes.indexOf(p) !== i);
      expect(duplicates).toEqual([]);
    });
  }
});
