// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { checkSpdx } from "./check-spdx.mjs";

function fixture(content) {
  const root = mkdtempSync(join(tmpdir(), "spdx-"));
  const dir = join(root, "packages", "p", "src");
  mkdirSync(dir, { recursive: true });
  const file = join(dir, "a.ts");
  writeFileSync(file, content);
  return { root, file };
}

test("returns a file lacking the header", () => {
  const { root, file } = fixture("export const a = 1;\n");
  assert.deepEqual(checkSpdx(root), [file]);
});

test("returns a file with only one header line", () => {
  const { root, file } = fixture("// SPDX-License-Identifier: Apache-2.0\nexport const a = 1;\n");
  assert.deepEqual(checkSpdx(root), [file]);
});

test("returns [] for a file with both header lines", () => {
  const { root } = fixture(
    "// SPDX-License-Identifier: Apache-2.0\n// Copyright 2026 The Witan Authors\nexport const a = 1;\n",
  );
  assert.deepEqual(checkSpdx(root), []);
});

test("returns a SQL migration lacking the header and accepts one with it", () => {
  const root = mkdtempSync(join(tmpdir(), "spdx-"));
  const dir = join(root, "packages", "p", "migrations");
  mkdirSync(dir, { recursive: true });
  const bad = join(dir, "0001_a.sql");
  writeFileSync(bad, "-- Up Migration\nselect 1;\n");
  writeFileSync(join(dir, "0002_b.sql"), "-- SPDX-License-Identifier: Apache-2.0\n-- Up Migration\nselect 1;\n");
  assert.deepEqual(checkSpdx(root), [bad]);
});
