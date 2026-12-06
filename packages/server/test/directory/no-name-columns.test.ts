// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// A scan of the source (BP-33 Task 7, the global constraints): no code path reads or writes a plaintext name or password hash column of `users` (REQ-CRYPT-111
// item 2, TC-AUTH-049 b), and no `select ... from users` in the web layer selects more than the class M columns (`status`, `is_admin`, `person_id`).
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative } from "node:path";
import { describe, expect, it } from "vitest";

const SRC = new URL("../../src/", import.meta.url).pathname;
function walk(dir: string): string[] {
  return readdirSync(dir).flatMap((f) => {
    const p = join(dir, f);
    return statSync(p).isDirectory() ? walk(p) : p.endsWith(".ts") ? [p] : [];
  });
}
const FILES = walk(SRC).map((p) => ({ path: relative(SRC, p), text: readFileSync(p, "utf8") }));
/** The code of a file without its comments (a comment may name the old columns). */
const code = (t: string): string => t.replace(/\/\*[\s\S]*?\*\//g, "").replace(/(^|[^:])\/\/.*$/gm, "$1");

describe("no plaintext name or hash column is read or written", () => {
  it("no SQL in src names users.username, users.password_hash or a bare username or password_hash column of users", () => {
    const hits: string[] = [];
    for (const f of FILES) {
      const t = code(f.text);
      // A string literal that is SQL on `users` and names one of the old columns (a route path with `:username` is not SQL). URL objects (`u.username`) are not SQL.
      if (/["'`][^"'`]*\b(from|update|into|join)\s+users\b[^"'`]*\b(username|password_hash)\b[^"'`]*["'`]/.test(t)) hits.push(f.path);
    }
    expect(hits).toEqual([]);
  });

  it("every select from users in the web layer reads only class M columns", () => {
    const bad: string[] = [];
    for (const f of FILES.filter((x) => x.path.startsWith("web/"))) {
      for (const m of code(f.text).matchAll(/select\s+([^;`"]*?)\s+from\s+users\b/gi)) {
        const cols = (m[1] ?? "").split(",").map((c) => c.trim().replace(/^u\./, "").replace(/\s+as\s+\w+$/i, ""));
        for (const c of cols) if (!/^(status|is_admin|person_id|1|count\(\*\)(::int)?)$/.test(c)) bad.push(`${f.path}: ${c}`);
      }
    }
    expect(bad).toEqual([]);
  });
});
