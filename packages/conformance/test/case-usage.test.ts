// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { readdirSync, readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { checkCaseSource } from "../src/lint-cases.js";
import { ID_PATTERN } from "../src/expected.js";
import { notBuilt, NOT_BUILT_ID } from "../src/not-built.js";

const casesDir = resolve(import.meta.dirname, "../src/cases");

describe("notBuilt cannot hide code", () => {
  it("accepts the declaration form", () => {
    expect(checkCaseSource("x.ts", `it("a", notBuilt("TC-AUTH-030", "sign-in throttling (REQ-SEC-062)"));`)).toEqual([]);
  });
  it.each([
    ["a callback that masks an assertion", `it("a", notBuilt("TC-AUTH-030", () => { expect(1).toBe(1); throw new Error("x"); }));`],
    ["an async callback", `it("a", notBuilt("TC-AUTH-030", async () => {}));`],
    ["a reason held in a variable", `it("a", notBuilt("TC-AUTH-030", reason));`],
    ["a template literal reason", "it(\"a\", notBuilt(\"TC-AUTH-030\", `x`));"],
    ["notYet called in a case file", `import { notYet } from "./support.js"; notYet("x");`],
    ["the error class used directly", `throw new NotBuiltYet("x");`],
    ["an import from not-built.js", `import { notBuilt } from "../not-built.js";`],
  ])("rejects %s", (_n, src) => expect(checkCaseSource("x.ts", src)).not.toEqual([]));
  it("the case files pass the check (support.ts only re-exports notBuilt)", () => {
    for (const f of readdirSync(casesDir).filter((n) => n.endsWith(".ts") && n !== "support.ts")) expect(checkCaseSource(f, readFileSync(join(casesDir, f), "utf8")), f).toEqual([]);
  });
  it("the gate and the declaration use one id pattern", () => expect(ID_PATTERN.source).toBe(NOT_BUILT_ID.source));
  it("takes no callback and refuses a bad id at declaration", () => {
    expect(notBuilt.length).toBe(2);
    for (const id of ["ID-1", "TC-AUTH-030\nTC-AUTH-031", "tc-auth-030", "TC-AUTH-30"]) expect(() => notBuilt(id, "x"), id).toThrow(/bad id/);
  });
});
