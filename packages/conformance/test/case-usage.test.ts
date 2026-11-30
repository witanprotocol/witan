// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { readdirSync, readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { checkCaseSource } from "../src/lint-cases.js";
import { ID_PATTERN } from "../src/expected.js";
import { notBuilt, NOT_BUILT_ID } from "../src/not-built.js";

const casesDir = resolve(import.meta.dirname, "../src/cases");

const GOOD = `import { describe, it } from "vitest";\nimport { notBuilt } from "./support.js";\n`;
const wrap = (body: string): string => `${GOOD}describe("S", () => { ${body} });`;

describe("notBuilt cannot hide code", () => {
  it("accepts the declaration form: a describe-level statement with two string literals", () => {
    expect(checkCaseSource("x.ts", wrap(`notBuilt("TC-AUTH-030", "sign-in throttling (REQ-SEC-062)");`))).toEqual([]);
    expect(checkCaseSource("x.ts", `${GOOD}export function f(): void { describe("S", () => { it("a", () => {}); notBuilt("TC-AUTH-030", "x"); describe("T", () => { notBuilt("TC-AUTH-031", "y"); }); }); }`)).toEqual([]);
  });
  it.each([
    ["a callback", wrap(`notBuilt("TC-AUTH-030", () => { throw new Error("x"); });`)],
    ["a reason held in a variable", wrap(`notBuilt("TC-AUTH-030", reason);`)],
    ["a template literal reason", wrap("notBuilt(\"TC-AUTH-030\", `x`);")],
    ["a third argument", wrap(`notBuilt("TC-AUTH-030", "x", () => {});`)],
    ["inside a test (expect.soft, Remy)", wrap(`it("a", () => { expect.soft(1).toBe(2); notBuilt("TC-AUTH-030", "x"); });`)],
    ["inside a test, after a passing assertion", wrap(`it("a", () => { expect(1).toBe(1); notBuilt("TC-AUTH-030", "x"); });`)],
    ["inside try/catch", wrap(`it("a", () => { try { notBuilt("TC-AUTH-030", "x"); } catch { /* */ } });`)],
    ["inside finally (Rex, Sol)", wrap(`it("a", () => { try { run(); } finally { notBuilt("TC-AUTH-030", "x"); } });`)],
    ["inside a hook", wrap(`afterEach(() => { notBuilt("TC-AUTH-030", "x"); });`)],
    ["at file level, outside describe", `${GOOD}notBuilt("TC-AUTH-030", "x");`],
    ["in a helper function body", `${GOOD}function helper(): void { notBuilt("TC-AUTH-030", "x"); }`],
    ["as the argument of it(...)", wrap(`it("a", notBuilt("TC-AUTH-030", "x"));`)],
    ["aliased", wrap(`const nb = notBuilt; nb("TC-AUTH-030", "x");`)],
    ["passed on", wrap(`[1].forEach(notBuilt);`)],
    ["it.todo by hand", wrap(`it.todo("TC-AUTH-030 sneaky");`)],
    ["test.todo by hand", wrap(`test.todo("TC-AUTH-030 sneaky");`)],
    ["it['todo'] by hand", wrap(`it["todo"]("TC-AUTH-030 sneaky");`)],
    ["it.fails (Rex, Sol)", wrap(`it.fails("a", () => { throw new Error("x"); });`)],
    ["test.fails", wrap(`test.fails("a", () => {});`)],
    ["it['fails']", wrap(`it["fails"]("a", () => {});`)],
    ["fails in an options object", wrap(`it("a", { fails: true }, () => {});`)],
    ["it.skipIf", wrap(`it.skipIf(true)("a", () => {});`)],
    ["it.runIf", wrap(`it.runIf(false)("a", () => {});`)],
    ["describe.skipIf", wrap(`describe.skipIf(true)("a", () => {});`)],
    ["it.only", wrap(`it.only("a", () => {});`)],
    ["describe.only", wrap(`describe.only("a", () => {});`)],
    ["ctx.skip() (Rex)", wrap(`it("a", (ctx) => { ctx.skip(); });`)],
    ["context.skip() in a finally", wrap(`it("a", (context) => { try { run(); } finally { context.skip("x"); } });`)],
    ["ctx['skip']()", wrap(`it("a", (ctx) => { ctx["skip"](); });`)],
    ["a destructured skip", wrap(`it("a", ({ skip }) => { skip(); });`)],
    ["it.skip inside a test", wrap(`it("a", () => { it.skip("b", () => {}); });`)],
    ["it.skip with a computed title", wrap(`it.skip(name, () => {});`)],
    ["it.skip not a describe-level statement", wrap(`const x = it.skip("a", () => {});`)],
    ["describe.skip", wrap(`describe.skip("a", () => {});`)],
    ["skip: true option", wrap(`it("a", { skip: true }, () => {});`)],
    ["a computed option key", wrap(`it("a", { ["fa" + "ils"]: true }, () => {});`)],
    ["a computed literal option key", wrap(`it("a", { ["fails"]: true }, () => {});`)],
    ["an option spread", wrap(`it("a", { ...opts }, () => {});`)],
    ["options held in a variable", wrap(`it("a", opts, () => {});`)],
    ["an unknown option key", wrap(`it("a", { retry: 2 }, () => {});`)],
    ["the retry option", wrap(`it("a", { repeats: 2 }, () => {});`)],
    ["notYet called in a case file", `import { notYet } from "./support.js"; notYet("x");`],
    ["the error class used directly", `throw new NotBuiltYet("x");`],
    ["an import from not-built.js", `import { notBuilt } from "../not-built.js";`],
  ])("rejects %s", (_n, src) => expect(checkCaseSource("x.ts", src)).not.toEqual([]));
  it("accepts a declared it.skip with a literal title, and a literal timeout option or number", () => {
    expect(checkCaseSource("x.ts", wrap(`it.skip("a", () => {}); it("b", { timeout: 5000 }, async () => {}); it("c", async () => {}, 660_000);`))).toEqual([]);
  });
  it("the case files pass the check (support.ts only re-exports notBuilt)", () => {
    for (const f of readdirSync(casesDir).filter((n) => n.endsWith(".ts") && n !== "support.ts")) expect(checkCaseSource(f, readFileSync(join(casesDir, f), "utf8")), f).toEqual([]);
  });
  it("the gate and the declaration use one id pattern", () => expect(ID_PATTERN.source).toBe(NOT_BUILT_ID.source));
  it("takes two strings and refuses a bad id, a bad reason or a call from inside a test", () => {
    expect(notBuilt.length).toBe(2);
    for (const id of ["ID-1", "TC-AUTH-030\nTC-AUTH-031", "tc-auth-030", "TC-AUTH-30"]) expect(() => notBuilt(id, "x"), id).toThrow(/bad id/);
    for (const reason of ["", "a\nb", "a\tb"]) expect(() => notBuilt("TC-AUTH-030", reason), JSON.stringify(reason)).toThrow(/reason/);
  });
});
