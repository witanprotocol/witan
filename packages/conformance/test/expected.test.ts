// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { describe, expect, it } from "vitest";
import { parseExpected, parseVitestJson, report, evaluate } from "../src/expected.js";

describe("expected-failures.txt", () => {
  it("reads <id><TAB><reason>, skipping comments and blank lines", () => {
    const m = parseExpected("# c\n\nTC-A (a)\tnot built\nTC-B\twhy: here\n");
    expect([...m]).toEqual([["TC-A (a)", "not built"], ["TC-B", "why: here"]]);
  });
});
describe("results", () => {
  it("reads vitest json results", () => {
    const text = JSON.stringify({ testResults: [{ name: "f", status: "passed", assertionResults: [{ fullName: "x y", status: "passed" }] }] });
    expect(parseVitestJson(text).results).toEqual([{ fullName: "x y", status: "passed" }]);
  });
  it("reports a failed gate", () => {
    const v = evaluate({ resultsText: undefined, vitestExit: 0, expectedText: "", skipsText: "", errorsText: undefined, stderrText: undefined, recordedText: undefined });
    expect(report(v)).toContain("conformance gate: FAILED");
  });
});
