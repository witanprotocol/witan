// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { describe, expect, it } from "vitest";
import { judge, parseExpected, report, resultsFromVitestJson } from "../src/expected.js";

const exp = parseExpected("# comment\n\nTC-A one\tnot built yet\nTC-B two\tnot built yet\n");

describe("expected-failures gate", () => {
  it("passes when the only failures are the listed ones", () => {
    const v = judge([{ fullName: "TC-A one", status: "failed", message: "not built yet" }, { fullName: "TC-B two", status: "failed", message: "not built yet" }, { fullName: "TC-C", status: "passed" }], exp, new Map(), [], 1);
    expect(v.ok).toBe(true);
    expect(v.outstanding.map(([n]) => n)).toEqual(["TC-A one", "TC-B two"]);
  });
  it("fails on a regression: a failing case that is not listed", () => {
    const v = judge([{ fullName: "TC-A one", status: "failed", message: "not built yet" }, { fullName: "TC-B two", status: "failed", message: "not built yet" }, { fullName: "TC-C", status: "failed" }], exp);
    expect(v.ok).toBe(false);
    expect(v.unexpectedFailures).toEqual(["TC-C"]);
  });
  it("fails when a listed case starts passing", () => {
    const v = judge([{ fullName: "TC-A one", status: "passed" }, { fullName: "TC-B two", status: "failed", message: "not built yet" }], exp);
    expect(v.ok).toBe(false);
    expect(v.unexpectedPasses).toEqual(["TC-A one"]);
  });
  it("fails when a listed case is skipped or missing", () => {
    const v = judge([{ fullName: "TC-A one", status: "skipped" }], exp);
    expect(v.ok).toBe(false);
    expect(v.skippedExpected).toEqual(["TC-A one"]);
    expect(v.missing).toEqual(["TC-B two"]);
  });
  it("fails on an empty run", () => {
    expect(judge([], new Map()).ok).toBe(false);
    expect(report(judge([], new Map()))).toContain("FAILED");
  });
  it("reads vitest json results", () => {
    const text = JSON.stringify({ testResults: [{ assertionResults: [{ fullName: "x y", status: "failed" }] }] });
    expect(resultsFromVitestJson(text)).toEqual([{ fullName: "x y", status: "failed" }]);
  });
});
