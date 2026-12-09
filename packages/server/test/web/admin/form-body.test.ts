// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Task 1: the one parser of an admin POST body (Kai I6, #263).
import { describe, expect, it } from "vitest";
import { parseForm } from "../../../src/web/admin/form-body.js";

describe("parseForm", () => {
  const spec = { fields: ["name"], prefixes: ["c__"] };

  it("returns the typed fields, with csrf and token kept apart", () => {
    const f = parseForm({ csrf: "c", token: "t", name: "Sales", c__private__read: "allow" }, spec);
    expect(f?.csrf).toBe("c");
    expect(f?.token).toBe("t");
    expect(f?.get("name")).toBe("Sales");
    expect(f?.withPrefix("c__")).toEqual({ private__read: "allow" });
    expect(f?.fields).not.toHaveProperty("csrf");
  });

  it("refuses a field sent twice, a field that is not a string and a field the form kind does not know", () => {
    expect(parseForm({ name: ["deny", "allow"] }, spec)).toBeNull();
    expect(parseForm({ name: { a: "1" } }, spec)).toBeNull();
    expect(parseForm({ name: "x", extra: "1" }, spec)).toBeNull();
    expect(parseForm({ csrf: ["a", "b"] }, spec)).toBeNull();
    expect(parseForm({ "c__bad name": "1" }, spec)).toBeNull();
    expect(parseForm("text", spec)).toBeNull();
    expect(parseForm(["a"], spec)).toBeNull();
  });

  it("takes an empty body as no fields", () => {
    expect(parseForm(undefined, spec)?.fields).toEqual({});
  });

  it("does not read an inherited name as a field", () => {
    expect(parseForm({ name: "x" }, spec)?.get("constructor")).toBeUndefined();
  });
});
