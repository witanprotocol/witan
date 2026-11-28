// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { describe, expect, it } from "vitest";
import { nxEq, type Captured } from "../src/assertions.js";

const base = (over: Partial<Captured> = {}): Captured => ({
  status: 404,
  headers: { "content-type": "application/json", "x-request-id": "req-1", date: "Sat, 28 Nov 2026 10:00:00 GMT" },
  body: '{"error":"not_found","request_id":"req-1"}',
  ...over,
});

describe("nxEq", () => {
  it("treats responses differing only in request ID and Date as equal", () => {
    const a = base();
    const b = base({
      headers: { "content-type": "application/json", "x-request-id": "req-2", date: "Sat, 28 Nov 2026 10:00:07 GMT" },
      body: '{"error":"not_found","request_id":"req-2"}',
    });
    expect(nxEq(a, b, ["req-1", "req-2"])).toEqual({ equal: true });
  });

  it("is unequal when one header differs", () => {
    const b = base({ headers: { ...base().headers, "cache-control": "no-store" } });
    const r = nxEq(base(), b, ["req-1", "req-1"]);
    expect(r.equal).toBe(false);
  });

  it("is unequal when a header value differs", () => {
    const b = base({ headers: { ...base().headers, "content-type": "text/plain" } });
    expect(nxEq(base(), b, ["req-1"]).equal).toBe(false);
  });

  it("is unequal on status or body structure", () => {
    expect(nxEq(base(), base({ status: 403 }), ["req-1"]).equal).toBe(false);
    expect(nxEq(base(), base({ body: '{"error":"forbidden"}' }), ["req-1"]).equal).toBe(false);
  });

  it("header names compare case-insensitively", () => {
    const b = base({ headers: { "Content-Type": "application/json", "X-Request-Id": "req-1", Date: "x" } });
    expect(nxEq(base(), b, ["req-1"]).equal).toBe(true);
  });
});
