// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { describe, expect, it } from "vitest";
import { ContextUnavailable, failureClass } from "../../src/authz/context.js";

/** The class of an `unavailable` answer for the operator's log: a class only, never a message that could carry a name, an ID or content. */
describe("failureClass", () => {
  it("names the decision of the context, a database error code, a pool that gave no connection, or error", () => {
    expect(failureClass(new ContextUnavailable("key_service"))).toBe("key_service");
    expect(failureClass(new ContextUnavailable())).toBe("error");
    expect(failureClass(Object.assign(new Error("canceling statement due to statement timeout: select 'Quarterly plan'"), { code: "57014" }))).toBe("db_57014");
    expect(failureClass(new Error("timeout exceeded when trying to connect"))).toBe("pool_timeout");
    expect(failureClass(new Error("something with Quarterly plan in it"))).toBe("error");
    expect(failureClass("not an error")).toBe("error");
  });
});
