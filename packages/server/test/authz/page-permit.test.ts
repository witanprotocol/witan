// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { describe, expect, it } from "vitest";
import type { PagePermit, Permit } from "../../src/authz/permit.js";
import type { openVersions } from "../../src/items/sealing.js";

// The two brands are disjoint (Task 9): a page can never use a tool's permit as its own, and a tool function that takes `Permit` can never take a
// page permit. The checks are the compiler's (`pnpm typecheck`); the test body only keeps the file in the run.
describe("page permit and tool permit types", () => {
  it("are not assignable to each other, and openVersions accepts either", () => {
    const takesToolPermit = (p: Permit): string => p.id;
    const takesPagePermit = (p: PagePermit): string => p.id;
    const tool = null as unknown as Permit;
    const page = null as unknown as PagePermit;
    // Never called: only the compiler looks at these lines.
    const _typesOnly = (): void => {
      // @ts-expect-error a page permit is not a tool permit
      takesToolPermit(page);
      // @ts-expect-error a tool permit is not a page permit
      takesPagePermit(tool);
      // @ts-expect-error a plain object with the right fields is neither
      takesToolPermit({ id: "iv_1", scopeId: "s", status: "pending", writerHandle: "h", targetScopeId: null, personHandle: "h", agentClientId: "a" });
    };
    void _typesOnly;
    const open: Parameters<typeof openVersions>[0] = [tool, page];
    expect(open).toHaveLength(2);
  });
});
