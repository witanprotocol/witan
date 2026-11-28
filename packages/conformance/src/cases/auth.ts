// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// TC-AUTH cases (spec/security/conformance-cases.md section 5). The runnable bodies are written by a
// separate builder (BP-13b); until then each case is a todo named by its TC ID.
import { describe, it } from "vitest";
import type { ServerAdapter } from "../adapter.js";

const CASES = [
  "TC-AUTH-001 no token",
  "TC-AUTH-002 wrong audience or issuer",
  "TC-AUTH-003 expired token",
  "TC-AUTH-004 access token lifetime and contents",
  "TC-AUTH-006 built-in group removal takes effect on the next request",
  "TC-AUTH-010 disabled, deleted or revoked users are cut off",
  "TC-AUTH-012 refresh token rotation, reuse detection and storage",
  "TC-AUTH-014 CIMD validation",
  "TC-AUTH-015 dynamic registration is off by default",
  "TC-AUTH-017 metadata and PKCE",
  "TC-AUTH-018 no tokens without a human",
  "TC-AUTH-019 identity is not the email address",
  "TC-AUTH-021 client self-description does not change the agent",
  "TC-AUTH-023 sign-out revokes at once",
  "TC-AUTH-024 absolute session lifetime",
  "TC-AUTH-025 one fixed OAuth scope",
] as const;

export function authCases(_adapter: () => ServerAdapter): void {
  describe("TC-AUTH", () => {
    for (const name of CASES) it.todo(name);
  });
}
