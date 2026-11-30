// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Cases for requirements the server does not build yet (next ticket). Each is declared at describe level with notBuilt(id, reason), two string literals:
// it records (full test name, id), is skipped as "not built yet" and has no body; its pair is listed in expected-failures.txt. When the
// requirement is built the call is replaced by a real case and the line is removed from the list (the gate fails
// a listed pair that no longer records).
import { describe } from "vitest";
import { notBuilt } from "./support.js";

export function notBuiltCases(): void {
  describe("TC-AUTH-030 sign-in throttling", () => {
    notBuilt("TC-AUTH-030", "sign-in throttling (REQ-SEC-062, 069), the email address safeguards (g1 to g4, l; REQ-PRIN-024, 025, REQ-SEC-048)");
  });
  describe("TC-AUTH-031 minimum password length and blocklist", () => {
    notBuilt("TC-AUTH-031", "every path other than the setup CLI that sets a password (admin create, self change, reset), the blocklist (REQ-SEC-064), the second-factor requirement and the email local part (REQ-PRIN-023); TC-AUTH-031 (a) to (c) on the setup path run in oauth.ts");
  });
  describe("TC-AUTH-032 a change of client authentication method or redirect URI hosts resets the agent", () => {
    notBuilt("TC-AUTH-032", "agent reset on registration change (REQ-PRIN-022)");
  });
  describe("TC-AUTH-035 signing-key rotation and compromise", () => {
    notBuilt("TC-AUTH-035", "signing-key rotation and revocation actions (REQ-SEC-067)");
  });
  describe("REQ-SEC-068 test-only components", () => {
    notBuilt("REQ-SEC-068 key lifecycle log", "the key lifecycle log (REQ-CRYPT-072); the hook writes to the test-only table test_key_log (decision #106)");
  });
}
