// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Cases for requirements the server does not build yet (next ticket). Each is declared with notBuilt and two string literals, an id and a reason:
// it records (full test name, id), is skipped as "not built yet" and has no body; its pair is listed in expected-failures.txt. When the
// requirement is built the call is replaced by a real case and the line is removed from the list (the gate fails
// a listed pair that no longer records).
import { describe, it } from "vitest";
import { notBuilt } from "./support.js";

export function notBuiltCases(): void {
  describe("TC-AUTH-030 sign-in throttling", () => {
    it("TC-AUTH-030 repeated failures are throttled per person and per source", notBuilt("TC-AUTH-030", "sign-in throttling (REQ-SEC-062)"));
  });
  describe("TC-AUTH-031 minimum password length and blocklist", () => {
    it("TC-AUTH-031 short and blocklisted passwords are refused on every path that sets one", notBuilt("TC-AUTH-031", "password blocklist (REQ-SEC-064) and a harness path to the setup CLI (REQ-SEC-063)"));
  });
  describe("TC-AUTH-032 a change of client authentication method or redirect URI hosts resets the agent", () => {
    it("TC-AUTH-032 the agent is reset to new when its registration changes", notBuilt("TC-AUTH-032", "agent reset on registration change (REQ-PRIN-022)"));
  });
  describe("TC-AUTH-035 signing-key rotation and compromise", () => {
    it("TC-AUTH-035 rotate, revoke a retired key, restart, revoke the current key, restore", notBuilt("TC-AUTH-035", "signing-key rotation and revocation actions (REQ-SEC-067)"));
  });
  describe("REQ-SEC-068 test-only components", () => {
    it("REQ-SEC-068 the key lifecycle log records each use of the signing hook", notBuilt("REQ-SEC-068 key lifecycle log", "the key lifecycle log (REQ-CRYPT-072); the hook writes to the test-only table test_key_log (decision #106)"));
  });
}
