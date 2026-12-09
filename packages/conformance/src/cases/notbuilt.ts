// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Cases for requirements the server does not build yet (next ticket). Each is declared at describe level with notBuilt(id, reason), two string literals:
// it records (full test name, id), is skipped as "not built yet" and has no body; its pair is listed in expected-failures.txt. When the
// requirement is built the call is replaced by a real case and the line is removed from the list (the gate fails
// a listed pair that no longer records).
import { describe } from "vitest";
import { notBuilt } from "./support.js";

export function notBuiltCases(): void {
  describe("TC-AUTH-031 minimum password length and blocklist", () => {
    notBuilt("TC-AUTH-031 other paths and clauses", "the clause reads the admin page and is written at the first run against the merged admin page (BP-39 Step 3); track C had no server with the admin page to run it on");
  });
  describe("TC-AUTH-032 a change of client authentication method or redirect URI hosts resets the agent", () => {
    notBuilt("TC-AUTH-032", "runs 1, 2 and 4 need private_key_jwt for chatgpt, which is not built (decision #62); runs 3 and 5 are in admin-clauses.ts");
    notBuilt("TC-AUTH-032 sixth run", "the harness listener always has a port, so claude's document cannot be served from an HTTPS URL with no port (the spec requires this run reported as skipped then, never as passed); it also builds on runs 1 to 4, which are not built");
  });
  describe("TC-AUTH-035 signing-key rotation and compromise", () => {
    notBuilt("TC-AUTH-035", "signing-key rotation and revocation actions (REQ-SEC-067)");
  });
}
