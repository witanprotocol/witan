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
    notBuilt("TC-AUTH-031 other paths and clauses", "the paths admin create (admin page, slice 3), the new password of REQ-SEC-076 item 3 and any reset are run on TC-AUTH-048 (i), (j) and TC-AUTH-047 where built, and the admin reset is slice 3; the value V of the operator's local list needs a mounted list (plan Task 3A); the email local part (REQ-PRIN-023) needs an account with an email address, which the seam does not create; the outbound traffic sink is not part of the harness; (e) second run needs the admin reset (slice 3)");
  });
  describe("TC-AUTH-032 a change of client authentication method or redirect URI hosts resets the agent", () => {
    notBuilt("TC-AUTH-032", "agent reset on registration change (REQ-PRIN-022)");
    notBuilt("TC-AUTH-032 fifth run", "the harness has no agent-registry fixture for runs 1 to 4 that run 5 builds on, and run 5 reads the admin page, which is not built (slice 3); the consent page warning for another port is covered by TC-AUTH-016 P1");
    notBuilt("TC-AUTH-032 sixth run", "the harness listener always has a port, so claude's document cannot be served from an HTTPS URL with no port (the spec requires this run reported as skipped then, never as passed); it also builds on runs 1 to 4, which are not built");
  });
  describe("TC-AUTH-035 signing-key rotation and compromise", () => {
    notBuilt("TC-AUTH-035", "signing-key rotation and revocation actions (REQ-SEC-067)");
  });
}
