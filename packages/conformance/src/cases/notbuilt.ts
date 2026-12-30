// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Cases for requirements the server does not build yet (next ticket). Each is declared at describe level with notBuilt(id, reason), two string literals:
// it records (full test name, id), is skipped as "not built yet" and has no body; its pair is listed in expected-failures.txt. When the
// requirement is built the call is replaced by a real case and the line is removed from the list (the gate fails
// a listed pair that no longer records).
import { describe } from "vitest";
import { notBuilt } from "./support.js";

export function notBuiltCases(): void {
  describe("TC-AUTH-032 a change of client authentication method or redirect URI hosts resets the agent", () => {
    notBuilt("TC-AUTH-032", "runs 1, 2 and 4 need private_key_jwt for chatgpt, which is not built (decision #62); runs 3, 5, 7 and 8 are in admin-clauses.ts");
    notBuilt("TC-AUTH-032 sixth run", "the harness listener always has a port, so claude's document cannot be served from an HTTPS URL with no port (the spec requires this run reported as skipped then, never as passed); it also builds on runs 1 to 4, which are not built");
  });
  describe("TC-AUTH-035 signing-key rotation and compromise", () => {
    notBuilt("TC-AUTH-035", "signing-key rotation and revocation actions (REQ-SEC-067)");
  });
  describe("TC-AUTH-062 sign-in through a blocked agent", () => {
    notBuilt("TC-AUTH-062", "the signed-out comparison (a), the approval posted from an earlier page (c), the code and refresh token from before the block (e) and the unblock page's new host (f) are not automated here; TC-AUTH-054 (h) runs the refusal, access_denied and the reset");
  });
}
