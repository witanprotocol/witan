// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { describe, expect, it } from "vitest";
import { addedEntries, answer, lookupEntries, strangerAuthenticator } from "../src/cases/passkey-support.js";

describe("passkey case helpers", () => {
  it("compares responses as TC-AUTH-030 (e) does: status and body, not whitespace, request IDs or dates", () => {
    const one = answer({ status: 401, text: '{ "error": "wrong", "request_id": "r-1",\n "date": "2026-12-09T10:00:00Z" }' });
    const two = answer({ status: 401, text: '{"error":"wrong","request_id":"r-2","date":"2026-12-09T10:00:07Z"}' });
    expect(one).toBe(two);
    expect(answer({ status: 400, text: '{"error":"wrong"}' }), "another status differs").not.toBe(answer({ status: 401, text: '{"error":"wrong"}' }));
    expect(answer({ status: 401, text: '{"error":"unavailable"}' }), "another body differs").not.toBe(answer({ status: 401, text: '{"error":"wrong"}' }));
  });

  it("finds the entries a binding added by comparing the keyring's entries before and after, and reads them from SQL output", async () => {
    const sql = async (_db: "item" | "keyring", _q: string): Promise<string> => "aa11 hndl_a\nbb22 hndl_b\n\ncc33 hndl_c\n";
    const after = await lookupEntries({ sql });
    expect(after).toEqual([{ mac: "aa11", handle: "hndl_a" }, { mac: "bb22", handle: "hndl_b" }, { mac: "cc33", handle: "hndl_c" }]);
    expect(addedEntries(after.slice(0, 2), after)).toEqual([{ mac: "cc33", handle: "hndl_c" }]);
    expect(addedEntries(after, after)).toEqual([]);
  });

  it("makes an authenticator with one credential the server never saw, for the relying party of the origin", () => {
    const s = strangerAuthenticator("http://localhost:3000");
    expect(s.credentials()).toHaveLength(1);
    expect(s.credentials()[0]?.rpId).toBe("localhost");
    expect(s.credentials()[0]?.userId).toHaveLength(32);
  });
});
