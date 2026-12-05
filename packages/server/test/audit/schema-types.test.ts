// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { describe, expect, it } from "vitest";
import { HEAD_KEYS, MAC_PATTERN, TIME_PATTERN } from "../../src/audit/schema-types.js";
import { VERIFY_REASONS } from "../../src/audit/vocabulary.js";
import { auditSchema, validateChainHead, validateVerifyResult } from "../helpers/audit-schema.js";

describe("the TypeScript types and constants agree with schemas/audit-log.schema.json", () => {
  const head = auditSchema.$defs.ChainHead;
  const result = auditSchema.$defs.VerifyResult;

  it("ChainHead has exactly the fields of HEAD_KEYS, all required, and no others", () => {
    expect(Object.keys(head.properties).sort()).toEqual([...HEAD_KEYS].sort());
    expect([...head.required].sort()).toEqual([...HEAD_KEYS].sort());
    expect(head.additionalProperties).toBe(false);
  });

  it("the MAC and time patterns are the schema's", () => {
    expect(MAC_PATTERN.source).toBe(auditSchema.$defs.Mac.pattern);
    expect(TIME_PATTERN.source.replace(/\\\//g, "/")).toBe(auditSchema.$defs.RecordTime.pattern);
  });

  it("VerifyResult has the properties the code produces, and the same failure reasons and error", () => {
    expect(Object.keys(result.properties).sort()).toEqual(["error", "expected_heads", "first_failure", "head", "records_checked", "result"]);
    expect([...result.properties.first_failure.properties.reason.enum].sort()).toEqual([...VERIFY_REASONS].sort());
    expect(result.properties.error.enum).toEqual(["key_service_unavailable"]);
    expect(result.properties.result.enum).toEqual(["intact", "broken", "error"]);
  });

  it("the validators accept each result shape and refuse the ones the schema excludes", () => {
    const h = { org_id: "org_1", seq: 3, epoch: 1, mac: "a".repeat(64), time: "2026-12-01T10:00:00.000Z" };
    expect(validateChainHead(h).ok).toBe(true);
    expect(validateVerifyResult({ result: "intact", records_checked: 3, head: h }).ok).toBe(true);
    expect(validateVerifyResult({ result: "broken", records_checked: 1, first_failure: { seq: 2, reason: "mac_mismatch" } }).ok).toBe(true);
    expect(validateVerifyResult({ result: "error", records_checked: 0, error: "key_service_unavailable" }).ok).toBe(true);
    expect(validateVerifyResult({ result: "intact", records_checked: 3 }).ok).toBe(false); // an intact result needs its head
    expect(validateVerifyResult({ result: "broken", records_checked: 1, head: h, first_failure: { seq: 2, reason: "mac_mismatch" }, error: "key_service_unavailable" }).ok).toBe(false);
    expect(validateVerifyResult({ result: "error", records_checked: 0, error: "key_service_unavailable", head: h }).ok).toBe(false);
  });
});
