// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import type { VERIFY_REASONS } from "./vocabulary.js";

/**
 * The types of `ChainHead` and `VerifyResult` in `schemas/audit-log.schema.json`. `test/audit/schema-types.test.ts` compares their property names,
 * enums and patterns with the schema file, so a change on one side fails the build until the other follows.
 */
export type VerifyReason = (typeof VERIFY_REASONS)[number];

/** The newest record's position and MAC (REQ-AUD-044). Holds no record content. */
export interface ChainHead {
  org_id: string;
  seq: number;
  epoch: number;
  /** 64 lowercase hexadecimal characters. */
  mac: string;
  /** `YYYY-MM-DDTHH:MM:SS.sssZ`. */
  time: string;
}

/** One entry of `expected_heads`: a kept head and what the log says about it (REQ-AUD-045). */
export interface ExpectedHeadResult {
  seq: number;
  epoch: number;
  mac: string;
  time: string;
  found: boolean;
  explained_by_restore?: number;
}

interface VerifyBase {
  records_checked: number;
  expected_heads?: ExpectedHeadResult[];
}

export type VerifyResult =
  | (VerifyBase & { result: "intact"; head: ChainHead })
  | (VerifyBase & { result: "broken"; first_failure: { seq: number; reason: VerifyReason } })
  | (VerifyBase & { result: "error"; error: "key_service_unavailable" });

export const HEAD_KEYS = ["org_id", "seq", "epoch", "mac", "time"] as const;
export const MAC_PATTERN = /^[0-9a-f]{64}$/;
export const TIME_PATTERN = /^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z$/;
