// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Tool results (REQ-TOOL-004, 005, 008). Every result is `structuredContent` plus a text block holding the same JSON. Every error is one of four
// fixed values with a fixed message: the message never carries a caller's value, a property name, an ID or anything about stored state, so two
// refusals for different reasons are the same bytes (REQ-TOOL-008). `NOT_FOUND` is the one constant for "absent, hidden, erased, or not yours to
// act on"; no other module writes the code `not_found` (`test/tools/no-decrypt.test.ts` scans for it).
import type { CallToolResult } from "@modelcontextprotocol/server";

export type ErrorCode = "invalid_input" | "not_found" | "invalid_state" | "unavailable";

/** What a tool returns before it is wrapped for MCP. */
export interface ToolOutcome {
  readonly isError: boolean;
  readonly structured: Readonly<Record<string, unknown>>;
}

const failure = (code: ErrorCode, message: string): ToolOutcome => Object.freeze({ isError: true, structured: Object.freeze({ error: Object.freeze({ code, message }) }) });

/** REQ-TOOL-008, 007: the same result for an item that does not exist, is erased, is hidden, or may not be acted on. */
export const NOT_FOUND: ToolOutcome = failure("not_found", "No item or scope with this id is available to you.");
/** REQ-TOOL-009: an access decision or a dependency it needs failed; nothing was returned. Depends on the request context only. */
export const UNAVAILABLE: ToolOutcome = failure("unavailable", "The brain cannot check access right now. Try again later.");
/** REQ-TOOL-006: names no property and no value of the call. */
export const INVALID_INPUT: ToolOutcome = failure("invalid_input", "The arguments do not match the input schema of this tool.");

/** REQ-TOOL-007 step 3: the item is visible and the caller may act on it, but its state does not allow the action. Never given for an item that failed step 2. */
export const INVALID_STATE: ToolOutcome = failure("invalid_state", "The item is not in a state that allows this.");

export const success = (structured: Record<string, unknown>): ToolOutcome => ({ isError: false, structured });

/** REQ-TOOL-004: `structuredContent` and a first text block with its JSON (clients that pass only `content` to the model still pass the labels and provenance). */
export function toCallToolResult(o: ToolOutcome): CallToolResult {
  return {
    content: [{ type: "text", text: JSON.stringify(o.structured) }],
    structuredContent: o.structured as Record<string, unknown>,
    ...(o.isError ? { isError: true } : {}),
  };
}
