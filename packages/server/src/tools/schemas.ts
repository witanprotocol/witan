// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The tool schemas (REQ-TOOL-001, 003, 006): the published schemas of `schemas/tools/`, bundled into self-contained documents by
// `scripts/bundle-schemas.mjs`, compiled with Ajv (JSON Schema 2020-12). Nothing here is hand-written in another schema language.
import { Ajv2020 } from "ajv/dist/2020.js";
import addFormats from "ajv-formats";
import { BUNDLED_SCHEMAS } from "./bundled-schemas.js";

/** The tools this server offers, in the order `tools/list` returns them to every caller (REQ-TOOL-002). */
export const TOOL_NAMES = ["brain_remember", "brain_search", "brain_get", "brain_propose", "brain_withdraw", "brain_list_scopes", "brain_list_pending", "brain_reject", "brain_supersede", "brain_delete"] as const;
export type ToolName = (typeof TOOL_NAMES)[number];

/** REQ-TOOL-001 annotations. */
export const ANNOTATIONS: Record<ToolName, { readOnlyHint: boolean; destructiveHint?: boolean; idempotentHint?: boolean; openWorldHint: boolean }> = {
  brain_remember: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false },
  brain_search: { readOnlyHint: true, openWorldHint: false },
  brain_get: { readOnlyHint: true, openWorldHint: false },
  brain_propose: { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  brain_withdraw: { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  brain_list_scopes: { readOnlyHint: true, openWorldHint: false },
  brain_list_pending: { readOnlyHint: true, openWorldHint: false },
  brain_reject: { readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: false },
  brain_supersede: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false },
  brain_delete: { readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: false },
};

type Json = Record<string, unknown>;

// Strict about unknown and ignored keywords (a misspelt keyword in a schema file fails at start-up). The two relaxed checks, `strictTypes` and
// `strictRequired`, only reject style the published schemas use on purpose: `if/then` branches that constrain properties defined by the parent.
const ajv = new Ajv2020({ strict: true, strictTypes: false, strictRequired: false, allErrors: false, validateFormats: true });
(addFormats as unknown as (a: Ajv2020) => void)(ajv);

const compiled = Object.fromEntries(
  TOOL_NAMES.map((t) => [t, { input: ajv.compile(BUNDLED_SCHEMAS[t].input as Json), output: ajv.compile(BUNDLED_SCHEMAS[t].output as Json) }]),
) as Record<ToolName, { input: ReturnType<Ajv2020["compile"]>; output: ReturnType<Ajv2020["compile"]> }>;

/**
 * Whether the arguments conform to the input schema, including "no property the schema does not define" (REQ-TOOL-006). Returns a bare boolean:
 * Ajv's error objects name the caller's own property names and values, so they never leave this function (never logged, never echoed).
 */
export const validInput = (tool: ToolName, args: unknown): boolean => compiled[tool].input(args) === true;

/** Whether a result conforms to the output schema (tests, and a debug assertion in a non-release build). */
export const validOutput = (tool: ToolName, value: unknown): boolean => compiled[tool].output(value) === true;

/** The published schemas, exactly as bundled (REQ-TOOL-003). */
export const publishedSchemas = (tool: ToolName): { input: Json; output: Json } => ({
  input: BUNDLED_SCHEMAS[tool].input as Json,
  output: BUNDLED_SCHEMAS[tool].output as Json,
});

export const descriptionOf = (tool: ToolName): string => String((BUNDLED_SCHEMAS[tool].input as Json)["description"] ?? "");
