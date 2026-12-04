// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { readFileSync } from "node:fs";
import { Ajv2020 } from "ajv/dist/2020.js";
import addFormats from "ajv-formats";

const load = (name: string): Record<string, unknown> => JSON.parse(readFileSync(new URL(`../../../../schemas/${name}`, import.meta.url), "utf8")) as Record<string, unknown>;

// The schema file is read as plain JSON and its definitions are inspected by the tests: any is the honest type here.
// eslint-disable-next-line @typescript-eslint/no-explicit-any
export const auditSchema = load("audit-log.schema.json") as { $id: string; $defs: Record<string, any> };

const ajv = new Ajv2020({ strict: false, allErrors: true });
(addFormats as unknown as (a: Ajv2020) => void)(ajv);
ajv.addSchema(load("common.schema.json"));
ajv.addSchema(auditSchema);

function validator(def: string) {
  const fn = ajv.getSchema(`${auditSchema.$id}#/$defs/${def}`);
  if (!fn) throw new Error(`schema definition ${def} not found`);
  return (value: unknown): { ok: boolean; errors: string } => ({ ok: fn(value) === true, errors: ajv.errorsText(fn.errors) });
}

/** Validates against `VerifyResult` of `schemas/audit-log.schema.json`. */
export const validateVerifyResult = validator("VerifyResult");
/** Validates against `ChainHead` of `schemas/audit-log.schema.json`. */
export const validateChainHead = validator("ChainHead");
/** Validates against `AuditRecord` of `schemas/audit-log.schema.json` (one line of the export). */
export const validateAuditRecord = validator("AuditRecord");
