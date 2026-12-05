// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { AuditUnavailable } from "../../src/audit/errors.js";
import { BUNDLED_SCHEMAS } from "../../src/tools/bundled-schemas.js";

const SRC = join(__dirname, "..", "..", "src");

function files(dir: string): string[] {
  const out: string[] = [];
  for (const f of readdirSync(dir)) {
    const p = join(dir, f);
    if (statSync(p).isDirectory()) out.push(...files(p));
    else if (p.endsWith(".ts")) out.push(p);
  }
  return out;
}

/** The names of the fields of an audit record, and of the table that holds them. */
const RECORD_FIELDS = ["audit_records", "actor_kind", "action_id", "trace_id", "audit_chain_floor", "audit_start_marker"];

describe("REQ-AUD-002: no MCP tool, extension method, resource, tool result or error carries an audit record or a field of one", () => {
  const surface = ["mcp", "tools", "http"].flatMap((d) => files(join(SRC, d)).filter((f) => !f.endsWith("bundled-schemas.ts")));

  it("the modules that serve MCP and HTTP requests never read the audit tables or import a module that reads or exports records", () => {
    expect(surface.length).toBeGreaterThan(5);
    for (const f of surface) {
      const text = readFileSync(f, "utf8");
      for (const word of RECORD_FIELDS) expect(text, `${f} mentions ${word}`).not.toContain(word);
      expect(text, f).not.toMatch(/audit\/(export|rows|verify|kept-heads|scheduled-verify|floor|setup|restore)/);
    }
  });

  it("no tool schema (input, output, description) names a record field or the audit tables", () => {
    const text = JSON.stringify(BUNDLED_SCHEMAS);
    for (const word of RECORD_FIELDS) expect(text, word).not.toContain(word);
  });

  it("the error of a failed audit append says that the log is unavailable and names no record, key or position", () => {
    const e = new AuditUnavailable("below_floor");
    expect(e.message).toBe("the audit log is unavailable");
    expect(JSON.stringify({ message: e.message, name: e.name })).not.toMatch(/below_floor|seq|mac|epoch/);
  });
});
