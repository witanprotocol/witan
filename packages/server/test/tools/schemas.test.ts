// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { Ajv2020 } from "ajv/dist/2020.js";
import addFormats from "ajv-formats";
import { describe, expect, it } from "vitest";
import { ANNOTATIONS, TOOL_NAMES, publishedSchemas, validInput, validOutput, type ToolName } from "../../src/tools/schemas.js";

const ROOT = new URL("../../../../", import.meta.url).pathname;
const file = (rel: string): Record<string, unknown> => JSON.parse(readFileSync(join(ROOT, "schemas", rel), "utf8")) as Record<string, unknown>;

describe("REQ-TOOL-001: the tool set, order and annotations", () => {
  it("offers the tools built so far in a fixed order", () => {
    expect([...TOOL_NAMES]).toEqual(["brain_remember", "brain_search", "brain_get", "brain_propose", "brain_withdraw", "brain_list_scopes", "brain_list_pending", "brain_reject", "brain_supersede", "brain_delete"]);
  });
  it("carries the annotations of the table", () => {
    expect(ANNOTATIONS.brain_remember).toEqual({ readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false });
    expect(ANNOTATIONS.brain_search).toEqual({ readOnlyHint: true, openWorldHint: false });
    expect(ANNOTATIONS.brain_get).toEqual({ readOnlyHint: true, openWorldHint: false });
    expect(ANNOTATIONS.brain_withdraw).toEqual({ readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: false });
    expect(ANNOTATIONS.brain_reject).toEqual({ readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: false });
    expect(ANNOTATIONS.brain_supersede).toEqual({ readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false });
    expect(ANNOTATIONS.brain_list_pending).toEqual({ readOnlyHint: true, openWorldHint: false });
    expect(ANNOTATIONS.brain_list_scopes).toEqual({ readOnlyHint: true, openWorldHint: false });
  });
});

describe("REQ-TOOL-003: published schemas are self-contained and equivalent to the schema files", () => {
  it("the generated module is current (node scripts/bundle-schemas.mjs --check)", () => {
    expect(() => execFileSync("node", [join(ROOT, "scripts/bundle-schemas.mjs"), "--check"], { stdio: "pipe" })).not.toThrow();
  });

  /** Every `$ref` of a published schema is a pointer into the same document, and it resolves. */
  function refs(node: unknown, out: string[] = []): string[] {
    if (Array.isArray(node)) node.forEach((n) => refs(n, out));
    else if (typeof node === "object" && node !== null) {
      for (const [k, v] of Object.entries(node)) {
        if (k === "$ref" && typeof v === "string") out.push(v);
        else refs(v, out);
      }
    }
    return out;
  }
  const resolve = (doc: unknown, ref: string): unknown => {
    let cur = doc;
    for (const part of ref.slice(2).split("/").filter((p) => p !== "")) {
      cur = (cur as Record<string, unknown>)[part.replaceAll("~1", "/").replaceAll("~0", "~")];
      if (cur === undefined) return undefined;
    }
    return cur;
  };
  for (const t of TOOL_NAMES) {
    for (const kind of ["input", "output"] as const) {
      it(`${t} ${kind}: every $ref points inside the document and resolves`, () => {
        const doc = publishedSchemas(t)[kind];
        const all = refs(doc);
        expect(all.length).toBeGreaterThan(0);
        for (const r of all) {
          expect(r.startsWith("#"), r).toBe(true);
          expect(r === "#" || resolve(doc, r) !== undefined, r).toBe(true);
        }
      });
    }
  }

  // The same verdicts as the schema files themselves, on a spread of inputs and outputs.
  const files = new Ajv2020({ strict: false, allErrors: false });
  (addFormats as unknown as (a: Ajv2020) => void)(files);
  for (const f of ["common.schema.json", "provenance.schema.json", "item.schema.json", "error.schema.json"]) files.addSchema(file(f));
  const original = (t: ToolName, kind: "input" | "output") => files.compile(file(`tools/${t}.${kind}.schema.json`));

  const item = {
    id: "iv_1", org_id: "org_1", status: "private", scope: { id: "sc_1", type: "private", name: "Private" }, title: "t", content: "c",
    agent_written: true, trust_level: "unreviewed", provenance: { writer: { id: "ph_1", type: "user" }, agent: null, created_at: "2026-12-03T10:00:00.000Z", sources: [] },
  };
  const INPUTS: Partial<Record<ToolName, unknown[]>> & Record<"brain_remember" | "brain_get" | "brain_search", unknown[]> = {
    brain_remember: [
      { title: "t", content: "c" }, { title: "t", content: "c", label: "Public", target_scope_id: "sc_1", sources: [{ type: "item", item_id: "iv_1" }, { type: "external", uri: "https://example.com/x" }] },
      { title: "t" }, { content: "c" }, { title: "", content: "c" }, { title: "😀".repeat(200), content: "c" }, { title: "😀".repeat(201), content: "c" },
      { title: "t", content: "x".repeat(16384) }, { title: "t", content: "x".repeat(16385) }, { title: "t", content: "c", writer: "ph_1" }, { title: "t", content: "c", sources: [{ type: "external", uri: "http://x" }] },
      { title: "t", content: "c", sources: Array.from({ length: 51 }, () => ({ type: "item", item_id: "iv_1" })) }, "x", null, [], { title: 1, content: "c" },
    ],
    brain_get: [{ item_id: "iv_1" }, {}, { item_id: "" }, { item_id: "has space" }, { item_id: "iv_1", extra: 1 }, { item_id: 5 }, null, "x", { item_id: "a".repeat(129) }],
    brain_search: [
      { query: "q" }, { query: "q", limit: 1 }, { query: "q", limit: 50 }, { query: "q", limit: 0 }, { query: "q", limit: 51 }, { query: "q", limit: 1.5 }, { query: "" }, { query: "x".repeat(1000) },
      { query: "x".repeat(1001) }, { query: "q", scope_ids: ["a", "b"] }, { query: "q", scope_ids: ["a", "a"] }, { query: "q", scope_ids: Array.from({ length: 51 }, (_, i) => `s${i}`) },
      { query: "q", cursor: "abc" }, { query: "q", cursor: "" }, { limit: 3 }, { query: "q", other: true },
    ],
  };
  INPUTS.brain_propose = [{ item_id: "iv_1", target_scope_id: "sc_2" }, { item_id: "iv_1" }, { target_scope_id: "sc_2" }, { item_id: "", target_scope_id: "sc_2" }, { item_id: "iv_1", target_scope_id: "sc_2", extra: 1 }, { item_id: 1, target_scope_id: "sc_2" }, null, "x"];
  INPUTS.brain_withdraw = [{ item_id: "iv_1" }, {}, { item_id: "" }, { item_id: "iv_1", reason: "r" }, { item_id: 1 }, null, "x"];
  INPUTS.brain_list_scopes = [{}, { limit: 1 }, { limit: 50 }, { limit: 0 }, { limit: 51 }, { cursor: "abc" }, { cursor: "" }, { name: "Sales" }, null, "x"];
  INPUTS.brain_list_pending = [{}, { relation: "writer" }, { relation: "steward", scope_id: "sc_1", limit: 50, cursor: "abc" }, { relation: "both" }, { scope_id: "" }, { limit: 51 }, { cursor: "" }, { count: true }, null];
  INPUTS.brain_reject = [{ item_id: "iv_1" }, {}, { item_id: "" }, { item_id: "iv_1", reason: "too vague" }, { item_id: 1 }, null, "x"];
  INPUTS.brain_supersede = [{ item_id: "iv_1", title: "t", content: "c" }, { item_id: "iv_1", title: "t", content: "c", label: "Public", sources: [{ type: "item", item_id: "iv_1" }] }, { title: "t", content: "c" }, { item_id: "iv_1", content: "c" }, { item_id: "iv_1", title: "t" }, { item_id: "iv_1", title: "t", content: "c", target_scope_id: "sc_2" }, null, "x"];
  const OUTPUTS: Partial<Record<ToolName, unknown[]>> & Record<"brain_remember" | "brain_get" | "brain_search", unknown[]> = {
    brain_remember: [{ item }, { item: { ...item, status: "withheld" } }, { error: { code: "not_found", message: "m" } }, { error: { code: "other", message: "m" } }, { item, extra: 1 }, {}, { item: { ...item, trust_level: "reviewed" } }],
    brain_get: [{ item }, { item: { ...item, status: "pending" } }, { error: { code: "unavailable", message: "m" } }, { item: { ...item, scope: { ...item.scope, name: "Other" } } }, { error: {} }],
    brain_search: [{ results: [item] }, { results: [] }, { results: [item], next_cursor: "c" }, { results: [item], next_cursor: "" }, { results: [], total: 3 }, { error: { code: "invalid_input", message: "m" } }, {}],
  };
  OUTPUTS.brain_propose = [{ item: { ...item, status: "pending" } }, { error: { code: "invalid_state", message: "m" } }, { item, extra: 1 }, {}];
  OUTPUTS.brain_withdraw = [{ item }, { error: { code: "invalid_state", message: "m" } }, { item, extra: 1 }, {}];
  const listed = { scope: { id: "scp_1", type: "group", name: "Sales" }, relations: ["member"], can_propose: true };
  OUTPUTS.brain_list_scopes = [{ scopes: [] }, { scopes: [listed] }, { scopes: [listed], next_cursor: "c" }, { scopes: [{ ...listed, relations: [] }] }, { scopes: [{ ...listed, relations: ["admin"] }] }, { scopes: [{ ...listed, stewards: ["usr_1"] }] }, { scopes: [], total: 3 }, { error: { code: "unavailable", message: "m" } }, {}];
  OUTPUTS.brain_list_pending = [{ items: [] }, { items: [{ item, relation: "steward" }], next_cursor: "c" }, { items: [{ item }] }, { items: [{ item, relation: "member" }] }, { items: [], total: 0 }];
  OUTPUTS.brain_reject = [{ item }, { error: { code: "invalid_state", message: "m" } }, { item, reason: "too vague" }, {}];
  OUTPUTS.brain_supersede = [{ item, predecessor_id: "iv_0" }, { item }, { predecessor_id: "iv_0" }, { error: { code: "invalid_state", message: "m" } }, { item, predecessor_id: "iv_0", extra: 1 }, {}];
  for (const t of TOOL_NAMES) {
    const ins = INPUTS[t] ?? [];
    const outs = OUTPUTS[t] ?? [];
    it(`${t}: the same verdict as the schema files on ${ins.length} inputs and ${outs.length} outputs`, () => {
      const ino = original(t, "input");
      for (const v of ins) expect(validInput(t, v), JSON.stringify(v).slice(0, 80)).toBe(ino(v) === true);
      const outo = original(t, "output");
      for (const v of outs) expect(validOutput(t, v), JSON.stringify(v).slice(0, 80)).toBe(outo(v) === true);
    });
  }
});

describe("REQ-TOOL-006, REQ-ITEM-041: validation", () => {
  it("refuses a property the schema does not define, including every field a client must not set", () => {
    for (const extra of ["writer", "agent", "approver", "created_at", "status", "scope", "agent_written", "trust_level", "id", "org_id"]) {
      expect(validInput("brain_remember", { title: "t", content: "c", [extra]: "x" }), extra).toBe(false);
    }
  });
  it("counts lengths in code points: 200 astral characters of title pass, 201 do not", () => {
    expect(validInput("brain_remember", { title: "😀".repeat(200), content: "x" })).toBe(true);
    expect(validInput("brain_remember", { title: "😀".repeat(201), content: "x" })).toBe(false);
    expect(validInput("brain_remember", { title: "t", content: "😀".repeat(16384) })).toBe(true);
    expect(validInput("brain_remember", { title: "t", content: "😀".repeat(16385) })).toBe(false);
  });
  it("answers with a bare boolean: the error objects of the validator, which name the caller's properties, never leave the module", () => {
    expect(validInput("brain_get", { canary_property_x1: 1 })).toBe(false);
    expect(typeof validInput("brain_get", { item_id: "iv_1" })).toBe("boolean");
  });
});
