// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { describe, expect, it } from "vitest";
import type { IndexText, ItemBody } from "../../src/items/sealing.js";
import type { VersionMeta } from "../../src/items/store.js";
import { validOutput } from "../../src/tools/schemas.js";
import { toWireItem, type WireInput } from "../../src/tools/wire.js";

const meta = (over: Partial<VersionMeta> = {}): VersionMeta => ({
  id: "iv_main", orgId: "org_1", scopeId: "sc_priv", scopeKind: "private", status: "private", targetScopeId: null, targetScopeKind: null, writerHandle: "ph_alice",
  agentClientId: "ag-all", agentLevel: "A3", agentName: "Test agent", agentWritten: true, trustLevel: "unreviewed", versionNumber: null, supersedes: null, approverHandle: null,
  supersededAt: null, approvedAt: null, createdAt: new Date("2026-12-03T10:00:00Z"), ...over,
});
const body = (over: Partial<ItemBody> = {}): ItemBody => ({ title: "Title", content: "Content", label: null, external: [], ...over });
const input = (over: Partial<WireInput> = {}): WireInput => ({
  meta: meta(), body: body(), viewer: "ph_alice", scopeNames: new Map([["sc_org", "Acme"], ["sc_fin", "Finance"]]), memberScopes: new Set(["sc_fin"]), visible: new Set(), declared: [], observed: [], successors: [], labels: [], ...over,
});
const wire = (over: Partial<WireInput> = {}) => {
  const w = toWireItem(input(over));
  if (!w) throw new Error("expected a wire item");
  return w;
};

describe("toWireItem: the one WireItem producer", () => {
  it("builds an item that conforms to the output schema, private and published", () => {
    expect(validOutput("brain_get", { item: wire() })).toBe(true);
    const published = wire({
      meta: meta({ scopeId: "sc_org", scopeKind: "org", status: "published", trustLevel: "reviewed", versionNumber: 2, approverHandle: "ph_carol", approvedAt: new Date("2026-12-02T09:00:00Z") }),
    });
    expect(validOutput("brain_get", { item: published })).toBe(true);
    expect(published).toMatchObject({ version: 2, scope: { id: "sc_org", type: "org", name: "Acme" }, provenance: { approver: { id: "ph_carol", type: "user" }, approved_at: "2026-12-02T09:00:00.000Z" } });
  });

  it("REQ-WRT-014 item 3: provenance.self_approved is true only when the approver is the writer, derived from the two handles, and absent otherwise", () => {
    const published = { scopeId: "sc_org", scopeKind: "org" as const, status: "published" as const, trustLevel: "reviewed" as const, versionNumber: 1, approvedAt: new Date("2026-12-02T09:00:00Z") };
    const own = wire({ meta: meta({ ...published, approverHandle: "ph_alice" }) });
    expect(own.provenance.self_approved).toBe(true);
    expect(validOutput("brain_get", { item: own })).toBe(true);
    for (const m of [meta({ ...published, approverHandle: "ph_carol" }), meta(), meta({ status: "pending", scopeKind: "private", targetScopeId: "sc_fin", targetScopeKind: "group" })]) {
      const w = wire({ meta: m });
      expect("self_approved" in w.provenance).toBe(false);
      expect(JSON.stringify(w)).not.toContain("self_approved");
    }
  });

  it("REQ-ITEM-014: a private scope is named Private whoever the person is, and no display name is ever resolved (REQ-PROV-009)", () => {
    const w = wire();
    expect(w.scope).toEqual({ id: "sc_priv", type: "private", name: "Private" });
    expect(JSON.stringify(w)).not.toContain("display_name");
  });

  it("REQ-PROV-013: the agent is the write-time snapshot, with its assurance level; a human write has a null agent", () => {
    expect(wire().provenance.agent).toEqual({ client_id: "ag-all", name: "Test agent", assurance: "A3" });
    expect(wire({ meta: meta({ agentClientId: null, agentLevel: null, agentName: null }) }).provenance.agent).toBeNull();
  });

  it("REQ-RET-007: an item citation the caller may not see is absent with no marker; external citations stay in the declared order", () => {
    const w = wire({
      body: body({ external: [{ position: 1, uri: "https://example.com/doc", title: "Doc" }] }),
      declared: [{ position: 0, citedVersionId: "iv_a" }, { position: 2, citedVersionId: "iv_hidden" }, { position: 3, citedVersionId: "iv_b" }],
      visible: new Set(["iv_a", "iv_b"]),
    });
    expect(w.provenance.sources).toEqual([{ type: "item", item_id: "iv_a" }, { type: "external", uri: "https://example.com/doc", title: "Doc" }, { type: "item", item_id: "iv_b" }]);
    expect(JSON.stringify(w)).not.toContain("iv_hidden");
  });

  it("REQ-PROV-014: observed sources are in code point order, hidden ones are removed, and the field is omitted when none remain", () => {
    const ids = ["a1", "B2", "A9", "hidden1"];
    const w = wire({ observed: ids, visible: new Set(["a1", "B2", "A9"]) });
    expect(w.provenance.observed_sources?.map((o) => o.item_id)).toEqual(["A9", "B2", "a1"]);
    // The locale order of the runtime would put them elsewhere: this test has teeth.
    expect([...ids].filter((i) => i !== "hidden1").sort((x, y) => x.localeCompare(y))).not.toEqual(["A9", "B2", "a1"]);
    const none = wire({ observed: ["hidden1"], visible: new Set() });
    expect("observed_sources" in none.provenance).toBe(false);
    expect(wire().provenance.sources).toEqual([]);
  });

  it("REQ-ITEM-021: supersedes and superseded_by appear only for versions the caller may see", () => {
    const m = meta({ status: "superseded", supersedes: "iv_old", supersededAt: new Date("2026-12-04T10:00:00Z") });
    const next = { id: "iv_new", status: "private", scopeId: "sc_priv" };
    const shown = wire({ meta: m, successors: [next], visible: new Set(["iv_old", "iv_new"]) });
    expect(shown).toMatchObject({ supersedes: "iv_old", superseded_by: "iv_new", provenance: { superseded_at: "2026-12-04T10:00:00.000Z" } });
    expect(validOutput("brain_get", { item: shown })).toBe(true);
    const hidden = wire({ meta: m, successors: [next], visible: new Set() });
    expect("supersedes" in hidden).toBe(false);
    expect("superseded_by" in hidden).toBe(false);
  });

  it("REQ-ITEM-021: a shared version names only the correction that was published in its scope, and only once it was replaced", () => {
    const fin = { scopeId: "sc_fin", scopeKind: "group" as const, trustLevel: "reviewed" as const, versionNumber: 1, approverHandle: "ph_carol", approvedAt: new Date("2026-12-02T09:00:00Z") };
    const waiting = [{ id: "iv_a", status: "pending", scopeId: "sc_priv" }, { id: "iv_b", status: "private", scopeId: "sc_priv" }];
    const visible = new Set(["iv_a", "iv_b", "iv_c"]);
    expect("superseded_by" in wire({ meta: meta({ ...fin, status: "published" }), successors: waiting, visible })).toBe(false);
    const old = meta({ ...fin, status: "superseded" });
    expect("superseded_by" in wire({ meta: old, successors: waiting, visible })).toBe(false);
    for (const status of ["published", "superseded"]) {
      expect(wire({ meta: old, successors: [...waiting, { id: "iv_c", status, scopeId: "sc_fin" }], visible }).superseded_by).toBe("iv_c");
    }
  });

  it("REQ-ITEM-012, 013: a pending version names its target scope to everyone who can see it, its writer and the stewards who may read it, and to no one else", () => {
    const pending = meta({ status: "pending", targetScopeId: "sc_fin", targetScopeKind: "group" });
    expect(wire({ meta: pending }).target_scope).toEqual({ id: "sc_fin", type: "group", name: "Finance" });
    // Another viewer of a pending version is a steward of its target (row-level security shows it to no one else), and the schema requires the target.
    expect(toWireItem(input({ meta: pending, viewer: "ph_bob" }))?.target_scope).toEqual({ id: "sc_fin", type: "group", name: "Finance" });
    // A writer who is no longer a member of the target is not told it (REQ-ITEM-013).
    expect(wire({ meta: pending, memberScopes: new Set() })).not.toHaveProperty("target_scope");
    // Once it leaves `pending` the target is omitted.
    expect(toWireItem(input({ meta: meta({ status: "published", targetScopeId: "sc_fin", targetScopeKind: "group" }) }))?.target_scope).toBeUndefined();
  });

  it("REQ-ITEM-031: a label carries its rank from the configured set, and just its name when it is no longer configured", () => {
    expect(wire({ body: body({ label: "Confidential" }), labels: [{ name: "Confidential", rank: 2 }] }).label).toEqual({ name: "Confidential", rank: 2 });
    expect(wire({ body: body({ label: "Retired" }), labels: [{ name: "Confidential", rank: 2 }] }).label).toEqual({ name: "Retired" });
    expect("label" in wire()).toBe(false);
  });

  it("cannot be shown: a withheld or erased version, or a scope whose name failed to open", () => {
    expect(toWireItem(input({ meta: meta({ status: "withheld" }) }))).toBeNull();
    expect(toWireItem(input({ meta: meta({ status: "erased" }) }))).toBeNull();
    expect(toWireItem(input({ meta: meta({ scopeId: "sc_org", scopeKind: "org", status: "published", versionNumber: 1 }), scopeNames: new Map([["sc_org", undefined]]) }))).toBeNull();
  });

  it("takes an opened item body and nothing else: the index text of the projection rebuild cannot be passed as one", () => {
    const text = { text: "indexed" } as unknown as IndexText;
    // @ts-expect-error an `IndexText` is not an `ItemBody`: the compiler refuses it, and the shape differs at run time as well
    const attempt = () => toWireItem(input({ body: text }));
    expect(attempt).toThrow();
  });
});
