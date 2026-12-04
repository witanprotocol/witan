// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { describe, expect, it } from "vitest";
import {
  FIXTURE_AGENT_GRANTS,
  FIXTURE_NN_Q4,
  FIXTURE_NN_QUARTERLY,
  FIXTURE_NN_RANKING,
  FIXTURE_REMEMBERED,
  FIXTURE_SCOPES,
  FIXTURE_SEAM_ITEMS,
  Q_TEXT,
  QUARTERLY,
  canary,
} from "../src/fixture.js";

describe("item fixture (spec section 1 and the S-nn extension)", () => {
  const all = [...FIXTURE_REMEMBERED, ...FIXTURE_SEAM_ITEMS, ...FIXTURE_NN_QUARTERLY, FIXTURE_NN_Q4, ...FIXTURE_NN_RANKING];

  it("every item carries its own canary pair and no other item's", () => {
    const keys = new Set(all.map((i) => i.key));
    expect(keys.size).toBe(all.length);
    for (const i of all) {
      const c = canary(i.key);
      expect(i.title).toContain(c.title);
      expect(i.content).toContain(c.body);
    }
    // CANARY-Q-fin-1 is not a prefix hit of CANARY-Q-fin-10 once the suffix is included.
    for (const i of all) for (const o of all) if (o !== i) expect(`${i.title} ${i.content}`).not.toContain(canary(o.key).body);
  });

  it("matches the counts the S-nn cases need", () => {
    expect(FIXTURE_NN_QUARTERLY.filter((i) => i.scope === "S-fin")).toHaveLength(25);
    expect(FIXTURE_NN_QUARTERLY.filter((i) => i.scope === "S-nn")).toHaveLength(3);
    expect(FIXTURE_NN_Q4.scope).toBe("S-nn");
    expect(FIXTURE_NN_RANKING.filter((i) => i.scope === "S-fin")).toHaveLength(60);
    expect(FIXTURE_NN_RANKING.filter((i) => i.scope === "S-nn")).toHaveLength(3);
  });

  it("the search words appear only where the cases say", () => {
    const base = [...FIXTURE_REMEMBERED, ...FIXTURE_SEAM_ITEMS];
    for (const i of base) {
      expect(`${i.title} ${i.content}`.toLowerCase()).not.toContain(QUARTERLY);
      expect(`${i.title} ${i.content}`).not.toContain(Q_TEXT);
    }
    for (const i of FIXTURE_NN_RANKING.filter((x) => x.scope === "S-nn")) expect(i.content.split(Q_TEXT)).toHaveLength(2);
    for (const i of FIXTURE_NN_RANKING.filter((x) => x.scope === "S-fin")) expect(i.title).toContain(Q_TEXT);
    for (const i of FIXTURE_NN_QUARTERLY) expect(`${i.title} ${i.content}`).not.toContain(Q_TEXT);
  });

  it("scope and grant data is consistent", () => {
    expect(FIXTURE_SCOPES.map((s) => s.label)).toEqual(["S-fin", "S-sales", "org"]);
    expect(FIXTURE_REMEMBERED.find((i) => i.key === "PF")?.target).toBe("S-fin");
    expect(FIXTURE_AGENT_GRANTS["newbie"]).toEqual([]);
    for (const g of FIXTURE_AGENT_GRANTS["claude"] ?? []) expect(g.actions).not.toContain("approve");
  });

  it("holds no em dash", () => {
    for (const i of all) expect(`${i.title}${i.content}`).not.toContain("—");
  });
});
