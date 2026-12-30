// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { describe, expect, it } from "vitest";
import { agentTexts, type PageAgentTexts } from "../src/test-seam/agent-texts.js";

const all = (p: PageAgentTexts): string[] => [
  ...p.warning.A3, ...p.warning.A4, ...Object.values(p.level).flat(), ...Object.values(p.status).flat(), ...p.mark, ...p.registered,
];

// Conformance section 1, "Declared agent texts": no declared text is part of another declared text for the same kind of page, and each fact has a text on the pages that show it.
describe("declared agent texts (GET /__test/agent-texts)", () => {
  const texts = agentTexts();
  for (const kind of ["consent", "approval", "admin"] as const) {
    it(`${kind}: no declared text is empty or part of another declared text of the page`, () => {
      const list = all(texts[kind]);
      expect(list.every((t) => t.trim() !== "")).toBe(true);
      for (const [i, a] of list.entries()) for (const [j, b] of list.entries()) if (i !== j) expect(b.includes(a), `"${a}" is part of "${b}"`).toBe(false);
    });
  }
  it("the pages that show a level and a status declare every one, and the consent page declares the warnings", () => {
    for (const kind of ["approval", "admin"] as const) {
      for (const v of [...Object.values(texts[kind].level), ...Object.values(texts[kind].status)]) expect(v.length).toBeGreaterThan(0);
      expect(texts[kind].warning.A3.length).toBeGreaterThan(0);
      expect(texts[kind].warning.A4.length).toBeGreaterThan(0);
    }
    expect(texts.consent.warning.A3.length + texts.consent.warning.A4.length).toBe(2);
  });
});
