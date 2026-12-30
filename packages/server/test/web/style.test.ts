// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";

const witanCss = readFileSync(new URL("../../src/web/assets/witan.css", import.meta.url), "utf8");
const vars = (css: string): Record<string, string> => Object.fromEntries([...css.matchAll(/(--[\w-]+): ([^;{}]+);/g)].reverse().map((m) => [m[1] as string, (m[2] as string).trim()]));

describe("the style sheets", () => {
  it("uses only the spacing scale for the gap variables", () => {
    expect(vars(witanCss)).toMatchObject({ "--s1": ".25rem", "--s2": ".5rem", "--s3": ".75rem", "--s4": "1rem", "--s5": "1.5rem" });
  });

  it("lets nothing that is hidden be drawn, whatever display a button or a row has", () => {
    // The passkey buttons are hidden until a script finds the browser can use them; a display rule of the sheet's own would otherwise win.
    expect(witanCss).toContain("[hidden] { display: none !important; }");
  });

  it("keeps edges in forced colours", () => {
    expect(witanCss).toMatch(/@media \(forced-colors: active\) \{\s*(?:[^{}]*\{[^{}]*\}\s*)*?[^{}]*\bbutton\b[^{}]*\{[^}]*border/);
  });
});
