// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { mark } from "../../src/web/mark.js";

const read = (path: string): string => readFileSync(join(import.meta.dirname, "../..", path), "utf8");
const paths = (svg: string): string[] => [...svg.matchAll(/ d="([^"]+)"/g)].map((m) => m[1] as string);

describe("the Witan mark", () => {
  it("is a decorative inline drawing that loads nothing and carries no style", () => {
    expect(mark().value).toMatch(/^<svg class="mark" viewBox="0 0 40 40" width="28" height="28" aria-hidden="true" focusable="false">.*<\/svg>$/);
    expect(mark().value).not.toMatch(/style=|<script|<image|href=|url\(/);
  });

  // A browser holds the style sheet for an hour: a new page with the old sheet must still show a small, correct mark.
  it("has its own size and colours, without the style sheet", () => {
    expect(mark().value).toMatch(/<path class="w" fill="none" stroke="currentColor" stroke-width="4.6" stroke-linejoin="round" stroke-linecap="round" d=/);
    expect(mark().value.match(/<circle class="head" fill="currentColor" /g)).toHaveLength(2);
    expect(mark().value).toMatch(/<path class="star" fill="#b7790a" d=/);
  });

  // The drawing has its home in site/: the page's mark and the tab icon cannot drift from it.
  it("is the brand's own drawing, on the pages and as the tab icon", () => {
    const inline = /<svg class="mark"[^]*?<\/svg>/.exec(read("../../site/index.html"))?.[0] ?? "";
    expect(paths(inline)).toHaveLength(2);
    expect(paths(mark().value)).toEqual(paths(inline));
    const icon = read("src/web/assets/icon.svg");
    expect(icon).toContain("SPDX-License-Identifier: Apache-2.0");
    expect(icon.replace(/<!--[^]*?-->\n/g, "")).toBe(read("../../site/favicon.svg"));
  });
});
