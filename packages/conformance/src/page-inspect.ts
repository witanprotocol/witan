// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Reads a page the way a browser holds it (TC-AUTH-016, TC-AUTH-057): headless Chromium is given the HTML a harness driver fetched, with script switched off and
// every network request refused after it is recorded, so the case reads the page's `innerText`, its title, the accessible names and descriptions it sets, the
// places that hold a text, the elements that refer to a URL, and the requests the browser would have made. Nothing leaves the machine. Where Playwright's Chromium
// is not installed the case fails, never skips: the run script installs it (scripts/conformance-run.sh).
import { chromium, type Browser as PwBrowser, type BrowserContext } from "playwright";

/** An accessible name or description that the page sets, and where it comes from. */
export interface SetName {
  kind: "aria-label" | "title" | "alt" | "aria-description" | "option";
  value: string;
  /** The tag of the element. */
  tag: string;
}

export interface Inspected {
  /** `document.body.innerText`. */
  text: string;
  title: string;
  names: SetName[];
  /** The innerText of every element of the body whose text is at most `ELEMENT_TEXT_MAX` characters, in document order. */
  elements: string[];
  /** Headings (h1 to h6) and legends, as text. */
  headings: { tag: string; text: string }[];
  /** The URLs the browser asked for while it held the page (refused, never sent). */
  requests: string[];
  /** The `<img>` elements: their `src` attribute as written. */
  imgs: string[];
  /** The value of each form control that has a name, as a browser parses the page (`input.value`, `textarea.value`, the chosen option). */
  fields: Record<string, string>;
  /** Every attribute value of every element, joined (a URL an element refers to, in an attribute or a style, is in here). */
  attributes: string;
}

export const ELEMENT_TEXT_MAX = 6000;

export class PageReader {
  private constructor(
    private readonly pw: PwBrowser,
    private readonly ctx: BrowserContext,
  ) {}

  static async start(): Promise<PageReader> {
    const pw = await chromium.launch();
    // Script off: what a page's own script would do is not the question here, and a page given to the reader is never to run anything.
    const ctx = await pw.newContext({ ignoreHTTPSErrors: true, javaScriptEnabled: false });
    return new PageReader(pw, ctx);
  }
  async close(): Promise<void> {
    await this.ctx.close();
    await this.pw.close();
  }

  async read(html: string): Promise<Inspected> {
    const page = await this.ctx.newPage();
    const requests: string[] = [];
    // Every request is recorded and refused: the case asks what the browser would fetch, never fetches it.
    await page.route("**/*", (route) => {
      requests.push(route.request().url());
      return route.abort();
    });
    try {
      await page.setContent(html, { waitUntil: "load" });
      const text = await page.locator("body").innerText();
      const title = await page.title();
      const names = await page.$$eval("*", (els): SetName[] => {
        const out: SetName[] = [];
        for (const e of els) {
          const tag = e.tagName.toLowerCase();
          for (const k of ["aria-label", "title", "alt", "aria-description"] as const) {
            const v = e.getAttribute(k);
            if (v !== null && !(k === "title" && tag === "title")) out.push({ kind: k, value: v, tag });
          }
          if (tag === "option") out.push({ kind: "option", value: (e as HTMLOptionElement).label, tag });
        }
        return out;
      });
      const elements = await page.$$eval("body *", (els, max) => els.map((e) => (e as HTMLElement).innerText ?? "").filter((t) => t !== "" && t.length <= max), ELEMENT_TEXT_MAX);
      const headings = await page.$$eval("h1,h2,h3,h4,h5,h6,legend", (els) => els.map((e) => ({ tag: e.tagName.toLowerCase(), text: (e as HTMLElement).innerText })));
      const imgs = await page.$$eval("img", (els) => els.map((e) => e.getAttribute("src") ?? ""));
      const fields = await page.$$eval("input[name],textarea[name],select[name]", (els) => {
        const o: Record<string, string> = {};
        for (const e of els) o[(e as HTMLInputElement).name] = (e as HTMLInputElement).value;
        return o;
      });
      const attributes = await page.$$eval("*", (els) => els.flatMap((e) => [...e.attributes].map((a) => a.value)).join("\n"));
      return { text, title, names, elements, headings, requests, imgs, fields, attributes };
    } finally {
      await page.close();
    }
  }

  /**
   * The places of a page that hold the text (the smallest unit read as one, REQ-PRIN-013): the innerText of the nearest heading, paragraph, list entry, table row,
   * option, legend, caption or block that holds an occurrence in a text node of its own, and for a term or its description (a field) the term and the description together.
   */
  async places(html: string, needle: string): Promise<{ tag: string; text: string }[]> {
    const page = await this.ctx.newPage();
    await page.route("**/*", (route) => route.abort());
    try {
      await page.setContent(html, { waitUntil: "load" });
      return await page.$$eval(
        "body *",
        (els, n) => {
          const UNITS = new Set(["H1", "H2", "H3", "H4", "H5", "H6", "P", "LI", "TR", "OPTION", "LEGEND", "CAPTION", "DD", "DT", "DIV", "SECTION", "MAIN", "HEADER", "FOOTER", "NAV", "FORM", "FIELDSET"]);
          const unitOf = (e: Element): Element => {
            let cur: Element | null = e;
            while (cur && !UNITS.has(cur.tagName)) cur = cur.parentElement;
            return cur ?? e;
          };
          const textOf = (u: Element): string => {
            if (u.tagName === "OPTION") return (u as HTMLOptionElement).label;
            if (u.tagName === "DD" || u.tagName === "DT") {
              const dt = u.tagName === "DT" ? u : u.previousElementSibling?.tagName === "DT" ? u.previousElementSibling : null;
              const dd = u.tagName === "DD" ? u : u.nextElementSibling?.tagName === "DD" ? u.nextElementSibling : null;
              return [dt, dd].filter((x): x is Element => x !== null).map((x) => (x as HTMLElement).innerText).join("\n");
            }
            return (u as HTMLElement).innerText;
          };
          const seen = new Set<Element>();
          const out: { tag: string; text: string }[] = [];
          for (const e of els) {
            // Only an element that holds the text in a text node of its own (not through a child) starts a place.
            if (![...e.childNodes].some((c) => c.nodeType === 3 && (c.textContent ?? "").includes(n))) continue;
            const u = unitOf(e);
            if (seen.has(u)) continue;
            seen.add(u);
            out.push({ tag: u.tagName.toLowerCase(), text: textOf(u) });
          }
          return out;
        },
        needle,
      );
    } finally {
      await page.close();
    }
  }
}
