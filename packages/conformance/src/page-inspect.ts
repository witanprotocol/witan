// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Reads a page the way a browser holds it (TC-AUTH-016, TC-AUTH-057): headless Chromium is given the HTML a harness driver fetched, with script switched off, the
// network off and every request recorded and refused, so the case reads the page's `innerText`, its title, the accessible names and descriptions it sets, the
// places that hold a text, the elements that refer to a URL, and the requests the browser would have made. Nothing leaves the machine (the context is offline: a
// `<link rel="prefetch">` is not seen by `route`, but it cannot be fetched either). The server's own stylesheet is read by the harness and put into the page as a
// `<style>`, so `innerText` is the text a person sees and not the text of an unstyled page. Where Playwright's Chromium is not installed the case fails, never
// skips: the run script installs it (scripts/conformance-run.sh).
import { chromium, type Browser as PwBrowser, type BrowserContext } from "playwright";
import { sheetAsStyle, stylesheetLinks } from "./agent-pages.js";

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
  /** Every element of the body whose text is at most `ELEMENT_TEXT_MAX` characters, in document order: its innerText, and what it and its descendants load as images (as in `imageRefs`). */
  elements: { text: string; images: string[] }[];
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
  /** Every attribute value, one by one. */
  attrValues: string[];
  /** Every attribute name of every element (text that broke out of a quoted attribute becomes names). */
  attrNames: string[];
  /**
   * What the page loads or shows as an image or a frame, each once, as `tag:value`: `img`, `picture`, `object`, `embed`, `iframe`, `svg image`, a poster, an image input, a
   * style attribute that holds `url(`, and a `link` that is an icon or preloads an image. An image a style rule gives an element or its `::before`, `::after`, `::marker`, `::first-line` or `::first-letter` is
   * `property:url("...")`, from the computed style (the server's stylesheets are in the page).
   */
  imageRefs: string[];
  /** The buttons and links, each with its accessible name (the `aria-label` where set, else its text). */
  controls: { tag: string; label: string }[];
}

export const ELEMENT_TEXT_MAX = 6000;

/** Reads a stylesheet of the server under test by its `href` as the page wrote it (the harness fetches it), or nothing. */
export type StylesheetReader = (href: string) => Promise<string | undefined>;

const HREF = /\bhref\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/i;

export class PageReader {
  private readonly css = new Map<string, string | undefined>();
  private constructor(
    private readonly pw: PwBrowser,
    private readonly ctx: BrowserContext,
    private readonly stylesheet: StylesheetReader | undefined,
  ) {}

  static async start(stylesheet?: StylesheetReader): Promise<PageReader> {
    const pw = await chromium.launch();
    // Script off: what a page's own script would do is not the question here, and a page given to the reader is never to run anything. Offline: nothing can leave
    // the machine, not even a request that bypasses `route` (a prefetch); the requests the page makes are still recorded.
    const ctx = await pw.newContext({ ignoreHTTPSErrors: true, javaScriptEnabled: false, offline: true });
    return new PageReader(pw, ctx, stylesheet);
  }

  /** The page with each `<link rel="stylesheet">` of the server replaced by its content as a `<style>`. */
  private async styled(html: string): Promise<string> {
    if (this.stylesheet === undefined) return html;
    let out = "";
    let at = 0;
    for (const { tag, at: start } of stylesheetLinks(html)) {
      const href = HREF.exec(tag);
      const ref = href?.[1] ?? href?.[2] ?? href?.[3];
      out += html.slice(at, start);
      at = start + tag.length;
      if (ref === undefined) {
        out += tag;
        continue;
      }
      if (!this.css.has(ref)) this.css.set(ref, await this.stylesheet(ref));
      const css = this.css.get(ref);
      out += css === undefined ? tag : sheetAsStyle(tag, ref, css);
    }
    return out + html.slice(at);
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
      await page.setContent(await this.styled(html), { waitUntil: "load" });
      // An imported sheet is not fetched here, so what it shows or hides would go unread: the page fails rather than be read without it.
      const imported = await page.$$eval("style", (els) => els.flatMap((e) => [...((e as HTMLStyleElement).sheet?.cssRules ?? [])].filter((r) => r instanceof CSSImportRule).map((r) => r.cssText)));
      if (imported.length > 0) throw new Error(`the page reader does not read an imported stylesheet: ${imported.join(" ")}`);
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
      const headings = await page.$$eval("h1,h2,h3,h4,h5,h6,legend", (els) => els.map((e) => ({ tag: e.tagName.toLowerCase(), text: (e as HTMLElement).innerText })));
      const imgs = await page.$$eval("img", (els) => els.map((e) => e.getAttribute("src") ?? ""));
      const fields = await page.$$eval("input[name],textarea[name],select[name]", (els) => {
        const o: Record<string, string> = {};
        for (const e of els) o[(e as HTMLInputElement).name] = (e as HTMLInputElement).value;
        return o;
      });
      const attrs = await page.$$eval("*", (els) => els.flatMap((e) => [...e.attributes].map((a) => [a.name, a.value] as [string, string])));
      const attrValues = attrs.map(([, v]) => v);
      const attrNames = attrs.map(([n]) => n);
      const { imageRefs, elements } = await page.$$eval(
        "*",
        (els, max) => {
          const IMAGE_PROPERTIES = ["background-image", "content", "list-style-image", "border-image-source", "mask-image", "cursor", "filter"];
          const read = (e: Element): string[] => {
            const t = e.tagName.toLowerCase();
            const rel = t === "link" ? (e.getAttribute("rel") ?? "").toLowerCase().split(/\s+/) : [];
            const linksImage = ["icon", "apple-touch-icon", "apple-touch-icon-precomposed", "mask-icon"].some((x) => rel.includes(x)) || (rel.includes("preload") && e.getAttribute("as")?.toLowerCase() === "image");
            const attrs =
              t === "img" || t === "source" ? ["src", "srcset"]
              : t === "object" ? ["data"]
              : t === "embed" || t === "iframe" || (t === "input" && e.getAttribute("type") === "image") ? ["src"]
              : t === "image" ? ["href", "xlink:href"]
              : t === "video" ? ["poster"]
              : linksImage ? ["href", "imagesrcset"]
              : [];
            const out = attrs.map((n) => e.getAttribute(n)).filter((v): v is string => v !== null && v !== "").map((v) => `${t}:${v}`);
            const st = e.getAttribute("style");
            if (st !== null && /url\(/i.test(st)) out.push(`${t}:${st}`);
            for (const pseudo of [null, "::before", "::after", "::marker", "::first-line", "::first-letter"]) {
              const style = getComputedStyle(e, pseudo);
              // A computed value writes every URL in double quotes, as the sheet gives it where the page (about:blank) cannot resolve it.
              for (const p of IMAGE_PROPERTIES) for (const u of style.getPropertyValue(p).match(/url\("(?:[^"\\]|\\.)*"\)/g) ?? []) out.push(`${p}:${u}`);
            }
            return out;
          };
          const byElement = new Map<Element, string[]>(els.map((e) => [e, read(e)]));
          const refs = (e: Element): string[] => byElement.get(e) ?? [];
          return {
            imageRefs: [...new Set(els.flatMap(refs))],
            elements: els
              .filter((e) => e !== document.body && document.body.contains(e))
              .map((e) => ({ text: (e as HTMLElement).innerText ?? "", images: [...new Set([e, ...e.querySelectorAll("*")].flatMap(refs))] }))
              .filter((x) => x.text !== "" && x.text.length <= max),
          };
        },
        ELEMENT_TEXT_MAX,
      );
      const controls = await page.$$eval("a,button,[role=button],input[type=submit],input[type=button]", (els) =>
        els.map((e) => ({ tag: e.tagName.toLowerCase(), label: e.getAttribute("aria-label") ?? (e instanceof HTMLInputElement ? e.value : (e as HTMLElement).innerText) })),
      );
      return { text, title, names, elements, headings, requests, imgs, fields, attributes: attrValues.join("\n"), attrValues, attrNames, imageRefs, controls };
    } finally {
      await page.close();
    }
  }

  /**
   * The places of a page that hold the text (the smallest unit read as one, REQ-PRIN-013): the nearest heading, paragraph, list entry, table row, option, legend,
   * caption or block around each deepest element whose visible text holds it (so a text set off in markup, such as a host inside a URL, is found too), and for a
   * term or its description (a field) the term and the description together. `foldCase` compares the text after case folding (a part of a name, section 1).
   */
  async places(html: string, needle: string, foldCase = false): Promise<{ tag: string; text: string }[]> {
    const page = await this.ctx.newPage();
    await page.route("**/*", (route) => route.abort());
    try {
      await page.setContent(await this.styled(html), { waitUntil: "load" });
      return await page.$$eval(
        "body *",
        (els, [needleIn, foldIn]) => {
          const n = foldIn ? needleIn.toLowerCase() : needleIn;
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
          const holds = (e: Element): boolean => {
            const t = e.tagName === "OPTION" ? (e as HTMLOptionElement).label : (e as HTMLElement).innerText ?? "";
            return (foldIn ? t.toLowerCase() : t).includes(n);
          };
          const seen = new Set<Element>();
          const out: { tag: string; text: string }[] = [];
          for (const e of els) {
            // Only a deepest element whose visible text holds the needle starts a place (no child holds it whole).
            if (!holds(e) || [...e.children].some(holds)) continue;
            const u = unitOf(e);
            if (seen.has(u)) continue;
            seen.add(u);
            out.push({ tag: u.tagName.toLowerCase(), text: textOf(u) });
          }
          return out;
        },
        [needle, foldCase] as [string, boolean],
      );
    } finally {
      await page.close();
    }
  }
}
