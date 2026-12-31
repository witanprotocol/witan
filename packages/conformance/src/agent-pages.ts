// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The text rules of TC-AUTH-016 (spec/security/conformance-cases.md section 5, "Page text" and section 1, "Declared agent texts"; REQ-PRIN-013). Pure functions: what a
// page's server text is, what comes before a chosen name, whether what follows it is closing punctuation, and whether a declared text is found. The page itself is read
// by `page-inspect.ts`; nothing here touches a browser or the network.
import type { PageAgentTexts } from "./adapter.js";

/** REQ-PRIN-013 item 4 (b): white space and closing punctuation, that is a code point of Unicode category Pe or Pf, or one of U+0022, U+0027, U+002C and U+002E. */
export const ONLY_CLOSING = /^[\s\p{Pe}\p{Pf}"',.]*$/u;
export const onlyClosing = (s: string): boolean => ONLY_CLOSING.test(s);

/** Every occurrence of a client identifier URL replaced by its host (with its port where that is not the scheme's default), longest URL first. */
export function urlsToHosts(text: string, clientIds: readonly string[]): string {
  let out = text;
  for (const u of [...clientIds].sort((a, b) => b.length - a.length)) out = out.split(u).join(new URL(u).host);
  return out;
}

/** Every occurrence of each kept name removed, longest name first (a name may hold another). */
export function withoutNames(text: string, names: readonly string[]): string {
  let out = text;
  for (const n of [...names].filter((x) => x !== "").sort((a, b) => b.length - a.length)) out = out.split(n).join("");
  return out;
}

/** The server text of a page or place as the case computes it: client identifier URLs as hosts, then every kept name of a client of the case removed. */
export const serverText = (text: string, clientIds: readonly string[], names: readonly string[]): string => withoutNames(urlsToHosts(text, clientIds), names);

/** The text before the first occurrence of the name (the whole text where it does not occur), with client identifier URLs as hosts. */
export function beforeName(text: string, name: string, clientIds: readonly string[]): string {
  const t = urlsToHosts(text, clientIds);
  const i = t.indexOf(name);
  return i < 0 ? t : t.slice(0, i);
}

/**
 * Unicode default case folding, as far as the code points of the case need it (the names are ASCII or the case's own strings): the fold keeps the length and the
 * position of every code point, so an index in the folded text is an index in the text.
 */
export const fold = (s: string): string => s.toLowerCase();

/** The pieces of a name of a client whose name is a unique string (section 1, "Parts of a chosen name"): its first four and its last four code points. */
export const endPieces = (name: string): string[] => {
  const cps = [...name];
  return [cps.slice(0, 4).join(""), cps.slice(-4).join("")];
};
/** Whether the text holds a piece, compared after case folding. */
export const holdsPiece = (text: string, pieces: readonly string[]): boolean => {
  const t = fold(text);
  return pieces.some((p) => p !== "" && t.includes(fold(p)));
};
/** The index of the first piece in the text (folded), or -1. */
export const firstPiece = (text: string, pieces: readonly string[]): number => firstAny(fold(text), pieces.map(fold));

/**
 * A place that shows a part of a chosen name without the whole name (section 1): its server text holds a declared mark before the first piece, and its text from
 * that piece onward is consecutive code points of the kept name's shown form (compared folded), followed only by white space and closing punctuation.
 */
export function partPlaceProblem(place: string, name: string, pieces: readonly string[], clientIds: readonly string[], marks: readonly string[]): string | undefined {
  const t = urlsToHosts(place, clientIds);
  const at = firstPiece(t, pieces);
  if (at < 0) return undefined;
  if (!holdsAny(t.slice(0, at), marks)) return `no declared mark of a chosen name before the part (${JSON.stringify(t.slice(0, at).slice(-120))})`;
  const tail = fold(t.slice(at));
  const n = fold(name);
  for (let len = tail.length; len > 0; len--) {
    if (n.includes(tail.slice(0, len)) && onlyClosing(tail.slice(len))) return undefined;
  }
  return `the text from the part onward is not consecutive code points of the name, with only closing punctuation after: ${JSON.stringify(t.slice(at, at + 120))}`;
}

/**
 * Section 1, "Parts of a chosen name": on a page that shows several agents, a piece counts only where it is part of no other registry entry's kept name. Removes the
 * other entries' kept names from the text, but never from inside an occurrence of this client's own name, which is left whole.
 */
export function withoutOtherNames(text: string, name: string, others: readonly string[]): string {
  const cut = others.filter((o) => o !== "" && o !== name).sort((a, b) => b.length - a.length);
  return text.split(name).map((part) => cut.reduce((t, o) => t.split(o).join(" "), part)).join(name);
}

/** The chosen name a place shows: what follows its first declared mark, without the white space, colon or opening quote between them; `undefined` with no mark. */
export function markedName(place: string, marks: readonly string[]): string | undefined {
  const at = firstAny(place, marks);
  if (at < 0) return undefined;
  const mark = marks.filter((m) => m !== "" && place.startsWith(m, at)).sort((a, b) => b.length - a.length)[0] as string;
  return place.slice(at + mark.length).replace(/^[\s:"\u201c]+/, "").trimEnd();
}

/**
 * An image reference of a page (`tag:value`) with each of the given client identifiers and entry references, plain or URL-encoded, replaced by one placeholder: the
 * references of two clients compare equal where the server builds them the same way for each (a generated picture at `/avatar/<entry reference>`).
 */
export function anonymised(ref: string, values: readonly string[]): string {
  const forms = values.flatMap((v) => [v, encodeURIComponent(v)]).sort((a, b) => b.length - a.length);
  return forms.reduce((t, f) => t.replace(new RegExp(f.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"), "gi"), "{client}"), ref);
}

/** The same address for another client: each of `from`'s values (its identifier, its entry reference), plain or URL-encoded, replaced by the value of `to` in the same place. */
export function forClient(url: string, from: readonly string[], to: readonly string[]): string {
  const forms = from.flatMap((v, i) => [[v, to[i] as string], [encodeURIComponent(v), encodeURIComponent(to[i] as string)]] as [string, string][]).sort((a, b) => b[0].length - a[0].length);
  // One pass, so a value put in is never read again.
  const any = new RegExp(forms.map(([f]) => f.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).join("|"), "gi");
  return url.replace(any, (hit) => (forms.find(([f]) => f.toLowerCase() === hit.toLowerCase()) as [string, string])[1]);
}

/**
 * What the picture of a client that gives a logo is, beside those of clients that give none, behind the same address: `plain` where one of them has the same,
 * `own` where they all have one default and this client another (its logo, in whatever form), `generated` where theirs differ too, so that nothing can be told.
 */
export function pictureOf(client: string, others: readonly string[]): "plain" | "own" | "generated" {
  if (others.includes(client)) return "plain";
  return new Set(others).size === 1 ? "own" : "generated";
}

/** The `<link>` tags of a page; a `>` inside a quoted value does not end one. */
const LINK_TAG = /<link\b(?:"[^"]*"|'[^']*'|[^"'>])*>/gi;
/** The `<link rel="stylesheet">` tags of a page, each with where it starts. */
export const stylesheetLinks = (html: string): { tag: string; at: number }[] =>
  [...html.matchAll(LINK_TAG)].filter((m) => /\brel\s*=\s*["']?stylesheet["']?/i.test(m[0])).map((m) => ({ tag: m[0], at: m.index }));

/** A CSS `url(...)`: double-quoted, single-quoted or bare. */
const CSS_URL = /url\(\s*(?:"((?:[^"\\]|\\.)*)"|'((?:[^'\\]|\\.)*)'|([^"')\s]+))\s*\)/gi;
const cssUrlOf = (m: readonly (string | undefined)[]): string => (m[1] ?? m[2] ?? m[3] ?? "").replace(/\\(.)/g, "$1");
/** The URLs of every `url(...)` of a CSS text. */
export const cssUrls = (css: string): string[] => [...css.matchAll(CSS_URL)].map(cssUrlOf);

/**
 * A linked stylesheet as a `<style>` of the page: it keeps the `media` attribute of its `<link>`, so a sheet for print does not apply to the screen, and its relative
 * URLs, which are relative to the sheet and not to the page, are written from the root of the sheet's origin.
 */
export function sheetAsStyle(link: string, href: string, css: string): string {
  const media = /\smedia\s*=\s*("[^"]*"|'[^']*'|[^\s>]+)/i.exec(link)?.[1];
  const page = "http://page.invalid";
  const base = new URL(href.replaceAll("&amp;", "&"), page);
  const text = css.replace(CSS_URL, (whole, ...m: (string | undefined)[]) => {
    const ref = cssUrlOf([whole, ...m.slice(0, 3)]);
    if (ref === "" || /^(?:[#/]|[a-z][a-z0-9+.-]*:)/i.test(ref)) return whole;
    const u = new URL(ref, base);
    return `url("${u.origin === page ? u.pathname + u.search + u.hash : u.href}")`;
  });
  return `<style${media === undefined ? "" : ` media=${media}`}>${text.replace(/<\/style/gi, "<\\/style")}</style>`;
}

/** Whether the text holds one of the declared texts. */
export const holdsAny = (text: string, declared: readonly string[]): boolean => declared.some((d) => d !== "" && text.includes(d));
/** The index of the first occurrence of any declared text, or -1. */
export function firstAny(text: string, declared: readonly string[]): number {
  const at = declared.filter((d) => d !== "").map((d) => text.indexOf(d)).filter((i) => i >= 0);
  return at.length === 0 ? -1 : Math.min(...at);
}

/**
 * A place that holds a chosen name (REQ-PRIN-013 items 3 and 4 (b)): its server text holds a declared mark before the name, and nothing follows the name's last
 * occurrence except white space and closing punctuation. Returns what is wrong, or `undefined`.
 */
export function namePlaceProblem(place: string, name: string, clientIds: readonly string[], marks: readonly string[]): string | undefined {
  const t = urlsToHosts(place, clientIds);
  const first = t.indexOf(name);
  if (first < 0) return "the place does not hold the name";
  if (!holdsAny(t.slice(0, first), marks)) return `no declared mark of a chosen name before the name (${JSON.stringify(t.slice(0, first).slice(-120))})`;
  // Nothing follows each occurrence but closing punctuation, so a place cannot hold the name twice (the first would be followed by the second).
  if (t.split(name).length > 2) return `the place holds the name more than once: ${JSON.stringify(t.slice(0, 160))}`;
  const after = t.slice(t.lastIndexOf(name) + name.length);
  return onlyClosing(after) ? undefined : `something follows the name: ${JSON.stringify(after.slice(0, 120))}`;
}

/**
 * An accessible name or description that holds a chosen name (REQ-PRIN-013 item 6): the name comes last, after the client identifier's host and a declared
 * wording of the mark. Returns what is wrong, or `undefined` (also where the value holds no name).
 */
export function accessibleNameProblem(value: string, name: string, host: string, clientIds: readonly string[], marks: readonly string[], pieces: readonly string[] = []): string | undefined {
  const t = urlsToHosts(value, clientIds);
  const first = t.indexOf(name);
  if (first < 0) return holdsPiece(t, pieces) ? `a part of the name without the whole name, once and last, in ${JSON.stringify(t.slice(0, 160))}` : undefined;
  const head = t.slice(0, first);
  if (holdsPiece(head, pieces)) return `a part of the name before the name in ${JSON.stringify(t.slice(0, 160))}`;
  if (!head.includes(host)) return `the host ${host} is not before the name in ${JSON.stringify(t.slice(0, 160))}`;
  if (!holdsAny(head, marks)) return `no declared wording of the mark before the name in ${JSON.stringify(t.slice(0, 160))}`;
  if (t.split(name).length > 2) return `the name occurs more than once in ${JSON.stringify(t.slice(0, 160))}`;
  return onlyClosing(t.slice(t.lastIndexOf(name) + name.length)) ? undefined : `something follows the name in ${JSON.stringify(t.slice(0, 160))}`;
}

/** Every declared text of a kind of page, flattened. */
export const allDeclared = (p: PageAgentTexts): string[] => [...p.warning.A3, ...p.warning.A4, ...Object.values(p.level).flat(), ...Object.values(p.status).flat(), ...p.mark, ...p.registered];

/**
 * REQ-PRIN-013 item 5: in a place that shows the whole client identifier URL, the URL's host stands on its own before it, that is, in the text before the URL's first
 * occurrence, with every URL removed, the host occurs. Returns what is wrong, or `undefined` (also where the place shows no such URL).
 */
export function hostBeforeUrlProblem(place: string, url: string): string | undefined {
  const i = place.indexOf(url);
  if (i < 0) return undefined;
  const host = new URL(url).host;
  const head = place.slice(0, i).replace(/https?:\/\/[^\s"'<>]+/g, " ");
  // The host on its own: not inside a longer host, a path or a URL without a scheme (`xh.test:8443`, `h.test:8443/c16/doc.json`).
  const alone = new RegExp(`(?<![\\w.@:/-])${host.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}(?![\\w/-]|\\.\\w)`);
  return alone.test(head) ? undefined : `the host ${host} does not stand on its own before the URL in ${JSON.stringify(place.slice(0, 200))}`;
}
