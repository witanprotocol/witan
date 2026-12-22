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
export function accessibleNameProblem(value: string, name: string, host: string, clientIds: readonly string[], marks: readonly string[]): string | undefined {
  const t = urlsToHosts(value, clientIds);
  const first = t.indexOf(name);
  if (first < 0) return undefined;
  const head = t.slice(0, first);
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
