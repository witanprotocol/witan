// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The one way a human page is built (REQ-SEC-078). A tagged template that escapes every interpolation unless it is already `Html`, so a value an agent,
// a client or a user supplied cannot become markup by an author's mistake. `raw()` is the only way to mark a string as markup; a test lists the files
// that may call it. Nothing here renders Markdown: content is shown as preformatted text.
import { hasVisibleChar, INVISIBLE } from "../items/title.js";

export class Html {
  constructor(readonly value: string) {}
  toString(): string {
    return this.value;
  }
}

/** Marks a string as already safe markup. Only this module and the files named in the pages test may call it. */
export const raw = (s: string): Html => new Html(s);

type Part = string | number | boolean | null | undefined | Html | readonly Part[];

/** Escapes the five characters that matter in text and in quoted attribute values. Attribute values in templates are always quoted. */
export function escapeText(s: string): string {
  return s.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
}

function render(p: Part): string {
  if (p instanceof Html) return p.value;
  if (Array.isArray(p)) return (p as readonly Part[]).map(render).join("");
  if (p === null || p === undefined || typeof p === "boolean") return "";
  return escapeText(String(p));
}

export function html(strings: TemplateStringsArray, ...values: Part[]): Html {
  let out = strings[0] ?? "";
  for (let i = 0; i < values.length; i++) out += render(values[i] as Part) + (strings[i + 1] ?? "");
  return new Html(out);
}

/**
 * An SVG of a QR code, built from the modules alone (REQ-CRYPT-111 item 6: in-process, no outside service, no `data:` image, no script). The only inputs are
 * the booleans of the matrix and an escaped label; the path is made of digits and fixed commands, so nothing a person or an agent supplied is in it.
 */
export function moduleSvg(modules: readonly (readonly boolean[])[], label: string): Html {
  const size = modules.length;
  if (!Number.isInteger(size) || size < 1 || size > 400 || modules.some((r) => r.length !== size)) throw new Error("not a square module matrix");
  let d = "";
  modules.forEach((row, y) =>
    row.forEach((on, x) => {
      if (on) d += `M${x} ${y}h1v1h-1z`;
    }),
  );
  return raw(
    `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${size} ${size}" width="240" height="240" role="img" aria-label="${escapeText(label)}" shape-rendering="crispEdges"><rect width="${size}" height="${size}" fill="#fff"/><path d="${d}" fill="#000"/></svg>`,
  );
}

// --- Visible markers for invisible code points (REQ-SEC-078 item 4) -------------------------------------------------------------------------------

const ALLOWED_CONTROLS = new Set([0x09, 0x0a, 0x0d]);
/** U+200C, U+200D, U+FE0E and U+FE0F may stay unmarked where item 4 allows it. */
const EXEMPTABLE = new Set([0x200c, 0x200d, 0xfe0e, 0xfe0f]);

export const markerFor = (cp: number): string => `[U+${cp.toString(16).toUpperCase().padStart(4, "0")}]`;

export interface Shown {
  /** Escaped text with a styled marker in place of each invisible code point; safe to put in a page. */
  html: Html;
  /** The number of markers in `html`. */
  markers: number;
}

/**
 * Shows a value as text. TAB, LF and CR stay. Every other Cc code point, every code point with Default_Ignorable_Code_Point (bidirectional controls,
 * zero-width characters, U+FEFF, the variation selectors, the tag characters), every noncharacter and every lone surrogate becomes a marker `[U+XXXX]`.
 * U+200C, U+200D, U+FE0E and U+FE0F stay unmarked only where they directly follow a code point that is not invisible, or directly follow a U+FE0F that
 * itself does (so U+2764 U+FE0F U+200D U+1F525 shows no marker and the third U+FE0F of a run does). Nothing is removed.
 */
export function showText(s: string): Shown {
  let out = "";
  let markers = 0;
  let prevVisible = false; // the previous code point is not invisible
  let prevExemptFe0f = false; // the previous code point was an unmarked U+FE0F that followed a visible code point
  for (const ch of s) {
    const cp = ch.codePointAt(0) as number;
    const invisible = !ALLOWED_CONTROLS.has(cp) && INVISIBLE.test(ch);
    if (!invisible) {
      out += escapeText(ch);
      prevVisible = true;
      prevExemptFe0f = false;
      continue;
    }
    const exempt = EXEMPTABLE.has(cp) && (prevVisible || prevExemptFe0f);
    if (exempt) {
      out += ch;
      prevExemptFe0f = cp === 0xfe0f && prevVisible;
    } else {
      out += `<span class="marker">${markerFor(cp)}</span>`;
      markers++;
      prevExemptFe0f = false;
    }
    prevVisible = false;
  }
  return { html: new Html(out), markers };
}

/** `showText(s).html`: for the places that do not state the count. */
export const text = (s: string): Html => showText(s).html;

/** The line a page states before a value's fields when they show markers (approval and declassification pages); empty when there are none. */
export function markerNote(count: number): Html {
  if (count === 0) return new Html("");
  return html`<p class="marker-note" role="note">The content below holds ${count} invisible ${count === 1 ? "character" : "characters"}, shown as markers like [U+200B]. An agent that reads this version receives them.</p>`;
}

// --- The voices (DESIGN-B, Kai) ---------------------------------------------------------------------------------------------------------------
// A value a person or an agent wrote reaches a page only through one of these two, so it always carries its voice. Decided per field, never per value.

/** A field a person or an agent wrote (an item's title, content, label, a citation's title; the content is the `pre`), in the written voice: serif, inside its own element. */
export const written = (shown: Html, tag: "span" | "pre" = "span"): Html => (tag === "pre" ? html`<pre class="content written">${shown}</pre>` : html`<span class="written">${shown}</span>`);

/** A version's title as its link and heading. One stored with nothing to see (before REQ-ITEM-044) gets the server's words first; its markers stay (REQ-SEC-078). */
export const titleHtml = (show: (s: string) => Html, title: string): Html => {
  const shown = written(show(title));
  return hasVisibleChar(title) ? shown : html`<span class="muted">No visible title</span> ${shown}`;
};
/** A name an agent chose for itself (REQ-PRIN-013): italic serif, bidi isolated, inside its own element. It is shown only after the server's own label. */
export const chosen = (shown: Html): Html => html`<bdi class="chosen">${shown}</bdi>`;

/** The name an agent chose for itself, behind the server's label in a block of its own, last, with no quote characters (#93). Every page that shows such a name uses it. */
export const CHOSEN_MARK = "Name chosen by the agent";
/** The same on the Brain pages, which say "AI app" wherever another page says "agent". */
export const CHOSEN_MARK_APP = "Name chosen by the app";
export const nameBlock = (shown: Html, mark = CHOSEN_MARK): Html => html`<dl class="agent-name"><dt>${mark}</dt><dd>${chosen(shown)}</dd></dl>`;

// --- Links an agent supplied -----------------------------------------------------------------------------------------------------------------

/**
 * A link whose address an agent or a client supplied. Only `https:` and `http:` become a link, with `rel="noopener noreferrer"` and the exact address
 * shown as text beside it; anything else (`javascript:`, `data:`, `vbscript:`, a relative address, an address with a control or space character)
 * is shown as text only, and so is an address on this server (`own`), with words that say so. The href is the parsed, normalised address, never the original string.
 */
export function externalLink(uri: string, own: URL): Html {
  const href = externalHref(uri);
  const shown = text(uri);
  if (href !== null && isOwnAddress(href, own)) return html`<span class="muted">${shown}</span> (${OWN_ADDRESS})`;
  return href !== null ? html`<a href="${href}" rel="noopener noreferrer">${shown}</a>` : html`<span class="muted">${shown}</span>`;
}

/** Whether a parsed address leads to this server. A link to it would be followed as one of the server's own (REQ-BRAIN-009 item 2), whatever the page says of it. */
export const isOwnAddress = (href: string, own: URL): boolean => hostOf(new URL(href)) === hostOf(own);
/** The host alone: another port or a dot after the name still leads to the same machine. */
const hostOf = (u: URL): string => u.hostname.replace(/\.$/, "");
export const OWN_ADDRESS = "an address on this server";

/** The parsed, normalised address when it may be a link by the rule of `externalLink`, else null. */
export function externalHref(uri: string): string | null {
  // A control or space character anywhere means the address is not one a person typed: no link, and the parser's silent stripping is never relied on.
  if ([...uri].some((ch) => (ch.codePointAt(0) as number) <= 0x20 || ((ch.codePointAt(0) as number) >= 0x7f && (ch.codePointAt(0) as number) <= 0x9f))) return null;
  try {
    const u = new URL(uri);
    return u.protocol === "https:" || u.protocol === "http:" ? u.href : null;
  } catch {
    return null;
  }
}
