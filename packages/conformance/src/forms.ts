// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Reads the server's own HTML the way a person's browser would present it to the harness: forms with their fields and
// buttons, links, and the visible text. The pages are plain server-rendered HTML with no inline script (REQ-SEC-078),
// so a small tolerant tag reader is enough; it never executes anything. Real rendering (innerText, script that must
// not run) is checked in the headless browser, not here.

export interface FormButton {
  name: string | undefined;
  value: string | undefined;
  label: string;
}
export interface Form {
  /** The action as written (a path, a full URL, or empty for the page itself). */
  action: string;
  method: string;
  /** Every named field in document order, repeated names kept (a case posts the same name twice on purpose). */
  fields: [string, string][];
  buttons: FormButton[];
  /** The form's visible text. */
  text: string;
  /** The form's inner HTML as written, for a check of what a tag carries. */
  html: string;
  /** Every `value` of an unchecked checkbox or radio and of every `<option>`: the values a person could choose, which a submission does not carry until chosen. */
  choices: string[];
}
export interface Link {
  href: string;
  rel: string | undefined;
  text: string;
}

export const decodeEntities = (s: string): string =>
  s
    .replace(/&#x([0-9a-f]+);/gi, (_, h: string) => String.fromCodePoint(parseInt(h, 16)))
    .replace(/&#(\d+);/g, (_, n: string) => String.fromCodePoint(Number(n)))
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&amp;/g, "&");

const attrs = (tag: string): Record<string, string> => {
  const out: Record<string, string> = {};
  for (const m of tag.matchAll(/([a-zA-Z_:][-a-zA-Z0-9_:.]*)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+)))?/g)) {
    const k = (m[1] as string).toLowerCase();
    if (!(k in out)) out[k] = decodeEntities(m[2] ?? m[3] ?? m[4] ?? "");
  }
  return out;
};

/** The text a person reads: tags, script and style removed, entities decoded, whitespace collapsed. */
export function visibleText(html: string): string {
  return decodeEntities(
    html
      .replace(/<(script|style)\b[\s\S]*?<\/\1>/gi, " ")
      .replace(/<!--[\s\S]*?-->/g, " ")
      .replace(/<[^>]*>/g, " "),
  )
    .replace(/\s+/g, " ")
    .trim();
}

export function parseForms(html: string): Form[] {
  const forms: Form[] = [];
  for (const m of html.matchAll(/<form\b([^>]*)>([\s\S]*?)<\/form>/gi)) {
    const a = attrs(m[1] as string);
    const body = m[2] as string;
    const fields: [string, string][] = [];
    const buttons: FormButton[] = [];
    const choices: string[] = [];
    for (const t of body.matchAll(/<input\b([^>]*)>/gi)) {
      const f = attrs(t[1] as string);
      const type = (f["type"] ?? "text").toLowerCase();
      if (type === "submit" || type === "button" || type === "image") {
        buttons.push({ name: f["name"], value: f["value"], label: f["value"] ?? "" });
        continue;
      }
      if (f["name"] === undefined || f["disabled"] !== undefined) continue;
      if ((type === "checkbox" || type === "radio") && f["checked"] === undefined) {
        if (f["value"] !== undefined) choices.push(f["value"]);
        continue;
      }
      fields.push([f["name"], f["value"] ?? ""]);
    }
    for (const t of body.matchAll(/<textarea\b([^>]*)>([\s\S]*?)<\/textarea>/gi)) {
      const f = attrs(t[1] as string);
      if (f["name"] !== undefined) fields.push([f["name"], decodeEntities(t[2] as string)]);
    }
    for (const t of body.matchAll(/<select\b([^>]*)>([\s\S]*?)<\/select>/gi)) {
      const f = attrs(t[1] as string);
      const opts = [...(t[2] as string).matchAll(/<option\b([^>]*)>([\s\S]*?)<\/option>/gi)];
      for (const o of opts) {
        const v = attrs(o[1] as string)["value"];
        if (v !== undefined) choices.push(v);
      }
      const chosen = opts.find((o) => attrs(o[1] as string)["selected"] !== undefined) ?? opts[0];
      if (f["name"] !== undefined && chosen) fields.push([f["name"], attrs(chosen[1] as string)["value"] ?? decodeEntities(visibleText(chosen[2] as string))]);
    }
    for (const t of body.matchAll(/<button\b([^>]*)>([\s\S]*?)<\/button>/gi)) {
      const f = attrs(t[1] as string);
      buttons.push({ name: f["name"], value: f["value"], label: visibleText(t[2] as string) });
    }
    forms.push({ action: a["action"] ?? "", method: (a["method"] ?? "get").toLowerCase(), fields, buttons, text: visibleText(body), html: body, choices });
  }
  return forms;
}

export function parseLinks(html: string): Link[] {
  return [...html.matchAll(/<a\b([^>]*)>([\s\S]*?)<\/a>/gi)].map((m) => {
    const a = attrs(m[1] as string);
    return { href: a["href"] ?? "", rel: a["rel"], text: visibleText(m[2] as string) };
  });
}

/** Every hidden input of the page, by name (the anti-CSRF token and references live there). */
export function hiddenFields(html: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const m of html.matchAll(/<input\b([^>]*)>/gi)) {
    const f = attrs(m[1] as string);
    if ((f["type"] ?? "").toLowerCase() === "hidden" && f["name"] !== undefined) out[f["name"]] = f["value"] ?? "";
  }
  return out;
}

/** The `<meta name="...">` content, for a token a script reads (the passkey ceremonies send the anti-CSRF token in a header). */
export function metaContent(html: string, name: string): string | undefined {
  for (const m of html.matchAll(/<meta\b([^>]*)>/gi)) {
    const f = attrs(m[1] as string);
    if (f["name"] === name) return f["content"];
  }
  return undefined;
}

/** The `src` of every script element and the `href` of every stylesheet or other loaded resource, for "loaded nothing from another origin". */
export function loadedResources(html: string): string[] {
  const out: string[] = [];
  for (const m of html.matchAll(/<(script|img|link|iframe|source|video|audio|object|embed)\b([^>]*)>/gi)) {
    const a = attrs(m[2] as string);
    const u = a["src"] ?? (m[1]?.toLowerCase() === "link" ? a["href"] : undefined);
    if (u !== undefined) out.push(u);
  }
  return out;
}

/** True when the page has an inline script or an inline event handler attribute (a page must have neither, REQ-SEC-078 item 3; an inline style attribute is not forbidden). */
export function hasInlineScript(html: string): boolean {
  if ([...html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)].some((m) => !/\bsrc\s*=/.test(m[1] as string) || (m[2] as string).trim() !== "")) return true;
  return /<[a-z][^>]*\son[a-z]+\s*=/i.test(html);
}
