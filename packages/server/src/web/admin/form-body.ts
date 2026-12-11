// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The one parser of an admin POST body (plan Global constraints, Kai I6, #263). It turns the body into typed fields once, and refuses a field sent twice, a field
// that is not one string and a field the form kind does not know, before the form token is looked up. Fields that carry an identifier (a person ticked, a grant
// cell) are named `<prefix><id>`, never repeated, so the one-value-per-field rule holds for every form.
export interface FormSpec {
  /** The exact field names of the form kind. `csrf` and `token` are always allowed. */
  fields?: readonly string[];
  /** Prefixes of fields named `<prefix><id>`; the id is letters, digits, `_`, `-` and `.`. */
  prefixes?: readonly string[];
}

export interface ParsedForm {
  readonly csrf: string | undefined;
  readonly token: string | undefined;
  /** Every field except `csrf` and `token`. */
  readonly fields: Readonly<Record<string, string>>;
  get(name: string): string | undefined;
  /** The fields named `<prefix><id>`, as id to value. */
  withPrefix(prefix: string): Record<string, string>;
}

const ID = /^[A-Za-z0-9_.-]{1,120}$/;

/** The typed fields of a body, or null when the body is refused. */
export function parseForm(body: unknown, spec: FormSpec): ParsedForm | null {
  if (body === undefined) return build({});
  if (body === null || typeof body !== "object" || Array.isArray(body)) return null;
  const known = new Set(spec.fields ?? []);
  const fields: Record<string, string> = {};
  let csrf: string | undefined;
  let token: string | undefined;
  for (const [name, value] of Object.entries(body as Record<string, unknown>)) {
    if (typeof value !== "string") return null; // sent twice (an array), or not a string at all
    if (name === "csrf") csrf = value;
    else if (name === "token") token = value;
    else if (known.has(name) || (spec.prefixes ?? []).some((p) => name.startsWith(p) && ID.test(name.slice(p.length)))) fields[name] = value;
    else return null;
  }
  return build(fields, csrf, token);
}

function build(fields: Record<string, string>, csrf?: string, token?: string): ParsedForm {
  return {
    csrf,
    token,
    fields,
    get: (name) => (Object.hasOwn(fields, name) ? fields[name] : undefined),
    withPrefix: (prefix) => Object.fromEntries(Object.entries(fields).filter(([k]) => k.startsWith(prefix)).map(([k, v]) => [k.slice(prefix.length), v])),
  };
}
