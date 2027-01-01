// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// A browser as far as the server's human pages need one: a cookie jar, redirects followed by hand, and forms read from
// the page and posted back with their hidden fields (the anti-CSRF token and the page references travel in them, the
// way a person's browser would send them). Each `Browser` is one person's browser: two of them are "browser B1 and
// browser B2" of TC-AUTH-041 and 042. Real rendering is the headless browser's job (TC-POIS-046); this driver never
// runs script.
//
// PAGE CONTRACT the harness assumes (the plan's route names, Tasks 5 to 13; to be confirmed against the server when its
// branch is merged, and then adjusted here only):
//   GET  /signin                         the sign-in form: fields `username`, `password`, optional `code`
//   POST /signin                         with a bound factor the answer is the code page: a form with a `code` field
//   POST /stepup                         a form with `code`, or the passkey script's calls below
//   GET  /account/factors                the factors page: totp start, passkey registration, remove forms, recovery codes form
//   POST /account/factors/totp/start     the response shows the otpauth:// URI and the QR code once
//   POST /account/factors/totp/confirm   field `code`
//   POST /account/factors/:ref/remove
//   POST /account/recovery-codes         shows a new set once
//   GET  /approvals, /approvals/:ref     queue, version page; POST /approvals/:ref/confirm and .../reject
//   GET  /declassifications, /declassifications/:ref; POST .../confirm and .../reject
//   POST /notices/:id/dismiss
//   POST /webauthn/options, /webauthn/verify   JSON, purposes signin, stepup, register and, where the server offers passkey sign-in without an account name
//                                        (REQ-SEC-074 item 8), passkey (a discoverable credential, no username: slice 2d plan Task 7); the anti-CSRF token in a header
// Everything else is found by reading the page: forms by their action, fields by their names, buttons by their label.
import { harnessFetch } from "./net.js";
import { decodeEntities, hiddenFields, metaContent, parseForms, parseLinks, visibleText, type Form, type Link } from "./forms.js";

export const CONTRACT = {
  csrfHeader: "x-csrf-token",
  csrfFieldPattern: /csrf/i,
  csrfMeta: "csrf-token",
  codeField: "code",
  webauthnOptions: "/webauthn/options",
  webauthnVerify: "/webauthn/verify",
};

export class CookieJar {
  private readonly m = new Map<string, string>();
  /** Every Set-Cookie line the server sent, as sent (a case checks names, flags and values). */
  readonly seen: string[] = [];
  absorb(res: Response): void {
    for (const line of res.headers.getSetCookie()) {
      this.seen.push(line);
      const [pair = "", ...attrs] = line.split(";").map((p) => p.trim());
      const i = pair.indexOf("=");
      if (i <= 0) continue;
      const name = pair.slice(0, i);
      const value = pair.slice(i + 1);
      const flags = attrs.map((a) => a.toLowerCase());
      const gone = flags.includes("max-age=0") || flags.some((f) => f.startsWith("max-age=-")) || value === "" || flags.some((f) => f.startsWith("expires=") && Date.parse(f.slice(8)) < Date.now());
      if (gone) this.m.delete(name);
      else this.m.set(name, value);
    }
  }
  header(): string {
    return [...this.m].map(([k, v]) => `${k}=${v}`).join("; ");
  }
  names(): string[] {
    return [...this.m.keys()];
  }
  get(name: string): string | undefined {
    return this.m.get(name);
  }
  /** Copies the cookies of another jar (a second tab of the same browser). */
  clone(): CookieJar {
    const j = new CookieJar();
    for (const [k, v] of this.m) j.m.set(k, v);
    return j;
  }
  clear(): void {
    this.m.clear();
  }
  entries(): [string, string][] {
    return [...this.m];
  }
}

export interface FormPick {
  /** A path fragment or pattern the form's action must match. */
  action?: string | RegExp;
  /** The form must contain a button with this label. */
  button?: string | RegExp;
  /** The form must contain a field with this name. */
  field?: string;
  /** Which of several matching forms (default: the first). */
  nth?: number;
}

export class Pg {
  constructor(
    readonly status: number,
    readonly headers: Headers,
    readonly html: string,
    readonly url: URL,
    /** URLs passed on the way (redirect chain), the final one last. */
    readonly chain: URL[],
    /** Every response on the way, the first included: status, Location and the headers as the server sent them (the redirects the browser followed are not lost). */
    readonly trail: { status: number; location: string | null; headers: [string, string][] }[] = [],
  ) {}
  get text(): string {
    return visibleText(this.html);
  }
  get location(): string | null {
    return this.headers.get("location");
  }
  header(name: string): string | null {
    return this.headers.get(name);
  }
  forms(): Form[] {
    return parseForms(this.html);
  }
  links(): Link[] {
    return parseLinks(this.html);
  }
  hidden(): Record<string, string> {
    return hiddenFields(this.html);
  }
  /** The anti-CSRF token of the page: a hidden field whose name says so, or the meta tag a script reads. */
  csrf(): string | undefined {
    const h = this.hidden();
    const k = Object.keys(h).find((n) => CONTRACT.csrfFieldPattern.test(n));
    return (k === undefined ? undefined : h[k]) ?? metaContent(this.html, CONTRACT.csrfMeta);
  }
  all(pick: FormPick): Form[] {
    const fm = (s: string, p: string | RegExp): boolean => (typeof p === "string" ? s.includes(p) : p.test(s));
    return this.forms().filter(
      (f) =>
        (pick.action === undefined || fm(f.action, pick.action)) &&
        (pick.button === undefined || f.buttons.some((b) => fm(b.label, pick.button as string | RegExp))) &&
        (pick.field === undefined || f.fields.some(([n]) => n === pick.field)),
    );
  }
  form(pick: FormPick): Form {
    const hit = this.all(pick)[pick.nth ?? 0];
    if (!hit) throw new Error(`no form ${JSON.stringify({ ...pick, action: String(pick.action), button: String(pick.button) })} on ${this.url.pathname} (forms: ${this.forms().map((f) => f.action || "(self)").join(", ") || "none"}; text: ${this.text.slice(0, 160)})`);
    return hit;
  }
  hasForm(pick: FormPick): boolean {
    return this.all(pick).length > 0;
  }
  /** Whether the visible text contains the string, case-insensitive. */
  says(s: string | RegExp): boolean {
    return typeof s === "string" ? this.text.toLowerCase().includes(s.toLowerCase()) : s.test(this.text);
  }
  /** Every path and form action the page carries, for "no URL or form field carries X". */
  references(): string[] {
    return [...this.links().map((l) => l.href), ...this.forms().flatMap((f) => [f.action, ...f.fields.map(([n, v]) => `${n}=${v}`)])];
  }
}

export type FieldValue = string | string[] | null;
export interface RequestOpts {
  headers?: Record<string, string>;
  /** Do not follow redirects (default: follow GET redirects up to 8). */
  manual?: boolean;
  /** Stop before following a redirect whose Location starts with this prefix (the OAuth client's redirect URI: the harness has no listener there). */
  stopAt?: string;
}

export class Browser {
  readonly jar: CookieJar;
  /** Every URL requested, in order, for "no URL the browser requested carried the secret". */
  readonly requested: string[] = [];
  constructor(
    readonly base: URL,
    jar: CookieJar = new CookieJar(),
    private readonly extraHeaders: Record<string, string> = {},
  ) {
    this.jar = jar;
  }

  /** A second tab of this browser: the same cookies at this moment. */
  fork(): Browser {
    return new Browser(this.base, this.jar.clone(), this.extraHeaders);
  }

  private async once(method: string, url: URL, init: { body?: string; headers?: Record<string, string> }): Promise<Response> {
    this.requested.push(url.pathname + url.search);
    const cookie = this.jar.header();
    const res = await harnessFetch(url, {
      method,
      redirect: "manual",
      // What a browser says of a person who follows a link of the server's own pages: the approval queue opens for nothing else (REQ-WRT-029 item 7).
      headers: { "sec-fetch-site": "same-origin", ...this.extraHeaders, ...(cookie ? { cookie } : {}), ...init.headers },
      ...(init.body === undefined ? {} : { body: init.body }),
    });
    this.jar.absorb(res);
    return res;
  }

  async request(method: string, path: string | URL, init: { body?: string; headers?: Record<string, string> } = {}, opts: RequestOpts = {}): Promise<Pg> {
    let url = typeof path === "string" ? new URL(path, this.base) : path;
    const chain = [url];
    let res = await this.once(method, url, { ...init, headers: { ...init.headers, ...opts.headers } });
    const trail: Pg["trail"] = [];
    const note = (r: Response): void => {
      const h: [string, string][] = [];
      r.headers.forEach((v, k) => h.push([k, v]));
      for (const c of r.headers.getSetCookie()) h.push(["set-cookie", c]);
      trail.push({ status: r.status, location: r.headers.get("location"), headers: h });
    };
    note(res);
    for (let hops = 0; !opts.manual && hops < 8 && [301, 302, 303, 307, 308].includes(res.status) && res.headers.get("location") && !(opts.stopAt && (res.headers.get("location") as string).startsWith(opts.stopAt)); hops++) {
      url = new URL(res.headers.get("location") as string, url);
      chain.push(url);
      res = await this.once("GET", url, { headers: opts.headers ?? {} });
      note(res);
    }
    return new Pg(res.status, res.headers, await res.text(), url, chain, trail);
  }

  get(path: string | URL, opts: RequestOpts = {}): Promise<Pg> {
    return this.request("GET", path, {}, opts);
  }

  postForm(path: string | URL, fields: [string, string][], opts: RequestOpts = {}): Promise<Pg> {
    return this.request("POST", path, { body: new URLSearchParams(fields).toString(), headers: { "content-type": "application/x-www-form-urlencoded" } }, opts);
  }

  /** POST JSON as the page script does (the passkey ceremonies); the anti-CSRF token goes in the header the contract names. */
  async postJson(path: string, body: unknown, csrf?: string, opts: RequestOpts = {}): Promise<{ status: number; json: unknown; text: string; headers: Headers }> {
    const p = await this.request(
      "POST",
      path,
      { body: JSON.stringify(body), headers: { "content-type": "application/json", accept: "application/json", ...(csrf === undefined ? {} : { [CONTRACT.csrfHeader]: csrf }) } },
      { manual: true, ...opts },
    );
    let json: unknown;
    try {
      json = JSON.parse(p.html);
    } catch {
      json = undefined;
    }
    return { status: p.status, json, text: p.html, headers: p.headers };
  }

  /**
   * Submits a form of `page` as its browser would: every field with the value the page gave it, then `overrides` (a string
   * replaces, an array sends the name once per value, `null` drops it), then `extra` pairs appended (a repeated name on
   * purpose, TC-POIS-050 (b)), then the clicked button's own name and value.
   */
  submit(page: Pg, pick: FormPick, overrides: Record<string, FieldValue> = {}, extra: [string, string][] = [], opts: RequestOpts = {}): Promise<Pg> {
    return this.submitForm(page, page.form(pick), overrides, extra, pick.button, opts);
  }

  submitForm(page: Pg, f: Form, overrides: Record<string, FieldValue> = {}, extra: [string, string][] = [], button?: string | RegExp, opts: RequestOpts = {}): Promise<Pg> {
    const fields: [string, string][] = [];
    const done = new Set<string>();
    for (const [n, v] of f.fields) {
      if (n in overrides) {
        if (done.has(n)) continue;
        done.add(n);
        const o = overrides[n];
        if (o === null || o === undefined) continue;
        for (const x of Array.isArray(o) ? o : [o]) fields.push([n, x]);
      } else fields.push([n, v]);
    }
    for (const [n, o] of Object.entries(overrides)) if (!done.has(n) && !f.fields.some(([k]) => k === n) && o !== null && o !== undefined) for (const x of Array.isArray(o) ? o : [o]) fields.push([n, x]);
    fields.push(...extra);
    if (button !== undefined) {
      const b = f.buttons.find((x) => (typeof button === "string" ? x.label.includes(button) : button.test(x.label)));
      if (b?.name !== undefined) fields.push([b.name, b.value ?? ""]);
    }
    const target = new URL(decodeEntities(f.action) || page.url.pathname, page.url);
    return f.method === "post" ? this.postForm(target, fields, opts) : this.get(`${target.pathname}?${new URLSearchParams(fields).toString()}`, opts);
  }
}
