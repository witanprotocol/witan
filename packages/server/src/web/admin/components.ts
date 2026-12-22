// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The component set of the admin page (Ivy's visual-direction.md section 10). Every function returns `Html` through the `html` tag, so a value an agent, a client
// or a person supplied is text and never markup. A client URL, host or ID is passed as text and is never inside an attribute (REQ-ADM-002 item 4); no
// component writes a `style` attribute or a script (REQ-SEC-078 item 3).
import { html, text, type Html } from "../html.js";
import { whenText } from "../time.js";
import { COMMON, PAGER } from "./copy.js";

/** A time as text in UTC with the zone written, in a `<time>` element. No script rewrites it: every time of the admin page is in one zone (#98). */
export function time(iso: string): Html {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return html`<span class="muted">${COMMON.unknown}</span>`;
  return html`<time datetime="${d.toISOString()}" class="nowrap num">${whenText(d)}</time>`;
}

/** A person handle, or any reference, in monospace in groups of four so it can be read and copied. */
export function reference(ref: string): Html {
  const groups = ref.replace(/\s+/g, "").match(/.{1,4}/g) ?? [];
  return html`<code class="ref">${groups.map((g, i) => html`${i > 0 ? " " : ""}<span class="grp">${g}</span>`)}</code>`;
}

/** The name an account is shown by, or its reference when its record does not open. */
export const nameOf = (a: { name?: string; unreadable?: boolean | undefined; handle: string }): Html =>
  a.unreadable || a.name === undefined ? html`<strong>Unreadable account</strong> ${reference(a.handle)}` : text(a.name);

export type ChipKind = "default" | "attn" | "off";
export const statusChip = (kind: ChipKind, label: string): Html => html`<span class="status${kind === "default" ? "" : ` ${kind}`}">${label}</span>`;

export type BannerKind = "warning" | "info";
export const banner = (kind: BannerKind, lead: string, body: string): Html => html`<div class="banner ${kind}"><strong>${lead}</strong> ${body}</div>`;

export const link = (href: string, label: string | Html): Html => html`<a href="${href}">${label}</a>`;

// ---- Tables ---------------------------------------------------------------------------------------------------------------------------------------

export interface Column<T> {
  header: string;
  cell: (row: T) => Html | string;
  /** The identifying cell of the row: a row header, the card title when stacked. */
  rowHeader?: boolean;
}

/**
 * One real table at every width; below 40rem the stylesheet shows each row as a card, with the column name in `data-label`. The roles are written out because
 * `display: block` on table parts can strip them in some browsers (Ivy 8.1).
 */
export function dataTable<T>(o: { caption: string; columns: readonly Column<T>[]; rows: readonly T[]; empty?: string; className?: string }): Html {
  if (o.rows.length === 0 && o.empty !== undefined) return html`<p class="notice">${o.empty}</p>`;
  const head = o.columns.map((c) => html`<th scope="col" role="columnheader">${c.header}</th>`);
  const body = o.rows.map(
    (row) => html`<tr role="row">${o.columns.map((c) =>
      c.rowHeader ? html`<th scope="row" role="rowheader" class="rowhead" data-label="${c.header}">${c.cell(row)}</th>` : html`<td role="cell" data-label="${c.header}">${c.cell(row)}</td>`,
    )}</tr>`,
  );
  return html`<table class="data${o.className ? ` ${o.className}` : ""}" role="table"><caption>${o.caption}</caption><thead role="rowgroup"><tr role="row">${head}</tr></thead><tbody role="rowgroup">${body}</tbody></table>`;
}

/** Facts of one object as a definition list (Ivy 8.5). */
export const factsList = (pairs: readonly (readonly [string, Html | string])[]): Html => html`<dl class="facts">${pairs.map(([k, v]) => html`<dt>${k}</dt><dd>${v}</dd>`)}</dl>`;

// ---- Paging ---------------------------------------------------------------------------------------------------------------------------------------

/** The pager: the empty place of an omitted "next" says where the list ends, so the end is stated and never silent (Uma 14.5). */
export function pager(o: { prev?: string; next?: string; position?: string; end: string; prevLabel?: string; nextLabel?: string }): Html {
  return html`<nav class="pager" aria-label="Pages">${o.prev ? html`<a class="button secondary" href="${o.prev}">${o.prevLabel ?? PAGER.prev}</a>` : html`<span></span>`}${
    o.position ? html`<span class="num muted">${o.position}</span>` : ""
  }${o.next ? html`<a class="button secondary" href="${o.next}">${o.nextLabel ?? PAGER.next}</a>` : html`<span class="muted">${o.end}</span>`}</nav>`;
}

// ---- Forms ----------------------------------------------------------------------------------------------------------------------------------------

/** The attributes a control takes from its field: the id, the description it points at and the invalid mark. */
export function describedBy(id: string, o: { help?: boolean; error?: boolean }): Html {
  const ids = [o.help ? `${id}-help` : "", o.error ? `${id}-error` : ""].filter(Boolean).join(" ");
  return html`id="${id}"${ids ? html` aria-describedby="${ids}"` : ""}${o.error ? html` aria-invalid="true"` : ""}`;
}

/** Label, then the helper before the control, then the control, then the inline error that begins with "Error:" so it is not colour alone. */
export function field(o: { id: string; label: string; help?: string | Html; error?: string; control: (attrs: Html) => Html }): Html {
  const attrs = describedBy(o.id, { help: o.help !== undefined, error: o.error !== undefined });
  return html`<div class="field"><label for="${o.id}">${o.label}</label>${o.help !== undefined ? html`<p class="help" id="${o.id}-help">${o.help}</p>` : ""}${o.control(attrs)}${
    o.error !== undefined ? html`<p class="field-error" id="${o.id}-error"><span>${COMMON.errorLead}</span> ${o.error}</p>` : ""
  }</div>`;
}

export const textControl = (name: string, value: string | undefined, extra: Html = html``) => (attrs: Html): Html =>
  html`<input type="text" name="${name}"${value !== undefined ? html` value="${value}"` : ""} ${attrs}${extra}>`;

/**
 * A checkbox or radio in its own row; `disabled` is the explained-but-not-offered state: focusable, `aria-disabled`, the reason beside it (Uma section 9).
 * `unavailable` is an option that must not be picked at all: native `disabled`, so the arrow keys skip it and it is never sent, its reason beside it (Uma U-5).
 */
export function choice(o: { id: string; type: "checkbox" | "radio"; name: string; value: string; label: string | Html; help?: string | Html; checked?: boolean; disabled?: boolean; unavailable?: boolean }): Html {
  return html`<div class="choice"><input type="${o.type}" id="${o.id}" name="${o.name}" value="${o.value}"${o.checked ? html` checked` : ""}${o.disabled ? html` aria-disabled="true"` : ""}${o.unavailable ? html` disabled` : ""}${
    o.help !== undefined ? html` aria-describedby="${o.id}-help"` : ""
  }><div><label for="${o.id}">${o.label}</label>${o.help !== undefined ? html`<p class="help" id="${o.id}-help">${o.help}</p>` : ""}</div></div>`;
}

/** A select named by `label`; `describedBy` is the id of text about this control that sits elsewhere on the page. */
export function selectControl(o: { id: string; name: string; label: string; options: readonly (readonly [string, string])[]; selected?: string; describedBy?: string }): Html {
  return html`<select id="${o.id}" name="${o.name}" aria-label="${o.label}"${o.describedBy !== undefined ? html` aria-describedby="${o.describedBy}"` : ""}>${o.options.map(([v, l]) => html`<option value="${v}"${v === o.selected ? html` selected` : ""}>${l}</option>`)}</select>`;
}

export interface FieldProblem {
  id: string;
  text: string;
}

/** The error summary of an invalid submit: it takes focus and links each line to its field. */
export const errorSummary = (problems: readonly FieldProblem[], title: string = COMMON.summaryTitle): Html =>
  problems.length === 0 ? html`` : html`<div class="error-summary focus-target" id="error-summary" role="alert" tabindex="-1" autofocus><h2>${title}</h2><ul>${problems.map((p) => html`<li><a href="#${p.id}">${p.text}</a></li>`)}</ul></div>`;

/** The box of "changed while you were looking": it takes focus so the reason is read before the current state (Uma 7.3, WCAG 2.4.3). */
export const focusBox = (message: string | Html): Html => html`<div class="warning focus-target" id="focus-box" role="status" tabindex="-1" autofocus>${message}</div>`;

export const actions = (...items: (Html | string)[]): Html => html`<div class="actions">${items}</div>`;
export const cancelLink = (href: string, label: string = COMMON.cancelKeep): Html => html`<a class="cancel" href="${href}">${label}</a>`;

export const hidden = (name: string, value: string): Html => html`<input type="hidden" name="${name}" value="${value}">`;

/**
 * A POST form of the admin page: the anti-CSRF value, the single-use form token of the object it shows, and then its own fields. The token is absent when the
 * page offers no such action (the server refuses a crafted post anyway).
 */
export function postForm(o: { action: string; csrf: string; token?: string; inline?: boolean; children: Html | Html[] | string }): Html {
  return html`<form method="post" action="${o.action}"${o.inline ? html` class="inline"` : ""} autocomplete="off">${hidden("csrf", o.csrf)}${o.token !== undefined ? hidden("token", o.token) : ""}${o.children}</form>`;
}

/** The confirmation page pattern of factor removal: named object, consequence, the action, and its own Cancel link (Ivy 10 item 7). */
export function confirmBody(o: {
  consequences: readonly (string | Html)[];
  warning?: string | Html;
  form: { action: string; csrf: string; token?: string; fields?: Html; label: string; danger?: boolean };
  cancelHref: string;
  cancelLabel?: string;
}): Html {
  return html`${o.consequences.map((c) => html`<p>${c}</p>`)}${o.warning !== undefined ? html`<div class="warning"><strong>Warning:</strong> ${o.warning}</div>` : ""}${postForm({
    action: o.form.action,
    csrf: o.form.csrf,
    ...(o.form.token !== undefined ? { token: o.form.token } : {}),
    children: html`${o.form.fields ?? ""}${actions(html`<button type="submit"${o.form.danger ? html` class="danger"` : ""}>${o.form.label}</button>`, cancelLink(o.cancelHref, o.cancelLabel))}`,
  })}`;
}

/** A refusal or a fixed page: the shell's `h1` is the heading; the body says what happened, then one way on. Not a box, not red (Ivy 9). */
export const refusalBody = (message: string, next: { href: string; label: string }): Html => html`<p>${message}</p>${actions(link(next.href, next.label))}`;

/** The setup code, shown once: four groups that wrap between groups and never inside one (Ivy section 9). */
export function setupCode(code: string): Html {
  const groups = code.replace(/[^A-Za-z0-9]/g, "").match(/.{1,4}/g) ?? [];
  return html`<p class="setup-key" id="setup-code">${groups.map((g, i) => html`${i > 0 ? html`<span aria-hidden="true">-</span>` : ""}<span class="grp">${g}</span>`)}</p>`;
}
