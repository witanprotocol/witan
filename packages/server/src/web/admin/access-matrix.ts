// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The access matrix of an agent (plan Task 18; REQ-ADM-042, REQ-AUTHZ-044; Uma 14.1): one table, a row for each place an agent can be given access and a column for each
// action. Each cell is a select named by its visible word and its row ("Read in Sales"); a cell that cannot apply says "Does not apply" in words. The rows are not
// wrapped in a group role. The cell names are `c__<row>.<action>`, one value each, so the form never repeats a field (Kai I6).
import { GRANT_ACTIONS, type AgentDetail, type GrantAction, type GrantCell, type GrantSelector, type GrantSetting, type SharedWidening } from "../../admin/api.js";
import { sameSelector, startingEffect } from "../../admin/prefill.js";
import { html, type Html } from "../html.js";
import { dataTable, selectControl, type Column } from "./components.js";
import { AGENTS, COMMON } from "./copy.js";

export interface MatrixRow {
  key: string;
  label: string;
  selector: GrantSelector;
}

export function rowKey(s: GrantSelector): string {
  return s.kind === "scope" ? `s-${s.scopeId}` : s.kind;
}

export function rowsOf(d: AgentDetail): MatrixRow[] {
  return d.selectors.map(({ selector, scope }) => ({
    key: rowKey(selector),
    selector,
    // The organisation row is "Organisation" as on Settings and Scopes (Uma S3); "Unknown" is only a group scope whose name fails to open.
    label: selector.kind === "private" ? AGENTS.rowPrivate : selector.kind === "groups" ? AGENTS.rowGroups : selector.kind === "org" ? (scope?.name ?? AGENTS.rowOrg) : (scope?.name ?? COMMON.unknown),
  }));
}

/** Private notes take read, write and delete; a shared place takes read, propose, propose corrections, reject and delete. */
export function applies(selector: GrantSelector, action: GrantAction): boolean {
  return selector.kind === "private" ? action === "read" || action === "write_private" || action === "delete" : action !== "write_private";
}

export const cellName = (row: string, action: GrantAction): string => `c__${row}.${action}`;

/** The field of an "Allow again" or "Deny again" choice, named by the grant it gives (its row, action and effect), not by its place in a list that can change. */
export const giveAgainField = (c: GrantCell): string => `ga__${rowKey(c.selector)}.${c.action}.${c.effect}`;

/** The text about one cell: the id of the note above the table that its control points at, and a short mark shown under the control. */
export interface CellNote {
  id: string;
  mark?: string;
}

/**
 * The matrix. `posted` holds the values of a form that came back (kept as typed), else each cell starts at its starting value (REQ-AUTHZ-044 item 6).
 * `notes` names, for a cell, the id of the text about it above the table and a short mark to show under its control (REQ-ADM-042: a cell denied before).
 */
export function matrixTable(d: AgentDetail, posted: Record<string, string> | null, notes: (selector: GrantSelector, action: GrantAction) => CellNote | undefined = () => undefined): Html {
  const rows = rowsOf(d);
  const cols: Column<MatrixRow>[] = [
    { header: "Where", rowHeader: true, cell: (r) => r.label },
    ...GRANT_ACTIONS.map((action): Column<MatrixRow> => ({
      header: AGENTS.actions[action],
      cell: (r) => {
        if (!applies(r.selector, action)) return html`<span class="muted na">${AGENTS.doesNotApply}</span>`;
        const name = cellName(r.key, action);
        const value = posted?.[name] ?? startingEffect({ status: d.agent.status, grants: d.grants, earlierGrants: d.earlierGrants }, r.selector, action);
        const about = notes(r.selector, action);
        return html`${selectControl({
          id: `cell-${r.key}-${action}`,
          name,
          label: AGENTS.cellLabel(AGENTS.actions[action], r.label),
          options: [["unset", AGENTS.notSet], ["allow", AGENTS.allow], ["deny", AGENTS.deny]],
          selected: value,
          ...(about !== undefined ? { describedBy: about.id } : {}),
        })}${about?.mark !== undefined ? html`<p class="help">${about.mark}</p>` : ""}`;
      },
    })),
  ];
  // Its own class: it takes the wide layout only where every column fits, and stacks as cards below that (Ivy N1, design 8.2).
  return dataTable({ caption: AGENTS.matrixCaption, columns: cols, rows, className: "matrix" });
}

/**
 * The cells a posted form sets, or null when it carries a cell the page did not show (a row that is not one of the agent's selectors now, an action that does
 * not apply to the row or is never granted, a name that is no cell) or a value other than the three. The caller ends such a post as stale before any write:
 * a crafted cell is never dropped while the rest is saved (REQ-AUTHZ-044 item 6.7). Both agent forms share it (decision #340).
 */
export function parseCells(d: AgentDetail, fields: Record<string, string>): GrantSetting[] | null {
  const rows = new Map(rowsOf(d).map((r) => [r.key, r.selector]));
  const out: GrantSetting[] = [];
  for (const [id, value] of Object.entries(fields)) {
    const dot = id.lastIndexOf(".");
    const selector = dot < 0 ? undefined : rows.get(id.slice(0, dot));
    const action = id.slice(dot + 1) as GrantAction;
    if (!selector || !(GRANT_ACTIONS as readonly string[]).includes(action) || !applies(selector, action)) return null;
    if (value !== "allow" && value !== "deny" && value !== "unset") return null;
    out.push({ selector, action, effect: value });
  }
  return out;
}

/** "Read in Sales" for a cell, as used by the "Allow again" and "Deny again" choices, the note on cells denied before, and the access summary. */
export function cellText(d: AgentDetail, c: GrantCell): string {
  return AGENTS.cellLabel(AGENTS.actions[c.action], rowLabel(d, c));
}

const rowLabel = (d: AgentDetail, c: GrantCell): string => rowsOf(d).find((r) => sameSelector(r.selector, c.selector))?.label ?? COMMON.unknown;

/** What a save opens on shared scopes, in the words and the order of the table: each new allow, then each deny it removes. */
export function sharedWideningText(d: AgentDetail, w: SharedWidening): string[] {
  const rows = rowsOf(d).map((r) => r.key);
  const place = (c: GrantCell): number => rows.indexOf(rowKey(c.selector)) * GRANT_ACTIONS.length + GRANT_ACTIONS.indexOf(c.action);
  const sorted = (cells: readonly GrantCell[]): GrantCell[] => [...cells].sort((x, y) => place(x) - place(y));
  return [...sorted(w.allowed).map((c) => cellText(d, c)), ...sorted(w.noLongerDenied).map((c) => AGENTS.noLongerDenied(cellText(d, c)))];
}

/** The access of an agent in words: what it may and may not do, or that it uses only private notes. */
export function accessSummary(d: AgentDetail): string[] {
  const allowed = d.grants.filter((g) => g.effect === "allow").map((g) => cellText(d, g));
  const denied = d.grants.filter((g) => g.effect === "deny").map((g) => cellText(d, g));
  // With no grant, only a `new` agent has its private notes: an approved one has exactly what is stored (REQ-AUTHZ-044 item 2).
  const approved = d.agent.status === "approved" || d.returnsTo === "approved";
  if (approved && allowed.length === 0 && denied.length === 0) return [AGENTS.accessNothing];
  // A `new` one keeps the rest of its private notes beside a deny a reset kept (REQ-PRIN-022), so that is said first.
  return [...(approved ? [] : [AGENTS.accessNone]), ...(allowed.length > 0 ? [`${AGENTS.accessAllowed}: ${allowed.join("; ")}.`] : []), ...(denied.length > 0 ? [`${AGENTS.accessDenied}: ${denied.join("; ")}.`] : [])];
}

/** Whether a grant's selector matches a cell's, as the decision point matches them: `groups` is every group scope, never the organisation or private notes. */
const covers = (g: GrantSelector, s: GrantSelector): boolean => sameSelector(g, s) || (g.kind === "groups" && s.kind === "scope");

/**
 * What the earlier denies of the same action did to an earlier allow (REQ-AUTHZ-016): one on the same or a wider place overrode it, so the agent did not have
 * it; one on a narrower place limited it. Undefined for an allow no deny touched, and for a deny. The reset summary and the approval form both use it (#165).
 */
export function deniedPart(cell: GrantCell, earlier: readonly GrantCell[]): "overridden" | "limited" | undefined {
  if (cell.effect === "deny") return undefined;
  const denies = earlier.filter((g) => g.effect === "deny" && g.action === cell.action);
  if (denies.some((g) => covers(g.selector, cell.selector))) return "overridden";
  return denies.some((g) => covers(cell.selector, g.selector)) ? "limited" : undefined;
}

/**
 * What an approved agent can do with its stored grants, as the decision point reads them (a matching deny wins). A shared scope is the organisation or a group
 * scope that exists now. `delete` alone uses nothing: no delete tool is built. Shared notes are in use only when one can be read. `correct`: `read` and
 * `supersede` on one shared scope propose corrections of its notes, without `propose` and without a grant on private notes (REQ-WRT-033).
 */
export function reachOf(d: AgentDetail): { propose: boolean; write: boolean; read: boolean; shared: boolean; correct: boolean } {
  const open = (s: GrantSelector, action: GrantAction): boolean => {
    const about = d.grants.filter((g) => g.action === action && covers(g.selector, s));
    return about.some((g) => g.effect === "allow") && !about.some((g) => g.effect === "deny");
  };
  // The scopes themselves: the `groups` row is no scope, so a grant on it opens nothing while there is none.
  const shared = d.selectors.map((x) => x.selector).filter((s) => s.kind === "org" || s.kind === "scope");
  return {
    propose: shared.some((s) => open(s, "propose")),
    write: open({ kind: "private" }, "write_private"),
    read: open({ kind: "private" }, "read"),
    shared: shared.some((s) => open(s, "read")),
    correct: shared.some((s) => open(s, "read") && open(s, "supersede")),
  };
}
