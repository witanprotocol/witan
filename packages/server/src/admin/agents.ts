// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The agents section of the admin page (plan Task 11; REQ-PRIN-011 to 013, 022, REQ-AUTHZ-011 to 016, 044, REQ-ADM-007, 040 to 043, OI-37 option B).
// An entry is named by its random `ref`, never by its client ID in a path. Grants are stored one action per row, so a cell of the access matrix is one
// row; a row with several actions (written before this slice) is split on its first change, as a removal and an addition (REQ-AUD-071). Every change runs
// through `runAdminAction`, bound to the entry's generation, which also rises with any change of its grants (Kai I5).
import type { PoolClient } from "pg";
import { adminActions, pageActor, type ActionId, type AuditEntry } from "../audit/index.js";
import { act, stale } from "./act.js";
import type { AccountServiceDeps } from "./accounts.js";
import {
  GRANT_ACTIONS,
  type AdminActor,
  type AdminResult,
  type AgentApproveInput,
  type AgentDetail,
  type AgentLevel,
  type AgentLevelReason,
  type AgentMethod,
  type AgentRef,
  type AgentRegistration,
  type AgentSummary,
  type FormKind,
  type FormToken,
  type GrantAction,
  type GrantCell,
  type GrantSelector,
  type GrantSetting,
  type ScopeId,
  type SharedWidening,
} from "./api.js";
import { AdminAbort, type AdminTx } from "./commit.js";
import { issueForm, type Bound } from "./forms.js";
import { grantDiffWidens } from "./freshness.js";
import { DEFAULT_ACTIONS, grantId, isDefaultCell, startingEffect } from "./prefill.js";
import { scopeRefs } from "./refs.js";
import { snapshotOf } from "./scopes.js";

export type AgentServiceDeps = AccountServiceDeps;
type Db = Pick<PoolClient, "query">;

/** The preset of REQ-AUTHZ-044 item 3. */
const PRESET_ACTIONS: readonly GrantAction[] = ["read", "propose", "supersede"];
/** How long the grants removed by a reset are offered again (#277 item 9, Q3). */
const EARLIER_GRANTS_DAYS = 90;
const LOOPBACK = new Set(["localhost", "127.0.0.1", "[::1]"]);

const who = (actor: AdminActor) => pageActor({ handle: actor.handle, kind: "full" });
const weak = (level: AgentLevel): boolean => level === "A3" || level === "A4";
/** A blocked entry that unblocking returns to `new` takes no grant change, so an approval only ever adds grants to it (REQ-AUTHZ-044 item 1). */
const blockedNew = (r: Pick<AgentRow, "status" | "return_status">): boolean => r.status === "blocked" && (r.return_status ?? "new") === "new";

interface AgentRow {
  client_id: string;
  ref: string;
  registration: "pre_registered" | "client_id_metadata" | "dynamic";
  auth_method: "none" | "private_key_jwt";
  redirect_hosts: string[];
  level: AgentLevel;
  status: "new" | "approved" | "blocked";
  generation: string;
  return_status: "new" | "approved" | null;
  earlier_auth_method: "none" | "private_key_jwt" | null;
  earlier_redirect_hosts: string[] | null;
  reset_at: Date | null;
  client_name: string | null;
}
interface GrantRow {
  selector: "private" | "scope" | "groups" | "org";
  scope_id: string | null;
  actions: GrantAction[];
  effect: "allow" | "deny";
}

const COLUMNS = `a.client_id, a.ref, a.registration, a.auth_method, a.redirect_hosts, a.level, a.status, a.generation, a.return_status, a.earlier_auth_method,
  a.earlier_redirect_hosts, a.reset_at, coalesce(a.client_name, c.client_name) as client_name`;

async function agentRow(db: Db, ref: string, lock = false): Promise<AgentRow | null> {
  // `for update of a`: the registered client's row is only read.
  const { rows } = await db.query<AgentRow>(`select ${COLUMNS} from agents a left join oauth_clients c on c.client_id = a.client_id where a.ref = $1 ${lock ? "for update of a" : ""}`, [ref]);
  return rows[0] ?? null;
}

/** The entry under the action's locks at the generation the form was bound to; anything else ends the action as `stale`. */
async function boundAgent(tx: Pick<AdminTx, "client">, ref: string, bound: Bound): Promise<AgentRow> {
  const row = await agentRow(tx.client, ref, true);
  if (!row || bound["agents"] !== Number(row.generation)) return stale();
  return row;
}

const selectorOf = (r: Pick<GrantRow, "selector" | "scope_id">): GrantSelector =>
  r.selector === "scope" ? { kind: "scope", scopeId: r.scope_id as ScopeId } : { kind: r.selector };
const scopeIdOf = (s: GrantSelector): string | null => (s.kind === "scope" ? s.scopeId : null);
const cellsOf = (rows: readonly GrantRow[]): GrantCell[] => rows.flatMap((r) => r.actions.map((action) => ({ selector: selectorOf(r), action, effect: r.effect })));
const cellKey = (c: Pick<GrantCell, "selector" | "action">): string => `${c.selector.kind}:${scopeIdOf(c.selector) ?? ""}|${c.action}`;
/** The stored cells by key; where rows of both effects hold one cell, the deny is the one kept, as the PDP and the page read it (REQ-AUTHZ-044 item 6.2). */
const storedByCell = (cells: readonly GrantCell[]): Map<string, GrantCell> => {
  const out = new Map<string, GrantCell>();
  for (const c of cells) if (out.get(cellKey(c))?.effect !== "deny") out.set(cellKey(c), c);
  return out;
};
const sameStrings = (a: readonly string[], b: readonly string[]): boolean => a.length === b.length && a.every((x, i) => x === b[i]);
const stringsOf = (v: unknown): string[] | null => (Array.isArray(v) && v.every((x) => typeof x === "string") ? (v as string[]) : null);

async function grantRows(db: Db, clientId: string): Promise<GrantRow[]> {
  return (await db.query<GrantRow>("select selector, scope_id, actions, effect from agent_grants where client_id = $1 order by selector, scope_id, effect", [clientId])).rows;
}

/** The grants a reset removed, less the new-agent defaults (REQ-AUTHZ-044 item 4), for at most 90 days. */
async function earlierGrants(db: Db, clientId: string): Promise<GrantCell[]> {
  const { rows } = await db.query<GrantRow>(
    `select selector, scope_id, actions, effect from agent_grants_before_reset
      where client_id = $1 and removed_at > now() - make_interval(days => $2) order by selector, scope_id, effect`,
    [clientId, EARLIER_GRANTS_DAYS],
  );
  // One cell and effect is offered once, however many rows hold it (a repeated action, or an older row with several actions over a newer one).
  const once = new Map<string, GrantCell>();
  for (const c of cellsOf(rows)) if (!(c.selector.kind === "private" && c.effect === "allow" && DEFAULT_ACTIONS.includes(c.action))) once.set(grantId(c), c);
  return [...once.values()];
}

/** The stored cells with a save's settings applied: what the matrix holds after the save. */
function applied(stored: readonly GrantCell[], settings: readonly GrantSetting[]): GrantCell[] {
  const out = new Map(stored.map((c) => [cellKey(c), c]));
  for (const s of settings) {
    if (s.effect === "unset") out.delete(cellKey(s));
    else out.set(cellKey(s), { selector: s.selector, action: s.action, effect: s.effect });
  }
  return [...out.values()];
}

/**
 * The cells of a submission that are an input (REQ-AUTHZ-044 item 6.6). One by one: the values submitted, except not set for a cell whose starting value is not set.
 * The other options: only a cell whose value differs from its starting value, which is computed from the state the form token is bound to (`start`), never from
 * what the form showed.
 */
function submittedInputs(input: AgentApproveInput, start: (c: GrantSetting) => GrantSetting["effect"]): GrantSetting[] {
  return input.cells.filter((c) => (input.access === "choose" ? !(c.effect === "unset" && start(c) === "unset") : c.effect !== start(c)));
}

/**
 * What an approval's inputs give each cell (REQ-AUTHZ-044 item 2): the form's allow or deny, and its not set for a cell of the defaults only, the preset's
 * allow for a cell that holds no stored grant (the preset never replaces one, decision #317), and each grant given again. Returns `null` when two inputs give one
 * cell different values, or when a grant given again meets a stored grant with the other effect; the same value twice is one value.
 */
function inputValues(input: AgentApproveInput, cells: readonly GrantSetting[], stored: ReadonlyMap<string, GrantCell>): Map<string, GrantSetting> | null {
  const values = new Map<string, GrantSetting>();
  const give = (s: GrantSetting): boolean => {
    const key = cellKey(s);
    const seen = values.get(key);
    if (seen !== undefined) return seen.effect === s.effect;
    values.set(key, s);
    return true;
  };
  for (const s of cells) if ((s.effect !== "unset" || isDefaultCell(s)) && !give(s)) return null;
  if (input.access === "preset") {
    for (const kind of ["groups", "org"] as const) {
      for (const action of PRESET_ACTIONS) {
        const cell: GrantSetting = { selector: { kind }, action, effect: "allow" };
        if (!stored.has(cellKey(cell)) && !give(cell)) return null;
      }
    }
  }
  for (const g of input.giveAgain) {
    const held = stored.get(cellKey(g));
    if ((held !== undefined && held.effect !== g.effect) || !give(g)) return null;
  }
  return values;
}

/** A redirect host as shown: an https host with its port where not the default; another scheme stays visible. */
const shown = (stored: string): string => stored.replace(/^https:\/\//, "");
const isLoopbackHost = (stored: string): boolean => {
  try {
    const u = new URL(stored);
    return u.protocol === "http:" && LOOPBACK.has(u.hostname);
  } catch {
    return false;
  }
};

/** What gives A3 or A4 (REQ-ADM-040, REQ-PRIN-012). */
function levelReason(r: Pick<AgentRow, "registration" | "level" | "redirect_hosts">): AgentLevelReason | undefined {
  if (!weak(r.level)) return undefined;
  if (r.registration === "dynamic") return "dynamic_registration";
  const loop = r.redirect_hosts.filter(isLoopbackHost).length;
  if (loop > 0 && loop === r.redirect_hosts.length) return "loopback_only";
  return loop > 0 ? "loopback_and_other" : "redirect_other_origin";
}

const REGISTRATION: Record<AgentRow["registration"], AgentRegistration> = { pre_registered: "preregistered", client_id_metadata: "cimd", dynamic: "dcr" };

function clientHost(clientId: string): string {
  try {
    return clientId.startsWith("https://") ? new URL(clientId).host : clientId;
  } catch {
    return clientId;
  }
}

function summary(r: AgentRow): AgentSummary {
  const reason = levelReason(r);
  return {
    ref: r.ref as AgentRef,
    address: r.client_id,
    registration: REGISTRATION[r.registration],
    clientHost: clientHost(r.client_id),
    redirectHosts: r.redirect_hosts.map(shown),
    // The name the client gives: a metadata document's as its last sign-in gave it (stored on the entry), or a pre-registered client's.
    ...(r.client_name !== null ? { displayName: r.client_name } : {}),
    status: r.status,
    reset: r.reset_at !== null,
    level: r.level,
    ...(reason ? { levelReason: reason } : {}),
  };
}

export async function listAgents(d: AgentServiceDeps, _actor: AdminActor): Promise<AgentSummary[]> {
  // The snapshot of a reset is kept for 90 days (#277 item 9, Q3).
  await d.pool.query("delete from agent_grants_before_reset where removed_at <= now() - make_interval(days => $1)", [EARLIER_GRANTS_DAYS]);
  const { rows } = await d.pool.query<AgentRow>(`select ${COLUMNS} from agents a left join oauth_clients c on c.client_id = a.client_id`);
  const order = { new: 0, approved: 1, blocked: 2 } as const;
  return rows.map(summary).sort((a, b) => order[a.status] - order[b.status] || a.clientHost.localeCompare(b.clientHost) || a.ref.localeCompare(b.ref));
}

export async function agentDetail(d: AgentServiceDeps, actor: AdminActor, ref: AgentRef): Promise<AgentDetail | null> {
  // The entry, its generation, the scopes, the earlier and the stored grants come from one snapshot, so the forms below are bound to exactly what the
  // page shows: a change between two reads would show another admin's cells under a generation from before them, and a kept approval draft over them
  // as the admin's own entries (REQ-ADM-005 item 6, Rex round 3). The forms are issued after it, on the pool.
  const snap = await snapshotOf(d, async (c) => {
    const r = await agentRow(c, ref);
    if (!r) return null;
    const groupScopes = (await c.query<{ id: string }>("select id from scopes where kind = 'group' order by id")).rows.map((s) => s.id);
    const named = await scopeRefs(d.keys, c, { pool: d.pool, clock: d.clock }, groupScopes);
    return { r, groupScopes, named, earlier: await earlierGrants(c, r.client_id), stored: await grantRows(c, r.client_id) };
  });
  if (!snap) return null;
  const { r, groupScopes, named, earlier, stored } = snap;
  const method: AgentMethod = r.auth_method;
  const bound = { agents: Number(r.generation) };
  const form = (kind: FormKind) => issueForm(d.pool, actor.pageSessionId, kind, ref, bound);
  const forms: AgentDetail["forms"] = {};
  // A blocked entry that returns to `new` takes no grant change (item 1), so it is offered neither form (REQ-ADM-043).
  // The approval is also bound to what its starting values and its choices come from: the earlier grants it offers and the scopes it shows (item 6.6).
  if (r.status === "new") {
    forms["agent.approve"] = await issueForm(d.pool, actor.pageSessionId, "agent.approve", ref, {
      ...bound,
      earlier: earlier.map(grantId).sort(),
      scopes: [...groupScopes.filter((id) => named.has(id as ScopeId))].sort(),
    });
  } else if (!blockedNew(r)) forms["agent.grants"] = await form("agent.grants");
  if (r.status !== "new" && !blockedNew(r) && earlier.length > 0) forms["agent.give_again"] = await form("agent.give_again");
  if (r.status === "blocked") forms["agent.unblock"] = await form("agent.unblock");
  // A block is not bound to the generation: a change of a grant never keeps an admin from blocking.
  else forms["agent.block"] = await issueForm(d.pool, actor.pageSessionId, "agent.block", ref, {});
  return {
    agent: summary(r),
    generation: bound.agents,
    method,
    registration: REGISTRATION[r.registration],
    ...(r.registration === "client_id_metadata" ? { metadataUrl: r.client_id } : {}),
    ...(r.reset_at !== null && r.earlier_auth_method !== null
      ? {
          before: { method: r.earlier_auth_method, redirectHosts: (r.earlier_redirect_hosts ?? []).map(shown) },
          now: { method, redirectHosts: r.redirect_hosts.map(shown) },
        }
      : {}),
    earlierGrants: earlier,
    grants: cellsOf(stored),
    selectors: [
      { selector: { kind: "private" } },
      { selector: { kind: "groups" } },
      { selector: { kind: "org" } },
      ...groupScopes.flatMap((id) => {
        const scope = named.get(id as ScopeId);
        return scope ? [{ selector: { kind: "scope", scopeId: id as ScopeId } as GrantSelector, scope }] : [];
      }),
    ],
    ...(r.status === "blocked" ? { returnsTo: r.return_status ?? "new" } : {}),
    presetAllowed: !weak(r.level),
    forms,
  };
}

interface Change {
  tx: AdminTx;
  actor: AdminActor;
  clientId: string;
  actionId: ActionId;
  entries: AuditEntry[];
}

function grantEntry(c: Change, row: Pick<GrantRow, "selector" | "scope_id" | "effect">, change: "added" | "removed", actions: readonly GrantAction[]): AuditEntry {
  const [first, ...rest] = actions;
  if (first === undefined) throw new Error("a grant without actions");
  const common = { actionId: c.actionId, actor: who(c.actor), clientId: c.clientId, effect: row.effect, change, actions: [first, ...rest] as [GrantAction, ...GrantAction[]] };
  return row.selector === "scope" ? adminActions.agentGrant({ ...common, selector: "scope", scope: row.scope_id as ScopeId }) : adminActions.agentGrant({ ...common, selector: row.selector });
}

/** Sets one cell of the matrix (allow, deny or not set) and records each grant removed and added (REQ-AUD-071). Returns whether anything changed. */
async function setCell(c: Change, selector: GrantSelector, action: GrantAction, effect: GrantSetting["effect"]): Promise<boolean> {
  const scopeId = scopeIdOf(selector);
  // No row lock here (the app role has no `update` on grants): the entry's row, locked `for update` first, serialises every change of its grants.
  const { rows } = await c.tx.client.query<GrantRow & { id: string }>(
    "select id, selector, scope_id, actions, effect from agent_grants where client_id = $1 and selector = $2 and scope_id is not distinct from $3 and $4 = any(actions)",
    [c.clientId, selector.kind, scopeId, action],
  );
  if (effect === "unset" ? rows.length === 0 : rows.length > 0 && rows.every((r) => r.effect === effect)) return false;
  for (const r of rows) {
    await c.tx.client.query("delete from agent_grants where id = $1", [r.id]);
    c.entries.push(grantEntry(c, r, "removed", r.actions));
    const rest = r.actions.filter((a) => a !== action);
    if (rest.length > 0) {
      await c.tx.client.query("insert into agent_grants (client_id, selector, scope_id, actions, effect) values ($1, $2, $3, $4, $5)", [c.clientId, r.selector, r.scope_id, rest, r.effect]);
      c.entries.push(grantEntry(c, r, "added", rest));
    }
  }
  if (effect !== "unset") {
    await c.tx.client.query("insert into agent_grants (client_id, selector, scope_id, actions, effect) values ($1, $2, $3, $4, $5)", [c.clientId, selector.kind, scopeId, [action], effect]);
    c.entries.push(grantEntry(c, { selector: selector.kind, scope_id: scopeId, effect }, "added", [action]));
  }
  return true;
}

/** A cell the server can store: a grantable action (REQ-AUTHZ-013), and a scope selector only for a group scope. */
async function checkCells(tx: Pick<AdminTx, "client">, cells: readonly Pick<GrantCell, "selector" | "action">[]): Promise<void> {
  for (const c of cells) {
    if (!GRANT_ACTIONS.includes(c.action) || !["private", "groups", "org", "scope"].includes(c.selector.kind)) stale();
    if (c.selector.kind === "scope") {
      const { rows } = await tx.client.query("select 1 from scopes where id = $1 and kind = 'group'", [c.selector.scopeId]);
      if (rows.length === 0) stale();
    }
  }
}

const inSnapshot = (earlier: readonly GrantCell[], cell: GrantCell): boolean => earlier.some((e) => cellKey(e) === cellKey(cell) && e.effect === cell.effect);

/** Takes one given-again cell out of the snapshot (REQ-ADM-041: a row goes when it is given again). */
async function dropFromSnapshot(tx: AdminTx, clientId: string, cell: GrantCell): Promise<void> {
  const { rows } = await tx.client.query<GrantRow & { removed_at: Date }>(
    `delete from agent_grants_before_reset where client_id = $1 and selector = $2 and scope_id is not distinct from $3 and $4 = any(actions) and effect = $5
     returning selector, scope_id, actions, effect, removed_at`,
    [clientId, cell.selector.kind, scopeIdOf(cell.selector), cell.action, cell.effect],
  );
  for (const r of rows) {
    const rest = r.actions.filter((a) => a !== cell.action);
    if (rest.length === 0) continue;
    await tx.client.query("insert into agent_grants_before_reset (client_id, selector, scope_id, actions, effect, removed_at) values ($1, $2, $3, $4, $5, $6)", [
      clientId,
      r.selector,
      r.scope_id,
      rest,
      r.effect,
      r.removed_at,
    ]);
  }
}

/**
 * The cells a step-up keeps of an approval: those that differ from their starting value, since the page shows every other cell at its starting value. When the
 * entry is no longer in the state the form token is bound to, the page after the step-up shows none of them (REQ-ADM-005 item 6).
 */
async function changedCells(db: Db, ref: AgentRef, cells: readonly GrantSetting[]): Promise<GrantSetting[]> {
  const r = await agentRow(db, ref);
  if (!r) return [];
  const state = { status: r.status, grants: cellsOf(await grantRows(db, r.client_id)), earlierGrants: await earlierGrants(db, r.client_id) };
  return cells.filter((c) => c.effect !== startingEffect(state, c.selector, c.action));
}

/** Whether going from `stored` to `wanted` widens a cell on `groups` or `org` (the A3 and A4 warning, REQ-ADM-042). */
const widensBroad = (stored: readonly GrantCell[], wanted: readonly GrantCell[]): boolean => {
  const broad = (c: GrantCell) => c.selector.kind === "groups" || c.selector.kind === "org";
  return grantDiffWidens(stored.filter(broad), wanted.filter(broad));
};

/** What going from `stored` to `wanted` opens on shared scopes, single ones included: the list of the A3 and A4 warning, which leaves nothing out. */
function sharedWidening(stored: readonly GrantCell[], wanted: readonly GrantCell[]): SharedWidening {
  const [before, after] = [storedByCell(stored), storedByCell(wanted)];
  /** The shared cells `these` holds with `effect` and `those` does not. */
  const only = (effect: GrantCell["effect"], these: Map<string, GrantCell>, those: Map<string, GrantCell>): GrantCell[] =>
    [...these].filter(([key, c]) => c.selector.kind !== "private" && c.effect === effect && those.get(key)?.effect !== effect).map(([, c]) => c);
  return { allowed: only("allow", after, before), noLongerDenied: only("deny", before, after) };
}

/**
 * Approves a `new` entry and sets its access in one fresh action (REQ-AUTHZ-044 item 2): `agent.status` `approve`, then the net grants only: the defaults as
 * explicit allow grants on `private` where the cell holds no stored grant (not under the one-by-one option, item 6.6), the form's choices (under the other options
 * only the cells that differ from their starting value), the preset (refused for A3 and A4, item 3; only where a cell holds no stored grant) and the earlier grants
 * ticked to give again (refused over a stored grant with the other effect). An allow on `groups` or `org` that this would add to an A3 or A4 entry first answers
 * `confirm`, with nothing written, and the confirmed POST computes it all again (REQ-ADM-042). Inputs that give one cell two values are refused, and so is an
 * option the page does not offer; every stale check comes first. Clears the reset's earlier values and its snapshot.
 */
export async function approveAgent(d: AgentServiceDeps, actor: AdminActor, token: FormToken, ref: AgentRef, input: AgentApproveInput): Promise<AdminResult> {
  // The step-up keeps the option, the cells that differ from their starting value and the grants to give again (Quinn Q1).
  const draft = { ...(input.access !== null ? { access: input.access } : {}), cells: d.drafts ? await changedCells(d.pool, ref, input.cells) : input.cells, giveAgain: input.giveAgain };
  /** Whether the submission carries a cell on a group scope the form did not show: the token is bound to the scopes shown (item 6.7). */
  const unshown = (bound: Bound): boolean => {
    const offeredScopes = stringsOf(bound["scopes"]);
    return !offeredScopes || input.cells.some((c) => c.selector.kind === "scope" && !offeredScopes.includes(c.selector.scopeId));
  };
  /** Every stale check of item 6.7, in the action's transaction: the entry, the cells, the earlier grants and the scopes the form is bound to. */
  const current = async (client: PoolClient, bound: Bound): Promise<{ r: AgentRow; earlier: GrantCell[] }> => {
    const r = await boundAgent({ client }, ref, bound);
    if (r.status !== "new") return stale();
    await checkCells({ client }, [...input.cells, ...input.giveAgain]);
    const earlier = await earlierGrants(client, r.client_id);
    // The form is also bound to the earlier grants it offered and the scopes it showed: a change of either (an earlier grant expired, a scope was made since)
    // ends the action as stale before any write, so a ticked grant is never dropped and no cell outside the form is stored (item 6.6). A form without them is stale.
    const offeredEarlier = stringsOf(bound["earlier"]);
    if (!offeredEarlier || !sameStrings(offeredEarlier, earlier.map(grantId).sort()) || unshown(bound)) return stale();
    if (!input.giveAgain.every((g) => inSnapshot(earlier, g))) return stale();
    return { r, earlier };
  };
  // Against the token's own binding, before the freshness check: a cell on a scope made after the form was shown, or a token without the binding, ends the
  // action as stale, so a step-up never keeps such a cell for the page after it to show as the admin's own (item 6.7, Rex round 5 issue 1).
  // An option the page does not offer is refused here too, after every stale check, so no step-up keeps a draft that has lost the option (#123).
  const check = async (db: PoolClient, bound: Bound): Promise<void> => {
    if (!stringsOf(bound["earlier"]) || unshown(bound)) return stale();
    if (input.access !== null) return;
    await current(db, bound);
    throw new AdminAbort({ kind: "refused", reason: "unknown_option" });
  };
  return act(d, actor, token, "agent.approve", ref, { org: "share", check, draft }, async (tx, bound) => {
    const { r, earlier } = await current(tx.client, bound);
    // Every stale check of item 6.7 comes before a refusal of the option or of the inputs (items 2, 3 and 6.6): those pages show the form or the agent again,
    // which a stale answer shows from the current state instead (Kai N-4, Rex round 5 issue 2).
    const access = input.access;
    if (access === "preset" && weak(r.level)) throw new AdminAbort({ kind: "refused", reason: "preset_not_allowed" });
    // The grants the entry holds once the action completes, computed once: what is stored, a default only where its cell holds no stored grant, then the inputs.
    const stored = storedByCell(cellsOf(await grantRows(tx.client, r.client_id)));
    // The starting value of each cell, from the state the token is bound to: the stored grants and the earlier grants of the entry (item 6.2).
    const state = { status: r.status, grants: [...stored.values()], earlierGrants: earlier };
    const submitted = submittedInputs(input, (c) => startingEffect(state, c.selector, c.action));
    const values = inputValues(input, submitted, stored);
    if (values === null) throw new AdminAbort({ kind: "refused", reason: "conflicting_choices" });
    const final = new Map(stored);
    // One by one, no default is added: each cell holds what was submitted for it (item 6.6).
    for (const action of access === "choose" ? [] : DEFAULT_ACTIONS) {
      const cell: GrantCell = { selector: { kind: "private" }, action, effect: "allow" };
      if (!stored.has(cellKey(cell))) final.set(cellKey(cell), cell);
    }
    for (const [key, v] of values) {
      if (v.effect === "unset") final.delete(key);
      else final.set(key, { selector: v.selector, action: v.action, effect: v.effect });
    }
    // The warning again before an approval that gives an A3 or A4 entry an allow on `groups` or `org`; nothing is written until the admin goes on (REQ-ADM-042).
    const [had, gets] = [[...stored.values()], [...final.values()]];
    if (weak(r.level) && widensBroad(had, gets) && bound["confirmed"] !== "a3_a4_widening") return { kind: "confirm", warning: "a3_a4_widening", shared: sharedWidening(had, gets) };
    const c: Change = { tx, actor, clientId: r.client_id, actionId: tx.newActionId(), entries: [] };
    c.entries.push(adminActions.agentStatus({ actionId: c.actionId, actor: who(actor), clientId: r.client_id, change: "approve", status: "approved" }));
    // Only the difference is written and recorded, so a default that a choice replaces, or that a stored grant keeps, leaves no record.
    for (const [key, g] of final) if (stored.get(key)?.effect !== g.effect) await setCell(c, g.selector, g.action, g.effect);
    for (const [key, g] of stored) if (!final.has(key)) await setCell(c, g.selector, g.action, "unset");
    await tx.client.query(
      "update agents set status = 'approved', return_status = null, reset_at = null, earlier_auth_method = null, earlier_redirect_hosts = null where client_id = $1",
      [r.client_id],
    );
    await tx.client.query("delete from agent_grants_before_reset where client_id = $1", [r.client_id]);
    await tx.append(c.entries);
    return { kind: "done", line: "agent_approved" };
  });
}

/**
 * Saves grant settings of an approved or blocked entry. Freshness comes from the server's own diff (`grantDiffWidens`, REQ-SEC-048); a widening of a
 * blocked entry is refused (REQ-AUTHZ-044 item 1); a widening on `groups` or `org` of an A3 or A4 entry first answers `confirm`, and the confirmed POST
 * computes the diff and the level again at commit (Kai M9).
 */
export async function saveAgentGrants(d: AgentServiceDeps, actor: AdminActor, token: FormToken, ref: AgentRef, input: { cells: GrantSetting[] }): Promise<AdminResult> {
  const widens = async (db: PoolClient): Promise<boolean> => {
    const r = await agentRow(db, ref);
    if (!r) return true;
    // A refusal needs no fresh window: a blocked `new` entry takes no grant change at all.
    if (blockedNew(r)) return false;
    const stored = cellsOf(await grantRows(db, r.client_id));
    return grantDiffWidens(stored, applied(stored, input.cells));
  };
  return act(d, actor, token, "agent.grants", ref, { org: "share", widens, draft: { cells: input.cells } }, async (tx, bound) => {
    const r = await boundAgent(tx, ref, bound);
    // Outside approval a `new` entry's grants do not change (REQ-AUTHZ-044 item 1).
    if (r.status === "new") return stale();
    if (blockedNew(r)) throw new AdminAbort({ kind: "refused", reason: "blocked_new" });
    await checkCells(tx, input.cells);
    const stored = cellsOf(await grantRows(tx.client, r.client_id));
    const wanted = applied(stored, input.cells);
    if (r.status === "blocked" && grantDiffWidens(stored, wanted)) throw new AdminAbort({ kind: "refused", reason: "blocked_widening" });
    if (weak(r.level) && widensBroad(stored, wanted) && bound["confirmed"] !== "a3_a4_widening") return { kind: "confirm", warning: "a3_a4_widening", shared: sharedWidening(stored, wanted) };
    const c: Change = { tx, actor, clientId: r.client_id, actionId: tx.newActionId(), entries: [] };
    for (const s of input.cells) await setCell(c, s.selector, s.action, s.effect);
    // Saving the access as it is changes nothing and records nothing; it is said so, not called a change by someone else (Uma S1).
    if (c.entries.length === 0) return { kind: "done", line: "access_unchanged" };
    await tx.append(c.entries);
    return { kind: "done", line: "access_saved" };
  });
}

/** Gives one earlier grant again (REQ-ADM-041): an ordinary fresh `agent.grant`, never applied automatically. */
export async function giveAgentGrantAgain(d: AgentServiceDeps, actor: AdminActor, token: FormToken, ref: AgentRef, cell: GrantCell): Promise<AdminResult> {
  return act(d, actor, token, "agent.give_again", ref, { org: "share" }, async (tx, bound) => {
    const r = await boundAgent(tx, ref, bound);
    if (r.status === "new" || !inSnapshot(await earlierGrants(tx.client, r.client_id), cell)) return stale();
    if (blockedNew(r)) throw new AdminAbort({ kind: "refused", reason: "blocked_new" });
    await checkCells(tx, [cell]);
    if (r.status === "blocked" && cell.effect === "allow") throw new AdminAbort({ kind: "refused", reason: "blocked_widening" });
    const c: Change = { tx, actor, clientId: r.client_id, actionId: tx.newActionId(), entries: [] };
    if (!(await setCell(c, cell.selector, cell.action, cell.effect))) return stale();
    await dropFromSnapshot(tx, r.client_id, cell);
    await tx.append(c.entries);
    return { kind: "done", line: "access_saved" };
  });
}

/** Blocks an entry (REQ-AUTHZ-014, 044 item 5): keeps the status it had, and ends every session and unused code through the agent at once (REQ-SEC-016). */
export async function blockAgent(d: AgentServiceDeps, actor: AdminActor, token: FormToken, ref: AgentRef): Promise<AdminResult> {
  return act(d, actor, token, "agent.block", ref, { org: "share" }, async (tx) => {
    const r = await agentRow(tx.client, ref, true);
    if (!r || r.status === "blocked") return stale();
    const now = d.clock.now();
    await tx.client.query("update agents set return_status = status, status = 'blocked' where client_id = $1", [r.client_id]);
    await tx.client.query("update oauth_sessions set revoked_at = $2 where client_id = $1 and revoked_at is null", [r.client_id, now]);
    await tx.client.query("update oauth_codes set used_at = coalesce(used_at, $2) where client_id = $1", [r.client_id, now]);
    await tx.append(adminActions.agentStatus({ actor: who(actor), clientId: r.client_id, change: "block", status: "blocked" }));
    return { kind: "done", line: "agent_blocked" };
  });
}

/** Unblocks an entry (a fresh action): it returns to the status it had at the block, with only the grants still stored (REQ-AUTHZ-044 item 5). */
export async function unblockAgent(d: AgentServiceDeps, actor: AdminActor, token: FormToken, ref: AgentRef): Promise<AdminResult> {
  return act(d, actor, token, "agent.unblock", ref, { org: "share" }, async (tx, bound) => {
    const r = await boundAgent(tx, ref, bound);
    if (r.status !== "blocked") return stale();
    // The check constraint of migration 0075 keeps a blocked entry's return status; `new` is only the safe reading of a row without one.
    const to = r.return_status ?? "new";
    await tx.client.query("update agents set status = $2, return_status = null where client_id = $1", [r.client_id, to]);
    await tx.append(adminActions.agentStatus({ actor: who(actor), clientId: r.client_id, change: "unblock", status: to }));
    return { kind: "done", line: "agent_unblocked" };
  });
}
