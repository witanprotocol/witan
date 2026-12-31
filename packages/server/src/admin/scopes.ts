// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The scopes section of the admin page (plan Task 10; REQ-ADM-030, 031, REQ-PRIN-007, 032, REQ-ITEM-014, 015, REQ-WRT-050, REQ-AUTHZ-031 exception 1).
// A scope is shown by its name opened at render, with its mapped groups, its stewards (an inactive one with the reason) and, where it has no effective
// steward, the count of its pending versions; never a version, title, label or item ID. An admin creates a group scope (with an existing group or a new
// one under the same `action_id`), renames it, describes it, maps and unmaps groups, and adds and removes stewards. No scope is deleted. The org scope's
// name is changed under the settings (Task 12) and its stewards are the admins (REQ-PRIN-032 item 4). The writes are allowed to the app role only inside
// an admin action (migration 0069, #277 item 7).
import type { PoolClient } from "pg";
import { adminActions, pageActor, type AuditEntry } from "../audit/index.js";
import { rollbackAndRelease } from "../db/release.js";
import { hasPassword } from "../accounts/record.js";
import { listAccounts, type AccountListing } from "../directory/list.js";
import { memberOfScope, stewardFacts } from "../directory/stewards.js";
import type { PersonHandle } from "../directory/types.js";
import { BIDI } from "../accounts/name.js";
import { openScopeDescription, sealScopeDescription, sealScopeName } from "../items/sealing.js";
import { createGroupScope } from "../items/store.js";
import { act, stale } from "./act.js";
import type { AccountServiceDeps } from "./accounts.js";
import type { AccountRef, AdminActor, AdminResult, FormToken, GroupId, GroupRef, ScopeCreateInput, ScopeDetail, ScopeId, ScopeList, ScopeSummary, StewardView } from "./api.js";
import { AdminAbort, type AdminTx } from "./commit.js";
import { issueForm, type Bound } from "./forms.js";
import { insertGroup } from "./groups.js";
import { checkGroupName, checkScopeName, scopeNameTaken } from "./names.js";
import { groupRefs, groupSnapshot, scopeRefs } from "./refs.js";

export type ScopeServiceDeps = AccountServiceDeps;

export const NEW_SCOPE_REF = "new";
const who = (actor: AdminActor) => pageActor({ handle: actor.handle, kind: "full" });
export const pairRef = (scope: ScopeId, other: string): string => `${scope}/${other}`;
const IGNORED = /^[\p{Default_Ignorable_Code_Point}]$/u;
const CONTROL_BUT_LINES = /^[\p{Cc}]$/u;

/** A description as it is sealed: the same removals as a name, line breaks kept; empty is no description. */
export function cleanDescription(raw: string): string | null {
  const kept = [...raw].filter((c) => c === "\n" || (!CONTROL_BUT_LINES.test(c) && !IGNORED.test(c) && !BIDI.has(c.codePointAt(0) as number))).join("");
  const out = kept.trim().normalize("NFC");
  return out === "" ? null : out;
}

const accountRef = (l: AccountListing | undefined, handle: string): AccountRef =>
  !l || l.unreadable ? { handle: handle as PersonHandle, unreadable: true } : { handle: handle as PersonHandle, name: l.name };

export async function scopeSummaries(d: ScopeServiceDeps, ids: readonly string[]): Promise<ScopeSummary[]> {
  const refs = await scopeRefs(d.keys, d.pool, { pool: d.pool, clock: d.clock }, ids);
  const groups = await groupRefs(d.keys, d.pool, { pool: d.pool, clock: d.clock });
  const { rows: maps } = await d.pool.query<{ scope_id: string; group_id: string }>("select scope_id, group_id from scope_groups where scope_id = any($1::text[])", [[...ids]]);
  const listing = new Map((await listAccounts({ pool: d.pool, accounts: d.accounts })).map((l) => [l.handle as string, l]));
  const facts = await stewardFacts(d.pool, ids);
  const pendingNeeded: string[] = [];
  const out: ScopeSummary[] = [];
  for (const ref of [...refs.values()]) {
    const mapped: GroupRef[] = maps.filter((m) => m.scope_id === ref.id).flatMap((m) => groups.get(m.group_id as GroupId) ?? []);
    let stewards: StewardView[];
    if (ref.kind === "org") {
      stewards = [...listing.values()].filter((l) => l.admin && l.status === "active").map((l) => ({ account: accountRef(l, l.handle), ...(l.unreadable ? { inactive: "unreadable" as const } : {}) }));
    } else {
      stewards = facts
        .filter((f) => f.scopeId === ref.id)
        .map((f): StewardView => {
          const l = listing.get(f.handle);
          const inactive = !f.active ? "disabled" : !l || l.unreadable ? "unreadable" : !f.member ? "not_member" : undefined;
          return { account: accountRef(l, f.handle), ...(inactive ? { inactive } : {}) };
        });
    }
    if (!stewards.some((s) => s.inactive === undefined)) pendingNeeded.push(ref.id);
    // Built-in groups always resolve (REQ-SEC-012 concerns an external directory); a group whose name fails to open is not broken (REQ-PRIN-007).
    out.push({ scope: ref, groups: mapped, stewards, broken: false });
  }
  if (pendingNeeded.length > 0) {
    const { rows } = await d.pool.query<{ scope_id: string; pending: number }>("select scope_id, pending from witan_pending_counts($1::text[])", [pendingNeeded]);
    const counts = new Map(rows.map((r) => [r.scope_id, r.pending]));
    for (const s of out) if (pendingNeeded.includes(s.scope.id)) s.pendingWithoutSteward = counts.get(s.scope.id) ?? 0;
  }
  return out;
}

const byName = (a: ScopeSummary, b: ScopeSummary): number =>
  a.scope.kind !== b.scope.kind ? (a.scope.kind === "org" ? -1 : 1) : (a.scope.name ?? `~${a.scope.id}`).localeCompare(b.scope.name ?? `~${b.scope.id}`);

export async function listScopes(d: ScopeServiceDeps, actor: AdminActor): Promise<ScopeList> {
  const { rows } = await d.pool.query<{ id: string }>("select id from scopes where kind in ('org', 'group') and org_id = $1", [d.keys.currentOrgId]);
  return { scopes: (await scopeSummaries(d, rows.map((r) => r.id))).sort(byName), forms: { "scope.create": await issueForm(d.pool, actor.pageSessionId, "scope.create", NEW_SCOPE_REF, {}) } };
}

async function scopeRow(db: AdminTx["client"] | ScopeServiceDeps["pool"], id: string, lock = false): Promise<{ kind: string; generation: number; description: Buffer | null } | null> {
  const { rows } = await db.query<{ kind: string; generation: string; sealed_description: Buffer | null }>(
    `select kind, generation, sealed_description from scopes where id = $1 and kind in ('org', 'group') ${lock ? "for update" : ""}`,
    [id],
  );
  const r = rows[0];
  return r ? { kind: r.kind, generation: Number(r.generation), description: r.sealed_description } : null;
}

export async function scopeDetail(d: ScopeServiceDeps, actor: AdminActor, id: ScopeId): Promise<ScopeDetail | null> {
  const row = await scopeRow(d.pool, id);
  if (!row) return null;
  const [summary] = await scopeSummaries(d, [id]);
  if (!summary) return null;
  const description = openScopeDescription(d.keys, id, row.description) ?? null;
  const detail: ScopeDetail = { ...summary, description, mapChoices: [], forms: {}, unmapForms: {}, stewardRemoveForms: {} };
  if (row.kind !== "group") return detail;
  const bound = { scopes: row.generation };
  for (const kind of ["scope.rename", "scope.describe", "steward.add"] as const) detail.forms[kind] = await issueForm(d.pool, actor.pageSessionId, kind, id, bound);
  // The map form offers the groups that do not read the scope yet and binds the generation of each, all from one snapshot, so the form shows what it
  // is bound to and a group whose name or members changed since is refused (Rex; REQ-SEC-049).
  const snap = await snapshotOf(d, (c) => groupSnapshot(d.keys, c, { pool: d.pool, clock: d.clock }));
  const mapped = new Set<string>(summary.groups.map((g) => g.id));
  detail.mapChoices = [...snap.refs.values()]
    .filter((g) => !mapped.has(g.id))
    .sort((x, y) => ((x.name === null) !== (y.name === null) ? (x.name === null ? 1 : -1) : (x.name ?? x.shortRef).localeCompare(y.name ?? y.shortRef)));
  detail.forms["scope.map"] = await issueForm(d.pool, actor.pageSessionId, "scope.map", id, { ...bound, ...Object.fromEntries([...snap.generations].map(([g, n]) => [groupKey(g), n])) });
  // Unmap and steward remove are bound to the scope's generation as well (#290 item 2, REQ-SEC-049).
  for (const g of summary.groups) detail.unmapForms[g.id] = await issueForm(d.pool, actor.pageSessionId, "scope.unmap", pairRef(id, g.id), bound);
  for (const s of summary.stewards) detail.stewardRemoveForms[s.account.handle] = await issueForm(d.pool, actor.pageSessionId, "steward.remove", pairRef(id, s.account.handle), bound);
  return detail;
}

/** Runs `read` on one repeatable read, read-only transaction: every statement sees the same snapshot. */
export async function snapshotOf<T>(d: Pick<ScopeServiceDeps, "pool">, read: (c: PoolClient) => Promise<T>): Promise<T> {
  const c = await d.pool.connect();
  let done = false;
  try {
    await c.query("begin isolation level repeatable read read only");
    const out = await read(c);
    await c.query("commit");
    done = true;
    return out;
  } finally {
    await rollbackAndRelease(c, done);
  }
}

/** The group scope's row under the action's locks, at the generation the form was bound to; a form bound to no generation is stale (Kai N3). */
async function boundScope(tx: AdminTx, id: string, bound: Bound): Promise<void> {
  const row = await scopeRow(tx.client, id, true);
  if (!row || row.kind !== "group" || bound["scopes"] !== row.generation) stale();
}

/** Creates a group scope (REQ-ADM-022), with an existing group or a new one mapped to it, under one `action_id`; stewards are added afterwards (Uma N4). */
export async function createScope(d: ScopeServiceDeps, actor: AdminActor, token: FormToken, input: ScopeCreateInput): Promise<AdminResult<{ id: ScopeId }>> {
  const kept = { name: input.name, ...(input.description !== undefined ? { description: input.description } : {}), ...(input.group ? ("newName" in input.group ? { group_name: input.group.newName } : { groups: [input.group.existing] }) : {}) };
  const name = checkScopeName(input.name);
  const groupName = input.group && "newName" in input.group ? checkGroupName(input.group.newName) : undefined;
  if (!name.ok || (groupName && !groupName.ok)) {
    return { kind: "invalid", fields: { ...(!name.ok ? { name: name.key } : {}), ...(groupName && !groupName.ok ? { group_name: groupName.key } : {}) }, input: kept };
  }
  if (!d.keys.serving()) return { kind: "unavailable" };
  return act<{ id: ScopeId }>(d, actor, token, "scope.create", NEW_SCOPE_REF, { org: "share", names: true, draft: kept }, async (tx) => {
    if (await scopeNameTaken(d.keys, tx.client, { pool: d.pool, clock: d.clock }, name.name)) throw new AdminAbort({ kind: "invalid", fields: { name: "scope_name_taken" }, input: kept });
    const actionId = tx.newActionId();
    const entries: AuditEntry[] = [];
    let group: GroupId | undefined;
    if (input.group && "existing" in input.group) {
      const { rows } = await tx.client.query("select 1 from groups where id::text = $1 for update", [input.group.existing]);
      if (rows.length === 0) throw new AdminAbort({ kind: "invalid", fields: { group_name: "group_gone" }, input: kept });
      group = input.group.existing;
    }
    if (groupName?.ok) {
      const made = await insertGroup(d, tx, actor, groupName.name, actionId);
      if (made === "taken") throw new AdminAbort({ kind: "invalid", fields: { group_name: "group_name_taken" }, input: kept });
      entries.push(made.entry);
      group = made.id;
    }
    const description = input.description !== undefined ? cleanDescription(input.description) : null;
    const id = (await createGroupScope(tx.client, d.keys, { orgId: d.keys.currentOrgId, name: name.name, description, groupIds: [] })) as ScopeId;
    entries.push(adminActions.scopeCreate({ actionId, actor: who(actor), scope: id }));
    if (group) {
      await tx.client.query("insert into scope_groups (scope_id, group_id) values ($1, $2)", [id, group]);
      entries.push(adminActions.scopeMap({ actionId, actor: who(actor), scope: id, group }));
    }
    await tx.append(entries);
    return { kind: "done", line: "scope_created", value: { id } };
  });
}

export async function renameScope(d: ScopeServiceDeps, actor: AdminActor, token: FormToken, id: ScopeId, input: { name: string }): Promise<AdminResult> {
  const name = checkScopeName(input.name);
  if (!name.ok) return { kind: "invalid", fields: { name: name.key }, input: { name: input.name } };
  if (!d.keys.serving()) return { kind: "unavailable" };
  return act(d, actor, token, "scope.rename", id, { org: "share", names: true, draft: { name: input.name } }, async (tx, bound) => {
    await boundScope(tx, id, bound);
    if (await scopeNameTaken(d.keys, tx.client, { pool: d.pool, clock: d.clock }, name.name, id)) throw new AdminAbort({ kind: "invalid", fields: { name: "scope_name_taken" }, input: { name: input.name } });
    await tx.client.query("update scopes set sealed_name = $2 where id = $1", [id, sealScopeName(d.keys, id, name.name)]);
    await tx.append(adminActions.scopeChange({ actor: who(actor), scope: id, change: "renamed" }));
    return { kind: "done", line: "scope_saved" };
  });
}

export async function describeScope(d: ScopeServiceDeps, actor: AdminActor, token: FormToken, id: ScopeId, input: { description: string }): Promise<AdminResult> {
  if (!d.keys.serving()) return { kind: "unavailable" };
  return act(d, actor, token, "scope.describe", id, { org: "share", draft: { description: input.description } }, async (tx, bound) => {
    await boundScope(tx, id, bound);
    const text = cleanDescription(input.description);
    await tx.client.query("update scopes set sealed_description = $2, generation = generation + 1 where id = $1", [id, text === null ? null : sealScopeDescription(d.keys, id, text)]);
    await tx.append(adminActions.scopeChange({ actor: who(actor), scope: id, change: "description" }));
    return { kind: "done", line: "scope_saved" };
  });
}

/** The bound key of a group's generation in the map form. */
const groupKey = (id: string): string => `group:${id}`;

/**
 * Maps a group to a group scope: every member of the group can read the scope from the commit (REQ-PRIN-007). The group must be one the form showed, at
 * the generation it showed (its name and members), read under its row lock.
 */
export async function mapGroup(d: ScopeServiceDeps, actor: AdminActor, token: FormToken, id: ScopeId, group: GroupId): Promise<AdminResult> {
  return act(d, actor, token, "scope.map", id, { org: "share" }, async (tx, bound) => {
    const { rows } = await tx.client.query<{ generation: string }>("select generation from groups where id::text = $1 for share", [group]);
    const shown = bound[groupKey(group)];
    if (rows.length === 0 || shown === undefined || shown !== Number(rows[0]?.generation)) return stale();
    await boundScope(tx, id, bound);
    const r = await tx.client.query("insert into scope_groups (scope_id, group_id) values ($1, $2) on conflict do nothing", [id, group]);
    if ((r.rowCount ?? 0) === 0) return stale();
    await tx.append(adminActions.scopeMap({ actor: who(actor), scope: id, group }));
    return { kind: "done", line: "group_mapped" };
  });
}

export async function unmapGroup(d: ScopeServiceDeps, actor: AdminActor, token: FormToken, id: ScopeId, group: GroupId): Promise<AdminResult> {
  return act(d, actor, token, "scope.unmap", pairRef(id, group), { org: "share" }, async (tx, bound) => {
    await boundScope(tx, id, bound);
    const r = await tx.client.query("delete from scope_groups where scope_id = $1 and group_id::text = $2", [id, group]);
    if ((r.rowCount ?? 0) === 0) return stale();
    await tx.append(adminActions.scopeUnmap({ actor: who(actor), scope: id, group }));
    return { kind: "done", line: "group_unmapped" };
  });
}

/** Gives a steward role on a group scope (REQ-PRIN-032 item 1): refused for a non-member, an account awaiting setup and an account whose record does not open. */
export async function addSteward(d: ScopeServiceDeps, actor: AdminActor, token: FormToken, id: ScopeId, handle: PersonHandle): Promise<AdminResult> {
  if (!d.keys.serving()) return { kind: "unavailable" };
  return act(d, actor, token, "steward.add", id, { org: "share", target: handle }, async (tx, bound) => {
    const { rows } = await tx.client.query<{ id: string }>("select p.id from persons p join users u on u.person_id = p.id where p.person_handle = $1", [handle]);
    const personId = rows[0]?.id;
    if (!personId) return stale();
    // The record before the scope row, in the lock order.
    const opened = await d.accounts.openRecord(handle, { tx: tx.client, lock: "share" });
    if (opened.kind === "unavailable") throw new AdminAbort({ kind: "unavailable" });
    if (opened.kind !== "ok") throw new AdminAbort({ kind: "refused", reason: "not_readable" });
    if (!hasPassword(opened.record)) throw new AdminAbort({ kind: "refused", reason: "role_before_setup" });
    await boundScope(tx, id, bound);
    if (!(await memberOfScope(tx.client, id, personId))) throw new AdminAbort({ kind: "refused", reason: "steward_not_member" });
    const r = await tx.client.query("insert into scope_stewards (scope_id, person_id) values ($1, $2) on conflict do nothing", [id, personId]);
    if ((r.rowCount ?? 0) === 0) return stale();
    await tx.append(adminActions.stewardAdd({ actor: who(actor), subject: handle, scope: id }));
    return { kind: "done", line: "steward_added" };
  });
}

export async function removeSteward(d: ScopeServiceDeps, actor: AdminActor, token: FormToken, id: ScopeId, handle: PersonHandle): Promise<AdminResult> {
  return act(d, actor, token, "steward.remove", pairRef(id, handle), { org: "share", target: handle }, async (tx, bound) => {
    await boundScope(tx, id, bound);
    const r = await tx.client.query("delete from scope_stewards where scope_id = $1 and person_id = (select id from persons where person_handle = $2)", [id, handle]);
    if ((r.rowCount ?? 0) === 0) return stale();
    await tx.append(adminActions.stewardRemove({ actor: who(actor), subject: handle, scope: id }));
    return { kind: "done", line: "steward_removed" };
  });
}
