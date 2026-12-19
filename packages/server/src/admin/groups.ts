// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The groups section of the admin page (plan Task 10; REQ-PRIN-033, REQ-ADM-020, 021, REQ-CRYPT-124). A group is shown by its name opened at render, its
// short reference and its member count; a group whose name fails to open is listed as unknown with its short reference. A create or rename takes
// `NAMES_LOCK` and compares key forms in memory (`names.ts`). A group mapped to any scope is not deleted (`group_in_use`); an account whose record does not
// open is not added (`not_readable`). Every change runs through `runAdminAction` and is recorded as its `group.*` action (REQ-AUD-071).
import { listAccounts } from "../directory/list.js";
import type { PersonHandle } from "../directory/types.js";
import { adminActions, pageActor, type ActionId, type AuditEntry } from "../audit/index.js";
import { sealGroupName } from "../items/sealing.js";
import { createGroupRow } from "../items/store.js";
import { act, stale } from "./act.js";
import type { AccountServiceDeps } from "./accounts.js";
import type { AccountRef, AdminActor, AdminResult, FormToken, GroupDetail, GroupId, GroupList, ScopeId } from "./api.js";
import { AdminAbort, type AdminTx } from "./commit.js";
import { issueForm, type Bound } from "./forms.js";
import { checkGroupName, groupNameTaken } from "./names.js";
import { groupRefs, scopeRefs } from "./refs.js";

export type GroupServiceDeps = AccountServiceDeps;

/** The object reference of the create form, which has no object yet. */
export const NEW_GROUP_REF = "new";
const who = (actor: AdminActor) => pageActor({ handle: actor.handle, kind: "full" });
const isUuid = (s: string): boolean => /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(s);
/** A per-member form names the group and the member, so each one acts at once on its own row (Uma 8.3). */
export const memberRef = (id: GroupId, handle: PersonHandle): string => `${id}/${handle}`;

async function mappings(d: GroupServiceDeps, ids?: readonly string[]): Promise<Map<string, ScopeId[]>> {
  const { rows } = await d.pool.query<{ group_id: string; scope_id: string }>(
    ids ? "select group_id, scope_id from scope_groups where group_id = any($1::uuid[]) order by scope_id" : "select group_id, scope_id from scope_groups order by scope_id",
    ids ? [[...ids]] : [],
  );
  const out = new Map<string, ScopeId[]>();
  for (const r of rows) out.set(r.group_id, [...(out.get(r.group_id) ?? []), r.scope_id as ScopeId]);
  return out;
}

export async function listGroups(d: GroupServiceDeps, actor: AdminActor): Promise<GroupList> {
  const refs = await groupRefs(d.keys, d.pool, { pool: d.pool, clock: d.clock });
  const mapped = await mappings(d);
  const scopes = await scopeRefs(d.keys, d.pool, { pool: d.pool, clock: d.clock }, [...new Set([...mapped.values()].flat())]);
  const groups = [...refs.values()]
    .sort((a, b) => ((a.name === null) !== (b.name === null) ? (a.name === null ? 1 : -1) : (a.name ?? a.shortRef).localeCompare(b.name ?? b.shortRef)))
    .map((g) => ({ ...g, mappedTo: (mapped.get(g.id) ?? []).flatMap((s) => scopes.get(s) ?? []) }));
  return { groups, forms: { "group.create": await issueForm(d.pool, actor.pageSessionId, "group.create", NEW_GROUP_REF, {}) } };
}

async function generation(db: AdminTx["client"] | GroupServiceDeps["pool"], id: string, lock = false): Promise<number | null> {
  const { rows } = await db.query<{ generation: string }>(`select generation from groups where id = $1 ${lock ? "for update" : ""}`, [id]);
  return rows[0] ? Number(rows[0].generation) : null;
}

export async function groupDetail(d: GroupServiceDeps, actor: AdminActor, id: GroupId): Promise<GroupDetail | null> {
  if (!isUuid(id)) return null;
  const gen = await generation(d.pool, id);
  if (gen === null) return null;
  const group = (await groupRefs(d.keys, d.pool, { pool: d.pool, clock: d.clock })).get(id);
  if (!group) return null;
  const { rows } = await d.pool.query<{ h: string }>("select p.person_handle as h from group_members gm join persons p on p.id = gm.person_id where gm.group_id = $1", [id]);
  const listing = new Map((await listAccounts({ pool: d.pool, accounts: d.accounts })).map((l) => [l.handle as string, l]));
  const members: AccountRef[] = rows
    .map((r): AccountRef => {
      const l = listing.get(r.h);
      return !l || l.unreadable ? { handle: r.h as PersonHandle, unreadable: true } : { handle: r.h as PersonHandle, name: l.name };
    })
    .sort((a, b) => (a.unreadable ? `~${a.handle}` : a.name).localeCompare(b.unreadable ? `~${b.handle}` : b.name));
  const mappedTo = [...(await scopeRefs(d.keys, d.pool, { pool: d.pool, clock: d.clock }, (await mappings(d, [id])).get(id) ?? [])).values()];
  const bound = { groups: gen };
  const forms: GroupDetail["forms"] = {
    "group.rename": await issueForm(d.pool, actor.pageSessionId, "group.rename", id, bound),
    "group.member_add": await issueForm(d.pool, actor.pageSessionId, "group.member_add", id, bound),
  };
  if (mappedTo.length === 0) forms["group.delete"] = await issueForm(d.pool, actor.pageSessionId, "group.delete", id, bound);
  const removeForms: GroupDetail["removeForms"] = {};
  for (const m of members) removeForms[m.handle] = await issueForm(d.pool, actor.pageSessionId, "group.member_remove", memberRef(id, m.handle), {});
  return { group, members, mappedTo, forms, removeForms };
}

/** The group row under the action's locks, at the generation the form was bound to. */
async function boundGroup(tx: AdminTx, id: string, bound: Bound): Promise<void> {
  const gen = isUuid(id) ? await generation(tx.client, id, true) : null;
  if (gen === null || (bound["groups"] !== undefined && bound["groups"] !== gen)) stale();
}

/**
 * Creates a group on the caller's transaction (the group form and the combined scope form, under one `action_id`) and returns its `group.create` record
 * for the caller's one append, which is the transaction's last statement. The caller holds `NAMES_LOCK`.
 */
export async function insertGroup(d: GroupServiceDeps, tx: AdminTx, actor: AdminActor, name: string, actionId?: ActionId): Promise<{ id: GroupId; entry: AuditEntry } | "taken"> {
  if (await groupNameTaken(d.keys, tx.client, { pool: d.pool, clock: d.clock }, name)) return "taken";
  const id = (await createGroupRow(tx.client, d.keys, name)) as GroupId;
  return { id, entry: adminActions.groupCreate({ ...(actionId ? { actionId } : {}), actor: who(actor), group: id }) };
}

export async function createGroup(d: GroupServiceDeps, actor: AdminActor, token: FormToken, input: { name: string }): Promise<AdminResult<{ id: GroupId }>> {
  const checked = checkGroupName(input.name);
  if (!checked.ok) return { kind: "invalid", fields: { name: checked.key }, input: { name: input.name } };
  if (!d.keys.serving()) return { kind: "unavailable" };
  return act<{ id: GroupId }>(d, actor, token, "group.create", NEW_GROUP_REF, { org: "share", names: true, draft: { name: input.name } }, async (tx) => {
    const made = await insertGroup(d, tx, actor, checked.name);
    if (made === "taken") throw new AdminAbort({ kind: "invalid", fields: { name: "group_name_taken" }, input: { name: input.name } });
    await tx.append(made.entry);
    return { kind: "done", line: "group_created", value: { id: made.id } };
  });
}

/** Renames a group; a group whose name fails to open may be renamed (REQ-PRIN-033 item 4). */
export async function renameGroup(d: GroupServiceDeps, actor: AdminActor, token: FormToken, id: GroupId, input: { name: string }): Promise<AdminResult> {
  const checked = checkGroupName(input.name);
  if (!checked.ok) return { kind: "invalid", fields: { name: checked.key }, input: { name: input.name } };
  if (!d.keys.serving()) return { kind: "unavailable" };
  return act(d, actor, token, "group.rename", id, { org: "share", names: true, draft: { name: input.name } }, async (tx, bound) => {
    await boundGroup(tx, id, bound);
    if (await groupNameTaken(d.keys, tx.client, { pool: d.pool, clock: d.clock }, checked.name, id)) {
      throw new AdminAbort({ kind: "invalid", fields: { name: "group_name_taken" }, input: { name: input.name } });
    }
    await tx.client.query("update groups set sealed_name = $2 where id = $1", [id, sealGroupName(d.keys, id, checked.name)]);
    await tx.append(adminActions.groupRename({ actor: who(actor), group: id }));
    return { kind: "done", line: "group_renamed" };
  });
}

/** Deletes a group and its memberships; refused while it is mapped to any scope (REQ-PRIN-033 item 3). */
export async function deleteGroup(d: GroupServiceDeps, actor: AdminActor, token: FormToken, id: GroupId): Promise<AdminResult> {
  return act(d, actor, token, "group.delete", id, { org: "share" }, async (tx, bound) => {
    await boundGroup(tx, id, bound);
    const { rows } = await tx.client.query("select 1 from scope_groups where group_id = $1 limit 1", [id]);
    if (rows.length > 0) throw new AdminAbort({ kind: "refused", reason: "group_in_use" });
    await tx.client.query("delete from group_members where group_id = $1", [id]);
    await tx.client.query("delete from groups where id = $1", [id]);
    await tx.append(adminActions.groupDelete({ actor: who(actor), group: id }));
    return { kind: "done", line: "group_deleted" };
  });
}

/** Adds accounts to a group (REQ-PRIN-033 item 1): an account whose record does not open is refused, and nothing is added. */
export async function addMembers(d: GroupServiceDeps, actor: AdminActor, token: FormToken, id: GroupId, input: { handles: PersonHandle[]; term?: string }): Promise<AdminResult> {
  const handles = [...new Set(input.handles)].sort();
  if (handles.length === 0) return { kind: "stale", why: "changed" };
  // The search and the ticks come back after a step-up (REQ-ADM-005); a search term is the admin's own entry and is kept in memory only.
  return act(d, actor, token, "group.member_add", id, { org: "share", draft: { term: input.term ?? "", members: handles } }, async (tx, bound) => {
    // The records first: they come before the group row in the lock order.
    const ids: Array<{ handle: PersonHandle; personId: string }> = [];
    for (const h of handles) {
      const { rows } = await tx.client.query<{ id: string }>("select p.id from persons p join users u on u.person_id = p.id where p.person_handle = $1", [h]);
      const personId = rows[0]?.id;
      if (!personId) return stale();
      const opened = await d.accounts.openRecord(h, { tx: tx.client, lock: "share" });
      if (opened.kind === "unavailable") throw new AdminAbort({ kind: "unavailable" });
      if (opened.kind !== "ok") throw new AdminAbort({ kind: "refused", reason: "not_readable" });
      ids.push({ handle: h, personId });
    }
    await boundGroup(tx, id, bound);
    const added: PersonHandle[] = [];
    for (const m of ids) {
      const r = await tx.client.query("insert into group_members (group_id, person_id) values ($1, $2) on conflict do nothing", [id, m.personId]);
      if ((r.rowCount ?? 0) > 0) added.push(m.handle);
    }
    const [first, ...rest] = added;
    if (first === undefined) return stale();
    await tx.append(adminActions.groupMemberAdd({ actor: who(actor), group: id, members: [first, ...rest] }));
    return { kind: "done", line: "members_added" };
  });
}

/** Removes one member; a steward of a scope mapped only through this group becomes inactive (REQ-PRIN-032 item 3), shown on the scope. */
export async function removeMember(d: GroupServiceDeps, actor: AdminActor, token: FormToken, id: GroupId, handle: PersonHandle): Promise<AdminResult> {
  return act(d, actor, token, "group.member_remove", memberRef(id, handle), { org: "share", target: handle }, async (tx) => {
    if ((await generation(tx.client, id, true)) === null) return stale();
    const r = await tx.client.query("delete from group_members where group_id = $1 and person_id = (select id from persons where person_handle = $2)", [id, handle]);
    if ((r.rowCount ?? 0) === 0) return stale();
    await tx.append(adminActions.groupMemberRemove({ actor: who(actor), group: id, members: [handle] }));
    return { kind: "done", line: "member_removed" };
  });
}
