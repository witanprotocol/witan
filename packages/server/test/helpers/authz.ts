// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// A small world for the access-check tests: one org, people with different memberships, scopes, and agents in every status.
import type { Pool } from "pg";
import type { AccessEvaluationsRequest, EvaluationRequest, RequestContext } from "../../src/authz/pdp.js";
import { BuiltinDirectory, newPersonHandle } from "../../src/directory/builtin.js";
import { ensureOrgId } from "../../src/directory/org.js";
import { ensureOrgScope, ensurePrivateScope } from "../../src/items/store.js";
import { ID_PREFIXES, mintId } from "../../src/ids.js";

export interface World {
  orgId: string;
  directory: BuiltinDirectory;
  /** Person handles. */
  alice: string; // member of G-fin
  bob: string; // member of no group
  carol: string; // member of G-fin
  dan: string; // disabled
  scopes: { org: string; fin: string; other: string; priv: Record<"alice" | "bob" | "carol" | "dan", string> };
}

async function person(pool: Pool, username: string, groups: string[], status = "active"): Promise<string> {
  const handle = newPersonHandle();
  const p = await pool.query<{ id: string }>("insert into persons (person_handle) values ($1) returning id", [handle]);
  const id = p.rows[0]?.id;
  await pool.query("insert into users (person_id, username, password_hash, status) values ($1, $2, 'x', $3)", [id, username, status]);
  for (const g of groups) await pool.query("insert into group_members (group_id, person_id) values ($1, $2)", [g, id]);
  return handle;
}

export async function makeWorld(pool: Pool): Promise<World> {
  const orgId = await ensureOrgId(pool);
  const org = await ensureOrgScope(pool, orgId);
  const fin = (await pool.query<{ id: string }>("insert into groups (name) values ('G-fin') returning id")).rows[0]?.id ?? "";
  const hr = (await pool.query<{ id: string }>("insert into groups (name) values ('G-hr') returning id")).rows[0]?.id ?? "";
  const mkGroupScope = async (groupId: string): Promise<string> => {
    const id = mintId(ID_PREFIXES.scope);
    await pool.query("insert into scopes (id, org_id, kind) values ($1, $2, 'group')", [id, orgId]);
    await pool.query("insert into scope_groups (scope_id, group_id) values ($1, $2)", [id, groupId]);
    return id;
  };
  const finScope = await mkGroupScope(fin);
  const otherScope = await mkGroupScope(hr);
  const alice = await person(pool, "alice", [fin]);
  const bob = await person(pool, "bob", []);
  const carol = await person(pool, "carol", [fin]);
  const dan = await person(pool, "dan", [fin], "disabled");
  const priv = {
    alice: await ensurePrivateScope(pool, orgId, alice),
    bob: await ensurePrivateScope(pool, orgId, bob),
    carol: await ensurePrivateScope(pool, orgId, carol),
    dan: await ensurePrivateScope(pool, orgId, dan),
  };
  return { orgId, directory: new BuiltinDirectory(pool), alice, bob, carol, dan, scopes: { org, fin: finScope, other: otherScope, priv } };
}

export async function addAgent(pool: Pool, orgId: string, clientId: string, status: "new" | "approved" | "blocked"): Promise<void> {
  await pool.query(
    "insert into agents (client_id, org_id, registration, auth_method, redirect_hosts, level, status) values ($1, $2, 'pre_registered', 'none', '{}', 'A3', $3)",
    [clientId, orgId, status],
  );
}

export async function addGrant(
  pool: Pool,
  clientId: string,
  g: { selector: "private" | "scope" | "groups" | "org"; scopeId?: string; actions: string[]; effect: "allow" | "deny" },
): Promise<void> {
  await pool.query("insert into agent_grants (client_id, selector, scope_id, actions, effect) values ($1, $2, $3, $4, $5)", [
    clientId,
    g.selector,
    g.scopeId ?? null,
    g.actions,
    g.effect,
  ]);
}

export const contextFor = (w: World, privateScope: string): RequestContext => ({
  org: w.orgId,
  session: "sess-1",
  freshness: new Date().toISOString(),
  private_scope: privateScope,
});

export function evaluation(
  subject: EvaluationRequest["subject"],
  action: string,
  props: EvaluationRequest["resource"]["properties"],
  context: RequestContext,
): EvaluationRequest {
  return { subject, action: { name: action }, resource: { type: "item", id: "iv_test", properties: props }, context };
}

/** The two-principal request the enforcement point sends. */
export function pairRequest(
  person: string,
  agent: string,
  action: string,
  props: EvaluationRequest["resource"]["properties"],
  context: RequestContext,
): AccessEvaluationsRequest {
  return {
    evaluations: [evaluation({ type: "user", id: person }, action, props, context), evaluation({ type: "agent", id: agent }, action, props, context)],
    options: { evaluations_semantic: "deny_on_first_deny" },
  };
}
