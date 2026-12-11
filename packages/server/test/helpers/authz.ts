// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// A small world for the access-check tests: one org, people with different memberships, scopes, and agents in every status.
import type { Pool } from "pg";
import type { AccessEvaluationsRequest, EvaluationRequest, RequestContext } from "../../src/authz/pdp.js";
import { BuiltinDirectory, newPersonHandle } from "../../src/directory/builtin.js";
import { ensureOrgId } from "../../src/directory/org.js";
import { ensureOrgScope, ensurePrivateScope } from "../../src/items/store.js";
import { ID_PREFIXES, mintId } from "../../src/ids.js";
import { createTestAccount, insertBareUser, insertGroup, type AccountWorld } from "./accounts.js";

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

async function person(pool: Pool, username: string, groups: string[], status = "active", real?: AccountWorld): Promise<string> {
  // With keys the person is a real account (sealed record, lookup entry, floor); without, a bare user for the tests that only decide access.
  const handle = real ? await createTestAccount(real, { name: username, status: status as "active" | "disabled" }) : newPersonHandle();
  const id = real
    ? ((await pool.query<{ id: string }>("select id from persons where person_handle = $1", [handle])).rows[0]?.id as string)
    : await insertBareUser(pool, handle, { status });
  for (const g of groups) await pool.query("insert into group_members (group_id, person_id) values ($1, $2)", [g, id]);
  return handle;
}

export async function makeWorld(pool: Pool, real?: AccountWorld): Promise<World> {
  const orgId = await ensureOrgId(pool);
  const org = await ensureOrgScope(pool, orgId);
  const fin = await insertGroup(pool, "G-fin");
  const hr = await insertGroup(pool, "G-hr");
  const mkGroupScope = async (groupId: string): Promise<string> => {
    const id = mintId(ID_PREFIXES.scope);
    await pool.query("insert into scopes (id, org_id, kind) values ($1, $2, 'group')", [id, orgId]);
    await pool.query("insert into scope_groups (scope_id, group_id) values ($1, $2)", [id, groupId]);
    return id;
  };
  const finScope = await mkGroupScope(fin);
  const otherScope = await mkGroupScope(hr);
  const alice = await person(pool, "alice", [fin], "active", real);
  const bob = await person(pool, "bob", [], "active", real);
  const carol = await person(pool, "carol", [fin], "active", real);
  const dan = await person(pool, "dan", [fin], "disabled", real);
  const priv = {
    alice: await ensurePrivateScope(pool, orgId, alice),
    bob: await ensurePrivateScope(pool, orgId, bob),
    carol: await ensurePrivateScope(pool, orgId, carol),
    dan: await ensurePrivateScope(pool, orgId, dan),
  };
  return { orgId, directory: new BuiltinDirectory(pool), alice, bob, carol, dan, scopes: { org, fin: finScope, other: otherScope, priv } };
}

/**
 * An agent entry. An `approved` one holds the new-agent defaults as stored allow grants on `private`, as an approval stores them (REQ-AUTHZ-044 item 2),
 * unless `defaults` is false (an admin removed them).
 */
export async function addAgent(pool: Pool, orgId: string, clientId: string, status: "new" | "approved" | "blocked", o: { defaults?: boolean } = {}): Promise<void> {
  await pool.query(
    // A blocked entry carries the status it returns to (migration 0075).
    "insert into agents (client_id, org_id, registration, auth_method, redirect_hosts, level, status, return_status) values ($1, $2, 'pre_registered', 'none', '{}', 'A3', $3, $4)",
    [clientId, orgId, status, status === "blocked" ? "new" : null],
  );
  if (status === "approved" && o.defaults !== false) await addGrant(pool, clientId, { selector: "private", actions: ["read", "write_private", "delete"], effect: "allow" });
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
