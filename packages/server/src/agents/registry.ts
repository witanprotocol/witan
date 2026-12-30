// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The agent registry (REQ-PRIN-010 to 012, 022). An entry is created only when an authorization code is redeemed, never from an MCP request.
import type { Pool, PoolClient } from "pg";
import { adminActions, withAuditedTx, type Audit, type AuditEntry } from "../audit/index.js";
import type { Client } from "../oauth/clients.js";

type Db = Pick<Pool | PoolClient, "query">;

export type AssuranceLevel = "A1" | "A2" | "A3" | "A4";
export type AgentStatus = "new" | "approved" | "blocked";

export interface AgentRow {
  clientId: string;
  orgId: string;
  registration: "pre_registered" | "client_id_metadata" | "dynamic";
  authMethod: "none" | "private_key_jwt";
  redirectHosts: string[];
  level: AssuranceLevel;
  status: AgentStatus;
}

const LOOPBACK_HOSTS = new Set(["localhost", "127.0.0.1", "[::1]"]);

/**
 * A host taken with its scheme and port; a URI without a port counts with its scheme's default port (the URL parser drops it), and a redirect URI with
 * no host (a private-use scheme) counts as its scheme (REQ-PRIN-022). A redirect that moves to another port of the same host is another host.
 */
export function redirectHost(uri: string): string {
  try {
    const u = new URL(uri);
    return u.hostname === "" ? u.protocol : `${u.protocol}//${u.host}`;
  } catch {
    return uri;
  }
}

/** The origin of a URI, port included: the client's metadata host (`url.host`) has its port, so a redirect on that host is compared the same way. */
const originOf = (uri: string): string | null => {
  try {
    return new URL(uri).origin;
  } catch {
    return null;
  }
};

const isLoopbackUri = (uri: string): boolean => {
  try {
    const u = new URL(uri);
    return u.protocol === "http:" && LOOPBACK_HOSTS.has(u.hostname);
  } catch {
    return false;
  }
};

/**
 * REQ-PRIN-012. A1: proves possession of a key. A3: every redirect URI is loopback. A2: a metadata document, public client, only https
 * redirects on the document's own host. Anything else (including a pre-registered public client with remote redirects, which the table
 * does not list) gets the weakest level, A4: a case the table does not name never earns more trust than the table gives.
 * Dynamic registration is not built, so A4 is reached only through that fallback.
 */
export function assuranceLevel(c: Pick<Client, "source" | "tokenEndpointAuthMethod" | "redirectUris" | "host">): AssuranceLevel {
  if (c.tokenEndpointAuthMethod === "private_key_jwt") return "A1";
  if (c.redirectUris.length > 0 && c.redirectUris.every(isLoopbackUri)) return "A3";
  if (c.source === "cimd" && c.host !== null && c.redirectUris.length > 0 && c.redirectUris.every((u) => originOf(u) === `https://${c.host}`)) return "A2";
  return "A4";
}

const hostsOf = (uris: string[]): string[] => [...new Set(uris.map(redirectHost))].sort();

/** The grants a reset removes: all but a deny on `private`, which stays in force, so a client cannot shed it by changing its own document (REQ-PRIN-022, #109). */
const REMOVED_BY_RESET = "not (selector = 'private' and effect = 'deny')";

/**
 * The redemption's change of the registry on the caller's transaction; returns the audit record of a reset, if there was one. A reset (REQ-PRIN-022)
 * keeps the earlier method and hosts and the time on the entry, snapshots then removes its grants but a deny on `private` (the snapshot replaces the last one, Q3), sets the
 * status to `new`, or keeps `blocked` with `new` as the status it returns to (REQ-AUTHZ-044 item 5); the generation rises through the triggers.
 */
async function redeemWithin(db: PoolClient, orgId: string, client: Client, now: Date): Promise<AuditEntry[]> {
  const registration = client.source === "cimd" ? "client_id_metadata" : "pre_registered";
  const hosts = hostsOf(client.redirectUris);
  const level = assuranceLevel(client);
  // The name a metadata document gives, as it gives it now (REQ-PRIN-013: shown only as the agent's own choice); a pre-registered client's is in
  // `oauth_clients`. A changed name raises the entry's generation (migration 0076).
  const declared = client.source === "cimd" ? (client.declaredName ?? null) : null;
  await db.query(
    `insert into agents (client_id, org_id, registration, auth_method, redirect_hosts, level, client_name)
     values ($1, $2, $3, $4, $5, $6, $7) on conflict (client_id) do update set client_name = excluded.client_name
     where agents.client_name is distinct from excluded.client_name`,
    [client.clientId, orgId, registration, client.tokenEndpointAuthMethod, hosts, level, declared],
  );
  const { rows } = await db.query<{ auth_method: string; redirect_hosts: string[]; status: AgentStatus }>(
    "select auth_method, redirect_hosts, status from agents where client_id = $1 for update",
    [client.clientId],
  );
  const cur = rows[0];
  const same = !cur || (cur.auth_method === client.tokenEndpointAuthMethod && JSON.stringify([...cur.redirect_hosts].sort()) === JSON.stringify(hosts));
  if (same) return [];
  const grants = await db.query<{ selector: string; scope_id: string | null; actions: string[]; effect: string }>(
    `select selector, scope_id, actions, effect from agent_grants where client_id = $1 and ${REMOVED_BY_RESET}`,
    [client.clientId],
  );
  // The grants and their snapshot are written only in an admin action or here: the reset marks its own transaction for the guard triggers (migration
  // 0074, decision #290(1)) and clears the mark once its two writes are done. The lock order (src/db/lock-order.ts): the grants, then their snapshot.
  await db.query("select set_config('witan.agent_reset', '1', true)");
  await db.query(`delete from agent_grants where client_id = $1 and ${REMOVED_BY_RESET}`, [client.clientId]);
  await db.query("delete from agent_grants_before_reset where client_id = $1", [client.clientId]);
  for (const g of grants.rows) {
    await db.query("insert into agent_grants_before_reset (client_id, selector, scope_id, actions, effect, removed_at) values ($1, $2, $3, $4, $5, $6)", [
      client.clientId,
      g.selector,
      g.scope_id,
      g.actions,
      g.effect,
      now,
    ]);
  }
  await db.query("select set_config('witan.agent_reset', '', true)");
  await db.query(
    `update agents set earlier_auth_method = auth_method, earlier_redirect_hosts = redirect_hosts, reset_at = $5,
                      auth_method = $2, redirect_hosts = $3, level = $4,
                      return_status = case when status = 'blocked' then 'new' else return_status end,
                      status = case when status = 'blocked' then 'blocked' else 'new' end
      where client_id = $1`,
    [client.clientId, client.tokenEndpointAuthMethod, hosts, level, now],
  );
  return [adminActions.agentReset({ clientId: client.clientId, status: cur.status === "blocked" ? "blocked" : "new", grantsRemoved: grants.rows.length })];
}

/**
 * Called at every authorization code redemption. Creates the entry (status `new`) if absent and leaves an existing entry alone. If the
 * client's authentication method or redirect hosts differ from the entry's, the entry is reset (REQ-PRIN-022, `redeemWithin`), and with `audit` the
 * reset is recorded as `agent.status` `change reset` by the system, as the transaction's last statement.
 *
 * A redemption that resets nothing writes no record, so it does not wait on the audit log: it commits in a plain transaction. Only when that
 * transaction finds a reset to record is it rolled back and the whole redemption run again in `withAuditedTx` (re-runnable by contract), so a reset
 * still fails closed, with nothing changed, while the audit log is unavailable (for a few seconds after the database restarts, until the serving lock
 * is taken again: CI no-egress, rebuild phase).
 */
export async function recordRedemption(pool: Pool, orgId: string, client: Client, o: { audit?: Pick<Audit, "beginFloor" | "append" | "afterCommit" | "newActionId">; now?: Date } = {}): Promise<void> {
  const now = o.now ?? new Date();
  // One transaction (Rex-5): the grants go first and the entry's update follows, so a failure part-way leaves the entry, its status and its grants
  // as they were, and never an entry reset to `new` that still holds an allow it earned before. The row lock serialises two redemptions.
  const db = await pool.connect();
  let unsound = false;
  let toRecord: boolean;
  try {
    await db.query("begin");
    const entries = await redeemWithin(db, orgId, client, now);
    toRecord = entries.length > 0 && o.audit !== undefined;
    await db.query(toRecord ? "rollback" : "commit");
  } catch (e) {
    await db.query("rollback").catch(() => {
      unsound = true;
    });
    throw e;
  } finally {
    db.release(unsound);
  }
  if (!toRecord || !o.audit) return;
  await withAuditedTx(
    o.audit,
    pool,
    async (c, tx) => {
      const entries = await redeemWithin(c, orgId, client, now);
      if (entries.length > 0) await tx.append(entries);
    },
    { begin: async (c) => void (await c.query("begin")) },
  );
}

export async function getAgent(db: Db, clientId: string): Promise<AgentRow | null> {
  const { rows } = await db.query<{
    client_id: string; org_id: string; registration: AgentRow["registration"]; auth_method: AgentRow["authMethod"];
    redirect_hosts: string[]; level: AssuranceLevel; status: AgentStatus;
  }>("select client_id, org_id, registration, auth_method, redirect_hosts, level, status from agents where client_id = $1", [clientId]);
  const r = rows[0];
  return r
    ? { clientId: r.client_id, orgId: r.org_id, registration: r.registration, authMethod: r.auth_method, redirectHosts: r.redirect_hosts, level: r.level, status: r.status }
    : null;
}

/**
 * Sets the status. Blocking keeps the status the entry returns to (REQ-AUTHZ-044 item 5; a blocked entry keeps the one it has), and any other status
 * clears it. Blocking also ends every session of the client, so the block takes effect on the next request (REQ-PRIN-011).
 */
export async function setAgentStatus(db: Db, clientId: string, status: AgentStatus, at: Date): Promise<boolean> {
  const done = await db.query(
    `update agents set status = $2,
       return_status = case when $2 <> 'blocked' then null when status = 'blocked' then coalesce(return_status, 'new') else status end
     where client_id = $1`,
    [clientId, status],
  );
  if (done.rowCount !== 1) return false;
  if (status === "blocked") {
    await db.query("update oauth_sessions set revoked_at = $2 where client_id = $1 and revoked_at is null", [clientId, at]);
  }
  return true;
}
