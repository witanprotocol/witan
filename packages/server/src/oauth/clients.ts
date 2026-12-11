// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import type { Pool } from "pg";
import { adminHandles, notify } from "../accounts/notices.js";
import { assuranceLevel } from "../agents/registry.js";
import { actions, localOperatorActor, withAuditedTx, type Audit } from "../audit/index.js";
import type { Clock } from "../clock.js";
import { fetchClientMetadata, isValidClientIdUrl, type CimdDeps } from "./cimd.js";

export interface Client {
  clientId: string;
  /** Absent for a metadata document that gives no usable name and whose host is too long to stand in for one (REQ-PRIN-034 item 4). */
  name?: string;
  /** The `client_name` a metadata document gives, in its kept form, when it gives one (`name` falls back to the document's host). */
  declaredName?: string;
  redirectUris: string[];
  /** Host of the client's metadata document (CIMD) or null for a pre-registered client. */
  host: string | null;
  source: "registered" | "cimd";
  tokenEndpointAuthMethod: "none" | "private_key_jwt";
}

export class UnknownClient extends Error {}

/** Raw upsert with no record and no notice: for tests and the test seam. The operator's command is `registerClientAudited` (REQ-PRIN-035). */
export async function registerClient(
  pool: Pool,
  c: { clientId: string; name: string; redirectUris: string[] },
): Promise<void> {
  await pool.query(
    `insert into oauth_clients (client_id, client_name, redirect_uris) values ($1, $2, $3)
     on conflict (client_id) do update set client_name = $2, redirect_uris = $3`,
    [c.clientId, c.name, c.redirectUris],
  );
}

/** First-run setup has not made the first admin (REQ-PRIN-035 item 1). */
export class NoFirstAdmin extends Error {}

/** What stock Claude Code sends: a loopback URL with a port it picks (or the one given to `--callback-port`) and the path /callback. */
export const CLAUDE_CODE_REDIRECTS = ["http://localhost/callback", "http://127.0.0.1/callback"] as const;

export type ClientField = "auth_method" | "name" | "redirect_uris";
/** `kept` is the fields the request did not name on an existing client: they were neither compared nor written (decision #320). */
export type ClientChange =
  | { change: "added" }
  | { change: "changed"; fields: ClientField[]; kept: ClientField[] }
  | { change: "unchanged"; kept: ClientField[] };

const sameSet = (a: readonly string[], b: readonly string[]): boolean => {
  const x = new Set(a);
  const y = new Set(b);
  return x.size === y.size && [...x].every((u) => y.has(u));
};

/**
 * The operator's registration of a pre-registered client (REQ-PRIN-035). In one transaction, with the client's row locked: the comparison with what is
 * registered, the write, a notice for every admin and the `client.register` record as the last statement. A request that changes nothing writes nothing.
 * A flag the request leaves out keeps the stored value on an existing client; the defaults (the ID as the name, Claude Code's redirects) apply only to a
 * new one, decided here after the locked read (decision #320). Each `changed` result raises the agent entry's generation once, so an approval form loaded
 * before it goes stale (REQ-SEC-049). The record not being appendable ends the command with nothing changed (`AuditUnavailable`, REQ-AUD-023). Read
 * committed, as the registry's redemption: a concurrent command for the same new client waits on the insert and then compares against the committed row.
 */
export async function registerClientAudited(
  d: { pool: Pool; audit: Pick<Audit, "beginFloor" | "append" | "afterCommit" | "newActionId">; clock: Clock },
  c: { clientId: string; name?: string; redirectUris?: string[] },
): Promise<ClientChange> {
  const actor = localOperatorActor();
  return withAuditedTx(
    d.audit,
    d.pool,
    async (db, tx): Promise<ClientChange> => {
      if ((await db.query("select 1 from users where is_admin limit 1")).rowCount === 0) throw new NoFirstAdmin();
      let result: ClientChange;
      let uris: string[];
      const made = await db.query("insert into oauth_clients (client_id, client_name, redirect_uris) values ($1, $2, $3) on conflict (client_id) do nothing", [
        c.clientId,
        c.name ?? c.clientId,
        c.redirectUris ?? [...CLAUDE_CODE_REDIRECTS],
      ]);
      if (made.rowCount === 1) {
        result = { change: "added" };
        uris = c.redirectUris ?? [...CLAUDE_CODE_REDIRECTS];
      } else {
        const { rows } = await db.query<{ client_name: string; redirect_uris: string[] }>("select client_name, redirect_uris from oauth_clients where client_id = $1 for update", [c.clientId]);
        const cur = rows[0];
        if (!cur) throw new Error("client row vanished under its lock");
        const kept: ClientField[] = [...(c.name === undefined ? (["name"] as const) : []), ...(c.redirectUris === undefined ? (["redirect_uris"] as const) : [])];
        const fields: ClientField[] = [];
        if (c.name !== undefined && cur.client_name !== c.name) fields.push("name");
        if (c.redirectUris !== undefined && !sameSet(cur.redirect_uris, c.redirectUris)) fields.push("redirect_uris");
        if (fields.length === 0) return { change: "unchanged", kept };
        uris = c.redirectUris ?? cur.redirect_uris;
        await db.query("update oauth_clients set client_name = $2, redirect_uris = $3 where client_id = $1", [c.clientId, c.name ?? cur.client_name, uris]);
        await db.query("update agents set generation = generation + 1 where client_id = $1", [c.clientId]);
        result = { change: "changed", fields, kept };
      }
      const at = d.clock.now();
      const fields = result.change === "changed" ? result.fields.join("+") : undefined;
      for (const h of await adminHandles(db)) {
        await notify(db, {
          recipients: [h],
          subject: h,
          kind: result.change === "added" ? "client_registered" : "client_changed",
          actorRole: "local_operator",
          at,
          clientId: c.clientId,
          ...(fields !== undefined ? { clientFields: fields } : {}),
        });
      }
      const level = assuranceLevel({ source: "registered", tokenEndpointAuthMethod: "none", redirectUris: uris, host: null });
      await tx.append(actions.clientRegister({ actor, clientId: c.clientId, level, redirectUris: uris.length, ...(result.change === "changed" ? { fields: result.fields } : {}) }));
      return result;
    },
    { begin: async (db) => void (await db.query("begin")) },
  );
}

/** Pre-registered clients first; an https client_id is a client ID metadata document (REQ-SEC-003). */
export async function resolveClient(pool: Pool, clientId: string, cimd: CimdDeps = {}): Promise<Client> {
  if (!clientId.startsWith("https://")) {
    const { rows } = await pool.query<{ client_name: string; redirect_uris: string[] }>(
      "select client_name, redirect_uris from oauth_clients where client_id = $1",
      [clientId],
    );
    const row = rows[0];
    if (!row) throw new UnknownClient("unknown client");
    return {
      clientId,
      name: row.client_name,
      redirectUris: row.redirect_uris,
      host: null,
      source: "registered",
      tokenEndpointAuthMethod: "none",
    };
  }
  if (!isValidClientIdUrl(clientId)) throw new UnknownClient("unknown client");
  try {
    const m = await fetchClientMetadata(new URL(clientId), cimd);
    return {
      clientId,
      ...(m.name !== undefined ? { name: m.name } : {}),
      ...(m.declaredName !== undefined ? { declaredName: m.declaredName } : {}),
      redirectUris: m.redirectUris,
      host: m.host,
      source: "cimd",
      tokenEndpointAuthMethod: m.tokenEndpointAuthMethod,
    };
  } catch {
    // The reason (private target, size, timeout, bad document) is not shown to the caller.
    throw new UnknownClient("client metadata could not be used");
  }
}
