// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import type { Pool } from "pg";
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
