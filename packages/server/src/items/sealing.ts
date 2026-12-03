// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The only module that decrypts item-store data. Task 3 holds the scope names; Task 5 adds `sealVersion` and `openVersions`.
import type { Pool, PoolClient } from "pg";
import { open, seal, sealedKeyId as sealedKeyIdOf } from "../crypto/aead.js";
import { aad } from "../crypto/encoding.js";
import type { KeyService } from "../crypto/key-service.js";

type Db = Pick<Pool | PoolClient, "query">;

const scopeKeyId = (orgKeyVersion: number): string => `scope-meta_${orgKeyVersion}`;
const scopeAad = (orgId: string, scopeId: string, orgKeyVersion: number): Buffer =>
  aad("scope", { org_id: orgId, scope_id: scopeId, field: "name", org_key_version: orgKeyVersion });

/** A group or org scope name, sealed under the scope metadata key (REQ-CRYPT-124). The org key version rides in the sealed value's key ID. */
export function sealScopeName(keys: KeyService, scopeId: string, name: string): Buffer {
  const v = keys.orgKeyVersion;
  return seal(keys.scopeMetadataKey(v), scopeKeyId(v), Buffer.from(name, "utf8"), scopeAad(keys.currentOrgId, scopeId, v));
}

/**
 * Opens the names of the given scopes: org and group scopes only (a private scope's name is the fixed `Private`, built by the caller).
 * Callers pass only the scope references REQ-ITEM-013 lets this caller see. A name that fails to open is left out of the map, and the
 * caller treats that as an integrity failure of the version (REQ-AUTHZ-043).
 */
export async function openScopeNames(keys: KeyService, db: Db, scopeIds: readonly string[]): Promise<Map<string, string | undefined>> {
  const out = new Map<string, string | undefined>();
  if (scopeIds.length === 0) return out;
  const { rows } = await db.query<{ id: string; kind: string; sealed_name: Buffer | null }>(
    "select id, kind, sealed_name from scopes where id = any($1::text[]) and kind <> 'private'",
    [[...scopeIds]],
  );
  for (const r of rows) {
    if (r.sealed_name === null) {
      out.set(r.id, r.kind === "org" ? "Organisation" : undefined);
      continue;
    }
    try {
      const v = Number(/^scope-meta_(\d+)$/.exec(sealedKeyIdOf(r.sealed_name))?.[1]);
      out.set(r.id, open(keys.scopeMetadataKey(v), r.sealed_name, scopeAad(keys.currentOrgId, r.id, v), scopeKeyId(v)).toString("utf8"));
    } catch {
      out.set(r.id, undefined);
    }
  }
  return out;
}
