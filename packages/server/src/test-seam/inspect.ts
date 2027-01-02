// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The inspection hook (REQ-SEC-068 item 6): read-only and content-free. For an item ID or a version ID it reports the class M fields of the version, which
// store holds a row, key or entry for it (each store queried on its own, so a case can tell "absent" from "hidden"), the source snapshot, and the facts of
// the sealed header. Never a title, content, label, key material, wrapped bytes, display name, scope or group name, account name, address or query text.
import type { FastifyInstance } from "fastify";
import type { Pool } from "pg";

export interface InspectDeps {
  /** The seam's owner connection to the item store. */
  pool: Pool;
  /** The seam's owner connection to the keyring database; without it the key stores read as absent. */
  keyring: Pool | undefined;
  /** The content-free audit section (Task 11), present when the seam has the audit log's collaborators. */
  audit?: (id: string) => Promise<unknown>;
}

interface VersionRow {
  id: string;
  item_id: string;
  org_id: string;
  scope_id: string;
  status: string;
  target_scope_id: string | null;
  writer_handle: string;
  agent_client_id: string | null;
  agent_written: boolean | null;
  trust_level: string | null;
  version_number: number | null;
  supersedes: string | null;
  approver_handle: string | null;
  /** Null once the version is erased: the body at once, the data key ID when the key is destroyed. */
  dek_id: string | null;
  body: Buffer | null;
}

export function registerInspect(app: FastifyInstance, d: InspectDeps): void {
  const { pool, keyring, audit } = d;
  app.get("/__test/inspect/:id", async (req) => {
    const id = (req.params as { id: string }).id;
    const row = (
      await pool.query<VersionRow>(
        `select id, item_id, org_id, scope_id, status, target_scope_id, writer_handle, agent_client_id, agent_written, trust_level, version_number, supersedes, approver_handle, dek_id, body
           from item_versions where id = $1 or item_id = $1 order by created_at desc limit 1`,
        [id],
      )
    ).rows[0];
    const versionId = row?.id ?? id;

    const proj = (
      await pool.query<{ embedding: boolean; keyword: boolean }>(
        "select (embedding is not null) as embedding, (tsv is not null and tsv <> ''::tsvector) as keyword from search.entries where version_id = $1",
        [versionId],
      )
    ).rows[0];
    const reads = (await pool.query<{ n: number }>("select count(*)::int as n from readlog.entries where version_id = $1", [versionId])).rows[0]?.n ?? 0;
    const src = (
      await pool.query<{ source_version_id: string; recorded_scope_id: string; via_version_id: string | null; kind: "declared" | "observed" | "chain" | "request" }>(
        "select source_version_id, recorded_scope_id, via_version_id, kind from version_sources where version_id = $1 order by source_version_id, via_version_id nulls first",
        [versionId],
      )
    ).rows;
    const ref = (r: (typeof src)[number]) => ({ versionId: r.source_version_id, recordedScopeId: r.recorded_scope_id, ...(r.via_version_id !== null ? { viaVersionId: r.via_version_id } : {}) });

    // The data key and the key that wraps it, from the keyring database.
    let wrap: { wrap_kind: "person" | "shared"; key_ref: number } | undefined;
    let keyPresent = false;
    if (row && keyring) {
      wrap = (await keyring.query<{ wrap_kind: "person" | "shared"; key_ref: number }>("select wrap_kind, key_ref from item_data_keys where dek_id = $1 order by wrap_id desc limit 1", [row.dek_id])).rows[0];
      if (wrap) {
        keyPresent =
          wrap.wrap_kind === "person"
            ? (await keyring.query("select 1 from person_keys where person_handle = $1 and version = $2", [row.writer_handle, wrap.key_ref])).rowCount === 1
            : (await keyring.query("select 1 from shared_epochs where epoch = $1", [wrap.key_ref])).rowCount === 1;
      }
    }

    // How many wraps the data key has, and how many of them are old: not the wrap of the version's present state (REQ-CRYPT-032 item 4). A transition that
    // stopped before its last step leaves two; the sweep brings it back to one. Content-free: counts only.
    let wraps = 0;
    let oldWraps = 0;
    if (row && keyring) {
      const w = await keyring.query<{ n: string; current: string }>(
        `select count(*) as n,
                count(*) filter (where ($2::text in ('private', 'pending') and wrap_kind = 'person' and writer_handle = $3 and status_class = $2::text
                                         and target_scope_id is not distinct from $4::text)
                                  or ($2::text not in ('private', 'pending') and wrap_kind = 'shared' and scope_id = $5)) as current
           from item_data_keys where dek_id = $1`,
        [row.dek_id, row.status, row.writer_handle, row.target_scope_id, row.scope_id],
      );
      wraps = Number(w.rows[0]?.n ?? 0);
      oldWraps = wraps - Number(w.rows[0]?.current ?? 0);
    }

    return {
      ...(audit ? { audit: await audit(id) } : {}),
      found: row !== undefined,
      fields: row
        ? {
            version_id: row.id,
            item_id: row.item_id,
            org_id: row.org_id,
            scope_id: row.scope_id,
            status: row.status,
            target_scope_id: row.target_scope_id,
            writer_handle: row.writer_handle,
            agent_client_id: row.agent_client_id,
            agent_written: row.agent_written,
            trust_level: row.trust_level,
            version_number: row.version_number,
            supersedes: row.supersedes,
            approver_handle: row.approver_handle,
          }
        : {},
      stores: {
        item_row: row !== undefined,
        ciphertext: (row?.body?.length ?? 0) > 0,
        data_key: wrap !== undefined,
        projection_row: proj !== undefined,
        embedding: proj?.embedding === true,
        keyword_index: proj?.keyword === true,
        read_log_entries: reads,
        wraps,
        old_wraps: oldWraps,
      },
      sources: {
        declared: src.filter((r) => r.kind === "declared").map(ref),
        observed: src.filter((r) => r.kind === "observed").map(ref),
        chain: src.filter((r) => r.kind === "chain").map(ref),
        request: src.filter((r) => r.kind === "request").map(ref),
      },
      sealed:
        row?.body && wrap && row.body.length >= 2
          ? { format: row.body[0], algorithm: row.body[1], dekId: row.dek_id, wrapKind: wrap.wrap_kind, epochOrKeyVersion: Number(wrap.key_ref), keyPresent }
          : null,
    };
  });
}
