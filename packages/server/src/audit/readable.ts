// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import type { Pool, PoolClient } from "pg";
import { applyRlsSettings } from "../authz/context.js";
import { createPdp, type EvaluationRequest, type RequestContext } from "../authz/pdp.js";
import { MAX_SEARCH_PAGES, strictDecisions } from "../authz/pep.js";
import type { Clock } from "../clock.js";
import type { Directory } from "../directory/types.js";

/** The decision point could not decide, or answered in a shape this module does not accept. The audit view then shows nothing, never an unfiltered entry. */
export class ReadabilityUnavailable extends Error {
  constructor() {
    super("");
  }
}

export interface ReadabilityDeps {
  pool: Pick<Pool, "connect">;
  directory: Directory;
  orgId: string;
  clock: Pick<Clock, "now">;
}

export interface ReadabilityOracle {
  /** Decides, for the references of one page, which versions and scopes the viewer may read now. Throws `ReadabilityUnavailable`. */
  prepare(refs: ReadonlyArray<{ type: string; id: string }>): Promise<void>;
  /** A version or scope the viewer may read; false for anything not prepared (fail closed). */
  canRead(ref: { type: "version" | "scope"; id: string }): boolean;
  /** A version the viewer may read now and wrote; false for anything not prepared. */
  isOwn(id: string): boolean;
  /** A version in a group or org scope that the viewer may read, also one that is hidden or gone; false for anything not prepared. */
  inReadableScope(id: string): boolean;
}

const asRecord = (v: unknown): Record<string, unknown> | null => (typeof v === "object" && v !== null && !Array.isArray(v) ? (v as Record<string, unknown>) : null);

/**
 * The readability of references for one viewing human, as that human (REQ-AUD-051, REQ-AUTHZ-021, 030): the user half of the decision point only, no
 * agent. A version is readable if the viewer may read it now: published or superseded in a scope the viewer reads, or the viewer's own private, pending or superseded version.
 * A withheld, erased or deleted version is never readable, and a version that does not exist reads the same as one that is hidden. The
 * database session carries the viewer's row-level security settings, so a row the viewer may not read is not even returned, and the decision point's
 * own answer is then required on top of it. Built for one page request and thrown away: nothing is cached across requests (stale permission).
 */
export function createReadabilityOracle(deps: ReadabilityDeps, viewer: string): ReadabilityOracle {
  const scopes = new Set<string>();
  const versions = new Set<string>();
  const written = new Set<string>();
  const inReadable = new Set<string>();

  async function readableScopeIds(pdp: ReturnType<typeof createPdp>, context: RequestContext): Promise<string[]> {
    const out: string[] = [];
    let token: string | undefined;
    for (let page = 0; page < MAX_SEARCH_PAGES; page++) {
      const resp = asRecord(
        await pdp.searchResources({ subject: { type: "user", id: viewer }, action: { name: "read" }, resource: { type: "scope" }, context, ...(token ? { page: { token } } : {}) }),
      );
      const results = resp?.["results"];
      if (!Array.isArray(results)) throw new ReadabilityUnavailable();
      for (const r of results) {
        const rec = asRecord(r);
        if (!rec || rec["type"] !== "scope" || typeof rec["id"] !== "string") throw new ReadabilityUnavailable();
        out.push(rec["id"]);
      }
      const next = asRecord(resp?.["page"])?.["next_token"];
      if (next === undefined) return out;
      if (typeof next !== "string") throw new ReadabilityUnavailable();
      token = next;
    }
    throw new ReadabilityUnavailable();
  }

  async function decide(pdp: ReturnType<typeof createPdp>, context: RequestContext, rep: { id: string; scope_id: string; status: string; writer_handle: string; target_scope_id: string | null }): Promise<boolean> {
    const properties: EvaluationRequest["resource"]["properties"] = {
      scope: rep.scope_id,
      status: rep.status,
      writer: rep.writer_handle,
      ...(rep.target_scope_id ? { target_scope: rep.target_scope_id } : {}),
    };
    const resp = await pdp.evaluations({
      evaluations: [{ subject: { type: "user", id: viewer }, action: { name: "read" }, resource: { type: "item", id: rep.id, properties }, context }],
      options: { evaluations_semantic: "deny_on_first_deny" },
    });
    const d = strictDecisions(resp, 1);
    if (!d) throw new ReadabilityUnavailable();
    return d[0] === true;
  }

  async function run(client: PoolClient, versionIds: string[]): Promise<void> {
    const own = await client.query<{ id: string }>("select id from scopes where org_id = $1 and kind = 'private' and owner_handle = $2", [deps.orgId, viewer]);
    const ownScope = own.rows[0]?.id ?? "";
    const context: RequestContext = { org: deps.orgId, session: "audit-view", freshness: deps.clock.now().toISOString(), private_scope: ownScope };
    const pdp = createPdp({ db: client, directory: deps.directory, orgId: deps.orgId });
    const readable = await readableScopeIds(pdp, context);
    for (const id of readable) scopes.add(id);
    if (versionIds.length === 0) return;
    const kinds = readable.length > 0 ? (await client.query<{ id: string; kind: string }>("select id, kind from scopes where id = any($1::text[])", [readable])).rows : [];
    await applyRlsSettings(client, { person: viewer, ownScope, readScopes: kinds.filter((s) => s.kind !== "private").map((s) => s.id), privateReadable: ownScope !== "" });
    const rows = (
      await client.query<{ id: string; scope_id: string; status: string; writer_handle: string; target_scope_id: string | null }>(
        "select id, scope_id, status, writer_handle, target_scope_id from item_versions where id = any($1::text[])",
        [versionIds],
      )
    ).rows;
    const placed = await client.query<{ id: string }>("select witan_versions_in_readable($1::text[]) as id", [versionIds]);
    for (const r of placed.rows) inReadable.add(r.id);
    // The decision depends on the scope and the status only (the user half ignores the rest), so one evaluation answers every version alike.
    const decided = new Map<string, boolean>();
    for (const r of rows) {
      const key = `${r.scope_id}\u0000${r.status}\u0000${r.target_scope_id ?? ""}`;
      let ok = decided.get(key);
      if (ok === undefined) {
        ok = await decide(pdp, context, r);
        decided.set(key, ok);
      }
      if (ok) versions.add(r.id);
      if (ok && r.writer_handle === viewer) written.add(r.id);
    }
  }

  return {
    async prepare(refs) {
      if (refs.length === 0) return;
      const versionIds = [...new Set(refs.filter((r) => r.type === "version").map((r) => r.id))];
      let client: PoolClient | undefined;
      let broken = false;
      try {
        client = await deps.pool.connect();
        await client.query("begin isolation level repeatable read read only");
        await run(client, versionIds);
        await client.query("commit");
      } catch (e) {
        broken = true;
        await client?.query("rollback").then(() => (broken = false)).catch(() => undefined);
        throw e instanceof ReadabilityUnavailable ? e : new ReadabilityUnavailable();
      } finally {
        client?.release(broken);
      }
    },
    canRead(ref) {
      return ref.type === "scope" ? scopes.has(ref.id) : versions.has(ref.id);
    },
    isOwn: (id) => written.has(id),
    inReadableScope: (id) => inReadable.has(id),
  };
}
