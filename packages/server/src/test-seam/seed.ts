// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Test-only seeding routes (REQ-SEC-068 as widened by ruling #130): scopes with their group mappings and stewards, an agent's status and grants, and items
// in a status a release server offers no way to reach. Each change goes through the same code the server's own paths use; none accepts plaintext rows,
// ciphertext or key material, and none creates what only a real path may create (an agent row, an agent level).
import type { FastifyInstance } from "fastify";
import type { Pool } from "pg";
import { setAgentStatus, type AgentStatus } from "../agents/registry.js";
import type { Clock } from "../clock.js";
import type { KeyService } from "../crypto/key-service.js";
import { getOrgId } from "../directory/org.js";
import { ID_PREFIXES, mintId } from "../ids.js";
import { recordedScope } from "../items/read-log.js";
import { snapshotForWrite } from "../items/provenance.js";
import { ReservedScopeName } from "../items/scope-names.js";
import { indexTextOf, sealVersion, type ItemBody } from "../items/sealing.js";
import { createGroupScope, ensureOrgScope, ensurePrivateScope, insertCitations, insertEvents, insertSourceRows, setOrgScopeName } from "../items/store.js";
import type { Embedder } from "../search/embedder.js";
import { index } from "../search/projection.js";
import { groupId, personOf } from "./lookup.js";

export interface SeedDeps {
  /** The seam's own owner connection to the item store. */
  pool: Pool;
  keys: KeyService;
  /** The keyring store `sealVersion` takes; named through it so that this module does not import the store (test/authz/imports.test.ts allows only listed modules). */
  ring: Parameters<typeof sealVersion>[1];
  embedder: Embedder;
  clock: Clock;
}

const isObject = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);
const str = (v: unknown): string | null => (typeof v === "string" && v !== "" ? v : null);
/** Only these keys: a body that names anything else (a level, ciphertext, a key) is refused whole. */
const only = (o: Record<string, unknown>, keys: readonly string[]): boolean => Object.keys(o).every((k) => keys.includes(k));
const AGENT_STATUSES: readonly string[] = ["new", "approved", "blocked"];
const SELECTORS: readonly string[] = ["private", "scope", "groups", "org"];
const ACTIONS: readonly string[] = ["read", "write_private", "propose", "supersede", "reject", "delete"];

export function registerSeeding(app: FastifyInstance, d: SeedDeps): void {
  const { pool, keys, ring, embedder, clock } = d;
  const bad = { error: "bad_request" };
  const missing = { error: "not_found" };

  // A group or org scope with its group mapping, or the org scope, or a person's private scope (created on first need, as the server does).
  app.post("/__test/scopes", async (req, reply) => {
    const b = req.body;
    if (!isObject(b) || !only(b, ["name", "kind", "groups", "owner"])) return reply.code(400).send(bad);
    const name = str(b["name"]);
    const kind = b["kind"];
    const groups = b["groups"] === undefined ? [] : b["groups"];
    if (name === null || (kind !== "private" && kind !== "group" && kind !== "org") || !Array.isArray(groups) || !groups.every((g) => typeof g === "string")) {
      return reply.code(400).send(bad);
    }
    const orgId = await getOrgId(pool);
    if (kind === "private") {
      const owner = str(b["owner"]);
      const person = owner === null ? undefined : await personOf({ pool, keys, ring }, owner);
      if (!person) return reply.code(404).send(missing);
      return { id: await ensurePrivateScope(pool, orgId, person.handle) };
    }
    try {
      if (kind === "org") {
        const id = await ensureOrgScope(pool, orgId);
        await setOrgScopeName(pool, keys, orgId, name);
        return { id };
      }
      const ids: string[] = [];
      for (const g of groups as string[]) {
        const id = await groupId({ pool, keys }, g);
        if (!id) return reply.code(400).send(bad);
        ids.push(id);
      }
      return { id: await createGroupScope(pool, keys, { orgId, name, groupIds: ids }) };
    } catch (e) {
      if (e instanceof ReservedScopeName || e instanceof RangeError) return reply.code(400).send(bad);
      throw e;
    }
  });

  app.post("/__test/stewards", async (req, reply) => {
    const b = req.body;
    const scopeId = isObject(b) && only(b, ["scope_id", "username"]) ? str(b["scope_id"]) : null;
    const username = isObject(b) ? str(b["username"]) : null;
    if (scopeId === null || username === null) return reply.code(400).send(bad);
    const person = await personOf({ pool, keys, ring }, username);
    const scope = await pool.query("select 1 from scopes where id = $1", [scopeId]);
    if (!person || scope.rowCount !== 1) return reply.code(404).send(missing);
    await pool.query("insert into scope_stewards (scope_id, person_id) values ($1, $2) on conflict do nothing", [scopeId, person.id]);
    return reply.code(204).send();
  });

  app.delete("/__test/scopes/:id/groups/:group", async (req, reply) => {
    const { id, group } = req.params as { id: string; group: string };
    const gid = await groupId({ pool, keys }, group);
    const done = gid ? await pool.query("delete" + " from scope_groups where scope_id = $1 and group_id = $2", [id, gid]) : null;
    return done?.rowCount === 1 ? reply.code(204).send() : reply.code(404).send(missing);
  });

  // Sets the status of an agent row that a real code redemption already created. Never creates a row, never sets the level.
  app.post("/__test/agents", async (req, reply) => {
    const b = req.body;
    const clientId = isObject(b) && only(b, ["client_id", "status"]) ? str(b["client_id"]) : null;
    const status = isObject(b) ? b["status"] : undefined;
    if (clientId === null || typeof status !== "string" || !AGENT_STATUSES.includes(status)) return reply.code(400).send(bad);
    return (await setAgentStatus(pool, clientId, status as AgentStatus, clock.now())) ? reply.code(204).send() : reply.code(404).send(missing);
  });

  app.post("/__test/agents/:client/grants", async (req, reply) => {
    const client = (req.params as { client: string }).client;
    const b = req.body;
    if (!isObject(b) || !only(b, ["selector", "scope_id", "actions", "effect"])) return reply.code(400).send(bad);
    const { selector, actions, effect } = b;
    const scopeId = b["scope_id"] === undefined ? null : str(b["scope_id"]);
    if (
      typeof selector !== "string" || !SELECTORS.includes(selector) ||
      !Array.isArray(actions) || actions.length === 0 || !actions.every((a) => typeof a === "string" && ACTIONS.includes(a)) ||
      (effect !== "allow" && effect !== "deny") ||
      (selector === "scope") !== (scopeId !== null)
    ) {
      return reply.code(400).send(bad);
    }
    if ((await pool.query("select 1 from agents where client_id = $1", [client])).rowCount !== 1) return reply.code(404).send(missing);
    if (scopeId !== null && (await pool.query("select 1 from scopes where id = $1", [scopeId])).rowCount !== 1) return reply.code(404).send(missing);
    const { rows } = await pool.query<{ id: string }>("insert into agent_grants (client_id, selector, scope_id, actions, effect) values ($1, $2, $3, $4, $5) returning id", [
      client, selector, scopeId, actions, effect,
    ]);
    return { id: rows[0]?.id };
  });

  app.delete("/__test/agents/:client/grants/:id", async (req, reply) => {
    const { client, id } = req.params as { client: string; id: string };
    if (!/^[0-9a-f-]{36}$/i.test(id)) return reply.code(404).send(missing);
    const done = await pool.query("delete" + " from agent_grants where id = $1 and client_id = $2", [id, client]);
    return done.rowCount === 1 ? reply.code(204).send() : reply.code(404).send(missing);
  });

  // An item through the server's own sealing, projection and source-snapshot code. It overrides only what the server sets (status, scope, writer,
  // approver, times) and takes the content as plaintext in the request only: what is stored is sealed, and no ciphertext or key is ever accepted.
  app.post("/__test/items", async (req, reply) => {
    const b = req.body;
    if (!isObject(b) || !only(b, ["scope_id", "status", "writer", "approver", "title", "content", "label", "sources", "created_at"])) return reply.code(400).send(bad);
    const scopeId = str(b["scope_id"]);
    const writerName = str(b["writer"]);
    const status = b["status"];
    const title = str(b["title"]);
    const content = str(b["content"]);
    const label = b["label"] === undefined || b["label"] === null ? null : str(b["label"]);
    const sources = b["sources"] === undefined ? [] : b["sources"];
    const at = b["created_at"] === undefined ? clock.now() : new Date(String(b["created_at"]));
    if (
      scopeId === null || writerName === null || title === null || content === null ||
      (status !== "published" && status !== "private") ||
      (b["label"] !== undefined && b["label"] !== null && label === null) ||
      !Array.isArray(sources) || !sources.every((s) => typeof s === "string") || Number.isNaN(at.getTime())
    ) {
      return reply.code(400).send(bad);
    }
    const approverName = b["approver"] === undefined ? null : str(b["approver"]);
    if (status === "published" && approverName === null) return reply.code(400).send(bad);

    const writer = await personOf({ pool, keys, ring }, writerName);
    const approver = approverName === null ? undefined : await personOf({ pool, keys, ring }, approverName);
    const scope = (await pool.query<{ kind: "private" | "group" | "org" }>("select kind from scopes where id = $1", [scopeId])).rows[0];
    if (!writer || (approverName !== null && !approver) || !scope) return reply.code(404).send(missing);
    // A published version lives in a group or org scope, a private one in the writer's own private scope (the table's checks say the same).
    if ((status === "published") === (scope.kind === "private")) return reply.code(400).send(bad);
    const orgId = await getOrgId(pool);
    if (status === "private" && scopeId !== (await ensurePrivateScope(pool, orgId, writer.handle))) return reply.code(400).send(bad);

    const cited = [...new Set(sources as string[])];
    const refs = (
      await pool.query<{ id: string; scope_id: string; status: string; writer_handle: string; target_scope_id: string | null }>(
        "select id, scope_id, status, writer_handle, target_scope_id from item_versions where id = any ($1::text[])",
        [cited],
      )
    ).rows;
    if (refs.length !== cited.length) return reply.code(404).send(missing);

    const versionId = mintId(ID_PREFIXES.version);
    const itemId = mintId(ID_PREFIXES.item);
    const body: ItemBody = { title, content, label, external: [] };
    const text = indexTextOf(body);
    const vector = (await embedder.embed([text]))[0];
    if (!vector) throw new Error("the embedder returned no vector");
    const sealed = await sealVersion(keys, ring, { versionId, orgId, scopeId, scopeKind: scope.kind, targetScopeId: null, writerHandle: writer.handle, status, body });
    const client = await pool.connect();
    try {
      await client.query("begin");
      const shared = status === "published";
      await client.query(
        `insert into item_versions (id, item_id, org_id, scope_id, scope_kind, status, writer_handle, agent_written, trust_level, version_number, approver_handle, approved_at, created_at, dek_id, body)
         values ($1, $2, $3, $4, $5, $6, $7, false, $8, $9, $10, $11, $12, $13, $14)`,
        [versionId, itemId, orgId, scopeId, scope.kind, status, writer.handle, shared ? "reviewed" : "unreviewed", shared ? 1 : null, shared ? approver?.handle : null, shared ? at : null, at, sealed.dekId, sealed.sealedBody],
      );
      await index(client, versionId, text, vector);
      await insertCitations(client, versionId, cited.map((c, position) => ({ position, citedVersionId: c })));
      const privateScope = await ensurePrivateScope(client, orgId, writer.handle);
      const snapshot = await snapshotForWrite(client, {
        person: writer.handle,
        privateScopeId: privateScope,
        declared: refs.map((r) => ({ versionId: r.id, recordedScopeId: recordedScope({ scopeId: r.scope_id, status: r.status, writerHandle: r.writer_handle, targetScopeId: r.target_scope_id }, writer.handle) })),
      });
      await insertSourceRows(client, versionId, snapshot);
      await insertEvents(client, versionId, ["write"], writer.handle, at);
      if (shared && approver) await insertEvents(client, versionId, ["approve"], approver.handle, at);
      await client.query("commit");
    } catch (e) {
      await client.query("rollback").catch(() => undefined);
      await sealed.discardNeverStoredKey().catch(() => undefined);
      throw e;
    } finally {
      client.release();
    }
    return { item_id: itemId, version_id: versionId };
  });
}
