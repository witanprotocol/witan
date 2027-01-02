// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The request context (REQ-AUTHZ-043, REQ-TOOL-009, 013). Built once per MCP request after the token verified and before any argument is resolved:
// who is calling (token `sub` and `client_id`, never `clientInfo`), whether this server can decide for them right now, and the readable scope set
// (user AND agent). It then holds one REPEATABLE READ transaction that the tool's own queries run in, with the row-level security settings applied.
import pg, { type Pool, type PoolClient } from "pg";
import { raiseAlert } from "../alerts/raise.js";
import type { Clock } from "../clock.js";
import { KeyServiceUnavailable, type KeyService } from "../crypto/key-service.js";
import { getOrgId } from "../directory/org.js";
import { stewardScopesOf } from "../directory/stewards.js";
import type { Directory } from "../directory/types.js";
import { ensurePrivateScope } from "../items/store.js";
import { sessionLive, type TokenContext } from "../oauth/tokens.js";
import { createPdp, type Pdp } from "./pdp.js";
import { readableScopes, type PepContext, type ReadableScopes, type ScopeInfo } from "./pep.js";
import { ReadAudit, type ReadAuditSink, type ShownVersions } from "../items/read-audit.js";
import { writesPausedUntil } from "../items/read-log.js";
import type { VersionRef } from "./permit.js";

/** The token is fine but this person or agent may not call at all: the user is disabled, the agent is blocked or unknown (HTTP 401, REQ-TOOL-013). */
export class ContextRejected extends Error {}
/** The server cannot decide for anyone right now: the tool answers `unavailable` and returns no item data (REQ-AUTHZ-043). */
export class ContextUnavailable extends Error {
  /** Why, as a class only (never a name, an ID or content): the operator's log carries it, the caller never sees it. The message stays empty. */
  constructor(readonly reason: string = "error") {
    super("");
  }
}

/** The class of a failure for the operator's log: a decision of this module, a database error code, a pool that gave no connection, or `error`. */
export function failureClass(e: unknown): string {
  if (e instanceof ContextUnavailable) return e.reason;
  if (e instanceof KeyServiceUnavailable) return "key_service_unavailable";
  if (e instanceof Error) {
    const code = (e as { code?: unknown }).code;
    if (typeof code === "string" && /^[0-9A-Z]{5}$/.test(code)) return `db_${code}`;
    if (e.message.includes("timeout exceeded when trying to connect")) return "pool_timeout";
  }
  return "error";
}

export interface ContextDeps {
  /** The request pool: the app role, under forced row-level security. */
  pool: Pool;
  directory: Directory;
  keys: Pick<KeyService, "serving">;
  clock: Clock;
  /** Where each request that decrypted a version is recorded (REQ-CRYPT-073). */
  readAudit: ReadAuditSink;
  /** Server-wide health that only some calls need (Tasks 6 and 8 wire them in). Unset means healthy. */
  health?: { embedder?: () => boolean | Promise<boolean>; projection?: () => boolean | Promise<boolean> };
  /** The test build's seam wraps the decision point to inject faults (Task 9). Never set in a release build. */
  wrapPdp?: (pdp: Pdp) => Pdp;
}

export interface Needs {
  /** `brain_remember` and `brain_search`. */
  embedder?: boolean;
  /** `brain_search` only. */
  projection?: boolean;
  /** A call that creates a version: refused while writes are paused after a restore (REQ-SEC-071), decided here, before any named ID is looked up. */
  creates?: boolean;
  /**
   * Work that must finish before the request takes its connection and opens its transaction, and after the checks above, so a rejected or unavailable
   * context is decided first: the embedding of the query or the new note, which may wait behind other embeddings for a long time, and the
   * turn of a search. A failure here is `unavailable` like any other. After it the session, the person and the agent are decided again, in the request's
   * transaction (REQ-TOOL-014 item 5).
   */
  before?: () => Promise<void>;
}

export interface RequestCtx extends PepContext {
  /** The request's transaction. The tool's own queries, including its read log and write inserts, run on it. */
  client: PoolClient;
  readable: ReadableScopes;
  /** The scopes the person stewards now, narrowed to `readable`: what the agent may not read is not in it. */
  stewardScopes: readonly string[];
  /** The settings this request's transaction runs under, for a transition that opens its own transaction as the same person. */
  rlsSettings: Readonly<Record<string, string>>;
  /** Notes every version the request decrypts; the opener takes it. */
  audit: ReadAudit;
  /**
   * Writes the read audit record with what the result shows, and commits the request's transaction, which holds it and the read log entry, so this happens
   * before the result is sent. Then releases the connection. If either fails it throws, and no item data may be sent.
   */
  commit(shown: ShownVersions): Promise<void>;
  /** Rolls back, releases, and records what was decrypted as not shown. Safe to call after `commit`. */
  abort(): Promise<void>;
  /**
   * Work that needs the pool but must not hold a second connection while the request holds its own, and that must survive a rollback (the
   * integrity record): it runs once the request's connection is back in the pool, inside `commit` or `abort`, and never throws.
   */
  afterRelease(job: () => Promise<void>): void;
}

/** The row-level security settings of one request (REQ-AUTHZ-021), as the names and values `set_config` takes. */
export interface RlsSettingsInput {
  person: string;
  ownScope: string;
  readScopes: string[];
  privateReadable: boolean;
  stewardScopes?: string[];
  declassScope?: string;
  /** The hidden versions that this page may see, after its check (`showWithheld`). Every other request sees none. */
  withheldIds?: string[];
}
export function rlsSettingsOf(s: RlsSettingsInput): Record<string, string> {
  return {
    "witan.person": s.person,
    "witan.own_scope": s.ownScope,
    "witan.read_scopes": s.readScopes.join(","),
    "witan.private_scope": s.privateReadable ? s.ownScope : "",
    "witan.steward_scopes": (s.stewardScopes ?? []).join(","),
    "witan.declass_scope": s.declassScope ?? "",
    "witan.withheld_ids": (s.withheldIds ?? []).join(","),
  };
}

/** The row-level security settings of this request, in the current transaction only (REQ-AUTHZ-021). */
export async function applyRlsSettings(client: Pick<PoolClient, "query">, s: RlsSettingsInput): Promise<void> {
  const v = rlsSettingsOf(s);
  await client.query(
    `select set_config('witan.person', $1, true), set_config('witan.own_scope', $2, true),
            set_config('witan.read_scopes', $3, true), set_config('witan.private_scope', $4, true),
            set_config('witan.steward_scopes', $5, true), set_config('witan.declass_scope', $6, true),
            set_config('witan.withheld_ids', $7, true)`,
    [v["witan.person"], v["witan.own_scope"], v["witan.read_scopes"], v["witan.private_scope"], v["witan.steward_scopes"], v["witan.declass_scope"], v["witan.withheld_ids"]],
  );
}

/** Opens the rows of these hidden versions to the current transaction. Only after a check that the caller may act on each of them (REQ-SEC-082). */
export async function showWithheld(client: Pick<PoolClient, "query">, ids: readonly string[]): Promise<void> {
  await client.query("select set_config('witan.withheld_ids', $1, true)", [ids.join(",")]);
}

export async function privateScopeOf(pool: Pool, orgId: string, handle: string): Promise<string> {
  const found = await pool.query<{ id: string }>("select id from scopes where owner_handle = $1", [handle]);
  if (found.rows[0]) return found.rows[0].id;
  const c = await pool.connect();
  // A connection that failed on the client side (a query timeout, a dropped socket) may still have a transaction open on the server: it is destroyed,
  // not handed to the next request. A refusal by the server itself leaves it sound.
  let unsound: Error | undefined;
  try {
    await c.query("begin");
    await c.query("select set_config('witan.person', $1, true)", [handle]);
    const id = await ensurePrivateScope(c, orgId, handle);
    await c.query("commit");
    return id;
  } catch (e) {
    if (!(e instanceof pg.DatabaseError)) unsound = e instanceof Error ? e : new Error("query failed");
    await c.query("rollback").catch((r: unknown) => {
      unsound ??= r instanceof Error ? r : new Error("rollback failed");
    });
    throw e;
  } finally {
    c.release(unsound);
  }
}

/**
 * Ends a request's transaction and gives its connection back. At a commit the read audit record is the transaction's last statement: one durable commit, no
 * second connection. When the record or the commit fails this throws, and the caller sends no item data. A request that did not commit then leaves a record
 * that says nothing was shown, on a connection of its own (a request never holds two); if that fails too, the sink has told the operator.
 */
export async function endRequest(client: PoolClient, sql: "commit" | "rollback", audit: ReadAudit, shown: ShownVersions): Promise<void> {
  let failure: unknown;
  let end = sql;
  if (sql === "commit") {
    try {
      await audit.write(shown, client);
    } catch (e) {
      failure = e;
      end = "rollback";
    }
  }
  let unsound: Error | undefined;
  try {
    const { command } = await client.query(end);
    // PostgreSQL answers the commit of a transaction in which a statement failed with a rollback and no error: the record would be gone.
    if (end === "commit" && command !== "COMMIT") throw new Error("the commit was answered with a rollback");
  } catch (e) {
    // The commit or rollback did not finish: the connection may still be inside the transaction, so it is destroyed instead of returned.
    unsound = e instanceof Error ? e : new Error("query failed");
    failure ??= unsound;
  }
  client.release(unsound);
  if (end === "commit" && !unsound) return;
  await audit.writeNotShown().catch(() => undefined);
  if (failure !== undefined) throw failure;
}

export async function establishContext(deps: ContextDeps, token: TokenContext, needs: Needs = {}): Promise<RequestCtx> {
  const { pool, directory, keys, clock } = deps;
  let orgId: string;
  let privateScopeId: string;
  let agentRef: string;
  /** Decides whether this person and this agent may call at all; returns the agent's entry in the registry. */
  const admit = async (db: Pool | PoolClient): Promise<string> => {
    if ((await directory.facts(token.handle, db)).status !== "active") throw new ContextRejected();
    const agent = await db.query<{ status: string; ref: string }>("select status, ref from agents where client_id = $1 and org_id = $2", [token.clientId, orgId]);
    if (agent.rows[0] === undefined || agent.rows[0].status === "blocked") throw new ContextRejected();
    return agent.rows[0].ref;
  };
  try {
    orgId = await getOrgId(pool);
    if (token.orgId !== orgId) throw new ContextRejected();
    agentRef = await admit(pool);
    if (!keys.serving()) throw new ContextUnavailable("key_service");
    if (needs.embedder && deps.health?.embedder && !(await deps.health.embedder())) throw new ContextUnavailable("embedder");
    if (needs.projection && deps.health?.projection && !(await deps.health.projection())) throw new ContextUnavailable("projection");
    if (needs.creates && (await writesPausedUntil(pool, clock)) !== null) throw new ContextUnavailable("write_pause");
    privateScopeId = await privateScopeOf(pool, orgId, token.handle);
    await needs.before?.();
  } catch (e) {
    if (e instanceof ContextRejected) throw e;
    throw e instanceof ContextUnavailable ? e : new ContextUnavailable(failureClass(e));
  }

  let client: PoolClient;
  try {
    client = await pool.connect();
  } catch (e) {
    throw new ContextUnavailable(failureClass(e));
  }
  let open = true;
  const later: Array<() => Promise<void>> = [];
  const audit = new ReadAudit(deps.readAudit, { person: token.handle, agent: { ref: agentRef, clientId: token.clientId }, session: token.sessionId });
  const finish = async (sql: "commit" | "rollback", shown: ShownVersions = null): Promise<void> => {
    if (!open) return;
    open = false;
    try {
      await endRequest(client, sql, audit, shown);
    } finally {
      for (const job of later.splice(0)) await job().catch(() => undefined);
    }
  };
  try {
    await client.query("begin isolation level repeatable read");
    // The call waited: decide again, in the snapshot everything below is read from.
    if (needs.before) {
      if (!(await sessionLive(client, token.sessionId, clock.now()))) throw new ContextRejected();
      await admit(client);
    }
    const basePdp = createPdp({ db: client, directory, orgId, onBadState: (id) => raiseAlert({ pool: deps.pool, clock: deps.clock }, { kind: "status_scope", subject: { type: "item", operatorRef: id } }) });
    const pdp = deps.wrapPdp ? deps.wrapPdp(basePdp) : basePdp;
    if (!(await pdp.health())) throw new ContextUnavailable("decision_point");
    const ctx: PepContext = {
      pdp,
      org: orgId,
      person: token.handle,
      agent: token.clientId,
      session: token.sessionId,
      privateScopeId,
      snapshotAt: clock.now(),
      async scopeInfo(ids) {
        const out = new Map<string, ScopeInfo>();
        if (ids.length === 0) return out;
        const { rows } = await client.query<{ id: string; org_id: string; kind: ScopeInfo["kind"] }>("select id, org_id, kind from scopes where id = any ($1::text[])", [ids]);
        for (const r of rows) out.set(r.id, { orgId: r.org_id, kind: r.kind });
        return out;
      },
      async versionRefs(ids) {
        if (ids.length === 0) return [];
        const { rows } = await client.query<{ id: string; scope_id: string; status: string; writer_handle: string; target_scope_id: string | null }>(
          "select id, scope_id, status, writer_handle, target_scope_id from item_versions where id = any ($1::text[])",
          [ids],
        );
        return rows.map((r): VersionRef => ({ id: r.id, scopeId: r.scope_id, status: r.status, writerHandle: r.writer_handle, targetScopeId: r.target_scope_id }));
      },
    };
    const readable = await readableScopes(ctx);
    // The scopes this person stewards now, from live facts, narrowed to what the user AND the agent may read: a steward's agent that may not read the
    // target scope sees none of its pending versions (Kai PI9). `witan.declass_scope` is never set here (Kai PI11).
    const readableSet = new Set(readable.scopeIds);
    const stewardScopes = (await stewardScopesOf(client, token.handle, orgId)).filter((id) => readableSet.has(id));
    const settings: RlsSettingsInput = { person: token.handle, ownScope: privateScopeId, readScopes: readable.scopeIds, privateReadable: readable.privateReadable, stewardScopes };
    await applyRlsSettings(client, settings);
    return { ...ctx, client, readable, stewardScopes, rlsSettings: rlsSettingsOf(settings), audit, commit: (shown) => finish("commit", shown), abort: () => finish("rollback"), afterRelease: (job) => void later.push(job) };
  } catch (e) {
    await finish("rollback").catch(() => undefined);
    throw e instanceof ContextRejected || e instanceof ContextUnavailable ? e : new ContextUnavailable(failureClass(e));
  }
}
