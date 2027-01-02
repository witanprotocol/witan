// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The tool test environment (Task 7): the search environment plus tool dependencies, a way to call a tool as a person through an agent, and an HTTP
// app that serves the real /mcp endpoint with a fake token service (the OAuth layer has its own tests).
import { settleAllAlerts } from "../../src/alerts/raise.js";
import { randomBytes } from "node:crypto";
import type { FastifyInstance } from "fastify";
import { createSessions } from "../../src/auth/sessions.js";
import type { Pool } from "pg";
import { createPool, createTransitionPool } from "../../src/db/pool.js";
import { runtimeConfig } from "../../src/db/roles.js";
import { createReadAuditSink } from "../../src/items/read-audit.js";
import type { ToolLimits } from "../../src/config.js";
import type { TransitionStep } from "../../src/items/transition.js";
import type { Pdp } from "../../src/authz/pdp.js";
import type { PersonHandle } from "../../src/directory/types.js";
import { buildApp } from "../../src/http/app.js";
import { InvalidToken, type TokenContext, type TokenService } from "../../src/oauth/tokens.js";
import { ready } from "../../src/search/projection.js";
import { brainDelete } from "../../src/tools/delete.js";
import { SearchQueue } from "../../src/search/queue.js";
import { brainGet } from "../../src/tools/get.js";
import { brainListPending } from "../../src/tools/list-pending.js";
import { brainListScopes } from "../../src/tools/list-scopes.js";
import { brainPropose } from "../../src/tools/propose.js";
import { brainReject } from "../../src/tools/reject.js";
import { brainRemember } from "../../src/tools/remember.js";
import type { ToolOutcome } from "../../src/tools/result.js";
import { brainSearch } from "../../src/tools/search.js";
import { brainSupersede } from "../../src/tools/supersede.js";
import { brainWithdraw } from "../../src/tools/withdraw.js";
import type { ToolName } from "../../src/tools/schemas.js";
import type { ToolDeps } from "../../src/tools/shared.js";
import { sealScopeName } from "../../src/items/sealing.js";
import { addAgent, addGrant } from "./authz.js";
import { startSearchEnv, type SearchEnv } from "./search.js";

/** The session of every token that `token()` and `bearer()` make. */
export const SESSION = "00000000-0000-4000-8000-000000000001";

export const LABELS = [
  { name: "Public", rank: 0 },
  { name: "Confidential", rank: 2 },
];

const RUN: Record<ToolName, (d: ToolDeps, t: TokenContext, args: unknown) => Promise<ToolOutcome>> = {
  brain_remember: brainRemember,
  brain_search: brainSearch,
  brain_get: brainGet,
  brain_propose: brainPropose,
  brain_withdraw: brainWithdraw,
  brain_list_scopes: brainListScopes,
  brain_list_pending: brainListPending,
  brain_reject: brainReject,
  brain_supersede: brainSupersede,
  brain_delete: brainDelete,
};

export interface Who {
  person: string;
  agent?: string;
  wrapPdp?: (pdp: Pdp) => Pdp;
  /** Wraps the keyring the tool reads wraps from (a fake that misses once, for the read-overlap cases). */
  wrapRing?: (ring: ToolDeps["ring"]) => ToolDeps["ring"];
}

/** A parsed JSON-RPC body, read by property in tests; the shape is asserted where it matters. */
// eslint-disable-next-line @typescript-eslint/no-explicit-any
export type Loose = any;

export interface Http {
  app: FastifyInstance;
  /** A bearer string the fake token service maps to this person and agent. */
  bearer(person: string, agent?: string): string;
  /** A raw JSON-RPC call on /mcp (2026-07-28). */
  rpc(method: string, params: Record<string, unknown>, bearer?: string): Promise<{ status: number; headers: Record<string, unknown>; body: string; json: () => Loose }>;
  /** `tools/call` and the `result` of the response. */
  call(name: string, args: unknown, bearer: string): Promise<{ status: number; headers: Record<string, unknown>; result: Loose; raw: string }>;
  close(): Promise<void>;
}

export interface ToolEnv extends SearchEnv {
  /** What the server logged (the content-free operator log). */
  logs: string[];
  /** The statements the change check ran on its own pool (`ToolDeps.changePool`), so a test can see that the main pool was not used for it. */
  changeQueries: string[];
  /** Called at the named points of a version transition (propose, approve, reject). Default: nothing. */
  transitionStep: { current: ((name: TransitionStep) => void | Promise<void>) | undefined };
  /** The audit append path of the tools that may write a record (`brain_withdraw`, `brain_reject`); set by the environments that start one. */
  audit: { current: ToolDeps["audit"] };
  /** Where the tools read display names; unset, no result carries one. */
  accounts: { current: ToolDeps["accounts"] };
  depsFor(wrapPdp?: (pdp: Pdp) => Pdp, wrapRing?: Who["wrapRing"]): ToolDeps;
  token(person: string, agent?: string): TokenContext;
  call(tool: ToolName, args: unknown, who: Who): Promise<ToolOutcome>;
  http(toolLimits?: ToolLimits, over?: Partial<ToolDeps>, tokenService?: TokenService): Promise<Http>;
  /** Declared item citations of a seeded version, at positions 0, 1, ... */
  cite(versionId: string, cited: string[]): Promise<void>;
  /** One `version_sources` row of a seeded version (owner pool). */
  source(versionId: string, sourceId: string, kind: "declared" | "observed" | "chain" | "request", recordedScope: string, via?: string): Promise<void>;
  /**
   * `id` was built on `source`, with the rows a real write stores (REQ-SEC-059): one direct row, and a chain row for all that `source` itself names, through what `source`
   * has it from, or through `source`. Not what was recorded in a private place or is a direct source of `id` in the same scope. So the sources of `source` must be there
   * first. Not for a source in the writer's own private place: a real write makes the direct sources of such a note direct ones of `id`.
   */
  builtOn(id: string, source: string, kind?: "declared" | "observed" | "request"): Promise<string>;
  /** Empties the item store, the projection and the read log, and marks the projection ready. */
  reset(): Promise<void>;
}

const META = {
  "io.modelcontextprotocol/protocolVersion": "2026-07-28",
  "io.modelcontextprotocol/clientInfo": { name: "t", version: "0" },
  "io.modelcontextprotocol/clientCapabilities": {},
};

export async function startToolEnv(): Promise<ToolEnv> {
  const e = await startSearchEnv();
  await addAgent(e.k.db.pool, e.w.orgId, "ag-blocked", "blocked");
  const pool = e.k.db.pool;
  // One live session stands behind every token of this environment: a call that waited looks at it again.
  await pool.query("insert into oauth_sessions (id, person_id, client_id, created_at, sid_hash, expires_at) select $1, id, 'ag-all', now(), 'test', 'infinity' from persons where person_handle = $2", [SESSION, e.w.bob]);
  // Names of the group and org scopes, sealed as setup and the admin page seal them (REQ-CRYPT-124).
  for (const [id, name] of [[e.w.scopes.fin, "Finance"], [e.w.scopes.other, "People"], [e.w.scopes.org, "Acme"]] as const) {
    await pool.query("update scopes set sealed_name = $2 where id = $1", [id, sealScopeName(e.k.keys, id, name)]);
  }
  // `ag-wonly` may write privately and propose, but may not read `private`; `ag-nopropose` may not propose to Finance; `ag-nowrite` may not write privately.
  await addAgent(pool, e.w.orgId, "ag-wonly", "approved");
  for (const selector of ["groups", "org", "private"] as const) await addGrant(pool, "ag-wonly", { selector, actions: ["write_private", "propose"], effect: "allow" });
  for (const selector of ["groups", "org"] as const) await addGrant(pool, "ag-wonly", { selector, actions: ["read"], effect: "allow" });
  await addGrant(pool, "ag-wonly", { selector: "private", actions: ["read"], effect: "deny" });
  await addAgent(pool, e.w.orgId, "ag-nopropose", "approved");
  for (const selector of ["groups", "org", "private"] as const) await addGrant(pool, "ag-nopropose", { selector, actions: ["read", "write_private", "propose"], effect: "allow" });
  await addGrant(pool, "ag-nopropose", { selector: "scope", scopeId: e.w.scopes.fin, actions: ["propose"], effect: "deny" });
  await addAgent(pool, e.w.orgId, "ag-nowrite", "approved");
  for (const selector of ["groups", "org", "private"] as const) await addGrant(pool, "ag-nowrite", { selector, actions: ["read", "propose"], effect: "allow" });
  await addGrant(pool, "ag-nowrite", { selector: "private", actions: ["write_private"], effect: "deny" });
  const logs: string[] = [];
  const transitionPool = createTransitionPool(runtimeConfig(e.k.db.cfg));
  const changePool = createPool(runtimeConfig(e.k.db.cfg), { max: 2, connectionTimeoutMs: 1000 });
  const changeQueries: string[] = [];
  const spiedChangePool: Pick<Pool, "query"> = { query: ((sql: string, params?: unknown[]) => (changeQueries.push(sql), changePool.query(sql, params))) as Pool["query"] };
  const transitionStep: ToolEnv["transitionStep"] = { current: undefined };
  const audit: ToolEnv["audit"] = { current: undefined };
  const accounts: ToolEnv["accounts"] = { current: undefined };
  const token = (person: string, agent = "ag-all"): TokenContext => ({ handle: person as PersonHandle, clientId: agent, sessionId: SESSION, orgId: e.w.orgId, tokenId: `jti-${agent}` });
  // One for the environment, as a server has one: it holds the period key and the seals reserved for it.
  const readAudit = createReadAuditSink({ pool: e.k.db.app, ring: e.ring, keys: e.k.keys, clock: e.k.clock });
  const depsFor = (wrapPdp?: (pdp: Pdp) => Pdp, wrapRing?: Who["wrapRing"]): ToolDeps => ({
    changePool: spiedChangePool,
    ...(audit.current ? { audit: audit.current } : {}),
    ...(accounts.current ? { accounts: accounts.current } : {}),
    context: {
      pool: e.k.db.app,
      directory: e.w.directory,
      keys: e.k.keys,
      clock: e.k.clock,
      readAudit,
      // The projection check reads the readiness row only: the real `healthy()` would start a background rebuild in the middle of a test.
      health: { embedder: () => e.embedder.healthy(), projection: () => ready(e.k.db.app, e.embedder.modelId) },
      ...(wrapPdp ? { wrapPdp } : {}),
    },
    keys: e.k.keys,
    ring: wrapRing ? wrapRing(e.ring) : e.ring,
    clock: e.k.clock,
    embedder: e.embedder,
    searches: new SearchQueue(),
    transition: { pool: transitionPool, bounds: e.k.db.cfg.transition, step: (n) => transitionStep.current?.(n) },
    labels: LABELS,
    publicOrigin: "https://brain.example.com",
    alarm: (a) => e.alarms.push(a),
    log: (m) => logs.push(m),
  });

  const apps: FastifyInstance[] = [];
  const env: ToolEnv = {
    ...e,
    logs,
    changeQueries,
    transitionStep,
    audit,
    accounts,
    depsFor,
    token,
    call: (tool, args, who) => RUN[tool](depsFor(who.wrapPdp, who.wrapRing), token(who.person, who.agent), args),
    async http(toolLimits, over, tokenService) {
      const table = new Map<string, TokenContext>();
      const tokens: TokenService = {
        warm: async () => undefined,
        issueAccessToken: async () => "unused",
        publicJwks: async () => ({ keys: [] }),
        verifyAccessToken: async (t) => {
          const c = table.get(t);
          if (!c) throw new InvalidToken("unknown");
          return c;
        },
      };
      const app = buildApp({ cfg: { ...e.k.db.cfg, ...(toolLimits ? { toolLimits } : {}) }, pool: e.k.db.app, directory: e.w.directory, sessions: createSessions(e.k.db.app, e.k.clock), clock: e.k.clock, tokens: tokenService ?? tokens, tools: { ...depsFor(), ...over }, log: (m) => logs.push(m) });
      apps.push(app);
      await app.ready();
      const rpc: Http["rpc"] = async (method, params, bearer) => {
        const res = await app.inject({
          method: "POST",
          url: "/mcp",
          headers: {
            "content-type": "application/json",
            accept: "application/json, text/event-stream",
            "mcp-protocol-version": "2026-07-28",
            "mcp-method": method,
            ...(method === "tools/call" && typeof params["name"] === "string" ? { "mcp-name": params["name"] } : {}),
            ...(bearer ? { authorization: `Bearer ${bearer}` } : {}),
          },
          payload: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params: { ...params, _meta: META } }),
        });
        return { status: res.statusCode, headers: res.headers as Record<string, unknown>, body: res.body, json: () => res.json() };
      };
      return {
        app,
        bearer(person, agent) {
          const b = randomBytes(12).toString("hex");
          table.set(b, token(person, agent));
          return b;
        },
        rpc,
        async call(name, args, bearer) {
          const r = await rpc("tools/call", { name, arguments: args }, bearer);
          return { status: r.status, headers: r.headers, result: r.status === 200 ? (r.json().result ?? r.json().error) : undefined, raw: r.body };
        },
        close: async () => undefined,
      };
    },
    async cite(versionId, cited) {
      for (const [position, c] of cited.entries()) await pool.query("insert into version_citations (version_id, position, kind, cited_version_id) values ($1, $2, 'item', $3)", [versionId, position, c]);
    },
    async source(versionId, sourceId, kind, recordedScope, via) {
      await pool.query("insert into version_sources (version_id, source_version_id, recorded_scope_id, via_version_id, kind) values ($1, $2, $3, $4, $5)", [versionId, sourceId, recordedScope, via ?? null, kind]);
    },
    async builtOn(id, source, kind = "observed") {
      await pool.query("insert into version_sources (version_id, source_version_id, recorded_scope_id, kind) select $1, id, coalesce(target_scope_id, scope_id), $3 from item_versions where id = $2", [id, source, kind]);
      await pool.query(
        `insert into version_sources (version_id, source_version_id, recorded_scope_id, via_version_id, kind)
         select distinct $1, s.source_version_id, s.recorded_scope_id, coalesce(s.via_version_id, $2), 'chain' from version_sources s
          where s.version_id = $2 and not exists (select 1 from scopes c where c.id = s.recorded_scope_id and c.kind = 'private')
            and not exists (select 1 from version_sources d where d.version_id = $1 and d.kind <> 'chain' and d.source_version_id = s.source_version_id and d.recorded_scope_id = s.recorded_scope_id)`,
        [id, source],
      );
      return id;
    },
    async reset() {
      // `version_events` is append-only by trigger; a test database is emptied with the triggers off (the owner connection is a superuser).
      const c = await pool.connect();
      try {
        await c.query("begin");
        await c.query("set local session_replication_role = replica");
        await c.query("truncate search.entries, item_versions cascade");
        await c.query("truncate readlog.entries, read_audit");
        await settleAllAlerts();
        await c.query("truncate alert_seen, integrity_alerts");
        await c.query("commit");
      } finally {
        c.release();
      }
      e.alarms.length = 0;
      logs.length = 0;
      await e.markReady();
    },
    async stop() {
      for (const a of apps) await a.close().catch(() => undefined);
      await transitionPool.end().catch(() => undefined);
      await changePool.end().catch(() => undefined);
      await e.stop();
    },
  };
  return env;
}
