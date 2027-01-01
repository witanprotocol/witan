// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The approval page test world (BP-26 Task 10 and later): the tool environment (item store, keys, projection, the world of people and scopes), the second
// factor and session machinery, the audit log, and an app that serves the pages. A person gets a signed-in browser by a session made from test code and
// a bound TOTP factor (never through a route), so the window of a page action is the test's to open and close.
import { randomUUID } from "node:crypto";
import type { FastifyInstance } from "fastify";
import pg from "pg";
import { vi } from "vitest";
import { Guard } from "../../src/accounts/guard.js";
import { AccountRecordStore } from "../../src/accounts/store.js";
import { newSecret } from "../../src/accounts/totp.js";
import { createSessions, SESSION_COOKIE, type Sessions } from "../../src/auth/sessions.js";
import type { PersonHandle } from "../../src/directory/types.js";
import { buildApp } from "../../src/http/app.js";
import { makeIntegrityReporter } from "../../src/items/integrity.js";
import { openProposal } from "../../src/items/declass.js";
import type { ToolDeps } from "../../src/tools/shared.js";
import { Browser, NO_WAIT } from "./factors.js";
import { startAuditForTest, type AuditHarness } from "./audit.js";
import { startToolEnv, type ToolEnv } from "./tools.js";
import { createTestAccount } from "./accounts.js";

export interface ApprovalEnv {
  e: ToolEnv;
  audit: AuditHarness;
  store: AccountRecordStore;
  sessions: Sessions;
  guard: Guard;
  app: FastifyInstance;
  /** What the app's pages and tools work with, so a test can put the real index check in place of the one that only reads the row. */
  tools: ToolDeps;
  /** An active member of People (G-hr) who stewards it, and one who is a member of Finance and not a steward. */
  hana: string;
  erin: string;
  admin: string;
  /** Operator log lines of the app and of the tools. */
  logs: string[];
  /** A person with a bound factor and a page session; `fresh: false` leaves the window closed. */
  browserFor(person: string, o?: { fresh?: boolean; factor?: boolean }): Promise<Browser>;
  /** A pending, ready proposal of `writer` (default alice) to Finance (default), written through the real seal. */
  proposal(o?: { target?: string; kind?: "group" | "org"; writer?: string; requires?: string[]; title?: string; content?: string; label?: string; agent?: string | null; agentName?: string | null; agentLevel?: string; external?: { uri: string; title?: string }[] }): Promise<string>;
  /** The proposal reference of a version, as the page puts it in its form. */
  refOf(versionId: string): Promise<string>;
  stateOf(versionId: string): Promise<{ status: string; scope_id: string; version_number: number | null; trust_level: string; approver_handle: string | null; approved_at: Date | null; target_scope_id: string | null }>;
  auditActions(): Promise<string[]>;
  stop(): Promise<void>;
}

export async function startApprovalEnv(): Promise<ApprovalEnv> {
  const e = await startToolEnv();
  const pool = e.k.db.pool;
  const audit = await startAuditForTest(e.k);
  e.audit.current = audit.audit;
  const mk = async (name: string, group: string): Promise<string> => {
    const h = await createTestAccount({ pool, ring: e.ring, keys: e.k.keys, clock: e.k.clock }, { name });
    const id = (await pool.query<{ id: string }>("select id from persons where person_handle = $1", [h])).rows[0]?.id;
    await pool.query("insert into group_members (group_id, person_id) select g.id, $1 from groups g where g.id = md5($2)::uuid", [id, group]);
    return h;
  };
  const erin = await mk("erin", "G-fin");
  const hana = await mk("hana", "G-hr");
  const admin = (await pool.query<{ person_handle: string }>("select p.person_handle from persons p join users u on u.person_id = p.id where u.is_admin")).rows[0]?.person_handle ?? "";
  const pid = async (h: string) => (await pool.query<{ id: string }>("select id from persons where person_handle = $1", [h])).rows[0]?.id as string;
  await pool.query("delete from scope_stewards");
  await pool.query("insert into scope_stewards (scope_id, person_id) values ($1, $2), ($3, $4)", [e.w.scopes.fin, await pid(e.w.carol), e.w.scopes.other, await pid(hana)]);

  const logs: string[] = [];
  const store = new AccountRecordStore({ pool: e.k.db.app, keys: e.k.keys, ring: e.ring, clock: e.k.clock, report: makeIntegrityReporter({ pool: e.k.db.app, ring: e.ring, clock: e.k.clock }) });
  const sessions = createSessions(e.k.db.app, e.k.clock);
  const guard = new Guard({ pool: e.k.db.app, clock: e.k.clock, keys: e.k.keys, throttle: NO_WAIT, audit: audit.audit });
  await guard.recountUnknown(); // as the server does before it serves (decision 265)
  const tools: ToolDeps = { ...e.depsFor(), accounts: store };
  const app = buildApp({
    cfg: e.k.db.cfg,
    pool: e.k.db.app,
    keys: e.k.keys,
    accounts: store,
    guard,
    directory: e.w.directory,
    sessions,
    clock: e.k.clock,
    throttle: NO_WAIT,
    audit: audit.audit,
    tools,
    log: (m) => logs.push(m),
  });
  await app.ready();

  const bound = new Set<string>();
  const env: ApprovalEnv = {
    e,
    audit,
    store,
    sessions,
    guard,
    app,
    tools,
    hana,
    erin,
    admin,
    logs,
    async browserFor(person, o = {}) {
      if ((o.factor ?? true) && !bound.has(person)) {
        const r = await store.changeRecord(person as PersonHandle, (rec) => void (rec.totp = { secret: newSecret() }));
        if (r.kind !== "ok") throw new Error(`could not bind: ${r.kind}`);
        bound.add(person);
      }
      const s = await sessions.createPageSession(person as PersonHandle, {
        factorKind: "totp",
        ...((o.fresh ?? true) ? { secondFactorAt: e.k.clock.now() } : {}),
      });
      const b = new Browser(() => app, `10.1.${Math.floor(Math.random() * 200)}.${Math.floor(Math.random() * 200)}`);
      b.jar.set(SESSION_COOKIE, s.cookie);
      return b;
    },
    async proposal(o = {}) {
      const writer = o.writer ?? e.w.alice;
      const priv = writer === e.w.alice ? e.w.scopes.priv.alice : writer === e.w.carol ? e.w.scopes.priv.carol : e.w.scopes.priv.bob;
      const target = o.target ?? e.w.scopes.fin;
      const id = await e.put({
        scope: priv,
        kind: "private",
        status: "pending",
        writer,
        title: o.title ?? "Forecast note",
        content: o.content ?? "Numbers for the quarter",
        ...(o.label !== undefined ? { label: o.label } : {}),
        target: { id: target, kind: o.kind ?? "group" },
        ...(o.agent !== undefined ? { agent: o.agent === null ? null : { clientId: o.agent, level: o.agentLevel ?? "A3", name: o.agentName === undefined ? "Test agent" : o.agentName } } : {}),
        ...(o.external ? { external: o.external.map((x, position) => ({ position, uri: x.uri, ...(x.title ? { title: x.title } : {}), accessedAt: "2026-12-01T00:00:00Z" })) } : {}),
      });
      await openProposal(pool, { versionId: id, writerHandle: writer, targetScopeId: target, scopeIds: o.requires ?? [], at: e.k.clock.now() });
      return id;
    },
    async refOf(id) {
      return (await pool.query<{ ref: string }>("select ref from proposals where version_id = $1", [id])).rows[0]?.ref ?? randomUUID();
    },
    async stateOf(id) {
      return (await pool.query("select status, scope_id, version_number, trust_level, approver_handle, approved_at, target_scope_id from item_versions where id = $1", [id])).rows[0];
    },
    async auditActions() {
      return (await pool.query<{ action: string }>("select action from audit_records order by seq")).rows.map((r) => r.action);
    },
    async stop() {
      await app.close();
      await audit.stop();
      await e.stop();
    },
  };
  return env;
}

/**
 * Runs `change` at the latest moment that a read can be overtaken: the request has read and opened everything, and is about to record it. The first `times`
 * tries to record are met. `tries` counts them all.
 */
export function overtakeReads(change: () => Promise<unknown>, times = 1): { tries: () => number; restore: () => void } {
  let tries = 0;
  let inside = false; // what `change` itself reads and records is not met
  const query = pg.Client.prototype.query as (...args: unknown[]) => unknown;
  const spy = vi.spyOn(pg.Client.prototype, "query").mockImplementation(function (this: pg.Client, ...args: unknown[]) {
    if (inside || typeof args[0] !== "string" || !args[0].includes("witan_hold_reads")) return query.apply(this, args) as never;
    if (++tries > times) return query.apply(this, args) as never;
    inside = true;
    return change()
      .finally(() => (inside = false))
      .then(() => query.apply(this, args)) as never;
  });
  return { tries: () => tries, restore: () => spy.mockRestore() };
}

/**
 * The hidden fields of the one form of a page whose action is `action`, with that form's own anti-CSRF value (not the first one on the page, which is the band's
 * Sign out): a test posts exactly what a click on that form would send.
 */
export function formFields(body: string, action: string): Record<string, string> {
  const escaped = action.replace(/[.*+?^${}()|[\]\\/]/g, "\\$&");
  const form = new RegExp(`<form[^>]*action="${escaped}"[^>]*>([\\s\\S]*?)</form>`).exec(body)?.[1];
  if (form === undefined) throw new Error(`no form with action ${action}`);
  return Object.fromEntries([...form.matchAll(/<input[^>]*type="hidden"[^>]*name="([^"]+)"[^>]*value="([^"]*)"/g)].map((m) => [m[1] as string, m[2] as string]));
}
