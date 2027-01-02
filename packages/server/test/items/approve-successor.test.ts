// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { approveVersion, type ApproveDeps } from "../../src/items/approve.js";
import type { PersonHandle } from "../../src/directory/types.js";
import type { WireItem } from "../../src/tools/wire.js";
import { settleAllAlerts } from "../../src/alerts/raise.js";
import { createKeyringStore } from "../../src/keyring/store.js";
import { createProjection } from "../../src/search/projection.js";
import { vectorOf } from "../helpers/search.js";
import { formFields, startApprovalEnv, type ApprovalEnv } from "../helpers/approval.js";
import { SESSION_COOKIE } from "../../src/auth/sessions.js";

// Publishing a correction (T3 with T5; REQ-WRT-023, 031, REQ-ITEM-021, 022, REQ-SEC-030; TC-POIS-015, 034, TC-LEAK-024, 026 (its supersede part)). What the
// approval page says of it is in `test/web/approval.test.ts`; how the correction is written, in `test/tools/supersede.test.ts`.
describe("publishing a correction (T5)", () => {
  let a: ApprovalEnv;
  beforeAll(async () => {
    a = await startApprovalEnv();
  });
  afterAll(async () => {
    await a.stop();
  });
  beforeEach(async () => {
    a.e.transitionStep.current = undefined;
    await a.e.reset();
  });

  const pool = () => a.e.k.db.pool;
  const fin = () => a.e.w.scopes.fin;
  const mine = () => a.e.w.scopes.priv.alice;
  const published = (over: Partial<Parameters<typeof a.e.put>[0]> = {}) => a.e.put({ scope: fin(), kind: "group", writer: a.e.w.carol, title: "Forecast", content: "The wrong number", ...over });
  async function correct(id: string, title = "Corrected", person = a.e.w.alice): Promise<string> {
    const r = await a.e.call("brain_supersede", { item_id: id, title, content: `The number of ${title}` }, { person });
    expect(r.isError, JSON.stringify(r.structured)).toBe(false);
    return (r.structured as { item: WireItem }).item.id;
  }
  const propose = async (id: string) => expect((await a.e.call("brain_propose", { item_id: id, target_scope_id: fin() }, { person: a.e.w.alice })).isError).toBe(false);
  const get = async (id: string, person = a.erin) => (await a.e.call("brain_get", { item_id: id }, { person })).structured as { item: WireItem };
  /** carol sends the confirm of the page of this version, also from a page that offers none: 303 when it is published, 409 when it is not. */
  async function confirm(id: string): Promise<number> {
    const b = await a.browserFor(a.e.w.carol);
    const page = await b.req("GET", `/approvals/${id}`);
    expect(page.statusCode).toBe(200);
    return (await b.req("POST", `/approvals/${id}/confirm`, formFields(page.body, `/approvals/${id}/${page.body.includes(`/approvals/${id}/confirm`) ? "confirm" : "reject"}`))).statusCode;
  }
  /** The change itself, for the cases that hold or fail it: the route adds only the answer. */
  async function approve(id: string, over: Partial<ApproveDeps> = {}) {
    const b = await a.browserFor(a.e.w.carol);
    const session = await a.sessions.getPageSession(b.jar.get(SESSION_COOKIE) ?? "");
    if (!session) throw new Error("no session");
    const d = a.e.depsFor();
    return approveVersion(
      { keys: d.keys, ring: d.ring, transition: d.transition as ApproveDeps["transition"], directory: d.context.directory, clock: d.clock, audit: a.audit.audit, ...over },
      { versionId: id, proposalRef: await a.refOf(id), session, orgId: a.e.w.orgId, privateScopeId: a.e.w.scopes.priv.carol },
    );
  }
  const state = async (id: string) => (await pool().query("select status, scope_id, version_number, superseded_at from item_versions where id = $1", [id])).rows[0];
  const events = async (id: string) => (await pool().query("select event, actor_handle, agent_client_id, channel from version_events where version_id = $1 order by id", [id])).rows;
  const lastApprove = async () => (await pool().query("select refs from audit_records where action = 'version.approve' order by seq desc limit 1")).rows[0]?.refs;
  const approvals = async () => (await a.auditActions()).filter((x) => x === "version.approve").length;

  it("publishes the correction as version 2 and replaces the version before it, in one step", async () => {
    const v1 = await published();
    const v2 = await correct(v1);
    expect(await confirm(v2)).toBe(303);
    const at = a.e.k.clock.now();
    expect(await state(v2)).toEqual({ status: "published", scope_id: fin(), version_number: 2, superseded_at: null });
    expect(await state(v1)).toEqual({ status: "superseded", scope_id: fin(), version_number: 1, superseded_at: at });
    expect(await events(v1)).toEqual([{ event: "supersede", actor_handle: a.e.w.carol, agent_client_id: null, channel: "approval_page" }]);
    expect(await lastApprove()).toEqual([
      ["version", v2, "published"],
      ["version", v1, "superseded"],
      ["scope", fin(), "target"],
    ]);
    // A member who wrote neither reads both, with the links and the numbers; someone outside the scope reads neither.
    expect((await get(v2)).item).toMatchObject({ version: 2, status: "published", supersedes: v1 });
    expect((await get(v1)).item).toMatchObject({ version: 1, status: "superseded", superseded_by: v2, provenance: { superseded_at: at.toISOString() } });
    for (const id of [v1, v2]) expect((await a.e.call("brain_get", { item_id: id }, { person: a.hana })).isError).toBe(true);
    // Search finds the current one only, and holds no row of the other.
    const found = (await a.e.call("brain_search", { query: "number" }, { person: a.erin })).structured as { results: Array<{ id: string }> };
    expect(found.results.map((r) => r.id)).toEqual([v2]);
    expect((await pool().query("select version_id from search.entries where version_id = $1", [v1])).rows).toEqual([]);
    // And the next correction is version 3, of the one that is current.
    const v3 = await correct(v2, "Corrected again");
    expect(await confirm(v3)).toBe(303);
    expect(await state(v3)).toMatchObject({ version_number: 3 });
  });

  it("of two corrections of one version, only one is published; the other stays pending and can be returned (REQ-WRT-031)", async () => {
    const v1 = await published();
    const [first, second] = [await correct(v1, "First"), await correct(v1, "Second")];
    expect(await confirm(first)).toBe(303);
    const before = await approvals();
    expect(await confirm(second)).toBe(409);
    expect(await approvals()).toBe(before);
    expect(await state(second)).toMatchObject({ status: "pending", version_number: null });
    expect((await get(v1)).item.superseded_by).toBe(first);
    // A returned correction takes no number.
    const b = await a.browserFor(a.e.w.carol);
    const page = await b.req("GET", `/approvals/${second}`);
    expect((await b.req("POST", `/approvals/${second}/reject`, formFields(page.body, `/approvals/${second}/reject`))).statusCode).toBe(303);
    expect(await state(second)).toMatchObject({ status: "private", version_number: null });
    const next = await correct(first, "Third");
    expect(await confirm(next)).toBe(303);
    expect(await state(next)).toMatchObject({ version_number: 3 });
  });

  it("two confirms at the same moment publish one", async () => {
    const v1 = await published();
    const ids = [await correct(v1, "First"), await correct(v1, "Second")];
    const out = await Promise.all(ids.map((id) => approve(id)));
    expect(out.map((r) => r.kind).sort()).toEqual(["published", "refused"]);
    const states = await Promise.all(ids.map(state));
    expect(states.map((s) => s.status).sort()).toEqual(["pending", "published"]);
    expect(states.map((s) => s.version_number)).toContain(2);
  });

  it("a confirm that waits for the version it replaces looks at it again once it has the lock", async () => {
    const v1 = await published();
    const v2 = await correct(v1);
    const c = await pool().connect();
    try {
      await c.query("begin");
      await c.query("select 1 from item_versions where id = $1 for update", [v1]);
      const waiting = approve(v2);
      await expect.poll(async () => (await pool().query("select 1 from pg_stat_activity where wait_event_type = 'Lock' and query like '%witan_lock_predecessor%'")).rows.length).toBe(1);
      await c.query("update item_versions set status = 'withheld' where id = $1", [v1]);
      await c.query("commit");
      expect(await waiting).toEqual({ kind: "refused", why: "stale" });
    } finally {
      c.release();
    }
    expect(await state(v2)).toMatchObject({ status: "pending" });
  });

  it.each(["withheld", "superseded"])("a correction of a version that is %s now is not published", async (status) => {
    const v1 = await published();
    const v2 = await correct(v1);
    await pool().query("update item_versions set status = $2 where id = $1", [v1, status]);
    expect(await confirm(v2)).toBe(409);
    expect(await state(v2)).toMatchObject({ status: "pending" });
    expect(await state(v1)).toMatchObject({ status });
  });

  it("a chain of drafts is published as version 1 and replaces no shared version; the drafts stay with their writer (TC-POIS-034)", async () => {
    const d1 = await a.e.put({ scope: mine(), kind: "private", writer: a.e.w.alice, title: "Draft", content: "First try" });
    const d2 = await correct(d1, "Second try");
    const d3 = await correct(d2, "Third try");
    await propose(d3);
    expect(await confirm(d3)).toBe(303);
    expect(await state(d3)).toMatchObject({ status: "published", version_number: 1 });
    expect(await lastApprove()).toEqual([["version", d3, "published"], ["scope", fin(), "target"]]);
    for (const d of [d1, d2]) {
      expect(await state(d)).toMatchObject({ status: "superseded", scope_id: mine(), version_number: null });
      expect((await a.e.call("brain_get", { item_id: d }, { person: a.e.w.carol })).isError).toBe(true);
    }
    expect((await get(d3)).item).not.toHaveProperty("supersedes"); // to a member; the writer still sees the link
    expect((await get(d3, a.e.w.alice)).item.supersedes).toBe(d2);
  });

  it("a failure after the version moved leaves both versions as they were", async () => {
    const v1 = await published();
    const v2 = await correct(v1);
    const broken: ApproveDeps["audit"] = { ...a.audit.audit, beginFloor: () => a.audit.audit.beginFloor(), afterCommit: (h) => a.audit.audit.afterCommit(h), append: () => Promise.reject(new Error("the audit log is down")) };
    await expect(approve(v2, { audit: broken })).rejects.toThrow();
    expect(await state(v2)).toMatchObject({ status: "pending", version_number: null });
    expect(await state(v1)).toEqual({ status: "published", scope_id: fin(), version_number: 1, superseded_at: null });
    expect(await events(v1)).toEqual([]);
    expect((await a.e.call("brain_get", { item_id: v1 }, { person: a.erin })).isError).toBe(false);
  });

  // A rebuild reads a batch, embeds it and then writes its rows: a version replaced in between has no row to delete yet, and is not counted any more.
  it.each(["a draft", "a published version", "a version that does not open"])("a rebuild of the search index is ready when %s is replaced while it runs, and holds no row of it", async (what) => {
    const old = what === "a draft" ? await a.e.put({ scope: mine(), kind: "private", writer: a.e.w.alice, title: "Draft", content: "First try" }) : await published();
    if (what === "a version that does not open") await pool().query("update item_versions set body = set_byte(body, length(body) - 1, get_byte(body, length(body) - 1) # 1) where id = $1", [old]);
    const fix = what === "a draft" ? undefined : await correct(old);
    const current = await published({ title: "Other" });
    let replaced = false;
    const embed = async (texts: readonly string[]) => {
      if (!replaced) {
        replaced = true;
        if (fix === undefined) await correct(old);
        else expect((await approve(fix)).kind).toBe("published");
      }
      return texts.map(vectorOf);
    };
    const ring = createKeyringStore(a.e.k.db.indexerCfg);
    try {
      const p = createProjection({ indexer: a.e.k.db.indexer, app: a.e.k.db.app, keys: a.e.k.keys, ring, clock: a.e.k.clock, embedder: { modelId: "fake-embed-1", healthy: () => true, embed } });
      expect(await p.rebuild()).toMatchObject({ ready: true, indexed: 2, expected: 2 });
      expect(await state(old)).toMatchObject({ status: "superseded" });
      const rows = (await pool().query<{ version_id: string }>("select version_id from search.entries")).rows.map((r) => r.version_id);
      expect(rows).toContain(current);
      expect(rows).not.toContain(old);
    } finally {
      await ring.close();
      await settleAllAlerts();
    }
  });

  // The wall under the code (as `test/items/approve.test.ts`): the app role as it is on a steward's connection.
  it("the item store takes no other number, no second version with one number, and replaces nothing for a caller who published no correction of it", async () => {
    const v1 = await published();
    const v2 = await correct(v1);
    const asCarol = async (run: (c: { query: (sql: string, p?: unknown[]) => Promise<{ rows: Array<Record<string, unknown>> }> }) => Promise<unknown>) => {
      const c = await a.e.k.db.app.connect();
      try {
        await c.query("begin");
        await c.query("select set_config('witan.person', $1, true), set_config('witan.steward_scopes', $2, true), set_config('witan.read_scopes', $2, true)", [a.e.w.carol as PersonHandle, fin()]);
        return await run(c);
      } finally {
        await c.query("rollback").catch(() => undefined);
        c.release();
      }
    };
    const publish = (n: number) =>
      asCarol((c) =>
        c.query(
          `update item_versions set status = 'published', scope_id = $2, scope_kind = 'group', target_scope_id = null, target_scope_kind = null, trust_level = 'reviewed',
                  version_number = $3, approver_handle = $4, approved_at = now() where id = $1`,
          [v2, fin(), n, a.e.w.carol],
        ),
      );
    for (const n of [1, 3]) await expect(publish(n)).rejects.toMatchObject({ code: "42501" });
    await publish(2);
    expect(await asCarol(async (c) => (await c.query("select witan_supersede_published($1, now()) as ok", [v2])).rows)).toEqual([{ ok: false }]);
    expect(await state(v1)).toMatchObject({ status: "published" });
    // With the version it replaces no longer current, there is no number for it.
    await pool().query("update item_versions set status = 'withheld' where id = $1", [v1]);
    await expect(publish(2)).rejects.toMatchObject({ code: "42501" });
    const item = (await pool().query("select item_id from item_versions where id = $1", [v1])).rows[0].item_id;
    const twin = await published();
    await expect(pool().query("update item_versions set item_id = $2 where id = $1", [twin, item])).rejects.toMatchObject({ code: "23505" });
  });
});
