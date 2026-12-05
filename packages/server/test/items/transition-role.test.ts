// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import type { PoolClient } from "pg";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { rlsSettingsOf } from "../../src/authz/context.js";
import { createTransitionPool } from "../../src/db/pool.js";
import { runtimeConfig } from "../../src/db/roles.js";
import { transitionVersion, type TransitionSpec } from "../../src/items/transition.js";
import { proposeSpec } from "../helpers/transitions.js";
import { startToolEnv, type ToolEnv } from "../helpers/tools.js";

// BP-26 fix round 1, item 1 (Remy blocking, Cass I2): a version transition runs as `witan_app` under forced row-level security. Its grants name the
// columns of a proposal and nothing else, and its policies tie every row to the signed-in person's settings.
describe("the transition connection is the app role", () => {
  let e: ToolEnv;
  beforeAll(async () => {
    e = await startToolEnv();
  });
  afterAll(async () => {
    await e.stop();
  });
  beforeEach(async () => {
    await e.reset();
  });

  const pool = () => createTransitionPool(runtimeConfig(e.k.db.cfg));
  const settingsOf = (person: string, ownScope: string) => rlsSettingsOf({ person, ownScope, readScopes: [], privateReadable: true });
  const note = (writer = e.w.alice) =>
    e.put({ scope: writer === e.w.alice ? e.w.scopes.priv.alice : e.w.scopes.priv.bob, kind: "private", status: "private", writer, title: "T", content: "c" });
  const deps = (p: ReturnType<typeof pool>) => ({ keys: e.k.keys, ring: e.ring, pool: p, bounds: e.k.db.cfg.transition });

  /** Runs `sql` on a transition-pool connection, in a transaction with the settings, and reports the outcome. */
  async function attempt(sql: string, params: unknown[], settings: Record<string, string>): Promise<{ rows: number } | { code: string }> {
    const p = pool();
    const c: PoolClient = await p.connect();
    try {
      await c.query("begin");
      for (const [k, v] of Object.entries(settings)) await c.query("select set_config($1, $2, true)", [k, v]);
      const r = await c.query(sql, params);
      return { rows: r.rowCount ?? 0 };
    } catch (err) {
      return { code: (err as { code?: string }).code ?? "?" };
    } finally {
      await c.query("rollback").catch(() => undefined);
      c.release();
      await p.end();
    }
  }

  it("runs as witan_app, without superuser or bypassrls", async () => {
    const p = pool();
    try {
      const r = await p.query<{ u: string; super: boolean; bypass: boolean }>(
        "select current_user as u, (select rolsuper from pg_roles where rolname = current_user) as super, (select rolbypassrls from pg_roles where rolname = current_user) as bypass",
      );
      expect(r.rows[0]).toEqual({ u: "witan_app", super: false, bypass: false });
    } finally {
      await p.end();
    }
  });

  it("a propose runs end to end on it, with the person's settings", async () => {
    const id = await note();
    const p = pool();
    try {
      const spec: TransitionSpec = { ...proposeSpec(id, e.w.scopes.fin), settings: settingsOf(e.w.alice, e.w.scopes.priv.alice) };
      expect(await transitionVersion(deps(p), spec)).toEqual({ kind: "done" });
      expect((await e.k.db.pool.query<{ status: string }>("select status from item_versions where id = $1", [id])).rows[0]?.status).toBe("pending");
    } finally {
      await p.end();
    }
  });

  it("without settings, or with another person's, the row is not even found: the transition is stale and nothing changes", async () => {
    const id = await note();
    for (const settings of [undefined, settingsOf(e.w.bob, e.w.scopes.priv.bob)]) {
      const p = pool();
      try {
        const spec: TransitionSpec = { ...proposeSpec(id, e.w.scopes.fin), ...(settings ? { settings } : {}) };
        expect(await transitionVersion(deps(p), spec)).toEqual({ kind: "stale" });
      } finally {
        await p.end();
      }
    }
    expect((await e.k.db.pool.query<{ status: string }>("select status from item_versions where id = $1", [id])).rows[0]?.status).toBe("private");
  });

  it("cannot change the sealed body, the data key, the scope or the writer of a version, even as its writer (column grants)", async () => {
    const id = await note();
    const s = settingsOf(e.w.alice, e.w.scopes.priv.alice);
    for (const col of ["body", "dek_id", "scope_id", "writer_handle", "approver_handle", "version_number"]) {
      const r = await attempt(`update item_versions set ${col} = ${col} where id = $1`, [id], s);
      expect(r, col).toEqual({ code: "42501" });
    }
  });

  it("cannot move a version to any state other than a proposal (the policy's check)", async () => {
    const id = await note();
    const s = settingsOf(e.w.alice, e.w.scopes.priv.alice);
    for (const status of ["published", "withheld", "erased", "private"]) {
      const r = await attempt("update item_versions set status = $2, target_scope_id = $3, target_scope_kind = 'group' where id = $1", [id, status, e.w.scopes.fin], s);
      expect("code" in r || r.rows === 0, status).toBe(true);
    }
    expect((await e.k.db.pool.query<{ status: string }>("select status from item_versions where id = $1", [id])).rows[0]?.status).toBe("private");
  });

  it("cannot change another person's version, or a version that is not private, with the right settings for itself", async () => {
    const bobs = await note(e.w.bob);
    const r = await attempt("update item_versions set status = 'pending', target_scope_id = $2, target_scope_kind = 'group' where id = $1", [bobs, e.w.scopes.fin], settingsOf(e.w.alice, e.w.scopes.priv.alice));
    expect(r).toEqual({ rows: 0 });
    const pending = await e.put({ scope: e.w.scopes.priv.alice, kind: "private", status: "pending", writer: e.w.alice, title: "P", content: "c", target: { id: e.w.scopes.fin, kind: "group" } });
    const again = await attempt("update item_versions set target_scope_id = $2 where id = $1", [pending, e.w.scopes.other], settingsOf(e.w.alice, e.w.scopes.priv.alice));
    expect(again).toEqual({ rows: 0 });
  });

  it("cannot confirm or reject a declassification, approve a proposal, delete rows, or run DDL", async () => {
    const s = settingsOf(e.w.alice, e.w.scopes.priv.alice);
    expect(await attempt("delete from item_versions", [], s)).toEqual({ code: "42501" });
    expect(await attempt("delete from proposals", [], s)).toEqual({ code: "42501" });
    expect(await attempt("create table x (a int)", [], s)).toEqual({ code: "42501" });
    expect(await attempt("update item_versions set dek_id = dek_id", [], s)).toEqual({ code: "42501" });
    const id = await e.put({ scope: e.w.scopes.priv.alice, kind: "private", status: "pending", writer: e.w.alice, title: "P", content: "c", target: { id: e.w.scopes.fin, kind: "group" } });
    await e.k.db.pool.query("insert into proposals (version_id, writer_handle, target_scope_id, requirements_computed_at) values ($1, $2, $3, now())", [id, e.w.alice, e.w.scopes.fin]);
    await e.k.db.pool.query("insert into declassifications (proposal_version_id, recorded_scope_id) values ($1, $2)", [id, e.w.scopes.other]);
    const confirm = await attempt("update declassifications set state = 'confirmed', confirmed_by = 'ph_x', confirmed_at = now() where proposal_version_id = $1", [id], s);
    expect("code" in confirm || confirm.rows === 0).toBe(true);
    expect((await e.k.db.pool.query<{ state: string }>("select state from declassifications where proposal_version_id = $1", [id])).rows[0]?.state).toBe("required");
    const approved = await attempt("update proposals set state = 'approved' where version_id = $1", [id], s);
    expect("code" in approved || approved.rows === 0).toBe(true);
    expect((await e.k.db.pool.query<{ state: string }>("select state from proposals where version_id = $1", [id])).rows[0]?.state).toBe("open");
  });

  // Fix round 3, item 1 (Kai R2-1, R2-2, R2-3): the writer changes a proposal and its requirements only while the version is still private.
  describe("a pending proposal cannot be changed by its writer's connection", () => {
    async function pendingWithRequirement() {
      const id = await e.put({ scope: e.w.scopes.priv.alice, kind: "private", status: "pending", writer: e.w.alice, title: "P", content: "c", target: { id: e.w.scopes.fin, kind: "group" } });
      await e.k.db.pool.query("insert into proposals (version_id, writer_handle, target_scope_id, requirements_computed_at) values ($1, $2, $3, now())", [id, e.w.alice, e.w.scopes.fin]);
      await e.k.db.pool.query("insert into declassifications (proposal_version_id, recorded_scope_id) values ($1, $2)", [id, e.w.scopes.other]);
      return id;
    }
    const ready = async (id: string) =>
      (await e.k.db.pool.query<{ r: boolean }>("select witan_proposal_ready($1, $2) as r", [id, e.w.scopes.fin])).rows[0]?.r;

    it("R2-1: the writer's void of a required requirement changes nothing, and the proposal stays not ready", async () => {
      const id = await pendingWithRequirement();
      expect(await ready(id)).toBe(false);
      const r = await attempt("update declassifications set state = 'void' where proposal_version_id = $1", [id], settingsOf(e.w.alice, e.w.scopes.priv.alice));
      expect(r).toEqual({ rows: 0 });
      expect((await e.k.db.pool.query<{ state: string }>("select state from declassifications where proposal_version_id = $1", [id])).rows[0]?.state).toBe("required");
      expect(await ready(id)).toBe(false);
    });

    it("R2-2: the writer cannot reopen an approved proposal or change the target of an open one once the version is pending", async () => {
      const id = await pendingWithRequirement();
      const s = settingsOf(e.w.alice, e.w.scopes.priv.alice);
      expect(await attempt("update proposals set target_scope_id = $2 where version_id = $1", [id, e.w.scopes.other], s)).toEqual({ rows: 0 });
      await e.k.db.pool.query("update proposals set state = 'approved', decided_at = now(), decided_by = 'ph_x' where version_id = $1", [id]);
      expect(await attempt("update proposals set state = 'open', decided_at = null, decided_by = null where version_id = $1", [id], s)).toEqual({ rows: 0 });
      expect((await e.k.db.pool.query<{ state: string; decided_by: string | null }>("select state, decided_by from proposals where version_id = $1", [id])).rows[0]).toEqual({ state: "approved", decided_by: "ph_x" });
    });

    it("while the version is still private, the writer can reopen the proposal and the requirements (what a new propose does)", async () => {
      const id = await note();
      await e.k.db.pool.query("insert into proposals (version_id, writer_handle, target_scope_id, state, requirements_computed_at) values ($1, $2, $3, 'withdrawn', now())", [id, e.w.alice, e.w.scopes.fin]);
      await e.k.db.pool.query("insert into declassifications (proposal_version_id, recorded_scope_id, state) values ($1, $2, 'void')", [id, e.w.scopes.other]);
      const s = settingsOf(e.w.alice, e.w.scopes.priv.alice);
      expect(await attempt("update proposals set state = 'open', decided_at = null, decided_by = null where version_id = $1", [id], s)).toEqual({ rows: 1 });
      expect(await attempt("update declassifications set state = 'required' where proposal_version_id = $1", [id], s)).toEqual({ rows: 1 });
    });

    it("R2-3: a propose into a scope of another organisation is refused by the policy's check", async () => {
      const id = await note();
      await e.k.db.pool.query("insert into scopes (id, org_id, kind) values ('foreign-group', 'another-org', 'group')");
      const r = await attempt("update item_versions set status = 'pending', target_scope_id = 'foreign-group', target_scope_kind = 'group' where id = $1", [id], settingsOf(e.w.alice, e.w.scopes.priv.alice));
      expect("code" in r || r.rows === 0).toBe(true);
      expect((await e.k.db.pool.query<{ status: string }>("select status from item_versions where id = $1", [id])).rows[0]?.status).toBe("private");
      // The same update into a scope of the version's own organisation still goes through.
      const ok = await attempt("update item_versions set status = 'pending', target_scope_id = $2, target_scope_kind = 'group' where id = $1", [id, e.w.scopes.fin], settingsOf(e.w.alice, e.w.scopes.priv.alice));
      expect(ok).toEqual({ rows: 1 });
    });
  });
});
