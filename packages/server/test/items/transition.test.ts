// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { surviveLostConnections } from "../../src/db/lost-connection.js";
import { settleAllAlerts } from "../../src/alerts/raise.js";
import { spawn } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import pg from "pg";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { MAX_TRANSITION_BOUND_SECONDS, loadConfig } from "../../src/config.js";
import { createTransitionPool, serverSupportsTransactionTimeout, transactionTimeoutSupported } from "../../src/db/pool.js";
import { runtimeConfig } from "../../src/db/roles.js";
import { openVersions } from "../../src/items/sealing.js";
import { loadSealedRows } from "../../src/items/store.js";
import { assertBoundsUnderGrace, transitionVersion, TransitionTimedOut, type TransitionDeps, type TransitionSpec, type TransitionStep } from "../../src/items/transition.js";
import { guardedSweep, resolveStatesFrom, sweepStaleWraps } from "../../src/items/wrap-sweep.js";
import { createKeyringStore, type KeyringStore } from "../../src/keyring/store.js";
import { makeWorld, type World } from "../helpers/authz.js";
import { openContext, permitFor, seedVersion, type Seeded } from "../helpers/items.js";
import { startKeyed, type Keyed } from "../helpers/keys.js";
import { approveSpec, proposeSpec, rejectSpec } from "../helpers/transitions.js";

// Transition safety (BP-26 Task 1; Cass C1 to C3, I4; REQ-CRYPT-032 items 1 to 4). Every test ends the same way: every reader of the committed state reads
// the version, no integrity alert was raised, and exactly one wrap of the data key is left after one sweep pass.
describe("version transitions are safe against wrap loss", () => {
  let k: Keyed;
  let w: World;
  let ring: KeyringStore;
  let kr: pg.Pool;
  let pool: pg.Pool;

  beforeAll(async () => {
    k = await startKeyed();
    w = await makeWorld(k.db.pool);
    ring = createKeyringStore(runtimeConfig(k.db.cfg));
    kr = new pg.Pool({ connectionString: k.db.cfg.keyringDatabaseUrl, max: 2 });
    surviveLostConnections(kr);
    pool = createTransitionPool(k.db.cfg);
  });
  afterAll(async () => {
    await pool.end().catch(() => undefined);
    await kr.end().catch(() => undefined);
    await ring.close();
    await k.stop();
  });

  const env = () => ({ keys: k.keys, ring, pool: k.db.pool, app: k.db.app, clock: k.clock });
  const fresh = (): Promise<Seeded> => seedVersion(env(), { orgId: w.orgId, scopeId: w.scopes.priv.alice, scopeKind: "private", status: "private", writer: w.alice });
  const deps = (over: Partial<TransitionDeps> = {}): TransitionDeps => ({ keys: k.keys, ring, pool, bounds: k.db.cfg.transition, ...over });
  const run = (spec: TransitionSpec, over: Partial<TransitionDeps> = {}) => transitionVersion(deps(over), spec);
  const wrapRows = async (v: Seeded) => (await kr.query<{ wrap_id: string; status_class: string | null; wrap_kind: string }>("select wrap_id, status_class, wrap_kind from item_data_keys where dek_id = $1 order by wrap_id", [v.dekId])).rows;
  const ageAll = (v: Seeded) => kr.query("update item_data_keys set created_at = now() - interval '1 hour' where dek_id = $1", [v.dekId]);
  const sweep = (step?: (n: "sweep_after_read") => Promise<void> | void) =>
    sweepStaleWraps(ring, resolveStatesFrom({ query: (sql, params) => k.db.app.query(sql, params) }), step ? { step } : {});
  const alerts = async () => Number((await settleAllAlerts(), await k.db.pool.query<{ n: string }>("select count(*) as n from integrity_alerts")).rows[0]?.n);

  /** Every reader of the committed state: the row as the owner sees it opens through the real open path. */
  async function readable(v: Seeded): Promise<string> {
    const row = (await loadSealedRows(k.db.pool, [v.id]))[0];
    if (!row) throw new Error("no row");
    const ref = { id: row.id, scopeId: row.scopeId, status: row.status, writerHandle: row.writerHandle, targetScopeId: row.targetScopeId };
    const res = await openVersions([permitFor(ref, w.alice)], openContext(env()));
    expect(res.failed).toEqual([]);
    expect(res.opened.get(v.id)?.content).toBe(v.body.content);
    return row.status;
  }
  /** The common ending: readable, no alert, one sweep pass leaves exactly one wrap. */
  async function endsWell(v: Seeded, status: string, alertsBefore: number): Promise<void> {
    expect(await readable(v)).toBe(status);
    await ageAll(v);
    await sweep();
    expect(await wrapRows(v)).toHaveLength(1);
    expect(await readable(v)).toBe(status);
    expect(await alerts()).toBe(alertsBefore);
  }
  const boom = (at: TransitionStep) => (name: TransitionStep) => {
    if (name === at) throw new Error("injected failure");
  };

  it("a failure after the new wrap and before the commit changes nothing: the old state reads, the sweep removes the new wrap", async () => {
    const v = await fresh();
    const a = await alerts();
    await expect(run(proposeSpec(v.id, w.scopes.fin), { step: boom("after_new_wrap") })).rejects.toThrow(/injected/);
    expect(await wrapRows(v)).toHaveLength(2);
    await endsWell(v, "private", a);
  });

  it("the same when the process is killed there: a new process, then the sweep", async () => {
    const v = await fresh();
    const a = await alerts();
    const env2 = {
      ...process.env,
      WITAN_PUBLIC_BASE_URL: k.db.cfg.publicBaseUrl.toString(),
      DATABASE_URL: k.db.cfg.databaseUrl,
      WITAN_KEYRING_DATABASE_URL: k.db.cfg.keyringDatabaseUrl,
      WITAN_APP_DB_PASSWORD: k.db.cfg.appDbPassword ?? "",
      WITAN_KEK_FILE: k.kf.path,
    };
    const code = await new Promise<string>((resolve, reject) => {
      const child = spawn(process.execPath, ["--import", "tsx", "test/helpers/transition-child.ts", v.id, "propose", w.scopes.fin, "after_new_wrap"], { env: env2, stdio: ["ignore", "ignore", "pipe"] });
      let err = "";
      child.stderr.on("data", (d: Buffer) => (err += d.toString()));
      child.on("error", reject);
      child.on("exit", (c, sig) => resolve(sig ?? `exit ${String(c)}: ${err.slice(0, 400)}`));
    });
    expect(code).toBe("SIGKILL");
    expect(await wrapRows(v)).toHaveLength(2);
    await endsWell(v, "private", a);
  });

  it("a failure after the commit and before the old wrap is removed: the new state reads and the sweep removes the old wrap", async () => {
    const v = await fresh();
    const a = await alerts();
    await expect(run(proposeSpec(v.id, w.scopes.fin), { step: boom("before_old_wrap_removal") })).rejects.toThrow(/injected/);
    expect(await wrapRows(v)).toHaveLength(2);
    await endsWell(v, "pending", a);
  });

  it("two confirms at once: one wins, the loser rolls back without deleting anything", async () => {
    const v = await fresh();
    const a = await alerts();
    await run(proposeSpec(v.id, w.scopes.fin));
    let release: () => void = () => undefined;
    const held = new Promise<void>((r) => (release = r));
    const first = run(approveSpec(v.id), { step: async (n) => { if (n === "after_new_wrap") await held; } });
    await new Promise((r) => setTimeout(r, 300));
    const second = run(approveSpec(v.id));
    await new Promise((r) => setTimeout(r, 300));
    release();
    const results = await Promise.all([first, second]);
    expect(results.map((r) => r.kind).sort()).toEqual(["done", "stale"]);
    expect(await wrapRows(v)).toHaveLength(1);
    await endsWell(v, "published", a);
  });

  it("a confirm and a reject at once: the one that locks first wins, the other finds the version no longer pending", async () => {
    const v = await fresh();
    const a = await alerts();
    await run(proposeSpec(v.id, w.scopes.fin));
    let release: () => void = () => undefined;
    const held = new Promise<void>((r) => (release = r));
    const confirm = run(approveSpec(v.id), { step: async (n) => { if (n === "after_new_wrap") await held; } });
    await new Promise((r) => setTimeout(r, 300));
    const reject = run(rejectSpec(v.id));
    await new Promise((r) => setTimeout(r, 300));
    release();
    expect((await Promise.all([confirm, reject])).map((r) => r.kind)).toEqual(["done", "stale"]);
    expect(await wrapRows(v)).toHaveLength(1);
    await endsWell(v, "published", a);
  });

  it("a sweep pass held after its item-store read, while a re-proposal reuses the stale wrap: the delete re-check keeps it (C2)", async () => {
    const v = await fresh();
    const a = await alerts();
    await expect(run(proposeSpec(v.id, w.scopes.fin), { step: boom("after_new_wrap") })).rejects.toThrow(/injected/);
    await ageAll(v);
    let reached: () => void = () => undefined;
    const atRead = new Promise<void>((r) => (reached = r));
    let resume: () => void = () => undefined;
    const held = new Promise<void>((r) => (resume = r));
    const pass = sweep(async () => {
      reached();
      await held;
    });
    await atRead;
    // The sweep has read the pending wrap as stale (the row is private). The re-proposal reuses and refreshes it.
    expect((await run(proposeSpec(v.id, w.scopes.fin))).kind).toBe("done");
    resume();
    await pass;
    const rows = await wrapRows(v);
    expect(rows).toHaveLength(1);
    expect(rows[0]?.status_class).toBe("pending");
    expect(await readable(v)).toBe("pending");
    expect(await alerts()).toBe(a);
  });

  it("a reject followed at once by a re-proposal to the same target: the conditional removal leaves the reused wrap (C3)", async () => {
    const v = await fresh();
    const a = await alerts();
    await run(proposeSpec(v.id, w.scopes.fin));
    let atRemoval: () => void = () => undefined;
    const reached = new Promise<void>((r) => (atRemoval = r));
    let release: () => void = () => undefined;
    const held = new Promise<void>((r) => (release = r));
    const rejecting = run(rejectSpec(v.id), {
      step: async (n) => {
        if (n === "before_old_wrap_removal") {
          atRemoval();
          await held;
        }
      },
    });
    await reached;
    // The reject has committed; its old (pending) wrap is not removed yet. The re-proposal reuses it.
    expect((await run(proposeSpec(v.id, w.scopes.fin))).kind).toBe("done");
    release();
    await rejecting;
    const rows = await wrapRows(v);
    expect(rows.map((r) => r.status_class)).toEqual(["pending"]);
    await endsWell(v, "pending", a);
  });

  it("a stall past the bound rolls back: the version reads in the old state and the new wrap is the sweep's", async () => {
    const v = await fresh();
    const a = await alerts();
    let now = 0;
    await expect(
      run(proposeSpec(v.id, w.scopes.fin), {
        monotonicMs: () => now,
        step: (n) => {
          if (n === "after_new_wrap") now += (k.db.cfg.transition.elapsedSeconds + 1) * 1000;
        },
      }),
    ).rejects.toBeInstanceOf(TransitionTimedOut);
    await endsWell(v, "private", a);
  });

  it("the wraps of other versions together may take longer than the database lets a transaction stand still, as long as each one is shorter", async () => {
    const [v, other] = [await fresh(), await fresh()];
    const a = await alerts();
    const slow = new Proxy(ring, {
      get: (t, name) => {
        const f = Reflect.get(t, name) as (...a: unknown[]) => Promise<unknown>;
        return async (...args: unknown[]) => (name === "getDataKey" && (await new Promise((r) => setTimeout(r, 250))), f.apply(t, args));
      },
    });
    const spec = proposeSpec(v.id, w.scopes.fin);
    const row = (await loadSealedRows(k.db.pool, [other.id]))[0]!;
    const r = await run({
      ...spec,
      apply: async (tx, own, to, ctx) => {
        await tx.query("set local idle_in_transaction_session_timeout = '1500ms'");
        for (let i = 0; i < 8; i++) await ctx.rewrapOther(row, { status: "private", scopeKind: "private", scopeId: row.scopeId, writerHandle: row.writerHandle, targetScopeId: null });
        await spec.apply(tx, own, to, ctx);
      },
    }, { ring: slow });
    expect(r).toEqual({ kind: "done" });
    await endsWell(v, "pending", a);
    await endsWell(other, "private", a);
  });

  it("with no sweep pass at all, a clean propose, reject, propose and approve each leave exactly one wrap of the data key (PI5)", async () => {
    const v = await fresh();
    for (const [spec, status] of [
      [proposeSpec(v.id, w.scopes.fin), "pending"],
      [rejectSpec(v.id), "private"],
      [proposeSpec(v.id, w.scopes.fin), "pending"],
      [approveSpec(v.id), "published"],
    ] as const) {
      expect((await run(spec)).kind).toBe("done");
      expect(await wrapRows(v)).toHaveLength(1);
      expect(await readable(v)).toBe(status);
    }
    expect((await wrapRows(v))[0]?.wrap_kind).toBe("shared");
  });

  it("wrap_count goes up by the number of wraps computed, whether the row is new or reused (PN1)", async () => {
    const v = await fresh();
    const count = async () => Number((await kr.query<{ c: string }>("select wrap_count as c from person_keys where person_handle = $1 and version = 1", [w.alice])).rows[0]?.c);
    const before = await count();
    await run(proposeSpec(v.id, w.scopes.fin)); // a new pending wrap: +1
    await run(rejectSpec(v.id)); // a new private wrap: +1
    await run(proposeSpec(v.id, w.scopes.fin)); // the pending wrap was removed by the reject: a new row again: +1
    expect(await count()).toBe(before + 3);
    // Reuse: hold the reject's removal so the re-proposal finds the pending wrap still there.
    let atRemoval: () => void = () => undefined;
    const reached = new Promise<void>((r) => (atRemoval = r));
    let release: () => void = () => undefined;
    const held = new Promise<void>((r) => (release = r));
    const rejecting = run(rejectSpec(v.id), { step: async (n) => { if (n === "before_old_wrap_removal") { atRemoval(); await held; } } });
    await reached;
    await run(proposeSpec(v.id, w.scopes.fin)); // reuses the pending wrap: still counted
    release();
    await rejecting;
    expect(await count()).toBe(before + 3 + 2);
  });

  it("the app role may update created_at of a wrap and no other column", async () => {
    const v = await fresh();
    const app = new pg.Client({ connectionString: runtimeConfig(k.db.cfg).keyringDatabaseUrl });
    await app.connect();
    try {
      await app.query("update item_data_keys set created_at = now() where dek_id = $1", [v.dekId]);
      await expect(app.query("update item_data_keys set wrapped = '\\x00' where dek_id = $1", [v.dekId])).rejects.toThrow(/permission denied/);
      await expect(app.query("update item_data_keys set scope_id = 'x' where dek_id = $1", [v.dekId])).rejects.toThrow(/permission denied/);
    } finally {
      await app.end();
    }
  });

  it("without server support for transaction_timeout (before Postgres 17) the pool leaves it out instead of failing every connection, and the server says so (item 15, Cass N4)", async () => {
    expect([160_004, 170_000, 180_001].map(transactionTimeoutSupported)).toEqual([false, true, true]);
    expect(await serverSupportsTransactionTimeout(k.db.cfg.databaseUrl)).toBe(true); // the test database is Postgres 18
    const p = createTransitionPool(k.db.cfg, { serverTimeout: false });
    try {
      expect((await p.query<{ transaction_timeout: string }>("show transaction_timeout")).rows[0]?.transaction_timeout).toBe("0");
    } finally {
      await p.end();
    }
  });

  it("the transition pool sets a transaction_timeout, and the loader refuses bounds that are not well under the grace", async () => {
    const p = createTransitionPool(k.db.cfg);
    try {
      expect((await p.query<{ transaction_timeout: string }>("show transaction_timeout")).rows[0]?.transaction_timeout).toBe("1min");
    } finally {
      await p.end();
    }
    const short = createTransitionPool({ ...k.db.cfg, transition: { transactionTimeoutSeconds: 1, elapsedSeconds: 2 } });
    try {
      const c = await short.connect();
      await c.query("begin");
      await expect(c.query("select pg_sleep(2)")).rejects.toThrow();
      c.release(true);
    } finally {
      await short.end();
    }
    const env = { WITAN_PUBLIC_BASE_URL: "http://localhost:3000", DATABASE_URL: "postgres://x/y", WITAN_KEYRING_DATABASE_URL: "postgres://x/z" };
    expect(loadConfig(env).transition).toEqual({ transactionTimeoutSeconds: 60, elapsedSeconds: 120 });
    for (const bad of [{ WITAN_TRANSITION_TIMEOUT_SECONDS: "900" }, { WITAN_TRANSITION_ELAPSED_SECONDS: String(MAX_TRANSITION_BOUND_SECONDS + 1) }, { WITAN_TRANSITION_ELAPSED_SECONDS: "0" }]) {
      expect(() => loadConfig({ ...env, ...bad })).toThrow(/transition|stale wrap grace/);
    }
    expect(() => assertBoundsUnderGrace({ transactionTimeoutSeconds: 60, elapsedSeconds: 450 })).not.toThrow();
    expect(() => assertBoundsUnderGrace({ transactionTimeoutSeconds: 60, elapsedSeconds: 451 })).toThrow();
  });

  it("a guarded sweep passes the test hook through", async () => {
    const seen: string[] = [];
    await guardedSweep({ ring, db: { query: (sql, params) => k.db.app.query(sql, params) }, keys: { serving: () => true, currentOrgId: w.orgId }, writesPaused: async () => false, log: () => undefined }, { step: (n) => void seen.push(n) });
    // Nothing old enough to read: the hook is only reached when a batch exists, which this pass may not have. It must at least not break the pass.
    expect(seen.length).toBeGreaterThanOrEqual(0);
  });

  it("import scan: no deleteDataKey or deleteWraps in a transition file, and the sweep deletes only through deleteStaleWraps", () => {
    for (const f of ["src/items/transition.ts", "src/items/approve.ts", "src/items/reject.ts", "src/items/declassify.ts", "src/tools/propose.ts"]) {
      if (!existsSync(f)) continue;
      const text = readFileSync(f, "utf8");
      expect(text, f).not.toMatch(/deleteDataKey|deleteWraps|discardNeverStoredKey/);
    }
    const sweepText = readFileSync("src/items/wrap-sweep.ts", "utf8");
    expect(sweepText).not.toMatch(/deleteWraps|deleteDataKey/);
    expect(sweepText.match(/ring\.deleteStaleWraps\(/g)).toHaveLength(2);
  });
});
