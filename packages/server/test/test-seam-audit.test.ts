// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import Fastify, { type FastifyInstance } from "fastify";
import pg from "pg";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { surviveLostConnections } from "../src/db/lost-connection.js";
import { createGate, type AuditGate } from "../src/audit/gate.js";
import type { ChainHead, VerifyResult } from "../src/audit/schema-types.js";
import { runAuditCli } from "../src/cli/audit.js";
import { createSessions } from "../src/auth/sessions.js";
import { OffsetClock } from "../src/clock.js";
import { BuiltinDirectory } from "../src/directory/builtin.js";
import { runtimeConfig } from "../src/db/roles.js";
import { createKeyringStore, type KeyringStore } from "../src/keyring/store.js";
import { AuditSeamControl, auditHooks } from "../src/test-seam/audit-seam.js";
import { Faults } from "../src/test-seam/faults.js";
import { registerTestSeam } from "../src/test-seam/index.js";
import { allRows, startAuditForTest, type AuditHarness } from "./helpers/audit.js";
import { startKeyed, type Keyed } from "./helpers/keys.js";
import { FakeEmbedder } from "./helpers/search.js";
import { memorySigner } from "./helpers/signer.js";

const sleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));
class Exited extends Error {}

// The audit part of the test seam (REQ-SEC-068, REQ-AUD-041 item 3, REQ-AUD-020): verify, head and a real audited action, the audit fault targets and the
// pause hooks, and a content-free audit section of the inspection hook. No route appends a record itself.
describe("test seam: the audit log", () => {
  let k: Keyed;
  let h: AuditHarness;
  let app: FastifyInstance;
  let kr: pg.Pool;
  let gate: AuditGate;
  let ring: KeyringStore;
  const faults = new Faults();
  const exits: number[] = [];
  const control = new AuditSeamControl({
    exit: (code) => {
      exits.push(code);
      throw new Exited();
    },
  });
  const q = (sql: string, params: unknown[] = []) => k.db.pool.query(sql, params);

  const call = (method: "GET" | "POST" | "DELETE", url: string, payload?: unknown) =>
    app.inject({ method, url, remoteAddress: "127.0.0.1", ...(payload !== undefined ? { payload: payload as object } : {}) });
  const act = () => call("POST", "/__test/audit/action", { username: "admin" });
  const window_ = async () => Number((await q("select window_seconds as w from read_log_state")).rows[0]?.w);
  const count = async () => (await allRows(k.db.pool)).length;
  const verifyBody = async (path = "/__test/audit/verify") => JSON.parse((await call("GET", path)).body) as VerifyResult;
  async function cli(args: string[]): Promise<string> {
    const out: string[] = [];
    await runAuditCli(args, { cfg: k.db.cfg, clock: k.clock, out: (m) => out.push(m), err: () => undefined });
    return out.join("\n");
  }

  beforeAll(async () => {
    k = await startKeyed();
    h = await startAuditForTest(k, { hooks: auditHooks(faults, control) });
    ring = createKeyringStore(runtimeConfig(k.db.cfg));
    gate = createGate({ keys: k.keys, ring, pool: k.db.app, clock: k.clock, log: () => undefined });
    await gate.evaluate();
    kr = new pg.Pool({ connectionString: k.db.cfg.keyringDatabaseUrl, max: 2 });
    surviveLostConnections(kr);
    const clock = new OffsetClock();
    app = Fastify({ trustProxy: true });
    registerTestSeam(app, {
      pool: k.db.pool,
      clock,
      env: "test",
      sessions: createSessions(k.db.pool, clock),
      signer: await memorySigner(),
      ring,
      keys: k.keys,
      embedder: new FakeEmbedder(),
      keyringPool: kr,
      faults,
      audit: { audit: h.audit, control, appPool: k.db.app, ring, gate, directory: new BuiltinDirectory(k.db.app) },
    });
    await app.ready();
  });
  afterAll(async () => {
    await app.close();
    await kr.end().catch(() => undefined);
    await ring.close();
    await h.stop();
    await k.stop();
  });
  beforeEach(async () => {
    faults.clear();
    control.reset();
    exits.length = 0;
    await q("update read_log_state set window_seconds = 28800, resume_at = null");
  });

  describe("verify, head and the audited action", () => {
    it("the seam action is a real audited action: it raises the window by one second through the production function and writes one record", async () => {
      const before = await count();
      const res = await act();
      expect(res.statusCode).toBe(200);
      expect(JSON.parse(res.body)).toEqual({ old: 28800, new: 28801 });
      expect(await window_()).toBe(28801);
      const added = (await allRows(k.db.pool)).slice(before);
      expect(added).toHaveLength(1);
      expect(added[0]).toMatchObject({ action: "setting.observation_window", actor_kind: "person", attrs: { old: "28800", new: "28801" } });
    });

    it("the verify route gives the CLI's result on an intact log and on a tampered one, and head gives the CLI's head", async () => {
      await act();
      const intact = await verifyBody();
      expect(intact.result).toBe("intact");
      expect(intact).toEqual(JSON.parse(await cli(["verify", "--json"])));
      expect(JSON.parse((await call("GET", "/__test/audit/head")).body)).toEqual(JSON.parse(await cli(["head", "--json"])));

      const mac = (await q("select mac from audit_records where seq = 2")).rows[0]?.mac as Buffer;
      await q("update audit_records set mac = gen_random_bytes(32) where seq = 2");
      try {
        const broken = await verifyBody();
        expect(broken.result).toBe("broken");
        expect(broken).toEqual(JSON.parse(await cli(["verify", "--json"])));
        // `head` never gives the head of a log that is not intact: it gives what verify gives.
        expect(JSON.parse((await call("GET", "/__test/audit/head")).body)).toEqual(broken);
      } finally {
        await q("update audit_records set mac = $1 where seq = 2", [mac]);
      }
      expect((await verifyBody()).result).toBe("intact");
    });

    it("kept heads go in as expect parameters: a kept head that is in the log is found, one with a changed MAC is not", async () => {
      const head = JSON.parse((await call("GET", "/__test/audit/head")).body) as ChainHead;
      await act();
      const url = (hs: ChainHead[]) => `/__test/audit/verify?${hs.map((x) => `expect=${encodeURIComponent(JSON.stringify(x))}`).join("&")}`;
      const ok = await verifyBody(url([head]));
      expect(ok).toMatchObject({ result: "intact", expected_heads: [{ seq: head.seq, found: true }] });
      const bad = await verifyBody(url([{ ...head, mac: head.mac.replace(/^./, (c) => (c === "0" ? "1" : "0")) }]));
      expect(bad).toMatchObject({ result: "broken", first_failure: { seq: head.seq, reason: "kept_head_missing" } });
      expect((await call("GET", "/__test/audit/verify?expect=not-json")).statusCode).toBe(400);
    });

    it("the action cannot lower the window and takes no value: a body with seconds is refused, and a window at the cap is refused", async () => {
      const n = await count();
      expect((await call("POST", "/__test/audit/action", { username: "admin", seconds: 3600 })).statusCode).toBe(400);
      expect((await call("POST", "/__test/audit/action", {})).statusCode).toBe(400);
      expect((await call("POST", "/__test/audit/action", { username: "nobody" })).statusCode).toBe(404);
      expect(await window_()).toBe(28800);
      await q("update read_log_state set window_seconds = 86400");
      expect((await act()).statusCode).toBe(409);
      expect(await window_()).toBe(86400);
      expect(await count()).toBe(n);
    });

    it("a window too short to name in a record fails the action as refused, and nothing changes", async () => {
      await q("update read_log_state set window_seconds = 60");
      const n = await count();
      expect((await act()).statusCode).toBe(409);
      expect(await window_()).toBe(60);
      expect(await count()).toBe(n);
    });
  });

  describe("fault targets and pause hooks", () => {
    const setFault = (target: string, mode: string) => call("POST", "/__test/faults", { target, mode });

    it("audit_append in mode error makes the action unavailable and leaves no record and no change", async () => {
      const before = { n: await count(), w: await window_() };
      expect((await setFault("audit_append", "error")).statusCode).toBe(204);
      const res = await act();
      expect(res.statusCode).toBe(503);
      expect(JSON.parse(res.body)).toEqual({ error: "unavailable" });
      expect({ n: await count(), w: await window_() }).toEqual(before);
      await call("DELETE", "/__test/faults");
      expect((await act()).statusCode).toBe(200);
    });

    it("audit_append in mode timeout fails after a delay longer than the caller's bound", async () => {
      await setFault("audit_append", "timeout");
      const t0 = Date.now();
      const res = await act();
      expect(res.statusCode).toBe(503);
      expect(Date.now() - t0).toBeGreaterThanOrEqual(2000);
    });

    it("action_write throws after the record is appended and before the commit: neither the record nor the effect remains", async () => {
      const before = { n: await count(), w: await window_() };
      expect((await setFault("action_write", "error")).statusCode).toBe(204);
      const res = await act();
      expect(res.statusCode).toBe(503);
      expect({ n: await count(), w: await window_() }).toEqual(before);
    });

    it("the audit fault targets accept only the modes that mean something", async () => {
      expect((await call("POST", "/__test/faults", { target: "audit_append", mode: "respond", response: {} })).statusCode).toBe(400);
      expect((await call("POST", "/__test/faults", { target: "audit_append", mode: "http_500" })).statusCode).toBe(400);
      expect((await call("POST", "/__test/faults", { target: "action_write", mode: "timeout" })).statusCode).toBe(400);
      expect((await call("POST", "/__test/faults", { target: "audit_append", mode: "error", failFromCall: 2 })).statusCode).toBe(400);
    });

    it("a hold on afterSeqAssigned blocks a second action until it is released, and the records come out in order", async () => {
      const before = await count();
      expect((await call("POST", "/__test/audit-hook", { point: "afterSeqAssigned", mode: "hold" })).statusCode).toBe(204);
      const first = act();
      for (let i = 0; i < 100 && control.held() < 1; i++) await sleep(50);
      expect(control.held()).toBe(1);
      const second = act();
      expect(await Promise.race([second.then(() => "done"), sleep(400).then(() => "blocked")])).toBe("blocked");
      expect(await Promise.race([first.then(() => "done"), sleep(100).then(() => "blocked")])).toBe("blocked");
      const released = await call("POST", "/__test/audit-hook/release");
      expect(JSON.parse(released.body)).toEqual({ released: 1 });
      expect([(await first).statusCode, (await second).statusCode]).toEqual([200, 200]);
      const added = (await allRows(k.db.pool)).slice(before);
      expect(added.map((r) => r.seq)).toEqual([(added[0] as { seq: number }).seq, (added[0] as { seq: number }).seq + 1]);
    });

    it("exit mode at afterAppend stops the process after the append and before the commit (the exit is injected here): nothing is committed", async () => {
      const before = { n: await count(), w: await window_() };
      expect((await call("POST", "/__test/audit-hook", { point: "afterAppend", mode: "exit" })).statusCode).toBe(204);
      const res = await act();
      expect(exits).toEqual([137]);
      expect(res.statusCode).toBe(503);
      expect({ n: await count(), w: await window_() }).toEqual(before);
      expect((await act()).statusCode).toBe(200); // one shot: the next call goes through
    });

    it("the hook routes refuse a point or mode they do not know, and a release with nothing held releases none", async () => {
      expect((await call("POST", "/__test/audit-hook", { point: "afterCommit", mode: "hold" })).statusCode).toBe(400);
      expect((await call("POST", "/__test/audit-hook", { point: "afterAppend", mode: "sleep" })).statusCode).toBe(400);
      expect((await call("POST", "/__test/audit-hook", { point: "afterAppend", mode: "hold", extra: 1 })).statusCode).toBe(400);
      expect(JSON.parse((await call("POST", "/__test/audit-hook/release")).body)).toEqual({ released: 0 });
    });
  });

  describe("the inspection hook's audit section", () => {
    it("is content-free: the head, whether a floor and a marker exist, whether the floor's tag verifies, the gate, the hooks, and whether an action is in progress", async () => {
      await act();
      const res = await call("GET", "/__test/inspect/act_unknown");
      const audit = JSON.parse(res.body).audit;
      const last = (await allRows(k.db.pool)).at(-1) as Awaited<ReturnType<typeof allRows>>[number];
      const floor = (await ring.auditFloor()) as NonNullable<Awaited<ReturnType<typeof ring.auditFloor>>>;
      expect(audit).toMatchObject({
        head: { seq: last.seq, epoch: last.epoch, mac: last.mac.toString("hex"), time: last.time_text },
        floor: { present: true, seq: floor.seq, tag_ok: true },
        marker: { present: false },
        gate: { state: "ready" },
        hook: { held: 0 },
        action_in_progress: false,
      });
      const text = JSON.stringify(audit);
      expect(text).not.toContain(floor.tag.toString("hex"));
      for (const field of ["actor", "refs", "attrs", "action_id", "trace_id", "detail", "counts"]) expect(text).not.toContain(`"${field}"`);
    });

    it("says whether an actions_in_progress row exists for the ID asked about", async () => {
      await q("insert into actions_in_progress (action_id, kind, subject_handle, state) values ('act_seamprobe', 'version.delete', null, 'running')");
      expect(JSON.parse((await call("GET", "/__test/inspect/act_seamprobe")).body).audit.action_in_progress).toBe(true);
      expect(JSON.parse((await call("GET", "/__test/inspect/act_other")).body).audit.action_in_progress).toBe(false);
    });

    it("shows a floor whose tag does not verify, with its seq and no value", async () => {
      const floor = (await ring.auditFloor()) as NonNullable<Awaited<ReturnType<typeof ring.auditFloor>>>;
      const owner = new pg.Client({ connectionString: k.db.cfg.keyringDatabaseUrl });
      await owner.connect();
      try {
        await owner.query("update audit_chain_floor set tag = decode(repeat('07', 32), 'hex')");
        const bad = JSON.parse((await call("GET", "/__test/inspect/x")).body).audit;
        expect(bad.floor).toEqual({ present: true, seq: floor.seq, tag_ok: false });
      } finally {
        await owner.query("update audit_chain_floor set tag = $1", [floor.tag]);
        await owner.end();
      }
      expect(JSON.parse((await call("GET", "/__test/inspect/x")).body).audit.floor.tag_ok).toBe(true);
    });
  });

  describe("no route reads or writes a record's content", () => {
    it("none of the audit routes returns a record field, and the routes other than the action append nothing", async () => {
      const bodies = [await call("GET", "/__test/audit/verify"), await call("GET", "/__test/audit/head"), await act()];
      for (const b of bodies) {
        for (const field of ["actor", "refs", "attrs", "action_id", "trace_id", "detail", "counts", "actor_kind"]) expect(b.body).not.toContain(`"${field}"`);
      }
      const n = await count();
      await call("GET", "/__test/audit/verify");
      await call("GET", "/__test/audit/head");
      await call("GET", "/__test/inspect/x");
      expect(await count()).toBe(n);
    });
  });
});
