// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The read audit (REQ-CRYPT-073, 074, 131; REQ-AUTHZ-043; TC-CRYPT-023): what every path that decrypts a title or content records, that nothing is given out
// without its record, the stored form, the period keys, the retention, and the local operator's command.
import pg from "pg";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { surviveLostConnections } from "../../src/db/lost-connection.js";
import { settleAlerts } from "../../src/alerts/raise.js";
import { createServer } from "../../src/bootstrap.js";
import { parseReadAuditArgs, ReadAuditUsage, runReadAudit } from "../../src/cli/read-audit.js";
import { runtimeConfig } from "../../src/db/roles.js";
import { ReadAudit, createReadAuditSink, expireReadAudit, startReadAuditMaintenance, weekOf, type ReadRecord } from "../../src/items/read-audit.js";
import { createKeyringStore } from "../../src/keyring/store.js";
import { ContextRejected } from "../../src/authz/context.js";
import { brainGet } from "../../src/tools/get.js";
import { UNAVAILABLE } from "../../src/tools/result.js";
import { brainSearch } from "../../src/tools/search.js";
import { addAgent, addGrant } from "../helpers/authz.js";
import { startApprovalEnv, type ApprovalEnv } from "../helpers/approval.js";
import { Browser } from "../helpers/factors.js";
import { APP_TEST_PASSWORD } from "../helpers/testdb.js";
import { SESSION } from "../helpers/tools.js";

const NOW = "2026-12-03T10:00:00.000Z";

describe("the read audit", () => {
  let a: ApprovalEnv;
  let carol: Browser;
  let ring: pg.Pool;
  /** The registry reference of the agent `ag-all`. */
  let agRef: string;
  beforeAll(async () => {
    a = await startApprovalEnv();
    ring = new pg.Pool({ connectionString: a.e.k.db.cfg.keyringDatabaseUrl, max: 2 });
    surviveLostConnections(ring);
    carol = await a.browserFor(a.e.w.carol);
    agRef = (await pool().query<{ ref: string }>("select ref from agents where client_id = 'ag-all'")).rows[0]?.ref as string;
    await addAgent(pool(), a.e.w.orgId, "ag-rej", "approved");
    await addGrant(pool(), "ag-rej", { selector: "groups", actions: ["read", "reject"], effect: "allow" });
  });
  afterAll(async () => {
    await ring?.end();
    await a?.stop();
  });
  beforeEach(async () => {
    await a.e.reset();
    a.e.audit.current = a.audit.audit;
    await pool().query("delete from proposals");
    await settleAlerts(a.e.k.db.app);
    await pool().query("delete from integrity_alerts");
  });
  afterEach(async () => {
    await pool().query("drop trigger if exists refuse_read_audit on read_audit");
  });

  const pool = () => a.e.k.db.pool;
  const fin = () => a.e.w.scopes.fin;
  const org = (title = "Policy", content = "policy text") => a.e.put({ scope: a.e.w.scopes.org, kind: "org", writer: a.e.w.carol, title, content });
  const mine = (title = "Draft") => a.e.put({ scope: a.e.w.scopes.priv.alice, kind: "private", writer: a.e.w.alice, title, content: "mine" });
  const reject = (id: string) => a.e.call("brain_reject", { item_id: id }, { person: a.e.w.carol, agent: "ag-rej" });
  const withdraw = (id: string) => a.e.call("brain_withdraw", { item_id: id }, { person: a.e.w.alice });
  const listPending = (limit: number) => a.e.call("brain_list_pending", { limit }, { person: a.e.w.carol });
  const get = (id: string) => a.e.call("brain_get", { item_id: id }, { person: a.e.w.bob });

  /** `witan read-audit` in this process, with the owner's configuration. */
  async function command(...argv: string[]) {
    const out: string[] = [];
    const err: string[] = [];
    const code = await runReadAudit(argv, { cfg: a.e.k.db.cfg, clock: a.e.k.clock, out: (m) => out.push(m), err: (m) => err.push(m) });
    return { code, out, err: err.join("\n"), lines: out.map((l) => JSON.parse(l) as Record<string, unknown>) };
  }
  const records = async () => (await command()).lines;
  const rows = async () => (await pool().query<{ record_id: string; person_handle: string; day: string; key_id: string; sealed: Buffer }>("select record_id, person_handle, day::text, key_id, sealed from read_audit")).rows;
  const alerts = async () => {
    await settleAlerts(a.e.k.db.app);
    return (await pool().query("select kind, subject_type, subject, operator_ref, occurrences::int as count from integrity_alerts")).rows;
  };
  const ALERT = { kind: "read_audit", subject_type: "none", subject: null, operator_ref: null };
  /** Every insert into the read audit fails, as when its table cannot be written. */
  async function breakWrites() {
    await pool().query("create or replace function refuse_read_audit() returns trigger language plpgsql as $$ begin raise exception 'no'; end $$");
    await pool().query("create trigger refuse_read_audit before insert on read_audit for each row execute function refuse_read_audit()");
  }

  describe("what a request records", () => {
    it("brain_get: one record with the person, the agent, the session, the time and the version, shown as content", async () => {
      const id = await org();
      expect((await get(id)).isError).toBe(false);
      const [r, ...rest] = await records();
      expect(rest).toEqual([]);
      expect(r).toEqual({ record_id: expect.stringMatching(/^ra_/), time: NOW, person: a.e.w.bob, agent: agRef, client_id: "ag-all", session: SESSION, versions: [{ id, shown: "content" }], day: "2026-12-03", key_id: expect.stringMatching(/^rk_/) });
    });

    it("a request that decrypts nothing records nothing", async () => {
      await get("iv_00000000000000000000000000");
      await a.e.call("brain_search", { query: "nothing" }, { person: a.e.w.bob });
      await a.e.call("brain_remember", { title: "New", content: "text" }, { person: a.e.w.alice });
      expect(await rows()).toEqual([]);
    });

    it("brain_search: one record for the call, not one for each result", async () => {
      const ids = [await org("Policy one"), await org("Policy two"), await org("Policy three")];
      const o = await a.e.call("brain_search", { query: "policy" }, { person: a.e.w.bob });
      expect((o.structured as { results: unknown[] }).results).toHaveLength(3);
      const [r, ...rest] = await records();
      expect(rest).toEqual([]);
      expect(new Set((r?.["versions"] as Array<{ id: string }>).map((v) => v.id))).toEqual(new Set(ids));
      expect((r?.["versions"] as Array<{ shown: string }>).every((v) => v.shown === "content")).toBe(true);
    });

    it("brain_propose: the version it returns", async () => {
      const id = await mine();
      expect((await a.e.call("brain_propose", { item_id: id, target_scope_id: fin() }, { person: a.e.w.alice })).isError).toBe(false);
      expect(await records()).toMatchObject([{ person: a.e.w.alice, agent: agRef, versions: [{ id, shown: "content" }] }]);
    });

    it("brain_withdraw: the version it returns; one it refuses to open is not recorded", async () => {
      const id = await a.proposal();
      expect((await withdraw(id)).isError).toBe(false);
      expect(await records()).toMatchObject([{ person: a.e.w.alice, agent: agRef, versions: [{ id, shown: "content" }] }]);
      expect((await withdraw(id)).isError).toBe(true);
      expect(await rows()).toHaveLength(1);
    });

    it("brain_reject: the version it returns; one it refuses to open is not recorded", async () => {
      const id = await a.proposal();
      expect((await reject(id)).isError).toBe(false);
      expect(await records()).toMatchObject([{ person: a.e.w.carol, client_id: "ag-rej", versions: [{ id, shown: "content" }] }]);
      expect((await reject(id)).isError).toBe(true);
      expect(await rows()).toHaveLength(1);
    });

    it("brain_withdraw: the version it returns; one whose content does not open is taken back without a record", async () => {
      const [id, damaged] = [await a.proposal(), await a.proposal()];
      expect((await withdraw(id)).isError).toBe(false);
      await pool().query("update item_versions set body = set_byte(body, length(body) - 1, get_byte(body, length(body) - 1) # 1) where id = $1", [damaged]);
      expect((await withdraw(damaged)).isError).toBe(true);
      expect((await a.stateOf(damaged)).status).toBe("private");
      expect(await records()).toMatchObject([{ person: a.e.w.alice, agent: agRef, versions: [{ id, shown: "content" }] }]);
    });

    it("brain_list_pending: what is on the page as content, what was opened and left out as none, and nothing of the rest of the queue", async () => {
      const [hidden, shown] = [await a.proposal(), await a.proposal({ writer: a.e.w.carol, target: a.e.w.scopes.org, kind: "org" })];
      const rest = await a.proposal({ writer: a.e.w.carol, target: a.e.w.scopes.org, kind: "org" });
      for (const [i, id] of [hidden, shown, rest].entries()) await pool().query("update item_versions set created_at = timestamptz '2026-12-01T10:00:00Z' + make_interval(mins => $2) where id = $1", [id, i]);
      const good = (await pool().query<{ sealed_name: Buffer }>("select sealed_name from scopes where id = $1", [fin()])).rows[0]?.sealed_name;
      // The text of the first one is opened, and then its place has no name to show.
      await pool().query("update scopes set sealed_name = set_byte(sealed_name, 30, get_byte(sealed_name, 30) # 255) where id = $1", [fin()]);
      try {
        expect((await listPending(1)).structured).toMatchObject({ items: [{ item: { id: shown } }], next_cursor: expect.any(String) });
      } finally {
        await pool().query("update scopes set sealed_name = $2 where id = $1", [fin(), good]);
      }
      expect(await records()).toMatchObject([{ person: a.e.w.carol, agent: agRef, versions: [{ id: hidden, shown: "none" }, { id: shown, shown: "content" }] }]);
    });

    it("the approval queue shows titles, the version page content; neither names an agent, and both name the page session by its record ID", async () => {
      const id = await a.proposal();
      expect((await carol.req("GET", "/approvals")).body).toContain("Forecast note");
      expect((await carol.req("GET", `/approvals/${id}`)).body).toContain("Numbers for the quarter");
      const got = (await records()).map((r) => ({ person: r["person"], agent: r["agent"], session: r["session"], versions: r["versions"] }));
      const session = (await pool().query<{ id: string }>("select s.id from page_sessions s join persons p on p.id = s.person_id where p.person_handle = $1", [a.e.w.carol])).rows[0]?.id;
      expect(got).toHaveLength(2);
      for (const shown of ["title", "content"]) expect(got).toContainEqual({ person: a.e.w.carol, agent: null, session, versions: [{ id, shown }] });
    });

    it("the approval page of a correction: its content, and the title alone of the version it replaces, in one record", async () => {
      const old = await a.e.put({ scope: fin(), kind: "group", status: "published", writer: a.e.w.carol, title: "Old forecast", content: "The wrong number" });
      const o = await a.e.call("brain_supersede", { item_id: old, title: "New forecast", content: "The right number" }, { person: a.e.w.alice });
      const id = (o.structured as { item: { id: string } }).item.id;
      expect(await rows()).toEqual([]); // the correction holds only what the caller sent: nothing of the old version was opened
      expect((await carol.req("GET", `/approvals/${id}`)).body).toContain("Old forecast");
      const got = await records();
      expect(got).toHaveLength(1);
      expect(got[0]).toMatchObject({ person: a.e.w.carol, agent: null });
      expect(new Set((got[0]?.["versions"] as unknown[]).map((v) => JSON.stringify(v)))).toEqual(new Set([{ id, shown: "content" }, { id: old, shown: "title" }].map((v) => JSON.stringify(v))));
    });

    it("the declassification page: the proposal and the sources it shows, opened in two steps, in one record", async () => {
      const src = await a.e.put({ scope: fin(), kind: "group", status: "published", writer: a.e.w.carol, title: "Finance source", content: "Salary bands" });
      const id = await a.proposal({ target: a.e.w.scopes.org, kind: "org", requires: [fin()] });
      await a.e.source(id, src, "declared", fin());
      const req = (await pool().query<{ id: string }>("select id from declassifications where proposal_version_id = $1", [id])).rows[0]?.id;
      expect((await carol.req("GET", `/declassifications/${req}`)).body).toContain("Salary bands");
      expect(await records()).toMatchObject([{ person: a.e.w.carol, agent: null, versions: [{ id, shown: "content" }, { id: src, shown: "content" }] }]);
    });

    it("a request that fails after the decryption still leaves its record, which says that nothing was shown", async () => {
      const id = await org();
      await pool().query("create or replace function refuse_read_log() returns trigger language plpgsql as $$ begin raise exception 'no'; end $$");
      await pool().query("create trigger refuse_read_log before insert on readlog.entries for each row execute function refuse_read_log()");
      try {
        expect(await get(id)).toBe(UNAVAILABLE);
      } finally {
        await pool().query("drop trigger refuse_read_log on readlog.entries");
      }
      expect(await records()).toMatchObject([{ person: a.e.w.bob, versions: [{ id, shown: "none" }] }]);
    });

    it.each([
      ["fails", () => Promise.reject(new Error("gone"))],
      ["is answered with a rollback", (query: (sql: string) => unknown) => query("rollback")],
    ])("a commit that %s leaves a record that says nothing was shown", async (_how, commit) => {
      const id = await org();
      const written: Array<ReadRecord & { inTransaction: boolean }> = [];
      const deps = a.e.depsFor();
      const failing = { query: deps.context.pool.query.bind(deps.context.pool), connect: async () => {
        const c = await deps.context.pool.connect();
        const query = c.query.bind(c) as (...x: unknown[]) => unknown;
        return new Proxy(c, { get: (t, p) => (p === "query" ? (sql: unknown, ...rest: unknown[]) => (sql === "commit" ? commit(query) : query(sql, ...rest)) : p === "release" ? t.release.bind(t) : Reflect.get(t, p)) });
      } } as unknown as typeof deps.context.pool;
      const o = await brainGet({ ...deps, context: { ...deps.context, pool: failing, readAudit: { write: async (r, db) => void written.push({ inTransaction: db !== undefined, ...r }) } } }, a.e.token(a.e.w.bob), { item_id: id });
      expect(o).toBe(UNAVAILABLE);
      const who = { person: a.e.w.bob, agent: { ref: agRef, clientId: "ag-all" }, session: SESSION };
      expect(written).toEqual([
        { inTransaction: true, ...who, versions: [{ id, shown: "content" }] }, // gone with the transaction
        { inTransaction: false, ...who, versions: [{ id, shown: "none" }] },
      ]);
    });

    it.each([
      ["brain_get", ["begin", "record", "commit"]],
      // It may have waited for its turn: whether it may read at all is decided again in the transaction that reads and records (REQ-TOOL-014 item 5).
      ["brain_search", ["begin", "decision", "record", "commit"]],
    ])("the record of an answer of %s goes with the request's own commit: no second connection and no second commit", async (tool, expected) => {
      const id = await org();
      const app = a.e.k.db.app;
      const connections: string[] = [];
      const spy = (c: pg.PoolClient) => {
        const query = c.query.bind(c) as (...x: unknown[]) => unknown;
        (c as unknown as { query: unknown }).query = (sql: unknown, ...rest: unknown[]) => {
          if (typeof sql === "string" && (/^(begin|commit)/.test(sql) || sql.includes("into read_audit"))) connections.push(sql.includes("read_audit") ? "record" : sql.slice(0, 6).trim());
          if (typeof sql === "string" && sql.startsWith("select status, ref from agents")) connections.push("decision");
          return query(sql, ...rest);
        };
      };
      const connect = app.connect.bind(app);
      const wrapped = new WeakSet<object>();
      const pooled = new Proxy(app, {
        get: (t, k) =>
          k === "connect" ? async () => { const c = await connect(); if (!wrapped.has(c)) { wrapped.add(c); spy(c); } return c; }
          : k === "query" ? (sql: unknown, ...rest: unknown[]) => { if (typeof sql === "string" && sql.includes("into read_audit")) connections.push("record on its own"); return (t.query as (...x: unknown[]) => unknown)(sql, ...rest); }
          : Reflect.get(t, k),
      });
      const deps = a.e.depsFor();
      const d = { ...deps, context: { ...deps.context, pool: pooled } };
      expect((await (tool === "brain_get" ? brainGet(d, a.e.token(a.e.w.bob), { item_id: id }) : brainSearch(d, a.e.token(a.e.w.bob), { query: "policy" }))).isError).toBe(false);
      expect(connections).toEqual(expected);
    });

    it("a search whose agent is blocked while it waits for its turn opens nothing and records nothing", async () => {
      await org();
      const deps = a.e.depsFor();
      const turn = async () => {
        await pool().query("update agents set return_status = status, status = 'blocked' where client_id = 'ag-all'");
        return () => undefined;
      };
      try {
        await expect(brainSearch({ ...deps, searches: { turn } as unknown as typeof deps.searches }, a.e.token(a.e.w.bob), { query: "policy" })).rejects.toBeInstanceOf(ContextRejected);
      } finally {
        await pool().query("update agents set status = 'approved', return_status = null where client_id = 'ag-all'");
      }
      expect(await rows()).toEqual([]);
    });

    it("reads go on, and are recorded, while writes are paused after a restore", async () => {
      const id = await org();
      await pool().query("update read_log_state set resume_at = $1", [new Date("2026-12-03T18:00:00Z")]);
      try {
        expect((await get(id)).isError).toBe(false);
      } finally {
        await pool().query("update read_log_state set resume_at = null");
      }
      expect(await rows()).toHaveLength(1);
    });
  });

  describe("no record, no text (REQ-AUTHZ-043)", () => {
    it("each tool answers unavailable, and a proposal is neither made, rejected nor taken back", async () => {
      const [id, draft, proposal] = [await org(), await mine(), await a.proposal()];
      await breakWrites();
      expect(await get(id)).toBe(UNAVAILABLE);
      expect(await a.e.call("brain_search", { query: "policy" }, { person: a.e.w.bob })).toBe(UNAVAILABLE);
      expect(await a.e.call("brain_propose", { item_id: draft, target_scope_id: fin() }, { person: a.e.w.alice })).toBe(UNAVAILABLE);
      expect((await a.stateOf(draft)).status).toBe("private");
      expect(await withdraw(proposal)).toBe(UNAVAILABLE);
      expect(await reject(proposal)).toBe(UNAVAILABLE);
      expect(await withdraw(proposal)).toBe(UNAVAILABLE);
      expect(await listPending(10)).toBe(UNAVAILABLE);
      expect((await a.stateOf(proposal)).status).toBe("pending");
    });

    it("the pages show no title and no content", async () => {
      const id = await a.proposal();
      await breakWrites();
      for (const path of ["/approvals", `/approvals/${id}`]) {
        const res = await carol.req("GET", path);
        expect(res.statusCode, path).toBe(503);
        expect(res.body).not.toContain("Forecast note");
        expect(res.body).not.toContain("Numbers for the quarter");
      }
    });

    it("the opener refuses a version after the record was written, and an answer cannot show a version that was not noted", async () => {
      const seen: ReadRecord[] = [];
      const make = () => new ReadAudit({ write: async (r) => void seen.push(r) }, { person: "p", agent: null, session: "s" });
      const late = make();
      late.decrypted("v1");
      await late.write(null);
      expect(() => late.decrypted("v2")).toThrow();
      await late.write({ ids: ["v1"], as: "content" });
      expect(seen).toHaveLength(1);
      // A wrong list stores nothing itself; the end of the request then records what was opened, as not shown.
      const wrong = make();
      wrong.decrypted("v1");
      await expect(wrong.write({ ids: ["v9"], as: "content" })).rejects.toThrow();
      expect(seen).toHaveLength(1);
      await wrong.writeNotShown();
      expect(seen[1]?.versions).toEqual([{ id: "v1", shown: "none" }]);
    });

    it("an answer can show the text of one version and the title of another", async () => {
      const seen: ReadRecord[] = [];
      const page = new ReadAudit({ write: async (r) => void seen.push(r) }, { person: "p", agent: null, session: "s" });
      for (const v of ["v1", "v2", "v3"]) page.decrypted(v);
      await page.write(new Map([["v1", "content"], ["v2", "title"]]));
      expect(seen[0]?.versions).toEqual([{ id: "v1", shown: "content" }, { id: "v2", shown: "title" }, { id: "v3", shown: "none" }]);
    });
  });

  describe("the stored form (REQ-CRYPT-074)", () => {
    it("a row holds the four clear fields and nothing else readable; the serving role can add a row and do nothing else to it", async () => {
      const id = await org();
      await get(id);
      const cols = (await pool().query<{ c: string }>("select column_name as c from information_schema.columns where table_name = 'read_audit' order by ordinal_position")).rows.map((r) => r.c);
      expect(cols).toEqual(["record_id", "person_handle", "day", "key_id", "sealed"]);
      const [row] = await rows();
      expect(row).toMatchObject({ person_handle: a.e.w.bob, day: "2026-12-03" });
      for (const secret of [id, "ag-all", SESSION, "10:00:00", "content", "Policy"]) expect(row?.sealed.includes(Buffer.from(secret)), secret).toBe(false);
      for (const sql of ["select * from read_audit", "delete from read_audit", "update read_audit set day = day", "select witan_read_audit_expire_at('2030-01-01')"]) {
        await expect(a.e.k.db.app.query(sql), sql).rejects.toMatchObject({ code: "42501" });
      }
      const priv = await pool().query<{ g: string }>("select a.privilege_type as g from pg_class c, aclexplode(c.relacl) a where c.relname = 'read_audit' and a.grantee = 'witan_app'::regrole");
      expect(priv.rows).toEqual([{ g: "INSERT" }]);
      // Nor a row of another form than the server writes: what it holds in clear is printed by the command.
      const insert = (id: string, person: string, key: string) => a.e.k.db.app.query("insert into read_audit values ($1, $2, '2026-12-03', $3, '\\x00')", [id, person, key]);
      const good = [`ra_${"0".repeat(26)}`, a.e.w.bob, `rk_${"0".repeat(26)}`] as const;
      await expect(insert("ra_\u202e", good[1], good[2])).rejects.toMatchObject({ code: "23514" });
      await expect(insert(good[0], "alice", good[2])).rejects.toMatchObject({ code: "23514" });
      await expect(insert(good[0], good[1], "rk_\u009b")).rejects.toMatchObject({ code: "23514" });
      await insert(...good);
    });

    it("the size of a row does not show the agent or how many versions were opened, and a client ID of any length does not make it grow", async () => {
      const versions = (n: number) => Array.from({ length: n }, (_, i) => ({ id: `iv_${String(i).padStart(26, "0")}`, shown: "content" as const }));
      const sink = createReadAuditSink({ pool: a.e.k.db.app, ring: a.e.ring, keys: a.e.k.keys, clock: a.e.k.clock });
      const session = "0b9d5f0e-1f0f-4a59-9c39-3b8f7b3d6c11";
      const long = `https://client.example/${"x".repeat(10_000)}`;
      await sink.write({ person: a.e.w.bob, agent: null, session, versions: versions(1) });
      await sink.write({ person: a.e.w.bob, agent: { ref: agRef, clientId: "ag-all" }, session, versions: versions(1) });
      await sink.write({ person: a.e.w.bob, agent: { ref: agRef, clientId: long }, session, versions: versions(10) });
      expect(new Set((await rows()).map((r) => r.sealed.length)).size).toBe(1);
      const cut = (await records()).find((r) => r["client_id_cut"]);
      expect(cut).toMatchObject({ agent: agRef, client_id: long.slice(0, 200), client_id_cut: true });
      expect((await records()).filter((r) => "client_id_cut" in r)).toHaveLength(1);
    });

    it.each([
      ["the person", "update read_audit set person_handle = repeat('a', 26)"],
      ["the day", "update read_audit set day = day - 1"],
      ["the day, to before every date", "update read_audit set day = '-infinity'"],
      ["the record ID", "update read_audit set record_id = 'ra_' || repeat('0', 26)"],
      ["the sealed bytes", "update read_audit set sealed = set_byte(sealed, length(sealed) - 1, get_byte(sealed, length(sealed) - 1) # 1)"],
    ])("a row whose %s was changed is reported as damaged, also when the command is limited to another person or time", async (_what, sql) => {
      await get(await org());
      await pool().query(sql);
      const id = (await rows())[0]?.record_id;
      for (const args of [[], ["--person", a.e.w.alice], ["--from", "2026-12-20T00:00:00Z"]]) {
        const r = await command(...args);
        expect(r.lines).toEqual([{ record_id: id, damaged: true, reason: "bad_record" }]);
        expect(r.code).toBe(1);
        expect(r.err).toContain("1 damaged record");
      }
    });

    it("a run that finds damaged rows raises one alert that names nobody; a run that finds none raises nothing; without the alert every line is still written", async () => {
      const id = await org();
      for (const person of [a.e.w.bob, a.e.w.alice]) await a.e.call("brain_get", { item_id: id }, { person });
      await command();
      expect(await alerts()).toEqual([]);
      await pool().query("update read_audit set day = day - 1");
      expect((await command()).lines).toHaveLength(2);
      expect(await alerts()).toEqual([{ ...ALERT, count: 1 }]);
      await pool().query("create or replace function refuse_alert() returns trigger language plpgsql as $$ begin raise exception 'no'; end $$");
      await pool().query("create trigger refuse_alert before insert or update on integrity_alerts for each row execute function refuse_alert()");
      try {
        const r = await command();
        expect([r.code, r.lines.length]).toEqual([1, 2]);
      } finally {
        await pool().query("drop trigger refuse_alert on integrity_alerts");
      }
    });

    it("what a row holds is written as plain ASCII, whatever a database writer put there", async () => {
      await get(await org());
      await pool().query("alter table read_audit drop constraint read_audit_record_id_check");
      try {
        await pool().query("update read_audit set record_id = $1", ["ra_\u202e\u009b"]);
        expect((await command()).out).toEqual(['{"record_id":"ra_\\u202e\\u009b","damaged":true,"reason":"bad_record"}']);
      } finally {
        await pool().query("delete from read_audit");
        await pool().query("alter table read_audit add constraint read_audit_record_id_check check (record_id ~ '^ra_[0-9a-z]{26}$')");
      }
    });
  });

  describe("period keys (REQ-CRYPT-023, 074)", () => {
    const record: ReadRecord = { person: "x".repeat(26), agent: null, session: "s", versions: [{ id: "iv_x", shown: "none" }] };
    const at = (iso: string) => ({ now: () => new Date(iso) });
    const sinkAt = (iso: string, store = a.e.ring) => createReadAuditSink({ pool: a.e.k.db.app, ring: store, keys: a.e.k.keys, clock: at(iso) });
    const keysOf = async (week: string) => (await ring.query<{ key_id: string; use_count: string }>("select key_id, use_count from read_audit_period_keys where week = $1", [week])).rows;

    it("weekOf is the Monday of the UTC week", () => {
      expect([weekOf(new Date("2027-01-04T00:00:00Z")), weekOf(new Date("2027-01-10T23:59:59Z")), weekOf(new Date("2027-01-01T12:00:00Z"))]).toEqual(["2027-01-04", "2027-01-04", "2026-12-28"]);
    });

    it("servers that write the first records of a week at the same time end with one key, and every record opens", async () => {
      const stores = Array.from({ length: 4 }, () => createKeyringStore(runtimeConfig(a.e.k.db.cfg)));
      try {
        const sinks = stores.map((s) => sinkAt("2026-11-18T08:00:00Z", s));
        await Promise.all(sinks.flatMap((s) => Array.from({ length: 5 }, () => s.write(record))));
      } finally {
        await Promise.all(stores.map((s) => s.close()));
      }
      expect(await keysOf("2026-11-16")).toMatchObject([{ use_count: "4000" }]);
      const r = await command();
      expect(r.code).toBe(0);
      expect(r.lines).toHaveLength(20);
      const log = await ring.query("select event, trigger from key_log where key_id = $1", [(await keysOf("2026-11-16"))[0]?.key_id]);
      expect(log.rows).toEqual([{ event: "created", trigger: "read" }]);
    });

    it("a key without room for another reservation is left, and the week gets a second key", async () => {
      await sinkAt("2026-11-11T08:00:00Z").write(record);
      await ring.query("update read_audit_period_keys set use_count = 2147483000 where week = '2026-11-09'");
      await sinkAt("2026-11-11T08:00:00Z").write(record);
      expect((await keysOf("2026-11-09")).map((k) => k.use_count).sort()).toEqual(["1000", "2147483000"]);
      expect((await command()).lines).toHaveLength(2);
    });

    it("a key that does not open is passed over for a second one of the week, with one alert and one key log entry; its records are damaged, the new ones open", async () => {
      const spoil = (id: string | undefined) => ring.query("update read_audit_period_keys set wrapped = set_byte(wrapped, length(wrapped) - 1, get_byte(wrapped, length(wrapped) - 1) # 1) where key_id = $1", [id]);
      await sinkAt("2026-11-04T08:00:00Z").write(record);
      const [first] = await keysOf("2026-11-02");
      await spoil(first?.key_id);
      const sink = sinkAt("2026-11-04T09:00:00Z");
      await sink.write(record);
      await sink.write(record);
      expect(await alerts()).toEqual([{ ...ALERT, count: 1 }]);
      expect((await ring.query("select reason from key_log where key_id = $1 and event = 'unwrap_failed'", [first?.key_id])).rows).toEqual([{ reason: "auth_failed" }]);
      // Another process, which has not met the damaged key, ends on the same second key.
      await sinkAt("2026-11-04T10:00:00Z").write(record);
      expect(await keysOf("2026-11-02")).toHaveLength(2);
      const lines = (await command()).lines;
      expect(lines.filter((l) => l["damaged"])).toMatchObject([{ reason: "bad_key" }]);
      expect(new Set(lines.filter((l) => !l["damaged"]).map((l) => l["key_id"])).size).toBe(1);
      expect(lines).toHaveLength(4);
      await ring.query("delete from read_audit_period_keys where key_id = $1", [first?.key_id]);
      expect((await command()).lines.filter((l) => l["damaged"])).toMatchObject([{ reason: "missing_key" }]);
      // Two that do not open: nothing is stored, and so nothing is shown.
      const before = (await rows()).length;
      await spoil((await keysOf("2026-11-02"))[0]?.key_id);
      const alwaysDamaged = { log: a.e.ring.log.bind(a.e.ring), reserveReadAuditKey: (...[week, uses, make, created]: Parameters<typeof a.e.ring.reserveReadAuditKey>) => a.e.ring.reserveReadAuditKey(week, uses, make, created) };
      const never = createReadAuditSink({ pool: a.e.k.db.app, ring: alwaysDamaged, keys: a.e.k.keys, clock: at("2026-11-04T11:00:00Z") });
      await expect(never.write(record)).rejects.toThrow("did not open");
      expect(await rows()).toHaveLength(before);
    });

    it("a destroyed key leaves the keyring's files with the next autovacuum pass, not after fifty more", async () => {
      expect((await ring.query("select reloptions from pg_class where relname = 'read_audit_period_keys'")).rows[0]?.reloptions).toEqual(["autovacuum_vacuum_threshold=0", "autovacuum_vacuum_scale_factor=0"]);
    });

    it("nothing is written while the key service does not serve", async () => {
      const failures: unknown[] = [];
      const sink = createReadAuditSink({ pool: a.e.k.db.app, ring: a.e.ring, keys: { serving: () => false, sharedKey: (n) => a.e.k.keys.sharedKey(n), currentOrgId: a.e.k.keys.currentOrgId }, clock: a.e.k.clock, onFailure: (e) => failures.push(e) });
      await expect(sink.write(record)).rejects.toThrow();
      expect(failures).toHaveLength(1);
      expect(await rows()).toEqual([]);
    });
  });

  describe("retention (REQ-CRYPT-073, 074)", () => {
    it("a record stays for 90 full days after its day; its key stays until the last day of its week has passed them", async () => {
      await get(await org()); // Thursday 2026-12-03, of the week of Monday 2026-11-30
      const expire = async (today: string) => Number((await pool().query<{ n: number }>("select witan_read_audit_expire_at($1) as n", [today])).rows[0]?.n);
      expect(await expire("2027-03-03")).toBe(0); // day 90
      expect(await expire("2027-03-04")).toBe(1); // day 91
      // The week ends on Sunday 2026-12-06, whose records go on 2027-03-07.
      const c = await ring.connect();
      try {
        await c.query("begin");
        const left = async (today: string) => {
          await c.query("select witan_read_audit_destroy_keys_at($1)", [today]);
          return Number((await c.query("select count(*) as n from read_audit_period_keys where week = '2026-11-30'")).rows[0]?.n);
        };
        expect(await left("2027-03-06")).toBe(1);
        expect(await left("2027-03-07")).toBe(0);
        await c.query("rollback"); // the other tests go on with the key
      } finally {
        c.release();
      }
    });

    it("the server's pass deletes by the date of the database, also rows and keys a restore brought back, and logs each destroyed key", async () => {
      await get(await org());
      const old = createReadAuditSink({ pool: a.e.k.db.app, ring: a.e.ring, keys: a.e.k.keys, clock: { now: () => new Date("2020-01-01T00:00:00Z") } });
      for (let i = 0; i < 3; i++) await old.write({ person: "x".repeat(26), agent: null, session: "s", versions: [{ id: "iv_x", shown: "none" }] });
      const key = (await ring.query<{ key_id: string }>("select key_id from read_audit_period_keys where week = '2019-12-30'")).rows[0]?.key_id;
      // Not yet deleted, past its retention: no live record, so the command leaves it out, with or without its key.
      expect((await command()).lines).toMatchObject([{ person: a.e.w.bob }]);
      await expireReadAudit({ pool: a.e.k.db.app, ring: a.e.ring, clock: a.e.k.clock }, 2); // three rows, two at a time
      expect((await rows()).map((r) => r.person_handle)).toEqual([a.e.w.bob]);
      expect((await ring.query("select 1 from read_audit_period_keys where key_id = $1", [key])).rows).toEqual([]);
      expect((await ring.query("select event, reason from key_log where key_id = $1 order by id", [key])).rows).toEqual([{ event: "created", reason: null }, { event: "destroyed", reason: "retention" }]);
    });

    const expired = async () => {
      await createReadAuditSink({ pool: a.e.k.db.app, ring: a.e.ring, keys: a.e.k.keys, clock: { now: () => new Date("2020-01-01T00:00:00Z") } }).write({ person: "x".repeat(26), agent: null, session: "s", versions: [{ id: "iv_x", shown: "none" }] });
    };
    const oldRows = async () => (await rows()).filter((r) => r.day.startsWith("2020")).length;
    const oldKeys = async () => (await ring.query("select 1 from read_audit_period_keys where week < '2021-01-01'")).rowCount;

    it("the timer runs the pass again, and a failed pass is told and tried again", async () => {
      const failures: unknown[] = [];
      let fail = false;
      const query = ((...x: unknown[]) => (fail ? Promise.reject(new Error("gone")) : (a.e.k.db.app.query as (...y: unknown[]) => unknown)(...x))) as pg.Pool["query"];
      const m = await startReadAuditMaintenance({ pool: { query }, ring: a.e.ring, clock: a.e.k.clock }, (e) => failures.push(e), 20);
      try {
        fail = true;
        await expired();
        await expect.poll(() => failures.length).toBeGreaterThan(0);
        expect(await oldRows()).toBe(1);
        fail = false;
        await expect.poll(async () => [await oldRows(), await oldKeys()]).toEqual([0, 0]);
      } finally {
        m.stop();
      }
    });

    it("a server deletes expired records and keys before it serves, and records what is read through it", async () => {
      const id = await a.proposal();
      await expired();
      expect([await oldRows(), await oldKeys()]).toEqual([1, 1]);
      const { cfg } = a.e.k.db;
      const srv = await createServer({ WITAN_PUBLIC_BASE_URL: "http://localhost:3000", DATABASE_URL: cfg.databaseUrl, WITAN_KEYRING_DATABASE_URL: cfg.keyringDatabaseUrl, WITAN_KEK_FILE: a.e.k.kf.path, WITAN_APP_DB_PASSWORD: APP_TEST_PASSWORD, PORT: "0" }, a.e.k.clock, { log: () => undefined });
      try {
        expect([await oldRows(), await oldKeys()]).toEqual([0, 0]);
        const b = new Browser(() => srv.app);
        for (const [k, v] of carol.jar) b.jar.set(k, v);
        expect((await b.req("GET", `/approvals/${id}`)).body).toContain("Numbers for the quarter");
        expect(await records()).toMatchObject([{ person: a.e.w.carol, versions: [{ id, shown: "content" }] }]);
      } finally {
        await srv.app.close();
        await srv.pool.end();
      }
    });
  });

  describe("witan read-audit (REQ-CRYPT-131)", () => {
    const last = async () => (await pool().query("select action, actor_kind, refs, attrs, counts from audit_records order by seq desc limit 1")).rows[0];

    it("parses strictly: each option once, real times in order, a handle and not a name", () => {
      const H = "a".repeat(26);
      expect(parseReadAuditArgs([])).toEqual({});
      expect(parseReadAuditArgs(["--person", H, "--from", "2026-12-01T00:00:00Z", "--to", "2026-12-02T00:00:00+01:00"])).toEqual({ person: H, from: "2026-12-01T00:00:00Z", to: "2026-12-02T00:00:00+01:00" });
      for (const bad of [["--from"], ["--from", "yesterday"], ["--from", "2026-02-30T00:00:00Z"], ["--person", "alice"], ["--person", H, "--person", H], [H], ["--all", "x"], ["--from", "2026-12-02T00:00:00Z", "--to", "2026-12-01T00:00:00Z"]]) {
        expect(() => parseReadAuditArgs(bad), bad.join(" ")).toThrow(ReadAuditUsage);
      }
    });

    it("limits by person and by time, and the audit log says what was asked for and never how much was found", async () => {
      const id = await org();
      await get(id);
      await a.e.call("brain_get", { item_id: id }, { person: a.e.w.alice });
      expect((await command("--person", a.e.w.bob)).lines.map((l) => l["person"])).toEqual([a.e.w.bob]);
      expect(await last()).toEqual({ action: "read_audit.read", actor_kind: "local_operator", refs: [["person", a.e.w.bob, "subject"]], attrs: {}, counts: {} });
      // From is included, to is not.
      expect((await command("--from", NOW, "--to", "2026-12-03T10:00:01Z")).lines).toHaveLength(2);
      expect(await last()).toMatchObject({ refs: [], attrs: { from: NOW, to: "2026-12-03T10:00:01Z" } });
      expect((await command("--to", NOW)).lines).toEqual([]);
    });

    it("writes no record when its own audit record cannot be written", async () => {
      await get(await org());
      await pool().query("create or replace function refuse_audit() returns trigger language plpgsql as $$ begin raise exception 'no'; end $$");
      await pool().query("create trigger refuse_audit before insert on audit_records for each row execute function refuse_audit()");
      try {
        const r = await command();
        expect(r.out).toEqual([]);
        expect(r.code).toBe(1);
        expect(r.err).toContain("read-audit refused");
      } finally {
        await pool().query("drop trigger refuse_audit on audit_records");
      }
    });
  });
});
