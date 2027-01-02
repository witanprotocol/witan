// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import Fastify from "fastify";
import pg from "pg";
import { surviveLostConnections } from "../src/db/lost-connection.js";
import { keyForm } from "../src/accounts/name.js";
import { keyedOrg, type KeyedOrg } from "./helpers/keyed-org.js";
import { createSessions } from "../src/auth/sessions.js";
import { OffsetClock } from "../src/clock.js";
import { BuiltinDirectory } from "../src/directory/builtin.js";
import { registerTestSeam, SeamRefused } from "../src/test-seam/index.js";
import { createKeyringStore, type KeyringStore } from "../src/keyring/store.js";
import type { Signer } from "../src/oauth/signer.js";
import { memorySigner } from "./helpers/signer.js";
import { startTestDb, type TestDb } from "./helpers/testdb.js";

describe("test seam", () => {
  let db: TestDb;
  let signer: Signer;
  let ring: KeyringStore;
  let org: KeyedOrg;
  let kr: pg.Pool;
  beforeAll(async () => {
    db = await startTestDb();
    signer = await memorySigner();
    ring = createKeyringStore(db.cfg);
    org = await keyedOrg(db);
    kr = new pg.Pool({ connectionString: db.cfg.keyringDatabaseUrl, max: 2 });
    surviveLostConnections(kr);
  });
  afterAll(async () => {
    await kr.end();
    await ring.close();
    await db.stop();
  });
  /** The handle of an account, found as sign-in finds it: the lookup entry of the key form of the name. */
  const handleOf = async (name: string): Promise<string | undefined> => (await org.ring.findLookupEntry(org.keys.builtinNameMac(keyForm(name)))) ?? undefined;
  const personIdOf = async (name: string): Promise<string | undefined> => {
    const h = await handleOf(name);
    return h ? (await db.pool.query<{ id: string }>("select id from persons where person_handle = $1", [h])).rows[0]?.id : undefined;
  };

  const body = {
    groups: [{ name: "G-fin" }, { name: "G-fin-sub" }],
    users: [
      { username: "alice", password: "alice-test-password", groups: ["G-fin"] },
      { username: "dave", password: "dave-test-password", groups: [], admin: true },
    ],
  };

  function build(env: string | undefined) {
    const app = Fastify();
    const clock = new OffsetClock();
    registerTestSeam(app, { pool: db.pool, clock, env, sessions: createSessions(db.pool, clock), signer, ring: org.ring, keys: org.keys, keyringPool: kr });
    return { app, clock };
  }

  it("refuses to register unless WITAN_ENV=test", () => {
    expect(() => build(undefined)).toThrow(SeamRefused);
    expect(() => build("production")).toThrow(SeamRefused);
  });

  it("seed-directory creates users, groups and the pre-registered client, and replaces earlier state", async () => {
    const { app } = build("test");
    const post = () => app.inject({ method: "POST", url: "/__test/seed-directory", payload: body });
    expect((await post()).statusCode).toBe(204);
    expect((await post()).statusCode).toBe(204);
    const dir = org.directory();
    const alice = await dir.authenticate("alice", "alice-test-password");
    expect(alice).not.toBeNull();
    expect(await dir.authenticate("alice", "wrong-password-here")).toBeNull();
    const facts = await dir.facts(alice!);
    expect(facts.groupIds).toHaveLength(1);
    const { rows } = await db.pool.query("select count(*)::int as n from users");
    expect(rows[0].n).toBe(2);
    // The seeded org has exactly one org scope, however often it is seeded.
    expect((await db.pool.query("select count(*)::int as n from scopes where kind = 'org'")).rows[0].n).toBe(1);
    const c = await db.pool.query("select redirect_uris from oauth_clients where client_id = 'conformance-client'");
    expect(c.rows[0].redirect_uris).toEqual(["http://localhost:8080/cb"]);
  });

  it("seed-directory seals the group names, and refuses a second group whose name has the same key form (REQ-CRYPT-124, REQ-PRIN-027)", async () => {
    const { app } = build("test");
    const res = await app.inject({ method: "POST", url: "/__test/seed-directory", payload: { ...body, groups: [{ name: "Sales" }, { name: "sales" }] } });
    expect(res.statusCode).toBe(400);
    const ok = await app.inject({ method: "POST", url: "/__test/seed-directory", payload: { ...body, groups: [{ name: "Sales" }, { name: "G-fin" }], users: [] } });
    expect(ok.statusCode).toBe(204);
    const dump = (await db.pool.query<{ t: string }>("select x::text as t from groups x")).rows.map((r) => r.t).join("\n");
    expect(dump).not.toMatch(/Sales|G-fin/);
    expect((await db.pool.query("select count(*)::int as n from groups")).rows[0].n).toBe(2);
  });

  it("seed-directory refuses a group with a parent until nested groups exist, and changes nothing", async () => {
    const { app } = build("test");
    await app.inject({ method: "POST", url: "/__test/seed-directory", payload: body });
    const res = await app.inject({
      method: "POST",
      url: "/__test/seed-directory",
      payload: { ...body, groups: [{ name: "G-fin" }, { name: "G-fin-sub", parent: "G-fin" }] },
    });
    expect(res.statusCode).toBe(400);
    expect(res.json()).toMatchObject({ error: "nested_groups_unsupported" });
    const { rows } = await db.pool.query("select count(*)::int as n from users");
    expect(rows[0].n).toBe(2);
  });

  it("seed-directory rejects a malformed body", async () => {
    const { app } = build("test");
    const res = await app.inject({ method: "POST", url: "/__test/seed-directory", payload: { users: "x" } });
    expect(res.statusCode).toBe(400);
  });

  it("clock moves the shared clock", async () => {
    const { app, clock } = build("test");
    const at = new Date(Date.now() + 3600_000);
    const res = await app.inject({ method: "POST", url: "/__test/clock", payload: { at: at.toISOString() } });
    expect(res.statusCode).toBe(204);
    expect(Math.abs(clock.now().getTime() - at.getTime())).toBeLessThan(2000);
    const bad = await app.inject({ method: "POST", url: "/__test/clock", payload: { at: "yesterday-ish" } });
    expect(bad.statusCode).toBe(400);
  });

  it("seed-directory refuses a steward until stewards exist, and changes nothing", async () => {
    const { app } = build("test");
    await app.inject({ method: "POST", url: "/__test/seed-directory", payload: body });
    const res = await app.inject({
      method: "POST",
      url: "/__test/seed-directory",
      payload: { ...body, users: [{ ...body.users[0], steward: "S-fin" }] },
    });
    expect(res.statusCode).toBe(400);
    expect(res.json()).toMatchObject({ error: "stewards_unsupported" });
    expect((await db.pool.query("select count(*)::int as n from users")).rows[0].n).toBe(2);
  });

  describe("single changes without reseeding (fix round 2, item 13)", () => {
    type App = ReturnType<typeof build>["app"];
    const post = (app: App, url: string, payload?: object) =>
      app.inject({ method: "POST", url, ...(payload === undefined ? {} : { payload }) });
    const del = (app: App, url: string) => app.inject({ method: "DELETE", url });
    const seeded = async () => {
      const { app } = build("test");
      await post(app, "/__test/seed-directory", body);
      return { app };
    };
    const facts = async (username: string) => {
      const h = await handleOf(username);
      return h ? new BuiltinDirectory(db.pool).facts(h as never) : null;
    };

    it("creates a user without touching the others, and refuses a duplicate or an unknown group", async () => {
      const { app } = await seeded();
      const user = { username: "erin", password: "erin-test-password", groups: ["G-fin"] };
      expect((await post(app, "/__test/users", user)).statusCode).toBe(204);
      expect((await facts("erin"))?.groupIds).toHaveLength(1);
      expect((await facts("alice"))?.status).toBe("active");
      expect((await post(app, "/__test/users", user)).statusCode).toBe(409);
      expect((await post(app, "/__test/users", { ...user, username: "x", groups: ["nope"] })).statusCode).toBe(400);
      expect((await post(app, "/__test/users", { ...user, username: "y", steward: "S" })).statusCode).toBe(400);
      expect((await db.pool.query("select count(*)::int as n from users")).rows[0].n).toBe(3);
    });

    it("deletes a user and leaves the others", async () => {
      const { app } = await seeded();
      expect((await del(app, "/__test/users/alice")).statusCode).toBe(204);
      expect(await facts("alice")).toBeNull();
      expect((await facts("dave"))?.status).toBe("active");
      expect((await del(app, "/__test/users/alice")).statusCode).toBe(404);
    });

    it("deletes a user who has factor, notice, attempt and guard rows, and takes them with it (Kai N3)", async () => {
      const { app } = await seeded();
      const h = (await handleOf("alice")) ?? "";
      await db.pool.query("insert into notices (person_handle, subject_handle, kind, actor_role, created_at) values ($1, $1, 'factor_bound', 'holder', now())", [h]);
      await db.pool.query("insert into notices (person_handle, subject_handle, kind, actor_role, created_at) values ($2, $1, 'factor_bound', 'admin', now())", [h, (await db.pool.query<{ person_handle: string }>("select person_handle from persons where person_handle <> $1 limit 1", [h])).rows[0]?.person_handle]);
      await db.pool.query("insert into passkey_state (credential_ref, person_handle) values ('ref-1', $1)", [h]);
      await db.pool.query("insert into signin_attempts (token_hash, person_handle, return_to, password_epoch, created_at, expires_at) values ('th', $1, '/', 1, now(), now() + interval '5 minutes')", [h]);
      await db.pool.query("insert into account_guard (subject, kind) values ($1, 'person')", [h]);
      // The account's sealed record exists already (the real creation made it), and so does its lookup entry.
      expect((await db.pool.query("select 1 from account_records where person_handle = $1", [h])).rowCount).toBe(1);
      expect((await del(app, "/__test/users/alice")).statusCode).toBe(204);
      for (const [table, col] of [["notices", "person_handle"], ["notices", "subject_handle"], ["passkey_state", "person_handle"], ["signin_attempts", "person_handle"], ["account_guard", "subject"], ["account_records", "person_handle"]] as const) {
        expect((await db.pool.query(`select 1 from ${table} where ${col} = $1`, [h])).rowCount, `${table}.${col}`).toBe(0);
      }
      expect((await facts("dave"))?.status).toBe("active");
      // The lookup entry goes too, so the name can be made again.
      expect(await handleOf("alice")).toBeUndefined();
    });

    it("disables a user", async () => {
      const { app } = await seeded();
      expect((await post(app, "/__test/users/alice/disable")).statusCode).toBe(204);
      const { rows } = await db.pool.query("select status from users where person_id = $1", [await personIdOf("alice")]);
      expect(rows[0].status).toBe("disabled");
      expect((await facts("dave"))?.status).toBe("active");
      expect((await post(app, "/__test/users/nobody/disable")).statusCode).toBe(404);
    });

    it("adds and removes a group member", async () => {
      const { app } = await seeded();
      expect((await post(app, "/__test/groups/G-fin-sub/members", { username: "alice" })).statusCode).toBe(204);
      expect((await facts("alice"))?.groupIds).toHaveLength(2);
      expect((await del(app, "/__test/groups/G-fin/members/alice")).statusCode).toBe(204);
      expect((await facts("alice"))?.groupIds).toHaveLength(1);
      expect((await post(app, "/__test/groups/nope/members", { username: "alice" })).statusCode).toBe(404);
      expect((await post(app, "/__test/groups/G-fin/members", { username: "nobody" })).statusCode).toBe(404);
    });

    it("revokes the sessions of one user only", async () => {
      const { app } = await seeded();
      for (const u of ["alice", "dave"]) {
        await db.pool.query("insert into page_sessions (token_hash, person_id, created_at) values ($1, $2, now())", [`h-${u}`, await personIdOf(u)]);
      }
      expect((await post(app, "/__test/users/alice/revoke-sessions")).statusCode).toBe(204);
      const { rows } = await db.pool.query<{ token_hash: string; revoked_at: Date | null }>(
        "select token_hash, revoked_at from page_sessions where token_hash like 'h-%' order by token_hash",
      );
      expect(rows.map((r) => [r.token_hash, r.revoked_at !== null])).toEqual([
        ["h-alice", true],
        ["h-dave", false],
      ]);
      expect((await post(app, "/__test/users/nobody/revoke-sessions")).statusCode).toBe(404);
    });
  });

  // Cass I-9b-3: the guard of REQ-SEC-068 item 2 covers the whole `/__test/` prefix, not only the signing hook.
  describe("every seam route answers only to loopback or the per-run credential", () => {
    const TOKEN = "per-run-credential-0123456789";
    const build2 = (hookToken?: string) => {
      const app = Fastify();
      const clock = new OffsetClock();
      registerTestSeam(app, { pool: db.pool, clock, env: "test", sessions: createSessions(db.pool, clock), signer, ring, ...(hookToken ? { hookToken } : {}) });
      return app;
    };
    const routes: Array<[string, string, object | undefined]> = [
      ["POST", "/__test/clock", { at: "2030-01-01T00:00:00Z" }],
      ["POST", "/__test/seed-directory", { groups: [], users: [] }],
      ["POST", "/__test/users", { username: "x", password: "x", groups: [] }],
      ["DELETE", "/__test/users/nobody", undefined],
      ["POST", "/__test/groups/G/members", { username: "x" }],
      ["POST", "/__test/tamper", { store: "item", versionId: "iv_nope", set: { status: "private" } }],
      ["POST", "/__test/sign", { claims: {} }],
      ["GET", "/__test/key-log", undefined],
      ["GET", "/__test/a-route-that-does-not-exist-yet", undefined],
    ];
    const hit = (app: ReturnType<typeof build2>, method: string, url: string, payload: object | undefined, remoteAddress: string, headers: Record<string, string> = {}) =>
      app.inject({ method: method as "GET", url, remoteAddress, headers, ...(payload ? { payload } : {}) });

    it("refuses a request from another address, with no credential or the wrong one, before the route runs", async () => {
      const app = build2(TOKEN);
      for (const [method, url, payload] of routes) {
        expect((await hit(app, method, url, payload, "10.1.2.3")).statusCode, `${method} ${url}`).toBe(403);
        expect((await hit(app, method, url, payload, "10.1.2.3", { "x-witan-test-hook": "wrong-credential-0123456789" })).statusCode, `${method} ${url} wrong`).toBe(403);
        expect((await hit(app, method, url, payload, "2001:db8::1")).statusCode, `${method} ${url} v6`).toBe(403);
      }
    });

    it("(NI-1) refuses percent-encoded forms of every seam path too, which the router decodes before it matches", async () => {
      const app = build2(TOKEN);
      const encoded: Array<[string, string, object | undefined]> = [
        ["POST", "/%5F%5Ftest/tamper", { store: "item", versionId: "iv_nope", set: { status: "private" } }],
        ["POST", "/%5f_test/clock", { at: "2030-01-01T00:00:00Z" }],
        ["POST", "/__test/t%61mper", { store: "item", versionId: "iv_nope", set: { status: "private" } }],
        ["POST", "/%5f%5ftest/seed-directory", { groups: [], users: [] }],
        ["POST", "/__%74est/users", { username: "x", password: "x", groups: [] }],
        ["DELETE", "/%5F%5Ftest/users/nobody", undefined],
        ["POST", "/%5F%5Ftest/groups/G/members", { username: "x" }],
        ["POST", "/%5F%5Ftest/sign", { claims: {} }],
        ["GET", "/%5F%5Ftest/key-log", undefined],
        ["GET", "/__test//tamper", undefined],
        ["GET", "/%5F%5Ftest/a-route-that-does-not-exist-yet", undefined],
      ];
      for (const [method, url, payload] of encoded) {
        expect((await hit(app, method, url, payload, "10.1.2.3")).statusCode, `${method} ${url}`).toBe(403);
        expect((await hit(app, method, url, payload, "10.1.2.3", { "x-witan-test-hook": "wrong-credential-0123456789" })).statusCode, `${method} ${url} wrong`).toBe(403);
      }
      // A malformed escape is refused by the server itself before any hook or route runs (400), never answered by a handler.
      expect((await hit(app, "GET", "/%5F%5Ftest/%zz", undefined, "10.1.2.3")).statusCode).toBe(400);
      // The credential and loopback still get through the encoded forms, to the route's own answer.
      expect((await hit(app, "POST", "/%5F%5Ftest/clock", { at: "2030-01-01T00:00:00Z" }, "10.1.2.3", { "x-witan-test-hook": TOKEN })).statusCode).toBe(204);
      expect((await hit(app, "POST", "/%5f_test/clock", { at: "2030-01-01T00:00:00Z" }, "127.0.0.1")).statusCode).toBe(204);
    });

    it("refuses every request from another address when no credential is configured", async () => {
      const app = build2();
      for (const [method, url, payload] of routes) expect((await hit(app, method, url, payload, "10.1.2.3", { "x-witan-test-hook": "" })).statusCode, `${method} ${url}`).toBe(403);
    });

    it("lets the credential through from another address, and loopback through without one (the route then answers for itself)", async () => {
      const app = build2(TOKEN);
      for (const [method, url, payload] of routes) {
        expect((await hit(app, method, url, payload, "10.1.2.3", { "x-witan-test-hook": TOKEN })).statusCode, `${method} ${url} with the credential`).not.toBe(403);
        expect((await hit(app, method, url, payload, "127.0.0.1")).statusCode, `${method} ${url} loopback`).not.toBe(403);
      }
      expect((await hit(app, "POST", "/__test/clock", { at: "2030-01-01T00:00:00Z" }, "10.1.2.3", { "x-witan-test-hook": TOKEN })).statusCode).toBe(204);
    });

    it("leaves the paths outside the prefix alone", async () => {
      const app = build2(TOKEN);
      app.get("/healthz", async () => ({ ok: true }));
      expect((await hit(app, "GET", "/healthz", undefined, "10.1.2.3")).statusCode).toBe(200);
    });
  });
});
