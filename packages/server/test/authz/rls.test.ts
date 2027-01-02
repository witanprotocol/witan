// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import pg from "pg";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { applyRlsSettings } from "../../src/authz/context.js";
import { sealedRowsExist } from "../../src/crypto/key-service.js";
import { makeWorld, type World } from "../helpers/authz.js";
import { startTestDb, type TestDb } from "../helpers/testdb.js";

const TABLES = ["item_versions", "version_sources", "version_citations", "version_events", "proposals", "readlog.entries"] as const;

// Row-level security: the second line behind the enforcement point (Task 4, Step 3; REQ-AUTHZ-021, REQ-SEC-013).
describe("row-level security", () => {
  let db: TestDb;
  let w: World;
  let indexer: pg.Client;
  const ids = { alicePrivate: "iv_alice_private", alicePending: "iv_alice_pending", bobPrivate: "iv_bob_private", finPub: "iv_fin_pub", orgPub: "iv_org_pub", otherPub: "iv_other_pub", aliceOld: "iv_alice_old", bobOld: "iv_bob_old", finOld: "iv_fin_old", otherOld: "iv_other_old", finHidden: "iv_fin_hidden", finHidden2: "iv_fin_hidden2" };

  async function put(o: { id: string; scope: string; kind: "private" | "group" | "org"; status: string; writer: string; target?: string; targetKind?: string }): Promise<void> {
    await db.pool.query(
      `insert into item_versions (id, item_id, org_id, scope_id, scope_kind, status, target_scope_id, target_scope_kind, writer_handle, agent_written,
                                  trust_level, version_number, dek_id, body)
       values ($1, $2, $3, $4, $5, $6, $7, $8, $9, false, 'unreviewed', $10, $11, '\\x00')`,
      [o.id, `it_${o.id}`, w.orgId, o.scope, o.kind, o.status, o.target ?? null, o.targetKind ?? null, o.writer, o.status === "published" ? 1 : null, `dk_${o.id}`],
    );
    await db.pool.query("insert into version_sources (version_id, source_version_id, recorded_scope_id, via_version_id, kind) values ($1, 'iv_src', $2, 'iv_via', 'chain')", [o.id, o.scope]);
    await db.pool.query("insert into version_events (version_id, event, actor_handle) values ($1, 'created', $2)", [o.id, o.writer]);
    await db.pool.query("insert into proposals (version_id, writer_handle, target_scope_id) values ($1, $2, $3)", [o.id, o.writer, o.target ?? o.scope]);
  }

  /** Runs `fn` as the app role in one transaction with the given request settings (or none). Always rolled back. */
  async function asApp<T>(settings: { person: string; ownScope: string; readScopes: string[]; privateReadable: boolean; stewardScopes?: string[]; withheldIds?: string[] } | null, fn: (c: pg.PoolClient) => Promise<T>): Promise<T> {
    const c = await db.app.connect();
    try {
      await c.query("begin");
      if (settings) await applyRlsSettings(c, settings);
      return await fn(c);
    } finally {
      await c.query("rollback").catch(() => undefined);
      c.release();
    }
  }
  const aliceSettings = (privateReadable = true) => ({ person: w.alice, ownScope: w.scopes.priv.alice, readScopes: [w.scopes.org, w.scopes.fin], privateReadable });
  const idsOf = async (c: pg.PoolClient, sql = "select id from item_versions order by id") => (await c.query<{ id: string }>(sql)).rows.map((r) => r.id);

  beforeAll(async () => {
    db = await startTestDb();
    w = await makeWorld(db.pool);
    await put({ id: ids.alicePrivate, scope: w.scopes.priv.alice, kind: "private", status: "private", writer: w.alice });
    await put({ id: ids.alicePending, scope: w.scopes.priv.alice, kind: "private", status: "pending", writer: w.alice, target: w.scopes.fin, targetKind: "group" });
    await put({ id: ids.bobPrivate, scope: w.scopes.priv.bob, kind: "private", status: "private", writer: w.bob });
    await put({ id: ids.finPub, scope: w.scopes.fin, kind: "group", status: "published", writer: w.carol });
    await put({ id: ids.orgPub, scope: w.scopes.org, kind: "org", status: "published", writer: w.carol });
    await put({ id: ids.otherPub, scope: w.scopes.other, kind: "group", status: "published", writer: w.carol });
    // Replaced versions (T5, T6): each is seen by whoever could see it before.
    await put({ id: ids.aliceOld, scope: w.scopes.priv.alice, kind: "private", status: "superseded", writer: w.alice });
    await put({ id: ids.bobOld, scope: w.scopes.priv.bob, kind: "private", status: "superseded", writer: w.bob });
    await put({ id: ids.finOld, scope: w.scopes.fin, kind: "group", status: "superseded", writer: w.carol });
    await put({ id: ids.otherOld, scope: w.scopes.other, kind: "group", status: "superseded", writer: w.carol });
    for (const id of [ids.finHidden, ids.finHidden2]) await put({ id, scope: w.scopes.fin, kind: "group", status: "withheld", writer: w.alice });
    for (const [h, v] of [[w.alice, "iv_x"], [w.bob, "iv_y"]] as const) {
      await db.pool.query("insert into readlog.entries (person_handle, version_id, recorded_scope_id) values ($1, $2, $3)", [h, v, w.scopes.org]);
    }
    await db.pool.query("insert into version_citations (version_id, position, kind, cited_version_id) values ($1, 0, 'item', $2)", [ids.alicePrivate, ids.finPub]);
    await db.pool.query("alter role witan_indexer login password 'indexer-pw'");
    const u = new URL(db.container.getConnectionUri());
    u.username = "witan_indexer";
    u.password = "indexer-pw";
    indexer = new pg.Client({ connectionString: u.toString() });
    await indexer.connect();
  });
  afterAll(async () => {
    await indexer.end();
    await db.stop();
  });

  describe("roles and catalog", () => {
    it("neither the app role nor witan_indexer is a superuser, has BYPASSRLS or owns a table", async () => {
      const r = await db.pool.query<{ rolname: string; rolsuper: boolean; rolbypassrls: boolean; owned: number }>(
        `select r.rolname, r.rolsuper, r.rolbypassrls,
                (select count(*)::int from pg_class c where c.relowner = r.oid and c.relkind in ('r', 'p', 'v')) as owned
           from pg_roles r where r.rolname in ('witan_app', 'witan_indexer') order by 1`,
      );
      expect(r.rows).toEqual([
        { rolname: "witan_app", rolsuper: false, rolbypassrls: false, owned: 0 },
        { rolname: "witan_indexer", rolsuper: false, rolbypassrls: false, owned: 0 },
      ]);
    });

    it("every listed table has row-level security enabled and forced", async () => {
      const r = await db.pool.query<{ rel: string; enabled: boolean; forced: boolean }>(
        `select c.oid::regclass::text as rel, c.relrowsecurity as enabled, c.relforcerowsecurity as forced
           from pg_class c where c.oid = any ($1::regclass[]) order by 1`,
        [TABLES.map((t) => t)],
      );
      expect(r.rows).toHaveLength(TABLES.length);
      for (const row of r.rows) expect(row, row.rel).toMatchObject({ enabled: true, forced: true });
    });

    it("no policy applies to PUBLIC, and every policy names exactly one role", async () => {
      const r = await db.pool.query<{ polname: string; polroles: number[] }>("select polname, polroles::oid[]::int[] as polroles from pg_policy");
      expect(r.rows.length).toBeGreaterThan(0);
      for (const p of r.rows) {
        expect(p.polroles, p.polname).toHaveLength(1);
        expect(p.polroles[0], p.polname).not.toBe(0);
      }
    });

    it("every listed table has an explicit select and insert policy and no other command", async () => {
      const r = await db.pool.query<{ rel: string; cmds: string }>(
        `select polrelid::regclass::text as rel, string_agg(polcmd::text, '' order by polcmd::text) as cmds
           from pg_policy where polrelid = any ($1::regclass[]) and polroles <> '{0}' group by 1 order by 1`,
        [TABLES.map((t) => t)],
      );
      expect(r.rows).toHaveLength(TABLES.length);
      for (const row of r.rows) {
        // item_versions also carries the indexer's select policy and the steward and declassification select policies (Task 9); the child tables follow it.
        // Hidden versions have a select policy of their own (migration 0093).
        // The transition's update policies (fix round 1, item 1) add one `w` to item_versions, proposals and declassifications.
        // Task 11 (migration 0051) adds a steward select policy and a confirm update policy to declassifications.
        // Approve (Task 10, migration 0050) adds a second update policy to item_versions and to proposals, and a second insert policy to version_events.
        const expected: Record<string, string> = { item_versions: "arrrrrww", proposals: "arww", declassifications: "arrww", version_events: "aar" };
        expect(row.cmds, row.rel).toBe(expected[row.rel] ?? "ar");
      }
    });

    it("the only policy that is literally `true` is the witan_indexer select on item_versions", async () => {
      const r = await db.pool.query<{ polname: string; role: string; rel: string; cmd: string }>(
        `select p.polname, (select rolname from pg_roles where oid = p.polroles[1]) as role, p.polrelid::regclass::text as rel, p.polcmd::text as cmd
           from pg_policy p where pg_get_expr(p.polqual, p.polrelid) = 'true' or pg_get_expr(p.polwithcheck, p.polrelid) = 'true'`,
      );
      expect(r.rows).toEqual([{ polname: "item_versions_indexer_select", role: "witan_indexer", rel: "item_versions", cmd: "r" }]);
    });

    it("the app role has no update beyond the proposal columns, no delete and no truncate on the item tables", async () => {
      await asApp(aliceSettings(), async (c) => {
        await expect(c.query("update item_versions set body = body")).rejects.toThrow(/permission denied/);
      });
      await asApp(aliceSettings(), async (c) => {
        await expect(c.query("delete from item_versions")).rejects.toThrow(/permission denied/);
      });
      await asApp(aliceSettings(), async (c) => {
        await expect(c.query("truncate item_versions cascade")).rejects.toThrow(/permission denied/);
      });
    });
  });

  describe("what the app role sees", () => {
    it("with seeded rows in every table and no settings, every table reads as empty", async () => {
      const seeded = await db.pool.query<{ n: number }>("select count(*)::int as n from item_versions");
      expect(seeded.rows[0]?.n).toBe(12);
      for (const t of TABLES) {
        const owner = Number((await db.pool.query(`select count(*) as n from ${t}`)).rows[0].n);
        expect(owner, `${t} is seeded`).toBeGreaterThan(0);
        const n = await asApp(null, async (c) => Number((await c.query(`select count(*) as n from ${t}`)).rows[0].n));
        expect(n, t).toBe(0);
      }
    });

    it("settings that were set for an earlier request do not carry over to the next one on the same connection", async () => {
      const c = await db.app.connect();
      try {
        await c.query("begin");
        await applyRlsSettings(c, aliceSettings());
        expect((await c.query("select count(*)::int as n from item_versions")).rows[0].n).toBeGreaterThan(0);
        await c.query("commit");
        expect((await c.query("select count(*)::int as n from item_versions")).rows[0].n).toBe(0);
      } finally {
        c.release();
      }
    });

    it("sees published and superseded versions of its readable scopes and its own private-scope versions, and nothing of anyone else's", async () => {
      await asApp(aliceSettings(), async (c) => {
        expect(await idsOf(c)).toEqual([ids.alicePending, ids.alicePrivate, ids.aliceOld, ids.finPub, ids.finOld, ids.orgPub].sort());
      });
    });

    // REQ-SEC-082: tools and every other page set the steward scopes too, so those alone must not open one.
    it("a hidden version opens through the setting of its own pages alone, with its child rows, and only the one that is named", async () => {
      const steward = { ...aliceSettings(), stewardScopes: [w.scopes.fin, w.scopes.org] };
      const hidden = "select id from item_versions where status = 'withheld'";
      const sources = "select version_id as id from version_sources where version_id in ('iv_fin_hidden', 'iv_fin_hidden2')";
      await asApp(steward, async (c) => {
        expect(await idsOf(c, hidden)).toEqual([]);
        expect(await idsOf(c, sources)).toEqual([]);
      });
      // Only a hidden one: the setting opens nothing else.
      await asApp({ ...steward, withheldIds: [ids.finHidden, ids.bobPrivate, ids.otherPub] }, async (c) => {
        expect(await idsOf(c, hidden)).toEqual([ids.finHidden]);
        expect(await idsOf(c, sources)).toEqual([ids.finHidden]);
        expect(await idsOf(c)).not.toEqual(expect.arrayContaining([ids.bobPrivate]));
        expect(await idsOf(c)).not.toEqual(expect.arrayContaining([ids.otherPub]));
      });
    });

    it("an agent that may not read the private scope sees no private, pending or replaced draft", async () => {
      await asApp(aliceSettings(false), async (c) => {
        expect(await idsOf(c)).toEqual([ids.finPub, ids.finOld, ids.orgPub].sort());
      });
    });

    it("a person with no group sees the org scope only", async () => {
      await asApp({ person: w.bob, ownScope: w.scopes.priv.bob, readScopes: [w.scopes.org], privateReadable: true }, async (c) => {
        expect(await idsOf(c)).toEqual([ids.bobPrivate, ids.bobOld, ids.orgPub].sort());
      });
    });

    it("a private scope setting that names another person's scope matches nothing of theirs unless the writer is also the person", async () => {
      await asApp({ person: w.bob, ownScope: w.scopes.priv.bob, readScopes: [], privateReadable: false }, async (c) => {
        await c.query("select set_config('witan.private_scope', $1, true)", [w.scopes.priv.alice]);
        expect(await idsOf(c)).toEqual([]); // alice's scope, but the writer is not bob
      });
    });

    it("the child tables follow their version: sources, events, citations and proposals", async () => {
      const visible = [ids.alicePending, ids.alicePrivate, ids.aliceOld, ids.finPub, ids.finOld, ids.orgPub].sort();
      await asApp(aliceSettings(), async (c) => {
        expect(await idsOf(c, "select distinct version_id as id from version_sources order by 1")).toEqual(visible);
        expect(await idsOf(c, "select distinct version_id as id from version_events order by 1")).toEqual(visible);
        expect(await idsOf(c, "select version_id as id from version_citations")).toEqual([ids.alicePrivate]);
        expect(await idsOf(c, "select version_id as id from proposals order by 1")).toEqual(visible);
      });
      await asApp(aliceSettings(false), async (c) => {
        expect(await idsOf(c, "select version_id as id from version_citations")).toEqual([]);
      });
    });

    it("the read log shows a person only their own entries", async () => {
      await asApp(aliceSettings(), async (c) => {
        expect((await c.query<{ person_handle: string }>("select person_handle from readlog.entries")).rows).toEqual([{ person_handle: w.alice }]);
      });
    });
  });

  describe("what the app role may write", () => {
    const newVersion = (c: pg.PoolClient, id: string, scope: string, writer: string, status = "private") =>
      c.query(
        `insert into item_versions (id, item_id, org_id, scope_id, scope_kind, status, target_scope_id, target_scope_kind, writer_handle, agent_written,
                                    trust_level, dek_id, body)
         values ($1, $2, $3, $4, 'private', $5, $6, $7, $8, true, 'unreviewed', $9, '\\x01')`,
        [id, `it_${id}`, w.orgId, scope, status, status === "pending" ? w.scopes.fin : null, status === "pending" ? "group" : null, writer, `dk_${id}`],
      );

    it("inserts into its own private scope under its own handle, with sources, events, citations and a proposal, even when the agent may not read it back", async () => {
      await asApp(aliceSettings(false), async (c) => {
        await newVersion(c, "iv_new", w.scopes.priv.alice, w.alice, "pending");
        await c.query("insert into version_sources (version_id, source_version_id, recorded_scope_id, kind) values ('iv_new', $1, $2, 'declared')", [ids.finPub, w.scopes.fin]);
        await c.query("insert into version_events (version_id, event, actor_handle) values ('iv_new', 'created', $1)", [w.alice]);
        await c.query("insert into version_citations (version_id, position, kind, cited_version_id) values ('iv_new', 0, 'item', $1)", [ids.finPub]);
        await c.query("insert into proposals (version_id, writer_handle, target_scope_id) values ('iv_new', $1, $2)", [w.alice, w.scopes.fin]);
        expect(await idsOf(c, "select id from item_versions where id = 'iv_new'")).toEqual([]); // not readable back: private is not in this request's read set
      });
    });

    it("refuses a version in another person's private scope, or under another person's handle", async () => {
      await asApp(aliceSettings(), async (c) => {
        await expect(newVersion(c, "iv_bad1", w.scopes.priv.bob, w.alice)).rejects.toThrow(/row-level security/);
      });
      await asApp(aliceSettings(), async (c) => {
        await expect(newVersion(c, "iv_bad2", w.scopes.priv.alice, w.bob)).rejects.toThrow(/row-level security/);
      });
    });

    it("replaces only the caller's own private version, and only when the agent may read the private scope", async () => {
      const replace = (settings: ReturnType<typeof aliceSettings>, id: string) =>
        asApp(settings, async (c) => (await c.query<{ ok: boolean }>("select witan_supersede_private($1, now(), 'ag') as ok", [id])).rows[0]?.ok);
      for (const id of [ids.bobPrivate, ids.alicePending, ids.aliceOld, ids.finPub, "iv_none"]) expect(await replace(aliceSettings(), id), id).toBe(false);
      expect(await replace(aliceSettings(false), ids.alicePrivate)).toBe(false);
      expect(await replace(aliceSettings(), ids.alicePrivate)).toBe(true);
      // The same version as a correction of a shared one that came back to its writer: it is proposed again, never replaced (REQ-WRT-033).
      await db.pool.query("update item_versions set supersedes = $2 where id = $1", [ids.alicePrivate, ids.finPub]);
      expect(await replace(aliceSettings(), ids.alicePrivate)).toBe(false);
      await db.pool.query("update item_versions set supersedes = null where id = $1", [ids.alicePrivate]);
    });

    it("refuses to publish: a published row is never an insert of the app role", async () => {
      await asApp(aliceSettings(), async (c) => {
        await expect(
          c.query(
            `insert into item_versions (id, item_id, org_id, scope_id, scope_kind, status, writer_handle, agent_written, trust_level, version_number, dek_id, body)
             values ('iv_pub', 'it_pub', $1, $2, 'group', 'published', $3, false, 'unreviewed', 1, 'dk_pub', '\\x01')`,
            [w.orgId, w.scopes.fin, w.alice],
          ),
        ).rejects.toThrow(/row-level security/);
      });
    });

    it("refuses child rows for a version the caller did not write", async () => {
      await asApp(aliceSettings(), async (c) => {
        await expect(
          c.query("insert into version_sources (version_id, source_version_id, recorded_scope_id, kind) values ($1, 'iv_z', 'sc_z', 'declared')", [ids.bobPrivate]),
        ).rejects.toThrow(/row-level security/);
      });
      await asApp(aliceSettings(), async (c) => {
        await expect(c.query("insert into version_events (version_id, event) values ($1, 'forged')", [ids.finPub])).rejects.toThrow(/row-level security/);
      });
      await asApp(aliceSettings(), async (c) => {
        await expect(
          c.query("insert into proposals (version_id, writer_handle, target_scope_id) values ($1, $2, $3)", [ids.bobPrivate, w.alice, w.scopes.fin]),
        ).rejects.toThrow(/row-level security/);
      });
    });

    it("with no settings, no insert works at all", async () => {
      await asApp(null, async (c) => {
        await expect(newVersion(c, "iv_none", w.scopes.priv.alice, w.alice)).rejects.toThrow(/row-level security/);
      });
    });

    it("writes read log entries only for its own handle", async () => {
      await asApp(aliceSettings(), async (c) => {
        await c.query("insert into readlog.entries (person_handle, version_id, recorded_scope_id) values ($1, 'iv_x', $2)", [w.alice, w.scopes.org]);
        await expect(c.query("insert into readlog.entries (person_handle, version_id, recorded_scope_id) values ($1, 'iv_x', $2)", [w.bob, w.scopes.org])).rejects.toThrow(
          /row-level security/,
        );
      });
    });

    it("creates exactly one kind of scope: its own private scope", async () => {
      await asApp(aliceSettings(), async (c) => {
        await expect(c.query("insert into scopes (id, org_id, kind) values ('sc_evil', $1, 'org')", [w.orgId])).rejects.toThrow(/only the private scope/);
      });
      await asApp(aliceSettings(), async (c) => {
        await expect(c.query("insert into scopes (id, org_id, kind) values ('sc_evil2', $1, 'group')", [w.orgId])).rejects.toThrow(/only the private scope/);
      });
      await asApp(aliceSettings(), async (c) => {
        await expect(c.query("insert into scopes (id, org_id, kind, owner_handle) values ('sc_evil3', $1, 'private', $2)", [w.orgId, w.bob])).rejects.toThrow(/only the private scope/);
      });
    });
  });

  describe("witan_indexer", () => {
    it("reads every version row and nothing else here", async () => {
      expect((await indexer.query("select count(*)::int as n from item_versions")).rows[0].n).toBe(12);
      await expect(indexer.query("select count(*) from readlog.entries")).rejects.toThrow(/permission denied/);
      await expect(indexer.query("select count(*) from version_sources")).rejects.toThrow(/permission denied/);
      await expect(indexer.query("select count(*) from scopes")).rejects.toThrow(/permission denied/);
      await expect(indexer.query("insert into item_versions (id) values ('x')")).rejects.toThrow(/permission denied/);
    });
  });

  describe("startup key-state checks run as the owner (review focus 16)", () => {
    it("the sealed-rows check sees the rows as the owner and zero rows as the app role, which is why startup never runs it as the app role", async () => {
      const owner = await db.pool.connect();
      const app = await db.app.connect();
      try {
        expect(await sealedRowsExist(owner)).toBe(true);
        expect(await sealedRowsExist(app)).toBe(false);
      } finally {
        owner.release();
        app.release();
      }
    });
  });
});
