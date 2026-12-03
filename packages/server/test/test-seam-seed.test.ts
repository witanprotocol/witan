// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import Fastify, { type FastifyInstance } from "fastify";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { createSessions } from "../src/auth/sessions.js";
import { OffsetClock } from "../src/clock.js";
import { getOrgId } from "../src/directory/org.js";
import { runtimeConfig } from "../src/db/roles.js";
import { openVersions } from "../src/items/sealing.js";
import { createKeyringStore, type KeyringStore } from "../src/keyring/store.js";
import { registerTestSeam } from "../src/test-seam/index.js";
import { addAgent } from "./helpers/authz.js";
import { openContext, permitFor } from "./helpers/items.js";
import { startKeyed, type Keyed } from "./helpers/keys.js";
import { FakeEmbedder } from "./helpers/search.js";
import { memorySigner } from "./helpers/signer.js";

// The seam's seeding routes (plan Task 9): scopes, stewards, agents, grants and items, through the server's own sealing and snapshot code.
describe("test seam: seeding", () => {
  let k: Keyed;
  let ring: KeyringStore;
  let app: FastifyInstance;
  let orgId: string;
  const embedder = new FakeEmbedder();

  beforeAll(async () => {
    k = await startKeyed();
    ring = createKeyringStore(runtimeConfig(k.db.cfg));
    orgId = await getOrgId(k.db.pool);
    const clock = new OffsetClock();
    app = Fastify();
    registerTestSeam(app, { pool: k.db.pool, clock, env: "test", sessions: createSessions(k.db.pool, clock), signer: await memorySigner(), ring, keys: k.keys, embedder });
    const dir = await app.inject({
      method: "POST",
      url: "/__test/seed-directory",
      payload: {
        groups: [{ name: "G-fin" }, { name: "G-sales" }],
        users: [
          { username: "alice", password: "alice-test-password", groups: ["G-fin"] },
          { username: "carol", password: "carol-test-password", groups: ["G-fin"] },
          { username: "dave", password: "dave-test-password", groups: [], admin: true },
        ],
      },
    });
    expect(dir.statusCode).toBe(204);
  });
  afterAll(async () => {
    await app.close();
    await ring.close();
    await k.stop();
  });

  const post = async (url: string, payload: unknown) => {
    const r = await app.inject({ method: "POST", url, payload: payload as object });
    return { code: r.statusCode, body: r.body === "" ? null : (r.json() as Record<string, string>) };
  };
  const del = async (url: string) => (await app.inject({ method: "DELETE", url })).statusCode;
  const q = async (sql: string, params: unknown[] = []) => (await k.db.pool.query(sql, params)).rows;
  const handleOf = async (username: string) => (await q("select p.person_handle as h from users u join persons p on p.id = u.person_id where u.username = $1", [username]))[0].h as string;

  let fin = "";
  let orgScope = "";
  let aliceScope = "";

  describe("scopes, stewards and mappings", () => {
    it("creates a group scope with its mapping, sealed name and stewards, and answers its ID", async () => {
      const r = await post("/__test/scopes", { name: "S-fin", kind: "group", groups: ["G-fin"] });
      expect(r.code).toBe(200);
      fin = r.body!["id"]!;
      expect(await q("select g.name from scope_groups sg join groups g on g.id = sg.group_id where sg.scope_id = $1", [fin])).toEqual([{ name: "G-fin" }]);
      const stored = (await q("select kind, sealed_name from scopes where id = $1", [fin]))[0];
      expect(stored.kind).toBe("group");
      expect(Buffer.from(stored.sealed_name).includes(Buffer.from("S-fin"))).toBe(false);
      expect((await post("/__test/stewards", { scope_id: fin, username: "carol" })).code).toBe(204);
      expect((await post("/__test/stewards", { scope_id: fin, username: "carol" })).code).toBe(204);
      expect(await q("select 1 from scope_stewards where scope_id = $1", [fin])).toHaveLength(1);
    });

    it("answers the org scope and a person's private scope, the same ID every time", async () => {
      const org = await post("/__test/scopes", { name: "org", kind: "org", groups: [] });
      orgScope = org.body!["id"]!;
      expect(orgScope).toBe((await q("select id from scopes where kind = 'org'"))[0].id);
      expect((await post("/__test/scopes", { name: "org", kind: "org", groups: [] })).body!["id"]).toBe(orgScope);
      const a1 = await post("/__test/scopes", { name: "private:alice", kind: "private", groups: [], owner: "alice" });
      aliceScope = a1.body!["id"]!;
      expect(aliceScope).toBe((await q("select id from scopes where owner_handle = $1", [await handleOf("alice")]))[0].id);
      expect((await post("/__test/scopes", { name: "private:alice", kind: "private", groups: [], owner: "alice" })).body!["id"]).toBe(aliceScope);
    });

    it("refuses what it cannot build: an unknown group, an unknown owner, a reserved name, an unknown key", async () => {
      expect((await post("/__test/scopes", { name: "S-x", kind: "group", groups: ["G-none"] })).code).toBe(400);
      expect((await post("/__test/scopes", { name: "p", kind: "private", groups: [], owner: "nobody" })).code).toBe(404);
      expect((await post("/__test/scopes", { name: "Private", kind: "group", groups: ["G-fin"] })).code).toBe(400);
      expect((await post("/__test/scopes", { name: "S-x", kind: "group", groups: [], sealed_name: "AAAA" })).code).toBe(400);
      expect((await post("/__test/stewards", { scope_id: fin, username: "nobody" })).code).toBe(404);
    });

    it("removes one group mapping, and a second removal is not found", async () => {
      const r = await post("/__test/scopes", { name: "S-sales", kind: "group", groups: ["G-sales", "G-fin"] });
      const id = r.body!["id"]!;
      expect(await del(`/__test/scopes/${id}/groups/G-sales`)).toBe(204);
      expect(await q("select g.name from scope_groups sg join groups g on g.id = sg.group_id where sg.scope_id = $1", [id])).toEqual([{ name: "G-fin" }]);
      expect(await del(`/__test/scopes/${id}/groups/G-sales`)).toBe(404);
    });
  });

  describe("agents and grants", () => {
    beforeAll(async () => {
      await addAgent(k.db.pool, orgId, "ag-seam", "new");
    });

    it("sets the status of an existing agent row, never creates one and never sets the level", async () => {
      expect((await post("/__test/agents", { client_id: "ag-seam", status: "approved" })).code).toBe(204);
      expect((await q("select status, level from agents where client_id = 'ag-seam'"))[0].status).toBe("approved");
      const level = (await q("select level from agents where client_id = 'ag-seam'"))[0].level;
      expect((await post("/__test/agents", { client_id: "ag-seam", status: "approved", level: "A4" })).code).toBe(400);
      expect((await q("select level from agents where client_id = 'ag-seam'"))[0].level).toBe(level);
      expect((await post("/__test/agents", { client_id: "ag-never-signed-in", status: "approved" })).code).toBe(404);
      expect(await q("select 1 from agents where client_id = 'ag-never-signed-in'")).toHaveLength(0);
      expect((await post("/__test/agents", { client_id: "ag-seam", status: "bogus" })).code).toBe(400);
    });

    it("adds and removes a grant, and refuses what the registry refuses", async () => {
      const g = await post("/__test/agents/ag-seam/grants", { selector: "scope", scope_id: fin, actions: ["read", "propose"], effect: "allow" });
      expect(g.code).toBe(200);
      const id = g.body!["id"]!;
      expect(await q("select selector, scope_id, actions, effect from agent_grants where id = $1", [id])).toEqual([{ selector: "scope", scope_id: fin, actions: ["read", "propose"], effect: "allow" }]);
      expect((await post("/__test/agents/ag-seam/grants", { selector: "scope", actions: ["read"], effect: "allow" })).code).toBe(400); // scope needs scope_id
      expect((await post("/__test/agents/ag-seam/grants", { selector: "groups", actions: ["approve"], effect: "allow" })).code).toBe(400); // human-only action
      expect((await post("/__test/agents/ag-seam/grants", { selector: "org", actions: ["read"], effect: "maybe" })).code).toBe(400);
      expect((await post("/__test/agents/ag-none/grants", { selector: "org", actions: ["read"], effect: "allow" })).code).toBe(404);
      expect(await del(`/__test/agents/ag-seam/grants/${id}`)).toBe(204);
      expect(await del(`/__test/agents/ag-seam/grants/${id}`)).toBe(404);
      expect(await del("/__test/agents/ag-seam/grants/not-an-id")).toBe(404);
    });
  });

  describe("items", () => {
    const item = (over: Record<string, unknown> = {}) => ({ scope_id: fin, status: "published", writer: "alice", approver: "carol", title: "Finance forecast CANARY-F1-TITLE", content: "Details CANARY-F1-BODY", ...over });
    const env = () => ({ keys: k.keys, ring, pool: k.db.pool, app: k.db.app, clock: k.clock });
    let f1: { item_id: string; version_id: string };

    it("stores a published version through the sealing and snapshot code, and answers both IDs", async () => {
      const r = await post("/__test/items", item());
      expect(r.code).toBe(200);
      f1 = r.body as unknown as typeof f1;
      expect(f1.item_id).toMatch(/^[a-z]+_[0-9a-hjkmnp-tv-z]{25,}$/);
      expect(f1.version_id).toMatch(/^[a-z]+_[0-9a-hjkmnp-tv-z]{25,}$/);
      const row = (await q("select * from item_versions where id = $1", [f1.version_id]))[0];
      expect(row).toMatchObject({
        item_id: f1.item_id, scope_id: fin, scope_kind: "group", status: "published", writer_handle: await handleOf("alice"), approver_handle: await handleOf("carol"),
        trust_level: "reviewed", version_number: 1, agent_written: false,
      });
      expect(row.approved_at).not.toBeNull();
      expect((await q("select event, actor_handle from version_events where version_id = $1 order by id", [f1.version_id])).map((e) => e.event)).toEqual(["write", "approve"]);
    });

    it("seals the content: no title or content in any column, a shared wrap in the keyring, a row in the projection, and it opens", async () => {
      const raw = JSON.stringify((await q("select * from item_versions where id = $1", [f1.version_id]))[0]);
      expect(raw).not.toContain("CANARY-F1");
      expect(Buffer.from((await q("select body from item_versions where id = $1", [f1.version_id]))[0].body).includes(Buffer.from("CANARY-F1"))).toBe(false);
      const dek = (await q("select dek_id from item_versions where id = $1", [f1.version_id]))[0].dek_id as string;
      expect(await ring.getDataKey(dek, "shared")).not.toBeNull();
      expect(await q("select 1 from search.entries where version_id = $1", [f1.version_id])).toHaveLength(1);
      const ref = { id: f1.version_id, scopeId: fin, status: "published", writerHandle: await handleOf("alice"), targetScopeId: null };
      const opened = await openVersions([permitFor(ref, await handleOf("alice"))], openContext(env()));
      expect(opened.opened.get(f1.version_id)).toMatchObject({ title: "Finance forecast CANARY-F1-TITLE", content: "Details CANARY-F1-BODY" });
    });

    it("records declared sources as citations and in the snapshot, with the scope each was recorded in", async () => {
      const r = await post("/__test/items", item({ scope_id: orgScope, writer: "alice", approver: "dave", title: "Budget", content: "Budget text", sources: [f1.version_id] }));
      expect(r.code).toBe(200);
      const v = r.body!["version_id"]!;
      expect(await q("select position, kind, cited_version_id from version_citations where version_id = $1", [v])).toEqual([{ position: 0, kind: "item", cited_version_id: f1.version_id }]);
      expect(await q("select source_version_id, recorded_scope_id, kind from version_sources where version_id = $1 and kind = 'declared'", [v])).toEqual([
        { source_version_id: f1.version_id, recorded_scope_id: fin, kind: "declared" },
      ]);
    });

    it("stores a private version in the writer's own private scope", async () => {
      const r = await post("/__test/items", { scope_id: aliceScope, status: "private", writer: "alice", title: "My plan", content: "Private text" });
      expect(r.code).toBe(200);
      expect((await q("select status, scope_kind, trust_level, version_number from item_versions where id = $1", [r.body!["version_id"]]))[0]).toEqual({
        status: "private", scope_kind: "private", trust_level: "unreviewed", version_number: null,
      });
    });

    it("refuses what is not a seam item: ciphertext or keys in the body, a status it does not build, a mismatched scope, unknown people or sources", async () => {
      const before = (await q("select count(*)::int as n from item_versions"))[0].n;
      expect((await post("/__test/items", item({ body: "AAAA" }))).code).toBe(400);
      expect((await post("/__test/items", item({ dek_id: "dek_x" }))).code).toBe(400);
      expect((await post("/__test/items", item({ status: "pending" }))).code).toBe(400);
      expect((await post("/__test/items", item({ scope_id: aliceScope }))).code).toBe(400); // published in a private scope
      expect((await post("/__test/items", { scope_id: fin, status: "private", writer: "alice", title: "t", content: "c" })).code).toBe(400); // private outside the private scope
      expect((await post("/__test/items", item({ approver: undefined }))).code).toBe(400);
      expect((await post("/__test/items", item({ writer: "nobody" }))).code).toBe(404);
      expect((await post("/__test/items", item({ scope_id: "scope_nope" }))).code).toBe(404);
      expect((await post("/__test/items", item({ sources: ["ver_nope"] }))).code).toBe(404);
      expect((await q("select count(*)::int as n from item_versions"))[0].n).toBe(before);
    });
  });
});
