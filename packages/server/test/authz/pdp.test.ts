// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { createPdp, type AccessEvaluationsRequest, type Pdp } from "../../src/authz/pdp.js";
import { addAgent, addGrant, contextFor, makeWorld, pairRequest, type World } from "../helpers/authz.js";
import { startTestDb, type TestDb } from "../helpers/testdb.js";

// The decision table of REQ-AUTHZ-002, 010, 012 to 016, 018 and 020 for the actions read, write_private and propose (Task 4, Step 1).
describe("decision point", () => {
  let db: TestDb;
  let w: World;
  let pdp: Pdp;
  let foreignScope: string;

  beforeAll(async () => {
    db = await startTestDb();
    w = await makeWorld(db.pool);
    foreignScope = "sc_foreignorgscope00000000000";
    await db.pool.query("insert into scopes (id, org_id, kind) values ($1, 'org_other', 'group')", [foreignScope]);
    await addAgent(db.pool, w.orgId, "ag-new", "new");
    // A `new` agent's allow rows are ignored; its deny rows still apply.
    await addGrant(db.pool, "ag-new", { selector: "org", actions: ["read", "propose"], effect: "allow" });
    await addAgent(db.pool, w.orgId, "ag-new-denied", "new");
    await addGrant(db.pool, "ag-new-denied", { selector: "private", actions: ["read"], effect: "deny" });
    await addAgent(db.pool, w.orgId, "ag-org", "approved");
    await addGrant(db.pool, "ag-org", { selector: "org", actions: ["read", "propose"], effect: "allow" });
    // An approved agent whose stored private defaults an admin removed (REQ-AUTHZ-044 item 2): it has exactly its stored grants.
    await addAgent(db.pool, w.orgId, "ag-no-defaults", "approved", { defaults: false });
    await addGrant(db.pool, "ag-no-defaults", { selector: "org", actions: ["read"], effect: "allow" });
    // An approved agent whose stored private allow keeps write_private but not read: it writes blind notes, and search leaves its private scope out.
    await addAgent(db.pool, w.orgId, "ag-write-only", "approved", { defaults: false });
    await addGrant(db.pool, "ag-write-only", { selector: "private", actions: ["write_private"], effect: "allow" });
    await addAgent(db.pool, w.orgId, "ag-groups", "approved");
    await addGrant(db.pool, "ag-groups", { selector: "groups", actions: ["read", "propose"], effect: "allow" });
    await addAgent(db.pool, w.orgId, "ag-scope", "approved");
    await addGrant(db.pool, "ag-scope", { selector: "scope", scopeId: w.scopes.fin, actions: ["read", "propose"], effect: "allow" });
    await addAgent(db.pool, w.orgId, "ag-deny-write", "approved");
    await addGrant(db.pool, "ag-deny-write", { selector: "private", actions: ["write_private"], effect: "deny" });
    await addAgent(db.pool, w.orgId, "ag-deny-propose", "approved");
    await addGrant(db.pool, "ag-deny-propose", { selector: "groups", actions: ["read", "propose"], effect: "allow" });
    await addGrant(db.pool, "ag-deny-propose", { selector: "scope", scopeId: w.scopes.fin, actions: ["propose"], effect: "deny" });
    await addAgent(db.pool, w.orgId, "ag-deny-org", "approved");
    await addGrant(db.pool, "ag-deny-org", { selector: "org", actions: ["read"], effect: "allow" });
    await addGrant(db.pool, "ag-deny-org", { selector: "org", actions: ["read"], effect: "deny" });
    await addAgent(db.pool, w.orgId, "ag-specific-allow-broad-deny", "approved");
    await addGrant(db.pool, "ag-specific-allow-broad-deny", { selector: "scope", scopeId: w.scopes.fin, actions: ["read"], effect: "allow" });
    await addGrant(db.pool, "ag-specific-allow-broad-deny", { selector: "groups", actions: ["read"], effect: "deny" });
    await addAgent(db.pool, w.orgId, "ag-blocked", "blocked");
    await addGrant(db.pool, "ag-blocked", { selector: "org", actions: ["read"], effect: "allow" });
    pdp = createPdp({ db: db.pool, directory: w.directory, orgId: w.orgId, onBadState: (id) => badStates.push(id) });
  });
  afterAll(async () => {
    await db.stop();
  });

  const badStates: string[] = [];
  /** Both decisions of a pair, with no early stop, so a row of the table can say which half denied. */
  async function decide(person: string, agent: string, action: string, scope: string, status: string, ownPrivate: string, writer = person) {
    const req = pairRequest(person, agent, action, { scope, status, writer }, contextFor(w, ownPrivate));
    const res = (await pdp.evaluations({ ...req, options: { evaluations_semantic: "execute_all" } as never })) as { evaluations: { decision: boolean }[] };
    return res.evaluations.map((e) => e.decision);
  }
  const S = () => w.scopes;

  describe("user read (REQ-AUTHZ-002)", () => {
    it.each([
      ["a private version in the person's own private scope", () => [S().priv.alice, "private", "alice", true] as const],
      ["a pending version in the person's own private scope", () => [S().priv.alice, "pending", "alice", true] as const],
      ["another person's private version", () => [S().priv.alice, "private", "bob", false] as const],
      ["another person's pending version", () => [S().priv.alice, "pending", "bob", false] as const],
      ["a published org version, any active member", () => [S().org, "published", "bob", true] as const],
      ["a published version of the person's group", () => [S().fin, "published", "alice", true] as const],
      ["a published version of a group the person is not in", () => [S().other, "published", "alice", false] as const],
      ["a superseded version of the person's group", () => [S().fin, "superseded", "alice", true] as const],
      ["a superseded version of a group the person is not in", () => [S().other, "superseded", "alice", false] as const],
      ["a superseded draft in the person's own private scope", () => [S().priv.alice, "superseded", "alice", true] as const],
      ["another person's superseded draft", () => [S().priv.alice, "superseded", "bob", false] as const],
      ["a withheld version", () => [S().fin, "withheld", "alice", false] as const],
      ["an erased version", () => [S().fin, "erased", "alice", false] as const],
      ["an unknown status", () => [S().fin, "approved", "alice", false] as const],
      ["a scope of another org", () => [foreignScope, "published", "alice", false] as const],
      ["a scope that does not exist", () => ["sc_doesnotexist", "published", "alice", false] as const],
    ])("%s", async (_name, row) => {
      const [scope, status, who, expected] = row();
      const person = who === "alice" ? w.alice : w.bob;
      const [user] = await decide(person, "ag-org", "read", scope, status, S().priv[who === "alice" ? "alice" : "bob"]);
      expect(user).toBe(expected);
    });

    it("a status and scope type that are not allowed together is a deny and raises the bad state hook; an allowed one, or an erased version, raises nothing (REQ-CRYPT-130 item 9)", async () => {
      const at = badStates.length;
      expect((await decide(w.alice, "ag-org", "read", S().priv.alice, "published", S().priv.alice))[0]).toBe(false);
      expect((await decide(w.alice, "ag-org", "read", S().fin, "pending", S().priv.alice))[0]).toBe(false);
      expect((await decide(w.alice, "ag-org", "read", S().fin, "private", S().priv.alice))[0]).toBe(false);
      expect(badStates.length).toBe(at + 3);
      await decide(w.alice, "ag-org", "read", S().fin, "published", S().priv.alice);
      await decide(w.alice, "ag-org", "read", S().priv.alice, "pending", S().priv.alice);
      await decide(w.alice, "ag-org", "read", S().fin, "erased", S().priv.alice);
      expect(badStates.length).toBe(at + 3);
    });

    it("a version whose `writer` property names the person but whose scope is someone else's is denied", async () => {
      const [user] = await decide(w.bob, "ag-org", "read", S().priv.alice, "private", S().priv.bob, w.bob);
      expect(user).toBe(false);
    });

    it("a disabled user is denied everything", async () => {
      expect((await decide(w.dan, "ag-org", "read", S().org, "published", S().priv.dan))[0]).toBe(false);
      expect((await decide(w.dan, "ag-org", "read", S().priv.dan, "private", S().priv.dan))[0]).toBe(false);
    });

    it("a context carrying another person's private_scope yields deny on the user evaluation (REQ-AUTHZ-018)", async () => {
      const [user, agent] = await decide(w.bob, "ag-new", "read", S().priv.alice, "private", S().priv.alice);
      expect(user).toBe(false);
      expect(agent).toBe(false); // the paired user does not own that scope, so the `private` selector does not resolve to it
    });

    it("a context for another org, or with a missing or extra key, is denied", async () => {
      const base = contextFor(w, S().priv.alice);
      const props = { scope: S().org, status: "published", writer: w.alice };
      for (const bad of [{ ...base, org: "org_other" }, { org: base.org, session: base.session, freshness: base.freshness }, { ...base, extra: "x" }, null, "x"]) {
        const req = pairRequest(w.alice, "ag-org", "read", props, base);
        for (const e of req.evaluations) e.context = bad as never;
        const res = (await pdp.evaluations(req)) as { evaluations: { decision: boolean }[] };
        expect(res.evaluations[0]?.decision).toBe(false);
      }
    });
  });

  describe("agent half (REQ-AUTHZ-010, 012, 014 to 017)", () => {
    it.each([
      ["a new agent reads the person's private scope", "ag-new", "read", () => S().priv.alice, "private", true],
      ["a new agent writes private", "ag-new", "write_private", () => S().priv.alice, "private", true],
      ["a new agent does not read org, whatever its allow rows say", "ag-new", "read", () => S().org, "published", false],
      ["a new agent does not propose, whatever its allow rows say", "ag-new", "propose", () => S().org, "pending", false],
      ["a deny row still applies to a new agent", "ag-new-denied", "read", () => S().priv.alice, "private", false],
      ["an approved agent with an org grant reads org", "ag-org", "read", () => S().org, "published", true],
      ["an approved agent with an org grant does not read a group scope", "ag-org", "read", () => S().fin, "published", false],
      ["an approved agent reads private through the defaults its approval stored", "ag-org", "read", () => S().priv.alice, "private", true],
      ["an approved agent whose stored defaults were removed does not read private", "ag-no-defaults", "read", () => S().priv.alice, "private", false],
      ["nor writes private", "ag-no-defaults", "write_private", () => S().priv.alice, "private", false],
      ["and still reads what its stored grants allow", "ag-no-defaults", "read", () => S().org, "published", true],
      ["an approved agent with a stored private allow of write_private only writes private", "ag-write-only", "write_private", () => S().priv.alice, "private", true],
      ["but does not read private", "ag-write-only", "read", () => S().priv.alice, "private", false],
      ["the groups selector matches every group scope", "ag-groups", "read", () => S().other, "published", true],
      ["the groups selector does not match the org scope", "ag-groups", "read", () => S().org, "published", false],
      ["the scope selector matches that scope only", "ag-scope", "read", () => S().fin, "published", true],
      ["the scope selector does not match another scope", "ag-scope", "read", () => S().other, "published", false],
      ["a deny on private for write_private", "ag-deny-write", "write_private", () => S().priv.alice, "private", false],
      ["the same agent still reads private", "ag-deny-write", "read", () => S().priv.alice, "private", true],
      ["a deny on the target scope for propose", "ag-deny-propose", "propose", () => S().fin, "pending", false],
      ["propose to another group the deny does not name", "ag-deny-propose", "propose", () => S().other, "pending", true],
      ["a deny overrides an allow of the same agent, action and scope", "ag-deny-org", "read", () => S().org, "published", false],
      ["a deny on groups overrides a more specific allow on the scope", "ag-specific-allow-broad-deny", "read", () => S().fin, "published", false],
      ["a blocked agent has no permissions", "ag-blocked", "read", () => S().org, "published", false],
      ["a blocked agent does not even read private", "ag-blocked", "read", () => S().priv.alice, "private", false],
      ["an agent that is not in the registry", "ag-unknown", "read", () => S().priv.alice, "private", false],
      ["a human-only action is never granted", "ag-org", "approve", () => S().org, "published", false],
      ["an action the table does not name is denied", "ag-org", "teleport", () => S().org, "published", false],
    ])("%s", async (_name, agent, action, scope, status, expected) => {
      const res = await decide(w.alice, agent, action, scope(), status, S().priv.alice);
      expect(res[1]).toBe(expected);
    });

    it("the `private` selector matches only the scope in the context that the paired user owns", async () => {
      // The agent's context names bob's private scope but the paired user is alice: nothing matches.
      expect((await decide(w.alice, "ag-new", "read", S().priv.bob, "private", S().priv.bob))[1]).toBe(false);
      // The context names alice's scope and the paired user is alice, but the resource is bob's: nothing matches.
      expect((await decide(w.alice, "ag-new", "read", S().priv.bob, "private", S().priv.alice))[1]).toBe(false);
    });
  });

  describe("user write_private and propose", () => {
    it("the person writes private only into their own private scope", async () => {
      expect((await decide(w.alice, "ag-new", "write_private", S().priv.alice, "private", S().priv.alice))[0]).toBe(true);
      expect((await decide(w.alice, "ag-new", "write_private", S().priv.bob, "private", S().priv.alice))[0]).toBe(false);
      expect((await decide(w.alice, "ag-new", "write_private", S().org, "private", S().priv.alice))[0]).toBe(false);
    });

    it("the person proposes only into a group or org scope they are a member of", async () => {
      expect((await decide(w.alice, "ag-groups", "propose", S().fin, "pending", S().priv.alice))[0]).toBe(true);
      expect((await decide(w.bob, "ag-groups", "propose", S().fin, "pending", S().priv.bob))[0]).toBe(false);
      expect((await decide(w.alice, "ag-groups", "propose", S().other, "pending", S().priv.alice))[0]).toBe(false);
      expect((await decide(w.bob, "ag-org", "propose", S().org, "pending", S().priv.bob))[0]).toBe(true);
      expect((await decide(w.alice, "ag-groups", "propose", S().priv.alice, "pending", S().priv.alice))[0]).toBe(false);
      // The same people may correct a shared version; an agent needs its own grant for it (REQ-WRT-033), and `propose` is not that grant.
      expect(await decide(w.alice, "ag-groups", "supersede", S().fin, "published", S().priv.alice)).toEqual([true, false]);
      expect((await decide(w.bob, "ag-groups", "supersede", S().fin, "published", S().priv.bob))[0]).toBe(false);
      expect((await decide(w.alice, "ag-groups", "supersede", S().priv.alice, "private", S().priv.alice))[0]).toBe(false);
    });
  });

  describe("two evaluations, deny_on_first_deny", () => {
    it("stops at the first deny and returns the decisions so far", async () => {
      const req: AccessEvaluationsRequest = pairRequest(w.bob, "ag-org", "read", { scope: S().fin, status: "published", writer: w.bob }, contextFor(w, S().priv.bob));
      const res = (await pdp.evaluations(req)) as { evaluations: { decision: boolean }[] };
      expect(res.evaluations).toEqual([{ decision: false }]);
    });

    it("returns exactly two true decisions when both halves permit", async () => {
      const req = pairRequest(w.alice, "ag-org", "read", { scope: S().org, status: "published", writer: w.alice }, contextFor(w, S().priv.alice));
      expect(await pdp.evaluations(req)).toEqual({ evaluations: [{ decision: true }, { decision: true }] });
    });
  });

  describe("Resource Search for scopes (REQ-AUTHZ-020)", () => {
    const search = async (subject: { type: "user" | "agent"; id: string }, ownPrivate: string, page?: { token?: string; limit?: number }) =>
      (await pdp.searchResources({
        subject,
        action: { name: "read" },
        resource: { type: "scope" },
        context: contextFor(w, ownPrivate),
        ...(page ? { page } : {}),
      })) as { results: { type: string; id: string }[]; page: Record<string, unknown> };
    const ids = (r: { results: { id: string }[] }) => r.results.map((x) => x.id).sort();

    it("returns the user's own private scope, the org scope and their group scopes, and nothing else", async () => {
      expect(ids(await search({ type: "user", id: w.alice }, S().priv.alice))).toEqual([S().org, S().fin, S().priv.alice].sort());
      expect(ids(await search({ type: "user", id: w.bob }, S().priv.bob))).toEqual([S().org, S().priv.bob].sort());
      expect(ids(await search({ type: "user", id: w.dan }, S().priv.dan))).toEqual([]);
    });

    it("never returns another person's private scope, even when the context names it", async () => {
      const r = await search({ type: "user", id: w.bob }, S().priv.alice);
      expect(ids(r)).not.toContain(S().priv.alice);
      expect(ids(r)).toContain(S().priv.bob);
    });

    it("returns for an agent the private scope of the context (new) or its stored private grant (approved), plus what its allow rows grant, minus its deny rows", async () => {
      expect(ids(await search({ type: "agent", id: "ag-new" }, S().priv.alice))).toEqual([S().priv.alice]);
      expect(ids(await search({ type: "agent", id: "ag-org" }, S().priv.alice))).toEqual([S().org, S().priv.alice].sort());
      expect(ids(await search({ type: "agent", id: "ag-groups" }, S().priv.alice))).toEqual([S().fin, S().other, S().priv.alice].sort());
      expect(ids(await search({ type: "agent", id: "ag-scope" }, S().priv.alice))).toEqual([S().fin, S().priv.alice].sort());
      expect(ids(await search({ type: "agent", id: "ag-deny-org" }, S().priv.alice))).toEqual([S().priv.alice]);
      expect(ids(await search({ type: "agent", id: "ag-no-defaults" }, S().priv.alice))).toEqual([S().org]);
      expect(ids(await search({ type: "agent", id: "ag-write-only" }, S().priv.alice))).toEqual([]);
      expect(ids(await search({ type: "agent", id: "ag-new-denied" }, S().priv.alice))).toEqual([]);
      expect(ids(await search({ type: "agent", id: "ag-blocked" }, S().priv.alice))).toEqual([]);
      expect(ids(await search({ type: "agent", id: "ag-unknown" }, S().priv.alice))).toEqual([]);
    });

    it("pages with an opaque token and never reports a count or a total", async () => {
      const seen: string[] = [];
      let token: string | undefined;
      let pages = 0;
      do {
        const r = await search({ type: "user", id: w.alice }, S().priv.alice, { limit: 1, ...(token ? { token } : {}) });
        expect(Object.keys(r.page).filter((k) => k !== "next_token")).toEqual([]);
        expect(r.results).toHaveLength(1);
        seen.push(...ids(r));
        token = r.page["next_token"] as string | undefined;
        pages++;
      } while (token);
      expect(pages).toBe(3);
      expect(seen.sort()).toEqual([S().org, S().fin, S().priv.alice].sort());
    });

    it("an unknown action or a context for another org returns nothing", async () => {
      const r = (await pdp.searchResources({
        subject: { type: "user", id: w.alice },
        action: { name: "propose" },
        resource: { type: "scope" },
        context: contextFor(w, S().priv.alice),
      })) as { results: unknown[] };
      expect(r.results).toEqual([]);
      const other = (await pdp.searchResources({
        subject: { type: "user", id: w.alice },
        action: { name: "read" },
        resource: { type: "scope" },
        context: { ...contextFor(w, S().priv.alice), org: "org_other" },
      })) as { results: unknown[] };
      expect(other.results).toEqual([]);
    });
  });
});
