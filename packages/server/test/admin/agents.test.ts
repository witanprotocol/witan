// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The agents section (plan Task 11; REQ-PRIN-011 to 013, 022, REQ-AUTHZ-044, REQ-ADM-040 to 043; TC-AUTH-054 (a) to (i7), TC-AUTH-013, 015, 016, 032, PI-4).
import { randomUUID } from "node:crypto";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import type { AccountServiceDeps } from "../../src/admin/accounts.js";
import { agentDetail, approveAgent, blockAgent, giveAgentGrantAgain, listAgents, saveAgentGrants, unblockAgent } from "../../src/admin/agents.js";
import type { AdminActor, AdminResult, AgentDetail, AgentRef, DraftKey, FormToken, GrantCell, ScopeId } from "../../src/admin/api.js";
import { DraftStore, LOST_DRAFT_KEY } from "../../src/admin/drafts.js";
import { issueForm } from "../../src/admin/forms.js";
import { createScope, NEW_SCOPE_REF } from "../../src/admin/scopes.js";
import { buildAdminServices, type AdminServiceDeps } from "../../src/admin/services.js";
import { recordRedemption } from "../../src/agents/registry.js";
import { createPdp } from "../../src/authz/pdp.js";
import { BuiltinDirectory } from "../../src/directory/builtin.js";
import { ensurePrivateScope } from "../../src/items/store.js";
import { resolveClient, type Client } from "../../src/oauth/clients.js";
import { pairRequest } from "../helpers/authz.js";
import { NO_WAIT, startFactorWorld, type FactorWorld } from "../helpers/factors.js";

const uniq = (p: string): string => `${p}${randomUUID().slice(0, 8)}`;
type AgentForm = "agent.approve" | "agent.grants" | "agent.give_again" | "agent.block" | "agent.unblock";

describe("the agents section", () => {
  let w: FactorWorld;
  let d: AccountServiceDeps;
  let a: AdminActor;

  beforeAll(async () => {
    w = await startFactorWorld();
    await w.boot({ throttle: NO_WAIT });
    d = { pool: w.k.db.app, audit: w.audit.audit, accounts: w.store, ring: w.ring, keys: w.k.keys, clock: w.clock, records: w.store, totpDisabled: (h) => w.guard.totpDisabled(h), sessions: w.sessions };
    a = await admin();
  });
  afterAll(async () => {
    await w?.stop();
  });

  const pool = () => w.k.db.pool;
  async function admin(o: { fresh?: boolean } = {}): Promise<AdminActor> {
    const handle = await w.mkUser(uniq("adm"), { admin: true });
    await w.bindTotp(handle);
    const s = await w.sessions.createPageSession(handle, o.fresh === false ? { factorKind: "totp" } : { factorKind: "totp", secondFactorAt: w.clock.now() });
    return { handle, pageSessionId: s.id } as AdminActor;
  }
  /** A client as the token endpoint resolves it: A2 by default (a metadata document, redirects on its own host), A3 with loopback redirects. */
  const client = (host: string, o: { redirects?: string[] } = {}): Client => ({
    clientId: `https://${host}/client.json`,
    name: "Claude",
    redirectUris: o.redirects ?? [`https://${host}/cb`],
    host,
    source: "cimd",
    tokenEndpointAuthMethod: "none",
  });
  const hostOf = (c: Client): string => new URL(c.clientId).host;
  const redeem = (c: Client) => recordRedemption(w.k.db.app, w.k.keys.currentOrgId, c, { audit: w.audit.audit, now: w.clock.now() });
  const refOf = async (c: Client): Promise<AgentRef> => (await pool().query<{ ref: string }>("select ref from agents where client_id = $1", [c.clientId])).rows[0]?.ref as AgentRef;
  const seen = async (o: { redirects?: string[] } = {}): Promise<{ c: Client; ref: AgentRef }> => {
    const c = client(`${uniq("c")}.example`, o);
    await redeem(c);
    return { c, ref: await refOf(c) };
  };
  const form = async (ref: AgentRef, kind: AgentForm, actor = a): Promise<FormToken> => {
    const t = (await agentDetail(d, actor, ref))?.forms[kind];
    if (!t) throw new Error(`${kind} is not offered`);
    return t;
  };
  /** A token the page no longer offers (a crafted POST): bound to the entry's current generation, as the page's own would be. */
  const crafted = async (ref: AgentRef, kind: AgentForm, actor = a): Promise<FormToken> => {
    const { generation } = (await pool().query<{ generation: string }>("select generation from agents where ref = $1", [ref])).rows[0] as { generation: string };
    return issueForm(pool(), actor.pageSessionId, kind, ref, { agents: Number(generation) });
  };
  const approved = async (o: { redirects?: string[] } = {}) => {
    const s = await seen(o);
    expect(await approveAgent(d, a, await form(s.ref, "agent.approve"), s.ref, { cells: [], access: "personal", giveAgain: [] })).toEqual({ kind: "done", line: "agent_approved" });
    return s;
  };
  const grants = async (c: Client) =>
    (await pool().query<{ g: string }>("select selector || ':' || array_to_string(actions, '+') || ':' || effect as g from agent_grants where client_id = $1 order by 1", [c.clientId])).rows.map((r) => r.g);
  const statusOf = async (c: Client) => (await pool().query<{ status: string }>("select status from agents where client_id = $1", [c.clientId])).rows[0]?.status;
  const records = async (c: Client) =>
    (
      await pool().query<{ action: string; action_id: string; attrs: Record<string, string>; counts: Record<string, number>; actor: unknown }>(
        "select action, action_id, attrs, counts, actor from audit_records where refs::text like '%' || $1 || '%' order by seq",
        [c.clientId],
      )
    ).rows;
  /** What the approval's `agent.grant` records say, as the stored grants are told by `grants`; fails when any record is not an addition. */
  const netRecords = async (c: Client): Promise<string[]> => {
    const rows = (await records(c)).filter((r) => r.action === "agent.grant");
    expect(rows.map((r) => r.attrs["change"])).not.toContain("removed");
    return rows.map((r) => `${r.attrs["selector"]}:${r.attrs["actions"]}:${r.attrs["effect"]}`).sort();
  };
  const deny = (kind: "private" | "groups" | "org", action: GrantCell["action"]): GrantCell => ({ selector: { kind }, action, effect: "deny" });
  const approve = async (s: { ref: AgentRef }, input: Partial<Parameters<typeof approveAgent>[4]> = {}, actor = a) =>
    approveAgent(d, actor, await form(s.ref, "agent.approve", actor), s.ref, { cells: [], access: "personal", giveAgain: [], ...input });
  /** An approval that adds an allow on `groups` or `org` to an A3 or A4 entry: the warning first, then the confirmed POST (REQ-ADM-042). */
  const approveWarned = async (ref: AgentRef, input: Partial<Parameters<typeof approveAgent>[4]>) => {
    const whole = { cells: [], access: "personal" as const, giveAgain: [], ...input };
    const first = await approveAgent(d, a, await form(ref, "agent.approve"), ref, whole);
    expect(first).toMatchObject({ kind: "confirm", warning: "a3_a4_widening" });
    return approveAgent(d, a, first.kind === "confirm" ? first.token : ("" as FormToken), ref, whole);
  };
  const store = (c: Client, selector: "private" | "groups" | "org", action: GrantCell["action"], effect: "allow" | "deny") =>
    pool().query("insert into agent_grants (client_id, selector, actions, effect) values ($1, $2, $3, $4)", [c.clientId, selector, [action], effect]);
  /** An earlier grant put in the snapshot by storage: no reset leaves a deny on `private` there any more (#109), and the rules for one stay as a guard. */
  const storeEarlier = (c: Client, g: GrantCell) =>
    pool().query("insert into agent_grants_before_reset (client_id, selector, actions, effect) values ($1, $2, $3, $4)", [c.clientId, g.selector.kind, [g.action], g.effect]);
  const allow = (kind: "private" | "groups" | "org", action: GrantCell["action"]): GrantCell => ({ selector: { kind }, action, effect: "allow" });
  const unset = (kind: "private" | "groups" | "org", action: GrantCell["action"]) => ({ selector: { kind }, action, effect: "unset" as const });
  /** The service deps with a pool that runs `between` once, just before the first read of the entry's stored grants, on the pool or on a connection. */
  const torn = (clientId: string, between: () => Promise<unknown>): AccountServiceDeps => {
    let fired = false;
    const run = (target: object) => async (...args: unknown[]) => {
      if (!fired && typeof args[0] === "string" && /from agent_grants where client_id/.test(args[0]) && Array.isArray(args[1]) && args[1][0] === clientId) {
        fired = true;
        await between();
      }
      return (Reflect.get(target, "query") as (...a: unknown[]) => unknown).apply(target, args);
    };
    const wrap = <T extends object>(target: T, connect?: () => Promise<object>): T =>
      new Proxy(target, {
        get(t, p) {
          if (p === "query") return run(t);
          if (p === "connect" && connect) return connect;
          const v = Reflect.get(t, p, t) as unknown;
          return typeof v === "function" ? (v as (...a: unknown[]) => unknown).bind(t) : v;
        },
      });
    return { ...d, pool: wrap(d.pool, async () => wrap(await d.pool.connect())) };
  };
  /** What the page gets back of a kept draft, with the form token it is about to show (REQ-ADM-005 item 6). */
  const refill = async (drafts: DraftStore, held: AdminResult<unknown>, ref: AgentRef, actor: AdminActor, kind: "agent.approve" | "agent.grants" = "agent.approve", token?: FormToken) =>
    buildAdminServices({ ...d, drafts } as unknown as AdminServiceDeps).draft(actor, held.kind === "stepup" ? held.draftKey : ("" as DraftKey), { kind, objectRef: ref, token: token ?? (await form(ref, kind, actor)) });

  it("an entry carries the name its metadata document gives and its document address, so two agents of one host differ (Uma M1)", async () => {
    const host = `${uniq("same")}.example`;
    const named: Client = { ...client(host), clientId: `https://${host}/a.json`, name: "Acme Notes", declaredName: "Acme Notes" };
    const unnamed: Client = { ...client(host), clientId: `https://${host}/b.json`, name: host };
    await redeem(named);
    await redeem(unnamed);
    const list = await listAgents(d, a);
    expect(list.find((s) => s.address === named.clientId)).toMatchObject({ displayName: "Acme Notes", clientHost: host, registration: "cimd" });
    const other = list.find((s) => s.address === unnamed.clientId);
    expect(other).toMatchObject({ clientHost: host });
    expect(other).not.toHaveProperty("displayName");
    // A later sign-in with another declared name is what the page shows, and the entry's open forms go stale (the generation rises).
    const ref = await refOf(named);
    const token = await form(ref, "agent.approve");
    await redeem({ ...named, name: "Acme Notes 2", declaredName: "Acme Notes 2" });
    expect((await agentDetail(d, a, ref))?.agent.displayName).toBe("Acme Notes 2");
    expect(await approveAgent(d, a, token, ref, { cells: [], access: "personal", giveAgain: [] })).toMatchObject({ kind: "stale" });
  });

  it("REQ-PRIN-034 item 3: names that differ only after code point 200 are one kept name, so a sign-in with the other leaves the entry and its generation alone", async () => {
    const url = `https://${uniq("long")}.example/client.json`;
    const head = "N".repeat(200);
    const fetched = (tail: string) =>
      resolveClient(pool(), url, {
        lookup: async () => ["93.184.216.34"],
        transport: async () => ({
          status: 200,
          body: Buffer.from(JSON.stringify({ client_id: url, client_name: `${head}${tail}`, redirect_uris: [`${new URL(url).origin}/cb`], token_endpoint_auth_method: "none" })),
        }),
      });
    const row = async () => (await pool().query<{ client_name: string; generation: string }>("select client_name, generation from agents where client_id = $1", [url])).rows[0];
    await redeem(await fetched("A"));
    const before = await row();
    expect(before?.client_name).toBe(head);
    await redeem(await fetched("B, a different tail"));
    expect(await row()).toEqual(before);
  });

  it("TC-AUTH-054 (a): an approve after the client's redirect origin changed is stale; the entry stays new with no grant, and the detail shows both sets of hosts", async () => {
    const { c, ref } = await seen();
    const token = await form(ref, "agent.approve");
    await redeem({ ...c, redirectUris: ["https://elsewhere.example:8443/cb"] });
    expect(await approveAgent(d, a, token, ref, { cells: [], access: "personal", giveAgain: [] })).toMatchObject({ kind: "stale", why: "changed" });
    expect(await statusOf(c)).toBe("new");
    expect(await grants(c)).toEqual([]);
    const detail = await agentDetail(d, a, ref);
    expect(detail).toMatchObject({
      agent: { reset: true, level: "A4", levelReason: "redirect_other_origin", redirectHosts: ["elsewhere.example:8443"] },
      before: { method: "none", redirectHosts: [hostOf(c)] },
      now: { method: "none", redirectHosts: ["elsewhere.example:8443"] },
      metadataUrl: c.clientId,
    });
    expect(typeof detail?.metadataUrl).toBe("string");
    expect((await records(c)).filter((r) => r.attrs["change"] === "reset")).toEqual([
      expect.objectContaining({ action: "agent.status", attrs: { change: "reset", status: "new", cause: "metadata_changed" }, counts: { grants_removed: 0 } }),
    ]);
    const list = await listAgents(d, a);
    expect(list.find((s) => s.ref === ref)).toMatchObject({ status: "new", reset: true });
    const statuses = list.map((s) => s.status);
    expect(statuses.lastIndexOf("new")).toBeLessThan(Math.min(...["approved", "blocked"].map((x) => (statuses.includes(x as "new") ? statuses.indexOf(x as "new") : Infinity))));
  });

  it("approval writes the status, the defaults, the form's choices and the preset under one action ID and clears the reset; the preset is refused for A3", async () => {
    const { c, ref } = await seen();
    await redeem({ ...c, redirectUris: [`https://${hostOf(c)}:444/cb`] });
    await redeem(c);
    const out = await approveAgent(d, a, await form(ref, "agent.approve"), ref, { cells: [{ selector: { kind: "private" }, action: "delete", effect: "deny" }], access: "preset", giveAgain: [] });
    expect(out).toEqual({ kind: "done", line: "agent_approved" });
    expect(await grants(c)).toEqual([
      "groups:propose:allow",
      "groups:read:allow",
      "groups:supersede:allow",
      "org:propose:allow",
      "org:read:allow",
      "org:supersede:allow",
      "private:delete:deny",
      "private:read:allow",
      "private:write_private:allow",
    ]);
    const approval = (await records(c)).filter((r) => r.attrs["change"] !== "reset");
    expect(new Set(approval.map((r) => r.action_id)).size).toBe(1);
    expect(approval[0]).toMatchObject({ action: "agent.status", attrs: { change: "approve", status: "approved" } });
    // The form denies `delete`, so the defaults add only `read` and `write_private` as allow: no phantom allow of `delete` (REQ-AUTHZ-044 item 2).
    expect(approval.filter((r) => r.action === "agent.grant" && r.attrs["selector"] === "private" && r.attrs["change"] === "added" && r.attrs["effect"] === "allow")).toHaveLength(2);
    expect(await netRecords(c)).toEqual(await grants(c));
    expect(approval.filter((r) => r.attrs["selector"] === "groups" || r.attrs["selector"] === "org")).toHaveLength(6);
    const row = (await pool().query("select reset_at, earlier_auth_method, earlier_redirect_hosts, return_status from agents where client_id = $1", [c.clientId])).rows[0];
    expect(row).toEqual({ reset_at: null, earlier_auth_method: null, earlier_redirect_hosts: null, return_status: null });

    const loop = await seen({ redirects: ["http://127.0.0.1:7777/cb"] });
    expect(await agentDetail(d, a, loop.ref)).toMatchObject({ agent: { level: "A3", levelReason: "loopback_only" }, presetAllowed: false });
    expect(await approveAgent(d, a, await form(loop.ref, "agent.approve"), loop.ref, { cells: [], access: "preset", giveAgain: [] })).toEqual({ kind: "refused", reason: "preset_not_allowed" });
    expect(await grants(loop.c)).toEqual([]);
  });

  it("TC-AUTH-054 (i1), (i2), (i4): an approval stores and records exactly the net grants, a default set to not set leaves no grant and no record, and a denied default is one deny", async () => {
    const one = await seen();
    expect(
      await approve(one, { cells: [allow("private", "read"), allow("private", "write_private"), unset("private", "delete"), allow("groups", "read"), allow("groups", "propose"), deny("org", "delete")] }),
    ).toEqual({ kind: "done", line: "agent_approved" });
    expect(await grants(one.c)).toEqual(["groups:propose:allow", "groups:read:allow", "org:delete:deny", "private:read:allow", "private:write_private:allow"]);
    expect(await netRecords(one.c)).toEqual(await grants(one.c));
    const approval = (await records(one.c)).filter((r) => r.action === "agent.status" || r.action === "agent.grant");
    expect(new Set(approval.map((r) => r.action_id)).size).toBe(1);
    expect(approval.filter((r) => r.action === "agent.status")).toHaveLength(1);

    const none = await seen();
    expect(await approve(none, { cells: [unset("private", "read"), unset("private", "write_private"), unset("private", "delete")] })).toEqual({ kind: "done", line: "agent_approved" });
    expect(await grants(none.c)).toEqual([]);
    expect((await records(none.c)).filter((r) => r.action === "agent.grant")).toEqual([]);

    const denied = await seen();
    expect(await approve(denied, { cells: [deny("private", "delete")] })).toEqual({ kind: "done", line: "agent_approved" });
    expect(await netRecords(denied.c)).toEqual(["private:delete:deny", "private:read:allow", "private:write_private:allow"]);
  });

  it("TC-AUTH-054 (i3): the preset, and earlier grants given again after a reset, are recorded as the net grants too", async () => {
    const preset = await seen();
    expect(await approve(preset, { access: "preset" })).toEqual({ kind: "done", line: "agent_approved" });
    expect(await netRecords(preset.c)).toEqual(await grants(preset.c));

    const { c, ref } = await approved();
    await saveAgentGrants(d, a, await form(ref, "agent.grants"), ref, { cells: [allow("groups", "read"), deny("org", "propose"), allow("org", "read")] });
    await redeem({ ...c, redirectUris: [`https://${hostOf(c)}:8080/cb`] });
    const before = (await records(c)).length;
    expect(await approveWarned(ref, { giveAgain: [allow("groups", "read"), deny("org", "propose")] })).toEqual({ kind: "done", line: "agent_approved" });
    expect(await grants(c)).toEqual(["groups:read:allow", "org:propose:deny", "private:delete:allow", "private:read:allow", "private:write_private:allow"]);
    const after = (await records(c)).slice(before);
    expect(after.map((r) => r.attrs["change"])).not.toContain("removed");
    expect(after.filter((r) => r.action === "agent.grant")).toHaveLength(5);
  });

  it("TC-AUTH-054 (i5): inputs that give one cell two values are refused, with nothing changed and no record; the same value twice is stored once", async () => {
    const one = await seen();
    expect(await approve(one, { access: "preset", cells: [deny("groups", "read")] })).toEqual({ kind: "refused", reason: "conflicting_choices" });
    expect(await approve(one, { access: "choose", cells: [allow("private", "read"), deny("private", "read")] })).toEqual({ kind: "refused", reason: "conflicting_choices" });
    expect(await statusOf(one.c)).toBe("new");
    expect(await grants(one.c)).toEqual([]);
    expect(await records(one.c)).toEqual([]);

    // A reset entry: an earlier allow given again while the form denies the same cell.
    const { c, ref } = await approved();
    await saveAgentGrants(d, a, await form(ref, "agent.grants"), ref, { cells: [allow("org", "read")] });
    await redeem({ ...c, redirectUris: [`https://${hostOf(c)}:8081/cb`] });
    const before = (await records(c)).length;
    expect(await approve({ ref }, { giveAgain: [allow("org", "read")], cells: [deny("org", "read")] })).toEqual({ kind: "refused", reason: "conflicting_choices" });
    expect(await statusOf(c)).toBe("new");
    expect((await records(c)).length).toBe(before);

    // Not set on a cell outside the defaults gives no value, so it does not conflict; the same value twice is one grant.
    expect(await approveWarned(ref, { giveAgain: [allow("org", "read")], cells: [allow("org", "read"), unset("groups", "read")] })).toEqual({ kind: "done", line: "agent_approved" });
    expect(await grants(c)).toEqual(["org:read:allow", "private:delete:allow", "private:read:allow", "private:write_private:allow"]);
    // A default left at not set conflicts with an allow of the same cell.
    const two = await seen();
    expect(await approve(two, { access: "choose", cells: [unset("private", "delete"), allow("private", "delete")] })).toEqual({ kind: "refused", reason: "conflicting_choices" });
    // A refusal does not use the form up: the approval form shown again is answered with the corrected choices (spec row 198, Remy I2).
    const token = await form(two.ref, "agent.approve");
    expect(await approveAgent(d, a, token, two.ref, { cells: [deny("groups", "read")], access: "preset", giveAgain: [] })).toEqual({ kind: "refused", reason: "conflicting_choices" });
    expect(await approveAgent(d, a, token, two.ref, { cells: [], access: "preset", giveAgain: [] })).toEqual({ kind: "done", line: "agent_approved" });
  });

  it("TC-AUTH-054 (i6): a blocked new entry takes no grant change, and unblocking returns it to new with only the defaults (Kai I1)", async () => {
    const { c, ref } = await seen();
    expect(await blockAgent(d, a, await form(ref, "agent.block"), ref)).toEqual({ kind: "done", line: "agent_blocked" });
    // The page offers no form that changes its grants or gives an earlier grant again, only the unblock (TC-AUTH-054 (i8c), REQ-ADM-043).
    expect(Object.keys((await agentDetail(d, a, ref))?.forms ?? {}).sort()).toEqual(["agent.unblock"]);
    const loose = await admin({ fresh: false });
    expect(await saveAgentGrants(d, loose, await crafted(ref, "agent.grants", loose), ref, { cells: [deny("private", "delete")] })).toEqual({ kind: "refused", reason: "blocked_new" });
    expect(await saveAgentGrants(d, a, await crafted(ref, "agent.grants"), ref, { cells: [allow("org", "read")] })).toEqual({ kind: "refused", reason: "blocked_new" });
    expect(await grants(c)).toEqual([]);
    expect((await records(c)).filter((r) => r.action === "agent.grant")).toEqual([]);
    expect(await unblockAgent(d, a, await form(ref, "agent.unblock"), ref)).toEqual({ kind: "done", line: "agent_unblocked" });
    expect(await statusOf(c)).toBe("new");
    expect(await approve({ ref })).toEqual({ kind: "done", line: "agent_approved" });
    expect(await grants(c)).toEqual(["private:delete:allow", "private:read:allow", "private:write_private:allow"]);
  });

  it("TC-AUTH-054 (i7): a stored deny survives the defaults; a form choice of allow replaces it with one removal and one addition", async () => {
    const kept = await seen();
    await store(kept.c, "private", "delete", "deny");
    await store(kept.c, "private", "read", "allow");
    expect(await approve(kept)).toEqual({ kind: "done", line: "agent_approved" });
    expect(await grants(kept.c)).toEqual(["private:delete:deny", "private:read:allow", "private:write_private:allow"]);
    // Only the cell of the defaults that held no grant is recorded.
    expect(await netRecords(kept.c)).toEqual(["private:write_private:allow"]);

    const replaced = await seen();
    await store(replaced.c, "private", "delete", "deny");
    expect(await approve(replaced, { cells: [allow("private", "delete")] })).toEqual({ kind: "done", line: "agent_approved" });
    expect(await grants(replaced.c)).toEqual(["private:delete:allow", "private:read:allow", "private:write_private:allow"]);
    const rows = (await records(replaced.c)).filter((r) => r.action === "agent.grant");
    expect(new Set(rows.map((r) => r.action_id)).size).toBe(1);
    expect(rows.map((r) => `${r.attrs["change"]}:${r.attrs["actions"]}:${r.attrs["effect"]}`).sort()).toEqual([
      "added:delete:allow",
      "added:read:allow",
      "added:write_private:allow",
      "removed:delete:deny",
    ]);
  });

  it("TC-AUTH-054 (i8a), (i8b): the preset never replaces a stored deny, and an earlier allow given again over a stored deny is refused (decision #317)", async () => {
    const preset = await seen();
    await store(preset.c, "org", "read", "deny");
    expect(await approve(preset, { access: "preset" })).toEqual({ kind: "done", line: "agent_approved" });
    expect(await grants(preset.c)).toEqual([
      "groups:propose:allow",
      "groups:read:allow",
      "groups:supersede:allow",
      "org:propose:allow",
      "org:read:deny",
      "org:supersede:allow",
      "private:delete:allow",
      "private:read:allow",
      "private:write_private:allow",
    ]);
    // No record for the cell that kept its stored deny, and no removal at all.
    expect((await netRecords(preset.c)).filter((r) => r.startsWith("org:read"))).toEqual([]);

    const { c, ref } = await approved();
    await saveAgentGrants(d, a, await form(ref, "agent.grants"), ref, { cells: [allow("org", "read")] });
    await redeem({ ...c, redirectUris: [`https://${hostOf(c)}:8082/cb`] });
    await store(c, "org", "read", "deny");
    const before = (await records(c)).length;
    expect(await approve({ ref }, { giveAgain: [allow("org", "read")] })).toEqual({ kind: "refused", reason: "conflicting_choices" });
    expect(await statusOf(c)).toBe("new");
    expect(await grants(c)).toEqual(["org:read:deny"]);
    expect((await records(c)).length).toBe(before);
  });

  const prefilled = [allow("private", "read"), allow("private", "write_private"), allow("private", "delete")];
  const privateGrants = async (c: Client) => (await grants(c)).filter((g) => g.startsWith("private:"));

  it("TC-AUTH-054 (i9a), (i9b), (i9d), (i9g): the prefilled private cells are the starting values; the one-by-one option stores what is submitted and adds no default, the others take a cell only where it differs (REQ-AUTHZ-044 item 6)", async () => {
    // Defaults-only and preset: the untouched form submits the starting values, which are no input; the defaults fill the cells.
    for (const access of ["personal", "preset"] as const) {
      const s = await seen();
      expect(await approve(s, { access, cells: [...prefilled, unset("groups", "read")] })).toEqual({ kind: "done", line: "agent_approved" });
      expect(await privateGrants(s.c)).toEqual(["private:delete:allow", "private:read:allow", "private:write_private:allow"]);
      expect(await netRecords(s.c)).toEqual(await grants(s.c));
    }
    // A changed cell is an input under the defaults-only option: read set to not set stores no read, write set to deny stores the deny.
    const changed = await seen();
    expect(await approve(changed, { access: "personal", cells: [unset("private", "read"), deny("private", "write_private"), allow("private", "delete")] })).toEqual({ kind: "done", line: "agent_approved" });
    expect(await privateGrants(changed.c)).toEqual(["private:delete:allow", "private:write_private:deny"]);
    expect(await netRecords(changed.c)).toEqual(await grants(changed.c));
    // One by one: every cell holds exactly what was submitted, and a default is added to none.
    const chosen = await seen();
    expect(await approve(chosen, { access: "choose", cells: [...prefilled, allow("org", "read")] })).toEqual({ kind: "done", line: "agent_approved" });
    expect(await grants(chosen.c)).toEqual(["org:read:allow", "private:delete:allow", "private:read:allow", "private:write_private:allow"]);
    expect(await netRecords(chosen.c)).toEqual(await grants(chosen.c));
    const off = await seen();
    expect(await approve(off, { access: "choose", cells: [unset("private", "read"), deny("private", "write_private"), allow("private", "delete")] })).toEqual({ kind: "done", line: "agent_approved" });
    expect(await privateGrants(off.c)).toEqual(["private:delete:allow", "private:write_private:deny"]);
    // A cell the submission leaves out keeps what is stored, which for a new entry is no grant: no default.
    const left = await seen();
    expect(await approve(left, { access: "choose", cells: [allow("private", "read"), allow("private", "delete")] })).toEqual({ kind: "done", line: "agent_approved" });
    expect(await privateGrants(left.c)).toEqual(["private:delete:allow", "private:read:allow"]);
    expect(await netRecords(left.c)).toEqual(await grants(left.c));
  });

  it("TC-AUTH-054 (i9c): a stored deny on a prefilled cell is its starting value under every option and is never replaced by the prefill", async () => {
    for (const access of ["personal", "preset", "choose"] as const) {
      const s = await seen();
      await store(s.c, "private", "read", "deny");
      // The form shows deny on read and the prefill on the other two, and submits them as shown.
      expect(await approve(s, { access, cells: [deny("private", "read"), allow("private", "write_private"), allow("private", "delete")] })).toEqual({ kind: "done", line: "agent_approved" });
      expect(await privateGrants(s.c)).toEqual(["private:delete:allow", "private:read:deny", "private:write_private:allow"]);
      expect((await netRecords(s.c)).filter((r) => r.startsWith("private:"))).toEqual(["private:delete:allow", "private:write_private:allow"]);
    }
  });

  it.each(["approved", "blocked"] as const)("TC-AUTH-032: a deny on `private` survives the reset of an entry that was %s, in force while the entry is new and after its approval, with no record of it (REQ-PRIN-022, #109)", async (was) => {
    const { c, ref } = await approved();
    const alice = await w.mkUser(uniq("alice"));
    const orgId = w.k.keys.currentOrgId;
    const scope = await ensurePrivateScope(pool(), orgId, alice);
    const pdp = createPdp({ db: pool(), directory: new BuiltinDirectory(pool()), orgId });
    const context = { org: orgId, session: "sess-1", freshness: new Date().toISOString(), private_scope: scope };
    /** What the agent may do in alice's private scope. */
    const access = async () => {
      const may = async (action: string): Promise<boolean> =>
        ((await pdp.evaluations(pairRequest(alice, c.clientId, action, { scope, status: "private", writer: alice }, context))) as { evaluations: { decision: boolean }[] }).evaluations.every((e) => e.decision);
      return { read: await may("read"), write: await may("write_private") };
    };
    expect(await access()).toEqual({ read: true, write: true });
    await saveAgentGrants(d, a, await form(ref, "agent.grants"), ref, { cells: [deny("private", "read"), deny("org", "read"), allow("groups", "read")] });
    expect(await access()).toEqual({ read: false, write: true });
    if (was === "blocked") await blockAgent(d, a, await form(ref, "agent.block"), ref);
    await redeem({ ...c, redirectUris: [`https://${hostOf(c)}:8091/cb`] });
    // Removed: the two allows left on `private`, the deny on `org` and the allow on `groups`; the kept deny is not counted and not offered again.
    expect((await records(c)).at(-1)).toMatchObject({ attrs: { change: "reset", status: was === "blocked" ? "blocked" : "new" }, counts: { grants_removed: 4 } });
    if (was === "blocked") await unblockAgent(d, a, await form(ref, "agent.unblock"), ref);
    expect(await statusOf(c)).toBe("new");
    expect(await grants(c)).toEqual(["private:read:deny"]);
    expect(await access()).toEqual({ read: false, write: true });
    const detail = (await agentDetail(d, a, ref)) as AgentDetail;
    expect(detail.grants).toEqual([deny("private", "read")]);
    expect(detail.earlierGrants).toEqual([allow("groups", "read"), deny("org", "read")]);
    // Posted as shown: the form starts the cell at Deny, whatever the option.
    const before = (await records(c)).length;
    expect(await approve({ ref }, { access: "personal", cells: [deny("private", "read"), allow("private", "write_private"), allow("private", "delete")] })).toEqual({ kind: "done", line: "agent_approved" });
    expect(await grants(c)).toEqual(["private:delete:allow", "private:read:deny", "private:write_private:allow"]);
    expect((await records(c)).slice(before).filter((r) => r.action === "agent.grant").map((r) => `${r.attrs["change"]}:${r.attrs["actions"]}`).sort()).toEqual(["added:delete", "added:write_private"]);
    expect(await access()).toEqual({ read: false, write: true });
  });

  it("TC-AUTH-054 (i9i): no prefill over an earlier deny: not set is no input, so giving the deny again stores it with no conflict, and not giving it stores no grant under one by one", async () => {
    const { c, ref } = await approved();
    await redeem({ ...c, redirectUris: [`https://${hostOf(c)}:8083/cb`] });
    await storeEarlier(c, deny("private", "read"));
    expect((await agentDetail(d, a, ref))?.earlierGrants).toEqual([deny("private", "read")]);
    const view = [unset("private", "read"), allow("private", "write_private"), allow("private", "delete")];
    // Not giving it again: no read grant and no record of one.
    expect(await approve({ ref }, { access: "choose", cells: view })).toEqual({ kind: "done", line: "agent_approved" });
    expect(await privateGrants(c)).toEqual(["private:delete:allow", "private:write_private:allow"]);
    // After a second reset, giving the deny again: stored, no conflict.
    await redeem({ ...c, redirectUris: [`https://${hostOf(c)}:8084/cb`] });
    await storeEarlier(c, deny("private", "read"));
    expect(await approve({ ref }, { access: "choose", cells: view, giveAgain: [deny("private", "read")] })).toEqual({ kind: "done", line: "agent_approved" });
    expect(await privateGrants(c)).toEqual(["private:delete:allow", "private:read:deny", "private:write_private:allow"]);
  });

  it("under a defaults-only option an earlier deny starts the cell at not set and the default still fills it, the known limit of REQ-AUTHZ-044 item 6", async () => {
    const { c, ref } = await approved();
    await redeem({ ...c, redirectUris: [`https://${hostOf(c)}:8085/cb`] });
    await storeEarlier(c, deny("private", "read"));
    expect(await approve({ ref }, { access: "personal", cells: [unset("private", "read"), allow("private", "write_private"), allow("private", "delete")] })).toEqual({ kind: "done", line: "agent_approved" });
    expect(await privateGrants(c)).toEqual(["private:delete:allow", "private:read:allow", "private:write_private:allow"]);
  });

  it("the approval form is bound to the earlier grants it offered: one that expired or changed since ends the action as stale, with nothing written, and a form without the binding is stale", async () => {
    const { c, ref } = await approved();
    await saveAgentGrants(d, a, await form(ref, "agent.grants"), ref, { cells: [allow("groups", "read")] });
    await redeem({ ...c, redirectUris: [`https://${hostOf(c)}:8086/cb`] });
    await storeEarlier(c, deny("private", "read"));
    const token = await form(ref, "agent.approve");
    const before = (await records(c)).length;
    // The earlier deny leaves the list (as it does 90 days after the reset) while the form is open: the untouched cell would now start at Allow.
    await pool().query("delete from agent_grants_before_reset where client_id = $1 and effect = 'deny'", [c.clientId]);
    expect(await approveAgent(d, a, token, ref, { access: "personal", cells: [unset("private", "read")], giveAgain: [allow("groups", "read")] })).toMatchObject({ kind: "stale", why: "changed" });
    expect(await statusOf(c)).toBe("new");
    expect(await grants(c)).toEqual([]);
    expect((await records(c)).length).toBe(before);
    // A form that was issued without the binding (an older release) is stale, not read as unbound.
    expect(await approveAgent(d, a, await crafted(ref, "agent.approve"), ref, { access: "personal", cells: [], giveAgain: [] })).toMatchObject({ kind: "stale", why: "changed" });
    expect(await statusOf(c)).toBe("new");
  });

  it("the approval form is bound to the scopes it showed: a cell on a scope made since is stale, before the step-up and before a refusal of the option, an unknown option is refused before the step-up (#123), and a cell on a scope it showed is stored", async () => {
    const s = await seen();
    const token = await form(s.ref, "agent.approve");
    const made = await createScope(d, a, await issueForm(pool(), a.pageSessionId, "scope.create", NEW_SCOPE_REF, {}), { name: uniq("Scope"), group: { newName: uniq("Group") } });
    const scopeId = made.kind === "done" ? made.value?.id : undefined;
    expect(scopeId).toBeDefined();
    const cell = { selector: { kind: "scope" as const, scopeId: scopeId as NonNullable<typeof scopeId> }, action: "read" as const, effect: "allow" as const };
    expect(await approveAgent(d, a, token, s.ref, { access: "choose", cells: [cell], giveAgain: [] })).toMatchObject({ kind: "stale" });
    expect(await grants(s.c)).toEqual([]);
    // Rex round 5 issue 1: a session that is not fresh gets the same answer before any step-up, so no draft keeps the cell for the page after it to preselect.
    const drafts = new DraftStore(w.clock);
    const slow = await admin({ fresh: false });
    const late = await seen();
    const slowToken = await form(late.ref, "agent.approve", slow);
    const lateScope = await createScope(d, a, await issueForm(pool(), a.pageSessionId, "scope.create", NEW_SCOPE_REF, {}), { name: uniq("Scope"), group: { newName: uniq("Group") } });
    const lateCell = { ...cell, selector: { kind: "scope" as const, scopeId: (lateScope.kind === "done" ? lateScope.value?.id : undefined) as NonNullable<typeof scopeId> } };
    const view = [allow("private", "read"), allow("private", "write_private"), allow("private", "delete")];
    expect(await approveAgent({ ...d, drafts }, slow, slowToken, late.ref, { access: "choose", cells: [...view, lateCell], giveAgain: [] })).toMatchObject({ kind: "stale", why: "changed" });
    expect(await statusOf(late.c)).toBe("new");
    expect(await grants(late.c)).toEqual([]);
    // The token was not used: without the cell it goes on to the step-up, as before.
    expect(await approveAgent({ ...d, drafts }, slow, slowToken, late.ref, { access: "choose", cells: view, giveAgain: [] })).toMatchObject({ kind: "stepup" });
    // Rex round 5 issue 2: every stale check comes before a refusal of the option. An A3 entry with the preset it is not offered and a cell on a scope made
    // since is stale, as is an option the page does not offer; without the cell each is refused.
    const loop = await seen({ redirects: ["http://127.0.0.1:7778/cb"] });
    const loopForms = [await form(loop.ref, "agent.approve"), await form(loop.ref, "agent.approve")];
    const later = await createScope(d, a, await issueForm(pool(), a.pageSessionId, "scope.create", NEW_SCOPE_REF, {}), { name: uniq("Scope"), group: { newName: uniq("Group") } });
    const laterCell = { ...cell, selector: { kind: "scope" as const, scopeId: (later.kind === "done" ? later.value?.id : undefined) as NonNullable<typeof scopeId> } };
    for (const [i, access] of (["preset", null] as const).entries()) {
      expect(await approveAgent(d, a, loopForms[i] as FormToken, loop.ref, { access, cells: [laterCell], giveAgain: [] }), String(access)).toMatchObject({ kind: "stale", why: "changed" });
    }
    expect(await approveAgent(d, a, loopForms[0] as FormToken, loop.ref, { access: "preset", cells: [], giveAgain: [] })).toEqual({ kind: "refused", reason: "preset_not_allowed" });
    expect(await approveAgent(d, a, loopForms[1] as FormToken, loop.ref, { access: null, cells: [], giveAgain: [] })).toEqual({ kind: "refused", reason: "unknown_option" });
    expect(await statusOf(loop.c)).toBe("new");
    expect(await grants(loop.c)).toEqual([]);
    // #123: a session that is not fresh gets the refusal of an unknown option too, never a step-up that keeps the cells without the option; stale still comes first.
    const keep = vi.spyOn(drafts, "keep");
    const odd = await seen();
    const oddToken = await form(odd.ref, "agent.approve", slow);
    const posted = { access: null, cells: [...view, allow("org", "read")], giveAgain: [] };
    expect(await approveAgent({ ...d, drafts }, slow, oddToken, odd.ref, { ...posted, cells: [...view, { ...cell, action: "approve" as never }] })).toMatchObject({ kind: "stale", why: "changed" });
    expect(await approveAgent({ ...d, drafts }, slow, oddToken, odd.ref, { ...posted, giveAgain: [allow("org", "read")] })).toMatchObject({ kind: "stale", why: "changed" });
    expect(await approveAgent({ ...d, drafts }, slow, oddToken, odd.ref, posted)).toEqual({ kind: "refused", reason: "unknown_option" });
    await redeem({ ...odd.c, redirectUris: [`https://${hostOf(odd.c)}:8090/cb`] });
    expect(await approveAgent({ ...d, drafts }, slow, oddToken, odd.ref, posted)).toMatchObject({ kind: "stale", why: "changed" });
    expect(keep).not.toHaveBeenCalled();
    expect(await statusOf(odd.c)).toBe("new");
    expect(await grants(odd.c)).toEqual([]);
    // The form served after the scope exists shows it, and takes a cell on it.
    expect(await approveAgent(d, a, await form(s.ref, "agent.approve"), s.ref, { access: "choose", cells: [cell], giveAgain: [] })).toEqual({ kind: "done", line: "agent_approved" });
    expect(await grants(s.c)).toEqual([`scope:read:allow`]);
  });

  it("rows of both effects on one cell resolve deny first: an untouched submission under every option leaves the deny in force and records nothing for the cell", async () => {
    for (const access of ["personal", "preset", "choose"] as const) {
      const s = await seen();
      await store(s.c, "private", "read", "allow");
      await store(s.c, "private", "read", "deny");
      const shown = (await agentDetail(d, a, s.ref))?.grants ?? [];
      expect(shown.filter((g) => g.action === "read" && g.effect === "deny")).toHaveLength(1);
      expect(await approve(s, { access, cells: [deny("private", "read"), allow("private", "write_private"), allow("private", "delete")] })).toEqual({ kind: "done", line: "agent_approved" });
      expect(await privateGrants(s.c)).toEqual(["private:delete:allow", "private:read:allow", "private:read:deny", "private:write_private:allow"]);
      expect((await netRecords(s.c)).filter((r) => r.startsWith("private:read"))).toEqual([]);
      expect((await records(s.c)).filter((r) => r.attrs["change"] === "removed")).toEqual([]);
    }
  });

  it("a step-up keeps only the cells that differ from their starting value, and a draft that cannot be kept comes back as a key that names none", async () => {
    const drafts = new DraftStore(w.clock);
    const slow = await admin({ fresh: false });
    const s = await seen();
    const view = [allow("private", "read"), deny("private", "write_private"), allow("private", "delete"), unset("groups", "read")];
    const held = await approveAgent({ ...d, drafts }, slow, await form(s.ref, "agent.approve", slow), s.ref, { access: "choose", cells: view, giveAgain: [] });
    expect(held).toMatchObject({ kind: "stepup" });
    expect(await refill(drafts, held, s.ref, slow)).toEqual({ access: "choose", cells: [deny("private", "write_private")], giveAgain: [] });
    // More changed cells than 16 KiB holds: nothing is kept, and the key is the one that names no draft. The access form of an approved entry, since an approval
    // form shows no row for scopes that do not exist and ends a cell on one as stale before any step-up.
    const many = Array.from({ length: 400 }, (_, i) => ({ selector: { kind: "scope" as const, scopeId: `sc_${String(i).padStart(26, "0")}` as never }, action: "read" as const, effect: "allow" as const }));
    const ok = await approved();
    const lost = await saveAgentGrants({ ...d, drafts }, slow, await form(ok.ref, "agent.grants", slow), ok.ref, { cells: many });
    expect(lost).toEqual({ kind: "stepup", draftKey: LOST_DRAFT_KEY });
    expect(drafts.get(slow.pageSessionId, LOST_DRAFT_KEY)).toBeNull();
  });

  it("a step-up draft of the approval is bound to the state its form token is bound to: after a change before or during the step-up the page gets none of it (REQ-ADM-005 item 6)", async () => {
    const { c, ref } = await approved();
    await redeem({ ...c, redirectUris: [`https://${hostOf(c)}:8087/cb`] });
    await storeEarlier(c, deny("private", "read"));
    const drafts = new DraftStore(w.clock);
    const slow = await admin({ fresh: false });
    const submit = async (r: AgentRef, token: FormToken, cells: Parameters<typeof approveAgent>[4]["cells"]) => {
      const held = await approveAgent({ ...d, drafts }, slow, token, r, { access: "personal", cells, giveAgain: [] });
      expect(held).toMatchObject({ kind: "stepup" });
      return held;
    };
    // Personal notes read left at Not set, its starting value under the earlier deny: the draft holds no cell for it, only the state it was compared with.
    const kept = await submit(ref, await form(ref, "agent.approve", slow), [unset("private", "read"), allow("private", "write_private"), allow("private", "delete")]);
    expect(await refill(drafts, kept, ref, slow)).toEqual({ access: "personal", cells: [], giveAgain: [] });
    // The earlier deny expires during the step-up.
    await pool().query("delete from agent_grants_before_reset where client_id = $1 and effect = 'deny'", [c.clientId]);
    expect(await refill(drafts, kept, ref, slow)).toBe("changed");
    expect(await statusOf(c)).toBe("new");

    // Rex: the deny expired between the page load and the submit. The draft is bound to what the token was bound to (with the deny), not to the state at submit, so the
    // page after the step-up says the agent changed instead of showing Not set as the admin's choice over a cell that now starts at Allow.
    const { c: c2, ref: ref2 } = await approved();
    await redeem({ ...c2, redirectUris: [`https://${hostOf(c2)}:8089/cb`] });
    await storeEarlier(c2, deny("private", "read"));
    const loaded = await form(ref2, "agent.approve", slow);
    await pool().query("delete from agent_grants_before_reset where client_id = $1 and effect = 'deny'", [c2.clientId]);
    const late = await submit(ref2, loaded, [unset("private", "read"), allow("private", "write_private"), allow("private", "delete")]);
    expect(await refill(drafts, late, ref2, slow)).toBe("changed");

    // R2-A: an entry with no grants and no earlier grants is reset by the agent itself during the step-up (new redirect hosts). The grants and the earlier
    // grants stay empty, but the generation moves, so the draft is not shown again as the admin's entries for an identity they never reviewed.
    const s = await seen();
    const plain = await submit(s.ref, await form(s.ref, "agent.approve", slow), [allow("private", "read"), allow("private", "write_private"), allow("private", "delete")]);
    expect(await refill(drafts, plain, s.ref, slow)).toEqual({ access: "personal", cells: [], giveAgain: [] });
    await redeem({ ...s.c, redirectUris: [`https://${uniq("moved")}.example/cb`] });
    expect(await statusOf(s.c)).toBe("new");
    expect((await agentDetail(d, a, s.ref))?.earlierGrants).toEqual([]);
    expect(await refill(drafts, plain, s.ref, slow)).toBe("changed");

    // R4-1 (Rex, round 3): another admin approves the entry with personal notes read at Deny between the page's read of the entry and its read of the
    // grants. The page reads one snapshot, so it shows the entry as its new form is bound to it, with none of the other admin's cells: the kept draft
    // (no cell, every one left at its starting value) is never shown over a Deny the admin did not enter, and the next submission is stale.
    const t = await seen();
    const left = await submit(t.ref, await form(t.ref, "agent.approve", slow), [allow("private", "read"), allow("private", "write_private"), allow("private", "delete")]);
    const other = await admin();
    const otherForm = await form(t.ref, "agent.approve", other);
    const between = () => approveAgent(d, other, otherForm, t.ref, { access: "choose", cells: [deny("private", "read"), allow("private", "write_private"), allow("private", "delete")], giveAgain: [] });
    const det = (await agentDetail(torn(t.c.clientId, between), slow, t.ref)) as AgentDetail;
    expect(await statusOf(t.c)).toBe("approved");
    expect(await grants(t.c)).toContain("private:read:deny");
    expect(det.agent.status).toBe("new");
    expect(det.grants).toEqual([]);
    expect(await refill(drafts, left, t.ref, slow, "agent.approve", det.forms["agent.approve"])).toEqual({ access: "personal", cells: [], giveAgain: [] });
    // The admin steps up, as the page sent them to, and submits the refilled form: it is bound to the snapshot's generation, so it is stale.
    await pool().query("update page_sessions set second_factor_at = $2 where id = $1", [slow.pageSessionId, w.clock.now()]);
    const again = await approveAgent({ ...d, drafts }, slow, det.forms["agent.approve"] as FormToken, t.ref, { access: "personal", cells: [], giveAgain: [] });
    expect(again).toMatchObject({ kind: "stale" });
    expect(await grants(t.c)).toContain("private:read:deny");
  });

  it("an earlier grant held by more than one row is offered once and given again once, not stale on every save (R2-3)", async () => {
    const { c, ref } = await approved();
    await redeem({ ...c, redirectUris: [`https://${hostOf(c)}:8088/cb`] });
    await storeEarlier(c, deny("private", "read"));
    await pool().query(
      `insert into agent_grants_before_reset (client_id, selector, scope_id, actions, effect, removed_at)
         select client_id, selector, scope_id, actions, effect, removed_at from agent_grants_before_reset where client_id = $1`,
      [c.clientId],
    );
    expect((await agentDetail(d, a, ref))?.earlierGrants).toEqual([deny("private", "read")]);
    expect(await approve({ ref }, { access: "choose", cells: [unset("private", "read")], giveAgain: [deny("private", "read")] })).toEqual({ kind: "done", line: "agent_approved" });
    expect(await privateGrants(c)).toEqual(["private:read:deny"]);
  });

  it("saving the access as it is answers that nothing changed, with no record (Uma S1, Remy N1)", async () => {
    const { c, ref } = await approved();
    const before = (await records(c)).length;
    const same = await grants(c);
    expect(await saveAgentGrants(d, a, await form(ref, "agent.grants"), ref, { cells: [allow("private", "read")] })).toEqual({ kind: "done", line: "access_unchanged" });
    expect(await grants(c)).toEqual(same);
    expect(await records(c)).toHaveLength(before);
  });

  it("a grant form is stale after another admin changed a grant; a save that adds an allow needs a fresh session, one that only removes does not", async () => {
    const { c, ref } = await approved();
    const erin = await admin();
    const daves = await form(ref, "agent.grants");
    expect(await saveAgentGrants(d, erin, await form(ref, "agent.grants", erin), ref, { cells: [{ selector: { kind: "org" }, action: "read", effect: "deny" }] })).toEqual({ kind: "done", line: "access_saved" });
    expect(await saveAgentGrants(d, erin, await form(ref, "agent.grants", erin), ref, { cells: [unset("org", "read")] })).toEqual({ kind: "done", line: "access_saved" });
    expect(await saveAgentGrants(d, a, daves, ref, { cells: [unset("private", "delete")] })).toMatchObject({ kind: "stale", why: "changed" });

    const slow = await admin({ fresh: false });
    // The step-up keeps every cell of the save, the deny and the unset too, for the form to show again (Quinn Q1).
    const drafts = new DraftStore(w.clock);
    const cells = [unset("private", "delete"), allow("groups", "read"), { selector: { kind: "org" as const }, action: "read" as const, effect: "deny" as const }];
    const up = await saveAgentGrants({ ...d, drafts }, slow, await form(ref, "agent.grants", slow), ref, { cells });
    expect(up).toMatchObject({ kind: "stepup" });
    expect(await refill(drafts, up, ref, slow, "agent.grants")).toEqual({ cells });
    // #110: another admin denies groups read during the step-up. The page gets none of the kept cells, so the old allow is never shown over that deny.
    expect(await saveAgentGrants(d, a, await form(ref, "agent.grants"), ref, { cells: [deny("groups", "read")] })).toEqual({ kind: "done", line: "access_saved" });
    expect(await refill(drafts, up, ref, slow, "agent.grants")).toBe("changed");
    expect(await saveAgentGrants(d, a, await form(ref, "agent.grants"), ref, { cells: [unset("groups", "read")] })).toEqual({ kind: "done", line: "access_saved" });
    // So does an approval: the mode, the cells and the grants to give again.
    const fresh = await seen();
    const chosen = { cells: [allow("groups", "read")], access: "choose" as const, giveAgain: [{ selector: { kind: "private" as const }, action: "read" as const, effect: "allow" as const }] };
    const held = await approveAgent({ ...d, drafts }, slow, await form(fresh.ref, "agent.approve", slow), fresh.ref, chosen);
    expect(held).toMatchObject({ kind: "stepup" });
    expect(await refill(drafts, held, fresh.ref, slow)).toEqual({ access: "choose", cells: chosen.cells, giveAgain: chosen.giveAgain });
    expect(await saveAgentGrants(d, slow, await form(ref, "agent.grants", slow), ref, { cells: [unset("private", "delete")] })).toEqual({ kind: "done", line: "access_saved" });
    expect(await grants(c)).toEqual(["private:read:allow", "private:write_private:allow"]);
  });

  it("an A3 widening to org asks to confirm first; the confirmed POST saves, and one after a change in between is stale", async () => {
    const { c, ref } = await approved({ redirects: ["http://localhost:9000/cb"] });
    const first = await saveAgentGrants(d, a, await form(ref, "agent.grants"), ref, { cells: [allow("org", "read")] });
    expect(first).toMatchObject({ kind: "confirm", warning: "a3_a4_widening", shared: { allowed: [allow("org", "read")], noLongerDenied: [] } });
    expect(await grants(c)).not.toContain("org:read:allow");
    expect(await saveAgentGrants(d, a, first.kind === "confirm" ? first.token : ("" as FormToken), ref, { cells: [allow("org", "read")] })).toEqual({ kind: "done", line: "access_saved" });
    expect(await grants(c)).toContain("org:read:allow");

    const again = await saveAgentGrants(d, a, await form(ref, "agent.grants"), ref, { cells: [allow("groups", "read")] });
    // Only what is new: read on org is allowed already.
    expect(again).toMatchObject({ kind: "confirm", shared: { allowed: [allow("groups", "read")], noLongerDenied: [] } });
    await saveAgentGrants(d, a, await form(ref, "agent.grants"), ref, { cells: [unset("org", "read")] });
    expect(await saveAgentGrants(d, a, again.kind === "confirm" ? again.token : ("" as FormToken), ref, { cells: [allow("groups", "read")] })).toMatchObject({ kind: "stale", why: "changed" });
  });

  it("the warning lists every allow the save adds and every deny it removes on shared scopes, single ones included, and nothing private or unchanged (REQ-ADM-042)", async () => {
    const { c, ref } = await approved({ redirects: ["http://localhost:9000/cb"] });
    await store(c, "org", "read", "deny");
    await store(c, "org", "propose", "deny");
    await store(c, "groups", "propose", "allow");
    const made = await createScope(d, a, await issueForm(pool(), a.pageSessionId, "scope.create", NEW_SCOPE_REF, {}), { name: uniq("Scope"), group: { newName: uniq("Group") } });
    const one = { kind: "scope" as const, scopeId: (made.kind === "done" ? made.value?.id : undefined) as ScopeId };
    const inOne = { selector: one, action: "read" as const, effect: "allow" as const };
    const cells = [allow("org", "read"), unset("org", "propose"), allow("groups", "propose"), deny("groups", "delete"), inOne, unset("private", "delete")];
    const r = await saveAgentGrants(d, a, await form(ref, "agent.grants"), ref, { cells });
    expect(r).toMatchObject({ kind: "confirm", shared: { allowed: expect.arrayContaining([allow("org", "read"), inOne]), noLongerDenied: expect.arrayContaining([deny("org", "read"), deny("org", "propose")]) } });
    expect(r.kind === "confirm" && r.warning === "a3_a4_widening" ? [r.shared.allowed.length, r.shared.noLongerDenied.length] : r).toEqual([2, 2]);
    // A save that only removes a deny opens access too, so it gets the same page.
    const removal = { cells: [unset("org", "read")] };
    const only = await saveAgentGrants(d, a, await form(ref, "agent.grants"), ref, removal);
    expect(only).toMatchObject({ kind: "confirm", warning: "a3_a4_widening", shared: { allowed: [], noLongerDenied: [deny("org", "read")] } });
    expect(await grants(c)).toContain("org:read:deny");
    expect(await saveAgentGrants(d, a, only.kind === "confirm" ? only.token : ("" as FormToken), ref, removal)).toEqual({ kind: "done", line: "access_saved" });
    expect(await grants(c)).not.toContain("org:read:deny");
  });

  it.each([
    ["one by one, read on org", { access: "choose", cells: [allow("private", "read"), allow("org", "read")] }, "org:read:allow"],
    ["the defaults only, with a changed cell on groups", { access: "personal", cells: [allow("groups", "read")] }, "groups:read:allow"],
    ["the defaults only, with an earlier allow given again", { access: "personal", giveAgain: [allow("org", "read")] }, "org:read:allow"],
  ] as [string, Partial<Parameters<typeof approveAgent>[4]>, string][])("approving an A3 entry with an allow on groups or org asks to confirm first, and nothing is written before that (REQ-ADM-042, #120): %s", async (_name, choice, stored) => {
    const redirects = ["http://localhost:9000/cb"];
    let s = await seen({ redirects });
    if ("giveAgain" in choice) {
      s = await approved({ redirects });
      await store(s.c, "org", "read", "allow");
      await redeem({ ...s.c, redirectUris: ["http://127.0.0.1:9000/cb"] });
    }
    const input = { cells: [], giveAgain: [], ...choice } as Parameters<typeof approveAgent>[4];
    const before = (await records(s.c)).length;
    const token = await form(s.ref, "agent.approve");
    const first = await approveAgent(d, a, token, s.ref, input);
    expect(first).toMatchObject({ kind: "confirm", warning: "a3_a4_widening", shared: { allowed: [allow(stored.startsWith("org") ? "org" : "groups", "read")], noLongerDenied: [] } });
    expect(await statusOf(s.c)).toBe("new");
    expect(await grants(s.c)).toEqual([]);
    expect(await records(s.c)).toHaveLength(before);
    // The first token is used: only the warning page's own token goes on, and it is still bound to the state shown.
    expect(await approveAgent(d, a, token, s.ref, input)).toEqual({ kind: "stale", why: "used" });
    const confirmed = first.kind === "confirm" ? first.token : ("" as FormToken);
    expect(await approveAgent(d, a, confirmed, s.ref, input)).toEqual({ kind: "done", line: "agent_approved" });
    expect(await statusOf(s.c)).toBe("approved");
    expect(await grants(s.c)).toContain(stored);
  });

  it("the approval warning is for A3 and A4 with a new allow on groups or org only; a change after it is stale (REQ-ADM-042, #120)", async () => {
    const redirects = ["http://localhost:9000/cb"];
    expect(await approve(await seen({ redirects }), { access: "choose", cells: [allow("private", "read"), deny("org", "read")] })).toEqual({ kind: "done", line: "agent_approved" });
    expect(await approve(await seen(), { access: "choose", cells: [allow("org", "read")] })).toEqual({ kind: "done", line: "agent_approved" });
    const s = await seen({ redirects });
    const input = { access: "choose" as const, cells: [allow("org", "read")], giveAgain: [] };
    const first = await approveAgent(d, a, await form(s.ref, "agent.approve"), s.ref, input);
    await redeem({ ...s.c, redirectUris: ["http://127.0.0.1:9001/cb"] });
    expect(await approveAgent(d, a, first.kind === "confirm" ? first.token : ("" as FormToken), s.ref, input)).toMatchObject({ kind: "stale", why: "changed" });
    expect(await statusOf(s.c)).toBe("new");
    expect(await grants(s.c)).toEqual([]);
  });

  it("PI-4: a block ends the agent's sessions; an added allow is refused, a removal applies, and unblock returns approved with only the remaining grants", async () => {
    const { c, ref } = await approved();
    const person = (await pool().query<{ id: string }>("select id from persons where person_handle = $1", [a.handle])).rows[0]?.id;
    await pool().query("insert into oauth_sessions (person_id, client_id, created_at, sid_hash, expires_at) values ($1, $2, now(), $3, now() + interval '1 day')", [person, c.clientId, randomUUID()]);
    expect(await blockAgent(d, a, await form(ref, "agent.block"), ref)).toEqual({ kind: "done", line: "agent_blocked" });
    expect((await pool().query("select count(*)::int as n from oauth_sessions where client_id = $1 and revoked_at is null", [c.clientId])).rows[0]).toEqual({ n: 0 });
    expect(await saveAgentGrants(d, a, await form(ref, "agent.grants"), ref, { cells: [allow("groups", "read")] })).toEqual({ kind: "refused", reason: "blocked_widening" });
    expect(await saveAgentGrants(d, a, await form(ref, "agent.grants"), ref, { cells: [unset("private", "delete")] })).toEqual({ kind: "done", line: "access_saved" });
    const detail = await agentDetail(d, a, ref);
    expect(detail).toMatchObject({ returnsTo: "approved" });
    expect(detail?.forms["agent.block"]).toBeUndefined();
    expect(await unblockAgent(d, a, await form(ref, "agent.unblock"), ref)).toEqual({ kind: "done", line: "agent_unblocked" });
    expect(await statusOf(c)).toBe("approved");
    expect(await grants(c)).toEqual(["private:read:allow", "private:write_private:allow"]);
    expect((await records(c)).at(-1)).toMatchObject({ action: "agent.status", attrs: { change: "unblock", status: "approved" } });

    const fresh = await seen();
    expect(await blockAgent(d, a, await form(fresh.ref, "agent.block"), fresh.ref)).toEqual({ kind: "done", line: "agent_blocked" });
    expect(await unblockAgent(d, a, await form(fresh.ref, "agent.unblock"), fresh.ref)).toEqual({ kind: "done", line: "agent_unblocked" });
    expect(await statusOf(fresh.c)).toBe("new");
  });

  it("a reset of a blocked entry keeps it blocked, snapshots and removes its grants, and unblock gives new; an earlier grant is given again as a fresh grant", async () => {
    const { c, ref } = await approved();
    await saveAgentGrants(d, a, await form(ref, "agent.grants"), ref, { cells: [allow("groups", "read"), { selector: { kind: "org" }, action: "propose", effect: "deny" }] });
    expect(await blockAgent(d, a, await form(ref, "agent.block"), ref)).toEqual({ kind: "done", line: "agent_blocked" });
    await redeem({ ...c, redirectUris: [`https://${hostOf(c)}:8080/cb`] });
    expect(await statusOf(c)).toBe("blocked");
    expect(await grants(c)).toEqual([]);
    expect((await records(c)).at(-1)).toMatchObject({ action: "agent.status", attrs: { change: "reset", status: "blocked" }, counts: { grants_removed: 5 } });
    const detail = await agentDetail(d, a, ref);
    // The defaults are left out of the earlier grants (REQ-AUTHZ-044 item 4).
    expect(detail?.earlierGrants).toEqual([allow("groups", "read"), { selector: { kind: "org" }, action: "propose", effect: "deny" }]);
    expect(detail).toMatchObject({ returnsTo: "new", before: { redirectHosts: [hostOf(c)] } });
    expect(await giveAgentGrantAgain(d, a, await crafted(ref, "agent.give_again"), ref, allow("groups", "read"))).toEqual({ kind: "refused", reason: "blocked_new" });
    // The entry returns to `new`, so no grant change is made while it is blocked, not even a narrowing (REQ-AUTHZ-044 item 1).
    expect(await giveAgentGrantAgain(d, a, await crafted(ref, "agent.give_again"), ref, { selector: { kind: "org" }, action: "propose", effect: "deny" })).toEqual({ kind: "refused", reason: "blocked_new" });
    expect(await grants(c)).toEqual([]);
    expect(await unblockAgent(d, a, await form(ref, "agent.unblock"), ref)).toEqual({ kind: "done", line: "agent_unblocked" });
    expect(await statusOf(c)).toBe("new");
    expect(await approveWarned(ref, { giveAgain: [allow("groups", "read")] })).toEqual({ kind: "done", line: "agent_approved" });
    expect(await grants(c)).toContain("groups:read:allow");
    expect((await pool().query("select count(*)::int as n from agent_grants_before_reset where client_id = $1", [c.clientId])).rows[0]).toEqual({ n: 0 });
  });

  it("the app role inserts a grant only inside an admin action and never updates one; refs are random with no time prefix", async () => {
    const { c } = await approved();
    await expect(w.k.db.app.query("insert into agent_grants (client_id, selector, actions, effect) values ($1, 'org', '{read}', 'allow')", [c.clientId])).rejects.toThrow();
    expect((await pool().query("select has_table_privilege('witan_app', 'agent_grants', 'update') as u")).rows[0]).toEqual({ u: false });
    for (const r of (await pool().query<{ ref: string }>("select ref from agents")).rows) expect(r.ref).toMatch(/^ag_[0-9a-hjkmnp-tv-z]{26}$/);
    const two = await Promise.all([seen(), seen()]);
    expect(two[0].ref.slice(0, 9)).not.toBe(two[1].ref.slice(0, 9));
  });
});
