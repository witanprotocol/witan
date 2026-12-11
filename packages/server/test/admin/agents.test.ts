// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The agents section (plan Task 11; REQ-PRIN-011 to 013, 022, REQ-AUTHZ-044, REQ-ADM-040 to 043; TC-AUTH-054 (a) to (h), TC-AUTH-013, 015, 016, 032, PI-4).
import { randomUUID } from "node:crypto";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { AccountServiceDeps } from "../../src/admin/accounts.js";
import { agentDetail, approveAgent, blockAgent, giveAgentGrantAgain, listAgents, saveAgentGrants, unblockAgent } from "../../src/admin/agents.js";
import type { AdminActor, AgentRef, FormToken, GrantCell } from "../../src/admin/api.js";
import { DraftStore } from "../../src/admin/drafts.js";
import { recordRedemption } from "../../src/agents/registry.js";
import { resolveClient, type Client } from "../../src/oauth/clients.js";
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
  const approved = async (o: { redirects?: string[] } = {}) => {
    const s = await seen(o);
    expect(await approveAgent(d, a, await form(s.ref, "agent.approve"), s.ref, { cells: [], preset: false, giveAgain: [] })).toEqual({ kind: "done", line: "agent_approved" });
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
  const allow = (kind: "private" | "groups" | "org", action: GrantCell["action"]): GrantCell => ({ selector: { kind }, action, effect: "allow" });
  const unset = (kind: "private" | "groups" | "org", action: GrantCell["action"]) => ({ selector: { kind }, action, effect: "unset" as const });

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
    expect(await approveAgent(d, a, token, ref, { cells: [], preset: false, giveAgain: [] })).toMatchObject({ kind: "stale" });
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
    expect(await approveAgent(d, a, token, ref, { cells: [], preset: false, giveAgain: [] })).toMatchObject({ kind: "stale", why: "changed" });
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
    const out = await approveAgent(d, a, await form(ref, "agent.approve"), ref, { cells: [{ selector: { kind: "private" }, action: "delete", effect: "deny" }], preset: true, giveAgain: [] });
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
    expect(approval.filter((r) => r.action === "agent.grant" && r.attrs["selector"] === "private" && r.attrs["change"] === "added" && r.attrs["effect"] === "allow")).toHaveLength(3);
    expect(approval.filter((r) => r.attrs["selector"] === "groups" || r.attrs["selector"] === "org")).toHaveLength(6);
    const row = (await pool().query("select reset_at, earlier_auth_method, earlier_redirect_hosts, return_status from agents where client_id = $1", [c.clientId])).rows[0];
    expect(row).toEqual({ reset_at: null, earlier_auth_method: null, earlier_redirect_hosts: null, return_status: null });

    const loop = await seen({ redirects: ["http://127.0.0.1:7777/cb"] });
    expect(await agentDetail(d, a, loop.ref)).toMatchObject({ agent: { level: "A3", levelReason: "loopback_only" }, presetAllowed: false });
    expect(await approveAgent(d, a, await form(loop.ref, "agent.approve"), loop.ref, { cells: [], preset: true, giveAgain: [] })).toEqual({ kind: "refused", reason: "preset_not_allowed" });
    expect(await grants(loop.c)).toEqual([]);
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
    expect(drafts.get(slow.pageSessionId, up.kind === "stepup" ? up.draftKey : "", { kind: "agent.grants", objectRef: ref })?.input).toEqual({ cells });
    // So does an approval: the mode, the cells and the grants to give again.
    const fresh = await seen();
    const chosen = { cells: [allow("groups", "read")], preset: false, giveAgain: [{ selector: { kind: "private" as const }, action: "read" as const, effect: "allow" as const }] };
    const held = await approveAgent({ ...d, drafts }, slow, await form(fresh.ref, "agent.approve", slow), fresh.ref, chosen);
    expect(held).toMatchObject({ kind: "stepup" });
    expect(drafts.get(slow.pageSessionId, held.kind === "stepup" ? held.draftKey : "")?.input).toEqual({ access: "choose", cells: chosen.cells, giveAgain: chosen.giveAgain });
    expect(await saveAgentGrants(d, slow, await form(ref, "agent.grants", slow), ref, { cells: [unset("private", "delete")] })).toEqual({ kind: "done", line: "access_saved" });
    expect(await grants(c)).toEqual(["private:read:allow", "private:write_private:allow"]);
  });

  it("an A3 widening to org asks to confirm first; the confirmed POST saves, and one after a change in between is stale", async () => {
    const { c, ref } = await approved({ redirects: ["http://localhost:9000/cb"] });
    const first = await saveAgentGrants(d, a, await form(ref, "agent.grants"), ref, { cells: [allow("org", "read")] });
    expect(first).toMatchObject({ kind: "confirm", warning: "a3_a4_widening" });
    expect(await grants(c)).not.toContain("org:read:allow");
    expect(await saveAgentGrants(d, a, first.kind === "confirm" ? first.token : ("" as FormToken), ref, { cells: [allow("org", "read")] })).toEqual({ kind: "done", line: "access_saved" });
    expect(await grants(c)).toContain("org:read:allow");

    const again = await saveAgentGrants(d, a, await form(ref, "agent.grants"), ref, { cells: [allow("groups", "read")] });
    expect(again).toMatchObject({ kind: "confirm" });
    await saveAgentGrants(d, a, await form(ref, "agent.grants"), ref, { cells: [unset("org", "read")] });
    expect(await saveAgentGrants(d, a, again.kind === "confirm" ? again.token : ("" as FormToken), ref, { cells: [allow("groups", "read")] })).toMatchObject({ kind: "stale", why: "changed" });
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
    expect(await giveAgentGrantAgain(d, a, await form(ref, "agent.give_again"), ref, allow("groups", "read"))).toEqual({ kind: "refused", reason: "blocked_widening" });
    expect(await giveAgentGrantAgain(d, a, await form(ref, "agent.give_again"), ref, { selector: { kind: "org" }, action: "propose", effect: "deny" })).toEqual({ kind: "done", line: "access_saved" });
    expect(await grants(c)).toEqual(["org:propose:deny"]);
    expect((await agentDetail(d, a, ref))?.earlierGrants).toEqual([allow("groups", "read")]);
    expect(await unblockAgent(d, a, await form(ref, "agent.unblock"), ref)).toEqual({ kind: "done", line: "agent_unblocked" });
    expect(await statusOf(c)).toBe("new");
    expect(await approveAgent(d, a, await form(ref, "agent.approve"), ref, { cells: [], preset: false, giveAgain: [allow("groups", "read")] })).toEqual({ kind: "done", line: "agent_approved" });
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
