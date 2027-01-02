// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Task 18: the agent pages and the access matrix (wireframes 12 to 15; REQ-ADM-040 to 043, REQ-AUTHZ-044; Uma 14.1, Kai I8). Against in-memory fakes of AdminServices.
import { readFileSync } from "node:fs";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { AdminResult, AgentDetail, AgentSummary, DraftKey, FormToken, GrantCell } from "../../../src/admin/api.js";
import { createPdp } from "../../../src/authz/pdp.js";
import { agentTexts } from "../../../src/test-seam/agent-texts.js";
import { registerAdmin } from "../../../src/web/admin/index.js";
import { H, agent, agentDetail, hiddenOf, ref, scope, tok } from "./fixtures.js";
import { ACTOR, makeApp, textOf, type Harness, type Over } from "./harness.js";

let h: Harness | undefined;
afterEach(async () => void (await h?.close()));
const app = async (over: Over): Promise<Harness> => (h = await makeApp(registerAdmin, over));
const done = (line: string): AdminResult<never> => ({ kind: "done", line }) as never;

const salesRow: AgentDetail["selectors"][number] = { selector: { kind: "scope", scopeId: "SCOPESALES" as never }, scope: scope("SCOPESALES", "Sales") };
const detail = (a: AgentSummary, over: Partial<AgentDetail> = {}): AgentDetail =>
  agentDetail(a, { selectors: [{ selector: { kind: "private" } }, { selector: { kind: "groups" } }, { selector: { kind: "org" }, scope: scope("org", "Example Ltd", "org") }, salesRow], ...over });
const one = (d: AgentDetail | null, svc: Record<string, unknown> = {}) => app({ agents: { detail: vi.fn(async () => d), ...svc } as never });
const notes = agent("NOTESREF", { displayName: "Notes Assistant" });

describe("agents list (wireframe 12)", () => {
  const list = (agents: AgentSummary[]) => app({ agents: { list: vi.fn(async () => agents) } as never });

  it("groups agents as New, Approved and Blocked with counts, and shows what each calls itself, its website, its return addresses and its identity check", async () => {
    const a = await list([notes, agent("MAILREF", { displayName: "Mail Sorter", status: "approved" }), agent("OLDREF", { displayName: "Old Sync", status: "blocked" })]);
    const r = await a.get("/admin/agents", "admin");
    const t = textOf(r.body);
    expect(t).toContain("New (1)");
    expect(t).toContain("Approved (1)");
    expect(t).toContain("Blocked (1)");
    // The host heads the entry (with its full client ID, so two agents of one host differ); the name it chose follows the facts in the labelled block, last (Kai #342, #348).
    expect(t).toContain("Agent at notes.example.com (https://notes.example.com/client.json) Website notes.example.com");
    expect(t).toMatch(/A2 ?: its identity is tied to its own website Name chosen by the agent Notes Assistant Approve and set access/);
    expect(r.body).toContain('<bdi class="chosen">Notes Assistant</bdi>');
    expect(t).toContain("Website notes.example.com");
    // The document address tells two agents of one host apart (Uma M1).
    expect(t).toContain("Its own description notes.example.com (https://notes.example.com/client.json)");
    expect(t).toContain("Returns to notes.example.com");
    // The level is a chip; the colon after it stays in the text for a listener (hidden visually).
    expect(t).toMatch(/A2 ?: its identity is tied to its own website/);
    expect(r.body).toContain('<strong class="level a2">A2</strong><span class="visually-hidden">:</span>');
    expect(r.body.indexOf("New (1)")).toBeLessThan(r.body.indexOf("Approved (1)"));
  });

  it("buttons are named per agent, and each agent page is reached by the entry reference only", async () => {
    const a = await list([notes, agent("MAILREF", { displayName: "Mail Sorter", status: "approved" }), agent("OLDREF", { displayName: "Old Sync", status: "blocked" })]);
    const r = await a.get("/admin/agents", "admin");
    expect(r.body).toContain('aria-label="Approve and set access: the agent at notes.example.com (https://notes.example.com/client.json), calls itself &#34;Notes Assistant&#34;"');
    expect(r.body).toContain('aria-label="Block the agent at notes.example.com (https://notes.example.com/client.json), calls itself &#34;Notes Assistant&#34;"');
    expect(r.body).toContain('aria-label="Change access: the agent at notes.example.com (https://notes.example.com/client.json), calls itself &#34;Mail Sorter&#34;"');
    expect(r.body).toContain('aria-label="Unblock the agent at notes.example.com (https://notes.example.com/client.json), calls itself &#34;Old Sync&#34;"');
    expect(r.body).toContain('href="/admin/agents/NOTESREF/approve"');
    expect(r.body).toContain('href="/admin/agents/OLDREF/unblock"');
  });

  it("each of the four A3 and A4 reasons is its own warning, with the hosts as text", async () => {
    const a = await list([
      agent("R1", { displayName: "Desk Helper", level: "A3", levelReason: "loopback_only", redirectHosts: ["127.0.0.1"] }),
      agent("R2", { displayName: "Team Writer", level: "A4", levelReason: "redirect_other_origin", clientHost: "writer.example.com", redirectHosts: ["writer.example.com:8443"] }),
      agent("R3", { displayName: "Both", level: "A4", levelReason: "loopback_and_other", redirectHosts: ["127.0.0.1", "app.example.com"] }),
      agent("R4", { displayName: "Self", level: "A4", levelReason: "dynamic_registration" }),
      // A pre-registered client published no description, and its client ID names no site (#150).
      agent("R6", { registration: "preregistered", level: "A3", levelReason: "loopback_only", redirectHosts: ["127.0.0.1"] }),
      agent("R7", { registration: "preregistered", level: "A4", levelReason: "loopback_and_other", redirectHosts: ["127.0.0.1", "app.example.com"] }),
      agent("R5", { displayName: "Desk", registration: "preregistered", level: "A4", levelReason: "redirect_other_origin", address: "desk-01", clientHost: "desk-01", redirectHosts: ["desk.example.com"] }),
    ]);
    const body = (await a.get("/admin/agents", "admin")).body;
    const t = textOf(body);
    // Every warning holds exactly one declared text of its own level and none of the other (conformance section 1, "Declared agent texts").
    const declared = agentTexts().admin.warning;
    const cards = body.split('<div class="block">').slice(1);
    expect(cards).toHaveLength(7);
    for (const card of cards) {
      const level = /<strong class="level (a3|a4)">/.exec(card)?.[1] === "a3" ? "A3" : "A4";
      const warning = textOf(/<div class="warning">.*?<\/div>/s.exec(card)?.[0] ?? "");
      expect(declared[level].filter((x) => warning.includes(x)), warning).toHaveLength(1);
      expect(declared[level === "A3" ? "A4" : "A3"].filter((x) => warning.includes(x)), warning).toHaveLength(0);
    }
    expect(t).toContain("Warning: this agent returns only to the person's own computer (127.0.0.1). Any other program on that computer could claim to be it.");
    expect(t).toContain("Warning: this agent sends people back to writer.example.com:8443, which is not where it published its description (writer.example.com). Witan cannot tell whether that address belongs to the same app.");
    expect(t).toContain("Warning: this agent returns both to the person's own computer and to a website.");
    expect(t).toContain("Warning: this agent registered itself with Witan. Nobody has checked its name or website.");
    expect(t).toContain("Warning: this agent sends people back to desk.example.com and does not prove its identity with a key. Witan cannot tell which app answers at that address.");
    expect(t).not.toContain("published its description (desk-01)");
  });

  it("a reset agent says it changed how it signs in and links to what changed; an agent with no name has no name block and is labelled by its document address", async () => {
    const a = await list([agent("R1", { displayName: "Team Writer", reset: true }), agent("R2", { clientHost: "noname.example.org", address: "https://noname.example.org/agent.json" })]);
    const r = await a.get("/admin/agents", "admin");
    expect(textOf(r.body)).toContain("It changed how it signs in, so it was set back to New and its access was removed.");
    expect(r.body).toContain('href="/admin/agents/R1"');
    expect(textOf(r.body)).toContain("Agent at noname.example.org (https://noname.example.org/agent.json)");
    expect(r.body.match(/Name chosen by the agent/g)).toHaveLength(1);
    expect(r.body).toContain('aria-label="Block the agent at noname.example.org (https://noname.example.org/agent.json)"');
  });

  it("a pre-registered client's ID is labelled as a client ID, never as a website (Ivy)", async () => {
    const a = await list([agent("PRE", { displayName: "Local CLI", registration: "preregistered", address: "ivy-local-cli", clientHost: "ivy-local-cli" })]);
    const t = textOf((await a.get("/admin/agents", "admin")).body);
    expect(t).toContain("Client ID ivy-local-cli");
    expect(t).not.toContain("Website ivy-local-cli");
  });

  it("no agents yet: the empty text", async () => {
    const a = await list([]);
    expect(textOf((await a.get("/admin/agents", "admin")).body)).toContain("No agent has signed in yet.");
  });

  it("a website, a return address and a name that are hostile are text and never inside an attribute outside the label", async () => {
    const evil = `"><script>alert(1)</script>`;
    const a = await list([agent("R1", { displayName: evil, clientHost: evil, redirectHosts: [evil] })]);
    const r = await a.get("/admin/agents", "admin");
    expect(r.body).not.toContain("<script>alert");
    expect(r.body.match(/\s(?:href|src|action|value|id)="[^"]*alert\(1\)[^"]*"/)?.[0]).toBeUndefined();
    expect(r.body).not.toMatch(/href="https?:/);
  });
});

describe("one agent (wireframe 13)", () => {
  it("shows identity as text: the website, the return addresses, the sign-in method, the description address (not a link) and the identity check", async () => {
    const a = await one(detail(agent("TW", { displayName: "Team Writer", level: "A4", levelReason: "redirect_other_origin", clientHost: "writer.example.com", redirectHosts: ["writer.example.com:8443"] }), { method: "none", metadataUrl: "https://writer.example.com/client.json" }));
    const r = await a.get("/admin/agents/TW", "admin");
    const t = textOf(r.body);
    expect(t).toContain("Sign-in method Public app, no secret");
    expect(t).toContain("Published its own description at writer.example.com (https://writer.example.com/client.json)");
    expect(r.body).not.toMatch(/href="https:\/\/writer/);
    // Never in an href, src or action attribute (REQ-ADM-002 item 4); the accessible names carry it as text (Uma M1).
    expect(r.body.match(/\s(?:href|src|action)="[^"]*client\.json[^"]*"/)?.[0]).toBeUndefined();
    // The page is headed by what the server knows (decision #348); the name it chose is the last thing in the Identity section, after the warning.
    expect(t).toMatch(/^Agent at writer\.example\.com - Witan administration /);
    // Its full client ID right under the heading (the host on its own before the URL, REQ-PRIN-013 item 5), as the cards show it, so two agents of one host differ; not in the title (Uma R1-2).
    expect(r.body).toMatch(/<h1[^>]*>Agent at writer\.example\.com<\/h1>\s*<p class="muted name-note">Client ID: <bdi>writer\.example\.com<\/bdi> \(<bdi>https:\/\/notes\.example\.com\/client\.json<\/bdi>\)<\/p>/);
    expect(t).toMatch(/Warning: this agent sends people back to writer\.example\.com:8443[^]*Witan cannot tell whether that address belongs to the same app\. Name chosen by the agent Team Writer Status/);
    // The registry status is a fact of the Identity section, so its first occurrence comes before the name the agent chose (REQ-PRIN-013 item 4 (a), decision #350).
    expect(t.indexOf("Status")).toBeLessThan(t.indexOf("Name chosen by the agent"));
    expect(t).toMatch(/Identity check A4[^]*Status [A-Z][^]*Warning:[^]*Name chosen by the agent Team Writer/);
    // The page does not link to itself (Ivy).
    expect(r.body).not.toContain('href="/admin/agents/TW"');
  });

  // Uma N1: a client an administrator registered with its name is not labelled as naming itself, on the list, the page or a button.
  it("a pre-registered client's name is the one given when it was registered, never one the agent chose", async () => {
    const desk = agent("DESK", { displayName: "Desk helper", registration: "preregistered", address: "desk-01", clientHost: "desk.example.com" });
    const a = await one(detail(desk, { registration: "preregistered", forms: { "agent.block": tok("b") } }), { list: vi.fn(async () => [desk]) });
    const page = await a.get("/admin/agents/DESK", "admin");
    expect(textOf(page.body)).toMatch(/^Desk helper - Witan administration [^]*Desk helper \(given when it was registered\)/);
    expect(page.body).toMatch(/<h1[^>]*>Desk helper<\/h1>\s*<p class="muted name-note">\(given when it was registered\)<\/p>/);
    expect(page.body).not.toContain("chosen by the agent");
    const list = await a.get("/admin/agents", "admin");
    expect(textOf(list.body)).toContain("Desk helper (given when it was registered) Client ID desk-01");
    expect(list.body).not.toContain("chosen by the agent");
    expect(list.body).not.toContain("Calls itself");
    // An administrator's own name is a server value, never the italic claim (Kai, DESIGN-B).
    expect(list.body).not.toContain('class="chosen"');
    expect(page.body).not.toContain('class="chosen"');
  });

  it("a reset entry shows the Before and Now table with hosts as text, the earlier access as words, and approve and block", async () => {
    const earlier = [{ selector: salesRow.selector, action: "read", effect: "allow" }, { selector: salesRow.selector, action: "propose", effect: "allow" }, { selector: { kind: "private" }, action: "write_private", effect: "deny" }] as AgentDetail["earlierGrants"];
    const a = await one(detail(agent("TW", { displayName: "Team Writer", reset: true }), { method: "none", before: { method: "private_key_jwt", redirectHosts: ["writer.example.com"] }, now: { method: "none", redirectHosts: ["writer.example.com:8443"] }, earlierGrants: earlier }));
    const r = await a.get("/admin/agents/TW", "admin");
    const t = textOf(r.body);
    expect(t).toContain("Before Now");
    // The section's heading names the table; its caption is for a listener only, so the words do not show twice (Ivy R1-1).
    expect(r.body).toContain('<h2>What changed</h2><table class="data"><caption class="visually-hidden">What changed</caption>');
    expect(t).toContain("Sign-in method Proves its identity with a key Public app, no secret");
    expect(t).toContain("Returns to writer.example.com writer.example.com:8443");
    // Each value names its column where the rows are cards, at phone width (#149).
    expect(r.body).toContain('<tr><th scope="row" class="rowhead" data-label="">Sign-in method</th><td data-label="Before">Proves its identity with a key</td><td data-label="Now">Public app, no secret</td></tr>');
    expect(t).toContain("Because of this, it was set back to New and its access was removed.");
    // A denied right is never listed as access it had; the denies are named on their own (#165).
    expect(t).toContain("Access it had before (not given back): Read in Sales Propose for sharing in Sales You can give these back one by one");
    expect(t).toContain("Denied to it before (no longer in force): Write personal notes in Each person's private notes You can deny these again when you approve it. Status");
    expect(t).not.toContain("Giving access back without its denies"); // the deny touched none of the allows (#174)
    expect(t).toContain("New. It can use only each person's private notes.");
    expect(r.body).toContain("/approve");
    expect(r.body).toContain("/block");
  });

  it.each([
    ["Sign-in method", { method: "none" as const, redirectHosts: ["a.example"] }, { method: "none" as const, redirectHosts: ["b.example"] }],
    ["Returns to", { method: "private_key_jwt" as const, redirectHosts: ["a.example"] }, { method: "none" as const, redirectHosts: ["a.example"] }],
  ])("the What changed table leaves out %s when it did not change (#149)", async (same, before, now) => {
    const a = await one(detail(agent("TW", { reset: true }), { before, now }));
    const table = /<table class="data">.*?<\/table>/s.exec((await a.get("/admin/agents/TW", "admin")).body)?.[0] ?? "";
    expect(table.match(/<tr>/g)).toHaveLength(2); // the head and the one row that changed
    expect(table).not.toContain(same);
  });

  it("an allow that a wider deny overrode or a narrower one limited is marked so in the reset summary and beside its Allow again box (#165)", async () => {
    const cell = (kind: "groups" | "sales", action: string, effect: string) => ({ selector: kind === "sales" ? salesRow.selector : { kind }, action, effect });
    const MORE = "Giving access back without its denies can give more than it had before.";
    // Read: allowed in Sales, denied in every group scope, so never had. Propose: the reverse, had everywhere but Sales.
    const earlierGrants = [cell("sales", "read", "allow"), cell("groups", "read", "deny"), cell("groups", "propose", "allow"), cell("sales", "propose", "deny")] as AgentDetail["earlierGrants"];
    const a = await one(detail(agent("TW", { reset: true }), { before: { method: "none", redirectHosts: ["a.example"] }, now: { method: "none", redirectHosts: ["b.example"] }, earlierGrants }));
    const t = textOf((await a.get("/admin/agents/TW", "admin")).body);
    expect(t).toContain("Access it had before (not given back): Propose for sharing in Every group scope (limited by a Deny, so it had less than this, possibly none of it) You can give these back one by one");
    expect(t).toContain("Allowed before, but a Deny overrode it, so it did not have it: Read in Sales Denied to it before (no longer in force): Read in Every group scope Propose for sharing in Sales");
    expect(t).toContain(MORE);
    await a.close();
    // The approval form says the same beside each box, and a box's note is read with it.
    const f = await one(detail(agent("TW", { reset: true }), { forms: { "agent.approve": tok("ap") }, earlierGrants }));
    const r = await f.get("/admin/agents/TW/approve", "admin");
    const form = textOf(r.body);
    expect(form).toContain(`Access it had before ${MORE} Allow again: Read in Sales Overridden by a Deny, so it did not have it. Deny again: Read in Every group scope Allow again: Propose for sharing in Every group scope Limited by a Deny, so it had less than this, possibly none of it. Deny again: Propose for sharing in Sales`);
    expect(r.body).toMatch(/name="ga__groups\.propose\.allow"[^>]* aria-describedby="ga-2-help"/);
    await f.close();
    // A deny on another action limits nothing, so there is no mark and no warning about giving access back without it (#174).
    const other = await one(detail(agent("TW", { reset: true }), { forms: { "agent.approve": tok("ap") }, earlierGrants: [earlierGrants[2]!, cell("sales", "read", "deny")] as AgentDetail["earlierGrants"] }));
    const o = textOf((await other.get("/admin/agents/TW/approve", "admin")).body);
    expect(o).toContain("Deny again: Read in Sales");
    expect(o).not.toContain(MORE);
    expect(o).not.toContain("by a Deny, so it");
  });

  it("an approved agent shows its access in words; a blocked one says it is blocked, narrows what can be changed, and offers Unblock and Change access", async () => {
    const grants = [{ selector: salesRow.selector, action: "read", effect: "allow" }, { selector: { kind: "private" }, action: "delete", effect: "deny" }] as AgentDetail["grants"];
    const approved = await one(detail(agent("A1", { displayName: "Mail Sorter", status: "approved" }), { grants, forms: { "agent.grants": tok("g"), "agent.block": tok("b") } }));
    const t = textOf((await approved.get("/admin/agents/A1", "admin")).body);
    expect(t).toContain("Allowed: Read in Sales.");
    expect(t).toContain("Denied: Delete in Each person's private notes.");
    await approved.close();
    // A `new` agent with a deny a reset kept still has the rest of its private notes, so the section says both (#109).
    const kept = await one(detail(agent("A3"), { grants: [{ selector: { kind: "private" }, action: "read", effect: "deny" }] }));
    expect(textOf((await kept.get("/admin/agents/A3", "admin")).body)).toContain("Access Can use only each person's private notes. Denied: Read in Each person's private notes.");
    await kept.close();
    const blocked = await one(detail(agent("A2", { displayName: "Old Sync", status: "blocked" }), { forms: { "agent.unblock": tok("u"), "agent.grants": tok("g") } }));
    const b = await blocked.get("/admin/agents/A2", "admin");
    const bt = textOf(b.body);
    expect(bt).toContain("Blocked. Its sessions were ended. It cannot read or write anything.");
    expect(bt).toContain("While the agent at notes.example.com is blocked you can only remove access or add a Deny. Unblock it to give it more.");
    expect(b.body).toContain("/unblock");
    expect(b.body).toContain("/access");
  });

  const priv = (action: string, effect = "allow") => ({ selector: { kind: "private" }, action, effect });
  const on = (kind: "org" | "groups" | "sales", action: string, effect = "allow") => ({ selector: kind === "sales" ? salesRow.selector : { kind }, action, effect });
  const NO_SHARED = "It cannot propose to any shared scope yet.";
  const NO_WRITE = "It cannot propose to any shared scope yet, because it may not write personal notes.";
  const PRIVATE_ONLY = "It can use private notes only.";
  const NO_NOTES = "It cannot use any notes.";
  const CAN = "It can propose to a shared scope when the person belongs to it.";
  const NEW_ONLY = "It can propose a new note to a shared scope as it writes it, when the person belongs to it. It cannot propose a saved note, because it cannot read private notes.";
  const CORRECT = "It can propose corrections of shared notes when the person belongs to the scope. It cannot propose new notes.";
  const rw = [priv("read"), priv("write_private")];

  /** The decision point's own answer for these grants, so the sentence and the check cannot drift apart. */
  async function decided(grants: { selector: { kind: string; scopeId?: string }; action: string; effect: string }[]) {
    const scopes: Record<string, string> = { MINE: "private", org: "org", SCOPESALES: "group" };
    const query = async (sql: string, args: unknown[]) => ({
      rows: sql.includes("from agents")
        ? [{ status: "approved" }]
        : sql.includes("from agent_grants")
          ? grants.map((g) => ({ selector: g.selector.kind, scope_id: g.selector.scopeId ?? null, actions: [g.action], effect: g.effect }))
          : [{ id: args[0], org_id: "O", kind: scopes[String(args[0])], owner_handle: "P" }],
    });
    const pdp = createPdp({ db: { query } as never, directory: { facts: async () => ({ status: "disabled", groupIds: [] }) } as never, orgId: "O" });
    const context = { org: "O", session: "s", freshness: "f", private_scope: "MINE" };
    const may = async (action: "read" | "write_private" | "propose" | "supersede", scope: string): Promise<boolean> => {
      const resource = { type: "item" as const, id: "i", properties: { scope, status: "private", writer: "P" } };
      const out = (await pdp.evaluations({ options: { evaluations_semantic: "deny_on_first_deny" }, evaluations: (["agent", "user"] as const).map((type) => ({ subject: { type, id: type === "user" ? "P" : "C" }, action: { name: action }, resource, context })) })) as { evaluations: { decision: boolean }[] };
      return out.evaluations[0]?.decision === true;
    };
    const propose = (await may("propose", "org")) || (await may("propose", "SCOPESALES"));
    const write = await may("write_private", "MINE");
    // brain_remember with a target needs write and propose; brain_propose of a saved note also needs read (REQ-AUTHZ-042).
    let correct = false;
    for (const scope of ["org", "SCOPESALES"]) correct ||= (await may("read", scope)) && (await may("supersede", scope));
    return { newNote: propose && write, savedNote: propose && write && (await may("read", "MINE")), correct };
  }

  it.each([
    ["reads and writes, proposes to the organisation", [...rw, on("org", "propose")], CAN],
    ["reads and writes, proposes to every group scope", [...rw, on("groups", "propose")], CAN],
    ["writes but cannot read private notes", [priv("write_private"), on("org", "propose")], NEW_ONLY],
    ["has no private grant", [on("org", "propose")], `${NO_NOTES} ${NO_WRITE}`],
    ["only reads private notes", [priv("read"), on("groups", "propose")], `${PRIVATE_ONLY} ${NO_WRITE}`],
    ["is denied writing", [...rw, priv("write_private", "deny"), on("org", "propose")], `${PRIVATE_ONLY} ${NO_WRITE}`],
    ["only reads and writes private notes", rw, `${PRIVATE_ONLY} ${NO_SHARED}`],
    ["only deletes private notes", [priv("delete")], `${NO_NOTES} ${NO_SHARED}`],
    ["only rejects in the organisation", [on("org", "reject")], `${NO_NOTES} ${NO_SHARED}`],
    ["reads a shared scope", [...rw, on("sales", "read")], NO_SHARED],
    ["reads and corrects a shared scope, and holds nothing on private notes", [on("sales", "read"), on("sales", "supersede")], CORRECT],
    ["corrects too, but may propose", [...rw, on("org", "read"), on("org", "supersede"), on("org", "propose")], CAN],
    ["may correct but not read the same scope", [on("sales", "supersede"), on("org", "read")], NO_SHARED],
    ["is denied the only scope it was allowed", [...rw, on("sales", "propose"), on("groups", "propose", "deny")], `${PRIVATE_ONLY} ${NO_SHARED}`],
    ["has both effects on one cell", [...rw, on("org", "propose"), on("org", "propose", "deny")], `${PRIVATE_ONLY} ${NO_SHARED}`],
  ])("after a save, the result line is true for an agent that %s (#153)", async (_what, grants, says) => {
    const a = await one(detail(agent("A1", { status: "approved" }), { grants: grants as AgentDetail["grants"], forms: { "agent.grants": tok("g") } }));
    const r = await a.get("/admin/agents/A1?done=access_saved", "admin");
    const result = /<p class="success" role="status">(.*?)<\/p>/s.exec(r.body)?.[1] ?? "";
    expect(textOf(result)).toBe(`Access saved. ${says}${says === CAN ? "" : " Change its access"}`);
    // The way to change it, whenever something keeps it from proposing.
    expect(result.includes('<a href="/admin/agents/A1/access">Change its access</a>')).toBe(says !== CAN);
    const { newNote, savedNote, correct } = await decided(grants);
    expect(says === CORRECT).toBe(correct && !newNote);
    expect(says === CAN).toBe(savedNote);
    expect(says === NEW_ONLY).toBe(newNote && !savedNote);
  });

  it.each(["agent_approved", "access_unchanged"])("the sentence follows %s too, and never without a result; an approved agent with no grant is not said to use private notes (#153)", async (done) => {
    const a = await one(detail(agent("A1", { status: "approved" }), { forms: { "agent.grants": tok("g") } }));
    expect(textOf((await a.get(`/admin/agents/A1?done=${done}`, "admin")).body)).toContain(`${NO_NOTES} ${NO_SHARED}`);
    const plain = textOf((await a.get("/admin/agents/A1", "admin")).body);
    expect(plain).not.toContain(NO_SHARED);
    expect(plain).toContain("It has no access to any notes.");
  });

  it.each(["new", "blocked"] as const)("a %s agent gets no sentence about proposing (#153)", async (status) => {
    const a = await one(detail(agent("A1", { status }), { grants: [...rw, on("org", "propose")] as AgentDetail["grants"] }));
    expect(textOf((await a.get("/admin/agents/A1?done=access_saved", "admin")).body)).not.toMatch(/It can(not)? propose|It can use private notes only|It cannot use any/);
  });

  it("every group scope opens nothing while there is none (#153)", async () => {
    const grants = [...rw, on("groups", "propose")] as AgentDetail["grants"];
    const a = await one(agentDetail(agent("A1", { status: "approved" }), { grants }));
    expect(textOf((await a.get("/admin/agents/A1?done=access_saved", "admin")).body)).toContain(`${PRIVATE_ONLY} ${NO_SHARED}`);
  });

  it("changed while looking: the page with a focused box naming the agent", async () => {
    const a = await one(detail(notes, { forms: { "agent.approve": tok("ap") } }), { approve: vi.fn(async () => ({ kind: "stale", why: "changed" }) as AdminResult<never>) });
    const r = await a.post("/admin/agents/NOTESREF/approve", { token: "t", access: "personal" }, "admin");
    expect(r.status).toBe(409);
    expect(textOf(r.body)).toContain("The agent at notes.example.com changed while you were looking at it. Nothing was changed.");
    expect(r.body).toMatch(/id="focus-box"/);
  });

  it("an unknown entry is not found", async () => {
    const a = await one(null);
    expect((await a.get("/admin/agents/NOPE", "admin")).status).toBe(404);
  });
});

describe("approve and the access matrix (wireframe 14)", () => {
  const approveDetail = (a = notes, over: Partial<AgentDetail> = {}) => detail(a, { forms: { "agent.approve": tok("ap"), "agent.grants": tok("gr") }, ...over });

  it("is one table with a caption, a row per place, a select per cell named by its visible word and row, 'Does not apply' in words and no group role on rows", async () => {
    const a = await one(approveDetail());
    const r = await a.get("/admin/agents/NOTESREF/approve", "admin");
    expect(r.body).toContain("<caption>Access by scope</caption>");
    // Its own class, so it stacks as cards until the screen is wide enough for every column (Ivy N1): from 54rem, since the wide matrix (812 px) runs
    // past the 800 px column between 52rem and about 845 px (Ivy round 2 S1, fix round 3 R3-4).
    expect(r.body).toContain('<table class="data matrix"');
    expect(readFileSync(new URL("../../../src/web/assets/admin.css", import.meta.url), "utf8")).toMatch(/@media \(min-width: 54rem\) \{\s*table\.data\.matrix thead/);
    expect(r.body).toContain('aria-label="Read in Each person&#39;s private notes"');
    expect(r.body).toContain('aria-label="Read in Sales"');
    expect(r.body).toContain('aria-label="Delete in Sales"');
    expect(r.body).not.toContain('aria-label="Write personal notes in Sales"');
    expect(r.body).not.toContain('role="group"');
    expect(r.body).not.toMatch(/>\s*n\/a\s*</i);
    expect(textOf(r.body)).toContain("Does not apply");
    expect(r.body.match(/<select/g)?.length).toBe(3 + 5 + 5 + 5);
    expect(r.body).toContain("Deny wins over Allow.");
    expect(hiddenOf(r.body, "/admin/agents/NOTESREF/approve", "token")).toBe("tok-ap");
  });

  it("the organisation row is called Organisation, never Unknown (Uma S3)", async () => {
    const a = await one(approveDetail(notes, { selectors: [{ selector: { kind: "private" } }, { selector: { kind: "org" } }] }));
    expect((await a.get("/admin/agents/NOTESREF/approve", "admin")).body).toContain('aria-label="Read in Organisation"');
  });

  it("each cell starts at the grant the agent has: Allow, Deny or Not set", async () => {
    const grants = [{ selector: salesRow.selector, action: "read", effect: "allow" }, { selector: salesRow.selector, action: "delete", effect: "deny" }] as AgentDetail["grants"];
    const a = await one(approveDetail(notes, { grants }));
    const r = await a.get("/admin/agents/NOTESREF/approve", "admin");
    expect(r.body).toMatch(/name="c__s-SCOPESALES\.read"[^>]*>[\s\S]*?<option value="allow" selected>/);
    expect(r.body).toMatch(/name="c__s-SCOPESALES\.delete"[^>]*>[\s\S]*?<option value="deny" selected>/);
  });

  /** The value a select of the page shows, by the cell's name. */
  const shown = (body: string, name: string): string | undefined => new RegExp(`name="${name.replace(/[.]/g, "\\.")}"[^>]*>[\\s\\S]*?<option value="(\\w+)" selected>`).exec(body)?.[1];
  const privateCells = ["c__private.read", "c__private.write_private", "c__private.delete"];

  it("the approval form of a new entry starts read, write and delete on the private notes at Allow, as selects the admin can change, with a note naming them; no other cell is prefilled (REQ-AUTHZ-044 item 6)", async () => {
    const a = await one(approveDetail(notes));
    const r = await a.get("/admin/agents/NOTESREF/approve", "admin");
    for (const name of privateCells) expect(shown(r.body, name), name).toBe("allow");
    for (const name of ["c__groups.read", "c__org.read", "c__org.delete", "c__s-SCOPESALES.read"]) expect(shown(r.body, name), name).toBe("unset");
    // Enabled, in the same kind of control, with all three values on offer.
    expect(r.body).toMatch(/<select[^>]*name="c__private\.read"(?![^>]*disabled)[^>]*>\s*<option value="unset">Not set<\/option><option value="allow" selected>Allow<\/option><option value="deny">Deny<\/option>/);
    // The note is one paragraph between the choice of option and the table, so it holds under every option (REQ-ADM-042, Uma U-1), and the table counts under every option (U-3).
    const note = /<\/fieldset><p id="prefill-note">([^<]*)<\/p><table/.exec(r.body)?.[1]?.replace(/&#39;/g, "'");
    expect(note).toBe(
      "The cells for each person's private notes start at Allow for reading, writing and deleting, as a new agent has them, unless the agent already had a setting for one. What you set in the table is saved under whichever option you choose. Change a cell to Not set or Deny if the agent should not have it.",
    );
    expect(textOf(r.body)).toContain("Set each cell of the table below.");
    expect(textOf(r.body)).toContain(
      'It reads, writes and deletes each person\'s own private notes, unless the table below says otherwise. Shared scopes stay closed unless you allow them there. These are saved as access you can change later.',
    );
    expect(textOf(r.body)).not.toContain("and nothing shared");
    // Each private control points at the note, so a screen reader hears why it starts at Allow (Uma round 5); no other control does.
    for (const action of ["read", "write_private", "delete"]) expect(r.body, action).toMatch(new RegExp(`<select id="cell-private-${action}" name="c__private\\.${action}" aria-label="[^"]*" aria-describedby="prefill-note">`));
    expect(r.body.match(/aria-describedby="prefill-note"/g)?.length).toBe(3);
    // No earlier deny (TC-AUTH-054 (i9i)(4)): no cell is named as denied before, and the form opens on "Personal notes only".
    expect(r.body).not.toContain("earlier-deny-note");
    expect(textOf(r.body)).not.toContain("denied before");
    expect(r.body).toMatch(/id="access"[^>]*checked/);
  });

  it("no prefill over a stored grant or an earlier deny, and none on the form of an approved or blocked entry", async () => {
    const stored = [{ selector: { kind: "private" }, action: "read", effect: "deny" }] as AgentDetail["grants"];
    const a = await one(approveDetail(notes, { grants: stored }));
    const r = await a.get("/admin/agents/NOTESREF/approve", "admin");
    expect(shown(r.body, "c__private.read")).toBe("deny");
    expect(shown(r.body, "c__private.write_private")).toBe("allow");
    await a.close();
    const earlier = [{ selector: { kind: "private" }, action: "delete", effect: "deny" }, { selector: { kind: "private" }, action: "read", effect: "allow" }] as AgentDetail["earlierGrants"];
    const b = await one(approveDetail(agent("TW", { displayName: "Team Writer", reset: true }), { earlierGrants: earlier }));
    const rb = await b.get("/admin/agents/TW/approve", "admin");
    expect(shown(rb.body, "c__private.delete"), "an earlier deny starts the cell at not set").toBe("unset");
    expect(shown(rb.body, "c__private.read"), "an earlier allow does not change the prefill").toBe("allow");
    expect(shown(rb.body, "c__private.write_private")).toBe("allow");
    // An earlier deny on a private cell: the form opens on one by one (REQ-AUTHZ-044 item 6.8), and a note before the table, outside the choice of option, names
    // the cell in the table's words, with the outcome under each option offered; the cell's control points at it (REQ-ADM-042, Uma U-1).
    expect(rb.body).toMatch(/id="access-choose"[^>]*checked/);
    expect(rb.body).not.toMatch(/id="access"[^>]*checked/);
    // One sentence for the other options, whichever are offered, and what Not set gives under the option the form opens on (Uma round 5).
    const deniedNote =
      'Delete in Each person\'s private notes was denied before, so it starts at Not set. Under "Choose scopes and actions", Not set gives no access there. With any other option, a cell left at Not set is given Allow. To keep it out, set it to Deny, or tick "Deny again" for it under "Access it had before".';
    expect(textOf(rb.body)).toContain(deniedNote);
    expect(rb.body).toMatch(/<\/fieldset><p id="prefill-note">[^<]*<\/p><p id="earlier-deny-note">[^<]*<\/p><table/);
    expect(rb.body).toMatch(/<select id="cell-private-delete" name="c__private\.delete" aria-label="[^"]*" aria-describedby="earlier-deny-note">/);
    expect(rb.body.match(/aria-describedby="earlier-deny-note"/g)?.length, "only the denied cell points at the note").toBe(1);
    expect(rb.body.match(/aria-describedby="prefill-note"/g)?.length, "the other private cells point at the prefill note").toBe(2);
    // A short mark under the denied control ties it to the note where the table stacks as cards (Ivy round 5).
    expect(rb.body).toMatch(/name="c__private\.delete"[^>]*>(?:<option[^>]*>[^<]*<\/option>)*<\/select><p class="help">Denied before<\/p>/);
    expect(rb.body.match(/Denied before/g)?.length).toBe(1);
    // The labels say what ticking gives: Allow again or Deny again (Uma U-2, Quinn Q-1).
    expect(textOf(rb.body)).toContain("Deny again: Delete in Each person's private notes");
    expect(textOf(rb.body)).toContain("Allow again: Read in Each person's private notes");
    expect(textOf(rb.body)).not.toContain("Give again");
    await b.close();
    // An A3 agent, whose preset is not offered, and two cells denied before: the note names both, with the same sentence for the other options.
    const both = [...earlier, { selector: { kind: "private" }, action: "read", effect: "deny" }] as AgentDetail["earlierGrants"];
    const weak = await one(approveDetail(agent("D1", { displayName: "Desk Helper", level: "A3", levelReason: "loopback_only" }), { earlierGrants: both, presetAllowed: false }));
    const rw = await weak.get("/admin/agents/D1/approve", "admin");
    expect(textOf(rw.body)).toContain(
      'Read in Each person\'s private notes and Delete in Each person\'s private notes were denied before, so they start at Not set. Under "Choose scopes and actions", Not set gives no access there. With any other option, a cell left at Not set is given Allow. To keep them out, set them to Deny, or tick "Deny again" for them under "Access it had before".',
    );
    expect(rw.body.match(/aria-describedby="earlier-deny-note"/g)?.length).toBe(2);
    expect(rw.body).toMatch(/id="access-choose"[^>]*checked/);
    await weak.close();
    // A stored grant on the cell wins over the earlier deny (item 6.2): the cell does not start at Not set because of it, so it is not named and the form opens as usual.
    const over = await one(approveDetail(agent("TW", { displayName: "Team Writer", reset: true }), { earlierGrants: earlier, grants: [{ selector: { kind: "private" }, action: "delete", effect: "allow" }] }));
    const ro = await over.get("/admin/agents/TW/approve", "admin");
    expect(ro.body).not.toContain("earlier-deny-note");
    expect(ro.body).toMatch(/id="access"[^>]*checked/);
    await over.close();
    for (const status of ["approved", "blocked"] as const) {
      const c = await one(approveDetail(agent("A1", { displayName: "Mail Sorter", status })));
      const rc = await c.get("/admin/agents/A1/access", "admin");
      for (const name of privateCells) expect(shown(rc.body, name), `${status} ${name}`).toBe("unset");
      expect(textOf(rc.body)).not.toContain("start at Allow");
      await c.close();
    }
  });

  it("rows of both effects on one cell are shown as deny, whatever their order", async () => {
    const both = [{ selector: { kind: "private" }, action: "read", effect: "allow" }, { selector: { kind: "private" }, action: "read", effect: "deny" }] as AgentDetail["grants"];
    for (const grants of [both, [...both].reverse()]) {
      const a = await one(approveDetail(notes, { grants }));
      expect(shown((await a.get("/admin/agents/NOTESREF/approve", "admin")).body, "c__private.read")).toBe("deny");
      await a.close();
    }
  });

  it("a ticked earlier grant that is no longer offered ends as stale and the server is not asked; the choices are named by what they give", async () => {
    const earlier = [{ selector: salesRow.selector, action: "read", effect: "deny" }] as AgentDetail["earlierGrants"];
    const approve = vi.fn(async () => done("agent_approved"));
    const a = await one(approveDetail(agent("TW", { displayName: "Team Writer", reset: true }), { earlierGrants: earlier }), { approve });
    expect((await a.get("/admin/agents/TW/approve", "admin")).body).toContain('name="ga__s-SCOPESALES.read.deny"');
    const r = await a.post("/admin/agents/TW/approve", { token: "t", access: "choose", "ga__s-SCOPESALES.read.allow": "1" }, "admin");
    expect(r.status).toBe(409);
    expect(textOf(r.body)).toContain("changed while you were looking at it. Nothing was changed.");
    expect(approve).not.toHaveBeenCalled();
    // The same with an option the page does not offer: the stale answer comes before the refusal of the option (Rex round 5 issue 2).
    const both = await a.post("/admin/agents/TW/approve", { token: "t", access: "everything", "ga__s-SCOPESALES.read.allow": "1" }, "admin");
    expect(both.status).toBe(409);
    expect(textOf(both.body)).toContain("changed while you were looking at it. Nothing was changed.");
    expect(approve).not.toHaveBeenCalled();
    await a.post("/admin/agents/TW/approve", { token: "t", access: "choose", "ga__s-SCOPESALES.read.deny": "1" }, "admin");
    expect(approve).toHaveBeenLastCalledWith(ACTOR, "t", "TW", { access: "choose", cells: [], giveAgain: earlier });
  });

  it("the page shown with a stale answer starts from the current state with the option item 6.8 selects, never the posted option, cells or ticks (REQ-AUTHZ-044 item 6.3, Kai I-1)", async () => {
    // TC-AUTH-054 (i9i)(5): the first copy of the form was shown before the entry was approved with a deny and reset; the entry now holds that deny as an earlier grant.
    const privateDeny = { selector: { kind: "private" }, action: "read", effect: "deny" } as AgentDetail["earlierGrants"][number];
    const now = approveDetail(agent("TW", { displayName: "Team Writer", reset: true }), { earlierGrants: [privateDeny] });
    const posted = { token: "t", access: "personal", "c__private.read": "allow", "c__private.write_private": "allow", "c__private.delete": "allow", "c__org.read": "allow" };
    for (const answer of ["server", "page"] as const) {
      const approve = vi.fn(async () => ({ kind: "stale", why: "changed" }) as AdminResult<never>);
      const a = await one(now, { approve });
      // "server": the token's state moved; "page": a ticked grant is no longer offered, which the page itself answers as stale.
      const r = await a.post("/admin/agents/TW/approve", answer === "server" ? posted : { ...posted, "ga__s-SCOPESALES.read.allow": "1" }, "admin");
      expect(r.status, answer).toBe(409);
      expect(textOf(r.body), answer).toContain("The agent at notes.example.com changed while you were looking at it.");
      expect(r.body, answer).toMatch(/id="access-choose"[^>]*checked/);
      expect(r.body, answer).not.toMatch(/id="access"[^>]*checked/);
      expect(shown(r.body, "c__private.read"), answer).toBe("unset");
      expect(shown(r.body, "c__org.read"), answer).toBe("unset");
      expect(r.body, answer).not.toMatch(/name="ga__[^"]*"[^>]*checked/);
      expect(r.body, answer).toContain('id="earlier-deny-note"');
      expect(hiddenOf(r.body, "/admin/agents/TW/approve", "token"), answer).toBe("tok-ap");
      await a.close();
    }
    // The access form of an approved entry: its stale page shows what is stored, not the posted values.
    const saveGrants = vi.fn(async () => ({ kind: "stale", why: "changed" }) as AdminResult<never>);
    const b = await one(approveDetail(agent("A1", { displayName: "Mail Sorter", status: "approved" }), { grants: [{ selector: { kind: "org" }, action: "read", effect: "deny" }] }), { saveGrants });
    const rb = await b.post("/admin/agents/A1/access", { token: "t", "c__org.read": "allow", "c__private.read": "allow" }, "admin");
    expect(rb.status).toBe(409);
    expect(shown(rb.body, "c__org.read")).toBe("deny");
    expect(shown(rb.body, "c__private.read")).toBe("unset");
  });

  it("the three ways to approve: personal only, the preset, or the table; the preset is natively disabled with its reason for an A3 or A4 agent", async () => {
    const a = await one(approveDetail());
    const r = await a.get("/admin/agents/NOTESREF/approve", "admin");
    const t = textOf(r.body);
    expect(t).toContain("How much may this agent do?");
    expect(t).toMatch(/^Approve the agent at notes\.example\.com and set its access - Witan administration /);
    expect(t).toContain("Personal notes only");
    expect(t).toContain("Read, propose and propose corrections in every shared scope the person belongs to");
    expect(t).toContain("Choose scopes and actions");
    expect(r.body).not.toMatch(/value="preset"[^>]*disabled/);
    await a.close();
    const b = await one(approveDetail(agent("D1", { displayName: "Desk Helper", level: "A3", levelReason: "loopback_only" }), { presetAllowed: false }));
    const rb = await b.get("/admin/agents/D1/approve", "admin");
    // Native disabled, so the arrow keys cannot select it and it is never sent (Uma U-5, WCAG 4.1.2); its reason stays visible beside it.
    expect(rb.body).toMatch(/value="preset"[^>]* disabled[ >]/);
    expect(rb.body).not.toMatch(/value="preset"[^>]*aria-disabled/);
    expect(textOf(rb.body)).toContain("Not available for this agent, because its identity is not checked well enough. Choose specific scopes below.");
    expect(textOf(rb.body)).toContain("Warning: this agent returns only to the person's own computer");
  });

  it("after a reset the earlier grants are unticked 'Give again' choices inside the approve form", async () => {
    const earlier = [{ selector: salesRow.selector, action: "read", effect: "allow" }, { selector: salesRow.selector, action: "propose", effect: "allow" }] as AgentDetail["earlierGrants"];
    const approve = vi.fn(async () => done("agent_approved"));
    const a = await one(approveDetail(agent("TW", { displayName: "Team Writer", reset: true }), { earlierGrants: earlier }), { approve });
    const r = await a.get("/admin/agents/TW/approve", "admin");
    expect(textOf(r.body)).toContain("Allow again: Read in Sales");
    expect(textOf(r.body)).toContain("Allow again: Propose for sharing in Sales");
    expect(textOf(r.body), "no deny among them").not.toContain("Giving access back without its denies");
    // The help of "Personal notes only" names "Allow again" only where such a box is on the page (Uma S1).
    expect(textOf(r.body)).toContain('unless you allow them there or tick "Allow again" for them under "Access it had before".');
    expect(r.body).not.toMatch(/name="ga__s-SCOPESALES.read.allow"[^>]*checked/);
    const p = await a.post("/admin/agents/TW/approve", { token: "tok-ap", access: "personal", "ga__s-SCOPESALES.propose.allow": "1" }, "admin");
    expect(approve).toHaveBeenCalledWith(ACTOR, "tok-ap", "TW", { access: "personal", cells: [], giveAgain: [earlier[1]] });
    expect(p.headers["location"]).toBe("/admin/agents/TW?done=agent_approved");
    await a.close();
    const denyOnly = await one(approveDetail(agent("TW", { displayName: "Team Writer", reset: true }), { earlierGrants: [{ selector: salesRow.selector, action: "read", effect: "deny" }] as AgentDetail["earlierGrants"] }));
    const dt = textOf((await denyOnly.get("/admin/agents/TW/approve", "admin")).body);
    expect(dt).toContain("Deny again: Read in Sales");
    expect(dt).toContain("unless you allow them there. These are saved");
    expect(dt).not.toContain("Allow again");
  });

  it("the posted choice decides what is sent: the option named and every cell that applies go along under every option; no option is one by one; an unknown option goes as none, and the server refuses it after its stale checks", async () => {
    const approve = vi.fn(async () => done("agent_approved"));
    const a = await one(approveDetail(notes), { approve });
    const lastInput = () => (approve.mock.calls.at(-1) as unknown as [unknown, unknown, unknown, { access: string; cells: unknown[]; giveAgain: unknown[] }])[3];
    // The server compares each value with the cell's starting value (REQ-AUTHZ-044 item 6.6), so the page sends the cells as shown, unchanged ones too.
    await a.post("/admin/agents/NOTESREF/approve", { token: "t", access: "preset", "c__private.read": "unset", "c__groups.read": "unset", "c__org.read": "deny" }, "admin");
    expect(lastInput()).toEqual({
      access: "preset",
      giveAgain: [],
      cells: [
        { selector: { kind: "private" }, action: "read", effect: "unset" },
        { selector: { kind: "groups" }, action: "read", effect: "unset" },
        { selector: { kind: "org" }, action: "read", effect: "deny" },
      ],
    });
    await a.post("/admin/agents/NOTESREF/approve", { token: "t", access: "personal", "c__private.delete": "deny" }, "admin");
    expect(lastInput()).toEqual({ access: "personal", giveAgain: [], cells: [{ selector: { kind: "private" }, action: "delete", effect: "deny" }] });
    await a.post("/admin/agents/NOTESREF/approve", { token: "t", access: "choose", "c__s-SCOPESALES.read": "allow", "c__s-SCOPESALES.delete": "deny" }, "admin");
    expect(lastInput().access).toBe("choose");
    expect(lastInput().cells).toEqual([
      { selector: salesRow.selector, action: "read", effect: "allow" },
      { selector: salesRow.selector, action: "delete", effect: "deny" },
    ]);
    // A cell the form did not show, or a value it does not offer, ends the post as stale before the server is asked, so before the freshness check too;
    // it is never dropped while the rest goes on (REQ-AUTHZ-044 item 6.7, Quinn Q-2, Kai N-2, TC-AUTH-054 (i9m)). The same under the defaults-only option.
    const crafted: Record<string, string>[] = [
      { "c__s-OTHER.read": "allow" },
      { "c__s-SCOPEALICEPRIVATE.read": "allow" },
      { "c__private.propose": "allow" },
      { "c__org.approve": "allow" },
      { "c__s-SCOPESALES.write_private": "allow" },
      { "c__private.read": "weird" },
      { "c__private.read": "" },
      { c__nodot: "allow" },
      { "c__.read": "allow" },
    ];
    const before = approve.mock.calls.length;
    for (const access of ["choose", "personal"]) {
      for (const c of crafted) {
        const r = await a.post("/admin/agents/NOTESREF/approve", { token: "t", access, "c__private.write_private": "allow", ...c }, "admin");
        expect(r.status, `${access} ${JSON.stringify(c)}`).toBe(409);
        expect(textOf(r.body), JSON.stringify(c)).toContain("changed while you were looking at it. Nothing was changed.");
      }
    }
    expect(approve.mock.calls.length, "the server is never asked").toBe(before);
    // The form that changes the access of an approved entry shares the rule (decision #340).
    const saveGrants = vi.fn(async () => done("access_saved"));
    const b = await one(approveDetail(agent("A1", { displayName: "Mail Sorter", status: "approved" })), { saveGrants });
    for (const c of crafted) expect((await b.post("/admin/agents/A1/access", { token: "t", ...c }, "admin")).status, JSON.stringify(c)).toBe(409);
    expect(saveGrants).not.toHaveBeenCalled();
    await b.close();
    // A submission that names no option is one by one.
    await a.post("/admin/agents/NOTESREF/approve", { token: "t", "c__private.read": "allow" }, "admin");
    expect(lastInput().access).toBe("choose");
    // An option the page does not offer goes as none: the server ends it as stale where the post is stale (a cell on a scope made since), else refuses it with
    // nothing written, and the page says so (REQ-AUTHZ-044 items 6.6 and 6.7, Rex round 5 issue 2).
    for (const access of ["everything", "", "Choose"]) {
      await a.post("/admin/agents/NOTESREF/approve", { token: "t", access, "c__private.read": "allow" }, "admin");
      expect(lastInput().access, access).toBeNull();
    }
    const refuse = await one(approveDetail(notes), { approve: vi.fn(async () => ({ kind: "refused", reason: "unknown_option" }) as AdminResult<never>) });
    const r = await refuse.post("/admin/agents/NOTESREF/approve", { token: "t", access: "everything", "c__private.read": "allow" }, "admin");
    expect(r.status).toBe(409);
    expect(textOf(r.body)).toContain("That way of setting access is not offered");
    await refuse.close();
  });

  it("the preset refused for an A3 or A4 agent is its page, and a blocked agent cannot be widened", async () => {
    const a = await one(approveDetail(), { approve: vi.fn(async () => ({ kind: "refused", reason: "preset_not_allowed" }) as AdminResult<never>) });
    const r = await a.post("/admin/agents/NOTESREF/approve", { token: "t", access: "preset" }, "admin");
    expect(textOf(r.body)).toContain("This agent's identity is not checked well enough for that option. Choose specific scopes instead. Nothing was changed.");
    await a.close();
    const b = await one(approveDetail(), { saveGrants: vi.fn(async () => ({ kind: "refused", reason: "blocked_widening" }) as AdminResult<never>) });
    const rb = await b.post("/admin/agents/NOTESREF/access", { token: "t" }, "admin");
    expect(textOf(rb.body)).toContain("The agent at notes.example.com is blocked. Unblock it before you give it more access. Nothing was changed.");
  });

  it("conflicting choices show the approval form again with a message and every choice kept, not a dead end (spec row 198, Remy I2)", async () => {
    const earlier = [{ selector: salesRow.selector, action: "read", effect: "allow" }] as AgentDetail["earlierGrants"];
    const approve = vi.fn(async () => ({ kind: "refused", reason: "conflicting_choices" }) as AdminResult<never>);
    const a = await one(approveDetail(agent("TW", { displayName: "Team Writer", reset: true }), { earlierGrants: earlier }), { approve });
    const r = await a.post("/admin/agents/TW/approve", { token: "t", access: "choose", "ga__s-SCOPESALES.read.allow": "1", "c__s-SCOPESALES.read": "deny", "c__private.read": "unset" }, "admin");
    expect(r.status).toBe(409);
    // The chosen values come back as chosen, and a cell the admin did not touch starts at its starting value again (REQ-AUTHZ-044 item 6.3).
    expect(shown(r.body, "c__private.read")).toBe("unset");
    expect(shown(r.body, "c__private.write_private")).toBe("allow");
    expect(textOf(r.body)).toContain("Two of your choices give the same access different settings. Check the choices and send the form again. Nothing was changed.");
    expect(r.body).toContain("Approve");
    expect(hiddenOf(r.body, "/admin/agents/TW/approve", "token")).toBe("tok-ap");
    expect(r.body).toMatch(/name="c__s-SCOPESALES\.read"[^>]*>[\s\S]*?<option value="deny" selected>/);
    expect(r.body).toMatch(/name="ga__s-SCOPESALES.read.allow"[^>]*checked/);
    expect(r.body).toMatch(/value="choose"[^>]*checked/);
    // The agent changed meanwhile (Kai L1): its current state and none of the choices, never the choices on a token for the new state.
    vi.mocked(a.services.moved).mockResolvedValueOnce(true);
    const moved = await a.post("/admin/agents/TW/approve", { token: "t", access: "choose", "c__s-SCOPESALES.read": "deny", "c__private.read": "unset" }, "admin");
    expect(moved.status).toBe(409);
    expect(textOf(moved.body)).toContain("changed while you were looking at it");
    expect(textOf(moved.body)).not.toContain("Two of your choices");
    expect(shown(moved.body, "c__s-SCOPESALES.read")).toBe("unset");
  });

  it("a blocked entry that returns to New is offered no access form, and the page says its access is chosen at approval (REQ-ADM-043, Kai I2)", async () => {
    const blocked = agent("B1", { displayName: "Old Sync", status: "blocked" });
    const a = await one(detail(blocked, { returnsTo: "new", forms: { "agent.unblock": tok("u") } }));
    const r = await a.get("/admin/agents/B1", "admin");
    expect(r.body).not.toContain("/access");
    const t = textOf(r.body);
    expect(t).not.toContain("you can only remove access or add a Deny");
    expect(t).toContain("It goes back to New when you unblock it. Choose its access when you approve it.");
  });

  it("the A3 and A4 widening warning page lists what the save opens, carries every posted choice and the new token, and says the agent's reason", async () => {
    const desk = agent("D1", { displayName: "Desk Helper", level: "A3", levelReason: "loopback_only", redirectHosts: ["127.0.0.1"] });
    const cell = (kind: "groups" | "org", action: GrantCell["action"], effect: GrantCell["effect"] = "allow"): GrantCell => ({ selector: { kind }, action, effect });
    const second = "Warning: another program that pretends to be this agent could do the same, with the rights of any person who signs in through it. Nothing is saved yet.";
    // The server's list, not the posted cells, in the order of the table.
    const save = vi.fn(async () => ({ kind: "confirm", warning: "a3_a4_widening", shared: { allowed: [cell("org", "propose"), cell("org", "read"), { ...cell("org", "delete"), selector: salesRow.selector }, cell("groups", "read")], noLongerDenied: [cell("org", "reject", "deny")] }, token: "tok-new" as FormToken, draftKey: "dkw" as DraftKey }) as AdminResult<never>);
    const a = await one(approveDetail(desk), { saveGrants: save });
    const r = await a.post("/admin/agents/D1/access", { token: "tok-gr", "c__org.read": "allow", "c__s-SCOPESALES.delete": "deny" }, "admin");
    const t = textOf(r.body);
    expect(t).toContain("Give the agent at notes.example.com access to shared scopes?");
    expect(t).toContain("Warning: this agent returns only to the person's own computer (127.0.0.1).");
    expect(t).toContain(`On shared scopes, this will allow: Read in Every group scope Read in Example Ltd Propose for sharing in Example Ltd Delete in Sales No longer denied: Reject proposals in Example Ltd ${second}`);
    expect(r.body).toContain('<button type="submit">Save access</button>');
    expect(t).toContain("Save access");
    expect(r.body).toMatch(/<a [^>]*href="\/admin\/agents\/D1\/access\?draft=dkw"[^>]*>Go back and change it<\/a>/);
    expect(hiddenOf(r.body, "/admin/agents/D1/access", "token")).toBe("tok-new");
    expect(hiddenOf(r.body, "/admin/agents/D1/access", "c__org.read")).toBe("allow");
    expect(hiddenOf(r.body, "/admin/agents/D1/access", "c__s-SCOPESALES.delete")).toBe("deny");
    await a.close();
    // The approval form has the same page before it takes effect (#120): it says so, its button approves, and it is a plain form that needs no script.
    const approve = vi.fn(async () => ({ kind: "confirm", warning: "a3_a4_widening", shared: { allowed: [cell("org", "read"), cell("org", "propose")], noLongerDenied: [] }, token: "tok-new" as FormToken, draftKey: "dkw" as DraftKey }) as AdminResult<never>);
    const earlier = { selector: { kind: "org" }, action: "propose", effect: "allow" } as AgentDetail["earlierGrants"][number];
    const b = await one(approveDetail(desk, { earlierGrants: [earlier] }), { approve });
    const p = await b.post("/admin/agents/D1/approve", { token: "tok-ap", access: "choose", "c__org.read": "allow", "ga__org.propose.allow": "1" }, "admin");
    const u = textOf(p.body);
    expect(p.status).toBe(200);
    expect(u).toContain("Give the agent at notes.example.com access to shared scopes?");
    expect(u).toContain("Warning: this agent returns only to the person's own computer (127.0.0.1).");
    expect(u).toContain(`On shared scopes, this will allow: Read in Example Ltd Propose for sharing in Example Ltd ${second}`);
    expect(p.body).toContain('<button type="submit">Approve and save access</button>');
    expect(p.body).toMatch(/<form method="post" action="\/admin\/agents\/D1\/approve"/);
    expect(p.body).toMatch(/<a [^>]*href="\/admin\/agents\/D1\/approve\?draft=dkw"[^>]*>Go back and change it<\/a>/);
    for (const [name, value] of [["token", "tok-new"], ["access", "choose"], ["c__org.read", "allow"], ["ga__org.propose.allow", "1"]] as const) expect(hiddenOf(p.body, "/admin/agents/D1/approve", name), name).toBe(value);
  });

  it("change access for an approved agent is the same table with Save access and the note on what saves at once", async () => {
    const a = await one(approveDetail(agent("A1", { displayName: "Mail Sorter", status: "approved" })));
    const r = await a.get("/admin/agents/A1/access", "admin");
    const t = textOf(r.body);
    expect(t).toContain("Change the access of the agent at notes.example.com");
    expect(t).toContain("Removing access and adding a Deny save straight away. Giving more access asks you to confirm it is you.");
    // The note comes before the buttons (Ivy 5), and the facts the server knows come before the matrix (Ivy 4): website, identity check, status, then the name the agent chose.
    expect(r.body.indexOf("Removing access and adding a Deny")).toBeLessThan(r.body.indexOf(">Save access<"));
    expect(t).toMatch(/Website notes\.example\.com Its own description notes\.example\.com \(https:\/\/notes\.example\.com\/client\.json\) Returns to notes\.example\.com Identity check A2 ?: its identity is tied to its own website Status Approved\. Name chosen by the agent Mail Sorter Access by scope/);
    expect(r.body).toContain(">Save access<");
    expect(r.body).not.toContain("How much may");
  });

  // #121: the approval form is gone when the page comes back from the step-up. Without a kept approval of this session, nothing is claimed about one.
  it.each([
    ["approved during the step-up", "approved", "changed", "The agent at notes.example.com was approved while you were confirming it is you, so your approval was not saved. Check the access it has now and change it if needed."],
    ["blocked during the step-up", "blocked", "changed", "The agent at notes.example.com was blocked while you were confirming it is you, so your approval was not saved."],
    ["approved, with no kept approval", "approved", null, "This agent cannot be approved now. Nothing was changed."],
    ["blocked, with no kept approval", "blocked", null, "This agent cannot be approved now. Nothing was changed."],
    ["approved while the warning was open, so with no step-up", "approved", "changed", "This agent cannot be approved now. Nothing was changed.", ""],
  ] as const)("an approval that is no longer offered says why and leads to the agent's access: %s", async (_name, status, kept, text, stepped: string = "&stepped=1") => {
    const draft = vi.fn(async () => kept);
    const a = await app({ agents: { detail: vi.fn(async () => detail(agent("NOTESREF", { displayName: "Notes", status }), { forms: {} })) } as never, draft: draft as never });
    const r = await a.get(`/admin/agents/NOTESREF/approve?draft=dka${stepped}`, "admin");
    if (stepped) expect(draft).toHaveBeenLastCalledWith(expect.anything(), "dka", { kind: "agent.approve", objectRef: "NOTESREF", token: undefined });
    expect(r.status).toBe(409);
    const t = textOf(r.body);
    expect(t).toContain(text);
    expect(t).not.toContain("not offered");
    expect(t).not.toContain("another administrator");
    expect(r.body).toMatch(/<a [^>]*href="\/admin\/agents\/NOTESREF"[^>]*>Check its access<\/a>/);
  });

  it("an approval sent twice says it was already sent, not that the agent cannot be approved", async () => {
    const approve = vi.fn(async () => ({ kind: "stale", why: "used" }) as AdminResult<never>);
    const a = await one(detail(agent("NOTESREF", { displayName: "Notes", status: "approved" }), { forms: {} }), { approve });
    const t = textOf((await a.post("/admin/agents/NOTESREF/approve", { token: "tok-ap", access: "personal" }, "admin")).body);
    expect(t).toContain("This form was already sent. Nothing more was changed.");
    expect(t).not.toContain("cannot be approved now");
  });

  it("an action the server does not offer is said, and a post with no token is forbidden", async () => {
    const a = await one(detail(notes, { forms: {} }));
    const r = await a.get("/admin/agents/NOTESREF/access", "admin");
    expect(r.status).toBe(409);
    expect(textOf(r.body)).toContain("This action is not offered for this agent. Nothing was changed.");
    expect((await a.post("/admin/agents/NOTESREF/approve", { access: "personal" }, "admin")).status).toBe(403);
  });

  it("back from a step-up, the access and approve forms show every kept choice: each cell, the mode and the grants to give again (Quinn Q1)", async () => {
    const cells = [
      { selector: salesRow.selector, action: "read" as const, effect: "allow" as const },
      { selector: { kind: "org" as const }, action: "read" as const, effect: "deny" as const },
      { selector: { kind: "private" as const }, action: "read" as const, effect: "unset" as const },
    ];
    const earlier = [{ selector: salesRow.selector, action: "read", effect: "allow" }, { selector: salesRow.selector, action: "propose", effect: "allow" }] as AgentDetail["earlierGrants"];
    const d = approveDetail(notes, { earlierGrants: earlier, grants: [{ selector: { kind: "private" }, action: "read", effect: "allow" }] });
    const kept: Record<string, unknown> = { dkg: { cells }, dka: { access: "choose", cells, giveAgain: [earlier[1]] } };
    const draft = vi.fn(async (_a: unknown, k: string) => kept[k] ?? null);
    const a = await app({ agents: { detail: vi.fn(async () => d) } as never, draft: draft as never });
    const g = await a.get("/admin/agents/NOTESREF/access?draft=dkg&stepped=1", "admin");
    // The page asks with the token it is about to show, which is bound to the state it shows (REQ-ADM-005 item 6).
    expect(draft).toHaveBeenLastCalledWith(expect.anything(), "dkg", { kind: "agent.grants", objectRef: "NOTESREF", token: "tok-gr" });
    expect(textOf(g.body)).toContain("You confirmed it is you");
    expect(g.body).toMatch(/name="c__s-SCOPESALES\.read"[^>]*>[\s\S]*?<option value="allow" selected>/);
    expect(g.body).toMatch(/name="c__org\.read"[^>]*>[\s\S]*?<option value="deny" selected>/);
    expect(g.body).toMatch(/name="c__private\.read"[^>]*>[\s\S]*?<option value="unset" selected>/);
    const p = await a.get("/admin/agents/NOTESREF/approve?draft=dka&stepped=1", "admin");
    expect(p.body).toMatch(/id="access-choose"[^>]*checked/);
    expect(p.body).toMatch(/name="ga__s-SCOPESALES.propose.allow"[^>]*checked/);
    expect(p.body).not.toMatch(/name="ga__s-SCOPESALES.read.allow"[^>]*checked/);
    expect(p.body).toMatch(/name="c__org\.read"[^>]*>[\s\S]*?<option value="deny" selected>/);
  });

  it("back from a step-up, a draft of either agent form is not refilled once the agent changed: the page says so and shows the current state (REQ-ADM-005 item 6, #110)", async () => {
    const now = approveDetail(notes, { earlierGrants: [], grants: [{ selector: { kind: "groups" }, action: "read", effect: "deny" }] });
    const a = await app({ agents: { detail: vi.fn(async () => now) } as never, draft: vi.fn(async () => "changed") as never });
    for (const mode of ["approve", "access"]) {
      const r = await a.get(`/admin/agents/NOTESREF/${mode}?draft=k&stepped=1`, "admin");
      const t = textOf(r.body);
      expect(t, mode).toContain("The agent at notes.example.com changed while you were looking at it.");
      expect(t, mode).not.toContain("You confirmed it is you");
      expect(t, mode).not.toContain("Your entries were not kept");
      expect(shown(r.body, "c__groups.read"), mode).toBe("deny");
      expect(shown(r.body, "c__private.read"), mode).toBe("allow");
    }
    await a.close();
    // TC-AUTH-054 (i9l)(3): the draft was kept under the defaults-only option with the earlier private deny ticked; only an earlier allow went during the
    // step-up. The current state still starts read on private at Not set, so the page opens on one by one with nothing ticked, and names the cell (item 6.8).
    const privateDeny = { selector: { kind: "private" }, action: "read", effect: "deny" } as AgentDetail["earlierGrants"][number];
    const now2 = approveDetail(notes, { earlierGrants: [privateDeny] });
    const b = await app({ agents: { detail: vi.fn(async () => now2) } as never, draft: vi.fn(async () => "changed") as never });
    const rb = await b.get("/admin/agents/NOTESREF/approve?draft=g&stepped=1", "admin");
    expect(textOf(rb.body)).toContain("The agent at notes.example.com changed while you were looking at it.");
    expect(textOf(rb.body)).not.toContain("You confirmed it is you");
    expect(rb.body).toMatch(/id="access-choose"[^>]*checked/);
    expect(rb.body).not.toMatch(/name="ga__[^"]*"[^>]*checked/);
    expect(shown(rb.body, "c__private.read")).toBe("unset");
    expect(rb.body).toContain('id="earlier-deny-note"');
    await b.close();
    // Shown again with the admin's own choices (the state unchanged), the option the admin chose wins over item 6.8 (item 6.3).
    const kept = { access: "personal", cells: [], giveAgain: [privateDeny] };
    const c = await app({ agents: { detail: vi.fn(async () => now2) } as never, draft: vi.fn(async () => kept) as never });
    const rc = await c.get("/admin/agents/NOTESREF/approve?draft=g&stepped=1", "admin");
    expect(textOf(rc.body)).toContain("You confirmed it is you");
    expect(rc.body).toMatch(/id="access"[^>]*checked/);
    expect(rc.body).toMatch(/name="ga__private.read.deny"[^>]*checked/);
  });

  it("a form that is not fresh goes to step-up with the draft key as its own parameter", async () => {
    const a = await one(approveDetail(), { saveGrants: vi.fn(async () => ({ kind: "stepup", draftKey: "dk" }) as AdminResult<never>) });
    const r = await a.post("/admin/agents/NOTESREF/access", { token: "t" }, "admin");
    expect(r.headers["location"]).toBe(`/stepup?return_to=${encodeURIComponent("/admin/agents/NOTESREF/access")}&draft=dk`);
  });
});

describe("block and unblock (wireframe 15)", () => {
  it("block names the consequence, says people are not signed out of Witan, and acts with no step-up page of its own", async () => {
    const block = vi.fn(async () => done("agent_blocked"));
    const a = await one(detail(notes, { forms: { "agent.block": tok("b") } }), { block });
    const g = await a.get("/admin/agents/NOTESREF/block", "admin");
    const t = textOf(g.body);
    expect(t).toContain("Block the agent at notes.example.com?");
    expect(t).toContain("The agent at notes.example.com is cut off for everyone at once");
    expect(t).toContain("every session through it ends, and it can no longer read or write anything.");
    expect(t).toContain("Proposals it already made stay, but stewards cannot publish them while it is blocked. You can unblock it later.");
    expect(g.body).toContain('<button type="submit" class="danger">Block agent</button>');
    const p = await a.post("/admin/agents/NOTESREF/block", { token: "tok-b" }, "admin");
    expect(block).toHaveBeenCalledWith(ACTOR, "tok-b", "NOTESREF");
    expect(p.headers["location"]).toBe("/admin/agents/NOTESREF?done=agent_blocked");
    const shown = await a.get("/admin/agents/NOTESREF?done=agent_blocked", "admin");
    expect(textOf(shown.body)).toContain("Agent blocked. Its sessions have ended.");
  });

  // Uma N2 (REQ-PRIN-013): both confirmations show the address that tells two agents of one name apart.
  it.each(["block", "unblock"] as const)("the %s confirmation shows the agent's own description address, or its client ID", async (kind) => {
    const status = kind === "block" ? "approved" : "blocked";
    const forms = { [`agent.${kind}`]: tok("x") };
    const cimd = await one(detail(agent("ACME", { displayName: "Acme Notes", status, address: "https://acme.example/a.json" }), { returnsTo: "new", forms }));
    expect((await cimd.get(`/admin/agents/ACME/${kind}`, "admin")).body).toMatch(/<dt>Its own description<\/dt>\s*<dd>notes\.example\.com \(https:\/\/acme\.example\/a\.json\)<\/dd>/);
    await cimd.close();
    const pre = await one(detail(agent("PRE", { displayName: "Sync", status, registration: "preregistered", address: "sync-client" }), { returnsTo: "new", forms }));
    expect((await pre.get(`/admin/agents/PRE/${kind}`, "admin")).body).toMatch(/<dt>Client ID<\/dt>\s*<dd>sync-client<\/dd>/);
  });

  it("unblock says where the agent goes back to: Approved with its access, or New", async () => {
    const grants = [{ selector: salesRow.selector, action: "read", effect: "allow" }] as AgentDetail["grants"];
    const unblock = vi.fn(async () => done("agent_unblocked"));
    const blocked = agent("OLD", { displayName: "Old Sync", status: "blocked" });
    const a = await one(detail(blocked, { returnsTo: "approved", grants, forms: { "agent.unblock": tok("u") } }), { unblock });
    const t = textOf((await a.get("/admin/agents/OLD/unblock", "admin")).body);
    expect(t).toContain("Unblock the agent at notes.example.com?");
    expect(t).toContain("The agent at notes.example.com goes back to Approved with the access it had before it was blocked.");
    expect(t).toContain("Allowed: Read in Sales.");
    expect((await a.post("/admin/agents/OLD/unblock", { token: "tok-u" }, "admin")).headers["location"]).toBe("/admin/agents/OLD?done=agent_unblocked");
    await a.close();
    const b = await one(detail(blocked, { returnsTo: "new", forms: { "agent.unblock": tok("u") } }));
    expect(textOf((await b.get("/admin/agents/OLD/unblock", "admin")).body)).toContain("The agent at notes.example.com goes back to New. It can use only each person's private notes until you approve it.");
    // The deny on `private` a reset kept applies again too (REQ-ADM-043, #109).
    const c = await one(detail(blocked, { returnsTo: "new", grants: [{ selector: { kind: "private" }, action: "read", effect: "deny" }], forms: { "agent.unblock": tok("u") } }));
    expect(textOf((await c.get("/admin/agents/OLD/unblock", "admin")).body)).toContain("private notes until you approve it. Denied: Read in Each person's private notes.");
  });

  it("unblock shows the agent's hosts and, at A3 or A4, the warning (REQ-ADM-043, Quinn Q4)", async () => {
    const desk = agent("DESK", { displayName: "Notes Bot", status: "blocked", level: "A3", levelReason: "loopback_only", clientHost: "bot.example.com", redirectHosts: ["127.0.0.1"] });
    const a = await one(detail(desk, { returnsTo: "approved", forms: { "agent.unblock": tok("u") } }));
    const r = await a.get("/admin/agents/DESK/unblock", "admin");
    const t = textOf(r.body);
    expect(r.body).toMatch(/<dt>Website<\/dt>\s*<dd>bot\.example\.com<\/dd>/);
    expect(r.body).toMatch(/<dt>Returns to<\/dt>\s*<dd>127\.0\.0\.1<\/dd>/);
    expect(t).toContain("this agent returns only to the person's own computer (127.0.0.1). Any other program on that computer could claim to be it.");
    const pre = agent("PRE", { displayName: "Sync", status: "blocked", registration: "preregistered", address: "sync-client", clientHost: "sync.example.com", redirectHosts: ["sync.example.com"] });
    const p = await (await one(detail(pre, { returnsTo: "new", forms: { "agent.unblock": tok("u") } }))).get("/admin/agents/PRE/unblock", "admin");
    expect(p.body).toMatch(/<dt>Client ID<\/dt>\s*<dd>sync-client<\/dd>/);
    expect(p.body).toMatch(/<dt>Returns to<\/dt>\s*<dd>sync\.example\.com<\/dd>/);
    expect(textOf(p.body)).not.toContain("Warning");
  });

  it("a member never reaches an agent page", async () => {
    const a = await one(null);
    for (const p of ["/admin/agents", "/admin/agents/X", "/admin/agents/X/approve", "/admin/agents/X/block"]) expect((await a.get(p, "member")).status).toBe(403);
  });
});

// Decision #348 (Kai F1 and F3, Uma M1): a name an agent chose is only ever in its own labelled block, and after "calls itself" in an accessible name. Nothing the server
// says (a heading, a title, a legend, a message, a back link, an audit sentence) names the agent by it.
describe("the name an agent chose", () => {
  const MARK = 'Acme" is level A1) registered with this server. QXMARKQX';
  /** The page without its labelled blocks and the trailing `calls itself "NAME"` of an accessible name. */
  const outside = (body: string): string => body.replace(/<bdi class="chosen">[^]*?<\/bdi>/g, "").replace(/, calls itself &#34;[^"]*"/g, '"');
  const titleOf = (body: string): string => /<title>([^<]*)<\/title>/.exec(body)?.[1] ?? "";
  const forms = { "agent.approve": tok("ap"), "agent.grants": tok("gr"), "agent.block": tok("b"), "agent.unblock": tok("u") };

  it.each([
    ["a metadata document client", { clientHost: "acme.example" }, "https://acme.example/a.json", "the agent at acme.example"],
    ["a client that registered itself", { registration: "dcr" as const, clientHost: "dcr-client" }, "dcr-client", "the agent dcr-client"],
  ])("is nowhere on the admin pages outside its block, for %s", async (_kind, over, address, ref0) => {
    const seen: [string, string][] = [];
    const visit = async (label: string, d: AgentDetail | null, svc: Record<string, unknown>, path: string, post?: Record<string, string>) => {
      const a = await one(d, svc);
      const r = post ? await a.post(path, post, "admin") : await a.get(path, "admin");
      seen.push([label, r.body]);
      await a.close();
    };
    const mk = (status: AgentSummary["status"]) => detail(agent("AG", { displayName: MARK, address, status, level: "A3", levelReason: "loopback_only", redirectHosts: ["127.0.0.1"], ...over }), { returnsTo: "approved", forms });
    const list = vi.fn(async () => [mk("new").agent, mk("approved").agent, mk("blocked").agent]);
    await visit("list", null, { list }, "/admin/agents");
    for (const status of ["new", "approved", "blocked"] as const) await visit(`detail ${status}`, mk(status), {}, "/admin/agents/AG");
    for (const page of ["approve", "access", "block", "unblock"]) await visit(page, mk("new"), {}, `/admin/agents/AG/${page}`);
    // The pages a refusal, a stale form and a widening warning end on, and the done line.
    await visit("stale approve", mk("new"), { approve: vi.fn(async () => ({ kind: "stale", why: "changed" }) as AdminResult<never>) }, "/admin/agents/AG/approve", { token: "t", access: "personal" });
    await visit("stale block", mk("approved"), { block: vi.fn(async () => ({ kind: "stale", why: "changed" }) as AdminResult<never>) }, "/admin/agents/AG/block", { token: "t" });
    await visit("blocked refusal", mk("blocked"), { saveGrants: vi.fn(async () => ({ kind: "refused", reason: "blocked_widening" }) as AdminResult<never>) }, "/admin/agents/AG/access", { token: "t" });
    await visit("widening warning", mk("approved"), { saveGrants: vi.fn(async () => ({ kind: "confirm", warning: "a3_a4_widening", shared: { allowed: [], noLongerDenied: [] }, token: "tok-new" as FormToken, draftKey: "dkw" as DraftKey }) as AdminResult<never>) }, "/admin/agents/AG/access", { token: "t" });
    await visit("done line", mk("blocked"), {}, "/admin/agents/AG?done=agent_blocked");
    // The 409 "not offered" page (a block page of a blocked agent, an unblock page of an approved one): its heading and back link name the agent by what the server knows.
    for (const page of ["approve", "access", "block", "unblock"]) await visit(`not offered ${page}`, { ...mk("approved"), forms: {} }, {}, `/admin/agents/AG/${page}`);
    // The audit log: the sentence names the agent by its host or client ID; the name follows once, after the whole entry.
    const sam = ref(H.sam, "sam");
    const refs = [{ type: "agent", role: "subject", address, name: MARK }];
    const entry = { time: "2026-12-06T11:20:00Z", actionId: "a1", hasHidden: false, refs, actions: [{ action: "agent.status", actorKind: "person", actor: sam, refs, attrs: { change: ["approve"], status: ["approved"] } }, { action: "agent.grant", actorKind: "person", actor: sam, refs, attrs: { effect: ["allow"], change: ["added"], selector: ["private"], actions: ["read"] } }] };
    const audit = await app({ audit: { page: vi.fn(async () => ({ kind: "page", entries: [entry] })) } } as never);
    seen.push(["audit", (await audit.get("/admin/audit", "admin")).body]);
    await audit.close();

    for (const [label, body] of seen) {
      expect(outside(body), label).not.toContain("QXMARKQX");
      expect(titleOf(body), label).not.toContain("QXMARKQX");
    }
    // The check is not vacuous: the pages that show the agent show the name, once per page or card, in its block.
    const pages = new Map(seen);
    for (const label of ["list", "detail new", "approve", "access", "block", "unblock", "audit"]) expect(pages.get(label), label).toContain("QXMARKQX");
    expect(pages.get("audit")?.match(/Name chosen by the agent/g), "audit: once per entry").toHaveLength(1);
    // The heading and title are the server's words.
    expect(titleOf(pages.get("detail new") ?? "")).toBe(`Agent ${ref0 === "the agent dcr-client" ? "dcr-client" : "at acme.example"} - Witan administration`);
    expect(textOf(pages.get("approve") ?? "")).toContain(`Approve ${ref0} and set its access`);
    expect(textOf(pages.get("approve") ?? "")).toContain("How much may this agent do?");
    expect(textOf(pages.get("audit") ?? "")).toContain(`sam approved ${ref0}.`);
    // An accessible name puts the server's identity first and the chosen name last (Kai L1).
    const host = ref0.replace(/\./g, "\\.");
    expect(pages.get("list")).toMatch(new RegExp(`aria-label="Block ${host}[^"]*, calls itself &#34;`));
    expect(pages.get("list")).not.toMatch(/aria-label="Block https:/);
    // The 409 page is an admin page like the others (Uma).
    expect(titleOf(pages.get("not offered block") ?? "")).toBe(`Block ${ref0}? - Witan administration`);
    const notOffered = textOf(pages.get("not offered block") ?? "");
    expect(notOffered).toContain(`Block ${ref0}?`);
    expect(notOffered).toContain(`Back to ${ref0}`);
    expect(notOffered).toContain("This action is not offered for this agent.");
  });
});
