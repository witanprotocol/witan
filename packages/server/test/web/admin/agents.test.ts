// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Task 18: the agent pages and the access matrix (wireframes 12 to 15; REQ-ADM-040 to 043, REQ-AUTHZ-044; Uma 14.1, Kai I8). Against in-memory fakes of AdminServices.
import { readFileSync } from "node:fs";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { AdminResult, AgentDetail, AgentSummary, FormToken } from "../../../src/admin/api.js";
import { grantId, startBasis } from "../../../src/admin/prefill.js";
import { registerAdmin } from "../../../src/web/admin/index.js";
import { agent, agentDetail, hiddenOf, scope, tok } from "./fixtures.js";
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
    expect(t).toContain("Calls itself: Notes Assistant (name chosen by the agent)");
    expect(t).toContain("Website notes.example.com");
    // The document address tells two agents of one host apart (Uma M1).
    expect(t).toContain("Its own description https://notes.example.com/client.json");
    expect(t).toContain("Returns to notes.example.com");
    expect(t).toContain("A2: its identity is tied to its own website");
    expect(r.body.indexOf("New (1)")).toBeLessThan(r.body.indexOf("Approved (1)"));
  });

  it("buttons are named per agent, and each agent page is reached by the entry reference only", async () => {
    const a = await list([notes, agent("MAILREF", { displayName: "Mail Sorter", status: "approved" }), agent("OLDREF", { displayName: "Old Sync", status: "blocked" })]);
    const r = await a.get("/admin/agents", "admin");
    expect(r.body).toContain('aria-label="Approve and set access: Notes Assistant, name chosen by the agent, https://notes.example.com/client.json"');
    expect(r.body).toContain('aria-label="Block Notes Assistant, name chosen by the agent, https://notes.example.com/client.json"');
    expect(r.body).toContain('aria-label="Change access: Mail Sorter, name chosen by the agent, https://notes.example.com/client.json"');
    expect(r.body).toContain('aria-label="Unblock Old Sync, name chosen by the agent, https://notes.example.com/client.json"');
    expect(r.body).toContain('href="/admin/agents/NOTESREF/approve"');
    expect(r.body).toContain('href="/admin/agents/OLDREF/unblock"');
  });

  it("each of the four A3 and A4 reasons is its own warning, with the hosts as text", async () => {
    const a = await list([
      agent("R1", { displayName: "Desk Helper", level: "A3", levelReason: "loopback_only", redirectHosts: ["127.0.0.1"] }),
      agent("R2", { displayName: "Team Writer", level: "A4", levelReason: "redirect_other_origin", clientHost: "writer.example.com", redirectHosts: ["writer.example.com:8443"] }),
      agent("R3", { displayName: "Both", level: "A4", levelReason: "loopback_and_other", redirectHosts: ["127.0.0.1", "app.example.com"] }),
      agent("R4", { displayName: "Self", level: "A4", levelReason: "dynamic_registration" }),
    ]);
    const t = textOf((await a.get("/admin/agents", "admin")).body);
    expect(t).toContain("Warning: this agent returns only to the person's own computer (127.0.0.1). Any other program on that computer could claim to be it.");
    expect(t).toContain("Warning: this agent sends people back to writer.example.com:8443, which is not where it published its description (writer.example.com). Witan cannot tell whether that address belongs to the same app.");
    expect(t).toContain("Warning: this agent returns both to the person's own computer and to a website.");
    expect(t).toContain("Warning: this agent registered itself with Witan. Nobody has checked its name or website.");
  });

  it("a reset agent says it changed how it signs in and links to what changed; an agent with no name is labelled by its document address", async () => {
    const a = await list([agent("R1", { displayName: "Team Writer", reset: true }), agent("R2", { clientHost: "noname.example.org", address: "https://noname.example.org/agent.json" })]);
    const r = await a.get("/admin/agents", "admin");
    expect(textOf(r.body)).toContain("It changed how it signs in, so it was set back to New and its access was removed.");
    expect(r.body).toContain('href="/admin/agents/R1"');
    expect(textOf(r.body)).toContain("It gave no name");
    expect(r.body).toContain('aria-label="Block https://noname.example.org/agent.json"');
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
    expect(t).toContain("Published its own description at https://writer.example.com/client.json");
    expect(r.body).not.toMatch(/href="https:\/\/writer/);
    // Never in an href, src or action attribute (REQ-ADM-002 item 4); the accessible names carry it as text (Uma M1).
    expect(r.body.match(/\s(?:href|src|action)="[^"]*client\.json[^"]*"/)?.[0]).toBeUndefined();
    expect(t).toContain("Team Writer (name chosen by the agent) Identity");
    expect(t).toContain("Warning: this agent sends people back to writer.example.com:8443");
    // The page does not link to itself (Ivy).
    expect(r.body).not.toContain('href="/admin/agents/TW"');
  });

  // Uma N1: a client an administrator registered with its name is not labelled as naming itself, on the list, the page or a button.
  it("a pre-registered client's name is the one given when it was registered, never one the agent chose", async () => {
    const desk = agent("DESK", { displayName: "Desk helper", registration: "preregistered", address: "desk-01", clientHost: "desk.example.com" });
    const a = await one(detail(desk, { registration: "preregistered", forms: { "agent.block": tok("b") } }), { list: vi.fn(async () => [desk]) });
    const page = await a.get("/admin/agents/DESK", "admin");
    expect(textOf(page.body)).toContain("(given when it was registered)");
    expect(page.body).not.toContain("chosen by the agent");
    const list = await a.get("/admin/agents", "admin");
    expect(textOf(list.body)).toContain("Name: Desk helper (given when it was registered)");
    expect(list.body).not.toContain("chosen by the agent");
    expect(list.body).not.toContain("Calls itself");
  });

  it("a reset entry shows the Before and Now table with hosts as text, the earlier access as words, and approve and block", async () => {
    const earlier = [{ selector: salesRow.selector, action: "read", effect: "allow" }, { selector: salesRow.selector, action: "propose", effect: "allow" }] as AgentDetail["earlierGrants"];
    const a = await one(detail(agent("TW", { displayName: "Team Writer", reset: true }), { method: "none", before: { method: "private_key_jwt", redirectHosts: ["writer.example.com"] }, now: { method: "none", redirectHosts: ["writer.example.com:8443"] }, earlierGrants: earlier }));
    const r = await a.get("/admin/agents/TW", "admin");
    const t = textOf(r.body);
    expect(t).toContain("Before Now");
    expect(t).toContain("Sign-in method Proves its identity with a key Public app, no secret");
    expect(t).toContain("Returns to writer.example.com writer.example.com:8443");
    expect(t).toContain("Because of this, it was set back to New and its access was removed.");
    expect(t).toContain("Read in Sales");
    expect(t).toContain("Propose for sharing in Sales");
    expect(t).toContain("New. It can use only each person's private notes.");
    expect(r.body).toContain("/approve");
    expect(r.body).toContain("/block");
  });

  it("an approved agent shows its access in words; a blocked one says it is blocked, narrows what can be changed, and offers Unblock and Change access", async () => {
    const grants = [{ selector: salesRow.selector, action: "read", effect: "allow" }, { selector: { kind: "private" }, action: "delete", effect: "deny" }] as AgentDetail["grants"];
    const approved = await one(detail(agent("A1", { displayName: "Mail Sorter", status: "approved" }), { grants, forms: { "agent.grants": tok("g"), "agent.block": tok("b") } }));
    const t = textOf((await approved.get("/admin/agents/A1", "admin")).body);
    expect(t).toContain("Allowed: Read in Sales.");
    expect(t).toContain("Denied: Delete in Each person's private notes.");
    await approved.close();
    const blocked = await one(detail(agent("A2", { displayName: "Old Sync", status: "blocked" }), { forms: { "agent.unblock": tok("u"), "agent.grants": tok("g") } }));
    const b = await blocked.get("/admin/agents/A2", "admin");
    const bt = textOf(b.body);
    expect(bt).toContain("Blocked. Its sessions were ended. It cannot read or write anything.");
    expect(bt).toContain("While Old Sync is blocked you can only remove access or add a Deny. Unblock it to give it more.");
    expect(b.body).toContain("/unblock");
    expect(b.body).toContain("/access");
  });

  it("changed while looking: the page with a focused box naming the agent", async () => {
    const a = await one(detail(notes, { forms: { "agent.approve": tok("ap") } }), { approve: vi.fn(async () => ({ kind: "stale", why: "changed" }) as AdminResult<never>) });
    const r = await a.post("/admin/agents/NOTESREF/approve", { token: "t", access: "personal" }, "admin");
    expect(r.status).toBe(409);
    expect(textOf(r.body)).toContain("Notes Assistant changed while you were looking at it. Nothing was changed.");
    expect(r.body).toMatch(/id="focus-box"/);
  });

  it("an unknown entry is not found", async () => {
    const a = await one(null);
    expect((await a.get("/admin/agents/NOPE", "admin")).status).toBe(404);
  });
});

describe("approve and the access matrix (wireframe 14)", () => {
  const approveDetail = (a = notes, over: Partial<AgentDetail> = {}) => detail(a, { forms: { "agent.approve": tok("ap"), "agent.grants": tok("gr") }, ...over });
  /** The basis of a step-up draft kept from a form bound to this state (REQ-ADM-005 item 6). */
  const basisOf = (x: AgentDetail): string[] => startBasis(x.generation, x.earlierGrants.map(grantId));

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
    expect(textOf(r.body)).toContain("The cells for each person's private notes start at Allow for reading, writing and deleting, as a new agent has them, unless the agent already had a setting for one.");
    expect(textOf(r.body), "no earlier deny, so no sentence about Not set").not.toContain("select Deny to withhold it");
    // The same under every option: the page does not hide the prefill under "Personal notes only" or the preset.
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
    expect(textOf(rb.body), "the page says why the cell is at Not set and how to withhold it").toContain("A cell the agent was denied before starts at Not set. Under the two options above, a cell left at Not set is still given Allow, so select Deny to withhold it.");
    await b.close();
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
    await a.post("/admin/agents/TW/approve", { token: "t", access: "choose", "ga__s-SCOPESALES.read.deny": "1" }, "admin");
    expect(approve).toHaveBeenLastCalledWith(ACTOR, "t", "TW", { access: "choose", cells: [], giveAgain: earlier });
  });

  it("the three ways to approve: personal only, the preset, or the table; the preset is aria-disabled with its reason for an A3 or A4 agent", async () => {
    const a = await one(approveDetail());
    const r = await a.get("/admin/agents/NOTESREF/approve", "admin");
    const t = textOf(r.body);
    expect(t).toContain("How much may Notes Assistant do?");
    expect(t).toContain("Personal notes only");
    expect(t).toContain("Read, propose and propose corrections in every shared scope the person belongs to");
    expect(t).toContain("Choose scopes and actions");
    expect(r.body).not.toMatch(/value="preset"[^>]*aria-disabled/);
    await a.close();
    const b = await one(approveDetail(agent("D1", { displayName: "Desk Helper", level: "A3", levelReason: "loopback_only" }), { presetAllowed: false }));
    const rb = await b.get("/admin/agents/D1/approve", "admin");
    expect(rb.body).toMatch(/value="preset"[^>]*aria-disabled="true"/);
    expect(textOf(rb.body)).toContain("Not available for this agent, because its identity is not checked well enough. Choose specific scopes below.");
    expect(textOf(rb.body)).toContain("Warning: this agent returns only to the person's own computer");
  });

  it("after a reset the earlier grants are unticked 'Give again' choices inside the approve form", async () => {
    const earlier = [{ selector: salesRow.selector, action: "read", effect: "allow" }, { selector: salesRow.selector, action: "propose", effect: "allow" }] as AgentDetail["earlierGrants"];
    const approve = vi.fn(async () => done("agent_approved"));
    const a = await one(approveDetail(agent("TW", { displayName: "Team Writer", reset: true }), { earlierGrants: earlier }), { approve });
    const r = await a.get("/admin/agents/TW/approve", "admin");
    expect(textOf(r.body)).toContain("Give again: Read in Sales");
    expect(textOf(r.body)).toContain("Give again: Propose for sharing in Sales");
    expect(r.body).not.toMatch(/name="ga__s-SCOPESALES.read.allow"[^>]*checked/);
    const p = await a.post("/admin/agents/TW/approve", { token: "tok-ap", access: "personal", "ga__s-SCOPESALES.propose.allow": "1" }, "admin");
    expect(approve).toHaveBeenCalledWith(ACTOR, "tok-ap", "TW", { access: "personal", cells: [], giveAgain: [earlier[1]] });
    expect(p.headers["location"]).toBe("/admin/agents/TW?done=agent_approved");
  });

  it("the posted choice decides what is sent: the option named and every cell that applies go along under every option; no option is one by one; an unknown option is refused before the server is asked", async () => {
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
    await a.post("/admin/agents/NOTESREF/approve", { token: "t", access: "choose", "c__s-SCOPESALES.read": "allow", "c__s-SCOPESALES.delete": "deny", "c__s-SCOPESALES.write_private": "allow", "c__s-OTHER.read": "allow", "c__private.propose": "allow", "c__private.read": "weird" }, "admin");
    expect(lastInput().access).toBe("choose");
    expect(lastInput().cells).toEqual([
      { selector: salesRow.selector, action: "read", effect: "allow" },
      { selector: salesRow.selector, action: "delete", effect: "deny" },
    ]);
    // A submission that names no option is one by one.
    await a.post("/admin/agents/NOTESREF/approve", { token: "t", "c__private.read": "allow" }, "admin");
    expect(lastInput().access).toBe("choose");
    // An option the page does not offer is refused with nothing written: the server is not asked.
    const calls = approve.mock.calls.length;
    for (const access of ["everything", "", "Choose"]) {
      const r = await a.post("/admin/agents/NOTESREF/approve", { token: "t", access, "c__private.read": "allow" }, "admin");
      expect(r.status).toBe(409);
      expect(textOf(r.body)).toContain("That way of setting access is not offered");
    }
    expect(approve.mock.calls.length).toBe(calls);
  });

  it("the preset refused for an A3 or A4 agent is its page, and a blocked agent cannot be widened", async () => {
    const a = await one(approveDetail(), { approve: vi.fn(async () => ({ kind: "refused", reason: "preset_not_allowed" }) as AdminResult<never>) });
    const r = await a.post("/admin/agents/NOTESREF/approve", { token: "t", access: "preset" }, "admin");
    expect(textOf(r.body)).toContain("This agent's identity is not checked well enough for that option. Choose specific scopes instead. Nothing was changed.");
    await a.close();
    const b = await one(approveDetail(), { saveGrants: vi.fn(async () => ({ kind: "refused", reason: "blocked_widening" }) as AdminResult<never>) });
    const rb = await b.post("/admin/agents/NOTESREF/access", { token: "t" }, "admin");
    expect(textOf(rb.body)).toContain("Notes Assistant is blocked. Unblock it before you give it more access. Nothing was changed.");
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

  it("the A3 and A4 widening warning page carries every posted choice and the new token, and says the agent's reason", async () => {
    const desk = agent("D1", { displayName: "Desk Helper", level: "A3", levelReason: "loopback_only", redirectHosts: ["127.0.0.1"] });
    const save = vi.fn(async () => ({ kind: "confirm", warning: "a3_a4_widening", token: "tok-new" as FormToken }) as AdminResult<never>);
    const a = await one(approveDetail(desk), { saveGrants: save });
    const r = await a.post("/admin/agents/D1/access", { token: "tok-gr", "c__org.read": "allow", "c__s-SCOPESALES.delete": "deny" }, "admin");
    const t = textOf(r.body);
    expect(t).toContain("Give Desk Helper access to every shared scope?");
    expect(t).toContain("Warning: this agent returns only to the person's own computer (127.0.0.1).");
    expect(t).toContain("Anything it reads there, any other program that claims to be it can read too.");
    expect(t).toContain("Save access");
    expect(t).toContain("Go back and change it");
    expect(hiddenOf(r.body, "/admin/agents/D1/access", "token")).toBe("tok-new");
    expect(hiddenOf(r.body, "/admin/agents/D1/access", "c__org.read")).toBe("allow");
    expect(hiddenOf(r.body, "/admin/agents/D1/access", "c__s-SCOPESALES.delete")).toBe("deny");
  });

  it("change access for an approved agent is the same table with Save access and the note on what saves at once", async () => {
    const a = await one(approveDetail(agent("A1", { displayName: "Mail Sorter", status: "approved" })));
    const r = await a.get("/admin/agents/A1/access", "admin");
    expect(textOf(r.body)).toContain("Change the access of Mail Sorter");
    expect(textOf(r.body)).toContain("Removing access and adding a Deny save straight away. Giving more access asks you to confirm it is you.");
    expect(r.body).toContain(">Save access<");
    expect(r.body).not.toContain("How much may");
  });

  it("an action the server does not offer is said, and a post with no token is forbidden", async () => {
    const a = await one(detail(notes, { forms: {} }));
    const r = await a.get("/admin/agents/NOTESREF/approve", "admin");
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
    const kept: Record<string, unknown> = { dkg: { cells }, dka: { access: "choose", cells, giveAgain: [earlier[1]], basis: basisOf(d) } };
    const draft = vi.fn(async (_a: unknown, k: string) => kept[k] ?? null);
    const a = await app({ agents: { detail: vi.fn(async () => d) } as never, draft: draft as never });
    const g = await a.get("/admin/agents/NOTESREF/access?draft=dkg&stepped=1", "admin");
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

  it("back from a step-up, an approval draft is not refilled when what its starting values came from changed or a kept tick is no longer offered: the page says so and shows the current state (REQ-ADM-005 item 6)", async () => {
    const payrollDeny = { selector: salesRow.selector, action: "read", effect: "deny" } as AgentDetail["earlierGrants"][number];
    const privateDeny = { selector: { kind: "private" }, action: "read", effect: "deny" } as AgentDetail["earlierGrants"][number];
    const groupsRead = { selector: { kind: "groups" as const }, action: "read" as const, effect: "allow" as const };
    const now = approveDetail(notes, { earlierGrants: [] });
    const kept: Record<string, unknown> = {
      // A: a ticked earlier deny that expired during the step-up.
      a: { access: "choose", cells: [groupsRead], giveAgain: [payrollDeny], basis: basisOf(approveDetail(notes, { earlierGrants: [payrollDeny] })) },
      // B: personal notes left at Not set under an earlier deny that expired during the step-up; the draft holds no cell for it.
      b: { access: "personal", cells: [], giveAgain: [], basis: basisOf(approveDetail(notes, { earlierGrants: [privateDeny] })) },
      // A stored grant changed since the form was shown, or the agent was reset with no grant and no earlier grant to change (R2-A): the generation moved.
      c: { access: "choose", cells: [groupsRead], giveAgain: [], basis: basisOf(approveDetail(notes, { generation: 6 })) },
      // The state is the same, but a kept tick names a grant the page does not offer.
      d: { access: "choose", cells: [groupsRead], giveAgain: [payrollDeny], basis: basisOf(now) },
      // A draft with no binding, and one kept from a token with none (an older form): the basis names no generation.
      e: { access: "choose", cells: [groupsRead], giveAgain: [] },
      f: { access: "choose", cells: [groupsRead], giveAgain: [], basis: [] },
    };
    const a = await app({ agents: { detail: vi.fn(async () => now) } as never, draft: vi.fn(async (_a: unknown, k: string) => kept[k] ?? null) as never });
    for (const k of ["a", "b", "c", "d", "e", "f"]) {
      const r = await a.get(`/admin/agents/NOTESREF/approve?draft=${k}&stepped=1`, "admin");
      const t = textOf(r.body);
      expect(t, k).toContain("Notes Assistant changed while you were looking at it.");
      expect(t, k).not.toContain("You confirmed it is you");
      // Nothing of the draft is shown: the option and every cell are as the current state starts them.
      expect(r.body, k).toMatch(/id="access"[^>]*checked/);
      expect(r.body, k).toMatch(/name="c__groups\.read"[^>]*>[\s\S]*?<option value="unset" selected>/);
      expect(r.body, k).toMatch(/name="c__private\.read"[^>]*>[\s\S]*?<option value="allow" selected>/);
      expect(r.body, k).not.toContain("ga__");
    }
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
    expect(t).toContain("Block Notes Assistant?");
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
    expect((await cimd.get(`/admin/agents/ACME/${kind}`, "admin")).body).toMatch(/<dt>Its own description<\/dt>\s*<dd>https:\/\/acme\.example\/a\.json<\/dd>/);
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
    expect(t).toContain("Unblock Old Sync?");
    expect(t).toContain("Old Sync goes back to Approved with the access it had before it was blocked.");
    expect(t).toContain("Allowed: Read in Sales.");
    expect((await a.post("/admin/agents/OLD/unblock", { token: "tok-u" }, "admin")).headers["location"]).toBe("/admin/agents/OLD?done=agent_unblocked");
    await a.close();
    const b = await one(detail(blocked, { returnsTo: "new", forms: { "agent.unblock": tok("u") } }));
    expect(textOf((await b.get("/admin/agents/OLD/unblock", "admin")).body)).toContain("Old Sync goes back to New. It can use only each person's private notes until you approve it.");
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
