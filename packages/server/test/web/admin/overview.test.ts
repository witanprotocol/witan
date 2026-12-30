// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Task 15: the overview (wireframes 00, 01, 22; REQ-ADM-006, 007, 016; Uma section 4, I10). Against in-memory fakes of AdminServices.
import { afterEach, describe, expect, it, vi } from "vitest";
import type { Overview, OverviewEntry } from "../../../src/admin/api.js";
import { registerAdmin } from "../../../src/web/admin/index.js";
import { H, ref, scope, unreadable } from "./fixtures.js";
import { makeApp, textOf, type Harness } from "./harness.js";

let h: Harness | undefined;
afterEach(async () => void (await h?.close()));

async function overview(o: Overview): Promise<{ body: string; text: string }> {
  h = await makeApp(registerAdmin, { overview: vi.fn(async () => o) });
  const r = await h.get("/admin", "admin");
  expect(r.status).toBe(200);
  return { body: r.body, text: textOf(r.body) };
}

describe("overview", () => {
  it("empty: says nothing needs attention and offers the shortcuts", async () => {
    const { text, body } = await overview({ entries: [] });
    expect(text).toContain("Nothing needs your attention.");
    for (const label of ["Create an account", "Review agents", "Create a scope"]) expect(text).toContain(label);
    expect(body).toContain('href="/admin/accounts/new"');
  });

  it("fresh install: the checklist marks each step Done or Not done yet in text", async () => {
    const { text } = await overview({ entries: [], checklist: [{ step: "own_factor", done: true }, { step: "accounts", done: false }, { step: "second_admin", done: false }, { step: "groups_scopes", done: false }, { step: "agents", done: false }] });
    expect(text).toContain("Add a second factor to your own account Done");
    expect(text).toContain("Create accounts for your colleagues Not done yet");
    expect(text).toContain("once a colleague has set up their account");
  });

  it("entries 1, 5, 6, 7 and 10 read in singular and plural", async () => {
    const one = await overview({ entries: [{ kind: "unseen_alerts", count: 1 }, { kind: "new_agents", count: 1 }, { kind: "reset_agents", count: 1 }, { kind: "no_steward_pending", scope: scope("s1", "Sales"), count: 1 }] });
    expect(one.text).toContain("1 integrity alert you have not seen.");
    expect(one.text).toContain("1 new agent is waiting for review.");
    expect(one.text).toContain("1 agent changed how it signs in");
    expect(one.text).toContain("Sales has 1 proposal waiting and no steward who can approve them.");
    const many = await overview({ entries: [{ kind: "unseen_alerts", count: 3 }, { kind: "new_agents", count: 2 }, { kind: "reset_agents", count: 4 }, { kind: "no_steward_pending", scope: scope("s1", "Sales"), count: 3 }] });
    expect(many.text).toContain("3 integrity alerts you have not seen.");
    expect(many.text).toContain("2 new agents are waiting for review.");
    expect(many.text).toContain("4 agents changed how it signs in");
    expect(many.text).toContain("Sales has 3 proposals waiting");
  });

  it("entry 9 (no email channel, a MUST) reads in plain words and links 'What this means' to Settings, with no 'out-of-band' (Uma R2-1)", async () => {
    const { text, body } = await overview({ entries: [{ kind: "no_channel" }] });
    expect(text).toContain("Security notices reach people only when they next sign in. No email channel is set up.");
    expect(body).toContain('<a href="/admin/settings">What this means</a>');
    expect(text.toLowerCase()).not.toContain("out-of-band");
  });

  it("entries come in Uma's order whatever order the service returns them in", async () => {
    const entries: OverviewEntry[] = [{ kind: "window_pending", hours: 4, at: "2026-12-07T02:00:00Z" }, { kind: "new_agents", count: 2 }, { kind: "unseen_alerts", count: 1 }, { kind: "no_channel" }];
    const { text } = await overview({ entries });
    const at = (s: string): number => text.indexOf(s);
    expect(at("integrity alert")).toBeLessThan(at("new agents"));
    expect(at("new agents")).toBeLessThan(at("No email channel"));
    expect(at("No email channel")).toBeLessThan(at("observation window"));
    expect(text).toContain("The observation window changes to 4 hours on 7 December 2026 at 02:00 UTC.");
  });

  it("agents reset under REQ-PRIN-022 are listed apart from new agents; both link to the agents page", async () => {
    const { text, body } = await overview({ entries: [{ kind: "new_agents", count: 2 }, { kind: "reset_agents", count: 1 }] });
    expect(text).toContain("2 new agents are waiting");
    expect(text).toContain("1 agent changed how it signs in, so it was set back to New and its access was removed.");
    expect(body.match(/href="\/admin\/agents"/g)?.length).toBeGreaterThanOrEqual(2);
  });

  it("an account that cannot be opened is named by its reference and links to its page; no name is shown", async () => {
    const { text, body } = await overview({ entries: [{ kind: "unreadable_account", handle: H.ghost }, { kind: "no_factor", account: unreadable(H.ghost), role: "admin" }] });
    expect(text).toContain("An account cannot be opened (reference GHOS T9QX");
    expect(text).toContain("Restoring from a backup is the way back.");
    expect(body).toContain(`href="/admin/accounts/${H.ghost}"`);
  });

  it("entry 11 shows the operator-command sentence only when the command exists (Uma N3)", async () => {
    const without = await overview({ entries: [{ kind: "sole_admin", operatorCommand: false }] });
    expect(without.text).toContain("You are the only administrator.");
    expect(without.text).not.toContain("with a command");
    const withCmd = await overview({ entries: [{ kind: "sole_admin", operatorCommand: true }] });
    expect(withCmd.text).toContain("the person who runs the server can remove them with a command");
  });

  it("the account entries (8, 12, 13, 14) name the account and link to it", async () => {
    const { text, body } = await overview({ entries: [
      { kind: "no_factor", account: ref(H.carol, "carol"), role: "steward" },
      { kind: "password_disabled", account: ref(H.erin, "erin") },
      { kind: "failures", account: ref(H.carol, "carol"), count: 12 },
      { kind: "setup_code_ended", account: ref(H.erin, "erin") },
      { kind: "no_factor", account: ref(H.erin, "erin"), role: "admin" },
    ] });
    expect(text).toContain("carol is a steward but has no working second factor, so cannot approve.");
    expect(text).toContain("erin is an administrator but has no working second factor, so cannot make most changes.");
    expect(text).toContain("Password sign-in is turned off for erin, after too many wrong passwords.");
    expect(text).toContain("carol has had 12 wrong passwords in a row since the last successful sign-in.");
    expect(text).toContain("erin has not set up the account, and the setup code has ended.");
    expect(text).toContain("Make a new setup code");
    expect(body).toContain(`href="/admin/accounts/${H.carol}"`);
  });

  it("a name in an entry is text: a hostile account name or scope name never becomes markup", async () => {
    const evil = "<img src=x onerror=alert(1)>";
    const { body } = await overview({ entries: [{ kind: "no_factor", account: ref(H.carol, evil), role: "admin" }, { kind: "broken_scope", scope: scope("s1", evil) }] });
    expect(body).not.toContain("<img");
  });

  it("the 'Why is this?' anchor target exists and says why changes can be refused", async () => {
    const { body, text } = await overview({ entries: [] });
    expect(body).toContain('id="why-changes"');
    expect(text).toContain("Why can I not make changes sometimes?");
    expect(text).toContain("For 24 hours after a recovery or a reset, a new second factor cannot make those changes, so that a stolen recovery code cannot be used at once.");
    expect(text).toContain("so that a stolen session cannot lock the other administrators out.");
  });

  it("shows no version title, ID or count: an alert entry is a count of alerts and nothing else", async () => {
    const { text } = await overview({ entries: [{ kind: "unseen_alerts", count: 2 }] });
    expect(text).not.toMatch(/version|title/i);
  });
});
