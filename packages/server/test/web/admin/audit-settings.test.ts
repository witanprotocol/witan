// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Task 20: the audit log, the log check with kept chain heads, settings and signing keys (wireframes 19 to 21; REQ-AUD-051, REQ-ADM-060, 061, 070, 071; Uma Q15).
// Against in-memory fakes of AdminServices; the kept-heads script runs against a stub document.
import { readFileSync } from "node:fs";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { AdminResult, AuditEntryView, AuditPage, AuditRefView, KeyList, SettingsView, SigningKeyId } from "../../../src/admin/api.js";
import type { VerifyResult } from "../../../src/audit/schema-types.js";
import { registerAdmin } from "../../../src/web/admin/index.js";
import { ACTOR, makeApp, textOf, type Harness, type Over } from "./harness.js";
import { H, group, hiddenOf, ref, scope, tok, unreadable } from "./fixtures.js";
import { assetUrl } from "../../../src/web/assets.js";

let h: Harness | undefined;
afterEach(async () => {
  vi.unstubAllEnvs();
  await h?.close();
});
const app = async (over: Over): Promise<Harness> => (h = await makeApp(registerAdmin, over));
type ActionView = AuditEntryView["actions"][number];
type EntryOver = Partial<Omit<AuditEntryView, "actions">> & { actions?: (Omit<ActionView, "refs"> & { refs?: ActionView["refs"] })[] };
/** An action without references of its own is given the entry's, as for an entry of one record. */
const entry = ({ actions, ...over }: EntryOver = {}): AuditEntryView => {
  const refs = over.refs ?? [{ type: "person", role: "subject", account: ref(H.carol, "dave") }];
  const its = actions ?? [{ action: "account.role", actorKind: "person", actor: ref(H.sam, "sam"), attrs: { change: ["granted"] } }];
  return { time: "2026-12-06T11:20:00Z", actionId: "a1", hasHidden: false, ...over, refs, actions: its.map((a) => ({ refs, ...a })) };
};
const pageOf = (entries: AuditEntryView[], more: Partial<Extract<AuditPage, { kind: "page" }>> = {}): AuditPage => ({ kind: "page", entries, ...more });
const auditApp = (page: AuditPage | ((q: never) => AuditPage), extra: Record<string, unknown> = {}) =>
  app({ audit: { page: vi.fn(async (_a: unknown, q: unknown) => (typeof page === "function" ? page(q as never) : page)), ...extra } as never, accounts: { byHandle: vi.fn(async (_a: unknown, t: string) => (t.replace(/\s/g, "").toUpperCase() === H.carol ? H.carol : null)) } as never });

describe("audit log (wireframe 19)", () => {
  it("is one table of Time, Who and What with the plain sentences, in a page that loads the heads script", async () => {
    // #98: a server in another zone (UTC+3, where 22:30 UTC is already the next day) still writes UTC, and the filter help says so.
    vi.stubEnv("TZ", "Africa/Nairobi");
    const a = await auditApp(
      pageOf([
        entry(),
        entry({ time: "2026-12-06T22:30:00Z", actions: [{ action: "account.password_disable", actorKind: "system", attrs: {} }], refs: [{ type: "person", role: "subject", account: ref(H.erin, "erin") }] }),
        entry({ time: "2026-12-06T09:12:00Z", actions: [{ action: "factor.reset", actorKind: "person", actor: ref(H.sam, "sam"), attrs: { reason: ["factors_lost"] } }] }),
        entry({ time: "2026-12-06T03:12:00Z", actions: [{ action: "account.password_disable", actorKind: "system", attrs: {} }], refs: [{ type: "person", role: "subject", account: ref(H.erin, "erin") }] }),
        entry({ time: "2026-12-05T16:02:00Z", actions: [{ action: "factor.reset", actorKind: "local_operator", attrs: { reason: ["factors_lost"] } }], refs: [{ type: "person", role: "subject", account: ref(H.carol, "dave") }] }),
        entry({ time: "2026-12-05T15:00:00Z", actions: [{ action: "account.recovery", actorKind: "person", actor: unreadable(H.ghost), attrs: {} }], refs: [] }),
      ]),
    );
    const r = await a.get("/admin/audit", "admin");
    const t = textOf(r.body);
    expect(r.body).toContain("<caption>Audit log entries</caption>");
    expect(t).toContain("Time Who What");
    expect(t).toContain("6 December 2026 at 11:20 UTC");
    expect(t).toContain("6 December 2026 at 22:30 UTC");
    expect(t).toContain("Dates and times are in UTC.");
    expect(r.body).not.toContain("admin-time.js");
    expect(t).toContain("sam made dave an administrator.");
    expect(t).toContain("sam reset the second factors of dave (reason: lost every factor).");
    expect(t).toContain("Witan turned off password sign-in for erin after too many wrong passwords.");
    expect(t).toContain("Local operator reset the second factors of dave (reason: lost every factor).");
    expect(t).toMatch(/Unknown person \(GHOS T9QX A2BH D4TR W6YJ\) signed in with a recovery code\./);
    expect(r.body).toContain(`<script src="${assetUrl("admin-heads.js")}" defer></script>`);
  });

  it("an entry that involves anything unreadable names no scope, no count and no status; a published version never shows a title", async () => {
    const a = await auditApp(
      pageOf([
        entry({ actions: [{ action: "version.restore", actorKind: "person", actor: ref(H.carol, "dave"), attrs: { status: ["approved"] } }], refs: [], hasHidden: true, counts: { versions: 4 } }),
        entry({ actions: [{ action: "version.approve", actorKind: "person", actor: ref(H.carol, "carol"), attrs: {} }], refs: [{ type: "version", role: "subject", scope: scope("S1", "Sales") }] }),
        entry({ actions: [{ action: "version.approve", actorKind: "person", actor: ref(H.carol, "carol"), attrs: { self: ["true"] } }], refs: [{ type: "version", role: "subject", scope: scope("S1", "Sales") }] }),
        entry({ actions: [{ action: "version.declassify", actorKind: "person", actor: ref(H.carol, "carol"), attrs: { self: ["true"] } }], refs: [{ type: "version", role: "subject", scope: scope("S1", "Sales") }] }),
        entry({ actions: [{ action: "version.approve", actorKind: "person", actor: ref(H.carol, "erin"), attrs: { self: ["true"] } }], refs: [], hasHidden: true }),
      ]),
    );
    const t = textOf((await a.get("/admin/audit", "admin")).body);
    expect(t).toContain("dave restored versions or scopes you cannot see.");
    expect(t).not.toMatch(/restored[^.]*\b4\b|approved/);
    expect(t).toContain("carol published a version in Sales.");
    // REQ-WRT-014: `self` is shown on an entry that hides nothing, and left out where it would tell that the actor wrote a version the admin cannot read.
    expect(t).toContain("carol published a version in Sales, which they wrote themselves.");
    expect(t).toContain("carol declassified a version in Sales, a proposal they wrote themselves.");
    expect(t).not.toMatch(/erin[^.]*wrote/);
  });

  // A withdrawn source reads as a removed one (REQ-AUD-070): the page does not tell an admin which of the two it was.
  it.each(["source_removed", "source_withdrawn"])("a version the server returned (%s) has a sentence of its own, with its scope, under the server's name (#171)", async (cause) => {
    const act = (action: string, actorKind: "person" | "system", refs: AuditRefView[], cause?: string): ActionView => ({
      action, actorKind, ...(actorKind === "person" ? { actor: ref(H.sam, "sam") } : {}), attrs: cause ? { cause: [cause] } : {}, refs,
    });
    const inSales: AuditRefView = { type: "version", role: "returned", scope: scope("S1", "Sales") };
    const target = (id: string, name: string): AuditRefView => ({ type: "scope", role: "target", scope: scope(id, name) });
    const reject = act("version.reject", "person", [inSales, target("S1", "Sales")]);
    const a = await auditApp(
      pageOf([
        entry({ actions: [reject, act("version.system_reject", "system", [inSales, target("S2", "Finance")], cause)] }),
        entry({ actions: [reject, act("version.system_reject", "system", [inSales, { ...inSales, scope: scope("S1", "Sales") }, target("S2", "Finance"), target("S1", "Sales")], cause)] }),
        entry({ actions: [act("version.system_reject", "system", [inSales, target("S2", "Finance")], "rollback")] }),
        entry({ hasHidden: true, actions: [reject, act("version.system_reject", "system", [target("S2", "Finance")], cause)] }),
      ]),
    );
    const t = textOf((await a.get("/admin/audit", "admin")).body);
    expect(t).not.toContain("did:");
    expect(t).toContain("sam, Witan rejected a version in Sales.");
    expect(t).toContain("Witan returned a waiting version in Finance to its writer, because one of its sources is no longer available.");
    expect(t).toContain("Witan returned waiting versions in the scopes Finance and Sales to their writers, because a source of each is no longer available.");
    expect(t).toContain("UTC Witan Witan returned a waiting version in Finance to its writer, because of a rollback.");
    expect(t).toContain("Witan returned versions or scopes you cannot see, because a source is no longer available.");
    expect(t).not.toMatch(/cannot see[^.]*(Finance|waiting version)/);
  });

  it("the records of a request to restore a withheld version say whom each answer was for; where anything is hidden, an answer reads as one to a proposal (REQ-SEC-053, REQ-AUD-051)", async () => {
    const act = (action: string, actorKind: "person" | "system", refs: AuditRefView[], attrs: Record<string, string[]> = {}): ActionView => ({ action, actorKind, ...(actorKind === "person" ? { actor: ref(H.sam, "sam") } : {}), attrs, refs });
    const [sales, source] = [{ type: "scope" as const, role: "", scope: scope("S1", "Sales") }, { type: "scope" as const, role: "source", scope: scope("S2", "Finance") }];
    const version = (role: string): AuditRefView => ({ type: "version", role, scope: scope("S1", "Sales") });
    const shown = async (...entries: AuditEntryView[]) => textOf((await (await auditApp(pageOf(entries))).get("/admin/audit", "admin")).body);
    const request = act("version.restore_request", "person", [version("withheld"), sales]);
    const t = await shown(
      entry({ actions: [request, act("version.restore", "system", [version("restored"), sales], { status: ["published"] })] }),
      entry({ actions: [act("version.declassify", "person", [version("withheld"), source])] }),
      entry({ actions: [act("version.declassify", "person", [version("withheld"), source], { self: ["true"] })] }),
      entry({ actions: [act("version.declassify_reject", "person", [version("withheld"), source])] }),
      entry({ actions: [act("version.restore", "person", [version("restored"), sales], { status: ["published"] })] }),
    );
    for (const s of [
      "UTC sam, Witan asked to restore a withheld version in Sales. Witan later restored a version in Sales.",
      "UTC sam agreed, for Finance, to restore a withheld version.",
      "UTC sam agreed, for Finance, to restore a withheld version, which they wrote themselves.",
      "UTC sam refused, for Finance, to restore a withheld version.",
      "UTC sam restored a version in Sales.",
    ]) expect(t).toContain(s);
    const hidden = async (role: string): Promise<string> =>
      shown(...["version.declassify", "version.declassify_reject"].map((action) => entry({ hasHidden: true, actions: [act(action, "person", [version(role)], action === "version.declassify" ? { self: ["true"] } : {})] })));
    expect(await hidden("withheld")).toBe((await hidden("pending")));
    expect(await shown(entry({ hasHidden: true, actions: [act("version.restore_request", "person", [version("withheld")]), act("version.restore", "system", [])] }))).toContain(
      "UTC sam, Witan asked to restore versions or scopes you cannot see. Witan later restored versions or scopes you cannot see.",
    );
  });

  it("a scope action reads as a sentence whether the scope is named or not (Ivy)", async () => {
    const sam = ref(H.sam, "sam");
    const a = await auditApp(
      pageOf([
        entry({ actions: [{ action: "scope.create", actorKind: "person", actor: sam, attrs: {} }], refs: [{ type: "scope", role: "subject", scope: scope("S1", "Sales") }] }),
        entry({ actions: [{ action: "scope.create", actorKind: "person", actor: sam, attrs: {} }], refs: [] }),
        entry({ actions: [{ action: "scope.change", actorKind: "person", actor: sam, attrs: {} }], refs: [] }),
        entry({ actions: [{ action: "scope.map", actorKind: "person", actor: sam, attrs: {} }], refs: [] }),
        entry({ actions: [{ action: "scope.unmap", actorKind: "person", actor: sam, attrs: {} }], refs: [] }),
      ]),
    );
    const t = textOf((await a.get("/admin/audit", "admin")).body);
    expect(t).toContain("sam created the scope Sales.");
    expect(t).toContain("sam created a scope.");
    expect(t).toContain("sam changed a scope.");
    expect(t).toMatch(/sam gave [^.]* access to a scope\./);
    expect(t).toMatch(/sam removed [^.]* from a scope\./);
    expect(t).not.toContain("the scope a scope");
  });

  it("a display name change says which, and for whom (#136)", async () => {
    const act = (change: string) => entry({ actions: [{ action: "account.display_name", actorKind: "person", actor: ref(H.sam, "sam"), attrs: { change: [change] } }] });
    const t = textOf((await (await auditApp(pageOf(["set", "changed", "removed"].map(act)))).get("/admin/audit", "admin")).body);
    for (const change of ["set", "changed", "removed"]) expect(t).toContain(`sam ${change} the name shown to colleagues for dave.`);
  });

  it("a scope is named on an access entry, and several actions of one entry are listed together", async () => {
    const a = await auditApp(
      pageOf([
        entry({
          actions: [{ action: "agent.grant", actorKind: "person", actor: ref(H.sam, "sam"), attrs: { effect: ["allow"], change: ["added"], selector: ["scope"], actions: ["propose+read"] } }],
          refs: [
            { type: "agent", role: "subject", address: "https://acme.example/a.json", name: "Acme Notes" },
            { type: "scope", role: "selector", scope: scope("S2", "Finance") },
          ],
        }),
        entry({ actions: [{ action: "agent.status", actorKind: "person", actor: ref(H.sam, "sam"), attrs: { change: ["approve"], status: ["approved"] } }], refs: [{ type: "agent", role: "subject", address: "https://acme.example/b.json" }] }),
        entry({ actions: [{ action: "agent.status", actorKind: "person", actor: ref(H.sam, "sam"), attrs: { change: ["approve"], status: ["approved"] } }], refs: [{ type: "agent", role: "subject", address: "desk-01", name: "Desk helper", given: true }] }),
      ]),
    );
    const body = (await a.get("/admin/audit", "admin")).body;
    const t = textOf(body);
    // A name an administrator gave when registering the client is not the agent's own claim (Uma N1).
    expect(t).toContain("sam approved the agent desk-01 (Desk helper).");
    // The agent is named as the agent pages name it: by its host for a metadata document, never by the name it chose (Uma M1, S4; decision #348).
    // The name the agent chose is not mid-sentence: it follows in the labelled block (Kai #342).
    expect(t).toContain("sam allowed the agent at acme.example to propose and read in Finance.");
    expect(t).toContain("Name chosen by the agent Acme Notes");
    expect(t).not.toContain("calls itself Acme Notes");
    // An administrator's own name for a client stays a server value (no .chosen), and the chosen name is in the block only.
    expect(body).toContain('<dl class="agent-name"><dt>Name chosen by the agent</dt><dd><bdi class="chosen">Acme Notes</bdi></dd></dl>');
    expect(body).not.toContain('class="chosen">Desk helper');
    // Only an agent named by its host gets the client ID line; the others' sentences hold it already.
    expect(t).toContain("Client ID: acme.example (https://acme.example/a.json)");
    expect(t).not.toContain("Client ID: desk-01");
    expect(t).toContain("sam approved the agent at acme.example.");
  });

  // Remy I-2, Opus I-1, Uma R1-1: two metadata documents on one host, with the same chosen name, are told apart by their client IDs, a server fact.
  it("two agents of one host differ by their client ID, shown before the name each chose, with the sentence linked to the agent's page when it has one", async () => {
    const approve = (address: string, agentRef?: string) =>
      entry({ actions: [{ action: "agent.status", actorKind: "person", actor: ref(H.sam, "sam"), attrs: { change: ["approve"], status: ["approved"] } }], refs: [{ type: "agent", role: "subject", address, name: "Acme Notes", ...(agentRef ? { ref: agentRef } : {}) }] });
    const a = await auditApp(pageOf([approve("https://shared.example/acme/client.json", "AGACME"), approve("https://shared.example/mallory/client.json")]));
    const body = (await a.get("/admin/audit", "admin")).body;
    // textOf turns the closing tag of the link into a space.
    const t = textOf(body).replace(/ \./g, ".");
    expect(t).toContain("sam approved the agent at shared.example. Client ID: shared.example (https://shared.example/acme/client.json) Name chosen by the agent Acme Notes");
    expect(t).toContain("sam approved the agent at shared.example. Client ID: shared.example (https://shared.example/mallory/client.json) Name chosen by the agent Acme Notes");
    expect(body).toContain('<p class="client-id">Client ID: <bdi>shared.example</bdi> (<bdi>https://shared.example/acme/client.json</bdi>)</p>');
    expect(body).toContain('approved <a href="/admin/agents/AGACME">the agent at <bdi>shared.example</bdi></a>.');
    // An entry whose agent is no longer in the registry names it without a link.
    expect(body).toContain("approved the agent at <bdi>shared.example</bdi>.");
    expect(body.match(/<a href="\/admin\/agents\//g)).toHaveLength(1);
  });

  // Remy I-1: every name is its own element, escaped once, with an invisible code point marked, and the name an agent chose is in its block only (decision #348).
  it("hostile names of an account, a group, a scope and an agent are escaped once, in their own element, with the marker shown", async () => {
    const evil = "<img src=x onerror=alert(1)> &amp; \u202Eevil";
    const a = await auditApp(
      pageOf([
        entry({ actions: [{ action: "group.member_add", actorKind: "person", actor: ref(H.sam, evil), attrs: {} }], refs: [{ type: "group", role: "subject", group: group("G1", evil) }, { type: "person", role: "member", account: ref(H.carol, evil) }] }),
        entry({ actions: [{ action: "scope.map", actorKind: "person", actor: ref(H.sam, "sam"), attrs: {} }], refs: [{ type: "group", role: "subject", group: group("G1", evil) }, { type: "scope", role: "subject", scope: scope("S1", evil) }] }),
        entry({
          actions: [
            { action: "agent.status", actorKind: "person", actor: ref(H.sam, "sam"), attrs: { change: ["approve"], status: ["approved"] } },
            { action: "agent.grant", actorKind: "person", actor: ref(H.sam, "sam"), attrs: { effect: ["allow"], change: ["added"], selector: ["scope"], actions: ["read"] }, scope: scope("S1", evil) },
          ],
          refs: [{ type: "agent", role: "subject", address: "https://evil.example/a.json", name: evil }],
        }),
      ]),
    );
    const body = (await a.get("/admin/audit", "admin")).body;
    expect(body).not.toContain("<img");
    expect(body).not.toContain("&amp;amp;");
    expect(body).toContain("&#60;img src=x onerror=alert(1)&#62; &#38;amp; ");
    expect(body).toContain("[U+202E]");
    expect(body.match(/<bdi>&#60;img/g)?.length).toBeGreaterThanOrEqual(6);
    // The agent's own name is in its block, once for an entry of two actions, never in a sentence.
    expect(body.match(/<bdi class="chosen">&#60;img/g)).toHaveLength(1);
    expect(textOf(body)).toContain("sam approved the agent at evil.example.");
  });

  it("an approval lists every grant, each in its own place (Quinn Q2)", async () => {
    const sam = ref(H.sam, "sam");
    const g = (attrs: Record<string, string[]>, sc?: ReturnType<typeof scope>) => ({ action: "agent.grant", actorKind: "person", actor: sam, attrs, ...(sc ? { scope: sc } : {}) });
    const a = await auditApp(
      pageOf([
        entry({
          actions: [
            { action: "agent.status", actorKind: "person", actor: sam, attrs: { change: ["approve"], status: ["approved"] } },
            g({ effect: ["allow"], change: ["added"], selector: ["private"], actions: ["read+write_private"] }),
            g({ effect: ["allow"], change: ["added"], selector: ["scope"], actions: ["read", "propose"] }, scope("S2", "Finance")),
            g({ effect: ["deny"], change: ["added"], selector: ["org"], actions: ["read"] }),
          ],
          refs: [
            { type: "agent", role: "subject", address: "https://acme.example/a.json" },
            { type: "scope", role: "selector", scope: scope("S2", "Finance") },
          ],
        }),
      ]),
    );
    const t = textOf((await a.get("/admin/audit", "admin")).body);
    expect(t).toContain("allowed the agent at acme.example to read and write personal notes in each person's private notes");
    expect(t).toContain("allowed the agent at acme.example to propose and read in Finance");
    expect(t).toContain("banned the agent at acme.example from being able to read in the organisation scope");
  });

  // AUDIT-VIEW (Quinn, ALPHA3-REL finding 1): each sentence names every group or scope of its own records, and no other action's.
  describe("an action that touches several groups or scopes", () => {
    const sam = ref(H.sam, "sam");
    const ben: AuditRefView = { type: "person", role: "subject", account: ref(H.carol, "ben") };
    const fay: AuditRefView = { type: "person", role: "member", account: ref(H.erin, "fay") };
    const inGroup = (g: ReturnType<typeof group>): AuditRefView => ({ type: "group", role: "subject", group: g });
    const inScope = (name: string | null): AuditRefView => ({ type: "scope", role: "", scope: scope(`S-${name}`, name) });
    const goneGroup: AuditRefView = { type: "other", refType: "group", role: "subject", id: "0a1b" };
    const goneScope: AuditRefView = { type: "other", refType: "scope", role: "", id: "sc_gone" };
    const act = (action: string, refs: AuditRefView[]) => ({ action, actorKind: "person", actor: sam, attrs: {}, refs });
    const shown = async (over: EntryOver): Promise<string> => {
      const refs = (over.actions ?? []).flatMap((a) => a.refs ?? []);
      return textOf((await (await auditApp(pageOf([entry({ refs, ...over })]))).get("/admin/audit", "admin")).body).replace(/ \./g, ".");
    };

    it.each<[string, ReturnType<typeof act>[], string[]]>([
      ["two groups", [act("group.member_add", [fay, inGroup(group("G2", "Workshop")), inGroup(group("G1", "Sales"))])], ["added fay to the groups Sales and Workshop."]],
      ["one group, as before", [act("group.member_remove", [fay, inGroup(group("G1", "Sales"))])], ["removed fay from the group Sales."]],
      ["three scopes", [act("steward.add", [ben, inScope("Workshop"), inScope("Finance"), inScope("Sales")])], ["made ben a steward of the scopes Finance, Sales and Workshop."]],
      // Remy 1: the noun tells several scopes from one whose name holds "and" or a comma.
      ["two scopes", [act("steward.add", [ben, inScope("Workshop"), inScope("Sales")])], ["made ben a steward of the scopes Sales and Workshop."]],
      ["one scope with and in its name", [act("steward.add", [ben, inScope("Sales and Workshop")])], ["made ben a steward of Sales and Workshop."]],
      ["one group with a comma in its name", [act("group.member_add", [fay, inGroup(group("G1", "Sales, Finance and Workshop"))])], ["added fay to the group Sales, Finance and Workshop."]],
      ["members in alphabetical order", [act("group.member_add", [{ ...fay, account: ref(H.sam, "gus") } as never, fay, inGroup(group("G1", "Sales"))])], ["added fay, gus to the group Sales."]],
      ["one scope, as before", [act("steward.remove", [ben, inScope("Sales")])], ["removed ben as a steward of Sales."]],
      ["a swap", [act("steward.add", [ben, inScope("Workshop")]), act("steward.remove", [ben, inScope("Sales")])], ["made ben a steward of Workshop.", "removed ben as a steward of Sales."]],
      ["groups of a scope", [act("scope.map", [inScope("Finance"), inGroup(group("G1", "Sales")), inGroup(group("G2", "Workshop"))])], ["gave the groups Sales and Workshop access to the scope Finance."]],
      ["names that cannot be shown", [act("group.member_add", [fay, goneGroup, inGroup(group("G1", null)), inGroup(group("G2", "Sales"))])], ["added fay to a group, a group whose name cannot be read (g1) and the group Sales."]],
      ["groups that are all gone", [act("group.member_add", [fay, goneGroup, { ...goneGroup, id: "0a1c" }])], ["added fay to several groups."]],
      ["scopes without a name", [act("steward.add", [ben, inScope(null), goneScope, inScope("Sales")])], ["made ben a steward of several scopes and the scope Sales."]],
      // A grant whose own scope has no name never takes the name of another grant's scope.
      ["a grant", [{ ...act("agent.grant", [goneScope]), attrs: { effect: ["allow"], change: ["added"], selector: ["scope"], actions: ["read"] } as never }, act("steward.add", [ben, inScope("Sales")])], ["allowed an agent to read in a scope."]],
    ])("%s", async (_name, acts, sentences) => {
      const t = await shown({ actions: acts });
      for (const s of sentences) expect(t).toContain(s);
    });

    it("thirty groups are all named, in alphabetical order, with no number (REQ-AUD-051)", async () => {
      const names = Array.from({ length: 30 }, (_, i) => `Team ${String(i + 1).padStart(2, "0")}`);
      const t = await shown({ actions: [act("group.member_add", [fay, ...names.map((n, i) => inGroup(group(`G${i}`, n))).reverse()])] });
      expect(t).toContain(`added fay to the groups ${names.slice(0, -1).join(", ")} and Team 30.`);
    });

    it("on an entry that hides something, every line says only \"a scope\", so none shows that the hidden one is its own (Kai)", async () => {
      const t = await shown({
        hasHidden: true,
        actions: [
          act("steward.add", [ben, inScope("Workshop")]),
          act("steward.remove", [ben]),
          act("scope.create", [inScope("Workshop")]),
          act("scope.change", []),
          act("scope.map", [inScope("Workshop"), inGroup(group("G1", "Sales")), goneGroup]),
          { ...act("agent.grant", [inScope("Workshop")]), attrs: { effect: ["allow"], change: ["added"], selector: ["scope"], actions: ["read", "propose"] } as never },
          act("version.restore", []),
        ],
      });
      expect(t).toContain("made ben a steward of a scope.");
      expect(t).toContain("removed ben as a steward of a scope.");
      expect(t).toContain("created a scope.");
      expect(t).toContain("changed a scope.");
      expect(t).toContain("gave a group and the group Sales access to a scope.");
      expect(t).toContain("to propose and read in a scope.");
      expect(t.match(/versions or scopes you cannot see\./g)).toHaveLength(1);
      expect(t).not.toMatch(/Workshop|several scopes/);
    });
  });

  it("the pager has Newer and Older by sealed cursor with the filters kept, and the last page says it is the oldest", async () => {
    const q = vi.fn((x: { cursor?: string }): AuditPage => (x.cursor === "older1" ? pageOf([entry()], { newer: "newer1" }) : pageOf([entry()], { older: "older1" })));
    const a = await auditApp(q);
    const first = await a.get("/admin/audit?what=accounts&person=" + H.carol, "admin");
    expect(first.body).toContain(`href="/admin/audit?what=accounts&#38;person=${H.carol}&#38;cursor=older1"`);
    expect(first.body).not.toContain("Newer entries");
    const last = await a.get(`/admin/audit?what=accounts&person=${H.carol}&cursor=older1`, "admin");
    expect(last.body).toContain("Newer entries");
    expect(textOf(last.body)).toContain("These are the oldest entries.");
    expect(q).toHaveBeenLastCalledWith({ cursor: "older1", filters: { group: "accounts", handle: H.carol } });
  });

  it("the person filter takes the whole reference with spaces and case ignored; an unknown one finds nothing; dates must be dates", async () => {
    const q = vi.fn((): AuditPage => pageOf([entry()]));
    const a = await auditApp(q);
    await a.get("/admin/audit?person=carol9qxa%202bhd%204trw%206yj&from=2026-12-01&to=2026-12-06", "admin");
    expect(q).toHaveBeenLastCalledWith({ filters: { handle: H.carol, from: "2026-12-01", to: "2026-12-06" } });
    q.mockClear();
    const none = await a.get("/admin/audit?person=nobody", "admin");
    expect(q).not.toHaveBeenCalled();
    expect(textOf(none.body)).toContain("No account has this reference.");
    const bad = await a.get("/admin/audit?from=yesterday", "admin");
    expect(textOf(bad.body)).toContain("A date was not understood and was left out.");
    expect(q).toHaveBeenLastCalledWith({ filters: {} });
  });

  it("no match for the filters offers to clear them; a cursor of another session says the list is out of date", async () => {
    const a = await auditApp(pageOf([]));
    const r = await a.get("/admin/audit?what=agents", "admin");
    expect(textOf(r.body)).toContain("No entries match these filters. Clear filters");
    expect(r.body).toContain('href="/admin/audit"');
    await a.close();
    const b = await auditApp({ kind: "invalid_cursor" });
    expect(textOf((await b.get("/admin/audit?cursor=old", "admin")).body)).toContain("This page of the list is out of date.");
  });

  it("a member never reaches it", async () => {
    const a = await auditApp(pageOf([]));
    for (const p of ["/admin/audit", "/admin/audit/head"]) expect((await a.get(p, "member")).status).toBe(403);
    expect((await a.post("/admin/audit/check", { heads: "" }, "member")).status).toBe(403);
  });
});

describe("log check and kept heads (wireframe 20, Uma Q15)", () => {
  const head = { org_id: "o", seq: 1204, epoch: 1, mac: "a".repeat(64), time: "2026-12-06T09:12:00.000Z" };
  const intact: VerifyResult = { result: "intact", records_checked: 1204, head };
  const check = (r: AdminResult<VerifyResult>) => auditApp(pageOf([]), { check: vi.fn(async () => r) });
  const done = (value: VerifyResult): AdminResult<VerifyResult> => ({ kind: "done", line: "alert_seen", value });

  it("condition 1 and 2: the served page has the picker hidden, the textarea labelled and in order, and the status region empty at load", async () => {
    const r = await (await auditApp(pageOf([]))).get("/admin/audit", "admin");
    expect(r.body).toMatch(/<div class="field" id="heads-pick" hidden>/);
    expect(r.body).toMatch(/<input type="file" id="heads-file" multiple accept="\.json,application\/json"/);
    expect(r.body).not.toMatch(/<input type="file"[^>]*name=/);
    expect(r.body).toMatch(/<p id="heads-status" role="status" class="muted"><\/p>/);
    expect(r.body.indexOf('id="heads-pick"')).toBeLessThan(r.body.indexOf('<textarea name="heads"'));
    expect(r.body).toMatch(/<label for="heads">Chain heads you kept \(optional\)<\/label>/);
    expect(textOf(r.body)).toContain("Paste the content of each file you kept.");
    expect(textOf(r.body)).toContain("Choose the files you downloaded earlier. Up to 10 files.");
    expect(textOf(r.body)).toContain("This reads every record. On a large log it can take a minute.");
  });

  it("intact: the count, the newest record, the head download and the keep-it advice; with kept heads it says how many are in the log", async () => {
    const a = await check(done(intact));
    const t = textOf((await a.post("/admin/audit/check", { heads: "" }, "admin")).body);
    expect(t).toContain("The audit log is intact. 1,204 records checked. Newest record: number 1,204, written on 6 December 2026 at 09:12 UTC.");
    expect(t).toContain("Download the chain head");
    expect(t).toContain("Keep this file somewhere outside this server.");
    await a.close();
    const kept = await check(done({ ...intact, expected_heads: [{ seq: 1, epoch: 1, mac: "b".repeat(64), time: head.time, found: true }, { seq: 2, epoch: 1, mac: "c".repeat(64), time: head.time, found: true }] }));
    const keptText = textOf((await kept.post("/admin/audit/check", { heads: "x" }, "admin")).body);
    expect(keptText).toContain("The audit log is intact. 1,204 records checked. The 2 chain heads you chose are in the log.");
    // Each kept head's result, as the command line's VerifyResult gives it (REQ-AUD-041 item 2, TC-CRYPT-013 "field for field").
    expect(keptText).toContain("Chain head at record 1: in the log.");
    expect(keptText).toContain("Chain head at record 2: in the log.");
  });

  it("broken: every reason in words, as a warning with the record number; the key service down is neither intact nor broken", async () => {
    const reasons = { missing_start: "the first record is missing", sequence_gap: "a record is missing", sequence_duplicate: "a record appears twice", epoch_order: "a record is signed with the wrong key", unknown_epoch: "a record is signed with the wrong key", mac_mismatch: "a record was changed", head_mismatch: "the newest record does not match the saved head", floor_invalid: "the saved starting point is damaged", below_floor: "records before the saved starting point are missing", kept_head_missing: "a chain head you kept is not in the log" } as const;
    for (const [reason, words] of Object.entries(reasons)) {
      const a = await check(done({ result: "broken", records_checked: 5, first_failure: { seq: 731, reason: reason as keyof typeof reasons } }));
      const r = await a.post("/admin/audit/check", { heads: "" }, "admin");
      expect(textOf(r.body)).toContain(`Warning: The audit log failed its check. The first problem is at record 731: ${words}. This means records were changed or removed outside Witan. Tell the person who runs the server.`);
      // The count of records checked is a field of the VerifyResult the page repeats (REQ-AUD-041 item 2, TC-CRYPT-013 "field for field").
      expect(textOf(r.body)).toContain("5 records checked.");
      expect(textOf(r.body)).not.toContain("is intact");
      await a.close();
    }
    // A kept head below the floor: broken, and the head is said to be not in the log (TC-CRYPT-013 (k)).
    const keptBroken = await check(done({ result: "broken", records_checked: 1203, first_failure: { seq: 1204, reason: "below_floor" }, expected_heads: [{ seq: 1204, epoch: 1, mac: "b".repeat(64), time: head.time, found: false }] }));
    const kb = textOf((await keptBroken.post("/admin/audit/check", { heads: "x" }, "admin")).body);
    expect(kb).toContain("1,203 records checked.");
    expect(kb).toContain("Chain head at record 1,204: not in the log.");
    await keptBroken.close();
    const down = await check(done({ result: "error", records_checked: 0, error: "key_service_unavailable" }));
    const t = textOf((await down.post("/admin/audit/check", { heads: "" }, "admin")).body);
    expect(t).toContain("The audit log cannot be checked now, because Witan cannot reach its key service. Try again in a few minutes.");
    expect(t).not.toMatch(/is intact|failed its check/);
  });

  it("already running is its own page; the download is the head as a file", async () => {
    const a = await auditApp(pageOf([]), { check: vi.fn(async () => ({ kind: "refused", reason: "check_running" }) as AdminResult<never>), head: vi.fn(async () => head) });
    const r = await a.post("/admin/audit/check", { heads: "" }, "admin");
    expect(r.status).toBe(409);
    expect(textOf(r.body)).toContain("A check is already running. Try again when it has finished.");
    const d = await a.get("/admin/audit/head", "admin");
    expect(d.headers["content-disposition"]).toBe('attachment; filename="witan-chain-head-1204.json"');
    // REQ-ADM-002 (Rex, Cass M1): the download is an admin response too.
    expect(d.headers["cache-control"]).toBe("no-store");
    expect(d.headers["referrer-policy"]).toBe("no-referrer");
    expect(JSON.parse(d.body)).toEqual(head);
  });

  it("condition 4: each server error is a field error on the textarea with its content kept", async () => {
    for (const [key, words] of [["heads_invalid", "This is not a chain head downloaded from Witan. Paste or choose another."], ["heads_too_many", "Choose at most 10 chain heads."]] as const) {
      const a = await auditApp(pageOf([]), { check: vi.fn(async () => ({ kind: "invalid", fields: { heads: key }, input: { heads: "{not a head}" } }) as AdminResult<never>) });
      const r = await a.post("/admin/audit/check", { heads: "{not a head}" }, "admin");
      expect(r.status).toBe(400);
      expect(textOf(r.body)).toContain(words);
      expect(r.body).toMatch(/<textarea name="heads"[^>]*aria-invalid="true"[^>]*>\{not a head\}<\/textarea>/);
      expect(r.body).toMatch(/id="heads-error"/);
      await a.close();
    }
  });
});

describe("admin-heads.js (Uma Q15 conditions 2 and 3)", () => {
  const src = readFileSync(new URL("../../../src/web/assets/admin-heads.js", import.meta.url), "utf8");
  function run(files: { name: string; text?: () => Promise<string> }[]) {
    const el = (extra: object = {}) => ({ attrs: new Set<string>(["hidden"]), removeAttribute(a: string) { this.attrs.delete(a); }, textContent: "", value: "", listeners: {} as Record<string, () => void>, addEventListener(e: string, f: () => void) { this.listeners[e] = f; }, ...extra });
    const nodes = { "heads-pick": el(), "heads-file": el({ files }), heads: el(), "heads-status": el() };
    const label = el({ textContent: "Chain heads you kept (optional)" });
    const submit = vi.fn();
    const doc = { getElementById: (id: keyof typeof nodes) => nodes[id], querySelector: () => label };
    new Function("document", src)(doc);
    return { nodes, label, submit };
  }

  it("shows the picker, relabels the textarea and adds each file's content without submitting", async () => {
    const { nodes, label, submit } = run([{ name: "a.json", text: async () => '{"seq":1}' }, { name: "b.json", text: async () => '{"seq":2}' }]);
    expect(nodes["heads-pick"].attrs.has("hidden")).toBe(false);
    expect(label.textContent).toBe("Or paste the chain heads");
    nodes["heads-file"].listeners["change"]!();
    await new Promise((r) => setTimeout(r, 0));
    expect(nodes.heads.value).toBe('{"seq":1}\n{"seq":2}');
    expect(nodes["heads-status"].textContent).toBe("2 files added. Press Check the audit log.");
    expect(submit).not.toHaveBeenCalled();
  });

  it("one file reads as 'file', and one that cannot be read is named", async () => {
    const one = run([{ name: "a.json", text: async () => "{}" }]);
    one.nodes["heads-file"].listeners["change"]!();
    await new Promise((r) => setTimeout(r, 0));
    expect(one.nodes["heads-status"].textContent).toBe("1 file added. Press Check the audit log.");
    const bad = run([{ name: "broken.json", text: async () => Promise.reject(new Error("no")) }]);
    bad.nodes["heads-file"].listeners["change"]!();
    await new Promise((r) => setTimeout(r, 0));
    expect(bad.nodes["heads-status"].textContent).toBe("broken.json could not be read. Choose another file.");
    expect(bad.nodes.heads.value).toBe("");
  });

  it("does nothing when a part of the page is missing, so the textarea stays as the server made it", () => {
    const doc = { getElementById: () => null, querySelector: () => null };
    expect(() => new Function("document", src)(doc)).not.toThrow();
  });
});

describe("settings (wireframe 21)", () => {
  const view = (over: Partial<SettingsView> = {}): SettingsView => ({
    window: { hours: 8 },
    orgName: "Example Ltd",
    facts: { keyOwnership: "file", erasureBound: "90", outOfBandChannel: false, accessTokenMinutes: 10, sessionHours: 8, confirmationLinkMinutes: 60, dynamicRegistration: false, keyServiceServing: true },
    forms: { "setting.window": tok("win"), "setting.org_name": tok("org") },
    ...over,
  });
  const keys = (over: Partial<KeyList> = {}): KeyList => ({ keys: [{ keyId: "2KF9X7QAB3" as SigningKeyId, state: "current" }, { keyId: "8MZT4RCEQ7" as SigningKeyId, state: "retired" }], forms: { "key.rotate": tok("rot") }, revokeForms: { ["2KF9X7QAB3" as SigningKeyId]: tok("rv1"), ["8MZT4RCEQ7" as SigningKeyId]: tok("rv2") }, ...over });
  const set = (v: SettingsView, k: KeyList, extra: Record<string, unknown> = {}) => app({ settings: { view: vi.fn(async () => v), ...extra } as never, keys: { list: vi.fn(async () => k), ...(extra["keys"] as object) } as never });

  it("shows the name, the window with its range, the honest facts, and the keys with names a screen reader can tell apart", async () => {
    const a = await set(view(), keys());
    const r = await a.get("/admin/settings", "admin");
    const t = textOf(r.body);
    expect(t).toContain("Example Ltd");
    expect(t).toContain("Witan checks what that person read in the last 8 hours.");
    expect(t).toContain("Hours (1 to 24)");
    expect(t).toContain("A shorter window takes effect after the current window has passed. A longer window takes effect at once.");
    expect(t).toContain("Your organisation holds the main key. It is in a file on this server, so anyone who can read this server's files can read the data.");
    expect(t).toContain("90 days. After an erasure, the person's private notes in Witan's backups can no longer be opened once 90 days have passed. Shared notes they wrote stay. Copies made outside Witan's backup procedure are not covered. Erasing a person is not built yet.");
    expect(t).toContain("No email channel is set up. Notices are shown at each person's next sign-in.");
    expect(t).not.toMatch(/out-of-band/i);
    expect(t).toContain("Agents' access tokens last 10 minutes. A sign-in on these pages lasts 8 hours. Approval links last 1 hour.");
    expect(t).toContain("Agents can register themselves: no.");
    expect(t).toContain("In use");
    expect(t).toContain("Retired");
    // Shown whole, so it can be pasted into `witan keys revoke` (Uma S9, Ivy).
    expect(r.body).toContain('aria-label="Revoke signing key 2KF9X7QAB3"');
    expect(r.body).toContain('<code class="ref">2KF9X7QAB3</code>');
    expect(r.body).not.toContain("2KF9 X7QA");
    expect(r.body).toContain('href="/admin/settings/keys/2KF9X7QAB3/revoke"');
    expect(r.body).toContain('href="/admin/settings/keys/rotate"');
    expect(hiddenOf(r.body, "/admin/settings/window", "token")).toBe("tok-win");
    expect(r.body).not.toMatch(/name="(dynamic|lifetime|email)/);
  });

  it("the other key modes and email are said in their own words", async () => {
    const a = await set(view({ facts: { ...view().facts, keyOwnership: "provider", outOfBandChannel: true, dynamicRegistration: true } }), keys());
    const t = textOf((await a.get("/admin/settings", "admin")).body);
    expect(t).toContain("The main key is in a key service run for your organisation alone.");
    expect(t).toContain("Email is set up. See which accounts it cannot reach");
    expect(t).toContain("Agents can register themselves: yes.");
    await a.close();
    const b = await set(view({ facts: { ...view().facts, keyOwnership: "byok" } }), keys());
    expect(textOf((await b.get("/admin/settings", "admin")).body)).toContain("The main key is in your organisation's own key service.");
  });

  it("a lowered window is pending until the time shown, and the page says which hours stay in force", async () => {
    const a = await set(view({ window: { hours: 8, pending: { hours: 4, at: "2026-12-07T02:00:00Z" } } }), keys());
    expect(textOf((await a.get("/admin/settings", "admin")).body)).toContain("The observation window changes to 4 hours on 7 December 2026 at 02:00 UTC. Until then 8 hours stays in force.");
  });

  it("saves the window by the typed hours, and out of range is a field error with the typed value kept", async () => {
    const setWindow = vi.fn(async (_a: unknown, _t: unknown, i: { hours: string }): Promise<AdminResult> => (i.hours === "99" ? { kind: "invalid", fields: { window_hours: "window_range" }, input: { window_hours: "99" } } : { kind: "done", line: "window_lowered" }));
    const a = await set(view(), keys(), { setWindow });
    const ok = await a.post("/admin/settings/window", { token: "tok-win", window_hours: "4" }, "admin");
    expect(setWindow).toHaveBeenCalledWith(ACTOR, "tok-win", { hours: "4" });
    expect(ok.headers["location"]).toBe("/admin/settings?done=window_lowered");
    expect(textOf((await a.get("/admin/settings?done=window_lowered", "admin")).body)).toContain("Observation window will change at the time shown.");
    const bad = await a.post("/admin/settings/window", { token: "tok-win", window_hours: "99" }, "admin");
    expect(bad.status).toBe(400);
    expect(textOf(bad.body)).toContain("Choose a number of hours from 1 to 24.");
    expect(bad.body).toMatch(/name="window_hours" value="99"/);
    expect((await a.post("/admin/settings/window", { window_hours: "4" }, "admin")).status).toBe(403);
  });

  it("renames the organisation on its own page and a name that is empty is the field error", async () => {
    const setOrgName = vi.fn(async (_a: unknown, _t: unknown, i: { name: string }): Promise<AdminResult> => (i.name === "" ? { kind: "invalid", fields: { name: "name_empty" }, input: {} } : { kind: "done", line: "org_renamed" }));
    const a = await set(view(), keys(), { setOrgName });
    const g = await a.get("/admin/settings/name", "admin");
    expect(g.body).toContain('name="name" value="Example Ltd"');
    expect((await a.post("/admin/settings/name", { token: "tok-org", name: "Acme" }, "admin")).headers["location"]).toBe("/admin/settings?done=org_renamed");
    expect(setOrgName).toHaveBeenCalledWith(ACTOR, "tok-org", { name: "Acme" });
    expect(textOf((await a.post("/admin/settings/name", { token: "tok-org", name: "" }, "admin")).body)).toContain("Enter an organisation name.");
  });

  it("replace asks for a reason from the list, with the organisation key advice on the two that need it; no reason is 'Choose a reason.'", async () => {
    const rotate = vi.fn(async (_a: unknown, _t: unknown, i: { reason: string | null }): Promise<AdminResult> => (i.reason === null ? { kind: "invalid", fields: { reason: "reason_missing" }, input: {} } : { kind: "done", line: "key_rotated" }));
    const a = await set(view(), keys(), { keys: { rotate } });
    const g = await a.get("/admin/settings/keys/rotate", "admin");
    const t = textOf(g.body);
    expect(t).toContain("Replace the signing key?");
    expect(t).toContain("Tokens signed with the current key keep working until they end.");
    for (const label of ["The key or a backup holding it may have been copied", "The server may have been broken into", "Someone with access left or changed role", "No known exposure, as a precaution", "Other"]) expect(t).toContain(label);
    expect(t.match(/If you choose this, also tell the person who runs the server, so they can check the server itself\./g)?.length).toBe(2);
    // Uma S10: replacing a key that may have been copied keeps its tokens working, so the page says to revoke it instead.
    expect(t).toContain("If the key may have been copied, revoke it instead: replacing it keeps tokens signed with it working until they end.");
    // This build has no way to replace the organisation key, so no copy advises it (BP-39 integration step 2).
    expect(t).not.toMatch(/organisation key/);
    expect(hiddenOf(g.body, "/admin/settings/keys/rotate", "token")).toBe("tok-rot");
    expect((await a.post("/admin/settings/keys/rotate", { token: "tok-rot", reason: "precaution" }, "admin")).headers["location"]).toBe("/admin/settings?done=key_rotated");
    expect(rotate).toHaveBeenLastCalledWith(ACTOR, "tok-rot", { reason: "precaution" });
    const bad = await a.post("/admin/settings/keys/rotate", { token: "tok-rot" }, "admin");
    expect(textOf(bad.body)).toContain("Choose a reason.");
    expect(rotate).toHaveBeenLastCalledWith(ACTOR, "tok-rot", { reason: null });
    const odd = await a.post("/admin/settings/keys/rotate", { token: "tok-rot", reason: "because" }, "admin");
    expect(rotate).toHaveBeenLastCalledWith(ACTOR, "tok-rot", { reason: null });
    expect(odd.status).toBe(400);
  });

  it("revoke says whether the key is the one in use or retired, takes a reason, and the done line asks for the organisation key where it must", async () => {
    const revoke = vi.fn(async (_a: unknown, _t: unknown, _k: unknown, i: { reason: string | null }): Promise<AdminResult> => ({ kind: "done", line: i.reason === "key_exposed" ? "key_revoked_rotate_org" : "key_revoked" }));
    const a = await set(view(), keys(), { keys: { revoke } });
    const cur = textOf((await a.get("/admin/settings/keys/2KF9X7QAB3/revoke", "admin")).body);
    expect(cur).toContain("Revoke signing key 2KF9X7QAB3?");
    // Agents refresh their tokens on their own; nobody signs in again (Quinn Q12).
    expect(cur).toContain("This is the key in use. Revoking it makes a new key at once. The access tokens it signed stop working; agents get new ones on their own, and nobody has to sign in again.");
    expect(cur).not.toMatch(/every agent has to sign in again/);
    expect(cur).not.toMatch(/\bsessions?\b.*\d/);
    const old = await a.get("/admin/settings/keys/8MZT4RCEQ7/revoke", "admin");
    expect(textOf(old.body)).toContain("This key is no longer used to sign. Tokens signed with it stop working.");
    expect(old.body).toContain('<button type="submit" class="danger">Revoke signing key</button>');
    const p = await a.post("/admin/settings/keys/2KF9X7QAB3/revoke", { token: "tok-rv1", reason: "key_exposed" }, "admin");
    expect(revoke).toHaveBeenCalledWith(ACTOR, "tok-rv1", "2KF9X7QAB3", { reason: "key_exposed" });
    expect(p.headers["location"]).toBe("/admin/settings?done=key_revoked_rotate_org");
    expect(textOf((await a.get("/admin/settings?done=key_revoked_rotate_org", "admin")).body)).toContain("Signing key revoked. Tokens it signed no longer work. Tell the person who runs the server, so they can check the server itself.");
    expect((await a.get("/admin/settings/keys/UNKNOWN/revoke", "admin")).status).toBe(404);
  });

  // Remy R1-2 (REQ-ADM-005 item 3): a step-up keeps the reason; the replace and revoke pages tick it again and say the step-up worked.
  it.each([
    ["replace", "/admin/settings/keys/rotate", { kind: "key.rotate", objectRef: "current", token: "tok-rot" }],
    ["revoke", "/admin/settings/keys/2KF9X7QAB3/revoke", { kind: "key.revoke", objectRef: "2KF9X7QAB3", token: "tok-rv1" }],
  ] as const)("the %s page refills the reason kept across a step-up and shows the stepped line", async (_name, path, target) => {
    const draft = vi.fn(async (_a: unknown, k: string) => (k === "dk" ? { reason: "host_compromised" } : null));
    const a = await app({ settings: { view: vi.fn(async () => view()) } as never, keys: { list: vi.fn(async () => keys()) } as never, draft: draft as never });
    const r = await a.get(`${path}?draft=dk&stepped=1`, "admin");
    expect(draft).toHaveBeenLastCalledWith(expect.anything(), "dk", target);
    expect(textOf(r.body)).toContain("You confirmed it is you");
    expect(r.body).toMatch(/value="host_compromised"[^>]*checked/);
  });

  // #110: another admin changed the object during the step-up, or before the submit.
  it.each([
    ["window", "/admin/settings", "/admin/settings/window", { window_hours: "23" }, /name="window_hours"[^>]*value="8"/],
    ["organisation name", "/admin/settings/name", "/admin/settings/name", { name: "Kept Ltd" }, /name="name"[^>]*value="Example Ltd"/],
    ["replace", "/admin/settings/keys/rotate", "/admin/settings/keys/rotate", { reason: "host_compromised" }, /value="host_compromised"(?![^>]*checked)/],
    ["revoke", "/admin/settings/keys/2KF9X7QAB3/revoke", "/admin/settings/keys/2KF9X7QAB3/revoke", { reason: "host_compromised" }, /value="host_compromised"(?![^>]*checked)/],
  ] as const)("the %s form shows the current state, never the entries, once its object changed", async (_name, page, action, entries, current) => {
    const gone = vi.fn(async (): Promise<AdminResult> => ({ kind: "stale", why: "changed" }));
    const a = await app({ settings: { view: vi.fn(async () => view()), setWindow: gone, setOrgName: gone } as never, keys: { list: vi.fn(async () => keys()), rotate: gone, revoke: gone } as never, draft: vi.fn(async () => "changed") as never });
    for (const r of [await a.get(`${page}?draft=dk&stepped=1`, "admin"), await a.post(action, { token: "t", ...entries }, "admin")]) {
      expect(textOf(r.body)).toContain("changed while you were looking at it. Nothing was changed.");
      expect(textOf(r.body)).not.toContain("You confirmed it is you");
      expect(r.body).toMatch(current);
    }
    expect(gone).toHaveBeenCalledOnce();
  });

  it("an action the server does not offer is said, and a member never reaches the page", async () => {
    const a = await set(view({ forms: {} }), keys({ forms: {}, revokeForms: {} }));
    const r = await a.get("/admin/settings", "admin");
    expect(r.body).not.toContain('action="/admin/settings/window"');
    expect(r.body).not.toContain("Replace the signing key</a>");
    expect((await a.get("/admin/settings/keys/rotate", "admin")).status).toBe(409);
    expect((await a.get("/admin/settings/keys/2KF9X7QAB3/revoke", "admin")).status).toBe(409);
    for (const p of ["/admin/settings", "/admin/settings/name", "/admin/settings/keys/rotate", "/admin/settings/keys/2KF9X7QAB3/revoke"]) expect((await a.get(p, "member")).status).toBe(403);
  });
});
