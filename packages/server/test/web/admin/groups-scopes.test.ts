// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Task 17: the group and scope pages (wireframes 08 to 11; REQ-ADM-020 to 022, 030, 031; Uma F7, F8, I9). Against in-memory fakes of AdminServices.
import { afterEach, describe, expect, it, vi } from "vitest";
import type { AdminResult, GroupDetail, ScopeDetail, ScopeSummary } from "../../../src/admin/api.js";
import { registerAdmin } from "../../../src/web/admin/index.js";
import { H, group, hiddenOf, ref, scope, summary, tok } from "./fixtures.js";
import { ACTOR, makeApp, textOf, type Harness, type Over } from "./harness.js";

let h: Harness | undefined;
afterEach(async () => void (await h?.close()));
const app = async (over: Over): Promise<Harness> => (h = await makeApp(registerAdmin, over));
const done = (line: string, value?: unknown): AdminResult<never> => ({ kind: "done", line, ...(value !== undefined ? { value } : {}) }) as never;

const sales = scope("SCOPESALES", "Sales");
const gd = (over: Partial<GroupDetail> = {}, g = group("GRPSALES1", "Sales team", 3)): GroupDetail => ({
  group: g,
  members: [ref(H.carol, "carol"), ref(H.erin, "erin")],
  mappedTo: [],
  forms: { "group.rename": tok("rn"), "group.delete": tok("del"), "group.member_add": tok("add") },
  removeForms: { [H.carol]: tok("rm-carol"), [H.erin]: tok("rm-erin") },
  ...over,
});

describe("groups (wireframes 08, 09)", () => {
  const list = (groups: ReturnType<typeof group>[], mapped: Record<string, ReturnType<typeof scope>[]> = {}) =>
    vi.fn(async () => ({ groups: groups.map((g) => ({ ...g, mappedTo: mapped[g.id] ?? [] })), forms: { "group.create": tok("gc") } }));

  it("lists every group with its name, short reference, people and the scopes that use it; an unknown name and a same-name marker are shown, never left out", async () => {
    const a = await app({ groups: { list: list([group("GRPSALES1", "Sales team", 8), group("GRPOFF1", "Office", 12, { sameName: true }), group("GRPOFF2", "OFFICE", 2, { sameName: true }), group("GRPUNK1", null, 3)], { GRPSALES1: [sales] }) } as never });
    const r = await a.get("/admin/groups", "admin");
    const t = textOf(r.body);
    expect(r.body).toContain("<caption>Groups</caption>");
    expect(t).toContain("Sales team grps 8 Sales");
    expect(t).toContain("Not used by a scope");
    expect(t).toContain("Unknown group (name cannot be read)");
    expect(t.match(/Same name as another group/g)).toHaveLength(2);
    expect(r.body).toContain('href="/admin/groups/GRPSALES1"');
    expect(r.body).toContain('href="/admin/scopes/SCOPESALES"');
  });

  it("no groups: the empty text and the create link", async () => {
    const a = await app({ groups: { list: list([]) } as never });
    const r = await a.get("/admin/groups", "admin");
    expect(textOf(r.body)).toContain("No groups yet. Create a group for each team that shares knowledge, then connect it to a scope.");
    expect(r.body).toContain('href="/admin/groups/new"');
  });

  it("create: the name rule is the exact-name rule only; done goes to the new group; a taken name is a field error with the input kept", async () => {
    const create = vi.fn(async (_a: unknown, _t: unknown, i: { name: string }) => (i.name === "Sales team" ? ({ kind: "invalid", fields: { name: "group_name_taken" }, input: { name: i.name } } as AdminResult<never>) : done("group_created", { id: "NEWGROUP" })));
    const a = await app({ groups: { list: list([]), create } as never });
    const g = await a.get("/admin/groups/new", "admin");
    expect(textOf(g.body)).toContain("Spaces are allowed. Names that differ only in capital letters count as the same name.");
    expect(textOf(g.body)).not.toContain("look alike");
    expect(hiddenOf(g.body, "/admin/groups/new", "token")).toBe("tok-gc");
    const ok = await a.post("/admin/groups/new", { token: "tok-gc", name: "Office" }, "admin");
    expect(ok.headers["location"]).toBe("/admin/groups/NEWGROUP?done=group_created");
    const bad = await a.post("/admin/groups/new", { token: "tok-gc", name: "Sales team" }, "admin");
    expect(bad.status).toBe(400);
    expect(textOf(bad.body)).toContain("A group with this name already exists. Names that differ only in capital letters count as the same name.");
    expect(bad.body).toContain('value="Sales team"');
    const empty = await app({ groups: { list: list([]), create: vi.fn(async () => ({ kind: "invalid", fields: { name: "name_empty" }, input: {} }) as AdminResult<never>) } as never });
    expect(textOf((await empty.post("/admin/groups/new", { token: "t", name: "" }, "admin")).body)).toContain("Enter a group name.");
  });

  it("one group: reference, people with a Remove button named for the person and the group, the add-people search, and delete when no scope uses it", async () => {
    const a = await app({ groups: { detail: vi.fn(async () => gd()) } as never });
    const r = await a.get("/admin/groups/GRPSALES1", "admin");
    const t = textOf(r.body);
    expect(t).toContain("Reference grps.");
    // The heading carries the count and the table is named by the group, so a screen reader announces "People (3)" once (#96).
    expect(t.match(/People \(3\)/g)).toHaveLength(1);
    expect(r.body).toContain("<caption>Members of Sales team</caption>");
    expect(r.body).toContain('aria-label="Remove carol from Sales team"');
    expect(hiddenOf(r.body, "/admin/groups/GRPSALES1/members/remove", "token")).toBe("tok-rm-carol");
    expect(r.body).toContain('action="/admin/groups/GRPSALES1/search"');
    expect(r.body).toContain('href="/admin/groups/GRPSALES1/delete"');
    expect(r.body).toContain('href="/admin/groups/GRPSALES1/rename"');
  });

  it("a group a scope uses has no delete control: the text and a link to the scope stand in its place", async () => {
    const a = await app({
      groups: { detail: vi.fn(async () => gd({ mappedTo: [sales], forms: { "group.rename": tok("rn"), "group.member_add": tok("add") } })) } as never,
      banners: vi.fn(async () => ({ testBuild: true, writePauseUntil: "2026-12-07T17:00:00.000Z" })),
    });
    const r = await a.get("/admin/groups/GRPSALES1", "admin");
    expect(textOf(r.body)).toContain("Used by: Sales.");
    expect(textOf(r.body)).toContain("To delete this group, first remove it from Sales.");
    expect(r.body).not.toContain("/delete");
    const del = await a.get("/admin/groups/GRPSALES1/delete", "admin");
    expect(del.status).toBe(409);
    // A refusal is a bare page: no band, no section row; the admin page's headers stay.
    expect(del.body).not.toContain("<header");
    expect(del.body).not.toContain('class="sections"');
    expect(del.headers["cache-control"]).toBe("no-store");
    // ... but the test-build and write-pause banners stay (REQ-ADM-006), as on the group page itself.
    for (const body of [r.body, del.body]) {
      expect(textOf(body)).toContain("Test build.");
      expect(textOf(body)).toContain("Agents cannot save notes until 7 December 2026 at 17:00 UTC.");
    }
    expect(textOf(del.body)).toContain("first remove it from Sales");
    const rn = await a.get("/admin/groups/GRPSALES1/rename", "admin");
    expect(textOf(rn.body)).toContain("The scope Sales uses this group. Renaming does not change who has access.");
  });

  it("an unknown name says so, offers a new name, and shows the reference", async () => {
    const a = await app({ groups: { detail: vi.fn(async () => gd({}, group("GRPUNK1", null, 3))) } as never });
    const r = await a.get("/admin/groups/GRPUNK1", "admin");
    const t = textOf(r.body);
    expect(t).toContain("Unknown group (name cannot be read)");
    expect(t).toContain("This group's name cannot be read. Its members and access are not affected. An integrity alert was raised. You can give it a name again.");
    expect(r.body).toContain("/rename");
  });

  it("removing a person acts at once with the token of that person, and goes back to the group with the done line", async () => {
    const removeMember = vi.fn(async () => done("member_removed"));
    const a = await app({ groups: { detail: vi.fn(async () => gd()), removeMember } as never });
    const r = await a.post("/admin/groups/GRPSALES1/members/remove", { token: "tok-rm-carol", handle: H.carol }, "admin");
    expect(removeMember).toHaveBeenCalledWith(ACTOR, "tok-rm-carol", "GRPSALES1", H.carol);
    expect(r.headers["location"]).toBe("/admin/groups/GRPSALES1?done=member_removed");
    const shown = await a.get("/admin/groups/GRPSALES1?done=member_removed", "admin");
    expect(textOf(shown.body)).toContain("Removed from the group.");
  });

  it("add people: the search is a POST that lists only readable accounts who are not in the group; adding sends the ticked people by handle", async () => {
    const search = vi.fn(async () => ({ matches: [summary(H.carol, "carol"), summary(H.ghost, "frank"), { readable: false as const, handle: H.erin, admin: false, stewardOf: [], status: "unknown" as const }], more: false }));
    const addMembers = vi.fn(async () => done("members_added"));
    const a = await app({ groups: { detail: vi.fn(async () => gd()), addMembers } as never, accounts: { search } as never });
    const r = await a.post("/admin/groups/GRPSALES1/search", { term: "a" }, "admin");
    expect(search).toHaveBeenCalledWith(ACTOR, "a");
    expect(r.body).toContain(`name="p__${H.ghost}"`);
    expect(r.body).not.toContain(`name="p__${H.carol}"`);
    expect(r.body).not.toContain(`name="p__${H.erin}"`);
    expect(hiddenOf(r.body, "/admin/groups/GRPSALES1/members", "token")).toBe("tok-add");
    expect(hiddenOf(r.body, "/admin/groups/GRPSALES1/members", "term")).toBe("a");
    const add = await a.post("/admin/groups/GRPSALES1/members", { token: "tok-add", term: "a", [`p__${H.ghost}`]: "1" }, "admin");
    expect(addMembers).toHaveBeenCalledWith(ACTOR, "tok-add", "GRPSALES1", { handles: [H.ghost], term: "a" });
    expect(add.headers["location"]).toBe("/admin/groups/GRPSALES1?done=members_added");
  });

  it("add people with nobody ticked says what to do, is not a change, and keeps the search and its results (#96)", async () => {
    const search = vi.fn(async () => ({ matches: [summary(H.ghost, "frank")], more: false }));
    const addMembers = vi.fn(async () => done("members_added"));
    const a = await app({ groups: { detail: vi.fn(async () => gd()), addMembers } as never, accounts: { search } as never });
    const r = await a.post("/admin/groups/GRPSALES1/members", { token: "tok-add", term: "fra" }, "admin");
    expect(r.status).toBe(400);
    expect(addMembers).not.toHaveBeenCalled();
    expect(textOf(r.body)).toContain("Choose at least one person to add.");
    expect(textOf(r.body)).not.toContain("changed while you were looking at it");
    expect(search).toHaveBeenCalledWith(ACTOR, "fra");
    expect(r.body).toContain(`name="p__${H.ghost}"`);
    expect(r.body).toContain('name="term" value="fra"');
    expect(r.body).toContain('href="#people"');
    // The summary link must land somewhere that takes focus, and the fieldset shows the error state like every other field (Ivy).
    const fieldset = /<fieldset id="people"[^>]*>/.exec(r.body)?.[0] ?? "";
    expect(fieldset).toContain('tabindex="-1"');
    expect(fieldset).toMatch(/class="[^"]*\bfocus-target\b/);
    expect(fieldset).toMatch(/class="[^"]*\binvalid\b/);
    expect(fieldset).toContain('aria-describedby="people-error"');
    // Nobody left to tick (the search finds no one any more): the summary links to the search box, not to a list that is not there.
    const none = await app({ groups: { detail: vi.fn(async () => gd()), addMembers } as never, accounts: { search: vi.fn(async () => ({ matches: [], more: false })) } as never });
    const empty = await none.post("/admin/groups/GRPSALES1/members", { token: "tok-add", term: "fra" }, "admin");
    expect(textOf(empty.body)).toContain("Choose at least one person to add.");
    expect(empty.body).toContain('href="#term"');
    expect(empty.body).not.toContain('href="#people"');
  });

  it("add people: a stale answer shows the search again and never the ticks of the stale submission (REQ-SEC-049, #96)", async () => {
    const search = vi.fn(async () => ({ matches: [summary(H.ghost, "frank"), summary(H.sam, "bob")], more: false }));
    const addMembers = vi.fn(async () => ({ kind: "stale", why: "changed" }) as AdminResult<never>);
    const a = await app({ groups: { detail: vi.fn(async () => gd()), addMembers } as never, accounts: { search } as never });
    const r = await a.post("/admin/groups/GRPSALES1/members", { token: "tok-add", term: "b", [`p__${H.sam}`]: "1" }, "admin");
    expect(r.status).toBe(409);
    expect(textOf(r.body)).toContain("changed while you were looking at it");
    expect(search).toHaveBeenLastCalledWith(ACTOR, "b");
    expect(r.body).toContain(`name="p__${H.sam}"`);
    expect(r.body).not.toMatch(new RegExp(`name="p__${H.sam}"[^>]* checked`));
  });

  it("add people: back from a step-up the search is made again and the ticked people are ticked; a lost draft says so (#96)", async () => {
    const search = vi.fn(async () => ({ matches: [summary(H.ghost, "frank"), summary(H.sam, "bob")], more: false }));
    const addMembers = vi.fn(async () => ({ kind: "stepup", draftKey: "dkm" }) as AdminResult<never>);
    const draft = vi.fn(async (_a: unknown, k: string) => (k === "dkm" ? { term: "b", members: [H.sam] } : null));
    const a = await app({ groups: { detail: vi.fn(async () => gd()), addMembers } as never, accounts: { search } as never, draft: draft as never });
    const r = await a.post("/admin/groups/GRPSALES1/members", { token: "tok-add", term: "b", [`p__${H.sam}`]: "1" }, "admin");
    expect(r.headers["location"]).toBe(`/stepup?return_to=${encodeURIComponent("/admin/groups/GRPSALES1")}&draft=dkm`);
    const back = await a.get("/admin/groups/GRPSALES1?draft=dkm&stepped=1", "admin");
    expect(draft).toHaveBeenLastCalledWith(expect.anything(), "dkm", { kind: "group.member_add", objectRef: "GRPSALES1", token: "tok-add" });
    expect(search).toHaveBeenLastCalledWith(ACTOR, "b");
    expect(textOf(back.body)).toContain("You confirmed it is you. Check your entries and save again.");
    expect(back.body).toMatch(new RegExp(`name="p__${H.sam}"[^>]* checked`));
    expect(back.body).not.toMatch(new RegExp(`name="p__${H.ghost}"[^>]* checked`));
    // A ticked person who is not in the search any more, or a draft with no term, cannot be checked: say so instead of "check your entries".
    const lost = vi.fn(async (_a: unknown, k: string) => (k === "away" ? { term: "b", members: [H.erin] } : k === "bare" ? { term: "", members: [H.sam] } : null));
    const b = await app({ groups: { detail: vi.fn(async () => gd()), addMembers } as never, accounts: { search } as never, draft: lost as never });
    for (const key of ["away", "bare"]) {
      const page = await b.get(`/admin/groups/GRPSALES1?draft=${key}&stepped=1`, "admin");
      expect(textOf(page.body)).toContain("Your entries were not kept.");
      expect(textOf(page.body)).not.toContain("Check your entries and save again.");
    }
    const gone = await a.get("/admin/groups/GRPSALES1?draft=nope&stepped=1", "admin");
    expect(textOf(gone.body)).toContain("Your entries were not kept.");
    expect(gone.body).not.toContain(`name="p__${H.ghost}"`);
    await a.close();
    // Another admin changed the group during the step-up: no search and no ticks come back, only the box (#110).
    const c = await app({ groups: { detail: vi.fn(async () => gd()), addMembers } as never, accounts: { search } as never, draft: vi.fn(async () => "changed") as never });
    const moved = await c.get("/admin/groups/GRPSALES1?draft=dkm&stepped=1", "admin");
    expect(textOf(moved.body)).toContain("Sales team changed while you were looking at it. Nothing was changed.");
    expect(textOf(moved.body)).not.toContain("You confirmed it is you");
    expect(moved.body).not.toContain('name="p__');
  });

  it("add people with no match says so and offers no add button", async () => {
    const a = await app({ groups: { detail: vi.fn(async () => gd()) } as never, accounts: { search: vi.fn(async () => ({ matches: [], more: false })) } as never });
    const r = await a.post("/admin/groups/GRPSALES1/search", { term: "zzz" }, "admin");
    expect(textOf(r.body)).toContain('No account matches "zzz"');
    expect(r.body).not.toContain("Add to group");
  });

  it("rename and delete: a done result redirects; delete names the number of people and says nobody loses access; used by a scope is the refusal", async () => {
    const rename = vi.fn(async () => done("group_renamed"));
    const del = vi.fn(async () => done("group_deleted"));
    const a = await app({ groups: { detail: vi.fn(async () => gd()), rename, delete: del } as never });
    expect((await a.post("/admin/groups/GRPSALES1/rename", { token: "tok-rn", name: "Sales" }, "admin")).headers["location"]).toBe("/admin/groups/GRPSALES1?done=group_renamed");
    expect(rename).toHaveBeenCalledWith(ACTOR, "tok-rn", "GRPSALES1", { name: "Sales" });
    const g = await a.get("/admin/groups/GRPSALES1/delete", "admin");
    expect(textOf(g.body)).toContain("Delete the group Sales team?");
    expect(textOf(g.body)).toContain("The 3 people in it keep their accounts. No scope uses this group, so nobody loses access.");
    expect((await a.post("/admin/groups/GRPSALES1/delete", { token: "tok-del" }, "admin")).headers["location"]).toBe("/admin/groups?done=group_deleted");
    const b = await app({ groups: { detail: vi.fn(async () => gd({ mappedTo: [sales] })), delete: vi.fn(async () => ({ kind: "refused", reason: "group_in_use" }) as AdminResult<never>) } as never });
    const r = await b.post("/admin/groups/GRPSALES1/delete", { token: "t" }, "admin");
    expect(r.status).toBe(409);
    expect(textOf(r.body)).toContain("Sales team is used by Sales. Remove it from that scope first. Nothing was changed.");
  });

  it("an unknown group is not found; a hostile group name is text", async () => {
    const a = await app({ groups: { detail: vi.fn(async () => null) } as never });
    expect((await a.get("/admin/groups/NOPE", "admin")).status).toBe(404);
    const b = await app({ groups: { detail: vi.fn(async () => gd({}, group("GRPSALES1", `"><img src=x onerror=alert(1)>`, 1))) } as never });
    expect((await b.get("/admin/groups/GRPSALES1", "admin")).body).not.toContain("<img");
  });
});

describe("scopes (wireframes 10, 11)", () => {
  const sum = (over: Partial<ScopeSummary> = {}): ScopeSummary => ({ scope: sales, groups: [group("GRPSALES1", "Sales team", 8)], stewards: [{ account: ref(H.carol, "carol") }], broken: false, ...over });
  const org: ScopeSummary = { scope: scope("org", "Example Ltd", "org"), groups: [], stewards: [], broken: false };
  const list = (scopes: ScopeSummary[]) => vi.fn(async () => ({ scopes, forms: { "scope.create": tok("sc") } }));

  it("lists the org scope as a sentence and the group scopes in a table with groups, stewards, inactive stewards and the warnings", async () => {
    const finance = sum({ scope: scope("SCOPEFIN", "Finance"), groups: [group("GRPUNK1", null, 3)], stewards: [{ account: ref(H.erin, "fiona"), inactive: "not_member" }], pendingWithoutSteward: 3 });
    const projects = sum({ scope: scope("SCOPEPRJ", "Projects"), groups: [], stewards: [{ account: ref(H.erin, "fiona") }] });
    const a = await app({ scopes: { list: list([org, sum(), finance, projects]) } as never });
    const r = await a.get("/admin/scopes", "admin");
    const t = textOf(r.body);
    expect(t).toContain("Example Ltd");
    expect(t).toContain("Everyone in the organisation. Stewards: all administrators.");
    expect(t).toContain("Sales team (ref grps, 8 people)");
    expect(t).toContain("Unknown (ref grpu, 3 people)");
    expect(t).toContain("fiona (inactive: not a member)");
    expect(t).toContain("3 proposals waiting, no steward who can approve them");
    expect(t).toContain("Without a group, nobody can read Projects.");
    expect(r.body).not.toMatch(/delete scope/i);
    expect(t).not.toMatch(/version|title/i);
  });

  it("only the org scope: the empty text; a broken scope says nobody can read it", async () => {
    const a = await app({ scopes: { list: list([org]) } as never });
    expect(textOf((await a.get("/admin/scopes", "admin")).body)).toContain("No group scopes yet. Everything published so far is shared with the whole organisation.");
    await a.close();
    const b = await app({ scopes: { list: list([org, sum({ broken: true })]) } as never });
    expect(textOf((await b.get("/admin/scopes", "admin")).body)).toContain("Nobody can read Sales: Witan cannot read the members of one of its groups.");
  });

  const detail = (over: Partial<ScopeDetail> = {}): ScopeDetail => ({
    ...sum(),
    description: "Customer deals.",
    mapChoices: [group("GRPOFFICE", "Office", 12)],
    forms: { "scope.rename": tok("rn"), "scope.describe": tok("ds"), "scope.map": tok("map"), "steward.add": tok("sa") },
    unmapForms: { GRPSALES1: tok("um") } as ScopeDetail["unmapForms"],
    stewardRemoveForms: { [H.carol]: tok("sr") },
    ...over,
  });
  const scopeApp = (d: ScopeDetail | null, svc: Record<string, unknown> = {}) =>
    app({
      scopes: { detail: vi.fn(async () => d), ...svc } as never,
      groups: {
        // The map choices come from the scope detail, never from the group list (Rex): a list that differs must not show.
        list: vi.fn(async () => ({ groups: [{ ...group("GRPOTHER1", "Elsewhere", 3), mappedTo: [] }], forms: {} })),
        detail: vi.fn(async () => gd({ members: [ref(H.carol, "carol"), ref(H.erin, "wendy")] })),
      } as never,
    });

  it("one scope: description, groups with Remove, a select of the groups that do not read it yet, stewards with Remove, a select of members who are not stewards", async () => {
    const a = await scopeApp(detail());
    const r = await a.get("/admin/scopes/SCOPESALES", "admin");
    const t = textOf(r.body);
    expect(t).toContain("Description: Customer deals.");
    // What a person typed is a written voice; the label before it is the server's (Kai, DESIGN-B).
    expect(r.body).toContain('Description: <span class="written">Customer deals.</span>');
    expect(t).toContain("Groups that can read Sales");
    expect(r.body).toContain('aria-label="Remove Sales team from Sales"');
    expect(hiddenOf(r.body, "/admin/scopes/SCOPESALES/groups/remove", "token")).toBe("tok-um");
    expect(r.body).toMatch(/<select[^>]*id="group"[\s\S]*?Office \(ref grpo, 12 people\)/);
    expect(r.body).not.toContain("Elsewhere");
    expect(r.body).not.toMatch(/<select[^>]*id="group"[\s\S]*?<option value="GRPSALES1"/);
    expect(r.body).toMatch(/<select[^>]*id="handle"[\s\S]*?wendy/);
    expect(r.body).not.toMatch(/<select[^>]*id="handle"[\s\S]*?<option value="[A-Z0-9]*">carol/);
    expect(t).toContain("You need to confirm it is you to add or remove a steward.");
    expect(r.body).not.toMatch(/delete scope/i);
  });

  it("a scope whose name cannot be read says so and points to Rename scope (Uma S2)", async () => {
    const a = await scopeApp(detail({ scope: { ...sales, name: null } }));
    const r = await a.get("/admin/scopes/SCOPESALES", "admin");
    const t = textOf(r.body);
    expect(t).toContain("Unknown scope");
    expect(t).toContain("This scope's name cannot be read. Its groups and stewards are not affected. Give it its name again with Rename scope.");
    expect(r.body).toContain('href="/admin/scopes/SCOPESALES/rename"');
  });

  it("the last group and the last steward each carry their warning next to the removal control", async () => {
    const a = await scopeApp(detail());
    const t = textOf((await a.get("/admin/scopes/SCOPESALES", "admin")).body);
    expect(t).toContain("Without a group, nobody can read Sales, including its stewards.");
    expect(t).toContain("Without a steward, new proposals for Sales wait until you choose one. You will see how many are waiting.");
    const two = await scopeApp(detail({ groups: [group("GRPSALES1", "Sales team", 8), group("GRPOFFICE", "Office", 12)], stewards: [{ account: ref(H.carol, "carol") }, { account: ref(H.erin, "wendy") }], unmapForms: { GRPSALES1: tok("um"), GRPOFFICE: tok("um2") } as ScopeDetail["unmapForms"] }));
    const t2 = textOf((await two.get("/admin/scopes/SCOPESALES", "admin")).body);
    expect(t2).not.toContain("Without a group");
    expect(t2).not.toContain("Without a steward");
  });

  it("proposals waiting with no steward, an inactive steward and a scope with no group are each said in words", async () => {
    const a = await scopeApp(detail({ pendingWithoutSteward: 3, stewards: [{ account: ref(H.erin, "fiona"), inactive: "not_member" }], groups: [] }));
    const t = textOf((await a.get("/admin/scopes/SCOPESALES", "admin")).body);
    expect(t).toContain("Proposals waiting with no steward who can approve them: 3. Choose a steward.");
    expect(t).toContain("Inactive: no longer a member of Sales");
    expect(t).toContain("No group yet, so nobody can read Sales.");
  });

  it("the org scope page is text: no group or steward controls, a link to Settings", async () => {
    const a = await scopeApp({ ...org, description: null, mapChoices: [], forms: {}, unmapForms: {}, stewardRemoveForms: {} });
    const r = await a.get("/admin/scopes/org", "admin");
    expect(textOf(r.body)).toContain("Everyone in the organisation can read what is published here.");
    expect(textOf(r.body)).toContain("All administrators are stewards here. To add a steward, make the person an administrator.");
    expect(r.body).toContain('href="/admin/settings"');
    expect(r.body).not.toContain("<select");
  });

  it("each action posts the identifier from its form and returns to the scope with its done line", async () => {
    const map = vi.fn(async () => done("group_mapped"));
    const unmap = vi.fn(async () => done("group_unmapped"));
    const addSteward = vi.fn(async () => done("steward_added"));
    const removeSteward = vi.fn(async () => done("steward_removed"));
    const a = await scopeApp(detail(), { map, unmap, addSteward, removeSteward });
    const at = (r: { headers: Record<string, unknown> }) => r.headers["location"];
    expect(at(await a.post("/admin/scopes/SCOPESALES/groups", { token: "t1", group: "GRPOFFICE" }, "admin"))).toBe("/admin/scopes/SCOPESALES?done=group_mapped");
    expect(map).toHaveBeenCalledWith(ACTOR, "t1", "SCOPESALES", "GRPOFFICE");
    expect(at(await a.post("/admin/scopes/SCOPESALES/groups/remove", { token: "t2", group: "GRPSALES1" }, "admin"))).toBe("/admin/scopes/SCOPESALES?done=group_unmapped");
    expect(at(await a.post("/admin/scopes/SCOPESALES/stewards", { token: "t3", handle: H.erin }, "admin"))).toBe("/admin/scopes/SCOPESALES?done=steward_added");
    expect(addSteward).toHaveBeenCalledWith(ACTOR, "t3", "SCOPESALES", H.erin);
    expect(at(await a.post("/admin/scopes/SCOPESALES/stewards/remove", { token: "t4", handle: H.carol }, "admin"))).toBe("/admin/scopes/SCOPESALES?done=steward_removed");
    expect(removeSteward).toHaveBeenCalledWith(ACTOR, "t4", "SCOPESALES", H.carol);
  });

  it("a steward who is not a member is the refusal naming the scope; changed while looking shows the scope with the box", async () => {
    const a = await scopeApp(detail(), { addSteward: vi.fn(async () => ({ kind: "refused", reason: "steward_not_member" }) as AdminResult<never>) });
    const r = await a.post("/admin/scopes/SCOPESALES/stewards", { token: "t", handle: H.erin }, "admin");
    expect(r.status).toBe(409);
    expect(textOf(r.body)).toContain("is not a member of Sales");
    const b = await scopeApp(detail(), { map: vi.fn(async () => ({ kind: "stale", why: "changed" }) as AdminResult<never>) });
    const s = await b.post("/admin/scopes/SCOPESALES/groups", { token: "t", group: "GRPOFFICE" }, "admin");
    expect(s.status).toBe(409);
    expect(textOf(s.body)).toContain("Sales changed while you were looking at it.");
    expect(s.body).toMatch(/id="focus-box"/);
  });

  it("create: name, description and one group choice (none, an existing group, or a new group with the same name); no steward choice in the form", async () => {
    const create = vi.fn(async () => done("scope_created", { id: "SCOPENEW" }));
    const a = await app({ scopes: { list: list([org]), create } as never, groups: { list: vi.fn(async () => ({ groups: [{ ...group("GRPSALES1", "Sales team", 8), mappedTo: [] }], forms: {} })) } as never });
    const g = await a.get("/admin/scopes/new", "admin");
    const t = textOf(g.body);
    expect(t).toContain("Names that differ only in capital letters count as the same name.");
    expect(t).toContain("Create a new group with the same name");
    expect(g.body).not.toMatch(/name="(steward|handle)/);
    expect(hiddenOf(g.body, "/admin/scopes/new", "token")).toBe("tok-sc");
    const post = (fields: Record<string, string>) => a.post("/admin/scopes/new", { token: "tok-sc", ...fields }, "admin");
    expect((await post({ name: "Sales", description: "Deals", group: "GRPSALES1" })).headers["location"]).toBe("/admin/scopes/SCOPENEW?done=scope_created");
    expect(create).toHaveBeenLastCalledWith(ACTOR, "tok-sc", { name: "Sales", description: "Deals", group: { existing: "GRPSALES1" } });
    await post({ name: "Sales", group: "new:same-name" });
    expect(create).toHaveBeenLastCalledWith(ACTOR, "tok-sc", { name: "Sales", group: { newName: "Sales" } });
    await post({ name: "Sales", group: "" });
    expect(create).toHaveBeenLastCalledWith(ACTOR, "tok-sc", { name: "Sales" });
  });

  it("create errors: reserved name, taken name and an empty name are field errors with the input kept", async () => {
    for (const [key, text] of [["name_reserved", "This name is reserved. A scope cannot be called Private."], ["scope_name_taken", "A scope with this name already exists."], ["name_empty", "Enter a scope name."]] as const) {
      const a = await app({ scopes: { list: list([org]), create: vi.fn(async () => ({ kind: "invalid", fields: { name: key }, input: { name: "Private" } }) as AdminResult<never>) } as never, groups: { list: vi.fn(async () => ({ groups: [], forms: {} })) } as never });
      const r = await a.post("/admin/scopes/new", { token: "t", name: "Private", description: "d" }, "admin");
      expect(r.status).toBe(400);
      expect(textOf(r.body)).toContain(text);
      expect(r.body).toContain('value="Private"');
      expect(r.body).toContain('value="d"');
      await a.close();
    }
  });

  it("the new group of the same name taken is an error on the group choice", async () => {
    const a = await app({ scopes: { list: list([org]), create: vi.fn(async () => ({ kind: "invalid", fields: { group_name: "group_name_taken" }, input: {} }) as AdminResult<never>) } as never, groups: { list: vi.fn(async () => ({ groups: [], forms: {} })) } as never });
    const r = await a.post("/admin/scopes/new", { token: "t", name: "Sales", group: "new:same-name" }, "admin");
    expect(textOf(r.body)).toContain("A group with this name already exists.");
    expect(r.body).toContain('<a href="#group">');
  });

  it("rename and describe are pages of one field each, with the current value", async () => {
    const rename = vi.fn(async () => done("scope_saved"));
    const a = await scopeApp(detail(), { rename });
    const g = await a.get("/admin/scopes/SCOPESALES/rename", "admin");
    expect(textOf(g.body)).toContain("Rename Sales");
    expect(g.body).toContain('value="Sales"');
    expect((await a.post("/admin/scopes/SCOPESALES/rename", { token: "tok-rn", name: "Sales EMEA" }, "admin")).headers["location"]).toBe("/admin/scopes/SCOPESALES?done=scope_saved");
    expect(rename).toHaveBeenCalledWith(ACTOR, "tok-rn", "SCOPESALES", { name: "Sales EMEA" });
    const d = await a.get("/admin/scopes/SCOPESALES/describe", "admin");
    expect(textOf(d.body)).toContain("Change the description of Sales");
    expect(d.body).toContain('value="Customer deals."');
  });

  // #110: another admin changed the object during the step-up, or before the submit.
  it.each([
    ["/admin/groups/GRPSALES1/rename", "name", "Sales team"],
    ["/admin/scopes/SCOPESALES/rename", "name", "Sales"],
    ["/admin/scopes/SCOPESALES/describe", "description", "Customer deals."],
  ] as const)("%s shows the current state, never the entry, once its object changed", async (path, field, current) => {
    const gone = vi.fn(async () => ({ kind: "stale", why: "changed" }) as AdminResult<never>);
    const a = await app({
      groups: { detail: vi.fn(async () => gd()), rename: gone } as never,
      scopes: { detail: vi.fn(async () => detail()), rename: gone, describe: gone } as never,
      draft: vi.fn(async () => "changed") as never,
    });
    for (const r of [await a.get(`${path}?draft=dk&stepped=1`, "admin"), await a.post(path, { token: "t", [field]: "My entry" }, "admin")]) {
      expect(textOf(r.body)).toContain("changed while you were looking at it. Nothing was changed.");
      expect(textOf(r.body)).not.toContain("You confirmed it is you");
      expect(r.body).toContain(`value="${current}"`);
      expect(r.body).not.toContain("My entry");
    }
    expect(gone).toHaveBeenCalledOnce();
  });

  it("an unknown scope is not found, and a member never reaches a scope or group page", async () => {
    const a = await scopeApp(null);
    expect((await a.get("/admin/scopes/NOPE", "admin")).status).toBe(404);
    for (const p of ["/admin/scopes", "/admin/groups", "/admin/scopes/new", "/admin/groups/GRPSALES1"]) expect((await a.get(p, "member")).status).toBe(403);
  });
});

void summary;
