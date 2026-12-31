// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The admin input kept across a step-up (REQ-ADM-005 items 1 to 4, plan Task 3, Kai K4, M2): per page session by ID, 30 minutes, 20 drafts of 16 KiB at
// most, no secret field, no reset tick, and gone when its page session is revoked or signs out.
import { randomUUID } from "node:crypto";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import type { AdminActor, DraftKey, FormKind, FormToken, GroupId } from "../../src/admin/api.js";
import { DraftStore, MAX_DRAFT_BYTES } from "../../src/admin/drafts.js";
import { issueForm, type Bound } from "../../src/admin/forms.js";
import { buildAdminServices, type AdminServiceDeps } from "../../src/admin/services.js";
import { createSessions } from "../../src/auth/sessions.js";
import type { PersonHandle } from "../../src/directory/types.js";
import { insertBareUser } from "../helpers/accounts.js";
import { ManualClock } from "../helpers/keys.js";
import { startTestDb, type TestDb } from "../helpers/testdb.js";

const clock = (): ManualClock => new ManualClock(new Date("2026-12-09T10:00:00Z"));

describe("the draft store", () => {
  it("returns a draft to its own session only, until it is dropped at submit or is 30 minutes old", () => {
    const c = clock();
    const drafts = new DraftStore(c);
    const key = drafts.keep("s1", "group.rename", "g1", { group_name: "Sales" }, {}) ?? "";
    expect(key).toMatch(/^[0-9a-z]{26}$/);
    expect(drafts.get("s2", key)).toBeNull();
    expect(drafts.get("s1", key)).toEqual({ kind: "group.rename", objectRef: "g1", input: { group_name: "Sales" }, bound: {} });
    drafts.drop("s1", key);
    expect(drafts.get("s1", key)).toBeNull();
    const old = drafts.keep("s1", "group.rename", "g1", { group_name: "Sales" }, {}) ?? "";
    c.advanceMinutes(30);
    expect(drafts.get("s1", old)).not.toBeNull();
    c.advanceMinutes(1 / 60_000);
    expect(drafts.get("s1", old)).toBeNull();
  });

  it("discards an old draft by itself, with nobody asking for it (REQ-ADM-005 item 1, Kai L2)", () => {
    vi.useFakeTimers();
    try {
      const c = clock();
      const drafts = new DraftStore(c);
      const stop = drafts.startPruning();
      const held = (): number => (drafts as unknown as { bySession: Map<string, unknown> }).bySession.size;
      drafts.keep("s1", "group.rename", "g1", { group_name: "Sales" }, {});
      c.advanceMinutes(30);
      vi.advanceTimersByTime(60_000);
      expect(held()).toBe(1);
      c.advanceMinutes(1);
      vi.advanceTimersByTime(60_000);
      expect(held()).toBe(0);
      stop();
      expect(vi.getTimerCount()).toBe(0);
    } finally {
      vi.useRealTimers();
    }
  });

  // REQ-ADM-005 item 1 (Rex, Remy I1, Kai I2): a draft is keyed to its form, and the submit of that form discards it whatever the outcome.
  it("refills only the form it was kept for, and its form's submit drops it", () => {
    const drafts = new DraftStore(clock());
    const key = drafts.keep("s1", "group.rename", "g1", { group_name: "Sales EU" }, {}) ?? "";
    const other = drafts.keep("s1", "scope.rename", "sc1", { name: "Ops" }, {}) ?? "";
    expect(drafts.get("s1", key, { kind: "group.rename", objectRef: "g2" })).toBeNull();
    expect(drafts.get("s1", key, { kind: "group.create", objectRef: "g1" })).toBeNull();
    expect(drafts.get("s1", key, { kind: "group.rename", objectRef: "g1" })?.input).toEqual({ group_name: "Sales EU" });
    drafts.dropForm("s2", "group.rename", "g1");
    expect(drafts.get("s1", key, { kind: "group.rename", objectRef: "g1" })).not.toBeNull();
    drafts.dropForm("s1", "group.rename", "g1");
    expect(drafts.get("s1", key, { kind: "group.rename", objectRef: "g1" })).toBeNull();
    expect(drafts.get("s1", other, { kind: "scope.rename", objectRef: "sc1" })).not.toBeNull();
  });

  it("refuses the 21st draft of a session and a draft over 16 KiB", () => {
    const drafts = new DraftStore(clock());
    for (let i = 0; i < 20; i++) expect(drafts.keep("s1", "group.create", "new", { group_name: `g${i}` }, {})).not.toBeNull();
    expect(drafts.keep("s1", "group.create", "new", { group_name: "one more" }, {})).toBeNull();
    expect(drafts.keep("s2", "group.create", "new", { group_name: "x" }, {})).not.toBeNull();
    expect(drafts.keep("s3", "scope.describe", "sc", { description: "x".repeat(MAX_DRAFT_BYTES) }, {})).toBeNull();
  });

  it("keeps a form's choices, not only its text: ticked groups and roles, the access mode, the grant cells and the grants to give again; a malformed choice keeps nothing (Quinn Q1)", () => {
    const drafts = new DraftStore(clock());
    const created = { name: "erin", groups: ["7d0c2a4e-1f6b-4c1e-9a55-0c3b8e2f6a10"] };
    expect(drafts.get("s1", drafts.keep("s1", "account.create", "new", created, {}) ?? "")?.input).toEqual(created);
    const roles = { admin: true, stewardOf: ["SC1", "SC2"] };
    expect(drafts.get("s1", drafts.keep("s1", "account.roles", "h", roles, {}) ?? "")?.input).toEqual(roles);
    const members = { term: "fra", members: ["GHOST9QXA2BHD4TRW6YJ"] };
    expect(drafts.get("s1", drafts.keep("s1", "group.member_add", "G1", members, {}) ?? "")?.input).toEqual(members);
    const approve = {
      access: "choose" as const,
      cells: [
        { selector: { kind: "scope" as const, scopeId: "SC1" as never }, action: "propose" as const, effect: "allow" as const },
        { selector: { kind: "org" as const }, action: "read" as const, effect: "deny" as const },
        { selector: { kind: "private" as const }, action: "delete" as const, effect: "unset" as const },
      ],
      giveAgain: [{ selector: { kind: "groups" as const }, action: "read" as const, effect: "allow" as const }],
    };
    const key = drafts.keep("s1", "agent.approve", "A1", approve, {}) ?? "";
    expect(drafts.get("s1", key)?.input).toEqual(approve);
    // What comes back is a copy: changing it changes nothing kept.
    (drafts.get("s1", key)?.input.cells as unknown as unknown[]).length = 0;
    expect(drafts.get("s1", key)?.input.cells).toHaveLength(3);
    for (const bad of [
      { groups: "g1" },
      { groups: [1] },
      { members: "h" },
      { admin: "on" },
      { access: "everything" },
      { cells: [{ selector: { kind: "org" }, action: "read", effect: "maybe" }] },
      { cells: [{ selector: { kind: "elsewhere" }, action: "read", effect: "allow" }] },
      { cells: [{ selector: { kind: "org" }, action: "fly", effect: "allow" }] },
      { giveAgain: [{ selector: { kind: "org" }, action: "read", effect: "unset" }] },
    ]) {
      expect(drafts.keep("s1", "agent.grants", "A1", bad as never, {}), JSON.stringify(bad)).toBeNull();
    }
  });

  it("holds no secret: a password, code or token field is refused by type and at run time; the reset tick is never kept", () => {
    const drafts = new DraftStore(clock());
    // @ts-expect-error a draft has no password field
    expect(drafts.keep("s1", "account.create", "new", { name: "a", password: "pw" }, {})).toBeNull();
    // @ts-expect-error a draft has no code field
    expect(drafts.keep("s1", "account.reset", "h", { reason: "lost", code: "123456" }, {})).toBeNull();
    // @ts-expect-error a draft has no anti-forgery token
    expect(drafts.keep("s1", "account.reset", "h", { csrf: "t" }, {})).toBeNull();
    // @ts-expect-error the reset tick is not a draft field
    const key = drafts.keep("s1", "account.reset", "h", { reason: "lost_device", reset_tick: "on" }, {}) ?? "";
    expect(drafts.get("s1", key)?.input).toEqual({ reason: "lost_device" });
    expect(drafts.keep("s1", "group.rename", "g", { group_name: ["a", "b"] as unknown as string }, {})).toBeNull();
  });
});

describe("drafts go with their page session, by its ID", () => {
  let db: TestDb;
  beforeAll(async () => {
    db = await startTestDb();
  });
  afterAll(async () => db?.stop());

  it("revoking the other sessions of the account leaves this session's draft; sign-out (every session) drops it", async () => {
    const c = clock();
    const sessions = createSessions(db.app, c);
    const drafts = new DraftStore(c);
    sessions.addSessionRevoker((ids) => drafts.dropSessions(ids));
    const handle = `h-${randomUUID()}` as PersonHandle;
    await insertBareUser(db.pool, handle);
    const here = await sessions.createPageSession(handle, {});
    const there = await sessions.createPageSession(handle, {});
    const mine = drafts.keep(here.id, "group.rename", "g1", { group_name: "A" }, {}) ?? "";
    const theirs = drafts.keep(there.id, "group.rename", "g1", { group_name: "B" }, {}) ?? "";
    await sessions.revokeOtherSessions(handle, here.id);
    expect(drafts.get(here.id, mine)).not.toBeNull();
    expect(drafts.get(there.id, theirs)).toBeNull();
    await sessions.revokeSessionsFor(handle);
    expect(drafts.get(here.id, mine)).toBeNull();
  });

  it("the services refill a draft only on its own form; a submit drops it only when its token is that form's, whatever the outcome", async () => {
    const c = clock();
    const sessions = createSessions(db.app, c);
    const drafts = new DraftStore(c);
    const handle = `h-${randomUUID()}` as PersonHandle;
    await insertBareUser(db.pool, handle);
    const here = await sessions.createPageSession(handle, {});
    const actor = { handle, pageSessionId: here.id } as AdminActor;
    const s = buildAdminServices({ pool: db.app, drafts, sessions, keys: { serving: () => false } } as unknown as AdminServiceDeps);
    const g1 = randomUUID() as GroupId;
    const g2 = randomUUID() as GroupId;
    // This harness has no audit log: an action that gets past its checks fails, which is one more outcome.
    const quiet = (p: Promise<unknown>) => p.catch(() => undefined);
    /** The form a page shows again: its new token, bound to an unchanged object. */
    const shown = async (kind: FormKind, objectRef: string) => ({ kind, objectRef, token: await issueForm(db.app, here.id, kind, objectRef, {}) });
    const key = drafts.keep(here.id, "group.rename", g1 as string, { group_name: "Sales EU" }, {}) as DraftKey;
    expect(await s.draft(actor, key, await shown("group.rename", g2 as string))).toBeNull();
    expect(await s.draft(actor, key, await shown("group.rename", g1 as string))).toEqual({ group_name: "Sales EU" });
    // Rex round 2: a submit for group B carrying group A's token, a token of another kind for A, a token of another session and no token at all drop
    // nothing (each is refused by the action).
    const elsewhere = await sessions.createPageSession(handle, {});
    await quiet(s.groups.rename(actor, await issueForm(db.app, here.id, "group.rename", g1 as string, {}), g2, { name: "Other" }));
    await quiet(s.groups.delete(actor, await issueForm(db.app, here.id, "group.delete", g1 as string, {}), g1));
    await quiet(s.groups.rename(actor, await issueForm(db.app, elsewhere.id, "group.rename", g1 as string, {}), g1, { name: "Other" }));
    await quiet(s.groups.rename(actor, "not-a-token" as FormToken, g1, { name: "Other" }));
    expect(await s.draft(actor, key, await shown("group.rename", g1 as string))).not.toBeNull();
    // Its own form drops it, even when the submit is refused (here: invalid, then unavailable).
    await quiet(s.groups.rename(actor, await issueForm(db.app, here.id, "group.rename", g1 as string, {}), g1, { name: "" }));
    expect(await s.draft(actor, key, await shown("group.rename", g1 as string))).toBeNull();
    const again = drafts.keep(here.id, "group.rename", g1 as string, { group_name: "Sales EU" }, {}) as DraftKey;
    await quiet(s.groups.rename(actor, await issueForm(db.app, here.id, "group.rename", g1 as string, {}), g1, { name: "Sales EU" }));
    expect(await s.draft(actor, again, await shown("group.rename", g1 as string))).toBeNull();
    // The group add form keeps a draft too (#96): its own submit drops it, so Back to ?draft=K&stepped=1 afterwards brings no ticks back.
    const added = drafts.keep(here.id, "group.member_add", g1 as string, { term: "fra", members: ["x"] }, {}) as DraftKey;
    await quiet(s.groups.addMembers(actor, await issueForm(db.app, here.id, "group.member_add", g1 as string, {}), g2, { handles: [], term: "fra" }));
    expect(await s.draft(actor, added, await shown("group.member_add", g1 as string))).not.toBeNull();
    await quiet(s.groups.addMembers(actor, await issueForm(db.app, here.id, "group.member_add", g1 as string, {}), g1, { handles: ["x" as PersonHandle], term: "fra" }));
    expect(await s.draft(actor, added, await shown("group.member_add", g1 as string))).toBeNull();
  });

  // REQ-ADM-005 item 6, for every form that keeps input (#110): the new token of the page is bound to the object as it is now.
  const APPROVE: Bound = { agents: 3, earlier: ["org:|read|deny"], scopes: ["s1"] };
  it.each<[string, FormKind, Bound, Bound, boolean]>([
    ["an account created: nothing it could change with", "account.create", {}, {}, true],
    ["the roles of an account, unchanged", "account.roles", { users: 4, stewards: ["s1"] }, { stewards: ["s1"], users: 4 }, true],
    ["the roles of an account another admin changed", "account.roles", { users: 4, stewards: ["s1"] }, { users: 4, stewards: ["s1", "s2"] }, false],
    ["a role save that had confirmed its warning", "account.roles", { users: 4, stewards: [], confirmed: "no_admin_factor" }, { users: 4, stewards: [] }, true],
    ["a reset of an account whose factors changed", "account.reset", { users: 4, record: 7 }, { users: 4, record: 8 }, false],
    ["a group renamed by another admin", "group.rename", { groups: 1 }, { groups: 2 }, false],
    ["people to add to a group that changed", "group.member_add", { groups: 1 }, { groups: 2 }, false],
    ["a scope that changed", "scope.describe", { scopes: 1 }, { scopes: 2 }, false],
    ["the window, changed by another admin", "setting.window", { window: 7200, pending: null }, { window: 7200, pending: "2026-12-09T12:00:00Z" }, false],
    ["the organisation name, changed", "setting.org_name", { scopes: 1 }, { scopes: 2 }, false],
    ["a signing key replaced by another admin", "key.rotate", { current: "k1" }, { current: "k2" }, false],
    ["a signing key that went from current to retired", "key.revoke", { state: "current" }, { state: "retired" }, false],
    ["the access of an agent, unchanged", "agent.grants", { agents: 3 }, { agents: 3 }, true],
    ["the access of an agent another admin changed", "agent.grants", { agents: 3 }, { agents: 4 }, false],
    ["an approval, with a scope made since: nothing of the agent changed", "agent.approve", APPROVE, { ...APPROVE, scopes: ["s1", "s2"] }, true],
    ["an approval of an agent that was reset", "agent.approve", APPROVE, { ...APPROVE, agents: 4 }, false],
    ["an approval whose earlier grant expired", "agent.approve", APPROVE, { ...APPROVE, earlier: [] }, false],
  ])("a kept draft comes back only while its object is in the state it was submitted in: %s", async (_name, kind, submitted, now, back) => {
    const c = clock();
    const sessions = createSessions(db.app, c);
    const drafts = new DraftStore(c);
    const handle = `h-${randomUUID()}` as PersonHandle;
    await insertBareUser(db.pool, handle);
    const actor = { handle, pageSessionId: (await sessions.createPageSession(handle, {})).id } as AdminActor;
    const s = buildAdminServices({ pool: db.app, drafts, sessions, keys: { serving: () => false } } as unknown as AdminServiceDeps);
    const key = drafts.keep(actor.pageSessionId, kind, "o1", { name: "kept" }, submitted) as DraftKey;
    const shown = (bound: Bound, ref = "o1") => issueForm(db.app, actor.pageSessionId, kind, ref, bound);
    expect(await s.draft(actor, key, { kind, objectRef: "o1", token: await shown(now) })).toEqual(back ? { name: "kept" } : "changed");
    // Without a token of this very form there is nothing to compare with: never the kept values.
    expect(await s.draft(actor, key, { kind, objectRef: "o1", token: undefined })).toBe("changed");
    expect(await s.draft(actor, key, { kind, objectRef: "o1", token: await shown(submitted, "o2") })).toBe("changed");
  });
});
