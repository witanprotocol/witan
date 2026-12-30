// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The accounts section's read models and actions (plan Task 8; REQ-ADM-010 to 015, REQ-PRIN-024, 026, 030 to 032, REQ-SEC-016, 062 item 4, 076 item 3).
// TC-AUTH-050 server shape, TC-AUTH-051 (a) to (d), TC-AUTH-055, TC-AUTH-011 admin revoke, TC-AUTH-030 admin re-enable.
import { randomUUID } from "node:crypto";
import type { PersonRecord } from "../../src/accounts/record.js";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { createAccount, CREATE_FORM_REF } from "../../src/admin/accounts-create.js";
import {
  accountByHandle,
  accountDetail,
  disableAccount,
  enableAccount,
  listPage,
  reenableAccountPassword,
  removeDisplayName,
  resetAccount,
  revokeAccountSessions,
  saveRoles,
  searchAccounts,
  setDisplayName,
  type AccountServiceDeps,
} from "../../src/admin/accounts.js";
import type { AccountActionKind, AdminActor, FormToken, ScopeId } from "../../src/admin/api.js";
import { DraftStore } from "../../src/admin/drafts.js";
import { issueForm } from "../../src/admin/forms.js";
import type { PersonHandle } from "../../src/directory/types.js";
import { NO_WAIT, PASSWORD, startFactorWorld, type FactorWorld } from "../helpers/factors.js";

const uniq = (p: string): string => `${p}${randomUUID().slice(0, 8)}`;

describe("the accounts section", () => {
  let w: FactorWorld;
  let d: AccountServiceDeps;

  beforeAll(async () => {
    w = await startFactorWorld();
    await w.boot({ throttle: NO_WAIT });
    d = { pool: w.k.db.app, audit: w.audit.audit, accounts: w.store, ring: w.ring, keys: w.k.keys, clock: w.clock, records: w.store, totpDisabled: (h) => w.guard.totpDisabled(h), sessions: w.sessions };
  });
  afterAll(async () => {
    await w?.stop();
  });

  const pool = () => w.k.db.pool;
  /** An admin with a TOTP factor and a page session; fresh unless told otherwise; with `held`, its factor is in a hold (REQ-SEC-077 item 4). */
  const newAdmin = async (o: { fresh?: boolean; held?: boolean } = {}): Promise<AdminActor> => {
    const handle = await w.mkUser(uniq("admin"), { admin: true });
    await w.bindTotp(handle);
    if (o.held) {
      const r = await w.store.changeRecord(handle, (rec) => {
        if (rec.totp) rec.totp.holdEndsAt = new Date(w.clock.now().getTime() + 3600_000).toISOString();
      });
      if (r.kind !== "ok") throw new Error(r.kind);
    }
    const s = await w.sessions.createPageSession(handle, o.fresh === false ? { factorKind: "totp" } : { factorKind: "totp", secondFactorAt: w.clock.now() });
    return { handle, pageSessionId: s.id } as AdminActor;
  };
  const formFor = async (actor: AdminActor, handle: PersonHandle, kind: AccountActionKind): Promise<FormToken> => {
    const detail = await accountDetail(d, actor, handle);
    const t = detail?.forms[kind];
    if (!t) throw new Error(`${kind} is not offered`);
    return t;
  };
  /** Class M guard state, written as the guard writes it (the row's trigger asks for `witan.guard`). */
  const setGuard = async (h: string, set: string): Promise<void> => {
    const c = await pool().connect();
    try {
      await c.query("begin");
      await c.query("select set_config('witan.guard', '1', true)");
      await c.query("insert into account_guard (subject, kind) values ($1, 'person') on conflict (subject) do nothing", [h]);
      await c.query(`update account_guard set ${set} where subject = $1`, [h]);
      await c.query("commit");
    } finally {
      c.release();
    }
  };
  const noticeRecipients = async (h: string, kind: string): Promise<string[]> =>
    (await pool().query<{ p: string }>("select person_handle as p from notices where subject_handle = $1 and kind = $2 order by 1", [h, kind])).rows.map((r) => r.p);
  const enabledAdmins = async (): Promise<string[]> =>
    (await pool().query<{ h: string }>("select p.person_handle as h from users u join persons p on p.id = u.person_id where u.is_admin and u.status = 'active' order by 1")).rows.map((r) => r.h);
  const holderAndAdmins = async (h: string): Promise<string[]> => [...new Set([h, ...(await enabledAdmins())])].sort();
  const actionsOf = async (h: string): Promise<string[]> => (await pool().query<{ action: string }>("select action from audit_records where refs::text like '%' || $1 || '%' order by seq", [h])).rows.map((r) => r.action);

  describe("read models", () => {
    it("the list puts admins first and sorts by name, 50 a page, and offers the create form", async () => {
      const actor = await newAdmin();
      for (let i = 0; i < 3; i++) await w.mkUser(uniq("zz-member"));
      const first = await listPage(d, actor, { page: 1 });
      expect(first.page).toBe(1);
      expect(first.accounts.length).toBeLessThanOrEqual(50);
      const admins = first.accounts.filter((a) => a.admin).length;
      expect(first.accounts.slice(0, admins).every((a) => a.admin)).toBe(true);
      expect(first.forms["account.create"]).toBeDefined();
      expect((await listPage(d, actor, { page: 9999 })).page).toBe(first.pages);
    });

    it("search matches a part of a name by key form, never a part of a handle; by handle needs the full handle, spaces and case ignored", async () => {
      const actor = await newAdmin();
      const name = uniq("Quentin");
      const h = await w.mkUser(name);
      const found = await searchAccounts(d, actor, name.slice(0, 9).toUpperCase());
      expect(found.matches.map((m) => m.handle)).toContain(h);
      expect((await searchAccounts(d, actor, h.slice(0, 10))).matches).toEqual([]);
      expect(await accountByHandle(d, actor, ` ${h.slice(0, 13).toUpperCase()} ${h.slice(13)} `)).toBe(h);
      expect(await accountByHandle(d, actor, h.slice(0, 20))).toBeNull();
    });

    it("the detail shows only the facts of REQ-ADM-010: never the length flag, credential names, bind times, recovery code count or an email", async () => {
      const actor = await newAdmin();
      const h = await w.mkUser(uniq("Rita"));
      await w.bindTotp(h);
      const detail = await accountDetail(d, actor, h);
      expect(detail?.account).toMatchObject({ readable: true, handle: h, admin: false, status: "enabled", awaitingSetup: false, factors: { totp: 1, passkey: 0 }, passwordDisabled: false });
      const json = JSON.stringify(detail);
      for (const word of ["passwordLong", "Long", "email", "addedAt", "recovery", "lastSignIn", "secret"]) expect(json).not.toContain(word);
      expect(Object.keys(detail?.forms ?? {}).sort()).toEqual(["account.disable", "account.display_name", "account.reset", "account.roles", "account.sessions_revoke"]);
      // The actor's own account offers no reset and no disable.
      expect(Object.keys((await accountDetail(d, actor, actor.handle))?.forms ?? {}).sort()).toEqual(["account.display_name", "account.roles", "account.sessions_revoke"]);
    });

    it("a rising failure count is shown from 10 and not below (REQ-ADM-012)", async () => {
      const actor = await newAdmin();
      const h = await w.mkUser(uniq("Sam"));
      await setGuard(h, "pw_failures = 9");
      expect((await accountDetail(d, actor, h))?.account).not.toHaveProperty("failures");
      await setGuard(h, "pw_failures = 10");
      expect((await accountDetail(d, actor, h))?.account).toMatchObject({ failures: 10 });
    });

    it("the hold shown is only the hold after a reset or recovery, never the first-binding password hold (Uma M2)", async () => {
      const actor = await newAdmin();
      const h = await w.mkUser(uniq("Hal"));
      await w.bindTotp(h);
      const later = (ms: number): string => new Date(w.clock.now().getTime() + ms).toISOString();
      const set = async (f: (t: NonNullable<PersonRecord["totp"]>) => void): Promise<void> => {
        const r = await w.store.changeRecord(h, (rec) => void (rec.totp ? f(rec.totp) : undefined));
        if (r.kind !== "ok") throw new Error(r.kind);
      };
      await set((t) => void (t.passwordHoldEndsAt = later(86_400_000)));
      expect((await accountDetail(d, actor, h))?.account).not.toHaveProperty("holdUntil");
      await set((t) => void (t.holdEndsAt = later(3_600_000)));
      expect((await accountDetail(d, actor, h))?.account).toMatchObject({ holdUntil: later(3_600_000) });
    });
  });

  describe("actions", () => {
    it("a held admin session signs a member out everywhere, but signing out, turning off or removing another admin is `held`; not fresh and not held is `stepup` (TC-AUTH-050)", async () => {
      const held = await newAdmin({ fresh: false, held: true });
      const member = await w.mkUser(uniq("member"));
      const other = await newAdmin();
      const mine = await issueForm(w.k.db.app, held.pageSessionId, "account.sessions_revoke", member, {});
      expect(await revokeAccountSessions(d, held, mine, member)).toEqual({ kind: "done", line: "signed_out" });
      const toOther = await issueForm(w.k.db.app, held.pageSessionId, "account.sessions_revoke", other.handle, {});
      expect((await revokeAccountSessions(d, held, toOther, other.handle)).kind).toBe("held");
      const disableOther = await issueForm(w.k.db.app, held.pageSessionId, "account.disable", other.handle, {});
      expect((await disableAccount(d, held, disableOther, other.handle)).kind).toBe("held");
      const roles = await issueForm(w.k.db.app, held.pageSessionId, "account.roles", other.handle, {});
      expect((await saveRoles(d, held, roles, other.handle, { admin: false, stewardOf: [] })).kind).toBe("held");
      const notFresh = await newAdmin({ fresh: false });
      const own = await issueForm(w.k.db.app, notFresh.pageSessionId, "account.roles", notFresh.handle, {});
      // The step-up keeps the ticked boxes for the form to show again (Quinn Q1).
      const drafts = new DraftStore(w.clock);
      const up = await saveRoles({ ...d, drafts }, notFresh, own, notFresh.handle, { admin: false, stewardOf: ["SC1" as ScopeId] });
      expect(up.kind).toBe("stepup");
      expect(drafts.get(notFresh.pageSessionId, up.kind === "stepup" ? up.draftKey : "", { kind: "account.roles", objectRef: notFresh.handle })?.input).toEqual({ admin: false, stewardOf: ["SC1"] });
    });

    it("signing out everywhere ends every page session and tells the holder only", async () => {
      const actor = await newAdmin();
      const h = await w.mkUser(uniq("out"));
      await w.sessions.createPageSession(h, {});
      expect(await revokeAccountSessions(d, actor, await formFor(actor, h, "account.sessions_revoke"), h)).toEqual({ kind: "done", line: "signed_out" });
      expect(await w.liveSessions(h)).toBe(0);
      expect(await noticeRecipients(h, "signed_out_everywhere")).toEqual([h]);
      expect(await actionsOf(h)).toContain("account.sessions_revoke");
    });

    it("turning an account off ends its sessions and its sign-in; turning it back on lets it in; both tell the holder and every admin", async () => {
      const actor = await newAdmin();
      const name = uniq("off");
      const h = await w.mkUser(name);
      await w.sessions.createPageSession(h, {});
      expect(await disableAccount(d, actor, await formFor(actor, h, "account.disable"), h)).toEqual({ kind: "done", line: "account_off" });
      expect(await w.liveSessions(h)).toBe(0);
      expect((await w.browser("10.21.0.1").signin(name, PASSWORD)).statusCode).toBe(401);
      expect(await noticeRecipients(h, "account_disabled")).toEqual(await holderAndAdmins(h));
      expect(await enableAccount(d, actor, await formFor(actor, h, "account.enable"), h)).toEqual({ kind: "done", line: "account_on" });
      expect((await w.browser("10.21.0.2").signin(name, PASSWORD)).statusCode).toBe(303);
      expect(await noticeRecipients(h, "account_enabled")).toEqual(await holderAndAdmins(h));
      expect(await actionsOf(h)).toEqual(expect.arrayContaining(["account.disable", "account.enable"]));
    });

    it("an admin turning off their own account is refused with `self_disable`, even with other admins", async () => {
      const actor = await newAdmin();
      await newAdmin();
      const own = await issueForm(w.k.db.app, actor.pageSessionId, "account.disable", actor.handle, {});
      expect(await disableAccount(d, actor, own, actor.handle)).toEqual({ kind: "refused", reason: "self_disable" });
      expect(await enabledAdmins()).toContain(actor.handle);
    });

    it("a two-tab run: a form bound to the users generation is `stale` after another action changed the account", async () => {
      const actor = await newAdmin();
      const h = await w.mkUser(uniq("twotab"));
      const disable = await formFor(actor, h, "account.disable");
      const roles = await formFor(actor, h, "account.roles");
      expect((await saveRoles(d, actor, roles, h, { admin: true, stewardOf: [] })).kind).toBe("done");
      expect(await disableAccount(d, actor, disable, h)).toEqual({ kind: "stale", why: "changed" });
    });

    it("granting and removing the admin role tells the holder and every admin and records it; a steward role of a group scope saves with it, never one of the org scope", async () => {
      const actor = await newAdmin();
      const h = await w.mkUser(uniq("role"));
      const org = (await pool().query<{ id: string }>("select id from scopes where kind = 'org' limit 1")).rows[0]?.id as ScopeId;
      const scope = `sc_${randomUUID().replace(/-/g, "").slice(0, 26)}` as ScopeId;
      const group = randomUUID();
      await pool().query("insert into scopes (id, org_id, kind) values ($1, $2, 'group')", [scope, w.k.keys.currentOrgId]);
      await pool().query("insert into groups (id, sealed_name) values ($1, decode('00', 'hex'))", [group]);
      await pool().query("insert into scope_groups (scope_id, group_id) values ($1, $2)", [scope, group]);
      await pool().query("insert into group_members (group_id, person_id) select $1, id from persons where person_handle = $2", [group, h]);
      expect(await saveRoles(d, actor, await formFor(actor, h, "account.roles"), h, { admin: false, stewardOf: [org] })).toEqual({ kind: "stale", why: "changed" });
      expect(await saveRoles(d, actor, await formFor(actor, h, "account.roles"), h, { admin: true, stewardOf: [scope] })).toEqual({ kind: "done", line: "admin_role_changed" });
      expect(await noticeRecipients(h, "admin_granted")).toEqual(await holderAndAdmins(h));
      expect((await accountDetail(d, actor, h))?.account.stewardOf.map((s) => s.id)).toEqual([scope]);
      expect(await saveRoles(d, actor, await formFor(actor, h, "account.roles"), h, { admin: false, stewardOf: [] })).toEqual({ kind: "done", line: "admin_role_changed" });
      expect(await noticeRecipients(h, "admin_removed")).toContain(h);
      expect(await actionsOf(h)).toEqual(expect.arrayContaining(["account.role", "steward.add", "steward.remove"]));
    });

    it("a steward role on a group scope needs membership of a mapped group (`steward_not_member`)", async () => {
      const actor = await newAdmin();
      const h = await w.mkUser(uniq("stew"));
      const scope = `sc_${randomUUID().replace(/-/g, "").slice(0, 20)}`;
      await pool().query("insert into scopes (id, org_id, kind) values ($1, $2, 'group')", [scope, w.k.keys.currentOrgId]);
      expect(await saveRoles(d, actor, await formFor(actor, h, "account.roles"), h, { admin: false, stewardOf: [scope as ScopeId] })).toEqual({ kind: "refused", reason: "steward_not_member" });
    });

    it("an account awaiting setup gets no role and no reset, even from a crafted POST", async () => {
      const actor = await newAdmin();
      const made = await createAccount(d, actor, await issueForm(w.k.db.app, actor.pageSessionId, "account.create", CREATE_FORM_REF, {}), { name: uniq("Nina"), groups: [] });
      const h = made.kind === "done" && made.value ? made.value.handle : ("" as PersonHandle);
      const detail = await accountDetail(d, actor, h);
      expect(detail?.setup).toMatchObject({ code: "live" });
      expect(Object.keys(detail?.forms ?? {}).sort()).toEqual(["account.disable", "account.display_name", "account.setup_code", "account.setup_code_cancel"]);
      const roles = await issueForm(w.k.db.app, actor.pageSessionId, "account.roles", h, {});
      expect(await saveRoles(d, actor, roles, h, { admin: true, stewardOf: [] })).toEqual({ kind: "refused", reason: "role_before_setup" });
      const reset = await issueForm(w.k.db.app, actor.pageSessionId, "account.reset", h, {});
      expect(await resetAccount(d, actor, reset, h, { reason: "other", tick: true })).toEqual({ kind: "stale", why: "changed" });
      // Turned off while waiting: turning it back on and the display name are offered, no setup code (Quinn Q3).
      expect(await disableAccount(d, actor, detail?.forms["account.disable"] as FormToken, h)).toMatchObject({ kind: "done" });
      expect(Object.keys((await accountDetail(d, actor, h))?.forms ?? {}).sort()).toEqual(["account.display_name", "account.enable"]);
    });

    // REQ-PRIN-026 items 2, 3 and 5, #107.
    describe("the name shown to colleagues", () => {
      const nameOf = async (h: PersonHandle) => {
        const o = await w.store.openRecord(h);
        return o.kind === "ok" ? o.record.displayName : o.kind;
      };
      const changes = async (h: string) =>
        (await pool().query<{ change: string; refs: unknown }>("select attrs->>'change' as change, refs from audit_records where action = 'account.display_name' and refs::text like '%' || $1 || '%' order by seq", [h])).rows.map((r) => r.change);
      const set = async (actor: AdminActor, h: PersonHandle, name: string) => setDisplayName(d, actor, await formFor(actor, h, "account.display_name"), h, { name });

      it("is set, changed and removed by an admin, each recorded without the name; the same name again and a refused one change nothing", async () => {
        const actor = await newAdmin();
        const h = await w.mkUser(uniq("disp"));
        const [first, second] = [uniq("Carol "), uniq("Caroline ")];
        const saved = { kind: "done", line: "display_name_saved" };
        expect(await set(actor, h, ` ${first}\u200b `)).toEqual(saved);
        expect(await nameOf(h)).toBe(first);
        expect((await accountDetail(d, actor, h))?.account).toMatchObject({ displayName: first });
        const at = async () => (await w.store.openRecord(h)) as { record: PersonRecord };
        const { generation } = (await at()).record;
        expect(await set(actor, h, first)).toEqual(saved);
        for (const [bad, key] of [["", "name_empty"], ["\u200e  ", "name_empty"], ["x".repeat(201), "name_too_long"]] as const) {
          expect(await set(actor, h, bad)).toEqual({ kind: "invalid", fields: { display_name: key }, input: { display_name: bad } });
        }
        expect((await at()).record.generation).toBe(generation);
        expect(await set(actor, h, second)).toEqual(saved);
        const remove = await formFor(actor, h, "account.display_name");
        expect(await removeDisplayName(d, actor, remove, h)).toEqual({ kind: "done", line: "display_name_removed" });
        expect("displayName" in (await at()).record).toBe(false);
        expect(await changes(h)).toEqual(["set", "changed", "removed"]);
        const dump = (await pool().query<{ t: string }>("select (select coalesce(string_agg(a::text, ''), '') from audit_records a) || (select coalesce(string_agg(n::text, ''), '') from notices n) || (select coalesce(string_agg(f::text, ''), '') from admin_forms f) as t")).rows[0]?.t ?? "";
        for (const n of [first, second]) {
          expect(dump).not.toContain(n);
          expect(w.logs.join("\n")).not.toContain(n);
          // It is never a sign-in name (item 1).
          expect((await w.browser().signin(n, PASSWORD)).statusCode).toBe(401);
        }
      });

      it("needs a fresh sign-in, which keeps the entry; a form older than the record is stale; an unreadable record refuses", async () => {
        const slow = await newAdmin({ fresh: false });
        const h = await w.mkUser(uniq("slow"));
        const drafts = new DraftStore(w.clock);
        const up = await setDisplayName({ ...d, drafts }, slow, await formFor(slow, h, "account.display_name"), h, { name: "Carol" });
        expect(up.kind).toBe("stepup");
        expect(drafts.get(slow.pageSessionId, up.kind === "stepup" ? up.draftKey : "")?.input).toEqual({ display_name: "Carol" });
        expect((await removeDisplayName(d, slow, await formFor(slow, h, "account.display_name"), h)).kind).toBe("stepup");
        const actor = await newAdmin();
        const old = await formFor(actor, h, "account.display_name");
        const one = uniq("One ");
        expect((await set(actor, h, one)).kind).toBe("done");
        expect(await setDisplayName(d, actor, old, h, { name: "Two" })).toEqual({ kind: "stale", why: "changed" });
        expect(await nameOf(h)).toBe(one);
        await pool().query("update account_records set sealed = set_byte(sealed, length(sealed) / 2, get_byte(sealed, length(sealed) / 2) # 1) where person_handle = $1", [h]);
        expect((await accountDetail(d, actor, h))?.forms).not.toHaveProperty("account.display_name");
        const crafted = await issueForm(w.k.db.app, actor.pageSessionId, "account.display_name", h, {});
        expect(await setDisplayName(d, actor, crafted, h, { name: "Two" })).toEqual({ kind: "refused", reason: "not_readable" });
        expect(await changes(h)).toEqual(["set"]);
      });

      it("a name another account shows is asked about once, spaces, invisible characters and capitals ignored, and then saved", async () => {
        const actor = await newAdmin();
        const [ann, other] = [await w.mkUser(uniq("ann")), await w.mkUser(uniq("other"))];
        const name = uniq("Ann ");
        expect((await set(actor, ann, name)).kind).toBe("done");
        const nameOfAnn = (await w.store.openRecord(ann)) as { record: PersonRecord };
        const clash = { ownSignIn: false, others: { count: 1, first: nameOfAnn.record.name } };
        for (const same of [`${name} `, `\u200b${name.toUpperCase()}`, name.replace(" ", "  "), name.replace(" ", ""), name.replace(" ", "\u2028")]) {
          const asked = await set(actor, other, same);
          expect(asked).toMatchObject({ kind: "confirm", warning: "display_name_shared", clash });
          expect(await nameOf(other)).toBeUndefined();
        }
        const asked = await set(actor, other, name);
        expect(await setDisplayName(d, actor, (asked as { token: FormToken }).token, other, { name })).toEqual({ kind: "done", line: "display_name_saved" });
        expect(await nameOf(other)).toBe(name);
        // The name it already has is not asked about again (Remy N1).
        expect(await set(actor, other, `${name} `)).toEqual({ kind: "done", line: "display_name_saved" });
        expect(await changes(other)).toEqual(["set"]);
        // The account's own name is not another account's.
        expect((await set(actor, ann, `${name}a`)).kind).toBe("done");
        expect((await set(actor, ann, `${name}A`)).kind).toBe("done");
      });

      it("a name that is a sign-in name, one's own or another's, is asked about once with every reason, and then saved (decision #386)", async () => {
        const actor = await newAdmin();
        const [own, bobs] = [uniq("own"), uniq("bob")];
        const [h, bob, x, y] = [await w.mkUser(own), await w.mkUser(bobs), await w.mkUser(uniq("x")), await w.mkUser(uniq("y"))];
        const once = async (who: PersonHandle, name: string, clash: unknown) => {
          const asked = await set(actor, who, name);
          expect(asked).toEqual({ kind: "confirm", warning: "display_name_shared", clash, token: expect.any(String), draftKey: expect.any(String) });
          expect(await setDisplayName(d, actor, (asked as { token: FormToken }).token, who, { name })).toEqual({ kind: "done", line: "display_name_saved" });
        };
        await once(h, own.toUpperCase(), { ownSignIn: true });
        await once(x, bobs, { ownSignIn: false, signInOf: bobs });
        const first = ((await w.store.openRecord(x)) as { record: PersonRecord }).record.name;
        await once(y, bobs, { ownSignIn: false, signInOf: bobs, others: { count: 1, first } });
        await once(bob, bobs, { ownSignIn: true, others: { count: 2, first: expect.any(String) } });
        // Spaces inside a name do not count against a sign-in name: "Alice Smith" for the account `alicesmith` is not asked about.
        expect((await set(actor, h, `${own.slice(0, 2)} ${own.slice(2)}`)).kind).toBe("done");
      });
    });

    it("a reset needs a reason from the list and the tick, is `stale` after the holder bound a new factor, and otherwise removes every factor", async () => {
      const actor = await newAdmin();
      const h = await w.mkUser(uniq("carol"));
      await w.bindTotp(h);
      const form = await formFor(actor, h, "account.reset");
      expect(await resetAccount(d, actor, form, h, { reason: null, tick: false })).toEqual({ kind: "invalid", fields: { reason: "reason_missing", reset_tick: "reset_tick_missing" }, input: {} });
      expect(await resetAccount(d, actor, form, h, { reason: "factors_lost", tick: false })).toEqual({ kind: "invalid", fields: { reset_tick: "reset_tick_missing" }, input: { reason: "factors_lost" } });
      await w.bindTotp(h);
      expect(await resetAccount(d, actor, form, h, { reason: "factors_lost", tick: true })).toEqual({ kind: "stale", why: "changed" });
      // The order the reset page advises when the password may be known: off, reset, on again.
      expect(await disableAccount(d, actor, await formFor(actor, h, "account.disable"), h)).toMatchObject({ kind: "done" });
      expect(await resetAccount(d, actor, await formFor(actor, h, "account.reset"), h, { reason: "factors_lost", tick: true })).toEqual({ kind: "done", line: "factors_reset" });
      const o = await w.store.openRecord(h);
      expect(o.kind === "ok" ? o.record.totp : "unopened").toBeNull();
      expect(await enableAccount(d, actor, await formFor(actor, h, "account.enable"), h)).toMatchObject({ kind: "done" });
    });

    it("turning password sign-in back on clears the disable and tells the holder and every admin; with nothing disabled the form is `stale`", async () => {
      const actor = await newAdmin();
      const h = await w.mkUser(uniq("pw"));
      await setGuard(h, "pw_disabled = true");
      expect(await reenableAccountPassword(d, actor, await formFor(actor, h, "account.password_reenable"), h)).toEqual({ kind: "done", line: "password_reenabled" });
      expect((await w.guardRow(h))?.["pw_disabled"]).toBe(false);
      expect(await noticeRecipients(h, "password_reenabled")).toEqual(await holderAndAdmins(h));
      const again = await issueForm(w.k.db.app, actor.pageSessionId, "account.password_reenable", h, {});
      expect(await reenableAccountPassword(d, actor, again, h)).toEqual({ kind: "stale", why: "changed" });
    });
  });
});
