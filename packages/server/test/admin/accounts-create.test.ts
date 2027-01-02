// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Account creation on the admin page and its setup code (plan Task 7; REQ-PRIN-029 items 1 to 3, REQ-ADM-014, REQ-CRYPT-111 items 1, 2 and 12). TC-AUTH-052
// (a), (b), TC-AUTH-031 admin create path, TC-CRYPT-034 (a) admin page clause.
import { randomUUID } from "node:crypto";
import pg from "pg";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { surviveLostConnections } from "../../src/db/lost-connection.js";
import { keyForm } from "../../src/accounts/name.js";
import { setupCodeMatches, SETUP_CODE_LIFETIME_MS } from "../../src/accounts/setup-code.js";
import { cancelAccountSetupCode, createAccount, CREATE_FORM_REF, reissueSetupCode, type AccountAdminDeps } from "../../src/admin/accounts-create.js";
import type { AdminActor, FormKind, FormToken, GroupId } from "../../src/admin/api.js";
import { DraftStore, LOST_DRAFT_KEY } from "../../src/admin/drafts.js";
import { formTokenHash, issueForm, type Bound } from "../../src/admin/forms.js";
import type { PersonHandle } from "../../src/directory/types.js";
import { insertGroup } from "../helpers/accounts.js";
import { startFactorWorld, type FactorWorld } from "../helpers/factors.js";

const uniq = (p: string): string => `${p}${randomUUID().slice(0, 8)}`;

describe("account creation with a setup code", () => {
  let w: FactorWorld;
  let d: AccountAdminDeps;

  beforeAll(async () => {
    w = await startFactorWorld();
    d = { pool: w.k.db.app, audit: w.audit.audit, accounts: w.store, ring: w.ring, keys: w.k.keys, clock: w.clock, records: w.store, totpDisabled: async () => false };
  });
  afterAll(async () => {
    await w?.audit.stop();
    await w?.k.stop();
  });

  const newActor = async (o: { fresh?: boolean } = {}): Promise<AdminActor> => {
    const handle = await w.mkUser(uniq("admin"), { admin: true });
    const s = await w.sessions.createPageSession(handle, o.fresh === false ? {} : { secondFactorAt: w.clock.now() });
    return { handle, pageSessionId: s.id } as AdminActor;
  };
  const form = (actor: AdminActor, kind: FormKind, ref: string, bound: Bound = {}): Promise<FormToken> => issueForm(w.k.db.app, actor.pageSessionId, kind, ref, bound);
  const persons = async (): Promise<number> => Number((await w.k.db.pool.query<{ n: string }>("select count(*) as n from persons")).rows[0]?.n);
  const entryOf = (name: string) => w.ring.findLookupEntry(w.k.keys.builtinNameMac(keyForm(name)));
  const auditOf = async (subject: string) =>
    (
      await w.k.db.pool.query<{ action: string; action_id: string; attrs: Record<string, unknown>; refs: unknown }>(
        "select action, action_id, attrs, refs from audit_records where refs::text like '%' || $1 || '%' order by seq",
        [subject],
      )
    ).rows;
  const open = async (h: PersonHandle) => {
    const o = await w.store.openRecord(h);
    if (o.kind !== "ok") throw new Error(o.kind);
    return o.record;
  };

  it("creates a member with no password, a setup code shown once, the groups, and one action's audit records", async () => {
    const actor = await newActor();
    const g1 = (await insertGroup(w.k.db.pool, uniq("g"))) as GroupId;
    const g2 = (await insertGroup(w.k.db.pool, uniq("g"))) as GroupId;
    const name = uniq("Paul");
    const r = await createAccount(d, actor, await form(actor, "account.create", CREATE_FORM_REF), { name, groups: [g1, g2, g1] });
    expect(r.kind).toBe("done");
    const issued = r.kind === "done" ? r.value : undefined;
    if (!issued) throw new Error("no value");
    expect(issued.code).toMatch(/^[0-9A-Z]{4}(-[0-9A-Z]{4}){3}$/);
    expect(Date.parse(issued.expires)).toBe(w.clock.now().getTime() + SETUP_CODE_LIFETIME_MS);
    expect(await entryOf(name)).toBe(issued.handle);
    const rec = await open(issued.handle);
    expect(rec.name).toBe(name);
    expect(rec.passwordHash).toBeUndefined();
    expect(setupCodeMatches(rec, issued.handle, issued.code, w.clock.now())).toBe(true);
    const user = (await w.k.db.pool.query<{ is_admin: boolean; status: string }>("select u.is_admin, u.status from users u join persons p on p.id = u.person_id where p.person_handle = $1", [issued.handle])).rows[0];
    expect(user).toEqual({ is_admin: false, status: "active" });
    const groups = (await w.k.db.pool.query<{ group_id: string }>("select gm.group_id from group_members gm join persons p on p.id = gm.person_id where p.person_handle = $1 order by 1", [issued.handle])).rows.map((x) => x.group_id);
    expect(groups).toEqual([g1, g2].sort());
    const rows = await auditOf(issued.handle);
    expect(rows.map((x) => x.action)).toEqual(["account.create", "account.setup_code", "group.member_add", "group.member_add"]);
    expect(new Set(rows.map((x) => x.action_id)).size).toBe(1);
    expect(rows[0]?.attrs).toMatchObject({ role: "member" });
    expect(rows[1]?.attrs).toMatchObject({ change: "issued" });
    // The code, raw, grouped, as its stored hash in hex, base64 or base64url, is in no audit record, notice, form row or log line.
    const raw = issued.code.replace(/-/g, "");
    const hash = rec.setupCodeHash as string;
    const forms = [raw, issued.code, hash, Buffer.from(hash, "hex").toString("base64"), Buffer.from(hash, "hex").toString("base64url")];
    const dump = (await w.k.db.pool.query<{ t: string }>("select (select coalesce(string_agg(a::text, ''), '') from audit_records a) || (select coalesce(string_agg(n::text, ''), '') from notices n) || (select coalesce(string_agg(f::text, ''), '') from admin_forms f) as t")).rows[0]?.t ?? "";
    for (const f of forms) {
      expect(dump).not.toContain(f);
      expect(w.logs.join("\n")).not.toContain(f);
    }
  });

  // REQ-PRIN-029 item 1, REQ-AUD-070, REQ-PRIN-026 item 5.
  it("a display name given at creation is sealed and recorded after the creation; a bad one is a field error, and one already shown is asked about before any key is written", async () => {
    const actor = await newActor();
    const shown = uniq("Paul Jones ");
    const create = async (token: FormToken, name: string, displayName: string) => createAccount(d, actor, token, { name, displayName, groups: [] });
    const first = await create(await form(actor, "account.create", CREATE_FORM_REF), uniq("paul"), ` ${shown} `);
    const handle = first.kind === "done" ? (first.value?.handle as PersonHandle) : ("" as PersonHandle);
    expect((await open(handle)).displayName).toBe(shown);
    const rows = await auditOf(handle);
    expect(rows.map((x) => [x.action, x.attrs["change"]])).toEqual([["account.create", undefined], ["account.display_name", "set"], ["account.setup_code", "issued"]]);
    expect(new Set(rows.map((x) => x.action_id)).size).toBe(1);
    const before = await persons();
    expect(await create(await form(actor, "account.create", CREATE_FORM_REF), "two words", "\u200b ")).toEqual({
      kind: "invalid",
      fields: { name: "name_bad_char", display_name: "name_empty" },
      input: { name: "two words", display_name: "\u200b " },
    });
    const ring = new pg.Pool({ connectionString: w.k.db.cfg.keyringDatabaseUrl, max: 1 });
    surviveLostConnections(ring);
    try {
      const keys = async () => (await ring.query<{ n: string }>("select (select count(*) from person_keys) + (select count(*) from key_log) as n")).rows[0]?.n;
      const written = await keys();
      const name = uniq("other");
      const asked = await create(await form(actor, "account.create", CREATE_FORM_REF), name, shown.toUpperCase());
      expect(asked).toMatchObject({ kind: "confirm", warning: "display_name_shared", clash: { ownSignIn: false, others: { count: 1 } } });
      // The sign-in name being created counts as the account's own.
      const own = uniq("own");
      expect(await create(await form(actor, "account.create", CREATE_FORM_REF), own, own.toUpperCase())).toMatchObject({ kind: "confirm", clash: { ownSignIn: true } });
      expect(await persons()).toBe(before);
      expect(await keys()).toBe(written);
      expect(await entryOf(name)).toBeNull();
      expect((await create((asked as { token: FormToken }).token, name, shown.toUpperCase())).kind).toBe("done");
    } finally {
      await ring.end();
    }
  });

  it("a name that is taken, empty or not allowed is a field error with the input kept, and creates nothing", async () => {
    const actor = await newActor();
    const taken = uniq("Taken");
    await w.mkUser(taken);
    const before = await persons();
    expect(await createAccount(d, actor, await form(actor, "account.create", CREATE_FORM_REF), { name: taken.toUpperCase(), groups: [] })).toEqual({
      kind: "invalid",
      fields: { name: "name_taken" },
      input: { name: taken.toUpperCase() },
    });
    expect(await createAccount(d, actor, await form(actor, "account.create", CREATE_FORM_REF), { name: "", groups: [] })).toMatchObject({ kind: "invalid", fields: { name: "name_empty" } });
    expect(await createAccount(d, actor, await form(actor, "account.create", CREATE_FORM_REF), { name: "two words", groups: [] })).toMatchObject({ kind: "invalid", fields: { name: "name_bad_char" } });
    // A name over 256 characters is too long, not a name with a bad character (Quinn Q6).
    expect(await createAccount(d, actor, await form(actor, "account.create", CREATE_FORM_REF), { name: "x".repeat(257), groups: [] })).toMatchObject({ kind: "invalid", fields: { name: "name_too_long" } });
    expect(await persons()).toBe(before);
  });

  it("a step-up, a used form and a group gone since the form leave nothing and do not block the name (the lookup entry goes again)", async () => {
    const stale = await newActor({ fresh: false });
    await w.bindTotp(stale.handle);
    const name = uniq("Erin");
    const before = await persons();
    // The step-up keeps the ticked groups with the name (Quinn Q1).
    const drafts = new DraftStore(w.clock);
    const ticked = [randomUUID() as GroupId];
    const up = await createAccount({ ...d, drafts }, stale, await form(stale, "account.create", CREATE_FORM_REF), { name, groups: ticked });
    expect(up.kind).toBe("stepup");
    expect(drafts.get(stale.pageSessionId, up.kind === "stepup" ? up.draftKey : "")?.input).toEqual({ name, groups: ticked });
    // A draft the store cannot keep comes back as the key that names none, so the page says the entries were not kept (REQ-ADM-005 item 5).
    const full = { keep: () => null };
    expect(await createAccount({ ...d, drafts: full }, stale, await form(stale, "account.create", CREATE_FORM_REF), { name, groups: ticked })).toEqual({ kind: "stepup", draftKey: LOST_DRAFT_KEY });
    expect(await entryOf(name)).toBeNull();
    const actor = await newActor();
    const token = await form(actor, "account.create", CREATE_FORM_REF);
    const gone = [randomUUID() as GroupId];
    // A group that is gone is a field error that keeps the entries (#186); an ID no form can show is not.
    expect(await createAccount(d, actor, token, { name, groups: gone })).toEqual({ kind: "invalid", fields: { group_name: "group_gone" }, input: { name, groups: gone } });
    expect(await createAccount(d, actor, token, { name, groups: ["x" as GroupId] })).toEqual({ kind: "stale", why: "changed" });
    expect(await entryOf(name)).toBeNull();
    expect(await persons()).toBe(before + 1);
    const ok = await createAccount(d, actor, await form(actor, "account.create", CREATE_FORM_REF), { name, groups: [] });
    expect(ok.kind).toBe("done");
    // The token of the refused attempt rolled back with it; once used by a committed creation it is `used`.
    const once = await form(actor, "account.create", CREATE_FORM_REF);
    expect((await createAccount(d, actor, once, { name: uniq("Once"), groups: [] })).kind).toBe("done");
    expect(await createAccount(d, actor, once, { name: uniq("Twice"), groups: [] })).toEqual({ kind: "stale", why: "used" });
    // A reload of the setup code page sends the same name with the same token: the form was already sent, not a name taken (Quinn Q13).
    const reload = await form(actor, "account.create", CREATE_FORM_REF);
    const same = uniq("Reload");
    expect((await createAccount(d, actor, reload, { name: same, groups: [] })).kind).toBe("done");
    expect(await createAccount(d, actor, reload, { name: same, groups: [] })).toEqual({ kind: "stale", why: "used" });
  });

  // Rex, Cass I3: the read-only checks run before any keyring write, so a create that is refused or needs a step-up writes no person key and no key log
  // entry. Only a real race can still leave one (no automatic orphan sweep, ever).
  it("a step-up, a taken name, a used form, another session's form, a demoted admin and a deleted group write no person key and no key log entry", async () => {
    const ring = new pg.Pool({ connectionString: w.k.db.cfg.keyringDatabaseUrl, max: 1 });
    surviveLostConnections(ring);
    try {
      const keys = async (): Promise<number> => Number((await ring.query<{ n: string }>("select (select count(*) from person_keys) + (select count(*) from key_log) as n")).rows[0]?.n);
      // The fixtures first: they write keys of their own.
      const stale = await newActor({ fresh: false });
      await w.bindTotp(stale.handle);
      const actor = await newActor();
      const other = await newActor();
      const demoted = await newActor();
      const taken = uniq("Taken");
      await w.mkUser(taken);
      const forms = { stale: await form(stale, "account.create", CREATE_FORM_REF), taken: await form(actor, "account.create", CREATE_FORM_REF), once: await form(actor, "account.create", CREATE_FORM_REF), other: await form(other, "account.create", CREATE_FORM_REF), demoted: await form(demoted, "account.create", CREATE_FORM_REF), gone: await form(actor, "account.create", CREATE_FORM_REF) };
      // Rex round 2: a group the form showed and that was deleted before the submit.
      const gone = randomUUID() as GroupId;
      await w.k.db.pool.query("update admin_forms set used_at = now() where token_hash = $1", [formTokenHash(forms.once)]);
      await w.k.db.pool.query("update users u set is_admin = false from persons p where p.id = u.person_id and p.person_handle = $1", [demoted.handle]);
      const before = await keys();
      expect((await createAccount(d, stale, forms.stale, { name: uniq("Erin"), groups: [] })).kind).toBe("stepup");
      expect((await createAccount(d, actor, forms.taken, { name: taken, groups: [] })).kind).toBe("invalid");
      expect(await createAccount(d, actor, forms.once, { name: uniq("Used"), groups: [] })).toEqual({ kind: "stale", why: "used" });
      expect((await createAccount(d, actor, forms.other, { name: uniq("Other"), groups: [] })).kind).toBe("forbidden");
      expect((await createAccount(d, demoted, forms.demoted, { name: uniq("Demoted"), groups: [] })).kind).toBe("not_admin");
      expect(await createAccount(d, actor, forms.gone, { name: uniq("Gone"), groups: [gone] })).toMatchObject({ kind: "invalid", fields: { group_name: "group_gone" } });
      expect(await keys()).toBe(before);
    } finally {
      await ring.end();
    }
    // A group deleted after that check is found under the locks, with the same answer, and nothing is made.
    const actor = await newActor();
    const last = (await insertGroup(w.k.db.pool, uniq("Last"))) as GroupId;
    const insert = d.ring.insertLookupEntry.bind(d.ring);
    const during = vi.spyOn(d.ring, "insertLookupEntry").mockImplementation(async (...a) => {
      await w.k.db.pool.query("delete from groups where id = $1", [last]);
      return insert(...a);
    });
    try {
      const made = await persons();
      expect(await createAccount(d, actor, await form(actor, "account.create", CREATE_FORM_REF), { name: uniq("Last"), groups: [last] })).toMatchObject({ kind: "invalid", fields: { group_name: "group_gone" } });
      expect(during).toHaveBeenCalledTimes(1);
      expect(await persons()).toBe(made);
    } finally {
      during.mockRestore();
    }
  });

  it("a new code replaces the pending one and the old code stops working; cancel removes it; each is audited without the code", async () => {
    const actor = await newActor();
    const made = await createAccount(d, actor, await form(actor, "account.create", CREATE_FORM_REF), { name: uniq("Gwen"), groups: [] });
    const first = made.kind === "done" ? made.value : undefined;
    if (!first) throw new Error("not created");
    const h = first.handle;
    const second = await reissueSetupCode(d, actor, await form(actor, "account.setup_code", h), h);
    expect(second.kind).toBe("done");
    const code2 = second.kind === "done" ? (second.value?.code ?? "") : "";
    let rec = await open(h);
    expect(setupCodeMatches(rec, h, first.code, w.clock.now())).toBe(false);
    expect(setupCodeMatches(rec, h, code2, w.clock.now())).toBe(true);
    // A form bound to the record generation it showed: a change since makes it stale.
    expect(await cancelAccountSetupCode(d, actor, await form(actor, "account.setup_code_cancel", h, { record: rec.generation - 1 }), h)).toMatchObject({ kind: "stale", why: "changed" });
    expect(await cancelAccountSetupCode(d, actor, await form(actor, "account.setup_code_cancel", h, { record: rec.generation }), h)).toEqual({ kind: "done", line: "setup_cancelled" });
    rec = await open(h);
    expect(rec.setupCodeHash).toBeUndefined();
    expect(await cancelAccountSetupCode(d, actor, await form(actor, "account.setup_code_cancel", h), h)).toMatchObject({ kind: "stale", why: "changed" });
    const changes = (await auditOf(h)).filter((x) => x.action === "account.setup_code").map((x) => x.attrs["change"]);
    expect(changes).toEqual(["issued", "replaced", "cancelled"]);
  });

  it("no code is issued for an account whose record holds a password (REQ-PRIN-029 item 3): refused, nothing changes", async () => {
    const actor = await newActor();
    const h = await w.mkUser(uniq("Has"));
    const gen = (await open(h)).generation;
    expect(await reissueSetupCode(d, actor, await form(actor, "account.setup_code", h), h)).toEqual({ kind: "refused", reason: "setup_code_set_up" });
    expect((await open(h)).generation).toBe(gen);
    expect((await auditOf(h)).filter((x) => x.action === "account.setup_code")).toEqual([]);
  });
});
