// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// An account whose record does not open (REQ-ADM-013 item 1, TC-AUTH-049 b; Kai I8): the detail shows the class M state only and offers narrowing actions
// only; a crafted POST that widens is refused and changes nothing; a form bound to the class M state shown is `stale` after another tab changed it. Enable
// during an erasure is refused (REQ-CRYPT-053).
import { randomUUID } from "node:crypto";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { accountDetail, disableAccount, enableAccount, revokeAccountSessions, saveRoles, type AccountServiceDeps } from "../../src/admin/accounts.js";
import type { AccountActionKind, AdminActor, FormToken, ScopeId } from "../../src/admin/api.js";
import { issueForm } from "../../src/admin/forms.js";
import type { PersonHandle } from "../../src/directory/types.js";
import { NO_WAIT, startFactorWorld, type FactorWorld } from "../helpers/factors.js";

const uniq = (p: string): string => `${p}${randomUUID().slice(0, 8)}`;

describe("an account whose record does not open", () => {
  let w: FactorWorld;
  let d: AccountServiceDeps;
  let actor: AdminActor;

  beforeAll(async () => {
    w = await startFactorWorld();
    await w.boot({ throttle: NO_WAIT });
    d = { pool: w.k.db.app, audit: w.audit.audit, accounts: w.store, ring: w.ring, keys: w.k.keys, clock: w.clock, records: w.store, totpDisabled: (h) => w.guard.totpDisabled(h), sessions: w.sessions };
    const handle = await w.mkUser(uniq("adm"), { admin: true });
    await w.bindTotp(handle);
    const s = await w.sessions.createPageSession(handle, { factorKind: "totp", secondFactorAt: w.clock.now() });
    actor = { handle, pageSessionId: s.id } as AdminActor;
  });
  afterAll(async () => {
    await w?.stop();
  });

  const pool = () => w.k.db.pool;
  const unreadable = async (o: { admin?: boolean } = {}): Promise<PersonHandle> => {
    const h = await w.mkUser(uniq("gone"), o);
    await pool().query("delete from account_records where person_handle = $1", [h]);
    return h;
  };
  const crafted = (h: PersonHandle, kind: AccountActionKind): Promise<FormToken> => issueForm(w.k.db.app, actor.pageSessionId, kind, h, {});
  const usersRow = async (h: string) =>
    (await pool().query<{ is_admin: boolean; status: string; generation: string }>("select u.is_admin, u.status, u.generation from users u join persons p on p.id = u.person_id where p.person_handle = $1", [h])).rows[0];
  const orgScope = async (): Promise<ScopeId> => (await pool().query<{ id: string }>("select id from scopes where kind = 'org' limit 1")).rows[0]?.id as ScopeId;

  it("the detail shows its handle and class M state, no name, and offers only role removal, sign-out everywhere and turn-off", async () => {
    const h = await unreadable({ admin: true });
    const detail = await accountDetail(d, actor, h);
    expect(detail?.account).toEqual({ readable: false, handle: h, admin: true, stewardOf: [], status: "enabled" });
    expect(Object.keys(detail?.forms ?? {}).sort()).toEqual(["account.disable", "account.roles", "account.sessions_revoke"]);
    const member = await unreadable();
    expect(Object.keys((await accountDetail(d, actor, member))?.forms ?? {}).sort()).toEqual(["account.disable", "account.sessions_revoke"]);
  });

  it("crafted POSTs that widen are refused with `not_readable` and change nothing: the admin role, a steward role, and turning it back on", async () => {
    const h = await unreadable();
    const before = await usersRow(h);
    expect(await saveRoles(d, actor, await crafted(h, "account.roles"), h, { admin: true, stewardOf: [] })).toEqual({ kind: "refused", reason: "not_readable" });
    expect(await saveRoles(d, actor, await crafted(h, "account.roles"), h, { admin: false, stewardOf: [await orgScope()] })).toEqual({ kind: "refused", reason: "not_readable" });
    expect(await usersRow(h)).toEqual(before);
    expect(await disableAccount(d, actor, await crafted(h, "account.disable"), h)).toEqual({ kind: "done", line: "account_off" });
    expect(await enableAccount(d, actor, await crafted(h, "account.enable"), h)).toEqual({ kind: "refused", reason: "not_readable" });
    expect((await usersRow(h))?.status).toBe("disabled");
  });

  it("narrowing works: its admin role is removed and it is signed out everywhere", async () => {
    const h = await unreadable({ admin: true });
    expect(await saveRoles(d, actor, (await accountDetail(d, actor, h))?.forms["account.roles"] as FormToken, h, { admin: false, stewardOf: [] })).toEqual({ kind: "done", line: "admin_role_changed" });
    await w.sessions.createPageSession(h, {});
    expect(await revokeAccountSessions(d, actor, await crafted(h, "account.sessions_revoke"), h)).toEqual({ kind: "done", line: "signed_out" });
    expect(await w.liveSessions(h)).toBe(0);
  });

  it("the two-tab run: the role removed in tab one makes the turn-off of tab two `stale`", async () => {
    const h = await unreadable({ admin: true });
    const tabTwo = await accountDetail(d, actor, h);
    const tabOne = await accountDetail(d, actor, h);
    expect(await saveRoles(d, actor, tabOne?.forms["account.roles"] as FormToken, h, { admin: false, stewardOf: [] })).toEqual({ kind: "done", line: "admin_role_changed" });
    expect(await disableAccount(d, actor, tabTwo?.forms["account.disable"] as FormToken, h)).toEqual({ kind: "stale", why: "changed" });
    expect((await usersRow(h))?.status).toBe("active");
  });

  // Last in this file: it writes a stand-in first audit record of an erasure, as test/audit/erasure-block.test.ts does.
  it("turning an account back on during an erasure in progress is refused with `erasing`", async () => {
    const h = await w.mkUser(uniq("erased"));
    await pool().query("update users set status = 'disabled' where person_id = (select id from persons where person_handle = $1)", [h]);
    const id = `act_${randomUUID()}`;
    await pool().query(
      `insert into audit_records (seq, org_id, epoch, time_text, action_id, actor_kind, actor, agent, action, refs, attrs, counts, trace_id, detail, mac)
       values (1000000, 'o', 1, 't', $1, 'system', '', '', 'person.erase', '[]', '{}', '{}', '', null, decode(repeat('00', 32), 'hex'))`,
      [id],
    );
    await pool().query("insert into actions_in_progress (action_id, kind, subject_handle, step, state) values ($1, 'person.erase', $2, 0, 'running')", [id, h]);
    expect(await enableAccount(d, actor, await crafted(h, "account.enable"), h)).toEqual({ kind: "refused", reason: "erasing" });
    expect((await usersRow(h))?.status).toBe("disabled");
  });
});
