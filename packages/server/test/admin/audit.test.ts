// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The audit log section (plan Task 14; REQ-ADM-060, 061, REQ-AUD-041 item 2, 043, 044, 045, 051). The view's own rules (hidden references, paging by
// entry, filters) are tested on the data layer in test/audit/view.test.ts; this file covers the read model, the check and the head download.
import { randomUUID } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { settleAllAlerts } from "../../src/alerts/raise.js";
import { accountDetail, saveRoles } from "../../src/admin/accounts.js";
import { createAccount, CREATE_FORM_REF } from "../../src/admin/accounts-create.js";
import type { AdminActor, FormToken, GroupId, ScopeId } from "../../src/admin/api.js";
import { auditPage, chainHead, checkLog, type AuditServiceDeps } from "../../src/admin/audit.js";
import { issueForm } from "../../src/admin/forms.js";
import { createGroup, NEW_GROUP_REF } from "../../src/admin/groups.js";
import { createScope, NEW_SCOPE_REF } from "../../src/admin/scopes.js";
import { pageActor } from "../../src/audit/actor.js";
import { withAuditedTx } from "../../src/audit/tx.js";
import type { AuditEntry } from "../../src/audit/vocabulary.js";
import { runAuditCli } from "../../src/cli/audit.js";
import { BuiltinDirectory } from "../../src/directory/builtin.js";
import type { PersonHandle } from "../../src/directory/types.js";
import { whatOf } from "../../src/web/admin/audit.js";
import { addAgent } from "../helpers/authz.js";
import { NO_WAIT, startFactorWorld, type FactorWorld } from "../helpers/factors.js";
import { textOf } from "../web/admin/harness.js";

const uniq = (p: string): string => `${p}${randomUUID().slice(0, 8)}`;

describe("the audit log section", () => {
  let w: FactorWorld;
  let d: AuditServiceDeps;
  let a: AdminActor;
  let aName: string;
  let dir: string;

  beforeAll(async () => {
    w = await startFactorWorld();
    await w.boot({ throttle: NO_WAIT });
    d = {
      pool: w.k.db.app,
      audit: w.audit.audit,
      accounts: w.store,
      ring: w.ring,
      keys: w.k.keys,
      clock: w.clock,
      records: w.store,
      totpDisabled: (h) => w.guard.totpDisabled(h),
      sessions: w.sessions,
      cfg: w.k.db.cfg,
      directory: new BuiltinDirectory(w.k.db.app, { keys: w.k.keys, ring: w.ring, accounts: w.store }),
    };
    aName = uniq("adm");
    a = await admin(aName);
    dir = mkdtempSync(join(tmpdir(), "witan-audit-page-"));
  });
  afterAll(async () => {
    rmSync(dir, { recursive: true, force: true });
    await w?.stop();
  });

  const pool = () => w.k.db.pool;
  async function admin(name = uniq("adm")): Promise<AdminActor> {
    const handle = await w.mkUser(name, { admin: true });
    const s = await w.sessions.createPageSession(handle, { factorKind: "totp", secondFactorAt: w.clock.now() });
    return { handle, pageSessionId: s.id } as AdminActor;
  }
  const append = async (entries: readonly AuditEntry[]) => withAuditedTx(w.audit.audit, w.k.db.app, async (_c, tx) => void (await tx.append(entries)));
  const sessionsRevoke = (by: PersonHandle, of: PersonHandle): AuditEntry => ({
    actionId: w.audit.audit.newActionId(),
    action: "account.sessions_revoke",
    actor: pageActor({ handle: by, kind: "full" }),
    refs: [{ type: "person", id: of, role: "subject" }],
  });

  it("shows entries newest first with the names opened at render; a cursor of another page session is invalid_cursor; a non-admin gets nothing", async () => {
    const bName = uniq("mem");
    const b = await w.mkUser(bName);
    await append(Array.from({ length: 51 }, () => sessionsRevoke(a.handle, b)));
    w.k.clock.advanceMinutes(1); // the audit log takes its time from the key service clock
    await w.k.keys.tick();
    const newest = sessionsRevoke(a.handle, b);
    await append([newest]);
    const p1 = await auditPage(d, a, { filters: {} });
    if (p1.kind !== "page") throw new Error("expected a page");
    expect(p1.entries).toHaveLength(50);
    expect(p1.entries[0]).toMatchObject({
      actionId: newest.actionId,
      actions: [{ action: "account.sessions_revoke", actorKind: "person", actor: { handle: a.handle, name: aName }, attrs: {} }],
      refs: [{ type: "person", role: "subject", account: { handle: b, name: bName } }],
      hasHidden: false,
    });
    expect(JSON.stringify(p1)).not.toMatch(/"seq"|recordCount/);
    expect(p1.newer).toBeUndefined();
    const p2 = await auditPage(d, a, { filters: {}, cursor: p1.older! });
    expect(p2.kind === "page" && p2.entries.length > 0 && p2.newer !== undefined).toBe(true);
    const otherSession = await w.sessions.createPageSession(a.handle, { factorKind: "totp", secondFactorAt: w.clock.now() });
    expect(await auditPage(d, { ...a, pageSessionId: otherSession.id } as AdminActor, { filters: {}, cursor: p1.older! })).toEqual({ kind: "invalid_cursor" });
    expect(await auditPage(d, a, { filters: { group: "factors" }, cursor: p1.older! })).toEqual({ kind: "invalid_cursor" });
    const member = { handle: b, pageSessionId: otherSession.id } as AdminActor;
    expect(await auditPage(d, member, { filters: {} })).toEqual({ kind: "page", entries: [] });
    expect(await checkLog(d, member, { heads: "" })).toEqual({ kind: "not_admin" });
    expect(await chainHead(d, member)).toBeNull();
  });

  // Quinn, ALPHA3-REL finding 1: the three steps, through the real actions and the page's sentences.
  it("the page names every group of a new account and every scope of a roles change, each with its own verb", async () => {
    const issue = (kind: "group.create" | "scope.create" | "account.create", ref: string) => issueForm(w.k.db.app, a.pageSessionId, kind, ref, {});
    const value = <T>(r: { kind: string; value?: T }): T => {
      if (r.kind !== "done" || !r.value) throw new Error(JSON.stringify(r));
      return r.value;
    };
    const [sales, workshop] = [uniq("Sales"), uniq("Workshop")];
    const place = async (name: string): Promise<{ group: GroupId; scope: ScopeId }> => {
      const group = value(await createGroup(d, a, await issue("group.create", NEW_GROUP_REF), { name })).id;
      return { group, scope: value(await createScope(d, a, await issue("scope.create", NEW_SCOPE_REF), { name, group: { existing: group } })).id };
    };
    const s = await place(sales);
    const ws = await place(workshop);
    const newest = async (action: string): Promise<string[]> => {
      const p = await auditPage(d, a, { filters: { group: "groups_scopes" } });
      const e = p.kind === "page" ? p.entries.find((x) => x.actions.some((y) => y.action === action)) : undefined;
      if (!e) throw new Error(`no entry with ${action}`);
      return e.actions.map((x) => textOf(whatOf(e, x).value));
    };
    const step = async (): Promise<void> => {
      w.k.clock.advanceMinutes(1);
      await w.k.keys.tick();
    };

    const fay = uniq("fay");
    await step();
    value(await createAccount(d, a, await issue("account.create", CREATE_FORM_REF), { name: fay, groups: [s.group, ws.group] }));
    expect(await newest("group.member_add")).toContain(`added ${fay} to the groups ${sales} and ${workshop}`);

    const ben = uniq("ben");
    const handle = await w.mkUser(ben);
    for (const g of [s.group, ws.group]) await pool().query("insert into group_members (group_id, person_id) select $1, id from persons where person_handle = $2", [g, handle]);
    const roles = async (stewardOf: ScopeId[]): Promise<void> => {
      await step();
      const token = (await accountDetail(d, a, handle))?.forms["account.roles"] as FormToken;
      expect(await saveRoles(d, a, token, handle, { admin: false, stewardOf })).toMatchObject({ kind: "done" });
    };
    const both = expect.stringMatching(new RegExp(` a steward of (${sales} and ${workshop}|${workshop} and ${sales})$`));
    await roles([s.scope, ws.scope]);
    expect(await newest("steward.add")).toEqual([both]);
    await roles([]);
    expect(await newest("steward.remove")).toEqual([both]);
    await roles([s.scope]);
    await roles([ws.scope]);
    expect(await newest("steward.remove")).toEqual([`made ${ben} a steward of ${workshop}`, `removed ${ben} as a steward of ${sales}`]);
  });

  // Remy I-2, Opus I-1, Uma R1-1: the page links an entry's agent to its own page, so it needs the entry's reference; an agent no longer registered has none.
  it("an agent of an entry carries the reference of its agent page when it is still registered", async () => {
    const kept = `https://${uniq("h")}.example/client.json`;
    const gone = `https://${uniq("h")}.example/client.json`;
    await addAgent(pool(), w.k.keys.currentOrgId, kept, "approved", { defaults: false });
    const approved = (clientId: string): AuditEntry => ({
      actionId: w.audit.audit.newActionId(),
      action: "agent.status",
      actor: pageActor({ handle: a.handle, kind: "full" }),
      refs: [{ type: "agent", id: clientId, role: "subject" }],
      attrs: { change: "approve", status: "approved" },
    });
    await append([approved(kept), approved(gone)]);
    const p = await auditPage(d, a, { filters: {} });
    if (p.kind !== "page") throw new Error("expected a page");
    const agentOf = (clientId: string) => p.entries.flatMap((e) => e.refs).find((r) => r.type === "agent" && r.address === clientId);
    const { rows } = await pool().query<{ ref: string }>("select ref from agents where client_id = $1", [kept]);
    expect(agentOf(kept)).toEqual({ type: "agent", role: "subject", address: kept, ref: rows[0]?.ref });
    expect(agentOf(gone)).toEqual({ type: "agent", role: "subject", address: gone });
  });

  it("the check returns the CLI's result field for field, with a kept head from the download; another running check gives check_running", async () => {
    const head = (await chainHead(d, a))!;
    expect(head).toMatchObject({ org_id: w.k.keys.currentOrgId });
    const text = `${JSON.stringify(head, null, 2)}\n`;
    const r = await checkLog(d, a, { heads: text });
    if (r.kind !== "done") throw new Error(`expected done, got ${r.kind}`);
    expect(r.value).toMatchObject({ result: "intact", head, expected_heads: [{ seq: head.seq, found: true }] });
    const file = join(dir, "head.json");
    writeFileSync(file, text);
    const out: string[] = [];
    expect(await runAuditCli(["verify", "--json", "--expect-head", file], { cfg: w.k.db.cfg, clock: w.clock, out: (m) => out.push(m), err: () => undefined })).toBe(0);
    expect(r.value).toEqual(JSON.parse(out.join("")));
    // Two heads pasted one after the other are both checked.
    const two = await checkLog(d, a, { heads: `${text}${JSON.stringify(head)}` });
    expect(two.kind === "done" && two.value?.result === "intact" && two.value.expected_heads?.length).toBe(2);

    const lock = await pool().connect();
    try {
      await lock.query("select pg_advisory_lock(hashtext($1))", [`witan.audit_check:${w.k.keys.currentOrgId}`]);
      expect(await checkLog(d, a, { heads: "" })).toEqual({ kind: "refused", reason: "check_running" });
      expect(await chainHead(d, a)).toBeNull();
    } finally {
      await lock.query("select pg_advisory_unlock_all()");
      lock.release();
    }
    expect((await checkLog(d, a, { heads: "" })).kind).toBe("done");
  });

  it("a value that is not a ChainHead gives heads_invalid and eleven heads give heads_too_many, with the text kept", async () => {
    const head = (await chainHead(d, a))!;
    for (const heads of ["not json", "{}", `${JSON.stringify(head)} and more`, JSON.stringify({ ...head, extra: 1 }), JSON.stringify({ ...head, mac: "00" }), `[${JSON.stringify(head)}]`, "{".repeat(3), " ".repeat(40_000)]) {
      expect(await checkLog(d, a, { heads }), heads.slice(0, 40)).toEqual({ kind: "invalid", fields: { heads: "heads_invalid" }, input: { heads } });
    }
    const eleven = Array.from({ length: 11 }, () => JSON.stringify(head)).join("\n");
    expect(await checkLog(d, a, { heads: eleven })).toEqual({ kind: "invalid", fields: { heads: "heads_too_many" }, input: { heads: eleven } });
    const ten = Array.from({ length: 10 }, () => JSON.stringify(head)).join("\n");
    expect((await checkLog(d, a, { heads: ten })).kind).toBe("done");
  });

  it("a broken chain found by the page check raises one audit_chain alert naming the first broken seq, and gives no head to download", async () => {
    await pool().query("delete from integrity_alerts where kind = 'audit_chain'");
    const seq = Number((await pool().query<{ s: string }>("select max(seq) as s from audit_records")).rows[0]?.s);
    const { rows } = await pool().query<{ actor: string }>("select actor from audit_records where seq = $1", [seq]);
    await pool().query("update audit_records set actor = 'tampered' where seq = $1", [seq]);
    try {
      const r = await checkLog(d, a, { heads: "" });
      expect(r).toMatchObject({ kind: "done", value: { result: "broken", first_failure: { seq, reason: "mac_mismatch" } } });
      await settleAllAlerts();
      const alerts = (await pool().query<{ subject: string; subject_type: string }>("select subject, subject_type from integrity_alerts where kind = 'audit_chain'")).rows;
      expect(alerts).toEqual([{ subject: String(seq), subject_type: "audit_seq" }]);
      expect(await chainHead(d, a)).toBeNull();
    } finally {
      await pool().query("update audit_records set actor = $2 where seq = $1", [seq, rows[0]?.actor]);
      await pool().query("delete from integrity_alerts where kind = 'audit_chain'");
    }
  });
});
