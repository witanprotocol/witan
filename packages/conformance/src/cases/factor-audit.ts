// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The audit records of the factor actions (spec/security/conformance-cases.md TC-AUTH-037 (b) to (d), 039 (c), 043 (e); REQ-AUD-070, 071; REQ-SEC-076, 075, 077):
// a binding, a removal, the cap that disables the TOTP factor and a recovery each leave exactly the records the action vocabulary lists, with the person's handle
// and the factor's reference and no authenticator string. The records are read from the item store's `audit_records` (the same rows `witan audit export` prints).
// The notices of the same actions are not built here: see the notBuilt entries in account-security.ts.
import { describe, expect, it, beforeAll } from "vitest";
import { grep } from "../grep.js";
import type { Browser } from "../pages.js";
import { stepUpAccepted, uniq } from "./approval-support.js";
import { fixtureSanity } from "./leak.js";
import type { World } from "./world.js";

interface Rec {
  seq: number;
  action: string;
  actorKind: string;
  actor: string;
  attrs: Record<string, string>;
  refs: [string, string, string][];
}

export function factorAuditCases(w: World): void {
  const a = w.adapter;
  const acc = a.accounts;
  const pwOf = (u: string): string => `${u}-conformance-pw`;
  const mark = async (): Promise<number> => Number((await a.sql("item", "select coalesce(max(seq), 0) from audit_records")).trim());
  const since = async (m: number): Promise<Rec[]> => {
    const out = await a.sql("item", `select json_build_object('seq', seq, 'action', action, 'actorKind', actor_kind, 'actor', coalesce(actor, ''), 'attrs', attrs::jsonb, 'refs', refs::jsonb)::text from audit_records where seq > ${m} order by seq`);
    return out.split("\n").map((l) => l.trim()).filter((l) => l !== "").map((l) => JSON.parse(l) as Rec);
  };
  const account = async (prefix: string): Promise<{ user: string; handle: string; browser: Browser }> => {
    const user = uniq(prefix);
    await a.addUser({ username: user, password: pwOf(user), groups: ["G-fin"] });
    const browser = (await acc.pageSession(user)).browser;
    return { user, handle: await w.handle(user), browser };
  };
  const only = (recs: Rec[], action: string, handle: string): Rec => {
    const mine = recs.filter((r) => r.action === action && r.refs.some(([t, id, role]) => t === "person" && id === handle && role === "subject"));
    expect(mine.length, `exactly one ${action} record for the person (the records since the mark: ${recs.map((r) => r.action).join(", ")})`).toBe(1);
    return mine[0] as Rec;
  };
  const factorRef = (r: Rec): string => (r.refs.find(([t]) => t === "factor") as [string, string, string] | undefined)?.[1] ?? "";

  describe("TC-AUTH factor actions leave their audit records", () => {
    beforeAll(async () => {
      await w.ensure();
      await fixtureSanity(w, "start");
    }, 240_000);

    it("TC-AUTH-037 (b) to (d) audit: a TOTP binding, a passkey binding and a passkey removal each leave one record", async () => {
      // REQ-SEC-076; REQ-AUD-070 (factor.bind, factor.remove, recovery_codes.issue)
      const { user, handle, browser } = await account("fa37");
      const m0 = await mark();
      const e = await acc.enrolTotp(browser, user);
      const afterTotp = await since(m0);
      const bind = only(afterTotp, "factor.bind", handle);
      expect(bind.actorKind, "the actor is a person").toBe("person");
      expect(bind.actor, "the actor is the person's handle").toBe(handle);
      expect(bind.attrs["kind"], "the kind of the factor").toBe("totp");
      expect(factorRef(bind), "the factor is named by its reference").toMatch(/^fac_/);
      expect(only(afterTotp, "recovery_codes.issue", handle).attrs["cause"], "the first factor issues the first set of recovery codes").toBe("first_factor");
      expect(stepUpAccepted(await acc.stepUpTotp(browser, user)), "steps up").toBe(true);
      const m1 = await mark();
      expect((await acc.enrolPasskey(browser, user)).status, "binds a passkey").toBe(200);
      const afterKey = await since(m1);
      const keyBind = only(afterKey, "factor.bind", handle);
      expect(keyBind.attrs["kind"]).toBe("passkey");
      expect(afterKey.filter((r) => r.action === "recovery_codes.issue"), "a second factor issues no new set").toEqual([]);
      const m2 = await mark();
      const page = await browser.get("/account/factors");
      const removal = acc.removalForms(page, "passkey")[0];
      expect(removal, "the factors page offers the passkey's removal").toBeDefined();
      const removed = await browser.submitForm(page, removal as NonNullable<typeof removal>);
      expect(removed.status, "the removal is accepted").toBeLessThan(400);
      const remove = only(await since(m2), "factor.remove", handle);
      expect(remove.attrs["kind"]).toBe("passkey");
      expect(factorRef(remove), "the removal names the factor the binding named").toBe(factorRef(keyBind));
      // The person's own notices (the next sign-in shows them): a second factor was added, and one was removed.
      await a.setClock(new Date(a.serverNow().getTime() + 1000));
      const again = await acc.signIn(user);
      const notices = await again.browser.get("/notices");
      expect(notices.text, "the notice of the binding").toContain("A second factor was added");
      expect(notices.text, "the notice of the removal").toContain("A second factor was removed");
      // No authenticator string reaches an audit record.
      const all = Buffer.from(JSON.stringify(await since(m0)));
      expect(grep(all, [e.secret, ...(e.recoveryCodes ?? [])]), "no secret and no recovery code in the records").toEqual([]);
    }, 300_000);

    it("TC-AUTH-039 (c) audit: the cap that disables the TOTP factor leaves one system record", async () => {
      // REQ-SEC-075 item 3; REQ-AUD-070 (factor.disable)
      const l = await a.limits();
      const f = l.factor ?? l;
      const { user, handle, browser } = await account("fa39");
      await acc.enrolTotp(browser, user);
      await acc.settle(user);
      const m = await mark();
      for (let i = 0; i < f.L; i++) {
        await acc.stepUpTotp(browser, user, { code: "000000" });
        await a.setClock(new Date(a.serverNow().getTime() + (f.longestWaitSeconds + 1) * 1000));
        w.forget();
      }
      const disable = only(await since(m), "factor.disable", handle);
      expect(disable.actorKind, "the disable is the system's").toBe("system");
      expect(disable.attrs["kind"]).toBe("totp");
      expect(factorRef(disable), "it names the factor").toMatch(/^fac_/);
    }, 300_000);

    it("TC-AUTH-043 (e) audit: a recovery leaves the recovery record and the new set's record", async () => {
      // REQ-SEC-077; REQ-AUD-070 (account.recovery, recovery_codes.issue with cause after_recovery)
      const { user, handle, browser } = await account("fa43");
      await acc.enrolTotp(browser, user);
      await acc.settle(user);
      const m = await mark();
      const r = await acc.signIn(user, { factor: "recovery" });
      expect(await acc.recoveryLive(r.browser), "a recovery session starts").toBe(true);
      const recs = await since(m);
      const recovery = only(recs, "account.recovery", handle);
      expect(recovery.actorKind).toBe("person");
      expect(recovery.actor).toBe(handle);
      expect(only(recs, "recovery_codes.issue", handle).attrs["cause"]).toBe("after_recovery");
      expect(recs.findIndex((x) => x.action === "account.recovery"), "the recovery is recorded before the new set").toBeLessThan(recs.findIndex((x) => x.action === "recovery_codes.issue"));
    }, 300_000);
  });
}
