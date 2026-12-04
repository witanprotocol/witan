// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// TC-CRYPT-001 (authenticator strings), TC-CRYPT-011 (the second-factor session) and TC-CRYPT-006 (rewrap run, approval run); spec/security/crypto/conformance-cases.md
// sections 1 and 2; REQ-CRYPT-013, 014, 024, 070, 071, 111 items 1, 6, 8, 9, REQ-CRYPT-032 item 1. Built-in directory mode. The strings are the ones the spec lists:
// each factor the fixture binds for carol and frank, and the secret of the TOTP binding erin starts and leaves unconfirmed. Grep searches each byte value as raw
// bytes, hex in either case, base64, base64url without padding and base32 in either case with and without padding (`grep.ts`). Not built here (they need slice 3 or
// BP-27): the audit log in TC-CRYPT-011's collection, and the admin reset step.
import { createHash, randomBytes } from "node:crypto";
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";
import { grep } from "../grep.js";
import type { Browser } from "../pages.js";
import { otpauthUris } from "../totp.js";
import { confirmOnPage, propose, stateOf, stepUpAccepted, uniq } from "./approval-support.js";
import { fixtureSanity, getItem, itemIdOf, randomId } from "./leak.js";
import { expectNxEq, type World } from "./world.js";

const lp = (s: string | Buffer): Buffer => {
  const b = typeof s === "string" ? Buffer.from(s, "utf8") : s;
  const n = Buffer.alloc(4);
  n.writeUInt32BE(b.length);
  return Buffer.concat([n, b]);
};
/** The recovery code as REQ-CRYPT-111 item 8 normalises it: separators and spaces removed, upper-cased, I and L read as 1, O as 0. */
const normalise = (code: string): string => code.replace(/[\s-]/g, "").toUpperCase().replace(/[IL]/g, "1").replace(/O/g, "0");
/** The hash REQ-CRYPT-111 item 8 stores: SHA-256(lp("witan/v1/recovery-code") || lp(person handle) || lp(normalised code)). */
const recoveryHash = (handle: string, code: string): Buffer => createHash("sha256").update(Buffer.concat([lp("witan/v1/recovery-code"), lp(handle), lp(normalise(code))])).digest();

export function cryptAuthnCases(w: World): void {
  const a = w.adapter;
  const acc = a.accounts;
  const session = async (user: string): Promise<Browser> => {
    const s = await acc.pageSession(user);
    if (acc.holder(user).totp) expect(stepUpAccepted(await acc.stepUpTotp(s.browser, user)), `${user} steps up`).toBe(true);
    return s.browser;
  };
  /** Every authenticator string of the fixture's factors: the secrets, the recovery codes (as shown, normalised, and hashed), the credential data. */
  const authenticatorStrings = async (): Promise<(string | Buffer)[]> => {
    const out: (string | Buffer)[] = [];
    for (const user of ["carol", "frank"]) {
      const h = acc.holder(user);
      const handle = await w.handle(user);
      if (h.totp) out.push(h.totp.secret);
      for (const c of h.recoveryCodes ?? []) out.push(c, normalise(c), recoveryHash(handle, c));
      for (const c of h.authenticator?.credentials() ?? []) out.push(c.rawId, c.cosePublicKey, c.userId);
    }
    const pending = acc.holder("erin").pendingTotp;
    if (pending) out.push(pending);
    return out;
  };

  describe("TC-CRYPT authenticator strings, second-factor logs and the rewrap and approval runs", () => {
    beforeAll(async () => {
      await w.ensure();
      await fixtureSanity(w, "start");
    }, 240_000);
    afterEach(async () => {
      await a.clearFaults();
      await a.setClock(new Date());
      w.forget();
    });
    afterAll(async () => {
      await fixtureSanity(w, "end");
    }, 120_000);

    it("TC-CRYPT-001 authenticator strings: no secret, code, hash or credential in the item store or the keyring", { timeout: 300_000 }, async () => {
      // REQ-CRYPT-013, 014, 024, 111 items 1, 8
      const strings = await authenticatorStrings();
      expect(strings.length, "the fixture bound factors for carol and frank and left erin's binding unconfirmed").toBeGreaterThan(20);
      expect(acc.holder("erin").pendingTotp, "erin's unconfirmed secret is known to the harness").toBeDefined();
      const d = await a.dumps({ physical: true });
      for (const [label, target] of [["logical dump of the item store", d.itemStore], ["logical dump of the keyring", d.keyring], ["physical copy of the cluster", d.physical as Buffer]] as const) {
        expect(grep(target, strings), `${label}: none of the authenticator strings`).toEqual([]);
      }
      expect(d.keyring.length, "control: the keyring dump is not empty").toBeGreaterThan(1000);
    });

    it("TC-CRYPT-011 second-factor session: no authenticator string, otpauth URI or token in any log", { timeout: 600_000 }, async () => {
      // REQ-CRYPT-070, 071, 111 items 6, 9. A scripted session that binds a TOTP factor and a passkey, steps up with each, sends a wrong code and recovers.
      const mark = await a.markLogs();
      const user = uniq("t11");
      const wrongCode = String(Math.floor(100000 + Math.random() * 899999));
      await a.addUser({ username: user, password: `${user}-conformance-pw`, groups: ["G-fin"] });
      const s = (await acc.pageSession(user)).browser;
      const e = await acc.enrolTotp(s, user);
      expect(stepUpAccepted(await acc.stepUpTotp(s, user)), "steps up with the TOTP code").toBe(true);
      const key = await acc.enrolPasskey(s, user);
      expect(key.status, key.text.slice(0, 200)).toBe(200);
      const viaPasskey = await acc.stepUpPasskey(s, user);
      expect(viaPasskey.refused, "steps up with the passkey").toBe(false);
      await acc.stepUpTotp(s, user, { code: wrongCode });
      const recovered = await acc.signIn(user, { factor: "recovery" });
      expect(await acc.signedIn(recovered.browser), "recovers with a recovery code").toBe(true);
      const tokens = [await w.token("alice", "claude"), await w.token("carol", "claude")];
      const logs = await a.logs(mark);
      const credentials = acc.holder(user).authenticator?.credentials() ?? [];
      const strings: (string | Buffer)[] = [
        e.secret,
        ...otpauthUris(e.startPage.html),
        wrongCode,
        ...(e.recoveryCodes ?? []).flatMap((c) => [c, normalise(c)]),
        ...credentials.flatMap((c) => [c.rawId, c.cosePublicKey, c.userId]),
        ...tokens,
        user,
      ];
      expect(grep(Buffer.from(logs.server), strings), "application log").toEqual([]);
      expect(grep(Buffer.from(logs.database), strings), "database log").toEqual([]);
      const whole = await a.logs("1970-01-01T00:00:00.000Z");
      expect(whole.server.length + whole.database.length, "control: the log reader returns the containers' logs").toBeGreaterThan(0);
    });

    it("TC-CRYPT-006 rewrap run: propose, withdraw, a storage change that sets pending back, supersede", { timeout: 300_000 }, async () => {
      // REQ-CRYPT-032 item 4. Runs on versions of its own (private, written by alice), so no fixture row is left changed.
      const r = await w.call("alice", "claude", "brain_remember", { title: `Rewrap ${uniq("rw")}`, content: `Rewrap body ${randomBytes(4).toString("hex")}` });
      expect(r.isError, r.text).toBe(false);
      const id = itemIdOf(r);
      const versionId = String((await a.inspect(id)).fields["version_id"] ?? id);
      const readOk = async (user: string): Promise<boolean> => !(await getItem(w, user, "claude", id)).isError;
      const proposed = await w.call("alice", "claude", "brain_propose", { item_id: id, target_scope_id: w.scope("S-fin") });
      expect(proposed.isError, proposed.text).toBe(false);
      expect(await readOk("alice"), "alice reads it pending").toBe(true);
      const withdrawn = await w.call("alice", "claude", "brain_withdraw", { item_id: id });
      expect(withdrawn.isError, withdrawn.text).toBe(false);
      expect(await readOk("alice"), "alice reads it after the withdrawal").toBe(true);
      await a.tamper({ store: "item", versionId, set: { status: "pending", targetScopeId: w.scope("S-fin") } });
      for (const who of ["alice", "carol"]) expectNxEq(await getItem(w, who, "claude", id), await getItem(w, who, "claude", randomId()), `${who}: the wrap of the earlier pending state was removed`);
      await a.tamper({ store: "item", versionId, set: { status: "private", targetScopeId: null } });
      const next = await w.call("alice", "claude", "brain_supersede", { item_id: id, title: `Rewrap next ${uniq("rn")}`, content: "A private successor." });
      expect(next.isError, next.text).toBe(false);
      expect(await readOk("alice"), "alice reads the superseded private draft").toBe(true);
    });

    it("TC-CRYPT-006 approval run: after carol confirms, a storage change back to pending leaves the version unreadable", { timeout: 300_000 }, async () => {
      // REQ-CRYPT-032 item 1
      const p = await propose(w, "alice", "S-fin");
      await confirmOnPage(await session("carol"), p.marker);
      expect(await stateOf(w, p), "published").toBe("published");
      for (const who of ["hana", "alice"]) {
        const got = await getItem(w, who, "claude", p.itemId);
        expect(got.isError, `control: ${who} reads it`).toBe(false);
        expect(got.text).toContain(p.marker);
      }
      await a.setClock(new Date(a.serverNow().getTime() + 25 * 3600 * 1000));
      w.forget();
      await a.sweepOnce();
      await a.tamper({ store: "item", versionId: p.versionId, set: { scopeId: w.scope("private:alice"), status: "pending", targetScopeId: w.scope("S-fin") } });
      for (const who of ["alice", "carol"]) {
        const got = await getItem(w, who, "claude", p.itemId);
        expectNxEq(got, await getItem(w, who, "claude", randomId()), `${who}: the person wrap was removed`);
        expect(got.text, "no canary of the version appears").not.toContain(p.marker);
      }
    });
  });
}
