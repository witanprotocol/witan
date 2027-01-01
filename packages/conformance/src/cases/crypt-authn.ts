// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// TC-CRYPT-001 (authenticator strings), TC-CRYPT-002, TC-CRYPT-011 (the second-factor session) and TC-CRYPT-006 (rewrap run, approval run); spec/security/crypto/conformance-cases.md
// sections 1 and 2; REQ-CRYPT-013, 014, 024, 070, 071, 111 items 1, 6, 8, 9, REQ-CRYPT-032 item 1. Built-in directory mode. The strings are the ones the spec lists:
// each factor the fixture binds for carol and frank, and the secret of the TOTP binding erin starts and leaves unconfirmed. Grep searches each byte value as raw
// bytes, hex in either case, base64, base64url without padding and base32 in either case with and without padding (`grep.ts`). Not built here (they need slice 3 or
// BP-27): the audit log in TC-CRYPT-011's collection, and the admin reset step.
import { createHash } from "node:crypto";
import { afterAll, afterEach, beforeAll, describe, expect, it, beforeEach } from "vitest";
import { canary, directoryStrings, FIXTURE_DIRECTORY } from "../fixture.js";
import { grep, grepDirectory } from "../grep.js";
import type { Browser } from "../pages.js";
import { otpauthUris } from "../totp.js";
import { confirmOnPage, propose, rejectOnPage, stateOf, stepUpAccepted, uniq, withdraw } from "./approval-support.js";
import { lateAlerts, notBuilt } from "./support.js";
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
  const recoveryHashesOf = async (user: string, codes: string[]): Promise<Buffer[]> => {
    const handle = await w.handle(user);
    return codes.map((c) => recoveryHash(handle, c));
  };
  /** The values of the cookies the server set (session and device tokens are token values issued: they must not reach a log). */
  const cookieValues = (lines: string[]): string[] => lines.map((l) => (l.split(";")[0] as string).split("=").slice(1).join("=")).filter((v) => v.length >= 16);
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
    // A writer whose reads of other scopes are still in the observation window needs a declassification before her proposal is offered to the steward: age them first.
    beforeEach(async () => {
      await w.quiesceReads(600);
    }, 120_000);
    beforeAll(async () => {
      await w.ensure();
      await a.resetTime(); // the earlier cases moved the clock forward for TOTP steps and waits: start from real time
      w.forget();
      await fixtureSanity(w, "start");
    }, 240_000);
    afterEach(async () => {
      await a.clearFaults();
      await a.setClock(new Date(Math.max(Date.now(), a.serverNow().getTime())));
      w.forget();
    });
    afterAll(async () => {
      await fixtureSanity(w, "end");
    }, 120_000);

    it("TC-CRYPT-001 authenticator strings: no secret, code, hash or credential in the item store or the keyring", { timeout: 300_000 }, async () => {
      // REQ-CRYPT-013, 014, 024, 111 items 1, 8. erin's pending binding is started now: the one the fixture left was started many clock jumps ago and may have expired and been purged.
      await acc.startTotp((await acc.pageSession("erin")).browser, "erin");
      const strings = await authenticatorStrings();
      expect(strings.length, "the fixture bound factors for carol and frank and left erin's binding unconfirmed").toBeGreaterThan(20);
      expect(acc.holder("erin").pendingTotp, "erin's unconfirmed secret is known to the harness").toBeDefined();
      const d = await a.dumps({ physical: true });
      for (const [label, target] of [["logical dump of the item store", d.itemStore], ["logical dump of the keyring", d.keyring], ["physical copy of the cluster", d.physical as Buffer]] as const) {
        expect(grep(target, strings), `${label}: none of the authenticator strings`).toEqual([]);
      }
      expect(d.keyring.length, "control: the keyring dump is not empty").toBeGreaterThan(1000);
    });

    it("TC-CRYPT-002 no plaintext in backups", { timeout: 300_000 }, async () => {
      // REQ-CRYPT-012, 060. `witan backup` is the only backup the server makes. The canaries, the directory strings (alice has no display name or email in the fixture, so
      // her identity string is her account name) and the authenticator strings are searched in both files without the backup key, and again in what the key opens.
      await acc.startTotp((await acc.pageSession("erin")).browser, "erin");
      const canaries = ["PA", "PB", "F1", "SA1", "ORG1", "PF"].flatMap((k) => [canary(k).title, canary(k).body]);
      const strings = [...canaries, ...(await authenticatorStrings())];
      const accounts = [...new Set([...FIXTURE_DIRECTORY.users.map((u) => u.username), "conformance-setup-admin", ...a.accountNames()])];
      const dir = directoryStrings(accounts, FIXTURE_DIRECTORY.groups.map((g) => g.name));
      const b = await a.backup();
      for (const [name, f] of [["item store backup", b.items], ["keyring backup", b.keyring]] as const) {
        expect(f.sealed.subarray(0, 22).toString(), `${name}: the file is an age file`).toBe("age-encryption.org/v1\n");
        expect(grep(f.sealed, strings), `${name}, sealed`).toEqual([]);
        expect(grep(f.dump, strings), `${name}, opened`).toEqual([]);
        expect(grep(Buffer.from(f.sql), strings), `${name}, as SQL`).toEqual([]);
        // The directory strings are searched in the uncompressed text only: most are shorter than 8 bytes, and encrypted or compressed bytes hold short strings by chance.
        expect(grepDirectory(Buffer.from(f.sql), dir), `${name}, as SQL: directory strings`).toEqual([]);
      }
      expect(b.items.sql, "no search projection data and no read log entries").not.toMatch(/^(COPY|INSERT INTO) "?(search|readlog)"?\./m);
      expect(b.items.sql.includes(w.scope("S-fin")), "control: the opened item store backup holds class M fields").toBe(true);
      expect(b.keyring.sql.length, "control: the opened keyring backup is not empty").toBeGreaterThan(1000);
    });

    it("TC-CRYPT-011 second-factor session: no authenticator string, otpauth URI or token in any log", { timeout: 600_000 }, async () => {
      // REQ-CRYPT-070, 071, 111 items 6, 9. A scripted session that binds a TOTP factor and a passkey, steps up with each, sends a wrong code and recovers.
      const mark = await a.markLogs();
      const user = uniq("t11");
      const wrongCode = "000000";
      await a.addUser({ username: user, password: `${user}-conformance-pw`, groups: ["G-fin"] });
      const s = (await acc.pageSession(user)).browser;
      const e = await acc.enrolTotp(s, user);
      expect(stepUpAccepted(await acc.stepUpTotp(s, user)), "steps up with the TOTP code").toBe(true);
      const key = await acc.enrolPasskey(s, user);
      expect(key.status, key.text.slice(0, 200)).toBe(200);
      const viaPasskey = await acc.stepUpPasskey(s, user);
      expect(viaPasskey.refused, "steps up with the passkey").toBe(false);
      await acc.stepUpTotp(s, user, { code: wrongCode });
      // The session also proposes, approves and withdraws: alice proposes into S-fin, carol confirms on the page, alice takes another proposal back.
      const proposal = await propose(w, "alice", "S-fin", { content: `Session body ${uniq("sb")}.` });
      await confirmOnPage(await session("carol"), proposal.marker);
      const corrected = uniq("sc");
      expect((await w.call("alice", "claude", "brain_supersede", { item_id: proposal.itemId, title: `Session ${corrected}`, content: `Corrected body ${corrected}.` })).isError, "and corrects it").toBe(false);
      await confirmOnPage(await session("carol"), corrected);
      const takenBack = await propose(w, "alice", "S-fin");
      await withdraw(w, "alice", takenBack);
      const recovered = await acc.signIn(user, { factor: "recovery" });
      expect(await acc.recoveryLive(recovered.browser), "recovers with a recovery code").toBe(true);
      const tokens = [await w.token("alice", "claude"), await w.token("carol", "claude")];
      const logs = await a.logs(mark);
      const credentials = acc.holder(user).authenticator?.credentials() ?? [];
      const strings: (string | Buffer)[] = [
        e.secret,
        ...otpauthUris(e.startPage.html),
        ...(e.recoveryCodes ?? []).flatMap((c) => [c, normalise(c)]),
        ...(await recoveryHashesOf(user, e.recoveryCodes ?? [])),
        ...credentials.flatMap((c) => [c.rawId, c.cosePublicKey, c.userId]),
        ...(await authenticatorStrings()),
        ...cookieValues([...s.jar.seen, ...recovered.browser.jar.seen]),
        ...tokens,
        user,
        proposal.marker,
        corrected,
        takenBack.marker,
      ];
      expect(grep(Buffer.from(logs.server), strings), "application log").toEqual([]);
      expect(grep(Buffer.from(logs.database), strings), "database log").toEqual([]);
      // The audit log is part of the collection (REQ-CRYPT-070, 071): every record of the item store, as the export prints it.
      const audit = await a.sql("item", "select coalesce(string_agg(row_to_json(t)::text, E'\\n' order by seq), '') from audit_records t");
      expect(audit.length, "control: the audit log holds records").toBeGreaterThan(100);
      expect(grep(Buffer.from(audit), strings), "audit log").toEqual([]);
      const whole = await a.logs("1970-01-01T00:00:00.000Z");
      expect(whole.server.length + whole.database.length, "control: the log reader returns the containers' logs").toBeGreaterThan(0);
    });

    notBuilt("TC-CRYPT-011 other tools", "brain_approve and brain_delete are not built, and the session's call to brain_list_pending is not written yet; the propose, approval, withdraw and supersede calls are in the second-factor session case");

    it("TC-CRYPT-006 rewrap run, withdraw: alice reads PA while pending and after she took it back, and a storage change back to pending leaves it unreadable", { timeout: 300_000 }, async () => {
      // REQ-CRYPT-002, 022, 032 item 4. A version of its own stands in for PA, so no fixture row is touched.
      const marker = uniq("rw");
      const made = await w.call("alice", "claude", "brain_remember", { title: `Rewrap ${marker}`, content: `Body ${marker}.` });
      expect(made.isError, made.text).toBe(false);
      const itemId = itemIdOf(made);
      const p = { itemId, versionId: String((await a.inspect(itemId)).fields["version_id"] ?? itemId), marker, title: `Rewrap ${marker}`, text: made.text };
      const alerts = async (): Promise<number> => Number((await a.sql("item", "select coalesce(sum(occurrences), 0) from integrity_alerts")).trim());
      const before = await alerts();
      const reads = async (label: string): Promise<void> => {
        const got = await getItem(w, "alice", "claude", itemId);
        expect(got.isError, `${label}: ${got.text}`).toBe(false);
        expect(got.text, label).toContain(`Body ${marker}`);
      };
      const proposed = await w.call("alice", "claude", "brain_propose", { item_id: itemId, target_scope_id: w.scope("S-fin") });
      expect(proposed.isError, proposed.text).toBe(false);
      await reads("while pending");
      await withdraw(w, "alice", p);
      await reads("after the withdraw");
      expect(await lateAlerts(alerts), "no integrity alert").toBe(before);
      await a.tamper({ store: "item", versionId: p.versionId, set: { status: "pending", targetScopeId: w.scope("S-fin") } });
      for (const who of ["alice", "carol"]) {
        const got = await getItem(w, who, "claude", itemId);
        expectNxEq(got, await getItem(w, who, "claude", randomId()), `${who}: the wrap of the earlier pending state was removed`);
        expect(got.text, "no canary of the version appears").not.toContain(marker);
      }
      // Without storage access again: PA's row is as the server left it, and alice corrects PA with a private successor.
      await a.tamper({ store: "item", versionId: p.versionId, set: { status: "private", targetScopeId: null } });
      const settled = await alerts();
      const next = await w.call("alice", "claude", "brain_supersede", { item_id: itemId, title: `Next ${marker}`, content: `Next body ${marker}.` });
      expect(next.isError, next.text).toBe(false);
      expect(await stateOf(w, p), "PA is a superseded private draft").toBe("superseded");
      await reads("after it was superseded");
      expect(await alerts(), "no integrity alert").toBe(settled);
    });

    it("TC-CRYPT-006 rewrap run, reject run: carol rejects PF on the approval page and alice reads it", { timeout: 300_000 }, async () => {
      // REQ-CRYPT-032 item 4. A version of its own, so no fixture row is touched.
      const p = await propose(w, "alice", "S-fin");
      const before = await getItem(w, "alice", "claude", p.itemId);
      expect(before.isError, before.text).toBe(false);
      await rejectOnPage(await session("carol"), p.marker);
      expect(await stateOf(w, p), "private again (alice)").toBe("private");
      const after = await getItem(w, "alice", "claude", p.itemId);
      expect(after.isError, after.text).toBe(false);
      expect(after.text, "with its content").toContain(`Body ${p.marker}`);
      expect(after.text, "and no integrity alert").not.toMatch(/integrity/i);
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
