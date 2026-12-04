// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// TC-CRYPT-033 (spec/security/crypto/conformance-cases.md; REQ-CRYPT-111 items 1 and 5, REQ-CRYPT-002, 022, REQ-SEC-074 item 5; plan Task 17): authenticators are bound to
// their account. Built-in directory mode, with storage access: each run stops the server, changes carol's row in `account_records` as the database owner (the table the
// sealed person record lives in, migration 0016 of the server branch: `person_handle`, `person_key_version`, `generation`, `sealed`), starts the server, and checks that
// carol cannot sign in or step up with any authenticator, then puts the row back and checks that she can. The adapter keeps no copy of any factor: the harness reads only
// its own holders. Run (b) cannot add a credential to a sealed record by hand, so it plants the record of a scratch account that holds the harness passkey: the same
// attack (a credential the account's owner did not bind appears in carol's row) in the only form a database writer without the person key can make. Not built here:
// the content-free integrity alert on the admin page (slice 3) and the passkey sign-in step (known skip by REQ-SEC-074 item 8).
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";
import type { Browser } from "../pages.js";
import { stepUpAccepted, uniq } from "./approval-support.js";
import { fixtureSanity } from "./leak.js";
import type { World } from "./world.js";
import { notBuilt } from "./support.js";

const hex = (output: string): string => (/[0-9a-f]{20,}/i.exec(output)?.[0] ?? "").toLowerCase();

export function crypt033Cases(w: World): void {
  const a = w.adapter;
  const acc = a.accounts;
  const sealedOf = async (handle: string): Promise<string> => hex(await a.sql(`select encode(sealed, 'hex') from account_records where person_handle = '${handle}'`));
  const setSealed = (handle: string, hexValue: string): Promise<string> => a.sql(`update account_records set sealed = decode('${hexValue}', 'hex') where person_handle = '${handle}'`);
  const stopped = async (): Promise<void> => {
    const r = await a.restart({ stop: true });
    expect(r.listening, "the server is stopped").toBe(false);
  };
  const started = async (): Promise<void> => {
    await a.restartClean();
    await a.setClock(a.serverNow());
    w.forget();
  };
  /** carol's page session, established before the change. */
  const before = async (): Promise<Browser> => (await acc.pageSession("carol")).browser;
  const control = async (label: string): Promise<void> => {
    expect(await acc.signedIn((await acc.signIn("carol")).browser), `${label}: carol signs in with her password and her TOTP code`).toBe(true);
    const s = (await acc.pageSession("carol")).browser;
    expect(stepUpAccepted(await acc.stepUpTotp(s, "carol")), `${label}: and steps up`).toBe(true);
  };
  const noFirstFactorOffer = async (b: Browser, label: string): Promise<void> => {
    const page = await b.get("/account/factors").catch(() => undefined);
    expect(page === undefined || !page.hasForm({ action: /totp\/start/ }), `${label}: no page offers carol the binding of a first factor`).toBe(true);
  };

  describe("TC-CRYPT-033 authenticators are bound to their account", () => {
    notBuilt("TC-CRYPT-033 admin alert", "the content-free integrity alert on the admin page for (a) and (c) needs the admin page (slice 3)");
    it.skip("TC-CRYPT-033 (b) passkey sign-in", () => undefined);
    beforeAll(async () => {
      await w.ensure();
      await fixtureSanity(w, "start");
    }, 240_000);
    afterEach(async () => {
      await a.restartClean().catch(() => undefined);
      await a.setClock(new Date());
      w.forget();
    });
    afterAll(async () => {
      await a.restartClean().catch(() => undefined);
      await fixtureSanity(w, "end");
    }, 120_000);

    const run = async (label: string, change: (carol: string, frank: string) => Promise<void>, extra?: (session: Browser) => Promise<void>): Promise<void> => {
      const carol = await w.handle("carol");
      const frank = await w.handle("frank");
      const carolRow = await sealedOf(carol);
      expect(carolRow.length, "control: carol's sealed record is stored").toBeGreaterThan(40);
      const session = await before();
      await stopped();
      try {
        await change(carol, frank);
      } finally {
        await started();
      }
      try {
        const signed = await acc.signIn("carol");
        expect(await acc.signedIn(signed.browser), `${label}: carol's sign-in with her own code fails`).toBe(false);
        expect(stepUpAccepted(await acc.stepUpTotp(session, "carol")), `${label}: her step-up in the earlier page session fails`).toBe(false);
        await noFirstFactorOffer(session, label);
        await noFirstFactorOffer(signed.browser, label);
        const approve = await w.call("carol", "claude", "brain_approve", { item_id: w.id("PF") });
        expect(approve.isError, `${label}: no approve is possible for carol`).toBe(true);
        if (extra) await extra(session);
      } finally {
        await stopped();
        await setSealed(carol, carolRow);
        await started();
      }
      await control(label);
    };

    it("TC-CRYPT-033 (a) carol's stored authenticator data replaced with frank's", { timeout: 600_000 }, async () => {
      await run(
        "(a)",
        async (carol, frank) => {
          await setSealed(carol, await sealedOf(frank));
        },
        async (session) => {
          expect(stepUpAccepted(await acc.stepUpTotp(session, "carol", { code: await acc.code("frank") })), "(a) frank's code does not step carol up").toBe(false);
          expect(await acc.signedIn((await acc.signIn("carol", { factor: "typed", code: await acc.code("frank") })).browser), "(a) nor sign her in").toBe(false);
        },
      );
    });

    it("TC-CRYPT-033 (b) a credential carol's owner did not bind appears in her record", { timeout: 600_000 }, async () => {
      // The scratch account holds the harness passkey; its sealed record is planted over carol's row.
      const scratch = uniq("t33");
      await a.addUser({ username: scratch, password: `${scratch}-conformance-pw`, groups: [] });
      const s = (await acc.pageSession(scratch)).browser;
      await acc.enrolTotp(s, scratch);
      await acc.stepUpTotp(s, scratch);
      expect((await acc.enrolPasskey(s, scratch)).status, "the scratch account bound the harness passkey").toBe(200);
      const scratchHandle = await w.handle(scratch);
      const harnessAuthenticator = acc.holder(scratch).authenticator;
      await run(
        "(b)",
        async (carol) => {
          await setSealed(carol, await sealedOf(scratchHandle));
        },
        async (session) => {
          const carolHolder = acc.holder("carol");
          const own = carolHolder.authenticator;
          carolHolder.authenticator = harnessAuthenticator;
          try {
            expect((await acc.stepUpPasskey(session, "carol")).refused, "(b) the harness passkey does not step carol up").toBe(true);
          } finally {
            if (own) carolHolder.authenticator = own;
            else delete carolHolder.authenticator;
          }
        },
      );
    });

    it("TC-CRYPT-033 (c) one byte of carol's sealed authenticator data changed", { timeout: 600_000 }, async () => {
      await run("(c)", async (carol) => {
        await a.sql(`update account_records set sealed = set_byte(sealed, 40, get_byte(sealed, 40) # 1) where person_handle = '${carol}'`);
      });
    });

    it("TC-CRYPT-033 (d) frank removes a passkey in one session and starts a TOTP binding in another, 20 times", { timeout: 900_000 }, async () => {
      const removePasskey = async (b: Browser): Promise<void> => {
        const page = await b.get("/account/factors");
        const form = page.forms().find((f) => /remove/.test(f.action) && /passkey/i.test(f.text));
        if (form) await b.submitForm(page, form).catch(() => undefined);
      };
      for (let i = 0; i < 20; i++) {
        const one = (await acc.pageSession("frank")).browser;
        const two = (await acc.pageSession("frank")).browser;
        expect(stepUpAccepted(await acc.stepUpTotp(one, "frank")), `round ${i + 1}: frank is inside the freshness window`).toBe(true);
        expect(stepUpAccepted(await acc.stepUpTotp(two, "frank")), `round ${i + 1}: in both sessions`).toBe(true);
        const holder = acc.holder("frank");
        const removed = holder.authenticator;
        await Promise.all([removePasskey(one), acc.startTotp(two, "frank").catch(() => undefined)]);
        if (removed) {
          const probe = (await acc.pageSession("frank")).browser;
          await acc.stepUpTotp(probe, "frank");
          expect((await acc.stepUpPasskey(probe, "frank")).refused, `round ${i + 1}: the removed passkey does not step up`).toBe(true);
        }
        expect(await acc.signedIn((await acc.signIn("frank")).browser), `round ${i + 1}: frank's record opens: he signs in with his TOTP code`).toBe(true);
        // A new passkey before the next round (a fresh software authenticator, as a new device).
        delete holder.authenticator;
        const fresh = (await acc.pageSession("frank")).browser;
        await acc.stepUpTotp(fresh, "frank");
        expect((await acc.enrolPasskey(fresh, "frank")).status, `round ${i + 1}: a new passkey is bound`).toBe(200);
      }
    });
  });
}
