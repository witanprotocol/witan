// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// TC-CRYPT-033 (spec/security/crypto/conformance-cases.md; REQ-CRYPT-111 items 1 and 5, REQ-CRYPT-002, 022, REQ-SEC-074 item 5; plan Task 17): authenticators are bound to
// their account. Built-in directory mode, with storage access: each run stops the server, changes carol's row in `account_records` as the database owner (the table the
// sealed person record lives in, migration 0016 of the server branch: `person_handle`, `person_key_version`, `generation`, `sealed`), starts the server, and checks that
// carol cannot sign in or step up with any authenticator, then puts the row back and checks that she can. The adapter keeps no copy of any factor: the harness reads only
// its own holders. Run (b) cannot add a credential to a sealed record by hand, so it plants the record of a scratch account that holds the harness passkey: the same
// attack (a credential the account's owner did not bind appears in carol's row) in the only form a database writer without the person key can make. Where the server
// offers passkey sign-in (REQ-SEC-074 item 8, slice 2d) the run also gives the harness credential its `builtin-cred` entry, mapped to carol's handle: the harness cannot compute
// the entry (the lookup key is in the key service), so the scratch account's binding makes it and the run finds it by comparing the keyring's entries before and after, then
// maps it with the owner credentials, as the spec's informative note says. The content-free integrity alert is read on the admin page (slice 3) in (a), (c) and (e) to (h) and (j).
// Runs (e) to (j) (slice 2c, REQ-CRYPT-128, the record generation floor in the keyring) are written from the spec text and the plan's table names only: each makes its
// storage change with the server stopped (a copy of the row in a scratch table, put back whole), a keyring change with the owner credentials, or tries a change as the
// serving credentials; none uses a seam route to change a record, a floor or an entry. The documentation clause is a known skip below.
import { afterAll, afterEach, beforeAll, describe, expect, it, beforeEach } from "vitest";
import type { Browser, Pg } from "../pages.js";
import { withoutRandom } from "../grep.js";
import { propose, stateOf, stepUpAccepted, uniq, versionPage, type Proposed } from "./approval-support.js";
import { AFTER_HOLD_MS, LONG_PASSWORD, dirSupport } from "./dir-support.js";
import { auditReader } from "./audit-read.js";
import { fixtureSanity } from "./leak.js";
import { addedEntries, answer, guardCounters, lookupEntries, strangerAuthenticator } from "./passkey-support.js";
import type { World } from "./world.js";
import { newPageAlerts, notBuilt } from "./support.js";

const hex = (output: string): string => (/[0-9a-f]{20,}/i.exec(output)?.[0] ?? "").toLowerCase();

export function crypt033Cases(w: World): void {
  const a = w.adapter;
  const acc = a.accounts;
  const D = dirSupport(w);
  const sealedOf = async (handle: string): Promise<string> => hex(await a.sql("item", `select encode(sealed, 'hex') from account_records where person_handle = '${handle}'`));
  const setSealed = (handle: string, hexValue: string): Promise<string> => a.sql("item", `update account_records set sealed = decode('${hexValue}', 'hex') where person_handle = '${handle}'`);
  /** Every column of the person's row, so the restore puts back the whole row (a sign-in may rewrite the sealed record and its generation). */
  const rowOf = async (handle: string): Promise<{ keyVersion: string; generation: string; sealed: string; updatedAt: string }> => {
    const [keyVersion = "", generation = "", sealed = "", updatedAt = ""] = (await a.sql("item", `select concat_ws('|', person_key_version, generation, encode(sealed, 'hex'), updated_at) from account_records where person_handle = '${handle}'`)).trim().split("|");
    return { keyVersion, generation, sealed, updatedAt };
  };
  const restoreRow = (handle: string, r: { keyVersion: string; generation: string; sealed: string; updatedAt: string }): Promise<string> =>
    a.sql("item", `update account_records set person_key_version = '${r.keyVersion}', generation = '${r.generation}', sealed = decode('${r.sealed}', 'hex'), updated_at = '${r.updatedAt}' where person_handle = '${handle}'`);
  const stopped = async (): Promise<void> => {
    const r = await a.restart({ stop: true });
    expect(r.listening, "the server is stopped").toBe(false);
  };
  const started = async (): Promise<void> => {
    await a.restartClean();
    await a.setClock(a.serverNow());
    w.forget();
  };
  /** The alerts page as dave sees it (REQ-ADM-051): a run that raises the content-free integrity alert changes it, and the alert names no account (REQ-CRYPT-130). */
  const pageAlerts = async (): Promise<string> => (await a.admin.alertRows(await a.admin.fresh("dave"))).join("\n");
  const alertShown = async (before: string, label: string, names: string[]): Promise<void> => {
    const now = await newPageAlerts(a, before);
    expect(now, `${label}: dave sees the content-free integrity alert on the admin page`).not.toBe(before);
    // A person alert may show the handle of the record that failed (REQ-CRYPT-130 items 1 and 2), never an account name.
    for (const n of names) expect(withoutRandom(now).includes(n), `${label}: the alert names no account (${n})`).toBe(false);
  };
  /** carol's page session, established before the change. */
  const before = async (): Promise<Browser> => (await acc.pageSession("carol")).browser;
  const control = async (label: string): Promise<void> => {
    expect(await acc.signedIn((await acc.signIn("carol")).browser), `${label}: carol signs in with her password and her TOTP code`).toBe(true);
    const s = (await acc.pageSession("carol")).browser;
    expect(stepUpAccepted(await acc.stepUpTotp(s, "carol")), `${label}: and steps up`).toBe(true);
  };
  const noFirstFactorOffer = async (b: Browser, label: string, shown?: Pg): Promise<void> => {
    const page = await b.get("/account/factors").catch(() => undefined);
    expect(page === undefined || !page.hasForm({ action: /totp\/start/ }), `${label}: no page offers carol the binding of a first factor`).toBe(true);
    if (shown) expect(shown.hasForm({ action: /totp\/start/ }), `${label}: nor does the response to the password step`).toBe(false);
  };
  /** carol's confirm of a pending version, tried on a page session: it may not get as far as a queue, but the version stays pending. */
  const tryConfirm = async (b: Browser, p: Proposed, label: string): Promise<void> => {
    const vp = await versionPage(b, p.marker).catch(() => undefined);
    if (vp) await b.submit(vp.page, { action: /confirm/ }).catch(() => undefined);
    expect(await stateOf(w, p), `${label}: carol's confirm does not publish`).toBe("pending");
  };

  describe("TC-CRYPT-033 authenticators are bound to their account", () => {
    notBuilt("TC-CRYPT-033 (a) to (c) counted attempts", "that each failed sign-in on a replaced record counts as a failed attempt of the account is checked for a damaged or deleted record by TC-AUTH-030 (e) (throttle.ts); the replaced-data runs of (a) to (c) do not repeat the L attempts");
    it.skip("TC-CRYPT-033 (e) documentation", () => undefined);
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
      await a.restartClean().catch(() => undefined);
      await a.setClock(new Date(Math.max(Date.now(), a.serverNow().getTime())));
      w.forget();
    }, 180_000); // a restart takes longer than the default hook timeout (10 s) on a loaded host: the run must not fail on the cleanup
    afterAll(async () => {
      await a.restartClean().catch(() => undefined);
      await fixtureSanity(w, "end");
    }, 120_000);

    const run = async (label: string, change: (carol: string, frank: string) => Promise<void>, extra?: (session: Browser) => Promise<void>, o: { alert?: boolean } = {}): Promise<void> => {
      const carol = await w.handle("carol");
      const frank = await w.handle("frank");
      expect((await sealedOf(carol)).length, "control: carol's sealed record is stored").toBeGreaterThan(40);
      const session = await before();
      const p = await propose(w, "alice", "S-fin");
      const alertsBefore = o.alert === true ? await pageAlerts() : "";
      await stopped();
      // The row is read with the server stopped: no sign-in can rewrite it between the read and the restore.
      const carolRow = await rowOf(carol);
      try {
        await change(carol, frank);
      } finally {
        await started();
      }
      try {
        // Positive controls while the record is tampered: the server is up and signs the others in.
        expect(await acc.signedIn((await acc.signIn("erin")).browser), `${label}: control: erin signs in`).toBe(true);
        expect(await acc.signedIn((await acc.signIn("frank")).browser), `${label}: control: frank signs in with his TOTP code`).toBe(true);
        const signed = await acc.signIn("carol");
        expect(await acc.signedIn(signed.browser), `${label}: carol's sign-in with her own code fails`).toBe(false);
        await D.expectLikeWrongPassword(label, "carol");
        expect(stepUpAccepted(await acc.stepUpTotp(session, "carol")), `${label}: her step-up in the earlier page session fails`).toBe(false);
        await noFirstFactorOffer(session, label);
        await noFirstFactorOffer(signed.browser, label, signed.page);
        await tryConfirm(session, p, label);
        await tryConfirm(signed.browser, p, label);
        if (extra) await extra(session);
        if (o.alert === true) await alertShown(alertsBefore, label, ["carol", "frank"]);
      } finally {
        await stopped();
        await restoreRow(carol, carolRow);
        await started();
      }
      expect(stepUpAccepted(await acc.stepUpTotp(session, "carol")), `${label}: control: with her row put back, the page session made before the stop steps up as before`).toBe(true);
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
        { alert: true },
      );
    });

    it("TC-CRYPT-033 (b) a credential carol's owner did not bind appears in her record", { timeout: 600_000 }, async () => {
      // The scratch account holds the harness passkey; its sealed record is planted over carol's row.
      const scratch = uniq("t33");
      await a.addUser({ username: scratch, password: `${scratch}-conformance-pw`, groups: [] });
      const s = (await acc.pageSession(scratch)).browser;
      await acc.enrolTotp(s, scratch);
      await acc.stepUpTotp(s, scratch);
      const entriesBefore = await lookupEntries(a);
      expect((await acc.enrolPasskey(s, scratch)).status, "the scratch account bound the harness passkey").toBe(200);
      // The entry of the harness credential: the one the binding added to the keyring (REQ-CRYPT-111 item 2). It maps to the scratch account; the run maps it to carol's handle.
      const added = addedEntries(entriesBefore, await lookupEntries(a));
      expect(added, "control: the binding added exactly one lookup entry, the harness credential's").toHaveLength(1);
      const credentialEntry = (added[0] as NonNullable<(typeof added)[0]>).mac;
      const scratchHandle = await w.handle(scratch);
      const carolHandle = await w.handle("carol");
      // If the server keeps credential data outside the sealed record (a credential ID index, say), the change must reach it too: this case changes only the sealed record.
      const credentialColumns = (await a.sql("item", "select table_name || '.' || column_name from information_schema.columns where table_schema = 'public' and (table_name ilike '%credential%' or column_name ilike '%credential%') and not (table_name = 'passkey_state' and column_name = 'credential_ref')")).trim();
      expect(credentialColumns, "the server keeps no credential data outside the sealed record: otherwise (b) must plant the scratch credential there as well").toBe("");
      const harnessAuthenticator = acc.holder(scratch).authenticator as NonNullable<ReturnType<typeof acc.holder>["authenticator"]>;
      try {
        await run(
          "(b)",
          async (carol) => {
            await setSealed(carol, await sealedOf(scratchHandle));
            await D.pointEntry(credentialEntry, carolHandle); // a passkey sign-in with the harness credential now reaches carol's record
          },
          async (session) => {
            const carolHolder = acc.holder("carol");
            const own = carolHolder.authenticator;
            carolHolder.authenticator = harnessAuthenticator;
            try {
              expect((await acc.stepUpPasskey(session, "carol", { ignoreAllowCredentials: true })).refused, "(b) the harness passkey does not step carol up").toBe(true);
            } finally {
              if (own) carolHolder.authenticator = own;
              else delete carolHolder.authenticator;
            }
            // Where the server offers passkey sign-in (REQ-SEC-074 item 8): the passkey sign-in with the harness passkey fails, with the response for an unknown credential,
            // counted as one failed assertion and on no counter of carol's account (REQ-SEC-075 item 3), and creates no session.
            const countersBefore = await guardCounters(a, carolHandle);
            const unknown = answer(await acc.signInWithPasskey({ as: strangerAuthenticator(acc.origin) }));
            const viaEntry = await acc.signInWithPasskey({ as: harnessAuthenticator });
            expect(viaEntry.refused, "(b) the passkey sign-in with the harness passkey fails").toBe(true);
            expect(await acc.signedIn(viaEntry.browser), "(b) and creates no session").toBe(false);
            expect(answer(viaEntry), "(b) its response is the response for an unknown credential").toBe(unknown);
            expect(await guardCounters(a, carolHandle), "(b) it counts on no counter of carol's account").toBe(countersBefore);
          },
        );
      } finally {
        await D.pointEntry(credentialEntry, scratchHandle);
      }
    });

    it("TC-CRYPT-033 (c) one byte of carol's sealed authenticator data changed", { timeout: 600_000 }, async () => {
      await run(
        "(c)",
        async (carol) => {
          await a.sql("item", `update account_records set sealed = set_byte(sealed, length(sealed) / 2, get_byte(sealed, length(sealed) / 2) # 1) where person_handle = '${carol}'`);
        },
        undefined,
        { alert: true },
      );
    });

    it("TC-CRYPT-033 (d) a person removes a passkey in one session and starts a TOTP binding in another, 20 times", { timeout: 900_000 }, async () => {
      // A scratch account with a TOTP factor and one passkey stands in for frank, so the fixture's passkey stays; each round has exactly one credential, so the removed one is known.
      const user = uniq("t33d");
      await a.addUser({ username: user, password: `${user}-conformance-pw`, groups: [] });
      const s0 = (await acc.pageSession(user)).browser;
      await acc.enrolTotp(s0, user);
      await acc.stepUpTotp(s0, user);
      expect((await acc.enrolPasskey(s0, user)).status, "the scratch account bound a passkey").toBe(200);
      for (let i = 0; i < 20; i++) {
        const one = (await acc.pageSession(user)).browser;
        const two = (await acc.pageSession(user)).browser;
        expect(stepUpAccepted(await acc.stepUpTotp(one, user)), `round ${i + 1}: inside the freshness window`).toBe(true);
        expect(stepUpAccepted(await acc.stepUpTotp(two, user)), `round ${i + 1}: in both sessions`).toBe(true);
        const holder = acc.holder(user);
        const credentials = holder.authenticator?.credentials() ?? [];
        expect(credentials, `round ${i + 1}: exactly one credential, so the removed one is known`).toHaveLength(1);
        const removed = (credentials[0] as NonNullable<(typeof credentials)[0]>).id;
        // Both pages are loaded first, then the two actions are posted at the same moment.
        const onePage = await one.get("/account/factors");
        const twoPage = await two.get("/account/factors");
        const removal = await acc.removalPage(one, onePage, "passkey");
        expect(removal, `round ${i + 1}: the factors page offers the passkey's removal (links: ${JSON.stringify(onePage.links().map((l) => [l.href, l.text.slice(0, 60)]))}; page: ${onePage.text.replace(/\s+/g, " ").slice(0, 500)})`).toBeDefined();
        await Promise.all([one.submit(removal as NonNullable<typeof removal>, { action: /remove/ }).catch(() => undefined), two.submit(twoPage, { action: /totp\/start/ }).catch(() => undefined)]);
        const probe = (await acc.pageSession(user)).browser;
        await acc.stepUpTotp(probe, user);
        expect((await acc.stepUpPasskey(probe, user, { credentialId: removed, ignoreAllowCredentials: true })).refused, `round ${i + 1}: the removed passkey does not step up`).toBe(true);
        const half = await acc.signIn(user, { factor: "none" });
        const viaSignIn = await acc.ceremony({ optionsBrowser: half.browser, as: user, optionsPurpose: "signin", bend: { credentialId: removed, ignoreAllowCredentials: true } });
        expect(viaSignIn.refused, `round ${i + 1}: nor at sign-in after the password`).toBe(true);
        expect(await acc.signedIn((await acc.signIn(user)).browser), `round ${i + 1}: the record opens: the person signs in with the TOTP code`).toBe(true);
        // A new passkey before the next round (a fresh software authenticator, as a new device).
        delete holder.authenticator;
        const fresh = (await acc.pageSession(user)).browser;
        await acc.stepUpTotp(fresh, user);
        expect((await acc.enrolPasskey(fresh, user)).status, `round ${i + 1}: a new passkey is bound`).toBe(200);
      }
    });

    // ---- (e) to (j): the record generation floor (REQ-CRYPT-128) -------------------------------------------------------------------------------------------------------
    /** carol's own authenticator is put aside while a run uses a harness passkey of its own, and put back after. */
    const withHarnessPasskey = async (fn: () => Promise<void>): Promise<void> => {
      const holder = acc.holder("carol");
      const own = holder.authenticator;
      delete holder.authenticator;
      try {
        await fn();
      } finally {
        if (own) holder.authenticator = own;
        else delete holder.authenticator;
      }
    };
    /** The removal link of the passkey this case bound (the account may hold others from earlier cases: the removal must take this one). */
    let ours: string | undefined;
    const passkeyLinks = async (b: Browser): Promise<string[]> => acc.removalLinks(await b.get("/account/factors"), "passkey").map((l) => l.href);
    const bindPasskey = async (user: string): Promise<void> => {
      const b = (await acc.pageSession(user)).browser;
      expect(stepUpAccepted(await acc.stepUpTotp(b, user)), `${user} steps up before the binding`).toBe(true);
      const known = await passkeyLinks(b);
      const bound = await acc.enrolPasskey(b, user);
      expect(bound.status, `${user} binds a passkey (${bound.text.slice(0, 160)})`).toBe(200);
      const now = await passkeyLinks(b);
      ours = now.find((h) => !known.includes(h));
      expect(ours, `control: the factors page lists the new passkey (before: ${known.join(", ")}; after: ${now.join(", ")})`).toBeDefined();
    };
    /**
     * The removal of the person's passkey in a fresh session, prepared: a step-up and the removal page of REQ-SEC-076 are in hand and nothing is sent yet, so a fault point
     * armed after this call fires at the removal's commit and not at the sign-in before it. `send` makes the request; a connection that fails answers undefined.
     */
    const removePasskeyRequest = async (user: string): Promise<{ send: () => Promise<Pg | undefined> }> => {
      const b = (await acc.pageSession(user)).browser;
      expect(stepUpAccepted(await acc.stepUpTotp(b, user)), `${user} steps up before the removal`).toBe(true);
      const removal = ours === undefined ? await acc.removalPage(b, await b.get("/account/factors"), "passkey") : await b.get(ours);
      expect(removal, "the factors page offers the removal of the passkey").toBeDefined();
      return { send: () => b.submit(removal as NonNullable<typeof removal>, { action: /remove/ }).catch(() => undefined) };
    };
    const removePasskey = async (user: string): Promise<void> => {
      const res = await (await removePasskeyRequest(user)).send();
      expect(res !== undefined && res.status < 400, "the removal is accepted").toBe(true);
    };
    /**
     * What every run of (e) to (g) and (j) expects of a record that fails to open (REQ-CRYPT-111 item 5, REQ-CRYPT-128 item 4): the sign-in with the password and the
     * code, and with the password and the passkey, gets the response for a wrong password; the page session made before the stop does not step up; no page offers the
     * binding of a first factor. The response also equals the response for an unknown account name (TC-AUTH-030 (e); Cass B1).
     */
    const expectFailsClosed = async (label: string, session: Browser, o: { alsoUnknown?: boolean; passkey?: boolean } = {}): Promise<void> => {
      await D.expectLikeWrongPassword(label, "carol", o.alsoUnknown === true ? { alsoUnknown: true } : {});
      if (o.passkey === true) expect((await acc.signInPasskey("carol")).refused, `${label}: the removed passkey does not sign her in`).toBe(true);
      expect(stepUpAccepted(await acc.stepUpTotp(session, "carol")), `${label}: her step-up in the page session made before the stop fails`).toBe(false);
      await noFirstFactorOffer(session, label);
    };

    it("TC-CRYPT-033 (e) rollback: a record copied before a passkey was removed and put back opens nowhere", { timeout: 900_000 }, async () => {
      // REQ-CRYPT-128 items 1 to 4: the copy is below carol's floor, so it fails to open.
      await withHarnessPasskey(async () => {
        const carol = await w.handle("carol");
        await bindPasskey("carol");
        const before = await D.copyRow(carol);
        const copies = [before];
        try {
          await removePasskey("carol");
          const removedStep = await acc.stepUpPasskey((await acc.pageSession("carol")).browser, "carol", { ignoreAllowCredentials: true });
          expect(removedStep.refused, `control: the removed passkey no longer steps up (${removedStep.status}: ${removedStep.text.slice(0, 300)})`).toBe(true);
          const session = await D.fresh("carol");
          const alertsBefore = await pageAlerts();
          await D.stopped();
          const current = await D.copyRow(carol);
          copies.push(current);
          try {
            await D.putBack(carol, before);
          } finally {
            await D.started();
          }
          try {
            await expectFailsClosed("(e)", session, { passkey: true });
            await alertShown(alertsBefore, "(e)", ["carol"]);
          } finally {
            await D.stopped();
            await D.putBack(carol, current);
            await D.started();
          }
          expect(stepUpAccepted(await acc.stepUpTotp(session, "carol")), "(e) control: with the current row back, the same page session steps up as before").toBe(true);
          await control("(e)");
        } finally {
          for (const c of copies) await D.dropCopy(c);
        }
      });
    });

    it("TC-CRYPT-033 (f) deletion: a deleted record row fails like an unknown account and ends the session's authorization", { timeout: 900_000 }, async () => {
      // REQ-CRYPT-128 item 4, REQ-CRYPT-111 item 5: a missing record fails closed and never starts an empty one.
      const carol = await w.handle("carol");
      const session = await D.fresh("carol");
      expect((await a.codeIssued(session.jar.header(), w.client("claude"))).issued, "control: before the stop, the page session gets an authorization code").toBe(true);
      const alertsBefore = await pageAlerts();
      await D.stopped();
      const copy = await D.copyRow(carol);
      try {
        await D.deleteRow(carol);
      } finally {
        await D.started();
      }
      try {
        await expectFailsClosed("(f)", session, { alsoUnknown: true });
        expect((await a.codeIssued(session.jar.header(), w.client("claude"))).issued, "(f) a page session of carol's made before the stop gets no authorization code").toBe(false);
        await alertShown(alertsBefore, "(f)", ["carol"]);
      } finally {
        await D.stopped();
        await D.putBack(carol, copy);
        await D.started();
        await D.dropCopy(copy);
      }
      expect((await a.codeIssued(session.jar.header(), w.client("claude"))).issued, "(f) control: with the row back, the same page session gets an authorization code again").toBe(true);
      await control("(f)");
    });

    it("TC-CRYPT-033 (g) floor behind: a change committed before its floor raise is caught up at the next sign-in, and an older copy then fails", { timeout: 900_000 }, async () => {
      // REQ-CRYPT-128 items 5 and 6: the floor raise after the commit is the one that may be missing; a reader above its floor catches it up.
      await withHarnessPasskey(async () => {
        const carol = await w.handle("carol");
        const entriesBefore = await lookupEntries(a);
        await bindPasskey("carol");
        // The harness passkey's entry: a server that stops between the removal's commit and the removal of the entry leaves it behind (REQ-CRYPT-111 item 2: nothing removes such an entry
        // automatically), so the run takes it away itself at the end and leaves the keyring as the fixture has it (TC-CRYPT-034 (c) counts the entries of a run that injects no failure).
        const harnessEntries = addedEntries(entriesBefore, await lookupEntries(a));
        expect(harnessEntries, "control: binding the harness passkey added one lookup entry").toHaveLength(1);
        const before = await D.copyRow(carol);
        const copies = [before];
        try {
          const removal = await removePasskeyRequest("carol");
          const floorBefore = await D.floorOf(carol);
          await a.faultTransition({ step: "after_commit_before_floor", mode: "exit" });
          const res = await removal.send();
          expect(res === undefined || res.status >= 500, "the server stopped at the fault point: the removal's answer is a connection failure or an error").toBe(true);
          await a.restartClean();
          await a.setClock(a.serverNow());
          w.forget();
          expect(await D.generationOf(carol), "the removal committed: the record is one generation above the copy").toBeGreaterThan(Number((await a.sql("item", `select generation from ${before}`)).trim()));
          expect(await D.floorOf(carol), "and the floor was not raised").toBe(floorBefore);
          const generationBefore = await D.generationOf(carol);
          expect(await acc.signedIn((await acc.signIn("carol")).browser), "carol signs in once: the record opens above its floor").toBe(true);
          expect(await D.generationOf(carol), "the sign-in wrote no record, so the floor's catch-up is the server's own (REQ-CRYPT-128 item 6)").toBe(generationBefore);
          expect(await D.floorOf(carol), "and the floor has caught up").toBe(await D.generationOf(carol));
          const session = await D.fresh("carol");
          const alertsBefore = await pageAlerts();
          await D.stopped();
          const current = await D.copyRow(carol);
          copies.push(current);
          try {
            await D.putBack(carol, before);
          } finally {
            await D.started();
          }
          try {
            await expectFailsClosed("(g)", session, { passkey: true });
            await alertShown(alertsBefore, "(g)", ["carol"]);
          } finally {
            await D.stopped();
            await D.putBack(carol, current);
            await D.started();
          }
          expect(stepUpAccepted(await acc.stepUpTotp(session, "carol")), "(g) control: with the current row back, the same page session steps up as before").toBe(true);
          await control("(g)");
        } finally {
          for (const c of copies) await D.dropCopy(c);
          for (const e of harnessEntries) await a.sql("keyring", `delete from builtin_lookup where mac = decode('${e.mac}', 'hex')`);
        }
      });
    });

    it("TC-CRYPT-033 (h) entry redirect: carol's lookup entry pointed at frank's record reaches nothing", { timeout: 600_000 }, async () => {
      // REQ-CRYPT-111 item 2: the name inside the record reached by the entry is compared with the name typed.
      const carol = await w.handle("carol");
      const frank = await w.handle("frank");
      const entry = await D.entryOf(carol);
      expect(entry, "control: carol has a name entry").toMatch(/^[0-9a-f]{64}$/);
      const entriesBefore = await D.entryCount();
      const alertsBefore = await pageAlerts();
      // The entry is changed with the server stopped, so no cached entry can hide the check of the name inside the record.
      await D.stopped();
      await D.pointEntry(entry, frank);
      await D.started();
      try {
        const asCarol = await acc.signIn("carol", { password: D.pwOf("frank"), factor: "none" });
        expect(await acc.signedIn(asCarol.browser), "(h) frank's password under carol's name signs no one in").toBe(false);
        D.expectSameResponse(asCarol.page, await D.unknownName("carol", D.pwOf("frank")), "(h) the response equals the response for an unknown account name");
        expect(asCarol.askedForCode, "(h) no code is asked for, so frank's code is never presented").toBe(false);
        // The redirected entry is carol's name entry (carol also has credential entries since slice 2d): her own password under her name no longer signs her in.
        expect(await acc.signedIn((await acc.signIn("carol", { password: D.pwOf("carol"), factor: "none" })).browser), "(h) carol's own password under her name reaches frank's record and signs no one in").toBe(false);
        expect(await acc.signedIn((await acc.signIn("frank")).browser), "(h) frank still signs in as frank").toBe(true);
        expect(await D.entryCount(), "(h) nothing was added to the keyring").toBe(entriesBefore);
        await alertShown(alertsBefore, "(h)", ["carol", "frank"]);
      } finally {
        await D.stopped();
        await D.pointEntry(entry, carol);
        await D.started();
      }
      await control("(h)");
    });

    it("TC-CRYPT-033 (i) the serving credentials cannot lower a floor, delete one, create one below its value, or touch the marker", { timeout: 300_000 }, async () => {
      // REQ-CRYPT-128 item 7, REQ-CRYPT-129 item 7: the serving role holds a definer function that raises and nothing else on floors, and no right on the marker.
      const carol = await w.handle("carol");
      const floor = await D.floorOf(carol);
      expect(floor, "control: carol has a floor").toBeGreaterThan(0);
      const markers = Number((await a.sql("keyring", "select count(*) from sealed_directory_marker")).trim());
      expect(markers, "control: the deployment has the sealed directory marker").toBe(1);
      const attempts = [
        `update record_floors set floor = 0 where person_handle = '${carol}'`,
        `update record_floors set floor = ${floor - 1} where person_handle = '${carol}'`,
        `delete from record_floors where person_handle = '${carol}'`,
        `insert into record_floors (person_handle, floor) values ('${carol}', 0) on conflict (person_handle) do update set floor = 0`,
        `delete from sealed_directory_marker`,
        `insert into sealed_directory_marker default values`,
      ];
      // Control: the serving login reaches the keyring and holds EXECUTE on the raise function, so a refusal below is a refusal of rights and not of the connection.
      const raised = await a.sqlAsServing(`select witan_record_floor_raise('${carol}', ${floor})`, "keyring");
      expect(raised.ok, `(i) control: the serving login calls the raise function (${raised.output.trim().slice(0, 160)})`).toBe(true);
      for (const text of attempts) {
        const r = await a.sqlAsServing(text, "keyring");
        const refusedByRights = !r.ok && /permission denied|row-level security|must be owner/i.test(r.output);
        const noRows = r.ok && /\b(UPDATE|DELETE) 0\b/.test(r.output);
        expect(refusedByRights || noRows, `(i) refused for want of rights (or no row under row security): ${text} (${r.output.trim().slice(0, 160)})`).toBe(true);
        expect(await D.floorOf(carol), `(i) the floor is unchanged after: ${text}`).toBe(floor);
      }
      await a.sqlAsServing(`select witan_record_floor_raise('${carol}', 0)`, "keyring");
      expect(await D.floorOf(carol), "(i) the floor is unchanged (the definer function never lowers)").toBe(floor);
      expect(Number((await a.sql("keyring", "select count(*) from sealed_directory_marker")).trim()), "(i) the marker is unchanged").toBe(markers);
      await control("(i)");
    });

    it("TC-CRYPT-033 (j) password change undone: the record from before the change put back signs in with neither password", { timeout: 900_000 }, async () => {
      // REQ-CRYPT-128, threat model AB65; REQ-SEC-081 item 5 (the change is a record change that raises the floor), REQ-AUD-070 (account.password_change).
      const { mark, since } = auditReader(a);
      const { user, handle } = await D.totpAccount("t33j");
      const p0 = LONG_PASSWORD("p0");
      const p1 = LONG_PASSWORD("p1");
      await a.setPassword(user, p0);
      await D.jump(AFTER_HOLD_MS);
      const before = await D.copyRow(handle);
      const copies = [before];
      try {
        const m = await mark();
        const b = await D.fresh(user);
        const changed = await acc.changePassword(b, { current: p0, next: p1 });
        expect(changed.offered, "the password page offers the change").toBe(true);
        const afterChange = await since(m);
        expect(afterChange.filter((r) => r.action === "account.password_change" && r.refs.some(([t, id, role]) => t === "person" && id === handle && role === "subject")), "export holds the password change record").toHaveLength(1);
        expect(await acc.signedIn((await acc.signIn(user, { password: p1 })).browser), "control: the new password signs her in").toBe(true);
        const alertsBefore = await pageAlerts();
        await D.stopped();
        const current = await D.copyRow(handle);
        copies.push(current);
        try {
          await D.putBack(handle, before);
        } finally {
          await D.started();
        }
        try {
          await D.expectLikeWrongPassword("(j) P1", user, { password: p1 });
          await D.expectLikeWrongPassword("(j) P0", user, { password: p0 });
          await alertShown(alertsBefore, "(j)", [user]);
          expect((await since(m)).filter((r) => r.action === "account.password_change" && r.refs.some(([t, id, role]) => t === "person" && id === handle && role === "subject")), "(j) the export still holds the password change record after the rollback").toHaveLength(1);
        } finally {
          await D.stopped();
          await D.putBack(handle, current);
          await D.started();
        }
        expect(await acc.signedIn((await acc.signIn(user, { password: p1 })).browser), "(j) the current row put back: the new password signs her in").toBe(true);
      } finally {
        for (const c of copies) await D.dropCopy(c);
      }
    });
  });
}
