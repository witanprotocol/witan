// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// TC-CRYPT-040 (passkeys bound before passkey sign-in was offered), spec/security/crypto/conformance-cases.md; REQ-CRYPT-111 items 2 and 5, 070, 002; REQ-SEC-074 item 8.
// Runs on deployment D10 (src/run-d10.ts), a D9-style upgrade deployment: its store is set up and used with the image of the slice 2c release (the release before passkey sign-in),
// seeded here (frank and a second account, gina, each bind a passkey; gina is then disabled), stopped and snapshotted as "seeded"; each run puts that snapshot back and starts
// this release's image on it. It is not D9, whose earlier release is slice 2b (TC-CRYPT-035). Written from the spec text. The number of bound credentials is the number the
// harness bound in the setup (two), so the count of lookup entries does not rest on a table of the server. Where the server records that the step has completed, the run reads
// that record in the keyring table `credential_entries_ready` (the plan's name, owner only, Task 1) and leaves out the clauses about it when the table does not exist: a server
// that records the step some other way is checked by its documentation, as the spec says "where the server records".
// Not built here: the integrity alert on the admin page (slice 3); the alert of (c) is counted in the integrity alert table, content-free.
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { ServerAdapter } from "../adapter.js";
import { FIXTURE_DIRECTORY, FIXTURE_SCOPES } from "../fixture.js";
import { grep } from "../grep.js";
import { dirSupport } from "./dir-support.js";
import { addedEntries, answer, lookupEntries, strangerAuthenticator, type LookupEntry } from "./passkey-support.js";
import { lateAlerts, newAlerts } from "./support.js";
import type { World } from "./world.js";

const lit = (v: string): string => `'${v.replace(/'/g, "''")}'`;
const SECOND = "gina";

export function crypt040Cases(a: ServerAdapter, w: World): void {
  const D = dirSupport(w);
  const acc = a.accounts;
  const seed: { handles: Record<string, string>; entries: LookupEntry[]; accounts: number; credentialIds: string[] } = { handles: {}, entries: [], accounts: 0, credentialIds: [] };
  /** The application log lines of every start of this file, for (e). */
  const logs: string[] = [];
  const BOUND = 2; // frank's and gina's passkey, bound in the setup

  const count = async (db: "item" | "keyring", q: string): Promise<number> => Number((await a.sql(db, q)).trim());
  const accounts = (): Promise<number> => count("item", "select count(*) from account_records");
  const alerts = (): Promise<number> => count("item", "select coalesce(sum(occurrences), 0) from integrity_alerts");
  /** A logical dump of the lookup entries, every column: "a logical dump of them before and after compares equal". */
  const entryDump = async (): Promise<string> => (await a.sql("keyring", "select row_to_json(l)::text from builtin_lookup l order by 1")).trim();
  const stepRecorded = async (): Promise<boolean> => (await a.sql("keyring", "select to_regclass('public.credential_entries_ready') is not null")).trim() === "t";
  const started = async (label: string, o: { fault?: string; keyFile?: "removed" } = {}): Promise<void> => {
    const mark = await a.markLogs();
    const r = await a.startWith(o);
    expect(r.listening, `${label}: the server starts and serves (${r.output.slice(-400)})`).toBe(true);
    const l = await a.logs(mark);
    logs.push(l.server, l.database);
  };
  const frankSignsIn = async (label: string): Promise<void> => {
    const r = await acc.signInWithPasskey({ as: "frank" });
    expect(r.signedIn, `${label}: frank signs in at passkey sign-in with his passkey and no account name (${r.text.slice(0, 120)})`).toBe(true);
  };
  const unknownAnswer = async (): Promise<string> => answer(await acc.signInWithPasskey({ as: strangerAuthenticator(acc.origin) }));
  const sleep = (ms: number): Promise<void> => new Promise((r) => setTimeout(r, ms));

  describe("TC-CRYPT-040 passkeys bound before passkey sign-in was offered", () => {
    beforeAll(async () => {
      // The slice 2c release is serving D10 (the run script started it). Seed what the Setup of the case lists, then stop it and keep the snapshot.
      await a.seedDirectory(FIXTURE_DIRECTORY);
      await a.seedScopes(FIXTURE_SCOPES);
      await a.addUser({ username: SECOND, password: D.pwOf(SECOND), groups: [] });
      for (const user of ["frank", SECOND]) {
        // A TOTP factor first, then the passkey in the same page session, as the earlier release's pages allow (REQ-SEC-076).
        const s = (await acc.pageSession(user)).browser;
        if (!acc.holder(user).totp) await acc.enrolTotp(s, user);
        await acc.stepUpTotp(s, user);
        expect((await acc.enrolPasskey(s, user)).status, `${user} binds a passkey on the earlier release`).toBe(200);
        seed.handles[user] = await w.handle(user);
        seed.credentialIds.push(...(acc.holder(user).authenticator?.credentials().map((c) => c.id) ?? []));
      }
      seed.handles["carol"] = await w.handle("carol");
      await a.disableUser(SECOND);
      seed.entries = await lookupEntries(a);
      seed.accounts = await accounts();
      expect(seed.entries, "control: the earlier release holds one lookup entry per account and none for a credential").toHaveLength(seed.accounts);
      await a.stopServer();
      await a.snapshot("seeded");
    }, 900_000);
    afterAll(async () => {
      await a.stopServer().catch(() => undefined);
    }, 60_000);

    it("TC-CRYPT-040 (a) passkey sign-in is not offered before the step has completed; afterwards frank signs in, gina's passkey is unknown, the entries are the accounts plus the credentials", { timeout: 900_000 }, async () => {
      await a.resetTo("seeded");
      const mark = await a.markLogs();
      await a.startNoWait();
      // From the first moment any listener answers, frank's passkey sign-in is tried repeatedly. Each try either succeeds, or is answered as unavailable or as not offered.
      const failed: { status: number; answer: string }[] = [];
      let signedIn = false;
      for (let i = 0; i < 1200 && !signedIn; i++) {
        try {
          const r = await acc.signInWithPasskey({ as: "frank" });
          if (r.signedIn) signedIn = true;
          else failed.push({ status: r.status, answer: answer(r) });
        } catch {
          /* no listener yet: nothing answered */
        }
        if (!signedIn) await sleep(100);
      }
      expect(signedIn, "frank's passkey sign-in succeeded once the server served").toBe(true);
      const l = await a.logs(mark);
      logs.push(l.server, l.database);
      const unknown = await unknownAnswer();
      for (const [i, t] of failed.entries()) expect(t.answer, `try ${String(i + 1)} before the step completed was not answered as an unknown credential`).not.toBe(unknown);
      await frankSignsIn("(a)");
      const gina = await acc.signInWithPasskey({ as: SECOND });
      expect(gina.refused, "gina's passkey is refused").toBe(true);
      expect(answer(gina), "gina's passkey gets the response for an unknown credential").toBe(unknown);
      expect((await lookupEntries(a)).length, "the number of lookup entries equals the number of accounts plus the number of bound credentials").toBe((await accounts()) + BOUND);
      if (await stepRecorded()) {
        // The serving storage credentials can neither create nor remove the record that the step has completed.
        const made = await a.sqlAsServing("insert into credential_entries_ready default values", "keyring");
        const gone = await a.sqlAsServing("delete from credential_entries_ready", "keyring");
        expect(made.ok, `the serving credentials cannot create the record (${made.output.slice(0, 120)})`).toBe(false);
        expect(gone.ok, `the serving credentials cannot remove the record (${gone.output.slice(0, 120)})`).toBe(false);
        expect(await count("keyring", "select count(*) from credential_entries_ready"), "control: the step's record is there").toBe(1);
      }
    });

    it("TC-CRYPT-040 (b) a second start leaves the lookup entries unchanged", { timeout: 900_000 }, async () => {
      await a.resetTo("seeded");
      await started("(b) first start");
      const before = await entryDump();
      expect(before.split("\n").length, "control: the first start made the credential entries").toBe(seed.accounts + BOUND);
      await a.stopServer();
      await started("(b) second start");
      expect(await entryDump(), "a logical dump of the lookup entries before and after compares equal").toBe(before);
      await frankSignsIn("(b)");
    });

    it("TC-CRYPT-040 (c) a damaged record of gina's: the step completes with one credential fewer and one content-free integrity alert, and frank signs in", { timeout: 900_000 }, async () => {
      await a.resetTo("seeded");
      await D.flipByte(seed.handles[SECOND] as string); // one byte of gina's person record, with the server stopped, before the first start of this release
      const alertsBefore = await alerts();
      await started("(c)");
      expect((await lookupEntries(a)).length, "the entries equal the accounts plus the bound credentials, less the one credential of gina's damaged record").toBe((await accounts()) + BOUND - 1);
      await newAlerts(alerts, (n) => n > alertsBefore);
      expect((await lateAlerts(alerts)) - alertsBefore, "one content-free integrity alert is raised").toBe(1);
      await frankSignsIn("(c)");
    });

    it("TC-CRYPT-040 (d) the key service not serving: the server does not serve, and the keyring gains no entry", { timeout: 900_000 }, async () => {
      await a.resetTo("seeded");
      // Compared by value and handle: the start may add a column to the entries (a migration) before it refuses.
      const before = await lookupEntries(a);
      const r = await a.startWith({ keyFile: "removed" });
      expect(r.listening, "the server does not serve").toBe(false);
      logs.push(r.output);
      expect(await lookupEntries(a), "the keyring gained no entry").toEqual(before);
      // Control: the refusal is of the step and not of the storage: with the key service back the server starts, completes the step, and frank signs in at passkey sign-in.
      await started("(d) with the key service back");
      await frankSignsIn("(d) with the key service back");
    });

    it("TC-CRYPT-040 (f) an entry that maps to another handle is kept: the step runs again, leaves frank's passkey entry on carol's handle, and frank's passkey is an unknown credential with no alert", { timeout: 900_000 }, async () => {
      await a.resetTo("seeded");
      await started("(f) after (a)");
      const mine = addedEntries(seed.entries, await lookupEntries(a)).find((e) => e.handle === seed.handles["frank"]);
      expect(mine, "control: frank's passkey has its own entry after the step").toBeDefined();
      const mac = (mine as LookupEntry).mac;
      await a.stopServer();
      await a.sql("keyring", `update builtin_lookup set person_handle = ${lit(seed.handles["carol"] as string)} where mac = decode(${lit(mac)}, 'hex')`);
      if (await stepRecorded()) await a.sql("keyring", "delete from credential_entries_ready"); // so that the step runs again, with the storage credentials the documentation names for it
      const alertsBefore = await alerts();
      await started("(f) the step runs again");
      expect((await lookupEntries(a)).find((e) => e.mac === mac)?.handle, "the step completed and left that entry unchanged: it still maps to carol's handle").toBe(seed.handles["carol"]);
      const unknown = await unknownAnswer();
      const r = await acc.signInWithPasskey({ as: "frank" });
      expect(r.refused, "frank's passkey sign-in is refused").toBe(true);
      expect(answer(r), "it gets the response for an unknown credential").toBe(unknown);
      expect(await lateAlerts(alerts), "no content-free integrity alert is raised").toBe(alertsBefore);
      expect((await acc.signInPasskey("frank")).refused, "frank signs in with his password and his passkey as the second factor").toBe(false);
    });

    // Last, so that the logs of every run above are searched: the spec's (e) reads the application log lines written in (a) to (f).
    it("TC-CRYPT-040 (e) logs: no application log line written in (a) to (f) holds a credential ID of frank's or gina's passkey", () => {
      expect(seed.credentialIds.length, "control: the setup bound the passkeys whose IDs are searched").toBe(BOUND);
      const needles: (string | Buffer)[] = seed.credentialIds.flatMap((id) => [id, Buffer.from(id, "base64url")]);
      expect(logs.length, "control: the runs above wrote application log lines").toBeGreaterThan(0);
      expect(grep(Buffer.from(logs.join("\n"), "utf8"), needles), "Grep of the application log lines for the credential IDs passes").toEqual([]);
    });
  });
}
