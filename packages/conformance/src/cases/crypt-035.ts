// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// TC-CRYPT-035 (upgrade of a store that held directory data in plaintext), spec/security/crypto/conformance-cases.md; REQ-CRYPT-129, 120 item 8, 128 item 9, 111, 124,
// 062; REQ-AUD-020, 070. Runs on deployment D9 (src/run-d9.ts): the store is set up and used with the image of the earlier release (slice 2b, built from its merge
// commit by scripts/conformance-run.sh), seeded here, stopped and snapshotted as "seeded"; each case puts that snapshot back and starts this release's image on it.
// Written from the spec text. Start-up fault points (read from the environment value WITAN_TEST_FAULT, exit mode): `upgrade_after_accounts:<k>` stops after k accounts
// are sealed (run (c)); `upgrade_after_cutover` stops after the cutover commits and before the storage rewrite completes (run (h)). Not built here: the integrity
// alerts (admin page, slice 3) and the erasure in progress of the setup (the earlier release offers no erasure).
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { ServerAdapter } from "../adapter.js";
import { directoryStrings, FIXTURE_DIRECTORY, FIXTURE_SCOPES } from "../fixture.js";
import { grepDirectory } from "../grep.js";
import { auditReader } from "./audit-read.js";
import { phc } from "./account-2c.js";
import { LONG_PASSWORD, dirSupport } from "./dir-support.js";
import { notBuilt } from "./support.js";
import type { World } from "./world.js";

const lit = (v: string): string => `'${v.replace(/'/g, "''")}'`;
const NAMES = FIXTURE_DIRECTORY.users.map((u) => u.username);
const GROUPS = FIXTURE_DIRECTORY.groups.map((g) => g.name);

export function crypt035Cases(a: ServerAdapter, w: World): void {
  const D = dirSupport(w);
  const acc = a.accounts;
  const { since } = auditReader(a);
  const base = new URL(process.env["WITAN_CONFORMANCE_URL_D9"] ?? "http://localhost:3170");
  const seed: { handles: Record<string, string>; rows: Record<string, string>; accounts: number; groups: number } = { handles: {}, rows: {}, accounts: 0, groups: 0 };
  let generations: string | undefined;

  const count = async (db: "item" | "keyring", q: string): Promise<number> => Number((await a.sql(db, q)).trim());
  const upgradeCount = (): Promise<number> => count("item", "select count(*) from audit_records where action = 'deployment.upgrade'");
  const markerCount = (): Promise<number> => count("keyring", "select count(*) from sealed_directory_marker");
  const state = async (): Promise<{ item: string; keyring: string }> => {
    const d = await a.dumps();
    return { item: d.itemStore.toString("latin1"), keyring: d.keyring.toString("latin1") };
  };
  /** The dumps with the integrity alert records left out (run (i): unchanged apart from the alert). */
  const withoutAudit = (s: string): string => s.split("\n").filter((l) => !/audit_records/.test(l)).join("\n");
  const started = async (label: string, o: { fault?: string } = {}): Promise<void> => {
    const r = await a.startWith(o);
    expect(r.listening, `${label}: the server starts and serves (${r.output.slice(-400)})`).toBe(true);
  };
  const upgraded = async (label: string): Promise<void> => {
    await a.resetTo("seeded");
    await started(label);
  };
  /** First response to /healthz of a container just created: the moment a listener answers. */
  const firstListener = async (): Promise<void> => {
    for (let i = 0; i < 1200; i++) {
      try {
        if ((await fetch(new URL("/healthz", base))).status === 200) return;
      } catch {
        /* not listening yet */
      }
      await new Promise((r) => setTimeout(r, 100));
    }
    throw new Error("no listener answered within 120 seconds");
  };
  const noDirectoryStrings = async (label: string): Promise<void> => {
    const d = await a.dumps({ physical: true });
    const dir = directoryStrings(NAMES, GROUPS);
    expect(grepDirectory(d.itemStore, dir), `${label}: the logical dump of the item store`).toEqual([]);
    expect(grepDirectory(d.keyring, dir), `${label}: the logical dump of the keyring`).toEqual([]);
    expect(grepDirectory(d.physical as Buffer, dir, { binary: true }), `${label}: the physical copy`).toEqual([]);
  };
  const generationMap = async (): Promise<string> => (await a.sql("item", "select person_handle || ':' || generation from account_records order by 1")).trim();
  /** An insert statement that puts the row back as it was (the columns the row had, the rest by default). */
  const insertOf = async (handle: string): Promise<string> =>
    (
      await a.sql(
        "item",
        `select 'insert into account_records (' || (select string_agg(quote_ident(k), ',') from json_object_keys(row_to_json(r)) k) || ') select ' || (select string_agg(quote_ident(k), ',') from json_object_keys(row_to_json(r)) k) || ' from json_populate_record(null::account_records, ' || quote_literal(row_to_json(r)::text) || ')' from account_records r where person_handle = ${lit(handle)}`,
      )
    ).trim();

  describe("TC-CRYPT-035 upgrade of a store that held directory data in plaintext", () => {
    beforeAll(async () => {
      // The earlier release is serving D9 (the run script started it). Seed what the Setup of the case lists, then stop it and keep the snapshot.
      await a.seedDirectory(FIXTURE_DIRECTORY);
      await a.seedScopes(FIXTURE_SCOPES);
      for (const user of ["carol", "frank"]) {
        await acc.enrolTotp((await acc.pageSession(user)).browser, user);
        await acc.settle(user);
      }
      await a.disableUser("erin");
      const lim = await a.limits();
      acc.waitsOut = false;
      for (let i = 0; i < lim.L; i++) {
        await acc.signIn("hana", { password: `wrong-${i}`, factor: "none", headers: { "x-forwarded-for": `198.18.9.${String(i + 1)}` } });
        await a.setClock(new Date(a.serverNow().getTime() + (lim.longestWaitSeconds + 1) * 1000));
      }
      acc.waitsOut = true;
      for (const n of NAMES) seed.handles[n] = await a.handleOf(n);
      for (const n of ["carol", "frank"]) seed.rows[n] = await insertOf(seed.handles[n] as string);
      seed.accounts = await count("item", "select count(*) from users");
      seed.groups = await count("item", "select count(*) from groups");
      await a.sql("item", "analyze"); // the planner statistics hold sample values of the earlier release's columns
      await a.stopServer();
      await a.snapshot("seeded");
    }, 900_000);
    afterAll(async () => {
      await a.stopServer().catch(() => undefined);
    }, 60_000);

    it("TC-CRYPT-035 (a) upgrade: no listener before it has finished; every account signs in as before; one deployment.upgrade record; verify intact; marker", { timeout: 900_000 }, async () => {
      await a.resetTo("seeded");
      const maxLog = await count("keyring", "select coalesce(max(id), 0) from key_log");
      await a.startNoWait();
      await firstListener();
      expect(await upgradeCount(), "no listener answered before the upgrade finished: its record exists when the first one does").toBe(1);
      expect(await markerCount(), "the keyring holds the sealed directory marker").toBe(1);
      const m = (await since(0)).filter((r) => r.action === "deployment.upgrade");
      expect(m).toHaveLength(1);
      expect(m[0]?.actorKind, "actor_kind system").toBe("system");
      expect(m[0]?.attrs["step"], "step seal_builtin_directory").toBe("seal_builtin_directory");
      const counts = JSON.parse((await a.sql("item", "select counts::text from audit_records where action = 'deployment.upgrade'")).trim()) as { accounts: number; groups: number };
      expect(counts, "the counts of accounts and groups").toEqual({ accounts: seed.accounts, groups: seed.groups });
      const id = (await a.sql("item", "select action_id from audit_records where action = 'deployment.upgrade'")).trim();
      expect(await count("keyring", `select count(*) from key_log where id > ${maxLog} and action_id is distinct from ${lit(id)}`), "every key lifecycle log entry the upgrade wrote carries its action_id").toBe(0);
      expect(await count("keyring", `select count(*) from key_log where action_id = ${lit(id)}`), "and at least one does").toBeGreaterThan(0);
      expect((await a.auditVerify()).result, "verify reports intact").toBe("intact");
      for (const user of NAMES.filter((n) => !["erin", "hana"].includes(n))) {
        expect(await acc.signedIn((await acc.signIn(user)).browser), `${user} signs in by name with the same password and factors`).toBe(true);
      }
      expect(await acc.signedIn((await acc.signIn("erin", { factor: "none" })).browser), "the disabled account still cannot sign in").toBe(false);
      expect(await acc.signedIn((await acc.signIn("hana", { factor: "none" })).browser), "the account whose password sign-in the cap disabled still cannot").toBe(false);
      generations = await generationMap();
      await a.snapshot("upgraded");
    });
    notBuilt("TC-CRYPT-035 (a) erasure in progress", "the account with a personal-data erasure in progress needs an earlier release that offers erasure (slice 5); the other statuses and the mappings are checked here by sign-in");

    it("TC-CRYPT-035 (b) no plaintext left: no directory string in the dumps and the physical copy after the upgrade", { timeout: 900_000 }, async () => {
      await upgraded("(b)");
      await noDirectoryStrings("(b)");
    });

    it("TC-CRYPT-035 (c) resumed: stopped after k of n accounts, started again, one record and each generation as a single upgrade gives", { timeout: 1_200_000 }, async () => {
      if (generations === undefined) {
        await upgraded("reference upgrade");
        generations = await generationMap();
      }
      await a.resetTo("seeded");
      const maxLog = await count("keyring", "select coalesce(max(id), 0) from key_log");
      const k = Math.max(1, Math.floor(seed.accounts / 2));
      const first = await a.startWith({ fault: `upgrade_after_accounts:${k}` });
      expect(first.listening, "the server stopped at the fault point").toBe(false);
      await started("(c) second start");
      expect(await upgradeCount(), "one deployment.upgrade record").toBe(1);
      const id = (await a.sql("item", "select action_id from audit_records where action = 'deployment.upgrade'")).trim();
      expect(await count("keyring", `select count(*) from key_log where id > ${maxLog} and action_id is distinct from ${lit(id)}`), "the entries of both runs carry that record's action_id").toBe(0);
      expect(await generationMap(), "no account is sealed twice: each generation is the one a single upgrade gives").toBe(generations);
      await noDirectoryStrings("(c)");
    });

    it("TC-CRYPT-035 (d) collision: two names with one key form stop the upgrade, naming two handles and no name; after a rename it completes", { timeout: 1_200_000 }, async () => {
      for (const [first, second] of [["josé", "josé"], ["Straße", "strasse"]] as const) {
        await a.resetTo("seeded");
        const e = await a.startEarlier();
        expect(e.listening, "the earlier release serves").toBe(true);
        await a.addUser({ username: first, password: D.pwOf("c1"), groups: [] });
        await a.addUser({ username: second, password: D.pwOf("c2"), groups: [] });
        const h1 = (await a.sql("item", `select person_handle from persons where id = (select person_id from users where username = ${lit(first)})`)).trim();
        const h2 = (await a.sql("item", `select person_handle from persons where id = (select person_id from users where username = ${lit(second)})`)).trim();
        await a.stopServer();
        const before = await state();
        const r = await a.startWith({});
        expect(r.listening, "the server refuses to serve").toBe(false);
        expect(r.output, "its message names the two person handles").toContain(h1);
        expect(r.output).toContain(h2);
        expect(r.output.includes(first) || r.output.includes(second), "and no name").toBe(false);
        const after = await state();
        expect(after.item === before.item && after.keyring === before.keyring, "a logical dump of the item store and the keyring is unchanged").toBe(true);
        expect(await upgradeCount(), "export holds no deployment.upgrade record").toBe(0);
        await a.startEarlier();
        await a.sql("item", `update users set username = ${lit(`${second}-renamed`)} where username = ${lit(second)}`);
        await a.stopServer();
        await started(`(d) after the rename of ${second}`);
        expect(await upgradeCount(), "after the rename the upgrade completes: one record").toBe(1);
      }
    });

    it("TC-CRYPT-035 (e) earlier copies: a person record row copied at Setup and put back fails to open", { timeout: 900_000 }, async () => {
      await a.resetTo("upgraded");
      await started("(e) from the upgraded snapshot");
      await a.stopServer();
      await a.sql("item", `delete from account_records where person_handle = ${lit(seed.handles["carol"] as string)}`);
      await a.sql("item", seed.rows["carol"] as string);
      await started("(e) with the copy put back");
      await D.expectLikeWrongPassword("(e) carol", "carol");
    });
    notBuilt("TC-CRYPT-035 (e) alert", "the one content-free integrity alert of run (e) is read on the admin page (slice 3)");

    it("TC-CRYPT-035 (f) keys missing: the server does not serve, writes nothing, and names the failed check", { timeout: 600_000 }, async () => {
      await a.resetTo("seeded");
      const before = await state();
      const r = await a.startWith({ keyFile: "removed" });
      expect(r.listening, "it does not serve").toBe(false);
      expect(r.output, "its message names the failed check").toMatch(/key file|key service|kek|key/i);
      const after = await state();
      expect(after.item === before.item && after.keyring === before.keyring, "it writes nothing to either store").toBe(true);
    });

    it("TC-CRYPT-035 (g) once only: a plaintext name and hash added after the upgrade sign no one in and write no second record", { timeout: 900_000 }, async () => {
      await a.resetTo("upgraded");
      const q = LONG_PASSWORD("attacker");
      await a.sql("item", `alter table users add column if not exists username text; alter table users add column if not exists password_hash text; create table if not exists legacy_accounts (username text, password_hash text); insert into legacy_accounts values ('alice', ${lit(phc(q))})`);
      await started("(g)");
      expect(await upgradeCount(), "no second deployment.upgrade record").toBe(1);
      expect(await acc.signedIn((await acc.signIn("alice", { password: q, factor: "none" })).browser), "the added values sign no one in").toBe(false);
      expect(await acc.signedIn((await acc.signIn("alice")).browser), "alice's own password still does").toBe(true);
    });

    it("TC-CRYPT-035 (h) rewrite resumed: stopped after the cutover, started again, no listener until the rewrite has completed", { timeout: 1_200_000 }, async () => {
      await a.resetTo("seeded");
      const first = await a.startWith({ fault: "upgrade_after_cutover" });
      expect(first.listening, "the server stopped at the fault point").toBe(false);
      await a.startNoWait();
      await firstListener();
      await noDirectoryStrings("(h)");
      expect(await markerCount(), "the keyring holds the marker").toBe(1);
    });

    it("TC-CRYPT-035 (i) unreadable earlier record: each of three damages stops the upgrade, naming carol's handle and a restore and no name", { timeout: 1_800_000 }, async () => {
      const carol = seed.handles["carol"] as string;
      const frank = seed.handles["frank"] as string;
      const damages: [string, () => Promise<unknown>][] = [
        ["one byte changed", () => D.flipByte(carol)],
        ["person key deleted", () => a.sql("keyring", `delete from person_keys where person_handle = ${lit(carol)}`)],
        ["frank's row copied into carol's", () => a.sql("item", `update account_records set sealed = (select sealed from account_records where person_handle = ${lit(frank)}), person_key_version = (select person_key_version from account_records where person_handle = ${lit(frank)}) where person_handle = ${lit(carol)}`)],
      ];
      for (const [label, damage] of damages) {
        await a.resetTo("seeded");
        await damage();
        const before = await state();
        const r = await a.startWith({});
        expect(r.listening, `${label}: it refuses to serve`).toBe(false);
        expect(r.output, `${label}: its message names carol's person handle`).toContain(carol);
        expect(r.output, `${label}: and a restore`).toMatch(/restore/i);
        const message = r.output.split(carol).join("").split(frank).join("");
        for (const n of NAMES) expect(new RegExp(`\\b${n}\\b`, "i").test(message), `${label}: no account name (${n}) in the message`).toBe(false);
        const after = await state();
        expect(withoutAudit(after.item), `${label}: the item store is unchanged apart from the integrity alert record`).toBe(withoutAudit(before.item));
        expect(after.keyring === before.keyring, `${label}: the keyring is unchanged`).toBe(true);
        expect(await upgradeCount(), `${label}: export holds no deployment.upgrade record`).toBe(0);
      }
    });
    notBuilt("TC-CRYPT-035 (i) alert", "the one content-free integrity alert where a record fails to open is read on the admin page (slice 3); the item store comparison leaves audit records out so the alert record is allowed");

    it("TC-CRYPT-035 (j) restore across the upgrade: the item store before it with a keyring after it is refused before either store changes", { timeout: 900_000 }, async () => {
      await a.resetTo("upgraded");
      await a.loadSplit("seeded", "upgraded");
      const before = await state();
      const r = await a.runRestore(new Date());
      expect(r.exitCode, `the restore refuses (${r.output.slice(0, 300)})`).not.toBe(0);
      expect(r.output, "its message names that cause").toMatch(/upgrade|sealed|marker|directory/i);
      const after = await state();
      expect(after.item === before.item && after.keyring === before.keyring, "neither store changed").toBe(true);
    });
  });
}
