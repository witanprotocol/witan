// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// TC-CRYPT-035 (upgrade of a store that held directory data in plaintext), spec/security/crypto/conformance-cases.md; REQ-CRYPT-129, 120 item 8, 128 item 9, 111, 124,
// 062; REQ-AUD-020, 070. Runs on deployment D9 (src/run-d9.ts): the store is set up and used with the image of the earlier release (slice 2b, built from its merge
// commit by scripts/conformance-run.sh), seeded here, stopped and snapshotted as "seeded" (a FILE-LEVEL copy of the stopped cluster, so planner statistics, dead tuples and
// free space of a used earlier-release volume survive; decision D2); each case puts that snapshot back and starts this release's image on it.
// Written from the spec text. Start-up fault points (read from the environment value WITAN_TEST_FAULT, exit mode): `upgrade_after_accounts:<k>` stops after k accounts
// are sealed (run (c)); `upgrade_after_cutover` stops after the cutover commits and before the storage rewrite completes (run (h)). Grep limits (spec section 1): a name
// under 8 bytes counts as a whole stored value only, and the seeded store carries one account with a name of 8 bytes or more (`upgrade-source-long-name`) and the setup
// admin, so the full encodings run on the upgrade path too. The integrity alerts of (e) and (i) are read in the alert store and on the admin page (slice 3). Not applicable: an account with a personal-data
// erasure in progress (the earlier release offers no erasure).
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { ServerAdapter } from "../adapter.js";
import { directoryStrings, FIXTURE_DIRECTORY, FIXTURE_SCOPES } from "../fixture.js";
import { binaryControl, grep, grepDirectory } from "../grep.js";
import { auditReader } from "./audit-read.js";
import { phc } from "./account-2c.js";
import { LONG_PASSWORD, dirSupport, firstDifference, membershipRows, withoutTable } from "./dir-support.js";
import { notBuilt } from "./support.js";
import type { World } from "./world.js";

const lit = (v: string): string => `'${v.replace(/'/g, "''")}'`;
const FIXTURE_NAMES = FIXTURE_DIRECTORY.users.map((u) => u.username);
const LONG_NAME = "upgrade-source-long-name";
const SETUP_ADMIN = "conformance-setup-admin";
const SETUP_PASSWORD = "conformance-setup-password";
const NAMES = [...FIXTURE_NAMES, LONG_NAME, SETUP_ADMIN];
const GROUPS = FIXTURE_DIRECTORY.groups.map((g) => g.name);
/** The passwords this deployment used: the fixture's, the long-name account's and the setup admin's. */
const PASSWORDS = [...FIXTURE_DIRECTORY.users.map((u) => u.password), `${LONG_NAME}-conformance-pw`, SETUP_PASSWORD, "c1-conformance-pw", "c2-conformance-pw"];

export function crypt035Cases(a: ServerAdapter, w: World): void {
  const D = dirSupport(w);
  const acc = a.accounts;
  const { since } = auditReader(a);
  const base = new URL(process.env["WITAN_CONFORMANCE_URL_D9"] ?? "http://localhost:3170");
  const seed: { handles: Record<string, string>; rows: Record<string, string>; accounts: number; groups: number; mapping: string; members: string; guard: string } = { handles: {}, rows: {}, accounts: 0, groups: 0, mapping: "", members: "", guard: "" };
  let generations: string | undefined;

  const count = async (db: "item" | "keyring", q: string): Promise<number> => Number((await a.sql(db, q)).trim());
  const upgradeCount = (): Promise<number> => count("item", "select count(*) from audit_records where action = 'deployment.upgrade'");
  const markerCount = (): Promise<number> => count("keyring", "select count(*) from sealed_directory_marker");
  const state = async (): Promise<{ item: string; keyring: string }> => {
    const d = await a.dumps();
    // Without the counts of tool calls, which the server saves every few seconds and at shutdown (REQ-TOOL-014).
    return { item: withoutTable(d.itemStore, "tool_call_counts").toString("latin1"), keyring: d.keyring.toString("latin1") };
  };
  /** The dumps without the data rows of the audit records, the integrity alerts and the keyring's chain floor and key log: the one alert of a refused upgrade may append to them, and every start logs the unwrap of its keys (a start-up entry, not a change of the upgrade). */
  /** A refused start or restore writes no key log entry of the upgrade: the log is compared without the unwraps every start logs, so this is the check for the entries the refused upgrade itself would write. */
  const noUpgradeLog = async (label: string, since: number): Promise<void> => {
    expect(await count("keyring", `select count(*) from key_log where id > ${since} and (trigger = 'upgrade' or action_id is not null)`), `${label}: no key log entry of the upgrade (trigger upgrade or an action ID) was written`).toBe(0);
  };
  const keyLogMax = (): Promise<number> => count("keyring", "select coalesce(max(id), 0) from key_log");
  /** The alert rows about one person's record (REQ-CRYPT-130 item 1: one row per kind and subject, its count raised on a recurrence). */
  const personAlerts = (handle: string): Promise<number> => count("item", `select count(*) from integrity_alerts where subject_type = 'person' and subject = ${lit(handle)}`);
  /** dave's view of the alerts page (REQ-ADM-051), and the check that it shows an alert and no account name (REQ-CRYPT-130 item 2). */
  const pageShowsAlert = async (label: string): Promise<void> => {
    const cards = await a.admin.alertRows(await a.admin.fresh("dave"));
    expect(cards.length, `${label}: dave sees an integrity alert on the admin page`).toBeGreaterThan(0);
    const text = cards.join("\n");
    for (const n of NAMES) expect(new RegExp(`\\b${n.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\b`, "i").test(text), `${label}: the alert names no account (${n})`).toBe(false);
  };
  const withoutAudit = (s: string): string => withoutTable(Buffer.from(s, "latin1"), "audit_records", "integrity_alerts", "audit_chain_floor", "key_log").toString("latin1");
  const started = async (label: string, o: { fault?: string } = {}): Promise<{ output: string }> => {
    const r = await a.startWith(o);
    expect(r.listening, `${label}: the server starts and serves (${r.output.slice(-400)})`).toBe(true);
    return r;
  };
  const upgraded = async (label: string): Promise<void> => {
    await a.resetTo("seeded");
    await started(label);
  };
  /** The first response of ANY kind to a request on the port of a container just created: the moment a listener answers (an answer of 503 counts as a listener). */
  const firstListener = async (): Promise<void> => {
    for (let i = 0; i < 1200; i++) {
      try {
        await fetch(new URL("/healthz", base));
        return;
      } catch {
        /* not listening yet */
      }
      await new Promise((r) => setTimeout(r, 100));
    }
    throw new Error("no listener answered within 120 seconds");
  };
  const dirStrings = (extra: string[] = []): { strings: string[]; plainPrefixes: string[] } => directoryStrings([...NAMES, ...extra], GROUPS);
  const noDirectoryStrings = async (label: string, extra: string[] = []): Promise<void> => {
    const d = await a.dumps({ physical: true });
    const dir = dirStrings(extra);
    expect(grepDirectory(d.itemStore, dir), `${label}: the logical dump of the item store`).toEqual([]);
    expect(grepDirectory(d.keyring, dir), `${label}: the logical dump of the keyring`).toEqual([]);
    expect(grepDirectory(d.physical as Buffer, dir, { binary: true }), `${label}: the physical copy`).toEqual([]);
    expect(binaryControl(d.physical as Buffer), `${label}: control: a short class M text value is found in the same physical copy`).not.toEqual([]);
  };
  /** TC-CRYPT-011 for the run: the logs and the server's messages hold no directory string and no password the deployment used. */
  const noLeak = (label: string, text: string, extra: string[] = []): void => {
    const target = Buffer.from(text, "utf8");
    expect(grep(target, PASSWORDS), `${label}: no password in the logs and messages`).toEqual([]);
    expect(grepDirectory(target, dirStrings(extra)), `${label}: no directory string in the logs and messages`).toEqual([]);
  };
  const generationMap = async (): Promise<string> => (await a.sql("item", "select person_handle || ':' || generation from account_records order by 1")).trim();
  const mapping = async (): Promise<string> => (await a.sql("item", "select scope_id || ':' || group_id from scope_groups order by 1")).trim();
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
      await a.addUser({ username: LONG_NAME, password: `${LONG_NAME}-conformance-pw`, groups: [] });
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
      const hanaHandle = (await a.sql("item", "select p.person_handle from users u join persons p on p.id = u.person_id where u.username = 'hana'")).trim(); // the earlier release has no handle route
      expect((await a.sql("item", `select pw_disabled from account_guard where subject = '${hanaHandle}'`)).trim(), `control: on the earlier release hana's password sign-in is disabled after ${lim.L} failures (${await a.guardState(hanaHandle)})`).toBe("t");
      for (const n of [...FIXTURE_NAMES, LONG_NAME]) seed.handles[n] = (await a.sql("item", `select p.person_handle from users u join persons p on p.id = u.person_id where u.username = ${lit(n)}`)).trim(); // the earlier release has no handle route: its layout holds the name in the clear
      // The spec copies every person record row at the Setup; each is kept as an insert statement.
      for (const n of Object.keys(seed.handles)) seed.rows[n] = await insertOf(seed.handles[n] as string);
      const guardRows = (): Promise<string> => a.sql("item", "select subject, kind, pw_failures, pw_disabled, pw_cap_reservation is not null as cap from account_guard where pw_failures > 0 or pw_disabled").then((t) => t.trim().replace(/\n/g, " ; "));
      seed.guard = `hana's handle before the upgrade ${seed.handles["hana"]}; guard rows of the earlier release after her L failures: ${await guardRows()}`;
      seed.accounts = await count("item", "select count(*) from users");
      seed.groups = await count("item", "select count(*) from groups");
      seed.mapping = await mapping();
      seed.members = await membershipRows(a);
      await a.sql("item", "analyze"); // the planner statistics hold sample values of the earlier release's columns
      expect(
        await count("item", "select count(*) from pg_stats where schemaname = 'public' and tablename = 'users' and attname = 'username' and (most_common_vals::text like '%carol%' or histogram_bounds::text like '%carol%')"),
        "control: the planner statistics of users.username hold a fixture name before the upgrade (so the physical copy checks of (b) and (h) can find a statistics residue)",
      ).toBeGreaterThan(0);
      await a.stopServer();
      await a.snapshot("seeded");
    }, 900_000);
    afterAll(async () => {
      await a.stopServer().catch(() => undefined);
    }, 60_000);

    it("TC-CRYPT-035 (a) upgrade: no listener before it has finished; every account signs in as before with its factors; mappings and memberships unchanged; one deployment.upgrade record; verify intact; marker", { timeout: 900_000 }, async () => {
      await a.resetTo("seeded");
      // Control: before the upgrade the physical copy of the seeded store shows directory strings (so the checks after it can fail).
      const before = await a.dumps({ physical: true });
      expect(grepDirectory(before.physical as Buffer, dirStrings(), { binary: true }), "control: the seeded store's physical copy holds directory strings").not.toEqual([]);
      const maxLog = await count("keyring", "select coalesce(max(id), 0) from key_log");
      const logMark = await a.markLogs();
      await a.startNoWait();
      await firstListener();
      expect(await upgradeCount(), "no listener answered (of any kind) before the upgrade finished: its record exists when the first one does").toBe(1);
      expect(await markerCount(), "the keyring holds the sealed directory marker when the first listener answers").toBe(1);
      generations = await generationMap(); // before any sign-in: a sign-in sets the length flag, a record change that raises the generation
      const m = (await since(0)).filter((r) => r.action === "deployment.upgrade");
      expect(m).toHaveLength(1);
      expect(m[0]?.actorKind, "actor_kind system").toBe("system");
      expect(m[0]?.attrs["step"], "step seal_builtin_directory").toBe("seal_builtin_directory");
      const counts = JSON.parse((await a.sql("item", "select counts::text from audit_records where action = 'deployment.upgrade'")).trim()) as { accounts: number; groups: number };
      expect(counts, "the counts of accounts and groups").toEqual({ accounts: seed.accounts, groups: seed.groups });
      const id = (await a.sql("item", "select action_id from audit_records where action = 'deployment.upgrade'")).trim();
      expect(await count("keyring", `select count(*) from key_log where id > ${maxLog} and trigger = 'upgrade' and action_id is distinct from ${lit(id)}`), "every key log entry of trigger upgrade (the entries the upgrade writes; start-up unwraps are not its own, REQ-CRYPT-072) carries its action_id").toBe(0);
      expect(await count("keyring", `select count(*) from key_log where action_id = ${lit(id)}`), "and at least one does").toBeGreaterThan(0);
      expect((await a.auditVerify()).result, "verify reports intact").toBe("intact");
      expect(await mapping(), "the mappings of scopes to groups are unchanged").toBe(seed.mapping);
      expect(await membershipRows(a), "the membership rows (group ID and person ID) are unchanged").toBe(seed.members);
      // Factors: carol and frank keep their TOTP factor (a sign-in without a code does not issue a session and asks for one); every other account signs in with no code asked.
      const probe: string[] = [];
      for (const user of FIXTURE_NAMES.filter((n) => !["erin", "carol", "frank"].includes(n)).slice(0, 4)) probe.push(`${user}: ${String(await acc.signedIn((await acc.signIn(user, { factor: "none" })).browser))}`);
      const guard = await a.guardState();
      for (const user of ["carol", "frank"]) {
        const half = await acc.signIn(user, { factor: "none" });
        expect(half.askedForCode, `${user}: the sign-in with the password alone asks for the code (the factor was kept; others without a factor: ${probe.join(", ")}; ${guard}; ${half.page.status}: ${half.page.text.replace(/\s+/g, " ").slice(0, 200)})`).toBe(true);
        expect(await acc.signedIn(half.browser), `${user}: the password alone does not sign her in`).toBe(false);
        expect(await acc.signedIn((await acc.signIn(user)).browser), `${user} signs in by name with the same password and her code`).toBe(true);
      }
      for (const user of FIXTURE_NAMES.filter((n) => !["erin", "hana", "carol", "frank"].includes(n))) {
        const r = await acc.signIn(user);
        expect(r.askedForCode, `${user}: no code is asked for (no factor appeared)`).toBe(false);
        expect(await acc.signedIn(r.browser), `${user} signs in by name with the same password`).toBe(true);
      }
      expect(await acc.signedIn((await acc.signIn(LONG_NAME, { factor: "none" })).browser), `${LONG_NAME} signs in`).toBe(true);
      // Not checked: the setup admin does not sign in on the earlier release either (a control of this case failed there with the setup password), so its sign-in says nothing about the upgrade.
      expect(await acc.signedIn((await acc.signIn("erin", { factor: "none" })).browser), "the disabled account still cannot sign in").toBe(false);
      const hanaIn = await acc.signIn("hana", { factor: "none" });
      const guardAfter = (await a.sql("item", "select subject, kind, pw_failures, pw_disabled, pw_cap_reservation is not null as cap from account_guard where pw_failures > 0 or pw_disabled")).trim().replace(/\n/g, " ; ");
      const hanaHandle = (await a.sql("item", "select person_handle from persons where person_handle = '" + String(seed.handles["hana"]) + "'")).trim();
      const hanaSignedIn = await acc.signedIn(hanaIn.browser);
      const hanaMessage = `the account whose password sign-in the cap disabled still cannot (${seed.guard}; after the upgrade: ${guardAfter}; her person row after: ${hanaHandle || "none"}; page ${hanaIn.page.status}; ${await a.guardState(seed.handles["hana"])})`;
      const logs = await a.logs(logMark);
      noLeak("(a)", `${logs.server}\n${logs.database}`);
      await a.snapshot("upgraded");
      // Asserted last, so the snapshot the later cases start from exists even where this fails.
      expect(hanaSignedIn, hanaMessage).toBe(false);
    });
    notBuilt("TC-CRYPT-035 (a) alert", "the spec text of (a) names no integrity alert, so the clause this line was declared for is not identified; asked of Kai (BP-39 integration report) rather than guessed");
    notBuilt("TC-CRYPT-035 (j) after a load", "a load that is not finished does not keep the server from starting: the mark for that is not built (REQ-CRYPT-062, slice 5)");

    it("TC-CRYPT-035 (b) no plaintext left: no directory string in the dumps and the physical copy after the upgrade, the planner statistics included", { timeout: 900_000 }, async () => {
      await a.resetTo("seeded");
      expect(grepDirectory(((await a.dumps({ physical: true })).physical as Buffer), dirStrings(), { binary: true }), "control: the physical copy of the seeded store (statistics, dead tuples and free space as the earlier release left them) holds directory strings").not.toEqual([]);
      await started("(b)");
      await noDirectoryStrings("(b)");
    });

    it("TC-CRYPT-035 (c) resumed: stopped after k of n accounts, started again, one record and each generation as a single upgrade gives", { timeout: 1_200_000 }, async () => {
      if (generations === undefined) {
        await upgraded("reference upgrade");
        generations = await generationMap();
      }
      await a.resetTo("seeded");
      const maxLog = await count("keyring", "select coalesce(max(id), 0) from key_log");
      const logMark = await a.markLogs();
      const k = Math.max(1, Math.floor(seed.accounts / 2));
      const rows = async (): Promise<number> => count("item", "select case when to_regclass('account_records') is null then 0 else (xpath('/row/c/text()', query_to_xml('select count(*) as c from account_records', false, true, '')))[1]::text::int end");
      const rowsBefore = await rows();
      const lookups = async (): Promise<number> => count("keyring", "select case when to_regclass('builtin_lookup') is null then 0 else (xpath('/row/c/text()', query_to_xml('select count(*) as c from builtin_lookup', false, true, '')))[1]::text::int end");
      const rowsBeforeLookup = await lookups();
      const first = await a.startWith({ fault: `upgrade_after_accounts:${k}` });
      expect(first.listening, "the server stopped at the fault point").toBe(false);
      expect(await count("item", "select accounts from directory_upgrade"), `exactly the k = ${k} accounts of the first run are sealed (the stop was at the fault point, not before it)`).toBe(k);
      expect(await upgradeCount(), "no deployment.upgrade record after the first run").toBe(0);
      // Not the server's own count: the rows of the record table, counted here and compared with the count before the first run (the table may hold rows or not exist yet).
      // The exact count: each lookup entry is written before its record and the keyring held none before the first start, so k entries after the interrupted start.
      expect(await lookups(), `the keyring holds exactly k = ${k} builtin_lookup entries after the first (interrupted) start (${rowsBeforeLookup} before)`).toBe(k);
      const added = (await rows()) - rowsBefore;
      expect(added >= 1 && added <= k, `the first run added between 1 and ${k} record rows (counted here, not read from the server's report: ${String(rowsBefore)} before, ${String(added + rowsBefore)} after; an account whose record already opens adds none)`).toBe(true);
      expect(await count("keyring", `select count(*) from key_log where id > ${maxLog} and trigger = 'upgrade' and action_id is not null`), "the first run's key log entries carry an action ID").toBeGreaterThan(0);
      const second = await started("(c) second start");
      expect(await generationMap(), "no account is sealed twice: each generation is the one a single upgrade gives (read before any sign-in)").toBe(generations);
      expect(await upgradeCount(), "one deployment.upgrade record").toBe(1);
      const id = (await a.sql("item", "select action_id from audit_records where action = 'deployment.upgrade'")).trim();
      expect(await count("keyring", `select count(*) from key_log where id > ${maxLog} and trigger = 'upgrade' and action_id is distinct from ${lit(id)}`), "the entries of both runs carry that record's action_id").toBe(0);
      await noDirectoryStrings("(c)");
      const logs = await a.logs(logMark);
      noLeak("(c)", `${first.output}\n${second.output}\n${logs.server}\n${logs.database}`);
    });

    it("TC-CRYPT-035 (d) collision: two names with one key form stop the upgrade, naming two handles and no name; after a rename by handle it completes and both sign in", { timeout: 1_200_000 }, async () => {
      for (const [first, second] of [["jos\u00e9", "jose\u0301"], ["Stra\u00dfe", "strasse"]] as const) {
        await a.resetTo("seeded");
        const e = await a.startEarlier();
        expect(e.listening, "the earlier release serves").toBe(true);
        await a.addUser({ username: first, password: D.pwOf("c1"), groups: [] });
        await a.addUser({ username: second, password: D.pwOf("c2"), groups: [] });
        const h1 = (await a.sql("item", `select person_handle from persons where id = (select person_id from users where username = ${lit(first)})`)).trim();
        const h2 = (await a.sql("item", `select person_handle from persons where id = (select person_id from users where username = ${lit(second)})`)).trim();
        await a.stopServer();
        const before = await state();
        const logMark = await a.markLogs();
        const logBefore = await keyLogMax();
        const r = await a.startWith({});
        expect(r.listening, "the server refuses to serve").toBe(false);
        expect(r.output, "its message names the two person handles").toContain(h1);
        expect(r.output).toContain(h2);
        expect(r.output.includes(first) || r.output.includes(second), "and no name").toBe(false);
        const logs = await a.logs(logMark);
        noLeak("(d)", `${r.output}\n${logs.server}\n${logs.database}`, [first, second]);
        const after = await state();
        const noLog = (x: string): string => withoutTable(Buffer.from(x, "latin1"), "key_log").toString("latin1"); // every start logs the unwrap of its keys: a start-up entry, not a write of the refused upgrade
        expect(after.item === before.item && noLog(after.keyring) === noLog(before.keyring), `a logical dump of the item store and the keyring is unchanged\n${firstDifference(before.item, after.item)}\n${firstDifference(noLog(before.keyring), noLog(after.keyring))}`).toBe(true);
        expect(await upgradeCount(), "export holds no deployment.upgrade record").toBe(0);
        await noUpgradeLog("(d)", logBefore);
        await a.startEarlier();
        // Keyed by person handle, as the operators' guide says (a name is sealed once the upgrade has run, and not before it only by habit).
        await a.sql("item", `update users set username = ${lit(`${second}-renamed`)} where person_id = (select id from persons where person_handle = ${lit(h2)})`);
        await a.stopServer();
        await started(`(d) after the rename of ${second}`);
        expect(await upgradeCount(), "after the rename the upgrade completes: one record").toBe(1);
        expect(await acc.signedIn((await acc.signIn(first, { password: D.pwOf("c1"), factor: "none" })).browser), `${first} signs in`).toBe(true);
        expect(await acc.signedIn((await acc.signIn(second, { username: `${second}-renamed`, password: D.pwOf("c2"), factor: "none" })).browser), `${second} signs in by its new name`).toBe(true);
      }
    });

    it("TC-CRYPT-035 (e) earlier copies: every person record row copied at Setup and put back fails to open", { timeout: 900_000 }, async () => {
      await a.resetTo("upgraded");
      await started("(e) from the upgraded snapshot");
      await a.stopServer();
      for (const n of ["carol", "frank"]) {
        await a.sql("item", `delete from account_records where person_handle = ${lit(seed.handles[n] as string)}`);
        await a.sql("item", seed.rows[n] as string);
      }
      await started("(e) with the copies put back");
      const before = { carol: await personAlerts(seed.handles["carol"] as string), frank: await personAlerts(seed.handles["frank"] as string) };
      await D.expectLikeWrongPassword("(e) carol", "carol");
      await D.expectLikeWrongPassword("(e) frank", "frank");
      // "with one alert": one alert row about each account's record, written off the request path (REQ-CRYPT-130 item 8), shown to dave and naming no account.
      for (const n of ["carol", "frank"] as const) {
        const h = seed.handles[n] as string;
        let rows = await personAlerts(h);
        for (let i = 0; i < 50 && rows === before[n]; i++) {
          await new Promise((r) => setTimeout(r, 100));
          rows = await personAlerts(h);
        }
        expect(rows - before[n], `(e) ${n}'s sign-in raises one alert about her record`).toBe(1);
      }
      await pageShowsAlert("(e)");
    });

    it("TC-CRYPT-035 (f) keys missing: the server does not serve, writes nothing, and names the failed check", { timeout: 600_000 }, async () => {
      await a.resetTo("seeded");
      const before = await state();
      const logMark = await a.markLogs();
      const r = await a.startWith({ keyFile: "removed" });
      expect(r.listening, "it does not serve").toBe(false);
      expect(r.output, "its message names the failed check (the key file or the key service)").toMatch(/key file|key service|\bKEK\b/i);
      const logs = await a.logs(logMark);
      noLeak("(f)", `${r.output}\n${logs.server}\n${logs.database}`);
      const after = await state();
      expect(after.item === before.item && after.keyring === before.keyring, "it writes nothing to either store").toBe(true);
    });

    it("TC-CRYPT-035 (g) once only: a plaintext name and hash added after the upgrade in the earlier layout sign no one in and write no second record", { timeout: 900_000 }, async () => {
      await a.resetTo("upgraded");
      const q = LONG_PASSWORD("attacker");
      const alice = seed.handles["alice"] as string;
      const ghost = `hndl_mallory_${Date.now().toString(16)}`;
      // The earlier release's layout: a name and a hash on alice's users row, and a new persons and users row (an admin) with a name and a hash.
      await a.sql(
        "item",
        `alter table users add column if not exists username text; alter table users add column if not exists password_hash text;
         update users set username = 'alice', password_hash = ${lit(phc(q))} where person_id = (select id from persons where person_handle = ${lit(alice)});
         with p as (insert into persons (person_handle) values (${lit(ghost)}) returning id) insert into users (person_id, username, password_hash, is_admin) select id, 'mallory-conformance', ${lit(phc(q))}, true from p`,
      );
      await started("(g)");
      expect(await upgradeCount(), "no second deployment.upgrade record").toBe(1);
      expect(await acc.signedIn((await acc.signIn("alice", { password: q, factor: "none" })).browser), "the added value signs no one in as alice").toBe(false);
      expect(await acc.signedIn((await acc.signIn("mallory-conformance", { password: q, factor: "none" })).browser), "nor as the added admin").toBe(false);
      expect(await acc.signedIn((await acc.signIn("alice")).browser), "alice's own password still does").toBe(true);
    });

    it("TC-CRYPT-035 (h) rewrite resumed: stopped after the cutover, started again, no listener until the rewrite has completed; the serving login cannot create the marker", { timeout: 1_200_000 }, async () => {
      await a.resetTo("seeded");
      const first = await a.startWith({ fault: "upgrade_after_cutover" });
      expect(first.listening, "the server stopped at the fault point").toBe(false);
      expect(await upgradeCount(), "one upgrade record after the cutover").toBe(1);
      expect(await markerCount(), "no marker yet: the rewrite has not completed").toBe(0);
      expect(grepDirectory(((await a.dumps({ physical: true })).physical as Buffer), dirStrings(), { binary: true }), "control: the physical copy still holds a directory string (the rewrite is not done)").not.toEqual([]);
      // REQ-CRYPT-129 item 7: on a deployment without a marker the serving credentials cannot create one.
      const create = await a.sqlAsServing("insert into sealed_directory_marker default values", "keyring");
      expect(!create.ok && /permission denied/i.test(create.output), `the serving login cannot create the marker (${create.output.trim().slice(0, 160)})`).toBe(true);
      expect(await markerCount(), "and it is still absent").toBe(0);
      await a.startNoWait();
      await firstListener();
      expect(await markerCount(), "the keyring holds the marker when the first listener answers").toBe(1);
      await noDirectoryStrings("(h)");
    });

    it("TC-CRYPT-035 (i) unreadable earlier record: each of three damages stops the upgrade, naming carol's handle and a restore and no name", { timeout: 1_800_000 }, async () => {
      const carol = seed.handles["carol"] as string;
      const frank = seed.handles["frank"] as string;
      const damages: [string, () => Promise<unknown>][] = [
        ["one byte changed", () => D.flipByte(carol)],
        ["person key deleted", () => a.sql("keyring", `delete from person_keys where person_handle = ${lit(carol)}`)],
        ["frank's row copied into carol's", () => a.sql("item", `update account_records set sealed = (select sealed from account_records where person_handle = ${lit(frank)}), person_key_version = (select person_key_version from account_records where person_handle = ${lit(frank)}) where person_handle = ${lit(carol)}`)],
      ];
      const rowJson = async (db: "item" | "keyring", table: string): Promise<string> => (await a.sql(db, `select row_to_json(r)::text from ${table} r where person_handle = ${lit(carol)}`)).trim();
      for (const [label, damage] of damages) {
        await a.resetTo("seeded");
        const seededRecord = await rowJson("item", "account_records");
        const seededKey = await rowJson("keyring", "person_keys");
        expect(seededRecord !== "" && seededKey !== "", "control: carol has a seeded record row and person key").toBe(true);
        const undo = async (): Promise<void> => {
          await a.stopServer().catch(() => undefined);
          await a.sql("item", `delete from account_records where person_handle = ${lit(carol)}; insert into account_records select * from json_populate_record(null::account_records, ${lit(seededRecord)})`);
          await a.sql("keyring", `delete from person_keys where person_handle = ${lit(carol)}; insert into person_keys select * from json_populate_record(null::person_keys, ${lit(seededKey)})`);
        };
        await damage();
        const before = await state();
        const logMark = await a.markLogs();
        const logBefore = await keyLogMax();
        // The refused start runs before this release's migrations: the alert table has the earlier release's columns, so its rows are counted, not read by subject.
        const alertRowCount = (): Promise<number> => count("item", "select count(*) from integrity_alerts");
        const alertsBefore = await alertRowCount();
        const r = await a.startWith({});
        expect(r.listening, `${label}: it refuses to serve`).toBe(false);
        expect(r.output, `${label}: its message names carol's person handle`).toContain(carol);
        expect(r.output, `${label}: and a restore`).toMatch(/restore/i);
        const message = r.output.split(carol).join("").split(frank).join("");
        for (const n of NAMES) expect(new RegExp(`\\b${n.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\b`, "i").test(message), `${label}: no account name (${n}) in the message`).toBe(false);
        const logs = await a.logs(logMark);
        noLeak(`(i) ${label}`, `${r.output}\n${logs.server}\n${logs.database}`);
        const after = await state();
        expect(withoutAudit(after.item), `${label}: the item store is unchanged apart from the integrity alert record`).toBe(withoutAudit(before.item));
        expect(withoutAudit(after.keyring), `${label}: the keyring is unchanged (the audit chain floor left out)\n${firstDifference(withoutAudit(before.keyring), withoutAudit(after.keyring))}`).toBe(withoutAudit(before.keyring));
        expect(await upgradeCount(), `${label}: export holds no deployment.upgrade record`).toBe(0);
        await noUpgradeLog(`(i) ${label}`, logBefore);
        expect(grepDirectory(Buffer.from(await a.sql("item", "select row_to_json(r)::text from integrity_alerts r"), "utf8"), dirStrings()), `${label}: any alert row the refusal added holds no directory string`).toEqual([]);
        // The alert clause: one content-free alert about carol's record (REQ-CRYPT-130 items 1 and 2). The admin page cannot be read while the server refuses, so the damage
        // is undone in place (carol's rows put back as they were seeded; the alert store is left as the refusal wrote it), the upgrade completes, and dave reads the page.
        expect((await alertRowCount()) - alertsBefore, `${label}: the refusal raised one alert`).toBe(1);
        await undo();
        await started(`(i) ${label}: the damage undone`);
        expect(await upgradeCount(), `${label}: control: with the damage undone the upgrade completes`).toBe(1);
        expect(await alertRowCount(), `${label}: the alert the refusal raised is kept through the upgrade`).toBeGreaterThanOrEqual(alertsBefore + 1);
        await pageShowsAlert(`(i) ${label}`);
        await a.stopServer();
      }
    });

    it("TC-CRYPT-035 (j) restore across the upgrade: the item store before it with a keyring after it is refused before either store changes; a matching pair passes the check", { timeout: 900_000 }, async () => {
      const cause = /upgrade|sealed directory|directory marker/i;
      // Control: the same restore on a matching pair (everything from the upgraded snapshot) gets past the check of the upgrade.
      await a.resetTo("upgraded");
      const ok = await a.runRestore(new Date());
      expect(ok.exitCode, `control: the restore on a matching pair succeeds (${ok.output.slice(0, 300)})`).toBe(0);
      await a.resetTo("upgraded");
      await a.loadSplit("seeded", "upgraded");
      const before = await state();
      const logBeforeJ = await keyLogMax();
      const r = await a.runRestore(new Date());
      expect(r.exitCode, `the restore refuses (${r.output.slice(0, 300)})`).not.toBe(0);
      expect(r.output, "its message names that cause (the upgrade, the sealed directory or its marker)").toMatch(cause);
      await noUpgradeLog("(j)", logBeforeJ);
      const after = await state();
      const noLogJ = (x: string): string => withoutTable(Buffer.from(x, "latin1"), "key_log").toString("latin1"); // a start logs its key unwraps
      expect(after.item === before.item && noLogJ(after.keyring) === noLogJ(before.keyring), `neither store changed\n${firstDifference(before.item, after.item)}\n${firstDifference(noLogJ(before.keyring), noLogJ(after.keyring))}`).toBe(true);
    });
  });
}
