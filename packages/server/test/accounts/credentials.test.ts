// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Sign-in through the lookup entry and the sealed record (BP-33 Task 6): REQ-CRYPT-111 items 2, 3 and 5, REQ-SEC-062 item 5, REQ-SEC-016, REQ-PRIN-025.
// TC-AUTH-030 (e), TC-AUTH-049 (a), (b), TC-CRYPT-034 (c), TC-CRYPT-033 (f), (h).
import { settleAllAlerts } from "../../src/alerts/raise.js";
import { randomUUID } from "node:crypto";
import pg from "pg";
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { keyForm } from "../../src/accounts/name.js";
import { BuiltinDirectory } from "../../src/directory/builtin.js";
import { NO_WAIT, PASSWORD, startFactorWorld, type FactorWorld } from "../helpers/factors.js";

const uniq = (p: string): string => `${p}${randomUUID().slice(0, 8).replace(/-/g, "")}`;
/** The page of a refused sign-in, with the anti-forgery token taken out: what an observer compares. */
const shape = (r: { statusCode: number; body: string }): string => `${r.statusCode}\n${r.body.replace(/name="csrf" value="[^"]+"/g, 'name="csrf" value="T"')}`;

describe("sign-in by lookup entry and sealed record", () => {
  let w: FactorWorld;
  let kr: pg.Client;
  const alerts = async (): Promise<number> => Number((await settleAllAlerts(), await w.k.db.pool.query<{ n: string }>("select coalesce(sum(occurrences), 0) as n from integrity_alerts where kind = 'person_record'")).rows[0]?.n);
  const pw = async (handle: string): Promise<number> => Number((await w.guardRow(handle))?.["pw_failures"] ?? 0);
  const guardFor = async (name: string): Promise<Record<string, unknown> | undefined> => w.guardRow(w.k.keys.guardMac(keyForm(name)));
  const sourceFailures = async (): Promise<number> => Number((await w.k.db.pool.query<{ n: string }>("select coalesce(sum(failures), 0) as n from source_guard")).rows[0]?.n);

  beforeAll(async () => {
    w = await startFactorWorld();
    await w.boot({ throttle: NO_WAIT });
    kr = new pg.Client({ connectionString: w.k.db.cfg.keyringDatabaseUrl });
    await kr.connect();
  });
  afterAll(async () => {
    await kr.end();
    await w.stop();
  });

  it("the name typed in another case, decomposed and with a trailing space reaches the one account and its one counter (TC-AUTH-049 a)", async () => {
    const base = uniq("Carol");
    const h = await w.mkUser(`${base}é`);
    const spellings = [`${base.toUpperCase()}É`, `${base}é`, ` ${base}é `, `${base.toLowerCase()}é`];
    for (const [i, typed] of spellings.entries()) {
      const res = await w.browser(`10.1.0.${i + 1}`).signin(typed, "wrong password at all");
      expect(res.statusCode, typed).toBe(401);
    }
    expect(await pw(h)).toBe(spellings.length);
    const ok = await w.browser("10.1.0.9").signin(`${base.toUpperCase()}É`, PASSWORD);
    expect(ok.statusCode).toBe(303);
  });

  it("an unknown name, a wrong password, a disabled account and a record that does not open all answer the same bytes, and each that reached a record raises one alert (TC-AUTH-030 e, TC-CRYPT-033 f, h)", async () => {
    const names = { wrong: uniq("wrong"), disabled: uniq("disabled"), deleted: uniq("deleted"), replaced: uniq("replaced"), pointed: uniq("pointed") };
    const wrong = await w.mkUser(names.wrong);
    await w.mkUser(names.disabled, { status: "disabled" });
    const deleted = await w.mkUser(names.deleted);
    const replaced = await w.mkUser(names.replaced);
    await w.mkUser(names.pointed);
    const other = await w.mkUser(uniq("other"));

    // Record deleted: the row is gone (a database writer's act).
    await w.k.db.pool.query("delete from account_records where person_handle = $1", [deleted]);
    // Record replaced by an earlier copy under the floor: save the row, change the record (the floor rises), put the old row back.
    const old = (await w.k.db.pool.query("select person_key_version, generation, sealed from account_records where person_handle = $1", [replaced])).rows[0];
    expect((await w.store.changeRecord(replaced, (r) => void (r.passkeys = []))).kind).toBe("ok");
    await w.k.db.pool.query("update account_records set person_key_version = $2, generation = $3, sealed = $4 where person_handle = $1", [replaced, old.person_key_version, old.generation, old.sealed]);
    // Entry pointed at another handle: the typed name's entry now leads to `other`.
    await kr.query("update builtin_lookup set person_handle = $2 where mac = $1", [w.k.keys.builtinNameMac(keyForm(names.pointed)), other]);

    const tries: Array<[string, string, string, boolean]> = [
      ["unknown", uniq("nobody"), PASSWORD, false],
      ["wrong password", names.wrong, "not the password", false],
      ["disabled", names.disabled, PASSWORD, false],
      ["deleted record", names.deleted, PASSWORD, true],
      ["replaced record", names.replaced, PASSWORD, true],
      ["entry pointed at another handle", names.pointed, PASSWORD, true],
    ];
    const seen: string[] = [];
    let n = 0;
    for (const [label, name, password, raises] of tries) {
      const before = await alerts();
      const res = await w.browser(`10.2.0.${++n}`).signin(name, password);
      seen.push(shape(res));
      expect(res.statusCode, label).toBe(401);
      expect((await alerts()) - before, label).toBe(raises ? 1 : 0);
    }
    expect(new Set(seen).size).toBe(1);
    expect(await pw(wrong)).toBe(1);
  });

  /** An account, and a second name whose lookup entry is pointed at that account's record. */
  async function luredTo(): Promise<{ victimName: string; victim: string; typedName: string; lure: string }> {
    const [victimName, typedName] = [uniq("victim"), uniq("lure")];
    const [victim, lure] = [await w.mkUser(victimName), await w.mkUser(typedName)];
    await kr.query("update builtin_lookup set person_handle = $2 where mac = $1", [w.k.keys.builtinNameMac(keyForm(typedName)), victim]);
    return { victimName, victim, typedName, lure };
  }

  it("an entry that leads to another account's record counts one failure on the typed name's own row and one at the source, and none on that account (REQ-CRYPT-111 item 3, #108)", async () => {
    const { victimName, victim, typedName, lure } = await luredTo();
    // A failure of the account's own, which the attempts on the other name neither raise nor clear.
    expect((await w.browser("10.3.0.9").signin(victimName, "not the password")).statusCode).toBe(401);
    const s0 = await sourceFailures();
    expect(await guardFor(typedName)).toBeUndefined();
    const res = await w.browser("10.3.0.1").signin(typedName, PASSWORD);
    expect(res.statusCode).toBe(401);
    expect(await pw(victim)).toBe(1);
    expect(Number((await guardFor(typedName))?.["pw_failures"])).toBe(1);
    expect(await sourceFailures()).toBe(s0 + 1);
    expect(await pw(lure)).toBe(0);
    // Sent in parallel: each gives back its own count, also when a later one has counted since.
    const all = await Promise.all([2, 3, 4, 5].map((i) => w.browser(`10.3.0.${i}`).signin(typedName, PASSWORD)));
    expect(all.map((r) => r.statusCode)).toEqual([401, 401, 401, 401]);
    expect(await pw(victim)).toBe(1);
    expect(Number((await guardFor(typedName))?.["pw_failures"])).toBe(5);
  });

  it("an entry that leads to another account's record neither makes that account wait nor disables its password at the cap, and an outage counts nothing on it (#108)", async () => {
    const { victimName, victim, typedName } = await luredTo();
    try {
      await w.boot({ throttle: { ...NO_WAIT, maxFailures: 3 } });
      for (let i = 1; i <= 2; i++) expect((await w.browser(`10.3.1.${i}`).signin(victimName, "not the password")).statusCode).toBe(401);
      // The account is one failure from the cap: each of these reservations is the one that reaches it.
      for (let i = 3; i <= 5; i++) expect((await w.browser(`10.3.1.${i}`).signin(typedName, PASSWORD)).statusCode).toBe(401);
      // The key service stops after the reservation: no record was opened, so nobody knows whose name it was.
      const open = vi.spyOn(w.store, "openRecord").mockResolvedValue({ kind: "unavailable" });
      expect((await w.browser("10.3.1.6").signin(typedName, PASSWORD)).statusCode).toBe(503);
      open.mockRestore();
      expect(await w.guardRow(victim)).toMatchObject({ pw_failures: 2, pw_disabled: false, pw_cap_reservation: null, pw_cap_at: null });
      const disables = await w.k.db.pool.query("select 1 from audit_records where action = 'account.password_disable' and refs::text like $1", [`%${victim}%`]);
      expect(disables.rowCount).toBe(0);

      await w.boot({ throttle: { ...NO_WAIT, waitsSeconds: [3600] } });
      expect((await w.browser("10.3.1.7").signin(typedName, PASSWORD)).statusCode).toBe(401);
      expect((await w.browser("10.3.1.8").signin(victimName, PASSWORD)).statusCode, "the account signs in at once").toBe(303);
    } finally {
      vi.restoreAllMocks();
      await w.boot({ throttle: NO_WAIT });
    }
  });

  it("a give-back that cannot be written never changes the answer, and never disables the pointed-at account (REQ-SEC-062 item 5, #108)", async () => {
    const { victimName, victim, typedName } = await luredTo();
    /** The guard's connections fail from now on, as they do when the item store is gone. */
    const lose = (): unknown => vi.spyOn(w.k.db.app, "connect").mockImplementation((() => Promise.reject(new Error("lost"))) as never);
    try {
      // An outage between the reservation and the record: a known and an unknown name get the one page of the sign-in.
      const pages: string[] = [];
      for (const [i, name] of [victimName, uniq("nobody")].entries()) {
        const outage = async () => (lose(), { kind: "unavailable" as const });
        vi.spyOn(w.store, "openRecord").mockImplementation(outage);
        vi.spyOn(w.store, "equalWork").mockImplementation(async () => (await outage()).kind);
        const res = await w.browser(`10.3.2.${i + 1}`).signin(name, PASSWORD);
        vi.restoreAllMocks();
        expect(res.statusCode).toBe(503);
        pages.push(shape(res));
      }
      expect(pages[0]).toContain("Sign-in is unavailable");
      expect(pages[1]).toBe(pages[0]);

      // A mismatch at the pointed-at account's cap whose give-back and count both fail: the answer of a wrong password, and no disable by this attempt.
      await w.boot({ throttle: { ...NO_WAIT, maxFailures: 2 } });
      vi.spyOn(w.store, "reportNameMismatch").mockImplementation(async () => void lose());
      const wrong = await w.browser("10.3.2.3").signin(typedName, PASSWORD);
      vi.restoreAllMocks();
      expect(shape(wrong)).toBe(shape(await w.browser("10.3.2.4").signin(uniq("nobody"), PASSWORD)));
      expect((await w.guardRow(victim))?.["pw_disabled"]).toBe(false);
      // With only the give-back lost, the typed name still takes its failure.
      const other = await luredTo();
      expect((await w.browser("10.3.2.6").signin(other.victimName, "first wrong one")).statusCode).toBe(401);
      vi.spyOn(w.store, "reportNameMismatch").mockImplementation(async () => void vi.spyOn(w.k.db.app, "connect").mockImplementationOnce((() => Promise.reject(new Error("lost"))) as never));
      expect((await w.browser("10.3.2.5").signin(other.typedName, PASSWORD)).statusCode).toBe(401);
      vi.restoreAllMocks();
      expect(Number((await guardFor(other.typedName))?.["pw_failures"])).toBe(1);
      // This attempt reached the pointed-at account's cap, and still does not disable its password.
      expect((await w.guardRow(other.victim))?.["pw_disabled"]).toBe(false);
    } finally {
      vi.restoreAllMocks();
      await w.boot({ throttle: NO_WAIT });
    }
  });

  it("the unknown-name counter holds the guard MAC and never the entry value, also after the name is created (TC-CRYPT-034 c)", async () => {
    const name = uniq("quinn");
    expect((await w.browser("10.4.0.1").signin(name, PASSWORD)).statusCode).toBe(401);
    expect(await guardFor(name)).toBeDefined();
    await w.mkUser(name);
    const entry = w.k.keys.builtinNameMac(keyForm(name)).toString("hex");
    const subjects = (await w.k.db.pool.query<{ subject: string }>("select subject from account_guard")).rows.map((r) => r.subject);
    expect(subjects).not.toContain(entry);
    expect(subjects).not.toContain(name);
    expect(subjects).not.toContain(keyForm(name));
    // The number of entries equals the number of accounts (the first admin of the fixture included), and no name column exists.
    const entries = Number((await kr.query<{ n: string }>("select count(*) as n from builtin_lookup")).rows[0]?.n);
    const accounts = Number((await w.k.db.pool.query<{ n: string }>("select count(*) as n from persons")).rows[0]?.n);
    expect(entries).toBe(accounts);
    const cols = await w.k.db.pool.query("select 1 from information_schema.columns where column_name in ('username', 'password_hash') and table_schema = 'public'");
    expect(cols.rowCount).toBe(0);
  });

  it("a throttled attempt never opens the account's record or reads its person key; a throttled hit and a throttled miss do the same reads on a random handle, one dummy check against nothing, and count nothing (BP-49 C6)", async () => {
    const name = uniq("held");
    const h = await w.mkUser(name);
    await w.boot({ throttle: { ...NO_WAIT, waitsSeconds: [3600] } });
    expect((await w.browser("10.5.0.1").signin(name, "first wrong one")).statusCode).toBe(401);
    const missName = uniq("heldmiss");
    expect((await w.browser("10.5.0.2").signin(missName, "first wrong one")).statusCode).toBe(401);
    const open = vi.spyOn(w.store, "openRecord");
    const equal = vi.spyOn(w.store, "equalWork");
    const find = vi.spyOn(w.ring, "findLookupEntry");
    const keyRead = vi.spyOn(w.ring, "personKeyAndFloor");
    const dummy = vi.spyOn(BuiltinDirectory.prototype, "verifyPassword");
    const before = [await pw(h), await sourceFailures()];
    try {
      const hit = await w.browser("10.5.0.3").signin(name, PASSWORD);
      const miss = await w.browser("10.5.0.4").signin(missName, PASSWORD);
      expect(shape(hit)).toBe(shape(miss));
      expect(open).not.toHaveBeenCalled();
      expect(equal).toHaveBeenCalledTimes(2);
      expect(keyRead).toHaveBeenCalledTimes(2);
      for (const [handle] of keyRead.mock.calls) expect(handle, "never the account's own key").not.toBe(h);
      expect(dummy.mock.calls.map(([hash]) => hash)).toEqual([null, null]);
      expect(find).toHaveBeenCalledTimes(2);
      expect([await pw(h), await sourceFailures()], "the refusals counted nothing").toEqual(before);
    } finally {
      vi.restoreAllMocks();
      await w.boot({ throttle: NO_WAIT });
    }
  });

  // Every statement a POST /signin sends, on any connection (the item store, the keyring, the guard), as text without values: what a database observer sees.
  // The server under test is the production composition (the erasure block around the built-in directory, as bootstrap.ts builds it).
  async function traced(typed: string, address: string): Promise<{ seen: string[]; res: { statusCode: number; body: string } }> {
    const b = w.browser(address);
    await b.req("GET", "/signin");
    const seen: string[] = [];
    const original = pg.Client.prototype.query;
    const spy = vi.spyOn(pg.Client.prototype, "query").mockImplementation(function (this: pg.Client, ...args: unknown[]) {
      const first = args[0] as string | { text?: string };
      seen.push((typeof first === "string" ? first : (first.text ?? "")).replace(/\s+/g, " ").trim());
      return (original as (...a: unknown[]) => unknown).apply(this, args);
    } as never);
    try {
      const res = await b.req("POST", "/signin", { username: typed, password: "not the password" });
      return { seen: seen.sort(), res };
    } finally {
      spy.mockRestore();
    }
  }
  const statementsOf = async (typed: string, address: string): Promise<string[]> => (await traced(typed, address)).seen;
  // BP-49 (Cass ruling, decision 272): every refusal does the credential reads of a name that leads nowhere, then the dummy hash. These are the statement shapes of
  // those reads (the item store's record row and the keyring's key row), and of the two counter writes a refused attempt must not make (REQ-SEC-062 item 1).
  const READS = [/set_config\('witan\.account'/, /from account_records .* for share/, /from person_keys k/];
  const COUNTS = [/^update account_guard set pw_failures = \$2/, /^update source_guard set failures = \$2/];
  const times = (seen: string[], re: RegExp): number => seen.filter((x) => re.test(x)).length;
  const minus = (a: string[], b: string[]): string[] => {
    const rest = [...b];
    return a.filter((x) => {
      const i = rest.indexOf(x);
      if (i < 0) return true;
      rest.splice(i, 1);
      return false;
    });
  };
  /** `refused` made the reads `checked` made, once each; `checked` made exactly the two counter writes more, and `refused` nothing more. */
  const expectSameReadsDifferByCounts = (refused: string[], checked: string[]): void => {
    for (const re of READS) {
      expect(times(checked, re), `a checked attempt makes ${re}`).toBeGreaterThan(0);
      expect(times(refused, re), `a refused attempt makes ${re} as often as a checked one`).toBe(times(checked, re));
    }
    expect(minus(refused, checked), "a refused attempt sends nothing a checked one does not").toEqual([]);
    expect(minus(checked, refused).map((x) => COUNTS.findIndex((re) => re.test(x))).sort(), "a checked attempt sends the two counter writes more").toEqual([0, 1]);
  };
  const clearUnknownRows = (): Promise<unknown> => w.k.db.pool.query("delete from account_guard where kind = 'unknown'");

  it("a hit and a miss send the same statements to the keyring and the item store before the hash, on the production directory (REQ-SEC-062 item 5)", async () => {
    const name = uniq("trace");
    await w.mkUser(name);
    const hit = await statementsOf(name, "10.6.0.1");
    const miss = await statementsOf(uniq("tracemiss"), "10.6.0.2");
    expect(hit.some((s) => /actions_in_progress/.test(s)), "the erasure probe runs for a known name").toBe(true);
    expect(miss).toEqual(hit);
  });

  it("the same holds when the account's wait is in force and the attempt is refused unchecked", async () => {
    const name = uniq("tracewait");
    await w.mkUser(name);
    await w.boot({ throttle: { ...NO_WAIT, waitsSeconds: [3600] } });
    try {
      const missName = uniq("tracewaitmiss");
      // One counted wrong password each puts the wait in force on the account and on the unknown name's row.
      await statementsOf(name, "10.6.1.1");
      await statementsOf(missName, "10.6.1.2");
      const hit = await statementsOf(name, "10.6.1.3");
      const miss = await statementsOf(missName, "10.6.1.4");
      expect(hit.some((s) => /actions_in_progress/.test(s))).toBe(true);
      expect(miss).toEqual(hit);
      // Both refusals do the credential reads of a name that leads nowhere (BP-49).
      for (const re of READS) expect(times(hit, re), `${re}`).toBe(1);
    } finally {
      await w.boot({ throttle: NO_WAIT });
    }
  });

  it("a source that reaches its limit between the page's source check and the reservation: a known and an unknown name stop after the same statements, with no guard write or lock, and the same page (BP-45)", async () => {
    await w.boot({ throttle: { ...NO_WAIT, sourceFailureLimit: 1 } });
    try {
      const name = uniq("race");
      await w.mkUser(name);
      // The other request of the race: one wrong attempt from each source puts it at its limit.
      for (const address of ["10.6.2.1", "10.6.2.2"]) expect((await w.browser(address).signin(uniq("other"), "not the password")).statusCode).toBe(401);
      // The page's own check ran before that request counted, and found the source under its limit.
      vi.spyOn(w.guard, "sourceBlocked").mockResolvedValue(false);
      const hit = await traced(name, "10.6.2.1");
      const miss = await traced(uniq("racemiss"), "10.6.2.2");
      expect(hit.res.statusCode).toBe(401);
      expect(shape(hit.res)).toBe(shape(miss.res));
      const guardWrites = (seen: string[]) => seen.filter((x) => /^(insert into|update) (account|source)_guard|(account|source)_guard .*for update/.test(x));
      expect(guardWrites(hit.seen), "no guard write or lock for the known name").toEqual([]);
      expect(hit.seen).toEqual(miss.seen);
      // The refusal does the credential reads of a name that leads nowhere, for both names (BP-49).
      for (const re of READS) expect(times(hit.seen, re), `${re}`).toBe(1);
    } finally {
      vi.restoreAllMocks();
      await w.boot({ throttle: NO_WAIT });
    }
  });

  // BP-49 (Sol round 3 Z4; Cass ruling, decision 272): a refusal of any kind does the reads a checked attempt does and the dummy hash, and counts nothing.
  describe("a refused attempt does the credential reads of a checked one (BP-49)", () => {
    const fresh = async (prefix: string): Promise<{ name: string; handle: string }> => {
      const name = uniq(prefix);
      return { name, handle: await w.mkUser(name) };
    };
    afterEach(async () => {
      vi.restoreAllMocks();
      await clearUnknownRows();
      await w.boot({ throttle: NO_WAIT });
    });

    it("C1: with the count of unknown-name rows unavailable and the overflow row waiting, a fresh unknown name and a known name with no wait make the same reads", async () => {
      await clearUnknownRows();
      await w.boot({ throttle: { ...NO_WAIT, waitsSeconds: [3600] }, failRecount: true });
      expect(w.guard.cachedUnknownRows()).toBeNull();
      const known = await fresh("o1k");
      expect((await w.browser("10.9.1.1").signin(uniq("o1a"), "first wrong one")).statusCode, "the first fresh name sets the overflow wait").toBe(401);
      const refused = await traced(uniq("o1b"), "10.9.1.2");
      const checked = await traced(known.name, "10.9.1.3");
      expect(refused.res.statusCode).toBe(401);
      expect(shape(refused.res)).toBe(shape(checked.res));
      expectSameReadsDifferByCounts(refused.seen, checked.seen);
    });

    it("C2: with the count at the cap, the same", async () => {
      await clearUnknownRows();
      const cap = 2;
      await w.boot({ throttle: { ...NO_WAIT, waitsSeconds: [3600], unknownRowCap: cap } });
      await w.k.db.pool.query("insert into account_guard (subject, kind) select 'bp49-' || i, 'unknown' from generate_series(1, $1::int) i", [cap]);
      expect(await w.guard.recountUnknown()).toBeGreaterThanOrEqual(cap);
      const known = await fresh("o2k");
      expect((await w.browser("10.9.2.1").signin(uniq("o2a"), "first wrong one")).statusCode).toBe(401);
      const refused = await traced(uniq("o2b"), "10.9.2.2");
      const checked = await traced(known.name, "10.9.2.3");
      expect(shape(refused.res)).toBe(shape(checked.res));
      expectSameReadsDifferByCounts(refused.seen, checked.seen);
    });

    it("C3: a known name whose password sign-in is disabled makes the reads of a known name that is checked, and counts nothing", async () => {
      await w.boot({ throttle: { ...NO_WAIT, maxFailures: 2 } });
      const disabled = await fresh("o3d");
      for (const address of ["10.9.3.1", "10.9.3.2"]) expect((await w.browser(address).signin(disabled.name, "wrong one")).statusCode).toBe(401);
      expect(await w.guardRow(disabled.handle)).toMatchObject({ pw_disabled: true });
      const other = await fresh("o3k");
      const before = [await pw(disabled.handle), await sourceFailures()];
      const refused = await traced(disabled.name, "10.9.3.3");
      expect([await pw(disabled.handle), await sourceFailures()], "the refusal counted nothing").toEqual(before);
      const checked = await traced(other.name, "10.9.3.4");
      expect(shape(refused.res)).toBe(shape(checked.res));
      expectSameReadsDifferByCounts(refused.seen, checked.seen);
    });

    it("C7: when the reads report an outage, a refused attempt answers the unavailable page like a checked one, and runs no hash", async () => {
      await w.boot({ throttle: { ...NO_WAIT, waitsSeconds: [3600] } });
      const held = await fresh("o7h");
      const other = await fresh("o7k");
      expect((await w.browser("10.9.7.1").signin(held.name, "first wrong one")).statusCode).toBe(401);
      const dummy = vi.spyOn(BuiltinDirectory.prototype, "verifyPassword");
      const equal = vi.spyOn(w.store, "equalWork").mockResolvedValue("unavailable");
      const refused = await w.browser("10.9.7.2").signin(held.name, PASSWORD);
      expect(equal).toHaveBeenCalledTimes(1);
      expect(dummy).not.toHaveBeenCalled();
      equal.mockRestore();
      vi.spyOn(w.store, "openRecord").mockResolvedValue({ kind: "unavailable" });
      const checked = await w.browser("10.9.7.3").signin(other.name, PASSWORD);
      expect(refused.statusCode).toBe(503);
      expect(shape(refused)).toBe(shape(checked));

      // The key service stops serving during the real keyring read (Sol S1): it served at the page's check and at the start of the read. A checked known name
      // finds out when it unwraps its person key, after its transaction; a refused attempt and a checked name that leads nowhere unwrap nothing, so they check
      // after their own read, and every one of them answers the 503 page and runs no hash. The checked known name is a fresh account: the attempt on `other`
      // above left it in its wait, so it would be refused (Sol R2-2); its keyring read must be for its own handle, which only a checked attempt reads.
      vi.restoreAllMocks();
      const checkedKnown = await fresh("o7c");
      const answers: { statusCode: number; body: string }[] = [];
      for (const [typed, address, who] of [[held.name, "10.9.7.4", "the refused"], [uniq("o7u"), "10.9.7.5", "the checked unknown"], [checkedKnown.name, "10.9.7.6", "the checked known"]] as const) {
        const hash = vi.spyOn(BuiltinDirectory.prototype, "verifyPassword");
        const read = w.ring.personKeyAndFloor.bind(w.ring);
        const serving = vi.spyOn(w.k.keys, "serving");
        const keyRead = vi.spyOn(w.ring, "personKeyAndFloor").mockImplementation(async (...args) => {
          const answer = await read(...args);
          serving.mockReturnValue(false);
          return answer;
        });
        answers.push(await w.browser(address).signin(typed, PASSWORD));
        expect(keyRead, `one keyring read for ${who} name`).toHaveBeenCalledTimes(1);
        if (typed === checkedKnown.name) expect(keyRead.mock.calls[0]?.[0], "the checked known name reads its own person key").toBe(checkedKnown.handle);
        else expect(keyRead.mock.calls[0]?.[0], `${who} name reads no account's key`).not.toBe(held.handle);
        expect(hash, `no hash for ${who} name`).not.toHaveBeenCalled();
        vi.restoreAllMocks();
      }
      expect(answers.map((a) => a.statusCode), "refused, checked unknown, checked known").toEqual([503, 503, 503]);
      expect(new Set(answers.map(shape)).size, "the same page").toBe(1);
    });

    it("C8: after a recount succeeds below the cap a fresh unknown name has its own row and makes the reads and the counter writes of a checked known name", async () => {
      await clearUnknownRows();
      await w.boot({ throttle: { ...NO_WAIT, waitsSeconds: [3600] }, failRecount: true });
      expect(w.guard.cachedUnknownRows()).toBeNull();
      const known = await fresh("o8k");
      expect((await w.browser("10.9.8.1").signin(uniq("o8a"), "first wrong one")).statusCode).toBe(401);
      expect(await w.guard.recountUnknown(), "the recount counts the overflow row").toBe(1);
      const own = uniq("o8b");
      const admitted = await traced(own, "10.9.8.2");
      const checked = await traced(known.name, "10.9.8.3");
      expect(await guardFor(own), "the fresh name has its own row").toBeDefined();
      expect(shape(admitted.res)).toBe(shape(checked.res));
      expect(admitted.seen).toEqual(checked.seen);
    });
  });

  it("with the key service not serving every name gets the one unavailable page, and with it serving no answer says unavailable for one account", async () => {
    const name = uniq("outage");
    await w.mkUser(name);
    const serving = vi.spyOn(w.k.keys, "serving").mockReturnValue(false);
    try {
      const a = await w.browser("10.7.0.1").signin(name, PASSWORD);
      const b = await w.browser("10.7.0.2").signin(uniq("outagemiss"), PASSWORD);
      expect(a.statusCode).toBe(503);
      expect(shape(a)).toBe(shape(b));
    } finally {
      serving.mockRestore();
    }
    expect((await w.browser("10.7.0.3").signin(name, PASSWORD)).statusCode).toBe(303);
  });

  it("a plaintext row written with storage access signs no one in, and no code path reads a name or hash column (TC-AUTH-049 b)", async () => {
    const db = w.k.db.pool;
    await db.query("alter table users add column username text, add column password_hash text");
    try {
      const mallory = uniq("mallory");
      const p = await db.query<{ id: string }>("insert into persons (person_handle) values ($1) returning id", [`plain${randomUUID().slice(0, 8)}`]);
      await db.query("insert into users (person_id, username, password_hash, status) values ($1, $2, $3, 'active')", [p.rows[0]?.id, mallory, "h:" + PASSWORD]);
      const res = await w.browser("10.8.0.1").signin(mallory, PASSWORD);
      expect(res.statusCode).toBe(401);
      expect(res.cookies.find((c) => c.name === "__Host-witan_session")).toBeUndefined();
    } finally {
      await db.query("delete from users where username is not null");
      await db.query("alter table users drop column username, drop column password_hash");
    }
  });

  it("an email-like plaintext name typed as a name leads nowhere (REQ-PRIN-025)", async () => {
    const res = await w.browser("10.8.0.2").signin("someone@example.com", PASSWORD);
    expect(res.statusCode).toBe(401);
  });

  it("an entry that leads to another account's record answers as a wrong password with one alert, and counts on the typed name only, even with the right password and a factor (TC-AUTH-049 c)", async () => {
    const carolName = uniq("carol");
    const frankName = uniq("frank");
    const carol = await w.mkUser(carolName);
    const frank = await w.mkUser(frankName);
    const carolSecret = await w.bindTotp(carol);
    await w.bindTotp(frank);
    const mac = w.k.keys.builtinNameMac(keyForm(carolName));
    await kr.query("update builtin_lookup set person_handle = $1 where mac = $2", [frank, mac]);
    try {
      const before = await alerts();
      const refused = await w.browser("10.2.0.1").signin(carolName, PASSWORD);
      expect(refused.statusCode).toBe(401);
      expect(refused.body).not.toContain("Enter your code");
      const withCode = await w.browser("10.2.0.2").signin(carolName, PASSWORD, { code: w.code(carolSecret) });
      expect(withCode.statusCode).toBe(401);
      expect(shape(refused)).toBe(shape(await w.browser("10.2.0.3").signin(uniq("nobody"), PASSWORD)));
      expect(await alerts()).toBeGreaterThan(before);
      expect(await pw(frank)).toBe(0);
      expect(Number((await guardFor(carolName))?.["pw_failures"])).toBe(2);
    } finally {
      await kr.query("update builtin_lookup set person_handle = $1 where mac = $2", [carol, mac]);
    }
  });

  it("the L-th failed attempt on an unreadable record disables password sign-in with an account.password_disable record (TC-AUTH-030 e)", async () => {
    const name = uniq("capped");
    const h = await w.mkUser(name);
    await w.boot({ throttle: { ...NO_WAIT, maxFailures: 3 } });
    await w.k.db.pool.query("delete from account_records where person_handle = $1", [h]);
    for (let i = 1; i <= 3; i++) expect((await w.browser(`10.9.0.${i}`).signin(name, PASSWORD)).statusCode).toBe(401);
    expect((await w.guardRow(h))?.["pw_disabled"]).toBe(true);
    const recs = await w.k.db.pool.query("select 1 from audit_records where action = 'account.password_disable' and refs::text like $1", [`%${h}%`]);
    expect(recs.rowCount).toBe(1);
    await w.boot({ throttle: NO_WAIT });
  });

  it("the same with one byte of the sealed record changed: each correct-password attempt counts, the L-th disables with one account.password_disable record (TC-AUTH-030 e)", async () => {
    const name = uniq("flipped");
    const h = await w.mkUser(name);
    await w.boot({ throttle: { ...NO_WAIT, maxFailures: 3 } });
    await w.k.db.pool.query("update account_records set sealed = set_byte(sealed, 20, get_byte(sealed, 20) # 255) where person_handle = $1", [h]);
    for (let i = 1; i <= 3; i++) {
      expect((await w.browser(`10.9.1.${i}`).signin(name, PASSWORD)).statusCode, `attempt ${i}`).toBe(401);
      expect((await w.guardRow(h))?.["pw_failures"], `count after attempt ${i}`).toBe(i);
    }
    expect((await w.guardRow(h))?.["pw_disabled"]).toBe(true);
    const recs = await w.k.db.pool.query("select 1 from audit_records where action = 'account.password_disable' and refs::text like $1", [`%${h}%`]);
    expect(recs.rowCount).toBe(1);
    await w.boot({ throttle: NO_WAIT });
  });
});
