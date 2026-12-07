// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { randomUUID } from "node:crypto";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { Guard } from "../../src/accounts/guard.js";
import { EXIT } from "../../src/cli/audit.js";
import { parseReenableArgs, ReenableUsage, runReenable } from "../../src/cli/reenable.js";
import { runtimeConfig } from "../../src/db/roles.js";
import { startAuditForTest, type AuditHarness } from "../helpers/audit.js";
import { startKeyed, type Keyed } from "../helpers/keys.js";
import { AccountRecordStore } from "../../src/accounts/store.js";
import { createTestAccount, hashOf } from "../helpers/accounts.js";

const uniq = (p: string): string => `${p}-${randomUUID().slice(0, 8)}`;
const WAITS = [30, 60, 3600];

// `witan reenable --user <name>` (BP-26 Task 14): REQ-SEC-062 items 3 and 4, REQ-SEC-016, REQ-SEC-067, REQ-AUD-013. TC-AUTH-030 (c) tail, (g) operator
// parts and (j) run through this command.
describe("witan reenable (BP-26 Task 14)", () => {
  let k: Keyed;
  let h: AuditHarness;

  beforeAll(async () => {
    k = await startKeyed();
    h = await startAuditForTest(k);
  });
  afterAll(async () => {
    await h.stop();
    await k.stop();
  });
  const pool = () => k.db.pool;

  /** An account, optionally with its password sign-in disabled and other counters in a state the command must not touch. */
  async function account(over: { disabled?: boolean; admin?: boolean; name?: string } = {}) {
    const name = over.name ?? uniq("op");
    const handle = await createTestAccount({ pool: pool(), ring: k.ring, keys: k.keys, clock: k.clock }, { name, password: "unchanged", isAdmin: over.admin ?? false });
    if (over.disabled) {
      await pool().query(
        `insert into account_guard (subject, kind, window_started, pw_failures, pw_wait_until, pw_disabled, pw_longest_wait, pw_cap_reservation, pw_cap_at,
                                    factor_failures, factor_wait_until, totp_disabled, totp_last_step, assertion_failures)
         values ($1, 'person', now(), 6, now() + interval '1 hour', true, false, gen_random_uuid(), now(), 2, now() + interval '30 seconds', true, '12345', 1)`,
        [handle],
      );
    }
    return { name, handle };
  }
  const guardRow = async (handle: string) => (await pool().query("select * from account_guard where subject = $1", [handle])).rows[0];
  const factorColumns = (row: Record<string, unknown>) =>
    Object.fromEntries(Object.entries(row).filter(([key]) => key.startsWith("factor_") || key.startsWith("totp_") || key.startsWith("assertion_")));
  const run = async (args: string[], cfg = k.db.cfg) => {
    const out: string[] = [];
    const err: string[] = [];
    const code = await runReenable(args, { cfg, clock: k.clock, out: (m) => out.push(m), err: (m) => err.push(m) });
    return { code, out: out.join("\n"), err: err.join("\n") };
  };
  /** A digest of every table the command may not touch, and of the ones it may, apart from what it writes. */
  const untouched = ["account_guard", "notices", "audit_records", "integrity_alerts", "pgmigrations"];
  async function snapshot(): Promise<Record<string, string>> {
    const tables = (await pool().query<{ tablename: string }>("select tablename from pg_tables where schemaname = 'public' order by 1")).rows.map((r) => r.tablename);
    const out: Record<string, string> = {};
    for (const t of tables) {
      if (untouched.includes(t)) continue;
      out[t] = (await pool().query<{ d: string }>(`select md5(coalesce(string_agg(x::text, '|' order by x::text), '')) as d from "${t}" x`)).rows[0]?.d ?? "";
    }
    return out;
  }
  const reenableRecords = async (handle: string) => (await pool().query("select actor_kind, actor, attrs, detail from audit_records where action = 'account.password_reenable' and refs::text like $1", [`%${handle}%`])).rows;

  it("clears the disable and the cap reservation, restarts the count, keeps the longest wait until the next success, and changes nothing else (TC-AUTH-030 c, g, j)", async () => {
    const admin = await account({ admin: true });
    const erin = await account({ disabled: true });
    const before = { tables: await snapshot(), factors: factorColumns(await guardRow(erin.handle)) };
    const r = await run(["--user", erin.name]);
    expect(r.code).toBe(EXIT.ok);
    expect(r.out).toContain("re-enabled");
    expect(r.out).toMatch(/no out-of-band channel/i);
    const g = await guardRow(erin.handle);
    expect(g).toMatchObject({ pw_disabled: false, pw_failures: 0, pw_wait_until: null, pw_cap_reservation: null, pw_cap_at: null, pw_longest_wait: true });
    // The factor counter, the TOTP state and the assertion counter are exactly as they were (Kai PN4); every other table is byte for byte the same.
    expect(factorColumns(g)).toEqual(before.factors);
    expect(await snapshot()).toEqual(before.tables);
    expect(await hashOf(new AccountRecordStore({ pool: pool(), keys: k.keys, ring: k.ring, clock: k.clock, report: async () => undefined }), erin.handle)).toBe("h:unchanged");
    // One audit record, naming the account by handle, the actor as the local operator with no operating system user, no attribute, no reason.
    const recs = await reenableRecords(erin.handle);
    expect(recs).toHaveLength(1);
    expect(recs[0]).toMatchObject({ actor_kind: "local_operator", actor: "", attrs: {} });
    // The holder and every admin are told at the next sign-in, as the local operator; nobody else.
    const notices = (await pool().query("select person_handle, actor_role from notices where subject_handle = $1 and kind = 'password_reenabled' order by person_handle", [erin.handle])).rows;
    const admins = (await pool().query<{ person_handle: string }>("select p.person_handle from users u join persons p on p.id = u.person_id where u.is_admin and u.status = 'active'")).rows.map((x) => x.person_handle);
    expect(notices.map((n) => n.person_handle).sort()).toEqual([...new Set([erin.handle, ...admins])].sort());
    expect(admins).toContain(admin.handle);
    expect(notices.every((n) => n.actor_role === "local_operator")).toBe(true);
  });

  // Final review S10 (Remy N1, Kai N1): the name is matched as the sign-in form matches it.
  it("matches the name through the one key form, as the sign-in does: another case, a decomposed form and a trailing space name the account, another name does not (REQ-PRIN-027)", async () => {
    const stem = uniq("Adm");
    const composed = `Jos\u00e9-${stem}`;
    const erin = await account({ disabled: true, name: composed });
    const other = await account({ disabled: true, name: uniq("someone-else") });
    // A name that leads to no entry names no account, and nothing changes.
    const none = await run(["--user", `Jose-${stem}`]);
    expect(none.code).toBe(EXIT.failed);
    expect(none.err).toMatch(/no account has that name/);
    expect((await guardRow(erin.handle)).pw_disabled).toBe(true);
    // The decomposed form with a trailing space and another case is the same account at the sign-in (TC-AUTH-049 a), and so here.
    const r = await run(["--user", `Jose\u0301-${stem.toUpperCase()} `]);
    expect(r.code).toBe(EXIT.ok);
    expect((await guardRow(erin.handle)).pw_disabled).toBe(false);
    expect((await guardRow(other.handle)).pw_disabled).toBe(true);
  });

  it("the password signs in again, with every wait at the longest until the next success (TC-AUTH-030 j)", async () => {
    const erin = await account({ disabled: true });
    const g = new Guard({ pool: k.db.app, clock: k.clock, keys: k.keys, throttle: { waitsSeconds: WAITS, maxFailures: 6, sourceFailureLimit: 1000, counterWindowSeconds: 86_400, trustedProxies: [] }, audit: h.audit });
    const subject = { kind: "person" as const, key: erin.handle };
    expect((await g.reservePassword(subject, "src-a")).ok).toBe(false); // disabled
    expect((await run(["--user", erin.name])).code).toBe(EXIT.ok);
    const first = await g.reservePassword(subject, "src-a");
    expect(first.ok).toBe(true);
    if (!first.ok) return;
    // The first failure after the re-enable waits the longest wait, not the first one.
    const waitUntil = (await guardRow(erin.handle)).pw_wait_until as Date;
    expect(Math.round((waitUntil.getTime() - k.clock.now().getTime()) / 1000)).toBe(WAITS.at(-1));
    await g.passwordSucceeded(first);
    await g.signinCompleted(subject);
    expect((await guardRow(erin.handle)).pw_longest_wait).toBe(false);
  });

  it("refuses an unknown account and an account whose password sign-in is not disabled, and writes nothing", async () => {
    const fine = await account();
    const before = { tables: await snapshot(), records: (await pool().query("select count(*)::int as n from audit_records")).rows[0].n, notices: (await pool().query("select count(*)::int as n from notices")).rows[0].n };
    for (const name of [uniq("nobody"), fine.name]) {
      const r = await run(["--user", name]);
      expect(r.code, name).toBe(EXIT.failed);
      expect(r.err).not.toBe("");
    }
    expect(await snapshot()).toEqual(before.tables);
    expect((await pool().query("select count(*)::int as n from audit_records")).rows[0].n).toBe(before.records);
    expect((await pool().query("select count(*)::int as n from notices")).rows[0].n).toBe(before.notices);
    expect(await guardRow(fine.handle)).toBeUndefined();
  });

  it("does exactly one thing: it has no option for a password, a reason, a role or anything else, and reads nothing from standard input", () => {
    expect(parseReenableArgs(["--user", "erin"])).toEqual({ user: "erin" });
    for (const bad of [[], ["--user"], ["erin"], ["--user", "erin", "--reason", "forgot"], ["--user", "erin", "--password", "x"], ["--user", "erin", "extra"], ["--user", "a", "--user", "b"], ["--user", ""], ["--all"]]) {
      expect(() => parseReenableArgs(bad), JSON.stringify(bad)).toThrow(ReenableUsage);
    }
  });

  it("a usage error exits 64 and touches nothing", async () => {
    const erin = await account({ disabled: true });
    const before = await guardRow(erin.handle);
    const r = await run(["--user", erin.name, "--reason", "locked out"]);
    expect(r.code).toBe(EXIT.usage);
    expect(await guardRow(erin.handle)).toEqual(before);
    expect(await reenableRecords(erin.handle)).toHaveLength(0);
  });

  it("refuses when the key file or the keyring cannot be used: no action without its record (Cass PN10)", async () => {
    const erin = await account({ disabled: true });
    const before = await guardRow(erin.handle);
    const noKey = await run(["--user", erin.name], { ...k.db.cfg, kekFile: "/nonexistent/witan-kek" });
    expect(noKey.code).toBe(EXIT.failed);
    const noRing = await run(["--user", erin.name], { ...k.db.cfg, keyringDatabaseUrl: "postgres://nobody:x@127.0.0.1:1/none" });
    expect(noRing.code).toBe(EXIT.failed);
    expect(await guardRow(erin.handle)).toEqual(before);
    expect(await reenableRecords(erin.handle)).toHaveLength(0);
    expect((await pool().query("select count(*)::int as n from notices where subject_handle = $1", [erin.handle])).rows[0].n).toBe(0);
  });

  it("refuses to run with the serving role's credentials: it is a command of the host's operator, with the owner's database login", async () => {
    const erin = await account({ disabled: true });
    const before = await guardRow(erin.handle);
    const serving = runtimeConfig(k.db.cfg);
    const r = await run(["--user", erin.name], { ...k.db.cfg, databaseUrl: serving.databaseUrl, keyringDatabaseUrl: serving.keyringDatabaseUrl });
    expect(r.code).toBe(EXIT.failed);
    expect(await guardRow(erin.handle)).toEqual(before);
  });
});
