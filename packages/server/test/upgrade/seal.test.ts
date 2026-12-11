// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The one-time upgrade of an earlier release's directory, gate and seal phase (BP-33 Task 11): REQ-CRYPT-129 items 1 to 6, 10, 12, REQ-CRYPT-120 item 4,
// REQ-CRYPT-044 and 072. TC-CRYPT-035 (a), (c), (d), (f) at server level. The cutover and the marker are Task 12 (`cutover.test.ts`).
import { afterEach, describe, expect, it } from "vitest";
import { AccountRecordStore } from "../../src/accounts/store.js";
import { keyForm } from "../../src/accounts/name.js";
import { StartupRefusal, unlockKeys, type KeyService } from "../../src/crypto/key-service.js";
import { runMigrations } from "../../src/db/migrate.js";
import { provisionAppRole } from "../../src/db/roles.js";
import { openGroupNames } from "../../src/items/sealing.js";
import { createKeyringOwner } from "../../src/keyring/store.js";
import { checkBeforeMigrations, directoryGate } from "../../src/upgrade/gate.js";
import { UpgradeRefusal } from "../../src/upgrade/plan.js";
import { startLegacy2b, type Legacy2b, type LegacyAccount } from "../helpers/legacy-2b.js";

const logs: string[] = [];
const log = (m: string) => logs.push(m);

describe("the upgrade of an earlier release's directory: gate and seal phase", () => {
  let l: Legacy2b | undefined;
  afterEach(async () => {
    await l?.stop();
    l = undefined;
    logs.length = 0;
  });

  const unlock = (x: Legacy2b) => unlockKeys(x.cfg, x.clock, { log });
  /** What the server does before the gate: the checks that write nothing, the migrations, the key unlock. */
  async function prepare(x: Legacy2b): Promise<KeyService> {
    await checkBeforeMigrations({ cfg: x.cfg, clock: x.clock, log, unlock: () => unlock(x) });
    await runMigrations(x.cfg);
    await provisionAppRole(x.cfg);
    return unlock(x);
  }
  async function store(x: Legacy2b, keys: KeyService) {
    const ring = await createKeyringOwner(x.cfg);
    return { ring, store: new AccountRecordStore({ pool: x.owner, keys, ring, clock: x.clock, report: async () => undefined }) };
  }
  const base: LegacyAccount[] = [
    { name: "ana", password: "one long passphrase here", admin: true, totp: { secret: "S".repeat(32) } },
    { name: "Jose\u0301", password: "two" },
    { name: "held", password: "three", totp: { secret: "T".repeat(32), holdEndsAt: "2099-01-01T00:00:00.000Z" }, holdEventAt: "2026-12-05T00:00:00.000Z" },
    { name: "norecord", password: "four", noRecord: true },
    { name: "off", password: "five", disabled: true },
  ];

  it("seals every account and group, keeps the plaintext, and carries one action ID on every key log entry (TC-CRYPT-035 a)", async () => {
    l = await startLegacy2b({ accounts: base, groups: [{ name: "Finance", members: ["ana"] }, { name: "Mgmt", members: ["ana", "off"] }] });
    const keys = await prepare(l);
    const res = await directoryGate({ cfg: l.cfg, clock: l.clock, log, keys, sealOnly: true });
    expect(res.sealed).toMatchObject({ accounts: 5, groups: 2 });
    const { ring, store: s } = await store(l, keys);
    for (const a of base) {
      const handle = l.handles.get(a.name) as string;
      const opened = await s.openRecord(handle as never);
      if (opened.kind !== "ok") throw new Error(`${a.name}: ${opened.kind}`);
      const r = opened.record;
      expect(r.name).toBe(a.name.normalize("NFC"));
      expect(r.passwordHash).toBe(`h:${a.password}`);
      expect(r.passwordLong).toBe(false);
      expect(r.passwordEpoch).toBe(1);
      expect(r.firstBindingAt).toBeNull();
      expect(await ring.findLookupEntry(keys.builtinNameMac(keyForm(a.name)))).toBe(handle);
    }
    // The hold of a factor starts both holds, and the hold event is kept (Cass I3).
    const held = (await s.openRecord(l.handles.get("held") as never)) as { kind: "ok"; record: { totp: { holdEndsAt?: string; passwordHoldEndsAt?: string }; holdEventAt: string | null } };
    expect(held.record.totp.holdEndsAt).toBe("2099-01-01T00:00:00.000Z");
    expect(held.record.totp.passwordHoldEndsAt).toBe("2099-01-01T00:00:00.000Z");
    expect(held.record.holdEventAt).toBe("2026-12-05T00:00:00.000Z");
    // Groups: sealed names open to the plaintext, which is still there.
    const names = await openGroupNames(keys, l.owner, "all");
    expect([...names.values()].sort()).toEqual(["Finance", "Mgmt"]);
    expect((await l.owner.query("select count(*)::int as n from users where username <> ''")).rows[0].n).toBe(5);
    // One action ID, in the progress row and on every key log entry the upgrade wrote.
    const row = (await l.owner.query("select action_id as id, step, accounts, groups from directory_upgrade")).rows[0];
    expect(row).toMatchObject({ step: "sealed", accounts: 5, groups: 2 });
    const entries = (await l.ringPool.query("select action_id as id from key_log where trigger = 'upgrade'")).rows;
    expect(entries.length).toBeGreaterThan(0);
    expect(new Set(entries.map((e) => e.id))).toEqual(new Set([row.id]));
    expect(logs.join("\n")).not.toMatch(/ana|Finance|Mgmt|h:/);
    await ring.close();
  });

  it("stops after k accounts and a second start completes with the same action ID, sealing no account twice (TC-CRYPT-035 c)", async () => {
    l = await startLegacy2b({ accounts: base });
    const keys = await prepare(l);
    await expect(
      directoryGate({
        cfg: l.cfg,
        clock: l.clock,
        log,
        keys,
        afterAccount: (n) => {
          if (n === 2) throw new Error("stop");
        },
      }),
    ).rejects.toThrow("stop");
    const first = (await l.owner.query("select action_id as id, accounts from directory_upgrade")).rows[0];
    expect(first.accounts).toBe(2);
    const gens = async () => (await l!.owner.query("select person_handle, generation from account_records order by person_handle")).rows.map((r) => `${r.person_handle}:${r.generation}`);
    await directoryGate({ cfg: l.cfg, clock: l.clock, log, keys, sealOnly: true });
    const second = (await l.owner.query("select action_id as id, step, accounts from directory_upgrade")).rows[0];
    expect(second).toMatchObject({ id: first.id, step: "sealed", accounts: 5 });
    // Every record is at generation 4 (one seal on top of the earlier release's 3): no account was sealed twice at different generations.
    const done = await gens();
    // The account that had no row starts its record at generation 1.
    const empty = l.handles.get("norecord") as string;
    expect(new Set(done.filter((g) => !g.startsWith(`${empty}:`)).map((g) => g.split(":")[1]))).toEqual(new Set(["4"]));
    expect(done).toContain(`${empty}:1`);
    const ids = (await l.ringPool.query("select distinct action_id as id from key_log where trigger = 'upgrade'")).rows;
    expect(ids).toEqual([{ id: first.id }]);
    // Run it a third time: nothing changes.
    await directoryGate({ cfg: l.cfg, clock: l.clock, log, keys, sealOnly: true });
    expect(await gens()).toEqual(done);
  });

  it("refuses two names with one key form before any write, naming handles only, and leaves both stores as they were (TC-CRYPT-035 d)", async () => {
    const names = ["jos\u00e9", "Jose\u0301", "Stra\u00dfe", "strasse"];
    l = await startLegacy2b({ accounts: [...names.map((n) => ({ name: n, password: "x" })), { name: "other", password: "v" }] });
    const before = await l.dump();
    const err = await checkBeforeMigrations({ cfg: l.cfg, clock: l.clock, log, unlock: () => unlock(l as Legacy2b) }).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(UpgradeRefusal);
    const message = (err as Error).message;
    for (const n of names) expect(message.toLowerCase()).not.toContain(n.toLowerCase());
    for (const n of names) expect(message).toContain(l.handles.get(n) as string);
    // One way out, with the owner's statement keyed by handle, and the start again (item 21).
    expect(message).toContain("UPDATE users SET username = '<new name>' WHERE person_id = (SELECT id FROM persons WHERE person_handle = '<handle>')");
    expect(message).toContain("start this release again");
    expect(await l.dump()).toBe(before);
    expect((await l.owner.query("select to_regclass('public.directory_upgrade') as t")).rows[0].t).toBeNull(); // no 2c migration ran
  });

  it("refuses an account record that does not open, with its handle and a restore as the way back, one integrity alert, and never makes an empty record of it (Cass B1; TC-CRYPT-035 i)", async () => {
    l = await startLegacy2b({ accounts: base });
    const target = l.handles.get("ana") as string;
    const other = l.handles.get("Jose\u0301") as string;
    // Corrupted bytes, a swapped row and a missing person key each refuse the same way.
    for (const damage of ["corrupt", "swap", "key"] as const) {
      const row = (await l.owner.query("select sealed from account_records where person_handle = $1", [target])).rows[0].sealed as Buffer;
      const otherRow = (await l.owner.query("select sealed from account_records where person_handle = $1", [other])).rows[0].sealed as Buffer;
      if (damage === "corrupt") await l.owner.query("update account_records set sealed = $2 where person_handle = $1", [target, Buffer.concat([row.subarray(0, row.length - 1), Buffer.from([row[row.length - 1]! ^ 1])])]);
      if (damage === "swap") await l.owner.query("update account_records set sealed = $2 where person_handle = $1", [target, otherRow]);
      if (damage === "key") await l.ringPool.query("delete from person_keys where person_handle = $1", [target]);
      const alerts = async (): Promise<number> => (await (l as Legacy2b).owner.query("select coalesce(sum(occurrences), 0)::int as n from integrity_alerts")).rows[0].n as number;
      const alertsBefore = await alerts();
      const err = await checkBeforeMigrations({ cfg: l.cfg, clock: l.clock, log, unlock: () => unlock(l as Legacy2b) }).catch((e: unknown) => e);
      expect(err, damage).toBeInstanceOf(UpgradeRefusal);
      // The check runs on the earlier release's alert table, before any migration of this release: it raises one alert there (REQ-CRYPT-129 items 3 and 5).
      expect((await alerts()) - alertsBefore, `${damage}: one integrity alert`).toBe(1);
      expect((err as Error).message).toContain(target);
      expect((err as Error).message).toContain("restore");
      expect((err as Error).message).not.toContain("ana ");
      expect((await l.owner.query("select count(*)::int as n from account_records where person_handle = $1", [target])).rows[0].n).toBe(1);
      expect((await l.owner.query("select to_regclass('public.directory_upgrade') as t")).rows[0].t).toBeNull();
      // Put the row back for the next kind of damage.
      await l.owner.query("update account_records set sealed = $2 where person_handle = $1", [target, row]);
      if (damage === "key") break;
    }
    // The migration keeps the alerts and maps them to an alert about a person record (REQ-CRYPT-130 item 1; 0065).
    await runMigrations(l.cfg);
    const kinds = (await l.owner.query("select distinct kind, subject_type from integrity_alerts")).rows as { kind: string; subject_type: string }[];
    expect(kinds).toContainEqual({ kind: "person_record", subject_type: "person" });
  });

  it("a resumed upgrade refuses an account whose sealed row was removed after its floor was raised, and seals nothing for it (Sol S1)", async () => {
    l = await startLegacy2b({ accounts: base });
    const keys = await prepare(l);
    await directoryGate({ cfg: l.cfg, clock: l.clock, log, keys, sealOnly: true });
    const h = l.handles.get("norecord") as string;
    expect((await l.owner.query("select generation from account_records where person_handle = $1", [h])).rows[0].generation).toBe("1");
    // An item-store writer removes the sealed row and puts another hash in its place; the run stopped before the cutover.
    await l.owner.query("delete from account_records where person_handle = $1", [h]);
    await l.owner.query("update users set password_hash = 'h:replaced' where person_id = (select id from persons where person_handle = $1)", [h]);
    const err = await directoryGate({ cfg: l.cfg, clock: l.clock, log, keys, sealOnly: true }).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(UpgradeRefusal);
    expect((err as Error).message).toContain(h);
    expect((err as Error).message).toContain("restore");
    expect((await l.owner.query("select count(*)::int as n from account_records where person_handle = $1", [h])).rows[0].n, "no record was made").toBe(0);
  });

  it("starts an empty record for an account with no row, and refuses while the key file is missing, writing nothing (TC-CRYPT-035 f)", async () => {
    l = await startLegacy2b({ accounts: base });
    l.kf.remove();
    const before = await l.dump();
    const err = await checkBeforeMigrations({ cfg: l.cfg, clock: l.clock, log, unlock: () => unlock(l as Legacy2b) }).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(StartupRefusal);
    expect((err as Error).message).toMatch(/key/i);
    expect(await l.dump()).toBe(before);
    l.kf.restore();
    const keys = await prepare(l);
    await directoryGate({ cfg: l.cfg, clock: l.clock, log, keys });
    expect((await l.owner.query("select count(*)::int as n from account_records where person_handle = $1", [l.handles.get("norecord")])).rows[0].n).toBe(1);
  });

  it("a record that is already format 2 with another name is never changed: the phase stops with a refusal", async () => {
    l = await startLegacy2b({ accounts: base });
    const keys = await prepare(l);
    await directoryGate({ cfg: l.cfg, clock: l.clock, log, keys, sealOnly: true });
    // Another name in the plaintext now: the sealed record disagrees.
    await l.owner.query("update users set username = 'changed' where person_id = (select id from persons where person_handle = $1)", [l.handles.get("ana")]);
    const err = await directoryGate({ cfg: l.cfg, clock: l.clock, log, keys, sealOnly: true }).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(UpgradeRefusal);
    expect((err as Error).message).toContain(l.handles.get("ana") as string);
    expect((err as Error).message).not.toContain("changed");
    const { store: s, ring } = await store(l, keys);
    const opened = await s.openRecord(l.handles.get("ana") as never);
    expect(opened.kind === "ok" && opened.record.name).toBe("ana");
    await ring.close();
  });

  it("two servers started together: one upgrades, the other waits or refuses, and the result is one set of records", async () => {
    l = await startLegacy2b({ accounts: base });
    const keys = await prepare(l);
    const results = await Promise.allSettled([directoryGate({ cfg: l.cfg, clock: l.clock, log, keys }), directoryGate({ cfg: l.cfg, clock: l.clock, log, keys })]);
    expect(results.some((r) => r.status === "fulfilled")).toBe(true);
    for (const r of results) if (r.status === "rejected") expect((r.reason as Error).message).toContain("Another start is upgrading");
    expect((await l.owner.query("select count(*)::int as n from account_records")).rows[0].n).toBe(5);
    expect((await l.ringPool.query("select count(*)::int as n from builtin_lookup")).rows[0].n).toBe(5);
    expect((await l.owner.query("select count(*)::int as n from directory_upgrade")).rows[0].n).toBe(1);
  });
});
