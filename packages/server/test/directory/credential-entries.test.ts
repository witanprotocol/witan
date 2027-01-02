// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The start-time step that adds the `builtin-cred` entries of passkeys bound before passkey sign-in (slice 2d Task 3; REQ-CRYPT-111 item 2, "Credentials
// bound before passkey sign-in"; REQ-CRYPT-129; REQ-CRYPT-070). A credential bound before 2d is simulated by a normal binding whose entry is then deleted
// with the keyring owner's SQL; nothing in the server can bind without one.
import { randomUUID } from "node:crypto";
import pg from "pg";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { surviveLostConnections } from "../../src/db/lost-connection.js";
import { credentialMac } from "../../src/accounts/credential-mac.js";
import { AccountRecordStore } from "../../src/accounts/store.js";
import { newFactorRef } from "../../src/audit/index.js";
import { KeyServiceUnavailable, type KeyService } from "../../src/crypto/key-service.js";
import { backfillCredentialEntries, type CredentialBackfillDeps } from "../../src/directory/credential-entries.js";
import type { PersonHandle } from "../../src/directory/types.js";
import { settleAllAlerts } from "../../src/alerts/raise.js";
import { makeIntegrityReporter } from "../../src/items/integrity.js";
import { createKeyringOwner, type KeyringOwner } from "../../src/keyring/store.js";
import { directoryGate } from "../../src/upgrade/gate.js";
import { UpgradeRefusal } from "../../src/upgrade/plan.js";
import { SoftAuthenticator } from "../helpers/authenticator.js";
import { passkeySignin, startFactorWorld, type FactorWorld } from "../helpers/factors.js";

const uniq = (p: string): string => `${p}-${randomUUID().slice(0, 8)}`;

describe("builtin-cred entries for passkeys bound before passkey sign-in (slice 2d Task 3)", () => {
  let w: FactorWorld;
  let owner: KeyringOwner;
  /** The keyring as its owner, for what no store method does: deleting entries and the readiness record. */
  let kr: pg.Pool;
  let logs: string[];

  const mac = (id: string): Buffer => credentialMac(w.k.keys, id);
  const entryOf = (id: string): Promise<string | null> => w.ring.findLookupEntry(mac(id));
  const alerts = async (): Promise<number> =>
    Number((await settleAllAlerts(), await w.k.db.pool.query<{ n: string }>("select coalesce(sum(occurrences), 0) as n from integrity_alerts where kind = 'person_record'")).rows[0]?.n);
  const ready = (): Promise<boolean> => owner.credentialEntriesReady();
  const credentialsOf = async (h: PersonHandle): Promise<Array<{ ref: string; credentialId: string }>> => {
    const r = await w.store.openRecord(h);
    if (r.kind !== "ok") throw new Error(`record ${r.kind}`);
    return r.record.passkeys.map((p) => ({ ref: p.ref, credentialId: p.credentialId }));
  };
  /** A user with `n` passkeys, bound as 2c bound them: no entry for the credentials. */
  const preTwoD = async (n = 1): Promise<{ h: PersonHandle; ids: string[]; auths: SoftAuthenticator[] }> => {
    const h = await w.mkUser(uniq("pre"));
    const auths: SoftAuthenticator[] = [];
    for (let i = 0; i < n; i++) {
      const a = new SoftAuthenticator();
      auths.push(a);
      await w.bindPasskey(h, a, `key ${String(i)}`);
    }
    const ids = (await credentialsOf(h)).map((c) => c.credentialId);
    for (const id of ids) await kr.query("delete from builtin_lookup where mac = $1", [mac(id)]);
    return { h, ids, auths };
  };
  /** Seals a credential into a second record, as only a tampered or restored store could hold it: the entry is pointed at it for the change, then put back. */
  const alsoHeldBy = async (h: PersonHandle, credentialId: string): Promise<void> => {
    const before = await entryOf(credentialId);
    await kr.query("delete from builtin_lookup where mac = $1", [mac(credentialId)]);
    await w.ring.insertLookupEntry(mac(credentialId), h);
    const r = await w.store.changeRecord(h, (rec) => {
      rec.passkeys.push({ ref: newFactorRef(), credentialId, publicKey: "AA", alg: -7, backupEligible: false, name: "copy", addedAt: w.clock.now().toISOString() });
    });
    if (r.kind !== "ok") throw new Error(`could not seal: ${r.kind}`);
    await kr.query("delete from builtin_lookup where mac = $1", [mac(credentialId)]);
    if (before !== null) await w.ring.insertLookupEntry(mac(credentialId), before);
  };
  /** Takes the copy back out, so the next case's run does not meet the two records again. */
  const dropCopy = async (h: PersonHandle): Promise<void> => {
    const r = await w.store.changeRecord(h, (rec) => {
      rec.passkeys = rec.passkeys.filter((p) => p.name !== "copy");
    });
    if (r.kind !== "ok") throw new Error(`could not drop: ${r.kind}`);
  };
  const deps = (over: Partial<CredentialBackfillDeps> = {}): CredentialBackfillDeps => {
    const report = makeIntegrityReporter({ pool: w.k.db.pool, ring: owner, clock: w.clock });
    return {
      owner: w.k.db.pool,
      ring: owner,
      keys: w.k.keys,
      store: new AccountRecordStore({ pool: w.k.db.pool, keys: w.k.keys, ring: owner, clock: w.clock, report, log: (m) => logs.push(m) }),
      report,
      log: (m) => logs.push(m),
      ...over,
    };
  };

  beforeAll(async () => {
    w = await startFactorWorld();
    owner = await createKeyringOwner(w.k.db.cfg);
    kr = new pg.Pool({ connectionString: w.k.db.cfg.keyringDatabaseUrl, max: 2 });
    surviveLostConnections(kr);
  }, 120_000);
  afterAll(async () => {
    await kr.end();
    await owner.close();
    await w.stop();
  });
  beforeEach(async () => {
    logs = [];
    // Each case starts from a store the step has not run on, with no alert raised.
    await kr.query("delete from credential_entries_ready");
    await w.k.db.pool.query("delete from integrity_alerts");
  });
  afterEach(() => vi.restoreAllMocks());

  it("the start adds the entry of every credential bound before 2d and marks the step complete, through the directory gate", async () => {
    const accounts = [await preTwoD(1), await preTwoD(2), await preTwoD(1)];
    for (const a of accounts) for (const id of a.ids) expect(await entryOf(id)).toBeNull();
    expect(await ready()).toBe(false);
    await directoryGate({ cfg: w.k.db.cfg, clock: w.clock, log: (m) => logs.push(m), keys: w.k.keys });
    for (const a of accounts) for (const id of a.ids) expect(await entryOf(id)).toBe(a.h);
    expect(await ready()).toBe(true);
    expect(await alerts()).toBe(0);
    // Each of them now signs in with a passkey and no name: a sign-in, not only a count of entries (Cass I4).
    for (const [i, a] of accounts.entries()) {
      const r = await w.store.openRecord(a.h);
      if (r.kind !== "ok" || !r.record.webauthnUserId) throw new Error("no user id");
      for (const [j, auth] of a.auths.entries()) {
        const b = w.browser(`10.73.${String(i)}.${String(j)}`);
        const res = await passkeySignin(b, auth, r.record.webauthnUserId);
        expect(res.statusCode, `account ${String(i)} passkey ${String(j)}`).toBe(200);
        expect(b.session()).toBeDefined();
      }
    }
  });

  it("a second start opens no record", async () => {
    await preTwoD(1);
    await backfillCredentialEntries(deps());
    const d = deps();
    const open = vi.spyOn(d.store, "openRecord");
    expect(await backfillCredentialEntries(d)).toEqual({ added: 0, unreadable: 0, shared: 0, elsewhere: 0 });
    expect(open).not.toHaveBeenCalled();
  });

  it("a record that fails to open is skipped with one alert, and the step is still marked complete", async () => {
    const bad = await preTwoD(1);
    const good = await preTwoD(1);
    await w.k.db.pool.query("update account_records set sealed = set_byte(sealed, length(sealed) - 1, get_byte(sealed, length(sealed) - 1) # 1) where person_handle = $1", [bad.h]);
    const out = await backfillCredentialEntries(deps());
    expect(out.unreadable).toBe(1);
    expect(await alerts()).toBe(1);
    expect(await entryOf(bad.ids[0] as string)).toBeNull();
    expect(await entryOf(good.ids[0] as string)).toBe(good.h);
    expect(await ready()).toBe(true);
    // The other cases count their own alerts: this record stays out of their runs.
    await w.k.db.pool.query("update account_records set sealed = set_byte(sealed, length(sealed) - 1, get_byte(sealed, length(sealed) - 1) # 1) where person_handle = $1", [bad.h]);
  });

  it("an entry that points at another handle whose record also holds the credential is left as it is, with one alert", async () => {
    const a = await preTwoD(1);
    const id = a.ids[0] as string;
    const b = await w.mkUser(uniq("other"));
    await alsoHeldBy(b, id);
    await w.ring.insertLookupEntry(mac(id), b);
    const out = await backfillCredentialEntries(deps());
    expect(out.shared).toBe(1);
    expect(await entryOf(id)).toBe(b);
    expect(await alerts()).toBe(1);
    await dropCopy(b);
  });

  it("an entry that points at another handle whose record does not hold the credential is left as it is, with no alert (a stale entry)", async () => {
    const a = await preTwoD(1);
    const id = a.ids[0] as string;
    const c = await w.mkUser(uniq("stale"));
    await w.ring.insertLookupEntry(mac(id), c);
    const out = await backfillCredentialEntries(deps());
    expect(out.elsewhere).toBe(1);
    expect(await entryOf(id)).toBe(c);
    expect(await alerts()).toBe(0);
    expect(await ready()).toBe(true);
  });

  it("one credential ID held by two records gets no entry and one alert, whatever the order of the records", async () => {
    for (const otherFirst of [true, false]) {
      await kr.query("delete from credential_entries_ready");
      await w.k.db.pool.query("delete from integrity_alerts");
      // Two accounts in handle order; the copy goes to the one that sorts first or last, so the step meets the two records in both orders.
      const pair = [await w.mkUser(uniq("twin")), await w.mkUser(uniq("twin"))].sort();
      const [h, y] = (otherFirst ? [pair[1], pair[0]] : [pair[0], pair[1]]) as [PersonHandle, PersonHandle];
      await w.bindPasskey(h, new SoftAuthenticator());
      const id = (await credentialsOf(h))[0]?.credentialId as string;
      await kr.query("delete from builtin_lookup where mac = $1", [mac(id)]);
      expect(y < h).toBe(otherFirst);
      await alsoHeldBy(y, id);
      const out = await backfillCredentialEntries(deps());
      expect(out.shared, `other first: ${String(otherFirst)}`).toBe(1);
      expect(await entryOf(id)).toBeNull();
      expect(await alerts()).toBe(1);
      await dropCopy(y);
    }
  });

  it("a credential whose passkey_state row is missing gets one, with counter 0; an existing row keeps its counter", async () => {
    const a = await preTwoD(2);
    const [gone, kept] = await credentialsOf(a.h);
    await w.k.db.pool.query("delete from passkey_state where credential_ref = $1", [gone?.ref]);
    // The factor world's binding seals the record only; the route's binding also writes this row.
    await w.k.db.pool.query("insert into passkey_state (credential_ref, person_handle, sign_count) values ($1, $2, 41) on conflict (credential_ref) do update set sign_count = 41", [kept?.ref, a.h]);
    await backfillCredentialEntries(deps());
    const rows = new Map(
      (await w.k.db.pool.query<{ credential_ref: string; person_handle: string; sign_count: string }>("select credential_ref, person_handle, sign_count from passkey_state where person_handle = $1", [a.h])).rows.map((r) => [r.credential_ref, r]),
    );
    expect(rows.get(gone?.ref as string)).toMatchObject({ person_handle: a.h, sign_count: "0" });
    expect(rows.get(kept?.ref as string)?.sign_count).toBe("41");
  });

  it("with the key service down the step stops without the mark, and the start refuses naming the key service", async () => {
    const a = await preTwoD(1);
    const down = Object.assign(Object.create(w.k.keys) as KeyService, { serving: () => false });
    const err = await backfillCredentialEntries(deps({ keys: down })).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(UpgradeRefusal);
    expect((err as Error).message).toMatch(/key service is not serving/);
    expect(await ready()).toBe(false);
    expect(await entryOf(a.ids[0] as string)).toBeNull();
    // The same through the gate, with the test build's fault point: the gate does not return, so nothing listens.
    const fault = (): void => {
      throw new KeyServiceUnavailable();
    };
    await expect(directoryGate({ cfg: w.k.db.cfg, clock: w.clock, log: () => undefined, keys: w.k.keys, credentialBackfillFault: fault })).rejects.toThrow(/key service is not serving/);
    expect(await ready()).toBe(false);
  });

  it("50 accounts with two passkeys each finish within the test timeout, and no log line names a credential ID, a handle or a count per account", async () => {
    const all: Array<{ h: PersonHandle; ids: string[] }> = [];
    for (let i = 0; i < 50; i++) all.push(await preTwoD(2));
    const started = Date.now();
    const out = await backfillCredentialEntries(deps());
    expect(Date.now() - started).toBeLessThan(60_000);
    expect(out.added).toBeGreaterThanOrEqual(100);
    for (const a of all) for (const id of a.ids) expect(await entryOf(id)).toBe(a.h);
    const text = logs.join("\n");
    for (const a of all) {
      expect(text).not.toContain(a.h);
      for (const id of a.ids) expect(text).not.toContain(id);
    }
    // One line for the whole step, with the total only.
    expect(logs).toEqual([`witan: prepared ${String(out.added)} passkeys for passkey sign-in`]);
  }, 300_000);
});
