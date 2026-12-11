// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The factor reset core (plan Task 8, first commit; Kai R2-I1, REQ-SEC-076 item 3, REQ-SEC-079 item 3, REQ-CRYPT-111 items 10 and 11). Both callers run it:
// the admin reset (actor kind `person`) and the local operator command of BP-30 (actor kind `local_operator`). TC-AUTH-043 (h3) session part.
import { randomUUID } from "node:crypto";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { resetAccountFactors, ResetRefused, resetFactors } from "../../src/accounts/reset.js";
import { newRecord } from "../../src/accounts/record.js";
import { withAdminTransaction } from "../../src/admin/commit.js";
import { localOperatorActor, pageActor } from "../../src/audit/index.js";
import type { AuditActor } from "../../src/audit/actor.js";
import type { PersonHandle } from "../../src/directory/types.js";
import { credentialMac } from "../../src/accounts/credential-mac.js";
import { setTestPassword } from "../helpers/accounts.js";
import { SoftAuthenticator } from "../helpers/authenticator.js";
import { NO_WAIT, startFactorWorld, type FactorWorld } from "../helpers/factors.js";

const uniq = (p: string): string => `${p}${randomUUID().slice(0, 8)}`;
const HEX = (c: string): string => c.repeat(64);

describe("resetFactors (the sealed change)", () => {
  it("removes every factor, recovery code and pending enrolment, sets the hold event, and never touches the password fields", () => {
    const r = newRecord({ name: "carol", passwordHash: "h:pw", passwordLong: false }, 4);
    r.totp = { secret: "c2VjcmV0", passwordHoldEndsAt: "2026-01-01T00:00:00.000Z" };
    r.pendingTotp = { secret: "cGVuZGluZw", expiresAt: "2026-01-01T00:00:00.000Z" };
    r.recoveryHashes = [HEX("a"), HEX("b"), HEX("c")];
    r.firstBindingAt = "2025-12-01T00:00:00.000Z";
    r.webauthnUserId = "dXNlcmlk";
    const now = new Date("2026-12-09T10:00:00Z");
    expect(resetFactors(r, now)).toEqual({ factorsRemoved: 1, recoveryCodesRemoved: 3 });
    expect(r).toMatchObject({ totp: null, pendingTotp: null, passkeys: [], recoveryHashes: [], holdEventAt: now.toISOString() });
    expect(r).toMatchObject({ passwordHash: "h:pw", passwordLong: false, passwordEpoch: 1, webauthnUserId: "dXNlcmlk", firstBindingAt: "2025-12-01T00:00:00.000Z" });
  });

  it("refuses a record awaiting setup", () => {
    const r = newRecord({ name: "dora", setupCode: { hash: HEX("d"), expiresAt: "2026-12-12T00:00:00.000Z" } });
    expect(() => resetFactors(r, new Date())).toThrow(ResetRefused);
  });
});

describe("resetAccountFactors (the whole reset, on the caller's transaction)", () => {
  let w: FactorWorld;
  let admin: PersonHandle;

  beforeAll(async () => {
    w = await startFactorWorld();
    await w.boot({ throttle: NO_WAIT });
    admin = await w.mkUser(uniq("admin"), { admin: true });
  });
  afterAll(async () => {
    await w?.stop();
  });

  const pool = () => w.k.db.pool;
  const txDeps = () => ({ pool: w.k.db.app, audit: w.audit.audit, accounts: w.store });
  const resetDeps = () => ({ store: w.store, sessions: w.sessions, clock: w.clock });
  const open = async (h: PersonHandle) => {
    const o = await w.store.openRecord(h);
    if (o.kind !== "ok") throw new Error(o.kind);
    return o.record;
  };
  /** An account with a TOTP factor, a pending enrolment, two recovery codes, and one session of every kind: full, binding, recovery, an OAuth family. */
  const prepared = async () => {
    const h = await w.mkUser(uniq("carol"));
    await w.bindTotp(h);
    const r = await w.store.changeRecord(h, (rec) => {
      rec.recoveryHashes = [HEX("1"), HEX("2")];
      rec.pendingTotp = { secret: "cGVuZGluZw", expiresAt: new Date(w.clock.now().getTime() + 600_000).toISOString() };
    });
    if (r.kind !== "ok") throw new Error(r.kind);
    const full = await w.sessions.createPageSession(h, { factorKind: "totp", secondFactorAt: w.clock.now() });
    const binding = await w.sessions.createPageSession(h, { expiresAt: new Date(w.clock.now().getTime() + 600_000) });
    const recovery = await w.sessions.createPageSession(h, { kind: "recovery", expiresAt: new Date(w.clock.now().getTime() + 600_000) });
    const family = (
      await pool().query<{ id: string }>("insert into oauth_sessions (person_id, client_id, created_at, sid_hash, expires_at) select id, 'c', now(), $2, now() + interval '1 day' from persons where person_handle = $1 returning id",
        [h, randomUUID()],)
    ).rows[0]?.id;
    return { h, full, binding, recovery, family, before: await open(h) };
  };
  const familyRevoked = async (id: string | undefined): Promise<boolean> => (await pool().query<{ r: boolean }>("select revoked_at is not null as r from oauth_sessions where id = $1", [id])).rows[0]?.r === true;
  const lastRecord = async () =>
    (await pool().query<{ seq: string; action: string; actor_kind: string; attrs: Record<string, unknown>; counts: Record<string, unknown>; refs: unknown }>("select * from audit_records order by seq desc limit 1")).rows[0];

  const actorsOf = (): Array<[string, () => AuditActor, string]> => [
    ["person", () => pageActor({ handle: admin, kind: "full" }), "admin"],
    ["local_operator", () => localOperatorActor(), "local_operator"],
  ];

  for (const [kind, actorOf, role] of actorsOf()) {
    it(`${kind}: removes the factors, ends every session of every kind, tells the holder and every admin, and records factor.reset last`, async () => {
      const p = await prepared();
      const out = await withAdminTransaction(txDeps(), { locks: { org: "update" } }, (tx, collector) => resetAccountFactors(resetDeps(), tx, p.h, actorOf(), "factors_lost", collector));
      expect(out).toEqual({ kind: "ok", counts: { factorsRemoved: 1, recoveryCodesRemoved: 2 }, generation: p.before.generation + 1 });
      const rec = await open(p.h);
      expect(rec).toMatchObject({ totp: null, pendingTotp: null, passkeys: [], recoveryHashes: [], holdEventAt: w.clock.now().toISOString() });
      expect([rec.passwordHash, rec.passwordLong, rec.passwordEpoch]).toEqual([p.before.passwordHash, p.before.passwordLong, p.before.passwordEpoch]);
      expect(await w.sessions.getPageSession(p.full.cookie)).toBeNull();
      expect(await w.sessions.getPageOrBindingSession(p.binding.cookie)).toBeNull();
      expect(await w.sessions.getRecoverySession(p.recovery.cookie)).toBeNull();
      expect(await w.liveSessions(p.h)).toBe(0);
      expect(await familyRevoked(p.family)).toBe(true);
      const notices = (await pool().query<{ p: string; r: string }>("select person_handle as p, actor_role as r from notices where subject_handle = $1 and kind = 'factors_reset' order by 1", [p.h])).rows;
      const admins = (await pool().query<{ h: string }>("select p.person_handle as h from users u join persons p on p.id = u.person_id where u.is_admin and u.status = 'active'")).rows.map((x) => x.h);
      expect(notices.map((n) => n.p)).toEqual([...new Set([p.h, ...admins])].sort());
      expect(new Set(notices.map((n) => n.r))).toEqual(new Set([role]));
      const last = await lastRecord();
      expect(last).toMatchObject({ action: "factor.reset", actor_kind: kind, attrs: { reason: "factors_lost" }, counts: { factors_removed: 1, recovery_codes_removed: 2 } });
      expect(JSON.stringify(last?.refs)).toContain(p.h);
    });
  }

  it("the reset removes the account's passkey lookup entries after its commit and its passkey_state rows with it, and a rolled-back reset leaves both (REQ-CRYPT-111 item 2, REQ-SEC-074 item 7)", async () => {
    const h = await w.mkUser(uniq("pk"));
    const auth = new SoftAuthenticator();
    await w.bindPasskey(h, auth);
    // As the enrolment's binding does (enrol.ts): one passkey_state row per bound passkey, keyed by the record's reference.
    await pool().query("insert into passkey_state (credential_ref, person_handle, sign_count) values ($1, $2, 0)", [(await open(h)).passkeys[0]?.ref, h]);
    const entryOf = (): Promise<string | null> => w.ring.findLookupEntry(credentialMac(w.k.keys, auth.id));
    const stateRows = async (): Promise<number> => Number((await pool().query<{ n: string }>("select count(*) as n from passkey_state where person_handle = $1", [h])).rows[0]?.n);
    expect(await entryOf(), "control: the bound passkey has a lookup entry").toBe(h);
    expect(await stateRows(), "control: the bound passkey has its passkey_state row").toBe(1);
    await expect(
      withAdminTransaction(txDeps(), { locks: { org: "update" } }, async (tx, collector) => {
        await resetAccountFactors(resetDeps(), tx, h, pageActor({ handle: admin, kind: "full" }), "factors_lost", collector);
        throw new Error("the caller abandons the action after the reset");
      }),
    ).rejects.toThrow("abandons");
    expect(await entryOf(), "a reset that rolls back leaves the entry").toBe(h);
    expect(await stateRows(), "a reset that rolls back leaves the passkey_state row").toBe(1);
    const out = await withAdminTransaction(txDeps(), { locks: { org: "update" } }, (tx, collector) => resetAccountFactors(resetDeps(), tx, h, pageActor({ handle: admin, kind: "full" }), "factors_lost", collector));
    expect(out.kind).toBe("ok");
    expect((await open(h)).passkeys).toEqual([]);
    expect(await entryOf(), "after the commit the passkey's lookup entry is gone").toBeNull();
    expect(await stateRows(), "after the commit the removed passkey's passkey_state row is gone").toBe(0);
  });

  it("the record change, the sessions, the notices and the audit record commit or roll back together; the record stays readable after the rollback", async () => {
    const p = await prepared();
    const head = await lastRecord();
    await expect(
      withAdminTransaction(txDeps(), { locks: { org: "update" } }, async (tx, collector) => {
        await resetAccountFactors(resetDeps(), tx, p.h, pageActor({ handle: admin, kind: "full" }), "other", collector);
        throw new Error("the caller abandons the action after the reset");
      }),
    ).rejects.toThrow("abandons");
    const rec = await open(p.h);
    expect(rec.generation).toBe(p.before.generation);
    expect(rec.totp).not.toBeNull();
    expect(rec.recoveryHashes).toHaveLength(2);
    expect(await w.sessions.getPageSession(p.full.cookie)).not.toBeNull();
    expect(await familyRevoked(p.family)).toBe(false);
    expect((await pool().query("select 1 from notices where subject_handle = $1 and kind = 'factors_reset'", [p.h])).rowCount).toBe(0);
    expect((await lastRecord())?.seq).toBe(head?.seq);
    // The floor was not raised past the committed record: a later reset opens and seals it.
    const again = await withAdminTransaction(txDeps(), { locks: { org: "update" } }, (tx, collector) => resetAccountFactors(resetDeps(), tx, p.h, localOperatorActor(), "other", collector));
    expect(again.kind).toBe("ok");
  });

  it("a check on the opened record abandons the reset before anything changes (the admin reset's bound generation)", async () => {
    const p = await prepared();
    await expect(
      withAdminTransaction(txDeps(), { locks: { org: "update" } }, (tx, collector) =>
        resetAccountFactors(resetDeps(), tx, p.h, pageActor({ handle: admin, kind: "full" }), "other", collector, {
          check: (r) => {
            if (r.generation !== p.before.generation - 1) throw new Error("stale");
          },
        }),
      ),
    ).rejects.toThrow("stale");
    expect((await open(p.h)).generation).toBe(p.before.generation);
  });

  it("after a reset of an account with a short password, the next password-only sign-in opens only a binding session", async () => {
    const name = uniq("short");
    const h = await w.mkUser(name);
    await setTestPassword(w.store, h, "short-pw");
    await w.bindTotp(h);
    await withAdminTransaction(txDeps(), { locks: { org: "update" } }, (tx, collector) => resetAccountFactors(resetDeps(), tx, h, localOperatorActor(), "factors_compromised", collector));
    const b = w.browser();
    const res = await b.signin(name, "short-pw");
    expect(res.statusCode).toBe(303);
    expect(res.headers["location"]).toBe("/account/factors");
    expect((await w.sessions.getPageOrBindingSession(b.session() ?? ""))?.binding).toBe(true);
    expect(await w.sessions.getPageSession(b.session() ?? "")).toBeNull();
  });

  it("after a reset, a factor bound in the next session is held: its freshness and password holds run from the reset (TC-AUTH-056 a, TC-AUTH-048 d)", async () => {
    const name = uniq("held");
    const h = await w.mkUser(name, { admin: true });
    await w.bindTotp(h);
    const resetAt = w.clock.now();
    await withAdminTransaction(txDeps(), { locks: { org: "update" } }, (tx, collector) => resetAccountFactors(resetDeps(), tx, h, pageActor({ handle: admin, kind: "full" }), "factors_lost", collector));
    w.clock.advance(60);
    const b = w.browser();
    expect((await b.signin(name, "a long enough passphrase")).statusCode).toBe(303);
    await b.req("GET", "/account/factors");
    expect((await b.req("POST", "/account/factors/totp/start", {})).statusCode).toBe(200);
    const pending = await open(h);
    expect((await b.req("POST", "/account/factors/totp/confirm", { code: w.code(pending.pendingTotp?.secret ?? "") })).statusCode).toBe(200);
    const rec = await open(h);
    const end = new Date(resetAt.getTime() + 24 * 3600_000).toISOString();
    expect(rec.totp?.holdEndsAt).toBe(end);
    expect(Date.parse(rec.totp?.passwordHoldEndsAt ?? "")).toBeGreaterThanOrEqual(Date.parse(end));
  });
});
