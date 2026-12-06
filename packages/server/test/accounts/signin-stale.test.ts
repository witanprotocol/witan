// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { randomUUID } from "node:crypto";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { newRecoverySet } from "../../src/accounts/recovery.js";
import { NO_WAIT, PASSWORD, startFactorWorld, type FactorWorld } from "../helpers/factors.js";

const uniq = (p: string): string => `${p}-${randomUUID().slice(0, 8)}`;

// Final review S1 (Rex B1, Sol I1): a sign-in that verified a hash, or saw a status, read before a password change or a disable must not get a session.
describe("a sign-in whose password was verified against a stale hash gets no session (final review S1)", () => {
  let w: FactorWorld;
  beforeAll(async () => {
    w = await startFactorWorld();
    await w.boot({ throttle: NO_WAIT });
  });
  afterAll(async () => {
    await w.stop();
  });

  const sessions = async (h: string): Promise<number> =>
    Number((await w.k.db.pool.query<{ n: string }>("select count(*) as n from page_sessions s join persons p on p.id = s.person_id where p.person_handle = $1", [h])).rows[0]?.n);
  /** Holds the next password verification, runs `change` while it is held (the change commits), then lets the verification finish. */
  const duringVerify = (change: () => Promise<void>): void => {
    w.verifyHook.current = async () => {
      w.verifyHook.current = undefined;
      await change();
    };
  };
  const newHash = (h: string): Promise<unknown> =>
    w.k.db.pool.query("update users set password_hash = 'h:rotated password for the test' where person_id = (select id from persons where person_handle = $1)", [h]);

  it("the last factor is removed and the password rotated while the old password is being verified: no password-only session (the review's scenario)", async () => {
    const name = uniq("stale");
    const h = await w.mkUser(name);
    const secret = await w.bindTotp(h);
    void secret;
    duringVerify(async () => {
      expect((await w.store.changeRecord(h, (r) => void (r.totp = null))).kind).toBe("ok");
      await newHash(h);
    });
    const res = await w.browser().signin(name, PASSWORD);
    expect(res.statusCode).toBe(401);
    expect(res.headers["set-cookie"]?.toString() ?? "").not.toContain("witan_session");
    expect(await sessions(h)).toBe(0);
  });

  it("the password rotated while an account with no factor was being verified: refused, and nothing is created", async () => {
    const name = uniq("stale-nofactor");
    const h = await w.mkUser(name);
    duringVerify(async () => void (await newHash(h)));
    const res = await w.browser().signin(name, PASSWORD);
    expect(res.statusCode).toBe(401);
    expect(await sessions(h)).toBe(0);
  });

  it("the password rotated while the old password and a right code were being verified: refused, and the code is not used up", async () => {
    const name = uniq("stale-code");
    const h = await w.mkUser(name);
    const secret = await w.bindTotp(h);
    duringVerify(async () => void (await newHash(h)));
    const res = await w.browser().signin(name, PASSWORD, { code: w.code(secret) });
    expect(res.statusCode).toBe(401);
    expect(await sessions(h)).toBe(0);
    expect((await w.guardRow(h))?.["totp_last_step"] ?? null).toBeNull();
  });

  it("the account disabled while the password was being verified: refused", async () => {
    const name = uniq("stale-status");
    const h = await w.mkUser(name);
    duringVerify(async () => void (await w.k.db.pool.query("update users set status = 'disabled' where person_id = (select id from persons where person_handle = $1)", [h])));
    expect((await w.browser().signin(name, PASSWORD)).statusCode).toBe(401);
    expect(await sessions(h)).toBe(0);
  });

  it("the password rotated while the old password and a recovery code were being verified: no recovery session, and the code is still good", async () => {
    const name = uniq("stale-recovery");
    const h = await w.mkUser(name);
    await w.bindTotp(h);
    const set = newRecoverySet(h);
    expect((await w.store.changeRecord(h, (r) => void (r.recoveryHashes = set.hashes))).kind).toBe("ok");
    duringVerify(async () => void (await newHash(h)));
    const res = await w.browser().signin(name, PASSWORD, { code: set.codes[0] as string });
    expect(res.statusCode).toBe(401);
    expect(await sessions(h)).toBe(0);
    const rec = await w.store.openRecord(h);
    expect(rec.kind === "ok" ? rec.record.recoveryHashes : []).toEqual(set.hashes);
  });

  it("a sign-in with a short password and no factor opens a binding session that ends after 10 minutes (REQ-SEC-063)", async () => {
    const name = uniq("binding");
    const h = await w.mkUser(name);
    await w.k.db.pool.query("update users set password_hash = 'h:short pass' where person_id = (select id from persons where person_handle = $1)", [h]);
    const b = w.browser();
    expect((await b.signin(name, "short pass")).statusCode).toBe(303);
    const row = (await w.k.db.pool.query("select s.created_at, s.expires_at from page_sessions s join persons p on p.id = s.person_id where p.person_handle = $1", [h])).rows[0];
    expect(new Date(row.expires_at).getTime() - new Date(row.created_at).getTime()).toBe(10 * 60 * 1000);
  });
});
