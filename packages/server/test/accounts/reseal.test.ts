// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The rehash and the length flag after a verified password (BP-33 Task 9, REQ-CRYPT-129 item 5, decision 4), with real Argon2id hashes: a hash made with other
// parameters is replaced once, the epoch never moves, an unparseable hash is left alone.
import { randomUUID } from "node:crypto";
import { hash, verify } from "@node-rs/argon2";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { Credentials } from "../../src/accounts/credentials.js";
import { phcParams, sameParams } from "../../src/accounts/phc.js";
import { hashPassword } from "../../src/directory/builtin.js";
import { startFactorWorld, PASSWORD, type FactorWorld } from "../helpers/factors.js";
import { setTestPassword } from "../helpers/accounts.js";

describe("rehash and flag re-seal after a sign-in", () => {
  let w: FactorWorld;
  let creds: Credentials;
  beforeAll(async () => {
    w = await startFactorWorld();
    creds = new Credentials({
      pool: w.k.db.app,
      keys: w.k.keys,
      ring: w.ring,
      accounts: w.store,
      verifyPassword: async (h, p) => (h === null ? false : verify(h, p).catch(() => false)),
      hashPassword,
    });
  });
  afterAll(async () => {
    await w.stop();
  });

  const record = async (h: string) => {
    const r = await w.store.openRecord(h as never);
    if (r.kind !== "ok") throw new Error(r.kind);
    return r.record;
  };
  /** An account whose stored hash was made with lighter parameters than the server uses now. */
  async function lightAccount(password = PASSWORD) {
    const name = `rs${randomUUID().slice(0, 8)}`;
    const h = await w.mkUser(name);
    await setTestPassword(w.store, h, password, await hash(password, { memoryCost: 8192, timeCost: 1, parallelism: 1 }));
    return { name, h, password };
  }

  it("the PHC parameters are parsed, compared and an unparseable string gives null", async () => {
    const light = await hash("x", { memoryCost: 8192, timeCost: 1, parallelism: 1 });
    expect(phcParams(light)).toMatchObject({ algorithm: "argon2id", m: "8192", t: "1", p: "1" });
    expect(sameParams(light, await hashPassword("x"))).toBe(false);
    expect(sameParams(await hashPassword("x"), await hashPassword("y"))).toBe(true);
    expect(phcParams("not a hash")).toBeNull();
  });

  it("a hash made with other parameters is replaced after the password verifies, once for two sign-ins, and the epoch does not move", async () => {
    const a = await lightAccount();
    const before = await record(a.h);
    const out = await Promise.all([creds.verify(a.h as never, a.name, a.password), creds.verify(a.h as never, a.name, a.password)]);
    expect(out.map((o) => o.kind)).toEqual(["ok", "ok"]);
    const after = await record(a.h);
    expect(sameParams(after.passwordHash as string, await hashPassword("x"))).toBe(true);
    expect(await verify(after.passwordHash as string, a.password)).toBe(true);
    expect(after.passwordEpoch).toBe(before.passwordEpoch);
    expect(after.generation).toBe(before.generation + 1); // one write, not two
  });

  it("a wrong password changes nothing, and a hash that does not parse is left alone", async () => {
    const a = await lightAccount();
    const before = await record(a.h);
    expect((await creds.verify(a.h as never, a.name, "not the password")).kind).toBe("wrong");
    expect((await record(a.h)).generation).toBe(before.generation);
    const b = await lightAccount();
    await w.store.changeRecord(b.h as never, (r) => void (r.passwordHash = "h:plain"));
    const gen = (await record(b.h)).generation;
    await creds.verify(b.h as never, b.name, b.password); // fails to verify: nothing to re-seal
    expect((await record(b.h)).generation).toBe(gen);
  });

  it("a long password on a record with the flag unset sets the flag, and a short one leaves it unset", async () => {
    const a = await lightAccount("a password of enough length");
    await w.store.changeRecord(a.h as never, (r) => void (r.passwordLong = false));
    await creds.verify(a.h as never, a.name, a.password);
    expect((await record(a.h)).passwordLong).toBe(true);
    const s = await lightAccount("short");
    await creds.verify(s.h as never, s.name, s.password);
    expect((await record(s.h)).passwordLong).toBe(false);
  });
});
