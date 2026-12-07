// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { randomUUID } from "node:crypto";
import pg from "pg";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { personKeyFor } from "../../src/items/sealing.js";
import { newPersonHandle } from "../../src/directory/builtin.js";
import { startFactorWorld, type FactorWorld } from "../helpers/factors.js";

// REQ-CRYPT-044: every key creation is recorded. A person key and its `created` entry are written in one keyring transaction (Rex R5, Cass I-F7), on the
// upgrade path (with the upgrade's action ID, see test/upgrade/seal.test.ts), on the account creation path and on the first item write.
describe("a person key and its created entry", () => {
  let w: FactorWorld;
  let kr: pg.Client;
  const entries = async (trigger: string): Promise<number> =>
    Number((await kr.query<{ n: string }>("select count(*) as n from key_log where event = 'created' and key_id like 'person-key_%' and trigger = $1", [trigger])).rows[0]?.n);
  beforeAll(async () => {
    w = await startFactorWorld();
    kr = new pg.Client({ connectionString: w.k.db.cfg.keyringDatabaseUrl });
    await kr.connect();
  });
  afterAll(async () => {
    await kr.end();
    await w.stop();
  });

  it("an account made through the creation path has a created entry for its person key", async () => {
    const before = await entries("account_create");
    await w.mkUser(`keylog-${randomUUID().slice(0, 8)}`);
    expect(await entries("account_create")).toBe(before + 1);
  });

  it("the first use of a person key without a stated trigger records one too, and a second use writes no second entry", async () => {
    const handle = newPersonHandle();
    const before = await entries("first_use");
    await personKeyFor(w.k.keys, w.ring, handle);
    await personKeyFor(w.k.keys, w.ring, handle);
    expect(await entries("first_use")).toBe(before + 1);
  });

  it("a key log entry that cannot be written leaves no person key behind (one transaction)", async () => {
    await kr.query(`create function public.zz_refuse_log() returns trigger language plpgsql as $$ begin raise exception 'injected'; end $$`);
    await kr.query(`create trigger zz_refuse before insert on key_log for each row when (new.trigger = 'zz_test') execute function public.zz_refuse_log()`);
    try {
      const handle = newPersonHandle();
      await expect(personKeyFor(w.k.keys, w.ring, handle, { trigger: "zz_test" })).rejects.toThrow(/injected/);
      expect(await w.ring.getPersonKey(handle), "no key without its entry").toBeNull();
    } finally {
      await kr.query("drop trigger zz_refuse on key_log");
      await kr.query("drop function public.zz_refuse_log()");
    }
  });
});
