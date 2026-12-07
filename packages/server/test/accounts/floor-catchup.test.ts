// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { randomUUID } from "node:crypto";
import pg from "pg";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { NO_WAIT, PASSWORD, startFactorWorld, type FactorWorld } from "../helpers/factors.js";

const uniq = (p: string): string => `${p}-${randomUUID().slice(0, 8)}`;

// REQ-CRYPT-128 item 6: the first successful open of a record whose floor is behind it raises the floor before the answer, on every path, also when the open
// is made on the transaction of a verification (the step-up, the second step of the sign-in, a passkey assertion). Sol S3, Cass I-F5.
describe("the floor catch-up on a verification's own transaction", () => {
  let w: FactorWorld;
  let kr: pg.Client;
  const floorOf = async (h: string): Promise<number> => Number((await kr.query<{ floor: string }>("select floor from record_floors where person_handle = $1", [h])).rows[0]?.floor ?? 0);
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

  it("a step-up code that verifies on its own transaction raises a floor that a failed raise left behind, before the answer", async () => {
    const name = uniq("floor");
    const h = await w.mkUser(name);
    const secret = await w.bindTotp(h);
    w.clock.advance(30);
    const b = w.browser();
    expect((await b.signin(name, PASSWORD, { code: w.code(secret) })).statusCode).toBe(303);
    await b.req("GET", "/stepup"); // the anti-forgery cookie; this open runs on its own transaction and has nothing to catch up yet
    // A change commits and its floor raise fails (a keyring blip): the record is one generation above its floor.
    const before = await floorOf(h);
    const raise = vi.spyOn(w.ring, "raiseFloor").mockRejectedValueOnce(new Error("keyring blip"));
    const changed = await w.store.changeRecord(h, (rec) => void (rec.totp = { secret }));
    raise.mockRestore();
    expect(changed.kind).toBe("ok");
    expect(await floorOf(h), "the failed raise left the floor behind").toBe(before);
    w.clock.advance(30);
    const step = await b.req("POST", "/stepup", { code: w.code(secret) });
    expect(step.statusCode).toBe(303);
    expect(await floorOf(h), "the floor caught up before the step-up answered").toBe(before + 1);
  });
});
