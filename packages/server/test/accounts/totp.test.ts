// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { advanceStep, codeFor, matchTotp, newSecret, normaliseCode, stepAt } from "../../src/accounts/totp.js";
import { newPersonHandle } from "../../src/directory/builtin.js";
import { startTestDb, type TestDb } from "../helpers/testdb.js";

// TOTP (BP-26 Task 6; REQ-SEC-073 items 1 and 2, TC-AUTH-038).
describe("TOTP", () => {
  // The RFC 6238 SHA-1 test secret is the ASCII string "12345678901234567890"; the RFC lists 8-digit codes, the 6-digit code is the last six of them.
  const rfc = Buffer.from("12345678901234567890");
  const rfcSecret = rfc.toString("base64url");

  it("matches the RFC 6238 SHA-1 vectors", () => {
    const vectors: [number, string][] = [
      [59, "287082"],
      [1111111109, "081804"],
      [1111111111, "050471"],
      [1234567890, "005924"],
      [2000000000, "279037"],
      [20000000000, "353130"],
    ];
    for (const [t, want] of vectors) expect(codeFor(rfc, stepAt(t * 1000)), `T=${t}`).toBe(want);
  });

  it("accepts steps -1, 0 and +1 and refuses -2 and +2, against the injected clock", () => {
    const now = 1111111111_000;
    const t = stepAt(now);
    for (const off of [-1, 0, 1]) expect(matchTotp(rfcSecret, codeFor(rfc, t + off), now, null), `offset ${off}`).toBe(t + off);
    for (const off of [-2, 2]) expect(matchTotp(rfcSecret, codeFor(rfc, t + off), now, null), `offset ${off}`).toBeNull();
    // The window moves with the clock.
    expect(matchTotp(rfcSecret, codeFor(rfc, t), now + 30_000, null)).toBe(t);
    expect(matchTotp(rfcSecret, codeFor(rfc, t), now + 90_000, null)).toBeNull();
  });

  it("a code is never accepted twice, and an earlier step's code is refused once a later one was accepted", () => {
    const now = 1111111111_000;
    const t = stepAt(now);
    expect(matchTotp(rfcSecret, codeFor(rfc, t), now, t)).toBeNull(); // the same step again
    expect(matchTotp(rfcSecret, codeFor(rfc, t - 1), now, t)).toBeNull(); // an earlier, never accepted step
    expect(matchTotp(rfcSecret, codeFor(rfc, t + 1), now, t)).toBe(t + 1); // a later step is fine
  });

  it("only six digits count, spaces are dropped, and nothing else matches", () => {
    const now = 1111111111_000;
    const c = codeFor(rfc, stepAt(now));
    expect(normaliseCode(`${c.slice(0, 3)} ${c.slice(3)}`)).toBe(c);
    for (const bad of ["", "12345", "1234567", "abcdef", "12345a", "١٢٣٤٥٦", "000000\n000"]) expect(normaliseCode(bad), bad).toBeNull();
    expect(matchTotp(rfcSecret, "", now, null)).toBeNull();
    expect(matchTotp(rfcSecret, "000000", now, null)).toBeNull();
    expect(newSecret().length).toBeGreaterThanOrEqual(27); // 20 bytes in base64url
  });
});

describe("advancing the last accepted step", () => {
  let db: TestDb;
  beforeAll(async () => {
    db = await startTestDb();
  });
  afterAll(async () => {
    await db.stop();
  });

  async function run<T>(fn: (c: import("pg").PoolClient) => Promise<T>): Promise<T> {
    const c = await db.app.connect();
    try {
      await c.query("begin");
      await c.query("select set_config('witan.guard', '1', true)");
      const r = await fn(c);
      await c.query("commit");
      return r;
    } finally {
      c.release();
    }
  }

  it("two concurrent calls for one step: exactly one is accepted (Cass PI2)", async () => {
    const subject = newPersonHandle();
    await run((c) => c.query("insert into account_guard (subject, kind) values ($1, 'person')", [subject]));
    for (let i = 0; i < 20; i++) {
      const step = 1000 + i;
      const results = await Promise.all([run((c) => advanceStep(c, subject, step)), run((c) => advanceStep(c, subject, step))]);
      expect(results.filter(Boolean), `step ${step}`).toHaveLength(1);
    }
  });

  it("a step at or below the stored one is refused, zero rows means failure", async () => {
    const subject = newPersonHandle();
    await run((c) => c.query("insert into account_guard (subject, kind) values ($1, 'person')", [subject]));
    expect(await run((c) => advanceStep(c, subject, 50))).toBe(true);
    expect(await run((c) => advanceStep(c, subject, 50))).toBe(false);
    expect(await run((c) => advanceStep(c, subject, 49))).toBe(false);
    expect(await run((c) => advanceStep(c, subject, 51))).toBe(true);
    expect(await run((c) => advanceStep(c, "nobody", 1))).toBe(false); // no row at all
  });
});
