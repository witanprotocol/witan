// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// One hash gate for every password hash of a request, on the production wiring (BP-42; REQ-SEC-081 item 3 last sentence, REQ-SEC-076 item 3, REQ-SEC-062
// item 5). The server is built by `createServer`, as the release and the test build are, never by a hand-built `buildApp` with a gate: sign-in, the change
// page and the removal of a last factor that sets a new password take their places from the one gate `buildApp` makes.
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { createServer } from "../../src/bootstrap.js";
import type { PersonRecord } from "../../src/accounts/record.js";
import { AccountRecordStore } from "../../src/accounts/store.js";
import { codeFor, newSecret, stepAt } from "../../src/accounts/totp.js";
import { hashPassword } from "../../src/directory/builtin.js";
import type { PersonHandle } from "../../src/directory/types.js";
import { runtimeConfig } from "../../src/db/roles.js";
import { createPool } from "../../src/db/pool.js";
import { createTestAccount } from "../helpers/accounts.js";
import { Browser } from "../helpers/factors.js";
import { startKeyed, type Keyed } from "../helpers/keys.js";
import { APP_TEST_PASSWORD, INDEXER_TEST_PASSWORD } from "../helpers/testdb.js";

// Every Argon2 call of the server, counted; a verification of the held password waits until the test lets it go.
const argon = vi.hoisted(() => ({
  HELD: "the password of a held sign-in",
  verified: [] as string[],
  hashed: [] as string[],
  hold: undefined as Promise<void> | undefined,
  entered: [] as (() => void)[],
}));
vi.mock("@node-rs/argon2", async (importOriginal) => {
  const real = await importOriginal<typeof import("@node-rs/argon2")>();
  return {
    ...real,
    verify: async (h: string, p: string, ...rest: unknown[]) => {
      argon.verified.push(p);
      if (p === argon.HELD && argon.hold) {
        argon.entered.shift()?.();
        await argon.hold;
      }
      return (real.verify as (...a: unknown[]) => Promise<boolean>)(h, p, ...rest);
    },
    hash: async (p: string, ...rest: unknown[]) => {
      argon.hashed.push(p);
      return (real.hash as (...a: unknown[]) => Promise<string>)(p, ...rest);
    },
  };
});

const P0 = "short-pw"; // under 15 code points: removing the last factor needs a new password
const P1 = "a brand new long passphrase";
const SOURCE = "10.9.9.9";

describe("one hash gate on the production wiring (BP-42)", () => {
  let k: Keyed;
  let srv: Awaited<ReturnType<typeof createServer>>;
  let store: AccountRecordStore;
  let appPool: ReturnType<typeof createPool>;

  beforeAll(async () => {
    k = await startKeyed();
    const keyring = new URL(k.db.container.getConnectionUri());
    keyring.pathname = "/witan_keyring";
    srv = await createServer(
      {
        WITAN_PUBLIC_BASE_URL: "http://localhost:3000",
        DATABASE_URL: k.db.container.getConnectionUri(),
        WITAN_KEYRING_DATABASE_URL: keyring.toString(),
        WITAN_KEK_FILE: k.kf.path,
        WITAN_APP_DB_PASSWORD: APP_TEST_PASSWORD,
        WITAN_INDEXER_DB_PASSWORD: INDEXER_TEST_PASSWORD,
        PORT: "0",
      },
      k.clock,
      { log: () => undefined },
    );
    appPool = createPool(runtimeConfig(k.db.cfg));
    store = new AccountRecordStore({ pool: appPool, keys: k.keys, ring: k.ring, clock: k.clock, report: async () => undefined });
  });
  afterAll(async () => {
    await srv?.app.close();
    await srv?.pool.end();
    await appPool?.end();
    await k?.stop();
  });

  const browser = (): Browser => new Browser(() => srv.app, SOURCE);
  const record = async (h: PersonHandle): Promise<PersonRecord> => {
    const r = await store.openRecord(h);
    if (r.kind !== "ok") throw new Error(r.kind);
    return r.record;
  };
  const accountCounters = async (h: PersonHandle) => (await k.db.pool.query("select pw_failures, factor_failures from account_guard where subject = $1", [h])).rows[0] ?? null;

  /** An account with a short password and one TOTP factor, signed in with both: a session that may change the password. */
  async function signedIn(name: string) {
    const h = await createTestAccount({ pool: k.db.pool, ring: k.ring, keys: k.keys, clock: k.clock, hash: hashPassword }, { name, password: P0 });
    const secret = newSecret();
    const bound = await store.changeRecord(h, (rec) => void (rec.totp = { secret }));
    if (bound.kind !== "ok") throw new Error(bound.kind);
    const b = browser();
    const code = codeFor(Buffer.from(secret, "base64url"), stepAt(k.clock.now().getTime()));
    expect((await b.signin(name, P0, { code })).statusCode).toBe(303);
    expect((await b.req("GET", "/account/factors")).statusCode).toBe(200); // the anti-CSRF pair of a signed-in page
    return { h, b };
  }

  /** Two sign-ins of this source held inside their password check: the source holds its whole share of the gate. */
  async function holdTwoSignins(): Promise<{ release: () => Promise<void> }> {
    let open!: () => void;
    argon.hold = new Promise<void>((r) => (open = r));
    const inside = [0, 1].map(() => new Promise<void>((r) => argon.entered.push(r)));
    const pending = [browser().signin("nobody-one", argon.HELD), browser().signin("nobody-two", argon.HELD)];
    await Promise.all(inside);
    return {
      release: async () => {
        argon.hold = undefined;
        open();
        for (const r of await Promise.all(pending)) expect(r.statusCode).toBe(401);
      },
    };
  }

  /** Sends `form` to `url` while this source's share of the gate is held; returns the answer and the Argon2 calls the request made. */
  async function whileHeld(b: Browser, url: string, form: Record<string, string>) {
    const held = await holdTwoSignins();
    const calls = { verified: argon.verified.length, hashed: argon.hashed.length };
    try {
      const res = await b.req("POST", url, form);
      return { res, verified: argon.verified.length - calls.verified, hashed: argon.hashed.length - calls.hashed };
    } finally {
      await held.release();
    }
  }

  const FORM = { current_password: P0, new_password: P1, new_password_again: P1 };

  it("a change of password with the right current password is refused as a wait while sign-ins hold the source's places: no hash, nothing counted", async () => {
    const { h, b } = await signedIn("gate-change");
    const before = { hash: (await record(h)).passwordHash, counters: await accountCounters(h) };
    const { res, verified, hashed } = await whileHeld(b, "/account/password", FORM);
    expect(res.statusCode).toBe(401);
    expect(res.body).toContain("You cannot try again yet");
    expect([verified, hashed], "no Argon2 work for the refused request").toEqual([0, 0]);
    expect((await record(h)).passwordHash).toBe(before.hash);
    expect(await accountCounters(h)).toEqual(before.counters);
    // Control: with the places given back, the same request changes the password.
    expect((await b.req("POST", "/account/password", FORM)).statusCode).toBe(303);
  });

  it("a removal of the last factor that sets a new password is refused as a wait while sign-ins hold the source's places: no hash, nothing counted, factor bound", async () => {
    const { h, b } = await signedIn("gate-removal");
    const before = { hash: (await record(h)).passwordHash, counters: await accountCounters(h) };
    const { res, verified, hashed } = await whileHeld(b, "/account/factors/totp/remove", FORM);
    expect(res.statusCode).toBe(401);
    expect(res.body).toContain("You cannot try again yet");
    expect([verified, hashed], "no Argon2 work for the refused request").toEqual([0, 0]);
    const after = await record(h);
    expect(after.totp).not.toBeNull();
    expect(after.passwordHash).toBe(before.hash);
    expect(await accountCounters(h)).toEqual(before.counters);
    // Control: with the places given back, the same removal goes through.
    expect((await b.req("POST", "/account/factors/totp/remove", FORM)).statusCode).toBe(303);
  });
});
