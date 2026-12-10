// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// `builtin-cred` entries follow the sealed record (slice 2d Task 2; REQ-CRYPT-111 item 2, Credentials and Order across the two stores; REQ-SEC-074 item 5):
// a change that adds a credential commits only when its entry already points at the handle, and every removal path removes the entry after its commit,
// through the store, without code of its own.
import { randomUUID } from "node:crypto";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative } from "node:path";
import type { PoolClient } from "pg";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { credentialMac } from "../../src/accounts/credential-mac.js";
import { bindPasskey, removeFactor, type EnrolDeps } from "../../src/accounts/enrol.js";
import { AccountRecordStore, CREDENTIAL_LOCK_CLASS, CredentialEntryMissing, type StoreStep } from "../../src/accounts/store.js";
import { relyingParty, verifyRegistration } from "../../src/accounts/webauthn.js";
import type { PageSession } from "../../src/auth/sessions.js";
import { newFactorRef } from "../../src/audit/index.js";
import type { PersonHandle } from "../../src/directory/types.js";
import { makeIntegrityReporter } from "../../src/items/integrity.js";
import { SoftAuthenticator } from "../helpers/authenticator.js";
import { NO_WAIT, PASSWORD, startFactorWorld, type Browser, type FactorWorld } from "../helpers/factors.js";

const uniq = (p: string): string => `${p}-${randomUUID().slice(0, 8)}`;

describe("builtin-cred entries follow the sealed record (slice 2d Task 2)", () => {
  let w: FactorWorld;
  let stepHook: ((name: StoreStep) => Promise<void> | void) | undefined;
  const storeLogs: string[] = [];
  /** A second store on the same databases, with a step hook and its own log, standing in for the server's store at the named points. */
  let hooked: AccountRecordStore;
  const deps = (over: Partial<EnrolDeps> = {}): EnrolDeps => ({ store: w.store, sessions: w.sessions, audit: w.audit.audit, clock: w.clock, ...over });
  const mac = (id: string): Buffer => credentialMac(w.k.keys, id);
  const entryOf = (id: string): Promise<string | null> => w.ring.findLookupEntry(mac(id));
  const recordOf = async (h: PersonHandle) => {
    const r = await w.store.openRecord(h);
    if (r.kind !== "ok") throw new Error(`record ${r.kind}`);
    return r.record;
  };
  const credentialsOf = async (h: PersonHandle): Promise<string[]> => (await recordOf(h)).passkeys.map((p) => p.credentialId);
  const generationOf = async (h: PersonHandle): Promise<number> =>
    Number((await w.k.db.pool.query<{ g: string }>("select generation as g from account_records where person_handle = $1", [h])).rows[0]?.g);
  const reg = async (auth: SoftAuthenticator) => {
    const challenge = "bind-" + randomUUID();
    const r = await verifyRegistration(relyingParty(w.k.db.cfg.publicBaseUrl), auth.register(challenge), challenge);
    if (!r.ok) throw new Error("registration refused");
    return r;
  };
  const session = async (h: PersonHandle, over: { kind?: "full" | "recovery"; passwordUnheld?: boolean } = {}): Promise<PageSession> => {
    const s = await w.sessions.createPageSession(h, { secondFactorAt: w.clock.now(), factorKind: "passkey", ...over });
    const got = over.kind === "recovery" ? await w.sessions.getRecoverySession(s.cookie) : await w.sessions.getPageSession(s.cookie);
    if (!got) throw new Error("no session");
    return got;
  };
  /** Holds the hooked store at `name` until the returned release is called. */
  const holdAt = (name: StoreStep): { reached: Promise<void>; release: () => void } => {
    let release: () => void = () => undefined;
    const gate = new Promise<void>((r) => (release = r));
    const reached = new Promise<void>((ok) => {
      stepHook = (n) => {
        if (n !== name) return;
        stepHook = undefined;
        ok();
        return gate;
      };
    });
    return { reached, release: () => release() };
  };

  /** Resolves once some transaction waits for an advisory lock, or once `over` says so (bounded: rejects after five seconds). */
  const advisoryWaiter = async (over: () => boolean): Promise<void> => {
    for (let i = 0; i < 500; i++) {
      if (over()) return;
      const { rows } = await w.k.db.pool.query<{ n: string }>("select count(*) as n from pg_locks where locktype = 'advisory' and not granted");
      if (Number(rows[0]?.n) > 0) return;
      await new Promise((ok) => setTimeout(ok, 10));
    }
    throw new Error("no advisory lock waiter");
  };

  beforeAll(async () => {
    w = await startFactorWorld();
    await w.boot({ throttle: NO_WAIT });
    hooked = new AccountRecordStore({
      pool: w.k.db.app, keys: w.k.keys, ring: w.ring, clock: w.clock, report: makeIntegrityReporter({ pool: w.k.db.app, ring: w.ring, clock: w.clock }),
      log: (m) => storeLogs.push(m), step: async (n) => void (await stepHook?.(n)),
    });
  });
  afterAll(async () => {
    await w.stop();
  });

  describe("binding (REQ-CRYPT-111 item 2, Order across the two stores)", () => {
    async function signedIn(): Promise<{ h: PersonHandle; b: Browser }> {
      const name = uniq("ce");
      const h = await w.mkUser(name);
      const b = w.browser();
      expect((await b.signin(name, PASSWORD)).statusCode).toBe(303);
      expect((await b.req("GET", "/account/factors")).statusCode).toBe(200);
      return { h, b };
    }
    async function register(b: Browser, auth: SoftAuthenticator) {
      return registerAfter(b, auth, 0);
    }
    /** Options `minutes` after the sign-in; a closed window is then made by moving the clock less than the challenge's five minutes before verify. */
    async function registerAfter(b: Browser, auth: SoftAuthenticator, minutes: number) {
      w.clock.advance(minutes * 60);
      const opts = await b.json("/webauthn/options", { purpose: "register" });
      expect(opts.statusCode).toBe(200);
      const o = opts.json<{ challenge: string }>();
      return () => b.json("/webauthn/verify", { purpose: "register", response: auth.register(o.challenge), name: "key" });
    }

    it("a passkey binding leaves exactly one credential entry, pointing at the holder", async () => {
      const { h, b } = await signedIn();
      const auth = new SoftAuthenticator();
      expect((await (await register(b, auth))()).statusCode).toBe(200);
      expect(await entryOf(auth.id)).toBe(h);
      expect(await credentialsOf(h)).toEqual([auth.id]);
      // the account's entries: its name and this one credential
      const owner = await import("pg").then((pg) => new pg.default.Pool({ connectionString: w.k.db.cfg.keyringDatabaseUrl, max: 1 }));
      try {
        expect((await owner.query<{ n: number }>("select count(*)::int as n from builtin_lookup where person_handle = $1", [h])).rows[0]?.n).toBe(2);
      } finally {
        await owner.end();
      }
    });

    it("another account registering the same credential ID is refused as a stale window, byte for byte, and the item store is unchanged", async () => {
      const a = await signedIn();
      const auth = new SoftAuthenticator();
      expect((await (await register(a.b, auth))()).statusCode).toBe(200);
      const b = await signedIn();
      const replayVerify = await register(b.b, auth);
      const g0 = await generationOf(b.h);
      const counts = async () =>
        (await w.k.db.pool.query<{ a: string; n: string; s: string }>(
          "select (select count(*) from audit_records) as a, (select count(*) from notices) as n, (select count(*) from passkey_state) as s",
        )).rows[0];
      const c0 = await counts();
      const replay = await replayVerify();
      expect(await generationOf(b.h)).toBe(g0);
      expect(await credentialsOf(b.h)).toEqual([]);
      expect(await counts()).toEqual(c0);
      expect(await entryOf(auth.id)).toBe(a.h);
      // The stale window answer, from a third account whose first-binding window closed between options and verify.
      const c = await signedIn();
      const late = await registerAfter(c.b, new SoftAuthenticator(), 9);
      w.clock.advance(2 * 60);
      const stale = await late();
      expect(stale.statusCode).toBe(409);
      expect(replay.statusCode).toBe(stale.statusCode);
      expect(replay.body).toBe(stale.body);
      expect(replay.headers["content-type"]).toBe(stale.headers["content-type"]);
      expect(replay.headers["cache-control"]).toBe(stale.headers["cache-control"]);
    });

    it("a binding refused under the lock (the window closed) leaves no entry", async () => {
      const { h, b } = await signedIn();
      const auth = new SoftAuthenticator();
      const verify = await registerAfter(b, auth, 9);
      w.clock.advance(2 * 60);
      expect((await verify()).statusCode).toBe(409);
      expect(await credentialsOf(h)).toEqual([]);
      expect(await entryOf(auth.id)).toBeNull();
    });

    it("two concurrent registrations of one ID for one handle, one refused after its entry insert: the entry of the one that commits stays (10 rounds)", async () => {
      for (let i = 0; i < 10; i++) {
        const h = await w.mkUser(uniq("cc"));
        const auth = new SoftAuthenticator();
        const r = await reg(auth);
        const live = await session(h);
        const gone = await session(h);
        await w.k.db.pool.query("update page_sessions set revoked_at = now() where id = $1", [gone.id]);
        const out = await Promise.all([bindPasskey(deps(), gone, r, "a"), bindPasskey(deps(), live, r, "b")]);
        expect(out.map((o) => o.kind), `round ${i}`).toEqual(["refused", "ok"]);
        expect(await credentialsOf(h)).toEqual([auth.id]);
        expect(await entryOf(auth.id), `round ${i}`).toBe(h);
      }
    });

    it("the same race at its narrowest: the refused one's cleanup removes the entry between the other's insert, which found it, and its read; the other claims again and binds", async () => {
      const h = await w.mkUser(uniq("cn"));
      const auth = new SoftAuthenticator();
      const r = await reg(auth);
      const live = await session(h);
      await w.ring.insertLookupEntry(mac(auth.id), h);
      const find = w.ring.findLookupEntry.bind(w.ring);
      const spy = vi.spyOn(w.ring, "findLookupEntry").mockImplementationOnce(async (m) => {
        await w.ring.removeLookupEntry(m, h);
        return find(m);
      });
      try {
        const out = await bindPasskey(deps(), live, r, "b");
        expect(out.kind === "refused" ? out.why : out.kind).toBe("ok");
      } finally {
        spy.mockRestore();
      }
      expect(await credentialsOf(h)).toEqual([auth.id]);
      expect(await entryOf(auth.id)).toBe(h);
    });
  });

  describe("the seal step", () => {
    it("a change that pushes a passkey without its entry, or with an entry for another handle, throws CredentialEntryMissing; the generation is unchanged", async () => {
      const h = await w.mkUser(uniq("nx"));
      const g0 = await generationOf(h);
      const r = await reg(new SoftAuthenticator());
      const push = () =>
        w.store.changeRecord(h, (rec) => void rec.passkeys.push({ ref: newFactorRef(), credentialId: r.credentialId, publicKey: r.publicKey, alg: r.alg, backupEligible: false, name: "k", addedAt: w.clock.now().toISOString() }));
      await expect(push()).rejects.toBeInstanceOf(CredentialEntryMissing);
      expect(await generationOf(h)).toBe(g0);
      await w.ring.insertLookupEntry(mac(r.credentialId), "per_someone_else");
      await expect(push()).rejects.toBeInstanceOf(CredentialEntryMissing);
      expect(await generationOf(h)).toBe(g0);
    });

    it("a deferred outcome removes no entry: the change rolled back to its savepoint, so the record still holds the credential", async () => {
      const h = await w.mkUser(uniq("df"));
      const auth = new SoftAuthenticator();
      await w.bindPasskey(h, auth);
      const deferred = await w.store.changeRecord(h, (rec) => void (rec.passkeys = []), {
        audit: { beginFloor: () => w.audit.audit.beginFloor(), append: async () => Promise.reject(new Error("append refused")), afterCommit: async () => undefined },
        entries: () => ({}) as never,
        deferOnRefusal: () => async () => undefined,
      });
      expect(deferred.kind).toBe("deferred");
      expect(await credentialsOf(h)).toEqual([auth.id]);
      expect(await entryOf(auth.id)).toBe(h);
    });
  });

  describe("every removal path removes the entry after its commit", () => {
    it("the holder's removal (removeFactor)", async () => {
      const h = await w.mkUser(uniq("rm"));
      await w.bindTotp(h);
      const auth = new SoftAuthenticator();
      await w.bindPasskey(h, auth);
      const ref = (await recordOf(h)).passkeys[0]?.ref as string;
      expect((await removeFactor(deps(), await session(h), { factor: ref })).kind).toBe("ok");
      expect(await entryOf(auth.id)).toBeNull();
    });

    it("a removal in a recovery session", async () => {
      const h = await w.mkUser(uniq("rr"));
      await w.bindTotp(h);
      const auth = new SoftAuthenticator();
      await w.bindPasskey(h, auth);
      const ref = (await recordOf(h)).passkeys[0]?.ref as string;
      expect((await removeFactor(deps(), await session(h, { kind: "recovery" }), { factor: ref })).kind).toBe("ok");
      expect(await entryOf(auth.id)).toBeNull();
    });

    it("a removal paired with a new password", async () => {
      const h = await w.mkUser(uniq("rp"));
      const auth = new SoftAuthenticator();
      await w.bindPasskey(h, auth);
      const shortened = await w.store.changeRecord(h, (rec) => {
        rec.passwordLong = false;
        return rec.passwordEpoch as number;
      });
      if (shortened.kind !== "ok") throw new Error("could not shorten");
      const ref = shortened.record.passkeys[0]?.ref as string;
      const value = "quiet harbour lantern ninety";
      const out = await removeFactor(deps(), await session(h, { passwordUnheld: true }), { factor: ref, newPassword: { value, hash: `h:${value}`, epoch: shortened.value } });
      expect(out).toMatchObject({ kind: "ok", value: { removed: "passkey", passwordChanged: true } });
      expect(await entryOf(auth.id)).toBeNull();
    });

    it("a direct change that empties passkeys (standing in for slice 3's reset and the REQ-SEC-079 command)", async () => {
      const h = await w.mkUser(uniq("rd"));
      const a1 = new SoftAuthenticator();
      const a2 = new SoftAuthenticator();
      await w.bindPasskey(h, a1);
      await w.bindPasskey(h, a2);
      expect((await w.store.changeRecord(h, (rec) => void (rec.passkeys = []))).kind).toBe("ok");
      expect(await entryOf(a1.id)).toBeNull();
      expect(await entryOf(a2.id)).toBeNull();
    });

    it("a removal followed at once by a re-add of the same ID keeps the re-added entry (Kai N3)", async () => {
      const h = await w.mkUser(uniq("ra"));
      const auth = new SoftAuthenticator();
      await w.bindPasskey(h, auth);
      const kept = (await recordOf(h)).passkeys[0];
      if (!kept) throw new Error("no passkey");
      const hold = holdAt("after_commit_before_entry_removal");
      const removal = hooked.changeRecord(h, (rec) => void (rec.passkeys = []));
      await hold.reached;
      // The re-add runs while the removal waits after its commit: the entry still exists for this handle, so the re-add's seal step accepts it.
      expect((await w.store.changeRecord(h, (rec) => void rec.passkeys.push(kept))).kind).toBe("ok");
      hold.release();
      expect((await removal).kind).toBe("ok");
      expect(await credentialsOf(h)).toEqual([auth.id]);
      expect(await entryOf(auth.id)).toBe(h);
    });

    // Rex 2 (rounds 1 to 3): a rebind of the same ID that reaches its seal step after the cleanup's re-read. The cleanup holds the credential's lock
    // from its re-read through its delete, so the rebind waits for it and then, finding no entry, claims it again; it never commits only to lose its entry,
    // even when the cleanup stops after its delete. When the cleanup's item-store connection dies while its keyring delete is still in flight, the lock
    // goes with it and the rebind commits first; the rebind renewed the entry's revision under the lock, so the late delete finds nothing to remove.
    it.each([
      ["runs to its end", "end"],
      ["stops after its delete", "stops"],
      ["dies while its delete is in flight", "dies"],
    ] as const)("a rebind that reaches its seal step after the cleanup's re-read keeps its entry when the cleanup %s (Rex 2)", async (_, mode) => {
      const h = await w.mkUser(uniq("ra2"));
      const auth = new SoftAuthenticator();
      await w.bindPasskey(h, auth);
      const r = await reg(auth);
      const live = await session(h);
      const real = w.ring.removeLookupEntry.bind(w.ring);
      let rebind: ReturnType<typeof bindPasskey> | undefined;
      const spy = vi.spyOn(w.ring, "removeLookupEntry").mockImplementation(async (...args) => {
        if (!rebind) {
          // The cleanup has re-read the record without the credential; the rebind starts and either commits (no lock) or waits on the cleanup's lock.
          let over = false;
          rebind = bindPasskey(deps(), live, r, "again");
          void rebind.finally(() => (over = true)).catch(() => undefined);
          await advisoryWaiter(() => over);
        }
        if (mode === "dies") {
          // The cleanup's item-store connection dies before its delete lands: the credential lock is released, the rebind takes it and commits.
          await w.k.db.pool.query("select pg_terminate_backend(pid) from pg_locks where locktype = 'advisory' and classid = $1 and objsubid = 2 and granted", [
            CREDENTIAL_LOCK_CLASS,
          ]);
          expect((await rebind).kind).toBe("ok");
        }
        const out = await real(...args);
        if (mode === "stops") throw new Error("stopped");
        return out;
      });
      // A checked-out client whose backend is terminated between statements emits `error`; the cleanup's connection is the one that dies here.
      const connect = w.k.db.app.connect.bind(w.k.db.app) as () => Promise<PoolClient>;
      const quiet = vi.spyOn(w.k.db.app, "connect").mockImplementation((async () => (await connect()).on("error", () => undefined)) as never);
      try {
        expect((await hooked.changeRecord(h, (rec) => void (rec.passkeys = []))).kind).toBe("ok");
      } finally {
        spy.mockRestore();
        quiet.mockRestore();
      }
      if (!rebind) throw new Error("no rebind");
      expect((await rebind).kind).toBe("ok");
      expect(await credentialsOf(h)).toEqual([auth.id]);
      expect(await entryOf(auth.id)).toBe(h);
    });

    it("with the step after the commit failing: the record commits, the entry stays, one content-free log line, and the credential no longer verifies", async () => {
      const name = uniq("sf");
      const h = await w.mkUser(name);
      await w.bindTotp(h);
      const auth = new SoftAuthenticator();
      await w.bindPasskey(h, auth);
      stepHook = (n) => {
        if (n === "after_commit_before_entry_removal") throw new Error("injected");
      };
      const before = storeLogs.length;
      try {
        expect((await hooked.changeRecord(h, (rec) => void (rec.passkeys = []))).kind).toBe("ok");
      } finally {
        stepHook = undefined;
      }
      expect(await credentialsOf(h)).toEqual([]);
      expect(await entryOf(auth.id)).toBe(h);
      expect(storeLogs.slice(before)).toEqual(["credential entry not removed: error"]);
      // Second-factor sign-in: the password, then the passkey the record no longer holds.
      const b = w.browser();
      expect((await b.signin(name, PASSWORD)).statusCode).toBe(200);
      const so = (await b.json("/webauthn/options", { purpose: "signin" })).json<{ challenge: string }>();
      expect((await b.json("/webauthn/verify", { purpose: "signin", response: auth.assert(so.challenge) })).statusCode).toBe(401);
      // Step-up in a page session that signed in with the TOTP factor.
      const s = await w.sessions.createPageSession(h, { secondFactorAt: w.clock.now(), factorKind: "totp" });
      const u = w.browser();
      u.jar.set("__Host-witan_session", s.cookie);
      await u.req("GET", "/account/factors");
      const uo = (await u.json("/webauthn/options", { purpose: "stepup" })).json<{ challenge: string }>();
      expect((await u.json("/webauthn/verify", { purpose: "stepup", response: auth.assert(uo.challenge) })).statusCode).toBe(401);
    });
  });

  it("no log line, audit record or notice carries the credential ID or its entry (a canary credential through binding and removal)", async () => {
    const name = uniq("cn");
    const h = await w.mkUser(name);
    const auth = new SoftAuthenticator();
    const b = w.browser();
    expect((await b.signin(name, PASSWORD)).statusCode).toBe(303);
    await b.req("GET", "/account/factors");
    const opts = (await b.json("/webauthn/options", { purpose: "register" })).json<{ challenge: string }>();
    expect((await b.json("/webauthn/verify", { purpose: "register", response: auth.register(opts.challenge), name: "k" })).statusCode).toBe(200);
    const entry = mac(auth.id);
    stepHook = (n) => {
      if (n === "after_commit_before_entry_removal") throw new Error("injected");
    };
    try {
      await hooked.changeRecord(h, (rec) => void (rec.passkeys = []));
    } finally {
      stepHook = undefined;
    }
    expect((await w.store.changeRecord(h, (rec) => void (rec.passkeys = []))).kind).toBe("ok");
    const text = [
      ...w.logs,
      ...storeLogs,
      JSON.stringify((await w.k.db.pool.query("select * from audit_records")).rows),
      JSON.stringify((await w.k.db.pool.query("select * from notices")).rows),
    ].join("\n");
    const id = Buffer.from(auth.id, "base64url");
    for (const needle of [auth.id, id.toString("hex"), id.toString("base64"), entry.toString("hex"), entry.toString("base64"), entry.toString("base64url")]) {
      expect(text.includes(needle)).toBe(false);
    }
  });

  describe("scan: no caller removes a credential entry by itself (Global constraints)", () => {
    const SRC = new URL("../../src/", import.meta.url).pathname;
    const walk = (d: string): string[] => readdirSync(d).flatMap((f) => (statSync(join(d, f)).isDirectory() ? walk(join(d, f)) : f.endsWith(".ts") ? [join(d, f)] : []));

    it("removeLookupEntry with a credential MAC appears only in accounts/store.ts, accounts/enrol.ts and directory/", () => {
      const files = walk(SRC).map((p) => ({ rel: relative(SRC, p), text: readFileSync(p, "utf8") }));
      const bad = files
        // A file that uses the credential MAC and removes an entry other than a name entry (the seam's user delete removes a name entry by its name MAC).
        .filter((f) => /credential-mac\.js|credentialMac\(/.test(f.text) && f.text.split("\n").some((l) => /\bremoveLookupEntry\(/.test(l) && !/builtinNameMac\(/.test(l)))
        .map((f) => f.rel)
        .filter((rel) => rel !== "accounts/store.ts" && rel !== "accounts/enrol.ts" && !rel.startsWith("directory/"));
      expect(bad).toEqual([]);
      // and the store is the one that does it
      expect(files.find((f) => f.rel === "accounts/store.ts")?.text).toMatch(/removeLookupEntry\(credentialMac\(/);
    });
  });
});
