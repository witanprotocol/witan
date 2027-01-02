// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Signing key rotation and revocation from the admin page (plan Task 12; REQ-ADM-071, REQ-SEC-065 items 2 and 3, REQ-SEC-067, REQ-CRYPT-114, REQ-AUD-021;
// #277 item 4; Cass R2-I2, R3-N1). The command of the local operator runs the same service and is covered on the built CLI in test/cli/keys.test.ts.
import { randomUUID } from "node:crypto";
import { decodeProtectedHeader, jwtVerify } from "jose";
import pg from "pg";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { surviveLostConnections } from "../../src/db/lost-connection.js";
import type { AdminActor, FormToken, SigningKeyId } from "../../src/admin/api.js";
import { listKeys, revokeKey, rotateKey, type KeyServiceDeps } from "../../src/admin/keys.js";
import { AuditUnavailable } from "../../src/audit/errors.js";
import { pageActor } from "../../src/audit/index.js";
import { runtimeConfig } from "../../src/db/roles.js";
import { prepareRevoke, type KeyActor } from "../../src/keys/signing-admin.js";
import { createSigner, newSigningKey, type Signer } from "../../src/oauth/signer.js";
import { NO_WAIT, startFactorWorld, type FactorWorld } from "../helpers/factors.js";

const uniq = (p: string): string => `${p}${randomUUID().slice(0, 8)}`;

// R3-3: a test may hold the signer inside the import of a current key's private part, the await of a re-read between its read and its install.
const hold = vi.hoisted(() => ({ importPkcs8: undefined as undefined | (() => Promise<void>) }));
vi.mock("jose", async (original) => {
  const real = await original<typeof import("jose")>();
  return {
    ...real,
    importPKCS8: async (...args: Parameters<typeof real.importPKCS8>) => {
      await hold.importPkcs8?.();
      return real.importPKCS8(...args);
    },
  };
});

describe("signing keys on the admin page", () => {
  let w: FactorWorld;
  let d: KeyServiceDeps;
  let a: AdminActor;
  let here: Signer;
  let other: Signer;
  let ringOwner: pg.Pool;

  beforeAll(async () => {
    w = await startFactorWorld();
    await w.boot({ throttle: NO_WAIT });
    const signer = () => createSigner({ keys: w.k.keys, ring: w.ring, clock: w.clock, log: () => undefined, reloadMs: 0 });
    here = await signer();
    other = await signer();
    d = {
      pool: w.k.db.app,
      audit: w.audit.audit,
      accounts: w.store,
      ring: w.ring,
      keys: w.k.keys,
      clock: w.clock,
      records: w.store,
      totpDisabled: (h) => w.guard.totpDisabled(h),
      sessions: w.sessions,
      signer: here,
    };
    a = await admin();
    ringOwner = new pg.Pool({ connectionString: w.k.db.cfg.keyringDatabaseUrl, max: 2 });
    surviveLostConnections(ringOwner);
  });
  afterAll(async () => {
    here?.stop?.();
    other?.stop?.();
    await ringOwner?.end();
    await w?.stop();
  });

  const pool = () => w.k.db.pool;
  async function admin(): Promise<AdminActor> {
    const handle = await w.mkUser(uniq("adm"), { admin: true });
    await w.bindTotp(handle);
    const s = await w.sessions.createPageSession(handle, { factorKind: "totp", secondFactorAt: w.clock.now() });
    return { handle, pageSessionId: s.id } as AdminActor;
  }
  const states = async () => Object.fromEntries((await w.ring.signingKeyRows()).map((r) => [r.kid, r.state]));
  const current = async () => (await w.ring.signingKeyRows()).find((r) => r.state === "current")?.kid as string;
  const rotateForm = async (): Promise<FormToken> => (await listKeys(d, a)).forms["key.rotate"] as FormToken;
  const revokeForm = async (kid: string): Promise<FormToken> => (await listKeys(d, a)).revokeForms[kid as SigningKeyId] as FormToken;
  const record = async (action: string, kid: string) =>
    (
      await pool().query<{ action_id: string; attrs: Record<string, string>; refs: [string, string, string][] }>(
        "select action_id, attrs, refs from audit_records where action = $1 and refs::text like '%' || $2 || '%' order by seq desc limit 1",
        [action, kid],
      )
    ).rows[0];
  const keyLog = async (actionId: string) =>
    (
      await ringOwner.query<{ event: string; key_id: string; trigger: string; detail: Record<string, string> }>(
        "select event, key_id, trigger, detail from key_log where action_id = $1 order by id",
        [actionId],
      )
    ).rows;
  const sign = (s: Signer) => s.sign({}, { sub: "t", iat: Math.floor(w.clock.now().getTime() / 1000) });
  const verifies = async (s: Signer, token: string): Promise<boolean> => {
    try {
      await jwtVerify(
        token,
        async (h) => {
          const key = s.verificationKey(h.kid as string) ?? (await s.lookup?.(h.kid as string));
          if (!key) throw new Error("no key");
          return key;
        },
        { currentDate: w.clock.now() },
      );
      return true;
    } catch {
      return false;
    }
  };
  const insertCurrent = async (p: pg.Pool) => {
    const k = await newSigningKey(w.k.keys);
    return p.query("insert into signing_keys (kid, alg, public_jwk, sealed_private, org_key_version, state) values ($1, $2, $3, $4, $5, 'current')", [
      k.kid,
      k.alg,
      JSON.stringify(k.publicJwk),
      k.sealedPrivate,
      k.orgKeyVersion,
    ]);
  };

  it("lists every key of the set by ID with current or retired, and offers rotate and revoke", async () => {
    const list = await listKeys(d, a);
    expect(list.keys).toEqual([{ keyId: await current(), state: "current" }]);
    expect(list.forms["key.rotate"]).toBeTruthy();
    expect(Object.keys(list.revokeForms)).toEqual([await current()]);
  });

  it("refuses a rotation without a reason from the list, and writes nothing", async () => {
    const before = await current();
    expect(await rotateKey(d, a, await rotateForm(), { reason: null })).toMatchObject({ kind: "invalid", fields: { reason: "reason_missing" } });
    expect(await rotateKey(d, a, await rotateForm(), { reason: "because" as never })).toMatchObject({ kind: "invalid" });
    expect(await current()).toBe(before);
  });

  it("rotates: the record first, then one keyring change with the actor and action_id; every admin gets the notice with the key ID", async () => {
    const old = await current();
    const oldToken = await sign(here);
    expect(await rotateKey(d, a, await rotateForm(), { reason: "precaution" })).toEqual({ kind: "done", line: "key_rotated" });
    const now = await current();
    expect(now).not.toBe(old);
    expect((await states())[old]).toBe("retired");
    const rec = await record("signing_key.rotate", old);
    expect(rec?.attrs).toEqual({ reason: "precaution" });
    expect(rec?.refs).toEqual([
      ["signing_key", old, "retired"],
      ["signing_key", now, "new"],
    ]);
    expect(await keyLog(rec?.action_id as string)).toEqual([
      { event: "signing_key_retired", key_id: old, trigger: "rotate", detail: { actor: a.handle } },
      { event: "signing_key_created", key_id: now, trigger: "rotate", detail: { actor: a.handle } },
    ]);
    // This instance signs with the new key at once; the retired key still verifies here and on another instance after its re-read.
    expect(here.currentKid()).toBe(now);
    await other.refresh?.();
    expect(other.currentKid()).toBe(now);
    expect(await verifies(here, oldToken)).toBe(true);
    expect(await verifies(other, oldToken)).toBe(true);
    // REQ-SEC-007: the JWK Set holds the current key and the retired one within its 20 minutes, public parameters only.
    expect(new Set(here.publicJwks().map((j) => j.kid))).toEqual(new Set([old, now]));
    expect(here.publicJwks().every((j) => !("d" in j))).toBe(true);
    const notices = (
      await pool().query<{ person_handle: string; key_id: string; actor_role: string }>("select person_handle, key_id, actor_role from notices where kind = 'signing_key_rotated'")
    ).rows;
    expect(notices.map((n) => n.person_handle)).toContain(a.handle);
    expect(new Set(notices.map((n) => n.key_id))).toEqual(new Set([old]));
    expect(new Set(notices.map((n) => n.actor_role))).toEqual(new Set(["admin"]));
  });

  it("a rotate form from before another rotation is stale and changes nothing", async () => {
    const token = await rotateForm();
    expect(await rotateKey(d, a, await rotateForm(), { reason: "staff_change" })).toEqual({ kind: "done", line: "key_rotated" });
    const after = await states();
    expect(await rotateKey(d, a, token, { reason: "staff_change" })).toMatchObject({ kind: "stale" });
    expect(await states()).toEqual(after);
  });

  it("revoking the current key destroys it with its private part and makes a new one at once; this instance stops trusting it at once", async () => {
    const victim = await current();
    const token = await sign(here);
    await other.refresh?.();
    expect(await verifies(other, token)).toBe(true);
    expect(await revokeKey(d, a, await revokeForm(victim), victim as SigningKeyId, { reason: "key_exposed" })).toEqual({ kind: "done", line: "key_revoked_rotate_org" });
    expect((await w.ring.signingKeyRows()).find((r) => r.kid === victim)).toMatchObject({ state: "destroyed", sealedPrivate: null });
    const replacement = await current();
    expect(replacement).not.toBe(victim);
    const rec = await record("signing_key.revoke", victim);
    expect(rec?.attrs).toEqual({ was_current: "true", private_part: "destroyed", reason: "key_exposed" });
    expect(await keyLog(rec?.action_id as string)).toEqual([
      { event: "signing_key_revoked", key_id: victim, trigger: "revoke", detail: { actor: a.handle, replacing_key_id: replacement } },
      { event: "signing_key_created", key_id: replacement, trigger: "revoke", detail: { actor: a.handle } },
    ]);
    expect(await verifies(here, token)).toBe(false);
    expect(here.publicJwks().map((j) => j.kid)).not.toContain(victim);
    // Another instance stops at its next re-read (the bound of one interval, docs/operators.md).
    await other.refresh?.();
    expect(await verifies(other, token)).toBe(false);
    expect(other.publicJwks().map((j) => j.kid)).not.toContain(victim);
    const n = (await pool().query<{ key_id: string }>("select key_id from notices where kind = 'signing_key_revoked' and person_handle = $1", [a.handle])).rows;
    expect(n).toEqual([{ key_id: victim }]);
  });

  it("revoking a retired key leaves the current one", async () => {
    const before = await current();
    expect(await rotateKey(d, a, await rotateForm(), { reason: "precaution" })).toMatchObject({ kind: "done" });
    const now = await current();
    expect(await revokeKey(d, a, await revokeForm(before), before as SigningKeyId, { reason: "staff_change" })).toEqual({ kind: "done", line: "key_revoked" });
    expect(await current()).toBe(now);
    expect((await states())[before]).toBe("destroyed");
    expect((await record("signing_key.revoke", before))?.attrs).toMatchObject({ was_current: "false" });
  });

  // REQ-AUD-021 (Remy I3, Rex, Cass M6): the record commits first; a keyring change that fails after it, or a stop between the two (the seam's fault
  // point), appends action.failed under the same action_id and changes nothing, and this instance keeps signing with the current key.
  const failingRing = (op: "rotate" | "revoke") =>
    Object.assign(Object.create(w.ring) as typeof w.ring, {
      [op === "rotate" ? "rotateSigningKey" : "revokeSigningKey"]: async () => Promise.reject(new Error("keyring down")),
    });
  const runOp = async (op: "rotate" | "revoke", dd: KeyServiceDeps) => {
    const cur = await current();
    return op === "rotate"
      ? rotateKey(dd, a, await rotateForm(), { reason: "other" })
      : revokeKey(dd, a, await revokeForm(cur), cur as SigningKeyId, { reason: "key_exposed" });
  };
  const stillSigns = async (kid: string) => {
    expect(here.currentKid()).toBe(kid);
    expect(await verifies(here, await sign(here))).toBe(true);
  };
  it.each([
    ["rotate", "the keyring refuses"],
    ["rotate", "the seam's signing_key_after_audit error"],
    ["revoke", "the keyring refuses"],
    ["revoke", "the seam's signing_key_after_audit error"],
  ] as const)("%s: a keyring change that fails after its record (%s): action.failed with the same action_id, the answer is unavailable, nothing changed", async (op, why) => {
    await here.refresh?.();
    const before = await states();
    const cur = await current();
    const over: Partial<KeyServiceDeps> =
      why === "the keyring refuses"
        ? { ring: failingRing(op) }
        : {
            step: async (name) => {
              if (name === "signing_key_after_audit") throw new Error("injected fault");
            },
          };
    expect(await runOp(op, { ...d, ...over })).toEqual({ kind: "unavailable" });
    const action = op === "rotate" ? "signing_key.rotate" : "signing_key.revoke";
    const rows = (await pool().query<{ action: string; action_id: string; attrs: Record<string, string> }>("select action, action_id, attrs from audit_records order by seq desc limit 2")).rows.reverse();
    expect(rows.map((r) => r.action)).toEqual([action, "action.failed"]);
    expect(rows[1]?.action_id).toBe(rows[0]?.action_id);
    expect(rows[1]?.attrs).toEqual({ failed_action: action });
    expect(await states()).toEqual(before);
    await stillSigns(cur);
  });

  it.each(["rotate", "revoke"] as const)("%s: an audit append that fails writes no record, changes no key, and this instance keeps signing", async (op) => {
    await here.refresh?.();
    const before = await states();
    const cur = await current();
    const lastSeq = async () => (await pool().query<{ seq: string }>("select max(seq) as seq from audit_records")).rows[0]?.seq;
    const seq = await lastSeq();
    const audit = Object.assign(Object.create(d.audit) as typeof d.audit, { append: async () => Promise.reject(new AuditUnavailable()) });
    expect(await runOp(op, { ...d, audit })).toEqual({ kind: "unavailable" });
    expect(await lastSeq()).toBe(seq);
    expect(await states()).toEqual(before);
    await stillSigns(cur);
  });

  // REQ-SEC-067 item 3 (Rex, round 2): once a revocation is accepted, this instance issues and accepts nothing under the key while the record and the
  // keyring change are under way; the drop is permanent on commit, and a failed action resumes the key only after a fresh read finds it still current.
  it.each([
    ["the audit append", "commits"],
    ["the keyring change", "commits"],
    ["the audit append", "fails"],
    ["the keyring change", "fails"],
  ] as const)("revoke: while %s is in progress the key neither signs nor verifies here; then the action %s", async (stage, outcome) => {
    await here.refresh?.();
    const cur = await current();
    const token = await sign(here);
    const seen: boolean[] = [];
    const during = async () => {
      seen.push(await here.sign({}, { sub: "t" }).then(() => true, () => false));
      seen.push(here.verificationKey(cur) !== undefined);
    };
    const over: Partial<KeyServiceDeps> =
      stage === "the audit append"
        ? {
            audit: Object.assign(Object.create(d.audit) as typeof d.audit, {
              append: async (...args: Parameters<typeof d.audit.append>) => {
                await during();
                if (outcome === "fails") throw new AuditUnavailable();
                return d.audit.append(...args);
              },
            }),
          }
        : {
            ring: Object.assign(Object.create(w.ring) as typeof w.ring, {
              revokeSigningKey: async (...args: Parameters<typeof w.ring.revokeSigningKey>) => {
                await during();
                if (outcome === "fails") throw new Error("keyring down");
                return w.ring.revokeSigningKey(...args);
              },
            }),
          };
    const answer = await revokeKey({ ...d, ...over }, a, await revokeForm(cur), cur as SigningKeyId, { reason: "key_exposed" });
    expect(seen).toEqual([false, false]);
    if (outcome === "commits") {
      expect(answer).toMatchObject({ kind: "done" });
      expect(await verifies(here, token)).toBe(false);
      expect(here.currentKid()).not.toBe(cur);
    } else {
      expect(answer).toEqual({ kind: "unavailable" });
      await stillSigns(cur);
      expect(await verifies(here, token)).toBe(true);
    }
  });

  it("revoke that fails while the keyring cannot be read: the key stays paused until a read finds it still current", async () => {
    await here.refresh?.();
    const cur = await current();
    let unreadable = false;
    const ring = Object.assign(Object.create(w.ring) as typeof w.ring, {
      revokeSigningKey: async () => {
        unreadable = true;
        throw new Error("keyring down");
      },
    });
    const real = w.ring.signingKeyRows.bind(w.ring);
    const rows = w.ring.signingKeyRows;
    w.ring.signingKeyRows = async () => {
      if (unreadable) throw new Error("keyring down");
      return real();
    };
    try {
      expect(await revokeKey({ ...d, ring }, a, await revokeForm(cur), cur as SigningKeyId, { reason: "key_exposed" })).toEqual({ kind: "unavailable" });
      await expect(here.sign({}, { sub: "t" })).rejects.toThrow();
      unreadable = false;
      await here.refresh?.();
      await stillSigns(cur);
    } finally {
      w.ring.signingKeyRows = rows;
    }
  });

  // Rex, round 2 recheck item 6 (fix round 3, R3-2): two revocations of one key each hold a pause of their own. One failing does not lift the other's;
  // the last one failing lifts it only once a read that started after it finds the key still current; a committed one drops the key for good.
  it("two revocations of one key: one failing keeps the key paused while the other is pending, and the last failing resumes it after a fresh read", async () => {
    await here.refresh?.();
    const cur = await current();
    const actor: KeyActor = { kind: "admin", handle: a.handle, audit: pageActor({ handle: a.handle, kind: "full" }) };
    const sd = { pool: d.pool, keys: d.keys, ring: d.ring, clock: d.clock, signer: here };
    const paused = async (): Promise<boolean> => (await here.sign({}, { sub: "t" }).then(() => false, () => true)) && here.verificationKey(cur) === undefined;
    const two = async () => [await prepareRevoke(sd, actor, cur, "key_exposed"), await prepareRevoke(sd, actor, cur, "key_exposed")] as const;
    const [p1, p2] = await two();
    p1?.pause?.();
    p2?.pause?.();
    await p1?.resume?.();
    // A read that finds the key current does not lift the pending revocation's pause.
    await here.refresh?.().catch(() => undefined);
    expect(await paused()).toBe(true);
    await p2?.resume?.();
    await stillSigns(cur);
    // Two again: one commits (the keyring change drops the key), then the other fails; the drop stands.
    const [p3, p4] = await two();
    p3?.pause?.();
    p4?.pause?.();
    await p3?.change(randomUUID() as never);
    await p4?.resume?.();
    await here.refresh?.();
    expect(here.verificationKey(cur)).toBeUndefined();
    expect(here.currentKid()).not.toBe(cur);
  });

  // Rex, round 3 recheck item 1 (fix round 4, R4-1): an audit collision reruns the action; one revocation request holds one pause across its retries,
  // and a request that does not commit lifts it after a fresh read, also when a retry finds the key changed and ends stale.
  it.each(["every attempt collides on the audit chain", "a retry finds the key rotated meanwhile"] as const)(
    "revoke whose audit append is retried (%s): the request's one pause is lifted, the key verifies and is published here again",
    async (how) => {
      await here.refresh?.();
      const cur = await current();
      const token = await sign(here);
      let calls = 0;
      const audit = Object.assign(Object.create(d.audit) as typeof d.audit, {
        append: async () => {
          calls += 1;
          if (how === "a retry finds the key rotated meanwhile") await w.ring.rotateSigningKey(cur, await newSigningKey(w.k.keys), { actionId: randomUUID() as never, actor: "t", at: w.clock.now() });
          throw Object.assign(new Error("collision"), { code: "23505", constraint: "audit_records_pkey" });
        },
      });
      const answer = await revokeKey({ ...d, audit }, a, await revokeForm(cur), cur as SigningKeyId, { reason: "key_exposed" });
      if (how === "every attempt collides on the audit chain") {
        expect(calls).toBe(3);
        expect(answer).toEqual({ kind: "unavailable" });
        await stillSigns(cur);
      } else {
        expect(calls).toBe(1);
        expect(answer).toMatchObject({ kind: "stale" });
        await stillSigns(await current());
      }
      expect(await verifies(here, token)).toBe(true);
      expect(here.publicJwks().map((j) => j.kid)).toContain(cur);
    },
  );

  // Rex, round 2 recheck (fix round 3, R3-3): the read after a failed revocation must not lift the pause before it installs the keys it rebuilt. While a
  // revocation of the current key fails, another instance rotates it; the read finds it retired (still usable) and opens the new key, and a sign call
  // in that wait must not sign under the retired key.
  it("a failed revocation's read lifts the pause only with the rebuilt keys: nothing signs under a key a concurrent rotation retired", async () => {
    await here.refresh?.();
    const cur = await current();
    const actor: KeyActor = { kind: "admin", handle: a.handle, audit: pageActor({ handle: a.handle, kind: "full" }) };
    const p = await prepareRevoke({ pool: d.pool, keys: d.keys, ring: d.ring, clock: d.clock, signer: here }, actor, cur, "key_exposed");
    p?.pause?.();
    await w.ring.rotateSigningKey(cur, await newSigningKey(w.k.keys), { actionId: randomUUID() as never, actor: "t", at: w.clock.now() });
    let entered!: () => void;
    const inside = new Promise<void>((r) => (entered = r));
    let release!: () => void;
    const gate = new Promise<void>((r) => (release = r));
    hold.importPkcs8 = async () => {
      hold.importPkcs8 = undefined;
      entered();
      await gate;
    };
    const kidOf = (): Promise<string | null> => here.sign({}, { sub: "t" }).then((t) => decodeProtectedHeader(t).kid ?? null, () => null);
    try {
      const resumed = p?.resume?.();
      await inside;
      expect(await kidOf(), "no token under the retired key while the read opens its replacement").toBeNull();
      release();
      await resumed;
    } finally {
      hold.importPkcs8 = undefined;
      release();
    }
    expect(await kidOf()).toBe(await current());
    // The retired key is in its 20 minutes: the read kept it for verifying, so the scenario is the one where the pause alone kept it from signing.
    expect(here.verificationKey(cur)).toBeDefined();
  });

  it("two concurrent rotations of the same current key: one wins, the other is refused, one current key remains", async () => {
    const cur = await current();
    const change = { actionId: randomUUID() as never, actor: "t", at: w.clock.now() };
    const [k1, k2] = [await newSigningKey(w.k.keys), await newSigningKey(w.k.keys)];
    const results = await Promise.allSettled([w.ring.rotateSigningKey(cur, k1, change), w.ring.rotateSigningKey(cur, k2, change)]);
    expect(results.map((r) => r.status).sort()).toEqual(["fulfilled", "rejected"]);
    expect(Object.values(await states()).filter((s) => s === "current")).toHaveLength(1);
  });

  it("the key states are one-way for the serving credentials, and there is at most one current key", async () => {
    const app = new pg.Pool({ connectionString: runtimeConfig(w.k.db.cfg).keyringDatabaseUrl, max: 1 });
    surviveLostConnections(app);
    try {
      const rows = await w.ring.signingKeyRows();
      const destroyed = rows.find((r) => r.state === "destroyed")?.kid as string;
      const cur = rows.find((r) => r.state === "current")?.kid as string;
      await expect(app.query("update signing_keys set state = 'retired' where kid = $1", [destroyed])).rejects.toThrow(/a destroyed signing key does not change/);
      await expect(app.query("update signing_keys set sealed_private = $2 where kid = $1", [destroyed, Buffer.alloc(32)])).rejects.toThrow(/does not change/);
      await expect(insertCurrent(app)).rejects.toThrow(/signing_keys_one_current/);
      await app.query("update signing_keys set state = 'retired' where kid = $1", [cur]);
      await expect(app.query("update signing_keys set state = 'current' where kid = $1", [cur])).rejects.toThrow(/does not become current again/);
      await expect(app.query("update signing_keys set retired_at = retired_at + interval '1 hour' where kid = $1", [cur])).rejects.toThrow(/does not move later/);
      await expect(app.query("update signing_keys set retired_at = null where kid = $1", [cur])).rejects.toThrow(/does not move later/);
      await insertCurrent(app);
    } finally {
      await app.end();
    }
  });

  it("a retired key verifies for 20 minutes by the database clock, then leaves the set; the scheduled destroy writes its key log entry", async () => {
    await here.refresh?.();
    const old = await current();
    const token = await sign(here);
    expect(await rotateKey(d, a, await rotateForm(), { reason: "precaution" })).toMatchObject({ kind: "done" });
    expect(await verifies(here, token)).toBe(true);
    // 21 minutes later by the database clock: the row's time is moved back as the owner, which the serving role may not do.
    await ringOwner.query("update signing_keys set retired_at = now() - interval '21 minutes' where kid = $1", [old]);
    expect((await w.ring.signingKeyRows()).find((r) => r.kid === old)?.usable).toBe(false);
    await here.refresh?.();
    expect(await verifies(here, token)).toBe(false);
    expect(here.publicJwks().map((j) => j.kid)).not.toContain(old);
    expect((await listKeys(d, a)).keys.map((k) => k.keyId)).not.toContain(old);
    expect(await w.ring.destroyExpiredSigningKeys(w.clock.now())).toContain(old);
    expect((await w.ring.signingKeyRows()).find((r) => r.kid === old)).toMatchObject({ state: "destroyed", sealedPrivate: null });
    const log = (await ringOwner.query<{ trigger: string; reason: string }>("select trigger, reason from key_log where event = 'signing_key_destroyed' and key_id = $1", [old])).rows;
    expect(log).toEqual([{ trigger: "periodic", reason: "retired_expired" }]);
  });
});
