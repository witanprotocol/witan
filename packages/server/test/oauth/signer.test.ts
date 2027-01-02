// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { createHash } from "node:crypto";
import { decodeProtectedHeader, jwtVerify, importJWK, SignJWT, generateKeyPair, exportJWK, type CryptoKey } from "jose";
import pg from "pg";
import { runner } from "node-pg-migrate";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { surviveLostConnections } from "../../src/db/lost-connection.js";
import { KeyServiceUnavailable } from "../../src/crypto/key-service.js";
import { createSigner, newSigningKey, SIGNER_RELOAD_MS, SIGNER_REVOCATION_BOUND_MS } from "../../src/oauth/signer.js";
import { createTokenService, InvalidToken } from "../../src/oauth/tokens.js";
import { createKeyringOwner } from "../../src/keyring/store.js";
import { startKeyed, type Keyed } from "../helpers/keys.js";

const PKCS8_P256_PREFIX = "308187020100301306072a8648ce3d020106082a8648ce3d030107";
const SEC1_P256_PREFIX = "30770201010420";

/** Every row of every table of a database as lowercase JSON text, with bytea values as hex. */
async function dumpAll(url: string): Promise<string> {
  const c = new pg.Client({ connectionString: url });
  await c.connect();
  try {
    const t = await c.query<{ s: string; t: string }>("select table_schema as s, table_name as t from information_schema.tables where table_schema not in ('pg_catalog','information_schema') and table_type = 'BASE TABLE'");
    let out = "";
    for (const r of t.rows) {
      const rows = await c.query(`select row_to_json(x)::text as j from "${r.s}"."${r.t}" x`);
      out += rows.rows.map((x: { j: string }) => x.j).join("\n").toLowerCase();
    }
    return out;
  } finally {
    await c.end();
  }
}

describe("sealed signing key (REQ-CRYPT-031, 123)", () => {
  let k: Keyed;
  beforeAll(async () => {
    k = await startKeyed();
  });
  afterAll(async () => {
    await k.stop();
  });

  it("creates one ES256 key on the first start, sealed in the keyring, and logs it", async () => {
    const signer = await createSigner({ keys: k.keys, ring: k.ring, clock: k.clock, log: () => undefined });
    expect(signer.currentKid()).toMatch(/\S/);
    const owner = await createKeyringOwner(k.db.cfg);
    const rows = await owner.signingKeyRows();
    const log = await owner.allKeyLog();
    await owner.close();
    expect(rows).toHaveLength(1);
    expect(rows[0]).toMatchObject({ state: "current", alg: "ES256" });
    expect(rows[0]?.sealedPrivate?.length).toBeGreaterThan(60);
    expect(log.map((e) => e.event)).toContain("signing_key_created");
    // A second start reuses it.
    const again = await createSigner({ keys: k.keys, ring: k.ring, clock: k.clock, log: () => undefined });
    expect(again.currentKid()).toBe(signer.currentKid());
    const owner2 = await createKeyringOwner(k.db.cfg);
    expect(await owner2.signingKeyRows()).toHaveLength(1);
    await owner2.close();
  });

  it("no row in either database holds a JWK d member or the DER prefix of a PKCS#8 or SEC1 EC private key", async () => {
    await createSigner({ keys: k.keys, ring: k.ring, clock: k.clock, log: () => undefined });
    for (const url of [k.db.cfg.databaseUrl, k.db.cfg.keyringDatabaseUrl]) {
      const all = await dumpAll(url);
      expect(all).not.toMatch(/"d"\s*:/);
      expect(all).not.toContain(PKCS8_P256_PREFIX);
      expect(all).not.toContain(SEC1_P256_PREFIX);
      expect(all).not.toContain("begin private key");
    }
  });

  it("signs tokens that verify against the published key, and the private key is not extractable", async () => {
    const signer = await createSigner({ keys: k.keys, ring: k.ring, clock: k.clock, log: () => undefined });
    const jws = await signer.sign({ typ: "at+jwt" }, { sub: "x", exp: Math.floor(Date.now() / 1000) + 60 });
    const kid = decodeProtectedHeader(jws).kid as string;
    expect(kid).toBe(signer.currentKid());
    const jwk = signer.publicJwks().find((j) => j.kid === kid);
    expect(jwk).toBeDefined();
    expect(jwk).not.toHaveProperty("d");
    await expect(jwtVerify(jws, await importJWK({ ...jwk, alg: "ES256" }, "ES256"))).resolves.toBeDefined();
    expect(signer.verificationKey(kid)).toBeDefined();
    expect(signer.verificationKey("nope")).toBeUndefined();
  });

  it("a sealed key whose row was moved to another kid does not open (the AAD binds the kid)", async () => {
    const owner = await createKeyringOwner(k.db.cfg);
    const pool = new pg.Pool({ connectionString: k.db.cfg.keyringDatabaseUrl });
    surviveLostConnections(pool);
    await pool.query("update signing_keys set kid = kid || 'x'");
    await owner.close();
    await expect(createSigner({ keys: k.keys, ring: k.ring, clock: k.clock, log: () => undefined })).rejects.toThrow();
    await pool.query("update signing_keys set kid = left(kid, length(kid) - 1)");
    await pool.end();
  });

  // Cass B1: a row whose `usable` is not true (SQL NULL included) is not trusted; only a usable retired row verifies.
  it("a retired row with usable null is neither published nor used to verify", async () => {
    const first = await createSigner({ keys: k.keys, ring: k.ring, clock: k.clock, log: () => undefined, reloadMs: 0 });
    const old = first.currentKid();
    await k.ring.rotateSigningKey(old, await newSigningKey(k.keys), { actionId: "a-usable-null", actor: "local_operator", at: k.clock.now() });
    const nulled = new Proxy(k.ring, {
      get: (t, p, r) =>
        p === "signingKeyRows"
          ? async () => (await t.signingKeyRows()).map((x) => (x.state === "retired" ? { ...x, usable: null } : x))
          : (Reflect.get(t, p, r) as unknown),
    });
    const signer = await createSigner({ keys: k.keys, ring: nulled as typeof k.ring, clock: k.clock, log: () => undefined, reloadMs: 0 });
    expect(signer.verificationKey(old)).toBeUndefined();
    expect(signer.publicJwks().map((j) => j.kid)).not.toContain(old);
    const plain = await createSigner({ keys: k.keys, ring: k.ring, clock: k.clock, log: () => undefined, reloadMs: 0 });
    expect(plain.verificationKey(old)).toBeDefined();
  });

  // Rex blocking, Cass M5 (REQ-SEC-067 item 3), round 2: with the production defaults (no interval or bound passed), keys read more than 10 seconds
  // ago are not used while the keyring cannot be read, and the periodic re-read starts early enough that a good read lands inside those 10 seconds.
  it("with the defaults, stops signing, verifying and publishing 10 s after its last good read, re-reads before then, and resumes on a good read", async () => {
    let failing = false;
    let reads = 0;
    const flaky = new Proxy(k.ring, {
      get: (t, p, r) =>
        p === "signingKeyRows"
          ? async () => {
              reads += 1;
              if (failing) throw new Error("keyring unreachable");
              return t.signingKeyRows();
            }
          : (Reflect.get(t, p, r) as unknown),
    });
    let mono = 0;
    vi.useFakeTimers({ toFake: ["setInterval", "clearInterval"] });
    const signer = await createSigner({ keys: k.keys, ring: flaky as typeof k.ring, clock: k.clock, log: () => undefined, monotonic: () => mono });
    try {
      const kid = signer.currentKid();
      const token = await signer.sign({}, { sub: "x" });
      // No re-read at all: the startup read holds for exactly 10 s and not a millisecond more.
      mono = 10_000;
      expect(signer.verificationKey(kid)).toBeDefined();
      await expect(signer.sign({}, { sub: "x" })).resolves.toBeTypeOf("string");
      mono = 10_001;
      expect(signer.verificationKey(kid)).toBeUndefined();
      expect(signer.publicJwks()).toEqual([]);
      expect(() => signer.currentKid()).toThrow(KeyServiceUnavailable);
      await expect(signer.sign({}, { sub: "x" })).rejects.toThrow(KeyServiceUnavailable);
      // A good read brings it back; it counts from when the read started.
      await signer.refresh?.();
      expect(signer.verificationKey(kid)).toBeDefined();
      // The timer re-reads well before the 10 s are up, leaving time for the read itself.
      const before = reads;
      mono = 10_001 + SIGNER_RELOAD_MS;
      vi.advanceTimersByTime(SIGNER_RELOAD_MS);
      await signer.refresh?.();
      expect(reads).toBeGreaterThan(before);
      expect(SIGNER_RELOAD_MS).toBeLessThanOrEqual(SIGNER_REVOCATION_BOUND_MS - 2_000);
      // Then the keyring becomes unreachable: the last good read started at `readStart`; 10 s later nothing signs.
      const readStart = mono;
      failing = true;
      mono = readStart + SIGNER_RELOAD_MS;
      vi.advanceTimersByTime(SIGNER_RELOAD_MS);
      await expect(signer.refresh?.()).rejects.toThrow(/unreachable/);
      mono = readStart + 10_000;
      expect(signer.verificationKey(kid)).toBeDefined();
      mono = readStart + 10_001;
      expect(signer.verificationKey(kid)).toBeUndefined();
      expect(await signer.lookup?.(kid)).toBeUndefined();
      expect(signer.publicJwks()).toEqual([]);
      await expect(signer.sign({}, { sub: "x" })).rejects.toThrow(KeyServiceUnavailable);
      failing = false;
      await signer.refresh?.();
      expect(signer.verificationKey(kid)).toBeDefined();
      expect(signer.publicJwks().map((j) => j.kid)).toContain(kid);
      await expect(jwtVerify(token, signer.verificationKey(kid) as CryptoKey)).resolves.toBeDefined();
    } finally {
      signer.stop?.();
      vi.useRealTimers();
    }
  });

  // Rex, round 2 recheck item 5 (fix round 3, R3-1): the startup read's age counts from when that read started, as a periodic read's does, so a slow
  // startup read does not stretch the bound. When startup creates the key, the rows used are the second read's, so the age counts from its start.
  it.each([
    ["finds the key", 1],
    ["creates the key", 2],
  ] as const)("a startup read that %s counts the 10 s from when the read it uses started", async (_label, reads) => {
    // A current key exists whichever tests ran before.
    (await createSigner({ keys: k.keys, ring: k.ring, clock: k.clock, log: () => undefined, reloadMs: 0 })).stop?.();
    let mono = 0;
    let n = 0;
    // Each read takes 2 s on the monotonic clock. With two reads the first finds no key, so startup makes one (the keyring keeps the key it holds and
    // refuses a second current one) and reads again from 2 000 ms.
    const slow = new Proxy(k.ring, {
      get: (t, p, r) =>
        p === "signingKeyRows"
          ? async () => {
              n += 1;
              const rows = await t.signingKeyRows();
              mono += 2_000;
              return n < reads ? [] : rows;
            }
          : (Reflect.get(t, p, r) as unknown),
    });
    const signer = await createSigner({ keys: k.keys, ring: slow as typeof k.ring, clock: k.clock, log: () => undefined, reloadMs: 0, maxAgeMs: SIGNER_REVOCATION_BOUND_MS, monotonic: () => mono });
    expect(n).toBe(reads);
    const kid = signer.currentKid();
    const startedAt = (reads - 1) * 2_000;
    mono = startedAt + SIGNER_REVOCATION_BOUND_MS;
    expect(signer.verificationKey(kid)).toBeDefined();
    await expect(signer.sign({}, { sub: "x" })).resolves.toBeTypeOf("string");
    mono = startedAt + SIGNER_REVOCATION_BOUND_MS + 1;
    expect(signer.verificationKey(kid)).toBeUndefined();
    expect(signer.publicJwks()).toEqual([]);
    expect(() => signer.currentKid()).toThrow(KeyServiceUnavailable);
    await expect(signer.sign({}, { sub: "x" })).rejects.toThrow(KeyServiceUnavailable);
  });
});

// Final review round 1 (Cass I-F2, REQ-CRYPT-123 item 5): a token is verified only against a public key derived from a sealed private part that opens.
// Anyone who can write the keyring could otherwise add a verification key of their own and sign a token for any person.
describe("only a public key that the sealed private part derives is trusted (REQ-CRYPT-123 item 5)", () => {
  let k: Keyed;
  let keyring: pg.Pool;
  beforeAll(async () => {
    k = await startKeyed();
    keyring = new pg.Pool({ connectionString: k.db.cfg.keyringDatabaseUrl });
    surviveLostConnections(keyring);
  });
  afterAll(async () => {
    await keyring.end();
    await k.stop();
  });

  const ring = async () => {
    const owner = await createKeyringOwner(k.db.cfg);
    try {
      return await owner.allKeyLog();
    } finally {
      await owner.close();
    }
  };
  const foreign = async () => {
    const pair = await generateKeyPair("ES256", { extractable: true });
    const pub = await exportJWK(pair.publicKey);
    return { pair, jwk: { kty: pub.kty, crv: pub.crv, x: pub.x, y: pub.y } };
  };

  it("a retired row with a foreign public key and no private part is neither published nor used to verify, and the refusal is logged", async () => {
    const first = await createSigner({ keys: k.keys, ring: k.ring, clock: k.clock, log: () => undefined });
    const f = await foreign();
    await keyring.query(
      "insert into signing_keys (kid, alg, public_jwk, sealed_private, org_key_version, state) values ('foreign-kid', 'ES256', $1, null, 1, 'retired')",
      [JSON.stringify({ ...f.jwk, kid: "foreign-kid", alg: "ES256", use: "sig" })],
    );
    const signer = await createSigner({ keys: k.keys, ring: k.ring, clock: k.clock, log: () => undefined });
    expect(signer.publicJwks().map((j) => j.kid)).toEqual([first.currentKid()]);
    expect(signer.verificationKey("foreign-kid")).toBeUndefined();
    const now = Math.floor(Date.now() / 1000);
    const forged = await new SignJWT({ sid: "A".repeat(43), client_id: "c", org: "o", scope: "witan" })
      .setProtectedHeader({ alg: "ES256", kid: "foreign-kid", typ: "at+jwt" })
      .setIssuer(k.db.cfg.publicBaseUrl.origin).setAudience(new URL("/mcp", k.db.cfg.publicBaseUrl).href)
      .setSubject("ph_victim").setJti("j").setIssuedAt(now).setExpirationTime(now + 60).sign(f.pair.privateKey);
    const tokens = createTokenService({ cfg: k.db.cfg, pool: k.db.pool, clock: k.clock, signer });
    await expect(tokens.verifyAccessToken(forged)).rejects.toThrow(InvalidToken);
    expect((await tokens.publicJwks()).keys.map((j) => j.kid)).toEqual([first.currentKid()]);
    const entry = (await ring()).find((e) => e.event === "unwrap_failed" && e.reason === "signing_key_untrusted");
    expect(entry).toMatchObject({ keyId: "foreign-kid" });
    expect(JSON.stringify(entry)).not.toContain(f.jwk.x as string);
    await keyring.query("delete from signing_keys where kid = 'foreign-kid'");
  });

  it("a current row whose public part was swapped for another key makes the signer refuse, with the refusal logged and no key material in the log", async () => {
    const good = await createSigner({ keys: k.keys, ring: k.ring, clock: k.clock, log: () => undefined });
    const kid = good.currentKid();
    const original = (await keyring.query<{ public_jwk: unknown }>("select public_jwk from signing_keys where kid = $1", [kid])).rows[0]?.public_jwk;
    const f = await foreign();
    await keyring.query("update signing_keys set public_jwk = $2 where kid = $1", [kid, JSON.stringify({ ...f.jwk, kid, alg: "ES256", use: "sig" })]);
    await expect(createSigner({ keys: k.keys, ring: k.ring, clock: k.clock, log: () => undefined })).rejects.toThrow(/public part/);
    const log = await ring();
    const entry = log.find((e) => e.event === "unwrap_failed" && e.reason === "signing_public_mismatch");
    expect(entry).toMatchObject({ keyId: kid });
    expect(JSON.stringify(log)).not.toContain(f.jwk.x as string);
    await keyring.query("update signing_keys set public_jwk = $2 where kid = $1", [kid, JSON.stringify(original)]);
    await expect(createSigner({ keys: k.keys, ring: k.ring, clock: k.clock, log: () => undefined })).resolves.toBeDefined();
  });
});

describe("upgrade from slice 1 (migration 0008)", () => {
  let k: Keyed;
  beforeAll(async () => {
    k = await startKeyed();
  });
  afterAll(async () => {
    await k.stop();
  });

  it("destroys the plain keys: an old access token is 401, the JWK Set holds only the new kid, and the destruction is logged", async () => {
    // The migration already ran in startKeyed; simulate the slice 1 state by re-creating its table, then run the 0008 SQL again.
    const oldPair = await generateKeyPair("ES256", { extractable: true });
    const oldKid = "slice1-kid";
    const pub = await exportJWK(oldPair.publicKey);
    const now = Math.floor(Date.now() / 1000);
    const oldToken = await new SignJWT({ client_id: "c", org: "o", sid: "A".repeat(43), scope: "witan" })
      .setProtectedHeader({ alg: "ES256", kid: oldKid, typ: "at+jwt" })
      .setIssuer(k.db.cfg.publicBaseUrl.origin).setAudience(new URL("/mcp", k.db.cfg.publicBaseUrl).href)
      .setSubject("ph_x").setJti("j").setIssuedAt(now).setExpirationTime(now + 60).sign(oldPair.privateKey);
    await k.db.pool.query("create table oauth_signing_keys (kid text primary key, public_jwk jsonb not null, private_jwk jsonb not null, created_at timestamptz not null default now())");
    await k.db.pool.query("insert into oauth_signing_keys (kid, public_jwk, private_jwk) values ($1, $2, $3)", [oldKid, pub, await exportJWK(oldPair.privateKey)]);
    await k.db.pool.query("drop table signing_key_upgrade_note");
    await k.db.pool.query("create table signing_key_upgrade_note as select count(*)::int as destroyed_count from oauth_signing_keys");
    await k.db.pool.query("drop table oauth_signing_keys");
    const signer = await createSigner({
      keys: k.keys, ring: k.ring, clock: k.clock, log: () => undefined,
      legacyDestroyedCount: async () => (await k.db.pool.query<{ destroyed_count: number }>("select destroyed_count from signing_key_upgrade_note")).rows[0]?.destroyed_count ?? 0,
    });
    const tokens = createTokenService({ cfg: k.db.cfg, pool: k.db.pool, clock: k.clock, signer });
    await expect(tokens.verifyAccessToken(oldToken)).rejects.toThrow(InvalidToken);
    const kids = (await tokens.publicJwks()).keys.map((j) => j.kid);
    expect(kids).toEqual([signer.currentKid()]);
    expect(kids).not.toContain(oldKid);
    const owner = await createKeyringOwner(k.db.cfg);
    const log = await owner.allKeyLog();
    await owner.close();
    const destroyed = log.find((e) => e.event === "signing_key_destroyed");
    expect(destroyed).toMatchObject({ reason: "pre_2a_unsealed_migration_0008", count: 1 });
    expect(createHash("sha256").update(JSON.stringify(log)).digest("hex")).not.toContain("slice1");
    expect(JSON.stringify(log)).not.toContain(oldKid);
  });

  it("migration 0008 leaves the refresh token table alone", async () => {
    const { rows } = await k.db.pool.query("select to_regclass('oauth_refresh_tokens') as t");
    expect(rows[0].t).not.toBeNull();
    const m = await k.db.pool.query("select name from pgmigrations where name like '0008%'");
    expect(m.rowCount).toBe(1);
    void runner;
  });
});
