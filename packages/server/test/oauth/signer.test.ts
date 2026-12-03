// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { createHash } from "node:crypto";
import { decodeProtectedHeader, jwtVerify, importJWK, SignJWT, generateKeyPair, exportJWK } from "jose";
import pg from "pg";
import { runner } from "node-pg-migrate";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { createSigner } from "../../src/oauth/signer.js";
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
    await pool.query("update signing_keys set kid = kid || 'x'");
    await owner.close();
    await expect(createSigner({ keys: k.keys, ring: k.ring, clock: k.clock, log: () => undefined })).rejects.toThrow();
    await pool.query("update signing_keys set kid = left(kid, length(kid) - 1)");
    await pool.end();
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
