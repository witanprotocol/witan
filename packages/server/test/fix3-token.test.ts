// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import pg from "pg";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { surviveLostConnections } from "../src/db/lost-connection.js";
import { createSessions } from "../src/auth/sessions.js";
import { BuiltinDirectory } from "../src/directory/builtin.js";
import { buildApp } from "../src/http/app.js";
import { createTokenService } from "../src/oauth/tokens.js";
import {
  CLIENT_ID,
  REDIRECT_URI,
  fullFlow,
  getCode,
  pkce,
  setupOAuth,
  signIn,
  tokenRequest,
  type OAuthEnv,
  type TokenResponse,
} from "./helpers/oauth.js";
import { startTestDb, type TestDb } from "./helpers/testdb.js";

const ORG_QUERY = /from org\b/;

/** A pool whose org lookups are counted and can be made to fail like a database outage. */
function watchedPool(real: pg.Pool) {
  const state = { orgReads: 0, failOrg: false };
  const pool = new Proxy(real, {
    get(target, prop) {
      if (prop === "query") {
        return (...args: unknown[]) => {
          const text = typeof args[0] === "string" ? args[0] : "";
          if (ORG_QUERY.test(text)) {
            state.orgReads += 1;
            if (state.failOrg) {
              return Promise.reject(Object.assign(new Error("Connection terminated"), { code: "ECONNRESET" }));
            }
          }
          return (target.query as (...a: unknown[]) => unknown)(...args);
        };
      }
      const v = Reflect.get(target, prop) as unknown;
      return typeof v === "function" ? (v as (...a: unknown[]) => unknown).bind(target) : v;
    },
  });
  return { pool: pool as pg.Pool, state };
}

describe("fix round 3, Group 1: /token", () => {
  let db: TestDb;
  let env: OAuthEnv;

  beforeAll(async () => {
    db = await startTestDb();
  });
  afterAll(async () => {
    await env?.app.close();
    await db.stop();
  });
  beforeEach(async () => {
    await env?.app.close();
    env = await setupOAuth(db);
  });

  function appOn(pool: pg.Pool) {
    const clock = env.clock;
    return buildApp({
      cfg: db.cfg,
      pool,
      directory: new BuiltinDirectory(pool),
      sessions: createSessions(pool, clock),
      clock,
      tokens: createTokenService({ cfg: db.cfg, pool, clock, signer: env.signer }),
    });
  }

  async function codeFor() {
    const cookie = await signIn(env.app);
    const { verifier, challenge } = pkce();
    const code = await getCode(env.app, cookie, {
      client_id: CLIENT_ID,
      redirect_uri: REDIRECT_URI,
      code_challenge: challenge,
      code_challenge_method: "S256",
    });
    return { code, verifier };
  }
  const exchange = (app: OAuthEnv["app"], c: { code: string; verifier: string }) =>
    tokenRequest(app, {
      grant_type: "authorization_code",
      code: c.code,
      redirect_uri: REDIRECT_URI,
      client_id: CLIENT_ID,
      code_verifier: c.verifier,
    });
  const refresh = (app: OAuthEnv["app"], t: TokenResponse) =>
    tokenRequest(app, { grant_type: "refresh_token", refresh_token: t.refresh_token, client_id: CLIENT_ID });

  describe("item 1: no second connection while a refresh transaction holds one", () => {
    it("independent refreshes all succeed on a pool with one connection and cold signing keys", async () => {
      const a = await fullFlow(env);
      const b = await fullFlow(env);
      const small = new pg.Pool({ connectionString: db.cfg.databaseUrl, max: 1, connectionTimeoutMillis: 3000 });
      surviveLostConnections(small);
      try {
        const app = appOn(small);
        const results = await Promise.all([refresh(app, a), refresh(app, b)]);
        expect(results.map((r) => r.statusCode)).toEqual([200, 200]);
        await app.close();
      } finally {
        await small.end().catch(() => undefined);
      }
    }, 30_000);
  });

  describe("round 4 item 1: replay revocation does not depend on signing keys", () => {
    it("a replayed refresh token revokes the family even when key loading fails", async () => {
      const tok = await fullFlow(env);
      expect((await refresh(env.app, tok)).statusCode).toBe(200);
      // Fresh app on a pool whose key table reads fail: warm() cannot load the signing keys.
      const failing = new Proxy(db.pool, {
        get(target, prop) {
          if (prop === "query") {
            return (...args: unknown[]) => {
              const text = typeof args[0] === "string" ? args[0] : "";
              if (/signing_keys?\b/.test(text)) {
                return Promise.reject(Object.assign(new Error("Connection terminated"), { code: "ECONNRESET" }));
              }
              return (target.query as (...a: unknown[]) => unknown)(...args);
            };
          }
          const v = Reflect.get(target, prop) as unknown;
          return typeof v === "function" ? (v as (...a: unknown[]) => unknown).bind(target) : v;
        },
      }) as pg.Pool;
      const app = appOn(failing);
      const replay = await refresh(app, tok);
      expect(replay.statusCode).toBe(400);
      expect(replay.json<{ error: string }>().error).toBe("invalid_grant");
      const { rows } = await db.pool.query<{ n: string }>(
        "select count(*) n from oauth_sessions where revoked_at is null",
      );
      expect(Number(rows[0]?.n)).toBe(0);
      await app.close();
    });
  });

  describe("item 2: org lookup errors", () => {
    it("a query error is a 503, not a 500 'not initialised'; nothing is consumed (code and refresh)", async () => {
      const tok = await fullFlow(env);
      const c = await codeFor();
      const { pool, state } = watchedPool(db.pool);
      const app = appOn(pool);
      state.failOrg = true;
      expect((await exchange(app, c)).statusCode).toBe(503);
      expect((await refresh(app, tok)).statusCode).toBe(503);
      state.failOrg = false;
      // Both are still usable once the database answers again.
      expect((await exchange(app, c)).statusCode).toBe(200);
      expect((await refresh(app, tok)).statusCode).toBe(200);
      await app.close();
    });

    it("an absent org row is a 500 server_error with setup guidance", async () => {
      const tok = await fullFlow(env);
      const c = await codeFor();
      await db.pool.query("delete from org");
      for (const res of [await exchange(env.app, c), await refresh(env.app, tok)]) {
        expect(res.statusCode).toBe(500);
        const body = res.json<{ error: string; error_description: string }>();
        expect(body.error).toBe("server_error");
        expect(body.error_description).toMatch(/setup/i);
      }
    });

    it("code exchange reads the org once, before consuming the code", async () => {
      const c = await codeFor();
      const { pool, state } = watchedPool(db.pool);
      const app = appOn(pool);
      state.orgReads = 0;
      expect((await exchange(app, c)).statusCode).toBe(200);
      expect(state.orgReads).toBe(1);
      await app.close();
    });

    it("refresh reads the org once", async () => {
      const tok = await fullFlow(env);
      const { pool, state } = watchedPool(db.pool);
      const app = appOn(pool);
      state.orgReads = 0;
      expect((await refresh(app, tok)).statusCode).toBe(200);
      expect(state.orgReads).toBe(1);
      await app.close();
    });
  });
});
