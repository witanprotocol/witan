// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { runMigrations } from "../src/db/migrate.js";
import { getOrgId } from "../src/directory/org.js";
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
} from "./helpers/oauth.js";
import { startTestDb, type TestDb } from "./helpers/testdb.js";

/** Fix round 2, item 2: a database that already has users but no organisation ID (set up before the org table existed). */
describe("organisation ID on an existing database", () => {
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

  it("migrating a database with an admin and no org row creates the org ID, and a sign-in then works", async () => {
    await db.pool.query("truncate org");
    await runMigrations(db.cfg);
    expect(await getOrgId(db.pool)).toMatch(/^[a-z2-7]{26}$/);
    await expect(fullFlow(env)).resolves.toHaveProperty("access_token");
  });

  it("migrating keeps an existing org ID", async () => {
    const before = await getOrgId(db.pool);
    await runMigrations(db.cfg);
    expect(await getOrgId(db.pool)).toBe(before);
  });

  it("a fresh database with no users gets no org ID from migration (setup creates it)", async () => {
    await db.pool.query("truncate org");
    await db.pool.query("truncate oauth_refresh_tokens, oauth_codes, oauth_sessions, oauth_clients, page_sessions, users, persons cascade");
    await runMigrations(db.cfg);
    expect((await db.pool.query("select 1 from org")).rowCount).toBe(0);
  });

  it("/token with no org row does not consume the code, and the code works once the org exists", async () => {
    const cookie = await signIn(env.app);
    const { verifier, challenge } = pkce();
    const code = await getCode(env.app, cookie, {
      client_id: CLIENT_ID,
      redirect_uri: REDIRECT_URI,
      code_challenge: challenge,
      code_challenge_method: "S256",
    });
    const org = await getOrgId(db.pool);
    await db.pool.query("truncate org");
    const form = { grant_type: "authorization_code", code, redirect_uri: REDIRECT_URI, client_id: CLIENT_ID, code_verifier: verifier };
    const failed = await tokenRequest(env.app, form);
    expect(failed.statusCode).toBeGreaterThanOrEqual(500);
    expect((await db.pool.query("select 1 from oauth_codes where used_at is not null")).rowCount).toBe(0);
    await db.pool.query("insert into org (singleton, org_id) values (true, $1)", [org]);
    expect((await tokenRequest(env.app, form)).statusCode).toBe(200);
  });

  it("/token with no org row does not rotate the refresh token", async () => {
    const tok = await fullFlow(env);
    const org = await getOrgId(db.pool);
    await db.pool.query("truncate org");
    const form = { grant_type: "refresh_token", refresh_token: tok.refresh_token, client_id: CLIENT_ID };
    expect((await tokenRequest(env.app, form)).statusCode).toBeGreaterThanOrEqual(500);
    await db.pool.query("insert into org (singleton, org_id) values (true, $1)", [org]);
    expect((await tokenRequest(env.app, form)).statusCode).toBe(200);
  });
});
