// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { CLIENT_ID, fullFlow, setupOAuth, tokenRequest, type OAuthEnv, type TokenResponse } from "./helpers/oauth.js";
import { startTestDb, type TestDb } from "./helpers/testdb.js";

describe("refresh rotation is atomic (fix round 1, item 14)", () => {
  let db: TestDb;
  let env: OAuthEnv;
  let tok: TokenResponse;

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
    tok = await fullFlow(env);
  });

  const refresh = (token: string) =>
    tokenRequest(env.app, { grant_type: "refresh_token", refresh_token: token, client_id: CLIENT_ID });

  it("a failure while issuing the replacement leaves the old token unused", async () => {
    await db.pool.query(
      `create or replace function fail_refresh_insert() returns trigger language plpgsql as
       $$ begin raise exception 'injected failure'; end $$`,
    );
    await db.pool.query(
      `create trigger fail_refresh_insert before insert on oauth_refresh_tokens
       for each row execute function fail_refresh_insert()`,
    );
    try {
      const res = await refresh(tok.refresh_token);
      expect(res.statusCode).toBeGreaterThanOrEqual(500);
    } finally {
      await db.pool.query("drop trigger fail_refresh_insert on oauth_refresh_tokens");
    }
    const { rows } = await db.pool.query<{ used_at: Date | null }>(
      "select used_at from oauth_refresh_tokens order by created_at",
    );
    expect(rows).toHaveLength(1);
    expect(rows[0]?.used_at).toBeNull();
    // The client can simply retry.
    expect((await refresh(tok.refresh_token)).statusCode).toBe(200);
  });

  it("a failure preparing the signed response leaves the old token usable (fix round 2, item 9)", async () => {
    const real = env.tokens.issueAccessToken.bind(env.tokens);
    env.tokens.issueAccessToken = () => Promise.reject(new Error("signing failed"));
    const res = await refresh(tok.refresh_token);
    expect(res.statusCode).toBeGreaterThanOrEqual(500);
    env.tokens.issueAccessToken = real;
    const { rows } = await db.pool.query<{ used_at: Date | null }>("select used_at from oauth_refresh_tokens");
    expect(rows).toHaveLength(1);
    expect(rows[0]?.used_at).toBeNull();
    const retry = await refresh(tok.refresh_token);
    expect(retry.statusCode).toBe(200);
  });

  it("two concurrent uses of one token: at most one wins, the family is revoked before the loser is answered", async () => {
    const results = await Promise.all([refresh(tok.refresh_token), refresh(tok.refresh_token)]);
    const codes = results.map((r) => r.statusCode);
    expect(codes.filter((c) => c === 200).length).toBeLessThanOrEqual(1);
    expect(codes.filter((c) => c === 400).length).toBeGreaterThanOrEqual(1);
    for (const r of results.filter((x) => x.statusCode === 400)) {
      expect(r.json<{ error: string }>().error).toBe("invalid_grant");
    }
    const { rows } = await db.pool.query<{ revoked_at: Date | null }>("select revoked_at from oauth_sessions");
    expect(rows.every((r) => r.revoked_at !== null)).toBe(true);
    const winner = results.find((r) => r.statusCode === 200);
    if (winner) expect((await refresh(winner.json<TokenResponse>().refresh_token)).statusCode).toBe(400);
  });

  it("many concurrent uses never leave a live token behind a revoked replay", async () => {
    const results = await Promise.all(Array.from({ length: 8 }, () => refresh(tok.refresh_token)));
    expect(results.filter((r) => r.statusCode === 200).length).toBeLessThanOrEqual(1);
    const live = await db.pool.query<{ n: string }>(
      `select count(*) as n from oauth_refresh_tokens r join oauth_sessions f on f.id = r.family_id
        where r.used_at is null and f.revoked_at is null`,
    );
    expect(Number(live.rows[0]?.n)).toBe(0);
  });
});
