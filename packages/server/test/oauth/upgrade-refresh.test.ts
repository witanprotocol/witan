// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { createSessions } from "../../src/auth/sessions.js";
import { BuiltinDirectory } from "../../src/directory/builtin.js";
import { buildApp } from "../../src/http/app.js";
import { createTokenService } from "../../src/oauth/tokens.js";
import { startTestDb, type TestDb } from "../helpers/testdb.js";
import { memorySigner } from "../helpers/signer.js";
import { CLIENT_ID, fullFlow, setupOAuth, tokenRequest, type OAuthEnv } from "../helpers/oauth.js";

// REQ-CRYPT-123 item 3 (ruling #135): after the upgrade the old signing key is gone. The access token it signed fails with 401, and the
// refresh token (a database record, not a signature) still works and yields a token under the new key.
describe("refresh after the signing key was replaced", () => {
  let db: TestDb;
  let env: OAuthEnv;
  beforeAll(async () => {
    db = await startTestDb();
    env = await setupOAuth(db);
  });
  afterAll(async () => {
    await env.app.close();
    await db.stop();
  });

  it("the old access token is 401, the refresh token still works and the new access token verifies", async () => {
    const before = await fullFlow(env);
    const newSigner = await memorySigner();
    const app = buildApp({
      cfg: db.cfg,
      pool: db.pool,
      directory: new BuiltinDirectory(db.pool),
      sessions: createSessions(db.pool, env.clock),
      clock: env.clock,
      tokens: createTokenService({ cfg: db.cfg, pool: db.pool, clock: env.clock, signer: newSigner }),
    });
    const call = (token: string) =>
      app.inject({
        method: "POST",
        url: "/mcp",
        headers: { "content-type": "application/json", accept: "application/json, text/event-stream", authorization: `Bearer ${token}` },
        payload: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list", params: {} }),
      });
    expect((await call(before.access_token)).statusCode).toBe(401);
    const res = await tokenRequest(app, { grant_type: "refresh_token", refresh_token: before.refresh_token, client_id: CLIENT_ID });
    expect(res.statusCode).toBe(200);
    const after = res.json<{ access_token: string }>();
    expect((await call(after.access_token)).statusCode).not.toBe(401);
    await app.close();
  });
});
