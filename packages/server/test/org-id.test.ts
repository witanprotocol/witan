// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { decodeJwt } from "jose";
import { runSetup } from "../src/cli/setup.js";
import { ensureOrgId, getOrgId } from "../src/directory/org.js";
import { fullFlow, setupOAuth, type OAuthEnv } from "./helpers/oauth.js";
import { startTestDb, type TestDb } from "./helpers/testdb.js";

/** Fix round 1, item 22: a random organisation ID, generated once at first-run setup. */
describe("organisation ID", () => {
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
    await db.pool.query("truncate org");
    env = await setupOAuth(db);
  });

  it("setup stores a random id with the person-handle encoding, not the old constant", async () => {
    const id = await getOrgId(db.pool);
    expect(id).toMatch(/^[a-z2-7]{26}$/);
    expect(id).not.toBe("org_default");
  });

  it("ensureOrgId keeps the existing id, also across a second setup", async () => {
    const first = await getOrgId(db.pool);
    expect(await ensureOrgId(db.pool)).toBe(first);
    await db.pool.query("truncate users, persons cascade");
    await runSetup(db.pool, { admin: "ana", password: "a long enough passphrase" });
    expect(await getOrgId(db.pool)).toBe(first);
  });

  it("two installations get different ids", async () => {
    const a = await getOrgId(db.pool);
    await db.pool.query("truncate org");
    expect(await ensureOrgId(db.pool)).not.toBe(a);
  });

  it("the access token's org claim carries the stored id", async () => {
    const tok = await fullFlow(env);
    expect(decodeJwt(tok.access_token)["org"]).toBe(await getOrgId(db.pool));
  });
});
