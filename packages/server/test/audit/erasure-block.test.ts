// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { verify as argonVerify } from "@node-rs/argon2";
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi, type Mock } from "vitest";
import { BuiltinDirectory } from "../../src/directory/builtin.js";
import { withErasureBlock } from "../../src/directory/erasure-block.js";
import type { PersonHandle } from "../../src/directory/types.js";
import { CLIENT_ID, decide, fullFlow, openConsent, PASSWORD, pkce, REDIRECT_URI, setupOAuth, signIn, tokenRequest, type OAuthEnv } from "../helpers/oauth.js";
import { startTestDb, type TestDb } from "../helpers/testdb.js";
import { handleOfName } from "../helpers/accounts.js";
import { keyedOrg } from "../helpers/keyed-org.js";

const SRC = join(__dirname, "..", "..", "src");
const files = (dir: string): string[] =>
  readdirSync(dir).flatMap((f) => {
    const p = join(dir, f);
    return statSync(p).isDirectory() ? files(p) : p.endsWith(".ts") ? [p] : [];
  });

describe("the erasure sign-in block (REQ-CRYPT-053): one wrapper of the Directory, no change to users.status", () => {
  let db: TestDb;
  let env: OAuthEnv;
  let verify: Mock<(hash: string, password: string) => Promise<boolean>>;
  let handle: PersonHandle;

  beforeAll(async () => {
    db = await startTestDb();
  });
  afterAll(async () => {
    await env?.app.close();
    await db.stop();
  });
  beforeEach(async () => {
    await env?.app.close();
    // Real Argon2, counted: the wrapper must do the same work for a blocked account as for any other.
    verify = vi.fn((hash: string, password: string) => argonVerify(hash, password));
    const org = await keyedOrg(db);
    env = await setupOAuth(db, () => withErasureBlock(org.directory(db.pool, { verify: (h, p) => verify(h, p) }), db.pool));
    await db.pool.query("truncate actions_in_progress");
    handle = (await handleOfName(await keyedOrg(db), "ana")) as PersonHandle;
  });

  let nextSeq = 1_000_000;
  /** The first audit record of an action, as far as the block looks at it: a row with this action ID and the action `person.erase`. */
  const firstRecord = (actionId: string, action = "person.erase") =>
    db.pool.query(
      `insert into audit_records (seq, org_id, epoch, time_text, action_id, actor_kind, actor, agent, action, refs, attrs, counts, trace_id, detail, mac)
       values ($1, 'o', 1, 't', $2, 'system', '', '', $3, '[]', '{}', '{}', '', null, decode(repeat('00', 32), 'hex'))`,
      [nextSeq++, actionId, action],
    );
  /** An erasure row as the server writes it: with its first record. `withRecord = false` is a row somebody wrote alone (fix round 1 item 9). */
  const erasure = async (state: "running" | "complete" = "running", kind = "person.erase", subject: string = handle, withRecord = true) => {
    const id = `act_${Math.random().toString(36).slice(2)}`;
    if (withRecord) await firstRecord(id, kind);
    return db.pool.query("insert into actions_in_progress (action_id, kind, subject_handle, step, state) values ($1, $2, $3, 0, $4)", [id, kind, subject, state]);
  };
  const status = async () => (await db.pool.query("select status from users where person_id = (select id from persons where person_handle = $1)", [handle])).rows[0].status;

  const signInForm = async (username: string, password: string) => {
    const page = await env.app.inject({ method: "GET", url: "/signin" });
    const token = /name="csrf" value="([^"]+)"/.exec(page.body)?.[1] ?? "";
    const csrfCookie = page.cookies.find((c) => c.name === "__Host-witan_csrf")?.value ?? "";
    const res = await env.app.inject({
      method: "POST",
      url: "/signin",
      headers: { "content-type": "application/x-www-form-urlencoded", cookie: `__Host-witan_csrf=${csrfCookie}` },
      payload: new URLSearchParams({ csrf: token, username, password }).toString(),
    });
    // The failure page issues a fresh CSRF value each time; everything else must be identical.
    return { res, body: res.body.replace(/name="csrf" value="[^"]*"/, 'name="csrf" value="CSRF"'), session: res.cookies.some((c) => c.name.includes("session")) };
  };

  it("a running row without its first audit record blocks nobody: a forged row cannot lock an account out (fix round 1 item 9)", async () => {
    await erasure("running", "person.erase", handle, false);
    const dir = withErasureBlock((await keyedOrg(db)).directory(db.pool, { verify: (h, p) => argonVerify(h, p) }), db.pool);
    expect((await dir.facts(handle as never)).status).toBe("active");
    await db.pool.query("truncate actions_in_progress");
    const id = "act_forged";
    await db.pool.query("insert into actions_in_progress (action_id, kind, subject_handle, step, state) values ($1, 'person.erase', $2, 0, 'running')", [id, handle]);
    await firstRecord(id, "account.password_disable"); // a record with that ID, but not the erasure's first record
    expect((await dir.facts(handle as never)).status).toBe("active");
    await firstRecord(id);
    expect((await dir.facts(handle as never)).status).toBe("disabled");
  });

  it("facts: a running person.erase naming the handle reads as disabled with no groups; complete, another handle or another kind does not", async () => {
    expect((await env.directory.facts(handle)).status).toBe("active");
    await erasure("running", "version.delete");
    await erasure("running", "person.erase", "someone-else");
    expect((await env.directory.facts(handle)).status).toBe("active");
    await erasure("running");
    expect(await env.directory.facts(handle)).toEqual({ status: "disabled", groupIds: [] });
    expect(await status()).toBe("active"); // users.status is never touched
    await db.pool.query("update actions_in_progress set state = 'complete' where kind = 'person.erase' and subject_handle = $1", [handle]);
    expect((await env.directory.facts(handle)).status).toBe("active");
  });

  it("after the erasure is complete the person is blocked only if their account is disabled by other means", async () => {
    await erasure("complete");
    await db.pool.query("update users set status = 'disabled'");
    expect((await env.directory.facts(handle)).status).toBe("disabled");
    await db.pool.query("update users set status = 'active'");
    expect((await env.directory.facts(handle)).status).toBe("active");
  });

  it("password sign-in fails with the response of a wrong password and after the same Argon2 work", async () => {
    expect((await signInForm("ana", PASSWORD)).session).toBe(true);
    await erasure();
    verify.mockClear();
    const blocked = await signInForm("ana", PASSWORD);
    expect(verify).toHaveBeenCalledTimes(1);
    verify.mockClear();
    const wrong = await signInForm("ana", "not the password at all");
    expect(verify).toHaveBeenCalledTimes(1);
    verify.mockClear();
    const unknown = await signInForm("nobody", PASSWORD);
    expect(verify).toHaveBeenCalledTimes(1);
    expect(blocked.session).toBe(false);
    expect([blocked.res.statusCode, blocked.body]).toEqual([wrong.res.statusCode, wrong.body]);
    expect([unknown.res.statusCode, unknown.body]).toEqual([wrong.res.statusCode, wrong.body]);
  });

  it("an authorization code obtained with a live page session cannot be exchanged for a token", async () => {
    const cookie = await signIn(env.app);
    await erasure();
    const { verifier, challenge } = pkce();
    const params = { client_id: CLIENT_ID, redirect_uri: REDIRECT_URI, code_challenge: challenge, code_challenge_method: "S256" };
    const consent = await openConsent(env.app, cookie, params);
    const res = await decide(env.app, cookie, consent);
    const loc = res.headers["location"];
    const code = typeof loc === "string" ? new URL(loc).searchParams.get("code") : null;
    // The authorize path does not consult the directory (and is not edited here); the block bites where a token would be issued.
    expect(code).not.toBeNull();
    const tok = await tokenRequest(env.app, { grant_type: "authorization_code", code: code ?? "", redirect_uri: REDIRECT_URI, client_id: CLIENT_ID, code_verifier: verifier });
    expect(tok.statusCode).toBe(400);
    expect(tok.body).not.toContain("access_token");
  });

  it("a refresh grant issues no token", async () => {
    const tok = await fullFlow(env);
    await erasure();
    const res = await tokenRequest(env.app, { grant_type: "refresh_token", refresh_token: tok.refresh_token, client_id: CLIENT_ID });
    expect(res.statusCode).toBe(400);
    expect(res.body).not.toContain("access_token");
  });

  it("an MCP call with a valid access token is refused", async () => {
    const tok = await fullFlow(env);
    const call = () =>
      env.app.inject({
        method: "POST",
        url: "/mcp",
        headers: { "content-type": "application/json", accept: "application/json, text/event-stream", authorization: `Bearer ${tok.access_token}` },
        payload: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "t", version: "0" } } }),
      });
    expect((await call()).statusCode).toBe(200);
    await erasure();
    expect((await call()).statusCode).toBe(401);
  });

  it("re-enabling the account (a change of users.status) does not lift the block", async () => {
    await erasure();
    await db.pool.query("update users set status = 'disabled'");
    await db.pool.query("update users set status = 'active'"); // the test seam's re-enable, an admin action or a recovery would do this
    expect((await env.directory.facts(handle)).status).toBe("disabled");
    expect((await signInForm("ana", PASSWORD)).session).toBe(false);
  });

  it("fails closed: when the block cannot be looked up, facts and sign-in fail instead of reading as active", async () => {
    const broken = { query: () => Promise.reject(new Error("db down")) } as never;
    const dir = withErasureBlock((await keyedOrg(db)).directory(), broken);
    await expect(dir.facts(handle)).rejects.toThrow("db down");
    await expect(dir.authenticate("ana", PASSWORD)).rejects.toThrow("db down");
  });

  it("every Directory in src is built inside withErasureBlock", () => {
    const constructors: Array<{ file: string; ok: boolean }> = [];
    for (const f of files(SRC)) {
      const text = readFileSync(f, "utf8");
      for (const m of text.matchAll(/new BuiltinDirectory\(/g)) {
        const before = text.slice(Math.max(0, (m.index ?? 0) - 40), m.index);
        constructors.push({ file: f.replace(SRC, "src"), ok: /withErasureBlock\(\s*$/.test(before) });
      }
    }
    expect(constructors.length).toBeGreaterThan(0);
    expect(constructors.filter((c) => !c.ok)).toEqual([]);
    // And no other class implements the interface in src: a future one must be added here and wrapped.
    for (const f of files(SRC)) expect(readFileSync(f, "utf8").match(/implements Directory\b/g)?.length ?? 0, f).toBe(f.endsWith("directory/builtin.ts") ? 1 : 0);
  });
});
