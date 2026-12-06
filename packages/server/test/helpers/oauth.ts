// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Shared by the OAuth and MCP tests (called from oauth-flow, refresh and mcp-auth tests).
import { createHash, randomBytes } from "node:crypto";
import type { FastifyInstance } from "fastify";
import { OffsetClock } from "../../src/clock.js";
import { ensureOrgId } from "../../src/directory/org.js";
import { createSignInAccount, keyedOrg, wipeAccounts } from "./keyed-org.js";
import { createSessions, SESSION_COOKIE, type Sessions } from "../../src/auth/sessions.js";
import { BuiltinDirectory } from "../../src/directory/builtin.js";
import { buildApp } from "../../src/http/app.js";
import { registerClient } from "../../src/oauth/clients.js";
import { createTokenService, type TokenService } from "../../src/oauth/tokens.js";
import type { Signer } from "../../src/oauth/signer.js";
import { memorySigner } from "./signer.js";
import type { CimdDeps } from "../../src/oauth/cimd.js";
import type { Directory } from "../../src/directory/types.js";
import type { TestDb } from "./testdb.js";

export const PASSWORD = "a long enough passphrase";
export const CLIENT_ID = "test-client";
export const REDIRECT_URI = "http://localhost:8080/cb";

export interface OAuthEnv {
  app: FastifyInstance;
  clock: OffsetClock;
  sessions: Sessions;
  directory: Directory;
  tokens: TokenService;
  signer: Signer;
}

/** Resets the database, creates admin "ana", registers CLIENT_ID and builds the app. */
export async function setupOAuth(
  db: TestDb,
  directoryOverride?: (d: Directory) => Directory,
  cimd?: CimdDeps,
): Promise<OAuthEnv> {
  const org = await keyedOrg(db);
  await db.pool.query("truncate oauth_refresh_tokens, oauth_codes, oauth_sessions, oauth_clients cascade");
  await wipeAccounts(db);
  await ensureOrgId(db.pool, org.keys.currentOrgId);
  const clock = new OffsetClock();
  const sessions = createSessions(db.pool, clock);
  const directory = directoryOverride ? directoryOverride(new BuiltinDirectory(db.pool)) : new BuiltinDirectory(db.pool);
  const signer = await memorySigner();
  const tokens = createTokenService({ cfg: db.cfg, pool: db.pool, clock, signer });
  const app = buildApp({ cfg: db.cfg, pool: db.pool, directory, sessions, clock, tokens, ...(cimd ? { cimd } : {}) });
  await createSignInAccount(db, { name: "ana", password: PASSWORD, isAdmin: true });
  await registerClient(db.pool, { clientId: CLIENT_ID, name: "Test Client", redirectUris: [REDIRECT_URI] });
  return { app, clock, sessions, directory, tokens, signer };
}

export function pkce(): { verifier: string; challenge: string } {
  const verifier = randomBytes(32).toString("base64url");
  return { verifier, challenge: createHash("sha256").update(verifier).digest("base64url") };
}

/** Signs a user in through the real form and returns a Cookie header carrying the page session. */
export async function signIn(app: FastifyInstance, username = "ana", password = PASSWORD): Promise<string> {
  const page = await app.inject({ method: "GET", url: "/signin" });
  const token = /name="csrf" value="([^"]+)"/.exec(page.body)?.[1] ?? "";
  const csrfCookie = page.cookies.find((c) => c.name === "__Host-witan_csrf")?.value ?? "";
  const res = await app.inject({
    method: "POST",
    url: "/signin",
    headers: { "content-type": "application/x-www-form-urlencoded", cookie: `__Host-witan_csrf=${csrfCookie}` },
    payload: new URLSearchParams({ csrf: token, username, password }).toString(),
  });
  const session = res.cookies.find((c) => c.name === SESSION_COOKIE)?.value;
  if (!session) throw new Error(`sign-in failed: ${res.statusCode}`);
  return `${SESSION_COOKIE}=${session}`;
}

export interface AuthorizeParams {
  client_id?: string;
  redirect_uri?: string;
  code_challenge?: string;
  code_challenge_method?: string;
  scope?: string;
  state?: string;
  resource?: string;
}

export function authorizeUrl(p: AuthorizeParams): string {
  const q = new URLSearchParams({ response_type: "code", state: "st" });
  for (const [k, v] of Object.entries(p)) if (v !== undefined) q.set(k, v);
  return `/authorize?${q.toString()}`;
}

/** Parses the consent page: hidden fields plus the CSRF cookie. */
export async function openConsent(app: FastifyInstance, cookie: string, params: AuthorizeParams) {
  const res = await app.inject({ method: "GET", url: authorizeUrl(params), headers: { cookie } });
  const fields: Record<string, string> = {};
  for (const m of res.body.matchAll(/<input type="hidden" name="([^"]+)" value="([^"]*)">/g)) {
    fields[m[1] as string] = (m[2] as string).replace(/&#(\d+);/g, (_, n: string) => String.fromCharCode(Number(n)));
  }
  const csrf = res.cookies.find((c) => c.name === "__Host-witan_csrf")?.value ?? "";
  return { res, fields, csrfCookie: `__Host-witan_csrf=${csrf}` };
}

export async function decide(
  app: FastifyInstance,
  cookie: string,
  consent: Awaited<ReturnType<typeof openConsent>>,
  decision: "approve" | "deny" = "approve",
) {
  return app.inject({
    method: "POST",
    url: "/authorize",
    headers: { "content-type": "application/x-www-form-urlencoded", cookie: `${cookie}; ${consent.csrfCookie}` },
    payload: new URLSearchParams({ ...consent.fields, decision }).toString(),
  });
}

/** Full authorization step: returns the code from the redirect. */
export async function getCode(app: FastifyInstance, cookie: string, params: AuthorizeParams): Promise<string> {
  const consent = await openConsent(app, cookie, params);
  const res = await decide(app, cookie, consent);
  const loc = res.headers["location"];
  const code = typeof loc === "string" ? new URL(loc).searchParams.get("code") : null;
  if (!code) throw new Error(`no code: ${res.statusCode} ${String(loc)} ${consent.res.statusCode}`);
  return code;
}

export function tokenRequest(app: FastifyInstance, form: Record<string, string>) {
  return app.inject({
    method: "POST",
    url: "/token",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    payload: new URLSearchParams(form).toString(),
  });
}

export interface TokenResponse {
  access_token: string;
  refresh_token: string;
  token_type: string;
  expires_in: number;
  scope: string;
}

/** Sign in, authorize and exchange: the whole pre-registered-client flow. */
export async function fullFlow(env: OAuthEnv, over: AuthorizeParams = {}, username = "ana"): Promise<TokenResponse> {
  const cookie = await signIn(env.app, username);
  const { verifier, challenge } = pkce();
  const code = await getCode(env.app, cookie, {
    client_id: CLIENT_ID,
    redirect_uri: REDIRECT_URI,
    code_challenge: challenge,
    code_challenge_method: "S256",
    ...over,
  });
  const res = await tokenRequest(env.app, {
    grant_type: "authorization_code",
    code,
    redirect_uri: REDIRECT_URI,
    client_id: CLIENT_ID,
    code_verifier: verifier,
  });
  if (res.statusCode !== 200) throw new Error(`token failed: ${res.statusCode} ${res.body}`);
  return res.json<TokenResponse>();
}
