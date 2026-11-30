// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { execFile } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { promisify } from "node:util";
import type { DirectoryFixture, FixtureUser } from "./fixture.js";

const run = promisify(execFile);

export class NotYetImplemented extends Error {}

export interface TestClient {
  clientId: string;
  redirectUri: string;
}
/** The client the test image pre-registers (the CIMD guard stays on). */
export const DEFAULT_CLIENT: TestClient = { clientId: "conformance-client", redirectUri: "http://localhost:8080/cb" };

export interface Tokens {
  access_token: string;
  refresh_token: string;
  token_type: string;
  expires_in: number;
  scope: string;
}
export type InspectResult = never;

export interface ServerAdapter {
  baseUrl: URL;
  seedDirectory(f: DirectoryFixture): Promise<void>;
  /** Interactive sign-in through the server's own pages, then the OAuth code flow with PKCE. */
  signIn(user: string, client: TestClient, overrides?: Record<string, string | null>): Promise<Tokens>;
  signInKeepingSession(user: string, client: TestClient): Promise<{ tokens: Tokens; cookie: string }>;
  login(user: string): Promise<string>;
  signOut(cookie: string): Promise<Response>;
  authorize(
    cookie: string,
    client: TestClient,
    overrides?: Record<string, string | null>,
  ): Promise<{ res: Response; verifier: string; cookie: string }>;
  approve(cookie: string, consent: Response, decision?: "approve" | "deny"): Promise<Response>;
  tokenRequest(params: Record<string, string>): Promise<Response>;
  request(path: string, init?: RequestInit): Promise<Response>;
  setClock(at: Date): Promise<void>;
  /** Single changes (the seam routes): each touches one thing and leaves the rest of the directory alone. */
  addUser(u: FixtureUser): Promise<void>;
  deleteUser(username: string): Promise<void>;
  disableUser(username: string): Promise<void>;
  revokeSessions(username: string): Promise<void>;
  addMember(group: string, username: string): Promise<void>;
  removeMember(group: string, username: string): Promise<void>;
  /** Test build only (REQ-SEC-068): a JWT signed with the server's current key; header parameters pass through. */
  signToken(header: Record<string, unknown>, claims: Record<string, unknown>): Promise<string>;
  /** Test build only: every use of the signing hook, allowed or refused. */
  keyLog(): Promise<unknown[]>;
  /** A plain-SQL dump of the server's database, for storage checks (TC-AUTH-012). */
  dbDump(): Promise<string>;
  inspect(itemId: string): Promise<InspectResult>;
}

const FORM = { "content-type": "application/x-www-form-urlencoded" };

/** Minimal cookie jar: name to value, enough for the server's own pages. */
class Jar {
  private readonly m = new Map<string, string>();
  static from(header: string): Jar {
    const j = new Jar();
    for (const part of header.split("; ")) {
      const i = part.indexOf("=");
      if (i > 0) j.m.set(part.slice(0, i), part.slice(i + 1));
    }
    return j;
  }
  absorb(res: Response): void {
    for (const line of res.headers.getSetCookie()) {
      const [pair] = line.split(";");
      const i = (pair ?? "").indexOf("=");
      if (i > 0 && pair) this.m.set(pair.slice(0, i), pair.slice(i + 1));
    }
  }
  header(): string {
    return [...this.m].map(([k, v]) => `${k}=${v}`).join("; ");
  }
}

const hidden = (html: string): Record<string, string> => {
  const out: Record<string, string> = {};
  for (const m of html.matchAll(/<input type="hidden" name="([^"]+)" value="([^"]*)">/g)) {
    out[m[1] as string] = (m[2] as string).replace(/&#(\d+);/g, (_, n: string) => String.fromCharCode(Number(n)));
  }
  return out;
};

export class HttpAdapter implements ServerAdapter {
  constructor(
    readonly baseUrl: URL,
    private readonly passwords: Map<string, string> = new Map(),
    private readonly opts: { hookToken?: string | undefined; publicOrigin?: URL | undefined } = { hookToken: process.env["WITAN_TEST_HOOK_TOKEN"] },
  ) {}

  private async seam(path: string, method: string, body?: unknown, headers: Record<string, string> = {}): Promise<Response> {
    const res = await this.send(path, {
      method,
      headers: { ...(body === undefined ? {} : { "content-type": "application/json" }), ...headers },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    });
    return res;
  }
  private async seamOk(path: string, method: string, body?: unknown): Promise<void> {
    const res = await this.seam(path, method, body);
    if (res.status !== 204) throw new Error(`${method} ${path} failed: ${res.status}`);
  }
  private hookHeaders(): Record<string, string> {
    return this.opts.hookToken ? { "x-witan-test-hook": this.opts.hookToken } : {};
  }

  async addUser(u: FixtureUser): Promise<void> {
    await this.seamOk("/__test/users", "POST", u);
    this.passwords.set(u.username, u.password);
  }
  deleteUser(username: string): Promise<void> {
    return this.seamOk(`/__test/users/${encodeURIComponent(username)}`, "DELETE");
  }
  disableUser(username: string): Promise<void> {
    return this.seamOk(`/__test/users/${encodeURIComponent(username)}/disable`, "POST");
  }
  revokeSessions(username: string): Promise<void> {
    return this.seamOk(`/__test/users/${encodeURIComponent(username)}/revoke-sessions`, "POST");
  }
  addMember(group: string, username: string): Promise<void> {
    return this.seamOk(`/__test/groups/${encodeURIComponent(group)}/members`, "POST", { username });
  }
  removeMember(group: string, username: string): Promise<void> {
    return this.seamOk(`/__test/groups/${encodeURIComponent(group)}/members/${encodeURIComponent(username)}`, "DELETE");
  }

  async signToken(header: Record<string, unknown>, claims: Record<string, unknown>): Promise<string> {
    const res = await this.seam("/__test/sign", "POST", { header, claims }, this.hookHeaders());
    if (res.status !== 200) throw new Error(`sign hook failed: ${res.status}`);
    return ((await res.json()) as { token: string }).token;
  }
  async keyLog(): Promise<unknown[]> {
    const res = await this.seam("/__test/key-log", "GET", undefined, this.hookHeaders());
    if (res.status !== 200) throw new Error(`key-log failed: ${res.status}`);
    return (await res.json()) as unknown[];
  }

  async dbDump(): Promise<string> {
    const c = process.env["WITAN_CONFORMANCE_DB_CONTAINER"];
    if (!c) throw new Error("dbDump needs WITAN_CONFORMANCE_DB_CONTAINER (the conformance run script sets it)");
    const { stdout } = await run("docker", ["exec", c, "pg_dump", "-U", "witan", "-d", "witan", "--inserts"], {
      maxBuffer: 256 * 1024 * 1024,
    });
    return stdout;
  }

  private async send(path: string, init: RequestInit & { jar?: Jar } = {}): Promise<Response> {
    const { jar, headers, ...rest } = init;
    const res = await fetch(new URL(path, this.baseUrl), {
      redirect: "manual",
      ...rest,
      headers: { ...(headers as Record<string, string> | undefined), ...(jar ? { cookie: jar.header() } : {}) },
    });
    jar?.absorb(res);
    return res;
  }

  async seedDirectory(f: DirectoryFixture): Promise<void> {
    for (const u of f.users) this.passwords.set(u.username, u.password);
    const res = await this.send("/__test/seed-directory", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(f),
    });
    if (res.status !== 204) throw new Error(`seed-directory failed: ${res.status}`);
  }

  async setClock(at: Date): Promise<void> {
    const res = await this.send("/__test/clock", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ at: at.toISOString() }),
    });
    if (res.status !== 204) throw new Error(`clock failed: ${res.status}`);
  }

  async request(path: string, init: RequestInit = {}): Promise<Response> {
    return this.send(path, init);
  }

  /** Signs the user in at the server's own page and returns the page-session cookie header. */
  async login(user: string): Promise<string> {
    const password = this.passwords.get(user);
    if (password === undefined) throw new Error(`unknown user ${user}; seedDirectory first`);
    const jar = new Jar();
    const page = await this.send("/signin", { jar });
    const login = await this.send("/signin", {
      method: "POST",
      headers: FORM,
      jar,
      body: new URLSearchParams({ ...hidden(await page.text()), username: user, password }),
    });
    if (login.status >= 400) throw new Error(`sign-in failed: ${login.status}`);
    return jar.header();
  }

  /** Signs out through the page, as a person would (CSRF token from the page, then POST /signout). */
  async signOut(cookie: string): Promise<Response> {
    const jar = Jar.from(cookie);
    const page = await this.send("/signin", { jar });
    return this.send("/signout", {
      method: "POST",
      headers: FORM,
      jar,
      body: new URLSearchParams(hidden(await page.text())),
    });
  }

  /**
   * GET /authorize as a signed-in person. `overrides` replaces or (with null) removes a query parameter.
   * Returns the response untouched so a case can assert on a rejection.
   */
  async authorize(
    cookie: string,
    client: TestClient,
    overrides: Record<string, string | null> = {},
  ): Promise<{ res: Response; verifier: string; cookie: string }> {
    const verifier = randomBytes(32).toString("base64url");
    const q: Record<string, string> = {
      response_type: "code",
      client_id: client.clientId,
      redirect_uri: client.redirectUri,
      code_challenge: createHash("sha256").update(verifier).digest("base64url"),
      code_challenge_method: "S256",
      state: "st",
      resource: new URL("/mcp", this.opts.publicOrigin ?? this.baseUrl).href,
    };
    for (const [k, v] of Object.entries(overrides)) {
      if (v === null) delete q[k];
      else q[k] = v;
    }
    const jar = Jar.from(cookie);
    const res = await this.send(`/authorize?${new URLSearchParams(q).toString()}`, { jar });
    return { res, verifier, cookie: jar.header() };
  }

  /** Approves the consent page returned by `authorize` and returns the redirect it produced. */
  async approve(cookie: string, consent: Response, decision: "approve" | "deny" = "approve"): Promise<Response> {
    return this.send("/authorize", {
      method: "POST",
      headers: { ...FORM, cookie },
      body: new URLSearchParams({ ...hidden(await consent.text()), decision }),
    });
  }

  /** Raw POST /token, so a case can send any grant and read the answer as it is. */
  tokenRequest(params: Record<string, string>): Promise<Response> {
    return this.send("/token", { method: "POST", headers: FORM, body: new URLSearchParams(params) });
  }

  async signIn(user: string, client: TestClient, overrides: Record<string, string | null> = {}): Promise<Tokens> {
    const cookie = await this.login(user);
    const { res: consent, verifier, cookie: c2 } = await this.authorize(cookie, client, overrides);
    if (consent.status !== 200) throw new Error(`authorize failed: ${consent.status}`);
    const decided = await this.approve(c2, consent);
    const loc = decided.headers.get("location");
    const code = loc ? new URL(loc).searchParams.get("code") : null;
    if (!code) throw new Error(`no authorization code: ${decided.status}`);
    const tok = await this.tokenRequest({
      grant_type: "authorization_code",
      code,
      redirect_uri: client.redirectUri,
      client_id: client.clientId,
      code_verifier: verifier,
    });
    if (tok.status !== 200) throw new Error(`token failed: ${tok.status}`);
    return (await tok.json()) as Tokens;
  }

  /** Same as signIn but keeps the page cookie, for cases that sign out afterwards. */
  async signInKeepingSession(user: string, client: TestClient): Promise<{ tokens: Tokens; cookie: string }> {
    const cookie = await this.login(user);
    const { res: consent, verifier, cookie: c2 } = await this.authorize(cookie, client);
    const decided = await this.approve(c2, consent);
    const code = new URL(decided.headers.get("location") ?? "http://x").searchParams.get("code");
    if (!code) throw new Error(`no authorization code: ${decided.status}`);
    const tok = await this.tokenRequest({
      grant_type: "authorization_code",
      code,
      redirect_uri: client.redirectUri,
      client_id: client.clientId,
      code_verifier: verifier,
    });
    if (tok.status !== 200) throw new Error(`token failed: ${tok.status}`);
    return { tokens: (await tok.json()) as Tokens, cookie };
  }

  inspect(_itemId: string): Promise<InspectResult> {
    throw new NotYetImplemented("inspect arrives with items in slice 2");
  }
}
