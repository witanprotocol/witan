// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { createHash, randomBytes } from "node:crypto";
import type { DirectoryFixture } from "./fixture.js";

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
  signIn(user: string, client: TestClient): Promise<Tokens>;
  setClock(at: Date): Promise<void>;
  inspect(itemId: string): Promise<InspectResult>;
}

/** Minimal cookie jar: name to value, enough for the server's own pages. */
class Jar {
  private readonly m = new Map<string, string>();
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
  ) {}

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

  async signIn(user: string, client: TestClient): Promise<Tokens> {
    const password = this.passwords.get(user);
    if (password === undefined) throw new Error(`unknown user ${user}; seedDirectory first`);
    const jar = new Jar();
    const form = { "content-type": "application/x-www-form-urlencoded" };

    const page = await this.send("/signin", { jar });
    const login = await this.send("/signin", {
      method: "POST",
      headers: form,
      jar,
      body: new URLSearchParams({ ...hidden(await page.text()), username: user, password }),
    });
    if (login.status >= 400) throw new Error(`sign-in failed: ${login.status}`);

    const verifier = randomBytes(32).toString("base64url");
    const challenge = createHash("sha256").update(verifier).digest("base64url");
    const q = new URLSearchParams({
      response_type: "code",
      client_id: client.clientId,
      redirect_uri: client.redirectUri,
      code_challenge: challenge,
      code_challenge_method: "S256",
      state: "st",
      resource: new URL("/mcp", this.baseUrl).href,
    });
    const consent = await this.send(`/authorize?${q.toString()}`, { jar });
    if (consent.status !== 200) throw new Error(`authorize failed: ${consent.status}`);
    const decided = await this.send("/authorize", {
      method: "POST",
      headers: form,
      jar,
      body: new URLSearchParams({ ...hidden(await consent.text()), decision: "approve" }),
    });
    const loc = decided.headers.get("location");
    const code = loc ? new URL(loc).searchParams.get("code") : null;
    if (!code) throw new Error(`no authorization code: ${decided.status}`);

    const tok = await this.send("/token", {
      method: "POST",
      headers: form,
      body: new URLSearchParams({
        grant_type: "authorization_code",
        code,
        redirect_uri: client.redirectUri,
        client_id: client.clientId,
        code_verifier: verifier,
      }),
    });
    if (tok.status !== 200) throw new Error(`token failed: ${tok.status}`);
    return (await tok.json()) as Tokens;
  }

  inspect(_itemId: string): Promise<InspectResult> {
    throw new NotYetImplemented("inspect arrives with items in slice 2");
  }
}
