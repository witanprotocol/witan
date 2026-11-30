// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Helpers shared by the TC-AUTH case files.
import { DEFAULT_CLIENT, type ServerAdapter } from "../adapter.js";
import type { HarnessListener } from "../harness.js";

export type Claims = Record<string, unknown>;

export const b64u = (v: unknown): string => Buffer.from(typeof v === "string" ? v : JSON.stringify(v)).toString("base64url");
export const NOW = (): Date => new Date();
export const MINUTES = (n: number): number => n * 60_000;

export function decode(jwt: string): { header: Claims; claims: Claims } {
  const [h, p] = jwt.split(".");
  if (!h || !p) throw new Error("not a JWT");
  return {
    header: JSON.parse(Buffer.from(h, "base64url").toString()) as Claims,
    claims: JSON.parse(Buffer.from(p, "base64url").toString()) as Claims,
  };
}

export interface CaseEnv {
  get: () => ServerAdapter;
  /** The run's harness listener. A case that needs it fails (never skips) when the run did not start one. */
  harness: () => HarnessListener;
  mcpUrl: () => URL;
  callMcp: (token?: string) => Promise<Response>;
  asMetadata: () => Promise<Claims>;
  refresh: (refreshToken: string) => Promise<Response>;
  isRejected: (res: Response) => boolean;
  jwks: () => Promise<{ keys: Record<string, unknown>[] }>;
  /** The JWK Set exactly as the advertised `jwks_uri` serves it: status, content type and the response text. */
  jwksText: () => Promise<{ status: number; contentType: string; text: string; uri: string }>;
}

export function makeEnv(get: () => ServerAdapter, harness: () => HarnessListener | undefined): CaseEnv {
  const mcpUrl = (): URL => new URL("/mcp", get().baseUrl);
  const callMcp = (token?: string): Promise<Response> =>
    get().request("/mcp", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        accept: "application/json, text/event-stream",
        ...(token ? { authorization: `Bearer ${token}` } : {}),
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list", params: {} }),
    });
  const asMetadata = async (): Promise<Claims> =>
    (await (await get().request("/.well-known/oauth-authorization-server")).json()) as Claims;
  const jwksText = async (): Promise<{ status: number; contentType: string; text: string; uri: string }> => {
    const uri = (await asMetadata())["jwks_uri"];
    if (typeof uri !== "string") throw new Error("authorization server metadata has no jwks_uri");
    // The advertised URI exactly as written (scheme, host, port, path, query), not rebuilt from the base URL.
    const res = await fetch(uri, { redirect: "manual" });
    return { status: res.status, contentType: res.headers.get("content-type") ?? "", text: await res.text(), uri };
  };
  return {
    get,
    harness: () => {
      const h = harness();
      if (!h) throw new Error("this case needs the harness listener; run through scripts/conformance-run.sh");
      return h;
    },
    mcpUrl,
    callMcp,
    asMetadata,
    refresh: (refreshToken) =>
      get().tokenRequest({ grant_type: "refresh_token", refresh_token: refreshToken, client_id: DEFAULT_CLIENT.clientId }),
    /** A rejected authorization request: an HTTP error, or a redirect that carries `error` and never a code. */
    isRejected: (res) => {
      if (res.status >= 400) return true;
      const loc = res.headers.get("location");
      if (!loc) return false;
      const u = new URL(loc, "http://x");
      return u.searchParams.has("error") && !u.searchParams.has("code");
    },
    jwksText,
    jwks: async () => {
      const r = await jwksText();
      if (r.status !== 200) throw new Error(`GET ${r.uri} answered ${String(r.status)}, expected 200`);
      return JSON.parse(r.text) as { keys: Record<string, unknown>[] };
    },
  };
}

/**
 * A case for a requirement the server does not build yet. It FAILS with this reason (never skips), and the name
 * sits in expected-failures.txt until the requirement is built, so the report shows what is outstanding.
 */
export function notBuilt(requirement: string): never {
  throw new Error(`not built yet: ${requirement}`);
}
