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

export { notBuilt } from "../not-built.js";

const ALERT_WAIT_MS = 5000;
const NO_ALERT_WAIT_MS = 1000;
/**
 * The alerts as `read` gives them, read again until `isNew` says that they hold the one the case expects, for a few seconds at most: the server writes an alert after
 * its answer (REQ-CRYPT-130 item 8). What the last read gave is returned either way, so the case's own check fails where no alert came.
 */
export async function newAlerts<T>(read: () => Promise<T>, isNew: (got: T) => boolean): Promise<T> {
  for (const end = Date.now() + ALERT_WAIT_MS; ; await new Promise((r) => setTimeout(r, 100))) {
    const got = await read();
    if (isNew(got) || Date.now() >= end) return got;
  }
}
/** The alerts as `read` gives them a fixed moment later, for a case that expects none, or none beyond the one it has seen: one written after the answer is counted too. */
export async function lateAlerts<T>(read: () => Promise<T>): Promise<T> {
  await new Promise((r) => setTimeout(r, NO_ALERT_WAIT_MS));
  return read();
}
/** The cards of the alerts page as dave sees them, once they differ from `before` (REQ-ADM-051). One session reads them all, so waiting does not move the clock. */
export async function newPageAlerts(a: ServerAdapter, before: string): Promise<string> {
  const dave = await a.admin.fresh("dave");
  return newAlerts(async () => (await a.admin.alertRows(dave)).join("\n"), (shown) => shown !== before);
}

/** The alert rows as they stand, one JSON text each: a baseline for `alertRowsText`, so a check reads only the rows the run added or changed (an earlier case's alert about
 * the same person's own record, which REQ-CRYPT-130 item 2 allows, is not this run's). */
export async function alertRowLines(a: ServerAdapter): Promise<string[]> {
  return (await a.sql("item", "select row_to_json(r)::text from integrity_alerts r")).split("\n").filter((l) => l.trim() !== "");
}

/**
 * The integrity alert rows as JSON text, for a content-free check (REQ-CRYPT-130 items 1 and 2). An alert about a person record may carry, as its subject, the handle
 * of the person whose record failed, never a reader's: the subject of a `person` alert whose handle is in `failing` is masked, so a Grep for that handle still finds
 * it anywhere else in the row, and a person subject not in `failing` (a reader) is still found.
 */
export async function alertRowsText(a: ServerAdapter, failing: string[] = [], baseline?: Set<string>): Promise<Buffer> {
  const lines = (await alertRowLines(a)).filter((l) => baseline === undefined || !baseline.has(l));
  const out = lines.map((l) => {
    const row = JSON.parse(l) as Record<string, unknown>;
    if (row["subject_type"] === "person" && typeof row["subject"] === "string" && failing.includes(row["subject"])) row["subject"] = "(the failing record's own handle)";
    return JSON.stringify(row);
  });
  return Buffer.from(out.join("\n"), "utf8");
}
