// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { request, type RequestOptions } from "node:https";
import { defaultLookup, resolvePublicAddress, UnsafeTarget, type Lookup } from "./ssrf-guard.js";

export const CIMD_MAX_BYTES = 64 * 1024;
export const CIMD_TIMEOUT_MS = 5000;

/** The longest client ID URL (REQ-SEC-005): it is stored with every note and every record that names the agent. */
export const CLIENT_ID_URL_MAX = 512;

/** The limit of a client's display name, in Unicode code points (REQ-PRIN-034 item 1). */
export const CLIENT_NAME_MAX = 200;

/**
 * The kept form of a name from outside the brain (REQ-PRIN-034 items 3 and 4): its first CLIENT_NAME_MAX code points, never half a surrogate pair,
 * and absent when not a string or when the kept form is only Unicode White_Space (not JS trim, which also drops U+FEFF and keeps U+0085).
 */
export function keptName(v: unknown): string | undefined {
  if (typeof v !== "string") return undefined;
  const points = Array.from(v);
  const kept = points.length > CLIENT_NAME_MAX ? points.slice(0, CLIENT_NAME_MAX).join("") : v;
  return /^\p{White_Space}*$/u.test(kept) ? undefined : kept;
}

export interface ClientMetadata {
  clientId: string;
  /** The declared name, else the document's host when that has at most CLIENT_NAME_MAX code points; absent otherwise, never a cut host (item 4). */
  name?: string;
  /** The document's own `client_name`, when it gives one: self-asserted, shown only as the agent's choice (REQ-PRIN-013). */
  declaredName?: string;
  /** Host of the metadata document, shown to humans next to the name (REQ-SEC-005, 006). */
  host: string;
  redirectUris: string[];
  tokenEndpointAuthMethod: "none" | "private_key_jwt";
}

export interface TransportResult {
  status: number;
  location?: string;
  body: Buffer;
}

/** Performs one GET against `address` (already checked), presenting the URL's host name. */
export type Transport = (
  url: URL,
  address: string,
  opts: { timeoutMs: number; maxBytes: number; signal: AbortSignal },
) => Promise<TransportResult>;

export interface CimdDeps {
  lookup?: Lookup;
  transport?: Transport;
  timeoutMs?: number;
  maxBytes?: number;
}

/** The HTTPS transport; `extra` carries Node request options (a caller-built variant, for example with its own trust roots). */
export const createHttpsTransport =
  (extra: RequestOptions = {}): Transport =>
  (url, address, opts) =>
  new Promise((resolve, reject) => {
    const req = request(
      {
        ...extra,
        host: address,
        port: url.port || 443,
        path: `${url.pathname}${url.search}`,
        method: "GET",
        servername: url.hostname.replace(/^\[|\]$/g, ""),
        headers: { host: url.host, accept: "application/json" },
        signal: opts.signal,
      },
      (res) => {
        const chunks: Buffer[] = [];
        let size = 0;
        res.on("data", (c: Buffer) => {
          size += c.length;
          if (size > opts.maxBytes) {
            req.destroy();
            reject(new Error("client metadata document too large"));
            return;
          }
          chunks.push(c);
        });
        res.on("end", () =>
          resolve({
            status: res.statusCode ?? 0,
            ...(typeof res.headers.location === "string" ? { location: res.headers.location } : {}),
            body: Buffer.concat(chunks),
          }),
        );
        res.on("error", reject);
      },
    );
    req.on("error", reject);
    req.end();
  });

export const httpsTransport: Transport = createHttpsTransport();

function parseDocument(url: URL, body: Buffer): ClientMetadata {
  let doc: unknown;
  try {
    doc = JSON.parse(body.toString("utf8"));
  } catch {
    throw new Error("client metadata is not JSON");
  }
  if (typeof doc !== "object" || doc === null) throw new Error("client metadata is not an object");
  const d = doc as Record<string, unknown>;
  if (d["client_id"] !== url.href) throw new Error("client_id does not equal the document URL");
  const uris = d["redirect_uris"];
  if (!Array.isArray(uris) || uris.length === 0 || !uris.every((u) => typeof u === "string" && URL.canParse(u))) {
    throw new Error("redirect_uris must be a non-empty list of URLs");
  }
  const method = d["token_endpoint_auth_method"] ?? "none";
  if (method !== "none" && method !== "private_key_jwt") throw new Error("unsupported token_endpoint_auth_method");
  const declared = keptName(d["client_name"]);
  const name = declared ?? (Array.from(url.host).length <= CLIENT_NAME_MAX ? url.host : undefined);
  return {
    clientId: url.href,
    ...(name !== undefined ? { name } : {}),
    ...(declared !== undefined ? { declaredName: declared } : {}),
    host: url.host,
    redirectUris: uris as string[],
    tokenEndpointAuthMethod: method,
  };
}

/**
 * client_id URL shape: at most CLIENT_ID_URL_MAX characters, https, normalised, a path other than the root, no userinfo, no fragment.
 * The fragment test uses the raw string because URL.href drops an empty "#".
 */
export function isValidClientIdUrl(clientId: string): boolean {
  if (clientId.length > CLIENT_ID_URL_MAX || !URL.canParse(clientId)) return false;
  const u = new URL(clientId);
  return (
    u.protocol === "https:" &&
    u.href === clientId &&
    u.username === "" &&
    u.password === "" &&
    u.hash === "" &&
    !clientId.includes("#") &&
    u.pathname !== "/"
  );
}

/** Fetches and validates a client ID metadata document. The URL passes the SSRF guard; the fetch is one request and follows no redirect. */
export async function fetchClientMetadata(url: URL, deps: CimdDeps = {}): Promise<ClientMetadata> {
  const lookup = deps.lookup ?? defaultLookup;
  const transport = deps.transport ?? httpsTransport;
  const timeoutMs = deps.timeoutMs ?? CIMD_TIMEOUT_MS;
  const maxBytes = deps.maxBytes ?? CIMD_MAX_BYTES;
  const ctl = new AbortController();
  let timer: NodeJS.Timeout | undefined;
  const deadline = new Promise<never>((_, reject) => {
    timer = setTimeout(() => {
      ctl.abort();
      reject(new Error("client metadata fetch timed out"));
    }, timeoutMs);
  });
  const work = async (): Promise<ClientMetadata> => {
    const address = await resolvePublicAddress(url, lookup);
    const res = await transport(url, address, { timeoutMs, maxBytes, signal: ctl.signal });
    // A metadata document is fetched once, from its own URL. Any 3xx is refused, so no second request is ever made (ruling #69).
    if (res.status >= 300 && res.status < 400) throw new UnsafeTarget("client metadata redirects are refused");
    if (res.status !== 200) throw new Error(`client metadata fetch failed with status ${res.status}`);
    if (res.body.length > maxBytes) throw new Error("client metadata document too large");
    return parseDocument(url, res.body);
  };
  try {
    return await Promise.race([work(), deadline]);
  } finally {
    clearTimeout(timer);
    ctl.abort();
  }
}
