// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { request } from "node:https";
import { defaultLookup, resolvePublicAddress, UnsafeTarget, type Lookup } from "./ssrf-guard.js";

export const CIMD_MAX_BYTES = 64 * 1024;
export const CIMD_TIMEOUT_MS = 5000;
const MAX_REDIRECTS = 3;

export interface ClientMetadata {
  clientId: string;
  name: string;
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

export const httpsTransport: Transport = (url, address, opts) =>
  new Promise((resolve, reject) => {
    const req = request(
      {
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
  const name = typeof d["client_name"] === "string" && d["client_name"].trim() !== "" ? d["client_name"] : url.host;
  return {
    clientId: url.href,
    name: name.slice(0, 100),
    host: url.host,
    redirectUris: uris as string[],
    tokenEndpointAuthMethod: method,
  };
}

/**
 * client_id URL shape: https, normalised, a path other than the root, no userinfo, no fragment.
 * The fragment test uses the raw string because URL.href drops an empty "#".
 */
export function isValidClientIdUrl(clientId: string): boolean {
  if (!URL.canParse(clientId)) return false;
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

/** Fetches and validates a client ID metadata document. Every hop passes the SSRF guard. */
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
    let current = url;
    for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
      const address = await resolvePublicAddress(current, lookup);
      const res = await transport(current, address, { timeoutMs, maxBytes, signal: ctl.signal });
      if (res.status >= 300 && res.status < 400 && res.location) {
        const next = new URL(res.location, current);
        // A metadata document is served from its client_id's origin; a redirect elsewhere is refused.
        if (next.origin !== url.origin) throw new UnsafeTarget("redirect leaves the client_id origin");
        current = next;
        continue;
      }
      if (res.status !== 200) throw new Error(`client metadata fetch failed with status ${res.status}`);
      if (res.body.length > maxBytes) throw new Error("client metadata document too large");
      return parseDocument(url, res.body);
    }
    throw new UnsafeTarget("too many redirects");
  };
  try {
    return await Promise.race([work(), deadline]);
  } finally {
    clearTimeout(timer);
    ctl.abort();
  }
}
