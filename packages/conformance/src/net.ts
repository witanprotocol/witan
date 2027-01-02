// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The harness's HTTP calls. A pooled keep-alive socket that the server has closed during a long pause of the harness (a dump, a grep of a cluster copy) fails the
// next request with `UND_ERR_SOCKET` ("other side closed") although the server is fine.

import { request } from "node:http";

/** Whether a failed fetch is a socket the other side had already closed. */
export const isClosedSocket = (e: unknown): boolean => (e as { cause?: { code?: string } } | undefined)?.cause?.code === "UND_ERR_SOCKET";

/** Servers reached on another port than the one their public base URL names (D4): the `Host` they are asked under, by the origin they are reached at. */
const hostOf = new Map<string, string>();
export const askAs = (reachedAt: URL, publicOrigin: URL): void => void hostOf.set(reachedAt.origin, publicOrigin.host);

/** One request with a `Host` of its own, which `fetch` does not allow. */
const requestAs = (url: URL, host: string, init: RequestInit, given: Record<string, string>): Promise<Response> =>
  new Promise((resolve, reject) => {
    const body = init.body === undefined || init.body === null ? undefined : String(init.body);
    const headers: Record<string, string> = { ...given, host };
    if (init.body instanceof URLSearchParams && !Object.keys(headers).some((h) => h.toLowerCase() === "content-type")) Object.assign(headers, { "content-type": "application/x-www-form-urlencoded;charset=UTF-8" });
    const req = request(url, { method: init.method ?? "GET", headers }, (res) => {
      const chunks: Buffer[] = [];
      res.on("data", (c: Buffer) => chunks.push(c));
      res.on("error", reject);
      res.on("end", () => {
        const status = res.statusCode ?? 0;
        const h = new Headers();
        for (let i = 0; i < res.rawHeaders.length; i += 2) h.append(res.rawHeaders[i] as string, res.rawHeaders[i + 1] as string);
        resolve(new Response(status === 204 || status === 304 ? null : Buffer.concat(chunks), { status, headers: h }));
      });
    });
    req.on("error", reject);
    req.end(body);
  });

const IDEMPOTENT = new Set(["GET", "HEAD", "OPTIONS"]);

/**
 * `fetch`, and once more when a read (GET, HEAD, OPTIONS) fails on a closed socket. A write is never repeated: it may have been applied. Every request is sent
 * with `connection: close`, so no socket is pooled and none can be stale when the next request is made after a long pause. A `host` header the caller gives
 * is sent as given (TC-CRYPT-015).
 */
export async function harnessFetch(url: URL | string, init: RequestInit = {}): Promise<Response> {
  const method = (init.method ?? "GET").toUpperCase();
  const withClose = { ...init, headers: { ...(init.headers as Record<string, string> | undefined), connection: "close" } as Record<string, string> };
  const host = withClose.headers["host"] ?? hostOf.get(new URL(url).origin);
  if (host !== undefined) return requestAs(new URL(url), host, init, withClose.headers);
  try {
    return await fetch(url, withClose);
  } catch (e) {
    if (!isClosedSocket(e) || !IDEMPOTENT.has(method)) throw e;
    return fetch(url, withClose);
  }
}
