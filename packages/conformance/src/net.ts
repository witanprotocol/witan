// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The harness's HTTP calls. A pooled keep-alive socket that the server has closed during a long pause of the harness (a dump, a grep of a cluster copy) fails the
// next request with `UND_ERR_SOCKET` ("other side closed") although the server is fine.

/** Whether a failed fetch is a socket the other side had already closed. */
export const isClosedSocket = (e: unknown): boolean => (e as { cause?: { code?: string } } | undefined)?.cause?.code === "UND_ERR_SOCKET";

const IDEMPOTENT = new Set(["GET", "HEAD", "OPTIONS"]);

/**
 * `fetch`, and once more when a read (GET, HEAD, OPTIONS) fails on a closed socket. A write is never repeated: it may have been applied. Calls to the test seam
 * are sent on a connection of their own (`connection: close`), so a seam write never meets a stale pooled socket; the seam is not what the cases test.
 */
export async function harnessFetch(url: URL | string, init: RequestInit = {}): Promise<Response> {
  const method = (init.method ?? "GET").toUpperCase();
  const seam = new URL(url).pathname.startsWith("/__test/");
  const withClose = seam ? { ...init, headers: { ...(init.headers as Record<string, string> | undefined), connection: "close" } } : init;
  try {
    return await fetch(url, withClose);
  } catch (e) {
    if (!isClosedSocket(e) || !IDEMPOTENT.has(method)) throw e;
    return fetch(url, withClose);
  }
}
