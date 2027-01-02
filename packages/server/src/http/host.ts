// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import type { FastifyInstance } from "fastify";
import { isLoopbackHostname } from "../config.js";

/**
 * REQ-CRYPT-080: a server whose public base URL is http on a loopback host serves this computer only. It answers a request only when its `Host` is the host and
 * port of that URL, so a page or a tunnel that reaches the port under another name gets nothing. The answer names neither host. The health check is exempt: compose
 * asks for it by address, and it returns no data. A server with any other public base URL does not look at `Host`.
 */
export function requireOwnHost(app: FastifyInstance, publicBaseUrl: URL, log?: (msg: string) => void): void {
  if (publicBaseUrl.protocol !== "http:" || !isLoopbackHostname(publicBaseUrl.hostname)) return;
  // `host` leaves out the default port; a client may write it.
  const own = new Set([publicBaseUrl.host, `${publicBaseUrl.hostname}:${publicBaseUrl.port || "80"}`]);
  log?.(`host: answers only requests for ${publicBaseUrl.host}, from WITAN_PUBLIC_BASE_URL; any other host or port gets 403 host_not_allowed`);
  app.addHook("onRequest", async (req, reply) => {
    if (req.routeOptions.url === "/healthz" || own.has(req.headers.host?.toLowerCase() ?? "")) return;
    return reply.code(403).header("cache-control", "no-store").send({ error: "host_not_allowed" });
  });
}
