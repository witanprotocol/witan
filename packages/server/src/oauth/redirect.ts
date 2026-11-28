// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors

const LOOPBACK_HOSTS = new Set(["127.0.0.1", "[::1]", "localhost"]);

/** An `http` URI on a loopback host with no userinfo and no fragment (RFC 8252 section 7.3). */
function loopbackHttp(raw: string): URL | null {
  if (!URL.canParse(raw) || raw.includes("#")) return null;
  const u = new URL(raw);
  if (u.protocol !== "http:" || !LOOPBACK_HOSTS.has(u.hostname) || u.username !== "" || u.password !== "") return null;
  return u;
}

export interface RedirectMatch {
  ok: boolean;
  /** True when the requested URI is an http loopback URI: such a client is A3 (REQ-PRIN-012, 013). */
  loopback: boolean;
}

/**
 * Exact match against the registered URIs, except that the port may differ for an `http` loopback URI
 * on 127.0.0.1, [::1] or localhost when host, path and query are the same (ruling #61).
 */
export function matchRedirectUri(registered: readonly string[], requested: string): RedirectMatch {
  const req = loopbackHttp(requested);
  if (registered.includes(requested)) return { ok: true, loopback: req !== null };
  if (!req) return { ok: false, loopback: false };
  const ok = registered.some((r) => {
    const reg = loopbackHttp(r);
    return reg !== null && reg.hostname === req.hostname && reg.pathname === req.pathname && reg.search === req.search;
  });
  return { ok, loopback: ok };
}
