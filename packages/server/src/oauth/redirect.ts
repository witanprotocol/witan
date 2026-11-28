// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors

const LOOPBACK_HOSTS = new Set(["127.0.0.1", "[::1]", "localhost"]);

/** A URI split on its own delimiters, exactly as sent: nothing is parsed, decoded or normalised. */
interface RawUri {
  scheme: string;
  userinfo: string | null;
  host: string;
  port: string | null;
  path: string;
  query: string;
  fragment: string | null;
}

const RAW = /^([A-Za-z][A-Za-z0-9+.-]*):\/\/(?:([^@/?#]*)@)?(\[[^\]/?#]*\]|[^:/?#]*)(?::([^/?#]*))?([^?#]*)(\?[^#]*)?(#.*)?$/;

function splitRaw(uri: string): RawUri | null {
  const m = RAW.exec(uri);
  if (!m) return null;
  return {
    scheme: m[1] ?? "",
    userinfo: m[2] ?? null,
    host: m[3] ?? "",
    port: m[4] ?? null,
    path: m[5] ?? "",
    query: m[6] ?? "",
    fragment: m[7] ?? null,
  };
}

/** An `http` URI whose host is 127.0.0.1, [::1] or localhost, whatever else is wrong with it. */
function loopbackCandidate(raw: string): RawUri | null {
  const u = splitRaw(raw);
  return u && u.scheme.toLowerCase() === "http" && LOOPBACK_HOSTS.has(u.host.toLowerCase()) ? u : null;
}

/** RFC 8252 section 7.3 shape of a loopback redirect as presented: an explicit port, no userinfo, no fragment. */
function loopbackShapeOk(u: RawUri, requirePort: boolean): boolean {
  if (u.userinfo !== null || u.fragment !== null) return false;
  if (u.port === null) return !requirePort;
  return /^\d{1,5}$/.test(u.port) && Number(u.port) >= 1 && Number(u.port) <= 65535;
}

export interface RedirectMatch {
  ok: boolean;
  /** True when the requested URI is an http loopback URI: such a client is A3 (REQ-PRIN-012, 013). */
  loopback: boolean;
}

/**
 * The loopback shape rules come first: a loopback URI with no explicit port, with userinfo or with a fragment is refused
 * even when it is listed. Then exact match against the registered URIs, except that the port may differ for a loopback
 * URI when scheme, host, path and query are the same as sent (ruling #61). Components are compared as sent, never
 * normalised, so `/cb` and `/./cb` are different URIs.
 */
export function matchRedirectUri(registered: readonly string[], requested: string): RedirectMatch {
  const req = loopbackCandidate(requested);
  if (req) {
    if (!loopbackShapeOk(req, true)) return { ok: false, loopback: true };
    if (registered.includes(requested)) return { ok: true, loopback: true };
    const ok = registered.some((r) => {
      const reg = loopbackCandidate(r);
      return (
        reg !== null &&
        loopbackShapeOk(reg, false) &&
        reg.scheme === req.scheme &&
        reg.host === req.host &&
        reg.path === req.path &&
        reg.query === req.query
      );
    });
    return { ok, loopback: true };
  }
  return { ok: registered.includes(requested), loopback: false };
}
