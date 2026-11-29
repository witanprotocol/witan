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

/** True when an `http` URI, parsed the way a client parses it, would connect to this machine: any spelling counts. */
function destinationIsLoopback(uri: string): boolean {
  let u: URL;
  try {
    u = new URL(uri);
  } catch {
    return false;
  }
  if (u.protocol !== "http:") return false;
  const host = u.hostname.toLowerCase().replace(/\.$/, "");
  if (host === "localhost" || host.endsWith(".localhost")) return true;
  if (/^127\.\d+\.\d+\.\d+$/.test(host)) return true; // the parser has already turned decimal, hex and short forms into dotted decimal
  return host === "[::1]" || /^\[::ffff:7f[0-9a-f]{2}:[0-9a-f]{1,4}\]$/.test(host);
}

/** RFC 8252 section 7.3 shape of a loopback redirect as presented: an explicit port, no userinfo, no fragment. */
function loopbackShapeOk(u: RawUri, requirePort: boolean): boolean {
  if (u.userinfo !== null || u.fragment !== null) return false;
  if (u.port === null) return !requirePort;
  return /^\d{1,5}$/.test(u.port) && Number(u.port) >= 1 && Number(u.port) <= 65535;
}

/**
 * An `http` URI on one of the three accepted loopback spellings (localhost, 127.0.0.1, [::1]) with no userinfo, that a client
 * would also parse as pointing at this machine. For registration: the same hosts that /authorize accepts.
 */
export function isPlainLoopbackUri(uri: string): boolean {
  const u = splitRaw(uri);
  return (
    u !== null &&
    u.scheme.toLowerCase() === "http" &&
    LOOPBACK_HOSTS.has(u.host.toLowerCase()) &&
    u.userinfo === null &&
    destinationIsLoopback(uri)
  );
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
  const req = splitRaw(requested);
  const spelledLoopback = req !== null && req.scheme.toLowerCase() === "http" && LOOPBACK_HOSTS.has(req.host.toLowerCase());
  // Loopback is decided by where the URI points. Only the three spellings localhost, 127.0.0.1 and [::1] are acceptable.
  if (spelledLoopback || destinationIsLoopback(requested)) {
    if (!req || !spelledLoopback || !loopbackShapeOk(req, true)) return { ok: false, loopback: true };
    if (registered.includes(requested)) return { ok: true, loopback: true };
    const ok = registered.some((r) => {
      const reg = splitRaw(r);
      return (
        reg !== null &&
        reg.scheme.toLowerCase() === "http" &&
        LOOPBACK_HOSTS.has(reg.host.toLowerCase()) &&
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
