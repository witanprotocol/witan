// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The client address of a sign-in attempt (REQ-SEC-062 item 2, Kai PI3). The socket peer, unless the peer is a configured trusted proxy; then the
// right-most address of `X-Forwarded-For` that is not itself a trusted proxy. `Forwarded`, `X-Real-IP` and every other header are ignored: a client
// can set the left of `X-Forwarded-For` and every other header at will.
import { BlockList, isIP } from "node:net";

/** Normalises an address: IPv4-mapped IPv6 becomes IPv4, an IPv6 zone is dropped, text is lower-cased. */
export function normaliseAddress(raw: string): string {
  let a = raw.trim().toLowerCase();
  const zone = a.indexOf("%");
  if (zone >= 0) a = a.slice(0, zone);
  const mapped = /^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/.exec(a);
  return mapped?.[1] ?? a;
}

/**
 * The key a source is counted under: an IPv6 address becomes its /64 (`2001:db8:1:2::/64`), because one host usually holds a whole /64 and can use any
 * address in it (fix round 1, item 11, Sol 3). An IPv4 address, or text that is not an address, is returned as it is. Not used to match trusted proxies.
 */
export function ipv6Prefix(raw: string): string {
  const a = normaliseAddress(raw);
  if (isIP(a) !== 6) return a;
  const [headText = "", tailText] = a.split("::") as [string, string | undefined];
  const groups = (text: string): string[] => {
    if (text === "") return [];
    const parts = text.split(":");
    const last = parts[parts.length - 1] ?? "";
    if (last.includes(".")) {
      const o = last.split(".").map(Number);
      parts.splice(parts.length - 1, 1, (((o[0] ?? 0) << 8) | (o[1] ?? 0)).toString(16), (((o[2] ?? 0) << 8) | (o[3] ?? 0)).toString(16));
    }
    return parts;
  };
  const head = groups(headText);
  const tail = tailText === undefined ? [] : groups(tailText);
  const all = tailText === undefined ? head : [...head, ...Array<string>(Math.max(0, 8 - head.length - tail.length)).fill("0"), ...tail];
  return `${all.slice(0, 4).map((g) => parseInt(g, 16).toString(16)).join(":")}::/64`;
}

/** A matcher for the configured trusted proxies: exact addresses and CIDR ranges. Throws on an entry that is neither. */
export function trustedMatcher(entries: readonly string[]): (addr: string) => boolean {
  const list = new BlockList();
  for (const e of entries) {
    const [addr, prefix] = e.split("/") as [string, string | undefined];
    const a = normaliseAddress(addr);
    const family = isIP(a);
    if (family === 0) throw new Error("a trusted proxy must be an IP address or a CIDR range");
    const type = family === 4 ? "ipv4" : "ipv6";
    if (prefix === undefined) list.addAddress(a, type);
    else {
      const n = Number(prefix);
      if (!Number.isInteger(n) || n < 0 || n > (family === 4 ? 32 : 128)) throw new Error("a trusted proxy range has a bad prefix length");
      list.addSubnet(a, n, type);
    }
  }
  return (addr) => {
    const a = normaliseAddress(addr);
    const family = isIP(a);
    return family !== 0 && list.check(a, family === 4 ? "ipv4" : "ipv6");
  };
}

/** The source of a request: `peer` is `req.socket.remoteAddress`, never `req.ip`. */
export function clientAddress(peer: string | undefined, xForwardedFor: string | string[] | undefined, isTrusted: (addr: string) => boolean): string {
  const p = normaliseAddress(peer ?? "unknown");
  if (!isTrusted(p)) return p;
  const header = Array.isArray(xForwardedFor) ? xForwardedFor.join(",") : (xForwardedFor ?? "");
  const hops = header.split(",").map((h) => normaliseAddress(h)).filter((h) => h !== "");
  for (let i = hops.length - 1; i >= 0; i--) {
    const hop = hops[i] as string;
    if (isIP(hop) === 0) return p; // a hop that is not an address: believe nothing the header says
    if (!isTrusted(hop)) return hop;
  }
  return p;
}
