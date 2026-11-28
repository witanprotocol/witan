// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { lookup as dnsLookup } from "node:dns/promises";
import { BlockList, isIP } from "node:net";

/** Thrown when a fetch target is not a public HTTPS endpoint (REQ-SEC-005). */
export class UnsafeTarget extends Error {}

/** Resolves a hostname to every address it currently has. */
export type Lookup = (hostname: string) => Promise<string[]>;

export const defaultLookup: Lookup = async (hostname) =>
  (await dnsLookup(hostname, { all: true })).map((a) => a.address);

const blocked = new BlockList();
for (const [net, prefix] of [
  ["0.0.0.0", 8],
  ["10.0.0.0", 8],
  ["100.64.0.0", 10],
  ["127.0.0.0", 8],
  ["169.254.0.0", 16],
  ["172.16.0.0", 12],
  ["192.0.0.0", 24],
  ["192.168.0.0", 16],
  ["198.18.0.0", 15],
  ["224.0.0.0", 4],
  ["240.0.0.0", 4],
] as const) {
  blocked.addSubnet(net, prefix, "ipv4");
}
blocked.addAddress("::", "ipv6");
blocked.addAddress("::1", "ipv6");
blocked.addSubnet("fc00::", 7, "ipv6");
blocked.addSubnet("fe80::", 10, "ipv6");
blocked.addSubnet("ff00::", 8, "ipv6");

/** Unwraps IPv4-mapped IPv6 addresses (::ffff:a.b.c.d and ::ffff:hhhh:hhhh). */
function unmap(ip: string): string {
  const lower = ip.toLowerCase();
  const dotted = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/.exec(lower);
  if (dotted) return dotted[1] as string;
  const hex = /^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/.exec(lower);
  if (hex) {
    const hi = parseInt(hex[1] as string, 16);
    const lo = parseInt(hex[2] as string, 16);
    return `${hi >> 8}.${hi & 255}.${lo >> 8}.${lo & 255}`;
  }
  return lower;
}

/** True for private, loopback, link-local, reserved and unparseable addresses (fail closed). */
export function isBlockedAddress(ip: string): boolean {
  const addr = unmap(ip);
  const family = isIP(addr);
  if (family === 4) return blocked.check(addr, "ipv4");
  if (family === 6) return blocked.check(addr, "ipv6");
  return true;
}

/**
 * Checks that the URL is HTTPS and that every address its host resolves to is public.
 * Returns the address to connect to: the caller connects to it directly, so the name is
 * resolved once and a DNS rebind between check and connect cannot redirect the request.
 */
export async function resolvePublicAddress(url: URL, lookup: Lookup = defaultLookup): Promise<string> {
  if (url.protocol !== "https:") throw new UnsafeTarget("only https targets are allowed");
  const host = url.hostname.replace(/^\[|\]$/g, "");
  if (isIP(host)) {
    if (isBlockedAddress(host)) throw new UnsafeTarget("target address is not public");
    return host;
  }
  let addrs: string[];
  try {
    addrs = await lookup(host);
  } catch {
    throw new UnsafeTarget("target does not resolve");
  }
  const first = addrs[0];
  if (first === undefined || addrs.some(isBlockedAddress)) throw new UnsafeTarget("target address is not public");
  return first;
}

export async function assertPublicHttpsTarget(url: URL, lookup: Lookup = defaultLookup): Promise<void> {
  await resolvePublicAddress(url, lookup);
}
