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

/** Expands any textual IPv6 form (compressed, long, mixed-case, dotted tail) to 16 bytes, or null. */
function ipv6Bytes(ip: string): number[] | null {
  let text = ip.toLowerCase();
  const dotted = /(\d+\.\d+\.\d+\.\d+)$/.exec(text);
  if (dotted) {
    const parts = (dotted[1] as string).split(".").map(Number);
    if (parts.some((n) => n > 255)) return null;
    const hex = (a: number, b: number): string => ((a << 8) | b).toString(16);
    text = `${text.slice(0, dotted.index)}${hex(parts[0] as number, parts[1] as number)}:${hex(parts[2] as number, parts[3] as number)}`;
  }
  const halves = text.split("::");
  if (halves.length > 2) return null;
  const groups = (h: string): string[] => (h === "" ? [] : h.split(":"));
  const head = groups(halves[0] as string);
  const tail = halves.length === 2 ? groups(halves[1] as string) : [];
  const fill = halves.length === 2 ? 8 - head.length - tail.length : 0;
  const all = [...head, ...Array<string>(Math.max(fill, 0)).fill("0"), ...tail];
  if (all.length !== 8 || !all.every((g) => /^[0-9a-f]{1,4}$/.test(g))) return null;
  return all.flatMap((g) => [parseInt(g, 16) >> 8, parseInt(g, 16) & 255]);
}

/** IPv6 ranges that are blocked whatever address they embed (NAT64, 6to4, site-local, IPv4-compatible). */
const blockedV6 = new BlockList();
blockedV6.addSubnet("::", 96, "ipv6"); // ::, ::1 and IPv4-compatible ::a.b.c.d
blockedV6.addSubnet("64:ff9b::", 96, "ipv6"); // NAT64
blockedV6.addSubnet("64:ff9b:1::", 48, "ipv6"); // local-use NAT64
blockedV6.addSubnet("2002::", 16, "ipv6"); // 6to4
blockedV6.addSubnet("2001::", 32, "ipv6"); // Teredo
blockedV6.addSubnet("fec0::", 10, "ipv6"); // site-local
blockedV6.addSubnet("fc00::", 7, "ipv6");
blockedV6.addSubnet("fe80::", 10, "ipv6");
blockedV6.addSubnet("ff00::", 8, "ipv6");

/** True for private, loopback, link-local, reserved and unparseable addresses (fail closed). */
export function isBlockedAddress(ip: string): boolean {
  const family = isIP(ip);
  if (family === 4) return blocked.check(ip, "ipv4");
  if (family !== 6) return true;
  const b = ipv6Bytes(ip);
  if (b === null) return true;
  // IPv4-mapped (::ffff:0:0/96), in any textual form: judge the embedded IPv4 address.
  if (b.slice(0, 10).every((x) => x === 0) && b[10] === 255 && b[11] === 255) {
    return blocked.check(b.slice(12).join("."), "ipv4");
  }
  return blockedV6.check(b.reduce((acc, x, i) => acc + (i > 0 && i % 2 === 0 ? ":" : "") + x.toString(16).padStart(2, "0"), ""), "ipv6");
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
