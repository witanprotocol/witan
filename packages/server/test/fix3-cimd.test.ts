// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { describe, expect, it, vi } from "vitest";
import { isBlockedAddress } from "../src/oauth/ssrf-guard.js";
import { fetchClientMetadata, isValidClientIdUrl, type Transport } from "../src/oauth/cimd.js";

const PUBLIC = "93.184.216.34";
const DOC_URL = "https://client.example/metadata.json";
const body = Buffer.from(
  JSON.stringify({ client_id: DOC_URL, client_name: "C", redirect_uris: ["https://client.example/cb"] }),
);

describe("fix round 2, item 7: a metadata document is never fetched through a redirect (ruling #69)", () => {
  it.each([
    [301, "https://other.example/metadata.json"], // other host
    [302, "https://client.example:8443/metadata.json"], // other port
    [303, "http://client.example/metadata.json"], // other scheme
    [307, "//other.example/metadata.json"], // network-path reference
    [308, "/other/path.json"], // same origin: refused too
    [302, "https://client.example/metadata.json"], // same URL
    [302, undefined], // no Location at all
  ])("a %i answer to %s is refused after exactly one outbound request", async (status, location) => {
    const lookup = vi.fn(async () => [PUBLIC]);
    const transport = vi.fn<Transport>(async () => ({ status, ...(location ? { location } : {}), body }));
    await expect(fetchClientMetadata(new URL(DOC_URL), { lookup, transport })).rejects.toThrow();
    expect(transport).toHaveBeenCalledTimes(1);
    expect(lookup).toHaveBeenCalledTimes(1);
  });
});

describe("item 9: IPv6 guard gaps", () => {
  it.each([
    "64:ff9b::7f00:1", // NAT64 embedding 127.0.0.1
    "64:ff9b::808:808", // NAT64, any address
    "64:ff9b:1::1",
    "64:ff9b:1:ffff::1",
    "2002:7f00:1::1", // 6to4 embedding 127.0.0.1
    "2002::1",
    "::7f00:1", // IPv4-compatible
    "::1.2.3.4",
    "::808:808",
    "fec0::1", // site-local
    "feff::1",
    "0:0:0:0:0:ffff:7f00:1", // mapped, long form
    "0000:0000:0000:0000:0000:ffff:0a00:0001",
    "::FFFF:127.0.0.1",
    "0:0::ffff:10.0.0.1",
    "::ffff:169.254.169.254",
    "::ffff:c0a8:1",
    "2001::1", // Teredo (2001::/32), which embeds an IPv4 server and client
    "2001:0:4136:e378:8000:63bf:3fff:fdd2",
    "2001:0:ffff:ffff:ffff:ffff:ffff:ffff",
  ])("blocks %s", (ip) => {
    expect(isBlockedAddress(ip)).toBe(true);
  });

  it.each(["2606:4700::1111", "2001:4860:4860::8888", "2001:1::1", "::ffff:8.8.8.8", "0:0:0:0:0:ffff:808:808", "2a00:1450::1"])(
    "allows %s",
    (ip) => {
      expect(isBlockedAddress(ip)).toBe(false);
    },
  );
});

describe("item 10: client_id URL shape", () => {
  it.each([
    "https://client.example/metadata.json",
    "https://client.example/a/b",
    "https://client.example/a?x=1",
    "https://client.example:8443/m",
    `https://client.example/${"a".repeat(489)}`, // 512 characters, the longest allowed
  ])("accepts %s", (u) => {
    expect(isValidClientIdUrl(u)).toBe(true);
  });

  it.each([
    "https://user@client.example/m", // userinfo
    "https://user:pw@client.example/m",
    "https://client.example/m#frag", // fragment
    "https://client.example/m#",
    "https://client.example", // missing path
    "https://client.example/", // path is only the root
    "http://client.example/m", // not https
    "https://client.example/a/../b", // not normalised
    `https://client.example/${"a".repeat(490)}`, // 513 characters
    "not a url",
  ])("rejects %s", (u) => {
    expect(isValidClientIdUrl(u)).toBe(false);
  });
});
