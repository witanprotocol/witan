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

describe("item 8: redirects may not leave the client_id origin", () => {
  it.each([
    "https://other.example/metadata.json", // other host
    "https://client.example:8443/metadata.json", // other port
    "http://client.example/metadata.json", // other scheme
    "//other.example/metadata.json", // network-path reference
  ])("refuses a redirect to %s", async (location) => {
    const transport = vi.fn<Transport>(async () => ({ status: 302, location, body: Buffer.alloc(0) }));
    await expect(fetchClientMetadata(new URL(DOC_URL), { lookup: async () => [PUBLIC], transport })).rejects.toThrow();
    expect(transport).toHaveBeenCalledTimes(1);
  });

  it("follows a same-origin redirect", async () => {
    const transport = vi
      .fn<Transport>()
      .mockResolvedValueOnce({ status: 302, location: "/other/path.json", body: Buffer.alloc(0) })
      .mockResolvedValueOnce({ status: 200, body });
    const m = await fetchClientMetadata(new URL(DOC_URL), { lookup: async () => [PUBLIC], transport });
    expect(m.clientId).toBe(DOC_URL);
    expect(transport).toHaveBeenCalledTimes(2);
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
  ])("blocks %s", (ip) => {
    expect(isBlockedAddress(ip)).toBe(true);
  });

  it.each(["2606:4700::1111", "2001:4860:4860::8888", "::ffff:8.8.8.8", "0:0:0:0:0:ffff:808:808", "2a00:1450::1"])(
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
    "not a url",
  ])("rejects %s", (u) => {
    expect(isValidClientIdUrl(u)).toBe(false);
  });
});
