// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { describe, expect, it, vi } from "vitest";
import { assertPublicHttpsTarget, isBlockedAddress, UnsafeTarget } from "../src/oauth/ssrf-guard.js";
import { fetchClientMetadata, type Transport } from "../src/oauth/cimd.js";

const PUBLIC = "93.184.216.34";
const DOC_URL = "https://client.example/metadata.json";
const doc = (over: Record<string, unknown> = {}) =>
  Buffer.from(
    JSON.stringify({
      client_id: DOC_URL,
      client_name: "Claude",
      redirect_uris: ["https://client.example/cb"],
      token_endpoint_auth_method: "none",
      ...over,
    }),
  );

describe("SSRF guard (TC-AUTH-014c)", () => {
  it.each([
    "127.0.0.1",
    "127.255.255.254",
    "10.0.0.1",
    "172.16.0.1",
    "172.31.255.255",
    "192.168.1.1",
    "169.254.169.254",
    "0.0.0.0",
    "100.64.0.1",
    "::1",
    "::",
    "fc00::1",
    "fd12:3456::1",
    "fe80::1",
    "::ffff:127.0.0.1",
    "::ffff:7f00:1",
    "::ffff:10.1.2.3",
  ])("blocks %s", (ip) => {
    expect(isBlockedAddress(ip)).toBe(true);
  });

  it.each([PUBLIC, "8.8.8.8", "172.32.0.1", "2606:4700::1111"])("allows %s", (ip) => {
    expect(isBlockedAddress(ip)).toBe(false);
  });

  it("refuses non-https URLs", async () => {
    await expect(assertPublicHttpsTarget(new URL("http://client.example/x"), async () => [PUBLIC])).rejects.toThrow(
      UnsafeTarget,
    );
  });

  it("refuses IP literals in blocked ranges without any lookup", async () => {
    const lookup = vi.fn(async () => [PUBLIC]);
    await expect(assertPublicHttpsTarget(new URL("https://127.0.0.1/x"), lookup)).rejects.toThrow(UnsafeTarget);
    await expect(assertPublicHttpsTarget(new URL("https://[::1]/x"), lookup)).rejects.toThrow(UnsafeTarget);
    expect(lookup).not.toHaveBeenCalled();
  });

  it("refuses a name when any resolved address is blocked, and when nothing resolves", async () => {
    await expect(
      assertPublicHttpsTarget(new URL("https://a.example/"), async () => [PUBLIC, "10.0.0.5"]),
    ).rejects.toThrow(UnsafeTarget);
    await expect(assertPublicHttpsTarget(new URL("https://a.example/"), async () => [])).rejects.toThrow(UnsafeTarget);
    await expect(
      assertPublicHttpsTarget(new URL("https://a.example/"), async () => {
        throw new Error("ENOTFOUND");
      }),
    ).rejects.toThrow(UnsafeTarget);
  });

  it("accepts a name that resolves only to public addresses", async () => {
    await expect(assertPublicHttpsTarget(new URL("https://a.example/"), async () => [PUBLIC])).resolves.toBeUndefined();
  });
});

describe("fetchClientMetadata (TC-AUTH-014)", () => {
  it("returns the document and shows its host (TC-AUTH-016 groundwork)", async () => {
    const transport: Transport = vi.fn(async () => ({ status: 200, body: doc() }));
    const meta = await fetchClientMetadata(new URL(DOC_URL), { lookup: async () => [PUBLIC], transport });
    expect(meta).toMatchObject({
      clientId: DOC_URL,
      name: "Claude",
      host: "client.example",
      redirectUris: ["https://client.example/cb"],
      tokenEndpointAuthMethod: "none",
    });
  });

  it("(a) rejects a document whose client_id differs from its URL", async () => {
    const transport: Transport = async () => ({ status: 200, body: doc({ client_id: "https://evil.example/m.json" }) });
    await expect(fetchClientMetadata(new URL(DOC_URL), { lookup: async () => [PUBLIC], transport })).rejects.toThrow(
      /client_id/,
    );
  });

  it("rejects documents without usable redirect URIs or with bad JSON", async () => {
    const lookup = async () => [PUBLIC];
    for (const body of [doc({ redirect_uris: [] }), doc({ redirect_uris: "x" }), Buffer.from("not json")]) {
      await expect(fetchClientMetadata(new URL(DOC_URL), { lookup, transport: async () => ({ status: 200, body }) })).rejects.toThrow();
    }
  });

  it("(c) refuses a private target and never calls the transport", async () => {
    const transport = vi.fn<Transport>();
    await expect(fetchClientMetadata(new URL(DOC_URL), { lookup: async () => ["10.0.0.5"], transport })).rejects.toThrow(
      UnsafeTarget,
    );
    expect(transport).not.toHaveBeenCalled();
  });

  it("(c) refuses a redirect to a private address without following it", async () => {
    const lookup = vi.fn(async (host: string) => (host === "client.example" ? [PUBLIC] : ["192.168.0.10"]));
    const transport = vi.fn<Transport>(async () => ({
      status: 302,
      location: "https://internal.example/metadata.json",
      body: Buffer.alloc(0),
    }));
    await expect(fetchClientMetadata(new URL(DOC_URL), { lookup, transport })).rejects.toThrow(UnsafeTarget);
    expect(transport).toHaveBeenCalledTimes(1);
  });

  it("refuses a redirect to plain http", async () => {
    const transport = vi.fn<Transport>(async () => ({ status: 301, location: "http://client.example/m", body: Buffer.alloc(0) }));
    await expect(fetchClientMetadata(new URL(DOC_URL), { lookup: async () => [PUBLIC], transport })).rejects.toThrow(
      UnsafeTarget,
    );
  });

  it("resolves once and connects to the resolved address (DNS rebinding)", async () => {
    const answers = [[PUBLIC], ["127.0.0.1"]];
    const lookup = vi.fn(async () => answers.shift() ?? ["127.0.0.1"]);
    const transport = vi.fn<Transport>(async () => ({ status: 200, body: doc() }));
    await fetchClientMetadata(new URL(DOC_URL), { lookup, transport });
    expect(lookup).toHaveBeenCalledTimes(1);
    expect(transport).toHaveBeenCalledWith(expect.any(URL), PUBLIC, expect.anything());
  });

  // REQ-PRIN-034 items 3 and 4, TC-AUTH-058 (b): a client_name keeps its first 200 code points, and is absent when its kept form is only White_Space.
  const E = "\u{1F600}";
  it.each([
    ["N1, 200 code points, kept whole", `x${E.repeat(199)}`, `x${E.repeat(199)}`],
    ["N2, cut at 200 code points", `x${E.repeat(250)}`, `x${E.repeat(199)}`],
    ["N3, never half a surrogate pair", `${"x".repeat(199)}${E}${E}`, `${"x".repeat(199)}${E}`],
    ["empty, absent", "", undefined],
    ["U+3000 U+0020, absent", "　 ", undefined],
    ["U+0085 only, absent (White_Space, which JS trim keeps)", "\u0085", undefined],
    ["U+FEFF only, kept (not White_Space, which JS trim removes)", "﻿", "﻿"],
    ["200 spaces then Acme, blank in its kept form", `${" ".repeat(200)}Acme`, undefined],
    ["not a string, absent", 42, undefined],
  ])("(b) client_name %s", async (_label, given, kept) => {
    const transport: Transport = async () => ({ status: 200, body: doc({ client_name: given }) });
    const meta = await fetchClientMetadata(new URL(DOC_URL), { lookup: async () => [PUBLIC], transport });
    expect(meta.declaredName).toBe(kept);
    expect(meta.name).toBe(kept ?? "client.example");
  });

  it("(b3) fills an absent name from the host only when the host has at most 200 code points, and never cuts it", async () => {
    const label = "a".repeat(63);
    const long = `c.${label}.${label}.${label}.example`; // 201 code points
    const ok = `${"b".repeat(59)}.${label}.${label}.example`; // 195 code points, with ":8443" 200
    expect([long.length, `${ok}:8443`.length]).toEqual([201, 200]);
    for (const [host, want] of [[long, undefined], [`${ok}:8443`, `${ok}:8443`]] as const) {
      const url = `https://${host}/m.json`;
      const transport: Transport = async () => ({ status: 200, body: doc({ client_id: url, client_name: "" }) });
      const meta = await fetchClientMetadata(new URL(url), { lookup: async () => [PUBLIC], transport });
      expect(meta.host).toBe(host);
      expect(meta.name).toBe(want);
      expect(meta.declaredName).toBeUndefined();
    }
  });

  it("(d) rejects an oversized document", async () => {
    const big = Buffer.alloc(64 * 1024 + 1, 0x20);
    await expect(
      fetchClientMetadata(new URL(DOC_URL), { lookup: async () => [PUBLIC], transport: async () => ({ status: 200, body: big }) }),
    ).rejects.toThrow(/large/);
  });

  it("(d) gives up on a slow server without hanging", async () => {
    const transport: Transport = () => new Promise(() => undefined);
    await expect(
      fetchClientMetadata(new URL(DOC_URL), { lookup: async () => [PUBLIC], transport, timeoutMs: 50 }),
    ).rejects.toThrow(/timed out/);
  });
});
