// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync } from "node:fs";
import { connect } from "node:net";
import { request as httpsRequest } from "node:https";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { HarnessListener, makeHarnessCa } from "../src/harness.js";

const open: HarnessListener[] = [];
afterEach(async () => {
  await Promise.all(open.splice(0).map((l) => l.close()));
});
const start = async (): Promise<HarnessListener> => {
  const l = await HarnessListener.start({ host: "localhost", tls: makeHarnessCa("localhost") });
  open.push(l);
  return l;
};
const get = async (url: string, ca?: string): Promise<{ status: number; headers: Record<string, unknown>; body: string }> => {
  if (url.startsWith("https")) {
    return new Promise((resolve, reject) => {
      const r = httpsRequest(url, { ca }, (res) => {
        const chunks: Buffer[] = [];
        res.on("data", (c: Buffer) => chunks.push(c));
        res.on("end", () => resolve({ status: res.statusCode ?? 0, headers: res.headers, body: Buffer.concat(chunks).toString() }));
      });
      r.on("error", reject);
      r.end();
    });
  }
  const res = await fetch(url, { redirect: "manual" });
  return { status: res.status, headers: Object.fromEntries(res.headers), body: await res.text() };
};

describe("makeHarnessCa", () => {
  it("issues a leaf for the host that the CA verifies and a foreign CA does not", async () => {
    const mine = makeHarnessCa("localhost");
    const other = makeHarnessCa("localhost");
    const l = await HarnessListener.start({ host: "localhost", tls: mine });
    open.push(l);
    expect((await get(`${l.httpsUrl}/x`, mine.caPem)).status).toBe(404);
    await expect(get(`${l.httpsUrl}/x`, other.caPem)).rejects.toThrow();
  });
  it("writes nothing the repo tracks (temp dir only)", () => {
    const dir = mkdtempSync(join(tmpdir(), "witan-ca-"));
    expect(readFileSync(makeHarnessCa("localhost", dir).caPath, "utf8")).toContain("BEGIN CERTIFICATE");
  });
});

describe("HarnessListener", () => {
  it("logs every request on both listeners, including ones it answers 404", async () => {
    const l = await start();
    await get(`${l.httpUrl}/a`);
    await get(`${l.httpsUrl}/b`, l.tls.caPem);
    expect(l.hits().map((h) => [h.scheme, h.method, h.path])).toEqual([
      ["http", "GET", "/a"],
      ["https", "GET", "/b"],
    ]);
    l.clear();
    expect(l.hits()).toEqual([]);
  });

  it("serves a configured document, a 302, an oversized body and a slow body", async () => {
    const l = await start();
    l.serve("/doc", { status: 200, headers: { "content-type": "application/json" }, body: '{"a":1}' });
    l.serve("/go", { status: 302, headers: { location: "https://elsewhere.example/" } });
    l.serve("/big", { status: 200, body: "x".repeat(10), padTo: 70_000 });
    l.serve("/slow", { status: 200, body: "late", delayMs: 300 });
    expect((await get(`${l.httpsUrl}/doc`, l.tls.caPem)).body).toBe('{"a":1}');
    const go = await get(`${l.httpsUrl}/go`, l.tls.caPem);
    expect([go.status, go.headers["location"]]).toEqual([302, "https://elsewhere.example/"]);
    expect((await get(`${l.httpsUrl}/big`, l.tls.caPem)).body.length).toBe(70_000);
    const t = Date.now();
    expect((await get(`${l.httpsUrl}/slow`, l.tls.caPem)).body).toBe("late");
    expect(Date.now() - t).toBeGreaterThanOrEqual(250);
  });

  it("logs a bare TCP connection that sends no request, on both listeners", async () => {
    const l = await start();
    for (const port of [l.httpPort, l.httpsPort]) {
      await new Promise<void>((resolve) => {
        const c = connect(port, "127.0.0.1", () => c.end());
        c.on("close", () => resolve());
      });
    }
    await new Promise((r) => setTimeout(r, 50));
    expect(l.hits()).toEqual([]);
    const seen = l.connections().map((c) => `${c.scheme} ${c.kind}`);
    expect(seen).toContain("http connection");
    expect(seen).toContain("https connection");
  });

  it("logs a failed TLS handshake (a client that does not trust the harness CA)", async () => {
    const l = await start();
    await expect(get(`${l.httpsUrl}/x`, makeHarnessCa("localhost").caPem)).rejects.toThrow();
    await new Promise((r) => setTimeout(r, 50));
    expect(l.hits()).toEqual([]);
    const kinds = l.connections().map((c) => c.kind);
    expect(kinds).toContain("connection");
    expect(kinds).toContain("tls-error");
    l.clear();
    expect(l.connections()).toEqual([]);
  });

  it("puts every extra name in the leaf certificate", async () => {
    const tls = makeHarnessCa("localhost", undefined, ["alias.example.test"]);
    expect(execFileSync("openssl", ["x509", "-noout", "-ext", "subjectAltName"], { input: tls.certPem, encoding: "utf8" })).toContain("DNS:alias.example.test");
  });
});
