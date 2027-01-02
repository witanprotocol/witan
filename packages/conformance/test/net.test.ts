// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { afterEach, describe, expect, it } from "vitest";
import { askAs, harnessFetch } from "../src/net.js";

let server: Server | undefined;
afterEach(() => {
  server?.closeAllConnections();
  server?.close();
});
/** A server that drops the first request without an answer (as a closed idle socket does) and answers the later ones with the headers it saw. */
const flaky = async (): Promise<{ base: string; seen: () => number }> => {
  let n = 0;
  server = createServer((req, res) => {
    n++;
    if (n === 1) return void req.socket.destroy();
    res.end(`${req.method} ${String(req.headers["connection"])}`);
  });
  await new Promise<void>((r) => server?.listen(0, "127.0.0.1", r));
  return { base: `http://127.0.0.1:${String((server?.address() as AddressInfo).port)}`, seen: () => n };
};

describe("harnessFetch", () => {
  it("repeats a read once when the socket was closed", async () => {
    const s = await flaky();
    expect(await (await harnessFetch(`${s.base}/x`)).text()).toBe("GET close");
    expect(s.seen()).toBe(2);
  });
  it("never repeats a write", async () => {
    const s = await flaky();
    await expect(harnessFetch(`${s.base}/x`, { method: "POST", body: "{}" })).rejects.toThrow("fetch failed");
    expect(s.seen()).toBe(1);
  });
  it("asks a server under the host of its public origin when that differs from where it is reached", async () => {
    server = createServer((req, res) => {
      let body = "";
      req.on("data", (d: Buffer) => (body += d.toString()));
      req.on("end", () => {
        res.writeHead(302, { location: "/next", "set-cookie": ["a=1", "b=2"] });
        res.end(`${String(req.headers.host)} ${req.method} ${String(req.headers["content-type"])} ${body}`);
      });
    });
    await new Promise<void>((r) => server?.listen(0, "127.0.0.1", r));
    const at = new URL(`http://127.0.0.1:${String((server.address() as AddressInfo).port)}`);
    expect(await (await harnessFetch(at, { redirect: "manual" })).text(), "control: without it, the address it is reached at").toContain(at.host);
    askAs(at, new URL("http://localhost:3100"));
    const res = await harnessFetch(new URL("/x", at), { method: "POST", body: new URLSearchParams({ k: "v w" }), redirect: "manual" });
    expect(await res.text()).toMatch(/^localhost:3100 POST application\/x-www-form-urlencoded\S* k=v\+w$/);
    expect([res.status, res.headers.get("location"), res.headers.getSetCookie()]).toEqual([302, "/next", ["a=1", "b=2"]]);
    expect(await (await harnessFetch(at, { headers: { host: "brain.example" }, redirect: "manual" })).text(), "a host the caller names wins").toMatch(/^brain\.example GET/);
  });
  it("sends every request on a connection of its own", async () => {
    const ports: number[] = [];
    server = createServer((req, res) => {
      ports.push(req.socket.remotePort ?? 0);
      res.end(String(req.headers["connection"]));
    });
    await new Promise<void>((r) => server?.listen(0, "127.0.0.1", r));
    const base = `http://127.0.0.1:${String((server.address() as AddressInfo).port)}`;
    // Without the header, undici would pool the first socket and the second request would ride it (a plain fetch does: same port twice).
    await (await fetch(`${base}/x`)).text();
    await new Promise((r) => setTimeout(r, 50));
    await (await fetch(`${base}/x`)).text();
    expect(ports[1], "control: two plain fetches share a socket").toBe(ports[0]);
    ports.length = 0;
    for (const [path, method] of [["/x", "GET"], ["/__test/x", "POST"], ["/x", "DELETE"]] as const) {
      expect(await (await harnessFetch(`${base}${path}`, { method })).text()).toBe("close");
      await new Promise((r) => setTimeout(r, 50));
    }
    expect(new Set(ports).size, "three harness requests after an earlier GET, three sockets").toBe(3);
  });
});
