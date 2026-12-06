// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { afterEach, describe, expect, it } from "vitest";
import { harnessFetch } from "../src/net.js";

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
    expect(await (await harnessFetch(`${s.base}/x`)).text()).toBe("GET keep-alive");
    expect(s.seen()).toBe(2);
  });
  it("never repeats a write", async () => {
    const s = await flaky();
    await expect(harnessFetch(`${s.base}/x`, { method: "POST", body: "{}" })).rejects.toThrow("fetch failed");
    expect(s.seen()).toBe(1);
  });
  it("sends a seam call on a connection of its own", async () => {
    const s = await flaky();
    await expect(harnessFetch(`${s.base}/__test/x`, { method: "POST" })).rejects.toThrow();
    expect(await (await harnessFetch(`${s.base}/__test/x`, { method: "POST" })).text()).toBe("POST close");
  });
});
