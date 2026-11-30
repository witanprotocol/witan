// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
/* global fetch, setTimeout */
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { connect, createServer } from "node:net";
import { fileURLToPath, URL } from "node:url";

const free = () =>
  new Promise((resolve) => {
    const s = createServer().listen(0, "127.0.0.1", () => {
      const { port } = s.address();
      s.close(() => resolve(port));
    });
  });

test("the peer counts every TCP connection to its port and resets on request", async () => {
  const [port, stats] = [await free(), await free()];
  const p = spawn(process.execPath, [fileURLToPath(new URL("./conformance-peer.mjs", import.meta.url))], {
    env: { ...process.env, PEER_PORT: String(port), PEER_STATS_PORT: String(stats), PEER_BIND: "127.0.0.1" },
    stdio: "ignore",
  });
  try {
    const url = `http://127.0.0.1:${stats}`;
    let up = false;
    for (let i = 0; i < 50 && !up; i++) {
      up = await fetch(`${url}/stats`).then((r) => r.ok, () => false);
      if (!up) await new Promise((r) => setTimeout(r, 100));
    }
    assert.ok(up, "the peer did not start");
    assert.deepEqual(await (await fetch(`${url}/stats`)).json(), { connections: 0 });
    for (let i = 0; i < 2; i++) await new Promise((resolve) => connect(port, "127.0.0.1").on("close", resolve).on("error", resolve));
    assert.deepEqual(await (await fetch(`${url}/stats`)).json(), { connections: 2 });
    assert.equal((await fetch(`${url}/reset`, { method: "POST" })).status, 200);
    assert.deepEqual(await (await fetch(`${url}/stats`)).json(), { connections: 0 });
  } finally {
    p.kill();
  }
});
