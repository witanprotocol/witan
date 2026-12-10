// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
/* global fetch, setTimeout */
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { get } from "node:https";
import { tmpdir } from "node:os";
import { join } from "node:path";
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
    assert.deepEqual(await (await fetch(`${url}/stats`)).json(), { connections: 0, requests: 0, tlsErrors: 0 });
    for (let i = 0; i < 2; i++) await new Promise((resolve) => connect(port, "127.0.0.1").on("close", resolve).on("error", resolve));
    const read = async () => (await fetch(`${url}/stats`)).json();
    assert.deepEqual(await settled(read, (s) => s.connections >= 2), { connections: 2, requests: 0, tlsErrors: 0 });
    assert.equal((await fetch(`${url}/reset`, { method: "POST" })).status, 200);
    assert.deepEqual(await (await fetch(`${url}/stats`)).json(), { connections: 0, requests: 0, tlsErrors: 0 });
  } finally {
    p.kill();
  }
});

// The peer counts on its own event loop, so a client that has seen its side of an event may read /stats first: poll until the predicate holds.
const settled = async (read, ok) => {
  let s = await read();
  for (let i = 0; i < 50 && !ok(s); i++) {
    await new Promise((r) => setTimeout(r, 100));
    s = await read();
  }
  return s;
};

const start = async (env) => {
  const [port, stats] = [await free(), await free()];
  const p = spawn(process.execPath, [fileURLToPath(new URL("./conformance-peer.mjs", import.meta.url))], {
    env: { ...process.env, PEER_PORT: String(port), PEER_STATS_PORT: String(stats), PEER_BIND: "127.0.0.1", ...env },
    stdio: "ignore",
  });
  const url = `http://127.0.0.1:${stats}`;
  let up = false;
  for (let i = 0; i < 50 && !up; i++) {
    up = await fetch(`${url}/stats`).then((r) => r.ok, () => false);
    if (!up) await new Promise((r) => setTimeout(r, 100));
  }
  assert.ok(up, "the peer did not start");
  return { p, port, stats: async () => (await fetch(`${url}/stats`)).json() };
};
const tls = (port, ca) => new Promise((resolve) => get({ host: "127.0.0.1", servername: "peer.test", port, path: "/doc", ca }, (r) => { r.resume(); r.on("end", () => resolve("ok")); }).on("error", (e) => resolve(e.code ?? e.message)));

test("with a certificate the peer speaks TLS: a trusting client gets a valid document, an untrusting one is counted as a TLS error and sends no request", async () => {
  const dir = mkdtempSync(join(tmpdir(), "witan-peer-"));
  const ca = spawnSync("bash", [fileURLToPath(new URL("./harness-ca.sh", import.meta.url)), "peer.test", dir], { encoding: "utf8" });
  assert.equal(ca.status, 0, ca.stderr);
  const { p, port, stats } = await start({ PEER_CERT: join(dir, "leaf.pem"), PEER_KEY: join(dir, "leaf.key") });
  try {
    assert.notEqual(await tls(port, undefined), "ok", "an untrusting client fails the handshake");
    const untrusted = await settled(stats, (s) => s.tlsErrors >= 1 && s.connections >= 1);
    assert.equal(untrusted.requests, 0);
    assert.ok(untrusted.tlsErrors >= 1, "the failed handshake is counted");
    assert.ok(untrusted.connections >= 1);
    assert.equal(await tls(port, readFileSync(join(dir, "ca.pem"))), "ok");
    assert.equal((await settled(stats, (s) => s.requests >= 1)).requests, 1, "a trusting client's request is counted");
  } finally {
    p.kill();
    rmSync(dir, { recursive: true, force: true });
  }
});
