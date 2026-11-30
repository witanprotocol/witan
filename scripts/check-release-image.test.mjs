// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { fileURLToPath, URL } from "node:url";

const script = readFileSync(fileURLToPath(new URL("./check-release-image.sh", import.meta.url)), "utf8");

// The listener's log lines and the counter that reads them must agree: a bare TCP connection is logged as `CONN`.
const emitted = [...script.matchAll(/console\.log\("(CONN|TLSERR|HIT)\b/g)].map((m) => m[1]);
const pattern = /grep -cE '([^']+)'/.exec(script.split("contacts()")[1] ?? "")?.[1];

test("the listener logs CONN, TLSERR and HIT and the contacts counter has a pattern", () => {
  assert.deepEqual([...new Set(emitted)].sort(), ["CONN", "HIT", "TLSERR"]);
  assert.ok(pattern);
});

const count = (log) => Number(spawnSync("grep", ["-cE", pattern], { input: log, encoding: "utf8" }).stdout.trim());

test("a bare TCP connection (a line that is exactly CONN) counts as a contact", () => {
  assert.equal(count("CONN\n"), 1);
});

test("requests and failed handshakes count too, other lines do not", () => {
  assert.equal(count("HIT GET /x\nTLSERR bad\nCONN\nnoise\n"), 3);
});
