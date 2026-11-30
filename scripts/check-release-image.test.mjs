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
const pattern = /listener_count '([^']+)'/.exec(script.split("contacts()")[1] ?? "")?.[1];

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

// A counter that cannot read the log must fail, never answer zero (zero would read as "nothing connected").
const lib = fileURLToPath(new URL("./lib-listener-log.sh", import.meta.url));
const counter = (fake, args) =>
  spawnSync("bash", ["-c", `set -euo pipefail; LST=lst; docker() { ${fake}; }; source "${lib}"; listener_count ${args}`], { encoding: "utf8" });

test("the counter fails when the log read fails, and says so", () => {
  const r = counter("echo boom >&2; return 1", "'^CONN$'");
  assert.notEqual(r.status, 0);
  assert.equal(r.stdout.trim(), "");
  assert.match(r.stderr, /cannot read the harness listener log/);
});

test("the counter counts lines, and answers 0 only for a log it read", () => {
  assert.equal(counter("printf 'CONN\\nHIT GET /\\nx\\n'", `'${pattern}'`).stdout.trim(), "2");
  const empty = counter("true", `'${pattern}'`);
  assert.equal(empty.status, 0);
  assert.equal(empty.stdout.trim(), "0");
});

test("the script checks the counters without swallowing a failed read", () => {
  assert.match(script, /^source scripts\/lib-listener-log\.sh$/m);
  assert.doesNotMatch(script, /docker logs "\$LST" 2>&1 \| grep -c/);
  assert.doesNotMatch(script, /if \[ "\$\((hits|contacts|tlserrs)\)" /); // a counter inside a test is not covered by set -e
});
