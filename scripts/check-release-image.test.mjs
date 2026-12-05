// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readdirSync, readFileSync } from "node:fs";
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

// TC-AUTH-034: the forbidden names come from the seam's route table and the seam's own names, never from a list kept in the script.
const seamDir = fileURLToPath(new URL("../packages/server/src/test-seam/", import.meta.url));
const { SEAM_ROUTES } = await import(new URL("../packages/server/src/test-seam/routes.ts", import.meta.url));

test("plain node reads the route table, and every route is under the /__test prefix", () => {
  assert.ok(SEAM_ROUTES.length >= 15);
  for (const [method, path] of SEAM_ROUTES) {
    assert.match(method, /^(GET|POST|DELETE)$/);
    assert.match(path, /^\/__test\/[a-z-]+/);
  }
});

test("the script reads the table and keeps no list of seam routes of its own", () => {
  assert.match(script, /test-seam\/routes\.ts/);
  for (const [, path] of SEAM_ROUTES) {
    const first = path.split("/")[2];
    assert.ok(!script.includes(`/__test/${first}`), `the script names /__test/${first}`);
  }
});

test("every fault and setting name the script forbids still exists in the seam's source", () => {
  const names = /for name in ([^;]+); do/.exec(script)?.[1]?.match(/"[^"]+"|\S+/g)?.map((n) => n.replaceAll('"', "")) ?? [];
  assert.ok(names.length >= 5);
  const seam = readdirSync(seamDir).filter((f) => f.endsWith(".ts")).map((f) => readFileSync(`${seamDir}${f}`, "utf8")).join("\n");
  for (const n of names) assert.ok(seam.includes(n), `${n} is no longer in the seam`);
});

test("the script probes once per configuration source and checks the sign-in notice", () => {
  assert.match(script, /boot_app environment\nprobe_seam environment/);
  assert.match(script, /boot_app flag\nprobe_seam flag/);
  assert.match(script, /grep -qi 'test build'/);
});

test("the script checks the counters without swallowing a failed read", () => {
  assert.match(script, /^source scripts\/lib-listener-log\.sh$/m);
  assert.doesNotMatch(script, /docker logs "\$LST" 2>&1 \| grep -c/);
  assert.doesNotMatch(script, /if \[ "\$\((hits|contacts|tlserrs)\)" /); // a counter inside a test is not covered by set -e
});
