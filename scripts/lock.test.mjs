// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { mkdtempSync, mkdirSync, readFileSync, writeFileSync, existsSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath, URL } from "node:url";

const lib = fileURLToPath(new URL("./lib-lock.sh", import.meta.url));
const dir = () => mkdtempSync(join(tmpdir(), "witan-locktest-"));
const bash = (d, body, opts = {}) => spawnSync("bash", ["-c", `set -euo pipefail; source "${lib}"; ${body}`], { env: { ...process.env, WITAN_LOCK_DIR: d }, encoding: "utf8", ...opts });

test("a second holder of the same lock is refused while the first lives, then gets it after release", async () => {
  const d = dir();
  const first = spawn("bash", ["-c", `set -euo pipefail; source "${lib}"; trap release_lock EXIT; acquire_lock demo; echo held; read -r _`], { env: { ...process.env, WITAN_LOCK_DIR: d }, stdio: ["pipe", "pipe", "inherit"] });
  await new Promise((res) => first.stdout.once("data", res));
  const second = bash(d, "acquire_lock demo; echo got");
  assert.equal(second.status, 1);
  assert.match(second.stderr, /another .* run is in progress/);
  assert.doesNotMatch(second.stdout, /got/);
  first.stdin.end("go\n");
  await new Promise((res) => first.on("close", res));
  assert.equal(existsSync(join(d, "witan-demo.lock")), false, "released on exit");
  const third = bash(d, "acquire_lock demo; echo got");
  assert.equal(third.status, 0);
  assert.match(third.stdout, /got/);
  rmSync(d, { recursive: true, force: true });
});

test("different lock names do not block each other", () => {
  const d = dir();
  assert.equal(bash(d, "acquire_lock a; acquire_lock b; echo ok").status, 0);
  rmSync(d, { recursive: true, force: true });
});

test("a lock left by a dead process is taken over", () => {
  const d = dir();
  mkdirSync(join(d, "witan-demo.lock"));
  writeFileSync(join(d, "witan-demo.lock", "pid"), "999999\n");
  const r = bash(d, "acquire_lock demo; cat \"$WITAN_LOCK_DIR/witan-demo.lock/pid\"");
  assert.equal(r.status, 0);
  assert.notEqual(r.stdout.trim(), "999999");
  rmSync(d, { recursive: true, force: true });
});

test("a lock directory with no pid file is not treated as free", () => {
  const d = dir();
  mkdirSync(join(d, "witan-demo.lock"));
  assert.equal(bash(d, "acquire_lock demo").status, 1);
  rmSync(d, { recursive: true, force: true });
});

test("both docker scripts take their lock and release it on exit", () => {
  for (const [file, name] of [["conformance-run.sh", "conformance"], ["check-release-image.sh", "release-check"]]) {
    const text = readFileSync(fileURLToPath(new URL(`./${file}`, import.meta.url)), "utf8");
    assert.match(text, /^source scripts\/lib-lock\.sh$/m, file);
    assert.match(text, new RegExp(`acquire_lock ${name}\\b`), file);
    assert.match(text, /release_lock/, file);
    assert.ok(text.indexOf(`acquire_lock ${name}`) < text.indexOf("docker "), `${file} locks before it touches docker`);
  }
});
