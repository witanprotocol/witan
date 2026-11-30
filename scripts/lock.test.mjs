// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The host lock is a Docker network (`docker network create` is atomic per daemon). These tests use a fake `docker`
// whose networks are directories, so no daemon is needed.
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { mkdtempSync, mkdirSync, readFileSync, chmodSync, writeFileSync, existsSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath, URL } from "node:url";

const lib = fileURLToPath(new URL("./lib-lock.sh", import.meta.url));

function sandbox() {
  const root = mkdtempSync(join(tmpdir(), "witan-locktest-"));
  const nets = join(root, "nets");
  mkdirSync(nets);
  mkdirSync(join(root, "bin"));
  const fake = `#!/usr/bin/env bash
set -u
[ "\${FAKE_DOCKER_DOWN:-}" = 1 ] && { echo "Cannot connect to the Docker daemon" >&2; exit 1; }
if [ "$1" = version ]; then [ "\${FAKE_DOCKER_VERSION_FAIL:-}" = 1 ] && exit 1; echo "\${FAKE_DOCKER_VERSION-27.3.1}"; exit 0; fi
[ "$1" = network ] || exit 2
cmd="$2"; shift 2
case "$cmd" in
  create) name="\${!#}"; mkdir "$FAKE_NETS/$name" 2>/dev/null || { echo "Error response from daemon: network with name $name already exists" >&2; exit 1; }; echo "$name" ;;
  rm) for n in "$@"; do rm -rf "$FAKE_NETS/$n"; done ;;
  inspect) [ -d "$FAKE_NETS/\${!#}" ] ;;
esac
`;
  writeFileSync(join(root, "bin", "docker"), fake);
  chmodSync(join(root, "bin", "docker"), 0o755);
  const env = { ...process.env, PATH: `${join(root, "bin")}:${process.env.PATH}`, FAKE_NETS: nets };
  return { root, nets, env };
}
const bash = (sb, body, extra = {}) => spawnSync("bash", ["-c", `set -euo pipefail; source "${lib}"; ${body}`], { env: { ...sb.env, ...extra }, encoding: "utf8" });

test("a second holder is refused while the first lives, and gets the lock after release", async () => {
  const sb = sandbox();
  const first = spawn("bash", ["-c", `set -euo pipefail; source "${lib}"; trap release_lock EXIT; acquire_lock demo; echo held; read -r _`], { env: sb.env, stdio: ["pipe", "pipe", "inherit"] });
  await new Promise((res) => first.stdout.once("data", res));
  assert.ok(existsSync(join(sb.nets, "witan-demo-lock")), "the lock is a docker network named witan-<name>-lock");
  const second = bash(sb, "acquire_lock demo; echo got");
  assert.equal(second.status, 1);
  assert.doesNotMatch(second.stdout, /got/);
  first.stdin.end("go\n");
  await new Promise((res) => first.on("close", res));
  assert.equal(existsSync(join(sb.nets, "witan-demo-lock")), false, "released on exit");
  const third = bash(sb, "acquire_lock demo; echo got");
  assert.equal(third.status, 0);
  assert.match(third.stdout, /got/);
  rmSync(sb.root, { recursive: true, force: true });
});

test("a stale lock is reported with how to remove it and is never taken over", () => {
  const sb = sandbox();
  mkdirSync(join(sb.nets, "witan-demo-lock")); // left by a run that died
  const r = bash(sb, "acquire_lock demo; echo got");
  assert.equal(r.status, 1);
  assert.doesNotMatch(r.stdout, /got/);
  assert.match(r.stderr, /docker network rm witan-demo-lock/);
  assert.ok(existsSync(join(sb.nets, "witan-demo-lock")), "still there: nobody removed it");
  rmSync(sb.root, { recursive: true, force: true });
});

test("a run that was refused does not remove the other run's lock when it exits", () => {
  const sb = sandbox();
  mkdirSync(join(sb.nets, "witan-demo-lock"));
  bash(sb, "trap release_lock EXIT; acquire_lock demo || true");
  assert.ok(existsSync(join(sb.nets, "witan-demo-lock")));
  rmSync(sb.root, { recursive: true, force: true });
});

test("different lock names do not block each other, and release removes only what was taken", () => {
  const sb = sandbox();
  mkdirSync(join(sb.nets, "witan-other-lock"));
  const r = bash(sb, "acquire_lock a; acquire_lock b; release_lock; echo ok");
  assert.equal(r.status, 0);
  assert.equal(existsSync(join(sb.nets, "witan-a-lock")), false);
  assert.equal(existsSync(join(sb.nets, "witan-b-lock")), false);
  assert.ok(existsSync(join(sb.nets, "witan-other-lock")));
  rmSync(sb.root, { recursive: true, force: true });
});

test("a docker failure that is not 'already exists' is reported as such, not as a held lock", () => {
  const sb = sandbox();
  const r = bash(sb, "acquire_lock demo", { FAKE_DOCKER_DOWN: "1" });
  assert.equal(r.status, 1);
  assert.match(r.stderr, /Cannot connect to the Docker daemon/);
  assert.doesNotMatch(r.stderr, /in progress/);
  rmSync(sb.root, { recursive: true, force: true });
});

test("the lock uses no file path and no pid", () => {
  const text = readFileSync(lib, "utf8");
  assert.doesNotMatch(text, /TMPDIR|mkdir|kill -0|\/pid/);
});

test("both docker scripts take their lock before touching docker and release it on exit", () => {
  for (const [file, name] of [["conformance-run.sh", "conformance"], ["check-release-image.sh", "release-check"]]) {
    const text = readFileSync(fileURLToPath(new URL(`./${file}`, import.meta.url)), "utf8");
    assert.match(text, /^source scripts\/lib-lock\.sh$/m, file);
    assert.match(text, new RegExp(`acquire_lock ${name}\\b`), file);
    assert.match(text, /release_lock/, file);
    assert.ok(text.indexOf(`acquire_lock ${name}`) < text.indexOf("docker "), `${file} locks before it touches docker`);
  }
});

test("an engine older than 25.0.3 is refused and no network is created; 25.0.3 and newer are accepted", () => {
  for (const [ver, ok] of [["24.0.7", false], ["25.0.2", false], ["25.0.3", true], ["25.0.10", true], ["27.3.1", true], ["28.0.0-rc.1", true]]) {
    const sb = sandbox();
    const r = bash(sb, "acquire_lock demo; echo got", { FAKE_DOCKER_VERSION: ver });
    assert.equal(r.status, ok ? 0 : 1, ver);
    assert.equal(existsSync(join(sb.nets, "witan-demo-lock")), ok, ver);
    if (!ok) assert.match(r.stderr, /older than 25\.0\.3/);
    rmSync(sb.root, { recursive: true, force: true });
  }
});

test("fails closed: a version that cannot be read or parsed refuses the lock and creates no network", () => {
  for (const extra of [{ FAKE_DOCKER_VERSION_FAIL: "1" }, { FAKE_DOCKER_VERSION: "" }, { FAKE_DOCKER_VERSION: "garbage" }, { FAKE_DOCKER_VERSION: "v" }, { FAKE_DOCKER_VERSION: "25.x" }]) {
    const sb = sandbox();
    const r = bash(sb, "acquire_lock demo; echo got", extra);
    assert.equal(r.status, 1, JSON.stringify(extra));
    assert.equal(existsSync(join(sb.nets, "witan-demo-lock")), false, JSON.stringify(extra));
    assert.match(r.stderr, /Docker Engine version/, JSON.stringify(extra));
    rmSync(sb.root, { recursive: true, force: true });
  }
});

test("both docker scripts set the release trap on the line right after acquiring the lock", () => {
  for (const [file, name] of [["conformance-run.sh", "conformance"], ["check-release-image.sh", "release-check"]]) {
    const lines = readFileSync(fileURLToPath(new URL(`./${file}`, import.meta.url)), "utf8").split("\n");
    const i = lines.indexOf(`acquire_lock ${name}`);
    assert.ok(i >= 0, file);
    assert.equal(lines[i + 1], "trap release_lock EXIT", `${file}: the trap follows acquire_lock at once`);
  }
});
