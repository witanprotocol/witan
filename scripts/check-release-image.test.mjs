// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { chmodSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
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
  // The authorization request on the harness host is sent for each source too: a listener left untouched proves nothing without it.
  for (const source of ["environment", "flag"]) assert.match(script, new RegExp(`^probe_harness ${source}$`, "m"));
  assert.match(script, /grep -qi 'test build'/);
});

// A page longer than a pipe holds: with `printf | grep -q` under pipefail, grep stops at the notice, printf dies on the closed pipe, and the notice counts as absent.
test("a test-build notice on the sign-in page fails the check, however long the page is", () => {
  const fn = /^probe_seam\(\) \{[\s\S]*?^\}/m.exec(script)?.[0];
  assert.ok(fn);
  const probe = (head) =>
    spawnSync("bash", ["-c", `set -euo pipefail\nROUTES="GET /x"; HOOK_TOKEN=t; PORT=1\ncurl() { case "$*" in *http_code*) echo 404 ;; *) printf '%s\\n' '${head}'; seq 1 40000 ;; esac; }\n${fn}\nprobe_seam flag`], { encoding: "utf8" });
  const clean = probe('<input name="csrf">');
  assert.equal(clean.status, 0, clean.stderr);
  for (const bad of ['<input name="csrf"> This is a Test Build', "no form"]) {
    const r = probe(bad);
    assert.equal(r.status, 1, bad);
    assert.match(r.stderr, /FAIL: the sign-in page is missing, or shows a test-build notice/);
  }
});

test("no check script lets grep -q end a pipe early", () => {
  for (const name of ["check-release-image.sh", "check-compose-keys.sh", "check-compose-backup.sh", "check-no-egress.sh"]) {
    const lines = readFileSync(fileURLToPath(new URL(`./${name}`, import.meta.url)), "utf8").split("\n");
    assert.deepEqual(lines.filter((l) => !/^ *#/.test(l) && /(?<!\|)\| *grep -[a-zA-Z]*q/.test(l)), [], name);
  }
});

test("the script checks the counters without swallowing a failed read", () => {
  assert.match(script, /^source scripts\/lib-listener-log\.sh$/m);
  assert.doesNotMatch(script, /docker logs "\$LST" 2>&1 \| grep -c/);
  assert.doesNotMatch(script, /if \[ "\$\((hits|contacts|tlserrs)\)" /); // a counter inside a test is not covered by set -e
});

// CHECK_IMAGE (the release workflow checks the image it then pushes): with it the script builds nothing and runs the checks on that image; without it
// the script builds its own. A fake `docker` logs its arguments and answers every `run` with success, so the first static check fails the script
// ("the seam string was found") right after the build step, which is all this test looks at.
function runWithFakeDocker(env) {
  const root = mkdtempSync(join(tmpdir(), "check-release-image-"));
  const log = join(root, "calls.log");
  writeFileSync(join(root, "docker"), `#!/bin/sh\necho "$*" >> "${log}"\nif [ "$1" = version ]; then echo 27.3.1; fi\nexit 0\n`);
  chmodSync(join(root, "docker"), 0o755);
  const r = spawnSync("bash", [fileURLToPath(new URL("./check-release-image.sh", import.meta.url))], {
    encoding: "utf8",
    env: { ...process.env, PATH: `${root}:${process.env.PATH}`, ...env },
  });
  const calls = readFileSync(log, "utf8").split("\n").filter(Boolean);
  rmSync(root, { recursive: true, force: true });
  return { r, calls };
}

test("with CHECK_IMAGE the script builds nothing and checks that image; without it, it builds its own", () => {
  const given = runWithFakeDocker({ CHECK_IMAGE: "ghcr.io/example/witan@sha256:abc" });
  assert.equal(given.r.status, 1, given.r.stderr);
  assert.match(given.r.stderr, /the string __test appears/);
  assert.ok(!given.calls.some((c) => c.startsWith("build")), given.calls.join("\n"));
  assert.ok(given.calls.some((c) => c.startsWith("run --rm --entrypoint sh ghcr.io/example/witan@sha256:abc ")), given.calls.join("\n"));
  const own = runWithFakeDocker({ CHECK_IMAGE: "" });
  assert.ok(own.calls.some((c) => c.startsWith("build -q -f packages/server/Dockerfile -t witan-release-check ")), own.calls.join("\n"));
});

// The npm licence list of the image (deploy/gen-npm-licenses.mjs): a production package without a licence text fails the image build.
function licenceRun(setup) {
  const root = mkdtempSync(join(tmpdir(), "gen-npm-licenses-"));
  const pkg = (dir, name, version, files = {}) => {
    mkdirSync(join(root, dir), { recursive: true });
    writeFileSync(join(root, dir, "package.json"), JSON.stringify({ name, version, license: "MIT" }));
    for (const [f, text] of Object.entries(files)) writeFileSync(join(root, dir, f), text);
  };
  for (let i = 0; i < 60; i++) pkg(`nm/node_modules/p${i}`, `p${i}`, "1.0.0", { LICENSE: `licence of p${i}` });
  mkdirSync(join(root, "third-party/npm"), { recursive: true });
  mkdirSync(join(root, "third-party/rust"), { recursive: true });
  setup({ root, pkg });
  const out = join(root, "out.txt");
  const r = spawnSync("node", [fileURLToPath(new URL("../deploy/gen-npm-licenses.mjs", import.meta.url)), join(root, "nm"), join(root, "third-party/npm"), out], { encoding: "utf8" });
  const text = r.status === 0 ? readFileSync(out, "utf8") : "";
  rmSync(root, { recursive: true, force: true });
  return { r, text };
}

test("the npm licence list holds every package's text and fails for a package that has none", () => {
  const ok = licenceRun(() => {});
  assert.equal(ok.r.status, 0, ok.r.stderr);
  assert.match(ok.text, /p59@1\.0\.0 {2}\(MIT\)\n--- p59\/LICENSE\nlicence of p59/);

  const bare = licenceRun(({ pkg }) => pkg("nm/node_modules/@scope/bare", "@scope/bare", "2.0.0"));
  assert.equal(bare.r.status, 1);
  assert.match(bare.r.stderr, /@scope\/bare@2\.0\.0/);

  // A supplied text names the version, so a new version of the same package fails again; a fixture folder inside a package is not a package.
  const supplied = ({ root, pkg }, version) => {
    pkg("nm/node_modules/@scope/bare", "@scope/bare", version);
    pkg("nm/node_modules/p1/test/fixtures/bare2", "bare2", "1.0.0");
    writeFileSync(join(root, "third-party/npm/@scope__bare@2.0.0.LICENSE"), "supplied text");
  };
  const given = licenceRun((c) => supplied(c, "2.0.0"));
  assert.equal(given.r.status, 0, given.r.stderr);
  assert.match(given.text, /supplied text/);
  assert.equal(licenceRun((c) => supplied(c, "2.0.1")).r.status, 1);
});

test("a new version of a package with compiled Rust code fails until its crate list exists", () => {
  const withArgon = (listed) => licenceRun(({ root, pkg }) => {
    pkg("nm/node_modules/@node-rs/argon2", "@node-rs/argon2", "9.9.9", { LICENSE: "MIT" });
    if (listed) writeFileSync(join(root, "third-party/rust/@node-rs__argon2@9.9.9.txt"), "crates");
  });
  assert.equal(withArgon(true).r.status, 0);
  const missing = withArgon(false);
  assert.equal(missing.r.status, 1);
  assert.match(missing.r.stderr, /@node-rs__argon2@9\.9\.9\.txt is missing/);
});
