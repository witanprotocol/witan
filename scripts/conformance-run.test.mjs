// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath, URL } from "node:url";

const read = (p) => readFileSync(fileURLToPath(new URL(p, import.meta.url)), "utf8");
const run = read("./conformance-run.sh");
const dep = read("./conformance-deployment.sh");
const app = read("./conformance-app.sh");
const oauth = read("../packages/conformance/src/cases/oauth.ts");

// TC-AUTH-033: an identifier derived from DATABASE_URL must collide between the two deployments, so the strings must be equal.
test("both deployments are given the identical DATABASE_URL (same host name, same database name, separate containers on separate networks)", () => {
  const d3 = /-e DATABASE_URL=(\S+) \\/.exec(app)?.[1];
  assert.equal(d3, "postgres://witan:conf@db:5432/witan");
  assert.match(dep, /DATABASE_URL=postgres:\/\/witan:conf@"\$DB_HOST":5432\/witan/);
  assert.match(run, /DB_HOST=db\b/);
  // the name `db` is an alias of one Postgres container on each of two networks
  assert.match(run, /--name "\$PG" --network "\$NET" --network-alias db/);
  assert.match(run, /--name "\$PG2" --network "\$NET2" --network-alias db/);
  assert.match(run, /export NAME="\$APP2" IMG DEP_NET="\$NET2"/);
  // the deployment script must not reuse the name NET: exporting it would move D3 onto the second network
  assert.doesNotMatch(run, /export [^\n]*\bNET=/);
});

test("the configuration-change restart changes the database URL as well as another value", () => {
  assert.match(oauth, /const changed = \[[^\]]*WITAN_ACCESS_TOKEN_TTL_SECONDS=[^\]]*DATABASE_URL=postgres:\/\/witan:conf@db:5432\/witan\?application_name=/);
  assert.match(oauth, /conformance-deployment\.sh", \.\.\.changed/);
});

// TC-AUTH-033 (Rex): the configuration-change restart runs on D3 as well as D4, so a D3 that derives its org from its
// configuration is caught too. D3 is therefore created by a script the case can call with one changed value.
test("D3 is created by scripts/conformance-app.sh (the run script has no inline docker run for it)", () => {
  assert.match(run, /bash scripts\/conformance-app\.sh/);
  assert.doesNotMatch(run, /docker run -d --name "\$APP" /);
  assert.match(app, /docker run -d --name "\$D3_NAME"/);
  assert.match(app, /"\$@"/, "extra arguments reach docker run");
});

test("the 033 case recreates D3 with the same changed values as D4, then checks D3's org", () => {
  const body = oauth.slice(oauth.indexOf("TC-AUTH-033 two fresh deployments"), oauth.indexOf("TC-AUTH-033 the org claim equals"));
  assert.match(body, /conformance-app\.sh", \.\.\.changed/);
  assert.match(body, /D3's org after one environment value changed"\)\.toBe\(org3\)/);
});

// TC-POIS-046 renders pages in a real headless browser: the run installs Chromium from the pinned playwright package before the suite starts.
test("the headless browser is installed before the suite runs, from the conformance package's own playwright", () => {
  const install = run.indexOf("playwright install");
  const suite = run.indexOf("run:local");
  assert.ok(install > 0, "the run script installs the browser");
  assert.ok(install < suite, "and does so before the suite starts");
  assert.match(run, /pnpm --filter conformance exec playwright install chromium/);
  const pkg = JSON.parse(read("../packages/conformance/package.json"));
  assert.match(pkg.devDependencies.playwright, /^\d+\.\d+\.\d+$/, "playwright is pinned exactly");
});

// TC-CRYPT-040 (slice 2d, Task 14): D10 is D9's twin with the release before passkey sign-in as the earlier image. The run builds that image, sets D10 up
// with it, waits for it, hands its address and containers to the suite and removes it afterwards; the restart script acts on it as target d10.
test("the D10 deployment is set up with the earlier 2c image, handed to the suite, cleaned up, and restartable as target d10", () => {
  assert.match(run, /REF_2C="\$\{WITAN_CONFORMANCE_2C_REF:-[0-9a-f]{7,40}\}"/);
  assert.match(run, /git archive "\$REF_2C" \| docker build [^\n]*-t "\$IMG_2C" -/);
  assert.match(run, /IMG="\$IMG_2C" NAME="\$APP10" DEP_NET="\$NET10" HOST_PORT="\$PORT10"/);
  assert.match(run, /the D10 deployment \(the earlier release\) did not become healthy/);
  for (const v of ["WITAN_CONFORMANCE_URL_D10=", "WITAN_CONFORMANCE_D10_DB_CONTAINER=", "WITAN_CONFORMANCE_D10_APP_CONTAINER=", 'D10_SNAP_DIR="$KEY_DIR/d10-snaps"', 'IMG_2C="$IMG_2C"']) assert.ok(run.includes(v), v);
  const cleanup = run.slice(run.indexOf("cleanup() {"), run.indexOf("on_exit() {"));
  for (const v of ['"$APP10"', '"$PG10"', '"$NET10"', "d10-snaps"]) assert.ok(cleanup.includes(v), `cleanup removes ${v}`);
  // Every deployment has its own port.
  const ports = [...run.matchAll(/^\w*PORT\w*="\$\(\(PORT \+ (\d+)\)\)"/gm)].map((m) => m[1]);
  assert.equal(new Set(ports).size, ports.length, `ports ${ports.join(",")}`);
  const restart = read("./conformance-restart.sh");
  assert.match(restart, /if \[ "\$\{WITAN_RESTART_TARGET:-\}" = d10 \]; then/);
  assert.ok(restart.indexOf('= d10 ]; then') < restart.indexOf('= d9 ]; then'), "d10 is mapped onto the d9 commands before they run");
  for (const v of ['D9_NAME="${D10_NAME:?}"', 'IMG_2B="${IMG_2C:?}"', 'WITAN_CONFORMANCE_D9_DB_CONTAINER="${WITAN_CONFORMANCE_D10_DB_CONTAINER:?}"', 'D9_SNAP_DIR="${D10_SNAP_DIR:?}"']) assert.ok(restart.includes(v), v);
});
