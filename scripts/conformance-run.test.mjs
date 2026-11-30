// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath, URL } from "node:url";

const read = (p) => readFileSync(fileURLToPath(new URL(p, import.meta.url)), "utf8");
const run = read("./conformance-run.sh");
const dep = read("./conformance-deployment.sh");
const oauth = read("../packages/conformance/src/cases/oauth.ts");

// TC-AUTH-033: an identifier derived from DATABASE_URL must collide between the two deployments, so the strings must be equal.
test("both deployments are given the identical DATABASE_URL (same host name, same database name, separate containers on separate networks)", () => {
  const d3 = /-e DATABASE_URL=(\S+) \\/.exec(run)?.[1];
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

test("the configuration-change restart of D4 changes the database URL as well as another value", () => {
  assert.match(oauth, /conformance-deployment\.sh"?,[^\]]*DATABASE_URL=postgres:\/\/witan:conf@db:5432\/witan\?application_name=/);
  assert.match(oauth, /WITAN_ACCESS_TOKEN_TTL_SECONDS=/);
});
