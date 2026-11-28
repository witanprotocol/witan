// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath, URL } from "node:url";

const compose = readFileSync(fileURLToPath(new URL("../deploy/compose/compose.yaml", import.meta.url)), "utf8");

test("every host port binding of the app service is loopback only", () => {
  const witan = compose.split(/\n {2}witan:\n/)[1].split(/\n {2}\w+:\n/)[0];
  const ports = [...witan.matchAll(/^\s+- "([^"]+:\d+)"/gm)].map((m) => m[1]);
  assert.ok(ports.length > 0);
  for (const p of ports) assert.match(p, /^127\.0\.0\.1:/, `port ${p} must bind 127.0.0.1`);
});

test("the database volume mounts at /var/lib/postgresql (the Postgres 18 image layout)", () => {
  const db = compose.split(/\n {2}db:\n/)[1].split(/\n {2}\w+:\n/)[0];
  assert.match(db, /^\s+- witan-db:\/var\/lib\/postgresql$/m);
});
