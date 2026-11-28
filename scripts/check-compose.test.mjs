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

test("the Postgres image is pinned once, in compose.yaml, which Dependabot tracks", async () => {
  const { readdirSync } = await import("node:fs");
  const root = fileURLToPath(new URL("..", import.meta.url));
  const files = [
    ...readdirSync(`${root}scripts`).filter((f) => f.endsWith(".sh")).map((f) => `scripts/${f}`),
    "packages/server/test/helpers/db.ts",
  ];
  for (const f of files) {
    assert.doesNotMatch(readFileSync(`${root}${f}`, "utf8"), /pgvector\/pgvector:\d/, `${f} must read the image from compose.yaml`);
  }
  assert.match(compose, /^\s+image: pgvector\/pgvector:\d[^\s]*$/m);
});
