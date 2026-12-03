// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import assert from "node:assert/strict";
import test from "node:test";
import { URL } from "node:url";
import { findBehind, findOldBehind, lockedOldVersion, parsePin, readEntries, renderBody } from "./typescript-outdated.mjs";

const latest = (pkg) => ({ "@typescript/typescript6": "6.0.2", typescript: "7.0.2" })[pkg];

test("parsePin reads an alias and rejects ranges", () => {
  assert.deepEqual(parsePin("npm:@typescript/typescript6@6.0.2"), { name: "@typescript/typescript6", version: "6.0.2" });
  assert.deepEqual(parsePin("npm:typescript@7.0.2"), { name: "typescript", version: "7.0.2" });
  assert.throws(() => parsePin("npm:typescript@^7.0.2"), /exact pin/);
});

test("nothing behind when every pin is the latest", () => {
  const entries = [
    { entry: "ts6", spec: "npm:@typescript/typescript6@6.0.2" },
    { entry: "native", spec: "npm:typescript@7.0.2" },
  ];
  assert.deepEqual(findBehind(entries, latest), []);
});

test("reports each entry that is behind", () => {
  const entries = [
    { entry: "ts6", spec: "npm:@typescript/typescript6@6.0.1" },
    { entry: "native", spec: "npm:typescript@7.0.1" },
  ];
  const behind = findBehind(entries, latest);
  assert.equal(behind.length, 2);
  assert.deepEqual(behind[1], { entry: "native", package: "typescript", pinned: "7.0.1", latest: "7.0.2" });
  assert.match(renderBody(behind), /\| `native` \| `typescript` \| 7\.0\.1 \| 7\.0\.2 \|/);
});

test("a pin that is not an alias is an error, not a pass", () => {
  assert.throws(() => findBehind([{ entry: "x", spec: "7.0.2" }], latest), /not an npm alias/);
});

test("the repository's own manifests parse", () => {
  const entries = readEntries(new URL("..", import.meta.url).pathname);
  assert.equal(entries.length, 3);
  findBehind(entries, () => "0.0.0");
});

const lock = "  '@typescript/typescript6@6.0.2':\n    dependencies:\n      '@typescript/old': typescript@6.0.3\n";

test("the resolved TS 6 compiler is compared with the highest 6.x", () => {
  assert.equal(lockedOldVersion(lock), "6.0.3");
  assert.deepEqual(findOldBehind(lock, '["6.0.2","6.0.3"]'), []);
  assert.deepEqual(findOldBehind(lock, '"6.0.3"'), []);
  const behind = findOldBehind(lock, '["6.0.3","6.0.4"]');
  assert.deepEqual(behind.map((b) => [b.pinned, b.latest]), [["6.0.3", "6.0.4"]]);
});

test("a lockfile without the resolved compiler is an error, not a pass", () => {
  assert.throws(() => findOldBehind("lockfileVersion: 9\n", '["6.0.3"]'), /no resolved @typescript\/old/);
});

test("the repository's own lockfile resolves a TS 6 compiler", async () => {
  const { readFileSync } = await import("node:fs");
  const text = readFileSync(new URL("../pnpm-lock.yaml", import.meta.url), "utf8");
  assert.match(lockedOldVersion(text), /^6\.\d+\.\d+$/);
});
