// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The conformance run on deployment D7, a deployment with no versions at the start: the only file that touches it. It runs
// TC-LEAK-080 (d), then (b), which leaves the deployment write-paused (so nothing may run after it).
import { HttpAdapter } from "./adapter.js";
import { restorePauseCases } from "./cases/restore-pause.js";
import { World } from "./cases/world.js";

const adapter = new HttpAdapter(new URL(process.env["WITAN_CONFORMANCE_URL_D7"] ?? "http://localhost:3140"), new Map(), {
  hookToken: process.env["WITAN_TEST_HOOK_TOKEN"],
  deployment: "d7",
});
restorePauseCases(
  adapter,
  new World(adapter, () => {
    throw new Error("D7 needs no harness listener");
  }),
);
