// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The conformance run on deployment D7, a deployment with no versions: the only file that touches it (TC-LEAK-080 (d)).
import { HttpAdapter } from "./adapter.js";
import { freshDeploymentCase } from "./cases/restore-pause.js";
import { World } from "./cases/world.js";

const adapter = new HttpAdapter(new URL(process.env["WITAN_CONFORMANCE_URL_D7"] ?? "http://localhost:3140"));
freshDeploymentCase(
  adapter,
  new World(adapter, () => {
    throw new Error("D7 needs no harness listener");
  }),
);
