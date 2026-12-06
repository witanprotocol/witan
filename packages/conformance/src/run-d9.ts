// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The conformance run on deployment D9, the upgrade deployment (TC-CRYPT-035): the only file that touches it. Its store is set up and used with the earlier release's
// image, then upgraded by this release's image; the cases stop the server, change its storage, put snapshots back and start it with start-up fault points.
import { HttpAdapter } from "./adapter.js";
import { crypt035Cases } from "./cases/crypt-035.js";
import { World } from "./cases/world.js";

const adapter = new HttpAdapter(new URL(process.env["WITAN_CONFORMANCE_URL_D9"] ?? "http://localhost:3170"), new Map(), {
  hookToken: process.env["WITAN_TEST_HOOK_TOKEN"],
  deployment: "d9",
});
crypt035Cases(
  adapter,
  new World(adapter, () => {
    throw new Error("D9 needs no harness listener");
  }),
);
