// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The conformance run on deployment D10, the passkey upgrade deployment (TC-CRYPT-040): the only file that touches it. Its store is set up and used with the image of the
// slice 2c release (the release before passkey sign-in), then upgraded by this release's image; the cases stop the server, change its storage, put snapshots back and
// start it. D10 is D9's twin with a different earlier release, so TC-CRYPT-035 (slice 2b to this release) and TC-CRYPT-040 (slice 2c to this release) each start from their own.
import { HttpAdapter } from "./adapter.js";
import { crypt040Cases } from "./cases/crypt-040.js";
import { World } from "./cases/world.js";

const adapter = new HttpAdapter(new URL(process.env["WITAN_CONFORMANCE_URL_D10"] ?? "http://localhost:3180"), new Map(), {
  hookToken: process.env["WITAN_TEST_HOOK_TOKEN"],
  deployment: "d10",
});
crypt040Cases(
  adapter,
  new World(adapter, () => {
    throw new Error("D10 needs no harness listener");
  }),
);
