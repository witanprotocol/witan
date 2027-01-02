// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The conformance run on deployment D8, the audit log deployment: the only file that touches it. Its cases stop the server, change its storage,
// put snapshots back and kill it (TC-AUD-001 to 005, TC-CRYPT-013, TC-CRYPT-044, TC-AUTH-035).
import { HttpAdapter } from "./adapter.js";
import { auditCases } from "./cases/audit.js";
import { crypt034SetupCases } from "./cases/crypt-034-setup.js";
import { crypt044Cases } from "./cases/crypt-044.js";
import { signingKeyCases } from "./cases/signing-keys.js";
import { World } from "./cases/world.js";

const adapter = new HttpAdapter(new URL(process.env["WITAN_CONFORMANCE_URL_D8"] ?? "http://localhost:3160"), new Map(), {
  hookToken: process.env["WITAN_TEST_HOOK_TOKEN"],
  deployment: "d8",
});
auditCases(
  adapter,
  new World(adapter, () => {
    throw new Error("D8 needs no harness listener");
  }),
);
crypt034SetupCases(
  adapter,
  new World(adapter, () => {
    throw new Error("D8 needs no harness listener");
  }),
);
crypt044Cases(
  adapter,
  new World(adapter, () => {
    throw new Error("D8 needs no harness listener");
  }),
);
signingKeyCases(
  adapter,
  new World(adapter, () => {
    throw new Error("D8 needs no harness listener");
  }),
);
