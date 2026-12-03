// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The conformance run on deployment D5: the only file that touches it (plan Task 10, K4-4). It seeds the base fixture
// plus the S-nn extension and runs TC-LEAK-012, 013, 076 and 077 once each.
import { afterAll, beforeAll } from "vitest";
import { HttpAdapter } from "./adapter.js";
import { D5_DIRECTORY, leakNnCases } from "./cases/leak-nn.js";
import { World } from "./cases/world.js";
import { HarnessListener, loadHarnessTls } from "./harness.js";

const url = process.env["WITAN_CONFORMANCE_URL_D5"] ?? "http://localhost:3120";
const adapter = new HttpAdapter(new URL(url));

// D5 has its own harness listener (its own ports) so this file and run.ts never share a listener.
let harness: HarnessListener | undefined;
beforeAll(async () => {
  const dir = process.env["WITAN_CONFORMANCE_HARNESS_DIR"];
  const host = process.env["WITAN_TEST_HARNESS_HOST"];
  if (!dir || !host) return;
  harness = await HarnessListener.start({
    host,
    tls: loadHarnessTls(dir),
    httpPort: Number(process.env["WITAN_CONFORMANCE_D5_HARNESS_HTTP_PORT"] ?? 8082),
    httpsPort: Number(process.env["WITAN_CONFORMANCE_D5_HARNESS_HTTPS_PORT"] ?? 8445),
  });
});
afterAll(async () => {
  await harness?.close();
});

leakNnCases(
  new World(
    adapter,
    () => {
      if (!harness) throw new Error("D5 needs the harness listener; run through scripts/conformance-run.sh");
      return harness;
    },
    D5_DIRECTORY,
  ),
);
