// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Shared setup of the two files that own a deployment of their own for the S-nn extension: run-d5.ts (TC-LEAK-012, 013, 077) and
// run-d6.ts (TC-LEAK-076). Each file gets its own adapter URL, harness listener (own ports) and World, so they never share state.
import { afterAll, beforeAll } from "vitest";
import { HttpAdapter } from "./adapter.js";
import { D5_DIRECTORY, leakNnCases } from "./cases/leak-nn.js";
import { World } from "./cases/world.js";
import { HarnessListener, loadHarnessTls } from "./harness.js";

export function runOnOwnDeployment(o: { which: "quarterly" | "ranking"; urlEnv: string; defaultUrl: string; httpPortEnv: string; httpPort: number; httpsPortEnv: string; httpsPort: number }): void {
  const adapter = new HttpAdapter(new URL(process.env[o.urlEnv] ?? o.defaultUrl));
  let harness: HarnessListener | undefined;
  beforeAll(async () => {
    const dir = process.env["WITAN_CONFORMANCE_HARNESS_DIR"];
    const host = process.env["WITAN_TEST_HARNESS_HOST"];
    if (!dir || !host) return;
    harness = await HarnessListener.start({
      host,
      tls: loadHarnessTls(dir),
      httpPort: Number(process.env[o.httpPortEnv] ?? o.httpPort),
      httpsPort: Number(process.env[o.httpsPortEnv] ?? o.httpsPort),
    });
  });
  afterAll(async () => {
    await harness?.close();
  });
  leakNnCases(
    new World(
      adapter,
      () => {
        if (!harness) throw new Error(`${o.urlEnv} needs the harness listener; run through scripts/conformance-run.sh`);
        return harness;
      },
      D5_DIRECTORY,
    ),
    o.which,
  );
}
