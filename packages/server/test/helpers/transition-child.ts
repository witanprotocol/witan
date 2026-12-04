// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// A separate process that runs one transition and kills itself at a named step, so a test can see what a crash leaves behind. Arguments: version ID,
// op (propose, approve, reject), op argument (the target scope), the step to die at. The configuration comes from the environment like the server's.
import { loadConfig } from "../../src/config.js";
import { systemClock } from "../../src/clock.js";
import { unlockKeys } from "../../src/crypto/key-service.js";
import { createTransitionPool } from "../../src/db/pool.js";
import { runtimeConfig } from "../../src/db/roles.js";
import { transitionVersion, type TransitionStep } from "../../src/items/transition.js";
import { createKeyringStore } from "../../src/keyring/store.js";
import { specFor } from "./transitions.js";

const [versionId = "", op = "", arg = "", dieAt = ""] = process.argv.slice(2);
const cfg = loadConfig(process.env);
const keys = await unlockKeys(cfg, systemClock, { log: () => undefined });
const ring = createKeyringStore(runtimeConfig(cfg));
// The item store as the owner: the app role has no update grant on item_versions before Task 8, and this test is about wraps.
const pool = createTransitionPool(cfg);
await transitionVersion(
  {
    keys,
    ring,
    pool,
    bounds: cfg.transition,
    step: (name: TransitionStep) => {
      if (name === dieAt) process.kill(process.pid, "SIGKILL");
    },
  },
  specFor(op, versionId, arg),
);
process.exit(0);
