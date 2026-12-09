// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { defineConfig } from "vitest/config";

// The conformance run is src/run.ts (D1) src/run-d5.ts and src/run-d6.ts (D5 and D6, the S-nn cases), src/run-d7.ts (D7, the write pause) src/run-d8.ts (D8, the audit log) and src/run-d9.ts (D9, the upgrade from slice 2b) and src/run-d10.ts (D10, the upgrade from slice 2c); the default config (unit tests under test/) never touches a server.
export default defineConfig({ test: { include: ["src/run.ts", "src/run-d5.ts", "src/run-d6.ts", "src/run-d7.ts", "src/run-d8.ts", "src/run-d9.ts", "src/run-d10.ts"], testTimeout: 30000, fileParallelism: false } });
