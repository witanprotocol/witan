// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { defineConfig } from "vitest/config";

// The conformance run is src/run.ts; the default config (unit tests under test/) never touches a server.
export default defineConfig({ test: { include: ["src/run.ts"], testTimeout: 30000 } });
