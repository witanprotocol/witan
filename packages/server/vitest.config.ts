// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { defineConfig } from "vitest/config";

export default defineConfig({
  test: { testTimeout: 120_000, hookTimeout: 180_000, fileParallelism: false, setupFiles: ["test/setup-host.ts"] },
});
