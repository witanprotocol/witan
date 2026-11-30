// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { configDefaults, defineConfig } from "vitest/config";

// `pnpm build` emits the tests to dist; collecting them there would run each twice and fail on stale paths.
export default defineConfig({ test: { exclude: [...configDefaults.exclude, "dist/**"] } });
