// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import js from "@eslint/js";
import tseslint from "typescript-eslint";

export default tseslint.config(
  { ignores: ["**/dist/**", "**/node_modules/**", ".agent-work/**"] },
  { languageOptions: { globals: { process: "readonly", console: "readonly" } } },
  js.configs.recommended,
  ...tseslint.configs.recommended,
  { rules: { "@typescript-eslint/no-unused-vars": ["error", { argsIgnorePattern: "^_", varsIgnorePattern: "^_" }] } },
);
