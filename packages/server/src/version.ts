// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { readFileSync } from "node:fs";

/** The release of this build: the server package's own version. `src` and `dist` are both one level below the package.json, which the image keeps (without its scripts). */
export const RELEASE = (JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8")) as { version: string }).version;
