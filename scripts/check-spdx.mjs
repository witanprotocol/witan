// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative, sep } from "node:path";
import { fileURLToPath } from "node:url";

const SPDX = "// SPDX-License-Identifier: Apache-2.0";
const COPYRIGHT = "// Copyright 2026 The Witan Authors";

function walk(dir, out) {
  for (const name of readdirSync(dir)) {
    if (name === "node_modules" || name === "dist") continue;
    const p = join(dir, name);
    if (statSync(p).isDirectory()) walk(p, out);
    else out.push(p);
  }
}

/** Returns the paths of packages/**\/src/**\/*.ts files missing either header line, and migrations missing the SPDX line. */
export function checkSpdx(root) {
  const pkgs = join(root, "packages");
  const files = [];
  try {
    walk(pkgs, files);
  } catch {
    return [];
  }
  const bad = [];
  for (const f of files) {
    const rel = relative(root, f).split(sep);
    if (rel[0] !== "packages") continue;
    if (f.endsWith(".sql") && rel[2] === "migrations") {
      if (!readFileSync(f, "utf8").split("\n").slice(0, 3).join("\n").includes("-- SPDX-License-Identifier: Apache-2.0")) bad.push(f);
      continue;
    }
    if (!f.endsWith(".ts") || rel[2] !== "src") continue;
    const head = readFileSync(f, "utf8").split("\n").slice(0, 3).join("\n");
    if (!head.includes(SPDX) || !head.includes(COPYRIGHT)) bad.push(f);
  }
  return bad;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const bad = checkSpdx(process.cwd());
  if (bad.length > 0) {
    console.error("Missing SPDX header:\n" + bad.join("\n"));
    process.exit(1);
  }
}
