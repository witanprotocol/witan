// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Decision #103 (BP-18): Dependabot ignores the TypeScript entries, so this compares their exact pins with the latest on npm.
// Prints a JSON report: { behind: [{ entry, package, pinned, latest }], body }. Run by .github/workflows/typescript-outdated.yml.
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { fileURLToPath, URL } from "node:url";

/** "npm:@typescript/typescript6@6.0.2" -> { name, version }; a plain "7.0.2" has no alias name. */
export function parsePin(spec) {
  const m = /^(?:npm:(@?[^@]+)@)?(\d+\.\d+\.\d+)$/.exec(spec);
  if (!m) throw new Error(`not an exact pin: ${spec}`);
  return { name: m[1] ?? null, version: m[2] };
}

/** entries: [{ entry, spec }]; latestOf(package) -> version. Returns the entries whose pin differs from the latest. */
export function findBehind(entries, latestOf) {
  const behind = [];
  for (const { entry, spec } of entries) {
    const { name, version } = parsePin(spec);
    if (!name) throw new Error(`${entry} is not an npm alias: ${spec}`);
    const latest = latestOf(name);
    if (latest !== version) behind.push({ entry, package: name, pinned: version, latest });
  }
  return behind;
}

/** The TS 6 compiler that really runs is the wrapper's floating "@typescript/old": typescript@^6, fixed only by the lockfile. */
export function lockedOldVersion(lockText) {
  const m = /'@typescript\/old': typescript@(\d+\.\d+\.\d+)/.exec(lockText);
  if (!m) throw new Error("no resolved @typescript/old in pnpm-lock.yaml");
  return m[1];
}

/** versionsJson is the output of `npm view "typescript@^6" version --json`: a string, or an array in ascending order. */
export function findOldBehind(lockText, versionsJson) {
  const parsed = JSON.parse(versionsJson);
  const latest = [parsed].flat().at(-1);
  const pinned = lockedOldVersion(lockText);
  return latest === pinned ? [] : [{ entry: "TS 6 compiler (lockfile)", package: "typescript@^6", pinned, latest }];
}

export function renderBody(behind) {
  const rows = behind.map((b) => `| \`${b.entry}\` | \`${b.package}\` | ${b.pinned} | ${b.latest} |`);
  return [
    "Dependabot ignores these entries (decision #103), so they are bumped by hand.",
    "",
    "| Entry | Package | Pinned | Latest |",
    "|---|---|---|---|",
    ...rows,
    "",
    "See the comment in `.github/dependabot.yml` before bumping or dropping TypeScript 6.",
  ].join("\n");
}

/** The aliased entries to watch, read from the root and conformance manifests. */
export function readEntries(root) {
  const dev = (p) => JSON.parse(readFileSync(`${root}/${p}`, "utf8")).devDependencies;
  const rootDev = dev("package.json");
  return [
    { entry: "typescript (root)", spec: rootDev.typescript },
    { entry: "typescript (conformance)", spec: dev("packages/conformance/package.json").typescript },
    { entry: "@typescript/native", spec: rootDev["@typescript/native"] },
  ];
}

const npmLatest = (pkg) => execFileSync("npm", ["view", pkg, "version"], { encoding: "utf8" }).trim();

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const root = fileURLToPath(new URL("..", import.meta.url));
  const sixes = execFileSync("npm", ["view", "typescript@^6", "version", "--json"], { encoding: "utf8" });
  const behind = [
    ...findBehind(readEntries(root), npmLatest),
    ...findOldBehind(readFileSync(`${root}/pnpm-lock.yaml`, "utf8"), sixes),
  ];
  console.log(JSON.stringify({ behind, body: renderBody(behind) }));
}
