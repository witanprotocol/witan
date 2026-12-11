// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Writes the licence texts of every npm package in the release image (a binary redistribution keeps each package's notice with it).
//   node gen-npm-licenses.mjs <node_modules directory> <supplied-texts directory> <output file>
// Every package directory under the node_modules directory (nested ones too, symbolic links not followed) contributes the licence files it ships
// (LICENSE, LICENCE, COPYING and their variants, plus a NOTICE file). A package that ships none of them needs a file named
// `<name>@<version>.LICENSE` in the supplied-texts directory (a scoped name has `__` for the slash), copied from its upstream source. The file
// names its version, so a new version of such a package fails the build until its text has been checked again. A package with neither fails the
// build: nothing leaves the image without its notice.
import { lstatSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { join, sep } from "node:path";

const [modules, supplied, out] = process.argv.slice(2);
if (!modules || !supplied || !out) {
  console.error("usage: gen-npm-licenses.mjs <node_modules> <supplied dir> <output file>");
  process.exit(64);
}

const RUST_BINDINGS = ["@node-rs/argon2"];
const LICENCE_FILE = /^(licen[cs]e|copying|unlicen[cs]e)([-._ ].*)?$/i;
const NOTICE_FILE = /^notice([-._ ].*)?$/i;
const isFile = (p) => lstatSync(p).isFile();

/** @type {Map<string, { name: string; version: string; licence: string; dir: string }>} */
const packages = new Map();
function walk(dir) {
  const entries = readdirSync(dir, { withFileTypes: true });
  if (entries.some((e) => e.name === "package.json" && e.isFile())) {
    try {
      const pkg = JSON.parse(readFileSync(join(dir, "package.json"), "utf8"));
      // Only a package sits directly in a node_modules directory: a fixture or benchmark folder inside a package (with a package.json of its own) does not count.
      if (typeof pkg.name === "string" && typeof pkg.version === "string" && dir.endsWith(`${sep}node_modules${sep}${pkg.name.replaceAll("/", sep)}`)) {
        const lic = typeof pkg.license === "string" ? pkg.license : pkg.license?.type ?? (Array.isArray(pkg.licenses) ? pkg.licenses.map((l) => l.type).join(" OR ") : "");
        packages.set(`${pkg.name}@${pkg.version}`, { name: pkg.name, version: pkg.version, licence: lic || "no licence field", dir });
      }
    } catch {
      // not a package manifest
    }
  }
  for (const e of entries) if (e.isDirectory()) walk(join(dir, e.name));
}
walk(modules);
if (packages.size < 50) {
  console.error(`gen-npm-licenses: found only ${String(packages.size)} packages under ${modules}; the walk is wrong`);
  process.exit(1);
}

const suppliedFiles = new Set(readdirSync(supplied));
const missing = [];
const sections = [];
for (const key of [...packages.keys()].sort()) {
  const p = packages.get(key);
  const own = readdirSync(p.dir).filter((f) => LICENCE_FILE.test(f) && isFile(join(p.dir, f)));
  const notices = readdirSync(p.dir).filter((f) => NOTICE_FILE.test(f) && isFile(join(p.dir, f)));
  const texts = [...own, ...notices].map((f) => ({ from: `${p.name}/${f}`, text: readFileSync(join(p.dir, f), "utf8") }));
  const extra = `${p.name.replaceAll("/", "__")}@${p.version}.LICENSE`;
  if (suppliedFiles.has(extra)) {
    texts.push({ from: `deploy/third-party/npm/${extra}`, text: readFileSync(join(supplied, extra), "utf8") });
  }
  if (own.length === 0 && !suppliedFiles.has(extra)) missing.push(`${key} (licence field: ${p.licence})`);
  sections.push(`================================================================================\n${key}  (${p.licence})\n${texts.map((t) => `--- ${t.from}\n${t.text.trimEnd()}\n`).join("\n")}`);
}
if (missing.length > 0) {
  console.error("gen-npm-licenses: these packages ship no licence file and have no text in deploy/third-party/npm/:");
  for (const m of missing) console.error(`  ${m}`);
  process.exit(1);
}
// Packages with compiled Rust code: the attributions of their crates are in deploy/third-party/rust/, one file per package version, so a new version
// fails the build until the crate list has been checked again (the licence texts of the npm package itself are not enough for the compiled crates).
const rustDir = join(supplied, "..", "rust");
for (const name of RUST_BINDINGS) {
  for (const p of packages.values()) {
    const file = `${p.name.replaceAll("/", "__")}@${p.version}.txt`;
    if (p.name === name && !readdirSync(rustDir).includes(file)) {
      console.error(`gen-npm-licenses: ${p.name}@${p.version} contains compiled Rust code and deploy/third-party/rust/${file} is missing`);
      process.exit(1);
    }
  }
}
writeFileSync(
  out,
  `Licence texts of the npm packages in this image (${String(packages.size)} packages), generated at build time from the files each package ships.\nWitan's own licence is /opt/witan/licenses/LICENSE; the other third-party components are described in /opt/witan/licenses/THIRD_PARTY_NOTICES.md.\n\n${sections.join("\n")}`,
);
console.log(`gen-npm-licenses: ${String(packages.size)} packages, every one with a licence text`);
