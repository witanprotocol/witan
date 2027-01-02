// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { readdirSync, readFileSync } from "node:fs";
import { join, relative } from "node:path";
import { describe, expect, it } from "vitest";

// Import scans (Task 4, Step 3; review focus 2 and 14): the structure that keeps "no decrypt before a permit" true is checked on the source, so a later
// change that imports a primitive from the wrong place fails here and not in review.
const SRC = new URL("../../src", import.meta.url).pathname;

function sourceFiles(dir: string): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? sourceFiles(join(dir, e.name)) : e.name.endsWith(".ts") ? [join(dir, e.name)] : []));
}
const FILES = sourceFiles(SRC).map((f) => ({ path: relative(SRC, f), text: readFileSync(f, "utf8") }));

interface Import {
  names: string[];
  from: string;
}

/** Static `import`/`export ... from` lists, plus any dynamic `import("...")` (reported with the name `*`, which no allowlist grants). */
function importsOf(text: string): Import[] {
  const out: Import[] = [];
  for (const m of text.matchAll(/(?:import|export)\s+(?:type\s+)?(?:\*\s+as\s+\w+|\{([^}]*)\}|\w+)\s+from\s+"([^"]+)"/g)) {
    const names = (m[1] ?? "*")
      .split(",")
      .map((s) => s.trim().replace(/^type\s+/, "").split(/\s+as\s+/)[0] ?? "")
      .filter((s) => s !== "");
    out.push({ names: m[1] === undefined ? ["*"] : names, from: m[2] ?? "" });
  }
  for (const m of text.matchAll(/\bimport\(\s*["']([^"']+)["']\s*\)/g)) out.push({ names: ["*"], from: m[1] ?? "" });
  for (const m of text.matchAll(/\brequire\(\s*["']([^"']+)["']\s*\)/g)) out.push({ names: ["*"], from: m[1] ?? "" });
  return out;
}

/** Files that import `name` (or everything) from a module whose path ends with `target` (for example `crypto/aead.js`). */
function importersOf(target: string, name: string): string[] {
  const hits: string[] = [];
  for (const f of FILES) {
    for (const i of importsOf(f.text)) {
      const resolved = i.from.startsWith(".") ? join(f.path, "..", i.from) : i.from;
      if (resolved === target && (i.names.includes(name) || i.names.includes("*"))) hits.push(f.path);
    }
  }
  return [...new Set(hits)].sort();
}

describe("decrypt and permit structure", () => {
  it("the scan itself sees the source tree and understands import forms", () => {
    expect(FILES.length).toBeGreaterThan(30);
    expect(importersOf("crypto/aead.js", "open").length).toBeGreaterThan(0);
    const probe = importsOf('import { a as b, type C } from "./x.js";\nexport { d } from "../y.js";\nconst z = await import("./z.js");');
    expect(probe).toEqual([
      { names: ["a", "C"], from: "./x.js" },
      { names: ["d"], from: "../y.js" },
      { names: ["*"], from: "./z.js" },
    ]);
  });

  it("only the sealing module, the key provider, the signer, the cursor and the sealed person record import the AEAD open primitive", () => {
    // `items/sealing.ts` is the only one that touches item data. The provider unwraps the org key, the signer opens its own sealed signing key and
    // the cursor module opens its own sealed pagination cursor (a position and an expiry, no item content), the one-time upgrade (`upgrade/precheck.ts`) opens a person record before the serving store can, and
    // `accounts/store.ts` opens the sealed person record that holds a person's second factors (REQ-CRYPT-111): no item content either.
    // The audit log opens its own sealed detail (`audit/detail.ts`), which holds no item content. The page cursors of the queues and the audit view
    // (`web/page-cursor.ts`, slice 3 Tasks 13 and 14) hold a position and an expiry, no content. The read audit (`items/read-audit.ts`) opens its own
    // records for the local operator's command: who, when and which version IDs, no content.
    expect(importersOf("crypto/aead.js", "open")).toEqual([
      "accounts/store.ts", "audit/detail.ts", "crypto/local-provider.ts", "items/read-audit.ts", "items/sealing.ts", "oauth/signer.ts", "search/cursor.ts", "upgrade/precheck.ts", "web/page-cursor.ts",
    ]);
  });

  it("no module outside authz/pep.ts imports issuePermit, so no other module can make a Permit", () => {
    expect(importersOf("authz/permit.js", "issuePermit")).toEqual(["authz/pep.ts"]);
  });

  it("no module casts to Permit but the one that defines it", () => {
    const casters = FILES.filter((f) => /\bas\s+(?:unknown\s+as\s+)?Permit\b|<Permit>/.test(f.text)).map((f) => f.path);
    expect(casters).toEqual(["authz/permit.ts"]);
  });

  it("only authz/page.ts makes a PagePermit, and no module casts to it but the one that defines it", () => {
    expect(importersOf("authz/permit.js", "issuePagePermit")).toEqual(["authz/page.ts"]);
    const casters = FILES.filter((f) => /\bas\s+(?:unknown\s+as\s+)?PagePermit\b|<PagePermit>/.test(f.text)).map((f) => f.path);
    expect(casters).toEqual(["authz/permit.ts"]);
  });

  it("only the page checks and the restore open a hidden version to their connection (REQ-SEC-082)", () => {
    expect(importersOf("authz/context.js", "showWithheld")).toEqual(["authz/page.ts", "items/restore.ts"]);
    expect(FILES.filter((f) => f.text.includes("witan.withheld_ids")).map((f) => f.path)).toEqual(["authz/context.ts"]);
  });

  it("no tool module imports the page permit or the page read path", () => {
    const tools = FILES.filter((f) => f.path.startsWith("tools/")).filter((f) => importsOf(f.text).some((i) => /authz\/page\.js$/.test(i.from) || i.names.includes("PagePermit")));
    expect(tools.map((f) => f.path)).toEqual([]);
  });

  it("only search/projection.ts imports openForIndex, and it never touches the read log (REQ-CRYPT-126 items 1 and 2)", () => {
    expect(importersOf("items/sealing.js", "openForIndex")).toEqual(["search/projection.ts"]);
    expect(importersOf("items/sealing.js", "IndexText")).toEqual([]);
    const projection = FILES.find((f) => f.path === "search/projection.ts");
    expect(projection?.text).toBeDefined();
    expect(importsOf(projection?.text ?? "").filter((i) => /read-log|readlog/.test(i.from))).toEqual([]);
    expect(/readlog\./.test(projection?.text ?? "")).toBe(false);
  });

  it("versions are opened for a caller only by the tools and the page opener, with the read audit of a request context, which only the two contexts make (REQ-CRYPT-073)", () => {
    const openers = ["tools/get.ts", "tools/propose.ts", "tools/reject.ts", "tools/shared.ts", "tools/withdraw.ts", "web/page-open.ts"];
    expect(importersOf("items/sealing.js", "openVersions")).toEqual(openers);
    for (const f of FILES.filter((x) => openers.includes(x.path))) {
      expect([...f.text.matchAll(/\bopenVersions\(/g)].length, f.path).toBe([...f.text.matchAll(/\baudit: ctx\.audit\b/g)].length);
    }
    expect(FILES.filter((f) => f.text.includes("new ReadAudit(")).map((f) => f.path).sort()).toEqual(["authz/context.ts", "authz/page.ts"]);
    // No page, tool or listener reads a record back: only the local operator's command does (REQ-CRYPT-131).
    expect(importersOf("items/read-audit.js", "readAuditOpener")).toEqual(["cli/read-audit.ts"]);
    expect(FILES.filter((f) => /\bfrom\s+read_audit\b/.test(f.text) && !f.path.startsWith("test-seam/")).map((f) => f.path)).toEqual(["cli/read-audit.ts"]);
  });

  it("only the listed modules import the keyring store", () => {
    const allowed = new Set([
      "accounts/store.ts", "accounts/credentials.ts", "cli/reenable.ts", "directory/accounts.ts", "directory/entry-sweep.ts", "bootstrap.ts", "crypto/key-service.ts", "items/sealing.ts", "items/integrity.ts", "items/write.ts", "items/transition.ts", "items/approve.ts", "items/reject.ts", "items/erase.ts", "oauth/signer.ts", "search/projection.ts",
      "test-seam/audit-seam.ts", "test-seam/index.ts", "test-seam/main.ts", "test-seam/sign-hook.ts", "cli/setup.ts", "cli/kek-init.ts",
      // The audit log reads its keys, floor and start marker from the keyring (BP-27).
      // The directory restore and the one-time upgrade set floors and entries and read the keyring as its owner (BP-33).
      "directory/restore.ts", "upgrade/gate.ts", "upgrade/precheck.ts", "upgrade/seal.ts",
      // The admin page's account creation writes the person key and the lookup entry, as `directory/accounts.ts` does (BP-39 Task 7).
      "admin/accounts-create.ts",
      // The local operator's signing key command opens the keyring as its owner, as `cli/reenable.ts` does, and the signing key service it shares with
      // the admin page calls the store's rotate and revoke (BP-39 Task 12).
      "cli/keys.ts", "keys/signing-admin.ts",
      // The read audit keeps its period keys in the keyring; the local operator's command opens it as its owner (REQ-CRYPT-074, 131).
      "cli/read-audit.ts", "items/read-audit.ts",
      // The start-time step that adds the credential entries of passkeys bound before passkey sign-in takes the gate's owner keyring (slice 2d, REQ-CRYPT-129).
      "directory/credential-entries.ts",
      // The backup reads the erasure log and its key as the keyring's owner, to copy the log beside the sealed files and to name files that know more deletes; a load
      // writes the entries of that copy into the keyring before the item store goes in (REQ-CRYPT-132).
      "cli/backup.ts", "cli/load.ts",
      // The start reads, as the keyring's owner, whether a restore is not finished, and closes that connection at once (REQ-CRYPT-062).
      "backup/open-restore.ts",
      "cli/audit.ts", "cli/restore.ts", "audit/append.ts", "audit/floor.ts", "audit/gate.ts", "audit/restore.ts", "audit/scheduled-verify.ts", "audit/setup.ts", "audit/verify.ts",
    ]);
    const importers = FILES.filter((f) => importsOf(f.text).some((i) => /(^|\/)keyring\/store\.js$/.test(i.from))).map((f) => f.path);
    for (const f of importers) expect(allowed.has(f), `${f} imports the keyring store`).toBe(true);
  });

  // I-T5-1: `witan_source_rows` hands out source records of versions the current agent may not read, mixed with visible ones. It is for the write-time
  // snapshot only; a read path (a wire item's provenance, an inspection hook) reads `version_sources` through the request's own row-level security.
  // The one other importer is test-seam/seed.ts (ruling #124): it is a write path too (it seeds a published version with the snapshot a real write
  // would give it), and the seam is not compiled into the release build. Nothing else may import it, and the inspection hook still must not.
  it("only items/provenance.ts names witan_source_rows, and only items/write.ts and the seam's seed.ts import snapshotForWrite", () => {
    const namers = FILES.filter((f) => f.text.includes("witan_source_rows")).map((f) => f.path);
    expect(namers).toEqual(["items/provenance.ts"]);
    expect(importersOf("items/provenance.js", "snapshotForWrite")).toEqual(["items/write.ts", "test-seam/seed.ts"]);
  });

  // Cass T-2: the runtime's own telemetry is switched off in process before the runtime loads (docs/embedding.md). That order holds only while the runtime
  // is loaded in one place, lazily, after `disableRuntimeTelemetry()`; a static import elsewhere would load it first with every other test green.
  it("only search/local-embedder.ts loads onnxruntime-node, only by a dynamic import after the telemetry switch, and nothing imports @huggingface/transformers", () => {
    const names = (f: { text: string }, mod: string) => f.text.includes(mod);
    expect(FILES.filter((f) => names(f, "onnxruntime-node")).map((f) => f.path)).toEqual(["search/local-embedder.ts"]);
    const local = FILES.find((f) => f.path === "search/local-embedder.ts")?.text ?? "";
    // Not a static import or export, not a require; the one load is `await import("onnxruntime-node")`.
    expect(/(?:import|export)\s[^;]*?from\s+["']onnxruntime-node["']/.test(local)).toBe(false);
    expect(/(?:^|[^.\w])import\s+["']onnxruntime-node["']/m.test(local)).toBe(false);
    expect(/\brequire\(\s*["']onnxruntime-node["']/.test(local)).toBe(false);
    expect([...local.matchAll(/\bimport\(\s*["']onnxruntime-node["']\s*\)/g)]).toHaveLength(1);
    // It is loaded by `loadLocalModel`, whose first statement is the switch.
    const body = local.slice(local.indexOf("export async function loadLocalModel"));
    expect(body.indexOf("disableRuntimeTelemetry()")).toBeGreaterThan(-1);
    expect(body.indexOf("disableRuntimeTelemetry()")).toBeLessThan(body.indexOf('import("onnxruntime-node")'));
    expect(FILES.filter((f) => names(f, "@huggingface/transformers")).map((f) => f.path)).toEqual([]);
    // The scan sees the forms it forbids.
    expect(/(?:import|export)\s[^;]*?from\s+["']onnxruntime-node["']/.test('import * as ort from "onnxruntime-node";')).toBe(true);
    expect(/\brequire\(\s*["']onnxruntime-node["']/.test('const o = require("onnxruntime-node")')).toBe(true);
  });

  it("only items/write.ts inserts an item version: no other module can store one for a caller, and there is no publish path (ruling #124)", () => {
    expect(importersOf("items/store.js", "insertVersion")).toEqual(["items/write.ts"]);
    for (const f of FILES.filter((x) => !x.path.startsWith("test-seam/"))) {
      expect(/insert into item_versions[\s\S]{0,600}?['"]published['"]/.test(f.text), `${f.path} inserts published rows`).toBe(false);
    }
  });
});
