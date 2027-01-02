// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { readdirSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { COMMANDS, EXIT_USAGE, resolveCommand, runWitan, usage } from "../../src/cli/witan.js";

function harness() {
  const out: string[] = [];
  const err: string[] = [];
  const ran: { module: string; args: string[] }[] = [];
  return { out, err, ran, deps: { out: (m: string) => out.push(m), err: (m: string) => err.push(m), run: async (module: string, args: string[]) => void ran.push({ module, args }) } };
}

describe("the witan command (BP-32)", () => {
  it("hands each command to its module with the rest of the arguments untouched", () => {
    expect(resolveCommand(["setup", "--admin", "ana", "--org-name", "Acme"])).toEqual({ kind: "run", module: "setup.js", args: ["--admin", "ana", "--org-name", "Acme"] });
    expect(resolveCommand(["setup", "client", "--id", "c1"])).toEqual({ kind: "run", module: "setup.js", args: ["client", "--id", "c1"] });
    expect(resolveCommand(["audit", "verify", "--json", "--expect-head", "h.json"])).toEqual({ kind: "run", module: "audit.js", args: ["verify", "--json", "--expect-head", "h.json"] });
    expect(resolveCommand(["restore", "--backup-time", "2026-12-03T09:00:00Z"])).toEqual({ kind: "run", module: "restore.js", args: ["--backup-time", "2026-12-03T09:00:00Z"] });
    expect(resolveCommand(["backup", "--every-hours", "12"])).toEqual({ kind: "run", module: "backup.js", args: ["--every-hours", "12"] });
    expect(resolveCommand(["load", "--items", "a.age", "--keep-keyring"])).toEqual({ kind: "run", module: "load.js", args: ["--items", "a.age", "--keep-keyring"] });
    expect(resolveCommand(["alerts"])).toEqual({ kind: "run", module: "alerts.js", args: [] });
    expect(resolveCommand(["kek-init"])).toEqual({ kind: "run", module: "kek-init.js", args: [] });
  });

  it("answers --help, -h and help with the usage and exit 0", async () => {
    for (const a of ["--help", "-h", "help"]) {
      const h = harness();
      expect(await runWitan([a], h.deps)).toBe(0);
      expect(h.out.join("\n")).toBe(usage());
      expect(h.err).toEqual([]);
      expect(h.ran).toEqual([]);
    }
  });

  it("no command: the usage on the error stream and a usage exit status", async () => {
    const h = harness();
    expect(await runWitan([], h.deps)).toBe(EXIT_USAGE);
    expect(h.err.join("\n")).toContain(usage());
    expect(h.out).toEqual([]);
    expect(h.ran).toEqual([]);
  });

  it("an unknown command names itself, shows the usage, exits non-zero and runs nothing", async () => {
    for (const bad of [["frobnicate"], ["audit-verify"], ["SETUP"], ["--admin", "ana"], ["../setup"], ["setup.js"], ["constructor"], ["__proto__"]]) {
      const h = harness();
      expect(await runWitan(bad, h.deps), bad.join(" ")).toBe(EXIT_USAGE);
      expect(h.err.join("\n")).toContain(`unknown command: ${bad[0]}`);
      expect(h.err.join("\n")).toContain(usage());
      expect(h.ran, bad.join(" ")).toEqual([]);
    }
  });

  it("runs the module for a known command and leaves the exit to that module", async () => {
    const h = harness();
    expect(await runWitan(["audit", "head", "--json"], h.deps)).toBeUndefined();
    expect(h.ran).toEqual([{ module: "audit.js", args: ["head", "--json"] }]);
  });

  it("the usage lists every command once", () => {
    for (const name of Object.keys(COMMANDS)) expect(usage().match(new RegExp(`^  ${name}\\b`, "gm"))?.length, name).toBe(1);
  });

  it("every other module in src/cli is a registered command (a new CLI module must be added to the table)", () => {
    const modules = readdirSync(new URL("../../src/cli", import.meta.url)).filter((f) => f.endsWith(".ts") && f !== "witan.ts");
    expect(modules.map((f) => f.replace(/\.ts$/, ".js")).sort()).toEqual(Object.values(COMMANDS).map((c) => c.module).sort());
  });
});
