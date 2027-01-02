#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { realpathSync } from "node:fs";
import { fileURLToPath, pathToFileURL } from "node:url";
import { exitAfterFlush } from "../util/exit.js";

/**
 * The `witan` command: one entry point over the operator commands, so the documented `witan audit verify` runs as written in the release image (BP-32).
 * It only picks the module and hands over the arguments; what each command does, and its exit status, are the module's own. A new CLI module must be
 * added to this table (a test fails until it is).
 */
export const COMMANDS = {
  setup: { module: "setup.js", usage: "setup --admin <name> [--org-name <name>]   first-run setup, password on standard input; `setup client --id <id> ...` registers an OAuth client" },
  audit: { module: "audit.js", usage: "audit finish-setup | verify | head | export   the audit log: finish a stopped setup, verify the chain, print the head, write the records" },
  alerts: { module: "alerts.js", usage: "alerts   list the integrity alerts, for a note with its version ID and data key ID; it only reads" },
  backup: { module: "backup.js", usage: "backup [--every-hours <n>]   write a sealed backup of both stores, and delete keyring backups past the erasure bound" },
  maintain: { module: "maintain.js", usage: "maintain   clear what deleted rows leave in the files of both databases, and prove it; search and notes wait while it runs" },
  load: { module: "load.js", usage: "load --items <file> (--keyring <file> (--erasure-log <file>... | --erasure-log-lost) | --keep-keyring)   put a sealed backup into an empty database, then run restore; the private key on standard input; without options it prints them all" },
  restore: { module: "restore.js", usage: "restore (--backup-time <RFC 3339> (--erasure-log <file>... | --erasure-log-lost | --keep-keyring) | --continue)   put a restored backup into service, or finish a restore that stopped, with the server stopped; without options it prints them all" },
  reenable: { module: "reenable.js", usage: "reenable --user <name>   clear a disabled password sign-in (REQ-SEC-062 item 4); it does nothing else" },
  keys: { module: "keys.js", usage: "keys rotate --reason <r> | keys revoke <key id> --reason <r>   rotate the token signing key, or revoke one as compromised" },
  "read-audit": { module: "read-audit.js", usage: "read-audit [--from <RFC 3339>] [--to <RFC 3339>] [--person <handle>]   write who opened which notes, as JSON Lines; the audit log records that you did" },
  "kek-init": { module: "kek-init.js", usage: "kek-init   create the key file once (the compose service of that name runs it)" },
} as const satisfies Record<string, { module: string; usage: string }>;

export const EXIT_USAGE = 64;

export function usage(): string {
  return ["usage: witan <command> [arguments]", "", "commands:", ...Object.values(COMMANDS).map((c) => `  ${c.usage}`), "", "Run a command with its own arguments; see docs/audit-log.md, and docs/operators.md for alerts and backups."].join("\n");
}

export type Resolution =
  | { kind: "help" }
  | { kind: "none" }
  | { kind: "unknown"; name: string }
  | { kind: "run"; module: string; args: string[] };

export function resolveCommand(argv: readonly string[]): Resolution {
  const [name, ...args] = argv;
  if (name === undefined) return { kind: "none" };
  if (name === "--help" || name === "-h" || name === "help") return { kind: "help" };
  if (!Object.hasOwn(COMMANDS, name)) return { kind: "unknown", name };
  return { kind: "run", module: COMMANDS[name as keyof typeof COMMANDS].module, args };
}

export interface WitanDeps {
  out(line: string): void;
  err(line: string): void;
  /** Runs the module with these arguments. The module ends the process itself, as it does when started directly. */
  run(module: string, args: string[]): Promise<void>;
}

/** Returns the exit status for help and usage errors; for a command it returns nothing, because the module owns its exit status. */
export async function runWitan(argv: readonly string[], deps: WitanDeps): Promise<number | undefined> {
  const r = resolveCommand(argv);
  switch (r.kind) {
    case "help":
      deps.out(usage());
      return 0;
    case "none":
      deps.err(usage());
      return EXIT_USAGE;
    case "unknown":
      deps.err(`witan: unknown command: ${r.name}\n${usage()}`);
      return EXIT_USAGE;
    case "run":
      await deps.run(r.module, r.args);
      return undefined;
  }
}

/**
 * Each module starts itself when it is the process's main file (`import.meta.url` equals `argv[1]`), so the dispatcher presents the module as the main
 * file with its arguments and imports it: the module then runs exactly as `node dist/cli/<module>` does, including its exit status.
 */
async function runModule(module: string, args: string[]): Promise<void> {
  const url = new URL(module, import.meta.url);
  process.argv = [process.argv[0] as string, fileURLToPath(url), ...args];
  await import(url.href);
}

/** True when this file is the process's main file, also when it was reached through a symlink (the `bin` link of npm or pnpm). */
function isMain(): boolean {
  if (!process.argv[1]) return false;
  try {
    return import.meta.url === pathToFileURL(realpathSync(process.argv[1])).href;
  } catch {
    return false;
  }
}

if (isMain()) {
  runWitan(process.argv.slice(2), { out: (m) => console.log(m), err: (m) => console.error(m), run: runModule })
    .then((code) => {
      if (code !== undefined) exitAfterFlush(code);
    })
    .catch((err: unknown) => {
      console.error(err instanceof Error ? err.message : err);
      exitAfterFlush(1);
    });
}
