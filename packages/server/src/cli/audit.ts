// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { pathToFileURL } from "node:url";
import { systemClock, type Clock } from "../clock.js";
import { loadConfig, type Config } from "../config.js";
import { createPool } from "../db/pool.js";
import { AuditSetupRefused, finishSetup } from "../audit/setup.js";

const USAGE = "usage: witan audit finish-setup";

export class AuditCliUsage extends Error {}

/** Strict: only the command names below, no option, no stray argument. An unknown option is an error, never silently dropped. */
export function parseAuditArgs(argv: readonly string[]): "finish-setup" {
  const [command, ...rest] = argv;
  if (command !== "finish-setup") throw new AuditCliUsage(`unknown command${command ? `: ${command}` : ""}\n${USAGE}`);
  if (rest.length > 0) throw new AuditCliUsage(`unexpected argument: ${rest[0]}\n${USAGE}`);
  return command;
}

/** Runs one `witan audit` command; returns the process exit status (0 done, 1 refused, 2 usage). Prints only the outcome or the failed condition. */
export async function runAuditCli(
  argv: readonly string[],
  deps: { cfg: Config; clock: Clock; out: (m: string) => void; err: (m: string) => void },
): Promise<number> {
  try {
    parseAuditArgs(argv);
  } catch (e) {
    deps.err((e as Error).message);
    return 2;
  }
  const pool = createPool(deps.cfg);
  try {
    const outcome = await finishSetup({ cfg: deps.cfg, clock: deps.clock, log: deps.out, pool });
    deps.out(outcome === "started" ? "audit log started" : "audit log start completed");
    return 0;
  } catch (e) {
    if (e instanceof AuditSetupRefused) {
      deps.err(`finish-setup refused: ${e.message}`);
      return 1;
    }
    throw e;
  } finally {
    await pool.end().catch(() => undefined);
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  runAuditCli(process.argv.slice(2), { cfg: loadConfig(process.env), clock: systemClock, out: (m) => console.log(m), err: (m) => console.error(m) })
    .then((code) => process.exit(code))
    .catch((err: unknown) => {
      console.error(err instanceof Error ? err.message : err);
      process.exit(1);
    });
}
