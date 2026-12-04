// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { pathToFileURL } from "node:url";
import { systemClock, type Clock } from "../clock.js";
import { loadConfig, type Config } from "../config.js";
import { ownerAuditKeys, StartupRefusal } from "../crypto/key-service.js";
import { createPool } from "../db/pool.js";
import { runtimeConfig } from "../db/roles.js";
import { createKeyringStore } from "../keyring/store.js";
import { KeptHeadInvalid, readKeptHeads } from "../audit/kept-heads.js";
import type { ChainHead, VerifyResult } from "../audit/schema-types.js";
import { AuditSetupRefused, finishSetup } from "../audit/setup.js";
import { verifyChain, verifyKeysFromOwner } from "../audit/verify.js";

const USAGE = ["usage: witan audit finish-setup", "       witan audit verify [--json] [--expect-head <file>]...", "       witan audit head [--json]"].join("\n");

export class AuditCliUsage extends Error {}

export type AuditCommand =
  | { name: "finish-setup" }
  | { name: "verify"; json: boolean; expectHeads: string[] }
  | { name: "head"; json: boolean };

/** Strict: only the commands and options below. An unknown option or a stray argument is an error, never silently dropped. */
export function parseAuditArgs(argv: readonly string[]): AuditCommand {
  const [command, ...rest] = argv;
  const usage = (m: string): never => {
    throw new AuditCliUsage(`${m}\n${USAGE}`);
  };
  if (command === "finish-setup") {
    if (rest.length > 0) usage(`unexpected argument: ${rest[0]}`);
    return { name: "finish-setup" };
  }
  if (command === "verify" || command === "head") {
    let json = false;
    const expectHeads: string[] = [];
    for (let i = 0; i < rest.length; i++) {
      const a = rest[i] as string;
      if (a === "--json") json = true;
      else if (a === "--expect-head" && command === "verify") {
        const file = rest[++i];
        if (file === undefined) usage("--expect-head needs a file");
        else expectHeads.push(file);
      } else usage(a.startsWith("-") ? `unknown option: ${a}` : `unexpected argument: ${a}`);
    }
    return command === "verify" ? { name: "verify", json, expectHeads } : { name: "head", json };
  }
  return usage(`unknown command${command ? `: ${command}` : ""}`);
}

export interface AuditCliDeps {
  cfg: Config;
  clock: Clock;
  out: (m: string) => void;
  err: (m: string) => void;
}

/** Exit statuses: 0 done or intact, 1 refused or failed, 2 the chain is broken, 3 verification could not run, 64 usage. */
export const EXIT = { ok: 0, failed: 1, broken: 2, error: 3, usage: 64 } as const;

const errorResult = (): VerifyResult => ({ result: "error", records_checked: 0, error: "key_service_unavailable" });

/** The human lines: counts, `seq` values, reasons and the head, nothing else of any record. */
function humanLines(r: VerifyResult): string[] {
  const lines: string[] = [];
  if (r.result === "intact") lines.push(`intact: ${r.records_checked} records checked, head at seq ${r.head.seq}`);
  else if (r.result === "broken") lines.push(`broken at seq ${r.first_failure.seq} (${r.first_failure.reason}): ${r.records_checked} records checked`);
  else lines.push(`verification could not run: ${r.error}`);
  for (const h of r.expected_heads ?? []) {
    lines.push(`kept head seq ${h.seq}: ${h.found ? "found" : h.explained_by_restore !== undefined ? `not found, explained by the restore at seq ${h.explained_by_restore}` : "not found"}`);
  }
  return lines;
}

const statusOf = (r: VerifyResult): number => (r.result === "intact" ? EXIT.ok : r.result === "broken" ? EXIT.broken : EXIT.error);

/** Verifies as the CLI does: the audit keys from the owner keyring and the key file, the records and the floor read as the serving role. */
async function verifyAsCli(deps: AuditCliDeps, keptHeads: readonly ChainHead[]): Promise<VerifyResult> {
  let keys;
  try {
    keys = await ownerAuditKeys(deps.cfg, deps.clock, { log: deps.err });
  } catch (e) {
    if (e instanceof StartupRefusal) return errorResult();
    throw e;
  }
  if (keys === null) return errorResult();
  const rt = runtimeConfig(deps.cfg);
  const pool = createPool(rt);
  const ring = createKeyringStore(rt);
  try {
    return await verifyChain({ keys: verifyKeysFromOwner(keys), ring, pool }, { keptHeads });
  } finally {
    await pool.end().catch(() => undefined);
    await ring.close();
  }
}

/** Runs one `witan audit` command and returns the process exit status. Prints only the outcome, or the failed condition. */
export async function runAuditCli(argv: readonly string[], deps: AuditCliDeps): Promise<number> {
  let cmd: AuditCommand;
  try {
    cmd = parseAuditArgs(argv);
  } catch (e) {
    deps.err((e as Error).message);
    return EXIT.usage;
  }

  if (cmd.name === "finish-setup") {
    const pool = createPool(deps.cfg);
    try {
      const outcome = await finishSetup({ cfg: deps.cfg, clock: deps.clock, log: deps.out, pool });
      deps.out(outcome === "started" ? "audit log started" : "audit log start completed");
      return EXIT.ok;
    } catch (e) {
      if (e instanceof AuditSetupRefused) {
        deps.err(`finish-setup refused: ${e.message}`);
        return EXIT.failed;
      }
      throw e;
    } finally {
      await pool.end().catch(() => undefined);
    }
  }

  let kept: ChainHead[] = [];
  if (cmd.name === "verify") {
    try {
      kept = readKeptHeads(cmd.expectHeads);
    } catch (e) {
      if (!(e instanceof KeptHeadInvalid)) throw e;
      deps.err(e.message);
      return EXIT.usage;
    }
  }
  const result = await verifyAsCli(deps, kept);
  if (cmd.name === "head" && result.result === "intact") {
    deps.out(cmd.json ? JSON.stringify(result.head) : `org_id=${result.head.org_id} seq=${result.head.seq} epoch=${result.head.epoch} mac=${result.head.mac} time=${result.head.time}`);
    return EXIT.ok;
  }
  // `head` never prints the head of a log that is not intact: it prints what `verify` prints, and exits with the same status.
  deps.out(cmd.json ? JSON.stringify(result) : humanLines(result).join("\n"));
  return statusOf(result);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  runAuditCli(process.argv.slice(2), { cfg: loadConfig(process.env), clock: systemClock, out: (m) => console.log(m), err: (m) => console.error(m) })
    .then((code) => process.exit(code))
    .catch((err: unknown) => {
      console.error(err instanceof Error ? err.message : err);
      process.exit(1);
    });
}
