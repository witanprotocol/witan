// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { pathToFileURL } from "node:url";
import { systemClock, type Clock } from "../clock.js";
import { loadConfig, type Config } from "../config.js";
import { ownerAuditKeys, StartupRefusal, type OwnerAuditKeys } from "../crypto/key-service.js";
import { createPool } from "../db/pool.js";
import { ownerUrls, refuseOrdinaryOwner } from "../db/owner-role.js";
import { writeAlertNow } from "../alerts/raise.js";
import { createKeyringStore } from "../keyring/store.js";
import { AuditUnavailable, UnknownAuditEpoch } from "../audit/errors.js";
import { exportRecords, verifyAndExport } from "../audit/export.js";
import { KeptHeadInvalid, readKeptHeads } from "../audit/kept-heads.js";
import type { ChainHead, VerifyResult } from "../audit/schema-types.js";
import { AuditSetupRefused, finishSetup, RESTORE_HINT } from "../audit/setup.js";
import { exitAfterFlush } from "../util/exit.js";
import { verifyChain, verifyKeysFromOwner } from "../audit/verify.js";

const USAGE = [
  "usage: witan audit finish-setup",
  "       witan audit verify [--json] [--expect-head <file>]...",
  "       witan audit head [--json]",
  "       witan audit export [--from <seq>] [--to <seq>] [--open-details]",
].join("\n");

export class AuditCliUsage extends Error {}

export type AuditCommand =
  | { name: "finish-setup" }
  | { name: "verify"; json: boolean; expectHeads: string[] }
  | { name: "head"; json: boolean }
  | { name: "export"; from?: number; to?: number; openDetails: boolean };

const SEQ = /^[1-9][0-9]{0,14}$/;

/** Strict: only the commands and options below. An unknown option or a stray argument is an error, never silently dropped. */
export function parseAuditArgs(argv: readonly string[]): AuditCommand {
  const [command, ...rest] = argv;
  const usage = (m: string): never => {
    throw new AuditCliUsage(`${m}\n${USAGE}`);
  };
  const reject = (a: string): never => usage(a.startsWith("-") ? `unknown option: ${a}` : `unexpected argument: ${a}`);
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
      } else reject(a);
    }
    return command === "verify" ? { name: "verify", json, expectHeads } : { name: "head", json };
  }
  if (command === "export") {
    const out: { name: "export"; from?: number; to?: number; openDetails: boolean } = { name: "export", openDetails: false };
    for (let i = 0; i < rest.length; i++) {
      const a = rest[i] as string;
      if (a === "--open-details") out.openDetails = true;
      else if (a === "--from" || a === "--to") {
        const v = rest[++i];
        if (v === undefined || !SEQ.test(v)) usage(`${a} needs a seq of 1 or more`);
        else if (a === "--from") out.from = Number(v);
        else out.to = Number(v);
      } else reject(a);
    }
    if (out.from !== undefined && out.to !== undefined && out.from > out.to) usage("--from is after --to");
    return out;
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

/** The audit keys as the CLI derives them (owner keyring and the key file); null when they cannot be derived, which verification reports as an error. */
async function loadKeys(deps: AuditCliDeps): Promise<OwnerAuditKeys | null> {
  try {
    return await ownerAuditKeys(deps.cfg, deps.clock, { log: deps.err });
  } catch (e) {
    if (e instanceof StartupRefusal) return null;
    // An org key with no audit key epoch is a deployment that never had the audit log (an earlier build): nothing can be derived or verified.
    if (e instanceof AuditUnavailable) {
      deps.err(`the keyring holds no audit key for this brain; ${RESTORE_HINT}`);
      return null;
    }
    throw e;
  }
}

/**
 * The item store and the keyring as the owner, like finish-setup and restore: the operator runs these with the owner credentials, they work before any server
 * has started and with the serving role's login revoked (the serving credentials are what a forger holds), and no row-level policy hides a record from them.
 * A refused owner role (neither superuser nor BYPASSRLS) is a `StartupRefusal` the caller prints.
 */
async function withStores<T>(deps: AuditCliDeps, fn: (s: { pool: ReturnType<typeof createPool>; ring: ReturnType<typeof createKeyringStore> }) => Promise<T>): Promise<T> {
  await refuseOrdinaryOwner(ownerUrls(deps.cfg));
  const pool = createPool(deps.cfg);
  const ring = createKeyringStore(deps.cfg);
  try {
    return await fn({ pool, ring });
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

  const c = cmd; // narrowed to the commands that verify; a const keeps that inside the closure below
  let kept: ChainHead[] = [];
  if (c.name === "verify") {
    try {
      kept = readKeptHeads(c.expectHeads);
    } catch (e) {
      if (!(e instanceof KeptHeadInvalid)) throw e;
      deps.err(e.message);
      return EXIT.usage;
    }
  }

  const keys = await loadKeys(deps);
  return withStores(deps, async ({ pool, ring }) => {
    if (c.name === "export") {
      // One snapshot for the verification and the lines (fix round 1 item 7): the result describes exactly what is written.
      const sealKey = keys
        ? (epoch: number) => {
            if (epoch !== keys.epoch) throw new UnknownAuditEpoch();
            return keys.sealKey;
          }
        : undefined;
      const range = { ...(c.from !== undefined ? { from: c.from } : {}), ...(c.to !== undefined ? { to: c.to } : {}) };
      const onOpenFailed = async (seq: number): Promise<void> => void (await writeAlertNow(pool, { kind: "audit_chain", subject: { type: "audit_seq", seq } }, deps.clock.now()).catch(() => false));
      if (!keys) {
        // REQ-AUD-050: without keys nothing can be verified; every record that can be read is still written, as stored.
        deps.err(JSON.stringify(errorResult()));
        await exportRecords({ pool, onOpenFailed }, range, c.openDetails, deps.out);
        return EXIT.error;
      }
      const run = await verifyAndExport(
        { pool, ring, keys: verifyKeysFromOwner(keys), ...(sealKey ? { sealKey } : {}), onOpenFailed },
        { keptHeads: [], range, openDetails: c.openDetails },
        deps.out,
        (r) => deps.err(JSON.stringify(r)),
      );
      return run.result.result === "intact" && run.openFailures > 0 ? EXIT.failed : statusOf(run.result);
    }

    const result: VerifyResult = keys ? await verifyChain({ keys: verifyKeysFromOwner(keys), ring, pool }, { keptHeads: kept }) : errorResult();

    if (c.name === "head" && result.result === "intact") {
      deps.out(c.json ? JSON.stringify(result.head) : `org_id=${result.head.org_id} seq=${result.head.seq} epoch=${result.head.epoch} mac=${result.head.mac} time=${result.head.time}`);
      return EXIT.ok;
    }
    // `head` never prints the head of a log that is not intact: it prints what `verify` prints, and exits with the same status.
    deps.out(c.json ? JSON.stringify(result) : humanLines(result).join("\n"));
    return statusOf(result);
  });
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  runAuditCli(process.argv.slice(2), { cfg: loadConfig(process.env), clock: systemClock, out: (m) => console.log(m), err: (m) => console.error(m) })
    .then((code) => exitAfterFlush(code))
    .catch((err: unknown) => {
      console.error(err instanceof Error ? err.message : err);
      exitAfterFlush(1);
    });
}
