// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// `witan keys rotate --reason <r>` and `witan keys revoke <kid> --reason <r>` (plan Task 12; REQ-SEC-067, REQ-ADM-071, REQ-AUD-021, #277 item 5): the local
// operator's signing key command. It runs on the host with the owner's database login and the key file, starts no network listener, and uses the same
// service as the admin page: the audit record commits first, then the keyring change with its key log entry, then `action.failed` if that change fails.
// The actor is `local_operator` and names no operating system user (REQ-SEC-067 item 1). A reason from the list is required and no free text is taken.
// A running server picks the change up at its next re-read of the keys, so the command waits for the signer's bound before it reports success (REQ-SEC-067
// item 4). Every admin is told at their next sign-in, and the notices are written before that wait.
import { pathToFileURL } from "node:url";
import { setTimeout as sleep } from "node:timers/promises";
import { SIGNING_KEY_REASONS, type SigningKeyReason } from "../admin/api.js";
import { LocalOperatorUnavailable } from "../audit/actor.js";
import { auditFirst, AuditUnavailable, localOperatorActor } from "../audit/index.js";
import { openSetupAudit } from "../audit/setup.js";
import { failureClass } from "../authz/context.js";
import { systemClock, type Clock } from "../clock.js";
import { loadConfig, type Config } from "../config.js";
import { ownerAuditKeys, StartupRefusal, unlockKeys } from "../crypto/key-service.js";
import { ownerUrls, refuseOrdinaryOwner } from "../db/owner-role.js";
import { createPool } from "../db/pool.js";
import { createKeyringOwner } from "../keyring/store.js";
import { SIGNER_REVOCATION_BOUND_MS } from "../oauth/signer.js";
import { prepareRevoke, prepareRotate, type KeyActor, type PreparedKeyAction } from "../keys/signing-admin.js";
import { exitAfterFlush } from "../util/exit.js";
import { EXIT } from "./audit.js";
import { NO_CHANNEL_WARNING } from "./setup.js";

const USAGE = `usage: witan keys rotate --reason <reason>
       witan keys revoke <key id> --reason <reason>
reasons: ${SIGNING_KEY_REASONS.join(", ")}`;

export class KeysUsage extends Error {}

export type KeysCommand = { op: "rotate"; reason: SigningKeyReason } | { op: "revoke"; kid: string; reason: SigningKeyReason };

/** Strict: the subcommand, for `revoke` one key ID, and `--reason` from the list. Anything else is a usage error, never silently dropped. */
export function parseKeysArgs(argv: readonly string[]): KeysCommand {
  const usage = (m: string): never => {
    throw new KeysUsage(`${m}\n${USAGE}`);
  };
  const [op, ...rest] = argv;
  if (op !== "rotate" && op !== "revoke") return usage(op === undefined ? "a subcommand is required" : `unknown subcommand: ${op}`);
  let reason: string | undefined;
  let kid: string | undefined;
  for (let i = 0; i < rest.length; i++) {
    const a = rest[i] as string;
    if (a === "--reason") {
      if (reason !== undefined) return usage("--reason was given twice");
      const v = rest[++i];
      if (v === undefined) return usage("--reason needs a reason");
      reason = v;
    } else if (a.startsWith("-")) {
      return usage(`unknown option: ${a}`);
    } else if (op === "revoke" && kid === undefined) {
      kid = a;
    } else {
      return usage(`unexpected argument: ${a}`);
    }
  }
  if (reason === undefined) return usage("--reason is required");
  if (!(SIGNING_KEY_REASONS as readonly string[]).includes(reason)) return usage(`unknown reason: ${reason}`);
  if (op === "rotate") return { op, reason: reason as SigningKeyReason };
  if (kid === undefined || kid.trim() === "") return usage("revoke needs the key ID");
  return { op, kid, reason: reason as SigningKeyReason };
}

export interface KeysDeps {
  cfg: Config;
  clock: Clock;
  out: (m: string) => void;
  err: (m: string) => void;
}

class Refused extends Error {}

/** No server uses keys from a read older than the signer's bound, reachable or not; one second more for the clocks of two processes. */
const IN_FORCE_AFTER_MS = SIGNER_REVOCATION_BOUND_MS + 1_000;
const IN_FORCE_SECONDS = String(IN_FORCE_AFTER_MS / 1_000);

/** Runs the command and returns the process exit status: 0 done, 1 refused or failed, 64 usage. */
export async function runKeys(argv: readonly string[], deps: KeysDeps): Promise<number> {
  let cmd: KeysCommand;
  try {
    cmd = parseKeysArgs(argv);
  } catch (e) {
    if (e instanceof KeysUsage) {
      deps.err(e.message);
      return EXIT.usage;
    }
    throw e;
  }
  const refuse = (why: string): number => {
    deps.err(`keys ${cmd.op} refused: ${why}`);
    return EXIT.failed;
  };
  let pool: ReturnType<typeof createPool> | undefined;
  const closers: Array<() => Promise<void>> = [];
  try {
    await refuseOrdinaryOwner(ownerUrls(deps.cfg));
    const auditKeys = await ownerAuditKeys(deps.cfg, deps.clock, { log: deps.err });
    if (!auditKeys) throw new Refused("the keyring holds no audit key for this brain");
    const actor: KeyActor = { kind: "local_operator", audit: localOperatorActor() };
    pool = createPool(deps.cfg);
    const opened = openSetupAudit({ cfg: deps.cfg, clock: deps.clock, log: deps.err, pool }, auditKeys);
    closers.push(opened.close);
    const keys = await unlockKeys(deps.cfg, deps.clock, { log: deps.err });
    const ring = await createKeyringOwner(deps.cfg);
    closers.push(() => ring.close(), () => keys.close());
    const d = { pool, keys, ring, clock: deps.clock };
    // What an operator must not miss comes before the wait, so that stopping the command during it loses nothing. The wait counts from the change.
    const tellThenWait = async (p: PreparedKeyAction, changed: string, until: string): Promise<void> => {
      const inForce = sleep(IN_FORCE_AFTER_MS);
      const told = await p.after().then(
        () => true,
        () => false,
      );
      deps.out(changed);
      deps.out(told ? "Every admin is told at their next sign-in." : "The admins could not be told. Tell them yourself.");
      // This build cannot rotate the org key: the residual is stated in docs/operators.md (Remy I2, Cass I5, Uma S10).
      if (cmd.reason === "key_exposed" || cmd.reason === "host_compromised") deps.out("The key may have been exposed. Check this host for signs of a break-in, and see docs/operators.md.");
      deps.out(`Waiting ${IN_FORCE_SECONDS} seconds, until ${until}.`);
      await inForce;
    };
    if (cmd.op === "rotate") {
      const p = await prepareRotate(d, actor, cmd.reason);
      await auditFirst({ pool, audit: opened.audit, entry: p.entry, change: p.change });
      await tellThenWait(p, "The new key is stored.", "every running server uses it");
      deps.out("signing key rotated: a new current key signs from now on; the old one verifies for 20 more minutes and is then destroyed.");
    } else {
      const p = await prepareRevoke(d, actor, cmd.kid, cmd.reason);
      if (!p) throw new Refused("no signing key in the set has that key ID");
      await auditFirst({ pool, audit: opened.audit, entry: p.entry, change: p.change });
      await tellThenWait(p, "The key is revoked in the key store.", "no running server can still use it");
      deps.out(`signing key ${cmd.kid} revoked as compromised and destroyed.`);
      if (p.wasCurrent) {
        deps.out("It was the current key: a new key signs from now on. The access tokens it signed stop working; agents get new ones on their own, and nobody has to sign in again.");
      }
    }
    deps.out(NO_CHANNEL_WARNING);
    return EXIT.ok;
  } catch (e) {
    if (e instanceof Refused) return refuse(e.message);
    if (e instanceof StartupRefusal) return refuse(e.message);
    if (e instanceof LocalOperatorUnavailable) return refuse("the operating system user running this command cannot be named");
    if (e instanceof AuditUnavailable) return refuse("the audit log is unavailable, and nothing is done without its record");
    return refuse(`the key file, the keyring or the database could not be used (${failureClass(e)}); if the audit record was written, an action.failed record follows it`);
  } finally {
    for (const close of closers.reverse()) await close().catch(() => undefined);
    await pool?.end().catch(() => undefined);
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  runKeys(process.argv.slice(2), { cfg: loadConfig(process.env), clock: systemClock, out: (m) => console.log(m), err: (m) => console.error(m) })
    .then((code) => exitAfterFlush(code))
    .catch((e: unknown) => {
      console.error(e instanceof Error ? e.message : e);
      exitAfterFlush(EXIT.failed);
    });
}
