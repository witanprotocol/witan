// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// `witan reenable --user <name>` (BP-26 Task 14; REQ-SEC-062 items 3 and 4, REQ-SEC-016, REQ-SEC-067, REQ-AUD-013, REQ-AUD-020): the local operator
// command that turns password sign-in back on for one account whose password sign-in was disabled at the failure cap. It runs on the host with the owner's
// database login and the key file, it works without signing in to the brain, and it does exactly one thing: it clears the password disable of the named
// account and everything that belongs to that disable (the count, the wait, a cap reservation) and sets the flag that keeps every wait of that account at the
// longest one until its next successful sign-in. It writes the audit record `account.password_reenable` (the actor is the local operator and names no
// operating system user, OI-34) in the same transaction, and a notice for the holder and for every admin, which each reads at their next sign-in (no
// out-of-band channel exists in 2b, and the command says so).
//
// It takes no password and no reason: the only option is `--user`, reads nothing from standard input and prints nothing but the outcome. It never touches
// a `factor_*`, `totp_*` or `assertion_*` column, a record, a user, a role, a group, a contact, a session, a device token or an access token. It needs the
// key file and the keyring to append its record and refuses when it cannot: there is no action without its record (Cass PN10). Only this command and
// the admin page of slice 3 ever set `pw_disabled` back to false.
import { pathToFileURL } from "node:url";
import { keyForm } from "../accounts/name.js";
import { adminHandles, notify } from "../accounts/notices.js";
import { AccountRecordStore } from "../accounts/store.js";
import { createKeyringOwner } from "../keyring/store.js";
import { actions, AuditUnavailable, localOperatorActor, withAuditedTx } from "../audit/index.js";
import { LocalOperatorUnavailable } from "../audit/actor.js";
import { openSetupAudit } from "../audit/setup.js";
import { failureClass } from "../authz/context.js";
import { systemClock, type Clock } from "../clock.js";
import { loadConfig, type Config } from "../config.js";
import { ownerAuditKeys, StartupRefusal, unlockKeys } from "../crypto/key-service.js";
import { createPool } from "../db/pool.js";
import { ownerUrls, refuseOrdinaryOwner } from "../db/owner-role.js";
import type { PersonHandle } from "../directory/types.js";
import { EXIT } from "./audit.js";
import { NO_CHANNEL_WARNING } from "./setup.js";
import { exitAfterFlush } from "../util/exit.js";

const USAGE = "usage: witan reenable --user <name>";

export class ReenableUsage extends Error {}

/** Strict: `--user <name>` and nothing else. A password, a reason or any other option or argument is an error, never silently dropped. */
export function parseReenableArgs(argv: readonly string[]): { user: string } {
  const usage = (m: string): never => {
    throw new ReenableUsage(`${m}\n${USAGE}`);
  };
  let user: string | undefined;
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i] as string;
    if (a !== "--user") return usage(a.startsWith("-") ? `unknown option: ${a}` : `unexpected argument: ${a}`);
    if (user !== undefined) return usage("--user was given twice");
    const v = argv[++i];
    if (v === undefined || v.trim() === "") return usage("--user needs an account name");
    user = v;
  }
  if (user === undefined) return usage("--user is required");
  return { user };
}

export interface ReenableDeps {
  cfg: Config;
  clock: Clock;
  out: (m: string) => void;
  err: (m: string) => void;
}

/** Thrown inside the transaction to end it with nothing written; the command prints the reason and exits 1. */
class Refused extends Error {}

/** Runs the command and returns the process exit status: 0 done, 1 refused or failed, 64 usage. */
export async function runReenable(argv: readonly string[], deps: ReenableDeps): Promise<number> {
  let user: string;
  try {
    ({ user } = parseReenableArgs(argv));
  } catch (e) {
    if (e instanceof ReenableUsage) {
      deps.err(e.message);
      return EXIT.usage;
    }
    throw e;
  }
  const refuse = (why: string): number => {
    deps.err(`reenable refused: ${why}`);
    return EXIT.failed;
  };
  let pool: ReturnType<typeof createPool> | undefined;
  let closeAudit: (() => Promise<void>) | undefined;
  const closers: Array<() => Promise<void>> = [];
  try {
    // The owner's database login: the serving role is what a forger holds, and this command must work with its login revoked (as `witan audit` does).
    await refuseOrdinaryOwner(ownerUrls(deps.cfg));
    const keys = await ownerAuditKeys(deps.cfg, deps.clock, { log: deps.err });
    if (!keys) throw new Refused("the keyring holds no audit key for this brain");
    const actor = localOperatorActor();
    pool = createPool(deps.cfg);
    const opened = openSetupAudit({ cfg: deps.cfg, clock: deps.clock, log: deps.err, pool }, keys);
    closeAudit = opened.close;
    const now = deps.clock.now();
    // The name is matched exactly as the sign-in matches it: its key form, the lookup entry, then the person and user rows and the sealed record, whose own
    // name must be the typed one (REQ-CRYPT-111 items 2 and 5), so the command can never name an account that the sign-in form would not (final review S10).
    const service = await unlockKeys(deps.cfg, deps.clock, { log: deps.err });
    const ring = await createKeyringOwner(deps.cfg);
    closers.push(() => ring.close(), () => service.close());
    // Before the upgrade of an earlier release's directory has finished no name can be matched through a lookup entry: refuse and write nothing (Cass I5).
    if (!(await ring.marker().catch(() => false))) throw new Refused("the account directory has not been upgraded yet: start the server once to finish the upgrade, then run this command again");
    const accounts = new AccountRecordStore({ pool, keys: service, ring, clock: deps.clock, report: async () => undefined });
    const entry = (await ring.findLookupEntry(service.builtinNameMac(keyForm(user)))) as PersonHandle | null;
    const known = entry === null ? null : (await pool.query("select 1 from users u join persons p on p.id = u.person_id where p.person_handle = $1", [entry])).rowCount;
    const record = entry !== null && known ? await accounts.openRecord(entry) : null;
    if (entry === null || record?.kind !== "ok" || keyForm(record.record.name) !== keyForm(user)) throw new Refused("no account has that name");
    await withAuditedTx(opened.audit, pool, async (c, tx) => {
      const handle = entry;
      const guard = await c.query<{ pw_disabled: boolean }>("select pw_disabled from account_guard where subject = $1 for update", [handle]);
      if (guard.rows[0]?.pw_disabled !== true) throw new Refused("password sign-in is not disabled for that account");
      await c.query(
        `update account_guard set pw_disabled = false, pw_failures = 0, pw_wait_until = null, pw_cap_reservation = null, pw_cap_at = null,
                pw_longest_wait = true, updated_at = $2
          where subject = $1`,
        [handle, now],
      );
      await notify(c, { recipients: [handle, ...(await adminHandles(c))], subject: handle, kind: "password_reenabled", actorRole: "local_operator", at: now });
      await tx.append(actions.accountPasswordReenable({ actor, subject: handle }));
    });
    deps.out(`password sign-in re-enabled for "${user}"`);
    deps.out("Every wait on that account stays at its longest until its next successful sign-in. The holder and every admin are told at their next sign-in.");
    deps.out(NO_CHANNEL_WARNING);
    return EXIT.ok;
  } catch (e) {
    if (e instanceof Refused) return refuse(e.message);
    if (e instanceof StartupRefusal) return refuse(e.message);
    if (e instanceof LocalOperatorUnavailable) return refuse("the operating system user running this command cannot be named");
    if (e instanceof AuditUnavailable) return refuse("the audit log is unavailable, and nothing is done without its record");
    return refuse(`the key file, the keyring or the database could not be used (${failureClass(e)}), and nothing is done without its record`);
  } finally {
    for (const close of closers) await close().catch(() => undefined);
    await closeAudit?.().catch(() => undefined);
    await pool?.end().catch(() => undefined);
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  runReenable(process.argv.slice(2), { cfg: loadConfig(process.env), clock: systemClock, out: (m) => console.log(m), err: (m) => console.error(m) })
    .then((code) => exitAfterFlush(code))
    .catch((e: unknown) => {
      console.error(e instanceof Error ? e.message : e);
      exitAfterFlush(EXIT.failed);
    });
}
