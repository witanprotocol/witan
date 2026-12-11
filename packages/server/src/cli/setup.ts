// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { pathToFileURL } from "node:url";
import type { Pool, PoolClient } from "pg";
import { systemClock, type Clock } from "../clock.js";
import { loadConfig, type Config } from "../config.js";
import { KeyFileError, LocalKeyProvider } from "../crypto/local-provider.js";
import { actions, AuditUnavailable, localOperatorActor, type Audit } from "../audit/index.js";
import { LocalOperatorUnavailable } from "../audit/actor.js";
import { AuditSetupRefused, openSetupAudit, RESTORE_HINT, startAuditAtSetup } from "../audit/setup.js";
import { createOrgKey, itemStoreHoldsData, ownerAuditKeys, StartupRefusal, unlockKeys, type KeyService, type OwnerAuditKeys } from "../crypto/key-service.js";
import { assertScopeNameAllowed, ReservedScopeName } from "../items/scope-names.js";
import { ensureOrgScope, setOrgScopeName } from "../items/store.js";
import { createKeyringOwner, type KeyringOwner } from "../keyring/store.js";
import { createPool } from "../db/pool.js";
import { provisionAppRole } from "../db/roles.js";
import { ownerUrls, refuseOrdinaryOwner } from "../db/owner-role.js";
import { runMigrations } from "../db/migrate.js";
import { newPersonHandle } from "../directory/builtin.js";
import { assertNotStalled, finishAccount, prepareAccount, writeAccountRows, CreationStalled, type AccountDeps, type CreateRefusal } from "../directory/accounts.js";
import { AccountRecordStore } from "../accounts/store.js";
import { configureBlocklist, newPasswordAcceptable } from "../accounts/blocklist.js";
import { UPGRADE_LOCK } from "../upgrade/plan.js";
import { rewriteStorage } from "../upgrade/physical.js";
import { checkCreatable } from "../accounts/name.js";
import { ensureOrgId } from "../directory/org.js";
import type { PersonHandle } from "../directory/types.js";
import { CLIENT_NAME_MAX } from "../oauth/cimd.js";
import { CLAUDE_CODE_REDIRECTS, NoFirstAdmin, registerClientAudited, type ClientChange } from "../oauth/clients.js";
import { isPlainLoopbackUri } from "../oauth/redirect.js";
import { exitAfterFlush } from "../util/exit.js";
import { EXIT } from "./audit.js";
import { failureClass } from "../authz/context.js";

/** Minimum length when the password is the only factor, counted in Unicode code points (not UTF-16 units). */
export const MIN_PASSWORD_LENGTH = 15;
const SETUP_LOCK = 7_340_001;
const USER_EXISTS = `setup refused: a user already exists, so setup is already complete. If the keyring or the audit log was lost, ${RESTORE_HINT}`;

export class SetupRefused extends Error {}

/** Printed on its own screen after the success line (REQ-CRYPT-063, REQ-CRYPT-120 item 5). Wording from BP-23; no key byte and no key ID. */
/** REQ-SEC-062 item 4: with no out-of-band channel, a notice about a change to an account waits for the next sign-in. Printed by `witan setup`. */
export const NO_CHANNEL_WARNING =
  "warning: no out-of-band channel (such as email) is configured. A notice about a change to an account (a factor added or removed, a password sign-in turned back on, a recovery code used) is shown only at the next sign-in of each recipient.";

export function recoveryReminder(keyFileHostPath = "<secrets folder>/witan-kek"): string {
  return [
    "Your brain is set up.",
    "",
    "IMPORTANT: back up your key file now.",
    "",
    `  File: ${keyFileHostPath}`,
    "  The secrets folder is WITAN_SECRETS_DIR; if you did not set it, deploy/compose/secrets.",
    "",
    "Without this file the server cannot read any of your data.",
    "If you lose it, the data is gone. Witan cannot recover it for you.",
    "",
    "  1. Copy the file somewhere safe, apart from this server.",
    `     On Linux you need: sudo cp ${keyFileHostPath} <destination>`,
    "  2. Keep the copy in a password manager, or print the one line",
    "     and store it with your other recovery papers.",
    "  3. Never put the key in an environment variable, a chat or an email.",
    "",
    '"git clean -x" deletes this file. Back it up before you run it.',
  ].join("\n");
}

/** What setup needs to create the keyring half. Omitted only by tests of the item-store half alone. */
export interface SetupKeys {
  cfg: Config;
  clock: Clock;
  log: (msg: string) => void;
  /** Test hook: runs between the keyring half and the item-store half. */
  afterKeyring?: () => void | Promise<void>;
  /** Test hooks: run after `audit.start` is appended, and after the chain floor replaced the start marker. */
  afterAuditStart?: () => void | Promise<void>;
  afterAuditFloor?: () => void | Promise<void>;
  /** Test hook: runs after the first admin's lookup entry is written and before the item-store transaction (a fault here leaves the entry for setup to remove). */
  afterEntry?: () => void | Promise<void>;
}

/**
 * Keyring first (org key v1 with the org ID about to be used, shared epoch 1, key log), then the item store. Safe to re-run: an org key
 * whose org ID has no org row is completed with that ID, and a second org key is never made. Returns the org ID to use.
 */
export async function setupKeyringHalf(pool: Pool, keys: SetupKeys): Promise<string> {
  const ring = await createKeyringOwner(keys.cfg);
  try {
    const existingRow = (await pool.query<{ org_id: string }>("select org_id from org")).rows[0]?.org_id;
    const record = await ring.getOrgKey();
    let orgId: string;
    if (record) {
      if (existingRow !== undefined && existingRow !== record.orgId) {
        throw new SetupRefused("setup refused: the keyring belongs to another organisation than this database");
      }
      orgId = record.orgId;
    } else {
      // Sealed data, an audit record, a user or an organisation record all count (fix round 1 item 6): an org row with no org key is data a lost keyring
      // orphaned, and its ID is not reused for a new key.
      if ((await itemStoreHoldsData(pool)) || (await ring.otherKeysExist())) {
        throw new SetupRefused(`setup refused: this brain already holds data or other keys but the keyring has no org key.\n${RESTORE_HINT}. No new org key was created.`);
      }
      orgId = newPersonHandle();
      const provider = new LocalKeyProvider(keys.cfg.kekFile, keys.log);
      try {
        provider.currentKekId();
      } catch (e) {
        if (e instanceof KeyFileError) throw new SetupRefused(`setup refused: ${e.message}`);
        throw e;
      }
      const made = await createOrgKey({ ring, provider, orgId, clock: keys.clock, trigger: "setup" });
      if (made.created) keys.log(recoveryReminder());
      orgId = made.record.orgId;
    }
    await keys.afterKeyring?.();
    return orgId;
  } finally {
    await ring.close();
  }
}

/** The name is sealed under the scope metadata key, so this uses the keys the way the server does at startup. */
async function sealOrgName(pool: Pool, service: KeyService, orgId: string, name: string): Promise<void> {
  await setOrgScopeName(pool, service, orgId, name);
}

const REFUSALS: Record<CreateRefusal, string> = {
  empty: "the admin name is empty",
  too_long: "the admin name is too long",
  space: "the admin name has a space in it: an account name has no white space",
  control: "the admin name has a control character in it",
  bidi: "the admin name has a text direction character in it",
  unassigned: "the admin name has a character that is not assigned in Unicode",
  not_identifier: "the admin name has a character an account name cannot have: use letters, digits and ASCII punctuation",
  compat_variant: "the admin name has a compatibility form of a character that an account name cannot have",
  context: "the admin name has a character that an account name cannot have",
  name_taken: "an account with this name already exists, or one is still being made: try again in 15 minutes if setup stopped half way",
};

/**
 * Setup runs with the owner credentials on a store that has no account. An entry that maps to no person and no record is what a setup that stopped
 * after its entry insert leaves (Cass I6): it is removed here, whatever its age, so setup again completes. An entry whose handle has a person or a
 * record means an account exists: setup is complete (OI-35).
 */
async function refuseOnClaimedEntry(pool: Pool, ring: KeyringOwner): Promise<void> {
  let after: Buffer | undefined;
  for (;;) {
    const page = await ring.lookupEntriesOlderThan(0, 200, after);
    if (page.length === 0) return;
    for (const e of page) {
      const c = await pool.query<{ claimed: boolean }>(
        "select exists (select 1 from persons where person_handle = $1) or exists (select 1 from account_records where person_handle = $1) as claimed",
        [e.handle],
      );
      if (c.rows[0]?.claimed === true) throw new SetupRefused(USER_EXISTS);
      await ring.removeLookupEntry(e.mac, e.handle);
    }
    after = page[page.length - 1]?.mac;
  }
}

/** The last thing setup tells the first admin (REQ-SEC-017 item 3): the account has no second factor yet, and where to add one. */
export const FIRST_FACTOR_NOTICE = `Next: sign in at ${"/signin"} and add a second factor now (an authenticator app or a passkey) at ${"/account/factors"}. The sign-in asks again at every visit until you have one, and shows your recovery codes once.`;

/** Creates the first admin. Refuses if any user, record or claimed lookup entry exists. */
export async function runSetup(pool: Pool, opts: { admin: string; password: string; orgName?: string }, keys: SetupKeys): Promise<PersonHandle> {
  if (opts.admin.trim() === "") throw new SetupRefused("admin username is required");
  // The operator's own password list applies to the first password as it does to every later one (REQ-SEC-064): read before the password is checked. An
  // unreadable file stops setup, as it stops the server.
  configureBlocklist(keys.cfg.passwordBlocklistFile);
  // The whole-store checks below see every row only through an owner that row-level security does not filter (fix round 3, Kai R2-2).
  await refuseOrdinaryOwner(ownerUrls(keys.cfg));
  // The first admin's sealed record needs the serving role to exist (setup gives it its login, from the same password the server uses). Checked before anything is written.
  if (keys.cfg.appDbPassword === undefined) throw new SetupRefused("WITAN_APP_DB_PASSWORD is required: the serving role must exist before the first admin is made");
  // Right after that check and before any keyring write, so a role the owner cannot alter refuses with nothing left behind (Kai and Cass, final set item 4).
  await provisionAppRole(keys.cfg);
  if (opts.orgName !== undefined) {
    // Checked on the plaintext before anything is written; a refused name leaves no org, no scope and no key behind (REQ-ITEM-014).
    try {
      assertScopeNameAllowed(opts.orgName);
    } catch (e) {
      if (e instanceof ReservedScopeName) throw new SetupRefused('the organisation name "Private" is reserved for private scopes: choose another');
      if (e instanceof RangeError) throw new SetupRefused(e.message);
      throw e;
    }
  }
  // One rule for every account name (REQ-PRIN-027 item 1) and one acceptance function for every new password (REQ-SEC-064): checked before any write.
  const named = checkCreatable(opts.admin);
  if (!named.ok) throw new SetupRefused(`setup refused: ${REFUSALS[named.reason]}`);
  const verdict = newPasswordAcceptable(opts.password, { hasFactor: false, accountName: named.stored, orgName: opts.orgName ?? null });
  if (!verdict.ok) {
    throw new SetupRefused(verdict.reason === "too_short" ? `password must be at least ${MIN_PASSWORD_LENGTH} characters` : "password refused: it is on a list of passwords that are too easy to guess, or it is the account or organisation name");
  }
  // From the cleanup of orphan entries to the commit of the first admin one setup at a time holds this lock, on a connection of its own (a session lock, so it
  // outlives the transactions inside): a second setup waits here, and then finds the first admin and refuses. Nothing another setup is half way through is
  // removed as an orphan (Rex R1, Sol S5). A start that is upgrading holds the upgrade lock, and setup does not run beside it.
  const lock = await pool.connect();
  try {
    await lock.query("select pg_advisory_lock($1)", [SETUP_LOCK]);
    if (!(await lock.query<{ ok: boolean }>("select pg_try_advisory_lock($1) as ok", [UPGRADE_LOCK])).rows[0]?.ok) {
      throw new SetupRefused("setup refused: another start is upgrading the account directory right now. Wait for it to finish, then run setup again.");
    }
    return await createFirstAdmin(pool, opts, keys);
  } finally {
    await lock.query("select pg_advisory_unlock_all()").then(
      () => lock.release(),
      (e: unknown) => lock.release(e instanceof Error ? e : new Error("unlock failed")),
    );
  }
}

async function createFirstAdmin(pool: Pool, opts: { admin: string; password: string; orgName?: string }, keys: SetupKeys): Promise<PersonHandle> {
  let actor: ReturnType<typeof localOperatorActor>;
  // Before anything is written to the keyring or the log (fix round 1 item 6): a user means setup is complete, or that the keyring or the log was lost.
  if ((await pool.query("select 1 from users limit 1")).rowCount !== 0) throw new SetupRefused(USER_EXISTS);
  // The first admin's record names the host user: resolved now, so a host the system cannot name refuses before any write.
  try {
    actor = localOperatorActor();
  } catch (e) {
    if (e instanceof LocalOperatorUnavailable) throw new SetupRefused("setup refused: the operating system user running this command cannot be named");
    throw e;
  }
  const preRing = await createKeyringOwner(keys.cfg);
  try {
    await refuseOnClaimedEntry(pool, preRing);
  } finally {
    await preRing.close();
  }
  const orgId = await setupKeyringHalf(pool, keys);
  // REQ-AUD-025: after the org key, epoch 1 and the start marker, append audit.start and replace the marker by the chain floor. With neither a
  // marker nor a floor this refuses and changes nothing (a log is never started over an org key that has no marker). A floor already at seq 1 is a
  // setup that stopped before the first admin: it goes on only under the conditions of OI-35, which `startAuditAtSetup` checks.
  let auditKeys: OwnerAuditKeys;
  try {
    ({ keys: auditKeys } = await startAuditAtSetup({
      cfg: keys.cfg,
      clock: keys.clock,
      log: keys.log,
      pool,
      ...(keys.afterAuditStart ? { afterStart: keys.afterAuditStart } : {}),
      ...(keys.afterAuditFloor ? { afterFloor: keys.afterAuditFloor } : {}),
    }));
  } catch (e) {
    if (e instanceof AuditSetupRefused) throw new SetupRefused(`setup refused: the audit log cannot be started (${e.message})`);
    throw e;
  }
  // The server's own key handling (the person key wraps under the org key, the lookup key under it): opened here, used for the account and the org name.
  // The organisation row is made in the first admin's transaction below, so the service is opened with the org ID setup is about to use.
  const service = await unlockKeys(keys.cfg, keys.clock, { log: keys.log, assumeOrgId: orgId });
  const ring = await createKeyringOwner(keys.cfg);
  // The first admin and its record in one transaction (OI-35, REQ-AUD-020): the append is the last statement, the floor is raised after the commit.
  const setupAudit = openSetupAudit({ cfg: keys.cfg, clock: keys.clock, log: keys.log, pool }, auditKeys);
  const deps: AccountDeps = {
    pool,
    ring,
    keys: service,
    accounts: new AccountRecordStore({ pool, keys: service, ring, clock: keys.clock, report: async () => undefined }),
    clock: keys.clock,
    ...(keys.afterEntry ? { step: async (n) => void (n === "after_entry" && (await keys.afterEntry?.())) } : {}),
  };
  let client: PoolClient | undefined;
  try {
    const made = await prepareAccount(deps, { name: opts.admin, password: opts.password });
    if ("refused" in made) throw new SetupRefused(`setup refused: ${REFUSALS[made.refused]}`);
    const p = made.prepared;
    const floorRead = await setupAudit.audit.beginFloor();
    const tx = await pool.connect();
    client = tx;
    await tx.query("begin");
    const existing = await tx.query("select 1 from users limit 1");
    if (existing.rowCount !== 0) throw new SetupRefused(USER_EXISTS);
    const org = await ensureOrgId(tx, orgId);
    await ensureOrgScope(tx, org);
    // The observation window is set at setup, before the item store holds any version, and after that only from the stored setting (REQ-SEC-072
    // item 2). Setup has already checked the configured value against 1 to 24 hours. Unset: the stored default of 8 hours stays.
    const window = keys.cfg.readLogWindowSeconds;
    if (window !== undefined && (await tx.query("select 1 from item_versions limit 1")).rowCount === 0) {
      await tx.query("update read_log_state set window_seconds = $1", [window]);
    }
    await writeAccountRows(deps, p, tx, { isAdmin: true, orgId: org });
    assertNotStalled(deps, p);
    const head = await setupAudit.audit.append(tx, floorRead, actions.accountCreateFirstAdmin({ actor, subject: p.handle }));
    await tx.query("commit");
    await finishAccount(deps, p);
    await setupAudit.audit.afterCommit(head);
    // A store whose org key an earlier release made has no marker: its storage is rewritten first (an empty `users` can hold the dead tuples of a rolled
    // back setup), and the marker follows (plan decision 1, Cass N6). A store whose key was made here has the marker already.
    if (!(await ring.marker())) {
      await rewriteStorage({ owner: pool });
      await ring.writeMarker();
    }
    if (opts.orgName !== undefined) await sealOrgName(pool, service, org, opts.orgName);
    return p.handle;
  } catch (err) {
    await client?.query("rollback").catch(() => undefined);
    if (err instanceof AuditUnavailable) throw new SetupRefused("setup refused: the first admin's audit record could not be written, so no admin was created. Run setup again.");
    if (err instanceof CreationStalled) throw new SetupRefused("setup refused: creating the admin took too long and was abandoned. Run setup again.");
    throw err;
  } finally {
    client?.release();
    await setupAudit.close();
    await ring.close();
    await service.close();
  }
}

export { CLAUDE_CODE_REDIRECTS };

/** The flags as given. A flag left out is absent: on a new client its default applies, on an existing one the stored value is kept (decision #320). */
export interface ClientArgs {
  clientId: string;
  name?: string;
  redirectUris?: string[];
}

/** Registration-time check: https, or http on a loopback host (a portless loopback entry is the base for any port, ruling #61). */
function checkRedirect(uri: string): void {
  let u: URL;
  try {
    u = new URL(uri);
  } catch {
    throw new SetupRefused(`redirect URI is not a URL: ${uri}`);
  }
  if (u.protocol !== "https:" && !isPlainLoopbackUri(uri)) throw new SetupRefused(`redirect URI must be https or http on a loopback host: ${uri}`);
  if (u.username || u.password || u.hash || uri.includes("#")) throw new SetupRefused(`redirect URI must have no userinfo or fragment: ${uri}`);
}

/** REQ-PRIN-035 item 2: 1 to 64 ASCII letters, digits, `-` and `_`, so that the ID in a notice to an admin cannot be read as a link or an address. */
const CLIENT_ID_PATTERN = /^[A-Za-z0-9_-]{1,64}$/;
const NO_FIRST_ADMIN = "first-run setup has not made the first admin: run `witan setup --admin <username>` first";

/** Everything the command refuses before it touches the database: the ID, the redirect URIs and the name. Throws `SetupRefused`. */
function checkClientArgs(c: ClientArgs): void {
  if (c.clientId.startsWith("https://")) throw new SetupRefused("an https client ID is a client metadata document, not a registered client");
  if (!CLIENT_ID_PATTERN.test(c.clientId))
    throw new SetupRefused("client ID must be 1 to 64 characters, each an ASCII letter, a digit, - or _ (a client that an earlier release registered under another ID keeps working but cannot be changed by this command)");
  if (c.redirectUris?.length === 0) throw new SetupRefused("at least one redirect URI is required");
  c.redirectUris?.forEach(checkRedirect);
  // REQ-PRIN-034 item 2: a name the deployment gives is refused over its limit, counted in code points; nothing is written.
  if (c.name !== undefined && Array.from(c.name).length > CLIENT_NAME_MAX) throw new SetupRefused(`the client name is longer than ${CLIENT_NAME_MAX} characters`);
  // A blank name (empty or White_Space only, as REQ-PRIN-034 item 4 tests it) would reach provenance against AgentRef.name minLength 1.
  if (c.name !== undefined && /^\p{White_Space}*$/u.test(c.name)) throw new SetupRefused("the client name is empty");
}

export interface SetupClientDeps {
  pool: Pool;
  audit: Pick<Audit, "beginFloor" | "append" | "afterCommit" | "newActionId">;
  clock: Clock;
}

/**
 * Registers a public client that uses PKCE and no secret, or changes a registered one (REQ-PRIN-035). For apps that cannot publish a client ID metadata
 * document. It refuses before first-run setup has made the first admin, writes nothing for a request that changes nothing, and otherwise writes the
 * `client.register` record and a notice for every admin in the transaction of the change; with no record there is no change.
 */
export async function runSetupClient(d: SetupClientDeps, c: ClientArgs): Promise<ClientChange> {
  checkClientArgs(c);
  try {
    return await registerClientAudited(d, c);
  } catch (e) {
    if (e instanceof NoFirstAdmin) throw new SetupRefused(NO_FIRST_ADMIN);
    if (e instanceof AuditUnavailable) throw new SetupRefused("the audit log is unavailable, and nothing is done without its record");
    throw e;
  }
}

const FIELD_WORDS = { auth_method: "authentication method", name: "display name", redirect_uris: "redirect URIs" } as const;
const fieldList = (fs: readonly (keyof typeof FIELD_WORDS)[]): string => fs.map((f) => FIELD_WORDS[f]).join(", ");

export interface SetupClientCommandDeps {
  cfg: Config;
  clock: Clock;
  out: (m: string) => void;
  err: (m: string) => void;
}

/** `witan setup client ...` on the host, with the owner's database login and the key file (as `witan reenable`). Returns the exit status: 0 done, 1 refused or failed, 64 usage. */
export async function runSetupClientCommand(argv: readonly string[], deps: SetupClientCommandDeps): Promise<number> {
  let args: ClientArgs;
  try {
    args = parseClientArgs([...argv]);
  } catch (e) {
    if (e instanceof SetupRefused) {
      deps.err(e.message);
      return EXIT.usage;
    }
    throw e;
  }
  const refuse = (why: string): number => {
    deps.err(`setup client refused: ${why}`);
    return EXIT.failed;
  };
  let pool: Pool | undefined;
  let closeAudit: (() => Promise<void>) | undefined;
  try {
    checkClientArgs(args);
    await refuseOrdinaryOwner(ownerUrls(deps.cfg));
    pool = createPool(deps.cfg);
    // Before the key file is used: the message for a deployment that has no admin yet is the one that names the command to run.
    if ((await pool.query("select 1 from users where is_admin limit 1")).rowCount === 0) throw new SetupRefused(NO_FIRST_ADMIN);
    const keys = await ownerAuditKeys(deps.cfg, deps.clock, { log: deps.err });
    if (!keys) throw new SetupRefused("the keyring holds no audit key for this brain");
    const opened = openSetupAudit({ cfg: deps.cfg, clock: deps.clock, log: deps.err, pool }, keys);
    closeAudit = opened.close;
    const r = await runSetupClient({ pool, audit: opened.audit, clock: deps.clock }, args);
    const kept = r.change === "added" ? "" : r.kept.length > 0 ? `; kept: ${fieldList(r.kept)}` : "";
    if (r.change === "unchanged") deps.out(`client "${args.clientId}" is already registered with these values; nothing was changed${kept}${r.kept.length > 0 ? " (not given, so not checked)" : ""}`);
    else {
      deps.out(
        r.change === "added"
          ? `client "${args.clientId}" registered with ${(args.redirectUris ?? CLAUDE_CODE_REDIRECTS).join(", ")}`
          : `client "${args.clientId}" changed: ${fieldList(r.fields)}${kept}`,
      );
      if (r.change === "changed" && r.fields.includes("redirect_uris")) deps.out("If the redirect hosts changed, an approved agent of this client is set back to new at its next sign-in.");
      deps.out("Every admin is told at their next sign-in.");
      deps.out(NO_CHANNEL_WARNING);
    }
    return EXIT.ok;
  } catch (e) {
    if (e instanceof SetupRefused) return refuse(e.message);
    if (e instanceof StartupRefusal) return refuse(e.message);
    if (e instanceof LocalOperatorUnavailable) return refuse("the operating system user running this command cannot be named");
    return refuse(`the key file, the keyring or the database could not be used (${failureClass(e)}), and nothing is done without its record`);
  } finally {
    await closeAudit?.().catch(() => undefined);
    await pool?.end().catch(() => undefined);
  }
}

const CLIENT_USAGE = "usage: witan setup client --id <client_id> [--name <name>] [--redirect <uri>]...";

/** Strict: an unknown flag, a stray argument, a flag without a value or a repeated --id or --name is refused before anything is written. */
export function parseClientArgs(argv: string[]): ClientArgs {
  const bad = (why: string) => new SetupRefused(`${why}\n${CLIENT_USAGE}`);
  let clientId: string | undefined;
  let name: string | undefined;
  const redirects: string[] = [];
  for (let i = 0; i < argv.length; i += 2) {
    const flag = argv[i] as string;
    if (flag !== "--id" && flag !== "--name" && flag !== "--redirect") throw bad(`unknown argument: ${flag}`);
    const value = argv[i + 1];
    if (value === undefined || value === "" || value.startsWith("--")) throw bad(`${flag} needs a value`);
    if (flag === "--redirect") redirects.push(value);
    else if (flag === "--id") {
      if (clientId !== undefined) throw bad("--id given twice");
      clientId = value;
    } else {
      if (name !== undefined) throw bad("--name given twice");
      name = value;
    }
  }
  if (!clientId) throw bad("--id is required");
  // A repeated --redirect is one URI. An omitted --name or --redirect stays omitted: whether it takes a default or the stored value is decided in the transaction.
  const unique = [...new Set(redirects)];
  return { clientId, ...(name !== undefined ? { name } : {}), ...(unique.length > 0 ? { redirectUris: unique } : {}) };
}

/** The numbers the server declares for sign-in throttling (REQ-SEC-062 item 1, TC-AUTH-030): printed by `witan setup --limits`. */
export function describeLimits(cfg: Config): string[] {
  const t = cfg.signin;
  return [
    "sign-in throttling (REQ-SEC-062):",
    `  wait after the first failed password attempt on an account: ${String(t.waitsSeconds[0])} seconds`,
    `  longest wait: ${String(t.waitsSeconds[t.waitsSeconds.length - 1])} seconds (waits: ${t.waitsSeconds.join(", ")})`,
    `  consecutive failures after which password sign-in is disabled for the account: ${String(t.maxFailures)}`,
    `  consecutive wrong second-factor codes after which the account's TOTP factor is disabled: ${String(t.factorMaxFailures ?? t.maxFailures)}`,
    "  password sign-in that was disabled is turned back on, on this host, with: witan reenable --user <name>",
    `  failed attempts from one source, across all accounts, per ${String(t.counterWindowSeconds)} seconds: ${String(t.sourceFailureLimit)}`,
    `  trusted proxies: ${t.trustedProxies.length === 0 ? "none" : t.trustedProxies.join(", ")}`,
    "  device token failures: not applicable, no device token is issued",
  ];
}

async function readStdin(): Promise<string> {
  const chunks: Buffer[] = [];
  for await (const c of process.stdin) chunks.push(c as Buffer);
  return Buffer.concat(chunks).toString("utf8").replace(/\r?\n$/, "");
}

async function main(): Promise<void> {
  if (process.argv[2] === "client") {
    const cfg = loadConfig(process.env);
    // The database is migrated before the command reads it, as every `witan` command does; a usage error stops it first.
    try {
      parseClientArgs(process.argv.slice(3));
    } catch (e) {
      if (e instanceof SetupRefused) {
        console.error(e.message);
        exitAfterFlush(EXIT.usage);
        return;
      }
      throw e;
    }
    await runMigrations(cfg);
    const code = await runSetupClientCommand(process.argv.slice(3), { cfg, clock: systemClock, out: (m) => console.log(m), err: (m) => console.error(m) });
    if (code !== EXIT.ok) exitAfterFlush(code);
    return;
  }
  if (process.argv.includes("--limits")) {
    for (const line of describeLimits(loadConfig(process.env))) console.log(line);
    return;
  }
  const i = process.argv.indexOf("--admin");
  const admin = i >= 0 ? process.argv[i + 1] : undefined;
  if (!admin) throw new SetupRefused("usage: witan setup --admin <username> [--org-name <name>]  (password on stdin)");
  const n = process.argv.indexOf("--org-name");
  const orgName = n >= 0 ? process.argv[n + 1] : undefined;
  if (n >= 0 && !orgName) throw new SetupRefused("--org-name needs a value");
  const cfg = loadConfig(process.env);
  await runMigrations(cfg);
  const pool = createPool(cfg);
  try {
    await runSetup(pool, { admin, password: await readStdin(), ...(orgName ? { orgName } : {}) }, { cfg, clock: systemClock, log: (m) => console.log(m) });
    console.log(`admin "${admin}" created`);
    console.log(NO_CHANNEL_WARNING);
    console.log(FIRST_FACTOR_NOTICE);
  } finally {
    await pool.end();
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch((err: unknown) => {
    console.error(err instanceof Error ? err.message : err);
    exitAfterFlush(1);
  });
}
