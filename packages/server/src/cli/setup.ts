// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { pathToFileURL } from "node:url";
import type { Pool } from "pg";
import { systemClock, type Clock } from "../clock.js";
import { loadConfig, type Config } from "../config.js";
import { KeyFileError, LocalKeyProvider } from "../crypto/local-provider.js";
import { actions, AuditUnavailable, localOperatorActor } from "../audit/index.js";
import { LocalOperatorUnavailable } from "../audit/actor.js";
import { AuditSetupRefused, openSetupAudit, RESTORE_HINT, startAuditAtSetup } from "../audit/setup.js";
import { createOrgKey, itemStoreHoldsData, unlockKeys, type OwnerAuditKeys } from "../crypto/key-service.js";
import { assertScopeNameAllowed, ReservedScopeName } from "../items/scope-names.js";
import { ensureOrgScope, ensurePrivateScope, setOrgScopeName } from "../items/store.js";
import { createKeyringOwner } from "../keyring/store.js";
import { createPool } from "../db/pool.js";
import { provisionAppRole } from "../db/roles.js";
import { ownerUrls, refuseOrdinaryOwner } from "../db/owner-role.js";
import { runMigrations } from "../db/migrate.js";
import { hashPassword, newPersonHandle } from "../directory/builtin.js";
import { ensureOrgId } from "../directory/org.js";
import type { PersonHandle } from "../directory/types.js";
import { registerClient } from "../oauth/clients.js";
import { isPlainLoopbackUri } from "../oauth/redirect.js";

/** Minimum length when the password is the only factor, counted in Unicode code points (not UTF-16 units). */
export const MIN_PASSWORD_LENGTH = 15;
const SETUP_LOCK = 7_340_001;
const USER_EXISTS = `setup refused: a user already exists, so setup is already complete. If the keyring or the audit log was lost, ${RESTORE_HINT}`;

export class SetupRefused extends Error {}

/** Printed on its own screen after the success line (REQ-CRYPT-063, REQ-CRYPT-120 item 5). Wording from BP-23; no key byte and no key ID. */
/** REQ-SEC-062 item 4: with no out-of-band channel, a notice about a change to an account waits for the next sign-in. Printed by `witan setup`. */
export const NO_CHANNEL_WARNING =
  "warning: no out-of-band channel (such as email) is configured. A notice about a change to an account (a factor added or removed, a password sign-in turned back on, a recovery code used) is shown only at the next sign-in of each recipient.";

export function recoveryReminder(keyFileHostPath = "deploy/compose/secrets/witan-kek"): string {
  return [
    "Your brain is set up.",
    "",
    "IMPORTANT: back up your key file now.",
    "",
    `  File: ${keyFileHostPath}`,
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
}

/**
 * Keyring first (org key v1 with the org ID about to be used, shared epoch 1, key log), then the item store. Safe to re-run: an org key
 * whose org ID has no org row is completed with that ID, and a second org key is never made. Returns the org ID to use.
 */
async function setupKeyringHalf(pool: Pool, keys: SetupKeys): Promise<string> {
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

/** The name is sealed under the scope metadata key, so this opens the keys the way the server does at startup. A failure leaves the default name. */
async function sealOrgName(pool: Pool, keys: SetupKeys, orgId: string, name: string): Promise<void> {
  const service = await unlockKeys(keys.cfg, keys.clock, { log: keys.log });
  try {
    await setOrgScopeName(pool, service, orgId, name);
  } finally {
    await service.close();
  }
}

/** The last thing setup tells the first admin (REQ-SEC-017 item 3): the account has no second factor yet, and where to add one. */
export const FIRST_FACTOR_NOTICE = `Next: sign in at ${"/signin"} and add a second factor now (an authenticator app or a passkey) at ${"/account/factors"}. The sign-in asks again at every visit until you have one, and shows your recovery codes once.`;

/** Creates the first admin. Refuses if any user exists. */
export async function runSetup(
  pool: Pool,
  opts: { admin: string; password: string; orgName?: string },
  keys?: SetupKeys,
): Promise<PersonHandle> {
  if (opts.admin.trim() === "") throw new SetupRefused("admin username is required");
  // The whole-store checks below see every row only through an owner that row-level security does not filter (fix round 3, Kai R2-2).
  if (keys) await refuseOrdinaryOwner(ownerUrls(keys.cfg));
  // The first admin's record is written through the serving role (as the server writes every record), and setup runs before the server has ever started, so
  // the role has no login yet: setup gives it one, from the same password the server uses. Checked before anything is written (D8 finding, fix round 3).
  if (keys && keys.cfg.appDbPassword === undefined) throw new SetupRefused("WITAN_APP_DB_PASSWORD is required: the first admin's record is written through the serving role");
  // Right after that check and before any keyring write, so a role the owner cannot alter refuses with nothing left behind (Kai and Cass, final set item 4).
  if (keys) await provisionAppRole(keys.cfg);
  if (opts.orgName !== undefined) {
    // Checked on the plaintext before anything is written; a refused name leaves no org, no scope and no key behind (REQ-ITEM-014).
    if (!keys) throw new SetupRefused("an organisation name needs the key settings: it is stored sealed");
    try {
      assertScopeNameAllowed(opts.orgName);
    } catch (e) {
      if (e instanceof ReservedScopeName) throw new SetupRefused('the organisation name "Private" is reserved for private scopes: choose another');
      if (e instanceof RangeError) throw new SetupRefused(e.message);
      throw e;
    }
  }
  if ([...opts.password].length < MIN_PASSWORD_LENGTH) {
    throw new SetupRefused(`password must be at least ${MIN_PASSWORD_LENGTH} characters`);
  }
  const passwordHash = await hashPassword(opts.password);
  let actor: ReturnType<typeof localOperatorActor> | undefined;
  if (keys) {
    // Before anything is written to the keyring or the log (fix round 1 item 6): a user means setup is complete, or that the keyring or the log was lost.
    if ((await pool.query("select 1 from users limit 1")).rowCount !== 0) throw new SetupRefused(USER_EXISTS);
    // The first admin's record names the host user: resolved now, so a host the system cannot name refuses before any write.
    try {
      actor = localOperatorActor();
    } catch (e) {
      if (e instanceof LocalOperatorUnavailable) throw new SetupRefused("setup refused: the operating system user running this command cannot be named");
      throw e;
    }
  }
  const orgId = keys ? await setupKeyringHalf(pool, keys) : undefined;
  let auditKeys: OwnerAuditKeys | undefined;
  if (keys) {
    // REQ-AUD-025: after the org key, epoch 1 and the start marker, append audit.start and replace the marker by the chain floor. With neither a
    // marker nor a floor this refuses and changes nothing (a log is never started over an org key that has no marker). A floor already at seq 1 is a
    // setup that stopped before the first admin: it goes on only under the conditions of OI-35, which `startAuditAtSetup` checks.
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
  }
  // The first admin and its record in one transaction (OI-35, REQ-AUD-020): the append is the last statement, the floor is raised after the commit.
  const setupAudit = keys && auditKeys ? openSetupAudit({ cfg: keys.cfg, clock: keys.clock, log: keys.log, pool }, auditKeys) : undefined;
  const floorRead = setupAudit ? await setupAudit.audit.beginFloor() : undefined;
  const client = await pool.connect();
  try {
    await client.query("begin");
    await client.query("select pg_advisory_xact_lock($1)", [SETUP_LOCK]);
    const existing = await client.query("select 1 from users limit 1");
    if (existing.rowCount !== 0) throw new SetupRefused(USER_EXISTS);
    const org = await ensureOrgId(client, orgId);
    await ensureOrgScope(client, org);
    // The observation window is set at setup, before the item store holds any version, and after that only from the stored setting (REQ-SEC-072
    // item 2). Setup has already checked the configured value against 1 to 24 hours. Unset: the stored default of 8 hours stays.
    const window = keys?.cfg.readLogWindowSeconds;
    if (window !== undefined && (await client.query("select 1 from item_versions limit 1")).rowCount === 0) {
      await client.query("update read_log_state set window_seconds = $1", [window]);
    }
    const handle = newPersonHandle();
    const person = await client.query<{ id: string }>(
      "insert into persons (person_handle) values ($1) returning id",
      [handle],
    );
    await client.query(
      "insert into users (person_id, username, password_hash, is_admin) values ($1, $2, $3, true)",
      [person.rows[0]?.id, opts.admin, passwordHash],
    );
    await ensurePrivateScope(client, org, handle);
    let head;
    if (setupAudit && floorRead && actor) {
      head = await setupAudit.audit.append(client, floorRead, actions.accountCreateFirstAdmin({ actor, subject: handle }));
    }
    await client.query("commit");
    if (head) await setupAudit?.audit.afterCommit(head);
    if (opts.orgName !== undefined && keys) await sealOrgName(pool, keys, org, opts.orgName);
    return handle;
  } catch (err) {
    await client.query("rollback").catch(() => undefined);
    if (err instanceof AuditUnavailable) throw new SetupRefused("setup refused: the first admin's audit record could not be written, so no admin was created. Run setup again.");
    throw err;
  } finally {
    client.release();
    await setupAudit?.close();
  }
}

/** What stock Claude Code sends: a loopback URL with a port it picks (or the one given to `--callback-port`) and the path /callback. */
export const CLAUDE_CODE_REDIRECTS = ["http://localhost/callback", "http://127.0.0.1/callback"] as const;

export interface ClientArgs {
  clientId: string;
  name: string;
  redirectUris: string[];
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

/** Registers (or replaces) a public client that uses PKCE and no secret. For apps that cannot publish a client ID metadata document. */
export async function runSetupClient(pool: Pool, c: ClientArgs): Promise<void> {
  const clientId = c.clientId.trim();
  if (clientId === "" || /\s/.test(clientId)) throw new SetupRefused("client ID is required and has no spaces");
  if (clientId.startsWith("https://")) throw new SetupRefused("an https client ID is a client metadata document, not a registered client");
  if (c.redirectUris.length === 0) throw new SetupRefused("at least one redirect URI is required");
  c.redirectUris.forEach(checkRedirect);
  await registerClient(pool, { clientId, name: c.name, redirectUris: c.redirectUris });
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
  return {
    clientId,
    name: name ?? clientId,
    redirectUris: redirects.length > 0 ? redirects : [...CLAUDE_CODE_REDIRECTS],
  };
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
    "  password sign-in that was disabled is turned back on, on this host, with: witan reenable-signin --user <name> (node dist/cli/reenable.js)",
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
    const args = parseClientArgs(process.argv.slice(3));
    const cfg = loadConfig(process.env);
    await runMigrations(cfg);
    const pool = createPool(cfg);
    try {
      await runSetupClient(pool, args);
      console.log(`client "${args.clientId}" registered with ${args.redirectUris.join(", ")}`);
    } finally {
      await pool.end();
    }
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
    process.exit(1);
  });
}
