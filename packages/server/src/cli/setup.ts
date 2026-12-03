// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { pathToFileURL } from "node:url";
import type { Pool } from "pg";
import { systemClock, type Clock } from "../clock.js";
import { loadConfig, type Config } from "../config.js";
import { KeyFileError, LocalKeyProvider } from "../crypto/local-provider.js";
import { createOrgKey, sealedRowsExist } from "../crypto/key-service.js";
import { createKeyringOwner } from "../keyring/store.js";
import { createPool } from "../db/pool.js";
import { runMigrations } from "../db/migrate.js";
import { hashPassword, newPersonHandle } from "../directory/builtin.js";
import { ensureOrgId } from "../directory/org.js";
import type { PersonHandle } from "../directory/types.js";
import { registerClient } from "../oauth/clients.js";
import { isPlainLoopbackUri } from "../oauth/redirect.js";

/** Minimum length when the password is the only factor, counted in Unicode code points (not UTF-16 units). */
export const MIN_PASSWORD_LENGTH = 15;
const SETUP_LOCK = 7_340_001;

export class SetupRefused extends Error {}

/** Printed on its own screen after the success line (REQ-CRYPT-063, REQ-CRYPT-120 item 5). Wording from BP-23; no key byte and no key ID. */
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
      if ((await sealedRowsExist(pool)) || (await ring.otherKeysExist())) {
        throw new SetupRefused(
          "setup refused: this brain already holds sealed data or other keys but the keyring has no org key.\nRestore your keyring from its backup. No new org key was created.",
        );
      }
      orgId = existingRow ?? newPersonHandle();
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

/** Creates the first admin. Refuses if any user exists. */
export async function runSetup(pool: Pool, opts: { admin: string; password: string }, keys?: SetupKeys): Promise<PersonHandle> {
  if (opts.admin.trim() === "") throw new SetupRefused("admin username is required");
  if ([...opts.password].length < MIN_PASSWORD_LENGTH) {
    throw new SetupRefused(`password must be at least ${MIN_PASSWORD_LENGTH} characters`);
  }
  const passwordHash = await hashPassword(opts.password);
  const orgId = keys ? await setupKeyringHalf(pool, keys) : undefined;
  const client = await pool.connect();
  try {
    await client.query("begin");
    await client.query("select pg_advisory_xact_lock($1)", [SETUP_LOCK]);
    const existing = await client.query("select 1 from users limit 1");
    if (existing.rowCount !== 0) throw new SetupRefused("setup refused: a user already exists");
    await ensureOrgId(client, orgId);
    const handle = newPersonHandle();
    const person = await client.query<{ id: string }>(
      "insert into persons (person_handle) values ($1) returning id",
      [handle],
    );
    await client.query(
      "insert into users (person_id, username, password_hash, is_admin) values ($1, $2, $3, true)",
      [person.rows[0]?.id, opts.admin, passwordHash],
    );
    await client.query("commit");
    return handle;
  } catch (err) {
    await client.query("rollback").catch(() => undefined);
    throw err;
  } finally {
    client.release();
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
  const i = process.argv.indexOf("--admin");
  const admin = i >= 0 ? process.argv[i + 1] : undefined;
  if (!admin) throw new SetupRefused("usage: witan setup --admin <username>  (password on stdin)");
  const cfg = loadConfig(process.env);
  await runMigrations(cfg);
  const pool = createPool(cfg);
  try {
    await runSetup(pool, { admin, password: await readStdin() }, { cfg, clock: systemClock, log: (m) => console.log(m) });
    console.log(`admin "${admin}" created`);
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
