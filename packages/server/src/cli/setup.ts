// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { pathToFileURL } from "node:url";
import type { Pool } from "pg";
import { loadConfig } from "../config.js";
import { createPool } from "../db/pool.js";
import { runMigrations } from "../db/migrate.js";
import { hashPassword, newPersonHandle } from "../directory/builtin.js";
import { ensureOrgId } from "../directory/org.js";
import type { PersonHandle } from "../directory/types.js";

/** Minimum length when the password is the only factor, counted in Unicode code points (not UTF-16 units). */
export const MIN_PASSWORD_LENGTH = 15;
const SETUP_LOCK = 7_340_001;

export class SetupRefused extends Error {}

/** Creates the first admin. Refuses if any user exists. */
export async function runSetup(pool: Pool, opts: { admin: string; password: string }): Promise<PersonHandle> {
  if (opts.admin.trim() === "") throw new SetupRefused("admin username is required");
  if ([...opts.password].length < MIN_PASSWORD_LENGTH) {
    throw new SetupRefused(`password must be at least ${MIN_PASSWORD_LENGTH} characters`);
  }
  const passwordHash = await hashPassword(opts.password);
  const client = await pool.connect();
  try {
    await client.query("begin");
    await client.query("select pg_advisory_xact_lock($1)", [SETUP_LOCK]);
    const existing = await client.query("select 1 from users limit 1");
    if (existing.rowCount !== 0) throw new SetupRefused("setup refused: a user already exists");
    await ensureOrgId(client);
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

async function readStdin(): Promise<string> {
  const chunks: Buffer[] = [];
  for await (const c of process.stdin) chunks.push(c as Buffer);
  return Buffer.concat(chunks).toString("utf8").replace(/\r?\n$/, "");
}

async function main(): Promise<void> {
  const i = process.argv.indexOf("--admin");
  const admin = i >= 0 ? process.argv[i + 1] : undefined;
  if (!admin) throw new SetupRefused("usage: witan setup --admin <username>  (password on stdin)");
  const cfg = loadConfig(process.env);
  await runMigrations(cfg);
  const pool = createPool(cfg);
  try {
    await runSetup(pool, { admin, password: await readStdin() });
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
