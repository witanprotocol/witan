// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The database roles of a running server (Task 4). The owner role in DATABASE_URL migrates and runs the startup key-state checks; the server
// itself runs as `witan_app`, under forced row-level security.
import pg from "pg";
import type { Config } from "../config.js";

export const APP_ROLE = "witan_app";
export const INDEXER_ROLE = "witan_indexer";
export const KEYRING_INDEXER_ROLE = "witan_keyring_indexer";

function asRole(url: string, role: string, password: string): string {
  const u = new URL(url);
  u.username = role;
  u.password = password;
  return u.toString();
}

/**
 * The config the running server uses: the item store and the keyring as `witan_app`. With no app password it is the owner config unchanged,
 * which is for tests that build components directly; `createServer` refuses to start without one.
 */
export function runtimeConfig(cfg: Config): Config {
  if (cfg.appDbPassword === undefined) return cfg;
  return {
    ...cfg,
    databaseUrl: asRole(cfg.databaseUrl, APP_ROLE, cfg.appDbPassword),
    keyringDatabaseUrl: asRole(cfg.keyringDatabaseUrl, APP_ROLE, cfg.appDbPassword),
  };
}

/**
 * Gives the app role its login and password, on an owner connection that is closed again. Roles are cluster-wide, so one call covers the item
 * store and the keyring. The statement is built by Postgres with %L quoting from a bound parameter; the password is never pasted into SQL here.
 */
export async function provisionAppRole(cfg: Config): Promise<void> {
  if (cfg.appDbPassword === undefined) throw new Error("WITAN_APP_DB_PASSWORD is required");
  const owner = new pg.Client({ connectionString: cfg.databaseUrl });
  await owner.connect();
  try {
    const { rows } = await owner.query<{ stmt: string }>("select format('alter role %I login password %L', $1::text, $2::text) as stmt", [APP_ROLE, cfg.appDbPassword]);
    const stmt = rows[0]?.stmt;
    if (!stmt) throw new Error("could not build the role statement");
    await owner.query(stmt);
  } finally {
    await owner.end().catch(() => undefined);
  }
}

/**
 * The config of the projection rebuild (Task 6): the item store as `witan_indexer` and the keyring as `witan_keyring_indexer`. Null when no indexer
 * password is configured, in which case no rebuild can run and search stays `unavailable`.
 */
export function indexerConfig(cfg: Config): Config | null {
  if (cfg.indexerDbPassword === undefined) return null;
  return {
    ...cfg,
    databaseUrl: asRole(cfg.databaseUrl, INDEXER_ROLE, cfg.indexerDbPassword),
    keyringDatabaseUrl: asRole(cfg.keyringDatabaseUrl, KEYRING_INDEXER_ROLE, cfg.indexerDbPassword),
  };
}

/** Gives the two rebuild roles their login, like `provisionAppRole`. A no-op without an indexer password. */
export async function provisionIndexerRoles(cfg: Config): Promise<void> {
  if (cfg.indexerDbPassword === undefined) return;
  const owner = new pg.Client({ connectionString: cfg.databaseUrl });
  await owner.connect();
  try {
    for (const role of [INDEXER_ROLE, KEYRING_INDEXER_ROLE]) {
      const { rows } = await owner.query<{ stmt: string }>("select format('alter role %I login password %L', $1::text, $2::text) as stmt", [role, cfg.indexerDbPassword]);
      const stmt = rows[0]?.stmt;
      if (!stmt) throw new Error("could not build the role statement");
      await owner.query(stmt);
    }
  } finally {
    await owner.end().catch(() => undefined);
  }
}
