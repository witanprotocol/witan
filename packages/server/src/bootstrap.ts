// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import type { FastifyInstance } from "fastify";
import pg from "pg";
import type { Pool } from "pg";
import { createSessions, type Sessions } from "./auth/sessions.js";
import type { Clock } from "./clock.js";
import { loadConfig, type Config } from "./config.js";
import { StartupRefusal, refuseDebugOptions, unlockKeys, type KeyService } from "./crypto/key-service.js";
import { runItemMigrations, runKeyringMigrations } from "./db/migrate.js";
import { createPool } from "./db/pool.js";
import { BuiltinDirectory } from "./directory/builtin.js";
import { buildApp } from "./http/app.js";
import type { CimdDeps } from "./oauth/cimd.js";

export interface Server {
  cfg: Config;
  pool: Pool;
  app: FastifyInstance;
  sessions: Sessions;
  keys: KeyService;
}

/**
 * The owner role runs the migrations and the startup key-state checks, so forced row-level security must not hide rows from it: refuse
 * to start unless it is a superuser or has BYPASSRLS (Task 4 keeps this refusal when the app role is split out).
 */
async function refuseOrdinaryOwner(urls: string[]): Promise<void> {
  for (const url of urls) {
    const c = new pg.Client({ connectionString: url });
    await c.connect();
    try {
      const { rows } = await c.query<{ ok: boolean }>("select (rolsuper or rolbypassrls) as ok from pg_roles where rolname = current_user");
      if (rows[0]?.ok !== true) {
        throw new StartupRefusal(
          "owner_role",
          "witan: cannot start. The database role the migrations run as has neither SUPERUSER nor BYPASSRLS.\nRow-level security is forced on the item tables, and the startup key-state checks would see no rows. Use a role with one of them.",
        );
      }
    } finally {
      await c.end().catch(() => undefined);
    }
  }
}

/**
 * Startup order (Task 1): config, debug-option refusal, owner-role check, item-store migrations, keyring migrations, unlock keys, then
 * the app. Task 3 adds `readlog.purge()` after the item-store migrations; later tasks add the signing key and projection check.
 * Throws a `StartupRefusal` for any failed key-state check; the entry point exits non-zero before listening.
 */
export async function createServer(env: NodeJS.ProcessEnv, clock: Clock, extra: { cimd?: CimdDeps; log?: (m: string) => void } = {}): Promise<Server> {
  const cfg = loadConfig(env);
  refuseDebugOptions(env, process.execArgv);
  await refuseOrdinaryOwner([cfg.databaseUrl, cfg.keyringDatabaseUrl.replace(/\/[^/?]*(\?|$)/, "/postgres$1")]);
  await runItemMigrations(cfg);
  await runKeyringMigrations(cfg);
  const keys = await unlockKeys(cfg, clock, extra.log ? { log: extra.log } : {});
  const pool = createPool(cfg);
  const sessions = createSessions(pool, clock);
  const app = buildApp({
    cfg,
    pool,
    keys,
    clock,
    directory: new BuiltinDirectory(pool),
    sessions,
    ...(extra.cimd ? { cimd: extra.cimd } : {}),
  });
  // The 15-minute key re-check, and the pickup of a key that setup creates after the server started.
  const timer = setInterval(() => void keys.tick().catch(() => undefined), 30_000);
  timer.unref();
  app.addHook("onClose", async () => {
    clearInterval(timer);
    await keys.close();
  });
  return { cfg, pool, app, sessions, keys };
}
