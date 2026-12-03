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
import { provisionAppRole, provisionIndexerRoles, runtimeConfig } from "./db/roles.js";
import { createKeyringStore } from "./keyring/store.js";
import { readLogStartup, startReadLogMaintenance } from "./items/read-log.js";
import { createSigner, lazySigner, type Signer } from "./oauth/signer.js";
import { BuiltinDirectory } from "./directory/builtin.js";
import { buildApp } from "./http/app.js";
import type { CimdDeps } from "./oauth/cimd.js";

export interface Server {
  cfg: Config;
  pool: Pool;
  app: FastifyInstance;
  sessions: Sessions;
  keys: KeyService;
  signer: Signer;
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
  // Before any key check: a server that then refuses to start has still removed the read log partitions that expired (REQ-CRYPT-118 item 3).
  await readLogStartup(cfg);
  await runKeyringMigrations(cfg);
  if (cfg.appDbPassword === undefined) {
    throw new StartupRefusal(
      "app_role",
      "witan: cannot start. WITAN_APP_DB_PASSWORD is not set.\nThe server runs as the witan_app database role, under row-level security, and never as the owner role in DATABASE_URL. Set a password of at least 8 characters.",
    );
  }
  await provisionAppRole(cfg);
  // The projection rebuild roles get their login too (a no-op without WITAN_INDEXER_DB_PASSWORD, in which case no rebuild can run).
  await provisionIndexerRoles(cfg);
  // Everything from here on runs as the app role: the key service's and the signing key's keyring connections, and the request pool. The owner
  // connections of the startup checks are closed inside unlockKeys before it returns.
  const runtime = runtimeConfig(cfg);
  const keys = await unlockKeys(cfg, clock, extra.log ? { log: extra.log } : {});
  const pool = createPool(runtime);
  const sessions = createSessions(pool, clock);
  // The signing key is created or loaded as soon as the keys are unlocked: now, or at pickup once setup has run (Task 1 pickup).
  const ring = createKeyringStore(runtime);
  const lazy = lazySigner();
  const startSigner = async (): Promise<void> => {
    lazy.set(
      await createSigner({
        keys,
        ring,
        clock,
        log: extra.log ?? (() => undefined),
        legacyDestroyedCount: async () => {
          const { rows } = await pool.query<{ destroyed_count: number }>("select destroyed_count from signing_key_upgrade_note");
          return rows[0]?.destroyed_count ?? 0;
        },
      }),
    );
  };
  if (keys.serving()) await startSigner();
  keys.onReady(startSigner);
  const app = buildApp({
    cfg,
    pool,
    keys,
    signer: lazy.signer,
    clock,
    directory: new BuiltinDirectory(pool),
    sessions,
    ...(extra.cimd ? { cimd: extra.cimd } : {}),
  });
  // The 15-minute key re-check, and the pickup of a key that setup creates after the server started.
  const timer = setInterval(() => void keys.tick().catch(() => undefined), 30_000);
  timer.unref();
  const maintenance = startReadLogMaintenance(pool, extra.log ?? (() => undefined));
  app.addHook("onClose", async () => {
    clearInterval(timer);
    maintenance.stop();
    await keys.close();
    await ring.close();
  });
  return { cfg, pool, app, sessions, keys, signer: lazy.signer };
}
