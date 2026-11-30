// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import type { FastifyInstance } from "fastify";
import type { Pool } from "pg";
import { createSessions, type Sessions } from "./auth/sessions.js";
import type { Clock } from "./clock.js";
import { loadConfig, type Config } from "./config.js";
import { runMigrations } from "./db/migrate.js";
import { createPool } from "./db/pool.js";
import { BuiltinDirectory } from "./directory/builtin.js";
import { buildApp } from "./http/app.js";
import type { CimdDeps } from "./oauth/cimd.js";

export interface Server {
  cfg: Config;
  pool: Pool;
  app: FastifyInstance;
  sessions: Sessions;
}

/** Migrates, then builds the app with the built-in directory. The one wiring used by every entry point. */
export async function createServer(env: NodeJS.ProcessEnv, clock: Clock, extra: { cimd?: CimdDeps } = {}): Promise<Server> {
  const cfg = loadConfig(env);
  await runMigrations(cfg);
  const pool = createPool(cfg);
  const sessions = createSessions(pool, clock);
  const app = buildApp({
    cfg,
    pool,
    clock,
    directory: new BuiltinDirectory(pool),
    sessions,
    ...(extra.cimd ? { cimd: extra.cimd } : {}),
  });
  return { cfg, pool, app, sessions };
}
