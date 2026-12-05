// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import pg from "pg";
import { StartupRefusal } from "../crypto/key-service.js";
import type { Config } from "../config.js";

/**
 * The owner role runs the migrations, the startup key-state checks and every whole-store check of setup, `witan audit finish-setup` and `witan restore`,
 * so forced row-level security must not hide rows from it: refuse unless it is a superuser or has BYPASSRLS. The keyring URL is checked against the
 * `postgres` database, because the keyring database may not exist yet at the first start.
 */
export async function refuseOrdinaryOwner(urls: string[]): Promise<void> {
  for (const url of urls) {
    const c = new pg.Client({ connectionString: url });
    await c.connect();
    try {
      const { rows } = await c.query<{ ok: boolean }>("select (rolsuper or rolbypassrls) as ok from pg_roles where rolname = current_user");
      if (rows[0]?.ok !== true) {
        throw new StartupRefusal(
          "owner_role",
          "witan: cannot continue. The database role the migrations run as has neither SUPERUSER nor BYPASSRLS.\nRow-level security is forced on the item tables, and the checks of the whole store would see no rows. Use a role with one of them.",
        );
      }
    } finally {
      await c.end().catch(() => undefined);
    }
  }
}

/** The two owner connections of a deployment, as the check takes them. */
export const ownerUrls = (cfg: Pick<Config, "databaseUrl" | "keyringDatabaseUrl">): string[] => [cfg.databaseUrl, cfg.keyringDatabaseUrl.replace(/\/[^/?]*(\?|$)/, "/postgres$1")];
