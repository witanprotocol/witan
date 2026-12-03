// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors

export interface Config {
  /** The issuer and the base of the MCP canonical URI. */
  publicBaseUrl: URL;
  databaseUrl: string;
  /** The keyring database, a separate database so it can be backed up and deleted on its own (REQ-CRYPT-011). */
  keyringDatabaseUrl: string;
  /** Where the local key file is read from (REQ-CRYPT-119 item 3). The key itself has no environment-variable form. */
  kekFile: string;
  keyProvider: "local";
  /** The observation window W of REQ-SEC-035 in seconds, default 8 hours. Set on the owner connection at startup (OI-23: bounds are open). */
  readLogWindowSeconds: number;
  /**
   * The password the server gives the `witan_app` role at startup and then connects with (WITAN_APP_DB_PASSWORD). The running server uses
   * that role, never the owner role in DATABASE_URL, which only migrates and runs the startup key-state checks. Unset: `createServer` refuses.
   */
  appDbPassword: string | undefined;
  /**
   * The password of the two projection-rebuild roles, `witan_indexer` (item store) and `witan_keyring_indexer` (keyring), which the server gives
   * them at startup (WITAN_INDEXER_DB_PASSWORD). Unset: no rebuild can run, so search stays `unavailable` (fail closed).
   */
  indexerDbPassword: string | undefined;
  port: number;
  accessTokenTtlSeconds: number;
  /** Browser origins other than the server's own that may call /mcp (WITAN_ALLOWED_ORIGINS, comma separated). */
  allowedOrigins: string[];
}

export const MAX_ACCESS_TOKEN_TTL_SECONDS = 900;

function required(env: NodeJS.ProcessEnv, name: string): string {
  const v = env[name];
  if (v === undefined || v === "") throw new Error(`${name} is required`);
  return v;
}

function integer(env: NodeJS.ProcessEnv, name: string, fallback: number): number {
  const raw = env[name];
  if (raw === undefined || raw === "") return fallback;
  if (!/^\d+$/.test(raw)) throw new Error(`${name} must be a positive integer`);
  return Number(raw);
}

export function loadConfig(env: NodeJS.ProcessEnv): Config {
  const publicBaseUrl = new URL(required(env, "WITAN_PUBLIC_BASE_URL"));
  const databaseUrl = required(env, "DATABASE_URL");
  const keyringDatabaseUrl = required(env, "WITAN_KEYRING_DATABASE_URL");
  const kekFile = env["WITAN_KEK_FILE"] || "/run/secrets/witan_kek";
  const keyProvider = env["WITAN_KEY_PROVIDER"] || "local";
  if (keyProvider !== "local") throw new Error("WITAN_KEY_PROVIDER must be local: no other key provider is built yet");
  const readLogWindowSeconds = integer(env, "WITAN_READ_LOG_WINDOW_SECONDS", 28_800);
  if (readLogWindowSeconds < 60) throw new Error("WITAN_READ_LOG_WINDOW_SECONDS must be at least 60");
  const appDbPassword = env["WITAN_APP_DB_PASSWORD"] || undefined;
  if (appDbPassword !== undefined && appDbPassword.length < 8) throw new Error("WITAN_APP_DB_PASSWORD must be at least 8 characters");
  const indexerDbPassword = env["WITAN_INDEXER_DB_PASSWORD"] || undefined;
  if (indexerDbPassword !== undefined && indexerDbPassword.length < 8) throw new Error("WITAN_INDEXER_DB_PASSWORD must be at least 8 characters");
  const port = integer(env, "PORT", 3000);
  const accessTokenTtlSeconds = integer(
    env,
    "WITAN_ACCESS_TOKEN_TTL_SECONDS",
    MAX_ACCESS_TOKEN_TTL_SECONDS,
  );
  if (accessTokenTtlSeconds < 1 || accessTokenTtlSeconds > MAX_ACCESS_TOKEN_TTL_SECONDS) {
    throw new Error(
      `WITAN_ACCESS_TOKEN_TTL_SECONDS must be between 1 and ${MAX_ACCESS_TOKEN_TTL_SECONDS} (REQ-SEC-008)`,
    );
  }
  const allowedOrigins = (env["WITAN_ALLOWED_ORIGINS"] ?? "")
    .split(",")
    .map((o) => o.trim())
    .filter((o) => o !== "")
    .map((o) => {
      const u = new URL(o);
      if (u.origin === "null" || u.origin !== o.replace(/\/$/, "")) throw new Error(`WITAN_ALLOWED_ORIGINS entry "${o}" must be a bare origin`);
      return u.origin;
    });
  return { publicBaseUrl, databaseUrl, keyringDatabaseUrl, kekFile, keyProvider, readLogWindowSeconds, appDbPassword, indexerDbPassword, port, accessTokenTtlSeconds, allowedOrigins };
}
