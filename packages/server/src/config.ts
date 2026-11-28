// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors

export interface Config {
  /** The issuer and the base of the MCP canonical URI. */
  publicBaseUrl: URL;
  databaseUrl: string;
  port: number;
  accessTokenTtlSeconds: number;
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
  return { publicBaseUrl, databaseUrl, port, accessTokenTtlSeconds };
}
