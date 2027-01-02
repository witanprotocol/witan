// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { assertProductionWaits, DEFAULT_WAITS_SECONDS, MAX_FAILURES_LIMIT, type ThrottleConfig } from "./accounts/waits.js";
import { trustedMatcher } from "./accounts/source.js";
import { parseErasureBound } from "./backup/retain.js";
import { normaliseBaseUrl } from "./search/openai-embedder.js";

/** The limit on tool calls (REQ-TOOL-014): what one window lets through for one person through one agent. */
export interface ToolLimits {
  callsPerMinute: number;
  callsPerDay: number;
  writesPerMinute: number;
  writesPerDay: number;
  rejectsPerHour: number;
  deletesPerHour: number;
}
export const DEFAULT_TOOL_LIMITS: Readonly<ToolLimits> = { callsPerMinute: 60, callsPerDay: 5000, writesPerMinute: 20, writesPerDay: 1000, rejectsPerHour: 5, deletesPerHour: 10 };
/** The highest value a setting takes, so that the limit cannot be set out of existence. */
const MAX_TOOL_LIMIT = 10_000;
const MAX_TOOL_DAY_LIMIT = 100_000;

export interface Config {
  /** The issuer and the base of the MCP canonical URI. */
  publicBaseUrl: URL;
  databaseUrl: string;
  /** The keyring database, a separate database so it can be backed up and deleted on its own (REQ-CRYPT-011). */
  keyringDatabaseUrl: string;
  /** Where the local key file is read from (REQ-CRYPT-119 item 3). The key itself has no environment-variable form. */
  kekFile: string;
  keyProvider: "local";
  /**
   * The observation window W of REQ-SEC-035 in seconds, only when WITAN_READ_LOG_WINDOW_SECONDS is set: 1 to 24 hours (REQ-SEC-072 item 1). Setup
   * stores it before the item store holds any version; the running server reads only its stored setting and logs a configured value that differs (item 2).
   */
  readLogWindowSeconds: number | undefined;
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
  /**
   * The deployment's ordered set of sensitivity labels (REQ-ITEM-031), from WITAN_LABELS as a JSON array of `{ "name", "rank" }`. Metadata only:
   * a label never takes part in an access decision (REQ-ITEM-030). Empty by default, so a write that names a label is `invalid_input` until an admin
   * configures some.
   */
  labels: ReadonlyArray<{ name: string; rank: number }>;
  /**
   * The embedding provider (ruling #152). `local` (the default) runs the model in this process from `modelDir` and sends nothing out. `openai-compatible`
   * sends note text and search queries to `baseUrl`; the key is read from `apiKeyFile` and has no environment-variable form.
   */
  embedder: { provider: "local"; modelDir: string } | { provider: "openai-compatible"; baseUrl: string; model: string; apiKeyFile: string };
  port: number;
  /** The erasure bound in days (REQ-CRYPT-061, WITAN_ERASURE_BOUND_DAYS): how long `witan backup` keeps a keyring backup, and what the admin page shows. */
  erasureBoundDays: number;
  /** The folder for the erasure log as a file, outside the database (REQ-CRYPT-132, WITAN_ERASURE_LOG_DIR). Unset: the server warns, and an admin is told once there is an entry. */
  erasureLogDir: string | undefined;
  /** The folder that `witan backup` writes to (WITAN_BACKUP_DIR). A restore and a load read the erasure logs in it. */
  backupDir: string;
  accessTokenTtlSeconds: number;
  /** Browser origins other than the server's own that may call /mcp (WITAN_ALLOWED_ORIGINS, comma separated). */
  allowedOrigins: string[];
  /**
   * The bounds of a version transition (REQ-CRYPT-032 item 4, Cass I4): the server-side `transaction_timeout` of the transition connection and the
   * monotonic elapsed-time limit, both in seconds and both well under the 900 s stale-wrap grace, so the sweep can never see a transition in flight
   * as a leftover.
   */
  transition: { transactionTimeoutSeconds: number; elapsedSeconds: number };
  /** Sign-in throttling (REQ-SEC-062). Production configuration only: the loader refuses a longest wait under an hour. */
  signin: ThrottleConfig;
  toolLimits: ToolLimits;
  /**
   * The operator's own password blocklist (WITAN_PASSWORD_BLOCKLIST_FILE, REQ-SEC-064): a mounted file, one entry per line, added to the shipped list.
   * Unset: only the shipped list. A file that cannot be read stops the start.
   */
  passwordBlocklistFile: string | undefined;
}

/** A transition bound may be at most half of the stale-wrap grace (900 s): "well under" it. */
export const MAX_TRANSITION_BOUND_SECONDS = 450;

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

/** WITAN_LABELS: a JSON array of `{ "name": 1 to 64 characters, "rank": integer >= 0 }`, names unique. Anything else refuses to start. */
function parseLabels(raw: string | undefined): Config["labels"] {
  if (raw === undefined || raw.trim() === "") return [];
  let v: unknown;
  try {
    v = JSON.parse(raw);
  } catch {
    throw new Error("WITAN_LABELS must be a JSON array of { name, rank }");
  }
  if (!Array.isArray(v)) throw new Error("WITAN_LABELS must be a JSON array of { name, rank }");
  const seen = new Set<string>();
  return v.map((e: unknown) => {
    const o = typeof e === "object" && e !== null ? (e as Record<string, unknown>) : {};
    const name = o["name"];
    const rank = o["rank"];
    if (typeof name !== "string" || [...name].length < 1 || [...name].length > 64 || !Number.isInteger(rank) || (rank as number) < 0 || seen.has(name)) {
      throw new Error("WITAN_LABELS entries need a unique name of 1 to 64 characters and an integer rank of 0 or more");
    }
    seen.add(name);
    return { name, rank: rank as number };
  });
}

function parseEmbedder(env: NodeJS.ProcessEnv): Config["embedder"] {
  // The key is never an environment variable: refusing it loudly beats an operator believing it was used.
  if (env["WITAN_EMBEDDER_API_KEY"] !== undefined) throw new Error("WITAN_EMBEDDER_API_KEY is not accepted: put the key in a file and set WITAN_EMBEDDER_API_KEY_FILE");
  const provider = env["WITAN_EMBEDDER"] || "local";
  if (provider === "local") {
    for (const n of ["WITAN_EMBEDDER_BASE_URL", "WITAN_EMBEDDER_MODEL", "WITAN_EMBEDDER_API_KEY_FILE"]) {
      if (env[n]) throw new Error(`${n} is set but WITAN_EMBEDDER is local`);
    }
    return { provider, modelDir: env["WITAN_EMBEDDER_MODEL_DIR"] || "/opt/witan/models/all-MiniLM-L6-v2" };
  }
  if (provider !== "openai-compatible") throw new Error("WITAN_EMBEDDER must be local or openai-compatible");
  if (env["WITAN_EMBEDDER_MODEL_DIR"]) throw new Error("WITAN_EMBEDDER_MODEL_DIR is set but WITAN_EMBEDDER is openai-compatible");
  const baseUrl = normaliseBaseUrl(required(env, "WITAN_EMBEDDER_BASE_URL"));
  const model = required(env, "WITAN_EMBEDDER_MODEL");
  if ([...model].length > 200 || [...model].some((c) => c.charCodeAt(0) < 32)) throw new Error("WITAN_EMBEDDER_MODEL must be a model name of at most 200 characters");
  return { provider, baseUrl, model, apiKeyFile: required(env, "WITAN_EMBEDDER_API_KEY_FILE") };
}

/**
 * The fallback passwords of deploy/compose/compose.yaml, which exist so that `docker compose up` works on one machine with nothing set. A server that
 * is reachable under any other name than localhost must not run on them (Sol-2): it refuses to start. The message names the variable, never a value.
 */
const COMPOSE_DEFAULTS = { POSTGRES_PASSWORD: "witan-local-dev", WITAN_APP_DB_PASSWORD: "witan-app-local-dev", WITAN_INDEXER_DB_PASSWORD: "witan-indexer-local-dev" } as const;

/** A host name of this computer only: what a browser elsewhere reads as its own machine. */
export const isLoopbackHostname = (host: string): boolean => host === "localhost" || host === "[::1]" || /^127(\.\d{1,3}){3}$/.test(host);

/** REQ-CRYPT-080: the address is `https`, or plain `http` for this computer only; no other scheme. The message gives no value of the setting. */
function refuseUnprotectedAddress(publicBaseUrl: URL): void {
  if (publicBaseUrl.protocol === "https:" || (publicBaseUrl.protocol === "http:" && isLoopbackHostname(publicBaseUrl.hostname))) return;
  throw new Error("WITAN_PUBLIC_BASE_URL must be an https address, for example https://brain.example.com, or, for a trial on this computer only, an http one such as http://localhost:3000");
}

function refuseComposeDefaults(publicBaseUrl: URL, v: { DATABASE_URL: string; WITAN_KEYRING_DATABASE_URL: string; WITAN_APP_DB_PASSWORD: string | undefined; WITAN_INDEXER_DB_PASSWORD: string | undefined }): void {
  const host = publicBaseUrl.hostname;
  if (isLoopbackHostname(host)) return;
  const passwordOf = (url: string): string | undefined => {
    try {
      return decodeURIComponent(new URL(url).password);
    } catch {
      return undefined;
    }
  };
  const used: string[] = [];
  if (passwordOf(v.DATABASE_URL) === COMPOSE_DEFAULTS.POSTGRES_PASSWORD || passwordOf(v.WITAN_KEYRING_DATABASE_URL) === COMPOSE_DEFAULTS.POSTGRES_PASSWORD) used.push("POSTGRES_PASSWORD");
  if (v.WITAN_APP_DB_PASSWORD === COMPOSE_DEFAULTS.WITAN_APP_DB_PASSWORD) used.push("WITAN_APP_DB_PASSWORD");
  if (v.WITAN_INDEXER_DB_PASSWORD === COMPOSE_DEFAULTS.WITAN_INDEXER_DB_PASSWORD) used.push("WITAN_INDEXER_DB_PASSWORD");
  if (used.length > 0) {
    throw new Error(`${used.join(", ")} still has the default of the compose file, and WITAN_PUBLIC_BASE_URL is not localhost: set ${used.length === 1 ? "it" : "each of them"} to a secret of your own`);
  }
}

export function loadConfig(env: NodeJS.ProcessEnv): Config {
  const publicBaseUrl = new URL(required(env, "WITAN_PUBLIC_BASE_URL"));
  refuseUnprotectedAddress(publicBaseUrl);
  const databaseUrl = required(env, "DATABASE_URL");
  const keyringDatabaseUrl = required(env, "WITAN_KEYRING_DATABASE_URL");
  const kekFile = env["WITAN_KEK_FILE"] || "/run/secrets/witan_kek";
  const keyProvider = env["WITAN_KEY_PROVIDER"] || "local";
  if (keyProvider !== "local") throw new Error("WITAN_KEY_PROVIDER must be local: no other key provider is built yet");
  const rawWindow = env["WITAN_READ_LOG_WINDOW_SECONDS"];
  const readLogWindowSeconds = rawWindow === undefined || rawWindow === "" ? undefined : integer(env, "WITAN_READ_LOG_WINDOW_SECONDS", 28_800);
  if (readLogWindowSeconds !== undefined && (readLogWindowSeconds < 3600 || readLogWindowSeconds > 86_400)) {
    throw new Error("WITAN_READ_LOG_WINDOW_SECONDS must be between 3600 (1 hour) and 86400 (24 hours)");
  }
  const appDbPassword = env["WITAN_APP_DB_PASSWORD"] || undefined;
  if (appDbPassword !== undefined && appDbPassword.length < 8) throw new Error("WITAN_APP_DB_PASSWORD must be at least 8 characters");
  const indexerDbPassword = env["WITAN_INDEXER_DB_PASSWORD"] || undefined;
  if (indexerDbPassword !== undefined && indexerDbPassword.length < 8) throw new Error("WITAN_INDEXER_DB_PASSWORD must be at least 8 characters");
  refuseComposeDefaults(publicBaseUrl, { DATABASE_URL: databaseUrl, WITAN_KEYRING_DATABASE_URL: keyringDatabaseUrl, WITAN_APP_DB_PASSWORD: appDbPassword, WITAN_INDEXER_DB_PASSWORD: indexerDbPassword });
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
  const transition = {
    transactionTimeoutSeconds: integer(env, "WITAN_TRANSITION_TIMEOUT_SECONDS", 60),
    elapsedSeconds: integer(env, "WITAN_TRANSITION_ELAPSED_SECONDS", 120),
  };
  for (const [name, v] of [["WITAN_TRANSITION_TIMEOUT_SECONDS", transition.transactionTimeoutSeconds], ["WITAN_TRANSITION_ELAPSED_SECONDS", transition.elapsedSeconds]] as const) {
    if (v < 1 || v > MAX_TRANSITION_BOUND_SECONDS) throw new Error(`${name} must be between 1 and ${MAX_TRANSITION_BOUND_SECONDS}: a transition must end well inside the 900 second stale wrap grace`);
  }
  const waitsRaw = env["WITAN_SIGNIN_WAITS_SECONDS"];
  const waitsSeconds = waitsRaw === undefined || waitsRaw === "" ? [...DEFAULT_WAITS_SECONDS] : waitsRaw.split(",").map((w) => (/^\d+$/.test(w.trim()) ? Number(w.trim()) : Number.NaN));
  assertProductionWaits(waitsSeconds);
  const maxFailures = integer(env, "WITAN_SIGNIN_MAX_FAILURES", MAX_FAILURES_LIMIT);
  if (maxFailures < 1 || maxFailures > MAX_FAILURES_LIMIT) throw new Error(`WITAN_SIGNIN_MAX_FAILURES must be between 1 and ${MAX_FAILURES_LIMIT} (REQ-SEC-062 item 3)`);
  const sourceFailureLimit = integer(env, "WITAN_SIGNIN_SOURCE_FAILURE_LIMIT", 200);
  if (sourceFailureLimit < 1) throw new Error("WITAN_SIGNIN_SOURCE_FAILURE_LIMIT must be at least 1");
  const trustedProxies = (env["WITAN_TRUSTED_PROXIES"] ?? "").split(",").map((p) => p.trim()).filter((p) => p !== "");
  trustedMatcher(trustedProxies); // throws on an entry that is not an address or a range
  const signin: ThrottleConfig = { waitsSeconds, maxFailures, sourceFailureLimit, counterWindowSeconds: 86_400, trustedProxies };
  const toolLimit = (name: string, fallback: number, max = MAX_TOOL_LIMIT): number => {
    const v = integer(env, name, fallback);
    if (v < 1 || v > max) throw new Error(`${name} must be between 1 and ${max} (REQ-TOOL-014)`);
    return v;
  };
  const toolLimits: ToolLimits = {
    callsPerMinute: toolLimit("WITAN_TOOL_CALLS_PER_MINUTE", DEFAULT_TOOL_LIMITS.callsPerMinute),
    callsPerDay: toolLimit("WITAN_TOOL_CALLS_PER_DAY", DEFAULT_TOOL_LIMITS.callsPerDay, MAX_TOOL_DAY_LIMIT),
    writesPerMinute: toolLimit("WITAN_TOOL_WRITES_PER_MINUTE", DEFAULT_TOOL_LIMITS.writesPerMinute),
    writesPerDay: toolLimit("WITAN_TOOL_WRITES_PER_DAY", DEFAULT_TOOL_LIMITS.writesPerDay, MAX_TOOL_DAY_LIMIT),
    rejectsPerHour: toolLimit("WITAN_TOOL_REJECTS_PER_HOUR", DEFAULT_TOOL_LIMITS.rejectsPerHour),
    deletesPerHour: toolLimit("WITAN_TOOL_DELETES_PER_HOUR", DEFAULT_TOOL_LIMITS.deletesPerHour),
  };
  return { publicBaseUrl, databaseUrl, keyringDatabaseUrl, kekFile, keyProvider, readLogWindowSeconds, appDbPassword, indexerDbPassword, labels: parseLabels(env["WITAN_LABELS"]), embedder: parseEmbedder(env), port, erasureBoundDays: parseErasureBound(env), erasureLogDir: env["WITAN_ERASURE_LOG_DIR"] || undefined, backupDir: env["WITAN_BACKUP_DIR"] || "/backups", accessTokenTtlSeconds, allowedOrigins, transition, signin, toolLimits, passwordBlocklistFile: env["WITAN_PASSWORD_BLOCKLIST_FILE"] || undefined };
}
