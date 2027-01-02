// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Runs PostgreSQL's own `pg_dump` and `pg_restore` for `witan backup` and `witan load`. The connection, password included, goes through the environment and
// never through an argument, and what the tools print is never shown: it can name hosts and quote rows. It is only sorted into a class.
import { spawn, type ChildProcess } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Readable } from "node:stream";
import { pipeline } from "node:stream/promises";
import { getCACertificates } from "node:tls";
import pg from "pg";
import { BackupError } from "./seal.js";

/** Starts one of the two tools with piped streams. Tests run it inside the database container. */
export type StartTool = (tool: "pg_dump" | "pg_restore", args: string[], env: Record<string, string>) => ChildProcess;

export const startTool: StartTool = (tool, args, env) => spawn(tool, args, { env: { PATH: process.env["PATH"] ?? "", ...env }, stdio: ["pipe", "pipe", "pipe"] });

const COMMON = ["--format=custom", "--no-password", "--no-statistics", "--no-unlogged-table-data", "--lock-wait-timeout=60s"];
/**
 * What each dump leaves out. The search projection (REQ-CRYPT-012): its tables are kept, empty. The read log (REQ-CRYPT-118 item 2): the whole schema, so the
 * dump also takes no lock on it; with one, dropping an expired partition would wait for the dump, and every read behind it. `witan restore` creates it again.
 * The copy of the sources of deleted notes (REQ-SEC-070 item 7), which serves only together with the read log, the delete links, and the requests to
 * bring a hidden version back (REQ-SEC-053): kept, empty.
 */
export const DUMP_ARGS = {
  items: [
    ...COMMON,
    "--exclude-schema=readlog",
    "--exclude-table-data=search.*",
    "--exclude-table-data=public.erased_sources",
    "--exclude-table-data=public.delete_links",
    "--exclude-table-data=public.restore_requests",
    "--exclude-table-data=public.restore_confirmations",
  ],
  keyring: COMMON,
} as const;
const RESTORE_ARGS = ["--single-transaction", "--exit-on-error", "--no-owner", "--no-password"];

export interface ToolConnection {
  env: Record<string, string>;
  /** Removes the certificate list written for this connection, if any. */
  done(): void;
}

/** The connection of a database URL as libpq's environment, read by the same parser the server uses. */
export function toolConnection(url: string): ToolConnection {
  const c = new pg.Client({ connectionString: url });
  const env: Record<string, string> = { PGHOST: c.host, PGPORT: String(c.port), PGUSER: c.user ?? "", PGDATABASE: c.database ?? "", PGCONNECT_TIMEOUT: "10" };
  let roots: string | undefined;
  if (typeof c.password === "string" && c.password !== "") env["PGPASSWORD"] = c.password;
  // The server's driver verifies the certificate for every `sslmode` that asks for TLS, unless told not to; libpq only does for `verify-full`.
  const ssl = c.ssl as boolean | { rejectUnauthorized?: boolean };
  if (ssl) {
    const q = new URL(url).searchParams;
    env["PGSSLMODE"] = typeof ssl === "object" && ssl.rejectUnauthorized === false ? "require" : "verify-full";
    if (env["PGSSLMODE"] === "verify-full") {
      const own = q.get("sslrootcert");
      if (own === null) {
        // The image has no certificate store, on purpose (see its Dockerfile). The tools trust what the server trusts: Node's list, NODE_EXTRA_CA_CERTS included.
        roots = mkdtempSync(join(tmpdir(), "witan-roots-"));
        writeFileSync(join(roots, "roots.pem"), getCACertificates("default").join("\n"));
      }
      env["PGSSLROOTCERT"] = own ?? join(roots as string, "roots.pem");
    }
    for (const [param, name] of [["sslcert", "PGSSLCERT"], ["sslkey", "PGSSLKEY"]] as const) {
      const v = q.get(param);
      if (v) env[name] = v;
    }
  }
  return { env, done: () => (roots === undefined ? undefined : rmSync(roots, { recursive: true, force: true })) };
}

export const CERTIFICATE_REFUSED =
  "the TLS certificate of the database was not accepted (certificate): it must be valid for the host name in the URL and come from a known authority; name a private one with NODE_EXTRA_CA_CERTS or sslrootcert";

/** The class of a tool's failure, from its messages; the messages themselves are never printed. */
function toolFailure(tool: string, stderr: string): BackupError {
  const cls = /server version mismatch/.test(stderr)
    ? "the PostgreSQL server is newer than this image's PostgreSQL tools (version_mismatch)"
    : /password authentication failed|no password supplied/.test(stderr)
      ? "the database refused the sign-in (auth_failed)"
      : /certificate/i.test(stderr)
        ? CERTIFICATE_REFUSED
      : /connection to server|could not translate host name/.test(stderr)
        ? "the database could not be reached (unreachable)"
        : /permission denied/.test(stderr)
          ? "the database role lacks a right (permission_denied)"
          : /lock timeout|could not obtain lock/.test(stderr)
            ? "a table stayed locked (lock_timeout)"
            : "it did not finish (tool_failed)";
  return new BackupError(`${tool}: ${cls}`);
}

/** The exit of a tool: resolves on 0, else throws its class. Must be called right after the start, so no event is missed. */
function ended(tool: string, child: ChildProcess): Promise<void> {
  let stderr = "";
  child.stderr?.setEncoding("utf8").on("data", (s: string) => {
    if (stderr.length < 16_384) stderr += s;
  });
  const p = new Promise<void>((resolve, reject) => {
    child.on("error", () => reject(new BackupError(`${tool}: it cannot be started (tool_missing)`)));
    child.on("close", (code) => (code === 0 ? resolve() : reject(toolFailure(tool, stderr))));
  });
  p.catch(() => undefined); // read below; a failure before then is not an unhandled rejection
  return p;
}

/** The dump of one database as a stream. It ends normally only when `pg_dump` exited with 0, so a failed dump can never be sealed as a whole one. */
export async function* dumpDatabase(start: StartTool, url: string, args: readonly string[]): AsyncGenerator<Uint8Array> {
  const conn = toolConnection(url);
  let child: ChildProcess | undefined;
  try {
    child = start("pg_dump", [...args], conn.env);
    const exit = ended("pg_dump", child);
    child.stdin?.on("error", () => undefined).end();
    yield* child.stdout as Readable;
    await exit;
  } finally {
    child?.kill();
    conn.done();
  }
}

/** Loads a dump into an empty database in one transaction: on any failure the database is empty again. */
export async function restoreDatabase(start: StartTool, url: string, dump: AsyncIterable<Uint8Array>): Promise<void> {
  const conn = toolConnection(url);
  try {
    const child = start("pg_restore", [...RESTORE_ARGS, `--dbname=${conn.env["PGDATABASE"] ?? ""}`], conn.env);
    const exit = ended("pg_restore", child);
    child.stdout?.resume();
    try {
      await pipeline(Readable.from(dump), child.stdin as NodeJS.WritableStream);
    } catch (e) {
      child.kill();
      // A tool that stopped reading says why itself; a damaged file is the reason when the tool was only cut off.
      if (e instanceof BackupError) {
        await exit.catch(() => undefined);
        throw e;
      }
    }
    await exit;
  } finally {
    conn.done();
  }
}
