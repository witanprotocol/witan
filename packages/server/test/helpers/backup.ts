// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Runs `pg_dump` and `pg_restore` inside a test's own database container, so the tests use the tools that match its version and need none on the host.
import { spawn, spawnSync } from "node:child_process";
import type { StartedPostgreSqlContainer } from "@testcontainers/postgresql";
import type { StartTool } from "../../src/backup/pg-tools.js";

export interface ToolCall {
  tool: string;
  args: string[];
}

/** A `StartTool` in the container. The connection stays in the environment: `docker exec -e NAME` takes the value from the caller's own. `calls` records what was run. */
export function containerTool(c: StartedPostgreSqlContainer, calls: ToolCall[] = []): StartTool {
  return (tool, args, env) => {
    calls.push({ tool, args });
    const inside = { ...env, PGHOST: "127.0.0.1", PGPORT: "5432" };
    const argv = ["exec", "-i", ...Object.keys(inside).flatMap((n) => ["-e", n]), c.getId(), tool, ...args];
    calls.push({ tool: "docker", args: argv });
    return spawn("docker", argv, { env: { ...process.env, ...inside }, stdio: ["pipe", "pipe", "pipe"] });
  };
}

/** A dump in the custom format as the SQL script `pg_restore` makes of it: what a reader of the opened file sees, uncompressed. */
export function dumpAsSql(c: StartedPostgreSqlContainer, dump: Buffer): string {
  const r = spawnSync("docker", ["exec", "-i", c.getId(), "pg_restore", "-f", "-"], { input: dump, encoding: "utf8", maxBuffer: 256 * 1024 * 1024 });
  if (r.status !== 0) throw new Error(`pg_restore: ${r.stderr}`);
  return r.stdout;
}

/** The schema of a database with owners and rights, for comparison. The read log schema is left out: its partitions follow the time. */
export function schemaOf(c: StartedPostgreSqlContainer, database: string): string {
  const r = spawnSync("docker", ["exec", c.getId(), "pg_dump", "-U", c.getUsername(), "--schema-only", "--no-owner", "--exclude-schema=readlog", database], { encoding: "utf8", maxBuffer: 64 * 1024 * 1024 });
  if (r.status !== 0) throw new Error(`pg_dump: ${r.stderr}`);
  return r.stdout.replace(/^\\(un)?restrict .*$/gm, "");
}
