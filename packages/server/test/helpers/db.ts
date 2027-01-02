// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { PostgreSqlContainer, type StartedPostgreSqlContainer } from "@testcontainers/postgresql";

/** Read from the one pin Dependabot tracks, so tests run on the image users run. */
export const PGVECTOR_IMAGE = (() => {
  const compose = readFileSync(new URL("../../../../deploy/compose/compose.yaml", import.meta.url), "utf8");
  const image = /^\s+image: (pgvector\/pgvector:\S+)$/m.exec(compose)?.[1];
  if (!image) throw new Error("no pgvector image in deploy/compose/compose.yaml");
  return image;
})();

/** The same pgvector release on PostgreSQL 17, the other version the server is tested on (BP-41, Remy 1). */
export const PGVECTOR_PG17_IMAGE = PGVECTOR_IMAGE.replace(/-pg\d+$/, "-pg17");

/** The same logging and archiving settings as deploy/compose/compose.yaml (REQ-CRYPT-070): no statement text, no parameters, no row values. */
export const POSTGRES_SAFE_FLAGS = [
  "log_statement=none",
  "log_parameter_max_length=0",
  "log_parameter_max_length_on_error=0",
  "log_min_duration_statement=-1",
  "log_min_error_statement=panic",
  "log_error_verbosity=terse",
  "archive_mode=off",
];

/**
 * `verboseLog` starts the server with Postgres's own default logging (Testcontainers' default verbosity) instead of the safe flags, so a test can
 * read the container log and prove that no entry value or row is ever printed by an error message (REQ-CRYPT-111 item 2, Cass N4 and N10).
 */
export async function startPostgres(hostPort?: number, opts: { verboseLog?: boolean; image?: string; diskMb?: number } = {}): Promise<StartedPostgreSqlContainer> {
  // Testcontainers stops its own check after 1 second and leaves `pg_isready` (which waits up to 3) behind as a child of PostgreSQL, which then takes its
  // error exit for a crash and restarts (#200). So the check gets more time than `pg_isready` can take.
  const base = new PostgreSqlContainer(opts.image ?? PGVECTOR_IMAGE).withHealthCheck({
    test: ["CMD-SHELL", "pg_isready -h 127.0.0.1 -U test -d test"],
    interval: 250,
    timeout: 10_000,
    retries: 1000,
  });
  const c = opts.verboseLog ? base : base.withCommand(["postgres", ...POSTGRES_SAFE_FLAGS.flatMap((f) => ["-c", f])]);
  // A disk of a fixed size, so that a test can fill it without touching the disk of the machine.
  if (opts.diskMb !== undefined) c.withTmpFs({ "/var/lib/postgresql": `rw,size=${String(opts.diskMb)}m` });
  // A fixed host port survives `docker kill` and `docker start`, so a crash test can reconnect to the same address.
  return (hostPort === undefined ? c : c.withExposedPorts({ container: 5432, host: hostPort })).start();
}

/** The whole log of a started container, stdout and stderr, as text. */
export function containerLogText(container: StartedPostgreSqlContainer): string {
  const r = spawnSync("docker", ["logs", container.getId()], { encoding: "utf8", maxBuffer: 64 * 1024 * 1024 });
  return `${r.stdout}${r.stderr}`;
}
