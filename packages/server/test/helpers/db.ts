// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { readFileSync } from "node:fs";
import { PostgreSqlContainer, type StartedPostgreSqlContainer } from "@testcontainers/postgresql";

/** Read from the one pin Dependabot tracks, so tests run on the image users run. */
export const PGVECTOR_IMAGE = (() => {
  const compose = readFileSync(new URL("../../../../deploy/compose/compose.yaml", import.meta.url), "utf8");
  const image = /^\s+image: (pgvector\/pgvector:\S+)$/m.exec(compose)?.[1];
  if (!image) throw new Error("no pgvector image in deploy/compose/compose.yaml");
  return image;
})();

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

export async function startPostgres(): Promise<StartedPostgreSqlContainer> {
  return new PostgreSqlContainer(PGVECTOR_IMAGE).withCommand(["postgres", ...POSTGRES_SAFE_FLAGS.flatMap((f) => ["-c", f])]).start();
}
