// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { PostgreSqlContainer, type StartedPostgreSqlContainer } from "@testcontainers/postgresql";

export const PGVECTOR_IMAGE = "pgvector/pgvector:0.8.7-pg18";

export async function startPostgres(): Promise<StartedPostgreSqlContainer> {
  return new PostgreSqlContainer(PGVECTOR_IMAGE).start();
}
